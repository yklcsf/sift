//! Background decisions: watches the network and turns trouble into evidence.

use std::{
    collections::HashMap,
    net::{IpAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use sift_core::{
    flow::{Strategy, Trouble},
    protocol::Network,
};

use crate::{
    capture::Capture,
    divert, dns,
    probe::{self, Failure, Via},
    shared::Shared,
};

const TICK: Duration = Duration::from_secs(5);
const SWEEP_EVERY: Duration = Duration::from_secs(30);
const RETRY_OFFLINE: Duration = Duration::from_secs(20);
const RECHECK_ONLINE: Duration = Duration::from_secs(24 * 3600);
const RETRY_CAPTURE: Duration = Duration::from_secs(60);
/// A host is not investigated more often than this.
const HOST_COOLDOWN: Duration = Duration::from_secs(60);
/// Reliable site that tells whether there is internet at all.
const CONTROL: &str = "www.google.com";

pub struct Worker {
    pub shared: Arc<Shared>,
    pub capture: Arc<Mutex<Option<Capture>>>,
    pub stop: Arc<AtomicBool>,
    /// Set to apply a changed on/off switch without waiting for the tick.
    pub wake: Receiver<()>,
}

/// Address this computer uses towards the internet. Sends nothing.
fn local_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

fn was_cut(result: &Result<Duration, Failure>) -> bool {
    matches!(result, Err(Failure::Cut))
}

/// `www.` form of a bare domain and the other way round.
pub fn counterpart(host: &str) -> String {
    host.strip_prefix("www.").map_or_else(|| format!("www.{host}"), str::to_string)
}

/// For a site the user has added: both forms get a fair test.
pub fn examine_site(shared: &Shared, site: &str) {
    examine(shared, site);
    examine(shared, &counterpart(site));
}

/// Finds out whether a host really needs help, and what helps.
fn investigate(shared: &Shared, host: &str) {
    if examine(shared, host) {
        examine(shared, &counterpart(host));
    }
}

/// Returns whether something was learned.
fn examine(shared: &Shared, host: &str) -> bool {
    if shared.is_protected(host) {
        return false;
    }
    let direct = |s| probe::handshake(host, Via::Direct(&shared.own_ports, s));
    // Two failures in a row, so that one hiccup never changes behaviour.
    if !(was_cut(&direct(None)) && was_cut(&direct(None))) {
        shared.unlearn(host);
        return false;
    }
    let preferred = shared.config().preferred;
    let mut order = std::iter::once(preferred).chain(Strategy::ALL.into_iter().filter(|s| *s != preferred));
    match order.find(|&s| direct(Some(s)).is_ok()) {
        Some(strategy) => {
            shared.log("learned a host");
            shared.learn(host, strategy);
            true
        }
        None => {
            shared.log("no strategy helped a host");
            shared.give_up(host);
            false
        }
    }
}

impl Worker {
    pub fn run(self) {
        let mut trouble: Option<Receiver<Trouble>> = None;
        let mut address = None;
        let mut network_due = Instant::now();
        let mut capture_due = Instant::now();
        let mut swept = Instant::now();
        let mut checked: HashMap<String, Instant> = HashMap::new();

        while !self.stop.load(Ordering::Relaxed) {
            let enabled = self.shared.config().enabled;
            let running = self.capture.lock().unwrap().is_some();
            if enabled && !running && Instant::now() >= capture_due {
                trouble = self.start_capture();
                capture_due = Instant::now() + RETRY_CAPTURE;
            } else if !enabled && running {
                let stopped = self.capture.lock().unwrap().take();
                drop(stopped);
                trouble = None;
            }
            if !enabled {
                capture_due = Instant::now();
                self.shared.set_problem_quietly(None);
            }

            let now = local_address();
            if now != address {
                address = now;
                network_due = Instant::now();
            }
            if enabled && Instant::now() >= network_due {
                network_due = self.refresh_network();
            }

            if swept.elapsed() > SWEEP_EVERY {
                swept = Instant::now();
                checked.retain(|_, at| at.elapsed() < HOST_COOLDOWN);
                if let Some(c) = &*self.capture.lock().unwrap() {
                    c.sweep();
                }
            }
            self.drain(&mut trouble, &mut checked);
            if self.wake.recv_timeout(Duration::ZERO) == Err(RecvTimeoutError::Disconnected) {
                break;
            }
        }
        let stopped = self.capture.lock().unwrap().take();
        drop(stopped);
    }

    fn start_capture(&self) -> Option<Receiver<Trouble>> {
        match Capture::start(self.shared.clone()) {
            Ok((capture, receiver)) => {
                *self.capture.lock().unwrap() = Some(capture);
                self.shared.set_problem(None);
                self.shared.log("capture started");
                Some(receiver)
            }
            Err(e) => {
                self.shared.set_problem(Some(divert::explain(&e)));
                None
            }
        }
    }

    /// Returns when to test again.
    fn refresh_network(&self) -> Instant {
        dns::sync(&self.shared);
        let online = probe::handshake(CONTROL, Via::Direct(&self.shared.own_ports, None)).is_ok();
        self.shared.set_network(if online { Network::Online } else { Network::Offline });
        self.shared.log(if online { "network: online" } else { "network: offline" });
        Instant::now() + if online { RECHECK_ONLINE } else { RETRY_OFFLINE }
    }

    /// Waits up to one tick for trouble and handles what arrived.
    fn drain(&self, trouble: &mut Option<Receiver<Trouble>>, checked: &mut HashMap<String, Instant>) {
        let Some(receiver) = trouble else {
            let _ = self.wake.recv_timeout(TICK);
            return;
        };
        let deadline = Instant::now() + TICK;
        while !self.stop.load(Ordering::Relaxed) && Instant::now() < deadline {
            if self.wake.try_recv().is_ok() {
                return;
            }
            let Ok(Trouble::Suspect(host) | Trouble::StillCut(host)) =
                receiver.recv_timeout(Duration::from_millis(200))
            else {
                continue;
            };
            if checked.get(&host).is_some_and(|at| at.elapsed() < HOST_COOLDOWN) {
                continue;
            }
            checked.insert(host.clone(), Instant::now());
            let shared = self.shared.clone();
            thread::spawn(move || investigate(&shared, &host));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counterpart_adds_or_removes_www() {
        assert_eq!(counterpart("site.example"), "www.site.example");
        assert_eq!(counterpart("www.site.example"), "site.example");
    }
}
