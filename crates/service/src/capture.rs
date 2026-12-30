//! Connects WinDivert handles to the flow engine.
//!
//! Three kinds of handle keep unrelated traffic inside the kernel:
//! * `data`    outbound HTTPS packets with a payload, to see the server name
//! * `resets`  read-only copies of inbound HTTPS resets, to notice cut connections
//! * translators, one per address with rewritten connections, for the rest of
//!   the traffic with that address

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        mpsc::{Receiver, Sender},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use sift_core::{
    flow::{Engine, Outbound, Trouble, Verdict},
    packet::Tcp,
};

use crate::{
    divert::{self, Batch, Divert},
    shared::Shared,
};

const DATA_FILTER: &str = "outbound and !loopback and !impostor and tcp.DstPort == 443 and tcp.PayloadLength > 0";
const RESET_FILTER: &str = "inbound and !loopback and tcp.SrcPort == 443 and tcp.Rst";
const MAX_TRANSLATORS: usize = 128;
/// Keeps an address warm for the next connection.
const TRANSLATOR_LINGER: Duration = Duration::from_secs(60);

fn translator_filter(ip: IpAddr) -> String {
    let field = if ip.is_ipv4() { "ip" } else { "ipv6" };
    format!(
        "!loopback and !impostor and \
         ((outbound and {field}.DstAddr == {ip} and tcp.DstPort == 443 and tcp.PayloadLength == 0) or \
         (inbound and {field}.SrcAddr == {ip} and tcp.SrcPort == 443))"
    )
}

struct Translator {
    handle: Arc<Divert>,
    thread: JoinHandle<()>,
    used: Instant,
}

impl Translator {
    fn join(self) {
        let _ = self.thread.join();
    }
}

struct Inner {
    engine: Mutex<Engine>,
    /// Always locked after `engine`.
    translators: Mutex<HashMap<IpAddr, Translator>>,
    shared: Arc<Shared>,
    trouble: Mutex<Sender<Trouble>>,
}

pub struct Capture {
    inner: Arc<Inner>,
    handles: Vec<Arc<Divert>>,
    threads: Vec<JoinHandle<()>>,
}

impl Capture {
    pub fn start(shared: Arc<Shared>) -> std::io::Result<(Capture, Receiver<Trouble>)> {
        divert::load(&shared.dir)?;
        let data = Arc::new(Divert::open(DATA_FILTER, 0, 0)?);
        let resets = Arc::new(Divert::open(RESET_FILTER, 1, divert::FLAG_SNIFF | divert::FLAG_RECV_ONLY)?);
        let (sender, receiver) = std::sync::mpsc::channel();
        let inner = Arc::new(Inner {
            engine: Mutex::default(),
            translators: Mutex::default(),
            shared,
            trouble: Mutex::new(sender),
        });
        let threads = vec![
            thread::spawn({
                let (inner, handle) = (inner.clone(), data.clone());
                move || inner.run_data(&handle)
            }),
            thread::spawn({
                let (inner, handle) = (inner.clone(), resets.clone());
                move || inner.run_resets(&handle)
            }),
        ];
        Ok((Capture { inner, handles: vec![data, resets], threads }, receiver))
    }

    pub fn flow_count(&self) -> usize {
        self.inner.engine.lock().unwrap().flow_count()
    }

    /// Forgets dead connections and closes translators nobody needs.
    pub fn sweep(&self) {
        let mut engine = self.inner.engine.lock().unwrap();
        engine.sweep();
        let mut translators = self.inner.translators.lock().unwrap();
        for (ip, t) in translators.iter_mut() {
            if engine.has_flows_to(*ip) {
                t.used = Instant::now();
            }
        }
        let idle: Vec<IpAddr> =
            translators.iter().filter(|(_, t)| t.used.elapsed() > TRANSLATOR_LINGER).map(|(ip, _)| *ip).collect();
        let stopped: Vec<Translator> = idle.iter().filter_map(|ip| translators.remove(ip)).collect();
        // Stop capturing under the lock: a new translator for the same address
        // must never see packets together with the old one. The threads need
        // the engine lock to finish, so join them after releasing it.
        stopped.iter().for_each(|t| t.handle.shutdown());
        drop(translators);
        drop(engine);
        stopped.into_iter().for_each(Translator::join);
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.handles.iter().for_each(|h| h.shutdown());
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        let translators = std::mem::take(&mut *self.inner.translators.lock().unwrap());
        translators.values().for_each(|t| t.handle.shutdown());
        translators.into_values().for_each(Translator::join);
    }
}

impl Inner {
    fn report(&self, trouble: Option<Trouble>) {
        if let Some(t) = trouble {
            let _ = self.trouble.lock().unwrap().send(t);
        }
    }

    fn run_data(self: &Arc<Self>, handle: &Divert) {
        let mut batch = Batch::new();
        while handle.recv(&mut batch) {
            // Decide on every packet first; untouched batches go out whole.
            let mut outcomes = Vec::new();
            batch.each(|b, _| outcomes.push(self.outbound_data(b)));
            if outcomes.iter().all(|o| *o == Outbound::Pass) {
                handle.send_batch(&batch);
                continue;
            }
            let mut outcomes = outcomes.into_iter();
            batch.each(|b, address| match outcomes.next().unwrap_or(Outbound::Pass) {
                Outbound::Pass => {
                    handle.send(b, address);
                }
                Outbound::Hold => {}
                Outbound::Send(packets) => {
                    let mut address = *address;
                    address.mark_checksums();
                    packets.iter().for_each(|p| {
                        handle.send(p, &address);
                    });
                }
            });
        }
    }

    fn outbound_data(self: &Arc<Self>, b: &[u8]) -> Outbound {
        let Some(t) = Tcp::parse(b) else { return Outbound::Pass };
        if self.shared.own_ports.contains(t.src.1) {
            return Outbound::Pass;
        }
        let mut engine = self.engine.lock().unwrap();
        let (outcome, trouble) = engine.outbound_data(b, &t, |host, ip| match self.shared.verdict(host) {
            // Rewriting without a translator would break the connection.
            Verdict::Rewrite(_) if !self.translate(ip) => Verdict::Leave,
            verdict => verdict,
        });
        drop(engine);
        self.report(trouble);
        outcome
    }

    fn run_resets(&self, handle: &Divert) {
        let mut batch = Batch::new();
        while handle.recv(&mut batch) {
            batch.each(|b, _| {
                if let Some(t) = Tcp::parse(b) {
                    let trouble = self.engine.lock().unwrap().reset(&t);
                    self.report(trouble);
                }
            });
        }
    }

    /// Makes sure a translator runs for this address.
    fn translate(self: &Arc<Self>, ip: IpAddr) -> bool {
        let mut translators = self.translators.lock().unwrap();
        if let Some(t) = translators.get_mut(&ip) {
            t.used = Instant::now();
            return !t.thread.is_finished();
        }
        if translators.len() >= MAX_TRANSLATORS {
            return false;
        }
        let handle = match Divert::open(&translator_filter(ip), 0, 0) {
            Ok(h) => Arc::new(h),
            Err(e) => {
                self.shared.log(&format!("translator failed: {e}"));
                return false;
            }
        };
        let thread = thread::spawn({
            let (inner, handle) = (self.clone(), handle.clone());
            move || inner.run_translator(&handle)
        });
        translators.insert(ip, Translator { handle, thread, used: Instant::now() });
        true
    }

    fn run_translator(&self, handle: &Divert) {
        let mut batch = Batch::new();
        while handle.recv(&mut batch) {
            let mut trouble = Vec::new();
            {
                let mut engine = self.engine.lock().unwrap();
                batch.each(|b, address| {
                    let Some(t) = Tcp::parse(b) else { return };
                    let changed = if address.is_outbound() {
                        engine.outbound_control(b, &t)
                    } else {
                        if t.has(sift_core::packet::RST) {
                            trouble.extend(engine.reset(&t));
                        }
                        engine.inbound(b, &t)
                    };
                    if changed {
                        address.mark_checksums();
                    }
                });
            }
            handle.send_batch(&batch);
            trouble.into_iter().for_each(|t| self.report(Some(t)));
        }
    }
}
