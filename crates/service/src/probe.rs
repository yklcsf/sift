//! Opens real TLS connections to find out which ones get cut off.

use std::{
    collections::HashSet,
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};

use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore};
use sift_core::flow::Strategy;
use socket2::{Domain, Socket, Type};

const TIMEOUT: Duration = Duration::from_secs(5);
/// Gap that makes the network see two writes as two segments.
const SEGMENT_GAP: Duration = Duration::from_millis(20);
const DNS_ATTEMPTS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Dns,
    Connect,
    /// Cut off or ignored after the server name was sent.
    Cut,
    /// The server answered, but TLS did not complete.
    Tls,
}

impl Failure {
    pub fn text(self) -> &'static str {
        match self {
            Failure::Dns => "Adres bulunamadı",
            Failure::Connect => "Sunucuya bağlanılamadı",
            Failure::Cut => "Bağlantı kesildi",
            Failure::Tls => "Güvenli bağlantı kurulamadı",
        }
    }
}

/// Local ports of our own probes, which the engine must not touch.
#[derive(Default)]
pub struct OwnPorts(Mutex<HashSet<u16>>);

impl OwnPorts {
    pub fn contains(&self, port: u16) -> bool {
        self.0.lock().unwrap().contains(&port)
    }
}

pub enum Via<'a> {
    /// Go around the engine and send the ClientHello ourselves.
    Direct(&'a OwnPorts, Option<Strategy>),
    /// Behave like any other program on this computer.
    Engine,
}

// Probes carry no data worth protecting for decades, and ring builds without
// extra tools, so the missing post-quantum support does not matter here.
#[allow(deprecated)]
fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let builder = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default versions");
            Arc::new(builder.with_root_certificates(roots).with_no_client_auth())
        })
        .clone()
}

fn resolve(host: &str) -> Result<SocketAddr, Failure> {
    for attempt in 0..DNS_ATTEMPTS {
        thread::sleep(Duration::from_millis(300) * attempt);
        if let Ok(found) = (host, 443).to_socket_addrs() {
            let mut all: Vec<_> = found.collect();
            all.sort_by_key(SocketAddr::is_ipv6);
            if let Some(&first) = all.first() {
                return Ok(first);
            }
        }
    }
    Err(Failure::Dns)
}

/// Completes a TLS handshake with a verified certificate.
pub fn handshake(host: &str, via: Via) -> Result<Duration, Failure> {
    handshake_at(resolve(host)?, host, via)
}

/// Like `handshake`, with an address that is already known.
pub fn handshake_at(address: SocketAddr, host: &str, via: Via) -> Result<Duration, Failure> {
    let start = Instant::now();
    let socket = Socket::new(Domain::for_address(address), Type::STREAM, None).map_err(|_| Failure::Connect)?;
    let any: SocketAddr = if address.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    socket.bind(&any.into()).map_err(|_| Failure::Connect)?;
    let port = socket.local_addr().ok().and_then(|a| a.as_socket()).map_or(0, |a| a.port());

    let (own, strategy) = match via {
        Via::Direct(own, strategy) => (Some(own), strategy),
        Via::Engine => (None, None),
    };
    if let Some(own) = own {
        own.0.lock().unwrap().insert(port);
    }
    let result = socket
        .connect_timeout(&address.into(), TIMEOUT)
        .map_err(|_| Failure::Connect)
        .and_then(|()| negotiate(socket.into(), host, strategy))
        .map(|()| start.elapsed());
    if let Some(own) = own {
        own.0.lock().unwrap().remove(&port);
    }
    result
}

fn negotiate(mut stream: TcpStream, host: &str, strategy: Option<Strategy>) -> Result<(), Failure> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| Failure::Tls)?;
    let mut tls = ClientConnection::new(tls_config(), name).map_err(|_| Failure::Tls)?;
    let setup = stream.set_nodelay(true).and(stream.set_read_timeout(Some(TIMEOUT)));
    setup.and(stream.set_write_timeout(Some(TIMEOUT))).map_err(|_| Failure::Connect)?;

    let mut hello = Vec::new();
    tls.write_tls(&mut hello).map_err(|_| Failure::Tls)?;
    let writes = match strategy {
        Some(s) => s.apply(&hello).ok_or(Failure::Tls)?,
        None => vec![hello],
    };
    for (i, part) in writes.iter().enumerate() {
        if i > 0 {
            thread::sleep(SEGMENT_GAP);
        }
        stream.write_all(part).map_err(|_| Failure::Cut)?;
    }

    let mut answered = false;
    let deadline = Instant::now() + TIMEOUT;
    let mut buffer = [0u8; 16 * 1024];
    while tls.is_handshaking() {
        let lost = if answered { Failure::Tls } else { Failure::Cut };
        if Instant::now() > deadline {
            return Err(lost);
        }
        let n = match stream.read(&mut buffer) {
            Ok(0) => return Err(lost),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(lost),
        };
        answered = true;
        let mut rest = &buffer[..n];
        while !rest.is_empty() {
            tls.read_tls(&mut rest).map_err(|_| Failure::Tls)?;
            tls.process_new_packets().map_err(|_| Failure::Tls)?;
        }
        while tls.wants_write() {
            tls.write_tls(&mut stream).map_err(|_| Failure::Tls)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prints which strategy opens which host. Needs the internet:
    /// `SIFT_HOSTS="a.example b.example" cargo test -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_matrix() {
        let own = OwnPorts::default();
        let hosts = std::env::var("SIFT_HOSTS").expect("SIFT_HOSTS lists the hosts to try");
        thread::scope(|s| {
            let jobs: Vec<_> = hosts
                .split_whitespace()
                .map(|h| {
                    let own = &own;
                    s.spawn(move || {
                        let mut row = vec![format!("untouched={:?}", handshake(h, Via::Direct(own, None)))];
                        row.extend(
                            Strategy::ALL.map(|x| format!("{x:?}={:?}", handshake(h, Via::Direct(own, Some(x))))),
                        );
                        (h, row)
                    })
                })
                .collect();
            for job in jobs {
                let (h, row) = job.join().unwrap();
                println!("{h}\n    {}", row.join("\n    "));
            }
        });
    }
}
