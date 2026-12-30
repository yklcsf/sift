//! Rewrites the first flight of selected TCP connections and keeps both ends
//! consistent afterwards.
//!
//! The rewrite splits the TLS record that carries the ClientHello in two. The
//! TLS messages stay identical, but the stream grows by one record header, so
//! sequence numbers sent later and acknowledgements received are shifted.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{
    packet::{self, Tcp, FIN, RST, SYN},
    tls::{self, Hello, RECORD_HEADER},
};

const INSERTED: u32 = RECORD_HEADER as u32;
/// Packets up to this size never exceed a path MTU found in practice.
const SAFE_PACKET: usize = 1400;
const MAX_HELLO: usize = 16 * 1024;
const WATCH_TIME: Duration = Duration::from_secs(15);
const HOLD_TIME: Duration = Duration::from_secs(5);
const CLOSING_TIME: Duration = Duration::from_secs(120);
const IDLE_TIME: Duration = Duration::from_secs(4 * 3600);
/// The same ClientHello seen this many times means nobody answered it.
const UNANSWERED: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    /// First record carries a single byte of the ClientHello.
    RecordFirstByte,
    /// Record boundary falls inside the server name.
    RecordName,
    /// Like `RecordName`, with the two records in separate TCP segments.
    RecordNameSegments,
}

impl Strategy {
    pub const ALL: [Strategy; 3] = [Strategy::RecordFirstByte, Strategy::RecordName, Strategy::RecordNameSegments];

    /// Stream offset where the second record starts.
    fn boundary(self, host: &str, name_at: usize) -> usize {
        match self {
            Strategy::RecordFirstByte => RECORD_HEADER + 1,
            _ => name_at + host.len() / 2,
        }
    }

    /// Applies the strategy to a whole ClientHello; returns the TCP writes.
    pub fn apply(self, hello: &[u8]) -> Option<Vec<Vec<u8>>> {
        let Hello::Name { host, at } = tls::inspect(hello) else { return None };
        let cut = Cut::new(self, hello, &host, at)?;
        let (_, bytes) = cut.outbound(0, hello);
        Some(match self {
            Strategy::RecordNameSegments => {
                let (a, b) = bytes.split_at(cut.at as usize);
                vec![a.to_vec(), b.to_vec()]
            }
            _ => vec![bytes],
        })
    }
}

/// Where the extra record header goes, in offsets from the ClientHello start.
#[derive(Clone, Copy, Debug)]
struct Cut {
    at: u32,
    first: [u8; RECORD_HEADER],
    second: [u8; RECORD_HEADER],
}

impl Cut {
    fn new(strategy: Strategy, hello: &[u8], host: &str, name_at: usize) -> Option<Cut> {
        let at = strategy.boundary(host, name_at);
        let record = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        let head = at - RECORD_HEADER;
        let tail = record.checked_sub(head).filter(|&n| n > 0)?;
        let header = |n: usize| [hello[0], hello[1], hello[2], (n >> 8) as u8, n as u8];
        Some(Cut { at: at as u32, first: header(head), second: header(tail) })
    }

    fn offset(&self, off: u32) -> u32 {
        if off <= self.at {
            off
        } else {
            off + INSERTED
        }
    }

    fn outbound(&self, off: u32, payload: &[u8]) -> (u32, Vec<u8>) {
        let mut out = payload.to_vec();
        for i in off as usize..RECORD_HEADER.min(off as usize + payload.len()) {
            out[i - off as usize] = self.first[i];
        }
        if off <= self.at && self.at < off + payload.len() as u32 {
            let i = (self.at - off) as usize;
            out.splice(i..i, self.second);
        }
        (self.offset(off), out)
    }

    fn inbound(&self, off: u32) -> u32 {
        if off <= self.at {
            off
        } else {
            off.saturating_sub(INSERTED).max(self.at)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

impl Key {
    pub fn outbound(t: &Tcp) -> Key {
        Key { local: t.src.into(), remote: t.dst.into() }
    }
    pub fn inbound(t: &Tcp) -> Key {
        Key { local: t.dst.into(), remote: t.src.into() }
    }
}

struct Flow {
    host: String,
    base: u32,
    hello_ack: u32,
    cut: Cut,
    segmented: bool,
    /// The peer has acknowledged everything up to and including the cut.
    settled: bool,
    closing: bool,
    seen: Instant,
}

impl Flow {
    fn seq_out(&self, seq: u32) -> u32 {
        if self.settled {
            return seq.wrapping_add(INSERTED);
        }
        self.base.wrapping_add(self.cut.offset(seq.wrapping_sub(self.base)))
    }
    fn ack_in(&self, ack: u32) -> u32 {
        if self.settled {
            return ack.wrapping_sub(INSERTED);
        }
        self.base.wrapping_add(self.cut.inbound(ack.wrapping_sub(self.base)))
    }
}

struct Watched {
    host: String,
    base: u32,
    hello_ack: u32,
    sent: u32,
    at: Instant,
}

struct Held {
    base: u32,
    stream: Vec<u8>,
    packets: Vec<Vec<u8>>,
    at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Rewrite the connection.
    Rewrite(Strategy),
    /// Leave it alone but report if it is reset or ignored.
    Watch,
    /// Leave it alone, no questions asked.
    Leave,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outbound {
    /// Send the packet exactly as captured.
    Pass,
    /// Keep it back; it comes out with a later packet.
    Hold,
    /// Send these instead. Checksums are complete.
    Send(Vec<Vec<u8>>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Trouble {
    /// An untouched connection was cut off right after the server name.
    Suspect(String),
    /// A rewritten connection was cut off as well.
    StillCut(String),
}

#[derive(Default)]
pub struct Engine {
    flows: HashMap<Key, Flow>,
    watched: HashMap<Key, Watched>,
    held: HashMap<Key, Held>,
}

impl Engine {
    /// Handles an outbound packet that carries data. `decide` is asked once
    /// per connection, with the server name and address.
    pub fn outbound_data(
        &mut self,
        b: &[u8],
        t: &Tcp,
        decide: impl FnOnce(&str, IpAddr) -> Verdict,
    ) -> (Outbound, Option<Trouble>) {
        let key = Key::outbound(t);
        let payload = t.payload(b);
        let starts_hello = !matches!(tls::inspect(payload), Hello::No);

        if let Some(flow) = self.flows.get_mut(&key) {
            // A new ClientHello at another position is a reused port.
            if !(starts_hello && t.seq != flow.base) {
                flow.seen = Instant::now();
                flow.closing |= t.has(FIN);
                return (Outbound::Send(rewrite(flow, b, t)), None);
            }
            self.flows.remove(&key);
        }

        if let Some(mut held) = self.held.remove(&key) {
            let expected = held.base.wrapping_add(held.stream.len() as u32);
            held.packets.push(complete(b, t));
            if t.seq != expected {
                // Retransmission or loss: stop guessing, let it all through.
                return (Outbound::Send(held.packets), None);
            }
            held.stream.extend_from_slice(payload);
            return self.classify(key, held, t, decide);
        }

        if !starts_hello {
            return (Outbound::Pass, None);
        }
        if let Some(w) = self.watched.get_mut(&key).filter(|w| w.base == t.seq) {
            w.sent += 1;
            let trouble = (w.sent == UNANSWERED).then(|| Trouble::Suspect(w.host.clone()));
            return (Outbound::Pass, trouble);
        }
        let first = Held { base: t.seq, stream: payload.to_vec(), packets: vec![complete(b, t)], at: Instant::now() };
        let single = self.classify(key, first, t, decide);
        match single {
            // Untouched single packet: prefer the captured original.
            (Outbound::Send(p), trouble) if !self.flows.contains_key(&key) && p.len() == 1 => (Outbound::Pass, trouble),
            other => other,
        }
    }

    fn classify(
        &mut self,
        key: Key,
        held: Held,
        t: &Tcp,
        decide: impl FnOnce(&str, IpAddr) -> Verdict,
    ) -> (Outbound, Option<Trouble>) {
        let (host, name_at) = match tls::inspect(&held.stream) {
            Hello::Name { host, at } => (host, at),
            Hello::Partial if held.stream.len() < MAX_HELLO => {
                self.held.insert(key, held);
                return (Outbound::Hold, None);
            }
            _ => return (Outbound::Send(held.packets), None),
        };
        let verdict = decide(&host, key.remote.ip());
        if let Verdict::Rewrite(strategy) = verdict {
            if let Some(cut) = Cut::new(strategy, &held.stream, &host, name_at) {
                let flow = Flow {
                    host,
                    base: held.base,
                    hello_ack: t.ack,
                    cut,
                    segmented: strategy == Strategy::RecordNameSegments,
                    settled: false,
                    closing: false,
                    seen: Instant::now(),
                };
                let out = held
                    .packets
                    .iter()
                    .filter_map(|p| Tcp::parse(p).map(|t| rewrite(&flow, p, &t)))
                    .flatten()
                    .collect();
                self.flows.insert(key, flow);
                return (Outbound::Send(out), None);
            }
        } else if verdict == Verdict::Watch {
            let w = Watched { host, base: held.base, hello_ack: t.ack, sent: 1, at: Instant::now() };
            self.watched.insert(key, w);
        }
        (Outbound::Send(held.packets), None)
    }

    /// Outbound packet without data. Returns whether it was modified.
    pub fn outbound_control(&mut self, b: &mut [u8], t: &Tcp) -> bool {
        let key = Key::outbound(t);
        if t.has(SYN) {
            self.flows.remove(&key);
            return false;
        }
        let Some(flow) = self.flows.get_mut(&key) else { return false };
        flow.seen = Instant::now();
        flow.closing |= t.has(FIN);
        packet::set_seq(b, t, flow.seq_out(t.seq));
        packet::fix_checksums(b, t.tcp_at);
        if t.has(RST) {
            self.flows.remove(&key);
        }
        true
    }

    /// Inbound packet. Returns whether it was modified.
    pub fn inbound(&mut self, b: &mut [u8], t: &Tcp) -> bool {
        let key = Key::inbound(t);
        let Some(flow) = self.flows.get_mut(&key) else { return false };
        flow.seen = Instant::now();
        flow.closing |= t.has(FIN);
        packet::map_sack(b, t, |edge| flow.ack_in(edge));
        packet::set_ack(b, t, flow.ack_in(t.ack));
        packet::fix_checksums(b, t.tcp_at);
        let acked = t.ack.wrapping_sub(flow.base);
        if !t.has(RST) && acked > flow.cut.at + INSERTED && acked < MAX_HELLO as u32 * 2 {
            flow.settled = true;
        }
        if t.has(RST) {
            self.flows.remove(&key);
        }
        true
    }

    /// Looks at an inbound reset before anything else removes the flow. Only
    /// a reset that arrives before any server data counts as interference.
    pub fn reset(&mut self, t: &Tcp) -> Option<Trouble> {
        let key = Key::inbound(t);
        if let Some(f) = self.flows.get(&key) {
            return (t.seq == f.hello_ack).then(|| Trouble::StillCut(f.host.clone()));
        }
        let w = self.watched.remove(&key)?;
        (t.seq == w.hello_ack && w.at.elapsed() < WATCH_TIME).then_some(Trouble::Suspect(w.host))
    }

    /// Drops state that is no longer needed.
    pub fn sweep(&mut self) {
        self.flows.retain(|_, f| f.seen.elapsed() < if f.closing { CLOSING_TIME } else { IDLE_TIME });
        self.watched.retain(|_, w| w.at.elapsed() < WATCH_TIME);
        self.held.retain(|_, h| h.at.elapsed() < HOLD_TIME);
    }

    pub fn has_flows_to(&self, remote: IpAddr) -> bool {
        self.flows.keys().any(|k| k.remote.ip() == remote)
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }
}

/// The captured packet with checksums filled in (offload leaves them blank).
fn complete(b: &[u8], t: &Tcp) -> Vec<u8> {
    let mut p = b[..t.end].to_vec();
    packet::fix_checksums(&mut p, t.tcp_at);
    p
}

fn rewrite(flow: &Flow, b: &[u8], t: &Tcp) -> Vec<Vec<u8>> {
    let payload = t.payload(b);
    let off = t.seq.wrapping_sub(flow.base);
    let past_cut = flow.settled || off > flow.cut.at;
    if past_cut {
        return vec![packet::with_payload(b, t, flow.seq_out(t.seq), payload)];
    }
    let (new_off, bytes) = flow.cut.outbound(off, payload);
    let mut cuts = vec![0];
    if flow.segmented && off < flow.cut.at && bytes.len() > payload.len() {
        cuts.push((flow.cut.at - off) as usize);
    }
    if bytes.len() > payload.len() && t.payload_at + bytes.len() > SAFE_PACKET && cuts.len() == 1 {
        cuts.push(payload.len());
    }
    cuts.push(bytes.len());
    cuts.windows(2)
        .map(|w| packet::with_payload(b, t, flow.base.wrapping_add(new_off + w[0] as u32), &bytes[w[0]..w[1]]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::testing::{build, checksums_ok},
        tls::testing::hello,
    };

    const ACK: u8 = 0x10;
    const ISS: u32 = u32::MAX - 700; // wraps inside the ClientHello
    const SERVER: u32 = 9000;

    fn send(e: &mut Engine, v6: bool, seq: u32, data: &[u8], v: Verdict) -> (Outbound, Option<Trouble>) {
        let b = build(v6, true, seq, SERVER, ACK, &[], data);
        let t = Tcp::parse(&b).unwrap();
        e.outbound_data(&b, &t, |_, _| v)
    }

    /// Server side: reassembles by sequence number, strips record headers.
    fn receive(packets: &[Vec<u8>], stream: &mut Vec<u8>) {
        for p in packets {
            assert!(checksums_ok(p));
            let t = Tcp::parse(p).unwrap();
            let off = t.seq.wrapping_sub(ISS) as usize;
            let end = off + t.payload(p).len();
            if stream.len() < end {
                stream.resize(end, 0);
            }
            stream[off..end].copy_from_slice(t.payload(p));
        }
    }

    fn handshake_bytes(mut s: &[u8]) -> (usize, Vec<u8>) {
        let (mut records, mut out) = (0, Vec::new());
        while s.len() >= 5 && s[0] == 0x16 {
            let n = u16::from_be_bytes([s[3], s[4]]) as usize;
            out.extend_from_slice(&s[5..5 + n]);
            s = &s[5 + n..];
            records += 1;
        }
        (records, out)
    }

    #[test]
    fn rewritten_hello_is_same_message_in_two_records() {
        for v6 in [false, true] {
            for strategy in Strategy::ALL {
                for (padding, mss) in [(100, 1460), (1700, 1460), (1200, 1290), (1700, 500)] {
                    let h = hello(Some("gateway.service.example"), padding);
                    let mut e = Engine::default();
                    let mut stream = Vec::new();
                    let mut off = 0;
                    for part in h.chunks(mss) {
                        let seq = ISS.wrapping_add(off);
                        off += part.len() as u32;
                        if let Outbound::Send(p) = send(&mut e, v6, seq, part, Verdict::Rewrite(strategy)).0 {
                            for x in &p {
                                let limit = SAFE_PACKET.max(if v6 { 60 } else { 40 } + mss);
                                assert!(x.len() <= limit, "{} > {limit}", x.len());
                            }
                            receive(&p, &mut stream);
                        }
                    }
                    let (records, message) = handshake_bytes(&stream);
                    assert_eq!((records, message.as_slice()), (2, &h[5..]), "{strategy:?} {padding} {mss}");
                    assert_eq!(stream.len(), h.len() + 5);
                }
            }
        }
    }

    #[test]
    fn retransmitted_hello_is_rewritten_identically() {
        let h = hello(Some("service.example"), 50);
        let mut e = Engine::default();
        let v = Verdict::Rewrite(Strategy::RecordFirstByte);
        let first = send(&mut e, false, ISS, &h, v).0;
        assert_eq!(first, send(&mut e, false, ISS, &h, v).0);
    }

    #[test]
    fn later_traffic_is_shifted_both_ways() {
        let h = hello(Some("service.example"), 900);
        let mut e = Engine::default();
        send(&mut e, false, ISS, &h, Verdict::Rewrite(Strategy::RecordFirstByte));
        let after = ISS.wrapping_add(h.len() as u32);

        let sack = [1, 1, 5, 10];
        let mut options = sack.to_vec();
        options.extend_from_slice(&after.wrapping_add(105).to_be_bytes());
        options.extend_from_slice(&after.wrapping_add(205).to_be_bytes());
        let mut b = build(false, false, SERVER, after.wrapping_add(5), ACK, &options, b"server hello");
        let t = Tcp::parse(&b).unwrap();
        assert!(e.inbound(&mut b, &t));
        assert!(checksums_ok(&b));
        let t = Tcp::parse(&b).unwrap();
        assert_eq!(t.ack, after);
        assert_eq!(&b[t.tcp_at + 24..t.tcp_at + 28], &after.wrapping_add(100).to_be_bytes());

        let Outbound::Send(p) = send(&mut e, false, after, b"data", Verdict::Leave).0 else { panic!() };
        assert_eq!(Tcp::parse(&p[0]).unwrap().seq, after.wrapping_add(5));

        let mut b = build(false, true, after.wrapping_add(4), 1, ACK, &[], b"");
        let t = Tcp::parse(&b).unwrap();
        assert!(e.outbound_control(&mut b, &t));
        assert_eq!(Tcp::parse(&b).unwrap().seq, after.wrapping_add(9));
    }

    #[test]
    fn shift_survives_more_than_four_gigabytes() {
        let h = hello(Some("service.example"), 0);
        let mut e = Engine::default();
        send(&mut e, false, ISS, &h, Verdict::Rewrite(Strategy::RecordFirstByte));
        let mut b = build(false, false, SERVER, ISS.wrapping_add(h.len() as u32 + 5), ACK, &[], b"x");
        let t = Tcp::parse(&b).unwrap();
        e.inbound(&mut b, &t);
        // Sequence space has wrapped back to just before and onto the start.
        for seq in [ISS.wrapping_sub(1), ISS, ISS.wrapping_add(3)] {
            let Outbound::Send(p) = send(&mut e, false, seq, b"late", Verdict::Leave).0 else { panic!() };
            let t = Tcp::parse(&p[0]).unwrap();
            assert_eq!((t.seq, t.payload(&p[0])), (seq.wrapping_add(5), &b"late"[..]));
        }
    }

    #[test]
    fn untouched_hosts_pass_byte_for_byte() {
        let h = hello(Some("www.isbank.com.tr"), 100);
        for v in [Verdict::Leave, Verdict::Watch] {
            let mut e = Engine::default();
            assert_eq!(send(&mut e, false, ISS, &h, v).0, Outbound::Pass);
            assert_eq!(e.flow_count(), 0);
        }
        // Spread over two packets: held briefly, then released unchanged.
        let h = hello(Some("goguvenliodeme.bkm.com.tr"), 1700);
        let mut e = Engine::default();
        assert_eq!(send(&mut e, false, ISS, &h[..1460], Verdict::Leave).0, Outbound::Hold);
        let next = ISS.wrapping_add(1460);
        let Outbound::Send(p) = send(&mut e, false, next, &h[1460..], Verdict::Leave).0 else { panic!() };
        let original = [
            build(false, true, ISS, SERVER, ACK, &[], &h[..1460]),
            build(false, true, next, SERVER, ACK, &[], &h[1460..]),
        ];
        assert_eq!(p, original);
    }

    #[test]
    fn held_packet_is_released_on_retransmission() {
        let h = hello(Some("example.com"), 1700);
        let mut e = Engine::default();
        assert_eq!(send(&mut e, false, ISS, &h[..1460], Verdict::Leave).0, Outbound::Hold);
        let (out, _) = send(&mut e, false, ISS, &h[..1460], Verdict::Leave);
        assert!(matches!(out, Outbound::Send(p) if p.len() == 2));
    }

    #[test]
    fn early_reset_raises_suspicion_late_reset_does_not() {
        let h = hello(Some("cut.example"), 0);
        for (seq, expected) in [(SERVER, Some(Trouble::Suspect("cut.example".into()))), (SERVER + 50, None)] {
            let mut e = Engine::default();
            send(&mut e, false, ISS, &h, Verdict::Watch);
            let b = build(false, false, seq, 0, RST, &[], b"");
            assert_eq!(e.reset(&Tcp::parse(&b).unwrap()), expected);
        }
        let mut e = Engine::default();
        send(&mut e, false, ISS, &h, Verdict::Leave);
        let b = build(false, false, SERVER, 0, RST, &[], b"");
        assert_eq!(e.reset(&Tcp::parse(&b).unwrap()), None);
    }

    #[test]
    fn unanswered_hello_raises_suspicion_once() {
        let h = hello(Some("silent.example"), 0);
        let mut e = Engine::default();
        let seen: Vec<_> = (0..5).map(|_| send(&mut e, false, ISS, &h, Verdict::Watch).1).collect();
        assert_eq!(seen.iter().flatten().count(), 1);
    }

    #[test]
    fn reused_port_starts_over() {
        let h = hello(Some("service.example"), 0);
        let mut e = Engine::default();
        send(&mut e, false, ISS, &h, Verdict::Rewrite(Strategy::RecordFirstByte));
        assert_eq!(send(&mut e, false, 12345, &h, Verdict::Leave).0, Outbound::Pass);
        assert_eq!(e.flow_count(), 0);
    }
}
