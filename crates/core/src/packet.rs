//! Minimal IPv4/IPv6 + TCP view over a raw packet.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;

const PROTO_TCP: u8 = 6;
const TCP_MIN: usize = 20;

/// Offsets of a parsed TCP packet. Holds no borrow, so the packet stays mutable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp {
    pub src: (IpAddr, u16),
    pub dst: (IpAddr, u16),
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub tcp_at: usize,
    pub payload_at: usize,
    pub end: usize,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Total length of the IP packet starting at `b[0]`; used to walk batches.
pub fn ip_len(b: &[u8]) -> Option<usize> {
    let len = match b.first()? >> 4 {
        4 if b.len() >= 20 => be16(b, 2) as usize,
        6 if b.len() >= 40 => 40 + be16(b, 4) as usize,
        _ => return None,
    };
    (len >= 20 && len <= b.len()).then_some(len)
}

impl Tcp {
    pub fn parse(b: &[u8]) -> Option<Tcp> {
        let end = ip_len(b)?;
        let (src, dst, tcp_at): (IpAddr, IpAddr, usize) = if b[0] >> 4 == 4 {
            let fragmented = be16(b, 6) & 0x3fff != 0;
            if b[9] != PROTO_TCP || fragmented {
                return None;
            }
            let v4 = |at: usize| Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]).into();
            (v4(12), v4(16), (b[0] & 0xf) as usize * 4)
        } else {
            if b[6] != PROTO_TCP {
                return None;
            }
            let v6 = |at: usize| {
                let raw: [u8; 16] = b[at..at + 16].try_into().unwrap();
                Ipv6Addr::from(raw).into()
            };
            (v6(8), v6(24), 40)
        };
        if tcp_at < 20 || tcp_at + TCP_MIN > end {
            return None;
        }
        let payload_at = tcp_at + (b[tcp_at + 12] >> 4) as usize * 4;
        if payload_at < tcp_at + TCP_MIN || payload_at > end {
            return None;
        }
        Some(Tcp {
            src: (src, be16(b, tcp_at)),
            dst: (dst, be16(b, tcp_at + 2)),
            seq: be32(b, tcp_at + 4),
            ack: be32(b, tcp_at + 8),
            flags: b[tcp_at + 13],
            tcp_at,
            payload_at,
            end,
        })
    }

    pub fn payload<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.payload_at..self.end]
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

pub fn set_seq(b: &mut [u8], t: &Tcp, seq: u32) {
    b[t.tcp_at + 4..t.tcp_at + 8].copy_from_slice(&seq.to_be_bytes());
}

pub fn set_ack(b: &mut [u8], t: &Tcp, ack: u32) {
    b[t.tcp_at + 8..t.tcp_at + 12].copy_from_slice(&ack.to_be_bytes());
}

/// Applies `map` to every edge of every SACK block.
pub fn map_sack(b: &mut [u8], t: &Tcp, map: impl Fn(u32) -> u32) {
    const END: u8 = 0;
    const NOP: u8 = 1;
    const SACK: u8 = 5;
    let mut at = t.tcp_at + TCP_MIN;
    while at < t.payload_at {
        match b[at] {
            END => return,
            NOP => at += 1,
            kind => {
                let Some(&len) = b[..t.payload_at].get(at + 1) else { return };
                let len = len as usize;
                if len < 2 || at + len > t.payload_at {
                    return;
                }
                if kind == SACK {
                    for edge in (at + 2..at + len).step_by(4).filter(|e| e + 4 <= at + len) {
                        let v = map(be32(b, edge));
                        b[edge..edge + 4].copy_from_slice(&v.to_be_bytes());
                    }
                }
                at += len;
            }
        }
    }
}

/// Copies the headers of `b` onto a new payload at sequence number `seq`.
pub fn with_payload(b: &[u8], t: &Tcp, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(t.payload_at + payload.len());
    out.extend_from_slice(&b[..t.payload_at]);
    out.extend_from_slice(payload);
    if out[0] >> 4 == 4 {
        let total = out.len() as u16;
        out[2..4].copy_from_slice(&total.to_be_bytes());
    } else {
        let len = (out.len() - 40) as u16;
        out[4..6].copy_from_slice(&len.to_be_bytes());
    }
    set_seq(&mut out, t, seq);
    fix_checksums(&mut out, t.tcp_at);
    out
}

fn sum(b: &[u8], mut acc: u32) -> u32 {
    let (words, rest) = b.as_chunks::<2>();
    for w in words {
        acc += u32::from(u16::from_be_bytes(*w));
    }
    if let [last] = rest {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Recomputes the IPv4 header and TCP checksums.
pub fn fix_checksums(b: &mut [u8], tcp_at: usize) {
    let Some(end) = ip_len(b) else { return };
    let v4 = b[0] >> 4 == 4;
    if v4 {
        b[10..12].fill(0);
        let c = fold(sum(&b[..tcp_at], 0));
        b[10..12].copy_from_slice(&c.to_be_bytes());
    }
    b[tcp_at + 16..tcp_at + 18].fill(0);
    let addresses = if v4 { 12..20 } else { 8..40 };
    let pseudo = sum(&b[addresses], u32::from(PROTO_TCP) + (end - tcp_at) as u32);
    let c = fold(sum(&b[tcp_at..end], pseudo));
    b[tcp_at + 16..tcp_at + 18].copy_from_slice(&c.to_be_bytes());
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// Builds a valid packet; `v6` picks the address family.
    pub fn build(v6: bool, outbound: bool, seq: u32, ack: u32, flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let tcp_len = TCP_MIN + options.len() + payload.len();
        let mut b = if v6 {
            let mut h = vec![0u8; 40];
            h[0] = 0x60;
            h[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            h[6] = PROTO_TCP;
            h[7] = 64;
            let (s, d) = if outbound { (1, 2) } else { (2, 1) };
            h[8] = 0x20;
            h[23] = s;
            h[24] = 0x20;
            h[39] = d;
            h
        } else {
            let mut h = vec![0u8; 20];
            h[0] = 0x45;
            h[2..4].copy_from_slice(&((20 + tcp_len) as u16).to_be_bytes());
            h[8] = 64;
            h[9] = PROTO_TCP;
            let (s, d) = if outbound { ([10, 0, 0, 1], [1, 2, 3, 4]) } else { ([1, 2, 3, 4], [10, 0, 0, 1]) };
            h[12..16].copy_from_slice(&s);
            h[16..20].copy_from_slice(&d);
            h
        };
        let tcp_at = b.len();
        let (sp, dp): (u16, u16) = if outbound { (50000, 443) } else { (443, 50000) };
        b.extend_from_slice(&sp.to_be_bytes());
        b.extend_from_slice(&dp.to_be_bytes());
        b.extend_from_slice(&seq.to_be_bytes());
        b.extend_from_slice(&ack.to_be_bytes());
        b.push((((TCP_MIN + options.len()) / 4) as u8) << 4);
        b.push(flags);
        b.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        b.extend_from_slice(options);
        b.extend_from_slice(payload);
        fix_checksums(&mut b, tcp_at);
        b
    }

    pub fn checksums_ok(b: &[u8]) -> bool {
        let t = Tcp::parse(b).unwrap();
        let mut copy = b.to_vec();
        fix_checksums(&mut copy, t.tcp_at);
        copy == b
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::*, *};

    #[test]
    fn known_ipv4_header_checksum() {
        // Worked example from RFC 1071-style references: result must be 0xb861.
        let mut h = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00,
            0xc7,
        ];
        let c = fold(sum(&h, 0));
        h[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(c, 0xb861);
    }

    #[test]
    fn parses_both_families() {
        for v6 in [false, true] {
            let b = build(v6, true, 7, 9, 0x18, &[1, 1, 1, 1], b"hello");
            let t = Tcp::parse(&b).unwrap();
            assert_eq!((t.seq, t.ack, t.src.1, t.dst.1), (7, 9, 50000, 443));
            assert_eq!(t.payload(&b), b"hello");
            assert!(checksums_ok(&b));
        }
    }

    #[test]
    fn rejects_truncated_input_without_panicking() {
        let b = build(false, true, 1, 1, 0x18, &[1, 1, 5, 2], b"x");
        for n in 0..b.len() {
            assert!(Tcp::parse(&b[..n]).is_none());
        }
    }
}
