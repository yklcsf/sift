//! ClientHello inspection.

pub const RECORD_HEADER: usize = 5;
const HANDSHAKE: u8 = 0x16;
const CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// Not the start of a ClientHello.
    No,
    /// A ClientHello whose server name has not arrived yet.
    Partial,
    /// A complete ClientHello that carries no server name.
    NoName,
    /// Server name plus its byte range in the inspected stream.
    Name { host: String, at: usize },
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn int(&mut self, bytes: usize) -> Option<usize> {
        let v = self.b.get(self.at..self.at + bytes)?.iter().fold(0, |a, &x| a << 8 | x as usize);
        self.at += bytes;
        Some(v)
    }
    fn skip(&mut self, n: usize) {
        self.at += n;
    }
}

/// `b` is the start of the client's TCP stream, possibly cut short.
pub fn inspect(b: &[u8]) -> Hello {
    if b.len() < RECORD_HEADER + 1 || b[0] != HANDSHAKE || b[1] != 3 || b[RECORD_HEADER] != CLIENT_HELLO {
        return Hello::No;
    }
    let record_end = RECORD_HEADER + u16::from_be_bytes([b[3], b[4]]) as usize;
    let complete = b.len() >= record_end;
    match server_name(&b[..b.len().min(record_end)]) {
        Some(Some((host, at))) => Hello::Name { host, at },
        Some(None) => Hello::NoName,
        None if complete => Hello::NoName,
        None => Hello::Partial,
    }
}

/// `None` = ran out of bytes, `Some(None)` = parsed fully, no name present.
fn server_name(b: &[u8]) -> Option<Option<(String, usize)>> {
    let mut r = Reader { b, at: RECORD_HEADER + 4 + 2 + 32 };
    let session = r.int(1)?;
    r.skip(session);
    let ciphers = r.int(2)?;
    r.skip(ciphers);
    let compression = r.int(1)?;
    r.skip(compression);
    let extensions = r.int(2)?;
    let end = r.at + extensions;
    while r.at < end {
        let kind = r.int(2)? as u16;
        let len = r.int(2)?;
        if kind != EXT_SERVER_NAME {
            r.skip(len);
            continue;
        }
        r.skip(3); // list length, name type
        let n = r.int(2)?;
        let at = r.at;
        let raw = b.get(at..at + n)?;
        let name = std::str::from_utf8(raw).ok().filter(|s| !s.is_empty());
        return Some(name.map(|s| (s.to_ascii_lowercase(), at)));
    }
    Some(None)
}

#[cfg(test)]
pub mod testing {
    /// ClientHello with `padding` bytes of an unknown extension before the name.
    pub fn hello(host: Option<&str>, padding: usize) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x0a, 0x0a]);
        ext.extend_from_slice(&(padding as u16).to_be_bytes());
        ext.extend(std::iter::repeat_n(0xaa, padding));
        if let Some(h) = host {
            let n = h.len() as u16;
            ext.extend_from_slice(&[0, 0]);
            ext.extend_from_slice(&(n + 5).to_be_bytes());
            ext.extend_from_slice(&(n + 3).to_be_bytes());
            ext.push(0);
            ext.extend_from_slice(&n.to_be_bytes());
            ext.extend_from_slice(h.as_bytes());
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut out = vec![0x16, 3, 1];
        out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        out.push(1);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::hello, *};

    #[test]
    fn finds_name_and_position() {
        let h = hello(Some("Service.example"), 100);
        let Hello::Name { host, at } = inspect(&h) else { panic!() };
        assert_eq!(host, "service.example");
        assert_eq!(&h[at..at + 15], b"Service.example");
    }

    #[test]
    fn every_prefix_is_partial_or_final() {
        let h = hello(Some("a.example"), 40);
        for n in 6..h.len() {
            assert_eq!(inspect(&h[..n]), Hello::Partial, "prefix {n}");
        }
    }

    #[test]
    fn other_traffic_and_nameless_hello() {
        assert_eq!(inspect(b"GET / HTTP/1.1"), Hello::No);
        assert_eq!(inspect(&hello(None, 8)), Hello::NoName);
    }
}
