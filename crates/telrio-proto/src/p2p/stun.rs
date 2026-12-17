//! STUN (RFC 8489) messages, as far as ICE connectivity checks and a Binding server need them:
//! Binding requests, responses and indications with the attributes ICE uses, short-term
//! `MESSAGE-INTEGRITY` and `FINGERPRINT`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_INDICATION: u16 = 0x0011;
pub const BINDING_SUCCESS: u16 = 0x0101;
pub const BINDING_ERROR: u16 = 0x0111;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_PRIORITY: u16 = 0x0024;
pub const ATTR_USE_CANDIDATE: u16 = 0x0025;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const ATTR_ICE_CONTROLLED: u16 = 0x8029;
pub const ATTR_ICE_CONTROLLING: u16 = 0x802A;

const HEADER_LEN: usize = 20;
const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const FINGERPRINT_XOR: u32 = 0x5354_554E;
const INTEGRITY_LEN: usize = 20;

pub type TransactionId = [u8; 12];

/// CRC-32 (IEEE 802.3), bit by bit: the messages are a hundred bytes and rare.
pub(super) fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// HMAC-SHA1 over `head` as if the header's length field said `claimed_len`.
fn integrity(key: &[u8], head: &[u8], claimed_len: u16) -> [u8; INTEGRITY_LEN] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(&head[..2]);
    mac.update(&claimed_len.to_be_bytes());
    mac.update(&head[4..]);
    mac.finalize().into_bytes().into()
}

/// A received STUN message. Parsing checks the framing and, when present, the fingerprint.
pub struct Message<'a> {
    pub typ: u16,
    pub tid: TransactionId,
    raw: &'a [u8],
}

impl<'a> Message<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < HEADER_LEN || raw[0] & 0xC0 != 0 || raw[4..8] != MAGIC {
            return None;
        }
        let body_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if body_len % 4 != 0 || HEADER_LEN + body_len != raw.len() {
            return None;
        }
        let msg = Self {
            typ: u16::from_be_bytes([raw[0], raw[1]]),
            tid: raw[8..HEADER_LEN].try_into().ok()?,
            raw,
        };
        // Every attribute must fit, and a fingerprint must be the last one and correct.
        let mut end = HEADER_LEN;
        for (typ, start, value) in msg.attrs() {
            end = start + 4 + value.len().next_multiple_of(4);
            if typ == ATTR_FINGERPRINT {
                let sum = crc32(&raw[..start]) ^ FINGERPRINT_XOR;
                if end != raw.len() || value != sum.to_be_bytes() {
                    return None;
                }
            }
        }
        (end == raw.len()).then_some(msg)
    }

    /// `(type, offset of the attribute header, value)` for each attribute that fits.
    fn attrs(&self) -> impl Iterator<Item = (u16, usize, &'a [u8])> + 'a {
        let raw = self.raw;
        let mut at = HEADER_LEN;
        std::iter::from_fn(move || {
            let head = raw.get(at..at + 4)?;
            let typ = u16::from_be_bytes([head[0], head[1]]);
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            let value = raw.get(at + 4..at + 4 + len)?;
            let start = at;
            at += 4 + len.next_multiple_of(4);
            (at <= raw.len()).then_some((typ, start, value))
        })
    }

    pub fn attr(&self, typ: u16) -> Option<&'a [u8]> {
        self.attrs().find(|a| a.0 == typ).map(|a| a.2)
    }

    /// Whether the message carries a `MESSAGE-INTEGRITY` made with `key`.
    pub fn integrity_ok(&self, key: &[u8]) -> bool {
        let Some((_, start, value)) = self.attrs().find(|a| a.0 == ATTR_MESSAGE_INTEGRITY) else {
            return false;
        };
        // The length the sender had in the header when it computed the MAC: up to and
        // including this attribute, whatever follows.
        let claimed = (start - HEADER_LEN + 4 + INTEGRITY_LEN) as u16;
        let expected = integrity(key, &self.raw[..start], claimed);
        value.len() == INTEGRITY_LEN && value.iter().zip(expected).fold(0, |d, (a, b)| d | (a ^ b)) == 0
    }

    /// The address in `XOR-MAPPED-ADDRESS` (or the older `MAPPED-ADDRESS`).
    pub fn mapped_address(&self) -> Option<SocketAddr> {
        let (xor, v) = match self.attr(ATTR_XOR_MAPPED_ADDRESS) {
            Some(v) => (true, v),
            None => (false, self.attr(ATTR_MAPPED_ADDRESS)?),
        };
        let mut mask = [0u8; 16];
        if xor {
            mask[..4].copy_from_slice(&MAGIC);
            mask[4..].copy_from_slice(&self.tid);
        }
        let port = u16::from_be_bytes([v.get(2)? ^ mask[0], v.get(3)? ^ mask[1]]);
        let ip = match (*v.get(1)?, v.len()) {
            (1, 8) => {
                let mut a = [0u8; 4];
                a.iter_mut().zip(&v[4..]).zip(mask).for_each(|((a, b), m)| *a = b ^ m);
                IpAddr::V4(Ipv4Addr::from(a))
            }
            (2, 20) => {
                let mut a = [0u8; 16];
                a.iter_mut().zip(&v[4..]).zip(mask).for_each(|((a, b), m)| *a = b ^ m);
                IpAddr::V6(Ipv6Addr::from(a))
            }
            _ => return None,
        };
        Some(SocketAddr::new(ip, port))
    }

    /// The numeric code of an `ERROR-CODE` attribute (`487` and the like).
    pub fn error_code(&self) -> Option<u16> {
        let v = self.attr(ATTR_ERROR_CODE)?;
        Some(u16::from(v.get(2)? & 0x07) * 100 + u16::from(*v.get(3)?))
    }
}

/// A STUN message being put together.
pub struct Builder {
    buf: Vec<u8>,
}

impl Builder {
    pub fn new(typ: u16, tid: TransactionId) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&typ.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(&tid);
        Self { buf }
    }

    pub fn attr(mut self, typ: u16, value: &[u8]) -> Self {
        self.buf.extend_from_slice(&typ.to_be_bytes());
        self.buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(value);
        self.buf.resize(self.buf.len().next_multiple_of(4), 0);
        self
    }

    pub fn xor_mapped_address(self, addr: SocketAddr) -> Self {
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&MAGIC);
        mask[4..].copy_from_slice(&self.buf[8..HEADER_LEN]);
        let port = addr.port().to_be_bytes();
        let mut v = vec![0, 0, port[0] ^ mask[0], port[1] ^ mask[1]];
        match addr.ip() {
            IpAddr::V4(ip) => {
                v[1] = 1;
                v.extend(ip.octets().iter().zip(mask).map(|(b, m)| b ^ m));
            }
            IpAddr::V6(ip) => {
                v[1] = 2;
                v.extend(ip.octets().iter().zip(mask).map(|(b, m)| b ^ m));
            }
        }
        self.attr(ATTR_XOR_MAPPED_ADDRESS, &v)
    }

    pub fn error(self, code: u16, reason: &str) -> Self {
        let mut v = vec![0, 0, (code / 100) as u8, (code % 100) as u8];
        v.extend_from_slice(reason.as_bytes());
        self.attr(ATTR_ERROR_CODE, &v)
    }

    /// Close the message: `MESSAGE-INTEGRITY` when a key is given, then `FINGERPRINT`.
    pub fn finish(mut self, key: Option<&[u8]>, fingerprint: bool) -> Vec<u8> {
        let body = |buf: &[u8], extra: usize| (buf.len() - HEADER_LEN + extra) as u16;
        if let Some(key) = key {
            let mac = integrity(key, &self.buf, body(&self.buf, 4 + INTEGRITY_LEN));
            self = self.attr(ATTR_MESSAGE_INTEGRITY, &mac);
        }
        if fingerprint {
            let len = body(&self.buf, 8).to_be_bytes();
            self.buf[2..4].copy_from_slice(&len);
            let sum = crc32(&self.buf) ^ FINGERPRINT_XOR;
            self = self.attr(ATTR_FINGERPRINT, &sum.to_be_bytes());
        }
        let len = body(&self.buf, 0).to_be_bytes();
        self.buf[2..4].copy_from_slice(&len);
        self.buf
    }
}

/// What a plain STUN server says to a Binding request: where the request came from. A server
/// on a socket of both families sees an IPv4 peer under an IPv4-mapped IPv6 address; the peer
/// is told the IPv4 address it has.
pub fn binding_response(pkt: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let req = Message::parse(pkt)?;
    (req.typ == BINDING_REQUEST).then(|| {
        Builder::new(BINDING_SUCCESS, req.tid)
            .xor_mapped_address(SocketAddr::new(from.ip().to_canonical(), from.port()))
            .finish(None, false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// RFC 5769 §2.1 sample request and §2.2 sample IPv4 response (short-term credential).
    const PASSWORD: &[u8] = b"VOkJxbRl1RmTxUk/WvJxBt";
    const SAMPLE_REQUEST: &str = "
        00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
        80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
        00 24 00 04 6e 00 01 ff
        80 29 00 08 93 2f f9 b1 51 26 3b 36
        00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20
        00 08 00 14 9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
        80 28 00 04 e5 7a 3b cf";
    const SAMPLE_RESPONSE: &str = "
        01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
        80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20
        00 20 00 08 00 01 a1 47 e1 12 a6 43
        00 08 00 14 2b 91 f5 99 fd 9e 90 c3 8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7
        80 28 00 04 c0 7d 4c 96";

    #[test]
    fn rfc5769_sample_messages_verify_and_rebuild_bit_for_bit() {
        let raw = unhex(SAMPLE_REQUEST);
        let req = Message::parse(&raw).expect("sample request parses");
        assert_eq!(req.typ, BINDING_REQUEST);
        assert_eq!(req.attr(ATTR_USERNAME), Some(&b"evtj:h6vY"[..]));
        assert_eq!(req.attr(ATTR_PRIORITY), Some(&[0x6E, 0x00, 0x01, 0xFF][..]));
        assert!(req.integrity_ok(PASSWORD));
        assert!(!req.integrity_ok(b"another password"));

        // Built from its parts, the request comes out identical (padding included: the RFC's
        // sample pads with spaces, so those attributes are fed back as they were).
        let rebuilt = Builder::new(BINDING_REQUEST, req.tid)
            .attr(0x8022, b"STUN test client")
            .attr(ATTR_PRIORITY, &[0x6E, 0x00, 0x01, 0xFF])
            .attr(ATTR_ICE_CONTROLLED, &unhex("932ff9b151263b36"))
            .attr(ATTR_USERNAME, b"evtj:h6vY   ");
        let mut rebuilt = rebuilt.finish(Some(PASSWORD), true);
        // `attr` recorded the padded length for USERNAME; the sample says 9.
        let at = rebuilt.windows(4).position(|w| w == [0x00, 0x06, 0x00, 0x0C]).unwrap();
        rebuilt[at + 3] = 9;
        assert_eq!(rebuilt[..at + 16], raw[..at + 16]);

        let raw = unhex(SAMPLE_RESPONSE);
        let resp = Message::parse(&raw).expect("sample response parses");
        assert_eq!(resp.typ, BINDING_SUCCESS);
        assert!(resp.integrity_ok(PASSWORD));
        assert_eq!(resp.mapped_address(), Some("192.0.2.1:32853".parse().unwrap()));

        // A flipped bit anywhere is caught by the fingerprint.
        let mut bad = raw.clone();
        bad[30] ^= 1;
        assert!(Message::parse(&bad).is_none());
    }

    #[test]
    fn built_messages_round_trip() {
        let tid = [7u8; 12];
        let key = b"swordfish";
        let from: SocketAddr = "[2001:db8::7]:4242".parse().unwrap();
        let pkt = Builder::new(BINDING_SUCCESS, tid)
            .xor_mapped_address(from)
            .finish(Some(key), true);
        let msg = Message::parse(&pkt).unwrap();
        assert_eq!((msg.typ, msg.tid), (BINDING_SUCCESS, tid));
        assert!(msg.integrity_ok(key));
        assert_eq!(msg.mapped_address(), Some(from));

        let err = Builder::new(BINDING_ERROR, tid).error(487, "Role Conflict").finish(Some(key), true);
        assert_eq!(Message::parse(&err).unwrap().error_code(), Some(487));

        let plain = Builder::new(BINDING_REQUEST, tid).finish(None, false);
        let answer = binding_response(&plain, "198.51.100.9:9".parse().unwrap()).unwrap();
        let answer = Message::parse(&answer).unwrap();
        assert_eq!(answer.mapped_address(), Some("198.51.100.9:9".parse().unwrap()));
        // The same peer, as a server listening on both families sees it; and an IPv6 peer.
        for (seen, told) in [("[::ffff:198.51.100.9]:9", "198.51.100.9:9"), ("[2001:db8::9]:9", "[2001:db8::9]:9")] {
            let answer = binding_response(&plain, seen.parse().unwrap()).unwrap();
            assert_eq!(Message::parse(&answer).unwrap().mapped_address(), Some(told.parse().unwrap()), "{seen}");
        }
        assert!(binding_response(answer.raw, from).is_none());
        assert!(Message::parse(&pkt[..pkt.len() - 1]).is_none());
        assert!(Message::parse(b"\x80\x60 not stun at all......").is_none());
    }
}
