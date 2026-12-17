//! SRTP with `AEAD_AES_128_GCM` (RFC 7714) for the media of one call direction: the RFC 3711
//! key derivation, AES-GCM itself (on top of the `aes` block cipher), the rollover counter
//! and a replay window.

use aes::cipher::{Array, KeyInit};
use aes::Aes128;

use crate::gcm::{encrypt_block, Gcm};
pub use crate::gcm::{KEY_LEN, TAG_LEN};

pub const SALT_LEN: usize = 12;
/// Fixed RTP header this transport sends: no CSRC list, no extension.
pub const RTP_HEADER_LEN: usize = 12;
const REPLAY_WINDOW: u64 = 64;

/// Parsed fields of an authenticated RFC 3550 RTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
}

/// RFC 3711 §4.3.1 key derivation (AES-CM PRF, derivation rate 0) with the 96-bit master salt
/// of the GCM profiles padded to 112 bits (RFC 7714 §11).
fn derive(master_key: &[u8; KEY_LEN], master_salt: &[u8; SALT_LEN], label: u8, out: &mut [u8]) {
    let cipher = Aes128::new(&Array::from(*master_key));
    let mut iv = [0u8; 16];
    iv[..SALT_LEN].copy_from_slice(master_salt);
    iv[7] ^= label;
    for (i, chunk) in out.chunks_mut(16).enumerate() {
        iv[14..].copy_from_slice(&(i as u16).to_be_bytes());
        let ks = encrypt_block(&cipher, iv);
        chunk.copy_from_slice(&ks[..chunk.len()]);
    }
}

/// One direction of an SRTP session (one SSRC).
pub struct Srtp {
    gcm: Gcm,
    salt: [u8; SALT_LEN],
    /// Rollover counter and highest sequence number seen (receiving) or sent last (sending).
    roc: u32,
    last_seq: u16,
    started: bool,
    /// Bit `n` set: the packet `n` below the highest index has been received.
    window: u64,
}

impl Srtp {
    /// `keying` is the master key followed by the master salt.
    pub fn new(keying: &[u8]) -> Option<Self> {
        let master_key: &[u8; KEY_LEN] = keying.get(..KEY_LEN)?.try_into().ok()?;
        let master_salt: &[u8; SALT_LEN] = keying.get(KEY_LEN..)?.try_into().ok()?;
        let mut key = [0u8; KEY_LEN];
        let mut salt = [0u8; SALT_LEN];
        derive(master_key, master_salt, 0x00, &mut key);
        derive(master_key, master_salt, 0x02, &mut salt);
        Some(Self {
            gcm: Gcm::new(&key),
            salt,
            roc: 0,
            last_seq: 0,
            started: false,
            window: 0,
        })
    }

    fn nonce(&self, ssrc: &[u8], roc: u32, seq: u16) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[2..6].copy_from_slice(ssrc);
        nonce[6..10].copy_from_slice(&roc.to_be_bytes());
        nonce[10..].copy_from_slice(&seq.to_be_bytes());
        nonce.iter_mut().zip(self.salt).for_each(|(n, s)| *n ^= s);
        nonce
    }

    /// Protect `packet` (an RTP packet with a plain 12-byte header) in place. Sequence numbers
    /// must be handed over in order.
    pub fn protect(&mut self, packet: &mut Vec<u8>) {
        debug_assert!(packet.len() >= RTP_HEADER_LEN);
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        if self.started && self.last_seq >= 0x8000 && seq < self.last_seq.wrapping_sub(0x8000) {
            self.roc = self.roc.wrapping_add(1);
        }
        (self.started, self.last_seq) = (true, seq);
        let nonce = self.nonce(&packet[8..12], self.roc, seq);
        let (header, payload) = packet.split_at_mut(RTP_HEADER_LEN);
        self.gcm.apply_keystream(&nonce, payload);
        let tag = self.gcm.tag(&nonce, header, payload);
        packet.extend_from_slice(&tag);
    }

    /// Authenticate and decrypt a received SRTP packet in place; returns the authenticated
    /// RFC 3550 `RtpHeader` and decrypted RTP payload. `None` for anything forged, damaged,
    /// replayed or too old.
    pub fn unprotect_rtp<'a>(&mut self, packet: &'a mut [u8]) -> Option<(RtpHeader, &'a [u8])> {
        if packet.len() < RTP_HEADER_LEN + TAG_LEN || packet[0] >> 6 != 2 {
            return None;
        }
        // The authenticated header runs past the CSRC list and any extension.
        let mut header_len = RTP_HEADER_LEN + 4 * usize::from(packet[0] & 0x0F);
        if packet[0] & 0x10 != 0 {
            let ext = packet.get(header_len + 2..header_len + 4)?;
            header_len += 4 + 4 * usize::from(u16::from_be_bytes([ext[0], ext[1]]));
        }
        let body_end = packet.len().checked_sub(TAG_LEN).filter(|&end| end >= header_len)?;
        let payload_type = packet[1] & 0x7F;
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let timestamp = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

        // RFC 3711 §3.3.1: the rollover counter this sequence number most likely belongs to.
        let roc = if !self.started {
            0
        } else if self.last_seq < 0x8000 {
            if seq > self.last_seq.wrapping_add(0x8000) {
                self.roc.wrapping_sub(1)
            } else {
                self.roc
            }
        } else if seq < self.last_seq.wrapping_sub(0x8000) {
            self.roc.wrapping_add(1)
        } else {
            self.roc
        };
        let index = (u64::from(roc) << 16) | u64::from(seq);
        let highest = (u64::from(self.roc) << 16) | u64::from(self.last_seq);
        if self.started && index <= highest {
            let behind = highest - index;
            if behind >= REPLAY_WINDOW || self.window & (1 << behind) != 0 {
                return None;
            }
        }

        let nonce = self.nonce(&packet[8..12], roc, seq);
        let (head, tag) = packet.split_at_mut(body_end);
        let (header, body) = head.split_at_mut(header_len);
        let expected = self.gcm.tag(&nonce, header, body);
        if tag.iter().zip(expected).fold(0, |d, (a, b)| d | (a ^ b)) != 0 {
            return None;
        }
        self.gcm.apply_keystream(&nonce, body);

        if !self.started || index > highest {
            let ahead = if self.started { index - highest } else { REPLAY_WINDOW };
            self.window = if ahead >= REPLAY_WINDOW { 1 } else { (self.window << ahead) | 1 };
            (self.started, self.roc, self.last_seq) = (true, roc, seq);
        } else {
            self.window |= 1 << (highest - index);
        }
        let hdr = RtpHeader {
            payload_type,
            seq,
            timestamp,
            ssrc,
        };
        Some((hdr, &packet[header_len..body_end]))
    }

    #[cfg(test)]
    pub fn unprotect<'a>(&mut self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        self.unprotect_rtp(packet).map(|(_, body)| body)
    }
}

/// A 12-byte RTP header: version 2, no padding, extension or CSRCs.
pub fn rtp_header(payload_type: u8, seq: u16, timestamp: u32, ssrc: u32) -> [u8; RTP_HEADER_LEN] {
    let mut h = [0u8; RTP_HEADER_LEN];
    h[0] = 0x80;
    h[1] = payload_type & 0x7F;
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[4..8].copy_from_slice(&timestamp.to_be_bytes());
    h[8..].copy_from_slice(&ssrc.to_be_bytes());
    h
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

    #[test]
    fn key_derivation_matches_rfc3711_appendix_b3() {
        // The RFC's master salt is 112 bits; its first 96 with a zero tail are what the GCM
        // profiles feed in, so the vectors apply when the salt's last two bytes are zero.
        let master_key: [u8; 16] = unhex("E1F97A0D3E018BE0D64FA32C06DE4139").try_into().unwrap();
        let cipher = Aes128::new(&Array::from(master_key));
        let full_salt = unhex("0EC675AD498AFEEBB6960B3AABE6");
        let mut iv = [0u8; 16];
        iv[..14].copy_from_slice(&full_salt);
        assert_eq!(encrypt_block(&cipher, iv).to_vec(), unhex("C61E7A93744F39EE10734AFE3FF7A087"));
        iv[7] ^= 0x02;
        assert_eq!(encrypt_block(&cipher, iv)[..14].to_vec(), unhex("30CBBC08863D8C85D49DB34A9AE1"));

        // And `derive` is that construction with the 96-bit salt.
        let salt: [u8; 12] = full_salt[..12].try_into().unwrap();
        let mut key = [0u8; 16];
        derive(&master_key, &salt, 0x00, &mut key);
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&salt);
        assert_eq!(key, encrypt_block(&cipher, iv));
    }

    #[test]
    fn packets_round_trip_across_rollover_and_replays_are_refused() {
        let keying: Vec<u8> = (1..=28).collect();
        let mut tx = Srtp::new(&keying).unwrap();
        let mut rx = Srtp::new(&keying).unwrap();
        assert!(Srtp::new(&keying[..27]).is_none());

        let mut send = |seq: u16, body: &[u8]| {
            let mut pkt = rtp_header(96, seq, u32::from(seq) * 320, 0x5445_4C52).to_vec();
            pkt.extend_from_slice(body);
            tx.protect(&mut pkt);
            assert_eq!(pkt.len(), RTP_HEADER_LEN + body.len() + TAG_LEN);
            assert_ne!(&pkt[RTP_HEADER_LEN..RTP_HEADER_LEN + body.len()], body);
            pkt
        };

        // In order, across the 16-bit sequence wrap.
        let mut held_back = Vec::new();
        for seq in [65533u16, 65534, 65535, 0, 1, 2] {
            let pkt = send(seq, b"voice frame");
            if seq == 65535 {
                held_back = pkt; // arrives late, after the wrap
                continue;
            }
            let mut wire = pkt.clone();
            assert_eq!(rx.unprotect(&mut wire), Some(&b"voice frame"[..]), "seq {seq}");
            let mut again = pkt;
            assert_eq!(rx.unprotect(&mut again), None, "replay of seq {seq}");
        }
        let mut late = held_back.clone();
        assert_eq!(rx.unprotect(&mut late), Some(&b"voice frame"[..]));
        assert_eq!(rx.unprotect(&mut held_back), None);

        // Tampering with header or body is caught.
        let mut pkt = send(3, b"another frame");
        pkt[5] ^= 0x01;
        assert_eq!(rx.unprotect(&mut pkt), None);
        let mut pkt = send(4, b"another frame");
        pkt[14] ^= 0x80;
        assert_eq!(rx.unprotect(&mut pkt), None);
        // A different key does not open it either.
        let mut other = Srtp::new(&[9u8; 28]).unwrap();
        assert_eq!(other.unprotect(&mut send(5, b"x")), None);
    }
}
