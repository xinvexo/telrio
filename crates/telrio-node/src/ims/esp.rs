//! RFC 4303 ESP in userspace: keyed SA state, in-place seal/open and anti-replay.
//!
//! Two users share one implementation:
//! - `OuterEsp`: SWu tunnel-mode Child SA carried in RFC 3948 UDP:4500.
//! - `InnerEsp`: 3GPP TS 33.203 `ipsec-3gpp` transport-mode SA sets between UE and P-CSCF.
//!
//! Packets live in a `PacketBuf` with headroom, so both layers encapsulate without copying
//! the payload or allocating; cipher key schedules and HMAC pads are computed once per SA.

use std::net::IpAddr;
use std::ops::Range;

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{Array, BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyInit};
use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::Sha256;

use crate::ims::crypto::ct_eq;
use crate::ims::ike_wire::{IkeChildKeys, IkeEspSuite, IKE_INTEG_SHA256_128};

pub const IPPROTO_IPIP: u8 = 4;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_IPV6: u8 = 41;
pub const IPPROTO_ESP: u8 = 50;

const REPLAY_WINDOW: u32 = 64;

/* ------------------------------------------------------------------ Packet buffer */

/// Owned packet with spare room in front (ESP headers) and behind (padding + ICV).
pub struct PacketBuf {
    data: Vec<u8>,
    off: usize,
}

impl PacketBuf {
    /// Room for two stacked ESP headers (`8` SPI/seq + `16` IV each).
    pub const HEADROOM: usize = 64;
    const TYPICAL_CAP: usize = Self::HEADROOM + 1600;

    pub fn new() -> Self {
        let mut data = Vec::with_capacity(Self::TYPICAL_CAP);
        data.resize(Self::HEADROOM, 0);
        Self {
            data,
            off: Self::HEADROOM,
        }
    }

    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut p = Self::new();
        p.data.extend_from_slice(bytes);
        p
    }

    pub fn reset(&mut self) {
        self.data.clear();
        self.data.resize(Self::HEADROOM, 0);
        self.off = Self::HEADROOM;
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.data.len() - self.off
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.data[self.off..]
    }

    #[inline]
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data[self.off..]
    }

    /// Set the packet length, zero-filling when it grows.
    pub fn resize(&mut self, len: usize) {
        self.data.resize(self.off + len, 0);
    }

    pub fn extend(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// Grow the packet by `n` bytes at the front, returning the new front bytes.
    fn push_front(&mut self, n: usize) -> &mut [u8] {
        assert!(self.off >= n, "PacketBuf headroom exhausted");
        self.off -= n;
        &mut self.data[self.off..self.off + n]
    }

    /// Drop `n` bytes from the front.
    pub fn pop_front(&mut self, n: usize) {
        self.off += n.min(self.len());
    }
}

impl Default for PacketBuf {
    fn default() -> Self {
        Self::new()
    }
}

/* ------------------------------------------------------------------ Security association */

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspInteg {
    HmacMd5_96,
    HmacSha1_96,
    HmacSha256_128,
}

enum Cipher {
    Null,
    Aes128(Aes128),
    Aes256(Aes256),
}

#[derive(Clone)]
enum Keyed {
    Md5(Hmac<Md5>),
    Sha1(Hmac<Sha1>),
    Sha256(Hmac<Sha256>),
}

/// One unidirectional ESP SA. Outbound use advances `seq`; inbound use maintains the replay window.
pub struct EspSa {
    pub spi: u32,
    cipher: Cipher,
    mac: Keyed,
    seq: u32,
    replay_top: u32,
    replay_map: u64,
    /// Inbound packets accepted, and how many of them came behind a later one.
    arrived: u32,
    late: u32,
}

impl EspSa {
    /// `enc_key`: empty for ESP-NULL, 16 or 32 bytes for AES-CBC.
    pub fn new(spi: u32, enc_key: &[u8], integ: EspInteg, auth_key: &[u8]) -> Result<Self, String> {
        let cipher = match enc_key.len() {
            0 => Cipher::Null,
            16 => Cipher::Aes128(Aes128::new_from_slice(enc_key).map_err(|e| e.to_string())?),
            32 => Cipher::Aes256(Aes256::new_from_slice(enc_key).map_err(|e| e.to_string())?),
            n => return Err(format!("unsupported ESP cipher key length {n}")),
        };
        let bad = |_| "invalid ESP integrity key".to_string();
        let mac = match integ {
            EspInteg::HmacMd5_96 => Keyed::Md5(Hmac::new_from_slice(auth_key).map_err(bad)?),
            EspInteg::HmacSha1_96 => Keyed::Sha1(Hmac::new_from_slice(auth_key).map_err(bad)?),
            EspInteg::HmacSha256_128 => Keyed::Sha256(Hmac::new_from_slice(auth_key).map_err(bad)?),
        };
        Ok(Self {
            spi,
            cipher,
            mac,
            seq: 0,
            replay_top: 0,
            replay_map: 0,
            arrived: 0,
            late: 0,
        })
    }

    #[inline]
    fn iv_len(&self) -> usize {
        match self.cipher {
            Cipher::Null => 0,
            _ => 16,
        }
    }

    #[inline]
    fn icv_len(&self) -> usize {
        match self.mac {
            Keyed::Md5(_) | Keyed::Sha1(_) => 12,
            Keyed::Sha256(_) => 16,
        }
    }

    fn icv(&self, data: &[u8], out: &mut [u8; 16]) -> usize {
        match &self.mac {
            Keyed::Md5(m) => {
                let mut m = m.clone();
                m.update(data);
                out[..12].copy_from_slice(&m.finalize().into_bytes()[..12]);
                12
            }
            Keyed::Sha1(m) => {
                let mut m = m.clone();
                m.update(data);
                out[..12].copy_from_slice(&m.finalize().into_bytes()[..12]);
                12
            }
            Keyed::Sha256(m) => {
                let mut m = m.clone();
                m.update(data);
                out[..16].copy_from_slice(&m.finalize().into_bytes()[..16]);
                16
            }
        }
    }

    /// Encapsulate in place. `pkt[prefix..]` is the payload to protect; the leading `prefix`
    /// bytes (an IP header in transport mode, nothing in tunnel mode) are kept in clear in
    /// front of the ESP header.
    pub fn seal(&mut self, pkt: &mut PacketBuf, prefix: usize, next_hdr: u8, iv_override: Option<[u8; 16]>) {
        let iv_len = self.iv_len();
        let hdr = 8 + iv_len;

        pkt.push_front(hdr);
        let b = pkt.bytes_mut();
        b.copy_within(hdr..hdr + prefix, 0);

        self.seq = self.seq.wrapping_add(1).max(1);
        b[prefix..prefix + 4].copy_from_slice(&self.spi.to_be_bytes());
        b[prefix + 4..prefix + 8].copy_from_slice(&self.seq.to_be_bytes());
        if iv_len > 0 {
            let iv = iv_override.unwrap_or_else(|| {
                let mut v = [0u8; 16];
                telrio_proto::random::fill(&mut v);
                v
            });
            b[prefix + 8..prefix + 24].copy_from_slice(&iv);
        }

        let body = prefix + hdr;
        let align = if iv_len > 0 { 16 } else { 4 };
        let rem = (pkt.len() - body + 2) % align;
        let pad = if rem == 0 { 0 } else { align - rem };
        let mut trailer = [0u8; 18];
        for (i, t) in trailer[..pad].iter_mut().enumerate() {
            *t = (i + 1) as u8;
        }
        trailer[pad] = pad as u8;
        trailer[pad + 1] = next_hdr;
        pkt.extend(&trailer[..pad + 2]);

        let b = pkt.bytes_mut();
        if iv_len > 0 {
            let (head, text) = b.split_at_mut(body);
            let iv = Array::try_from(&head[prefix + 8..prefix + 24]).expect("16-byte IV");
            let n = text.len();
            match &self.cipher {
                Cipher::Aes128(c) => {
                    let _ = cbc::Encryptor::<&Aes128>::inner_iv_init(c, &iv)
                        .encrypt_padded::<NoPadding>(text, n);
                }
                Cipher::Aes256(c) => {
                    let _ = cbc::Encryptor::<&Aes256>::inner_iv_init(c, &iv)
                        .encrypt_padded::<NoPadding>(text, n);
                }
                Cipher::Null => {}
            }
        }

        let mut icv = [0u8; 16];
        let n = self.icv(&pkt.bytes()[prefix..], &mut icv);
        pkt.extend(&icv[..n]);
    }

    /// Authenticate and decrypt `esp` (starting at the SPI) in place.
    /// Returns `(next_header, payload range within esp)`.
    pub fn open(&mut self, esp: &mut [u8]) -> Result<(u8, Range<usize>), &'static str> {
        let iv_len = self.iv_len();
        let icv_len = self.icv_len();
        let min_body = if iv_len > 0 { 16 } else { 4 };
        if esp.len() < 8 + iv_len + min_body + icv_len {
            return Err("ESP packet too short");
        }
        let seq = u32::from_be_bytes([esp[4], esp[5], esp[6], esp[7]]);
        if !self.replay_fresh(seq) {
            return Err("ESP replayed or stale sequence number");
        }

        let auth_end = esp.len() - icv_len;
        let mut calc = [0u8; 16];
        let n = self.icv(&esp[..auth_end], &mut calc);
        if !ct_eq(&esp[auth_end..], &calc[..n]) {
            return Err("ESP ICV authentication failed");
        }

        let body = 8 + iv_len;
        if iv_len > 0 {
            let (head, text) = esp[..auth_end].split_at_mut(body);
            if !text.len().is_multiple_of(16) {
                return Err("ESP ciphertext not block aligned");
            }
            let iv = Array::try_from(&head[8..24]).expect("16-byte IV");
            let ok = match &self.cipher {
                Cipher::Aes128(c) => cbc::Decryptor::<&Aes128>::inner_iv_init(c, &iv)
                    .decrypt_padded::<NoPadding>(text)
                    .is_ok(),
                Cipher::Aes256(c) => cbc::Decryptor::<&Aes256>::inner_iv_init(c, &iv)
                    .decrypt_padded::<NoPadding>(text)
                    .is_ok(),
                Cipher::Null => true,
            };
            if !ok {
                return Err("ESP decrypt failed");
            }
        }

        let next_hdr = esp[auth_end - 1];
        let pad = usize::from(esp[auth_end - 2]);
        if body + pad + 2 > auth_end {
            return Err("ESP invalid pad length");
        }
        self.replay_mark(seq);
        Ok((next_hdr, body..auth_end - 2 - pad))
    }

    fn replay_fresh(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.replay_top {
            return true;
        }
        let behind = self.replay_top - seq;
        behind < REPLAY_WINDOW && (self.replay_map & (1u64 << behind)) == 0
    }

    /// Inbound traffic so far, as `(arrived, missing, late)`: packets accepted, sequence
    /// numbers up to the highest seen that never came, and packets that came out of order.
    pub fn inbound(&self) -> (u32, u32, u32) {
        (self.arrived, self.replay_top.saturating_sub(self.arrived), self.late)
    }

    fn replay_mark(&mut self, seq: u32) {
        self.arrived = self.arrived.wrapping_add(1);
        if seq > self.replay_top {
            let ahead = seq - self.replay_top;
            self.replay_map = if ahead >= REPLAY_WINDOW {
                1
            } else {
                (self.replay_map << ahead) | 1
            };
            self.replay_top = seq;
        } else {
            self.late += 1;
            self.replay_map |= 1u64 << (self.replay_top - seq);
        }
    }
}

/// Compute RFC 1071 IPv4 header checksum over `hdr` (treating checksum bytes `[10..12]` as zero).
pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < hdr.len() {
        if i != 10 {
            sum += u32::from(u16::from_be_bytes([hdr[i], hdr[i + 1]]));
        }
        i += 2;
    }
    if i < hdr.len() {
        sum += u32::from(hdr[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/* ------------------------------------------------------------------ SWu outer tunnel-mode Child SA */

pub struct OuterEsp {
    out: EspSa,
    inn: EspSa,
    /// Previous inbound SA kept briefly after a rekey so in-flight packets still decrypt.
    old_in: Option<EspSa>,
}

fn child_sa_pair(local_spi: u32, suite: &IkeEspSuite, keys: &IkeChildKeys) -> Result<(EspSa, EspSa), String> {
    let integ = if suite.integ_id == IKE_INTEG_SHA256_128 {
        EspInteg::HmacSha256_128
    } else {
        EspInteg::HmacSha1_96
    };
    Ok((
        EspSa::new(suite.peer_spi, &keys.enc_out, integ, &keys.auth_out)?,
        EspSa::new(local_spi, &keys.enc_in, integ, &keys.auth_in)?,
    ))
}

impl OuterEsp {
    pub fn new(local_spi: u32, suite: &IkeEspSuite, keys: &IkeChildKeys) -> Result<Self, String> {
        let (out, inn) = child_sa_pair(local_spi, suite, keys)?;
        Ok(Self {
            out,
            inn,
            old_in: None,
        })
    }

    pub fn rekey(&mut self, local_spi: u32, suite: &IkeEspSuite, keys: &IkeChildKeys) -> Result<(), String> {
        let (out, inn) = child_sa_pair(local_spi, suite, keys)?;
        self.old_in = Some(std::mem::replace(&mut self.inn, inn));
        self.out = out;
        Ok(())
    }

    pub fn prune_old_in(&mut self) {
        self.old_in = None;
    }

    /// Cumulative inbound ESP tunnel packet counters `(arrived, missing, late)`.
    pub fn inbound(&self) -> (u32, u32, u32) {
        self.inn.inbound()
    }

    /// Wrap a whole inner IPv4/IPv6 packet; `pkt` becomes the ESP datagram for UDP:4500.
    pub fn seal(&mut self, pkt: &mut PacketBuf) {
        let next_hdr = if pkt.bytes().first().is_some_and(|b| b >> 4 == 6) {
            IPPROTO_IPV6
        } else {
            IPPROTO_IPIP
        };
        self.out.seal(pkt, 0, next_hdr, None);
    }

    /// Open an ESP datagram; on success `pkt` is the inner IP packet.
    pub fn open(&mut self, pkt: &mut PacketBuf) -> Result<(), &'static str> {
        let b = pkt.bytes_mut();
        if b.len() < 8 {
            return Err("outer ESP packet shorter than 8 bytes");
        }
        let spi = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let sa = if spi == self.inn.spi {
            &mut self.inn
        } else {
            match self.old_in.as_mut() {
                Some(old) if old.spi == spi => old,
                _ => return Err("unknown outer ESP SPI"),
            }
        };
        let (next_hdr, body) = sa.open(b)?;
        if next_hdr != IPPROTO_IPIP && next_hdr != IPPROTO_IPV6 {
            return Err("unexpected outer ESP next header");
        }
        let len = body.len();
        pkt.pop_front(body.start);
        pkt.resize(len);
        Ok(())
    }
}

/* ------------------------------------------------------------------ IMS inner transport-mode SA sets */

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ImsEalg {
    #[default]
    Null,
    AesCbc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ImsAlg {
    #[default]
    HmacSha1,
    HmacMd5,
}

/// One negotiated `ipsec-3gpp` SA set: four unidirectional SAs sharing CK/IK.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImsSaParams {
    pub spi_uc: u32,
    pub spi_us: u32,
    pub spi_pc: u32,
    pub spi_ps: u32,
    pub port_uc: u16,
    pub port_us: u16,
    pub port_pc: u16,
    pub port_ps: u16,
    pub ealg: ImsEalg,
    pub alg: ImsAlg,
}

impl ImsSaParams {
    /// The same SA set seen from the P-CSCF side.
    pub fn mirrored(&self) -> Self {
        Self {
            spi_uc: self.spi_ps,
            spi_us: self.spi_pc,
            spi_pc: self.spi_us,
            spi_ps: self.spi_uc,
            port_uc: self.port_ps,
            port_us: self.port_pc,
            port_pc: self.port_us,
            port_ps: self.port_uc,
            ealg: self.ealg,
            alg: self.alg,
        }
    }
}

/// Expand 16-byte USIM `CK` & `IK` to 3GPP TS 33.203 Annex I ESP cipher & integrity keys.
pub fn ims_expand_ck_ik(ck: &[u8; 16], ik: &[u8; 16], ealg: ImsEalg, alg: ImsAlg) -> (Vec<u8>, Vec<u8>) {
    let enc = match ealg {
        ImsEalg::AesCbc => ck.to_vec(),
        ImsEalg::Null => Vec::new(),
    };
    let auth = match alg {
        ImsAlg::HmacMd5 => ik.to_vec(),
        ImsAlg::HmacSha1 => {
            let mut k = vec![0u8; 20];
            k[..16].copy_from_slice(ik);
            k
        }
    };
    (enc, auth)
}

struct ImsSaSet {
    params: ImsSaParams,
    out_ps: EspSa,
    out_pc: EspSa,
    in_uc: EspSa,
    in_us: EspSa,
}

/// Transport-mode ESP between `local` and the P-CSCF. Holds every live SA set: during
/// re-authentication the new set is added before the old one is retired (TS 33.203 §7.4).
pub struct InnerEsp {
    local: IpAddr,
    peer: IpAddr,
    sets: Vec<ImsSaSet>,
}

impl InnerEsp {
    pub fn new(local: IpAddr, peer: IpAddr) -> Self {
        Self {
            local,
            peer,
            sets: Vec::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        !self.sets.is_empty()
    }

    /// Install a new SA set; it takes precedence for outbound traffic it matches.
    pub fn install(&mut self, params: ImsSaParams, ck: &[u8; 16], ik: &[u8; 16]) -> Result<(), String> {
        let integ = match params.alg {
            ImsAlg::HmacMd5 => EspInteg::HmacMd5_96,
            ImsAlg::HmacSha1 => EspInteg::HmacSha1_96,
        };
        let (enc, auth) = ims_expand_ck_ik(ck, ik, params.ealg, params.alg);
        let sa = |spi| EspSa::new(spi, &enc, integ, &auth);
        self.sets.push(ImsSaSet {
            params,
            out_ps: sa(params.spi_ps)?,
            out_pc: sa(params.spi_pc)?,
            in_uc: sa(params.spi_uc)?,
            in_us: sa(params.spi_us)?,
        });
        Ok(())
    }

    /// Drop every SA set except the most recently installed one.
    pub fn retire_older(&mut self) {
        let n = self.sets.len();
        if n > 1 {
            self.sets.drain(..n - 1);
        }
    }

    pub fn clear(&mut self) {
        self.sets.clear();
    }

    /// Locate `(ip_header_len, l4_protocol)` of an unfragmented packet `src -> dst`.
    fn l4_of(ip: &[u8], src: IpAddr, dst: IpAddr) -> Option<(usize, u8)> {
        match (ip.first()? >> 4, src, dst) {
            (4, IpAddr::V4(s), IpAddr::V4(d)) => {
                let ihl = usize::from(ip[0] & 0x0F) * 4;
                if ihl < 20 || ip.len() < ihl + 4 {
                    return None;
                }
                if (u16::from_be_bytes([ip[6], ip[7]]) & 0x3FFF) != 0 {
                    return None;
                }
                (ip[12..16] == s.octets() && ip[16..20] == d.octets()).then_some((ihl, ip[9]))
            }
            (6, IpAddr::V6(s), IpAddr::V6(d)) => {
                if ip.len() < 44 {
                    return None;
                }
                (ip[8..24] == s.octets() && ip[24..40] == d.octets()).then_some((40, ip[6]))
            }
            _ => None,
        }
    }

    fn patch_ip_header(ip: &mut [u8], hdr_len: usize, proto: u8) {
        let total = ip.len();
        if ip[0] >> 4 == 6 {
            ip[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
            ip[6] = proto;
        } else {
            ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            ip[9] = proto;
            let csum = ipv4_header_checksum(&ip[..hdr_len]);
            ip[10..12].copy_from_slice(&csum.to_be_bytes());
        }
    }

    /// Protect an outbound TCP/UDP packet in place when it matches a protected selector
    /// (`port_uc -> port_ps` or `port_us -> port_pc`). Returns whether it was wrapped.
    pub fn seal_outbound(&mut self, pkt: &mut PacketBuf) -> bool {
        self.seal_outbound_iv(pkt, None)
    }

    fn seal_outbound_iv(&mut self, pkt: &mut PacketBuf, iv: Option<[u8; 16]>) -> bool {
        let Some((hdr_len, proto)) = Self::l4_of(pkt.bytes(), self.local, self.peer) else {
            return false;
        };
        if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
            return false;
        }
        let b = pkt.bytes();
        let sport = u16::from_be_bytes([b[hdr_len], b[hdr_len + 1]]);
        let dport = u16::from_be_bytes([b[hdr_len + 2], b[hdr_len + 3]]);

        // Newest set first; a server-port reply falls back to the newest set sharing `port_us`.
        let pick = self
            .sets
            .iter()
            .rposition(|s| {
                (sport == s.params.port_uc && dport == s.params.port_ps)
                    || (sport == s.params.port_us && dport == s.params.port_pc)
            })
            .or_else(|| self.sets.iter().rposition(|s| sport == s.params.port_us));
        let Some(idx) = pick else {
            return false;
        };
        let set = &mut self.sets[idx];
        let sa = if sport == set.params.port_uc && dport == set.params.port_ps {
            &mut set.out_ps
        } else {
            &mut set.out_pc
        };
        sa.seal(pkt, hdr_len, proto, iv);
        Self::patch_ip_header(pkt.bytes_mut(), hdr_len, IPPROTO_ESP);
        true
    }

    /// Open an inbound `IPPROTO_ESP` packet from the P-CSCF; on success `pkt` is the plain IP packet.
    pub fn open_inbound(&mut self, pkt: &mut PacketBuf) -> Result<(), &'static str> {
        let Some((hdr_len, proto)) = Self::l4_of(pkt.bytes(), self.peer, self.local) else {
            return Err("inner ESP endpoint mismatch");
        };
        if proto != IPPROTO_ESP || pkt.len() < hdr_len + 12 {
            return Err("not an inner ESP packet");
        }
        let b = pkt.bytes_mut();
        let spi = u32::from_be_bytes([b[hdr_len], b[hdr_len + 1], b[hdr_len + 2], b[hdr_len + 3]]);
        let sa = self
            .sets
            .iter_mut()
            .rev()
            .find_map(|s| {
                if s.in_uc.spi == spi {
                    Some(&mut s.in_uc)
                } else if s.in_us.spi == spi {
                    Some(&mut s.in_us)
                } else {
                    None
                }
            })
            .ok_or("unknown inner IMS ESP SPI")?;

        let (next_hdr, body) = sa.open(&mut b[hdr_len..])?;
        b.copy_within(0..hdr_len, body.start);
        let len = hdr_len + body.len();
        pkt.pop_front(body.start);
        pkt.resize(len);
        Self::patch_ip_header(pkt.bytes_mut(), hdr_len, next_hdr);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::decode as hex_decode;
    use crate::ims::crypto::hmac_md5;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn kat_ts33203_ims_ck_ik_expansion() {
        let ck = [0x12u8; 16];
        let ik = [0x34u8; 16];
        let (enc, auth) = ims_expand_ck_ik(&ck, &ik, ImsEalg::AesCbc, ImsAlg::HmacSha1);
        assert_eq!(enc, ck);
        assert_eq!(auth.len(), 20);
        assert_eq!(&auth[..16], &ik);
        assert_eq!(&auth[16..20], &[0, 0, 0, 0]);

        let (enc_null, auth_md5) = ims_expand_ck_ik(&ck, &ik, ImsEalg::Null, ImsAlg::HmacMd5);
        assert!(enc_null.is_empty());
        assert_eq!(auth_md5, ik);
    }

    #[test]
    fn kat_rfc2202_hmac_md5_and_rfc4303_esp_wire_vectors() {
        let k1 = [0x0Bu8; 16];
        assert_eq!(
            hmac_md5(&k1, b"Hi There"),
            hex_decode("9294727a3638bb1c13f48ef8158bfc9d").unwrap().as_slice()
        );
        assert_eq!(
            hmac_md5(b"Jefe", b"what do ya want for nothing?"),
            hex_decode("750c783e6ab0b503eaa86e310a5db738").unwrap().as_slice()
        );

        // RFC 3602 Case #1 key=0x06a9214036b8a15b512e03d534120006, iv=0x3dafba429d9eb430b422da802c9fac41
        let enc_key = hex_decode("06a9214036b8a15b512e03d534120006").unwrap();
        let iv_vec = hex_decode("3dafba429d9eb430b422da802c9fac41").unwrap();
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_vec);
        let auth_key = [0x5Au8; 20];
        let payload = b"Single block msg";

        let mut tx = EspSa::new(0x1234_5678, &enc_key, EspInteg::HmacSha1_96, &auth_key).unwrap();
        let mut pkt = PacketBuf::from_slice(payload);
        tx.seal(&mut pkt, 0, IPPROTO_IPIP, Some(iv));
        let sealed = pkt.bytes().to_vec();

        assert_eq!(sealed.len(), 68);
        assert_eq!(&sealed[0..8], &[0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(
            &sealed[24..40],
            hex_decode("e353779c1079aeb82708942dbe77181a").unwrap().as_slice()
        );

        let mut rx = EspSa::new(0x1234_5678, &enc_key, EspInteg::HmacSha1_96, &auth_key).unwrap();
        let mut wire = sealed.clone();
        let (nh, body) = rx.open(&mut wire).expect("esp open");
        assert_eq!(nh, IPPROTO_IPIP);
        assert_eq!(&wire[body], payload);

        // The same datagram a second time is a replay.
        assert!(rx.open(&mut sealed.clone()).is_err());

        let mut fresh = EspSa::new(0x1234_5678, &enc_key, EspInteg::HmacSha1_96, &auth_key).unwrap();
        let mut tampered = sealed;
        tampered[25] ^= 0x01;
        assert!(fresh.open(&mut tampered).is_err());
    }

    #[test]
    fn replay_window_accepts_reordering_within_64_and_rejects_duplicates() {
        let mut tx = EspSa::new(7, &[], EspInteg::HmacSha1_96, &[1u8; 20]).unwrap();
        let mut rx = EspSa::new(7, &[], EspInteg::HmacSha1_96, &[1u8; 20]).unwrap();
        let mut wire: Vec<Vec<u8>> = (0..70)
            .map(|i| {
                let mut p = PacketBuf::from_slice(&[i as u8; 8]);
                tx.seal(&mut p, 0, IPPROTO_UDP, None);
                p.bytes().to_vec()
            })
            .collect();

        assert!(rx.open(&mut wire[2].clone()).is_ok()); // seq 3 first
        assert!(rx.open(&mut wire[0].clone()).is_ok()); // late seq 1 still inside the window
        assert!(rx.open(&mut wire[0].clone()).is_err()); // duplicate
        assert!(rx.open(&mut wire[69]).is_ok()); // seq 70 slides the window
        assert!(rx.open(&mut wire[1]).is_err()); // seq 2 is now older than the window
        assert!(rx.open(&mut wire[10]).is_ok()); // seq 11 is 59 behind: still accepted
    }

    fn udp_packet_v4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
        let total = (28 + body.len()) as u16;
        let mut p = vec![0x45, 0x00, (total >> 8) as u8, total as u8, 0x12, 0x34, 0x40, 0x00, 64, IPPROTO_UDP, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        let csum = ipv4_header_checksum(&p);
        p[10..12].copy_from_slice(&csum.to_be_bytes());
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(body);
        p
    }

    #[test]
    fn kat_ts33203_inner_transport_esp_ipv4_and_ipv6() {
        let params = ImsSaParams {
            spi_uc: 0x0011_2233,
            spi_us: 0x0011_2244,
            spi_pc: 0x00AA_BBCC,
            spi_ps: 0x00AA_BBDD,
            port_uc: 31000,
            port_us: 31001,
            port_pc: 5062,
            port_ps: 5064,
            ealg: ImsEalg::Null,
            alg: ImsAlg::HmacSha1,
        };
        let ck = [0x11u8; 16];
        let ik = [0x22u8; 16];

        // 1. IPv4 transport-mode ESP, UE -> P-CSCF and back
        let loc4 = IpAddr::V4(Ipv4Addr::new(10, 23, 45, 67));
        let rem4 = IpAddr::V4(Ipv4Addr::new(88, 82, 14, 1));
        let mut ue = InnerEsp::new(loc4, rem4);
        ue.install(params, &ck, &ik).unwrap();
        let mut pcscf = InnerEsp::new(rem4, loc4);
        pcscf.install(params.mirrored(), &ck, &ik).unwrap();

        let plain = udp_packet_v4([10, 23, 45, 67], [88, 82, 14, 1], 31000, 5064, b"REGISTER");
        let mut unprot = PacketBuf::from_slice(&udp_packet_v4([10, 23, 45, 67], [88, 82, 14, 1], 31000, 5060, b"REGISTER"));
        assert!(!ue.seal_outbound(&mut unprot));

        let mut pkt = PacketBuf::from_slice(&plain);
        assert!(ue.seal_outbound(&mut pkt));
        assert_eq!(pkt.bytes()[9], IPPROTO_ESP);
        assert_eq!(&pkt.bytes()[20..24], &0x00AA_BBDDu32.to_be_bytes());
        assert_eq!(ipv4_header_checksum(&pkt.bytes()[..20]).to_be_bytes(), pkt.bytes()[10..12]);
        pcscf.open_inbound(&mut pkt).unwrap();
        assert_eq!(pkt.bytes(), plain.as_slice());

        let reply = udp_packet_v4([88, 82, 14, 1], [10, 23, 45, 67], 5064, 31000, b"200 OK");
        let mut pkt = PacketBuf::from_slice(&reply);
        assert!(pcscf.seal_outbound(&mut pkt));
        assert_eq!(&pkt.bytes()[20..24], &0x0011_2233u32.to_be_bytes());
        ue.open_inbound(&mut pkt).unwrap();
        assert_eq!(pkt.bytes()[9], IPPROTO_UDP);
        assert_eq!(&pkt.bytes()[28..], b"200 OK");

        // 2. A re-authentication SA set coexists with the old one and wins for its own ports.
        let renewed = ImsSaParams {
            spi_uc: 0x0011_3333,
            spi_us: 0x0011_3344,
            spi_pc: 0x00AA_CCCC,
            spi_ps: 0x00AA_CCDD,
            port_uc: 31002,
            port_pc: 5066,
            ..params
        };
        ue.install(renewed, &[0x33; 16], &[0x44; 16]).unwrap();
        let mut old_flow = PacketBuf::from_slice(&plain);
        assert!(ue.seal_outbound(&mut old_flow));
        assert_eq!(&old_flow.bytes()[20..24], &0x00AA_BBDDu32.to_be_bytes());
        let mut new_flow = PacketBuf::from_slice(&udp_packet_v4([10, 23, 45, 67], [88, 82, 14, 1], 31002, 5064, b"REGISTER"));
        assert!(ue.seal_outbound(&mut new_flow));
        assert_eq!(&new_flow.bytes()[20..24], &0x00AA_CCDDu32.to_be_bytes());
        ue.retire_older();
        assert!(!ue.seal_outbound(&mut PacketBuf::from_slice(&plain)));

        // 3. IPv6 with AES-CBC
        let l6: Ipv6Addr = "2409:8900:1234::1".parse().unwrap();
        let r6: Ipv6Addr = "2409:8000:abcd::9".parse().unwrap();
        let aes = ImsSaParams {
            ealg: ImsEalg::AesCbc,
            ..params
        };
        let mut ue6 = InnerEsp::new(IpAddr::V6(l6), IpAddr::V6(r6));
        ue6.install(aes, &ck, &ik).unwrap();
        let mut pcscf6 = InnerEsp::new(IpAddr::V6(r6), IpAddr::V6(l6));
        pcscf6.install(aes.mirrored(), &ck, &ik).unwrap();

        let mut plain6 = vec![0x60, 0, 0, 0, 0, 16, IPPROTO_UDP, 64];
        plain6.extend_from_slice(&l6.octets());
        plain6.extend_from_slice(&r6.octets());
        plain6.extend_from_slice(&31000u16.to_be_bytes());
        plain6.extend_from_slice(&5064u16.to_be_bytes());
        plain6.extend_from_slice(&16u16.to_be_bytes());
        plain6.extend_from_slice(&[0, 0]);
        plain6.extend_from_slice(b"REGISTER");

        let mut pkt6 = PacketBuf::from_slice(&plain6);
        assert!(ue6.seal_outbound(&mut pkt6));
        assert_eq!(pkt6.bytes()[6], IPPROTO_ESP);
        assert_eq!(&pkt6.bytes()[40..44], &0x00AA_BBDDu32.to_be_bytes());
        assert_eq!(usize::from(u16::from_be_bytes([pkt6.bytes()[4], pkt6.bytes()[5]])), pkt6.len() - 40);
        pcscf6.open_inbound(&mut pkt6).unwrap();
        assert_eq!(pkt6.bytes(), plain6.as_slice());
    }

    #[test]
    fn outer_tunnel_roundtrip_and_rekey_grace() {
        let suite = IkeEspSuite {
            peer_spi: 0xAABB_CCDD,
            encr_id: 12,
            encr_bits: 256,
            integ_id: IKE_INTEG_SHA256_128,
            esn: 0,
        };
        let ue_keys = IkeChildKeys {
            enc_out: vec![1; 32],
            auth_out: vec![2; 32],
            enc_in: vec![3; 32],
            auth_in: vec![4; 32],
        };
        let gw_keys = IkeChildKeys {
            enc_out: vec![3; 32],
            auth_out: vec![4; 32],
            enc_in: vec![1; 32],
            auth_in: vec![2; 32],
        };
        let mut ue = OuterEsp::new(0x1111_2222, &suite, &ue_keys).unwrap();
        let gw_suite = IkeEspSuite {
            peer_spi: 0x1111_2222,
            ..suite
        };
        let mut gw = OuterEsp::new(0xAABB_CCDD, &gw_suite, &gw_keys).unwrap();

        let inner = udp_packet_v4([10, 0, 0, 2], [10, 0, 0, 1], 5060, 5060, b"hello");
        let mut pkt = PacketBuf::from_slice(&inner);
        ue.seal(&mut pkt);
        assert_eq!(&pkt.bytes()[..4], &0xAABB_CCDDu32.to_be_bytes());
        gw.open(&mut pkt).unwrap();
        assert_eq!(pkt.bytes(), inner.as_slice());

        // After the UE rekeys, a packet sealed by the gateway under the old SA still opens.
        let mut late = PacketBuf::from_slice(&inner);
        gw.seal(&mut late);
        let new_suite = IkeEspSuite {
            peer_spi: 0xAABB_0001,
            ..suite
        };
        ue.rekey(0x1111_0001, &new_suite, &ue_keys).unwrap();
        ue.open(&mut late).unwrap();
        ue.prune_old_in();
        let mut stale = PacketBuf::from_slice(&inner);
        gw.seal(&mut stale);
        assert!(ue.open(&mut stale).is_err());
    }
}
