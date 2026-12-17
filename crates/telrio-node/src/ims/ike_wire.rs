//! Pure-Rust RFC 7296 / RFC 7383 / 3GPP TS 24.302 IKEv2 wire framing, proposal codec,
//! `prf+` key derivation, `SK` / `SKF` encryption & decryption, and EAP / X.509 `AUTH` verification.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ims::dh::{IKE_DH_MODP_1024, IKE_DH_MODP_2048};
use crate::ims::crypto::{
    aes_cbc_decrypt, aes_cbc_encrypt, ct_eq, hmac_sha1, hmac_sha256, sha1_digest,
};
use crate::ims::x509::{verify_ike_auth_signature, verify_x509_chain};

pub const IKE_HDR_LEN: usize = 28;
pub const IKE_VERSION_2_0: u8 = 0x20;

pub const IKE_EXCH_SA_INIT: u8 = 34;
pub const IKE_EXCH_AUTH: u8 = 35;
pub const IKE_EXCH_CREATE_CHILD_SA: u8 = 36;
pub const IKE_EXCH_INFORMATIONAL: u8 = 37;

pub const IKE_FLAG_INITIATOR: u8 = 0x08;
pub const IKE_FLAG_RESPONSE: u8 = 0x20;

pub const IKE_PL_NONE: u8 = 0;
pub const IKE_PL_SA: u8 = 33;
pub const IKE_PL_KE: u8 = 34;
pub const IKE_PL_IDI: u8 = 35;
pub const IKE_PL_IDR: u8 = 36;
pub const IKE_PL_CERT: u8 = 37;
pub const IKE_PL_AUTH: u8 = 39;
pub const IKE_PL_NONCE: u8 = 40;
pub const IKE_PL_NOTIFY: u8 = 41;
pub const IKE_PL_DELETE: u8 = 42;
pub const IKE_PL_TSI: u8 = 44;
pub const IKE_PL_TSR: u8 = 45;
pub const IKE_PL_SK: u8 = 46;
pub const IKE_PL_CP: u8 = 47;
pub const IKE_PL_EAP: u8 = 48;
pub const IKE_PL_SKF: u8 = 53;

pub const IKE_PROTO_IKE: u8 = 1;
pub const IKE_PROTO_ESP: u8 = 3;

pub const IKE_XFORM_ENCR: u8 = 1;
pub const IKE_XFORM_PRF: u8 = 2;
pub const IKE_XFORM_INTEG: u8 = 3;
pub const IKE_XFORM_DH: u8 = 4;
pub const IKE_XFORM_ESN: u8 = 5;

pub const IKE_ENCR_AES_CBC: u16 = 12;
pub const IKE_PRF_HMAC_SHA1: u16 = 2;
pub const IKE_PRF_HMAC_SHA256: u16 = 5;
pub const IKE_INTEG_SHA1_96: u16 = 2;
pub const IKE_INTEG_SHA256_128: u16 = 12;
pub const IKE_ATTR_KEY_LEN: u16 = 14;

pub const IKE_NOTIFY_NO_PROPOSAL_CHOSEN: u16 = 14;
pub const IKE_NOTIFY_INVALID_KE_PAYLOAD: u16 = 17;
pub const IKE_NOTIFY_AUTHENTICATION_FAILED: u16 = 24;
pub const IKE_NOTIFY_NO_ADDITIONAL_SAS: u16 = 35;
pub const IKE_NOTIFY_TEMPORARY_FAILURE: u16 = 43;
pub const IKE_NOTIFY_CHILD_SA_NOT_FOUND: u16 = 44;
pub const IKE_NOTIFY_INITIAL_CONTACT: u16 = 16384;
pub const IKE_NOTIFY_NAT_DETECTION_SRC: u16 = 16388;
pub const IKE_NOTIFY_NAT_DETECTION_DST: u16 = 16389;
pub const IKE_NOTIFY_COOKIE: u16 = 16390;
pub const IKE_NOTIFY_REKEY_SA: u16 = 16393;
pub const IKE_NOTIFY_MOBIKE_SUPPORTED: u16 = 16396;
pub const IKE_NOTIFY_UPDATE_SA_ADDRESSES: u16 = 16400;
pub const IKE_NOTIFY_COOKIE2: u16 = 16401;
pub const IKE_NOTIFY_EAP_ONLY_AUTH: u16 = 16417;
pub const IKE_NOTIFY_FRAGMENTATION_SUPP: u16 = 16430;
pub const IKE_NOTIFY_DEVICE_IDENTITY: u16 = 41101;

pub const IKE_CP_REQUEST: u8 = 1;
pub const IKE_CP_REPLY: u8 = 2;
pub const IKE_CP_INTERNAL_IP4_ADDRESS: u16 = 1;
pub const IKE_CP_INTERNAL_IP4_DNS: u16 = 3;
pub const IKE_CP_APPLICATION_VERSION: u16 = 7;
pub const IKE_CP_INTERNAL_IP6_ADDRESS: u16 = 8;
pub const IKE_CP_INTERNAL_IP6_DNS: u16 = 10;
pub const IKE_CP_PCSCF_IP4_ADDRESS: u16 = 20;
pub const IKE_CP_PCSCF_IP6_ADDRESS: u16 = 21;

#[derive(Clone, Copy, Debug, Default)]
pub struct IkeHdr {
    pub spi_i: [u8; 8],
    pub spi_r: [u8; 8],
    pub next_payload: u8,
    pub version: u8,
    pub exchange: u8,
    pub flags: u8,
    pub msg_id: u32,
    pub length: u32,
}

impl IkeHdr {
    pub fn write_into(&self, out: &mut [u8; IKE_HDR_LEN]) {
        out[0..8].copy_from_slice(&self.spi_i);
        out[8..16].copy_from_slice(&self.spi_r);
        out[16] = self.next_payload;
        out[17] = self.version;
        out[18] = self.exchange;
        out[19] = self.flags;
        out[20..24].copy_from_slice(&self.msg_id.to_be_bytes());
        out[24..28].copy_from_slice(&self.length.to_be_bytes());
    }

    pub fn parse(pkt: &[u8]) -> Result<Self, String> {
        if pkt.len() < IKE_HDR_LEN {
            return Err("truncated IKE header".into());
        }
        let version = pkt[17];
        if version >> 4 != 2 {
            return Err(format!("unsupported IKE major version {}", version >> 4));
        }
        let length = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
        if (length as usize) < IKE_HDR_LEN || (length as usize) > pkt.len() {
            return Err("invalid IKE packet length".into());
        }
        let mut spi_i = [0u8; 8];
        let mut spi_r = [0u8; 8];
        spi_i.copy_from_slice(&pkt[0..8]);
        spi_r.copy_from_slice(&pkt[8..16]);
        Ok(Self {
            spi_i,
            spi_r,
            next_payload: pkt[16],
            version,
            exchange: pkt[18],
            flags: pkt[19],
            msg_id: u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]),
            length,
        })
    }
}

#[derive(Clone, Debug)]
pub struct IkePayload {
    pub pl_type: u8,
    pub critical: bool,
    pub body: Vec<u8>,
}

impl IkePayload {
    pub fn new(pl_type: u8, body: Vec<u8>) -> Self {
        Self {
            pl_type,
            critical: false,
            body,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IkeSuite {
    pub encr_id: u16,
    pub encr_bits: u16,
    pub prf_id: u16,
    pub integ_id: u16,
    pub dh_id: u16,
}

impl IkeSuite {
    pub fn icv_len(self) -> Result<usize, String> {
        match self.integ_id {
            IKE_INTEG_SHA1_96 => Ok(12),
            IKE_INTEG_SHA256_128 => Ok(16),
            other => Err(format!("unsupported IKE integrity {other}")),
        }
    }

    pub fn prf_len(self) -> Result<usize, String> {
        match self.prf_id {
            IKE_PRF_HMAC_SHA1 => Ok(20),
            IKE_PRF_HMAC_SHA256 => Ok(32),
            other => Err(format!("unsupported IKE PRF {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IkeEspSuite {
    pub peer_spi: u32,
    pub encr_id: u16,
    pub encr_bits: u16,
    pub integ_id: u16,
    pub esn: u16,
}

#[derive(Clone, Debug, Default)]
pub struct IkeNetCfg {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<(Ipv6Addr, u8)>,
    pub dns4: Vec<Ipv4Addr>,
    pub dns6: Vec<Ipv6Addr>,
    pub pcscf4: Vec<Ipv4Addr>,
    pub pcscf6: Vec<Ipv6Addr>,
}

#[derive(Clone, Debug)]
pub struct IkeKeys {
    pub sk_d: Vec<u8>,
    pub sk_ai: Vec<u8>,
    pub sk_ar: Vec<u8>,
    pub sk_ei: Vec<u8>,
    pub sk_er: Vec<u8>,
    pub sk_pi: Vec<u8>,
    pub sk_pr: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct IkeChildKeys {
    pub enc_out: Vec<u8>,
    pub auth_out: Vec<u8>,
    pub enc_in: Vec<u8>,
    pub auth_in: Vec<u8>,
}

pub fn ike_marshal_payloads(items: &[IkePayload]) -> (u8, Vec<u8>) {
    if items.is_empty() {
        return (IKE_PL_NONE, Vec::new());
    }
    let total: usize = items.iter().map(|p| 4 + p.body.len()).sum();
    let mut out = Vec::with_capacity(total);
    for (i, item) in items.iter().enumerate() {
        let next = if i + 1 < items.len() {
            items[i + 1].pl_type
        } else {
            IKE_PL_NONE
        };
        out.push(next);
        out.push(if item.critical { 0x80 } else { 0x00 });
        out.extend_from_slice(&((4 + item.body.len()) as u16).to_be_bytes());
        out.extend_from_slice(&item.body);
    }
    (items[0].pl_type, out)
}

pub fn ike_parse_payloads(mut cur_type: u8, mut rem: &[u8]) -> Result<Vec<IkePayload>, String> {
    let mut out = Vec::new();
    while cur_type != IKE_PL_NONE {
        if out.len() >= 64 {
            return Err("malformed IKE payload chain".into());
        }
        if rem.len() < 4 {
            return Err("truncated IKE payload".into());
        }
        let next_type = rem[0];
        let critical = (rem[1] & 0x80) != 0;
        let len = usize::from(u16::from_be_bytes([rem[2], rem[3]]));
        if len < 4 || len > rem.len() {
            return Err("truncated IKE payload".into());
        }
        let known = matches!(
            cur_type,
            IKE_PL_SA
                | IKE_PL_KE
                | IKE_PL_IDI
                | IKE_PL_IDR
                | IKE_PL_CERT
                | IKE_PL_AUTH
                | IKE_PL_NONCE
                | IKE_PL_NOTIFY
                | IKE_PL_DELETE
                | IKE_PL_TSI
                | IKE_PL_TSR
                | IKE_PL_SK
                | IKE_PL_CP
                | IKE_PL_EAP
                | IKE_PL_SKF
                | 38 // CERTREQ
                | 43 // VENDOR
        );
        if critical && !known {
            return Err(format!("unsupported critical IKE payload {cur_type}"));
        }
        out.push(IkePayload {
            pl_type: cur_type,
            critical,
            body: rem[4..len].to_vec(),
        });
        cur_type = next_type;
        rem = &rem[len..];
    }
    Ok(out)
}

pub fn ike_find_one_payload(list: &[IkePayload], pl_type: u8) -> Option<&IkePayload> {
    let mut found = None;
    for item in list {
        if item.pl_type == pl_type {
            if found.is_some() {
                return None;
            }
            found = Some(item);
        }
    }
    found
}

/* ------------------------------------------------------------------ SA Proposals, Notifies, CP & TS */

fn push_xform(out: &mut Vec<u8>, last: bool, xtype: u8, id: u16, key_bits: u16) {
    let tlen: u16 = if key_bits > 0 { 12 } else { 8 };
    out.push(if last { 0 } else { 3 });
    out.push(0);
    out.extend_from_slice(&tlen.to_be_bytes());
    out.push(xtype);
    out.push(0);
    out.extend_from_slice(&id.to_be_bytes());
    if key_bits > 0 {
        out.extend_from_slice(&(0x8000u16 | IKE_ATTR_KEY_LEN).to_be_bytes());
        out.extend_from_slice(&key_bits.to_be_bytes());
    }
}

fn push_proposal(out: &mut Vec<u8>, last: bool, prop_num: u8, proto: u8, spi: &[u8], xforms: &[(u8, u16, u16)]) {
    let mut xbuf = Vec::with_capacity(xforms.len() * 12);
    for (i, &(xt, id, kb)) in xforms.iter().enumerate() {
        push_xform(&mut xbuf, i + 1 == xforms.len(), xt, id, kb);
    }
    let plen = (8 + spi.len() + xbuf.len()) as u16;
    out.push(if last { 0 } else { 2 });
    out.push(0);
    out.extend_from_slice(&plen.to_be_bytes());
    out.push(prop_num);
    out.push(proto);
    out.push(spi.len() as u8);
    out.push(xforms.len() as u8);
    out.extend_from_slice(spi);
    out.extend_from_slice(&xbuf);
}

pub fn ike_build_sa_ike_offer(dh_group: u16, legacy_first: bool, rekey_spi: Option<&[u8; 8]>) -> Vec<u8> {
    let spi: &[u8] = rekey_spi.map(|s| s.as_slice()).unwrap_or(&[]);
    let modern_256 = [
        (IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 256),
        (IKE_XFORM_PRF, IKE_PRF_HMAC_SHA256, 0),
        (IKE_XFORM_INTEG, IKE_INTEG_SHA256_128, 0),
        (IKE_XFORM_DH, dh_group, 0),
    ];
    let modern_128 = [
        (IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 128),
        (IKE_XFORM_PRF, IKE_PRF_HMAC_SHA256, 0),
        (IKE_XFORM_INTEG, IKE_INTEG_SHA256_128, 0),
        (IKE_XFORM_DH, dh_group, 0),
    ];
    let sha1_256 = [
        (IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 256),
        (IKE_XFORM_PRF, IKE_PRF_HMAC_SHA1, 0),
        (IKE_XFORM_INTEG, IKE_INTEG_SHA1_96, 0),
        (IKE_XFORM_DH, dh_group, 0),
    ];
    let sha1_128 = [
        (IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 128),
        (IKE_XFORM_PRF, IKE_PRF_HMAC_SHA1, 0),
        (IKE_XFORM_INTEG, IKE_INTEG_SHA1_96, 0),
        (IKE_XFORM_DH, dh_group, 0),
    ];

    let mut out = Vec::with_capacity(220);
    let list = if legacy_first {
        [&sha1_128, &sha1_256, &modern_128, &modern_256]
    } else {
        [&modern_256, &modern_128, &sha1_256, &sha1_128]
    };
    for (idx, xf) in list.iter().enumerate() {
        push_proposal(&mut out, idx + 1 == list.len(), (idx + 1) as u8, IKE_PROTO_IKE, spi, *xf);
    }
    out
}

pub fn ike_build_sa_ike_single(prop_num: u8, new_spi: &[u8; 8], suite: &IkeSuite) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let xf = [
        (IKE_XFORM_ENCR, suite.encr_id, suite.encr_bits),
        (IKE_XFORM_PRF, suite.prf_id, 0),
        (IKE_XFORM_INTEG, suite.integ_id, 0),
        (IKE_XFORM_DH, suite.dh_id, 0),
    ];
    push_proposal(&mut out, true, prop_num, IKE_PROTO_IKE, new_spi, &xf);
    out
}

pub fn ike_build_sa_esp_offer(local_spi: u32, legacy_first: bool, pfs_dh: u16) -> Vec<u8> {
    let spi = local_spi.to_be_bytes();
    let mk = |bits: u16, integ: u16| -> Vec<(u8, u16, u16)> {
        let mut v = vec![
            (IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, bits),
            (IKE_XFORM_INTEG, integ, 0),
        ];
        if pfs_dh != 0 {
            v.push((IKE_XFORM_DH, pfs_dh, 0));
        }
        v.push((IKE_XFORM_ESN, 0, 0));
        v
    };
    let p_256_sha2 = mk(256, IKE_INTEG_SHA256_128);
    let p_128_sha2 = mk(128, IKE_INTEG_SHA256_128);
    let p_256_sha1 = mk(256, IKE_INTEG_SHA1_96);
    let p_128_sha1 = mk(128, IKE_INTEG_SHA1_96);

    let list = if legacy_first {
        [&p_128_sha1, &p_256_sha1, &p_128_sha2, &p_256_sha2]
    } else {
        [&p_256_sha2, &p_128_sha2, &p_256_sha1, &p_128_sha1]
    };
    let mut out = Vec::with_capacity(200);
    for (idx, xf) in list.iter().enumerate() {
        push_proposal(&mut out, idx + 1 == list.len(), (idx + 1) as u8, IKE_PROTO_ESP, &spi, xf);
    }
    out
}

pub fn ike_build_sa_esp_single(prop_num: u8, local_spi: u32, suite: &IkeEspSuite, pfs_dh: u16) -> Vec<u8> {
    let mut xf = vec![
        (IKE_XFORM_ENCR, suite.encr_id, suite.encr_bits),
        (IKE_XFORM_INTEG, suite.integ_id, 0),
    ];
    if pfs_dh != 0 {
        xf.push((IKE_XFORM_DH, pfs_dh, 0));
    }
    xf.push((IKE_XFORM_ESN, suite.esn, 0));
    let mut out = Vec::with_capacity(64);
    push_proposal(&mut out, true, prop_num, IKE_PROTO_ESP, &local_spi.to_be_bytes(), &xf);
    out
}

struct ParsedProposal<'a> {
    prop_num: u8,
    proto: u8,
    spi: &'a [u8],
    xforms: Vec<(u8, u16, u16)>,
}

fn parse_sa_proposals(sa_body: &[u8]) -> Result<Vec<ParsedProposal<'_>>, String> {
    let bad = || "invalid SA proposal".to_string();
    let mut out = Vec::new();
    let mut rem = sa_body;
    while !rem.is_empty() {
        if rem.len() < 8 {
            return Err(bad());
        }
        let last = rem[0];
        let plen = usize::from(u16::from_be_bytes([rem[2], rem[3]]));
        let spi_len = usize::from(rem[6]);
        let n_xforms = usize::from(rem[7]);
        if plen < 8 + spi_len || plen > rem.len() {
            return Err(bad());
        }
        let mut xrem = &rem[8 + spi_len..plen];
        let mut xforms = Vec::with_capacity(n_xforms);
        for _ in 0..n_xforms {
            if xrem.len() < 8 {
                return Err(bad());
            }
            let xlen = usize::from(u16::from_be_bytes([xrem[2], xrem[3]]));
            if xlen < 8 || xlen > xrem.len() {
                return Err(bad());
            }
            let mut key_bits = 0u16;
            let mut arem = &xrem[8..xlen];
            while arem.len() >= 4 {
                let af_type = u16::from_be_bytes([arem[0], arem[1]]);
                let val_or_len = u16::from_be_bytes([arem[2], arem[3]]);
                if (af_type & 0x8000) != 0 {
                    if (af_type & 0x7FFF) == IKE_ATTR_KEY_LEN {
                        key_bits = val_or_len;
                    }
                    arem = &arem[4..];
                } else {
                    let alen = usize::from(val_or_len);
                    if arem.len() < 4 + alen {
                        break;
                    }
                    arem = &arem[4 + alen..];
                }
            }
            xforms.push((xrem[4], u16::from_be_bytes([xrem[6], xrem[7]]), key_bits));
            xrem = &xrem[xlen..];
        }
        out.push(ParsedProposal {
            prop_num: rem[4],
            proto: rem[5],
            spi: &rem[8..8 + spi_len],
            xforms,
        });
        rem = &rem[plen..];
        if last == 0 {
            break;
        }
    }
    Ok(out)
}

pub fn ike_parse_selected_ike_sa(sa_body: &[u8]) -> Result<(Option<[u8; 8]>, IkeSuite), String> {
    let props = parse_sa_proposals(sa_body)?;
    if props.len() != 1 || props[0].proto != IKE_PROTO_IKE {
        return Err("responder did not select a single IKE proposal".into());
    }
    let p = &props[0];
    let peer_spi = if p.spi.len() == 8 {
        let mut s = [0u8; 8];
        s.copy_from_slice(p.spi);
        Some(s)
    } else if p.spi.is_empty() {
        None
    } else {
        return Err("invalid IKE SPI size".into());
    };
    let mut suite = IkeSuite {
        encr_id: 0,
        encr_bits: 0,
        prf_id: 0,
        integ_id: 0,
        dh_id: 0,
    };
    for &(xt, xid, kb) in &p.xforms {
        match xt {
            IKE_XFORM_ENCR => {
                suite.encr_id = xid;
                suite.encr_bits = kb;
            }
            IKE_XFORM_PRF => suite.prf_id = xid,
            IKE_XFORM_INTEG => suite.integ_id = xid,
            IKE_XFORM_DH => suite.dh_id = xid,
            _ => {}
        }
    }
    if suite.encr_id != IKE_ENCR_AES_CBC || (suite.encr_bits != 128 && suite.encr_bits != 256) {
        return Err("unsupported selected IKE cipher".into());
    }
    let _ = suite.prf_len()?;
    let _ = suite.icv_len()?;
    if suite.dh_id != IKE_DH_MODP_1024 && suite.dh_id != IKE_DH_MODP_2048 {
        return Err(format!("unsupported selected DH group {}", suite.dh_id));
    }
    Ok((peer_spi, suite))
}

pub fn ike_parse_selected_esp_sa(sa_body: &[u8]) -> Result<(IkeEspSuite, u16), String> {
    let props = parse_sa_proposals(sa_body)?;
    if props.len() != 1 || props[0].proto != IKE_PROTO_ESP || props[0].spi.len() != 4 {
        return Err("responder did not select a single ESP proposal".into());
    }
    let p = &props[0];
    let peer_spi = u32::from_be_bytes([p.spi[0], p.spi[1], p.spi[2], p.spi[3]]);
    let mut suite = IkeEspSuite {
        peer_spi,
        encr_id: 0,
        encr_bits: 0,
        integ_id: 0,
        esn: 0,
    };
    let mut pfs_dh = 0u16;
    for &(xt, xid, kb) in &p.xforms {
        match xt {
            IKE_XFORM_ENCR => {
                suite.encr_id = xid;
                suite.encr_bits = kb;
            }
            IKE_XFORM_INTEG => suite.integ_id = xid,
            IKE_XFORM_DH => pfs_dh = xid,
            IKE_XFORM_ESN => suite.esn = xid,
            _ => {}
        }
    }
    if suite.encr_id != IKE_ENCR_AES_CBC
        || (suite.encr_bits != 128 && suite.encr_bits != 256)
        || (suite.integ_id != IKE_INTEG_SHA1_96 && suite.integ_id != IKE_INTEG_SHA256_128)
        || suite.esn != 0
    {
        return Err("unsupported selected ESP transform".into());
    }
    Ok((suite, pfs_dh))
}

pub fn ike_select_esp_proposal(sa_body: &[u8]) -> Result<(u8, IkeEspSuite, u16), String> {
    let props = parse_sa_proposals(sa_body)?;
    for p in &props {
        if p.proto != IKE_PROTO_ESP || p.spi.len() != 4 {
            continue;
        }
        let peer_spi = u32::from_be_bytes([p.spi[0], p.spi[1], p.spi[2], p.spi[3]]);
        let has = |xt: u8, id: u16, kb: u16| {
            p.xforms
                .iter()
                .any(|&(t, i, k)| t == xt && i == id && (kb == 0 || k == kb))
        };
        if !has(IKE_XFORM_ESN, 0, 0) {
            continue;
        }
        let enc_bits = if has(IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 256) {
            256
        } else if has(IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 128) {
            128
        } else {
            continue;
        };
        let integ = if has(IKE_XFORM_INTEG, IKE_INTEG_SHA256_128, 0) {
            IKE_INTEG_SHA256_128
        } else if has(IKE_XFORM_INTEG, IKE_INTEG_SHA1_96, 0) {
            IKE_INTEG_SHA1_96
        } else {
            continue;
        };
        let mut pfs = 0u16;
        if p.xforms.iter().any(|&(t, _, _)| t == IKE_XFORM_DH) {
            if has(IKE_XFORM_DH, 0, 0) {
                pfs = 0;
            } else if has(IKE_XFORM_DH, IKE_DH_MODP_2048, 0) {
                pfs = IKE_DH_MODP_2048;
            } else if has(IKE_XFORM_DH, IKE_DH_MODP_1024, 0) {
                pfs = IKE_DH_MODP_1024;
            } else {
                continue;
            }
        }
        return Ok((
            p.prop_num,
            IkeEspSuite {
                peer_spi,
                encr_id: IKE_ENCR_AES_CBC,
                encr_bits: enc_bits,
                integ_id: integ,
                esn: 0,
            },
            pfs,
        ));
    }
    Err("no acceptable ESP proposal".into())
}

pub fn ike_select_ike_proposal(sa_body: &[u8]) -> Result<(u8, [u8; 8], IkeSuite), String> {
    let props = parse_sa_proposals(sa_body)?;
    for p in &props {
        if p.proto != IKE_PROTO_IKE || p.spi.len() != 8 {
            continue;
        }
        let has = |xt: u8, id: u16, kb: u16| {
            p.xforms
                .iter()
                .any(|&(t, i, k)| t == xt && i == id && (kb == 0 || k == kb))
        };
        let enc_bits = if has(IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 256) {
            256
        } else if has(IKE_XFORM_ENCR, IKE_ENCR_AES_CBC, 128) {
            128
        } else {
            continue;
        };
        let prf = if has(IKE_XFORM_PRF, IKE_PRF_HMAC_SHA256, 0) {
            IKE_PRF_HMAC_SHA256
        } else if has(IKE_XFORM_PRF, IKE_PRF_HMAC_SHA1, 0) {
            IKE_PRF_HMAC_SHA1
        } else {
            continue;
        };
        let integ = if has(IKE_XFORM_INTEG, IKE_INTEG_SHA256_128, 0) {
            IKE_INTEG_SHA256_128
        } else if has(IKE_XFORM_INTEG, IKE_INTEG_SHA1_96, 0) {
            IKE_INTEG_SHA1_96
        } else {
            continue;
        };
        let dh = if has(IKE_XFORM_DH, IKE_DH_MODP_2048, 0) {
            IKE_DH_MODP_2048
        } else if has(IKE_XFORM_DH, IKE_DH_MODP_1024, 0) {
            IKE_DH_MODP_1024
        } else {
            continue;
        };
        let mut spi = [0u8; 8];
        spi.copy_from_slice(p.spi);
        return Ok((
            p.prop_num,
            spi,
            IkeSuite {
                encr_id: IKE_ENCR_AES_CBC,
                encr_bits: enc_bits,
                prf_id: prf,
                integ_id: integ,
                dh_id: dh,
            },
        ));
    }
    Err("no acceptable IKE rekey proposal".into())
}

pub fn ike_build_notify_body(proto: u8, spi: &[u8], notify_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + spi.len() + data.len());
    out.push(proto);
    out.push(spi.len() as u8);
    out.extend_from_slice(&notify_type.to_be_bytes());
    out.extend_from_slice(spi);
    out.extend_from_slice(data);
    out
}

pub fn ike_parse_notify(pl: &IkePayload) -> Option<(u8, &[u8], u16, &[u8])> {
    if pl.pl_type != IKE_PL_NOTIFY || pl.body.len() < 4 {
        return None;
    }
    let proto = pl.body[0];
    let spi_len = usize::from(pl.body[1]);
    let ntype = u16::from_be_bytes([pl.body[2], pl.body[3]]);
    if 4 + spi_len > pl.body.len() {
        return None;
    }
    Some((
        proto,
        &pl.body[4..4 + spi_len],
        ntype,
        &pl.body[4 + spi_len..],
    ))
}

pub fn ike_has_notify(list: &[IkePayload], ntype: u16) -> bool {
    list.iter()
        .filter_map(ike_parse_notify)
        .any(|(_, _, t, _)| t == ntype)
}

pub fn ike_check_fatal_notifies(list: &[IkePayload]) -> Option<u16> {
    for pl in list {
        if let Some((_, _, ntype, _)) = ike_parse_notify(pl) {
            if (1..=16383).contains(&ntype) {
                return Some(ntype);
            }
        }
    }
    None
}

pub fn ike_build_delete_body(proto: u8, spi_size: u8, spis: &[u8]) -> Vec<u8> {
    let count = if spi_size == 0 {
        0u16
    } else {
        (spis.len() / usize::from(spi_size)) as u16
    };
    let mut out = Vec::with_capacity(4 + spis.len());
    out.push(proto);
    out.push(spi_size);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(spis);
    out
}

pub fn ike_parse_delete(pl: &IkePayload) -> Option<(u8, usize, u16, &[u8])> {
    if pl.pl_type != IKE_PL_DELETE || pl.body.len() < 4 {
        return None;
    }
    let proto = pl.body[0];
    let spi_size = usize::from(pl.body[1]);
    let count = u16::from_be_bytes([pl.body[2], pl.body[3]]);
    let need = spi_size * usize::from(count);
    if 4 + need > pl.body.len() {
        return None;
    }
    Some((proto, spi_size, count, &pl.body[4..4 + need]))
}

pub fn ike_build_dual_ts_body() -> Vec<u8> {
    // Dual-stack wildcard TS_IPV4_ADDR_RANGE (0.0.0.0..255.255.255.255) + TS_IPV6_ADDR_RANGE (::..ffff:...)
    let mut out = Vec::with_capacity(60);
    out.extend_from_slice(&[2, 0, 0, 0]);
    // IPv4 TS (16 bytes)
    out.extend_from_slice(&[7, 0, 0, 16, 0, 0, 0xFF, 0xFF]);
    out.extend_from_slice(&[0, 0, 0, 0, 255, 255, 255, 255]);
    // IPv6 TS (40 bytes)
    out.extend_from_slice(&[8, 0, 0, 40, 0, 0, 0xFF, 0xFF]);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&[0xFFu8; 16]);
    out
}

pub fn ike_build_cp_request_body() -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&[IKE_CP_REQUEST, 0, 0, 0]);
    for attr in [
        IKE_CP_INTERNAL_IP4_ADDRESS,
        IKE_CP_INTERNAL_IP4_DNS,
        IKE_CP_PCSCF_IP4_ADDRESS,
        IKE_CP_INTERNAL_IP6_ADDRESS,
        IKE_CP_INTERNAL_IP6_DNS,
        IKE_CP_PCSCF_IP6_ADDRESS,
    ] {
        out.extend_from_slice(&attr.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    out
}

pub fn ike_parse_cp_reply(pl: &IkePayload) -> Result<IkeNetCfg, String> {
    if pl.pl_type != IKE_PL_CP || pl.body.len() < 4 || pl.body[0] != IKE_CP_REPLY {
        return Err("invalid CP(CFG_REPLY) payload".into());
    }
    let mut cfg = IkeNetCfg::default();
    let mut off = 4usize;
    while off + 4 <= pl.body.len() {
        let atype = u16::from_be_bytes([pl.body[off], pl.body[off + 1]]) & 0x7FFF;
        let alen = usize::from(u16::from_be_bytes([pl.body[off + 2], pl.body[off + 3]]));
        off += 4;
        if off + alen > pl.body.len() {
            return Err("truncated CP attribute".into());
        }
        let val = &pl.body[off..off + alen];
        off += alen;
        match atype {
            IKE_CP_INTERNAL_IP4_ADDRESS if alen == 4 => {
                cfg.ipv4 = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            IKE_CP_INTERNAL_IP4_DNS if alen == 4 => {
                cfg.dns4.push(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            IKE_CP_PCSCF_IP4_ADDRESS if alen == 4 => {
                cfg.pcscf4.push(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            IKE_CP_INTERNAL_IP6_ADDRESS if alen >= 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&val[..16]);
                let pfx = if alen >= 17 { val[16] } else { 64 };
                cfg.ipv6 = Some((Ipv6Addr::from(b), pfx));
            }
            IKE_CP_INTERNAL_IP6_DNS if alen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(val);
                cfg.dns6.push(Ipv6Addr::from(b));
            }
            IKE_CP_PCSCF_IP6_ADDRESS if alen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(val);
                cfg.pcscf6.push(Ipv6Addr::from(b));
            }
            _ => {}
        }
    }
    Ok(cfg)
}

/// Build 3GPP TS 24.302 §8.2.9.2 `DEVICE_IDENTITY` (`41101`) 11-byte IMEI BCD payload.
pub fn ike_build_device_identity_imei(imei: &str) -> Option<[u8; 11]> {
    let digits: Vec<u8> = imei
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    if digits.len() < 14 {
        return None;
    }
    let mut d15 = [0u8; 15];
    d15[..14].copy_from_slice(&digits[..14]);
    d15[14] = if digits.len() >= 15 {
        digits[14]
    } else {
        // Luhn check digit
        let mut sum = 0u32;
        for (i, &v) in d15[..14].iter().enumerate() {
            let mut x = u32::from(v);
            if (i & 1) == 1 {
                x *= 2;
                if x > 9 {
                    x -= 9;
                }
            }
            sum += x;
        }
        ((10 - (sum % 10)) % 10) as u8
    };

    let mut out = [0u8; 11];
    out[0] = 0x00;
    out[1] = 0x09; // length = 9
    out[2] = 0x01 | (d15[0] << 4) | 0x08; // IMEI identity type (1), odd=1
    for i in 0..7 {
        let lo = d15[1 + i * 2];
        let hi = d15[2 + i * 2];
        out[3 + i] = (hi << 4) | lo;
    }
    Some(out)
}

/* ------------------------------------------------------------------ PRF, Key Schedule, SK/SKF, AUTH */

pub fn ike_prf(prf_id: u16, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    match prf_id {
        IKE_PRF_HMAC_SHA1 => Ok(hmac_sha1(key, data).to_vec()),
        IKE_PRF_HMAC_SHA256 => Ok(hmac_sha256(key, data).to_vec()),
        other => Err(format!("unsupported PRF {other}")),
    }
}

pub fn ike_prf_plus(prf_id: u16, key: &[u8], seed: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut t_prev: Vec<u8> = Vec::new();
    let mut idx = 1u8;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(t_prev.len() + seed.len() + 1);
        msg.extend_from_slice(&t_prev);
        msg.extend_from_slice(seed);
        msg.push(idx);
        t_prev = ike_prf(prf_id, key, &msg)?;
        out.extend_from_slice(&t_prev);
        idx = idx.checked_add(1).ok_or("prf+ counter overflow")?;
    }
    out.truncate(out_len);
    Ok(out)
}

fn expand_skeyseed(
    suite: &IkeSuite,
    skeyseed: &[u8],
    ni: &[u8],
    nr: &[u8],
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
) -> Result<IkeKeys, String> {
    let prf_bytes = suite.prf_len()?;
    let auth_bytes = match suite.integ_id {
        IKE_INTEG_SHA1_96 => 20usize,
        IKE_INTEG_SHA256_128 => 32usize,
        _ => return Err("unsupported IKE integ".into()),
    };
    let enc_bytes = usize::from(suite.encr_bits) / 8;
    let total = prf_bytes + 2 * auth_bytes + 2 * enc_bytes + 2 * prf_bytes;

    let mut seed = Vec::with_capacity(ni.len() + nr.len() + 16);
    seed.extend_from_slice(ni);
    seed.extend_from_slice(nr);
    seed.extend_from_slice(spi_i);
    seed.extend_from_slice(spi_r);

    let mat = ike_prf_plus(suite.prf_id, skeyseed, &seed, total)?;
    let mut p = 0usize;
    let take = |p: &mut usize, n: usize| {
        let s = mat[*p..*p + n].to_vec();
        *p += n;
        s
    };
    let sk_d = take(&mut p, prf_bytes);
    let sk_ai = take(&mut p, auth_bytes);
    let sk_ar = take(&mut p, auth_bytes);
    let sk_ei = take(&mut p, enc_bytes);
    let sk_er = take(&mut p, enc_bytes);
    let sk_pi = take(&mut p, prf_bytes);
    let sk_pr = take(&mut p, prf_bytes);

    Ok(IkeKeys {
        sk_d,
        sk_ai,
        sk_ar,
        sk_ei,
        sk_er,
        sk_pi,
        sk_pr,
    })
}

pub fn ike_derive_keys(
    suite: &IkeSuite,
    shared: &[u8],
    ni: &[u8],
    nr: &[u8],
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
) -> Result<IkeKeys, String> {
    let mut ninr = Vec::with_capacity(ni.len() + nr.len());
    ninr.extend_from_slice(ni);
    ninr.extend_from_slice(nr);
    let skeyseed = ike_prf(suite.prf_id, &ninr, shared)?;
    expand_skeyseed(suite, &skeyseed, ni, nr, spi_i, spi_r)
}

#[allow(clippy::too_many_arguments)]
pub fn ike_derive_rekey_ike_keys(
    old_suite: &IkeSuite,
    new_suite: &IkeSuite,
    old_sk_d: &[u8],
    shared: &[u8],
    ni: &[u8],
    nr: &[u8],
    new_spi_i: &[u8; 8],
    new_spi_r: &[u8; 8],
) -> Result<IkeKeys, String> {
    let mut data = Vec::with_capacity(shared.len() + ni.len() + nr.len());
    data.extend_from_slice(shared);
    data.extend_from_slice(ni);
    data.extend_from_slice(nr);
    let skeyseed = ike_prf(old_suite.prf_id, old_sk_d, &data)?;
    expand_skeyseed(new_suite, &skeyseed, ni, nr, new_spi_i, new_spi_r)
}

pub fn ike_derive_child_keys_ex(
    ike_suite: &IkeSuite,
    esp_suite: &IkeEspSuite,
    sk_d: &[u8],
    dh_shared: Option<&[u8]>,
    ni: &[u8],
    nr: &[u8],
    we_are_initiator: bool,
) -> Result<IkeChildKeys, String> {
    let enc_len = usize::from(esp_suite.encr_bits) / 8;
    let auth_len = match esp_suite.integ_id {
        IKE_INTEG_SHA1_96 => 20usize,
        IKE_INTEG_SHA256_128 => 32usize,
        _ => return Err("unsupported ESP integ".into()),
    };
    let mut seed = Vec::with_capacity(dh_shared.map_or(0, |s| s.len()) + ni.len() + nr.len());
    if let Some(g_ir) = dh_shared {
        seed.extend_from_slice(g_ir);
    }
    seed.extend_from_slice(ni);
    seed.extend_from_slice(nr);

    let keymat = ike_prf_plus(ike_suite.prf_id, sk_d, &seed, 2 * (enc_len + auth_len))?;
    let i_enc = keymat[0..enc_len].to_vec();
    let i_auth = keymat[enc_len..enc_len + auth_len].to_vec();
    let r_enc = keymat[enc_len + auth_len..2 * enc_len + auth_len].to_vec();
    let r_auth = keymat[2 * enc_len + auth_len..2 * (enc_len + auth_len)].to_vec();

    if we_are_initiator {
        Ok(IkeChildKeys {
            enc_out: i_enc,
            auth_out: i_auth,
            enc_in: r_enc,
            auth_in: r_auth,
        })
    } else {
        Ok(IkeChildKeys {
            enc_out: r_enc,
            auth_out: r_auth,
            enc_in: i_enc,
            auth_in: i_auth,
        })
    }
}

pub fn ike_nat_hash(spi_i: &[u8; 8], spi_r: &[u8; 8], ip: &[u8], port: u16) -> [u8; 20] {
    let mut data = Vec::with_capacity(18 + ip.len());
    data.extend_from_slice(spi_i);
    data.extend_from_slice(spi_r);
    data.extend_from_slice(ip);
    data.extend_from_slice(&port.to_be_bytes());
    sha1_digest(&data)
}

fn compute_icv(integ_id: u16, auth_key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    match integ_id {
        IKE_INTEG_SHA1_96 => Ok(hmac_sha1(auth_key, data)[..12].to_vec()),
        IKE_INTEG_SHA256_128 => Ok(hmac_sha256(auth_key, data)[..16].to_vec()),
        other => Err(format!("unsupported IKE integ {other}")),
    }
}

pub fn ike_encrypt_sk(
    hdr: &IkeHdr,
    payloads: &[IkePayload],
    suite: &IkeSuite,
    enc_key: &[u8],
    auth_key: &[u8],
) -> Result<Vec<u8>, String> {
    let icv_len = suite.icv_len()?;
    let (first_pl, mut plain) = ike_marshal_payloads(payloads);

    // Pad `(plain.len() + 1)` to 16-byte AES block boundary
    let rem = (plain.len() + 1) % 16;
    let pad_len = if rem == 0 { 0 } else { 16 - rem };
    plain.resize(plain.len() + pad_len, 0u8);
    plain.push(pad_len as u8);

    let mut iv = [0u8; 16];
    telrio_proto::random::fill(&mut iv);
    let cipher = aes_cbc_encrypt(enc_key, &iv, &plain)?;

    let sk_len = 4 + 16 + cipher.len() + icv_len;
    let total_len = IKE_HDR_LEN + sk_len;
    let mut pkt = Vec::with_capacity(total_len);

    let mut out_hdr = *hdr;
    out_hdr.next_payload = IKE_PL_SK;
    out_hdr.length = total_len as u32;
    let mut hbytes = [0u8; IKE_HDR_LEN];
    out_hdr.write_into(&mut hbytes);
    pkt.extend_from_slice(&hbytes);

    pkt.push(first_pl);
    pkt.push(0);
    pkt.extend_from_slice(&(sk_len as u16).to_be_bytes());
    pkt.extend_from_slice(&iv);
    pkt.extend_from_slice(&cipher);

    let icv = compute_icv(suite.integ_id, auth_key, &pkt)?;
    pkt.extend_from_slice(&icv);
    Ok(pkt)
}

pub fn ike_decrypt_sk(
    pkt: &[u8],
    suite: &IkeSuite,
    enc_key: &[u8],
    auth_key: &[u8],
) -> Result<(IkeHdr, u8, Vec<u8>), String> {
    let hdr = IkeHdr::parse(pkt)?;
    let pkt = &pkt[..hdr.length as usize];
    if hdr.next_payload != IKE_PL_SK {
        return Err("expected SK payload".into());
    }
    let icv_len = suite.icv_len()?;
    if pkt.len() < IKE_HDR_LEN + 4 + 16 + 16 + icv_len {
        return Err("truncated SK packet".into());
    }
    let sk_len = usize::from(u16::from_be_bytes([pkt[IKE_HDR_LEN + 2], pkt[IKE_HDR_LEN + 3]]));
    if IKE_HDR_LEN + sk_len != pkt.len() {
        return Err("SK payload length mismatch".into());
    }

    let signed_part = &pkt[..pkt.len() - icv_len];
    let got_icv = &pkt[pkt.len() - icv_len..];
    let want_icv = compute_icv(suite.integ_id, auth_key, signed_part)?;
    if !ct_eq(got_icv, &want_icv) {
        return Err("SK ICV authentication failed".into());
    }

    let first_pl = pkt[IKE_HDR_LEN];
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&pkt[IKE_HDR_LEN + 4..IKE_HDR_LEN + 20]);
    let cipher = &pkt[IKE_HDR_LEN + 20..pkt.len() - icv_len];
    let mut plain = aes_cbc_decrypt(enc_key, &iv, cipher)?;
    let pad_len = usize::from(*plain.last().ok_or("empty decrypted SK")?);
    if pad_len + 1 > plain.len() {
        return Err("invalid SK pad length".into());
    }
    plain.truncate(plain.len() - 1 - pad_len);
    Ok((hdr, first_pl, plain))
}

pub fn ike_decrypt_skf(
    pkt: &[u8],
    suite: &IkeSuite,
    enc_key: &[u8],
    auth_key: &[u8],
) -> Result<(IkeHdr, u8, u16, u16, Vec<u8>), String> {
    let hdr = IkeHdr::parse(pkt)?;
    let pkt = &pkt[..hdr.length as usize];
    if hdr.next_payload != IKE_PL_SKF {
        return Err("expected SKF payload".into());
    }
    let icv_len = suite.icv_len()?;
    if pkt.len() < IKE_HDR_LEN + 8 + 16 + 16 + icv_len {
        return Err("truncated SKF packet".into());
    }
    let skf_len = usize::from(u16::from_be_bytes([pkt[IKE_HDR_LEN + 2], pkt[IKE_HDR_LEN + 3]]));
    if IKE_HDR_LEN + skf_len != pkt.len() {
        return Err("SKF payload length mismatch".into());
    }

    let signed_part = &pkt[..pkt.len() - icv_len];
    let got_icv = &pkt[pkt.len() - icv_len..];
    let want_icv = compute_icv(suite.integ_id, auth_key, signed_part)?;
    if !ct_eq(got_icv, &want_icv) {
        return Err("SKF ICV authentication failed".into());
    }

    let first_pl = pkt[IKE_HDR_LEN];
    let frag_num = u16::from_be_bytes([pkt[IKE_HDR_LEN + 4], pkt[IKE_HDR_LEN + 5]]);
    let total_frags = u16::from_be_bytes([pkt[IKE_HDR_LEN + 6], pkt[IKE_HDR_LEN + 7]]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&pkt[IKE_HDR_LEN + 8..IKE_HDR_LEN + 24]);
    let cipher = &pkt[IKE_HDR_LEN + 24..pkt.len() - icv_len];
    let mut plain = aes_cbc_decrypt(enc_key, &iv, cipher)?;
    let pad_len = usize::from(*plain.last().ok_or("empty decrypted SKF")?);
    if pad_len + 1 > plain.len() {
        return Err("invalid SKF pad length".into());
    }
    plain.truncate(plain.len() - 1 - pad_len);
    Ok((hdr, first_pl, frag_num, total_frags, plain))
}

fn build_signed_octets(
    init_pkt: &[u8],
    peer_nonce: &[u8],
    suite: &IkeSuite,
    sk_p: &[u8],
    id_body: &[u8],
) -> Result<Vec<u8>, String> {
    let id_hash = ike_prf(suite.prf_id, sk_p, id_body)?;
    let mut out = Vec::with_capacity(init_pkt.len() + peer_nonce.len() + id_hash.len());
    out.extend_from_slice(init_pkt);
    out.extend_from_slice(peer_nonce);
    out.extend_from_slice(&id_hash);
    Ok(out)
}

pub fn ike_make_eap_auth_body(
    msk: &[u8],
    init_req: &[u8],
    nr: &[u8],
    suite: &IkeSuite,
    sk_pi: &[u8],
    idi_body: &[u8],
) -> Result<Vec<u8>, String> {
    let signed = build_signed_octets(init_req, nr, suite, sk_pi, idi_body)?;
    let padded_key = ike_prf(suite.prf_id, msk, b"Key Pad for IKEv2")?;
    let auth_val = ike_prf(suite.prf_id, &padded_key, &signed)?;
    let mut out = Vec::with_capacity(4 + auth_val.len());
    out.extend_from_slice(&[2, 0, 0, 0]);
    out.extend_from_slice(&auth_val);
    Ok(out)
}

pub fn ike_verify_eap_responder_auth(
    auth_pl: &IkePayload,
    msk: &[u8],
    init_resp: &[u8],
    ni: &[u8],
    suite: &IkeSuite,
    sk_pr: &[u8],
    idr_body: &[u8],
) -> bool {
    if auth_pl.pl_type != IKE_PL_AUTH || auth_pl.body.len() < 4 || auth_pl.body[0] != 2 {
        return false;
    }
    let Ok(expected) = ike_make_eap_auth_body(msk, init_resp, ni, suite, sk_pr, idr_body) else {
        return false;
    };
    ct_eq(&auth_pl.body, &expected)
}

#[derive(Clone, Debug, Default)]
pub struct PeerAuthCheck {
    pub cert_trusted: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn ike_verify_initial_responder_auth(
    pls: &[IkePayload],
    init_resp: &[u8],
    ni: &[u8],
    suite: &IkeSuite,
    sk_pr: &[u8],
    server_name: &str,
    ca_bundle_path: Option<&str>,
    enforce_trust: bool,
) -> Result<PeerAuthCheck, String> {
    let mut info = PeerAuthCheck::default();
    let Some(auth_pl) = ike_find_one_payload(pls, IKE_PL_AUTH) else {
        return Ok(info); // deferred to EAP MSK exchange
    };
    let Some(idr_pl) = ike_find_one_payload(pls, IKE_PL_IDR) else {
        return Err("responder sent AUTH without IDr".into());
    };
    if idr_pl.body.len() < 4 || auth_pl.body.len() < 5 {
        return Err("truncated responder IDr or AUTH".into());
    }

    // CERT payloads with encoding 4: X.509 certificate, DER. The first one is the responder's.
    let certs: Vec<Vec<u8>> = pls
        .iter()
        .filter(|pl| pl.pl_type == IKE_PL_CERT && pl.body.len() >= 2 && pl.body[0] == 4)
        .map(|pl| pl.body[1..].to_vec())
        .collect();
    if certs.is_empty() {
        return Err("responder sent AUTH without X.509 CERT".into());
    }
    info.cert_trusted = verify_x509_chain(&certs, Some(server_name), ca_bundle_path);
    if enforce_trust && !info.cert_trusted {
        return Err("responder X.509 certificate chain not trusted".into());
    }

    let signed = build_signed_octets(init_resp, ni, suite, sk_pr, &idr_pl.body)?;
    if !verify_ike_auth_signature(&certs[0], auth_pl.body[0], &auth_pl.body[4..], &signed) {
        return Err(format!("responder AUTH signature failed (method={})", auth_pl.body[0]));
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::decode as hex_decode;

    #[test]
    fn kat_rfc7296_ike_keys_eap_auth_and_sk_tamper() {
        let suite = IkeSuite {
            encr_id: IKE_ENCR_AES_CBC,
            encr_bits: 256,
            prf_id: IKE_PRF_HMAC_SHA256,
            integ_id: IKE_INTEG_SHA256_128,
            dh_id: IKE_DH_MODP_2048,
        };
        let shared = [0x44u8; 32];
        let ni = [0x55u8; 16];
        let nr = [0x66u8; 16];
        let spi_i = [1, 2, 3, 4, 5, 6, 7, 8];
        let spi_r = [8, 7, 6, 5, 4, 3, 2, 1];

        let k = ike_derive_keys(&suite, &shared, &ni, &nr, &spi_i, &spi_r).unwrap();
        assert_eq!(k.sk_d, hex_decode("bbd232972cd8b35e7bc917f9041221140e3e80977e27002790889863e76d18b7").unwrap());
        assert_eq!(k.sk_ai, hex_decode("89606d3c92752bfd6abf5635023726df891b3cf1dd9e2eff336f842c98c2f3ae").unwrap());
        assert_eq!(k.sk_ar, hex_decode("975fd915a5c5ab0da29a912144a0e3ce30370ded969fdf35032a9e14100e9b55").unwrap());
        assert_eq!(k.sk_ei, hex_decode("1d3f5072a17fe934fb8123f0fa69bd02f269c6443cda4440f364356fa2920119").unwrap());
        assert_eq!(k.sk_er, hex_decode("dc9765145671cc1d4c5856a9f3fdf08f8c62da96bfcb105edd85764264dbd2be").unwrap());
        assert_eq!(k.sk_pi, hex_decode("2752064373d862520598216677468ac2ade13c98312ca0e0df430885299d7e0d").unwrap());
        assert_eq!(k.sk_pr, hex_decode("2ad3010152536bb0014762ed76a1856b60f9560b0f94c38799174c7f783a1cf2").unwrap());

        let msk = hex_decode(
            "b8c3a3a670d6848d4a7544f230750aaa8ca35f0e3aae98710572bd67f6152f2e\
             b12c22afa9d5e82bcf670e0dcbdfb31ec4e0ad95fa967e7b4e9a92fbd96a79fc",
        )
        .unwrap();
        let mut idi = vec![3, 0, 0, 0];
        idi.extend_from_slice(b"0234150123456789@nai.epc.mnc015.mcc234.3gppnetwork.org");
        let auth_body =
            ike_make_eap_auth_body(&msk, b"INIT_REQ_BYTES_1234", &nr, &suite, &k.sk_pi, &idi)
                .unwrap();
        assert_eq!(auth_body.len(), 36);
        assert_eq!(auth_body[0], 2);
        assert_eq!(
            &auth_body[4..],
            hex_decode("04f89589767c02308540a2e0d2af4a75d338812a05d124caeab03010ed593fae")
                .unwrap()
                .as_slice()
        );

        let hdr = IkeHdr {
            spi_i,
            spi_r,
            next_payload: 0,
            version: IKE_VERSION_2_0,
            exchange: IKE_EXCH_AUTH,
            flags: IKE_FLAG_INITIATOR,
            msg_id: 3,
            length: 0,
        };
        let pls = vec![
            IkePayload::new(IKE_PL_IDI, idi.clone()),
            IkePayload::new(IKE_PL_EAP, vec![1, 7, 0, 5, 1]),
        ];
        let mut pkt = ike_encrypt_sk(&hdr, &pls, &suite, &[0x11; 32], &[0x22; 32]).unwrap();
        let (dh, fpl, plain) = ike_decrypt_sk(&pkt, &suite, &[0x11; 32], &[0x22; 32]).unwrap();
        assert_eq!(dh.msg_id, 3);
        let decoded = ike_parse_payloads(fpl, &plain).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].body, idi);

        let last = pkt.len() - 1;
        pkt[last] ^= 0x01;
        assert!(ike_decrypt_sk(&pkt, &suite, &[0x11; 32], &[0x22; 32]).is_err());
    }
}
