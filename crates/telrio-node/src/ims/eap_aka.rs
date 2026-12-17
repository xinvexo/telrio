//! RFC 4187 EAP-AKA peer state machine (`AKA-Challenge`, `AKA-Identity`, `AKA-Notification`, `AUTS`).

use crate::ims::crypto::{ct_eq, eap_aka_derive_keys, hmac_sha1, EapAkaKeys};
use crate::modem::{AkaResult, AkaStatus};

const EAP_CODE_REQUEST: u8 = 1;
const EAP_CODE_RESPONSE: u8 = 2;
const EAP_CODE_SUCCESS: u8 = 3;
const EAP_CODE_FAILURE: u8 = 4;

const EAP_TYPE_IDENTITY: u8 = 1;
const EAP_TYPE_AKA: u8 = 23;

const AKA_SUB_CHALLENGE: u8 = 1;
const AKA_SUB_AUTH_REJECT: u8 = 2;
const AKA_SUB_SYNC_FAILURE: u8 = 4;
const AKA_SUB_IDENTITY: u8 = 5;
const AKA_SUB_NOTIFICATION: u8 = 12;
const AKA_SUB_CLIENT_ERROR: u8 = 14;

const AKA_ATTR_RAND: u8 = 1;
const AKA_ATTR_AUTN: u8 = 2;
const AKA_ATTR_RES: u8 = 3;
const AKA_ATTR_AUTS: u8 = 4;
const AKA_ATTR_PERM_ID_REQ: u8 = 10;
const AKA_ATTR_MAC: u8 = 11;
const AKA_ATTR_NOTIFICATION: u8 = 12;
const AKA_ATTR_ANY_ID_REQ: u8 = 13;
const AKA_ATTR_IDENTITY: u8 = 14;
const AKA_ATTR_FULLAUTH_ID_REQ: u8 = 17;
const AKA_ATTR_CLIENT_ERROR: u8 = 22;
const AKA_ATTR_RESULT_IND: u8 = 135;

#[derive(Debug)]
pub enum EapStep {
    Response(Vec<u8>),
    Success,
    Error(String),
}

pub struct EapAkaCtx {
    pub identity: String,
    pub keys: Option<EapAkaKeys>,
    pub challenge_done: bool,
    pub result_ind: bool,
    pub protected_success: bool,
}

impl EapAkaCtx {
    pub fn new(identity: String) -> Self {
        Self {
            identity,
            keys: None,
            challenge_done: false,
            result_ind: false,
            protected_success: false,
        }
    }

    /// `(RAND, AUTN)` of a well-formed `AKA-Challenge` request, i.e. exactly when `handle` would
    /// invoke its `auth_fn`. Lets an async caller run the card first and feed the result in.
    pub fn peek_challenge(pkt: &[u8]) -> Option<([u8; 16], [u8; 16])> {
        if pkt.len() < 8
            || pkt[0] != EAP_CODE_REQUEST
            || usize::from(u16::from_be_bytes([pkt[2], pkt[3]])) != pkt.len()
            || pkt[4] != EAP_TYPE_AKA
            || pkt[5] != AKA_SUB_CHALLENGE
            || pkt[6] != 0
            || pkt[7] != 0
        {
            return None;
        }
        let attrs = parse_aka_attrs(&pkt[8..])?;
        if attrs.iter().any(|a| {
            a.atype < 128
                && !matches!(a.atype, AKA_ATTR_RAND | AKA_ATTR_AUTN | AKA_ATTR_MAC | AKA_ATTR_RESULT_IND)
        }) {
            return None;
        }
        let rand = find_one_attr(&attrs, AKA_ATTR_RAND)?;
        let autn = find_one_attr(&attrs, AKA_ATTR_AUTN)?;
        let mac = find_one_attr(&attrs, AKA_ATTR_MAC)?;
        if rand.raw.len() != 20 || autn.raw.len() != 20 || mac.raw.len() != 20 {
            return None;
        }
        let mut r = [0u8; 16];
        let mut a = [0u8; 16];
        r.copy_from_slice(&rand.raw[4..20]);
        a.copy_from_slice(&autn.raw[4..20]);
        Some((r, a))
    }

    pub fn handle<F>(&mut self, pkt: &[u8], mut auth_fn: F) -> EapStep
    where
        F: FnMut(&[u8; 16], &[u8; 16]) -> AkaResult,
    {
        if pkt.len() < 4 {
            return EapStep::Error("truncated EAP header".into());
        }
        let code = pkt[0];
        let id = pkt[1];
        let len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        if len != pkt.len() {
            return EapStep::Error(format!("EAP length mismatch ({len} vs {})", pkt.len()));
        }

        if code == EAP_CODE_FAILURE {
            return EapStep::Error(format!(
                "EAP-Failure ({})",
                if self.challenge_done {
                    "after AKA-Challenge"
                } else {
                    "before AKA-Challenge"
                }
            ));
        }
        if code == EAP_CODE_SUCCESS {
            if !self.challenge_done {
                return EapStep::Error("EAP-Success before AKA-Challenge".into());
            }
            if self.result_ind && !self.protected_success {
                return EapStep::Error("unprotected EAP-Success after AT_RESULT_IND".into());
            }
            return EapStep::Success;
        }
        if code != EAP_CODE_REQUEST || pkt.len() < 5 {
            return EapStep::Error(format!("unexpected EAP code {code}"));
        }

        let eap_type = pkt[4];
        if eap_type == EAP_TYPE_IDENTITY {
            let id_bytes = self.identity.as_bytes();
            let rlen = (5 + id_bytes.len()) as u16;
            let mut out = Vec::with_capacity(usize::from(rlen));
            out.push(EAP_CODE_RESPONSE);
            out.push(id);
            out.extend_from_slice(&rlen.to_be_bytes());
            out.push(EAP_TYPE_IDENTITY);
            out.extend_from_slice(id_bytes);
            return EapStep::Response(out);
        }
        if eap_type != EAP_TYPE_AKA {
            return EapStep::Error(format!("unsupported EAP type {eap_type}"));
        }
        if pkt.len() < 8 || pkt[6] != 0 || pkt[7] != 0 {
            return EapStep::Response(build_client_error(id));
        }

        let subtype = pkt[5];
        let Some(attrs) = parse_aka_attrs(&pkt[8..]) else {
            return EapStep::Response(build_client_error(id));
        };

        match subtype {
            AKA_SUB_IDENTITY => {
                let mut id_reqs = 0usize;
                for a in &attrs {
                    if matches!(
                        a.atype,
                        AKA_ATTR_PERM_ID_REQ | AKA_ATTR_ANY_ID_REQ | AKA_ATTR_FULLAUTH_ID_REQ
                    ) {
                        if a.raw.len() != 4 {
                            return EapStep::Response(build_client_error(id));
                        }
                        id_reqs += 1;
                    } else if a.atype < 128 {
                        return EapStep::Response(build_client_error(id));
                    }
                }
                if id_reqs != 1 {
                    return EapStep::Response(build_client_error(id));
                }
                let id_bytes = self.identity.as_bytes();
                let mut val = Vec::with_capacity(2 + id_bytes.len());
                val.extend_from_slice(&(id_bytes.len() as u16).to_be_bytes());
                val.extend_from_slice(id_bytes);

                let mut out = start_aka_resp(id, AKA_SUB_IDENTITY);
                put_aka_attr(&mut out, AKA_ATTR_IDENTITY, &val);
                finish_aka_resp(&mut out);
                EapStep::Response(out)
            }
            AKA_SUB_CHALLENGE => {
                for a in &attrs {
                    if !matches!(
                        a.atype,
                        AKA_ATTR_RAND | AKA_ATTR_AUTN | AKA_ATTR_MAC | AKA_ATTR_RESULT_IND
                    ) && a.atype < 128
                    {
                        return EapStep::Response(build_client_error(id));
                    }
                }
                let (Some(a_rand), Some(a_autn), Some(a_mac)) = (
                    find_one_attr(&attrs, AKA_ATTR_RAND),
                    find_one_attr(&attrs, AKA_ATTR_AUTN),
                    find_one_attr(&attrs, AKA_ATTR_MAC),
                ) else {
                    return EapStep::Response(build_client_error(id));
                };
                if a_rand.raw.len() != 20 || a_autn.raw.len() != 20 || a_mac.raw.len() != 20 {
                    return EapStep::Response(build_client_error(id));
                }

                let mut rand16 = [0u8; 16];
                let mut autn16 = [0u8; 16];
                rand16.copy_from_slice(&a_rand.raw[4..20]);
                autn16.copy_from_slice(&a_autn.raw[4..20]);

                let sim_res = auth_fn(&rand16, &autn16);
                match sim_res.status {
                    AkaStatus::MacFailure => EapStep::Response(build_auth_reject(id)),
                    AkaStatus::SyncFailure => {
                        let mut out = start_aka_resp(id, AKA_SUB_SYNC_FAILURE);
                        put_aka_attr(&mut out, AKA_ATTR_AUTS, &sim_res.auts);
                        finish_aka_resp(&mut out);
                        EapStep::Response(out)
                    }
                    AkaStatus::Ok if (4..=16).contains(&sim_res.res.len()) => {
                        let keys = eap_aka_derive_keys(
                            self.identity.as_bytes(),
                            &sim_res.ik,
                            &sim_res.ck,
                        );
                        if !verify_in_packet_mac(&keys.k_aut, pkt, a_mac) {
                            return EapStep::Response(build_client_error(id));
                        }

                        let mut out = start_aka_resp(id, AKA_SUB_CHALLENGE);
                        let mut res_val = Vec::with_capacity(2 + sim_res.res.len());
                        res_val.extend_from_slice(&((sim_res.res.len() * 8) as u16).to_be_bytes());
                        res_val.extend_from_slice(&sim_res.res);
                        put_aka_attr(&mut out, AKA_ATTR_RES, &res_val);

                        let mut res_ind = false;
                        if let Some(ri) = find_one_attr(&attrs, AKA_ATTR_RESULT_IND) {
                            if ri.raw.len() != 4 {
                                return EapStep::Response(build_client_error(id));
                            }
                            out.extend_from_slice(ri.raw);
                            res_ind = true;
                        }

                        let mac_off = out.len();
                        put_aka_attr(&mut out, AKA_ATTR_MAC, &[0u8; 18]);
                        finish_aka_resp(&mut out);
                        let mac = hmac_sha1(&keys.k_aut, &out);
                        out[mac_off + 4..mac_off + 20].copy_from_slice(&mac[..16]);

                        self.keys = Some(keys);
                        self.challenge_done = true;
                        self.result_ind = res_ind;
                        EapStep::Response(out)
                    }
                    _ => EapStep::Error(format!("USIM AKA failed (sw=0x{:04X})", sim_res.sw)),
                }
            }
            AKA_SUB_NOTIFICATION => {
                for a in &attrs {
                    if a.atype < 128 && a.atype != AKA_ATTR_NOTIFICATION && a.atype != AKA_ATTR_MAC {
                        return EapStep::Response(build_client_error(id));
                    }
                }
                let Some(a_notif) = find_one_attr(&attrs, AKA_ATTR_NOTIFICATION) else {
                    return EapStep::Response(build_client_error(id));
                };
                if a_notif.raw.len() != 4 {
                    return EapStep::Response(build_client_error(id));
                }
                let ncode = u16::from_be_bytes([a_notif.raw[2], a_notif.raw[3]]);
                let protected = ((ncode & 0x4000) == 0) || (ncode == 32768);
                if ncode == 32768 && (!self.challenge_done || !self.result_ind) {
                    return EapStep::Error("unexpected protected success notification".into());
                }
                if protected {
                    let (Some(keys), Some(a_mac)) = (&self.keys, find_one_attr(&attrs, AKA_ATTR_MAC))
                    else {
                        return EapStep::Response(build_client_error(id));
                    };
                    if !verify_in_packet_mac(&keys.k_aut, pkt, a_mac) {
                        return EapStep::Response(build_client_error(id));
                    }
                }

                let mut out = start_aka_resp(id, AKA_SUB_NOTIFICATION);
                let mac_off = out.len();
                if protected {
                    put_aka_attr(&mut out, AKA_ATTR_MAC, &[0u8; 18]);
                }
                finish_aka_resp(&mut out);
                if protected {
                    if let Some(keys) = &self.keys {
                        let mac = hmac_sha1(&keys.k_aut, &out);
                        out[mac_off + 4..mac_off + 20].copy_from_slice(&mac[..16]);
                    }
                }
                if ncode == 32768 {
                    self.protected_success = true;
                }
                EapStep::Response(out)
            }
            _ => EapStep::Response(build_client_error(id)),
        }
    }
}

struct AkaAttr<'a> {
    atype: u8,
    raw: &'a [u8],
    offset: usize,
}

fn parse_aka_attrs(data: &[u8]) -> Option<Vec<AkaAttr<'_>>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if out.len() >= 64 || off + 2 > data.len() {
            return None;
        }
        let alen = usize::from(data[off + 1]) * 4;
        if alen < 4 || off + alen > data.len() {
            return None;
        }
        out.push(AkaAttr {
            atype: data[off],
            raw: &data[off..off + alen],
            offset: off,
        });
        off += alen;
    }
    Some(out)
}

fn find_one_attr<'a>(attrs: &'a [AkaAttr<'a>], atype: u8) -> Option<&'a AkaAttr<'a>> {
    let mut found = None;
    for a in attrs {
        if a.atype == atype {
            if found.is_some() {
                return None;
            }
            found = Some(a);
        }
    }
    found
}

fn verify_in_packet_mac(k_aut: &[u8; 16], pkt: &[u8], mac_attr: &AkaAttr<'_>) -> bool {
    if mac_attr.raw.len() != 20 {
        return false;
    }
    let mac_pos = 8 + mac_attr.offset;
    if mac_pos + 20 > pkt.len() {
        return false;
    }
    let mut zeroed = pkt.to_vec();
    zeroed[mac_pos + 4..mac_pos + 20].fill(0);
    let full = hmac_sha1(k_aut, &zeroed);
    ct_eq(&full[..16], &mac_attr.raw[4..20])
}

fn start_aka_resp(id: u8, subtype: u8) -> Vec<u8> {
    vec![EAP_CODE_RESPONSE, id, 0, 0, EAP_TYPE_AKA, subtype, 0, 0]
}

fn finish_aka_resp(out: &mut [u8]) {
    let l = (out.len() as u16).to_be_bytes();
    out[2] = l[0];
    out[3] = l[1];
}

fn put_aka_attr(out: &mut Vec<u8>, atype: u8, val: &[u8]) {
    let raw_len = 2 + val.len();
    let padded = (raw_len + 3) & !3;
    out.push(atype);
    out.push((padded / 4) as u8);
    out.extend_from_slice(val);
    out.resize(out.len() + (padded - raw_len), 0u8);
}

fn build_client_error(id: u8) -> Vec<u8> {
    vec![
        EAP_CODE_RESPONSE,
        id,
        0,
        12,
        EAP_TYPE_AKA,
        AKA_SUB_CLIENT_ERROR,
        0,
        0,
        AKA_ATTR_CLIENT_ERROR,
        1,
        0,
        0,
    ]
}

fn build_auth_reject(id: u8) -> Vec<u8> {
    vec![
        EAP_CODE_RESPONSE,
        id,
        0,
        8,
        EAP_TYPE_AKA,
        AKA_SUB_AUTH_REJECT,
        0,
        0,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kat_eap_aka_challenge_and_sync_failure() {
        let nai = "0234150123456789@nai.epc.mnc015.mcc234.3gppnetwork.org".to_string();
        let mut ik = [0u8; 16];
        let mut ck = [0u8; 16];
        for i in 0..16 {
            ik[i] = 0x10 + i as u8;
            ck[i] = 0x20 + i as u8;
        }
        let expected = eap_aka_derive_keys(nai.as_bytes(), &ik, &ck);

        let mut req = vec![1, 42, 0, 68, 23, 1, 0, 0];
        req.extend_from_slice(&[1, 5, 0, 0]);
        req.extend_from_slice(&[0x77; 16]);
        req.extend_from_slice(&[2, 5, 0, 0]);
        req.extend_from_slice(&[0x88; 16]);
        req.extend_from_slice(&[11, 5, 0, 0]);
        req.extend_from_slice(&[0u8; 16]);
        let mac = hmac_sha1(&expected.k_aut, &req);
        req[52..68].copy_from_slice(&mac[..16]);

        let mut ctx = EapAkaCtx::new(nai.clone());
        let step = ctx.handle(&req, |_, _| AkaResult {
            status: AkaStatus::Ok,
            res: vec![0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7],
            ck,
            ik,
            auts: [0; 14],
            sw: 0x9000,
        });
        assert!(matches!(step, EapStep::Response(ref r) if r[0] == 2 && r[1] == 42 && r[5] == 1));
        assert!(ctx.challenge_done);
        assert!(matches!(ctx.handle(&[3, 43, 0, 4], |_, _| unreachable!()), EapStep::Success));

        // AUTS synchronization failure
        let mut ctx2 = EapAkaCtx::new(nai);
        let step2 = ctx2.handle(&req, |_, _| AkaResult {
            status: AkaStatus::SyncFailure,
            res: Vec::new(),
            ck: [0; 16],
            ik: [0; 16],
            auts: [0xCC; 14],
            sw: 0x9000,
        });
        let EapStep::Response(resp2) = step2 else {
            panic!("expected AUTS response");
        };
        assert_eq!(resp2[5], 4);
        assert_eq!(&resp2[10..24], &[0xCC; 14]);
    }
}
