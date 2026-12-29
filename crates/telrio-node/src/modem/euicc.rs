//! GSMA SGP.22 `ES10b` and `ES10c` operations on the eUICC's `ISD-R` application:
//! - `ES10c`: EID (`GetEuiccData`), profile inventory (`GetProfilesInfo`), `EnableProfile`,
//!   `DisableProfile`, `DeleteProfile`, and `SetNickname`.
//! - `ES10b`: `GetEuiccInfo1`, `GetEuiccChallenge`, `AuthenticateServer`, `CancelSession`,
//!   `PrepareDownload`, segmented `LoadBoundProfilePackage`, `RetrieveNotificationsList`, and
//!   `RemoveNotificationFromList`.
//!
//! All ASN.1 BER-TLV parsing and encoding goes through [`crate::modem::tlv`].

use std::time::Duration;

use sha2::{Digest, Sha256};
use telrio_proto::{clean_card_name, sanitize_esim_nickname, EsimProfileInfo};

use crate::hex;
use crate::modem::card::{self, bcd_decode, CardLink, Channel};
use crate::modem::tlv;

/// Standard GSMA SGP.22 ISD-R Application Identifier (`A0000005591010FFFFFFFF8900000100`).
pub const ISD_R_AID: [u8; 16] = [
    0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00,
];

/// Fixed `GetEuiccDataRequest (0xBF3E [ 5C 01 5A ])`, `GetProfilesInfoRequest (0xBF2D 00)`,
/// `GetEuiccInfo1Request (0xBF20 00)`, and `GetEuiccChallengeRequest (0xBF2E 00)`.
const GET_EID_REQ: [u8; 6] = [0xBF, 0x3E, 0x03, 0x5C, 0x01, 0x5A];
const GET_PROFILES_INFO_REQ: [u8; 3] = [0xBF, 0x2D, 0x00];
pub const GET_EUICC_INFO1_REQ: [u8; 3] = [0xBF, 0x20, 0x00];
pub const GET_EUICC_CHALLENGE_REQ: [u8; 3] = [0xBF, 0x2E, 0x00];
pub const LIST_NOTIFICATIONS_REQ: [u8; 3] = [0xBF, 0x28, 0x00];

/// SGP.22 §5.7.9 `NotificationEvent` filter (`install=0x80, enable=0x40, disable=0x20, delete=0x10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationFilter {
    Install,
    Delete,
    InstallAndDelete,
}

impl NotificationFilter {
    pub fn matches(self, op_mask: u8) -> bool {
        let mask = match self {
            Self::Install => 0x80,
            Self::Delete => 0x10,
            Self::InstallAndDelete => 0x90,
        };
        (op_mask & mask) != 0
    }
}

/// Lightweight entry returned by `ListNotification (0xBF28)` (`NotificationMetadata 0xBF2F`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationMeta {
    pub seq_bytes: Vec<u8>,
    pub op_mask: u8,
    pub address: String,
    pub iccid: String,
}

/// A logical channel borrowed for one complete operation on the SIM worker thread.
pub(crate) struct Isdr<'a> {
    link: &'a mut dyn CardLink,
    channel: Channel,
    reopens: u32,
}

fn is_channel_lost(err: &str) -> bool {
    let u = err.to_ascii_uppercase();
    u.contains("SW=6E00")
        || u.contains("SW=6881")
        || u.contains("SW=6985")
        || u.contains("CME ERROR: SIM")
        || u.contains("CME ERROR: 10")
        || u.contains("CME ERROR: 13")
        || u.contains("CME ERROR: 14")
}

impl Isdr<'_> {
    pub fn reopen_count(&self) -> u32 {
        self.reopens
    }

    pub fn reopen(&mut self) -> Result<(), String> {
        card::close_channel(self.link, &self.channel);
        let mut last_err = String::new();
        for attempt in 0..4 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(600));
            } else {
                std::thread::sleep(Duration::from_millis(350));
            }
            match card::open_channel(self.link, &ISD_R_AID, true) {
                Ok(ch) => {
                    self.channel = ch;
                    self.reopens += 1;
                    log::info!("eUICC reopened ISD-R channel after SIM reset");
                    return Ok(());
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    pub fn store_data(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        match store_data(self.link, &self.channel, payload) {
            Ok(rx) => Ok(rx),
            Err(err) if is_channel_lost(&err) => {
                log::warn!("eUICC ISD-R channel lost ({err}); reopening and retrying");
                self.reopen()?;
                store_data(self.link, &self.channel, payload)
            }
            Err(err) => Err(err),
        }
    }

    pub fn eid(&mut self) -> Result<String, String> {
        let raw = self.store_data(&GET_EID_REQ)?;
        let body = tlv::single(&raw, &[0xBF, 0x3E]).ok_or("missing BF3E in EID response")?;
        let bytes = tlv::find_child(body, &[0x5A]).filter(|eid| eid.len() == 16)
            .ok_or("invalid EID in BF3E")?;
        Ok(hex::encode_upper(bytes))
    }
}

/// Run `f` on a channel to the ISD-R, with the card to ourselves meanwhile.
pub(crate) fn with_isd_r<T>(
    link: &mut dyn CardLink,
    f: impl FnOnce(&mut Isdr<'_>) -> Result<T, String>,
) -> Result<T, String> {
    card::session(link, |link| {
        let ch = match card::open_channel(link, &ISD_R_AID, true) {
            Ok(ch) => ch,
            Err(e) if is_channel_lost(&e) => {
                std::thread::sleep(Duration::from_millis(500));
                card::open_channel(link, &ISD_R_AID, true)?
            }
            Err(e) => return Err(e),
        };
        let mut isdr = Isdr {
            link,
            channel: ch,
            reopens: 0,
        };
        let out = f(&mut isdr);
        let final_ch = isdr.channel;
        card::close_channel(isdr.link, &final_ch);
        out
    })?
}

/// True when an ISD-R `SELECT` failure proves the card is a regular physical UICC (no ISD-R
/// application installed) rather than a transient port or card-busy error.
fn is_definitive_no_isdr(err: &str) -> bool {
    let u = err.to_ascii_uppercase();
    u.contains("SW=6A82")
        || u.contains("SW=6A81")
        || u.contains("SW=6D00")
        || u.contains("SW=6881")
        || u.contains("QMI ERROR 45 ")
}

/// Probe whether the present card is an eUICC:
/// - `Ok(Some((eid, profiles)))`: confirmed GSMA SGP.22 eUICC (`profiles` may have 0, 1, or N entries).
/// - `Ok(None)`: card deterministically rejected `ISD-R` (`SW=6A82`) -> standard non-eUICC SIM/USIM.
/// - `Err(why)`: transient card/link error (caller should retry while probing).
pub fn probe_profiles(
    link: &mut dyn CardLink,
) -> Result<Option<(String, Vec<EsimProfileInfo>)>, String> {
    match read_profiles(link) {
        Ok(found) => Ok(Some(found)),
        Err(e) if is_definitive_no_isdr(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The 32-digit EID (`GetEuiccData`, tag `BF3E`) and the installed profiles (`GetProfilesInfo`,
/// tag `BF2D`).
pub fn read_profiles(link: &mut dyn CardLink) -> Result<(String, Vec<EsimProfileInfo>), String> {
    with_isd_r(link, |ch| {
        let eid = ch.eid()?;
        let prof_raw = ch.store_data(&GET_PROFILES_INFO_REQ)?;
        let profiles = parse_profiles_info_der(&prof_raw)?;
        Ok((eid, profiles))
    })
}

/// Diagnostic returned when a profile state operation receives `catBusy` due to an active SIM Toolkit session.
pub(crate) const BUSY: &str = "the eUICC is busy with a toolkit session";

/// Whether an error of `enable_profile` / `disable_profile` is the card's "not now" rather than a failure.
pub fn is_busy(error: &str) -> bool {
    error == BUSY
}

fn change_profile_state(
    link: &mut dyn CardLink,
    op_tag: &[u8; 2],
    op_name: &str,
    iccid: &str,
) -> Result<(), String> {
    let req = encode_profile_state_op_der(op_tag, iccid, true)?;
    let resp = with_isd_r(link, |ch| ch.store_data(&req))?;
    if !resp.is_empty() {
        let code = result_code(&resp, op_tag, op_name)?;
        match code {
            0 | 2 => {}
            5 => return Err(BUSY.into()),
            code => return Err(format!("eUICC {op_name} rejected with code {code}")),
        }
    }
    Ok(())
}

/// Enable the profile `iccid` (`EnableProfile`, tag `BF31`, refresh requested).
pub fn enable_profile(link: &mut dyn CardLink, iccid: &str) -> Result<(), String> {
    change_profile_state(link, &[0xBF, 0x31], "EnableProfile", iccid)
}

/// Disable the profile `iccid` (`DisableProfile`, tag `BF32`, refresh requested).
pub fn disable_profile(link: &mut dyn CardLink, iccid: &str) -> Result<(), String> {
    change_profile_state(link, &[0xBF, 0x32], "DisableProfile", iccid)
}

fn result_code(resp: &[u8], tag: &[u8], op_name: &str) -> Result<u8, String> {
    let body = tlv::single(resp, tag)
        .ok_or_else(|| format!("missing {:02X?} in {op_name} response", tag))?;
    tlv::find_u8(body, &[0x80]).ok_or_else(|| format!("missing result code in {op_name} response"))
}

pub fn check_set_nickname_response(resp: &[u8]) -> Result<(), String> {
    match result_code(resp, &[0xBF, 0x29], "SetNickname")? {
        0 => Ok(()),
        1 => Err("invalid_iccid".into()),
        other => Err(format!("eUICC SetNickname rejected with code {other}")),
    }
}

/// Validate a `DeleteProfileResponse (0xBF33)` result code per GSMA SGP.22 §5.7.18.
pub fn check_delete_profile_response(resp: &[u8]) -> Result<(), String> {
    match result_code(resp, &[0xBF, 0x33], "DeleteProfile")? {
        0 => Ok(()),
        1 => Err("invalid_iccid".into()),
        2 => Err("esim_profile_still_enabled".into()),
        3 => Err("esim_delete_disallowed".into()),
        other => Err(format!("eUICC DeleteProfile rejected with code {other}")),
    }
}

const MAX_STORE_BYTES: usize = 240 * 256;

/// Send an `ES10x` request as GlobalPlatform `STORE DATA` blocks (`80 E2 11/91 <seq> <Lc> <data>`)
/// and return the response to the last one.
fn store_data(
    link: &mut dyn CardLink,
    ch: &Channel,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_STORE_BYTES {
        return Err("STORE DATA segment exceeds 256-block APDU counter".into());
    }
    let mut apdu = Vec::with_capacity(245);
    let mut seq = 0;
    let mut remaining = payload;
    loop {
        let (chunk, rest) = remaining.split_at(remaining.len().min(240));
        let p1 = if rest.is_empty() { 0x91 } else { 0x11 };
        apdu.clear();
        apdu.extend_from_slice(&[0x80, 0xE2, p1, seq, chunk.len() as u8]);
        apdu.extend_from_slice(chunk);
        let mut rx = card::exchange(link, ch, &apdu, Duration::from_secs(20))?;
        if !card::ok(&rx) {
            let sw = &rx[rx.len() - 2..];
            return Err(format!("STORE DATA failed with SW={:02X}{:02X}", sw[0], sw[1]));
        }
        if rest.is_empty() {
            rx.truncate(rx.len() - 2);
            return Ok(rx);
        }
        remaining = rest;
        seq += 1;
    }
}

/* ------------------------------------------------------------------ SGP.22 ES10c Encoders */

/// Encode `EnableProfileRequest (0xBF31)` or `DisableProfileRequest (0xBF32)` per GSMA SGP.22 §5.7.17:
/// `OpTag [ A0 [ 5A <GSM-BCD ICCID> ], 81 <refreshFlag> ]`
pub fn encode_profile_state_op_der(
    op_tag: &[u8],
    iccid: &str,
    refresh: bool,
) -> Result<Vec<u8>, String> {
    let bcd = gsm_bcd_encode_iccid(iccid)?;
    let a0 = tlv::wrap(&[0xA0], &tlv::wrap(&[0x5A], &bcd));
    let mut inner = Vec::with_capacity(a0.len() + 4);
    inner.extend_from_slice(&a0);
    tlv::push(&mut inner, &[0x81], &[if refresh { 0xFF } else { 0x00 }]);
    Ok(tlv::wrap(op_tag, &inner))
}

/// Encode `SetNicknameRequest (0xBF29)` per GSMA SGP.22 §5.7.19:
/// `BF29 [ 5A <GSM-BCD ICCID>, 90 <UTF-8 nickname (0..=64 bytes)> ]`
pub fn encode_set_nickname_der(iccid: &str, nickname: &str) -> Result<Vec<u8>, String> {
    let clean_nick = sanitize_esim_nickname(nickname).map_err(str::to_string)?;
    let bcd = gsm_bcd_encode_iccid(iccid)?;
    let mut inner = Vec::with_capacity(14 + clean_nick.len());
    tlv::push(&mut inner, &[0x5A], &bcd);
    tlv::push(&mut inner, &[0x90], clean_nick.as_bytes());
    Ok(tlv::wrap(&[0xBF, 0x29], &inner))
}

/// Encode `DeleteProfileRequest (0xBF33)` per GSMA SGP.22 §5.7.18:
/// `BF33 [ 5A <GSM-BCD ICCID> ]`
pub fn encode_delete_profile_der(iccid: &str) -> Result<Vec<u8>, String> {
    let bcd = gsm_bcd_encode_iccid(iccid)?;
    Ok(tlv::wrap(&[0xBF, 0x33], &tlv::wrap(&[0x5A], &bcd)))
}

pub fn parse_profiles_info_der(raw: &[u8]) -> Result<Vec<EsimProfileInfo>, String> {
    let bf2d_body =
        tlv::single(raw, &[0xBF, 0x2D]).ok_or("missing BF2D ProfileInfoListResponse")?;
    let mut items = tlv::find_child(bf2d_body, &[0xA0]).ok_or("missing A0 profileInfoListOk")?;

    let mut out = Vec::new();
    while !items.is_empty() {
        let entry = tlv::next(items).ok_or("malformed E3 ProfileInfo entry")?;
        items = entry.rest;
        if entry.tag != [0xE3] {
            continue;
        }
        let mut fields = entry.value;
        let mut iccid = String::new();
        let mut nickname = String::new();
        let mut spn = String::new();
        let mut prof_name = String::new();
        let mut enabled = false;

        while !fields.is_empty() {
            let f = tlv::next(fields).ok_or("malformed E3 ProfileInfo field")?;
            fields = f.rest;
            match f.tag {
                [0x5A] => iccid = bcd_decode(f.value),
                [0x9F, 0x70] => enabled = f.value.last().copied().unwrap_or(0) == 0x01,
                [0x90] => nickname = String::from_utf8_lossy(f.value).trim().to_string(),
                [0x91] => spn = String::from_utf8_lossy(f.value).trim().to_string(),
                [0x92] => prof_name = String::from_utf8_lossy(f.value).trim().to_string(),
                _ => {}
            }
        }

        if !iccid.is_empty() {
            let default_name = if !prof_name.is_empty() {
                clean_card_name(&prof_name, "").to_string()
            } else {
                clean_card_name(&spn, "").to_string()
            };
            let display_name = if !nickname.is_empty() {
                nickname.clone()
            } else {
                default_name.clone()
            };
            out.push(EsimProfileInfo {
                iccid,
                name: display_name,
                nickname,
                default_name,
                provider: spn,
                number: String::new(),
                enabled,
            });
        }
    }
    Ok(out)
}

/* ------------------------------------------------------------------ SGP.22 ES10b Builders & Parsers */

/// Parse `GetEuiccInfo1Response (0xBF20)`, validating the root tag and extracting the 20-byte
/// SubjectKeyIdentifiers from `euiccCiPKIdListForVerification` (`tag 0xA9`).
pub fn parse_euicc_info1_ci_keys(raw: &[u8]) -> Result<Vec<[u8; 20]>, String> {
    let mut cursor = tlv::single(raw, &[0xBF, 0x20]).ok_or("missing BF20 in GetEuiccInfo1 response")?;
    let mut keys = Vec::new();
    while !cursor.is_empty() {
        let child = tlv::next(cursor).ok_or("malformed BF20 child TLV")?;
        cursor = child.rest;
        if child.tag == [0xA9] {
            let mut inner = child.value;
            while !inner.is_empty() {
                let item = tlv::next(inner).ok_or("malformed A9 PKId entry")?;
                inner = item.rest;
                if item.tag == [0x04] {
                    if let Ok(arr) = <[u8; 20]>::try_from(item.value) {
                        keys.push(arr);
                    }
                }
            }
        }
    }
    Ok(keys)
}

/// Extract the 16-byte challenge from `GetEuiccChallengeResponse (0xBF2E)`.
pub fn parse_euicc_challenge(raw: &[u8]) -> Result<[u8; 16], String> {
    let body = tlv::single(raw, &[0xBF, 0x2E]).ok_or("missing BF2E in GetEuiccChallenge response")?;
    let bytes = tlv::find_child(body, &[0x80]).ok_or("missing 80 challenge in BF2E")?;
    <[u8; 16]>::try_from(bytes).map_err(|_| "eUICC challenge is not 16 bytes".into())
}

/// Encode `AuthenticateServerRequest (0xBF38)` per GSMA SGP.22 §5.7.15.
pub fn encode_authenticate_server_der(
    server_signed1: &[u8],
    server_signature1: &[u8],
    euicc_ci_pkid: &[u8],
    server_certificate: &[u8],
    matching_id: &str,
) -> Vec<u8> {
    // DeviceInfo: tac = 35290611 (80 04 35 29 06 11), deviceCapabilities = empty SEQUENCE (A1 00)
    let mut device_info = Vec::with_capacity(10);
    tlv::push(&mut device_info, &[0x80], &[0x35, 0x29, 0x06, 0x11]);
    tlv::push(&mut device_info, &[0xA1], &[]);

    let mut ctx_common = Vec::with_capacity(16 + matching_id.len());
    if !matching_id.is_empty() {
        tlv::push(&mut ctx_common, &[0x80], matching_id.as_bytes());
    }
    tlv::push(&mut ctx_common, &[0xA1], &device_info);
    let ctx_params1 = tlv::wrap(&[0xA0], &ctx_common);

    let mut body = Vec::with_capacity(
        server_signed1.len()
            + server_signature1.len()
            + euicc_ci_pkid.len()
            + server_certificate.len()
            + ctx_params1.len(),
    );
    body.extend_from_slice(server_signed1);
    body.extend_from_slice(server_signature1);
    body.extend_from_slice(euicc_ci_pkid);
    body.extend_from_slice(server_certificate);
    body.extend_from_slice(&ctx_params1);
    tlv::wrap(&[0xBF, 0x38], &body)
}

fn check_choice_ok(raw: &[u8], tag: &[u8], op_name: &str) -> Result<(), String> {
    let body =
        tlv::single(raw, tag).ok_or_else(|| format!("missing {:02X?} in {op_name} response", tag))?;
    let choice = tlv::next(body).ok_or_else(|| format!("empty {op_name} response"))?;
    match choice.tag {
        [0xA0] => Ok(()),
        [0xA1] => Err(format!(
            "eUICC rejected {op_name} (code {})",
            choice.value.last().copied().unwrap_or(127)
        )),
        _ => Err(format!("unexpected choice tag in {op_name} response")),
    }
}

pub fn check_authenticate_server_response(raw: &[u8]) -> Result<(), String> {
    check_choice_ok(raw, &[0xBF, 0x38], "SM-DP+ authentication")
}

/// Parse `StoreMetadataRequest (0xBF25)` -> `(iccid, provider, profile_name)`.
pub fn parse_store_metadata_der(raw: &[u8]) -> Result<(String, String, String), String> {
    let mut cursor = tlv::single(raw, &[0xBF, 0x25]).ok_or("missing BF25 in StoreMetadata")?;
    let mut iccid = String::new();
    let mut provider = String::new();
    let mut profile_name = String::new();
    while !cursor.is_empty() {
        let f = tlv::next(cursor).ok_or("malformed BF25 field")?;
        cursor = f.rest;
        match f.tag {
            [0x5A] => {
                if !iccid.is_empty() || f.value.len() != 10 {
                    return Err("StoreMetadata invalid ICCID".into());
                }
                iccid = card::decode_iccid(f.value).ok_or("StoreMetadata invalid ICCID")?;
            }
            [0x91] => provider = String::from_utf8_lossy(f.value).trim().to_string(),
            [0x92] => profile_name = String::from_utf8_lossy(f.value).trim().to_string(),
            _ => {}
        }
    }
    if iccid.is_empty() {
        return Err("StoreMetadata missing ICCID".into());
    }
    Ok((iccid, provider, profile_name))
}

/// Parse `SmdpSigned2 (0x30 SEQUENCE { transactionId [0], ccRequiredFlag BOOLEAN, ... })`.
pub fn parse_smdp_signed2_cc_required(raw: &[u8], transaction_id: &[u8]) -> Result<bool, String> {
    let body = tlv::single(raw, &[0x30]).ok_or("smdpSigned2 is not a DER SEQUENCE")?;
    let tx = tlv::next(body).ok_or("smdpSigned2 missing transactionId")?;
    if tx.tag != [0x80] || tx.value != transaction_id {
        return Err("smdpSigned2 transactionId mismatch".into());
    }
    let cc = tlv::next(tx.rest).ok_or("smdpSigned2 missing ccRequiredFlag")?;
    if cc.tag != [0x01] || cc.value.len() != 1 {
        return Err("smdpSigned2 has invalid ccRequiredFlag BOOLEAN".into());
    }
    Ok(cc.value[0] != 0x00)
}

/// Encode `CancelSessionRequest (0xBF41)` with `Postponed (1)` per GSMA SGP.22 §5.7.11.
pub fn encode_cancel_session_der(transaction_id: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(transaction_id.len() + 8);
    tlv::push(&mut body, &[0x80], transaction_id);
    tlv::push(&mut body, &[0x81], &[0x01]);
    tlv::wrap(&[0xBF, 0x41], &body)
}

pub fn check_cancel_session_response(raw: &[u8]) -> Result<(), String> {
    check_choice_ok(raw, &[0xBF, 0x41], "CancelSession")
}

/// Compute `hashCC = SHA-256(SHA-256(confirmation_code) || transaction_id)` per SGP.22 §5.7.10.
pub fn compute_confirmation_code_hash(code: &str, transaction_id: &[u8]) -> [u8; 32] {
    let inner = Sha256::digest(code.as_bytes());
    let mut outer = Sha256::new();
    outer.update(inner);
    outer.update(transaction_id);
    outer.finalize().into()
}

/// Encode `PrepareDownloadRequest (0xBF21)` per GSMA SGP.22 §5.7.10.
pub fn encode_prepare_download_der(
    smdp_signed2: &[u8],
    smdp_signature2: &[u8],
    confirmation_code_hash: Option<&[u8; 32]>,
    smdp_certificate: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(
        smdp_signed2.len() + smdp_signature2.len() + smdp_certificate.len() + 36,
    );
    body.extend_from_slice(smdp_signed2);
    body.extend_from_slice(smdp_signature2);
    if let Some(hash) = confirmation_code_hash {
        tlv::push(&mut body, &[0x04], hash);
    }
    body.extend_from_slice(smdp_certificate);
    tlv::wrap(&[0xBF, 0x21], &body)
}

pub fn check_prepare_download_response(raw: &[u8]) -> Result<(), String> {
    check_choice_ok(raw, &[0xBF, 0x21], "PrepareDownload")
}

/// Split a `BoundProfilePackage (0xBF36)` verbatim (preserving exact original BER tag+length
/// bytes covered by SCP03t MACs) into the logical `STORE DATA` segments mandated by GSMA SGP.22
/// §2.5.4 and §5.7.2:
/// 1. `BF36 <len>` header + `BF23` (`initialiseSecureChannelRequest`)
/// 2. `A0` (`firstSequenceOf87`)
/// 3. `A1 <len>` header, followed by each `88` TLV individually
/// 4. Optional `A2` (`secondSequenceOf87`)
/// 5. `A3 <len>` header, followed by each `86` TLV individually
pub fn split_bpp_segments(bpp: &[u8]) -> Result<Vec<&[u8]>, String> {
    let outer = tlv::next(bpp).ok_or("malformed BoundProfilePackage DER")?;
    if outer.tag != [0xBF, 0x36] || !outer.rest.is_empty() {
        return Err("BoundProfilePackage must be a single BF36 TLV".into());
    }

    let mut segments = Vec::new();
    let bf23 = tlv::next(outer.value).ok_or("BPP missing BF23 initialiseSecureChannel")?;
    if bf23.tag != [0xBF, 0x23] {
        return Err("BPP first element is not BF23".into());
    }
    segments.push(&bpp[..outer.header.len() + bf23.raw.len()]);

    let a0 = tlv::next(bf23.rest).ok_or("BPP missing A0 firstSequenceOf87")?;
    if a0.tag != [0xA0] {
        return Err("BPP second element is not A0".into());
    }
    segments.push(a0.raw);

    let a1 = tlv::next(a0.rest).ok_or("BPP missing A1 sequenceOf88")?;
    if a1.tag != [0xA1] {
        return Err("BPP third element is not A1".into());
    }
    segments.push(a1.header);
    let mut a1_body = a1.value;
    while !a1_body.is_empty() {
        let item = tlv::next(a1_body).ok_or("malformed 88 chunk inside BPP A1")?;
        if item.tag != [0x88] {
            return Err("unexpected tag inside BPP A1 (expected 88)".into());
        }
        segments.push(item.raw);
        a1_body = item.rest;
    }

    let next_tlv = tlv::next(a1.rest).ok_or("BPP truncated before A3 sequenceOf86")?;
    let a3 = if next_tlv.tag == [0xA2] {
        segments.push(next_tlv.raw);
        tlv::next(next_tlv.rest).ok_or("BPP missing A3 after A2")?
    } else {
        next_tlv
    };

    if a3.tag != [0xA3] || !a3.rest.is_empty() {
        return Err("BPP final element must be A3 sequenceOf86".into());
    }
    segments.push(a3.header);
    let mut a3_body = a3.value;
    if a3_body.is_empty() {
        return Err("BPP A3 sequenceOf86 is empty".into());
    }
    while !a3_body.is_empty() {
        let item = tlv::next(a3_body).ok_or("malformed 86 chunk inside BPP A3")?;
        if item.tag != [0x86] {
            return Err("unexpected tag inside BPP A3 (expected 86)".into());
        }
        segments.push(item.raw);
        a3_body = item.rest;
    }

    if segments.iter().any(|seg| seg.len() > MAX_STORE_BYTES) {
        return Err("BPP segment exceeds STORE DATA capacity".into());
    }
    Ok(segments)
}

/// The first nonempty response during BPP loading must be a single final result.
pub fn check_installation_result(resp: &[u8]) -> Result<(), String> {
    let root = tlv::single(resp, &[0xBF, 0x37]).ok_or("malformed BF37 installation result")?;
    let bf27 = tlv::find_child(root, &[0xBF, 0x27]).ok_or("BF37 missing BF27 resultData")?;
    let a2 = tlv::find_child(bf27, &[0xA2]).ok_or("BF27 missing A2 finalResult")?;
    let res = tlv::next(a2).ok_or("empty A2 finalResult in BF27")?;
    if !res.rest.is_empty() {
        return Err("multiple final results in BF27".into());
    }
    match res.tag {
        [0xA0] => Ok(()),
        [0xA1] => {
            let err_reason = tlv::find_u8(res.value, &[0x81]).unwrap_or(127);
            Err(match err_reason {
                9 => "esim_already_installed".into(),
                10 => "esim_insufficient_memory".into(),
                code => format!("eUICC profile installation failed (reason {code})"),
            })
        }
        _ => Err("unknown finalResult tag in BF27".into()),
    }
}

/// Parse `ListNotificationResponse (0xBF28)` into lightweight metadata entries (`0xBF2F`),
/// avoiding multi-certificate APDU buffer overflows when many notifications sit on the chip.
pub fn parse_list_notifications_der(raw: &[u8]) -> Result<Vec<NotificationMeta>, String> {
    let body = tlv::single(raw, &[0xBF, 0x28]).ok_or("missing BF28 in ListNotification response")?;
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let choice = tlv::next(body).ok_or("empty BF28 body")?;
    if choice.tag == [0x81] {
        return Ok(Vec::new());
    }
    if choice.tag != [0xA0] {
        return Err("unexpected choice tag in BF28 response".into());
    }
    let mut cursor = choice.value;
    let mut out = Vec::new();
    while !cursor.is_empty() {
        let entry = tlv::next(cursor).ok_or("malformed BF2F NotificationMetadata")?;
        cursor = entry.rest;
        if entry.tag != [0xBF, 0x2F] {
            continue;
        }
        let mut mcur = entry.value;
        let mut seq_bytes = Vec::new();
        let mut op_mask = 0u8;
        let mut address = String::new();
        let mut iccid = String::new();
        while !mcur.is_empty() {
            let f = tlv::next(mcur).ok_or("malformed BF2F child TLV")?;
            mcur = f.rest;
            match f.tag {
                [0x80] => seq_bytes = f.value.to_vec(),
                [0x81] => {
                    op_mask = if f.value.len() >= 2 {
                        f.value[1]
                    } else {
                        f.value.first().copied().unwrap_or(0)
                    };
                }
                [0x0C] => address = String::from_utf8_lossy(f.value).trim().to_string(),
                [0x5A] => iccid = bcd_decode(f.value),
                _ => {}
            }
        }
        if !seq_bytes.is_empty() {
            out.push(NotificationMeta {
                seq_bytes,
                op_mask,
                address,
                iccid,
            });
        }
    }
    Ok(out)
}

/// Encode `RetrieveNotificationsListRequest (0xBF2B [ A0 [ 80 <seqNumber> ] ])` for a single
/// `seqNumber`, matching `lpac` so only one signed certificate chain is read per APDU exchange.
pub fn encode_retrieve_notification_by_seq_der(seq_bytes: &[u8]) -> Vec<u8> {
    let criteria = tlv::wrap(&[0xA0], &tlv::wrap(&[0x80], seq_bytes));
    tlv::wrap(&[0xBF, 0x2B], &criteria)
}

/// Extract the single verbatim signed `PendingNotification` TLV (`0xBF37` or `0x30`) from `0xBF2B`.
pub fn parse_single_pending_notification_der(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let body =
        tlv::single(raw, &[0xBF, 0x2B]).ok_or("missing BF2B in RetrieveNotificationsList response")?;
    if body.is_empty() {
        return Ok(None);
    }
    let choice = tlv::next(body).ok_or("empty BF2B body")?;
    if choice.tag == [0x81] {
        return Ok(None);
    }
    if choice.tag != [0xA0] {
        return Err("unexpected choice tag in BF2B response".into());
    }
    let mut cursor = choice.value;
    while !cursor.is_empty() {
        let entry = tlv::next(cursor).ok_or("malformed PendingNotification entry")?;
        cursor = entry.rest;
        if entry.tag == [0xBF, 0x37] || entry.tag == [0x30] {
            return Ok(Some(entry.raw.to_vec()));
        }
    }
    Ok(None)
}

/// Encode `RemoveNotificationFromListRequest (0xBF30 [ 80 <seqNumber> ])`.
pub fn encode_remove_notification_der(seq_bytes: &[u8]) -> Vec<u8> {
    tlv::wrap(&[0xBF, 0x30], &tlv::wrap(&[0x80], seq_bytes))
}

pub fn check_remove_notification_response(raw: &[u8]) -> Result<(), String> {
    match result_code(raw, &[0xBF, 0x30], "RemoveNotification")? {
        0 => Ok(()),
        code => Err(format!("RemoveNotification rejected with code {code}")),
    }
}

pub fn gsm_bcd_encode_iccid(iccid: &str) -> Result<Vec<u8>, String> {
    let clean = iccid.trim();
    if clean.len() < 18 || clean.len() > 20 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid ICCID: {iccid}"));
    }
    let mut nibbles: Vec<u8> = clean
        .bytes()
        .map(|c| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0x0F,
        })
        .collect();
    while nibbles.len() < 20 {
        nibbles.push(0x0F);
    }
    let mut out = Vec::with_capacity(10);
    for pair in nibbles.as_chunks::<2>().0 {
        out.push(pair[0] | (pair[1] << 4));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_metadata_and_installation_result_must_match_their_envelopes() {
        let signed = [0x30, 6, 0x80, 1, 42, 1, 1, 0xFF];
        assert_eq!(parse_smdp_signed2_cc_required(&signed, &[42]), Ok(true));
        assert!(parse_smdp_signed2_cc_required(&signed, &[43]).is_err());
        let short_id = tlv::wrap(&[0xBF, 0x25], &[0x5A, 1, 0x98]);
        assert!(parse_store_metadata_der(&short_id).is_err());
        let result = |choice: &[u8]| {
            let data = tlv::wrap(&[0xBF, 0x27], &tlv::wrap(&[0xA2], choice));
            tlv::wrap(&[0xBF, 0x37], &data)
        };
        assert!(check_installation_result(&[]).is_err());
        assert_eq!(check_installation_result(&result(&[0xA0, 0])), Ok(()));
        assert!(check_installation_result(&result(&[0xA0, 0, 0xA1, 0])).is_err());
        assert_eq!(
            check_installation_result(&result(&[0xA1, 3, 0x81, 1, 10])),
            Err("esim_insufficient_memory".into())
        );
    }

    #[test]
    fn iccid_round_trip_only_strips_trailing_padding() {
        for iccid in ["898600F1234567890C12", "898600F1234567890C1", "894410000012345602"] {
            let encoded = gsm_bcd_encode_iccid(iccid).unwrap();
            assert_eq!(card::decode_iccid(&encoded).as_deref(), Some(iccid));
            assert_eq!(bcd_decode(&encoded), iccid);
        }
        assert_eq!(card::decode_iccid(&[0xff; 10]), None);
    }

    #[test]
    fn kat_sgp22_gsm_bcd_and_es10c_profile_der() {
        let iccid = "89441000001234560201";
        let bcd = gsm_bcd_encode_iccid(iccid).unwrap();
        assert_eq!(
            bcd,
            vec![0x98, 0x44, 0x01, 0x00, 0x00, 0x21, 0x43, 0x65, 0x20, 0x10]
        );
        assert_eq!(bcd_decode(&bcd), iccid);

        let enable_der = encode_profile_state_op_der(&[0xBF, 0x31], iccid, true).unwrap();
        assert_eq!(&enable_der[..7], &[0xBF, 0x31, 0x11, 0xA0, 0x0C, 0x5A, 0x0A]);
        assert_eq!(&enable_der[17..20], &[0x81, 0x01, 0xFF]);

        let nick_der = encode_set_nickname_der(iccid, "VOXI").unwrap();
        assert_eq!(&nick_der[..5], &[0xBF, 0x29, 0x12, 0x5A, 0x0A]);
        assert_eq!(&nick_der[15..], &[0x90, 0x04, b'V', b'O', b'X', b'I']);
        let clear_der = encode_set_nickname_der(iccid, "  ").unwrap();
        assert_eq!(&clear_der[15..], &[0x90, 0x00]);

        let del_der = encode_delete_profile_der(iccid).unwrap();
        assert_eq!(&del_der[..5], &[0xBF, 0x33, 0x0C, 0x5A, 0x0A]);
        assert_eq!(&del_der[5..], bcd.as_slice());

        let mut e3_body = Vec::new();
        tlv::push(&mut e3_body, &[0x5A], &bcd);
        tlv::push(&mut e3_body, &[0x9F, 0x70], &[0x01]);
        tlv::push(&mut e3_body, &[0x90], b"My UK");
        tlv::push(&mut e3_body, &[0x91], b"Vodafone UK");
        tlv::push(&mut e3_body, &[0x92], b"UK eSIM");
        let bf2d = tlv::wrap(&[0xBF, 0x2D], &tlv::wrap(&[0xA0], &tlv::wrap(&[0xE3], &e3_body)));

        let parsed = parse_profiles_info_der(&bf2d).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].iccid, iccid);
        assert!(parsed[0].enabled);
        assert_eq!(parsed[0].provider, "Vodafone UK");
        assert_eq!(parsed[0].default_name, "UK eSIM");
        assert_eq!(parsed[0].nickname, "My UK");
        assert_eq!(parsed[0].name, "My UK");
    }

    #[test]
    fn kat_sgp22_confirmation_hash_bpp_segmentation_and_notification_filter() {
        let tx_id = [0x12, 0x34, 0xAB, 0xCD];
        let expected: [u8; 32] = {
            let h1 = Sha256::digest(b"849201");
            let mut h2 = Sha256::new();
            h2.update(h1);
            h2.update(tx_id);
            h2.finalize().into()
        };
        assert_eq!(compute_confirmation_code_hash("849201", &tx_id), expected);

        assert_eq!(
            encode_cancel_session_der(&tx_id),
            vec![0xBF, 0x41, 0x09, 0x80, 0x04, 0x12, 0x34, 0xAB, 0xCD, 0x81, 0x01, 0x01]
        );

        assert_eq!(
            encode_retrieve_notification_by_seq_der(&[0x05]),
            vec![0xBF, 0x2B, 0x05, 0xA0, 0x03, 0x80, 0x01, 0x05]
        );
        assert!(NotificationFilter::Install.matches(0x80));
        assert!(!NotificationFilter::Install.matches(0x10));
        assert!(NotificationFilter::Delete.matches(0x10));
        assert!(NotificationFilter::InstallAndDelete.matches(0x80));
        assert!(NotificationFilter::InstallAndDelete.matches(0x10));
        assert!(!NotificationFilter::InstallAndDelete.matches(0x40));

        let bf23 = tlv::wrap(&[0xBF, 0x23], &[0x01, 0x02]);
        let a0 = tlv::wrap(&[0xA0], &[0x87, 0x01, 0xAA]);
        let c88_1 = tlv::wrap(&[0x88], &[0x11, 0x22]);
        let c88_2 = tlv::wrap(&[0x88], &[0x33]);
        let a1 = tlv::wrap(&[0xA1], &[c88_1.clone(), c88_2.clone()].concat());
        let a2 = tlv::wrap(&[0xA2], &[0x87, 0x01, 0xBB]);
        let c86_1 = tlv::wrap(&[0x86], &vec![0x55; 300]);
        let c86_2 = tlv::wrap(&[0x86], &[0x66, 0x77]);
        let a3 = tlv::wrap(&[0xA3], &[c86_1.clone(), c86_2.clone()].concat());
        let inner = [bf23.clone(), a0.clone(), a1, a2.clone(), a3].concat();
        let bpp = tlv::wrap(&[0xBF, 0x36], &inner);

        let segs = split_bpp_segments(&bpp).unwrap();
        assert_eq!(segs.len(), 9);
        assert!(segs[0].starts_with(&[0xBF, 0x36]));
        assert!(segs[0].ends_with(&bf23));
        assert_eq!(segs[1], a0);
        assert_eq!(segs[2], vec![0xA1, (c88_1.len() + c88_2.len()) as u8]);
        assert_eq!(segs[3], c88_1);
        assert_eq!(segs[4], c88_2);
        assert_eq!(segs[5], a2);
        assert_eq!(segs[6][0], 0xA3);
        assert_eq!(segs[7], c86_1);
        assert_eq!(segs[8], c86_2);
        assert_eq!([segs.concat()], [bpp]);
    }
}
