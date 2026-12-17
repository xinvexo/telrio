//! GSMA SGP.22 `ES10c` on the card's ISD-R: the EID, the installed profiles, and enabling one.

use std::time::Duration;

use iso7816_tlv::ber::{Tag, Tlv, Value};
use telrio_proto::EsimProfileInfo;

use crate::hex;
use crate::modem::card::{self, bcd_decode, CardLink, Channel};

/// Standard GSMA SGP.22 ISD-R Application Identifier (`A0000005591010FFFFFFFF8900000100`).
pub const ISD_R_AID: [u8; 16] = [
    0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00,
];

fn ber_tag(tag_u32: u32) -> Result<Tag, String> {
    Tag::try_from(tag_u32).map_err(|e| format!("invalid BER tag 0x{tag_u32:X}: {e:?}"))
}

fn tlv_primitive_bytes(tlv: &Tlv) -> Option<&[u8]> {
    match tlv.value() {
        Value::Primitive(bytes) => Some(bytes.as_slice()),
        Value::Constructed(_) => None,
    }
}

/// Find a direct child TLV inside a constructed parent TLV.
/// (`iso7816_tlv::ber::Tlv::find` omits matching `self.tag` on `Value::Constructed` nodes,
/// and direct-child lookup also prevents false matches on nested context-specific tags.)
fn tlv_child<'a>(parent: &'a Tlv, tag: &Tag) -> Option<&'a Tlv> {
    match parent.value() {
        Value::Constructed(children) => children.iter().find(|c| c.tag() == tag),
        Value::Primitive(_) => None,
    }
}

/// Run `f` on a channel to the ISD-R, with the card to ourselves meanwhile.
fn with_isd_r<T>(
    link: &mut dyn CardLink,
    f: impl FnOnce(&mut dyn CardLink, &Channel) -> Result<T, String>,
) -> Result<T, String> {
    card::session(link, |link| {
        let ch = card::open_channel(link, &ISD_R_AID, true)?;
        let out = f(link, &ch);
        card::close_channel(link, &ch);
        out
    })?
}

/// True when an ISD-R `SELECT` failure proves the card is a regular physical UICC (no ISD-R
/// application installed) rather than a transient port or card-busy error.
fn is_definitive_no_isdr(err: &str) -> bool {
    let u = err.to_ascii_uppercase();
    // ISO 7816-4: 6A82 = File/Application not found, 6A81 = Function not supported,
    // 6D00 = INS not supported, 6881 = Logical channel not supported.
    // Qualcomm QMI UIM: QMI error 45 = UIM_SIM_FILE_NOT_FOUND, 11 = INCOMPATIBLE_STATE / NOT_SUPPORTED.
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
    with_isd_r(link, |link, ch| {
        // 1. GetEuiccData (`BF3E` -> `5C` = `[5A]`)
        let eid_req = Tlv::new(
            ber_tag(0xBF3E)?,
            Value::Constructed(vec![
                Tlv::new(ber_tag(0x5C)?, Value::Primitive(vec![0x5A])).map_err(|e| format!("{e:?}"))?,
            ]),
        )
        .map_err(|e| format!("{e:?}"))?
        .to_vec();

        let eid_raw = store_data(link, ch, &eid_req)?;
        let eid_tlv = Tlv::from_bytes(&eid_raw).map_err(|e| format!("parse BF3E: {e:?}"))?;
        if *eid_tlv.tag() != ber_tag(0xBF3E)? {
            return Err("missing BF3E in EID response".into());
        }
        let tag_5a = ber_tag(0x5A)?;
        let eid_bytes = tlv_child(&eid_tlv, &tag_5a)
            .and_then(tlv_primitive_bytes)
            .ok_or("missing 5A EID value")?;
        let eid = hex::encode_upper(eid_bytes);

        // 2. GetProfilesInfo (`BF2D` empty constructed)
        let prof_req = Tlv::new(ber_tag(0xBF2D)?, Value::Constructed(Vec::new()))
            .map_err(|e| format!("{e:?}"))?
            .to_vec();
        let prof_raw = store_data(link, ch, &prof_req)?;
        let profiles = parse_profiles_info_der(&prof_raw)?;
        Ok((eid, profiles))
    })
}

/// What `enable_profile` says when the card will not change profiles for now (`catBusy`): it is
/// in a toolkit session with the terminal. Nothing was changed. A card may say so for minutes
/// after a profile was started on it, whatever is done to it meanwhile.
pub(crate) const BUSY: &str = "the eUICC is busy with a toolkit session";

/// Whether an error of `enable_profile` is the card's "not now" rather than a failure.
pub fn is_busy(error: &str) -> bool {
    error == BUSY
}

/// Enable the profile `iccid` (`EnableProfile`, tag `BF31`, refresh requested). The card has to
/// be restarted for the terminal to read the new profile.
pub fn enable_profile(link: &mut dyn CardLink, iccid: &str) -> Result<(), String> {
    const ENABLE: u16 = 0xBF31;
    let req = encode_profile_state_op_der(ENABLE, iccid, true)?;
    let resp = with_isd_r(link, |link, ch| store_data(link, ch, &req))?;
    if !resp.is_empty() {
        let root = Tlv::from_bytes(&resp).map_err(|e| format!("parse EnableProfile: {e:?}"))?;
        if *root.tag() != ber_tag(u32::from(ENABLE))? {
            return Err("missing BF31 in EnableProfile response".into());
        }
        let code = tlv_child(&root, &ber_tag(0x80)?)
            .and_then(tlv_primitive_bytes)
            .and_then(|bytes| bytes.first().copied())
            .ok_or("missing result code in EnableProfile response")?;
        // SGP.22 §5.7.16: 0 = ok, 2 = the profile is already enabled, 5 = catBusy
        match code {
            0 | 2 => {}
            5 => return Err(BUSY.into()),
            code => return Err(format!("eUICC EnableProfile rejected with code {code}")),
        }
    }
    Ok(())
}

/// Send an `ES10x` request as GlobalPlatform `STORE DATA` blocks (`80 E2 11/91 <seq> <Lc> <data>`)
/// and return the response to the last one.
fn store_data(link: &mut dyn CardLink, ch: &Channel, payload: &[u8]) -> Result<Vec<u8>, String> {
    let chunks: Vec<&[u8]> = payload.chunks(240).collect();
    let last_idx = chunks.len().saturating_sub(1);
    let mut last_resp = Vec::new();

    for (seq, chunk) in chunks.into_iter().enumerate() {
        let p1 = if seq == last_idx { 0x91 } else { 0x11 };
        let mut apdu = Vec::with_capacity(5 + chunk.len());
        apdu.extend_from_slice(&[0x80, 0xE2, p1, seq as u8, chunk.len() as u8]);
        apdu.extend_from_slice(chunk);

        let rx = card::exchange(link, ch, &apdu, Duration::from_secs(12))?;
        let (body, sw) = rx.split_at(rx.len() - 2);
        if !card::sw_ok(sw[0], sw[1]) {
            return Err(format!("STORE DATA failed with SW={:02X}{:02X}", sw[0], sw[1]));
        }
        last_resp = body.to_vec();
    }
    Ok(last_resp)
}

/* ------------------------------------------------------------------ SGP.22 BER-TLV & GSM-BCD */

/// Encode `EnableProfileRequest (0xBF31)` or `DisableProfileRequest (0xBF32)` per GSMA SGP.22 §5.7.17:
/// `OpTag [ A0 [ 5A <GSM-BCD ICCID> ], 81 <refreshFlag> ]`
pub fn encode_profile_state_op_der(
    op_tag: u16,
    iccid: &str,
    refresh: bool,
) -> Result<Vec<u8>, String> {
    let bcd = gsm_bcd_encode_iccid(iccid)?;
    let tlv_5a = Tlv::new(ber_tag(0x5A)?, Value::Primitive(bcd)).map_err(|e| format!("{e:?}"))?;
    let tlv_a0 =
        Tlv::new(ber_tag(0xA0)?, Value::Constructed(vec![tlv_5a])).map_err(|e| format!("{e:?}"))?;
    let tlv_81 = Tlv::new(
        ber_tag(0x81)?,
        Value::Primitive(vec![if refresh { 0xFF } else { 0x00 }]),
    )
    .map_err(|e| format!("{e:?}"))?;
    let outer = Tlv::new(
        ber_tag(u32::from(op_tag))?,
        Value::Constructed(vec![tlv_a0, tlv_81]),
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(outer.to_vec())
}

pub fn parse_profiles_info_der(raw: &[u8]) -> Result<Vec<EsimProfileInfo>, String> {
    let bf2d = Tlv::from_bytes(raw).map_err(|e| format!("parse BF2D: {e:?}"))?;
    if *bf2d.tag() != ber_tag(0xBF2D)? {
        return Err("missing BF2D ProfileInfoListResponse".into());
    }
    let a0 = tlv_child(&bf2d, &ber_tag(0xA0)?).ok_or("missing A0 profileInfoListOk")?;
    let Value::Constructed(items) = a0.value() else {
        return Err("A0 profileInfoListOk is not constructed".into());
    };

    let tag_e3 = ber_tag(0xE3)?;
    let tag_5a = ber_tag(0x5A)?;
    let tag_9f70 = ber_tag(0x9F70)?;
    let tag_90 = ber_tag(0x90)?;
    let tag_91 = ber_tag(0x91)?;
    let tag_92 = ber_tag(0x92)?;

    let mut out = Vec::new();
    for entry in items {
        if *entry.tag() != tag_e3 {
            continue;
        }
        let Value::Constructed(fields) = entry.value() else {
            continue;
        };
        let mut iccid = String::new();
        let mut nickname = String::new();
        let mut spn = String::new();
        let mut prof_name = String::new();
        let mut enabled = false;

        for f in fields {
            let Some(fval) = tlv_primitive_bytes(f) else {
                continue;
            };
            if *f.tag() == tag_5a {
                iccid = bcd_decode(fval);
            } else if *f.tag() == tag_9f70 {
                enabled = fval.last().copied().unwrap_or(0) == 0x01;
            } else if *f.tag() == tag_90 {
                nickname = String::from_utf8_lossy(fval).trim().to_string();
            } else if *f.tag() == tag_91 {
                spn = String::from_utf8_lossy(fval).trim().to_string();
            } else if *f.tag() == tag_92 {
                prof_name = String::from_utf8_lossy(fval).trim().to_string();
            }
        }

        if !iccid.is_empty() {
            let display_name = if !nickname.is_empty() {
                nickname
            } else if !prof_name.is_empty() {
                prof_name
            } else {
                spn.clone()
            };
            out.push(EsimProfileInfo {
                iccid,
                name: display_name,
                provider: spn,
                number: String::new(),
                enabled,
            });
        }
    }
    Ok(out)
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

        let enable_der = encode_profile_state_op_der(0xBF31, iccid, true).unwrap();
        assert_eq!(&enable_der[..7], &[0xBF, 0x31, 0x11, 0xA0, 0x0C, 0x5A, 0x0A]);
        assert_eq!(&enable_der[17..20], &[0x81, 0x01, 0xFF]);

        let e3 = Tlv::new(
            ber_tag(0xE3).unwrap(),
            Value::Constructed(vec![
                Tlv::new(ber_tag(0x5A).unwrap(), Value::Primitive(bcd)).unwrap(),
                Tlv::new(ber_tag(0x9F70).unwrap(), Value::Primitive(vec![0x01])).unwrap(),
                Tlv::new(ber_tag(0x91).unwrap(), Value::Primitive(b"Vodafone UK".to_vec())).unwrap(),
                Tlv::new(ber_tag(0x92).unwrap(), Value::Primitive(b"UK eSIM".to_vec())).unwrap(),
            ]),
        )
        .unwrap();
        let a0 = Tlv::new(ber_tag(0xA0).unwrap(), Value::Constructed(vec![e3])).unwrap();
        let bf2d = Tlv::new(ber_tag(0xBF2D).unwrap(), Value::Constructed(vec![a0]))
            .unwrap()
            .to_vec();

        let parsed = parse_profiles_info_der(&bf2d).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].iccid, iccid);
        assert!(parsed[0].enabled);
        assert_eq!(parsed[0].provider, "Vodafone UK");
        assert_eq!(parsed[0].name, "UK eSIM");
    }
}
