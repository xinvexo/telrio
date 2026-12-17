//! Short messages over IMS: the TS 23.040 transfer layer (`SMS-SUBMIT` out, `SMS-DELIVER` and
//! `SMS-STATUS-REPORT` in), the TS 24.011 relay layer that carries it (`RP-DATA`, `RP-ACK`,
//! `RP-ERROR`), the TS 23.038 alphabets, and concatenation of long texts.

pub const SMS_MAX_PARTS: usize = 8;

/// Relative validity period of what we submit: one day (TS 23.040 §9.2.3.12.1).
const VALIDITY_ONE_DAY: u8 = 0xA7;
/// Septets / UTF-16 units of text in a single message, and in each part of a concatenated one.
const GSM7_SINGLE: usize = 160;
const GSM7_PART: usize = 153;
const UCS2_SINGLE: usize = 70;
const UCS2_PART: usize = 67;
const ESC: u8 = 0x1B;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmsDeliver {
    pub is_status_report: bool,
    pub is_sim_data_download: bool,
    pub sender: String,
    pub scts: String,
    pub dcs: u8,
    pub is_concat: bool,
    pub concat_ref: u16,
    pub concat_total: u8,
    pub concat_seq: u8,
    pub text: String,
}

pub enum InboundRp {
    Deliver {
        rp_ref: u8,
        result: Result<SmsDeliver, String>,
    },
    Ack {
        rp_ref: u8,
    },
    Error {
        rp_ref: u8,
        cause: u8,
    },
    Other,
}

/* ------------------------------------------------------------------ addresses */

/// Sanitize a phone number / SMSC address once at the boundary (stripping spaces, punctuation,
/// and macOS/iOS copy-paste directional marks) into canonical `+digits` or `digits`.
pub fn normalize_sms_address(addr: &str) -> Result<String, String> {
    telrio_proto::sanitize_phone_recipient(addr).ok_or_else(|| format!("invalid SMS address '{addr}'"))
}

/// A number as `(digit count, type-of-address octet followed by the swapped-BCD digits)`:
/// international when it starts with `+`, of unknown type otherwise, ISDN numbering plan.
fn encode_number(addr: &str) -> Result<(u8, Vec<u8>), String> {
    let norm = normalize_sms_address(addr)?;
    let (toa, digits) = match norm.strip_prefix('+') {
        Some(d) => (0x91, d),
        None => (0x81, norm.as_str()),
    };
    let mut out = vec![toa];
    for pair in digits.as_bytes().chunks(2) {
        let low = pair[0] - b'0';
        let high = pair.get(1).map_or(0x0F, |d| d - b'0');
        out.push((high << 4) | low);
    }
    Ok((digits.len() as u8, out))
}

/// A TP address field body (after its length, which counts semi-octets): who sent a message.
/// Networks' own senders are often names, packed in the 7-bit alphabet.
fn decode_tp_address(semi_octets: usize, toa: u8, body: &[u8]) -> String {
    if (toa >> 4) & 0x07 == 5 {
        return gsm7_decode(&unpack7(body, 0, semi_octets * 4 / 7));
    }
    let mut out = String::with_capacity(semi_octets + 1);
    if (toa >> 4) & 0x07 == 1 {
        out.push('+');
    }
    let nibbles = body.iter().flat_map(|b| [b & 0x0F, b >> 4]).take(semi_octets);
    out.extend(nibbles.filter_map(|n| match n {
        0..=9 => Some((b'0' + n) as char),
        0x0A => Some('*'),
        0x0B => Some('#'),
        0x0C..=0x0E => Some((b'a' + n - 0x0C) as char),
        _ => None,
    }));
    out
}

/* ------------------------------------------------------------------ TS 23.038 7-bit alphabet */

/// The default alphabet, in code order; `\u{1b}` is the escape to the extension table.
const GSM7_DEFAULT: &str = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u{1b}ÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?\
                            ¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
/// The extension table: the code after the escape, and its character.
const GSM7_EXTENSION: [(u8, char); 10] = [
    (0x0A, '\u{0C}'),
    (0x14, '^'),
    (0x28, '{'),
    (0x29, '}'),
    (0x2F, '\\'),
    (0x3C, '['),
    (0x3D, '~'),
    (0x3E, ']'),
    (0x40, '|'),
    (0x65, '€'),
];

/// `text` as septets, or `None` when it has a character the alphabet lacks.
fn gsm7_encode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if let Some(code) = GSM7_DEFAULT.chars().position(|c| c == ch).filter(|&c| c != usize::from(ESC)) {
            out.push(code as u8);
        } else {
            let (code, _) = GSM7_EXTENSION.iter().find(|(_, c)| *c == ch)?;
            out.extend_from_slice(&[ESC, *code]);
        }
    }
    Some(out)
}

pub(super) fn gsm7_decode(septets: &[u8]) -> String {
    let mut out = String::with_capacity(septets.len());
    let mut it = septets.iter().map(|s| s & 0x7F);
    while let Some(code) = it.next() {
        let ch = if code == ESC {
            match it.next() {
                // An unknown extension code shows as the character of the default table.
                Some(ext) => GSM7_EXTENSION
                    .iter()
                    .find(|(c, _)| *c == ext)
                    .map(|(_, ch)| *ch)
                    .or_else(|| GSM7_DEFAULT.chars().nth(usize::from(ext))),
                None => None,
            }
        } else {
            GSM7_DEFAULT.chars().nth(usize::from(code))
        };
        out.extend(ch);
    }
    out
}

/// Pack septets into `out` (TS 23.038 §6.1.2.1.1) from septet position `skip` of the user
/// data on: `0` for plain text, the header's length in septets when `out` holds a header.
fn pack7(septets: &[u8], skip: usize, out: &mut Vec<u8>) {
    let base = skip * 7;
    out.resize((base + septets.len() * 7).div_ceil(8), 0);
    for (i, &s) in septets.iter().enumerate() {
        let bit = base + i * 7;
        let (byte, shift) = (bit / 8, bit % 8);
        out[byte] |= (s & 0x7F) << shift;
        if shift > 1 {
            out[byte + 1] |= (s & 0x7F) >> (8 - shift);
        }
    }
}

/// `count` septets from packed `data`, starting `skip` septets in.
pub(super) fn unpack7(data: &[u8], skip: usize, count: usize) -> Vec<u8> {
    (skip..skip + count)
        .map_while(|i| {
            let (byte, shift) = (i * 7 / 8, i * 7 % 8);
            let low = *data.get(byte)? >> shift;
            let high = if shift > 1 { data.get(byte + 1).copied().unwrap_or(0) << (8 - shift) } else { 0 };
            Some((low | high) & 0x7F)
        })
        .collect()
}

/* ------------------------------------------------------------------ SMS-SUBMIT */

/// One `SMS-SUBMIT`, complete but for the message reference it is sent under.
#[derive(Clone, Debug)]
pub struct SmsSubmit {
    pub tp_mr: u8,
    udhi: bool,
    /// TP-Destination-Address: digit count, type of address, digits.
    dest: Vec<u8>,
    dcs: u8,
    /// TP-User-Data-Length: septets in the 7-bit alphabet, octets otherwise.
    udl: u8,
    ud: Vec<u8>,
}

impl SmsSubmit {
    /// The TPDU, as it goes into an `RP-DATA` or to a modem.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.dest.len() + self.ud.len());
        // TP-MTI SUBMIT, relative validity period, and the header indication.
        out.push(0x11 | (u8::from(self.udhi) << 6));
        out.push(self.tp_mr);
        out.extend_from_slice(&self.dest);
        out.extend_from_slice(&[0x00, self.dcs, VALIDITY_ONE_DAY, self.udl]);
        out.extend_from_slice(&self.ud);
        out
    }
}

/// The header that marks part `seq` of `total` of the message `concat_ref`.
pub(super) fn concat_header(concat_ref: u8, total: usize, seq: usize) -> [u8; 6] {
    [0x05, 0x00, 0x03, concat_ref, total as u8, seq as u8]
}

/// Cut `units` into parts of at most `limit`, never between the two halves of a pair
/// (`is_lead`: the unit at this index is the first half of one).
pub(super) fn split_parts<T: Copy>(units: &[T], limit: usize, is_lead: impl Fn(T) -> bool) -> Vec<&[T]> {
    let mut parts = Vec::new();
    let mut rest = units;
    while rest.len() > limit {
        let cut = if is_lead(rest[limit - 1]) { limit - 1 } else { limit };
        parts.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    parts.push(rest);
    parts
}

/// `text` for `recipient` as one `SMS-SUBMIT`, or as the parts of a concatenated message: in
/// the 7-bit alphabet when the text allows, in UCS-2 otherwise.
pub fn sms_encode_submit_tpdus(
    recipient: &str,
    text: &str,
    base_mr: u8,
    concat_ref: u8,
) -> Result<Vec<SmsSubmit>, String> {
    let (digits, number) = encode_number(recipient)?;
    let mut dest = vec![digits];
    dest.extend_from_slice(&number);
    let submit = |index: usize, udhi: bool, dcs: u8, udl: usize, ud: Vec<u8>| SmsSubmit {
        tp_mr: base_mr.wrapping_add(index as u8),
        udhi,
        dest: dest.clone(),
        dcs,
        udl: udl as u8,
        ud,
    };

    if let Some(septets) = gsm7_encode(text) {
        if septets.len() <= GSM7_SINGLE {
            let mut ud = Vec::new();
            pack7(&septets, 0, &mut ud);
            return Ok(vec![submit(0, false, 0x00, septets.len(), ud)]);
        }
        // An escape and the code after it stay in the same part.
        let parts = split_parts(&septets, GSM7_PART, |s| s == ESC);
        if parts.len() <= SMS_MAX_PARTS {
            let total = parts.len();
            return Ok(parts
                .into_iter()
                .enumerate()
                .map(|(i, part)| {
                    // Six header octets take seven septets with their fill bit.
                    let mut ud = concat_header(concat_ref, total, i + 1).to_vec();
                    pack7(part, 7, &mut ud);
                    submit(i, true, 0x00, 7 + part.len(), ud)
                })
                .collect());
        }
    }

    let units: Vec<u16> = text.encode_utf16().collect();
    let octets = |units: &[u16]| units.iter().flat_map(|u| u.to_be_bytes()).collect::<Vec<u8>>();
    if units.len() <= UCS2_SINGLE {
        return Ok(vec![submit(0, false, 0x08, units.len() * 2, octets(&units))]);
    }
    let parts = split_parts(&units, UCS2_PART, |u| (0xD800..0xDC00).contains(&u));
    if parts.len() > SMS_MAX_PARTS {
        return Err(format!("SMS exceeds {SMS_MAX_PARTS} segments"));
    }
    let total = parts.len();
    Ok(parts
        .into_iter()
        .enumerate()
        .map(|(i, part)| {
            let mut ud = concat_header(concat_ref, total, i + 1).to_vec();
            ud.extend(octets(part));
            let udl = ud.len();
            submit(i, true, 0x08, udl, ud)
        })
        .collect())
}

/* ------------------------------------------------------------------ SMS-DELIVER */

pub(super) enum Alphabet {
    Gsm7,
    EightBit,
    Ucs2,
}

/// TS 23.038 §4: the alphabet a data coding scheme names.
pub(super) fn alphabet_of(dcs: u8) -> Alphabet {
    match dcs >> 4 {
        // General data coding (and its automatic-deletion twin).
        0x0..=0x7 => match (dcs >> 2) & 0x03 {
            1 => Alphabet::EightBit,
            2 => Alphabet::Ucs2,
            _ => Alphabet::Gsm7,
        },
        // Message waiting indication with UCS-2 text.
        0xE => Alphabet::Ucs2,
        // Data coding / message class.
        0xF if dcs & 0x04 != 0 => Alphabet::EightBit,
        _ => Alphabet::Gsm7,
    }
}

/// Concatenation information elements of a user-data header (8-bit and 16-bit references).
pub(super) fn parse_concat_udh(udh: &[u8], out: &mut SmsDeliver) {
    let mut rest = udh;
    while let [iei, len, tail @ ..] = rest {
        let Some((value, next)) = tail.split_at_checked(usize::from(*len)) else {
            break;
        };
        match (*iei, value) {
            (0x00, [reference, total, seq]) => {
                (out.is_concat, out.concat_ref, out.concat_total, out.concat_seq) =
                    (true, u16::from(*reference), *total, *seq);
            }
            (0x08, [hi, lo, total, seq]) => {
                (out.is_concat, out.concat_ref, out.concat_total, out.concat_seq) =
                    (true, u16::from_be_bytes([*hi, *lo]), *total, *seq);
            }
            _ => {}
        }
        rest = next;
    }
}

/// Seven octets of swapped BCD as `20YY-MM-DD hh:mm:ss` (the SMSC's local time).
fn format_scts(scts: &[u8]) -> String {
    let d = |i: usize| format!("{}{}", scts[i] & 0x0F, scts[i] >> 4);
    format!("20{}-{}-{} {}:{}:{}", d(0), d(1), d(2), d(3), d(4), d(5))
}

fn parse_deliver(tpdu: &[u8]) -> Result<SmsDeliver, String> {
    let short = || "truncated SMS-DELIVER".to_string();
    let udhi = tpdu.first().ok_or_else(short)? & 0x40 != 0;
    let oa_semi = usize::from(*tpdu.get(1).ok_or_else(short)?);
    let oa_end = 3 + oa_semi.div_ceil(2);
    let toa = *tpdu.get(2).ok_or_else(short)?;
    let oa = tpdu.get(3..oa_end).ok_or_else(short)?;
    let [pid, dcs, scts @ .., udl] = tpdu.get(oa_end..oa_end + 10).ok_or_else(short)? else {
        return Err(short());
    };
    let (pid, dcs, udl) = (*pid, *dcs, usize::from(*udl));
    let ud = &tpdu[oa_end + 10..];

    let mut out = SmsDeliver {
        dcs,
        sender: decode_tp_address(oa_semi, toa, oa),
        scts: format_scts(scts),
        ..Default::default()
    };
    // (U)SIM data download: for the card, not for a reader.
    if pid == 0x7F && ((dcs & 0xF3) == 0xF2 || ((dcs & 0xD0) == 0x10 && (dcs & 0x03) == 2)) {
        out.is_sim_data_download = true;
        return Ok(out);
    }

    // With a header, user data starts with its length and the header itself.
    let header_octets = if udhi { 1 + usize::from(*ud.first().ok_or_else(short)?) } else { 0 };
    if udhi {
        parse_concat_udh(ud.get(1..header_octets).ok_or_else(short)?, &mut out);
    }
    out.text = match alphabet_of(dcs) {
        Alphabet::Gsm7 => {
            let skip = (header_octets * 8).div_ceil(7);
            gsm7_decode(&unpack7(ud, skip, udl.saturating_sub(skip)))
        }
        Alphabet::Ucs2 => {
            let body = ud.get(header_octets..udl.min(ud.len())).unwrap_or_default();
            let units: Vec<u16> = body.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
            String::from_utf16_lossy(&units)
        }
        Alphabet::EightBit => {
            let body = ud.get(header_octets..udl.min(ud.len())).unwrap_or_default();
            String::from_utf8_lossy(body).into_owned()
        }
    };
    Ok(out)
}

/// A TPDU from the network: an `SMS-DELIVER`, or a status report (noted, not read).
pub fn sms_parse_mt_tpdu(tpdu: &[u8]) -> Result<SmsDeliver, String> {
    match tpdu.first().map(|b| b & 0x03) {
        Some(0) => parse_deliver(tpdu),
        Some(2) => Ok(SmsDeliver {
            is_status_report: true,
            ..Default::default()
        }),
        Some(other) => Err(format!("unexpected TPDU type {other} from the network")),
        None => Err("empty TPDU".into()),
    }
}

/* ------------------------------------------------------------------ TS 24.011 relay layer */

/// An RPDU from the network: `RP-DATA` with what it carries, `RP-ACK` or `RP-ERROR`.
pub fn sms_parse_inbound_rp(data: &[u8]) -> Result<InboundRp, String> {
    let [mti, rp_ref, rest @ ..] = data else {
        return Err("truncated RPDU".into());
    };
    let rp_ref = *rp_ref;
    Ok(match mti & 0x07 {
        1 => {
            // Originator address (the service centre), an empty destination, user data.
            let tpdu = (|| {
                let (oa_len, rest) = rest.split_first()?;
                let rest = rest.get(usize::from(*oa_len)..)?;
                let (da_len, rest) = rest.split_first()?;
                let rest = rest.get(usize::from(*da_len)..)?;
                let (ud_len, rest) = rest.split_first()?;
                rest.get(..usize::from(*ud_len))
            })();
            let result = match tpdu {
                None | Some([]) => Err("truncated RP-DATA".to_string()),
                Some(tpdu) => sms_parse_mt_tpdu(tpdu),
            };
            InboundRp::Deliver { rp_ref, result }
        }
        3 => InboundRp::Ack { rp_ref },
        5 => InboundRp::Error {
            rp_ref,
            cause: match rest {
                [len, cause, ..] if *len >= 1 => cause & 0x7F,
                _ => 0,
            },
        },
        _ => InboundRp::Other,
    })
}

pub fn sms_build_rp_ack_mo(rp_ref: u8) -> Vec<u8> {
    vec![0x02, rp_ref]
}

pub fn sms_build_rp_error_mo(rp_ref: u8, cause: u8) -> Vec<u8> {
    vec![0x04, rp_ref, 0x01, cause & 0x7F]
}

/// `RP-DATA` from the mobile: no originator, the service centre as destination, the TPDU.
pub fn sms_build_rp_data_mo(rp_ref: u8, smsc: &str, submit: &SmsSubmit) -> Result<Vec<u8>, String> {
    let (_, smsc) = encode_number(smsc)?;
    let tpdu = submit.encode();
    let mut out = Vec::with_capacity(5 + smsc.len() + tpdu.len());
    out.extend_from_slice(&[0x00, rp_ref, 0x00, smsc.len() as u8]);
    out.extend_from_slice(&smsc);
    out.push(tpdu.len() as u8);
    out.extend_from_slice(&tpdu);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::{decode as hex_decode, encode_upper as hex_encode_upper};

    /// What the network would hand us for `submit`: the same user data as an `SMS-DELIVER`
    /// from `sender` in an `RP-DATA`.
    fn as_delivery(submit: &SmsSubmit, sender: &[u8], rp_ref: u8) -> Vec<u8> {
        let mut tpdu = vec![0x04 | (u8::from(submit.udhi) << 6)];
        tpdu.extend_from_slice(sender);
        tpdu.extend_from_slice(&[0x00, submit.dcs, 0x62, 0x21, 0x70, 0x71, 0x50, 0x00, 0x00, submit.udl]);
        tpdu.extend_from_slice(&submit.ud);
        let mut rp = vec![0x01, rp_ref, 0x07, 0x91, 0x44, 0x77, 0x58, 0x10, 0x06, 0x50, 0x00, tpdu.len() as u8];
        rp.extend_from_slice(&tpdu);
        rp
    }

    fn delivered(rp: &[u8]) -> SmsDeliver {
        match sms_parse_inbound_rp(rp).unwrap() {
            InboundRp::Deliver { result, .. } => result.unwrap(),
            _ => panic!("expected RP-DATA"),
        }
    }

    const FROM_NUMBER: [u8; 8] = [0x0C, 0x91, 0x44, 0x77, 0x00, 0x09, 0x10, 0x32];

    #[test]
    fn known_pdus_encode_and_decode() {
        // The classic: "hellohello" to +46708251358 packs to E8329BFD4697D9EC37.
        let parts = sms_encode_submit_tpdus("+46708251358", "hellohello", 0, 1).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(
            hex_encode_upper(&parts[0].encode()),
            "11000B916407281553F80000A70AE8329BFD4697D9EC37"
        );
        // Seven septets fill seven bits short of an octet boundary; eight fill it exactly.
        let seven = sms_encode_submit_tpdus("123", "1234567", 0, 1).unwrap();
        assert_eq!(hex_encode_upper(&seven[0].encode()), "1100038121F30000A70731D98C56B3DD00");
        let eight = sms_encode_submit_tpdus("123", "12345678", 0, 1).unwrap();
        assert_eq!(hex_encode_upper(&eight[0].ud), "31D98C56B3DD70");

        // In an RP-DATA to the service centre.
        let rp = sms_build_rp_data_mo(5, "+447785016005", &parts[0]).unwrap();
        assert_eq!(hex_encode_upper(&rp[..11]), "0005000791447758100650");
        assert_eq!(usize::from(rp[11]), rp.len() - 12);
        assert_eq!(&rp[12..], parts[0].encode());

        // A delivery as networks send it: the classic "hellohello" from 27838890001 (a national
        // number), relayed by the service centre +27381000015.
        let pdu = hex_decode("010007917283010010F5001C040BC87238880900F10000993092516195800AE8329BFD4697D9EC37").unwrap();
        assert_eq!(usize::from(pdu[11]), pdu.len() - 12);
        let msg = delivered(&pdu);
        assert_eq!(msg.sender, "27838890001");
        assert_eq!(msg.scts, "2099-03-29 15:16:59");
        assert_eq!(msg.text, "hellohello");
        assert!(!msg.is_concat && !msg.is_status_report);

        // A sender that is a name: "Vodafone" in the 7-bit alphabet, 14 semi-octets.
        let mut name = Vec::new();
        pack7(&gsm7_encode("Vodafone").unwrap(), 0, &mut name);
        let mut sender = vec![14, 0xD0];
        sender.extend_from_slice(&name);
        let one = &sms_encode_submit_tpdus("1", "Your code is 482913", 0, 1).unwrap()[0];
        let msg = delivered(&as_delivery(one, &sender, 3));
        assert_eq!((msg.sender.as_str(), msg.text.as_str()), ("Vodafone", "Your code is 482913"));

        assert!(matches!(sms_parse_inbound_rp(&[0x03, 0x17]).unwrap(), InboundRp::Ack { rp_ref: 0x17 }));
        assert!(matches!(
            sms_parse_inbound_rp(&[0x05, 0x18, 0x01, 21]).unwrap(),
            InboundRp::Error { rp_ref: 0x18, cause: 21 }
        ));
        assert_eq!(sms_build_rp_ack_mo(9), [0x02, 9]);
        assert_eq!(sms_build_rp_error_mo(9, 0x96), [0x04, 9, 0x01, 0x16]);
        assert!(sms_parse_inbound_rp(&[0x01]).is_err());
        assert!(matches!(
            sms_parse_inbound_rp(&[0x01, 4, 0, 0, 3, 0x04, 0x00]).unwrap(),
            InboundRp::Deliver { rp_ref: 4, result: Err(_) }
        ));
    }

    #[test]
    fn texts_survive_the_round_trip_in_one_part_or_many() {
        let reassemble = |text: &str| -> (usize, u8, String) {
            let parts = sms_encode_submit_tpdus("+447700900123", text, 10, 0x42).unwrap();
            let mut out = String::new();
            for (i, part) in parts.iter().enumerate() {
                assert_eq!(part.tp_mr, 10 + i as u8);
                assert!(part.encode().len() <= 3 + 8 + 4 + 140, "part over 140 octets of user data");
                let msg = delivered(&as_delivery(part, &FROM_NUMBER, 1));
                assert_eq!(msg.sender, "+447700900123");
                assert_eq!(msg.is_concat, parts.len() > 1);
                if msg.is_concat {
                    assert_eq!(
                        (msg.concat_ref, usize::from(msg.concat_total), usize::from(msg.concat_seq)),
                        (0x42, parts.len(), i + 1)
                    );
                }
                out.push_str(&msg.text);
            }
            (parts.len(), parts[0].dcs, out)
        };

        // The 7-bit alphabet with its extension characters, at every size around the limits.
        let alphabet: String = GSM7_DEFAULT.chars().filter(|c| *c != '\u{1b}').collect();
        assert_eq!(reassemble(&alphabet), (1, 0x00, alphabet.clone()));
        assert_eq!(reassemble("Code: 9182 €10 [ok] {a|b}~^\\"), (1, 0x00, "Code: 9182 €10 [ok] {a|b}~^\\".into()));
        for len in [1, 7, 8, 159, 160, 161, 153 * 2, 153 * 2 + 1, 153 * 8] {
            let text: String = "The quick brown fox jumps over the lazy dog. ".chars().cycle().take(len).collect();
            let (parts, dcs, back) = reassemble(&text);
            assert_eq!((parts, dcs), (if len <= 160 { 1 } else { len.div_ceil(153) }, 0x00), "{len} septets");
            assert_eq!(back, text);
        }
        // An escape pair that would straddle two parts moves to the second one whole.
        let straddle = format!("{}€{}", "a".repeat(152), "b".repeat(20));
        assert_eq!(reassemble(&straddle), (2, 0x00, straddle.clone()));
        // More than eight parts is refused, in either alphabet.
        assert!(sms_encode_submit_tpdus("1", &"a".repeat(153 * 8 + 1), 0, 0).is_err());
        assert!(sms_encode_submit_tpdus("1", &"字".repeat(67 * 8 + 1), 0, 0).is_err());
        assert_eq!(sms_encode_submit_tpdus("1", &"字".repeat(67 * 8), 0, 0).unwrap().len(), 8);

        // UCS-2: Chinese, and a surrogate pair at the cut.
        assert_eq!(reassemble("验证码：839201"), (1, 0x08, "验证码：839201".into()));
        let long_cn = "这是一条超过七十个汉字的长短信完整性验证测试，用于确认分段头部与UTF16大端正文在编码和传输过程中不会出现重复字节或截断异常，确保收发逐字完全一致！附加尾部校验码9527。";
        assert_eq!(reassemble(long_cn), (2, 0x08, long_cn.to_string()));
        let emoji = format!("{}😀{}", "字".repeat(66), "尾".repeat(10));
        assert_eq!(reassemble(&emoji), (2, 0x08, emoji.clone()));

        assert_eq!(
            normalize_sms_address("\u{202A}+44 (7700) 900-123\u{202C}").unwrap(),
            "+447700900123"
        );
        assert!(sms_encode_submit_tpdus("not a number", "x", 0, 0).is_err());
    }
}
