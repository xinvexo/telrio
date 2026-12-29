//! The UICC: logical channels, the files and applications on the card, and AKA.
//!
//! Everything here speaks ISO 7816-4 APDUs through a `CardLink`: a modem passing them on, or a
//! card reader.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::modem::tlv;

/// A way to exchange APDUs with the card.
pub trait CardLink {
    /// One command APDU as it is, on the channel its CLA byte names. Returns the response data
    /// followed by SW1 SW2.
    fn transmit(&mut self, apdu: &[u8], timeout: Duration) -> Result<Vec<u8>, String>;

    /// Have the terminal open a logical channel to `aid` and look after it (`QMI UIM` / `AT+CCHO`).
    /// `None`: the link has no terminal-managed channel service.
    /// `Some(Ok(ch))`: channel opened; `Some(Err(why))`: the card or terminal refused (e.g. `SW=6A82`).
    fn open_session(&mut self, _aid: &[u8]) -> Option<Result<u8, String>> {
        None
    }

    fn transmit_session(&mut self, _session: u8, _apdu: &[u8], _timeout: Duration) -> Result<Vec<u8>, String> {
        Err("no terminal-managed channels on this link".into())
    }

    fn close_session(&mut self, _session: u8) {}

    /// Whether terminal-managed logical channels (`open_session`, e.g. QMI UIM) carry proprietary
    /// class bytes (`CLA 80` for GSMA SGP.22 `ISD-R`) directly and should be preferred over basic
    /// channel `MANAGE CHANNEL` (`00 70`).
    fn prefers_managed_channels(&self) -> bool {
        false
    }

    /// Keep other users of the card out until `end`.
    fn begin(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn end(&mut self) {}
}

/// Subscriber identity fields read from 3GPP TS 31.102 USIM and TS 31.103 ISIM elementary files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimIdentity {
    pub imsi: String,
    pub iccid: String,
    pub imei: String,
    pub mcc: String,
    pub mnc: String,
    /// TS 31.103 §4.2.2 `EF_IMPI` (`6F02`), if provisioned on ISIM.
    pub impi: String,
    /// TS 31.103 §4.2.3 `EF_DOMAIN` (`6F03`), if provisioned on ISIM.
    pub domain: String,
    /// TS 31.103 §4.2.4 `EF_IMPU` (`6F04`), first public user identity on ISIM (`sip:` preferred).
    pub impu: String,
    /// TS 31.103 §4.2.15 / TS 31.102 §4.4.2.9 `EF_PSISMSC` (`6FE5`) Public Service Identity of SM-SC.
    pub psi_smsc: String,
    /// TS 31.102 §4.2.27 `EF_SMSP` (`6F42`) `TS-Service-Centre-Address`.
    pub smsc: String,
    /// TS 31.102 §4.2.102 `EF_ePDGId` (`6FF3`) Home ePDG FQDN or IP literal, if provisioned on USIM.
    pub epdg: String,
    pub usim_aid: Vec<u8>,
    pub isim_aid: Vec<u8>,
}

/// Parameters read from `ADF_ISIM` (3GPP TS 31.103).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IsimParams {
    pub impi: String,
    pub domain: String,
    pub impu: String,
    pub psi_smsc: String,
}

/// Parameters read from `ADF_USIM` and `DF_TELECOM` (3GPP TS 31.102).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsimParams {
    pub psi_smsc: String,
    pub smsc: String,
    pub epdg: String,
}

/// ITU-T E.212 fallback MNC length when `EF_AD` on the USIM does not specify `2` vs `3`:
/// North American (`302` Canada, `310..=316` USA, `334` Mexico) and `722`/`732` 3-digit plans use 3 digits.
pub fn fallback_mnc_len(imsi: &str) -> usize {
    match imsi.get(..3).unwrap_or("") {
        "302" | "310" | "311" | "312" | "313" | "314" | "315" | "316" | "334" | "722" | "732" => 3,
        _ => 2,
    }
}

impl SimIdentity {
    /// The operator's Home ePDG: `EF_ePDGId` (`6FF3`) from USIM when provisioned (TS 31.102 §4.2.102),
    /// else derived per 3GPP TS 23.003 §19.4.2.9.
    pub fn default_epdg_host(&self) -> String {
        if !self.epdg.is_empty() {
            return self.epdg.clone();
        }
        format!("epdg.epc.mnc{:0>3}.mcc{}.pub.3gppnetwork.org", self.mnc, self.mcc)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AkaStatus {
    Ok,
    SyncFailure,
    MacFailure,
    Error,
}

#[derive(Clone, Debug)]
pub struct AkaResult {
    pub status: AkaStatus,
    pub res: Vec<u8>,
    pub ck: [u8; 16],
    pub ik: [u8; 16],
    pub auts: [u8; 14],
    pub sw: u16,
}

impl Default for AkaResult {
    fn default() -> Self {
        Self {
            status: AkaStatus::Error,
            res: Vec::new(),
            ck: [0u8; 16],
            ik: [0u8; 16],
            auts: [0u8; 14],
            sw: 0,
        }
    }
}

/* ------------------------------------------------------------------ channels */

const INS_SELECT: u8 = 0xA4;
const INS_GET_RESPONSE: u8 = 0xC0;
const INS_MANAGE_CHANNEL: u8 = 0x70;

/// A logical channel to an application on the card.
#[derive(Clone, Copy, Debug)]
pub struct Channel {
    /// The terminal's session id when it manages the channel, else `0`.
    session: u8,
    /// The channel number in the CLA byte when we manage it (`0`: the basic channel).
    number: u8,
}

impl Channel {
    pub const BASIC: Channel = Channel {
        session: 0,
        number: 0,
    };
}

/// ETSI TS 102 221 §10.2.1: `90 00` normal ending, or `91 XX` normal ending with a proactive
/// command pending for the terminal.
pub fn sw_ok(sw1: u8, sw2: u8) -> bool {
    (sw1 == 0x90 && sw2 == 0x00) || sw1 == 0x91
}

/// Whether a response ends in a status word that says the command worked.
pub fn ok(rx: &[u8]) -> bool {
    matches!(rx, [.., sw1, sw2] if sw_ok(*sw1, *sw2))
}

/// The response data of a command that worked.
fn data(rx: Result<Vec<u8>, String>) -> Option<Vec<u8>> {
    let mut rx = rx.ok().filter(|rx| ok(rx))?;
    rx.truncate(rx.len() - 2);
    Some(rx)
}

fn cla_on_channel(cla: u8, number: u8) -> u8 {
    match number {
        0 => cla,
        1..=3 => (cla & 0xFC) | number,
        4..=19 => (cla & 0xBC) | 0x40 | (number - 4),
        _ => cla,
    }
}

/// Run `f` with the card to ourselves.
pub fn session<T>(link: &mut dyn CardLink, f: impl FnOnce(&mut dyn CardLink) -> T) -> Result<T, String> {
    link.begin()?;
    let out = f(link);
    link.end();
    Ok(out)
}

/// `MANAGE CHANNEL` on the basic channel, then `SELECT` the application on the new one.
fn open_own_channel(link: &mut dyn CardLink, aid: &[u8]) -> Result<Channel, String> {
    let open = [0x00, INS_MANAGE_CHANNEL, 0x00, 0x00, 0x01];
    let close = |number: u8| [0x00, INS_MANAGE_CHANNEL, 0x80, number, 0x00];
    let mut number = 0;
    for attempt in 0..5 {
        match link.transmit(&open, Duration::from_secs(5)) {
            Ok(rx) if rx.len() == 3 && ok(&rx) && (1..=19).contains(&rx[0]) => {
                number = rx[0];
                break;
            }
            // The card is out of channels: take back the ones an interrupted run left open.
            _ if attempt == 0 => {
                for stale in 1..=6 {
                    let _ = link.transmit(&close(stale), Duration::from_secs(2));
                }
            }
            _ => std::thread::sleep(Duration::from_millis(600)),
        }
    }
    if number == 0 {
        return Err("failed to open UICC logical channel".into());
    }
    let ch = Channel {
        session: 0,
        number,
    };
    let mut select = vec![0x00, INS_SELECT, 0x04, 0x00, aid.len() as u8];
    select.extend_from_slice(aid);
    match exchange(link, &ch, &select, Duration::from_secs(6)) {
        Ok(rx) if ok(&rx) => Ok(ch),
        other => {
            close_channel(link, &ch);
            Err(match other {
                Ok(rx) if rx.len() >= 2 => {
                    let sw = &rx[rx.len() - 2..];
                    format!("SELECT AID rejected with SW={:02X}{:02X}", sw[0], sw[1])
                }
                Ok(rx) => format!("SELECT AID rejected ({rx:02X?})"),
                Err(e) => format!("SELECT AID failed: {e}"),
            })
        }
    }
}

/// Open a logical channel to the application `aid`.
///
/// 3GPP applications (USIM, ISIM) are best left to the terminal, which is asked first.
/// `proprietary` ones (the eUICC's ISD-R, CLA `80`) are opened by ourselves first, because
/// many basebands refuse to carry a foreign class on a channel they manage.
pub fn open_channel(link: &mut dyn CardLink, aid: &[u8], proprietary: bool) -> Result<Channel, String> {
    if !(5..=16).contains(&aid.len()) {
        return Err("invalid ISO 7816 AID length".into());
    }
    let managed = |link: &mut dyn CardLink| match link.open_session(aid) {
        Some(Ok(session)) => Ok(Channel {
            session,
            number: 0,
        }),
        Some(Err(e)) => Err(e),
        None => Err("the terminal has no managed channel service".into()),
    };
    let card_refused_aid = |err: &str| is_aid_refused(err);
    if link.prefers_managed_channels() {
        managed(link)
    } else if proprietary {
        match open_own_channel(link, aid) {
            Ok(ch) => Ok(ch),
            Err(e) if card_refused_aid(&e) => Err(e),
            Err(e1) => managed(link).map_err(|e2| if card_refused_aid(&e2) { e2 } else { e1 }),
        }
    } else {
        match managed(link) {
            Ok(ch) => Ok(ch),
            Err(e) if card_refused_aid(&e) => Err(e),
            Err(_) => open_own_channel(link, aid),
        }
    }
}

pub fn close_channel(link: &mut dyn CardLink, ch: &Channel) {
    if ch.session != 0 {
        link.close_session(ch.session);
    } else if ch.number != 0 {
        let _ = link.transmit(
            &[0x00, INS_MANAGE_CHANNEL, 0x80, ch.number, 0x00],
            Duration::from_secs(3),
        );
    }
}

/// A complete T=0 exchange on `ch`: the command, again with the exact `Le` on `6C xx`, and the
/// `61 xx` continuations collected with `GET RESPONSE`.
pub fn exchange(link: &mut dyn CardLink, ch: &Channel, apdu: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    if apdu.len() < 4 {
        return Err("APDU shorter than 4 bytes".into());
    }
    let send = |link: &mut dyn CardLink, cmd: &[u8]| {
        let rx = match ch.session {
            0 => link.transmit(cmd, timeout),
            session => link.transmit_session(session, cmd, timeout),
        }?;
        if rx.len() < 2 {
            return Err("APDU response without a status word".to_string());
        }
        Ok(rx)
    };
    // A channel the terminal manages gets the class byte untouched.
    let on_channel = |cla: u8| if ch.session != 0 { cla } else { cla_on_channel(cla, ch.number) };

    let mut cmd = apdu.to_vec();
    cmd[0] = on_channel(cmd[0]);
    let mut rx = send(link, &cmd)?;
    if rx[rx.len() - 2] == 0x6C {
        let exact_le = rx[rx.len() - 1];
        // Short APDUs may end in data (case 3) or Le (cases 2 and 4). Replacing
        // the final data byte corrupts a SELECT, AUTHENTICATE or STORE DATA retry.
        match cmd.len() {
            4 => cmd.push(exact_le),
            5 => cmd[4] = exact_le,
            n if n == 5 + usize::from(cmd[4]) => cmd.push(exact_le),
            n if n == 6 + usize::from(cmd[4]) => cmd[n - 1] = exact_le,
            _ => return Err("cannot correct Le of an invalid short APDU".into()),
        }
        rx = send(link, &cmd)?;
    }

    let mut out = Vec::with_capacity(256);
    for _ in 0..64 {
        let (body, sw) = rx.split_at(rx.len() - 2);
        out.extend_from_slice(body);
        if sw[0] != 0x61 {
            out.extend_from_slice(sw);
            return Ok(out);
        }
        let mut get = [on_channel(0x00), INS_GET_RESPONSE, 0x00, 0x00, sw[1]];
        rx = send(link, &get)?;
        if rx[rx.len() - 2] == 0x6C {
            get[4] = rx[rx.len() - 1];
            rx = send(link, &get)?;
        }
    }
    Err("card keeps announcing more response data".into())
}

fn is_aid_refused(err: &str) -> bool {
    let u = err.to_ascii_uppercase();
    u.contains("SW=6A82") || u.contains("SW=6A81") || u.contains("QMI ERROR 45 ")
}

/// Run `f` against the card application `aid`, preferring an isolated logical channel and falling
/// back to `SELECT AID` on the basic channel only when no logical channel can be opened.
fn with_application<T>(
    link: &mut dyn CardLink,
    aid: &[u8],
    prefix: &[u8],
    f: impl FnOnce(&mut dyn CardLink, &Channel) -> T,
) -> Option<T> {
    let target = if aid.is_empty() { prefix } else { aid };
    if !(5..=16).contains(&target.len()) {
        return None;
    }
    match open_channel(link, target, false) {
        Ok(ch) => {
            let out = f(link, &ch);
            close_channel(link, &ch);
            Some(out)
        }
        Err(e) if is_aid_refused(&e) && (target == prefix || prefix.is_empty()) => None,
        Err(_) => {
            if !prefix.is_empty() && target != prefix {
                if let Ok(ch) = open_channel(link, prefix, false) {
                    let out = f(link, &ch);
                    close_channel(link, &ch);
                    return Some(out);
                }
            }
            select_aid_basic(link, target, prefix).then(|| f(link, &Channel::BASIC))
        }
    }
}

fn select_aid_basic(link: &mut dyn CardLink, aid: &[u8], prefix: &[u8]) -> bool {
    let mut by = |id: &[u8]| {
        if !(5..=16).contains(&id.len()) {
            return false;
        }
        let mut select = vec![0x00, INS_SELECT, 0x04, 0x04, id.len() as u8];
        select.extend_from_slice(id);
        exchange(link, &Channel::BASIC, &select, FILE_TIMEOUT).is_ok_and(|rx| ok(&rx))
    };
    (!aid.is_empty() && by(aid)) || (!prefix.is_empty() && aid != prefix && by(prefix))
}

/* ------------------------------------------------------------------ files */

pub const EF_ICCID: u16 = 0x2FE2;
pub const EF_DIR: u16 = 0x2F00;
pub const EF_IMPI: u16 = 0x6F02;
pub const EF_DOMAIN: u16 = 0x6F03;
pub const EF_IMPU: u16 = 0x6F04;
pub const EF_IMSI: u16 = 0x6F07;
pub const EF_AD: u16 = 0x6FAD;
pub const EF_SMSP: u16 = 0x6F42;
pub const EF_PSISMSC: u16 = 0x6FE5;
pub const EF_EPDGID: u16 = 0x6FF3;
const DF_TELECOM: u16 = 0x7F10;
const MF: u16 = 0x3F00;

const USIM_AID_PREFIX: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
const ISIM_AID_PREFIX: [u8; 7] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04];

const FILE_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_SMSP_RECORDS: u8 = 8;
const MAX_IMPU_RECORDS: u8 = 8;
const MAX_PSISMSC_RECORDS: u8 = 4;

fn select_file_on(link: &mut dyn CardLink, ch: &Channel, file: u16) -> Option<Vec<u8>> {
    let [hi, lo] = file.to_be_bytes();
    let rx = exchange(link, ch, &[0x00, INS_SELECT, 0x00, 0x04, 0x02, hi, lo], FILE_TIMEOUT).ok()?;
    if ok(&rx) {
        return Some(rx[..rx.len() - 2].to_vec());
    }
    // Cards rejecting FCP return (`6A 86`) accept `P2 = 0x0C` (no FCP data).
    if matches!(rx[..], [.., 0x6A, 0x86]) {
        let rx2 = exchange(link, ch, &[0x00, INS_SELECT, 0x00, 0x0C, 0x02, hi, lo], FILE_TIMEOUT).ok()?;
        if ok(&rx2) {
            return Some(Vec::new());
        }
    }
    None
}

/// Extract the file size from an ETSI TS 102 221 §11.1.1.4.1 FCP template (`62 -> 80 02 hi lo`).
fn fcp_file_size(fcp: &[u8]) -> Option<usize> {
    let body = match fcp {
        [0x62, rest @ ..] => {
            let (&len_b, after) = rest.split_first()?;
            if len_b < 0x80 {
                after.get(..usize::from(len_b))?
            } else if len_b == 0x81 {
                let (&n, tail) = after.split_first()?;
                tail.get(..usize::from(n))?
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let mut rest = body;
    while let [tag, len, tail @ ..] = rest {
        let len = usize::from(*len);
        let val = tail.get(..len)?;
        if *tag == 0x80 && len >= 2 {
            return Some(usize::from(u16::from_be_bytes([val[len - 2], val[len - 1]])));
        }
        rest = &tail[len..];
    }
    None
}

fn read_binary_on(link: &mut dyn CardLink, ch: &Channel, len: u8) -> Option<Vec<u8>> {
    data(exchange(link, ch, &[0x00, 0xB0, 0x00, 0x00, len], FILE_TIMEOUT))
}

fn read_transparent_on(link: &mut dyn CardLink, ch: &Channel, file: u16, hint_len: u8) -> Option<Vec<u8>> {
    let fcp = select_file_on(link, ch, file)?;
    if hint_len != 0 {
        return read_binary_on(link, ch, hint_len);
    }
    match fcp_file_size(&fcp) {
        Some(0) => None,
        Some(total) => {
            let cap = total.min(512);
            let mut out = Vec::with_capacity(cap);
            while out.len() < cap {
                let off = out.len();
                let chunk = (cap - off).min(255) as u8;
                let part = data(exchange(
                    link,
                    ch,
                    &[0x00, 0xB0, (off >> 8) as u8, (off & 0xFF) as u8, chunk],
                    FILE_TIMEOUT,
                ))?;
                if part.is_empty() {
                    break;
                }
                out.extend_from_slice(&part);
                if part.len() < usize::from(chunk) {
                    break;
                }
            }
            Some(out)
        }
        None => read_binary_on(link, ch, 0),
    }
}

fn scan_records_on<T>(
    link: &mut dyn CardLink,
    ch: &Channel,
    file: u16,
    max_records: u8,
    mut parse: impl FnMut(&[u8]) -> Option<T>,
) -> Option<T> {
    select_file_on(link, ch, file)?;
    for rec_no in 1..=max_records {
        let Ok(rx) = exchange(link, ch, &[0x00, 0xB2, rec_no, 0x04, 0x00], FILE_TIMEOUT) else {
            break;
        };
        match rx[..] {
            [.., 0x6A, 0x83] | [.., 0x94, 0x02] => break,
            [.., sw1, sw2] if sw_ok(sw1, sw2) => {
                if let Some(found) = parse(&rx[..rx.len() - 2]) {
                    return Some(found);
                }
            }
            _ => break,
        }
    }
    None
}

pub fn read_iccid(link: &mut dyn CardLink) -> Option<String> {
    (select_file_on(link, &Channel::BASIC, MF).is_some()
        && select_file_on(link, &Channel::BASIC, EF_ICCID).is_some())
    .then(|| read_binary_on(link, &Channel::BASIC, 10))
    .flatten()
    .and_then(|raw| decode_iccid(&raw))
}

/// The USIM and ISIM application identifiers listed in EF_DIR.
pub fn read_applications(link: &mut dyn CardLink) -> (Vec<u8>, Vec<u8>) {
    if select_file_on(link, &Channel::BASIC, MF).is_none()
        || select_file_on(link, &Channel::BASIC, EF_DIR).is_none()
    {
        return applications(|_| None);
    }
    applications(|n| {
        let rx = exchange(link, &Channel::BASIC, &[0x00, 0xB2, n, 0x04, 0x00], FILE_TIMEOUT).ok()?;
        match rx[..] {
            // Record not found: the list ends here.
            [.., 0x6A, 0x83] | [.., 0x94, 0x02] => None,
            [.., sw1, sw2] if sw_ok(sw1, sw2) => Some(rx[..rx.len() - 2].to_vec()),
            _ => Some(Vec::new()),
        }
    })
}

/// Collect the USIM and ISIM identifiers from EF_DIR, read record by record through `record`
/// (`None` ends the list). A card that lists no USIM gets the identifier prefix all USIMs share.
pub fn applications(mut record: impl FnMut(u8) -> Option<Vec<u8>>) -> (Vec<u8>, Vec<u8>) {
    let (mut usim, mut isim) = (Vec::new(), Vec::new());
    for n in 1..=16 {
        let Some(rec) = record(n) else {
            break;
        };
        if usim.is_empty() {
            usim = aid_in_dir_record(&rec, &USIM_AID_PREFIX).unwrap_or_default();
        }
        if isim.is_empty() {
            isim = aid_in_dir_record(&rec, &ISIM_AID_PREFIX).unwrap_or_default();
        }
    }
    if usim.is_empty() {
        usim = USIM_AID_PREFIX.to_vec();
    }
    (usim, isim)
}

pub fn read_imsi(link: &mut dyn CardLink, usim_aid: &[u8]) -> Option<String> {
    with_application(link, usim_aid, &USIM_AID_PREFIX, |link, ch| {
        read_transparent_on(link, ch, EF_IMSI, 9).and_then(|raw| decode_imsi(&raw))
    })
    .flatten()
}

pub fn read_mnc_len(link: &mut dyn CardLink, usim_aid: &[u8]) -> Option<usize> {
    with_application(link, usim_aid, &USIM_AID_PREFIX, |link, ch| {
        read_transparent_on(link, ch, EF_AD, 4).and_then(|raw| decode_mnc_len(&raw))
    })
    .flatten()
}

pub fn read_smsc(link: &mut dyn CardLink, usim_aid: &[u8]) -> Option<String> {
    with_application(link, usim_aid, &USIM_AID_PREFIX, |link, ch| {
        scan_records_on(link, ch, EF_SMSP, MAX_SMSP_RECORDS, decode_smsp)
    })
    .flatten()
}

/// Read 3GPP TS 31.103 ISIM elementary files (`EF_IMPI`, `EF_DOMAIN`, `EF_IMPU`, `EF_PSISMSC`).
pub fn read_isim_params(link: &mut dyn CardLink, isim_aid: &[u8]) -> Option<IsimParams> {
    if isim_aid.is_empty() {
        return None;
    }
    with_application(link, isim_aid, &ISIM_AID_PREFIX, |link, ch| {
        let impi = read_transparent_on(link, ch, EF_IMPI, 0)
            .and_then(|raw| decode_tlv_80_string(&raw))
            .unwrap_or_default();
        let domain = read_transparent_on(link, ch, EF_DOMAIN, 0)
            .and_then(|raw| decode_home_domain(&raw))
            .unwrap_or_default();
        let mut fallback_impu = String::new();
        let sip_impu = scan_records_on(link, ch, EF_IMPU, MAX_IMPU_RECORDS, |rec| {
            let uri = decode_tlv_80_string(rec)?;
            if uri.to_ascii_lowercase().starts_with("sip:") {
                Some(uri)
            } else {
                if fallback_impu.is_empty() {
                    fallback_impu = uri;
                }
                None
            }
        });
        let impu = sip_impu.unwrap_or(fallback_impu);
        let psi_smsc = scan_records_on(link, ch, EF_PSISMSC, MAX_PSISMSC_RECORDS, decode_psismsc)
            .unwrap_or_default();
        IsimParams {
            impi,
            domain,
            impu,
            psi_smsc,
        }
    })
}

/// Read 3GPP TS 31.102 USIM / `DF_TELECOM` elementary files (`EF_PSISMSC`, `EF_SMSP`, `EF_ePDGId`).
pub fn read_usim_params(link: &mut dyn CardLink, usim_aid: &[u8]) -> UsimParams {
    let mut out = with_application(link, usim_aid, &USIM_AID_PREFIX, |link, ch| {
        let psi_smsc = scan_records_on(link, ch, EF_PSISMSC, MAX_PSISMSC_RECORDS, decode_psismsc)
            .unwrap_or_default();
        let smsc = scan_records_on(link, ch, EF_SMSP, MAX_SMSP_RECORDS, decode_smsp)
            .unwrap_or_default();
        let epdg = read_transparent_on(link, ch, EF_EPDGID, 0)
            .and_then(|raw| decode_epdg_id(&raw))
            .unwrap_or_default();
        UsimParams {
            psi_smsc,
            smsc,
            epdg,
        }
    })
    .unwrap_or_default();

    // TS 31.102 §4.4.2: `EF_PSISMSC` (`6FE5`) and `EF_SMSP` (`6F42`) also reside under `MF/DF_TELECOM` (`7F10`).
    if (out.psi_smsc.is_empty() || out.smsc.is_empty())
        && select_file_on(link, &Channel::BASIC, MF).is_some()
        && select_file_on(link, &Channel::BASIC, DF_TELECOM).is_some()
    {
        if out.psi_smsc.is_empty() {
            out.psi_smsc =
                scan_records_on(link, &Channel::BASIC, EF_PSISMSC, MAX_PSISMSC_RECORDS, decode_psismsc)
                    .unwrap_or_default();
        }
        if out.smsc.is_empty() {
            out.smsc = scan_records_on(link, &Channel::BASIC, EF_SMSP, MAX_SMSP_RECORDS, decode_smsp)
                .unwrap_or_default();
        }
    }
    out
}

/* ------------------------------------------------------------------ decoders */

/// Digits packed two to a byte, low nibble first, with trailing `F` padding.
pub fn bcd_decode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for nibble in bytes.iter().flat_map(|b| [b & 0x0F, b >> 4]) {
        out.push(char::from(b"0123456789ABCDEF"[usize::from(nibble)]));
    }
    out.truncate(out.trim_end_matches('F').len());
    out
}

/// EF_ICCID: ten bytes of BCD.
pub fn decode_iccid(raw: &[u8]) -> Option<String> {
    let iccid = bcd_decode(raw.get(..10)?);
    (18..=20).contains(&iccid.len()).then_some(iccid)
}

/// The application identifier (tag `4F`) starting with `prefix` in an EF_DIR record
/// (application template, tag `61`).
pub fn aid_in_dir_record(mut rec: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    while !rec.is_empty() {
        if rec[0] == 0xFF {
            rec = &rec[1..];
            continue;
        }
        let outer = tlv::next(rec)?;
        rec = outer.rest;
        if outer.tag != [0x61] {
            continue;
        }
        let mut children = outer.value;
        while !children.is_empty() {
            let child = tlv::next(children)?;
            children = child.rest;
            if child.tag == [0x4F] && child.value.len() <= 16 && child.value.starts_with(prefix) {
                return Some(child.value.to_vec());
            }
        }
    }
    None
}

/// TS 31.102 §4.2.2 EF_IMSI: a length, then the IMSI in BCD behind a parity nibble.
pub fn decode_imsi(raw: &[u8]) -> Option<String> {
    let len = usize::from(*raw.first()?);
    if !(2..=8).contains(&len) || raw.len() < 1 + len {
        return None;
    }
    let digits = bcd_decode(&raw[1..1 + len]);
    // The first nibble is not a digit of the IMSI.
    let imsi = digits.get(1..)?;
    ((5..=15).contains(&imsi.len()) && imsi.bytes().all(|b| b.is_ascii_digit())).then(|| imsi.to_string())
}

/// TS 31.102 §4.2.18 EF_AD: the fourth byte says how many digits the MNC has.
pub fn decode_mnc_len(raw: &[u8]) -> Option<usize> {
    let len = usize::from(raw.get(3)? & 0x0F);
    (len == 2 || len == 3).then_some(len)
}

/// TS 31.102 §4.2.27 EF_SMSP: the service centre address of an SMS parameter record.
pub fn decode_smsp(rec: &[u8]) -> Option<String> {
    // The record ends in 28 bytes of parameters; an alpha identifier fills what is before.
    let params = rec.len().checked_sub(28)?;
    // Bit 2 of the indicator clear: the service centre address is present.
    if rec[params] & 0x02 != 0 {
        return None;
    }
    let sc = params + 1 + 12;
    let len = usize::from(rec[sc]);
    if !(2..=11).contains(&len) {
        return None;
    }
    let digits = bcd_decode(&rec[sc + 2..sc + 1 + len]);
    if digits.len() < 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let international = rec[sc + 1] & 0x70 == 0x10;
    Some(if international { format!("+{digits}") } else { digits })
}

/// Iterate `0x80` BER-TLV data objects inside an ISIM/USIM file or record, stopping on `0xFF` padding.
fn iter_tlv_80(mut raw: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let Some((&tag, rest)) = raw.split_first() {
        if tag == 0xFF || tag == 0x00 {
            raw = rest;
            continue;
        }
        let Some((len, after_len)) = (match rest.split_first() {
            Some((&b, tail)) if b < 0x80 => Some((usize::from(b), tail)),
            Some((&0x81, tail)) => tail.split_first().map(|(&n, t)| (usize::from(n), t)),
            Some((&0x82, tail)) if tail.len() >= 2 => {
                Some((usize::from(u16::from_be_bytes([tail[0], tail[1]])), &tail[2..]))
            }
            _ => None,
        }) else {
            break;
        };
        let Some((val, next)) = after_len.split_at_checked(len) else {
            break;
        };
        if tag == 0x80 {
            out.push(val);
        }
        raw = next;
    }
    out
}

/// TS 31.103 §4.2.2 / §4.2.4 (`EF_IMPI`, `EF_IMPU`): UTF-8 NAI or URI wrapped in BER-TLV tag `0x80`.
pub fn decode_tlv_80_string(raw: &[u8]) -> Option<String> {
    iter_tlv_80(raw).into_iter().find_map(|val| {
        let s = std::str::from_utf8(val).ok()?.trim_matches('\0').trim();
        (!s.is_empty() && !s.chars().any(char::is_control)).then(|| s.to_string())
    })
}

/// TS 31.103 §4.2.3 `EF_DOMAIN`: Home Network Domain Name in BER-TLV tag `0x80`.
pub fn decode_home_domain(raw: &[u8]) -> Option<String> {
    let s = decode_tlv_80_string(raw)?;
    let host = s
        .strip_prefix("sip:")
        .or_else(|| s.strip_prefix("SIP:"))
        .unwrap_or(&s)
        .trim_end_matches('.');
    (!host.is_empty() && !host.contains(char::is_whitespace)).then(|| host.to_string())
}

/// TS 31.103 §4.2.15 / TS 31.102 §4.4.2.9 `EF_PSISMSC`: SIP/tel URI in tag `0x80`, or BCD SC address.
pub fn decode_psismsc(rec: &[u8]) -> Option<String> {
    decode_tlv_80_string(rec).or_else(|| decode_smsp(rec))
}

/// TS 31.102 §4.2.102 `EF_ePDGId`: BER-TLV tag `0x80` containing `[address_type, address...]`:
/// `0x00` = UTF-8 FQDN, `0x01` = 4-byte IPv4, `0x02` = 16-byte IPv6.
pub fn decode_epdg_id(raw: &[u8]) -> Option<String> {
    iter_tlv_80(raw).into_iter().find_map(|val| match val {
        [0x00, fqdn @ ..] => {
            let s = std::str::from_utf8(fqdn)
                .ok()?
                .trim_matches(|c: char| c == '\0' || c == '.')
                .trim();
            (!s.is_empty() && !s.chars().any(|c| c.is_control() || c.is_whitespace()))
                .then(|| s.to_string())
        }
        [0x01, a, b, c, d] => {
            let ip = Ipv4Addr::new(*a, *b, *c, *d);
            (!ip.is_unspecified()).then(|| ip.to_string())
        }
        [0x02, addr @ ..] if addr.len() == 16 => {
            let octets: [u8; 16] = addr.try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            (!ip.is_unspecified()).then(|| ip.to_string())
        }
        _ => None,
    })
}

/// TS 23.003 Annex B: fourteen digits of TAC and serial number with their Luhn check digit.
pub fn imei_with_luhn(base14: &str) -> Option<String> {
    if base14.len() != 14 || !base14.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sum: u32 = base14
        .bytes()
        .enumerate()
        .map(|(i, b)| match (u32::from(b - b'0'), i % 2) {
            (d, 0) => d,
            (d, _) => d * 2 / 10 + d * 2 % 10,
        })
        .sum();
    Some(format!("{base14}{}", (10 - sum % 10) % 10))
}

/// An equipment identity for a card that sits in a reader instead of a phone: stable per card.
pub fn reader_imei(iccid: &str, imsi: &str) -> String {
    let seed = if iccid.is_empty() { imsi } else { iccid };
    let digest = crate::ims::crypto::sha256_digest(seed.as_bytes());
    let serial = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    imei_with_luhn(&format!("35290411{serial:06}")).unwrap_or_default()
}

/* ------------------------------------------------------------------ AKA */

const AKA_TIMEOUT: Duration = Duration::from_secs(10);

/// TS 31.102 §7.1.2 response to `AUTHENTICATE` in the 3G security context.
pub fn parse_aka_response(raw: &[u8]) -> Result<AkaResult, String> {
    let [body @ .., sw1, sw2] = raw else {
        return Err("APDU response shorter than 2 bytes".into());
    };
    let mut out = AkaResult {
        sw: u16::from_be_bytes([*sw1, *sw2]),
        ..AkaResult::default()
    };
    if out.sw == 0x9862 {
        out.status = AkaStatus::MacFailure;
        return Ok(out);
    }
    if !sw_ok(*sw1, *sw2) {
        return Err(format!("USIM AUTHENTICATE SW=0x{:04X}", out.sw));
    }
    // Length-prefixed fields after the tag.
    let mut rest = body.get(1..).unwrap_or_default();
    let mut field = |what: &str| {
        let (&len, tail) = rest.split_first().ok_or(format!("malformed USIM {what}"))?;
        let value = tail.get(..usize::from(len)).ok_or(format!("malformed USIM {what}"))?;
        rest = &tail[value.len()..];
        Ok::<_, String>(value)
    };
    match body.first() {
        Some(0xDB) => {
            let res = field("RES")?;
            if !(4..=16).contains(&res.len()) {
                return Err("malformed USIM RES".into());
            }
            out.res = res.to_vec();
            out.ck = field("CK")?.try_into().map_err(|_| "malformed USIM CK")?;
            out.ik = field("IK")?.try_into().map_err(|_| "malformed USIM IK")?;
            out.status = AkaStatus::Ok;
        }
        Some(0xDC) => {
            out.auts = field("AUTS")?.try_into().map_err(|_| "malformed USIM AUTS")?;
            out.status = AkaStatus::SyncFailure;
        }
        Some(other) => return Err(format!("unexpected USIM AUTH tag 0x{other:02X}")),
        None => return Err("empty USIM AUTHENTICATE body".into()),
    }
    Ok(out)
}

/// Run AKA in the application `aid` (a USIM or an ISIM).
pub fn authenticate(link: &mut dyn CardLink, aid: &[u8], rand: &[u8; 16], autn: &[u8; 16]) -> AkaResult {
    // AUTHENTICATE, 3G context: `00 88 00 81 22 | 10 RAND | 10 AUTN | 00`
    let mut apdu = [0u8; 40];
    apdu[..6].copy_from_slice(&[0x00, 0x88, 0x00, 0x81, 0x22, 0x10]);
    apdu[6..22].copy_from_slice(rand);
    apdu[22] = 0x10;
    apdu[23..39].copy_from_slice(autn);
    let (with_le, without_le) = (&apdu[..], &apdu[..39]);
    // Over raw T=0 the command goes without `Le` and the result comes by GET RESPONSE; a card
    // that wants the long form says so by returning nothing.
    let raw = |link: &mut dyn CardLink, ch: &Channel| match exchange(link, ch, without_le, AKA_TIMEOUT) {
        Ok(rx) if rx.len() >= 4 || rx.ends_with(&[0x98, 0x62]) => Ok(rx),
        _ => exchange(link, ch, with_le, AKA_TIMEOUT),
    };

    let answer = session(link, |link| {
        with_application(link, aid, &[], |link, ch| {
            if ch.session != 0 {
                exchange(link, ch, with_le, AKA_TIMEOUT)
                    .or_else(|_| exchange(link, ch, without_le, AKA_TIMEOUT))
            } else {
                raw(link, ch)
            }
        })
        .unwrap_or_else(|| Err("SELECT AID failed".into()))
    });
    match answer {
        Ok(Ok(rx)) => parse_aka_response(&rx).unwrap_or(AkaResult {
            sw: rx.last_chunk::<2>().map_or(0, |sw| u16::from_be_bytes(*sw)),
            ..AkaResult::default()
        }),
        _ => AkaResult::default(),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A card that answers each APDU through a closure.
    pub struct FakeCard<F: FnMut(&[u8]) -> Vec<u8>>(pub F);

    impl<F: FnMut(&[u8]) -> Vec<u8>> CardLink for FakeCard<F> {
        fn transmit(&mut self, apdu: &[u8], _timeout: Duration) -> Result<Vec<u8>, String> {
            Ok((self.0)(apdu))
        }
    }

    #[test]
    fn kat_ef_dir_imsi_luhn_and_smsp_decoders() {
        // EF_DIR application template with the USIM identifier, a label and `FF` padding
        let ef_dir_rec = [
            0x61, 0x18, 0x4F, 0x10, 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x44, 0xFF, 0x12, 0x89, 0x00,
            0x00, 0x01, 0x00, 0x50, 0x04, b'U', b'S', b'I', b'M', 0xFF, 0xFF, 0xFF, 0xFF,
        ];
        assert_eq!(aid_in_dir_record(&ef_dir_rec, &USIM_AID_PREFIX).unwrap(), ef_dir_rec[4..20]);
        assert_eq!(aid_in_dir_record(&ef_dir_rec, &ISIM_AID_PREFIX), None);
        // The record a ZTE modem returned for `AT+CRSM=178,12032,1,4,0`.
        let live = crate::hex::decode("61184F10A0000000871002FFFFFFFF89312E30FF50045553494DFFFFFFFFFFFFFF").unwrap();
        let (usim, isim) = applications(|n| (n == 1).then(|| live.clone()));
        assert_eq!(crate::hex::encode_upper(&usim), "A0000000871002FFFFFFFF89312E30FF");
        assert!(isim.is_empty());
        assert_eq!(applications(|_| None).0, USIM_AID_PREFIX);

        // TS 31.102 §4.2.2 EF_IMSI (an A1 HR profile)
        let ef_imsi = [0x08, 0x29, 0x91, 0x01, 0x11, 0x02, 0x14, 0x73, 0x81];
        assert_eq!(decode_imsi(&ef_imsi).as_deref(), Some("219101120413718"));
        assert_eq!(decode_imsi(&[0x08, 0x29, 0x91]), None);
        assert_eq!(decode_mnc_len(&[0x00, 0x00, 0x00, 0x02]), Some(2));
        assert_eq!(decode_mnc_len(&[0x00, 0x00, 0x00, 0x0F]), None);
        assert_eq!(decode_iccid(&[0x98, 0x44, 0x01, 0x00, 0x04, 0x10, 0x73, 0x15, 0x45, 0x86]).unwrap().len(), 20);

        // TS 23.003 Annex B
        assert_eq!(imei_with_luhn("49015420323751").as_deref(), Some("490154203237518"));
        assert_eq!(reader_imei("8944", "").len(), 15);

        // TS 31.102 §4.2.27 EF_SMSP record with four bytes of alpha identifier
        let mut smsp = vec![0xFFu8; 32];
        smsp[4] = 0xFD; // service centre address present
        smsp[17] = 0x07; // type of address + six BCD octets
        smsp[18] = 0x91; // international
        smsp[19..25].copy_from_slice(&[0x44, 0x77, 0x58, 0x10, 0x06, 0x50]);
        assert_eq!(decode_smsp(&smsp).as_deref(), Some("+447785016005"));
        assert_eq!(decode_smsp(&[0xFF; 32]), None);

        let host = SimIdentity {
            mcc: "234".into(),
            mnc: "15".into(),
            ..Default::default()
        };
        assert_eq!(host.default_epdg_host(), "epdg.epc.mnc015.mcc234.pub.3gppnetwork.org");

        let card_epdg = SimIdentity {
            mcc: "234".into(),
            mnc: "15".into(),
            epdg: "epdg.vodafone.co.uk".into(),
            ..Default::default()
        };
        assert_eq!(card_epdg.default_epdg_host(), "epdg.vodafone.co.uk");

        // TS 31.103 §4.2.2 EF_IMPI, §4.2.3 EF_DOMAIN, §4.2.4 EF_IMPU, §4.2.15 EF_PSISMSC
        let mut ef_impi = vec![0x80, 29];
        ef_impi.extend_from_slice(b"234150123456789@ims.vodafone");
        ef_impi.push(b'1');
        ef_impi.extend_from_slice(&[0xFF; 16]);
        assert_eq!(
            decode_tlv_80_string(&ef_impi).as_deref(),
            Some("234150123456789@ims.vodafone1")
        );

        let mut ef_domain = vec![0x80, 33];
        ef_domain.extend_from_slice(b"ims.mnc015.mcc234.3gppnetwork.org");
        ef_domain.extend_from_slice(&[0xFF; 8]);
        assert_eq!(
            decode_home_domain(&ef_domain).as_deref(),
            Some("ims.mnc015.mcc234.3gppnetwork.org")
        );

        let mut ef_psismsc = vec![0x80, 42];
        ef_psismsc.extend_from_slice(b"sip:smsc@ims.mnc015.mcc234.3gppnetwork.org");
        ef_psismsc.extend_from_slice(&[0xFF; 10]);
        assert_eq!(
            decode_psismsc(&ef_psismsc).as_deref(),
            Some("sip:smsc@ims.mnc015.mcc234.3gppnetwork.org")
        );

        // TS 31.102 §4.2.102 EF_ePDGId: FQDN (`0x00`), IPv4 (`0x01`), IPv6 (`0x02`)
        let mut epdg_fqdn = vec![0x80, 20, 0x00];
        epdg_fqdn.extend_from_slice(b"epdg.operator.co.uk");
        epdg_fqdn.extend_from_slice(&[0xFF; 12]);
        assert_eq!(decode_epdg_id(&epdg_fqdn).as_deref(), Some("epdg.operator.co.uk"));
        assert_eq!(
            decode_epdg_id(&[0x80, 0x05, 0x01, 198, 51, 100, 42, 0xFF]).as_deref(),
            Some("198.51.100.42")
        );
        let mut epdg_v6 = vec![0x80, 17, 0x02];
        epdg_v6.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        assert_eq!(decode_epdg_id(&epdg_v6).as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn correcting_le_preserves_command_data_and_uses_the_same_logical_channel() {
        let command = [0x80, 0xE2, 0x91, 0, 3, 0xBF, 0x20, 0];
        let mut card = FakeCard(|apdu: &[u8]| match apdu {
            [0x81, 0xE2, 0x91, 0, 3, 0xBF, 0x20, 0] => vec![0x6C, 1],
            [0x81, 0xE2, 0x91, 0, 3, 0xBF, 0x20, 0, 1] => vec![1, 0x61, 0],
            [1, 0xC0, 0, 0, 0] => vec![0x6C, 1],
            [1, 0xC0, 0, 0, 1] => vec![2, 0x90, 0],
            _ => panic!("unexpected APDU {apdu:02X?}"),
        });
        let channel = Channel { number: 1, session: 0 };
        assert_eq!(exchange(&mut card, &channel, &command, FILE_TIMEOUT).unwrap(), [1, 2, 0x90, 0]);
    }

    #[test]
    fn t0_exchange_follows_6c_and_61_and_aka_parses_both_outcomes() {
        // A card that wants the exact length first, then hands the data out in two pieces.
        let mut seen = Vec::new();
        let mut card = FakeCard(|apdu: &[u8]| {
            seen.push(apdu.to_vec());
            match apdu {
                [0x00, 0xB2, 0x01, 0x04, 0x00] => vec![0x6C, 0x03],
                [0x00, 0xB2, 0x01, 0x04, 0x03] => vec![0xAA, 0x61, 0x02],
                [0x00, 0xC0, 0x00, 0x00, 0x02] => vec![0xBB, 0xCC, 0x90, 0x00],
                _ => vec![0x6D, 0x00],
            }
        });
        let rx = exchange(&mut card, &Channel::BASIC, &[0x00, 0xB2, 0x01, 0x04, 0x00], FILE_TIMEOUT).unwrap();
        assert_eq!(rx, [0xAA, 0xBB, 0xCC, 0x90, 0x00]);
        assert_eq!(seen.len(), 3);

        // Channel 2 and channel 5 in the class byte.
        assert_eq!((cla_on_channel(0x00, 2), cla_on_channel(0x80, 2)), (0x02, 0x82));
        assert_eq!((cla_on_channel(0x00, 5), cla_on_channel(0x80, 5)), (0x41, 0xC1));

        let mut ok_body = vec![0xDB, 0x08];
        ok_body.extend_from_slice(&[1; 8]);
        ok_body.push(0x10);
        ok_body.extend_from_slice(&[2; 16]);
        ok_body.push(0x10);
        ok_body.extend_from_slice(&[3; 16]);
        ok_body.extend_from_slice(&[0x90, 0x00]);
        let res = parse_aka_response(&ok_body).unwrap();
        assert_eq!((res.status, res.res.len(), res.ck, res.ik), (AkaStatus::Ok, 8, [2; 16], [3; 16]));

        let mut resync = vec![0xDC, 0x0E];
        resync.extend_from_slice(&[7; 14]);
        resync.extend_from_slice(&[0x90, 0x00]);
        let res = parse_aka_response(&resync).unwrap();
        assert_eq!((res.status, res.auts), (AkaStatus::SyncFailure, [7; 14]));
        assert_eq!(parse_aka_response(&[0x98, 0x62]).unwrap().status, AkaStatus::MacFailure);
        assert!(parse_aka_response(&[0x69, 0x82]).is_err());
        assert!(parse_aka_response(&[0xDB, 0x08, 1, 2, 0x90, 0x00]).is_err());

        // The whole exchange against a card with channels: MANAGE CHANNEL, SELECT, AUTHENTICATE
        // without Le, GET RESPONSE, close.
        let aid = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF];
        let answer = ok_body[..ok_body.len() - 2].to_vec();
        let mut log = Vec::new();
        let mut card = FakeCard(|apdu: &[u8]| {
            log.push((apdu[0], apdu[1]));
            match (apdu[0], apdu[1]) {
                (0x00, 0x70) if apdu[2] == 0x00 => vec![0x01, 0x90, 0x00],
                (0x00, 0x70) => vec![0x90, 0x00],
                (0x01, 0xA4) => vec![0x90, 0x00],
                (0x01, 0x88) if apdu.len() == 39 => vec![0x61, answer.len() as u8],
                (0x01, 0xC0) => [&answer[..], &[0x90, 0x00]].concat(),
                _ => vec![0x6D, 0x00],
            }
        });
        let res = authenticate(&mut card, &aid, &[9; 16], &[8; 16]);
        assert_eq!((res.status, res.sw), (AkaStatus::Ok, 0x9000));
        assert_eq!(log, [(0x00, 0x70), (0x01, 0xA4), (0x01, 0x88), (0x01, 0xC0), (0x00, 0x70)]);

        // Multi-record ISIM (record 1 = tel:, record 2 = sip:) & USIM (record 1 = empty FF, record 2 = SMSC)
        let mut selected: u16 = 0;
        let mut smsp_rec2 = [0xFFu8; 28];
        smsp_rec2[0] = 0xFD;
        smsp_rec2[13] = 0x07;
        smsp_rec2[14] = 0x91;
        smsp_rec2[15..21].copy_from_slice(&[0x44, 0x77, 0x58, 0x10, 0x06, 0x50]);

        let mut isim_usim_card = FakeCard(|apdu: &[u8]| match apdu {
            [0x00, 0x70, 0x00, 0x00, 0x01] => vec![0x01, 0x90, 0x00],
            [0x00, 0x70, 0x80, 0x01, 0x00] => vec![0x90, 0x00],
            [0x01, 0xA4, 0x04, ..] => vec![0x90, 0x00],
            [0x01, 0xA4, 0x00, 0x04, 0x02, hi, lo] => {
                selected = u16::from_be_bytes([*hi, *lo]);
                vec![0x90, 0x00]
            }
            [0x01, 0xB0, 0x00, 0x00, _] => match selected {
                EF_IMPI => [b"\x80\x16user@ims.operator.test".as_slice(), &[0x90, 0x00]].concat(),
                EF_DOMAIN => [b"\x80\x11ims.operator.test".as_slice(), &[0x90, 0x00]].concat(),
                EF_EPDGID => [b"\x80\x13\x00epdg.operator.test".as_slice(), &[0x90, 0x00]].concat(),
                _ => vec![0x6A, 0x82],
            },
            [0x01, 0xB2, rec_no, 0x04, _] => match (selected, *rec_no) {
                (EF_IMPU, 1) => [b"\x80\x10tel:+44770090011".as_slice(), &[0x90, 0x00]].concat(),
                (EF_IMPU, 2) => [b"\x80\x1C".as_slice(), b"sip:+44770090011@ims.op.test", &[0x90, 0x00]].concat(),
                (EF_PSISMSC, 1) => [b"\x80\x19sip:smsc@ims.operator.tst".as_slice(), &[0x90, 0x00]].concat(),
                (EF_SMSP, 1) => [&[0xFF; 28][..], &[0x90, 0x00]].concat(),
                (EF_SMSP, 2) => [&smsp_rec2[..], &[0x90, 0x00]].concat(),
                _ => vec![0x6A, 0x83],
            },
            _ => vec![0x6A, 0x82],
        });
        let isim = read_isim_params(&mut isim_usim_card, &ISIM_AID_PREFIX).unwrap();
        assert_eq!(isim.impi, "user@ims.operator.test");
        assert_eq!(isim.domain, "ims.operator.test");
        assert_eq!(isim.impu, "sip:+44770090011@ims.op.test");
        assert_eq!(isim.psi_smsc, "sip:smsc@ims.operator.tst");

        let usim = read_usim_params(&mut isim_usim_card, &USIM_AID_PREFIX);
        assert_eq!(usim.smsc, "+447785016005");
        assert_eq!(usim.epdg, "epdg.operator.test");
    }
}
