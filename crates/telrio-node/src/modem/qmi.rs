//! Qualcomm QMI control channel (`QMUX` framing) over `/dev/wwan*qmi*`, `/dev/cdc-wdm*`, or
//! `qmi-proxy` (`\0qmi-proxy`):
//! - `UIM` (`0x0B`): physical SIM/eUICC hot-plug indications (`0x0032`), card status, and ISO 7816-4 APDUs
//! - `DMS` (`0x02`): hardware identity, IMEI, and radio operating mode (`0x002D` / `0x002E`)
//! - `WDA` (`0x1A`) & `WDS` (`0x01`): link-layer framing (`802-3` vs `raw-ip`), hardware data-port
//!   binding (`SIO` / `QMAP` / `IPA`), 3GPP IMS P-CSCF PCO profile setup, and PDN bearer lifecycle.
//!
//! `Qmi` holds one persistent UIM client id (and any active WDS bearer handle) across the
//! lifetime of the port, releasing them cleanly on drop or reconnect.

use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::hex;
use crate::modem::at::log_exchange;
use crate::modem::baseband::{ContextAddrs, Radio};
use crate::modem::card;
use crate::modem::remoteproc::{RemoteprocMonitor, DEFAULT_REMOTEPROC_SETTLE};
use crate::modem::{netdev_down, netdev_is_ether, netdev_up, RawSlotState};
use telrio_proto::CardFault;

const QMUX_IF_TYPE: u8 = 0x01;
const SVC_CTL: u8 = 0x00;
const SVC_WDS: u8 = 0x01;
const SVC_DMS: u8 = 0x02;
const SVC_UIM: u8 = 0x0B;
const SVC_WDA: u8 = 0x1A;

const CTL_FLAG_RESPONSE: u8 = 0x01;
const SVC_FLAG_RESPONSE: u8 = 0x02;

const CTL_ALLOCATE_CID: u16 = 0x0022;
const CTL_RELEASE_CID: u16 = 0x0023;
#[cfg(any(target_os = "linux", test))]
const CTL_INTERNAL_PROXY_OPEN: u16 = 0xFF00;

const WDS_START_NETWORK_INTERFACE: u16 = 0x0020;
const WDS_STOP_NETWORK_INTERFACE: u16 = 0x0021;
const WDS_GET_PKT_SRVC_STATUS: u16 = 0x0022;
const WDS_CREATE_PROFILE: u16 = 0x0027;
const WDS_MODIFY_PROFILE_SETTINGS: u16 = 0x0028;
const WDS_GET_PROFILE_LIST: u16 = 0x002A;
const WDS_GET_PROFILE_SETTINGS: u16 = 0x002B;
const WDS_GET_CURRENT_SETTINGS: u16 = 0x002D;
const WDS_SET_CLIENT_IP_FAMILY_PREF: u16 = 0x004D;
const WDS_BIND_DATA_PORT: u16 = 0x0089;
const WDS_BIND_MUX_DATA_PORT: u16 = 0x00A2;
const SIO_PORT_A2_MUX_RMNET_0: u16 = 0x0E04;

const WDA_SET_DATA_FORMAT: u16 = 0x0020;
const WDA_GET_DATA_FORMAT: u16 = 0x0021;

const DMS_GET_MANUFACTURER: u16 = 0x0021;
const DMS_GET_MODEL: u16 = 0x0022;
const DMS_GET_REVISION: u16 = 0x0023;
const DMS_GET_IDS: u16 = 0x0025;
const DMS_GET_OPERATING_MODE: u16 = 0x002D;
const DMS_SET_OPERATING_MODE: u16 = 0x002E;

const UIM_EVENT_REG: u16 = 0x002E;
const UIM_GET_CARD_STATUS: u16 = 0x002F;
const UIM_POWER_OFF_SIM: u16 = 0x0030;
const UIM_POWER_ON_SIM: u16 = 0x0031;
const UIM_STATUS_CHANGE_IND: u16 = 0x0032;
const UIM_SEND_APDU: u16 = 0x003B;
const UIM_LOGICAL_CHANNEL: u16 = 0x003F;
const UIM_OPEN_LOGICAL_CHANNEL: u16 = 0x0042;

const MAX_FRAME_BYTES: usize = 8192;
const ANSWER_WAIT: Duration = Duration::from_secs(5);
const SIM_POWER_RECOVERY_COOLDOWN: Duration = Duration::from_secs(15);

/// Why an exchange failed.
#[derive(Debug)]
enum QmiError {
    /// The port is gone, or what comes out of it is no longer QMI: the session is over, and
    /// the next use opens a new one.
    Link(String),
    /// The modem refused, answered something else than was asked, or did not answer in time.
    /// The session is as good as it was.
    Refused(String),
}

impl From<QmiError> for String {
    fn from(e: QmiError) -> Self {
        match e {
            QmiError::Link(why) | QmiError::Refused(why) => why,
        }
    }
}

fn refused(why: impl Into<String>) -> QmiError {
    QmiError::Refused(why.into())
}

fn os_error(what: &str) -> QmiError {
    QmiError::Link(format!("QMI {what}: {}", std::io::Error::last_os_error()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QmiCardStatus {
    /// 1-based physical SIM slot number (`1..=5`).
    pub active_slot: u8,
    pub card_present: bool,
    /// Raw `QmiUimCardError` (`shdr[4]`) when `card_state == 2` (`0` otherwise).
    pub card_error: u8,
    pub slot_state: RawSlotState,
    pub usim_aid: Vec<u8>,
    pub isim_aid: Vec<u8>,
}

/// Device manufacturer and model reported over QMI DMS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QmiDeviceIdentity {
    pub manufacturer: String,
    pub model: String,
    pub revision: String,
}

#[derive(Debug, PartialEq, Eq)]
struct DecodedQmux<'a> {
    service: u8,
    client: u8,
    is_response: bool,
    tx_id: u16,
    msg_id: u16,
    tlvs: &'a [u8],
}

/* ------------------------------------------------------------------ pure wire codec */

fn push_tlv(out: &mut Vec<u8>, tlv_type: u8, value: &[u8]) {
    out.push(tlv_type);
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
}

fn encode_ctl_frame(tx_id: u8, msg_id: u16, tlvs: &[u8]) -> Vec<u8> {
    let qmux_len = (5 + 6 + tlvs.len()) as u16;
    let mut out = Vec::with_capacity(1 + usize::from(qmux_len));
    out.push(QMUX_IF_TYPE);
    out.extend_from_slice(&qmux_len.to_le_bytes());
    out.push(0x00); // control point flags
    out.push(SVC_CTL);
    out.push(0x00); // CTL client is always 0
    out.push(0x00); // CTL request flags
    out.push(tx_id);
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
    out.extend_from_slice(tlvs);
    out
}

fn encode_svc_frame(service: u8, client: u8, tx_id: u16, msg_id: u16, tlvs: &[u8]) -> Vec<u8> {
    let qmux_len = (5 + 7 + tlvs.len()) as u16;
    let mut out = Vec::with_capacity(1 + usize::from(qmux_len));
    out.push(QMUX_IF_TYPE);
    out.extend_from_slice(&qmux_len.to_le_bytes());
    out.push(0x00); // control point flags
    out.push(service);
    out.push(client);
    out.push(0x00); // service request flags
    out.extend_from_slice(&tx_id.to_le_bytes());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
    out.extend_from_slice(tlvs);
    out
}

fn decode_qmux_frame(frame: &[u8]) -> Option<DecodedQmux<'_>> {
    if frame.len() < 12 || frame[0] != QMUX_IF_TYPE {
        return None;
    }
    let qmux_len = usize::from(u16::from_le_bytes([frame[1], frame[2]]));
    if frame.len() < 1 + qmux_len {
        return None;
    }
    let service = frame[4];
    let client = frame[5];
    let sdu = &frame[6..1 + qmux_len];
    if service == SVC_CTL {
        if sdu.len() < 6 {
            return None;
        }
        let flags = sdu[0];
        let tx_id = u16::from(sdu[1]);
        let msg_id = u16::from_le_bytes([sdu[2], sdu[3]]);
        let tlv_len = usize::from(u16::from_le_bytes([sdu[4], sdu[5]]));
        let tlvs = sdu.get(6..6 + tlv_len)?;
        Some(DecodedQmux {
            service,
            client,
            is_response: (flags & CTL_FLAG_RESPONSE) != 0,
            tx_id,
            msg_id,
            tlvs,
        })
    } else {
        if sdu.len() < 7 {
            return None;
        }
        let flags = sdu[0];
        let tx_id = u16::from_le_bytes([sdu[1], sdu[2]]);
        let msg_id = u16::from_le_bytes([sdu[3], sdu[4]]);
        let tlv_len = usize::from(u16::from_le_bytes([sdu[5], sdu[6]]));
        let tlvs = sdu.get(7..7 + tlv_len)?;
        Some(DecodedQmux {
            service,
            client,
            is_response: (flags & SVC_FLAG_RESPONSE) != 0,
            tx_id,
            msg_id,
            tlvs,
        })
    }
}

fn find_tlv(mut tlvs: &[u8], target_type: u8) -> Option<&[u8]> {
    while tlvs.len() >= 3 {
        let t = tlvs[0];
        let len = usize::from(u16::from_le_bytes([tlvs[1], tlvs[2]]));
        let val = tlvs.get(3..3 + len)?;
        if t == target_type {
            return Some(val);
        }
        tlvs = &tlvs[3 + len..];
    }
    None
}

fn check_qmi_result(tlvs: &[u8]) -> Result<(), String> {
    let Some(res) = find_tlv(tlvs, 0x02) else {
        return Err("missing QMI result TLV (0x02)".into());
    };
    if res.len() < 4 {
        return Err("truncated QMI result TLV".into());
    }
    let status = u16::from_le_bytes([res[0], res[1]]);
    let err = u16::from_le_bytes([res[2], res[3]]);
    if status == 0 {
        Ok(())
    } else {
        Err(format!("QMI error {err} (status {status})"))
    }
}

fn encode_open_channel_tlvs(slot: u8, aid: &[u8]) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(8 + aid.len());
    let mut aid_val = Vec::with_capacity(1 + aid.len());
    aid_val.push(aid.len() as u8);
    aid_val.extend_from_slice(aid);
    push_tlv(&mut tlvs, 0x10, &aid_val);
    push_tlv(&mut tlvs, 0x01, &[slot]);
    tlvs
}

fn encode_close_channel_tlvs(slot: u8, channel: u8) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(8);
    // Note: QMI UIM Logical Channel (0x003F) encodes Channel ID in TLV 0x11 (not 0x10).
    push_tlv(&mut tlvs, 0x11, &[channel]);
    push_tlv(&mut tlvs, 0x01, &[slot]);
    tlvs
}

fn encode_send_apdu_tlvs(slot: u8, channel: Option<u8>, apdu: &[u8]) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(14 + apdu.len());
    if let Some(ch) = channel.filter(|&c| c != 0) {
        push_tlv(&mut tlvs, 0x10, &[ch]);
    }
    let mut apdu_val = Vec::with_capacity(2 + apdu.len());
    apdu_val.extend_from_slice(&(apdu.len() as u16).to_le_bytes());
    apdu_val.extend_from_slice(apdu);
    push_tlv(&mut tlvs, 0x02, &apdu_val);
    push_tlv(&mut tlvs, 0x01, &[slot]);
    tlvs
}

fn parse_open_channel_tlvs(tlvs: &[u8]) -> Result<u8, String> {
    check_qmi_result(tlvs)?;
    if let Some(sw) = find_tlv(tlvs, 0x11) {
        if sw.len() >= 2 && !card::sw_ok(sw[0], sw[1]) {
            return Err(format!("QMI SELECT AID SW={:02X}{:02X}", sw[0], sw[1]));
        }
    }
    let ch = find_tlv(tlvs, 0x10)
        .and_then(|v| v.first().copied())
        .filter(|&c| (1..=19).contains(&c))
        .ok_or_else(|| "missing valid QMI logical channel ID".to_string())?;
    Ok(ch)
}

fn parse_send_apdu_tlvs(tlvs: &[u8]) -> Result<Vec<u8>, String> {
    check_qmi_result(tlvs)?;
    let raw = find_tlv(tlvs, 0x10).ok_or_else(|| "missing QMI APDU response TLV (0x10)".to_string())?;
    if raw.len() < 2 {
        return Err("truncated QMI APDU response TLV".into());
    }
    let rx_len = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
    let body = raw
        .get(2..2 + rx_len)
        .ok_or_else(|| "QMI APDU response length exceeds TLV".to_string())?;
    if body.len() < 2 {
        return Err("QMI APDU response shorter than SW1 SW2".into());
    }
    Ok(body.to_vec())
}

fn parse_card_status_tlvs(tlvs: &[u8]) -> Result<QmiCardStatus, String> {
    check_qmi_result(tlvs)?;
    parse_card_status_indication_tlvs(tlvs)
}

fn parse_card_status_indication_tlvs(tlvs: &[u8]) -> Result<QmiCardStatus, String> {
    let cs = find_tlv(tlvs, 0x10).ok_or_else(|| "missing QMI Card Status TLV (0x10)".to_string())?;
    if cs.len() < 9 {
        return Err("truncated QMI Card Status header".into());
    }
    let gw_pri = u16::from_le_bytes([cs[0], cs[1]]);
    let num_slots = usize::from(cs[8]);
    let mut pos = 9usize;

    struct SlotEntry {
        slot_no: u8,
        present: bool,
        card_error: u8,
        slot_state: RawSlotState,
        usim_aid: Vec<u8>,
        isim_aid: Vec<u8>,
    }
    let mut slots = Vec::with_capacity(num_slots);

    for idx in 0..num_slots {
        let Some(shdr) = cs.get(pos..pos + 6) else {
            break;
        };
        pos += 6;
        let present = shdr[0] == 1;
        let card_error = if shdr[0] == 2 { shdr[4] } else { 0 };
        let slot_state = match (shdr[0], card_error) {
            (0, _) => RawSlotState::Absent,
            (1, _) => RawSlotState::Present,
            // `QMI_UIM_CARD_ERROR_POSSIBLY_REMOVED (6)`: physical card pulled from tray.
            (2, 6) => RawSlotState::Absent,
            // `QMI_UIM_CARD_ERROR_POWER_DOWN (1)`: slot left powered off; recoverable via `0x0031`.
            (2, 1) => RawSlotState::Busy,
            (2, 2 | 3) => RawSlotState::Fault(CardFault::NoAtr),
            (2, code) => RawSlotState::Fault(CardFault::Access(format!("QMI UIM card error {code}"))),
            _ => RawSlotState::Busy,
        };
        let num_apps = usize::from(shdr[5]);
        let mut usim_aid = Vec::new();
        let mut isim_aid = Vec::new();

        for _ in 0..num_apps {
            let Some(ahdr) = cs.get(pos..pos + 7) else {
                pos = cs.len();
                break;
            };
            pos += 7;
            let app_type = ahdr[0];
            let aid_len = usize::from(ahdr[6]);
            let Some(aid) = cs.get(pos..pos + aid_len) else {
                pos = cs.len();
                break;
            };
            pos += aid_len;
            // Skip univ_pin + pin1(3) + pin2(3) = 7 bytes.
            let Some(_) = cs.get(pos..pos + 7) else {
                pos = cs.len();
                break;
            };
            pos += 7;

            match app_type {
                2 if usim_aid.is_empty() && !aid.is_empty() => usim_aid = aid.to_vec(),
                5 if isim_aid.is_empty() && !aid.is_empty() => isim_aid = aid.to_vec(),
                _ => {}
            }
        }
        slots.push(SlotEntry {
            slot_no: (idx + 1) as u8,
            present,
            card_error,
            slot_state,
            usim_aid,
            isim_aid,
        });
    }

    // `index_gw_primary` encodes `(slot_index << 8) | app_index` when != 0xFFFF.
    let preferred_idx = (gw_pri != 0xFFFF).then(|| usize::from(gw_pri >> 8));
    let chosen = preferred_idx
        .and_then(|i| slots.get(i))
        .filter(|s| s.present)
        .or_else(|| slots.iter().find(|s| s.present))
        .or_else(|| slots.first());

    match chosen {
        Some(s) => Ok(QmiCardStatus {
            active_slot: s.slot_no.max(1),
            card_present: s.present,
            card_error: s.card_error,
            slot_state: s.slot_state.clone(),
            usim_aid: s.usim_aid.clone(),
            isim_aid: s.isim_aid.clone(),
        }),
        None => Ok(QmiCardStatus {
            active_slot: 1,
            card_present: false,
            card_error: 0,
            slot_state: RawSlotState::Absent,
            usim_aid: Vec::new(),
            isim_aid: Vec::new(),
        }),
    }
}

fn parse_wds_profile_indices(tlvs: &[u8]) -> Vec<u8> {
    if check_qmi_result(tlvs).is_err() {
        return Vec::new();
    }
    let Some(list) = find_tlv(tlvs, 0x01) else {
        return Vec::new();
    };
    let Some(&count) = list.first() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(usize::from(count));
    let mut pos = 1usize;
    for _ in 0..count {
        let Some(&[ptype, pindex, name_len]) = list.get(pos..pos + 3) else {
            break;
        };
        pos += 3 + usize::from(name_len);
        if pos > list.len() {
            break;
        }
        if ptype == 0 && pindex > 0 {
            out.push(pindex);
        }
    }
    out
}

fn parse_addr_list<const N: usize, T: PartialEq>(
    raw: Option<&[u8]>,
    decode: impl Fn([u8; N]) -> Option<T>,
) -> Vec<T> {
    let Some(v) = raw else {
        return Vec::new();
    };
    let Some(&cnt) = v.first() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(usize::from(cnt));
    for k in 0..usize::from(cnt) {
        let Some(slice) = v.get(1 + k * N..1 + (k + 1) * N) else {
            break;
        };
        if let Ok(arr) = <[u8; N]>::try_from(slice) {
            if let Some(ip) = decode(arr) {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

fn parse_wds_current_settings(tlvs: &[u8]) -> Result<ContextAddrs, String> {
    check_qmi_result(tlvs)?;
    let local4 = find_tlv(tlvs, 0x1E)
        .and_then(|v| <[u8; 4]>::try_from(v).ok())
        .map(|a| Ipv4Addr::new(a[3], a[2], a[1], a[0]))
        .filter(|ip| !ip.is_unspecified());

    let local6 = find_tlv(tlvs, 0x25)
        .and_then(|v| <[u8; 16]>::try_from(v.get(..16)?).ok())
        .map(Ipv6Addr::from)
        .filter(|ip| !ip.is_unspecified());

    let pcscf6 = parse_addr_list::<16, Ipv6Addr>(find_tlv(tlvs, 0x2E), |octets| {
        let ip = Ipv6Addr::from(octets);
        (!ip.is_unspecified() && !ip.is_unicast_link_local()).then_some(ip)
    });
    let pcscf4 = parse_addr_list::<4, Ipv4Addr>(find_tlv(tlvs, 0x23), |a| {
        let ip = Ipv4Addr::new(a[3], a[2], a[1], a[0]);
        (!ip.is_unspecified()).then_some(ip)
    });

    let pcscf = if local6.is_some() && !pcscf6.is_empty() {
        pcscf6.into_iter().map(IpAddr::V6).collect()
    } else if local4.is_some() && !pcscf4.is_empty() {
        pcscf4.into_iter().map(IpAddr::V4).collect()
    } else if !pcscf6.is_empty() {
        pcscf6.into_iter().map(IpAddr::V6).collect()
    } else {
        pcscf4.into_iter().map(IpAddr::V4).collect()
    };

    Ok(ContextAddrs {
        local4,
        local6,
        pcscf,
    })
}

fn trailing_iface_index(ifname: &str) -> Option<u32> {
    let digits_start = ifname
        .rfind(|c: char| !c.is_ascii_digit())
        .map(|i| i + 1)
        .unwrap_or(0);
    let tail = ifname.get(digits_start..)?;
    (!tail.is_empty()).then(|| tail.parse::<u32>().ok()).flatten()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QmiPortBinding {
    /// Unmultiplexed default data port (legacy single-channel USB QMI `qmi_wwan`).
    Default,
    /// Dedicated hardware A2 BAM-DMUX SIO channel (`WDS_BIND_DATA_PORT = 0x0089`, TLV `0x01`
    /// `u16` = `SIO_PORT_A2_MUX_RMNET_0 + idx`, i.e. `0x0E04..0x0E0B` for `wwan0..wwan7`).
    SioPort(u16),
    /// QMAP / IPA multiplexed virtual endpoint (`WDS_BIND_MUX_DATA_PORT = 0x00A2`, TLV `0x10`
    /// `(ep_type, ep_iface_number)` + TLV `0x11` `mux_id`).
    Mux {
        ep_type: u32,
        ep_iface: u32,
        mux_id: u8,
    },
}

fn netdev_driver_name(ifname: &str) -> Option<(String, String)> {
    let direct = format!("/sys/class/net/{ifname}/device/driver");
    if let Ok(p) = std::fs::read_link(&direct) {
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            return Some((name.to_string(), format!("/sys/class/net/{ifname}")));
        }
    }
    let entries = std::fs::read_dir(format!("/sys/class/net/{ifname}")).ok()?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if s.starts_with("lower_") {
            let lower_sys = format!("/sys/class/net/{ifname}/{s}");
            if let Ok(p) = std::fs::read_link(format!("{lower_sys}/device/driver")) {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    return Some((name.to_string(), lower_sys));
                }
            }
        }
    }
    None
}

/// Detect the QMI WDS data-port binding for `ifname` directly from Linux sysfs driver topology
/// (`bam-dmux`, `ipa`, muxed or unmuxed `qmi_wwan`).
fn detect_qmi_port_binding(ifname: &str) -> QmiPortBinding {
    let read_u32 = |p: &str| -> Option<u32> {
        let s = std::fs::read_to_string(p).ok()?;
        let t = s.trim();
        if let Some(hex_s) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            u32::from_str_radix(hex_s, 16).ok()
        } else {
            t.parse::<u32>().ok()
        }
    };
    let Some((drv, hw_sys)) = netdev_driver_name(ifname) else {
        return QmiPortBinding::Default;
    };
    let mux_sys = read_u32(&format!("/sys/class/net/{ifname}/mux_id"));
    match drv.as_str() {
        "bam-dmux" | "bam_dmux" => {
            if let Some(mux_id) = mux_sys.and_then(|m| u8::try_from(m).ok()) {
                return QmiPortBinding::Mux {
                    ep_type: 4,
                    ep_iface: 0,
                    mux_id,
                };
            }
            if let Some(idx) = trailing_iface_index(ifname)
                .and_then(|i| u16::try_from(i).ok())
                .filter(|&i| i < 8)
            {
                return QmiPortBinding::SioPort(SIO_PORT_A2_MUX_RMNET_0 + idx);
            }
            QmiPortBinding::Default
        }
        "ipa" => {
            let Some(mux_id) = mux_sys
                .or_else(|| trailing_iface_index(ifname).and_then(|n| n.checked_add(1)))
                .and_then(|m| u8::try_from(m).ok())
            else {
                return QmiPortBinding::Default;
            };
            QmiPortBinding::Mux {
                ep_type: 5,
                ep_iface: 0,
                mux_id,
            }
        }
        "qmi_wwan" => {
            let Some(mux_id) = mux_sys.and_then(|m| u8::try_from(m).ok()) else {
                return QmiPortBinding::Default;
            };
            let ep_iface = read_u32(&format!("{hw_sys}/device/bInterfaceNumber")).unwrap_or(0);
            QmiPortBinding::Mux {
                ep_type: 2,
                ep_iface,
                mux_id,
            }
        }
        _ => QmiPortBinding::Default,
    }
}

fn encode_wda_set_data_format_tlvs(want_ether: bool) -> Vec<u8> {
    let llp: u32 = if want_ether { 1 } else { 2 };
    let mut tlvs = Vec::with_capacity(28);
    push_tlv(&mut tlvs, 0x10, &[0x00]); // QoS flow header = disabled
    push_tlv(&mut tlvs, 0x11, &llp.to_le_bytes()); // Link Layer Protocol: 1 = 802-3, 2 = raw-ip
    push_tlv(&mut tlvs, 0x12, &0u32.to_le_bytes()); // UL Data Aggregation = disabled
    push_tlv(&mut tlvs, 0x13, &0u32.to_le_bytes()); // DL Data Aggregation = disabled
    tlvs
}

/* ------------------------------------------------------------------ the port and the session on it */

struct QmiTransport {
    fd: OwnedFd,
    rx_buf: Vec<u8>,
    ctl_tx: u8,
}

impl QmiTransport {
    fn open(path: &str) -> Result<Self, QmiError> {
        #[cfg(target_os = "linux")]
        if let Ok(mut proxy) = Self::connect_qmi_proxy() {
            let mut tlvs = Vec::with_capacity(3 + path.len());
            push_tlv(&mut tlvs, 0x01, path.as_bytes());
            let opened = proxy.ctl_exchange(CTL_INTERNAL_PROXY_OPEN, &tlvs, Duration::from_secs(2));
            if opened.is_ok_and(|resp| check_qmi_result(&resp).is_ok()) {
                return Ok(proxy);
            }
        }
        Self::open_char_dev(path)
    }

    fn on(fd: OwnedFd) -> Self {
        Self {
            fd,
            rx_buf: Vec::with_capacity(512),
            ctl_tx: 0,
        }
    }

    #[cfg(target_os = "linux")]
    fn connect_qmi_proxy() -> Result<Self, QmiError> {
        // SAFETY: a plain socket call; the descriptor is owned from here on.
        let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(os_error("socket"));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        // SAFETY: all zeroes is a valid `sockaddr_un`.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        // The abstract namespace: a leading NUL, then the name, with no NUL after it.
        let name = b"\0qmi-proxy";
        for (dst, &src) in addr.sun_path.iter_mut().zip(name.iter()) {
            *dst = src as libc::c_char;
        }
        let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len()) as libc::socklen_t;
        // SAFETY: `addr` is a `sockaddr_un` of at least `addr_len` bytes.
        let rc = unsafe { libc::connect(fd.as_raw_fd(), (&raw const addr).cast::<libc::sockaddr>(), addr_len) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(os_error("proxy connect"));
        }
        Ok(Self::on(fd))
    }

    fn open_char_dev(path: &str) -> Result<Self, QmiError> {
        let c_path = CString::new(path).map_err(|_| refused("invalid QMI device path"))?;
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: `c_path` is a NUL-terminated C string; the descriptor is owned on success.
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), flags) };
        if raw_fd < 0 {
            return Err(os_error(&format!("open {path}")));
        }
        Ok(Self::on(unsafe { OwnedFd::from_raw_fd(raw_fd) }))
    }

    /// Wait until the descriptor is ready for `events`; `false` on timeout.
    fn wait(&self, events: libc::c_short, timeout: Duration) -> Result<bool, QmiError> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        // SAFETY: one valid `pollfd`.
        match unsafe { libc::poll(&mut pfd, 1, ms) } {
            n if n > 0 => {
                let gone = pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0;
                match gone && pfd.revents & events == 0 {
                    true => Err(QmiError::Link("QMI port hung up".into())),
                    false => Ok(true),
                }
            }
            0 => Ok(false),
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => Ok(false),
            _ => Err(os_error("poll")),
        }
    }

    fn write_frame(&mut self, mut data: &[u8], timeout: Duration) -> Result<(), QmiError> {
        let deadline = Instant::now() + timeout;
        while !data.is_empty() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || !self.wait(libc::POLLOUT, rem)? {
                return Err(QmiError::Link("QMI port takes no data".into()));
            }
            // SAFETY: `data` is valid for `data.len()` bytes.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
            if n > 0 {
                data = &data[n as usize..];
            } else if !matches!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                return Err(os_error("write"));
            }
        }
        Ok(())
    }

    /// The next whole frame that has arrived, if there is one.
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>, QmiError> {
        // A frame begins with the interface type; anything before one is not ours.
        let start = self.rx_buf.iter().position(|&b| b == QMUX_IF_TYPE).unwrap_or(self.rx_buf.len());
        self.rx_buf.drain(..start);
        if self.rx_buf.len() < 3 {
            return Ok(None);
        }
        let total = 1 + usize::from(u16::from_le_bytes([self.rx_buf[1], self.rx_buf[2]]));
        if !(12..=MAX_FRAME_BYTES).contains(&total) {
            return Err(QmiError::Link(format!("QMI port out of step (a frame of {total} bytes)")));
        }
        if self.rx_buf.len() < total {
            return Ok(None);
        }
        Ok(Some(self.rx_buf.drain(..total).collect()))
    }

    /// Send a request and return the TLVs of the answer to it. What else arrives meanwhile
    /// (indications, answers to other clients of a shared port) is passed over.
    fn exchange(
        &mut self,
        request: &[u8],
        (service, client, tx_id, msg_id): (u8, u8, u16, u16),
        timeout: Duration,
    ) -> Result<Vec<u8>, QmiError> {
        self.write_frame(request, timeout)?;
        let deadline = Instant::now() + timeout;
        let mut chunk = [0u8; 2048];
        loop {
            while let Some(raw) = self.next_frame()? {
                let ours = |f: &DecodedQmux| {
                    f.is_response && f.service == service && f.client == client && f.tx_id == tx_id && f.msg_id == msg_id
                };
                if let Some(frame) = decode_qmux_frame(&raw).filter(ours) {
                    return Ok(frame.tlvs.to_vec());
                }
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(refused(format!("no answer to QMI message 0x{msg_id:04X} of service 0x{service:02X}")));
            }
            if !self.wait(libc::POLLIN, rem.min(Duration::from_millis(250)))? {
                continue;
            }
            // SAFETY: `chunk` is valid for `chunk.len()` bytes.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                self.rx_buf.extend_from_slice(&chunk[..n as usize]);
            } else if n == 0 {
                return Err(QmiError::Link("QMI port closed".into()));
            } else if !matches!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) {
                return Err(os_error("read"));
            }
        }
    }

    fn ctl_exchange(&mut self, msg_id: u16, tlvs: &[u8], timeout: Duration) -> Result<Vec<u8>, QmiError> {
        self.ctl_tx = self.ctl_tx.wrapping_add(1).max(1);
        let tx = self.ctl_tx;
        let frame = encode_ctl_frame(tx, msg_id, tlvs);
        self.exchange(&frame, (SVC_CTL, 0, u16::from(tx), msg_id), timeout)
    }

    fn svc_exchange(&mut self, service: u8, client: u8, tx_id: u16, msg_id: u16, tlvs: &[u8], timeout: Duration) -> Result<Vec<u8>, QmiError> {
        let frame = encode_svc_frame(service, client, tx_id, msg_id, tlvs);
        self.exchange(&frame, (service, client, tx_id, msg_id), timeout)
    }

    fn allocate_cid(&mut self, service: u8) -> Result<u8, QmiError> {
        let mut tlvs = Vec::with_capacity(4);
        push_tlv(&mut tlvs, 0x01, &[service]);
        let resp = self.ctl_exchange(CTL_ALLOCATE_CID, &tlvs, Duration::from_secs(3))?;
        check_qmi_result(&resp).map_err(refused)?;
        match find_tlv(&resp, 0x01) {
            Some(&[of_service, cid, ..]) if of_service == service && cid != 0 => Ok(cid),
            _ => Err(refused("the modem gave no QMI client id")),
        }
    }

    fn release_cid(&mut self, service: u8, cid: u8) {
        let mut tlvs = Vec::with_capacity(5);
        push_tlv(&mut tlvs, 0x01, &[service, cid]);
        let _ = self.ctl_exchange(CTL_RELEASE_CID, &tlvs, Duration::from_millis(400));
    }
}

struct ActiveWdsBearer {
    wds_cid: u8,
    pdh: u32,
    addrs: ContextAddrs,
}

/// A UIM client id on an open port, the slot the card is in, and any active QMI WDS IMS bearer.
struct QmiSession {
    transport: QmiTransport,
    uim_cid: u8,
    tx_seq: u16,
    slot: u8,
    wds: Option<ActiveWdsBearer>,
}

impl QmiSession {
    fn open(path: &str) -> Result<(Self, Option<QmiCardStatus>), QmiError> {
        let mut transport = QmiTransport::open(path)?;
        let uim_cid = transport.allocate_cid(SVC_UIM)?;
        let mut sess = Self {
            transport,
            uim_cid,
            tx_seq: 0,
            slot: 1,
            wds: None,
        };
        // Subscribe to QMI UIM physical card & slot status-change indications (`0x0032`) so SIM
        // hot-plug insertion/removal wakes `poll()` on this descriptor immediately.
        let mut reg_tlvs = Vec::with_capacity(8);
        push_tlv(&mut reg_tlvs, 0x01, &1u32.to_le_bytes());
        let _ = sess.uim_call(UIM_EVENT_REG, &reg_tlvs, Duration::from_secs(2));
        let status = sess.card_status().ok();
        Ok((sess, status))
    }

    fn uim_call(&mut self, msg_id: u16, tlvs: &[u8], timeout: Duration) -> Result<Vec<u8>, QmiError> {
        self.tx_seq = self.tx_seq.wrapping_add(1).max(1);
        self.transport.svc_exchange(SVC_UIM, self.uim_cid, self.tx_seq, msg_id, tlvs, timeout)
    }

    fn wds_call(&mut self, wds_cid: u8, msg_id: u16, tlvs: &[u8], timeout: Duration) -> Result<Vec<u8>, QmiError> {
        self.tx_seq = self.tx_seq.wrapping_add(1).max(1);
        self.transport.svc_exchange(SVC_WDS, wds_cid, self.tx_seq, msg_id, tlvs, timeout)
    }

    fn set_dms_operating_mode(&mut self, on: bool) -> Result<(), QmiError> {
        let target: u8 = if on { 0 } else { 1 };
        let cid = self.transport.allocate_cid(SVC_DMS)?;
        let mut tlvs = Vec::with_capacity(4);
        push_tlv(&mut tlvs, 0x01, &[target]);
        let res = self
            .transport
            .svc_exchange(SVC_DMS, cid, 1, DMS_SET_OPERATING_MODE, &tlvs, Duration::from_secs(5))
            .and_then(|resp| check_qmi_result(&resp).map_err(refused));
        self.transport.release_cid(SVC_DMS, cid);
        res
    }

    /// Queries `UIM_GET_CARD_STATUS` and latches the active physical SIM slot.
    fn card_status(&mut self) -> Result<QmiCardStatus, QmiError> {
        let resp = self.uim_call(UIM_GET_CARD_STATUS, &[], ANSWER_WAIT)?;
        let status = parse_card_status_tlvs(&resp).map_err(refused)?;
        self.slot = status.active_slot.max(1);
        Ok(status)
    }

    /// Recover a physical SIM slot latched in `QmiUimCardError` `1` (`PowerDown`), `2` (`PollError`),
    /// `3` (`NoATR`), or `6` (`PossiblyRemoved`, which Qualcomm MSM8916 can keep latched across
    /// re-insertion) via rate-limited QMI UIM slot power control (`0x0030` / `0x0031`).
    fn recover_latched_slot(
        &mut self,
        status: &QmiCardStatus,
        last_recovery: &mut Option<Instant>,
        cooldown: Duration,
    ) -> Option<QmiCardStatus> {
        if status.card_present || !matches!(status.card_error, 1 | 2 | 3 | 6) {
            return None;
        }
        let now = Instant::now();
        if last_recovery.is_some_and(|prev| now.saturating_duration_since(prev) < cooldown) {
            return None;
        }
        *last_recovery = Some(now);

        let slot = status.active_slot.max(1);
        let mut slot_tlvs = Vec::with_capacity(4);
        push_tlv(&mut slot_tlvs, 0x01, &[slot]);
        if status.card_error == 1 {
            // Repair an orphaned powered-down slot directly without powering it off again.
            let _ = self.uim_call(UIM_POWER_ON_SIM, &slot_tlvs, ANSWER_WAIT);
        } else {
            // Always send `UIM_POWER_ON_SIM` even if `UIM_POWER_OFF_SIM` timed out so the slot
            // is never stranded unpowered.
            let _ = self.uim_call(UIM_POWER_OFF_SIM, &slot_tlvs, ANSWER_WAIT);
            std::thread::sleep(Duration::from_millis(200));
            let _ = self.uim_call(UIM_POWER_ON_SIM, &slot_tlvs, ANSWER_WAIT);
        }
        std::thread::sleep(Duration::from_millis(300));
        self.card_status().ok()
    }

    fn stop_wds(&mut self) {
        if let Some(w) = self.wds.take() {
            let mut stop_tlvs = Vec::with_capacity(8);
            push_tlv(&mut stop_tlvs, 0x01, &w.pdh.to_le_bytes());
            let _ = self.wds_call(w.wds_cid, WDS_STOP_NETWORK_INTERFACE, &stop_tlvs, Duration::from_secs(3));
            self.transport.release_cid(SVC_WDS, w.wds_cid);
        }
    }

    fn wds_is_connected(&mut self) -> Option<bool> {
        let wds_cid = self.wds.as_ref()?.wds_cid;
        let resp = self.wds_call(wds_cid, WDS_GET_PKT_SRVC_STATUS, &[], Duration::from_secs(2)).ok()?;
        check_qmi_result(&resp).ok()?;
        let connected = find_tlv(&resp, 0x01).and_then(|v| v.first().copied()) == Some(2);
        if !connected {
            if let Some(w) = self.wds.take() {
                self.transport.release_cid(SVC_WDS, w.wds_cid);
            }
        }
        Some(connected)
    }

    /// Ensure a 3GPP profile for `apn` exists with `PCSCF Address Using PCO` (`TLV 0x1F = 1`) and
    /// `IMCN Flag` (`TLV 0x22 = 1`) enabled so 3GPP networks include P-CSCF in PCO.
    /// Returns `(profile_index, was_modified)`.
    fn ensure_ims_profile(&mut self, wds_cid: u8, apn: &str) -> Result<(u8, bool), QmiError> {
        let mut list_req = Vec::with_capacity(4);
        push_tlv(&mut list_req, 0x10, &[0x00]); // 3GPP
        let list_resp = self.wds_call(wds_cid, WDS_GET_PROFILE_LIST, &list_req, ANSWER_WAIT)?;
        for idx in parse_wds_profile_indices(&list_resp) {
            let mut get_req = Vec::with_capacity(5);
            push_tlv(&mut get_req, 0x01, &[0x00, idx]);
            let Ok(ptlvs) = self.wds_call(wds_cid, WDS_GET_PROFILE_SETTINGS, &get_req, ANSWER_WAIT) else {
                continue;
            };
            if check_qmi_result(&ptlvs).is_err() {
                continue;
            }
            let prof_apn = find_tlv(&ptlvs, 0x14)
                .map(|b| String::from_utf8_lossy(b).trim_matches('\0').to_string())
                .unwrap_or_default();
            if prof_apn.eq_ignore_ascii_case(apn) {
                let pcscf_pco = find_tlv(&ptlvs, 0x1F).and_then(|b| b.first().copied()) == Some(1);
                let imcn = find_tlv(&ptlvs, 0x22).and_then(|b| b.first().copied()) == Some(1);
                let pdp_type = find_tlv(&ptlvs, 0x11).and_then(|b| b.first().copied()).unwrap_or(0);
                if !pcscf_pco || !imcn || pdp_type != 3 {
                    let mut mod_req = Vec::with_capacity(24);
                    push_tlv(&mut mod_req, 0x01, &[0x00, idx]);
                    push_tlv(&mut mod_req, 0x11, &[0x03]); // IPV4V6
                    push_tlv(&mut mod_req, 0x1F, &[0x01]); // PCSCF Address Using PCO = yes
                    push_tlv(&mut mod_req, 0x21, &[0x00]); // PCSCF Address Using DHCP = no
                    push_tlv(&mut mod_req, 0x22, &[0x01]); // IMCN Flag = yes
                    let mod_resp = self.wds_call(wds_cid, WDS_MODIFY_PROFILE_SETTINGS, &mod_req, ANSWER_WAIT)?;
                    check_qmi_result(&mod_resp).map_err(refused)?;
                    return Ok((idx, true));
                }
                return Ok((idx, false));
            }
        }

        let mut create_req = Vec::with_capacity(24 + apn.len());
        push_tlv(&mut create_req, 0x01, &[0x00]); // 3GPP
        push_tlv(&mut create_req, 0x11, &[0x03]); // IPV4V6
        push_tlv(&mut create_req, 0x14, apn.as_bytes());
        push_tlv(&mut create_req, 0x1F, &[0x01]); // PCSCF Address Using PCO
        push_tlv(&mut create_req, 0x21, &[0x00]);
        push_tlv(&mut create_req, 0x22, &[0x01]); // IMCN Flag
        let create_resp = self.wds_call(wds_cid, WDS_CREATE_PROFILE, &create_req, ANSWER_WAIT)?;
        check_qmi_result(&create_resp).map_err(refused)?;
        match find_tlv(&create_resp, 0x01) {
            Some(&[0x00, idx, ..]) if idx > 0 => Ok((idx, false)),
            _ => Err(refused("modem did not return created 3GPP IMS profile index")),
        }
    }

    /// Align the baseband's WDA link-layer framing (`802-3` vs `raw-ip`) with the host kernel
    /// netdev (`ARPHRD_ETHER` vs `ARPHRD_RAWIP`) on non-QMAP interfaces.
    fn ensure_wda_data_format(&mut self, want_ether: bool, binding: QmiPortBinding) {
        if matches!(binding, QmiPortBinding::Mux { .. }) {
            // QMAP aggregation is managed by the host's `rmnet` / muxed `qmi_wwan` layer.
            return;
        }
        let Ok(wda_cid) = self.transport.allocate_cid(SVC_WDA) else {
            return;
        };
        let want_llp: u32 = if want_ether { 1 } else { 2 };
        let read_u32_tlv = |tlvs: &[u8], t: u8| -> Option<u32> {
            find_tlv(tlvs, t)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_le_bytes)
        };
        let already_aligned = self
            .transport
            .svc_exchange(SVC_WDA, wda_cid, 1, WDA_GET_DATA_FORMAT, &[], Duration::from_secs(3))
            .ok()
            .filter(|resp| check_qmi_result(resp).is_ok())
            .is_some_and(|resp| {
                read_u32_tlv(&resp, 0x11) == Some(want_llp)
                    && read_u32_tlv(&resp, 0x12).unwrap_or(0) == 0
                    && read_u32_tlv(&resp, 0x13).unwrap_or(0) == 0
            });
        if !already_aligned {
            let tlvs = encode_wda_set_data_format_tlvs(want_ether);
            let _ = self.transport.svc_exchange(
                SVC_WDA,
                wda_cid,
                2,
                WDA_SET_DATA_FORMAT,
                &tlvs,
                Duration::from_secs(3),
            );
        }
        self.transport.release_cid(SVC_WDA, wda_cid);
    }

    fn start_wds_ims(&mut self, apn: &str, ifname: &str) -> Result<ContextAddrs, QmiError> {
        if self.wds_is_connected() == Some(true) {
            if let Some(w) = &self.wds {
                if !w.addrs.pcscf.is_empty() {
                    let _ = netdev_up(ifname, false);
                    return Ok(w.addrs.clone());
                }
            }
        }
        self.stop_wds();

        // Ensure `ifname` is UP before binding/starting (`bam-dmux` requires `ndo_open` first).
        netdev_up(ifname, false).map_err(refused)?;
        let port_binding = detect_qmi_port_binding(ifname);
        self.ensure_wda_data_format(netdev_is_ether(ifname), port_binding);

        let cfg_cid = self.transport.allocate_cid(SVC_WDS)?;
        let prof_res = self.ensure_ims_profile(cfg_cid, apn);
        self.transport.release_cid(SVC_WDS, cfg_cid);
        let (profile_idx, modified_pco) = prof_res?;

        let mut last_err = String::from("Carrier rejected IMS PDN");
        let mut saw_empty_pcscf = false;

        for ip_family in [6u8, 4u8] {
            let wds_cid = self.transport.allocate_cid(SVC_WDS)?;
            match port_binding {
                QmiPortBinding::Default => {}
                QmiPortBinding::SioPort(port) => {
                    let mut tlvs = Vec::with_capacity(8);
                    push_tlv(&mut tlvs, 0x01, &port.to_le_bytes());
                    let _ = self.wds_call(wds_cid, WDS_BIND_DATA_PORT, &tlvs, Duration::from_secs(3));
                }
                QmiPortBinding::Mux {
                    ep_type,
                    ep_iface,
                    mux_id,
                } => {
                    let mut mux_tlvs = Vec::with_capacity(20);
                    let mut ep_val = [0u8; 8];
                    ep_val[..4].copy_from_slice(&ep_type.to_le_bytes());
                    ep_val[4..].copy_from_slice(&ep_iface.to_le_bytes());
                    push_tlv(&mut mux_tlvs, 0x10, &ep_val);
                    push_tlv(&mut mux_tlvs, 0x11, &[mux_id]);
                    let _ = self.wds_call(wds_cid, WDS_BIND_MUX_DATA_PORT, &mux_tlvs, Duration::from_secs(3));
                }
            }

            let mut ipf_tlvs = Vec::with_capacity(4);
            push_tlv(&mut ipf_tlvs, 0x01, &[ip_family]);
            let _ = self.wds_call(wds_cid, WDS_SET_CLIENT_IP_FAMILY_PREF, &ipf_tlvs, Duration::from_secs(3));

            let mut start_tlvs = Vec::with_capacity(12);
            push_tlv(&mut start_tlvs, 0x31, &[profile_idx]);
            push_tlv(&mut start_tlvs, 0x19, &[ip_family]);
            let start_res = self.wds_call(
                wds_cid,
                WDS_START_NETWORK_INTERFACE,
                &start_tlvs,
                Duration::from_secs(15),
            );
            let pdh = match start_res {
                Ok(resp) => match check_qmi_result(&resp) {
                    Ok(()) => find_tlv(&resp, 0x01)
                        .and_then(|v| <[u8; 4]>::try_from(v).ok())
                        .map(u32::from_le_bytes),
                    Err(e) => {
                        last_err = e;
                        None
                    }
                },
                Err(QmiError::Refused(e)) => {
                    last_err = e;
                    None
                }
                Err(e @ QmiError::Link(_)) => {
                    self.transport.release_cid(SVC_WDS, wds_cid);
                    return Err(e);
                }
            };

            let Some(pdh) = pdh else {
                self.transport.release_cid(SVC_WDS, wds_cid);
                continue;
            };

            let mut settings_req = Vec::with_capacity(8);
            push_tlv(&mut settings_req, 0x10, &0x0001_FFFFu32.to_le_bytes());
            let settings_res = self
                .wds_call(wds_cid, WDS_GET_CURRENT_SETTINGS, &settings_req, ANSWER_WAIT)
                .and_then(|resp| parse_wds_current_settings(&resp).map_err(refused));

            match settings_res {
                Ok(addrs) if !addrs.pcscf.is_empty() => {
                    self.wds = Some(ActiveWdsBearer {
                        wds_cid,
                        pdh,
                        addrs: addrs.clone(),
                    });
                    return Ok(addrs);
                }
                Ok(_) => {
                    let mut stop_tlvs = Vec::with_capacity(8);
                    push_tlv(&mut stop_tlvs, 0x01, &pdh.to_le_bytes());
                    let _ = self.wds_call(wds_cid, WDS_STOP_NETWORK_INTERFACE, &stop_tlvs, Duration::from_secs(3));
                    self.transport.release_cid(SVC_WDS, wds_cid);
                    saw_empty_pcscf = true;
                    last_err = "No P-CSCF provided by carrier".into();
                }
                Err(QmiError::Refused(e)) => {
                    let mut stop_tlvs = Vec::with_capacity(8);
                    push_tlv(&mut stop_tlvs, 0x01, &pdh.to_le_bytes());
                    let _ = self.wds_call(wds_cid, WDS_STOP_NETWORK_INTERFACE, &stop_tlvs, Duration::from_secs(3));
                    self.transport.release_cid(SVC_WDS, wds_cid);
                    last_err = e;
                }
                Err(e @ QmiError::Link(_)) => {
                    self.transport.release_cid(SVC_WDS, wds_cid);
                    return Err(e);
                }
            }
        }

        netdev_down(ifname);
        if modified_pco && saw_empty_pcscf {
            // `TLV 0x1F` (`PCSCF Address Using PCO`) was newly enabled on an already-attached
            // profile whose cached PDN lacked PCO: trigger a non-blocking DMS offline->online
            // re-attach so `serve_volte`'s async attach loop negotiates fresh PCO on the next retry.
            let _ = self.set_dms_operating_mode(false);
            let _ = self.set_dms_operating_mode(true);
            return Err(refused("IMS profile updated for P-CSCF PCO; re-attaching"));
        }
        Err(refused(last_err))
    }
}

impl Drop for QmiSession {
    fn drop(&mut self) {
        self.stop_wds();
        self.transport.release_cid(SVC_UIM, self.uim_cid);
    }
}

/// Qualcomm QMI client (`UIM`, `DMS`, `WDA`, `WDS`); reopens its transport automatically after a
/// port hangup or SoC `remoteproc` recovery.
pub struct Qmi {
    path: String,
    session: Option<QmiSession>,
    /// The card as it was last seen, for when the modem does not say.
    card: Option<QmiCardStatus>,
    rproc: RemoteprocMonitor,
    rproc_gen: Option<u64>,
    last_slot_recovery: Option<Instant>,
}

impl Qmi {
    pub fn open(path: impl Into<String>) -> Result<Self, String> {
        let path = path.into();
        let mut rproc = RemoteprocMonitor::new(DEFAULT_REMOTEPROC_SETTLE);
        let rproc_gen = rproc.check_port(&path, Instant::now())?;
        let (session, card) = QmiSession::open(&path)?;
        Ok(Self {
            path,
            session: Some(session),
            card,
            rproc,
            rproc_gen,
            last_slot_recovery: None,
        })
    }

    fn with_session<T>(&mut self, f: impl FnOnce(&mut QmiSession) -> Result<T, QmiError>) -> Result<T, String> {
        match self.rproc.check_port(&self.path, Instant::now()) {
            Ok(cur_gen) => {
                if self.session.is_some() && cur_gen.is_some() && self.rproc_gen != cur_gen {
                    // The SoC baseband restarted since this session was opened: discard stale CIDs.
                    self.session = None;
                    self.card = None;
                }
                self.rproc_gen = cur_gen;
            }
            Err(why) => {
                self.session = None;
                self.card = None;
                return Err(why);
            }
        }
        let session = match &mut self.session {
            Some(session) => session,
            none => {
                let (session, card) = QmiSession::open(&self.path)?;
                self.card = card.or(self.card.take());
                none.insert(session)
            }
        };
        let result = f(session);
        if matches!(result, Err(QmiError::Link(_))) {
            self.session = None;
            self.card = None;
        }
        Ok(result?)
    }

    /// Refresh and return the active slot's physical card state.
    pub fn slot_state(&mut self) -> Option<RawSlotState> {
        if self.rproc.check_port(&self.path, Instant::now()).is_err() {
            self.session = None;
            self.card = None;
            return Some(RawSlotState::Busy);
        }
        let last_rec = &mut self.last_slot_recovery;
        let res = match &mut self.session {
            Some(s) => s.card_status().map(|mut card| {
                if let Some(recovered) =
                    s.recover_latched_slot(&card, last_rec, SIM_POWER_RECOVERY_COOLDOWN)
                {
                    card = recovered;
                }
                card
            }),
            None => match QmiSession::open(&self.path) {
                Ok((mut s, _)) => {
                    let out = s.card_status().map(|mut card| {
                        if let Some(recovered) =
                            s.recover_latched_slot(&card, last_rec, SIM_POWER_RECOVERY_COOLDOWN)
                        {
                            card = recovered;
                        }
                        card
                    });
                    self.session = Some(s);
                    out
                }
                Err(e) => Err(e),
            },
        };
        match res {
            Ok(card) => {
                if card.card_present {
                    self.last_slot_recovery = None;
                }
                let st = card.slot_state.clone();
                self.card = Some(card);
                Some(st)
            }
            Err(QmiError::Link(_)) => {
                self.session = None;
                self.card = None;
                Some(RawSlotState::PortLost)
            }
            Err(QmiError::Refused(_)) => self.card.as_ref().map(|c| c.slot_state.clone()),
        }
    }

    /// Raw file descriptor of the QMI UIM session so `telrio-sim` can `poll()` directly for
    /// unsolicited `UIM_STATUS_CHANGE_IND (0x0032)` hot-plug events with zero timer polling.
    pub fn raw_fd(&self) -> Option<RawFd> {
        self.session.as_ref().map(|s| s.transport.fd.as_raw_fd())
    }

    /// Non-blocking drain of unsolicited QMI UIM frames when `poll()` reports `POLLIN`/`POLLHUP`.
    /// Returns `true` if a card status change indication or link hangup occurred.
    pub fn drain_hotplug_events(&mut self) -> bool {
        let Some(sess) = &mut self.session else {
            return false;
        };
        let mut chunk = [0u8; 2048];
        let mut saw_status_change = false;
        let mut link_broken = false;
        loop {
            // SAFETY: `chunk` is valid for `chunk.len()` bytes; fd is `O_NONBLOCK`.
            let n = unsafe {
                libc::read(
                    sess.transport.fd.as_raw_fd(),
                    chunk.as_mut_ptr().cast(),
                    chunk.len(),
                )
            };
            if n > 0 {
                sess.transport.rx_buf.extend_from_slice(&chunk[..n as usize]);
            } else if n == 0 {
                link_broken = true;
                break;
            } else {
                let kind = std::io::Error::last_os_error().kind();
                if matches!(kind, std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) {
                    break;
                }
                link_broken = true;
                break;
            }
        }
        if !link_broken {
            loop {
                match sess.transport.next_frame() {
                    Ok(Some(raw)) => {
                        if let Some(frame) = decode_qmux_frame(&raw) {
                            if !frame.is_response
                                && frame.service == SVC_UIM
                                && frame.msg_id == UIM_STATUS_CHANGE_IND
                            {
                                saw_status_change = true;
                                if let Ok(status) = parse_card_status_indication_tlvs(frame.tlvs) {
                                    sess.slot = status.active_slot.max(1);
                                    self.card = Some(status);
                                }
                            } else if !frame.is_response
                                && frame.service == SVC_WDS
                                && frame.msg_id == WDS_GET_PKT_SRVC_STATUS
                                && find_tlv(frame.tlvs, 0x01).and_then(|v| v.first().copied()) == Some(1)
                            {
                                if let Some(w) = sess.wds.take() {
                                    sess.transport.release_cid(SVC_WDS, w.wds_cid);
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        link_broken = true;
                        break;
                    }
                }
            }
        }
        if link_broken {
            self.session = None;
            self.card = None;
            return true;
        }
        saw_status_change
    }

    /// The USIM and ISIM application identifiers of the card in the active slot.
    pub fn card_applications(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        if let Ok(card) = self.with_session(|s| s.card_status()) {
            self.card = Some(card);
        }
        let card = self.card.clone()?;
        (!card.usim_aid.is_empty() || !card.isim_aid.is_empty()).then_some((card.usim_aid, card.isim_aid))
    }

    pub fn open_logical_channel(&mut self, aid: &[u8]) -> Result<u8, String> {
        let started = Instant::now();
        let res = self.with_session(|s| {
            let tlvs = encode_open_channel_tlvs(s.slot, aid);
            let resp = s.uim_call(UIM_OPEN_LOGICAL_CHANNEL, &tlvs, ANSWER_WAIT)?;
            parse_open_channel_tlvs(&resp).map_err(refused)
        });
        let shown = res.as_ref().map(|ch| format!("ch={ch}")).map_err(String::clone);
        log_exchange("QMI-OPEN", &hex::encode_upper(aid), started, &shown);
        res
    }

    pub fn close_logical_channel(&mut self, channel: u8) {
        let _ = self.with_session(|s| {
            let tlvs = encode_close_channel_tlvs(s.slot, channel);
            let resp = s.uim_call(UIM_LOGICAL_CHANNEL, &tlvs, Duration::from_secs(3))?;
            check_qmi_result(&resp).map_err(refused)
        });
    }

    /// One APDU on a logical channel the modem opened (`None`: the basic channel). Returns
    /// the response data followed by SW1 SW2.
    pub fn send_apdu(&mut self, channel: Option<u8>, apdu: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let started = Instant::now();
        let res = self.with_session(|s| {
            let tlvs = encode_send_apdu_tlvs(s.slot, channel, apdu);
            let resp = s.uim_call(UIM_SEND_APDU, &tlvs, timeout.max(ANSWER_WAIT))?;
            parse_send_apdu_tlvs(&resp).map_err(refused)
        });
        if res.is_err() || log::log_enabled!(log::Level::Trace) {
            let shown = res.as_ref().map(|rx| hex::encode_upper(rx)).map_err(String::clone);
            log_exchange("QMI-APDU", &hex::encode_upper(apdu), started, &shown);
        }
        res
    }

    /// Ask the device management service a few things, under a client id taken for the
    /// occasion: the TLVs of each answer the modem gave and did not refuse.
    fn ask_dms<const N: usize>(&mut self, msg_ids: [u16; N]) -> Option<[Option<Vec<u8>>; N]> {
        self.with_session(|s| {
            let cid = s.transport.allocate_cid(SVC_DMS)?;
            let mut failure = None;
            let mut tx = 0;
            let answers = msg_ids.map(|msg_id| {
                if failure.is_some() { return None; }
                tx += 1;
                match s.transport.svc_exchange(SVC_DMS, cid, tx, msg_id, &[], Duration::from_secs(2)) {
                    Ok(tlvs) => check_qmi_result(&tlvs).is_ok().then_some(tlvs),
                    Err(e @ QmiError::Link(_)) => { failure = Some(e); None }
                    Err(QmiError::Refused(_)) => None,
                }
            });
            s.transport.release_cid(SVC_DMS, cid);
            match failure { Some(e) => Err(e), None => Ok(answers) }
        })
        .ok()
    }

    /// The modem's maker, model and firmware revision, as far as it tells.
    pub fn device_identity(&mut self) -> Option<QmiDeviceIdentity> {
        let text = |answer: &Option<Vec<u8>>| {
            let value = answer.as_deref().and_then(|tlvs| find_tlv(tlvs, 0x01)).unwrap_or_default();
            String::from_utf8_lossy(value).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
        };
        let [manufacturer, model, revision] = self.ask_dms([DMS_GET_MANUFACTURER, DMS_GET_MODEL, DMS_GET_REVISION])?;
        Some(QmiDeviceIdentity {
            manufacturer: text(&manufacturer),
            model: text(&model),
            revision: text(&revision),
        })
    }

    /// The equipment identity (`Get IDs`, TLV `0x11`).
    pub fn imei(&mut self) -> Option<String> {
        let [ids] = self.ask_dms([DMS_GET_IDS])?;
        let imei = String::from_utf8_lossy(find_tlv(&ids?, 0x11)?).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();
        ((14..=16).contains(&imei.len()) && imei.bytes().all(|b| b.is_ascii_digit())).then_some(imei)
    }

    pub fn operating_mode(&mut self) -> Option<Radio> {
        let [ans] = self.ask_dms([DMS_GET_OPERATING_MODE])?;
        let mode = *find_tlv(&ans?, 0x01)?.first()?;
        Some(match mode {
            0 => Radio::On,
            1 => Radio::Flight,
            _ => Radio::Off,
        })
    }

    pub fn set_operating_mode(&mut self, on: bool) -> Result<(), String> {
        self.with_session(|s| s.set_dms_operating_mode(on))
    }

    pub fn has_wds_bearer(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.wds.is_some())
    }

    pub fn wds_context_active(&mut self) -> Option<bool> {
        self.with_session(|s| Ok(s.wds_is_connected())).ok().flatten()
    }

    pub fn wds_context_up(&mut self, apn: &str, ifname: &str) -> Result<ContextAddrs, String> {
        self.with_session(|s| s.start_wds_ims(apn, ifname))
    }

    pub fn wds_context_down(&mut self) {
        if let Some(sess) = &mut self.session {
            sess.stop_wds();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// KAT vectors captured verbatim from `qmicli -v -p -d /dev/wwan0qmi0` on a live Qualcomm
    /// Snapdragon 410 (`msm8916`, `UFI003_CT` baseband, Linux 6.12.1 WWAN + `qmi-proxy`).
    #[test]
    fn kat_qmux_ctl_and_uim_frames_match_live_hardware_bytes() {
        // 1. CTL Internal Proxy Open (0xFF00) for "/dev/wwan0qmi0", tx_id = 1
        let mut proxy_tlvs = Vec::new();
        push_tlv(&mut proxy_tlvs, 0x01, b"/dev/wwan0qmi0");
        let proxy_req = encode_ctl_frame(1, CTL_INTERNAL_PROXY_OPEN, &proxy_tlvs);
        assert_eq!(
            proxy_req,
            hex::decode("011C00000000000100FF1100010E002F6465762F7777616E30716D6930").unwrap()
        );

        let proxy_resp = hex::decode("011200800000010100FF070002040000000000").unwrap();
        let dec = decode_qmux_frame(&proxy_resp).unwrap();
        assert_eq!((dec.service, dec.client, dec.is_response, dec.tx_id, dec.msg_id), (0, 0, true, 1, 0xFF00));
        assert!(check_qmi_result(dec.tlvs).is_ok());

        // 2. CTL Allocate CID (0x0022) for UIM (0x0B), tx_id = 2
        let mut alloc_tlvs = Vec::new();
        push_tlv(&mut alloc_tlvs, 0x01, &[SVC_UIM]);
        let alloc_req = encode_ctl_frame(2, CTL_ALLOCATE_CID, &alloc_tlvs);
        assert_eq!(alloc_req, hex::decode("010F000000000002220004000101000B").unwrap());

        // 3. CTL Release CID (0x0023) for UIM cid = 3, tx_id = 2
        let mut rel_tlvs = Vec::new();
        push_tlv(&mut rel_tlvs, 0x01, &[SVC_UIM, 3]);
        let rel_req = encode_ctl_frame(2, CTL_RELEASE_CID, &rel_tlvs);
        assert_eq!(rel_req, hex::decode("0110000000000002230005000102000B03").unwrap());

        // 4. UIM Open Logical Channel (0x0042) on cid = 2, tx = 1, slot = 1, giffgaff USIM AID
        let usim_aid = hex::decode("A0000000871002FF44FFFF8901010100").unwrap();
        let open_tlvs = encode_open_channel_tlvs(1, &usim_aid);
        let open_req = encode_svc_frame(SVC_UIM, 2, 1, UIM_OPEN_LOGICAL_CHANNEL, &open_tlvs);
        assert_eq!(
            open_req,
            hex::decode(
                "012400000B020001004200180010110010A0000000871002FF44FFFF890101010001010001"
            )
            .unwrap()
        );

        let mut open_resp_tlvs = Vec::new();
        push_tlv(&mut open_resp_tlvs, 0x02, &[0, 0, 0, 0]);
        push_tlv(&mut open_resp_tlvs, 0x11, &[0x90, 0x00]);
        push_tlv(&mut open_resp_tlvs, 0x10, &[0x01]);
        assert_eq!(parse_open_channel_tlvs(&open_resp_tlvs).unwrap(), 1);

        // 5. UIM Send APDU (0x003B) on cid = 3, tx = 1, slot = 1, ch = 2, SELECT EF_IMSI
        let apdu = hex::decode("00A40004026F07").unwrap();
        let send_tlvs = encode_send_apdu_tlvs(1, Some(2), &apdu);
        let send_req = encode_svc_frame(SVC_UIM, 3, 1, UIM_SEND_APDU, &send_tlvs);
        assert_eq!(
            send_req,
            hex::decode("012000000B030001003B00140010010002020900070000A40004026F0701010001").unwrap()
        );

        let mut send_resp_tlvs = Vec::new();
        push_tlv(&mut send_resp_tlvs, 0x02, &[0, 0, 0, 0]);
        push_tlv(&mut send_resp_tlvs, 0x10, &[0x02, 0x00, 0x61, 0x19]);
        assert_eq!(parse_send_apdu_tlvs(&send_resp_tlvs).unwrap(), vec![0x61, 0x19]);

        // 6. UIM Logical Channel close (0x003F) on cid = 3, tx = 1, slot = 1, ch = 2 (TLV 0x11!)
        let close_tlvs = encode_close_channel_tlvs(1, 2);
        let close_req = encode_svc_frame(SVC_UIM, 3, 1, UIM_LOGICAL_CHANNEL, &close_tlvs);
        assert_eq!(
            close_req,
            hex::decode("011400000B030001003F0008001101000201010001").unwrap()
        );

        // Unsolicited indication (svc_flags = 0x04, msg = 0x0043) is distinguished from response.
        let ind_frame =
            hex::decode("011B00800B0304010043000F00130400010000000101000111010002").unwrap();
        let ind_dec = decode_qmux_frame(&ind_frame).unwrap();
        assert!(!ind_dec.is_response);
        assert_eq!(ind_dec.msg_id, 0x0043);
    }

    #[test]
    fn kat_parse_qmi_card_status_extracts_active_slot_and_usim_aid() {
        let card_status_tlv10 = hex::decode(
            "0000FFFFFFFFFFFF010100000000020207020B000010A0000000871002FF44FFFF8901010100\
             0003030A01030A0001000B00000CA000000063504B43532D313500000000000000",
        )
        .unwrap();
        let mut tlvs = Vec::new();
        push_tlv(&mut tlvs, 0x02, &[0, 0, 0, 0]);
        push_tlv(&mut tlvs, 0x15, &[0x01, 0x00]);
        push_tlv(&mut tlvs, 0x11, &[0x01, 0x02]);
        push_tlv(&mut tlvs, 0x10, &card_status_tlv10);

        let parsed = parse_card_status_tlvs(&tlvs).unwrap();
        assert_eq!(parsed.active_slot, 1);
        assert!(parsed.card_present);
        assert_eq!(
            parsed.usim_aid,
            hex::decode("A0000000871002FF44FFFF8901010100").unwrap()
        );
        assert!(parsed.isim_aid.is_empty());
    }

    /// Live wire capture from Qualcomm MSM8916 (`UFI003_CT` baseband) on China Telecom (`460-11`)
    /// after enabling `TLV 0x1F = 1` (`PCSCF Address Using PCO`) on 3GPP `ims` profile.
    #[test]
    fn kat_parse_wds_current_settings_extracts_ipv6_and_pcscf_list() {
        let mut tlvs = Vec::new();
        push_tlv(&mut tlvs, 0x02, &[0x00, 0x00, 0x00, 0x00]);
        push_tlv(
            &mut tlvs,
            0x26,
            &hex::decode("240E05380A26DFEE3982751792938FA540").unwrap(),
        );
        push_tlv(
            &mut tlvs,
            0x25,
            &hex::decode("240E05380A26DFEEA504BEDA94949C5940").unwrap(),
        );
        push_tlv(&mut tlvs, 0x24, &[0x00]);
        push_tlv(
            &mut tlvs,
            0x2E,
            &hex::decode(
                "04\
                 240E00670800000000000000000000F9\
                 240E0067000000000000000000000059\
                 240E0067080000000000000000000088\
                 240E0067080000000000000000000019",
            )
            .unwrap(),
        );
        push_tlv(&mut tlvs, 0x22, &[0x01]);

        let addrs = parse_wds_current_settings(&tlvs).unwrap();
        assert_eq!(addrs.local4, None);
        assert_eq!(
            addrs.local6,
            Some("240e:538:a26:dfee:a504:beda:9494:9c59".parse().unwrap())
        );
        assert_eq!(
            addrs.pcscf,
            vec![
                "240e:67:800::f9".parse::<IpAddr>().unwrap(),
                "240e:67::59".parse::<IpAddr>().unwrap(),
                "240e:67:800::88".parse::<IpAddr>().unwrap(),
                "240e:67:800::19".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(trailing_iface_index("wwan1"), Some(1));
        assert_eq!(trailing_iface_index("rmnet_data0"), Some(0));
    }

    /// KAT vectors captured verbatim from `qmicli -v -d /dev/wwan0qmi0` on Qualcomm MSM8916:
    /// - `WDA Set Data Format (0x0020)` switching `Link Layer Protocol` to `raw-ip` (`2`)
    /// - `WDS Bind Data Port (0x0089)` binding `wwan1` to `a2-mux-rmnet1` (`0x0E05`)
    #[test]
    fn kat_wda_data_format_and_wds_bind_data_port_frames_match_live_hardware() {
        let fmt_tlvs = encode_wda_set_data_format_tlvs(false);
        let fmt_req = encode_svc_frame(SVC_WDA, 1, 2, WDA_SET_DATA_FORMAT, &fmt_tlvs);
        assert_eq!(
            fmt_req,
            hex::decode(
                "012500001A0100020020001900\
                 10010000\
                 11040002000000\
                 12040000000000\
                 13040000000000"
            )
            .unwrap()
        );

        let mut bind_tlvs = Vec::new();
        push_tlv(&mut bind_tlvs, 0x01, &(SIO_PORT_A2_MUX_RMNET_0 + 1).to_le_bytes());
        let bind_req = encode_svc_frame(SVC_WDS, 1, 1, WDS_BIND_DATA_PORT, &bind_tlvs);
        assert_eq!(
            bind_req,
            hex::decode("01110000010100010089000500010200050E").unwrap()
        );
    }

    #[test]
    fn kat_qmi_uim_error_codes_and_sim_power_frames() {
        // Slot 1 error_code=6 (PossiblyRemoved) -> Absent, not Fault!
        let make_err_status = |err_code: u8| {
            let mut tlv10 = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
            tlv10.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, err_code, 0x00]);
            let mut tlvs = Vec::new();
            push_tlv(&mut tlvs, 0x02, &[0, 0, 0, 0]);
            push_tlv(&mut tlvs, 0x10, &tlv10);
            parse_card_status_tlvs(&tlvs).unwrap()
        };

        let removed = make_err_status(6);
        assert_eq!((removed.card_present, removed.card_error, removed.slot_state), (false, 6, RawSlotState::Absent));

        let pwr_down = make_err_status(1);
        assert_eq!((pwr_down.card_present, pwr_down.card_error, pwr_down.slot_state), (false, 1, RawSlotState::Busy));

        let poll_err = make_err_status(2);
        assert!(matches!((poll_err.card_error, &poll_err.slot_state), (2, RawSlotState::Fault(_))));

        let no_atr = make_err_status(3);
        assert!(matches!(no_atr.slot_state, RawSlotState::Fault(_)));

        // UIM Power Off SIM (0x0030) and Power On SIM (0x0031) for slot 1
        let mut slot_tlv = Vec::new();
        push_tlv(&mut slot_tlv, 0x01, &[1]);
        assert_eq!(
            encode_svc_frame(SVC_UIM, 2, 1, UIM_POWER_OFF_SIM, &slot_tlv),
            hex::decode("011000000B020001003000040001010001").unwrap()
        );
        assert_eq!(
            encode_svc_frame(SVC_UIM, 2, 2, UIM_POWER_ON_SIM, &slot_tlv),
            hex::decode("011000000B020002003100040001010001").unwrap()
        );
    }
}
