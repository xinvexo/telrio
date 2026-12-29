//! Cross-platform UI projections: a gateway's status, software and SIM/eUICC card matrix
//! (`DeviceCardProjection`), dial/SMS ready-line selectors (`ReadyLine`), and local calendar
//! timestamp formatting.

use serde::{Deserialize, Serialize};
use telrio_proto::{
    clean_card_name, find_card_device, format_card_compact, format_card_full, format_record_card,
    CardFault, CardSlot, DeviceStatus, EsimInstallStage, LineAccessMode, LineStage, SimLineStatus,
};

use super::esim::{project_esim_add, EsimAddState, ProjectedEsimAdd};
use super::{ClientPreferences, ProjectedSoftware, SmsThreadKey};
use crate::text::{t, Text};

/// Semantic status tone for UI color mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineTone {
    /// Switched off, or its node is offline.
    Off,
    /// Registered, and staying where it is.
    Ready,
    /// On its way: bringing itself up, waiting for its turn on the card, or leaving the
    /// access it is on for the one chosen for it. A platform shows it as work in progress,
    /// the same way it shows a command that waits for its answer.
    Pending,
    /// The last attempt failed; the next one follows.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedCardRow {
    pub iccid: String,
    pub name: String,
    /// User-assigned on-card nickname (`""` when unset).
    pub nickname: String,
    /// Carrier default profile name (`""` on physical SIMs).
    pub default_name: String,
    pub provider: String,
    pub number: String,
    pub is_esim: bool,
    pub is_current: bool,
    /// The access chosen for the card's line, as the node holds it (`Off`: it has no line):
    /// what a list of the choices shows as the chosen one.
    pub mode: LineAccessMode,
    /// VoLTE can be chosen for this card as things stand: it is the one the modem attaches
    /// with, and the radio is on.
    pub can_volte: bool,
    pub can_switch_profile: bool,
    /// Localized short status label ("VoWiFi ready", "ePDG handshake", ...).
    pub status: String,
    pub tone: LineTone,
    /// A sentence more when there is one to say: what the line waits for, or why it failed.
    pub detail: String,
}

/// A line's state in words (`ProjectedCardRow::status`, `tone` and `detail`). `line` is the
/// line of the row's card, if the card was given one.
fn line_status(dev: &DeviceStatus, line: Option<&SimLineStatus>) -> (String, LineTone, String) {
    let t = t();
    let plain = |status: &str, tone| (status.to_string(), tone, String::new());
    if !dev.online {
        return plain(t.offline, LineTone::Off);
    }
    let Some(line) = line else {
        return plain(t.line_off, LineTone::Off);
    };
    // Distinguish in-progress access transitions (`elsewhere`) from blocked modes (`kept`).
    let elsewhere = line.access != line.mode;
    let kept = elsewhere && !line.mode_unavailable.is_empty();
    let moving = || {
        let in_call = dev.active_calls.iter().any(|call| call.line_iccid == line.iccid);
        let after = if in_call { t.line_moving_after_call } else { "" };
        (t.line_moving(line.mode.name()), LineTone::Pending, after.to_string())
    };
    let why_elsewhere = || t.line_mode_unavailable(line.mode.name(), &line.mode_unavailable, line.access.name());
    // A step on the way up, under which a line that goes for its second choice says why.
    let step = |status: &str| {
        let detail = if kept { why_elsewhere() } else { String::new() };
        (status.to_string(), LineTone::Pending, detail)
    };
    match line.stage {
        LineStage::Registered if kept => (t.line_ready(line.access.name()), LineTone::Ready, why_elsewhere()),
        LineStage::Registered if elsewhere => moving(),
        LineStage::Registered => plain(&t.line_ready(line.access.name()), LineTone::Ready),
        LineStage::Leaving if elsewhere => moving(),
        LineStage::Leaving => plain(t.line_leaving, LineTone::Pending),
        LineStage::Queued => step(t.line_queued),
        // Waiting is not failing: say what for, and that it ends by itself.
        LineStage::CardBusy => (
            t.line_card_busy.into(),
            LineTone::Pending,
            if dev.active_calls.is_empty() {
                t.line_card_busy_euicc
            } else {
                t.line_card_busy_call
            }
            .into(),
        ),
        LineStage::Sim => step(t.line_sim),
        LineStage::Switching => step(t.line_switching),
        LineStage::Attach => step(t.line_attach),
        LineStage::Bearer => step(t.line_bearer),
        LineStage::Ike => step(t.line_ike),
        LineStage::IkeAuth => step(t.line_ike_auth),
        LineStage::Register => step(t.line_register),
        LineStage::Retry => (t.line_retry.into(), LineTone::Failed, line.last_error.clone()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedEsimInstall {
    pub smdp: String,
    pub iccid: String,
    pub status: String,
    pub step_done: u16,
    pub step_total: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCardProjection {
    pub current_card_label: String,
    pub current_card_with_tail: String,
    pub baseband_label: String,
    /// The version of the node on it, and where that stands with the releases.
    pub software: ProjectedSoftware,
    pub is_euicc: bool,
    pub euicc_eid: Option<String>,
    pub esim_install: Option<ProjectedEsimInstall>,
    pub esim_add: Option<ProjectedEsimAdd>,
    pub is_slot_fault: bool,
    pub temporarily_borrowing_card: bool,
    pub active_line_count: usize,
    pub ready_line_count: usize,
    pub cards: Vec<ProjectedCardRow>,
    pub empty_notice: Option<String>,
    pub empty_is_error: bool,
}

/// Single authoritative projection of slot health, current card, baseband status, and card rows
/// shared across macOS, iOS, Android, and headless tests (zero per-platform heuristic copies).
pub fn project_cards(dev: &DeviceStatus) -> DeviceCardProjection {
    project_cards_with(dev, dev.online, None)
}

pub fn project_cards_with(
    dev: &DeviceStatus,
    connected: bool,
    esim_add_flow: Option<&EsimAddState>,
) -> DeviceCardProjection {
    let t = t();
    let baseband_label = if !dev.online {
        t.bb_gateway_offline
    } else if !dev.has_cellular {
        t.bb_none
    } else {
        match &dev.card_slot {
            CardSlot::NoHardware => t.bb_no_hardware,
            CardSlot::Empty => t.bb_no_card,
            CardSlot::Fault { .. } => t.bb_card_fault,
            CardSlot::Probing => t.bb_probing,
            CardSlot::Physical { .. } | CardSlot::Euicc { .. } => {
                if dev.flight_mode {
                    t.bb_radio_off
                } else if !dev.cellular_service {
                    t.bb_searching
                } else if dev.cellular_roaming {
                    t.bb_roaming
                } else {
                    t.bb_registered
                }
            }
        }
    }
    .to_string();

    // VoLTE rides the modem's own attach to the cellular network: it takes a modem, with its
    // radio on. A node holds no choice of VoLTE without them, so none is offered.
    let volte_at_hand = dev.has_cellular && !dev.flight_mode;
    let mut cards = Vec::new();
    let mut temporarily_borrowing_card = false;
    let (fallback_cur_label, empty_notice, empty_is_error, is_slot_fault) = match &dev.card_slot {
        CardSlot::NoHardware => (
            t.bb_no_hardware,
            Some(t.card_no_hardware_notice.to_string()),
            false,
            false,
        ),
        CardSlot::Empty => (t.bb_no_card, Some(t.card_empty_notice.to_string()), false, false),
        CardSlot::Fault { fault } => (
            t.card_fault,
            Some(t.card_fault_notice(card_fault_text(fault, t))),
            true,
            true,
        ),
        CardSlot::Probing => (t.card_reading, Some(t.card_reading_notice.to_string()), false, false),
        CardSlot::Physical { iccid } => {
            let slot = dev
                .lines
                .iter()
                .find(|l| (!iccid.is_empty() && l.iccid == *iccid) || l.iccid.is_empty())
                .or_else(|| (dev.lines.len() == 1).then(|| &dev.lines[0]));
            let row_iccid = if !iccid.is_empty() {
                iccid.clone()
            } else {
                slot.map(|l| l.iccid.clone()).unwrap_or_default()
            };
            let mode = slot.map_or(LineAccessMode::Off, |l| l.mode.into());
            let raw_num = slot.map(|l| l.number.trim()).unwrap_or("");
            let raw_lbl = slot.map(|l| l.label.as_str()).unwrap_or("");
            let name = {
                let compact = format_card_compact(raw_lbl, raw_num, &row_iccid);
                if compact.is_empty() {
                    t.current_card.to_string()
                } else {
                    compact
                }
            };
            let number = if raw_num == name {
                String::new()
            } else {
                raw_num.to_string()
            };
            let (status, tone, detail) = line_status(dev, slot);
            cards.push(ProjectedCardRow {
                can_volte: volte_at_hand && !row_iccid.is_empty(),
                can_switch_profile: false,
                iccid: row_iccid,
                name,
                nickname: String::new(),
                default_name: String::new(),
                provider: slot.map(|l| l.carrier.clone()).unwrap_or_default(),
                number,
                is_esim: false,
                is_current: true,
                mode,
                status,
                tone,
                detail,
            });
            (t.current_card, None, false, false)
        }
        CardSlot::Euicc {
            eid,
            active_iccid,
            profiles,
        } => {
            if profiles.is_empty() {
                let notice = if eid.is_empty() {
                    t.card_no_profile_notice.to_string()
                } else {
                    t.card_no_profile_notice_eid(&eid[eid.len().saturating_sub(8)..])
                };
                (t.card_no_profile, Some(notice), false, false)
            } else {
                let any_enabled =
                    !active_iccid.is_empty() || profiles.iter().any(|p| p.enabled);
                let home = if !any_enabled {
                    ""
                } else if !dev.home_iccid.is_empty()
                    && profiles.iter().any(|p| p.iccid == dev.home_iccid)
                {
                    dev.home_iccid.as_str()
                } else if !active_iccid.is_empty()
                    && profiles.iter().any(|p| p.iccid == *active_iccid)
                {
                    active_iccid.as_str()
                } else if let Some(en) = profiles.iter().find(|p| p.enabled) {
                    en.iccid.as_str()
                } else {
                    ""
                };

                temporarily_borrowing_card = dev.online
                    && !active_iccid.is_empty()
                    && !home.is_empty()
                    && active_iccid != home;

                let mut indexed: Vec<(u8, ProjectedCardRow)> = profiles
                    .iter()
                    .map(|prof| {
                        let slot = dev
                            .lines
                            .iter()
                            .find(|l| !prof.iccid.is_empty() && l.iccid == prof.iccid);
                        let is_current = !home.is_empty() && prof.iccid == home;
                        let mode = slot.map_or(LineAccessMode::Off, |l| l.mode.into());
                        let raw_num = slot
                            .map(|l| l.number.trim())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| prof.number.trim());
                        let cleaned_name = clean_card_name(&prof.name, raw_num);
                        let name = if !cleaned_name.is_empty() {
                            cleaned_name.to_string()
                        } else if !prof.provider.trim().is_empty() {
                            prof.provider.trim().to_string()
                        } else {
                            format_card_compact("", raw_num, &prof.iccid)
                        };
                        let number = if raw_num == name {
                            String::new()
                        } else {
                            raw_num.to_string()
                        };
                        let rank = if is_current {
                            0
                        } else if mode != LineAccessMode::Off {
                            10u8.saturating_add(slot.map_or(40, |l| l.slot_index.min(40)))
                        } else {
                            100
                        };
                        let (status, tone, detail) = line_status(dev, slot);
                        let default_name = if !prof.default_name.trim().is_empty() {
                            prof.default_name.trim().to_string()
                        } else {
                            prof.provider.trim().to_string()
                        };
                        (
                            rank,
                            ProjectedCardRow {
                                iccid: prof.iccid.clone(),
                                name,
                                nickname: prof.nickname.trim().to_string(),
                                default_name,
                                provider: prof.provider.clone(),
                                number,
                                is_esim: true,
                                is_current,
                                mode,
                                can_volte: is_current && volte_at_hand,
                                can_switch_profile: !is_current,
                                status,
                                tone,
                                detail,
                            },
                        )
                    })
                    .collect();
                indexed.sort_by_key(|(rank, _)| *rank);
                cards = indexed.into_iter().map(|(_, row)| row).collect();
                (t.card_unset, None, false, false)
            }
        }
    };

    let cur = cards.iter().find(|r| r.is_current);
    let current_card_label = cur
        .map(|r| r.name.clone())
        .unwrap_or_else(|| fallback_cur_label.to_string());
    let current_card_with_tail = cur
        .map(|r| {
            let compact = format_card_compact(&r.name, &r.number, &r.iccid);
            if compact.is_empty() {
                r.name.clone()
            } else {
                compact
            }
        })
        .unwrap_or_else(|| current_card_label.clone());

    let active_line_count = cards.iter().filter(|r| r.mode != LineAccessMode::Off).count();
    let ready_line_count = cards.iter().filter(|r| r.tone == LineTone::Ready).count();

    let (is_euicc, euicc_eid) = match &dev.card_slot {
        CardSlot::Euicc { eid, .. } => (
            true,
            (!eid.trim().is_empty()).then(|| eid.trim().to_string()),
        ),
        _ => (false, None),
    };
    let esim_install = project_esim_install(dev);

    let esim_add = project_esim_add(dev, connected, esim_add_flow, esim_install.as_ref());

    DeviceCardProjection {
        current_card_label,
        current_card_with_tail,
        baseband_label,
        software: ProjectedSoftware::of_node(dev),
        is_euicc,
        euicc_eid,
        esim_install,
        esim_add,
        is_slot_fault,
        temporarily_borrowing_card,
        active_line_count,
        ready_line_count,
        cards,
        empty_notice,
        empty_is_error,
    }
}

pub(super) fn project_esim_install(dev: &DeviceStatus) -> Option<ProjectedEsimInstall> {
    let prog = dev.esim_install.as_ref().filter(|_| dev.online)?;
    let t = t();
    let status = match prog.stage {
        EsimInstallStage::Authenticating => t.esim_stage_auth.to_string(),
        EsimInstallStage::Downloading => t.esim_stage_download.to_string(),
        EsimInstallStage::Writing => t.esim_stage_write(prog.step_done, prog.step_total),
    };
    Some(ProjectedEsimInstall {
        smdp: prog.smdp.clone(),
        iccid: prog.iccid.clone(),
        status,
        step_done: prog.step_done,
        step_total: prog.step_total,
    })
}

/// Why the card in the slot cannot be used, to follow "the card slot reports a fault:".
fn card_fault_text<'a>(fault: &'a CardFault, t: &'a Text) -> &'a str {
    match fault {
        CardFault::NoAtr => t.card_fault_no_atr,
        CardFault::Access(said) => said,
    }
}

/// A guaranteed-online, IMS-registered line capable of placing calls and sending SMS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyLine {
    pub device_id: String,
    pub device_name: String,
    pub line: SimLineStatus,
}

impl ReadyLine {
    pub fn slot_selector(&self) -> String {
        if !self.line.iccid.is_empty() {
            self.line.iccid.clone()
        } else {
            self.line.slot_index.to_string()
        }
    }

    pub fn thread_line_key(&self) -> String {
        if !self.line.iccid.is_empty() {
            self.line.iccid.clone()
        } else if !self.line.number.is_empty() {
            self.line.number.clone()
        } else {
            self.line.label.clone()
        }
    }

    pub fn matches_card(&self, selector: &str) -> bool {
        !selector.is_empty()
            && ((!self.line.iccid.is_empty() && self.line.iccid == selector)
                || (!self.line.number.is_empty() && self.line.number == selector)
                || self.slot_selector() == selector
                || self.thread_line_key() == selector
                || self.compact_pill() == selector)
    }

    pub fn compact_pill(&self) -> String {
        format_card_compact(&self.line.label, &self.line.number, &self.line.iccid)
    }

    pub fn menu_title(&self) -> String {
        format_card_full(&self.line.label, &self.line.number, &self.line.iccid)
    }

    pub fn menu_subtitle(&self) -> String {
        let ready = t().line_ready(self.line.access.name());
        let carrier = self.line.carrier.trim();
        let name = clean_card_name(&self.line.label, &self.line.number);
        if !carrier.is_empty() && carrier != name {
            format!("{carrier} · {ready}")
        } else {
            ready
        }
    }
}

/// Returns ONLY fully registered, ready-to-serve lines on online gateway nodes.
pub fn flatten_ready_lines(devices: &[DeviceStatus]) -> Vec<ReadyLine> {
    let mut out = Vec::new();
    for dev in devices.iter().filter(|d| d.online) {
        for line in dev.lines.iter().filter(|l| l.registered) {
            out.push(ReadyLine {
                device_id: dev.device_id.clone(),
                device_name: dev.device_name.clone(),
                line: line.clone(),
            });
        }
    }
    out
}

pub fn resolve_dial_line(prefs: &ClientPreferences, ready_lines: &[ReadyLine]) -> Option<usize> {
    if ready_lines.is_empty() {
        return None;
    }
    if !prefs.selected_line_iccid.is_empty() {
        if let Some(idx) = ready_lines
            .iter()
            .position(|it| it.matches_card(&prefs.selected_line_iccid))
        {
            return Some(idx);
        }
    }
    if let Some(idx) = ready_lines
        .iter()
        .position(|it| it.device_id == prefs.selected_device_id)
    {
        return Some(idx);
    }
    Some(0)
}

pub fn resolve_sms_line<'a>(
    ready_lines: &'a [ReadyLine],
    override_card: Option<&str>,
    selected_thread: Option<&SmsThreadKey>,
    fallback_idx: Option<usize>,
) -> Option<&'a ReadyLine> {
    if let Some(card) = override_card.filter(|s| !s.is_empty()) {
        return ready_lines.iter().find(|it| it.matches_card(card));
    }
    if let Some(sel) = selected_thread {
        if !sel.line_iccid.is_empty() {
            return ready_lines.iter().find(|it| it.matches_card(&sel.line_iccid));
        }
    }
    fallback_idx.and_then(|i| ready_lines.get(i))
}

/// Pre-projected, card-centric registered line descriptor emitted across FFI so mobile UIs
/// never duplicate line filtering, default card selection, or card/transport string formatting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedLine {
    pub device_id: String,
    pub iccid: String,
    pub number: String,
    pub slot_selector: String,
    pub thread_line_key: String,
    pub pill: String,
    pub dialer_pill: String,
    pub menu_title: String,
    pub menu_subtitle: String,
    pub is_default: bool,
}

pub fn project_ready_lines(
    devices: &[DeviceStatus],
    prefs: &ClientPreferences,
) -> Vec<ProjectedLine> {
    let ready = flatten_ready_lines(devices);
    let default_idx = resolve_dial_line(prefs, &ready);
    ready
        .into_iter()
        .enumerate()
        .map(|(idx, rl)| {
            let pill = rl.compact_pill();
            let access = rl.line.access.name();
            let dialer_pill = if pill.is_empty() {
                access.to_string()
            } else {
                format!("{pill} · {access}")
            };
            ProjectedLine {
                slot_selector: rl.slot_selector(),
                thread_line_key: rl.thread_line_key(),
                menu_title: rl.menu_title(),
                menu_subtitle: rl.menu_subtitle(),
                dialer_pill,
                pill,
                device_id: rl.device_id,
                iccid: rl.line.iccid,
                number: rl.line.number,
                is_default: default_idx == Some(idx),
            }
        })
        .collect()
}

/// Format a historical call/SMS record's card badge across all known gateways (never showing
/// hardware gateway names or internal device hashes).
pub fn format_record_line_tag(
    devices: &[DeviceStatus],
    device_id: &str,
    line_iccid: &str,
    line_label: &str,
    line_number: &str,
) -> String {
    let dev = find_card_device(devices, device_id, line_iccid);
    format_record_card(dev, line_iccid, line_number, line_label)
}

/// Safe broken-down local calendar time (`year`, `month` 1..=12, `day` 1..=31, `hour` 0..=23, `minute` 0..=59).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalCalendarDateTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
}

impl LocalCalendarDateTime {
    /// The calendar time of `unix_sec` where local time is `utc_offset_sec` ahead of UTC at
    /// that moment: what a platform's time zone says for it.
    pub fn at(unix_sec: u64, utc_offset_sec: i32) -> Self {
        let local = unix_sec as i64 + i64::from(utc_offset_sec);
        let (days, rem) = (local.div_euclid(86_400), local.rem_euclid(86_400));
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        Self {
            year: (yoe + era * 400 + i64::from(month <= 2)) as i32,
            month: month as u32,
            day: (doy - (153 * mp + 2) / 5 + 1) as u32,
            hour: (rem / 3600) as u32,
            minute: (rem % 3600 / 60) as u32,
        }
    }
}

fn civil_day_serial(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// When a message or a call was, for a row of a list, in the language in use. The one rule
/// for every platform: the time alone for today, "Yesterday" before it for the day before,
/// the month and the day for the rest of the year, and the whole date for another year.
pub fn format_local_datetime_pair(dt: LocalCalendarDateTime, now: LocalCalendarDateTime) -> String {
    datetime_text(t(), dt, now)
}

fn datetime_text(t: &Text, dt: LocalCalendarDateTime, now: LocalCalendarDateTime) -> String {
    let d_msg = civil_day_serial(dt.year, dt.month, dt.day);
    let d_now = civil_day_serial(now.year, now.month, now.day);
    let hm = format!("{:02}:{:02}", dt.hour, dt.minute);
    if d_msg == d_now {
        hm
    } else if d_msg + 1 == d_now {
        t.yesterday_at(hm)
    } else if dt.year == now.year {
        let month = t.months.split(' ').nth(dt.month.saturating_sub(1) as usize).unwrap_or_default();
        t.month_day_at(month, dt.day, hm)
    } else {
        format!("{}/{}/{} {hm}", dt.year, dt.month, dt.day)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::{EsimProfileInfo, LineAccess};

    #[test]
    fn card_slot_projection_covers_single_esim_off_physical_off_blank_euicc_and_fault() {
        let base = DeviceStatus {
            device_id: "ufi001c".into(),
            device_name: "ufi001c".into(),
            device_model: "Qualcomm UFI003".into(),
            online: true,
            last_seen_unix_sec: 1_796_800_000,
            flight_mode: true,
            cellular_service: false,
            cellular_roaming: false,
            has_cellular: true,
            card_slot: CardSlot::NoHardware,
            battery: None,
            lines: Vec::new(),
            active_calls: Vec::new(),
            home_iccid: "8944109999999999999".into(), // stale home_iccid from a previous removed card
            boot_id: 1,
            state_rev: 1,
            version: telrio_proto::SemVer::new(0, 1, 2),
            target: "node-linux-arm".into(),
            update: Default::default(),
            esim_install: None,
        };

        // 1. Single-profile eUICC with all lines Off (`lines: []`, stale `home_iccid`) stays visible & current!
        let mut single_euicc_off = base.clone();
        single_euicc_off.card_slot = CardSlot::Euicc {
            eid: "89086030202200000026000116134110".into(),
            active_iccid: "8944110000000000205".into(),
            profiles: vec![EsimProfileInfo {
                iccid: "8944110000000000205".into(),
                name: "giffgaff".into(),
                nickname: String::new(),
                default_name: "giffgaff".into(),
                provider: "giffgaff".into(),
                number: String::new(),
                enabled: true,
            }],
        };
        let p1 = project_cards(&single_euicc_off);
        assert_eq!(p1.cards.len(), 1);
        assert_eq!(p1.cards[0].name, "giffgaff");
        assert!(p1.cards[0].is_current);
        assert_eq!(p1.cards[0].mode, LineAccessMode::Off);
        // The radio is off: there is no VoLTE to choose.
        assert!(!p1.cards[0].can_volte);
        assert!(!p1.cards[0].can_switch_profile);
        assert_eq!(p1.current_card_label, "giffgaff");
        assert_eq!(p1.active_line_count, 0);

        // 1b. Freshly installed single eSIM still disabled on the chip: NOT falsely labeled
        //     `Current SIM`, and `can_switch_profile` is `true` so the user can enable it.
        let mut single_euicc_disabled = base.clone();
        single_euicc_disabled.home_iccid.clear();
        single_euicc_disabled.card_slot = CardSlot::Euicc {
            eid: "89086030202200000026000116134110".into(),
            active_iccid: String::new(),
            profiles: vec![EsimProfileInfo {
                iccid: "8944110000000000205".into(),
                name: "giffgaff".into(),
                nickname: String::new(),
                default_name: "giffgaff".into(),
                provider: "giffgaff".into(),
                number: String::new(),
                enabled: false,
            }],
        };
        let p1_dis = project_cards(&single_euicc_disabled);
        assert_eq!(p1_dis.cards.len(), 1);
        assert!(!p1_dis.cards[0].is_current);
        assert!(p1_dis.cards[0].can_switch_profile);
        assert_eq!(p1_dis.current_card_label, t().card_unset);

        // 2. Physical SIM switched to Off (`lines: []`) stays visible & current!
        let mut phys_off = base.clone();
        phys_off.card_slot = CardSlot::Physical {
            iccid: "89860300000000000102".into(),
        };
        let p2 = project_cards(&phys_off);
        assert_eq!(p2.cards.len(), 1);
        assert_eq!(p2.cards[0].iccid, "89860300000000000102");
        assert!(p2.cards[0].is_current);
        assert_eq!(p2.cards[0].mode, LineAccessMode::Off);
        assert!(!p2.cards[0].can_volte);
        assert_eq!(p2.baseband_label, t().bb_radio_off);

        let mut phys_searching = phys_off.clone();
        phys_searching.flight_mode = false;
        let radio_on = project_cards(&phys_searching);
        assert_eq!(radio_on.baseband_label, t().bb_searching);
        assert!(radio_on.cards[0].can_volte);

        let mut phys_home = phys_searching.clone();
        phys_home.cellular_service = true;
        assert_eq!(project_cards(&phys_home).baseband_label, t().bb_registered);

        let mut phys_roam = phys_home;
        phys_roam.cellular_roaming = true;
        assert_eq!(project_cards(&phys_roam).baseband_label, t().bb_roaming);

        // 3. Blank eUICC (0 installed profiles) reports explicit empty eUICC notice
        let mut blank_euicc = base.clone();
        blank_euicc.card_slot = CardSlot::Euicc {
            eid: "89086030202200000026000116134110".into(),
            active_iccid: String::new(),
            profiles: Vec::new(),
        };
        let p3 = project_cards(&blank_euicc);
        assert!(p3.cards.is_empty());
        assert_eq!(p3.current_card_label, t().card_no_profile);
        assert!(p3.empty_notice.as_deref().unwrap().contains("16134110"));

        // 4. Empty slot & Fault slot report distinct labels even while flight_mode == true
        let mut empty_slot = base.clone();
        empty_slot.card_slot = CardSlot::Empty;
        let p4 = project_cards(&empty_slot);
        assert_eq!(p4.current_card_label, t().bb_no_card);
        assert_eq!(p4.baseband_label, t().bb_no_card);

        // 5. A card that cannot be used says why: in the client's words for what the node
        //    names, in the node's own for the rest.
        let mut fault_slot = base;
        fault_slot.card_slot = CardSlot::Fault { fault: CardFault::NoAtr };
        let p5 = project_cards(&fault_slot);
        assert!(p5.is_slot_fault);
        assert!(p5.empty_is_error);
        assert_eq!(p5.current_card_label, t().card_fault);
        assert_eq!(p5.empty_notice, Some(t().card_fault_notice(t().card_fault_no_atr)));
        fault_slot.card_slot = CardSlot::Fault { fault: CardFault::Access("QMI UIM card error 5".into()) };
        assert_eq!(
            project_cards(&fault_slot).empty_notice,
            Some(t().card_fault_notice("QMI UIM card error 5"))
        );
    }

    /// One eUICC with the home profile and a second one, each with a line: the stick on the desk.
    fn two_lines(second: LineStage, error: &str) -> DeviceStatus {
        let profile = |iccid: &str, name: &str, enabled| EsimProfileInfo {
            iccid: iccid.into(),
            name: name.into(),
            nickname: String::new(),
            default_name: name.into(),
            provider: "VOXI".into(),
            number: String::new(),
            enabled,
        };
        let line = |slot_index, iccid: &str, stage: LineStage, error: &str| SimLineStatus {
            slot_index,
            iccid: iccid.into(),
            imsi: String::new(),
            number: String::new(),
            label: format!("SIM {}", slot_index + 1),
            carrier: String::new(),
            registered: stage == LineStage::Registered,
            mode: LineAccess::Vowifi,
            access: LineAccess::Vowifi,
            mode_unavailable: String::new(),
            stage,
            last_error: error.into(),
        };
        DeviceStatus {
            device_id: "ufi001c".into(),
            device_name: "ufi001c".into(),
            device_model: "Qualcomm UFI003".into(),
            online: true,
            last_seen_unix_sec: 1_796_800_000,
            flight_mode: false,
            cellular_service: true,
            cellular_roaming: true,
            has_cellular: true,
            card_slot: CardSlot::Euicc {
                eid: "89086030202200000026000116134110".into(),
                active_iccid: "89441000001234560201".into(),
                profiles: vec![
                    profile("89441000001234560201", "home", true),
                    profile("89441000001234560202", "second", false),
                ],
            },
            battery: None,
            lines: vec![
                line(0, "89441000001234560201", LineStage::Registered, ""),
                line(1, "89441000001234560202", second, error),
            ],
            active_calls: Vec::new(),
            home_iccid: "89441000001234560201".into(),
            boot_id: 1,
            state_rev: 1,
            version: telrio_proto::SemVer::new(0, 1, 2),
            target: "node-linux-arm".into(),
            update: Default::default(),
            esim_install: None,
        }
    }

    #[test]
    fn a_line_says_how_far_it_has_come_and_only_a_failure_is_an_error() {
        let second = |dev: &DeviceStatus| project_cards(dev).cards.swap_remove(1);

        // Every step of a bring-up has its words, and none of them is an error.
        let t = t();
        let steps = [
            (LineStage::Queued, t.line_queued),
            (LineStage::Sim, t.line_sim),
            (LineStage::Switching, t.line_switching),
            (LineStage::Attach, t.line_attach),
            (LineStage::Bearer, t.line_bearer),
            (LineStage::Ike, t.line_ike),
            (LineStage::IkeAuth, t.line_ike_auth),
            (LineStage::Register, t.line_register),
        ];
        for (stage, words) in steps {
            let row = second(&two_lines(stage, ""));
            assert_eq!((row.status.as_str(), row.tone, row.detail.as_str()), (words, LineTone::Pending, ""));
        }

        // A card that will not change profiles just now is waited for, and the row says that
        // the wait ends by itself: for the card's own reason, or for the call that is up.
        let dev = two_lines(LineStage::CardBusy, "");
        let row = second(&dev);
        assert_eq!((row.status.as_str(), row.tone), (t.line_card_busy, LineTone::Pending));
        assert_eq!(row.detail, t.line_card_busy_euicc);
        let mut in_call = dev.clone();
        in_call.active_calls.push(telrio_proto::ActiveCallInfo {
            call_id: "c1".into(),
            slot_index: 0,
            line_iccid: "89441000001234560201".into(),
            line_number: String::new(),
            line_label: "SIM 1".into(),
            peer_number: "+447700900123".into(),
            direction: telrio_proto::CallDirection::Inbound,
            phase: telrio_proto::CallPhase::Active,
            voice: None,
            started_unix_sec: 1_796_800_000,
            claimed_by_client_id: None,
            claimed_by_name: None,
        });
        let row = second(&in_call);
        assert_eq!((row.status.as_str(), row.tone), (t.line_card_busy, LineTone::Pending));
        assert_eq!(row.detail, t.line_card_busy_call);

        // Failed registration surfaces the node's diagnostic detail.
        let row = second(&two_lines(LineStage::Retry, "IKEv2: no answer"));
        assert_eq!(
            (row.status.as_str(), row.tone, row.detail.as_str()),
            (t.line_retry, LineTone::Failed, "IKEv2: no answer")
        );

        // Registered lines are the ready ones, named by what they are registered over.
        let mut dev = two_lines(LineStage::Registered, "");
        (dev.lines[0].mode, dev.lines[0].access) = (LineAccess::Volte, LineAccess::Volte);
        let proj = project_cards(&dev);
        assert_eq!(proj.ready_line_count, 2);
        let words: Vec<_> = proj.cards.iter().map(|r| (r.status.clone(), r.tone, r.mode)).collect();
        assert_eq!(
            words,
            [
                (t.line_ready("VoLTE"), LineTone::Ready, LineAccessMode::Volte),
                (t.line_ready("VoWiFi"), LineTone::Ready, LineAccessMode::Vowifi)
            ]
        );

        // A card without a line is off; a node that is away has nothing going on.
        dev.lines.truncate(1);
        let row = second(&dev);
        assert_eq!((row.status.as_str(), row.tone, row.mode), (t.line_off, LineTone::Off, LineAccessMode::Off));
        dev.online = false;
        let proj = project_cards(&dev);
        assert_eq!(proj.ready_line_count, 0);
        assert!(proj.cards.iter().all(|r| r.status == t.offline && r.tone == LineTone::Off));
    }

    #[test]
    fn a_line_changing_its_access_says_so_from_the_choice_until_it_is_there() {
        let t = t();
        // The home card's row: what it says, and which choice it shows as made.
        let shown = |dev: &DeviceStatus| {
            let row = project_cards(dev).cards.swap_remove(0);
            (row.status, row.tone, row.detail, row.mode)
        };
        let on_the_way = (t.line_moving("VoLTE"), LineTone::Pending, String::new(), LineAccessMode::Volte);

        // VoLTE has just been chosen for a line that is registered over VoWiFi. The node says
        // the choice at once; the line has yet to look, and is on its way from that moment:
        // nothing says "VoWiFi ready" in between.
        let mut dev = two_lines(LineStage::Registered, "");
        dev.lines[0].mode = LineAccess::Volte;
        assert_eq!(shown(&dev), on_the_way);
        // It is still that while it de-registers,
        (dev.lines[0].stage, dev.lines[0].registered) = (LineStage::Leaving, false);
        assert_eq!(shown(&dev), on_the_way);
        // then come the steps of the way up, with the choice standing as it was made,
        let steps = [
            (LineStage::Sim, LineAccess::Vowifi, t.line_sim),
            (LineStage::Attach, LineAccess::Volte, t.line_attach),
            (LineStage::Bearer, LineAccess::Volte, t.line_bearer),
            (LineStage::Register, LineAccess::Volte, t.line_register),
        ];
        for (stage, access, words) in steps {
            (dev.lines[0].stage, dev.lines[0].access) = (stage, access);
            assert_eq!(shown(&dev), (words.to_string(), LineTone::Pending, String::new(), LineAccessMode::Volte));
        }
        // and the line is there.
        (dev.lines[0].stage, dev.lines[0].registered) = (LineStage::Registered, true);
        assert_eq!(shown(&dev), (t.line_ready("VoLTE"), LineTone::Ready, String::new(), LineAccessMode::Volte));

        // A call on the line when the choice is made: the line moves once the call is over.
        let mut in_call = two_lines(LineStage::Registered, "");
        in_call.lines[0].mode = LineAccess::Volte;
        in_call.active_calls.push(telrio_proto::ActiveCallInfo {
            call_id: "c1".into(),
            slot_index: 0,
            line_iccid: in_call.lines[0].iccid.clone(),
            line_number: String::new(),
            line_label: "SIM 1".into(),
            peer_number: "121".into(),
            direction: telrio_proto::CallDirection::Outbound,
            phase: telrio_proto::CallPhase::Active,
            voice: None,
            started_unix_sec: 1_796_800_000,
            claimed_by_client_id: None,
            claimed_by_name: None,
        });
        let (status, tone, detail, _) = shown(&in_call);
        assert_eq!((status, tone, detail.as_str()), (t.line_moving("VoLTE"), LineTone::Pending, t.line_moving_after_call));

        // The chosen access cannot be had. The line that looked for it from the other one
        // stays there, ready, and says what is in the way; so does each step of a line that
        // comes up on the other one because the chosen one failed it.
        let mut kept = two_lines(LineStage::Registered, "");
        dev = {
            kept.lines[0].mode = LineAccess::Volte;
            kept.lines[0].mode_unavailable = "No LTE service".into();
            kept
        };
        let why = t.line_mode_unavailable("VoLTE", "No LTE service", "VoWiFi");
        assert_eq!(shown(&dev), (t.line_ready("VoWiFi"), LineTone::Ready, why.clone(), LineAccessMode::Volte));
        assert_eq!(project_cards(&dev).ready_line_count, 2);
        (dev.lines[0].stage, dev.lines[0].registered) = (LineStage::IkeAuth, false);
        assert_eq!(shown(&dev), (t.line_ike_auth.to_string(), LineTone::Pending, why, LineAccessMode::Volte));

        // A line told to start over on the access it is on is coming back, not changing.
        let mut dev = two_lines(LineStage::Registered, "");
        (dev.lines[0].stage, dev.lines[0].registered) = (LineStage::Leaving, false);
        assert_eq!(shown(&dev), (t.line_leaving.to_string(), LineTone::Pending, String::new(), LineAccessMode::Vowifi));
    }

    #[test]
    fn volte_is_offered_for_the_card_the_modem_attaches_with_while_its_radio_is_on() {
        let offered = |dev: &DeviceStatus| project_cards(dev).cards.iter().map(|r| r.can_volte).collect::<Vec<_>>();
        let mut dev = two_lines(LineStage::Registered, "");
        // The home card, and not the other: its line rides the modem's own attach.
        assert_eq!(offered(&dev), [true, false]);
        // With the radio off there is nothing for VoLTE to ride on, and nothing to choose.
        dev.flight_mode = true;
        assert_eq!(offered(&dev), [false, false]);
        // A card reader has no radio at all.
        (dev.flight_mode, dev.has_cellular) = (false, false);
        assert_eq!(offered(&dev), [false, false]);
    }

    #[test]
    fn a_row_shows_the_time_then_the_day_then_the_date_in_either_language() {
        use crate::text::Lang;
        let at = |year, month, day, hour, minute| LocalCalendarDateTime { year, month, day, hour, minute };
        let now = at(2026, 3, 1, 10, 58);
        let (zh, en) = (Lang::Zh.text(), Lang::En.text());
        for t in [zh, en] {
            assert_eq!(datetime_text(t, at(2026, 3, 1, 10, 23), now), "10:23");
            assert_eq!(datetime_text(t, at(2025, 12, 31, 23, 59), now), "2025/12/31 23:59");
        }
        // The day before, across the end of a month.
        assert_eq!(datetime_text(zh, at(2026, 2, 28, 16, 42), now), "昨天 16:42");
        assert_eq!(datetime_text(en, at(2026, 2, 28, 16, 42), now), "Yesterday 16:42");
        assert_eq!(datetime_text(zh, at(2026, 1, 8, 9, 5), now), "1月8日 09:05");
        assert_eq!(datetime_text(en, at(2026, 1, 8, 9, 5), now), "Jan 8 09:05");
    }

    #[test]
    fn a_moment_is_a_calendar_time_where_the_platform_says_the_clock_stands() {
        let at = |year, month, day, hour, minute| LocalCalendarDateTime { year, month, day, hour, minute };
        // 2026-12-14 02:30:00 UTC.
        let moment = 1_797_215_400;
        assert_eq!(LocalCalendarDateTime::at(moment, 0), at(2026, 12, 14, 2, 30));
        assert_eq!(LocalCalendarDateTime::at(moment, 8 * 3600), at(2026, 12, 14, 10, 30));
        // West of Greenwich it is still the day before; a leap day is a day like any other.
        assert_eq!(LocalCalendarDateTime::at(moment, -5 * 3600), at(2026, 12, 13, 21, 30));
        assert_eq!(LocalCalendarDateTime::at(1_709_164_800, 19_800), at(2024, 2, 29, 5, 30));
        assert_eq!(LocalCalendarDateTime::at(0, 0), at(1970, 1, 1, 0, 0));
    }

    #[test]
    fn generic_slot_labels_resolve_to_real_card_identity_without_duplication() {
        let mut dev = DeviceStatus {
            device_id: "mf932".into(),
            device_name: "MF932".into(),
            device_model: "ZX297520V3".into(),
            online: true,
            last_seen_unix_sec: 100,
            flight_mode: true,
            cellular_service: false,
            cellular_roaming: false,
            has_cellular: true,
            home_iccid: "89441000001234560202".into(),
            card_slot: CardSlot::Euicc {
                eid: "89086030".into(),
                active_iccid: "89441000001234560202".into(),
                profiles: vec![telrio_proto::EsimProfileInfo {
                    iccid: "89441000001234560202".into(),
                    name: "Vodafone UK".into(),
                    nickname: String::new(),
                    default_name: "Vodafone UK".into(),
                    provider: "Vodafone".into(),
                    number: "+447700900082".into(),
                    enabled: true,
                }],
            },
            battery: None,
            lines: vec![SimLineStatus {
                slot_index: 0,
                iccid: "89441000001234560202".into(),
                imsi: String::new(),
                number: "+447700900082".into(),
                label: "SIM 1".into(),
                carrier: String::new(),
                registered: true,
                mode: LineAccess::Vowifi,
                access: LineAccess::Vowifi,
                mode_unavailable: String::new(),
                stage: LineStage::Registered,
                last_error: String::new(),
            }],
            active_calls: Vec::new(),
            boot_id: 1,
            state_rev: 1,
            version: telrio_proto::SemVer::new(0, 1, 2),
            target: "node-linux-arm".into(),
            update: Default::default(),
            esim_install: None,
        };
        dev.normalize_cards();
        assert_eq!(dev.lines[0].label, "Vodafone UK");
        assert_eq!(dev.lines[0].carrier, "Vodafone");

        let projected = project_ready_lines(std::slice::from_ref(&dev), &ClientPreferences::default());
        assert_eq!(projected.len(), 1);
        assert!(projected[0].is_default);
        assert_eq!(projected[0].menu_title, "Vodafone UK · +447700900082");
        assert_eq!(projected[0].pill, "Vodafone UK · 082");
        assert_eq!(projected[0].dialer_pill, "Vodafone UK · 082 · VoWiFi");
        assert!(!projected[0].menu_subtitle.contains("MF932"));

        let unnamed = ReadyLine {
            line: SimLineStatus {
                label: String::new(),
                ..dev.lines[0].clone()
            },
            ..flatten_ready_lines(std::slice::from_ref(&dev)).remove(0)
        };
        assert_eq!(unnamed.menu_title(), "+447700900082");
        assert_eq!(unnamed.compact_pill(), "+447700900082");

        assert_eq!(
            format_record_line_tag(&[dev.clone()], "other-stick", "89441000001234560202", "SIM 2", ""),
            "Vodafone UK · 082"
        );
        assert_eq!(
            format_record_line_tag(&[], "mf932", "89860300000000000101", "SIM 1", "+8613800138001"),
            "+8613800138001"
        );

        let ready = flatten_ready_lines(std::slice::from_ref(&dev));
        let offline_thread = SmsThreadKey {
            line_iccid: "+8613800138002".into(),
            peer_number: "10086".into(),
        };
        assert!(
            resolve_sms_line(&ready, None, Some(&offline_thread), Some(0)).is_none(),
            "an offline card's conversation must never silently hijack onto a different online SIM"
        );
        assert!(
            resolve_sms_line(&ready, Some("89441000001234560202"), Some(&offline_thread), Some(0))
                .is_some(),
            "explicitly picking an online card overrides the offline thread card"
        );
        assert!(
            resolve_sms_line(&ready, None, None, Some(0)).is_some(),
            "new compose with no thread falls back to default online card"
        );
    }
}
