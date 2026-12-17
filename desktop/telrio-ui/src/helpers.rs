//! Thin desktop UI view builders and host-timezone timestamp adapter delegating domain rules
//! to `telrio-core` and `telrio-proto`.

use telrio_core::{
    flatten_ready_lines as core_flatten_ready_lines, format_command_feedback,
    format_local_datetime_pair, format_record_line_tag as core_format_record_line_tag,
    resolve_dial_line as core_resolve_dial_line, t, CommandKind, LocalCalendarDateTime,
    ProjectedSoftware, ReadyLine, SoftwareAction, SoftwareTone, UiSnapshot,
};
pub use telrio_proto::{now_unix_sec, sanitize_phone_recipient, tail_digits};

use crate::node::{
    Action, Axis, ButtonStyle, CrossAlign, Node, Padding, PickerOption, Program, SurfaceKind,
    TextStyle, Tone,
};

pub type GlobalLineItem = ReadyLine;

pub fn format_feedback_toast(kind: CommandKind, message: &str) -> String {
    format_command_feedback(kind, false, message, false).unwrap_or_else(|| message.to_string())
}

/// What the system's time zone puts local time ahead of UTC at `ts_sec`.
#[cfg(unix)]
#[allow(unsafe_code)]
fn utc_offset_at(ts_sec: u64) -> Option<i32> {
    let t = libc::time_t::try_from(ts_sec).ok()?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `t` and `tm` are valid stack pointers; `localtime_r` is thread-safe.
    let res = unsafe { libc::localtime_r(&raw const t, &raw mut tm) };
    if res.is_null() {
        return None;
    }
    i32::try_from(tm.tm_gmtoff).ok()
}

#[cfg(not(unix))]
fn utc_offset_at(_ts_sec: u64) -> Option<i32> {
    Some(0)
}

pub fn format_timestamp_at(ts_sec: u64, now_sec: u64) -> String {
    if ts_sec == 0 {
        return String::new();
    }
    let (Some(offset), Some(now_offset)) = (utc_offset_at(ts_sec), utc_offset_at(now_sec)) else {
        return String::new();
    };
    format_local_datetime_pair(
        LocalCalendarDateTime::at(ts_sec, offset),
        LocalCalendarDateTime::at(now_sec, now_offset),
    )
}

pub fn flatten_ready_lines(snap: &UiSnapshot) -> Vec<GlobalLineItem> {
    core_flatten_ready_lines(&snap.devices)
}

pub fn resolve_dial_line(snap: &UiSnapshot, ready_lines: &[GlobalLineItem]) -> Option<usize> {
    core_resolve_dial_line(&snap.prefs, ready_lines)
}

pub fn format_compact_line_pill(item: &GlobalLineItem) -> String {
    item.compact_pill()
}

pub fn format_record_line_tag(
    snap: &UiSnapshot,
    device_id: &str,
    line_iccid: &str,
    line_label: &str,
    line_number: &str,
) -> String {
    core_format_record_line_tag(
        &snap.devices,
        device_id,
        line_iccid,
        line_label,
        line_number,
    )
}

pub fn build_line_picker_options(
    ready_lines: &[GlobalLineItem],
    selected: Option<&GlobalLineItem>,
    mut make_action: impl FnMut(String) -> Action,
) -> Vec<PickerOption> {
    ready_lines
        .iter()
        .map(|it| {
            let key = it.thread_line_key();
            let is_sel = selected.is_some_and(|cur| cur.thread_line_key() == key);
            PickerOption {
                title: it.menu_title(),
                subtitle: it.menu_subtitle(),
                ready: true,
                selected: is_sel,
                action: make_action(key),
            }
        })
        .collect()
}

pub fn summary_tile(label: &str, value: &str) -> Node {
    Node::surface(
        SurfaceKind::Subtle,
        Axis::Vertical,
        3.0,
        CrossAlign::Leading,
        Padding::xy(12.0, 10.0),
        None,
        vec![
            Node::text(label, TextStyle::Caption, Tone::Secondary),
            Node::text(value, TextStyle::BodyMedium, Tone::Default),
        ],
    )
    .expand_x()
}

/// A program's version and where it stands with the releases, as its row says them.
pub fn software_of(snap: &UiSnapshot, program: &Program) -> Option<ProjectedSoftware> {
    match program {
        Program::App => Some(snap.app_software()),
        Program::Hub => snap.hub_software(),
        Program::Node(device_id) => snap
            .devices
            .iter()
            .find(|device| device.device_id == *device_id)
            .map(ProjectedSoftware::of_node),
    }
}

/// Where a program stands with the releases, in the words of its row: nothing when there
/// is nothing to say.
pub fn software_status(software: &ProjectedSoftware) -> Option<Node> {
    let tone = match software.tone {
        SoftwareTone::Idle => Tone::Secondary,
        SoftwareTone::Ready => Tone::Success,
        SoftwareTone::Available => Tone::Accent,
        SoftwareTone::Busy => Tone::Warning,
        SoftwareTone::Failed => Tone::Danger,
    };
    (!software.status.is_empty()).then(|| Node::text(&software.status, TextStyle::Caption, tone))
}

/// The one control of a program's row: to look at the releases again, or to become the
/// newer one there is. Nothing when neither can be done.
pub fn software_control(software: &ProjectedSoftware, program: Program) -> Option<Node> {
    let t = t();
    match (software.action?, &software.newer) {
        (SoftwareAction::Upgrade, Some(newer)) => Some(Node::button(
            t.upgrade_to(&newer.version),
            None,
            ButtonStyle::Primary,
            Action::RequestUpgrade(program),
        )),
        (SoftwareAction::Upgrade, None) => None,
        (SoftwareAction::Check, _) => Some(Node::button(
            t.check_updates,
            None,
            ButtonStyle::Secondary,
            Action::CheckUpdates(program),
        )),
    }
}
