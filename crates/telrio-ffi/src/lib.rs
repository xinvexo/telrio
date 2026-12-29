//! Unified FFI boundary wrapping `telrio_core::TelrioClient` for iOS (`C-ABI`) and Android (`JNI`).
//!
//! Both mobile frontends pull incremental domain updates, card projections, feedback toasts, and
//! lifecycle events through the single `TelrioFfiHandle::pull_update` entry point.
#![allow(clippy::missing_safety_doc)]

#[cfg(target_os = "android")]
mod android;

use std::collections::{BTreeMap, HashMap};
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::PathBuf;
use std::ptr;
use std::slice;
use std::sync::Arc;

use serde::Serialize;
use telrio_core::{
    format_local_datetime_pair, text, validate_server_inputs, ClientEvent, ConnectionState,
    ConnectionView, DeviceCardProjection, FailedSmsDraft, HubEndpoint, Lang, LocalCalendarDateTime,
    ProjectedLine, RealtimeAudio, SmsThreadKey, TelrioClient, UiStatePatch, UiSubscriptionId,
};
use telrio_proto::{
    sanitize_dial_input, sanitize_phone_recipient, ClientPlatform, LineAccessMode, SmsRecord,
};

#[derive(Serialize)]
pub struct FfiFeedback {
    pub req_id: u64,
    pub ok: bool,
    pub toast: Option<String>,
    pub failed_sms: Option<FailedSmsDraft>,
}

#[derive(Serialize)]
pub struct FfiUpdate {
    pub patch: UiStatePatch,
    pub connection: Option<ConnectionView>,
    pub connected: Option<bool>,
    pub cards: HashMap<String, DeviceCardProjection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<Vec<ProjectedLine>>,
    pub feedback: Vec<FfiFeedback>,
    pub inbound_sms: Vec<SmsRecord>,
    pub events: Vec<ClientEvent>,
    /// Base64 `clientDataHash` when the hub requested an App Attest proof (`ClientEvent::PushAttestRequested`).
    pub push_attest_client_data_hash: Option<String>,
    pub audio_mode: u8,
}

pub struct TelrioFfiHandle {
    client: Arc<TelrioClient>,
    ui_sub: UiSubscriptionId,
}

impl TelrioFfiHandle {
    pub(crate) fn new(dir: Option<PathBuf>, platform: ClientPlatform) -> Self {
        let client = TelrioClient::start_standalone(dir, platform);
        let ui_sub = client.subscribe_ui();
        Self { client, ui_sub }
    }

    pub fn pull_update(&self) -> Option<FfiUpdate> {
        let raw_events = self.client.drain_events();
        let mut patch = self.client.pull_ui_patch(self.ui_sub);
        if raw_events.is_empty() && patch.is_empty() {
            return None;
        }

        let mut feedback = Vec::new();
        let mut inbound_sms = Vec::new();
        let mut events = Vec::new();
        let mut push_attest_client_data_hash = None;

        for event in raw_events {
            match event {
                ClientEvent::SnapshotChanged => {}
                ClientEvent::PushAttestRequested { client_data_hash } => {
                    push_attest_client_data_hash = Some(client_data_hash);
                }
                ClientEvent::CommandFeedback {
                    req_id,
                    kind,
                    ok,
                    message,
                } => {
                    let failed_sms = (!ok)
                        .then(|| self.client.take_failed_sms_draft(req_id))
                        .flatten();
                    let toast = self.client.feedback_toast(req_id, kind, ok, &message);
                    feedback.push(FfiFeedback {
                        req_id,
                        ok,
                        toast,
                        failed_sms,
                    });
                }
                ClientEvent::NewInboundSms { sms } => {
                    inbound_sms.push(sms.clone());
                    events.push(ClientEvent::NewInboundSms { sms });
                }
                other => events.push(other),
            }
        }

        if let Some(calls) = &mut patch.live_calls {
            calls
                .live_calls
                .retain(|call| call.is_visible_on_endpoint());
        }
        let cards = patch
            .devices
            .as_ref()
            .map(|devices| self.client.projected_cards_for(&devices.upserted))
            .unwrap_or_default();
        let lines = (patch.devices.is_some() || patch.prefs.is_some())
            .then(|| self.client.projected_lines());
        let connection = patch
            .connection
            .as_ref()
            .map(|_| self.client.connection_view());
        let connected = patch
            .connection
            .as_ref()
            .map(|state| matches!(state, ConnectionState::Connected { .. }));

        Some(FfiUpdate {
            patch,
            connection,
            connected,
            cards,
            lines,
            feedback,
            inbound_sms,
            events,
            push_attest_client_data_hash,
            audio_mode: self.client.audio_mode() as u8,
        })
    }
}

impl Drop for TelrioFfiHandle {
    fn drop(&mut self) {
        self.client.clear_wakeup_callback();
        self.client.unsubscribe_ui(self.ui_sub);
        self.client.shutdown();
    }
}

/// Sets the language of everything the core says to the one the platform runs the app in, and
/// gives every sentence of it by name, as a JSON object: what the platform's own pages say.
pub fn use_language(tag: &str) -> String {
    let lang = Lang::from_tag(tag);
    text::set_lang(lang);
    let sentences: BTreeMap<_, _> = lang.text().entries().into_iter().collect();
    serde_json::to_string(&sentences).unwrap_or_default()
}

/// When a message or a call was, for a row of a list: `unix_sec` seen from `now_unix_sec`,
/// each with what the platform's time zone puts local time ahead of UTC at that moment.
pub fn row_time(unix_sec: u64, utc_offset_sec: i32, now_unix_sec: u64, now_utc_offset_sec: i32) -> String {
    if unix_sec == 0 {
        return String::new();
    }
    format_local_datetime_pair(
        LocalCalendarDateTime::at(unix_sec, utc_offset_sec),
        LocalCalendarDateTime::at(now_unix_sec, now_utc_offset_sec),
    )
}

fn cstr_opt(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .ok()
        .map(str::to_string)
}

fn to_cstring_ptr(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

#[no_mangle]
pub extern "C" fn telrio_client_create(
    data_dir_utf8: *const c_char,
    platform_code: u8,
) -> *mut TelrioFfiHandle {
    let dir = cstr_opt(data_dir_utf8)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let platform = match platform_code {
        0 => ClientPlatform::Macos,
        1 => ClientPlatform::Ios,
        2 => ClientPlatform::Android,
        3 => ClientPlatform::Windows,
        4 => ClientPlatform::Linux,
        _ => ClientPlatform::Cli,
    };
    Box::into_raw(Box::new(TelrioFfiHandle::new(dir, platform)))
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_destroy(handle: *mut TelrioFfiHandle) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_set_wakeup(
    handle: *mut TelrioFfiHandle,
    cb: Option<extern "C" fn(*mut c_void)>,
    userdata: *mut c_void,
) {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return;
    };
    if let Some(func) = cb {
        let ud_addr = userdata as usize;
        h.client.set_wakeup_callback(move || {
            func(ud_addr as *mut c_void);
        });
    } else {
        h.client.clear_wakeup_callback();
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_use_language(language_tag_utf8: *const c_char) -> *mut c_char {
    to_cstring_ptr(use_language(&cstr_opt(language_tag_utf8).unwrap_or_default()))
}

#[no_mangle]
pub extern "C" fn telrio_row_time(
    unix_sec: u64,
    utc_offset_sec: i32,
    now_unix_sec: u64,
    now_utc_offset_sec: i32,
) -> *mut c_char {
    to_cstring_ptr(row_time(unix_sec, utc_offset_sec, now_unix_sec, now_utc_offset_sec))
}

#[no_mangle]
pub unsafe extern "C" fn telrio_validate_server_inputs(
    host_utf8: *const c_char,
    port_utf8: *const c_char,
    token_utf8: *const c_char,
    out_can_connect: *mut bool,
) -> *mut c_char {
    let host = cstr_opt(host_utf8).unwrap_or_default();
    let port = cstr_opt(port_utf8).unwrap_or_default();
    let token = cstr_opt(token_utf8).unwrap_or_default();
    let (can_connect, hint) = validate_server_inputs(&host, &port, &token);
    if !out_can_connect.is_null() {
        unsafe { *out_can_connect = can_connect };
    }
    match hint {
        Some(msg) => to_cstring_ptr(msg.to_string()),
        None => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_sanitize_dial_input(raw_utf8: *const c_char) -> *mut c_char {
    to_cstring_ptr(sanitize_dial_input(&cstr_opt(raw_utf8).unwrap_or_default()))
}

#[no_mangle]
pub unsafe extern "C" fn telrio_sanitize_phone_recipient(raw_utf8: *const c_char) -> *mut c_char {
    let Some(raw) = cstr_opt(raw_utf8) else {
        return ptr::null_mut();
    };
    match sanitize_phone_recipient(&raw) {
        Some(clean) => to_cstring_ptr(clean),
        None => ptr::null_mut(),
    }
}

/// Connects to the specified hub endpoint if inputs pass `telrio_validate_server_inputs`.
#[no_mangle]
pub unsafe extern "C" fn telrio_client_connect_server(
    handle: *mut TelrioFfiHandle,
    hub_host_utf8: *const c_char,
    hub_port: u16,
    hub_tls: bool,
    token_utf8: *const c_char,
    client_name_utf8: *const c_char,
) {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return;
    };
    let host = cstr_opt(hub_host_utf8).unwrap_or_default();
    let token = cstr_opt(token_utf8).unwrap_or_default();
    let name = cstr_opt(client_name_utf8);
    if let Ok(hub) = HubEndpoint::new(&host, hub_port, hub_tls) {
        h.client.connect(hub, &token, name.as_deref());
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_disconnect(handle: *mut TelrioFfiHandle) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.disconnect();
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_notify_resumed(handle: *const TelrioFfiHandle) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.notify_resumed();
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_set_foreground(
    handle: *const TelrioFfiHandle,
    foreground: bool,
) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.set_foreground(foreground);
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_register_ios_push(
    handle: *mut TelrioFfiHandle,
    bundle_id_utf8: *const c_char,
    voip_token_utf8: *const c_char,
    alert_token_utf8: *const c_char,
    sandbox: bool,
) {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return;
    };
    let bundle_id = cstr_opt(bundle_id_utf8).unwrap_or_default();
    let voip = cstr_opt(voip_token_utf8).filter(|s| !s.is_empty());
    let alert = cstr_opt(alert_token_utf8).filter(|s| !s.is_empty());
    h.client.register_ios_push(&bundle_id, voip, alert, sandbox);
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_submit_push_attest(
    handle: *const TelrioFfiHandle,
    client_data_hash_utf8: *const c_char,
    attestation_utf8: *const c_char,
) {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return;
    };
    let attestation = cstr_opt(attestation_utf8).filter(|s| !s.is_empty());
    if let (Some(client_data_hash), Some(attestation)) = (cstr_opt(client_data_hash_utf8), attestation) {
        h.client.submit_push_attest(&client_data_hash, &attestation);
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_open_call_push_json(
    handle: *const TelrioFfiHandle,
    payload_json_utf8: *const c_char,
    out_admitted: *mut bool,
) -> *mut c_char {
    if !out_admitted.is_null() {
        unsafe { *out_admitted = false };
    }
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return ptr::null_mut();
    };
    let Some(raw) = cstr_opt(payload_json_utf8) else {
        return ptr::null_mut();
    };
    let Some((payload, admitted)) = h.client.open_incoming_call_push_json(&raw) else {
        return ptr::null_mut();
    };
    if !out_admitted.is_null() {
        unsafe { *out_admitted = admitted };
    }
    match serde_json::to_string(&payload) {
        Ok(json) => to_cstring_ptr(json),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_pull_json(handle: *const TelrioFfiHandle) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return ptr::null_mut();
    };
    let Some(update) = h.pull_update() else {
        return ptr::null_mut();
    };
    match serde_json::to_string(&update) {
        Ok(json) => to_cstring_ptr(json),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_thread_sms_json(
    handle: *const TelrioFfiHandle,
    line_iccid_utf8: *const c_char,
    peer_number_utf8: *const c_char,
    before_seq: u64,
    limit: usize,
) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return ptr::null_mut();
    };
    let page = h.client.thread_messages(
        &cstr_opt(line_iccid_utf8).unwrap_or_default(),
        &cstr_opt(peer_number_utf8).unwrap_or_default(),
        before_seq,
        limit,
    );
    to_cstring_ptr(serde_json::to_string(&page).unwrap_or_else(|_| "{}".into()))
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_search_sms_json(
    handle: *const TelrioFfiHandle,
    query_utf8: *const c_char,
    limit: usize,
) -> *mut c_char {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return ptr::null_mut();
    };
    let hits = h
        .client
        .search_sms(&cstr_opt(query_utf8).unwrap_or_default(), limit);
    to_cstring_ptr(serde_json::to_string(&hits).unwrap_or_else(|_| "[]".into()))
}

#[no_mangle]
pub unsafe extern "C" fn telrio_string_free(s: *mut c_char) {
    if !s.is_null() {
        let _ = unsafe { CString::from_raw(s) };
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_dial(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    slot_selector_utf8: *const c_char,
    number_utf8: *const c_char,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client.dial(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(slot_selector_utf8).unwrap_or_default(),
        &cstr_opt(number_utf8).unwrap_or_default(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_answer(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    call_id_utf8: *const c_char,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client.answer_call(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(call_id_utf8).unwrap_or_default(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_takeover_call(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    call_id_utf8: *const c_char,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client.takeover_call(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(call_id_utf8).unwrap_or_default(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_hangup(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    call_id_utf8: *const c_char,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client.hangup_call(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(call_id_utf8).unwrap_or_default(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_focus_call(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    call_id_utf8: *const c_char,
) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.focus_call(
            &cstr_opt(device_id_utf8).unwrap_or_default(),
            &cstr_opt(call_id_utf8).unwrap_or_default(),
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_send_dtmf(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    call_id_utf8: *const c_char,
    ascii_digit: u8,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client.send_dtmf(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(call_id_utf8).unwrap_or_default(),
        ascii_digit as char,
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_set_muted(handle: *const TelrioFfiHandle, muted: bool) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.set_muted(muted);
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_send_sms(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    slot_selector_utf8: *const c_char,
    to_utf8: *const c_char,
    text_utf8: *const c_char,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client.send_sms(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(slot_selector_utf8).unwrap_or_default(),
        &cstr_opt(to_utf8).unwrap_or_default(),
        &cstr_opt(text_utf8).unwrap_or_default(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_delete_sms(
    handle: *const TelrioFfiHandle,
    seqs: *const u64,
    seq_count: usize,
) -> u64 {
    if seqs.is_null() || seq_count == 0 {
        return 0;
    }
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    let slice = unsafe { slice::from_raw_parts(seqs, seq_count) };
    h.client.delete_sms(slice)
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_delete_sms_threads_json(
    handle: *const TelrioFfiHandle,
    keys_json_utf8: *const c_char,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    let Some(raw) = cstr_opt(keys_json_utf8) else {
        return 0;
    };
    let Ok(keys) = serde_json::from_str::<Vec<SmsThreadKey>>(&raw) else {
        return 0;
    };
    if keys.is_empty() {
        return 0;
    }
    h.client.delete_sms_threads(&keys)
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_delete_calls(
    handle: *const TelrioFfiHandle,
    seqs: *const u64,
    seq_count: usize,
) -> u64 {
    if seqs.is_null() || seq_count == 0 {
        return 0;
    }
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    let slice = unsafe { slice::from_raw_parts(seqs, seq_count) };
    h.client.delete_calls(slice)
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_view_thread(
    handle: *const TelrioFfiHandle,
    line_iccid_utf8: *const c_char,
    peer_number_utf8: *const c_char,
) {
    if let Some(h) = unsafe { handle.as_ref() } {
        let line_iccid = cstr_opt(line_iccid_utf8).unwrap_or_default();
        let peer_number = cstr_opt(peer_number_utf8).unwrap_or_default();
        // No peer: no conversation is on screen.
        let thread = (!peer_number.is_empty()).then_some(SmsThreadKey { line_iccid, peer_number });
        h.client.set_viewed_thread(thread);
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_select_line(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    line_iccid_utf8: *const c_char,
) {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return;
    };
    let dev = cstr_opt(device_id_utf8).unwrap_or_default();
    let iccid = cstr_opt(line_iccid_utf8).unwrap_or_default();
    h.client.set_preferences(|p| {
        p.selected_device_id = dev;
        p.selected_line_iccid = iccid;
    });
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_set_p2p_media(handle: *const TelrioFfiHandle, enabled: bool) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.set_preferences(|p| p.enable_p2p_media = enabled);
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_set_collapse_otp(
    handle: *const TelrioFfiHandle,
    collapse: bool,
) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.set_preferences(|p| p.collapse_otp_body = collapse);
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_set_line_mode(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    iccid_utf8: *const c_char,
    mode_code: u8,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    let mode = match mode_code {
        0 => LineAccessMode::Off,
        2 => LineAccessMode::Volte,
        _ => LineAccessMode::Vowifi,
    };
    h.client.set_line_mode(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(iccid_utf8).unwrap_or_default(),
        mode,
    )
}

pub(crate) fn dispatch_esim_op(client: &TelrioClient, op: u8, device: &str, a: &str, b: &str) {
    match op {
        0 => {
            client.switch_esim(device, a);
        }
        1 => client.start_add_esim(device),
        2 => client.cancel_add_esim(device),
        3 => {
            client.preview_esim(device, a, b);
        }
        4 => {
            let cc = (!a.trim().is_empty()).then_some(a);
            client.install_esim(device, cc);
        }
        5 => {
            client.rename_esim(device, a, b);
        }
        6 => {
            client.delete_esim(device, a);
        }
        7 => {
            client.preview_esim_qr_text(device, a);
        }
        _ => {}
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_esim(
    handle: *const TelrioFfiHandle,
    op: u8,
    device_id_utf8: *const c_char,
    arg1_utf8: *const c_char,
    arg2_utf8: *const c_char,
) {
    if let Some(h) = unsafe { handle.as_ref() } {
        dispatch_esim_op(
            &h.client,
            op,
            &cstr_opt(device_id_utf8).unwrap_or_default(),
            &cstr_opt(arg1_utf8).unwrap_or_default(),
            &cstr_opt(arg2_utf8).unwrap_or_default(),
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_scan_esim_qr_text(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    payload_utf8: *const c_char,
) -> bool {
    let (Some(h), Some(payload)) = (unsafe { handle.as_ref() }, cstr_opt(payload_utf8)) else {
        return false;
    };
    h.client.scan_esim_qr_payload(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &payload,
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_split_esim_lpa(raw_utf8: *const c_char) -> *mut c_char {
    let Some(raw) = cstr_opt(raw_utf8) else {
        return ptr::null_mut();
    };
    let Some((smdp, code)) = telrio_proto::ActivationCode::try_split_lpa(&raw) else {
        return ptr::null_mut();
    };
    to_cstring_ptr(format!("{smdp}\n{code}"))
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_set_flight_mode(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    flight_mode: bool,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client
        .set_flight_mode(&cstr_opt(device_id_utf8).unwrap_or_default(), flight_mode)
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_rename_device(
    handle: *const TelrioFfiHandle,
    device_id_utf8: *const c_char,
    name_utf8: *const c_char,
) -> u64 {
    let Some(h) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    h.client.rename_device(
        &cstr_opt(device_id_utf8).unwrap_or_default(),
        &cstr_opt(name_utf8).unwrap_or_default(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_check_hub_updates(handle: *const TelrioFfiHandle) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.check_hub_updates();
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_upgrade_hub(handle: *const TelrioFfiHandle) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.upgrade_hub();
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_client_upgrade_node(handle: *const TelrioFfiHandle, device_id_utf8: *const c_char) {
    if let Some(h) = unsafe { handle.as_ref() } {
        h.client.upgrade_node(&cstr_opt(device_id_utf8).unwrap_or_default());
    }
}

/// Cross-platform audio device mode: `0` = Idle, `1` = Ringing (output-only), `2` = VoiceCall (full-duplex).
#[no_mangle]
pub unsafe extern "C" fn telrio_client_audio_mode(handle: *const TelrioFfiHandle) -> u8 {
    unsafe { handle.as_ref() }.map_or(0, |h| h.client.audio_mode() as u8)
}

/// Create before starting the platform AudioUnit; destroy after its callbacks have stopped.
#[no_mangle]
pub unsafe extern "C" fn telrio_audio_create(handle: *const TelrioFfiHandle) -> *mut RealtimeAudio {
    let Some(handle) = (unsafe { handle.as_ref() }) else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(RealtimeAudio::start(Arc::clone(&handle.client))))
}

#[no_mangle]
pub unsafe extern "C" fn telrio_audio_destroy(audio: *mut RealtimeAudio) {
    if !audio.is_null() {
        drop(unsafe { Box::from_raw(audio) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_audio_capture(
    audio: *const RealtimeAudio,
    samples: *const i16,
    count: usize,
) {
    if let Some(audio) = unsafe { audio.as_ref() } {
        if !samples.is_null() && count > 0 {
            audio.capture(unsafe { slice::from_raw_parts(samples, count) });
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn telrio_audio_render(
    audio: *const RealtimeAudio,
    samples: *mut i16,
    count: usize,
) {
    if samples.is_null() || count == 0 {
        return;
    }
    let out = unsafe { slice::from_raw_parts_mut(samples, count) };
    match unsafe { audio.as_ref() } {
        Some(audio) => audio.render(out),
        None => out.fill(0),
    }
}
