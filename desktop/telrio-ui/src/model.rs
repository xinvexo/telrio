//! Clean single-source-of-truth desktop UI state model, action dispatcher, and unit tests.

use std::collections::HashSet;
use std::sync::Arc;

use telrio_core::{
    resolve_sms_line as core_resolve_sms_line, t, text, validate_server_inputs, CallPresentation,
    CommandKind, ConnectionState, EsimAddStage, HubEndpoint, Lang, ProjectedCallGroup, ReadyLine,
    SmsThreadKey, SmsThreadSummary, TelrioClient, UiSnapshot, DEFAULT_HUB_PORT,
};
use telrio_proto::{normalize_device_name, ActivationCode, CallDirection, CallPhase};

use crate::helpers::{
    flatten_ready_lines, format_feedback_toast, now_unix_sec, resolve_dial_line,
    sanitize_phone_recipient, software_of, GlobalLineItem,
};
use crate::node::{
    Action, Axis, ButtonStyle, CrossAlign, Icon, InputFieldId, NavEntry, NavTab, Node, Padding,
    Program, SelectionScope, SettingsSection, SurfaceKind, TextStyle, ToastBanner, Tone,
    WindowScaffold,
};
use crate::pages;
use crate::selection::SelectionSet;

#[derive(Debug, Clone)]
pub enum SideEffect {
    None,
    CopyToClipboard(String),
    FocusInput(InputFieldId),
    PickEsimQrImage {
        device_id: String,
    },
    /// Ask before `on_confirm` is done; `destructive`: it cannot be undone.
    Confirm {
        title: String,
        message: String,
        confirm_label: String,
        destructive: bool,
        on_confirm: Action,
    },
    /// The language has changed: what the shell wrote outside the pages (its menus) is to be
    /// written again.
    LanguageChanged,
}

pub struct DesktopUiModel {
    pub tab: NavTab,
    pub settings_section: SettingsSection,
    pub selected_device_id: Option<String>,
    pub editing_device_name_id: Option<String>,
    pub device_name_input: String,
    pub esim_smdp_input: String,
    pub esim_code_input: String,
    pub esim_cc_input: String,
    pub esim_scanning_qr: bool,
    last_esim_stage: Option<(String, EsimAddStage)>,
    pub editing_esim_nickname: Option<(String, String)>,
    pub esim_nickname_input: String,
    pub selected_thread: Option<SmsThreadKey>,
    pub focused_sms_seq: Option<u64>,
    pub sms_line_override: Option<String>,
    pub composing_new_sms: bool,
    pub recents_missed_only: bool,
    /// The card and the number whose calls are shown in place of the keypad.
    pub call_detail: Option<SmsThreadKey>,
    pub dial_input: String,
    pub sms_recipient_input: String,
    pub sms_compose_input: String,
    pub search_input: String,
    pub hub_host_input: String,
    pub hub_port_input: String,
    pub hub_tls_input: bool,
    pub token_input: String,
    pub client_name_input: String,
    pub latest_copied_otp: Option<String>,
    pub toggled_otp_seqs: HashSet<u64>,
    pub in_call_dtmf_digits: String,
    /// The language the system would have the client in: what it speaks unless the user has
    /// chosen one in the settings (`ClientPreferences::language`).
    pub system_lang: Lang,

    // Generic multi-select sets (single implementation for Threads, Messages, and Call History)
    pub thread_sel: SelectionSet<SmsThreadKey>,
    pub sms_sel: SelectionSet<u64>,
    pub call_sel: SelectionSet<u64>,

    // Single transient top toast channel
    pub toast: Option<ToastBanner>,
    next_toast_id: u64,
    seeded_prefs: bool,
}

impl Default for DesktopUiModel {
    fn default() -> Self {
        Self {
            tab: NavTab::Messages,
            settings_section: SettingsSection::Server,
            selected_device_id: None,
            editing_device_name_id: None,
            device_name_input: String::new(),
            esim_smdp_input: String::new(),
            esim_code_input: String::new(),
            esim_cc_input: String::new(),
            esim_scanning_qr: false,
            last_esim_stage: None,
            editing_esim_nickname: None,
            esim_nickname_input: String::new(),
            selected_thread: None,
            focused_sms_seq: None,
            sms_line_override: None,
            composing_new_sms: false,
            recents_missed_only: false,
            call_detail: None,
            dial_input: String::new(),
            sms_recipient_input: String::new(),
            sms_compose_input: String::new(),
            search_input: String::new(),
            hub_host_input: String::new(),
            hub_port_input: DEFAULT_HUB_PORT.to_string(),
            hub_tls_input: false,
            token_input: String::new(),
            client_name_input: "Mac".to_string(),
            latest_copied_otp: None,
            toggled_otp_seqs: HashSet::new(),
            in_call_dtmf_digits: String::new(),
            system_lang: Lang::default(),
            thread_sel: SelectionSet::new(),
            sms_sel: SelectionSet::new(),
            call_sel: SelectionSet::new(),
            toast: None,
            next_toast_id: 1,
            seeded_prefs: false,
        }
    }
}

impl DesktopUiModel {
    pub fn show_toast(&mut self, text: impl Into<String>, tone: Tone) {
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.wrapping_add(1).max(1);
        self.toast = Some(ToastBanner {
            id,
            text: text.into(),
            tone,
        });
    }

    pub fn dismiss_toast(&mut self, expected_id: Option<u64>) -> bool {
        let should_clear = match (&self.toast, expected_id) {
            (Some(_), None) => true,
            (Some(cur), Some(id)) => cur.id == id,
            (None, _) => false,
        };
        if should_clear {
            self.toast = None;
        }
        should_clear
    }

    pub(crate) fn resolve_sms_line<'a>(
        &self,
        _snap: &UiSnapshot,
        all_lines: &'a [GlobalLineItem],
        fallback_idx: Option<usize>,
    ) -> Option<&'a GlobalLineItem> {
        let active_thread = (!self.composing_new_sms)
            .then_some(self.selected_thread.as_ref())
            .flatten();
        core_resolve_sms_line(
            all_lines,
            self.sms_line_override.as_deref(),
            active_thread,
            fallback_idx,
        )
    }

    pub(crate) fn server_input_state(&self) -> (bool, Option<&'static str>) {
        validate_server_inputs(&self.hub_host_input, &self.hub_port_input, &self.token_input)
    }

    pub fn sync_from_snapshot(&mut self, snap: &UiSnapshot) {
        if !self.seeded_prefs {
            if !snap.prefs.hub_host.is_empty() {
                self.hub_host_input = snap.prefs.hub_host.clone();
                self.hub_port_input = snap.prefs.hub_port.to_string();
                self.hub_tls_input = snap.prefs.hub_tls;
            }
            if !snap.prefs.token.is_empty() {
                self.token_input = snap.prefs.token.clone();
            }
            if !snap.prefs.client_name.is_empty() {
                self.client_name_input = snap.prefs.client_name.clone();
            }
            if matches!(snap.connection, ConnectionState::Unconfigured) {
                self.tab = NavTab::Settings;
                self.settings_section = SettingsSection::Server;
            }
            self.seeded_prefs = true;
        }

        if let Some(ref sel) = self.selected_thread {
            let exists_in_threads = snap
                .threads
                .iter()
                .any(|t| t.line_iccid == sel.line_iccid && t.peer_number == sel.peer_number);
            let has_pending = snap.pending_sms.iter().any(|p| p.matches_thread(sel));
            if !exists_in_threads && !has_pending {
                self.selected_thread = None;
                self.focused_sms_seq = None;
                self.sms_sel.exit();
            }
        }
        if self.selected_thread.is_none() && !self.composing_new_sms {
            self.selected_thread = snap.threads.first().map(|t| SmsThreadKey {
                line_iccid: t.line_iccid.clone(),
                peer_number: t.peer_number.clone(),
            });
        }

        if self
            .editing_device_name_id
            .as_ref()
            .is_some_and(|id| !snap.devices.iter().any(|d| &d.device_id == id))
        {
            self.editing_device_name_id = None;
        }
        match &snap.esim_add {
            None => {
                if self.last_esim_stage.is_some() {
                    self.esim_smdp_input.clear();
                    self.esim_code_input.clear();
                    self.esim_cc_input.clear();
                    self.esim_scanning_qr = false;
                    self.last_esim_stage = None;
                }
            }
            Some(add) => {
                let next_key = (add.device_id.clone(), add.stage);
                if self.last_esim_stage.as_ref() != Some(&next_key) {
                    if !add.smdp.is_empty() || add.stage == EsimAddStage::Input && self.last_esim_stage.is_none() {
                        self.esim_smdp_input.clone_from(&add.smdp);
                        self.esim_code_input.clone_from(&add.matching_code);
                    }
                    if add.stage != EsimAddStage::Input {
                        self.esim_scanning_qr = false;
                    }
                    self.last_esim_stage = Some(next_key);
                }
            }
        }
        if self
            .editing_esim_nickname
            .as_ref()
            .is_some_and(|(dev_id, iccid)| {
                !snap
                    .devices
                    .iter()
                    .any(|d| &d.device_id == dev_id && d.card_slot.owns_iccid(iccid))
            })
        {
            self.editing_esim_nickname = None;
        }

        if self
            .selected_device_id
            .as_ref()
            .is_none_or(|id| !snap.devices.iter().any(|d| &d.device_id == id))
        {
            self.selected_device_id = snap
                .devices
                .iter()
                .find(|d| d.online)
                .or_else(|| snap.devices.first())
                .map(|d| d.device_id.clone());
        }

        if snap.local_stage_call().is_none() {
            self.in_call_dtmf_digits.clear();
        }

        self.thread_sel.prune(
            |k| {
                snap.threads
                    .iter()
                    .any(|t| t.line_iccid == k.line_iccid && t.peer_number == k.peer_number)
            },
            snap.threads.is_empty(),
        );
        self.sms_sel.prune(
            |seq| snap.sms_records.binary_search_by_key(seq, |r| r.seq).is_ok(),
            snap.sms_records.is_empty(),
        );
        let live_call_seqs: HashSet<u64> = snap.calls.calls().map(|call| call.seq).collect();
        self.call_sel
            .prune(|seq| live_call_seqs.contains(seq), live_call_seqs.is_empty());
        // A number's page goes with the last of its calls.
        self.call_detail
            .take_if(|key| snap.calls.between(&key.line_iccid, &key.peer_number).next().is_none());
    }

    /// The conversation the window shows, if it shows one: what the core takes as read while
    /// the app is in front of the user.
    pub fn viewed_thread(&self) -> Option<SmsThreadKey> {
        let shown = self.tab == NavTab::Messages && !self.composing_new_sms;
        self.selected_thread.clone().filter(|_| shown)
    }

    pub fn on_command_feedback(
        &mut self,
        client: &TelrioClient,
        req_id: u64,
        kind: CommandKind,
        ok: bool,
        message: &str,
    ) {
        if !ok {
            if let Some(failed) = client.take_failed_sms_draft(req_id) {
                if self.sms_compose_input.trim().is_empty() {
                    self.sms_compose_input = failed.text;
                }
            }
        }
        if let Some(toast) = client.feedback_toast(req_id, kind, ok, message) {
            self.show_toast(toast, if ok { Tone::Success } else { Tone::Danger });
        }
    }

    pub fn on_input_changed(&mut self, field: InputFieldId, value: String) -> bool {
        match field {
            InputFieldId::DialNumber => {
                let changed = self.dial_input.trim().is_empty() != value.trim().is_empty();
                self.dial_input = value;
                changed
            }
            InputFieldId::SmsRecipient => {
                let changed = !self.sms_compose_input.trim().is_empty()
                    && (sanitize_phone_recipient(&self.sms_recipient_input).is_some()
                        != sanitize_phone_recipient(&value).is_some());
                self.sms_recipient_input = value;
                changed
            }
            InputFieldId::SmsComposeText => {
                let changed =
                    self.sms_compose_input.trim().is_empty() != value.trim().is_empty();
                self.sms_compose_input = value;
                changed
            }
            InputFieldId::SearchFilter => {
                let changed = self.search_input.trim() != value.trim();
                self.search_input = value;
                if !self.search_input.trim().is_empty() {
                    self.thread_sel.exit();
                } else {
                    self.focused_sms_seq = None;
                }
                changed
            }
            InputFieldId::HubHost => {
                let before = self.server_input_state();
                self.hub_host_input = value;
                self.server_input_state() != before
            }
            InputFieldId::HubPort => {
                let before = self.server_input_state();
                self.hub_port_input = value;
                self.server_input_state() != before
            }
            InputFieldId::ClientToken => {
                let before = self.server_input_state();
                self.token_input = value;
                self.server_input_state() != before
            }
            InputFieldId::ClientName => {
                self.client_name_input = value;
                false
            }
            InputFieldId::DeviceName => {
                self.device_name_input = value;
                false
            }
            InputFieldId::EsimSmdp => {
                if let Some((smdp, code)) = ActivationCode::try_split_lpa(&value) {
                    self.esim_smdp_input = smdp;
                    self.esim_code_input = code;
                    return true;
                }
                let changed = self.esim_smdp_input.trim().is_empty() != value.trim().is_empty();
                self.esim_smdp_input = value;
                changed
            }
            InputFieldId::EsimActivationCode => {
                if let Some((smdp, code)) = ActivationCode::try_split_lpa(&value) {
                    self.esim_smdp_input = smdp;
                    self.esim_code_input = code;
                    return true;
                }
                let changed = self.esim_code_input.trim().is_empty() != value.trim().is_empty();
                self.esim_code_input = value;
                changed
            }
            InputFieldId::EsimConfirmationCode => {
                let changed = self.esim_cc_input.trim().is_empty() != value.trim().is_empty();
                self.esim_cc_input = value;
                changed
            }
            InputFieldId::EsimNickname => {
                self.esim_nickname_input = value;
                false
            }
        }
    }

    fn clear_all_selections(&mut self) {
        self.thread_sel.exit();
        self.sms_sel.exit();
        self.call_sel.exit();
    }

    fn all_thread_keys(snap: &UiSnapshot) -> Vec<SmsThreadKey> {
        snap.threads
            .iter()
            .map(|th| SmsThreadKey {
                line_iccid: th.line_iccid.clone(),
                peer_number: th.peer_number.clone(),
            })
            .collect()
    }

    fn current_thread_sms_seqs(&self, snap: &UiSnapshot) -> Vec<u64> {
        let Some(ref sel) = self.selected_thread else {
            return Vec::new();
        };
        snap.sms_records
            .iter()
            .filter(|m| sel.holds(m))
            .map(|m| m.seq)
            .collect()
    }

    /// The rows of the call history that the filter chosen shows.
    pub(crate) fn recents<'a>(&self, snap: &'a UiSnapshot) -> &'a [ProjectedCallGroup] {
        match self.recents_missed_only {
            true => &snap.calls.missed,
            false => &snap.calls.all,
        }
    }

    pub fn dispatch(&mut self, action: Action, client: &Arc<TelrioClient>) -> SideEffect {
        self.dispatch_with_snapshot(action, client, &client.snapshot())
    }

    pub fn dispatch_with_snapshot(
        &mut self,
        action: Action,
        client: &Arc<TelrioClient>,
        snap: &UiSnapshot,
    ) -> SideEffect {
        let t = t();
        let all_lines = flatten_ready_lines(snap);
        let dial_idx = resolve_dial_line(snap, &all_lines);
        let (dial_dev_id, dial_line_sel) = dial_idx
            .and_then(|i| all_lines.get(i))
            .map(|it| {
                let sel = if !it.line.iccid.is_empty() {
                    it.line.iccid.clone()
                } else {
                    it.line.slot_index.to_string()
                };
                (it.device_id.clone(), sel)
            })
            .unwrap_or_default();

        match action {
            Action::SwitchTab(t) => {
                if self.tab != t {
                    self.clear_all_selections();
                    self.editing_device_name_id = None;
                    self.call_detail = None;
                    self.tab = t;
                }
            }
            Action::SelectDevice(id) => {
                if self.editing_device_name_id.as_deref() != Some(id.as_str()) {
                    self.editing_device_name_id = None;
                }
                self.selected_device_id = Some(id);
            }
            Action::SelectSettingsSection(sec) => {
                self.settings_section = sec;
            }
            Action::SelectNodeLine { iccid } => {
                let owner_dev = all_lines
                    .iter()
                    .find(|it| it.matches_card(&iccid))
                    .map(|it| it.device_id.clone())
                    .unwrap_or_default();
                client.set_preferences(|p| {
                    if !owner_dev.is_empty() {
                        p.selected_device_id = owner_dev;
                    }
                    p.selected_line_iccid = iccid;
                });
            }
            Action::SelectSmsSendLine { iccid } => {
                self.sms_line_override = Some(iccid);
            }
            Action::SelectThread(key) => {
                self.composing_new_sms = false;
                self.sms_line_override = None;
                self.sms_sel.exit();
                self.focused_sms_seq = None;
                self.selected_thread = Some(key);
            }
            Action::SelectSmsSearchHit {
                thread,
                matched_seq,
            } => {
                self.composing_new_sms = false;
                self.sms_line_override = None;
                self.sms_sel.exit();
                self.selected_thread = Some(thread);
                self.focused_sms_seq = matched_seq;
            }
            Action::StartNewSms => {
                self.tab = NavTab::Messages;
                self.composing_new_sms = true;
                self.thread_sel.exit();
                self.sms_sel.exit();
                self.focused_sms_seq = None;
                self.selected_thread = None;
                self.sms_recipient_input.clear();
            }
            Action::DismissToast => {
                self.toast = None;
            }

            // Unified multi-select lifecycle
            Action::ToggleSelectionMode(scope) => match scope {
                SelectionScope::Threads => self.thread_sel.toggle_mode(),
                SelectionScope::Messages => self.sms_sel.toggle_mode(),
                SelectionScope::Calls => self.call_sel.toggle_mode(),
            },
            Action::ToggleAllInScope(scope) => match scope {
                SelectionScope::Threads => {
                    let keys = Self::all_thread_keys(snap);
                    self.thread_sel.toggle_all(keys);
                }
                SelectionScope::Messages => {
                    let seqs = self.current_thread_sms_seqs(snap);
                    self.sms_sel.toggle_all(seqs);
                }
                SelectionScope::Calls => {
                    let shown = self.recents(snap).iter().flat_map(|row| &row.calls);
                    self.call_sel.toggle_all(shown.map(|call| call.seq).collect());
                }
            },
            Action::RequestDeleteSelected(scope) => match scope {
                SelectionScope::Threads => {
                    let keys = self.thread_sel.cloned_vec();
                    return self.dispatch_with_snapshot(Action::RequestDeleteThreads(keys), client, snap);
                }
                SelectionScope::Messages => {
                    let seqs = self.sms_sel.sorted_vec();
                    return self.dispatch_with_snapshot(Action::RequestDeleteSms(seqs), client, snap);
                }
                SelectionScope::Calls => {
                    let seqs = self.call_sel.sorted_vec();
                    return self.dispatch_with_snapshot(Action::RequestDeleteCalls(seqs), client, snap);
                }
            },

            Action::EnterSelectionWithThread(key) => self.thread_sel.enter_with(key),
            Action::ToggleThreadSelected(key) => self.thread_sel.toggle_item(key),
            Action::RequestDeleteThreads(keys) => {
                if keys.is_empty() {
                    return SideEffect::None;
                }
                let n = keys.len();
                return SideEffect::Confirm {
                    destructive: true,
                    title: if n == 1 {
                        t.delete_thread_title(&keys[0].peer_number)
                    } else {
                        t.delete_threads_title(n)
                    },
                    message: t.delete_threads_note.into(),
                    confirm_label: if n == 1 {
                        t.delete_thread_confirm.into()
                    } else {
                        t.delete_threads_confirm(n)
                    },
                    on_confirm: Action::ConfirmDeleteThreads(keys),
                };
            }
            Action::ConfirmDeleteThreads(keys) => {
                let is_online = matches!(snap.connection, ConnectionState::Connected { .. });
                let _ = client.delete_sms_threads(&keys);
                if is_online {
                    self.thread_sel.remove_confirmed(&keys);
                    if self
                        .selected_thread
                        .as_ref()
                        .is_some_and(|cur| keys.contains(cur))
                    {
                        self.selected_thread = None;
                        self.focused_sms_seq = None;
                        self.sms_sel.exit();
                    }
                }
            }

            Action::EnterSelectionWithSms(seq) => self.sms_sel.enter_with(seq),
            Action::ToggleSmsSelected(seq) => self.sms_sel.toggle_item(seq),
            Action::RequestDeleteSms(mut seqs) => {
                seqs.sort_unstable();
                seqs.dedup();
                if seqs.is_empty() {
                    return SideEffect::None;
                }
                let n = seqs.len();
                return SideEffect::Confirm {
                    destructive: true,
                    title: if n == 1 {
                        t.delete_sms_title.into()
                    } else {
                        t.delete_sms_title_n(n)
                    },
                    message: t.delete_note.into(),
                    confirm_label: if n == 1 {
                        t.delete_sms_confirm.into()
                    } else {
                        t.delete_sms_confirm_n(n)
                    },
                    on_confirm: Action::ConfirmDeleteSms(seqs),
                };
            }
            Action::ConfirmDeleteSms(seqs) => {
                let is_online = matches!(snap.connection, ConnectionState::Connected { .. });
                let _ = client.delete_sms(&seqs);
                if is_online {
                    for s in &seqs {
                        self.toggled_otp_seqs.remove(s);
                        if self.focused_sms_seq == Some(*s) {
                            self.focused_sms_seq = None;
                        }
                    }
                    self.sms_sel.remove_confirmed(&seqs);
                }
            }

            Action::EnterSelectionWithCalls(seqs) => {
                self.call_sel.exit();
                self.call_sel.toggle_all(seqs);
            }
            Action::ToggleCallsSelected(seqs) => self.call_sel.toggle_all(seqs),
            Action::RequestDeleteCalls(mut seqs) => {
                seqs.sort_unstable();
                seqs.dedup();
                if seqs.is_empty() {
                    return SideEffect::None;
                }
                let n = seqs.len();
                return SideEffect::Confirm {
                    destructive: true,
                    title: if n == 1 {
                        t.delete_call_title.into()
                    } else {
                        t.delete_calls_title(n)
                    },
                    message: t.delete_note.into(),
                    confirm_label: if n == 1 {
                        t.delete_call_confirm.into()
                    } else {
                        t.delete_calls_confirm(n)
                    },
                    on_confirm: Action::ConfirmDeleteCalls(seqs),
                };
            }
            Action::ConfirmDeleteCalls(seqs) => {
                let is_online = matches!(snap.connection, ConnectionState::Connected { .. });
                let _ = client.delete_calls(&seqs);
                if is_online {
                    self.call_sel.remove_confirmed(&seqs);
                }
            }
            Action::OpenCallDetail(key) => {
                self.call_sel.exit();
                self.call_detail = Some(key);
            }
            Action::CloseCallDetail => {
                self.call_detail = None;
            }

            Action::MessagePeer(key) => {
                self.clear_all_selections();
                self.call_detail = None;
                self.tab = NavTab::Messages;
                self.focused_sms_seq = None;
                let has_thread = |t: &SmsThreadSummary| t.line_iccid == key.line_iccid && t.peer_number == key.peer_number;
                self.composing_new_sms = !snap.threads.iter().any(has_thread);
                if self.composing_new_sms {
                    // A text to begin the conversation with, from the card if it has a line.
                    self.sms_line_override = all_lines
                        .iter()
                        .any(|line| line.matches_card(&key.line_iccid))
                        .then_some(key.line_iccid);
                    self.sms_recipient_input = key.peer_number;
                } else {
                    self.sms_line_override = None;
                    self.selected_thread = Some(key);
                }
            }
            Action::DialPeer { line_iccid, peer } => {
                self.call_detail = None;
                self.tab = NavTab::Phone;
                if !snap.live_calls.is_empty() || peer.trim().is_empty() {
                    return SideEffect::None;
                }
                self.dial_input = peer.clone();
                if !matches!(snap.connection, ConnectionState::Connected { .. }) {
                    client.dial("", &line_iccid, &peer);
                    return SideEffect::None;
                }
                let (use_dev, use_sel) = if !line_iccid.is_empty() {
                    if let Some(hit) = all_lines.iter().find(|it| it.matches_card(&line_iccid)) {
                        (hit.device_id.clone(), hit.slot_selector())
                    } else {
                        (String::new(), String::new())
                    }
                } else {
                    (dial_dev_id, dial_line_sel)
                };
                if use_dev.is_empty() {
                    self.show_toast(format_feedback_toast(CommandKind::Dial, "no_ready_line"), Tone::Danger);
                    return SideEffect::None;
                }
                client.dial(&use_dev, &use_sel, &peer);
            }
            Action::SendSmsSubmit => {
                let body = self.sms_compose_input.trim().to_string();
                if body.is_empty() {
                    return SideEffect::None;
                }
                if !matches!(snap.connection, ConnectionState::Connected { .. }) {
                    self.show_toast(format_feedback_toast(CommandKind::SendSms, "not_connected"), Tone::Danger);
                    return SideEffect::None;
                }
                let Some(send_item) = self.resolve_sms_line(snap, &all_lines, dial_idx) else {
                    self.show_toast(format_feedback_toast(CommandKind::SendSms, "no_ready_line"), Tone::Danger);
                    return SideEffect::None;
                };

                let is_new_compose = self.composing_new_sms
                    || (self.selected_thread.is_none() && snap.threads.is_empty());
                let raw_target = if is_new_compose {
                    if self.sms_recipient_input.trim().is_empty() {
                        self.show_toast(t.enter_recipient, Tone::Warning);
                        return SideEffect::None;
                    }
                    self.sms_recipient_input.clone()
                } else if let Some(sel) = &self.selected_thread {
                    sel.peer_number.clone()
                } else {
                    self.show_toast(t.pick_thread_or_recipient, Tone::Warning);
                    return SideEffect::None;
                };

                let Some(target) = sanitize_phone_recipient(&raw_target) else {
                    self.show_toast(format_feedback_toast(CommandKind::SendSms, "invalid_number"), Tone::Danger);
                    return SideEffect::None;
                };

                let send_dev_id = send_item.device_id.clone();
                let send_sel = send_item.slot_selector();
                let send_line_key = send_item.thread_line_key();
                let _ = client.send_sms(&send_dev_id, &send_sel, &target, &body);
                self.sms_compose_input.clear();
                self.sms_recipient_input.clear();
                self.composing_new_sms = false;
                self.focused_sms_seq = None;
                self.sms_line_override = None;
                self.selected_thread = Some(SmsThreadKey {
                    line_iccid: send_line_key,
                    peer_number: target,
                });
            }
            Action::CopyText(s) => {
                self.latest_copied_otp = Some(s.clone());
                self.show_toast(t.copied_to_clipboard, Tone::Success);
                return SideEffect::CopyToClipboard(s);
            }
            Action::CopyEid(eid) => {
                self.show_toast(t.eid_copied, Tone::Success);
                return SideEffect::CopyToClipboard(eid);
            }
            Action::KeypadPress(ch) => {
                if let Some(call) = snap.local_stage_call() {
                    if call.phase == CallPhase::Active && call.is_local_audio_owner() {
                        client.send_dtmf(&call.device_id, &call.call_id, ch);
                        self.in_call_dtmf_digits.push(ch);
                    }
                } else {
                    self.dial_input.push(ch);
                }
            }
            Action::KeypadBackspace => {
                if snap.local_stage_call().is_none() {
                    self.dial_input.pop();
                }
            }
            Action::KeypadClear => {
                if snap.local_stage_call().is_none() {
                    self.dial_input.clear();
                }
            }
            Action::DialCurrentInput => {
                if !snap.live_calls.is_empty() {
                    self.tab = NavTab::Phone;
                    return SideEffect::None;
                }
                let num = self.dial_input.trim().to_string();
                if !num.is_empty() {
                    if matches!(snap.connection, ConnectionState::Connected { .. })
                        && dial_dev_id.is_empty()
                    {
                        self.show_toast(format_feedback_toast(CommandKind::Dial, "no_ready_line"), Tone::Danger);
                        return SideEffect::None;
                    }
                    client.dial(&dial_dev_id, &dial_line_sel, &num);
                }
            }
            Action::QuickDial(num) => {
                self.tab = NavTab::Phone;
                if !snap.live_calls.is_empty() || num.trim().is_empty() {
                    return SideEffect::None;
                }
                self.dial_input = num.clone();
                if matches!(snap.connection, ConnectionState::Connected { .. })
                    && dial_dev_id.is_empty()
                {
                    self.show_toast(format_feedback_toast(CommandKind::Dial, "no_ready_line"), Tone::Danger);
                    return SideEffect::None;
                }
                client.dial(&dial_dev_id, &dial_line_sel, &num);
            }
            Action::AnswerCall { device_id, call_id } => {
                self.in_call_dtmf_digits.clear();
                client.answer_call(&device_id, &call_id);
            }
            Action::TakeoverCall { device_id, call_id } => {
                self.tab = NavTab::Phone;
                self.in_call_dtmf_digits.clear();
                client.takeover_call(&device_id, &call_id);
            }
            Action::HangupCall { device_id, call_id } => {
                if snap
                    .active_call
                    .as_ref()
                    .is_some_and(|c| c.device_id == device_id && c.call_id == call_id)
                {
                    self.in_call_dtmf_digits.clear();
                }
                client.hangup_call(&device_id, &call_id);
            }
            Action::EndAndAnswerCall {
                end_device_id,
                end_call_id,
                answer_device_id,
                answer_call_id,
            } => {
                self.in_call_dtmf_digits.clear();
                client.hangup_call(&end_device_id, &end_call_id);
                client.answer_call(&answer_device_id, &answer_call_id);
            }
            Action::FocusCall { device_id, call_id } => {
                self.in_call_dtmf_digits.clear();
                client.focus_call(&device_id, &call_id);
            }
            Action::ToggleMute => {
                if let Some(call) = &snap.active_call {
                    client.set_muted(!call.muted);
                }
            }
            Action::SetCollapseOtpBody(on) => {
                self.toggled_otp_seqs.clear();
                client.set_preferences(|p| p.collapse_otp_body = on);
            }
            Action::SetEnableP2pMedia(on) => {
                client.set_preferences(|p| p.enable_p2p_media = on);
            }
            Action::SetHubTls(on) => {
                // A port that is the default of the other way follows the switch.
                if self.hub_port_input.trim() == HubEndpoint::default_port(self.hub_tls_input).to_string() {
                    self.hub_port_input = HubEndpoint::default_port(on).to_string();
                }
                self.hub_tls_input = on;
            }
            Action::SetLanguage(choice) => {
                client.set_preferences(|p| p.language = choice);
                text::set_lang(choice.unwrap_or(self.system_lang));
                return SideEffect::LanguageChanged;
            }
            Action::SetRecentsFilterMissed(missed) => {
                self.recents_missed_only = missed;
            }
            Action::ConnectServer => {
                let hub = HubEndpoint::parse_port(&self.hub_port_input)
                    .and_then(|port| HubEndpoint::new(&self.hub_host_input, port, self.hub_tls_input));
                if let (Ok(hub), false) = (hub, self.token_input.trim().is_empty()) {
                    client.connect(hub, &self.token_input, Some(&self.client_name_input));
                }
            }
            Action::DisconnectServer => {
                client.disconnect();
            }
            Action::ToggleOtpOriginal(seq) => {
                if !self.toggled_otp_seqs.remove(&seq) {
                    self.toggled_otp_seqs.insert(seq);
                }
            }
            Action::SwitchProfile { device_id, iccid } => {
                let _ = client.switch_esim(&device_id, &iccid);
            }
            Action::SetLineAccessMode {
                device_id,
                iccid,
                mode,
            } => {
                let _ = client.set_line_mode(&device_id, &iccid, mode);
            }
            Action::SetDeviceFlightMode {
                device_id,
                flight_mode,
            } => {
                client.set_flight_mode(&device_id, flight_mode);
            }
            Action::StartRenameDevice(id) => {
                self.clear_all_selections();
                self.tab = NavTab::Lines;
                self.selected_device_id = Some(id.clone());
                self.device_name_input = snap
                    .devices
                    .iter()
                    .find(|d| d.device_id == id)
                    .map(|d| d.device_name.clone())
                    .unwrap_or_default();
                self.editing_device_name_id = Some(id);
                return SideEffect::FocusInput(InputFieldId::DeviceName);
            }
            Action::CancelRenameDevice => {
                self.editing_device_name_id = None;
            }
            Action::SubmitRenameDevice => {
                let Some(id) = self.editing_device_name_id.clone() else {
                    return SideEffect::None;
                };
                let clean = match normalize_device_name(&self.device_name_input) {
                    Ok(s) => s,
                    Err(why) => {
                        self.show_toast(
                            format_feedback_toast(CommandKind::DeviceConfig, why),
                            Tone::Danger,
                        );
                        return SideEffect::None;
                    }
                };
                if !matches!(snap.connection, ConnectionState::Connected { .. }) {
                    self.show_toast(
                        format_feedback_toast(CommandKind::DeviceConfig, "not_connected"),
                        Tone::Danger,
                    );
                    return SideEffect::None;
                }
                let unchanged = !clean.is_empty()
                    && snap
                        .devices
                        .iter()
                        .any(|d| d.device_id == id && d.device_name == clean);
                self.editing_device_name_id = None;
                if !unchanged {
                    client.rename_device(&id, &clean);
                }
            }
            Action::ResetDeviceName(id) => {
                if !matches!(snap.connection, ConnectionState::Connected { .. }) {
                    self.show_toast(
                        format_feedback_toast(CommandKind::DeviceConfig, "not_connected"),
                        Tone::Danger,
                    );
                    return SideEffect::None;
                }
                if self.editing_device_name_id.as_deref() == Some(id.as_str()) {
                    self.editing_device_name_id = None;
                }
                client.rename_device(&id, "");
            }
            Action::StartAddEsim(device_id) => {
                self.clear_all_selections();
                self.tab = NavTab::Lines;
                self.selected_device_id = Some(device_id.clone());
                self.editing_esim_nickname = None;
                self.esim_smdp_input.clear();
                self.esim_code_input.clear();
                self.esim_cc_input.clear();
                self.esim_scanning_qr = false;
                client.start_add_esim(&device_id);
                return SideEffect::FocusInput(InputFieldId::EsimSmdp);
            }
            Action::CancelAddEsim(device_id) => {
                self.esim_scanning_qr = false;
                client.cancel_add_esim(&device_id);
            }
            Action::SetEsimScanMode(scanning) => {
                self.esim_scanning_qr = scanning;
                if !scanning {
                    return SideEffect::FocusInput(InputFieldId::EsimSmdp);
                }
            }
            Action::FocusEsimCode => {
                return SideEffect::FocusInput(InputFieldId::EsimActivationCode);
            }
            Action::PickEsimQrImage(device_id) => {
                return SideEffect::PickEsimQrImage { device_id };
            }
            Action::SubmitPreviewEsim(device_id) => {
                if !self.esim_smdp_input.trim().is_empty() {
                    self.esim_scanning_qr = false;
                    let _ = client.preview_esim(
                        &device_id,
                        &self.esim_smdp_input,
                        &self.esim_code_input,
                    );
                }
            }
            Action::SubmitInstallEsim(device_id) => {
                let cc = (!self.esim_cc_input.trim().is_empty())
                    .then_some(self.esim_cc_input.as_str());
                let _ = client.install_esim(&device_id, cc);
            }
            Action::StartRenameEsim { device_id, iccid } => {
                let current = snap
                    .devices
                    .iter()
                    .find(|d| d.device_id == device_id)
                    .and_then(|d| d.card_slot.profiles().iter().find(|p| p.iccid == iccid))
                    .map(|p| {
                        if !p.nickname.is_empty() {
                            p.nickname.clone()
                        } else {
                            p.name.clone()
                        }
                    })
                    .unwrap_or_default();
                self.esim_nickname_input = current;
                self.editing_esim_nickname = Some((device_id, iccid));
                return SideEffect::FocusInput(InputFieldId::EsimNickname);
            }
            Action::CancelRenameEsim => {
                self.editing_esim_nickname = None;
            }
            Action::SubmitRenameEsim => {
                if let Some((device_id, iccid)) = self.editing_esim_nickname.take() {
                    let _ = client.rename_esim(&device_id, &iccid, &self.esim_nickname_input);
                }
            }
            Action::ResetEsimNickname { device_id, iccid } => {
                if self
                    .editing_esim_nickname
                    .as_ref()
                    .is_some_and(|(d, i)| d == &device_id && i == &iccid)
                {
                    self.editing_esim_nickname = None;
                }
                let _ = client.rename_esim(&device_id, &iccid, "");
            }
            Action::RequestDeleteEsim {
                device_id,
                iccid,
                name,
            } => {
                let label = if name.trim().is_empty() {
                    iccid.clone()
                } else {
                    name
                };
                return SideEffect::Confirm {
                    title: t.delete_esim.into(),
                    message: t.delete_esim_confirm(&label),
                    confirm_label: t.delete_esim.into(),
                    destructive: true,
                    on_confirm: Action::ConfirmDeleteEsim { device_id, iccid },
                };
            }
            Action::ConfirmDeleteEsim { device_id, iccid } => {
                let _ = client.delete_esim(&device_id, &iccid);
            }
            Action::CheckUpdates(program) => match program {
                Program::App => client.check_app_update(),
                Program::Hub | Program::Node(_) => client.check_hub_updates(),
            },
            Action::RequestUpgrade(program) => {
                if let Some(release) = software_of(snap, &program).and_then(|software| software.newer) {
                    return SideEffect::Confirm {
                        title: release.confirm_title,
                        message: release.confirm_body,
                        confirm_label: t.upgrade_now.into(),
                        destructive: false,
                        on_confirm: Action::Upgrade(program),
                    };
                }
            }
            Action::Upgrade(program) => match program {
                Program::App => client.upgrade_app(),
                Program::Hub => client.upgrade_hub(),
                Program::Node(device_id) => client.upgrade_node(&device_id),
            },
            Action::FocusSearch => {
                if !matches!(snap.connection, ConnectionState::Unconfigured) {
                    if self.tab != NavTab::Messages {
                        self.clear_all_selections();
                        self.editing_device_name_id = None;
                        self.call_detail = None;
                        self.tab = NavTab::Messages;
                    }
                    self.thread_sel.exit();
                    return SideEffect::FocusInput(InputFieldId::SearchFilter);
                }
            }
            Action::EscapeKey => {
                if self.sms_sel.is_active() {
                    self.sms_sel.exit();
                } else if self.thread_sel.is_active() {
                    self.thread_sel.exit();
                } else if self.call_sel.is_active() {
                    self.call_sel.exit();
                } else if self.call_detail.is_some() {
                    self.call_detail = None;
                } else if self.editing_device_name_id.is_some() {
                    self.editing_device_name_id = None;
                } else if self.editing_esim_nickname.is_some() {
                    self.editing_esim_nickname = None;
                } else if let Some(add) = &snap.esim_add {
                    if add.can_cancel {
                        self.esim_scanning_qr = false;
                        client.cancel_add_esim(&add.device_id);
                    }
                } else if self.tab == NavTab::Messages && !self.search_input.is_empty() {
                    self.search_input.clear();
                    self.focused_sms_seq = None;
                } else if self.composing_new_sms && !snap.threads.is_empty() {
                    self.composing_new_sms = false;
                    self.sms_recipient_input.clear();
                }
            }
        }
        SideEffect::None
    }

    pub fn build_nav_entries(&self, snap: &UiSnapshot) -> Vec<NavEntry> {
        let t = t();
        let now_sec = now_unix_sec();
        let local_calls: Vec<&telrio_core::ClientCallView> = snap
            .live_calls
            .iter()
            .filter(|c| c.is_local_stage())
            .collect();
        let primary_local = snap.local_stage_call();
        let waiting_inbound = local_calls.iter().copied().find(|c| {
            c.direction == CallDirection::Inbound
                && c.phase == CallPhase::Ringing
                && primary_local
                    .is_some_and(|a| !(a.device_id == c.device_id && a.call_id == c.call_id))
        });

        let call_pill_badge = if waiting_inbound.is_some() {
            Some(t.badge_incoming.into())
        } else if local_calls.len() > 1 {
            Some(t.badge_calls(local_calls.len()))
        } else {
            primary_local.map(|c| match (c.direction, c.phase) {
                (_, CallPhase::Active) => {
                    let d = now_sec.saturating_sub(c.started_unix_sec);
                    format!("{:02}:{:02}", d / 60, d % 60)
                }
                (CallDirection::Inbound, CallPhase::Ringing) => t.badge_incoming.into(),
                (CallDirection::Outbound, CallPhase::Ringing) => t.badge_ringing.into(),
                (_, CallPhase::Dialing) => t.badge_calling.into(),
                (_, CallPhase::Ended) => String::new(),
            })
        };

        let has_newer = |program| software_of(snap, &program).is_some_and(|software| software.has_newer());
        let settings_badge = match &snap.connection {
            ConnectionState::AuthFailed(_)
            | ConnectionState::Unconfigured
            | ConnectionState::Kicked { .. } => Some("!".into()),
            ConnectionState::Disconnected
            | ConnectionState::Connecting
            | ConnectionState::Connected { .. }
            | ConnectionState::Reconnecting { .. } => {
                (has_newer(Program::App) || has_newer(Program::Hub)).then(|| "•".into())
            }
        };
        let devices_badge = snap
            .devices
            .iter()
            .any(|device| has_newer(Program::Node(device.device_id.clone())))
            .then(|| "•".into());

        vec![
            NavEntry {
                tab: NavTab::Messages,
                icon: Icon::Messages,
                title: t.tab_messages.into(),
                badge: (snap.unread_total > 0).then(|| snap.unread_total.to_string()),
            },
            NavEntry {
                tab: NavTab::Phone,
                icon: Icon::Phone,
                title: t.tab_phone.into(),
                badge: call_pill_badge.filter(|s| !s.is_empty()),
            },
            NavEntry {
                tab: NavTab::Lines,
                icon: Icon::Lines,
                title: t.tab_devices.into(),
                badge: devices_badge,
            },
            NavEntry {
                tab: NavTab::Settings,
                icon: Icon::Settings,
                title: t.tab_settings.into(),
                badge: settings_badge,
            },
        ]
    }

    pub fn window_scaffold(&self, snap: &UiSnapshot) -> WindowScaffold {
        let all_lines = flatten_ready_lines(snap);
        let nav = self.build_nav_entries(snap);
        let dial_idx = resolve_dial_line(snap, &all_lines);

        let effective_tab = if matches!(snap.connection, ConnectionState::Unconfigured) {
            NavTab::Settings
        } else {
            self.tab
        };

        let (master, detail) = match effective_tab {
            NavTab::Messages => pages::messages::render(self, snap, &all_lines, dial_idx),
            NavTab::Phone => pages::phone::render(self, snap, &all_lines, dial_idx),
            NavTab::Lines => pages::devices::render(self, snap),
            NavTab::Settings => pages::settings::render(self, snap),
        };

        WindowScaffold {
            nav,
            selected_tab: effective_tab,
            handoff_banner: self.build_global_handoff_banner(snap, &all_lines),
            toast: self.toast.clone(),
            master,
            detail,
        }
    }

    fn build_global_handoff_banner(
        &self,
        snap: &UiSnapshot,
        all_lines: &[GlobalLineItem],
    ) -> Option<Node> {
        if snap.local_stage_call().is_some() {
            return None;
        }
        let call = snap.remote_handoff_call()?;
        let CallPresentation::RemoteHandoff { owner_name } = call.presentation() else {
            return None;
        };
        let dur = now_unix_sec().saturating_sub(call.started_unix_sec);
        let line_tag = all_lines
            .iter()
            .find(|it| it.matches_card(&call.line_iccid) || it.matches_card(&call.line_number))
            .map(ReadyLine::compact_pill)
            .unwrap_or_else(|| call.line_label.clone());

        let t = t();
        let (tone, state, show_hangup) = match owner_name {
            Some(owner) => (Tone::Success, t.call_on(owner), false),
            None => (Tone::Warning, t.call_held.to_string(), true),
        };
        let status_text = format!("{state} · {} · {:02}:{:02}", call.peer_number, dur / 60, dur % 60);

        let mut items = vec![
            Node::symbol(Icon::CircleFill, tone, 8.5),
            Node::text(status_text, TextStyle::BodyMedium, Tone::Default),
        ];
        if !line_tag.is_empty() {
            items.push(Node::badge(line_tag, Tone::Secondary, None));
        }
        items.push(Node::button(
            t.take_over,
            Some(Icon::Call),
            ButtonStyle::Success,
            Action::TakeoverCall {
                device_id: call.device_id.clone(),
                call_id: call.call_id.clone(),
            },
        ));
        if show_hangup {
            items.push(Node::button(
                t.hang_up,
                Some(Icon::Hangup),
                ButtonStyle::Danger,
                Action::HangupCall {
                    device_id: call.device_id.clone(),
                    call_id: call.call_id.clone(),
                },
            ));
        }

        let pill = Node::surface(
            SurfaceKind::Card,
            Axis::Horizontal,
            10.0,
            CrossAlign::Center,
            Padding::xy(14.0, 7.0),
            None,
            items,
        );
        Some(Node::row(0.0, CrossAlign::Center, vec![Node::spacer(), pill, Node::spacer()]).expand_x())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Kind;
    use crate::reconcile::{mount, reconcile, sync_mounted_input, Ids, Patch};
    use telrio_core::state::{CallGroups, CallPath, ClientCallView, ClientPreferences};
    use telrio_proto::{
        CallHistoryRecord, CardSlot, ClientPlatform, DeviceStatus, EsimProfileInfo, LineAccess, LineStage,
        SampleRate, SimLineStatus, SmsDirection, SmsRecord,
    };

    fn flatten_strings(node: &Node, out: &mut Vec<String>) {
        match &node.kind {
            Kind::Text { text, .. } | Kind::Badge { text, .. } => out.push(text.clone()),
            Kind::Button { title, .. } => out.push(title.clone()),
            Kind::Segmented { labels, .. } => out.extend(labels.iter().cloned()),
            _ => {}
        }
        for c in &node.children {
            flatten_strings(c, out);
        }
    }

    #[test]
    fn the_server_form_connects_to_what_it_says_and_the_tls_switch_takes_its_port_along() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let mut model = DesktopUiModel {
            hub_host_input: " hub.example ".into(),
            token_input: "token".into(),
            ..Default::default()
        };
        assert_eq!((model.hub_port_input.as_str(), model.hub_tls_input), ("9472", false));

        // A port left at the default of one way is the default of the other after the switch.
        model.dispatch(Action::SetHubTls(true), &client);
        assert_eq!((model.hub_port_input.as_str(), model.hub_tls_input), ("443", true));
        model.dispatch(Action::SetHubTls(false), &client);
        assert_eq!((model.hub_port_input.as_str(), model.hub_tls_input), ("9472", false));
        // A port that was typed stays what it is.
        model.hub_port_input = "8443".into();
        model.dispatch(Action::SetHubTls(true), &client);
        assert_eq!((model.hub_port_input.as_str(), model.hub_tls_input), ("8443", true));

        model.dispatch(Action::ConnectServer, &client);
        let saved = client.snapshot().prefs;
        assert_eq!(saved.endpoint(), HubEndpoint::parse("wss://hub.example:8443"));
        // A form that is opened again shows the address as it was saved.
        let mut reopened = DesktopUiModel::default();
        reopened.sync_from_snapshot(&client.snapshot());
        assert_eq!(
            (reopened.hub_host_input.as_str(), reopened.hub_port_input.as_str(), reopened.hub_tls_input),
            ("hub.example", "8443", true)
        );
        client.shutdown();
    }

    #[test]
    fn reconciler_handles_all_four_persistent_scaffold_tabs_cleanly() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let mut model = DesktopUiModel::default();
        let mut snap = client.snapshot();
        snap.connection = ConnectionState::Connected { demo_mode: true };
        model.sync_from_snapshot(&snap);

        let mut ids = Ids::default();
        let mut mounted = mount(model.window_scaffold(&snap).detail, &mut ids);

        for tab in [
            NavTab::Phone,
            NavTab::Lines,
            NavTab::Settings,
            NavTab::Messages,
        ] {
            model.tab = tab;
            let sc = model.window_scaffold(&snap);
            let _ = reconcile(&mut mounted, sc.detail, &mut ids);
        }
        client.shutdown();
    }

    #[test]
    fn synced_input_emits_clear_patch_after_skipping_intermediate_keystrokes() {
        let mut ids = Ids::default();
        let initial = Node::col(
            4.0,
            CrossAlign::Fill,
            vec![Node::input(
                InputFieldId::SmsComposeText,
                "",
                "Message",
                None,
                false,
                Some(Action::SendSmsSubmit),
            )],
        );
        let mut mounted = mount(initial, &mut ids);
        let after_first = Node::col(
            4.0,
            CrossAlign::Fill,
            vec![Node::input(
                InputFieldId::SmsComposeText,
                "t",
                "Message",
                None,
                false,
                Some(Action::SendSmsSubmit),
            )],
        );
        let _ = reconcile(&mut mounted, after_first, &mut ids);
        for s in ["te", "tes", "test"] {
            assert!(sync_mounted_input(
                &mut mounted,
                InputFieldId::SmsComposeText,
                s
            ));
        }
        let cleared = Node::col(
            4.0,
            CrossAlign::Fill,
            vec![Node::input(
                InputFieldId::SmsComposeText,
                "",
                "Message",
                None,
                false,
                Some(Action::SendSmsSubmit),
            )],
        );
        let patches_clear = reconcile(&mut mounted, cleared, &mut ids);
        assert_eq!(patches_clear.len(), 1);
        assert!(matches!(
            &patches_clear[0],
            Patch::Update {
                kind: Some(Kind::TextInput { value, .. }),
                ..
            } if value.is_empty()
        ));
    }

    #[test]
    fn otp_card_renders_cleanly_without_inline_delete_clutter_and_exposes_context_menu() {
        let raw_body = "【工商银行】您的验证码是 819402，切勿泄露给他人。";
        let snap = UiSnapshot {
            connection: ConnectionState::Connected { demo_mode: false },
            prefs: ClientPreferences::default(),
            devices: Arc::from([]),
            threads: Arc::from([SmsThreadSummary {
                line_iccid: "89441000001234560201".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                peer_number: "95588".into(),
                last_text: raw_body.into(),
                last_timestamp_sec: 1796649279,
                last_seq: 14,
                unread_count: 0,
                latest_otp: Some("819402".into()),
            }]),
            sms_records: Arc::new(vec![SmsRecord {
                seq: 14,
                device_id: "uk-node".into(),
                remote_id: "14".into(),
                line_iccid: "89441000001234560201".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::In,
                peer_number: "95588".into(),
                text: raw_body.into(),
                otp_code: Some("819402".into()),
                timestamp_sec: 1796649279,
            }]),
            calls: Arc::default(),
            unread_total: 0,
            active_call: None,
            live_calls: Arc::from([]),
            ..UiSnapshot::default()
        };

        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let mut model = DesktopUiModel::default();
        model.sync_from_snapshot(&snap);

        let sc0 = model.window_scaffold(&snap);
        assert_eq!(sc0.master.rows.len(), 1);
        assert_eq!(sc0.master.rows[0].subtitle, raw_body);
        assert_eq!(sc0.master.rows[0].context_menu.len(), 4);

        let mut detail_strs = Vec::new();
        flatten_strings(&sc0.detail, &mut detail_strs);
        assert!(detail_strs.iter().any(|s| s == "819402"));
        let t = t();
        assert!(detail_strs.iter().any(|s| s == t.show_original));
        assert!(detail_strs.iter().any(|s| s == t.select));
        assert!(
            !detail_strs.iter().any(|s| s == t.delete),
            "normal chat timeline must NOT render exposed inline delete buttons"
        );

        let _ = model.dispatch_with_snapshot(Action::ToggleOtpOriginal(14), &client, &snap);
        let sc1 = model.window_scaffold(&snap);
        detail_strs.clear();
        flatten_strings(&sc1.detail, &mut detail_strs);
        assert!(detail_strs.iter().any(|s| s == raw_body));
        assert!(detail_strs.iter().any(|s| s == t.hide_original));

        client.shutdown();
    }

    #[test]
    fn unified_selection_and_offline_toast_work_identically_across_threads_messages_and_calls() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let snap = UiSnapshot {
            connection: ConnectionState::Disconnected,
            prefs: ClientPreferences {
                hub_host: "127.0.0.1".into(),
                token: "tok".into(),
                ..Default::default()
            },
            devices: Arc::from([]),
            threads: Arc::from([SmsThreadSummary {
                line_iccid: "894410".into(),
                line_number: "+447700900111".into(),
                line_label: "SIM 1".into(),
                peer_number: "Apple".into(),
                last_text: "Hello".into(),
                last_timestamp_sec: 1_790_000_001,
                last_seq: 1,
                unread_count: 0,
                latest_otp: None,
            }]),
            sms_records: Arc::new(vec![SmsRecord {
                seq: 1,
                device_id: "node-1".into(),
                remote_id: "1".into(),
                line_iccid: "894410".into(),
                line_number: "+447700900111".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::In,
                peer_number: "Apple".into(),
                text: "Hello".into(),
                otp_code: None,
                timestamp_sec: 1_790_000_001,
            }]),
            // Newest first: two calls with one number, one after the other, then one with another.
            calls: Arc::new(CallGroups::of([
                CallHistoryRecord {
                    seq: 103,
                    device_id: "node-1".into(),
                    remote_id: "c103".into(),
                    line_iccid: "894410".into(),
                    line_number: "+447700900111".into(),
                    line_label: "SIM 1".into(),
                    direction: CallDirection::Inbound,
                    peer_number: "+447700900102".into(),
                    answered: false,
                    duration_sec: 0,
                    timestamp_sec: 1_796_800_103,
                },
                CallHistoryRecord {
                    seq: 102,
                    device_id: "node-1".into(),
                    remote_id: "c102".into(),
                    line_iccid: "894410".into(),
                    line_number: "+447700900111".into(),
                    line_label: "SIM 1".into(),
                    direction: CallDirection::Outbound,
                    peer_number: "+447700900102".into(),
                    answered: true,
                    duration_sec: 45,
                    timestamp_sec: 1_796_800_102,
                },
                CallHistoryRecord {
                    seq: 101,
                    device_id: "node-1".into(),
                    remote_id: "c101".into(),
                    line_iccid: "894410".into(),
                    line_number: "+447700900111".into(),
                    line_label: "SIM 1".into(),
                    direction: CallDirection::Inbound,
                    peer_number: "+447700900101".into(),
                    answered: false,
                    duration_sec: 0,
                    timestamp_sec: 1_796_800_101,
                },
            ].iter())),
            unread_total: 0,
            active_call: None,
            live_calls: Arc::from([]),
            ..UiSnapshot::default()
        };

        let mut model = DesktopUiModel::default();
        model.sync_from_snapshot(&snap);

        // 1. Batch SMS selection uses bottom bar & secondary confirmation; offline delete preserves selection + shows unified toast
        let _ = model.dispatch_with_snapshot(
            Action::ToggleSelectionMode(SelectionScope::Messages),
            &client,
            &snap,
        );
        let _ = model.dispatch_with_snapshot(
            Action::ToggleAllInScope(SelectionScope::Messages),
            &client,
            &snap,
        );
        assert_eq!(model.sms_sel.len(), 1);
        let SideEffect::Confirm { on_confirm, .. } = model.dispatch_with_snapshot(
            Action::RequestDeleteSelected(SelectionScope::Messages),
            &client,
            &snap,
        ) else {
            panic!("expected Confirm");
        };
        let _ = model.dispatch_with_snapshot(on_confirm, &client, &snap);
        for ev in client.drain_events() {
            if let telrio_core::ClientEvent::CommandFeedback {
                req_id,
                kind,
                ok,
                message,
            } = ev
            {
                model.on_command_feedback(&client, req_id, kind, ok, &message);
            }
        }
        assert!(model.sms_sel.is_active());
        assert_eq!(model.sms_sel.len(), 1);
        assert_eq!(
            model.toast.as_ref().map(|toast| toast.text.clone()),
            Some(t().failure(t().fail_delete, t().err_not_connected))
        );

        // 2. Switching to Phone exits previous selection cleanly; Call batch delete & offline dial use unified toast without live_call flash
        let _ = model.dispatch_with_snapshot(Action::SwitchTab(NavTab::Phone), &client, &snap);
        assert!(!model.sms_sel.is_active());

        // The two calls that follow one another with one number are a row: which way each
        // went, newest first, then how many they are and the card.
        let sc_phone = model.window_scaffold(&snap);
        let rows = &sc_phone.master.rows;
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].key.as_str(), rows[0].title.as_str(), rows[0].subtitle.as_str()), ("rec-102", "+447700900102", "(2) SIM 1"));
        assert_eq!(rows[0].subtitle_icons, [(Icon::CallMissed, Tone::Danger), (Icon::CallOut, Tone::Accent)]);
        assert_eq!((rows[0].title_tone, rows[1].subtitle.as_str()), (Tone::Danger, "SIM 1"));
        assert_eq!(rows[0].context_menu.len(), 6);

        // The row's trailing end opens the number's own page in place of the keypad, with
        // every call there was with it; the page goes with the last of them.
        let open = rows[0].on_accessory.clone().expect("a row leads to its number's page");
        let _ = model.dispatch_with_snapshot(open, &client, &snap);
        let detail = model.window_scaffold(&snap).detail;
        assert_eq!(detail.key.as_deref(), Some("call-detail-card"));
        fn has_key(node: &Node, key: &str) -> bool {
            node.key.as_deref() == Some(key) || node.children.iter().any(|child| has_key(child, key))
        }
        assert!(has_key(&detail, "call-detail-item-103") && has_key(&detail, "call-detail-item-102"));
        assert!(!has_key(&detail, "call-detail-item-101"));
        let mut without = snap.clone();
        without.calls = Arc::new(CallGroups {
            all: snap.calls.all[1..].to_vec(),
            missed: snap.calls.missed[1..].to_vec(),
        });
        model.sync_from_snapshot(&without);
        assert_eq!(model.window_scaffold(&without).detail.key.as_deref(), Some("phone-stage-card"));

        // A row is selected with all its calls.
        let toggle = |model: &DesktopUiModel| model.window_scaffold(&snap).master.rows[0].on_click.clone();
        let _ = model.dispatch_with_snapshot(Action::ToggleSelectionMode(SelectionScope::Calls), &client, &snap);
        let _ = model.dispatch_with_snapshot(toggle(&model), &client, &snap);
        assert_eq!(model.call_sel.len(), 2);
        let checked: Vec<Option<bool>> = model.window_scaffold(&snap).master.rows.iter().map(|row| row.checked).collect();
        assert_eq!(checked, [Some(true), Some(false)]);
        let _ = model.dispatch_with_snapshot(toggle(&model), &client, &snap);
        assert_eq!(model.call_sel.len(), 0);
        let _ = model.dispatch_with_snapshot(Action::ToggleSelectionMode(SelectionScope::Calls), &client, &snap);

        let _ = model.dispatch_with_snapshot(
            Action::ToggleSelectionMode(SelectionScope::Calls),
            &client,
            &snap,
        );
        let _ = model.dispatch_with_snapshot(
            Action::ToggleAllInScope(SelectionScope::Calls),
            &client,
            &snap,
        );
        assert_eq!(model.call_sel.len(), 3);
        let SideEffect::Confirm {
            on_confirm: confirm_calls,
            ..
        } = model.dispatch_with_snapshot(
            Action::RequestDeleteSelected(SelectionScope::Calls),
            &client,
            &snap,
        )
        else {
            panic!("expected ConfirmDestructive for calls");
        };
        let _ = model.dispatch_with_snapshot(confirm_calls, &client, &snap);
        for ev in client.drain_events() {
            if let telrio_core::ClientEvent::CommandFeedback {
                req_id,
                kind,
                ok,
                message,
            } = ev
            {
                model.on_command_feedback(&client, req_id, kind, ok, &message);
            }
        }
        assert_eq!(model.call_sel.len(), 3);
        assert_eq!(
            model.toast.as_ref().map(|toast| toast.text.clone()),
            Some(t().failure(t().fail_delete, t().err_not_connected))
        );

        model.dial_input = "121".into();
        let _ = model.dispatch_with_snapshot(Action::DialCurrentInput, &client, &snap);
        assert!(client.snapshot().live_calls.is_empty());
        for ev in client.drain_events() {
            if let telrio_core::ClientEvent::CommandFeedback {
                req_id,
                kind,
                ok,
                message,
            } = ev
            {
                model.on_command_feedback(&client, req_id, kind, ok, &message);
            }
        }
        assert_eq!(
            model.toast.as_ref().map(|toast| toast.text.clone()),
            Some(t().failure(t().fail_dial, t().err_not_connected))
        );

        client.shutdown();
    }

    #[test]
    fn hardware_sim_and_in_call_views_preserve_all_edge_cases() {
        let mut dev = DeviceStatus {
            device_id: "ufi001c".into(),
            device_name: "ufi001c".into(),
            device_model: "Qualcomm UFI003".into(),
            online: true,
            last_seen_unix_sec: 1_796_651_600,
            flight_mode: false,
            cellular_service: false,
            cellular_roaming: false,
            has_cellular: true,
            card_slot: CardSlot::Euicc {
                eid: "89086030202200000026000116134110".into(),
                active_iccid: "89860300000000000102".into(),
                profiles: vec![
                    EsimProfileInfo {
                        iccid: "89860300000000000102".into(),
                        name: "SIM 1".into(),
                        nickname: String::new(),
                        default_name: "SIM 1".into(),
                        provider: "中国电信".into(),
                        number: String::new(),
                        enabled: true,
                    },
                    EsimProfileInfo {
                        iccid: "89441000001234560201".into(),
                        name: "Vodafone 052".into(),
                        nickname: String::new(),
                        default_name: "Vodafone 052".into(),
                        provider: "Vodafone UK".into(),
                        number: "+447700900051".into(),
                        enabled: false,
                    },
                ],
            },
            battery: None,
            lines: vec![SimLineStatus {
                slot_index: 0,
                iccid: "89860300000000000102".into(),
                imsi: "460110123456789".into(),
                number: String::new(),
                label: "SIM 1".into(),
                carrier: "中国电信".into(),
                registered: false,
                mode: LineAccess::Vowifi,
                access: LineAccess::Vowifi,
                mode_unavailable: String::new(),
                stage: LineStage::Retry,
                last_error: "LTE registration denied".into(),
            }],
            active_calls: vec![],
            home_iccid: "89860300000000000102".into(),
            boot_id: 1,
            state_rev: 1,
            version: telrio_proto::SemVer::new(0, 1, 2),
            target: "node-linux-arm".into(),
            update: Default::default(),
            esim_install: None,
        };
        let mut snap = UiSnapshot {
            connection: ConnectionState::Connected { demo_mode: false },
            prefs: ClientPreferences::default(),
            devices: Arc::from([dev.clone()]),
            threads: Arc::from([]),
            sms_records: Arc::default(),
            calls: Arc::default(),
            unread_total: 0,
            active_call: None,
            live_calls: Arc::from([]),
            ..UiSnapshot::default()
        };

        let mut model = DesktopUiModel {
            tab: NavTab::Lines,
            ..Default::default()
        };
        model.sync_from_snapshot(&snap);
        let sc = model.window_scaffold(&snap);
        let t = t();
        assert_eq!(sc.master.rows[0].trailing_badge.as_ref().unwrap().0, t.lines_of_four(0));
        let mut strs = Vec::new();
        flatten_strings(&sc.detail, &mut strs);
        assert!(strs.contains(&t.lines_online_of_four(0)));
        assert!(strs.iter().any(|s| s == t.bb_searching));
        assert!(strs.iter().any(|s| s == t.switch_to));
        // Raw node error strings are preserved in the projected detail line.
        assert!(strs.iter().any(|s| s == "LTE registration denied"));

        // Pure PC/SC reader hides cellular radio switch & VoLTE
        dev.has_cellular = false;
        snap.devices = Arc::from([dev]);
        let sc_pcsc = model.window_scaffold(&snap);
        strs.clear();
        flatten_strings(&sc_pcsc.detail, &mut strs);
        assert!(strs.iter().any(|s| s == t.bb_none));
        assert!(strs.iter().any(|s| s == t.card_reader));
        assert!(!strs.iter().any(|s| s == t.radio));
        assert!(!strs.iter().any(|s| s == "VoLTE"));

        // In-call P2P badge & DTMF toggle
        model.tab = NavTab::Phone;
        let call = ClientCallView {
            view_id: 1,
            device_id: "ufi001c".into(),
            call_id: "c-1".into(),
            line_iccid: "89441000001234560201".into(),
            line_number: "+447700900051".into(),
            line_label: "SIM 1".into(),
            peer_number: "121".into(),
            direction: CallDirection::Outbound,
            phase: CallPhase::Active,
            sample_rate: SampleRate::Hz16000,
            voice: None,
            started_unix_sec: 1_796_800_000,
            muted: false,
            speakerphone: false,
            claimed_by_other: None,
            unclaimed_active: false,
            path: Some(CallPath::Direct { rtt_ms: 3 }),
        };
        snap.active_call = Some(call.clone());
        snap.live_calls = Arc::from([call]);
        let sc_call = model.window_scaffold(&snap);
        strs.clear();
        flatten_strings(&sc_call.detail, &mut strs);
        assert!(strs.iter().any(|s| s == "P2P 3ms"));
        assert!(strs.iter().any(|s| s == "ABC"));
        assert!(strs.iter().any(|s| s == t.hang_up));

        // Unregistered lines must NEVER be offered in Phone or Messages line pickers!
        snap.active_call = None;
        snap.live_calls = Arc::from([]);
        let sc_dialer = model.window_scaffold(&snap);
        strs.clear();
        flatten_strings(&sc_dialer.detail, &mut strs);
        assert!(
            strs.iter().any(|s| s == t.no_ready_line) && !strs.iter().any(|s| s.contains("SIM 1")),
            "unregistered SIM 1 must not be selectable in dialer: {strs:?}"
        );

        model.tab = NavTab::Messages;
        let sc_msgs = model.window_scaffold(&snap);
        strs.clear();
        flatten_strings(&sc_msgs.detail, &mut strs);
        assert!(
            !strs.iter().any(|s| s.contains("SIM 1")),
            "unregistered SIM 1 must not appear in SMS send picker: {strs:?}"
        );
    }

    #[test]
    fn sms_search_finds_historical_messages_and_focuses_matched_bubble_in_timeline() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let snap = UiSnapshot {
            connection: ConnectionState::Connected { demo_mode: false },
            prefs: ClientPreferences::default(),
            devices: Arc::from([]),
            threads: Arc::from([SmsThreadSummary {
                line_iccid: "894410".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                peer_number: "+447700900111".into(),
                last_text: "晚上见".into(),
                last_timestamp_sec: 1_796_800_300,
                last_seq: 3,
                unread_count: 0,
                latest_otp: None,
            }]),
            sms_records: Arc::new(vec![
                SmsRecord {
                    seq: 1,
                    device_id: "uk-node".into(),
                    remote_id: "1".into(),
                    line_iccid: "894410".into(),
                    line_number: "+447700900051".into(),
                    line_label: "SIM 1".into(),
                    direction: SmsDirection::In,
                    peer_number: "+447700900111".into(),
                    text: "上周航班确认号是 BA9281".into(),
                    otp_code: None,
                    timestamp_sec: 1_796_700_100,
                },
                SmsRecord {
                    seq: 2,
                    device_id: "uk-node".into(),
                    remote_id: "2".into(),
                    line_iccid: "894410".into(),
                    line_number: "+447700900051".into(),
                    line_label: "SIM 1".into(),
                    direction: SmsDirection::Out,
                    peer_number: "+447700900111".into(),
                    text: "收到".into(),
                    otp_code: None,
                    timestamp_sec: 1_796_750_200,
                },
                SmsRecord {
                    seq: 3,
                    device_id: "uk-node".into(),
                    remote_id: "3".into(),
                    line_iccid: "894410".into(),
                    line_number: "+447700900051".into(),
                    line_label: "SIM 1".into(),
                    direction: SmsDirection::In,
                    peer_number: "+447700900111".into(),
                    text: "晚上见".into(),
                    otp_code: None,
                    timestamp_sec: 1_796_800_300,
                },
            ]),
            calls: Arc::default(),
            unread_total: 0,
            active_call: None,
            live_calls: Arc::from([]),
            ..UiSnapshot::default()
        };

        let mut model = DesktopUiModel::default();
        model.sync_from_snapshot(&snap);

        // The search field says what it is for and nothing more.
        let sc_idle = model.window_scaffold(&snap);
        assert!(matches!(
            sc_idle.master.search.as_ref().map(|n| &n.kind),
            Some(Kind::TextInput { placeholder, .. }) if placeholder == t().search
        ));

        // Search for historical keyword "BA9281" (not in last_text "晚上见")
        assert!(model.on_input_changed(InputFieldId::SearchFilter, "BA9281".into()));
        let sc_hit = model.window_scaffold(&snap);
        assert_eq!(sc_hit.master.rows.len(), 1);
        assert!(sc_hit.master.rows[0].subtitle.contains("BA9281"));

        // Clicking search hit focuses seq=1 (child index 0 in chat timeline)
        let click = sc_hit.master.rows[0].on_click.clone();
        let _ = model.dispatch_with_snapshot(click, &client, &snap);
        assert_eq!(model.focused_sms_seq, Some(1));
        let sc_focused = model.window_scaffold(&snap);
        let timeline = sc_focused
            .detail
            .children
            .iter()
            .find(|n| n.key.as_deref() == Some("chat-timeline"))
            .expect("chat-timeline");
        assert!(matches!(
            timeline.kind,
            Kind::Scroll {
                focus_child: Some(0),
                ..
            }
        ));

        client.shutdown();
    }

    #[test]
    fn internal_device_id_is_never_rendered_in_devices_messages_or_phone_views() {
        fn collect_texts(node: &Node, out: &mut Vec<String>) {
            match &node.kind {
                Kind::Text { text, .. } | Kind::Badge { text, .. } => out.push(text.clone()),
                Kind::Button { title, .. } => out.push(title.clone()),
                Kind::TextInput {
                    value, placeholder, ..
                } => {
                    out.push(value.clone());
                    out.push(placeholder.clone());
                }
                _ => {}
            }
            for child in &node.children {
                collect_texts(child, out);
            }
        }

        let secret_id_a = "9f4b21c8e03d75a1";
        let secret_id_b = "3a7e09d4c18b52f6";
        let mut snap = UiSnapshot {
            connection: ConnectionState::Connected { demo_mode: false },
            prefs: telrio_core::ClientPreferences::default(),
            devices: Arc::from([
                telrio_proto::DeviceStatus {
                    device_id: secret_id_a.into(),
                    device_name: "Qualcomm UFI003_CT".into(),
                    device_model: "Qualcomm UFI003_CT".into(),
                    online: true,
                    last_seen_unix_sec: 1_796_890_000,
                    flight_mode: false,
                    cellular_service: true,
                    cellular_roaming: false,
                    has_cellular: true,
                    card_slot: telrio_proto::CardSlot::Physical {
                        iccid: "89860300000000000101".into(),
                    },
                    battery: None,
                    lines: Vec::new(),
                    active_calls: Vec::new(),
                    home_iccid: "89860300000000000101".into(),
                    boot_id: 1,
                    state_rev: 1,
                    version: telrio_proto::SemVer::new(0, 1, 2),
                    target: "node-linux-arm".into(),
                    update: Default::default(),
                    esim_install: None,
                },
                telrio_proto::DeviceStatus {
                    device_id: secret_id_b.into(),
                    device_name: "UK Gateway".into(),
                    device_model: "ZTE ZX297520V3".into(),
                    online: true,
                    last_seen_unix_sec: 1_796_890_000,
                    flight_mode: false,
                    cellular_service: true,
                    cellular_roaming: false,
                    has_cellular: true,
                    card_slot: telrio_proto::CardSlot::Empty,
                    battery: None,
                    lines: Vec::new(),
                    active_calls: Vec::new(),
                    home_iccid: String::new(),
                    boot_id: 2,
                    state_rev: 1,
                    version: telrio_proto::SemVer::new(0, 1, 2),
                    target: "node-linux-arm".into(),
                    update: Default::default(),
                    esim_install: None,
                },
            ]),
            threads: Arc::from([]),
            sms_records: Arc::default(),
            calls: Arc::new(CallGroups::of([telrio_proto::CallHistoryRecord {
                seq: 1,
                device_id: "deadbeefcafebabe".into(),
                remote_id: "c-1".into(),
                line_iccid: "8944".into(),
                line_number: "+447700900123".into(),
                line_label: "SIM 1".into(),
                direction: CallDirection::Outbound,
                peer_number: "121".into(),
                answered: true,
                duration_sec: 12,
                timestamp_sec: 1_796_890_000,
            }].iter())),
            unread_total: 0,
            active_call: None,
            live_calls: Arc::from([]),
            ..UiSnapshot::default()
        };

        let mut model = DesktopUiModel {
            tab: NavTab::Lines,
            ..Default::default()
        };
        model.sync_from_snapshot(&snap);

        for sel_id in [secret_id_a, secret_id_b] {
            model.selected_device_id = Some(sel_id.into());
            let sc = model.window_scaffold(&snap);
            for row in &sc.master.rows {
                for s in [&row.title, &row.subtitle] {
                    assert!(!s.contains(secret_id_a) && !s.contains(secret_id_b), "leaked id in {s}");
                }
                for item in &row.context_menu {
                    assert!(!item.title.contains("ID"), "unexpected ID menu item: {}", item.title);
                }
            }
            let mut texts = Vec::new();
            collect_texts(&sc.detail, &mut texts);
            for text in &texts {
                assert!(
                    !text.contains(secret_id_a) && !text.contains(secret_id_b),
                    "leaked internal device_id in detail view: {text}"
                );
            }
        }

        // Default-named row ("Qualcomm UFI003_CT") has empty subtitle (no redundant model repeat);
        // Custom-named row ("UK Gateway") shows clean "ZTE ZX297520V3" subtitle without `· id`.
        let sc_lines = model.window_scaffold(&snap);
        assert_eq!(sc_lines.master.rows[0].subtitle, "");
        assert_eq!(sc_lines.master.rows[1].subtitle, "ZTE ZX297520V3");

        // Unknown historical record device_id ("deadbeefcafebabe") never leaks into Phone recents.
        model.tab = NavTab::Phone;
        let sc_phone = model.window_scaffold(&snap);
        assert!(
            !sc_phone.master.rows[0].subtitle.contains("deadbeefcafebabe"),
            "unknown record device_id leaked into call history row: {}",
            sc_phone.master.rows[0].subtitle
        );
        snap.devices = Arc::from([]);
    }

    #[test]
    fn keyboard_search_and_escape_shortcuts_behave_cleanly() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let snap = UiSnapshot {
            connection: ConnectionState::Connected { demo_mode: false },
            ..UiSnapshot::default()
        };
        let mut model = DesktopUiModel {
            tab: NavTab::Phone,
            ..Default::default()
        };
        model.sync_from_snapshot(&snap);

        let eff = model.dispatch_with_snapshot(Action::FocusSearch, &client, &snap);
        assert_eq!(model.tab, NavTab::Messages);
        assert!(matches!(eff, SideEffect::FocusInput(InputFieldId::SearchFilter)));

        model.search_input = "otp".into();
        let _ = model.dispatch_with_snapshot(Action::EscapeKey, &client, &snap);
        assert!(model.search_input.is_empty());

        client.shutdown();
    }
}
