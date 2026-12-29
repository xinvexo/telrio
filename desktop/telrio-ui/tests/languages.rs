//! Every page of the desktop, in each language: what it says in English holds no Chinese, and
//! no sentence of either is left with a place unfilled.
//!
//! The pages are drawn from data that is plain ASCII, so a Chinese character in the English
//! pages can only be a sentence that was written into the code instead of the table. This is
//! the one test that changes the language of its process, which is why it has a file (and so
//! a process) to itself.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use telrio_core::state::{CallPath, ClientCallView, PendingCardOp, PendingOutboundSms, SmsThreadSummary};
use telrio_core::text::{self, Lang};
use telrio_core::{
    format_command_feedback, CallGroups, ClientPreferences, CommandKind, ConnectionState,
    EsimAddStage, ProjectedEsimAdd, ProjectedEsimPreview, SmsThreadKey, TelrioClient, UiSnapshot,
};
use telrio_proto::{
    ActiveCallInfo, BatteryTelemetry, CallDirection, CallHistoryRecord, CallPhase, CardFault,
    CardSlot, ClientPlatform, DeviceStatus, EsimInstallProgress, EsimInstallStage, EsimProfileInfo,
    LineAccess, LineStage, SampleRate, SimLineStatus, SmsDirection, SmsRecord,
};
use telrio_ui::model::{DesktopUiModel, SideEffect};
use telrio_ui::node::{
    Action, Kind, MasterPaneSpec, NavTab, Node, SelectionScope, SettingsSection, WindowScaffold,
};

const NOW: u64 = 1_797_215_400;

/// A line at `stage` on `access`, with `mode` chosen for it and, when it is kept from that
/// one, the reason.
fn line(slot_index: u8, iccid: &str, stage: LineStage, access: LineAccess, mode: LineAccess, kept_by: &str) -> SimLineStatus {
    SimLineStatus {
        slot_index,
        iccid: iccid.into(),
        imsi: String::new(),
        number: format!("+4477009000{slot_index:02}"),
        label: format!("SIM {}", slot_index + 1),
        carrier: "Carrier".into(),
        registered: stage == LineStage::Registered,
        mode,
        access,
        stage,
        mode_unavailable: kept_by.into(),
        last_error: if stage == LineStage::Retry { "IKEv2: no answer".into() } else { String::new() },
    }
}

fn device(id: &str, card_slot: CardSlot, lines: Vec<SimLineStatus>) -> DeviceStatus {
    DeviceStatus {
        device_id: id.into(),
        device_name: format!("Gateway {id}"),
        device_model: "Qualcomm UFI003".into(),
        online: true,
        last_seen_unix_sec: NOW,
        flight_mode: false,
        cellular_service: true,
        cellular_roaming: false,
        has_cellular: true,
        home_iccid: card_slot.active_iccid().to_string(),
        card_slot,
        battery: Some(BatteryTelemetry { percent: 80, charging: true, temp_c: 31, voltage_mv: 4100 }),
        lines,
        active_calls: Vec::new(),
        boot_id: 1,
        state_rev: 1,
        version: telrio_proto::SemVer::new(0, 1, 2),
        target: "node-linux-arm".into(),
        update: Default::default(),
        esim_install: None,
    }
}

/// A card with a profile for every stage a line can be at, the first of them the home one.
fn every_stage() -> DeviceStatus {
    use LineAccess::{Volte, Vowifi};
    // The stage, the access the line is on, the one chosen for it, and what keeps it from that.
    let stages = [
        (LineStage::Registered, Vowifi, Vowifi, ""),
        (LineStage::Registered, Volte, Volte, ""),
        // Told to go to the other access: on its way, with a call up, leaving, and kept back.
        (LineStage::Registered, Vowifi, Volte, ""),
        (LineStage::Registered, Volte, Vowifi, ""),
        (LineStage::Leaving, Vowifi, Volte, ""),
        (LineStage::Registered, Vowifi, Volte, "No LTE service"),
        (LineStage::Ike, Vowifi, Volte, "No LTE service"),
        // Told to start over where it is.
        (LineStage::Leaving, Vowifi, Vowifi, ""),
        (LineStage::Queued, Vowifi, Vowifi, ""),
        (LineStage::CardBusy, Vowifi, Vowifi, ""),
        (LineStage::Sim, Vowifi, Vowifi, ""),
        (LineStage::Switching, Vowifi, Vowifi, ""),
        (LineStage::Attach, Volte, Volte, ""),
        (LineStage::Bearer, Volte, Volte, ""),
        (LineStage::Ike, Vowifi, Vowifi, ""),
        (LineStage::IkeAuth, Vowifi, Vowifi, ""),
        (LineStage::Register, Vowifi, Vowifi, ""),
        (LineStage::Retry, Vowifi, Vowifi, ""),
    ];
    let iccid = |i: usize| format!("89440000000000000{i:03}");
    let mut profiles: Vec<_> = (0..stages.len())
        .map(|i| EsimProfileInfo {
            iccid: iccid(i),
            name: format!("Profile {i}"),
            nickname: if i == 1 { "Custom".into() } else { String::new() },
            default_name: format!("Profile {i}"),
            provider: "Provider".into(),
            number: String::new(),
            enabled: i == 0,
        })
        .collect();
    // One profile more than there are lines: a card that is switched off.
    profiles.push(EsimProfileInfo {
        iccid: iccid(99),
        name: "Unused".into(),
        nickname: String::new(),
        default_name: "Unused".into(),
        provider: "Provider".into(),
        number: String::new(),
        enabled: false,
    });
    let lines = stages
        .iter()
        .enumerate()
        .map(|(i, (stage, access, mode, kept_by))| line(i as u8, &iccid(i), *stage, *access, *mode, kept_by))
        .collect();
    device(
        "stages",
        CardSlot::Euicc { eid: "89086030202200000026000116134110".into(), active_iccid: iccid(0), profiles },
        lines,
    )
}

fn devices() -> Vec<DeviceStatus> {
    let physical = |id: &str| device(id, CardSlot::Physical { iccid: "8944000000000000777".into() }, Vec::new());
    let mut in_call = every_stage();
    in_call.device_id = "in-call".into();
    in_call.active_calls.push(ActiveCallInfo {
        call_id: "c".into(),
        slot_index: 0,
        line_iccid: "89440000000000000000".into(),
        line_number: String::new(),
        line_label: "SIM 1".into(),
        peer_number: "121".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Active,
        voice: None,
        started_unix_sec: NOW,
        claimed_by_client_id: None,
        claimed_by_name: None,
    });
    // A call, too, on the line that was told to go to the other access: it goes after it.
    let mut second_call = in_call.active_calls[0].clone();
    second_call.call_id = "d".into();
    second_call.line_iccid = "89440000000000000002".into();
    in_call.active_calls.push(second_call);
    let mut borrowing = every_stage();
    borrowing.device_id = "borrowing".into();
    if let CardSlot::Euicc { active_iccid, .. } = &mut borrowing.card_slot {
        *active_iccid = "89440000000000000003".into();
    }
    let mut offline = physical("offline");
    offline.online = false;
    let mut radio_off = physical("radio-off");
    radio_off.flight_mode = true;
    let mut searching = physical("searching");
    searching.cellular_service = false;
    let mut roaming = physical("roaming");
    roaming.cellular_roaming = true;
    let mut reader = physical("reader");
    reader.has_cellular = false;
    reader.battery = None;
    reader.device_name = "Qualcomm UFI003".into();
    vec![
        every_stage(),
        in_call,
        borrowing,
        physical("home"),
        offline,
        radio_off,
        searching,
        roaming,
        reader,
        device("no-hardware", CardSlot::NoHardware, Vec::new()),
        device("empty", CardSlot::Empty, Vec::new()),
        device("probing", CardSlot::Probing, Vec::new()),
        device("no-atr", CardSlot::Fault { fault: CardFault::NoAtr }, Vec::new()),
        device("fault", CardSlot::Fault { fault: CardFault::Access("QMI UIM card error 5".into()) }, Vec::new()),
        device(
            "blank-euicc",
            CardSlot::Euicc { eid: "89086030202200000026000116134110".into(), active_iccid: String::new(), profiles: Vec::new() },
            Vec::new(),
        ),
        device(
            "blank-euicc-no-eid",
            CardSlot::Euicc { eid: String::new(), active_iccid: String::new(), profiles: Vec::new() },
            Vec::new(),
        ),
    ]
}

fn call(id: &str, direction: CallDirection, phase: CallPhase) -> ClientCallView {
    static VIEWS: AtomicU64 = AtomicU64::new(1);
    ClientCallView {
        view_id: VIEWS.fetch_add(1, Ordering::Relaxed),
        device_id: "stages".into(),
        call_id: id.into(),
        line_iccid: "89440000000000000000".into(),
        line_number: "+447700900000".into(),
        line_label: "SIM 1".into(),
        peer_number: "121".into(),
        direction,
        phase,
        sample_rate: SampleRate::Hz16000,
        voice: None,
        started_unix_sec: NOW - 75,
        muted: false,
        speakerphone: false,
        claimed_by_other: None,
        unclaimed_active: false,
        path: None,
    }
}

fn snapshot() -> UiSnapshot {
    let sms = |seq: u64, direction, text: &str, otp: Option<&str>, age: u64| SmsRecord {
        seq,
        device_id: "stages".into(),
        remote_id: seq.to_string(),
        line_iccid: "89440000000000000000".into(),
        line_number: "+447700900000".into(),
        line_label: "SIM 1".into(),
        direction,
        peer_number: "10086".into(),
        text: text.into(),
        otp_code: otp.map(Into::into),
        timestamp_sec: NOW - age,
    };
    let record = |seq: u64, direction, answered| CallHistoryRecord {
        seq,
        device_id: "stages".into(),
        remote_id: seq.to_string(),
        line_iccid: "89440000000000000000".into(),
        line_number: "+447700900000".into(),
        line_label: "SIM 1".into(),
        direction,
        peer_number: "121".into(),
        answered,
        duration_sec: 61,
        timestamp_sec: NOW - 86_400 * seq,
    };
    UiSnapshot {
        connection: ConnectionState::Connected { demo_mode: false },
        prefs: ClientPreferences { hub_host: "192.0.2.1".into(), token: "token".into(), ..ClientPreferences::default() },
        devices: Arc::from(devices()),
        threads: Arc::from([SmsThreadSummary {
            line_iccid: "89440000000000000000".into(),
            line_number: "+447700900000".into(),
            line_label: "SIM 1".into(),
            peer_number: "10086".into(),
            last_text: "Your code is 482910".into(),
            last_timestamp_sec: NOW - 60,
            last_seq: 3,
            unread_count: 2,
            latest_otp: Some("482910".into()),
        }]),
        sms_records: Arc::new(vec![
            sms(1, SmsDirection::In, "An old message", None, 86_400 * 400),
            sms(2, SmsDirection::Out, "A reply", None, 86_400 * 40),
            sms(3, SmsDirection::In, "Your code is 482910", Some("482910"), 86_400),
        ]),
        calls: Arc::new(CallGroups::of([
            record(1, CallDirection::Inbound, false),
            record(2, CallDirection::Inbound, true),
            record(3, CallDirection::Outbound, true),
            record(4, CallDirection::Outbound, false),
        ].iter())),
        unread_total: 2,
        pending_sms: Arc::from([PendingOutboundSms {
            req_id: 9,
            device_id: "stages".into(),
            line_iccid: "89440000000000000000".into(),
            line_label: "SIM 1".into(),
            peer_number: "10086".into(),
            text: "On its way".into(),
            baseline_seq: 3,
            timestamp_sec: NOW,
        }]),
        app_version: Some(telrio_proto::SemVer::new(0, 1, 2)),
        ..UiSnapshot::default()
    }
}

fn node_words(node: &Node, out: &mut Vec<String>) {
    match &node.kind {
        Kind::Text { text, .. } | Kind::Badge { text, .. } => out.push(text.clone()),
        Kind::Button { title, .. } => out.push(title.clone()),
        Kind::TextInput { placeholder, .. } => out.push(placeholder.clone()),
        Kind::Segmented { labels, .. } => out.extend(labels.iter().cloned()),
        Kind::PopoverPicker { heading, label, options, .. } => {
            out.extend([heading.clone(), label.clone()]);
            out.extend(options.iter().flat_map(|o| [o.title.clone(), o.subtitle.clone()]));
        }
        Kind::MenuButton { title, items, .. } => {
            if !title.is_empty() {
                out.push(title.clone());
            }
            out.extend(items.iter().map(|item| item.title.clone()));
        }
        Kind::Surface { context_menu, .. } => out.extend(context_menu.iter().map(|item| item.title.clone())),
        Kind::Stack { .. }
        | Kind::Scroll { .. }
        | Kind::Symbol { .. }
        | Kind::Switch { .. }
        | Kind::QrCamera { .. }
        | Kind::Divider
        | Kind::Spacer => {}
    }
    for child in &node.children {
        node_words(child, out);
    }
}

fn master_words(master: &MasterPaneSpec, out: &mut Vec<String>) {
    node_words(&master.header, out);
    for node in master.search.iter().chain(&master.bottom_bar) {
        node_words(node, out);
    }
    out.push(master.empty_title.clone());
    out.extend(master.empty_subtitle.clone());
    for row in &master.rows {
        out.extend([row.title.clone(), row.trailing_top.clone(), row.subtitle.clone()]);
        out.extend(row.footnote_trailing.clone());
        let badges = [&row.title_badge, &row.trailing_badge, &row.subtitle_badge, &row.footnote];
        out.extend(badges.into_iter().flatten().map(|(text, _)| text.clone()));
        out.extend(row.context_menu.iter().map(|item| item.title.clone()));
    }
}

fn scaffold_words(scaffold: &WindowScaffold, out: &mut Vec<String>) {
    for entry in &scaffold.nav {
        out.push(entry.title.clone());
        out.extend(entry.badge.clone());
    }
    master_words(&scaffold.master, out);
    node_words(&scaffold.detail, out);
    if let Some(banner) = &scaffold.handoff_banner {
        node_words(banner, out);
    }
    out.extend(scaffold.toast.iter().map(|toast| toast.text.clone()));
}

/// Everything the desktop can be brought to say, in the language in use.
fn everything(client: &Arc<TelrioClient>) -> Vec<String> {
    let mut out = Vec::new();
    let base = snapshot();
    let thread = SmsThreadKey {
        line_iccid: "89440000000000000000".into(),
        peer_number: "10086".into(),
    };
    let draw = |model: &DesktopUiModel, snap: &UiSnapshot, out: &mut Vec<String>| {
        scaffold_words(&model.window_scaffold(snap), out);
    };
    let fresh = |tab| {
        let mut model = DesktopUiModel::default();
        model.tab = tab;
        model.sync_from_snapshot(&base);
        model
    };

    // The devices, one at a time, and one of them being renamed.
    let mut model = fresh(NavTab::Lines);
    for dev in base.devices.iter() {
        model.selected_device_id = Some(dev.device_id.clone());
        draw(&model, &base, &mut out);
    }
    model.editing_device_name_id = Some("stages".into());
    draw(&model, &base, &mut out);
    let mut snap = base.clone();
    snap.pending_card_op = Some(PendingCardOp {
        req_id: 1,
        device_id: "stages".into(),
        iccid: "89440000000000000002".into(),
        status_label: text::t().op_turning_off.into(),
        mode: Some(telrio_proto::LineAccessMode::Off),
    });
    model.editing_device_name_id = None;
    model.selected_device_id = Some("stages".into());
    draw(&model, &snap, &mut out);
    let mut add_snap = snap.clone();
    add_snap.esim_add = Some(ProjectedEsimAdd {
        device_id: "stages".into(),
        stage: EsimAddStage::Input,
        smdp: String::new(),
        matching_code: String::new(),
        preview: None,
        install: None,
        can_submit: true,
        can_cancel: true,
    });
    draw(&model, &add_snap, &mut out);
    add_snap.esim_add.as_mut().unwrap().stage = EsimAddStage::Checking;
    draw(&model, &add_snap, &mut out);
    model.esim_scanning_qr = true;
    add_snap.esim_add.as_mut().unwrap().stage = EsimAddStage::Input;
    draw(&model, &add_snap, &mut out);
    model.esim_scanning_qr = false;
    add_snap.esim_add = Some(ProjectedEsimAdd {
        device_id: "stages".into(),
        stage: EsimAddStage::Confirm,
        smdp: "smdp.io".into(),
        matching_code: "MATCH-01".into(),
        preview: Some(ProjectedEsimPreview {
            smdp: "smdp.io".into(),
            provider: "Carrier".into(),
            profile_name: "Travel Plan".into(),
            iccid: "89440000000000000999".into(),
            confirmation_code_required: true,
            confirmation_hint: text::t().confirmation_code_required_hint.into(),
        }),
        install: None,
        can_submit: true,
        can_cancel: true,
    });
    draw(&model, &add_snap, &mut out);
    let _ = model.dispatch_with_snapshot(
        Action::CopyEid("89086030202200000026000116134110".into()),
        client,
        &snap,
    );
    out.extend(model.toast.take().map(|toast| toast.text));
    let _ = model.dispatch_with_snapshot(
        Action::StartRenameEsim {
            device_id: "stages".into(),
            iccid: "89440000000000000001".into(),
        },
        client,
        &snap,
    );
    draw(&model, &snap, &mut out);
    let _ = model.dispatch_with_snapshot(Action::CancelRenameEsim, client, &snap);
    for (stage, step_done, step_total) in [
        (EsimInstallStage::Authenticating, 0, 0),
        (EsimInstallStage::Downloading, 0, 0),
        (EsimInstallStage::Writing, 3, 12),
    ] {
        let mut installing = snap.clone();
        let mut devs = installing.devices.to_vec();
        devs[0].esim_install = Some(EsimInstallProgress {
            smdp: "smdp.io".into(),
            iccid: "89440000000000000999".into(),
            stage,
            step_done,
            step_total,
        });
        installing.devices = Arc::from(devs);
        draw(&model, &installing, &mut out);
    }
    snap.devices = Arc::from([]);
    draw(&fresh(NavTab::Lines), &snap, &mut out);

    // Messages: a conversation, its messages being selected, a new one, a search with and
    // without an answer, and no conversation at all.
    let mut model = fresh(NavTab::Messages);
    draw(&model, &base, &mut out);
    model.toggled_otp_seqs.insert(3);
    model.latest_copied_otp = Some("482910".into());
    draw(&model, &base, &mut out);
    let _ = model.dispatch_with_snapshot(Action::ToggleSelectionMode(SelectionScope::Messages), client, &base);
    draw(&model, &base, &mut out);
    let _ = model.dispatch_with_snapshot(Action::ToggleSelectionMode(SelectionScope::Threads), client, &base);
    draw(&model, &base, &mut out);
    let _ = model.dispatch_with_snapshot(Action::StartNewSms, client, &base);
    draw(&model, &base, &mut out);
    for query in ["code", "nothing has this"] {
        let mut model = fresh(NavTab::Messages);
        model.search_input = query.into();
        draw(&model, &base, &mut out);
    }
    let mut snap = base.clone();
    snap.threads = Arc::from([]);
    snap.pending_sms = Arc::from([]);
    snap.devices = Arc::from([]);
    let mut model = DesktopUiModel::default();
    model.sync_from_snapshot(&snap);
    draw(&model, &snap, &mut out);
    model.composing_new_sms = false;
    model.selected_thread = None;
    snap.threads = base.threads.clone();
    draw(&model, &snap, &mut out);

    // The call list, whole and missed only and being selected; the dial pad with and without
    // a line and a connection.
    let mut model = fresh(NavTab::Phone);
    draw(&model, &base, &mut out);
    model.recents_missed_only = true;
    draw(&model, &base, &mut out);
    let _ = model.dispatch_with_snapshot(Action::ToggleSelectionMode(SelectionScope::Calls), client, &base);
    draw(&model, &base, &mut out);
    // A number's own page: every call there was with it, each with what became of it.
    let mut model = fresh(NavTab::Phone);
    let number = SmsThreadKey {
        line_iccid: base.calls.all[0].line_key.clone(),
        peer_number: base.calls.all[0].peer_number.clone(),
    };
    let _ = model.dispatch_with_snapshot(Action::OpenCallDetail(number), client, &base);
    draw(&model, &base, &mut out);
    let mut snap = base.clone();
    snap.calls = Arc::default();
    snap.devices = Arc::from([]);
    snap.connection = ConnectionState::Disconnected;
    for missed in [false, true] {
        let mut model = fresh(NavTab::Phone);
        model.recents_missed_only = missed;
        draw(&model, &snap, &mut out);
    }

    // A call at each step, with a second one waiting, held, or between the user's own lines,
    // and a call that is up somewhere else.
    let mut model = fresh(NavTab::Phone);
    model.in_call_dtmf_digits = "12".into();
    let steps = [
        (CallDirection::Outbound, CallPhase::Dialing),
        (CallDirection::Outbound, CallPhase::Ringing),
        (CallDirection::Inbound, CallPhase::Ringing),
        (CallDirection::Outbound, CallPhase::Active),
        (CallDirection::Outbound, CallPhase::Ended),
    ];
    for (direction, phase) in steps {
        // By each way its voice can travel, and by none.
        for path in [CallPath::Direct { rtt_ms: 12 }, CallPath::Hub, CallPath::Down] {
            let mut snap = base.clone();
            let active = ClientCallView { path: Some(path), ..call("a", direction, phase) };
            snap.live_calls = Arc::from([active.clone()]);
            snap.active_call = Some(active);
            draw(&model, &snap, &mut out);
        }
    }
    let mut muted = call("a", CallDirection::Outbound, CallPhase::Active);
    muted.muted = true;
    let seconds = [
        call("waiting", CallDirection::Inbound, CallPhase::Ringing),
        ClientCallView { peer_number: "+447700900000".into(), ..call("own", CallDirection::Inbound, CallPhase::Ringing) },
        call("held", CallDirection::Outbound, CallPhase::Active),
        call("held-ringing", CallDirection::Outbound, CallPhase::Ringing),
        call("held-dialing", CallDirection::Outbound, CallPhase::Dialing),
    ];
    for second in seconds {
        let mut snap = base.clone();
        snap.live_calls = Arc::from([muted.clone(), second]);
        snap.active_call = Some(muted.clone());
        draw(&model, &snap, &mut out);
    }
    for owner in [Some("Phone"), None] {
        let mut snap = base.clone();
        let mut away = call("away", CallDirection::Inbound, CallPhase::Active);
        away.claimed_by_other = owner.map(Into::into);
        away.unclaimed_active = owner.is_none();
        snap.live_calls = Arc::from([away.clone()]);
        snap.active_call = Some(away);
        draw(&fresh(NavTab::Messages), &snap, &mut out);
    }

    // The settings, in every state of the connection and with a form that is filled in wrong.
    let connections = [
        ConnectionState::Unconfigured,
        ConnectionState::Disconnected,
        ConnectionState::Kicked { by_client_name: "Phone".into() },
        ConnectionState::Connecting,
        ConnectionState::Connected { demo_mode: true },
        ConnectionState::Connected { demo_mode: false },
        ConnectionState::AuthFailed("invalid_token".into()),
    ];
    let links = [
        "connect_timeout",
        "auth_reply_timeout",
        "hub_silent",
        "network_changed",
        "closed",
        "write_error",
        "connection reset by peer",
    ];
    let reconnecting = links
        .iter()
        .map(|why| ConnectionState::Reconnecting { attempt: 3, last_error: why.to_string() });
    for connection in connections.into_iter().chain(reconnecting) {
        let mut snap = base.clone();
        snap.connection = connection;
        let mut model = fresh(NavTab::Settings);
        for (host, port) in [("192.0.2.1", "9472"), ("ws://192.0.2.1:9472", "9472"), ("192.0.2.1", "70000")] {
            model.hub_host_input = host.into();
            model.hub_port_input = port.into();
            model.token_input = "token".into();
            draw(&model, &snap, &mut out);
        }
    }
    let mut model = fresh(NavTab::Settings);
    model.settings_section = SettingsSection::General;
    draw(&model, &base, &mut out);

    // Verify delete confirmation dialogs and synchronous offline rejection messages.
    let mut model = fresh(NavTab::Messages);
    let asks = [
        Action::RequestDeleteThreads(vec![thread.clone()]),
        Action::RequestDeleteThreads(vec![thread.clone(), SmsThreadKey { peer_number: "10010".into(), ..thread }]),
        Action::RequestDeleteSms(vec![1]),
        Action::RequestDeleteSms(vec![1, 2]),
        Action::RequestDeleteCalls(vec![1]),
        Action::RequestDeleteCalls(vec![1, 2]),
        Action::RequestDeleteEsim {
            device_id: "stages".into(),
            iccid: "89440000000000000099".into(),
            name: "Unused".into(),
        },
    ];
    for ask in asks {
        match model.dispatch_with_snapshot(ask, client, &base) {
            SideEffect::Confirm { title, message, confirm_label, .. } => {
                out.extend([title, message, confirm_label]);
            }
            other => panic!("expected a question, got {other:?}"),
        }
    }
    let mut offline = base.clone();
    offline.connection = ConnectionState::Disconnected;
    let mut no_line = base.clone();
    no_line.devices = Arc::from([]);
    let mut unsendable = Vec::new();
    for (snap, recipient) in [(&offline, "10086"), (&no_line, "10086"), (&base, ""), (&base, "not a number")] {
        let mut model = fresh(NavTab::Messages);
        model.composing_new_sms = true;
        model.sms_compose_input = "Hello".into();
        model.sms_recipient_input = recipient.into();
        let _ = model.dispatch_with_snapshot(Action::SendSmsSubmit, client, snap);
        unsendable.extend(model.toast.take().map(|toast| toast.text));
    }
    assert_eq!(unsendable.len(), 4, "{unsendable:?}");
    out.extend(unsendable);
    let mut model = fresh(NavTab::Messages);
    model.selected_thread = None;
    model.sms_compose_input = "Hello".into();
    let _ = model.dispatch_with_snapshot(Action::SendSmsSubmit, client, &base);
    let _ = model.dispatch_with_snapshot(Action::QuickDial("121".into()), client, &no_line);
    let _ = model.dispatch_with_snapshot(Action::CopyText("482910".into()), client, &base);
    out.extend(model.toast.take().map(|toast| toast.text));

    // Verify localized command feedback across all command kinds and error codes.
    let kinds = [
        CommandKind::Dial,
        CommandKind::CallControl,
        CommandKind::SendSms,
        CommandKind::DeleteSms,
        CommandKind::DeleteCalls,
        CommandKind::CardConfig,
        CommandKind::LineMode,
        CommandKind::DeviceConfig,
        CommandKind::Esim,
    ];
    let answers = [
        "not_connected",
        "write_error",
        "disconnected",
        "client_busy",
        "timeout",
        "frame_too_large",
        "auth_failed",
        "invalid_token",
        "session_replaced",
        "device_offline",
        "line_not_registered",
        "ims_line_busy",
        "call_already_claimed",
        "call_not_active",
        "invalid_number",
        "sms_too_long",
        "invalid_device_name",
        "device_name_too_long",
        "device_not_found",
        "store_error",
        "no_ready_line",
        "call_active",
        "radio_off",
        "no_cellular_baseband",
        "volte_needs_home_profile",
        "volte_with_epdg_override",
        "max_lines_reached",
        "line_busy",
        "not_euicc",
        "sim_not_ready",
        "euicc_busy",
        "invalid_iccid",
        "invalid_activation_code",
        "invalid_confirmation_code",
        "confirmation_code_required",
        "esim_wrong_confirmation_code",
        "esim_code_refused",
        "esim_profile_in_use",
        "esim_profile_unavailable",
        "esim_already_installed",
        "esim_insufficient_memory",
        "esim_iccid_mismatch",
        "esim_nickname_too_long",
        "esim_profile_still_enabled",
        "esim_delete_disallowed",
        "qr_not_found",
    ];
    for msg in ["profile_installed", "profile_renamed", "profile_deleted"] {
        out.extend(format_command_feedback(CommandKind::Esim, true, msg, false));
    }
    for kind in kinds {
        out.extend(format_command_feedback(kind, true, "", true));
        for answer in answers {
            let said = format_command_feedback(kind, false, answer, false).expect("a failure is said");
            assert!(!said.contains(answer), "{answer} has no words: {said}");
            out.push(said);
        }
    }
    out
}

fn is_chinese(c: char) -> bool {
    // Han characters, CJK punctuation and the full-width forms.
    matches!(c, '\u{2E80}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{FF00}'..='\u{FFEF}')
}

#[test]
fn every_page_speaks_the_language_in_use_and_only_that() {
    let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);

    text::set_lang(Lang::En);
    let english = everything(&client);
    text::set_lang(Lang::Zh);
    let chinese = everything(&client);
    client.shutdown();

    assert_eq!(english.len(), chinese.len());
    for said in english.iter().chain(&chinese) {
        assert!(!said.contains(['{', '}']), "a place was left unfilled: {said}");
    }
    // A language is named in itself wherever it is offered.
    let leftovers: Vec<_> = english
        .iter()
        .filter(|said| said.chars().any(is_chinese) && said.as_str() != Lang::Zh.name())
        .collect();
    assert!(leftovers.is_empty(), "said in Chinese on the English pages: {leftovers:#?}");

    // The same pages in Chinese do speak Chinese, and nothing the table holds in Chinese is
    // an English sentence that was left as it was.
    let spoken = chinese.iter().filter(|said| said.chars().any(is_chinese)).count();
    assert!(spoken * 2 > chinese.len(), "{spoken} of {} say anything in Chinese", chinese.len());
    for ((key, zh), (_, en)) in Lang::Zh.text().entries().into_iter().zip(Lang::En.text().entries()) {
        assert!(!en.chars().any(is_chinese), "{key} is Chinese in the English table: {en}");
        assert!(zh != en || !en.chars().any(|c| c.is_ascii_lowercase()), "{key} is the same in both: {en}");
    }
}
