//! Live AppKit & CoreAudio E2E self-test harness (`telrio --self-test`).
//!
//! Separated from production UI modules so `view_host` and `macos` remain concise and single-purpose.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use objc2::rc::Retained;
use objc2::runtime::Bool;
use objc2::{msg_send, sel, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSApplication,
    NSBackingStoreType, NSBitmapImageFileType, NSColorSpace, NSTextView, NSView, NSWindow,
    NSWindowStyleMask,
};
use objc2_foundation::{
    NSDate, NSDictionary, NSNotification, NSPoint, NSRect, NSRunLoop, NSSize, NSString,
};
use telrio_core::{t, text, AudioMode, ConnectionState, Lang, TelrioClient};
use telrio_ui::node::{
    Action, Axis, ButtonStyle, CrossAlign, Icon, InputFieldId, NavTab, Node, Padding,
    SelectionScope, SettingsSection, SurfaceKind, TextStyle, Tone,
};
use telrio_ui::reconcile::{mount, reconcile, sync_mounted_input};
use telrio_ui::scaffold::MASTER_SIDEBAR_WIDTH;

use super::audio::ActiveAudioBackend;
use super::view_host::{
    pin_edges, ActionSink, InputSink, MacViewHost, Part, TelrioSurfaceBox, COMPOSER_MAX_HEIGHT,
    COMPOSER_MIN_HEIGHT,
};
use super::{
    handle_ui_action, handle_ui_input, process_client_events_on_main, APP_STATE,
};

fn dump_window_png(window: &NSWindow, out_path: &Path) {
    let Some(cv) = window.contentView() else {
        return;
    };
    let Some(frame_view) = (unsafe { cv.superview() }).or_else(|| Some(cv.clone())) else {
        return;
    };
    frame_view.layoutSubtreeIfNeeded();
    let bounds = frame_view.bounds();
    if let Some(rep) = frame_view.bitmapImageRepForCachingDisplayInRect(bounds) {
        frame_view.cacheDisplayInRect_toBitmapImageRep(bounds, &rep);
        let props = NSDictionary::new();
        if let Some(png_data) =
            unsafe { rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &props) }
        {
            let bytes = unsafe { png_data.as_bytes_unchecked() };
            let _ = std::fs::write(out_path, bytes);
        }
    }
}

pub(super) fn run_automated_self_test(
    client: &Arc<TelrioClient>,
    expect_connect: bool,
    screenshot_dir: Option<&Path>,
    window: &NSWindow,
) {
    if expect_connect {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut connected = false;
        let rl = NSRunLoop::mainRunLoop();
        while std::time::Instant::now() < deadline {
            let until = NSDate::dateWithTimeIntervalSinceNow(0.025);
            rl.runUntilDate(&until);
            let snap = client.snapshot();
            if matches!(snap.connection, ConnectionState::Connected { .. })
                && !snap.devices.is_empty()
                && client.drain_events().is_empty()
            {
                connected = true;
                break;
            }
        }
        assert!(
            connected,
            "macOS AppKit main-queue wakeup failed to drain live Hub connection events"
        );
    }

    window.layoutIfNeeded();
    if let Some(cv) = window.contentView() {
        cv.layoutSubtreeIfNeeded();
    }

    let read_master_identity = || -> (usize, (i64, i64, i64, i64)) {
        APP_STATE.with(|c| {
            let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
            let st = rc.borrow();
            let ptr = (&*st.shell.master_card as *const TelrioSurfaceBox) as usize;
            let r = st
                .shell
                .master_card
                .convertRect_toView(st.shell.master_card.bounds(), None);
            (
                ptr,
                (
                    (r.origin.x * 10.0).round() as i64,
                    (r.origin.y * 10.0).round() as i64,
                    (r.size.width * 10.0).round() as i64,
                    (r.size.height * 10.0).round() as i64,
                ),
            )
        })
    };

    let read_window_and_detail_geometry = || -> ((i64, i64, i64, i64), (i64, i64)) {
        let wf = window.frame();
        let detail_sz = APP_STATE.with(|c| {
            let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
            let st = rc.borrow();
            st.shell.detail_slot.container.bounds().size
        });
        (
            (
                (wf.origin.x * 10.0).round() as i64,
                (wf.origin.y * 10.0).round() as i64,
                (wf.size.width * 10.0).round() as i64,
                (wf.size.height * 10.0).round() as i64,
            ),
            (
                (detail_sz.width * 10.0).round() as i64,
                (detail_sz.height * 10.0).round() as i64,
            ),
        )
    };

    let baseline_master = read_master_identity();
    let baseline_win_geom = read_window_and_detail_geometry();
    assert_eq!(
        baseline_master.1 .2,
        (MASTER_SIDEBAR_WIDTH * 10.0).round() as i64,
        "persistent master sidebar width mismatch"
    );

    let first_click_t0 = std::time::Instant::now();
    handle_ui_action(Action::SwitchTab(NavTab::Phone));
    window.layoutIfNeeded();
    if let Some(cv) = window.contentView() {
        cv.layoutSubtreeIfNeeded();
    }
    let first_phone_us = first_click_t0.elapsed().as_micros();
    println!("TELRIO_FIRST_CLICK_PHONE_SWITCH_US={first_phone_us}");

    let words = t();
    for (tab, must_have, must_not_have) in [
        (NavTab::Phone, "ABC", words.server_connection),
        (NavTab::Lines, words.current_card, "ABC"),
        (NavTab::Settings, words.server_connection, words.current_card),
        (NavTab::Messages, words.send, words.server_connection),
    ] {
        handle_ui_action(Action::SwitchTab(tab));
        if let Some(cv) = window.contentView() {
            cv.layoutSubtreeIfNeeded();
        }
        let cur_master = read_master_identity();
        assert_eq!(
            cur_master, baseline_master,
            "persistent left master NSView pointer or frame mutated on {tab:?}!"
        );
        let cur_win_geom = read_window_and_detail_geometry();
        assert_eq!(
            cur_win_geom, baseline_win_geom,
            "NSWindow outer frame or detail_slot size mutated when switching to {tab:?}!"
        );
        let (subview_count, detail_texts) = APP_STATE.with(|c| {
            let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
            let st = rc.borrow();
            st.shell.master_list.assert_visible_cells_unclipped();
            (
                st.shell.detail_slot.container.subviews().len(),
                st.shell.detail_slot.realized_texts(),
            )
        });
        assert_eq!(
            subview_count, 1,
            "detail_slot container must hold exactly 1 mounted root NSView on {tab:?}, got {subview_count}"
        );
        assert!(
            detail_texts.iter().any(|t| t == must_have),
            "right detail panel did NOT switch to {tab:?} (missing {must_have:?} in {detail_texts:?})"
        );
        assert!(
            !detail_texts.iter().any(|t| t == must_not_have),
            "right detail panel leaked stale content {must_not_have:?} on {tab:?}: {detail_texts:?}"
        );
    }

    if !client.snapshot().threads.is_empty() {
        let thread_total = client.snapshot().threads.len();
        handle_ui_action(Action::ToggleSelectionMode(SelectionScope::Threads));
        let bot0 = APP_STATE.with(|c| {
            c.borrow()
                .as_ref()
                .unwrap()
                .borrow()
                .shell
                .master_bottom
                .realized_texts()
        });
        let none_selected = words.delete_selected(0);
        assert!(
            bot0.iter().any(|t| t.contains(&none_selected)),
            "expected {none_selected:?} on entering selection mode, got {bot0:?}"
        );

        handle_ui_action(Action::ToggleAllInScope(SelectionScope::Threads));
        let expected_lbl = words.delete_selected(thread_total);
        let bot_all = APP_STATE.with(|c| {
            c.borrow()
                .as_ref()
                .unwrap()
                .borrow()
                .shell
                .master_bottom
                .realized_texts()
        });
        assert!(
            bot_all.iter().any(|t| t.contains(&expected_lbl)),
            "bottom selection button failed to update to {expected_lbl:?}: got {bot_all:?}"
        );

        handle_ui_action(Action::ToggleSelectionMode(SelectionScope::Threads));
    }

    // The language is changed from the settings while everything is on the screen: the page,
    // the tabs above it and the menus say the other one at once, and the first one again when
    // the choice is taken back.
    {
        let read_chrome = || -> (String, String, Vec<String>) {
            APP_STATE.with(|c| {
                let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
                let st = rc.borrow();
                let edit_menu = NSApplication::sharedApplication(st.mtm)
                    .mainMenu()
                    .and_then(|bar| bar.itemAtIndex(1))
                    .and_then(|item| item.submenu())
                    .map(|menu| menu.title().to_string())
                    .unwrap_or_default();
                let first_tab = st
                    .toolbar_ctrl
                    .nav_seg
                    .labelForSegment(0)
                    .map(|label| label.to_string())
                    .unwrap_or_default();
                (edit_menu, first_tab, st.shell.detail_slot.realized_texts())
            })
        };
        let chosen = client.snapshot().prefs.language;
        let first = text::lang();
        let other = if first == Lang::Zh { Lang::En } else { Lang::Zh };
        handle_ui_action(Action::SwitchTab(NavTab::Settings));
        handle_ui_action(Action::SelectSettingsSection(SettingsSection::General));
        for (choice, lang) in [(Some(other), other), (chosen, first)] {
            handle_ui_action(Action::SetLanguage(choice));
            assert_eq!(text::lang(), lang);
            let said = lang.text();
            let (edit_menu, first_tab, page) = read_chrome();
            assert_eq!(edit_menu, said.menu_edit, "the menu bar kept its language");
            assert!(first_tab.starts_with(said.tab_messages), "the tabs kept their language: {first_tab}");
            assert!(
                page.iter().any(|t| t == said.p2p_title) && page.iter().any(|t| t == said.language),
                "the settings page kept its language: {page:?}"
            );
        }
        handle_ui_action(Action::SelectSettingsSection(SettingsSection::Server));
        handle_ui_action(Action::SwitchTab(NavTab::Messages));
    }

    if let Some(dir) = screenshot_dir {
        let _ = std::fs::create_dir_all(dir);
        window.orderBack(None);
        for (name, tab) in [
            ("1_messages.png", NavTab::Messages),
            ("2_phone.png", NavTab::Phone),
            ("3_devices.png", NavTab::Lines),
            ("4_settings.png", NavTab::Settings),
        ] {
            handle_ui_action(Action::SwitchTab(tab));
            dump_window_png(window, &dir.join(name));
        }
        handle_ui_action(Action::SelectSettingsSection(SettingsSection::General));
        dump_window_png(window, &dir.join("4b_settings_general.png"));
        handle_ui_action(Action::SelectSettingsSection(SettingsSection::Server));
        {
            // The lines of one eUICC at the points a row has words for: registered, waiting
            // for the card, on its way through the handshake, and failed. Then the home line
            // told to go to VoLTE: on its way there, and kept from it.
            use telrio_proto::{CardSlot, DeviceStatus, EsimProfileInfo, LineAccess, LineStage, SimLineStatus};
            let cards = [
                ("89441000001234560201", "VOXI home", LineStage::Registered, ""),
                ("89441000001234560202", "VOXI second", LineStage::CardBusy, ""),
                ("89441000001234560203", "In the handshake", LineStage::Ike, ""),
                ("89441000001234560204", "Failing", LineStage::Retry, "IKEv2: no answer from the ePDG"),
            ];
            let device = DeviceStatus {
                device_id: "ufi001c".into(),
                device_name: "UFI003_CT".into(),
                device_model: "UFI003_CT".into(),
                online: true,
                last_seen_unix_sec: 1_796_890_000,
                flight_mode: true,
                cellular_service: false,
                cellular_roaming: false,
                has_cellular: true,
                card_slot: CardSlot::Euicc {
                    eid: "89086030202200000026000116134110".into(),
                    active_iccid: cards[0].0.into(),
                    profiles: cards
                        .iter()
                        .map(|(iccid, name, ..)| EsimProfileInfo {
                            iccid: (*iccid).into(),
                            name: (*name).into(),
                            nickname: String::new(),
                            default_name: (*name).into(),
                            provider: "VOXI".into(),
                            number: String::new(),
                            enabled: *iccid == cards[0].0,
                        })
                        .collect(),
                },
                battery: None,
                lines: cards
                    .iter()
                    .enumerate()
                    .map(|(slot, (iccid, _, stage, error))| SimLineStatus {
                        slot_index: slot as u8,
                        iccid: (*iccid).into(),
                        imsi: String::new(),
                        number: String::new(),
                        label: format!("SIM {}", slot + 1),
                        carrier: String::new(),
                        registered: *stage == LineStage::Registered,
                        mode: LineAccess::Vowifi,
                        access: LineAccess::Vowifi,
                        mode_unavailable: String::new(),
                        stage: *stage,
                        last_error: (*error).into(),
                    })
                    .collect(),
                active_calls: Vec::new(),
                home_iccid: cards[0].0.into(),
                boot_id: 1,
                state_rev: 1,
                version: super::VERSION,
                target: "node-linux-arm".into(),
                update: Default::default(),
                esim_install: None,
            };
            // With the radio on and VoLTE chosen for the home line, which is on VoWiFi still.
            let mut moving = device.clone();
            (moving.flight_mode, moving.cellular_service) = (false, true);
            moving.lines[0].mode = LineAccess::Volte;
            let mut kept = moving.clone();
            kept.lines[0].mode_unavailable = "No LTE service".into();
            // Render synthetic snapshot into the live window and capture screenshot.
            let show = |snap: &telrio_core::UiSnapshot, picture: &str| {
                APP_STATE.with(|c| {
                    let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
                    let mut st = rc.borrow_mut();
                    st.model.sync_from_snapshot(snap);
                    let scaffold = st.model.window_scaffold(snap);
                    let _ = st.shell.sync(scaffold);
                });
                dump_window_png(window, &dir.join(picture));
            };
            let with_device = |device: &DeviceStatus| {
                let mut snap = client.snapshot();
                snap.connection = ConnectionState::Connected { demo_mode: false };
                snap.devices = Arc::from([device.clone()]);
                snap
            };
            handle_ui_action(Action::SwitchTab(NavTab::Lines));
            for (device, picture) in [
                (&device, "3b_devices_stages.png"),
                (&moving, "3c_devices_moving.png"),
                (&kept, "3d_devices_kept.png"),
            ] {
                show(&with_device(device), picture);
            }

            // Exercise inline Add eSIM Step 1 (code entry) and Step 2 (carrier preview + live write progress)
            // in both Light and Dark appearances via `UiSnapshot.esim_add`.
            let mut add_input_snap = with_device(&device);
            add_input_snap.esim_add = Some(telrio_core::ProjectedEsimAdd {
                device_id: device.device_id.clone(),
                stage: telrio_core::EsimAddStage::Input,
                smdp: "rsp.truphone.com".into(),
                matching_code: "TRUPHONE-MATCH-01".into(),
                preview: None,
                install: None,
                can_submit: true,
                can_cancel: true,
            });
            APP_STATE.with(|c| {
                let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
                rc.borrow_mut().model.show_toast(
                    "eSIM 操作未生效：SM-DP+ refused (8.2/1.2): Bad profile state [expected=Released or DeleteSucceeded or Error_DownloadFailed]",
                    Tone::Danger,
                );
            });
            show(&add_input_snap, "3h_devices_esim_add.png");
            APP_STATE.with(|c| {
                let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
                let mut st = rc.borrow_mut();
                window.layoutIfNeeded();
                let pill_w = st.shell.toast_pill.frame().size.width;
                let label_w = st.shell.toast_label.frame().size.width;
                assert!(
                    pill_w <= 560.5 && label_w + 28.0 <= pill_w + 1.0,
                    "long toast overflowed pill: label_w={label_w} pill_w={pill_w}"
                );
                st.model.toast = None;
                st.model.esim_scanning_qr = true;
            });
            show(&add_input_snap, "3h2_devices_esim_scan.png");
            APP_STATE.with(|c| {
                if let Some(rc) = c.borrow().as_ref() {
                    rc.borrow_mut().model.esim_scanning_qr = false;
                }
            });

            let mut installing_dev = device.clone();
            installing_dev.esim_install = Some(telrio_proto::EsimInstallProgress {
                smdp: "rsp.truphone.com".into(),
                iccid: "89441000001234560299".into(),
                stage: telrio_proto::EsimInstallStage::Writing,
                step_done: 7,
                step_total: 14,
            });
            let mut add_preview_snap = with_device(&installing_dev);
            add_preview_snap.esim_add = Some(telrio_core::ProjectedEsimAdd {
                device_id: device.device_id.clone(),
                stage: telrio_core::EsimAddStage::Installing,
                smdp: String::new(),
                matching_code: String::new(),
                preview: Some(telrio_core::ProjectedEsimPreview {
                    smdp: "rsp.truphone.com".into(),
                    provider: "Truphone".into(),
                    profile_name: "Global Data 10GB".into(),
                    iccid: "89441000001234560299".into(),
                    confirmation_code_required: false,
                    confirmation_hint: t().confirmation_code_optional.into(),
                }),
                install: None,
                can_submit: false,
                can_cancel: false,
            });
            show(&add_preview_snap, "3i_devices_esim_preview.png");
            if let Some(dark) =
                NSAppearance::appearanceNamed(&NSString::from_str("NSAppearanceNameDarkAqua"))
            {
                window.setAppearance(Some(&dark));
                show(&add_preview_snap, "3j_devices_esim_dark.png");
                let light = NSAppearance::appearanceNamed(unsafe { NSAppearanceNameAqua });
                window.setAppearance(light.as_deref());
            }

            // A program's version among what else is known of it. A node with a newer
            // release for it, with the package on its way to it, and kept from it; then the
            // hub's and the app's.
            use telrio_proto::release::{Release, SemVer, UpdateFailure, UpdateStage, UpdateStatus};
            let newer = Some(Release {
                version: SemVer::new(super::VERSION.major, super::VERSION.minor + 1, 0),
                notes: "Nodes are upgraded through their hub".into(),
            });
            let with_update = |stage: UpdateStage| {
                let mut device = device.clone();
                device.update = UpdateStatus { newer: newer.clone(), stage };
                let mut snap = with_device(&device);
                let found = UpdateStatus { newer: newer.clone(), stage: UpdateStage::Checked };
                snap.app = Some(found.clone());
                snap.hub = Some(telrio_proto::HubStatus { version: super::VERSION, update: found });
                snap
            };
            show(&with_update(UpdateStage::Idle), "3e_devices_update.png");
            show(&with_update(UpdateStage::Downloading { received: 42, size: 100 }), "3f_devices_updating.png");
            let kept_from_it = UpdateStage::Failed { reason: UpdateFailure::Unrunnable };
            show(&with_update(kept_from_it), "3g_devices_update_failed.png");
            handle_ui_action(Action::SwitchTab(NavTab::Settings));
            show(&with_update(UpdateStage::Idle), "4c_settings_update.png");
            handle_ui_action(Action::SelectSettingsSection(SettingsSection::General));
            show(&with_update(UpdateStage::Idle), "4d_settings_general_update.png");
            handle_ui_action(Action::SelectSettingsSection(SettingsSection::Server));

            // The call history: calls that follow one another with one number on one card
            // are a row, marked with the way its newest three went; then that number's own
            // page, with every call there was with it.
            use telrio_proto::{CallDirection, CallHistoryRecord};
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let calls: Vec<CallHistoryRecord> = [
                ("+447700900111", CallDirection::Inbound, false, 0, 120),
                ("+447700900111", CallDirection::Inbound, false, 0, 900),
                ("+447700900111", CallDirection::Outbound, true, 754, 4_000),
                ("+447700900111", CallDirection::Inbound, true, 61, 90_000),
                ("+447700900111", CallDirection::Outbound, false, 0, 100_000),
                ("10086", CallDirection::Outbound, true, 35, 180_000),
                ("+447700900111", CallDirection::Inbound, true, 12, 270_000),
                ("95588", CallDirection::Inbound, false, 0, 400_000),
                ("95588", CallDirection::Inbound, false, 0, 500_000),
            ]
            .into_iter()
            .zip((1..=9u64).rev())
            .map(|((peer, direction, answered, duration_sec, ago), seq)| CallHistoryRecord {
                seq,
                device_id: device.device_id.clone(),
                remote_id: format!("c{seq}"),
                line_iccid: cards[0].0.into(),
                line_number: String::new(),
                line_label: "VOXI home".into(),
                direction,
                peer_number: peer.into(),
                answered,
                duration_sec,
                timestamp_sec: now - ago,
            })
            .collect();
            let mut snap = with_device(&device);
            snap.calls = Arc::new(telrio_core::CallGroups::of(calls.iter()));
            let number = snap.calls.all.first().map(|row| telrio_core::SmsThreadKey {
                line_iccid: row.line_key.clone(),
                peer_number: row.peer_number.clone(),
            });
            let open_number = |number: Option<telrio_core::SmsThreadKey>| {
                APP_STATE.with(|c| c.borrow().as_ref().expect("APP_STATE").borrow_mut().model.call_detail = number);
            };
            handle_ui_action(Action::SwitchTab(NavTab::Phone));
            show(&snap, "2d_phone_rows.png");
            open_number(number);
            show(&snap, "2e_phone_number.png");
            open_number(None);

            // Conversations with texts that have not been read, beside ones that have.
            let thread = |peer: &str, text: &str, unread_count, ago| telrio_core::SmsThreadSummary {
                line_iccid: cards[0].0.into(),
                line_number: String::new(),
                line_label: "VOXI home".into(),
                peer_number: peer.into(),
                last_text: text.into(),
                last_timestamp_sec: now - ago,
                last_seq: now - ago,
                unread_count,
                latest_otp: None,
            };
            snap.threads = Arc::from([
                thread("10086", "Your bill for December is ready", 2, 60),
                thread("95588", "Your code is 482910", 12, 3_600),
                thread("+447700900111", "See you tomorrow", 0, 90_000),
            ]);
            snap.unread_total = 14;
            handle_ui_action(Action::SwitchTab(NavTab::Messages));
            show(&snap, "1b_messages_unread.png");
        }
        handle_ui_action(Action::SwitchTab(NavTab::Phone));
        for ch in ['1', '2', '1'] {
            handle_ui_action(Action::KeypadPress(ch));
        }
        dump_window_png(window, &dir.join("2b_phone_dialed.png"));
        {
            use telrio_core::state::{CallPath, ClientCallView};
            use telrio_proto::{CallDirection, CallPhase, SampleRate};
            let mut in_call_snap = client.snapshot();
            let sim_call = ClientCallView {
                view_id: 1,
                device_id: "telrio-demo".into(),
                call_id: "sim-incall-1".into(),
                line_iccid: "8944000000000000001".into(),
                line_number: "+447700900456".into(),
                line_label: "UK Line".into(),
                peer_number: "121".into(),
                direction: CallDirection::Outbound,
                phase: CallPhase::Active,
                sample_rate: SampleRate::Hz16000,
                voice: None,
                started_unix_sec: telrio_ui::helpers::now_unix_sec().saturating_sub(42),
                muted: false,
                speakerphone: false,
                claimed_by_other: None,
                unclaimed_active: false,
                path: Some(CallPath::Direct { rtt_ms: 12 }),
            };
            // The call on its direct path, and kept while it has no way for its voice (the
            // link to the hub is being brought up again).
            let voiceless = ClientCallView { path: Some(CallPath::Down), ..sim_call.clone() };
            for (call, picture) in [(sim_call, "2c_phone_incall.png"), (voiceless, "2f_phone_reconnecting.png")] {
                if call.path == Some(CallPath::Down) {
                    in_call_snap.connection = ConnectionState::Reconnecting {
                        attempt: 1,
                        last_error: "network_changed".into(),
                    };
                }
                in_call_snap.active_call = Some(call.clone());
                in_call_snap.live_calls = Arc::from([call]);
                APP_STATE.with(|c| {
                    let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
                    let mut st = rc.borrow_mut();
                    let scaffold = st.model.window_scaffold(&in_call_snap);
                    let _ = st.shell.sync(scaffold);
                });
                dump_window_png(window, &dir.join(picture));
            }
        }
        handle_ui_action(Action::KeypadClear);
    }

    let tabs = [
        NavTab::Phone,
        NavTab::Lines,
        NavTab::Settings,
        NavTab::Messages,
    ];
    let t0 = std::time::Instant::now();
    for i in 0..40 {
        handle_ui_action(Action::SwitchTab(tabs[i % tabs.len()]));
        if let Some(cv) = window.contentView() {
            cv.layoutSubtreeIfNeeded();
        }
    }
    let avg_us = t0.elapsed().as_micros() / 40;
    println!("TELRIO_WARM_TAB_SWITCH_AVG_US={avg_us}");

    // Verify `NSWindow.frame` and `detail_slot` bounds stay 0.0pt invariant across `Lines <-> Phone`
    // even at minimum user-resized window size (`contentMinSize`) with a 53-char kernel board model name!
    {
        use telrio_proto::{CardSlot, DeviceStatus, LineAccess, LineStage, SimLineStatus};
        let saved_content_sz = window
            .contentView()
            .map(|cv| cv.bounds().size)
            .unwrap_or(NSSize::new(1040.0, 680.0));
        window.setContentSize(window.contentMinSize());
        window.layoutIfNeeded();
        if let Some(cv) = window.contentView() {
            cv.layoutSubtreeIfNeeded();
        }
        let min_win_geom = read_window_and_detail_geometry();

        let mut long_name_snap = client.snapshot();
        long_name_snap.connection = ConnectionState::Connected { demo_mode: false };
        let dev_a = DeviceStatus {
            device_id: "ufi001c".into(),
            device_name: "ufi-001c/ufi-001b 4G Modem Stick (Qualcomm UFI003_CT)".into(),
            device_model: "ufi-001c/ufi-001b 4G Modem Stick (Qualcomm UFI003_CT)".into(),
            online: true,
            last_seen_unix_sec: 1_796_890_000,
            flight_mode: false,
            cellular_service: true,
            cellular_roaming: false,
            has_cellular: true,
            card_slot: CardSlot::Physical {
                iccid: "89860300000000000101".into(),
            },
            battery: None,
            lines: vec![SimLineStatus {
                slot_index: 0,
                iccid: "89860300000000000101".into(),
                imsi: "460110000000001".into(),
                number: "+8613800138001".into(),
                label: "SIM 1".into(),
                carrier: "中国电信".into(),
                registered: true,
                mode: LineAccess::Volte,
                access: LineAccess::Volte,
                mode_unavailable: String::new(),
                stage: LineStage::Registered,
                last_error: String::new(),
            }],
            active_calls: Vec::new(),
            home_iccid: "89860300000000000101".into(),
            boot_id: 1,
            state_rev: 1,
            version: super::VERSION,
            target: "node-linux-arm".into(),
            update: Default::default(),
            esim_install: None,
        };
        let mut dev_b = dev_a.clone();
        dev_b.device_id = "uk-node".into();
        dev_b.device_name = "UK Gateway".into();
        dev_b.device_model = "ZTE ZX297520V3".into();
        dev_b.lines[0].iccid = "89441000001234560201".into();
        dev_b.lines[0].number = "+447700900051".into();
        (dev_b.lines[0].mode, dev_b.lines[0].access) = (LineAccess::Vowifi, LineAccess::Vowifi);
        long_name_snap.devices = Arc::from([dev_a, dev_b]);
        long_name_snap.prefs.selected_device_id = "ufi001c".into();
        long_name_snap.prefs.selected_line_iccid = "89860300000000000101".into();
        let raw_ct_sms = "【中国电信】尊敬的客户，截至26年12月10日20时，您的号码13800138001本月已产生话费总额为169.00元。\r\n100 查流量\r\n108 查套餐使用情况\r\n8 办理流量包";
        long_name_snap.threads = Arc::from([telrio_core::SmsThreadSummary {
            line_iccid: "89860300000000000101".into(),
            line_number: "+8613800138001".into(),
            line_label: "SIM 1".into(),
            peer_number: "10001".into(),
            last_text: telrio_core::flatten_single_line(raw_ct_sms),
            last_timestamp_sec: 1_796_906_760,
            last_seq: 30,
            unread_count: 1,
            latest_otp: None,
        }]);
        long_name_snap.sms_records = Arc::new(vec![telrio_proto::SmsRecord {
            seq: 30,
            device_id: "ufi001c".into(),
            remote_id: "1776220460_1".into(),
            line_iccid: "89860300000000000101".into(),
            line_number: "+8613800138001".into(),
            line_label: "SIM 1".into(),
            direction: telrio_proto::SmsDirection::In,
            peer_number: "10001".into(),
            text: raw_ct_sms.replace("\r\n", "\n"),
            otp_code: None,
            timestamp_sec: 1_796_906_760,
        }]);

        for tab in [
            NavTab::Lines,
            NavTab::Phone,
            NavTab::Lines,
            NavTab::Phone,
            NavTab::Messages,
            NavTab::Settings,
        ] {
            APP_STATE.with(|c| {
                let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
                let mut st = rc.borrow_mut();
                st.model.tab = tab;
                st.model.sync_from_snapshot(&long_name_snap);
                let scaffold = st.model.window_scaffold(&long_name_snap);
                let _ = st.shell.sync(scaffold);
            });
            window.layoutIfNeeded();
            if let Some(cv) = window.contentView() {
                cv.layoutSubtreeIfNeeded();
            }
            assert_eq!(
                read_window_and_detail_geometry(),
                min_win_geom,
                "NSWindow frame jumped on {tab:?} with long multi-node line picker title!"
            );
            if tab == NavTab::Messages {
                APP_STATE.with(|c| {
                    let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
                    let st = rc.borrow();
                    st.shell.master_list.assert_visible_cells_unclipped();
                });
            }
        }

        // Verify inline device rename input + action buttons at minimum window size cause 0.0pt jump.
        APP_STATE.with(|c| {
            let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
            let mut st = rc.borrow_mut();
            let _ = st.model.dispatch_with_snapshot(
                Action::StartRenameDevice("ufi001c".into()),
                client,
                &long_name_snap,
            );
            let scaffold = st.model.window_scaffold(&long_name_snap);
            let _ = st.shell.sync(scaffold);
        });
        window.layoutIfNeeded();
        if let Some(cv) = window.contentView() {
            cv.layoutSubtreeIfNeeded();
        }
        assert_eq!(
            read_window_and_detail_geometry(),
            min_win_geom,
            "NSWindow frame jumped when opening inline device rename editor at minimum size!"
        );
        handle_ui_action(Action::CancelRenameDevice);

        window.setContentSize(saved_content_sz);
        window.layoutIfNeeded();
        if let Some(cv) = window.contentView() {
            cv.layoutSubtreeIfNeeded();
        }
    }

    // Live round-trip device rename & reset against embedded demo Hub
    if let Some(orig_demo_dev) = client.snapshot().devices.first().cloned() {
        let dev_id = orig_demo_dev.device_id.clone();
        let orig_name = orig_demo_dev.device_name.clone();
        handle_ui_action(Action::StartRenameDevice(dev_id.clone()));
        handle_ui_input(InputFieldId::DeviceName, "桌面网关测试名".into());
        handle_ui_action(Action::SubmitRenameDevice);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            process_client_events_on_main();
            if client
                .snapshot()
                .devices
                .iter()
                .any(|d| d.device_id == dev_id && d.device_name == "桌面网关测试名")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        process_client_events_on_main();
        let renamed_texts = APP_STATE.with(|c| {
            c.borrow()
                .as_ref()
                .unwrap()
                .borrow()
                .shell
                .detail_slot
                .realized_texts()
        });
        assert!(
            renamed_texts.iter().any(|t| t == "桌面网关测试名"),
            "AppKit detail pane did not update to renamed gateway title: {renamed_texts:?}"
        );

        handle_ui_action(Action::ResetDeviceName(dev_id.clone()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            process_client_events_on_main();
            if client
                .snapshot()
                .devices
                .iter()
                .any(|d| d.device_id == dev_id && d.device_name == orig_name)
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }

    {
        use telrio_proto::{CallDirection, CallHistoryRecord};
        let calls_5k: Vec<CallHistoryRecord> = (1..=5_000u64)
            .map(|i| CallHistoryRecord {
                seq: i,
                device_id: "uk-node".into(),
                remote_id: format!("c-{i}"),
                line_iccid: "894410".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: if i % 3 == 0 {
                    CallDirection::Inbound
                } else {
                    CallDirection::Outbound
                },
                peer_number: format!("+44779526{:04}", i % 10_000),
                answered: i % 4 != 0,
                duration_sec: (i * 7) as u32,
                timestamp_sec: 1_796_800_000 + i,
            })
            .collect();
        let mut big_snap = client.snapshot();
        big_snap.connection = ConnectionState::Connected { demo_mode: true };
        big_snap.calls = Arc::new(telrio_core::CallGroups::of(calls_5k.iter().rev()));

        let t5k = std::time::Instant::now();
        let allocated_cells = APP_STATE.with(|c| {
            let rc = c.borrow().as_ref().cloned().expect("APP_STATE");
            let mut st = rc.borrow_mut();
            st.model.tab = NavTab::Phone;
            let scaffold = st.model.window_scaffold(&big_snap);
            let _ = st.shell.sync(scaffold);
            if let Some(cv) = window.contentView() {
                cv.layoutSubtreeIfNeeded();
            }
            st.shell.master_list.allocated_cell_count()
        });
        let switch_5k_us = t5k.elapsed().as_micros();
        println!(
            "TELRIO_VIRTUAL_PHONE_5000_CALLS_US={switch_5k_us} ALLOCATED_CELLS={allocated_cells}"
        );
        assert!(
            allocated_cells < 96,
            "NSTableView failed to recycle cells: allocated {allocated_cells} cells for 5,000 rows!"
        );
    }

    verify_live_text_input_lifecycle(MainThreadMarker::new().expect("main thread"));

    let idle_before = APP_STATE.with(|c| {
        c.borrow()
            .as_ref()
            .map(|rc| rc.borrow().audio.io_frame_counts())
            .unwrap_or((0, 0))
    });
    assert_eq!(
        idle_before,
        (0, 0),
        "idle audio engine must consume 0 CoreAudio callbacks"
    );

    // 1. Verify cross-platform `AudioMode::Ringing` opens output-only AudioUnit pulling `telrio-core`
    //    RealtimeAudio with 0 microphone capture!
    APP_STATE.with(|c| {
        if let Some(rc) = c.borrow().as_ref() {
            rc.borrow_mut().audio.set_mode(AudioMode::Ringing);
        }
    });
    let ring_deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut ring_backend = ActiveAudioBackend::Inactive;
    let mut ring_counts = (0u64, 0u64);
    while std::time::Instant::now() < ring_deadline {
        let (b, counts) = APP_STATE.with(|c| {
            c.borrow()
                .as_ref()
                .map(|rc| {
                    let st = rc.borrow();
                    (st.audio.active_backend(), st.audio.io_frame_counts())
                })
                .unwrap_or((ActiveAudioBackend::Inactive, (0, 0)))
        });
        ring_backend = b;
        ring_counts = counts;
        if b == ActiveAudioBackend::OutputOnlyFallback && counts.0 > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        ring_backend,
        ActiveAudioBackend::OutputOnlyFallback,
        "AudioMode::Ringing failed to open output-only AudioUnit"
    );
    assert!(ring_counts.0 > 0, "AudioMode::Ringing delivered 0 audio frames");
    assert_eq!(
        ring_counts.1, 0,
        "AudioMode::Ringing must never capture microphone frames before answer!"
    );

    // 2. Answering transitions directly from AudioMode::Ringing -> AudioMode::VoiceCall
    APP_STATE.with(|c| {
        if let Some(rc) = c.borrow().as_ref() {
            rc.borrow_mut().audio.set_mode(AudioMode::VoiceCall);
        }
    });
    let audio_deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut started_backend = ActiveAudioBackend::Inactive;
    let mut active_counts = (0u64, 0u64);
    while std::time::Instant::now() < audio_deadline {
        let (b, counts) = APP_STATE.with(|c| {
            c.borrow()
                .as_ref()
                .map(|rc| {
                    let st = rc.borrow();
                    (st.audio.active_backend(), st.audio.io_frame_counts())
                })
                .unwrap_or((ActiveAudioBackend::Inactive, (0, 0)))
        });
        started_backend = b;
        active_counts = counts;
        let ready = match b {
            ActiveAudioBackend::VoiceProcessingIo => counts.0 > ring_counts.0 && counts.1 > 0,
            ActiveAudioBackend::OutputOnlyFallback => counts.0 > ring_counts.0 + 320,
            ActiveAudioBackend::Inactive => false,
        };
        if ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_ne!(
        started_backend,
        ActiveAudioBackend::Inactive,
        "CoreAudio engine failed to start live AudioUnit on macOS host"
    );
    assert!(
        active_counts.0 > ring_counts.0,
        "CoreAudio render callback delivered 0 voice frames ({started_backend:?})"
    );
    if started_backend == ActiveAudioBackend::VoiceProcessingIo {
        assert!(
            active_counts.1 > 0,
            "VoiceProcessingIO input callback delivered 0 frames on live host"
        );
    }

    APP_STATE.with(|c| {
        if let Some(rc) = c.borrow().as_ref() {
            rc.borrow_mut().audio.set_mode(AudioMode::Idle);
        }
    });
    let stop_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut stopped_backend = ActiveAudioBackend::VoiceProcessingIo;
    while std::time::Instant::now() < stop_deadline {
        stopped_backend = APP_STATE.with(|c| {
            c.borrow()
                .as_ref()
                .map(|rc| rc.borrow().audio.active_backend())
                .unwrap_or(ActiveAudioBackend::Inactive)
        });
        if stopped_backend == ActiveAudioBackend::Inactive {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        stopped_backend,
        ActiveAudioBackend::Inactive,
        "CoreAudio engine did not tear down cleanly on call end"
    );
    let frozen_a = APP_STATE
        .with(|c| c.borrow().as_ref().map(|rc| rc.borrow().audio.io_frame_counts()))
        .unwrap();
    std::thread::sleep(Duration::from_millis(60));
    let frozen_b = APP_STATE
        .with(|c| c.borrow().as_ref().map(|rc| rc.borrow().audio.io_frame_counts()))
        .unwrap();
    assert_eq!(
        frozen_a, frozen_b,
        "CoreAudio callbacks continued firing after audio teardown!"
    );

    println!(
        "TELRIO_MACOS_AUDIO_BACKEND={started_backend:?} RENDERED_FRAMES={} CAPTURED_FRAMES={}",
        active_counts.0, active_counts.1
    );
    println!("TELRIO_MACOS_LANGUAGE={:?}", text::lang());
    println!("TELRIO_MACOS_APPKIT_SELFTEST=OK");

    APP_STATE.with(|c| {
        if let Some(rc) = c.borrow_mut().take() {
            let mut st = rc.borrow_mut();
            if let Some(t) = st.call_tick_timer.take() {
                t.invalidate();
            }
            if let Some(t) = st.toast_timer.take() {
                t.invalidate();
            }
            let sub = st.ui_sub;
            st.client.unsubscribe_ui(sub);
            st.client.shutdown();
        }
    });
}

fn verify_live_text_input_lifecycle(mtm: MainThreadMarker) {
    let win = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(320.0, 120.0)),
            NSWindowStyleMask::Titled,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    unsafe { win.setReleasedWhenClosed(false) };

    let submits = Rc::new(Cell::new(0usize));
    let submits_cb = Rc::clone(&submits);
    let buf = Rc::new(RefCell::new(String::new()));
    let buf_cb = Rc::clone(&buf);

    let action_sink: ActionSink = Rc::new(move |act| {
        if act == Action::SendSmsSubmit {
            submits_cb.set(submits_cb.get() + 1);
        }
    });
    let input_sink: InputSink = Rc::new(move |fid, val| {
        if fid == InputFieldId::SmsComposeText {
            *buf_cb.borrow_mut() = val;
        }
    });

    let mut ids = telrio_ui::reconcile::Ids::default();
    let tree0 = Node::col(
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
    let mut mounted = mount(tree0, &mut ids);
    let mut host = MacViewHost::new(mtm, action_sink, input_sink);
    let root = host.mount_view(&mounted);
    win.setContentView(Some(&root));

    let (tf, del) = host
        .nodes
        .values()
        .find_map(|n| match &n.part {
            Part::Input {
                field, delegate, ..
            } => Some((field.clone(), delegate.clone())),
            _ => None,
        })
        .expect("mounted NSTextField");

    // 1. Focus NSTextField so AppKit attaches its shared NSTextView field editor
    assert!(win.makeFirstResponder(Some(&tf)));
    let editor = tf.currentEditor().expect("active AppKit field editor");
    for step in ["t", "te", "tes", "test"] {
        let ns = NSString::from_str(step);
        tf.setStringValue(&ns);
        editor.setString(&ns);
        let notif = unsafe {
            NSNotification::notificationWithName_object(
                &NSString::from_str("NSControlTextDidChangeNotification"),
                Some(&tf),
            )
        };
        unsafe {
            let _: () = msg_send![&del, controlTextDidChange: &*notif];
        }
        assert!(sync_mounted_input(
            &mut mounted,
            InputFieldId::SmsComposeText,
            step
        ));
    }
    assert_eq!(buf.borrow().as_str(), "test");

    // 2. Focus loss / end-editing MUST NOT fire SendSmsSubmit
    assert!(win.makeFirstResponder(None));
    assert_eq!(
        submits.get(),
        0,
        "blurring NSTextField must never trigger SendSmsSubmit"
    );

    // 3. Re-focus and trigger explicit Return (`insertNewline:`), then reconcile cleared state
    assert!(win.makeFirstResponder(Some(&tf)));
    let editor_view: Retained<NSTextView> = tf
        .currentEditor()
        .expect("re-focused field editor")
        .downcast::<NSTextView>()
        .expect("field editor is NSTextView");
    let handled: Bool = unsafe {
        msg_send![
            &del,
            control: &*tf,
            textView: &*editor_view,
            doCommandBySelector: sel!(insertNewline:)
        ]
    };
    assert!(handled.as_bool());
    assert_eq!(submits.get(), 1);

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
    let patches = reconcile(&mut mounted, cleared, &mut ids);
    assert_eq!(patches.len(), 1);
    host.apply_patches(patches);
    assert_eq!(tf.stringValue().to_string(), "");
    assert_eq!(
        tf.currentEditor()
            .expect("field editor remains focused after Return")
            .string()
            .to_string(),
        ""
    );
    assert!(
        tf.usesSingleLineMode(),
        "single-line NSTextField must enable usesSingleLineMode to prevent vertical clipping"
    );
    win.orderOut(None);

    // 3b. Verify auto-growing multi-line SMS composer (`1..=5` lines + scroll cap + clear reset)
    {
        let ml_win = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(320.0, 180.0)),
                NSWindowStyleMask::Titled,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        unsafe { ml_win.setReleasedWhenClosed(false) };

        let ml_submits = Rc::new(Cell::new(0usize));
        let ml_submits_cb = Rc::clone(&ml_submits);
        let ml_buf = Rc::new(RefCell::new(String::new()));
        let ml_buf_cb = Rc::clone(&ml_buf);

        let mut ml_ids = telrio_ui::reconcile::Ids::default();
        let ml_tree0 = Node::col(
            4.0,
            CrossAlign::Fill,
            vec![Node::multiline_input(
                InputFieldId::SmsComposeText,
                "",
                "Message",
                Some(Action::SendSmsSubmit),
            )],
        );
        let mut ml_mounted = mount(ml_tree0, &mut ml_ids);
        let mut ml_host = MacViewHost::new(
            mtm,
            Rc::new(move |act| {
                if act == Action::SendSmsSubmit {
                    ml_submits_cb.set(ml_submits_cb.get() + 1);
                }
            }),
            Rc::new(move |fid, val| {
                if fid == InputFieldId::SmsComposeText {
                    *ml_buf_cb.borrow_mut() = val;
                }
            }),
        );
        let ml_root = ml_host.mount_view(&ml_mounted);
        ml_win.setContentView(Some(&ml_root));
        ml_root.layoutSubtreeIfNeeded();

        let (ml_tv, ml_hc, ml_del, ml_ph) = ml_host
            .nodes
            .values()
            .find_map(|n| match &n.part {
                Part::MultilineInput {
                    tv,
                    height_constraint,
                    delegate,
                    placeholder_lbl,
                    ..
                } => Some((
                    tv.clone(),
                    height_constraint.clone(),
                    delegate.clone(),
                    placeholder_lbl.clone(),
                )),
                _ => None,
            })
            .expect("mounted MultilineInput");

        assert!(
            (ml_hc.constant() - COMPOSER_MIN_HEIGHT).abs() < 0.5,
            "empty multiline composer must start at {COMPOSER_MIN_HEIGHT}pt, got {}",
            ml_hc.constant()
        );
        assert!(!ml_ph.isHidden());

        let four_lines = "第一行测试长文本内容\n第二行测试内容\n第三行测试内容\n第四行测试内容";
        ml_tv.setString(&NSString::from_str(four_lines));
        let notif = unsafe {
            NSNotification::notificationWithName_object(
                &NSString::from_str("NSTextDidChangeNotification"),
                Some(&ml_tv),
            )
        };
        unsafe {
            let _: () = msg_send![&ml_del, textDidChange: &*notif];
        }
        assert!(sync_mounted_input(
            &mut ml_mounted,
            InputFieldId::SmsComposeText,
            four_lines
        ));
        assert_eq!(ml_buf.borrow().as_str(), four_lines);
        assert!(ml_ph.isHidden());
        assert!(
            ml_hc.constant() >= 64.0 && ml_hc.constant() <= COMPOSER_MAX_HEIGHT,
            "4-line message must auto-grow composer height into [64, {COMPOSER_MAX_HEIGHT}], got {}",
            ml_hc.constant()
        );

        let twelve_lines = (1..=12)
            .map(|i| format!("第 {i} 行超长短信内容用于测试滚动上限"))
            .collect::<Vec<_>>()
            .join("\n");
        ml_tv.setString(&NSString::from_str(&twelve_lines));
        unsafe {
            let _: () = msg_send![&ml_del, textDidChange: &*notif];
        }
        assert!(sync_mounted_input(
            &mut ml_mounted,
            InputFieldId::SmsComposeText,
            &twelve_lines
        ));
        assert!(
            (ml_hc.constant() - COMPOSER_MAX_HEIGHT).abs() < 0.5,
            "12-line message must clamp at {COMPOSER_MAX_HEIGHT}pt, got {}",
            ml_hc.constant()
        );

        let ml_handled: Bool = unsafe {
            msg_send![
                &ml_del,
                textView: &*ml_tv,
                doCommandBySelector: sel!(insertNewline:)
            ]
        };
        assert!(ml_handled.as_bool());
        assert_eq!(ml_submits.get(), 1);

        let ml_cleared = Node::col(
            4.0,
            CrossAlign::Fill,
            vec![Node::multiline_input(
                InputFieldId::SmsComposeText,
                "",
                "Message",
                Some(Action::SendSmsSubmit),
            )],
        );
        let ml_patches = reconcile(&mut ml_mounted, ml_cleared, &mut ml_ids);
        ml_host.apply_patches(ml_patches);
        assert_eq!(ml_tv.string().to_string(), "");
        assert!(!ml_ph.isHidden());
        assert!(
            (ml_hc.constant() - COMPOSER_MIN_HEIGHT).abs() < 0.5,
            "cleared composer must snap back to {COMPOSER_MIN_HEIGHT}pt, got {}",
            ml_hc.constant()
        );
        ml_win.orderOut(None);
    }

    // 4. Verify 0.00pt geometry invariance when toggling list selection (`Subtle` <-> `SelectedCard`)
    let build_list = |sel_idx: usize| -> Node {
        let mut items = Vec::with_capacity(3);
        for i in 0..3 {
            items.push(
                Node::surface(
                    if i == sel_idx {
                        SurfaceKind::SelectedCard
                    } else {
                        SurfaceKind::Subtle
                    },
                    Axis::Vertical,
                    4.0,
                    CrossAlign::Fill,
                    Padding::xy(12.0, 9.0),
                    None,
                    vec![
                        Node::text(format!("Item {i}"), TextStyle::CardTitle, Tone::Default),
                        Node::text("Subtitle", TextStyle::Caption, Tone::Secondary),
                    ],
                )
                .expand_x()
                .with_key(format!("item-{i}")),
            );
        }
        items.push(Node::spacer());
        Node::card(8.0, Padding::all(12.0), items)
            .width(280.0)
            .expand_y()
    };

    let list_win = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(300.0, 400.0)),
            NSWindowStyleMask::Titled,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    unsafe { list_win.setReleasedWhenClosed(false) };
    let mut list_ids = telrio_ui::reconcile::Ids::default();
    let mut list_mounted = mount(build_list(0), &mut list_ids);
    let mut list_host = MacViewHost::new(mtm, Rc::new(|_| {}), Rc::new(|_, _| {}));
    let list_root = list_host.mount_view(&list_mounted);
    list_win.setContentView(Some(&list_root));
    list_root.layoutSubtreeIfNeeded();

    let snapshot_coords = |h: &MacViewHost| -> Vec<(u64, (i64, i64, i64, i64))> {
        let mut coords: Vec<(u64, (i64, i64, i64, i64))> = h
            .nodes
            .iter()
            .filter(|(_, n)| matches!(n.part, Part::Surface { .. } | Part::Text { .. }))
            .map(|(&id, n)| {
                let r = n.outer.convertRect_toView(n.outer.bounds(), None);
                (
                    id,
                    (
                        (r.origin.x * 100.0).round() as i64,
                        (r.origin.y * 100.0).round() as i64,
                        (r.size.width * 100.0).round() as i64,
                        (r.size.height * 100.0).round() as i64,
                    ),
                )
            })
            .collect();
        coords.sort_by_key(|x| x.0);
        coords
    };

    let coords_before = snapshot_coords(&list_host);
    let sel_patches = reconcile(&mut list_mounted, build_list(1), &mut list_ids);
    list_host.apply_patches(sel_patches);
    list_root.layoutSubtreeIfNeeded();
    let coords_after = snapshot_coords(&list_host);
    assert_eq!(
        coords_before, coords_after,
        "list item selection shifted subview coordinates (jitter)"
    );
    list_win.orderOut(None);

    // 5. Verify right-hand Phone stage panel keeps identical full-pane dimensions before and after dialing
    {
        use telrio_core::state::{CallPath, ClientCallView, UiSnapshot};
        use telrio_proto::{CallDirection, CallPhase, SampleRate};
        use telrio_ui::model::DesktopUiModel;

        let mut snap = UiSnapshot {
            connection: ConnectionState::Connected { demo_mode: true },
            ..UiSnapshot::default()
        };
        let mut model = DesktopUiModel::default();
        model.tab = NavTab::Phone;
        model.dial_input = "121".into();

        let phone_win = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(720.0, 660.0)),
                NSWindowStyleMask::Titled,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        unsafe { phone_win.setReleasedWhenClosed(false) };

        let mut phone_ids = telrio_ui::reconcile::Ids::default();
        let mut phone_mounted = mount(model.window_scaffold(&snap).detail, &mut phone_ids);
        let mut phone_host = MacViewHost::new(mtm, Rc::new(|_| {}), Rc::new(|_, _| {}));
        let phone_root = phone_host.mount_view(&phone_mounted);
        phone_win.setContentView(Some(&phone_root));
        phone_root.layoutSubtreeIfNeeded();
        let snapshot_dial_keys = |h: &MacViewHost| -> Vec<(i64, i64, i64, i64)> {
            let mut keys: Vec<(i64, i64, i64, i64)> = h
                .nodes
                .values()
                .filter(|n| {
                    matches!(n.part, Part::Surface { .. })
                        && !std::ptr::eq(Retained::as_ptr(&n.outer), Retained::as_ptr(&phone_root))
                })
                .map(|n| {
                    let r = n.outer.convertRect_toView(n.outer.bounds(), Some(&phone_root));
                    (
                        (r.origin.x * 10.0).round() as i64,
                        (r.origin.y * 10.0).round() as i64,
                        (r.size.width * 10.0).round() as i64,
                        (r.size.height * 10.0).round() as i64,
                    )
                })
                .collect();
            keys.sort();
            keys
        };

        let idle_bounds = phone_root.bounds();
        let idle_keys = snapshot_dial_keys(&phone_host);
        assert_eq!(idle_keys.len(), 12, "expected 12 persistent dialer keys");

        let mut call = ClientCallView {
            view_id: 1,
            device_id: "uk-node".into(),
            call_id: "pending-dial-1".into(),
            line_iccid: "894410".into(),
            line_number: "+447700900051".into(),
            line_label: "SIM 1".into(),
            peer_number: "121".into(),
            direction: CallDirection::Outbound,
            phase: CallPhase::Dialing,
            sample_rate: SampleRate::Hz16000,
            voice: None,
            started_unix_sec: 1_796_800_000,
            muted: false,
            speakerphone: false,
            claimed_by_other: None,
            unclaimed_active: false,
            path: None,
        };
        snap.active_call = Some(call.clone());
        snap.live_calls = Arc::from([call.clone()]);

        let patches = reconcile(
            &mut phone_mounted,
            model.window_scaffold(&snap).detail,
            &mut phone_ids,
        );
        phone_host.apply_patches(patches);
        phone_root.layoutSubtreeIfNeeded();
        let dialing_bounds = phone_root.bounds();
        let dialing_keys = snapshot_dial_keys(&phone_host);

        assert_eq!(
            idle_keys, dialing_keys,
            "Phone keypad shifted position between pre-dial and dialing states!"
        );

        call.phase = CallPhase::Active;
        call.path = Some(CallPath::Direct { rtt_ms: 12 });
        snap.active_call = Some(call.clone());
        snap.live_calls = Arc::from([call]);
        let active_patches = reconcile(
            &mut phone_mounted,
            model.window_scaffold(&snap).detail,
            &mut phone_ids,
        );
        phone_host.apply_patches(active_patches);
        phone_root.layoutSubtreeIfNeeded();
        let incall_bounds = phone_root.bounds();
        let active_keys = snapshot_dial_keys(&phone_host);

        assert_eq!(
            idle_keys, active_keys,
            "Phone keypad shifted position between pre-dial and active connected call!"
        );

        assert_eq!(
            (
                (idle_bounds.size.width * 10.0).round() as i64,
                (idle_bounds.size.height * 10.0).round() as i64,
            ),
            (
                (dialing_bounds.size.width * 10.0).round() as i64,
                (dialing_bounds.size.height * 10.0).round() as i64,
            ),
        );

        assert_eq!(
            (
                (idle_bounds.size.width * 10.0).round() as i64,
                (idle_bounds.size.height * 10.0).round() as i64,
            ),
            (
                (incall_bounds.size.width * 10.0).round() as i64,
                (incall_bounds.size.height * 10.0).round() as i64,
            ),
            "in-call stage shrank or jumped relative to dialer panel: idle={:?} incall={:?}",
            idle_bounds.size,
            incall_bounds.size
        );
        phone_win.orderOut(None);
    }

    // 6. Verify `Messages` bottom composer symmetric 10pt top/bottom padding (1-line & 4-line)
    //    AND native `imageHugsTitle` disabled `[ ✈️ Send ]` icon+label pixel luminance parity
    {
        use telrio_core::state::UiSnapshot;
        use telrio_ui::model::DesktopUiModel;

        let snap = UiSnapshot {
            connection: ConnectionState::Connected { demo_mode: true },
            ..UiSnapshot::default()
        };
        let mut model = DesktopUiModel::default();
        model.tab = NavTab::Messages;

        let msg_win = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(720.0, 660.0)),
                NSWindowStyleMask::Titled,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        unsafe { msg_win.setReleasedWhenClosed(false) };
        if let Some(aqua) = NSAppearance::appearanceNamed(unsafe { NSAppearanceNameAqua }) {
            msg_win.setAppearance(Some(&aqua));
        }

        let mut msg_ids = telrio_ui::reconcile::Ids::default();
        let msg_mounted = mount(model.window_scaffold(&snap).detail, &mut msg_ids);
        let mut msg_host = MacViewHost::new(mtm, Rc::new(|_| {}), Rc::new(|_, _| {}));
        let msg_root = msg_host.mount_view(&msg_mounted);
        let msg_cv = msg_win.contentView().expect("msg_win default contentView");
        pin_edges(&msg_root, &msg_cv, Padding::ZERO);
        msg_cv.layoutSubtreeIfNeeded();

        let (comp_box, comp_tv, comp_del) = msg_host
            .nodes
            .values()
            .find_map(|n| match &n.part {
                Part::MultilineInput {
                    wrapper,
                    tv,
                    delegate,
                    ..
                } => Some((wrapper.clone(), tv.clone(), delegate.clone())),
                _ => None,
            })
            .expect("mounted chat-composer MultilineInput");

        let send_btn = msg_host
            .nodes
            .values()
            .find_map(|n| match &n.part {
                Part::Button { btn, .. } if btn.title().to_string() == t().send => {
                    Some(btn.clone())
                }
                _ => None,
            })
            .expect("mounted disabled Send NSButton");
        assert!(
            send_btn.imageHugsTitle(),
            "bordered icon+title NSButton must enable native imageHugsTitle"
        );

        let div_views: Vec<Retained<NSView>> = msg_host
            .nodes
            .values()
            .filter(|n| matches!(n.part, Part::Divider { .. }))
            .map(|n| n.outer.clone())
            .collect();
        assert!(!div_views.is_empty(), "expected chat-bot-div divider");

        let content_ref = msg_host
            .nodes
            .values()
            .find_map(|n| match &n.part {
                Part::Surface { box_view, .. }
                    if std::ptr::eq(
                        Retained::as_ptr(&n.outer),
                        Retained::as_ptr(&msg_root),
                    ) =>
                {
                    box_view.contentView()
                }
                _ => None,
            })
            .unwrap_or_else(|| msg_root.clone());

        let measure_gaps = || -> (f64, f64, f64, f64) {
            msg_root.layoutSubtreeIfNeeded();
            let root_b = content_ref.bounds();
            let box_r = comp_box.convertRect_toView(comp_box.bounds(), Some(&content_ref));
            let btn_r = send_btn.convertRect_toView(send_btn.bounds(), Some(&content_ref));
            let flipped = content_ref.isFlipped();
            let (bottom_gap, btn_bottom_gap, top_gap) = if flipped {
                let bg =
                    (root_b.origin.y + root_b.size.height) - (box_r.origin.y + box_r.size.height);
                let bbg =
                    (root_b.origin.y + root_b.size.height) - (btn_r.origin.y + btn_r.size.height);
                let tg = div_views
                    .iter()
                    .map(|d| {
                        let dr = d.convertRect_toView(d.bounds(), Some(&content_ref));
                        box_r.origin.y - (dr.origin.y + dr.size.height)
                    })
                    .filter(|&g| g >= -1.0)
                    .fold(f64::INFINITY, f64::min);
                (bg, bbg, tg)
            } else {
                let bg = box_r.origin.y - root_b.origin.y;
                let bbg = btn_r.origin.y - root_b.origin.y;
                let tg = div_views
                    .iter()
                    .map(|d| {
                        let dr = d.convertRect_toView(d.bounds(), Some(&content_ref));
                        dr.origin.y - (box_r.origin.y + box_r.size.height)
                    })
                    .filter(|&g| g >= -1.0)
                    .fold(f64::INFINITY, f64::min);
                (bg, bbg, tg)
            };
            (top_gap, bottom_gap, btn_bottom_gap, box_r.size.height)
        };

        let (top_1, bot_1, btn_bot_1, h_1) = measure_gaps();
        assert!(
            (top_1 - 10.0).abs() <= 1.0 && (bot_1 - 10.0).abs() <= 1.0,
            "1-line composer must have symmetric 10pt top/bottom padding, got top={top_1:.2} bottom={bot_1:.2} (h={h_1:.2})"
        );
        assert!(
            (top_1 - bot_1).abs() <= 0.5,
            "composer vertical padding asymmetry: top={top_1:.2} bottom={bot_1:.2}"
        );
        assert!(
            btn_bot_1 >= 8.0,
            "send button hugged card bottom border: btn_bottom_gap={btn_bot_1:.2}"
        );

        comp_tv.setString(&NSString::from_str("第一行\n第二行\n第三行\n第四行"));
        let notif = unsafe {
            NSNotification::notificationWithName_object(
                &NSString::from_str("NSTextDidChangeNotification"),
                Some(&comp_tv),
            )
        };
        unsafe {
            let _: () = msg_send![&comp_del, textDidChange: &*notif];
        }
        let (top_4, bot_4, btn_bot_4, h_4) = measure_gaps();
        assert!(
            h_4 >= 60.0 && h_4 >= h_1 + 24.0,
            "4-line composer did not grow in Messages detail card: h={h_4:.2}, one-line h={h_1:.2}"
        );
        assert!(
            (top_4 - 10.0).abs() <= 1.0 && (bot_4 - 10.0).abs() <= 1.0,
            "4-line composer lost symmetric 10pt top/bottom padding: top={top_4:.2} bottom={bot_4:.2}"
        );
        assert!(
            (btn_bot_4 - btn_bot_1).abs() <= 0.5,
            "send button failed to stay bottom-aligned when composer grew to 4 lines: 1-line={btn_bot_1:.2}, 4-line={btn_bot_4:.2}"
        );

        assert!(!send_btn.isEnabled());
        let btn_in_root = send_btn.convertRect_toView(send_btn.bounds(), Some(&msg_root));
        let rep = msg_root
            .bitmapImageRepForCachingDisplayInRect(btn_in_root)
            .expect("msg_root button region bitmapImageRep");
        msg_root.cacheDisplayInRect_toBitmapImageRep(btn_in_root, &rep);
        let pw = rep.pixelsWide();
        let ph = rep.pixelsHigh();
        let srgb_space = NSColorSpace::sRGBColorSpace();
        let mut min_lum_icon = 1.0_f64;
        let mut min_lum_text = 1.0_f64;
        let split_x = (pw * 45) / 100;
        for y in 4..(ph - 4).max(5) {
            for x in 8..(pw - 8).max(9) {
                if let Some(c) = rep.colorAtX_y(x, y) {
                    if let Some(sc) = c.colorUsingColorSpace(&srgb_space) {
                        let a = sc.alphaComponent();
                        let r = sc.redComponent() * a + (1.0 - a);
                        let g = sc.greenComponent() * a + (1.0 - a);
                        let b = sc.blueComponent() * a + (1.0 - a);
                        let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
                        if x < split_x {
                            min_lum_icon = min_lum_icon.min(lum);
                        } else {
                            min_lum_text = min_lum_text.min(lum);
                        }
                    }
                }
            }
        }
        assert!(
            min_lum_icon > 0.50 && min_lum_icon < 0.82,
            "disabled button icon rendered untinted black or washed-out: min_lum_icon={min_lum_icon:.3}, min_lum_text={min_lum_text:.3}"
        );
        assert!(
            (min_lum_icon - min_lum_text).abs() < 0.12,
            "disabled button icon luminance diverged from disabled label luminance: icon={min_lum_icon:.3}, text={min_lum_text:.3}"
        );

        // Verify wide full-width button (`Delete selected (0)`) centers `[icon + label]` natively via `imageHugsTitle`
        let wide_tree = Node::col(
            0.0,
            CrossAlign::Fill,
            vec![Node::button(
                t().delete_selected(0),
                Some(Icon::Trash),
                ButtonStyle::Danger,
                Action::DismissToast,
            )
            .enabled(false)
            .expand_x()],
        )
        .width(280.0);
        let mut wide_ids = telrio_ui::reconcile::Ids::default();
        let wide_mounted = mount(wide_tree, &mut wide_ids);
        let mut wide_host = MacViewHost::new(mtm, Rc::new(|_| {}), Rc::new(|_, _| {}));
        let wide_root = wide_host.mount_view(&wide_mounted);
        msg_win.setContentView(Some(&wide_root));
        wide_root.layoutSubtreeIfNeeded();
        let wide_btn = wide_host
            .nodes
            .values()
            .find_map(|n| match &n.part {
                Part::Button { btn, .. } => Some(btn.clone()),
                _ => None,
            })
            .expect("wide button");
        assert!(wide_btn.imageHugsTitle());

        msg_win.orderOut(None);
    }
}
