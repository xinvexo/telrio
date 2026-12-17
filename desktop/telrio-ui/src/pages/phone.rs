//! Phone page: virtualized recent calls list + unified persistent 4-zone Phone Stage.
//!
//! Design invariant: Pre-dial (`Idle`), outgoing dialing/ringing, inbound ringing, and connected
//! (`Active`) share ONE continuous spatial skeleton (`line bar` + `hero number & status` +
//! `persistent 3x4 keypad` + `action bar`) inside `"phone-stage-card"`, so dialing or hanging up
//! transitions in place with 0pt layout jump.

use telrio_core::{t, CallKind, CallPath, ConnectionState, SmsThreadKey, UiSnapshot};
use telrio_proto::{CallDirection, CallPhase, SampleRate};

use crate::helpers::{
    build_line_picker_options, format_compact_line_pill, format_timestamp_at, now_unix_sec,
    GlobalLineItem,
};
use crate::model::DesktopUiModel;
use crate::node::{
    Action, Axis, ButtonStyle, ContextMenuItem, CrossAlign, Icon, InputFieldId, MasterPaneSpec,
    Node, Padding, SelectionScope, SurfaceKind, TextStyle, Tone, VirtualRow,
};
use crate::scaffold::{build_selectable_header, build_selection_bottom_bar};

const DIAL_STAGE_WIDTH: f64 = 360.0;
const KEY_HEIGHT: f64 = 64.0;
const KEY_COL_GAP: f64 = 15.0;
const KEY_ROW_GAP: f64 = 12.0;

pub fn render(
    model: &DesktopUiModel,
    snap: &UiSnapshot,
    all_lines: &[GlobalLineItem],
    sel_idx: Option<usize>,
) -> (MasterPaneSpec, Node) {
    let master = build_recents_master(model, snap);
    // A call there is takes the place of a number's page, as it does of the keypad.
    let detail = match &model.call_detail {
        Some(key) if snap.local_stage_call().is_none() => render_call_detail(key, snap),
        _ => render_stage(model, snap, all_lines, sel_idx),
    };
    (master, detail)
}

fn call_kind_icon(kind: CallKind) -> (Icon, Tone) {
    match kind {
        CallKind::Missed => (Icon::CallMissed, Tone::Danger),
        CallKind::Inbound => (Icon::CallIn, Tone::Success),
        CallKind::Outbound => (Icon::CallOut, Tone::Accent),
    }
}

fn build_recents_master(model: &DesktopUiModel, snap: &UiSnapshot) -> MasterPaneSpec {
    let t = t();
    let selecting = model.call_sel.is_active();
    let now_sec = now_unix_sec();
    let groups = model.recents(snap);
    let shown_detail = (model.call_detail.as_ref()).filter(|_| !selecting && snap.local_stage_call().is_none());
    let mut rows = Vec::with_capacity(groups.len());
    let mut shown_seqs = Vec::new();

    for group in groups {
        let seqs: Vec<u64> = group.calls.iter().map(|call| call.seq).collect();
        shown_seqs.extend_from_slice(&seqs);
        let (Some(newest), Some(oldest)) = (group.calls.first(), seqs.last()) else {
            continue;
        };
        let key = SmsThreadKey {
            line_iccid: group.line_key.clone(),
            peer_number: group.peer_number.clone(),
        };
        let is_checked = seqs.iter().all(|seq| model.call_sel.contains(seq));
        let redial_action = Action::DialPeer {
            line_iccid: group.line_key.clone(),
            peer: group.peer_number.clone(),
        };
        let on_click = if selecting {
            Action::ToggleCallsSelected(seqs.clone())
        } else {
            redial_action.clone()
        };

        // Known by its oldest call: a call that joins the row leaves it the row it was.
        let mut vr = VirtualRow::new(format!("rec-{oldest}"), &group.peer_number, on_click);
        vr.selected = if selecting { is_checked } else { shown_detail == Some(&key) };
        vr.checked = selecting.then_some(is_checked);
        vr.title_tone = if newest.kind == CallKind::Missed {
            Tone::Danger
        } else {
            Tone::Default
        };
        vr.trailing_top = format_timestamp_at(newest.timestamp_sec, now_sec);
        // Which way the newest calls went, then how many there are, then the card.
        vr.subtitle_icons = group.calls.iter().map(|call| call_kind_icon(call.kind)).take(VirtualRow::SUBTITLE_ICONS).collect();
        vr.subtitle = match seqs.len() {
            1 => group.line_label.clone(),
            n => format!("({n}) {}", group.line_label),
        };
        vr.on_accessory = (!selecting).then(|| Action::OpenCallDetail(key.clone()));
        vr.context_menu = vec![
            ContextMenuItem::normal(t.call_details, Action::OpenCallDetail(key.clone())),
            ContextMenuItem::normal(t.call_back, redial_action),
            ContextMenuItem::normal(t.send_message, Action::MessagePeer(key)),
            ContextMenuItem::normal(
                t.copy_number,
                Action::CopyText(group.peer_number.clone()),
            ),
            ContextMenuItem::normal(
                t.select_calls_ask,
                Action::EnterSelectionWithCalls(seqs.clone()),
            ),
            ContextMenuItem::destructive(t.delete_call_ask, Action::RequestDeleteCalls(seqs)),
        ];
        rows.push(vr);
    }

    let all_selected = model.call_sel.are_all_selected(&shown_seqs);
    let header = build_selectable_header(
        Node::text(t.recents, TextStyle::SectionHeading, Tone::Default),
        vec![Node::segmented(
            vec![
                (t.filter_all.into(), Action::SetRecentsFilterMissed(false)),
                (t.filter_missed.into(), Action::SetRecentsFilterMissed(true)),
            ],
            Some(if model.recents_missed_only { 1 } else { 0 }),
        )],
        SelectionScope::Calls,
        selecting,
        model.call_sel.len(),
        all_selected,
        !shown_seqs.is_empty(),
    );

    let bottom_bar = selecting
        .then(|| build_selection_bottom_bar(SelectionScope::Calls, model.call_sel.len()));

    MasterPaneSpec {
        header,
        search: None,
        rows,
        empty_icon: Icon::Recents,
        empty_title: if model.recents_missed_only { t.no_missed_calls } else { t.no_calls }.into(),
        empty_subtitle: None,
        bottom_bar,
    }
}

fn render_stage(
    model: &DesktopUiModel,
    snap: &UiSnapshot,
    all_lines: &[GlobalLineItem],
    sel_idx: Option<usize>,
) -> Node {
    let t = t();
    let cur_item = sel_idx.and_then(|i| all_lines.get(i));
    let active_call = snap.local_stage_call();
    let now_sec = now_unix_sec();

    let own_line_tag = |num: &str| -> Option<String> {
        all_lines
            .iter()
            .find(|it| !it.line.number.is_empty() && it.line.number == num)
            .map(|it| t.own_line(it.compact_pill()))
    };

    let mut stage_items: Vec<Node> = Vec::with_capacity(8);

    // Optional concurrent call-waiting / held-call cards when >= 2 live calls exist on this stage
    let secondary_calls: Vec<&telrio_core::ClientCallView> = match active_call {
        Some(call) => snap
            .live_calls
            .iter()
            .filter(|c| {
                c.is_local_stage() && !(c.device_id == call.device_id && c.call_id == call.call_id)
            })
            .collect(),
        None => Vec::new(),
    };

    if let Some(call) = active_call {
        for sec in &secondary_calls {
            stage_items.push(build_secondary_call_banner(call, sec, now_sec, &own_line_tag));
        }
    }

    stage_items.push(Node::spacer().with_key("stage-top-sp"));

    // Zone 1 (`36pt` fixed height): SIM line picker (idle) or locked call line + link quality pills
    let line_bar = match active_call {
        Some(call) => {
            let call_line_disp = all_lines
                .iter()
                .find(|it| it.matches_card(&call.line_iccid) || it.matches_card(&call.line_number))
                .map(|it| {
                    let mode_lbl = it.line.access.name();
                    format!("{} · {mode_lbl}", format_compact_line_pill(it))
                })
                .unwrap_or_else(|| call.line_label.clone());

            let mut pills = vec![
                Node::symbol(Icon::Sim, Tone::Accent, 13.5),
                Node::text(call_line_disp, TextStyle::BodyMedium, Tone::Secondary),
            ];
            if let Some(own_tag) = own_line_tag(&call.peer_number) {
                pills.push(Node::badge(own_tag, Tone::Secondary, None));
            }
            if !secondary_calls.is_empty() {
                pills.push(Node::badge(t.current_call, Tone::Accent, None));
            }
            if call.sample_rate == SampleRate::Hz16000 && call.phase == CallPhase::Active {
                pills.push(Node::badge("HD", Tone::Success, None));
            }
            // How the call's voice travels: straight to its node, or, while the link to the
            // hub is down and there is no direct path either, not at all for the moment.
            match call.path {
                Some(CallPath::Direct { rtt_ms }) if call.phase == CallPhase::Active => {
                    pills.push(Node::badge(format!("P2P {rtt_ms}ms"), Tone::Success, None));
                }
                Some(CallPath::Down) => pills.push(Node::badge(t.call_reconnecting, Tone::Warning, None)),
                _ => {}
            }
            Node::row(8.0, CrossAlign::Center, pills)
                .height(36.0)
                .with_key("stage-line-bar")
        }
        None if all_lines.len() > 1 => {
            let dial_label = cur_item
                .map(|it| {
                    let mode_lbl = it.line.access.name();
                    format!("{} · {mode_lbl} ▾", format_compact_line_pill(it))
                })
                .unwrap_or_else(|| format!("{} ▾", t.call_from));
            let dial_opts = build_line_picker_options(all_lines, cur_item, |iccid| {
                Action::SelectNodeLine { iccid }
            });
            Node::popover_picker(
                t.call_from,
                dial_label,
                Some(Icon::Sim),
                ButtonStyle::Secondary,
                dial_opts,
            )
            .height(36.0)
            .with_key("stage-line-bar")
        }
        None => {
            let badge = if let Some(it) = cur_item {
                Node::badge(
                    format!(
                        "{} · {}",
                        format_compact_line_pill(it),
                        it.line.access.name()
                    ),
                    Tone::Success,
                    Some(Icon::Sim),
                )
            } else {
                Node::badge(t.no_ready_line, Tone::Warning, None)
            };
            Node::row(6.0, CrossAlign::Center, vec![badge])
                .height(36.0)
                .with_key("stage-line-bar")
        }
    };
    stage_items.push(line_bar);

    // Zone 2 (`360 x 68 pt` fixed height): centered hero phone number + reserved call status sub-line
    let centered_stage_row = |height: f64, child: Node| {
        Node::row(
            0.0,
            CrossAlign::Center,
            vec![Node::spacer(), child, Node::spacer()],
        )
        .width(DIAL_STAGE_WIDTH)
        .height(height)
    };
    let display_block = match active_call {
        Some(call) => {
            let dur = now_sec.saturating_sub(call.started_unix_sec);
            let base_status = match (call.direction, call.phase) {
                (CallDirection::Inbound, CallPhase::Ringing) => t.call_incoming.to_string(),
                (CallDirection::Outbound, CallPhase::Ringing) => t.call_ringing.to_string(),
                (_, CallPhase::Dialing) => t.call_dialing.to_string(),
                (_, CallPhase::Active) => format!("{:02}:{:02}", dur / 60, dur % 60),
                (_, CallPhase::Ended) => t.call_ended.to_string(),
            };
            let status_line = if model.in_call_dtmf_digits.is_empty() {
                base_status
            } else {
                format!("{base_status}  ·  {}", model.in_call_dtmf_digits)
            };
            Node::col(
                2.0,
                CrossAlign::Center,
                vec![
                    centered_stage_row(
                        46.0,
                        Node::text(&call.peer_number, TextStyle::DialHero, Tone::Default)
                            .selectable(),
                    ),
                    centered_stage_row(
                        20.0,
                        Node::text(status_line, TextStyle::BodyMedium, Tone::Success),
                    ),
                ],
            )
            .width(DIAL_STAGE_WIDTH)
            .height(68.0)
            .with_key("stage-display")
        }
        None => {
            let dial_text_style = if model.dial_input.is_empty() {
                TextStyle::SectionHeading
            } else {
                TextStyle::DialHero
            };
            let (sub_txt, sub_tone) =
                if !matches!(snap.connection, ConnectionState::Connected { .. }) {
                    (t.not_connected, Tone::Warning)
                } else {
                    (" ", Tone::Tertiary)
                };
            Node::col(
                2.0,
                CrossAlign::Center,
                vec![
                    Node::input(
                        InputFieldId::DialNumber,
                        &model.dial_input,
                        t.dial_hint,
                        None,
                        false,
                        Some(Action::DialCurrentInput),
                    )
                    .text_style(dial_text_style)
                    .centered()
                    .borderless()
                    .width(DIAL_STAGE_WIDTH)
                    .height(46.0)
                    .with_key("dialer-input"),
                    centered_stage_row(20.0, Node::text(sub_txt, TextStyle::Caption, sub_tone)),
                ],
            )
            .width(DIAL_STAGE_WIDTH)
            .height(68.0)
            .with_key("stage-display")
        }
    };
    stage_items.push(display_block);

    // Zone 3 (`360 x 292 pt` persistent 3x4 keypad): dials in Idle, sends DTMF in Active, stays put!
    let keypad_enabled = match active_call {
        None => true,
        Some(c) => c.phase == CallPhase::Active && c.is_local_audio_owner(),
    };
    stage_items.push(build_keypad(keypad_enabled).with_key("stage-keypad"));

    // Zone 4 (`360 x 40 pt` fixed height): bottom call / in-call controls in the exact same slot
    let action_bar = match active_call {
        None => Node::row(
            KEY_COL_GAP,
            CrossAlign::Center,
            vec![
                Node::button("+", None, ButtonStyle::Secondary, Action::KeypadPress('+'))
                    .width(72.0)
                    .height(40.0),
                Node::button(
                    t.call,
                    Some(Icon::Call),
                    ButtonStyle::Success,
                    Action::DialCurrentInput,
                )
                .enabled(!model.dial_input.trim().is_empty())
                .expand_x()
                .height(40.0),
                Node::button(
                    "",
                    Some(Icon::Backspace),
                    ButtonStyle::Secondary,
                    Action::KeypadBackspace,
                )
                .enabled(!model.dial_input.is_empty())
                .width(72.0)
                .height(40.0),
            ],
        )
        .width(DIAL_STAGE_WIDTH)
        .height(40.0)
        .with_key("stage-actions"),
        Some(call)
            if call.direction == CallDirection::Inbound && call.phase == CallPhase::Ringing =>
        {
            Node::equal_row(
                KEY_COL_GAP,
                vec![
                    Node::button(
                        t.answer,
                        Some(Icon::Call),
                        ButtonStyle::Success,
                        Action::AnswerCall {
                            device_id: call.device_id.clone(),
                            call_id: call.call_id.clone(),
                        },
                    )
                    .height(40.0),
                    Node::button(
                        t.decline,
                        Some(Icon::Hangup),
                        ButtonStyle::Danger,
                        Action::HangupCall {
                            device_id: call.device_id.clone(),
                            call_id: call.call_id.clone(),
                        },
                    )
                    .height(40.0),
                ],
            )
            .width(DIAL_STAGE_WIDTH)
            .height(40.0)
            .with_key("stage-actions")
        }
        Some(call) => {
            let end_label = if call.phase == CallPhase::Active { t.hang_up } else { t.cancel_call };
            Node::equal_row(
                KEY_COL_GAP,
                vec![
                    Node::button(
                        if call.muted { t.muted } else { t.mute },
                        Some(if call.muted { Icon::MicOff } else { Icon::Mic }),
                        if call.muted {
                            ButtonStyle::Primary
                        } else {
                            ButtonStyle::Secondary
                        },
                        Action::ToggleMute,
                    )
                    .height(40.0),
                    Node::button(
                        end_label,
                        Some(Icon::Hangup),
                        ButtonStyle::Danger,
                        Action::HangupCall {
                            device_id: call.device_id.clone(),
                            call_id: call.call_id.clone(),
                        },
                    )
                    .height(40.0),
                ],
            )
            .width(DIAL_STAGE_WIDTH)
            .height(40.0)
            .with_key("stage-actions")
        }
    };
    stage_items.push(action_bar);
    stage_items.push(Node::spacer().with_key("stage-bot-sp"));

    Node::surface(
        SurfaceKind::Card,
        Axis::Vertical,
        14.0,
        CrossAlign::Center,
        Padding::all(24.0),
        None,
        stage_items,
    )
    .expand()
    .with_key("phone-stage-card")
}

/// Every call between a card and a number, with what can be done about the number.
fn render_call_detail(key: &SmsThreadKey, snap: &UiSnapshot) -> Node {
    let t = t();
    let now_sec = now_unix_sec();
    let line_label = snap.calls.between(&key.line_iccid, &key.peer_number).next().map_or("", |row| row.line_label.as_str());
    let calls = snap.calls.between(&key.line_iccid, &key.peer_number).flat_map(|row| &row.calls);

    let mut list_items = Vec::new();
    let mut seqs = Vec::new();
    for call in calls {
        seqs.push(call.seq);
        let (icon, tone) = call_kind_icon(call.kind);
        let status_tone = if call.kind == CallKind::Missed {
            Tone::Danger
        } else {
            Tone::Secondary
        };
        let row = Node::surface(
            SurfaceKind::Subtle,
            Axis::Horizontal,
            10.0,
            CrossAlign::Center,
            Padding::xy(14.0, 10.0),
            None,
            vec![
                Node::symbol(icon, tone, 13.0),
                Node::text(
                    format_timestamp_at(call.timestamp_sec, now_sec),
                    TextStyle::BodyMedium,
                    Tone::Default,
                )
                .expand_x(),
                Node::text(&call.status, TextStyle::Body, status_tone),
                Node::button(
                    "",
                    Some(Icon::Trash),
                    ButtonStyle::Ghost,
                    Action::RequestDeleteCalls(vec![call.seq]),
                ),
            ],
        )
        .expand_x()
        .context_menu(vec![ContextMenuItem::destructive(
            t.delete_call_ask,
            Action::RequestDeleteCalls(vec![call.seq]),
        )])
        .with_key(format!("call-detail-item-{}", call.seq));
        list_items.push(row);
    }

    let top_bar = Node::row(
        10.0,
        CrossAlign::Center,
        vec![
            Node::button(
                t.keypad,
                Some(Icon::ChevronLeft),
                ButtonStyle::Secondary,
                Action::CloseCallDetail,
            ),
            Node::text(t.call_details, TextStyle::SectionHeading, Tone::Default).expand_x(),
            Node::button(
                t.delete,
                Some(Icon::Trash),
                ButtonStyle::Danger,
                Action::RequestDeleteCalls(seqs),
            ),
        ],
    )
    .expand_x()
    .with_key("call-detail-top-bar");

    let mut hero_children = vec![Node::text(&key.peer_number, TextStyle::PageTitle, Tone::Default).selectable()];
    if !line_label.is_empty() {
        hero_children.push(Node::text(line_label, TextStyle::Body, Tone::Secondary));
    }
    hero_children.push(
        Node::equal_row(
            10.0,
            vec![
                Node::button(
                    t.send_message,
                    Some(Icon::Messages),
                    ButtonStyle::Secondary,
                    Action::MessagePeer(key.clone()),
                ),
                Node::button(
                    t.call,
                    Some(Icon::Call),
                    ButtonStyle::Primary,
                    Action::DialPeer {
                        line_iccid: key.line_iccid.clone(),
                        peer: key.peer_number.clone(),
                    },
                ),
            ],
        )
        .width(300.0),
    );
    let hero = Node::surface(
        SurfaceKind::Subtle,
        Axis::Vertical,
        8.0,
        CrossAlign::Center,
        Padding::xy(20.0, 16.0),
        None,
        hero_children,
    )
    .expand_x()
    .context_menu(vec![ContextMenuItem::normal(
        t.copy_number,
        Action::CopyText(key.peer_number.clone()),
    )])
    .with_key("call-detail-hero");
    list_items.insert(0, hero);

    Node::surface(
        SurfaceKind::Card,
        Axis::Vertical,
        12.0,
        CrossAlign::Fill,
        Padding::all(20.0),
        None,
        vec![
            top_bar,
            Node::scroll(8.0, Padding::ZERO, list_items).with_key("call-detail-scroll"),
        ],
    )
    .expand()
    .with_key("call-detail-card")
}

fn build_keypad(enabled: bool) -> Node {
    let keys: [[(&str, &str, char); 3]; 4] = [
        [("1", " ", '1'), ("2", "ABC", '2'), ("3", "DEF", '3')],
        [("4", "GHI", '4'), ("5", "JKL", '5'), ("6", "MNO", '6')],
        [("7", "PQRS", '7'), ("8", "TUV", '8'), ("9", "WXYZ", '9')],
        [("*", " ", '*'), ("0", "+", '0'), ("#", " ", '#')],
    ];
    let digit_tone = if enabled {
        Tone::Default
    } else {
        Tone::Tertiary
    };
    let sub_tone = if enabled {
        Tone::Secondary
    } else {
        Tone::Tertiary
    };
    let mut rows = Vec::with_capacity(4);
    for (r_idx, row_defs) in keys.into_iter().enumerate() {
        let mut cells = Vec::with_capacity(3);
        for (digit, sub, ch) in row_defs {
            cells.push(
                Node::surface(
                    SurfaceKind::DialKey,
                    Axis::Vertical,
                    1.0,
                    CrossAlign::Center,
                    Padding::ZERO,
                    enabled.then_some(Action::KeypadPress(ch)),
                    vec![
                        Node::spacer(),
                        Node::text(digit, TextStyle::DialKeyDigit, digit_tone),
                        Node::text(sub, TextStyle::Caption, sub_tone),
                        Node::spacer(),
                    ],
                )
                .height(KEY_HEIGHT)
                .expand_x()
                .with_key(format!("dial-key-{ch}")),
            );
        }
        rows.push(Node::equal_row(KEY_COL_GAP, cells).with_key(format!("dial-row-{r_idx}")));
    }
    Node::col(KEY_ROW_GAP, CrossAlign::Fill, rows).width(DIAL_STAGE_WIDTH)
}

fn build_secondary_call_banner(
    primary: &telrio_core::ClientCallView,
    sec: &telrio_core::ClientCallView,
    now_sec: u64,
    own_line_tag: &dyn Fn(&str) -> Option<String>,
) -> Node {
    let t = t();
    let sec_peer_disp = match own_line_tag(&sec.peer_number) {
        Some(tag) => format!("{} ({tag})", sec.peer_number),
        None => sec.peer_number.clone(),
    };
    if sec.direction == CallDirection::Inbound
        && sec.phase == CallPhase::Ringing
        && sec.claimed_by_other.is_none()
    {
        let is_cross_self_call =
            (!primary.line_number.is_empty() && sec.peer_number == primary.line_number)
                || (!sec.line_number.is_empty() && primary.peer_number == sec.line_number);

        let wait_btns = if is_cross_self_call {
            Node::equal_row(
                8.0,
                vec![
                    Node::button(
                        t.decline,
                        Some(Icon::Hangup),
                        ButtonStyle::Danger,
                        Action::HangupCall {
                            device_id: sec.device_id.clone(),
                            call_id: sec.call_id.clone(),
                        },
                    ),
                    Node::button(
                        t.answer,
                        Some(Icon::Call),
                        ButtonStyle::Success,
                        Action::AnswerCall {
                            device_id: sec.device_id.clone(),
                            call_id: sec.call_id.clone(),
                        },
                    ),
                ],
            )
        } else {
            Node::equal_row(
                6.0,
                vec![
                    Node::button(
                        t.decline,
                        None,
                        ButtonStyle::Danger,
                        Action::HangupCall {
                            device_id: sec.device_id.clone(),
                            call_id: sec.call_id.clone(),
                        },
                    ),
                    Node::button(
                        t.end_and_answer,
                        None,
                        ButtonStyle::Secondary,
                        Action::EndAndAnswerCall {
                            end_device_id: primary.device_id.clone(),
                            end_call_id: primary.call_id.clone(),
                            answer_device_id: sec.device_id.clone(),
                            answer_call_id: sec.call_id.clone(),
                        },
                    ),
                    Node::button(
                        t.hold_and_answer,
                        None,
                        ButtonStyle::Success,
                        Action::AnswerCall {
                            device_id: sec.device_id.clone(),
                            call_id: sec.call_id.clone(),
                        },
                    ),
                ],
            )
        };
        Node::surface(
            SurfaceKind::SelectedCard,
            Axis::Vertical,
            6.0,
            CrossAlign::Fill,
            Padding::xy(14.0, 9.0),
            None,
            vec![
                Node::row(
                    6.0,
                    CrossAlign::Center,
                    vec![
                        Node::badge(&sec.line_label, Tone::Accent, None),
                        Node::text(
                            if is_cross_self_call { t.call_between_own_lines } else { t.call_waiting },
                            TextStyle::Caption,
                            Tone::Secondary,
                        ),
                    ],
                )
                .expand_x(),
                Node::text(sec_peer_disp, TextStyle::BodyMedium, Tone::Default)
                    .selectable()
                    .expand_x(),
                wait_btns,
            ],
        )
        .width(DIAL_STAGE_WIDTH)
        .with_key(format!("sec-ring-{}", sec.call_id))
    } else {
        let sec_dur = now_sec.saturating_sub(sec.started_unix_sec);
        let sec_state = match (sec.direction, sec.phase) {
            (_, CallPhase::Active) => {
                t.on_hold_for(format_args!("{:02}:{:02}", sec_dur / 60, sec_dur % 60))
            }
            (CallDirection::Outbound, CallPhase::Ringing) => t.on_hold_ringing.into(),
            (CallDirection::Inbound, CallPhase::Ringing) => t.on_hold_incoming.into(),
            _ => t.on_hold.into(),
        };
        Node::surface(
            SurfaceKind::Subtle,
            Axis::Vertical,
            6.0,
            CrossAlign::Fill,
            Padding::xy(14.0, 8.0),
            None,
            vec![
                Node::row(
                    6.0,
                    CrossAlign::Center,
                    vec![
                        Node::badge(&sec.line_label, Tone::Secondary, None),
                        Node::text(sec_peer_disp, TextStyle::BodyMedium, Tone::Default)
                            .expand_x(),
                    ],
                )
                .expand_x(),
                Node::row(
                    6.0,
                    CrossAlign::Center,
                    vec![
                        Node::text(sec_state, TextStyle::Caption, Tone::Warning).expand_x(),
                        Node::button(
                            t.switch_to,
                            None,
                            ButtonStyle::Secondary,
                            Action::FocusCall {
                                device_id: sec.device_id.clone(),
                                call_id: sec.call_id.clone(),
                            },
                        ),
                        Node::button(
                            t.hang_up,
                            None,
                            ButtonStyle::Danger,
                            Action::HangupCall {
                                device_id: sec.device_id.clone(),
                                call_id: sec.call_id.clone(),
                            },
                        ),
                    ],
                )
                .expand_x(),
            ],
        )
        .width(DIAL_STAGE_WIDTH)
        .with_key(format!("sec-held-{}", sec.call_id))
    }
}
