//! Messages page: virtualized conversation list + chat timeline with OTP card, native
//! right-click context menus, and unified multi-select header/bottom bar.

use telrio_core::{flatten_single_line, search_sms_history, t, SmsThreadKey, UiSnapshot};
use telrio_proto::SmsDirection;

use crate::helpers::{
    build_line_picker_options, format_compact_line_pill, format_record_line_tag,
    format_timestamp_at, now_unix_sec, sanitize_phone_recipient, GlobalLineItem,
};
use crate::model::DesktopUiModel;
use crate::node::{
    Action, Axis, ButtonStyle, ContextMenuItem, CrossAlign, Icon, InputFieldId, MasterPaneSpec,
    Node, Padding, SelectionScope, SurfaceKind, TextStyle, Tone, VirtualRow,
};
use crate::scaffold::{build_selectable_header, build_selection_bottom_bar};

pub fn render(
    model: &DesktopUiModel,
    snap: &UiSnapshot,
    all_lines: &[GlobalLineItem],
    dial_idx: Option<usize>,
) -> (MasterPaneSpec, Node) {
    let t = t();
    let q = model.search_input.trim();
    let is_searching = !q.is_empty();
    let selecting_threads = !is_searching && model.thread_sel.is_active();
    let now_sec = now_unix_sec();

    let format_line_pill = |device_id: &str, line_iccid: &str, line_label: &str, line_number: &str| -> String {
        format_record_line_tag(snap, device_id, line_iccid, line_label, line_number)
    };

    let mut rows = Vec::new();
    let mut visible_keys = Vec::new();

    if is_searching {
        let hits = search_sms_history(&snap.threads, &snap.sms_records, q, 200);
        rows.reserve(hits.len());
        for hit in hits {
            let peer = hit.thread_key.peer_number.clone();
            let iccid = hit.thread_key.line_iccid.clone();
            let line_pill = format_line_pill("", &iccid, &hit.line_label, &hit.line_number);
            let is_selected = !model.composing_new_sms
                && model.selected_thread.as_ref() == Some(&hit.thread_key)
                && model.focused_sms_seq == hit.matched_seq;

            let row_key = match hit.matched_seq {
                Some(seq) => format!("hit-msg-{seq}"),
                None => format!("hit-th-{iccid}-{peer}"),
            };
            let mut vr = VirtualRow::new(
                row_key,
                &peer,
                Action::SelectSmsSearchHit {
                    thread: hit.thread_key.clone(),
                    matched_seq: hit.matched_seq,
                },
            );
            vr.selected = is_selected;
            if hit.matched_seq.is_none() && hit.unread_count > 0 {
                vr.trailing_badge = Some((hit.unread_count.to_string(), Tone::Accent));
            }
            vr.trailing_top = format_timestamp_at(hit.timestamp_sec, now_sec);
            vr.subtitle = flatten_single_line(&hit.snippet);
            if !line_pill.is_empty() {
                vr.footnote = Some((line_pill, Tone::Tertiary));
            }

            let mut menu = vec![
                ContextMenuItem::normal(
                    t.call,
                    Action::DialPeer {
                        line_iccid: iccid,
                        peer: peer.clone(),
                    },
                ),
                ContextMenuItem::normal(t.copy_number, Action::CopyText(peer)),
            ];
            if let Some(seq) = hit.matched_seq {
                let full_text = snap
                    .sms_records
                    .binary_search_by_key(&seq, |r| r.seq)
                    .ok()
                    .map(|idx| snap.sms_records[idx].text.clone())
                    .unwrap_or_else(|| hit.snippet.clone());
                menu.push(ContextMenuItem::normal(t.copy_message, Action::CopyText(full_text)));
                menu.push(ContextMenuItem::destructive(
                    t.delete_message_ask,
                    Action::RequestDeleteSms(vec![seq]),
                ));
            } else {
                menu.push(ContextMenuItem::destructive(
                    t.delete_thread_ask,
                    Action::RequestDeleteThreads(vec![hit.thread_key]),
                ));
            }
            vr.context_menu = menu;
            rows.push(vr);
        }
    } else {
        let visible_threads = snap.visible_threads();
        rows.reserve(visible_threads.len());
        visible_keys.reserve(visible_threads.len());
        for th in visible_threads.iter() {
            let th_key = SmsThreadKey {
                line_iccid: th.line_iccid.clone(),
                peer_number: th.peer_number.clone(),
            };
            visible_keys.push(th_key.clone());

            let is_checked = model.thread_sel.contains(&th_key);
            let is_selected = if selecting_threads {
                is_checked
            } else {
                !model.composing_new_sms && model.selected_thread.as_ref() == Some(&th_key)
            };

            let line_pill = format_line_pill("", &th.line_iccid, &th.line_label, &th.line_number);
            let preview = snap
                .pending_sms
                .iter()
                .rev()
                .find(|p| p.matches_thread(&th_key))
                .map(|p| t.sending_text(flatten_single_line(&p.text)))
                .unwrap_or_else(|| flatten_single_line(&th.last_text));

            let on_click = if selecting_threads {
                Action::ToggleThreadSelected(th_key.clone())
            } else {
                Action::SelectThread(th_key.clone())
            };

            let mut vr = VirtualRow::new(
                format!("thread-{}-{}", th.line_iccid, th.peer_number),
                &th.peer_number,
                on_click,
            );
            vr.selected = is_selected;
            vr.checked = selecting_threads.then_some(is_checked);
            if !selecting_threads && th.unread_count > 0 {
                vr.trailing_badge = Some((th.unread_count.to_string(), Tone::Accent));
            }
            vr.trailing_top = format_timestamp_at(th.last_timestamp_sec, now_sec);
            vr.subtitle = preview;
            if !line_pill.is_empty() {
                vr.footnote = Some((line_pill, Tone::Tertiary));
            }
            vr.context_menu = vec![
                ContextMenuItem::normal(
                    t.call,
                    Action::DialPeer {
                        line_iccid: th.line_iccid.clone(),
                        peer: th.peer_number.clone(),
                    },
                ),
                ContextMenuItem::normal(t.copy_number, Action::CopyText(th.peer_number.clone())),
                ContextMenuItem::normal(
                    t.select_threads_ask,
                    Action::EnterSelectionWithThread(th_key.clone()),
                ),
                ContextMenuItem::destructive(
                    t.delete_thread_ask,
                    Action::RequestDeleteThreads(vec![th_key]),
                ),
            ];
            rows.push(vr);
        }
    }

    let all_threads_selected = model.thread_sel.are_all_selected(&visible_keys);
    let master_header = build_selectable_header(
        Node::text(t.tab_messages, TextStyle::SectionHeading, Tone::Default),
        vec![Node::button(
            t.new_message,
            Some(Icon::Compose),
            ButtonStyle::Secondary,
            Action::StartNewSms,
        )],
        SelectionScope::Threads,
        selecting_threads,
        model.thread_sel.len(),
        all_threads_selected,
        !snap.threads.is_empty() && !is_searching,
    );

    let search = Some(Node::input(
        InputFieldId::SearchFilter,
        &model.search_input,
        t.search,
        Some(Icon::Search),
        false,
        None,
    ));

    let bottom_bar = selecting_threads
        .then(|| build_selection_bottom_bar(SelectionScope::Threads, model.thread_sel.len()));

    let master = MasterPaneSpec {
        header: master_header,
        search,
        rows,
        empty_icon: if is_searching {
            Icon::Search
        } else {
            Icon::Messages
        },
        empty_title: if is_searching { t.no_results } else { t.no_messages }.into(),
        empty_subtitle: (!is_searching).then(|| t.no_messages_about.into()),
        bottom_bar,
    };

    let detail = render_detail(model, snap, all_lines, dial_idx);
    (master, detail)
}

fn render_detail(
    model: &DesktopUiModel,
    snap: &UiSnapshot,
    all_lines: &[GlobalLineItem],
    dial_idx: Option<usize>,
) -> Node {
    let t = t();
    let show_new_compose =
        model.composing_new_sms || (model.selected_thread.is_none() && snap.threads.is_empty());
    let cur_send_item = model.resolve_sms_line(snap, all_lines, dial_idx);
    let offline_card_label = if !show_new_compose && cur_send_item.is_none() {
        model
            .selected_thread
            .as_ref()
            .and_then(|sel| {
                snap.threads
                    .iter()
                    .find(|th| th.line_iccid == sel.line_iccid && th.peer_number == sel.peer_number)
            })
            .map(|th| format_record_line_tag(snap, "", &th.line_iccid, &th.line_label, &th.line_number))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let cur_send_label = cur_send_item.map(format_compact_line_pill).unwrap_or_else(|| {
        if offline_card_label.is_empty() {
            t.no_ready_line.into()
        } else {
            format!("{offline_card_label} · {}", t.offline)
        }
    });

    let build_send_line_control = || -> Node {
        if all_lines.len() > 1 || (cur_send_item.is_none() && !all_lines.is_empty()) {
            let sms_picker_opts =
                build_line_picker_options(all_lines, cur_send_item, |iccid| {
                    Action::SelectSmsSendLine { iccid }
                });
            Node::popover_picker(
                t.send_from,
                format!("{cur_send_label} ▾"),
                Some(Icon::Sim),
                ButtonStyle::Secondary,
                sms_picker_opts,
            )
            .with_key("chat-line-popover")
        } else if cur_send_item.is_some() {
            Node::badge(&cur_send_label, Tone::Secondary, Some(Icon::Sim))
                .with_key("chat-line-single")
        } else {
            Node::badge(&cur_send_label, Tone::Warning, None).with_key("chat-line-empty")
        }
    };
    let mut right_items = Vec::new();
    let selecting_sms = !show_new_compose && model.sms_sel.is_active();

    if show_new_compose {
        right_items.push(
            Node::row(
                10.0,
                CrossAlign::Center,
                vec![
                    Node::text(t.to_label, TextStyle::BodyMedium, Tone::Secondary),
                    Node::input(
                        InputFieldId::SmsRecipient,
                        &model.sms_recipient_input,
                        t.recipient_example,
                        None,
                        false,
                        Some(Action::SendSmsSubmit),
                    ),
                ],
            )
            .padded(Padding::xy(16.0, 10.0))
            .expand_x()
            .with_key("compose-to-row"),
        );
        right_items.push(Node::divider().with_key("compose-to-div"));
        right_items.push(
            Node::row(
                10.0,
                CrossAlign::Center,
                vec![
                    Node::text(t.from_label, TextStyle::BodyMedium, Tone::Secondary),
                    build_send_line_control(),
                    Node::spacer(),
                ],
            )
            .padded(Padding::xy(16.0, 9.0))
            .expand_x()
            .with_key("compose-from-row"),
        );
        right_items.push(Node::divider().with_key("compose-top-div"));
        right_items.push(Node::spacer().with_key("compose-hint"));
    } else if let Some(sel_key) = &model.selected_thread {
        let sel_line = &sel_key.line_iccid;
        let peer = &sel_key.peer_number;
        let now_sec = now_unix_sec();
        let mut msg_rows = Vec::new();
        let mut conv_msg_seqs = Vec::new();
        let mut focused_row_idx = None;

        for msg in snap.sms_records.iter().filter(|m| sel_key.holds(m)) {
            conv_msg_seqs.push(msg.seq);
            let is_out = msg.direction == SmsDirection::Out;
            let line_tag = format_record_line_tag(
                snap,
                &msg.device_id,
                &msg.line_iccid,
                &msg.line_label,
                &msg.line_number,
            );
            let caption = if line_tag.is_empty() {
                format_timestamp_at(msg.timestamp_sec, now_sec)
            } else {
                format!("{line_tag} · {}", format_timestamp_at(msg.timestamp_sec, now_sec))
            };

            let mut menu = Vec::with_capacity(4);
            if let Some(code) = &msg.otp_code {
                menu.push(ContextMenuItem::normal(
                    t.copy_code_value(code),
                    Action::CopyText(code.clone()),
                ));
            }
            menu.push(ContextMenuItem::normal(t.copy_message, Action::CopyText(msg.text.clone())));
            menu.push(ContextMenuItem::normal(
                t.select_messages_ask,
                Action::EnterSelectionWithSms(msg.seq),
            ));
            menu.push(ContextMenuItem::destructive(
                t.delete_message_ask,
                Action::RequestDeleteSms(vec![msg.seq]),
            ));

            let bubble_click = selecting_sms.then_some(Action::ToggleSmsSelected(msg.seq));

            let bubble = if let (false, Some(code)) = (is_out, msg.otp_code.as_ref()) {
                let toggled = model.toggled_otp_seqs.contains(&msg.seq);
                let show_original = if snap.prefs.collapse_otp_body {
                    toggled
                } else {
                    !toggled
                };
                let is_copied = model.latest_copied_otp.as_deref() == Some(code.as_str());
                let mut card_rows = vec![
                    Node::row(
                        8.0,
                        CrossAlign::Center,
                        vec![
                            Node::badge(t.code, Tone::Accent, None),
                            Node::spacer(),
                            Node::button(
                                if show_original { t.hide_original } else { t.show_original },
                                None,
                                ButtonStyle::Ghost,
                                Action::ToggleOtpOriginal(msg.seq),
                            ),
                        ],
                    )
                    .expand_x()
                    .with_key("otp-head"),
                    Node::row(
                        12.0,
                        CrossAlign::Center,
                        vec![
                            Node::text(code, TextStyle::DialDisplay, Tone::Default).selectable(),
                            Node::spacer(),
                            Node::button(
                                if is_copied { t.copied } else { t.copy },
                                Some(if is_copied { Icon::Check } else { Icon::Copy }),
                                ButtonStyle::Secondary,
                                Action::CopyText(code.clone()),
                            ),
                        ],
                    )
                    .expand_x()
                    .with_key("otp-code"),
                ];
                if show_original {
                    card_rows.push(Node::divider().with_key("otp-div"));
                    card_rows.push(
                        Node::paragraph(&msg.text, TextStyle::Body, Tone::Secondary)
                            .with_key("otp-orig"),
                    );
                }
                Node::surface(
                    SurfaceKind::BubbleIn,
                    Axis::Vertical,
                    8.0,
                    CrossAlign::Fill,
                    Padding::xy(14.0, 11.0),
                    bubble_click,
                    card_rows,
                )
                .context_menu(menu)
                .min_width(256.0)
                .max_width(440.0)
            } else {
                Node::surface(
                    if is_out {
                        SurfaceKind::BubbleOut
                    } else {
                        SurfaceKind::BubbleIn
                    },
                    Axis::Vertical,
                    6.0,
                    CrossAlign::Leading,
                    Padding::xy(13.0, 9.0),
                    bubble_click,
                    vec![Node::paragraph(
                        &msg.text,
                        TextStyle::Body,
                        if is_out {
                            Tone::OnAccent
                        } else {
                            Tone::Default
                        },
                    )],
                )
                .context_menu(menu)
                .max_width(440.0)
            };

            let col_align = if is_out {
                CrossAlign::Trailing
            } else {
                CrossAlign::Leading
            };
            let bubble_stack = Node::col(
                3.0,
                col_align,
                vec![
                    bubble,
                    Node::text(caption, TextStyle::Caption, Tone::Tertiary),
                ],
            );

            if selecting_sms {
                let is_checked = model.sms_sel.contains(&msg.seq);
                let check_icon = Node::symbol(
                    if is_checked {
                        Icon::Check
                    } else {
                        Icon::CircleFill
                    },
                    if is_checked {
                        Tone::Accent
                    } else {
                        Tone::Tertiary
                    },
                    if is_checked { 13.0 } else { 9.0 },
                );
                let row_children = if is_out {
                    vec![check_icon, Node::spacer(), bubble_stack]
                } else {
                    vec![check_icon, bubble_stack, Node::spacer()]
                };
                msg_rows.push(
                    Node::surface(
                        if is_checked {
                            SurfaceKind::SelectedCard
                        } else {
                            SurfaceKind::Subtle
                        },
                        Axis::Horizontal,
                        10.0,
                        CrossAlign::Center,
                        Padding::xy(10.0, 8.0),
                        Some(Action::ToggleSmsSelected(msg.seq)),
                        row_children,
                    )
                    .expand_x()
                    .with_key(format!("msg-{}", msg.seq)),
                );
            } else if model.focused_sms_seq == Some(msg.seq) {
                focused_row_idx = Some(msg_rows.len());
                let row_children = if is_out {
                    vec![Node::spacer(), bubble_stack]
                } else {
                    vec![bubble_stack, Node::spacer()]
                };
                msg_rows.push(
                    Node::surface(
                        SurfaceKind::SelectedCard,
                        Axis::Horizontal,
                        8.0,
                        CrossAlign::Leading,
                        Padding::xy(10.0, 8.0),
                        None,
                        row_children,
                    )
                    .expand_x()
                    .with_key(format!("msg-{}", msg.seq)),
                );
            } else {
                let row_children = if is_out {
                    vec![Node::spacer(), bubble_stack]
                } else {
                    vec![bubble_stack, Node::spacer()]
                };
                msg_rows.push(
                    Node::row(8.0, CrossAlign::Leading, row_children)
                        .expand_x()
                        .with_key(format!("msg-{}", msg.seq)),
                );
            }
        }

        for p in snap
            .pending_sms
            .iter()
            .filter(|p| p.matches_thread(sel_key))
        {
            let bubble = Node::surface(
                SurfaceKind::BubbleOut,
                Axis::Vertical,
                6.0,
                CrossAlign::Leading,
                Padding::xy(13.0, 9.0),
                None,
                vec![Node::paragraph(&p.text, TextStyle::Body, Tone::OnAccent)],
            )
            .max_width(440.0);
            let bubble_stack = Node::col(
                3.0,
                CrossAlign::Trailing,
                vec![
                    bubble,
                    Node::text(
                        format!("{} · {}", p.line_label, t.sending),
                        TextStyle::Caption,
                        Tone::Accent,
                    ),
                ],
            );
            msg_rows.push(
                Node::row(8.0, CrossAlign::Leading, vec![Node::spacer(), bubble_stack])
                    .expand_x()
                    .with_key(format!("msg-pending-{}", p.req_id)),
            );
        }

        let call_iccid = cur_send_item
            .map(|it| it.thread_line_key())
            .unwrap_or_else(|| sel_line.clone());

        let all_msg_sel = model.sms_sel.are_all_selected(&conv_msg_seqs);
        let chat_header = build_selectable_header(
            Node::row(
                10.0,
                CrossAlign::Center,
                vec![
                    Node::text(peer, TextStyle::SectionHeading, Tone::Default).selectable(),
                    build_send_line_control(),
                ],
            ),
            vec![Node::button(
                t.call,
                Some(Icon::Call),
                ButtonStyle::Secondary,
                Action::DialPeer {
                    line_iccid: call_iccid,
                    peer: peer.clone(),
                },
            )
            .enabled(snap.live_calls.is_empty())],
            SelectionScope::Messages,
            selecting_sms,
            model.sms_sel.len(),
            all_msg_sel,
            !conv_msg_seqs.is_empty(),
        )
        .padded(Padding::xy(16.0, 10.0))
        .with_key("chat-header");

        right_items.push(chat_header);
        right_items.push(Node::divider().with_key("chat-top-div"));
        right_items.push(
            Node::scroll(10.0, Padding::all(16.0), msg_rows)
                .stick_to_bottom()
                .focus_child(focused_row_idx)
                .expand()
                .with_key("chat-timeline"),
        );
    } else {
        right_items.push(
            Node::col(
                8.0,
                CrossAlign::Center,
                vec![
                    Node::spacer(),
                    Node::symbol(Icon::Messages, Tone::Tertiary, 30.0),
                    Node::text(
                        t.pick_thread,
                        TextStyle::SectionHeading,
                        Tone::Secondary,
                    ),
                    Node::spacer(),
                ],
            )
            .padded(Padding::all(48.0))
            .expand()
            .with_key("chat-empty"),
        );
    }

    right_items.push(Node::divider().with_key("chat-bot-div"));
    if selecting_sms {
        right_items.push(
            build_selection_bottom_bar(SelectionScope::Messages, model.sms_sel.len())
                .padded(Padding::xy(16.0, 10.0))
                .expand_x()
                .with_key("chat-selection-bar"),
        );
    } else {
        let has_valid_target = if show_new_compose {
            sanitize_phone_recipient(&model.sms_recipient_input).is_some()
        } else {
            model.selected_thread.is_some()
        };
        let can_send_sms =
            cur_send_item.is_some() && has_valid_target && !model.sms_compose_input.trim().is_empty();

        let composer = Node::row(
            8.0,
            CrossAlign::Trailing,
            vec![
                Node::multiline_input(
                    InputFieldId::SmsComposeText,
                    &model.sms_compose_input,
                    t.compose_hint_keys,
                    Some(Action::SendSmsSubmit),
                ),
                Node::button(
                    t.send,
                    Some(Icon::Send),
                    ButtonStyle::Primary,
                    Action::SendSmsSubmit,
                )
                .height(32.0)
                .enabled(can_send_sms),
            ],
        )
        .padded(Padding::xy(16.0, 10.0))
        .expand_x()
        .with_key("chat-composer");
        right_items.push(composer);
    }

    Node::card(0.0, Padding::ZERO, right_items)
        .expand()
        .with_key("messages-detail")
}
