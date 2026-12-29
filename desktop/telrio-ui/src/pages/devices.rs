//! Devices & Lines page: virtualized gateway list + SIM/eSIM line mode matrix with explicit
//! in-flight operation status badges and a dedicated elevated Add-eSIM workspace panel.

use telrio_core::{
    project_cards, t, EsimAddStage, LineTone, ProjectedEsimAdd, ProjectedEsimInstall,
    SoftwareAction, UiSnapshot,
};
use telrio_proto::LineAccessMode;

use crate::helpers::{software_control, software_status, summary_tile};
use crate::model::DesktopUiModel;
use crate::node::{
    Action, Axis, ButtonStyle, ContextMenuItem, CrossAlign, Icon, InputFieldId, MasterPaneSpec,
    Node, Padding, Program, SurfaceKind, TextStyle, Tone, VirtualRow,
};

pub fn render(model: &DesktopUiModel, snap: &UiSnapshot) -> (MasterPaneSpec, Node) {
    let t = t();
    let online_count = snap.devices.iter().filter(|d| d.online).count();
    let selected_dev = model
        .selected_device_id
        .as_ref()
        .and_then(|id| snap.devices.iter().find(|d| &d.device_id == id))
        .or_else(|| snap.devices.iter().find(|d| d.online))
        .or_else(|| snap.devices.first());

    let mut rows = Vec::with_capacity(snap.devices.len());
    for dev in snap.devices.iter() {
        let is_sel = selected_dev.is_some_and(|s| s.device_id == dev.device_id);
        let proj = project_cards(dev);
        let newer = proj.software.newer.as_ref();

        let mut vr = VirtualRow::new(
            format!("node-item-{}", dev.device_id),
            &dev.device_name,
            Action::SelectDevice(dev.device_id.clone()),
        );
        vr.selected = is_sel;
        if newer.is_some() {
            vr.title_badge = Some((t.update_badge.into(), Tone::Accent));
        }
        vr.leading_dot = Some(if !dev.online {
            Tone::Tertiary
        } else if proj.is_slot_fault {
            Tone::Warning
        } else {
            Tone::Success
        });
        vr.trailing_badge = Some(if dev.online {
            (t.lines_of_four(proj.ready_line_count), Tone::Secondary)
        } else {
            (t.offline.into(), Tone::Warning)
        });
        vr.subtitle = if !dev.device_model.is_empty() && dev.device_model != dev.device_name {
            dev.device_model.clone()
        } else {
            String::new()
        };
        vr.subtitle_mono = false;
        vr.footnote = Some((
            t.current_card_is(&proj.current_card_label),
            if proj.is_slot_fault {
                Tone::Danger
            } else {
                Tone::Secondary
            },
        ));
        vr.footnote_trailing = dev.battery.as_ref().map(|b| {
            if b.charging {
                format!("{}% {}", b.percent, t.charging)
            } else {
                format!("{}%", b.percent)
            }
        });
        let row_has_custom_name = !dev.device_model.is_empty() && dev.device_name != dev.device_model;
        let mut menu = vec![ContextMenuItem::normal(
            t.rename_ask,
            Action::StartRenameDevice(dev.device_id.clone()),
        )];
        if row_has_custom_name {
            menu.push(ContextMenuItem::normal(
                t.restore_default_name,
                Action::ResetDeviceName(dev.device_id.clone()),
            ));
        }
        if let Some(newer) = newer.filter(|_| proj.software.action == Some(SoftwareAction::Upgrade)) {
            menu.push(ContextMenuItem::normal(
                t.upgrade_to(&newer.version),
                Action::RequestUpgrade(Program::Node(dev.device_id.clone())),
            ));
        }
        if proj.is_euicc && dev.online && proj.esim_install.is_none() {
            menu.push(ContextMenuItem::normal(
                t.add_esim_ask,
                Action::StartAddEsim(dev.device_id.clone()),
            ));
        }
        vr.context_menu = menu;
        rows.push(vr);
    }

    let header = Node::row(
        8.0,
        CrossAlign::Center,
        vec![
            Node::text(t.gateways, TextStyle::SectionHeading, Tone::Default),
            Node::spacer(),
            Node::text(
                t.gateways_online(online_count, snap.devices.len()),
                TextStyle::Caption,
                Tone::Secondary,
            ),
        ],
    )
    .expand_x();

    let master = MasterPaneSpec {
        header,
        search: None,
        rows,
        empty_icon: Icon::Server,
        empty_title: t.gateways_none.into(),
        empty_subtitle: Some(t.gateways_none_about.into()),
        bottom_bar: None,
    };

    let Some(dev) = selected_dev else {
        let empty_detail = Node::card(
            8.0,
            Padding::all(36.0),
            vec![
                Node::spacer(),
                Node::symbol(Icon::Lines, Tone::Tertiary, 28.0),
                Node::text(
                    t.gateways_waiting,
                    TextStyle::SectionHeading,
                    Tone::Secondary,
                ),
                Node::spacer(),
            ],
        )
        .expand()
        .with_key("nodes-empty-detail");
        return (master, empty_detail);
    };

    let proj = project_cards(dev);
    let card_rows = &proj.cards;
    let active_n = proj.active_line_count;
    let ready_n = proj.ready_line_count;
    let cur_card_disp = &proj.current_card_with_tail;

    let third_tile = if let Some(b) = &dev.battery {
        let state = if b.charging {
            format!(" · {}", t.charging)
        } else {
            String::new()
        };
        summary_tile(
            t.battery,
            &format!("{}%{state} · {}°C", b.percent, b.temp_c),
        )
    } else {
        summary_tile(t.lines, &t.lines_online_of_four(ready_n))
    };

    let is_editing_name =
        model.editing_device_name_id.as_deref() == Some(dev.device_id.as_str());
    let has_custom_name = !dev.device_model.is_empty() && dev.device_name != dev.device_model;

    let mut top_bar_items = if is_editing_name {
        let placeholder = if !dev.device_model.is_empty() {
            t.device_name_or_model(&dev.device_model)
        } else {
            t.device_name_or_default.into()
        };
        let mut items = vec![
            Node::input(
                InputFieldId::DeviceName,
                &model.device_name_input,
                placeholder,
                None,
                false,
                Some(Action::SubmitRenameDevice),
            )
            .width(240.0),
            Node::button(t.save, None, ButtonStyle::Primary, Action::SubmitRenameDevice),
            Node::button(t.cancel, None, ButtonStyle::Secondary, Action::CancelRenameDevice),
        ];
        if has_custom_name {
            items.push(Node::button(
                t.restore_default,
                None,
                ButtonStyle::Ghost,
                Action::ResetDeviceName(dev.device_id.clone()),
            ));
        }
        items
    } else {
        vec![
            Node::text(&dev.device_name, TextStyle::PageTitle, Tone::Default),
            Node::badge(
                if dev.online { t.online } else { t.offline },
                if dev.online {
                    Tone::Success
                } else {
                    Tone::Warning
                },
                None,
            ),
            Node::button(
                t.rename,
                None,
                ButtonStyle::Ghost,
                Action::StartRenameDevice(dev.device_id.clone()),
            ),
        ]
    };
    top_bar_items.push(Node::spacer());
    top_bar_items.extend(software_control(&proj.software, Program::Node(dev.device_id.clone())));
    if dev.has_cellular {
        top_bar_items.push(Node::text(t.radio, TextStyle::BodyMedium, Tone::Secondary));
        top_bar_items.push(Node::switch(
            !dev.flight_mode,
            Action::SetDeviceFlightMode {
                device_id: dev.device_id.clone(),
                flight_mode: false,
            },
            Action::SetDeviceFlightMode {
                device_id: dev.device_id.clone(),
                flight_mode: true,
            },
        ));
    } else {
        top_bar_items.push(Node::badge(t.card_reader, Tone::Secondary, Some(Icon::Sim)));
    }

    let second_tile = summary_tile(
        if dev.has_cellular { t.baseband } else { t.hardware_kind },
        &proj.baseband_label,
    );

    let mut header_card_items = vec![Node::row(10.0, CrossAlign::Center, top_bar_items).expand_x()];
    if has_custom_name {
        header_card_items.push(Node::text(
            t.device_model_is(&dev.device_model),
            TextStyle::Caption,
            Tone::Secondary,
        ));
    }
    header_card_items.push(Node::equal_row(
        10.0,
        vec![
            summary_tile(t.current_card, cur_card_disp),
            second_tile,
            third_tile,
            summary_tile(t.gateway_version, &proj.software.version),
        ],
    ));

    if proj.temporarily_borrowing_card {
        header_card_items.push(Node::text(
            t.borrowing_card,
            TextStyle::Caption,
            Tone::Accent,
        ));
    }

    header_card_items.extend(software_status(&proj.software));

    let device_header_card = Node::card(10.0, Padding::all(18.0), header_card_items)
        .expand_x()
        .with_key(format!("dev-summary-{}", dev.device_id));

    let mut header_row = vec![Node::text(
        t.card_list(card_rows.len()),
        TextStyle::SectionHeading,
        Tone::Default,
    )];
    if let Some(eid) = &proj.euicc_eid {
        let tail = &eid[eid.len().saturating_sub(8)..];
        header_row.push(Node::button(
            format!("{} …{tail}", t.esim_eid),
            Some(Icon::Copy),
            ButtonStyle::Ghost,
            Action::CopyEid(eid.clone()),
        ));
    }
    header_row.push(Node::spacer());
    header_row.push(Node::text(
        t.lines_enabled(active_n),
        TextStyle::Caption,
        Tone::Secondary,
    ));
    let active_add = snap.esim_add.as_ref().filter(|add| add.device_id == dev.device_id);
    if proj.euicc_eid.is_some() && active_add.is_none() {
        header_row.push(
            Node::button(
                t.add_esim_ask,
                None,
                ButtonStyle::Secondary,
                Action::StartAddEsim(dev.device_id.clone()),
            )
            .enabled(dev.online && proj.esim_install.is_none()
                && snap.esim_add.as_ref().is_none_or(|flow| flow.can_cancel)),
        );
    }

    let mut list_items = vec![
        Node::row(8.0, CrossAlign::Center, header_row)
            .padded(Padding::xy(18.0, 13.0))
            .expand_x(),
    ];

    if active_add.is_none() {
        if let Some(inst) = proj.esim_install.as_ref() {
            list_items.push(Node::divider());
            list_items.push(
                render_install_progress_row(&dev.device_id, inst)
                    .padded(Padding::xy(18.0, 12.0)),
            );
        }
    }

    let op_on_this_device = snap
        .pending_card_op
        .as_ref()
        .filter(|op| op.device_id == dev.device_id);

    for row in card_rows {
        list_items.push(Node::divider());
        // A command that waits for its answer is work in progress on the row, and looks like
        // the line's own: what the line says once the answer is there follows on from it.
        let op_on_this_row = op_on_this_device.filter(|op| op.iccid == row.iccid);
        let tone = if op_on_this_row.is_some() { LineTone::Pending } else { row.tone };

        // Map projected semantic line tone to UI color token.
        let state_tone = match tone {
            LineTone::Off => Tone::Tertiary,
            LineTone::Ready => Tone::Success,
            LineTone::Pending => Tone::Warning,
            LineTone::Failed => Tone::Danger,
        };

        let is_editing_nickname = row.is_esim
            && model
                .editing_esim_nickname
                .as_ref()
                .is_some_and(|(d, i)| d == &dev.device_id && i == &row.iccid);

        let title_row = if is_editing_nickname {
            let placeholder = if !row.default_name.is_empty() {
                t.esim_nickname_or_default(&row.default_name)
            } else {
                t.esim_nickname_hint.into()
            };
            Node::row(
                6.0,
                CrossAlign::Center,
                vec![
                    Node::input(
                        InputFieldId::EsimNickname,
                        &model.esim_nickname_input,
                        placeholder,
                        None,
                        false,
                        Some(Action::SubmitRenameEsim),
                    )
                    .width(210.0),
                    Node::button(t.save, None, ButtonStyle::Primary, Action::SubmitRenameEsim),
                    Node::button(
                        t.cancel,
                        None,
                        ButtonStyle::Secondary,
                        Action::CancelRenameEsim,
                    ),
                ],
            )
        } else {
            let mut title_badges = vec![Node::text(&row.name, TextStyle::CardTitle, Tone::Default)];
            if row.is_current {
                title_badges.push(Node::badge(t.current_card, Tone::Accent, None));
            }
            if let Some(op) = op_on_this_row {
                title_badges.push(Node::badge(&op.status_label, state_tone, None));
            } else if row.mode != LineAccessMode::Off {
                title_badges.push(Node::badge(&row.status, state_tone, None));
            }
            Node::row(6.0, CrossAlign::Center, title_badges)
        };

        let mut sub_parts = Vec::with_capacity(3);
        if !row.number.is_empty() {
            sub_parts.push(row.number.clone());
        }
        if !row.provider.is_empty() && row.provider != row.name {
            sub_parts.push(row.provider.clone());
        }
        if !row.iccid.is_empty() {
            let tail = &row.iccid[row.iccid.len().saturating_sub(6)..];
            sub_parts.push(format!("…{tail}"));
        }
        let sub_line = sub_parts.join(" · ");

        let mut left_info_col = vec![
            title_row,
            Node::text(sub_line, TextStyle::Mono, Tone::Secondary),
        ];
        if !row.detail.is_empty() {
            let detail_tone = if row.tone == LineTone::Failed { Tone::Danger } else { Tone::Secondary };
            left_info_col.push(Node::paragraph(&row.detail, TextStyle::Caption, detail_tone));
        }

        let mut right_controls = Vec::with_capacity(2);
        if !row.iccid.is_empty() {
            let modes: &[(LineAccessMode, &str)] = if row.can_volte {
                &[
                    (LineAccessMode::Off, t.mode_off),
                    (LineAccessMode::Vowifi, "VoWiFi"),
                    (LineAccessMode::Volte, "VoLTE"),
                ]
            } else {
                &[
                    (LineAccessMode::Off, t.mode_off),
                    (LineAccessMode::Vowifi, "VoWiFi"),
                ]
            };
            // The choice just made is the one shown, before the node has said so too.
            let chosen = op_on_this_row.and_then(|op| op.mode).unwrap_or(row.mode);
            let sel_mode_idx = modes.iter().position(|(m, _)| *m == chosen);
            let seg_opts: Vec<(String, Action)> = modes
                .iter()
                .map(|&(m, lbl)| {
                    (
                        lbl.to_string(),
                        Action::SetLineAccessMode {
                            device_id: dev.device_id.clone(),
                            iccid: row.iccid.clone(),
                            mode: m,
                        },
                    )
                })
                .collect();
            right_controls.push(
                Node::segmented(seg_opts, sel_mode_idx)
                    .enabled(dev.online && op_on_this_device.is_none() && proj.esim_install.is_none()),
            );

            if row.can_switch_profile {
                right_controls.push(
                    Node::button(
                        if op_on_this_row.is_some() {
                            t.op_switching
                        } else {
                            t.switch_to
                        },
                        None,
                        ButtonStyle::Secondary,
                        Action::SwitchProfile {
                            device_id: dev.device_id.clone(),
                            iccid: row.iccid.clone(),
                        },
                    )
                    .enabled(dev.online && op_on_this_device.is_none() && proj.esim_install.is_none()),
                );
            }
        }

        let can_manage_esim = dev.online && op_on_this_device.is_none() && proj.esim_install.is_none();
        let esim_menu = (row.is_esim && !row.iccid.is_empty()).then(|| {
            let mut menu = vec![ContextMenuItem::normal(
                t.rename_esim_ask,
                Action::StartRenameEsim {
                    device_id: dev.device_id.clone(),
                    iccid: row.iccid.clone(),
                },
            )];
            if !row.nickname.is_empty() {
                menu.push(ContextMenuItem::normal(
                    t.restore_default_name,
                    Action::ResetEsimNickname {
                        device_id: dev.device_id.clone(),
                        iccid: row.iccid.clone(),
                    },
                ));
            }
            menu.push(ContextMenuItem::destructive(
                t.delete_esim_ask,
                Action::RequestDeleteEsim {
                    device_id: dev.device_id.clone(),
                    iccid: row.iccid.clone(),
                    name: row.name.clone(),
                },
            ));
            menu
        });

        if let Some(menu) = &esim_menu {
            right_controls.push(
                Node::menu_button("", Some(Icon::More), ButtonStyle::Ghost, menu.clone())
                    .enabled(can_manage_esim),
            );
        }

        let row_children = vec![
            Node::symbol(Icon::CircleFill, state_tone, 9.0),
            Node::col(3.0, CrossAlign::Leading, left_info_col).expand_x(),
            Node::row(6.0, CrossAlign::Center, right_controls),
        ];

        let row_node = match esim_menu.filter(|_| can_manage_esim) {
            Some(menu) => Node::surface(
                SurfaceKind::Plain,
                Axis::Horizontal,
                12.0,
                CrossAlign::Center,
                Padding::xy(18.0, 11.0),
                None,
                row_children,
            )
            .context_menu(menu),
            None => Node::row(12.0, CrossAlign::Center, row_children).padded(Padding::xy(18.0, 11.0)),
        };

        list_items.push(
            row_node
                .expand_x()
                .with_key(format!("card-row-{}-{}", dev.device_id, row.iccid)),
        );
    }

    if let Some(empty_msg) = &proj.empty_notice {
        let empty_tone = if proj.empty_is_error {
            Tone::Danger
        } else {
            Tone::Secondary
        };
        list_items.push(Node::divider());
        list_items.push(
            Node::paragraph(empty_msg, TextStyle::Body, empty_tone)
                .expand_x()
                .padded(Padding::xy(18.0, 16.0)),
        );
    }

    let cards_panel = Node::card(0.0, Padding::ZERO, list_items)
        .expand_x()
        .with_key(format!("dev-cards-{}", dev.device_id));

    let mut detail_cards = Vec::with_capacity(3);
    detail_cards.push(device_header_card);
    if let Some(add) = active_add {
        detail_cards.push(render_add_esim_card(
            model,
            add,
            proj.euicc_eid.as_deref(),
            proj.esim_install.as_ref(),
        ));
    }
    detail_cards.push(cards_panel);

    let right_detail = Node::scroll(12.0, Padding::ZERO, detail_cards)
        .expand()
        .with_key("nodes-detail-scroll");

    (master, right_detail)
}

fn render_install_progress_row(device_id: &str, inst: &ProjectedEsimInstall) -> Node {
    let sub = if inst.iccid.is_empty() {
        inst.smdp.clone()
    } else {
        let tail = &inst.iccid[inst.iccid.len().saturating_sub(6)..];
        format!("{} · …{tail}", inst.smdp)
    };
    let mut progress_row = vec![
        Node::symbol(Icon::Sim, Tone::Accent, 14.0),
        Node::col(
            2.0,
            CrossAlign::Leading,
            vec![
                Node::text(&inst.status, TextStyle::BodyMedium, Tone::Default),
                Node::text(sub, TextStyle::Mono, Tone::Secondary),
            ],
        )
        .expand_x(),
    ];
    if inst.step_total > 0 {
        progress_row.push(Node::badge(
            format!("{}/{}", inst.step_done, inst.step_total),
            Tone::Accent,
            None,
        ));
    }
    Node::row(12.0, CrossAlign::Center, progress_row)
        .expand_x()
        .with_key(format!("esim-install-progress-{device_id}"))
}

const FORM_LABEL_WIDTH: f64 = 96.0;

fn form_text_row(label: &str, value: &str, mono: bool) -> Node {
    Node::row(
        12.0,
        CrossAlign::Center,
        vec![
            Node::text(label, TextStyle::Compact, Tone::Secondary).width(FORM_LABEL_WIDTH),
            Node::text(
                value,
                if mono {
                    TextStyle::Mono
                } else {
                    TextStyle::BodyMedium
                },
                Tone::Default,
            )
            .selectable(),
            Node::spacer(),
        ],
    )
    .expand_x()
}

fn form_mono_input_row(
    label: &str,
    field: InputFieldId,
    value: &str,
    placeholder: &str,
    enabled: bool,
    on_submit: Option<Action>,
) -> Node {
    Node::row(
        12.0,
        CrossAlign::Center,
        vec![
            Node::text(label, TextStyle::Compact, Tone::Secondary).width(FORM_LABEL_WIDTH),
            Node::input(field, value, placeholder, None, false, on_submit)
                .text_style(TextStyle::Mono)
                .enabled(enabled),
        ],
    )
    .expand_x()
}

fn card_action_footer(
    device_id: &str,
    can_cancel: bool,
    primary: Option<(&str, bool, Action)>,
) -> Node {
    let mut buttons = vec![
        Node::spacer(),
        Node::button(
            t().cancel,
            None,
            ButtonStyle::Secondary,
            Action::CancelAddEsim(device_id.to_owned()),
        )
        .enabled(can_cancel),
    ];
    if let Some((title, enabled, action)) = primary {
        buttons.push(Node::button(title, None, ButtonStyle::Primary, action).enabled(enabled));
    }
    Node::row(8.0, CrossAlign::Center, buttons).expand_x()
}

fn render_add_esim_card(
    model: &DesktopUiModel,
    add: &ProjectedEsimAdd,
    euicc_eid: Option<&str>,
    fallback_install: Option<&ProjectedEsimInstall>,
) -> Node {
    let t = t();
    let eid_badge = euicc_eid.filter(|e| !e.is_empty()).map(|eid| {
        let tail = &eid[eid.len().saturating_sub(8)..];
        Node::badge(format!("{} …{tail}", t.esim_eid), Tone::Secondary, None)
    });

    if let Some(preview) = &add.preview {
        let hero_title = if !preview.provider.is_empty() {
            preview.provider.as_str()
        } else if !preview.profile_name.is_empty() {
            preview.profile_name.as_str()
        } else {
            preview.smdp.as_str()
        };
        let mut header_items = vec![Node::text(
            hero_title,
            TextStyle::SectionHeading,
            Tone::Default,
        )];
        if !preview.profile_name.is_empty() && preview.profile_name != hero_title {
            header_items.push(Node::badge(&preview.profile_name, Tone::Accent, None));
        }
        header_items.push(Node::spacer());
        if let Some(badge) = eid_badge {
            header_items.push(badge);
        }

        let busy = add.stage == EsimAddStage::Installing;
        let can_install = add.can_submit
            && (!preview.confirmation_code_required || !model.esim_cc_input.trim().is_empty());
        let submit_act = Action::SubmitInstallEsim(add.device_id.clone());

        let mut rows = vec![Node::row(8.0, CrossAlign::Center, header_items).expand_x()];
        if !preview.provider.is_empty() {
            rows.push(form_text_row(t.esim_provider, &preview.provider, false));
        }
        if !preview.profile_name.is_empty() {
            rows.push(form_text_row(
                t.esim_profile_name,
                &preview.profile_name,
                false,
            ));
        }
        rows.push(form_text_row("ICCID", &preview.iccid, true));
        rows.push(form_text_row(t.esim_smdp, &preview.smdp, true));
        rows.push(form_mono_input_row(
            t.confirmation_code,
            InputFieldId::EsimConfirmationCode,
            &model.esim_cc_input,
            &preview.confirmation_hint,
            !busy,
            can_install.then(|| submit_act.clone()),
        ));

        if let Some(inst) = add.install.as_ref().or(fallback_install) {
            rows.push(
                Node::surface(
                    SurfaceKind::Subtle,
                    Axis::Vertical,
                    0.0,
                    CrossAlign::Fill,
                    Padding::xy(14.0, 10.0),
                    None,
                    vec![render_install_progress_row(&add.device_id, inst)],
                )
                .expand_x(),
            );
        }

        rows.push(card_action_footer(
            &add.device_id,
            add.can_cancel,
            Some((t.esim_confirm_install, can_install, submit_act)),
        ));

        Node::card(12.0, Padding::all(20.0), rows)
            .expand_x()
            .with_key(format!("add-esim-confirm-{}", add.device_id))
    } else {
        let checking = add.stage == EsimAddStage::Checking;
        let mut header_items = vec![Node::text(
            t.add_esim,
            TextStyle::SectionHeading,
            Tone::Default,
        )];
        if let Some(badge) = eid_badge {
            header_items.push(badge);
        }
        header_items.push(Node::spacer());
        header_items.push(
            Node::segmented(
                vec![
                    (
                        t.manual_entry_title.into(),
                        Action::SetEsimScanMode(false),
                    ),
                    (t.scan_qr.into(), Action::SetEsimScanMode(true)),
                ],
                Some(usize::from(model.esim_scanning_qr)),
            )
            .enabled(add.can_submit),
        );
        header_items.push(
            Node::button(
                t.choose_qr_image,
                None,
                ButtonStyle::Secondary,
                Action::PickEsimQrImage(add.device_id.clone()),
            )
            .enabled(add.can_submit),
        );

        let can_preview = add.can_submit && !model.esim_smdp_input.trim().is_empty();
        let submit_act = Action::SubmitPreviewEsim(add.device_id.clone());

        let mut rows = vec![Node::row(8.0, CrossAlign::Center, header_items).expand_x()];
        if model.esim_scanning_qr {
            rows.push(
                Node::surface(
                    SurfaceKind::Subtle,
                    Axis::Vertical,
                    10.0,
                    CrossAlign::Center,
                    Padding::xy(18.0, 16.0),
                    None,
                    vec![
                        Node::qr_camera(&add.device_id, add.can_submit)
                            .with_key(format!("qr-cam-{}", add.device_id)),
                        Node::text(
                            if checking {
                                t.esim_checking
                            } else {
                                t.scan_qr_prompt
                            },
                            TextStyle::Caption,
                            Tone::Secondary,
                        ),
                    ],
                )
                .expand_x(),
            );
            rows.push(card_action_footer(&add.device_id, add.can_cancel, None));
        } else {
            rows.push(form_mono_input_row(
                t.esim_smdp_address,
                InputFieldId::EsimSmdp,
                &model.esim_smdp_input,
                "smdp.example.com",
                !checking,
                Some(Action::FocusEsimCode),
            ));
            rows.push(form_mono_input_row(
                t.activation_code,
                InputFieldId::EsimActivationCode,
                &model.esim_code_input,
                "",
                !checking,
                can_preview.then(|| submit_act.clone()),
            ));
            rows.push(card_action_footer(
                &add.device_id,
                add.can_cancel,
                Some((
                    if checking {
                        t.esim_checking
                    } else {
                        t.esim_preview_check
                    },
                    can_preview,
                    submit_act,
                )),
            ));
        }

        Node::card(12.0, Padding::all(20.0), rows)
            .expand_x()
            .with_key(format!("add-esim-input-{}", add.device_id))
    }
}
