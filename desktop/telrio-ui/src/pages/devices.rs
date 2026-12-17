//! Devices & Lines page: virtualized gateway list + SIM/eSIM line mode matrix with explicit
//! in-flight operation status badges.

use telrio_core::{project_cards, t, LineTone, SoftwareAction, UiSnapshot};
use telrio_proto::LineAccessMode;

use crate::helpers::{software_control, software_status, summary_tile};
use crate::model::DesktopUiModel;
use crate::node::{
    Action, ButtonStyle, ContextMenuItem, CrossAlign, Icon, InputFieldId, MasterPaneSpec, Node,
    Padding, Program, TextStyle, Tone, VirtualRow,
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

    let mut list_items = vec![
        Node::row(
            8.0,
            CrossAlign::Center,
            vec![
                Node::text(
                    t.card_list(card_rows.len()),
                    TextStyle::SectionHeading,
                    Tone::Default,
                ),
                Node::spacer(),
                Node::text(
                    t.lines_enabled(active_n),
                    TextStyle::Caption,
                    Tone::Secondary,
                ),
            ],
        )
        .padded(Padding::xy(18.0, 13.0))
        .expand_x(),
    ];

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

        // What the line is doing is the projection's to say; here it only gets its colour.
        let state_tone = match tone {
            LineTone::Off => Tone::Tertiary,
            LineTone::Ready => Tone::Success,
            LineTone::Pending => Tone::Warning,
            LineTone::Failed => Tone::Danger,
        };

        let mut title_badges = vec![Node::text(&row.name, TextStyle::CardTitle, Tone::Default)];
        if row.is_current {
            title_badges.push(Node::badge(t.current_card, Tone::Accent, None));
        }
        if let Some(op) = op_on_this_row {
            title_badges.push(Node::badge(&op.status_label, state_tone, None));
        } else if row.mode != LineAccessMode::Off {
            title_badges.push(Node::badge(&row.status, state_tone, None));
        }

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
            Node::row(6.0, CrossAlign::Center, title_badges),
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
                    .enabled(dev.online && op_on_this_device.is_none()),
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
                    .enabled(dev.online && op_on_this_device.is_none()),
                );
            }
        }

        list_items.push(
            Node::row(
                12.0,
                CrossAlign::Center,
                vec![
                    Node::symbol(Icon::CircleFill, state_tone, 9.0),
                    Node::col(3.0, CrossAlign::Leading, left_info_col).expand_x(),
                    Node::row(6.0, CrossAlign::Center, right_controls),
                ],
            )
            .padded(Padding::xy(18.0, 11.0))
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

    let right_detail =
        Node::scroll(12.0, Padding::ZERO, vec![device_header_card, cards_panel])
            .expand()
            .with_key("nodes-detail-scroll");

    (master, right_detail)
}
