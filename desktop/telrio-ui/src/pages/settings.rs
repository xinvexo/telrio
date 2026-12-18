//! Settings page: virtualized section selector + Hub connection & preference panels.

use telrio_core::{t, ConnectionState, HubEndpoint, Lang, UiSnapshot};

use crate::helpers::{software_control, software_status};
use crate::model::DesktopUiModel;
use crate::node::{
    Action, ButtonStyle, CrossAlign, Icon, InputFieldId, MasterPaneSpec, Node, Padding, Program,
    SettingsSection, TextStyle, Tone, VirtualRow,
};

pub fn render(model: &DesktopUiModel, snap: &UiSnapshot) -> (MasterPaneSpec, Node) {
    let t = t();
    let sections = [
        (SettingsSection::Server, Icon::Server, t.server, t.server_about),
        (SettingsSection::General, Icon::Settings, t.general, t.general_about),
    ];

    let mut rows = Vec::with_capacity(sections.len());
    for (sec, icon, title, sub) in sections {
        let sel = model.settings_section == sec;
        let mut vr = VirtualRow::new(
            format!("settings-nav-{sec:?}"),
            title,
            Action::SelectSettingsSection(sec),
        );
        vr.selected = sel;
        vr.leading_icon = Some((
            icon,
            if sel {
                Tone::Accent
            } else {
                Tone::Secondary
            },
        ));
        vr.subtitle = sub.into();
        rows.push(vr);
    }

    let master = MasterPaneSpec {
        header: Node::row(
            6.0,
            CrossAlign::Center,
            vec![Node::text(t.tab_settings, TextStyle::SectionHeading, Tone::Default)],
        )
        .expand_x(),
        search: None,
        rows,
        empty_icon: Icon::Settings,
        empty_title: t.tab_settings.into(),
        empty_subtitle: None,
        bottom_bar: None,
    };

    let detail_cards: Vec<Node> = match model.settings_section {
        SettingsSection::Server => {
            let conn_txt = snap.connection.badge_text();
            let is_session_active = snap.connection.is_session_active();
            let conn_tone = match &snap.connection {
                ConnectionState::Connected { .. } => Tone::Success,
                ConnectionState::Connecting
                | ConnectionState::Reconnecting { .. }
                | ConnectionState::Kicked { .. } => Tone::Warning,
                ConnectionState::AuthFailed(_) => Tone::Danger,
                ConnectionState::Disconnected => Tone::Secondary,
                ConnectionState::Unconfigured => Tone::Tertiary,
            };
            let status_note = match &snap.connection {
                ConnectionState::Unconfigured => {
                    Some((t.conn_unconfigured_notice.into(), Tone::Secondary))
                }
                other => other.status_notice().map(|msg| (msg, conn_tone)),
            };

            let (can_connect, input_hint) = model.server_input_state();
            let header_btn = if is_session_active {
                Node::button(t.disconnect, None, ButtonStyle::Danger, Action::DisconnectServer)
            } else {
                Node::button(t.connect, None, ButtonStyle::Primary, Action::ConnectServer)
                    .enabled(can_connect)
            };
            let submit_action = (!is_session_active && can_connect).then_some(Action::ConnectServer);

            let mut server_rows = vec![
                Node::row(
                    8.0,
                    CrossAlign::Center,
                    vec![
                        Node::text(t.server_connection, TextStyle::SectionHeading, Tone::Default),
                        Node::badge(conn_txt, conn_tone, None),
                        Node::spacer(),
                        header_btn,
                    ],
                )
                .expand_x(),
                Node::row(
                    12.0,
                    CrossAlign::Center,
                    vec![
                        Node::text(t.server_address, TextStyle::Compact, Tone::Secondary).width(LABEL_WIDTH),
                        Node::input(
                            InputFieldId::HubHost,
                            &model.hub_host_input,
                            t.server_address_example,
                            None,
                            false,
                            submit_action.clone(),
                        )
                        .enabled(!is_session_active),
                        Node::text(t.port, TextStyle::Compact, Tone::Secondary),
                        Node::input(
                            InputFieldId::HubPort,
                            &model.hub_port_input,
                            HubEndpoint::default_port(model.hub_tls_input).to_string(),
                            None,
                            false,
                            submit_action.clone(),
                        )
                        .width(88.0)
                        .enabled(!is_session_active),
                    ],
                )
                .expand_x(),
                Node::row(
                    12.0,
                    CrossAlign::Center,
                    vec![
                        Node::text(t.server_tls, TextStyle::Compact, Tone::Secondary).width(LABEL_WIDTH),
                        Node::switch(model.hub_tls_input, Action::SetHubTls(true), Action::SetHubTls(false))
                            .enabled(!is_session_active),
                        Node::spacer(),
                    ],
                )
                .expand_x(),
                Node::row(
                    12.0,
                    CrossAlign::Center,
                    vec![
                        Node::text(t.access_token, TextStyle::Compact, Tone::Secondary).width(LABEL_WIDTH),
                        Node::input(
                            InputFieldId::ClientToken,
                            &model.token_input,
                            t.access_token_hint,
                            None,
                            true,
                            submit_action.clone(),
                        )
                        .enabled(!is_session_active),
                    ],
                )
                .expand_x(),
                Node::row(
                    12.0,
                    CrossAlign::Center,
                    vec![
                        Node::text(t.client_name, TextStyle::Compact, Tone::Secondary).width(LABEL_WIDTH),
                        Node::input(
                            InputFieldId::ClientName,
                            &model.client_name_input,
                            t.client_name_example,
                            None,
                            false,
                            submit_action,
                        )
                        .enabled(!is_session_active),
                    ],
                )
                .expand_x(),
            ];
            // The server's version is one more thing known of it, for as long as it says so.
            if let Some(hub) = snap.hub_software() {
                let mut row = vec![
                    Node::text(t.server_version, TextStyle::Compact, Tone::Secondary).width(LABEL_WIDTH),
                    Node::text(&hub.version, TextStyle::BodyMedium, Tone::Default),
                ];
                row.extend(software_status(&hub));
                row.push(Node::spacer());
                row.extend(software_control(&hub, Program::Hub));
                server_rows.push(Node::row(12.0, CrossAlign::Center, row).expand_x());
            }
            if !is_session_active {
                if let Some(hint) = input_hint {
                    server_rows.push(Node::text(hint, TextStyle::Caption, Tone::Warning));
                }
            }
            if let Some((note, note_tone)) = status_note {
                server_rows.push(Node::text(note, TextStyle::Caption, note_tone));
            }

            vec![Node::card(12.0, Padding::all(20.0), server_rows)
                .expand_x()
                .with_key("settings-server-card")]
        }
        SettingsSection::General => {
            // A language is named in itself, so that it can be found by one who reads no other.
            let choices = [None, Some(Lang::Zh), Some(Lang::En)];
            let language = Node::segmented(
                choices
                    .iter()
                    .map(|&choice| {
                        let name = choice.map_or(t.language_system, Lang::name);
                        (name.to_string(), Action::SetLanguage(choice))
                    })
                    .collect(),
                choices.iter().position(|&choice| choice == snap.prefs.language),
            );
            let mut general_rows = vec![
                setting_toggle_row(
                    t.p2p_title,
                    t.p2p_about,
                    snap.prefs.enable_p2p_media,
                    Action::SetEnableP2pMedia(true),
                    Action::SetEnableP2pMedia(false),
                ),
                Node::divider(),
                setting_toggle_row(
                    t.collapse_code_title,
                    t.collapse_code_about,
                    snap.prefs.collapse_otp_body,
                    Action::SetCollapseOtpBody(true),
                    Action::SetCollapseOtpBody(false),
                ),
                Node::divider(),
                Node::row(
                    12.0,
                    CrossAlign::Center,
                    vec![
                        Node::text(t.language, TextStyle::BodyMedium, Tone::Default),
                        Node::spacer(),
                        language,
                    ],
                )
                .expand_x(),
            ];
            if let Some(app) = snap.app_software() {
                general_rows.push(Node::divider());
                let mut about = vec![Node::text(t.app_version, TextStyle::BodyMedium, Tone::Default)];
                about.extend(software_status(&app));
                let mut row = vec![
                    Node::col(2.0, CrossAlign::Leading, about).expand_x(),
                    Node::spacer(),
                    Node::text(&app.version, TextStyle::BodyMedium, Tone::Secondary),
                ];
                row.extend(software_control(&app, Program::App));
                general_rows.push(Node::row(12.0, CrossAlign::Center, row).expand_x());
            }
            vec![Node::card(12.0, Padding::all(20.0), general_rows)
                .expand_x()
                .with_key("settings-general-card")]
        }
    };

    let right_detail = Node::scroll(12.0, Padding::ZERO, detail_cards)
        .expand()
        .with_key("settings-detail");

    (master, right_detail)
}

/// Wide enough for the form's labels in either language.
const LABEL_WIDTH: f64 = 96.0;

fn setting_toggle_row(
    title: &str,
    desc: &str,
    on: bool,
    act_on: Action,
    act_off: Action,
) -> Node {
    Node::row(
        12.0,
        CrossAlign::Center,
        vec![
            Node::col(
                2.0,
                CrossAlign::Leading,
                vec![
                    Node::text(title, TextStyle::BodyMedium, Tone::Default),
                    Node::paragraph(desc, TextStyle::Caption, Tone::Secondary),
                ],
            )
            .expand_x(),
            Node::spacer(),
            Node::switch(on, act_on, act_off),
        ],
    )
    .expand_x()
}
