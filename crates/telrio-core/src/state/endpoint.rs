//! The check behind a client's server form, connection state view humanization
//! (`ConnectionState` / `ConnectionView`), and persisted client preferences (`ClientPreferences`).

use serde::{Deserialize, Serialize};
pub use telrio_proto::{HubEndpoint, DEFAULT_HUB_PORT};

use super::ProjectedSoftware;
use crate::text::{t, Lang};

pub fn humanize_link_error(err: &str) -> &str {
    let t = t();
    match err {
        "connect_timeout" => t.link_connect_timeout,
        "auth_reply_timeout" => t.link_auth_reply_timeout,
        "hub_silent" => t.link_hub_silent,
        "network_changed" => t.link_network_changed,
        "closed" => t.link_closed,
        "write_error"
        | "ping_write_error"
        | "audio_write_error"
        | "send_auth"
        | "resume_ping_error" => t.link_write_error,
        other => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionView {
    pub is_session_active: bool,
    pub apns_enabled: bool,
    pub badge_text: String,
    pub status_notice: Option<String>,
    /// The hub's version and where it stands with the releases, for as long as the hub
    /// says so.
    pub software: Option<ProjectedSoftware>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    #[default]
    Unconfigured,
    Disconnected,
    Kicked { by_client_name: String },
    Connecting,
    Connected { demo_mode: bool },
    AuthFailed(String),
    Reconnecting { attempt: u32, last_error: String },
}

impl ConnectionState {
    pub const fn is_session_active(&self) -> bool {
        matches!(
            self,
            Self::Connecting | Self::Connected { .. } | Self::Reconnecting { .. }
        )
    }

    pub fn badge_text(&self) -> &'static str {
        let t = t();
        match self {
            Self::Unconfigured => t.conn_unconfigured,
            Self::Disconnected => t.conn_disconnected,
            Self::Kicked { .. } => t.conn_kicked,
            Self::Connecting => t.conn_connecting,
            Self::Connected { demo_mode: true } => t.conn_demo,
            Self::Connected { demo_mode: false } => t.conn_connected,
            Self::AuthFailed(_) => t.conn_auth_failed,
            Self::Reconnecting { .. } => t.conn_reconnecting,
        }
    }

    pub fn status_notice(&self) -> Option<String> {
        let t = t();
        match self {
            Self::Kicked { by_client_name } => Some(t.conn_kicked_notice(by_client_name)),
            Self::AuthFailed(_) => Some(t.conn_auth_failed_notice.into()),
            Self::Reconnecting {
                attempt,
                last_error,
            } => Some(t.conn_reconnecting_notice(humanize_link_error(last_error), attempt)),
            Self::Unconfigured
            | Self::Disconnected
            | Self::Connecting
            | Self::Connected { .. } => None,
        }
    }

    pub fn view(&self) -> ConnectionView {
        ConnectionView {
            is_session_active: self.is_session_active(),
            apns_enabled: false,
            badge_text: self.badge_text().to_string(),
            status_notice: self.status_notice(),
            software: None,
        }
    }
}

/// Whether the fields of a client's server form can be connected with, and the word the form
/// has for it when they cannot: the one check behind the form of every client.
pub fn validate_server_inputs(raw_host: &str, raw_port: &str, raw_token: &str) -> (bool, Option<&'static str>) {
    let host = raw_host.trim();
    let port = raw_port.trim();

    let host_ok = HubEndpoint::validate_host(host).is_ok();
    let port_ok = HubEndpoint::parse_port(port).is_ok();

    let hint = if !host.is_empty() && !host_ok {
        let looks_like_host_port = !host.starts_with('[')
            && (host.contains('.')
                || host.rsplit_once(':').is_some_and(|(h, p)| {
                    !h.contains(':') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
                }));
        if host.contains("://") || host.contains('/') || looks_like_host_port {
            Some(t().hint_host_only)
        } else {
            None
        }
    } else if !port.is_empty() && !port_ok {
        Some(t().hint_port_range)
    } else {
        None
    };

    (host_ok && port_ok && !raw_token.trim().is_empty(), hint)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientPreferences {
    /// The hub's address, as the fields of the server form: `endpoint` is the three together.
    pub hub_host: String,
    pub hub_port: u16,
    pub hub_tls: bool,
    pub token: String,
    pub client_id: String,
    pub client_name: String,
    pub auto_connect: bool,
    pub collapse_otp_body: bool,
    pub enable_p2p_media: bool,
    pub selected_device_id: String,
    pub selected_line_iccid: String,
    /// The language chosen in the client's own settings; `None` leaves it to the system. Only
    /// a client whose system offers no language setting of its own for it has the choice (the
    /// desktop): on a phone the system's setting for the app decides.
    pub language: Option<Lang>,
}

impl ClientPreferences {
    pub fn endpoint(&self) -> Result<HubEndpoint, String> {
        HubEndpoint::new(&self.hub_host, self.hub_port, self.hub_tls)
    }
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            hub_host: String::new(),
            hub_port: DEFAULT_HUB_PORT,
            hub_tls: false,
            token: String::new(),
            client_id: format!("client-{:016x}", telrio_proto::random_nonzero_u64()),
            client_name: "Telrio Client".to_string(),
            auto_connect: true,
            collapse_otp_body: true,
            enable_p2p_media: true,
            selected_device_id: String::new(),
            selected_line_iccid: String::new(),
            language: None,
        }
    }
}
