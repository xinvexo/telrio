//! Apple APNs Push Dispatcher supporting both:
//! 1. **Direct Mode** (`DirectApns` — holds user's own `.p8` key, signs ES256 JWT, speaks HTTP/2 directly
//!    to `api.push.apple.com` / `api.sandbox.push.apple.com`).
//! 2. **Blind Relay Mode** (`RelayApnsClient` — zero `.p8` key on `telrio-hub`; seals call envelopes
//!    with `HKDF-SHA256(client_token)` + `AES-128-GCM`, emits PII-free generic SMS wakes, and forwards
//!    through a stateless `telrio-hub relay` holding the App Store `.p8` key).

use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use rustls::pki_types::ServerName;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;
use telrio_proto::push::{
    seal_incoming_call_push, RelayAttestRequest, RelayAttestResponse, RelayPushBody, RelayPushRequest,
    LOC_CODE_TITLE, PUSH_ENC_FIELD,
};
use telrio_proto::{now_unix_sec, ActiveCallInfo, IncomingCallPushPayload, SmsRecord};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{timeout_at, Instant};
use tokio_rustls::TlsConnector;

use crate::store::PushRegistration;

const JWT_TTL_SEC: u64 = 45 * 60;
pub const MAX_ALERT_PAYLOAD_BYTES: usize = 4 * 1024;
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum ApnsError {
    #[error("invalid APNs configuration: {0}")]
    InvalidKey(String),
    #[error("APNs transport error: {0}")]
    Transport(String),
    #[error("APNs rejected push ({status}): {body}")]
    Rejected { status: u16, body: String },
}

impl ApnsError {
    pub fn is_token_permanently_dead(&self) -> bool {
        match self {
            Self::Rejected { status: 410, .. } => true,
            Self::Rejected { status: 400, body } => {
                body.contains("BadDeviceToken") || body.contains("DeviceTokenNotForTopic")
            }
            _ => false,
        }
    }

    pub fn is_invalid_relay_ticket(&self) -> bool {
        matches!(self, Self::Rejected { status: 403, body } if body.contains("invalid_relay_ticket"))
    }
}

#[derive(Clone)]
pub struct ApnsConfig {
    pub team_id: String,
    pub key_id: String,
    pub p8_pem: String,
    pub endpoint_override: Option<String>,
}

struct CachedJwt {
    token: String,
    issued_at_sec: u64,
}

type Http2Sender = http2::SendRequest<Full<Bytes>>;
type Http1Sender = http1::SendRequest<Full<Bytes>>;

/// Persistent `[production, sandbox]` HTTP/2 connection pool with single retry on idle disconnect,
/// shared by Apple APNs (`/3/device/...`) and Apple DeviceCheck (`/v1/validate_device_token`).
pub(crate) struct AppleH2Pool {
    endpoint_override: Option<String>,
    connections: [Mutex<Option<Arc<Http2Sender>>>; 2],
}

impl AppleH2Pool {
    pub(crate) fn new(endpoint_override: Option<String>) -> Self {
        Self {
            endpoint_override,
            connections: [Mutex::new(None), Mutex::new(None)],
        }
    }

    async fn connection(
        &self,
        tls_connector: &TlsConnector,
        sandbox: bool,
        host: &'static str,
    ) -> Result<Arc<Http2Sender>, ApnsError> {
        let mut slot = self.connections[usize::from(sandbox)].lock().await;
        if let Some(sender) = slot.as_ref().filter(|s| !s.is_closed()) {
            return Ok(sender.clone());
        }
        let connect_addr = match &self.endpoint_override {
            Some(ov) => ov.clone(),
            None => format!("{host}:443"),
        };
        let tcp = TcpStream::connect(&connect_addr)
            .await
            .map_err(|e| ApnsError::Transport(format!("connect {connect_addr}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from(host)
            .map_err(|e| ApnsError::Transport(format!("invalid SNI {host}: {e}")))?;
        let tls = tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| ApnsError::Transport(format!("TLS handshake {host}: {e}")))?;
        let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .map_err(|e| ApnsError::Transport(format!("HTTP/2 handshake {host}: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let sender = Arc::new(sender);
        *slot = Some(Arc::clone(&sender));
        Ok(sender)
    }

    pub(crate) async fn send(
        &self,
        tls_connector: &TlsConnector,
        sandbox: bool,
        host: &'static str,
        deadline: Instant,
        build_req: impl Fn() -> Result<Request<Full<Bytes>>, ApnsError>,
    ) -> Result<(), ApnsError> {
        let mut retry = true;
        loop {
            if Instant::now() >= deadline {
                return Err(ApnsError::Transport("request expired".into()));
            }
            let connection = timeout_at(deadline, self.connection(tls_connector, sandbox, host))
                .await
                .map_err(|_| ApnsError::Transport(format!("{host} connect timed out")))??;
            let mut sender = connection.as_ref().clone();
            let resp = match timeout_at(deadline, sender.send_request(build_req()?)).await {
                Ok(Ok(resp)) => resp,
                outcome => {
                    if let Ok(mut slot) = self.connections[usize::from(sandbox)].try_lock() {
                        if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &connection)) {
                            *slot = None;
                        }
                    }
                    match outcome {
                        Ok(Err(_)) if retry => {
                            retry = false;
                            continue;
                        }
                        Ok(Err(e)) => return Err(ApnsError::Transport(format!("{host} request: {e}"))),
                        _ => return Err(ApnsError::Transport(format!("no answer from {host}"))),
                    }
                }
            };
            let status = resp.status().as_u16();
            if (200..300).contains(&status) {
                return Ok(());
            }
            let body = timeout_at(deadline, resp.into_body().collect())
                .await
                .ok()
                .and_then(Result::ok)
                .map(|c| String::from_utf8_lossy(&c.to_bytes()).to_string())
                .unwrap_or_default();
            return Err(ApnsError::Rejected { status, body });
        }
    }
}

/// Direct `.p8` ES256 JWT signer & persistent HTTP/2 connection pool to Apple APNs.
pub struct DirectApns {
    team_id: String,
    key_id: String,
    pkcs8_der: Vec<u8>,
    signing_key: SigningKey,
    jwt_cache: Mutex<Option<CachedJwt>>,
    tls_connector: TlsConnector,
    pool: AppleH2Pool,
}

impl DirectApns {
    pub fn new(cfg: ApnsConfig) -> Result<Arc<Self>, ApnsError> {
        let pkcs8_der = parse_pkcs8_pem(&cfg.p8_pem)?;
        let signing_key = SigningKey::from_pkcs8_der(&pkcs8_der)
            .map_err(|e| ApnsError::InvalidKey(format!("{e}")))?;
        let tls_connector = telrio_tls::connector(b"h2");

        Ok(Arc::new(Self {
            team_id: cfg.team_id,
            key_id: cfg.key_id,
            pkcs8_der,
            signing_key,
            jwt_cache: Mutex::new(None),
            tls_connector,
            pool: AppleH2Pool::new(cfg.endpoint_override),
        }))
    }

    pub fn team_id(&self) -> &str {
        &self.team_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    pub fn tls_connector(&self) -> &TlsConnector {
        &self.tls_connector
    }

    pub async fn bearer_jwt(&self) -> Result<String, ApnsError> {
        let now = now_unix_sec();
        let mut guard = self.jwt_cache.lock().await;
        if let Some(cached) = guard.as_ref() {
            if now.saturating_sub(cached.issued_at_sec) < JWT_TTL_SEC {
                return Ok(cached.token.clone());
            }
        }

        let header = json!({ "alg": "ES256", "kid": self.key_id });
        let claims = json!({ "iss": self.team_id, "iat": now });
        let signing_input = format!(
            "{}.{}",
            Base64UrlUnpadded::encode_string(header.to_string().as_bytes()),
            Base64UrlUnpadded::encode_string(claims.to_string().as_bytes())
        );
        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        let jwt = format!(
            "{signing_input}.{}",
            Base64UrlUnpadded::encode_string(&sig.to_bytes())
        );
        *guard = Some(CachedJwt {
            token: jwt.clone(),
            issued_at_sec: now,
        });
        Ok(jwt)
    }

    pub fn host(sandbox: bool) -> &'static str {
        if sandbox {
            "api.sandbox.push.apple.com"
        } else {
            "api.push.apple.com"
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_raw(
        &self,
        sandbox: bool,
        device_token: &str,
        apns_topic: &str,
        push_type: &str,
        priority: u8,
        expiration: u64,
        collapse_id: Option<&str>,
        payload: serde_json::Value,
    ) -> Result<(), ApnsError> {
        let remaining = Duration::from_secs(expiration.saturating_sub(now_unix_sec()));
        let deadline = Instant::now() + PUSH_TIMEOUT.min(remaining);
        let jwt = self.bearer_jwt().await?;
        let host = Self::host(sandbox);
        let uri = format!("https://{host}/3/device/{device_token}");
        let body = Bytes::from(payload.to_string());
        self.pool
            .send(&self.tls_connector, sandbox, host, deadline, || {
                let mut builder = Request::builder()
                    .method(Method::POST)
                    .uri(&uri)
                    .header("authorization", format!("bearer {jwt}"))
                    .header("apns-topic", apns_topic)
                    .header("apns-push-type", push_type)
                    .header("apns-priority", priority.to_string())
                    .header("apns-expiration", expiration.to_string());
                if let Some(cid) = collapse_id {
                    builder = builder.header("apns-collapse-id", cid);
                }
                builder
                    .body(Full::new(body.clone()))
                    .map_err(|e| ApnsError::Transport(format!("build request: {e}")))
            })
            .await
    }
}

/* ------------------------------------------------------------------ Blind Relay Client */

struct RelayEndpoint {
    tls: bool,
    host: String,
    port: u16,
    host_header: String,
    attest_path: String,
    push_path: String,
}

impl RelayEndpoint {
    fn parse(raw: &str) -> Result<Self, ApnsError> {
        let uri: Uri = raw
            .trim()
            .parse()
            .map_err(|e| ApnsError::InvalidKey(format!("invalid relay URL: {e}")))?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => {
                return Err(ApnsError::InvalidKey(
                    "relay URL must start with https:// or http://".into(),
                ))
            }
        };
        let authority = uri
            .authority()
            .ok_or_else(|| ApnsError::InvalidKey("missing relay host".into()))?;
        let raw_host = authority.host();
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_string();
        if host.is_empty() {
            return Err(ApnsError::InvalidKey("empty relay host".into()));
        }
        let default_port = if tls { 443 } else { 80 };
        let port = authority.port_u16().unwrap_or(default_port);
        if port == 0 {
            return Err(ApnsError::InvalidKey("invalid relay port".into()));
        }
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let base_path = uri.path().trim_end_matches('/');
        Ok(Self {
            tls,
            host,
            port,
            host_header,
            attest_path: format!("{base_path}/v1/attest"),
            push_path: format!("{base_path}/v1/push"),
        })
    }
}

struct RelayApnsClient {
    endpoint: RelayEndpoint,
    tls_connector: TlsConnector,
    connection: Mutex<Option<Http1Sender>>,
}

impl RelayApnsClient {
    fn new(relay_url: &str) -> Result<Self, ApnsError> {
        Ok(Self {
            endpoint: RelayEndpoint::parse(relay_url)?,
            tls_connector: telrio_tls::connector(b"http/1.1"),
            connection: Mutex::new(None),
        })
    }

    async fn open_sender(&self) -> Result<Http1Sender, ApnsError> {
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
            .await
            .map_err(|e| {
                ApnsError::Transport(format!(
                    "connect relay {}:{}: {e}",
                    self.endpoint.host, self.endpoint.port
                ))
            })?;
        let _ = tcp.set_nodelay(true);
        if self.endpoint.tls {
            let server_name = ServerName::try_from(self.endpoint.host.clone()).map_err(|e| {
                ApnsError::Transport(format!("invalid relay SNI {}: {e}", self.endpoint.host))
            })?;
            let tls = self
                .tls_connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| ApnsError::Transport(format!("relay TLS handshake: {e}")))?;
            let (sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| ApnsError::Transport(format!("relay HTTP handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(sender)
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| ApnsError::Transport(format!("relay HTTP handshake: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(sender)
        }
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        deadline: Instant,
        req: &Req,
    ) -> Result<Resp, ApnsError> {
        let body = Bytes::from(
            serde_json::to_vec(req)
                .map_err(|e| ApnsError::Transport(format!("encode relay request: {e}")))?,
        );
        let build_req = || {
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("host", &self.endpoint.host_header)
                .header("content-type", "application/json")
                .body(Full::new(body.clone()))
                .map_err(|e| ApnsError::Transport(format!("build relay request: {e}")))
        };

        let mut retry = true;
        loop {
            if Instant::now() >= deadline {
                return Err(ApnsError::Transport("relay request expired".into()));
            }
            let mut guard = timeout_at(deadline, self.connection.lock())
                .await
                .map_err(|_| ApnsError::Transport("relay connection lock timed out".into()))?;
            if guard.as_ref().is_none_or(|s| s.is_closed()) {
                let fresh = timeout_at(deadline, self.open_sender())
                    .await
                    .map_err(|_| ApnsError::Transport("connect relay timed out".into()))??;
                *guard = Some(fresh);
            }
            let sender = guard.as_mut().expect("sender initialized");
            match timeout_at(deadline, sender.send_request(build_req()?)).await {
                Ok(Ok(resp)) => {
                    drop(guard);
                    let status = resp.status().as_u16();
                    let raw = timeout_at(deadline, resp.into_body().collect())
                        .await
                        .map_err(|_| ApnsError::Transport("relay body timed out".into()))?
                        .map_err(|e| ApnsError::Transport(format!("relay body: {e}")))?
                        .to_bytes();
                    if (200..300).contains(&status) {
                        return serde_json::from_slice(&raw).map_err(|e| {
                            ApnsError::Transport(format!("decode relay response: {e}"))
                        });
                    }
                    return Err(ApnsError::Rejected {
                        status,
                        body: String::from_utf8_lossy(&raw).into_owned(),
                    });
                }
                Ok(Err(_)) if retry => {
                    *guard = None;
                    retry = false;
                }
                Ok(Err(e)) => {
                    *guard = None;
                    return Err(ApnsError::Transport(format!("relay send_request: {e}")));
                }
                Err(_) => {
                    *guard = None;
                    return Err(ApnsError::Transport("no answer from push relay".into()));
                }
            }
        }
    }

    async fn attest(
        &self,
        reg: &PushRegistration,
        device_check_token: &str,
    ) -> Result<RelayAttestResponse, ApnsError> {
        let req = RelayAttestRequest {
            device_check_token: device_check_token.to_string(),
            voip_token: reg
                .apns_voip_token
                .clone()
                .filter(|_| reg.voip_relay_ticket.is_none()),
            alert_token: reg
                .apns_alert_token
                .clone()
                .filter(|_| reg.alert_relay_ticket.is_none()),
            sandbox: reg.sandbox,
        };
        self.post_json(&self.endpoint.attest_path, Instant::now() + PUSH_TIMEOUT, &req)
            .await
    }

    async fn push(&self, req: &RelayPushRequest) -> Result<(), ApnsError> {
        let remaining = Duration::from_secs(req.expiration.saturating_sub(now_unix_sec()));
        let deadline = Instant::now() + PUSH_TIMEOUT.min(remaining);
        let _: serde_json::Value = self
            .post_json(&self.endpoint.push_path, deadline, req)
            .await?;
        Ok(())
    }
}

/* ------------------------------------------------------------------ Unified ApnsPusher */

enum Backend {
    Direct(Arc<DirectApns>),
    Relay(Box<RelayApnsClient>),
}

pub struct ApnsPusher {
    backend: Backend,
}

impl ApnsPusher {
    pub fn new(cfg: ApnsConfig) -> Result<Arc<Self>, ApnsError> {
        Ok(Arc::new(Self {
            backend: Backend::Direct(DirectApns::new(cfg)?),
        }))
    }

    pub fn new_relay(relay_url: &str) -> Result<Arc<Self>, ApnsError> {
        Ok(Arc::new(Self {
            backend: Backend::Relay(Box::new(RelayApnsClient::new(relay_url)?)),
        }))
    }

    pub fn needs_relay_attest(&self, reg: &PushRegistration) -> bool {
        matches!(self.backend, Backend::Relay(_))
            && ((reg.apns_voip_token.is_some() && reg.voip_relay_ticket.is_none())
                || (reg.apns_alert_token.is_some() && reg.alert_relay_ticket.is_none()))
    }

    pub async fn attest_relay(
        &self,
        reg: &PushRegistration,
        device_check_token: &str,
    ) -> Result<RelayAttestResponse, ApnsError> {
        match &self.backend {
            Backend::Relay(relay) => relay.attest(reg, device_check_token).await,
            Backend::Direct(_) => Err(ApnsError::InvalidKey("not in relay mode".into())),
        }
    }

    pub async fn bearer_jwt(&self) -> Result<String, ApnsError> {
        match &self.backend {
            Backend::Direct(d) => d.bearer_jwt().await,
            Backend::Relay(_) => Err(ApnsError::InvalidKey(
                "bearer_jwt is only available in direct .p8 mode".into(),
            )),
        }
    }

    /// Announce a ringing call to a client that is not listening. What it says travels sealed
    /// under `push_key` (see `telrio_proto::push`) whichever way it goes: neither Apple nor a
    /// relay reads who is calling, and neither can announce a call of its own.
    #[allow(clippy::too_many_arguments)]
    pub async fn push_incoming_call(
        &self,
        reg: &PushRegistration,
        push_key: &[u8; 16],
        device_id: &str,
        device_boot_id: u64,
        device_state_rev: u64,
        call: &ActiveCallInfo,
        ttl_sec: u64,
    ) -> Result<(), ApnsError> {
        if call.call_id.len() > 128 || call.call_id.chars().any(char::is_control) {
            return Err(ApnsError::Transport("invalid call id for APNs payload".into()));
        }
        let collapse_id = (call.call_id.len() <= 64).then_some(call.call_id.as_str());
        let mut push_call = call.clone();
        push_call.peer_number = bounded_apns_text(&push_call.peer_number, 128);
        push_call.line_label = bounded_apns_text(&push_call.line_label, 128);
        push_call.line_number = bounded_apns_text(&push_call.line_number, 64);
        let envelope = IncomingCallPushPayload::new(
            device_id,
            device_boot_id,
            device_state_rev,
            &push_call,
            now_unix_sec(),
            ttl_sec,
        );

        let Some(voip_token) = reg.apns_voip_token.as_deref() else {
            return Ok(());
        };
        let telrio_enc = seal_incoming_call_push(push_key, &envelope)
            .map_err(|e| ApnsError::Transport(format!("seal call push: {e}")))?;
        match &self.backend {
            Backend::Direct(direct) => {
                let payload = json!({ PUSH_ENC_FIELD: telrio_enc });
                direct
                    .send_raw(
                        reg.sandbox,
                        voip_token,
                        &format!("{}.voip", reg.bundle_id),
                        "voip",
                        10,
                        envelope.expires_unix_sec,
                        collapse_id,
                        payload,
                    )
                    .await
            }
            Backend::Relay(relay) => {
                let Some(ticket) = reg.voip_relay_ticket.as_deref() else {
                    return Ok(());
                };
                relay
                    .push(&RelayPushRequest {
                        sandbox: reg.sandbox,
                        device_token: voip_token.to_string(),
                        ticket: ticket.to_string(),
                        expiration: envelope.expires_unix_sec,
                        collapse_id: collapse_id.map(str::to_owned),
                        body: RelayPushBody::Voip { telrio_enc },
                    })
                    .await
            }
        }
    }

    pub async fn push_sms(&self, reg: &PushRegistration, sms: &SmsRecord) -> Result<(), ApnsError> {
        let Some(alert_token) = reg.apns_alert_token.as_deref() else {
            return Ok(());
        };
        let expiration = now_unix_sec() + 86_400;
        match &self.backend {
            Backend::Direct(direct) => {
                let payload = direct_sms_payload(sms);
                if payload.to_string().len() > MAX_ALERT_PAYLOAD_BYTES {
                    return Err(ApnsError::Transport("APNs alert payload exceeds 4 KiB".into()));
                }
                direct
                    .send_raw(
                        reg.sandbox,
                        alert_token,
                        &reg.bundle_id,
                        "alert",
                        10,
                        expiration,
                        None,
                        payload,
                    )
                    .await
            }
            Backend::Relay(relay) => {
                let Some(ticket) = reg.alert_relay_ticket.as_deref() else {
                    return Ok(());
                };
                relay
                    .push(&RelayPushRequest {
                        sandbox: reg.sandbox,
                        device_token: alert_token.to_string(),
                        ticket: ticket.to_string(),
                        expiration,
                        collapse_id: None,
                        body: RelayPushBody::SmsAlert,
                    })
                    .await
            }
        }
    }
}

fn direct_sms_payload(sms: &SmsRecord) -> serde_json::Value {
    let cleaned = telrio_proto::clean_card_name(&sms.line_label, &sms.line_number);
    let line_tag = if !cleaned.is_empty() {
        bounded_apns_text(cleaned, 64)
    } else {
        let fallback = telrio_proto::format_card_compact("", &sms.line_number, &sms.line_iccid);
        if fallback.is_empty() {
            "SIM".to_string()
        } else {
            bounded_apns_text(&fallback, 64)
        }
    };
    let peer = bounded_apns_text(&sms.peer_number, 64);
    let otp = sms.otp_code.as_deref().map(|code| bounded_apns_text(code, 32));
    let body = bounded_apns_text(&sms.text, 1024);
    let alert = match &otp {
        Some(code) => json!({
            "title-loc-key": LOC_CODE_TITLE,
            "title-loc-args": [code, peer, line_tag],
            "body": body,
        }),
        None => json!({ "title": format!("{peer} · {line_tag}"), "body": body }),
    };
    json!({
        "aps": {
            "alert": alert,
            "sound": "default",
            "category": "SMS_REPLY",
            "mutable-content": 1,
        },
        "telrio_event": "sms",
        "seq": sms.seq,
        "device_id": bounded_apns_text(&sms.device_id, 64),
        "line_iccid": bounded_apns_text(&sms.line_iccid, 64),
        "peer_number": peer,
        "otp_code": otp,
    })
}

fn bounded_apns_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

pub fn parse_pkcs8_pem(pem: &str) -> Result<Vec<u8>, ApnsError> {
    let mut b64 = String::with_capacity(pem.len());
    let mut in_body = false;
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN ") {
            in_body = true;
            continue;
        }
        if l.starts_with("-----END ") {
            break;
        }
        if in_body && !l.is_empty() {
            b64.push_str(l);
        }
    }
    if b64.is_empty() {
        return Err(ApnsError::InvalidKey("empty PEM body".into()));
    }
    Base64::decode_vec(&b64).map_err(|e| ApnsError::InvalidKey(format!("base64 decode: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::EncodePrivateKey;

    #[tokio::test]
    async fn generates_verifiable_es256_jwt() {
        let sk = SigningKey::from_slice(&[0x55u8; 32]).unwrap();
        let pkcs8 = sk.to_pkcs8_der().unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            Base64::encode_string(pkcs8.as_bytes())
        );
        let vk = *sk.verifying_key();

        let pusher = ApnsPusher::new(ApnsConfig {
            team_id: "TEAM123456".into(),
            key_id: "KEY9876543".into(),
            p8_pem: pem,
            endpoint_override: None,
        })
        .unwrap();

        let jwt1 = pusher.bearer_jwt().await.unwrap();
        let jwt2 = pusher.bearer_jwt().await.unwrap();
        assert_eq!(jwt1, jwt2, "JWT must be cached across rapid pushes");

        let parts: Vec<&str> = jwt1.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signed = format!("{}.{}", parts[0], parts[1]);
        let sig = Base64UrlUnpadded::decode_vec(parts[2]).unwrap();
        assert_eq!(sig.len(), 64);

        let parsed_sig = Signature::from_slice(&sig).unwrap();
        vk.verify(signed.as_bytes(), &parsed_sig).unwrap();
    }

    #[test]
    fn long_sms_notification_is_bounded_and_utf8_safe() {
        let sms = SmsRecord {
            seq: 7,
            device_id: "node\0".repeat(100),
            otp_code: Some("123456\0".repeat(20)),
            remote_id: "remote".into(),
            line_iccid: "8944\0".repeat(100),
            line_number: "+123".into(),
            line_label: "SIM\0".repeat(100),
            direction: telrio_proto::SmsDirection::In,
            peer_number: "+441234567890\0".repeat(100),
            text: "验证码\0".repeat(5000),
            timestamp_sec: 1,
        };
        let payload = direct_sms_payload(&sms);
        let encoded = payload.to_string();
        assert!(encoded.len() <= MAX_ALERT_PAYLOAD_BYTES);
        assert!(encoded.contains("验证码"));
        // A message with a code is titled by a sentence's name and what fills it: the phone
        // says it in its own language.
        let alert = &payload["aps"]["alert"];
        assert_eq!(alert["title-loc-key"], LOC_CODE_TITLE);
        assert_eq!(alert["title-loc-args"].as_array().map(Vec::len), Some(3));
        assert!(alert.get("title").is_none());

        let plain = SmsRecord { otp_code: None, peer_number: "10086".into(), line_label: "UK".into(), ..sms };
        let alert = &direct_sms_payload(&plain)["aps"]["alert"];
        assert_eq!(alert["title"], "10086 · UK");
        assert!(alert.get("title-loc-key").is_none());
    }

    #[test]
    fn parses_relay_endpoints_via_standard_http_uri() {
        let ep1 = RelayEndpoint::parse("https://push.telrio.io/").unwrap();
        assert!(ep1.tls);
        assert_eq!(ep1.host, "push.telrio.io");
        assert_eq!(ep1.port, 443);
        assert_eq!(ep1.push_path, "/v1/push");

        let ep2 = RelayEndpoint::parse("http://127.0.0.1:19473/relay/").unwrap();
        assert!(!ep2.tls);
        assert_eq!(ep2.host, "127.0.0.1");
        assert_eq!(ep2.port, 19473);
        assert_eq!(ep2.attest_path, "/relay/v1/attest");

        assert!(RelayEndpoint::parse("ws://push.telrio.io").is_err());
    }
}
