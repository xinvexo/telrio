//! Stateless Blind APNs Stamping Relay (`telrio-hub relay`).
//!
//! Holds the App Store `.p8` signing key in memory with **zero database and zero background timers**:
//! 1. `POST /v1/attest`: Verifies an iPhone's `DCDevice` hardware token against Apple's
//!    `api.devicecheck.apple.com/v1/validate_device_token` over HTTP/2 and returns stateless
//!    `HMAC-SHA256` push tickets bound to `(sandbox, kind, device_token)`.
//! 2. `POST /v1/push`: Verifies the stateless `HMAC` ticket, enforces bounded per-IP and per-token
//!    quotas + 24h `410` dead-token negative caching, builds the APNs JSON from the PII-free
//!    `RelayPushBody` enum, pins `apns-topic` to `allowed_bundle_id`, and forwards to Apple APNs.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use telrio_proto::push::{
    derive_relay_ticket_key, issue_relay_ticket, normalize_apns_token_hex, verify_relay_ticket,
    RelayAttestRequest, RelayAttestResponse, RelayPushBody, RelayPushKind, RelayPushRequest,
    LOC_NEW_MESSAGE, PUSH_ENC_FIELD,
};
use telrio_proto::{now_unix_sec, random_nonzero_u64, DEFAULT_CALL_PUSH_TTL_SEC};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{timeout, Instant};

use crate::apns::{ApnsError, AppleH2Pool, DirectApns, PUSH_TIMEOUT};

pub const DEFAULT_RELAY_PORT: u16 = 9473;
pub const DEFAULT_ALLOWED_BUNDLE_ID: &str = "com.xinvexo.telrio";

#[derive(Debug, Clone, Copy)]
pub struct RelayLimits {
    pub max_body_bytes: usize,
    pub max_concurrent_conns: usize,
    pub token_burst_per_min: u32,
    pub token_daily_max: u32,
    pub ip_pushes_per_min: u32,
    pub ip_attests_per_min: u32,
    pub dead_token_ttl_sec: u64,
    pub max_tracked_tokens: usize,
    pub max_tracked_ips: usize,
    pub max_dead_tokens: usize,
    pub max_voip_ttl_sec: u64,
    pub max_alert_ttl_sec: u64,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 8 * 1024,
            max_concurrent_conns: 256,
            token_burst_per_min: 6,
            token_daily_max: 60,
            ip_pushes_per_min: 30,
            ip_attests_per_min: 10,
            dead_token_ttl_sec: 86_400,
            max_tracked_tokens: 8_192,
            max_tracked_ips: 4_096,
            max_dead_tokens: 4_096,
            max_voip_ttl_sec: DEFAULT_CALL_PUSH_TTL_SEC.max(60),
            max_alert_ttl_sec: 86_400,
        }
    }
}

pub struct RelayServerConfig {
    pub bind: SocketAddr,
    pub allowed_bundle_id: String,
    pub apns: Arc<DirectApns>,
    pub trust_proxy_headers: bool,
    pub limits: RelayLimits,
    pub devicecheck_endpoint_override: Option<String>,
}

struct WindowCount {
    window_start_sec: u64,
    count: u32,
}

impl WindowCount {
    fn admit(&mut self, now_sec: u64, span_sec: u64, max_count: u32) -> bool {
        if now_sec.saturating_sub(self.window_start_sec) >= span_sec {
            self.window_start_sec = now_sec;
            self.count = 0;
        }
        if self.count >= max_count {
            return false;
        }
        self.count += 1;
        true
    }
}

struct TokenQuota {
    minute: WindowCount,
    day: WindowCount,
}

struct BoundedMap<K, V> {
    cap: usize,
    order: VecDeque<K>,
    entries: HashMap<K, V>,
}

impl<K: Clone + Eq + std::hash::Hash, V> BoundedMap<K, V> {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            order: VecDeque::with_capacity(cap.min(256)),
            entries: HashMap::with_capacity(cap.min(256)),
        }
    }

    fn entry_or_insert_with(&mut self, key: K, init: impl FnOnce() -> V) -> &mut V {
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= self.cap {
                let Some(oldest) = self.order.pop_front() else { break };
                self.entries.remove(&oldest);
            }
            self.order.push_back(key.clone());
            self.entries.insert(key.clone(), init());
        }
        self.entries.get_mut(&key).expect("entry present")
    }

    fn insert(&mut self, key: K, val: V) {
        if let std::collections::hash_map::Entry::Occupied(mut occ) = self.entries.entry(key.clone()) {
            occ.insert(val);
            return;
        }
        while self.entries.len() >= self.cap {
            let Some(oldest) = self.order.pop_front() else { break };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, val);
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    fn remove(&mut self, key: &K) {
        self.entries.remove(key);
    }
}

struct GuardState {
    dead_tokens: BoundedMap<(bool, String), u64>,
    token_quotas: BoundedMap<(bool, String), TokenQuota>,
    ip_push_quotas: BoundedMap<IpAddr, WindowCount>,
    ip_attest_quotas: BoundedMap<IpAddr, WindowCount>,
}

impl GuardState {
    fn new(limits: &RelayLimits) -> Self {
        Self {
            dead_tokens: BoundedMap::new(limits.max_dead_tokens),
            token_quotas: BoundedMap::new(limits.max_tracked_tokens),
            ip_push_quotas: BoundedMap::new(limits.max_tracked_ips),
            ip_attest_quotas: BoundedMap::new(limits.max_tracked_ips),
        }
    }

    fn is_token_dead(&mut self, key: &(bool, String), now_sec: u64, ttl_sec: u64) -> bool {
        if let Some(&dead_at) = self.dead_tokens.get(key) {
            if now_sec.saturating_sub(dead_at) < ttl_sec {
                return true;
            }
            self.dead_tokens.remove(key);
        }
        false
    }

    fn mark_token_dead(&mut self, key: (bool, String), now_sec: u64) {
        self.dead_tokens.insert(key, now_sec);
    }

    fn admit_ip_attest(&mut self, ip: IpAddr, now_sec: u64, max_per_min: u32) -> bool {
        self.ip_attest_quotas
            .entry_or_insert_with(ip, || WindowCount {
                window_start_sec: now_sec,
                count: 0,
            })
            .admit(now_sec, 60, max_per_min)
    }

    fn admit_push(
        &mut self,
        ip: IpAddr,
        token_key: (bool, String),
        now_sec: u64,
        limits: &RelayLimits,
    ) -> bool {
        let ip_win = self.ip_push_quotas.entry_or_insert_with(ip, || WindowCount {
            window_start_sec: now_sec,
            count: 0,
        });
        if !ip_win.admit(now_sec, 60, limits.ip_pushes_per_min) {
            return false;
        }
        let tq = self
            .token_quotas
            .entry_or_insert_with(token_key, || TokenQuota {
                minute: WindowCount {
                    window_start_sec: now_sec,
                    count: 0,
                },
                day: WindowCount {
                    window_start_sec: now_sec,
                    count: 0,
                },
            });
        if now_sec.saturating_sub(tq.minute.window_start_sec) >= 60 {
            tq.minute.window_start_sec = now_sec;
            tq.minute.count = 0;
        }
        if now_sec.saturating_sub(tq.day.window_start_sec) >= 86_400 {
            tq.day.window_start_sec = now_sec;
            tq.day.count = 0;
        }
        if tq.minute.count >= limits.token_burst_per_min || tq.day.count >= limits.token_daily_max {
            return false;
        }
        tq.minute.count += 1;
        tq.day.count += 1;
        true
    }
}

pub struct PushRelayService {
    allowed_bundle_id: String,
    voip_topic: String,
    apns: Arc<DirectApns>,
    ticket_key: [u8; 32],
    trust_proxy_headers: bool,
    limits: RelayLimits,
    devicecheck_pool: AppleH2Pool,
    guards: StdMutex<GuardState>,
}

impl PushRelayService {
    pub fn new(cfg: RelayServerConfig) -> Result<Arc<Self>, ApnsError> {
        let bid = cfg.allowed_bundle_id.trim();
        if bid.is_empty() || bid.chars().any(char::is_control) {
            return Err(ApnsError::InvalidKey("allowed_bundle_id must not be empty".into()));
        }
        let ticket_key = derive_relay_ticket_key(
            cfg.apns.pkcs8_der(),
            cfg.apns.team_id(),
            cfg.apns.key_id(),
        );
        Ok(Arc::new(Self {
            voip_topic: format!("{bid}.voip"),
            allowed_bundle_id: bid.to_string(),
            apns: cfg.apns,
            ticket_key,
            trust_proxy_headers: cfg.trust_proxy_headers,
            limits: cfg.limits,
            devicecheck_pool: AppleH2Pool::new(cfg.devicecheck_endpoint_override),
            guards: StdMutex::new(GuardState::new(&cfg.limits)),
        }))
    }

    pub fn ticket_key(&self) -> &[u8; 32] {
        &self.ticket_key
    }

    fn devicecheck_host(sandbox: bool) -> &'static str {
        if sandbox {
            "api.development.devicecheck.apple.com"
        } else {
            "api.devicecheck.apple.com"
        }
    }

    async fn validate_apple_device_check(
        &self,
        sandbox: bool,
        dc_token: &str,
    ) -> Result<(), ApnsError> {
        let deadline = Instant::now() + PUSH_TIMEOUT;
        let jwt = self.apns.bearer_jwt().await?;
        let host = Self::devicecheck_host(sandbox);
        let uri = format!("https://{host}/v1/validate_device_token");
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let txn_id = format!("{:016x}{:016x}", random_nonzero_u64(), random_nonzero_u64());
        let body = Bytes::from(
            json!({
                "device_token": dc_token,
                "transaction_id": txn_id,
                "timestamp": now_ms,
            })
            .to_string(),
        );
        self.devicecheck_pool
            .send(self.apns.tls_connector(), sandbox, host, deadline, || {
                Request::builder()
                    .method(Method::POST)
                    .uri(&uri)
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(Full::new(body.clone()))
                    .map_err(|e| ApnsError::Transport(format!("build DeviceCheck req: {e}")))
            })
            .await
    }

    fn client_ip(&self, peer_addr: SocketAddr, headers: &HeaderMap) -> IpAddr {
        if self.trust_proxy_headers {
            if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                if let Some(Ok(ip)) = xff.split(',').next().map(|s| s.trim().parse::<IpAddr>()) {
                    return ip;
                }
            }
            if let Some(Ok(ip)) = headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().parse::<IpAddr>())
            {
                return ip;
            }
        }
        peer_addr.ip()
    }

    async fn read_bounded_body(&self, body: Incoming) -> Result<Bytes, Response<Full<Bytes>>> {
        let limited = Limited::new(body, self.limits.max_body_bytes);
        match timeout(Duration::from_secs(5), limited.collect()).await {
            Ok(Ok(collected)) => Ok(collected.to_bytes()),
            Ok(Err(_)) => Err(json_resp(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")),
            Err(_) => Err(json_resp(StatusCode::REQUEST_TIMEOUT, "body_read_timeout")),
        }
    }

    pub async fn handle_http(
        self: &Arc<Self>,
        peer_addr: SocketAddr,
        req: Request<Incoming>,
    ) -> Response<Full<Bytes>> {
        match (req.method(), req.uri().path()) {
            (&Method::GET, "/healthz") => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; charset=utf-8")
                .body(Full::new(Bytes::from_static(b"ok\n")))
                .unwrap(),
            (&Method::POST, "/v1/attest") => self.handle_attest(peer_addr, req).await,
            (&Method::POST, "/v1/push") => self.handle_push(peer_addr, req).await,
            _ => json_resp(StatusCode::NOT_FOUND, "not_found"),
        }
    }

    async fn handle_attest(
        self: &Arc<Self>,
        peer_addr: SocketAddr,
        req: Request<Incoming>,
    ) -> Response<Full<Bytes>> {
        let ip = self.client_ip(peer_addr, req.headers());
        let now_sec = now_unix_sec();
        {
            let mut g = self.guards.lock().unwrap_or_else(|e| e.into_inner());
            if !g.admit_ip_attest(ip, now_sec, self.limits.ip_attests_per_min) {
                return json_resp(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
            }
        }

        let body = match self.read_bounded_body(req.into_body()).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(attest_req) = serde_json::from_slice::<RelayAttestRequest>(&body) else {
            return json_resp(StatusCode::BAD_REQUEST, "malformed_json");
        };

        let dc_tok = attest_req.device_check_token.trim();
        if !(16..=8192).contains(&dc_tok.len()) || dc_tok.chars().any(char::is_control) {
            return json_resp(StatusCode::BAD_REQUEST, "invalid_device_check_token");
        }

        let parse_opt_tok = |opt: Option<&str>| -> Result<Option<String>, &'static str> {
            match opt.filter(|s| !s.trim().is_empty()) {
                Some(raw) => normalize_apns_token_hex(raw)
                    .map(Some)
                    .ok_or("invalid_push_token"),
                None => Ok(None),
            }
        };
        let voip_norm = match parse_opt_tok(attest_req.voip_token.as_deref()) {
            Ok(v) => v,
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, e),
        };
        let alert_norm = match parse_opt_tok(attest_req.alert_token.as_deref()) {
            Ok(v) => v,
            Err(e) => return json_resp(StatusCode::BAD_REQUEST, e),
        };
        if voip_norm.is_none() && alert_norm.is_none() {
            return json_resp(StatusCode::BAD_REQUEST, "missing_push_tokens");
        }

        match self
            .validate_apple_device_check(attest_req.sandbox, dc_tok)
            .await
        {
            Ok(()) => {
                let resp = RelayAttestResponse {
                    voip_ticket: voip_norm.and_then(|t| {
                        issue_relay_ticket(&self.ticket_key, attest_req.sandbox, RelayPushKind::Voip, &t)
                    }),
                    alert_ticket: alert_norm.and_then(|t| {
                        issue_relay_ticket(&self.ticket_key, attest_req.sandbox, RelayPushKind::Alert, &t)
                    }),
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(serde_json::to_vec(&resp).unwrap())))
                    .unwrap()
            }
            Err(ApnsError::Rejected { status, body }) => {
                log::warn!(
                    "DeviceCheck rejected attestation (sandbox={}, status={status}): {body}",
                    attest_req.sandbox
                );
                json_resp(StatusCode::FORBIDDEN, "device_check_failed")
            }
            Err(e) => {
                log::warn!("DeviceCheck upstream transport error: {e}");
                json_resp(StatusCode::BAD_GATEWAY, "device_check_unavailable")
            }
        }
    }

    async fn handle_push(
        self: &Arc<Self>,
        peer_addr: SocketAddr,
        req: Request<Incoming>,
    ) -> Response<Full<Bytes>> {
        let ip = self.client_ip(peer_addr, req.headers());
        let body = match self.read_bounded_body(req.into_body()).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(push_req) = serde_json::from_slice::<RelayPushRequest>(&body) else {
            return json_resp(StatusCode::BAD_REQUEST, "malformed_json");
        };

        let Some(norm_token) = normalize_apns_token_hex(&push_req.device_token) else {
            return json_resp(StatusCode::BAD_REQUEST, "invalid_device_token");
        };
        if let Some(cid) = push_req.collapse_id.as_deref() {
            if cid.is_empty() || cid.len() > 64 || cid.chars().any(char::is_control) {
                return json_resp(StatusCode::BAD_REQUEST, "invalid_collapse_id");
            }
        }

        let kind = push_req.body.kind();
        if !verify_relay_ticket(
            &self.ticket_key,
            push_req.sandbox,
            kind,
            &norm_token,
            &push_req.ticket,
        ) {
            return json_resp(StatusCode::FORBIDDEN, "invalid_relay_ticket");
        }
        if let Err(reason) = push_req.body.validate() {
            return json_resp(StatusCode::BAD_REQUEST, reason);
        }

        let now_sec = now_unix_sec();
        let token_key = (push_req.sandbox, norm_token.clone());
        {
            let mut g = self.guards.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_token_dead(&token_key, now_sec, self.limits.dead_token_ttl_sec) {
                return json_resp(StatusCode::GONE, "unregistered_token");
            }
            if !g.admit_push(ip, token_key.clone(), now_sec, &self.limits) {
                return json_resp(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
            }
        }

        let max_ttl = match kind {
            RelayPushKind::Voip => self.limits.max_voip_ttl_sec,
            RelayPushKind::Alert => self.limits.max_alert_ttl_sec,
        };
        let expiration = push_req
            .expiration
            .clamp(now_sec.saturating_add(1), now_sec.saturating_add(max_ttl));
        let (topic, apns_payload) = match push_req.body {
            RelayPushBody::Voip { telrio_enc } => (
                self.voip_topic.as_str(),
                json!({ PUSH_ENC_FIELD: telrio_enc }),
            ),
            RelayPushBody::SmsAlert => (
                self.allowed_bundle_id.as_str(),
                json!({
                    "aps": {
                        "alert": { "title": "Telrio", "loc-key": LOC_NEW_MESSAGE },
                        "sound": "default",
                    },
                }),
            ),
        };

        match self
            .apns
            .send_raw(
                push_req.sandbox,
                &norm_token,
                topic,
                kind.apns_push_type(),
                10,
                expiration,
                push_req.collapse_id.as_deref(),
                apns_payload,
            )
            .await
        {
            Ok(()) => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                .unwrap(),
            Err(e) if e.is_token_permanently_dead() => {
                let mut g = self.guards.lock().unwrap_or_else(|err| err.into_inner());
                g.mark_token_dead(token_key, now_unix_sec());
                json_resp(StatusCode::GONE, "unregistered_token")
            }
            Err(ApnsError::Rejected { status, .. }) => {
                log::warn!("APNs rejected relayed push (status={status})");
                let mapped = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
                json_resp(mapped, "apns_rejected")
            }
            Err(e) => {
                log::warn!("APNs relay transport error: {e}");
                json_resp(StatusCode::BAD_GATEWAY, "apns_unavailable")
            }
        }
    }
}

fn json_resp(status: StatusCode, error: &'static str) -> Response<Full<Bytes>> {
    let body = format!("{{\"ok\":false,\"error\":\"{error}\"}}");
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

pub struct BoundPushRelay {
    pub local_addr: SocketAddr,
    pub service: Arc<PushRelayService>,
    stop_tx: watch::Sender<()>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl BoundPushRelay {
    pub async fn bind_and_spawn(cfg: RelayServerConfig) -> Result<Self, String> {
        let bind_addr = cfg.bind;
        let max_conns = cfg.limits.max_concurrent_conns.max(1);
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?;
        let service = PushRelayService::new(cfg).map_err(|e| e.to_string())?;
        let svc_loop = Arc::clone(&service);
        let (stop_tx, mut stop_rx) = watch::channel(());

        let accept_task = tokio::spawn(async move {
            let active_conns = Arc::new(AtomicUsize::new(0));
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    accepted = listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else { continue };
                        if active_conns.load(Ordering::Acquire) >= max_conns {
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nodelay(true);
                        active_conns.fetch_add(1, Ordering::AcqRel);
                        let counter = Arc::clone(&active_conns);
                        let svc = Arc::clone(&svc_loop);
                        let mut conn_stop = stop_rx.clone();
                        tasks.spawn(async move {
                            struct DropCounter(Arc<AtomicUsize>);
                            impl Drop for DropCounter {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            let _guard = DropCounter(counter);
                            let io = TokioIo::new(stream);
                            let hyper_svc = service_fn(move |req| {
                                let svc = Arc::clone(&svc);
                                async move {
                                    Ok::<_, Infallible>(svc.handle_http(peer_addr, req).await)
                                }
                            });
                            let conn = http1::Builder::new()
                                .keep_alive(true)
                                .serve_connection(io, hyper_svc);
                            tokio::pin!(conn);
                            tokio::select! {
                                _ = &mut conn => {}
                                _ = conn_stop.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = timeout(Duration::from_secs(2), &mut conn).await;
                                }
                            }
                        });
                    }
                }
            }
            while tasks.join_next().await.is_some() {}
        });

        Ok(Self {
            local_addr,
            service,
            stop_tx,
            accept_task,
        })
    }

    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(());
        let _ = self.accept_task.await;
    }
}
