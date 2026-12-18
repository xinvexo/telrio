//! Stateless blind APNs stamping relay (`telrio-hub relay`).
//!
//! Holds the App Store `.p8` APNs key in memory with no database and no request logs:
//! - `POST /v1/attest`: Verifies an iOS App Attest object offline against Apple's root CA
//!   (`attest`) and returns stateless `HMAC-SHA256` push tickets bound to `(sandbox, kind, token)`.
//! - `POST /v1/push`: Verifies the HMAC ticket, enforces per-source (IPv4 or IPv6 `/64`) and
//!   per-token rate limits, caches `410`/invalid tokens for 24h, and caps hourly Apple rejections
//!   before restricting delivery to previously accepted tokens.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use telrio_proto::push::{
    derive_relay_ticket_key, issue_relay_ticket, normalize_apns_token_hex, relay_attest_client_data_hash,
    verify_relay_ticket, RelayAttestRequest, RelayAttestResponse, RelayPushBody, RelayPushKind, RelayPushRequest,
    LOC_NEW_MESSAGE, PUSH_ENC_FIELD,
};
use telrio_proto::{now_unix_sec, DEFAULT_CALL_PUSH_TTL_SEC};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::apns::{ApnsError, DirectApns};
use crate::attest::AppAttest;

pub const DEFAULT_RELAY_PORT: u16 = 9473;
pub const DEFAULT_ALLOWED_BUNDLE_ID: &str = "com.xinvexo.telrio";

const MINUTE: u64 = 60;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

#[derive(Debug, Clone, Copy)]
pub struct RelayLimits {
    /// Maximum HTTP request body size (an App Attest payload is ~8 KiB).
    pub max_body_bytes: usize,
    pub max_concurrent_conns: usize,
    /// Per-minute limits for a single source (an IPv4 address or an IPv6 `/64` prefix).
    pub source_attests_per_min: u32,
    pub source_pushes_per_min: u32,
    /// Per-token push limits.
    pub token_pushes_per_min: u32,
    pub token_pushes_per_day: u32,
    /// Maximum hourly Apple rejections (including in-flight unproven tokens) before delivery
    /// is restricted to previously accepted tokens.
    pub refusals_per_hour: u32,
    /// Negative-cache TTL for tokens rejected by Apple.
    pub dead_token_ttl_sec: u64,
    pub max_tracked_sources: usize,
    pub max_tracked_tokens: usize,
    pub max_voip_ttl_sec: u64,
    pub max_alert_ttl_sec: u64,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 16 * 1024,
            max_concurrent_conns: 256,
            source_attests_per_min: 10,
            source_pushes_per_min: 30,
            token_pushes_per_min: 6,
            token_pushes_per_day: 60,
            refusals_per_hour: 20,
            dead_token_ttl_sec: DAY,
            max_tracked_sources: 4_096,
            max_tracked_tokens: 8_192,
            max_voip_ttl_sec: DEFAULT_CALL_PUSH_TTL_SEC.max(60),
            max_alert_ttl_sec: DAY,
        }
    }
}

pub struct RelayServerConfig {
    pub bind: SocketAddr,
    pub allowed_bundle_id: String,
    pub apns: Arc<DirectApns>,
    pub trust_proxy_headers: bool,
    pub limits: RelayLimits,
    /// Optional custom DER root CA for App Attest verification in tests.
    pub attest_root_override: Option<Vec<u8>>,
}

/// Fixed-duration rate-limit counter window.
#[derive(Clone, Copy)]
struct Window {
    since: u64,
    count: u32,
}

impl Window {
    const fn new(now: u64) -> Self {
        Self { since: now, count: 0 }
    }

    /// Returns a mutable reference to the counter, resetting the window if `span` elapsed.
    fn of(&mut self, now: u64, span: u64) -> &mut u32 {
        if now.saturating_sub(self.since) >= span {
            *self = Self::new(now);
        }
        &mut self.count
    }

    /// Increments the counter and returns `true` if still below `max`.
    fn admit(&mut self, now: u64, span: u64, max: u32) -> bool {
        let count = self.of(now, span);
        let room = *count < max;
        *count += u32::from(room);
        room
    }
}

/// Per-source minute counters.
struct Source {
    attests: Window,
    pushes: Window,
}

/// `(sandbox, normalized_token_hex)`.
type TokenKey = (bool, String);

/// Per-token rate counters and last known APNs status.
#[derive(Clone, Copy)]
struct Token {
    minute: Window,
    day: Window,
    standing: Standing,
}

impl Token {
    const fn new(now: u64) -> Self {
        Self { minute: Window::new(now), day: Window::new(now), standing: Standing::Unproven }
    }
}

/// Last observed APNs status for a device token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// No APNs response observed yet.
    Unproven,
    /// At least one push was accepted by APNs.
    Taken,
    /// Rejected as unregistered or invalid by APNs at the given Unix timestamp.
    Refused(u64),
}

/// Classified APNs delivery outcome.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Taken,
    /// Token is unregistered or invalid (`410` or `BadDeviceToken`).
    NoSuchToken,
    /// Other 4xx rejection from APNs.
    Refused,
    /// Upstream 5xx or transport timeout/error.
    Unanswered,
}

impl Verdict {
    fn of(outcome: &Result<(), ApnsError>) -> Self {
        match outcome {
            Ok(()) => Self::Taken,
            Err(e) if e.is_token_permanently_dead() => Self::NoSuchToken,
            Err(ApnsError::Rejected { status: 400..=499, .. }) => Self::Refused,
            Err(_) => Self::Unanswered,
        }
    }
}

/// Local admission failure reason.
enum Held {
    /// Cached dead token within `dead_token_ttl_sec`.
    NoSuchToken,
    /// Source or token rate quota exceeded.
    RateLimited,
    /// Hourly APNs rejection budget exhausted for unproven tokens.
    Wary,
}

/// Fixed-capacity FIFO-evicting map.
struct Bounded<K, V> {
    cap: usize,
    order: VecDeque<K>,
    entries: HashMap<K, V>,
}

impl<K: Clone + Eq + Hash, V> Bounded<K, V> {
    fn new(cap: usize) -> Self {
        Self { cap: cap.max(1), order: VecDeque::new(), entries: HashMap::new() }
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    fn entry(&mut self, key: &K, new: impl FnOnce() -> V) -> &mut V {
        if !self.entries.contains_key(key) {
            while self.entries.len() >= self.cap {
                let Some(first) = self.order.pop_front() else { break };
                self.entries.remove(&first);
            }
            self.order.push_back(key.clone());
        }
        self.entries.entry(key.clone()).or_insert_with(new)
    }
}

struct Guards {
    sources: Bounded<IpAddr, Source>,
    tokens: Bounded<TokenKey, Token>,
    /// Settled APNs rejections in the current hour.
    refusals: Window,
    /// In-flight pushes for unproven tokens.
    unanswered: u32,
}

impl Guards {
    fn new(limits: &RelayLimits) -> Self {
        Self {
            sources: Bounded::new(limits.max_tracked_sources),
            tokens: Bounded::new(limits.max_tracked_tokens),
            refusals: Window::new(0),
            unanswered: 0,
        }
    }

    fn source(&mut self, source: IpAddr, now: u64) -> &mut Source {
        self.sources.entry(&source, || Source { attests: Window::new(now), pushes: Window::new(now) })
    }

    fn token(&mut self, key: &TokenKey, now: u64) -> &mut Token {
        self.tokens.entry(key, || Token::new(now))
    }

    fn admit_attest(&mut self, source: IpAddr, now: u64, limits: &RelayLimits) -> bool {
        self.source(source, now).attests.admit(now, MINUTE, limits.source_attests_per_min)
    }

    /// Checks quotas and negative cache for `key`, returning `Ok(proven)` if admitted.
    ///
    /// Evaluates against a stack copy of `Token` and only mutates `self.tokens` / `self.sources`
    /// when admitted, so rejected pushes never evict known entries or consume unrelated quotas.
    fn admit_push(&mut self, source: IpAddr, key: &TokenKey, now: u64, limits: &RelayLimits) -> Result<bool, Held> {
        let mut token = self.tokens.get(key).copied().unwrap_or(Token::new(now));
        if let Standing::Refused(at) = token.standing {
            if now.saturating_sub(at) < limits.dead_token_ttl_sec {
                return Err(Held::NoSuchToken);
            }
            token.standing = Standing::Unproven;
        }
        let proven = token.standing == Standing::Taken;
        if !proven && *self.refusals.of(now, HOUR) + self.unanswered >= limits.refusals_per_hour {
            return Err(Held::Wary);
        }
        if !token.minute.admit(now, MINUTE, limits.token_pushes_per_min)
            || !token.day.admit(now, DAY, limits.token_pushes_per_day)
            || !self.source(source, now).pushes.admit(now, MINUTE, limits.source_pushes_per_min)
        {
            return Err(Held::RateLimited);
        }
        *self.token(key, now) = token;
        self.unanswered += u32::from(!proven);
        Ok(proven)
    }

    /// Records the APNs response for an admitted push.
    fn settle(&mut self, key: &TokenKey, proven: bool, verdict: Verdict, now: u64) {
        let standing = &mut self.token(key, now).standing;
        match verdict {
            Verdict::Taken => *standing = Standing::Taken,
            Verdict::NoSuchToken => *standing = Standing::Refused(now),
            Verdict::Refused | Verdict::Unanswered => {}
        }
        self.unanswered -= u32::from(!proven);
        if matches!(verdict, Verdict::NoSuchToken | Verdict::Refused) {
            *self.refusals.of(now, HOUR) += 1;
        }
    }
}

struct PushRelayService {
    topic: String,
    voip_topic: String,
    apns: Arc<DirectApns>,
    attest: AppAttest,
    ticket_key: [u8; 32],
    trust_proxy_headers: bool,
    limits: RelayLimits,
    guards: Mutex<Guards>,
}

impl PushRelayService {
    fn new(cfg: RelayServerConfig) -> Result<Arc<Self>, ApnsError> {
        let bundle_id = cfg.allowed_bundle_id.trim();
        if bundle_id.is_empty() || bundle_id.chars().any(char::is_control) {
            return Err(ApnsError::InvalidKey("allowed_bundle_id must not be empty".into()));
        }
        let team_id = cfg.apns.team_id();
        let attest = match &cfg.attest_root_override {
            Some(root) => AppAttest::under(root, team_id, bundle_id)
                .ok_or_else(|| ApnsError::InvalidKey("the attestation root is not an authority's certificate".into()))?,
            None => AppAttest::new(team_id, bundle_id),
        };
        Ok(Arc::new(Self {
            topic: bundle_id.to_string(),
            voip_topic: format!("{bundle_id}.voip"),
            attest,
            ticket_key: derive_relay_ticket_key(cfg.apns.pkcs8_der(), team_id, cfg.apns.key_id()),
            apns: cfg.apns,
            trust_proxy_headers: cfg.trust_proxy_headers,
            limits: cfg.limits,
            guards: Mutex::new(Guards::new(&cfg.limits)),
        }))
    }

    fn guards(&self) -> MutexGuard<'_, Guards> {
        self.guards.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves the normalized client source key from the TCP peer or `X-Forwarded-For`.
    fn source(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let said = self.trust_proxy_headers.then(|| forwarded_for(headers)).flatten();
        subscriber(said.unwrap_or(peer.ip()))
    }

    async fn read_body(&self, body: Incoming) -> Result<Bytes, Response<Full<Bytes>>> {
        let limited = Limited::new(body, self.limits.max_body_bytes);
        match timeout(Duration::from_secs(5), limited.collect()).await {
            Ok(Ok(collected)) => Ok(collected.to_bytes()),
            Ok(Err(_)) => Err(refusal(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")),
            Err(_) => Err(refusal(StatusCode::REQUEST_TIMEOUT, "body_read_timeout")),
        }
    }

    async fn handle_http(self: &Arc<Self>, peer: SocketAddr, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let source = self.source(peer, req.headers());
        match (req.method(), req.uri().path()) {
            (&Method::GET, "/healthz") => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; charset=utf-8")
                .body(Full::new(Bytes::from_static(b"ok\n")))
                .unwrap(),
            (&Method::POST, "/v1/attest") => self.handle_attest(source, req).await,
            (&Method::POST, "/v1/push") => self.handle_push(source, req).await,
            _ => refusal(StatusCode::NOT_FOUND, "not_found"),
        }
    }

    async fn handle_attest(&self, source: IpAddr, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let now = now_unix_sec();
        if !self.guards().admit_attest(source, now, &self.limits) {
            return refusal(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        }
        let body = match self.read_body(req.into_body()).await {
            Ok(body) => body,
            Err(resp) => return resp,
        };
        let Ok(req) = serde_json::from_slice::<RelayAttestRequest>(&body) else {
            return refusal(StatusCode::BAD_REQUEST, "malformed_json");
        };
        let (voip, alert) = (req.voip_token.as_deref(), req.alert_token.as_deref());
        let Some(said) = relay_attest_client_data_hash(req.sandbox, voip, alert) else {
            return refusal(StatusCode::BAD_REQUEST, "invalid_push_tokens");
        };
        let Ok(attestation) = Base64::decode_vec(req.attestation.trim()) else {
            return refusal(StatusCode::BAD_REQUEST, "invalid_attestation");
        };
        if let Err(why) = self.attest.verify(&attestation, req.sandbox, &said, Duration::from_secs(now)) {
            log::warn!("attestation refused: {why}");
            let body = json!({ "ok": false, "error": "attestation_refused", "reason": why.to_string() });
            return json_response(StatusCode::FORBIDDEN, body.to_string());
        }
        let ticket = |kind, token: Option<&str>| issue_relay_ticket(&self.ticket_key, req.sandbox, kind, token?);
        let tickets = RelayAttestResponse {
            voip_ticket: ticket(RelayPushKind::Voip, voip),
            alert_ticket: ticket(RelayPushKind::Alert, alert),
        };
        json_response(StatusCode::OK, serde_json::to_string(&tickets).unwrap())
    }

    async fn handle_push(self: &Arc<Self>, source: IpAddr, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let body = match self.read_body(req.into_body()).await {
            Ok(body) => body,
            Err(resp) => return resp,
        };
        let Ok(push) = serde_json::from_slice::<RelayPushRequest>(&body) else {
            return refusal(StatusCode::BAD_REQUEST, "malformed_json");
        };
        let Some(token) = normalize_apns_token_hex(&push.device_token) else {
            return refusal(StatusCode::BAD_REQUEST, "invalid_device_token");
        };
        if let Some(id) = push.collapse_id.as_deref() {
            if id.is_empty() || id.len() > 64 || id.chars().any(char::is_control) {
                return refusal(StatusCode::BAD_REQUEST, "invalid_collapse_id");
            }
        }
        let kind = push.body.kind();
        if !verify_relay_ticket(&self.ticket_key, push.sandbox, kind, &token, &push.ticket) {
            return refusal(StatusCode::FORBIDDEN, "invalid_relay_ticket");
        }
        if let Err(reason) = push.body.validate() {
            return refusal(StatusCode::BAD_REQUEST, reason);
        }

        let now = now_unix_sec();
        let key = (push.sandbox, token);
        let proven = match self.guards().admit_push(source, &key, now, &self.limits) {
            Ok(proven) => proven,
            Err(Held::NoSuchToken) => return refusal(StatusCode::GONE, "unregistered_token"),
            Err(Held::RateLimited) => return refusal(StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            Err(Held::Wary) => return refusal(StatusCode::SERVICE_UNAVAILABLE, "apple_refusals"),
        };

        let max_ttl = match kind {
            RelayPushKind::Voip => self.limits.max_voip_ttl_sec,
            RelayPushKind::Alert => self.limits.max_alert_ttl_sec,
        };
        let expiration = push.expiration.clamp(now.saturating_add(1), now.saturating_add(max_ttl));
        let payload = match push.body {
            RelayPushBody::Voip { telrio_enc } => json!({ PUSH_ENC_FIELD: telrio_enc }),
            RelayPushBody::SmsAlert => json!({
                "aps": {
                    "alert": { "title": "Telrio", "loc-key": LOC_NEW_MESSAGE },
                    "sound": "default",
                },
            }),
        };

        // Spawn APNs delivery so `settle` always runs even if the HTTP caller disconnects early.
        let (relay, collapse_id) = (Arc::clone(self), push.collapse_id);
        let sent = tokio::spawn(async move {
            let topic = match kind {
                RelayPushKind::Voip => &relay.voip_topic,
                RelayPushKind::Alert => &relay.topic,
            };
            let (sandbox, token) = (key.0, key.1.as_str());
            let outcome = relay
                .apns
                .send_raw(sandbox, token, topic, kind.apns_push_type(), 10, expiration, collapse_id.as_deref(), payload)
                .await;
            let verdict = Verdict::of(&outcome);
            relay.guards().settle(&key, proven, verdict, now_unix_sec());
            (verdict, outcome)
        });
        match sent.await {
            Ok((Verdict::Taken, _)) => json_response(StatusCode::OK, "{\"ok\":true}".into()),
            Ok((Verdict::NoSuchToken, _)) => refusal(StatusCode::GONE, "unregistered_token"),
            Ok((_, Err(ApnsError::Rejected { status, .. }))) => {
                log::warn!("APNs rejected relayed push (status={status})");
                refusal(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY), "apns_rejected")
            }
            Ok((_, outcome)) => {
                if let Err(e) = outcome {
                    log::warn!("APNs relay transport error: {e}");
                }
                refusal(StatusCode::BAD_GATEWAY, "apns_unavailable")
            }
            Err(_) => refusal(StatusCode::BAD_GATEWAY, "apns_unavailable"),
        }
    }
}

/// Parses the last address in `X-Forwarded-For` (appended by the reverse proxy), ignoring
/// any preceding client-supplied entries.
fn forwarded_for(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    last.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
}

/// Normalizes an IP for rate limiting: exact IPv4 (including IPv4-mapped IPv6) or IPv6 `/64`.
fn subscriber(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & !u128::from(u64::MAX))),
        ip => ip,
    }
}

fn json_response(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn refusal(status: StatusCode, error: &'static str) -> Response<Full<Bytes>> {
    json_response(status, format!("{{\"ok\":false,\"error\":\"{error}\"}}"))
}

pub struct BoundPushRelay {
    pub local_addr: SocketAddr,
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
        let svc_loop = PushRelayService::new(cfg).map_err(|e| e.to_string())?;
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
            stop_tx,
            accept_task,
        })
    }

    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(());
        let _ = self.accept_task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guards(limits: &RelayLimits) -> Guards {
        Guards::new(limits)
    }

    fn token(name: &str) -> TokenKey {
        (false, name.to_string())
    }

    #[test]
    fn every_address_of_an_ipv6_subscriber_is_one_source() {
        let ip = |text: &str| subscriber(text.parse().unwrap());
        assert_eq!(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), ip("2001:db8:1:2::1"));
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_eq!(ip("203.0.113.7"), "203.0.113.7".parse::<IpAddr>().unwrap());
        assert_ne!(ip("203.0.113.7"), ip("203.0.113.8"));
        // An IPv4 address written as an IPv6 one is the IPv4 address.
        assert_eq!(ip("::ffff:203.0.113.7"), ip("203.0.113.7"));

        // So a holder of a /64 asks for tickets as one, however it changes its address.
        let limits = RelayLimits { source_attests_per_min: 3, ..RelayLimits::default() };
        let mut g = guards(&limits);
        let admitted = (0..10u16).filter(|n| g.admit_attest(ip(&format!("2001:db8:1:2::{n:x}")), 1_000, &limits)).count();
        assert_eq!(admitted, 3);
        assert!(g.admit_attest(ip("2001:db8:1:3::1"), 1_000, &limits));
        assert!(!g.admit_attest(ip("2001:db8:1:2::ffff"), 1_059, &limits));
        assert!(g.admit_attest(ip("2001:db8:1:2::ffff"), 1_060, &limits));
    }

    #[test]
    fn a_token_and_a_source_send_what_they_may_and_a_refused_token_rests_a_day() {
        let limits = RelayLimits {
            source_pushes_per_min: 5,
            token_pushes_per_min: 2,
            token_pushes_per_day: 3,
            ..RelayLimits::default()
        };
        let mut g = guards(&limits);
        let (hub, other) = ("203.0.113.7".parse().unwrap(), "203.0.113.8".parse().unwrap());
        let push = |g: &mut Guards, source, name: &str, now| {
            let admitted = g.admit_push(source, &token(name), now, &limits);
            if let Ok(proven) = admitted {
                g.settle(&token(name), proven, Verdict::Taken, now);
            }
            admitted.is_ok()
        };

        // Two in a minute for a token, three in a day, wherever they come from.
        assert!(push(&mut g, hub, "a", 0) && push(&mut g, hub, "a", 1));
        assert!(!push(&mut g, other, "a", 2));
        assert!(push(&mut g, other, "a", 60));
        assert!(!push(&mut g, other, "a", 120));
        assert!(push(&mut g, other, "a", DAY));

        // Five in a minute from a source, whatever the tokens.
        let sent = (0..8).filter(|n| push(&mut g, hub, &format!("t{n}"), 200)).count();
        assert_eq!(sent, 5);
        assert!(!push(&mut g, hub, "t8", 259));
        assert!(push(&mut g, hub, "t8", 260));

        // A token Apple refused is not asked about for a day, then once more.
        let dead = token("dead");
        let proven = g.admit_push(other, &dead, 300, &limits).ok().unwrap();
        g.settle(&dead, proven, Verdict::NoSuchToken, 300);
        assert!(matches!(g.admit_push(other, &dead, 301, &limits), Err(Held::NoSuchToken)));
        assert!(matches!(g.admit_push(other, &dead, 299 + DAY, &limits), Err(Held::NoSuchToken)));
        assert!(g.admit_push(other, &dead, 300 + DAY, &limits).is_ok());
    }

    #[test]
    fn what_apple_may_refuse_in_an_hour_is_bounded_and_what_it_has_taken_goes_on() {
        let limits = RelayLimits { refusals_per_hour: 2, source_pushes_per_min: 100, ..RelayLimits::default() };
        let mut g = guards(&limits);
        let hub: IpAddr = "203.0.113.7".parse().unwrap();
        let admit = |g: &mut Guards, name: &str, now| g.admit_push(hub, &token(name), now, &limits);

        // Two tokens Apple has said nothing of are asked about at one time, and no third:
        // each may be refused.
        assert!(matches!(admit(&mut g, "a", 0), Ok(false)));
        assert!(matches!(admit(&mut g, "b", 0), Ok(false)));
        assert!(matches!(admit(&mut g, "c", 0), Err(Held::Wary)));
        // One is taken: it was no refusal, and the third may be asked about.
        g.settle(&token("a"), false, Verdict::Taken, 1);
        assert!(matches!(admit(&mut g, "c", 1), Ok(false)));
        // Apple did not answer for one: no refusal either.
        g.settle(&token("b"), false, Verdict::Unanswered, 2);
        assert!(matches!(admit(&mut g, "b", 2), Ok(false)));

        // Both are refused: the hour's two. No token Apple has not taken is asked about now,
        // while the one it has taken is sent to as before.
        g.settle(&token("b"), false, Verdict::NoSuchToken, 3);
        g.settle(&token("c"), false, Verdict::NoSuchToken, 3);
        assert!(matches!(admit(&mut g, "d", 4), Err(Held::Wary)));
        assert!(matches!(admit(&mut g, "a", 4), Ok(true)));
        g.settle(&token("a"), true, Verdict::Taken, 4);
        assert!(matches!(admit(&mut g, "d", HOUR - 1), Err(Held::Wary)));

        // The next hour begins anew. A refusal of a token Apple had taken counts in it too.
        assert!(matches!(admit(&mut g, "d", HOUR), Ok(false)));
        g.settle(&token("d"), false, Verdict::Taken, HOUR);
        assert!(matches!(admit(&mut g, "a", HOUR), Ok(true)));
        g.settle(&token("a"), true, Verdict::NoSuchToken, HOUR);
        assert!(matches!(admit(&mut g, "d", HOUR + 60), Ok(true)));
        g.settle(&token("d"), true, Verdict::Refused, HOUR + 60);
        assert!(matches!(admit(&mut g, "e", HOUR + 61), Err(Held::Wary)));

        // A push Apple has yet to answer as an hour ends may be a refusal in the next one,
        // and is counted there until it is answered.
        assert!(matches!(admit(&mut g, "e", 2 * HOUR), Ok(false)));
        g.settle(&token("e"), false, Verdict::Taken, 2 * HOUR);
        assert!(matches!(admit(&mut g, "f", 3 * HOUR - 1), Ok(false)));
        assert!(matches!(admit(&mut g, "g", 3 * HOUR), Ok(false)));
        assert!(matches!(admit(&mut g, "h", 3 * HOUR), Err(Held::Wary)));
        g.settle(&token("f"), false, Verdict::NoSuchToken, 3 * HOUR + 1);
        g.settle(&token("g"), false, Verdict::Taken, 3 * HOUR + 1);
        assert!(matches!(admit(&mut g, "h", 3 * HOUR + 1), Ok(false)));
        g.settle(&token("h"), false, Verdict::NoSuchToken, 3 * HOUR + 2);
        assert!(matches!(admit(&mut g, "i", 3 * HOUR + 2), Err(Held::Wary)));
    }

    #[test]
    fn a_push_that_is_held_leaves_nothing_behind() {
        // Room for two tokens, and they are known: one Apple has taken, one it has refused,
        // which was the hour's one refusal.
        let limits = RelayLimits {
            max_tracked_tokens: 2,
            refusals_per_hour: 1,
            source_pushes_per_min: 2,
            ..RelayLimits::default()
        };
        let mut g = guards(&limits);
        let (hub, other): (IpAddr, IpAddr) = ("203.0.113.7".parse().unwrap(), "203.0.113.8".parse().unwrap());
        let (taken, dead) = (token("taken"), token("dead"));
        for (key, verdict) in [(&taken, Verdict::Taken), (&dead, Verdict::NoSuchToken)] {
            let proven = g.admit_push(hub, key, 0, &limits).ok().unwrap();
            g.settle(key, proven, verdict, 0);
        }
        let known = |g: &mut Guards, now| {
            matches!(g.admit_push(hub, &dead, now, &limits), Err(Held::NoSuchToken))
                && matches!(g.admit_push(hub, &taken, now, &limits), Ok(true))
        };

        // Pushes for tokens Apple has not taken are held while it is wary, however many
        // they are and whatever their tokens: none takes the place of a token that is known.
        for n in 0..100 {
            assert!(matches!(g.admit_push(other, &token(&format!("wary{n}")), 60, &limits), Err(Held::Wary)));
        }
        assert!(known(&mut g, 60));
        g.settle(&taken, true, Verdict::Taken, 60);

        // Nor does what is held for what its source has sent: in the next hour, a source
        // that has sent its two.
        for _ in 0..2 {
            assert!(matches!(g.admit_push(other, &taken, HOUR, &limits), Ok(true)));
            g.settle(&taken, true, Verdict::Taken, HOUR);
        }
        for n in 0..100 {
            assert!(matches!(g.admit_push(other, &token(&format!("late{n}")), HOUR, &limits), Err(Held::RateLimited)));
        }
        assert!(known(&mut g, HOUR));
        g.settle(&taken, true, Verdict::Taken, HOUR);

        // Nor does what is held for what its token has been sent: a push that is one too
        // many for a token counts against neither the token nor its source.
        let limits = RelayLimits { token_pushes_per_min: 1, ..limits };
        assert!(matches!(g.admit_push(other, &taken, HOUR + 60, &limits), Ok(true)));
        g.settle(&taken, true, Verdict::Taken, HOUR + 60);
        for _ in 0..100 {
            assert!(matches!(g.admit_push(other, &taken, HOUR + 61, &limits), Err(Held::RateLimited)));
        }
        assert!(matches!(g.admit_push(other, &taken, HOUR + 120, &limits), Ok(true)));
    }

    #[test]
    fn a_request_is_from_whom_the_proxy_wrote_last() {
        let from = |lines: &[&str]| {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append("x-forwarded-for", line.parse().unwrap());
            }
            forwarded_for(&headers)
        };
        let client: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(from(&["203.0.113.7"]), Some(client));
        // Client-supplied X-Forwarded-For entries precede the proxy-appended address and are ignored.
        assert_eq!(from(&["198.51.100.9, 203.0.113.7"]), Some(client));
        assert_eq!(from(&["198.51.100.9", "192.0.2.1,203.0.113.7"]), Some(client));
        assert_eq!(from(&["2001:db8::1 , 2001:db8:1:2::3 "]), Some("2001:db8:1:2::3".parse().unwrap()));
        // Nothing to go by: the peer it is.
        assert_eq!(from(&[]), None);
        assert_eq!(from(&["203.0.113.7, unknown"]), None);
    }
}
