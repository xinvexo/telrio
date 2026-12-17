//! The hub's state and what it does with it: devices and their calls, call forking among the
//! clients, session leases across transient network blips, voice relay between a
//! client and a node, idempotent command receipts, and the broker for direct P2P media.
//!
//! Connections live in `peer`; everything here works on messages that are already opened.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use telrio_proto::p2p::{generate_call_p2p_credentials, handle_rfc5389_stun_binding};
use telrio_proto::release::{Staged, Upgrades};
use telrio_proto::{
    normalize_device_name, ActiveCallInfo, AgentToHub, AudioPacket, CallDirection,
    CallPhase, ClientPlatform, ClientSlot, ClientToHub, DeviceStatus, HubToAgent, HubToClient,
    LinkTiming, SmsDirection, SmsRecord, StunServer, ThreadRead, DEFAULT_CALL_PUSH_TTL_SEC,
    MAX_IN_FLIGHT, MAX_SMS_TEXT_BYTES, NODE_COMMAND_TIMEOUT,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinSet;
use tokio::time::Instant;

use self::upgrade::NodeReply;
use crate::apns::ApnsPusher;
use crate::peer::{self, PeerSink};
use crate::store::{HubStore, HubStoreConfig, PushRegistration, SlotOwner, StoreError};

mod upgrade;

/// A clock on a device that has never been set reads earlier than this.
const SANE_UNIX_SEC: u64 = 1_700_000_000;
/// A received text is worth a push notification for this long.
const PUSH_SMS_WITHIN_SEC: u64 = 300;
/// Default grace window keeping active calls alive across transient node link blips
/// (covers 2 reconnect attempts at 500ms/1000ms while cleaning up dead tunnels within < 3s).
pub const DEFAULT_NODE_LEASE_GRACE: Duration = Duration::from_millis(2_500);
/// Default grace window keeping an abruptly disconnected client's call claim alive across
/// mobile Wi-Fi <-> cellular handovers (`12s`).
pub const DEFAULT_CLIENT_CALL_LEASE_GRACE: Duration = Duration::from_secs(12);
/// A call that no client has (its client is gone for longer than the call is kept in its
/// name, and no other has taken it) is hung up after this long. Nobody hears its far end,
/// and a line is not held, or paid for, for nobody.
pub const DEFAULT_ORPHAN_CALL_HOLD: Duration = Duration::from_secs(30);
/// Default retention of completed `(client_id, op_id)` idempotency receipts.
pub const DEFAULT_OP_ID_TTL: Duration = Duration::from_secs(600);
pub const DEFAULT_MAX_CACHED_OPS: usize = 512;
/// Default validity window for incoming-call wakeup pushes emitted to APNs.
pub const DEFAULT_CALL_PUSH_TTL: Duration = Duration::from_secs(DEFAULT_CALL_PUSH_TTL_SEC);

/// A time taken by a node's clock, in the hub's. Embedded gateways keep local time in their
/// clock (hours off UTC), have it set under them every now and then, or have none to speak of
/// (1970): what such a clock is good for is how long ago it says something was.
fn hub_time(node_time: u64, node_now: u64, hub_now: u64) -> u64 {
    let unknown = node_time < SANE_UNIX_SEC && node_now >= SANE_UNIX_SEC;
    let age = if unknown { 0 } else { node_now.saturating_sub(node_time) };
    hub_now.saturating_sub(age)
}

/// What a write to the store gave. One that failed (a full disk, as a rule) is reported here
/// and counts as nothing written: the node offers its records again when it next connects.
fn stored<T: Default>(result: Result<T, StoreError>) -> T {
    result.unwrap_or_else(|e| {
        log::error!("store: {e}");
        T::default()
    })
}

/// Externalized timeouts, lease windows, and idempotency bounds (injectable for fast tests).
#[derive(Debug, Clone, Copy)]
pub struct HubTimingConfig {
    pub link: LinkTiming,
    pub node_lease_grace: Duration,
    pub client_call_lease_grace: Duration,
    pub orphan_call_hold: Duration,
    pub op_id_ttl: Duration,
    pub max_cached_ops: usize,
    pub call_push_ttl: Duration,
}

impl Default for HubTimingConfig {
    fn default() -> Self {
        Self {
            link: LinkTiming::default(),
            node_lease_grace: DEFAULT_NODE_LEASE_GRACE,
            client_call_lease_grace: DEFAULT_CLIENT_CALL_LEASE_GRACE,
            orphan_call_hold: DEFAULT_ORPHAN_CALL_HOLD,
            op_id_ttl: DEFAULT_OP_ID_TTL,
            max_cached_ops: DEFAULT_MAX_CACHED_OPS,
            call_push_ttl: DEFAULT_CALL_PUSH_TTL,
        }
    }
}

struct AgentHandle {
    session_id: u64,
    sink: Arc<PeerSink>,
    /// The node can set up a direct media path with a client (a node inside the hub cannot).
    direct_media: bool,
}

struct ClientHandle {
    session_id: u64,
    client_id: String,
    slot: ClientSlot,
    foreground: bool,
    sink: Arc<PeerSink>,
}

struct PendingAgentReq {
    agent_session_id: u64,
    client_session_id: u64,
    client_req_ids: Vec<u64>,
    deadline: Instant,
    /// Optional `(client_id, op_id)` idempotency key for side-effecting operations (`Dial`, `SendSms`).
    op_key: Option<(String, String)>,
    dialled_by: Option<(String, String)>,
    /// Reserved while the node handles an answer; rolled back if the answer fails.
    answering: Option<String>,
}

struct CompletedOp {
    key: (String, String),
    ok: bool,
    message: String,
    finished_sec: u64,
}

#[derive(Debug, Clone)]
struct P2pBrokerEntry {
    session_id: u64,
    device_id: String,
    call_id: String,
    client_session_id: u64,
}

type CallKey = (String, String);

/// Immutable voice routes, read without touching `HubInner` or waiting on `redb` commits.
#[derive(Default)]
struct AudioRouteSnapshot {
    agents: HashMap<String, (u64, Arc<PeerSink>)>,
    clients: HashMap<u64, Arc<PeerSink>>,
    call_owners: HashMap<String, HashMap<String, u64>>,
}

struct HubInner {
    store: HubStore,
    demo_mode: bool,
    devices: HashMap<String, DeviceStatus>,
    agents: HashMap<String, AgentHandle>,
    clients: HashMap<u64, ClientHandle>,
    /// `(device_id, call_id) -> (client_id, client_name, client_session_id)` of the client
    /// that has the call.
    call_claims: HashMap<CallKey, (String, String, u64)>,
    /// Ringing calls the clients (and APNs) have been told about.
    notified_ringing: HashSet<CallKey>,
    /// When a call became active, in hub time.
    call_active_since: HashMap<CallKey, u64>,
    /// Since when a call that is on, or was dialled, has been no client's.
    orphaned_since: HashMap<CallKey, Instant>,
    /// `(device_id, hub_req_id)` of commands a node has not answered yet.
    pending_reqs: HashMap<(String, u64), PendingAgentReq>,
    next_hub_req_id: u64,
    /// Bounded cache of completed `(client_id, op_id)` command outcomes.
    completed_ops: VecDeque<CompletedOp>,
    /// Active grace-period leases `device_id -> lease_gen` for disconnected nodes holding calls.
    node_leases: HashMap<String, u64>,
    /// Active grace-period leases `client_id -> (leased_session_id, lease_gen)` for abruptly
    /// disconnected clients holding calls.
    client_call_leases: HashMap<String, (u64, u64)>,
    next_lease_gen: u64,
    /// Direct media sessions, one per pair of node and client at most.
    p2p_sessions: HashMap<u64, P2pBrokerEntry>,
    next_p2p_session_id: u64,
    /// Single-flight guard for in-progress `POST /v1/attest` calls per `client_id`.
    attest_in_flight: HashSet<String>,
    /// Where the hub and its nodes stand with the releases.
    updates: upgrade::Updates,
}

pub struct HubServerConfig {
    pub data_dir: PathBuf,
    /// Where nodes and clients connect, over TCP; STUN answers on the same port over UDP.
    pub bind: SocketAddr,
    /// The STUN server the two ends of a call are told to ask; `None`: the hub's own. One is
    /// named for a hub behind a proxy that passes no UDP on: what reaches the hub's host there
    /// reaches the proxy.
    pub stun: Option<StunServer>,
    pub agent_secret: String,
    pub client_token: String,
    pub demo_mode: bool,
    pub apns: Option<Arc<ApnsPusher>>,
    /// What the hub upgrades itself and its nodes by; `None`: it looks at no releases.
    pub upgrades: Option<Upgrades>,
}

pub struct HubRuntime {
    pub(crate) cfg: HubServerConfig,
    timing: HubTimingConfig,
    inner: Mutex<HubInner>,
    audio_routes: StdRwLock<Arc<AudioRouteSnapshot>>,
    next_session_id: AtomicU64,
    stun_port: AtomicU16,
    relayed_agent_audio_pkts: AtomicU64,
    relayed_client_audio_pkts: AtomicU64,
    /// The hub has become a newer release: whatever runs it is to start it again.
    restart: watch::Sender<bool>,
}

pub struct BoundHub {
    pub addr: SocketAddr,
    pub runtime: Arc<HubRuntime>,
    stop: watch::Sender<()>,
    tasks: JoinSet<()>,
}

/// Connections held at once, nodes and clients together, from the moment they are accepted.
const MAX_PEER_CONNECTIONS: usize = 192;

async fn accept_peers<F, Fut>(
    listener: TcpListener,
    hub: Arc<HubRuntime>,
    mut stop: watch::Receiver<()>,
    limit: usize,
    serve: F,
) where
    F: Fn(Arc<HubRuntime>, tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut peers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            Some(_) = peers.join_next(), if !peers.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, _peer)) => {
                    if peers.len() >= limit {
                        log::debug!("hub connection limit reached; rejecting peer");
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    peers.spawn(serve(Arc::clone(&hub), stream));
                }
                Err(e) => {
                    log::error!("hub accept failed: {e}");
                    break;
                }
            },
        }
    }
    peers.shutdown().await;
}

impl BoundHub {
    /// `true` once the hub has become a newer release and is to be started again
    /// (`release::restart`), after it has been shut down.
    pub fn restarts(&self) -> watch::Receiver<bool> {
        self.runtime.restart.subscribe()
    }

    pub async fn shutdown(mut self) {
        self.stop.send_replace(());
        while self.tasks.join_next().await.is_some() {}
    }
}

pub(crate) use telrio_proto::now_unix_sec;

impl HubRuntime {
    pub fn open(cfg: HubServerConfig) -> Result<Arc<Self>, crate::store::StoreError> {
        Self::open_with_configs(cfg, HubStoreConfig::default(), HubTimingConfig::default())
    }

    pub fn open_with_store_config(
        cfg: HubServerConfig,
        store_cfg: HubStoreConfig,
    ) -> Result<Arc<Self>, crate::store::StoreError> {
        Self::open_with_configs(cfg, store_cfg, HubTimingConfig::default())
    }

    pub fn open_with_configs(
        cfg: HubServerConfig,
        store_cfg: HubStoreConfig,
        timing: HubTimingConfig,
    ) -> Result<Arc<Self>, crate::store::StoreError> {
        if let Some(upgrades) = &cfg.upgrades {
            Staged::discard(&upgrades.exe);
        }
        let store = HubStore::open(&cfg.data_dir, store_cfg)?;
        let mut devices = store.persisted_devices().clone();
        if !cfg.demo_mode {
            devices.remove(crate::demo::DEMO_DEVICE_ID);
        }
        Ok(Arc::new(Self {
            inner: Mutex::new(HubInner {
                store,
                demo_mode: cfg.demo_mode,
                devices,
                agents: HashMap::new(),
                clients: HashMap::new(),
                call_claims: HashMap::new(),
                notified_ringing: HashSet::new(),
                call_active_since: HashMap::new(),
                orphaned_since: HashMap::new(),
                pending_reqs: HashMap::new(),
                next_hub_req_id: 1,
                completed_ops: VecDeque::new(),
                node_leases: HashMap::new(),
                client_call_leases: HashMap::new(),
                next_lease_gen: 1,
                p2p_sessions: HashMap::new(),
                next_p2p_session_id: 1,
                attest_in_flight: HashSet::new(),
                updates: upgrade::Updates::default(),
            }),
            cfg,
            timing,
            audio_routes: StdRwLock::new(Arc::new(AudioRouteSnapshot::default())),
            next_session_id: AtomicU64::new(1),
            stun_port: AtomicU16::new(0),
            relayed_agent_audio_pkts: AtomicU64::new(0),
            relayed_client_audio_pkts: AtomicU64::new(0),
            restart: watch::Sender::new(false),
        }))
    }

    #[inline]
    pub fn link_timing(&self) -> LinkTiming {
        self.timing.link
    }

    pub fn stun_port(&self) -> u16 {
        self.stun_port.load(Ordering::Acquire)
    }

    /// `(node_to_client_packets, client_to_node_packets)` relayed through the hub.
    pub fn relayed_audio_counts(&self) -> (u64, u64) {
        (
            self.relayed_agent_audio_pkts.load(Ordering::Acquire),
            self.relayed_client_audio_pkts.load(Ordering::Acquire),
        )
    }

    pub async fn active_p2p_session_count(&self) -> usize {
        self.inner.lock().await.p2p_sessions.len()
    }

    pub async fn bind_and_spawn(cfg: HubServerConfig) -> std::io::Result<BoundHub> {
        Self::bind_and_spawn_with_configs(cfg, HubStoreConfig::default(), HubTimingConfig::default())
            .await
    }

    pub async fn bind_and_spawn_with_store_config(
        cfg: HubServerConfig,
        store_cfg: HubStoreConfig,
    ) -> std::io::Result<BoundHub> {
        Self::bind_and_spawn_with_configs(cfg, store_cfg, HubTimingConfig::default()).await
    }

    pub async fn bind_and_spawn_with_configs(
        cfg: HubServerConfig,
        store_cfg: HubStoreConfig,
        timing: HubTimingConfig,
    ) -> std::io::Result<BoundHub> {
        let listener = TcpListener::bind(cfg.bind).await?;
        let addr = listener.local_addr()?;
        // STUN answers on the same port's number, where whoever reaches the hub reaches it too.
        let stun_sock = match UdpSocket::bind(addr).await {
            Ok(s) => Some(s),
            Err(_) => UdpSocket::bind(SocketAddr::new(addr.ip(), 0)).await.ok(),
        };
        let demo_mode = cfg.demo_mode;
        let runtime = Self::open_with_configs(cfg, store_cfg, timing)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let (stop, mut stopped) = watch::channel(());
        let mut tasks = JoinSet::new();
        tasks.spawn(Arc::clone(&runtime).run_request_timeouts(stop.subscribe()));
        if let Some(udp) = stun_sock {
            if let Ok(uaddr) = udp.local_addr() {
                runtime.stun_port.store(uaddr.port(), Ordering::Release);
            }
            tasks.spawn(async move {
                let mut buf = [0u8; 512];
                loop {
                    let received = tokio::select! {
                        _ = stopped.changed() => break,
                        received = udp.recv_from(&mut buf) => received,
                    };
                    let Ok((n, peer)) = received else { break };
                    if let Some(resp) = handle_rfc5389_stun_binding(&buf[..n], peer) {
                        let _ = udp.try_send_to(&resp, peer);
                    }
                }
            });
        }

        tasks.spawn(accept_peers(
            listener,
            Arc::clone(&runtime),
            stop.subscribe(),
            MAX_PEER_CONNECTIONS,
            peer::serve_peer,
        ));
        if demo_mode {
            let mut stopped = stop.subscribe();
            let hub = Arc::clone(&runtime);
            tasks.spawn(async move {
                tokio::select! {
                    _ = stopped.changed() => {}
                    _ = crate::demo::run(hub) => {}
                }
            });
        }

        Ok(BoundHub {
            addr,
            runtime,
            stop,
            tasks,
        })
    }

    fn rebuild_audio_routes(&self, inner: &HubInner) {
        let agents = inner
            .agents
            .iter()
            .map(|(id, h)| (id.clone(), (h.session_id, Arc::clone(&h.sink))))
            .collect();
        let clients = inner
            .clients
            .iter()
            .map(|(&sid, c)| (sid, Arc::clone(&c.sink)))
            .collect();
        let mut call_owners: HashMap<String, HashMap<String, u64>> = HashMap::new();
        for ((device_id, call_id), (_, _, session_id)) in &inner.call_claims {
            call_owners
                .entry(device_id.clone())
                .or_default()
                .insert(call_id.clone(), *session_id);
        }
        let snap = Arc::new(AudioRouteSnapshot {
            agents,
            clients,
            call_owners,
        });
        if let Ok(mut guard) = self.audio_routes.write() {
            *guard = snap;
        }
    }

    fn broadcast_to_clients(inner: &HubInner, msg: &HubToClient) {
        let Ok(raw) = telrio_proto::RawWireFrame::encode_control(msg) else {
            return;
        };
        let lane = msg.lane();
        let demands = msg.demands_peer_liveness();
        for client in inner.clients.values() {
            client.sink.send_raw(lane, raw.clone(), demands);
        }
    }

    fn send_to_client_session(inner: &HubInner, session_id: u64, msg: &HubToClient) {
        if let Some(client) = inner.clients.get(&session_id) {
            client.sink.send(msg);
        }
    }

    /// True iff `client_id` currently owns a live WebSocket session actively in the foreground.
    fn is_client_foreground_online(inner: &HubInner, client_id: &str) -> bool {
        inner.clients.values().any(|client| client.client_id == client_id && client.foreground)
    }

    /// Collect any still-ringing unclaimed inbound calls across online nodes for `client_id`
    /// when a previously foreground-suppressed session disappears or demotes on reconnect.
    fn collect_ringing_apns_calls_for_client(
        inner: &HubInner,
        client_id: &str,
    ) -> Vec<(PushRegistration, String, u64, u64, ActiveCallInfo)> {
        if Self::is_client_foreground_online(inner, client_id) {
            return Vec::new();
        }
        let Some(reg) = inner
            .store
            .push_registrations()
            .iter()
            .find(|r| r.client_id == client_id)
            .cloned()
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for dev in inner.devices.values().filter(|d| d.online) {
            for call in &dev.active_calls {
                if call.direction == CallDirection::Inbound
                    && call.phase == CallPhase::Ringing
                    && call.claimed_by_client_id.is_none()
                {
                    out.push((
                        reg.clone(),
                        dev.device_id.clone(),
                        dev.boot_id,
                        dev.state_rev,
                        call.clone(),
                    ));
                }
            }
        }
        out
    }

    fn spawn_apns_call_pushes(
        self: &Arc<Self>,
        apns_calls: Vec<(PushRegistration, String, u64, u64, ActiveCallInfo)>,
    ) {
        let Some(apns) = &self.cfg.apns else {
            return;
        };
        let call_ttl_sec = self.timing.call_push_ttl.as_secs().max(1);
        let push_key = telrio_proto::push::derive_push_key(&self.cfg.client_token);
        for (reg, device_id, dev_boot_id, dev_state_rev, call) in apns_calls {
            let (pusher, hub) = (Arc::clone(apns), Arc::downgrade(self));
            tokio::spawn(async move {
                if let Err(e) = pusher
                    .push_incoming_call(
                        &reg,
                        &push_key,
                        &device_id,
                        dev_boot_id,
                        dev_state_rev,
                        &call,
                        call_ttl_sec,
                    )
                    .await
                {
                    log::warn!("APNs incoming call push failed: {e}");
                    if let Some(hub) = hub.upgrade() {
                        hub.handle_apns_push_error(&reg, &e).await;
                    }
                }
            });
        }
    }

    fn send_to_agent(inner: &HubInner, device_id: &str, msg: &HubToAgent) {
        if let Some(agent) = inner.agents.get(device_id) {
            agent.sink.send(msg);
        }
    }

    fn finish_upload(inner: &HubInner, device_id: &str, committed: bool) {
        let Some(agent) = inner.agents.get(device_id) else { return };
        if !committed {
            agent.sink.close();
            return;
        }
        agent.sink.send(&HubToAgent::HistoryUpsertAck);
    }

    fn prune_completed_ops(&self, inner: &mut HubInner, now: u64) {
        let ttl_sec = self.timing.op_id_ttl.as_secs();
        while let Some(front) = inner.completed_ops.front() {
            if inner.completed_ops.len() > self.timing.max_cached_ops.max(1)
                || now.saturating_sub(front.finished_sec) > ttl_sec
            {
                inner.completed_ops.pop_front();
            } else {
                break;
            }
        }
    }

    fn record_completed_op(&self, inner: &mut HubInner, key: (String, String), ok: bool, message: String, now: u64) {
        self.prune_completed_ops(inner, now);
        if let Some(existing) = inner.completed_ops.iter_mut().find(|e| e.key == key) {
            existing.ok = ok;
            existing.message = message;
            existing.finished_sec = now;
            return;
        }
        let cap = self.timing.max_cached_ops.max(1);
        while inner.completed_ops.len() >= cap {
            inner.completed_ops.pop_front();
        }
        inner.completed_ops.push_back(CompletedOp {
            key,
            ok,
            message,
            finished_sec: now,
        });
    }

    /* ------------------------------------------------------------------ direct media broker */

    fn stop_p2p_entry(inner: &HubInner, entry: &P2pBrokerEntry) {
        let session_id = entry.session_id;
        Self::send_to_agent(inner, &entry.device_id, &HubToAgent::P2pStop { session_id });
        Self::send_to_client_session(inner, entry.client_session_id, &HubToClient::P2pStop { session_id });
    }

    fn stop_p2p_where(inner: &mut HubInner, matches: impl Fn(&P2pBrokerEntry) -> bool) {
        let ids: Vec<u64> = inner
            .p2p_sessions
            .values()
            .filter(|e| matches(e))
            .map(|e| e.session_id)
            .collect();
        for id in ids {
            if let Some(entry) = inner.p2p_sessions.remove(&id) {
                Self::stop_p2p_entry(inner, &entry);
            }
        }
    }

    fn stop_p2p_for_device(inner: &mut HubInner, device_id: &str) {
        Self::stop_p2p_where(inner, |e| e.device_id == device_id);
    }

    /// Give the node and the client of a call what they need to find each other directly:
    /// ICE credentials and SRTP keys, made here and handed to each over its link.
    fn ensure_p2p_session(&self, inner: &mut HubInner, device_id: &str, call_id: &str, client_session_id: u64) {
        if !inner.agents.get(device_id).is_some_and(|a| a.direct_media)
            || !inner.clients.contains_key(&client_session_id)
        {
            return;
        }
        if inner
            .p2p_sessions
            .values()
            .any(|entry| entry.device_id == device_id && entry.call_id == call_id && entry.client_session_id == client_session_id)
        {
            return;
        }
        Self::stop_p2p_where(inner, |entry| entry.device_id == device_id && entry.call_id == call_id);

        let session_id = inner.next_p2p_session_id;
        inner.next_p2p_session_id += 1;
        let creds = generate_call_p2p_credentials();
        let stun = self.cfg.stun.clone().or_else(|| match self.stun_port() {
            0 => None,
            port => Some(StunServer::Hub { port }),
        });
        inner.p2p_sessions.insert(
            session_id,
            P2pBrokerEntry {
                session_id,
                device_id: device_id.to_string(),
                call_id: call_id.to_owned(),
                client_session_id,
            },
        );
        Self::send_to_agent(
            inner,
            device_id,
            &HubToAgent::P2pStart {
                session_id,
                call_id: call_id.to_owned(),
                local_ufrag: creds.node_ufrag.clone(),
                local_pwd: creds.node_pwd.clone(),
                remote_ufrag: creds.client_ufrag.clone(),
                remote_pwd: creds.client_pwd.clone(),
                tx_srtp_b64: creds.node_to_client_srtp_b64.clone(),
                rx_srtp_b64: creds.client_to_node_srtp_b64.clone(),
                stun: stun.clone(),
            },
        );
        Self::send_to_client_session(
            inner,
            client_session_id,
            &HubToClient::P2pStart {
                session_id,
                device_id: device_id.to_string(),
                call_id: call_id.to_owned(),
                local_ufrag: creds.client_ufrag,
                local_pwd: creds.client_pwd,
                remote_ufrag: creds.node_ufrag,
                remote_pwd: creds.node_pwd,
                tx_srtp_b64: creds.client_to_node_srtp_b64,
                rx_srtp_b64: creds.node_to_client_srtp_b64,
                stun,
            },
        );
    }

    /* ------------------------------------------------------------------ nodes */

    fn rollback_pending_answer(inner: &mut HubInner, device_id: &str, call_id: &str, session_id: u64) {
        let key = (device_id.to_owned(), call_id.to_owned());
        if inner
            .call_claims
            .get(&key)
            .is_some_and(|(_, _, owner)| *owner == session_id)
        {
            inner.call_claims.remove(&key);
            if let Some(dev) = inner.devices.get_mut(device_id) {
                if let Some(call) = dev.active_calls.iter_mut().find(|c| c.call_id == call_id) {
                    call.claimed_by_client_id = None;
                    call.claimed_by_name = None;
                }
                let device = dev.clone();
                Self::broadcast_to_clients(inner, &HubToClient::DeviceUpdated { device });
            }
            Self::stop_p2p_where(inner, |entry| entry.device_id == device_id && entry.call_id == call_id);
        }
    }

    async fn run_request_timeouts(self: Arc<Self>, mut stop: watch::Receiver<()>) {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = timer.tick() => {
                    let mut inner = self.inner.lock().await;
                    let now = Instant::now();
                    if self.fail_pending_where(&mut inner, "timeout", |request| request.deadline <= now) {
                        self.rebuild_audio_routes(&inner);
                    }
                    self.hang_up_orphan_calls(&mut inner, now);
                }
            }
        }
    }

    /// A call that is on, or was dialled, and that no client has is an orphan: its client
    /// went away for longer than the call is kept in its name. It waits `orphan_call_hold`
    /// for a client to take it (the one that had it, come back, or another the user turns
    /// to), and is hung up then. A call that rings in is no orphan: it rings for all, and
    /// its network ends it.
    fn hang_up_orphan_calls(&self, inner: &mut HubInner, now: Instant) {
        let orphans: HashSet<CallKey> = inner
            .devices
            .values()
            .filter(|device| device.online)
            .flat_map(|device| device.active_calls.iter().map(move |call| (device, call)))
            .filter(|(_, call)| {
                call.claimed_by_client_id.is_none()
                    && call.phase != CallPhase::Ended
                    && (call.direction == CallDirection::Outbound || call.phase == CallPhase::Active)
            })
            .map(|(device, call)| (device.device_id.clone(), call.call_id.clone()))
            .collect();
        inner.orphaned_since.retain(|key, _| orphans.contains(key));
        for key in orphans {
            let since = *inner.orphaned_since.entry(key.clone()).or_insert(now);
            if now < since + self.timing.orphan_call_hold {
                continue;
            }
            // Asked again after as long, should the node not have done it by then.
            inner.orphaned_since.insert(key.clone(), now);
            let (device_id, call_id) = key;
            log::info!("call {device_id}/{call_id}: no client has had it for {:?}; hanging up", self.timing.orphan_call_hold);
            let req_id = inner.next_hub_req_id;
            inner.next_hub_req_id += 1;
            Self::send_to_agent(inner, &device_id, &HubToAgent::Hangup { req_id, call_id });
        }
    }

    fn fail_pending_where(
        &self,
        inner: &mut HubInner,
        reason: &str,
        matches: impl Fn(&PendingAgentReq) -> bool,
    ) -> bool {
        let failed: Vec<_> = inner.pending_reqs.extract_if(|_, request| matches(request)).collect();
        let mut routes_changed = false;
        for ((device_id, _), request) in failed {
            if let Some(call_id) = request.answering {
                Self::rollback_pending_answer(inner, &device_id, &call_id, request.client_session_id);
                routes_changed = true;
            }
            if let Some(key) = request.op_key {
                self.record_completed_op(inner, key, false, reason.into(), now_unix_sec());
            }
            Self::send_receipts(inner, request.client_session_id, request.client_req_ids, false, reason);
        }
        routes_changed
    }

    /// A node is on: supersede any stale link of the same `device_id`, cancel any disconnect
    /// grace lease, remember where to reach the new session, and ask it for what the hub has missed.
    pub(crate) async fn node_connected(
        &self,
        device_id: &str,
        sink: Arc<PeerSink>,
        direct_media: bool,
    ) -> u64 {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.inner.lock().await;
        inner.node_leases.remove(device_id);

        if let Some(old) = inner.agents.insert(
            device_id.to_string(),
            AgentHandle {
                session_id,
                sink: Arc::clone(&sink),
                direct_media,
            },
        ) {
            old.sink.close();
            let has_live_calls = inner
                .devices
                .get(device_id)
                .is_some_and(|d| !d.active_calls.is_empty());
            if !has_live_calls {
                Self::stop_p2p_for_device(&mut inner, device_id);
            }
            self.fail_pending_where(&mut inner, "device_reconnected", |req| req.agent_session_id == old.session_id);
        }
        // A node that comes back on a new link may have come to another network, and the
        // direct paths of its calls were found between addresses it may no longer have:
        // they are made anew, as a client's are when the client comes back.
        let held: Vec<(String, u64)> = inner
            .call_claims
            .iter()
            .filter(|((device, _), _)| device == device_id)
            .map(|((_, call_id), (_, _, client_session_id))| (call_id.clone(), *client_session_id))
            .collect();
        for (call_id, client_session_id) in held {
            Self::stop_p2p_where(&mut inner, |entry| entry.device_id == device_id && entry.call_id == call_id);
            self.ensure_p2p_session(&mut inner, device_id, &call_id, client_session_id);
        }
        let (last_sms_remote_id, last_call_remote_id) = inner.store.agent_watermarks(device_id);
        sink.send(&HubToAgent::RequestSync {
            last_sms_remote_id,
            last_call_remote_id,
        });
        self.rebuild_audio_routes(&inner);
        session_id
    }

    pub(crate) async fn on_agent_control(
        self: &Arc<Self>,
        device_id: &str,
        session_id: Option<u64>,
        msg: AgentToHub,
    ) {
        let mut apns_calls: Vec<(PushRegistration, String, u64, u64, ActiveCallInfo)> = Vec::new();
        let mut apns_sms: Vec<(PushRegistration, SmsRecord)> = Vec::new();
        {
            let mut inner = self.inner.lock().await;
            if let Some(sid) = session_id {
                if !inner.agents.get(device_id).is_some_and(|agent| agent.session_id == sid && !agent.sink.is_closed()) {
                    return;
                }
            }
            let now = now_unix_sec();
            let mut routes_dirty = false;
            match msg {
                AgentToHub::Hello { .. } => {}
                AgentToHub::StateSnapshot { device, clock_unix_sec } => {
                    let dev_boot_id = device.boot_id;
                    let dev_state_rev = device.state_rev;
                    let newly_ringing =
                        self.apply_snapshot(&mut inner, device_id, device, clock_unix_sec, now);
                    routes_dirty = true;
                    for call in newly_ringing {
                        if self.cfg.apns.is_some() {
                            apns_calls.extend(
                                inner
                                    .store
                                    .push_registrations()
                                    .iter()
                                    .filter(|r| !Self::is_client_foreground_online(&inner, &r.client_id))
                                    .map(|r| {
                                        (
                                            r.clone(),
                                            device_id.to_string(),
                                            dev_boot_id,
                                            dev_state_rev,
                                            call.clone(),
                                        )
                                    }),
                            );
                        }
                        Self::broadcast_to_clients(
                            &inner,
                            &HubToClient::IncomingCallRinging {
                                device_id: device_id.to_string(),
                                call,
                            },
                        );
                    }
                }
                AgentToHub::SmsUpsert {
                    mut records,
                    clock_unix_sec,
                } => {
                    records.retain(|r| r.text.len() <= MAX_SMS_TEXT_BYTES);
                    for r in &mut records {
                        r.timestamp_sec = hub_time(r.timestamp_sec, clock_unix_sec, now);
                    }
                    let res = inner.store.ingest_device_sms(device_id, records);
                    let committed = res.is_ok();
                    let added = stored(res);
                    if !added.is_empty() {
                        let fresh = |sms: &&SmsRecord| {
                            sms.direction == SmsDirection::In
                                && now.saturating_sub(sms.timestamp_sec) < PUSH_SMS_WITHIN_SEC
                        };
                        if self.cfg.apns.is_some() {
                            for sms in added.iter().filter(fresh) {
                                apns_sms.extend(
                                    inner
                                        .store
                                        .push_registrations()
                                        .iter()
                                        .filter(|r| {
                                            !Self::is_client_foreground_online(&inner, &r.client_id)
                                        })
                                        .map(|r| (r.clone(), sms.clone())),
                                );
                            }
                        }
                        Self::broadcast_to_clients(&inner, &HubToClient::SmsAppended {
                            records: added,
                            seq_floor: inner.store.sms.seq_floor(),
                        });
                    }
                    Self::finish_upload(&inner, device_id, committed);
                }
                AgentToHub::CallHistoryUpsert {
                    mut records,
                    clock_unix_sec,
                } => {
                    for r in &mut records {
                        r.timestamp_sec = hub_time(r.timestamp_sec, clock_unix_sec, now);
                    }
                    let res = inner.store.ingest_device_calls(device_id, records);
                    let committed = res.is_ok();
                    let added = stored(res);
                    if !added.is_empty() {
                        Self::broadcast_to_clients(
                            &inner,
                            &HubToClient::CallHistoryAppended {
                                records: added,
                                seq_floor: inner.store.calls.seq_floor(),
                            },
                        );
                    }
                    Self::finish_upload(&inner, device_id, committed);
                }
                AgentToHub::HistoryHeld { sms, calls } => {
                    // What a client deleted while the node was away, the node lets go of now.
                    let remote_ids = inner.store.sms.gone_among(device_id, &sms);
                    if !remote_ids.is_empty() {
                        Self::send_to_agent(&inner, device_id, &HubToAgent::SmsDeleted { remote_ids });
                    }
                    let remote_ids = inner.store.calls.gone_among(device_id, &calls);
                    if !remote_ids.is_empty() {
                        Self::send_to_agent(&inner, device_id, &HubToAgent::CallsDeleted { remote_ids });
                    }
                }
                AgentToHub::CmdResult {
                    req_id,
                    ok,
                    message,
                } => {
                    if let Some(pending) = inner.pending_reqs.remove(&(device_id.to_string(), req_id))
                    {
                        if let Some(op_key) = pending.op_key {
                            self.record_completed_op(&mut inner, op_key, ok, message.clone(), now);
                        }
                        if let (false, Some(call_id)) = (ok, &pending.answering) {
                            Self::rollback_pending_answer(&mut inner, device_id, call_id, pending.client_session_id);
                            routes_dirty = true;
                        }
                        if let (true, Some((client_id, client_name))) = (ok, pending.dialled_by) {
                            let session = pending.client_session_id;
                            let dialled = inner.devices.get(device_id).is_some_and(|device| {
                                device.active_calls.iter().any(|call| {
                                    call.call_id == message && call.direction == CallDirection::Outbound
                                        && call.claimed_by_client_id.is_none()
                                })
                            });
                            if dialled && inner.clients.contains_key(&session) {
                                self.claim_call(&mut inner, device_id, &message, client_id, client_name, session);
                                routes_dirty = true;
                            }
                        }
                        Self::send_receipts(&inner, pending.client_session_id, pending.client_req_ids, ok, &message);
                    }
                }
                AgentToHub::P2pCandidates {
                    session_id,
                    candidates,
                } => {
                    let to = inner
                        .p2p_sessions
                        .get(&session_id)
                        .filter(|e| e.device_id == device_id);
                    if let (Some(entry), false) = (to, candidates.is_empty()) {
                        Self::send_to_client_session(
                            &inner,
                            entry.client_session_id,
                            &HubToClient::P2pPeerCandidates {
                                session_id,
                                candidates,
                            },
                        );
                    }
                }
                AgentToHub::UpgradeAck { transfer, received } => {
                    self.node_replied(&mut inner, device_id, transfer, NodeReply::Received(received));
                }
                AgentToHub::UpgradeApplied { transfer } => {
                    self.node_replied(&mut inner, device_id, transfer, NodeReply::Applied);
                }
                AgentToHub::UpgradeFailed { transfer, reason } => {
                    self.node_replied(&mut inner, device_id, transfer, NodeReply::Failed(reason));
                }
            }

            if routes_dirty {
                self.rebuild_audio_routes(&inner);
            }
        }

        self.spawn_apns_call_pushes(apns_calls);
        if let Some(apns) = &self.cfg.apns {
            for (reg, sms) in apns_sms {
                let (pusher, hub) = (Arc::clone(apns), Arc::downgrade(self));
                tokio::spawn(async move {
                    if let Err(e) = pusher.push_sms(&reg, &sms).await {
                        log::warn!("APNs SMS push failed: {e}");
                        if let Some(hub) = hub.upgrade() {
                            hub.handle_apns_push_error(&reg, &e).await;
                        }
                    }
                });
            }
        }
    }

    async fn handle_apns_push_error(&self, stale: &PushRegistration, err: &crate::apns::ApnsError) {
        if err.is_token_permanently_dead() {
            let mut inner = self.inner.lock().await;
            if inner.store.push_registrations().iter().any(|cur| cur == stale) {
                stored(inner.store.remove_push(&stale.client_id));
            }
        } else if err.is_invalid_relay_ticket() {
            let mut inner = self.inner.lock().await;
            if let Some(mut cur) = inner
                .store
                .push_registrations()
                .iter()
                .find(|cur| *cur == stale)
                .cloned()
            {
                cur.voip_relay_ticket = None;
                cur.alert_relay_ticket = None;
                stored(inner.store.upsert_push(cur));
                if !inner.attest_in_flight.contains(&stale.client_id) {
                    for c in inner.clients.values().filter(|c| c.client_id == stale.client_id) {
                        c.sink.send(&HubToClient::RequestPushAttest);
                    }
                }
            }
        }
    }

    /// Take a node's view of itself as the device's state. Returns the inbound calls that
    /// started ringing with it.
    fn apply_snapshot(
        &self,
        inner: &mut HubInner,
        device_id: &str,
        mut device: DeviceStatus,
        node_now: u64,
        now: u64,
    ) -> Vec<ActiveCallInfo> {
        if let Some(prev) = inner.devices.get(device_id) {
            if prev.online
                && prev.boot_id != 0
                && device.boot_id == prev.boot_id
                && device.state_rev > 0
                && device.state_rev < prev.state_rev
            {
                return Vec::new();
            }
        }

        device.device_id = device_id.to_string();
        if let Some(custom_name) = inner.store.custom_device_name(device_id) {
            device.device_name = custom_name.to_string();
        } else if !device.device_model.is_empty() {
            device.device_name = device.device_model.clone();
        }
        device.online = true;
        device.last_seen_unix_sec = now;
        device.normalize_cards();
        let key_of = |call_id: &str| (device_id.to_string(), call_id.to_string());

        let ended: Vec<String> = match inner.devices.get(device_id) {
            Some(prev) => prev
                .active_calls
                .iter()
                .filter(|c| !device.active_calls.iter().any(|live| live.call_id == c.call_id))
                .map(|c| c.call_id.clone())
                .collect(),
            None => Vec::new(),
        };
        for call_id in ended {
            Self::forget_call(inner, &key_of(&call_id));
        }

        let mut newly_ringing = Vec::new();
        for call in &mut device.active_calls {
            let key = key_of(&call.call_id);
            if call.phase == CallPhase::Active {
                let start = hub_time(call.started_unix_sec, node_now, now);
                call.started_unix_sec = *inner.call_active_since.entry(key.clone()).or_insert(start);
            } else {
                call.started_unix_sec = now;
            }
            // Which client has the call is the hub's to say: a node knows nothing of it.
            (call.claimed_by_client_id, call.claimed_by_name) = match inner.call_claims.get(&key) {
                Some((client_id, client_name, _)) => (Some(client_id.clone()), Some(client_name.clone())),
                None => (None, None),
            };
            if call.direction == CallDirection::Inbound
                && call.phase == CallPhase::Ringing
                && call.claimed_by_client_id.is_none()
                && inner.notified_ringing.insert(key)
            {
                newly_ringing.push(call.clone());
            }
        }
        if device_id != crate::demo::DEMO_DEVICE_ID {
            let _ = stored(inner.store.upsert_device_inventory(&device));
        }

        let mut evicted_peers = Vec::new();
        for other in inner.devices.values_mut() {
            if other.evict_card_claimed_by(&device) {
                evicted_peers.push(other.clone());
            }
        }
        for evicted in evicted_peers {
            if evicted.device_id != crate::demo::DEMO_DEVICE_ID {
                let _ = stored(inner.store.upsert_device_inventory(&evicted));
            }
            Self::broadcast_to_clients(inner, &HubToClient::DeviceUpdated { device: evicted });
        }

        // Where the node stands with the releases is the hub's to say of it.
        let restarted = inner.devices.get(device_id).is_some_and(|prev| prev.boot_id != device.boot_id);
        inner.updates.node_seen(&device, restarted);
        device.update = inner.updates.of_node(&device);
        inner.devices.insert(device_id.to_string(), device.clone());
        Self::broadcast_to_clients(inner, &HubToClient::DeviceUpdated { device });
        newly_ringing
    }

    fn claim_call(
        &self,
        inner: &mut HubInner,
        device_id: &str,
        call_id: &str,
        client_id: String,
        client_name: String,
        client_session_id: u64,
    ) {
        let Some(device) = inner.devices.get_mut(device_id) else { return };
        let Some(call) = device.active_calls.iter_mut().find(|call| call.call_id == call_id) else { return };
        call.claimed_by_client_id = Some(client_id.clone());
        call.claimed_by_name = Some(client_name.clone());
        let update = HubToClient::DeviceUpdated { device: device.clone() };
        let claimed = HubToAgent::ClaimCall {
            call_id: call_id.to_string(),
        };
        Self::send_to_agent(inner, device_id, &claimed);
        let claim = (client_id, client_name, client_session_id);
        inner
            .call_claims
            .insert((device_id.to_string(), call_id.to_string()), claim);
        Self::broadcast_to_clients(inner, &update);
        self.ensure_p2p_session(inner, device_id, call_id, client_session_id);
    }

    /// A client has read conversations as far as `reads` say: every client is told the marks
    /// that this moved.
    fn mark_read(inner: &mut HubInner, reads: &[ThreadRead]) {
        let reads = stored(inner.store.advance_reads(reads));
        if !reads.is_empty() {
            Self::broadcast_to_clients(inner, &HubToClient::ReadsUpdated { reads });
        }
    }

    fn forget_call(inner: &mut HubInner, key: &CallKey) {
        Self::stop_p2p_where(inner, |entry| entry.device_id == key.0 && entry.call_id == key.1);
        inner.call_claims.remove(key);
        inner.notified_ringing.remove(key);
        inner.call_active_since.remove(key);
    }

    pub(crate) fn relay_agent_audio_fast(
        &self,
        device_id: &str,
        session_id: Option<u64>,
        raw_frame: Vec<u8>,
    ) {
        let Ok(header) = AudioPacket::peek_header(&raw_frame[1..]) else { return };
        if header.device_id != device_id {
            return;
        }
        self.relayed_agent_audio_pkts.fetch_add(1, Ordering::Relaxed);
        let routes = match self.audio_routes.read() {
            Ok(g) => Arc::clone(&g),
            Err(e) => Arc::clone(&e.into_inner()),
        };
        if let Some(sid) = session_id {
            if !routes
                .agents
                .get(device_id)
                .is_some_and(|(cur_sid, _)| *cur_sid == sid)
            {
                return;
            }
        }
        let owner_sid = routes
            .call_owners
            .get(device_id)
            .and_then(|calls| calls.get(header.call_id))
            .copied();
        if let Some(csid) = owner_sid {
            if let Some(client_sink) = routes.clients.get(&csid) {
                client_sink.push_audio(raw_frame);
            }
        }
    }

    pub(crate) async fn on_agent_audio(&self, session_id: Option<u64>, pkt: AudioPacket) {
        let mut raw = Vec::with_capacity(192);
        if pkt.encode(&mut raw).is_ok() {
            self.relay_agent_audio_fast(&pkt.device_id, session_id, raw);
        }
    }

    fn finalize_node_offline(inner: &mut HubInner, device_id: &str) {
        Self::stop_p2p_for_device(inner, device_id);
        if let Some(dev) = inner.devices.get_mut(device_id) {
            dev.online = false;
            dev.active_calls.clear();
            let device = dev.clone();
            Self::broadcast_to_clients(inner, &HubToClient::DeviceUpdated { device });
        }
        inner.call_claims.retain(|(d, _), _| d != device_id);
        inner.notified_ringing.retain(|(d, _)| d != device_id);
        inner.call_active_since.retain(|(d, _), _| d != device_id);
    }

    async fn expire_node_lease(&self, device_id: String, lease_gen: u64) {
        let mut inner = self.inner.lock().await;
        if inner.node_leases.get(&device_id) != Some(&lease_gen) {
            return;
        }
        inner.node_leases.remove(&device_id);
        if !inner.agents.contains_key(&device_id) {
            Self::finalize_node_offline(&mut inner, &device_id);
            self.rebuild_audio_routes(&inner);
        }
    }

    pub(crate) async fn on_agent_disconnected(self: &Arc<Self>, device_id: &str, session_id: u64) {
        let grace = {
            let mut inner = self.inner.lock().await;
            if !inner
                .agents
                .get(device_id)
                .is_some_and(|h| h.session_id == session_id)
            {
                return;
            }
            inner.agents.remove(device_id);
            Self::node_gone(&inner, device_id);

            self.fail_pending_where(&mut inner, "device_disconnected", |req| req.agent_session_id == session_id);

            let has_active_calls = inner
                .devices
                .get(device_id)
                .is_some_and(|d| !d.active_calls.is_empty());
            if has_active_calls && !self.timing.node_lease_grace.is_zero() {
                let lease_gen = inner.next_lease_gen;
                inner.next_lease_gen += 1;
                inner.node_leases.insert(device_id.to_string(), lease_gen);
                self.rebuild_audio_routes(&inner);
                Some((lease_gen, self.timing.node_lease_grace))
            } else {
                Self::finalize_node_offline(&mut inner, device_id);
                self.rebuild_audio_routes(&inner);
                None
            }
        };

        if let Some((lease_gen, wait)) = grace {
            let hub = Arc::downgrade(self);
            let dev_id = device_id.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                if let Some(hub) = hub.upgrade() {
                    hub.expire_node_lease(dev_id, lease_gen).await;
                }
            });
        }
    }

    /* ------------------------------------------------------------------ clients */

    fn detach_client_pending_reqs(inner: &mut HubInner, session_id: u64) {
        let answers: Vec<_> = inner
            .pending_reqs
            .iter_mut()
            .filter(|(_, req)| req.client_session_id == session_id)
            .filter_map(|((device, _), request)| {
                request.dialled_by = None;
                request.answering.take().map(|call| (device.clone(), call))
            })
            .collect();
        for (device, call) in answers {
            Self::rollback_pending_answer(inner, &device, &call, session_id);
        }
    }

    /// Detach a client session's media, P2P paths, pending reservations, and call claims (leaving
    /// any live carrier call active on the node in an unclaimed state ready to be taken over).
    fn release_client_session(inner: &mut HubInner, session_id: u64, close_sink: bool) {
        if let Some(removed) = inner.clients.remove(&session_id) {
            if close_sink {
                removed.sink.close();
            }
        }
        Self::stop_p2p_where(inner, |e| e.client_session_id == session_id);
        Self::detach_client_pending_reqs(inner, session_id);

        let released_calls: Vec<CallKey> = inner
            .call_claims
            .iter()
            .filter(|(_, (_, _, owner))| *owner == session_id)
            .map(|(k, _)| k.clone())
            .collect();
        let mut dirty_devices = HashSet::new();
        for key in released_calls {
            inner.call_claims.remove(&key);
            let (dev_id, call_id) = key;
            if let Some(dev) = inner.devices.get_mut(&dev_id) {
                for c in dev.active_calls.iter_mut().filter(|c| c.call_id == call_id) {
                    c.claimed_by_client_id = None;
                    c.claimed_by_name = None;
                }
                dirty_devices.insert(dev_id);
            }
        }
        for dev_id in dirty_devices {
            if let Some(device) = inner.devices.get(&dev_id).cloned() {
                Self::broadcast_to_clients(inner, &HubToClient::DeviceUpdated { device });
            }
        }
    }

    async fn expire_client_call_lease(
        &self,
        client_id: String,
        leased_session_id: u64,
        lease_gen: u64,
    ) {
        let mut inner = self.inner.lock().await;
        if inner.client_call_leases.get(&client_id) != Some(&(leased_session_id, lease_gen)) {
            return;
        }
        inner.client_call_leases.remove(&client_id);
        Self::release_client_session(&mut inner, leased_session_id, false);
        self.rebuild_audio_routes(&inner);
    }

    /// Authenticate and seat a client into its form-factor slot (`Mobile` / `Desktop` / `Cli`):
    /// - Automatic reconnects (`!manual`) from a device that was superseded while offline are
    ///   turned away with `SessionReplaced` so an old offline device never kicks the active one.
    /// - Same-`client_id` reconnects (including within `client_call_lease_grace` after an abrupt
    ///   Wi-Fi -> cellular drop) seamlessly inherit any live call claim and refresh P2P.
    /// - Manual logins (`manual`) or first occupancy in a slot kick any different device holding
    ///   that slot, purge the kicked device's APNs registration, and persist the new slot owner.
    pub(crate) async fn client_connected(
        self: &Arc<Self>,
        client_id: &str,
        client_name: &str,
        platform: ClientPlatform,
        manual: bool,
        foreground: bool,
        sink: Arc<PeerSink>,
    ) -> Option<u64> {
        let slot = platform.slot();
        let (session_id, fallback_apns_calls) = {
            let mut inner = self.inner.lock().await;

            if let Some(owner) = inner.store.slot_owner(slot).filter(|owner| owner.client_id != client_id) {
                if !manual {
                    sink.kick_client(owner.client_name.clone());
                    return None;
                }
                let old_id = owner.client_id.clone();
                stored(inner.store.remove_push(&old_id));
                if let Some((leased_sid, _)) = inner.client_call_leases.remove(&old_id) {
                    Self::release_client_session(&mut inner, leased_sid, false);
                }
            }

            let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            let mut resumed_calls = Vec::new();
            let mut replaced_foreground_same_client = false;

            let mut conflicting_sids: Vec<(u64, bool)> = inner
                .clients
                .values()
                .filter_map(|c| {
                    if c.client_id == client_id {
                        Some((c.session_id, true))
                    } else if c.slot == slot {
                        Some((c.session_id, false))
                    } else {
                        None
                    }
                })
                .collect();

            if let Some((leased_sid, _)) = inner.client_call_leases.remove(client_id) {
                conflicting_sids.push((leased_sid, true));
            }

            for (old_sid, same_client) in conflicting_sids {
                if same_client {
                    if let Some(old) = inner.clients.remove(&old_sid) {
                        replaced_foreground_same_client |= old.foreground;
                        old.sink.close();
                    }
                    Self::stop_p2p_where(&mut inner, |e| e.client_session_id == old_sid);
                    {
                        let HubInner {
                            call_claims,
                            devices,
                            ..
                        } = &mut *inner;
                        for ((dev_id, call_id), (cid, cname, owner)) in call_claims.iter_mut() {
                            if *owner == old_sid {
                                *owner = session_id;
                                *cid = client_id.to_string();
                                *cname = client_name.to_string();
                                if let Some(dev) = devices.get_mut(dev_id) {
                                    for c in
                                        dev.active_calls.iter_mut().filter(|c| &c.call_id == call_id)
                                    {
                                        c.claimed_by_client_id = Some(client_id.to_string());
                                        c.claimed_by_name = Some(client_name.to_string());
                                    }
                                }
                                resumed_calls.push((dev_id.clone(), call_id.clone()));
                            }
                        }
                    }
                    for req in inner.pending_reqs.values_mut() {
                        if req.client_session_id == old_sid {
                            req.client_session_id = session_id;
                            req.client_req_ids.clear();
                        }
                    }
                } else {
                    if let Some(old) = inner.clients.get(&old_sid) {
                        let by_name = if client_name.trim().is_empty() {
                            format!("{platform:?}")
                        } else {
                            client_name.to_string()
                        };
                        old.sink.kick_client(by_name);
                    }
                    Self::release_client_session(&mut inner, old_sid, false);
                }
            }

            stored(inner.store.set_slot_owner(
                slot,
                SlotOwner {
                    client_id: client_id.to_string(),
                    client_name: client_name.to_string(),
                },
            ));

            let mut devices: Vec<DeviceStatus> = inner.devices.values().cloned().collect();
            devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            sink.send(&HubToClient::AuthOk {
                store_epoch: inner.store.epoch().to_string(),
                demo_mode: inner.demo_mode,
                apns_enabled: self.cfg.apns.is_some(),
                hub: self.hub_status(&mut inner),
                devices,
                reads: inner.store.reads(),
            });
            inner.clients.insert(
                session_id,
                ClientHandle {
                    session_id,
                    client_id: client_id.to_string(),
                    slot,
                    foreground,
                    sink,
                },
            );
            for (device_id, call_id) in resumed_calls {
                self.ensure_p2p_session(&mut inner, &device_id, &call_id, session_id);
            }
            self.rebuild_audio_routes(&inner);
            self.check_updates(&mut inner, false);
            let fallback = if replaced_foreground_same_client && !foreground && self.cfg.apns.is_some()
            {
                Self::collect_ringing_apns_calls_for_client(&inner, client_id)
            } else {
                Vec::new()
            };
            (session_id, fallback)
        };
        if !fallback_apns_calls.is_empty() {
            self.spawn_apns_call_pushes(fallback_apns_calls);
        }
        Some(session_id)
    }

    pub(crate) async fn client_disconnected(self: &Arc<Self>, session_id: u64, graceful: bool) {
        let (grace, fallback_apns_calls) = {
            let mut inner = self.inner.lock().await;
            let Some(client) = inner.clients.get(&session_id) else { return };
            let client_id = client.client_id.clone();
            let was_foreground = client.foreground;
            let owns_call = inner
                .call_claims
                .values()
                .any(|(_, _, owner)| *owner == session_id);

            let grace = if !graceful && owns_call && !self.timing.client_call_lease_grace.is_zero() {
                if let Some(removed) = inner.clients.remove(&session_id) {
                    removed.sink.close();
                }
                Self::detach_client_pending_reqs(&mut inner, session_id);
                let lease_gen = inner.next_lease_gen;
                inner.next_lease_gen += 1;
                inner
                    .client_call_leases
                    .insert(client_id.clone(), (session_id, lease_gen));
                Some((lease_gen, self.timing.client_call_lease_grace))
            } else {
                Self::release_client_session(&mut inner, session_id, true);
                None
            };
            self.rebuild_audio_routes(&inner);
            let fallback = if !graceful && was_foreground && self.cfg.apns.is_some() {
                Self::collect_ringing_apns_calls_for_client(&inner, &client_id)
            } else {
                Vec::new()
            };
            (grace.map(|(generation, wait)| (client_id, generation, wait)), fallback)
        };

        if !fallback_apns_calls.is_empty() {
            self.spawn_apns_call_pushes(fallback_apns_calls);
        }

        if let Some((cid, lease_gen, wait)) = grace {
            let hub = Arc::downgrade(self);
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                if let Some(hub) = hub.upgrade() {
                    hub.expire_client_call_lease(cid, session_id, lease_gen).await;
                }
            });
        }
    }

    fn send_receipts(inner: &HubInner, session_id: u64, requests: Vec<u64>, ok: bool, message: &str) {
        for req_id in requests {
            Self::send_to_client_session(inner, session_id, &HubToClient::CmdAck {
                req_id, ok, message: message.to_owned(),
            });
        }
    }

    fn begin_client_op(
        &self,
        inner: &mut HubInner,
        session_id: u64,
        req_id: u64,
        client_id: &str,
        op_id: String,
        now: u64,
    ) -> Option<(String, String)> {
        if op_id.trim().is_empty() {
            Self::send_to_client_session(inner, session_id, &HubToClient::CmdAck {
                req_id, ok: false, message: "missing_op_id".into(),
            });
            return None;
        }
        self.prune_completed_ops(inner, now);
        let key = (client_id.to_string(), op_id);
        if let Some(done) = inner.completed_ops.iter().find(|e| e.key == key) {
            let (ok, message) = (done.ok, done.message.clone());
            Self::send_to_client_session(
                inner,
                session_id,
                &HubToClient::CmdAck {
                    req_id,
                    ok,
                    message,
                },
            );
            return None;
        }
        if let Some(pending) = inner
            .pending_reqs
            .values_mut()
            .find(|p| p.op_key.as_ref() == Some(&key))
        {
            if pending.client_session_id != session_id {
                pending.client_session_id = session_id;
                pending.client_req_ids.clear();
            }
            if !pending.client_req_ids.contains(&req_id) {
                if pending.client_req_ids.len() < MAX_IN_FLIGHT {
                    pending.client_req_ids.push(req_id);
                } else {
                    Self::send_to_client_session(inner, session_id, &HubToClient::CmdAck {
                        req_id, ok: false, message: "device_busy".into(),
                    });
                }
            }
            return None;
        }
        Some(key)
    }

    pub(crate) async fn on_client_control(
        self: &Arc<Self>,
        session_id: u64,
        client_id: &str,
        client_name: &str,
        cmd: ClientToHub,
    ) {
        let mut inner = self.inner.lock().await;
        let Some(client) = inner.clients.get_mut(&session_id) else { return };
        let now = now_unix_sec();
        let mut routes_dirty = false;
        let takeover = matches!(cmd, ClientToHub::TakeoverCall { .. });
        match cmd {
            ClientToHub::Auth { .. } => {}
            ClientToHub::SetForeground { foreground } => {
                let was_foreground = std::mem::replace(&mut client.foreground, foreground);
                if was_foreground && !foreground && self.cfg.apns.is_some() {
                    let calls = Self::collect_ringing_apns_calls_for_client(&inner, client_id);
                    drop(inner);
                    self.spawn_apns_call_pushes(calls);
                    return;
                }
                if foreground && !was_foreground {
                    // Somebody is there to look: what the hub knows of the releases is brought
                    // up to date if it is old.
                    self.check_updates(&mut inner, false);
                }
            }
            ClientToHub::FetchHistory { sms, calls } => {
                let sms = inner.store.sms.page(sms, true);
                let calls = inner.store.calls.page(calls, !sms.more);
                Self::send_to_client_session(
                    &inner,
                    session_id,
                    &HubToClient::History { sms, calls },
                );
            }
            ClientToHub::RegisterPush {
                bundle_id,
                apns_voip_token,
                apns_alert_token,
                sandbox,
            } => {
                let prev = inner
                    .store
                    .push_registrations()
                    .iter()
                    .find(|r| r.client_id == client_id);
                let voip_relay_ticket = prev
                    .filter(|p| p.sandbox == sandbox && p.apns_voip_token == apns_voip_token)
                    .and_then(|p| p.voip_relay_ticket.clone());
                let alert_relay_ticket = prev
                    .filter(|p| p.sandbox == sandbox && p.apns_alert_token == apns_alert_token)
                    .and_then(|p| p.alert_relay_ticket.clone());
                let reg = PushRegistration {
                    client_id: client_id.to_string(),
                    bundle_id,
                    apns_voip_token,
                    apns_alert_token,
                    voip_relay_ticket,
                    alert_relay_ticket,
                    sandbox,
                    updated_unix_sec: now,
                };
                let needs_attest = self
                    .cfg
                    .apns
                    .as_ref()
                    .is_some_and(|p| p.needs_relay_attest(&reg))
                    && !inner.attest_in_flight.contains(client_id);
                stored(inner.store.upsert_push(reg));
                if needs_attest {
                    Self::send_to_client_session(&inner, session_id, &HubToClient::RequestPushAttest);
                }
            }
            ClientToHub::PushAttest { device_check_token } => {
                let dc = device_check_token.trim().to_string();
                if let Some(apns) = self.cfg.apns.as_ref().cloned() {
                    if (16..=8192).contains(&dc.len()) {
                        let reg_opt = inner
                            .store
                            .push_registrations()
                            .iter()
                            .find(|r| r.client_id == client_id)
                            .cloned();
                        if let Some(reg) = reg_opt.filter(|r| apns.needs_relay_attest(r)) {
                            if inner.attest_in_flight.insert(client_id.to_string()) {
                                let hub = Arc::clone(self);
                                let cid = client_id.to_string();
                                drop(inner);
                                tokio::spawn(async move {
                                    let outcome = apns.attest_relay(&reg, &dc).await;
                                    let mut inner = hub.inner.lock().await;
                                    inner.attest_in_flight.remove(&cid);
                                    match outcome {
                                        Ok(resp) => {
                                            if let Some(mut cur) = inner
                                                .store
                                                .push_registrations()
                                                .iter()
                                                .find(|r| r.client_id == cid && r.sandbox == reg.sandbox)
                                                .cloned()
                                            {
                                                if cur.apns_voip_token == reg.apns_voip_token
                                                    && resp.voip_ticket.is_some()
                                                {
                                                    cur.voip_relay_ticket = resp.voip_ticket;
                                                }
                                                if cur.apns_alert_token == reg.apns_alert_token
                                                    && resp.alert_ticket.is_some()
                                                {
                                                    cur.alert_relay_ticket = resp.alert_ticket;
                                                }
                                                stored(inner.store.upsert_push(cur));
                                                let calls = Self::collect_ringing_apns_calls_for_client(
                                                    &inner, &cid,
                                                );
                                                drop(inner);
                                                hub.spawn_apns_call_pushes(calls);
                                            }
                                        }
                                        Err(e) => {
                                            log::warn!("APNs relay attestation failed for {cid}: {e}");
                                        }
                                    }
                                });
                                return;
                            }
                        }
                    }
                }
            }
            ClientToHub::Logout => {
                stored(inner.store.remove_push(client_id));
                Self::release_client_session(&mut inner, session_id, true);
                routes_dirty = true;
            }
            ClientToHub::MarkRead { reads } => Self::mark_read(&mut inner, &reads),
            ClientToHub::DeleteSms { req_id, seqs } => {
                let result = inner.store.delete_sms(&seqs);
                let committed = result.is_ok();
                let gone = stored(result);
                if !gone.seqs.is_empty() {
                    let told = HubToClient::SmsDeleted {
                        seqs: gone.seqs,
                        del_seq: gone.del_seq,
                    };
                    Self::broadcast_to_clients(&inner, &told);
                    for (device_id, remote_ids) in gone.by_device {
                        Self::send_to_agent(
                            &inner,
                            &device_id,
                            &HubToAgent::SmsDeleted { remote_ids },
                        );
                    }
                }
                Self::send_to_client_session(&inner, session_id, &HubToClient::CmdAck {
                    req_id,
                    ok: committed,
                    message: if committed { "deleted".into() } else { "store_error".into() },
                });
            }
            ClientToHub::DeleteCalls { req_id, seqs } => {
                let result = inner.store.delete_calls(&seqs);
                let committed = result.is_ok();
                let gone = stored(result);
                if !gone.seqs.is_empty() {
                    let told = HubToClient::CallsDeleted {
                        seqs: gone.seqs,
                        del_seq: gone.del_seq,
                    };
                    Self::broadcast_to_clients(&inner, &told);
                    for (device_id, remote_ids) in gone.by_device {
                        Self::send_to_agent(
                            &inner,
                            &device_id,
                            &HubToAgent::CallsDeleted { remote_ids },
                        );
                    }
                }
                Self::send_to_client_session(&inner, session_id, &HubToClient::CmdAck {
                    req_id,
                    ok: committed,
                    message: if committed { "deleted".into() } else { "store_error".into() },
                });
            }
            ClientToHub::Dial {
                req_id,
                op_id,
                device_id,
                slot_selector,
                number,
            } => {
                let Some(op_key) = self.begin_client_op(&mut inner, session_id, req_id, client_id, op_id, now) else {
                    return;
                };
                log::info!("client {client_name:?}: dial {number} on {device_id} line {slot_selector:?}");
                let forwarded = self.forward_to_agent(
                    &mut inner,
                    session_id,
                    req_id,
                    &device_id,
                    Some(op_key),
                    |req_id| HubToAgent::Dial {
                        req_id,
                        slot_selector,
                        number,
                    },
                );
                if let Some(pending) = forwarded {
                    pending.dialled_by = Some((client_id.to_string(), client_name.to_string()));
                }
            }
            ClientToHub::AnswerCall { req_id, device_id, call_id }
            | ClientToHub::TakeoverCall {
                req_id,
                device_id,
                call_id,
            } => {
                let call_state = inner
                    .devices
                    .get(&device_id)
                    .filter(|d| d.online)
                    .and_then(|d| {
                        d.active_calls
                            .iter()
                            .find(|c| c.call_id == call_id && c.phase != CallPhase::Ended)
                            .map(|c| (c.direction, c.phase))
                    });
                let key = (device_id.clone(), call_id.clone());
                // A call that is on is taken over from whoever has it. One that nobody has
                // is taken as it stands: answered if it rings in, and a call out (whose
                // client is gone, perhaps before the far end picked up) simply had.
                let refusal = match call_state {
                    _ if !inner.agents.contains_key(&device_id) => Some("device_offline"),
                    None => Some("call_not_found"),
                    Some((_, CallPhase::Active)) if takeover => None,
                    _ if inner.call_claims.contains_key(&key) => Some("call_already_claimed"),
                    Some((CallDirection::Inbound, CallPhase::Ringing)) => None,
                    Some((CallDirection::Outbound, _)) if takeover => None,
                    _ => Some("call_not_active"),
                };
                if let Some(reason) = refusal {
                    Self::send_to_client_session(&inner, session_id, &HubToClient::CmdAck {
                        req_id, ok: false, message: reason.into(),
                    });
                    return;
                }
                let ringing = matches!(call_state, Some((CallDirection::Inbound, CallPhase::Ringing)));
                if ringing {
                    let Some(pending) = self.forward_to_agent(
                        &mut inner,
                        session_id,
                        req_id,
                        &device_id,
                        None,
                        |req_id| HubToAgent::Answer {
                            req_id,
                            call_id: call_id.clone(),
                        },
                    ) else { return };
                    pending.answering = Some(call_id.clone());
                }
                self.claim_call(
                    &mut inner,
                    &device_id,
                    &call_id,
                    client_id.to_string(),
                    client_name.to_string(),
                    session_id,
                );
                routes_dirty = true;
                if !ringing {
                    Self::send_to_client_session(&inner, session_id, &HubToClient::CmdAck {
                        req_id, ok: true, message: "call_taken_over".into(),
                    });
                }
            }
            ClientToHub::HangupCall {
                req_id,
                device_id,
                call_id,
            } => {
                log::info!("client {client_name:?}: hang up {device_id}/{call_id}");
                self.forward_to_agent(
                    &mut inner,
                    session_id,
                    req_id,
                    &device_id,
                    None,
                    |req_id| HubToAgent::Hangup { req_id, call_id },
                );
            }
            ClientToHub::SendDtmf {
                req_id,
                device_id,
                call_id,
                digit,
            } => {
                self.forward_to_agent(
                    &mut inner,
                    session_id,
                    req_id,
                    &device_id,
                    None,
                    |req_id| HubToAgent::SendDtmf {
                        req_id,
                        call_id,
                        digit,
                    },
                );
            }
            ClientToHub::SendSms {
                req_id,
                op_id,
                device_id,
                slot_selector,
                to,
                text,
            } => {
                if text.len() > MAX_SMS_TEXT_BYTES {
                    Self::send_to_client_session(
                        &inner,
                        session_id,
                        &HubToClient::CmdAck {
                            req_id,
                            ok: false,
                            message: "sms_too_long".into(),
                        },
                    );
                    return;
                }
                let Some(op_key) = self.begin_client_op(&mut inner, session_id, req_id, client_id, op_id, now) else {
                    return;
                };
                self.forward_to_agent(
                    &mut inner,
                    session_id,
                    req_id,
                    &device_id,
                    Some(op_key),
                    |req_id| HubToAgent::SendSms {
                        req_id,
                        slot_selector,
                        to,
                        text,
                    },
                );
            }
            ClientToHub::SwitchEsim {
                req_id,
                device_id,
                iccid,
            } => {
                self.forward_to_agent(
                    &mut inner,
                    session_id,
                    req_id,
                    &device_id,
                    None,
                    |req_id| HubToAgent::SwitchEsim { req_id, iccid },
                );
            }
            ClientToHub::SetLineMode {
                req_id,
                device_id,
                iccid,
                mode,
            } => {
                self.forward_to_agent(
                    &mut inner,
                    session_id,
                    req_id,
                    &device_id,
                    None,
                    |req_id| HubToAgent::SetLineMode {
                        req_id,
                        iccid,
                        mode,
                    },
                );
            }
            ClientToHub::SetFlightMode {
                req_id,
                device_id,
                flight_mode,
            } => {
                self.forward_to_agent(
                    &mut inner,
                    session_id,
                    req_id,
                    &device_id,
                    None,
                    |req_id| HubToAgent::SetFlightMode {
                        req_id,
                        flight_mode,
                    },
                );
            }
            ClientToHub::RenameDevice {
                req_id,
                device_id,
                name,
            } => {
                let clean = match normalize_device_name(&name) {
                    Ok(s) => s,
                    Err(why) => {
                        Self::send_to_client_session(
                            &inner,
                            session_id,
                            &HubToClient::CmdAck {
                                req_id,
                                ok: false,
                                message: why.into(),
                            },
                        );
                        return;
                    }
                };
                if !inner.devices.contains_key(&device_id) {
                    Self::send_to_client_session(
                        &inner,
                        session_id,
                        &HubToClient::CmdAck {
                            req_id,
                            ok: false,
                            message: "device_not_found".into(),
                        },
                    );
                    return;
                }
                if let Err(e) = inner.store.set_device_name(&device_id, &clean) {
                    log::error!("store set_device_name: {e}");
                    Self::send_to_client_session(
                        &inner,
                        session_id,
                        &HubToClient::CmdAck {
                            req_id,
                            ok: false,
                            message: "store_error".into(),
                        },
                    );
                    return;
                }
                let updated_dev = if let Some(dev) = inner.devices.get_mut(&device_id) {
                    dev.device_name = if !clean.is_empty() {
                        clean
                    } else if !dev.device_model.is_empty() {
                        dev.device_model.clone()
                    } else {
                        "Gateway".to_string()
                    };
                    Some(dev.clone())
                } else {
                    None
                };
                if let Some(device) = updated_dev {
                    if device_id != crate::demo::DEMO_DEVICE_ID {
                        let _ = stored(inner.store.upsert_device_inventory(&device));
                    }
                    let effective_name = device.device_name.clone();
                    Self::broadcast_to_clients(&inner, &HubToClient::DeviceUpdated { device });
                    Self::send_to_client_session(
                        &inner,
                        session_id,
                        &HubToClient::CmdAck {
                            req_id,
                            ok: true,
                            message: effective_name,
                        },
                    );
                }
            }
            ClientToHub::CheckUpdates => self.check_updates(&mut inner, true),
            ClientToHub::UpgradeHub => self.upgrade_hub(&mut inner),
            ClientToHub::UpgradeNode { device_id } => self.upgrade_node(&mut inner, device_id),
            ClientToHub::P2pCandidates {
                session_id: p2p_session_id,
                candidates,
            } => {
                let to = inner
                    .p2p_sessions
                    .get(&p2p_session_id)
                    .filter(|e| e.client_session_id == session_id);
                if let (Some(entry), false) = (to, candidates.is_empty()) {
                    Self::send_to_agent(
                        &inner,
                        &entry.device_id,
                        &HubToAgent::P2pPeerCandidates {
                            session_id: p2p_session_id,
                            candidates,
                        },
                    );
                }
            }
        }
        if routes_dirty {
            self.rebuild_audio_routes(&inner);
        }
    }

    fn forward_to_agent<'pending>(
        &self,
        inner: &'pending mut HubInner,
        client_session_id: u64,
        client_req_id: u64,
        device_id: &str,
        op_key: Option<(String, String)>,
        build: impl FnOnce(u64) -> HubToAgent,
    ) -> Option<&'pending mut PendingAgentReq> {
        let hub_req_id = inner.next_hub_req_id;
        let refusal = match inner.agents.get(device_id) {
            None => "device_offline",
            Some(agent) if agent.sink.send(&build(hub_req_id)) => {
                let agent_session_id = agent.session_id;
                inner.next_hub_req_id += 1;
                let pending = inner.pending_reqs.entry((device_id.to_string(), hub_req_id))
                    .or_insert_with(|| PendingAgentReq {
                        agent_session_id,
                        client_session_id,
                        client_req_ids: vec![client_req_id],
                        deadline: Instant::now() + NODE_COMMAND_TIMEOUT + Duration::from_secs(5),
                        op_key,
                        dialled_by: None,
                        answering: None,
                    });
                return Some(pending);
            }
            Some(_) => "device_busy",
        };
        Self::send_to_client_session(
            inner,
            client_session_id,
            &HubToClient::CmdAck {
                req_id: client_req_id,
                ok: false,
                message: refusal.into(),
            },
        );
        None
    }

    pub(crate) fn relay_client_audio_fast(&self, session_id: u64, raw_frame: Vec<u8>) {
        self.relayed_client_audio_pkts
            .fetch_add(1, Ordering::Relaxed);
        let Ok(header) = AudioPacket::peek_header(&raw_frame[1..]) else { return };
        let routes = self.audio_routes.read().unwrap_or_else(|error| error.into_inner()).clone();
        let owner = routes.call_owners.get(header.device_id).and_then(|calls| calls.get(header.call_id));
        if owner == Some(&session_id) {
            if let Some((_, sink)) = routes.agents.get(header.device_id) {
                sink.push_audio(raw_frame);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::DeviceSmsRecord;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn node_times_are_read_by_their_age() {
        let hub_now = 1_800_000_000;
        let node_now = hub_now + 8 * 3600;
        assert_eq!(hub_time(node_now - 10, node_now, hub_now), hub_now - 10);
        assert_eq!(hub_time(4_000, 4_600, hub_now), hub_now - 600);
        assert_eq!(hub_time(hub_now - 3600, hub_now, hub_now), hub_now - 3600);
        assert_eq!(hub_time(node_now + 90, node_now, hub_now), hub_now);
        assert_eq!(hub_time(4_000, node_now, hub_now), hub_now);
    }

    #[tokio::test]
    async fn a_backlog_keeps_its_times_whatever_the_nodes_clock_says() {
        let dir = std::env::temp_dir().join(format!("telrio_hub_times_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hub = HubRuntime::open(HubServerConfig {
            data_dir: dir.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: String::new(),
            client_token: String::new(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        })
        .unwrap();
        let node_now = now_unix_sec() + 8 * 3600;
        let sms = |id: &str, node_time: u64| DeviceSmsRecord {
            remote_id: id.into(),
            line_iccid: "894410".into(),
            line_number: "100".into(),
            line_label: String::new(),
            direction: SmsDirection::In,
            peer_number: "200".into(),
            text: id.into(),
            timestamp_sec: node_time,
        };
        let upload = |records| AgentToHub::SmsUpsert {
            records,
            clock_unix_sec: node_now,
        };
        hub.on_agent_control("node", None, upload(vec![sms("live", node_now - 1)]))
            .await;
        hub.on_agent_control(
            "node",
            None,
            upload(vec![
                sms("an hour ago", node_now - 3600),
                sms("a minute ago", node_now - 60),
            ]),
        )
        .await;

        let stored = hub.inner.lock().await.store.sms.since(0).to_vec();
        let ages: Vec<(String, u64)> = stored
            .iter()
            .map(|r| (r.text.clone(), now_unix_sec().saturating_sub(r.timestamp_sec)))
            .collect();
        let age_of = |text: &str| ages.iter().find(|(t, _)| t == text).unwrap().1;
        assert!(age_of("live") <= 3, "{ages:?}");
        assert!((3600..=3603).contains(&age_of("an hour ago")), "{ages:?}");
        assert!((60..=63).contains(&age_of("a minute ago")), "{ages:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_history_commit_stops_later_frames_advancing_the_watermark() {
        let dir = std::env::temp_dir().join(format!("telrio-upload-error-{}", std::process::id()));
        let hub = HubRuntime::open(HubServerConfig {
            data_dir: dir.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: String::new(),
            client_token: String::new(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        }).unwrap();
        let (agent, _inbox) = PeerSink::new(hub.link_timing());
        let session = hub.node_connected("node", agent.clone(), false).await;
        HubRuntime::finish_upload(&*hub.inner.lock().await, "node", false);
        assert!(agent.is_closed());
        let next = AgentToHub::SmsUpsert {
            records: vec![DeviceSmsRecord {
                remote_id: "1_2".into(), line_iccid: "line".into(), line_number: "100".into(),
                line_label: String::new(), direction: SmsDirection::In, peer_number: "200".into(),
                text: "next".into(), timestamp_sec: 1,
            }],
            clock_unix_sec: 1,
        };
        hub.on_agent_control("node", Some(session), next.clone()).await;
        assert_eq!(hub.inner.lock().await.store.sms.watermark("node"), None);
        let (agent, _inbox) = PeerSink::new(hub.link_timing());
        let new_session = hub.node_connected("node", agent, false).await;
        hub.on_agent_control("node", Some(new_session), next).await;
        assert_eq!(hub.inner.lock().await.store.sms.watermark("node").as_deref(), Some("1_2"));
        drop(hub);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn only_the_current_session_can_submit_a_valid_sms() {
        let dir = std::env::temp_dir().join(format!("telrio_hub_sms_limit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hub = HubRuntime::open(HubServerConfig {
            data_dir: dir.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: String::new(),
            client_token: String::new(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        })
        .unwrap();
        let (sink, _inbox) = PeerSink::new(hub.link_timing());
        hub.node_connected("node", sink, false).await;
        let (first, _first_inbox) = PeerSink::new(hub.link_timing());
        let (second, _second_inbox) = PeerSink::new(hub.link_timing());
        let connect = |sink| hub.client_connected("client", "Client", ClientPlatform::Cli, true, true, sink);
        let replaced = connect(first).await.unwrap();
        let current = connect(second).await.unwrap();
        let sms = |op_id: &str, text: String| ClientToHub::SendSms {
            req_id: 1,
            op_id: op_id.into(),
            device_id: "node".into(),
            slot_selector: "0".into(),
            to: "+1234567890".into(),
            text,
        };
        let submit = |session, cmd| hub.on_client_control(session, "client", "Client", cmd);
        submit(replaced, sms("op-1", "test".into())).await;
        submit(current, sms("op-2", "x".repeat(MAX_SMS_TEXT_BYTES + 1))).await;
        submit(current, sms("", "test".into())).await;
        assert!(hub.inner.lock().await.pending_reqs.is_empty());
        submit(current, sms("op-3", "test".into())).await;
        assert_eq!(hub.inner.lock().await.pending_reqs.len(), 1);
        drop(hub);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn silent_node_times_out_once_and_releases_its_pending_answer() {
        use telrio_proto::lanes::Outbound;
        use telrio_proto::RawWireFrame;

        let dir = std::env::temp_dir().join(format!("telrio-timeout-{}", std::process::id()));
        let bound = HubRuntime::bind_and_spawn(HubServerConfig {
            data_dir: dir.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: String::new(),
            client_token: String::new(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        }).await.unwrap();
        let hub = &bound.runtime;
        let (agent, _commands) = PeerSink::new(hub.link_timing());
        let node = hub.node_connected("node", agent, false).await;
        let mut device = crate::demo::initial_device(now_unix_sec());
        device.active_calls.push(ActiveCallInfo {
            call_id: "ringing".into(),
            slot_index: 0,
            line_iccid: device.lines[0].iccid.clone(),
            line_number: device.lines[0].number.clone(),
            line_label: String::new(),
            peer_number: "1234".into(),
            direction: CallDirection::Inbound,
            phase: CallPhase::Ringing,
            voice: None,
            started_unix_sec: now_unix_sec(),
            claimed_by_client_id: None,
            claimed_by_name: None,
        });
        hub.on_agent_control("node", Some(node), AgentToHub::StateSnapshot {
            device, clock_unix_sec: now_unix_sec(),
        }).await;
        let (client, mut inbox) = PeerSink::new(hub.link_timing());
        let session = hub.client_connected("phone", "Phone", ClientPlatform::Ios, true, true, client.clone()).await.unwrap();
        hub.on_client_control(session, "phone", "Phone", ClientToHub::AnswerCall {
            req_id: 42,
            device_id: "node".into(),
            call_id: "ringing".into(),
        }).await;
        let req_id = {
            let mut inner = hub.inner.lock().await;
            assert_eq!(inner.call_claims.len(), 1);
            let ((_, req_id), pending) = inner.pending_reqs.iter_mut().next().unwrap();
            assert!(pending.deadline > Instant::now() + Duration::from_secs(120));
            pending.deadline = Instant::now();
            *req_id
        };
        let message = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(Outbound::Frame(frame)) = inbox.next(&client).await {
                if let Ok(RawWireFrame::Control(data)) = RawWireFrame::decode(&frame) {
                    if let Ok(HubToClient::CmdAck { req_id: 42, ok: false, message }) = serde_json::from_slice(&data) {
                        return message;
                    }
                }
            }
            panic!("client disconnected before the timeout");
        }).await.unwrap();
        assert_eq!(message, "timeout");
        hub.on_agent_control("node", Some(node), AgentToHub::CmdResult {
            req_id, ok: true, message: "late".into(),
        }).await;
        assert!(hub.inner.lock().await.call_claims.is_empty());
        assert!(hub.inner.lock().await.pending_reqs.is_empty());
        assert!(tokio::time::timeout(Duration::from_millis(20), inbox.next(&client)).await.is_err());
        bound.shutdown().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn shutdown_releases_the_store_during_a_call_lease() {
        let dir = std::env::temp_dir().join(format!("telrio-lease-{}", std::process::id()));
        let bound = HubRuntime::bind_and_spawn(HubServerConfig {
            data_dir: dir.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: String::new(),
            client_token: String::new(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        })
        .await
        .unwrap();
        let (sink, _inbox) = PeerSink::new(bound.runtime.link_timing());
        let session = bound.runtime
            .client_connected("mobile", "Phone", ClientPlatform::Ios, true, true, sink)
            .await
            .unwrap();
        bound.runtime.inner.lock().await.call_claims.insert(
            ("node".into(), "call".into()),
            ("mobile".into(), "Phone".into(), session),
        );
        bound.runtime.client_disconnected(session, false).await;
        assert_eq!(bound.runtime.inner.lock().await.client_call_leases.len(), 1);
        let runtime = Arc::downgrade(&bound.runtime);
        bound.shutdown().await;
        assert!(runtime.upgrade().is_none());
        drop(HubStore::open(&dir, HubStoreConfig::default()).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn peer_accept_loop_bounds_sessions_and_cancels_children_on_shutdown() {
        let dir = std::env::temp_dir().join(format!("telrio_hub_accept_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hub = HubRuntime::open(HubServerConfig {
            data_dir: dir.clone(),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: String::new(),
            client_token: String::new(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let entered = Arc::new(AtomicUsize::new(0));
        let task_entered = Arc::clone(&entered);
        let (stop, stopped) = watch::channel(());
        let accept_task = tokio::spawn(accept_peers(listener, Arc::clone(&hub), stopped, 1, move |_, mut stream| {
            let entered = Arc::clone(&task_entered);
            async move {
                entered.fetch_add(1, Ordering::SeqCst);
                let mut byte = [0u8; 1];
                let _ = stream.read(&mut byte).await;
            }
        }));

        let mut first = TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while entered.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut excess = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(1), excess.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed, 0, "over-limit peer must be closed");
        assert_eq!(entered.load(Ordering::SeqCst), 1);

        stop.send_replace(());
        accept_task.await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(1), first.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed, 0, "shutdown must cancel active peer tasks");
        drop(hub);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
