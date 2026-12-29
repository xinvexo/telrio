//! Event-driven `TelrioClient` controller: the link to the hub (WebSocket, with or without
//! TLS under it, carrying the protected link of `telrio_proto::link`), reconnection with
//! backoff, the paged fetch of history, Call Forking state transitions, and the voice of a
//! call between the audio device and the network.

mod update;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};
use telrio_proto::lanes::{LaneQueue, LinkReader, Outbound, WriteEnd};
use telrio_proto::link::{self, Link, LinkError, OpenError, Role};
use telrio_proto::net::{host_addrs, host_moved, Stand};
use telrio_proto::p2p::{DirectCalls, IceSrtpCallSession, IceSrtpConfig};
use telrio_proto::push::relay_attest_client_data_hash;
use telrio_proto::{
    normalize_device_name, now_unix_sec, random_jitter_backoff, random_nonzero_u64,
    sanitize_dial_input, sanitize_phone_recipient, ActiveCallInfo, AudioPacket, CallDirection,
    CallPhase, ClientPlatform, ClientToHub, HubToClient, IncomingCallPushPayload, LineAccess,
    LineAccessMode, LinkTiming, RawWireFrame, SampleRate, SmsDirection, SmsRecord, VoicePacket,
    MAX_IN_FLIGHT, MAX_SMS_TEXT_BYTES,
};
use telrio_tls::MaybeTls;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::timeout;

use crate::audio::{Downlink, Uplink};
use crate::text::t;
use crate::state::{
    flatten_ready_lines, resolve_dial_line, AudioMode, CallAsk, ClientCallView, ClientPreferences,
    ClientState, ConnectionState, ConnectionView, FailedSmsDraft, HubEndpoint, PendingCardOp,
    PendingOutboundSms, ReadyLine, ReconciledCalls, SmsThreadKey, ThreadSmsPage, UiSnapshot,
    UiStatePatch, UiSubscriptionId,
};

/// Resolve an outbound call or SMS to whichever online gateway currently hosts the requested card
/// ("员工A调到了B部门"): if `slot_selector` names a card (`iccid` or `number`) that is registered on
/// another online gateway, route to that gateway automatically while preserving explicit
/// `(device_id, slot_index)` addressing for single-node / demo / negative-test callers.
fn route_card_command<'a>(
    st: &'a ClientState,
    hint_device_id: &str,
    slot_selector: &str,
) -> (
    String,
    String,
    Option<(&'a telrio_proto::DeviceStatus, &'a telrio_proto::SimLineStatus)>,
) {
    let matches_card_id = |l: &telrio_proto::SimLineStatus| {
        !slot_selector.is_empty()
            && ((!l.iccid.is_empty() && l.iccid == slot_selector)
                || (!l.number.is_empty() && l.number == slot_selector))
    };
    if !hint_device_id.is_empty() {
        if let Some(dev) = st
            .devices
            .iter()
            .find(|d| d.online && d.device_id == hint_device_id)
        {
            if let Some(l) = dev.lines.iter().find(|l| l.registered && matches_card_id(l)) {
                let sel = if !l.iccid.is_empty() {
                    l.iccid.clone()
                } else {
                    l.slot_index.to_string()
                };
                return (dev.device_id.clone(), sel, Some((dev, l)));
            }
        }
    }
    if !slot_selector.is_empty() {
        for dev in st.devices.iter().filter(|d| d.online) {
            if let Some(l) = dev.lines.iter().find(|l| l.registered && matches_card_id(l)) {
                let sel = if !l.iccid.is_empty() {
                    l.iccid.clone()
                } else {
                    l.slot_index.to_string()
                };
                return (dev.device_id.clone(), sel, Some((dev, l)));
            }
        }
    }
    if let Some(dev) = (!hint_device_id.is_empty())
        .then(|| st.devices.iter().find(|d| d.device_id == hint_device_id))
        .flatten()
    {
        let matched = dev
            .lines
            .iter()
            .find(|l| {
                matches_card_id(l)
                    || (!slot_selector.is_empty() && l.slot_index.to_string() == slot_selector)
            })
            .or_else(|| dev.lines.first());
        if dev.online || !slot_selector.is_empty() {
            return (
                dev.device_id.clone(),
                slot_selector.to_string(),
                matched.map(|l| (dev, l)),
            );
        }
    }
    if hint_device_id.is_empty() {
        let ready = flatten_ready_lines(&st.devices);
        if let Some(idx) = resolve_dial_line(&st.prefs, &ready) {
            let rl = &ready[idx];
            if let Some(dev) = st.devices.iter().find(|d| d.device_id == rl.device_id) {
                let matched = dev
                    .lines
                    .iter()
                    .find(|l| l.iccid == rl.line.iccid)
                    .or_else(|| dev.lines.first());
                return (
                    rl.device_id.clone(),
                    rl.slot_selector(),
                    matched.map(|l| (dev, l)),
                );
            }
        }
    }
    (hint_device_id.to_string(), slot_selector.to_string(), None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandKind {
    Dial,
    CallControl,
    SendSms,
    DeleteSms,
    DeleteCalls,
    /// A change of profile, or of the radio switch: done when it is answered.
    CardConfig,
    /// The access chosen for a line, or the line switched off. The answer says the choice was
    /// taken; what the line then does about it is the line's to show.
    LineMode,
    DeviceConfig,
    Esim,
}

/// Why a command failed, in the user's words. What the hub, a node or this client answers
/// with is a name from this list; anything else is said as it came.
pub fn humanize_command_error(msg: &str) -> &str {
    let t = t();
    match msg {
        "not_connected" => t.err_not_connected,
        "write_error" | "disconnected" => t.err_disconnected,
        "client_busy" => t.err_client_busy,
        "timeout" => t.err_timeout,
        "frame_too_large" => t.err_frame_too_large,
        "auth_failed" | "invalid_token" => t.err_auth_failed,
        "session_replaced" => t.err_session_replaced,
        "device_offline" => t.err_device_offline,
        "line_not_registered" => t.err_line_not_registered,
        "ims_line_busy" => t.err_line_busy,
        "call_already_claimed" => t.err_call_claimed,
        "call_not_active" => t.err_call_not_active,
        "call_ended" => t.call_ended,
        "invalid_number" => t.err_invalid_number,
        "sms_too_long" => t.err_sms_too_long,
        "invalid_device_name" => t.err_invalid_device_name,
        "device_name_too_long" => t.err_device_name_too_long,
        "device_not_found" => t.err_device_not_found,
        "store_error" => t.err_store,
        "no_ready_line" => t.err_no_ready_line,
        "call_active" => t.err_call_active,
        "radio_off" => t.err_radio_off,
        "no_cellular_baseband" => t.err_no_baseband,
        "volte_needs_home_profile" => t.err_volte_needs_home,
        "volte_with_epdg_override" => t.err_volte_with_epdg,
        "max_lines_reached" => t.err_max_lines,
        "line_busy" => t.err_line_busy,
        "not_euicc" => t.err_not_euicc,
        "sim_not_ready" => t.err_sim_not_ready,
        "euicc_busy" => t.err_euicc_busy,
        "invalid_iccid" => t.err_invalid_iccid,
        "invalid_activation_code" => t.err_invalid_activation_code,
        "invalid_confirmation_code" => t.err_invalid_confirmation_code,
        "confirmation_code_required" => t.err_confirmation_code_required,
        "esim_wrong_confirmation_code" => t.err_wrong_confirmation_code,
        "esim_code_refused" => t.err_esim_code_refused,
        "esim_profile_in_use" => t.err_esim_profile_in_use,
        "esim_profile_unavailable" => t.err_esim_profile_unavailable,
        "esim_already_installed" => t.err_esim_already_installed,
        "esim_insufficient_memory" => t.err_esim_no_memory,
        "esim_iccid_mismatch" => t.err_esim_iccid_mismatch,
        "esim_nickname_too_long" => t.err_esim_nickname_too_long,
        "esim_profile_still_enabled" => t.err_esim_still_enabled,
        "esim_delete_disallowed" => t.err_esim_delete_disallowed,
        "qr_not_found" => t.qr_not_found,
        other => other,
    }
}

/// Single authoritative user-facing toast formatter for completed/failed RPCs across platforms.
pub fn format_command_feedback(
    kind: CommandKind,
    ok: bool,
    message: &str,
    was_card_op: bool,
) -> Option<String> {
    let t = t();
    if ok {
        return match kind {
            CommandKind::DeviceConfig => Some(t.done_device_renamed.into()),
            CommandKind::CardConfig if was_card_op => Some(t.done_card_config.into()),
            CommandKind::Esim => match message {
                "profile_installed" => Some(t.done_esim_installed.into()),
                "profile_renamed" => Some(t.done_esim_renamed.into()),
                "profile_deleted" => Some(t.done_esim_deleted.into()),
                _ => None,
            },
            _ => None,
        };
    }
    let what = match kind {
        CommandKind::Dial => t.fail_dial,
        CommandKind::SendSms => t.fail_send_sms,
        CommandKind::DeleteSms | CommandKind::DeleteCalls => t.fail_delete,
        CommandKind::CardConfig | CommandKind::LineMode => t.fail_card_config,
        CommandKind::Esim => t.fail_esim,
        CommandKind::DeviceConfig => t.fail_device_config,
        CommandKind::CallControl => t.fail_call_control,
    };
    Some(t.failure(what, humanize_command_error(message)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ClientEvent {
    SnapshotChanged,
    IncomingCallRinging {
        device_id: String,
        call: ActiveCallInfo,
    },
    CallClaimedElsewhere {
        device_id: String,
        call_id: String,
        claimed_by_name: String,
    },
    CallEnded {
        device_id: String,
        call_id: String,
        reason: String,
    },
    NewInboundSms {
        sms: SmsRecord,
    },
    CommandFeedback {
        req_id: u64,
        kind: CommandKind,
        ok: bool,
        message: String,
    },
    /// Requests an App Attest object from the iOS host for `client_data_hash` (Base64)
    /// to pass back via `submit_push_attest`.
    PushAttestRequested {
        client_data_hash: String,
    },
    /// Downloaded update package at `path` ready for platform installation.
    UpdateReady {
        path: String,
    },
}

/// Local reuse TTL for a cached App Attest object (leaf certificates are valid for 72h).
const PUSH_ATTESTATION_REUSE_SEC: u64 = 86_400;

/// Cached iOS APNs registration and its corresponding App Attest proof.
#[derive(Default)]
struct PushState {
    /// Active `ClientToHub::RegisterPush` message re-sent on reconnect.
    registration: Option<ClientToHub>,
    /// True while awaiting an attestation from the platform for `registration`.
    attest_wanted: bool,
    /// Cached `(attestation_b64, created_unix_sec)` for `registration`.
    attestation: Option<(String, u64)>,
}

/// Next action required to satisfy a hub push-attestation request.
#[derive(Debug, PartialEq, Eq)]
enum AttestStep {
    /// Send a cached or newly created Base64 attestation to the hub.
    Hand(String),
    /// Prompt the platform to attest `client_data_hash` (Base64).
    Make(String),
}

impl PushState {
    fn register(&mut self, registration: ClientToHub) {
        if self.registration.as_ref() != Some(&registration) {
            *self = Self { registration: Some(registration), ..Self::default() };
        }
    }

    /// Computes the Base64 `clientDataHash` over this client's locally registered APNs tokens.
    fn client_data_hash(&self) -> Option<String> {
        let Some(ClientToHub::RegisterPush { apns_voip_token, apns_alert_token, sandbox, .. }) = &self.registration
        else {
            return None;
        };
        relay_attest_client_data_hash(*sandbox, apns_voip_token.as_deref(), apns_alert_token.as_deref())
            .map(|hash| Base64::encode_string(&hash))
    }

    /// Handles `HubToClient::RequestPushAttest`, reusing a cached attestation if under 24h old.
    fn asked(&mut self, now: u64) -> Option<AttestStep> {
        let client_data_hash = self.client_data_hash()?;
        let recent = |made: u64| now.saturating_sub(made) < PUSH_ATTESTATION_REUSE_SEC;
        let made = self.attestation.clone().filter(|(_, made)| recent(*made));
        self.attest_wanted = made.is_none();
        Some(match made {
            Some((attestation, _)) => AttestStep::Hand(attestation),
            None => AttestStep::Make(client_data_hash),
        })
    }

    /// Records a platform-generated attestation if `client_data_hash` still matches the active
    /// registration; re-prompts if tokens changed while attestation was in flight.
    fn made(&mut self, client_data_hash: &str, attestation: &str, now: u64) -> Option<AttestStep> {
        let registered = self.client_data_hash()?;
        if registered != client_data_hash {
            return self.attest_wanted.then_some(AttestStep::Make(registered));
        }
        self.attest_wanted = false;
        self.attestation = Some((attestation.to_string(), now));
        Some(AttestStep::Hand(attestation.to_string()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LinkTarget {
    endpoint: HubEndpoint,
    manual: bool,
    token: String,
    client_id: String,
    client_name: String,
}

enum LoopDirective {
    SendControl {
        req_id: Option<u64>,
        cmd: ClientToHub,
    },
    Shutdown,
}

const DIRECTIVE_QUEUE_CAP: usize = 256;
const RETRY_SMS_WINDOW: Duration = Duration::from_secs(15);
/// Disconnect reason reported when the local interface IP disappears.
const NETWORK_CHANGED: &str = "network_changed";
/// Maximum duration to retain a call without any active media path (hub or direct P2P) before
/// dropping it locally; exceeds the hub's orphan-call grace window.
const HOLD_VOICELESS_CALL: Duration = Duration::from_secs(60);
/// Keep room for ordered history pagination even when API callers or ICE discovery burst.
const INTERNAL_QUEUE_RESERVE: usize = 16;

struct ClientInner {
    state: Mutex<ClientState>,
    /// Single desired server target (`None` = disconnected / unconfigured).
    target_tx: watch::Sender<Option<LinkTarget>>,
    /// Whether this client's UI is actively visible in the foreground (`false` on mobile until
    /// UIKit/Android explicitly reports foreground `.active`, `true` on desktop/CLI).
    foreground: AtomicBool,
    push: Mutex<PushState>,
    /// The two directions of the call's voice, each for its own audio thread (and for the
    /// thread that binds calls to them): never both held at once.
    uplink: Mutex<Uplink>,
    downlink: Mutex<Downlink>,
    events: Mutex<VecDeque<ClientEvent>>,
    event_cb: Mutex<Option<Box<dyn Fn() + Send + Sync + 'static>>>,
    wakeup_pending: AtomicBool,
    resume_notify: Notify,
    /// This client carries a call's voice.
    carries_voice: AtomicBool,
    /// Somebody depends on the link to the hub at this moment: a call's voice, or the user
    /// looking at the app. While that is so the link is watched (`while_link_watched`).
    link_watched: watch::Sender<bool>,
    /// Something asked of a call waits to be sent (`CallIntent`).
    intent_notify: Notify,
    /// A call has lost every way for its voice, or has one again (`call_keeper`).
    voiceless_notify: Notify,
    disk_notify: Notify,
    /// Serialize snapshot selection and file replacement, including the final shutdown flush.
    disk_write: Mutex<()>,
    shutting_down: AtomicBool,
    directive_tx: mpsc::Sender<LoopDirective>,
    /// Outbound lane queue for the active hub link (carries relayed uplink audio when P2P is unavailable).
    hub_queue: Mutex<Option<Arc<LaneQueue>>>,
    direct: DirectCalls,
    next_req_id: Arc<AtomicU64>,
    op_nonce: u64,
    in_flight_kinds: Mutex<VecDeque<(u64, CommandKind)>>,
    /// Already-transmitted `SendSms` frames awaiting Hub `CmdAck`, replayed idempotently with
    /// the exact same `op_id` across transient (`<= 15s`) WebSocket reconnects.
    retryable_sms: Mutex<VecDeque<(Instant, u64, ClientToHub)>>,
    link_timing: LinkTiming,
    start_instant: Instant,
    /// The history the hub holds has all been fetched on this link. Until then what the hub
    /// announces as new is left for the fetch to bring, in its place.
    history_fetched: AtomicBool,
    updater: update::Updater,
}

pub struct TelrioClient {
    inner: Arc<ClientInner>,
    rt_handle: tokio::runtime::Handle,
    rt: Mutex<Option<tokio::runtime::Runtime>>,
}

impl Drop for TelrioClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl TelrioClient {
    /// Start client with its own background Tokio runtime (ideal for macOS AppKit / iOS Swift FFI).
    pub fn start_standalone(data_dir: Option<PathBuf>, platform: ClientPlatform) -> Arc<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("telrio-core")
            .build()
            .expect("build telrio-core tokio runtime");
        let handle = rt.handle().clone();
        Self::start_on_runtime(&handle, Some(rt), data_dir, platform, LinkTiming::default())
    }

    /// Start client on an existing Tokio runtime handle (ideal for tests and CLI harnesses).
    pub fn start_with_handle(
        handle: &tokio::runtime::Handle,
        data_dir: Option<PathBuf>,
        platform: ClientPlatform,
    ) -> Arc<Self> {
        Self::start_on_runtime(handle, None, data_dir, platform, LinkTiming::default())
    }

    /// Start client with explicit link keepalive/probe timings (ideal for deterministic timeout tests).
    pub fn start_with_timing(
        handle: &tokio::runtime::Handle,
        data_dir: Option<PathBuf>,
        platform: ClientPlatform,
        link_timing: LinkTiming,
    ) -> Arc<Self> {
        Self::start_on_runtime(handle, None, data_dir, platform, link_timing)
    }

    fn start_on_runtime(
        handle: &tokio::runtime::Handle,
        owned_rt: Option<tokio::runtime::Runtime>,
        data_dir: Option<PathBuf>,
        platform: ClientPlatform,
        link_timing: LinkTiming,
    ) -> Arc<Self> {
        let (directive_tx, directive_rx) = mpsc::channel(DIRECTIVE_QUEUE_CAP);
        let initial_state = ClientState::load(data_dir.as_deref(), platform);
        let updater = update::Updater::new(data_dir.as_deref());
        let initial_target = if initial_state.prefs.auto_connect
            && !initial_state.prefs.token.is_empty()
        {
            initial_state.prefs.endpoint()
                .ok()
                .map(|endpoint| LinkTarget {
                    endpoint,
                    manual: false,
                    token: initial_state.prefs.token.clone(),
                    client_id: initial_state.prefs.client_id.clone(),
                    client_name: initial_state.prefs.client_name.clone(),
                })
        } else {
            None
        };
        let (target_tx, target_rx) = watch::channel(initial_target);
        let initial_foreground = !matches!(platform.slot(), telrio_proto::ClientSlot::Mobile);
        let next_req_id = initial_state.req_ids();
        let inner = Arc::new(ClientInner {
            state: Mutex::new(initial_state),
            target_tx,
            foreground: AtomicBool::new(initial_foreground),
            push: Mutex::new(PushState::default()),
            uplink: Mutex::new(Uplink::new()),
            downlink: Mutex::new(Downlink::new()),
            events: Mutex::new(VecDeque::with_capacity(64)),
            event_cb: Mutex::new(None),
            wakeup_pending: AtomicBool::new(false),
            resume_notify: Notify::new(),
            carries_voice: AtomicBool::new(false),
            link_watched: watch::Sender::new(initial_foreground),
            intent_notify: Notify::new(),
            voiceless_notify: Notify::new(),
            disk_notify: Notify::new(),
            disk_write: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
            directive_tx,
            hub_queue: Mutex::new(None),
            direct: DirectCalls::default(),
            next_req_id,
            op_nonce: random_nonzero_u64(),
            in_flight_kinds: Mutex::new(VecDeque::with_capacity(16)),
            retryable_sms: Mutex::new(VecDeque::with_capacity(8)),
            link_timing,
            start_instant: Instant::now(),
            history_fetched: AtomicBool::new(false),
            updater,
        });

        let c_loop = Arc::clone(&inner);
        handle.spawn(async move {
            c_loop.connection_supervisor(target_rx, directive_rx).await;
        });

        let c_disk = Arc::clone(&inner);
        handle.spawn(async move {
            c_disk.disk_writer_loop().await;
        });

        let c_calls = Arc::clone(&inner);
        handle.spawn(async move {
            c_calls.call_keeper().await;
        });

        Arc::new(Self {
            inner,
            rt_handle: handle.clone(),
            rt: Mutex::new(owned_rt),
        })
    }

    /// Register a zero-argument wakeup callback invoked whenever new `ClientEvent`s are queued.
    pub fn set_wakeup_callback<F>(&self, cb: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        if let Ok(mut slot) = self.inner.event_cb.lock() {
            // Install while holding the callback lock before checking the queue. `emit` drops
            // the event-queue lock before it takes this lock, so an event arriving after this
            // check either appears here or waits and wakes the newly installed callback.
            let has_queued = self.inner.events.lock().is_ok_and(|q| !q.is_empty());
            if has_queued {
                self.inner.wakeup_pending.store(true, Ordering::Release);
                cb();
            } else {
                self.inner.wakeup_pending.store(false, Ordering::Release);
            }
            *slot = Some(Box::new(cb));
        }
    }

    /// Remove the callback and wait for any callback already running under the callback lock.
    pub fn clear_wakeup_callback(&self) {
        if let Ok(mut slot) = self.inner.event_cb.lock() {
            *slot = None;
            self.inner.wakeup_pending.store(false, Ordering::Release);
        }
    }

    pub fn drain_events(&self) -> Vec<ClientEvent> {
        let Ok(mut q) = self.inner.events.lock() else {
            self.inner.wakeup_pending.store(false, Ordering::Release);
            return Vec::new();
        };
        let drained: Vec<ClientEvent> = q.drain(..).collect();
        self.inner.wakeup_pending.store(false, Ordering::Release);
        drained
    }

    pub fn snapshot(&self) -> UiSnapshot {
        self.inner.state.lock().unwrap().snapshot()
    }

    pub fn audio_mode(&self) -> AudioMode {
        self.inner.state.lock().unwrap().audio_mode()
    }

    pub fn connection_view(&self) -> ConnectionView {
        self.inner.state.lock().unwrap().connection_view()
    }

    pub fn feedback_toast(
        &self,
        req_id: u64,
        kind: CommandKind,
        ok: bool,
        message: &str,
    ) -> Option<String> {
        let was_card_op = self
            .inner
            .state
            .lock()
            .is_ok_and(|st| st.was_retired_card_op(req_id));
        format_command_feedback(kind, ok, message, was_card_op)
    }

    pub fn take_failed_sms_draft(&self, req_id: u64) -> Option<FailedSmsDraft> {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|mut st| st.take_failed_sms_draft(req_id))
    }

    pub fn admit_incoming_call_push(&self, payload: &IncomingCallPushPayload) -> bool {
        let now = now_unix_sec();
        let ttl_sec = {
            let Ok(mut st) = self.inner.state.lock() else {
                return false;
            };
            let Some(ttl) = st.admit_incoming_call_push(payload, now) else {
                return false;
            };
            self.inner.sync_voice_to_state(&mut st);
            ttl
        };
        self.notify_resumed();
        self.inner.emit(ClientEvent::SnapshotChanged);

        let inner = Arc::downgrade(&self.inner);
        let dev_id = payload.device_id.clone();
        let call_id = payload.call_id.clone();
        self.rt_handle.spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl_sec)).await;
            let Some(inner) = inner.upgrade() else { return };
            if inner.shutting_down.load(Ordering::Acquire) {
                return;
            }
            let expired = inner.state.lock().is_ok_and(|mut st| {
                let removed = st.expire_unconfirmed_push_call(&dev_id, &call_id);
                if removed {
                    inner.sync_voice_to_state(&mut st);
                }
                removed
            });
            if expired {
                inner.emit(ClientEvent::CallEnded {
                    device_id: dev_id,
                    call_id,
                    reason: "push_expired".into(),
                });
                inner.emit(ClientEvent::SnapshotChanged);
            }
        });
        true
    }

    pub fn admit_incoming_call_push_json(&self, payload_json: &str) -> bool {
        self.open_incoming_call_push_json(payload_json)
            .is_some_and(|(_, admitted)| admitted)
    }

    pub fn open_incoming_call_push_json(
        &self,
        payload_json: &str,
    ) -> Option<(IncomingCallPushPayload, bool)> {
        let key = self.inner.state.lock().ok().and_then(|st| {
            let tok = st.prefs.token.trim();
            (!tok.is_empty()).then(|| telrio_proto::push::derive_push_key(tok))
        })?;
        let parsed = telrio_proto::push::decode_incoming_call_push(&key, payload_json)?;
        let admitted = self.admit_incoming_call_push(&parsed);
        Some((parsed, admitted))
    }

    pub fn subscribe_ui(&self) -> UiSubscriptionId {
        self.inner.state.lock().unwrap().subscribe_ui()
    }

    pub fn unsubscribe_ui(&self, sub: UiSubscriptionId) {
        if let Ok(mut st) = self.inner.state.lock() {
            st.unsubscribe_ui(sub);
        }
    }

    pub fn pull_ui_patch(&self, sub: UiSubscriptionId) -> UiStatePatch {
        self.inner.state.lock().unwrap().pull_ui_patch(sub)
    }

    pub fn projected_lines(&self) -> Vec<crate::state::ProjectedLine> {
        let st = self.inner.state.lock().unwrap();
        crate::state::project_ready_lines(&st.devices, &st.prefs)
    }

    /// For a platform that keeps what it pulled: after the language has changed
    /// (`text::set_lang`), the next patch says the connection and the devices again, in it.
    pub fn say_again(&self) {
        self.inner.state.lock().unwrap().say_again();
        self.inner.emit(ClientEvent::SnapshotChanged);
    }

    pub fn thread_messages(
        &self,
        line_iccid: &str,
        peer_number: &str,
        before_seq: u64,
        limit: usize,
    ) -> ThreadSmsPage {
        self.inner
            .state
            .lock()
            .unwrap()
            .thread_messages(line_iccid, peer_number, before_seq, limit)
    }

    pub fn search_sms(&self, query: &str, limit: usize) -> Vec<crate::state::SmsSearchHit> {
        self.inner.state.lock().unwrap().search_sms(query, limit)
    }

    /// Take the hub at `hub` for this client's, with the token it asks of its clients, and
    /// connect to it. Without a token the address is kept and nothing is connected.
    pub fn connect(&self, hub: HubEndpoint, token: &str, client_name: Option<&str>) {
        let tok = token.trim().to_string();
        let (next_target, prefs_changed) = {
            let mut st = self.inner.state.lock().unwrap();
            let name = client_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| st.prefs.client_name.clone());
            let want_connect = !tok.is_empty();
            let changed = st.prefs.endpoint().as_ref() != Ok(&hub)
                || st.prefs.token != tok
                || st.prefs.client_name != name
                || st.prefs.auto_connect != want_connect;
            st.prefs.hub_host.clone_from(&hub.host);
            st.prefs.hub_port = hub.port;
            st.prefs.hub_tls = hub.tls;
            st.prefs.token.clone_from(&tok);
            st.prefs.client_name.clone_from(&name);
            st.prefs.auto_connect = want_connect;
            if changed {
                st.notify_prefs_changed();
            }
            let target = want_connect.then(|| LinkTarget {
                endpoint: hub,
                manual: true,
                token: tok,
                client_id: st.prefs.client_id.clone(),
                client_name: name,
            });
            (target, changed)
        };
        if prefs_changed {
            self.inner.schedule_disk_flush();
        }
        let target_changed = *self.inner.target_tx.borrow() != next_target;
        if next_target.is_none() {
            self.inner.on_link_down(ConnectionState::Unconfigured);
        } else if target_changed {
            self.inner.on_link_down(ConnectionState::Connecting);
            if prefs_changed {
                self.inner.emit(ClientEvent::SnapshotChanged);
            }
        } else if prefs_changed {
            self.inner.emit(ClientEvent::SnapshotChanged);
        }
        if target_changed {
            self.inner.target_tx.send_replace(next_target);
        }
    }

    pub fn disconnect(&self) {
        if let Ok(mut push) = self.inner.push.lock() {
            *push = PushState::default();
        }
        self.inner.target_tx.send_modify(|cur| *cur = None);
        let (target_state, prefs_changed) = {
            let mut st = self.inner.state.lock().unwrap();
            let p = std::mem::replace(&mut st.prefs.auto_connect, false);
            if p {
                st.notify_prefs_changed();
            }
            let valid_ep = st.prefs.endpoint().is_ok();
            let state = if !valid_ep || st.prefs.token.is_empty() {
                ConnectionState::Unconfigured
            } else {
                ConnectionState::Disconnected
            };
            (state, p)
        };
        if prefs_changed {
            self.inner.schedule_disk_flush();
        }
        self.inner.on_link_down(target_state);
    }

    /// Something may have changed between this device and the hub: it was asleep, a push
    /// woke it, the system says it is on another network. A link that is up is looked at now
    /// (whether its address is still this host's, and whether the hub still answers on it),
    /// and one that is waited for is tried at once.
    pub fn notify_resumed(&self) {
        self.inner.resume_notify.notify_one();
    }

    /// Synchronize foreground/background UI visibility with `telrio-hub` so APNs `voip` and `alert`
    /// pushes are suppressed while actively visible in the foreground and immediately restored upon
    /// entering background or locking the screen.
    pub fn set_foreground(&self, foreground: bool) {
        let prev = self.inner.foreground.swap(foreground, Ordering::AcqRel);
        self.inner.watch_link();
        if prev != foreground && self.inner.is_connected() {
            self.inner
                .enqueue_internal_control(None, ClientToHub::SetForeground { foreground });
        }
        if foreground && !prev {
            self.notify_resumed();
            self.check_app_update_if_stale();
            self.inner.read_viewed_now();
        }
    }

    pub fn is_foreground(&self) -> bool {
        self.inner.foreground.load(Ordering::Acquire)
    }

    pub fn set_preferences(&self, update: impl FnOnce(&mut ClientPreferences)) {
        let p2p_disabled = {
            let mut st = self.inner.state.lock().unwrap();
            let before = st.prefs.clone();
            update(&mut st.prefs);
            if st.prefs == before {
                return;
            }
            st.notify_prefs_changed();
            !st.prefs.enable_p2p_media
        };
        if p2p_disabled {
            self.inner.stop_p2p(None);
        }
        self.inner.schedule_disk_flush();
        self.inner.emit(ClientEvent::SnapshotChanged);
    }

    pub fn dial(&self, device_id: &str, slot_selector: &str, number: &str) -> u64 {
        self.dial_with_op_id(device_id, slot_selector, number, "")
    }

    pub fn dial_with_op_id(
        &self,
        device_id: &str,
        slot_selector: &str,
        number: &str,
        op_id: &str,
    ) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let clean_num = sanitize_dial_input(number);
        if clean_num.is_empty() {
            self.inner.command_answered(
                req_id,
                CommandKind::Dial,
                false,
                "invalid_number".into(),
                None,
            );
            return req_id;
        }
        let (target_dev, target_sel, early_refusal): (String, String, Option<&'static str>) = {
            let mut st = self.inner.state.lock().unwrap();
            match st.connection {
                ConnectionState::Connected { demo_mode } => {
                    let (routed_dev, routed_sel, matched) =
                        route_card_command(&st, device_id, slot_selector);
                    let dev_opt = st.devices.iter().find(|d| d.device_id == routed_dev);
                    if !demo_mode && !dev_opt.is_some_and(|d| d.online) {
                        (
                            routed_dev,
                            routed_sel,
                            Some(if st.devices.iter().any(|d| d.online) {
                                "line_not_registered"
                            } else {
                                "device_offline"
                            }),
                        )
                    } else if !demo_mode && matched.is_some_and(|(_, l)| !l.registered) {
                        (routed_dev, routed_sel, Some("line_not_registered"))
                    } else {
                        if st.live_calls.is_empty() {
                            let (line_iccid, line_number, line_label) = matched
                                .map(|(_, l)| {
                                    (
                                        l.iccid.clone(),
                                        l.number.clone(),
                                        telrio_proto::format_card_compact(
                                            &l.label,
                                            &l.number,
                                            &l.iccid,
                                        ),
                                    )
                                })
                                .unwrap_or_else(|| {
                                    (routed_sel.clone(), String::new(), String::new())
                                });
                            let now_sec = now_unix_sec();
                            let view_id = st.take_view_id();
                            st.push_optimistic_dial(ClientCallView {
                                view_id,
                                device_id: routed_dev.clone(),
                                call_id: format!("pending-dial-{req_id}"),
                                line_iccid,
                                line_number,
                                line_label,
                                peer_number: clean_num.clone(),
                                direction: CallDirection::Outbound,
                                phase: CallPhase::Dialing,
                                sample_rate: SampleRate::Hz16000,
                                voice: None,
                                started_unix_sec: now_sec,
                                muted: false,
                                speakerphone: false,
                                claimed_by_other: None,
                                unclaimed_active: false,
                                path: None,
                            });
                        }
                        (routed_dev, routed_sel, None)
                    }
                }
                _ => (device_id.to_string(), slot_selector.to_string(), Some("not_connected")),
            }
        };
        if let Some(reason) = early_refusal {
            self.inner
                .command_answered(req_id, CommandKind::Dial, false, reason.to_string(), None);
            return req_id;
        }
        let resolved_op = if op_id.trim().is_empty() {
            self.inner.next_op_id(req_id)
        } else {
            op_id.trim().to_string()
        };
        self.inner.emit(ClientEvent::SnapshotChanged);
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::Dial {
                req_id,
                op_id: resolved_op,
                device_id: target_dev,
                slot_selector: target_sel,
                number: clean_num,
            },
        );
        req_id
    }

    pub fn focus_call(&self, device_id: &str, call_id: &str) {
        let mut changed = false;
        if let Ok(mut st) = self.inner.state.lock() {
            changed = st.focus_call(device_id, call_id);
            if changed {
                self.inner.sync_voice_to_state(&mut st);
            }
        }
        if changed {
            self.inner.emit(ClientEvent::SnapshotChanged);
        }
    }

    /// Answer a call. With no link at this moment (the app was woken by the call's push,
    /// or the phone is between two networks) the call is answered when there is one.
    pub fn answer_call(&self, device_id: &str, call_id: &str) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        self.focus_call(device_id, call_id);
        self.inner.ask_of_call(device_id, call_id, CallAsk::Answer, req_id);
        req_id
    }

    pub fn takeover_call(&self, device_id: &str, call_id: &str) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        self.focus_call(device_id, call_id);
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::TakeoverCall {
                req_id,
                device_id: device_id.to_string(),
                call_id: call_id.to_string(),
            },
        );
        req_id
    }

    /// Hang a call up. It is off this client's stage at once; the hub is told now, or, with
    /// no link at this moment, as soon as there is one, if the call is still there then.
    pub fn hangup_call(&self, device_id: &str, call_id: &str) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let dial_req = call_id.strip_prefix("pending-dial-").and_then(|id| id.parse::<u64>().ok());
        let (target, no_calls_left) = {
            let mut st = self.inner.state.lock().unwrap();
            let target = if let Some(dial) = dial_req {
                if let Some((_, real)) = st.last_dial.as_ref().filter(|(req, _)| *req == dial) {
                    Some(real.clone())
                } else if self.inner.in_flight_kinds.lock().unwrap().contains(&(dial, CommandKind::Dial))
                    && !st.cancelled_dials.contains_key(&dial)
                {
                    st.cancelled_dials.insert(dial, (device_id.to_owned(), req_id));
                    None
                } else {
                    drop(st);
                    self.inner.command_answered(req_id, CommandKind::CallControl, false, "call_not_active".into(), None);
                    return req_id;
                }
            } else {
                Some(call_id.to_owned())
            };
            st.mark_call_hung_up(device_id, target.as_deref().unwrap_or(call_id));
            self.inner.sync_voice_to_state(&mut st);
            (target, st.live_calls.is_empty())
        };
        if no_calls_left {
            self.inner.stop_p2p(None);
        }
        self.inner.emit(ClientEvent::SnapshotChanged);
        if let Some(call_id) = target {
            self.inner.ask_of_call(device_id, &call_id, CallAsk::Hangup, req_id);
        }
        req_id
    }

    pub fn send_dtmf(&self, device_id: &str, call_id: &str, digit: char) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::SendDtmf {
                req_id,
                device_id: device_id.to_string(),
                call_id: call_id.to_string(),
                digit,
            },
        );
        req_id
    }

    pub fn set_muted(&self, muted: bool) {
        self.inner
            .uplink
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_muted(muted);
        if let Ok(mut st) = self.inner.state.lock() {
            if let Some((fd, fc)) = st.focused_call_key.clone() {
                if let Some(c) = st
                    .live_calls
                    .iter_mut()
                    .find(|c| c.device_id == fd && c.call_id == fc)
                {
                    if c.muted != muted {
                        c.muted = muted;
                        st.notify_live_calls_mutated();
                    }
                }
            }
        }
        self.inner.emit(ClientEvent::SnapshotChanged);
    }

    pub fn send_sms(&self, device_id: &str, slot_selector: &str, to: &str, text: &str) -> u64 {
        self.send_sms_with_op_id(device_id, slot_selector, to, text, "")
    }

    pub fn send_sms_with_op_id(
        &self,
        device_id: &str,
        slot_selector: &str,
        to: &str,
        text: &str,
        op_id: &str,
    ) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        if text.len() > MAX_SMS_TEXT_BYTES {
            self.inner.command_answered(
                req_id,
                CommandKind::SendSms,
                false,
                "sms_too_long".into(),
                None,
            );
            return req_id;
        }
        let (target_dev, target_sel, clean_to) = {
            let mut st = self.inner.state.lock().unwrap();
            if !matches!(st.connection, ConnectionState::Connected { .. }) {
                drop(st);
                self.inner.command_answered(
                    req_id,
                    CommandKind::SendSms,
                    false,
                    "not_connected".into(),
                    None,
                );
                return req_id;
            }
            let Some(clean_to) = sanitize_phone_recipient(to) else {
                drop(st);
                self.inner.command_answered(
                    req_id,
                    CommandKind::SendSms,
                    false,
                    "invalid_number".into(),
                    None,
                );
                return req_id;
            };
            let (routed_dev, routed_sel, matched) =
                route_card_command(&st, device_id, slot_selector);
            let (line_key, line_label) = match matched {
                Some((dev, line)) => {
                    let rl = ReadyLine {
                        device_id: dev.device_id.clone(),
                        device_name: dev.device_name.clone(),
                        line: line.clone(),
                    };
                    (rl.thread_line_key(), rl.compact_pill())
                }
                None => (routed_sel.clone(), String::new()),
            };
            let baseline_seq = st.latest_sms_seq();
            st.push_pending_sms(PendingOutboundSms {
                req_id,
                device_id: routed_dev.clone(),
                line_iccid: line_key,
                line_label,
                peer_number: clean_to.clone(),
                text: text.to_string(),
                baseline_seq,
                timestamp_sec: now_unix_sec(),
            });
            (routed_dev, routed_sel, clean_to)
        };
        let resolved_op = if op_id.trim().is_empty() {
            self.inner.next_op_id(req_id)
        } else {
            op_id.trim().to_string()
        };
        self.inner.emit(ClientEvent::SnapshotChanged);
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::SendSms {
                req_id,
                op_id: resolved_op,
                device_id: target_dev,
                slot_selector: target_sel,
                to: clean_to,
                text: text.to_string(),
            },
        );
        req_id
    }

    pub fn delete_sms(&self, seqs: &[u64]) -> u64 {
        let mut dedup: Vec<u64> = seqs.iter().copied().filter(|&s| s > 0).collect();
        dedup.sort_unstable();
        dedup.dedup();
        if dedup.is_empty() {
            return 0;
        }
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        if !self.inner.is_connected() {
            self.inner.command_answered(
                req_id,
                CommandKind::DeleteSms,
                false,
                "not_connected".into(),
                None,
            );
            return req_id;
        }
        let chunks: Vec<&[u64]> = dedup.chunks(2_048).collect();
        let last_idx = chunks.len() - 1;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let ack_id = if idx == last_idx { req_id } else { 0 };
            self.inner.enqueue_control(
                (ack_id > 0).then_some(ack_id),
                ClientToHub::DeleteSms {
                    req_id: ack_id,
                    seqs: chunk.to_vec(),
                },
            );
        }
        req_id
    }

    pub fn delete_sms_threads(&self, keys: &[crate::state::SmsThreadKey]) -> u64 {
        if keys.is_empty() {
            return 0;
        }
        let seqs = {
            let st = self.inner.state.lock().unwrap();
            let mut all = Vec::new();
            for k in keys {
                all.extend(st.thread_sms_seqs(&k.line_iccid, &k.peer_number));
            }
            all
        };
        self.delete_sms(&seqs)
    }

    pub fn delete_calls(&self, seqs: &[u64]) -> u64 {
        let mut dedup: Vec<u64> = seqs.iter().copied().filter(|&s| s > 0).collect();
        dedup.sort_unstable();
        dedup.dedup();
        if dedup.is_empty() {
            return 0;
        }
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        if !self.inner.is_connected() {
            self.inner.command_answered(
                req_id,
                CommandKind::DeleteCalls,
                false,
                "not_connected".into(),
                None,
            );
            return req_id;
        }
        let chunks: Vec<&[u64]> = dedup.chunks(2_048).collect();
        let last_idx = chunks.len() - 1;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let ack_id = if idx == last_idx { req_id } else { 0 };
            self.inner.enqueue_control(
                (ack_id > 0).then_some(ack_id),
                ClientToHub::DeleteCalls {
                    req_id: ack_id,
                    seqs: chunk.to_vec(),
                },
            );
        }
        req_id
    }

    /// The conversation the user has on screen (`None`: none is). While the app is in front
    /// of them it is read, as far as it goes and as texts come to it; no other is.
    pub fn set_viewed_thread(&self, thread: Option<SmsThreadKey>) {
        self.inner.state.lock().unwrap().viewed_thread = thread;
        self.inner.read_viewed_now();
    }

    pub fn projected_cards_for(
        &self,
        devices: &[telrio_proto::DeviceStatus],
    ) -> std::collections::HashMap<String, crate::state::DeviceCardProjection> {
        let st = self.inner.state.lock().unwrap();
        let connected = matches!(st.connection, ConnectionState::Connected { .. });
        devices
            .iter()
            .map(|dev| {
                (
                    dev.device_id.clone(),
                    crate::state::project_cards_with(dev, connected, st.esim_add.as_ref()),
                )
            })
            .collect()
    }

    fn submit_card_esim_op(
        &self,
        device_id: &str,
        iccid: &str,
        status_label: &str,
        kind: CommandKind,
        op: telrio_proto::EsimOp,
    ) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let pushed = {
            let mut st = self.inner.state.lock().unwrap();
            if !matches!(st.connection, ConnectionState::Connected { .. }) {
                drop(st);
                self.inner
                    .command_answered(req_id, kind, false, "not_connected".into(), None);
                return req_id;
            }
            st.set_pending_card_op(PendingCardOp {
                req_id,
                device_id: device_id.to_string(),
                iccid: iccid.to_string(),
                status_label: status_label.into(),
                mode: None,
            })
        };
        if pushed {
            self.inner.emit(ClientEvent::SnapshotChanged);
        }
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::Esim {
                req_id,
                device_id: device_id.to_string(),
                op,
            },
        );
        req_id
    }

    pub fn switch_esim(&self, device_id: &str, iccid: &str) -> u64 {
        self.submit_card_esim_op(
            device_id,
            iccid,
            t().op_switching,
            CommandKind::CardConfig,
            telrio_proto::EsimOp::Switch {
                iccid: iccid.to_string(),
            },
        )
    }

    pub fn start_add_esim(&self, device_id: &str) {
        let changed = self.inner.state.lock().unwrap().start_add_esim(device_id);
        if changed {
            self.inner.emit(ClientEvent::SnapshotChanged);
        }
    }

    pub fn cancel_add_esim(&self, device_id: &str) {
        let changed = self.inner.state.lock().unwrap().cancel_add_esim(device_id);
        if changed {
            self.inner.emit(ClientEvent::SnapshotChanged);
        }
    }

    /// Live camera frame scanner: ignores non-eSIM QR codes; when a valid `LPA:1$...` QR code is
    /// found while `device_id`'s add-eSIM flow is in `Input` stage, atomically begins `PreviewEsim`
    /// and returns `true`.
    pub fn scan_esim_qr_luma(
        &self,
        device_id: &str,
        luma: &[u8],
        width: u32,
        height: u32,
        row_stride: u32,
    ) -> bool {
        let Some(generation) = self.inner.state.lock().unwrap().esim_scan_generation(device_id) else {
            return false;
        };
        let Some(code) = crate::qr::scan_activation_code_luma(luma, width, height, row_stride) else {
            return false;
        };
        self.submit_preview_result(device_id, Ok(code), Some(generation)) != 0
    }

    /// Live platform barcode scanner payload handler (e.g. iOS VisionKit / Vision): ignores
    /// non-eSIM QR payloads without emitting error toasts; when `raw_payload` is a valid
    /// `LPA:1$...` code while `device_id` is in `Input` stage, atomically begins `PreviewEsim`.
    pub fn scan_esim_qr_payload(&self, device_id: &str, raw_payload: &str) -> bool {
        let Some(generation) = self.inner.state.lock().unwrap().esim_scan_generation(device_id) else {
            return false;
        };
        let Ok(code) = telrio_proto::ActivationCode::parse(raw_payload) else {
            return false;
        };
        self.submit_preview_result(device_id, Ok(code), Some(generation)) != 0
    }

    /// Decode the image outside the state lock, then verify that its form is still open.
    pub fn preview_esim_image_rgba(
        &self,
        device_id: &str,
        rgba: &[u8],
        width: u32,
        height: u32,
        row_stride: u32,
    ) -> u64 {
        let Some(generation) = self.inner.state.lock().unwrap().esim_scan_generation(device_id) else {
            return 0;
        };
        let result = crate::qr::decode_activation_code_rgba(rgba, width, height, row_stride);
        self.submit_preview_result(device_id, result, Some(generation))
    }

    /// Static image QR result handler for platform decoders (e.g. Apple `Vision`): accepts
    /// newline-separated QR payloads detected in the picked image, selects the first valid
    /// `LPA:1$...` code, or emits `"invalid_activation_code"` / `"qr_not_found"`.
    pub fn preview_esim_qr_text(&self, device_id: &str, newline_joined_payloads: &str) -> u64 {
        let Some(generation) = self.inner.state.lock().unwrap().esim_scan_generation(device_id) else {
            return 0;
        };
        let mut saw_any = false;
        let mut parsed = Err("qr_not_found");
        for line in newline_joined_payloads
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            saw_any = true;
            if let Ok(code) = telrio_proto::ActivationCode::parse(line) {
                parsed = Ok(code);
                break;
            }
        }
        if saw_any && parsed.is_err() {
            parsed = Err("invalid_activation_code");
        }
        self.submit_preview_result(device_id, parsed, Some(generation))
    }

    pub fn preview_esim(&self, device_id: &str, smdp_field: &str, code_field: &str) -> u64 {
        self.submit_preview_result(
            device_id,
            telrio_proto::ActivationCode::parse_manual(smdp_field, code_field),
            None,
        )
    }

    fn submit_preview_result(
        &self,
        device_id: &str,
        parsed: Result<telrio_proto::ActivationCode, &'static str>,
        scan_generation: Option<u64>,
    ) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let prepared = {
            let mut state = self.inner.state.lock().unwrap();
            if scan_generation.is_some() && state.esim_scan_generation(device_id) != scan_generation {
                return 0;
            }
            parsed.and_then(|activation_code| {
                state.begin_preview_esim(device_id, &activation_code, req_id)?;
                Ok(telrio_proto::EsimOp::Preview { activation_code })
            })
        };
        self.submit_esim_step(device_id, req_id, prepared)
    }

    pub fn install_esim(&self, device_id: &str, confirmation_code: Option<&str>) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let prepared = self.inner.state.lock().unwrap()
            .begin_install_esim(device_id, confirmation_code, req_id);
        self.submit_esim_step(device_id, req_id, prepared)
    }

    fn submit_esim_step(
        &self,
        device_id: &str,
        req_id: u64,
        prepared: Result<telrio_proto::EsimOp, &'static str>,
    ) -> u64 {
        match prepared {
            Ok(op) => {
                self.inner.emit(ClientEvent::SnapshotChanged);
                self.inner.enqueue_control(Some(req_id), ClientToHub::Esim {
                    req_id,
                    device_id: device_id.into(),
                    op,
                });
            }
            Err(reason) => self.inner.command_answered(req_id, CommandKind::Esim, false, reason.into(), None),
        }
        req_id
    }

    pub fn rename_esim(&self, device_id: &str, iccid: &str, nickname: &str) -> u64 {
        let clean = match telrio_proto::sanitize_esim_nickname(nickname) {
            Ok(n) => n,
            Err(reason) => {
                let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
                self.inner
                    .command_answered(req_id, CommandKind::Esim, false, reason.into(), None);
                return req_id;
            }
        };
        self.submit_card_esim_op(
            device_id,
            iccid,
            t().op_renaming,
            CommandKind::Esim,
            telrio_proto::EsimOp::Rename {
                iccid: iccid.to_string(),
                nickname: clean,
            },
        )
    }

    pub fn delete_esim(&self, device_id: &str, iccid: &str) -> u64 {
        self.submit_card_esim_op(
            device_id,
            iccid,
            t().op_deleting,
            CommandKind::Esim,
            telrio_proto::EsimOp::Delete {
                iccid: iccid.to_string(),
            },
        )
    }

    pub fn set_line_mode(&self, device_id: &str, iccid: &str, mode: LineAccessMode) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let pushed_pending = {
            let mut st = self.inner.state.lock().unwrap();
            if !matches!(st.connection, ConnectionState::Connected { .. }) {
                drop(st);
                self.inner.command_answered(
                    req_id,
                    CommandKind::LineMode,
                    false,
                    "not_connected".into(),
                    None,
                );
                return req_id;
            }
            // Match the steady-state transition label (`line_moving`) so the row text stays stable on ack.
            let lbl = match mode {
                LineAccessMode::Off => t().op_turning_off.to_string(),
                LineAccessMode::Vowifi => t().line_moving(LineAccess::Vowifi.name()),
                LineAccessMode::Volte => t().line_moving(LineAccess::Volte.name()),
            };
            st.set_pending_card_op(PendingCardOp {
                req_id,
                device_id: device_id.to_string(),
                iccid: iccid.to_string(),
                status_label: lbl,
                mode: Some(mode),
            })
        };
        if pushed_pending {
            self.inner.emit(ClientEvent::SnapshotChanged);
        }
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::SetLineMode {
                req_id,
                device_id: device_id.to_string(),
                iccid: iccid.to_string(),
                mode,
            },
        );
        req_id
    }

    pub fn set_flight_mode(&self, device_id: &str, flight_mode: bool) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        if !self.inner.is_connected() {
            self.inner.command_answered(
                req_id,
                CommandKind::CardConfig,
                false,
                "not_connected".into(),
                None,
            );
            return req_id;
        }
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::SetFlightMode {
                req_id,
                device_id: device_id.to_string(),
                flight_mode,
            },
        );
        req_id
    }

    /// Assign or clear (`""`) a persistent custom gateway display name across all clients & nodes.
    pub fn rename_device(&self, device_id: &str, name: &str) -> u64 {
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let clean = match normalize_device_name(name) {
            Ok(s) => s,
            Err(why) => {
                self.inner.command_answered(
                    req_id,
                    CommandKind::DeviceConfig,
                    false,
                    why.to_string(),
                    None,
                );
                return req_id;
            }
        };
        if device_id.trim().is_empty() {
            self.inner.command_answered(
                req_id,
                CommandKind::DeviceConfig,
                false,
                "device_not_found".into(),
                None,
            );
            return req_id;
        }
        if !self.inner.is_connected() {
            self.inner.command_answered(
                req_id,
                CommandKind::DeviceConfig,
                false,
                "not_connected".into(),
                None,
            );
            return req_id;
        }
        self.inner.enqueue_control(
            Some(req_id),
            ClientToHub::RenameDevice {
                req_id,
                device_id: device_id.trim().to_string(),
                name: clean,
            },
        );
        req_id
    }

    pub fn register_ios_push(
        &self,
        bundle_id: &str,
        voip_token: Option<String>,
        alert_token: Option<String>,
        sandbox: bool,
    ) {
        if voip_token.is_none() && alert_token.is_none() {
            return;
        }
        let session_active = {
            let st = self.inner.state.lock().unwrap();
            st.prefs.auto_connect
                || matches!(
                    st.connection,
                    ConnectionState::Connecting
                        | ConnectionState::Connected { .. }
                        | ConnectionState::Reconnecting { .. }
                )
        };
        if !session_active {
            return;
        }
        let cmd = ClientToHub::RegisterPush {
            bundle_id: bundle_id.to_string(),
            apns_voip_token: voip_token,
            apns_alert_token: alert_token,
            sandbox,
        };
        if let Ok(mut push) = self.inner.push.lock() {
            push.register(cmd.clone());
        }
        if self.inner.is_connected() {
            self.inner.enqueue_control(None, cmd);
        }
    }

    /// Take the attestation (Base64) the app made of `client_data_hash`, as
    /// `ClientEvent::PushAttestRequested` asked.
    pub fn submit_push_attest(&self, client_data_hash: &str, attestation: &str) {
        let step = self.inner.push.lock().ok().and_then(|mut push| push.made(client_data_hash, attestation, now_unix_sec()));
        self.inner.take_attest_step(step);
    }

    /// Microphone samples from the audio device's thread. The only other holder of this lock is
    /// the thread that binds a call, for the moment that takes.
    pub fn push_mic_pcm(&self, pcm: &[i16], host_hz: u32) {
        let pkts = self.inner.uplink.lock().unwrap_or_else(|e| e.into_inner()).push(pcm, host_hz);
        if pkts.is_empty() {
            return;
        }
        let hub = self.inner.hub_queue.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for packet in pkts {
            // By the call's direct path when it has one, and through the hub when it has
            // none, or as well while it is not sure of the one it has.
            let direct = self.inner.direct.for_call(&packet.device_id, &packet.call_id);
            if direct.is_some_and(|session| session.send_direct(&packet.voice)) {
                continue;
            }
            let mut raw = Vec::new();
            if let (Some(hub), Ok(())) = (&hub, packet.encode(&mut raw)) {
                hub.push_audio(raw);
            }
        }
    }

    /// Tear down any active ephemeral P2P session and fall back immediately (`0 ms`) to Hub relay.
    pub fn stop_p2p(&self) {
        self.inner.stop_p2p(None);
    }

    /// Loudspeaker samples for the audio device's thread. The lock is shared with the arrival
    /// of a packet and the binding of a call, each a matter of a moment.
    pub fn pull_speaker_pcm(&self, out: &mut [i16], host_hz: u32) {
        self.inner.downlink.lock().unwrap_or_else(|e| e.into_inner()).pull(out, host_hz);
    }

    /// Show `tap` every packet of the voice of the call that is being played, as it comes.
    pub fn tap_voice(&self, tap: Option<crate::audio::VoiceTap>) {
        self.inner.downlink.lock().unwrap_or_else(|e| e.into_inner()).tap(tap);
    }

    pub fn shutdown(&self) {
        if self.inner.shutting_down.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.stop_p2p(None);
        self.inner.disk_notify.notify_one();
        self.inner.voiceless_notify.notify_one();
        let _ = self.inner.target_tx.send_replace(None);
        let _ = self.inner.directive_tx.try_send(LoopDirective::Shutdown);
        self.inner.flush_disk();
        if let Ok(mut guard) = self.rt.lock() {
            if let Some(rt) = guard.take() {
                rt.shutdown_background();
            }
        }
    }
}

impl ClientInner {
    fn sync_voice_to_state(&self, st: &mut ClientState) {
        self.update_call_paths(st);
        let carries = st.live_calls.iter().any(ClientCallView::is_local_audio_owner);
        self.carries_voice.store(carries, Ordering::Release);
        self.watch_link();
        let mut uplink = self.uplink.lock().unwrap_or_else(|e| e.into_inner());
        match st.active_call.as_ref() {
            Some(c) if c.is_local_audio_owner() => {
                // Detect active single-client cross-SIM self-call (`SIM 1 <-> SIM 2` on same gateway):
                // mic transmits into `c.call_id`, while speaker monitors the returning peer leg over the carrier!
                let self_loop_peer = (c.phase == CallPhase::Active)
                    .then(|| {
                        st.live_calls.iter().find(|other| {
                            other.device_id == c.device_id
                                && other.call_id != c.call_id
                                && other.phase == CallPhase::Active
                                && other.is_local_audio_owner()
                                && ((!c.line_number.is_empty() && other.peer_number == c.line_number)
                                    || (!other.line_number.is_empty()
                                        && c.peer_number == other.line_number))
                        })
                    })
                    .flatten();

                // The other calls this client has are sent silence: somebody is there.
                let others = st.live_calls.iter().filter_map(|other| {
                    let held = other.phase == CallPhase::Active && other.is_local_audio_owner();
                    Some((other.device_id.as_str(), other.call_id.as_str(), other.voice.filter(|_| held)?))
                });
                uplink.bind(&c.device_id, &c.call_id, c.voice, others);
                uplink.set_muted(c.muted);
                uplink.retain_calls(&st.live_calls);
                drop(uplink);
                let mut downlink = self.downlink.lock().unwrap_or_else(|e| e.into_inner());
                match self_loop_peer {
                    Some(peer_leg) => downlink.bind(&peer_leg.device_id, &peer_leg.call_id, true),
                    None => downlink.bind(&c.device_id, &c.call_id, false),
                }
            }
            _ => {
                uplink.clear();
                uplink.retain_calls(&st.live_calls);
                drop(uplink);
                let mut downlink = self.downlink.lock().unwrap_or_else(|e| e.into_inner());
                if st.audio_mode() == AudioMode::Ringing {
                    downlink.bind_ringtone();
                } else {
                    downlink.clear();
                }
            }
        }
    }

    fn next_op_id(&self, req_id: u64) -> String {
        format!("{:016x}-{req_id}", self.op_nonce)
    }

    /// A command has its answer (or will never get one): a dial that failed takes the call it
    /// had put on show with it, and whoever gave the command is told.
    fn command_answered(
        &self,
        req_id: u64,
        kind: CommandKind,
        ok: bool,
        message: String,
        preview: Option<telrio_proto::EsimPreview>,
    ) {
        if let Ok(mut retry_q) = self.retryable_sms.lock() {
            retry_q.retain(|(_, id, _)| *id != req_id);
        }
        let mut ui_changed = false;
        let mut no_calls = false;
        let mut cancelled = None;
        if let Ok(mut st) = self.state.lock() {
            self.retire_in_flight_kind(req_id);
            if st.call_intent_answered(req_id, ok) {
                self.sync_voice_to_state(&mut st);
                ui_changed = true;
            }
            if kind == CommandKind::Dial {
                let pending_tag = format!("pending-dial-{req_id}");
                if let Some(index) = st.live_calls.iter().position(|call| call.call_id == pending_tag) {
                    st.live_calls.remove(index);
                    st.notify_live_calls_mutated();
                    self.sync_voice_to_state(&mut st);
                    ui_changed = true;
                }
                cancelled = st.cancelled_dials.remove(&req_id);
                if ok {
                    if let Some((device, _)) = &cancelled {
                        st.mark_call_hung_up(device, &message);
                        self.sync_voice_to_state(&mut st);
                        ui_changed = true;
                    } else {
                        st.last_dial = Some((req_id, message.clone()));
                    }
                }
            }
            if kind == CommandKind::Esim {
                ui_changed |= st.settle_esim_add_rpc(req_id, ok, preview);
            }
            ui_changed |= st.retire_pending_card_op(req_id);
            if ok && kind == CommandKind::SendSms {
                ui_changed |= st.take_pending_sms(req_id).is_some();
            } else if !ok {
                ui_changed |= st.fail_pending_sms(req_id);
            }
            no_calls = st.live_calls.is_empty();
        }
        if let Some((device, hangup_id)) = cancelled {
            if ok {
                self.ask_of_call(&device, &message, CallAsk::Hangup, hangup_id);
            } else {
                self.emit(ClientEvent::CommandFeedback {
                    req_id: hangup_id,
                    kind: CommandKind::CallControl,
                    ok: false,
                    message: message.clone(),
                });
            }
        }
        if (!ok || ui_changed) && no_calls {
            self.stop_p2p(None);
        }
        if ui_changed {
            self.emit(ClientEvent::SnapshotChanged);
        }
        self.emit(ClientEvent::CommandFeedback {
            req_id,
            kind,
            ok,
            message,
        });
    }

    fn record_in_flight_kind(&self, req_id: u64, kind: CommandKind) -> bool {
        let mut requests = self.in_flight_kinds.lock().unwrap();
        if requests.len() >= MAX_IN_FLIGHT {
            return false;
        }
        requests.push_back((req_id, kind));
        true
    }

    fn retire_in_flight_kind(&self, req_id: u64) -> Option<CommandKind> {
        let mut q = self.in_flight_kinds.lock().ok()?;
        let pos = q.iter().position(|(id, _)| *id == req_id)?;
        q.remove(pos).map(|(_, kind)| kind)
    }

    /// The link to the hub is down, or is not to be. While it is only being brought up again
    /// (`Reconnecting`) the calls this client carries stay, with their direct paths, and
    /// what was asked of a call waits for the next link; in every other case they go with
    /// the hub they were of. Whatever else was asked on the link has no answer coming.
    fn on_link_down(&self, next: ConnectionState) {
        *self.hub_queue.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let reconnecting = matches!(next, ConnectionState::Reconnecting { .. });
        let mut retained_sms_ids: Vec<u64> = Vec::new();
        if let Ok(mut retry_q) = self.retryable_sms.lock() {
            if reconnecting {
                let now = Instant::now();
                retry_q.retain(|(sent_at, _, _)| now.saturating_duration_since(*sent_at) < RETRY_SMS_WINDOW);
                retained_sms_ids.extend(retry_q.iter().map(|(_, id, _)| *id));
            } else {
                retry_q.clear();
            }
        }
        let mut orphan_rpcs: Vec<(u64, CommandKind)> = self
            .in_flight_kinds
            .lock()
            .map(|mut q| {
                let mut orphans = Vec::new();
                let mut keep = VecDeque::new();
                while let Some((id, kind)) = q.pop_front() {
                    if kind == CommandKind::SendSms && retained_sms_ids.contains(&id) {
                        keep.push_back((id, kind));
                    } else {
                        orphans.push((id, kind));
                    }
                }
                *q = keep;
                orphans
            })
            .unwrap_or_default();
        let changed = {
            let mut st = self.state.lock().unwrap();
            orphan_rpcs.extend(st.cancelled_dials.drain().map(|(_, (_, id))| (id, CommandKind::CallControl)));
            if reconnecting {
                orphan_rpcs.retain(|(id, _)| !st.is_call_intent(*id));
            } else {
                for id in st.drop_call_intents() {
                    if !orphan_rpcs.iter().any(|(orphan, _)| *orphan == id) {
                        orphan_rpcs.push((id, CommandKind::CallControl));
                    }
                }
            }
            let mut pending_mutated = false;
            for &(req_id, kind) in &orphan_rpcs {
                pending_mutated |= st.retire_pending_card_op(req_id);
                if kind == CommandKind::Esim {
                    pending_mutated |= st.settle_esim_add_rpc(req_id, false, None);
                }
                if kind == CommandKind::SendSms {
                    pending_mutated |= st.fail_pending_sms(req_id);
                }
            }
            let c = pending_mutated | st.set_connection(next) | st.on_hub_disconnected();
            // A direct path is kept for a call that is kept, and for no other.
            self.direct.stop_where(|session| {
                let its_call = |call: &ClientCallView| {
                    call.device_id == session.peer_device_id() && call.call_id == session.call_id()
                };
                !st.live_calls.iter().any(its_call)
            });
            self.sync_voice_to_state(&mut st);
            c
        };
        for (req_id, kind) in orphan_rpcs {
            self.emit(ClientEvent::CommandFeedback {
                req_id,
                kind,
                ok: false,
                message: "disconnected".into(),
            });
        }
        if changed {
            self.emit(ClientEvent::SnapshotChanged);
        }
    }

    /// Says whether somebody depends on the link at this moment: see `link_watched`.
    fn watch_link(&self) {
        let watched = self.foreground.load(Ordering::Acquire) || self.carries_voice.load(Ordering::Acquire);
        self.link_watched.send_if_modified(|current| std::mem::replace(current, watched) != watched);
    }

    /// Something is asked of a call: of the hub now if there is a link, and as soon as
    /// there is one if not (`CallIntent`).
    fn ask_of_call(&self, device_id: &str, call_id: &str, ask: CallAsk, req_id: u64) {
        let replaced = {
            let mut st = self.state.lock().unwrap();
            if !st.is_session_active_for_push() {
                drop(st);
                self.command_answered(req_id, CommandKind::CallControl, false, "not_connected".into(), None);
                return;
            }
            st.ask_of_call(device_id, call_id, ask, req_id)
        };
        if let Some(over) = replaced {
            self.retire_in_flight_kind(over);
        }
        self.intent_notify.notify_one();
    }

    /// Drains pending call intents not yet transmitted on the current link.
    fn unsent_call_intents(&self) -> Vec<(u64, ClientToHub)> {
        let unsent = self.state.lock().unwrap().take_unsent_call_intents();
        let mut commands = Vec::with_capacity(unsent.len());
        for ((device_id, call_id), intent) in unsent {
            let req_id = intent.req_id;
            if !self.record_in_flight_kind(req_id, CommandKind::CallControl) {
                self.command_answered(req_id, CommandKind::CallControl, false, "client_busy".into(), None);
                continue;
            }
            let command = match intent.ask {
                CallAsk::Answer => ClientToHub::AnswerCall { req_id, device_id, call_id },
                CallAsk::Hangup => ClientToHub::HangupCall { req_id, device_id, call_id },
                CallAsk::TakeBack => ClientToHub::TakeoverCall { req_id, device_id, call_id },
            };
            commands.push((req_id, command));
        }
        commands
    }

    /// A call that has no way for its voice is kept for `HOLD_VOICELESS_CALL`, and let go
    /// when none has come back by then.
    async fn call_keeper(self: Arc<Self>) {
        while !self.shutting_down.load(Ordering::Acquire) {
            let since = self.state.lock().unwrap().voiceless_since();
            match since {
                None => self.voiceless_notify.notified().await,
                Some(since) => tokio::select! {
                    _ = self.voiceless_notify.notified() => {}
                    _ = tokio::time::sleep_until((since + HOLD_VOICELESS_CALL).into()) => self.give_up_voiceless_calls(),
                },
            }
        }
    }

    fn give_up_voiceless_calls(&self) {
        let gone = {
            let mut st = self.state.lock().unwrap();
            let gone = st.give_up_voiceless_calls();
            self.sync_voice_to_state(&mut st);
            gone
        };
        for (device_id, call_id) in gone {
            self.direct.stop_where(|session| session.peer_device_id() == device_id && session.call_id() == call_id);
            self.emit(ClientEvent::CallEnded { device_id, call_id, reason: "link_lost".into() });
            self.emit(ClientEvent::SnapshotChanged);
        }
    }

    fn is_connected(&self) -> bool {
        matches!(
            self.state.lock().unwrap().connection,
            ConnectionState::Connected { .. }
        )
    }

    fn enqueue_control(&self, req_id: Option<u64>, cmd: ClientToHub) {
        self.enqueue_control_with_reserve(req_id, cmd, true);
    }

    /// Advances the read watermark for the currently open thread when in the foreground,
    /// sending `MarkRead` immediately (or on next sync if offline). Returns `true` if updated.
    fn read_viewed(&self, st: &mut ClientState) -> bool {
        if !self.foreground.load(Ordering::Acquire) {
            return false;
        }
        let reads = st.read_viewed();
        if reads.is_empty() {
            return false;
        }
        if matches!(st.connection, ConnectionState::Connected { .. }) {
            self.enqueue_control(None, ClientToHub::MarkRead { reads });
        }
        true
    }

    fn read_viewed_now(&self) {
        let read = self.read_viewed(&mut self.state.lock().unwrap());
        if read {
            self.schedule_disk_flush();
            self.emit(ClientEvent::SnapshotChanged);
        }
    }

    fn enqueue_internal_control(&self, req_id: Option<u64>, cmd: ClientToHub) {
        self.enqueue_control_with_reserve(req_id, cmd, false);
    }

    fn enqueue_control_with_reserve(
        &self,
        req_id: Option<u64>,
        cmd: ClientToHub,
        reserve_internal_slots: bool,
    ) {
        let meta = Self::control_meta(req_id, &cmd);
        if let Some((id, kind)) = meta {
            if !self.record_in_flight_kind(id, kind) {
                self.command_answered(id, kind, false, "client_busy".into(), None);
                return;
            }
        }
        let has_room = !reserve_internal_slots
            || self.directive_tx.capacity() > INTERNAL_QUEUE_RESERVE;
        if !has_room
            || self
            .directive_tx
            .try_send(LoopDirective::SendControl { req_id, cmd })
            .is_err()
        {
            if let Some((id, kind)) = meta {
                self.command_answered(id, kind, false, "client_busy".into(), None);
            }
        }
    }

    fn control_meta(req_id: Option<u64>, cmd: &ClientToHub) -> Option<(u64, CommandKind)> {
        match cmd {
            ClientToHub::Dial { req_id, .. } => Some((*req_id, CommandKind::Dial)),
            ClientToHub::AnswerCall { req_id, .. }
            | ClientToHub::TakeoverCall { req_id, .. }
            | ClientToHub::HangupCall { req_id, .. }
            | ClientToHub::SendDtmf { req_id, .. } => Some((*req_id, CommandKind::CallControl)),
            ClientToHub::SendSms { req_id, .. } => Some((*req_id, CommandKind::SendSms)),
            ClientToHub::DeleteSms { .. } => req_id.map(|id| (id, CommandKind::DeleteSms)),
            ClientToHub::DeleteCalls { .. } => req_id.map(|id| (id, CommandKind::DeleteCalls)),
            ClientToHub::SetFlightMode { req_id, .. } => Some((*req_id, CommandKind::CardConfig)),
            ClientToHub::Esim { req_id, op, .. } => Some((
                *req_id,
                match op {
                    telrio_proto::EsimOp::Switch { .. } => CommandKind::CardConfig,
                    _ => CommandKind::Esim,
                },
            )),
            ClientToHub::SetLineMode { req_id, .. } => Some((*req_id, CommandKind::LineMode)),
            ClientToHub::RenameDevice { req_id, .. } => Some((*req_id, CommandKind::DeviceConfig)),
            ClientToHub::Auth { .. }
            | ClientToHub::SetForeground { .. }
            | ClientToHub::FetchHistory { .. }
            | ClientToHub::RegisterPush { .. }
            | ClientToHub::PushAttest { .. }
            | ClientToHub::MarkRead { .. }
            | ClientToHub::CheckUpdates
            | ClientToHub::UpgradeHub
            | ClientToHub::UpgradeNode { .. }
            | ClientToHub::Logout
            | ClientToHub::P2pCandidates { .. } => None,
        }
    }

    fn refuse_without_link(&self, req_id: Option<u64>, cmd: &ClientToHub, reason: &str) {
        if let Some((id, kind)) = Self::control_meta(req_id, cmd) {
            self.command_answered(id, kind, false, reason.into(), None);
        }
    }

    fn schedule_disk_flush(&self) {
        self.disk_notify.notify_one();
    }

    /// A packet of a call's voice from its node, by whichever way it came (`copy`: by the
    /// direct path, with the packet after its own). It is the loudspeaker's if the call is
    /// the one being played; and whichever call it is of, what its far end asks of this
    /// end's voice is the microphone's half's to follow.
    fn heard(&self, device_id: &str, call_id: &str, packet: &VoicePacket, copy: bool) {
        if let Some(mode) = packet.mode_request() {
            self.uplink.lock().unwrap_or_else(|e| e.into_inner()).request_mode(device_id, call_id, mode);
        }
        let now_ms = self.start_instant.elapsed().as_millis() as u64;
        self.downlink.lock().unwrap_or_else(|e| e.into_inner()).take(device_id, call_id, packet, copy, now_ms);
    }

    fn ingest_downlink_audio(&self, pkt: AudioPacket) {
        self.heard(&pkt.device_id, &pkt.call_id, &pkt.voice, false);
    }

    fn ingest_p2p_audio(&self, session_id: u64, packet: VoicePacket, copy: bool) {
        if let Some(session) = self.direct.get(session_id) {
            self.heard(session.peer_device_id(), session.call_id(), &packet, copy);
        }
    }

    /// Brings what each call says of its voice's way up to date (`CallPath`). Returns
    /// whether that changed.
    fn update_call_paths(&self, st: &mut ClientState) -> bool {
        let voiceless = st.voiceless_since();
        let changed = st.set_call_paths(|call| {
            self.direct.for_call(&call.device_id, &call.call_id).and_then(|session| session.direct_rtt_ms())
        });
        if st.voiceless_since() != voiceless {
            self.voiceless_notify.notify_one();
        }
        changed
    }

    fn direct_paths_changed(&self) {
        let changed = self.update_call_paths(&mut self.state.lock().unwrap());
        if changed {
            self.emit(ClientEvent::SnapshotChanged);
        }
    }

    fn stop_p2p(&self, expected_sid: Option<u64>) {
        self.direct.stop_where(|session| expected_sid.is_none_or(|id| id == session.session_id()));
        self.direct_paths_changed();
    }

    fn flush_disk(&self) {
        let _writer = self.disk_write.lock().unwrap_or_else(|e| e.into_inner());
        // Select the snapshot only after acquiring the writer: an older queued flush must
        // not replace the final snapshot written by shutdown.
        let pending = self.state.lock().unwrap_or_else(|e| e.into_inner()).take_pending_disk_write();
        if let Some(job) = pending {
            if let Err(error) = job.execute() {
                self.state.lock().unwrap_or_else(|e| e.into_inner()).mark_disk_dirty();
                eprintln!("telrio: cannot save client cache: {error}");
            }
        }
    }

    async fn disk_writer_loop(self: Arc<Self>) {
        while !self.shutting_down.load(Ordering::Acquire) {
            self.disk_notify.notified().await;
            if self.shutting_down.load(Ordering::Acquire) {
                break;
            }
            // Coalesce rapid clicks / SMS sync bursts over 120 ms before touching disk
            tokio::time::sleep(Duration::from_millis(120)).await;
            if self.shutting_down.load(Ordering::Acquire) {
                break;
            }
            let inner = Arc::clone(&self);
            let _ = tokio::task::spawn_blocking(move || inner.flush_disk()).await;
        }
    }

    fn emit(&self, ev: ClientEvent) {
        if let Ok(mut q) = self.events.lock() {
            // Deduplicate consecutive `SnapshotChanged` events already waiting in queue
            if matches!(ev, ClientEvent::SnapshotChanged)
                && matches!(q.back(), Some(ClientEvent::SnapshotChanged))
            {
                // already queued
            } else {
                if q.len() >= 256 {
                    q.pop_front();
                }
                q.push_back(ev);
            }
        }
        // Only latch `wakeup_pending` when an actual UI callback is installed and invoked;
        // otherwise pre-registration `connect` events would permanently mute wakeups.
        if let Ok(guard) = self.event_cb.lock() {
            if let Some(cb) = guard.as_ref() {
                if !self.wakeup_pending.swap(true, Ordering::AcqRel) {
                    cb();
                }
            }
        }
    }

    /* ------------------------------------------------------------------ Transport Supervisor */

    /// Runs what `watch` makes for as long as somebody depends on the link (a call's voice,
    /// the user looking at the app), and returns when that has run to its end. While nobody
    /// does, nothing runs: a device that only waits for a call is not kept awake to look.
    async fn while_link_watched<F: std::future::Future<Output = ()>>(&self, watch: impl Fn() -> F) {
        let mut watched = self.link_watched.subscribe();
        loop {
            if !*watched.borrow_and_update() {
                if watched.changed().await.is_err() {
                    return std::future::pending().await;
                }
                continue;
            }
            tokio::select! {
                _ = watched.changed() => {}
                _ = watch() => return,
            }
        }
    }

    async fn connection_supervisor(
        self: Arc<Self>,
        mut target_rx: watch::Receiver<Option<LinkTarget>>,
        mut directive_rx: mpsc::Receiver<LoopDirective>,
    ) {
        let platform = self.state.lock().unwrap().platform;

        loop {
            if self.shutting_down.load(Ordering::Acquire) {
                break;
            }
            let current_target = target_rx.borrow_and_update().clone();
            let Some(target) = current_target else {
                tokio::select! {
                    biased;
                    dir = directive_rx.recv() => match dir {
                        Some(LoopDirective::Shutdown) | None => break,
                        Some(LoopDirective::SendControl { req_id, cmd }) => {
                            self.refuse_without_link(req_id, &cmd, "not_connected");
                        }
                    },
                    res = target_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
                continue;
            };

            let changed = {
                let mut st = self.state.lock().unwrap();
                st.set_connection(ConnectionState::Connecting)
            };
            if changed {
                self.emit(ClientEvent::SnapshotChanged);
            }

            let mut attempt: u32 = 0;
            let mut manual = target.manual;
            loop {
                let session_res = self
                    .run_single_ws_session(
                        &target,
                        platform,
                        std::mem::take(&mut manual),
                        &mut target_rx,
                        &mut directive_rx,
                        &mut attempt,
                    )
                    .await;

                match session_res {
                    SessionOutcome::Shutdown => return,
                    SessionOutcome::TargetChanged => break,
                    SessionOutcome::AuthFailed(reason) => {
                        self.target_tx.send_modify(|c| *c = None);
                        let _ = target_rx.borrow_and_update();
                        {
                            let mut st = self.state.lock().unwrap();
                            if std::mem::replace(&mut st.prefs.auto_connect, false) {
                                st.notify_prefs_changed();
                            }
                        }
                        self.schedule_disk_flush();
                        self.on_link_down(ConnectionState::AuthFailed(reason));
                        break;
                    }
                    SessionOutcome::Kicked(by_client_name) => {
                        self.target_tx.send_modify(|c| *c = None);
                        let _ = target_rx.borrow_and_update();
                        {
                            let mut st = self.state.lock().unwrap();
                            if std::mem::replace(&mut st.prefs.auto_connect, false) {
                                st.notify_prefs_changed();
                            }
                        }
                        self.schedule_disk_flush();
                        self.on_link_down(ConnectionState::Kicked { by_client_name });
                        break;
                    }
                    SessionOutcome::Disconnected(err_msg) => {
                        if *target_rx.borrow() != Some(target.clone()) {
                            break;
                        }
                        attempt = attempt.saturating_add(1);
                        // A link that went because the network under it did says nothing
                        // against the hub: the next one is tried at once.
                        let backoff_ms = match attempt {
                            1 if err_msg == NETWORK_CHANGED => 0,
                            1 => 400,
                            2 => 1000,
                            3 => 2500,
                            4 => 5000,
                            _ => 10_000,
                        };
                        self.on_link_down(ConnectionState::Reconnecting {
                            attempt,
                            last_error: err_msg,
                        });

                        let sleep = tokio::time::sleep(random_jitter_backoff(
                            Duration::from_millis(backoff_ms),
                        ));
                        tokio::pin!(sleep);
                        // A host whose addresses change while the hub is waited for has come
                        // to a network or left one: the moment to try.
                        let stood = host_addrs();
                        let moved = self.while_link_watched(|| host_moved(&stood));
                        tokio::pin!(moved);
                        loop {
                            tokio::select! {
                                biased;
                                res = target_rx.changed() => {
                                    if res.is_err() {
                                        return;
                                    }
                                    break;
                                }
                                dir = directive_rx.recv() => match dir {
                                    Some(LoopDirective::Shutdown) | None => return,
                                    Some(LoopDirective::SendControl { req_id, cmd }) => {
                                        self.refuse_without_link(req_id, &cmd, "not_connected");
                                    }
                                },
                                _ = self.resume_notify.notified() => {
                                    attempt = 0;
                                    break;
                                }
                                _ = &mut sleep => break,
                                _ = &mut moved => {
                                    attempt = 0;
                                    break;
                                }
                            }
                        }
                        if *target_rx.borrow() != Some(target.clone()) {
                            break;
                        }
                    }
                }
            }
        }
    }

    async fn run_single_ws_session(
        self: &Arc<Self>,
        target: &LinkTarget,
        platform: ClientPlatform,
        manual: bool,
        target_rx: &mut watch::Receiver<Option<LinkTarget>>,
        directive_rx: &mut mpsc::Receiver<LoopDirective>,
        attempt: &mut u32,
    ) -> SessionOutcome {
        let sent_foreground = self.foreground.load(Ordering::Acquire);
        let handshake = async {
            let (mut link, stand) = match timeout(
                Duration::from_secs(8),
                open_hub_link(&target.endpoint, &target.token),
            )
            .await
            {
                Ok(Ok(up)) => up,
                Ok(Err(OpenError::Link(LinkError::WrongSecret))) => {
                    return Err(SessionOutcome::AuthFailed("invalid_token".into()));
                }
                Ok(Err(e)) => return Err(SessionOutcome::Disconnected(e.to_string())),
                Err(_) => return Err(SessionOutcome::Disconnected("connect_timeout".into())),
            };

            let auth = RawWireFrame::encode_control(&ClientToHub::Auth {
                client_id: target.client_id.clone(),
                client_name: target.client_name.clone(),
                platform,
                manual,
                foreground: sent_foreground,
            });
            let sent = match auth {
                Ok(frame) => link.send(frame).await.is_ok(),
                Err(_) => false,
            };
            if !sent {
                return Err(SessionOutcome::Disconnected("send_auth".into()));
            }

            let first = match timeout(Duration::from_secs(8), link.recv()).await {
                Ok(Ok(frame)) => frame,
                _ => return Err(SessionOutcome::Disconnected("auth_reply_timeout".into())),
            };
            let Ok(RawWireFrame::Control(reply_json)) = RawWireFrame::decode(&first) else {
                return Err(SessionOutcome::Disconnected("bad_auth_frame".into()));
            };
            match serde_json::from_slice::<HubToClient>(&reply_json) {
                Ok(HubToClient::AuthOk {
                    store_epoch,
                    demo_mode,
                    apns_enabled,
                    hub,
                    devices,
                    reads,
                }) if !store_epoch.is_empty() => Ok((
                    link,
                    stand,
                    store_epoch,
                    demo_mode,
                    apns_enabled,
                    hub,
                    devices,
                    reads,
                )),
                Ok(HubToClient::SessionReplaced { by_client_name }) => {
                    Err(SessionOutcome::Kicked(by_client_name))
                }
                _ => Err(SessionOutcome::Disconnected("unexpected_auth_response".into())),
            }
        };
        tokio::pin!(handshake);

        let (
            link,
            stand,
            store_epoch,
            demo_mode,
            apns_enabled,
            hub,
            devices,
            reads,
        ) = loop {
            tokio::select! {
                biased;
                res = target_rx.changed() => {
                    return if res.is_err() {
                        SessionOutcome::Shutdown
                    } else {
                        SessionOutcome::TargetChanged
                    };
                }
                dir = directive_rx.recv() => match dir {
                    Some(LoopDirective::Shutdown) | None => return SessionOutcome::Shutdown,
                    // Call intents queue independently (`CallIntent`); reject immediate non-call commands offline.
                    Some(LoopDirective::SendControl { req_id, cmd }) => {
                        self.refuse_without_link(req_id, &cmd, "not_connected");
                    }
                },
                res = &mut handshake => match res {
                    Ok(ok) => break ok,
                    Err(outcome) => return outcome,
                },
            }
        };

        *attempt = 0;
        let (history, reconciled, settled, reads_ahead, same_store) = {
            let mut st = self.state.lock().unwrap();
            st.server_apns_enabled = apns_enabled;
            st.set_connection(ConnectionState::Connected { demo_mode });
            st.set_hub(Some(hub));
            let same_store = st.store_epoch == store_epoch;
            let reads_ahead = st.begin_history_sync(&store_epoch, &reads);
            st.replace_all_devices(devices);
            let settled = st.settle_call_intents();
            let reconciled = st.take_reconciled_call_changes();
            self.sync_voice_to_state(&mut st);
            (st.history_after(), reconciled, settled, reads_ahead, same_store)
        };
        for (req_id, ok, word) in settled {
            self.command_answered(req_id, CommandKind::CallControl, ok, word.into(), None);
        }
        self.emit_reconciled_calls(reconciled);
        self.schedule_disk_flush();
        self.emit(ClientEvent::SnapshotChanged);

        // Reader and writer are strictly apart (a write is never cut short by something read),
        // and what is sent is scheduled across the three lanes of `telrio_proto::lanes`.
        let Link { rd, wr, sealer, opener } = link;
        let mut frames = LinkReader::new(rd, opener);
        let (queue, inbox) = LaneQueue::new(self.link_timing);
        let queue = Arc::new(queue);
        *self.hub_queue.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&queue));

        let writer_queue = Arc::clone(&queue);
        let mut writer_task =
            tokio::spawn(async move { inbox.write_messages(&writer_queue, wr, sealer).await });

        let queue_cmd = |req_id: Option<u64>, cmd: &ClientToHub| -> bool {
            let raw = match RawWireFrame::encode_control(cmd) {
                Ok(raw) => raw,
                Err(_) => {
                    self.refuse_without_link(req_id, cmd, "frame_too_large");
                    return true;
                }
            };
            if !queue.send_raw(cmd.lane(), raw, cmd.demands_peer_liveness()) {
                return false;
            }
            if let (Some(id), ClientToHub::SendSms { .. }) = (req_id, cmd) {
                if let Ok(mut retry_q) = self.retryable_sms.lock() {
                    if !retry_q.iter().any(|(_, existing, _)| *existing == id) {
                        retry_q.push_back((Instant::now(), id, cmd.clone()));
                    }
                }
            }
            true
        };

        let cur_foreground = self.foreground.load(Ordering::Acquire);
        if cur_foreground != sent_foreground
            && !queue_cmd(
                None,
                &ClientToHub::SetForeground {
                    foreground: cur_foreground,
                },
            )
        {
            writer_task.abort();
            return SessionOutcome::Disconnected("write_error".into());
        }
        if let Some(push_cmd) = self.push.lock().ok().and_then(|push| push.registration.clone()) {
            if !queue_cmd(None, &push_cmd) {
                writer_task.abort();
                return SessionOutcome::Disconnected("write_error".into());
            }
        }
        // Flush pending call intents that remain valid after snapshot reconciliation.
        let ask_calls = || self.unsent_call_intents().iter().all(|(req_id, cmd)| queue_cmd(Some(*req_id), cmd));
        if !ask_calls() {
            writer_task.abort();
            return SessionOutcome::Disconnected("write_error".into());
        }

        // Replay any unacknowledged `SendSms` transmitted within the last 15s using its
        // original `(req_id, op_id)` so Hub deduplicates or executes at-most-once.
        let (replay_sms, expired_sms) = {
            let now = Instant::now();
            let mut replay = Vec::new();
            let mut expired = Vec::new();
            if let Ok(mut retry_q) = self.retryable_sms.lock() {
                let mut kept = VecDeque::with_capacity(retry_q.len());
                while let Some((sent_at, id, cmd)) = retry_q.pop_front() {
                    if same_store && now.saturating_duration_since(sent_at) < RETRY_SMS_WINDOW {
                        replay.push((id, cmd.clone()));
                        kept.push_back((sent_at, id, cmd));
                    } else {
                        expired.push(id);
                    }
                }
                *retry_q = kept;
            }
            (replay, expired)
        };
        for exp_id in expired_sms {
            self.command_answered(exp_id, CommandKind::SendSms, false, "disconnected".into(), None);
        }
        for (rep_id, rep_cmd) in replay_sms {
            if !queue_cmd(Some(rep_id), &rep_cmd) {
                writer_task.abort();
                return SessionOutcome::Disconnected("write_error".into());
            }
        }

        if !reads_ahead.is_empty() && !queue_cmd(None, &ClientToHub::MarkRead { reads: reads_ahead }) {
            writer_task.abort();
            return SessionOutcome::Disconnected("write_error".into());
        }

        self.history_fetched.store(false, Ordering::Release);
        if !queue_cmd(None, &history) {
            writer_task.abort();
            return SessionOutcome::Disconnected("write_error".into());
        }

        let reader_queue = Arc::clone(&queue);
        let inner_reader = Arc::clone(self);
        let reader_fut = async move {
            loop {
                let frame = match frames.next(&reader_queue).await {
                    Ok(Some(frame)) => frame,
                    Ok(None) => return SessionOutcome::Disconnected("closed".into()),
                    Err(e) => return SessionOutcome::Disconnected(e.to_string()),
                };
                match RawWireFrame::decode(&frame) {
                    Ok(RawWireFrame::Audio(pkt)) => inner_reader.ingest_downlink_audio(pkt),
                    Ok(RawWireFrame::Control(json)) => {
                        let Ok(msg) = serde_json::from_slice::<HubToClient>(&json) else {
                            return SessionOutcome::Disconnected("protocol_close".into());
                        };
                        if let HubToClient::SessionReplaced { by_client_name } = msg {
                            return SessionOutcome::Kicked(by_client_name);
                        }
                        inner_reader.apply_hub_control(msg).await;
                    }
                    _ => return SessionOutcome::Disconnected("protocol_close".into()),
                }
            }
        };

        let control_fut = async {
            loop {
                tokio::select! {
                    biased;
                    res = target_rx.changed() => {
                        let shutdown = res.is_err() || self.shutting_down.load(Ordering::Acquire);
                        if !shutdown {
                            // User explicitly disconnected or switched server targets: notify Hub
                            // to purge APNs VoIP/Alert push tokens before closing the WebSocket.
                            let _ = queue_cmd(None, &ClientToHub::Logout);
                        }
                        queue.send_urgent(Outbound::Close);
                        return if shutdown {
                            SessionOutcome::Shutdown
                        } else {
                            SessionOutcome::TargetChanged
                        };
                    }
                    dir = directive_rx.recv() => match dir {
                        Some(LoopDirective::Shutdown) | None => {
                            queue.send_urgent(Outbound::Close);
                            return SessionOutcome::Shutdown;
                        }
                        Some(LoopDirective::SendControl { req_id, cmd }) => {
                            if !queue_cmd(req_id, &cmd) {
                                self.refuse_without_link(req_id, &cmd, "not_connected");
                                return SessionOutcome::Disconnected("write_error".into());
                            }
                        }
                    },
                    _ = self.intent_notify.notified() => {
                        if !ask_calls() {
                            return SessionOutcome::Disconnected("write_error".into());
                        }
                    }
                    _ = self.resume_notify.notified() => {
                        if stand.is_lost() {
                            return SessionOutcome::Disconnected(NETWORK_CHANGED.into());
                        }
                        if let Some(ping) = queue.liveness().note_demand_tx() {
                            if !queue.send_urgent(Outbound::Frame(ping.to_vec())) {
                                return SessionOutcome::Disconnected("resume_ping_error".into());
                            }
                        }
                    }
                }
            }
        };

        let outcome = tokio::select! {
            biased;
            out = control_fut => out,
            out = reader_fut => out,
            // The network the link was made on is gone, and the link with it, whatever its
            // socket says.
            _ = self.while_link_watched(|| stand.lost()) => SessionOutcome::Disconnected(NETWORK_CHANGED.into()),
            _ = queue.liveness().expired() => SessionOutcome::Disconnected("hub_silent".into()),
            wr_res = &mut writer_task => match wr_res {
                Ok(WriteEnd::Closed) => SessionOutcome::Disconnected("closed".into()),
                Ok(WriteEnd::Failed) | Err(_) => SessionOutcome::Disconnected("write_error".into()),
            },
        };

        if matches!(outcome, SessionOutcome::Shutdown | SessionOutcome::TargetChanged) {
            let _ = timeout(Duration::from_millis(180), &mut writer_task).await;
        }
        writer_task.abort();
        // Whatever the socket said first (a system that takes a network away closes what
        // was on it), a link whose address is gone went with its network.
        match outcome {
            SessionOutcome::Disconnected(_) if stand.is_lost() => SessionOutcome::Disconnected(NETWORK_CHANGED.into()),
            outcome => outcome,
        }
    }

    fn emit_reconciled_calls(&self, reconciled: ReconciledCalls) {
        for (device_id, call_id, claimed_by_name) in reconciled.claimed {
            self.emit(ClientEvent::CallClaimedElsewhere {
                device_id,
                call_id,
                claimed_by_name,
            });
        }
        for (device_id, call_id) in reconciled.ended {
            self.emit(ClientEvent::CallEnded {
                device_id,
                call_id,
                reason: "ended".into(),
            });
        }
        if reconciled.asked {
            self.intent_notify.notify_one();
        }
    }

    fn take_attest_step(&self, step: Option<AttestStep>) {
        match step {
            Some(AttestStep::Hand(attestation)) if self.is_connected() => {
                self.enqueue_control(None, ClientToHub::PushAttest { attestation });
            }
            Some(AttestStep::Make(client_data_hash)) => self.emit(ClientEvent::PushAttestRequested { client_data_hash }),
            _ => {}
        }
    }

    async fn apply_hub_control(self: &Arc<Self>, msg: HubToClient) {
        match msg {
            HubToClient::AuthOk { .. } | HubToClient::SessionReplaced { .. } => {}
            HubToClient::RequestPushAttest => {
                let step = self.push.lock().ok().and_then(|mut push| push.asked(now_unix_sec()));
                self.take_attest_step(step);
            }
            HubToClient::DeviceUpdated { device } => {
                let (changed, no_audio, reconciled) = {
                    let mut st = self.state.lock().unwrap();
                    let changed = st.upsert_device(device);
                    let reconciled = st.take_reconciled_call_changes();
                    self.sync_voice_to_state(&mut st);
                    (changed, !st.live_calls.iter().any(ClientCallView::is_local_audio_owner), reconciled)
                };
                if no_audio {
                    self.stop_p2p(None);
                }
                self.emit_reconciled_calls(reconciled);
                if changed {
                    self.emit(ClientEvent::SnapshotChanged);
                }
            }
            HubToClient::HubUpdated { hub } => {
                let changed = self.state.lock().unwrap().set_hub(Some(hub));
                if changed {
                    self.emit(ClientEvent::SnapshotChanged);
                }
            }
            HubToClient::IncomingCallRinging { device_id, call } => {
                let ringing = self.state.lock().unwrap().live_calls.iter().any(|live| {
                    live.device_id == device_id && live.call_id == call.call_id
                        && live.phase == CallPhase::Ringing && live.is_local_stage()
                });
                if ringing {
                    self.emit(ClientEvent::IncomingCallRinging { device_id, call });
                }
            }
            HubToClient::History { sms, calls } => {
                // The final page is the synchronization boundary. Any live event queued
                // after it is applied, including deletions that would otherwise be skipped
                // while waiting for an extra empty-page round trip.
                let done = !sms.more && !calls.more;
                let (shown, next) = {
                    let mut st = self.state.lock().unwrap();
                    let shown = st.apply_sms_page(sms) | st.apply_call_page(calls) | self.read_viewed(&mut st);
                    (shown, st.history_after())
                };
                self.schedule_disk_flush();
                if shown {
                    self.emit(ClientEvent::SnapshotChanged);
                }
                match done {
                    true => self.history_fetched.store(true, Ordering::Release),
                    false => {
                        self.enqueue_internal_control(None, next);
                    }
                }
            }
            HubToClient::SmsAppended { .. }
            | HubToClient::SmsDeleted { .. }
            | HubToClient::CallHistoryAppended { .. }
            | HubToClient::CallsDeleted { .. }
                if !self.history_fetched.load(Ordering::Acquire) => {}
            HubToClient::SmsAppended { records, seq_floor } => {
                let (added, changed) = {
                    let mut st = self.state.lock().unwrap();
                    let evicted = st.evict_sms(seq_floor);
                    let before_pending = st.pending_sms.len();
                    let added = st.merge_sms(records);
                    self.read_viewed(&mut st);
                    (added, evicted || st.pending_sms.len() != before_pending)
                };
                if !added.is_empty() || changed {
                    self.schedule_disk_flush();
                    for sms in added {
                        if sms.direction == SmsDirection::In {
                            self.emit(ClientEvent::NewInboundSms { sms });
                        }
                    }
                    self.emit(ClientEvent::SnapshotChanged);
                }
            }
            HubToClient::SmsDeleted { seqs, del_seq } => {
                let ui_changed = {
                    let mut st = self.state.lock().unwrap();
                    st.apply_hub_sms_deleted(&seqs, del_seq)
                };
                self.schedule_disk_flush();
                if ui_changed {
                    self.emit(ClientEvent::SnapshotChanged);
                }
            }
            HubToClient::ReadsUpdated { reads } => {
                let changed = {
                    let mut st = self.state.lock().unwrap();
                    st.advance_reads(&reads)
                };
                if changed {
                    self.schedule_disk_flush();
                    self.emit(ClientEvent::SnapshotChanged);
                }
            }
            HubToClient::CallHistoryAppended { records, seq_floor } => {
                let changed = {
                    let mut st = self.state.lock().unwrap();
                    st.evict_calls(seq_floor) | st.merge_calls(records)
                };
                if changed {
                    self.schedule_disk_flush();
                    self.emit(ClientEvent::SnapshotChanged);
                }
            }
            HubToClient::CallsDeleted { seqs, del_seq } => {
                let ui_changed = {
                    let mut st = self.state.lock().unwrap();
                    st.apply_hub_calls_deleted(&seqs, del_seq)
                };
                self.schedule_disk_flush();
                if ui_changed {
                    self.emit(ClientEvent::SnapshotChanged);
                }
            }
            HubToClient::CmdAck {
                req_id,
                ok,
                message,
                preview,
            } => {
                let kind = self.in_flight_kinds.lock().unwrap().iter()
                    .find_map(|&(id, kind)| (id == req_id).then_some(kind));
                if let Some(kind) = kind {
                    self.command_answered(req_id, kind, ok, message, preview);
                }
            }
            HubToClient::P2pStart {
                session_id,
                device_id,
                call_id,
                local_ufrag,
                local_pwd,
                remote_ufrag,
                remote_pwd,
                tx_srtp_b64,
                rx_srtp_b64,
                stun,
            } => {
                let (hub, p2p_on) = {
                    let st = self.state.lock().unwrap();
                    (st.prefs.endpoint(), st.prefs.enable_p2p_media)
                };
                if !p2p_on {
                    return;
                }
                let stun_server = stun.zip(hub.ok()).and_then(|(stun, hub)| stun.address(&hub));
                let dir_tx = self.directive_tx.clone();
                let inner_rx = Arc::downgrade(self);
                let inner_st = Arc::downgrade(self);
                if let Ok(sess) = IceSrtpCallSession::start(
                    IceSrtpConfig {
                        session_id,
                        call_id,
                        peer_device_id: device_id,
                        controlling: true,
                        local_ufrag,
                        local_pwd,
                        remote_ufrag,
                        remote_pwd,
                        tx_srtp_b64,
                        rx_srtp_b64,
                        stun_server,
                    },
                    move |cand| {
                        if dir_tx.capacity() > INTERNAL_QUEUE_RESERVE {
                            let _ = dir_tx.try_send(LoopDirective::SendControl {
                                req_id: None,
                                cmd: ClientToHub::P2pCandidates {
                                    session_id,
                                    candidates: vec![cand],
                                },
                            });
                        }
                    },
                    move |packet, copy| {
                        if let Some(inner) = inner_rx.upgrade() {
                            inner.ingest_p2p_audio(session_id, packet, copy);
                        }
                    },
                    move |_| {
                        if let Some(inner) = inner_st.upgrade() {
                            inner.direct_paths_changed();
                        }
                    },
                ) {
                    self.direct.insert(sess);
                    self.direct_paths_changed();
                }
            }
            HubToClient::P2pPeerCandidates {
                session_id,
                candidates,
            } => {
                if let Some(sess) = self.direct.get(session_id) {
                    sess.add_remote_candidates(&candidates);
                }
            }
            HubToClient::P2pStop { session_id } => {
                self.stop_p2p(Some(session_id));
            }
        }
    }
}

enum SessionOutcome {
    Shutdown,
    TargetChanged,
    AuthFailed(String),
    Kicked(String),
    Disconnected(String),
}

/// The link to the hub at `hub`, up: TCP, TLS on it where the address asks for it, and on
/// that the WebSocket and the handshake of `telrio_proto::link`. With it, the address of
/// this host that the link stands on.
async fn open_hub_link(hub: &HubEndpoint, token: &str) -> Result<(Link<MaybeTls<TcpStream>>, Stand), OpenError> {
    let failed = |what: String| OpenError::Io(std::io::Error::other(what));
    let tcp = TcpStream::connect((hub.host.as_str(), hub.port))
        .await
        .map_err(|e| failed(format!("TCP connect {}: {e}", hub.authority())))?;
    let _ = tcp.set_nodelay(true);
    let stand = Stand::of(tcp.local_addr()?.ip());
    let io = MaybeTls::over(tcp, hub.tls.then_some(hub.host.as_str()))
        .await
        .map_err(|e| failed(format!("TLS to {}: {e}", hub.host)))?;
    Ok((link::open(io, hub, Role::Client, token.as_bytes()).await?, stand))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn the_hub_a_client_is_given_is_the_one_it_keeps_and_tls_is_what_was_last_said() {
        let behind_tls = HubEndpoint::parse("wss://hub.example").unwrap();
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        client.connect(behind_tls.clone(), "test", None);
        // Verify round-trip serialization preserves endpoint fields.
        let saved = serde_json::to_vec(&client.snapshot().prefs).unwrap();
        let reloaded: ClientPreferences = serde_json::from_slice(&saved).unwrap();
        assert_eq!(reloaded.endpoint(), Ok(behind_tls.clone()));
        assert!(reloaded.auto_connect);
        // The same host and port without TLS is another address: nothing of the last one stays.
        let plain = HubEndpoint::new("hub.example", 443, false).unwrap();
        client.connect(plain.clone(), "test", None);
        assert_eq!(client.snapshot().prefs.endpoint(), Ok(plain));
        // Without a token the address is kept and nothing is connected.
        client.connect(behind_tls.clone(), " ", None);
        let prefs = client.snapshot().prefs;
        assert_eq!((prefs.endpoint(), prefs.auto_connect), (Ok(behind_tls), false));
        assert_eq!(client.snapshot().connection, ConnectionState::Unconfigured);
        client.shutdown();
    }

    #[test]
    fn wakeup_callback_fires_after_pre_registration_events_and_subsequent_emits() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        // Trigger `emit` BEFORE `set_wakeup_callback` (exact macOS startup sequence)
        client.connect(HubEndpoint::parse("127.0.0.1:1").unwrap(), "tok", Some("TestMac"));

        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_cb = Arc::clone(&wakes);
        client.set_wakeup_callback(move || {
            wakes_cb.fetch_add(1, Ordering::SeqCst);
        });

        assert_eq!(
            wakes.load(Ordering::SeqCst),
            1,
            "pre-queued event before set_wakeup_callback must fire initial wakeup"
        );
        let drained = client.drain_events();
        assert!(!drained.is_empty());

        // Subsequent emits MUST continue waking the UI thread after draining
        client.set_muted(true);
        assert_eq!(
            wakes.load(Ordering::SeqCst),
            2,
            "subsequent emit after drain_events must fire wakeup callback"
        );
        let drained2 = client.drain_events();
        assert!(!drained2.is_empty());

        client.shutdown();
    }

    #[test]
    fn clearing_wakeup_callback_prevents_future_invocations() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let wakes = Arc::new(AtomicUsize::new(0));
        let cb_count = Arc::clone(&wakes);
        client.set_wakeup_callback(move || {
            cb_count.fetch_add(1, Ordering::SeqCst);
        });
        client.drain_events();
        client.clear_wakeup_callback();
        let before = wakes.load(Ordering::SeqCst);

        client.set_muted(true);
        assert_eq!(wakes.load(Ordering::SeqCst), before);
        client.shutdown();
    }

    /// Without a link, every user mutation (dialing, sending SMS, deleting SMS or call history,
    /// switching eSIM or line mode) is refused at once instead of being queued for reconnect.
    #[test]
    fn shutdown_flush_waits_for_an_in_flight_writer_and_keeps_the_latest_state() {
        let dir = std::env::temp_dir().join(format!("telrio-shutdown-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let client = TelrioClient::start_standalone(Some(dir.clone()), ClientPlatform::Macos);
        let writer_guard = client.inner.disk_write.lock().unwrap();
        client.set_preferences(|p| p.client_name = "latest".into());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let copy = Arc::clone(&client);
        let thread = std::thread::spawn(move || {
            entered_tx.send(()).unwrap();
            copy.shutdown();
            finished_tx.send(()).unwrap();
        });
        entered_rx.recv().unwrap();
        assert!(finished_rx.recv_timeout(Duration::from_millis(30)).is_err());
        drop(writer_guard);
        thread.join().unwrap();
        assert_eq!(ClientState::load(Some(&dir), ClientPlatform::Macos).prefs.client_name, "latest");
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(dir.join("client_cache.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_is_meant_for_now_is_refused_without_a_link() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        // Nothing listens there: the client keeps trying.
        client.connect(HubEndpoint::parse("127.0.0.1:1").unwrap(), "tok", Some("TestMac"));
        std::thread::sleep(Duration::from_millis(300));
        client.drain_events();

        let dial = client.dial("node", "0", "121");
        assert!(
            client.snapshot().live_calls.is_empty(),
            "offline dial must refuse at once without flashing an optimistic live_call"
        );
        let text = client.send_sms("node", "0", "121", "hello");
        let del_sms = client.delete_sms(&[42]);
        let del_calls = client.delete_calls(&[99]);
        let sw_esim = client.switch_esim("node", "894410");
        let ren_dev = client.rename_device("node", "Office Gateway");
        let refused = |events: &[ClientEvent], req: u64, expected_kind: CommandKind| {
            events.iter().any(|e| {
                matches!(
                    e,
                    ClientEvent::CommandFeedback { req_id, kind, ok: false, message }
                    if *req_id == req && *kind == expected_kind && message == "not_connected"
                )
            })
        };
        let mut events = Vec::new();
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            events.extend(client.drain_events());
            if refused(&events, dial, CommandKind::Dial)
                && refused(&events, text, CommandKind::SendSms)
                && refused(&events, del_sms, CommandKind::DeleteSms)
                && refused(&events, del_calls, CommandKind::DeleteCalls)
                && refused(&events, sw_esim, CommandKind::CardConfig)
                && refused(&events, ren_dev, CommandKind::DeviceConfig)
            {
                break;
            }
        }
        assert!(refused(&events, dial, CommandKind::Dial), "{events:?}");
        assert!(refused(&events, text, CommandKind::SendSms), "{events:?}");
        assert!(refused(&events, del_sms, CommandKind::DeleteSms), "{events:?}");
        assert!(refused(&events, del_calls, CommandKind::DeleteCalls), "{events:?}");
        assert!(refused(&events, sw_esim, CommandKind::CardConfig), "{events:?}");
        assert!(refused(&events, ren_dev, CommandKind::DeviceConfig), "{events:?}");
        assert!(client.snapshot().live_calls.is_empty(), "the refused call is taken off again");
        client.shutdown();
    }

    #[tokio::test]
    async fn a_full_command_window_preserves_accepted_requests() {
        let client = TelrioClient::start_with_handle(
            &tokio::runtime::Handle::current(), None, ClientPlatform::Ios,
        );
        client.inner.state.lock().unwrap().set_connection(ConnectionState::Connected { demo_mode: true });
        for _ in 0..MAX_IN_FLIGHT {
            client.send_sms("node", "0", "1234", "queued");
        }
        let rejected = client.send_sms("node", "0", "1234", "busy");
        assert_eq!(client.take_failed_sms_draft(rejected).unwrap().text, "busy");
        assert_eq!(client.snapshot().pending_sms.len(), MAX_IN_FLIGHT);
        client.disconnect();
        assert!(client.snapshot().pending_sms.is_empty());
    }

    #[tokio::test]
    async fn failed_cache_write_can_be_retried_on_shutdown() {
        let dir = std::env::temp_dir().join(format!("telrio-cache-failure-{}", std::process::id()));
        let client = TelrioClient::start_with_handle(
            &tokio::runtime::Handle::current(), Some(dir.clone()), ClientPlatform::Ios,
        );
        let tmp = dir.join("client_cache.json.tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        client.set_preferences(|prefs| prefs.client_name = "retry".into());
        client.inner.flush_disk();
        std::fs::remove_dir(tmp).unwrap();
        client.shutdown();
        assert_eq!(ClientState::load(Some(&dir), ClientPlatform::Ios).prefs.client_name, "retry");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn late_audio_does_not_reopen_a_finished_call() {
        let client = TelrioClient::start_with_handle(
            &tokio::runtime::Handle::current(), None, ClientPlatform::Ios,
        );
        client.inner.ingest_downlink_audio(AudioPacket {
            device_id: "node".into(),
            call_id: "ended".into(),
            voice: VoicePacket {
                payload: vec![0xD5; 160],
                ..VoicePacket::new(telrio_proto::VoiceFormat::Pcma)
            },
        });
        assert!(!client.inner.uplink.lock().unwrap().is_bound());
        assert!(!client.inner.downlink.lock().unwrap().is_bound());
    }

    #[tokio::test]
    async fn shutdown_before_first_poll_releases_a_client_on_a_shared_runtime() {
        let client = TelrioClient::start_with_handle(
            &tokio::runtime::Handle::current(), None, ClientPlatform::Ios,
        );
        let inner = Arc::downgrade(&client.inner);
        drop(client);
        tokio::task::yield_now().await;
        assert!(inner.upgrade().is_none());
    }

    #[test]
    fn oversized_sms_is_refused_before_optimistic_state_is_added() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        client.inner.state.lock().unwrap().connection =
            ConnectionState::Connected { demo_mode: false };

        let req_id = client.send_sms(
            "node",
            "0",
            "+1234567890",
            &"x".repeat(MAX_SMS_TEXT_BYTES + 1),
        );

        assert!(client.inner.state.lock().unwrap().pending_sms.is_empty());
        assert!(client.drain_events().iter().any(|ev| matches!(
            ev,
            ClientEvent::CommandFeedback {
                req_id: id,
                kind: CommandKind::SendSms,
                ok: false,
                message,
            } if *id == req_id && message == "sms_too_long"
        )));
        client.shutdown();
    }
    #[test]
    fn an_attestation_is_of_the_tokens_registered_and_made_once_for_them() {
        let registration = |voip: &str| ClientToHub::RegisterPush {
            bundle_id: "com.xinvexo.telrio".into(),
            apns_voip_token: Some(voip.repeat(32)),
            apns_alert_token: Some("ee".repeat(32)),
            sandbox: false,
        };
        let mut push = PushState::default();
        // Nothing registered: nothing to prove.
        assert_eq!(push.asked(0), None);

        // The hub asks, and asks again while the app is with Apple: the app is asked for the
        // same thing. What the app makes is handed on, and again when the hub asks within
        // the day; after that the app is asked for a new one.
        push.register(registration("aa"));
        let first = push.client_data_hash().unwrap();
        assert_eq!(push.asked(100), Some(AttestStep::Make(first.clone())));
        assert_eq!(push.asked(101), Some(AttestStep::Make(first.clone())));
        assert_eq!(push.made(&first, "attestation", 102), Some(AttestStep::Hand("attestation".into())));
        assert_eq!(push.asked(103), Some(AttestStep::Hand("attestation".into())));
        push.register(registration("aa"));
        assert_eq!(push.asked(101 + PUSH_ATTESTATION_REUSE_SEC), Some(AttestStep::Hand("attestation".into())));
        assert_eq!(push.asked(102 + PUSH_ATTESTATION_REUSE_SEC), Some(AttestStep::Make(first.clone())));

        // The tokens change while the app is with Apple about the ones before. What comes
        // back is of no use to anybody; the hub's question, when it comes, is about these.
        push.register(registration("bb"));
        let second = push.client_data_hash().unwrap();
        assert_ne!(first, second);
        assert_eq!(push.made(&first, "of the tokens before", 200), None);
        assert_eq!(push.asked(201), Some(AttestStep::Make(second.clone())));
        // And where the hub's question came first, while the app was busy, it is asked again.
        push.register(registration("cc"));
        let third = push.client_data_hash().unwrap();
        assert_eq!(push.asked(300), Some(AttestStep::Make(third.clone())));
        assert_eq!(push.made(&second, "of the tokens before", 301), Some(AttestStep::Make(third.clone())));
        assert_eq!(push.made(&third, "of these", 302), Some(AttestStep::Hand("of these".into())));
        assert_eq!(push.asked(303), Some(AttestStep::Hand("of these".into())));
    }

}
