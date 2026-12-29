//! Single-source-of-truth client state tree, organized into cohesive domain submodules:
//! - [`endpoint`]: server endpoint validation, connection views, and client preferences
//! - [`projection`]: gateway SIM/eUICC card projections, ready-line selectors, and timestamp formatting
//! - [`threads`]: incremental per-line SMS conversation index, paging, and pending operations
//! - [`call_log`]: the call history in rows, as it is shown
//! - [`patch`]: domain-partitioned lossless UI delta accumulators
//! - [`search`]: full-history SMS & conversation search
//! - [`calls`]: live call presentation, audio mode arbitration, and causal push reconciliation

mod call_log;
mod calls;
mod endpoint;
mod esim;
mod patch;
mod projection;
mod search;
mod software;
mod threads;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use telrio_proto::{
    CallHistoryRecord, ClientPlatform, DeviceStatus, HistoryCursor, HubStatus, SemVer, SmsRecord,
    UpdateStage, UpdateStatus,
};

pub use call_log::{CallGroups, CallKind, ProjectedCall, ProjectedCallGroup};
pub(crate) use calls::{compute_audio_mode, CallAsk};
pub use calls::{AudioMode, CallPath, CallPresentation, ClientCallView, ReconciledCalls};
pub use endpoint::{
    humanize_link_error, validate_server_inputs, ClientPreferences, ConnectionState, ConnectionView, HubEndpoint,
    DEFAULT_HUB_PORT,
};
pub use esim::{EsimAddStage, EsimAddState, ProjectedEsimAdd, ProjectedEsimPreview};
use patch::SubscriberDirty;
pub use patch::{DevicesPatch, LiveCallsPatch, PendingOpsPatch, SmsPatch, UiStatePatch, UiSubscriptionId};
pub use projection::{
    flatten_ready_lines, format_local_datetime_pair, format_record_line_tag, project_cards,
    project_cards_with, project_ready_lines, resolve_dial_line, resolve_sms_line,
    DeviceCardProjection, LineTone, LocalCalendarDateTime, ProjectedCardRow, ProjectedEsimInstall,
    ProjectedLine, ReadyLine,
};
pub use search::{search_sms_history, SmsSearchHit};
pub use telrio_proto::{SmsThreadKey, ThreadRead};
pub use threads::{
    flatten_single_line, FailedSmsDraft, PendingCardOp, PendingOutboundSms, SmsThreadSummary,
    ThreadSmsPage,
};
pub use software::{update_failure_text, ProjectedRelease, ProjectedSoftware, SoftwareAction, SoftwareTone};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub connection: ConnectionState,
    pub prefs: ClientPreferences,
    pub devices: Arc<[DeviceStatus]>,
    pub threads: Arc<[SmsThreadSummary]>,
    pub sms_records: Arc<Vec<SmsRecord>>,
    pub calls: Arc<CallGroups>,
    pub unread_total: usize,
    pub active_call: Option<ClientCallView>,
    pub live_calls: Arc<[ClientCallView]>,
    pub pending_sms: Arc<[PendingOutboundSms]>,
    pub pending_card_op: Option<PendingCardOp>,
    pub esim_add: Option<ProjectedEsimAdd>,
    /// Connected hub version and update status.
    pub hub: Option<HubStatus>,
    /// Version of this host client application (`None` when unmanaged by core).
    pub app_version: Option<SemVer>,
    /// Standalone app update status (`None` for store-managed or developer builds).
    pub app: Option<UpdateStatus>,
}

impl Default for UiSnapshot {
    fn default() -> Self {
        Self {
            connection: ConnectionState::Unconfigured,
            prefs: ClientPreferences::default(),
            devices: Arc::from([]),
            threads: Arc::from([]),
            sms_records: Arc::default(),
            calls: Arc::default(),
            unread_total: 0,
            active_call: None,
            live_calls: Arc::from([]),
            pending_sms: Arc::from([]),
            pending_card_op: None,
            esim_add: None,
            hub: None,
            app_version: None,
            app: None,
        }
    }
}

impl UiSnapshot {
    /// Conversation list augmented with optimistic brand-new outbound threads while `pending_sms`
    /// is in flight, so sending a first SMS to a new recipient shows immediately in the thread list.
    pub fn visible_threads(&self) -> Vec<SmsThreadSummary> {
        let mut combined: Vec<SmsThreadSummary> = self.threads.iter().cloned().collect();
        for pend in self.pending_sms.iter().rev() {
            let exists = combined.iter().any(|th| {
                (th.line_iccid == pend.line_iccid || pend.line_iccid.is_empty())
                    && th.peer_number == pend.peer_number
            });
            if !exists {
                combined.insert(
                    0,
                    SmsThreadSummary {
                        line_iccid: pend.line_iccid.clone(),
                        line_number: String::new(),
                        line_label: pend.line_label.clone(),
                        peer_number: pend.peer_number.clone(),
                        last_text: flatten_single_line(&pend.text),
                        last_timestamp_sec: pend.timestamp_sec,
                        last_seq: pend.baseline_seq,
                        unread_count: 0,
                        latest_otp: None,
                    },
                );
            }
        }
        combined
    }

    /// Primary foreground call to render in the dedicated In-Call Stage on THIS endpoint.
    pub fn local_stage_call(&self) -> Option<&ClientCallView> {
        self.active_call
            .as_ref()
            .filter(|c| c.is_local_stage())
            .or_else(|| self.live_calls.iter().find(|c| c.is_local_stage()))
    }

    /// Connected (`Active`) call on another endpoint (or held unclaimed) eligible for the
    /// lightweight global top handoff strip.
    pub fn remote_handoff_call(&self) -> Option<&ClientCallView> {
        self.active_call
            .as_ref()
            .filter(|c| matches!(c.presentation(), CallPresentation::RemoteHandoff { .. }))
            .or_else(|| {
                self.live_calls
                    .iter()
                    .find(|c| matches!(c.presentation(), CallPresentation::RemoteHandoff { .. }))
            })
    }

    pub fn has_visible_calls(&self) -> bool {
        self.live_calls.iter().any(|c| c.is_visible_on_endpoint())
    }

    #[inline]
    pub fn audio_mode(&self) -> AudioMode {
        compute_audio_mode(&self.connection, self.active_call.as_ref(), &self.live_calls)
    }

    #[inline]
    pub fn has_local_ringing_inbound(&self) -> bool {
        self.audio_mode() == AudioMode::Ringing
    }

    /// The hub's version, as a row of the connection to it.
    pub fn hub_software(&self) -> Option<ProjectedSoftware> {
        self.hub.as_ref().map(ProjectedSoftware::of_hub)
    }

    /// The app's own (`None` when the host platform does not expose an app software row).
    pub fn app_software(&self) -> Option<ProjectedSoftware> {
        self.app_version
            .map(|version| ProjectedSoftware::of_app(version, self.app.as_ref()))
    }
}

/* ------------------------------------------------------------------ Atomic Disk Cache */

#[derive(Debug, Default, Serialize, Deserialize)]
struct DiskCache {
    prefs: ClientPreferences,
    sms: Arc<Vec<SmsRecord>>,
    calls: Arc<Vec<CallHistoryRecord>>,
    reads: Vec<ThreadRead>,
    store_epoch: String,
    sms_cursor: HistoryCursor,
    call_cursor: HistoryCursor,
}

impl DiskCache {
    /// Loads cached state from disk. If the history schema changed, discards cached history
    /// (which resyncs from the hub) while preserving saved `ClientPreferences`.
    fn read(bytes: &[u8]) -> Self {
        #[derive(Deserialize)]
        struct Settings {
            prefs: ClientPreferences,
        }
        serde_json::from_slice(bytes).unwrap_or_else(|_| Self {
            prefs: serde_json::from_slice::<Settings>(bytes).map(|kept| kept.prefs).unwrap_or_default(),
            ..Self::default()
        })
    }
}

pub struct PendingDiskWrite {
    path: PathBuf,
    cache: DiskCache,
}

impl PendingDiskWrite {
    pub fn execute(self) -> std::io::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&tmp)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        serde_json::to_writer(&mut writer, &self.cache)?;
        writer.flush()?;
        drop(writer);
        fs::rename(tmp, self.path)
    }
}

/* ------------------------------------------------------------------ Authoritative ClientState */

pub struct ClientState {
    cache_path: Option<PathBuf>,
    disk_dirty: bool,
    pub platform: ClientPlatform,
    pub app_version: Option<SemVer>,
    pub connection: ConnectionState,
    /// Whether the connected Hub has APNs dispatch enabled (`AuthOk.apns_enabled`).
    pub server_apns_enabled: bool,
    pub prefs: ClientPreferences,
    pub devices: Vec<DeviceStatus>,
    pub sms: Arc<Vec<SmsRecord>>,
    pub calls: Arc<Vec<CallHistoryRecord>>,
    /// Per-thread read watermark (`last_seq`).
    reads: HashMap<SmsThreadKey, u64>,
    pub(crate) store_epoch: String,
    sms_cursor: HistoryCursor,
    call_cursor: HistoryCursor,
    /// Single authoritative list of all concurrent live calls across connected nodes.
    pub live_calls: Vec<ClientCallView>,
    /// The `ClientCallView::view_id` the next call to come is given.
    next_view_id: u64,
    /// Currently focused foreground `(device_id, call_id)` owning audio & main call stage.
    pub focused_call_key: Option<(String, String)>,
    pub(crate) cancelled_dials: HashMap<u64, (String, u64)>,
    pub(crate) last_dial: Option<(u64, String)>,
    /// Derived foreground call (`live_calls` entry matching `focused_call_key`).
    pub active_call: Option<ClientCallView>,
    /// Since when a call this client carries has had no way for its voice (`CallPath::Down`).
    voiceless_since: Option<std::time::Instant>,
    /// Pending client-side call actions awaiting hub acknowledgement (`CallIntent`).
    call_intents: HashMap<(String, String), calls::CallIntent>,
    /// Shared monotonic request ID counter.
    req_ids: Arc<std::sync::atomic::AtomicU64>,
    /// Monotonic tombstones `(device_id, call_id) -> unix_sec` preventing in-flight snapshots or delayed pushes from resurrecting ended calls.
    hung_up_tombstones: HashMap<(String, String), u64>,
    /// Unconfirmed PushKit calls `(device_id, call_id) -> (boot_id, state_rev)` already seated in `live_calls`.
    pending_push_origins: HashMap<(String, String), (u64, u64)>,
    /// Local calls interrupted by a transient `Reconnecting` link drop awaiting `AuthOk` reconciliation.
    orphaned_local_calls: HashSet<(String, String)>,
    reconciled_calls: ReconciledCalls,
    /// Authoritative in-flight outbound SMS and SIM/eUICC configuration state machines.
    pub pending_sms: Vec<PendingOutboundSms>,
    pub pending_card_op: Option<PendingCardOp>,
    pub(crate) esim_add: Option<EsimAddState>,
    /// Connected hub status (`AuthOk` / `HubUpdated`).
    pub hub: Option<HubStatus>,
    /// Standalone app update status (`None` when updates are managed externally).
    pub app: Option<UpdateStatus>,
    failed_sms_drafts: VecDeque<FailedSmsDraft>,
    retired_card_op_ids: VecDeque<u64>,

    // Incremental per-(device, line, peer) SMS index (single source of truth for thread summaries & paging)
    thread_seqs: HashMap<SmsThreadKey, Vec<u64>>,
    thread_map: HashMap<SmsThreadKey, SmsThreadSummary>,
    unread_total: usize,
    /// The conversation the user has on screen, if one is: see `read_viewed`.
    pub(crate) viewed_thread: Option<SmsThreadKey>,

    // Cached immutable slices for O(1) main-thread Rust snapshots
    devices_arc: Arc<[DeviceStatus]>,
    threads_arc: Arc<[SmsThreadSummary]>,
    /// The call history in rows: made again whenever it changes (`calls_changed`).
    call_groups: Arc<CallGroups>,
    live_calls_arc: Arc<[ClientCallView]>,
    pending_sms_arc: Arc<[PendingOutboundSms]>,
    devices_dirty: bool,
    threads_arc_dirty: bool,
    live_calls_dirty: bool,
    pending_sms_dirty: bool,

    // Lossless domain-partitioned UI subscribers
    subscribers: HashMap<u64, SubscriberDirty>,
    next_sub_id: u64,
}

impl ClientState {
    pub fn connection_view(&self) -> ConnectionView {
        let mut view = self.connection.view();
        view.apns_enabled = self.server_apns_enabled;
        view.software = self.hub.as_ref().map(ProjectedSoftware::of_hub);
        view
    }

    pub fn load(data_dir: Option<&Path>, platform: ClientPlatform) -> Self {
        let cache_path = data_dir.map(|d| {
            let _ = fs::create_dir_all(d);
            d.join("client_cache.json")
        });

        let mut disk = cache_path
            .as_ref()
            .and_then(|p| {
                #[cfg(unix)]
                if let Ok(metadata) = fs::metadata(p) {
                    let mut permissions = metadata.permissions();
                    permissions.set_mode(0o600);
                    let _ = fs::set_permissions(p, permissions);
                }
                fs::read(p).ok()
            })
            .map(|bytes| DiskCache::read(&bytes))
            .unwrap_or_default();

        if disk.prefs.client_name.trim().is_empty() || disk.prefs.client_name == "Telrio Client" {
            disk.prefs.client_name = match platform {
                ClientPlatform::Macos => "Mac",
                ClientPlatform::Ios => "iPhone",
                ClientPlatform::Android => "Android",
                ClientPlatform::Windows => "Windows",
                ClientPlatform::Linux => "Linux",
                ClientPlatform::Cli => "CLI",
            }
            .to_string();
        }

        let endpoint_valid = disk.prefs.endpoint().is_ok();
        let connection = if !endpoint_valid || disk.prefs.token.is_empty() {
            ConnectionState::Unconfigured
        } else if !disk.prefs.auto_connect {
            ConnectionState::Disconnected
        } else {
            ConnectionState::Connecting
        };

        if disk.sms.iter().any(|r| {
            telrio_proto::format_card_compact(&r.line_label, &r.line_number, &r.line_iccid) != r.line_label
        }) {
            for rec in Arc::make_mut(&mut disk.sms) {
                rec.line_label = telrio_proto::format_card_compact(&rec.line_label, &rec.line_number, &rec.line_iccid);
            }
        }
        if disk.calls.iter().any(|r| {
            telrio_proto::format_card_compact(&r.line_label, &r.line_number, &r.line_iccid) != r.line_label
        }) {
            for rec in Arc::make_mut(&mut disk.calls) {
                rec.line_label = telrio_proto::format_card_compact(&rec.line_label, &rec.line_number, &rec.line_iccid);
            }
        }

        let mut st = Self {
            cache_path,
            disk_dirty: false,
            platform,
            app_version: None,
            connection,
            server_apns_enabled: false,
            prefs: disk.prefs,
            devices: Vec::new(),
            sms: disk.sms,
            calls: disk.calls,
            reads: disk.reads.into_iter().map(|read| (read.thread, read.seq)).collect(),
            store_epoch: disk.store_epoch,
            sms_cursor: disk.sms_cursor,
            call_cursor: disk.call_cursor,
            live_calls: Vec::new(),
            next_view_id: 1,
            focused_call_key: None,
            cancelled_dials: HashMap::new(),
            last_dial: None,
            active_call: None,
            voiceless_since: None,
            call_intents: HashMap::new(),
            req_ids: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            hung_up_tombstones: HashMap::new(),
            pending_push_origins: HashMap::new(),
            orphaned_local_calls: HashSet::new(),
            reconciled_calls: ReconciledCalls::default(),
            pending_sms: Vec::new(),
            pending_card_op: None,
            esim_add: None,
            hub: None,
            app: None,
            failed_sms_drafts: VecDeque::new(),
            retired_card_op_ids: VecDeque::new(),
            thread_seqs: HashMap::new(),
            thread_map: HashMap::new(),
            unread_total: 0,
            viewed_thread: None,
            devices_arc: Arc::from([]),
            threads_arc: Arc::from([]),
            call_groups: Arc::default(),
            live_calls_arc: Arc::from([]),
            pending_sms_arc: Arc::from([]),
            devices_dirty: true,
            threads_arc_dirty: true,
            live_calls_dirty: true,
            pending_sms_dirty: false,
            subscribers: HashMap::new(),
            next_sub_id: 1,
        };
        st.rebuild_all_threads();
        st.calls_changed();
        st
    }

    pub(super) fn mark_pending_ops_changed(&mut self) {
        self.pending_sms_dirty = true;
        for sub in self.subscribers.values_mut() {
            sub.pending_ops = true;
        }
    }

    pub fn set_connection(&mut self, next: ConnectionState) -> bool {
        if matches!(
            next,
            ConnectionState::Unconfigured
                | ConnectionState::Disconnected
                | ConnectionState::Kicked { .. }
                | ConnectionState::AuthFailed(_)
        ) {
            self.server_apns_enabled = false;
        }
        // Retain `HubStatus` across `Reconnecting` only when the hub is restarting for an upgrade.
        let restarting = matches!(next, ConnectionState::Reconnecting { .. })
            && self.hub.as_ref().is_some_and(|hub| hub.update.stage == UpdateStage::Restarting);
        if !matches!(next, ConnectionState::Connected { .. }) && !restarting {
            self.hub = None;
        }
        if self.connection == next {
            return false;
        }
        self.connection = next;
        for sub in self.subscribers.values_mut() {
            sub.connection = true;
            if !sub.devices_replace_all {
                if let Some(flow) = &self.esim_add {
                    sub.dirty_device_ids.insert(flow.device_id.clone());
                }
            }
        }
        true
    }

    pub fn notify_prefs_changed(&mut self) {
        self.mark_disk_dirty();
        for sub in self.subscribers.values_mut() {
            sub.prefs = true;
        }
    }

    /// Shared monotonic request ID counter.
    pub(crate) fn req_ids(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.req_ids)
    }

    pub fn mark_disk_dirty(&mut self) {
        if self.cache_path.is_some() {
            self.disk_dirty = true;
        }
    }

    pub fn take_pending_disk_write(&mut self) -> Option<PendingDiskWrite> {
        if !self.disk_dirty {
            return None;
        }
        let path = self.cache_path.clone()?;
        self.disk_dirty = false;
        Some(PendingDiskWrite {
            path,
            cache: DiskCache {
                prefs: self.prefs.clone(),
                sms: Arc::clone(&self.sms),
                calls: Arc::clone(&self.calls),
                reads: (self.reads.iter())
                    .map(|(thread, &seq)| ThreadRead { thread: thread.clone(), seq })
                    .collect(),
                store_epoch: self.store_epoch.clone(),
                sms_cursor: self.sms_cursor,
                call_cursor: self.call_cursor,
            },
        })
    }

    pub(super) fn rebuild_caches_if_needed(&mut self) {
        if self.devices_dirty {
            self.devices_arc = Arc::from(self.devices.as_slice());
            self.devices_dirty = false;
        }
        if self.live_calls_dirty {
            self.live_calls_arc = Arc::from(self.live_calls.as_slice());
            self.live_calls_dirty = false;
        }
        if self.threads_arc_dirty {
            let mut threads: Vec<SmsThreadSummary> = self.thread_map.values().cloned().collect();
            threads.sort_by(|a, b| {
                b.last_timestamp_sec
                    .cmp(&a.last_timestamp_sec)
                    .then_with(|| b.last_seq.cmp(&a.last_seq))
            });
            self.threads_arc = Arc::from(threads);
            self.threads_arc_dirty = false;
        }
        if self.pending_sms_dirty {
            self.pending_sms_arc = Arc::from(self.pending_sms.as_slice());
            self.pending_sms_dirty = false;
        }
    }

    pub fn snapshot(&mut self) -> UiSnapshot {
        self.rebuild_caches_if_needed();
        let connected = matches!(self.connection, ConnectionState::Connected { .. });
        let esim_add = self
            .esim_add
            .as_ref()
            .and_then(|f| self.devices.iter().find(|d| d.device_id == f.device_id))
            .and_then(|dev| {
                let install = projection::project_esim_install(dev);
                esim::project_esim_add(dev, connected, self.esim_add.as_ref(), install.as_ref())
            });
        UiSnapshot {
            connection: self.connection.clone(),
            prefs: self.prefs.clone(),
            devices: Arc::clone(&self.devices_arc),
            threads: Arc::clone(&self.threads_arc),
            sms_records: Arc::clone(&self.sms),
            calls: Arc::clone(&self.call_groups),
            unread_total: self.unread_total,
            active_call: self.active_call.clone(),
            live_calls: Arc::clone(&self.live_calls_arc),
            pending_sms: Arc::clone(&self.pending_sms_arc),
            pending_card_op: self.pending_card_op.clone(),
            esim_add,
            hub: self.hub.clone(),
            app_version: self.app_version,
            app: self.app.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{format_command_feedback, CommandKind};
    use crate::text::t;
    use telrio_proto::SmsDirection;

    #[test]
    fn a_cache_of_another_make_keeps_the_settings_and_lets_go_of_the_hubs_records() {
        let kept = DiskCache {
            prefs: ClientPreferences {
                hub_host: "hub.example".into(),
                token: "secret".into(),
                ..ClientPreferences::default()
            },
            store_epoch: "store".into(),
            sms_cursor: HistoryCursor { seq: 9, del_seq: 2 },
            ..DiskCache::default()
        };
        let mut json: serde_json::Value = serde_json::to_value(&kept).unwrap();
        let read = DiskCache::read(json.to_string().as_bytes());
        assert_eq!((read.prefs.clone(), read.store_epoch.as_str(), read.sms_cursor.seq), (kept.prefs.clone(), "store", 9));

        // The records were kept another way: they are fetched again, from the beginning.
        json["sms"] = serde_json::json!([{ "seq": 1, "text": "of another make" }]);
        json.as_object_mut().unwrap().remove("reads");
        let read = DiskCache::read(json.to_string().as_bytes());
        assert_eq!(read.prefs, kept.prefs);
        assert_eq!((read.store_epoch.as_str(), read.sms_cursor.seq, read.sms.len()), ("", 0, 0));

        // Settings that do not read are no settings.
        json["prefs"] = serde_json::json!({ "hub_host": 7 });
        for unread in [json.to_string().as_bytes(), b"not json"] {
            let prefs = DiskCache::read(unread).prefs;
            assert!(prefs.hub_host.is_empty() && prefs.token.is_empty());
        }
    }

    #[test]
    fn authoritative_pending_ops_server_validation_and_connection_view_close_lifecycle() {
        // 1. Server input validation & connection view humanization
        let t = t();
        assert_eq!(
            validate_server_inputs("ws://192.168.1.2:9472", "9472", "tok"),
            (false, Some(t.hint_host_only))
        );
        assert_eq!(
            validate_server_inputs("192.168.1.2", "70000", "tok"),
            (false, Some(t.hint_port_range))
        );
        assert_eq!(
            validate_server_inputs("192.168.1.2", "9472", "tok"),
            (true, None)
        );
        let recon_view = ConnectionState::Reconnecting {
            attempt: 2,
            last_error: "hub_silent".into(),
        }
        .view();
        assert!(recon_view.is_session_active);
        assert_eq!(recon_view.badge_text, t.conn_reconnecting);
        assert_eq!(
            recon_view.status_notice,
            Some(t.conn_reconnecting_notice(t.link_hub_silent, 2))
        );

        // 2. PendingOutboundSms & PendingCardOp lifecycle + domain-isolated patches
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        let sub = st.subscribe_ui();
        let boot = st.pull_ui_patch(sub);
        assert!(
            boot.pending_ops.is_none(),
            "empty bootstrap emits no pending_ops patch"
        );

        st.push_pending_sms(PendingOutboundSms {
            req_id: 7,
            device_id: "node-1".into(),
            line_iccid: "894410".into(),
            line_label: "UK · 111".into(),
            peer_number: "10001".into(),
            text: "101\r\n查话费".into(),
            baseline_seq: 10,
            timestamp_sec: 1_796_907_000,
        });
        let p1 = st.pull_ui_patch(sub);
        assert_eq!(p1.pending_ops.as_ref().unwrap().pending_sms.len(), 1);
        let vis = st.snapshot().visible_threads();
        assert_eq!(vis.len(), 1);
        assert_eq!(vis[0].peer_number, "10001");
        assert_eq!(vis[0].last_text, "101 查话费");

        // Authoritative outbound SMS merge retires matching PendingOutboundSms
        st.merge_sms(vec![SmsRecord {
            seq: 11,
            device_id: "node-1".into(),
            remote_id: "11".into(),
            line_iccid: "894410".into(),
            line_number: "+447700900111".into(),
            line_label: "UK".into(),
            direction: SmsDirection::Out,
            peer_number: "10001".into(),
            text: "101\n查话费".into(),
            otp_code: None,
            timestamp_sec: 1_796_907_001,
        }]);
        let p2 = st.pull_ui_patch(sub);
        assert!(
            p2.pending_ops.as_ref().unwrap().pending_sms.is_empty(),
            "matching outbound SMS must retire PendingOutboundSms"
        );

        // Failed PendingOutboundSms records FailedSmsDraft once
        st.push_pending_sms(PendingOutboundSms {
            req_id: 8,
            device_id: "node-1".into(),
            line_iccid: "894410".into(),
            line_label: "UK · 111".into(),
            peer_number: "+8613800138001".into(),
            text: "草稿恢复测试".into(),
            baseline_seq: 11,
            timestamp_sec: 1_796_907_005,
        });
        assert!(st.fail_pending_sms(8));
        let draft = st.take_failed_sms_draft(8).expect("failed draft");
        assert_eq!(draft.peer_number, "+8613800138001");
        assert_eq!(draft.text, "草稿恢复测试");
        assert!(st.take_failed_sms_draft(8).is_none());

        // PendingCardOp distinguishes SwitchEsim/SetLineMode positive toast from SetFlightMode
        assert!(st.set_pending_card_op(PendingCardOp {
            req_id: 21,
            device_id: "node-1".into(),
            iccid: "894410".into(),
            status_label: t.op_switching.into(),
            mode: None,
        }));
        assert!(st.retire_pending_card_op(21));
        assert!(st.was_retired_card_op(21));
        assert_eq!(
            format_command_feedback(CommandKind::CardConfig, true, "", st.was_retired_card_op(21))
                .as_deref(),
            Some(t.done_card_config)
        );
        assert_eq!(
            format_command_feedback(CommandKind::CardConfig, true, "", st.was_retired_card_op(99)),
            None
        );
        assert_eq!(
            format_command_feedback(CommandKind::Dial, false, "line_not_registered", false),
            Some(t.failure(t.fail_dial, t.err_line_not_registered))
        );
        // Unmapped error codes pass through verbatim.
        assert_eq!(
            format_command_feedback(CommandKind::SendSms, false, "488 Not Acceptable Here", false),
            Some(t.failure(t.fail_send_sms, "488 Not Acceptable Here"))
        );
    }
}
