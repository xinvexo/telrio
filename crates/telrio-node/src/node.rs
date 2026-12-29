//! The node: what it is to the hub.
//!
//! It holds the device's state as the built-in IMS engine reports it, hands that engine the
//! commands the hub gives for its clients, keeps the history, and tells the hub what changes.
//!
//! Everything goes through one lock, in the order it happens.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use base64ct::{Base64, Encoding};
use serde::Serialize;
use telrio_proto::lanes::{LaneQueue, Outbound};
use telrio_proto::release::{
    self, ReleaseManifest, SemVer, Staged, UpdateFailure, UpdateStatus, Upgrades,
};
use telrio_proto::{
    random_nonzero_u64, records_in_frame, AgentToHub, DeviceCallRecord,
    DeviceSmsRecord, DeviceStatus, HubToAgent, RECORD_FRAME_BYTES,
    MAX_SMS_TEXT_BYTES,
};
use tokio::sync::oneshot;

use crate::audio::AudioRouter;
use crate::history::History;
use crate::ims::engine::{Engine, EngineOutput, EngineRequest};
use crate::ims::store::now_unix_sec;
use crate::NodeConfig;

/// Command execution result (`EngineOutput::Text` returns the assigned `call_id` for `Dial`).
type Outcome = Result<EngineOutput, String>;

struct NodeState {
    /// The device as its telephony backend describes it.
    device: DeviceStatus,
    history: History,
    hub: Option<Arc<LaneQueue>>,
    /// Live history follows the reconnect backlog, never overtakes its watermark.
    hub_ready: bool,
    /// Last `DeviceStatus` sent to the hub, used to suppress duplicate broadcasts.
    told_hub: Option<DeviceStatus>,
    backfill: Option<Backfill>,
    /// The newer release the hub is sending.
    upgrade: Option<Upgrade>,
}

struct Backfill {
    sms_after: Option<String>,
    calls_after: Option<String>,
}

impl Backfill {
    fn next_frame(&mut self, history: &History) -> Option<AgentToHub> {
        let sms = history.sms_since(self.sms_after.as_deref());
        if !sms.is_empty() {
            let batch = &sms[..records_in_frame(sms, RECORD_FRAME_BYTES)];
            self.sms_after = Some(batch.last()?.remote_id.clone());
            return Some(sms_frame(batch.to_vec()));
        }
        let calls = history.calls_since(self.calls_after.as_deref());
        let batch = &calls[..records_in_frame(calls, RECORD_FRAME_BYTES)];
        self.calls_after = Some(batch.last()?.remote_id.clone());
        Some(calls_frame(batch.to_vec()))
    }
}

/// A newer release on its way to the place of the program that runs: its package, as far as
/// the hub has sent it.
struct Upgrade {
    transfer: u64,
    version: SemVer,
    staged: Staged,
}

impl Upgrade {
    /// Begin on the release of `manifest`: one the release key signed, newer than this node,
    /// with a package for it. The hub is not taken at its word for any of that.
    fn begin(transfer: u64, manifest: &str, by: &Upgrades) -> Result<Self, UpdateFailure> {
        let manifest = ReleaseManifest::verified(manifest.as_bytes(), &by.source.key)?;
        let (release, package) = manifest
            .newer_for(by.version, &release::target("node"))
            .ok_or(UpdateFailure::NotNewer)?;
        Ok(Self {
            transfer,
            version: release.version,
            staged: Staged::create(&by.exe, package)?,
        })
    }
}

pub(crate) struct Node {
    pub(crate) cfg: NodeConfig,
    pub(crate) audio: Arc<AudioRouter>,
    engine: Option<Engine>,
    /// The node has become a newer release, and ends to be started again as it.
    upgraded: AtomicBool,
    state: Mutex<NodeState>,
}

/// Send records to the hub, as many to a frame as go into one.
fn upload<T: Serialize + Clone>(hub: &LaneQueue, records: &[T], frame: impl Fn(Vec<T>) -> AgentToHub) {
    let mut rest = records;
    while !rest.is_empty() {
        let chunk;
        (chunk, rest) = rest.split_at(records_in_frame(rest, RECORD_FRAME_BYTES));
        hub.send(&frame(chunk.to_vec()));
    }
}

fn sms_frame(records: Vec<DeviceSmsRecord>) -> AgentToHub {
    AgentToHub::SmsUpsert {
        records,
        clock_unix_sec: now_unix_sec(),
    }
}

fn calls_frame(records: Vec<DeviceCallRecord>) -> AgentToHub {
    AgentToHub::CallHistoryUpsert {
        records,
        clock_unix_sec: now_unix_sec(),
    }
}

impl Node {
    pub(crate) fn new(
        mut cfg: NodeConfig,
        audio: Arc<AudioRouter>,
        engine: Option<Engine>,
    ) -> Self {
        let mut history = History::open(&cfg.ims.state_dir);
        let explicit = cfg.node_id.trim();
        cfg.node_id = if !explicit.is_empty() && !explicit.eq_ignore_ascii_case("auto") {
            explicit.to_string()
        } else if let Some(e) = &engine {
            e.device_id().to_string()
        } else {
            history.ensure_device_id()
        };
        audio.set_node_id(cfg.node_id.clone());

        let initial_snap = engine
            .as_ref()
            .map(|e| e.snapshot().borrow().clone())
            .unwrap_or_default();
        let device_model = if !initial_snap.hardware_model.is_empty() {
            initial_snap.hardware_model.clone()
        } else if !cfg.ims.enabled() {
            crate::modem::host_model()
        } else {
            String::new()
        };
        let device_name = if !device_model.is_empty() {
            device_model.clone()
        } else {
            "Gateway".to_string()
        };
        let device = DeviceStatus {
            device_id: cfg.node_id.clone(),
            device_name,
            device_model,
            online: true,
            last_seen_unix_sec: 0,
            flight_mode: initial_snap.flight_mode,
            cellular_service: initial_snap.cellular_service,
            cellular_roaming: initial_snap.cellular_roaming,
            has_cellular: if engine.is_some() {
                initial_snap.has_cellular
            } else {
                !cfg.ims.modem_spec.to_ascii_lowercase().starts_with("pcsc")
            },
            card_slot: initial_snap.card_slot.clone(),
            battery: None,
            lines: initial_snap.lines.clone(),
            active_calls: Vec::new(),
            home_iccid: initial_snap.home_iccid,
            boot_id: random_nonzero_u64(),
            state_rev: 0,
            version: cfg.upgrades.as_ref().map_or(crate::VERSION, |upgrades| upgrades.version),
            target: release::target("node"),
            // The hub's to say.
            update: UpdateStatus::default(),
            esim_install: initial_snap.esim_install,
        };
        if let Some(upgrades) = &cfg.upgrades {
            Staged::discard(&upgrades.exe);
        }
        Self {
            state: Mutex::new(NodeState {
                device,
                history,
                hub: None,
                hub_ready: false,
                told_hub: None,
                backfill: None,
                upgrade: None,
            }),
            cfg,
            audio,
            engine,
            upgraded: AtomicBool::new(false),
        }
    }

    pub(crate) fn upgraded(&self) -> bool {
        self.upgraded.load(Ordering::Acquire)
    }

    fn lock(&self) -> MutexGuard<'_, NodeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn engine(&self) -> Option<&Engine> {
        self.engine.as_ref()
    }

    pub(crate) fn has_active_calls(&self) -> bool {
        !self.lock().device.active_calls.is_empty()
    }

    /* ------------------------------------------------------------------ state */

    /// Tell the hub where the device stands, if that differs from what it was last told.
    fn publish(&self, st: &mut NodeState) {
        if let Some(hub) = &st.hub {
            let changed = st
                .told_hub
                .as_ref()
                .is_none_or(|prev| !prev.same_state_ignoring_rev(&st.device));
            if changed {
                st.device.state_rev = st.device.state_rev.saturating_add(1);
                let snapshot = AgentToHub::StateSnapshot {
                    device: st.device.clone(),
                    clock_unix_sec: now_unix_sec(),
                };
                if hub.send(&snapshot) {
                    st.told_hub = Some(st.device.clone());
                }
            }
        }
        if st.device.active_calls.is_empty() {
            self.audio.stop_p2p();
        }
    }

    pub(crate) fn update_device(&self, f: impl FnOnce(&mut DeviceStatus)) {
        let mut st = self.lock();
        f(&mut st.device);
        self.publish(&mut st);
    }

    /// Take the engine's view of its lines as the device's.
    pub(crate) fn apply_engine(&self) {
        let mut st = self.lock();
        let Some(engine) = &self.engine else { return; };
        // Read under the node lock: a watcher that captured an earlier snapshot must not
        // overwrite a newer snapshot published by a command completion.
        let snapshot = engine.snapshot();
        let snap = snapshot.borrow();
        let d = &mut st.device;
        if !snap.hardware_model.is_empty() {
            d.device_model.clone_from(&snap.hardware_model);
            d.device_name.clone_from(&snap.hardware_model);
        }
        if snap.battery.is_some() {
            d.battery.clone_from(&snap.battery);
        }
        d.lines.clone_from(&snap.lines);
        d.active_calls.clone_from(&snap.calls);
        d.card_slot.clone_from(&snap.card_slot);
        d.home_iccid.clone_from(&snap.home_iccid);
        d.flight_mode = snap.flight_mode;
        d.cellular_service = snap.cellular_service;
        d.cellular_roaming = snap.cellular_roaming;
        d.has_cellular = snap.has_cellular;
        d.esim_install.clone_from(&snap.esim_install);
        drop(snap);
        self.publish(&mut st);
    }

    /// The link to the hub is up (`Some`) or gone. The hub asks for what it has missed
    /// (`RequestSync`) as soon as it is up.
    pub(crate) fn set_hub(&self, hub: Option<Arc<LaneQueue>>) {
        self.audio.set_hub(hub.clone());
        let mut st = self.lock();
        if hub.is_none() {
            st.upgrade = None;
        }
        st.hub_ready = false;
        st.backfill = None;
        st.hub = hub;
        st.told_hub = None;
        self.publish(&mut st);
    }

    /* ------------------------------------------------------------------ history */

    /// Texts from the telephony backend: kept, and sent on to the hub.
    pub(crate) fn take_sms(&self, records: Vec<DeviceSmsRecord>) {
        let mut st = self.lock();
        let added: Vec<_> = records.into_iter().filter_map(|r| st.history.add_sms(r)).collect();
        if let Some(hub) = st.hub.as_ref().filter(|_| st.hub_ready) {
            upload(hub, &added, sms_frame);
        }
    }

    pub(crate) fn take_calls(&self, records: Vec<DeviceCallRecord>) {
        let mut st = self.lock();
        let added: Vec<_> = records.into_iter().filter_map(|r| st.history.add_call(r)).collect();
        if let Some(hub) = st.hub.as_ref().filter(|_| st.hub_ready) {
            upload(hub, &added, calls_frame);
        }
    }

    /// Send the hub what it has missed, `slots` frames of it. When there is no more, it is
    /// told what the node holds (`AgentToHub::HistoryHeld`), and has what follows as it comes.
    fn fill_backlog(st: &mut NodeState, hub: &LaneQueue, slots: usize) {
        let Some(backfill) = &mut st.backfill else { return };
        for _ in 0..slots {
            let Some(frame) = backfill.next_frame(&st.history) else {
                st.backfill = None;
                st.hub_ready = true;
                hub.send(&AgentToHub::HistoryHeld {
                    sms: st.history.held_sms(),
                    calls: st.history.held_calls(),
                });
                break;
            };
            if !hub.send(&frame) {
                break;
            }
        }
    }

    /* ------------------------------------------------------------------ commands */

    /// Hand a request to the built-in IMS engine. Requests reach the engine in the order they are
    /// submitted; the outcome comes on the receiver.
    fn submit(&self, req: EngineRequest) -> oneshot::Receiver<Outcome> {
        let reason = match (&self.engine, &req) {
            (_, EngineRequest::SendSms { text, .. }) if text.len() > MAX_SMS_TEXT_BYTES => "sms_too_long",
            (Some(engine), _) => return engine.submit(req),
            (None, _) => "telephony_backend_unavailable",
        };
        let (reply, done) = oneshot::channel();
        let _ = reply.send(Err(reason.into()));
        done
    }

    /// Wait for the outcome of a submitted request. When it is there the node's state holds
    /// what it speaks of, and the hub and the subscribers have been told: an answer never
    /// names a call that its receiver has not heard of yet.
    async fn outcome(&self, done: oneshot::Receiver<Outcome>, budget: std::time::Duration) -> Outcome {
        let outcome = match tokio::time::timeout(budget, done).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Err("telephony_backend_unavailable".into()),
            Err(_) => Err("timeout".into()),
        };
        self.apply_engine();
        outcome
    }

    /// All of a newer release's package is here: have it take this program's place, tell the
    /// hub, and close the link once the hub has been told. The node ends when the link has.
    async fn apply_upgrade(&self, upgrade: Upgrade) {
        let Upgrade { transfer, version, staged } = upgrade;
        let applied = tokio::task::spawn_blocking(move || staged.commit_program(version))
            .await
            .unwrap_or_else(|e| Err(UpdateFailure::Failed(e.to_string())));
        let st = self.lock();
        let Some(hub) = &st.hub else {
            // The hub will see what became of it when the node is back.
            self.upgraded.store(applied.is_ok(), Ordering::Release);
            return;
        };
        match applied {
            Ok(()) => {
                log::info!("upgraded to {version}; starting again as it");
                self.upgraded.store(true, Ordering::Release);
                hub.send(&AgentToHub::UpgradeApplied { transfer });
                hub.send_urgent(Outbound::Close);
            }
            Err(reason) => {
                log::warn!("upgrade to {version}: {reason:?}");
                hub.send(&AgentToHub::UpgradeFailed { transfer, reason });
            }
        }
    }

    /// Handles application-level control commands received from the hub.
    pub(crate) fn on_hub_command(
        self: &Arc<Self>,
        hub: &Arc<LaneQueue>,
        cmd: HubToAgent,
        commands: &mut tokio::task::JoinSet<()>,
    ) {
        let budget = cmd.command_timeout();
        let (req_id, req) = match cmd {
            HubToAgent::RequestSync {
                last_sms_remote_id,
                last_call_remote_id,
            } => {
                let mut st = self.lock();
                st.hub_ready = false;
                st.backfill = Some(Backfill { sms_after: last_sms_remote_id, calls_after: last_call_remote_id });
                return Self::fill_backlog(&mut st, hub, 8);
            }
            HubToAgent::HistoryUpsertAck => return Self::fill_backlog(&mut self.lock(), hub, 1),
            HubToAgent::SmsDeleted { remote_ids } => {
                if let Err(e) = self.lock().history.delete_sms(&remote_ids) { log::error!("delete SMS: {e}"); }
                return;
            },
            HubToAgent::CallsDeleted { remote_ids } => {
                if let Err(e) = self.lock().history.delete_calls(&remote_ids) { log::error!("delete calls: {e}"); }
                return;
            }
            HubToAgent::ClaimCall { call_id } => return self.audio.taken(&call_id),
            HubToAgent::P2pStart { .. } | HubToAgent::P2pPeerCandidates { .. } | HubToAgent::P2pStop { .. } => return,
            HubToAgent::Upgrade { transfer, manifest } => {
                let mut st = self.lock();
                // One at a time has the place beside the program: the last one goes first.
                st.upgrade = None;
                let begun = match &self.cfg.upgrades {
                    _ if !st.device.active_calls.is_empty() => Err(UpdateFailure::CallInProgress),
                    Some(upgrades) => Upgrade::begin(transfer, &manifest, upgrades),
                    None => Err(UpdateFailure::NotNewer),
                };
                hub.send(&match begun {
                    Ok(upgrade) => {
                        st.upgrade = Some(upgrade);
                        AgentToHub::UpgradeAck { transfer, received: 0 }
                    }
                    Err(reason) => AgentToHub::UpgradeFailed { transfer, reason },
                });
                return;
            }
            HubToAgent::UpgradeChunk { transfer, data } => {
                let mut st = self.lock();
                // Ignore chunks belonging to a cancelled or superseded transfer ID.
                let Some(mut upgrade) = st.upgrade.take_if(|upgrade| upgrade.transfer == transfer) else {
                    return;
                };
                let written = Base64::decode_vec(&data)
                    .map_err(|_| UpdateFailure::Corrupt)
                    .and_then(|bytes| upgrade.staged.write(&bytes));
                match written {
                    Err(reason) => {
                        hub.send(&AgentToHub::UpgradeFailed { transfer, reason });
                    }
                    Ok(()) if !upgrade.staged.is_complete() => {
                        hub.send(&AgentToHub::UpgradeAck { transfer, received: upgrade.staged.written() });
                        st.upgrade = Some(upgrade);
                    }
                    Ok(()) if !st.device.active_calls.is_empty() => {
                        hub.send(&AgentToHub::UpgradeFailed { transfer, reason: UpdateFailure::CallInProgress });
                    }
                    Ok(()) => {
                        let node = Arc::clone(self);
                        tokio::spawn(async move { node.apply_upgrade(upgrade).await });
                    }
                }
                return;
            }
            HubToAgent::Dial {
                req_id,
                slot_selector,
                number,
            } => (req_id, EngineRequest::Dial { slot_selector, number }),
            HubToAgent::Answer { req_id, call_id } => (req_id, EngineRequest::Answer { call_id }),
            HubToAgent::Hangup { req_id, call_id } => (req_id, EngineRequest::Hangup { call_id }),
            HubToAgent::SendDtmf { req_id, call_id, digit } => (req_id, EngineRequest::Dtmf { call_id, digit }),
            HubToAgent::SendSms {
                req_id,
                slot_selector,
                to,
                text,
            } => (req_id, EngineRequest::SendSms { slot_selector, to, text }),
            HubToAgent::Esim { req_id, op } => (req_id, EngineRequest::Esim(op)),
            HubToAgent::SetLineMode { req_id, iccid, mode } => (req_id, EngineRequest::SetLineMode { iccid, mode }),
            HubToAgent::SetFlightMode { req_id, flight_mode } => {
                (req_id, EngineRequest::SetFlightMode { on: flight_mode })
            }
        };
        // Submitted in the order the hub sent them; only the waiting is put aside.
        let done = self.submit(req);
        let (node, hub) = (Arc::clone(self), Arc::clone(hub));
        commands.spawn(async move {
            let (ok, message, preview) = match node.outcome(done, budget).await {
                Ok(EngineOutput::Text(message)) => (true, message, None),
                Ok(EngineOutput::EsimPreview(preview)) => (true, "preview_ready".into(), Some(preview)),
                Err(message) => (false, message, None),
            };
            hub.send(&AgentToHub::CmdResult {
                req_id,
                ok,
                message,
                preview,
            });
        });
    }
}
