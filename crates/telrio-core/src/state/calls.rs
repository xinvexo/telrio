//! Live call presentation, cross-platform audio mode arbitration, PushKit incoming-call
//! admissibility, and causal `(boot_id, state_rev)` Hub snapshot reconciliation.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use telrio_proto::{
    now_unix_sec, ActiveCallInfo, CallDirection, CallPhase, DeviceStatus, IncomingCallPushPayload, LineVoice,
    SampleRate, UpdateStatus, MAX_CALL_PUSH_CLOCK_SKEW_SEC, MAX_CALL_PUSH_TTL_SEC,
};

use super::{ClientState, ConnectionState};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCallView {
    /// Stable client-local identifier preserved across provisional-to-confirmed `call_id` transitions
    /// so per-call UI state (minimized, keypad open) remains attached.
    pub view_id: u64,
    pub device_id: String,
    pub call_id: String,
    pub line_iccid: String,
    pub line_number: String,
    pub line_label: String,
    pub peer_number: String,
    pub direction: CallDirection,
    pub phase: CallPhase,
    /// The rate of the call's sound: 16 kHz is the wideband a page marks as such.
    pub sample_rate: SampleRate,
    /// How the call's voice is coded on its line, once the line has said: what this client
    /// speaks and hears the call in.
    pub voice: Option<LineVoice>,
    pub started_unix_sec: u64,
    pub muted: bool,
    pub speakerphone: bool,
    pub claimed_by_other: Option<String>,
    /// `true` when an `Active` call currently has no connected endpoint holding its audio
    /// (e.g. the previous endpoint disconnected or was superseded).
    pub unclaimed_active: bool,
    /// How the call's voice travels, while this client is the one that carries it.
    pub path: Option<CallPath>,
}

/// How a call's voice travels between this client and the call's node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "via", rename_all = "snake_case")]
pub enum CallPath {
    /// Straight to the node, and how long the round trip there takes.
    Direct { rtt_ms: u32 },
    /// Through the hub.
    Hub,
    /// By no way at present: the link to the hub is down, and the call has no direct path.
    /// The call is kept, and its voice goes on as soon as one of the two is there again.
    Down,
}

/// Desired call state transition retried across transient link drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallAsk {
    /// The user answers the call.
    Answer,
    /// The user hangs it up.
    Hangup,
    /// This client carries the call's voice and the hub has the call as nobody's: the
    /// link was down for longer than the hub keeps a call in its client's name, or the hub
    /// itself started anew. The call is this client's still, and is asked back.
    TakeBack,
}

/// Something asked of a call, which the hub has not answered yet. It is no message of one
/// link: it is asked on the link there is, and again on the next one if that one went down
/// first, for as long as the call is there to be asked of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallIntent {
    pub ask: CallAsk,
    /// The request it is asked as: what its answer is told under.
    pub req_id: u64,
    /// Asked on the link that is up.
    pub sent: bool,
}

type CallKey = (String, String);

/// The rate of a call's sound: its voice's own, and 16 kHz until its line has said.
fn sound_rate(voice: Option<LineVoice>) -> SampleRate {
    voice.map_or(SampleRate::Hz16000, |voice| voice.format.rate())
}

/// Single authoritative UI presentation mode of a live call on THIS client endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallPresentation {
    /// Primary call stage on THIS endpoint (outbound initiated here, unclaimed inbound ringing,
    /// or `Active` call currently owned by this endpoint).
    LocalStage,
    /// Lightweight global top handoff banner (`phase == CallPhase::Active` only):
    /// - `Some(owner_name)`: active on another endpoint (`转接到本机` only, no hangup button)
    /// - `None`: held orphan call after owning endpoint disconnected (`转接到本机` + `挂断`)
    RemoteHandoff { owner_name: Option<String> },
    /// Completely silent on THIS endpoint (e.g. unanswered outbound dialing/ringing initiated on
    /// another endpoint, inbound already claimed elsewhere before `Active`, or `Ended`).
    Hidden,
}

impl ClientCallView {
    pub fn presentation(&self) -> CallPresentation {
        if self.phase == CallPhase::Ended {
            return CallPresentation::Hidden;
        }
        if let Some(other) = &self.claimed_by_other {
            if self.phase == CallPhase::Active {
                CallPresentation::RemoteHandoff {
                    owner_name: Some(other.clone()),
                }
            } else {
                CallPresentation::Hidden
            }
        } else if self.unclaimed_active {
            if self.phase == CallPhase::Active {
                CallPresentation::RemoteHandoff { owner_name: None }
            } else {
                CallPresentation::Hidden
            }
        } else {
            CallPresentation::LocalStage
        }
    }

    pub fn is_local_stage(&self) -> bool {
        matches!(self.presentation(), CallPresentation::LocalStage)
    }

    pub fn is_visible_on_endpoint(&self) -> bool {
        !matches!(self.presentation(), CallPresentation::Hidden)
    }

    /// The round trip of the call's direct path, while its voice goes by one.
    pub fn direct_rtt_ms(&self) -> Option<u32> {
        match self.path {
            Some(CallPath::Direct { rtt_ms }) => Some(rtt_ms),
            _ => None,
        }
    }

    /// Whether this client endpoint owns live microphone & speaker audio for the call.
    pub fn is_local_audio_owner(&self) -> bool {
        self.is_local_stage()
            && !self.call_id.starts_with("pending-dial-")
            && !(self.direction == CallDirection::Inbound && self.phase == CallPhase::Ringing)
    }
}

/// Cross-platform client audio device state shared across macOS, iOS, Windows, Linux, and Android:
/// - `Idle` (`0`): no audio stream open (`0%` CPU, microphone indicator off).
/// - `Ringing` (`1`): output-only stream open (plays `telrio-core`'s synthesized ringtone via
///   `RealtimeAudio::render` / `pull_speaker_pcm`; microphone MUST stay closed).
/// - `VoiceCall` (`2`): full-duplex voice stream open (AEC + mic capture + speaker playback).
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioMode {
    #[default]
    Idle = 0,
    Ringing = 1,
    VoiceCall = 2,
}

pub(crate) fn compute_audio_mode(
    connection: &ConnectionState,
    active_call: Option<&ClientCallView>,
    live_calls: &[ClientCallView],
) -> AudioMode {
    if active_call.is_some_and(ClientCallView::is_local_audio_owner) {
        AudioMode::VoiceCall
    } else if matches!(connection, ConnectionState::Connected { .. })
        && !live_calls.iter().any(ClientCallView::is_local_audio_owner)
        && live_calls.iter().any(|c| {
            c.is_local_stage()
                && c.direction == CallDirection::Inbound
                && c.phase == CallPhase::Ringing
        })
    {
        AudioMode::Ringing
    } else {
        AudioMode::Idle
    }
}

/// Client-side notifications and audio changes produced by reconciling a hub call snapshot.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconciledCalls {
    pub ended: Vec<(String, String)>,
    pub claimed: Vec<(String, String, String)>,
    /// Something is newly asked of a call (`CallIntent`), and waits to be sent.
    pub asked: bool,
}

impl ClientState {
    #[inline]
    pub fn audio_mode(&self) -> AudioMode {
        compute_audio_mode(&self.connection, self.active_call.as_ref(), &self.live_calls)
    }

    pub fn recompute_active_call(&mut self) -> bool {
        let prev_focus = self.focused_call_key.clone();
        let prev_active = self.active_call.clone();

        let has_local_stage = self.live_calls.iter().any(|c| c.is_local_stage());

        let mut next_focus = None;
        let mut next_active = None;
        if let Some((ref fd, ref fc)) = self.focused_call_key {
            if let Some(found) = self.live_calls.iter().find(|c| {
                &c.device_id == fd
                    && &c.call_id == fc
                    && c.is_visible_on_endpoint()
                    && (!has_local_stage || c.is_local_stage())
            }) {
                next_focus = Some((fd.clone(), fc.clone()));
                next_active = Some(found.clone());
            }
        }
        if next_active.is_none() {
            let next = self
                .live_calls
                .iter()
                .find(|c| c.is_local_stage() && c.phase == CallPhase::Active)
                .or_else(|| self.live_calls.iter().find(|c| c.is_local_stage()))
                .or_else(|| self.live_calls.iter().find(|c| c.is_visible_on_endpoint()))
                .cloned();
            next_focus = next
                .as_ref()
                .map(|c| (c.device_id.clone(), c.call_id.clone()));
            next_active = next;
        }

        self.focused_call_key = next_focus;
        self.active_call = next_active;
        let changed = self.focused_call_key != prev_focus || self.active_call != prev_active;
        if changed {
            self.mark_live_calls_changed();
        }
        changed
    }

    fn mark_live_calls_changed(&mut self) {
        self.live_calls_dirty = true;
        for sub in self.subscribers.values_mut() {
            sub.live_calls = true;
        }
    }

    pub fn focus_call(&mut self, device_id: &str, call_id: &str) -> bool {
        if self
            .live_calls
            .iter()
            .any(|c| c.device_id == device_id && c.call_id == call_id)
        {
            self.focused_call_key = Some((device_id.to_string(), call_id.to_string()));
            return self.recompute_active_call();
        }
        false
    }

    pub(crate) fn take_view_id(&mut self) -> u64 {
        let id = self.next_view_id;
        self.next_view_id += 1;
        id
    }

    pub fn push_optimistic_dial(&mut self, view: ClientCallView) {
        let key = (view.device_id.clone(), view.call_id.clone());
        self.live_calls.retain(|c| {
            !(c.device_id == view.device_id && c.call_id.starts_with("pending-dial-"))
        });
        self.live_calls.push(view);
        self.focused_call_key = Some(key);
        self.recompute_active_call();
        self.mark_live_calls_changed();
    }

    pub fn mark_call_hung_up(&mut self, device_id: &str, call_id: &str) {
        self.remove_live_call(device_id, call_id);
    }

    pub fn remove_live_call(&mut self, device_id: &str, call_id: &str) -> bool {
        let key = (device_id.to_string(), call_id.to_string());
        self.pending_push_origins.remove(&key);
        self.orphaned_local_calls.remove(&key);
        if !call_id.is_empty() && !call_id.starts_with("pending-dial-") {
            self.hung_up_tombstones.insert(key, now_unix_sec());
        }
        let before = self.live_calls.len();
        self.live_calls
            .retain(|c| !(c.device_id == device_id && c.call_id == call_id));
        if self.live_calls.len() != before {
            self.recompute_active_call();
            self.mark_live_calls_changed();
            true
        } else {
            false
        }
    }

    pub fn take_reconciled_call_changes(&mut self) -> ReconciledCalls {
        std::mem::take(&mut self.reconciled_calls)
    }

    pub fn replace_all_devices(&mut self, devices: Vec<DeviceStatus>) {
        self.devices.clear();
        self.devices_dirty = true;
        for sub in self.subscribers.values_mut() {
            sub.devices_replace_all = true;
            sub.dirty_device_ids.clear();
        }
        let before_live = self.live_calls.clone();
        let present_ids: HashSet<&str> = devices.iter().map(|d| d.device_id.as_str()).collect();
        let now = now_unix_sec();
        self.live_calls.retain(|c| {
            if present_ids.contains(c.device_id.as_str()) {
                return true;
            }
            let key = (c.device_id.clone(), c.call_id.clone());
            self.pending_push_origins.remove(&key);
            if !c.call_id.starts_with("pending-dial-") {
                self.hung_up_tombstones.insert(key.clone(), now);
                self.reconciled_calls.ended.push(key);
            }
            false
        });
        for d in devices {
            self.merge_device(d);
        }
        for orphan in self.orphaned_local_calls.drain() {
            self.hung_up_tombstones.insert(orphan.clone(), now);
            self.reconciled_calls.ended.push(orphan);
        }
        // Selection, pending installs and history labels depend on the whole inventory.
        self.reconcile_inventory();
        self.refresh_record_labels();
        self.recompute_active_call();
        if self.live_calls != before_live {
            self.mark_live_calls_changed();
        }
    }

    /// The link to the hub is gone, and what the hub said of the nodes with it. The calls
    /// are another matter while the link is only being brought up again (`Reconnecting`): the
    /// call this client carries the voice of is still there for all anyone knows (its node
    /// goes on with it, and the hub keeps it in this client's name for a while), and so is
    /// one the user has just answered. They stay as they are, with those a push announced,
    /// until the next link says what became of them.
    pub fn on_hub_disconnected(&mut self) -> bool {
        self.last_dial = None;
        self.cancelled_dials.clear();
        let mut dev_changed = false;
        // Clear transient node/call fields on disconnect.
        let nothing = UpdateStatus::default();
        for d in &mut self.devices {
            if d.online
                || !d.active_calls.is_empty()
                || d.update != nothing
                || d.esim_install.is_some()
            {
                d.mark_offline();
                d.update = UpdateStatus::default();
                dev_changed = true;
                let dev_id = d.device_id.clone();
                for sub in self.subscribers.values_mut() {
                    if !sub.devices_replace_all {
                        sub.dirty_device_ids.insert(dev_id.clone());
                    }
                }
            }
        }
        if dev_changed {
            self.devices_dirty = true;
        }

        let before_live = self.live_calls.clone();
        let before_active = self.active_call.clone();
        if self.is_session_active_for_push() {
            let reconnecting = matches!(self.connection, ConnectionState::Reconnecting { .. });
            for intent in self.call_intents.values_mut() {
                intent.sent = false;
            }
            let (kept, gone): (Vec<_>, Vec<_>) = std::mem::take(&mut self.live_calls).into_iter().partition(|c| {
                let key = (c.device_id.clone(), c.call_id.clone());
                let answering = || self.call_intents.get(&key).is_some_and(|intent| intent.ask == CallAsk::Answer);
                self.pending_push_origins.contains_key(&key) || reconnecting && (c.is_local_audio_owner() || answering())
            });
            for c in gone {
                if c.is_local_stage() && !c.call_id.starts_with("pending-dial-") {
                    self.orphaned_local_calls.insert((c.device_id, c.call_id));
                }
            }
            self.live_calls = kept;
            self.recompute_active_call();
        } else {
            self.pending_push_origins.clear();
            self.orphaned_local_calls.clear();
            self.call_intents.clear();
            self.reconciled_calls = ReconciledCalls::default();
            self.live_calls.clear();
            self.focused_call_key = None;
            self.active_call = None;
        }
        let calls_changed = self.live_calls != before_live || self.active_call != before_active;
        if calls_changed {
            self.mark_live_calls_changed();
        }
        let card_op_cleared = self.pending_card_op.take().is_some();
        if card_op_cleared {
            self.mark_pending_ops_changed();
        }
        let flow_cleared = !matches!(self.connection, ConnectionState::Reconnecting { .. })
            && self.clear_esim_add();
        dev_changed || calls_changed || card_op_cleared || flow_cleared
    }

    /// Upserts one device snapshot and marks ONLY the domains (`devices`, `live_calls`, `prefs`)
    /// that actually changed. Returns `true` if any domain mutated.
    pub fn upsert_device(&mut self, dev: DeviceStatus) -> bool {
        let labels_changed = self.devices.iter().find(|d| d.device_id == dev.device_id)
            .is_none_or(|prev| {
                prev.online != dev.online || prev.card_slot != dev.card_slot || prev.lines != dev.lines
            });
        let changed = self.merge_device(dev);
        if changed && labels_changed {
            self.refresh_record_labels();
        }
        self.reconcile_inventory() || changed
    }

    fn reconcile_inventory(&mut self) -> bool {
        let pruned = self.prune_esim_add_for_devices();
        self.ensure_default_selection() || pruned
    }

    fn merge_device(&mut self, mut dev: DeviceStatus) -> bool {
        dev.normalize_cards();
        let dev_id = dev.device_id.clone();
        let now = now_unix_sec();
        self.hung_up_tombstones
            .retain(|_, ts| now.saturating_sub(*ts) < MAX_CALL_PUSH_TTL_SEC);

        let before_live = self.live_calls.clone();
        let before_active = self.active_call.clone();

        let valid_calls: Vec<&ActiveCallInfo> = dev
            .active_calls
            .iter()
            .filter(|c| {
                c.phase != CallPhase::Ended
                    && !self
                        .hung_up_tombstones
                        .contains_key(&(dev_id.clone(), c.call_id.clone()))
            })
            .collect();

        // The call this client dialled, once the hub has put this client's name to it. The
        // dial that was on show until then is that call: the call takes the dial's name, and
        // the stage if the dial had it.
        let dialled_here = valid_calls
            .iter()
            .find(|call| {
                call.direction == CallDirection::Outbound
                    && call.claimed_by_client_id.as_ref() == Some(&self.prefs.client_id)
            })
            .map(|call| call.call_id.clone());

        let mut ended_now = Vec::new();
        let mut confirmed_now = Vec::new();
        let mut dial_view_id = None;
        self.live_calls.retain(|existing| {
            if existing.device_id != dev_id {
                return true;
            }
            if existing.call_id.starts_with("pending-dial-") {
                let Some(call_id) = &dialled_here else {
                    return dev.online;
                };
                dial_view_id = Some(existing.view_id);
                if self.focused_call_key == Some((dev_id.clone(), existing.call_id.clone())) {
                    self.focused_call_key = Some((dev_id.clone(), call_id.clone()));
                }
                return false;
            }
            let key = (dev_id.clone(), existing.call_id.clone());
            if valid_calls.iter().any(|vc| vc.call_id == existing.call_id) {
                confirmed_now.push(key);
                return true;
            }
            if let Some(&(origin_boot, origin_rev)) = self.pending_push_origins.get(&key) {
                if dev.online
                    && origin_boot != 0
                    && dev.boot_id == origin_boot
                    && origin_rev != 0
                    && dev.state_rev < origin_rev
                {
                    return true;
                }
            }
            ended_now.push(key);
            false
        });
        for key in confirmed_now {
            self.pending_push_origins.remove(&key);
        }
        for key in ended_now {
            self.pending_push_origins.remove(&key);
            self.orphaned_local_calls.remove(&key);
            self.hung_up_tombstones.insert(key.clone(), now);
            self.reconciled_calls.ended.push(key);
        }

        for call in valid_calls {
            let dialled_as = dial_view_id.filter(|_| dialled_here.as_ref() == Some(&call.call_id));
            self.upsert_call_entry(&dev_id, call, dialled_as);
        }
        self.recompute_active_call();
        let calls_changed = self.live_calls != before_live || self.active_call != before_active;
        if calls_changed {
            self.mark_live_calls_changed();
        }

        let mut evicted_ids = Vec::new();
        for other in &mut self.devices {
            if other.evict_card_claimed_by(&dev) {
                evicted_ids.push(other.device_id.clone());
            }
        }

        let mut dev_changed = !evicted_ids.is_empty();
        if let Some(existing) = self.devices.iter_mut().find(|d| d.device_id == dev_id) {
            if *existing != dev {
                *existing = dev;
                dev_changed = true;
            }
        } else {
            self.devices.push(dev);
            self.devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            dev_changed = true;
        }
        if dev_changed {
            self.devices_dirty = true;
            for sub in self.subscribers.values_mut() {
                if !sub.devices_replace_all {
                    sub.dirty_device_ids.insert(dev_id.clone());
                    for eid in &evicted_ids {
                        sub.dirty_device_ids.insert(eid.clone());
                    }
                }
            }
        }
        dev_changed || calls_changed
    }

    pub fn notify_live_calls_mutated(&mut self) {
        self.recompute_active_call();
        self.mark_live_calls_changed();
    }

    #[inline]
    pub fn is_session_active_for_push(&self) -> bool {
        self.connection.is_session_active()
            || (self.prefs.auto_connect && !self.prefs.token.is_empty())
    }

    /// Admit a fresh incoming-call push directly into `live_calls` (single call state machine).
    /// Returns `Some(remaining_ttl_sec)` if admitted, or `None` if stale/logged-out/already ended.
    pub fn admit_incoming_call_push(
        &mut self,
        payload: &IncomingCallPushPayload,
        now_sec: u64,
    ) -> Option<u64> {
        if !self.is_session_active_for_push()
            || !payload.is_fresh_at(now_sec, MAX_CALL_PUSH_CLOCK_SKEW_SEC)
        {
            return None;
        }
        self.hung_up_tombstones
            .retain(|_, ts| now_sec.saturating_sub(*ts) < MAX_CALL_PUSH_TTL_SEC);
        let key = (payload.device_id.clone(), payload.call_id.clone());
        if self.hung_up_tombstones.contains_key(&key) {
            return None;
        }
        let rem = payload
            .expires_unix_sec
            .saturating_sub(now_sec)
            .clamp(1, MAX_CALL_PUSH_TTL_SEC);

        if let Some(live) = self
            .live_calls
            .iter()
            .find(|c| c.device_id == payload.device_id && c.call_id == payload.call_id)
        {
            if live.claimed_by_other.is_some()
                || live.phase != CallPhase::Ringing
                || live.direction != CallDirection::Inbound
            {
                return None;
            }
            return Some(rem);
        }

        if matches!(self.connection, ConnectionState::Connected { .. }) {
            if let Some(dev) = self.devices.iter().find(|d| d.device_id == payload.device_id) {
                let same_boot_at_or_past = payload.device_boot_id != 0
                    && dev.boot_id == payload.device_boot_id
                    && payload.device_state_rev != 0
                    && dev.state_rev >= payload.device_state_rev;
                let hub_snapshot_newer =
                    payload.pushed_unix_sec != 0 && dev.last_seen_unix_sec > payload.pushed_unix_sec;
                if same_boot_at_or_past || hub_snapshot_newer {
                    return None;
                }
            }
        }

        self.pending_push_origins
            .insert(key, (payload.device_boot_id, payload.device_state_rev));
        let view_id = self.take_view_id();
        self.live_calls.push(ClientCallView {
            view_id,
            device_id: payload.device_id.clone(),
            call_id: payload.call_id.clone(),
            line_iccid: String::new(),
            line_number: payload.line_number.clone(),
            line_label: telrio_proto::format_record_card(
                self.devices.iter().find(|d| d.device_id == payload.device_id),
                "",
                &payload.line_number,
                &payload.line_label,
            ),
            peer_number: payload.peer_number.clone(),
            direction: CallDirection::Inbound,
            phase: CallPhase::Ringing,
            sample_rate: sound_rate(payload.voice),
            voice: payload.voice,
            started_unix_sec: now_sec,
            muted: false,
            speakerphone: false,
            claimed_by_other: None,
            unclaimed_active: false,
            path: None,
        });
        self.recompute_active_call();
        self.mark_live_calls_changed();
        Some(rem)
    }

    pub fn expire_unconfirmed_push_call(&mut self, device_id: &str, call_id: &str) -> bool {
        let key = (device_id.to_string(), call_id.to_string());
        if self.pending_push_origins.remove(&key).is_none() {
            return false;
        }
        self.remove_live_call(device_id, call_id)
    }

    /// `dialled_as` is the name of the dial this call was on show as, when it is that dial.
    fn upsert_call_entry(&mut self, device_id: &str, call: &ActiveCallInfo, dialled_as: Option<u64>) {
        let existing_idx = self
            .live_calls
            .iter()
            .position(|c| c.device_id == device_id && c.call_id == call.call_id);

        let key = (device_id.to_string(), call.call_id.clone());
        let prev_match = existing_idx.map(|i| &self.live_calls[i]);
        let was_local_before = prev_match.is_some_and(|p| p.is_local_stage())
            || self.orphaned_local_calls.remove(&key);
        let claimed_by_other = call.claimed_by_client_id.as_ref().filter(|cid| *cid != &self.prefs.client_id).map(|cid| {
            call.claimed_by_name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| cid.clone())
        });
        // A call that is on, or was dialled, and that no client has. When it is the call
        // this client carries the voice of, the hub has let it go behind this client's
        // back: it stays this client's, and is asked back (`CallAsk::TakeBack`).
        let nobodys = call.claimed_by_client_id.is_none()
            && (call.direction == CallDirection::Outbound || call.phase == CallPhase::Active);
        let take_back = nobodys && prev_match.is_some_and(|p| p.is_local_audio_owner());
        if take_back && !self.call_intents.contains_key(&key) {
            let req_id = self.req_ids.fetch_add(1, Ordering::Relaxed);
            self.call_intents.insert(key, CallIntent { ask: CallAsk::TakeBack, req_id, sent: false });
            self.reconciled_calls.asked = true;
        }
        let unclaimed_active = nobodys && !take_back;
        let (prev_muted, prev_spk) = prev_match
            .map(|c| (c.muted, c.speakerphone))
            .unwrap_or((false, false));
        let prev_path = prev_match.and_then(|c| c.path);
        let now = now_unix_sec();
        let started_unix_sec = match prev_match {
            Some(c)
                if c.call_id == call.call_id
                    && c.phase == CallPhase::Active
                    && call.phase == CallPhase::Active =>
            {
                c.started_unix_sec
            }
            _ => {
                if call.started_unix_sec >= 1_700_000_000
                    && call.started_unix_sec <= now
                    && now.saturating_sub(call.started_unix_sec) <= 86_400
                {
                    call.started_unix_sec
                } else {
                    now
                }
            }
        };

        let view_id = match dialled_as.or(prev_match.map(|c| c.view_id)) {
            Some(id) => id,
            None => self.take_view_id(),
        };

        let updated = ClientCallView {
            view_id,
            device_id: device_id.to_string(),
            call_id: call.call_id.clone(),
            line_iccid: call.line_iccid.clone(),
            line_number: call.line_number.clone(),
            line_label: telrio_proto::format_record_card(
                telrio_proto::find_card_device(&self.devices, device_id, &call.line_iccid),
                &call.line_iccid,
                &call.line_number,
                &call.line_label,
            ),
            peer_number: call.peer_number.clone(),
            direction: call.direction,
            phase: call.phase,
            sample_rate: sound_rate(call.voice),
            voice: call.voice,
            started_unix_sec,
            muted: prev_muted,
            speakerphone: prev_spk,
            claimed_by_other,
            unclaimed_active,
            path: prev_path,
        };

        if was_local_before {
            if let Some(ref by) = updated.claimed_by_other {
                self.reconciled_calls.claimed.push((
                    device_id.to_string(),
                    call.call_id.clone(),
                    by.clone(),
                ));
            }
        }
        if let Some(idx) = existing_idx {
            self.live_calls[idx] = updated;
        } else {
            self.live_calls.push(updated);
        }
    }

    /// Says of each call how its voice travels, while this client carries it: by the direct
    /// path `direct` gives the round trip of, through the hub while the link to it is up, and
    /// by no way when there is neither. Returns whether that changed anything on show.
    pub(crate) fn set_call_paths(&mut self, direct: impl Fn(&ClientCallView) -> Option<u32>) -> bool {
        let linked = matches!(self.connection, ConnectionState::Connected { .. });
        let mut changed = false;
        for call in &mut self.live_calls {
            let path = call.is_local_audio_owner().then(|| match direct(call) {
                Some(rtt_ms) => CallPath::Direct { rtt_ms },
                None if linked => CallPath::Hub,
                None => CallPath::Down,
            });
            changed |= std::mem::replace(&mut call.path, path) != path;
        }
        if changed {
            self.recompute_active_call();
            self.mark_live_calls_changed();
        }
        let voiceless = self.live_calls.iter().any(|call| call.path == Some(CallPath::Down));
        match self.voiceless_since {
            None if voiceless => self.voiceless_since = Some(Instant::now()),
            Some(_) if !voiceless => self.voiceless_since = None,
            _ => {}
        }
        changed
    }

    /// Since when a call this client carries has had no way for its voice, if one has none.
    pub(crate) fn voiceless_since(&self) -> Option<Instant> {
        self.voiceless_since
    }

    /// The calls that have no way for their voice are let go, after too long without one.
    /// Not as calls that ended, which nobody knows them to have: one that is still there
    /// when the link is back is on show then as the hub has it. What was asked of them,
    /// other than to hang them up, is over with them.
    pub(crate) fn give_up_voiceless_calls(&mut self) -> Vec<CallKey> {
        let voiceless = |call: &ClientCallView| call.path == Some(CallPath::Down);
        let gone: Vec<CallKey> = self
            .live_calls
            .iter()
            .filter(|call| voiceless(call))
            .map(|call| (call.device_id.clone(), call.call_id.clone()))
            .collect();
        if !gone.is_empty() {
            self.live_calls.retain(|call| !voiceless(call));
            self.call_intents.retain(|key, intent| intent.ask == CallAsk::Hangup || !gone.contains(key));
            self.voiceless_since = None;
            self.recompute_active_call();
            self.mark_live_calls_changed();
        }
        gone
    }

    /// The user asks `ask` of a call, as the request `req_id`. What was asked of the call
    /// before and not answered is over: its request is returned, to be forgotten.
    pub(crate) fn ask_of_call(&mut self, device_id: &str, call_id: &str, ask: CallAsk, req_id: u64) -> Option<u64> {
        let intent = CallIntent { ask, req_id, sent: false };
        let before = self.call_intents.insert((device_id.to_owned(), call_id.to_owned()), intent);
        before.map(|intent| intent.req_id)
    }

    /// The request `req_id` has its answer: what it asked of a call, if it did, is asked no
    /// more. A call that was asked back and is not given back is on show as the hub has
    /// it, a call nobody has. Returns whether that changed anything on show.
    pub(crate) fn call_intent_answered(&mut self, req_id: u64, ok: bool) -> bool {
        let Some(key) = self.call_intents.iter().find_map(|(key, intent)| (intent.req_id == req_id).then(|| key.clone())) else {
            return false;
        };
        let asked = self.call_intents.remove(&key).map(|intent| intent.ask);
        if !ok && asked == Some(CallAsk::TakeBack) {
            if let Some(call) = self.live_calls.iter_mut().find(|call| call.device_id == key.0 && call.call_id == key.1) {
                call.unclaimed_active = true;
                self.notify_live_calls_mutated();
                return true;
            }
        }
        false
    }

    pub(crate) fn is_call_intent(&self, req_id: u64) -> bool {
        self.call_intents.values().any(|intent| intent.req_id == req_id)
    }

    /// Everything asked of calls and not answered, given up: the requests, for their answer.
    pub(crate) fn drop_call_intents(&mut self) -> Vec<u64> {
        self.call_intents.drain().map(|(_, intent)| intent.req_id).collect()
    }

    /// Marks all unsent call intents as sent on the current link and returns them in order.
    pub(crate) fn take_unsent_call_intents(&mut self) -> Vec<(CallKey, CallIntent)> {
        let mut unsent = Vec::new();
        for (key, intent) in &mut self.call_intents {
            if !std::mem::replace(&mut intent.sent, true) {
                unsent.push((key.clone(), *intent));
            }
        }
        unsent.sort_by_key(|(_, intent)| intent.req_id);
        unsent
    }

    /// A new link is up, and the hub has said where the calls stand. What was asked of a
    /// call on a link before has no answer coming: the hub's word on the call is the answer
    /// where it settles the matter (a call to hang up is gone, a call to answer is this
    /// client's or rings for it no longer), and where it does not, the call is asked again.
    /// Returns what is settled: the request, whether it came about, and the word for it.
    pub(crate) fn settle_call_intents(&mut self) -> Vec<(u64, bool, &'static str)> {
        let (devices, me) = (&self.devices, &self.prefs.client_id);
        let mut settled = Vec::new();
        self.call_intents.retain(|(device_id, call_id), intent| {
            let call = devices
                .iter()
                .find(|device| device.online && &device.device_id == device_id)
                .and_then(|device| device.active_calls.iter().find(|call| &call.call_id == call_id))
                .filter(|call| call.phase != CallPhase::Ended);
            let owner = call.and_then(|call| call.claimed_by_client_id.as_ref());
            let rings_in = call.is_some_and(|call| call.direction == CallDirection::Inbound && call.phase == CallPhase::Ringing);
            let verdict = match (intent.ask, call) {
                (_, None) => Some((intent.ask != CallAsk::Answer, "call_ended")),
                // Another endpoint already claimed the call while this client was offline or releasing it.
                (CallAsk::Hangup | CallAsk::TakeBack, Some(_)) if owner.is_some_and(|owner| owner != me) => {
                    Some((true, "call_already_claimed"))
                }
                (CallAsk::Hangup, Some(_)) => None,
                (CallAsk::TakeBack, Some(_)) if owner.is_none() => None,
                (CallAsk::TakeBack, Some(_)) => Some((true, "call_taken_over")),
                (CallAsk::Answer, Some(_)) if owner == Some(me) => Some((true, "call_answered")),
                (CallAsk::Answer, Some(_)) if owner.is_none() && rings_in => None,
                (CallAsk::Answer, Some(_)) if owner.is_some() => Some((false, "call_already_claimed")),
                (CallAsk::Answer, Some(_)) => Some((false, "call_ended")),
            };
            if let Some((ok, word)) = verdict {
                settled.push((intent.req_id, ok, word));
            }
            verdict.is_none()
        });
        settled
    }

    pub fn ensure_default_selection(&mut self) -> bool {
        let prev_dev = self.prefs.selected_device_id.clone();
        let prev_line = self.prefs.selected_line_iccid.clone();

        // Follow the selected card across gateways ("员工A调到了B部门"): if `selected_line_iccid`
        // is now registered on an online gateway, update `selected_device_id` to follow it.
        if !self.prefs.selected_line_iccid.is_empty() {
            if let Some(owner) = self.devices.iter().filter(|d| d.online).find(|d| {
                d.lines
                    .iter()
                    .any(|l| l.registered && l.iccid == self.prefs.selected_line_iccid)
            }) {
                self.prefs.selected_device_id = owner.device_id.clone();
            }
        }

        if self.prefs.selected_device_id.is_empty()
            || !self
                .devices
                .iter()
                .any(|d| d.device_id == self.prefs.selected_device_id)
        {
            if let Some(d) = self.devices.iter().find(|d| d.online).or(self.devices.first()) {
                self.prefs.selected_device_id = d.device_id.clone();
            }
        }
        if self.prefs.selected_line_iccid.is_empty()
            || !self
                .devices
                .iter()
                .any(|d| d.lines.iter().any(|l| l.iccid == self.prefs.selected_line_iccid))
        {
            if let Some(line) = self
                .devices
                .iter()
                .filter(|d| d.online)
                .flat_map(|d| &d.lines)
                .find(|l| l.registered)
                .or_else(|| self.devices.iter().flat_map(|d| &d.lines).next())
            {
                self.prefs.selected_line_iccid = line.iccid.clone();
            }
        }

        let changed = self.prefs.selected_device_id != prev_dev
            || self.prefs.selected_line_iccid != prev_line;
        if changed {
            for sub in self.subscribers.values_mut() {
                sub.prefs = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::{CardSlot, ClientPlatform, DEFAULT_CALL_PUSH_TTL_SEC};

    fn mk_call(call_id: &str) -> ActiveCallInfo {
        ActiveCallInfo {
            call_id: call_id.into(),
            slot_index: 0,
            line_iccid: "898603".into(),
            line_number: "+8613800138001".into(),
            line_label: "中国电信".into(),
            peer_number: "10000".into(),
            direction: CallDirection::Inbound,
            phase: CallPhase::Ringing,
            voice: Some(LineVoice::new(telrio_proto::VoiceFormat::AmrWbOctetAligned, 0)),
            started_unix_sec: 1_796_950_000,
            claimed_by_client_id: None,
            claimed_by_name: None,
        }
    }

    fn mk_dev(boot_id: u64, state_rev: u64, last_seen: u64, calls: Vec<ActiveCallInfo>) -> DeviceStatus {
        DeviceStatus {
            device_id: "node-ct".into(),
            device_name: "Qualcomm UFI003_CT".into(),
            device_model: "Qualcomm UFI003_CT".into(),
            online: true,
            last_seen_unix_sec: last_seen,
            flight_mode: false,
            cellular_service: true,
            cellular_roaming: false,
            has_cellular: true,
            card_slot: CardSlot::Physical {
                iccid: "898603".into(),
            },
            battery: None,
            lines: Vec::new(),
            active_calls: calls,
            home_iccid: "898603".into(),
            boot_id,
            state_rev,
            version: telrio_proto::SemVer::new(0, 1, 2),
            target: "node-linux-arm".into(),
            update: Default::default(),
            esim_install: None,
        }
    }

    #[test]
    fn what_the_hub_said_of_a_node_goes_with_the_link_to_the_hub() {
        use telrio_proto::release::{Release, SemVer, UpdateStage};

        let mut st = ClientState::load(None, ClientPlatform::Macos);
        let mut dev = mk_dev(1, 1, 100, Vec::new());
        dev.update = UpdateStatus {
            newer: Some(Release {
                version: SemVer::new(9, 0, 0),
                notes: String::new(),
            }),
            stage: UpdateStage::Downloading { received: 1, size: 2 },
        };
        st.upsert_device(dev);
        assert!(st.on_hub_disconnected());
        assert!(!st.devices[0].online);
        assert_eq!(st.devices[0].update, UpdateStatus::default());
        // The version it ran is still what is known of it.
        assert_eq!(st.devices[0].version, SemVer::new(0, 1, 2));
    }

    #[test]
    fn incoming_call_push_admissibility_and_causal_hub_reconciliation_lifecycle() {
        let mut st = ClientState::load(None, ClientPlatform::Ios);

        let fresh_push = IncomingCallPushPayload::new(
            "node-ct",
            0xB007,
            10,
            &mk_call("call-1"),
            1_796_950_000,
            DEFAULT_CALL_PUSH_TTL_SEC,
        );

        // 1. Logged-out / unconfigured session rejects even a fresh push:
        assert_eq!(st.admit_incoming_call_push(&fresh_push, 1_796_950_001), None);

        // Enable auto_connect + token (simulating logged-in mobile session waking from background):
        st.prefs.auto_connect = true;
        st.prefs.token = "tok".into();
        st.prefs.client_id = "iphone-1".into();
        st.set_connection(ConnectionState::Connecting);

        // 2. Expired push replayed by iOS `apsd` hours after app force-quit / long offline is rejected:
        assert_eq!(
            st.admit_incoming_call_push(&fresh_push, 1_796_950_000 + DEFAULT_CALL_PUSH_TTL_SEC),
            None
        );
        assert_eq!(st.admit_incoming_call_push(&fresh_push, 1_796_990_000), None);

        // 3. Connected Hub whose authoritative `(boot_id, state_rev >= 10)` already has no `call-1`
        //    synchronously rejects a delayed-but-within-TTL apsd flush right after reconnecting:
        st.set_connection(ConnectionState::Connected { demo_mode: false });
        st.replace_all_devices(vec![mk_dev(0xB007, 11, 1_796_950_002, Vec::new())]);
        assert_eq!(
            st.admit_incoming_call_push(&fresh_push, 1_796_950_003),
            None,
            "push whose call already ended on Hub (state_rev 11 >= 10) must be rejected immediately"
        );

        // 4. Background cold wake: client still holds pre-suspend snapshot `state_rev = 9 < 10`,
        //    so push `call-2` (born at `state_rev = 10`) IS admitted, then caller hangs up before
        //    reconnect (`AuthOk` arrives at `state_rev = 11` with empty calls) -> immediately reaped!
        st.replace_all_devices(vec![mk_dev(0xB007, 9, 1_796_949_990, Vec::new())]);
        let push_c2 = IncomingCallPushPayload::new(
            "node-ct",
            0xB007,
            10,
            &mk_call("call-2"),
            1_796_950_010,
            DEFAULT_CALL_PUSH_TTL_SEC,
        );
        assert_eq!(st.admit_incoming_call_push(&push_c2, 1_796_950_011), Some(34));
        assert_eq!(st.live_calls.len(), 1);
        st.live_calls[0].phase = CallPhase::Active;
        assert_eq!(
            st.admit_incoming_call_push(&push_c2, 1_796_950_012),
            None,
            "already-answered Active call must never re-admit an incoming ringing push"
        );
        st.live_calls[0].phase = CallPhase::Ringing;
        st.upsert_device(mk_dev(0xB007, 9, 1_796_949_990, Vec::new()));
        assert_eq!(st.live_calls.len(), 1);
        assert_eq!(st.take_reconciled_call_changes(), ReconciledCalls::default());
        st.replace_all_devices(vec![mk_dev(0xB007, 11, 1_796_950_012, Vec::new())]);
        assert!(st.live_calls.is_empty());
        assert_eq!(
            st.take_reconciled_call_changes(),
            ReconciledCalls {
                ended: vec![("node-ct".into(), "call-2".into())],
                ..ReconciledCalls::default()
            }
        );

        // 5. Push wakes iPhone while Mac answers `call-3` -> reconciles into `reconciled_claimed`:
        st.set_connection(ConnectionState::Reconnecting {
            attempt: 1,
            last_error: "hub_silent".into(),
        });
        st.on_hub_disconnected();
        let push_c3 = IncomingCallPushPayload::new(
            "node-ct",
            0xB007,
            15,
            &mk_call("call-3"),
            1_796_950_020,
            DEFAULT_CALL_PUSH_TTL_SEC,
        );
        assert_eq!(st.admit_incoming_call_push(&push_c3, 1_796_950_021), Some(34));
        st.on_hub_disconnected();
        assert_eq!(st.live_calls.len(), 1);

        let mut claimed_on_mac = mk_call("call-3");
        claimed_on_mac.phase = CallPhase::Active;
        claimed_on_mac.claimed_by_client_id = Some("mac-1".into());
        claimed_on_mac.claimed_by_name = Some("Mac".into());
        st.set_connection(ConnectionState::Connected { demo_mode: false });
        st.replace_all_devices(vec![mk_dev(0xB007, 16, 1_796_950_022, vec![claimed_on_mac])]);
        assert_eq!(
            st.take_reconciled_call_changes(),
            ReconciledCalls {
                claimed: vec![("node-ct".into(), "call-3".into(), "Mac".into())],
                ..ReconciledCalls::default()
            }
        );

        // 6. Unconfirmed push expires cleanly via `expire_unconfirmed_push_call`, whereas a
        //    Hub-confirmed call ignores the ring expiry timer:
        st.set_connection(ConnectionState::Reconnecting {
            attempt: 2,
            last_error: "connect_timeout".into(),
        });
        st.on_hub_disconnected();
        let push_c4 = IncomingCallPushPayload::new(
            "node-ct",
            0xB007,
            20,
            &mk_call("call-4"),
            1_796_950_100,
            10,
        );
        assert_eq!(st.admit_incoming_call_push(&push_c4, 1_796_950_102), Some(8));
        assert!(st.expire_unconfirmed_push_call("node-ct", "call-4"));
        assert!(st.live_calls.is_empty());

        let push_c5 = IncomingCallPushPayload::new(
            "node-ct",
            0xB007,
            25,
            &mk_call("call-5"),
            1_796_950_200,
            10,
        );
        assert_eq!(st.admit_incoming_call_push(&push_c5, 1_796_950_201), Some(9));
        let mut active_mine = mk_call("call-5");
        active_mine.phase = CallPhase::Active;
        active_mine.claimed_by_client_id = Some("iphone-1".into());
        active_mine.claimed_by_name = Some("iPhone".into());
        st.set_connection(ConnectionState::Connected { demo_mode: false });
        st.replace_all_devices(vec![mk_dev(0xB007, 26, 1_796_950_202, vec![active_mine])]);
        assert!(!st.expire_unconfirmed_push_call("node-ct", "call-5"));
        assert_eq!(st.live_calls.len(), 1);
    }

    /// A client that is signed in, and what its hub says of a node with the calls `calls`.
    fn signed_in() -> ClientState {
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        st.prefs.client_id = "iphone-1".into();
        st.prefs.token = "tok".into();
        st.prefs.auto_connect = true;
        st
    }

    fn link_up(st: &mut ClientState, state_rev: u64, calls: Vec<ActiveCallInfo>) {
        st.set_connection(ConnectionState::Connected { demo_mode: false });
        st.replace_all_devices(vec![mk_dev(0xB007, state_rev, 1_796_950_000 + state_rev, calls)]);
    }

    fn link_down(st: &mut ClientState) {
        st.set_connection(ConnectionState::Reconnecting { attempt: 1, last_error: "hub_silent".into() });
        st.on_hub_disconnected();
        st.set_call_paths(|_| None);
    }

    /// The call `id`, on, in the name of the client `owner`.
    fn on_call(id: &str, owner: Option<&str>) -> ActiveCallInfo {
        ActiveCallInfo {
            phase: CallPhase::Active,
            claimed_by_client_id: owner.map(str::to_owned),
            claimed_by_name: owner.map(str::to_owned),
            ..mk_call(id)
        }
    }

    #[test]
    fn the_call_this_client_carries_outlives_the_link_and_is_asked_back_from_a_hub_that_let_it_go() {
        let mut st = signed_in();
        link_up(&mut st, 1, vec![on_call("call-1", Some("iphone-1")), mk_call("rings")]);
        st.set_call_paths(|_| None);
        let on_stage = |st: &ClientState| st.active_call.clone().filter(ClientCallView::is_local_audio_owner);
        assert_eq!(on_stage(&st).unwrap().path, Some(CallPath::Hub));
        assert_eq!(st.voiceless_since(), None);

        // The link goes down, to be brought up again. The call stays on stage, with no way
        // for its voice; a call that only rang here is the hub's to say again.
        link_down(&mut st);
        assert_eq!(st.live_calls.len(), 1);
        assert_eq!(on_stage(&st).unwrap().path, Some(CallPath::Down));
        assert_eq!(st.audio_mode(), AudioMode::VoiceCall);
        assert!(st.voiceless_since().is_some());
        // With a direct path that still carries it, it is not even without one.
        st.set_call_paths(|_| Some(7));
        assert_eq!(on_stage(&st).unwrap().path, Some(CallPath::Direct { rtt_ms: 7 }));
        assert_eq!(st.voiceless_since(), None);

        // The hub has kept the call for this client: it goes on, and nothing is to be said
        // of it. The one that rang is there no longer, and has ended.
        link_up(&mut st, 2, vec![on_call("call-1", Some("iphone-1"))]);
        st.set_call_paths(|_| None);
        assert_eq!(on_stage(&st).unwrap().path, Some(CallPath::Hub));
        let rang = ReconciledCalls { ended: vec![("node-ct".into(), "rings".into())], ..ReconciledCalls::default() };
        assert_eq!(st.take_reconciled_call_changes(), rang);

        // The next time the hub has let it go: the call is nobody's there. It stays this
        // client's here, and is asked back.
        link_down(&mut st);
        link_up(&mut st, 3, vec![on_call("call-1", None)]);
        assert!(st.take_reconciled_call_changes().asked);
        assert!(on_stage(&st).is_some());
        let asked = st.take_unsent_call_intents();
        assert_eq!(asked.len(), 1);
        assert_eq!((asked[0].0 .1.as_str(), asked[0].1.ask), ("call-1", CallAsk::TakeBack));
        // Subsequent identical snapshots do not duplicate the intent.
        st.upsert_device(mk_dev(0xB007, 4, 1_796_950_004, vec![on_call("call-1", None)]));
        assert!(!st.take_reconciled_call_changes().asked);
        assert!(st.take_unsent_call_intents().is_empty());

        // Refused, it is on show as the hub has it: a call nobody has, to be taken or hung up.
        assert!(st.call_intent_answered(asked[0].1.req_id, false));
        assert_eq!(on_stage(&st), None);
        assert_eq!(st.live_calls[0].presentation(), CallPresentation::RemoteHandoff { owner_name: None });
        st.upsert_device(mk_dev(0xB007, 5, 1_796_950_005, vec![on_call("call-1", None)]));
        assert!(!st.take_reconciled_call_changes().asked);

        // A call that ended while the link was down ends when the next link says so.
        link_up(&mut st, 6, vec![on_call("call-2", Some("iphone-1"))]);
        st.take_reconciled_call_changes();
        link_down(&mut st);
        link_up(&mut st, 7, Vec::new());
        assert_eq!(st.take_reconciled_call_changes().ended, [("node-ct".to_string(), "call-2".to_string())]);
        assert!(st.live_calls.is_empty());

        // And a link that is not to come back takes the call with it.
        link_up(&mut st, 8, vec![on_call("call-3", Some("iphone-1"))]);
        st.prefs.auto_connect = false;
        st.set_connection(ConnectionState::Disconnected);
        st.on_hub_disconnected();
        assert!(st.live_calls.is_empty());
    }

    #[test]
    fn the_way_of_a_calls_voice_is_said_to_the_apps_by_name_with_its_round_trip() {
        let said = |path: CallPath| serde_json::to_string(&path).unwrap();
        assert_eq!(said(CallPath::Direct { rtt_ms: 12 }), r#"{"via":"direct","rtt_ms":12}"#);
        assert_eq!(said(CallPath::Hub), r#"{"via":"hub"}"#);
        assert_eq!(said(CallPath::Down), r#"{"via":"down"}"#);
    }

    #[test]
    fn a_call_with_no_way_for_its_voice_is_let_go_and_is_the_hubs_to_show_again() {
        let mut st = signed_in();
        link_up(&mut st, 1, vec![on_call("call-1", Some("iphone-1"))]);
        st.set_call_paths(|_| None);
        link_down(&mut st);
        assert_eq!(st.give_up_voiceless_calls(), [("node-ct".to_string(), "call-1".to_string())]);
        assert!(st.live_calls.is_empty() && st.active_call.is_none());
        assert_eq!(st.voiceless_since(), None);
        assert_eq!(st.audio_mode(), AudioMode::Idle);
        // Still there when the link is back, and nobody's by then: a call to take or hang up.
        link_up(&mut st, 2, vec![on_call("call-1", None)]);
        assert!(!st.take_reconciled_call_changes().asked);
        assert_eq!(st.live_calls[0].presentation(), CallPresentation::RemoteHandoff { owner_name: None });
    }

    #[test]
    fn what_is_asked_of_a_call_waits_for_a_link_and_the_hubs_word_settles_what_it_can() {
        let mut st = signed_in();
        link_up(&mut st, 1, vec![on_call("call-1", Some("iphone-1")), mk_call("call-2")]);
        st.set_call_paths(|_| None);

        // The user answers the call that rings, and the link goes down before the hub says
        // anything: the call stays, to be answered on the next link.
        assert_eq!(st.ask_of_call("node-ct", "call-2", CallAsk::Answer, 8), None);
        assert_eq!(st.take_unsent_call_intents().len(), 1);
        link_down(&mut st);
        assert_eq!(st.live_calls.len(), 2);
        // And hangs the other up while there is no link: it is off the stage at once.
        st.mark_call_hung_up("node-ct", "call-1");
        assert_eq!(st.ask_of_call("node-ct", "call-1", CallAsk::Hangup, 9), None);
        assert!(st.live_calls.iter().all(|call| call.call_id == "call-2"));

        // The next link finds both calls as they were: both are asked, in the order given.
        link_up(&mut st, 2, vec![on_call("call-1", Some("iphone-1")), mk_call("call-2")]);
        assert_eq!(st.settle_call_intents(), []);
        let asked: Vec<_> = st.take_unsent_call_intents().into_iter().map(|(key, intent)| (key.1, intent.ask)).collect();
        assert_eq!(asked, [("call-2".to_string(), CallAsk::Answer), ("call-1".to_string(), CallAsk::Hangup)]);
        assert!(st.live_calls.iter().all(|call| call.call_id == "call-2"), "what was hung up stays off the stage");

        // That link goes down too, and the one after it finds the matter settled: the call
        // to hang up is gone, the call to answer is this client's.
        link_down(&mut st);
        link_up(&mut st, 3, vec![on_call("call-2", Some("iphone-1"))]);
        let mut settled = st.settle_call_intents();
        settled.sort_unstable();
        assert_eq!(settled, [(8, true, "call_answered"), (9, true, "call_ended")]);
        assert!(st.take_unsent_call_intents().is_empty());

        // A call that another client answered meanwhile is not this client's to answer, and
        // one that another client took is not this client's to hang up.
        assert_eq!(st.ask_of_call("node-ct", "call-3", CallAsk::Answer, 10), None);
        assert_eq!(st.ask_of_call("node-ct", "call-2", CallAsk::Hangup, 11), None);
        link_down(&mut st);
        link_up(&mut st, 4, vec![on_call("call-3", Some("mac-1")), on_call("call-2", Some("mac-1"))]);
        let mut settled = st.settle_call_intents();
        settled.sort_unstable();
        assert_eq!(settled, [(10, false, "call_already_claimed"), (11, true, "call_already_claimed")]);

        // A newer intent supersedes an in-flight intent on the same call until acknowledged.
        assert_eq!(st.ask_of_call("node-ct", "call-4", CallAsk::Answer, 12), None);
        assert_eq!(st.ask_of_call("node-ct", "call-4", CallAsk::Hangup, 13), Some(12));
        assert!(st.is_call_intent(13) && !st.is_call_intent(12));
        assert!(!st.call_intent_answered(13, true));
        assert!(!st.is_call_intent(13));
    }

    #[test]
    fn a_dial_keeps_its_name_and_the_stage_when_the_node_names_the_call() {
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        st.prefs.client_id = "iphone-1".into();
        st.set_connection(ConnectionState::Connected { demo_mode: false });
        st.replace_all_devices(vec![mk_dev(0xB007, 1, 1_796_950_000, Vec::new())]);

        let dial = |st: &mut ClientState, req_id: u64| {
            let view_id = st.take_view_id();
            st.push_optimistic_dial(ClientCallView {
                view_id,
                device_id: "node-ct".into(),
                call_id: format!("pending-dial-{req_id}"),
                line_iccid: "898603".into(),
                line_number: "+8613800138001".into(),
                line_label: "中国电信".into(),
                peer_number: "10000".into(),
                direction: CallDirection::Outbound,
                phase: CallPhase::Dialing,
                sample_rate: SampleRate::Hz16000,
                voice: None,
                started_unix_sec: 1_796_950_000,
                muted: false,
                speakerphone: false,
                claimed_by_other: None,
                unclaimed_active: false,
                path: None,
            });
            view_id
        };
        let outbound = |call_id: &str, by: Option<&str>| ActiveCallInfo {
            direction: CallDirection::Outbound,
            phase: CallPhase::Dialing,
            claimed_by_client_id: by.map(str::to_owned),
            claimed_by_name: by.map(str::to_owned),
            ..mk_call(call_id)
        };
        let on_stage = |st: &ClientState| {
            let call = st.active_call.as_ref().filter(|call| call.is_local_stage());
            call.map(|call| (call.call_id.clone(), call.view_id))
        };

        // 1. As the node does it: its snapshot comes before its answer to the dial, so the
        //    call is nobody's at first, and the dial stays on show beside it.
        let shown = dial(&mut st, 7);
        assert_eq!(on_stage(&st), Some(("pending-dial-7".into(), shown)));
        st.upsert_device(mk_dev(0xB007, 2, 1_796_950_001, vec![outbound("call-1", None)]));
        assert_eq!(on_stage(&st), Some(("pending-dial-7".into(), shown)));
        st.upsert_device(mk_dev(0xB007, 3, 1_796_950_001, vec![outbound("call-1", Some("iphone-1"))]));
        assert_eq!(on_stage(&st), Some(("call-1".into(), shown)), "the dial and the call are one");
        assert_eq!(st.live_calls.len(), 1);

        // 2. A call that comes in beside it is another call, and a snapshot that says the
        //    same again renames nothing.
        let both = vec![outbound("call-1", Some("iphone-1")), mk_call("call-2")];
        st.upsert_device(mk_dev(0xB007, 4, 1_796_950_002, both.clone()));
        st.upsert_device(mk_dev(0xB007, 5, 1_796_950_003, both));
        assert_eq!(on_stage(&st), Some(("call-1".into(), shown)));
        let waiting = st.live_calls.iter().find(|call| call.call_id == "call-2").unwrap();
        assert_ne!(waiting.view_id, shown);

        // 3. The hub's name on the call at first sight.
        st.replace_all_devices(vec![mk_dev(0xB007, 6, 1_796_950_004, Vec::new())]);
        assert!(st.live_calls.is_empty());
        let again = dial(&mut st, 8);
        assert_ne!(again, shown, "a new dial is a new call");
        st.upsert_device(mk_dev(0xB007, 7, 1_796_950_005, vec![outbound("call-3", Some("iphone-1"))]));
        assert_eq!(on_stage(&st), Some(("call-3".into(), again)));

        // 4. What another client dialled is not this dial: it stays as it is.
        st.replace_all_devices(vec![mk_dev(0xB007, 8, 1_796_950_006, Vec::new())]);
        let mine = dial(&mut st, 9);
        st.upsert_device(mk_dev(0xB007, 9, 1_796_950_007, vec![outbound("call-4", Some("mac-1"))]));
        assert_eq!(on_stage(&st), Some(("pending-dial-9".into(), mine)));
        let theirs = st.live_calls.iter().find(|call| call.call_id == "call-4").unwrap();
        assert_ne!(theirs.view_id, mine);

        // 5. A call that rang in while the dial was on show does not take the stage from it
        //    when the node names the call: the stage was the dial's, and is the call's.
        st.replace_all_devices(vec![mk_dev(0xB007, 10, 1_796_950_008, Vec::new())]);
        let mine = dial(&mut st, 10);
        st.upsert_device(mk_dev(0xB007, 11, 1_796_950_009, vec![mk_call("call-5")]));
        assert_eq!(on_stage(&st), Some(("pending-dial-10".into(), mine)));
        let rung_in = vec![mk_call("call-5"), outbound("call-6", None)];
        st.upsert_device(mk_dev(0xB007, 12, 1_796_950_010, rung_in));
        let named = vec![mk_call("call-5"), outbound("call-6", Some("iphone-1"))];
        st.upsert_device(mk_dev(0xB007, 13, 1_796_950_011, named));
        assert_eq!(on_stage(&st), Some(("call-6".into(), mine)));
    }
}
