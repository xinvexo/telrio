//! Lossless domain-partitioned UI patch accumulators (`UiStatePatch`, `SubscriberDirty`)
//! enabling O(delta) incremental synchronization across FFI and UI subscribers.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use telrio_proto::{DeviceStatus, SmsRecord};

use super::{
    CallGroups, ClientCallView, ClientPreferences, ClientState, ConnectionState, PendingCardOp,
    PendingOutboundSms, ProjectedSoftware, SmsThreadKey, SmsThreadSummary,
};

/// Upper bound on queued per-item seqs inside an incremental subscriber patch before coalescing
/// automatically into a domain reset (preventing unbounded memory growth if a UI subscriber stalls).
const MAX_PATCH_ITEM_SEQS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UiSubscriptionId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicesPatch {
    pub replace_all: bool,
    pub upserted: Vec<DeviceStatus>,
    pub removed_device_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveCallsPatch {
    pub active_call: Option<ClientCallView>,
    pub live_calls: Vec<ClientCallView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmsPatch {
    /// When `true`, `upserted_threads` is the complete ordered thread list and open conversation
    /// views should reload their messages on demand via `thread_messages(...)`.
    pub reset: bool,
    pub upserted_messages: Vec<SmsRecord>,
    pub removed_seqs: Vec<u64>,
    pub upserted_threads: Vec<SmsThreadSummary>,
    pub removed_threads: Vec<SmsThreadKey>,
    pub unread_total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOpsPatch {
    pub pending_sms: Vec<PendingOutboundSms>,
    pub pending_card_op: Option<PendingCardOp>,
}

/// Typed, domain-partitioned UI delta. Only domains that mutated since the subscriber's last
/// `pull_ui_patch` are `Some(...)` (and serialized across FFI).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiStatePatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefs: Option<ClientPreferences>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<DevicesPatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_calls: Option<LiveCallsPatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms: Option<SmsPatch>,
    /// The call history in rows, whole: it is short, and changes when a call ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls: Option<Arc<CallGroups>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_ops: Option<PendingOpsPatch>,
    /// The app's own version and where it stands with the releases.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<ProjectedSoftware>,
}

impl UiStatePatch {
    pub fn is_empty(&self) -> bool {
        self.connection.is_none()
            && self.prefs.is_none()
            && self.devices.is_none()
            && self.live_calls.is_none()
            && self.sms.is_none()
            && self.calls.is_none()
            && self.pending_ops.is_none()
            && self.app.is_none()
    }
}

#[derive(Debug)]
pub(super) struct SubscriberDirty {
    pub(super) connection: bool,
    pub(super) prefs: bool,
    pub(super) devices_replace_all: bool,
    pub(super) dirty_device_ids: HashSet<String>,
    pub(super) live_calls: bool,
    pub(super) sms_reset: bool,
    pub(super) sms_upserted_seqs: BTreeSet<u64>,
    pub(super) sms_removed_seqs: BTreeSet<u64>,
    pub(super) sms_dirty_threads: HashSet<SmsThreadKey>,
    pub(super) calls: bool,
    pub(super) pending_ops: bool,
    pub(super) app: bool,
}

impl SubscriberDirty {
    pub(super) fn new_bootstrap(has_pending_ops: bool) -> Self {
        Self {
            connection: true,
            prefs: true,
            devices_replace_all: true,
            dirty_device_ids: HashSet::new(),
            live_calls: true,
            sms_reset: true,
            sms_upserted_seqs: BTreeSet::new(),
            sms_removed_seqs: BTreeSet::new(),
            sms_dirty_threads: HashSet::new(),
            calls: true,
            pending_ops: has_pending_ops,
            app: true,
        }
    }

    pub(super) fn mark_sms_reset(&mut self) {
        self.sms_reset = true;
        self.sms_upserted_seqs.clear();
        self.sms_removed_seqs.clear();
        self.sms_dirty_threads.clear();
    }

    pub(super) fn mark_sms_upserted(&mut self, seq: u64, key: &SmsThreadKey) {
        if self.sms_reset {
            return;
        }
        self.sms_removed_seqs.remove(&seq);
        self.sms_upserted_seqs.insert(seq);
        self.sms_dirty_threads.insert(key.clone());
        if self.sms_upserted_seqs.len() + self.sms_removed_seqs.len() > MAX_PATCH_ITEM_SEQS {
            self.mark_sms_reset();
        }
    }

    pub(super) fn mark_sms_removed(&mut self, seq: u64, key: &SmsThreadKey) {
        if self.sms_reset {
            return;
        }
        self.sms_upserted_seqs.remove(&seq);
        // An upsert may update an item the subscriber already holds. Always emit its
        // removal; removing an unseen item is harmless, omitting a known one leaves it stale.
        self.sms_removed_seqs.insert(seq);
        self.sms_dirty_threads.insert(key.clone());
        if self.sms_upserted_seqs.len() + self.sms_removed_seqs.len() > MAX_PATCH_ITEM_SEQS {
            self.mark_sms_reset();
        }
    }

}

impl ClientState {
    pub fn subscribe_ui(&mut self) -> UiSubscriptionId {
        let id = self.next_sub_id;
        self.next_sub_id += 1;
        let has_pending = !self.pending_sms.is_empty() || self.pending_card_op.is_some();
        self.subscribers
            .insert(id, SubscriberDirty::new_bootstrap(has_pending));
        UiSubscriptionId(id)
    }

    pub fn unsubscribe_ui(&mut self, sub: UiSubscriptionId) {
        self.subscribers.remove(&sub.0);
    }

    /// Has every subscriber told again what is put in words from the state (the connection,
    /// the devices and their cards, the calls, the app's version): what it holds was said
    /// in the language before.
    pub fn say_again(&mut self) {
        for sub in self.subscribers.values_mut() {
            sub.connection = true;
            sub.devices_replace_all = true;
            sub.app = true;
        }
        self.calls_changed();
    }

    /// The call history has changed, or the language its rows are worded in: the rows are
    /// made again, and every subscriber is told them.
    pub(super) fn calls_changed(&mut self) {
        self.call_groups = Arc::new(CallGroups::of(self.calls.iter().rev()));
        for sub in self.subscribers.values_mut() {
            sub.calls = true;
        }
    }

    /// Pulls and clears the lossless coalesced domain patch for `sub_id`.
    pub fn pull_ui_patch(&mut self, sub_id: UiSubscriptionId) -> UiStatePatch {
        // A patch needs only its changed domains, not the full SMS snapshot cache.
        // Rebuilding that cache here cloned every message on each FFI delta pull.
        let Some(sub) = self.subscribers.get_mut(&sub_id.0) else {
            return UiStatePatch::default();
        };

        let mut patch = UiStatePatch::default();

        if sub.connection {
            sub.connection = false;
            patch.connection = Some(self.connection.clone());
        }
        if sub.prefs {
            sub.prefs = false;
            patch.prefs = Some(self.prefs.clone());
        }

        if sub.devices_replace_all {
            sub.devices_replace_all = false;
            sub.dirty_device_ids.clear();
            patch.devices = Some(DevicesPatch {
                replace_all: true,
                upserted: self.devices.clone(),
                removed_device_ids: Vec::new(),
            });
        } else if !sub.dirty_device_ids.is_empty() {
            let dirty_ids: Vec<String> = sub.dirty_device_ids.drain().collect();
            let mut upserted = Vec::new();
            let mut removed_device_ids = Vec::new();
            for id in dirty_ids {
                match self.devices.iter().find(|d| d.device_id == id) {
                    Some(dev) => upserted.push(dev.clone()),
                    None => removed_device_ids.push(id),
                }
            }
            patch.devices = Some(DevicesPatch {
                replace_all: false,
                upserted,
                removed_device_ids,
            });
        }

        if sub.live_calls {
            sub.live_calls = false;
            patch.live_calls = Some(LiveCallsPatch {
                active_call: self.active_call.clone(),
                live_calls: self.live_calls.clone(),
            });
        }

        if sub.sms_reset {
            sub.sms_reset = false;
            sub.sms_upserted_seqs.clear();
            sub.sms_removed_seqs.clear();
            sub.sms_dirty_threads.clear();
            patch.sms = Some(SmsPatch {
                reset: true,
                upserted_messages: Vec::new(),
                removed_seqs: Vec::new(),
                upserted_threads: {
                    let mut threads: Vec<_> = self.thread_map.values().cloned().collect();
                    threads.sort_by(|a, b| {
                        b.last_timestamp_sec
                            .cmp(&a.last_timestamp_sec)
                            .then_with(|| b.last_seq.cmp(&a.last_seq))
                    });
                    threads
                },
                removed_threads: Vec::new(),
                unread_total: self.unread_total,
            });
        } else if !sub.sms_upserted_seqs.is_empty()
            || !sub.sms_removed_seqs.is_empty()
            || !sub.sms_dirty_threads.is_empty()
        {
            let mut upserted_messages = Vec::with_capacity(sub.sms_upserted_seqs.len());
            for seq in std::mem::take(&mut sub.sms_upserted_seqs) {
                if let Ok(idx) = self.sms.binary_search_by_key(&seq, |r| r.seq) {
                    upserted_messages.push(self.sms[idx].clone());
                }
            }
            let removed_seqs: Vec<u64> = std::mem::take(&mut sub.sms_removed_seqs)
                .into_iter()
                .collect();
            let mut upserted_threads = Vec::new();
            let mut removed_threads = Vec::new();
            for key in sub.sms_dirty_threads.drain() {
                match self.thread_map.get(&key) {
                    Some(th) => upserted_threads.push(th.clone()),
                    None => removed_threads.push(key),
                }
            }
            patch.sms = Some(SmsPatch {
                reset: false,
                upserted_messages,
                removed_seqs,
                upserted_threads,
                removed_threads,
                unread_total: self.unread_total,
            });
        }

        if sub.calls {
            sub.calls = false;
            patch.calls = Some(Arc::clone(&self.call_groups));
        }

        if sub.pending_ops {
            sub.pending_ops = false;
            patch.pending_ops = Some(PendingOpsPatch {
                pending_sms: self.pending_sms.clone(),
                pending_card_op: self.pending_card_op.clone(),
            });
        }

        if sub.app {
            sub.app = false;
            patch.app = self.app_software();
        }

        patch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::{
        BatteryTelemetry, CallDirection, CallHistoryRecord, CardSlot, ClientPlatform, LineAccess, LineStage,
        SimLineStatus, SmsDirection,
    };

    fn sample_device(percent: u8) -> DeviceStatus {
        DeviceStatus {
            device_id: "node-1".into(),
            device_name: "Gateway".into(),
            device_model: "ZTE ZX297520V3".into(),
            online: true,
            last_seen_unix_sec: 1_790_000_000,
            flight_mode: false,
            cellular_service: true,
            cellular_roaming: false,
            has_cellular: true,
            card_slot: CardSlot::Physical {
                iccid: "894410".into(),
            },
            battery: Some(BatteryTelemetry {
                percent,
                charging: false,
                temp_c: 31,
                voltage_mv: 3980,
            }),
            lines: vec![SimLineStatus {
                slot_index: 0,
                iccid: "894410".into(),
                imsi: String::new(),
                number: "+447700900111".into(),
                label: "UK".into(),
                carrier: "Vodafone".into(),
                registered: true,
                mode: LineAccess::Vowifi,
                access: LineAccess::Vowifi,
                mode_unavailable: String::new(),
                stage: LineStage::Registered,
                last_error: String::new(),
            }],
            active_calls: Vec::new(),
            home_iccid: "894410".into(),
            boot_id: 1,
            state_rev: 1,
            version: telrio_proto::SemVer::new(0, 1, 2),
            target: "node-linux-arm".into(),
            update: Default::default(),
            esim_install: None,
        }
    }

    #[test]
    fn reconnect_reconciles_selection_and_add_esim_only_after_the_full_inventory_arrives() {
        let mut state = ClientState::load(None, ClientPlatform::Ios);
        state.set_connection(ConnectionState::Connected { demo_mode: false });
        let first = sample_device(60);
        let mut selected = sample_device(65);
        selected.device_id = "node-2".into();
        selected.lines[0].iccid = "894420".into();
        selected.card_slot = CardSlot::Euicc {
            eid: "89049032000001000000000000000077".into(),
            active_iccid: selected.lines[0].iccid.clone(),
            profiles: vec![],
        };
        state.upsert_device(selected.clone());
        assert!(state.start_add_esim("node-2"));
        let first_attempt = state.esim_scan_generation("node-2").unwrap();
        assert!(state.cancel_add_esim("node-2"));
        assert!(state.start_add_esim("node-2"));
        assert_ne!(state.esim_scan_generation("node-2").unwrap(), first_attempt);
        let code = telrio_proto::ActivationCode::parse("LPA:1$smdp.example$TEST").unwrap();
        state.begin_preview_esim("node-2", &code, 10).unwrap();
        assert_eq!(state.esim_scan_generation("node-2"), None);
        assert!(!state.settle_esim_add_rpc(9, false, None));
        let preview = telrio_proto::EsimPreview {
            provider: "Carrier".into(),
            profile_name: "Travel".into(),
            iccid: "89441000001234560299".into(),
            confirmation_code_required: false,
        };
        assert!(state.settle_esim_add_rpc(10, true, Some(preview)));
        state.set_connection(ConnectionState::Reconnecting { attempt: 1, last_error: String::new() });
        state.on_hub_disconnected();
        state.set_connection(ConnectionState::Connected { demo_mode: false });
        state.replace_all_devices(vec![first, selected.clone()]);
        assert_eq!(state.prefs.selected_device_id, "node-2");
        assert_eq!(state.prefs.selected_line_iccid, "894420");
        assert_eq!(state.snapshot().esim_add.unwrap().stage, crate::EsimAddStage::Confirm);
        let telrio_proto::EsimOp::Install { activation_code, expected_eid, .. } =
            state.begin_install_esim("node-2", None, 11).unwrap() else { unreachable!() };
        assert_eq!(activation_code, code);
        assert_eq!(expected_eid, selected.card_slot.eid().unwrap());
        assert!(!state.cancel_add_esim("node-2"));
        assert!(state.settle_esim_add_rpc(11, false, None));

        let CardSlot::Euicc { eid, .. } = &mut selected.card_slot else { unreachable!() };
        *eid = "89049032000001000000000000000088".into();
        state.upsert_device(selected);
        assert!(state.snapshot().esim_add.is_none());
        assert!(state.start_add_esim("node-2"));
        state.set_connection(ConnectionState::Disconnected);
        state.on_hub_disconnected();
        assert!(state.snapshot().esim_add.is_none());
    }

    fn sample_sms(seq: u64, peer: &str, text: &str, otp: Option<&str>) -> SmsRecord {
        SmsRecord {
            seq,
            device_id: "node-1".into(),
            remote_id: format!("1790000000_{seq}"),
            line_iccid: "894410".into(),
            line_number: "+447700900111".into(),
            line_label: "UK".into(),
            direction: SmsDirection::In,
            peer_number: peer.into(),
            text: text.into(),
            otp_code: otp.map(str::to_string),
            timestamp_sec: 1_790_000_000 + seq,
        }
    }

    fn sample_call(seq: u64, peer: &str) -> CallHistoryRecord {
        CallHistoryRecord {
            seq,
            device_id: "uk-node".into(),
            remote_id: format!("call-{seq}"),
            line_iccid: "iccid-051".into(),
            line_number: "+447700900051".into(),
            line_label: "SIM 1".into(),
            direction: CallDirection::Inbound,
            peer_number: peer.into(),
            answered: true,
            duration_sec: 32,
            timestamp_sec: 1_796_800_000 + seq,
        }
    }

    #[test]
    fn battery_telemetry_update_emits_only_devices_patch_without_sms_or_calls() {
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        let bulk: Vec<SmsRecord> = (1..=5_000)
            .map(|i| sample_sms(i, &format!("+44770090{:04}", i % 40), "Historic message", None))
            .collect();
        st.merge_sms(bulk);
        st.upsert_device(sample_device(85));

        let sub = st.subscribe_ui();
        let boot = st.pull_ui_patch(sub);
        assert!(boot.sms.as_ref().unwrap().reset);
        assert!(
            boot.sms.as_ref().unwrap().upserted_messages.is_empty(),
            "bootstrap must send thread summaries only, never all 5,000 SMS bodies"
        );
        assert_eq!(boot.sms.as_ref().unwrap().upserted_threads.len(), 40);

        // 1. Pure battery drop 85% -> 84%
        assert!(st.upsert_device(sample_device(84)));
        let patch = st.pull_ui_patch(sub);
        assert!(patch.connection.is_none());
        assert!(patch.prefs.is_none());
        assert!(patch.live_calls.is_none());
        assert!(patch.sms.is_none(), "battery drop must not emit SMS domain");
        assert!(patch.calls.is_none());
        let dev_patch = patch.devices.expect("devices patch expected");
        assert!(!dev_patch.replace_all);
        assert_eq!(dev_patch.upserted.len(), 1);
        assert_eq!(dev_patch.upserted[0].battery.as_ref().unwrap().percent, 84);

        // 2. Identical device heartbeat produces zero patch
        assert!(!st.upsert_device(sample_device(84)));
        assert!(st.pull_ui_patch(sub).is_empty());

        // 3. Single new SMS produces single-message + single-thread delta (< 1 KB JSON)
        st.merge_sms(vec![sample_sms(5_001, "Apple", "Code 918273", Some("918273"))]);
        let sms_patch = st.pull_ui_patch(sub);
        assert!(sms_patch.devices.is_none());
        assert!(sms_patch.live_calls.is_none());
        let json = serde_json::to_string(&sms_patch).unwrap();
        assert!(
            json.len() < 1_024,
            "single SMS delta JSON was {} bytes: {json}",
            json.len()
        );
        let sp = sms_patch.sms.unwrap();
        assert!(!sp.reset);
        assert_eq!(sp.upserted_messages.len(), 1);
        assert_eq!(sp.upserted_threads.len(), 1);
        assert_eq!(sp.upserted_threads[0].peer_number, "Apple");
        assert_eq!(sp.upserted_threads[0].latest_otp.as_deref(), Some("918273"));

        // 4. Hub-confirmed deletion of that thread's only message emits removed_seqs + removed_threads
        st.apply_hub_sms_deleted(&[5_001], 1);
        let del_patch = st.pull_ui_patch(sub);
        let dp = del_patch.sms.unwrap();
        assert_eq!(dp.removed_seqs, vec![5_001]);
        assert_eq!(
            dp.removed_threads,
            vec![SmsThreadKey {
                line_iccid: "894410".into(),
                peer_number: "Apple".into(),
            }]
        );
    }

    #[test]
    fn updated_then_deleted_message_still_emits_a_removal() {
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        st.merge_sms(vec![sample_sms(1, "peer", "original", None)]);
        let sub = st.subscribe_ui();
        st.pull_ui_patch(sub);
        st.merge_sms(vec![sample_sms(1, "peer", "updated", None)]);
        st.apply_hub_sms_deleted(&[1], 1);
        let patch = st.pull_ui_patch(sub).sms.unwrap();
        assert!(patch.upserted_messages.is_empty());
        assert_eq!(patch.removed_seqs, [1]);
        assert_eq!(patch.removed_threads.len(), 1);
    }

    #[test]
    fn the_calls_are_told_again_in_rows_whenever_they_change_and_the_watermark_outlasts_them() {
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        let sub = st.subscribe_ui();
        let _ = st.pull_ui_patch(sub);

        assert!(st.merge_calls(vec![
            sample_call(10, "+447700900111"),
            sample_call(11, "+447700900222"),
            sample_call(12, "+447700900333"),
        ]));
        let _ = st.pull_ui_patch(sub);

        assert!(st.apply_hub_calls_deleted(&[10, 11], 2));
        let rows = st.pull_ui_patch(sub).calls.expect("the calls changed");
        assert_eq!(rows.calls().map(|call| call.seq).collect::<Vec<_>>(), [12]);
        assert_eq!(st.snapshot().calls, rows);
        // No-op deletions emit no UI patch.
        assert!(!st.apply_hub_calls_deleted(&[10], 2));
        assert!(st.pull_ui_patch(sub).is_empty());
        // In another language the rows are worded again.
        st.say_again();
        assert!(st.pull_ui_patch(sub).calls.is_some());

        assert!(st.apply_hub_calls_deleted(&[12], 5));
        assert!(st.snapshot().calls.all.is_empty());
        match st.history_after() {
            telrio_proto::ClientToHub::FetchHistory { calls, .. } => {
                assert_eq!(calls.seq, 12);
                assert_eq!(calls.del_seq, 5);
            }
            other => panic!("expected FetchHistory, got {other:?}"),
        }
    }
}
