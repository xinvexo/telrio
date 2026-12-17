//! Per-(card, peer) SMS conversation index (`SmsThreadKey`, `SmsThreadSummary`),
//! chronological paging (`ThreadSmsPage`), SMS/call history sync, and optimistic pending operations.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use telrio_proto::{
    find_card_device, format_record_card, CallHistoryRecord, HistoryCursor, HistoryPage,
    LineAccessMode, SmsDirection, SmsRecord, SmsThreadKey, ThreadRead,
};

use super::ClientState;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmsThreadSummary {
    pub line_iccid: String,
    pub line_number: String,
    pub line_label: String,
    pub peer_number: String,
    pub last_text: String,
    pub last_timestamp_sec: u64,
    pub last_seq: u64,
    pub unread_count: usize,
    pub latest_otp: Option<String>,
}

impl SmsThreadSummary {
    /// The summary of a conversation with nothing in it yet.
    pub(super) fn empty(key: &SmsThreadKey) -> Self {
        Self {
            line_iccid: key.line_iccid.clone(),
            line_number: String::new(),
            line_label: String::new(),
            peer_number: key.peer_number.clone(),
            last_text: String::new(),
            last_timestamp_sec: 0,
            last_seq: 0,
            unread_count: 0,
            latest_otp: None,
        }
    }

    /// Take one of the conversation's texts into the summary (they are given oldest first).
    /// Returns whether it is unread: received after `read_seq`, as far as the conversation
    /// has been read.
    pub(super) fn absorb(&mut self, rec: &SmsRecord, read_seq: u64) -> bool {
        if rec.seq >= self.last_seq {
            if !rec.line_number.is_empty() {
                self.line_number.clone_from(&rec.line_number);
            }
            let label = if rec.line_label.is_empty() {
                &rec.line_number
            } else {
                &rec.line_label
            };
            if !label.is_empty() {
                self.line_label.clone_from(label);
            }
            self.last_text = flatten_single_line(&rec.text);
            self.last_timestamp_sec = rec.timestamp_sec;
            self.last_seq = rec.seq;
        }
        let incoming = rec.direction == SmsDirection::In;
        if incoming && rec.otp_code.is_some() {
            self.latest_otp.clone_from(&rec.otp_code);
        }
        let unread = incoming && rec.seq > read_seq;
        self.unread_count += usize::from(unread);
        unread
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSmsPage {
    pub line_iccid: String,
    pub peer_number: String,
    pub messages: Vec<SmsRecord>,
    pub has_older: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOutboundSms {
    pub req_id: u64,
    pub device_id: String,
    pub line_iccid: String,
    pub line_label: String,
    pub peer_number: String,
    pub text: String,
    pub baseline_seq: u64,
    pub timestamp_sec: u64,
}

impl PendingOutboundSms {
    pub fn matches_thread(&self, key: &SmsThreadKey) -> bool {
        (self.line_iccid.is_empty()
            || key.line_iccid.is_empty()
            || self.line_iccid == key.line_iccid)
            && self.peer_number == key.peer_number
    }
}

/// Authoritative in-flight SIM/eUICC switch or line-mode transition tracked in `ClientState`
/// until Hub `CmdAck` or transport disconnect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCardOp {
    pub req_id: u64,
    pub device_id: String,
    pub iccid: String,
    pub status_label: String,
    /// The choice asked for, when the command is one for the card's line: what a list of the
    /// choices shows as made while the answer is awaited, as the node will say it is.
    pub mode: Option<LineAccessMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedSmsDraft {
    pub req_id: u64,
    pub peer_number: String,
    pub text: String,
}

/// Collapse CR/LF/Unicode line separators, tabs, and runs of whitespace into single spaces
/// so conversation summaries and search snippets are single-line by invariant across platforms.
pub fn flatten_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_whitespace() || matches!(ch, '\u{2028}' | '\u{2029}') {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else if !ch.is_control() {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Normalize GSM/3GPP `\r\n` and standalone `\r` line breaks into canonical `\n` at the
/// storage/merge boundary without allocating when already canonical.
pub(super) fn normalize_sms_body(text: &mut String) {
    if !text.contains('\r') {
        return;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    *text = out;
}

impl ClientState {
    pub fn push_pending_sms(&mut self, mut item: PendingOutboundSms) {
        normalize_sms_body(&mut item.text);
        self.pending_sms.push(item);
        self.mark_pending_ops_changed();
    }

    pub(crate) fn take_pending_sms(&mut self, req_id: u64) -> Option<PendingOutboundSms> {
        let pos = self
            .pending_sms
            .iter()
            .position(|pending| pending.req_id == req_id)?;
        let pending = self.pending_sms.remove(pos);
        self.mark_pending_ops_changed();
        Some(pending)
    }

    pub fn fail_pending_sms(&mut self, req_id: u64) -> bool {
        let Some(failed) = self.take_pending_sms(req_id) else {
            return false;
        };
        if self.failed_sms_drafts.len() >= 16 {
            self.failed_sms_drafts.pop_front();
        }
        self.failed_sms_drafts.push_back(FailedSmsDraft {
            req_id,
            peer_number: failed.peer_number,
            text: failed.text,
        });
        true
    }

    pub fn take_failed_sms_draft(&mut self, req_id: u64) -> Option<FailedSmsDraft> {
        let pos = self
            .failed_sms_drafts
            .iter()
            .position(|d| d.req_id == req_id)?;
        self.failed_sms_drafts.remove(pos)
    }

    pub fn set_pending_card_op(&mut self, op: PendingCardOp) -> bool {
        if self.pending_card_op.is_some() {
            return false;
        }
        self.pending_card_op = Some(op);
        self.mark_pending_ops_changed();
        true
    }

    pub fn retire_pending_card_op(&mut self, req_id: u64) -> bool {
        if self
            .pending_card_op
            .as_ref()
            .is_some_and(|op| op.req_id == req_id)
        {
            self.pending_card_op = None;
            if self.retired_card_op_ids.len() >= 16 {
                self.retired_card_op_ids.pop_front();
            }
            self.retired_card_op_ids.push_back(req_id);
            self.mark_pending_ops_changed();
            true
        } else {
            false
        }
    }

    pub fn was_retired_card_op(&self, req_id: u64) -> bool {
        self.retired_card_op_ids.contains(&req_id)
    }

    /// The link to the hub is up, and the hub has said which store it has and how far each
    /// conversation has been read. What is held of another store goes. Returns the marks
    /// that are ahead of the hub's (conversations read here while there was no link), for
    /// the hub.
    pub(crate) fn begin_history_sync(&mut self, store_epoch: &str, hub_reads: &[ThreadRead]) -> Vec<ThreadRead> {
        if self.store_epoch != store_epoch {
            self.reset_sms();
            self.reset_calls();
            self.store_epoch = store_epoch.to_owned();
        }
        self.advance_reads(hub_reads);
        let at_hub: HashMap<&SmsThreadKey, u64> = hub_reads.iter().map(|read| (&read.thread, read.seq)).collect();
        let ahead = self.reads.iter().filter(|(thread, seq)| at_hub.get(thread).is_none_or(|at_hub| *seq > at_hub));
        ahead.map(|(thread, &seq)| ThreadRead { thread: thread.clone(), seq }).collect()
    }

    fn reset_sms(&mut self) {
        self.sms = Arc::default();
        self.sms_cursor = HistoryCursor::default();
        self.reads.clear();
        self.rebuild_all_threads();
        for sub in self.subscribers.values_mut() {
            sub.mark_sms_reset();
        }
        self.mark_disk_dirty();
    }

    fn reset_calls(&mut self) {
        self.calls = Arc::default();
        self.call_cursor = HistoryCursor::default();
        self.calls_changed();
        self.mark_disk_dirty();
    }

    /// The request for what the hub holds after the last text, call, and deletion recorded here.
    pub fn history_after(&self) -> telrio_proto::ClientToHub {
        telrio_proto::ClientToHub::FetchHistory {
            sms: self.sms_cursor,
            calls: self.call_cursor,
        }
    }

    pub fn latest_sms_seq(&self) -> u64 {
        self.sms_cursor.seq
    }

    /// How far a conversation has been read: the sequence number of its newest read text.
    fn read_seq(&self, key: &SmsThreadKey) -> u64 {
        self.reads.get(key).copied().unwrap_or(0)
    }

    pub(super) fn rebuild_all_threads(&mut self) {
        self.thread_seqs.clear();
        self.thread_map.clear();
        self.unread_total = 0;
        for rec in self.sms.iter() {
            let key = SmsThreadKey::of(rec);
            let read_seq = self.read_seq(&key);
            self.thread_seqs.entry(key.clone()).or_default().push(rec.seq);
            let summary = self
                .thread_map
                .entry(key)
                .or_insert_with_key(SmsThreadSummary::empty);
            self.unread_total += usize::from(summary.absorb(rec, read_seq));
        }
        self.threads_arc_dirty = true;
    }

    /// Sum one conversation up again from the texts that are in it, without looking at any
    /// other. A conversation with nothing left in it is gone, and its read mark with it.
    fn recompute_single_thread(&mut self, key: &SmsThreadKey) {
        let before = self.thread_map.remove(key).map_or(0, |t| t.unread_count);
        let read_seq = self.read_seq(key);
        let mut summary = SmsThreadSummary::empty(key);
        let seqs = self
            .thread_seqs
            .get(key)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let records = seqs
            .iter()
            .filter_map(|seq| self.sms.binary_search_by_key(seq, |r| r.seq).ok());
        let mut any = false;
        for at in records {
            summary.absorb(&self.sms[at], read_seq);
            any = true;
        }
        self.unread_total = self.unread_total.saturating_sub(before);
        match any {
            true => {
                self.unread_total += summary.unread_count;
                self.thread_map.insert(key.clone(), summary);
            }
            false => {
                self.thread_seqs.remove(key);
                self.reads.remove(key);
            }
        }
        self.threads_arc_dirty = true;
    }

    /// Conversations have been read as far as `reads` say, here or on another client. A mark
    /// only moves forward. Returns whether any did.
    pub(crate) fn advance_reads(&mut self, reads: &[ThreadRead]) -> bool {
        let mut moved = false;
        for read in reads {
            if read.seq <= self.read_seq(&read.thread) {
                continue;
            }
            self.reads.insert(read.thread.clone(), read.seq);
            moved = true;
            if self.thread_map.contains_key(&read.thread) {
                self.recompute_single_thread(&read.thread);
                for sub in self.subscribers.values_mut() {
                    sub.sms_dirty_threads.insert(read.thread.clone());
                }
            }
        }
        if moved {
            self.mark_disk_dirty();
        }
        moved
    }

    /// The conversation the user has on screen is read, as far as it goes. (A key without a
    /// card stands for the peer's conversations on every card, as it does for what is shown.)
    /// Returns the marks this moved, for the hub.
    pub(crate) fn read_viewed(&mut self) -> Vec<ThreadRead> {
        let Some(viewed) = &self.viewed_thread else {
            return Vec::new();
        };
        let shown = |key: &SmsThreadKey| {
            key.peer_number == viewed.peer_number && (viewed.line_iccid.is_empty() || key.line_iccid == viewed.line_iccid)
        };
        let reads: Vec<ThreadRead> = (self.thread_map.iter())
            .filter(|(key, thread)| thread.unread_count > 0 && shown(key))
            .map(|(key, thread)| ThreadRead { thread: key.clone(), seq: thread.last_seq })
            .collect();
        self.advance_reads(&reads);
        reads
    }

    pub fn merge_sms(&mut self, incoming: Vec<SmsRecord>) -> Vec<SmsRecord> {
        let mut newly_added = Vec::new();
        self.merge_sms_with(incoming, |record| newly_added.push(record.clone()));
        newly_added
    }

    fn merge_sms_with(
        &mut self,
        incoming: Vec<SmsRecord>,
        mut added: impl FnMut(&SmsRecord),
    ) -> bool {
        let before_pending = self.pending_sms.len();
        let mut recompute_keys: HashSet<SmsThreadKey> = HashSet::new();
        let mut changed = false;
        let mut watermark_advanced = false;

        for mut rec in incoming {
            normalize_sms_body(&mut rec.text);
            let dev = find_card_device(&self.devices, &rec.device_id, &rec.line_iccid);
            rec.line_label = format_record_card(
                dev,
                &rec.line_iccid,
                &rec.line_number,
                &rec.line_label,
            );
            if rec.direction == SmsDirection::Out && !self.pending_sms.is_empty() {
                if let Some(pos) = self.pending_sms.iter().position(|p| {
                    rec.seq > p.baseline_seq
                        && (p.line_iccid.is_empty()
                            || rec.line_iccid == p.line_iccid
                            || rec.line_number == p.line_iccid
                            || rec.device_id == p.device_id)
                        && rec.peer_number == p.peer_number
                        && rec.text == p.text
                }) {
                    self.pending_sms.remove(pos);
                    self.mark_pending_ops_changed();
                }
            }
            if rec.seq > self.sms_cursor.seq {
                self.sms_cursor.seq = rec.seq;
                watermark_advanced = true;
            }
            let new_key = SmsThreadKey::of(&rec);
            match self.sms.binary_search_by_key(&rec.seq, |r| r.seq) {
                Ok(idx) => {
                    if self.sms[idx] != rec {
                        let old_key = SmsThreadKey::of(&self.sms[idx]);
                        if old_key != new_key {
                            if let Some(v) = self.thread_seqs.get_mut(&old_key) {
                                if let Ok(p) = v.binary_search(&rec.seq) {
                                    v.remove(p);
                                }
                            }
                            let v = self.thread_seqs.entry(new_key.clone()).or_default();
                            if let Err(p) = v.binary_search(&rec.seq) {
                                v.insert(p, rec.seq);
                            }
                            recompute_keys.insert(old_key.clone());
                            for sub in self.subscribers.values_mut() {
                                sub.sms_dirty_threads.insert(old_key.clone());
                            }
                        }
                        recompute_keys.insert(new_key.clone());
                        for sub in self.subscribers.values_mut() {
                            sub.mark_sms_upserted(rec.seq, &new_key);
                        }
                        Arc::make_mut(&mut self.sms)[idx] = rec;
                        changed = true;
                    }
                }
                Err(idx) => {
                    let seq_list = self.thread_seqs.entry(new_key.clone()).or_default();
                    let is_tail_of_thread = seq_list.last().is_none_or(|&last| rec.seq > last);
                    match seq_list.binary_search(&rec.seq) {
                        Ok(_) => {}
                        Err(p) => seq_list.insert(p, rec.seq),
                    }

                    if is_tail_of_thread && !recompute_keys.contains(&new_key) {
                        let read_seq = self.read_seq(&new_key);
                        let summary = self
                            .thread_map
                            .entry(new_key.clone())
                            .or_insert_with_key(SmsThreadSummary::empty);
                        self.unread_total += usize::from(summary.absorb(&rec, read_seq));
                        self.threads_arc_dirty = true;
                    } else {
                        recompute_keys.insert(new_key.clone());
                    }

                    for sub in self.subscribers.values_mut() {
                        sub.mark_sms_upserted(rec.seq, &new_key);
                    }
                    added(&rec);
                    Arc::make_mut(&mut self.sms).insert(idx, rec);
                    changed = true;
                }
            }
        }

        for key in &recompute_keys {
            self.recompute_single_thread(key);
        }
        if changed {
            self.ensure_default_selection();
            self.mark_disk_dirty();
        } else if watermark_advanced {
            self.mark_disk_dirty();
        }
        changed || self.pending_sms.len() != before_pending
    }

    fn remove_sms_records_by_seq(&mut self, seqs: &[u64]) -> bool {
        if seqs.is_empty() {
            return false;
        }
        let mut affected_threads = HashSet::new();
        let mut mark_removed = |removed: &SmsRecord| {
            let key = SmsThreadKey::of(removed);
            for sub in self.subscribers.values_mut() {
                sub.mark_sms_removed(removed.seq, &key);
            }
            affected_threads.insert(key);
        };
        if let &[seq] = seqs {
            let Ok(index) = self.sms.binary_search_by_key(&seq, |record| record.seq) else {
                return false;
            };
            mark_removed(&Arc::make_mut(&mut self.sms).remove(index));
            for key in &affected_threads {
                if let Some(list) = self.thread_seqs.get_mut(key) {
                    if let Ok(pos) = list.binary_search(&seq) {
                        list.remove(pos);
                    }
                }
            }
        } else {
            let removed: HashSet<_> = seqs.iter().copied().collect();
            Arc::make_mut(&mut self.sms).retain(|record| {
                if !removed.contains(&record.seq) {
                    return true;
                }
                mark_removed(record);
                false
            });
            for key in &affected_threads {
                if let Some(list) = self.thread_seqs.get_mut(key) {
                    list.retain(|seq| !removed.contains(seq));
                }
            }
        }

        for key in &affected_threads {
            self.recompute_single_thread(key);
        }
        if !affected_threads.is_empty() {
            self.mark_disk_dirty();
        }
        !affected_threads.is_empty()
    }

    pub fn thread_sms_seqs(&self, line_iccid: &str, peer_number: &str) -> Vec<u64> {
        if !line_iccid.is_empty() {
            return self
                .thread_seqs
                .get(&SmsThreadKey {
                    line_iccid: line_iccid.to_string(),
                    peer_number: peer_number.to_string(),
                })
                .cloned()
                .unwrap_or_default();
        }
        let mut out: Vec<u64> = self
            .thread_seqs
            .iter()
            .filter(|(k, _)| k.peer_number == peer_number)
            .flat_map(|(_, v)| v.iter().copied())
            .collect();
        out.sort_unstable();
        out
    }

    /// Applies a live `HubToClient::SmsDeleted` broadcast. Returns `true` if visible UI state changed.
    pub fn apply_hub_sms_deleted(&mut self, seqs: &[u64], del_seq: u64) -> bool {
        let mut disk_changed = false;
        if del_seq > self.sms_cursor.del_seq {
            self.sms_cursor.del_seq = del_seq;
            disk_changed = true;
        }
        let ui_changed = self.remove_sms_records_by_seq(seqs);
        if disk_changed {
            self.mark_disk_dirty();
        }
        ui_changed
    }

    fn remove_call_records_by_seq(&mut self, seqs: &[u64]) -> bool {
        if seqs.is_empty() {
            return false;
        }
        let before = self.calls.len();
        let removed: HashSet<_> = seqs.iter().copied().collect();
        Arc::make_mut(&mut self.calls).retain(|record| !removed.contains(&record.seq));
        let changed = self.calls.len() != before;
        if changed {
            self.calls_changed();
            self.mark_disk_dirty();
        }
        changed
    }

    pub fn apply_hub_calls_deleted(&mut self, seqs: &[u64], del_seq: u64) -> bool {
        let mut disk_changed = false;
        if del_seq > self.call_cursor.del_seq {
            self.call_cursor.del_seq = del_seq;
            disk_changed = true;
        }
        let ui_changed = self.remove_call_records_by_seq(seqs);
        if disk_changed {
            self.mark_disk_dirty();
        }
        ui_changed
    }

    pub(crate) fn evict_sms(&mut self, floor: u64) -> bool {
        if floor > self.sms_cursor.seq {
            self.sms_cursor.seq = floor;
            self.mark_disk_dirty();
        }
        let evicted: Vec<_> = self
            .sms
            .iter()
            .take_while(|rec| rec.seq <= floor)
            .map(|rec| rec.seq)
            .collect();
        self.remove_sms_records_by_seq(&evicted)
    }

    pub(crate) fn evict_calls(&mut self, floor: u64) -> bool {
        if floor > self.call_cursor.seq {
            self.call_cursor.seq = floor;
            self.mark_disk_dirty();
        }
        let evicted: Vec<_> = self
            .calls
            .iter()
            .take_while(|rec| rec.seq <= floor)
            .map(|rec| rec.seq)
            .collect();
        self.remove_call_records_by_seq(&evicted)
    }

    pub fn apply_sms_page(&mut self, page: HistoryPage<SmsRecord>) -> bool {
        let mut shown = false;
        if page.reset {
            shown = !self.sms.is_empty();
            self.reset_sms();
        }
        shown |= self.evict_sms(page.seq_floor);
        shown |= self.apply_hub_sms_deleted(&page.deleted_seqs, page.del_seq);
        shown | self.merge_sms_with(page.records, |_| {})
    }

    /// Take in the next stretch of the hub's calls.
    pub fn apply_call_page(&mut self, page: HistoryPage<CallHistoryRecord>) -> bool {
        let mut shown = false;
        if page.reset {
            shown = !self.calls.is_empty();
            self.reset_calls();
        }
        shown |= self.evict_calls(page.seq_floor);
        shown |= self.apply_hub_calls_deleted(&page.deleted_seqs, page.del_seq);
        shown | self.merge_calls(page.records)
    }

    /// Paged query of chronological messages for one `(line_iccid, peer_number)` card conversation.
    /// `before_seq == 0` fetches the latest `limit` messages; `before_seq > 0` fetches older pages.
    pub fn thread_messages(
        &self,
        line_iccid: &str,
        peer_number: &str,
        before_seq: u64,
        limit: usize,
    ) -> ThreadSmsPage {
        let cap = limit.clamp(1, 2_000);
        let seqs_cow: Vec<u64>;
        let seqs: &[u64] = if !line_iccid.is_empty() {
            self.thread_seqs
                .get(&SmsThreadKey {
                    line_iccid: line_iccid.to_string(),
                    peer_number: peer_number.to_string(),
                })
                .map(|v| v.as_slice())
                .unwrap_or(&[])
        } else {
            seqs_cow = self.thread_sms_seqs(line_iccid, peer_number);
            &seqs_cow
        };

        let end = if before_seq == 0 {
            seqs.len()
        } else {
            seqs.partition_point(|&s| s < before_seq)
        };
        let start = end.saturating_sub(cap);
        let has_older = start > 0;
        let mut messages = Vec::with_capacity(end - start);
        for &seq in &seqs[start..end] {
            if let Ok(idx) = self.sms.binary_search_by_key(&seq, |r| r.seq) {
                messages.push(self.sms[idx].clone());
            }
        }
        ThreadSmsPage {
            line_iccid: line_iccid.to_string(),
            peer_number: peer_number.to_string(),
            messages,
            has_older,
        }
    }

    pub fn merge_calls(&mut self, incoming: Vec<CallHistoryRecord>) -> bool {
        let mut changed = false;
        let mut watermark_advanced = false;
        for mut rec in incoming {
            let dev = find_card_device(&self.devices, &rec.device_id, &rec.line_iccid);
            rec.line_label = format_record_card(
                dev,
                &rec.line_iccid,
                &rec.line_number,
                &rec.line_label,
            );
            let seq = rec.seq;
            if seq > self.call_cursor.seq {
                self.call_cursor.seq = seq;
                watermark_advanced = true;
            }
            match self.calls.binary_search_by_key(&seq, |r| r.seq) {
                Ok(idx) => {
                    if self.calls[idx] != rec {
                        Arc::make_mut(&mut self.calls)[idx] = rec;
                        changed = true;
                    }
                }
                Err(idx) => {
                    Arc::make_mut(&mut self.calls).insert(idx, rec);
                    changed = true;
                }
            }
        }
        if changed {
            self.calls_changed();
            self.mark_disk_dirty();
        } else if watermark_advanced {
            self.mark_disk_dirty();
        }
        changed
    }

    /// Refresh cached SMS/call `line_label` tags across all gateways whenever newly arrived
    /// card/profile inventory upgrades an existing card's tag (even if recorded on an older stick).
    pub(super) fn refresh_record_labels(&mut self) {
        let mut touched_threads = HashSet::new();
        if self.sms.iter().any(|r| {
            let dev = find_card_device(&self.devices, &r.device_id, &r.line_iccid);
            format_record_card(dev, &r.line_iccid, &r.line_number, &r.line_label) != r.line_label
        }) {
            let devices = &self.devices;
            for rec in Arc::make_mut(&mut self.sms) {
                let dev = find_card_device(devices, &rec.device_id, &rec.line_iccid);
                let next = format_record_card(dev, &rec.line_iccid, &rec.line_number, &rec.line_label);
                if next != rec.line_label {
                    rec.line_label = next;
                    let key = SmsThreadKey::of(rec);
                    for sub in self.subscribers.values_mut() {
                        sub.mark_sms_upserted(rec.seq, &key);
                    }
                    touched_threads.insert(key);
                }
            }
            for key in &touched_threads {
                self.recompute_single_thread(key);
            }
            self.mark_disk_dirty();
        }
        if self.calls.iter().any(|r| {
            let dev = find_card_device(&self.devices, &r.device_id, &r.line_iccid);
            format_record_card(dev, &r.line_iccid, &r.line_number, &r.line_label) != r.line_label
        }) {
            let devices = &self.devices;
            for rec in Arc::make_mut(&mut self.calls) {
                let dev = find_card_device(devices, &rec.device_id, &rec.line_iccid);
                rec.line_label = format_record_card(dev, &rec.line_iccid, &rec.line_number, &rec.line_label);
            }
            self.calls_changed();
            self.mark_disk_dirty();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::{CallDirection, ClientPlatform};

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
    fn cross_sim_self_messages_isolate_into_distinct_per_line_threads() {
        let mut st = ClientState::load(None, ClientPlatform::Macos);
        st.merge_sms(vec![
            SmsRecord {
                seq: 56,
                device_id: "uk-node".into(),
                remote_id: "56".into(),
                line_iccid: "iccid-051".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::Out,
                peer_number: "+447700900051".into(),
                text: "你是谁？".into(),
                otp_code: None,
                timestamp_sec: 1_796_747_531,
            },
            SmsRecord {
                seq: 57,
                device_id: "uk-node".into(),
                remote_id: "57".into(),
                line_iccid: "iccid-051".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::In,
                peer_number: "+447700900051".into(),
                text: "你是谁？".into(),
                otp_code: None,
                timestamp_sec: 1_796_747_531,
            },
            SmsRecord {
                seq: 58,
                device_id: "uk-node".into(),
                remote_id: "58".into(),
                line_iccid: "iccid-051".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::Out,
                peer_number: "+447700900082".into(),
                text: "hello".into(),
                otp_code: None,
                timestamp_sec: 1_796_747_562,
            },
            SmsRecord {
                seq: 59,
                device_id: "uk-node".into(),
                remote_id: "59".into(),
                line_iccid: "iccid-082".into(),
                line_number: "+447700900082".into(),
                line_label: "SIM 2".into(),
                direction: SmsDirection::In,
                peer_number: "+447700900051".into(),
                text: "hello".into(),
                otp_code: None,
                timestamp_sec: 1_796_747_562,
            },
        ]);

        let snap = st.snapshot();
        assert_eq!(
            snap.threads.len(),
            3,
            "must form 3 isolated per-SIM conversations"
        );
        let sim1_self = st.thread_messages("iccid-051", "+447700900051", 0, 50);
        assert_eq!(
            sim1_self.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![56, 57]
        );
        let sim1_to_sim2 = st.thread_messages("iccid-051", "+447700900082", 0, 50);
        assert_eq!(
            sim1_to_sim2
                .messages
                .iter()
                .map(|m| m.seq)
                .collect::<Vec<_>>(),
            vec![58]
        );
        let sim2_from_sim1 = st.thread_messages("iccid-082", "+447700900051", 0, 50);
        assert_eq!(
            sim2_from_sim1
                .messages
                .iter()
                .map(|m| m.seq)
                .collect::<Vec<_>>(),
            vec![59]
        );

        // Moving `iccid-051` from `uk-node` (Dept A) to `zte-node` (Dept B) MUST continue the
        // exact same `(iccid-051, +447700900082)` conversation rather than splitting by device_id!
        st.merge_sms(vec![SmsRecord {
            seq: 60,
            device_id: "zte-node".into(),
            remote_id: "60".into(),
            line_iccid: "iccid-051".into(),
            line_number: "+447700900051".into(),
            line_label: "VOXI".into(),
            direction: SmsDirection::Out,
            peer_number: "+447700900082".into(),
            text: "moved stick".into(),
            otp_code: None,
            timestamp_sec: 1_796_747_600,
        }]);
        assert_eq!(st.snapshot().threads.len(), 3, "swapping gateways must not split a card's thread");
        let after_move = st.thread_messages("iccid-051", "+447700900082", 0, 50);
        assert_eq!(
            after_move.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![58, 60]
        );
    }

    #[test]
    fn history_snapshot_and_batch_removal() {
        let mut state = ClientState::load(None, ClientPlatform::Ios);
        let text = "短信".repeat(80);
        let messages = (1..=10_000)
            .map(|seq| sample_sms(seq, "123", &text, None))
            .collect();
        state.merge_sms(messages);
        state.merge_calls((1..=2_000).map(|seq| sample_call(seq, "123")).collect());
        let snapshot = state.snapshot();
        assert!(Arc::ptr_eq(&state.sms, &snapshot.sms_records));
        let removed: Vec<_> = (1..=9_000).collect();
        state.apply_hub_sms_deleted(&removed, 9_000);
        assert_eq!(snapshot.unread_total, 10_000);
        assert_eq!(snapshot.sms_records[0].seq, 1);
        assert_eq!(state.snapshot().unread_total, 1_000);
        assert_eq!(state.snapshot().threads[0].last_seq, 10_000);
    }

    #[test]
    fn crlf_multiline_carrier_sms_normalizes_body_and_flattens_thread_summary_single_line() {
        let mut st = ClientState::load(None, ClientPlatform::Macos);
        let raw_10001 = "【中国电信】尊敬的客户，截至26年12月10日20时，您的号码13800138001本月已产生话费总额为169.00元。\r\n100 查流量\r\n108 查套餐使用情况\r\n8 办理流量包";
        st.merge_sms(vec![SmsRecord {
            seq: 30,
            device_id: "1d2b8f2554679a07".into(),
            remote_id: "1776220460_1".into(),
            line_iccid: "89860300000000000101".into(),
            line_number: "+8613800138001".into(),
            line_label: "SIM 1".into(),
            direction: SmsDirection::In,
            peer_number: "10001".into(),
            text: raw_10001.into(),
            otp_code: None,
            timestamp_sec: 1_796_906_760,
        }]);
        let snap = st.snapshot();
        assert_eq!(snap.sms_records.len(), 1);
        assert!(
            !snap.sms_records[0].text.contains('\r'),
            "stored SMS record body must normalize CRLF to canonical LF"
        );
        assert!(snap.sms_records[0].text.contains("\n100 查流量\n108 查套餐使用情况"));
        assert_eq!(snap.threads.len(), 1);
        let preview = &snap.threads[0].last_text;
        assert!(
            !preview.contains('\r') && !preview.contains('\n'),
            "SmsThreadSummary.last_text must be single-line across platforms: {preview:?}"
        );
        assert!(preview.contains("169.00元。 100 查流量 108 查套餐使用情况"));
    }

    #[test]
    fn the_conversation_on_screen_is_read_and_no_other() {
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        let sub = st.subscribe_ui();
        st.merge_sms(vec![
            sample_sms(1, "10086", "Bill", None),
            sample_sms(2, "10086", "Promo", None),
            sample_sms(3, "Apple", "Code 123456", Some("123456")),
        ]);
        let _ = st.pull_ui_patch(sub);
        let key = |peer: &str| SmsThreadKey {
            line_iccid: "894410".into(),
            peer_number: peer.into(),
        };
        let read = |peer: &str, seq| ThreadRead { thread: key(peer), seq };
        let unread = |st: &mut ClientState| {
            let snap = st.snapshot();
            let of = |peer: &str| snap.threads.iter().find(|t| t.peer_number == peer).map_or(0, |t| t.unread_count);
            (snap.unread_total, of("Apple"), of("10086"))
        };
        assert_eq!(unread(&mut st), (3, 1, 2));

        // Nothing is on screen, and nothing is read. Apple's conversation is opened: it is
        // read as far as it goes, and a subscriber is told of that conversation alone.
        assert!(st.read_viewed().is_empty());
        st.viewed_thread = Some(key("Apple"));
        assert_eq!(st.read_viewed(), [read("Apple", 3)]);
        assert!(st.read_viewed().is_empty(), "it is read already");
        assert_eq!(unread(&mut st), (2, 0, 2));
        let patch = st.pull_ui_patch(sub).sms.expect("the conversation changed");
        assert_eq!((patch.unread_total, patch.upserted_threads.len()), (2, 1));
        assert_eq!((patch.upserted_threads[0].peer_number.as_str(), patch.upserted_threads[0].unread_count), ("Apple", 0));

        // A text that comes to it while it is on screen is read as well; one of the user's
        // own leaves nothing to read.
        st.merge_sms(vec![sample_sms(4, "Apple", "Code 654321", Some("654321"))]);
        assert_eq!(st.read_viewed(), [read("Apple", 4)]);
        st.merge_sms(vec![SmsRecord {
            direction: SmsDirection::Out,
            ..sample_sms(5, "Apple", "Thanks", None)
        }]);
        assert!(st.read_viewed().is_empty());

        // Another client read the other conversation as far as its first text: a mark moves
        // forward, and never back.
        assert!(st.advance_reads(&[read("10086", 1)]));
        assert!(!st.advance_reads(&[read("10086", 1), read("Apple", 2)]));
        assert_eq!(unread(&mut st), (1, 0, 1));

        // A key without a card stands for the peer's conversations on every card.
        st.viewed_thread = Some(SmsThreadKey {
            line_iccid: String::new(),
            peer_number: "10086".into(),
        });
        assert_eq!(st.read_viewed(), [read("10086", 2)]);
        assert_eq!(unread(&mut st), (0, 0, 0));

        // With the last text of a conversation goes its mark: what comes from that peer
        // next is unread.
        st.apply_hub_sms_deleted(&[3, 4, 5], 1);
        assert!(!st.reads.contains_key(&key("Apple")));
        st.viewed_thread = None;
        st.merge_sms(vec![sample_sms(6, "Apple", "Code 111111", Some("111111"))]);
        assert_eq!(unread(&mut st), (1, 1, 0));
    }

    #[test]
    fn a_link_to_the_hub_brings_both_sides_to_the_further_read_mark() {
        let mut st = ClientState::load(None, ClientPlatform::Ios);
        let read = |peer: &str, seq| ThreadRead {
            thread: SmsThreadKey {
                line_iccid: "894410".into(),
                peer_number: peer.into(),
            },
            seq,
        };
        assert!(st.begin_history_sync("store", &[]).is_empty());
        st.merge_sms((1..=4).map(|seq| sample_sms(seq, if seq % 2 == 0 { "10086" } else { "Apple" }, "x", None)).collect());
        // Read here, with no link: Apple as far as 3, 10086 as far as 2.
        st.advance_reads(&[read("Apple", 3), read("10086", 2)]);

        // The hub has Apple as far as 1 and 10086 as far as 4 (another client read it): it
        // is told of the one this client is ahead with, and the other is taken from it.
        assert_eq!(st.begin_history_sync("store", &[read("Apple", 1), read("10086", 4)]), [read("Apple", 3)]);
        assert_eq!(st.snapshot().unread_total, 0);

        // Another store: what was held of the old one goes, its read marks too.
        assert!(st.begin_history_sync("another", &[read("Apple", 9)]).is_empty());
        assert_eq!((st.snapshot().sms_records.len(), st.reads.len()), (0, 1));
    }
}
