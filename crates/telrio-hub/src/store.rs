//! What the hub keeps, in a `redb` database (`hub.redb`): the texts and the calls of all
//! nodes, the trail of the ones that were deleted, how far each conversation has been read,
//! and where to push to.
//!
//! The records are few and small, so the working copy is in memory and the database is
//! written through: it is read once, at start.
//!
//! Texts and calls are kept the same way, each on a `Shelf`. A record gets a sequence number
//! as it comes in, and clients follow a shelf by that number. A record that is deleted leaves
//! a `Tombstone`, numbered in the order of the deletions: a client follows those by a number
//! of their own, and the node the record came from is told by the id it knows it by.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::path::Path;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use telrio_proto::otp::extract_otp;
use telrio_proto::{
    generate_epoch_hex, record_id_newer, records_in_frame, CallHistoryRecord, ClientSlot,
    DeviceCallRecord, DeviceSmsRecord, DeviceStatus, HistoryCursor, HistoryPage, SmsDirection,
    SmsRecord, SmsThreadKey, ThreadRead, UpdateStatus, RECORD_FRAME_BYTES,
};
use thiserror::Error;

const META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("meta");
const META_STR_TABLE: TableDefinition<&str, &str> = TableDefinition::new("meta_str");
const PUSH_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("push_regs");
const SLOT_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("client_slots");
const DEVICES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("devices");
const DEVICE_NAMES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("device_names");
/// `"sms/<device>"` and `"calls/<device>"` -> the id of the newest record taken from that
/// node. Kept apart from the records, which can be deleted: a node is never asked again for
/// what the hub has had.
const WATERMARK_TABLE: TableDefinition<&str, &str> = TableDefinition::new("watermarks");
/// `(line_iccid, peer_number)` of a conversation (`SmsThreadKey`) -> the sequence number of
/// the newest of its texts that has been read.
const READS_TABLE: TableDefinition<(&str, &str), u64> = TableDefinition::new("sms_thread_reads");
const KEY_STORE_EPOCH: &str = "store_epoch";

/// Deletions a client is told of in one page.
const PAGE_DELETIONS: usize = 512;

/// What one kind of record goes by in the database.
struct Names {
    records: TableDefinition<'static, u64, &'static [u8]>,
    /// `del_seq -> (seq, device_id, remote_id)` of a deleted record.
    deleted: TableDefinition<'static, u64, (u64, &'static str, &'static str)>,
    next_seq: &'static str,
    seq_floor: &'static str,
    next_del_seq: &'static str,
    del_floor: &'static str,
    /// What a device's key in `WATERMARK_TABLE` begins with.
    watermark: &'static str,
}

const SMS: Names = Names {
    records: TableDefinition::new("sms"),
    deleted: TableDefinition::new("sms_deleted"),
    next_seq: "next_sms_seq",
    seq_floor: "sms_seq_floor",
    next_del_seq: "next_sms_del_seq",
    del_floor: "sms_del_floor",
    watermark: "sms",
};

const CALLS: Names = Names {
    records: TableDefinition::new("calls"),
    deleted: TableDefinition::new("calls_deleted"),
    next_seq: "next_call_seq",
    seq_floor: "call_seq_floor",
    next_del_seq: "next_call_del_seq",
    del_floor: "call_del_floor",
    watermark: "calls",
};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("redb error: {0}")]
    Redb(String),
}

impl From<redb::DatabaseError> for StoreError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Redb(e.to_string())
    }
}
impl From<redb::TransactionError> for StoreError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Redb(e.to_string())
    }
}
impl From<redb::TableError> for StoreError {
    fn from(e: redb::TableError) -> Self {
        Self::Redb(e.to_string())
    }
}
impl From<redb::StorageError> for StoreError {
    fn from(e: redb::StorageError) -> Self {
        Self::Redb(e.to_string())
    }
}
impl From<redb::CommitError> for StoreError {
    fn from(e: redb::CommitError) -> Self {
        Self::Redb(e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushRegistration {
    pub client_id: String,
    pub bundle_id: String,
    pub apns_voip_token: Option<String>,
    pub apns_alert_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voip_relay_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_relay_ticket: Option<String>,
    pub sandbox: bool,
    pub updated_unix_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlotOwner {
    pub client_id: String,
    pub client_name: String,
}

#[derive(Debug, Clone, Copy)]
pub struct HubStoreConfig {
    pub max_sms_records: usize,
    pub max_call_records: usize,
    /// How many deletions are remembered. A client that was away for more of them than
    /// that cannot be told what went, and takes the history from the beginning again.
    pub max_sms_tombstones: usize,
    pub max_call_tombstones: usize,
}

impl Default for HubStoreConfig {
    fn default() -> Self {
        Self {
            max_sms_records: 10_000,
            max_call_records: 2_000,
            max_sms_tombstones: 20_000,
            max_call_tombstones: 4_000,
        }
    }
}

/// A record on a shelf.
pub trait Kept: Serialize + DeserializeOwned + Clone {
    fn seq(&self) -> u64;
    fn device_id(&self) -> &str;
    fn remote_id(&self) -> &str;
}

impl Kept for SmsRecord {
    fn seq(&self) -> u64 {
        self.seq
    }
    fn device_id(&self) -> &str {
        &self.device_id
    }
    fn remote_id(&self) -> &str {
        &self.remote_id
    }
}

impl Kept for CallHistoryRecord {
    fn seq(&self) -> u64 {
        self.seq
    }
    fn device_id(&self) -> &str {
        &self.device_id
    }
    fn remote_id(&self) -> &str {
        &self.remote_id
    }
}

/// What is left of a deleted record: enough to tell a client (which knows it by `seq`) and
/// the node it came from (which knows it by `remote_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    pub del_seq: u64,
    pub seq: u64,
    pub device_id: String,
    pub remote_id: String,
}

/// What a deletion took.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Deleted {
    /// The sequence numbers of the records that went, in order.
    pub seqs: Vec<u64>,
    /// The number of the newest deletion there is now.
    pub del_seq: u64,
    /// `device_id -> ` the ids its node knows them by.
    pub by_device: HashMap<String, Vec<String>>,
}

/// One kind of record: the ones held, in the order of their sequence numbers, and the trail
/// of the ones deleted.
pub struct Shelf<R> {
    names: &'static Names,
    cap: usize,
    tomb_cap: usize,
    records: Vec<R>,
    next_seq: u64,
    /// Highest `seq` evicted without a tombstone due to `cap` ring overflow (`0`: none evicted).
    seq_floor: u64,
    /// `(device_id, remote_id)` of the records held.
    held: HashSet<(String, String)>,
    /// The deletions that are remembered, oldest first: `del_floor + 1 ..= next_del_seq - 1`.
    tombs: VecDeque<Tombstone>,
    next_del_seq: u64,
    /// The newest deletion that is no longer remembered; `0`: all of them are.
    del_floor: u64,
    /// `(device_id, remote_id)` of the deletions that are remembered.
    gone: HashSet<(String, String)>,
    /// `device_id -> ` the id of the newest record taken from that node.
    watermarks: HashMap<String, String>,
}

impl<R: Kept> Shelf<R> {
    fn load(
        rtxn: &ReadTransaction,
        names: &'static Names,
        cap: usize,
        tomb_cap: usize,
    ) -> Result<Self, StoreError> {
        let meta = rtxn.open_table(META_TABLE)?;
        let number = |key: &str, least: u64| -> Result<u64, StoreError> {
            Ok(meta.get_owned(key)?.map(|g| g.value()).unwrap_or(least).max(least))
        };
        let mut shelf = Self {
            names,
            cap,
            tomb_cap,
            records: Vec::new(),
            next_seq: number(names.next_seq, 1)?,
            seq_floor: number(names.seq_floor, 0)?,
            held: HashSet::new(),
            tombs: VecDeque::new(),
            next_del_seq: number(names.next_del_seq, 1)?,
            del_floor: number(names.del_floor, 0)?,
            gone: HashSet::new(),
            watermarks: HashMap::new(),
        };
        for item in rtxn.open_table(names.records)?.iter()? {
            let rec: R = serde_json::from_slice(item?.1.value())?;
            shelf.next_seq = shelf.next_seq.max(rec.seq() + 1);
            shelf.held.insert((rec.device_id().to_string(), rec.remote_id().to_string()));
            // What the records that are left suggest; what was written down wins, below.
            shelf.watermarks.insert(rec.device_id().to_string(), rec.remote_id().to_string());
            shelf.records.push(rec);
        }
        for item in rtxn.open_table(names.deleted)?.iter()? {
            let (key, value) = item?;
            let (seq, device_id, remote_id) = value.value();
            let tomb = Tombstone {
                del_seq: key.value(),
                seq,
                device_id: device_id.to_string(),
                remote_id: remote_id.to_string(),
            };
            shelf.next_del_seq = shelf.next_del_seq.max(tomb.del_seq + 1);
            shelf.gone.insert((tomb.device_id.clone(), tomb.remote_id.clone()));
            shelf.tombs.push_back(tomb);
        }
        // Whatever number was written down, nothing before the oldest one kept is remembered.
        let oldest_kept = shelf.tombs.front().map_or(shelf.next_del_seq, |t| t.del_seq);
        shelf.del_floor = shelf.del_floor.max(oldest_kept - 1);

        let prefix = format!("{}/", names.watermark);
        for item in rtxn.open_table(WATERMARK_TABLE)?.iter()? {
            let (key, value) = item?;
            if let Some(device) = key.value().strip_prefix(&prefix) {
                shelf.watermarks.insert(device.to_string(), value.value().to_string());
            }
        }
        Ok(shelf)
    }

    /// The records after `seq`, in order.
    pub fn since(&self, seq: u64) -> &[R] {
        &self.records[self.records.partition_point(|r| r.seq() <= seq)..]
    }

    /// The deletions after `del_seq`, in order.
    pub fn deletions_since(&self, del_seq: u64) -> impl Iterator<Item = &Tombstone> {
        self.tombs.range(self.tombs.partition_point(|t| t.del_seq <= del_seq)..)
    }

    /// The newest sequence number ever given out, whether or not its record is still there.
    pub fn assigned_seq(&self) -> u64 {
        self.next_seq - 1
    }

    pub fn latest_del_seq(&self) -> u64 {
        self.next_del_seq - 1
    }

    pub fn del_floor(&self) -> u64 {
        self.del_floor
    }

    pub fn seq_floor(&self) -> u64 {
        self.seq_floor
    }

    /// The id of the newest record taken from a node.
    pub fn watermark(&self, device_id: &str) -> Option<String> {
        self.watermarks.get(device_id).cloned()
    }

    /// The next stretch of the shelf for a client that has followed it to `cursor`, and
    /// whether there are more records after it. Without `with_records` only the deletions
    /// are told (the frame is taken up by something else).
    pub fn page(&self, cursor: HistoryCursor, with_records: bool) -> HistoryPage<R> {
        let reset = cursor.seq > self.assigned_seq()
            || cursor.del_seq > self.latest_del_seq()
            || (cursor.seq > 0 && cursor.del_seq < self.del_floor)
            || (cursor.seq > 0 && cursor.seq < self.seq_floor);
        let fresh = reset || (cursor.seq == 0 && cursor.del_seq == 0);
        let (from, deleted_seqs, del_seq) = match fresh {
            // From the beginning there is nothing to take back: what went is not sent at all.
            true => (0, Vec::new(), self.latest_del_seq()),
            false => {
                let told: Vec<&Tombstone> = self.deletions_since(cursor.del_seq).take(PAGE_DELETIONS).collect();
                let del_seq = told.last().map_or(cursor.del_seq, |t| t.del_seq);
                (cursor.seq, told.iter().map(|t| t.seq).collect(), del_seq)
            }
        };
        let records = if with_records { self.since(from) } else { &[] };
        let fit = records_in_frame(records, RECORD_FRAME_BYTES);
        HistoryPage {
            seq_floor: self.seq_floor,
            records: records[..fit].to_vec(),
            deleted_seqs,
            del_seq,
            reset,
            more: fit < self.since(from).len() || del_seq < self.latest_del_seq(),
        }
    }

    /// Take in what a node offers, giving each record the next sequence number. What the
    /// shelf holds already is passed over, and so is what was deleted from it: a record
    /// that went does not come back. Returns the records taken in.
    fn ingest<D>(
        &mut self,
        db: &Database,
        device_id: &str,
        offered: Vec<D>,
        remote_id: impl Fn(&D) -> &str,
        make: impl Fn(u64, D) -> R,
    ) -> Result<Vec<R>, StoreError> {
        let mut staged: Vec<(R, Vec<u8>)> = Vec::new();
        let mut in_batch = HashSet::new();
        let mut seq = self.next_seq;
        for d in offered {
            let key = (device_id.to_string(), remote_id(&d).to_string());
            // Native IDs are monotonic. Adapter-defined opaque IDs can arrive in any
            // order and are deduplicated by identity instead of this numeric watermark.
            let numeric = |id: &str| id.split_once('_')
                .is_some_and(|(ts, n)| ts.parse::<u64>().is_ok() && n.parse::<u32>().is_ok());
            let already_received = self.watermarks.get(device_id)
                .is_some_and(|mark| numeric(&key.1) && numeric(mark) && !record_id_newer(&key.1, mark));
            if already_received || self.held.contains(&key) || self.gone.contains(&key) || !in_batch.insert(key) {
                continue;
            }
            let rec = make(seq, d);
            seq += 1;
            let encoded = serde_json::to_vec(&rec)?;
            staged.push((rec, encoded));
        }
        if staged.is_empty() {
            return Ok(Vec::new());
        }

        // More than the shelf holds: the oldest go, the ones just offered included.
        let over = (self.records.len() + staged.len()).saturating_sub(self.cap);
        let drop_held = over.min(self.records.len());
        let drop_staged = over - drop_held;
        let mut next_seq_floor = self.seq_floor;
        for old in &self.records[..drop_held] {
            next_seq_floor = next_seq_floor.max(old.seq());
        }
        for (rec, _) in &staged[..drop_staged] {
            next_seq_floor = next_seq_floor.max(rec.seq());
        }
        let newest = staged.iter().map(|(rec, _)| rec.remote_id()).fold("", |best, id| match record_id_newer(id, best) {
            true => id,
            false => best,
        });
        let watermark = match self.watermarks.get(device_id) {
            Some(old) if !record_id_newer(newest, old) => None,
            _ => Some(newest.to_string()),
        };

        let wtxn = db.begin_write()?;
        {
            let mut table = wtxn.open_table(self.names.records)?;
            for old in &self.records[..drop_held] {
                table.remove(&old.seq())?;
            }
            for (rec, bytes) in &staged[drop_staged..] {
                table.insert(&rec.seq(), bytes.as_slice())?;
            }
            let mut meta = wtxn.open_table(META_TABLE)?;
            meta.insert(self.names.next_seq, &seq)?;
            if next_seq_floor > self.seq_floor {
                meta.insert(self.names.seq_floor, &next_seq_floor)?;
            }
            if let Some(watermark) = &watermark {
                let key = format!("{}/{device_id}", self.names.watermark);
                wtxn.open_table(WATERMARK_TABLE)?.insert(key.as_str(), watermark.as_str())?;
            }
        }
        wtxn.commit()?;

        for old in self.records.drain(..drop_held) {
            self.held.remove(&(old.device_id().to_string(), old.remote_id().to_string()));
        }
        self.next_seq = seq;
        self.seq_floor = next_seq_floor;
        if let Some(watermark) = watermark {
            self.watermarks.insert(device_id.to_string(), watermark);
        }
        let mut added = Vec::with_capacity(staged.len().saturating_sub(drop_staged));
        for (at, (rec, _)) in staged.into_iter().enumerate() {
            if at >= drop_staged {
                self.held.insert((device_id.to_string(), rec.remote_id().to_string()));
                self.records.push(rec.clone());
                added.push(rec);
            }
        }
        Ok(added)
    }

    /// Delete the records with these sequence numbers, leaving a tombstone for each.
    fn delete(&mut self, db: &Database, seqs: &HashSet<u64>) -> Result<Deleted, StoreError> {
        let first_del = self.next_del_seq;
        let new: Vec<Tombstone> = (self.records.iter().filter(|r| seqs.contains(&r.seq())))
            .zip(first_del..)
            .map(|(r, del_seq)| Tombstone {
                del_seq,
                seq: r.seq(),
                device_id: r.device_id().to_string(),
                remote_id: r.remote_id().to_string(),
            })
            .collect();
        if new.is_empty() {
            return Ok(Deleted {
                del_seq: self.latest_del_seq(),
                ..Deleted::default()
            });
        }

        // More than are remembered: the oldest are forgotten, of the new ones too if need be.
        let over = (self.tombs.len() + new.len()).saturating_sub(self.tomb_cap);
        let forget_old = over.min(self.tombs.len());
        let forget_new = over - forget_old;
        let next_del_seq = first_del + new.len() as u64;
        let del_floor = match over {
            0 => self.del_floor,
            _ if forget_new > 0 => first_del + forget_new as u64 - 1,
            _ => self.tombs[forget_old - 1].del_seq,
        };

        let wtxn = db.begin_write()?;
        {
            let mut records = wtxn.open_table(self.names.records)?;
            let mut deleted = wtxn.open_table(self.names.deleted)?;
            for tomb in &new {
                records.remove(&tomb.seq)?;
            }
            for old in self.tombs.range(..forget_old) {
                deleted.remove(&old.del_seq)?;
            }
            for tomb in &new[forget_new..] {
                deleted.insert(&tomb.del_seq, &(tomb.seq, tomb.device_id.as_str(), tomb.remote_id.as_str()))?;
            }
            let mut meta = wtxn.open_table(META_TABLE)?;
            meta.insert(self.names.next_del_seq, &next_del_seq)?;
            meta.insert(self.names.del_floor, &del_floor)?;
        }
        wtxn.commit()?;

        self.records.retain(|r| !seqs.contains(&r.seq()));
        for old in self.tombs.drain(..forget_old) {
            self.gone.remove(&(old.device_id, old.remote_id));
        }
        (self.next_del_seq, self.del_floor) = (next_del_seq, del_floor);
        let mut out = Deleted {
            del_seq: self.latest_del_seq(),
            ..Deleted::default()
        };
        for (at, tomb) in new.into_iter().enumerate() {
            self.held.remove(&(tomb.device_id.clone(), tomb.remote_id.clone()));
            out.seqs.push(tomb.seq);
            out.by_device.entry(tomb.device_id.clone()).or_default().push(tomb.remote_id.clone());
            if at >= forget_new {
                self.gone.insert((tomb.device_id.clone(), tomb.remote_id.clone()));
                self.tombs.push_back(tomb);
            }
        }
        Ok(out)
    }

    /// Of the records a node holds (see `AgentToHub::HistoryHeld`), the ones that are gone
    /// here: deleted while the node was away, for the node to be told.
    pub fn gone_among(&self, device_id: &str, held: &[String]) -> Vec<String> {
        let gone_here = |id: &&String| {
            let key = (device_id.to_string(), id.to_string());
            // It holds after the trail of a deletion has been forgotten too: what the hub
            // has had from the node and holds no longer, the node is to let go of as well.
            self.gone.contains(&key) || (self.watermarks.get(device_id)
                .is_some_and(|mark| !record_id_newer(id, mark)) && !self.held.contains(&key))
        };
        held.iter().filter(gone_here).cloned().collect()
    }
}

pub struct HubStore {
    db: Database,
    epoch: String,
    pub sms: Shelf<SmsRecord>,
    pub calls: Shelf<CallHistoryRecord>,
    reads: HashMap<SmsThreadKey, u64>,
    push_regs: Vec<PushRegistration>,
    slot_owners: HashMap<ClientSlot, SlotOwner>,
    devices: HashMap<String, DeviceStatus>,
    device_names: HashMap<String, String>,
}

impl HubStore {
    pub fn open(dir: impl AsRef<Path>, cfg: HubStoreConfig) -> Result<Self, StoreError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        let db_path = dir.join("hub.redb");
        #[cfg(unix)]
        {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(true).mode(0o600);
            let file = options.open(&db_path)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let db = Database::create(&db_path)?;

        // Every table (and the immutable store instance epoch) is there before anything is read.
        let epoch = {
            let wtxn = db.begin_write()?;
            wtxn.open_table(META_TABLE)?;
            let epoch = {
                let mut meta_str = wtxn.open_table(META_STR_TABLE)?;
                let current = meta_str.get(KEY_STORE_EPOCH)?.map(|value| value.value().to_owned());
                if let Some(epoch) = current {
                    epoch
                } else {
                    let generated = generate_epoch_hex();
                    meta_str.insert(KEY_STORE_EPOCH, generated.as_str())?;
                    generated
                }
            };
            wtxn.open_table(PUSH_TABLE)?;
            wtxn.open_table(SLOT_TABLE)?;
            wtxn.open_table(DEVICES_TABLE)?;
            wtxn.open_table(DEVICE_NAMES_TABLE)?;
            wtxn.open_table(WATERMARK_TABLE)?;
            wtxn.open_table(READS_TABLE)?;
            for names in [&SMS, &CALLS] {
                wtxn.open_table(names.records)?;
                wtxn.open_table(names.deleted)?;
            }
            wtxn.commit()?;
            epoch
        };

        let rtxn = db.begin_read()?;
        let mut sms: Shelf<SmsRecord> = Shelf::load(&rtxn, &SMS, cfg.max_sms_records, cfg.max_sms_tombstones)?;
        let mut calls: Shelf<CallHistoryRecord> = Shelf::load(&rtxn, &CALLS, cfg.max_call_records, cfg.max_call_tombstones)?;
        let mut reads = HashMap::new();
        for item in rtxn.open_table(READS_TABLE)?.iter()? {
            let (key, seq) = item?;
            let (line_iccid, peer_number) = key.value();
            let thread = SmsThreadKey {
                line_iccid: line_iccid.to_string(),
                peer_number: peer_number.to_string(),
            };
            reads.insert(thread, seq.value());
        }
        let mut push_regs = Vec::new();
        for item in rtxn.open_table(PUSH_TABLE)?.iter()? {
            push_regs.push(serde_json::from_slice(item?.1.value())?);
        }
        let mut slot_owners = HashMap::new();
        for item in rtxn.open_table(SLOT_TABLE)?.iter()? {
            let (k, v) = item?;
            if let Some(slot) = ClientSlot::from_key(k.value()) {
                if let Ok(owner) = serde_json::from_slice::<SlotOwner>(v.value()) {
                    slot_owners.insert(slot, owner);
                }
            }
        }
        let mut device_names = HashMap::new();
        for item in rtxn.open_table(DEVICE_NAMES_TABLE)?.iter()? {
            let (k, v) = item?;
            let name = v.value().trim();
            if !k.value().is_empty() && !name.is_empty() {
                device_names.insert(k.value().to_string(), name.to_string());
            }
        }
        let mut devices = HashMap::new();
        for item in rtxn.open_table(DEVICES_TABLE)?.iter()? {
            let (k, v) = item?;
            if let Ok(mut dev) = serde_json::from_slice::<DeviceStatus>(v.value()) {
                dev.device_id = k.value().to_string();
                if let Some(custom) = device_names.get(&dev.device_id) {
                    dev.device_name.clone_from(custom);
                }
                dev.online = false;
                dev.active_calls.clear();
                dev.boot_id = 0;
                dev.state_rev = 0;
                dev.normalize_cards();
                devices.insert(dev.device_id.clone(), dev);
            }
        }
        // Physical UICC / eUICC chips cannot exist in two gateways at once: if two persisted
        // offline gateways claim the same chip, only the more recently seen gateway keeps it.
        let ordered_ids: Vec<String> = {
            let mut v: Vec<(&String, u64)> = devices
                .iter()
                .map(|(id, d)| (id, d.last_seen_unix_sec))
                .collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            v.into_iter().map(|(id, _)| id.clone()).collect()
        };
        for i in 0..ordered_ids.len() {
            let newer_slot = devices[&ordered_ids[i]].card_slot.clone();
            if !newer_slot.has_usable_card() {
                continue;
            }
            for older_id in &ordered_ids[i + 1..] {
                if let Some(older) = devices.get_mut(older_id) {
                    if older.card_slot.shares_physical_chip(&newer_slot) {
                        older.card_slot = telrio_proto::CardSlot::Empty;
                        older.lines.clear();
                        older.home_iccid.clear();
                    }
                }
            }
        }
        let dev_list: Vec<DeviceStatus> = devices.values().cloned().collect();
        for rec in &mut sms.records {
            telrio_proto::sanitize_record_card(
                telrio_proto::find_card_device(&dev_list, &rec.device_id, &rec.line_iccid),
                &rec.line_iccid,
                &mut rec.line_number,
                &mut rec.line_label,
            );
        }
        for rec in &mut calls.records {
            telrio_proto::sanitize_record_card(
                telrio_proto::find_card_device(&dev_list, &rec.device_id, &rec.line_iccid),
                &rec.line_iccid,
                &mut rec.line_number,
                &mut rec.line_label,
            );
        }
        drop(rtxn);

        Ok(Self {
            db,
            epoch,
            sms,
            calls,
            reads,
            push_regs,
            slot_owners,
            devices,
            device_names,
        })
    }

    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    pub fn persisted_devices(&self) -> &HashMap<String, DeviceStatus> {
        &self.devices
    }

    pub fn custom_device_name(&self, device_id: &str) -> Option<&str> {
        self.device_names.get(device_id).map(String::as_str)
    }

    /// Persist (or clear when `name` is empty) a user-chosen gateway display name.
    pub fn set_device_name(&mut self, device_id: &str, name: &str) -> Result<bool, StoreError> {
        if device_id.is_empty() {
            return Ok(false);
        }
        let trimmed = name.trim();
        if trimmed.is_empty() {
            if !self.device_names.contains_key(device_id) {
                return Ok(false);
            }
            let wtxn = self.db.begin_write()?;
            wtxn.open_table(DEVICE_NAMES_TABLE)?.remove(device_id)?;
            wtxn.commit()?;
            self.device_names.remove(device_id);
            return Ok(true);
        }
        if self
            .device_names
            .get(device_id)
            .is_some_and(|cur| cur == trimmed)
        {
            return Ok(false);
        }
        let wtxn = self.db.begin_write()?;
        wtxn.open_table(DEVICE_NAMES_TABLE)?
            .insert(device_id, trimmed)?;
        wtxn.commit()?;
        self.device_names
            .insert(device_id.to_string(), trimmed.to_string());
        Ok(true)
    }

    /// Persist gateway inventory metadata only when durable card/line/radio configuration changed
    /// (zero disk I/O on battery percentage ticks or transient call phases).
    pub fn upsert_device_inventory(&mut self, device: &DeviceStatus) -> Result<bool, StoreError> {
        if device.device_id.is_empty() {
            return Ok(false);
        }
        if self
            .devices
            .get(&device.device_id)
            .is_some_and(|prev| prev.same_persistent_inventory(device))
        {
            return Ok(false);
        }
        let mut clean = device.clone();
        clean.online = false;
        clean.active_calls.clear();
        clean.boot_id = 0;
        clean.state_rev = 0;
        clean.update = UpdateStatus::default();
        let encoded = serde_json::to_vec(&clean)?;
        let wtxn = self.db.begin_write()?;
        wtxn.open_table(DEVICES_TABLE)?
            .insert(clean.device_id.as_str(), encoded.as_slice())?;
        wtxn.commit()?;
        self.devices.insert(clean.device_id.clone(), clean);
        Ok(true)
    }

    /// The ids of the newest text and call taken from a node.
    pub fn agent_watermarks(&self, device_id: &str) -> (Option<String>, Option<String>) {
        (self.sms.watermark(device_id), self.calls.watermark(device_id))
    }

    /// Take in the texts a node offers; the ones that are new are returned.
    pub fn ingest_device_sms(&mut self, device_id: &str, records: Vec<DeviceSmsRecord>) -> Result<Vec<SmsRecord>, StoreError> {
        let before_floor = self.sms.seq_floor();
        let dev = self.devices.get(device_id);
        let make = |seq, mut r: DeviceSmsRecord| {
            telrio_proto::sanitize_record_card(
                dev,
                &r.line_iccid,
                &mut r.line_number,
                &mut r.line_label,
            );
            SmsRecord {
                seq,
                device_id: device_id.to_string(),
                otp_code: (r.direction == SmsDirection::In).then(|| extract_otp(&r.text)).flatten(),
                remote_id: r.remote_id,
                line_iccid: r.line_iccid,
                line_number: r.line_number,
                line_label: r.line_label,
                direction: r.direction,
                peer_number: r.peer_number,
                text: r.text,
                timestamp_sec: r.timestamp_sec,
            }
        };
        let added = self.sms.ingest(&self.db, device_id, records, |r| &r.remote_id, make)?;
        if self.sms.seq_floor() > before_floor {
            self.forget_reads_of_gone_threads();
        }
        Ok(added)
    }

    pub fn ingest_device_calls(
        &mut self,
        device_id: &str,
        records: Vec<DeviceCallRecord>,
    ) -> Result<Vec<CallHistoryRecord>, StoreError> {
        let dev = self.devices.get(device_id);
        let make = |seq, mut r: DeviceCallRecord| {
            telrio_proto::sanitize_record_card(
                dev,
                &r.line_iccid,
                &mut r.line_number,
                &mut r.line_label,
            );
            CallHistoryRecord {
                seq,
                device_id: device_id.to_string(),
                remote_id: r.remote_id,
                line_iccid: r.line_iccid,
                line_number: r.line_number,
                line_label: r.line_label,
                direction: r.direction,
                peer_number: r.peer_number,
                duration_sec: r.duration_sec,
                answered: r.answered,
                timestamp_sec: r.timestamp_sec,
            }
        };
        self.calls.ingest(&self.db, device_id, records, |r| &r.remote_id, make)
    }

    pub fn delete_sms(&mut self, seqs: &[u64]) -> Result<Deleted, StoreError> {
        let deleted = self.sms.delete(&self.db, &seqs.iter().copied().collect())?;
        if !deleted.seqs.is_empty() {
            self.forget_reads_of_gone_threads();
        }
        Ok(deleted)
    }

    pub fn delete_calls(&mut self, seqs: &[u64]) -> Result<Deleted, StoreError> {
        self.calls.delete(&self.db, &seqs.iter().copied().collect())
    }

    /// How far each conversation has been read.
    pub fn reads(&self) -> Vec<ThreadRead> {
        let read = |(thread, &seq): (&SmsThreadKey, &u64)| ThreadRead {
            thread: thread.clone(),
            seq,
        };
        self.reads.iter().map(read).collect()
    }

    /// The conversations named have been read as far as each mark says. A mark only moves
    /// forward, and no further than the newest text its conversation has; the ones that
    /// moved are returned, as they stand now.
    pub fn advance_reads(&mut self, reads: &[ThreadRead]) -> Result<Vec<ThreadRead>, StoreError> {
        let mut moved: HashMap<&SmsThreadKey, u64> = HashMap::new();
        for read in reads {
            let Some(newest) = self.sms.records.iter().rev().find(|r| read.thread.holds(r)) else {
                continue;
            };
            let seq = read.seq.min(newest.seq);
            let had = moved.get(&read.thread).or_else(|| self.reads.get(&read.thread));
            if had.is_none_or(|&had| seq > had) {
                moved.insert(&read.thread, seq);
            }
        }
        if moved.is_empty() {
            return Ok(Vec::new());
        }
        let wtxn = self.db.begin_write()?;
        {
            let mut table = wtxn.open_table(READS_TABLE)?;
            for (thread, seq) in &moved {
                table.insert((thread.line_iccid.as_str(), thread.peer_number.as_str()), seq)?;
            }
        }
        wtxn.commit()?;
        let moved: Vec<ThreadRead> = moved.into_iter().map(|(thread, seq)| ThreadRead {
            thread: thread.clone(),
            seq,
        }).collect();
        for read in &moved {
            self.reads.insert(read.thread.clone(), read.seq);
        }
        Ok(moved)
    }

    /// A conversation's read mark goes with the last of its texts. (A mark that cannot be
    /// taken out of the database stays there, of no consequence, until the next time.)
    fn forget_reads_of_gone_threads(&mut self) {
        let live: HashSet<(&str, &str)> = self.sms.records.iter().map(|r| (r.line_key(), r.peer_number.as_str())).collect();
        let gone: Vec<SmsThreadKey> = (self.reads.keys())
            .filter(|thread| !live.contains(&(thread.line_iccid.as_str(), thread.peer_number.as_str())))
            .cloned()
            .collect();
        if gone.is_empty() {
            return;
        }
        let forget = || -> Result<(), StoreError> {
            let wtxn = self.db.begin_write()?;
            {
                let mut table = wtxn.open_table(READS_TABLE)?;
                for thread in &gone {
                    table.remove((thread.line_iccid.as_str(), thread.peer_number.as_str()))?;
                }
            }
            Ok(wtxn.commit()?)
        };
        if let Err(e) = forget() {
            log::error!("store: {e}");
        }
        for thread in &gone {
            self.reads.remove(thread);
        }
    }

    pub fn upsert_push(&mut self, reg: PushRegistration) -> Result<(), StoreError> {
        let encoded = serde_json::to_vec(&reg)?;
        let wtxn = self.db.begin_write()?;
        wtxn.open_table(PUSH_TABLE)?.insert(reg.client_id.as_str(), encoded.as_slice())?;
        wtxn.commit()?;
        match self.push_regs.iter_mut().find(|r| r.client_id == reg.client_id) {
            Some(existing) => *existing = reg,
            None => self.push_regs.push(reg),
        }
        Ok(())
    }

    pub fn push_registrations(&self) -> &[PushRegistration] {
        &self.push_regs
    }

    pub fn remove_push(&mut self, client_id: &str) -> Result<bool, StoreError> {
        if client_id.is_empty() || !self.push_regs.iter().any(|r| r.client_id == client_id) {
            return Ok(false);
        }
        let wtxn = self.db.begin_write()?;
        wtxn.open_table(PUSH_TABLE)?.remove(client_id)?;
        wtxn.commit()?;
        self.push_regs.retain(|r| r.client_id != client_id);
        Ok(true)
    }

    pub fn slot_owner(&self, slot: ClientSlot) -> Option<&SlotOwner> {
        self.slot_owners.get(&slot)
    }

    pub fn set_slot_owner(&mut self, slot: ClientSlot, owner: SlotOwner) -> Result<(), StoreError> {
        if self.slot_owners.get(&slot) == Some(&owner) {
            return Ok(());
        }
        let encoded = serde_json::to_vec(&owner)?;
        let wtxn = self.db.begin_write()?;
        wtxn.open_table(SLOT_TABLE)?.insert(slot.as_str(), encoded.as_slice())?;
        wtxn.commit()?;
        self.slot_owners.insert(slot, owner);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn sms(i: u64, text: String) -> DeviceSmsRecord {
        DeviceSmsRecord {
            remote_id: format!("1700000000_{i}"),
            line_iccid: "894410".into(),
            line_number: "+447700900111".into(),
            line_label: "UK".into(),
            direction: SmsDirection::In,
            peer_number: "Apple".into(),
            text,
            timestamp_sec: 1700000000 + i,
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("telrio_store_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn deletions(shelf: &Shelf<SmsRecord>, since: u64) -> Vec<(u64, u64)> {
        shelf.deletions_since(since).map(|t| (t.del_seq, t.seq)).collect()
    }

    #[test]
    fn redb_persists_exact_256_and_300_sms_across_reopen_and_deduplicates() {
        let dir = scratch("redb");

        // 1. Write exactly 256 SMS records (previously lost the 256th record on compaction boundary!)
        {
            let mut st = HubStore::open(&dir, HubStoreConfig::default()).unwrap();
            for i in 1..=256u64 {
                let text = format!("您的验证码为 {:06}", 100000 + i);
                // The same record twice in one batch is taken once.
                let added = st.ingest_device_sms("node-01", vec![sms(i, text.clone()), sms(i, text)]).unwrap();
                assert_eq!(added.len(), 1);
                assert_eq!(added[0].seq, i);
            }
            assert_eq!(st.sms.since(0).len(), 256);
        }

        // 2. Reopen cleanly and assert all 256 SMS records (including #256!) are preserved
        {
            let mut st2 = HubStore::open(&dir, HubStoreConfig::default()).unwrap();
            let all = st2.sms.since(0);
            assert_eq!(all.len(), 256, "all 256 SMS records must survive close & reopen");
            assert_eq!(all.first().unwrap().seq, 1);
            assert_eq!(all.last().unwrap().seq, 256);
            assert_eq!(all.last().unwrap().otp_code.as_deref(), Some("100256"));

            // Re-ingesting #256 must be a no-op
            let dup = st2.ingest_device_sms("node-01", vec![sms(256, "您的验证码为 100256".into())]).unwrap();
            assert!(dup.is_empty());

            // Append 44 more -> 300 total
            for i in 257..=300u64 {
                st2.ingest_device_sms("node-01", vec![sms(i, format!("Msg #{i}"))]).unwrap();
            }
        }

        {
            let mut st3 = HubStore::open(&dir, HubStoreConfig::default()).unwrap();
            assert_eq!(st3.sms.since(0).len(), 300);
            assert_eq!(st3.agent_watermarks("node-01").0.as_deref(), Some("1700000000_300"));
            // Deleting the newest message does not make the node send it again later, and
            // leaves tombstones that survive a reopen.
            let gone = st3.delete_sms(&[300, 299]).unwrap();
            assert_eq!((gone.seqs.as_slice(), gone.del_seq), (&[299, 300][..], 2));
            assert_eq!(gone.by_device["node-01"], ["1700000000_299", "1700000000_300"]);
            assert_eq!(st3.delete_sms(&[300, 299]).unwrap().seqs, [0u64; 0], "what is gone is not deleted twice");
        }
        let mut st4 = HubStore::open(&dir, HubStoreConfig::default()).unwrap();
        assert_eq!(st4.sms.since(0).len(), 298);
        assert_eq!(st4.sms.assigned_seq(), 300);
        assert_eq!((st4.sms.latest_del_seq(), st4.sms.del_floor()), (2, 0));
        assert_eq!(deletions(&st4.sms, 0), [(1, 299), (2, 300)]);
        assert_eq!(deletions(&st4.sms, 1), [(2, 300)]);
        assert_eq!(st4.agent_watermarks("node-01").0.as_deref(), Some("1700000000_300"));
        assert_eq!(st4.agent_watermarks("node-02"), (None, None));

        // A record that was deleted is not taken in again, should the node offer it once more;
        // and records offered late do not set the watermark back.
        assert!(st4.ingest_device_sms("node-01", vec![sms(300, "again".into())]).unwrap().is_empty());
        let late = st4.ingest_device_sms("node-01", vec![sms(302, "new".into()), sms(301, "late".into())]).unwrap();
        assert_eq!(late.iter().map(|r| r.seq).collect::<Vec<_>>(), [301, 302]);
        assert_eq!(st4.agent_watermarks("node-01").0.as_deref(), Some("1700000000_302"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hub_database_file_is_private() {
        let dir = scratch("private_file");
        let store = HubStore::open(&dir, HubStoreConfig::default()).unwrap();
        assert_eq!(
            fs::metadata(dir.join("hub.redb"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tombstone_ring_evicts_oldest_and_advances_the_floor_across_reopen() {
        let dir = scratch("tomb");
        let cfg = HubStoreConfig {
            max_sms_records: 100,
            max_call_records: 100,
            max_sms_tombstones: 3,
            max_call_tombstones: 3,
        };
        {
            let mut st = HubStore::open(&dir, cfg).unwrap();
            st.ingest_device_sms("node-01", (1..=8).map(|i| sms(i, format!("Msg {i}"))).collect()).unwrap();
            let gone = st.delete_sms(&[2, 4]).unwrap();
            assert_eq!((gone.seqs.as_slice(), gone.del_seq), (&[2, 4][..], 2));
            assert_eq!(st.sms.del_floor(), 0);
            assert_eq!(deletions(&st.sms, 0), [(1, 2), (2, 4)]);

            // Three more: five in all, of which three are remembered. The first two are forgotten.
            let gone = st.delete_sms(&[5, 6, 7]).unwrap();
            assert_eq!((gone.seqs.as_slice(), gone.del_seq), (&[5, 6, 7][..], 5));
            assert_eq!(st.sms.del_floor(), 2);
            assert_eq!(deletions(&st.sms, 2), [(3, 5), (4, 6), (5, 7)]);
        }
        let mut reopened = HubStore::open(&dir, cfg).unwrap();
        assert_eq!((reopened.sms.del_floor(), reopened.sms.latest_del_seq()), (2, 5));
        assert_eq!(deletions(&reopened.sms, 2), [(3, 5), (4, 6), (5, 7)]);

        // A client that has followed the deletions is told the rest; one that has fallen out
        // of what is remembered starts over, and so does one whose cursor is not of this store.
        let at = |seq, del_seq| HistoryCursor { seq, del_seq };
        let page = reopened.sms.page(at(8, 3), true);
        assert_eq!((page.reset, page.deleted_seqs.as_slice(), page.del_seq, page.more), (false, &[6, 7][..], 5, false));
        assert!(page.records.is_empty());
        for stale in [at(8, 1), at(9, 5), at(8, 6)] {
            let page = reopened.sms.page(stale, true);
            assert!(page.reset && page.deleted_seqs.is_empty(), "{stale:?}");
            assert_eq!((page.records.iter().map(|r| r.seq).collect::<Vec<_>>(), page.del_seq), (vec![1, 3, 8], 5));
        }
        // A client that starts from nothing has nothing to take back.
        let page = reopened.sms.page(at(0, 0), true);
        assert_eq!((page.reset, page.records.len(), page.deleted_seqs.len(), page.del_seq), (false, 3, 0, 5));
        // Without room for records only the deletions are told, and there is more to come.
        let page = reopened.sms.page(at(1, 4), false);
        assert_eq!((page.records.len(), page.deleted_seqs.as_slice(), page.more), (0, &[7][..], true));

        // One deletion larger than what is remembered: only its newest part is.
        reopened.ingest_device_sms("node-01", (9..=14).map(|i| sms(i, format!("Msg {i}"))).collect()).unwrap();
        let gone = reopened.delete_sms(&[9, 10, 11, 12, 13]).unwrap();
        assert_eq!((gone.seqs.len(), gone.del_seq), (5, 10));
        assert_eq!((reopened.sms.del_floor(), deletions(&reopened.sms, 0)), (7, vec![(8, 11), (9, 12), (10, 13)]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_node_is_told_what_was_deleted_here_of_the_records_it_holds() {
        let dir = scratch("held");
        let cfg = HubStoreConfig {
            max_sms_tombstones: 1,
            ..HubStoreConfig::default()
        };
        let mut st = HubStore::open(&dir, cfg).unwrap();
        st.ingest_device_sms("node-01", (1..=6).map(|i| sms(i, format!("Msg {i}"))).collect()).unwrap();
        st.ingest_device_sms("node-02", (1..=2).map(|i| sms(i, format!("Other {i}"))).collect()).unwrap();
        let id = |i: u64| format!("1700000000_{i}");

        // A client deleted two of the node's texts while the node was away (the trail of the
        // first is forgotten by now). The node comes back holding all six, and one the hub
        // has not had yet.
        st.delete_sms(&[3, 4]).unwrap();
        let held: Vec<String> = (1..=7).map(id).collect();
        assert_eq!(st.sms.gone_among("node-01", &held), [id(3), id(4)]);
        // Another node's records go by the same ids, and none of them went.
        assert!(st.sms.gone_among("node-02", &held[..2]).is_empty());
        assert!(st.sms.gone_among("node-03", &held).is_empty(), "a node the hub has had nothing from");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_conversation_is_read_as_far_as_its_mark_and_the_mark_goes_with_its_last_text() {
        let dir = scratch("reads");
        let from = |i: u64, peer: &str| DeviceSmsRecord {
            peer_number: peer.into(),
            ..sms(i, format!("{peer} {i}"))
        };
        let read = |peer: &str, seq: u64| ThreadRead {
            thread: SmsThreadKey {
                line_iccid: "894410".into(),
                peer_number: peer.into(),
            },
            seq,
        };
        let cfg = HubStoreConfig {
            max_sms_records: 5,
            ..HubStoreConfig::default()
        };
        let marks = |st: &HubStore| {
            let mut marks: Vec<(String, u64)> = st.reads().into_iter().map(|r| (r.thread.peer_number, r.seq)).collect();
            marks.sort();
            marks
        };
        {
            let mut st = HubStore::open(&dir, cfg).unwrap();
            // Seq 1 and 3 are Apple's, 2 and 4 are 10086's.
            let texts = vec![from(1, "Apple"), from(2, "10086"), from(3, "Apple"), from(4, "10086")];
            st.ingest_device_sms("node-01", texts).unwrap();

            // One conversation is read, and the other is not. A mark stops at the newest
            // text its conversation has, and a conversation there is not has none.
            let moved = st.advance_reads(&[read("Apple", 9), read("Nobody", 4)]).unwrap();
            assert_eq!(moved, [read("Apple", 3)]);
            assert_eq!(marks(&st), [("Apple".to_string(), 3)]);
            // It only moves forward, and what does not move it is not said again.
            assert!(st.advance_reads(&[read("Apple", 1), read("Apple", 3)]).unwrap().is_empty());
            assert_eq!(st.advance_reads(&[read("10086", 2), read("10086", 1)]).unwrap(), [read("10086", 2)]);
        }
        let mut st = HubStore::open(&dir, cfg).unwrap();
        assert_eq!(marks(&st), [("10086".to_string(), 2), ("Apple".to_string(), 3)]);

        // A text of a read conversation goes, and its mark stays; the last one goes, and so
        // does the mark: what comes from that peer next is a new conversation, unread.
        st.delete_sms(&[1]).unwrap();
        assert_eq!(marks(&st).len(), 2);
        st.delete_sms(&[3]).unwrap();
        assert_eq!(marks(&st), [("10086".to_string(), 2)]);
        // The same when the shelf is full and its oldest texts make room.
        let more = (5..=9).map(|i| from(i, "Apple")).collect();
        st.ingest_device_sms("node-01", more).unwrap();
        assert!(marks(&st).is_empty());
        drop(st);
        assert!(marks(&HubStore::open(&dir, cfg).unwrap()).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_epoch_seq_floor_and_device_inventory_enforce_continuity_invariants() {
        use telrio_proto::{BatteryTelemetry, CardSlot, LineAccess, LineStage, SimLineStatus};

        let dir = scratch("epoch_floor");
        let cfg = HubStoreConfig {
            max_sms_records: 4,
            max_call_records: 4,
            max_sms_tombstones: 8,
            max_call_tombstones: 8,
        };

        // 1. Store generates a non-empty 32-char hex epoch, persists it across reopen,
        //    and advances `seq_floor` when capacity eviction drops oldest records without tombstones.
        let epoch_1 = {
            let mut st = HubStore::open(&dir, cfg).unwrap();
            let ep = st.epoch().to_string();
            assert_eq!(ep.len(), 32);
            st.ingest_device_sms(
                "ufi001c",
                (1..=6).map(|i| sms(i, format!("Cap #{i}"))).collect(),
            )
            .unwrap();
            assert_eq!(st.sms.seq_floor(), 2, "records 1 and 2 were capacity-evicted");

            // Persist device inventory and verify pure battery/call ticks skip disk writes!
            let mut dev = DeviceStatus {
                device_id: "ufi001c".into(),
                device_name: "UFI Stick".into(),
                device_model: "Qualcomm MSM8916".into(),
                online: true,
                last_seen_unix_sec: 1_796_800_000,
                flight_mode: false,
                cellular_service: true,
                cellular_roaming: false,
                has_cellular: true,
                card_slot: CardSlot::Physical {
                    iccid: "89860300000000000101".into(),
                },
                battery: Some(BatteryTelemetry {
                    percent: 90,
                    charging: true,
                    temp_c: 32,
                    voltage_mv: 4150,
                }),
                lines: vec![SimLineStatus {
                    slot_index: 0,
                    iccid: "89860300000000000101".into(),
                    imsi: "460110000000001".into(),
                    number: "+8613800138001".into(),
                    label: "中国电信".into(),
                    carrier: "China Telecom".into(),
                    registered: true,
                    mode: LineAccess::Volte,
                    access: LineAccess::Volte,
                    mode_unavailable: String::new(),
                    stage: LineStage::Registered,
                    last_error: String::new(),
                }],
                active_calls: Vec::new(),
                home_iccid: "89860300000000000101".into(),
                boot_id: 77,
                state_rev: 3,
                version: telrio_proto::release::VERSION,
                target: "node-linux-arm".into(),
                update: telrio_proto::UpdateStatus::default(),
            };
            assert!(st.upsert_device_inventory(&dev).unwrap(), "initial inventory writes");
            dev.battery.as_mut().unwrap().percent = 81;
            dev.state_rev = 4;
            assert!(
                !st.upsert_device_inventory(&dev).unwrap(),
                "battery-only tick must skip redb write"
            );
            ep
        };

        // Reopen: epoch, seq_floor == 2, and sanitized offline device inventory all survive!
        {
            let st = HubStore::open(&dir, cfg).unwrap();
            assert_eq!(st.epoch(), epoch_1);
            assert_eq!(st.sms.seq_floor(), 2);
            let loaded_dev = &st.persisted_devices()["ufi001c"];
            assert!(!loaded_dev.online, "cold-boot persisted device must start offline");
            assert!(loaded_dev.active_calls.is_empty());
            assert_eq!(loaded_dev.lines[0].number, "+8613800138001");

            // Client behind seq_floor (`seq=1 < 2`) resets cleanly to [3, 4, 5, 6]
            let behind = st.sms.page(HistoryCursor { seq: 1, del_seq: 0 }, true);
            assert!(behind.reset);
            assert_eq!(
                behind.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
                vec![3, 4, 5, 6]
            );

            // Client at/ahead of seq_floor (`seq=4 >= 2`) continues incrementally ([5, 6]) with seq_floor=2!
            let ahead = st.sms.page(HistoryCursor { seq: 4, del_seq: 0 }, true);
            assert!(!ahead.reset);
            assert_eq!(ahead.seq_floor, 2);
            assert_eq!(
                ahead.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
                vec![5, 6]
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let st_new = HubStore::open(&dir, HubStoreConfig::default()).unwrap();
        assert_ne!(st_new.epoch(), epoch_1);
        drop(st_new);
        let _ = fs::remove_dir_all(&dir);
    }
}
