//! The node's history: the texts and calls of its lines, kept for the hub.
//!
//! A record gets its id here, whichever telephony backend made it. The hub is given what it
//! has not seen yet, the next time there is a link to it; what a client of the hub deletes
//! there is deleted here, at once or when the node next says what it holds.
//!
//! On disk, `sms.jsonl` and `calls.jsonl` hold the records, one JSON object to a line, and
//! `history.json` holds what does not show in them: the last id each log gave out, and the
//! node's id when it has no hardware to take one from.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use telrio_proto::{record_id_newer, DeviceCallRecord, DeviceSmsRecord};

use crate::ims::store::{now_unix_sec, protect_file, write_atomic};

/// A record with the id the hub knows it by: `"<unix_ts>_<seq>"` when the node gives it.
pub(crate) trait Record: Serialize + DeserializeOwned + Clone {
    fn id(&self) -> &str;
    fn set_id(&mut self, id: String);
}

impl Record for DeviceSmsRecord {
    fn id(&self) -> &str {
        &self.remote_id
    }
    fn set_id(&mut self, id: String) {
        self.remote_id = id;
    }
}

impl Record for DeviceCallRecord {
    fn id(&self) -> &str {
        &self.remote_id
    }
    fn set_id(&mut self, id: String) {
        self.remote_id = id;
    }
}

fn parse_id(id: &str) -> Option<(u64, u32)> {
    let (ts, seq) = id.split_once('_')?;
    Some((ts.parse().ok()?, seq.parse().ok()?))
}

/// One bounded log of records, in the order of their ids.
struct Log<T> {
    path: PathBuf,
    max_records: usize,
    keep_on_trim: usize,
    items: Vec<T>,
    /// The newest id given out or taken in. The next one given out comes after it, also when
    /// the record that had it is gone and when the clock has been set back since: the hub
    /// would take a record with an id it has passed for one it already had.
    last: (u64, u32),
}

impl<T: Record> Log<T> {
    /// Load the log. Lines that do not parse (a torn write) are skipped.
    fn open(path: PathBuf, max_records: usize, keep_on_trim: usize, last: (u64, u32)) -> Self {
        if let Err(e) = protect_file(&path) {
            log::warn!("protect history {}: {e}", path.display());
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        let mut items: Vec<T> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        let sorted = items.windows(2).all(|w| record_id_newer(w[1].id(), w[0].id()));
        if !sorted {
            items.sort_by(|a, b| match (record_id_newer(a.id(), b.id()), record_id_newer(b.id(), a.id())) {
                (true, _) => std::cmp::Ordering::Greater,
                (_, true) => std::cmp::Ordering::Less,
                _ => std::cmp::Ordering::Equal,
            });
            items.dedup_by(|b, a| a.id() == b.id());
        }
        let last = items.last().and_then(|r| parse_id(r.id())).map_or(last, |newest| newest.max(last));
        let log = Self {
            path,
            max_records,
            keep_on_trim,
            items,
            last,
        };
        if !sorted {
            if let Err(e) = log.rewrite() { log::error!("history recovery: {e}"); }
        }
        log
    }

    fn rewrite(&self) -> Result<(), String> {
        let mut text = String::with_capacity(self.items.len() * 200);
        for r in &self.items {
            if let Ok(line) = serde_json::to_string(r) {
                text.push_str(&line);
                text.push('\n');
            }
        }
        write_atomic(&self.path, text.as_bytes())
    }

    /// Take a record in. One that comes without an id is given the next; one that brings its
    /// own keeps it, and is turned away (`None`) when the log has it.
    fn add(&mut self, mut rec: T) -> Option<T> {
        if rec.id().is_empty() {
            let now = now_unix_sec();
            self.last = if now > self.last.0 { (now, 1) } else { (self.last.0, self.last.1.saturating_add(1)) };
            rec.set_id(format!("{}_{}", self.last.0, self.last.1));
        } else {
            if self.items.iter().any(|r| r.id() == rec.id()) {
                return None;
            }
            self.last = self.last.max(parse_id(rec.id()).unwrap_or((0, 0)));
        }
        let at = self.items.partition_point(|r| !record_id_newer(r.id(), rec.id()));
        let newest = at == self.items.len();
        self.items.insert(at, rec.clone());

        if self.items.len() > self.max_records {
            let drop = self.items.len() - self.keep_on_trim.min(self.items.len());
            self.items.drain(..drop);
            if let Err(e) = self.rewrite() { log::error!("history write: {e}"); }
        } else if !newest {
            if let Err(e) = self.rewrite() { log::error!("history write: {e}"); }
        } else if let Ok(line) = serde_json::to_string(&rec) {
            if let Some(parent) = self.path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            options.mode(0o600);
            if let Ok(mut f) = options.open(&self.path) {
                let _ = writeln!(f, "{line}");
            }
        }
        Some(rec)
    }

    /// Take the records with these ids out (in memory: the caller has the file rewritten).
    /// `false`: none of them was there.
    fn delete(&mut self, ids: &[String]) -> bool {
        let ids: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let before = self.items.len();
        self.items.retain(|r| !ids.contains(r.id()));
        self.items.len() != before
    }

    /// The records after `watermark` (all of them without one), oldest first.
    fn since(&self, watermark: Option<&str>) -> &[T] {
        let wm = watermark.unwrap_or("");
        &self.items[self.items.partition_point(|record| !record_id_newer(record.id(), wm))..]
    }

    fn held(&self) -> Vec<String> {
        self.items.iter().map(|r| r.id().to_string()).collect()
    }
}

/// `history.json`: what the two record files do not show.
#[derive(Default, Serialize, Deserialize)]
struct Marks {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    device_id: String,
    sms_last: (u64, u32),
    calls_last: (u64, u32),
}

pub(crate) struct History {
    device_id: String,
    sms: Log<DeviceSmsRecord>,
    calls: Log<DeviceCallRecord>,
    marks_path: PathBuf,
}

impl History {
    pub fn open(dir: &Path) -> Self {
        Self::open_with_caps(dir, 1_000, 900, 250, 220)
    }

    pub fn open_with_caps(
        dir: &Path,
        sms_max: usize,
        sms_keep: usize,
        calls_max: usize,
        calls_keep: usize,
    ) -> Self {
        let marks_path = dir.join("history.json");
        if let Err(e) = protect_file(&marks_path) {
            log::warn!("protect history marks {}: {e}", marks_path.display());
        }
        let marks: Marks = fs::read(&marks_path).ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let mut sms: Log<DeviceSmsRecord> = Log::open(dir.join("sms.jsonl"), sms_max, sms_keep, marks.sms_last);
        let mut calls: Log<DeviceCallRecord> = Log::open(dir.join("calls.jsonl"), calls_max, calls_keep, marks.calls_last);
        for r in &mut sms.items {
            r.line_label = telrio_proto::clean_card_name(&r.line_label, &r.line_number).to_string();
        }
        for r in &mut calls.items {
            r.line_label = telrio_proto::clean_card_name(&r.line_label, &r.line_number).to_string();
        }
        Self {
            device_id: marks.device_id,
            sms,
            calls,
            marks_path,
        }
    }

    pub fn ensure_device_id(&mut self) -> String {
        if !crate::modem::is_valid_node_id(&self.device_id) {
            self.device_id = crate::modem::random_node_id();
            if !self.marks_path.as_os_str().is_empty() && self.marks_path != Path::new("history.json") {
                let _ = self.save_marks();
            }
        }
        self.device_id.clone()
    }

    fn save_marks(&self) -> Result<(), String> {
        let marks = Marks {
            device_id: self.device_id.clone(),
            sms_last: self.sms.last,
            calls_last: self.calls.last,
        };
        let json = serde_json::to_vec(&marks).map_err(|e| e.to_string())?;
        write_atomic(&self.marks_path, &json)
    }

    /// Take a text in (see `Log::add`). `None`: it is here already.
    pub fn add_sms(&mut self, mut rec: DeviceSmsRecord) -> Option<DeviceSmsRecord> {
        rec.line_label = telrio_proto::clean_card_name(&rec.line_label, &rec.line_number).to_string();
        self.sms.add(rec)
    }

    pub fn add_call(&mut self, mut rec: DeviceCallRecord) -> Option<DeviceCallRecord> {
        rec.line_label = telrio_proto::clean_card_name(&rec.line_label, &rec.line_number).to_string();
        self.calls.add(rec)
    }

    /// Delete the texts with these ids: they were deleted on the hub. The last id given out
    /// is written down before its record may go with them.
    pub fn delete_sms(&mut self, ids: &[String]) -> Result<(), String> {
        if !self.sms.delete(ids) {
            return Ok(());
        }
        self.save_marks()?;
        self.sms.rewrite()
    }

    pub fn delete_calls(&mut self, ids: &[String]) -> Result<(), String> {
        if !self.calls.delete(ids) {
            return Ok(());
        }
        self.save_marks()?;
        self.calls.rewrite()
    }

    pub fn sms_since(&self, watermark: Option<&str>) -> &[DeviceSmsRecord] {
        self.sms.since(watermark)
    }

    pub fn calls_since(&self, watermark: Option<&str>) -> &[DeviceCallRecord] {
        self.calls.since(watermark)
    }

    /// The ids of the texts held: what the hub is told, to name the ones deleted there.
    pub fn held_sms(&self) -> Vec<String> {
        self.sms.held()
    }

    pub fn held_calls(&self) -> Vec<String> {
        self.calls.held()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::{CallDirection, SmsDirection};

    fn sms(id: &str, text: &str) -> DeviceSmsRecord {
        DeviceSmsRecord {
            remote_id: id.into(),
            line_iccid: "8944".into(),
            line_number: "+1".into(),
            line_label: "SIM 1".into(),
            direction: SmsDirection::In,
            peer_number: "+2".into(),
            text: text.into(),
            timestamp_sec: 1,
        }
    }

    fn incoming(text: &str) -> DeviceSmsRecord {
        sms("", text)
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("telrio-history-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn texts(h: &History) -> Vec<String> {
        h.sms_since(None).iter().map(|record| record.text.clone()).collect()
    }

    #[test]
    fn ids_only_go_up_across_restarts_trims_and_deletions() {
        let dir = scratch("ids");
        // A line that is no record must not break loading.
        fs::write(dir.join("sms.jsonl"), "{\"id\":\"1_1\",\"imsi\":\"x\"}\nnot json\n").unwrap();

        let mut h = History::open(&dir);
        let a = h.add_sms(incoming("a")).unwrap();
        let b = h.add_sms(incoming("b")).unwrap();
        assert!(record_id_newer(&b.remote_id, &a.remote_id));
        assert_eq!(h.sms_since(Some(&a.remote_id)).len(), 1);
        assert_eq!(h.sms_since(None).len(), 2);

        // The newest record is deleted and the node restarts: its id is not given out again
        // (the hub has seen it, and would take the next record for one it already had).
        h.delete_sms(std::slice::from_ref(&b.remote_id)).unwrap();
        let mut h = History::open(&dir);
        assert_eq!(texts(&h), ["a"]);
        let c = h.add_sms(incoming("c")).unwrap();
        assert!(record_id_newer(&c.remote_id, &b.remote_id), "{} after {}", c.remote_id, b.remote_id);

        // The same after everything went, though no record is left to tell the last id by.
        h.delete_sms(&h.held_sms()).unwrap();
        let mut h = History::open_with_caps(&dir, 200, 180, 50, 40);
        assert!(texts(&h).is_empty());
        let d = h.add_sms(incoming("d")).unwrap();
        assert!(record_id_newer(&d.remote_id, &c.remote_id));

        // More than the log holds: the oldest go, and what is left is what a restart finds.
        for i in 0..200 {
            h.add_sms(incoming(&format!("bulk{i}")));
        }
        assert_eq!(h.held_sms().len(), 180);
        let reopened = History::open_with_caps(&dir, 200, 180, 50, 40);
        assert_eq!(texts(&reopened), texts(&h));
        assert_eq!(texts(&reopened).last().unwrap(), "bulk199");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_keep_the_order_of_their_ids_and_go_when_the_hub_names_them() {
        let dir = scratch("held");
        let mut h = History::open(&dir);
        // Records that bring their own ids: one offered late goes to its place, not to the
        // end, and one that is here already is turned away.
        for id in ["100_1", "100_2", "100_4", "100_3"] {
            assert!(h.add_sms(sms(id, id)).is_some());
        }
        assert!(h.add_sms(sms("100_2", "again")).is_none(), "known already");
        assert_eq!(texts(&History::open(&dir)), ["100_1", "100_2", "100_3", "100_4"]);

        // What the hub names goes, here and in the file; an id that is not here changes nothing.
        h.delete_sms(&["100_2".into(), "nope".into()]).unwrap();
        h.delete_sms(&["100_2".into()]).unwrap();
        assert_eq!(h.held_sms(), ["100_1", "100_3", "100_4"]);
        assert_eq!(History::open(&dir).held_sms(), ["100_1", "100_3", "100_4"]);

        let call = |id: &str| DeviceCallRecord {
            remote_id: id.into(),
            line_iccid: "8944".into(),
            line_number: "+1".into(),
            line_label: "SIM 1".into(),
            direction: CallDirection::Inbound,
            peer_number: "+2".into(),
            duration_sec: 0,
            answered: false,
            timestamp_sec: 1,
        };
        for id in ["200_1", "200_2", "200_3"] {
            assert!(h.add_call(call(id)).is_some());
        }
        h.delete_calls(&["200_1".into()]).unwrap();
        assert_eq!(History::open(&dir).held_calls(), ["200_2", "200_3"]);
        assert_eq!(h.calls_since(Some("200_2")).len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
