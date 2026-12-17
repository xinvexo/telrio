//! The call history as it is shown: calls that follow one another between the same card and
//! the same number are one row.

use serde::{Deserialize, Serialize};
use telrio_proto::{CallDirection, CallHistoryRecord};

use crate::text::t;

/// What became of a call, as its row marks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    Outbound,
    Inbound,
    Missed,
}

impl CallKind {
    pub const fn of(rec: &CallHistoryRecord) -> Self {
        match (rec.direction, rec.answered) {
            (CallDirection::Outbound, _) => Self::Outbound,
            (CallDirection::Inbound, true) => Self::Inbound,
            (CallDirection::Inbound, false) => Self::Missed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedCall {
    pub seq: u64,
    pub kind: CallKind,
    pub timestamp_sec: u64,
    /// What became of it, in words: which way it went and how long it lasted.
    pub status: String,
}

/// A row of the call history: calls between one card and one number with no other call
/// between them, newest first. There is at least one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedCallGroup {
    /// The card, as a conversation with the same number names it (`SmsThreadKey::line_iccid`).
    pub line_key: String,
    pub line_label: String,
    pub peer_number: String,
    pub calls: Vec<ProjectedCall>,
}

/// The call history in rows, newest first: all of it, and the missed calls by themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGroups {
    pub all: Vec<ProjectedCallGroup>,
    pub missed: Vec<ProjectedCallGroup>,
}

impl CallGroups {
    /// The rows of `records`, which are given newest first.
    pub fn of<'a>(records: impl Iterator<Item = &'a CallHistoryRecord> + Clone) -> Self {
        Self {
            all: rows(records.clone()),
            missed: rows(records.filter(|rec| CallKind::of(rec) == CallKind::Missed)),
        }
    }

    /// Every call there is, newest first.
    pub fn calls(&self) -> impl Iterator<Item = &ProjectedCall> {
        self.all.iter().flat_map(|group| &group.calls)
    }

    /// The rows between a card and a number, whatever lies between them: their calls are
    /// what the number's own page shows. Newest first.
    pub fn between<'a>(&'a self, line_key: &'a str, peer_number: &'a str) -> impl Iterator<Item = &'a ProjectedCallGroup> {
        self.all.iter().filter(move |row| row.line_key == line_key && row.peer_number == peer_number)
    }
}

fn rows<'a>(records: impl Iterator<Item = &'a CallHistoryRecord>) -> Vec<ProjectedCallGroup> {
    let t = t();
    let mut rows: Vec<ProjectedCallGroup> = Vec::new();
    for rec in records {
        let kind = CallKind::of(rec);
        let lasted = format!("{:02}:{:02}", rec.duration_sec / 60, rec.duration_sec % 60);
        let call = ProjectedCall {
            seq: rec.seq,
            kind,
            timestamp_sec: rec.timestamp_sec,
            status: match kind {
                CallKind::Missed => t.missed_call.to_string(),
                CallKind::Outbound if !rec.answered => format!("{} · {}", t.outgoing, t.unanswered),
                CallKind::Outbound => format!("{} · {lasted}", t.outgoing),
                CallKind::Inbound => format!("{} · {lasted}", t.incoming),
            },
        };
        match rows.last_mut() {
            Some(row) if row.line_key == rec.line_key() && row.peer_number == rec.peer_number => row.calls.push(call),
            _ => rows.push(ProjectedCallGroup {
                line_key: rec.line_key().to_string(),
                line_label: rec.line_label.clone(),
                peer_number: rec.peer_number.clone(),
                calls: vec![call],
            }),
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_that_follow_one_another_with_one_number_on_one_card_are_a_row() {
        let call = |seq, iccid: &str, peer: &str, direction, answered, duration_sec| CallHistoryRecord {
            seq,
            device_id: "node-1".into(),
            remote_id: format!("c-{seq}"),
            line_iccid: iccid.into(),
            line_number: String::new(),
            line_label: if iccid == "iccid-a" { "VOXI · 082" } else { "CT" }.into(),
            direction,
            peer_number: peer.into(),
            duration_sec,
            answered,
            // Two days apart each: neither the day nor the way a call went parts a row.
            timestamp_sec: 1_797_000_000 + seq * 172_800,
        };
        use CallDirection::{Inbound, Outbound};
        let records = [
            call(9, "iccid-a", "10086", Inbound, false, 0),
            call(8, "iccid-a", "10086", Outbound, true, 45),
            call(7, "iccid-a", "10086", Inbound, true, 3_725),
            call(6, "iccid-a", "10086", Outbound, false, 0),
            call(5, "iccid-b", "10086", Inbound, false, 0),
            call(4, "iccid-a", "121", Outbound, true, 12),
            call(3, "iccid-a", "10086", Inbound, false, 0),
            call(2, "iccid-a", "10086", Inbound, false, 0),
            call(1, "iccid-a", "", Inbound, false, 0),
        ];
        let seqs = |rows: &[ProjectedCallGroup]| -> Vec<Vec<u64>> {
            rows.iter().map(|row| row.calls.iter().map(|call| call.seq).collect()).collect()
        };
        let groups = CallGroups::of(records.iter());

        // The same number on another card, and another number, each begin a row; so does a
        // call with no number at all.
        assert_eq!(seqs(&groups.all), [vec![9, 8, 7, 6], vec![5], vec![4], vec![3, 2], vec![1]]);
        let first = &groups.all[0];
        assert_eq!((first.line_key.as_str(), first.line_label.as_str(), first.peer_number.as_str()), ("iccid-a", "VOXI · 082", "10086"));
        let kinds: Vec<CallKind> = first.calls.iter().map(|call| call.kind).collect();
        assert_eq!(kinds, [CallKind::Missed, CallKind::Outbound, CallKind::Inbound, CallKind::Outbound]);
        let said: Vec<&str> = first.calls.iter().map(|call| call.status.as_str()).collect();
        let t = t();
        assert_eq!(said[0], t.missed_call);
        assert_eq!(said[1], format!("{} · 00:45", t.outgoing));
        assert_eq!(said[2], format!("{} · 62:05", t.incoming));
        assert_eq!(said[3], format!("{} · {}", t.outgoing, t.unanswered));
        assert_eq!((groups.all[1].line_key.as_str(), groups.all[1].line_label.as_str()), ("iccid-b", "CT"));

        // The missed calls by themselves: with what lay between them gone, they follow one
        // another.
        assert_eq!(seqs(&groups.missed), [vec![9], vec![5], vec![3, 2], vec![1]]);
        let missed_of = CallGroups::of(records.iter().filter(|rec| rec.peer_number == "10086" && rec.line_iccid == "iccid-a"));
        assert_eq!(seqs(&missed_of.missed), [vec![9, 3, 2]]);

        // A number's page has every call with it on that card.
        let between = groups.between("iccid-a", "10086").flat_map(|row| &row.calls);
        assert_eq!(between.map(|call| call.seq).collect::<Vec<_>>(), [9, 8, 7, 6, 3, 2]);
        assert_eq!(groups.calls().count(), 9);
    }
}
