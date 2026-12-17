//! A call's voice between its line and the client of the hub that has the call: relayed
//! through the hub, or sent peer-to-peer over ICE+SRTP.
//!
//! Nothing is made of the voice here and nothing is read from it. What the line receives
//! from the network goes on as it came, packet by packet, to be decoded where it is heard;
//! what that end says goes to the line as it came, to be sent to the network. A node's part
//! in a call is to pass it on, and that costs a small machine next to nothing.
//!
//! What the client says may come twice (a client that is not sure of its direct path sends
//! through the hub as well, and the direct path carries each packet once more with the
//! next), and what comes once may come out of order. The line is handed each packet once,
//! and in the order they were made.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use telrio_proto::lanes::LaneQueue;
use telrio_proto::p2p::DirectCalls;
use telrio_proto::{AudioHeaderRef, LineVoice, VoicePacket};
use tokio::sync::mpsc;

use crate::ims::line::{MediaSink, Spoken};

/// Packets before the newest of which it is known whether they have come.
const REMEMBERED: u32 = u64::BITS;

/// What the client that has a call has said so far: where its stream is, and how it came.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Said {
    /// The sequence number of the newest packet, once there is one.
    newest: Option<u16>,
    /// Whether the packets before the newest have come: bit 0 for the one just before it.
    had: u64,
    /// Packets passed on to the line.
    packets: u32,
    /// Those of them whose own datagram never came: they are here because the direct path
    /// carries each packet once more with the next.
    repeated: u32,
    /// Sequence numbers that were passed over, and never came in time.
    missing: u32,
    /// Packets that came after a later one, too late to be sent.
    late: u32,
}

impl Said {
    /// A packet has come. `true`: it is new and follows what the line has had, and is the
    /// line's to send. `copy`: it came with the packet after it.
    fn take(&mut self, seq: u16, copy: bool) -> bool {
        let Some(newest) = self.newest else {
            (self.newest, self.packets) = (Some(seq), self.packets + 1);
            return true;
        };
        let ahead = seq.wrapping_sub(newest) as i16;
        let by = u32::from(ahead.unsigned_abs());
        if ahead <= 0 && by <= REMEMBERED {
            // It has come before, or it comes after a later one has gone to the network.
            let had = by == 0 || self.had >> (by - 1) & 1 == 1;
            if !had {
                self.had |= 1 << (by - 1);
                self.late += 1;
            }
            return false;
        }
        // The stream goes on: by one, or past packets that are missing, or (far from where
        // it was, either way) as another stream altogether.
        let follows = ahead > 0 && by <= 1000;
        self.had = match follows {
            true => self.had.checked_shl(by).unwrap_or(0) | 1u64.checked_shl(by - 1).unwrap_or(0),
            false => 0,
        };
        if follows {
            self.missing += by - 1;
        }
        self.newest = Some(seq);
        self.packets += 1;
        self.repeated += u32::from(copy);
        true
    }
}

/// One call's voice.
struct CallAudio {
    id: Arc<str>,
    /// Where what the client that has the call says goes: to the call's line.
    to_line: mpsc::Sender<Spoken>,
    said: Mutex<Said>,
}

fn locked<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) struct AudioRouter {
    node_id: OnceLock<String>,
    hub: Mutex<Option<Arc<LaneQueue>>>,
    pub(crate) direct: DirectCalls,
    /// The calls there are. The lock is held to look a call up, and for no work.
    calls: Mutex<HashMap<String, Arc<CallAudio>>>,
}

impl AudioRouter {
    pub fn new() -> Self {
        Self {
            node_id: OnceLock::new(),
            hub: Mutex::new(None),
            direct: DirectCalls::default(),
            calls: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_node_id(&self, id: String) {
        let _ = self.node_id.set(id);
    }

    fn call(&self, call_id: &str) -> Option<Arc<CallAudio>> {
        locked(&self.calls).get(call_id).cloned()
    }

    pub fn set_hub(&self, hub: Option<Arc<LaneQueue>>) {
        *locked(&self.hub) = hub;
    }

    pub fn stop_p2p(&self) {
        self.direct.stop_where(|_| true);
    }

    /// The call exists. (Each packet of its voice says how it is coded, should that change.)
    pub fn open(&self, call_id: &str, to_line: &mpsc::Sender<Spoken>) {
        locked(&self.calls).entry(call_id.to_string()).or_insert_with(|| {
            Arc::new(CallAudio {
                id: Arc::from(call_id),
                to_line: to_line.clone(),
                said: Mutex::new(Said::default()),
            })
        });
    }

    pub fn close(&self, call_id: &str) {
        let closed = locked(&self.calls).remove(call_id);
        self.direct.stop_where(|session| session.call_id() == call_id);
        let Some(said) = closed.map(|call| *locked(&call.said)).filter(|said| said.packets > 0) else {
            return;
        };
        log::info!(
            "call {call_id}: voice from the client that had it: {} packets ({} of them only with the packet after their own), {} missing, {} late",
            said.packets,
            said.repeated,
            said.missing,
            said.late
        );
    }

    /// A client has taken the call: it speaks with numbers of its own.
    pub fn taken(&self, call_id: &str) {
        if let Some(call) = self.call(call_id) {
            let mut said = locked(&call.said);
            (said.newest, said.had) = (None, 0);
        }
    }

    /// One packet of the call's voice from the network, on its way to the client that has
    /// the call.
    pub fn heard(&self, call_id: &str, packet: &VoicePacket) {
        if !locked(&self.calls).contains_key(call_id) {
            return;
        }
        // By the direct path when the call has one (also while the link to the hub is down),
        // and through the hub when it has none, or as well while it is not sure of the one
        // it has.
        let Some(device_id) = self.node_id.get() else { return };
        if self.direct.for_call(device_id, call_id).is_some_and(|sess| sess.send_direct(packet)) {
            return;
        }
        let hub = locked(&self.hub).clone();
        if let Some(hub) = hub {
            let mut raw = Vec::new();
            if AudioHeaderRef::new(device_id, call_id, packet).encode(&mut raw).is_ok() {
                hub.push_audio(raw);
            }
        }
    }

    /// One packet of what the client that has the call says, relayed by the hub or come
    /// directly (`copy`: with the packet after it).
    pub fn said_by_client(&self, call_id: &str, packet: VoicePacket, copy: bool) {
        let Some(call) = self.call(call_id) else { return };
        // Under the lock until it is in the line's queue: two that come at once, by two
        // ways, reach the line in the order they were made.
        let mut said = locked(&call.said);
        if said.take(packet.seq, copy) {
            let _ = call.to_line.try_send((Arc::clone(&call.id), packet));
        }
    }

    /// One packet that came by the direct path of the session `session_id`.
    pub fn said_directly(&self, session_id: u64, packet: VoicePacket, copy: bool) {
        if let Some(session) = self.direct.get(session_id) {
            self.said_by_client(session.call_id(), packet, copy);
        }
    }
}

impl MediaSink for AudioRouter {
    fn call_media_open(&self, call_id: &str, _voice: LineVoice, spoken: &mpsc::Sender<Spoken>) {
        self.open(call_id, spoken);
    }

    fn call_media_close(&self, call_id: &str) {
        self.close(call_id);
    }

    fn downlink(&self, call_id: &str, packet: &VoicePacket) {
        self.heard(call_id, packet);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::VoiceFormat;

    const VOICE: LineVoice = LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0);

    fn packet(seq: u16) -> VoicePacket {
        VoicePacket {
            format: VOICE.format,
            marker: false,
            seq,
            timestamp: u32::from(seq) * 320,
            payload: vec![0xF0, 0x44, seq as u8],
        }
    }

    /// A router with one call, and the queue of the call's line.
    fn one_call() -> (AudioRouter, mpsc::Receiver<Spoken>) {
        let audio = AudioRouter::new();
        audio.set_node_id("node".into());
        let (to_line, line) = mpsc::channel(64);
        audio.open("call", &to_line);
        (audio, line)
    }

    /// The sequence numbers of what the line was handed, in the order it was.
    fn handed(line: &mut mpsc::Receiver<Spoken>) -> Vec<u16> {
        std::iter::from_fn(|| line.try_recv().ok())
            .map(|(call, packet)| {
                assert_eq!(&*call, "call");
                packet.seq
            })
            .collect()
    }

    fn said_of(audio: &AudioRouter) -> Said {
        *locked(&audio.call("call").unwrap().said)
    }

    #[test]
    fn the_line_is_handed_each_packet_once_and_in_the_order_they_were_made() {
        let (audio, mut line) = one_call();
        // The direct path: each packet comes with the one before it. The third datagram is
        // lost, and what it carried comes with the fourth; the hub brings the first few as
        // well, later; one packet comes after its successor has gone to the network.
        audio.said_by_client("call", packet(0), false);
        for seq in [1u16, 2, 4, 5] {
            audio.said_by_client("call", packet(seq - 1), true);
            audio.said_by_client("call", packet(seq), false);
        }
        (0..3).for_each(|seq| audio.said_by_client("call", packet(seq), false));
        audio.said_by_client("call", packet(8), false);
        audio.said_by_client("call", packet(7), false);
        assert_eq!(handed(&mut line), [0, 1, 2, 3, 4, 5, 8]);
        let said = said_of(&audio);
        assert_eq!((said.packets, said.repeated, said.missing, said.late), (7, 1, 2, 1));

        // The sequence numbers wrap, and a stream that starts elsewhere is taken up there.
        let (audio, mut line) = one_call();
        for seq in [65_534u16, 65_535, 0, 1, 30_000, 30_001, 29_999] {
            audio.said_by_client("call", packet(seq), false);
        }
        assert_eq!(handed(&mut line), [65_534, 65_535, 0, 1, 30_000, 30_001]);
        assert_eq!(said_of(&audio).missing, 0);
        // Nothing is said on a call there is not.
        audio.said_by_client("another", packet(0), false);
        assert!(handed(&mut line).is_empty());
    }

    #[test]
    fn whoever_takes_a_call_speaks_with_numbers_of_its_own() {
        let (audio, mut line) = one_call();
        (100..103).for_each(|seq| audio.said_by_client("call", packet(seq), false));
        // Another client takes the call, and starts where the first one's numbers have been.
        audio.taken("call");
        (98..101).for_each(|seq| audio.said_by_client("call", packet(seq), false));
        assert_eq!(handed(&mut line), [100, 101, 102, 98, 99, 100]);
    }
}
