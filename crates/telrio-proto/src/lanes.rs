//! A link in use: what is sent goes through three lanes into one writer, in strict order of
//! urgency, and what arrives comes out of one reader.
//!
//! 1. `Urgent`: call signaling, authentication, state, command answers, pings and pongs.
//! 2. `Audio`: 20 ms voice frames, of which only the newest 160 ms are worth sending.
//! 3. `Bulk`: history, in the order it was queued, whenever nothing above it waits.
//!
//! The two control lanes are reliable. A peer that lets one of them fill up has fallen too far
//! behind for what it missed to be made up frame by frame: the link is given up (`overrun`)
//! and the next one starts from a clean state. The audio lane is a ring that drops its oldest.
//!
//! The hub runs one of these towards every node and every client, a node and a client one
//! towards the hub, and all of them the same way: sealed frames as binary messages on a
//! WebSocket (`write_messages` out, `LinkReader` in).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Notify};

use crate::link::{Opener, Sealer};
use crate::ws::{self, Incoming};
use crate::{
    mono_ms, AgentToHub, ClientToHub, ControlLane, HubToAgent, HubToClient, LinkTiming, LivenessTracker,
    RawWireFrame, TAG_PING, TAG_PONG,
};

const URGENT_QUEUE_CAP: usize = 128;
pub const BULK_QUEUE_CAP: usize = 256;
/// Audio frames kept for a peer that is not taking them: 160 ms, the most a call may fall behind.
const AUDIO_RING_CAP: usize = 8;
/// Sealed frames written to a link in one go, as long as more are waiting.
const WRITE_BATCH_BYTES: usize = 32 * 1024;
/// Grace timeout for flushing queued frames and the closing frame on shutdown.
const CLOSE_WAIT: Duration = Duration::from_millis(250);

/// A control message of one of the four directions, and how it travels.
pub trait Control: Serialize {
    fn lane(&self) -> ControlLane;
    /// Sending it is a reason to make sure the peer is still there (see `LivenessTracker`).
    fn demands_peer_liveness(&self) -> bool;
}

macro_rules! control {
    ($($message:ty),*) => {$(
        impl Control for $message {
            fn lane(&self) -> ControlLane {
                <$message>::lane(self)
            }

            fn demands_peer_liveness(&self) -> bool {
                <$message>::demands_peer_liveness(self)
            }
        }
    )*};
}
control!(AgentToHub, HubToAgent, ClientToHub, HubToClient);

/// Item dequeued by the link writer task.
pub enum Outbound {
    /// A wire frame, to be sealed and sent.
    Frame(Vec<u8>),
    /// The answer to a WebSocket ping (the carrier's own business, not sealed).
    WsPong(Vec<u8>),
    /// Everything queued before this has been written: close the link.
    Close,
}

/// How a writer came to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteEnd {
    /// It was told to close, or everything that could hand it frames is gone.
    Closed,
    /// The carrier would not take what was written to it.
    Failed,
}

/// Prioritized outbound queue (`Urgent > Audio > Bulk`) for a single peer link.
pub struct LaneQueue {
    urgent_tx: mpsc::Sender<Outbound>,
    bulk_tx: mpsc::Sender<Vec<u8>>,
    audio: Mutex<VecDeque<Vec<u8>>>,
    audio_notify: Notify,
    liveness: LivenessTracker,
    overrun: Notify,
}

/// The writer's end of a `LaneQueue`.
pub struct LaneInbox {
    urgent_rx: mpsc::Receiver<Outbound>,
    bulk_rx: mpsc::Receiver<Vec<u8>>,
}

impl LaneQueue {
    pub fn new(timing: LinkTiming) -> (Self, LaneInbox) {
        let (urgent_tx, urgent_rx) = mpsc::channel(URGENT_QUEUE_CAP);
        let (bulk_tx, bulk_rx) = mpsc::channel(BULK_QUEUE_CAP);
        let queue = Self {
            urgent_tx,
            bulk_tx,
            audio: Mutex::new(VecDeque::with_capacity(AUDIO_RING_CAP)),
            audio_notify: Notify::new(),
            liveness: LivenessTracker::new(timing),
            overrun: Notify::new(),
        };
        (queue, LaneInbox { urgent_rx, bulk_rx })
    }

    /// The link's proof of life: fed by its reader, awaited by whoever owns the link.
    pub fn liveness(&self) -> &LivenessTracker {
        &self.liveness
    }

    /// A reliable frame could not be queued: the link has to go.
    pub async fn overrun(&self) {
        self.overrun.notified().await;
    }

    /// Queue a control message on its lane. `false`: it could not be, and `overrun` says so.
    pub fn send<M: Control>(&self, msg: &M) -> bool {
        match RawWireFrame::encode_control(msg) {
            Ok(frame) => self.send_raw(msg.lane(), frame, msg.demands_peer_liveness()),
            Err(_) => {
                self.overrun.notify_one();
                false
            }
        }
    }

    /// Queue an encoded control frame. `false`: its lane is full, and `overrun` says so.
    pub fn send_raw(&self, lane: ControlLane, frame: Vec<u8>, demands_liveness: bool) -> bool {
        let queued = match lane {
            ControlLane::Urgent => self.urgent_tx.try_send(Outbound::Frame(frame)).is_ok(),
            ControlLane::Bulk => self.bulk_tx.try_send(frame).is_ok(),
        };
        if !queued {
            self.overrun.notify_one();
            return false;
        }
        if demands_liveness {
            if let Some(ping) = self.liveness.note_demand_tx() {
                let _ = self.urgent_tx.try_send(Outbound::Frame(ping.to_vec()));
            }
        }
        true
    }

    /// Hand the writer something of the link's own (a ping or pong, the close) ahead of all
    /// else. `false`: there was no room; nothing is made of it here.
    pub fn send_urgent(&self, out: Outbound) -> bool {
        self.urgent_tx.try_send(out).is_ok()
    }

    /// Queue a voice frame; the oldest goes if the peer is not keeping up. A call's voice is
    /// a reason to make sure the peer is still there: on a link that has gone quiet it is
    /// what finds that out, within the probe's time and not the silence limit's.
    pub fn push_audio(&self, frame: Vec<u8>) {
        if let Ok(mut ring) = self.audio.lock() {
            if ring.len() >= AUDIO_RING_CAP {
                ring.pop_front();
            }
            ring.push_back(frame);
        }
        self.audio_notify.notify_one();
        if let Some(ping) = self.liveness.note_voice_tx() {
            let _ = self.urgent_tx.try_send(Outbound::Frame(ping.to_vec()));
        }
    }

    fn pop_audio(&self) -> Option<Vec<u8>> {
        self.audio.lock().ok()?.pop_front()
    }
}

impl LaneInbox {
    /// Pops the next immediately available item in `Urgent > Audio > Bulk` priority order.
    fn ready(&mut self, queue: &LaneQueue) -> Option<Outbound> {
        if let Ok(urgent) = self.urgent_rx.try_recv() {
            return Some(urgent);
        }
        if let Some(frame) = queue.pop_audio() {
            return Some(Outbound::Frame(frame));
        }
        self.bulk_rx.try_recv().ok().map(Outbound::Frame)
    }

    /// The next thing to send, in the same order, without losing a wakeup when several audio
    /// frames arrive in one burst. `None`: the queue is gone.
    pub async fn next(&mut self, queue: &LaneQueue) -> Option<Outbound> {
        loop {
            let audio_notified = queue.audio_notify.notified();
            tokio::pin!(audio_notified);
            audio_notified.as_mut().enable();

            if let Some(ready) = self.ready(queue) {
                return Some(ready);
            }
            tokio::select! {
                biased;
                urgent = self.urgent_rx.recv() => return urgent,
                _ = &mut audio_notified => {
                    if let Some(frame) = queue.pop_audio() {
                        return Some(Outbound::Frame(frame));
                    }
                }
                bulk = self.bulk_rx.recv() => match bulk {
                    Some(frame) => return Some(Outbound::Frame(frame)),
                    None => return self.urgent_rx.recv().await,
                },
            }
        }
    }

    /// The next frame, or the keepalive ping when its time comes first.
    async fn next_or_ping(&mut self, queue: &LaneQueue, ping: &mut tokio::time::Interval) -> Option<Outbound> {
        tokio::select! {
            biased;
            out = self.next(queue) => out,
            _ = ping.tick() => Some(Outbound::Frame(RawWireFrame::encode_ping(mono_ms()).to_vec())),
        }
    }

    /// Write the link's frames to its WebSocket as sealed binary messages until it ends.
    /// Whatever else is ready goes into the same write, in the lanes' order: a history frame
    /// only when no voice frame waits. Told to close, what is left and the goodbye are given
    /// `CLOSE_WAIT` to leave.
    pub async fn write_messages<W: AsyncWrite + Unpin>(
        mut self,
        queue: &LaneQueue,
        mut wr: ws::Writer<W>,
        mut sealer: Sealer,
    ) -> WriteEnd {
        let mut ping = tokio::time::interval(queue.liveness.timing().ping_every);
        ping.tick().await;
        loop {
            let Some(first) = self.next_or_ping(queue, &mut ping).await else {
                return WriteEnd::Closed;
            };
            let mut next = Some(first);
            while let Some(out) = next {
                match out {
                    Outbound::Frame(mut frame) => {
                        sealer.seal(&mut frame);
                        wr.queue(&frame);
                    }
                    Outbound::WsPong(payload) => wr.queue_pong(&payload),
                    Outbound::Close => {
                        wr.queue_close();
                        let _ = tokio::time::timeout(CLOSE_WAIT, wr.flush()).await;
                        return WriteEnd::Closed;
                    }
                }
                next = if wr.queued() < WRITE_BATCH_BYTES { self.ready(queue) } else { None };
            }
            if wr.flush().await.is_err() {
                return WriteEnd::Failed;
            }
        }
    }
}

/// The receiving side of a link: the peer's frames, opened. What is the link's own business
/// is dealt with on the way: anything that arrives is proof of life, a ping (the link's or
/// the WebSocket's) gets its answer through the writer, and a pong was only ever that proof.
pub struct LinkReader<R> {
    rd: ws::Reader<R>,
    opener: Opener,
}

impl<R: AsyncRead + Unpin> LinkReader<R> {
    pub fn new(rd: ws::Reader<R>, opener: Opener) -> Self {
        Self { rd, opener }
    }

    /// The peer's next frame, voice or control. `Ok(None)`: it said goodbye. Cancel-safe.
    pub async fn next(&mut self, queue: &LaneQueue) -> std::io::Result<Option<Vec<u8>>> {
        fn invalid(e: impl std::error::Error + Send + Sync + 'static) -> std::io::Error {
            std::io::Error::new(std::io::ErrorKind::InvalidData, e)
        }
        loop {
            let incoming = self.rd.next().await?;
            queue.liveness.note_rx();
            match incoming {
                Incoming::Message(mut frame) => {
                    self.opener.open(&mut frame).map_err(invalid)?;
                    if !matches!(frame.first(), Some(&(TAG_PING | TAG_PONG))) {
                        return Ok(Some(frame));
                    }
                    if let RawWireFrame::Ping(sent) = RawWireFrame::decode(&frame).map_err(invalid)? {
                        queue.send_urgent(Outbound::Frame(RawWireFrame::encode_pong(sent).to_vec()));
                    }
                }
                Incoming::Ping(payload) => {
                    queue.send_urgent(Outbound::WsPong(payload));
                }
                Incoming::Close => return Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_of(out: Option<Outbound>) -> Vec<u8> {
        match out {
            Some(Outbound::Frame(frame)) => frame,
            _ => panic!("a frame was expected"),
        }
    }

    #[tokio::test]
    async fn lanes_are_served_in_order_of_urgency_and_voice_keeps_only_its_newest() {
        let (queue, mut inbox) = LaneQueue::new(LinkTiming::default());
        // Queued bulk first, voice second, urgent last: they leave the other way round.
        assert!(queue.send_raw(ControlLane::Bulk, vec![3], false));
        (0..AUDIO_RING_CAP as u8 + 2).for_each(|i| queue.push_audio(vec![2, i]));
        assert!(queue.send_raw(ControlLane::Urgent, vec![1], false));
        assert_eq!(frame_of(inbox.next(&queue).await), [1]);
        // The two oldest voice frames made room for the two newest.
        for i in 2..AUDIO_RING_CAP as u8 + 2 {
            assert_eq!(frame_of(inbox.next(&queue).await), [2, i]);
        }
        assert_eq!(frame_of(inbox.next(&queue).await), [3]);

        // A voice frame that arrives while the writer waits wakes it, ahead of bulk queued later.
        let waiting = tokio::time::timeout(Duration::from_millis(20), inbox.next(&queue)).await;
        assert!(waiting.is_err());
        queue.push_audio(vec![2, 99]);
        queue.send_raw(ControlLane::Bulk, vec![3, 1], false);
        assert_eq!(frame_of(inbox.next(&queue).await), [2, 99]);
        assert_eq!(frame_of(inbox.next(&queue).await), [3, 1]);
    }

    #[tokio::test]
    async fn a_reliable_lane_that_fills_up_gives_the_link_up() {
        let (queue, _inbox) = LaneQueue::new(LinkTiming::default());
        for _ in 0..BULK_QUEUE_CAP {
            assert!(queue.send_raw(ControlLane::Bulk, vec![3], false));
        }
        assert!(tokio::time::timeout(Duration::from_millis(10), queue.overrun()).await.is_err());
        assert!(!queue.send_raw(ControlLane::Bulk, vec![3], false));
        tokio::time::timeout(Duration::from_millis(10), queue.overrun()).await.unwrap();
        // The urgent lane has its own room, and the link's own frames never raise the alarm.
        assert!(queue.send_raw(ControlLane::Urgent, vec![1], false));
        while queue.send_urgent(Outbound::Frame(vec![4])) {}
        assert!(tokio::time::timeout(Duration::from_millis(10), queue.overrun()).await.is_err());
    }

    #[tokio::test]
    async fn frames_cross_a_link_in_the_lanes_order_and_its_own_traffic_stays_inside() {
        use crate::link::{self, Role};
        use crate::{TAG_AUDIO, TAG_CONTROL};

        let (peer_io, hub_io) = tokio::io::duplex(1 << 20);
        let at = crate::HubEndpoint::parse("hub.example").unwrap();
        let (peer, hub) = tokio::join!(
            link::open(peer_io, &at, Role::Client, b"s3cret"),
            link::accept(hub_io, |_| Some(b"s3cret".to_vec())),
        );
        let (peer, (_, hub)) = (peer.unwrap(), hub.unwrap());
        let (peer_queue, peer_inbox) = LaneQueue::new(LinkTiming::default());
        let (hub_queue, mut hub_inbox) = LaneQueue::new(LinkTiming::default());
        let peer_queue = std::sync::Arc::new(peer_queue);
        let mut from_peer = LinkReader::new(hub.rd, hub.opener);
        let mut from_hub = LinkReader::new(peer.rd, peer.opener);

        // Queued before the writer runs, history first and the urgent last, with more history
        // than one write takes: all of it arrives, in the lanes' order, each frame its own.
        let history = |i: u8| [TAG_CONTROL, 3, i].repeat(4000);
        (0..5).for_each(|i| assert!(peer_queue.send_raw(ControlLane::Bulk, history(i), false)));
        peer_queue.push_audio(vec![TAG_AUDIO, 2]);
        assert!(peer_queue.send_raw(ControlLane::Urgent, vec![TAG_CONTROL, 1], false));
        assert!(peer_queue.send_urgent(Outbound::Frame(RawWireFrame::encode_ping(7).to_vec())));
        assert!(peer_queue.send_urgent(Outbound::WsPong(b"unasked".to_vec())));
        let (writer_queue, wr, sealer) = (peer_queue.clone(), peer.wr, peer.sealer);
        let writer = tokio::spawn(async move { peer_inbox.write_messages(&writer_queue, wr, sealer).await });

        assert_eq!(from_peer.next(&hub_queue).await.unwrap().unwrap(), [TAG_CONTROL, 1]);
        assert_eq!(from_peer.next(&hub_queue).await.unwrap().unwrap(), [TAG_AUDIO, 2]);
        for i in 0..5 {
            assert_eq!(from_peer.next(&hub_queue).await.unwrap().unwrap(), history(i));
        }
        // The ping came between them and was no frame: its answer waits for the hub's writer,
        // and goes back to the peer as proof of life, no frame either.
        assert_eq!(frame_of(hub_inbox.next(&hub_queue).await), RawWireFrame::encode_pong(7));
        let wr = hub.wr;
        let hub_writer = hub_inbox.write_messages(&hub_queue, wr, hub.sealer);
        hub_queue.send_urgent(Outbound::Frame(RawWireFrame::encode_pong(7).to_vec()));
        assert!(hub_queue.send_raw(ControlLane::Urgent, vec![TAG_CONTROL, 9], false));
        hub_queue.send_urgent(Outbound::Close);
        assert_eq!(hub_writer.await, WriteEnd::Closed);
        assert_eq!(from_hub.next(&peer_queue).await.unwrap().unwrap(), [TAG_CONTROL, 9]);
        // The goodbye ends the reader without an error, and the peer's own ends its writer.
        assert_eq!(from_hub.next(&peer_queue).await.unwrap(), None);
        peer_queue.send_urgent(Outbound::Close);
        assert_eq!(writer.await.unwrap(), WriteEnd::Closed);
        assert_eq!(from_peer.next(&hub_queue).await.unwrap(), None);
    }
}
