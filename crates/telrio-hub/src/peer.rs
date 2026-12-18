//! The hub's connections: the protected link to each peer, and the peer as the rest of the
//! hub sees it.
//!
//! Nodes and clients come in at the same address, over a WebSocket. The hello of the link
//! handshake says which of the two a peer is, and with that which secret it is to hold; from
//! there on both are the same thing, a stream of sealed frames in each direction
//! (`telrio_proto::link`), with what the hub sends scheduled across the three lanes of
//! `telrio_proto::lanes`.

use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use telrio_proto::lanes::{LaneInbox, LaneQueue, LinkReader, Outbound};
use telrio_proto::link::{self, Link, Role};
use telrio_proto::{AgentToHub, ClientToHub, HubToClient, LinkTiming, RawWireFrame, TAG_AUDIO};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::timeout;

use crate::hub::HubRuntime;

/// Maximum duration allowed for WebSocket + link handshake and initial authentication.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// One peer as the hub holds it: what is queued for it (the `LaneQueue` it derefs to), and
/// whether the hub has decided that its connection is over.
pub(crate) struct PeerSink {
    lanes: LaneQueue,
    closed_flag: AtomicBool,
    close_notify: Notify,
}

impl Deref for PeerSink {
    type Target = LaneQueue;

    fn deref(&self) -> &LaneQueue {
        &self.lanes
    }
}

impl PeerSink {
    pub fn new(timing: LinkTiming) -> (Arc<Self>, LaneInbox) {
        let (lanes, inbox) = LaneQueue::new(timing);
        let sink = Self {
            lanes,
            closed_flag: AtomicBool::new(false),
            close_notify: Notify::new(),
        };
        (Arc::new(sink), inbox)
    }

    pub fn close(&self) {
        if !self.closed_flag.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::Acquire)
    }

    pub async fn closed(&self) {
        let notified = self.close_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_closed() {
            notified.await;
        }
    }

    /// Notify a client that another device in its slot took over, then close its WebSocket cleanly.
    pub fn kick_client(&self, by_client_name: String) {
        let sent = self.send(&HubToClient::SessionReplaced { by_client_name });
        if !sent || !self.send_urgent(Outbound::Close) {
            self.close();
        }
    }
}

/* ------------------------------------------------------------------ the one way in */

/// One connection, from the WebSocket handshake until it ends.
pub(crate) async fn serve_peer(hub: Arc<HubRuntime>, stream: TcpStream) {
    let from = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let handshake = async {
        let secret_of = |role| {
            let secret = match role {
                Role::Node => &hub.cfg.agent_secret,
                Role::Client => &hub.cfg.client_token,
            };
            (!secret.is_empty()).then(|| secret.clone().into_bytes())
        };
        let (role, mut link) = link::accept(stream, secret_of).await.ok()?;
        // That it opens shows the peer to hold the secret; what is in it says who the peer is.
        match RawWireFrame::decode(&link.recv().await.ok()?) {
            Ok(RawWireFrame::Control(first)) => Some((role, link, first)),
            _ => None,
        }
    };
    let Ok(Some((role, link, first))) = timeout(HANDSHAKE_TIMEOUT, handshake).await else {
        return;
    };
    match role {
        Role::Node => serve_node(hub, link, &first, from).await,
        Role::Client => serve_client(hub, link, &first, from).await,
    }
}

/// A node's link, from its first message until it ends.
async fn serve_node(hub: Arc<HubRuntime>, link: Link<TcpStream>, first: &[u8], from: String) {
    let device_id = match serde_json::from_slice(first) {
        Ok(AgentToHub::Hello { device_id }) if (1..=64).contains(&device_id.len()) => device_id,
        _ => return,
    };

    log::info!("node {device_id} connected from {from}");
    let (sink, inbox) = PeerSink::new(hub.link_timing());
    let session_id = hub.node_connected(&device_id, Arc::clone(&sink), true).await;
    let Link { rd, wr, sealer, opener } = link;
    let writer = inbox.write_messages(&sink, wr, sealer);
    let mut frames = LinkReader::new(rd, opener);

    let reader = async {
        while let Ok(Some(raw)) = frames.next(&sink).await {
            if raw.first().copied() == Some(TAG_AUDIO) {
                hub.relay_agent_audio_fast(&device_id, Some(session_id), raw);
                continue;
            }
            let Ok(RawWireFrame::Control(json)) = RawWireFrame::decode(&raw) else { break };
            let Ok(msg) = serde_json::from_slice::<AgentToHub>(&json) else { break };
            hub.on_agent_control(&device_id, Some(session_id), msg).await;
            if sink.is_closed() {
                break;
            }
        }
    };

    tokio::select! {
        _ = sink.closed() => {}
        _ = sink.overrun() => {
            log::warn!("node {device_id} has fallen too far behind: closing its link");
        }
        _ = sink.liveness().expired() => {
            log::warn!("node {device_id} link went silent: closing half-open socket");
        }
        _ = writer => {}
        _ = reader => {}
    }
    sink.close();
    hub.on_agent_disconnected(&device_id, session_id).await;
    log::info!("node {device_id} disconnected");
}

/// A client's link, from its first message until it ends.
async fn serve_client(hub: Arc<HubRuntime>, link: Link<TcpStream>, first: &[u8], from: String) {
    let Ok(ClientToHub::Auth {
        client_id,
        client_name,
        platform,
        manual,
        foreground,
    }) = serde_json::from_slice(first)
    else {
        return;
    };
    if client_id.trim().is_empty() {
        return;
    }

    let Link { rd, wr, sealer, opener } = link;
    let (sink, inbox) = PeerSink::new(hub.link_timing());
    let Some(session_id) = hub
        .client_connected(
            &client_id,
            &client_name,
            platform,
            manual,
            foreground,
            Arc::clone(&sink),
        )
        .await
    else {
        // Turned away: what the hub queued for it (who has its place) and the close go out.
        let _ = timeout(Duration::from_secs(1), inbox.write_messages(&sink, wr, sealer)).await;
        return;
    };
    log::info!("client {client_name:?} ({platform:?}) connected from {from}");
    let writer = inbox.write_messages(&sink, wr, sealer);
    let mut frames = LinkReader::new(rd, opener);
    let mut graceful_close = false;

    {
        let reader = async {
            loop {
                let raw = match frames.next(&sink).await {
                    Ok(Some(raw)) => raw,
                    Ok(None) => {
                        graceful_close = true;
                        break;
                    }
                    Err(_) => break,
                };
                if raw.first().copied() == Some(TAG_AUDIO) {
                    hub.relay_client_audio_fast(session_id, raw);
                    continue;
                }
                let Ok(RawWireFrame::Control(json)) = RawWireFrame::decode(&raw) else { break };
                let Ok(cmd) = serde_json::from_slice::<ClientToHub>(&json) else { break };
                hub.on_client_control(session_id, &client_id, &client_name, cmd).await;
            }
        };

        tokio::select! {
            _ = sink.closed() => {}
            _ = sink.overrun() => {
                log::warn!("client {client_name:?} has fallen too far behind: closing its link");
            }
            _ = sink.liveness().expired() => {
                log::warn!("client {client_name:?} link went silent: closing half-open socket");
            }
            _ = writer => {}
            _ = reader => {}
        }
    }
    sink.close();

    hub.client_disconnected(session_id, graceful_close).await;
    log::info!("client {client_name:?} disconnected (graceful={graceful_close})");
}
