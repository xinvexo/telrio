//! The node's link to `telrio-hub`: a WebSocket (through SOCKS5 where the node is given a
//! proxy, over TLS where the hub's address asks for it) carrying the protected link of
//! `telrio_proto::link`, scheduled across the three lanes of `telrio_proto::lanes`, with
//! demand-driven half-open socket detection and the signaling for the per-call ICE+SRTP
//! direct path.

use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use telrio_proto::lanes::{LaneQueue, LinkReader};
use telrio_proto::link::{self, Link, LinkError, OpenError, Role};
use telrio_proto::net::Stand;
use telrio_proto::p2p::{DirectPath, IceSrtpCallSession, IceSrtpConfig};
use telrio_proto::{AgentToHub, AudioPacket, HubToAgent, LinkTiming, RawWireFrame, TAG_AUDIO};
use telrio_tls::MaybeTls;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::node::Node;
use crate::NodeConfig;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);

pub(crate) enum HubOutcome {
    Disconnected,
    NoRoute,
    /// The link was up, and this host has lost the address it stood on: the network it was
    /// made on is gone, which says nothing against the hub.
    NetworkChanged,
    /// One end did not show the other that it is what it is taken for: the hub holds another
    /// secret, or what answered at its address has no certificate for it.
    Untrusted,
}

/// RFC 1928 SOCKS5 `CONNECT` to `host:port` through `proxy`, without authentication. The name
/// is handed to the proxy as it is, so the proxy resolves it.
async fn socks5_connect(proxy: (&str, u16), host: &str, port: u16) -> std::io::Result<TcpStream> {
    let refused = |why: String| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, why);
    let mut stream = TcpStream::connect(proxy).await?;

    stream.write_all(&[5, 1, 0]).await?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice != [5, 0] {
        return Err(refused("SOCKS5 proxy requires authentication".into()));
    }

    let mut request = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            let len = u8::try_from(name.len())
                .map_err(|_| refused("hub host name too long for SOCKS5".into()))?;
            request.extend_from_slice(&[3, len]);
            request.extend_from_slice(name);
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 0 {
        return Err(refused(format!(
            "SOCKS5 proxy refused the connection (reply {})",
            head[1]
        )));
    }
    let bound_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.read_u8().await?),
        other => return Err(refused(format!("SOCKS5 reply with address type {other}"))),
    };
    let mut bound = [0u8; 255 + 2];
    stream.read_exact(&mut bound[..bound_len + 2]).await?;
    Ok(stream)
}

/// The stream to the hub: TCP there, through the proxy where one is given, and TLS on it
/// where the hub's address asks for it. With it, the address of this host that it stands on.
async fn connect_hub(cfg: &NodeConfig) -> std::io::Result<(MaybeTls<TcpStream>, Stand)> {
    let (host, port) = (cfg.hub.host.as_str(), cfg.hub.port);
    let stream = match &cfg.socks5_addr {
        Some((proxy_host, proxy_port)) => socks5_connect((proxy_host.as_str(), *proxy_port), host, port).await?,
        None => TcpStream::connect((host, port)).await?,
    };
    let _ = stream.set_nodelay(true);
    let stand = Stand::of(stream.local_addr()?.ip());
    Ok((MaybeTls::over(stream, cfg.hub.tls.then_some(host)).await?, stand))
}

/// One hub connection from handshake to disconnect.
pub(crate) async fn run_hub_session(node: &Arc<Node>, link_timing: LinkTiming) -> HubOutcome {
    let hub = &node.cfg.hub;
    let (stream, stand) = match timeout(HANDSHAKE_TIMEOUT, connect_hub(&node.cfg)).await {
        Ok(Ok(up)) => up,
        // What TLS refuses is not the network's doing, and waiting does not mend it.
        Ok(Err(e)) if e.kind() == ErrorKind::InvalidData => {
            log::warn!("hub {hub}: TLS failed ({e}): check --hub, and this device's clock");
            return HubOutcome::Untrusted;
        }
        Ok(Err(e)) => {
            log::debug!("hub {hub} unreachable: {e}");
            return match e.kind() {
                ErrorKind::NetworkDown | ErrorKind::NetworkUnreachable | ErrorKind::AddrNotAvailable => {
                    HubOutcome::NoRoute
                }
                _ => HubOutcome::Disconnected,
            };
        }
        Err(_) => {
            log::debug!("hub {hub} unreachable: no answer");
            return HubOutcome::Disconnected;
        }
    };
    let opening = link::open(stream, hub, Role::Node, node.cfg.secret.as_bytes());
    let Link { rd, wr, sealer, opener } = match timeout(HANDSHAKE_TIMEOUT, opening).await {
        Ok(Ok(link)) => link,
        Ok(Err(OpenError::Link(LinkError::WrongSecret))) => {
            log::warn!("hub {hub} holds a different secret: check --secret");
            return HubOutcome::Untrusted;
        }
        Ok(Err(e)) => {
            log::debug!("hub {hub} handshake failed: {e}");
            return HubOutcome::Disconnected;
        }
        Err(_) => {
            log::debug!("hub {hub} handshake failed: no answer");
            return HubOutcome::Disconnected;
        }
    };
    log::info!("hub {hub}: connected as {}", node.cfg.node_id);

    let (queue, inbox) = LaneQueue::new(link_timing);
    let queue = Arc::new(queue);
    // First on the link: who we are. It goes out before anything `set_hub` queues.
    queue.send(&AgentToHub::Hello {
        device_id: node.cfg.node_id.clone(),
    });
    node.set_hub(Some(Arc::clone(&queue)));

    let writer = inbox.write_messages(&queue, wr, sealer);
    let mut frames = LinkReader::new(rd, opener);

    let reader = async {
        let mut commands = JoinSet::new();
        while let Ok(Some(raw)) = frames.next(&queue).await {
            if raw.first().copied() == Some(TAG_AUDIO) {
                // Voice is read where it lies: the names are compared, only the packet is kept.
                match AudioPacket::peek_header(&raw[1..]) {
                    Ok(pkt) if pkt.device_id == node.cfg.node_id => {
                        node.audio.said_by_client(pkt.call_id, pkt.voice(), false);
                    }
                    _ => break,
                }
                continue;
            }
            let Ok(RawWireFrame::Control(json)) = RawWireFrame::decode(&raw) else { break };
            let Ok(cmd) = serde_json::from_slice::<HubToAgent>(&json) else { break };
            while commands.try_join_next().is_some() {}
            on_hub_cmd(node, &queue, cmd, &mut commands);
        }
    };
    // Either direction failing or liveness expiring ends the session; a dead writer never leaves a zombie reader.
    let mut outcome = HubOutcome::Disconnected;
    tokio::select! {
        _ = reader => {}
        _ = writer => {}
        _ = queue.overrun() => {}
        _ = queue.liveness().expired() => {
            log::warn!("hub {hub}: link went silent; reconnecting");
        }
        // The network the link was made on is gone, and the link with it, whatever its
        // socket says.
        _ = stand.lost() => {
            log::warn!("hub {hub}: this host has lost the address the link stood on; reconnecting");
            outcome = HubOutcome::NetworkChanged;
        }
    }
    // Keep any established P2P UDP voice stream running while a carrier call is still active!
    if !node.has_active_calls() {
        node.audio.stop_p2p();
    }
    node.set_hub(None);
    log::info!("hub {hub}: connection lost");
    outcome
}

/// Handle one hub command without ever blocking the reader: slow work is spawned.
fn on_hub_cmd(node: &Arc<Node>, queue: &Arc<LaneQueue>, cmd: HubToAgent, commands: &mut JoinSet<()>) {
    match cmd {
        HubToAgent::P2pStart {
            session_id,
            call_id,
            local_ufrag,
            local_pwd,
            remote_ufrag,
            remote_pwd,
            tx_srtp_b64,
            rx_srtp_b64,
            stun,
        } => {
            let call = call_id.clone();
            let stun_server = stun.and_then(|stun| stun.address(&node.cfg.hub));
            match &stun_server {
                Some((host, port)) => log::debug!("call {call}: direct path, asking the STUN server at {host} port {port}"),
                None => log::debug!("call {call}: direct path, with no STUN server to ask"),
            }
            let cfg = IceSrtpConfig {
                session_id,
                call_id,
                peer_device_id: node.cfg.node_id.clone(),
                controlling: false,
                local_ufrag,
                local_pwd,
                remote_ufrag,
                remote_pwd,
                tx_srtp_b64,
                rx_srtp_b64,
                stun_server,
            };
            let q_cand = Arc::downgrade(queue);
            let audio = Arc::downgrade(&node.audio);
            let said = Mutex::new(None);
            let reached = call.clone();
            let started = IceSrtpCallSession::start(
                cfg,
                move |cand| {
                    log::debug!("call {reached}: reachable at candidate {cand}");
                    if let Some(queue) = q_cand.upgrade() {
                        queue.send(&AgentToHub::P2pCandidates {
                            session_id,
                            candidates: vec![cand],
                        });
                    }
                },
                move |packet, copy| {
                    if let Some(audio) = audio.upgrade() {
                        audio.said_directly(session_id, packet, copy);
                    }
                },
                // Where the call's audio goes is said when that changes, not with every
                // round-trip time measured.
                move |path: Option<DirectPath>| {
                    let way = path.map(|p| (p.local, p.peer));
                    let mut said = said.lock().unwrap();
                    if *said != way {
                        *said = way;
                        match path {
                            Some(p) => {
                                log::info!("call {call}: audio goes direct to {} from {} ({} ms)", p.peer, p.local, p.rtt_ms)
                            }
                            None => log::info!("call {call}: the direct path is down; audio goes through the hub"),
                        }
                    }
                },
            );
            match started {
                Ok(sess) => node.audio.direct.insert(sess),
                Err(e) => log::warn!("call media: no direct path ({e}); audio goes through the hub"),
            }
        }
        HubToAgent::P2pPeerCandidates {
            session_id,
            candidates,
        } => {
            if let Some(session) = node.audio.direct.get(session_id) {
                session.add_remote_candidates(&candidates);
            }
        }
        HubToAgent::P2pStop { session_id } => {
            node.audio.direct.stop_where(|session| session.session_id() == session_id);
        }
        other => node.on_hub_command(queue, other, commands),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::lanes::Outbound;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn history_larger_than_the_send_queue_drains_in_order_before_live_records() {
        use telrio_proto::lanes::BULK_QUEUE_CAP;
        use telrio_proto::{DeviceSmsRecord, SmsDirection, RECORD_FRAME_BYTES};

        let dir = std::env::temp_dir().join(format!("telrio-backfill-{}", telrio_proto::random_nonzero_u64()));
        let config = crate::NodeConfig {
            node_id: "test".into(),
            hub: telrio_proto::HubEndpoint::parse("127.0.0.1").unwrap(),
            secret: "secret".into(),
            socks5_addr: None,
            ims: crate::EngineConfig {
                state_dir: dir.clone(),
                modem_spec: "none".into(),
                ..Default::default()
            },
            upgrades: None,
        };
        let node = Arc::new(Node::new(config, Arc::new(crate::audio::AudioRouter::new()), None));
        let message = |index| DeviceSmsRecord {
            remote_id: format!("1_{index}"),
            line_iccid: "line".into(),
            line_number: String::new(),
            line_label: String::new(),
            direction: SmsDirection::In,
            peer_number: "123".into(),
            text: "x".repeat(RECORD_FRAME_BYTES),
            timestamp_sec: 1,
        };
        node.take_sms((1..=300).map(message).collect());
        let (queue, mut inbox) = LaneQueue::new(LinkTiming::default());
        let queue = Arc::new(queue);
        node.set_hub(Some(queue.clone()));
        let mut commands = JoinSet::new();
        node.on_hub_command(&queue, HubToAgent::RequestSync {
            last_sms_remote_id: None, last_call_remote_id: None,
        }, &mut commands);
        node.take_sms(vec![message(301)]);
        let mut next = 1;
        let mut held = false;
        let mut uploads = 0;
        // Everything is queued by now or follows an acknowledgement given below: when the
        // writer would have to wait, it is all out.
        while let Ok(Some(Outbound::Frame(raw))) = timeout(Duration::from_millis(50), inbox.next(&queue)).await {
            let json = match RawWireFrame::decode(&raw).unwrap() {
                RawWireFrame::Control(json) => json,
                // What asks something of the hub goes with the question whether it is there.
                RawWireFrame::Ping(_) => continue,
                _ => panic!(),
            };
            match serde_json::from_slice(&json).unwrap() {
                AgentToHub::SmsUpsert { records, .. } => {
                    uploads += 1;
                    for record in &records {
                        assert_eq!(record.remote_id, format!("1_{next}"));
                        next += 1;
                    }
                    node.on_hub_command(&queue, HubToAgent::HistoryUpsertAck, &mut commands);
                }
                AgentToHub::HistoryHeld { sms, .. } => {
                    assert_eq!(next, 302);
                    assert_eq!(sms.len(), 301);
                    held = true;
                }
                AgentToHub::StateSnapshot { .. } => {}
                _ => panic!(),
            }
        }
        // More went through than the lane holds at once, and it never filled up.
        assert!(uploads > BULK_QUEUE_CAP, "{uploads} uploads");
        assert!(timeout(Duration::from_millis(10), queue.overrun()).await.is_err());
        assert!(held);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A proxy that speaks just enough RFC 1928 to check what the client sends.
    async fn serve_one(listener: TcpListener, status: u8) -> Vec<u8> {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        conn.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        conn.write_all(&[5, 0]).await.unwrap();
        let mut head = [0u8; 5];
        conn.read_exact(&mut head).await.unwrap();
        let more = if head[3] == 1 { 3 } else { usize::from(head[4]) };
        let mut rest = vec![0u8; more + 2];
        conn.read_exact(&mut rest).await.unwrap();
        conn.write_all(&[5, status, 0, 3, 4, b'e', b'x', b'i', b't', 0x1F, 0x90])
            .await
            .unwrap();
        let mut request = head.to_vec();
        request.extend_from_slice(&rest);
        if status == 0 {
            let mut hello = [0u8; 5];
            conn.read_exact(&mut hello).await.unwrap();
            conn.write_all(&hello).await.unwrap();
        }
        request
    }

    #[tokio::test]
    async fn socks5_connect_asks_the_proxy_by_name_and_then_carries_the_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = tokio::spawn(serve_one(listener, 0));
        let mut stream = socks5_connect(("127.0.0.1", port), "hub.example", 9472)
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");
        let mut expected = vec![5, 1, 0, 3, 11];
        expected.extend_from_slice(b"hub.example");
        expected.extend_from_slice(&9472u16.to_be_bytes());
        assert_eq!(proxy.await.unwrap(), expected);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = tokio::spawn(serve_one(listener, 5));
        let err = socks5_connect(("127.0.0.1", port), "192.0.2.7", 1)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("reply 5"), "{err}");
        assert_eq!(proxy.await.unwrap(), [5, 1, 0, 1, 192, 0, 2, 7, 0, 1]);
    }
}
