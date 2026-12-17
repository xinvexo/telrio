//! The direct media path of a call, between a client and a node: ICE (RFC 8445) finds a UDP
//! path that works, one component on a UDP socket for each local address (§5.1.1.1), and the
//! call's voice crosses it in SRTP with `AEAD_AES_128_GCM` (RFC 7714).
//!
//! What crosses is the call's voice as its line carries it (`voice::VoicePacket`), each
//! packet twice: once when it is made, and once more with the packet after it. A datagram
//! that is lost on the way takes nothing with it that the next one does not bring, and a
//! path that loses one in ten loses one packet in a hundred. The SRTP packets count for
//! themselves, one by one: what the voice's own sequence numbers do (they follow the line's,
//! which have gaps, and stop while the call goes by the hub) is nothing to the cipher.
//!
//! Over IPv4 every address of the host is a candidate, with the address a NAT gives its socket
//! (server-reflexive), which gets through a NAT that gives a socket the same address whoever
//! it talks to. Over IPv6 there is the one address this host has on the public internet.
//! Nothing translates that one, so two ends that each have one reach each other whatever
//! their IPv4 is behind; a firewall on the way lets the peer's checks in once its own side
//! has sent one, and both sides do.
//!
//! A host with more than one way to the peer (a cable and a network, a network and a tunnel)
//! has a pair for each. The call takes the quickest, and moves to another when the one it is
//! on stops carrying it. From the moment the voice that was coming on the path stops until
//! the path has answered for itself, a frame goes through the hub as well: whether the path
//! is dead or only late, the frame arrives.
//!
//! Shared by `telrio-node` and `telrio-core`, the same on every system. Outside a call there
//! is no socket and no task.

mod ice;
mod srtp;
mod stun;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use crate::net::interface_addrs;
use crate::voice::{VoicePacket, MAX_VOICE_PAYLOAD_BYTES};
use ice::{Agent, Credentials, Outgoing, MAX_PAIRS};
use srtp::Srtp;

const SRTP_SSRC: u32 = 0x5445_4C52; // "TELR"
/// The RTP payload type of the path's packets: a dynamic one, for voice packets one after
/// another as `VoicePacket::write_record` writes them.
const RTP_PT_VOICE: u8 = 120;
/// A packet goes once more with the one after it when that follows within this long.
const REPEAT_WITHIN_MS: u32 = 500;
/// The server-reflexive address is asked for this many times, this far apart.
const STUN_SERVER_TRIES: u32 = 4;
const STUN_SERVER_RETRY: Duration = Duration::from_millis(400);

/// The voice packets of a datagram's payload, in the order they were made: the last is the
/// one the datagram was sent for, and any before it are packets that went before.
fn read_records(mut body: &[u8]) -> impl Iterator<Item = VoicePacket> + '_ {
    std::iter::from_fn(move || loop {
        let (packet, rest) = VoicePacket::read_record(body)?;
        body = rest;
        if packet.is_some() {
            return packet;
        }
    })
}

/// Fresh per-call ICE credentials and directional SRTP keying material, brokered by the hub.
#[derive(Debug, Clone)]
pub struct CallP2pCredentials {
    pub node_ufrag: String,
    pub node_pwd: String,
    pub client_ufrag: String,
    pub client_pwd: String,
    pub node_to_client_srtp_b64: String,
    pub client_to_node_srtp_b64: String,
}

pub fn generate_call_p2p_credentials() -> CallP2pCredentials {
    // RFC 8445 §5.3 asks for at least 24 bits in the fragment and 128 in the password.
    let ice_chars = |n: usize| -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        (0..n)
            .map(|_| ALPHABET[crate::random::below(ALPHABET.len() as u32) as usize] as char)
            .collect()
    };
    let keying = || {
        let mut raw = [0u8; srtp::KEY_LEN + srtp::SALT_LEN];
        crate::random::fill(&mut raw);
        Base64::encode_string(&raw)
    };
    CallP2pCredentials {
        node_ufrag: ice_chars(16),
        node_pwd: ice_chars(32),
        client_ufrag: ice_chars(16),
        client_pwd: ice_chars(32),
        node_to_client_srtp_b64: keying(),
        client_to_node_srtp_b64: keying(),
    }
}

/// The hub's STUN server: answer a Binding request with the address it came from.
pub fn handle_rfc5389_stun_binding(pkt: &[u8], peer_addr: SocketAddr) -> Option<Vec<u8>> {
    stun::binding_response(pkt, peer_addr)
}

/// The direct path while it carries media: from which of this end's addresses, where the
/// peer is, and the round trip to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectPath {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone)]
pub struct IceSrtpConfig {
    pub session_id: u64,
    pub call_id: String,
    /// Gateway `device_id` this direct media path is bound to.
    pub peer_device_id: String,
    /// `true` on the client, `false` on the node.
    pub controlling: bool,
    pub local_ufrag: String,
    pub local_pwd: String,
    pub remote_ufrag: String,
    pub remote_pwd: String,
    pub tx_srtp_b64: String,
    pub rx_srtp_b64: String,
    /// The STUN server the hub names (`StunServer::address`), to learn the address a NAT gives
    /// this socket.
    pub stun_server: Option<(String, u16)>,
}

/// IPv4 addresses of this host that a call takes: the first of them. A host has a handful;
/// one that has more (a bridge for every container) is not followed through them all.
const MAX_LOCAL_IPV4: usize = 8;

/// The addresses a call has a socket on: the address this host has on the public IPv6
/// internet, and its IPv4 addresses (those of interfaces that are up, no link-local one).
///
/// The address of a tunnel is one of them. What goes through a VPN or a proxy comes from
/// there, and where a tunnel is all that leads to the peer, the call goes through it.
fn local_addrs() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = public_ipv6_addr().map(IpAddr::V6).into_iter().collect();
    let ipv4 = interface_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|ip| matches!(ip, IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_link_local()));
    for ip in ipv4 {
        if !out.contains(&ip) && out.iter().filter(|ip| ip.is_ipv4()).count() < MAX_LOCAL_IPV4 {
            out.push(ip);
        }
    }
    out
}

/// An address that is reached the way the public IPv6 internet is, and where nothing is: the
/// first of the prefix kept for documentation (RFC 3849).
const PUBLIC_IPV6_PROBE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

/// The address this host has on the public IPv6 internet, if it has one.
///
/// It is the source address the system itself takes for a destination there, on whichever
/// interface its route leaves by (a temporary address, where the system prefers those):
/// connecting a UDP socket sends nothing, it only makes the system settle the route and the
/// source address. That is asked the same way of every system, and needs no judging of
/// interfaces by their names or kinds.
///
/// Where the system would send from another kind of address (it hands such traffic to the
/// tunnel of a VPN or a proxy, which has an address of its own making), or has no route, it is
/// a global address of one of the interfaces all the same: of a network or of a phone's
/// cellular link, which is where such addresses are. What a socket bound to it sends leaves
/// by that interface where the system goes by the socket's address (Apple's do) and by the
/// tunnel elsewhere.
fn public_ipv6_addr() -> Option<Ipv6Addr> {
    // Global unicast addresses are 2000::/3. Unique local ones are not among them: those are
    // this side of a translator or a tunnel, and not addresses the peer can send to.
    let global = |ip: &Ipv6Addr| ip.segments()[0] & 0xe000 == 0x2000;
    let systems_own = || {
        let probe = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
        probe.connect((PUBLIC_IPV6_PROBE, 9)).ok()?;
        match probe.local_addr().ok()?.ip() {
            IpAddr::V6(ip) => Some(ip),
            IpAddr::V4(_) => None,
        }
    };
    systems_own().filter(global).or_else(|| {
        interface_addrs().unwrap_or_default().into_iter().find_map(|ip| match ip {
            IpAddr::V6(ip) if global(&ip) => Some(ip),
            _ => None,
        })
    })
}

/// The next datagram on any of the sockets, into `buf`: the socket it came to (its place among
/// them), its length, and where it came from.
async fn recv_from_any(socks: &[UdpSocket], buf: &mut [u8]) -> std::io::Result<(usize, usize, SocketAddr)> {
    std::future::poll_fn(|cx| {
        for (sock, socket) in socks.iter().enumerate() {
            let mut read = tokio::io::ReadBuf::new(buf);
            if let Poll::Ready(got) = socket.poll_recv_from(cx, &mut read) {
                return Poll::Ready(got.map(|from| (sock, read.filled().len(), from)));
            }
        }
        Poll::Pending
    })
    .await
}

/// A datagram that is waiting on one of the sockets, into `buf`, as `recv_from_any` gives
/// it. `None`: nothing is waiting on any of them.
fn waiting_on_any(socks: &[UdpSocket], buf: &mut [u8]) -> Option<(usize, usize, SocketAddr)> {
    socks.iter().enumerate().find_map(|(sock, socket)| {
        let (n, from) = socket.try_recv_from(buf).ok()?;
        Some((sock, n, from))
    })
}

fn srtp_context(b64_key_salt: &str) -> Result<Srtp, String> {
    let raw = Base64::decode_vec(b64_key_salt.trim())
        .map_err(|e| format!("SRTP base64 decode: {e}"))?;
    Srtp::new(&raw).ok_or_else(|| {
        format!(
            "SRTP keying material is {} bytes, expected {}",
            raw.len(),
            srtp::KEY_LEN + srtp::SALT_LEN
        )
    })
}

/// The path while it carries media, as a frame's sender needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Way {
    /// The socket a frame leaves by, by its place among them.
    sock: usize,
    path: DirectPath,
    /// The call is sure of the path: a frame that goes by it needs no other way.
    sure: bool,
}

/// The sending of voice: the cipher, which counts the datagrams, and the packet that went
/// last, which goes once more with the next.
struct Sending {
    srtp: Srtp,
    seq: u16,
    last: Option<VoicePacket>,
    datagram: Vec<u8>,
}

/// What a voice packet leaves by. The session's task finds the path and keeps it; whoever
/// has the packets sends each one itself, from the thread it is on. A packet handed to the
/// task instead would leave when the runtime next runs the task.
struct Wire {
    /// A socket for each local address, for everything: checks, keepalives and media.
    socks: Vec<UdpSocket>,
    sending: Mutex<Sending>,
    way: Mutex<Option<Way>>,
}

impl Wire {
    /// A datagram leaves from the socket `sock`. `false`: it did not.
    fn send(&self, sock: usize, pkt: &[u8], dst: SocketAddr) -> bool {
        self.socks.get(sock).is_some_and(|sock| sock.try_send_to(pkt, dst).is_ok())
    }

    fn way(&self) -> MutexGuard<'_, Option<Way>> {
        self.way.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The direct path of one call: lives from the call's start to `stop` (or drop).
pub struct IceSrtpCallSession {
    session_id: u64,
    call_id: String,
    peer_device_id: String,
    wire: Arc<Wire>,
    remote_candidates: mpsc::Sender<SocketAddr>,
    stop_tx: watch::Sender<bool>,
}

/// Asking the STUN server which address one of our sockets has from outside.
struct Reflexive {
    /// The socket, by its place among them.
    sock: usize,
    server: SocketAddr,
    tid: stun::TransactionId,
    tries_left: u32,
    next_try: Instant,
}

impl IceSrtpCallSession {
    /// Open the sockets and start looking for a path; must be called from within the runtime.
    /// `on_local_candidate` is given each candidate line to signal to the peer, `on_rx_audio`
    /// each voice packet that arrives (and whether it is the copy that came with the packet
    /// after it: one that was here already is its receiver's to tell), `on_state_change` the
    /// path's state (where it leads and its round-trip time while it carries media, `None`
    /// when it stops doing so).
    ///
    /// The session exists as soon as this returns, so candidates the peer signals can be
    /// handed to it from then on.
    pub fn start<FCand, FRx, FState>(
        cfg: IceSrtpConfig,
        on_local_candidate: FCand,
        on_rx_audio: FRx,
        on_state_change: FState,
    ) -> Result<Arc<Self>, String>
    where
        FCand: Fn(String) + Send + Sync + 'static,
        FRx: Fn(VoicePacket, bool) + Send + Sync + 'static,
        FState: Fn(Option<DirectPath>) + Send + Sync + 'static,
    {
        Self::start_on(cfg, &local_addrs(), on_local_candidate, on_rx_audio, on_state_change)
    }

    /// `start`, with the local addresses given.
    fn start_on<FCand, FRx, FState>(
        cfg: IceSrtpConfig,
        addrs: &[IpAddr],
        on_local_candidate: FCand,
        on_rx_audio: FRx,
        on_state_change: FState,
    ) -> Result<Arc<Self>, String>
    where
        FCand: Fn(String) + Send + Sync + 'static,
        FRx: Fn(VoicePacket, bool) + Send + Sync + 'static,
        FState: Fn(Option<DirectPath>) + Send + Sync + 'static,
    {
        let tx_srtp = srtp_context(&cfg.tx_srtp_b64)?;
        let mut rx_srtp = srtp_context(&cfg.rx_srtp_b64)?;

        // A socket for each local address, bound to it. What it sends comes from that address
        // for as long as the call lasts (left to the system, an IPv6 source would move to the
        // next temporary address it makes, and an answer has to come from where the question
        // went). And a system that picks the interface by the socket's address (Apple's do)
        // sends it by the interface the address is on, whatever has the default route: the
        // tunnel of a VPN or a proxy gets what is sent from its own address, and the network
        // what is sent from the network's.
        let open = |ip: &IpAddr| {
            let sock = std::net::UdpSocket::bind((*ip, 0)).ok()?;
            sock.set_nonblocking(true).ok()?;
            let local = sock.local_addr().ok()?;
            Some((UdpSocket::from_std(sock).ok()?, local))
        };
        let (socks, locals): (Vec<UdpSocket>, Vec<SocketAddr>) = addrs.iter().filter_map(open).unzip();
        if socks.is_empty() {
            return Err("P2P socket: this host has no address to open one on".into());
        }
        let wire = Arc::new(Wire {
            socks,
            sending: Mutex::new(Sending {
                srtp: tx_srtp,
                seq: 0,
                last: None,
                datagram: Vec::with_capacity(256),
            }),
            way: Mutex::new(None),
        });
        let stun_server = cfg.stun_server;

        let mut agent = Agent::new(
            cfg.controlling,
            Credentials {
                local_ufrag: cfg.local_ufrag,
                local_pwd: cfg.local_pwd,
                remote_ufrag: cfg.remote_ufrag,
                remote_pwd: cfg.remote_pwd,
            },
            &locals,
        );

        let (remote_candidates, mut remote_rx) = mpsc::channel::<SocketAddr>(MAX_PAIRS);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let sess = Arc::new(Self {
            session_id: cfg.session_id,
            call_id: cfg.call_id,
            peer_device_id: cfg.peer_device_id,
            wire: Arc::clone(&wire),
            remote_candidates,
            stop_tx,
        });

        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let mut out: Vec<Outgoing> = Vec::new();
            let mut way: Option<Way> = None;

            // Each local address is a candidate.
            for (sock, local) in locals.iter().enumerate() {
                on_local_candidate(ice::format_candidate(*local, None, ice::local_place(&locals, sock)));
            }
            // The STUN server tells us the address a NAT gives each IPv4 socket.
            let mut reflexive: Vec<Reflexive> = Vec::new();
            if let Some(server) = stun_server {
                let resolved = tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host(server)).await;
                if let Some(server) = resolved.ok().and_then(Result::ok).and_then(|mut a| a.find(SocketAddr::is_ipv4)) {
                    let asked_at = Instant::now();
                    reflexive.extend(locals.iter().enumerate().filter(|(_, local)| local.is_ipv4()).map(|(sock, _)| {
                        Reflexive {
                            sock,
                            server,
                            tid: crate::random::random(),
                            tries_left: STUN_SERVER_TRIES,
                            next_try: asked_at,
                        }
                    }));
                }
            }

            // A datagram that has arrived: the STUN server's answer, a check or its answer, or
            // voice.
            let mut take = |sock: usize, from: SocketAddr, pkt: &mut [u8], agent: &mut Agent, reflexive: &mut Vec<Reflexive>, out: &mut Vec<Outgoing>| {
                let now = Instant::now();
                if let Some(asked) = reflexive.iter().position(|r| r.sock == sock && r.server == from) {
                    // The server's answer: this socket's address as the outside sees it.
                    let mapped = stun::Message::parse(pkt)
                        .filter(|m| m.typ == stun::BINDING_SUCCESS && m.tid == reflexive[asked].tid)
                        .and_then(|m| m.mapped_address());
                    if let Some(mapped) = mapped {
                        if !locals.contains(&mapped) {
                            let place = ice::local_place(&locals, sock);
                            on_local_candidate(ice::format_candidate(mapped, Some(locals[sock]), place));
                        }
                        reflexive.remove(asked);
                    }
                } else if !agent.handle(sock, from, pkt, now, out) && agent.is_valid_peer(sock, from) {
                    if let Some((hdr, body)) = rx_srtp.unprotect_rtp(pkt) {
                        agent.note_media(sock, from, now);
                        if hdr.payload_type == RTP_PT_VOICE {
                            let mut packets = read_records(body).peekable();
                            while let Some(packet) = packets.next() {
                                on_rx_audio(packet, packets.peek().is_some());
                            }
                        }
                    }
                }
            };

            loop {
                // What has arrived is taken in before the clock is looked at: a task that
                // was kept waiting finds the peer's voice and its checks in the sockets, and
                // is not to take the time it did not run for the peer's silence.
                while let Some((sock, n, from)) = waiting_on_any(&wire.socks, &mut buf) {
                    take(sock, from, &mut buf[..n], &mut agent, &mut reflexive, &mut out);
                }
                let now = Instant::now();

                // The server-reflexive candidates, while they are still being asked for.
                reflexive.retain_mut(|r| {
                    if now >= r.next_try {
                        if r.tries_left == 0 {
                            return false;
                        }
                        r.tries_left -= 1;
                        r.next_try = now + STUN_SERVER_RETRY;
                        let ask = stun::Builder::new(stun::BINDING_REQUEST, r.tid).finish(None, false);
                        out.push((r.sock, r.server, ask));
                    }
                    true
                });

                agent.poll(now, &mut out);
                for (sock, dst, pkt) in out.drain(..) {
                    wire.send(sock, &pkt, dst);
                }

                // The packets' sender is told what they leave by, and the owner when the path
                // starts or stops carrying media, where it leads and its RTT.
                let current = agent.selected().filter(|_| agent.connected(now)).map(|pair| Way {
                    sock: pair.local,
                    path: DirectPath {
                        local: pair.local_addr,
                        peer: pair.remote,
                        rtt_ms: agent.rtt().map_or(1, |d| (d.as_millis() as u32).max(1)),
                    },
                    sure: agent.sure(now),
                });
                if current != way {
                    let path = current.map(|way| way.path);
                    let changed = path != way.map(|way| way.path);
                    way = current;
                    // Not once the session was stopped: no packet leaves by it after that.
                    // (Looked at under the way's lock, which `stop` takes after it has said so.)
                    let mut shared = wire.way();
                    if !*stop_rx.borrow() {
                        *shared = way;
                    }
                    drop(shared);
                    if changed {
                        on_state_change(path);
                    }
                }

                let wake = agent.next_deadline(now).into_iter().chain(reflexive.iter().map(|r| r.next_try)).min();
                let sleep = async {
                    match wake {
                        Some(at) => tokio::time::sleep_until(at.into()).await,
                        None => std::future::pending().await,
                    }
                };

                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    got = recv_from_any(&wire.socks, &mut buf) => {
                        if let Ok((sock, n, from)) = got {
                            take(sock, from, &mut buf[..n], &mut agent, &mut reflexive, &mut out);
                        }
                    }
                    addr = remote_rx.recv() => match addr {
                        // A candidate is paired with each local address of its family. One of
                        // a family this end has no address of is nothing to it.
                        Some(addr) => {
                            agent.add_remote(addr, Instant::now());
                        }
                        None => break,
                    },
                    _ = sleep => {}
                }
            }
            *wire.way() = None;
        });

        Ok(sess)
    }

    #[inline]
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    #[inline]
    pub fn peer_device_id(&self) -> &str {
        &self.peer_device_id
    }

    /// Candidate lines the peer signalled.
    pub fn add_remote_candidates(&self, candidates: &[String]) {
        for line in candidates {
            if let Some((addr, _priority)) = ice::parse_candidate(line) {
                if self.remote_candidates.try_send(addr).is_err() {
                    break;
                }
            }
        }
    }

    /// Send one voice packet over the direct path, here and now: protected and put on the
    /// socket by the caller's thread, with the packet that went before it if that was a
    /// moment ago.
    ///
    /// `true`: it went by a path the call is sure of, and that is all it takes. `false`: the
    /// packet is to go through the hub. There is no direct path, or the socket took nothing
    /// more, or the path there is has gone quiet and has yet to answer for itself: the packet
    /// went by it all the same, and whichever copy arrives first is the one that is played.
    pub fn send_direct(&self, packet: &VoicePacket) -> bool {
        let Some(Way { sock, path, sure }) = *self.wire.way() else {
            return false;
        };
        if packet.payload.is_empty() || packet.payload.len() > MAX_VOICE_PAYLOAD_BYTES {
            return false;
        }
        let mut sending = self.wire.sending.lock().unwrap_or_else(|e| e.into_inner());
        let Sending { srtp, seq, last, datagram } = &mut *sending;
        datagram.clear();
        datagram.extend_from_slice(&srtp::rtp_header(RTP_PT_VOICE, *seq, packet.timestamp, SRTP_SSRC));
        *seq = seq.wrapping_add(1);
        let ago = |last: &VoicePacket| packet.timestamp.wrapping_sub(last.timestamp);
        let within = packet.format.rate().hz() / 1000 * REPEAT_WITHIN_MS;
        if let Some(last) = last.as_ref().filter(|last| (1..=within).contains(&ago(last))) {
            last.write_record(datagram);
        }
        packet.write_record(datagram);
        srtp.protect(datagram);
        let sent = self.wire.send(sock, datagram, path.peer);
        match last {
            Some(last) => last.clone_from(packet),
            None => *last = Some(packet.clone()),
        }
        sent && sure
    }

    /// Round-trip time of the direct path in milliseconds while it is up.
    pub fn direct_rtt_ms(&self) -> Option<u32> {
        self.wire.way().map(|way| way.path.rtt_ms.max(1))
    }

    pub fn stop(&self) {
        // In this order: the task, which sets the way, sees that it is over before it looks.
        let _ = self.stop_tx.send(true);
        *self.wire.way() = None;
    }
}

impl Drop for IceSrtpCallSession {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Default)]
pub struct DirectCalls(Mutex<Vec<Arc<IceSrtpCallSession>>>);

impl DirectCalls {
    pub fn insert(&self, session: Arc<IceSrtpCallSession>) {
        let mut calls = self.0.lock().unwrap();
        calls.retain(|current| {
            current.session_id != session.session_id
                && (current.peer_device_id != session.peer_device_id || current.call_id != session.call_id)
        });
        calls.push(session);
    }

    pub fn for_call(&self, device_id: &str, call_id: &str) -> Option<Arc<IceSrtpCallSession>> {
        self.0.lock().unwrap().iter()
            .find(|session| session.peer_device_id == device_id && session.call_id == call_id)
            .cloned()
    }

    pub fn get(&self, session_id: u64) -> Option<Arc<IceSrtpCallSession>> {
        self.0.lock().unwrap().iter().find(|session| session.session_id == session_id).cloned()
    }

    pub fn stop_where(&self, matches: impl Fn(&IceSrtpCallSession) -> bool) {
        self.0.lock().unwrap().retain(|session| {
            if matches(session) {
                session.stop();
                false
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// One end of a call between two sessions in this process: its session, the voice that
    /// arrives at it, and the state of its path as it was last told.
    struct End {
        sess: Arc<IceSrtpCallSession>,
        voice: mpsc::UnboundedReceiver<(VoicePacket, bool)>,
        path: Arc<Mutex<Option<DirectPath>>>,
    }

    /// The node's end of the call or the client's, with the candidates it signals. `addrs`
    /// are its local addresses, `stun` the STUN server it asks.
    fn end(
        creds: &CallP2pCredentials,
        node: bool,
        addrs: &[IpAddr],
        stun: Option<(&str, u16)>,
    ) -> (End, mpsc::UnboundedReceiver<String>) {
        let c = creds.clone();
        let (local, remote, tx, rx) = if node {
            ((c.node_ufrag, c.node_pwd), (c.client_ufrag, c.client_pwd), c.node_to_client_srtp_b64, c.client_to_node_srtp_b64)
        } else {
            ((c.client_ufrag, c.client_pwd), (c.node_ufrag, c.node_pwd), c.client_to_node_srtp_b64, c.node_to_client_srtp_b64)
        };
        let (cand_tx, candidates) = mpsc::unbounded_channel();
        let (voice_tx, voice) = mpsc::unbounded_channel();
        let path = Arc::new(Mutex::new(None));
        let told = Arc::clone(&path);
        let sess = IceSrtpCallSession::start_on(
            IceSrtpConfig {
                session_id: 77,
                call_id: "call".into(),
                peer_device_id: "uk-node".into(),
                controlling: !node,
                local_ufrag: local.0,
                local_pwd: local.1,
                remote_ufrag: remote.0,
                remote_pwd: remote.1,
                tx_srtp_b64: tx,
                rx_srtp_b64: rx,
                stun_server: stun.map(|(host, port)| (host.into(), port)),
            },
            addrs,
            move |line| {
                let _ = cand_tx.send(line);
            },
            move |packet, copy| {
                let _ = voice_tx.send((packet, copy));
            },
            move |state| *told.lock().unwrap() = state,
        )
        .unwrap();
        (End { sess, voice, path }, candidates)
    }

    /// Signalling: the candidates each end says it has reach the other, those `wanted`.
    fn signal(
        node: &End,
        mut from_node: mpsc::UnboundedReceiver<String>,
        client: &End,
        mut from_client: mpsc::UnboundedReceiver<String>,
        wanted: fn(&SocketAddr) -> bool,
    ) -> tokio::task::JoinHandle<()> {
        let (node, client) = (Arc::clone(&node.sess), Arc::clone(&client.sess));
        let pass = move |line: &str| ice::parse_candidate(line).is_some_and(|(addr, _)| wanted(&addr));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(line) = from_node.recv() => if pass(&line) { client.add_remote_candidates(&[line]) },
                    Some(line) = from_client.recv() => if pass(&line) { node.add_remote_candidates(&[line]) },
                    else => break,
                }
            }
        })
    }

    fn voice(seq: u16, payload: &[u8]) -> VoicePacket {
        VoicePacket {
            format: crate::VoiceFormat::AmrWbOctetAligned,
            marker: seq == 1,
            seq,
            timestamp: u32::from(seq) * 320,
            payload: payload.to_vec(),
        }
    }

    /// The two ends find a path, and a voice packet crosses it each way as it was sent.
    async fn carry_voice(node: &mut End, client: &mut End) -> (VoicePacket, VoicePacket) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if node.sess.direct_rtt_ms().is_some() && client.sess.direct_rtt_ms().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(client.sess.direct_rtt_ms().is_some(), "no direct path found");
        assert!(node.sess.direct_rtt_ms().is_some(), "no direct path found on the node side");

        let up = voice(1, &[0xF0, 0x14, 0xE4, 0xAA, 0xBB, 0xCC, 0xDD]);
        let down = voice(2, &[0xF0, 0x14, 0xE4, 0x11, 0x22, 0x33, 0x44]);
        assert!(client.sess.send_direct(&up));
        assert!(node.sess.send_direct(&down));
        let got_up = tokio::time::timeout(Duration::from_secs(2), node.voice.recv()).await.unwrap().unwrap();
        let got_down = tokio::time::timeout(Duration::from_secs(2), client.voice.recv()).await.unwrap().unwrap();
        assert_eq!((&got_up, &got_down), (&(up.clone(), false), &(down.clone(), false)));
        (up, down)
    }

    #[test]
    fn a_datagram_carries_the_packet_and_the_one_before_it_as_they_were() {
        let (first, second) = (voice(1, &[1, 2, 3]), voice(2, &[4; 61]));
        let mut body = Vec::new();
        first.write_record(&mut body);
        second.write_record(&mut body);
        assert_eq!(read_records(&body).collect::<Vec<_>>(), [first.clone(), second]);
        // What is cut short ends the reading there, and what is no voice packet is none.
        assert_eq!(read_records(&body[..body.len() - 1]).collect::<Vec<_>>(), [first]);
        assert_eq!(read_records(&[0, 9, 111, 0, 1, 0, 0, 0, 0, 5, 5]).count(), 0);
        assert_eq!(read_records(&[0, 7, 8, 0, 1, 0, 0, 0, 0]).count(), 0);
    }

    #[tokio::test]
    async fn two_sessions_find_each_other_and_carry_voice_both_ways() {
        // The hub's STUN server, on loopback.
        let stun_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let stun_port = stun_sock.local_addr().unwrap().port();
        let stun_bg = Arc::clone(&stun_sock);
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, src)) = stun_bg.recv_from(&mut buf).await {
                if let Some(resp) = handle_rfc5389_stun_binding(&buf[..n], src) {
                    let _ = stun_bg.send_to(&resp, src).await;
                }
            }
        });

        // Each end as `start` makes it: with every address this machine has, of either family.
        let creds = generate_call_p2p_credentials();
        let (mut node, from_node) = end(&creds, true, &local_addrs(), Some(("127.0.0.1", stun_port)));
        let (mut client, from_client) = end(&creds, false, &local_addrs(), Some(("127.0.0.1", stun_port)));
        let signalling = signal(&node, from_node, &client, from_client, |_| true);
        let (up, _) = carry_voice(&mut node, &mut client).await;

        // A packet goes once more with the one after it, and a datagram that is lost takes
        // nothing with it: the third packet is all the node needs to have the second as well.
        let (second, third) = (voice(2, &[0xF0, 0x14, 2]), voice(3, &[0xF0, 0x14, 3]));
        assert!(client.sess.send_direct(&second) && client.sess.send_direct(&third));
        let mut heard = Vec::new();
        while heard.last().is_none_or(|(packet, _): &(VoicePacket, bool)| packet.seq != 3) {
            heard.push(tokio::time::timeout(Duration::from_secs(2), node.voice.recv()).await.unwrap().unwrap());
        }
        assert_eq!(heard, [(up.clone(), true), (second.clone(), false), (second, true), (third, false)]);

        // Stopping closes the path at once: packets go through the hub from here.
        client.sess.stop();
        node.sess.stop();
        assert!(!client.sess.send_direct(&up));
        signalling.abort();
        stun_task.abort();
    }

    #[tokio::test]
    async fn two_sessions_meet_over_ipv6_when_that_is_all_they_are_told_of() {
        // Each end has an IPv6 address (this machine's own, where every machine has one), and
        // of what the other signals only the IPv6 candidates arrive: the call has no path
        // over IPv4, as between two ends whose IPv4 address is another for every destination.
        let creds = generate_call_p2p_credentials();
        let both = [IpAddr::V6(Ipv6Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let (mut node, from_node) = end(&creds, true, &both, None);
        let (mut client, from_client) = end(&creds, false, &both, None);
        let signalling = signal(&node, from_node, &client, from_client, SocketAddr::is_ipv6);
        carry_voice(&mut node, &mut client).await;

        for end in [&node, &client] {
            let path = end.path.lock().unwrap().expect("the path's owner is told of it");
            assert_eq!(path.local.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
            assert_eq!(path.peer.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
            assert!(path.rtt_ms >= 1);
        }

        // An end without an IPv6 address makes nothing of the IPv6 candidates it is told of.
        let (v4_only, from_v4_only) = end(&creds, true, &both[1..], None);
        let (other, from_other) = end(&creds, false, &both, None);
        let unanswered = signal(&v4_only, from_v4_only, &other, from_other, SocketAddr::is_ipv6);
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(v4_only.sess.direct_rtt_ms().is_none() && other.sess.direct_rtt_ms().is_none());
        assert_eq!(*v4_only.path.lock().unwrap(), None);

        signalling.abort();
        unanswered.abort();
    }

    #[test]
    fn the_address_on_the_public_ipv6_internet_is_a_global_one_or_none() {
        // What this is on the machine the test runs on is the machine's own business; that it
        // is an address a socket can be bound to and a peer can be told of is not.
        if let Some(ip) = public_ipv6_addr() {
            assert_eq!(ip.segments()[0] & 0xe000, 0x2000, "{ip}");
            assert!(!ip.is_unicast_link_local() && !ip.is_loopback(), "{ip}");
            let sock = std::net::UdpSocket::bind((ip, 0)).expect("the address is this machine's own");
            assert_eq!(sock.local_addr().unwrap().ip(), IpAddr::V6(ip));
        }
    }

    /// What a hub behind a proxy names instead of its own server. Run with
    /// `cargo test -p telrio-proto --lib public_stun -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn public_stun_servers_tell_a_session_its_address_from_outside() {
        for server in [("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)] {
            // A session asks as a call does, four times in a second and a half. On a path that
            // loses datagrams that is not always enough, and the next session asks anew.
            let mut reflexive = None;
            let ipv4: Vec<IpAddr> = local_addrs().into_iter().filter(IpAddr::is_ipv4).collect();
            for _ in 0..4 {
                let (end, mut candidates) = end(&generate_call_p2p_credentials(), false, &ipv4, Some(server));
                let told = async {
                    loop {
                        let line = candidates.recv().await.expect("the session goes on");
                        if line.contains(" typ srflx ") {
                            break line;
                        }
                    }
                };
                reflexive = tokio::time::timeout(Duration::from_secs(3), told).await.ok();
                end.sess.stop();
                if reflexive.is_some() {
                    break;
                }
            }
            let reflexive = reflexive.unwrap_or_else(|| panic!("{} told nothing", server.0));
            let (addr, _) = ice::parse_candidate(&reflexive).expect("a candidate line");
            assert!(addr.is_ipv4() && !local_addrs().contains(&addr.ip()), "{reflexive}");
            println!("{}: {reflexive}", server.0);
        }
    }

    /// A session on this host and one on another, with nothing between them but what a hub
    /// would pass on: the credentials and the candidate lines, here over a TCP connection.
    /// Each end sends a voice frame every 20 ms and says where its path leads whenever that
    /// changes, with what it has sent and heard until then: cut one way between the two hosts
    /// while it runs, and the call is seen to move to another, and at what cost.
    ///
    /// On one host with `TELRIO_P2P_PEER=listen:<address>:<port>` (the client's end), on the
    /// other with `TELRIO_P2P_PEER=<address>:<port>` (the node's), each run as
    /// `cargo test -p telrio-proto --lib two_hosts -- --ignored --nocapture`.
    /// `TELRIO_P2P_SECS` is how long the call lasts (30).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs a second host"]
    async fn two_hosts_find_each_other_and_say_where_the_call_goes() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let peer = std::env::var("TELRIO_P2P_PEER").expect("TELRIO_P2P_PEER names the other host");
        let secs = std::env::var("TELRIO_P2P_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
        let (stream, node) = match peer.strip_prefix("listen:") {
            Some(at) => (tokio::net::TcpListener::bind(at).await.unwrap().accept().await.unwrap().0, false),
            None => (tokio::net::TcpStream::connect(&peer).await.unwrap(), true),
        };
        let (rd, mut wr) = stream.into_split();
        let mut lines = BufReader::new(rd).lines();

        // The client's end makes the credentials, as the hub would, and tells the node's.
        let creds = if node {
            let line = lines.next_line().await.unwrap().expect("the credentials");
            let mut field = line.split(' ').map(str::to_owned);
            let mut next = || field.next().expect("six fields");
            CallP2pCredentials {
                node_ufrag: next(),
                node_pwd: next(),
                client_ufrag: next(),
                client_pwd: next(),
                node_to_client_srtp_b64: next(),
                client_to_node_srtp_b64: next(),
            }
        } else {
            let c = generate_call_p2p_credentials();
            let fields = [&c.node_ufrag, &c.node_pwd, &c.client_ufrag, &c.client_pwd, &c.node_to_client_srtp_b64, &c.client_to_node_srtp_b64];
            wr.write_all(format!("{}\n", fields.map(String::as_str).join(" ")).as_bytes()).await.unwrap();
            c
        };

        let (mut end, mut candidates) = end(&creds, node, &local_addrs(), None);
        let sess = Arc::clone(&end.sess);
        let told = tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                sess.add_remote_candidates(&[line]);
            }
        });

        // The time of day (UTC), to set what each end says beside the other's and beside
        // what was done to the network between them.
        let started = Instant::now();
        let at = || {
            let day = std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_millis() % 86_400_000;
            format!("{:02}:{:02}:{:06.3}", day / 3_600_000, day / 60_000 % 60, (day % 60_000) as f64 / 1000.0)
        };
        let (mut way, mut found) = (None, false);
        let (mut direct, mut for_hub, mut heard) = (0u32, 0u32, 0u32);
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let mut seq = 0u16;
        while started.elapsed() < Duration::from_secs(secs) {
            tick.tick().await;
            while let Ok(line) = candidates.try_recv() {
                println!("{}  reachable at {line}", at());
                wr.write_all(format!("{line}\n").as_bytes()).await.unwrap();
            }
            while let Ok((_, copy)) = end.voice.try_recv() {
                heard += u32::from(!copy);
            }
            let path = *end.path.lock().unwrap();
            if way != path.map(|p| (p.local, p.peer)) {
                way = path.map(|p| (p.local, p.peer));
                let so_far = format!("{direct} frames by the direct path alone so far, {for_hub} the hub's, {heard} heard");
                match path {
                    Some(p) => println!("{}  direct to {} from {} ({} ms); {so_far}", at(), p.peer, p.local, p.rtt_ms),
                    None => println!("{}  no direct path; {so_far}", at()),
                }
                found |= path.is_some();
            }
            seq = seq.wrapping_add(1);
            let frame = voice(seq, &[0xF0, 0x14, 0xE4, 0xAA, 0xBB, 0xCC, 0xDD]);
            match end.sess.send_direct(&frame) {
                true => direct += 1,
                false => for_hub += 1,
            }
        }
        while let Ok((_, copy)) = end.voice.try_recv() {
            heard += u32::from(!copy);
        }
        println!("{}  {direct} frames went by the direct path alone, {for_hub} were the hub's to carry, {heard} heard", at());
        end.sess.stop();
        told.abort();
        assert!(found, "no direct path between the two hosts");
    }
}
