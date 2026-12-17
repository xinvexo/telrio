//! A line's life on top of an established `Link`: registration, calls, messages and media.
//!
//! One event loop owns everything for the line (IP stack, inner ESP, SIP connections, calls),
//! so nothing here blocks and nothing is locked. Waiting on the network or on the SIM card is a
//! state, not a call: the loop keeps serving media and other signalling meanwhile.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use telrio_proto::{
    CallDirection, CallPhase, DeviceCallRecord, DeviceSmsRecord, LineStage, LineVoice, SmsDirection, VoiceFormat,
    VoicePacket,
};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::watch;

use crate::ims::esp::{ImsSaParams, InnerEsp, PacketBuf, IPPROTO_ESP};
use crate::ims::line::{
    CallStatus, Exit, LineCmd, LineCore, LineEvent, ProbeFut, Reply, PREFER_PROBE_FIRST, PREFER_PROBE_MAX,
};
use crate::ims::link::Link;
use crate::ims::netstack::{summarize_ip, NetStack, TcpId, TcpStatus, UdpId};
use crate::ims::rtp::RtpSession;
use crate::ims::sim::{SimLease, SimStatus};
use crate::ims::sip::{
    build_sip_response, decode_aka_nonce_b64, extract_param, parse_sip_msg, random_hex,
    sip_extract_first_uri, sip_extract_phone_number, sip_parse_digest_challenge,
    sip_parse_security_server, split_header_list, DigestAuth, SecOffer,
    SipDigestChallenge, SipMsg, SipTransport, SipUa,
};
use crate::ims::sms::{
    normalize_sms_address, sms_build_rp_ack_mo, sms_build_rp_data_mo, sms_build_rp_error_mo,
    sms_encode_submit_tpdus, sms_parse_inbound_rp, sms_parse_mt_tpdu, InboundRp, SmsDeliver,
    SmsSubmit, SMS_MAX_PARTS,
};
use crate::ims::store::now_unix_sec;
use crate::modem::{AkaResult, AkaStatus, SimIdentity};

const INITIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REGISTER_TIMEOUT: Duration = Duration::from_secs(10);
const REFRESH_TIMEOUT: Duration = Duration::from_secs(6);
const UDP_T1: Duration = Duration::from_millis(500);
const UDP_T2: Duration = Duration::from_secs(4);
const DEREGISTER_WAIT: Duration = Duration::from_millis(2400);
const MAX_REGISTER_ROUNDS: u8 = 4;
/// How long a challenge may wait for the card (it is busy while a call defers profile switches).
const AKA_GIVE_UP: Duration = Duration::from_secs(30);
const AKA_RETRY: Duration = Duration::from_secs(3);
/// After re-authentication the previous SA set and connection linger this long.
const SA_RETIRE_GRACE: Duration = Duration::from_secs(10);
/// ... and its connections then get this long to close before the set is deleted.
const SA_RETIRE_CLOSE: Duration = Duration::from_secs(3);
const RETRY_AFTER_DROP: Duration = Duration::from_secs(3);
/// Never re-register more often than this, whatever lifetime the network grants.
const MIN_REFRESH_SECS: u64 = 60;

const CALL_UNANSWERED: Duration = Duration::from_secs(90);
const SESSION_REFRESH: Duration = Duration::from_secs(450);
const INVITE_LINGER: Duration = Duration::from_secs(32);
const RTP_TICK: Duration = Duration::from_millis(20);
const RTP_QUEUE: usize = 64;

const SMS_SIP_TIMEOUT: Duration = Duration::from_secs(8);
const SMS_RP_ACK_WAIT: Duration = Duration::from_secs(10);
const SMS_QUEUE_CAP: usize = 16;
/// A part handed to the modem: the network gets a minute, and the card may be busy before that.
const SMS_MODEM_TIMEOUT: Duration = Duration::from_secs(120);
const CONCAT_TTL: Duration = Duration::from_secs(300);

const MAX_CONNS: usize = 10;
const IDLE_WAKE: Duration = Duration::from_secs(30);

/// How the line reaches the IMS core once the link is up.
pub(super) struct Access {
    pub local_ip: IpAddr,
    pub pcscf: Vec<IpAddr>,
    pub volte: bool,
    pub pani: String,
}

enum Outcome {
    Exit(Exit),
    /// Initial TCP 5060 handshake failed before any SIP response arrived; retry this P-CSCF over UDP.
    NextTransport(String),
    /// Never got as far as registering through this P-CSCF; another one may work.
    NextPcscf(String),
}

/// Register through each P-CSCF in turn (falling back from TCP 5060 to UDP 5060 when a P-CSCF
/// refuses or drops initial unprotected TCP) and serve the line until it stops or the link dies.
pub(super) async fn run_session<L: Link>(
    core: &mut LineCore,
    mut link: L,
    access: Access,
    sim_id: SimIdentity,
    lease: SimLease,
) -> Exit {
    core.set_stage(LineStage::Register);
    let mut lease = Some(lease);
    let mut exit = Exit::Retry {
        error: "No P-CSCF available".into(),
        delay: Duration::ZERO,
    };
    'pcscf: for &pcscf in &access.pcscf {
        for transport in [SipTransport::Tcp, SipTransport::Udp] {
            let mut sess = Session::new(
                core,
                link,
                &access,
                pcscf,
                transport,
                sim_id.clone(),
                lease.take(),
            );
            let outcome = sess.run().await;
            (link, lease) = (sess.link, sess.lease);
            match outcome {
                Outcome::Exit(e) => {
                    exit = e;
                    break 'pcscf;
                }
                Outcome::NextTransport(e) if transport == SipTransport::Tcp => {
                    log::debug!(
                        "line {}: P-CSCF {pcscf} TCP 5060 unavailable ({e}), falling back to UDP 5060",
                        core.tag()
                    );
                    continue;
                }
                Outcome::NextTransport(e) | Outcome::NextPcscf(e) => {
                    log::info!("line {}: P-CSCF {pcscf} unusable: {e}", core.tag());
                    exit = Exit::Retry {
                        error: format!("IMS: {e}"),
                        delay: Duration::ZERO,
                    };
                    break;
                }
            }
        }
    }
    link.close().await;
    for ack in core.vacate_acks.drain(..) {
        let _ = ack.send(());
    }
    exit
}

#[derive(Clone, Copy)]
enum Peer {
    Conn(u64),
    Udp(Option<UdpId>, SocketAddr),
}

struct Conn {
    id: u64,
    sock: TcpId,
    rx: Vec<u8>,
    /// Bytes the stack has not accepted yet (connection still opening, or send buffer full).
    tx: Vec<u8>,
    was_up: bool,
    /// Replaced main connection kept open until the old SA set is retired.
    retiring: bool,
}

type AkaFut = Pin<Box<dyn Future<Output = Result<AkaResult, String>> + Send>>;
type ModemSmsFut = Pin<Box<dyn Future<Output = Result<u8, String>> + Send>>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum RegGoal {
    /// Establish (`refresh == false`) or renew (`refresh == true`) our own binding.
    Bind { refresh: bool },
    /// Orderly `Expires: 0` de-registration before leaving the session.
    Unbind,
}

// One per session, so the size of the challenge it may carry costs nothing.
#[allow(clippy::large_enum_variant)]
enum Reg {
    Idle,
    /// The main connection is opening; `REGISTER` goes out when it is up.
    Connecting { goal: RegGoal, deadline: Instant },
    /// `REGISTER` sent and awaiting its final SIP response.
    Awaiting {
        goal: RegGoal,
        cseq: u32,
        deadline: Instant,
        udp_retransmit: Option<(Instant, Duration, Vec<u8>)>,
    },
    /// Challenged (`401` / `407`); waiting for the card to run AKA.
    Aka {
        goal: RegGoal,
        ch: SipDigestChallenge,
        sec_server: String,
        nonce: ([u8; 16], [u8; 16]),
        fut: Option<AkaFut>,
        retry_at: Instant,
        give_up: Instant,
    },
    Registered { refresh_at: Instant },
}

struct Call {
    call_id: String,
    outgoing: bool,
    phase: CallPhase,
    peer_number: String,
    from_hdr: String,
    to_hdr: String,
    /// `To` exactly as sent in our INVITE (needed by `CANCEL`).
    invite_to: String,
    to_tag: String,
    target: String,
    invite_target: String,
    branch: String,
    invite_cseq: u32,
    routes: String,
    /// Inbound INVITE still waiting for our final response.
    saved_invite: Option<(SipMsg, Peer)>,
    rtp: RtpSession,
    rtp_sock: UdpId,
    /// The link's own count of inbound packets when the call began (see `Link::inbound`).
    link_rx_at_start: Option<(u32, u32, u32)>,
    /// How the network turned our INVITE down, if it did.
    rejection: String,
    /// We may send RTP (the peer's SDP is known and, for inbound calls, we answered).
    tx_on: bool,
    next_tick: Instant,
    /// The voice the media plane was told of.
    media_voice: Option<LineVoice>,
    started: Instant,
    started_unix: u64,
    answered: Option<Instant>,
    next_session_refresh: Option<Instant>,
}

/// An INVITE we gave up on (CANCEL sent) whose final response still has to be acknowledged.
struct Lingering {
    call_id: String,
    branch: String,
    invite_cseq: u32,
    from_hdr: String,
    invite_target: String,
    until: Instant,
}

struct SmsPart {
    rp_ref: u8,
    call_id: String,
    sip_ok: bool,
    acked: bool,
}

enum SmsVia {
    /// Sent through the modem, over NAS, instead of over IP.
    Modem,
    /// 3GPP TS 24.341 (`application/vnd.3gpp.sms` `RP-DATA` to `smsc`).
    Ip { smsc: String, target_uri: String },
}

impl SmsVia {
    fn is_modem(&self) -> bool {
        matches!(self, Self::Modem)
    }
}

struct SmsJob {
    to: String,
    text: String,
    via: SmsVia,
    tpdus: Vec<SmsSubmit>,
    parts: Vec<SmsPart>,
    deadline: Instant,
    reply: Option<Reply>,
}

struct ConcatBuf {
    sender: String,
    total: u8,
    updated: Instant,
    parts: HashMap<u8, String>,
}

struct Session<'a, L: Link> {
    core: &'a mut LineCore,
    link: L,
    net: NetStack,
    inner: InnerEsp,
    ua: SipUa,
    sim_id: SimIdentity,
    volte: bool,
    pcscf: IpAddr,
    /// The card lease of the bring-up, given up once registered.
    lease: Option<SimLease>,

    conns: Vec<Conn>,
    next_conn_id: u64,
    /// Connection our requests go out on (`0` = none).
    main_id: u64,
    main_deadline: Option<Instant>,
    main_reopens: (Instant, u8),
    udp_srv: Option<UdpId>,
    /// Outbound UDP client socket (`ephemeral` -> `5060`, then `port_c` -> `port_ps` once protected).
    udp_cli: Option<UdpId>,
    /// Previous protected UDP client socket kept alive until `retire_at` retires the older SA set.
    udp_retiring: Option<UdpId>,
    /// True once at least one SIP response has arrived from this P-CSCF.
    saw_sip_response: bool,

    reg: Reg,
    reg_rounds: u8,
    auts_b64: String,
    ever_registered: bool,
    /// The registrar accepted SMS over IP on this registration. Networks leave it out on
    /// accesses where they deliver short messages another way (over NAS on a cellular bearer):
    /// there the line's messages go through the modem, in both directions.
    smsip: bool,
    /// Messages the modem received for the line, while that is the way they come.
    modem_inbox: Option<UnboundedReceiver<Vec<u8>>>,
    /// The part of the job at the head of the queue that the modem is sending.
    modem_send: Option<ModemSmsFut>,
    retire_at: Option<Instant>,

    calls: Vec<Call>,
    lingering: Vec<Lingering>,
    sms_queue: VecDeque<SmsJob>,
    rp_ref: u8,
    concat_ref: u8,
    concats: HashMap<(String, u16, u8), ConcatBuf>,
    dedup_rp: VecDeque<(String, u16)>,

    outcome: Option<Outcome>,
    /// Set while de-registering: where to go once that finishes, and the hard wall-clock bound.
    close_exit: Option<Exit>,
    close_deadline: Option<Instant>,
    /// On the other access than the one chosen for the line: when to look next whether that
    /// one can be had, and the look in progress.
    prefer_at: Option<Instant>,
    prefer_probe: Option<ProbeFut>,
    policy_stale: bool,
    /// What the SIM thread says of the modem: a line kept from VoLTE looks again when that
    /// changes to what it waited for.
    modem: watch::Receiver<SimStatus>,
    rx_pkts: Vec<PacketBuf>,
    /// A packet of a call's voice from the network, on its way to whoever has the call.
    heard: VoicePacket,
    pkt: Vec<u8>,
    ids: Vec<u64>,
}

/// Resolves when the SIM thread has something new to say of the modem.
async fn modem_news(modem: &mut watch::Receiver<SimStatus>) {
    if modem.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn probe_result(probe: &mut Option<ProbeFut>) -> Result<(), String> {
    match probe {
        Some(f) => f.as_mut().await,
        None => std::future::pending().await,
    }
}

async fn modem_sent(send: &mut Option<ModemSmsFut>) -> Result<u8, String> {
    match send {
        Some(f) => f.as_mut().await,
        None => std::future::pending().await,
    }
}

async fn modem_received(inbox: &mut Option<UnboundedReceiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match inbox {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn aka_result(reg: &mut Reg) -> Result<AkaResult, String> {
    match reg {
        Reg::Aka { fut: Some(f), .. } => f.as_mut().await,
        _ => std::future::pending().await,
    }
}

fn is_esp(ip: &[u8]) -> bool {
    match ip.first().map(|b| b >> 4) {
        Some(4) => ip.len() >= 20 && ip[9] == IPPROTO_ESP,
        Some(6) => ip.len() >= 40 && ip[6] == IPPROTO_ESP,
        _ => false,
    }
}

/// Log one SIP message: start line and `CSeq` at debug level, the whole head at trace level.
fn is_cseq_header(line: &str) -> bool {
    line.as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"cseq:"))
}

fn log_sip(tag: &str, dir: &str, bytes: &[u8]) {
    if !log::log_enabled!(log::Level::Debug) {
        return;
    }
    let head_len = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(bytes.len());
    let head = String::from_utf8_lossy(&bytes[..head_len]);
    if log::log_enabled!(log::Level::Trace) {
        log::trace!("line {tag} SIP {dir}\n{head}");
    } else {
        let cseq = head
            .lines()
            .find(|l| is_cseq_header(l))
            .unwrap_or("");
        log::debug!("line {tag} SIP {dir} {} [{cseq}]", head.lines().next().unwrap_or(""));
    }
}

fn via_requests_rport(via: &str) -> bool {
    let top = via.lines().next().unwrap_or(via);
    top.split(';')
        .skip(1)
        .any(|p| p.trim().eq_ignore_ascii_case("rport"))
}

impl<'a, L: Link> Session<'a, L> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        core: &'a mut LineCore,
        link: L,
        access: &Access,
        pcscf: IpAddr,
        transport: SipTransport,
        sim_id: SimIdentity,
        lease: Option<SimLease>,
    ) -> Self {
        let now = Instant::now();
        let mut modem = core.env.sim.status();
        modem.borrow_and_update();
        Self {
            modem,
            ua: SipUa::new(&sim_id, access.local_ip, pcscf, 5060, access.pani.clone())
                .with_transport(transport),
            net: NetStack::new(access.local_ip, core.cfg.mtu),
            inner: InnerEsp::new(access.local_ip, pcscf),
            core,
            link,
            sim_id,
            volte: access.volte,
            pcscf,
            lease,
            conns: Vec::new(),
            next_conn_id: 1,
            main_id: 0,
            main_deadline: None,
            main_reopens: (now, 0),
            udp_srv: None,
            udp_cli: None,
            udp_retiring: None,
            saw_sip_response: false,
            reg: Reg::Idle,
            reg_rounds: 0,
            auts_b64: String::new(),
            ever_registered: false,
            smsip: true,
            modem_inbox: None,
            modem_send: None,
            retire_at: None,
            calls: Vec::new(),
            lingering: Vec::new(),
            sms_queue: VecDeque::new(),
            rp_ref: 1,
            concat_ref: 1,
            concats: HashMap::new(),
            dedup_rp: VecDeque::new(),
            outcome: None,
            close_exit: None,
            close_deadline: None,
            prefer_at: None,
            prefer_probe: None,
            policy_stale: false,
            rx_pkts: Vec::new(),
            heard: VoicePacket::new(VoiceFormat::Pcmu),
            pkt: Vec::with_capacity(256),
            ids: Vec::new(),
        }
    }

    async fn run(&mut self) -> Outcome {
        if let Err(e) = self.start(Instant::now()) {
            return Outcome::NextPcscf(e);
        }
        loop {
            let now = Instant::now();
            if let Err(reason) = self.pump(now) {
                self.fail(reason);
            }
            if let Some(out) = self.outcome.take() {
                self.cleanup();
                return out;
            }
            let deadline = tokio::time::Instant::from_std(self.next_deadline(now));
            tokio::select! {
                _ = self.link.readable() => {}
                _ = tokio::time::sleep_until(deadline) => {}
                cmd = self.core.cmds.recv() => match cmd {
                    Some(cmd) => self.on_cmd(cmd, Instant::now()),
                    None => self.begin_close(Exit::Stop, true, Instant::now()),
                },
                // What whoever has a call says goes out as it comes, and with it whatever
                // else has come meanwhile: one pass sends them all.
                Some(spoken) = self.core.spoken.1.recv() => {
                    self.on_spoken(&spoken.0, &spoken.1);
                    while let Ok(spoken) = self.core.spoken.1.try_recv() {
                        self.on_spoken(&spoken.0, &spoken.1);
                    }
                }
                res = aka_result(&mut self.reg) => self.on_aka(res, Instant::now()),
                sent = modem_sent(&mut self.modem_send) => self.on_modem_sent(sent, Instant::now()),
                tpdu = modem_received(&mut self.modem_inbox) => match tpdu {
                    Some(tpdu) => self.on_modem_sms(&tpdu, Instant::now()),
                    None => self.modem_inbox = None,
                },
                found = probe_result(&mut self.prefer_probe) => self.on_preferred_probe(found, Instant::now()),
                () = modem_news(&mut self.modem) => self.on_modem_news(Instant::now()),
                changed = self.core.env.policy.changed() => match changed {
                    Ok(()) => self.policy_stale = true,
                    Err(_) => self.begin_close(Exit::Stop, true, Instant::now()),
                },
            }
        }
    }

    /* ---------------------------------------------------------------- plumbing */

    fn start(&mut self, now: Instant) -> Result<(), String> {
        let port_s = self.ua.offer.port_s;
        self.net.tcp_listen(port_s, 4);
        self.udp_srv = Some(self.net.udp_bind(port_s, 8)?.0);
        self.open_main(0, 5060, now)?;
        self.reg_rounds = 1;
        let wait = if self.ua.transport == SipTransport::Tcp {
            INITIAL_CONNECT_TIMEOUT
        } else {
            CONNECT_TIMEOUT
        };
        self.reg = Reg::Connecting {
            goal: RegGoal::Bind { refresh: false },
            deadline: now + wait,
        };
        Ok(())
    }

    /// One pass: link in, protocol stack, sockets, timers, link out.
    fn pump(&mut self, now: Instant) -> Result<(), String> {
        self.link.on_timer(now)?;
        self.link.drain_rx(&mut self.net, &mut self.rx_pkts, now)?;
        let trace = log::log_enabled!(log::Level::Trace);
        for pkt in self.rx_pkts.drain(..) {
            // Whole datagrams only from here on: ESP covers the packet, not its fragments.
            let Some(mut pkt) = self.net.defrag(pkt, now) else {
                continue;
            };
            if is_esp(pkt.bytes()) {
                if let Err(why) = self.inner.open_inbound(&mut pkt) {
                    log::debug!(
                        "line {}: dropped inbound packet ({why}): {}",
                        self.core.tag(),
                        summarize_ip(pkt.bytes()).text
                    );
                    self.net.recycle(pkt);
                    continue;
                }
            }
            if trace {
                let s = summarize_ip(pkt.bytes());
                if s.notable {
                    log::trace!("line {} IP <- {}", self.core.tag(), s.text);
                }
            }
            self.net.ingest(pkt);
        }
        self.net.poll(now);
        self.service_sockets(now);
        self.on_timers(now);
        self.flush(now);
        Ok(())
    }

    fn flush(&mut self, now: Instant) {
        for c in &mut self.conns {
            if !c.tx.is_empty() {
                let n = self.net.tcp_send(c.sock, &c.tx);
                c.tx.drain(..n);
            }
        }
        self.net.poll(now);
        let trace = log::log_enabled!(log::Level::Trace);
        while let Some(mut pkt) = self.net.take_tx() {
            if trace {
                let s = summarize_ip(pkt.bytes());
                if s.notable {
                    log::trace!("line {} IP -> {}", self.core.tag(), s.text);
                }
            }
            self.inner.seal_outbound(&mut pkt);
            self.link.send_ip(&mut pkt, now);
            self.net.recycle(pkt);
        }
    }

    fn next_deadline(&mut self, now: Instant) -> Instant {
        let mut d = now + IDLE_WAKE;
        let mut take = |t: Option<Instant>| {
            if let Some(t) = t {
                d = d.min(t);
            }
        };
        take(self.link.next_deadline());
        take(self.net.poll_at());
        take(self.main_deadline);
        take(self.close_deadline);
        take(self.retire_at);
        take(self.prefer_at);
        take(match &self.reg {
            Reg::Connecting { deadline, .. } => Some(*deadline),
            Reg::Awaiting {
                deadline,
                udp_retransmit: Some((rt, _, _)),
                ..
            } => Some((*deadline).min(*rt)),
            Reg::Awaiting { deadline, .. } => Some(*deadline),
            Reg::Aka { fut: None, retry_at, .. } => Some(*retry_at),
            Reg::Aka { give_up, .. } => Some(*give_up),
            Reg::Registered { refresh_at } => Some(*refresh_at),
            Reg::Idle => None,
        });
        for c in &self.calls {
            if c.tx_on {
                take(Some(c.next_tick));
            }
            if c.answered.is_none() {
                take(Some(c.started + CALL_UNANSWERED));
            }
            take(c.next_session_refresh);
        }
        take(self.sms_queue.front().map(|job| job.deadline));
        take(self.sms_queue.get(1).map(|job| job.deadline));
        if self.policy_stale || !self.concats.is_empty() || !self.lingering.is_empty() {
            take(Some(now + Duration::from_secs(1)));
        }
        d
    }

    fn fail(&mut self, reason: impl Into<String>) {
        if self.close_exit.is_some() {
            return self.finish_close();
        }
        if self.outcome.is_none() {
            self.outcome = Some(Outcome::Exit(Exit::Retry {
                error: reason.into(),
                delay: RETRY_AFTER_DROP,
            }));
        }
    }

    /// A failure to reach this P-CSCF: before the first registration another transport or P-CSCF may do better.
    fn fail_transport(&mut self, reason: &str) {
        if self.close_exit.is_some() {
            return self.finish_close();
        }
        if self.ever_registered {
            self.fail(reason);
        } else if self.outcome.is_none() {
            if self.ua.transport == SipTransport::Tcp && !self.saw_sip_response {
                self.outcome = Some(Outcome::NextTransport(reason.to_string()));
            } else {
                self.outcome = Some(Outcome::NextPcscf(reason.to_string()));
            }
        }
    }

    /// Leave in an orderly way: end calls, optionally de-register through the full `Reg`
    /// state machine (handling idle TCP reopen, UDP T1 retransmit, and `401` AKA challenges),
    /// then report `exit`. From here on the line serves nothing, and says so.
    fn begin_close(&mut self, exit: Exit, deregister: bool, now: Instant) {
        if self.close_exit.is_some() || self.outcome.is_some() {
            return;
        }
        while let Some(id) = self.calls.last().map(|c| c.call_id.clone()) {
            self.hangup_call(&id, now);
        }
        self.prefer_probe = None;
        self.core.st.registered = false;
        self.core.set_stage(LineStage::Leaving);
        if deregister && self.ever_registered {
            self.close_exit = Some(exit);
            self.close_deadline = Some(now + DEREGISTER_WAIT);
            self.start_register_cycle(RegGoal::Unbind, now);
        } else {
            self.outcome = Some(Outcome::Exit(exit));
        }
    }

    fn finish_close(&mut self) {
        self.reg = Reg::Idle;
        self.close_deadline = None;
        self.outcome = Some(Outcome::Exit(self.close_exit.take().unwrap_or(Exit::Stop)));
    }

    /// The session is over: settle everything that was still in progress.
    fn cleanup(&mut self) {
        let now = Instant::now();
        while !self.calls.is_empty() {
            self.finish_call(self.calls.len() - 1, now);
        }
        for mut job in self.sms_queue.drain(..) {
            if let Some(reply) = job.reply.take() {
                let _ = reply.send(Err("line_down".into()));
            }
        }
        self.lease = None;
    }

    fn sync_status(&mut self) {
        for call in &mut self.calls {
            if call.media_voice != call.rtp.voice {
                call.media_voice = call.rtp.voice;
                if let Some(voice) = call.media_voice {
                    self.core.env.media.call_media_open(&call.call_id, voice, &self.core.spoken.0);
                }
            }
        }
        self.core.st.calls = self
            .calls
            .iter()
            .map(|c| CallStatus {
                call_id: c.call_id.clone(),
                outgoing: c.outgoing,
                phase: c.phase,
                peer_number: c.peer_number.clone(),
                voice: c.rtp.voice,
                started_unix_sec: c.started_unix,
            })
            .collect();
        self.core.publish();
    }

    /* ---------------------------------------------------------------- SIP connections */

    fn main_conn(&mut self) -> Option<&mut Conn> {
        let id = self.main_id;
        self.conns.iter_mut().find(|c| c.id == id)
    }

    fn main_up(&mut self) -> bool {
        if self.ua.transport == SipTransport::Udp {
            return self.udp_cli.is_some();
        }
        let Some(sock) = self.main_conn().map(|c| c.sock) else {
            return false;
        };
        self.net.tcp_status(sock) == TcpStatus::Up
    }

    fn add_conn(&mut self, sock: TcpId) -> u64 {
        let id = self.next_conn_id;
        self.next_conn_id += 1;
        self.conns.push(Conn {
            id,
            sock,
            rx: Vec::with_capacity(2048),
            tx: Vec::new(),
            was_up: false,
            retiring: false,
        });
        id
    }

    /// Open the connection (or bind the client UDP socket) requests are sent on and point the
    /// UA's `Via` / `Route` at it.
    fn open_main(&mut self, local_port: u16, remote_port: u16, now: Instant) -> Result<(), String> {
        if self.ua.transport == SipTransport::Udp {
            let (sock, port) = self.net.udp_bind(local_port, 8)?;
            self.udp_cli = Some(sock);
            self.main_deadline = None;
            self.ua.via_port = port;
            self.ua.route_port = remote_port;
            return Ok(());
        }
        let (sock, port) = self
            .net
            .tcp_connect(local_port, SocketAddr::new(self.pcscf, remote_port))?;
        self.main_id = self.add_conn(sock);
        let wait = if !self.ever_registered && !self.inner.is_active() {
            INITIAL_CONNECT_TIMEOUT
        } else {
            CONNECT_TIMEOUT
        };
        self.main_deadline = Some(now + wait);
        self.ua.via_port = port;
        self.ua.route_port = remote_port;
        Ok(())
    }

    fn drop_conn(&mut self, id: u64) {
        if let Some(pos) = self.conns.iter().position(|c| c.id == id) {
            let c = self.conns.remove(pos);
            self.net.tcp_drop(c.sock);
        }
    }

    fn send_main(&mut self, bytes: &[u8]) {
        if self.ua.transport == SipTransport::Udp {
            log_sip(self.core.tag(), "->", bytes);
            if let Some(u) = self.udp_cli {
                let dst = SocketAddr::new(self.pcscf, self.ua.route_port);
                self.net.udp_send(u, dst, bytes);
            }
            return;
        }
        if self.main_id == 0 && matches!(self.reg, Reg::Registered { .. }) {
            // The P-CSCF closed an idle connection; the SAs are still good, so open it again.
            let (lp, rp) = (self.ua.via_port, self.ua.route_port);
            if self.open_main(lp, rp, Instant::now()).is_err() {
                return;
            }
        }
        log_sip(self.core.tag(), "->", bytes);
        if let Some(c) = self.main_conn() {
            c.tx.extend_from_slice(bytes);
        }
    }

    fn send_to(&mut self, peer: Peer, bytes: &[u8]) {
        match peer {
            Peer::Udp(sock, addr) => {
                log_sip(self.core.tag(), "->", bytes);
                let sent = sock.is_some_and(|u| self.net.udp_send(u, addr, bytes));
                if !sent {
                    if let Some(u) = self.udp_srv.or(self.udp_cli) {
                        self.net.udp_send(u, addr, bytes);
                    }
                }
            }
            Peer::Conn(id) => match self.conns.iter_mut().find(|c| c.id == id) {
                Some(c) => {
                    log_sip(self.core.tag(), "->", bytes);
                    c.tx.extend_from_slice(bytes);
                }
                None => self.send_main(bytes),
            },
        }
    }

    fn respond(&mut self, req: &SipMsg, peer: Peer, status: u16, to_tag: &str, extra: &str, body: Option<&str>) {
        let pkt = build_sip_response(
            req,
            status,
            to_tag,
            extra,
            body.map(|_| "application/sdp"),
            body.unwrap_or("").as_bytes(),
        );
        // RFC 3261 §18.2.2 & 3GPP TS 24.229 §5.1.1.2.1: unless the top `Via` requests symmetric
        // `;rport`, protected UDP responses leave from `port_uc` (`udp_cli`) to the P-CSCF's
        // protected server port (`route_port` = `port_ps`), matching the `out_ps` (`spi_ps`) SA.
        if let Peer::Udp(_, addr) = peer {
            if self.inner.is_active() && !via_requests_rport(&req.via) {
                if let Some(u) = self.udp_cli {
                    log_sip(self.core.tag(), "->", &pkt);
                    self.net
                        .udp_send(u, SocketAddr::new(addr.ip(), self.ua.route_port), &pkt);
                    return;
                }
            }
        }
        self.send_to(peer, &pkt);
    }

    fn service_sockets(&mut self, now: Instant) {
        // Inbound connections on the protected server port
        while let Some((sock, _)) = self.net.tcp_accept(self.ua.offer.port_s) {
            if self.conns.len() < MAX_CONNS {
                self.add_conn(sock);
            } else {
                self.net.tcp_drop(sock);
            }
        }

        // SIP over TCP. Handlers may open or drop connections, so walk a snapshot of ids.
        self.ids.clear();
        self.ids.extend(self.conns.iter().map(|c| c.id));
        for i in 0..self.ids.len() {
            let id = self.ids[i];
            let Some(c) = self.conns.iter_mut().find(|c| c.id == id) else {
                continue;
            };
            let sock = c.sock;
            self.net.tcp_recv(sock, &mut c.rx);
            let status = self.net.tcp_status(sock);
            c.was_up |= status == TcpStatus::Up;
            let mut broken = false;
            while let Some(c) = self.conns.iter_mut().find(|c| c.id == id) {
                match parse_sip_msg(&c.rx, false) {
                    Ok(Some((msg, used))) => {
                        log_sip(self.core.tag(), "<-", &c.rx[..used]);
                        c.rx.drain(..used);
                        self.on_sip(msg, Peer::Conn(id), now);
                    }
                    Ok(None) => break,
                    Err(_) => {
                        // The stream cannot be re-synchronised; only a new connection helps.
                        broken = true;
                        break;
                    }
                }
            }
            if (broken || status == TcpStatus::Down) && self.conns.iter().any(|c| c.id == id) {
                if !broken {
                    if let Some(c) = self.conns.iter_mut().find(|c| c.id == id) {
                        if !c.tx.is_empty() {
                            let n = self.net.tcp_send(c.sock, &c.tx);
                            c.tx.drain(..n);
                        }
                    }
                }
                self.drop_conn(id);
                self.on_conn_closed(id, now);
            }
        }
        if self.main_deadline.is_some_and(|t| now >= t) {
            self.main_deadline = None;
            if self.main_id != 0 && !self.main_up() {
                let id = self.main_id;
                self.drop_conn(id);
                self.on_conn_closed(id, now);
            }
        }

        // SIP over UDP (protected server port, plus client/retiring ports when using UDP SIP)
        for u in [self.udp_srv, self.udp_cli, self.udp_retiring].into_iter().flatten() {
            loop {
                let core = &*self.core;
                let Some((parsed, src)) = self.net.udp_recv(u, |data, src| {
                    log_sip(core.tag(), "<-", data);
                    (parse_sip_msg(data, true), src)
                }) else {
                    break;
                };
                if let Ok(Some((msg, _))) = parsed {
                    self.on_sip(msg, Peer::Udp(Some(u), src), now);
                }
            }
        }

        // RTP: what the network sends goes on to whoever has the call, as it came.
        for idx in 0..self.calls.len() {
            loop {
                let c = &mut self.calls[idx];
                let heard = &mut self.heard;
                let Some(voice) = self.net.udp_recv(c.rtp_sock, |data, src| c.rtp.receive(data, src, heard)) else {
                    break;
                };
                if voice {
                    self.core.env.media.downlink(&c.call_id, &self.heard);
                }
            }
        }
    }

    /// What whoever has a call said, on its way to the network as it came. Before the line
    /// may send (a caller's microphone is open while the far end rings) it goes nowhere.
    fn on_spoken(&mut self, call_id: &str, packet: &VoicePacket) {
        let Some(c) = self.calls.iter_mut().find(|c| c.tx_on && *c.call_id == *call_id) else {
            return;
        };
        if let (true, Some(remote)) = (c.rtp.relay(packet, &mut self.pkt), c.rtp.remote) {
            self.net.udp_send(c.rtp_sock, remote, &self.pkt);
        }
    }

    fn reopen_registered_main(&mut self, now: Instant) {
        if now.duration_since(self.main_reopens.0) > Duration::from_secs(60) {
            self.main_reopens = (now, 0);
        }
        self.main_reopens.1 += 1;
        let (lp, rp) = (self.ua.via_port, self.ua.route_port);
        if self.main_reopens.1 > 3 || self.open_main(lp, rp, now).is_err() {
            self.fail("P-CSCF closed SIP connection");
        }
    }

    fn on_conn_closed(&mut self, id: u64, now: Instant) {
        if id != self.main_id {
            return;
        }
        self.main_id = 0;
        self.main_deadline = None;
        match &self.reg {
            Reg::Connecting { goal: RegGoal::Unbind, .. }
            | Reg::Awaiting { goal: RegGoal::Unbind, .. } => self.finish_close(),
            Reg::Connecting { .. } => self.fail_transport("SIP TCP connection to P-CSCF failed"),
            Reg::Awaiting { .. } => self.fail_transport("P-CSCF closed SIP connection"),
            // A new connection is opened once the card has answered the challenge.
            Reg::Aka { .. } | Reg::Idle => {}
            Reg::Registered { .. } => self.reopen_registered_main(now),
        }
    }

    /* ---------------------------------------------------------------- registration */

    /// Begin a refresh or graceful unbind, pre-rotating `SecOffer` (`TS 24.229 §5.1.1.4`)
    /// so an unexpected `401` + `Security-Server` re-challenge never collides with active SPIs/ports.
    fn start_register_cycle(&mut self, goal: RegGoal, now: Instant) {
        if self.inner.is_active() {
            self.ua.offer = SecOffer::new(Some(self.ua.offer.port_s));
        }
        self.reg_rounds = 0;
        self.auts_b64.clear();
        self.next_register_round(goal, now);
    }

    fn send_register(&mut self, goal: RegGoal, now: Instant) {
        let expires = if goal == RegGoal::Unbind { 0 } else { self.ua.expires };
        let (pkt, cseq) = self.ua.build_register(expires, &self.auts_b64);
        let bytes = pkt.into_bytes();
        self.send_main(&bytes);
        let udp_retransmit = (self.ua.transport == SipTransport::Udp)
            .then(|| (now + UDP_T1, UDP_T1, bytes));
        let wait = match goal {
            RegGoal::Unbind => DEREGISTER_WAIT,
            RegGoal::Bind { refresh: true } => REFRESH_TIMEOUT,
            RegGoal::Bind { refresh: false } => REGISTER_TIMEOUT,
        };
        self.reg = Reg::Awaiting {
            goal,
            cseq,
            deadline: now + wait,
            udp_retransmit,
        };
    }

    /// Send the next `REGISTER` of this cycle on whatever connection is (or becomes) usable.
    fn next_register_round(&mut self, goal: RegGoal, now: Instant) {
        self.reg_rounds += 1;
        if self.reg_rounds > MAX_REGISTER_ROUNDS {
            return match goal {
                RegGoal::Unbind => self.finish_close(),
                RegGoal::Bind { .. } => self.fail("too many SIP REGISTER challenges"),
            };
        }
        if self.main_up() {
            return self.send_register(goal, now);
        }
        if self.main_id == 0 {
            // Protected flows must come from the negotiated client port.
            let lp = if self.inner.is_active() { self.ua.via_port } else { 0 };
            let rp = self.ua.route_port;
            if let Err(e) = self.open_main(lp, rp, now) {
                return match goal {
                    RegGoal::Unbind => self.finish_close(),
                    RegGoal::Bind { .. } => self.fail_transport(&e),
                };
            }
        }
        let wait = if matches!(goal, RegGoal::Unbind) {
            DEREGISTER_WAIT
        } else {
            CONNECT_TIMEOUT
        };
        self.reg = Reg::Connecting {
            goal,
            deadline: now + wait,
        };
    }

    fn aka_future(&self, rand16: [u8; 16], autn16: [u8; 16]) -> AkaFut {
        let sim = self.core.env.sim.clone();
        let id = self.sim_id.clone();
        let iccid = self.core.cfg.iccid.clone();
        Box::pin(async move { sim.aka(&id, &iccid, rand16, autn16).await })
    }

    fn on_register_response(&mut self, msg: SipMsg, now: Instant) {
        let Reg::Awaiting { ref goal, cseq, .. } = self.reg else {
            return;
        };
        if msg.status_code < 200 || msg.cseq_num() != Some(cseq) {
            return;
        }
        let goal = goal.clone();
        match msg.status_code {
            401 | 407 => {
                let proxy = msg.status_code == 407;
                let hdr = if proxy { &msg.proxy_auth } else { &msg.www_auth };
                let parsed = sip_parse_digest_challenge(hdr, proxy)
                    .and_then(|ch| decode_aka_nonce_b64(&ch.nonce).map(|nonce| (ch, nonce)));
                match parsed {
                    Ok((ch, nonce)) => {
                        let give_up = match &goal {
                            RegGoal::Unbind => self.close_deadline.unwrap_or(now + DEREGISTER_WAIT),
                            _ => now + AKA_GIVE_UP,
                        };
                        self.reg = Reg::Aka {
                            goal,
                            ch,
                            sec_server: msg.sec_server,
                            nonce,
                            fut: Some(self.aka_future(nonce.0, nonce.1)),
                            retry_at: now,
                            give_up,
                        };
                    }
                    Err(e) => match goal {
                        RegGoal::Unbind => self.finish_close(),
                        RegGoal::Bind { .. } => self.fail(e),
                    },
                }
            }
            200 => match goal {
                RegGoal::Bind { refresh } => self.on_registered(&msg, refresh, now),
                RegGoal::Unbind => self.finish_close(),
            },
            423 if matches!(goal, RegGoal::Bind { .. })
                && msg.min_expires.is_some_and(|m| m > self.ua.expires) =>
            {
                self.ua.expires = msg.min_expires.unwrap_or(self.ua.expires);
                self.next_register_round(goal, now);
            }
            code => match goal {
                RegGoal::Unbind => self.finish_close(),
                RegGoal::Bind { .. } => {
                    self.fail(format!("SIP REGISTER rejected: {code} {}", msg.reason))
                }
            },
        }
    }

    fn on_registered(&mut self, msg: &SipMsg, refresh: bool, now: Instant) {
        let endpoint = format!("{}:{}", self.ua.local_host, self.ua.offer.port_s);
        let our_binding = split_header_list(&msg.contact).find(|binding| {
            sip_extract_first_uri(binding)
                .split_once('@')
                .and_then(|(_, host)| host.split([';', '?']).next())
                .is_some_and(|addr| addr.eq_ignore_ascii_case(&endpoint))
        });
        let granted = our_binding
            .and_then(|binding| extract_param(binding, "expires")?.parse().ok())
            .or(msg.expires)
            .filter(|&e| e > 0);
        if let Some(exp) = granted {
            self.ua.expires = exp;
        }
        if !msg.service_route.is_empty() {
            self.ua.service_route = msg.service_route.clone();
        }
        if !msg.assoc_uri.is_empty() {
            if self.ua.assoc_sip_uri.is_empty() {
                let sip = msg
                    .assoc_uri
                    .split(',')
                    .map(sip_extract_first_uri)
                    .find(|u| u.starts_with("sip:"));
                self.ua.assoc_sip_uri = sip.unwrap_or_default();
            }
            if let Some(num) = sip_extract_phone_number(&msg.assoc_uri) {
                self.ua.phone_number = num;
            }
        }
        if self.ua.assoc_sip_uri.is_empty() {
            self.ua.assoc_sip_uri = self.ua.impu.clone();
        }
        // The registrar repeats, on our binding, the feature tags it accepted: short messages
        // go over IP when `+g.3gpp.smsip` (TS 24.341 §5.3.2.2) is among them.
        let smsip = our_binding.is_none_or(|b| b.to_ascii_lowercase().contains("+g.3gpp.smsip"));
        let smsip_changed = std::mem::replace(&mut self.smsip, smsip) != smsip;

        let refresh_in = (u64::from(self.ua.expires) * 3 / 4).max(MIN_REFRESH_SECS);
        let new_sa_set = self.conns.iter().any(|c| c.retiring) || self.udp_retiring.is_some();
        if new_sa_set {
            self.retire_at = Some(now + SA_RETIRE_GRACE);
        }
        if refresh {
            log::debug!(
                "line {}: registration refreshed{}, next in {refresh_in}s",
                self.core.tag(),
                if new_sa_set { " on a new SA set" } else { "" }
            );
        } else {
            log::info!(
                "line {}: registered via {} over {}, number {}, lifetime {}s",
                self.core.tag(),
                self.pcscf,
                if self.volte { "VoLTE" } else { "VoWiFi" },
                if self.ua.phone_number.is_empty() { "unknown" } else { &self.ua.phone_number },
                self.ua.expires
            );
        }
        // Without it, on the cellular bearer, they come and go through the modem.
        let via_modem = !smsip && self.volte;
        if via_modem && self.modem_inbox.is_none() {
            self.modem_inbox = Some(self.core.env.sim.sms_inbox(&self.core.cfg.iccid));
        } else if !via_modem {
            self.modem_inbox = None;
        }
        if smsip_changed {
            log::info!(
                "line {}: the network {} SMS over IP on this access{}",
                self.core.tag(),
                if smsip { "offers" } else { "does not offer" },
                if via_modem { "; short messages go through the modem" } else { "" }
            );
        }
        if !refresh {
            let policy = self.core.env.policy.borrow().clone();
            if self.core.access_plan(&policy).volte_first == self.volte {
                self.core.prefer_wait = PREFER_PROBE_FIRST;
                self.core.st.mode_unavailable.clear();
            } else if self.core.st.mode_unavailable.is_empty() {
                // The choice changed while the line was coming up on what was chosen then.
                self.prefer_at = Some(now);
            } else {
                // The chosen access was tried and not had: it is looked for again later.
                self.schedule_preferred_probe(now);
            }
        }

        self.ever_registered = true;
        self.lease = None;
        self.core.served = true;
        self.core.st.registered = true;
        self.core.st.last_error.clear();
        if self.core.st.number != self.ua.phone_number && !self.ua.phone_number.is_empty() {
            self.core.st.number = self.ua.phone_number.clone();
            self.core.emit(LineEvent::Number {
                iccid: self.core.st.iccid.clone(),
                number: self.ua.phone_number.clone(),
            });
        }
        self.core.set_stage(LineStage::Registered);
        self.reg = Reg::Registered {
            refresh_at: now + Duration::from_secs(refresh_in),
        };
    }

    fn on_aka(&mut self, res: Result<AkaResult, String>, now: Instant) {
        let Reg::Aka { goal, ch, sec_server, fut, retry_at, .. } = &mut self.reg else {
            return;
        };
        *fut = None;
        let aka = match res {
            Ok(a) => a,
            Err(_) => {
                // The card is unavailable for now (a call defers profile switches): ask again.
                *retry_at = now + AKA_RETRY;
                return;
            }
        };
        let (goal, ch, sec_server) = (goal.clone(), ch.clone(), std::mem::take(sec_server));
        let followup = !matches!(goal, RegGoal::Bind { refresh: false });
        let auth = |res: Vec<u8>| DigestAuth {
            ch,
            res,
            cnonce: random_hex(8),
            nc: 0,
        };
        match aka.status {
            AkaStatus::SyncFailure => {
                log::info!("line {}: SQN out of sync, resynchronising (AUTS)", self.core.tag());
                self.auts_b64 = Base64::encode_string(&aka.auts);
                self.ua.auth = Some(auth(Vec::new()));
                self.next_register_round(goal, now);
            }
            AkaStatus::Ok => {
                self.auts_b64.clear();
                self.ua.auth = Some(auth(aka.res));
                // Initial registration, or the network renegotiates during re-authentication:
                // set up the new SA set and move to a connection it protects.
                if !sec_server.is_empty() && (followup || !self.inner.is_active()) {
                    if let Err(e) = self.adopt_security(&sec_server, &aka.ck, &aka.ik, followup, now) {
                        return match goal {
                            RegGoal::Unbind => self.finish_close(),
                            RegGoal::Bind { .. } => self.fail(e),
                        };
                    }
                    self.reg_rounds += 1;
                    let wait = if matches!(goal, RegGoal::Unbind) {
                        DEREGISTER_WAIT
                    } else {
                        CONNECT_TIMEOUT
                    };
                    self.reg = Reg::Connecting {
                        goal,
                        deadline: now + wait,
                    };
                } else {
                    self.next_register_round(goal, now);
                }
            }
            _ => match goal {
                RegGoal::Unbind => self.finish_close(),
                RegGoal::Bind { .. } => {
                    self.fail(format!("USIM IMS AKA failed (sw=0x{:04X})", aka.sw))
                }
            },
        }
    }

    fn adopt_security(
        &mut self,
        sec_server: &str,
        ck: &[u8; 16],
        ik: &[u8; 16],
        refresh: bool,
        now: Instant,
    ) -> Result<(), String> {
        let sec = sip_parse_security_server(sec_server)?;
        let o = self.ua.offer;
        self.inner.install(
            ImsSaParams {
                spi_uc: o.spi_c,
                spi_us: o.spi_s,
                spi_pc: sec.spi_c,
                spi_ps: sec.spi_s,
                port_uc: o.port_c,
                port_us: o.port_s,
                port_pc: sec.port_c,
                port_ps: sec.port_s,
                ealg: sec.ealg,
                alg: sec.alg,
            },
            ck,
            ik,
        )?;
        log::debug!(
            "line {}: ipsec-3gpp SA set {:?}/{:?}, UE ports {}/{}, P-CSCF ports {}/{}",
            self.core.tag(),
            sec.ealg,
            sec.alg,
            o.port_c,
            o.port_s,
            sec.port_c,
            sec.port_s
        );
        let old_main = self.main_id;
        let old_udp = self.udp_cli.take();
        self.open_main(o.port_c, sec.port_s, now)?;
        if self.ua.transport == SipTransport::Tcp {
            // 3GPP TS 24.229 §4.2A: `ipsec-3gpp` protects both TCP and UDP on `port_c`/`port_s`;
            // bind UDP `port_c` alongside TCP `port_c` so UDP responses (`port_uc -> port_ps`) and
            // `< 1300`-byte inbound UDP requests work seamlessly.
            self.udp_cli = self.net.udp_bind(o.port_c, 8).ok().map(|(u, _)| u);
        }
        if refresh {
            // Every connection/socket open so far, ours and the P-CSCF's, belongs to the SA set
            // being replaced. In-flight dialogs may still get answers there for a while.
            let new_main = self.main_id;
            for c in self.conns.iter_mut().filter(|c| c.id != new_main) {
                c.retiring = true;
            }
            if let Some(prev_retiring) = self.udp_retiring.take() {
                self.net.udp_drop(prev_retiring);
            }
            self.udp_retiring = old_udp;
        } else {
            self.drop_conn(old_main);
            if let Some(u) = old_udp {
                self.net.udp_drop(u);
            }
        }
        self.ua.sec_verify = Some(sec.verify_value);
        Ok(())
    }

    fn registration_timers(&mut self, now: Instant) {
        if self.close_deadline.is_some_and(|t| now >= t) {
            return self.finish_close();
        }
        enum Step {
            None,
            SendRegister(RegGoal),
            ConnectTimeout(RegGoal),
            RegisterTimeout(RegGoal),
            UdpRetransmit,
            AkaRetry([u8; 16], [u8; 16]),
            AkaGiveUp(RegGoal),
            Refresh,
        }
        let step = match &self.reg {
            Reg::Connecting { goal, deadline } => {
                if now >= *deadline {
                    Step::ConnectTimeout(goal.clone())
                } else {
                    Step::SendRegister(goal.clone())
                }
            }
            Reg::Awaiting { goal, deadline, .. } if now >= *deadline => {
                Step::RegisterTimeout(goal.clone())
            }
            Reg::Awaiting {
                udp_retransmit: Some((rt, _, _)),
                ..
            } if now >= *rt => Step::UdpRetransmit,
            Reg::Aka { goal, give_up, .. } if now >= *give_up => Step::AkaGiveUp(goal.clone()),
            Reg::Aka { fut: None, retry_at, nonce, .. } if now >= *retry_at => Step::AkaRetry(nonce.0, nonce.1),
            Reg::Registered { refresh_at } if now >= *refresh_at => Step::Refresh,
            _ => Step::None,
        };
        match step {
            Step::None => {}
            Step::SendRegister(goal) => {
                if self.main_up() {
                    self.send_register(goal, now);
                }
            }
            Step::ConnectTimeout(goal) => match goal {
                RegGoal::Unbind => self.finish_close(),
                RegGoal::Bind { .. } => self.fail_transport("SIP TCP connect to P-CSCF timed out"),
            },
            Step::RegisterTimeout(goal) => match goal {
                RegGoal::Unbind => self.finish_close(),
                RegGoal::Bind { .. } => self.fail_transport("SIP REGISTER timed out"),
            },
            Step::UdpRetransmit => {
                let pkt = if let Reg::Awaiting {
                    udp_retransmit: Some((rt, gap, bytes)),
                    ..
                } = &mut self.reg
                {
                    let next_gap = (*gap * 2).min(UDP_T2);
                    *gap = next_gap;
                    *rt = now + next_gap;
                    Some(bytes.clone())
                } else {
                    None
                };
                if let Some(bytes) = pkt {
                    self.send_main(&bytes);
                }
            }
            Step::AkaGiveUp(goal) => match goal {
                RegGoal::Unbind => self.finish_close(),
                RegGoal::Bind { .. } => self.fail("USIM unavailable for IMS authentication"),
            },
            Step::AkaRetry(rand16, autn16) => {
                let new_fut = self.aka_future(rand16, autn16);
                if let Reg::Aka { fut, .. } = &mut self.reg {
                    *fut = Some(new_fut);
                }
            }
            Step::Refresh => {
                self.start_register_cycle(RegGoal::Bind { refresh: true }, now);
            }
        }
    }

    /* ---------------------------------------------------------------- SIP dispatch */

    fn on_sip(&mut self, msg: SipMsg, peer: Peer, now: Instant) {
        if msg.is_response {
            self.saw_sip_response = true;
            match msg.cseq_method().as_str() {
                "REGISTER" => self.on_register_response(msg, now),
                "MESSAGE" => self.on_message_response(&msg, now),
                "INVITE" => self.on_invite_response(msg, now),
                _ => {}
            }
            return;
        }
        match msg.method.to_ascii_uppercase().as_str() {
            "OPTIONS" => self.respond(&msg, peer, 200, "ok", "", None),
            "NOTIFY" => {
                self.respond(&msg, peer, 200, "ntf", "", None);
                let ours = format!("@{}:{}", self.ua.local_host, self.ua.offer.port_s);
                if let Some(reason) = msg.reg_notify_terminated(&ours) {
                    log::warn!("line {}: {reason}; re-registering", self.core.tag());
                    self.fail(reason);
                }
            }
            "MESSAGE" => self.on_message_request(msg, peer, now),
            "INVITE" => self.on_invite_request(msg, peer, now),
            "ACK" => {
                // A delayed-offer call gets the peer's SDP in the ACK.
                if !msg.body.is_empty() {
                    if let Some(c) = self.calls.iter_mut().find(|c| c.call_id == msg.call_id) {
                        if c.rtp.configure_remote_sdp(&msg.body).is_ok() {
                            self.sync_status();
                        }
                    }
                }
            }
            "PRACK" | "UPDATE" => match self.calls.iter_mut().find(|c| c.call_id == msg.call_id) {
                Some(c) => {
                    let tag = c.to_tag.clone();
                    let sdp = if msg.body.is_empty() {
                        None
                    } else {
                        if c.rtp.configure_remote_sdp(&msg.body).is_err() {
                            return self.respond(&msg, peer, 488, &tag, "", None);
                        }
                        let answer = c.rtp.build_answer_sdp();
                        self.sync_status();
                        Some(answer)
                    };
                    self.respond(&msg, peer, 200, &tag, "", sdp.as_deref());
                }
                None => self.respond(&msg, peer, 481, "", "", None),
            },
            "CANCEL" => {
                let ringing = self
                    .calls
                    .iter()
                    .position(|c| c.call_id == msg.call_id && c.saved_invite.is_some());
                match ringing {
                    Some(idx) => {
                        let tag = self.calls[idx].to_tag.clone();
                        self.respond(&msg, peer, 200, &tag, "", None);
                        if let Some((invite, invite_peer)) = self.calls[idx].saved_invite.take() {
                            self.respond(&invite, invite_peer, 487, &tag, "", None);
                        }
                        self.finish_call(idx, now);
                    }
                    None => self.respond(&msg, peer, 481, "", "", None),
                }
            }
            "BYE" => match self.calls.iter().position(|c| c.call_id == msg.call_id) {
                Some(idx) => {
                    self.respond(&msg, peer, 200, "", "", None);
                    self.finish_call(idx, now);
                }
                None => self.respond(&msg, peer, 481, "", "", None),
            },
            _ => self.respond(&msg, peer, 405, "", "", None),
        }
    }

    /* ---------------------------------------------------------------- calls */

    #[allow(clippy::too_many_arguments)]
    fn new_call(&mut self, call_id: String, outgoing: bool, peer_number: String, now: Instant) -> Option<Call> {
        // Room for a whole receive batch: a path that delivers in bursts loses nothing here.
        let (rtp_sock, port) = self.net.udp_bind_rtp(RTP_QUEUE).ok()?;
        let rtp = RtpSession::new(self.net.local_ip(), port);
        Some(Call {
            call_id,
            outgoing,
            phase: if outgoing { CallPhase::Dialing } else { CallPhase::Ringing },
            peer_number,
            from_hdr: String::new(),
            to_hdr: String::new(),
            invite_to: String::new(),
            to_tag: String::new(),
            target: String::new(),
            invite_target: String::new(),
            branch: String::new(),
            invite_cseq: 1,
            routes: String::new(),
            saved_invite: None,
            media_voice: None,
            rtp,
            rtp_sock,
            link_rx_at_start: self.link.inbound(),
            rejection: String::new(),
            tx_on: false,
            next_tick: now,
            started: now,
            started_unix: now_unix_sec(),
            answered: None,
            next_session_refresh: None,
        })
    }

    /// The call is real now: announce it to the media plane and the card scheduler, and list it.
    fn add_call(&mut self, call: Call) {
        log::info!(
            "line {}: call {} {}",
            self.core.tag(),
            if call.outgoing { "to" } else { "from" },
            call.peer_number
        );
        self.core.env.sim.call_started();
        self.calls.push(call);
        self.sync_status();
    }

    /// Remove the call and write its history record. Signalling is the caller's business.
    fn finish_call(&mut self, idx: usize, now: Instant) {
        let c = self.calls.remove(idx);
        self.net.udp_drop(c.rtp_sock);
        self.core.env.media.call_media_close(&c.call_id);
        self.core.env.sim.call_ended();
        let duration = c.answered.map_or(0, |a| now.duration_since(a).as_secs()) as u32;
        // What the link lost while the call was up tells a lossy path from a lossy sender.
        let link_rx = match (c.link_rx_at_start, self.link.inbound()) {
            (Some(then), Some(now)) => format!(
                "; link: {} packets in, {} missing, {} late",
                now.0.saturating_sub(then.0),
                now.1.saturating_sub(then.1),
                now.2.saturating_sub(then.2)
            ),
            _ => String::new(),
        };
        log::info!(
            "line {}: call with {} ended ({}); {} RTP: sent {}, received {}, lost {}, late {}{link_rx}",
            self.core.tag(),
            c.peer_number,
            if c.answered.is_some() {
                format!("{duration}s")
            } else if c.rejection.is_empty() {
                "unanswered".to_string()
            } else {
                format!("rejected: {}", c.rejection)
            },
            c.rtp.codec_name(),
            c.rtp.tx_packets,
            c.rtp.rx_packets,
            c.rtp.rx_lost,
            c.rtp.rx_late
        );
        self.core.emit(LineEvent::Call(DeviceCallRecord {
            remote_id: String::new(),
            line_iccid: self.core.st.iccid.clone(),
            line_number: self.ua.phone_number.clone(),
            line_label: String::new(),
            direction: if c.outgoing { CallDirection::Outbound } else { CallDirection::Inbound },
            peer_number: c.peer_number,
            duration_sec: duration,
            answered: c.answered.is_some(),
            timestamp_sec: now_unix_sec(),
        }));
        self.sync_status();
    }

    fn mark_answered(c: &mut Call, now: Instant) {
        if c.answered.is_none() {
            c.answered = Some(now);
            c.started_unix = now_unix_sec();
            c.next_session_refresh = Some(now + SESSION_REFRESH);
        }
        c.phase = CallPhase::Active;
        if !c.tx_on {
            c.tx_on = true;
            c.next_tick = now;
        }
    }

    fn dial(&mut self, number: &str, now: Instant) -> Result<String, String> {
        if !matches!(self.reg, Reg::Registered { .. }) && !self.ever_registered {
            return Err("slot_not_registered".into());
        }
        if !self.calls.is_empty() {
            return Err("call_already_active".into());
        }
        let number = number.trim();
        let mut call = self
            .new_call(String::new(), true, number.to_string(), now)
            .ok_or("rtp_open_failed")?;
        let inv = self.ua.build_invite(number, &call.rtp.build_offer_sdp());
        self.send_main(inv.pkt.as_bytes());
        call.call_id = inv.call_id.clone();
        call.from_hdr = inv.from_hdr;
        call.invite_to = inv.to_hdr.clone();
        call.to_hdr = inv.to_hdr;
        call.target = inv.target.clone();
        call.invite_target = inv.target;
        call.branch = inv.branch;
        call.invite_cseq = inv.cseq;
        call.routes = self.ua.format_default_routes();
        self.add_call(call);
        Ok(inv.call_id)
    }

    fn answer(&mut self, call_id: &str, now: Instant) -> Result<String, String> {
        let Some(idx) = self
            .calls
            .iter()
            .position(|c| c.call_id == call_id && !c.outgoing && c.phase == CallPhase::Ringing)
        else {
            return Err("call_not_ringing".into());
        };
        let Some((invite, peer)) = self.calls[idx].saved_invite.take() else {
            return Err("missing_invite".into());
        };
        let contact = self.ua.format_dialog_contact();
        let c = &mut self.calls[idx];
        let sdp = c.rtp.build_answer_sdp();
        let tag = c.to_tag.clone();
        Self::mark_answered(c, now);
        self.respond(&invite, peer, 200, &tag, &contact, Some(&sdp));
        self.sync_status();
        Ok("ok".into())
    }

    /// End a call from our side with whatever signalling its state calls for.
    fn hangup_call(&mut self, call_id: &str, now: Instant) {
        let Some(idx) = self.calls.iter().position(|c| c.call_id == call_id) else {
            return;
        };
        let c = &mut self.calls[idx];
        if let Some((invite, peer)) = c.saved_invite.take() {
            // Declining an inbound call that is still ringing
            let tag = c.to_tag.clone();
            let status = if now.duration_since(c.started) >= CALL_UNANSWERED { 480 } else { 486 };
            self.respond(&invite, peer, status, &tag, "", None);
        } else if c.outgoing && c.phase != CallPhase::Active {
            let pkt = self.ua.build_dialog_req(
                "CANCEL",
                &c.invite_target,
                Some(&c.branch),
                c.invite_cseq,
                &c.from_hdr,
                &c.invite_to,
                &c.call_id,
                "",
                "",
                None,
            );
            self.lingering.push(Lingering {
                call_id: c.call_id.clone(),
                branch: c.branch.clone(),
                invite_cseq: c.invite_cseq,
                from_hdr: c.from_hdr.clone(),
                invite_target: c.invite_target.clone(),
                until: now + INVITE_LINGER,
            });
            self.send_main(pkt.as_bytes());
        } else {
            let cseq = self.ua.take_cseq();
            let pkt = self.ua.build_dialog_req(
                "BYE", &c.target, None, cseq, &c.from_hdr, &c.to_hdr, &c.call_id, &c.routes, "", None,
            );
            self.send_main(pkt.as_bytes());
        }
        self.finish_call(idx, now);
    }

    fn on_invite_request(&mut self, msg: SipMsg, peer: Peer, now: Instant) {
        let contact = self.ua.format_dialog_contact();
        if let Some(c) = self.calls.iter_mut().find(|c| c.call_id == msg.call_id) {
            let tag = c.to_tag.clone();
            if c.saved_invite.as_ref().is_some_and(|(inv, _)| inv.cseq == msg.cseq) {
                // Retransmission of the INVITE we are still ringing for
                return self.respond(&msg, peer, 180, &tag, &contact, None);
            }
            // re-INVITE: session refresh, hold/resume or codec change
            if !msg.body.is_empty() && c.rtp.configure_remote_sdp(&msg.body).is_err() {
                return self.respond(&msg, peer, 488, &tag, "", None);
            }
            let sdp = c.rtp.build_answer_sdp();
            self.sync_status();
            return self.respond(&msg, peer, 200, &tag, &contact, Some(&sdp));
        }
        if !self.calls.is_empty() {
            return self.respond(&msg, peer, 486, "busy", "", None);
        }
        self.respond(&msg, peer, 100, "", "", None);

        let peer_number = sip_extract_phone_number(&msg.pai)
            .or_else(|| sip_extract_phone_number(&msg.from))
            .unwrap_or_else(|| "Unknown".into());
        let Some(mut call) = self.new_call(msg.call_id.clone(), false, peer_number, now) else {
            return self.respond(&msg, peer, 488, "err", "", None);
        };
        if !msg.body.is_empty() && call.rtp.configure_remote_sdp(&msg.body).is_err() {
            self.net.udp_drop(call.rtp_sock);
            return self.respond(&msg, peer, 488, "err", "", None);
        }

        call.to_tag = format!("{:08x}", telrio_proto::random::random::<u32>());
        call.from_hdr = format!("{};tag={}", msg.to, call.to_tag);
        call.to_hdr = msg.from.clone();
        call.target = sip_extract_first_uri(&msg.contact);
        call.routes = msg
            .record_route
            .split(',')
            .filter(|rr| !rr.trim().is_empty())
            .map(|rr| format!("Route: {}\r\n", rr.trim()))
            .collect();
        self.respond(&msg, peer, 180, &call.to_tag, &contact, None);
        call.saved_invite = Some((msg, peer));
        self.add_call(call);
    }

    fn on_invite_response(&mut self, msg: SipMsg, now: Instant) {
        let Some(idx) = self.calls.iter().position(|c| c.outgoing && c.call_id == msg.call_id) else {
            return self.on_lingering_invite_response(&msg);
        };
        if msg.status_code < 180 {
            return;
        }
        let c = &mut self.calls[idx];
        if msg.status_code >= 300 {
            // ACK for a failure belongs to the INVITE transaction: same branch, same route.
            let ack = self.ua.build_dialog_req(
                "ACK",
                &c.invite_target,
                Some(&c.branch),
                c.invite_cseq,
                &c.from_hdr,
                &msg.to,
                &c.call_id,
                "",
                "",
                None,
            );
            self.send_main(ack.as_bytes());
            self.calls[idx].rejection = msg.rejection();
            return self.finish_call(idx, now);
        }

        if msg.has_to_tag() {
            c.to_hdr = msg.to.clone();
        }
        let contact_uri = sip_extract_first_uri(&msg.contact);
        if !contact_uri.is_empty() {
            c.target = contact_uri;
        }
        if !msg.record_route.is_empty() {
            // The UAC's route set is the Record-Route list reversed.
            c.routes = msg
                .record_route
                .split(',')
                .rev()
                .map(|r| format!("Route: {}\r\n", r.trim()))
                .collect();
        }
        if !msg.body.is_empty() && c.rtp.configure_remote_sdp(&msg.body).is_ok() && !c.tx_on {
            // Early media: start our RTP too, so the path is open in both directions.
            c.tx_on = true;
            c.next_tick = now;
        }

        if msg.status_code < 200 {
            c.phase = CallPhase::Ringing;
            if !msg.rseq.is_empty() && msg.require.to_ascii_lowercase().contains("100rel") {
                let cseq = self.ua.take_cseq();
                let rack = format!("RAck: {} {}\r\n", msg.rseq.trim(), msg.cseq.trim());
                let prack = self.ua.build_dialog_req(
                    "PRACK", &c.target, None, cseq, &c.from_hdr, &c.to_hdr, &c.call_id, &c.routes, &rack, None,
                );
                self.send_main(prack.as_bytes());
            }
        } else {
            let ack = self.ua.build_dialog_req(
                "ACK", &c.target, None, c.invite_cseq, &c.from_hdr, &c.to_hdr, &c.call_id, &c.routes, "", None,
            );
            Self::mark_answered(c, now);
            self.send_main(ack.as_bytes());
        }
        self.sync_status();
    }

    /// Final response to an INVITE we already cancelled.
    fn on_lingering_invite_response(&mut self, msg: &SipMsg) {
        let Some(pos) = self.lingering.iter().position(|l| l.call_id == msg.call_id) else {
            return;
        };
        if msg.status_code < 200 {
            return;
        }
        let l = self.lingering.remove(pos);
        if msg.status_code >= 300 {
            let ack = self.ua.build_dialog_req(
                "ACK", &l.invite_target, Some(&l.branch), l.invite_cseq, &l.from_hdr, &msg.to, &l.call_id, "", "", None,
            );
            return self.send_main(ack.as_bytes());
        }
        // The callee answered before our CANCEL got there: complete the dialog, then end it.
        let contact_uri = sip_extract_first_uri(&msg.contact);
        let target = if contact_uri.is_empty() { l.invite_target.as_str() } else { contact_uri.as_str() };
        let routes: String = msg
            .record_route
            .split(',')
            .rev()
            .filter(|r| !r.trim().is_empty())
            .map(|r| format!("Route: {}\r\n", r.trim()))
            .collect();
        let ack = self.ua.build_dialog_req(
            "ACK", target, None, l.invite_cseq, &l.from_hdr, &msg.to, &l.call_id, &routes, "", None,
        );
        let cseq = self.ua.take_cseq();
        let bye = self.ua.build_dialog_req(
            "BYE", target, None, cseq, &l.from_hdr, &msg.to, &l.call_id, &routes, "", None,
        );
        self.send_main(ack.as_bytes());
        self.send_main(bye.as_bytes());
    }

    fn call_timers(&mut self, now: Instant) {
        let mut idx = 0;
        while idx < self.calls.len() {
            let c = &mut self.calls[idx];
            if c.answered.is_none() && now.duration_since(c.started) >= CALL_UNANSWERED {
                let id = c.call_id.clone();
                self.hangup_call(&id, now);
                continue;
            }
            if c.next_session_refresh.is_some_and(|t| now >= t) {
                c.next_session_refresh = Some(now + SESSION_REFRESH);
                let cseq = self.ua.take_cseq();
                let update = self.ua.build_dialog_req(
                    "UPDATE",
                    &c.target,
                    None,
                    cseq,
                    &c.from_hdr,
                    &c.to_hdr,
                    &c.call_id,
                    &c.routes,
                    "Session-Expires: 1800;refresher=uac\r\nSupported: timer\r\n",
                    None,
                );
                self.send_main(update.as_bytes());
            }

            // The line's own 20 ms clock. The voice of whoever has the call does not wait
            // for it (`on_spoken`); what leaves on it is the line's own: a DTMF digit, and
            // the pause that goes on when that end has gone quiet.
            let c = &mut self.calls[idx];
            while c.tx_on && now >= c.next_tick {
                c.next_tick += RTP_TICK;
                if now.duration_since(c.next_tick) > Duration::from_millis(100) {
                    c.next_tick = now + RTP_TICK;
                }
                if let (true, Some(remote)) = (c.rtp.tick(&mut self.pkt), c.rtp.remote) {
                    self.net.udp_send(c.rtp_sock, remote, &self.pkt);
                }
            }
            idx += 1;
        }
        self.lingering.retain(|l| now < l.until);
    }

    /* ---------------------------------------------------------------- SMS */

    /// 3GPP TS 24.341 §5.3.1.2 / §5.3.2.1: resolve `(rp_destination_smsc, sip_target_uri)` from
    /// `EF_PSISMSC` (`ISIM` -> `USIM/DF_TELECOM`) falling back to `EF_SMSP`.
    fn resolve_ip_smsc(&self) -> Result<(String, String), &'static str> {
        let psi = self.sim_id.psi_smsc.trim();
        if !psi.is_empty() {
            let low = psi.to_ascii_lowercase();
            if low.starts_with("sip:") || low.starts_with("tel:") {
                let rp_smsc = sip_extract_phone_number(psi)
                    .and_then(|n| normalize_sms_address(&n).ok())
                    .or_else(|| normalize_sms_address(&self.sim_id.smsc).ok())
                    .unwrap_or_else(|| "00".to_string());
                return Ok((rp_smsc, psi.to_string()));
            }
            if let Ok(num) = normalize_sms_address(psi) {
                let uri = self.ua.format_target_uri(&num);
                return Ok((num, uri));
            }
        }
        let smsc = normalize_sms_address(&self.sim_id.smsc).map_err(|_| "smsc_unavailable")?;
        let target_uri = self.ua.format_target_uri(&smsc);
        Ok((smsc, target_uri))
    }

    fn send_sms(&mut self, to: &str, text: String, reply: Reply, now: Instant) {
        let job = (|| {
            if self.sms_queue.len() >= SMS_QUEUE_CAP {
                return Err("ims_line_busy");
            }
            if text.is_empty() {
                return Err("empty_sms_text");
            }
            let to = normalize_sms_address(to).map_err(|_| "invalid_sms_recipient")?;
            if !self.ever_registered {
                return Err("slot_not_registered");
            }
            let via = if self.smsip {
                let (smsc, target_uri) = self.resolve_ip_smsc()?;
                SmsVia::Ip { smsc, target_uri }
            } else if self.volte {
                SmsVia::Modem
            } else {
                return Err("sms_over_ip_not_offered");
            };
            self.concat_ref = self.concat_ref.wrapping_add(1);
            let tpdus = sms_encode_submit_tpdus(&to, &text, self.rp_ref, self.concat_ref)
                .map_err(|_| "sms_encode_failed")?;
            Ok(SmsJob {
                to,
                text,
                via,
                tpdus,
                parts: Vec::new(),
                deadline: now + SMS_SIP_TIMEOUT,
                reply: None,
            })
        })();
        match job {
            Err(e) => {
                let _ = reply.send(Err(e.into()));
            }
            Ok(mut job) => {
                job.reply = Some(reply);
                self.sms_queue.push_back(job);
                if self.sms_queue.len() == 1 {
                    self.sms_send_next_part(now);
                }
            }
        }
    }

    /// Submit the next part of the job at the head of the queue.
    fn sms_send_next_part(&mut self, now: Instant) {
        let Some(job) = self.sms_queue.front_mut() else {
            return;
        };
        let idx = job.parts.len();
        let rp_ref = self.rp_ref;
        self.rp_ref = self.rp_ref.wrapping_add(1);
        let tpdu = &mut job.tpdus[idx];
        tpdu.tp_mr = rp_ref;
        match &job.via {
            SmsVia::Modem => {
                let (sim, iccid, raw) = (
                    self.core.env.sim.clone(),
                    self.core.cfg.iccid.clone(),
                    tpdu.encode(),
                );
                self.modem_send = Some(Box::pin(async move { sim.send_sms(&iccid, raw).await }));
                job.parts.push(SmsPart {
                    rp_ref,
                    call_id: String::new(),
                    sip_ok: true,
                    acked: false,
                });
                job.deadline = now + SMS_MODEM_TIMEOUT;
            }
            SmsVia::Ip { smsc, target_uri } => {
                let Ok(rp) = sms_build_rp_data_mo(rp_ref, smsc, tpdu) else {
                    return self.sms_finish(Err("rp_encode_failed".into()), now);
                };
                let (pkt, _, call_id) = self.ua.build_sms_message(target_uri, None, &rp);
                job.parts.push(SmsPart {
                    rp_ref,
                    call_id,
                    sip_ok: false,
                    acked: false,
                });
                job.deadline = now + SMS_SIP_TIMEOUT;
                self.send_main(&pkt);
            }
        }
    }

    /// The modem's answer for the part it was given.
    fn on_modem_sent(&mut self, sent: Result<u8, String>, now: Instant) {
        self.modem_send = None;
        let Some(job) = self.sms_queue.front_mut().filter(|j| j.via.is_modem()) else {
            return;
        };
        match sent {
            Ok(_) => {
                if let Some(part) = job.parts.last_mut() {
                    part.acked = true;
                }
                if job.parts.len() < job.tpdus.len() {
                    self.sms_send_next_part(now);
                } else {
                    self.sms_check_done(now);
                }
            }
            Err(e) => self.sms_finish(Err(format!("modem_rejected_{e}")), now),
        }
    }

    /// A message the modem received over NAS.
    fn on_modem_sms(&mut self, tpdu: &[u8], now: Instant) {
        match sms_parse_mt_tpdu(tpdu) {
            Ok(deliv) if !deliv.is_status_report && !deliv.is_sim_data_download => self.record_inbound_sms(deliv, now),
            Ok(_) => {}
            Err(e) => log::debug!("line {}: unreadable message from the modem: {e}", self.core.tag()),
        }
    }

    fn sms_finish(&mut self, result: Result<String, String>, now: Instant) {
        let Some(mut job) = self.sms_queue.pop_front() else {
            return;
        };
        // What the modem says about a part of this job no longer matters.
        self.modem_send = None;
        match &result {
            Ok(_) => log::info!(
                "line {}: SMS to {} sent ({} part(s))",
                self.core.tag(),
                job.to,
                job.tpdus.len()
            ),
            Err(e) => log::warn!("line {}: SMS to {} failed: {e}", self.core.tag(), job.to),
        }
        if result.is_ok() {
            self.core.emit(LineEvent::Sms(DeviceSmsRecord {
                remote_id: String::new(),
                line_iccid: self.core.st.iccid.clone(),
                line_number: self.ua.phone_number.clone(),
                line_label: String::new(),
                direction: SmsDirection::Out,
                peer_number: std::mem::take(&mut job.to),
                text: std::mem::take(&mut job.text),
                timestamp_sec: now_unix_sec(),
            }));
        }
        if let Some(reply) = job.reply.take() {
            let _ = reply.send(result);
        }
        self.expire_waiting_sms(now);
        if !self.sms_queue.is_empty() {
            self.sms_send_next_part(now);
        }
    }

    /// The job is done once every part was accepted by SIP and confirmed by the service centre.
    fn sms_check_done(&mut self, now: Instant) {
        let done = self.sms_queue.front().is_some_and(|j| {
            j.parts.len() == j.tpdus.len() && j.parts.iter().all(|p| p.sip_ok && p.acked)
        });
        if done {
            self.sms_finish(Ok("ok".into()), now);
        }
    }

    fn on_message_response(&mut self, msg: &SipMsg, now: Instant) {
        let Some(job) = self.sms_queue.front_mut() else {
            return;
        };
        if msg.status_code < 200 {
            return;
        }
        let Some(part) = job.parts.iter_mut().find(|p| p.call_id == msg.call_id && !p.sip_ok) else {
            return;
        };
        if msg.status_code >= 300 {
            return self.sms_finish(Err(format!("sip_rejected_{}", msg.rejection())), now);
        }
        part.sip_ok = true;
        if job.parts.len() < job.tpdus.len() {
            self.sms_send_next_part(now);
        } else {
            job.deadline = now + SMS_RP_ACK_WAIT;
            self.sms_check_done(now);
        }
    }

    fn expire_waiting_sms(&mut self, now: Instant) {
        self.sms_queue.retain_mut(|job| {
            if !job.parts.is_empty() || now < job.deadline {
                return true;
            }
            if let Some(reply) = job.reply.take() {
                let _ = reply.send(Err("ims_line_busy".into()));
            }
            false
        });
    }

    fn sms_timers(&mut self, now: Instant) {
        if self.sms_queue.get(1).is_some_and(|job| now >= job.deadline) {
            self.expire_waiting_sms(now);
        }
        if let Some(job) = self.sms_queue.front() {
            if now >= job.deadline {
                // SIP accepted every part but the service centre stayed silent: the network has
                // the message, so report success as before. A missing SIP answer is a failure,
                // and so is a modem that does not come back.
                let accepted = job.parts.len() == job.tpdus.len()
                    && job.parts.iter().all(|p| p.sip_ok);
                let result = match (job.via.is_modem(), accepted) {
                    (true, _) => Err("modem_timeout".into()),
                    (false, true) => Ok("ok".into()),
                    (false, false) => Err("sip_message_timeout".into()),
                };
                self.sms_finish(result, now);
            }
        }
        // A multipart message that never completes is delivered with what arrived.
        let stale: Vec<_> = self
            .concats
            .iter()
            .filter(|(_, b)| now.duration_since(b.updated) >= CONCAT_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            if let Some(buf) = self.concats.remove(&key) {
                self.emit_inbound_sms(buf.sender.clone(), Self::join_parts(&buf));
            }
        }
    }

    fn join_parts(buf: &ConcatBuf) -> String {
        (1..=buf.total)
            .map(|seq| buf.parts.get(&seq).map_or("[…]", String::as_str))
            .collect()
    }

    fn emit_inbound_sms(&mut self, sender: String, text: String) {
        log::info!("line {}: SMS from {sender} ({} chars)", self.core.tag(), text.chars().count());
        self.core.emit(LineEvent::Sms(DeviceSmsRecord {
            remote_id: String::new(),
            line_iccid: self.core.st.iccid.clone(),
            line_number: self.ua.phone_number.clone(),
            line_label: String::new(),
            direction: SmsDirection::In,
            peer_number: sender,
            text,
            timestamp_sec: now_unix_sec(),
        }));
    }

    fn record_inbound_sms(&mut self, deliv: SmsDeliver, now: Instant) {
        let single = !deliv.is_concat
            || deliv.concat_total <= 1
            || usize::from(deliv.concat_total) > SMS_MAX_PARTS
            || deliv.concat_seq == 0
            || deliv.concat_seq > deliv.concat_total;
        if single {
            return self.emit_inbound_sms(deliv.sender, deliv.text);
        }
        let key = (deliv.sender.clone(), deliv.concat_ref, deliv.concat_total);
        let buf = self.concats.entry(key.clone()).or_insert_with(|| ConcatBuf {
            sender: deliv.sender.clone(),
            total: deliv.concat_total,
            updated: now,
            parts: HashMap::new(),
        });
        buf.updated = now;
        buf.parts.insert(deliv.concat_seq, deliv.text);
        if buf.parts.len() == usize::from(buf.total) {
            if let Some(done) = self.concats.remove(&key) {
                self.emit_inbound_sms(done.sender.clone(), Self::join_parts(&done));
            }
        }
    }

    fn remember_inbound_rp(&mut self, key: (String, u16)) -> bool {
        if self.dedup_rp.contains(&key) {
            return true;
        }
        if self.dedup_rp.len() >= 16 {
            self.dedup_rp.pop_front();
        }
        self.dedup_rp.push_back(key);
        false
    }

    fn on_message_request(&mut self, msg: SipMsg, peer: Peer, now: Instant) {
        self.respond(&msg, peer, 200, "msg", "", None);
        if !msg.content_type.to_ascii_lowercase().contains("vnd.3gpp.sms") {
            return;
        }
        match sms_parse_inbound_rp(&msg.body) {
            Ok(InboundRp::Deliver { rp_ref, result }) => {
                let is_dup = self.remember_inbound_rp((msg.call_id.clone(), u16::from(rp_ref)));
                let ack_target =
                    sip_extract_first_uri(if msg.pai.is_empty() { &msg.from } else { &msg.pai });
                let rp = match &result {
                    Ok(_) => sms_build_rp_ack_mo(rp_ref),
                    Err(_) => sms_build_rp_error_mo(rp_ref, 95),
                };
                let (pkt, _, _) = self.ua.build_sms_message(&ack_target, Some(&msg.call_id), &rp);
                self.send_main(&pkt);
                match result {
                    Ok(mut deliv) => {
                        if deliv.sender.is_empty() {
                            let hdr = if msg.pai.is_empty() { &msg.from } else { &msg.pai };
                            deliv.sender =
                                sip_extract_phone_number(hdr).unwrap_or_else(|| "unknown".into());
                        }
                        if !is_dup && !deliv.is_status_report && !deliv.is_sim_data_download {
                            self.record_inbound_sms(deliv, now);
                        }
                    }
                    Err(e) => {
                        log::warn!("line {}: unreadable 3GPP SMS TPDU: {e}", self.core.tag());
                    }
                }
            }
            // The service centre's verdict on a message we submitted
            Ok(InboundRp::Ack { rp_ref }) => {
                if let Some(part) = self
                    .sms_queue
                    .front_mut()
                    .and_then(|j| j.parts.iter_mut().find(|p| p.rp_ref == rp_ref))
                {
                    part.acked = true;
                    self.sms_check_done(now);
                }
            }
            Ok(InboundRp::Error { rp_ref, cause }) => {
                let ours = self
                    .sms_queue
                    .front()
                    .is_some_and(|j| j.parts.iter().any(|p| p.rp_ref == rp_ref));
                if ours {
                    self.sms_finish(Err(format!("smsc_rejected_cause_{cause}")), now);
                }
            }
            Ok(InboundRp::Other) => {}
            Err(e) => {
                log::warn!(
                    "line {}: malformed 3GPP SIP MESSAGE ({} bytes): {e}",
                    self.core.tag(),
                    msg.body.len()
                );
            }
        }
    }

    /* ---------------------------------------------------------------- commands, timers, policy */

    fn on_cmd(&mut self, cmd: LineCmd, now: Instant) {
        if self.close_exit.is_some() {
            if let LineCmd::VacateCellular { ack } = cmd {
                if self.volte {
                    self.core.vacate_acks.push(ack);
                } else {
                    let _ = ack.send(());
                }
                return;
            }
            return cmd.reject_unregistered();
        }
        match cmd {
            LineCmd::Dial { number, reply } => {
                let _ = reply.send(self.dial(&number, now));
            }
            LineCmd::Answer { call_id, reply } => {
                let _ = reply.send(self.answer(&call_id, now));
            }
            LineCmd::Hangup { call_id, reply } => {
                self.hangup_call(&call_id, now);
                let _ = reply.send(Ok("ok".into()));
            }
            LineCmd::Dtmf { call_id, digit, reply } => {
                let res = match self.calls.iter_mut().find(|c| c.call_id == call_id) {
                    Some(c) => match c.rtp.queue_dtmf(digit) {
                        true => Ok("ok".to_string()),
                        false => Err("dtmf_unavailable".to_string()),
                    },
                    None => Err("call_not_active".to_string()),
                };
                let _ = reply.send(res);
            }
            LineCmd::SendSms { to, text, reply } => self.send_sms(&to, text, reply, now),
            LineCmd::Adopt { iccid } => self.core.cfg.iccid = iccid,
            LineCmd::Refresh => {
                if let Reg::Registered { refresh_at } = &mut self.reg {
                    *refresh_at = now;
                }
            }
            LineCmd::VacateCellular { ack } => {
                if self.volte {
                    self.core.vacate_acks.push(ack);
                    self.begin_close(
                        Exit::Retry {
                            error: String::new(),
                            delay: Duration::ZERO,
                        },
                        true,
                        now,
                    );
                } else {
                    let _ = ack.send(());
                }
            }
            LineCmd::Reconnect => self.begin_close(
                Exit::Retry {
                    error: String::new(),
                    delay: Duration::ZERO,
                },
                true,
                now,
            ),
            LineCmd::Stop { deregister } => self.begin_close(Exit::Stop, deregister, now),
        }
    }

    fn on_timers(&mut self, now: Instant) {
        self.registration_timers(now);
        if self.retire_at.is_some_and(|t| now >= t) {
            // First the connections/sockets of the replaced SA set say goodbye (still under its
            // protection), then the set itself goes.
            let retired: Vec<u64> = self.conns.iter().filter(|c| c.retiring).map(|c| c.id).collect();
            if retired.is_empty() {
                if let Some(u) = self.udp_retiring.take() {
                    self.net.udp_drop(u);
                }
                self.retire_at = None;
                self.inner.retire_older();
            } else {
                self.retire_at = Some(now + SA_RETIRE_CLOSE);
                for id in retired {
                    self.drop_conn(id);
                }
            }
        }
        self.call_timers(now);
        self.sms_timers(now);
        if self.policy_stale && self.calls.is_empty() {
            self.policy_stale = false;
            self.apply_policy(now);
        }
        self.look_for_preferred(now);
    }

    /// React to a changed engine policy, but never under a call: the access chosen for the
    /// line may be another now, so look at once whether it should move. A look that was under
    /// way was for the choice as it stood, and is dropped.
    fn apply_policy(&mut self, now: Instant) {
        self.core.env.policy.borrow_and_update();
        self.core.prefer_wait = PREFER_PROBE_FIRST;
        self.prefer_probe = None;
        if self.ever_registered {
            self.prefer_at = Some(now);
        }
    }

    /// The modem's state changed. A line that is kept from VoLTE does not wait for its next
    /// look when what it was kept by may be over: the modem is registered, with the card on
    /// the line's profile. (A radio that has only just been switched on finds its network a
    /// while after VoLTE was asked for.)
    fn on_modem_news(&mut self, now: Instant) {
        let modem = self.modem.borrow_and_update();
        let on_our_profile = self.core.cfg.iccid.is_empty() || modem.card_slot.active_iccid() == self.core.cfg.iccid;
        let volte_may_be_there = modem.cellular_registered && on_our_profile;
        drop(modem);
        let kept_from_volte = !self.volte && !self.core.st.mode_unavailable.is_empty();
        if volte_may_be_there && kept_from_volte && self.prefer_probe.is_none() && self.close_exit.is_none() {
            self.core.prefer_wait = PREFER_PROBE_FIRST;
            self.prefer_at = Some(now);
        }
    }

    fn schedule_preferred_probe(&mut self, now: Instant) {
        self.prefer_at = Some(now + self.core.prefer_wait);
        self.core.prefer_wait = (self.core.prefer_wait * 2).min(PREFER_PROBE_MAX);
    }

    /// Registered on the other access than the one chosen for the line: find out, when it is
    /// time, whether that one is there now.
    fn look_for_preferred(&mut self, now: Instant) {
        if self.prefer_probe.is_some() || self.close_exit.is_some() || !self.prefer_at.is_some_and(|t| now >= t) {
            return;
        }
        self.prefer_at = None;
        let policy = self.core.env.policy.borrow().clone();
        let plan = self.core.access_plan(&policy);
        if plan.volte_first == self.volte {
            // The line is where it was chosen to be: the choice came round to it.
            if !self.core.st.mode_unavailable.is_empty() {
                self.core.st.mode_unavailable.clear();
                self.core.publish();
            }
            return;
        }
        if !matches!(self.reg, Reg::Registered { .. }) || !self.calls.is_empty() || !self.sms_queue.is_empty() {
            self.prefer_at = Some(now + PREFER_PROBE_FIRST);
            return;
        }
        self.prefer_probe = Some(self.core.preferred_access_probe(&policy, &self.sim_id, plan.volte_first));
    }

    /// The look is over. The chosen access is there: the line leaves for it, unless something
    /// came up meanwhile that it has to see through first. It is not: the line stays, says
    /// what is in the way, and looks again later.
    fn on_preferred_probe(&mut self, found: Result<(), String>, now: Instant) {
        self.prefer_probe = None;
        if self.close_exit.is_some() {
            return;
        }
        let busy = !self.calls.is_empty() || !self.sms_queue.is_empty();
        match found {
            Ok(()) if !busy => {
                log::info!(
                    "line {}: {} can be had now, moving over",
                    self.core.tag(),
                    if self.volte { "VoWiFi" } else { "VoLTE" }
                );
                self.core.st.mode_unavailable.clear();
                self.begin_close(
                    Exit::Retry {
                        error: String::new(),
                        delay: Duration::ZERO,
                    },
                    true,
                    now,
                );
            }
            Ok(()) => self.prefer_at = Some(now + PREFER_PROBE_FIRST),
            Err(why) => {
                if self.core.st.mode_unavailable != why {
                    log::info!(
                        "line {}: {} cannot be had ({why}), staying on {}",
                        self.core.tag(),
                        if self.volte { "VoWiFi" } else { "VoLTE" },
                        if self.volte { "VoLTE" } else { "VoWiFi" }
                    );
                    self.core.st.mode_unavailable = why;
                    self.core.publish();
                }
                self.schedule_preferred_probe(now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::{mpsc, oneshot, watch, Notify};

    use super::*;
    use crate::ims::line::{LineCfg, LineEnv, LineStatus, MediaSink, Policy};
    use crate::ims::sim::Sim;

    #[test]
    fn cseq_log_filter_does_not_slice_non_ascii_headers_at_invalid_boundaries() {
        assert!(is_cseq_header("CSeq: 17 INVITE"));
        assert!(is_cseq_header("cseq: 17 INVITE"));
        assert!(!is_cseq_header("注释😀"));
    }

    /// A media plane that keeps what it is told and handed: the voice of each call, and
    /// the packets that came from the network.
    #[derive(Default)]
    struct KeepingMedia {
        voices: std::sync::Mutex<Vec<(String, LineVoice)>>,
        heard: std::sync::Mutex<Vec<VoicePacket>>,
    }

    impl MediaSink for KeepingMedia {
        fn call_media_open(&self, id: &str, voice: LineVoice, _spoken: &mpsc::Sender<crate::ims::line::Spoken>) {
            self.voices.lock().unwrap().push((id.to_string(), voice));
        }
        fn call_media_close(&self, _id: &str) {}
        fn downlink(&self, _id: &str, packet: &VoicePacket) {
            self.heard.lock().unwrap().push(packet.clone());
        }
    }

    struct VecLink {
        tx: Vec<Vec<u8>>,
    }

    impl Link for VecLink {
        async fn readable(&mut self) {
            std::future::pending().await
        }
        fn drain_rx(&mut self, _net: &mut NetStack, _out: &mut Vec<PacketBuf>, _now: Instant) -> Result<(), String> {
            Ok(())
        }
        fn send_ip(&mut self, pkt: &mut PacketBuf, _now: Instant) {
            self.tx.push(pkt.bytes().to_vec());
        }
        fn on_timer(&mut self, _now: Instant) -> Result<(), String> {
            Ok(())
        }
        fn next_deadline(&self) -> Option<Instant> {
            None
        }
        async fn close(&mut self) {}
    }

    fn make_core() -> (LineCore, mpsc::Sender<LineCmd>) {
        let sim = Sim::spawn_with_budget(Box::new(|| None), String::new(), false, Duration::ZERO);
        let (policy_tx, policy) = watch::channel(Policy::default());
        std::mem::forget(policy_tx);
        let (events, _ev_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmds) = mpsc::channel(16);
        let (status, _st_rx) = watch::channel(LineStatus::default());
        let core = LineCore {
            cfg: LineCfg {
                mtu: 1280,
                ..Default::default()
            },
            env: LineEnv {
                sim,
                policy,
                media: Arc::new(KeepingMedia::default()),
                events,
                changed: Arc::new(Notify::new()),
            },
            cmds,
            spoken: mpsc::channel(16),
            status,
            st: LineStatus::default(),
            ike_profile: None,
            prefer_wait: PREFER_PROBE_FIRST,
            vacate_acks: Vec::new(),
            served: false,
        };
        (core, cmd_tx)
    }

    fn sample_sim_id() -> SimIdentity {
        SimIdentity {
            iccid: "89860300000000000101".into(),
            imsi: "460110536621411".into(),
            mcc: "460".into(),
            mnc: "11".into(),
            imei: "860205055401909".into(),
            smsc: "+8613334262200".into(),
            ..Default::default()
        }
    }

    fn local_session(core: &mut LineCore) -> Session<'_, VecLink> {
        let pcscf = IpAddr::from([10, 10, 0, 1]);
        let access = Access {
            local_ip: IpAddr::from([10, 10, 0, 2]),
            pcscf: vec![pcscf],
            volte: true,
            pani: String::new(),
        };
        Session::new(core, VecLink { tx: Vec::new() }, &access, pcscf, SipTransport::Tcp, sample_sim_id(), None)
    }

    fn spoken(seq: u16) -> VoicePacket {
        VoicePacket {
            format: VoiceFormat::Pcma,
            marker: false,
            seq,
            timestamp: u32::from(seq) * 160,
            payload: vec![0xD5; 160],
        }
    }

    #[tokio::test]
    async fn what_whoever_has_the_call_says_goes_to_the_network_once_the_line_may_send() {
        let (mut core, _commands) = make_core();
        let mut session = local_session(&mut core);
        let start = Instant::now();
        let mut call = session.new_call("outbound".into(), true, "123".into(), start).unwrap();
        call.rtp.configure_remote_sdp(b"v=0\r\nc=IN IP4 10.10.0.1\r\nm=audio 40002 RTP/AVP 8\r\n").unwrap();
        session.add_call(call);
        // The far end rings: what the caller says meanwhile goes nowhere.
        session.on_spoken("outbound", &spoken(0));
        assert_eq!(session.calls[0].rtp.tx_packets, 0);
        // It answers. From here each packet leaves as it comes, whatever the line's own
        // clock does, and the line adds nothing to a voice that is there.
        Session::<VecLink>::mark_answered(&mut session.calls[0], start);
        (1..4).for_each(|seq| session.on_spoken("outbound", &spoken(seq)));
        session.on_spoken("another", &spoken(4));
        session.call_timers(start + RTP_TICK * 3);
        assert_eq!(session.calls[0].rtp.tx_packets, 3);
    }

    #[tokio::test]
    async fn the_media_plane_is_told_of_a_calls_voice_when_the_network_has_said_and_when_it_changes() {
        let (mut core, _commands) = make_core();
        let media = Arc::new(KeepingMedia::default());
        core.env.media = media.clone();
        let mut session = local_session(&mut core);
        let call = session.new_call("outbound".into(), true, "123".into(), Instant::now()).unwrap();
        session.add_call(call);
        // Dialling: nothing is agreed on, and there is nothing to tell.
        assert!(media.voices.lock().unwrap().is_empty());
        assert_eq!(session.core.st.calls[0].voice, None);

        let wideband = b"v=0\r\nc=IN IP4 10.10.0.1\r\nm=audio 40002 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\na=fmtp:96 mode-set=0,1,2\r\n";
        session.calls[0].rtp.configure_remote_sdp(wideband).unwrap();
        session.sync_status();
        session.sync_status();
        session.calls[0].rtp.configure_remote_sdp(b"v=0\r\nc=IN IP4 10.10.0.1\r\nm=audio 40002 RTP/AVP 8\r\n").unwrap();
        session.sync_status();
        let (amr_wb, pcma) = (LineVoice { format: VoiceFormat::AmrWb, modes: 0b111 }, LineVoice::new(VoiceFormat::Pcma, 0));
        assert_eq!(*media.voices.lock().unwrap(), [("outbound".to_string(), amr_wb), ("outbound".to_string(), pcma)]);
        // And so is whoever looks at the line.
        assert_eq!(session.core.st.calls[0].voice, Some(pcma));
    }

    #[tokio::test]
    async fn queued_sms_expires_without_ever_being_submitted_to_the_modem() {
        let (mut core, _commands) = make_core();
        let mut session = local_session(&mut core);
        session.ever_registered = true;
        session.smsip = false;
        let start = Instant::now();
        let mut responses = Vec::new();
        for index in 0..=SMS_QUEUE_CAP {
            let (reply, result) = oneshot::channel();
            session.send_sms("123", format!("message {index}"), reply, start);
            responses.push(result);
        }
        assert_eq!(session.sms_queue.len(), SMS_QUEUE_CAP);
        assert_eq!(responses.pop().unwrap().try_recv().unwrap().unwrap_err(), "ims_line_busy");
        session.sms_timers(start + SMS_SIP_TIMEOUT);
        assert_eq!(session.sms_queue.len(), 1);
        session.on_modem_sent(Ok(1), start + SMS_MODEM_TIMEOUT);
        assert!(session.sms_queue.is_empty());
        assert!(session.modem_send.is_none());
        assert!(responses.remove(0).try_recv().unwrap().is_ok());
        for mut result in responses {
            assert_eq!(result.try_recv().unwrap().unwrap_err(), "ims_line_busy");
        }
    }

    fn aka_challenge_response(cseq: u32, with_sec_server: bool) -> SipMsg {
        let nonce_b64 = Base64::encode_string(&[0x42u8; 32]);
        let sec = if with_sec_server {
            "Security-Server: ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;prot=esp;mod=trans;ealg=null;spi-c=1001;spi-s=1002;port-c=6100;port-s=6101\r\n"
        } else {
            ""
        };
        let raw = format!(
            "SIP/2.0 401 Unauthorized\r\n\
             CSeq: {cseq} REGISTER\r\n\
             WWW-Authenticate: Digest realm=\"ims.mnc011.mcc460.3gppnetwork.org\",nonce=\"{nonce_b64}\",algorithm=AKAv1-MD5,qop=\"auth\"\r\n\
             {sec}\
             Content-Length: 0\r\n\r\n"
        );
        parse_sip_msg(raw.as_bytes(), true).unwrap().unwrap().0
    }

    fn aka_ok() -> AkaResult {
        AkaResult {
            status: AkaStatus::Ok,
            res: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            ck: [0xAA; 16],
            ik: [0xBB; 16],
            auts: [0u8; 14],
            sw: 0x9000,
        }
    }

    #[tokio::test]
    async fn registration_leaves_other_contacts_alone_and_unbinds_only_on_request() {
        let (mut core, _cmd_tx) = make_core();
        let sim_id = sample_sim_id();
        let local_ip: IpAddr = "10.10.0.2".parse().unwrap();
        let pcscf: IpAddr = "10.10.0.1".parse().unwrap();
        let access = Access {
            local_ip,
            pcscf: vec![pcscf],
            volte: true,
            pani: SipUa::default_pani(&sim_id, true),
        };
        let mut sess = Session::new(
            &mut core,
            VecLink { tx: Vec::new() },
            &access,
            pcscf,
            SipTransport::Udp,
            sim_id,
            None,
        );
        let t0 = Instant::now();
        sess.start(t0).unwrap();
        sess.pump(t0).unwrap();

        // 1. Initial REGISTER (CSeq 1) -> 401 challenge -> AKA -> protected REGISTER (CSeq 2)
        let Reg::Awaiting { cseq: 1, .. } = sess.reg else {
            panic!("expected initial Awaiting CSeq 1");
        };
        let peer = Peer::Udp(sess.udp_cli, SocketAddr::new(pcscf, 5060));
        sess.on_sip(aka_challenge_response(1, true), peer, t0);
        assert!(matches!(sess.reg, Reg::Aka { goal: RegGoal::Bind { refresh: false }, .. }));
        sess.on_aka(Ok(aka_ok()), t0);
        sess.pump(t0).unwrap();
        let Reg::Awaiting { cseq: 2, goal: RegGoal::Bind { refresh: false }, .. } = sess.reg else {
            panic!("expected protected Bind Awaiting CSeq 2");
        };

        sess.link.tx.clear();
        let retry_at = t0 + UDP_T1;
        sess.pump(retry_at).unwrap();
        assert_eq!(sess.link.tx.len(), 1);
        sess.link.tx.clear();
        let port_s = sess.ua.offer.port_s;
        let ok_bind_raw = format!(
            "SIP/2.0 200 OK\r\n\
             CSeq: 2 REGISTER\r\n\
             P-Associated-URI: <sip:+8613800138001@gz.ims.mnc011.mcc460.3gppnetwork.org>\r\n\
             Contact: <sip:460110536621411@10.99.9.9:39999;transport=udp>;+sip.instance=\"<urn:gsma:imei:860205055401909-0>\";expires=3100, \
             <sip:460110536621411@10.10.0.2:{port_s};transport=udp>;reg-id=1;+sip.instance=\"<urn:gsma:imei:860205055401909-0>\";+g.3gpp.smsip;expires=3600\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let ok_bind = parse_sip_msg(ok_bind_raw.as_bytes(), true).unwrap().unwrap().0;
        sess.on_sip(ok_bind, peer, retry_at);
        assert!(sess.core.st.registered);
        assert!(sess.smsip);
        assert_eq!(sess.ua.expires, 3600);
        assert!(matches!(sess.reg, Reg::Registered { .. }));
        sess.pump(retry_at + UDP_T1).unwrap();
        assert!(sess.link.tx.is_empty());

        let (ack_tx, mut ack_rx) = oneshot::channel();
        let t2 = retry_at + Duration::from_secs(600);
        sess.on_cmd(LineCmd::VacateCellular { ack: ack_tx }, t2);
        assert!(sess.outcome.is_none());
        let Reg::Awaiting { cseq: 3, goal: RegGoal::Unbind, .. } = sess.reg else {
            panic!("expected Unbind Awaiting CSeq 3");
        };
        assert!(ack_rx.try_recv().is_err(), "ack must wait until Expires: 0 finishes");

        sess.on_sip(aka_challenge_response(3, false), peer, t2);
        assert!(
            sess.outcome.is_none(),
            "401 on Expires: 0 must run AKA, not falsely finish deregistration"
        );
        assert!(matches!(sess.reg, Reg::Aka { goal: RegGoal::Unbind, .. }));
        sess.on_aka(Ok(aka_ok()), t2);
        let Reg::Awaiting { cseq: 4, goal: RegGoal::Unbind, .. } = sess.reg else {
            panic!("expected authenticated Unbind Awaiting CSeq 4");
        };

        let ok_unbind = parse_sip_msg(
            b"SIP/2.0 200 OK\r\nCSeq: 4 REGISTER\r\nExpires: 0\r\nContent-Length: 0\r\n\r\n",
            true,
        )
        .unwrap()
        .unwrap()
        .0;
        sess.on_sip(ok_unbind, peer, t2);
        assert!(matches!(sess.outcome, Some(Outcome::Exit(Exit::Retry { .. }))));
    }

    #[tokio::test]
    async fn tcp_idle_close_reopens_for_deregister_and_notify_reg_terminated_triggers_reregister() {
        let (mut core, _cmd_tx) = make_core();
        let sim_id = sample_sim_id();
        let local_ip: IpAddr = "10.10.0.2".parse().unwrap();
        let pcscf: IpAddr = "10.10.0.1".parse().unwrap();
        let access = Access {
            local_ip,
            pcscf: vec![pcscf],
            volte: true,
            pani: SipUa::default_pani(&sim_id, true),
        };
        let mut sess = Session::new(
            &mut core,
            VecLink { tx: Vec::new() },
            &access,
            pcscf,
            SipTransport::Tcp,
            sim_id,
            None,
        );
        let t0 = Instant::now();
        // Simulate an already-registered TCP session whose idle TCP socket closed (`main_id == 0`).
        sess.ever_registered = true;
        sess.ua.via_port = sess.ua.offer.port_c;
        sess.ua.route_port = 6101;
        sess.reg = Reg::Registered {
            refresh_at: t0 + Duration::from_secs(1800),
        };
        sess.main_id = 0;

        // 1. Inbound NOTIFY (Event: reg, Subscription-State: terminated;reason=deactivated) triggers immediate retry
        let notify = parse_sip_msg(
            b"NOTIFY sip:460110536621411@10.10.0.2:31000 SIP/2.0\r\n\
              Via: SIP/2.0/UDP 10.10.0.1:6101;branch=z9hG4bKn1\r\n\
              From: <sip:scscf>;tag=s1\r\n\
              To: <sip:ue>;tag=u1\r\n\
              Call-ID: reg-n1\r\n\
              CSeq: 1 NOTIFY\r\n\
              Event: reg\r\n\
              Subscription-State: terminated;reason=deactivated\r\n\
              Content-Length: 0\r\n\r\n",
            true,
        )
        .unwrap()
        .unwrap()
        .0;
        sess.on_sip(notify, Peer::Udp(None, SocketAddr::new(pcscf, 6101)), t0);
        assert!(matches!(sess.outcome.take(), Some(Outcome::Exit(Exit::Retry { .. }))));

        // 2. Graceful Stop when TCP main connection was idle-closed reopens TCP instead of skipping deregister,
        //    and preserves `Exit::Stop` even if the network fails mid-close.
        sess.on_cmd(LineCmd::Stop { deregister: true }, t0);
        assert!(sess.outcome.is_none(), "must open TCP to send Expires: 0 instead of skipping");
        assert_ne!(sess.main_id, 0);
        assert!(matches!(sess.reg, Reg::Connecting { goal: RegGoal::Unbind, .. }));

        // Even if the link drops during Unbind, `Exit::Stop` is preserved (never turned into `Exit::Retry`).
        sess.fail("link dropped during shutdown");
        assert!(matches!(sess.outcome, Some(Outcome::Exit(Exit::Stop))));
    }

    #[tokio::test]
    async fn a_line_whose_chosen_access_changes_looks_then_leaves_or_says_what_keeps_it() {
        let (mut core, _cmd_tx) = make_core();
        // The home profile's line, registered over VoLTE as was chosen for it.
        core.cfg.iccid = sample_sim_id().iccid;
        let chosen = |home_volte| Policy {
            home_iccid: sample_sim_id().iccid,
            home_volte,
            has_baseband: true,
            ..Default::default()
        };
        let (policy_tx, policy) = watch::channel(chosen(true));
        core.env.policy = policy;
        let published = core.status.subscribe();
        let shown = || {
            let st = published.borrow();
            (st.stage, st.registered, st.mode_unavailable.clone())
        };
        let mut sess = local_session(&mut core);
        let t0 = Instant::now();
        sess.ever_registered = true;
        sess.reg = Reg::Registered {
            refresh_at: t0 + Duration::from_secs(1800),
        };
        (sess.core.served, sess.core.st.registered, sess.core.st.volte) = (true, true, true);
        sess.core.set_stage(LineStage::Registered);
        let look = |sess: &mut Session<'_, VecLink>| {
            sess.prefer_at = Some(t0);
            sess.look_for_preferred(t0);
            sess.prefer_probe.is_some()
        };
        let choose = |sess: &mut Session<'_, VecLink>, volte| {
            policy_tx.send(chosen(volte)).unwrap();
            sess.apply_policy(t0);
            sess.look_for_preferred(t0);
            sess.prefer_probe.is_some()
        };

        // On the access chosen for it, a line has nothing to look for.
        assert!(!look(&mut sess));

        // VoWiFi is chosen. The line looks at once whether it is there, and serves on.
        assert!(choose(&mut sess, false));
        assert_eq!(shown(), (LineStage::Registered, true, String::new()));
        // It is not: the line stays, says what is in the way, and looks again later.
        sess.on_preferred_probe(Err("IKEv2: no answer".into()), t0);
        assert_eq!(shown(), (LineStage::Registered, true, "IKEv2: no answer".to_string()));
        assert_eq!(sess.prefer_at, Some(t0 + PREFER_PROBE_FIRST));
        assert!(sess.close_exit.is_none());

        // While it looks again, VoLTE is chosen after all. That look was for a choice that
        // no longer stands; the line is where it was chosen to be, and nothing keeps it.
        assert!(look(&mut sess));
        assert!(!choose(&mut sess, true));
        assert_eq!(shown(), (LineStage::Registered, true, String::new()));

        // VoWiFi once more, and this time it is there: the line leaves, and serves nothing
        // from that moment.
        assert!(choose(&mut sess, false));
        sess.on_preferred_probe(Ok(()), t0);
        assert_eq!(shown(), (LineStage::Leaving, false, String::new()));
        assert!(matches!(sess.close_exit, Some(Exit::Retry { .. })) && sess.prefer_probe.is_none());
        let (reply, answer) = oneshot::channel();
        sess.on_cmd(
            LineCmd::Dial {
                number: "121".into(),
                reply,
            },
            t0,
        );
        assert_eq!(answer.await.unwrap(), Err("slot_not_registered".to_string()));
    }

    #[tokio::test]
    async fn a_line_kept_from_volte_looks_again_as_soon_as_the_modem_has_its_network() {
        let (mut core, _cmd_tx) = make_core();
        let home = sample_sim_id().iccid;
        core.cfg.iccid = home.clone();
        let pcscf: IpAddr = "10.10.0.1".parse().unwrap();
        let access = Access {
            local_ip: "10.10.0.2".parse().unwrap(),
            pcscf: vec![pcscf],
            volte: false,
            pani: String::new(),
        };
        let mut sess = Session::new(
            &mut core,
            VecLink { tx: Vec::new() },
            &access,
            pcscf,
            SipTransport::Tcp,
            sample_sim_id(),
            None,
        );
        let (modem_tx, modem) = watch::channel(SimStatus::default());
        sess.modem = modem;
        let says = |registered: bool, active: &str| SimStatus {
            cellular_registered: registered,
            card_slot: telrio_proto::CardSlot::Euicc {
                eid: String::new(),
                active_iccid: active.into(),
                profiles: Vec::new(),
            },
            ..Default::default()
        };
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(600);
        let news = |sess: &mut Session<'_, VecLink>, modem: SimStatus| {
            modem_tx.send(modem).unwrap();
            sess.on_modem_news(t0);
            sess.prefer_at
        };
        sess.prefer_at = Some(later);

        // On VoWiFi because that was chosen: what the modem does is nothing to the line.
        assert_eq!(news(&mut sess, says(true, &home)), Some(later));

        // Kept from VoLTE, and what keeps it is still there: a modem that is looking for its
        // network, a card that is lent to another line.
        sess.core.st.mode_unavailable = "No LTE service".into();
        assert_eq!(news(&mut sess, says(false, &home)), Some(later));
        assert_eq!(news(&mut sess, says(true, "another profile")), Some(later));
        // The modem has its network, with the line's profile: the line looks now, not when
        // its next look was due.
        assert_eq!(news(&mut sess, says(true, &home)), Some(t0));
    }

    #[tokio::test]
    async fn isim_identities_and_psismsc_precedence_follow_3gpp_ts_31103_and_ts_24341() {
        let (mut core, _cmd_tx) = make_core();
        let pcscf: IpAddr = "10.10.0.1".parse().unwrap();
        let access = Access {
            local_ip: "10.10.0.2".parse().unwrap(),
            pcscf: vec![pcscf],
            volte: false,
            pani: "IEEE-802.11;i-wlan-node-id=ffffffffffff".into(),
        };
        let mut sim_id = sample_sim_id();
        sim_id.domain = "ims.mnc015.mcc234.3gppnetwork.org".into();
        sim_id.impi = "23415099@ims.mnc015.mcc234.3gppnetwork.org".into();
        sim_id.impu = "sip:+447700900123@ims.mnc015.mcc234.3gppnetwork.org".into();
        sim_id.psi_smsc = "sip:smsc@ims.mnc015.mcc234.3gppnetwork.org".into();
        sim_id.smsc = "+447785016005".into();

        let mut sess = Session::new(
            &mut core,
            VecLink { tx: Vec::new() },
            &access,
            pcscf,
            SipTransport::Tcp,
            sim_id,
            None,
        );
        assert_eq!(sess.ua.domain, "ims.mnc015.mcc234.3gppnetwork.org");
        assert_eq!(sess.ua.impi, "23415099@ims.mnc015.mcc234.3gppnetwork.org");
        assert_eq!(sess.ua.impu, "sip:+447700900123@ims.mnc015.mcc234.3gppnetwork.org");

        // 1. Non-numeric SIP PSI uses PSI as SIP target URI and EF_SMSP for RP-Destination-Address.
        assert_eq!(
            sess.resolve_ip_smsc().unwrap(),
            (
                "+447785016005".to_string(),
                "sip:smsc@ims.mnc015.mcc234.3gppnetwork.org".to_string()
            )
        );
        // 2. Numeric tel: PSI supplies both RP-Destination-Address and SIP target URI.
        sess.sim_id.psi_smsc = "tel:+447785016999".into();
        assert_eq!(
            sess.resolve_ip_smsc().unwrap(),
            ("+447785016999".to_string(), "tel:+447785016999".to_string())
        );
        // 3. Empty EF_PSISMSC falls back to EF_SMSP formatted as tel: URI.
        sess.sim_id.psi_smsc.clear();
        assert_eq!(
            sess.resolve_ip_smsc().unwrap(),
            ("+447785016005".to_string(), "tel:+447785016005".to_string())
        );
    }
}
