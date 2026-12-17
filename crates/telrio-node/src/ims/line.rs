//! One IMS line: an independent task that keeps a SIM profile registered and serves its calls
//! and messages.
//!
//! This file is the outer supervisor: wait, pick the access (VoLTE bearer or VoWiFi tunnel),
//! bring the link up, then hand over to `session`, which runs registration and everything
//! above it. Lines never block each other; the only thing they share is the SIM card (`Sim`),
//! which they take turns on while bringing themselves up.
//!
//! A line has one access chosen for it and falls back to the other. While it sits on the
//! fallback, its session keeps looking (`preferred_access_probe`) and moves the line back when
//! it can; it does the same when the choice changes under it. What it publishes says, at every
//! moment, which of these it is at: on the chosen access, on its way there, or kept from it
//! and why.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use telrio_proto::{CallPhase, DeviceCallRecord, DeviceSmsRecord, LineStage, LineVoice, VoicePacket};
use tokio::sync::{mpsc, oneshot, watch, Notify};

use crate::ims::ike::{self, IkeCfg};
use crate::ims::link::{Link, SwuLink};
use crate::ims::pdn::{eutran_pani, PdnLink};
use crate::ims::session::{run_session, Access};
use crate::ims::sim::{self, Attach, Sim, SimLease, SimStatus};
use crate::ims::sip::SipUa;
use crate::modem::SimIdentity;

pub type Reply = oneshot::Sender<Result<String, String>>;

/// How long a line waits for the modem to register on LTE before it gives up on VoLTE: after
/// a profile switch or a cold start the search takes a while, more so when roaming.
const LTE_ATTACH_WAIT: Duration = Duration::from_secs(45);
const LTE_ATTACH_POLL: Duration = Duration::from_secs(2);
/// How soon a line asks again for a card that would not change profiles just then.
const CARD_BUSY_RETRY: Duration = Duration::from_secs(15);

/// A line on its fallback access looks for the preferred one this soon at first, then half as
/// often after every look that found nothing (or found something that then did not hold).
pub(super) const PREFER_PROBE_FIRST: Duration = Duration::from_secs(15);
pub(super) const PREFER_PROBE_MAX: Duration = Duration::from_secs(900);

/// A look whether the access chosen for a line can be had: `Err` says what is in the way.
pub(super) type ProbeFut = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

pub enum LineCmd {
    Dial { number: String, reply: Reply },
    Answer { call_id: String, reply: Reply },
    Hangup { call_id: String, reply: Reply },
    Dtmf { call_id: String, digit: char, reply: Reply },
    SendSms { to: String, text: String, reply: Reply },
    /// De-register, drop the link and connect again right away.
    Reconnect,
    /// Orderly vacate the cellular VoLTE bearer (hang up calls, SIP de-REGISTER `Expires: 0`,
    /// deactivate IMS PDN) and signal `ack` before RF is switched off or the eUICC card resets.
    VacateCellular { ack: oneshot::Sender<()> },
    /// Re-register now instead of when the registration is three quarters through.
    Refresh,
    /// The line that followed the present SIM is now tied to this profile.
    Adopt { iccid: String },
    Stop { deregister: bool },
}

impl LineCmd {
    /// Answer a command that cannot be served because the line is not registered.
    pub(super) fn reject_unregistered(self) {
        match self {
            Self::Dial { reply, .. } | Self::SendSms { reply, .. } => {
                let _ = reply.send(Err("slot_not_registered".into()));
            }
            Self::Answer { reply, .. } => {
                let _ = reply.send(Err("call_not_ringing".into()));
            }
            Self::Dtmf { reply, .. } => {
                let _ = reply.send(Err("call_not_active".into()));
            }
            Self::Hangup { reply, .. } => {
                let _ = reply.send(Ok("ok".into()));
            }
            Self::VacateCellular { ack } => {
                let _ = ack.send(());
            }
            Self::Reconnect | Self::Refresh | Self::Adopt { .. } | Self::Stop { .. } => {}
        }
    }

    pub(super) fn reject_busy(self) {
        match self {
            Self::Dial { reply, .. } | Self::SendSms { reply, .. } => {
                let _ = reply.send(Err("ims_line_busy".into()));
            }
            Self::Answer { reply, .. } | Self::Hangup { reply, .. } | Self::Dtmf { reply, .. } => {
                let _ = reply.send(Err("ims_line_busy".into()));
            }
            Self::VacateCellular { ack } => {
                let _ = ack.send(());
            }
            Self::Reconnect | Self::Refresh | Self::Adopt { .. } | Self::Stop { .. } => {}
        }
    }
}

/// Things a line reports upward. Records leave without id and label; the engine's log adds them.
pub enum LineEvent {
    Sms(DeviceSmsRecord),
    Call(DeviceCallRecord),
    /// The network told us the line's MSISDN.
    Number { iccid: String, number: String },
}

/// What whoever has a call says, on its way to the call's line: the call, and the packet.
pub type Spoken = (Arc<str>, VoicePacket);

/// Packets on their way to a line that the line has yet to take: more than it is ever
/// behind by, and no more voice than is worth sending late.
const SPOKEN_QUEUE: usize = 64;

/// Where a call's voice goes and comes from. Implemented by the node, which passes it on to
/// the client of the hub that has the call, and by the console, which is that end itself. A
/// line makes no sound and reads none: the voice passes it packet by packet, as its network
/// and that end code it.
pub trait MediaSink: Send + Sync {
    /// The call exists, and its voice is coded as `voice`; called again when that changes.
    /// What that end says goes into `spoken`, and from there to the network.
    fn call_media_open(&self, call_id: &str, voice: LineVoice, spoken: &mpsc::Sender<Spoken>);
    fn call_media_close(&self, call_id: &str);
    /// A packet of the call's voice from the network.
    fn downlink(&self, call_id: &str, packet: &VoicePacket);
}

/// What every line follows: the choices made for the engine, and what the device allows.
/// A line plans its access from this (`AccessPlan::of`) and looks again whenever it changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub home_iccid: String,
    /// VoLTE was chosen for the home profile's line.
    pub home_volte: bool,
    /// The radio is off, or was asked to be.
    pub flight_mode: bool,
    /// The SIM is in a modem that has a radio, not in a card reader.
    pub has_baseband: bool,
    /// More than one line is configured (an ePDG override then cannot apply to all of them).
    pub multi_line: bool,
}

#[derive(Clone, Debug, Default)]
pub struct LineCfg {
    /// eUICC profile this line registers, or empty to follow whatever SIM is present.
    pub iccid: String,
    pub epdg_override: String,
    pub apn: String,
    pub wan_iface: String,
    pub volte_iface: String,
    pub legacy_ike: bool,
    /// Largest IP packet exchanged with the IMS network.
    pub mtu: usize,
    /// Delay before the first connect, so lines started together do not all hit the card at once.
    pub start_delay: Duration,
}

#[derive(Clone)]
pub struct LineEnv {
    pub sim: Sim,
    pub policy: watch::Receiver<Policy>,
    pub media: Arc<dyn MediaSink>,
    pub events: mpsc::UnboundedSender<LineEvent>,
    /// Poked whenever a line's published status changed.
    pub changed: Arc<Notify>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallStatus {
    pub call_id: String,
    pub outgoing: bool,
    pub phase: CallPhase,
    pub peer_number: String,
    /// How the call's voice is coded, once the network has said.
    pub voice: Option<LineVoice>,
    /// Wall-clock second the call was answered (or created, until then).
    pub started_unix_sec: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineStatus {
    /// Actual ICCID once the SIM was read, the configured one before.
    pub iccid: String,
    pub imsi: String,
    pub number: String,
    pub registered: bool,
    /// As the line itself knows it: that the card is changing to its profile is the card's
    /// to say (`SimStatus::switching_to`), and the engine puts the two together.
    pub stage: LineStage,
    /// The access the line is on, or is going for.
    pub volte: bool,
    /// Why the access the line would rather be on is not to be had, as its last look at it
    /// found. Empty when it is on that one, or has yet to look.
    pub mode_unavailable: String,
    /// Why the last attempt failed; empty at every stage but `Retry`.
    pub last_error: String,
    pub calls: Vec<CallStatus>,
}

pub(super) enum Exit {
    Stop,
    Retry { error: String, delay: Duration },
}

/// Which accesses a line may use right now, and which one it goes for first.
pub struct AccessPlan {
    /// The line's profile is the one the modem is attached to the cellular network with.
    pub is_home: bool,
    pub has_baseband: bool,
    pub volte_ok: bool,
    pub volte_first: bool,
}

impl AccessPlan {
    /// The plan of the line of profile `iccid` (of the line that follows the present SIM, when
    /// empty). The one rule for it: the line goes by it, and the engine says by it which access
    /// is the line's chosen one.
    pub fn of(iccid: &str, epdg_override: &str, policy: &Policy, sim: &SimStatus) -> Self {
        let is_home = iccid.is_empty() || (!policy.home_iccid.is_empty() && iccid == policy.home_iccid);
        let volte_ok = policy.has_baseband && is_home && !policy.flight_mode && epdg_override.is_empty();
        // GSMA IR.51 §2.4 / 3GPP TS 23.221: what was chosen for a line is what it goes for.
        // The line nothing was chosen for (it follows the SIM) prefers cellular VoLTE when
        // registered on its home PLMN (`cellular_registered && !cellular_roaming`) and Wi-Fi
        // Calling when roaming.
        let volte_first = volte_ok
            && if iccid.is_empty() {
                sim.cellular_registered && !sim.cellular_roaming
            } else {
                policy.home_volte
            };
        Self {
            is_home,
            has_baseband: policy.has_baseband,
            volte_ok,
            volte_first,
        }
    }
}

/// State that outlives individual connection attempts.
pub(super) struct LineCore {
    pub cfg: LineCfg,
    pub env: LineEnv,
    pub cmds: mpsc::Receiver<LineCmd>,
    /// What whoever has one of the line's calls says: where the media plane puts it, and
    /// where the line takes it from.
    pub spoken: (mpsc::Sender<Spoken>, mpsc::Receiver<Spoken>),
    pub status: watch::Sender<LineStatus>,
    pub st: LineStatus,
    /// IKE proposal quirks that worked for this IMSI: `(imsi, legacy_proposal, eap_only)`.
    pub(super) ike_profile: Option<(String, bool, bool)>,
    /// Time until the next look for the preferred access (see `PREFER_PROBE_FIRST`).
    pub prefer_wait: Duration,
    /// Callers waiting for this line to gracefully vacate its cellular VoLTE bearer.
    pub vacate_acks: Vec<oneshot::Sender<()>>,
    /// The attempt in progress got as far as registering: what tells, when it ends, a line
    /// that worked until then from one that never came up.
    pub served: bool,
}

impl Drop for LineCore {
    fn drop(&mut self) {
        for call in &self.st.calls {
            self.env.media.call_media_close(&call.call_id);
            self.env.sim.call_ended();
        }
    }
}

impl LineCore {
    pub fn publish(&mut self) {
        let st = &self.st;
        let modified = self.status.send_if_modified(|cur| {
            if cur != st {
                *cur = st.clone();
                true
            } else {
                false
            }
        });
        if modified {
            self.env.changed.notify_one();
        }
    }

    /// Say how far the line has come. One that waits for the card to change profiles goes on
    /// saying so while it asks again: only having the card is news.
    pub fn set_stage(&mut self, stage: LineStage) {
        let asking_again =
            self.st.stage == LineStage::CardBusy && matches!(stage, LineStage::Queued | LineStage::Sim);
        if !asking_again {
            self.st.stage = stage;
        }
        self.publish();
    }

    pub fn emit(&self, ev: LineEvent) {
        let _ = self.env.events.send(ev);
    }

    pub fn access_plan(&self, policy: &Policy) -> AccessPlan {
        AccessPlan::of(&self.cfg.iccid, &self.cfg.epdg_override, policy, &self.env.sim.status().borrow())
    }

    /// The ePDG this line's tunnel goes to.
    fn epdg_host(&self, policy: &Policy, id: &SimIdentity) -> String {
        if !self.cfg.epdg_override.is_empty() && !policy.multi_line {
            self.cfg.epdg_override.clone()
        } else {
            id.default_epdg_host()
        }
    }

    /// The access point name of the IMS network, for the tunnel and for the bearer alike.
    fn apn(&self) -> &str {
        if self.cfg.apn.is_empty() {
            "ims"
        } else {
            &self.cfg.apn
        }
    }

    fn ike_cfg(&self, epdg_host: String, legacy_proposal: bool, eap_only: bool) -> IkeCfg {
        IkeCfg {
            epdg_host,
            apn: self.apn().to_string(),
            wan_iface: self.cfg.wan_iface.clone(),
            legacy_proposal,
            eap_only,
            verify_cert: true,
        }
    }

    /// Whether the access the line would rather be on (`want_volte`) can be had right now.
    /// It looks without disturbing anything: the card stays on the profile it is on, nothing
    /// is authenticated or registered, and no bearer is asked for.
    pub fn preferred_access_probe(&self, policy: &Policy, id: &SimIdentity, want_volte: bool) -> ProbeFut {
        if want_volte {
            let (sim, iccid) = (self.env.sim.clone(), self.cfg.iccid.clone());
            Box::pin(async move { sim.volte_ready(&iccid).await })
        } else {
            let (legacy, eap_only) = match &self.ike_profile {
                Some((imsi, legacy, eap_only)) if *imsi == id.imsi => (*legacy, *eap_only),
                _ => (self.cfg.legacy_ike, false),
            };
            let cfg = self.ike_cfg(self.epdg_host(policy, id), legacy, eap_only);
            Box::pin(async move { ike::probe(&cfg).await.map_err(|e| format!("IKEv2: {e}")) })
        }
    }

    /// An attempt is over and the line goes on: say where that leaves it, and return how long
    /// it waits before the next one. `backoff` is the wait after a failure, longer each time.
    fn after_attempt(&mut self, error: String, delay: Duration, backoff: &mut Duration) -> Duration {
        let was_registered = std::mem::take(&mut self.served);
        self.st.registered = false;
        self.st.calls.clear();

        // A card that will not change profiles just now has not failed the line, and a longer
        // wait mends nothing: it is asked again at an even pace, and said once. It is a stage
        // of the line, not an error of it.
        let busy = !was_registered && sim::card_busy(&error);
        let wait = if was_registered {
            // It worked until now: come back quickly, with a fresh backoff ladder.
            *backoff = Duration::from_secs(if self.cfg.iccid.is_empty() { 5 } else { 15 });
            delay
        } else if error.is_empty() {
            // Told to start over before it had come up: nothing failed, and nothing is waited out.
            delay
        } else if busy {
            CARD_BUSY_RETRY.max(delay)
        } else {
            let wait = (*backoff).max(delay);
            *backoff = (*backoff * 2).min(Duration::from_secs(300));
            wait
        };
        if error.is_empty() {
            log::info!("line {}: reconnecting", self.tag());
        } else if !busy {
            log::warn!("line {}: {error}; next attempt in {}s", self.tag(), wait.as_secs());
        } else if self.st.stage != LineStage::CardBusy {
            log::info!("line {}: {error}; asking again every {}s", self.tag(), wait.as_secs());
        }
        let stage = if busy {
            LineStage::CardBusy
        } else if error.is_empty() {
            // Starting over is the rest of leaving: the next attempt says what comes after.
            LineStage::Leaving
        } else {
            self.st.last_error = error;
            LineStage::Retry
        };
        self.set_stage(stage);
        wait
    }

    /// Short name for log lines: the tail of the line's ICCID.
    pub fn tag(&self) -> &str {
        let id = if self.st.iccid.is_empty() { &self.cfg.iccid } else { &self.st.iccid };
        match id.len() {
            0 => "sim",
            n => id.get(n.saturating_sub(4)..).unwrap_or(id),
        }
    }
}

/// Drive `fut` while answering commands the way an unregistered line does.
/// `Err(Exit::Stop)` when the line is told to stop meanwhile.
async fn until<T>(cmds: &mut mpsc::Receiver<LineCmd>, fut: impl Future<Output = T>) -> Result<T, Exit> {
    tokio::pin!(fut);
    loop {
        tokio::select! {
            v = &mut fut => return Ok(v),
            cmd = cmds.recv() => match cmd {
                None | Some(LineCmd::Stop { .. }) => return Err(Exit::Stop),
                Some(LineCmd::VacateCellular { ack }) => {
                    let _ = ack.send(());
                    return Err(Exit::Retry {
                        error: String::new(),
                        delay: Duration::ZERO,
                    });
                }
                Some(other) => other.reject_unregistered(),
            },
        }
    }
}

pub async fn run_line(
    cfg: LineCfg,
    env: LineEnv,
    cmds: mpsc::Receiver<LineCmd>,
    status: watch::Sender<LineStatus>,
) {
    let mut core = LineCore {
        st: LineStatus {
            iccid: cfg.iccid.clone(),
            ..Default::default()
        },
        cfg,
        env,
        cmds,
        spoken: mpsc::channel(SPOKEN_QUEUE),
        status,
        ike_profile: None,
        prefer_wait: PREFER_PROBE_FIRST,
        vacate_acks: Vec::new(),
        served: false,
    };
    core.publish();

    let mut wait = core.cfg.start_delay;
    let mut backoff = Duration::from_secs(5);
    loop {
        // Idle until the retry time; `Reconnect` cuts the wait short.
        let sleep = tokio::time::sleep(wait);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                cmd = core.cmds.recv() => match cmd {
                    None | Some(LineCmd::Stop { .. }) => return,
                    Some(LineCmd::Reconnect) => {
                        backoff = Duration::from_secs(5);
                        break;
                    }
                    Some(LineCmd::Adopt { iccid }) => core.cfg.iccid = iccid,
                    Some(other) => other.reject_unregistered(),
                },
                _ = core.env.policy.changed() => {
                    // Leaving flight mode (or any policy change) is worth an immediate retry.
                    if !core.env.policy.borrow().flight_mode {
                        break;
                    }
                }
            }
        }

        // A new attempt. What it says first is where it stands with the card (`connect_and_serve`).
        core.st.registered = false;
        core.st.last_error.clear();
        core.st.mode_unavailable.clear();
        core.st.calls.clear();

        let (error, delay) = match connect_and_serve(&mut core).await {
            Exit::Stop => {
                for ack in core.vacate_acks.drain(..) {
                    let _ = ack.send(());
                }
                return;
            }
            Exit::Retry { error, delay } => (error, delay),
        };
        for ack in core.vacate_acks.drain(..) {
            let _ = ack.send(());
        }
        wait = core.after_attempt(error, delay, &mut backoff);
    }
}

fn retry(error: impl Into<String>) -> Exit {
    Exit::Retry {
        error: error.into(),
        delay: Duration::ZERO,
    }
}

async fn connect_and_serve(core: &mut LineCore) -> Exit {
    // One line at a time gets the card for its bring-up. A line queues, and says so, only
    // when another has it.
    let sim = core.env.sim.clone();
    let lease = match sim.try_lease() {
        Some(lease) => lease,
        None => {
            core.set_stage(LineStage::Queued);
            match until(&mut core.cmds, sim.lease()).await {
                Ok(lease) => lease,
                Err(exit) => return exit,
            }
        }
    };

    core.set_stage(LineStage::Sim);
    let iccid = core.cfg.iccid.clone();
    let id = match until(&mut core.cmds, sim.identity(&iccid)).await {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => {
            if core.cfg.iccid.is_empty() {
                // Follower line lost its card: purge stale identity so no ghost line lingers.
                core.st.iccid.clear();
                core.st.imsi.clear();
                core.st.number.clear();
                core.publish();
            }
            return retry(e);
        }
        Err(e) => return e,
    };
    core.st.iccid = if id.iccid.is_empty() { iccid } else { id.iccid.clone() };
    core.st.imsi = id.imsi.clone();
    core.publish();
    log::debug!("line {}: IMSI {} (MCC {} MNC {})", core.tag(), id.imsi, id.mcc, id.mnc);

    let policy = core.env.policy.borrow().clone();
    let plan = core.access_plan(&policy);

    let mut lease = Some(lease);
    let mut last_err = String::new();
    let order = if plan.volte_first { [true, false] } else { [false, true] };
    for (n, try_volte) in order.into_iter().enumerate() {
        let Some(l) = lease.take() else {
            break;
        };
        if try_volte && !plan.volte_ok {
            lease = Some(l);
            continue;
        }
        let attempt = if try_volte {
            serve_volte(core, &id, l).await
        } else {
            serve_vowifi(core, &id, &policy, &plan, l).await
        };
        match attempt {
            Ok(exit) => return exit,
            Err((e, l)) => {
                // The other access is tried next; say why this one, the line's chosen one,
                // was not it.
                if n == 0 && l.is_some() && (try_volte || plan.volte_ok) {
                    log::info!(
                        "line {}: {} unavailable ({e})",
                        core.tag(),
                        if try_volte { "VoLTE" } else { "VoWiFi" }
                    );
                    core.st.mode_unavailable.clone_from(&e);
                }
                last_err = e;
                lease = l;
            }
        }
    }
    retry(if last_err.is_empty() {
        "No IMS transport available".to_string()
    } else {
        last_err
    })
}

/// An access attempt that failed before a session ran hands the card lease back.
type AccessErr = (String, Option<SimLease>);

async fn serve_volte(core: &mut LineCore, id: &SimIdentity, lease: SimLease) -> Result<Exit, AccessErr> {
    core.st.volte = true;
    core.publish();
    let sim = core.env.sim.clone();

    // The bearer rides the cellular attach of this line's profile: put the card on it and give
    // the modem time to find its network.
    let (iccid, apn, iface) = (core.cfg.iccid.clone(), core.apn().to_string(), core.cfg.volte_iface.clone());
    let give_up = Instant::now() + LTE_ATTACH_WAIT;
    let cell = loop {
        match until(&mut core.cmds, sim.attach(&iccid)).await {
            Ok(Ok(Attach::Registered(cell))) => break cell,
            Ok(Ok(Attach::Searching)) if Instant::now() < give_up => {
                core.set_stage(LineStage::Attach);
                if let Err(exit) = until(&mut core.cmds, tokio::time::sleep(LTE_ATTACH_POLL)).await {
                    return Ok(exit);
                }
            }
            Ok(Ok(Attach::Searching)) => return Err((sim::NO_LTE.into(), Some(lease))),
            Ok(Err(e)) => return Err((e, Some(lease))),
            Err(exit) => return Ok(exit),
        }
    };

    core.set_stage(LineStage::Bearer);
    let info = match until(&mut core.cmds, sim.bearer_up(&iccid, &apn, &iface)).await {
        Ok(Ok(info)) => info,
        Ok(Err(e)) => return Err((e, Some(lease))),
        Err(exit) => return Ok(exit),
    };
    log::info!(
        "line {}: IMS bearer up on {} (P-CSCF {:?})",
        core.tag(),
        info.ifname,
        info.pcscf
    );
    let mut link = match PdnLink::open(&info.ifname, sim.clone(), id.iccid.clone(), info.id) {
        Ok(link) => link,
        Err(e) => return Err((e, Some(lease))),
    };

    let local_ip = match info.pcscf[0] {
        IpAddr::V4(_) => match info.local4 {
            Some(v4) => IpAddr::V4(v4),
            None => {
                link.close().await;
                return Err(("Missing IMS IPv4 address".into(), Some(lease)));
            }
        },
        IpAddr::V6(_) => {
            // 3GPP TS 29.061 §11.2.1.3.2: solicit an IPv6 Router Advertisement from our
            // link-local IID to learn (or confirm) the `/64` prefix, arm the modem's downlink
            // IPv6 channel bridge, and learn `peer_mac` on Ethernet-framed bearers.
            let ll_src = match info.local6 {
                Some(v6) => {
                    let o = v6.octets();
                    Ipv6Addr::from([
                        0xFE, 0x80, 0, 0, 0, 0, 0, 0, o[8], o[9], o[10], o[11], o[12], o[13],
                        o[14], o[15],
                    ])
                }
                None => Ipv6Addr::UNSPECIFIED,
            };
            let solicited = match until(&mut core.cmds, link.solicit_prefix(ll_src)).await {
                Ok(res) => res,
                Err(exit) => {
                    link.close().await;
                    return Ok(exit);
                }
            };
            let v6 = match (solicited, info.local6) {
                (Ok(prefix), known) => {
                    let mut addr = [0u8; 16];
                    addr[..8].copy_from_slice(&prefix);
                    match known {
                        Some(v6) => addr[8..].copy_from_slice(&v6.octets()[8..]),
                        None => {
                            telrio_proto::random::fill(&mut addr[8..]);
                            addr[8] &= !0x02;
                        }
                    }
                    Ipv6Addr::from(addr)
                }
                (Err(_), Some(v6)) if !v6.is_unicast_link_local() => v6,
                (Err(e), _) => {
                    link.close().await;
                    return Err((e, Some(lease)));
                }
            };
            let mut pfx = [0u8; 8];
            pfx.copy_from_slice(&v6.octets()[..8]);
            link.set_expected_prefix(pfx);
            IpAddr::V6(v6)
        }
    };

    let access = Access {
        local_ip,
        pcscf: info.pcscf,
        volte: true,
        pani: eutran_pani(&cell, &format!("{}{}", id.mcc, id.mnc)),
    };
    Ok(run_session(core, link, access, id.clone(), lease).await)
}

async fn serve_vowifi(
    core: &mut LineCore,
    id: &SimIdentity,
    policy: &Policy,
    plan: &AccessPlan,
    lease: SimLease,
) -> Result<Exit, AccessErr> {
    core.st.volte = false;
    core.publish();
    let sim = core.env.sim.clone();
    if plan.has_baseband && plan.is_home {
        // The IMS bearer is this line's to use (other lines never do), and it is not used on
        // this path: do not leave it attached.
        sim.bearer_down(None).await;
    }

    let epdg_host = core.epdg_host(policy, id);
    let (mut legacy, mut eap_only) = match &core.ike_profile {
        Some((imsi, legacy, eap_only)) if *imsi == id.imsi => (*legacy, *eap_only),
        _ => (core.cfg.legacy_ike, false),
    };

    // The card has to be on this line's profile before the handshake starts: on a modem the
    // switch takes ten seconds and more, longer than the AAA server waits for the answer to
    // its challenge. It is made only once the ePDG is known to answer, so a line whose ePDG
    // cannot be reached leaves the card, and the home profile's cellular attach, alone.
    let iccid = core.cfg.iccid.clone();
    if !iccid.is_empty() && sim.status().borrow().card_slot.active_iccid() != iccid {
        let cfg = core.ike_cfg(epdg_host.clone(), legacy, eap_only);
        match until(&mut core.cmds, ike::probe(&cfg)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err((format!("IKEv2: {e}"), Some(lease))),
            Err(exit) => return Ok(exit),
        }
        match until(&mut core.cmds, sim.select_profile(&iccid)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err((e, Some(lease))),
            Err(exit) => return Ok(exit),
        }
    }

    let mut connected = None;
    let mut ike_err = String::new();
    for _ in 0..3 {
        let cfg = core.ike_cfg(epdg_host.clone(), legacy, eap_only);
        let (status, changed) = (&core.status, &core.env.changed);
        let on_stage = |stage: LineStage| {
            status.send_modify(|s| s.stage = stage);
            changed.notify_one();
        };
        let attempt = ike::connect(&cfg, &sim, id, &core.cfg.iccid, on_stage);
        let outcome = until(&mut core.cmds, attempt).await;
        core.st.stage = core.status.borrow().stage;
        match outcome {
            Err(exit) => return Ok(exit),
            Ok(Ok(pair)) => {
                core.ike_profile = Some((id.imsi.clone(), legacy, eap_only));
                connected = Some(pair);
                break;
            }
            Ok(Err(e)) => {
                ike_err = e;
                // Proposal rejected: retry with the legacy suite. No usable certificate: EAP-only.
                if !legacy && (ike_err.contains("notify 14") || ike_err.contains("notify 17")) {
                    legacy = true;
                } else if !eap_only && (ike_err.contains("without X.509") || ike_err.contains("certificate")) {
                    eap_only = true;
                } else {
                    break;
                }
                log::info!(
                    "line {}: IKE with {epdg_host} failed ({ike_err}); retrying with legacy={legacy} eap_only={eap_only}",
                    core.tag()
                );
            }
        }
    }
    let Some((sock, sa)) = connected else {
        return Err((format!("IKEv2: {ike_err}"), Some(lease)));
    };

    let mobike = sa.peer_mobike;
    let mut link = match SwuLink::new(sock, sa, core.cfg.wan_iface.clone()) {
        Ok(link) => link,
        Err(e) => return Err((format!("SWu tunnel: {e}"), Some(lease))),
    };
    let cfg = link.net_cfg();
    let (local_ip, pcscf): (IpAddr, Vec<IpAddr>) = match (cfg.ipv4, cfg.ipv6) {
        (Some(v4), _) if !cfg.pcscf4.is_empty() => {
            (IpAddr::V4(v4), cfg.pcscf4.iter().copied().map(IpAddr::V4).collect())
        }
        (_, Some((v6, _))) if !cfg.pcscf6.is_empty() => {
            (IpAddr::V6(v6), cfg.pcscf6.iter().copied().map(IpAddr::V6).collect())
        }
        _ => {
            link.close().await;
            return Err(("ePDG did not assign an address and P-CSCF of one family".into(), Some(lease)));
        }
    };

    log::info!(
        "line {}: tunnel to {epdg_host} up, inner address {local_ip}, P-CSCF {pcscf:?}{}",
        core.tag(),
        if mobike { ", MOBIKE" } else { "" }
    );
    let access = Access {
        local_ip,
        pcscf,
        volte: false,
        pani: SipUa::default_pani(id, false),
    };
    Ok(run_session(core, link, access, id.clone(), lease).await)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::ims::sim::ModemOpener;
    use crate::modem::at::tests::Scripted;
    use crate::modem::{euicc, Modem};

    struct NoMedia;

    impl MediaSink for NoMedia {
        fn call_media_open(&self, _id: &str, _voice: LineVoice, _spoken: &mpsc::Sender<Spoken>) {}
        fn call_media_close(&self, _id: &str) {}
        fn downlink(&self, _id: &str, _packet: &VoicePacket) {}
    }

    /// The line of profile `iccid` (of the present SIM, when empty) on the device `opener`
    /// gives, and what it publishes.
    fn line(iccid: &str, opener: ModemOpener) -> (LineCore, watch::Receiver<LineStatus>) {
        let (policy_tx, policy) = watch::channel(Policy::default());
        let (cmd_tx, cmds) = mpsc::channel(1);
        // Nobody changes the policy or tells the line anything, and nobody hangs up on it.
        std::mem::forget((policy_tx, cmd_tx));
        let (status, published) = watch::channel(LineStatus::default());
        let core = LineCore {
            cfg: LineCfg {
                iccid: iccid.into(),
                volte_iface: "wan9".into(),
                ..Default::default()
            },
            env: LineEnv {
                sim: Sim::spawn_with_budget(opener, String::new(), false, Duration::ZERO),
                policy,
                media: Arc::new(NoMedia),
                events: mpsc::unbounded_channel().0,
                changed: Arc::new(Notify::new()),
            },
            cmds,
            spoken: mpsc::channel(1),
            status,
            st: LineStatus::default(),
            ike_profile: None,
            prefer_wait: PREFER_PROBE_FIRST,
            vacate_acks: Vec::new(),
            served: false,
        };
        (core, published)
    }

    #[tokio::test]
    async fn a_card_that_says_not_now_is_a_stage_of_the_line_and_no_error_of_it() {
        let (mut core, published) = line("89441000001234560202", Box::new(|| None));
        let shown = || {
            let st = published.borrow();
            (st.stage, st.last_error.clone())
        };
        let mut backoff = Duration::from_secs(5);
        core.set_stage(LineStage::Sim);

        // The card will not change profiles: the line asks again at an even pace, whatever the
        // attempt made it wait for besides, and has nothing to show as an error.
        for _ in 0..3 {
            let wait = core.after_attempt(euicc::BUSY.into(), Duration::from_secs(3), &mut backoff);
            assert_eq!((wait, backoff), (CARD_BUSY_RETRY, Duration::from_secs(5)));
            assert_eq!(shown(), (LineStage::CardBusy, String::new()));
            // Asking again is not news: the next attempt queues for the card and reads it ...
            core.set_stage(LineStage::Queued);
            core.set_stage(LineStage::Sim);
            assert_eq!(shown().0, LineStage::CardBusy);
        }
        // ... and having the card is.
        core.set_stage(LineStage::Ike);
        assert_eq!(shown().0, LineStage::Ike);

        // What did fail is an error, and is waited out longer each time.
        let wait = core.after_attempt("IKEv2: no answer".into(), Duration::ZERO, &mut backoff);
        assert_eq!((wait, backoff), (Duration::from_secs(5), Duration::from_secs(10)));
        assert_eq!(shown(), (LineStage::Retry, "IKEv2: no answer".to_string()));
        let wait = core.after_attempt("IKEv2: no answer".into(), Duration::ZERO, &mut backoff);
        assert_eq!((wait, backoff), (Duration::from_secs(10), Duration::from_secs(20)));

        // A line that was registered and was told to start over has not failed either: it
        // is leaving, and goes on at once, with a fresh ladder for what may fail next.
        core.st.last_error.clear();
        (core.served, core.st.registered) = (true, true);
        core.set_stage(LineStage::Registered);
        let wait = core.after_attempt(String::new(), Duration::ZERO, &mut backoff);
        assert_eq!((wait, backoff), (Duration::ZERO, Duration::from_secs(15)));
        assert_eq!(shown(), (LineStage::Leaving, String::new()));
        assert!(!published.borrow().registered);

        // Nor has one that was told so before it had come up: it waits for nothing, and what
        // it had failed at before is still counted.
        backoff = Duration::from_secs(40);
        core.set_stage(LineStage::Bearer);
        let wait = core.after_attempt(String::new(), Duration::ZERO, &mut backoff);
        assert_eq!((wait, backoff), (Duration::ZERO, Duration::from_secs(40)));
        assert_eq!(shown(), (LineStage::Leaving, String::new()));
    }

    #[tokio::test]
    async fn the_steps_towards_volte_are_said_as_they_are_taken() {
        // A modem that is still looking for its network when first asked, has found it at the
        // second look, and whose IMS context then comes up.
        let script = [
            ("AT+CPIN?", "\r\n+CME ERROR: 10\r\n"),
            ("AT+CFUN?", "\r\n+CFUN: 1\r\n\r\nOK\r\n"),
            ("AT+CEREG?", "\r\n+CEREG: 0,2\r\n\r\nOK\r\n"),
            ("AT+CEREG?", "\r\n+CEREG: 2,1,\"1A2B\",\"01C3D4E5\",7\r\n\r\nOK\r\n"),
            ("AT+COPS?", "\r\n+COPS: 0,2,\"23415\",7\r\n\r\nOK\r\n"),
            ("AT+CGACT?", "\r\n+CGACT: 1,1\r\n+CGACT: 2,1\r\n\r\nOK\r\n"),
            ("AT+CGCONTRDP=2", "\r\n+CGCONTRDP: 2,5,\"ims\",\"10.0.0.2.255.0.0.0\",,,,\"10.0.0.9\"\r\n\r\nOK\r\n"),
        ];
        let mut port = Some(Scripted::port(&script).0);
        let (mut core, mut published) = line("", Box::new(move || port.take().map(Modem::with_port)));
        let said = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&said);
        tokio::spawn(async move {
            while published.changed().await.is_ok() {
                let st = published.borrow_and_update();
                record.lock().unwrap().push((st.stage, st.volte));
            }
        });

        let lease = core.env.sim.lease().await;
        let Err((_, lease)) = serve_volte(&mut core, &SimIdentity::default(), lease).await else {
            panic!("there is no such network interface for the bearer to be on");
        };
        tokio::task::yield_now().await;
        // Waiting for the modem to register and setting the bearer up are steps of their own,
        // both on the way to VoLTE; the card is handed back for the other access to be tried.
        assert_eq!(*said.lock().unwrap(), [(LineStage::Queued, true), (LineStage::Attach, true), (LineStage::Bearer, true)]);
        assert!(lease.is_some());
    }
}
