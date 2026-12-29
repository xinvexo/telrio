//! The SIM, shared by the lines.
//!
//! `Sim` is the one owner of the modem (or card reader). Everything the device does blocks, so
//! it lives on a thread of its own, which runs whole operations atomically: a profile switch
//! with the read that needed it, an authentication, the bring-up of the IMS bearer. Lines of
//! different eUICC profiles share the card by switching the enabled profile on demand.
//!
//! Between requests the thread keeps an eye on the modem and publishes what it sees
//! (`SimStatus`): the radio switch, the IMS bearer, short messages that arrived over NAS.
//! A port that only answers questions cannot announce a change, so the thread asks, and only
//! as often as someone is waiting for the answer.
//!
//! Flight mode is two things kept apart. What the user asked for through the node is a
//! standing choice: it is what the radio returns to after every card restart, and it is put
//! back when the modem's own stack undoes it. What the modem reports is only watched, and
//! believed once it is seen twice: firmware passes through other radio levels on its own
//! while it re-reads a card, and acting on one of those would turn the radio off for good.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use telrio_proto::{CardFault, CardSlot, EsimInstallProgress, EsimOp, EsimPreview};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit, Semaphore};

use crate::modem::{
    es9p::Es9pNet, euicc, lpa, AkaResult, AkaStatus, Baseband, Cell, Modem, Radio, RawSlotState, Service,
    SimIdentity,
};

/// The packet data context IMS uses.
const IMS_CID: u8 = 2;
/// Idle delay before switching the eUICC back to the designated home profile.
const IDLE_BEFORE_HOME: Duration = Duration::from_secs(3);
/// How soon the card is asked for the home profile again after it said it was busy.
const HOME_RETRY_BUSY: Duration = Duration::from_secs(5);
/// How often the radio switch and the IMS bearer are looked at between requests ...
const WATCH_EVERY: Duration = Duration::from_secs(15);
/// ... how soon again when the radio switch was found changed and waits to be seen a second
/// time, and how often the message store is read while a line waits for what arrives in it.
const SOON: Duration = Duration::from_secs(5);
/// Wait for the initial slot inventory without blocking the runtime that serves the modem.
const COLD_BOOT_PROBE_BUDGET: Duration = Duration::from_secs(6);
/// Status detail reported when VoLTE is selected without LTE registration.
pub const NO_LTE: &str = "No LTE service";
/// Error returned when an eUICC profile switch is requested during an active call.
const IN_CALL: &str = "eUICC profile switch deferred: call in progress";

/// Whether an error from the card says "not now" rather than "no": it will not change profiles
/// for the moment (an eUICC that has only just started one, or a call that is up) and nothing
/// was changed. Whoever asked asks again.
pub fn card_busy(error: &str) -> bool {
    error == IN_CALL || euicc::is_busy(error)
}

/// Published SIM card and cellular modem state snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimStatus {
    /// A modem or reader is open.
    pub ready: bool,
    pub has_baseband: bool,
    /// Authoritative single-source-of-truth lifecycle state of the physical SIM / eUICC slot.
    pub card_slot: CardSlot,
    /// Monotonically incremented whenever a card is physically removed or replaced.
    pub card_epoch: u64,
    /// Whether the cellular baseband is currently registered on LTE (`+CEREG: 1 | 5`).
    pub cellular_registered: bool,
    /// Whether the active LTE registration is roaming (`+CEREG: 5`).
    pub cellular_roaming: bool,
    /// Concise detected communication hardware model (3GPP baseband or PC/SC reader).
    pub hardware_model: String,
    /// Deterministic 16-hex `device_id` derived from baseband IMEI / USB serial on first open.
    pub hardware_id: Option<String>,
    pub flight_mode: bool,
    /// The IMS bearer that is up, by the id `Sim::bearer_up` gave it; `0` when there is none.
    pub bearer: u32,
    /// The profile the card is changing to, from when it took the command until the modem has
    /// read the new profile; empty otherwise.
    pub switching_to: String,
}

/// How far the modem is with its cellular registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attach {
    /// Registered on LTE, in this cell.
    Registered(Cell),
    /// Still looking for a network.
    Searching,
}

/// The IMS bearer a line was given.
#[derive(Clone, Debug)]
pub struct Bearer {
    pub id: u32,
    pub ifname: String,
    pub local4: Option<Ipv4Addr>,
    /// Global IPv6 address, or the link-local one when the prefix still has to be solicited.
    pub local6: Option<Ipv6Addr>,
    pub pcscf: Vec<IpAddr>,
}

pub type ModemOpener = Box<dyn FnMut() -> Option<Modem> + Send>;

type Job = Box<dyn FnOnce(&mut Worker) + Send>;

struct SimShared {
    calls_active: AtomicUsize,
    status: watch::Sender<SimStatus>,
    /// One line at a time brings itself up; see `Sim::lease`.
    gate: Arc<Semaphore>,
}

/// Held by a line from reading its identity until it is registered. Lines queue for it, so
/// their profile switches do not interleave, and the card stays on the holder's profile
/// (no return to the home profile) between the authentications of one bring-up.
pub struct SimLease {
    _permit: OwnedSemaphorePermit,
}

/// Hardware changes are committed to the engine's settings only after the worker succeeds.
pub(super) enum EsimOutcome {
    Switched(String),
    Preview(EsimPreview),
    Installed,
    Renamed,
    Deleted { iccid: String, was_active: bool, home: String },
}

/// Handle to the SIM thread. Cheap to clone; the thread exits when the last handle is dropped.
#[derive(Clone)]
pub struct Sim {
    tx: mpsc::Sender<Job>,
    wake_w: Arc<OwnedFd>,
    shared: Arc<SimShared>,
}

fn make_nonblocking_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` is a valid 2-element array.
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "pipe() failed for SIM worker");
    for &fd in &fds {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            if fd_flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }
    }
    // SAFETY: `pipe()` returned two fresh open file descriptors.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn signal_wake_pipe(fd: RawFd) {
    let b = [1u8];
    // SAFETY: 1-byte write to non-blocking pipe.
    let _ = unsafe { libc::write(fd, b.as_ptr().cast(), 1) };
}

fn drain_wake_pipe(fd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `buf` is valid for 64 bytes; `fd` is `O_NONBLOCK`.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

/// Wait on `wake_r` and optional `hotplug_fd` up to `timeout`.
/// Returns `(wake_closed, hotplug_fired)`.
fn poll_sim_events(wake_r: RawFd, hotplug_fd: Option<RawFd>, timeout: Duration) -> (bool, bool) {
    let mut pfds = [
        libc::pollfd {
            fd: wake_r,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: hotplug_fd.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let nfds: libc::nfds_t = if hotplug_fd.is_some() { 2 } else { 1 };
    let ms = timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as libc::c_int;
    // SAFETY: `pfds` has `nfds` initialized entries.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, ms) };
    if rc <= 0 {
        return (false, false);
    }
    if (pfds[0].revents & libc::POLLIN) != 0 {
        drain_wake_pipe(wake_r);
    }
    let wake_closed = (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
        && (pfds[0].revents & libc::POLLIN) == 0;
    let hotplug_fired = nfds == 2 && pfds[1].revents != 0;
    (wake_closed, hotplug_fired)
}

impl Sim {
    /// `flight_mode`: whether the user's standing choice, from an earlier run, is radio off.
    pub async fn spawn(opener: ModemOpener, home_iccid: String, flight_mode: bool) -> Self {
        let (sim, ready) = Self::start_worker(opener, home_iccid, flight_mode);
        let _ = tokio::time::timeout(COLD_BOOT_PROBE_BUDGET, ready).await;
        sim
    }

    pub(super) fn start_worker(
        opener: ModemOpener,
        home_iccid: String,
        flight_mode: bool,
    ) -> (Self, oneshot::Receiver<()>) {
        let (tx, rx) = mpsc::channel::<Job>();
        let (boot_tx, boot_rx) = oneshot::channel();
        let (wake_r, wake_w) = make_nonblocking_pipe();
        let wake_w = Arc::new(wake_w);
        let shared = Arc::new(SimShared {
            calls_active: AtomicUsize::new(0),
            status: watch::channel(SimStatus::default()).0,
            gate: Arc::new(Semaphore::new(1)),
        });
        let mut worker = Worker::new(opener, home_iccid, flight_mode, Arc::clone(&shared));
        std::thread::Builder::new()
            .name("telrio-sim".into())
            .spawn(move || {
                worker.probe();
                let _ = boot_tx.send(());
                let mut idle_since = Instant::now();
                loop {
                    loop {
                        match rx.try_recv() {
                            Ok(job) => {
                                job(&mut worker);
                                idle_since = Instant::now();
                            }
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => {
                                worker.shutdown();
                                return;
                            }
                        }
                    }

                    let now = Instant::now();
                    if worker.home_return_deadline(idle_since).is_some_and(|deadline| now >= deadline) {
                        worker.return_home();
                    }
                    if now >= worker.watch_at {
                        worker.watch();
                    }
                    if worker.slot_due_at.is_some_and(|due| Instant::now() >= due) {
                        worker.advance_slot_lifecycle();
                    }

                    let now = Instant::now();
                    let mut next_wake = worker.watch_at;
                    if let Some(slot_due) = worker.slot_due_at {
                        next_wake = next_wake.min(slot_due);
                    }
                    if let Some(deadline) = worker.home_return_deadline(idle_since) {
                        next_wake = next_wake.min(deadline);
                    }
                    let wait = next_wake.saturating_duration_since(now);
                    let (wake_closed, hotplug_fired) =
                        poll_sim_events(wake_r.as_raw_fd(), worker.hotplug_fd(), wait);
                    if hotplug_fired {
                        worker.on_hotplug_event();
                    }
                    if wake_closed {
                        break;
                    }
                }
                worker.shutdown();
            })
            .expect("spawn telrio-sim");
        (Self { tx, wake_w, shared }, boot_rx)
    }

    pub fn status(&self) -> watch::Receiver<SimStatus> {
        self.shared.status.subscribe()
    }

    /// Wait for this line's turn to bring itself up.
    pub async fn lease(&self) -> SimLease {
        let permit = Arc::clone(&self.shared.gate)
            .acquire_owned()
            .await
            .expect("the card gate is never closed");
        SimLease { _permit: permit }
    }

    /// This line's turn to bring itself up, if no other line is having its own.
    pub fn try_lease(&self) -> Option<SimLease> {
        let permit = Arc::clone(&self.shared.gate).try_acquire_owned().ok()?;
        Some(SimLease { _permit: permit })
    }

    /// Run `f` on the SIM thread, with the device to itself.
    async fn run<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&mut Worker) -> Result<T, String> + Send + 'static,
    {
        let (done_tx, done_rx) = oneshot::channel();
        self.tx
            .send(Box::new(move |worker| {
                let _ = done_tx.send(f(worker));
            }))
            .map_err(|_| "SIM worker stopped".to_string())?;
        signal_wake_pipe(self.wake_w.as_raw_fd());
        done_rx.await.map_err(|_| "SIM worker dropped the request".to_string())?
    }

    /// Who the subscriber of profile `iccid` is (of the present SIM, when empty).
    pub async fn identity(&self, iccid: &str) -> Result<SimIdentity, String> {
        let iccid = iccid.to_string();
        self.run(move |w| w.identity(&iccid)).await
    }

    /// Run AKA for `sim`, enabling its profile first when another one is active.
    pub async fn aka(
        &self,
        sim: &SimIdentity,
        target_iccid: &str,
        rand16: [u8; 16],
        autn16: [u8; 16],
    ) -> Result<AkaResult, String> {
        let (sim, iccid) = (sim.clone(), target_iccid.to_string());
        self.run(move |w| w.aka(&iccid, &sim, &rand16, &autn16)).await
    }

    /// Put the card on profile `iccid`.
    pub async fn select_profile(&self, iccid: &str) -> Result<(), String> {
        let iccid = iccid.to_string();
        self.run(move |w| w.ensure_profile(&iccid)).await
    }

    /// Put the card on profile `iccid` and say how far the modem is with registering on LTE.
    /// `Err` when it is not going to: the radio is off, or the network turned the SIM away.
    pub async fn attach(&self, iccid: &str) -> Result<Attach, String> {
        let iccid = iccid.to_string();
        self.run(move |w| w.ensure_profile(&iccid).and_then(|()| w.attach())).await
    }

    /// Bring the IMS bearer up for the line of profile `iccid` (the card is put on it first, so
    /// no other line's authentication can have moved it in between). `iface` names the
    /// bearer's network interface when the usual names do not apply.
    pub async fn bearer_up(&self, iccid: &str, apn: &str, iface: &str) -> Result<Bearer, String> {
        let (iccid, apn, iface) = (iccid.to_string(), apn.to_string(), iface.to_string());
        self.run(move |w| w.ensure_profile(&iccid).and_then(|()| w.bearer_up(&apn, &iface)))
            .await
    }

    /// Whether VoLTE could be had right now for the line of profile `iccid`: the card is on it
    /// and the modem is registered on LTE. `Err` says what is in the way. Looks without
    /// disturbing anything: the card is left where it is, and the IMS bearer is not asked
    /// for. That is for the line to do once it has left its tunnel: a bearer brought up while
    /// the tunnel was still there did not last (on a ZTE modem roaming on LTE it was reported
    /// down six to fifteen seconds after the tunnel had gone, at every move), and the line's
    /// first attempt over LTE failed with it.
    pub async fn volte_ready(&self, iccid: &str) -> Result<(), String> {
        let iccid = iccid.to_string();
        let look = move |w: &mut Worker| {
            if !iccid.is_empty() && w.status.card_slot.active_iccid() != iccid {
                return Err("SIM is on another profile".to_string());
            }
            match w.attach()? {
                Attach::Registered(_) => Ok(()),
                Attach::Searching => Err(NO_LTE.into()),
            }
        };
        self.run(look).await
    }

    /// Give the IMS bearer back: the one with this id if it is still the one that is up, or
    /// with `None` whatever there is.
    pub async fn bearer_down(&self, id: Option<u32>) {
        let _ = self
            .run(move |w| {
                w.bearer_down(id);
                Ok(())
            })
            .await;
    }

    pub async fn set_flight_mode(&self, on: bool) -> Result<(), String> {
        self.run(move |w| w.set_flight_mode(on)).await
    }

    /// A profile switch, its dependent APDUs and any rollback share one lease and worker job.
    /// The dedicated worker drives ES9+ futures on the existing Tokio runtime. No channel or
    /// modem borrow crosses the worker boundary, even when a caller disconnects mid-operation.
    pub(super) async fn esim(
        &self,
        op: EsimOp,
        net: Es9pNet,
        epoch: u64,
        progress: impl FnMut(EsimInstallProgress) + Send + 'static,
    ) -> Result<EsimOutcome, String> {
        let lease = tokio::time::timeout(Duration::from_secs(45), self.lease())
            .await.map_err(|_| "euicc_busy")?;
        let runtime = tokio::runtime::Handle::current();
        self.run(move |worker| {
            let _lease = lease;
            worker.require_euicc_ready()?;
            if worker.status.card_epoch != epoch {
                return Err("sim_not_ready".into());
            }
            worker.esim(op, &net, &runtime, progress)
        }).await
    }

    /// Deliver any queued `Install` / `Delete` notifications remaining on the eUICC chip.
    pub(super) async fn flush_notifications(&self, net: Es9pNet, epoch: u64) {
        let Ok(lease) = tokio::time::timeout(Duration::from_secs(90), self.lease()).await else {
            return;
        };
        let runtime = tokio::runtime::Handle::current();
        let _ = self
            .run(move |worker| {
                let _lease = lease;
                worker.require_euicc_ready()?;
                if worker.status.card_epoch != epoch {
                    return Err("sim_not_ready".into());
                }
                worker.with_isd_r(|ch| {
                    let ci_keys = ch
                        .store_data(&euicc::GET_EUICC_INFO1_REQ)
                        .and_then(|raw| euicc::parse_euicc_info1_ci_keys(&raw))
                        .unwrap_or_default();
                    runtime.block_on(lpa::flush_notifications(
                        ch,
                        euicc::NotificationFilter::InstallAndDelete,
                        &ci_keys,
                        &net,
                    ));
                    Ok(())
                })
            })
            .await;
    }

    /// Submit a short message over NAS for the line of profile `iccid`, which the modem must be
    /// attached with. Returns the message reference.
    pub async fn send_sms(&self, iccid: &str, tpdu: Vec<u8>) -> Result<u8, String> {
        let iccid = iccid.to_string();
        self.run(move |w| w.send_sms(&iccid, &tpdu)).await
    }

    /// Short messages (SMS-DELIVER TPDUs) the modem receives over NAS while the card is on
    /// profile `iccid`, taken out of the modem's store as they arrive. One line at a time
    /// collects them; dropping the receiver ends it.
    pub fn sms_inbox(&self, iccid: &str) -> UnboundedReceiver<Vec<u8>> {
        let (tx, rx) = unbounded_channel();
        let iccid = iccid.to_string();
        let _ = self.tx.send(Box::new(move |w| {
            w.sms_inbox = Some((iccid, tx));
            w.watch_at = Instant::now();
        }));
        signal_wake_pipe(self.wake_w.as_raw_fd());
        rx
    }

    /// Tear down any active IMS bearer and release modem/QMI handles cleanly before process exit.
    pub async fn shutdown(&self) {
        let _ = self
            .run(|w| {
                w.shutdown();
                Ok(())
            })
            .await;
    }

    pub fn call_started(&self) {
        self.shared.calls_active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn call_ended(&self) {
        let _ = self
            .shared
            .calls_active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
    }
}

/// State owned by the SIM thread. Its methods block on the device.
struct Worker {
    opener: ModemOpener,
    modem: Option<Modem>,
    status: SimStatus,
    identities: HashMap<String, SimIdentity>,
    home_iccid: String,
    home_retry_at: Instant,
    /// Next scheduled slot lifecycle check (`Some` once `probe()` starts monitoring the slot).
    slot_due_at: Option<Instant>,
    /// A failed post-write probe must be retried even if the active ICCID is unchanged.
    inventory_pending: bool,
    /// Bounded retry count while a freshly inserted / cold-booting card is in `CardSlot::Probing`.
    probe_tries: u8,
    /// When the modem is looked at next, for whatever is due then.
    watch_at: Instant,
    /// When the radio switch and the bearer are due.
    radio_at: Instant,
    /// The user asked for flight mode (through us) and has not taken it back.
    flight_asked: bool,
    /// A radio switch position (`true`: off) that differs from the published one, seen once.
    radio_seen: Option<bool>,
    /// Monotonic generation ID incremented each time the IMS bearer comes up.
    bearers: u32,
    /// The line collecting short messages from the modem: its profile, and where they go.
    sms_inbox: Option<(String, UnboundedSender<Vec<u8>>)>,
    shared: Arc<SimShared>,
}

impl Worker {
    fn new(opener: ModemOpener, home_iccid: String, flight_asked: bool, shared: Arc<SimShared>) -> Self {
        Self {
            opener,
            modem: None,
            status: SimStatus::default(),
            identities: HashMap::new(),
            home_iccid,
            home_retry_at: Instant::now(),
            slot_due_at: None,
            inventory_pending: false,
            probe_tries: 0,
            watch_at: Instant::now() + WATCH_EVERY,
            radio_at: Instant::now() + WATCH_EVERY,
            flight_asked,
            radio_seen: None,
            bearers: 0,
            sms_inbox: None,
            shared,
        }
    }

    fn publish(&mut self) {
        if let CardSlot::Euicc {
            active_iccid,
            profiles,
            ..
        } = &mut self.status.card_slot
        {
            if !active_iccid.is_empty() && profiles.iter().any(|p| &p.iccid == active_iccid) {
                for p in profiles {
                    p.enabled = &p.iccid == active_iccid;
                }
            }
        }
        let status = &self.status;
        self.shared.status.send_if_modified(|cur| {
            if cur != status {
                *cur = status.clone();
                true
            } else {
                false
            }
        });
    }

    fn hotplug_fd(&self) -> Option<RawFd> {
        self.modem.as_ref().and_then(Modem::hotplug_fd)
    }

    fn on_hotplug_event(&mut self) {
        let changed = self
            .modem
            .as_mut()
            .is_some_and(Modem::drain_hotplug_events);
        if changed {
            log::info!("SIM slot hot-plug event received");
            self.advance_slot_lifecycle();
        }
    }

    fn bump_card_epoch(&mut self) {
        self.status.card_epoch = self.status.card_epoch.wrapping_add(1).max(1);
    }

    fn set_cellular_reg(&mut self, reg: Option<&Cell>) {
        match reg {
            Some(cell) => {
                self.status.cellular_registered = true;
                self.status.cellular_roaming = cell.roaming;
            }
            None => {
                self.status.cellular_registered = false;
                self.status.cellular_roaming = false;
            }
        }
    }

    fn transition_to_no_card(&mut self, next: CardSlot, retry_in: Duration) {
        let had_card = self.status.card_slot.has_usable_card();
        if had_card {
            self.bump_card_epoch();
        }
        self.identities.clear();
        self.probe_tries = 0;
        self.set_cellular_reg(None);
        self.status.bearer = 0;
        self.inventory_pending = false;
        self.status.card_slot = next;
        self.slot_due_at = Some(Instant::now() + retry_in);
        self.publish();
    }

    fn calm_slot_interval(&self) -> Duration {
        if !self.status.flight_mode
            && self.status.has_baseband
            && self.status.card_slot.has_usable_card()
            && !self.status.cellular_registered
        {
            Duration::from_secs(3)
        } else if self.hotplug_fd().is_some() {
            Duration::from_secs(30)
        } else if !self.status.has_baseband {
            Duration::from_secs(3)
        } else {
            WATCH_EVERY
        }
    }

    /// The device, opened on first use and again after `drop_modem`.
    fn modem(&mut self) -> Result<&mut Modem, String> {
        if self.modem.is_none() {
            self.modem = (self.opener)();
            let was_ready = std::mem::replace(&mut self.status.ready, self.modem.is_some());
            if let Some(m) = &mut self.modem {
                self.status.has_baseband = m.has_baseband();
                if self.status.hardware_model.is_empty() {
                    self.status.hardware_model = m.hardware_model();
                }
                if self.status.hardware_id.is_none() {
                    self.status.hardware_id = m.hardware_id();
                }
                log::info!(
                    "SIM access via {} ({}{})",
                    m.name(),
                    if self.status.has_baseband { "modem with baseband" } else { "card reader" },
                    match self.status.hardware_model.as_str() {
                        "" => String::new(),
                        model => format!(": {model}"),
                    }
                );
            } else if was_ready {
                log::warn!("SIM access lost: no compatible modem or reader");
            }
            self.publish();
        }
        self.modem
            .as_mut()
            .ok_or_else(|| "No compatible modem or card reader available".to_string())
    }

    fn baseband(&mut self) -> Result<&mut Baseband, String> {
        self.modem()?
            .baseband()
            .ok_or_else(|| "The SIM is in a card reader: no cellular modem".to_string())
    }

    /// Forget the device so the next request opens (and looks for) it again.
    fn drop_modem(&mut self) {
        self.modem = None;
        self.status.ready = false;
    }

    fn shutdown(&mut self) {
        if self.status.bearer != 0 {
            self.bearer_down(None);
        }
        self.drop_modem();
    }

    fn probe(&mut self) {
        self.probe_radio();
        self.advance_slot_lifecycle();
    }

    /// Single authoritative card-slot & eUICC discovery state machine.
    ///
    /// Handles cold-boot delayed SIM readiness, live hot-unplug, live hot-insert, fast card
    /// replacement, blank 0-profile eUICC, single/multi-profile eUICC, and plain physical SIMs,
    /// with 0 steady-state ISD-R APDUs once a present card is classified.
    fn advance_slot_lifecycle(&mut self) {
        if self.shared.calls_active.load(Ordering::Relaxed) > 0 {
            self.slot_due_at = Some(Instant::now() + SOON);
            return;
        }
        if self.modem().is_err() {
            self.transition_to_no_card(CardSlot::NoHardware, Duration::from_secs(5));
            return;
        }
        let sample = match self.modem() {
            Ok(m) => m.raw_slot_state(),
            Err(_) => RawSlotState::PortLost,
        };
        match sample {
            RawSlotState::PortLost => {
                self.drop_modem();
                self.transition_to_no_card(CardSlot::NoHardware, Duration::from_secs(3));
            }
            RawSlotState::Absent => {
                let retry = if self.hotplug_fd().is_some() {
                    Duration::from_secs(30)
                } else {
                    Duration::from_secs(4)
                };
                self.transition_to_no_card(CardSlot::Empty, retry);
            }
            RawSlotState::Fault(fault) => {
                let retry = if self.hotplug_fd().is_some() {
                    Duration::from_secs(30)
                } else {
                    Duration::from_secs(5)
                };
                self.transition_to_no_card(CardSlot::Fault { fault }, retry);
            }
            RawSlotState::Busy => {
                if !self.status.card_slot.has_usable_card() {
                    self.status.card_slot = CardSlot::Probing;
                    self.publish();
                }
                self.slot_due_at = Some(Instant::now() + Duration::from_millis(1500));
            }
            RawSlotState::Present => {
                if self.inventory_pending {
                    self.reload_euicc_inventory();
                    return;
                }
                let cur_iccid = self
                    .modem()
                    .ok()
                    .and_then(Modem::iccid)
                    .unwrap_or_default();

                // Fast-path: card already classified — check whether the physical card stayed the same.
                match &mut self.status.card_slot {
                    CardSlot::Physical { iccid: prev } => {
                        if (!cur_iccid.is_empty() && *prev == cur_iccid)
                            || (cur_iccid.is_empty() && prev.is_empty())
                        {
                            self.refresh_cellular_service();
                            self.slot_due_at = Some(Instant::now() + self.calm_slot_interval());
                            self.publish();
                            return;
                        }
                        // Different ICCID appeared in slot -> fast hot-swap!
                        self.bump_card_epoch();
                        self.identities.clear();
                        self.probe_tries = 0;
                    }
                    CardSlot::Euicc {
                        active_iccid,
                        profiles,
                        ..
                    } => {
                        if *active_iccid == cur_iccid {
                            self.refresh_cellular_service();
                            self.slot_due_at = Some(Instant::now() + self.calm_slot_interval());
                            self.publish();
                            return;
                        }
                        if !cur_iccid.is_empty() && profiles.iter().any(|p| p.iccid == cur_iccid) {
                            // Enabled profile switched on the same eUICC.
                            *active_iccid = cur_iccid;
                            self.refresh_cellular_service();
                            self.slot_due_at = Some(Instant::now() + self.calm_slot_interval());
                            self.publish();
                            return;
                        }
                        if !cur_iccid.is_empty() {
                            // Unknown ICCID not belonging to this eUICC -> physical card swapped!
                            self.bump_card_epoch();
                            self.identities.clear();
                            self.probe_tries = 0;
                        }
                    }
                    CardSlot::NoHardware
                    | CardSlot::Empty
                    | CardSlot::Fault { .. }
                    | CardSlot::Probing => {}
                }

                let was_unusable = !self.status.card_slot.has_usable_card();
                if was_unusable && self.status.card_slot != CardSlot::Probing {
                    self.status.card_slot = CardSlot::Probing;
                    self.publish();
                }

                self.probe_tries = self.probe_tries.saturating_add(1);
                let euicc_probe = self.modem().and_then(Modem::probe_euicc);
                match euicc_probe {
                    Ok(Some((eid, profiles))) => {
                        let active_iccid = if !cur_iccid.is_empty() {
                            cur_iccid
                        } else {
                            profiles
                                .iter()
                                .find(|p| p.enabled)
                                .map(|p| p.iccid.clone())
                                .unwrap_or_default()
                        };
                        if was_unusable {
                            self.bump_card_epoch();
                        }
                        self.probe_tries = 0;
                        self.status.card_slot = CardSlot::Euicc {
                            eid,
                            active_iccid,
                            profiles,
                        };
                        self.reconcile_home_with_slot();
                        self.refresh_cellular_service();
                        self.slot_due_at = Some(Instant::now() + self.calm_slot_interval());
                        self.publish();
                    }
                    Ok(None) => {
                        if !cur_iccid.is_empty() || self.probe_tries >= 4 {
                            if was_unusable {
                                self.bump_card_epoch();
                            }
                            self.probe_tries = 0;
                            self.status.card_slot = CardSlot::Physical { iccid: cur_iccid };
                            self.reconcile_home_with_slot();
                            self.refresh_cellular_service();
                            self.slot_due_at = Some(Instant::now() + self.calm_slot_interval());
                            self.publish();
                        } else {
                            self.slot_due_at = Some(Instant::now() + Duration::from_millis(1500));
                        }
                    }
                    Err(e) => {
                        if self.probe_tries < 3 {
                            self.slot_due_at = Some(Instant::now() + Duration::from_secs(2));
                        } else if !cur_iccid.is_empty() {
                            if was_unusable {
                                self.bump_card_epoch();
                            }
                            self.probe_tries = 0;
                            self.status.card_slot = CardSlot::Physical { iccid: cur_iccid };
                            self.reconcile_home_with_slot();
                            self.refresh_cellular_service();
                            self.slot_due_at = Some(Instant::now() + self.calm_slot_interval());
                            self.publish();
                        } else {
                            let retry = self.calm_slot_interval();
                            self.transition_to_no_card(CardSlot::Fault { fault: CardFault::Access(e) }, retry);
                        }
                    }
                }
            }
        }
    }

    fn reconcile_home_with_slot(&mut self) {
        if !self.home_iccid.is_empty() && !self.status.card_slot.owns_iccid(&self.home_iccid) {
            self.home_iccid = self.status.card_slot.active_iccid().to_string();
        }
    }

    fn refresh_cellular_service(&mut self) {
        if !self.status.flight_mode
            && self.status.has_baseband
            && self.status.card_slot.has_usable_card()
        {
            match self.baseband().and_then(Baseband::service) {
                Ok(Service::Registered(cell)) => self.set_cellular_reg(Some(&cell)),
                _ => self.set_cellular_reg(None),
            }
        } else {
            self.set_cellular_reg(None);
        }
    }

    /// Probes initial flight-mode / radio power state on startup.
    fn probe_radio(&mut self) {
        let asked = self.flight_asked;
        self.status.flight_mode = asked;
        let radio = self.baseband().and_then(|bb| {
            let radio = bb.radio()?;
            if asked && radio == Radio::On {
                // The modem was restarted since the user chose flight mode.
                let _ = bb.set_radio(false);
            } else if !asked && radio == Radio::Off {
                // Recover a modem left in minimum-functionality / shutting-down state (`CFUN=0` /
                // QMI DMS offline) by an interrupted card restart or cold power-up.
                let _ = bb.set_radio(true);
                return Ok(Radio::On);
            }
            Ok(radio)
        });
        if !asked && matches!(radio, Ok(Radio::Flight)) {
            // Switched to flight mode (`CFUN=4`) by someone else before we started? Believed at the second look.
            self.radio_seen = Some(true);
            self.radio_at = Instant::now() + SOON;
            self.watch_at = self.radio_at;
        }
    }

    fn record_active_iccid(&mut self, c: &str) {
        if c.is_empty() {
            return;
        }
        let changed = match &mut self.status.card_slot {
            CardSlot::Euicc { active_iccid, .. } => {
                let diff = active_iccid != c;
                if diff {
                    *active_iccid = c.to_string();
                }
                diff
            }
            CardSlot::Physical { iccid } => {
                let diff = iccid != c;
                if diff {
                    *iccid = c.to_string();
                }
                diff
            }
            CardSlot::NoHardware | CardSlot::Empty | CardSlot::Fault { .. } | CardSlot::Probing => {
                false
            }
        };
        if changed {
            self.publish();
        }
    }

    fn read_modem_iccid(&mut self) -> Option<String> {
        let cur = self.modem().ok()?.iccid();
        if let Some(c) = &cur {
            self.record_active_iccid(c);
        }
        cur
    }

    /// Make `iccid` the enabled eUICC profile. No-op when it already is, or when `iccid` is empty
    /// (a line that simply follows whatever SIM is present).
    fn ensure_profile(&mut self, iccid: &str) -> Result<(), String> {
        if iccid.is_empty() {
            return Ok(());
        }
        match self.read_modem_iccid() {
            Some(current) if current == iccid => return Ok(()),
            Some(_) => {}
            // There is no EF_ICCID until the first profile is enabled.
            None if !self.status.card_slot.has_enabled_sim()
                && self.status.card_slot.profiles().iter().any(|p| p.iccid == iccid) => {}
            None => return Err("SIM card is not ready yet".into()),
        }
        match &self.status.card_slot {
            CardSlot::Physical { iccid: cur } => {
                return Err(format!(
                    "Inserted card is a physical SIM ({cur}), cannot switch eUICC profile to {iccid}"
                ));
            }
            CardSlot::Euicc { profiles, .. } => {
                if !profiles.is_empty() && !profiles.iter().any(|p| p.iccid == iccid) {
                    return Err(format!(
                        "Profile {iccid} is not present on the inserted eUICC"
                    ));
                }
            }
            CardSlot::Empty | CardSlot::Fault { .. } | CardSlot::Probing => {
                return Err("SIM card is not ready yet".into());
            }
            CardSlot::NoHardware => {}
        }
        if self.shared.calls_active.load(Ordering::Relaxed) > 0 {
            return Err(IN_CALL.into());
        }
        let switched = self.switch_profile(iccid);
        if !self.status.switching_to.is_empty() {
            self.status.switching_to.clear();
            self.publish();
        }
        switched
    }

    /// Have the card enable `iccid` and wait until the modem has read the profile. While that
    /// goes on the published status names the profile (`switching_to`); the caller takes it out.
    fn switch_profile(&mut self, iccid: &str) -> Result<(), String> {
        let radio_on = !self.flight_asked;
        let mut failure = String::new();
        for attempt in 0..3 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(2));
            }
            let sent = self.modem()?.enable_profile(iccid);
            if attempt == 0 {
                if sent.as_ref().is_err_and(|e| euicc::is_busy(e)) {
                    // A definite answer: the card has not moved, and will not for now (it may
                    // say so for minutes after a profile was started on it). Looking at it or
                    // opening the modem anew would not move it either: whoever asked asks again.
                    return sent;
                }
                log::info!("eUICC: enabling profile {iccid} (was {})", self.status.card_slot.active_iccid());
                // The cellular attach goes with the card, and the IMS bearer with the attach.
                self.status.bearer = 0;
                self.status.switching_to = iccid.to_string();
                self.publish();
            }
            match &sent {
                Ok(()) => {
                    let _ = self.modem()?.restart_card(radio_on);
                }
                Err(e) => log::debug!("eUICC: enabling {iccid} failed ({e}), checking the card"),
            }
            // The card is what counts, not the answer: the answer is lost when the modem resets
            // the card under the command, and a card in the middle of that reset says "busy".
            let patience = Duration::from_secs(if sent.is_ok() { 12 } else { 8 });
            if self.profile_ready(iccid, patience) {
                if matches!(self.status.card_slot, CardSlot::NoHardware) {
                    self.status.card_slot = CardSlot::Euicc {
                        eid: String::new(),
                        active_iccid: iccid.to_string(),
                        profiles: Vec::new(),
                    };
                    self.publish();
                }
                if !radio_on {
                    // Modem firmware switches the radio back on once it has read the new card.
                    let _ = self.baseband().and_then(|bb| bb.set_radio(false));
                }
                return Ok(());
            }
            failure = sent.err().unwrap_or_else(|| "profile did not become ready".into());
        }
        self.drop_modem();
        Err(format!("eUICC switch failed ({failure})"))
    }

    /// Wait until the modem reports `iccid` as the present card and can read its IMSI.
    fn profile_ready(&mut self, iccid: &str, patience: Duration) -> bool {
        let give_up = Instant::now() + patience;
        loop {
            if self.read_modem_iccid().as_deref() == Some(iccid) && self.modem().is_ok_and(|m| m.imsi().is_some()) {
                return true;
            }
            if Instant::now() >= give_up {
                return false;
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }

    /// Identity of the profile `iccid` (or of the present SIM when empty). Cached per ICCID, so a
    /// known profile does not have to be enabled just to learn who it is.
    fn identity(&mut self, iccid: &str) -> Result<SimIdentity, String> {
        if !iccid.is_empty() {
            if let Some(id) = self.identities.get(iccid) {
                return Ok(id.clone());
            }
        }
        self.ensure_profile(iccid)?;
        if let Some(cur) = self.read_modem_iccid() {
            if matches!(
                self.status.card_slot,
                CardSlot::NoHardware
                    | CardSlot::Empty
                    | CardSlot::Fault { .. }
                    | CardSlot::Probing
            ) {
                self.advance_slot_lifecycle();
            }
            if let Some(id) = self.identities.get(&cur) {
                return Ok(id.clone());
            }
        }
        let was_unusable = !self.status.card_slot.has_usable_card();
        let id = match self.modem()?.identity() {
            Ok(id) => {
                // If the card finished booting after an earlier `Empty` / `Probing` sample, promote
                // `card_slot` immediately (including probing `ISD-R`) before returning to the line!
                if was_unusable {
                    self.advance_slot_lifecycle();
                }
                if !id.iccid.is_empty() {
                    self.record_active_iccid(&id.iccid);
                }
                self.refresh_cellular_service();
                self.publish();
                id
            }
            Err(e) => {
                self.advance_slot_lifecycle();
                return Err(e);
            }
        };
        if !iccid.is_empty() && !id.iccid.is_empty() && id.iccid != iccid {
            return Err(format!("Active ICCID mismatch ({})", id.iccid));
        }
        if !id.iccid.is_empty() {
            self.identities.insert(id.iccid.clone(), id.clone());
        }
        Ok(id)
    }

    fn aka(
        &mut self,
        target_iccid: &str,
        sim: &SimIdentity,
        rand16: &[u8; 16],
        autn16: &[u8; 16],
    ) -> Result<AkaResult, String> {
        self.ensure_profile(target_iccid)?;
        let res = self.modem()?.authenticate(sim, rand16, autn16);
        log::debug!("AKA for IMSI {}: {:?} (SW {:04X})", sim.imsi, res.status, res.sw);
        if res.status == AkaStatus::Error && res.sw == 0 {
            self.drop_modem();
        }
        Ok(res)
    }

    fn set_flight_mode(&mut self, on: bool) -> Result<(), String> {
        self.flight_asked = on;
        self.radio_seen = None;
        self.status.flight_mode = on;
        if on {
            self.set_cellular_reg(None);
        }
        self.publish();
        let res = match self.modem()?.baseband() {
            Some(bb) => bb.set_radio(!on).map_err(|_| "cfun_failed".to_string()),
            None => Ok(()),
        };
        if res.is_ok() && !on {
            self.advance_slot_lifecycle();
        }
        res
    }

    fn require_euicc_ready(&self) -> Result<(), String> {
        if self.shared.calls_active.load(Ordering::Relaxed) > 0 {
            return Err("call_active".into());
        }
        match &self.status.card_slot {
            CardSlot::Euicc { .. } => Ok(()),
            CardSlot::Physical { .. } => Err("not_euicc".into()),
            CardSlot::NoHardware | CardSlot::Empty | CardSlot::Fault { .. } | CardSlot::Probing => {
                Err("sim_not_ready".into())
            }
        }
    }

    fn reload_euicc_inventory(&mut self) {
        let (eid, profiles) = match self.modem().and_then(Modem::probe_euicc) {
            Ok(Some(inventory)) => inventory,
            Ok(None) => {
                self.transition_to_no_card(CardSlot::Probing, Duration::ZERO);
                return;
            }
            Err(e) => {
                log::warn!("eUICC inventory refresh deferred: {e}");
                self.inventory_pending = true;
                self.slot_due_at = Some(Instant::now() + Duration::from_secs(2));
                return;
            }
        };
        self.inventory_pending = false;
        if self.status.card_slot.eid() != Some(&eid) {
            self.bump_card_epoch();
            self.identities.clear();
        }
        let active_iccid = profiles.iter().find(|p| p.enabled)
            .map(|p| p.iccid.clone()).unwrap_or_default();
        self.identities.retain(|id, _| profiles.iter().any(|p| &p.iccid == id));
        self.status.card_slot = CardSlot::Euicc { eid, active_iccid, profiles };
        self.reconcile_home_with_slot();
        self.refresh_cellular_service();
        self.slot_due_at = Some(Instant::now() + self.calm_slot_interval());
        self.publish();
    }

    fn with_isd_r<T>(
        &mut self,
        f: impl FnOnce(&mut euicc::Isdr<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        self.require_euicc_ready()?;
        let eid = self.status.card_slot.eid().ok_or("sim_not_ready")?.to_owned();
        euicc::with_isd_r(self.modem()?.card(), |ch| {
            if ch.eid()? != eid {
                return Err("sim_not_ready".into());
            }
            f(ch)
        })
    }

    fn esim(
        &mut self,
        op: EsimOp,
        net: &Es9pNet,
        runtime: &tokio::runtime::Handle,
        progress: impl FnMut(EsimInstallProgress),
    ) -> Result<EsimOutcome, String> {
        let result = match op {
            EsimOp::Switch { iccid } => {
                self.ensure_profile(&iccid).map_err(|e| format!("euicc_switch_failed: {e}"))?;
                self.home_iccid.clone_from(&iccid);
                self.home_retry_at = Instant::now();
                self.advance_slot_lifecycle();
                return Ok(EsimOutcome::Switched(iccid));
            }
            EsimOp::Preview { activation_code } => {
                return self.with_isd_r(|ch| {
                    runtime.block_on(lpa::preview_profile(ch, &activation_code, net))
                }).map(EsimOutcome::Preview);
            }
            EsimOp::Install { activation_code, expected_eid, expected_iccid, confirmation_code } => {
                if self.status.card_slot.eid() != Some(&expected_eid) {
                    return Err("sim_not_ready".into());
                }
                if self.status.card_slot.owns_iccid(&expected_iccid) {
                    return Err("esim_already_installed".into());
                }
                self.with_isd_r(|ch| {
                    runtime.block_on(lpa::install_profile(
                        ch, &activation_code, &expected_iccid, confirmation_code.as_deref(), net, progress,
                    ))
                }).map(|()| EsimOutcome::Installed)
            }
            EsimOp::Rename { iccid, nickname } => {
                let request = euicc::encode_set_nickname_der(&iccid, &nickname)?;
                self.with_isd_r(|ch| {
                    euicc::check_set_nickname_response(&ch.store_data(&request)?)
                }).map(|()| EsimOutcome::Renamed)
            }
            EsimOp::Delete { iccid } => self.delete_esim(iccid, net, runtime),
        };
        self.reload_euicc_inventory();
        result
    }

    fn delete_esim(
        &mut self,
        iccid: String,
        net: &Es9pNet,
        runtime: &tokio::runtime::Handle,
    ) -> Result<EsimOutcome, String> {
        let slot = &self.status.card_slot;
        let eid = slot.eid().ok_or("sim_not_ready")?.to_owned();
        let target = slot.profiles().iter().find(|p| p.iccid == iccid).ok_or("invalid_iccid")?;
        let was_active = target.enabled || slot.active_iccid() == iccid;
        if was_active {
            let fallback = slot.profiles().iter().filter(|p| p.iccid != iccid)
                .min_by_key(|p| p.iccid != self.home_iccid).map(|p| p.iccid.clone());
            match fallback {
                Some(other) => self.ensure_profile(&other)?,
                None => self.disable_only_esim(&iccid)?,
            }
        }
        let deleted = self.with_isd_r(|ch| {
            runtime.block_on(lpa::delete_profile_and_notify(ch, &iccid, net))
        });
        if let Err(err) = deleted {
            // The card may have reset before returning its answer. Inspect it before trying
            // to restore a profile that could already have been removed.
            if was_active {
                self.reload_euicc_inventory();
                if !self.inventory_pending && self.status.card_slot.eid() == Some(&eid)
                    && self.status.card_slot.owns_iccid(&iccid) {
                    if let Err(restore) = self.ensure_profile(&iccid) {
                        return Err(format!("{err} (restoring active profile failed: {restore})"));
                    }
                }
            }
            return Err(err);
        }
        self.identities.remove(&iccid);
        if self.home_iccid == iccid || (was_active && self.home_iccid.is_empty()) {
            self.home_iccid = self.status.card_slot.active_iccid().to_owned();
        }
        if let CardSlot::Euicc { profiles, .. } = &mut self.status.card_slot {
            profiles.retain(|p| p.iccid != iccid);
        }
        self.publish();
        Ok(EsimOutcome::Deleted { iccid, was_active, home: self.home_iccid.clone() })
    }

    fn disable_only_esim(&mut self, iccid: &str) -> Result<(), String> {
        let radio_on = !self.flight_asked;
        self.modem()?.disable_profile(iccid)?;
        self.status.bearer = 0;
        let _ = self.modem()?.restart_card(radio_on);
        if !radio_on {
            let _ = self.baseband().and_then(|bb| bb.set_radio(false));
        }
        if let CardSlot::Euicc { active_iccid, profiles, .. } = &mut self.status.card_slot {
            active_iccid.clear();
            for p in profiles {
                p.enabled = false;
            }
        }
        Ok(())
    }

    fn home_return_deadline(&self, idle_since: Instant) -> Option<Instant> {
        (matches!(self.status.card_slot, CardSlot::Euicc { .. })
            && self.status.card_slot.owns_iccid(&self.home_iccid)
            && self.status.card_slot.active_iccid() != self.home_iccid
            && self.shared.gate.available_permits() > 0
            && self.shared.calls_active.load(Ordering::Relaxed) == 0)
            .then(|| (idle_since + IDLE_BEFORE_HOME).max(self.home_retry_at))
    }

    fn return_home(&mut self) {
        let home = self.home_iccid.clone();
        match self.ensure_profile(&home) {
            Ok(()) => {}
            Err(e) if euicc::is_busy(&e) => {
                // The profile the card was lent to has only just been started: asking costs
                // nothing, so it is asked again soon, and said once.
                log::debug!("eUICC: no return to home profile {home} yet: {e}");
                self.home_retry_at = Instant::now() + HOME_RETRY_BUSY;
            }
            Err(e) => {
                log::warn!("eUICC: could not return to home profile {home}: {e}");
                self.home_retry_at = Instant::now() + Duration::from_secs(30);
            }
        }
    }

    /// How far the modem is with registering on LTE, with the card as it is.
    fn attach(&mut self) -> Result<Attach, String> {
        let bb = self.baseband()?;
        match bb.radio().map_err(|_| "Modem unresponsive")? {
            Radio::On => {}
            Radio::Flight => {
                self.set_cellular_reg(None);
                self.publish();
                return Err("Flight mode enabled".into());
            }
            Radio::Off => {
                self.set_cellular_reg(None);
                self.publish();
                return Err("Modem radio is off".into());
            }
        }
        let res = match bb.service().map_err(|_| "Modem unresponsive")? {
            Service::Registered(cell) => Ok(Attach::Registered(cell)),
            Service::Searching => Ok(Attach::Searching),
            Service::Denied => Err("LTE registration denied".into()),
        };
        match &res {
            Ok(Attach::Registered(cell)) => self.set_cellular_reg(Some(cell)),
            _ => self.set_cellular_reg(None),
        }
        self.publish();
        res
    }

    fn bearer_up(&mut self, apn: &str, iface: &str) -> Result<Bearer, String> {
        let (ifname, addrs) = self.baseband()?.context_up(IMS_CID, apn, iface)?;
        self.bearers += 1;
        self.status.bearer = self.bearers;
        self.publish();
        Ok(Bearer {
            id: self.bearers,
            ifname,
            local4: addrs.local4,
            local6: addrs.local6,
            pcscf: addrs.pcscf,
        })
    }

    fn bearer_down(&mut self, id: Option<u32>) {
        if id.is_some_and(|id| id != self.status.bearer) {
            // That bearer went with a profile switch; the context now is not this line's.
            return;
        }
        if let Ok(bb) = self.baseband() {
            bb.context_down(IMS_CID);
        }
        self.status.bearer = 0;
        self.publish();
    }

    fn send_sms(&mut self, iccid: &str, tpdu: &[u8]) -> Result<u8, String> {
        if !iccid.is_empty() && self.status.card_slot.active_iccid() != iccid {
            return Err("SIM is on another profile".into());
        }
        self.baseband()?.sms_send(tpdu)
    }

    /// Look at what changes without our doing: the radio switch (someone else may flip it), the
    /// IMS bearer while a line is on it, and the modem's message store while a line reads it.
    fn watch(&mut self) {
        let now = Instant::now();
        let collecting = self.sms_inbox.as_ref().is_some_and(|(_, tx)| !tx.is_closed());
        if !collecting {
            self.sms_inbox = None;
        }
        // A device that is not open is opened by the next request, not for this.
        let Some(bb) = self.modem.as_mut().and_then(Modem::baseband) else {
            self.watch_at = now + WATCH_EVERY;
            return;
        };
        if now >= self.radio_at {
            self.radio_at = now + WATCH_EVERY;
            if let Ok(radio) = bb.radio() {
                let off = radio != Radio::On;
                if self.flight_asked {
                    if !off {
                        // The modem's own stack switched it back on (it does after reading a new card).
                        let _ = bb.set_radio(false);
                    }
                } else if off == self.status.flight_mode {
                    self.radio_seen = None;
                } else if self.radio_seen.replace(off) == Some(off) {
                    // The same at two looks in a row: someone did switch it.
                    log::info!("modem radio is {}", if off { "off (flight mode)" } else { "on again" });
                    self.status.flight_mode = off;
                    if off {
                        self.status.cellular_registered = false;
                        self.status.cellular_roaming = false;
                    }
                    self.radio_seen = None;
                } else {
                    self.radio_at = now + SOON;
                }
                if self.status.bearer != 0 && bb.context_active(IMS_CID) == Some(false) {
                    self.status.bearer = 0;
                }
            }
        }
        if let Some((iccid, tx)) = &self.sms_inbox {
            let active = self.status.card_slot.active_iccid();
            if !self.status.flight_mode && (iccid.is_empty() || *iccid == active) {
                match bb.sms_unread() {
                    Ok(list) => {
                        for sms in list {
                            if tx.send(sms.tpdu).is_ok() {
                                bb.sms_delete(sms.index);
                            }
                        }
                    }
                    Err(e) => log::debug!("modem message store: {e}"),
                }
            }
        }
        self.watch_at = if collecting { self.radio_at.min(now + SOON) } else { self.radio_at };
        self.publish();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::modem::at::tests::Scripted;

    const OK: &str = "\r\nOK\r\n";
    const RADIO_ON: &str = "\r\n+CFUN: 1\r\n\r\nOK\r\n";
    const RADIO_OFF: &str = "\r\n+CFUN: 4\r\n\r\nOK\r\n";

    /// A worker on a modem that answers from `script`, and the list of what it is sent.
    fn worker(script: &[(&'static str, &'static str)], flight: bool) -> (Worker, Arc<Mutex<Vec<String>>>) {
        let (port, sent) = Scripted::port(script);
        let mut port = Some(port);
        let shared = Arc::new(SimShared {
            calls_active: AtomicUsize::new(0),
            status: watch::channel(SimStatus::default()).0,
            gate: Arc::new(Semaphore::new(1)),
        });
        let opener: ModemOpener = Box::new(move || port.take().map(Modem::with_port));
        let mut worker = Worker::new(opener, String::new(), flight, shared);
        worker.modem().unwrap();
        (worker, sent)
    }

    /// The look that is made when the radio switch is due.
    fn look(w: &mut Worker) {
        w.radio_at = Instant::now();
        w.watch();
    }

    fn radio_commands(sent: &Mutex<Vec<String>>) -> Vec<String> {
        let sent = sent.lock().unwrap();
        sent.iter().filter(|cmd| cmd.starts_with("AT+CFUN=")).cloned().collect()
    }

    #[test]
    fn a_radio_level_the_modem_passes_through_is_not_taken_for_flight_mode() {
        // Off at one look, on at the next: firmware re-reading a card. Nothing changes.
        let (mut w, sent) = worker(&[("AT+CFUN?", RADIO_OFF), ("AT+CFUN?", RADIO_ON)], false);
        w.probe_radio();
        assert_eq!((w.status.flight_mode, w.radio_seen), (false, Some(true)));
        look(&mut w);
        assert_eq!((w.status.flight_mode, w.radio_seen), (false, None));

        // Off at two looks in a row: someone switched it off. And on again the same way.
        let script = [
            ("AT+CFUN?", RADIO_ON),
            ("AT+CFUN?", RADIO_OFF),
            ("AT+CFUN?", RADIO_OFF),
            ("AT+CFUN?", RADIO_ON),
            ("AT+CFUN?", RADIO_ON),
        ];
        let (mut w, sent2) = worker(&script, false);
        w.probe_radio();
        let seen: Vec<bool> = (0..4).map(|_| (look(&mut w), w.status.flight_mode).1).collect();
        assert_eq!(seen, [false, true, true, false]);
        assert!(w.shared.status.borrow().ready && !w.shared.status.borrow().flight_mode);
        // Watching never switches anything.
        assert!(radio_commands(&sent).is_empty() && radio_commands(&sent2).is_empty());
    }

    #[test]
    fn flight_mode_asked_for_is_kept_whatever_the_modem_does() {
        // Chosen in an earlier run; the modem has been restarted since and has its radio on.
        let script = [("AT+CFUN?", RADIO_ON), ("AT+CFUN?", RADIO_ON), ("AT+CFUN?", RADIO_OFF), ("AT+CFUN=", OK)];
        let (mut w, sent) = worker(&script, true);
        w.probe_radio();
        assert!(w.status.flight_mode);
        assert_eq!(radio_commands(&sent), ["AT+CFUN=4"]);
        // Its own stack switches the radio back on: off again at the next look, and then quiet.
        look(&mut w);
        look(&mut w);
        assert_eq!(radio_commands(&sent), ["AT+CFUN=4", "AT+CFUN=4"]);
        assert!(w.status.flight_mode);

        w.set_flight_mode(false).unwrap();
        assert!(!w.status.flight_mode && !w.flight_asked);
        assert_eq!(radio_commands(&sent).last().unwrap(), "AT+CFUN=1");
    }

    /// An eUICC that takes `EnableProfile`, in a modem that reads the card with `+CRSM`.
    const SWITCH: &[(&str, &str)] = &[
        ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,98831500000000000072\r\n\r\nOK\r\n"),
        ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,98831500000000000091\r\n\r\nOK\r\n"),
        ("AT+CSIM=10,\"0070000001\"", "\r\n+CSIM: 6,\"019000\"\r\n\r\nOK\r\n"),
        ("AT+CSIM=", "\r\n+CSIM: 4,\"9000\"\r\n\r\nOK\r\n"),
        ("AT+CIMI", "\r\n219100000000001\r\n\r\nOK\r\n"),
        ("AT+CFUN=", OK),
        // Whenever it is asked, this modem says its radio is off.
        ("AT+CFUN?", RADIO_OFF),
    ];

    /// The same eUICC while it will not change profiles: `EnableProfile` is answered `catBusy`.
    const BUSY: &[(&str, &str)] = &[
        ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,98831500000000000072\r\n\r\nOK\r\n"),
        ("AT+CSIM=10,\"0070000001\"", "\r\n+CSIM: 6,\"019000\"\r\n\r\nOK\r\n"),
        ("AT+CSIM=", "\r\n+CSIM: 4,\"9000\"\r\n\r\nOK\r\n"),
        ("AT+CSIM=50,\"81E2", "\r\n+CSIM: 16,\"BF31038001059000\"\r\n\r\nOK\r\n"),
        ("AT+CIMI", "\r\n219100000000001\r\n\r\nOK\r\n"),
    ];

    #[test]
    fn a_card_that_is_busy_is_left_as_it_is_and_asked_again_soon() {
        let (mut w, sent) = worker(BUSY, false);
        w.status.bearer = 2;
        let refused = w.ensure_profile("89385100000000000019").unwrap_err();
        assert!(euicc::is_busy(&refused) && card_busy(&refused), "{refused}");
        // Nothing was done to the modem, and nothing is taken to have happened to it: no card
        // restart (which this script would not even answer), the bearer still counts as up,
        // the card is not said to be changing profiles, and the modem stays open.
        assert_eq!(radio_commands(&sent), [] as [&str; 0]);
        assert_eq!(w.status.bearer, 2);
        assert_eq!(w.shared.status.borrow().switching_to, "");
        assert!(w.modem.is_some());

        // A call that is up is the other "not now": the card is not even asked.
        w.shared.calls_active.store(1, Ordering::Relaxed);
        let asked = sent.lock().unwrap().len();
        let deferred = w.ensure_profile("89385100000000000019").unwrap_err();
        assert!(card_busy(&deferred) && !euicc::is_busy(&deferred), "{deferred}");
        assert_eq!(sent.lock().unwrap().len(), asked + 1, "only the present profile was read");
        w.shared.calls_active.store(0, Ordering::Relaxed);
        // Permanent switch failures are not classified as transient toolkit busy errors.
        assert!(!card_busy("eUICC switch failed (profile did not become ready)"));

        // Asked for by the return to the home profile, the card is asked again in seconds.
        w.home_iccid = "89385100000000000019".into();
        let asked = Instant::now();
        w.return_home();
        let again = w.home_retry_at.duration_since(asked);
        assert!(again >= HOME_RETRY_BUSY && again < HOME_RETRY_BUSY + Duration::from_secs(1), "{again:?}");
    }

    #[test]
    fn home_return_waits_for_both_idle_and_retry_and_skips_live_calls() {
        let (mut worker, _) = worker(&[], false);
        worker.home_iccid = "home".into();
        worker.status.card_slot = CardSlot::Euicc {
            eid: String::new(),
            active_iccid: "guest".into(),
            profiles: vec![telrio_proto::EsimProfileInfo {
                iccid: "home".into(),
                name: String::new(),
                nickname: String::new(),
                default_name: String::new(),
                provider: String::new(),
                number: String::new(),
                enabled: false,
            }],
        };
        let idle = Instant::now();
        assert_eq!(worker.home_return_deadline(idle), Some(idle + IDLE_BEFORE_HOME));
        worker.home_retry_at = idle + Duration::from_secs(30);
        assert_eq!(worker.home_return_deadline(idle), Some(worker.home_retry_at));
        worker.shared.calls_active.store(1, Ordering::Relaxed);
        assert_eq!(worker.home_return_deadline(idle), None);
    }

    #[test]
    fn after_a_profile_switch_the_radio_returns_to_what_the_user_chose() {
        let (mut w, sent) = worker(SWITCH, false);
        w.ensure_profile("89385100000000000019").unwrap();
        assert_eq!(w.status.card_slot.active_iccid(), "89385100000000000019");
        // On again: nobody asked for flight mode, whatever the modem said in passing.
        assert_eq!(radio_commands(&sent), ["AT+CFUN=0", "AT+CFUN=1"]);
        // Already there: nothing is sent to the card again.
        let before = sent.lock().unwrap().len();
        w.ensure_profile("89385100000000000019").unwrap();
        assert_eq!(sent.lock().unwrap().len(), before + 1);

        let (mut w, sent) = worker(SWITCH, true);
        w.ensure_profile("89385100000000000019").unwrap();
        assert_eq!(radio_commands(&sent), ["AT+CFUN=0", "AT+CFUN=4", "AT+CFUN=4"]);
    }

    #[test]
    fn a_card_that_is_changing_profiles_says_which_one_until_it_has() {
        // The switch itself leaves the profile named in what is published ...
        let (mut w, _) = worker(SWITCH, false);
        w.switch_profile("89385100000000000019").unwrap();
        assert_eq!(w.shared.status.borrow().switching_to, "89385100000000000019");
        // ... and whoever asked for it takes the name out once the profile is there.
        let (mut w, _) = worker(SWITCH, false);
        w.ensure_profile("89385100000000000019").unwrap();
        let published = w.shared.status.borrow().clone();
        assert_eq!((published.switching_to.as_str(), published.card_slot.active_iccid()), ("", "89385100000000000019"));
    }

    #[test]
    fn the_bearer_and_the_message_store_are_watched_for_their_line() {
        let script = [
            ("AT+CFUN?", RADIO_ON),
            ("AT+CGACT?", "\r\n+CGACT: 1,1\r\n+CGACT: 2,1\r\n\r\nOK\r\n"),
            ("AT+CGACT?", "\r\n+CGACT: 1,1\r\n+CGACT: 2,0\r\n\r\nOK\r\n"),
            ("AT+CGCONTRDP=2", "\r\n+CGCONTRDP: 2,5,\"ims\",\"10.0.0.2.255.0.0.0\",,,,\"10.0.0.9\"\r\n\r\nOK\r\n"),
            ("AT+CMGF=0", OK),
            ("AT+CMGL=0", "\r\n+CMGL: 3,0,\"\",24\r\n0791448720003023240B914477581006F500006221804163714005C8329BFD06\r\n\r\nOK\r\n"),
            ("AT+CMGL=0", OK),
            ("AT+CMGD=3", OK),
        ];
        let (mut w, sent) = worker(&script, false);
        let bearer = w.bearer_up("ims", "wan9").unwrap();
        assert_eq!((bearer.id, w.status.bearer, bearer.ifname.as_str()), (1, 1, "wan9"));
        assert_eq!(bearer.pcscf, ["10.0.0.9".parse::<IpAddr>().unwrap()]);
        // Somebody else's bearer id does not take this one down.
        w.bearer_down(Some(7));
        assert_eq!(w.status.bearer, 1);

        let (tx, mut inbox) = unbounded_channel();
        w.sms_inbox = Some((String::new(), tx));
        // The context went away under the line; a message came in.
        look(&mut w);
        assert_eq!(w.status.bearer, 0);
        assert_eq!(inbox.try_recv().unwrap().len(), 24);
        assert!(sent.lock().unwrap().iter().any(|cmd| cmd == "AT+CMGD=3"));
        // Between looks at the radio only the store is read, and that soon again.
        let before = sent.lock().unwrap().len();
        w.watch();
        assert!(inbox.try_recv().is_err());
        assert_eq!(sent.lock().unwrap()[before..], ["AT+CMGL=0"]);
        assert!(w.watch_at <= Instant::now() + SOON);
        // The line stopped listening: the store is left alone from then on.
        drop(inbox);
        let before = sent.lock().unwrap().len();
        look(&mut w);
        assert!(w.sms_inbox.is_none());
        assert_eq!(sent.lock().unwrap()[before..], ["AT+CFUN?"]);
        assert!(w.watch_at > Instant::now() + SOON);
    }

    #[tokio::test]
    async fn without_a_device_requests_fail_and_say_so() {
        let sim = Sim::spawn(Box::new(|| None), String::new(), false).await;
        assert!(!sim.status().borrow().ready);
        let err = sim.identity("").await.unwrap_err();
        assert!(err.contains("No compatible modem"), "{err}");
        assert!(sim.attach("").await.is_err());
        assert!(sim.volte_ready("").await.is_err());
        sim.bearer_down(None).await;
        assert_eq!(sim.status().borrow().bearer, 0);
        // A line may hold the card for its bring-up; the next one waits for it, and can tell
        // that it will have to.
        let lease = sim.lease().await;
        assert!(sim.try_lease().is_none());
        assert!(tokio::time::timeout(Duration::from_millis(50), sim.lease()).await.is_err());
        drop(lease);
        let _next = sim.try_lease().expect("the card is free again");
    }

    #[tokio::test]
    async fn a_look_for_volte_asks_the_network_for_nothing() {
        // A modem that is registered on LTE at the first look, and looking for its network
        // at the second.
        let script = [
            ("AT+CPIN?", "\r\n+CME ERROR: 10\r\n"),
            ("AT+CFUN?", RADIO_ON),
            ("AT+CEREG?", "\r\n+CEREG: 2,1,\"1A2B\",\"01C3D4E5\",7\r\n\r\nOK\r\n"),
            ("AT+CEREG?", "\r\n+CEREG: 0,2\r\n\r\nOK\r\n"),
            ("AT+COPS?", "\r\n+COPS: 0,2,\"23415\",7\r\n\r\nOK\r\n"),
        ];
        let (port, sent) = Scripted::port(&script);
        let mut port = Some(port);
        let opener: ModemOpener = Box::new(move || port.take().map(Modem::with_port));
        let sim = Sim::start_worker(opener, String::new(), false).0;

        assert_eq!(sim.volte_ready("").await, Ok(()));
        assert_eq!(sim.volte_ready("").await, Err(NO_LTE.to_string()));
        // The line this is for sits in its tunnel still, and a bearer asked for now does not
        // outlive that tunnel: the look defines no context and activates none.
        let sent = sent.lock().unwrap();
        assert!(!sent.iter().any(|cmd| cmd.starts_with("AT+CGDCONT") || cmd.starts_with("AT+CGACT")), "{sent:?}");
        assert_eq!(sim.status().borrow().bearer, 0);
    }

    #[test]
    fn card_slot_lifecycle_tracks_delayed_boot_hot_unplug_and_card_swap_with_zero_steady_state_isdr_spam() {
        let script = [
            // 1. Cold boot t=0: slot not ready yet (+CME ERROR: 10), then SIM BUSY (+CME ERROR: 14)
            ("AT+CPIN?", "\r\n+CME ERROR: 10\r\n"),
            ("AT+CPIN?", "\r\n+CME ERROR: 14\r\n"),
            // 2. Card A comes online: Physical SIM (ISD-R SELECT returns SW=6A82 -> definitive non-eUICC!)
            ("AT+CPIN?", "\r\n+CPIN: READY\r\n\r\nOK\r\n"),
            ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,98831500000000000072\r\n\r\nOK\r\n"),
            ("AT+CSIM=10,\"0070000001\"", "\r\n+CSIM: 6,\"019000\"\r\n\r\nOK\r\n"),
            ("AT+CSIM=42,\"01A4040010A0000005591010FFFFFFFF8900000100\"", "\r\n+CSIM: 4,\"6A82\"\r\n\r\nOK\r\n"),
            ("AT+CSIM=10,\"0070800100\"", "\r\n+CSIM: 4,\"9000\"\r\n\r\nOK\r\n"),
            ("AT+CCHO=", "\r\n+CME ERROR: 3\r\n"),
            ("AT+CEREG?", "\r\n+CEREG: 0,1\r\n\r\nOK\r\n"),
            ("AT+COPS?", "\r\n+COPS: 0,2,\"23410\",7\r\n\r\nOK\r\n"),
            // 3. Steady-state check with same Card A: NO ISD-R APDU (`AT+CSIM` / `AT+CCHO`) is sent!
            ("AT+CPIN?", "\r\n+CPIN: READY\r\n\r\nOK\r\n"),
            ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,98831500000000000072\r\n\r\nOK\r\n"),
            ("AT+CEREG?", "\r\n+CEREG: 0,1\r\n\r\nOK\r\n"),
            ("AT+COPS?", "\r\n+COPS: 0,2,\"23410\",7\r\n\r\nOK\r\n"),
            // 4. Live hot-unplug: card pulled out!
            ("AT+CPIN?", "\r\n+CME ERROR: 10\r\n"),
            // 5. Live hot-insert Card B (different ICCID `...91`)!
            ("AT+CPIN?", "\r\n+CPIN: READY\r\n\r\nOK\r\n"),
            ("AT+CRSM=176,12258,0,0,10", "\r\n+CRSM: 144,0,98831500000000000091\r\n\r\nOK\r\n"),
            ("AT+CSIM=10,\"0070000001\"", "\r\n+CSIM: 6,\"019000\"\r\n\r\nOK\r\n"),
            ("AT+CSIM=42,\"01A4040010A0000005591010FFFFFFFF8900000100\"", "\r\n+CSIM: 4,\"6A82\"\r\n\r\nOK\r\n"),
            ("AT+CSIM=10,\"0070800100\"", "\r\n+CSIM: 4,\"9000\"\r\n\r\nOK\r\n"),
            ("AT+CCHO=", "\r\n+CME ERROR: 3\r\n"),
            ("AT+CEREG?", "\r\n+CEREG: 0,2\r\n\r\nOK\r\n"),
        ];

        let (mut w, sent) = worker(&script, false);

        // Step 1: Absent -> Empty, then Busy -> Probing
        w.advance_slot_lifecycle();
        assert_eq!(w.status.card_slot, CardSlot::Empty);
        assert_eq!(w.status.card_epoch, 0);

        w.advance_slot_lifecycle();
        assert_eq!(w.status.card_slot, CardSlot::Probing);

        // Step 2: Card A arrives -> 1-shot Physical classification on 6A82!
        w.advance_slot_lifecycle();
        assert_eq!(
            w.status.card_slot,
            CardSlot::Physical {
                iccid: "89385100000000000027".into()
            }
        );
        let epoch_a = w.status.card_epoch;
        assert!(epoch_a >= 1);
        assert!(w.status.cellular_registered);

        // Step 3: Steady-state tick sends ZERO ISD-R channel commands (`+CSIM` / `+CCHO`)
        let before_steady = sent.lock().unwrap().len();
        w.advance_slot_lifecycle();
        let steady_cmds = sent.lock().unwrap()[before_steady..].to_vec();
        assert!(
            !steady_cmds
                .iter()
                .any(|c| c.starts_with("AT+CSIM") || c.starts_with("AT+CCHO")),
            "steady-state check sent redundant ISD-R APDUs: {steady_cmds:?}"
        );
        assert_eq!(w.status.card_epoch, epoch_a);

        // Step 4: Live hot-unplug transitions immediately to Empty, bumps epoch, clears cellular_registered
        w.identities.insert("89385100000000000027".into(), SimIdentity::default());
        w.advance_slot_lifecycle();
        assert_eq!(w.status.card_slot, CardSlot::Empty);
        assert!(w.status.card_epoch > epoch_a);
        assert!(w.identities.is_empty());
        assert!(!w.status.cellular_registered);
        let epoch_removed = w.status.card_epoch;

        // Step 5: Live hot-insert Card B transitions cleanly to Card B and bumps epoch again
        w.advance_slot_lifecycle();
        assert_eq!(
            w.status.card_slot,
            CardSlot::Physical {
                iccid: "89385100000000000019".into()
            }
        );
        assert!(w.status.card_epoch > epoch_removed);
    }
}
