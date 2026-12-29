//! The IMS engine: one SIM, a set of independent lines, and their settings.
//!
//! The rest of the node talks to it through typed requests and a watched snapshot; there is
//! no socket, file or polling between them. The engine task itself only routes: all protocol
//! work happens in the line tasks, all card access on the SIM thread. The texts and calls
//! that pass through are handed on as they happen; keeping them is the node's business.
//!
//! An answer to a request comes back through the engine task, which brings the snapshot up
//! to date before it lets the answer go: whoever is told that a dial made a call finds that
//! call in the snapshot.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use telrio_proto::{
    ActivationCode, ActiveCallInfo, BatteryTelemetry, CallDirection,
    CardSlot, DeviceCallRecord, DeviceSmsRecord, EsimInstallProgress, EsimOp, EsimPreview,
    LineAccess, LineAccessMode, LineStage, LineVoice, SimLineStatus, VoicePacket,
};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::{JoinHandle, JoinSet};

use crate::ims::netstack::DEFAULT_MTU;
use crate::ims::line::{
    run_line, AccessPlan, LineCfg, LineCmd, LineEnv, LineEvent, LineStatus, MediaSink, Policy, Reply, Spoken,
};
use crate::ims::sim::{EsimOutcome, ModemOpener, Sim, SimStatus};
use crate::ims::store::Persisted;
use crate::modem::es9p::Es9pNet;
use crate::modem::Modem;

pub const MAX_LINES: usize = 4;

#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// `auto`, `pcsc[:reader]`, `serial:/dev/ttyUSB2[@baud]`, `at-unix[-framed]:/path`, `cmd:/path`,
    /// or `none` when running without local SIM hardware.
    pub modem_spec: String,
    /// File that the programs sharing the modem's AT port take turns by (empty: none do).
    pub modem_lock: String,
    pub epdg_override: String,
    pub apn: String,
    pub wan_iface: String,
    pub volte_iface: String,
    /// eUICC profiles to keep registered. Empty: one line following whatever SIM is present.
    pub iccids: Vec<String>,
    pub home_iccid: String,
    pub home_volte: bool,
    pub legacy_ike: bool,
    /// Largest IP packet exchanged with the IMS network (see `netstack::DEFAULT_MTU`). Lower it
    /// when the path to the ePDG cannot carry about 90 bytes more than this in one datagram.
    pub mtu: usize,
    /// Directory storing runtime settings and local history cache.
    pub state_dir: PathBuf,
    /// Optional outbound SOCKS5 proxy reused for GSMA `ES9+` SM-DP+ HTTPS requests.
    pub socks5_addr: Option<(String, u16)>,
    /// Test-only escape hatch allowing loopback/private SM-DP+ addresses.
    pub allow_private_es9p: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        let uid = unsafe { libc::geteuid() };
        Self {
            modem_spec: "auto".into(),
            modem_lock: "/tmp/telrio_modem.lock".into(),
            epdg_override: String::new(),
            apn: "ims".into(),
            wan_iface: String::new(),
            volte_iface: String::new(),
            iccids: Vec::new(),
            home_iccid: String::new(),
            home_volte: false,
            legacy_ike: false,
            mtu: DEFAULT_MTU,
            state_dir: if uid == 0 {
                PathBuf::from("/var/lib/telrio")
            } else {
                PathBuf::from(format!("/tmp/telrio-node-{uid}"))
            },
            socks5_addr: None,
            allow_private_es9p: false,
        }
    }
}

impl EngineConfig {
    /// Whether this configuration opens SIM/modem hardware for the built-in engine.
    pub fn enabled(&self) -> bool {
        !matches!(self.modem_spec.trim(), "" | "none")
    }
}

/// Everything the hub is told about the engine, in the hub's own vocabulary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineSnapshot {
    pub lines: Vec<SimLineStatus>,
    pub calls: Vec<ActiveCallInfo>,
    pub card_slot: CardSlot,
    pub hardware_model: String,
    pub home_iccid: String,
    /// VoLTE is the access chosen for the home profile's line.
    pub home_volte: bool,
    /// The radio is off, or was asked to be.
    pub flight_mode: bool,
    pub cellular_service: bool,
    pub cellular_roaming: bool,
    pub has_cellular: bool,
    pub battery: Option<BatteryTelemetry>,
    pub esim_install: Option<EsimInstallProgress>,
}

/// Typed reply payload returned by [`Engine::submit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineOutput {
    Text(String),
    EsimPreview(EsimPreview),
}

pub type EngineReply = oneshot::Sender<Result<EngineOutput, String>>;
type EsimCompletion = (EngineReply, Result<EsimOutcome, String>);

pub enum EngineRequest {
    Dial { slot_selector: String, number: String },
    Answer { call_id: String },
    Hangup { call_id: String },
    Dtmf { call_id: String, digit: char },
    SendSms { slot_selector: String, to: String, text: String },
    Esim(EsimOp),
    SetLineMode { iccid: String, mode: LineAccessMode },
    SetFlightMode { on: bool },
    /// Tear down and re-establish the matching line (all lines when the selector is empty).
    Reconnect { selector: String },
    /// Have the matching lines renew their registration now, on the link they have.
    Refresh { selector: String },
}

/// A text or a call that has just passed through a line, without an id yet: the history that
/// takes it in gives it one.
pub enum EngineRecord {
    Sms(DeviceSmsRecord),
    Call(DeviceCallRecord),
}

enum Cmd {
    Request(EngineRequest, EngineReply),
    Shutdown(oneshot::Sender<()>),
}

pub struct Engine {
    tx: mpsc::Sender<Cmd>,
    snapshot: watch::Receiver<EngineSnapshot>,
    device_id: String,
}

/// Direct in-process driver for `Engine` channels used in full-stack integration tests: it
/// stands where the lines stand, towards the media plane as towards everything else.
pub struct EngineHarness {
    rx: mpsc::Receiver<Cmd>,
    snapshot_tx: watch::Sender<EngineSnapshot>,
    records_tx: mpsc::UnboundedSender<EngineRecord>,
    media: Arc<dyn MediaSink>,
    /// Uplink voice channel carrying packets destined for active IMS lines.
    spoken: (mpsc::Sender<Spoken>, std::sync::Mutex<mpsc::Receiver<Spoken>>),
}

impl EngineHarness {
    pub fn update_snapshot(&self, f: impl FnOnce(&mut EngineSnapshot)) {
        self.snapshot_tx.send_modify(f);
    }

    pub fn set_lines(&self, lines: Vec<SimLineStatus>) {
        self.snapshot_tx.send_modify(|s| {
            if matches!(s.card_slot, CardSlot::NoHardware | CardSlot::Empty) && !lines.is_empty() {
                s.card_slot = CardSlot::Physical {
                    iccid: lines[0].iccid.clone(),
                };
            }
            s.lines = lines;
        });
    }

    pub fn set_calls(&self, calls: Vec<ActiveCallInfo>) {
        self.snapshot_tx.send_modify(|s| s.calls = calls);
    }

    pub fn push_sms(&self, records: impl IntoIterator<Item = DeviceSmsRecord>) {
        for rec in records {
            let _ = self.records_tx.send(EngineRecord::Sms(rec));
        }
    }

    pub fn push_calls(&self, records: impl IntoIterator<Item = DeviceCallRecord>) {
        for rec in records {
            let _ = self.records_tx.send(EngineRecord::Call(rec));
        }
    }

    pub fn open_media(&self, call_id: &str, voice: LineVoice) {
        self.media.call_media_open(call_id, voice, &self.spoken.0);
    }

    /// A packet of a call's voice, as if from the network.
    pub fn downlink(&self, call_id: &str, packet: &VoicePacket) {
        self.media.downlink(call_id, packet);
    }

    /// The next packet whoever has a call said, and the call: what a line would send to the
    /// network. `None`: nothing has been said that was not taken already.
    pub fn spoken(&self) -> Option<(String, VoicePacket)> {
        let mut spoken = self.spoken.1.lock().unwrap_or_else(|e| e.into_inner());
        spoken.try_recv().ok().map(|(call_id, packet)| (call_id.to_string(), packet))
    }

    pub fn close_media(&self, call_id: &str) {
        self.media.call_media_close(call_id);
    }

    pub async fn next_request(&mut self) -> Option<(EngineRequest, Reply)> {
        match self.rx.recv().await {
            Some(Cmd::Request(req, reply)) => {
                let (line_tx, line_rx) = oneshot::channel::<Result<String, String>>();
                tokio::spawn(async move {
                    if let Ok(res) = line_rx.await {
                        let _ = reply.send(res.map(EngineOutput::Text));
                    }
                });
                Some((req, line_tx))
            }
            Some(Cmd::Shutdown(done)) => {
                let _ = done.send(());
                None
            }
            None => None,
        }
    }
}

impl Engine {
    /// Start the engine. The texts and calls of its lines arrive on the returned receiver.
    pub async fn start(
        cfg: EngineConfig,
        media: Arc<dyn MediaSink>,
    ) -> (Self, mpsc::UnboundedReceiver<EngineRecord>) {
        let (spec, lock) = (cfg.modem_spec.clone(), cfg.modem_lock.clone());
        let opener: ModemOpener = Box::new(move || Modem::open(&spec, &lock));
        let state_path = cfg.state_dir.join("engine-state.json");
        let seed = Persisted {
            iccids: cfg.iccids.iter().take(MAX_LINES).cloned().collect(),
            home_iccid: cfg.home_iccid.clone(),
            home_volte: cfg.home_volte,
            ..Default::default()
        };
        // Settings changed at runtime win over the config file, until the config itself changes.
        let mut settings = match Persisted::load(&state_path) {
            Some(p) if p.seed.as_deref() == Some(&seed) => p,
            Some(p) => Persisted {
                device_id: p.device_id,
                numbers: p.numbers,
                flight_mode: p.flight_mode,
                seed: Some(Box::new(seed.clone())),
                ..seed
            },
            None => Persisted {
                seed: Some(Box::new(seed.clone())),
                ..seed
            },
        };

        let sim = Sim::spawn(opener, settings.home_iccid.clone(), settings.flight_mode).await;
        let mut sim_status = sim.status();
        let initial_sim = sim_status.borrow_and_update().clone();
        let mut dirty = false;
        if let Some(hw_id) = initial_sim
            .hardware_id
            .as_ref()
            .filter(|s| crate::modem::is_valid_node_id(s))
        {
            if &settings.device_id != hw_id {
                settings.device_id = hw_id.clone();
                dirty = true;
            }
        } else if !crate::modem::is_valid_node_id(&settings.device_id) {
            settings.device_id = crate::modem::host_or_random_node_id();
            dirty = true;
        }
        if initial_sim.card_slot.has_usable_card() {
            dirty |= settings.reconcile_slot(&initial_sim.card_slot);
        }
        dirty |= settings.reconcile_radio(initial_sim.flight_mode);
        if dirty && !cfg.state_dir.as_os_str().is_empty() {
            settings.save(&state_path);
        }
        let device_id = settings.device_id.clone();
        let (tx, rx) = mpsc::channel(32);
        let (snapshot_tx, snapshot) = watch::channel(EngineSnapshot::default());
        let (records_tx, records_rx) = mpsc::unbounded_channel();
        let (line_events_tx, line_events_rx) = mpsc::unbounded_channel();
        let (answers_tx, answers_rx) = mpsc::unbounded_channel();
        let policy = settings.policy(settings.iccids.len() > 1, &initial_sim);

        let (progress, progress_rx) = watch::channel(None);
        let mut task = EngineTask {
            last_card_epoch: initial_sim.card_epoch,
            last_had_card: initial_sim.card_slot.has_usable_card(),
            sim_status,
            sim,
            cfg,
            settings,
            state_path,
            policy: watch::channel(policy).0,
            lines: Vec::new(),
            line_events_tx,
            changed: Arc::new(Notify::new()),
            media,
            records_tx,
            snapshot_tx,
            answers_tx,
            esim_job: JoinSet::new(),
            progress,
            flushed_notif_epoch: None,
        };
        let targets = if !task.settings.iccids.is_empty() {
            task.settings.iccids.clone()
        } else if !task.settings.disabled_iccid.is_empty()
            || (matches!(initial_sim.card_slot, CardSlot::Euicc { .. })
                && !initial_sim.card_slot.has_enabled_sim())
        {
            Vec::new()
        } else {
            vec![String::new()]
        };
        let turns = start_turns(&targets, &task.settings.home_iccid, task.settings.home_volte);
        for (iccid, turn) in targets.into_iter().zip(turns) {
            task.spawn_line(iccid, Duration::from_millis(500 * turn as u64));
        }
        task.publish();
        tokio::spawn(task.run(rx, line_events_rx, answers_rx, progress_rx));

        (
            Self {
                tx,
                snapshot,
                device_id,
            },
            records_rx,
        )
    }

    pub fn harness(
        device_id: impl Into<String>,
        media: Arc<dyn MediaSink>,
    ) -> (Self, mpsc::UnboundedReceiver<EngineRecord>, EngineHarness) {
        let (tx, rx) = mpsc::channel(32);
        let (snapshot_tx, snapshot) = watch::channel(EngineSnapshot {
            has_cellular: true,
            ..Default::default()
        });
        let (records_tx, records_rx) = mpsc::unbounded_channel();
        (
            Self {
                tx,
                snapshot,
                device_id: device_id.into(),
            },
            records_rx,
            EngineHarness {
                rx,
                snapshot_tx,
                records_tx,
                media,
                spoken: {
                    let (tx, rx) = mpsc::channel(256);
                    (tx, std::sync::Mutex::new(rx))
                },
            },
        )
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn snapshot(&self) -> watch::Receiver<EngineSnapshot> {
        self.snapshot.clone()
    }

    /// Queue a request without waiting. Requests reach the engine in submission order; the
    /// result arrives on the returned channel (`EngineOutput::Text` carries the call id for `Dial`).
    pub fn submit(&self, req: EngineRequest) -> oneshot::Receiver<Result<EngineOutput, String>> {
        let (reply, done) = oneshot::channel();
        if let Err(e) = self.tx.try_send(Cmd::Request(req, reply)) {
            if let Cmd::Request(_, reply) = e.into_inner() {
                let _ = reply.send(Err("ims_engine_busy".into()));
            }
        }
        done
    }

    /// Run a text-outcome request to completion.
    pub async fn request(&self, req: EngineRequest) -> Result<String, String> {
        match self
            .submit(req)
            .await
            .map_err(|_| "ims_engine_unavailable".to_string())??
        {
            EngineOutput::Text(text) => Ok(text),
            EngineOutput::EsimPreview(p) => Ok(p.iccid),
        }
    }

    pub async fn preview_esim(&self, activation_code: ActivationCode) -> Result<EsimPreview, String> {
        match self
            .submit(EngineRequest::Esim(EsimOp::Preview { activation_code }))
            .await
            .map_err(|_| "ims_engine_unavailable".to_string())??
        {
            EngineOutput::EsimPreview(preview) => Ok(preview),
            EngineOutput::Text(other) => Err(other),
        }
    }

    /// De-register every line and close its link (bounded to a few seconds).
    pub async fn shutdown(&self) {
        let (done_tx, done_rx) = oneshot::channel();
        let _ = tokio::time::timeout(Duration::from_secs(5), async move {
            if self.tx.send(Cmd::Shutdown(done_tx)).await.is_ok() {
                let _ = done_rx.await;
            }
        })
        .await;
    }
}

struct LineHandle {
    /// Configured profile, or empty for the line that follows the present SIM.
    target: String,
    tx: mpsc::Sender<LineCmd>,
    status: watch::Receiver<LineStatus>,
    task: JoinHandle<()>,
}

impl LineHandle {
    fn matches(&self, st: &LineStatus, q: &str, index: usize) -> bool {
        (!self.target.is_empty() && self.target == q)
            || (!st.iccid.is_empty() && st.iccid == q)
            || (!st.imsi.is_empty() && st.imsi == q)
            || (!st.number.is_empty() && st.number == q)
            || q.parse::<usize>().ok() == Some(index)
    }

    /// Stop a line that is being retired. If its command queue is full, abort the detached task
    /// so a removed profile cannot keep retrying or reacquire the shared card in the background.
    fn stop(&self, deregister: bool) {
        if self.tx.try_send(LineCmd::Stop { deregister }).is_err() {
            self.task.abort();
        }
    }
}

struct EngineTask {
    cfg: EngineConfig,
    sim: Sim,
    sim_status: watch::Receiver<SimStatus>,
    settings: Persisted,
    state_path: PathBuf,
    policy: watch::Sender<Policy>,
    lines: Vec<LineHandle>,
    line_events_tx: mpsc::UnboundedSender<LineEvent>,
    changed: Arc<Notify>,
    media: Arc<dyn MediaSink>,
    records_tx: mpsc::UnboundedSender<EngineRecord>,
    snapshot_tx: watch::Sender<EngineSnapshot>,
    /// Line and radio replies waiting for the next snapshot.
    answers_tx: mpsc::UnboundedSender<(EngineReply, Result<EngineOutput, String>)>,
    last_card_epoch: u64,
    last_had_card: bool,
    /// Only the engine admits operations and commits their effects before replying.
    esim_job: JoinSet<EsimCompletion>,
    progress: watch::Sender<Option<EsimInstallProgress>>,
    flushed_notif_epoch: Option<u64>,
}

impl Persisted {
    /// Builds the active line-access `Policy` from persisted settings and hardware capabilities.
    fn policy(&self, multi_line: bool, sim: &SimStatus) -> Policy {
        Policy {
            home_iccid: self.home_iccid.clone(),
            home_volte: self.home_volte,
            flight_mode: self.radio_off(sim),
            has_baseband: sim.has_baseband,
            multi_line,
        }
    }

    /// The radio is off, or on its way there: the standing choice says so before the modem
    /// has been told, and the modem says so when someone else switched it.
    fn radio_off(&self, sim: &SimStatus) -> bool {
        self.flight_mode || sim.flight_mode
    }

    /// VoLTE needs the radio: with the radio off, the line that was chosen VoLTE for is chosen
    /// VoWiFi for, and stays so when the radio comes back. What a client shows as chosen is
    /// then what the node holds, with nothing kept behind it. Returns whether that changed
    /// anything.
    fn reconcile_radio(&mut self, modem_says_off: bool) -> bool {
        (self.flight_mode || modem_says_off) && std::mem::take(&mut self.home_volte)
    }

    fn reconcile_slot(&mut self, slot: &CardSlot) -> bool {
        let previous_count = self.iccids.len();
        self.iccids.retain(|id| slot.owns_iccid(id));
        let mut dirty = previous_count != self.iccids.len();
        if !self.home_iccid.is_empty() && !slot.owns_iccid(&self.home_iccid) {
            self.home_iccid = slot.active_iccid().to_string();
            self.home_volte = false;
            dirty = true;
        }
        if !self.disabled_iccid.is_empty() && !slot.owns_iccid(&self.disabled_iccid) {
            self.disabled_iccid.clear();
            dirty = true;
        }
        dirty
    }
}

/// The stage a line is published at. A line knows that it waits for the card, and the card
/// knows what it is doing. While the card changes to the line's profile, that is what the line
/// waits for; and once the card is on it, the line no longer waits for a card that would not
/// change, even before it has said what it does next: it is reading the card.
fn shown_stage(stage: LineStage, target: &str, sim: &SimStatus) -> LineStage {
    let for_the_card = matches!(stage, LineStage::Queued | LineStage::CardBusy | LineStage::Sim);
    if !for_the_card || target.is_empty() {
        stage
    } else if sim.switching_to == target {
        LineStage::Switching
    } else if stage == LineStage::CardBusy && sim.card_slot.active_iccid() == target {
        LineStage::Sim
    } else {
        stage
    }
}

/// The access a line is published as chosen for. For the line of a profile that is what its
/// plan goes for first: the same rule the line itself moves by, so that what is shown as
/// chosen is what the line is on or is making for. Nothing was chosen for the line that
/// follows the present SIM: it chose the access it is on, for as long as it may be on it.
fn chosen_access(plan: &AccessPlan, target: &str, on: LineAccess) -> LineAccess {
    let volte = if target.is_empty() {
        on == LineAccess::Volte && plan.volte_ok
    } else {
        plan.volte_first
    };
    if volte {
        LineAccess::Volte
    } else {
        LineAccess::Vowifi
    }
}

fn valid_iccid(slot: &CardSlot, iccid: &str) -> bool {
    (18..=22).contains(&iccid.len())
        && iccid.bytes().all(|byte| byte.is_ascii_hexdigit())
        && (!slot.has_usable_card() || slot.owns_iccid(iccid))
}

/// Computes the initial SIM-access turn order across lines at startup.
///
/// If the home profile uses VoWiFi, it runs first while already active on the card (its SWu
/// tunnel persists after switching away). If the home profile uses VoLTE, it runs last so
/// intermediate profile switches do not detach its cellular bearer afterward.
fn start_turns(targets: &[String], home: &str, home_volte: bool) -> Vec<usize> {
    let has_home = !home.is_empty() && targets.iter().any(|iccid| iccid == home);
    let mut others = usize::from(has_home && !home_volte)..;
    let turn = |iccid: &String| match has_home && iccid == home {
        true if home_volte => targets.len() - 1,
        true => 0,
        false => others.next().unwrap_or_default(),
    };
    targets.iter().map(turn).collect()
}

impl EngineTask {
    fn spawn_line(&mut self, iccid: String, start_delay: Duration) {
        let (tx, rx) = mpsc::channel(16);
        let (status_tx, status) = watch::channel(LineStatus::default());
        let cfg = LineCfg {
            iccid: iccid.clone(),
            epdg_override: self.cfg.epdg_override.clone(),
            apn: self.cfg.apn.clone(),
            wan_iface: self.cfg.wan_iface.clone(),
            volte_iface: self.cfg.volte_iface.clone(),
            legacy_ike: self.cfg.legacy_ike,
            mtu: self.cfg.mtu,
            start_delay,
        };
        let env = LineEnv {
            sim: self.sim.clone(),
            policy: self.policy.subscribe(),
            media: Arc::clone(&self.media),
            events: self.line_events_tx.clone(),
            changed: Arc::clone(&self.changed),
        };
        let task = tokio::spawn(run_line(cfg, env, rx, status_tx));
        self.lines.push(LineHandle {
            target: iccid,
            tx,
            status,
            task,
        });
    }

    async fn run(
        mut self,
        mut cmds: mpsc::Receiver<Cmd>,
        mut line_events: mpsc::UnboundedReceiver<LineEvent>,
        mut answers: mpsc::UnboundedReceiver<(EngineReply, Result<EngineOutput, String>)>,
        mut progress: watch::Receiver<Option<EsimInstallProgress>>,
    ) {
        self.publish();
        loop {
            tokio::select! {
                Some(job) = self.esim_job.join_next() => {
                    self.finish_esim(job);
                    continue;
                }
                _ = progress.changed() => {}
                Some((reply, outcome)) = answers.recv() => {
                    self.answer(reply, outcome);
                    continue;
                }
                cmd = cmds.recv() => match cmd {
                    Some(Cmd::Request(req, reply)) => self.on_request(req, reply),
                    request => {
                        if let Some(job) = self.esim_job.join_next().await {
                            self.finish_esim(job);
                        }
                        self.stop_all().await;
                        // Ending a live call emits its history record. Forward those final
                        // events before dropping the history sender and acknowledging stop.
                        while let Ok(event) = line_events.try_recv() {
                            self.on_line_event(event);
                        }
                        if let Some(Cmd::Shutdown(done)) = request {
                            let _ = done.send(());
                        }
                        return;
                    }
                },
                Some(ev) = line_events.recv() => self.on_line_event(ev),
                _ = self.changed.notified() => {}
                changed = self.sim_status.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if self.esim_job.is_empty() {
                        self.on_sim_status_changed();
                    }
                }
            }
            self.publish();
        }
    }

    async fn stop_all(&mut self) {
        for line in &self.lines {
            line.stop(true);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        for line in &mut self.lines {
            if tokio::time::timeout_at(deadline, &mut line.task).await.is_err() {
                line.task.abort();
                let _ = (&mut line.task).await;
            }
        }
        self.sim.shutdown().await;
    }

    fn save_settings(&mut self) {
        self.settings.iccids = self
            .lines
            .iter()
            .map(|l| l.target.clone())
            .filter(|t| !t.is_empty())
            .collect();
        self.settings.save(&self.state_path);
        self.sync_policy();
    }

    /// Tell the lines what they follow now, if that is not what they were told last.
    fn sync_policy(&mut self) {
        let policy = self.settings.policy(self.lines.len() > 1, &self.sim_status.borrow());
        self.policy.send_if_modified(|told| {
            let news = *told != policy;
            if news {
                *told = policy;
            }
            news
        });
    }

    /// React immediately to what the SIM thread reports: the radio switched by someone else,
    /// and SIM slot hot-plug removal, insertion, or physical card replacement.
    fn on_sim_status_changed(&mut self) {
        let sim = self.sim_status.borrow_and_update().clone();
        if self.settings.reconcile_radio(sim.flight_mode) {
            self.save_settings();
        } else {
            self.sync_policy();
        }

        let had_card = std::mem::replace(&mut self.last_had_card, sim.card_slot.has_usable_card());
        let prev_epoch = std::mem::replace(&mut self.last_card_epoch, sim.card_epoch);
        let epoch_changed = sim.card_epoch != prev_epoch;

        if !sim.card_slot.has_usable_card() {
            // Physical card was removed or faulted: tear down any running/registered IMS sessions immediately.
            if had_card || epoch_changed {
                for l in &self.lines {
                    let _ = l.tx.try_send(LineCmd::Reconnect);
                }
            }
            return;
        }

        let mut settings_dirty = self.settings.reconcile_slot(&sim.card_slot);
        let mut idx = 0;
        while idx < self.lines.len() {
            let stale = if self.lines[idx].target.is_empty() {
                !sim.card_slot.has_enabled_sim()
            } else {
                !sim.card_slot.owns_iccid(&self.lines[idx].target)
            };
            if stale {
                let gone = self.lines.remove(idx);
                gone.stop(false);
                settings_dirty = true;
            } else {
                idx += 1;
            }
        }
        if self.lines.is_empty()
            && self.settings.disabled_iccid.is_empty()
            && sim.card_slot.has_enabled_sim()
        {
            self.spawn_line(String::new(), Duration::ZERO);
            settings_dirty = true;
        }
        if settings_dirty {
            self.save_settings();
        }

        if (!had_card || epoch_changed) && !self.lines.is_empty() {
            // Card just arrived or swapped: wake sleeping backoff lines right away instead of waiting 300s!
            for l in &self.lines {
                let _ = l.tx.try_send(LineCmd::Reconnect);
            }
        }
    }

    /// Resolve `(number, profile_name, provider)` for `iccid` without mixing display formatting
    /// into structured fields (`label` holds strictly the card/profile name or `""`, `carrier`
    /// holds strictly the operator SPN or `""`).
    fn card_facts(
        &self,
        iccid: &str,
        live_number: &str,
        sim: &SimStatus,
    ) -> (String, String, String) {
        let profile = sim
            .card_slot
            .profiles()
            .iter()
            .find(|p| !iccid.is_empty() && p.iccid == iccid);
        let number = [
            Some(live_number.trim()),
            self.settings.numbers.get(iccid).map(|s| s.trim()),
            profile.map(|p| p.number.trim()),
        ]
        .into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
        let name = profile
            .map(|p| telrio_proto::clean_card_name(&p.name, &number))
            .unwrap_or("")
            .to_string();
        let provider = profile
            .map(|p| p.provider.trim().to_string())
            .unwrap_or_default();
        (number, name, provider)
    }

    fn on_line_event(&mut self, ev: LineEvent) {
        match ev {
            LineEvent::Sms(mut rec) => {
                let sim = self.sim_status.borrow();
                let (number, name, _) = self.card_facts(&rec.line_iccid, &rec.line_number, &sim);
                drop(sim);
                rec.line_number = number;
                rec.line_label = name;
                let _ = self.records_tx.send(EngineRecord::Sms(rec));
            }
            LineEvent::Call(mut rec) => {
                let sim = self.sim_status.borrow();
                let (number, name, _) = self.card_facts(&rec.line_iccid, &rec.line_number, &sim);
                drop(sim);
                rec.line_number = number;
                rec.line_label = name;
                let _ = self.records_tx.send(EngineRecord::Call(rec));
            }
            LineEvent::Number { iccid, number } => {
                // A retiring line can have queued a final number before its profile was deleted.
                let known = match &self.sim_status.borrow().card_slot {
                    slot @ CardSlot::Euicc { .. } => slot.owns_iccid(&iccid),
                    _ => !iccid.is_empty(),
                };
                if known && self.settings.numbers.get(&iccid) != Some(&number) {
                    self.settings.numbers.insert(iccid, number);
                    self.settings.save(&self.state_path);
                }
            }
        }
    }

    fn publish(&mut self) {
        self.maybe_flush_euicc_notifications();
        let sim = self.sim_status.borrow();
        let mut card_slot = sim.card_slot.clone();
        if let CardSlot::Euicc { profiles, .. } = &mut card_slot {
            for p in profiles {
                if p.number.is_empty() {
                    if let Some(n) = self.settings.numbers.get(&p.iccid) {
                        p.number.clone_from(n);
                    }
                }
            }
        }

        let radio_off = self.settings.radio_off(&sim);
        let policy = self.policy.borrow().clone();
        let esim_install = self.progress.borrow().clone();
        let mut snap = EngineSnapshot {
            hardware_model: sim.hardware_model.clone(),
            card_slot,
            home_iccid: self.settings.home_iccid.clone(),
            home_volte: self.settings.home_volte,
            flight_mode: radio_off,
            cellular_service: sim.cellular_registered && !radio_off,
            cellular_roaming: sim.cellular_registered && sim.cellular_roaming && !radio_off,
            has_cellular: if sim.ready {
                sim.has_baseband
            } else {
                !self.cfg.modem_spec.to_ascii_lowercase().starts_with("pcsc")
            },
            esim_install,
            ..Default::default()
        };
        let slot_has_card = sim.card_slot.has_usable_card();
        for (i, l) in self.lines.iter().enumerate() {
            let st = l.status.borrow();
            // When the physical tray is empty, faulted, or probing, no SIM line is present in the slot.
            if !slot_has_card {
                continue;
            }
            let iccid = if st.iccid.is_empty() { l.target.clone() } else { st.iccid.clone() };
            if l.target.is_empty() && iccid.is_empty() && st.imsi.is_empty() && !st.registered {
                continue;
            }
            let (number, label, carrier) = self.card_facts(&iccid, &st.number, &sim);
            for c in &st.calls {
                snap.calls.push(ActiveCallInfo {
                    call_id: c.call_id.clone(),
                    slot_index: i as u8,
                    line_iccid: iccid.clone(),
                    line_number: number.clone(),
                    line_label: label.clone(),
                    peer_number: c.peer_number.clone(),
                    direction: if c.outgoing { CallDirection::Outbound } else { CallDirection::Inbound },
                    phase: c.phase,
                    voice: c.voice,
                    started_unix_sec: c.started_unix_sec,
                    claimed_by_client_id: None,
                    claimed_by_name: None,
                });
            }
            let access = if st.volte { LineAccess::Volte } else { LineAccess::Vowifi };
            let mode = chosen_access(&AccessPlan::of(&l.target, &self.cfg.epdg_override, &policy, &sim), &l.target, access);
            snap.lines.push(SimLineStatus {
                slot_index: i as u8,
                iccid,
                imsi: st.imsi.clone(),
                number,
                label,
                carrier,
                registered: st.registered,
                mode,
                access,
                stage: shown_stage(st.stage, &l.target, &sim),
                mode_unavailable: if mode == access { String::new() } else { st.mode_unavailable.clone() },
                last_error: st.last_error.clone(),
            });
        }
        self.snapshot_tx.send_if_modified(|cur| {
            if *cur != snap {
                *cur = snap;
                true
            } else {
                false
            }
        });
    }

    fn registered_line(&self, selector: &str) -> Option<&LineHandle> {
        let q = selector.trim();
        self.lines.iter().enumerate().find_map(|(i, l)| {
            let st = l.status.borrow();
            (st.registered && (q.is_empty() || l.matches(&st, q, i))).then_some(l)
        })
    }

    fn line_with_call(&self, call_id: &str) -> Option<&LineHandle> {
        self.lines
            .iter()
            .find(|l| l.status.borrow().calls.iter().any(|c| c.call_id == call_id))
    }

    fn any_call(&self) -> bool {
        self.lines.iter().any(|l| !l.status.borrow().calls.is_empty())
    }

    /// Ask any line currently holding or bringing up a cellular VoLTE bearer to SIP de-REGISTER
    /// (`Expires: 0`) and deactivate the IMS PDN before RF is turned off or the eUICC resets.
    fn vacate_cellular_lines(&self) -> Vec<oneshot::Receiver<()>> {
        let mut waiters = Vec::new();
        for l in &self.lines {
            let st = l.status.borrow();
            let bringing_up = matches!(st.stage, LineStage::Attach | LineStage::Bearer | LineStage::Register);
            let on_cellular = st.volte && (st.registered || !st.calls.is_empty() || bringing_up);
            drop(st);
            if on_cellular {
                let (ack_tx, ack_rx) = oneshot::channel();
                if l.tx.try_send(LineCmd::VacateCellular { ack: ack_tx }).is_ok() {
                    waiters.push(ack_rx);
                }
            }
        }
        waiters
    }

    async fn await_cellular_vacated(waiters: Vec<oneshot::Receiver<()>>) {
        if waiters.is_empty() {
            return;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2800);
        for rx in waiters {
            let _ = tokio::time::timeout_at(deadline, rx).await;
        }
    }

    /// Hand a command (and the reply slot inside it) to a line.
    fn forward(line: Option<&LineHandle>, cmd: LineCmd) {
        match line {
            Some(l) => {
                if let Err(e) = l.tx.try_send(cmd) {
                    match e {
                        mpsc::error::TrySendError::Full(cmd) => cmd.reject_busy(),
                        mpsc::error::TrySendError::Closed(cmd) => cmd.reject_unregistered(),
                    }
                }
            }
            None => cmd.reject_unregistered(),
        }
    }

    fn answer(&mut self, reply: EngineReply, outcome: Result<EngineOutput, String>) {
        self.publish();
        let _ = reply.send(outcome);
    }

    fn line_reply(&self, reply: EngineReply) -> Reply {
        let (slot, answered) = oneshot::channel::<Result<String, String>>();
        let answers = self.answers_tx.clone();
        tokio::spawn(async move {
            if let Ok(outcome) = answered.await {
                let _ = answers.send((reply, outcome.map(EngineOutput::Text)));
            }
        });
        slot
    }

    fn on_request(&mut self, req: EngineRequest, reply: EngineReply) {
        if !self.esim_job.is_empty()
            && matches!(
                req,
                EngineRequest::Esim(_)
                    | EngineRequest::SetLineMode { .. }
                    | EngineRequest::SetFlightMode { .. }
                    | EngineRequest::Dial { .. }
            )
        {
            let _ = reply.send(Err("euicc_busy".into()));
            return;
        }
        let refresh = matches!(req, EngineRequest::Refresh { .. });
        match req {
            EngineRequest::Dial { slot_selector, number } => {
                let reply = self.line_reply(reply);
                Self::forward(self.registered_line(&slot_selector), LineCmd::Dial { number, reply });
            }
            EngineRequest::SendSms { slot_selector, to, text } => {
                let reply = self.line_reply(reply);
                Self::forward(self.registered_line(&slot_selector), LineCmd::SendSms { to, text, reply });
            }
            EngineRequest::Answer { call_id } => {
                let reply = self.line_reply(reply);
                Self::forward(self.line_with_call(&call_id), LineCmd::Answer { call_id, reply });
            }
            EngineRequest::Hangup { call_id } => {
                let reply = self.line_reply(reply);
                Self::forward(self.line_with_call(&call_id), LineCmd::Hangup { call_id, reply });
            }
            EngineRequest::Dtmf { call_id, digit } => {
                let reply = self.line_reply(reply);
                Self::forward(self.line_with_call(&call_id), LineCmd::Dtmf { call_id, digit, reply });
            }
            EngineRequest::Reconnect { selector } | EngineRequest::Refresh { selector } => {
                let q = selector.trim();
                for (i, l) in self.lines.iter().enumerate() {
                    if q.is_empty() || l.matches(&l.status.borrow(), q, i) {
                        let _ = l.tx.try_send(if refresh { LineCmd::Refresh } else { LineCmd::Reconnect });
                    }
                }
                self.answer(reply, Ok(EngineOutput::Text("ok".into())));
            }
            EngineRequest::SetFlightMode { on } => {
                let changed = std::mem::replace(&mut self.settings.flight_mode, on) != on;
                if self.settings.reconcile_radio(false) || changed {
                    self.save_settings();
                }
                let waiters = if on {
                    self.vacate_cellular_lines()
                } else {
                    Vec::new()
                };
                let sim = self.sim.clone();
                let answers = self.answers_tx.clone();
                tokio::spawn(async move {
                    Self::await_cellular_vacated(waiters).await;
                    let outcome = sim.set_flight_mode(on).await.map(|()| EngineOutput::Text("ok".into()));
                    let _ = answers.send((reply, outcome));
                });
            }
            EngineRequest::Esim(op) => self.on_esim_op(op, reply),
            EngineRequest::SetLineMode { iccid, mode } => {
                let outcome = self.set_line_mode(&iccid, mode)
                    .map(|()| EngineOutput::Text("ok".into()))
                    .map_err(Into::into);
                self.answer(reply, outcome);
            }
        }
    }

    fn maybe_flush_euicc_notifications(&mut self) {
        if !self.esim_job.is_empty() {
            return;
        }
        let epoch = {
            let st = self.sim_status.borrow();
            match &st.card_slot {
                CardSlot::Euicc { .. } if self.flushed_notif_epoch != Some(st.card_epoch) => {
                    st.card_epoch
                }
                _ => return,
            }
        };
        self.flushed_notif_epoch = Some(epoch);
        let sim = self.sim.clone();
        let net = Es9pNet {
            socks5: self.cfg.socks5_addr.clone(),
            allow_private_ip: self.cfg.allow_private_es9p,
        };
        tokio::spawn(async move {
            // Let newly spawned VoWiFi lines enqueue their initial EAP-AKA SIM leases first.
            tokio::time::sleep(Duration::from_secs(2)).await;
            sim.flush_notifications(net, epoch).await;
        });
    }

    fn on_esim_op(&mut self, op: EsimOp, reply: EngineReply) {
        let status = self.sim_status.borrow();
        let slot = &status.card_slot;
        let epoch = status.card_epoch;
        let refusal = match slot {
            _ if self.any_call() => Some("call_active"),
            CardSlot::Physical { .. } => Some("not_euicc"),
            CardSlot::Euicc { .. } => match &op {
                EsimOp::Switch { iccid } | EsimOp::Delete { iccid } | EsimOp::Rename { iccid, .. }
                    if !valid_iccid(slot, iccid) => Some("invalid_iccid"),
                _ => None,
            },
            _ => Some("sim_not_ready"),
        };
        if let Some(reason) = refusal {
            let _ = reply.send(Err(reason.into()));
            return;
        }
        let reset = match &op {
            EsimOp::Switch { .. } => true,
            EsimOp::Delete { iccid } => slot.active_iccid() == iccid,
            _ => false,
        };
        drop(status);
        let waiters = if reset { self.vacate_cellular_lines() } else { Vec::new() };
        let net = Es9pNet {
            socks5: self.cfg.socks5_addr.clone(),
            allow_private_ip: self.cfg.allow_private_es9p,
        };
        let sim = self.sim.clone();
        let progress = self.progress.clone();
        self.esim_job.spawn(async move {
            Self::await_cellular_vacated(waiters).await;
            let result = sim.esim(op, net, epoch, move |step| {
                progress.send_replace(Some(step));
            }).await;
            (reply, result)
        });
    }

    fn finish_esim(&mut self, job: Result<EsimCompletion, tokio::task::JoinError>) {
        self.progress.send_replace(None);
        let answer = match job {
            Ok((reply, result)) => {
                if let Err(ref err) = result {
                    log::warn!("eUICC operation failed: {err}");
                }
                Some((reply, result.map(|change| self.commit_esim(change))))
            }
            Err(err) => {
                log::error!("eSIM operation stopped: {err}");
                None
            }
        };
        self.on_sim_status_changed();
        self.publish();
        if let Some((reply, outcome)) = answer {
            let _ = reply.send(outcome);
        }
    }

    fn commit_esim(&mut self, change: EsimOutcome) -> EngineOutput {
        let message = match change {
            EsimOutcome::Preview(preview) => return EngineOutput::EsimPreview(preview),
            EsimOutcome::Installed => "profile_installed",
            EsimOutcome::Renamed => "profile_renamed",
            EsimOutcome::Switched(iccid) => {
                if self.settings.home_iccid != iccid {
                    self.settings.home_iccid = iccid;
                    self.settings.home_volte = false;
                    self.save_settings();
                }
                for line in &self.lines {
                    if line.target.is_empty() && line.status.borrow().iccid != self.settings.home_iccid {
                        let _ = line.tx.try_send(LineCmd::Reconnect);
                    }
                }
                "profile_switched"
            }
            EsimOutcome::Deleted { iccid, was_active, home } => {
                self.lines.retain(|line| {
                    let removed = line.target == iccid || (line.target.is_empty()
                        && (was_active || line.status.borrow().iccid == iccid));
                    if removed {
                        line.stop(true);
                    }
                    !removed
                });
                self.settings.numbers.remove(&iccid);
                if self.settings.home_iccid == iccid || (was_active && self.settings.home_iccid.is_empty()) {
                    self.settings.home_iccid = home;
                    self.settings.home_volte = false;
                }
                if self.lines.is_empty() {
                    self.settings.disabled_iccid = self.sim_status.borrow().card_slot.active_iccid().to_owned();
                }
                self.save_settings();
                "profile_deleted"
            }
        };
        EngineOutput::Text(message.into())
    }

    /// Whether VoLTE can be chosen for a line at all, as the device stands. A choice the line
    /// could not act on is refused, not kept for later: what is chosen is what the line does.
    fn volte_choosable(&self, sim: &SimStatus) -> Result<(), &'static str> {
        if sim.ready && !sim.has_baseband {
            Err("no_cellular_baseband")
        } else if self.settings.radio_off(sim) {
            Err("radio_off")
        } else if !self.cfg.epdg_override.is_empty() {
            Err("volte_with_epdg_override")
        } else {
            Ok(())
        }
    }

    fn set_line_mode(&mut self, iccid: &str, mode: LineAccessMode) -> Result<(), &'static str> {
        let sim = self.sim_status.borrow().clone();
        if !valid_iccid(&sim.card_slot, iccid) {
            return Err("invalid_iccid");
        }
        let active_modem_iccid = sim.card_slot.active_iccid().to_string();
        let is_home = self.settings.home_iccid == iccid
            || matches!(sim.card_slot, CardSlot::Physical { .. })
            || (self.settings.home_iccid.is_empty() && active_modem_iccid == iccid);
        if mode == LineAccessMode::Volte {
            self.volte_choosable(&sim)?;
            if !is_home {
                // The IMS bearer rides the modem's cellular attach, which is the home profile's.
                return Err("volte_needs_home_profile");
            }
        }
        let find = |lines: &[LineHandle]| {
            lines
                .iter()
                .position(|l| l.target == iccid || l.status.borrow().iccid == iccid)
        };

        // Managing lines by profile ends "follow the present SIM": the follower becomes an
        // explicit line for the profile it is on (its registration carries over), or goes away.
        if let [only] = self.lines.as_mut_slice() {
            if only.target.is_empty() {
                let known = only.status.borrow().iccid.clone();
                let known = if known.is_empty() || matches!(sim.card_slot, CardSlot::Physical { .. }) {
                    active_modem_iccid.clone()
                } else {
                    known
                };
                if !known.is_empty() {
                    if only
                        .tx
                        .try_send(LineCmd::Adopt { iccid: known.clone() })
                        .is_err()
                    {
                        return Err("line_busy");
                    }
                    only.target = known;
                } else if mode != LineAccessMode::Off {
                    only.stop(false);
                    self.lines.clear();
                }
            }
        }

        if mode == LineAccessMode::Off {
            if let Some(idx) = find(&self.lines) {
                if !self.lines[idx].status.borrow().calls.is_empty() {
                    return Err("call_active");
                }
                let gone = self.lines.remove(idx);
                gone.stop(true);
            }
            if self.settings.home_iccid == iccid {
                self.settings.home_volte = false;
            }
            if self.lines.is_empty() {
                self.settings.disabled_iccid = if !active_modem_iccid.is_empty() {
                    active_modem_iccid
                } else {
                    iccid.to_string()
                };
            }
        } else {
            self.settings.disabled_iccid.clear();
            let want_volte = mode == LineAccessMode::Volte;
            match find(&self.lines) {
                Some(idx) => self.lines[idx].target = iccid.to_string(),
                None if self.lines.len() >= MAX_LINES => return Err("max_lines_reached"),
                None => self.spawn_line(iccid.to_string(), Duration::ZERO),
            }
            if is_home {
                self.settings.home_iccid = iccid.to_string();
                self.settings.home_volte = want_volte;
            }
        }
        self.save_settings();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_home_line_asks_for_the_card_first_unless_it_is_to_register_over_lte() {
        let lines = ["guest-1".to_string(), "home".to_string(), "guest-2".to_string()];
        // Over VoWiFi the home line is first, and the others follow in their order.
        assert_eq!(start_turns(&lines, "home", false), [1, 0, 2]);
        // Over VoLTE it is last: the others have had the card by the time it attaches.
        assert_eq!(start_turns(&lines, "home", true), [0, 2, 1]);
        // Without a home line among them, the lines go in their order.
        assert_eq!(start_turns(&lines, "", false), [0, 1, 2]);
        assert_eq!(start_turns(&lines, "elsewhere", true), [0, 1, 2]);
        assert_eq!(start_turns(&[String::new()], "", false), [0]);
    }

    #[test]
    fn a_line_waiting_for_the_card_is_shown_switching_while_the_card_changes_to_its_profile() {
        use LineStage::*;
        // The card is on `active`, and on its way to `switching_to` if that is not empty.
        let card = |active: &str, switching_to: &str| SimStatus {
            card_slot: CardSlot::Euicc {
                eid: String::new(),
                active_iccid: active.into(),
                profiles: Vec::new(),
            },
            switching_to: switching_to.into(),
            ..Default::default()
        };
        for waiting in [Queued, CardBusy, Sim] {
            assert_eq!(shown_stage(waiting, "guest", &card("home", "guest")), Switching);
            // The card at rest on another profile, or on its way to another line's.
            assert_eq!(shown_stage(waiting, "guest", &card("home", "")), waiting);
            assert_eq!(shown_stage(waiting, "guest", &card("other", "home")), waiting);
            // The line that follows whatever SIM is present has no profile to change to.
            assert_eq!(shown_stage(waiting, "", &card("", "")), waiting);
        }
        // The card has arrived: the line that waited for it to change is reading it now,
        // whether or not it has got round to saying so.
        assert_eq!(shown_stage(CardBusy, "guest", &card("guest", "")), Sim);
        assert_eq!(shown_stage(Queued, "guest", &card("guest", "")), Queued);
        // The card going home under a line that is registered, or that failed for another
        // reason, is not that line's bring-up.
        for other in [Attach, Bearer, Ike, IkeAuth, Register, Registered, Retry] {
            assert_eq!(shown_stage(other, "home", &card("guest", "home")), other);
            assert_eq!(shown_stage(other, "home", &card("home", "")), other);
        }
    }

    #[test]
    fn a_line_is_shown_as_chosen_for_the_access_it_makes_for() {
        use LineAccess::{Volte, Vowifi};
        // A modem that is registered at home: where the line that follows the SIM would go.
        let sim = SimStatus {
            cellular_registered: true,
            ..Default::default()
        };
        let policy = |home_volte, flight_mode| Policy {
            home_iccid: "home".into(),
            home_volte,
            flight_mode,
            has_baseband: true,
            multi_line: true,
        };
        let chosen = |target: &str, policy: &Policy, on| chosen_access(&AccessPlan::of(target, "", policy, &sim), target, on);

        // Reported home-line mode reflects the newly selected access immediately during transition.
        assert_eq!(chosen("home", &policy(true, false), Vowifi), Volte);
        assert_eq!(chosen("home", &policy(true, false), Volte), Volte);
        assert_eq!(chosen("home", &policy(false, false), Volte), Vowifi);
        // Another profile's line cannot ride the modem's attach, whatever the home line does.
        assert_eq!(chosen("guest", &policy(true, false), Vowifi), Vowifi);
        // With the radio off, nothing is.
        assert_eq!(chosen("home", &policy(true, true), Volte), Vowifi);

        // Nothing was chosen for the line that follows the SIM. It chose where it is, even
        // where it would go elsewhere at its next start ...
        assert_eq!(chosen("", &policy(false, false), Volte), Volte);
        assert_eq!(chosen("", &policy(false, false), Vowifi), Vowifi);
        // ... for as long as it may be there.
        assert_eq!(chosen("", &policy(false, true), Volte), Vowifi);
    }

    #[test]
    fn the_settings_hold_no_choice_of_volte_with_the_radio_off() {
        let modem = |flight_mode| SimStatus {
            flight_mode,
            has_baseband: true,
            ..Default::default()
        };
        // The radio is on: the choice stands.
        let mut settings = Persisted {
            home_iccid: "home".into(),
            home_volte: true,
            ..Default::default()
        };
        assert!(!settings.reconcile_radio(false) && settings.home_volte);
        assert_eq!((settings.policy(false, &modem(false)).home_volte, settings.radio_off(&modem(false))), (true, false));
        // Someone else switched it off: the lines are told, and the choice goes.
        assert!(settings.policy(false, &modem(true)).flight_mode);
        assert!(settings.reconcile_radio(true) && !settings.home_volte);
        // It does not come back with the radio, and going twice changes nothing.
        assert!(!settings.reconcile_radio(true) && !settings.reconcile_radio(false));
        assert!(!settings.policy(false, &modem(false)).home_volte);

        // Asked for through the node, the radio is off for the lines before the modem is told.
        let mut settings = Persisted {
            home_volte: true,
            flight_mode: true,
            ..Default::default()
        };
        assert!(settings.policy(false, &modem(false)).flight_mode);
        assert!(settings.reconcile_radio(false) && !settings.home_volte);
    }

    struct NoMedia;

    impl MediaSink for NoMedia {
        fn call_media_open(&self, _id: &str, _voice: LineVoice, _spoken: &mpsc::Sender<Spoken>) {}
        fn call_media_close(&self, _id: &str) {}
        fn downlink(&self, _id: &str, _packet: &VoicePacket) {}
    }

    #[tokio::test]
    async fn with_the_radio_goes_the_choice_of_volte_and_none_is_taken_while_it_is_off() {
        let dir = std::env::temp_dir().join(format!("telrio-engine-radio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (home, guest) = ("89440000000000000001", "89440000000000000002");
        // No modem: the rules are the engine's own, and hold before a device is there.
        let cfg = EngineConfig {
            modem_spec: "none".into(),
            iccids: vec![home.into(), guest.into()],
            home_iccid: home.into(),
            state_dir: dir.clone(),
            ..Default::default()
        };
        let (engine, _records) = Engine::start(cfg, Arc::new(NoMedia)).await;
        let snapshot = engine.snapshot();
        let stands = || {
            let s = snapshot.borrow();
            (s.home_volte, s.flight_mode)
        };
        let choose = |iccid: &str, mode| EngineRequest::SetLineMode {
            iccid: iccid.into(),
            mode,
        };
        let radio = |on: bool| EngineRequest::SetFlightMode { on: !on };

        // VoLTE is chosen for the home line, and is not to be had for another profile's.
        assert_eq!(engine.request(choose(home, LineAccessMode::Volte)).await, Ok("ok".into()));
        assert_eq!(stands(), (true, false));
        let refused = engine.request(choose(guest, LineAccessMode::Volte)).await;
        assert_eq!(refused, Err("volte_needs_home_profile".into()));

        // The radio is switched off. (There is no modem to switch, which is what the answer
        // says; the choice stands all the same, as it does on a modem that would not obey.)
        // The home line is chosen VoWiFi for from that moment, and VoLTE is not taken.
        let _ = engine.request(radio(false)).await;
        assert_eq!(stands(), (false, true));
        assert_eq!(engine.request(choose(home, LineAccessMode::Volte)).await, Err("radio_off".into()));
        assert_eq!(stands(), (false, true));

        // Back on: the line stays as it was chosen, until VoLTE is chosen for it again.
        let _ = engine.request(radio(true)).await;
        assert_eq!(stands(), (false, false));
        assert_eq!(engine.request(choose(home, LineAccessMode::Volte)).await, Ok("ok".into()));
        assert_eq!(stands(), (true, false));
        engine.shutdown().await;

        // A node that starts with the radio chosen off and VoLTE in its settings (a config
        // file can say both) starts without the VoLTE.
        let state = dir.join("engine-state.json");
        let mut saved = Persisted::load(&state).unwrap();
        assert!(saved.home_volte && !saved.flight_mode);
        saved.flight_mode = true;
        saved.save(&state);
        let cfg = EngineConfig {
            modem_spec: "none".into(),
            iccids: vec![home.into(), guest.into()],
            home_iccid: home.into(),
            state_dir: dir.clone(),
            ..Default::default()
        };
        let (engine, _records) = Engine::start(cfg, Arc::new(NoMedia)).await;
        let s = engine.snapshot().borrow().clone();
        assert_eq!((s.home_volte, s.flight_mode), (false, true));
        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn retiring_a_line_with_a_full_command_queue_cancels_its_task() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(LineCmd::Refresh).unwrap();
        let (_status_tx, status) = watch::channel(LineStatus::default());
        let line = LineHandle {
            target: "89441000001234560201".into(),
            tx,
            status,
            task: tokio::spawn(std::future::pending()),
        };

        line.stop(false);
        assert!(line.task.await.is_err(), "full queue must not leave a detached line task");
    }
}
