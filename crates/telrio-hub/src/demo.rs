//! The `--demo` device: a node that lives inside the hub, for App Store review and self-test.
//!
//! It is driven through the same door as a real node (commands arrive on its sink, it answers
//! with the messages a node sends), so nothing in the hub knows it is there:
//! - two registered lines and a spare profile, switchable like real ones;
//! - a call to any number is answered at once, plays a short chime and then returns the
//!   caller's own voice 120 ms late;
//! - a text to any number is answered by an auto-reply (with a verification code when asked).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use telrio_proto::voice::VoiceEncoder;
use telrio_proto::{
    sanitize_esim_nickname, ActiveCallInfo, AgentToHub, AudioPacket, BatteryTelemetry,
    CallDirection, CallPhase, DeviceCallRecord, DeviceSmsRecord, DeviceStatus, EsimPreview,
    EsimProfileInfo, HubToAgent, LineAccess, LineAccessMode, LineStage, LineVoice, RawWireFrame,
    SimLineStatus, SmsDirection, VoiceFormat, VoicePacket,
};
use tokio::time::{sleep_until, Instant};

use crate::hub::{now_unix_sec, HubRuntime};
use telrio_proto::lanes::Outbound;

use crate::peer::PeerSink;

pub const DEMO_DEVICE_ID: &str = "telrio-demo";
const ECHO_DELAY: Duration = Duration::from_millis(120);

/// A line of the demo: registered at once, over the access chosen for it.
fn line(slot_index: u8, profile: &EsimProfileInfo, imsi: &str, access: LineAccess) -> SimLineStatus {
    SimLineStatus {
        slot_index,
        iccid: profile.iccid.clone(),
        imsi: imsi.to_string(),
        number: profile.number.clone(),
        label: profile.name.clone(),
        carrier: profile.provider.clone(),
        registered: true,
        mode: access,
        access,
        stage: LineStage::Registered,
        mode_unavailable: String::new(),
        last_error: String::new(),
    }
}

pub(crate) fn initial_device(now_sec: u64) -> DeviceStatus {
    let profile = |iccid: &str, name: &str, provider: &str, number: &str, enabled: bool| EsimProfileInfo {
        iccid: iccid.to_string(),
        name: name.to_string(),
        nickname: String::new(),
        default_name: name.to_string(),
        provider: provider.to_string(),
        number: number.to_string(),
        enabled,
    };
    let profiles = vec![
        profile("8944100026000000001", "UK Line", "Vodafone UK", "+447700900456", true),
        profile("8901260000000000002", "US Line", "T-Mobile", "+14155550192", false),
        profile("8985200026000000003", "HK Data SIM", "3HK", "+85261239801", false),
    ];
    let home = profiles[0].iccid.clone();
    DeviceStatus {
        device_id: DEMO_DEVICE_ID.to_string(),
        device_name: "Telrio Sandbox Gateway".to_string(),
        device_model: "Telrio Sandbox Gateway".to_string(),
        online: true,
        last_seen_unix_sec: now_sec,
        flight_mode: false,
        cellular_service: true,
        cellular_roaming: false,
        has_cellular: true,
        card_slot: telrio_proto::CardSlot::Euicc {
            eid: "89049032000001000000000000000001".into(),
            active_iccid: home.clone(),
            profiles: profiles.clone(),
        },
        battery: Some(BatteryTelemetry {
            percent: 94,
            charging: true,
            temp_c: 31,
            voltage_mv: 4180,
        }),
        lines: vec![
            line(0, &profiles[0], "234150000000001", LineAccess::Vowifi),
            line(1, &profiles[1], "310260000000002", LineAccess::Vowifi),
        ],
        home_iccid: home,
        active_calls: Vec::new(),
        boot_id: 1,
        state_rev: 1,
        version: crate::VERSION,
        target: String::new(),
        update: telrio_proto::UpdateStatus::default(),
        esim_install: None,
    }
}

/// How the voice of a call on the demo's lines is coded: as a line with a wideband network
/// would have it.
const DEMO_VOICE: LineVoice = LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0);
/// Frames of the chime a caller hears first.
const GREETING_FRAMES: usize = 18;

/// 360 ms of a two-tone chime (440 Hz + 554.37 Hz), as the packets of a line's voice.
fn greeting() -> Vec<VoicePacket> {
    let mut enc = VoiceEncoder::new(DEMO_VOICE);
    (0..GREETING_FRAMES)
        .filter_map(|frame| {
            let mut pcm = [0i16; 320];
            for (i, sample) in pcm.iter_mut().enumerate() {
                let n = (frame * 320 + i) as f64;
                let t = n / 16000.0;
                // Fade in over 25 ms, then decay.
                let envelope = (n / 400.0).min(1.0) * (-2.8 * n / (GREETING_FRAMES * 320) as f64).exp();
                let wave = (std::f64::consts::TAU * 440.0 * t).sin() + 0.7 * (std::f64::consts::TAU * 554.37 * t).sin();
                *sample = (envelope * 6500.0 * wave).round() as i16;
            }
            let mut packet = VoicePacket::new(DEMO_VOICE.format);
            packet.marker = enc.encode(&pcm, &mut packet.payload)?;
            (packet.seq, packet.timestamp) = (frame as u16, (frame * 320) as u32);
            Some(packet)
        })
        .collect()
}

struct Demo {
    hub: Arc<HubRuntime>,
    session_id: u64,
    device: DeviceStatus,
    next_id: u64,
    playback: VecDeque<(Instant, AudioPacket)>,
}

impl Demo {
    fn schedule(&mut self, at: Instant, packet: AudioPacket) {
        if self.playback.len() >= 64 {
            self.playback.pop_front();
        }
        let index = self.playback.partition_point(|(time, _)| *time <= at);
        self.playback.insert(index, (at, packet));
    }

    async fn send(&self, msg: AgentToHub) {
        self.hub
            .on_agent_control(DEMO_DEVICE_ID, Some(self.session_id), msg)
            .await;
    }

    async fn publish(&self) {
        self.send(AgentToHub::StateSnapshot {
            device: self.device.clone(),
            clock_unix_sec: now_unix_sec(),
        })
        .await;
    }

    async fn reply(&self, req_id: u64, ok: bool, message: &str) {
        self.send(AgentToHub::CmdResult {
            req_id,
            ok,
            message: message.to_string(),
            preview: None,
        })
        .await;
    }

    async fn done(&self, req_id: u64, message: &str) {
        self.reply(req_id, true, message).await;
    }

    fn next_profile(&self) -> (usize, String) {
        let mut seq = 1;
        loop {
            let iccid = format!("894410002600000{seq:04}");
            if !self.device.card_slot.owns_iccid(&iccid) {
                return (seq, iccid);
            }
            seq += 1;
        }
    }

    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The line a selector (ICCID, slot or number) names, or the first one.
    fn line(&self, selector: &str) -> Option<&SimLineStatus> {
        let lines = &self.device.lines;
        lines
            .iter()
            .find(|l| l.iccid == selector || l.slot_index.to_string() == selector || l.number == selector)
            .or(lines.first())
    }

    async fn on_command(&mut self, cmd: HubToAgent) {
        let now = now_unix_sec();
        match cmd {
            HubToAgent::Dial {
                req_id,
                slot_selector,
                number,
            } => {
                let Some(line) = self.line(&slot_selector).cloned() else {
                    return self.reply(req_id, false, "slot_not_registered").await;
                };
                let call_id = format!("demo_{}", self.next_id());
                self.device.active_calls.push(ActiveCallInfo {
                    call_id: call_id.clone(),
                    slot_index: line.slot_index,
                    line_iccid: line.iccid,
                    line_number: line.number,
                    line_label: line.label,
                    peer_number: number,
                    direction: CallDirection::Outbound,
                    phase: CallPhase::Active,
                    voice: Some(DEMO_VOICE),
                    started_unix_sec: now,
                    claimed_by_client_id: None,
                    claimed_by_name: None,
                });
                self.publish().await;
                self.done(req_id, &call_id).await;
                // The caller hears something right away.
                let start = Instant::now();
                for voice in greeting() {
                    self.schedule(
                        start + Duration::from_millis(20 * (u64::from(voice.seq) + 1)),
                        AudioPacket {
                            device_id: DEMO_DEVICE_ID.to_string(),
                            call_id: call_id.clone(),
                            voice,
                        },
                    );
                }
            }
            HubToAgent::Hangup { req_id, call_id } => {
                if let Some(at) = self.device.active_calls.iter().position(|c| c.call_id == call_id) {
                    let call = self.device.active_calls.remove(at);
                    self.playback.retain(|(_, packet)| packet.call_id != call_id);
                    self.publish().await;
                    let record = DeviceCallRecord {
                        remote_id: format!("{now}_{}", self.next_id()),
                        line_iccid: call.line_iccid,
                        line_number: call.line_number,
                        line_label: call.line_label,
                        direction: call.direction,
                        peer_number: call.peer_number,
                        duration_sec: now.saturating_sub(call.started_unix_sec) as u32,
                        answered: true,
                        timestamp_sec: now,
                    };
                    self.send(AgentToHub::CallHistoryUpsert {
                        records: vec![record],
                        clock_unix_sec: now,
                    })
                    .await;
                }
                self.done(req_id, "hung_up").await;
            }
            HubToAgent::SendSms {
                req_id,
                slot_selector,
                to,
                text,
            } => {
                let Some(line) = self.line(&slot_selector).cloned() else {
                    return self.reply(req_id, false, "slot_not_registered").await;
                };
                let asked_for_code = ["otp", "code", "验证码"].iter().any(|w| text.to_lowercase().contains(w));
                let reply = if asked_for_code {
                    "G-648291 is your Telrio Sandbox verification code.".to_string()
                } else {
                    format!("Telrio Sandbox auto-reply: received \"{text}\"")
                };
                let mut record = |direction, text: String| DeviceSmsRecord {
                    remote_id: format!("{now}_{}", self.next_id()),
                    line_iccid: line.iccid.clone(),
                    line_number: line.number.clone(),
                    line_label: line.label.clone(),
                    direction,
                    peer_number: to.clone(),
                    text,
                    timestamp_sec: now,
                };
                let records = vec![record(SmsDirection::Out, text), record(SmsDirection::In, reply)];
                self.send(AgentToHub::SmsUpsert {
                    records,
                    clock_unix_sec: now,
                })
                .await;
                self.done(req_id, "sent").await;
            }
            HubToAgent::Esim { req_id, .. } if !self.device.active_calls.is_empty() => {
                self.reply(req_id, false, "call_active").await;
            }
            HubToAgent::Esim { req_id, op } => match op {
                telrio_proto::EsimOp::Switch { iccid } => {
                    let dev = &mut self.device;
                    if !dev.card_slot.owns_iccid(&iccid) {
                        return self.reply(req_id, false, "invalid_iccid").await;
                    }
                    dev.home_iccid.clone_from(&iccid);
                    if let telrio_proto::CardSlot::Euicc {
                        active_iccid,
                        profiles,
                        ..
                    } = &mut dev.card_slot
                    {
                        active_iccid.clone_from(&iccid);
                        profiles.iter_mut().for_each(|p| p.enabled = p.iccid == iccid);
                    }
                    // Only the home profile's line can be on the cellular bearer, and a profile
                    // that has only just become the home one was not chosen VoLTE for.
                    for l in &mut dev.lines {
                        (l.mode, l.access) = (LineAccess::Vowifi, LineAccess::Vowifi);
                    }
                    self.publish().await;
                    self.done(req_id, "switched").await;
                }
                telrio_proto::EsimOp::Preview { activation_code } => {
                    let (seq, iccid) = self.next_profile();
                    let preview = EsimPreview {
                        provider: "Telrio Sandbox".to_string(),
                        profile_name: format!("Sandbox Line {seq}"),
                        iccid,
                        confirmation_code_required: activation_code.confirmation_code_required(),
                    };
                    self.send(AgentToHub::CmdResult {
                        req_id,
                        ok: true,
                        message: "preview_ready".into(),
                        preview: Some(preview),
                    })
                    .await;
                }
                telrio_proto::EsimOp::Install {
                    activation_code,
                    expected_eid,
                    expected_iccid,
                    confirmation_code,
                } => {
                    if self.device.card_slot.eid() != Some(&expected_eid) {
                        return self.reply(req_id, false, "sim_not_ready").await;
                    }
                    if activation_code.confirmation_code_required()
                        && confirmation_code.as_deref().unwrap_or("").trim().is_empty()
                    {
                        return self.reply(req_id, false, "confirmation_code_required").await;
                    }
                    let (seq, iccid) = self.next_profile();
                    if self.device.card_slot.owns_iccid(&expected_iccid) {
                        return self.reply(req_id, false, "esim_already_installed").await;
                    }
                    if iccid != expected_iccid {
                        return self.reply(req_id, false, "esim_iccid_mismatch").await;
                    }
                    if let telrio_proto::CardSlot::Euicc { profiles, .. } = &mut self.device.card_slot {
                        let default_name = format!("Sandbox Line {seq}");
                        profiles.push(EsimProfileInfo {
                            iccid,
                            name: default_name.clone(),
                            nickname: String::new(),
                            default_name,
                            provider: "Telrio Sandbox".into(),
                            number: format!("+447700900{:03}", 500 + seq),
                            enabled: false,
                        });
                    }
                    self.publish().await;
                    self.done(req_id, "profile_installed").await;
                }
                telrio_proto::EsimOp::Rename { iccid, nickname } => {
                    let clean = match sanitize_esim_nickname(&nickname) {
                        Ok(n) => n,
                        Err(code) => return self.reply(req_id, false, code).await,
                    };
                    if let telrio_proto::CardSlot::Euicc { profiles, .. } = &mut self.device.card_slot {
                        let Some(p) = profiles.iter_mut().find(|p| p.iccid == iccid) else {
                            return self.reply(req_id, false, "invalid_iccid").await;
                        };
                        p.nickname = clean;
                        p.name = if !p.nickname.is_empty() {
                            p.nickname.clone()
                        } else {
                            p.default_name.clone()
                        };
                        let new_name = p.name.clone();
                        for l in &mut self.device.lines {
                            if l.iccid == iccid {
                                l.label.clone_from(&new_name);
                            }
                        }
                    }
                    self.publish().await;
                    self.done(req_id, "profile_renamed").await;
                }
                telrio_proto::EsimOp::Delete { iccid } => {
                    let dev = &mut self.device;
                    if let telrio_proto::CardSlot::Euicc {
                        active_iccid,
                        profiles,
                        ..
                    } = &mut dev.card_slot
                    {
                        let Some(pos) = profiles.iter().position(|p| p.iccid == iccid) else {
                            return self.reply(req_id, false, "invalid_iccid").await;
                        };
                        let was_enabled = profiles[pos].enabled || active_iccid == &iccid;
                        profiles.remove(pos);
                        dev.lines.retain(|l| l.iccid != iccid);
                        for (i, l) in dev.lines.iter_mut().enumerate() {
                            l.slot_index = i as u8;
                        }
                        if was_enabled {
                            if let Some(first) = profiles.first_mut() {
                                first.enabled = true;
                                active_iccid.clone_from(&first.iccid);
                                dev.home_iccid.clone_from(&first.iccid);
                            } else {
                                active_iccid.clear();
                                dev.home_iccid.clear();
                            }
                        }
                    }
                    self.publish().await;
                    self.done(req_id, "profile_deleted").await;
                }
            },
            HubToAgent::SetLineMode { req_id, iccid, mode } => {
                let dev = &mut self.device;
                let access = match mode {
                    LineAccessMode::Off => None,
                    LineAccessMode::Vowifi => Some(LineAccess::Vowifi),
                    LineAccessMode::Volte => Some(LineAccess::Volte),
                };
                // A node takes a choice of VoLTE only where its line can act on it.
                if access == Some(LineAccess::Volte) {
                    let refused = match () {
                        () if dev.flight_mode => Some("radio_off"),
                        () if dev.home_iccid != iccid => Some("volte_needs_home_profile"),
                        () => None,
                    };
                    if let Some(why) = refused {
                        return self.reply(req_id, false, why).await;
                    }
                }
                match access {
                    None => dev.lines.retain(|l| l.iccid != iccid),
                    Some(access) => {
                        let profile = dev
                            .card_slot
                            .profiles()
                            .iter()
                            .find(|p| p.iccid == iccid)
                            .cloned();
                        match (dev.lines.iter().position(|l| l.iccid == iccid), profile) {
                            (Some(at), _) => (dev.lines[at].mode, dev.lines[at].access) = (access, access),
                            (None, Some(ref profile)) if dev.lines.len() < 4 => {
                                let slot = dev.lines.len() as u8;
                                dev.lines.push(line(slot, profile, &format!("23415000000000{}", slot + 1), access));
                            }
                            _ => {}
                        }
                    }
                }
                for (i, l) in dev.lines.iter_mut().enumerate() {
                    l.slot_index = i as u8;
                }
                self.publish().await;
                self.done(req_id, "updated").await;
            }
            HubToAgent::SetFlightMode { req_id, flight_mode } => {
                let dev = &mut self.device;
                dev.flight_mode = flight_mode;
                dev.cellular_service = !flight_mode;
                if flight_mode {
                    // With the radio goes the choice of VoLTE, and it does not come back by
                    // itself when the radio does.
                    for l in &mut dev.lines {
                        (l.mode, l.access) = (LineAccess::Vowifi, LineAccess::Vowifi);
                    }
                }
                self.publish().await;
                self.done(req_id, "updated").await;
            }
            HubToAgent::Answer { req_id, .. } => self.done(req_id, "answered").await,
            HubToAgent::SendDtmf { req_id, .. } => self.done(req_id, "ok").await,
            HubToAgent::RequestSync { .. }
            | HubToAgent::HistoryUpsertAck
            | HubToAgent::SmsDeleted { .. }
            | HubToAgent::CallsDeleted { .. }
            | HubToAgent::ClaimCall { .. }
            | HubToAgent::P2pStart { .. }
            | HubToAgent::P2pPeerCandidates { .. }
            | HubToAgent::P2pStop { .. }
            | HubToAgent::Upgrade { .. }
            | HubToAgent::UpgradeChunk { .. } => {}
        }
    }
}

/// Start the demo device and connect it to the hub.
pub(crate) async fn run(hub: Arc<HubRuntime>) {
    let (sink, mut inbox) = PeerSink::new(hub.link_timing());
    let session_id = hub.node_connected(DEMO_DEVICE_ID, Arc::clone(&sink), false).await;
    let now = now_unix_sec();
    let mut demo = Demo {
        hub: Arc::clone(&hub),
        session_id,
        device: initial_device(now),
        next_id: 0,
        playback: VecDeque::new(),
    };
    demo.publish().await;
    let welcome = DeviceSmsRecord {
        remote_id: "welcome".to_string(),
        line_iccid: demo.device.lines[0].iccid.clone(),
        line_number: demo.device.lines[0].number.clone(),
        line_label: demo.device.lines[0].label.clone(),
        direction: SmsDirection::In,
        peer_number: "Telrio".into(),
        text: "Welcome to Telrio Sandbox! Dial 10000 for Echo Test, or send an SMS with 'OTP' to test verification codes."
            .into(),
        timestamp_sec: now,
    };
    demo.send(AgentToHub::SmsUpsert {
        records: vec![welcome],
        clock_unix_sec: now,
    })
    .await;

    loop {
        let next = demo.playback.front().map(|(at, _)| *at);
        tokio::select! {
            frame = inbox.next(&sink) => match frame {
                Some(Outbound::Frame(raw)) => match RawWireFrame::decode(&raw) {
                    Ok(RawWireFrame::Control(json)) => {
                        if let Ok(cmd) = serde_json::from_slice::<HubToAgent>(&json) {
                            demo.on_command(cmd).await;
                        }
                    }
                    // The echo: what the caller says comes back as it was said, after the
                    // chime in the stream's own time.
                    Ok(RawWireFrame::Audio(mut packet)) => {
                        packet.voice.seq = packet.voice.seq.wrapping_add(GREETING_FRAMES as u16);
                        packet.voice.timestamp = packet.voice.timestamp.wrapping_add((GREETING_FRAMES * 320) as u32);
                        demo.schedule(Instant::now() + ECHO_DELAY, packet)
                    }
                    _ => {}
                },
                Some(Outbound::WsPong(_)) => {}
                Some(Outbound::Close) | None => break,
            },
            _ = async { sleep_until(next.unwrap()).await }, if next.is_some() => {
                if let Some((_, packet)) = demo.playback.pop_front() {
                    hub.on_agent_audio(Some(session_id), packet).await;
                }
            }
        }
    }
}
