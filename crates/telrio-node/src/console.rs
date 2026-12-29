//! `telrio-node console`: the IMS engine on a terminal, without a hub.
//!
//! Lines register as configured; commands on stdin place calls and send messages, and what
//! happens is printed. Call audio is a test tone towards the network and a level meter (plus a
//! WAV file with `--record-dir`) for what comes back: here the console is what a client is
//! elsewhere, the end of the call that speaks and hears, and the only place in the node
//! where a call's voice is coded.

use std::collections::HashMap;
use std::io::BufRead;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use telrio_proto::voice::{VoiceDecoder, VoiceEncoder};
use telrio_proto::{
    ActivationCode, CallDirection, EsimOp, LineAccessMode, LineVoice, SampleRate, SmsDirection,
    VoicePacket,
};
use tokio::sync::{mpsc, watch};

use crate::ims::engine::{Engine, EngineConfig, EngineRecord, EngineRequest, EngineSnapshot};
use crate::ims::line::{MediaSink, Spoken};

const HELP: &str = "\
commands (<line> is a slot index, ICCID, IMSI or number):
  status                      lines, calls and eUICC profiles
  wait [secs]                 until every line is registered (default 120)
  sleep <secs>
  sms <line> <to> <text>      send a text message
  dial <line> <number>
  answer [call]               answer the ringing call (a call is its id or its line's slot)
  hangup [call]
  dtmf <digits> [call]
  tone on|off                 send a 440 Hz test tone as call audio (default on)
  mode <iccid> off|vowifi|volte
  home <iccid>                make this profile the eUICC's home profile
  esim preview <LPA:1$...>    authenticate activation code and inspect metadata (does not consume code)
  esim install <LPA:1$...> [cc]
  esim rename <iccid> [name]  set or clear (when omitted) the on-card profile nickname
  esim delete <iccid>         delete an installed eSIM profile and notify its SM-DP+
  flight on|off
  reconnect [line]            tear the line down and bring it up again
  refresh [line]              renew the registration now
  log <level>                 error, warn, info, debug or trace (full SIP, every modem exchange)
  quit";

/// A call as the console has it. The console is the call's far end towards the line, as a
/// client is: it decodes what the network sends to measure and record it, and makes the
/// test tone it sends.
struct CallAudio {
    id: Arc<str>,
    /// Channel forwarding encoded console packets to the IMS line task.
    to_line: mpsc::Sender<Spoken>,
    encoder: VoiceEncoder,
    decoder: VoiceDecoder,
    /// Reusable outbound test-tone packet template.
    tone: VoicePacket,
    /// Current test-tone oscillator phase in radians.
    tone_phase: f64,
    /// The timestamp after the last frame that was heard.
    heard_until: Option<u32>,
    frames: u64,
    window_energy: f64,
    window_samples: usize,
    recorded: Vec<i16>,
    pcm: Vec<i16>,
}

struct ConsoleMedia {
    calls: Mutex<HashMap<String, CallAudio>>,
    tone: Arc<AtomicBool>,
    record_dir: Option<PathBuf>,
}

impl CallAudio {
    fn rate(&self) -> SampleRate {
        self.decoder.format().rate()
    }

    /// 20 ms of the call's sound, as the network sent it or as it was made up.
    fn hear(&mut self, recording: bool) {
        self.frames += 1;
        self.window_energy += self.pcm.iter().map(|&s| f64::from(s) * f64::from(s)).sum::<f64>();
        self.window_samples += self.pcm.len();
        if recording {
            self.recorded.extend_from_slice(&self.pcm);
        }
        // Level over the last two seconds, relative to full scale
        if self.window_samples >= self.rate().hz() as usize * 2 {
            let rms = (self.window_energy / self.window_samples as f64).sqrt();
            let dbfs = if rms < 1.0 { -90.0 } else { 20.0 * (rms / 32768.0).log10() };
            println!("  [call {}] downlink {dbfs:.0} dBFS", short(&self.id));
            self.window_energy = 0.0;
            self.window_samples = 0;
        }
    }
}

impl ConsoleMedia {
    /// The console's clock, 20 ms on: with the tone on, each call sends its next frame of it.
    fn tick(&self) {
        if !self.tone.load(Ordering::Relaxed) {
            return;
        }
        for c in self.calls.lock().unwrap_or_else(|e| e.into_inner()).values_mut() {
            let rate = c.encoder.voice().format.rate();
            let step = std::f64::consts::TAU * 440.0 / f64::from(rate.hz());
            c.pcm.clear();
            c.pcm.extend((0..rate.samples_per_20ms()).map(|_| {
                c.tone_phase = (c.tone_phase + step) % std::f64::consts::TAU;
                (c.tone_phase.sin() * 3000.0) as i16
            }));
            if let Some(marker) = c.encoder.encode(&c.pcm, &mut c.tone.payload) {
                c.tone.marker = marker;
                let _ = c.to_line.try_send((Arc::clone(&c.id), c.tone.clone()));
                c.tone.seq = c.tone.seq.wrapping_add(1);
            }
            c.tone.timestamp = c.tone.timestamp.wrapping_add(rate.samples_per_20ms() as u32);
        }
    }
}

fn short(call_id: &str) -> &str {
    call_id.get(..8).unwrap_or(call_id)
}

fn write_wav(path: &std::path::Path, rate: u32, pcm: &[i16]) -> std::io::Result<()> {
    let data_len = (pcm.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + pcm.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&(rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend(pcm.iter().flat_map(|s| s.to_le_bytes()));
    std::fs::write(path, out)
}

impl MediaSink for ConsoleMedia {
    fn call_media_open(&self, call_id: &str, voice: LineVoice, spoken: &mpsc::Sender<Spoken>) {
        let mut calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        let c = calls.entry(call_id.to_string()).or_insert_with(|| CallAudio {
            id: Arc::from(call_id),
            to_line: spoken.clone(),
            encoder: VoiceEncoder::new(voice),
            decoder: VoiceDecoder::new(voice.format),
            tone: VoicePacket::new(voice.format),
            tone_phase: 0.0,
            heard_until: None,
            frames: 0,
            window_energy: 0.0,
            window_samples: 0,
            recorded: Vec::new(),
            pcm: Vec::with_capacity(320),
        });
        if c.encoder.voice() != voice {
            // Coded another way from here on: what was recorded at another rate is let go.
            if c.rate() != voice.format.rate() {
                c.recorded.clear();
            }
            c.encoder = VoiceEncoder::new(voice);
            c.decoder = VoiceDecoder::new(voice.format);
            c.tone.format = voice.format;
            c.heard_until = None;
        }
        println!("  [call {}] voice in {} at {} Hz", short(call_id), voice.format.name(), voice.format.rate().hz());
    }

    fn call_media_close(&self, call_id: &str) {
        let Some(c) = self.calls.lock().unwrap_or_else(|e| e.into_inner()).remove(call_id) else {
            return;
        };
        println!(
            "  [call {}] audio closed, {:.1}s received",
            short(call_id),
            c.frames as f64 * 0.02
        );
        if let (Some(dir), false) = (&self.record_dir, c.recorded.is_empty()) {
            let name: String = call_id
                .chars()
                .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
                .collect();
            let path = dir.join(format!("{name}.wav"));
            match write_wav(&path, c.rate().hz(), &c.recorded) {
                Ok(()) => println!("  [call {}] recording: {}", short(call_id), path.display()),
                Err(e) => println!("  [call {}] recording failed: {e}", short(call_id)),
            }
        }
    }

    /// A packet from the network, decoded as it comes (the console plays nothing, and needs
    /// no buffer to play from): its frames, and before them what the time since the last
    /// packet asks for, comfort noise for a pause and made-up sound for a packet that is
    /// missing. What is made up for a missing packet has this one to go by: it is the one
    /// that follows the loss.
    fn downlink(&self, call_id: &str, packet: &VoicePacket) {
        let mut calls = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        let Some(c) = calls.get_mut(call_id).filter(|c| c.decoder.format() == packet.format) else {
            return;
        };
        let recording = self.record_dir.is_some();
        let step = c.rate().samples_per_20ms() as u32;
        let gap = c.heard_until.map_or(0, |until| packet.timestamp.wrapping_sub(until) / step);
        let frames = VoiceDecoder::frames(packet.format, &packet.payload).0;
        if (1..=250).contains(&gap) {
            for more in (0..gap as usize).rev() {
                match c.decoder.paused() {
                    true => c.decoder.idle(&mut c.pcm),
                    false => c.decoder.conceal(frames.first().map(|next| (next, more)), &mut c.pcm),
                }
                c.hear(recording);
            }
        }
        for frame in &frames {
            c.decoder.decode(frame, &mut c.pcm);
            c.hear(recording);
        }
        c.heard_until = Some(packet.timestamp.wrapping_add(frames.len() as u32 * step));
    }
}

fn print_status(s: &EngineSnapshot) {
    if !s.hardware_model.is_empty() {
        println!("device: {}", s.hardware_model);
    }
    let active = s.card_slot.active_iccid();
    println!(
        "card: slot {:?}, active {}, home {}{}, {}{}",
        match &s.card_slot {
            telrio_proto::CardSlot::NoHardware => "no_hardware",
            telrio_proto::CardSlot::Empty => "empty",
            telrio_proto::CardSlot::Fault { .. } => "fault",
            telrio_proto::CardSlot::Probing => "probing",
            telrio_proto::CardSlot::Physical { .. } => "physical",
            telrio_proto::CardSlot::Euicc { .. } => "euicc",
        },
        if active.is_empty() { "none" } else { active },
        if s.home_iccid.is_empty() { "none" } else { &s.home_iccid },
        if s.home_volte { " (VoLTE)" } else { "" },
        if s.has_cellular { "modem with baseband" } else { "card reader" },
        if s.flight_mode {
            ", flight mode"
        } else if s.cellular_roaming {
            ", roaming"
        } else {
            ""
        },
    );
    for p in s.card_slot.profiles() {
        println!(
            "  profile {} {} {} {}{}",
            p.iccid,
            p.provider,
            p.name,
            p.number,
            if p.enabled { " [enabled]" } else { "" }
        );
    }
    for l in &s.lines {
        print_line(l);
    }
    for c in &s.calls {
        print_call(c);
    }
}

fn print_line(l: &telrio_proto::SimLineStatus) {
    // The access the line is on, and where it stands with the one chosen for it when that
    // is the other.
    let access = if l.mode == l.access {
        l.access.name().to_string()
    } else if l.mode_unavailable.is_empty() {
        format!("{} (on its way to {})", l.access.name(), l.mode.name())
    } else {
        format!("{} ({} cannot be had: {})", l.access.name(), l.mode.name(), l.mode_unavailable)
    };
    println!(
        "line {}: {} imsi {} number {} {} {}",
        l.slot_index,
        if l.iccid.is_empty() { "(present SIM)" } else { &l.iccid },
        if l.imsi.is_empty() { "?" } else { &l.imsi },
        if l.number.is_empty() { "?" } else { &l.number },
        access,
        if l.registered {
            "REGISTERED".to_string()
        } else if l.last_error.is_empty() {
            format!("not registered ({:?})", l.stage)
        } else {
            format!("not registered ({:?}): {}", l.stage, l.last_error)
        }
    );
}

fn print_call(c: &telrio_proto::ActiveCallInfo) {
    println!(
        "call {} on line {}: {} {} {:?} {}",
        c.call_id,
        c.slot_index,
        if c.direction == CallDirection::Outbound { "to" } else { "from" },
        c.peer_number,
        c.phase,
        c.voice.map_or("", |voice| voice.format.name())
    );
}

/// Print what changed between two snapshots.
fn print_changes(old: &EngineSnapshot, new: &EngineSnapshot) {
    for l in &new.lines {
        let before = old.lines.iter().find(|o| o.slot_index == l.slot_index);
        if before != Some(l) {
            print_line(l);
        }
    }
    for c in &new.calls {
        let before = old.calls.iter().find(|o| o.call_id == c.call_id);
        if before.map(|o| o.phase) != Some(c.phase) {
            print_call(c);
        }
    }
    for c in &old.calls {
        if !new.calls.iter().any(|n| n.call_id == c.call_id) {
            println!("call {} ended", c.call_id);
        }
    }
    let old_active = old.card_slot.active_iccid();
    let new_active = new.card_slot.active_iccid();
    if old_active != new_active {
        if new_active.is_empty() {
            println!("card: slot is now {:?}", new.card_slot);
        } else {
            println!("card: active card/profile is now {new_active}");
        }
    }
}

/// Take the next whitespace-separated word off the front of `rest`.
fn word<'a>(rest: &mut &'a str) -> &'a str {
    let s = rest.trim_start();
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    *rest = &s[end..];
    &s[..end]
}

/// Run one command. `false` ends the console.
async fn exec(engine: &Engine, media: &ConsoleMedia, line: &str) -> bool {
    let mut rest = line;
    let cmd = word(&mut rest);
    let snap = engine.snapshot().borrow().clone();
    // A call is named by its id or by the slot of the line it is on; with neither, the first one.
    let call_or = |given: &str, ringing_only: bool| -> String {
        let slot = given.parse::<u8>().ok();
        if !given.is_empty() && slot.is_none() {
            return given.to_string();
        }
        snap.calls
            .iter()
            .find(|c| match slot {
                Some(s) => c.slot_index == s,
                None => !ringing_only || c.direction == CallDirection::Inbound,
            })
            .map(|c| c.call_id.clone())
            .unwrap_or_default()
    };
    let on_off = |v: &str| match v {
        "on" | "1" | "true" => Some(true),
        "off" | "0" | "false" => Some(false),
        _ => None,
    };

    let req = match cmd {
        "" => return true,
        "quit" | "exit" => return false,
        "help" | "?" => {
            println!("{HELP}");
            return true;
        }
        "status" => {
            print_status(&snap);
            return true;
        }
        "sleep" => {
            let secs: u64 = word(&mut rest).parse().unwrap_or(1);
            tokio::time::sleep(Duration::from_secs(secs)).await;
            return true;
        }
        "wait" => {
            let secs: u64 = word(&mut rest).parse().unwrap_or(120);
            let mut rx = engine.snapshot();
            let all_up = async {
                loop {
                    {
                        let s = rx.borrow_and_update();
                        if !s.lines.is_empty() && s.lines.iter().all(|l| l.registered) {
                            return;
                        }
                    }
                    if rx.changed().await.is_err() {
                        return;
                    }
                }
            };
            if tokio::time::timeout(Duration::from_secs(secs), all_up).await.is_err() {
                println!("wait: not every line registered within {secs}s");
            }
            return true;
        }
        "log" => {
            match word(&mut rest).parse::<log::LevelFilter>() {
                Ok(level) => log::set_max_level(level),
                Err(_) => println!("usage: log error|warn|info|debug|trace"),
            }
            return true;
        }
        "tone" => {
            match on_off(word(&mut rest)) {
                Some(on) => media.tone.store(on, Ordering::Relaxed),
                None => println!("usage: tone on|off"),
            }
            return true;
        }
        "sms" => {
            let (slot, to) = (word(&mut rest), word(&mut rest));
            EngineRequest::SendSms {
                slot_selector: slot.to_string(),
                to: to.to_string(),
                text: rest.trim().to_string(),
            }
        }
        "dial" => {
            let (slot, number) = (word(&mut rest), word(&mut rest));
            EngineRequest::Dial {
                slot_selector: slot.to_string(),
                number: number.to_string(),
            }
        }
        "answer" => EngineRequest::Answer {
            call_id: call_or(word(&mut rest), true),
        },
        "hangup" => EngineRequest::Hangup {
            call_id: call_or(word(&mut rest), false),
        },
        "dtmf" => {
            let digits = word(&mut rest).to_string();
            let call_id = call_or(word(&mut rest), false);
            for digit in digits.chars() {
                let req = EngineRequest::Dtmf {
                    call_id: call_id.clone(),
                    digit,
                };
                if let Err(e) = engine.request(req).await {
                    println!("error: {e}");
                    return true;
                }
            }
            println!("ok");
            return true;
        }
        "mode" => {
            let iccid = word(&mut rest).to_string();
            let mode = match word(&mut rest) {
                "off" => LineAccessMode::Off,
                "vowifi" => LineAccessMode::Vowifi,
                "volte" => LineAccessMode::Volte,
                _ => {
                    println!("usage: mode <iccid> off|vowifi|volte");
                    return true;
                }
            };
            EngineRequest::SetLineMode { iccid, mode }
        }
        "home" => EngineRequest::Esim(EsimOp::Switch {
            iccid: word(&mut rest).to_string(),
        }),
        "esim" => match word(&mut rest) {
            "preview" => {
                match ActivationCode::parse(word(&mut rest)) {
                    Ok(code) => match engine.preview_esim(code.clone()).await {
                        Ok(p) => println!(
                            "ok: provider='{}' name='{}' iccid={} smdp={} cc_required={}",
                            p.provider, p.profile_name, p.iccid, code.smdp(), p.confirmation_code_required
                        ),
                        Err(e) => println!("error: {e}"),
                    },
                    Err(e) => println!("error: {e}"),
                }
                return true;
            }
            "install" => {
                let raw = word(&mut rest);
                let cc = (!rest.trim().is_empty()).then(|| rest.trim().to_string());
                match ActivationCode::parse(raw) {
                    Ok(activation_code) => EngineRequest::Esim(EsimOp::Install {
                        activation_code,
                        expected_eid: snap.card_slot.eid().unwrap_or_default().to_owned(),
                        expected_iccid: String::new(),
                        confirmation_code: cc,
                    }),
                    Err(e) => {
                        println!("error: {e}");
                        return true;
                    }
                }
            }
            "rename" => {
                let iccid = word(&mut rest).to_string();
                if iccid.is_empty() {
                    println!("usage: esim rename <iccid> [name]");
                    return true;
                }
                EngineRequest::Esim(EsimOp::Rename {
                    iccid,
                    nickname: rest.trim().to_string(),
                })
            }
            "delete" => {
                let iccid = word(&mut rest).to_string();
                if iccid.is_empty() {
                    println!("usage: esim delete <iccid>");
                    return true;
                }
                EngineRequest::Esim(EsimOp::Delete { iccid })
            }
            _ => {
                println!("usage: esim preview|install|rename|delete ...");
                return true;
            }
        },
        "flight" => match on_off(word(&mut rest)) {
            Some(on) => EngineRequest::SetFlightMode { on },
            None => {
                println!("usage: flight on|off");
                return true;
            }
        },
        "reconnect" => EngineRequest::Reconnect {
            selector: word(&mut rest).to_string(),
        },
        "refresh" => EngineRequest::Refresh {
            selector: word(&mut rest).to_string(),
        },
        other => {
            println!("unknown command '{other}' (try `help`)");
            return true;
        }
    };
    match engine.request(req).await {
        Ok(msg) => println!("ok: {msg}"),
        Err(e) => println!("error: {e}"),
    }
    true
}

/// Run the engine with a terminal as its only client, until `quit`, end of input or `shutdown`.
pub async fn run_console(cfg: EngineConfig, record_dir: Option<PathBuf>, mut shutdown: watch::Receiver<bool>) {
    if let Some(dir) = &record_dir {
        let _ = std::fs::create_dir_all(dir);
    }
    let media = Arc::new(ConsoleMedia {
        calls: Mutex::new(HashMap::new()),
        tone: Arc::new(AtomicBool::new(true)),
        record_dir,
    });
    let mut history = crate::history::History::open(&cfg.state_dir);
    let (engine, mut records) = Engine::start(cfg, Arc::clone(&media) as Arc<dyn MediaSink>).await;
    // The console speaks on its own clock, as whoever has a call does.
    let speaking = Arc::clone(&media);
    let speaker = tokio::spawn(async move {
        let mut clock = tokio::time::interval(Duration::from_millis(20));
        loop {
            clock.tick().await;
            speaking.tick();
        }
    });

    let mut snap_rx = engine.snapshot();
    let printer = tokio::spawn(async move {
        let mut last = snap_rx.borrow_and_update().clone();
        let mut snapshots_open = true;
        loop {
            tokio::select! {
                changed = snap_rx.changed(), if snapshots_open => {
                    if changed.is_err() {
                        snapshots_open = false;
                        continue;
                    }
                    let snap = snap_rx.borrow_and_update().clone();
                    print_changes(&last, &snap);
                    last = snap;
                }
                record = records.recv() => match record {
                    None => break,
                    Some(EngineRecord::Sms(r)) => {
                        let Some(r) = history.add_sms(r) else { continue; };
                        println!(
                        "SMS {} {} ({}): {}",
                        if r.direction == SmsDirection::In { "from" } else { "to" },
                        r.peer_number,
                        r.line_label,
                        r.text
                    );
                    },
                    Some(EngineRecord::Call(r)) => {
                        let Some(r) = history.add_call(r) else { continue; };
                        println!(
                        "call log: {} {} ({}), {}",
                        if r.direction == CallDirection::Outbound { "to" } else { "from" },
                        r.peer_number,
                        r.line_label,
                        if r.answered { format!("{}s", r.duration_sec) } else { "unanswered".to_string() }
                    );
                    },
                },
            }
        }
    });

    // Blocking stdin stays on its own thread; end of input ends the console.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<String>(16);
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else {
                break;
            };
            if cmd_tx.blocking_send(line).is_err() {
                break;
            }
        }
    });

    println!("telrio console: `help` lists the commands");
    loop {
        let line = tokio::select! {
            _ = shutdown.changed() => break,
            line = cmd_rx.recv() => match line {
                Some(l) => l,
                None => break,
            },
        };
        let keep_going = tokio::select! {
            _ = shutdown.changed() => false,
            keep = exec(&engine, &media, line.trim()) => keep,
        };
        if !keep_going {
            break;
        }
    }

    println!("leaving: de-registering lines");
    speaker.abort();
    engine.shutdown().await;
    let _ = printer.await;
}
