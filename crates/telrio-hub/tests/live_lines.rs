use std::sync::Arc;
use std::time::Duration;

use telrio_core::{ClientEvent, ConnectionState, LineTone, TelrioClient, UiSnapshot};
use telrio_proto::{
    CallDirection, CallPhase, ClientPlatform, HubEndpoint, LineAccess, LineAccessMode, LineStage, SimLineStatus,
    SmsDirection,
};

async fn live_pair() -> (Arc<TelrioClient>, String, SimLineStatus, SimLineStatus) {
    let required = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("set {name} explicitly for a live test"));
    let device = required("TELRIO_LIVE_DEVICE");
    let from = required("TELRIO_LIVE_FROM");
    let to = required("TELRIO_LIVE_TO");
    assert!(from != to && [&from, &to].iter().all(|number| {
        number.starts_with('+') && telrio_proto::sanitize_phone_recipient(number).as_ref() == Some(number)
    }), "provide two distinct international numbers");
    let hub = HubEndpoint::parse(&required("TELRIO_LIVE_HUB")).expect("invalid TELRIO_LIVE_HUB");
    let client = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), None, ClientPlatform::Cli);
    client.connect(hub, &required("TELRIO_CLIENT_TOKEN"), Some("LiveVerifier"));
    let (from, to) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let view = client.snapshot();
            if let Some(node) = view.devices.iter().find(|node| node.device_id == device && node.online) {
                assert!(node.active_calls.is_empty(), "device already has a call");
                let unique = |number: &str| {
                    let mut matches = node.lines.iter().filter(|line| line.number == number);
                    let line = matches.next()?;
                    assert!(matches.next().is_none(), "ambiguous phone number");
                    (line.registered && !line.iccid.is_empty()).then(|| line.clone())
                };
                if let (Some(source), Some(target)) = (unique(&from), unique(&to)) {
                    assert!(source.iccid != target.iccid, "same SIM");
                    break (source, target);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("the requested lines were not both registered on the selected node");
    (client, device, from, to)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "sends one real SMS between two explicitly named lines"]
async fn live_sms_between_the_nodes_own_lines() {
    let (client, device, from, to) = live_pair().await;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let text = format!("Telrio live check {stamp}");
    let started = std::time::Instant::now();
    let request = client.send_sms(&device, &from.iccid, &to.number, &text);

    let (sent_after, received_after) = tokio::time::timeout(Duration::from_secs(90), async {
        let mut sent_after = None;
        let mut received_after = None;
        let mut confirmed = false;
        loop {
            for event in client.drain_events() {
                if let ClientEvent::CommandFeedback { req_id, ok, message, .. } = event {
                    if req_id == request {
                        assert!(ok, "SMS rejected or outcome unknown ({message}); check the node before retrying");
                        confirmed = true;
                    }
                }
            }
            let view = client.snapshot();
            let has = |line: &SimLineStatus, direction: SmsDirection, peer: &str| {
                view.sms_records.iter().any(|record| record.device_id == device && record.line_iccid == line.iccid
                    && record.peer_number == peer && record.direction == direction && record.text == text)
            };
            if sent_after.is_none() && has(&from, SmsDirection::Out, &to.number) {
                sent_after = Some(started.elapsed());
            }
            if received_after.is_none() && has(&to, SmsDirection::In, &from.number) {
                received_after = Some(started.elapsed());
            }
            if let (true, Some(sent), Some(received)) = (confirmed, sent_after, received_after) {
                break (sent, received);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the text did not come back as sent on one line and received on the other within 90s");
    println!("LIVE_SMS sent_after={sent_after:.1?} received_after={received_after:.1?}");

    client.shutdown();
}

/// A call from `from` to `to`, two lines of the live node, with both ends held by `client`:
/// dialled, answered when it rings, and the calling leg in front once both legs are active.
/// The ids of the two legs (the calling one first) and how the calling leg's voice is coded.
async fn place_loop_call(
    client: &TelrioClient,
    device: &str,
    from: &SimLineStatus,
    to: &SimLineStatus,
) -> (String, Option<String>, Result<Option<telrio_proto::LineVoice>, &'static str>) {
    let started = std::time::Instant::now();
    let dial_req = client.dial(device, &from.iccid, &to.number);
    let mut outbound = None;
    let mut inbound = None;
    let mut answer_req = None;
    let peer_audio = |view: &telrio_core::UiSnapshot| {
        let mut peer = telrio_core::ClientState::load(None, ClientPlatform::Macos);
        peer.set_connection(ConnectionState::Connected { demo_mode: false });
        peer.replace_all_devices(view.devices.to_vec());
        peer.audio_mode()
    };
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            for event in client.drain_events() {
                if let ClientEvent::CommandFeedback { req_id, ok, message, .. } = event {
                    if req_id == dial_req && ok {
                        outbound = Some(message);
                    } else if !ok && (req_id == dial_req || Some(req_id) == answer_req) {
                        return Err("dial or answer failed");
                    }
                }
            }
            let view = client.snapshot();
            let node = view.devices.iter().find(|node| node.device_id == device && node.online)
                .ok_or("node went offline")?;
            if let Some(out_id) = &outbound {
                let outgoing = node.active_calls.iter().find(|call| call.call_id == *out_id
                    && call.direction == CallDirection::Outbound && call.line_iccid == from.iccid
                    && call.peer_number == to.number).ok_or("outgoing leg ended or mismatched")?;
                let incoming = node.active_calls.iter().find(|call| call.direction == CallDirection::Inbound
                    && call.line_iccid == to.iccid && call.peer_number == from.number);
                if let Some(leg) = incoming {
                    if inbound.is_none() && leg.phase == CallPhase::Ringing && leg.claimed_by_client_id.is_none() {
                        inbound = Some(leg.call_id.clone());
                        if peer_audio(&view) != telrio_core::AudioMode::Ringing {
                            return Err("peer did not ring");
                        }
                        println!("LIVE_RINGING after={:.2?}", started.elapsed());
                        answer_req = Some(client.answer_call(device, &leg.call_id));
                    }
                    if inbound.as_ref() == Some(&leg.call_id) && leg.phase == CallPhase::Active
                        && outgoing.phase == CallPhase::Active && node.active_calls.len() == 2
                    {
                        if peer_audio(&view) != telrio_core::AudioMode::Idle {
                            return Err("peer kept ringing after answer");
                        }
                        println!("LIVE_ACTIVE after={:.2?}", started.elapsed());
                        client.focus_call(device, out_id);
                        return Ok(outgoing.voice);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap_or(Err("call setup timed out"));
    (outbound.unwrap_or_else(|| format!("pending-dial-{dial_req}")), inbound, result)
}

/// Both legs of a loop call are hung up: the calling one, and the called one if the network
/// does not end it by itself.
async fn end_loop_call(client: &TelrioClient, device: &str, outgoing_id: &str, inbound: Option<&String>) {
    client.hangup_call(device, outgoing_id);
    let mut inbound_hangup = false;
    let hangup = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let view = client.snapshot();
            if let Some(node) = view.devices.iter().find(|node| node.device_id == device && node.online) {
                let incoming = node.active_calls.iter().find(|call| Some(&call.call_id) == inbound);
                if incoming.is_none() && !node.active_calls.iter().any(|call| call.call_id == outgoing_id) {
                    break;
                }
                if let Some(leg) = incoming {
                    if !inbound_hangup && hangup.elapsed() > Duration::from_secs(2) {
                        client.hangup_call(device, &leg.call_id);
                        inbound_hangup = true;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("node did not confirm call teardown");
    println!("LIVE_ENDED after={:.2?} separate_inbound_hangup={inbound_hangup}", hangup.elapsed());
}

/// A call from one of the live node's lines to another of its own, both ends held by one
/// client: what goes into the microphone crosses the carrier's network and comes back out of
/// the loudspeaker. A tone must come through, a pause must be filled (the node does not
/// transmit it: the far leg's decoder makes the comfort noise), and the tone must be back
/// when the pause ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "places one real call between two explicitly named lines"]
async fn live_call_between_the_nodes_own_lines() {
    let (client, device, from, to) = live_pair().await;
    let (outgoing_id, inbound, result) = place_loop_call(&client, &device, &from, &to).await;
    let mut heard = None;
    if result.is_ok() {
        heard = Some(play_loop_audio(&client).await);
    }
    end_loop_call(&client, &device, &outgoing_id, inbound.as_ref()).await;
    client.shutdown();
    let voice = result.expect("live call failed");
    let (heard, p2p_rtt) = heard.unwrap();

    // Frame by frame (the path loses packets, and what is made up for them keeps no phase): the
    // share of 20 ms frames that carry the 440 Hz tone, and the share in which anything at all
    // is heard.
    let tone_level = |frame: &[i16]| {
        let (mut re, mut im) = (0.0f64, 0.0f64);
        for (i, &s) in frame.iter().enumerate() {
            let phase = std::f64::consts::TAU * 440.0 * i as f64 / 16_000.0;
            re += f64::from(s) * phase.cos();
            im += f64::from(s) * phase.sin();
        }
        2.0 * (re * re + im * im).sqrt() / frame.len() as f64
    };
    let share = |pcm: &[i16], test: &dyn Fn(&[i16]) -> bool| {
        pcm.chunks(320).filter(|f| test(f)).count() * 100 / pcm.chunks(320).count()
    };
    let with_tone = |pcm: &[i16]| share(pcm, &|f| tone_level(f) > 1_500.0);
    let sounding = |pcm: &[i16]| share(pcm, &|f| f.iter().any(|s| s.unsigned_abs() >= 2));

    // The first second of each stretch is left out: the path through the network takes time.
    let (tone_1, pause, tone_2) = (&heard[0][16_000..], &heard[1][16_000..], &heard[2][16_000..]);
    let mut levels: Vec<u32> = tone_1.chunks(320).map(|f| tone_level(f) as u32).collect();
    levels.sort_unstable();
    println!(
        "LIVE_LOOP voice={voice:?} p2p_rtt={p2p_rtt:?} tone_1: {}% of frames (median level {}) \
         pause: tone {}% peak {} sounding {}% tone_2: {}%",
        with_tone(tone_1),
        levels[levels.len() / 2],
        with_tone(pause),
        pause.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0),
        sounding(pause),
        with_tone(tone_2),
    );
    assert!(with_tone(tone_1) >= 50, "the tone did not come back");
    assert!(with_tone(pause) <= 5, "the tone was still heard in the pause");
    assert!(sounding(pause) >= 90, "the pause was not filled with comfort noise");
    assert!(with_tone(tone_2) >= 50, "the tone did not come back after the pause");
}

/// Sound as a WAV file holds it: 16 kHz, one channel, 16 bits.
fn read_wav(path: &std::path::Path) -> Vec<i16> {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let at = |of: usize| u32::from_le_bytes(bytes[of..of + 4].try_into().unwrap()) as usize;
    assert!(&bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE", "{}: not a WAV file", path.display());
    let mut chunk = 12;
    while chunk + 8 <= bytes.len() {
        let (id, len) = (&bytes[chunk..chunk + 4], at(chunk + 4));
        if id == b"fmt " {
            let (channels, rate, bits) = (bytes[chunk + 10], at(chunk + 12), bytes[chunk + 22]);
            assert_eq!((channels, rate, bits), (1, 16_000, 16), "{}: 16 kHz mono 16-bit wanted", path.display());
        } else if id == b"data" {
            let data = &bytes[chunk + 8..(chunk + 8 + len).min(bytes.len())];
            return data.as_chunks::<2>().0.iter().map(|s| i16::from_le_bytes(*s)).collect();
        }
        chunk += 8 + len + len % 2;
    }
    panic!("{}: no sound in it", path.display());
}

fn write_wav(path: &std::path::Path, pcm: &[i16]) {
    let mut bytes = Vec::with_capacity(44 + pcm.len() * 2);
    let data = (pcm.len() * 2) as u32;
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&(36 + data).to_le_bytes());
    bytes.extend_from_slice(b"WAVEfmt ");
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&16_000u32.to_le_bytes());
    bytes.extend_from_slice(&32_000u32.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&16u16.to_le_bytes());
    bytes.extend_from_slice(b"data");
    bytes.extend_from_slice(&data.to_le_bytes());
    pcm.iter().for_each(|s| bytes.extend_from_slice(&s.to_le_bytes()));
    std::fs::write(path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}

/// `speech` goes into the microphone, 20 ms at a time, and what the loudspeaker plays
/// meanwhile comes back. Every packet of the call that is played is written to `trace` as
/// it comes (`V`, with its time in ms, whether it came with the packet after its own, its
/// marker, sequence number, timestamp, payload type and payload), and so is every turn of the
/// loudspeaker (`P`), in the order they happened: read back in that order, the file is the
/// call's voice as this end had it.
async fn record_voice(client: &TelrioClient, speech: &[i16], trace: &std::path::Path) -> Vec<i16> {
    use std::io::Write;
    let file = std::fs::File::create(trace).unwrap_or_else(|e| panic!("{}: {e}", trace.display()));
    let lines = Arc::new(std::sync::Mutex::new(std::io::BufWriter::new(file)));
    let tap = Arc::clone(&lines);
    client.tap_voice(Some(Box::new(move |packet, copy, now_ms| {
        let payload: String = packet.payload.iter().map(|byte| format!("{byte:02x}")).collect();
        let _ = writeln!(
            tap.lock().unwrap(),
            "V {now_ms} {} {} {} {} {} {payload}",
            u8::from(copy),
            u8::from(packet.marker),
            packet.seq,
            packet.timestamp,
            packet.format.payload_type(),
        );
    })));
    let mut heard = Vec::with_capacity(speech.len() + 2 * 16_000);
    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    // What was said last is still on its way when the speech ends: two seconds more.
    let quiet = [0i16; 320];
    for frame in speech.as_chunks::<320>().0.iter().chain(std::iter::repeat_n(&quiet, 100)) {
        ticker.tick().await;
        client.push_mic_pcm(frame, 16_000);
        let mut speaker = [0i16; 320];
        let _ = writeln!(lines.lock().unwrap(), "P");
        client.pull_speaker_pcm(&mut speaker, 16_000);
        heard.extend_from_slice(&speaker);
    }
    client.tap_voice(None);
    lines.lock().unwrap().flush().unwrap();
    heard
}

/// The voice of a live call as it arrives. A call from one of the node's lines to another,
/// both ends held by one client; the speech of a file goes into the calling leg and is
/// recorded as it comes out of the called one, and then the other way round. What is kept
/// (in the directory `TELRIO_LIVE_TRACE`) is every packet with the time it came, and the
/// sound the loudspeaker made of them: the first to try another way of playing them on, the
/// second to hear what this way makes of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "places one real call between two explicitly named lines and records what arrives"]
async fn live_voice_between_the_nodes_own_lines() {
    let required = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("set {name} explicitly for a live test"));
    let speech = read_wav(std::path::Path::new(&required("TELRIO_LIVE_SPEECH")));
    let into = std::path::PathBuf::from(required("TELRIO_LIVE_TRACE"));
    std::fs::create_dir_all(&into).unwrap();
    let (client, device, from, to) = live_pair().await;
    let (outgoing_id, inbound, result) = place_loop_call(&client, &device, &from, &to).await;
    if let (Ok(voice), Some(inbound_id)) = (&result, &inbound) {
        println!("LIVE_VOICE voice={voice:?}");
        // The calling leg speaks and the called one is heard, then the other way round.
        for (name, front) in [("called", &outgoing_id), ("calling", inbound_id)] {
            client.focus_call(&device, front);
            tokio::time::sleep(Duration::from_millis(500)).await;
            let heard = record_voice(&client, &speech, &into.join(format!("{name}.trace"))).await;
            write_wav(&into.join(format!("{name}.wav")), &heard);
            println!("LIVE_VOICE heard at the {name} leg: {} s, p2p_rtt={:?}", heard.len() / 16_000, client.snapshot().active_call.and_then(|call| call.direct_rtt_ms()));
        }
    }
    end_loop_call(&client, &device, &outgoing_id, inbound.as_ref()).await;
    client.shutdown();
    result.expect("live call failed");
}

async fn play_loop_audio(client: &TelrioClient) -> (Vec<Vec<i16>>, Option<u32>) {
    let mut seed = 0x2545_F491u32;
    let mut heard = Vec::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    for (tone, ticks) in [(true, 150usize), (false, 200), (true, 100)] {
        let mut stretch = Vec::with_capacity(ticks * 320);
        for tick in 0..ticks {
            ticker.tick().await;
            let mic: [i16; 320] = std::array::from_fn(|sample| {
                if tone {
                    let time = (tick * 320 + sample) as f64 / 16_000.0;
                    (9_000.0 * (std::f64::consts::TAU * 440.0 * time).sin()).round() as i16
                } else {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    (seed % 61) as i16 - 30
                }
            });
            client.push_mic_pcm(&mic, 16_000);
            let mut speaker = [0i16; 320];
            client.pull_speaker_pcm(&mut speaker, 16_000);
            stretch.extend_from_slice(&speaker);
        }
        heard.push(stretch);
    }
    (heard, client.snapshot().active_call.and_then(|call| call.direct_rtt_ms()))
}

/// What a client is shown while a live node's lines bring themselves up: every change of a
/// line's stage, with the words and the tone the card rows of all platforms are drawn from.
/// Start it, then the node; it ends once every line has been registered for a few seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "watches the lines of a live node come up"]
async fn live_stages_of_the_nodes_lines() {
    let required = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("set {name} explicitly for a live test"));
    let device = required("TELRIO_LIVE_DEVICE");
    let hub = HubEndpoint::parse(&required("TELRIO_LIVE_HUB")).expect("invalid TELRIO_LIVE_HUB");
    let watch_secs = std::env::var("TELRIO_LIVE_WATCH_SECS").ok().and_then(|secs| secs.parse().ok()).unwrap_or(300);
    let client = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), None, ClientPlatform::Cli);
    client.connect(hub, &required("TELRIO_CLIENT_TOKEN"), Some("LiveVerifier"));

    let started = std::time::Instant::now();
    let mut shown: Vec<String> = Vec::new();
    let mut all_ready_since = None;
    let came_up = tokio::time::timeout(Duration::from_secs(watch_secs), async {
        loop {
            let view = client.snapshot();
            let node = view.devices.iter().find(|node| node.device_id == device && node.online);
            let rows: Vec<String> = node.map(|node| {
                let cards = telrio_core::project_cards(node);
                node.lines.iter().map(|line| {
                    let row = cards.cards.iter().find(|row| row.iccid == line.iccid);
                    let (status, tone, detail) = row.map_or(("no row", None, ""), |row| {
                        (row.status.as_str(), Some(row.tone), row.detail.as_str())
                    });
                    let tail = &line.iccid[line.iccid.len().saturating_sub(4)..];
                    format!("{tail} {:?} | {status} | {tone:?} | {detail}", line.stage)
                }).collect()
            }).unwrap_or_default();
            if rows != shown {
                for row in rows.iter().filter(|row| !shown.contains(row)) {
                    println!("LIVE_STAGE {:6.1}s {row}", started.elapsed().as_secs_f32());
                }
                shown = rows;
            }
            let all_ready = node.is_some_and(|node| !node.lines.is_empty() && node.lines.iter().all(|line| line.registered));
            match (all_ready, all_ready_since) {
                (true, None) => all_ready_since = Some(std::time::Instant::now()),
                (true, Some(since)) if since.elapsed() >= Duration::from_secs(5) => break,
                (false, _) => all_ready_since = None,
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await;
    client.shutdown();
    came_up.unwrap_or_else(|_| panic!("not every line was registered within {watch_secs}s"));
}

/// What a client shows of the card a node's modem attaches with: its row as every platform
/// draws it (a command for the card that waits for its answer stands in the place of the
/// line's own words meanwhile), the choice its list shows as made, and the radio beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CardShown {
    /// The line's stage and the access it is on; `None` for a card without a line.
    line: Option<(LineStage, LineAccess)>,
    chosen: LineAccessMode,
    volte_offered: bool,
    status: String,
    tone: LineTone,
    detail: String,
    radio_on: bool,
    baseband: String,
    /// The modem is registered on its cellular network.
    cellular: bool,
    /// Every line of the node is registered and the card is on its home profile: nothing
    /// else is going on that a change of access would have to wait for.
    at_rest: bool,
}

impl CardShown {
    /// Registered on `access`, with that the chosen one and nothing under way.
    fn settled_on(&self, access: LineAccess) -> bool {
        self.tone == LineTone::Ready && self.line.is_some_and(|(_, on)| on == access) && self.chosen == access.into()
    }

    fn line(&self) -> String {
        let chosen = self.chosen.as_str();
        let offered = if self.volte_offered { "" } else { " (no VoLTE to choose)" };
        let radio = if self.radio_on { "on" } else { "off" };
        let at = self.line.map_or("no line".to_string(), |(stage, access)| format!("{stage:?} on {}", access.name()));
        format!(
            "[{chosen}{offered}] {} | {:?} | {} | radio {radio}, {} | {at}",
            self.status, self.tone, self.detail, self.baseband
        )
    }
}

fn home_card_shown(view: &UiSnapshot, device: &str) -> Option<(String, CardShown)> {
    let node = view.devices.iter().find(|node| node.device_id == device && node.online)?;
    let cards = telrio_core::project_cards(node);
    let row = cards.cards.iter().find(|row| row.is_current)?;
    let line = node.lines.iter().find(|line| line.iccid == row.iccid);
    let op = view.pending_card_op.as_ref().filter(|op| op.device_id == device && op.iccid == row.iccid);
    let shown = CardShown {
        line: line.map(|line| (line.stage, line.access)),
        chosen: op.and_then(|op| op.mode).unwrap_or(row.mode),
        volte_offered: row.can_volte,
        status: op.map_or_else(|| row.status.clone(), |op| op.status_label.clone()),
        tone: if op.is_some() { LineTone::Pending } else { row.tone },
        detail: if op.is_some() { String::new() } else { row.detail.clone() },
        radio_on: !node.flight_mode,
        cellular: node.cellular_service,
        at_rest: !cards.temporarily_borrowing_card && node.lines.iter().all(|line| line.registered),
        baseband: cards.baseband_label,
    };
    Some((row.iccid.clone(), shown))
}

/// The home line of a live node through every change of its access, as a client shows it: to
/// VoLTE, back to VoWiFi, to VoLTE again and the radio switched off under it, and VoLTE asked
/// for with the radio off. Each change must read as one thing from the moment it is asked for
/// until the line is there: the choice shown is the one made, nothing says "ready" on the way,
/// and nothing fails. Registers and nothing more: no call, no text. It leaves the node as it
/// asks to find it, the radio off and the line on VoWiFi.
///
/// With `TELRIO_LIVE_EAGER` set, VoLTE is chosen the moment the radio is switched on, before
/// the modem has found its network: the line may then say that VoLTE cannot be had yet and
/// stay ready where it is, and has to go as soon as the modem is registered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "moves a live node's home line between VoWiFi and VoLTE and switches its radio"]
async fn live_access_changes_of_the_home_line() {
    let required = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("set {name} explicitly for a live test"));
    let device = required("TELRIO_LIVE_DEVICE");
    let hub = HubEndpoint::parse(&required("TELRIO_LIVE_HUB")).expect("invalid TELRIO_LIVE_HUB");
    if let Ok(tag) = std::env::var("TELRIO_LIVE_LANG") {
        telrio_core::text::set_lang(telrio_core::text::Lang::from_tag(&tag));
    }
    let eager = std::env::var("TELRIO_LIVE_EAGER").is_ok_and(|set| !set.is_empty());
    let client = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), None, ClientPlatform::Cli);
    client.connect(hub, &required("TELRIO_CLIENT_TOKEN"), Some("LiveVerifier"));
    let started = std::time::Instant::now();

    // Everything the card shows from now until `done` holds, in order and without repeats.
    let watch = |step: &'static str, secs: u64, done: &'static (dyn Fn(&CardShown) -> bool + Sync)| {
        let (client, device) = (&client, &device);
        async move {
            let mut seen: Vec<CardShown> = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(secs);
            loop {
                if let Some((_, shown)) = home_card_shown(&client.snapshot(), device) {
                    if seen.last() != Some(&shown) {
                        println!("LIVE_ACCESS {:6.1}s {step}: {}", started.elapsed().as_secs_f32(), shown.line());
                        seen.push(shown);
                    }
                    if seen.last().is_some_and(done) {
                        return Ok(seen);
                    }
                }
                if std::time::Instant::now() >= deadline {
                    return Err(format!("{step}: not there within {secs}s"));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    // One change of access, as it has to read: `to` is the chosen one from the first moment,
    // and nothing between the asking and the arriving says "ready" or fails. Where the access
    // asked for may not be there yet (`may_wait`), the line may stay ready on the other one
    // for as long as it says what keeps it.
    let reads_as_one = |step: &str, seen: &[CardShown], to: LineAccess, may_wait: bool| {
        let on_the_way = &seen[..seen.len() - 1];
        for shown in on_the_way {
            if shown.chosen != to.into() {
                return Err(format!("{step}: the choice shown is not the one made: {}", shown.line()));
            }
            let kept = shown.tone == LineTone::Ready && !shown.detail.is_empty() && !shown.settled_on(to);
            if shown.tone != LineTone::Pending && !(may_wait && kept) {
                return Err(format!("{step}: not one piece of work in progress: {}", shown.line()));
            }
        }
        Ok(())
    };
    let answer = |request: u64| {
        let client = &client;
        async move {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                for event in client.drain_events() {
                    if let ClientEvent::CommandFeedback { req_id, ok, message, .. } = event {
                        if req_id == request {
                            return Ok((ok, message));
                        }
                    }
                }
                if std::time::Instant::now() >= deadline {
                    return Err("a command was not answered within 20s".to_string());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };

    let outcome: Result<(), String> = async {
        let seen = watch("start", 400, &|shown| shown.settled_on(LineAccess::Vowifi) && shown.at_rest).await?;
        let iccid = home_card_shown(&client.snapshot(), &device).ok_or("the node went away")?.0;
        if seen.last().is_some_and(|shown| shown.radio_on) {
            return Err("the radio is on already: this is not the state the test leaves a node in".into());
        }

        // With the radio off there is no VoLTE to choose, and a node asked all the same says no.
        let shown = seen.last().unwrap();
        if shown.volte_offered {
            return Err(format!("VoLTE is offered with the radio off: {}", shown.line()));
        }
        let (ok, why) = answer(client.set_line_mode(&device, &iccid, LineAccessMode::Volte)).await?;
        if ok || why != "radio_off" {
            return Err(format!("VoLTE with the radio off was answered {ok} {why:?}"));
        }
        watch("refused", 10, &|shown| shown.settled_on(LineAccess::Vowifi)).await?;

        // The radio on: the line stays where it was chosen to be, and VoLTE can be chosen
        // (it is there to be had once the modem has found its network).
        client.set_flight_mode(&device, false);
        let seen = watch("radio on", 180, if eager {
            &|shown| shown.radio_on && shown.volte_offered
        } else {
            &|shown| shown.radio_on && shown.volte_offered && shown.cellular
        })
        .await?;
        if !seen.last().unwrap().settled_on(LineAccess::Vowifi) {
            return Err(format!("the radio moved the line: {}", seen.last().unwrap().line()));
        }

        for (step, to) in [("to VoLTE", LineAccess::Volte), ("to VoWiFi", LineAccess::Vowifi), ("to VoLTE again", LineAccess::Volte)] {
            let may_wait = eager && step == "to VoLTE";
            client.set_line_mode(&device, &iccid, to.into());
            let seen = watch(step, 240, if to == LineAccess::Volte {
                &|shown| shown.settled_on(LineAccess::Volte)
            } else {
                &|shown| shown.settled_on(LineAccess::Vowifi)
            })
            .await?;
            reads_as_one(step, &seen, to, may_wait)?;
            // Long enough on it to see that it holds.
            tokio::time::sleep(Duration::from_secs(20)).await;
            let now = home_card_shown(&client.snapshot(), &device).ok_or("the node went away")?.1;
            if !now.settled_on(to) {
                return Err(format!("{step}: it did not hold: {}", now.line()));
            }
        }

        // The radio off under a line on VoLTE: VoWiFi is the choice from then on, and the line
        // goes there as one piece of work. (What is shown before the node's word of it has
        // arrived is the line as it was.)
        let before = home_card_shown(&client.snapshot(), &device).ok_or("the node went away")?.1;
        client.set_flight_mode(&device, true);
        let seen = watch("radio off", 240, &|shown| shown.settled_on(LineAccess::Vowifi) && !shown.radio_on).await?;
        let told = seen.iter().position(|shown| *shown != before).unwrap_or(0);
        reads_as_one("radio off", &seen[told..], LineAccess::Vowifi, false)?;
        if let Some(shown) = seen[told..].iter().find(|shown| shown.radio_on || shown.volte_offered) {
            return Err(format!("radio off: the radio or VoLTE is still shown as there: {}", shown.line()));
        }
        Ok(())
    }
    .await;

    // Whatever became of it: the radio off and the line on VoWiFi, as the node was found.
    if let Some((iccid, shown)) = home_card_shown(&client.snapshot(), &device) {
        if shown.chosen == LineAccessMode::Volte {
            client.set_line_mode(&device, &iccid, LineAccessMode::Vowifi);
        }
        if shown.radio_on {
            client.set_flight_mode(&device, true);
        }
    }
    let left = watch("left as", 240, &|shown| shown.settled_on(LineAccess::Vowifi) && !shown.radio_on).await;
    client.shutdown();
    outcome.unwrap_or_else(|why| panic!("{why}"));
    left.unwrap_or_else(|why| panic!("{why}"));
}
