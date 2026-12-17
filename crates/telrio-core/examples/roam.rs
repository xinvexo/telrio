//! A client in a call on a device whose network is taken away under it, saying where the
//! call stands whenever that changes.
//!
//! What a call does when its client's network goes (a phone leaves Wi-Fi) shows only on a
//! device that has a network to lose. This is a client without an interface for such a
//! device: it connects to a hub, places a call from one of the node's lines, and prints its
//! link and each of its calls (whose it is, and by which way its voice travels) whenever
//! one of them changes, with how much sound the loudspeaker was given in each second. The
//! network is switched from outside meanwhile. On an Android phone, over adb:
//!
//! ```text
//! NDK=<ndk>/toolchains/llvm/prebuilt/<host>/bin
//! CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$NDK/aarch64-linux-android28-clang \
//!   cargo build --release -p telrio-core --example roam --target aarch64-linux-android
//! adb push target/aarch64-linux-android/release/examples/roam /data/local/tmp/
//! adb shell TELRIO_HUB=<host:port> TELRIO_CLIENT_TOKEN=<token> TELRIO_FROM=<ending> \
//!   TELRIO_LOOP=<ending> TELRIO_DATA=/data/local/tmp/roam-data /data/local/tmp/roam
//! adb shell svc wifi disable    # and back: svc wifi enable; cmd wifi start-scan
//! ```
//!
//! `TELRIO_FROM` is how the number of the line to call from ends. The call goes to the
//! number `TELRIO_DIAL`, or with `TELRIO_LOOP` to the node's other line whose number ends so,
//! where this client answers it: what it says then comes back to it through the carrier, a
//! sound to tell by when the call carries voice again. It is a `Cli` client, which has a
//! place of its own at the hub and logs no phone out. The calls are hung up after
//! `TELRIO_SECS` (90), or when the file `TELRIO_HANGUP_FILE` names appears.

use std::time::{Duration, Instant};

use telrio_core::{CallPath, ClientCallView, ClientEvent, ConnectionState, TelrioClient};
use telrio_proto::{CallDirection, CallPhase, ClientPlatform, HubEndpoint};

/// A call in a few words: which it is, where it stands, whose it is, how its voice travels.
fn said_of(call: &ClientCallView) -> String {
    let way = match call.path {
        Some(CallPath::Direct { .. }) => "direct",
        Some(CallPath::Hub) => "hub",
        Some(CallPath::Down) => "none",
        None => "-",
    };
    let whose = match (&call.claimed_by_other, call.unclaimed_active) {
        (Some(other), _) => format!("on {other}"),
        (None, true) => "nobody's".into(),
        (None, false) => "this client's".into(),
    };
    let id: String = call.call_id.chars().take(8).collect();
    format!("{id} {:?} {:?}, {whose}, voice by {way}", call.direction, call.phase)
}

fn main() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let (hub, token, from) = (env("TELRIO_HUB"), env("TELRIO_CLIENT_TOKEN"), env("TELRIO_FROM"));
    let (dial, to_line) = (std::env::var("TELRIO_DIAL").ok(), std::env::var("TELRIO_LOOP").ok());
    assert!(dial.is_some() != to_line.is_some(), "one of TELRIO_DIAL and TELRIO_LOOP says where the call goes");
    let secs: u64 = std::env::var("TELRIO_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(90);
    let hangup_file = std::env::var("TELRIO_HANGUP_FILE").ok();
    let dir = std::path::PathBuf::from(env("TELRIO_DATA"));
    let _ = std::fs::create_dir_all(&dir);

    let client = TelrioClient::start_standalone(Some(dir), ClientPlatform::Cli);
    client.connect(HubEndpoint::parse(&hub).expect("TELRIO_HUB"), &token, Some("roam"));
    let started = Instant::now();
    let at = || format!("{:7.2}", started.elapsed().as_secs_f64());
    let (mut said, mut dialled, mut hung_up) = (String::new(), false, None::<Instant>);
    let mut answered: Vec<String> = Vec::new();
    let (mut loud, mut second, mut frame) = (0usize, Instant::now(), 0usize);
    loop {
        // An audio device's turn: 20 ms of a tone to the microphone, 20 ms from the loudspeaker.
        std::thread::sleep(Duration::from_millis(20));
        let tone = |i: usize| (3000.0 * (std::f64::consts::TAU * 440.0 * (frame * 320 + i) as f64 / 16_000.0).sin()) as i16;
        client.push_mic_pcm(&(0..320).map(tone).collect::<Vec<i16>>(), 16_000);
        frame += 1;
        let mut out = [0i16; 320];
        client.pull_speaker_pcm(&mut out, 16_000);
        loud += out.iter().filter(|s| s.unsigned_abs() > 500).count();

        for event in client.drain_events() {
            match event {
                ClientEvent::SnapshotChanged | ClientEvent::IncomingCallRinging { .. } => {}
                event => println!("{} {event:?}", at()),
            }
        }
        let snap = client.snapshot();
        let calls: Vec<String> = snap.live_calls.iter().map(said_of).collect();
        let now = format!("{:?} | {}", snap.connection, if calls.is_empty() { "no call".into() } else { calls.join(" ; ") });
        if now != said {
            let rtt = snap.live_calls.iter().find_map(ClientCallView::direct_rtt_ms);
            println!("{} {now}{}", at(), rtt.map(|ms| format!(" ({ms} ms)")).unwrap_or_default());
            said = now;
        }
        if second.elapsed() >= Duration::from_secs(1) {
            if !snap.live_calls.is_empty() {
                println!("{} {loud} loud samples heard in the last second", at());
            }
            (loud, second) = (0, Instant::now());
        }

        let lines = client.projected_lines();
        if !dialled && matches!(snap.connection, ConnectionState::Connected { .. }) {
            let to = |ending: &String| lines.iter().find(|line| line.number.ends_with(ending.as_str()));
            let number = dial.clone().or_else(|| to_line.as_ref().and_then(to).map(|line| line.number.clone()));
            if let (Some(line), Some(number)) = (to(&from), number) {
                println!("{} calling from the line ending {from}", at());
                client.dial(&line.device_id, &line.slot_selector, &number);
                dialled = true;
            }
        }
        // The call that comes back in on the node's other line is answered here.
        for call in snap.live_calls.iter().filter(|call| call.is_local_stage()) {
            let rings_in = call.direction == CallDirection::Inbound && call.phase == CallPhase::Ringing;
            let from_own_line = lines.iter().any(|line| line.number == call.peer_number);
            if dialled && rings_in && from_own_line && !answered.contains(&call.call_id) {
                println!("{} answering the call as it comes back in", at());
                client.answer_call(&call.device_id, &call.call_id);
                answered.push(call.call_id.clone());
            }
        }

        let asked = hangup_file.as_ref().is_some_and(|file| std::path::Path::new(file).exists());
        if dialled && hung_up.is_none() && (asked || started.elapsed() > Duration::from_secs(secs)) {
            for call in snap.live_calls.iter().filter(|call| call.is_local_stage()) {
                println!("{} hanging up {}", at(), call.call_id);
                client.hangup_call(&call.device_id, &call.call_id);
            }
            hung_up = Some(Instant::now());
        }
        // Long enough for a hangup that had to wait for a link.
        if hung_up.is_some_and(|at| at.elapsed() > Duration::from_secs(8)) {
            break;
        }
    }
    client.shutdown();
}
