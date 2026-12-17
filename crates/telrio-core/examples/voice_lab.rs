//! A call's voice, played again from a record of how it arrived.
//!
//! `live_voice` (the live tests of `telrio-hub`) writes down every packet of a call as it
//! comes, with its time, and every turn of the loudspeaker. This plays such a record through
//! the client's own path from packets to sound, as often as wanted and always the same: what
//! a change to that path does to a call a real network carried is heard, and measured,
//! without placing the call again.
//!
//! Speech can also be sent through the path with packets taken out of it at random, as a
//! line would that loses them one by one: the same loss every time for the same seed.
//!
//! ```text
//! voice_lab replay <trace> <out.wav>                       the record, through the playing path
//! voice_lab clean <speech.wav> <out.wav>                   the speech coded and decoded, nothing lost
//! voice_lab lose <speech.wav> <per cent> <seed> <out.wav>  the speech, less the packets a line loses
//! ```
//!
//! What each turn of the loudspeaker had to play is counted on the way, and printed.

use std::path::Path;

use telrio_core::audio::{Downlink, Uplink};
use telrio_proto::voice::{VoiceDecoder, VoiceFormat};
use telrio_proto::{LineVoice, VoicePacket};

/// Sound as a WAV file holds it: 16 kHz, one channel, 16 bits.
fn read_wav(path: &Path) -> Vec<i16> {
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

fn write_wav(path: &Path, pcm: &[i16]) {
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

/// What a record holds, in the order it happened.
enum Event {
    /// A packet came, at this time (ms); `true`: with the packet after its own.
    Packet(VoicePacket, bool, u64),
    /// The loudspeaker asked for 20 ms.
    Turn,
}

fn read_trace(path: &Path) -> Vec<Event> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.as_slice() {
                ["P"] => Some(Event::Turn),
                ["V", now, copy, marker, seq, timestamp, payload_type, payload] => {
                    let packet = VoicePacket {
                        format: VoiceFormat::from_payload_type(payload_type.parse().ok()?)?,
                        marker: *marker == "1",
                        seq: seq.parse().ok()?,
                        timestamp: timestamp.parse().ok()?,
                        payload: (0..payload.len() / 2)
                            .map(|i| u8::from_str_radix(&payload[2 * i..2 * i + 2], 16))
                            .collect::<Result<_, _>>()
                            .ok()?,
                    };
                    Some(Event::Packet(packet, *copy == "1", now.parse().ok()?))
                }
                _ => None,
            }
        })
        .collect()
}

/// The record through the client's playing path: the sound of every turn.
fn replay(events: &[Event]) -> Vec<i16> {
    let mut down = Downlink::new();
    down.bind("node", "call", false);
    let mut heard = Vec::new();
    for event in events {
        match event {
            Event::Packet(packet, copy, now_ms) => down.take("node", "call", packet, *copy, *now_ms),
            Event::Turn => {
                let mut out = [0i16; 320];
                down.pull(&mut out, 16_000);
                heard.extend_from_slice(&out);
            }
        }
    }
    eprintln!("{:?}", down.turns());
    heard
}

/// The speech as the far end of a line would hear it with nothing lost on the way: coded
/// by the client's microphone half, and decoded frame by frame.
fn clean(speech: &[i16], voice: LineVoice) -> Vec<i16> {
    let mut up = Uplink::new();
    up.bind("node", "call", Some(voice), std::iter::empty());
    let mut decoder = VoiceDecoder::new(voice.format);
    let (mut heard, mut sound) = (Vec::with_capacity(speech.len()), Vec::new());
    for frame in speech.as_chunks::<320>().0 {
        let packets = up.push(frame, 16_000);
        if packets.is_empty() {
            decoder.idle(&mut sound);
            heard.extend_from_slice(&sound);
        }
        for packet in packets {
            for frame in VoiceDecoder::frames(packet.voice.format, &packet.voice.payload).0 {
                decoder.decode(&frame, &mut sound);
                heard.extend_from_slice(&sound);
            }
        }
    }
    heard
}

/// The speech as the far end of a line hears it that loses `per_cent` of its packets, each
/// by itself: coded by the microphone half, played by the loudspeaker half, a packet and a
/// turn every 20 ms.
fn lose(speech: &[i16], voice: LineVoice, per_cent: u32, seed: u32) -> Vec<i16> {
    let mut up = Uplink::new();
    up.bind("node", "call", Some(voice), std::iter::empty());
    let mut down = Downlink::new();
    down.bind("node", "call", false);
    let mut random = seed.wrapping_mul(2_654_435_761).max(1);
    let mut heard = Vec::with_capacity(speech.len());
    for (tick, frame) in speech.as_chunks::<320>().0.iter().enumerate() {
        for packet in up.push(frame, 16_000) {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            if random % 1000 >= per_cent * 10 {
                down.take("node", "call", &packet.voice, false, tick as u64 * 20);
            }
        }
        let mut out = [0i16; 320];
        down.pull(&mut out, 16_000);
        heard.extend_from_slice(&out);
    }
    eprintln!("{:?}", down.turns());
    heard
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["replay", trace, out] => write_wav(Path::new(out), &replay(&read_trace(Path::new(trace)))),
        ["clean", speech, out] => {
            let voice = LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0);
            write_wav(Path::new(out), &clean(&read_wav(Path::new(speech)), voice));
        }
        ["lose", speech, per_cent, seed, out] => {
            let voice = LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0);
            let (per_cent, seed) = (per_cent.parse().expect("per cent"), seed.parse().expect("seed"));
            write_wav(Path::new(out), &lose(&read_wav(Path::new(speech)), voice, per_cent, seed));
        }
        _ => {
            eprintln!(
                "usage: voice_lab replay <trace> <out.wav> | clean <speech.wav> <out.wav> | lose <speech.wav> <per cent> <seed> <out.wav>"
            );
            std::process::exit(2);
        }
    }
}
