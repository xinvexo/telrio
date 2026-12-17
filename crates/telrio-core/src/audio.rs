//! The voice path of a call on the client, in two halves that share nothing: microphone to
//! packets (`Uplink`) and packets to loudspeaker (`Downlink`). Each sits behind its own lock
//! in the client, so the audio thread of one direction never waits on the other's.
//!
//! This is where a call's voice is coded. A node passes it on as its line carries it (AMR-WB,
//! AMR or G.711, whichever the line and its network agreed on), and the two halves here are
//! the ends of that: the microphone becomes the line's own packets, 20 ms at a time, with the
//! pauses left out as a phone leaves them out, and the line's packets become sound, with what
//! was lost or left out on the way made up. The host's audio device may run at any rate and
//! hand over blocks of any size.

use std::collections::VecDeque;
use std::sync::OnceLock;

use telrio_proto::voice::{VoiceDecoder, VoiceEncoder, VoiceFrame};
use telrio_proto::{AudioPacket, LineVoice, VoiceFormat, VoicePacket};

use crate::jitter::{JitterBuffer, Turn, MAX_LATE};

/* ------------------------------------------------------------------ sample rate conversion */

/// Zero crossings of the interpolation kernel on each side of its centre.
const KERNEL_ZEROS: usize = 12;
/// Table entries per zero crossing; in between, the kernel is read by linear interpolation.
const KERNEL_STEPS: usize = 32;
/// Where the kernel's pass band gives way, as a fraction of half the lower of the two rates.
const KERNEL_CUTOFF: f32 = 0.92;

/// One side of a Kaiser-windowed sinc (side lobes some 50 dB down), from its centre outwards.
fn kernel() -> &'static [f32] {
    static TABLE: OnceLock<Vec<f32>> = OnceLock::new();
    TABLE.get_or_init(|| {
        // The modified Bessel function of order zero, by its power series.
        let bessel_i0 = |x: f64| {
            let (mut sum, mut term) = (1.0, 1.0);
            for k in 1..32 {
                term *= (x / (2.0 * f64::from(k))).powi(2);
                sum += term;
            }
            sum
        };
        const BETA: f64 = 4.54;
        let len = KERNEL_ZEROS * KERNEL_STEPS;
        // Two entries past the end, so that reading between the last two needs no special case.
        (0..len + 2)
            .map(|i| {
                if i >= len {
                    return 0.0;
                }
                let x = i as f64 / KERNEL_STEPS as f64;
                let sinc = if i == 0 { 1.0 } else { (std::f64::consts::PI * x).sin() / (std::f64::consts::PI * x) };
                let t = x / KERNEL_ZEROS as f64;
                (sinc * bessel_i0(BETA * (1.0 - t * t).sqrt()) / bessel_i0(BETA)) as f32
            })
            .collect()
    })
}

/// Band-limited sample rate conversion (interpolation with a windowed sinc) for a stream that
/// arrives in blocks of any size. The filter's history and the place of the next output sample
/// are carried from block to block: the output is the same however the input is cut up, and
/// over time it holds exactly `dst / src` samples for each one that went in.
pub struct Resampler {
    src_hz: u32,
    dst_hz: u32,
    /// Zero crossings of the kernel per input sample: below one when the rate goes down, where
    /// the kernel is stretched to cut off under half the lower rate.
    stretch: f32,
    /// Input samples within the kernel's reach on each side of an output sample.
    reach: usize,
    /// Input that an output sample still to come reaches back to.
    buf: Vec<i16>,
    /// Where in `buf` the next output sample lies, in `1 / dst_hz` of an input sample.
    pos: u64,
}

impl Resampler {
    pub fn new(src_hz: u32, dst_hz: u32) -> Self {
        let (src_hz, dst_hz) = (src_hz.max(1), dst_hz.max(1));
        let stretch = KERNEL_CUTOFF * (dst_hz as f32 / src_hz as f32).min(1.0);
        let reach = (KERNEL_ZEROS as f32 / stretch).ceil() as usize;
        Self {
            src_hz,
            dst_hz,
            stretch,
            reach,
            // The stream begins in silence, and its first output sample is its first input sample.
            buf: vec![0; reach],
            pos: reach as u64 * u64::from(dst_hz),
        }
    }

    pub fn converts(&self, src_hz: u32, dst_hz: u32) -> bool {
        self.src_hz == src_hz && self.dst_hz == dst_hz
    }

    /// Take `input` in and append to `out` the samples it completes.
    pub fn process(&mut self, input: &[i16], out: &mut Vec<i16>) {
        if self.src_hz == self.dst_hz {
            out.extend_from_slice(input);
            return;
        }
        self.buf.extend_from_slice(input);
        let table = kernel();
        let table_len = KERNEL_ZEROS * KERNEL_STEPS;
        let (src, dst) = (u64::from(self.src_hz), u64::from(self.dst_hz));
        let step = self.stretch * KERNEL_STEPS as f32;
        loop {
            let at = (self.pos / dst) as usize;
            if at + self.reach >= self.buf.len() {
                break;
            }
            let first = at + 1 - self.reach;
            // How far the first sample in reach is from the output sample, in input samples.
            let offset = (first as f32 - at as f32) - (self.pos % dst) as f32 / dst as f32;
            let (mut sum, mut weight) = (0.0f32, 0.0f32);
            for (k, &sample) in self.buf[first..=at + self.reach].iter().enumerate() {
                let x = (offset + k as f32).abs() * step;
                let i = x as usize;
                if i < table_len {
                    let w = table[i] + (table[i + 1] - table[i]) * (x - i as f32);
                    sum += w * f32::from(sample);
                    weight += w;
                }
            }
            out.push((sum / weight).round().clamp(-32768.0, 32767.0) as i16);
            self.pos += src;
        }
        // Let go of the input that nothing reaches back to any more.
        let done = ((self.pos / dst) as usize + 1 - self.reach).min(self.buf.len());
        self.buf.drain(..done);
        self.pos -= done as u64 * dst;
    }
}

/* ------------------------------------------------------------------ microphone to packets */

/// One call's stream towards its line: the coder, and where the stream's numbers are.
struct Speaking {
    device_id: String,
    call_id: String,
    encoder: VoiceEncoder,
    seq: u16,
    timestamp: u32,
}

impl Speaking {
    fn is(&self, device_id: &str, call_id: &str) -> bool {
        self.device_id == device_id && self.call_id == call_id
    }

    /// The packet 20 ms of sound makes, if it makes one: time goes on either way.
    fn frame(&mut self, pcm: &[i16], payload: &mut Vec<u8>) -> Option<AudioPacket> {
        let marker = self.encoder.encode(pcm, payload);
        let timestamp = self.timestamp;
        self.timestamp = self.timestamp.wrapping_add(pcm.len() as u32);
        let marker = marker?;
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        Some(AudioPacket {
            device_id: self.device_id.clone(),
            call_id: self.call_id.clone(),
            voice: VoicePacket {
                format: self.encoder.voice().format,
                marker,
                seq,
                timestamp,
                payload: payload.clone(),
            },
        })
    }
}

/// Microphone to packets: host-rate samples in, the packets of the call's line out.
///
/// The microphone goes to one call. Every other call this client has is sent silence on the
/// same clock: next to nothing (a frame every 160 ms that says what silence is like), and
/// enough for its line and its network to know that somebody is there. A call keeps its
/// stream when the microphone moves to it or away from it: what its far end hears goes on
/// from what it heard before, in one piece.
pub struct Uplink {
    /// The calls this client speaks on: the one the microphone goes to, and the others.
    streams: Vec<Speaking>,
    /// The call the microphone is to go to: `(device, call)`, empty when there is none.
    wanted: (String, String),
    /// Calls that were spoken on, and where their numbers were: one that is spoken on again
    /// goes on from there.
    paused: Vec<(String, String, u16, u32)>,
    muted: bool,
    resampler: Resampler,
    /// Samples at the rate of the microphone's call that do not fill a frame yet.
    pending: Vec<i16>,
    resampled: Vec<i16>,
    payload: Vec<u8>,
}

impl Default for Uplink {
    fn default() -> Self {
        Self::new()
    }
}

impl Uplink {
    pub fn new() -> Self {
        Self {
            streams: Vec::new(),
            wanted: (String::new(), String::new()),
            paused: Vec::new(),
            muted: false,
            resampler: Resampler::new(16_000, 16_000),
            pending: Vec::with_capacity(1024),
            resampled: Vec::with_capacity(1024),
            payload: Vec::with_capacity(64),
        }
    }

    /// The call has a stream in `voice`: the one it had, or a new one that goes on from
    /// where the call's numbers were.
    fn speak_on(&mut self, device_id: &str, call_id: &str, voice: LineVoice) {
        if let Some(at) = self.streams.iter().position(|stream| stream.is(device_id, call_id)) {
            if self.streams[at].encoder.voice() == voice {
                return;
            }
            // Coded another way from here on: the numbers go on, the coder starts anew.
            let was = self.streams.swap_remove(at);
            self.paused.push((was.device_id, was.call_id, was.seq, was.timestamp));
        }
        let numbers = self.paused.iter().position(|(device, call, ..)| device == device_id && call == call_id);
        let (seq, timestamp) = numbers.map_or((0, 0), |at| {
            let (.., seq, timestamp) = self.paused.swap_remove(at);
            (seq, timestamp)
        });
        self.streams.push(Speaking {
            device_id: device_id.to_owned(),
            call_id: call_id.to_owned(),
            encoder: VoiceEncoder::new(voice),
            seq,
            timestamp,
        });
    }

    /// The streams of the calls for which `keep` says so go on; the others end, and their
    /// numbers are kept for when the call is spoken on again.
    fn keep_streams(&mut self, keep: impl Fn(&Speaking) -> bool) {
        let (kept, ended) = std::mem::take(&mut self.streams).into_iter().partition(|stream| keep(stream));
        self.streams = kept;
        for was in ended {
            self.paused.push((was.device_id, was.call_id, was.seq, was.timestamp));
        }
    }

    /// Send the microphone to this call, in the `voice` its line has agreed on (`None`: it
    /// has not yet, and nothing is sent until it has). `others` are the other calls this
    /// client has, and how each one's voice is coded: they are sent silence for as long as
    /// the microphone runs. A call that is neither is spoken on no more.
    pub fn bind<'a>(
        &mut self,
        device_id: &str,
        call_id: &str,
        voice: Option<LineVoice>,
        others: impl Iterator<Item = (&'a str, &'a str, LineVoice)>,
    ) {
        if self.wanted.0 != device_id || self.wanted.1 != call_id {
            self.wanted = (device_id.to_owned(), call_id.to_owned());
            self.pending.clear();
        }
        let others: Vec<_> = others.filter(|(device, call, _)| *device != device_id || *call != call_id).collect();
        self.keep_streams(|stream| {
            (voice.is_some() && stream.is(device_id, call_id)) || others.iter().any(|(device, call, _)| stream.is(device, call))
        });
        if let Some(voice) = voice {
            self.speak_on(device_id, call_id, voice);
        }
        for (device, call, voice) in others {
            self.speak_on(device, call, voice);
        }
    }

    pub fn clear(&mut self) {
        self.wanted = (String::new(), String::new());
        self.keep_streams(|_| false);
        self.pending.clear();
    }

    pub(crate) fn retain_calls(&mut self, calls: &[crate::state::ClientCallView]) {
        self.paused.retain(|(device_id, call_id, ..)| {
            calls.iter().any(|call| &call.device_id == device_id && &call.call_id == call_id)
        });
    }

    pub fn is_bound(&self) -> bool {
        !self.wanted.1.is_empty()
    }

    pub fn device_id(&self) -> &str {
        &self.wanted.0
    }

    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
    }

    /// The far end of a call asks for frames of this AMR mode (it leads the packets it
    /// sends): the call's stream follows, if this client speaks on the call.
    pub fn request_mode(&mut self, device_id: &str, call_id: &str, mode: u8) {
        if let Some(stream) = self.streams.iter_mut().find(|stream| stream.is(device_id, call_id)) {
            stream.encoder.request_mode(mode);
        }
    }

    /// Microphone samples at `host_hz`, in whatever blocks the audio device hands them over.
    /// Returns the packets they complete: those of the microphone's call, and the other
    /// calls' silence.
    pub fn push(&mut self, pcm: &[i16], host_hz: u32) -> Vec<AudioPacket> {
        let mut packets = Vec::new();
        let Some(front) = self.streams.iter().position(|stream| stream.is(&self.wanted.0, &self.wanted.1)) else {
            return packets;
        };
        if pcm.is_empty() || host_hz == 0 {
            return packets;
        }
        let rate = self.streams[front].encoder.voice().format.rate();
        if !self.resampler.converts(host_hz, rate.hz()) {
            self.resampler = Resampler::new(host_hz, rate.hz());
            self.pending.clear();
        }
        self.resampled.clear();
        self.resampler.process(pcm, &mut self.resampled);
        if self.muted {
            self.resampled.fill(0);
        }
        self.pending.extend_from_slice(&self.resampled);

        const SILENCE: [i16; 320] = [0; 320];
        let frame = rate.samples_per_20ms();
        let mut done = 0;
        while self.pending.len() - done >= frame {
            for (at, stream) in self.streams.iter_mut().enumerate() {
                let sound = match at == front {
                    true => &self.pending[done..done + frame],
                    false => &SILENCE[..stream.encoder.voice().format.rate().samples_per_20ms()],
                };
                packets.extend(stream.frame(sound, &mut self.payload));
            }
            done += frame;
        }
        self.pending.drain(..done);
        packets
    }
}

/* ------------------------------------------------------------------ packets to loudspeaker */

/// Synthesize one sample of the cross-platform incoming-call soft-bell chime (`G5 -> B5 -> D6`
/// double arpeggio every `3.0s`) at arbitrary `host_hz` (`8..=192 kHz`) with zero allocations.
#[inline]
fn ringtone_sample(sample_idx: u64, host_hz: u32) -> i16 {
    let hz = host_hz.max(1) as f32;
    let period_samples = u64::from(host_hz.max(1)) * 3;
    let pos = (sample_idx % period_samples) as f32 / hz;

    let phrase_t = if pos < 0.48 {
        pos
    } else if (0.56..1.04).contains(&pos) {
        pos - 0.56
    } else {
        return 0;
    };

    let (freq, note_t, decay_rate) = if phrase_t < 0.14 {
        (783.99_f32, phrase_t, 13.0_f32) // G5
    } else if phrase_t < 0.28 {
        (987.77_f32, phrase_t - 0.14, 13.0_f32) // B5
    } else {
        (1174.66_f32, phrase_t - 0.28, 9.5_f32) // D6
    };

    let attack = if note_t < 0.006 {
        0.5 * (1.0 - (std::f32::consts::PI * (note_t / 0.006)).cos())
    } else {
        1.0
    };
    let tail_fade = if phrase_t > 0.44 {
        ((0.48 - phrase_t) / 0.04).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let env = attack * (-note_t * decay_rate).exp() * tail_fade;
    let w = 2.0 * std::f32::consts::PI * freq * note_t;
    let wave = 0.82 * w.sin() + 0.18 * (2.0 * w).sin();
    (wave * env * 11_500.0).clamp(-32_000.0, 32_000.0) as i16
}

/// Samples over which sound that does not follow on from the last is eased in.
const SPLICE_SAMPLES: usize = 16;

/// The stream that is being played: how it is coded, its frames on their way to their
/// turn, and the decoder they go through.
struct Playing {
    jitter: JitterBuffer<VoiceFrame>,
    decoder: VoiceDecoder,
}

impl Playing {
    fn new(format: VoiceFormat) -> Self {
        Self {
            jitter: JitterBuffer::new(format.rate().samples_per_20ms()),
            decoder: VoiceDecoder::new(format),
        }
    }
}

/// What the turns of the loudspeaker had to play, counted: frames that were there, frames
/// that were lost and made up, turns the stream was waited for, turns of a pause, and turns
/// with nothing playing; and the frames after which waiting ones were let go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Turns {
    pub frames: u32,
    pub lost: u32,
    pub late: u32,
    pub pause: u32,
    pub silent: u32,
    pub cuts: u32,
}

/// What is given every packet of the bound call's voice as it comes: the packet, whether it
/// came with the packet after its own, and when (ms).
pub type VoiceTap = Box<dyn FnMut(&VoicePacket, bool, u64) + Send>;

/// Packets (or synthesized local incoming-call ringtone) to loudspeaker at host sample rate.
pub struct Downlink {
    device_id: String,
    call_id: String,
    ringing: bool,
    ring_sample_idx: u64,
    /// Played at half the level (see `bind`).
    halved: bool,
    /// The bound call's voice, from its first packet on. Each packet says how it is coded,
    /// and a call that goes on in another format is played in that.
    playing: Option<Playing>,
    resampler: Resampler,
    /// Samples at the host's rate, ready to be played.
    ready: VecDeque<i16>,
    /// The last frame played, at the stream's rate.
    frame: Vec<i16>,
    /// Turns in a row the stream has been waited for, with its last frame fading.
    waited: usize,
    /// What plays next does not follow on from the sound before it.
    rough: bool,
    /// The sound of the first frame that was let go before the one being played.
    would_follow: Vec<i16>,
    resampled: Vec<i16>,
    /// Whoever wants to know what came of the bound call's voice, and when.
    tap: Option<VoiceTap>,
    turns: Turns,
}

impl Default for Downlink {
    fn default() -> Self {
        Self::new()
    }
}

impl Downlink {
    pub fn new() -> Self {
        Self {
            device_id: String::new(),
            call_id: String::new(),
            ringing: false,
            ring_sample_idx: 0,
            halved: false,
            playing: None,
            resampler: Resampler::new(16_000, 16_000),
            ready: VecDeque::with_capacity(4096),
            frame: Vec::with_capacity(320),
            waited: 0,
            rough: false,
            would_follow: Vec::with_capacity(320),
            resampled: Vec::with_capacity(1024),
            tap: None,
            turns: Turns::default(),
        }
    }

    /// What the turns of the loudspeaker had to play, since this was made.
    pub fn turns(&self) -> Turns {
        self.turns
    }

    /// Show `tap` every packet of the bound call's voice from here on (`None`: nobody).
    pub fn tap(&mut self, tap: Option<VoiceTap>) {
        self.tap = tap;
    }

    pub fn bind_ringtone(&mut self) {
        if self.ringing {
            return;
        }
        self.device_id.clear();
        self.call_id.clear();
        self.halved = false;
        self.ringing = true;
        self.ring_sample_idx = 0;
        self.restart();
    }

    /// Play this call. `halved`: at half the level, for the far leg of a call from one of the
    /// node's lines to another, where what comes back is one's own voice and the room's
    /// loudspeaker would feed it round again.
    pub fn bind(&mut self, device_id: &str, call_id: &str, halved: bool) {
        self.ringing = false;
        self.ring_sample_idx = 0;
        self.halved = halved;
        if self.device_id == device_id && self.call_id == call_id {
            return;
        }
        self.device_id = device_id.to_owned();
        self.call_id = call_id.to_string();
        self.restart();
    }

    pub fn clear(&mut self) {
        if !self.is_bound() {
            return;
        }
        self.device_id.clear();
        self.call_id.clear();
        self.ringing = false;
        self.ring_sample_idx = 0;
        self.halved = false;
        self.restart();
    }

    pub fn is_bound(&self) -> bool {
        self.ringing || !self.call_id.is_empty()
    }

    fn restart(&mut self) {
        self.playing = None;
        self.ready.clear();
        self.frame.clear();
        (self.waited, self.rough) = (0, false);
    }

    /// A packet relayed by the hub, at `now_ms` on any steady clock.
    pub fn ingest(&mut self, packet: AudioPacket, now_ms: u64) {
        self.take(&packet.device_id, &packet.call_id, &packet.voice, false, now_ms);
    }

    /// A packet of the bound call's voice, by whichever way it came. `copy`: it came by the
    /// direct path with the packet after its own.
    pub fn take(&mut self, device_id: &str, call_id: &str, packet: &VoicePacket, copy: bool, now_ms: u64) {
        if self.call_id.is_empty() || self.device_id != device_id || self.call_id != call_id {
            return;
        }
        if let Some(tap) = &mut self.tap {
            tap(packet, copy, now_ms);
        }
        if self.playing.as_ref().is_none_or(|playing| playing.decoder.format() != packet.format) {
            self.playing = Some(Playing::new(packet.format));
            self.resampler = Resampler::new(packet.format.rate().hz(), self.resampler.dst_hz);
            self.frame.clear();
            (self.waited, self.rough) = (0, true);
        }
        let Some(playing) = &mut self.playing else { return };
        let step = packet.format.rate().samples_per_20ms() as u32;
        let (frames, _) = VoiceDecoder::frames(packet.format, &packet.payload);
        for (at, frame) in frames.into_iter().enumerate() {
            let speech = frame.is_speech();
            let made_at = packet.timestamp.wrapping_add(at as u32 * step);
            playing.jitter.push(made_at, frame, speech, copy, now_ms);
        }
    }

    /// The next 20 ms of the bound call, into `self.frame` at the stream's rate.
    fn next_frame(&mut self, playing: &mut Playing) {
        let samples = playing.decoder.format().rate().samples_per_20ms();
        let last = self.frame.last().copied().unwrap_or(0);
        match playing.jitter.pop() {
            Turn::Frame { frame, passed, after_cut } => {
                self.turns.frames += 1;
                self.turns.cuts += u32::from(after_cut);
                // Frames that were let go are decoded all the same, so that the decoder is
                // where the stream is. The first of them is what would have followed the
                // sound before.
                for (at, passed) in passed.iter().enumerate() {
                    playing.decoder.decode(passed, &mut self.frame);
                    if at == 0 {
                        self.would_follow.clone_from(&self.frame);
                    }
                }
                playing.decoder.decode(&frame, &mut self.frame);
                let rough = std::mem::take(&mut self.rough);
                if !passed.is_empty() && self.would_follow.len() == self.frame.len() {
                    // The frame that does follow is eased in from the one that would have,
                    // over 5 ms.
                    let n = samples / 4;
                    for (i, (sample, was)) in self.frame.iter_mut().zip(&self.would_follow).take(n).enumerate() {
                        let w = (i + 1) as f32 / (n + 1) as f32;
                        *sample = (f32::from(*was) * (1.0 - w) + f32::from(*sample) * w).round() as i16;
                    }
                } else if after_cut || rough {
                    let n = SPLICE_SAMPLES.min(self.frame.len());
                    for (i, sample) in self.frame.iter_mut().take(n).enumerate() {
                        let w = i as f32 / n as f32;
                        *sample = (f32::from(last) * (1.0 - w) + f32::from(*sample) * w).round() as i16;
                    }
                }
                self.waited = 0;
            }
            // A frame that is lost for good is the decoder's to make up: it knows what the
            // voice was doing, and with the frame that follows the loss in hand, where it
            // is going. A pause is its to fill, with the noise the sender described.
            Turn::Lost => {
                self.turns.lost += 1;
                let next = playing.jitter.ahead().map(|(more, frame)| (frame, more));
                playing.decoder.conceal(next, &mut self.frame);
            }
            Turn::Pause => {
                self.turns.pause += 1;
                playing.decoder.idle(&mut self.frame);
            }
            // A frame that may still come is not the decoder's business yet (it would take
            // the frame for lost, and the frame itself, coming late, for the one after):
            // the last sound goes on, fading, until the frame is here or the wait is over.
            Turn::Late => {
                self.turns.late += 1;
                self.waited += 1;
                if self.waited < MAX_LATE && self.frame.len() == samples {
                    let gain = 0.78f32.powi(self.waited as i32);
                    for (i, sample) in self.frame.iter_mut().enumerate() {
                        let fade = gain * (1.0 - 0.15 * i as f32 / samples as f32);
                        *sample = (f32::from(*sample) * fade).round() as i16;
                    }
                } else {
                    self.frame.clear();
                    self.frame.resize(samples, 0);
                }
                self.rough = true;
            }
            Turn::Silent => {
                self.turns.silent += 1;
                self.frame.clear();
                self.frame.resize(samples, 0);
            }
        }
    }

    /// Fill `out` with the next samples to play, at `host_hz`.
    pub fn pull(&mut self, out: &mut [i16], host_hz: u32) {
        if host_hz == 0 {
            out.fill(0);
            return;
        }
        if self.ringing {
            let base = self.ring_sample_idx;
            self.ring_sample_idx = self.ring_sample_idx.wrapping_add(out.len() as u64);
            for (i, dst) in out.iter_mut().enumerate() {
                *dst = ringtone_sample(base.wrapping_add(i as u64), host_hz);
            }
            return;
        }
        // Until the call's first packet says how its voice is coded there is nothing to play.
        let Some(mut playing) = self.playing.take() else {
            out.fill(0);
            return;
        };
        let rate = playing.decoder.format().rate().hz();
        if !self.resampler.converts(rate, host_hz) {
            self.resampler = Resampler::new(rate, host_hz);
            self.ready.clear();
        }
        while self.ready.len() < out.len() {
            self.next_frame(&mut playing);
            self.resampled.clear();
            self.resampler.process(&self.frame, &mut self.resampled);
            let halved = self.halved;
            self.ready.extend(self.resampled.iter().map(|&s| if halved { s / 2 } else { s }));
        }
        self.playing = Some(playing);
        let wanted = out.len();
        for (dst, sample) in out.iter_mut().zip(self.ready.drain(..wanted)) {
            *dst = sample;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(hz: f64, rate: u32, samples: usize, peak: f64) -> Vec<i16> {
        (0..samples)
            .map(|i| (peak * (std::f64::consts::TAU * hz * i as f64 / f64::from(rate)).sin()).round() as i16)
            .collect()
    }

    /// The amplitude of the `hz` component of `pcm` (a single-bin Fourier transform).
    fn level(pcm: &[i16], hz: f64, rate: u32) -> f64 {
        let (mut re, mut im) = (0.0, 0.0);
        for (i, &s) in pcm.iter().enumerate() {
            let phase = std::f64::consts::TAU * hz * i as f64 / f64::from(rate);
            re += f64::from(s) * phase.cos();
            im += f64::from(s) * phase.sin();
        }
        2.0 * (re * re + im * im).sqrt() / pcm.len() as f64
    }

    fn resampled(input: &[i16], src: u32, dst: u32) -> Vec<i16> {
        let mut out = Vec::new();
        Resampler::new(src, dst).process(input, &mut out);
        out
    }

    #[test]
    fn resampling_keeps_the_voice_band_and_rejects_what_does_not_fit() {
        // Going down: what fits under half the new rate passes at its level, what does not is
        // not folded back into it.
        for (src, dst) in [(16_000, 8_000), (48_000, 16_000), (44_100, 16_000), (48_000, 8_000)] {
            let pass = f64::from(dst) * 0.25;
            let out = resampled(&tone(pass, src, src as usize, 10_000.0), src, dst);
            let heard = level(&out[out.len() / 4..], pass, dst);
            assert!((heard - 10_000.0).abs() < 150.0, "{src}->{dst}: {pass} Hz came out at {heard}");

            let stop = f64::from(dst) * 0.62;
            let out = resampled(&tone(stop, src, src as usize, 10_000.0), src, dst);
            let folded = level(&out[out.len() / 4..], f64::from(dst) - stop, dst);
            assert!(folded < 60.0, "{src}->{dst}: {stop} Hz folded back at {folded}");
        }
        // Going up: the tone passes at its level, and no image of it appears above the old half.
        for (src, dst) in [(8_000, 16_000), (16_000, 48_000), (16_000, 44_100), (8_000, 48_000)] {
            let pass = f64::from(src) * 0.25;
            let out = resampled(&tone(pass, src, src as usize, 10_000.0), src, dst);
            let heard = level(&out[out.len() / 4..], pass, dst);
            let image = level(&out[out.len() / 4..], f64::from(src) - pass, dst);
            assert!((heard - 10_000.0).abs() < 150.0, "{src}->{dst}: {pass} Hz came out at {heard}");
            assert!(image < 60.0, "{src}->{dst}: image at {image}");
        }
        // The same rate on both sides is left alone.
        assert_eq!(resampled(&[1, -2, 3], 16_000, 16_000), [1, -2, 3]);
    }

    #[test]
    fn a_stream_cut_into_any_blocks_resamples_to_the_same_and_keeps_time() {
        for (src, dst) in [(48_000u32, 16_000u32), (44_100, 16_000), (16_000, 8_000), (8_000, 16_000), (16_000, 44_100)] {
            // Two seconds of a sweep, whole and in blocks of awkward sizes.
            let input: Vec<i16> = (0..2 * src as usize)
                .map(|i| {
                    let t = i as f64 / f64::from(src);
                    (9_000.0 * (std::f64::consts::TAU * (200.0 + 600.0 * t) * t).sin()).round() as i16
                })
                .collect();
            let whole = resampled(&input, src, dst);
            for block in [1usize, 7, 160, 441, 512, 1_023] {
                let mut r = Resampler::new(src, dst);
                let mut pieces = Vec::new();
                input.chunks(block).for_each(|c| r.process(c, &mut pieces));
                assert_eq!(pieces, whole, "{src}->{dst} in blocks of {block}");
            }
            // Two seconds in, two seconds out, less what is still inside the filter.
            let expected = 2 * dst as usize;
            let reach_out = (KERNEL_ZEROS as f32 / KERNEL_CUTOFF * (dst as f32 / src as f32).max(1.0)).ceil() as usize + 2;
            assert!(
                whole.len() <= expected && whole.len() + reach_out >= expected,
                "{src}->{dst}: {} samples for {expected}",
                whole.len()
            );
        }
    }

    const WIDE: LineVoice = LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0);
    const NARROW: LineVoice = LineVoice::new(VoiceFormat::Amr, 0);

    fn uplink_packets(call: &str, voice: LineVoice, pcm: &[i16], host_hz: u32) -> Vec<AudioPacket> {
        let mut up = Uplink::new();
        up.bind("node", call, Some(voice), std::iter::empty());
        up.push(pcm, host_hz)
    }

    #[test]
    fn the_microphone_becomes_the_lines_packets_whatever_its_blocks() {
        let mic = tone(400.0, 48_000, 48_000, 12_000.0);
        let whole = uplink_packets("c1", WIDE, &mic, 48_000);
        assert!((49..=50).contains(&whole.len()), "{} packets for a second", whole.len());
        assert!(whole.iter().enumerate().all(|(i, p)| usize::from(p.voice.seq) == i && p.voice.timestamp == 320 * i as u32));
        assert!(whole.iter().all(|p| p.voice.format == WIDE.format && p.voice.carries_speech()));
        // The talkspurt is marked where it begins.
        assert!(whole[0].voice.marker && whole[1..].iter().all(|p| !p.voice.marker));

        let mut up = Uplink::new();
        up.bind("node", "c1", Some(WIDE), std::iter::empty());
        let pieces: Vec<AudioPacket> = mic.chunks(511).flat_map(|block| up.push(block, 48_000)).collect();
        assert_eq!(pieces, whole);

        // Muted, it sends what a phone sends of silence: the end of the talkspurt, and then
        // a frame every 160 ms that is no speech, with the time between them left out.
        up.set_muted(true);
        let muted: Vec<AudioPacket> = (0..10).flat_map(|_| up.push(&mic[..4_800], 48_000)).collect();
        let pause: Vec<&AudioPacket> = muted.iter().filter(|p| !p.voice.carries_speech()).collect();
        assert!((3..=7).contains(&pause.len()) && muted.len() < 20, "{} packets, {} of a pause", muted.len(), pause.len());
        assert!(muted.windows(2).all(|pair| pair[1].voice.seq == pair[0].voice.seq + 1));
        let gap = pause[pause.len() - 1].voice.timestamp - pause[pause.len() - 2].voice.timestamp;
        assert_eq!(gap, 8 * 320);

        // Another call starts its numbering anew, in its own line's format; the first call
        // goes on from where it was; unbound, nothing is sent.
        up.set_muted(false);
        up.bind("node", "c2", Some(NARROW), std::iter::empty());
        let other = up.push(&mic[..4_800], 48_000);
        assert_eq!((other[0].voice.seq, other[0].voice.format, other[0].call_id.as_str()), (0, NARROW.format, "c2"));
        assert_eq!(other[1].voice.timestamp, 160);
        up.bind("node", "c1", Some(WIDE), std::iter::empty());
        let resumed = up.push(&mic[..4_800], 48_000);
        assert_eq!(resumed[0].voice.seq, muted.last().unwrap().voice.seq + 1);
        assert!(resumed[0].voice.timestamp > muted.last().unwrap().voice.timestamp);
        up.clear();
        assert!(!up.is_bound() && up.push(&mic, 48_000).is_empty());
        // A call whose line has not said how its voice is coded is bound, and silent yet.
        up.bind("node", "c3", None, std::iter::empty());
        assert!(up.is_bound() && up.push(&mic, 48_000).is_empty());
    }

    #[test]
    fn the_other_calls_this_client_has_are_sent_silence_and_the_mode_asked_for_is_followed() {
        let mic = tone(400.0, 16_000, 32_000, 12_000.0);
        let mut up = Uplink::new();
        up.bind("node", "front", Some(WIDE), [("node", "front", WIDE), ("node", "back", NARROW)].into_iter());
        let packets = up.push(&mic, 16_000);
        let (front, back): (Vec<&AudioPacket>, Vec<&AudioPacket>) = packets.iter().partition(|p| p.call_id == "front");
        assert_eq!(front.len(), 100);
        // The call that is not spoken on hears the frames of a pause: a few a second.
        assert!((8..=30).contains(&back.len()), "{} packets of silence in two seconds", back.len());
        assert!(back.iter().all(|p| p.voice.format == NARROW.format));
        assert!(!back.last().unwrap().voice.carries_speech());

        // The far end of the call in front asks for a lower mode: the next frames are of it.
        let mode = |packet: &AudioPacket| match &VoiceDecoder::frames(packet.voice.format, &packet.voice.payload).0[0] {
            VoiceFrame::AmrWb(frame) => frame.mode as u8,
            _ => unreachable!(),
        };
        assert_eq!(mode(front[50]), 8);
        up.request_mode("node", "front", 2);
        up.request_mode("node", "nobody's", 0);
        assert_eq!(mode(&up.push(&mic[..320], 16_000)[0]), 2);

        // The call at the back comes to the front: it goes on in its own numbers, and the
        // one that was in front is the silent one.
        up.bind("node", "back", Some(NARROW), [("node", "front", WIDE)].into_iter());
        let swapped = up.push(&mic[..3_200], 16_000);
        let spoken: Vec<&AudioPacket> = swapped.iter().filter(|p| p.call_id == "back").collect();
        assert!((8..=10).contains(&spoken.len()), "{} packets", spoken.len());
        assert_eq!(spoken[0].voice.seq, back.last().unwrap().voice.seq + 1);
        assert!(spoken.iter().filter(|p| p.voice.carries_speech()).count() >= 8);
        // What the far end of the call that was in front hears goes on in one piece: the
        // voice it heard ends, and the silence that follows is silence.
        let mut far_end = VoiceDecoder::new(WIDE.format);
        let mut heard = Vec::new();
        let mut sound = Vec::new();
        for packet in packets.iter().chain(&swapped).filter(|p| p.call_id == "front") {
            for frame in VoiceDecoder::frames(packet.voice.format, &packet.voice.payload).0 {
                far_end.decode(&frame, &mut sound);
                heard.extend_from_slice(&sound);
            }
        }
        let after = &heard[heard.len() - swapped.iter().filter(|p| p.call_id == "front").count() * 320..];
        let loud = after.iter().filter(|s| s.unsigned_abs() > 1_500).count();
        assert!(loud < 160, "{loud} loud samples after the microphone left the call");
        // With no other call, nothing but the microphone's is sent.
        up.bind("node", "back", Some(NARROW), std::iter::empty());
        assert!(up.push(&mic[..3_200], 16_000).iter().all(|p| p.call_id == "back"));
    }

    /// A downlink bound to `call`, and what it has played so far.
    struct Speaker {
        down: Downlink,
        played: Vec<i16>,
        now_ms: u64,
    }

    impl Speaker {
        fn new(call: &str, halved: bool) -> Self {
            let mut down = Downlink::new();
            down.bind("node", call, halved);
            Self { down, played: Vec::new(), now_ms: 0 }
        }

        /// 20 ms pass: what arrived is taken in, and a frame is played.
        fn tick(&mut self, arrived: impl IntoIterator<Item = AudioPacket>) {
            arrived.into_iter().for_each(|packet| self.down.ingest(packet, self.now_ms));
            let mut out = [0i16; 320];
            self.down.pull(&mut out, 16_000);
            self.played.extend_from_slice(&out);
            self.now_ms += 20;
        }

        fn level(&self, frames: std::ops::Range<usize>) -> f64 {
            level(&self.played[frames.start * 320..frames.end * 320], 440.0, 16_000)
        }
    }

    #[test]
    fn the_loudspeaker_plays_the_bound_call_and_nothing_else() {
        let packets = uplink_packets("call", WIDE, &tone(440.0, 16_000, 16_000, 12_000.0), 16_000);
        let mut speaker = Speaker::new("call", true);

        // Packets of another call are not this call's sound.
        let mut stray = packets[0].clone();
        stray.call_id = "other".into();
        speaker.tick([stray.clone()]);
        speaker.down.take("node", "other", &stray.voice, false, 0);
        speaker.tick([]);
        assert!(speaker.played.iter().all(|&s| s == 0));

        // Its own play, relayed or direct (where each comes once more with the next), at
        // half the level it was bound with.
        for (tick, packet) in packets.iter().take(25).enumerate() {
            match tick % 2 {
                0 => speaker.tick([packet.clone()]),
                _ => {
                    speaker.down.take("node", "call", &packets[tick - 1].voice, true, speaker.now_ms);
                    speaker.down.take("node", "call", &packet.voice, false, speaker.now_ms);
                    speaker.tick([]);
                }
            }
        }
        let heard = speaker.level(17..27);
        assert!((4_500.0..7_000.0).contains(&heard), "half level expected, heard {heard}");

        // Unbound, there is nothing to play.
        speaker.down.clear();
        let before = speaker.played.len();
        speaker.tick(packets[25..28].to_vec());
        assert!(speaker.played[before..].iter().all(|&s| s == 0));
    }

    /// A line that loses a packet in six for good (it comes by no other way, as when the
    /// line's own network loses it): each is made up with the packet after it in hand, and
    /// the voice keeps its level through every one of them.
    #[test]
    fn a_voice_keeps_its_level_through_packets_lost_for_good() {
        let voice: Vec<i16> = (0..3 * 16_000)
            .map(|i| {
                let t = i as f64 / 16_000.0;
                let sound: f64 = (1..=10).map(|h| (std::f64::consts::TAU * 140.0 * h as f64 * t).sin() / h as f64).sum();
                (sound * 4_000.0) as i16
            })
            .collect();
        let packets = uplink_packets("call", WIDE, &voice, 16_000);
        let played = |lose: bool| {
            let mut speaker = Speaker::new("call", false);
            for (tick, packet) in packets.iter().enumerate() {
                let lost = lose && tick % 6 == 4 && tick > 10;
                speaker.tick((!lost).then(|| packet.clone()));
            }
            (speaker.played, speaker.down.turns())
        };
        let (whole, lossy) = (played(false), played(true));
        assert!(lossy.1.lost >= 20 && lossy.1.late <= 2, "{:?}", lossy.1);
        // The quietest 20 ms once the voice is under way, against the same without loss.
        let quietest = |pcm: &[i16]| {
            pcm[20 * 320..140 * 320]
                .chunks(320)
                .map(|f| f.iter().map(|&s| i64::from(s) * i64::from(s)).sum::<i64>())
                .min()
                .unwrap()
        };
        let dip = 10.0 * (quietest(&lossy.0) as f64 / quietest(&whole.0) as f64).log10();
        assert!(dip > -4.0, "the voice dips by {dip:.1} dB where a packet is lost");
    }

    /// What a call sounds like when its packets come as a network brings them: one in seven
    /// lost, a pause in the middle of which only the frames of a pause come, and the line's
    /// format changed on the way.
    #[test]
    fn a_call_is_heard_whole_through_loss_a_pause_and_a_change_of_format() {
        let mut up = Uplink::new();
        up.bind("node", "call", Some(WIDE), std::iter::empty());
        let voice = tone(440.0, 16_000, 2 * 16_000, 12_000.0);
        let mut speaker = Speaker::new("call", false);

        // Two seconds of a tone by the direct path: each packet comes with the one before
        // it, and every seventh datagram is lost.
        let mut last: Option<AudioPacket> = None;
        for (tick, frame) in voice.chunks(320).enumerate() {
            for packet in up.push(frame, 16_000) {
                if tick % 7 != 3 {
                    if let Some(before) = &last {
                        speaker.down.take("node", "call", &before.voice, true, speaker.now_ms);
                    }
                    speaker.down.take("node", "call", &packet.voice, false, speaker.now_ms);
                }
                last = Some(packet);
            }
            speaker.tick([]);
        }
        // The first lost datagram costs a moment's wait (the buffer was no deeper than a
        // steady stream needs); from there on the tone is whole.
        let whole = (20..95).filter(|&f| speaker.level(f..f + 1) > 9_000.0).count();
        assert!(whole >= 73, "{whole} of 75 frames of the tone came through");

        // The speaker falls silent for two seconds: what plays is the pause's own quiet.
        up.set_muted(true);
        let before = speaker.played.len() / 320;
        for frame in voice.chunks(320) {
            let packets = up.push(frame, 16_000);
            speaker.tick(packets);
        }
        let quiet = &speaker.played[(before + 30) * 320..];
        assert!(quiet.iter().all(|s| s.abs() < 600), "peak {} in a pause", quiet.iter().map(|s| s.abs()).max().unwrap());

        // And speaks again, on a line that has gone over to another format meanwhile.
        up.set_muted(false);
        up.bind("node", "call", Some(NARROW), std::iter::empty());
        let before = speaker.played.len() / 320;
        for frame in voice.chunks(320).take(50) {
            let packets = up.push(frame, 16_000);
            assert!(packets.iter().all(|p| p.voice.format == NARROW.format));
            speaker.tick(packets);
        }
        let heard = speaker.level(before + 15..before + 45);
        assert!(heard > 8_000.0, "the tone came back at {heard}");
    }

    #[test]
    fn downlink_ringtone_synthesizes_clean_bell_triad_at_16k_and_48k_and_silences_on_clear() {
        let mut down = Downlink::new();
        down.bind_ringtone();
        for hz in [16_000_u32, 48_000_u32] {
            down.clear();
            down.bind_ringtone();
            let mut note1 = vec![0i16; (hz as usize) / 10]; // first 100ms (G5 = 783.99 Hz)
            down.pull(&mut note1, hz);
            assert_eq!(note1[0], 0, "raised-cosine attack must start cleanly at 0");
            assert!(level(&note1, 783.99, hz) > 2_000.0, "missing G5 ringtone energy at {hz} Hz");
        }
        down.clear();
        let mut quiet = [123i16; 320];
        down.pull(&mut quiet, 16_000);
        assert!(quiet.iter().all(|&s| s == 0));
    }
}
