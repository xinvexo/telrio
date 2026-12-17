//! A call's voice as its line carries it.
//!
//! A line of a node speaks to its network in one of a handful of formats: AMR-WB or AMR
//! (RFC 4867, octet-aligned or bandwidth-efficient) and G.711 (RFC 3551). The node does not
//! transcode. What the network sends goes on to whoever has the call as it came, packet for
//! packet, and what that end sends goes to the network as it came. The codec runs where there
//! is a processor to spare and an ear or a microphone to serve: in the client, and on the node
//! only for a program on its own device that asks for sound.
//!
//! Here are the formats, the packet that crosses between the two ends (`VoicePacket`: what an
//! RTP packet says of itself, and its payload), and the two halves of the codec:
//! `VoiceEncoder` (sound to payloads, with the pauses left out as a phone leaves them out)
//! and `VoiceDecoder` (payloads to sound, with what was lost or left out made up).
//!
//! A frame that was lost is made up with the frame after it in hand, where that one has
//! come (`VoiceDecoder::conceal`): a line that loses one frame in six, at random, as a
//! tunnel across half the world does of an evening, mostly loses them one at a time.

use amr_nb::{
    rfc4867 as nb_4867, Decoder as AmrNbDecoder, Dtx as NbDtx, Encoder as AmrNbEncoder, Mode as NbMode,
    RxFrameType as NbRx, MAX_SERIAL_SIZE as NB_MAX_BITS,
};
use amr_wb::{
    rfc4867 as wb_4867, Decoder as AmrWbDecoder, Dtx as WbDtx, Encoder as AmrWbEncoder, Mode as WbMode,
    RxFrameType as WbRx, MAX_SERIAL_SIZE as WB_MAX_BITS,
};
use audio_codec_algorithms::{decode_alaw, decode_ulaw, encode_alaw, encode_ulaw};
use serde::{Deserialize, Serialize};

use crate::SampleRate;

/// Frames of one payload that are taken: a packet carries one, and some networks two.
const MAX_FRAMES_PER_PACKET: usize = 4;
/// The longest payload a voice packet is taken with (G.711 at 40 ms is 320 bytes).
pub const MAX_VOICE_PAYLOAD_BYTES: usize = 512;
/// What a voice packet says of itself in front of its payload, where packets follow one
/// another in a stream of bytes: marker and format, sequence number, timestamp.
const RECORD_HEADER_LEN: usize = 7;

/// How a call's voice is coded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceFormat {
    /// AMR-WB, 16 kHz, RFC 4867 with every field on an octet boundary.
    AmrWbOctetAligned,
    /// AMR-WB, 16 kHz, RFC 4867 bandwidth-efficient.
    AmrWb,
    /// AMR, 8 kHz, RFC 4867 with every field on an octet boundary.
    AmrOctetAligned,
    /// AMR, 8 kHz, RFC 4867 bandwidth-efficient.
    Amr,
    /// G.711 A-law, 8 kHz.
    Pcma,
    /// G.711 mu-law, 8 kHz.
    Pcmu,
}

impl VoiceFormat {
    /// The RTP payload type the format travels under between a node and a client: G.711's
    /// own (RFC 3551), and for AMR, which has none, the numbers a node offers its network.
    pub const fn payload_type(self) -> u8 {
        match self {
            Self::AmrWbOctetAligned => 96,
            Self::AmrWb => 97,
            Self::AmrOctetAligned => 98,
            Self::Amr => 99,
            Self::Pcma => 8,
            Self::Pcmu => 0,
        }
    }

    pub const fn from_payload_type(payload_type: u8) -> Option<Self> {
        Some(match payload_type {
            96 => Self::AmrWbOctetAligned,
            97 => Self::AmrWb,
            98 => Self::AmrOctetAligned,
            99 => Self::Amr,
            8 => Self::Pcma,
            0 => Self::Pcmu,
            _ => return None,
        })
    }

    /// The rate of the sound, which is also the clock of a packet's timestamp.
    pub const fn rate(self) -> SampleRate {
        match self {
            Self::AmrWbOctetAligned | Self::AmrWb => SampleRate::Hz16000,
            _ => SampleRate::Hz8000,
        }
    }

    /// The AMR modes there are in this format, a bit for each (none for G.711).
    const fn all_modes(self) -> u16 {
        match self {
            Self::AmrWbOctetAligned | Self::AmrWb => 0x01FF,
            Self::AmrOctetAligned | Self::Amr => 0x00FF,
            Self::Pcma | Self::Pcmu => 0,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::AmrWbOctetAligned | Self::AmrWb => "AMR-WB",
            Self::AmrOctetAligned | Self::Amr => "AMR",
            Self::Pcma => "PCMA",
            Self::Pcmu => "PCMU",
        }
    }
}

/// What a line and its network have agreed on for a call's voice: what whoever has the call
/// needs to know to speak on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineVoice {
    pub format: VoiceFormat,
    /// AMR: the modes the far end takes, bit `n` for mode `n` (RFC 4867 `mode-set`).
    pub modes: u16,
}

impl LineVoice {
    /// `modes`: the far end's mode set, or 0 when it names none (it takes them all).
    pub const fn new(format: VoiceFormat, modes: u16) -> Self {
        let all = format.all_modes();
        let modes = if modes & all == 0 { all } else { modes & all };
        Self { format, modes }
    }

    /// The highest mode the far end takes: the one to speak in until it asks for another.
    pub const fn top_mode(self) -> u8 {
        (u16::BITS - 1).saturating_sub(self.modes.leading_zeros()) as u8
    }

    const fn allows(self, mode: u8) -> bool {
        mode < 16 && self.modes & (1 << mode) != 0
    }
}

/// One packet of a call's voice, as it crosses between a node and whoever has the call:
/// what an RTP packet says of itself (RFC 3550), and its payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoicePacket {
    pub format: VoiceFormat,
    /// The packet is the first of a talkspurt (RFC 4867 §4.1).
    pub marker: bool,
    /// Counts the packets of the stream.
    pub seq: u16,
    /// When the packet's first sample was taken, in samples at the format's rate. It goes on
    /// through a pause in which nothing is sent.
    pub timestamp: u32,
    pub payload: Vec<u8>,
}

impl VoicePacket {
    pub fn new(format: VoiceFormat) -> Self {
        Self {
            format,
            marker: false,
            seq: 0,
            timestamp: 0,
            payload: Vec::with_capacity(64),
        }
    }

    /// The packet is one of a talkspurt. What comes between talkspurts (an AMR SID frame)
    /// says what the speaker's silence is like, and is followed by nothing for a while.
    /// Read off the payload's table of contents (RFC 4867 §4.3.2, §4.4.2): the type of its
    /// first frame.
    pub fn carries_speech(&self) -> bool {
        let (octet_aligned, top_mode) = match self.format {
            VoiceFormat::AmrWbOctetAligned => (true, 8),
            VoiceFormat::AmrWb => (false, 8),
            VoiceFormat::AmrOctetAligned => (true, 7),
            VoiceFormat::Amr => (false, 7),
            VoiceFormat::Pcma | VoiceFormat::Pcmu => return true,
        };
        match (octet_aligned, self.payload.as_slice()) {
            (true, [_, toc, ..]) => (toc >> 3) & 0x0F <= top_mode,
            (false, [first, second, ..]) => (first & 0x07) << 1 | second >> 7 <= top_mode,
            _ => false,
        }
    }

    /// The AMR mode the packet's sender asks its receiver to send in (RFC 4867 §4.3.1, the
    /// codec mode request that leads every payload), when it asks for one.
    pub fn mode_request(&self) -> Option<u8> {
        let top_mode = match self.format {
            VoiceFormat::AmrWbOctetAligned | VoiceFormat::AmrWb => 8,
            VoiceFormat::AmrOctetAligned | VoiceFormat::Amr => 7,
            VoiceFormat::Pcma | VoiceFormat::Pcmu => return None,
        };
        self.payload.first().map(|first| first >> 4).filter(|&mode| mode <= top_mode)
    }

    /// The packet as it lies in a stream of bytes, appended to `out`: its length, what it
    /// says of itself, and its payload.
    pub fn write_record(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&((RECORD_HEADER_LEN + self.payload.len()) as u16).to_be_bytes());
        out.push(u8::from(self.marker) << 7 | self.format.payload_type());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    /// The first packet of `bytes` as `write_record` wrote it, and what follows it. `None`:
    /// there is no whole packet there. A record that is no voice packet (a format this does
    /// not know, no payload or too much of it) is `Some(None)`, with what follows it.
    pub fn read_record(bytes: &[u8]) -> Option<(Option<Self>, &[u8])> {
        let (len, rest) = bytes.split_first_chunk::<2>()?;
        let (record, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        let packet = record.split_first_chunk::<RECORD_HEADER_LEN>().and_then(|(head, payload)| {
            Some(Self {
                format: VoiceFormat::from_payload_type(head[0] & 0x7F)?,
                marker: head[0] & 0x80 != 0,
                seq: u16::from_be_bytes([head[1], head[2]]),
                timestamp: u32::from_be_bytes([head[3], head[4], head[5], head[6]]),
                payload: payload.to_vec(),
            })
            .filter(|packet| !packet.payload.is_empty() && packet.payload.len() <= MAX_VOICE_PAYLOAD_BYTES)
        });
        Some((packet, rest))
    }
}

fn wb_packing(format: VoiceFormat) -> wb_4867::Packing {
    match format {
        VoiceFormat::AmrWbOctetAligned => wb_4867::Packing::OctetAligned,
        _ => wb_4867::Packing::BandwidthEfficient,
    }
}

fn nb_packing(format: VoiceFormat) -> nb_4867::Packing {
    match format {
        VoiceFormat::AmrOctetAligned => nb_4867::Packing::OctetAligned,
        _ => nb_4867::Packing::BandwidthEfficient,
    }
}

/* ------------------------------------------------------------------ sound to payloads */

enum Coder {
    AmrWb(Box<AmrWbEncoder>),
    Amr(Box<AmrNbEncoder>),
    G711,
}

/// Sound to payloads: 20 ms at a time, at the format's rate.
///
/// AMR runs with discontinuous transmission, as it does between phones: while there is
/// nothing to hear it makes a SID frame every 160 ms and nothing in between, and the far
/// end's decoder fills the pause with comfort noise.
pub struct VoiceEncoder {
    voice: LineVoice,
    /// AMR: the mode frames are coded in.
    mode: u8,
    coder: Coder,
    /// The last payload carried speech (the next one after a pause is marked).
    talking: bool,
}

impl VoiceEncoder {
    pub fn new(voice: LineVoice) -> Self {
        Self {
            voice,
            mode: voice.top_mode(),
            coder: match voice.format {
                VoiceFormat::AmrWbOctetAligned | VoiceFormat::AmrWb => Coder::AmrWb(Box::new(AmrWbEncoder::new(WbDtx::On))),
                VoiceFormat::AmrOctetAligned | VoiceFormat::Amr => Coder::Amr(Box::new(AmrNbEncoder::new(NbDtx::Vad1))),
                VoiceFormat::Pcma | VoiceFormat::Pcmu => Coder::G711,
            },
            talking: false,
        }
    }

    pub fn voice(&self) -> LineVoice {
        self.voice
    }

    /// The far end asks for frames of this mode (RFC 4867 codec mode request). A mode it
    /// said it does not take is not one it can ask for.
    pub fn request_mode(&mut self, mode: u8) {
        if self.voice.allows(mode) {
            self.mode = mode;
        }
    }

    /// The payload of the next 20 ms, into `payload`: `pcm` is that much sound at the
    /// format's rate. `Some(marker)`: there is a packet to send, the first of a talkspurt if
    /// `marker`. `None`: nothing is sent for this frame (it lies in a pause), and time goes on.
    pub fn encode(&mut self, pcm: &[i16], payload: &mut Vec<u8>) -> Option<bool> {
        let format = self.voice.format;
        payload.clear();
        // `speech`: the frame is one of a talkspurt (a SID frame is not).
        let speech = match &mut self.coder {
            Coder::AmrWb(enc) => {
                let mode = WbMode::from_index(usize::from(self.mode)).unwrap_or(WbMode::MD2385);
                let coded = enc.encode(mode, pcm.try_into().ok()?);
                if coded.frame_type == WbRx::NoData {
                    self.talking = false;
                    return None;
                }
                let speech = coded.frame_type == WbRx::SpeechGood;
                *payload = wb_4867::write_rtp(None, &[coded], wb_packing(format)).ok()?;
                speech
            }
            Coder::Amr(enc) => {
                let mode = NbMode::from_index(usize::from(self.mode)).unwrap_or(NbMode::MR122);
                let coded = enc.encode(mode, pcm.try_into().ok()?);
                if coded.frame_type == NbRx::NoData {
                    self.talking = false;
                    return None;
                }
                let speech = coded.frame_type == NbRx::SpeechGood;
                *payload = nb_4867::write_rtp(None, &[coded], nb_packing(format)).ok()?;
                speech
            }
            Coder::G711 => {
                if pcm.len() != format.rate().samples_per_20ms() {
                    return None;
                }
                let law = if format == VoiceFormat::Pcma { encode_alaw } else { encode_ulaw };
                payload.extend(pcm.iter().map(|&s| law(s)));
                // G.711 has no pause to speak of, and so no talkspurt to mark the start of.
                return Some(false);
            }
        };
        let starts_talkspurt = speech && !self.talking;
        self.talking = speech;
        Some(starts_talkspurt)
    }
}

/* ------------------------------------------------------------------ payloads to sound */

/// One frame of a payload: 20 ms of the stream.
pub enum VoiceFrame {
    AmrWb(Box<wb_4867::Frame>),
    Amr(Box<nb_4867::Frame>),
    /// G.711, which is its own sound.
    Pcm(Vec<i16>),
}

impl VoiceFrame {
    /// The frame is one of a talkspurt. (What comes between talkspurts says what the silence
    /// is like, and is followed by nothing for a while.)
    pub fn is_speech(&self) -> bool {
        match self {
            Self::AmrWb(f) => !matches!(f.frame_type, WbRx::SidFirst | WbRx::SidUpdate | WbRx::SidBad | WbRx::NoData),
            Self::Amr(f) => !matches!(f.frame_type, NbRx::SidFirst | NbRx::SidUpdate | NbRx::SidBad | NbRx::NoData),
            Self::Pcm(_) => true,
        }
    }
}

enum Decoder {
    AmrWb(Box<AmrWbDecoder>),
    Amr(Box<AmrNbDecoder>),
    G711,
}

/// Payloads to sound: 20 ms at a time, at the format's rate.
pub struct VoiceDecoder {
    format: VoiceFormat,
    decoder: Decoder,
    /// AMR: the mode of the last speech frame, which a lost one is made up in.
    mode: u8,
    /// The sender is in a pause: the last frame it sent was not speech.
    paused: bool,
    /// G.711: the last frame, which a lost one is made up from.
    last: Vec<i16>,
}

impl VoiceDecoder {
    pub fn new(format: VoiceFormat) -> Self {
        Self {
            format,
            decoder: match format {
                VoiceFormat::AmrWbOctetAligned | VoiceFormat::AmrWb => Decoder::AmrWb(Box::new(AmrWbDecoder::new())),
                VoiceFormat::AmrOctetAligned | VoiceFormat::Amr => Decoder::Amr(Box::new(AmrNbDecoder::new())),
                VoiceFormat::Pcma | VoiceFormat::Pcmu => Decoder::G711,
            },
            mode: LineVoice::new(format, 0).top_mode(),
            paused: false,
            last: Vec::new(),
        }
    }

    pub fn format(&self) -> VoiceFormat {
        self.format
    }

    /// The sender is in a pause: nothing comes from it for a while, and that is not loss.
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// The frames of a payload in `format`, in order, and the AMR mode its sender asks this
    /// end to send in (RFC 4867 codec mode request). A payload that is not of the format has
    /// no frames.
    pub fn frames(format: VoiceFormat, payload: &[u8]) -> (Vec<VoiceFrame>, Option<u8>) {
        match format {
            VoiceFormat::AmrWbOctetAligned | VoiceFormat::AmrWb => match wb_4867::read_rtp(payload, wb_packing(format)) {
                Ok((cmr, frames)) => (
                    frames.take(MAX_FRAMES_PER_PACKET).map(|f| VoiceFrame::AmrWb(Box::new(f))).collect(),
                    cmr.map(|mode| mode as u8),
                ),
                Err(_) => (Vec::new(), None),
            },
            VoiceFormat::AmrOctetAligned | VoiceFormat::Amr => match nb_4867::read_rtp(payload, nb_packing(format)) {
                Ok((cmr, frames)) => (
                    frames.take(MAX_FRAMES_PER_PACKET).map(|f| VoiceFrame::Amr(Box::new(f))).collect(),
                    cmr.map(|mode| mode as u8),
                ),
                Err(_) => (Vec::new(), None),
            },
            VoiceFormat::Pcma | VoiceFormat::Pcmu => {
                let law = if format == VoiceFormat::Pcma { decode_alaw } else { decode_ulaw };
                let frames = payload
                    .chunks_exact(format.rate().samples_per_20ms())
                    .take(MAX_FRAMES_PER_PACKET)
                    .map(|frame| VoiceFrame::Pcm(frame.iter().map(|&b| law(b)).collect()))
                    .collect();
                (frames, None)
            }
        }
    }

    fn samples(&self) -> usize {
        self.format.rate().samples_per_20ms()
    }

    /// The sound of `frame`, into `out`: always a whole frame at the format's rate.
    pub fn decode(&mut self, frame: &VoiceFrame, out: &mut Vec<i16>) {
        out.clear();
        let samples = self.samples();
        match (&mut self.decoder, frame) {
            (Decoder::AmrWb(dec), VoiceFrame::AmrWb(f)) => {
                let mut pcm = [0i16; 320];
                dec.decode(f.frame_type, f.mode, &f.bits, &mut pcm);
                out.extend_from_slice(&pcm);
                self.paused = !frame.is_speech();
                if !self.paused {
                    self.mode = f.mode as u8;
                }
            }
            (Decoder::Amr(dec), VoiceFrame::Amr(f)) => {
                let mut pcm = [0i16; 160];
                dec.decode(f.frame_type, f.mode, &f.bits, &mut pcm);
                out.extend_from_slice(&pcm);
                self.paused = !frame.is_speech();
                if !self.paused {
                    self.mode = f.mode as u8;
                }
            }
            (Decoder::G711, VoiceFrame::Pcm(pcm)) if pcm.len() == samples => {
                out.extend_from_slice(pcm);
                self.last.clone_from(pcm);
                self.paused = false;
            }
            // A frame of another format than the stream's: nothing to make sound of.
            _ => out.resize(samples, 0),
        }
    }

    /// 20 ms in place of a frame that was lost, into `out`. `next`: the frame that follows
    /// the loss, where it has come already, and the number of frames still lost before it
    /// (0: it follows this one).
    ///
    /// AMR-WB with speech on both sides of the loss: the frame is made up from the two, and
    /// the speech goes on through the loss at its level. Otherwise the decoder goes on from
    /// what it last heard, more faintly with each frame in a row.
    pub fn conceal(&mut self, next: Option<(&VoiceFrame, usize)>, out: &mut Vec<i16>) {
        out.clear();
        match &mut self.decoder {
            Decoder::AmrWb(dec) => {
                let next = next.and_then(|(frame, more)| match frame {
                    VoiceFrame::AmrWb(frame) => Some((&**frame, more)),
                    _ => None,
                });
                let mut pcm = [0i16; 320];
                dec.decode_lost(next, &mut pcm);
                out.extend_from_slice(&pcm);
            }
            Decoder::Amr(dec) => {
                let mode = NbMode::from_index(usize::from(self.mode)).unwrap_or(NbMode::MR122);
                let mut pcm = [0i16; 160];
                dec.decode(NbRx::SpeechBad, mode, &[0; NB_MAX_BITS], &mut pcm);
                out.extend_from_slice(&pcm);
            }
            Decoder::G711 => {
                // The last 10 ms again, at three quarters of its level.
                let samples = self.format.rate().samples_per_20ms();
                if self.last.len() == samples {
                    let pitch = &self.last[samples / 2..];
                    out.extend((0..samples).map(|i| (i32::from(pitch[i % pitch.len()]) * 3 / 4) as i16));
                    self.last.clone_from(out);
                } else {
                    out.resize(samples, 0);
                }
            }
        }
    }

    /// 20 ms for which the sender sent nothing, into `out`: the comfort noise its last SID
    /// frame described (AMR), or silence.
    pub fn idle(&mut self, out: &mut Vec<i16>) {
        out.clear();
        match &mut self.decoder {
            Decoder::AmrWb(dec) => {
                let mode = WbMode::from_index(usize::from(self.mode)).unwrap_or(WbMode::MD2385);
                let mut pcm = [0i16; 320];
                dec.decode(WbRx::NoData, mode, &[0; WB_MAX_BITS], &mut pcm);
                out.extend_from_slice(&pcm);
            }
            Decoder::Amr(dec) => {
                let mode = NbMode::from_index(usize::from(self.mode)).unwrap_or(NbMode::MR122);
                let mut pcm = [0i16; 160];
                dec.decode(NbRx::NoData, mode, &[0; NB_MAX_BITS], &mut pcm);
                out.extend_from_slice(&pcm);
            }
            Decoder::G711 => {
                out.resize(self.format.rate().samples_per_20ms(), 0);
                self.last.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORMATS: [VoiceFormat; 6] = [
        VoiceFormat::AmrWbOctetAligned,
        VoiceFormat::AmrWb,
        VoiceFormat::AmrOctetAligned,
        VoiceFormat::Amr,
        VoiceFormat::Pcma,
        VoiceFormat::Pcmu,
    ];

    fn tone(frames: usize, rate: SampleRate) -> Vec<i16> {
        (0..frames * rate.samples_per_20ms())
            .map(|i| (10_000.0 * (std::f64::consts::TAU * 440.0 * i as f64 / f64::from(rate.hz())).sin()) as i16)
            .collect()
    }

    fn energy(pcm: &[i16]) -> i64 {
        pcm.iter().map(|&s| i64::from(s) * i64::from(s)).sum()
    }

    #[test]
    fn a_format_keeps_its_payload_type_and_its_modes() {
        for format in FORMATS {
            assert_eq!(VoiceFormat::from_payload_type(format.payload_type()), Some(format));
        }
        assert_eq!(VoiceFormat::from_payload_type(111), None);

        // A far end that names no modes takes them all; one that names some takes those.
        assert_eq!(LineVoice::new(VoiceFormat::AmrWb, 0).modes, 0x1FF);
        assert_eq!(LineVoice::new(VoiceFormat::AmrWb, 0).top_mode(), 8);
        assert_eq!(LineVoice::new(VoiceFormat::Amr, 0x1FF).top_mode(), 7);
        assert_eq!(LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0b111).top_mode(), 2);
        assert_eq!(LineVoice::new(VoiceFormat::Pcma, 0x1FF).modes, 0);
    }

    #[test]
    fn what_is_said_in_any_format_is_heard_at_the_other_end() {
        for format in FORMATS {
            let rate = format.rate();
            let n = rate.samples_per_20ms();
            let mut enc = VoiceEncoder::new(LineVoice::new(format, 0));
            let mut dec = VoiceDecoder::new(format);
            let (mut payload, mut out) = (Vec::new(), Vec::new());
            let mut heard = 0i64;
            for (i, frame) in tone(10, rate).chunks_exact(n).enumerate() {
                let marker = enc.encode(frame, &mut payload).expect("a tone is not a pause");
                // The talkspurt is marked where it starts, in a format that has pauses.
                assert_eq!(marker, i == 0 && !matches!(format, VoiceFormat::Pcma | VoiceFormat::Pcmu), "{format:?}");
                let (frames, asked) = VoiceDecoder::frames(format, &payload);
                assert_eq!((frames.len(), asked), (1, None), "{format:?}");
                assert!(frames[0].is_speech());
                dec.decode(&frames[0], &mut out);
                assert_eq!(out.len(), n);
                heard += energy(&out);
            }
            assert!(heard > 1_000_000, "{format:?}: a tone came out at {heard}");
            assert!(!dec.paused());

            // A frame that was lost is made up from what was heard, and is not silence.
            dec.conceal(None, &mut out);
            assert!(out.len() == n && energy(&out) > 10_000, "{format:?}: nothing made up");
            // What is not a payload of the format has no frames in it.
            assert!(VoiceDecoder::frames(format, &[]).0.is_empty(), "{format:?}");
        }
    }

    /// Silence is sent as a SID frame every 160 ms and nothing in between; the receiver fills
    /// the pause with comfort noise, frame by frame, and speech comes back marked.
    #[test]
    fn a_pause_in_the_speech_is_not_sent_and_is_filled_with_comfort_noise() {
        for format in [VoiceFormat::AmrWbOctetAligned, VoiceFormat::AmrWb, VoiceFormat::AmrOctetAligned, VoiceFormat::Amr] {
            let rate = format.rate();
            let n = rate.samples_per_20ms();
            let mut enc = VoiceEncoder::new(LineVoice::new(format, 0));
            let mut dec = VoiceDecoder::new(format);
            let (speech, silence) = (tone(1, rate), vec![0i16; n]);
            let (mut payload, mut out) = (Vec::new(), Vec::new());

            // One frame of the call: what is sent, whether it is marked, and what is played.
            let mut frame = |enc: &mut VoiceEncoder, dec: &mut VoiceDecoder, pcm: &[i16]| -> (bool, bool, usize) {
                let sent = enc.encode(pcm, &mut payload);
                match sent {
                    Some(_) => VoiceDecoder::frames(format, &payload).0.iter().for_each(|f| dec.decode(f, &mut out)),
                    None => dec.idle(&mut out),
                }
                (sent.is_some(), sent == Some(true), out.len())
            };

            let talk: Vec<_> = (0..10).map(|_| frame(&mut enc, &mut dec, &speech)).collect();
            assert!(talk.iter().all(|t| t.0 && t.2 == n), "{format:?}: {talk:?}");
            assert!(talk[0].1 && talk[1..].iter().all(|t| !t.1), "{format:?}: {talk:?}");

            // Two seconds of silence: a handful of packets, and a frame to play for every one.
            let pause: Vec<_> = (0..100).map(|_| frame(&mut enc, &mut dec, &silence)).collect();
            let sent = pause.iter().filter(|t| t.0).count();
            assert!((8..=30).contains(&sent), "{format:?}: {sent} packets in a 2 s pause");
            assert!(pause.iter().all(|t| t.2 == n && !t.1), "{format:?}");
            assert!(dec.paused(), "{format:?}");

            // Speech again: marked, and the receiver is out of its pause at once.
            assert_eq!(frame(&mut enc, &mut dec, &speech), (true, true, n), "{format:?}");
            assert!(!dec.paused(), "{format:?}");
        }
    }

    #[test]
    fn the_far_end_is_sent_the_mode_it_asks_for_among_those_it_takes() {
        let voice = LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0b0000_0111);
        let mut enc = VoiceEncoder::new(voice);
        let pcm = tone(1, SampleRate::Hz16000);
        let mut payload = Vec::new();
        let mode_of = |payload: &[u8]| match &VoiceDecoder::frames(voice.format, payload).0[0] {
            VoiceFrame::AmrWb(f) => f.mode as u8,
            _ => unreachable!(),
        };
        enc.encode(&pcm, &mut payload).unwrap();
        assert_eq!(mode_of(&payload), 2, "the highest it takes, to begin with");
        enc.request_mode(0);
        enc.encode(&pcm, &mut payload).unwrap();
        assert_eq!(mode_of(&payload), 0);
        // A mode it said it does not take is not sent, whoever asks.
        enc.request_mode(8);
        enc.encode(&pcm, &mut payload).unwrap();
        assert_eq!(mode_of(&payload), 0);

        // What a payload asks of its receiver is read with its frames, and off the packet
        // as it is; most ask for nothing.
        let asking = wb_4867::write_rtp(Some(WbMode::MD885), &[wb_4867::Frame::no_data()], wb_4867::Packing::OctetAligned).unwrap();
        assert_eq!(VoiceDecoder::frames(voice.format, &asking).1, Some(1));
        let mut packet = VoicePacket { payload: asking, ..VoicePacket::new(voice.format) };
        assert_eq!(packet.mode_request(), Some(1));
        packet.payload.clone_from(&payload);
        assert_eq!(packet.mode_request(), None);
        packet.format = VoiceFormat::Pcma;
        assert_eq!(packet.mode_request(), None);
    }

    #[test]
    fn a_packet_says_whether_it_is_speech_and_crosses_a_stream_of_bytes_as_it_is() {
        for format in FORMATS {
            let rate = format.rate();
            let mut enc = VoiceEncoder::new(LineVoice::new(format, 0));
            let mut packet = VoicePacket::new(format);
            let mut bytes = Vec::new();
            let (mut speech, mut pauses) = (0, 0);
            let sound = tone(10, rate).into_iter().chain(std::iter::repeat_n(0, 60 * rate.samples_per_20ms())).collect::<Vec<_>>();
            for (i, frame) in sound.chunks_exact(rate.samples_per_20ms()).enumerate() {
                let Some(marker) = enc.encode(frame, &mut packet.payload) else { continue };
                (packet.marker, packet.seq, packet.timestamp) = (marker, i as u16, i as u32 * 160);
                // What the payload's table of contents says is what its frames are.
                let frames = VoiceDecoder::frames(format, &packet.payload).0;
                assert_eq!(packet.carries_speech(), frames[0].is_speech(), "{format:?} frame {i}");
                speech += usize::from(packet.carries_speech());
                pauses += usize::from(!packet.carries_speech());
                packet.write_record(&mut bytes);
                let (read, rest) = VoicePacket::read_record(&bytes).unwrap();
                assert_eq!((read.as_ref(), rest.len()), (Some(&packet), 0), "{format:?} frame {i}");
                // Cut short, it is not there yet.
                assert!(VoicePacket::read_record(&bytes[..bytes.len() - 1]).is_none());
                bytes.clear();
            }
            let has_pauses = !matches!(format, VoiceFormat::Pcma | VoiceFormat::Pcmu);
            assert!(speech >= 10 && (pauses > 3) == has_pauses, "{format:?}: {speech} of speech, {pauses} of pauses");
        }
        // A record of something else is passed over, and what follows it is still read.
        let mut bytes = vec![0, 8, 111, 0, 1, 0, 0, 0, 0, 5];
        let packet = VoicePacket { payload: vec![7], ..VoicePacket::new(VoiceFormat::Pcmu) };
        packet.write_record(&mut bytes);
        let (unknown, rest) = VoicePacket::read_record(&bytes).unwrap();
        assert_eq!((unknown, VoicePacket::read_record(rest).unwrap().0), (None, Some(packet)));
    }

    /// A wideband frame lost in the middle of speech: with the frame after it in hand it is
    /// made up from both sides and the speech keeps its level; without, the decoder plays
    /// the last one on, fainter. A frame of a pause after the loss is nothing to make one of.
    #[test]
    fn a_lost_frame_is_made_up_from_the_frame_after_it_where_that_has_come() {
        // Something like a voice: a pitch that glides, harmonics that come and go.
        let mut phase = 0.0f64;
        let pcm: Vec<i16> = (0..60 * 320)
            .map(|i| {
                let t = i as f64 / 16_000.0;
                phase += std::f64::consts::TAU * (130.0 + 30.0 * (3.0 * t).sin()) / 16_000.0;
                let voice: f64 = (1..=12).map(|h| (phase * h as f64).sin() / h as f64 * (1.0 + (t * h as f64).cos())).sum();
                (voice * 3_000.0) as i16
            })
            .collect();
        for format in [VoiceFormat::AmrWbOctetAligned, VoiceFormat::AmrWb] {
            let mut enc = VoiceEncoder::new(LineVoice::new(format, 0b100));
            let mut payload = Vec::new();
            let frames: Vec<VoiceFrame> = pcm
                .as_chunks::<320>()
                .0
                .iter()
                .map(|frame| {
                    enc.encode(frame, &mut payload).expect("speech");
                    VoiceDecoder::frames(format, &payload).0.remove(0)
                })
                .collect();
            // Every sixth frame is lost: what the lost frames sound like, against the same
            // frames when they come.
            let heard = |next_known: bool| {
                let mut dec = VoiceDecoder::new(format);
                let (mut out, mut lost, mut whole) = (Vec::new(), 0i64, 0i64);
                let mut reference = VoiceDecoder::new(format);
                let mut sound = Vec::new();
                for (n, frame) in frames.iter().enumerate() {
                    reference.decode(frame, &mut sound);
                    if n % 6 == 5 && n + 1 < frames.len() {
                        dec.conceal(next_known.then(|| (&frames[n + 1], 0)), &mut out);
                        (lost, whole) = (lost + energy(&out), whole + energy(&sound));
                    } else {
                        dec.decode(frame, &mut out);
                    }
                    assert_eq!(out.len(), 320);
                }
                10.0 * (lost as f64 / whole as f64).log10()
            };
            let (made_up, played_on) = (heard(true), heard(false));
            assert!(made_up.abs() < 3.5 && played_on < -4.0, "{format:?}: {made_up:.1} dB with the next frame, {played_on:.1} dB without");

            // What follows the loss is no speech, or is of another codec: as without it.
            let mut dec = VoiceDecoder::new(format);
            let (mut out, mut alone) = (Vec::new(), Vec::new());
            frames[..10].iter().for_each(|frame| dec.decode(frame, &mut out));
            let mut same = VoiceDecoder::new(format);
            frames[..10].iter().for_each(|frame| same.decode(frame, &mut alone));
            let pause = VoiceFrame::AmrWb(Box::new(wb_4867::Frame::no_data()));
            dec.conceal(Some((&pause, 0)), &mut out);
            same.conceal(Some((&VoiceFrame::Pcm(vec![0; 160]), 0)), &mut alone);
            assert_eq!(out, alone);
            same.conceal(None, &mut alone);
            dec.conceal(None, &mut out);
            assert_eq!(out, alone);
        }
        // The other formats take what follows a loss and go on as they did.
        for format in [VoiceFormat::Amr, VoiceFormat::Pcma] {
            let n = format.rate().samples_per_20ms();
            let mut enc = VoiceEncoder::new(LineVoice::new(format, 0));
            let mut dec = VoiceDecoder::new(format);
            let (mut payload, mut out) = (Vec::new(), Vec::new());
            let mut next = None;
            for frame in tone(6, format.rate()).chunks_exact(n) {
                enc.encode(frame, &mut payload).unwrap();
                next = VoiceDecoder::frames(format, &payload).0.pop();
                dec.decode(next.as_ref().unwrap(), &mut out);
            }
            dec.conceal(next.as_ref().map(|frame| (frame, 0)), &mut out);
            assert!(out.len() == n && energy(&out) > 10_000, "{format:?}");
        }
    }

    #[test]
    fn a_payload_of_two_frames_is_two_frames() {
        let mut enc = AmrWbEncoder::new(WbDtx::Off);
        let pcm = tone(2, SampleRate::Hz16000);
        let coded: Vec<_> = pcm.as_chunks::<320>().0.iter().map(|frame| enc.encode(WbMode::MD1265, frame)).collect();
        for format in [VoiceFormat::AmrWbOctetAligned, VoiceFormat::AmrWb] {
            let payload = wb_4867::write_rtp(None, &coded, wb_packing(format)).unwrap();
            let (frames, _) = VoiceDecoder::frames(format, &payload);
            assert_eq!(frames.len(), 2, "{format:?}");
            let mut dec = VoiceDecoder::new(format);
            let mut out = Vec::new();
            frames.iter().for_each(|f| dec.decode(f, &mut out));
            assert_eq!(out.len(), 320);
        }
        // G.711 at 40 ms a packet.
        assert_eq!(VoiceDecoder::frames(VoiceFormat::Pcma, &[0xD5; 320]).0.len(), 2);
    }
}
