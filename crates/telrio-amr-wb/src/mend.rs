// Not part of the amr-wb crate as published (0.4.4): added in this tree.

//! A frame that was lost, made up from the frames on both sides of it.
//!
//! The concealment of TS 26.191 knows the past alone. It plays the last frame on, its
//! spectrum drawn towards the long-term mean, its gains turned down, and what it leaves in
//! the predictors of the spectrum and of the gain is a guess that the frames after the loss
//! are then decoded against: a lost frame is heard as a dull dip, and after it as a stretch
//! of speech that is not quite the speaker's.
//!
//! Behind a jitter buffer the frame *after* a lost one is as a rule there by the time the
//! lost one is due. Then the lost frame need not be guessed from one side. It is written
//! out as a frame of its own, in the bits a frame is sent in, and given to the decoder as
//! any frame is:
//!
//! - its spectrum (the ISFs) lies on the way from the last frame's to the next one's, as
//!   the next frame's will come out behind it, and is quantised as the encoder would;
//! - its pitch lags run in a line from the last lag before to the first one after, so the
//!   pitch pulses the next frame builds on are about where its encoder had them;
//! - its gains are the mean of the gains around it (one subframe's gain says little of the
//!   next one's, their mean says what level the speech is at), which is also what the next
//!   frame's gains are then predicted from;
//! - its code vectors, of which nothing can be known, are those of the neighbouring
//!   subframes.
//!
//! Nothing of the decoder is bent for it: the frame made up is a frame, and the state it
//! leaves is the state a frame leaves.

use crate::cnst::{M, MAX_SERIAL_SIZE, Mode};
use crate::tables::*;

const PIT_MIN: i32 = crate::cnst::PIT_MIN as i32;
const PIT_FR2: i32 = crate::cnst::PIT_FR2 as i32;
const PIT_FR1_9B: i32 = crate::cnst::PIT_FR1_9B as i32;
const PIT_FR1_8B: i32 = crate::cnst::PIT_FR1_8B as i32;
const PIT_MAX: i32 = crate::cnst::PIT_MAX as i32;

/// How the bits of a speech frame of a mode are laid out, in the order the decoder reads
/// them: the voice activity bit, the ISF indices, and for each of four subframes its lag,
/// its filter bit, its code indices, its gain index and (23.85 kbit/s) its high-band gain.
struct Layout {
    isf: &'static [usize],
    /// Bits of a lag coded by itself, and of one coded against the last such.
    lag: (usize, usize),
    /// The third subframe's lag is coded by itself as the first one's is.
    third_alone: bool,
    /// The subframes say whether the adaptive codebook is low-pass filtered.
    filter_bit: bool,
    code: &'static [usize],
    gain: usize,
    high_band: bool,
}

fn layout(mode: Mode) -> Layout {
    let low = matches!(mode, Mode::MD66 | Mode::MD885);
    Layout {
        isf: if mode == Mode::MD66 { &[8, 8, 7, 7, 6] } else { &[8, 8, 6, 7, 7, 5, 5] },
        lag: if low { (8, 5) } else { (9, 6) },
        third_alone: mode != Mode::MD66,
        filter_bit: !low,
        code: match mode {
            Mode::MD66 => &[12],
            Mode::MD885 => &[5, 5, 5, 5],
            Mode::MD1265 => &[9, 9, 9, 9],
            Mode::MD1425 => &[13, 13, 9, 9],
            Mode::MD1585 => &[13, 13, 13, 13],
            Mode::MD1825 => &[2, 2, 2, 2, 14, 14, 14, 14],
            Mode::MD1985 => &[10, 10, 2, 2, 10, 10, 14, 14],
            Mode::MD2305 | Mode::MD2385 => &[11, 11, 11, 11, 11, 11, 11, 11],
        },
        gain: if low { 6 } else { 7 },
        high_band: mode == Mode::MD2385,
    }
}

/// One subframe's fields.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Sub {
    /// The pitch lag, in quarters of a sample.
    lag: i32,
    filter: i16,
    code: [i16; 8],
    gain: i16,
    high_band: i16,
}

/// The fields of a speech frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Fields {
    pub(crate) mode: Mode,
    isf: [i16; 7],
    sub: [Sub; 4],
}

/// Where the lags coded against a lag coded by itself begin (whole samples).
fn lag_floor(alone: i32) -> i32 {
    let floor = ((alone >> 2) - 8).max(PIT_MIN);
    if floor + 15 > PIT_MAX { PIT_MAX - 15 } else { floor }
}

/// The lag (quarters of a sample) an index of a lag coded by itself stands for.
fn lag_alone(index: i32, low: bool) -> i32 {
    if low {
        if index < (PIT_FR1_8B - PIT_MIN) * 2 {
            PIT_MIN * 4 + index * 2
        } else {
            (index + PIT_FR1_8B - (PIT_FR1_8B - PIT_MIN) * 2) * 4
        }
    } else if index < (PIT_FR2 - PIT_MIN) * 4 {
        PIT_MIN * 4 + index
    } else if index < (PIT_FR2 - PIT_MIN) * 4 + (PIT_FR1_9B - PIT_FR2) * 2 {
        PIT_FR2 * 4 + (index - (PIT_FR2 - PIT_MIN) * 4) * 2
    } else {
        (index + PIT_FR1_9B - (PIT_FR2 - PIT_MIN) * 4 - (PIT_FR1_9B - PIT_FR2) * 2) * 4
    }
}

/// The index of the lag nearest `lag` that can be coded by itself.
fn lag_alone_index(lag: i32, low: bool) -> i32 {
    let lag = lag.clamp(PIT_MIN * 4, PIT_MAX * 4);
    if low {
        if lag < PIT_FR1_8B * 4 - 1 {
            (lag - PIT_MIN * 4 + 1) / 2
        } else {
            (lag + 2) / 4 - PIT_FR1_8B + (PIT_FR1_8B - PIT_MIN) * 2
        }
    } else if lag < PIT_FR2 * 4 {
        lag - PIT_MIN * 4
    } else if lag < PIT_FR1_9B * 4 - 1 {
        (lag - PIT_FR2 * 4 + 1) / 2 + (PIT_FR2 - PIT_MIN) * 4
    } else {
        ((lag + 2) / 4).min(PIT_MAX) - PIT_FR1_9B + (PIT_FR2 - PIT_MIN) * 4 + (PIT_FR1_9B - PIT_FR2) * 2
    }
}

impl Fields {
    /// The fields of the speech frame `bits` of `mode`.
    pub(crate) fn read(mode: Mode, bits: &[i16; MAX_SERIAL_SIZE]) -> Self {
        let lay = layout(mode);
        let low = lay.lag.0 == 8;
        let mut at = 0;
        let mut take = |n: usize| {
            let v = bits[at..at + n].iter().fold(0i16, |v, &b| v << 1 | i16::from(b != 0));
            at += n;
            v
        };
        take(1);
        let mut isf = [0i16; 7];
        for (v, &n) in isf.iter_mut().zip(lay.isf) {
            *v = take(n);
        }
        let mut sub = [Sub::default(); 4];
        let mut floor = 0;
        for (k, s) in sub.iter_mut().enumerate() {
            if k == 0 || (k == 2 && lay.third_alone) {
                s.lag = lag_alone(i32::from(take(lay.lag.0)), low);
                floor = lag_floor(s.lag);
            } else {
                let index = i32::from(take(lay.lag.1));
                s.lag = floor * 4 + if low { index * 2 } else { index };
            }
            if lay.filter_bit {
                s.filter = take(1);
            }
            for (v, &n) in s.code.iter_mut().zip(lay.code) {
                *v = take(n);
            }
            s.gain = take(lay.gain);
            if lay.high_band {
                s.high_band = take(4);
            }
        }
        Self { mode, isf, sub }
    }

    /// The bits of the frame, with speech in it. A lag is written as the nearest one its
    /// place in the frame can say.
    pub(crate) fn write(&self) -> [i16; MAX_SERIAL_SIZE] {
        let lay = layout(self.mode);
        let low = lay.lag.0 == 8;
        let mut bits = [0i16; MAX_SERIAL_SIZE];
        let mut at = 0;
        let mut put = |v: i16, n: usize| {
            for i in (0..n).rev() {
                bits[at] = v >> i & 1;
                at += 1;
            }
        };
        put(1, 1);
        for (&v, &n) in self.isf.iter().zip(lay.isf) {
            put(v, n);
        }
        let mut floor = 0;
        for (k, s) in self.sub.iter().enumerate() {
            if k == 0 || (k == 2 && lay.third_alone) {
                let index = lag_alone_index(s.lag, low);
                put(index as i16, lay.lag.0);
                floor = lag_floor(lag_alone(index, low));
            } else {
                let past = (s.lag - floor * 4).clamp(0, 63);
                put(if low { ((past + 1) / 2).min(31) } else { past } as i16, lay.lag.1);
            }
            if lay.filter_bit {
                put(s.filter, 1);
            }
            for (&v, &n) in s.code.iter().zip(lay.code) {
                put(v, n);
            }
            put(s.gain, lay.gain);
            if lay.high_band {
                put(s.high_band, 4);
            }
        }
        bits
    }

    /// What the frame's ISF indices stand for: the quantised residual, before the mean and
    /// the prediction from the frame before are added (`Dpisf_2s_46b`, `Dpisf_2s_36b`).
    fn isf_residual(&self) -> [i16; M] {
        let ix = |k: usize| self.isf[k] as usize;
        let mut q = [0i16; M];
        q[..9].copy_from_slice(&DICO1_ISF[ix(0) * 9..][..9]);
        q[9..].copy_from_slice(&DICO2_ISF[ix(1) * 7..][..7]);
        let mut add = |from: usize, book: &[i16], index: usize, dim: usize| {
            for (v, &d) in q[from..from + dim].iter_mut().zip(&book[index * dim..][..dim]) {
                *v = v.wrapping_add(d);
            }
        };
        if self.mode == Mode::MD66 {
            add(9, &DICO23_ISF_36B, ix(4), 7);
            add(0, &DICO21_ISF_36B, ix(2), 5);
            add(5, &DICO22_ISF_36B, ix(3), 4);
        } else {
            add(0, &DICO21_ISF, ix(2), 3);
            add(3, &DICO22_ISF, ix(3), 3);
            add(6, &DICO23_ISF, ix(4), 3);
            add(9, &DICO24_ISF, ix(5), 3);
            add(12, &DICO25_ISF, ix(6), 4);
        }
        q
    }

    /// The gains the frame's four subframes have in the mean: the pitch gain, and the
    /// correction of the predicted code gain (dB).
    fn mean_gain(&self) -> (f32, f32) {
        let table = gain_table(self.mode);
        let sum = self.sub.iter().fold((0.0, 0.0), |sum, s| {
            let (pitch, correction) = gain(table, s.gain as usize);
            (sum.0 + pitch, sum.1 + correction)
        });
        (sum.0 / 4.0, sum.1 / 4.0)
    }
}

/// The gain codebook of a mode: pairs of pitch gain (Q14) and code gain correction (Q11).
fn gain_table(mode: Mode) -> &'static [i16] {
    match layout(mode).gain {
        6 => &T_QUA_GAIN6B,
        _ => &T_QUA_GAIN7B,
    }
}

/// The pitch gain and the correction of the predicted code gain (dB) of an entry.
fn gain(table: &[i16], index: usize) -> (f32, f32) {
    (f32::from(table[index * 2]) / 16384.0, 20.0 * (f32::from(table[index * 2 + 1]) / 2048.0).log10())
}

/// The entry nearest a pitch gain and a correction (dB). A tenth of pitch gain weighs as
/// much as 4 dB of correction.
fn gain_index(table: &[i16], pitch: f32, correction: f32) -> i16 {
    let miss = |index: usize| {
        let (p, c) = gain(table, index);
        (c - correction).powi(2) + (40.0 * (p - pitch)).powi(2)
    };
    (0..table.len() / 2).min_by(|&a, &b| miss(a).total_cmp(&miss(b))).unwrap_or(0) as i16
}

/// How far towards the next frame's ISFs those of the frame before it lie: short of half
/// way. What is known for certain is the past, and a spectrum drawn too far towards the next
/// frame's sharpens that frame's own, which is predicted from this one.
const ISF_WAY: f32 = 0.8;
/// Per cent two lags may differ by to be of one pitch.
const ONE_PITCH: i32 = 30;

/// The frame that was lost after `last`, which left the decoder with the ISFs `isfold` and
/// the ISF residual `past_isfq`, when the frame `next` follows the loss: `more` lost frames
/// from now, or at once (0). `None` when the two are not of one mode (there is no frame
/// that is half one and half the other).
pub(crate) fn between(
    last: &Fields,
    next: &Fields,
    isfold: &[i16; M],
    past_isfq: &[i16; M],
    more: usize,
) -> Option<Fields> {
    if last.mode != next.mode {
        return None;
    }
    // How far this frame is on the way from the last one to the next.
    let way = 1.0 / (more as f32 + 2.0);
    let isf_way = ISF_WAY * way;
    let mut made = last.clone();

    // ISFs. The next frame's come out as the mean, its residual, and a third of the
    // residual of the frame before it: of this one, if this is the last one lost. This
    // frame's are to lie `way` of the way towards them.
    let after = next.isf_residual();
    let mut target = [0i16; M];
    for i in 0..M {
        let (mean, old, past, after) =
            (f32::from(MEAN_ISF[i]), f32::from(isfold[i]), f32::from(past_isfq[i]), f32::from(after[i]));
        let isf = if more == 0 {
            // isf = (1 - way) old + way (mean + after + (isf - mean - past / 3) / 3), solved.
            ((1.0 - isf_way) * old + isf_way * (mean * 2.0 / 3.0 + after - past / 9.0)) / (1.0 - isf_way / 3.0)
        } else {
            (1.0 - isf_way) * old + isf_way * (mean + after * 4.0 / 3.0)
        };
        target[i] = isf.round().clamp(0.0, 32767.0) as i16;
    }
    let (mut quantised, mut past) = ([0i16; M], *past_isfq);
    if last.mode == Mode::MD66 {
        let mut indices = [0i16; 5];
        crate::simd::qpisf_2s_36b(&target, &mut quantised, &mut past, &mut indices, 4);
        made.isf[..5].copy_from_slice(&indices);
    } else {
        crate::simd::qpisf_2s_46b(&target, &mut quantised, &mut past, &mut made.isf, 4);
    }

    // Code vectors, filter bits and high-band gains: the subframes nearest in time.
    let around = match more {
        0 => [last.sub[2], last.sub[3], next.sub[0], next.sub[1]],
        _ => [last.sub[2], last.sub[3], last.sub[2], last.sub[3]],
    };
    // Lags: in a line from the last one before to the first one after, where the two are
    // of one pitch; where they are not (the voice breaks off or sets in), each side keeps
    // its own.
    let (from, to) = (last.sub[3].lag, next.sub[0].lag);
    let one_pitch = (from - to).abs() * 100 <= ONE_PITCH * from.min(to);
    let steps = 4 * (more as i32 + 1) + 1;
    // Gains: the mean of the frames on both sides.
    let table = gain_table(last.mode);
    let ((pitch_a, correction_a), (pitch_b, correction_b)) = (last.mean_gain(), next.mean_gain());
    let gain = gain_index(table, pitch_a + (pitch_b - pitch_a) * way, correction_a + (correction_b - correction_a) * way);
    for (k, sub) in made.sub.iter_mut().enumerate() {
        *sub = around[k];
        sub.lag = match (one_pitch, more, k) {
            (true, ..) => from + (to - from) * (k as i32 + 1) / steps,
            (false, 0, 2 | 3) => to,
            (false, ..) => from,
        };
        sub.gain = gain;
    }
    Some(made)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Decoder, Dtx, Encoder, L_FRAME, RxFrameType, rfc4867::Frame};

    /// A second of something like a voice: a pitch that glides, harmonics that come and go.
    fn voice() -> Vec<i16> {
        let mut phase = 0.0f64;
        (0..16_000)
            .map(|n| {
                let t = n as f64 / 16_000.0;
                phase += std::f64::consts::TAU * (120.0 + 40.0 * (3.0 * t).sin()) / 16_000.0;
                let sound: f64 = (1..=12).map(|h| (phase * h as f64).sin() / h as f64 * (1.0 + (t * h as f64).cos())).sum();
                (sound * 3000.0 * (0.6 + 0.4 * (7.0 * t).sin())) as i16
            })
            .collect()
    }

    fn frames(mode: Mode) -> Vec<Frame> {
        let mut enc = Encoder::new(Dtx::Off);
        voice().as_chunks::<L_FRAME>().0.iter().map(|pcm| enc.encode(mode, pcm)).collect()
    }

    #[test]
    fn a_frame_is_read_and_written_alike_in_every_mode() {
        for mode in Mode::ALL {
            for frame in frames(mode) {
                let fields = Fields::read(mode, &frame.bits);
                assert_eq!(fields.write()[..mode.bits()], frame.bits[..mode.bits()], "{mode:?}");
                // Every lag a frame can say is said again as it was.
                for sub in fields.sub {
                    assert!((PIT_MIN * 4..=PIT_MAX * 4).contains(&sub.lag), "{mode:?}: lag {}", sub.lag);
                }
            }
        }
        for low in [false, true] {
            for index in 0..if low { 256 } else { 512 } {
                assert_eq!(lag_alone_index(lag_alone(index, low), low), index, "low {low}");
            }
        }
    }

    /// The level of `pcm` in dB.
    fn level(pcm: &[i16]) -> f64 {
        10.0 * (pcm.iter().map(|&s| f64::from(s) * f64::from(s)).sum::<f64>() / pcm.len() as f64 + 1.0).log10()
    }

    /// A frame lost in the middle of speech and made up from both sides keeps the level
    /// of the speech, where the concealment that knows the past alone lets it drop; and the
    /// frames after it are nearer what they would have been.
    #[test]
    fn a_frame_made_up_from_both_sides_keeps_the_speech_going() {
        for mode in Mode::ALL {
            let frames = frames(mode);
            let (mut whole, mut alone, mut mended) = (Vec::new(), Vec::new(), Vec::new());
            let (mut a, mut b, mut c) = (Decoder::new(), Decoder::new(), Decoder::new());
            let mut pcm = [0i16; L_FRAME];
            for (n, frame) in frames.iter().enumerate() {
                a.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm);
                whole.extend_from_slice(&pcm);
                if n % 6 == 3 {
                    b.decode(RxFrameType::SpeechLost, mode, &[0; MAX_SERIAL_SIZE], &mut pcm);
                    alone.extend_from_slice(&pcm);
                    c.decode_lost(Some((&frames[n + 1], 0)), &mut pcm);
                    mended.extend_from_slice(&pcm);
                } else {
                    b.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm);
                    alone.extend_from_slice(&pcm);
                    c.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm);
                    mended.extend_from_slice(&pcm);
                }
            }
            let lost: Vec<usize> = (0..frames.len()).filter(|n| n % 6 == 3 && *n > 6).collect();
            let dip = |heard: &[i16]| {
                lost.iter().map(|&n| level(&heard[n * L_FRAME..][..L_FRAME]) - level(&whole[n * L_FRAME..][..L_FRAME])).sum::<f64>()
                    / lost.len() as f64
            };
            let (alone_dip, mended_dip) = (dip(&alone), dip(&mended));
            assert!(
                mended_dip.abs() < 4.5 && mended_dip.abs() < 0.65 * alone_dip.abs(),
                "{mode:?}: made up frames are {mended_dip:+.1} dB off, concealed ones {alone_dip:+.1} dB"
            );
        }
    }

    /// Whatever is lost, and whatever is known of what follows it: no stretch of a frame
    /// made up is louder than the speech was before the loss (and a little), and none of
    /// the two frames after the loss louder than that or than the speech has been.
    #[test]
    fn a_loss_is_not_heard_as_a_burst() {
        // A voice that swells and falls, so that losses fall on rises, falls and steady
        // stretches alike.
        let mut enc = Encoder::new(Dtx::Off);
        let frames: Vec<Frame> = voice()
            .iter()
            .enumerate()
            .map(|(n, &s)| (f64::from(s) * (0.15 + 0.85 * (n as f64 / 2_300.0).sin().abs())) as i16)
            .collect::<Vec<_>>()
            .as_chunks::<L_FRAME>()
            .0
            .iter()
            .map(|pcm| enc.encode(Mode::MD1265, pcm))
            .collect();
        let loud = |pcm: &[i16]| pcm.iter().map(|&s| f64::from(s) * f64::from(s)).sum::<f64>() / pcm.len() as f64;
        let mut seed = 0x2545_F491u32;
        let mut lost = |per_cent: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed % 100 < per_cent
        };
        for ahead in [1, 2, 3] {
            let gone: Vec<bool> = (0..frames.len()).map(|n| n > 3 && lost(30)).collect();
            let mut dec = Decoder::new();
            let mut heard = Vec::new();
            let mut pcm = [0i16; L_FRAME];
            // The level before the loss that is being seen through, the loudest frame so
            // far (the decoder lets its own fall off with time: it holds to no more than
            // this), and frames after a loss still held.
            let (mut before, mut peak, mut held) = (0.0f64, 0.0f64, 0);
            for (n, frame) in frames.iter().enumerate() {
                let at_most = if gone[n] {
                    let next = (n + 1..frames.len().min(n + 1 + ahead)).find(|&m| !gone[m]);
                    if !gone[n - 1] {
                        let last = &heard[heard.len() - L_FRAME..];
                        before = loud(&last[..L_FRAME / 2]).max(loud(&last[L_FRAME / 2..]));
                    }
                    dec.decode_lost(next.map(|m| (&frames[m], m - n - 1)), &mut pcm);
                    held = 2;
                    // (A frame concealed from the past alone fades by itself.)
                    Some(before * 2.0)
                } else {
                    dec.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm);
                    let at_most = (held > 0).then(|| (before * 2.0).max(peak));
                    held = usize::max(held, 1) - 1;
                    at_most
                };
                if let Some(at_most) = at_most.filter(|_| n > 8) {
                    for (half, stretch) in pcm.as_chunks::<{ L_FRAME / 2 }>().0.iter().enumerate() {
                        assert!(
                            loud(stretch) <= at_most * 1.02 + 100.0,
                            "ahead {ahead}, frame {n}, half {half}: {:.0} over {:.0}",
                            loud(stretch),
                            at_most
                        );
                    }
                }
                heard.extend_from_slice(&pcm);
                peak = peak.max(loud(&pcm));
            }
            // And the speech is still there: the losses did not turn it down for good.
            let (all, end) = (loud(&heard), loud(&heard[heard.len() - 10 * L_FRAME..]));
            assert!(end > all / 30.0, "ahead {ahead}: the speech ends at {end:.0} of {all:.0}");
        }
    }

    /// A voice that loses a frame in six, for seconds on end, stays about as loud as it
    /// is: what is made up neither wears it down loss by loss nor adds to it.
    #[test]
    fn a_voice_keeps_its_level_through_loss_after_loss() {
        let sound: Vec<i16> = (0..4).flat_map(|_| voice()).collect();
        for mode in [Mode::MD66, Mode::MD1265, Mode::MD2385] {
            let mut enc = Encoder::new(Dtx::Off);
            let frames: Vec<Frame> = sound.as_chunks::<L_FRAME>().0.iter().map(|pcm| enc.encode(mode, pcm)).collect();
            let (mut whole, mut lossy) = (Decoder::new(), Decoder::new());
            let mut pcm = [0i16; L_FRAME];
            let (mut was, mut is) = (Vec::new(), Vec::new());
            for (n, frame) in frames.iter().enumerate() {
                whole.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm);
                was.extend_from_slice(&pcm);
                match n % 6 == 5 && n + 1 < frames.len() {
                    true => lossy.decode_lost(Some((&frames[n + 1], 0)), &mut pcm),
                    false => lossy.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm),
                }
                is.extend_from_slice(&pcm);
            }
            // Second by second, against the same voice with nothing lost.
            for second in 0..4 {
                let stretch = second * 50 * L_FRAME..(second + 1) * 50 * L_FRAME;
                let off = level(&is[stretch.clone()]) - level(&was[stretch]);
                assert!(off.abs() < 4.0, "{mode:?}: {off:+.1} dB in second {second}");
            }
        }
    }

    #[test]
    fn what_cannot_be_made_up_is_concealed_as_before() {
        let frames = frames(Mode::MD1265);
        let other = self::frames(Mode::MD885);
        let mut pcm = [0i16; L_FRAME];
        let lost = |dec: &mut Decoder| {
            let mut pcm = [0i16; L_FRAME];
            dec.decode(RxFrameType::SpeechLost, Mode::MD66, &[0; MAX_SERIAL_SIZE], &mut pcm);
            pcm
        };
        // Nothing is known of what follows; what follows is of another mode, or no speech;
        // nothing came before.
        for next in [None, Some((&other[11], 0)), Some((&Frame::no_data(), 0))] {
            let (mut made, mut concealed) = (Decoder::new(), Decoder::new());
            for frame in &frames[..10] {
                made.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm);
                concealed.decode(frame.frame_type, frame.mode, &frame.bits, &mut pcm);
            }
            made.decode_lost(next, &mut pcm);
            assert_eq!(pcm, lost(&mut concealed));
        }
        let (mut made, mut concealed) = (Decoder::new(), Decoder::new());
        made.decode_lost(Some((&frames[1], 0)), &mut pcm);
        assert_eq!(pcm, lost(&mut concealed));
    }
}
