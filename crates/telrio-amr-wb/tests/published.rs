//! The decoder of this tree against the crate it was taken from (amr-wb 0.4.4, bit-exact on
//! the 3GPP TS 26.174 vectors): whatever comes, frame by frame, the two make the same sound.
//! What was added here (`Decoder::decode_lost`) is another way in, and changes nothing of
//! this one.

use amr_wb::{Decoder, Dtx, Encoder, L_FRAME, MAX_SERIAL_SIZE, Mode, RxFrameType};

/// Two seconds: something like a voice that glides, swells and falls, and stops for a while.
fn sound() -> Vec<i16> {
    let mut phase = 0.0f64;
    (0..32_000)
        .map(|n| {
            let t = n as f64 / 16_000.0;
            phase += std::f64::consts::TAU * (110.0 + 50.0 * (2.0 * t).sin()) / 16_000.0;
            let voice: f64 = (1..=14).map(|h| (phase * h as f64).sin() / h as f64 * (1.0 + (t * h as f64).cos())).sum();
            let level = if (0.8..1.3).contains(&t) { 0.0 } else { 0.2 + 0.8 * (5.0 * t).sin().abs() };
            (voice * 3500.0 * level) as i16
        })
        .collect()
}

fn theirs(frame_type: RxFrameType) -> published::RxFrameType {
    use published::RxFrameType as T;
    match frame_type {
        RxFrameType::SpeechGood => T::SpeechGood,
        RxFrameType::SpeechProbablyDegraded => T::SpeechProbablyDegraded,
        RxFrameType::SpeechLost => T::SpeechLost,
        RxFrameType::SpeechBad => T::SpeechBad,
        RxFrameType::SidFirst => T::SidFirst,
        RxFrameType::SidUpdate => T::SidUpdate,
        RxFrameType::SidBad => T::SidBad,
        RxFrameType::NoData => T::NoData,
    }
}

#[test]
fn every_frame_is_decoded_as_the_published_crate_decodes_it() {
    let mut seed = 0x9E37_79B9u32;
    let mut draw = |of: u32| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed % of
    };
    let sound = sound();
    let mut frames_seen = 0;
    for dtx in [Dtx::Off, Dtx::On] {
        let (mut here, mut there) = (Decoder::new(), published::Decoder::new());
        // Every mode in turn, and then modes that change from frame to frame.
        for pass in 0..Mode::ALL.len() + 1 {
            let mut enc = Encoder::new(dtx);
            for pcm in sound.as_chunks::<L_FRAME>().0 {
                let mode = Mode::ALL.get(pass).copied().unwrap_or_else(|| Mode::ALL[draw(9) as usize]);
                let frame = enc.encode(mode, pcm);
                // As it came, mostly; lost, damaged, or not there, now and then.
                let (frame_type, bits) = match draw(12) {
                    0 => (RxFrameType::SpeechLost, [0; MAX_SERIAL_SIZE]),
                    1 => (RxFrameType::NoData, [0; MAX_SERIAL_SIZE]),
                    2 if frame.frame_type == RxFrameType::SpeechGood => (RxFrameType::SpeechBad, frame.bits),
                    3 if frame.frame_type == RxFrameType::SidUpdate => (RxFrameType::SidBad, frame.bits),
                    _ => (frame.frame_type, frame.bits),
                };
                let (mut ours, mut published) = ([0i16; L_FRAME], [0i16; L_FRAME]);
                here.decode(frame_type, frame.mode, &bits, &mut ours);
                let mode = published::Mode::from_index(frame.mode as usize).unwrap();
                there.decode(theirs(frame_type), mode, &bits, &mut published);
                assert_eq!(ours, published, "{dtx:?}, pass {pass}, {frame_type:?} of {:?}", frame.mode);
                frames_seen += 1;
            }
        }
    }
    assert!(frames_seen >= 2_000);
}
