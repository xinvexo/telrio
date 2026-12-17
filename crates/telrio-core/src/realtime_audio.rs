//! Bounded PCM exchange between platform audio callbacks and the client voice path.
//!
//! Callbacks only copy samples under try-locks: no allocation, blocking locks, codec work
//! or network I/O. A worker owns those operations and stops with the audio device.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::TelrioClient;

const RATE: u32 = 16_000;
const CAPACITY: usize = 8_192;
const BLOCK: usize = 160;

struct Buffers {
    mic: Mutex<VecDeque<i16>>,
    speaker: Mutex<VecDeque<i16>>,
    playback_block: AtomicUsize,
    stop: AtomicBool,
}

pub struct RealtimeAudio {
    buffers: Arc<Buffers>,
    worker: Option<JoinHandle<()>>,
}

impl RealtimeAudio {
    /// Start with an active platform audio device. All host PCM is mono, 16 kHz.
    pub fn start(client: Arc<TelrioClient>) -> Self {
        let buffers = Arc::new(Buffers {
            mic: Mutex::new(VecDeque::with_capacity(CAPACITY)),
            speaker: Mutex::new(VecDeque::with_capacity(CAPACITY)),
            playback_block: AtomicUsize::new(320),
            stop: AtomicBool::new(false),
        });
        let shared = Arc::clone(&buffers);
        let worker = thread::Builder::new().name("telrio-voice".into()).spawn(move || {
            let mut captured = [0i16; 4096];
            let mut playback = [0i16; 4096];
            while !shared.stop.load(Ordering::Acquire) {
                let count = {
                    let mut mic = shared.mic.lock().unwrap_or_else(|e| e.into_inner());
                    let count = mic.len().min(captured.len());
                    for (dst, sample) in captured[..count].iter_mut().zip(mic.drain(..count)) {
                        *dst = sample;
                    }
                    count
                };
                if count > 0 {
                    client.push_mic_pcm(&captured[..count], RATE);
                }
                // Keep one hardware block plus 10 ms ready. This bounds added latency and
                // avoids inventing samples faster than the actual playback device consumes.
                let target = (shared.playback_block.load(Ordering::Relaxed) + BLOCK).min(playback.len());
                let wanted = {
                    let speaker = shared.speaker.lock().unwrap_or_else(|e| e.into_inner());
                    target.saturating_sub(speaker.len())
                };
                if wanted > 0 {
                    client.pull_speaker_pcm(&mut playback[..wanted], RATE);
                    shared.speaker.lock().unwrap_or_else(|e| e.into_inner())
                        .extend(playback[..wanted].iter().copied());
                }
                thread::park_timeout(Duration::from_millis(5));
            }
        }).expect("start voice worker");
        Self { buffers, worker: Some(worker) }
    }

    /// Called by the input callback. Drop oldest samples if the worker is stalled.
    pub fn capture(&self, pcm: &[i16]) {
        if let Ok(mut mic) = self.buffers.mic.try_lock() {
            let pcm = &pcm[pcm.len().saturating_sub(CAPACITY)..];
            let discard = (mic.len() + pcm.len()).saturating_sub(CAPACITY);
            mic.drain(..discard);
            mic.extend(pcm.iter().copied());
        }
    }

    /// Called by the output callback. A missing/contended block is silence, never a wait.
    pub fn render(&self, out: &mut [i16]) {
        self.buffers.playback_block.store(out.len().min(4096), Ordering::Relaxed);
        out.fill(0);
        if let Ok(mut speaker) = self.buffers.speaker.try_lock() {
            let count = out.len().min(speaker.len());
            for (dst, sample) in out[..count].iter_mut().zip(speaker.drain(..count)) {
                *dst = sample;
            }
        }
    }
}

impl Drop for RealtimeAudio {
    fn drop(&mut self) {
        self.buffers.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::ClientPlatform;

    #[test]
    fn callbacks_never_wait_for_a_busy_worker() {
        let client = TelrioClient::start_standalone(None, ClientPlatform::Macos);
        let audio = RealtimeAudio::start(Arc::clone(&client));
        let mic = audio.buffers.mic.lock().unwrap();
        let speaker = audio.buffers.speaker.lock().unwrap();
        audio.capture(&[1; 320]);
        let mut out = [123; 320];
        audio.render(&mut out);
        assert_eq!(out, [0; 320]);
        drop(mic);
        drop(speaker);
        drop(audio);
        client.shutdown();
    }
}
