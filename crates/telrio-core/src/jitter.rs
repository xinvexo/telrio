//! The buffer between a call's voice as it arrives, when the network lets it, and sound that
//! is wanted on a clock, 20 ms at a time.
//!
//! Frames go in under the time they were made at (`push`), whichever way they came: relayed
//! by the hub, or directly, where each comes twice (once with the packet after it), may be
//! lost, and may overtake another. The first to come is the frame, and any other is nothing.
//! They come out in the order they were made (`pop`), one for each turn of the consumer's
//! clock, and where there is none, the turn says why: the frame was lost, or it is late, or
//! its sender is in a pause and sent none.
//!
//! A sender that has nothing to say sends next to nothing (a frame every 160 ms that tells
//! what its silence is like), and what is played meanwhile is of the receiver's making. So a
//! pause has no timing to keep, and the stream is set in time anew by every frame that comes
//! in one: by the frame that ends it, above all. Whatever delay a stall or a burst left
//! behind is gone with the next breath the speaker takes.

use std::collections::VecDeque;

const FRAME_MS: f32 = 20.0;
/// Frames collected before playing starts: at the least, and at the most.
pub const MIN_DEPTH: usize = 2;
pub const MAX_DEPTH: usize = 6;
/// Frames ahead of the one being played that there is room for (320 ms).
const WINDOW: usize = 16;
/// Turns in a row with nothing to play, in the middle of speech, before the stream counts
/// as stopped.
pub const MAX_LATE: usize = 4;
/// Arrivals (a second's worth) over which depth that goes unused is measured.
const TRIM_AFTER: u32 = 50;
/// Arrivals without a late one (ten seconds' worth) after which depth granted for lateness is
/// taken back, a frame at a time.
const CALM_AFTER: u32 = 500;
/// Frames before the one to play next of which it is known whether they were here: more
/// than the hub's way is ever behind the direct one.
const REMEMBERED: u32 = u64::BITS;

/// What there is to play on a turn of the consumer's clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Turn<T> {
    /// The frame whose turn it is. `after_cut`: turns before it were let go, and its sound
    /// does not follow on from the last. `passed`: the frames that were waiting for those
    /// turns, in order. They are not played, and are whoever decodes the stream's to be told
    /// of all the same: a decoder is to be where its stream is.
    Frame { frame: T, passed: Vec<T>, after_cut: bool },
    /// The frame was lost: a later one is here, and this one is not.
    Lost,
    /// Nothing is here in the middle of speech. The frame is late or lost, and the stream
    /// waits for it where it is.
    Late,
    /// The sender is in a pause, and sent nothing for this turn.
    Pause,
    /// The stream is not playing: it has not begun, or has stopped.
    Silent,
}

/// What a stream went through.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JitterStats {
    /// Frames taken in.
    pub frames: u32,
    /// Frames that came after their turn, or after the stream had been kept waiting for them.
    pub late: u32,
    /// Turns in the middle of speech for which there was no frame.
    pub made_up: u32,
}

/// Frames on their way to being played, in the order they were made.
///
/// How deep it is kept is a trade between delay and gaps. It is as deep as the spread of the
/// arrival times asks for, deeper by a frame for every one that came too late, and no
/// deeper than that: depth that a second of arrivals never used (a burst after a stall leaves
/// it behind, and so does a sender whose clock runs fast) is dropped again in one cut.
pub struct JitterBuffer<T> {
    /// Timestamp units to a frame: the samples of 20 ms at the stream's rate.
    step: i32,
    /// `slots[0]` is the frame to play next, made at `next_ts`, and whether it is speech.
    slots: VecDeque<Option<(T, bool)>>,
    held: usize,
    next_ts: u32,
    /// A frame has come, and `next_ts` means something.
    anchored: bool,
    /// Whether the frames before `next_ts` were here when their turn came: bit 0 for the one
    /// just before it, and so on back.
    had: u64,
    /// Frames are being played: enough were collected, and the stream has not stopped since.
    playing: bool,
    /// Turns the frame in `slots[0]` is still kept waiting: what a stream that starts, or
    /// goes on after a pause, is given in hand against the spread of the arrivals to come.
    wait: usize,
    /// The sender is in a pause: the last frame played was not speech.
    paused: bool,
    /// When the last frame came (ms) and when it was made.
    last_arrival: Option<(u64, u32)>,
    /// Smoothed deviation of the frames' spacing from what their timestamps say.
    spread_ms: f32,
    /// Frames of depth added because frames came too late.
    grace: usize,
    /// Arrivals since the last late one.
    calm: u32,
    /// The fewest turns a frame had ahead of it when it came, over the last `arrivals`.
    least_ahead: usize,
    arrivals: u32,
    /// Turns in a row with nothing to play.
    late_turns: usize,
    /// Turns were let go before the one that plays next, and the frames that waited for them.
    cut: bool,
    passed: Vec<T>,
    stats: JitterStats,
}

impl<T> JitterBuffer<T> {
    /// A buffer for a stream of `samples_per_frame` samples to its 20 ms.
    pub fn new(samples_per_frame: usize) -> Self {
        Self {
            step: samples_per_frame.max(1) as i32,
            slots: std::iter::repeat_with(|| None).take(WINDOW).collect(),
            held: 0,
            next_ts: 0,
            anchored: false,
            had: 0,
            playing: false,
            wait: 0,
            paused: false,
            last_arrival: None,
            spread_ms: 0.0,
            grace: 0,
            calm: 0,
            least_ahead: usize::MAX,
            arrivals: 0,
            late_turns: 0,
            cut: false,
            passed: Vec::new(),
            stats: JitterStats::default(),
        }
    }

    /// Frames waiting to be played.
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.held
    }

    #[cfg(test)]
    pub fn stats(&self) -> JitterStats {
        self.stats
    }

    /// The first frame that is waiting, and how many turns there are before its own: after
    /// a turn whose frame was lost, the frame that follows the loss, and the number of frames
    /// still lost before it.
    pub fn ahead(&self) -> Option<(usize, &T)> {
        self.slots.iter().enumerate().find_map(|(turns, slot)| Some((turns, &slot.as_ref()?.0)))
    }

    /// Frames a stream is given in hand before it plays, and keeps ahead of the playing
    /// position after.
    pub fn depth(&self) -> usize {
        ((self.spread_ms / FRAME_MS).ceil() as usize + 1 + self.grace).clamp(MIN_DEPTH, MAX_DEPTH)
    }

    /// How many frames after the one to play next the frame made at `timestamp` is (before
    /// it, below zero).
    fn place(&self, timestamp: u32) -> i32 {
        let ticks = timestamp.wrapping_sub(self.next_ts) as i32;
        (ticks + ticks.signum() * self.step / 2) / self.step
    }

    /// Move on to the next frame; returns the one whose turn it was, if it is here.
    fn skip(&mut self) -> Option<(T, bool)> {
        let frame = self.slots.pop_front().flatten();
        self.held -= usize::from(frame.is_some());
        self.slots.push_back(None);
        self.next_ts = self.next_ts.wrapping_add(self.step as u32);
        self.had = self.had << 1 | u64::from(frame.is_some());
        frame
    }

    /// The frame to play next is the one `by` places on (or back): what is remembered of the
    /// frames before it goes with it. No frame is waiting.
    fn play_from(&mut self, by: i32) {
        let places = by.unsigned_abs();
        self.had = match by {
            0.. => self.had.checked_shl(places),
            _ => self.had.checked_shr(places),
        }
        .unwrap_or(0);
        self.next_ts = self.next_ts.wrapping_add((by * self.step) as u32);
    }

    /// The frame `ahead` places after the one to play next is here, or was when its turn came.
    fn has(&self, ahead: i32) -> bool {
        match ahead {
            0.. => self.slots.get(ahead as usize).is_some_and(Option::is_some),
            _ => ahead.unsigned_abs() <= REMEMBERED && self.had >> (ahead.unsigned_abs() - 1) & 1 == 1,
        }
    }

    /// A frame from the network, made at `timestamp` (in samples at the stream's rate), at
    /// `now_ms` on any steady clock. `speech`: it is one of a talkspurt. `copy`: it came
    /// with the packet after its own.
    pub fn push(&mut self, timestamp: u32, frame: T, speech: bool, copy: bool, now_ms: u64) {
        if !std::mem::replace(&mut self.anchored, true) {
            self.next_ts = timestamp;
        }
        let mut ahead = self.place(timestamp);
        // It has come before, by the other way or with its own packet: this one is nothing,
        // neither a frame nor a late one, and says nothing of how the stream arrives.
        if self.has(ahead) {
            return;
        }
        self.stats.frames = self.stats.frames.wrapping_add(1);
        if let Some((then_ms, then_ts)) = self.last_arrival {
            let frames = (timestamp.wrapping_sub(then_ts) as i32 + self.step / 2) / self.step;
            if (1..=8).contains(&frames) {
                let expected = frames as f32 * FRAME_MS;
                let actual = now_ms.saturating_sub(then_ms) as f32;
                // A stall is not jitter: it is what the depth granted for lateness is for.
                if actual <= expected + 120.0 {
                    self.spread_ms += ((actual - expected).abs() - self.spread_ms) / 16.0;
                }
            }
        }
        self.last_arrival = Some((now_ms, timestamp));
        // Its own packet was lost, and it is a frame late by that alone. Where packets are
        // lost, the buffer is a frame deeper than the spread asks for: deep enough for
        // the copy to be the frame.
        if copy {
            self.grace = self.grace.max(1);
            self.calm = 0;
        }

        let idle = self.held == 0 && (!self.playing || self.paused);
        if ahead.unsigned_abs() as usize > 4 * WINDOW {
            // The stream has jumped: it starts over from here.
            self.slots.iter_mut().for_each(|slot| *slot = None);
            (self.held, self.playing, self.had) = (0, false, 0);
            self.next_ts = timestamp;
            (ahead, self.wait) = (0, self.depth() - 1);
        } else if idle && ahead >= 0 {
            // Nothing is waiting and nothing is being said: the stream starts, or goes on
            // after a pause, and this frame says when. It is given in hand what a stream is.
            self.play_from(ahead);
            (ahead, self.wait) = (0, self.depth() - 1);
        } else if self.playing {
            // Too late: its turn has passed, or the stream was being kept waiting for it. A
            // deeper buffer would have had it in time.
            if ahead < 0 || (self.held == 0 && self.late_turns > 0) {
                self.grace = (self.grace + 1).min(MAX_DEPTH - MIN_DEPTH);
                self.calm = 0;
                self.stats.late = self.stats.late.wrapping_add(1);
            } else {
                self.calm += 1;
                if self.calm >= CALM_AFTER {
                    self.grace = self.grace.saturating_sub(1);
                    self.calm = 0;
                }
            }
        }
        if ahead < 0 {
            let back = ahead.unsigned_abs() as usize;
            if self.playing || self.held == 0 || back >= WINDOW {
                return;
            }
            // Before playing starts, an earlier frame that comes after a later one moves the
            // start back to itself.
            for _ in 0..back {
                if self.slots.pop_back().flatten().is_some() {
                    self.held -= 1;
                }
                self.slots.push_front(None);
            }
            self.play_from(ahead);
            ahead = 0;
        }
        let mut ahead = ahead as usize;
        while ahead >= WINDOW {
            self.skip();
            ahead -= 1;
        }
        if self.slots[ahead].replace((frame, speech)).is_none() {
            self.held += 1;
        }

        if self.playing {
            self.least_ahead = self.least_ahead.min(ahead + self.wait);
            self.arrivals += 1;
            if self.arrivals >= TRIM_AFTER {
                // A stream that has just begun to play has `depth - 1` frames ahead of each
                // frame as it comes. What every frame of a whole second had ahead of it
                // beyond that is delay and nothing else.
                let depth = self.depth();
                if self.least_ahead >= depth {
                    for _ in 0..self.least_ahead + 1 - depth {
                        if let Some((frame, _)) = self.skip() {
                            self.passed.push(frame);
                        }
                    }
                    self.cut = true;
                }
                (self.least_ahead, self.arrivals) = (usize::MAX, 0);
            }
        }
    }

    /// What there is to play for the next 20 ms.
    pub fn pop(&mut self) -> Turn<T> {
        if !self.playing {
            if self.held == 0 {
                return Turn::Silent;
            }
            if self.wait > 0 {
                self.wait -= 1;
                return Turn::Silent;
            }
            // Play from the earliest frame that is here.
            while self.slots[0].is_none() {
                self.skip();
            }
            self.playing = true;
            (self.least_ahead, self.arrivals, self.late_turns) = (usize::MAX, 0, 0);
        } else if self.wait > 0 {
            // The pause goes on for as long as the frame that ends it is kept in hand.
            self.wait -= 1;
            return Turn::Pause;
        }
        if self.slots[0].is_some() {
            let Some((frame, speech)) = self.skip() else { return Turn::Silent };
            self.paused = !speech;
            self.late_turns = 0;
            return Turn::Frame {
                frame,
                passed: std::mem::take(&mut self.passed),
                after_cut: std::mem::take(&mut self.cut),
            };
        }
        if self.paused {
            // Nothing was sent for this turn. With a frame waiting further on, the stream
            // moves towards it; with none, it stays, and the next to come says where it is.
            if self.held > 0 {
                self.skip();
            }
            return Turn::Pause;
        }
        self.stats.made_up = self.stats.made_up.wrapping_add(1);
        if self.held > 0 {
            // A later frame is here, so this one is lost for good.
            self.skip();
            return Turn::Lost;
        }
        // Nothing is here. The stream stays where it is: the frame that comes late is played
        // late, and what was said is heard whole.
        self.late_turns += 1;
        if self.late_turns >= MAX_LATE {
            self.playing = false;
        }
        Turn::Late
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream of numbered frames, the `n`th made at `320 * n`, with a clock: one frame
    /// arrives and one turn is played per tick unless told otherwise.
    struct Line {
        jitter: JitterBuffer<u32>,
        next: u32,
        now_ms: u64,
        /// What each turn had to play.
        played: Vec<Turn<u32>>,
    }

    impl Line {
        fn new() -> Self {
            Self {
                jitter: JitterBuffer::new(320),
                next: 0,
                now_ms: 0,
                played: Vec::new(),
            }
        }

        fn push(&mut self, frame: u32) {
            self.jitter.push(frame * 320, frame, true, false, self.now_ms);
        }

        fn arrive(&mut self, frames: u32) {
            for frame in self.next..self.next + frames {
                self.push(frame);
            }
            self.next += frames;
        }

        fn play(&mut self) -> Turn<u32> {
            let turn = self.jitter.pop();
            self.played.push(turn.clone());
            self.now_ms += 20;
            turn
        }

        /// The frames that were played, in the order they were.
        fn frames(&self) -> Vec<u32> {
            self.played
                .iter()
                .filter_map(|turn| match turn {
                    Turn::Frame { frame, .. } => Some(*frame),
                    _ => None,
                })
                .collect()
        }
    }

    fn frame(frame: u32) -> Turn<u32> {
        Turn::Frame { frame, passed: Vec::new(), after_cut: false }
    }

    #[test]
    fn playing_waits_for_depth_reorders_and_marks_a_loss() {
        let mut line = Line::new();
        // One frame is not enough to start on.
        line.push(1);
        assert_eq!(line.play(), Turn::Silent);
        // The frame before it arrives after it, the third never does.
        line.push(0);
        (3..6).for_each(|n| line.push(n));
        let turns: Vec<_> = (0..6).map(|_| line.play()).collect();
        assert_eq!(turns, [frame(0), frame(1), Turn::Lost, frame(3), frame(4), frame(5)]);
        assert_eq!(line.jitter.stats(), JitterStats { frames: 5, late: 0, made_up: 1 });
    }

    #[test]
    fn delay_left_behind_by_a_burst_is_given_back() {
        let mut line = Line::new();
        for _ in 0..100 {
            line.arrive(1);
            line.play();
        }
        let settled = line.jitter.held();
        assert!(settled <= MIN_DEPTH, "{settled} frames waiting on a steady stream");

        // The network holds everything back for 200 ms and then delivers it at once.
        for _ in 0..10 {
            line.play();
        }
        line.arrive(10);
        line.play();
        assert!(line.jitter.held() >= 8, "{} frames waiting after the burst", line.jitter.held());
        // The stream is steady again, and within a couple of seconds so is the delay: what the
        // burst left behind is dropped, and the frame after the cut says so.
        let before = line.played.len();
        for _ in 0..120 {
            line.arrive(1);
            line.play();
        }
        assert_eq!(line.jitter.held(), settled, "frames waiting once the burst was dealt with");
        let cuts = line.played[before..].iter().filter(|turn| matches!(turn, Turn::Frame { after_cut: true, .. })).count();
        assert_eq!(cuts, 1);
    }

    #[test]
    fn frames_that_keep_coming_late_buy_themselves_depth() {
        let mut line = Line::new();
        for _ in 0..50 {
            line.arrive(1);
            line.play();
        }
        // Every half second the network is 60 ms late with three frames. The first time the
        // stream is kept waiting; from then on the buffer is as deep as that takes.
        let mut rough = Vec::new();
        for _ in 0..16 {
            let before = line.played.len();
            for tick in 0..25 {
                match tick {
                    10..=12 => {}
                    13 => line.arrive(4),
                    _ => line.arrive(1),
                }
                line.play();
            }
            rough.push(line.played[before..].iter().filter(|turn| !matches!(turn, Turn::Frame { .. })).count());
        }
        assert!(rough[0] > 0 && rough[1..].iter().all(|&g| g == 0), "turns without a frame in each round: {rough:?}");
        // And it is no deeper than that: three frames in hand for frames three frames late,
        // which stay because every stall uses them up.
        assert_eq!((line.jitter.depth(), line.jitter.held()), (3, 3));

        // The network settles down. The frames that are no longer used go within seconds, the
        // depth granted for lateness after ten calm seconds.
        for _ in 0..(CALM_AFTER + 2 * TRIM_AFTER) {
            line.arrive(1);
            line.play();
        }
        assert_eq!((line.jitter.depth(), line.jitter.held()), (MIN_DEPTH, 1));
        // Nothing that was sent went unplayed, but for what the cuts let go.
        let played = line.frames();
        assert!(played.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn a_frame_that_comes_by_two_ways_is_one_frame() {
        let mut line = Line::new();
        // Every frame comes directly, and from the thirtieth on a second time through the
        // hub, ten frames later: after it was played. One in a while comes through the hub
        // alone (the direct path lost it), in time to be played.
        for tick in 0..200u32 {
            if tick % 40 != 30 {
                line.push(tick);
                // What is here already is not put there again.
                line.push(tick);
            }
            if tick >= 30 {
                line.push(tick - if tick % 40 == 31 { 1 } else { 10 });
            }
            line.play();
        }
        // Two hundred frames, each counted once and none of them late: the buffer is as
        // shallow as a steady stream leaves it, and every frame was played, once and in order.
        let stats = line.jitter.stats();
        assert_eq!((stats.frames, stats.late, stats.made_up), (200, 0, 0), "{stats:?}");
        assert_eq!(line.jitter.depth(), MIN_DEPTH);
        let played = line.frames();
        assert_eq!(played, (0..played.len() as u32).collect::<Vec<_>>());
        assert!(played.len() >= 198);
    }

    #[test]
    fn a_frame_lost_on_the_way_is_played_from_the_copy_that_follows_it() {
        let mut line = Line::new();
        let mut gaps = Vec::new();
        // Every packet carries its frame and the one before; every seventh packet is lost.
        for tick in 0..300u32 {
            if tick % 7 != 3 {
                if tick > 0 {
                    line.jitter.push((tick - 1) * 320, tick - 1, true, true, line.now_ms);
                }
                line.push(tick);
            }
            if !matches!(line.play(), Turn::Frame { .. }) && tick > 2 {
                gaps.push(tick);
            }
        }
        // Every frame is there when its turn comes, the lost ones a frame later than the
        // others would have been, which is as late as a steady stream can bear.
        assert!(gaps.is_empty(), "turns without a frame: {gaps:?}");
        let played = line.frames();
        assert_eq!(played, (0..played.len() as u32).collect::<Vec<_>>());
        let stats = line.jitter.stats();
        assert_eq!((stats.frames, stats.late, stats.made_up), (300, 0, 0));
        // And so a stream on a path that loses packets is given a frame more in hand than
        // the spread of its arrivals asks for: the next one that starts has room for a copy
        // that comes a little late as well.
        assert_eq!(line.jitter.depth(), MIN_DEPTH + 1);
    }

    #[test]
    fn a_stream_that_stalls_waits_then_stops_and_picks_up_where_it_left_off() {
        let mut line = Line::new();
        line.arrive(3);
        // The three frames play out, the stream waits for the next, and then counts as
        // stopped for as long as nothing arrives.
        let turns: Vec<_> = (0..13).map(|_| line.play()).collect();
        assert_eq!(turns[..4], [Turn::Silent, frame(0), frame(1), frame(2)]);
        assert!(turns[4..4 + MAX_LATE].iter().all(|turn| *turn == Turn::Late));
        assert!(turns[4 + MAX_LATE..].iter().all(|turn| *turn == Turn::Silent));
        // The stream goes on with the frames that follow: nothing of it counts as late.
        line.arrive(3);
        let turns: Vec<_> = (0..4).map(|_| line.play()).collect();
        assert_eq!(turns, [Turn::Silent, frame(3), frame(4), frame(5)]);
        assert_eq!(line.jitter.stats().late, 0);
        // What comes after its turn, with the stream stopped, does not start it again.
        line.push(1);
        assert_eq!(line.jitter.held(), 0);
    }

    /// What a decoder is told of besides the frames that are played: after a turn whose
    /// frame was lost, the frame that follows the loss and how far off it is; and the frames
    /// that were let go to give delay back.
    #[test]
    fn the_frame_after_a_loss_is_at_hand_and_frames_let_go_are_handed_over() {
        let mut line = Line::new();
        for _ in 0..20 {
            line.arrive(1);
            line.play();
        }
        // Two frames are lost, and the two after them come. The frame in hand plays; then
        // each lost turn finds the frame that follows the loss, and how far off it is.
        line.next += 2;
        line.arrive(2);
        assert_eq!(line.jitter.ahead(), Some((0, &19)));
        assert_eq!(line.play(), frame(19));
        assert_eq!((line.play(), line.jitter.ahead()), (Turn::Lost, Some((1, &22))));
        assert_eq!((line.play(), line.jitter.ahead()), (Turn::Lost, Some((0, &22))));
        assert_eq!((line.play(), line.jitter.ahead()), (frame(22), Some((0, &23))));
        // Nothing is waiting: nothing is ahead.
        assert_eq!((line.play(), line.jitter.ahead()), (frame(23), None));

        // A burst leaves frames waiting that nobody has use for. They are let go in one
        // cut, and come with the frame that plays after it, in order.
        line.arrive(12);
        let mut handed = Vec::new();
        for _ in 0..150 {
            line.arrive(1);
            if let Turn::Frame { frame, passed, after_cut } = line.play() {
                assert_eq!(after_cut, !passed.is_empty());
                if after_cut {
                    assert_eq!(passed, (frame - passed.len() as u32..frame).collect::<Vec<_>>());
                    handed.extend(passed);
                }
            }
        }
        assert!(handed.len() >= 8, "{} frames handed over", handed.len());
        // Played or handed over: every frame once.
        let mut all: Vec<u32> = line.frames().into_iter().chain(handed).filter(|&f| f >= 22).collect();
        all.sort_unstable();
        assert_eq!(all, (22..22 + all.len() as u32).collect::<Vec<_>>());
    }

    /// A sender in a pause sends a frame every 160 ms, and nothing in between. Each of them
    /// is played, the turns between them are the pause's, and when speech comes back it is
    /// given in hand what a stream is, whatever the pause did to the delay.
    #[test]
    fn a_pause_is_played_as_a_pause_and_speech_starts_in_time_after_it() {
        let mut line = Line::new();
        // Half a second of speech, with the network holding back 100 ms of it at the end:
        // the stream is left with delay it has no use for.
        for tick in 0..30u32 {
            match tick {
                20..=24 => {}
                25 => line.arrive(6),
                _ => line.arrive(1),
            }
            line.play();
        }
        assert!(line.jitter.held() >= 5);
        let made_up = line.jitter.stats().made_up;
        // The pause: a frame that is no speech at once, then one every eighth frame.
        let mut pause = Vec::new();
        for tick in 30..130u32 {
            if tick == 30 || tick % 8 == 1 {
                line.jitter.push(tick * 320, tick, false, false, line.now_ms);
            }
            pause.push(line.play());
        }
        // What was waiting plays out, and from there on nothing is late or lost: every turn
        // is a frame or the pause's own.
        let settled = pause.iter().position(|turn| *turn == Turn::Pause).expect("the pause is played as one");
        assert!(settled <= 8, "{pause:?}");
        assert!(pause[settled..].iter().all(|turn| matches!(turn, Turn::Pause | Turn::Frame { .. })), "{pause:?}");
        assert_eq!(line.jitter.stats().made_up, made_up);
        assert!(line.jitter.held() <= 1);

        // Speech again, some frames after the last of the pause's: its first frame is kept
        // in hand as a stream's first is, and the delay of before the pause is gone.
        let quiet: Vec<_> = (130..135).map(|_| line.play()).collect();
        assert!(quiet.iter().all(|turn| matches!(turn, Turn::Pause | Turn::Frame { frame: 129, .. })), "{quiet:?}");
        assert_eq!(line.jitter.held(), 0);
        line.next = 135;
        let in_hand = line.jitter.depth() - 1;
        let mut speech = Vec::new();
        for _ in 0..20 {
            line.arrive(1);
            speech.push(line.play());
        }
        assert!(speech[..in_hand].iter().all(|turn| *turn == Turn::Pause), "{speech:?}");
        assert_eq!(speech[in_hand..in_hand + 2], [frame(135), frame(136)], "{speech:?}");
        assert!(speech[in_hand..].iter().all(|turn| matches!(turn, Turn::Frame { .. })));
        assert_eq!(line.jitter.held(), in_hand);
    }
}
