//! ICE (RFC 8445) for one media stream with a single component over UDP, IPv4 and IPv6: one
//! side's agent as a state machine without I/O. The caller feeds it datagrams and the clock,
//! and sends what it hands back (each datagram from the local address it is to leave by).
//!
//! What is here is what a call between two of our own endpoints (or one of them and another
//! standard agent) needs: connectivity checks on every pair of a local address and a remote
//! candidate of its family, triggered checks and peer-reflexive candidates, nomination of the
//! pair with the lowest round-trip time, role-conflict repair, and keepalives that double as
//! the liveness and RTT measurement.
//!
//! A check that is sent again is sent as a transaction of its own. The answer then names the
//! datagram it answers, and the round trip measured is that datagram's: an answer to the
//! first, arriving after the second has left, is not taken for a quick answer to the second.
//!
//! The pair a call is on may stop carrying it: a link goes down, an address goes away, a
//! translator on the way gives the peer another address. The first sign is that the voice
//! which was coming on it stops, and that is taken up at once: the pair is in doubt until it
//! answers a check made since, its owner sends by another way as well, and every other pair
//! is asked. The controlling side moves the call to a pair that answers, and leaves it where
//! it is when its own pair answers first. A pair on which nothing at all is heard for a
//! second and a half is counted out, and its owner sends no more voice by it: the other end,
//! if this one was still heard there, then misses the voice in its turn.
//!
//! Every check the controlling side makes on the pair the call is on says so
//! (`USE-CANDIDATE`), and the controlled side goes by the last it heard: the two ends are on
//! the same pair, also after one of them has come to be seen under another address.
//!
//! The first pair to answer is not always the quickest there is: an address a server has to
//! tell this end of is known later than its own. For the first seconds of a call a pair that
//! proves quicker takes it; after that the call stays where it is for as long as that works.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::stun::{
    Builder, Message, TransactionId, ATTR_ICE_CONTROLLED, ATTR_ICE_CONTROLLING, ATTR_PRIORITY, ATTR_USERNAME,
    ATTR_USE_CANDIDATE, BINDING_ERROR, BINDING_INDICATION, BINDING_REQUEST, BINDING_SUCCESS,
};

/// A check is sent again this long after the first time; the wait doubles up to `RTO_MAX`.
const RTO_INITIAL: Duration = Duration::from_millis(200);
const RTO_MAX: Duration = Duration::from_millis(1600);
/// On the selected pair the wait grows no longer than this, and the check is never given up:
/// when a pair that went quiet carries packets again, both ends know within half a second.
const RTO_MAX_SELECTED: Duration = Duration::from_millis(500);
/// A pair that stays silent through this many transmissions is given up (until the peer is
/// heard on it). Also the most transmissions of a check that an answer is still taken for.
const MAX_TRANSMISSIONS: u32 = 9;
/// Round trips a pair's figure is drawn from: the last few.
const RTT_SAMPLES: usize = 5;
/// Pairs there is state for and checks are made on (the bound RFC 8445 §6.1.2.5 names): an end
/// has a handful of addresses, and a peer that names more than its share is not followed
/// through them.
pub(super) const MAX_PAIRS: usize = 100;
/// After the first pair works, the controlling side waits this long for a better one.
const NOMINATION_HOLD: Duration = Duration::from_millis(120);
/// For this long after a call has its first pair, a pair that proves quicker takes it ...
const SETTLE: Duration = Duration::from_secs(2);
/// ... quicker by this much: two pairs that are as good as each other do not take turns.
const QUICKER_BY: Duration = Duration::from_millis(10);
const KEEPALIVE: Duration = Duration::from_secs(1);
/// The voice that was coming on the selected pair has stopped for this long (fifteen frames
/// of it): the pair is in doubt until it answers a check.
const DOUBT_AFTER: Duration = Duration::from_millis(300);
/// Nothing authentic from the peer on the selected pair for this long: the path is not usable.
const DISCONNECT_AFTER: Duration = Duration::from_millis(1500);

const TYPE_PREF_HOST: u32 = 126;
const TYPE_PREF_PRFLX: u32 = 110;
const TYPE_PREF_SRFLX: u32 = 100;

/// RFC 8445 §5.1.2.1 priority of a candidate of the one component.
pub const fn candidate_priority(type_pref: u32, local_pref: u16) -> u32 {
    (type_pref << 24) | ((local_pref as u32) << 8) | 255
}

/// The local preference of the `nth` local address of its family (from 0): no two candidates
/// of a type are alike, and an IPv6 address comes before any IPv4 one (RFC 8421).
pub fn local_preference(ip: IpAddr, nth: usize) -> u16 {
    let first = if ip.is_ipv6() { u16::MAX } else { u16::MAX / 2 };
    first.saturating_sub(nth.min(usize::from(u16::MAX / 2)) as u16)
}

/// The place of the local address `index` among those of its family in `locals` (from 0).
pub fn local_place(locals: &[SocketAddr], index: usize) -> usize {
    locals[..index].iter().filter(|other| other.is_ipv6() == locals[index].is_ipv6()).count()
}

/// A candidate line as it travels in signalling:
/// `<foundation> 1 udp <priority> <address> <port> typ <type> [raddr <address> rport <port>]`.
/// `nth` is the place of the candidate's local address among those of its family.
pub fn format_candidate(addr: SocketAddr, base: Option<SocketAddr>, nth: usize) -> String {
    let (typ, pref) = match base {
        None => ("host", TYPE_PREF_HOST),
        Some(_) => ("srflx", TYPE_PREF_SRFLX),
    };
    let local = base.unwrap_or(addr).ip();
    // Same type and base, same foundation; nothing more is asked of it.
    let foundation = super::stun::crc32(format!("{typ}{local}").as_bytes());
    let mut line = format!(
        "{foundation} 1 udp {} {} {} typ {typ}",
        candidate_priority(pref, local_preference(local, nth)),
        addr.ip(),
        addr.port()
    );
    if let Some(base) = base {
        line.push_str(&format!(" raddr {} rport {}", base.ip(), base.port()));
    }
    line
}

/// Address and priority of a UDP candidate line, IPv4 or IPv6; `None` for anything else (TCP,
/// names, and IPv6 link-local addresses: one means nothing without its zone, which is the
/// peer's own).
pub fn parse_candidate(line: &str) -> Option<(SocketAddr, u32)> {
    let line = line.trim();
    let mut f = line.strip_prefix("candidate:").unwrap_or(line).split_whitespace();
    let (_foundation, component, transport) = (f.next()?, f.next()?, f.next()?);
    let priority: u32 = f.next()?.parse().ok()?;
    let ip: IpAddr = f.next()?.parse().ok()?;
    let port: u16 = f.next()?.parse().ok()?;
    let link_local = matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
    (component == "1" && transport.eq_ignore_ascii_case("udp") && f.next() == Some("typ") && port != 0 && !link_local)
        .then(|| (SocketAddr::new(ip, port), priority))
}

pub struct Credentials {
    pub local_ufrag: String,
    pub local_pwd: String,
    pub remote_ufrag: String,
    pub remote_pwd: String,
}

/// A datagram to send: the local address it leaves from (its place among those the agent was
/// made with), where it goes, and the datagram.
pub type Outgoing = (usize, SocketAddr, Vec<u8>);

/// The pair media goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selected {
    /// The local address: its place among those the agent was made with, and the address.
    pub local: usize,
    pub local_addr: SocketAddr,
    pub remote: SocketAddr,
}

/// One transmission of a check.
struct Probe {
    tid: TransactionId,
    sent_at: Instant,
    nominate: bool,
}

/// The last round trips measured on a pair.
#[derive(Default)]
struct RoundTrips {
    recent: [Duration; RTT_SAMPLES],
    /// How many of `recent` are measurements, and where the next one goes.
    len: usize,
    next: usize,
}

impl RoundTrips {
    fn note(&mut self, rtt: Duration) {
        self.recent[self.next] = rtt;
        self.next = (self.next + 1) % RTT_SAMPLES;
        self.len = (self.len + 1).min(RTT_SAMPLES);
    }

    /// The middle one of them (of two, the shorter). A single answer that took long is the
    /// path's jitter, which is what the buffer the voice plays out of is there for; the figure
    /// says what the path is like, and rises when most of its answers take long.
    fn typical(&self) -> Option<Duration> {
        let mut sorted = self.recent;
        let sorted = &mut sorted[..self.len];
        sorted.sort_unstable();
        sorted.get(sorted.len().checked_sub(1)? / 2).copied()
    }
}

/// A way between the two ends: from one of this end's addresses to one of the peer's.
struct Pair {
    /// The local address, by its place among the agent's.
    local: usize,
    remote: SocketAddr,
    /// The transmissions of the current check that an answer may still come to, oldest first.
    probes: Vec<Probe>,
    /// Transmissions of the current check so far.
    sent: u32,
    /// When to transmit (again); `None` while there is nothing to send on this pair.
    next_tx: Option<Instant>,
    succeeded: bool,
    rtts: RoundTrips,
    /// The controlling peer asked for this pair (`USE-CANDIDATE`), and for no other since.
    peer_nominated: bool,
}

pub struct Agent {
    controlling: bool,
    tie_breaker: u64,
    cred: Credentials,
    /// This end's addresses. A datagram is taken on one of them and leaves from one of them.
    locals: Vec<SocketAddr>,
    pairs: Vec<Pair>,
    selected: Option<usize>,
    /// Controlling side: the pair being nominated.
    nominating: Option<usize>,
    first_success: Option<Instant>,
    /// Until when a pair that proves quicker takes the call from the one that has it.
    settling_until: Option<Instant>,
    /// Last authentic packet from the peer on the selected pair.
    last_heard: Option<Instant>,
    /// Last media from the peer on the selected pair.
    last_media: Option<Instant>,
    /// When the check on the selected pair that was last answered had been sent.
    answered: Option<Instant>,
    /// The call is not sure of the selected pair, and every pair is being asked.
    repairing: bool,
}

impl Agent {
    /// An agent for an end with the addresses `locals`.
    pub fn new(controlling: bool, cred: Credentials, locals: &[SocketAddr]) -> Self {
        Self {
            controlling,
            tie_breaker: crate::random::random(),
            cred,
            locals: locals.to_vec(),
            pairs: Vec::new(),
            selected: None,
            nominating: None,
            first_success: None,
            settling_until: None,
            last_heard: None,
            last_media: None,
            answered: None,
            repairing: false,
        }
    }

    /// A candidate of the peer, from signalling: a pair with each local address of its
    /// family. Checks on them start at the next `poll`. `false`: there is no pair with it.
    pub fn add_remote(&mut self, addr: SocketAddr, now: Instant) -> bool {
        let mut paired = false;
        for local in 0..self.locals.len() {
            paired |= self.pair_index(local, addr, now).is_some();
        }
        paired
    }

    fn pair_index(&mut self, local: usize, remote: SocketAddr, now: Instant) -> Option<usize> {
        if self.locals.get(local)?.is_ipv6() != remote.is_ipv6() {
            return None;
        }
        match self.pairs.iter().position(|p| p.local == local && p.remote == remote) {
            Some(i) => Some(i),
            None if self.pairs.len() >= MAX_PAIRS => None,
            None => {
                self.pairs.push(Pair {
                    local,
                    remote,
                    probes: Vec::new(),
                    sent: 0,
                    next_tx: Some(now),
                    succeeded: false,
                    rtts: RoundTrips::default(),
                    peer_nominated: false,
                });
                Some(self.pairs.len() - 1)
            }
        }
    }

    /// The pair media goes by, once one is selected.
    pub fn selected(&self) -> Option<Selected> {
        self.selected.map(|i| {
            let pair = &self.pairs[i];
            Selected {
                local: pair.local,
                local_addr: self.locals[pair.local],
                remote: pair.remote,
            }
        })
    }

    fn is_selected(&self, local: usize, remote: SocketAddr) -> bool {
        self.selected.is_some_and(|i| self.pairs[i].local == local && self.pairs[i].remote == remote)
    }

    /// Whether a datagram that came to the local address `local` from `from` came on a pair
    /// that passed a check (media on it may be ours).
    pub fn is_valid_peer(&self, local: usize, from: SocketAddr) -> bool {
        self.pairs
            .iter()
            .any(|p| p.local == local && p.remote == from && (p.succeeded || p.peer_nominated))
    }

    /// The peer is heard on the selected pair: the call has a direct path.
    pub fn connected(&self, now: Instant) -> bool {
        self.selected.is_some() && self.last_heard.is_some_and(|t| now < t + DISCONNECT_AFTER)
    }

    /// The voice that was coming on the selected pair has stopped, and the pair has not
    /// answered a check made since.
    fn doubted(&self, now: Instant) -> bool {
        self.last_media
            .is_some_and(|media| now >= media + DOUBT_AFTER && self.answered.is_none_or(|asked| asked <= media))
    }

    /// The call has a direct path and nothing says that it has stopped carrying the call:
    /// what goes by it needs no other way. A pair that is not sure may be dead and may only
    /// be late; what is sent by another way as well arrives in either case.
    pub fn sure(&self, now: Instant) -> bool {
        self.connected(now) && !self.doubted(now)
    }

    /// The round trip of the selected pair, as its last few checks found it.
    pub fn rtt(&self) -> Option<Duration> {
        self.selected.and_then(|i| self.pairs[i].rtts.typical())
    }

    /// Authentic media arrived at the local address `local` from `from`.
    pub fn note_media(&mut self, local: usize, from: SocketAddr, now: Instant) {
        if self.is_selected(local, from) {
            self.last_heard = Some(now);
            self.last_media = Some(now);
        }
    }

    /// Nothing more is asked on the pair, and no answer to what was is waited for.
    fn rest(pair: &mut Pair) {
        pair.probes.clear();
        pair.sent = 0;
        pair.next_tx = None;
    }

    /// The check on the pair is made anew, at `at`.
    fn ask(pair: &mut Pair, at: Instant) {
        Self::rest(pair);
        pair.next_tx = Some(at);
    }

    fn select(&mut self, index: usize, now: Instant) {
        if self.selected != Some(index) {
            // The call moves: the pair it was on is asked no more.
            if let Some(left) = self.selected.replace(index) {
                Self::rest(&mut self.pairs[left]);
            }
            self.last_heard = Some(now);
            self.last_media = None;
            self.answered = Some(now);
            self.settling_until.get_or_insert(now + SETTLE);
            // From here on this pair is checked once a second: liveness and round-trip time.
            let pair = &mut self.pairs[index];
            if pair.probes.is_empty() {
                pair.next_tx = Some(now + KEEPALIVE);
            }
            if self.repairing {
                self.end_repair();
            }
        }
        self.nominating = None;
    }

    /// The call has a pair that carries it: the others are asked no more.
    fn end_repair(&mut self) {
        self.repairing = false;
        self.nominating = None;
        self.first_success = None;
        let selected = self.selected;
        for (index, pair) in self.pairs.iter_mut().enumerate() {
            if selected != Some(index) {
                Self::rest(pair);
            }
        }
    }

    /// A check on the pair `index`. It says what a candidate the peer learns from it (a
    /// peer-reflexive one) is worth.
    fn check_request(&self, index: usize, probe: &Probe) -> Vec<u8> {
        let local = self.pairs[index].local;
        let username = format!("{}:{}", self.cred.remote_ufrag, self.cred.local_ufrag);
        let preference = local_preference(self.locals[local].ip(), local_place(&self.locals, local));
        let priority = candidate_priority(TYPE_PREF_PRFLX, preference);
        let role = if self.controlling { ATTR_ICE_CONTROLLING } else { ATTR_ICE_CONTROLLED };
        let mut msg = Builder::new(BINDING_REQUEST, probe.tid)
            .attr(ATTR_USERNAME, username.as_bytes())
            .attr(ATTR_PRIORITY, &priority.to_be_bytes())
            .attr(role, &self.tie_breaker.to_be_bytes());
        if probe.nominate {
            msg = msg.attr(ATTR_USE_CANDIDATE, &[]);
        }
        msg.finish(Some(self.cred.remote_pwd.as_bytes()), true)
    }

    /// Take a datagram that came to the local address `local`. `false`: it is not STUN (media,
    /// for the caller to deal with). Answers and triggered checks are appended to `out`.
    pub fn handle(&mut self, local: usize, from: SocketAddr, pkt: &[u8], now: Instant, out: &mut Vec<Outgoing>) -> bool {
        // RFC 7983: STUN starts with a byte below 4, RTP with one in 128..192.
        if pkt.first().is_none_or(|&b| b > 3) {
            return false;
        }
        let Some(msg) = Message::parse(pkt) else {
            return true;
        };
        match msg.typ {
            BINDING_REQUEST => self.on_request(local, from, &msg, now, out),
            BINDING_SUCCESS => self.on_success(local, from, &msg, now),
            BINDING_ERROR => self.on_error(local, from, &msg, now),
            BINDING_INDICATION if self.is_selected(local, from) => self.last_heard = Some(now),
            _ => {}
        }
        true
    }

    fn on_request(&mut self, local: usize, from: SocketAddr, msg: &Message, now: Instant, out: &mut Vec<Outgoing>) {
        let username = format!("{}:{}", self.cred.local_ufrag, self.cred.remote_ufrag);
        let key = self.cred.local_pwd.clone().into_bytes();
        let key = key.as_slice();
        if msg.attr(ATTR_USERNAME) != Some(username.as_bytes()) || !msg.integrity_ok(key) {
            return;
        }

        // RFC 8445 §7.3.1.1: both sides believing in the same role is settled by tie-breaker.
        let theirs = |attr| {
            msg.attr(attr)
                .and_then(|v| <[u8; 8]>::try_from(v).ok())
                .map(u64::from_be_bytes)
        };
        let conflict = if self.controlling { theirs(ATTR_ICE_CONTROLLING) } else { theirs(ATTR_ICE_CONTROLLED) };
        if let Some(their_tie) = conflict {
            // The larger tie-breaker is the controlling side.
            let we_keep_role = (self.tie_breaker >= their_tie) == self.controlling;
            if we_keep_role {
                let err = Builder::new(BINDING_ERROR, msg.tid)
                    .error(487, "Role Conflict")
                    .finish(Some(key), true);
                out.push((local, from, err));
                return;
            }
            self.switch_role(now);
        }

        let answer = Builder::new(BINDING_SUCCESS, msg.tid)
            .xor_mapped_address(from)
            .finish(Some(key), true);
        out.push((local, from, answer));

        // A request from an address we were not told about is a peer-reflexive candidate.
        let Some(index) = self.pair_index(local, from, now) else {
            return;
        };
        if self.selected == Some(index) {
            self.last_heard = Some(now);
        }
        if !self.controlling && msg.attr(ATTR_USE_CANDIDATE).is_some() {
            // The pair the peer has the call on, and the only one: what it said before is over.
            for (other, pair) in self.pairs.iter_mut().enumerate() {
                pair.peer_nominated = other == index;
            }
            if self.pairs[index].succeeded {
                self.select(index, now);
                return;
            }
        }
        // Triggered check: the peer can reach us, so now is the time to try the way back.
        let pair = &mut self.pairs[index];
        if !pair.succeeded && pair.probes.is_empty() {
            Self::ask(pair, now);
        }
    }

    /// The pair that `msg` answers a transmission on, and which of its transmissions.
    fn answered(&self, local: usize, from: SocketAddr, msg: &Message) -> Option<(usize, usize)> {
        self.pairs.iter().enumerate().find_map(|(index, pair)| {
            let probe = pair.probes.iter().position(|p| p.tid == msg.tid)?;
            (pair.local == local && pair.remote == from).then_some((index, probe))
        })
    }

    fn on_success(&mut self, local: usize, from: SocketAddr, msg: &Message, now: Instant) {
        let Some((index, probe)) = self.answered(local, from, msg) else {
            return;
        };
        if !msg.integrity_ok(self.cred.remote_pwd.as_bytes()) {
            return;
        }
        let pair = &mut self.pairs[index];
        let probe = pair.probes.swap_remove(probe);
        // The check is answered: what else was sent of it is waited for no longer.
        Self::rest(pair);
        pair.succeeded = true;
        pair.rtts.note(now.duration_since(probe.sent_at));
        self.first_success.get_or_insert(now);

        let nominated = if self.controlling { probe.nominate } else { pair.peer_nominated };
        if nominated {
            self.select(index, now);
        }
        if self.selected == Some(index) {
            self.last_heard = Some(now);
            self.answered = Some(probe.sent_at);
            // An answer to what was asked before the voice stopped leaves the doubt where it
            // was: the pair is asked again at once.
            let wait = if self.doubted(now) { Duration::ZERO } else { KEEPALIVE };
            self.pairs[index].next_tx = Some(now + wait);
        }
    }

    fn on_error(&mut self, local: usize, from: SocketAddr, msg: &Message, now: Instant) {
        let Some((index, _)) = self.answered(local, from, msg) else {
            return;
        };
        if msg.error_code() == Some(487) && msg.integrity_ok(self.cred.remote_pwd.as_bytes()) {
            self.switch_role(now);
        }
        // Whatever it was, this check is over; it is made again.
        Self::ask(&mut self.pairs[index], now + RTO_INITIAL);
    }

    fn switch_role(&mut self, now: Instant) {
        self.controlling = !self.controlling;
        self.nominating = None;
        // Checks in flight carry the old role: start them over.
        for pair in &mut self.pairs {
            if !pair.probes.is_empty() {
                Self::ask(pair, now);
            }
        }
    }

    /// Run the timers: transmit what is due into `out`.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Outgoing>) {
        if let Some(selected) = self.selected {
            let sure = self.sure(now);
            if self.repairing && sure && self.nominating.is_none() {
                // It answers before another pair was asked to take the call: the call stays,
                // and the controlling side says so at once. The peer may have come to see
                // this end under another address, and learns from that where the call is.
                self.end_repair();
                if self.controlling {
                    Self::ask(&mut self.pairs[selected], now);
                }
            } else if !self.repairing && !sure {
                // The call is not sure of the selected pair. The pair is asked at once (its
                // answer is what says that it works), and every other pair is asked anew:
                // what one of them answered at the start of the call says nothing of it now.
                self.repairing = true;
                self.nominating = None;
                self.first_success = None;
                for (index, pair) in self.pairs.iter_mut().enumerate() {
                    if index == selected {
                        pair.next_tx = Some(now);
                    } else {
                        pair.succeeded = false;
                        Self::ask(pair, now);
                    }
                }
            }
        }

        // Controlling side, nomination: once something works and the hold is over, the pair
        // with the lowest round-trip time is checked again with USE-CANDIDATE. A call that
        // has a pair it is not sure of moves to another that answers (had its own answered,
        // the call would have stayed). A call that has a pair that works moves, in its first
        // seconds, to one that is quicker.
        let moving = self.selected.is_none() || self.repairing;
        let settling = self.settling_until.is_some_and(|until| now < until);
        if self.controlling
            && (moving || settling)
            && self.nominating.is_none()
            && self.first_success.is_some_and(|t| now >= t + NOMINATION_HOLD)
        {
            let rtt = |i: usize| self.pairs[i].rtts.typical();
            let best = (0..self.pairs.len())
                .filter(|&i| self.pairs[i].succeeded && self.selected != Some(i))
                .min_by_key(|&i| rtt(i));
            let quicker = |i: usize| {
                let current = self.selected.and_then(rtt);
                rtt(i).zip(current).is_some_and(|(new, current)| new + QUICKER_BY <= current)
            };
            match best {
                Some(i) if moving || quicker(i) => {
                    self.nominating = Some(i);
                    Self::ask(&mut self.pairs[i], now);
                }
                Some(_) => {}
                // What had worked has gone quiet again: wait for the next success.
                None if moving => self.first_success = None,
                None => {}
            }
        }

        for index in 0..self.pairs.len() {
            if !self.pairs[index].next_tx.is_some_and(|t| now >= t) {
                continue;
            }
            let is_selected = self.selected == Some(index);
            let pair = &mut self.pairs[index];
            if !is_selected && pair.sent >= MAX_TRANSMISSIONS {
                // No answer: it rests until the peer is heard on it. (The selected pair is
                // asked on and on: it may come back.)
                Self::rest(pair);
                pair.succeeded = false;
                if self.nominating == Some(index) {
                    self.nominating = None;
                    self.first_success = Some(now);
                }
                continue;
            }
            // The controlling side says which pair the call is on with every check it makes
            // on it: the one it is moving the call to, or else the one the call is on and
            // sure of. Never two at a time, or the peer would go from one to the other.
            let chosen = match self.nominating {
                Some(nominating) => nominating == index,
                None => is_selected && !self.repairing,
            };
            let probe = Probe {
                tid: crate::random::random(),
                sent_at: now,
                nominate: self.controlling && chosen,
            };
            let wait = RTO_INITIAL * 2u32.pow(pair.sent.min(MAX_TRANSMISSIONS));
            pair.sent = pair.sent.saturating_add(1);
            pair.next_tx = Some(now + wait.min(if is_selected { RTO_MAX_SELECTED } else { RTO_MAX }));
            if pair.probes.len() >= MAX_TRANSMISSIONS as usize {
                pair.probes.remove(0);
            }
            let (local, remote) = (pair.local, pair.remote);
            out.push((local, remote, self.check_request(index, &probe)));
            self.pairs[index].probes.push(probe);
        }
    }

    /// When `poll` is next to be called if nothing arrives before: a check is due, the hold
    /// is over, or the selected pair comes into doubt or is counted out.
    pub fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let checks = self.pairs.iter().filter_map(|p| p.next_tx).min();
        let moving = self.selected.is_none() || self.repairing;
        let hold = (self.controlling && moving && self.nominating.is_none())
            .then(|| self.first_success.map(|t| t + NOMINATION_HOLD))
            .flatten();
        let ahead = |at: &Instant| *at > now;
        let doubt = self.last_media.map(|media| media + DOUBT_AFTER).filter(ahead);
        let lost = self.last_heard.map(|heard| heard + DISCONNECT_AFTER).filter(ahead);
        [checks, hold, doubt, lost].into_iter().flatten().min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// The client's agent and the node's, each with the local addresses given.
    fn agents(client: &[&str], node: &[&str]) -> (Agent, Agent) {
        let cred = |a: &str, b: &str| Credentials {
            local_ufrag: format!("{a}frag"),
            local_pwd: format!("{a}-password-of-22-chars"),
            remote_ufrag: format!("{b}frag"),
            remote_pwd: format!("{b}-password-of-22-chars"),
        };
        let locals = |of: &[&str]| of.iter().map(|s| addr(s)).collect::<Vec<_>>();
        (
            Agent::new(true, cred("client", "node"), &locals(client)),
            Agent::new(false, cred("node", "client"), &locals(node)),
        )
    }

    fn pair() -> (Agent, Agent) {
        agents(&[A], &[B])
    }

    const A: &str = "192.0.2.10:40000";
    const B: &str = "192.0.2.20:50000";
    /// B as its own network sees it, where nothing A sends arrives.
    const B_PRIVATE: &str = "10.0.0.20:50000";

    #[test]
    fn pair_state_is_bounded_and_duplicate_addresses_are_free() {
        let mut agent = pair().0;
        let now = Instant::now();
        let candidates: Vec<_> = (1..=MAX_PAIRS)
            .map(|i| SocketAddr::from(([10, 0, 0, i as u8], 40000 + i as u16)))
            .collect();

        for candidate in &candidates {
            assert!(agent.add_remote(*candidate, now));
        }
        assert!(agent.add_remote(candidates[0], now));
        assert!(!agent.add_remote(addr("192.0.2.1:50000"), now));
        // An address of the family this end has no address of makes no pair.
        assert!(!agent.add_remote(addr("[2001:db8::1]:50000"), now));
        assert_eq!(agent.pairs.len(), MAX_PAIRS);

        let mut out = Vec::new();
        agent.poll(now, &mut out);
        assert_eq!(out.len(), MAX_PAIRS);
    }

    /// Where a datagram arrives: at which of the receiver's local addresses (its place), from
    /// which address the receiver sees it come, and how long it takes.
    type Arrival = (usize, SocketAddr, Duration);

    /// A datagram on its way: when it arrives, whether at B, at which of the receiver's local
    /// addresses, from where, and the datagram.
    type InFlight = (Instant, bool, usize, SocketAddr, Vec<u8>);

    /// Run both agents for `span`, with nothing between them but their checks. `path` is asked
    /// what becomes of each datagram one of them sends (whether it goes towards B, the place
    /// of the local address it leaves from, and the address it is sent to): its arrival, or
    /// `None` when it arrives nowhere.
    fn run_over(
        a: &mut Agent,
        b: &mut Agent,
        start: Instant,
        span: Duration,
        path: impl FnMut(bool, usize, SocketAddr) -> Option<Arrival>,
    ) {
        carry(a, b, &mut Vec::new(), start, span, false, path);
    }

    /// What a voice packet is to an agent: not STUN.
    const VOICE: [u8; 4] = [0x80, 111, 0, 1];

    /// `run_over`, with what is on its way when it begins, and left with what still is when
    /// it ends. With `voice`, each end that has a direct path sends a voice packet by it every
    /// 20 ms, as an end in a call does.
    fn carry(
        a: &mut Agent,
        b: &mut Agent,
        in_flight: &mut Vec<InFlight>,
        start: Instant,
        span: Duration,
        voice: bool,
        mut path: impl FnMut(bool, usize, SocketAddr) -> Option<Arrival>,
    ) {
        let mut now = start;
        while now < start + span {
            let mut out_a = Vec::new();
            let mut out_b = Vec::new();
            in_flight.sort_by_key(|p| p.0);
            while in_flight.first().is_some_and(|p| p.0 <= now) {
                let (_, to_b, local, from, pkt) = in_flight.remove(0);
                let (agent, out) = if to_b { (&mut *b, &mut out_b) } else { (&mut *a, &mut out_a) };
                if !agent.handle(local, from, &pkt, now, out) && agent.is_valid_peer(local, from) {
                    agent.note_media(local, from, now);
                }
            }
            a.poll(now, &mut out_a);
            b.poll(now, &mut out_b);
            if voice && (now - start).as_millis().is_multiple_of(20) {
                for (agent, out) in [(&*a, &mut out_a), (&*b, &mut out_b)] {
                    if let Some(pair) = agent.selected().filter(|_| agent.connected(now)) {
                        out.push((pair.local, pair.remote, VOICE.to_vec()));
                    }
                }
            }
            for (to_b, out) in [(true, out_a), (false, out_b)] {
                for (local, dst, pkt) in out {
                    if let Some((at, from, delay)) = path(to_b, local, dst) {
                        in_flight.push((now + delay, to_b, at, from, pkt));
                    }
                }
            }
            now += Duration::from_millis(5);
        }
    }

    /// Run both agents for `span`, carrying datagrams between `A` and `B`, 15 ms each way;
    /// `lossy` decides which transmissions vanish.
    fn run(a: &mut Agent, b: &mut Agent, start: Instant, span: Duration, mut lossy: impl FnMut(bool, usize) -> bool) {
        let mut count = 0;
        run_over(a, b, start, span, |to_b, _, dst| {
            count += 1;
            // Only the public addresses are reachable.
            let (from, to) = if to_b { (addr(A), addr(B)) } else { (addr(B), addr(A)) };
            (dst == to && !lossy(to_b, count)).then_some((0, from, Duration::from_millis(15)))
        });
    }

    fn remote(agent: &Agent) -> Option<SocketAddr> {
        agent.selected().map(|selected| selected.remote)
    }

    #[test]
    fn two_agents_agree_on_a_pair_and_keep_it_alive() {
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        // A knows B's addresses; B learns A's only from the checks that reach it.
        a.add_remote(addr(B_PRIVATE), t0);
        a.add_remote(addr(B), t0);
        run(&mut a, &mut b, t0, Duration::from_secs(1), |_, n| n % 4 == 0);

        assert_eq!(remote(&a), Some(addr(B)));
        assert_eq!(remote(&b), Some(addr(A)));
        let now = t0 + Duration::from_secs(1);
        assert!(a.connected(now) && b.connected(now));
        assert!(b.is_valid_peer(0, addr(A)) && !a.is_valid_peer(0, addr(B_PRIVATE)));
        let rtt = a.rtt().unwrap();
        assert!(rtt >= Duration::from_millis(30) && rtt < Duration::from_millis(60), "{rtt:?}");

        // Keepalives hold it up through ten more seconds, and measure.
        run(&mut a, &mut b, now, Duration::from_secs(10), |_, _| false);
        let now = now + Duration::from_secs(10);
        assert!(a.connected(now) && b.connected(now));

        // The path dies: both notice within a few seconds, and recover when it returns.
        run(&mut a, &mut b, now, Duration::from_secs(4), |_, _| true);
        let now = now + Duration::from_secs(4);
        assert!(!a.connected(now) && !b.connected(now));
        run(&mut a, &mut b, now, Duration::from_secs(3), |_, _| false);
        let now = now + Duration::from_secs(3);
        assert!(a.connected(now) && b.connected(now));
        assert_eq!(remote(&a), Some(addr(B)));
    }

    #[test]
    fn ipv6_carries_the_call_where_ipv4_translation_lets_nothing_through() {
        const A6: &str = "[2001:db8:a::10]:41000";
        const B6: &str = "[2001:db8:b::20]:51000";
        let (mut a, mut b) = agents(&[A, A6], &[B, B6]);
        let t0 = Instant::now();
        // Each knows the other's address of either family, from signalling.
        for remote in [B, B6] {
            a.add_remote(addr(remote), t0);
        }
        for remote in [A, A6] {
            b.add_remote(addr(remote), t0);
        }
        // A candidate is asked from the address of its own family, and from no other.
        assert_eq!((a.pairs.len(), b.pairs.len()), (2, 2));

        // Over IPv4 each end is behind a translator that gives its socket another address for
        // every destination: what is sent to the address a server saw arrives nowhere. Over
        // IPv6 nothing is translated, and each end's firewall lets a datagram in only from
        // where its own end has sent one to before.
        let (mut a_sent, mut b_sent) = (false, false);
        run_over(&mut a, &mut b, t0, Duration::from_secs(2), |to_b, local, dst| {
            if dst.is_ipv4() {
                return None;
            }
            assert_eq!(local, 1, "an IPv6 address is asked from the IPv6 address");
            let (let_in, sent, from) = if to_b { (b_sent, &mut a_sent, A6) } else { (a_sent, &mut b_sent, B6) };
            *sent = true;
            let_in.then(|| (1, addr(from), Duration::from_millis(15)))
        });

        let now = t0 + Duration::from_secs(2);
        assert_eq!(a.selected(), Some(Selected { local: 1, local_addr: addr(A6), remote: addr(B6) }));
        assert_eq!(b.selected(), Some(Selected { local: 1, local_addr: addr(B6), remote: addr(A6) }));
        assert!(a.connected(now) && b.connected(now));
        assert!(!a.is_valid_peer(0, addr(B)) && !b.is_valid_peer(0, addr(A)));
    }

    /// A client and a node in a call that have two ways to each other, as a computer has to a
    /// node it is plugged into: the cable between them, and the network each is on besides,
    /// where the node sees the client under the address a translator gives it.
    struct TwoWays {
        a: Agent,
        b: Agent,
        now: Instant,
        in_flight: Vec<InFlight>,
        /// Whether the cable carries what goes towards the node, and what goes towards the
        /// client.
        cable: (bool, bool),
        net_up: bool,
        /// Datagrams put on the cable, whether it carried them or not.
        on_cable: usize,
    }

    impl TwoWays {
        const A_CABLE: &'static str = "192.168.6.243:61829";
        const A_NET: &'static str = "192.168.0.101:52000";
        const B_CABLE: &'static str = "192.168.6.1:60650";
        const B_NET: &'static str = "192.168.30.69:44987";
        /// A's address on the network, as B's side of the translator sees it.
        const A_TRANSLATED: &'static str = "192.168.30.124:51260";

        fn new() -> Self {
            let (mut a, mut b) = agents(&[Self::A_CABLE, Self::A_NET], &[Self::B_CABLE, Self::B_NET]);
            let now = Instant::now();
            for remote in [Self::B_CABLE, Self::B_NET] {
                a.add_remote(addr(remote), now);
            }
            for remote in [Self::A_CABLE, Self::A_NET] {
                b.add_remote(addr(remote), now);
            }
            Self { a, b, now, in_flight: Vec::new(), cable: (true, true), net_up: true, on_cable: 0 }
        }

        fn run(&mut self, span: Duration) {
            let ms = Duration::from_millis;
            let (cable_up, net_up, on_cable) = (self.cable, self.net_up, &mut self.on_cable);
            carry(&mut self.a, &mut self.b, &mut self.in_flight, self.now, span, true, |to_b, local, dst| {
                let (cable, net) = if to_b {
                    ((Self::B_CABLE, Self::A_CABLE), (Self::B_NET, Self::A_TRANSLATED))
                } else {
                    ((Self::A_CABLE, Self::B_CABLE), (Self::A_TRANSLATED, Self::B_NET))
                };
                // What leaves from the address on the cable crosses the cable; what leaves
                // from the address on the network crosses the translator, towards the node
                // to the address it has there and back to where the translator sent from.
                match local {
                    0 if dst == addr(cable.0) => {
                        *on_cable += 1;
                        (if to_b { cable_up.0 } else { cable_up.1 }).then(|| (0, addr(cable.1), ms(5)))
                    }
                    1 if dst == addr(net.0) => net_up.then(|| (1, addr(net.1), ms(20))),
                    _ => None,
                }
            });
            self.now += span;
        }

        /// Both ends have a direct path and are sure of it.
        fn sure(&self) -> bool {
            self.a.sure(self.now) && self.b.sure(self.now)
        }

        /// The local address each end's media leaves from, and the address it goes to.
        fn ways(&self) -> Option<[(SocketAddr, SocketAddr); 2]> {
            let way = |agent: &Agent| agent.selected().map(|s| (s.local_addr, s.remote));
            Some([way(&self.a)?, way(&self.b)?])
        }

        /// Run until both ends are sure of `ways`, and say how long that took. Until then
        /// the ends are not both sure of anything but the pair the call was on.
        fn until_on(&mut self, ways: [(SocketAddr, SocketAddr); 2]) -> Duration {
            let (from, was) = (self.now, self.ways());
            while !(self.sure() && self.ways() == Some(ways)) {
                assert!(self.now < from + Duration::from_secs(3), "the call did not get there");
                assert!(self.ways() == was || !self.sure(), "the ends are sure of pairs that are not one pair");
                self.run(Duration::from_millis(10));
            }
            self.now - from
        }
    }

    #[test]
    fn a_call_whose_voice_stops_coming_moves_to_another_pair_and_stays_there() {
        let ms = Duration::from_millis;
        let cable = [
            (addr(TwoWays::A_CABLE), addr(TwoWays::B_CABLE)),
            (addr(TwoWays::B_CABLE), addr(TwoWays::A_CABLE)),
        ];
        let net = [
            (addr(TwoWays::A_NET), addr(TwoWays::B_NET)),
            (addr(TwoWays::B_NET), addr(TwoWays::A_TRANSLATED)),
        ];
        let mut call = TwoWays::new();

        // Both ways work. The cable answers sooner, and has the call.
        call.run(Duration::from_secs(3));
        assert!(call.sure());
        assert_eq!(call.ways(), Some(cable));
        assert_eq!(call.a.rtt(), Some(ms(10)));

        // The cable goes dead. A third of a second without the other's voice, and neither end
        // is sure of it: each has a path still, and sends by another way as well.
        call.cable = (false, false);
        call.run(DOUBT_AFTER + ms(30));
        for end in [&call.a, &call.b] {
            assert!(end.connected(call.now) && !end.sure(call.now));
        }
        // Every pair is asked at once. The network answers: the call is on it before another
        // third of a second is over, at both ends.
        let took = call.until_on(net);
        assert!(took <= ms(250), "{took:?} from the doubt to the other pair");
        call.run(Duration::from_secs(2));
        assert_eq!(call.a.rtt(), Some(ms(40)));

        // The cable comes back. The call stays on the way that carries it, and the cable is
        // asked nothing more.
        call.cable = (true, true);
        let before = call.on_cable;
        call.run(Duration::from_secs(5));
        assert!(call.sure());
        assert_eq!(call.ways(), Some(net));
        assert_eq!(call.on_cable, before, "a pair the call has left is asked no more");

        // The network holds everything up for a moment. Each end asks every pair, and the
        // cable answers both. But the network's voice is back before the client has moved the
        // call, so the call stays, at both ends: the node moves no call by itself.
        call.net_up = false;
        call.run(DOUBT_AFTER + ms(50));
        call.net_up = true;
        for _ in 0..100 {
            call.run(ms(10));
            assert!(call.ways() == Some(net) || !call.sure(), "the ends are sure of pairs that are not one pair");
        }
        assert!(call.sure() && call.on_cable > before);
        assert_eq!(call.ways(), Some(net));

        // Now the network goes dead, and the call finds its way back to the cable.
        call.net_up = false;
        let took = call.until_on(cable);
        assert!(took <= DOUBT_AFTER + ms(250), "{took:?} from the network's end to the cable");
    }

    #[test]
    fn a_way_that_fails_towards_one_end_only_is_left_too() {
        let ms = Duration::from_millis;
        let net = [
            (addr(TwoWays::A_NET), addr(TwoWays::B_NET)),
            (addr(TwoWays::B_NET), addr(TwoWays::A_TRANSLATED)),
        ];

        // The cable stops carrying what the node sends. The client hears it no more, asks, and
        // moves the call as it does when the cable is dead: what the node hears is as before.
        let mut call = TwoWays::new();
        call.run(Duration::from_secs(3));
        call.cable = (true, false);
        let took = call.until_on(net);
        assert!(took <= DOUBT_AFTER + ms(250), "{took:?} with the way to the client gone");

        // The cable stops carrying what the client sends. Only the node knows, and the node
        // moves no call: it counts the path out when nothing has come for a second and a half
        // and sends by it no more, which is what tells the client.
        let mut call = TwoWays::new();
        call.run(Duration::from_secs(3));
        call.cable = (false, true);
        call.run(DOUBT_AFTER + ms(30));
        assert!(call.a.sure(call.now) && call.b.connected(call.now) && !call.b.sure(call.now));
        let took = call.until_on(net);
        assert!(took <= DISCONNECT_AFTER + ms(250), "{took:?} with the way to the node gone");
    }

    #[test]
    fn a_pair_whose_voice_is_only_late_keeps_the_call() {
        let ms = Duration::from_millis;
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        a.add_remote(addr(B_PRIVATE), t0);
        a.add_remote(addr(B), t0);
        // What is sent to B's private address, which arrives nowhere.
        let mut to_private = 0;
        let mut in_flight = Vec::new();
        let mut step = |a: &mut Agent, b: &mut Agent, from: Instant, span: Duration, up: bool| {
            carry(a, b, &mut in_flight, from, span, true, |to_b, _, dst| {
                to_private += usize::from(dst == addr(B_PRIVATE));
                let (src, to) = if to_b { (addr(A), addr(B)) } else { (addr(B), addr(A)) };
                (up && dst == to).then_some((0, src, ms(15)))
            });
            to_private
        };
        // The call starts; the address that leads nowhere is asked nine times and then left.
        assert_eq!(step(&mut a, &mut b, t0, Duration::from_secs(20), true), MAX_TRANSMISSIONS as usize);
        let mut now = t0 + Duration::from_secs(20);
        assert!(a.sure(now) && b.sure(now));

        // The path holds everything up for 800 ms. Neither end is sure of it after a third of
        // a second, and the other address is asked again: nothing answers there.
        let asked = step(&mut a, &mut b, now, ms(800), false);
        now += ms(800);
        assert!(a.connected(now) && !a.sure(now) && b.connected(now) && !b.sure(now));
        assert!(asked > MAX_TRANSMISSIONS as usize);
        // The voice comes again: the call is where it was, and sure of it from the first
        // packet. The other address is left alone again.
        let asked = step(&mut a, &mut b, now, ms(100), true);
        now += ms(100);
        assert!(a.sure(now) && b.sure(now));
        assert_eq!(remote(&a), Some(addr(B)));
        assert_eq!(step(&mut a, &mut b, now, Duration::from_secs(20), true), asked);
        now += Duration::from_secs(20);

        // Three seconds of nothing, and the path is counted out at both ends. It is asked on,
        // and has the call again when it answers.
        step(&mut a, &mut b, now, Duration::from_secs(3), false);
        now += Duration::from_secs(3);
        assert!(!a.connected(now) && !b.connected(now));
        step(&mut a, &mut b, now, Duration::from_secs(1), true);
        now += Duration::from_secs(1);
        assert!(a.sure(now) && b.sure(now));
        assert_eq!(remote(&a), Some(addr(B)));
    }

    #[test]
    fn an_answer_to_what_was_asked_while_the_voice_still_came_leaves_the_doubt() {
        let ms = Duration::from_millis;
        let is_answer = |out: &Outgoing| out.2[..2] == BINDING_SUCCESS.to_be_bytes();
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        a.add_remote(addr(B), t0);
        run(&mut a, &mut b, t0, Duration::from_secs(2), |_, _| false);
        let mut now = t0 + Duration::from_secs(2);

        // B's voice comes, and A makes its next check of the pair.
        let mut asked = Vec::new();
        while asked.is_empty() {
            now += ms(5);
            a.note_media(0, addr(B), now);
            a.poll(now, &mut asked);
        }
        let asked_at = now;
        // The check reaches B. Then the way from B fails: its voice stops 100 ms after the
        // check was made, and what it had answered is 450 ms on a way round.
        let mut from_b = Vec::new();
        assert!(b.handle(0, addr(A), &asked[0].2, asked_at + ms(15), &mut from_b));
        let answer = from_b.iter().find(|out| is_answer(out)).unwrap().2.clone();
        while now < asked_at + ms(100) {
            now += ms(20);
            a.note_media(0, addr(B), now);
        }
        assert!(a.sure(now + DOUBT_AFTER - ms(1)));
        now = asked_at + ms(450);
        let mut again = Vec::new();
        a.poll(now, &mut again);
        assert!(a.connected(now) && !a.sure(now));
        assert_eq!(again.len(), 1, "the pair is asked the moment it is in doubt");

        // The answer says that the pair worked when the voice still came, which is no news.
        // The pair is asked once more, at once.
        assert!(a.handle(0, addr(B), &answer, now, &mut Vec::new()));
        assert!(a.connected(now) && !a.sure(now));
        again.clear();
        a.poll(now, &mut again);
        assert_eq!(again.len(), 1);
        // What B answers to that says that the pair works now.
        from_b.clear();
        assert!(b.handle(0, addr(A), &again[0].2, now + ms(15), &mut from_b));
        let answer = from_b.iter().find(|out| is_answer(out)).unwrap();
        assert!(a.handle(0, addr(B), &answer.2, now + ms(30), &mut Vec::new()));
        assert!(a.sure(now + ms(30)));
    }

    /// A node with two addresses, one of them 50 ms from the client and the other 5 ms. The
    /// client is told of the far one at once and of the near one `later`: where the call is
    /// two seconds after that, as the client has it and as the node has it.
    fn told_of_a_nearer_address(later: Duration) -> (Option<SocketAddr>, Option<SocketAddr>) {
        const B_FAR: &str = "198.51.100.20:50000";
        const B_NEAR: &str = "192.0.2.20:50000";
        let ms = Duration::from_millis;
        let (mut a, mut b) = agents(&[A], &[B_FAR, B_NEAR]);
        let t0 = Instant::now();
        let mut in_flight = Vec::new();
        let mut step = |a: &mut Agent, b: &mut Agent, from: Instant, span: Duration| {
            carry(a, b, &mut in_flight, from, span, true, |to_b, local, dst| match (to_b, local) {
                (true, _) if dst == addr(B_FAR) => Some((0, addr(A), ms(50))),
                (true, _) if dst == addr(B_NEAR) => Some((1, addr(A), ms(5))),
                (false, 0) if dst == addr(A) => Some((0, addr(B_FAR), ms(50))),
                (false, 1) if dst == addr(A) => Some((0, addr(B_NEAR), ms(5))),
                _ => None,
            });
        };
        a.add_remote(addr(B_FAR), t0);
        step(&mut a, &mut b, t0, later);
        assert_eq!(remote(&a), Some(addr(B_FAR)));
        a.add_remote(addr(B_NEAR), t0 + later);
        step(&mut a, &mut b, t0 + later, Duration::from_secs(2));
        let now = t0 + later + Duration::from_secs(2);
        assert!(a.sure(now) && b.sure(now));
        (remote(&a), b.selected().map(|pair| pair.local_addr))
    }

    #[test]
    fn a_quicker_pair_takes_a_call_in_its_first_seconds_and_not_after() {
        let (far, near) = (Some(addr("198.51.100.20:50000")), Some(addr("192.0.2.20:50000")));
        // Known half a second into the call (an address a server had to tell the node of):
        // the call moves to it, at both ends.
        assert_eq!(told_of_a_nearer_address(Duration::from_millis(500)), (near, near));
        // Known ten seconds into the call: the call has a pair that carries it, and stays.
        assert_eq!(told_of_a_nearer_address(Duration::from_secs(10)), (far, far));
    }

    #[test]
    fn the_node_follows_a_client_that_a_translator_gives_another_address() {
        const A_PRIVATE: &str = "10.0.0.5:40000";
        const A_FIRST: &str = "203.0.113.9:1111";
        const A_THEN: &str = "203.0.113.9:2222";
        let ms = Duration::from_millis;
        let (mut a, mut b) = agents(&[A_PRIVATE], &[B]);
        let t0 = Instant::now();
        a.add_remote(addr(B), t0);
        let mut in_flight = Vec::new();
        let mut step = |a: &mut Agent, b: &mut Agent, from: Instant, span: Duration, seen_as: &str| {
            carry(a, b, &mut in_flight, from, span, true, |to_b, _, dst| match to_b {
                true => (dst == addr(B)).then_some((0, addr(seen_as), ms(15))),
                // What the node sends to an address the translator no longer has for the
                // client arrives nowhere.
                false => (dst == addr(seen_as)).then_some((0, addr(B), ms(15))),
            });
        };
        step(&mut a, &mut b, t0, Duration::from_secs(5), A_FIRST);
        let mut now = t0 + Duration::from_secs(5);
        assert!(a.sure(now) && b.sure(now));
        assert_eq!(remote(&b), Some(addr(A_FIRST)));

        // The translator starts over. The client is on the pair it was on, and what it hears
        // on it now is the answers to its checks; the node is told by those checks which pair
        // the call is on, and that is the one it now sees them come on. The client says so as
        // soon as its pair has answered for itself: the node has a path all along.
        let changed = now;
        while !(a.sure(now) && b.sure(now) && remote(&b) == Some(addr(A_THEN))) {
            assert!(now < changed + DOUBT_AFTER + ms(150), "the node did not follow the client");
            step(&mut a, &mut b, now, ms(10), A_THEN);
            now += ms(10);
            assert!(a.connected(now) && b.connected(now));
        }
        step(&mut a, &mut b, now, Duration::from_secs(2), A_THEN);
        now += Duration::from_secs(2);
        assert!(a.sure(now) && b.sure(now));
        assert_eq!((remote(&a), remote(&b)), (Some(addr(B)), Some(addr(A_THEN))));
    }

    #[test]
    fn a_round_trip_is_timed_from_the_transmission_that_was_answered() {
        let ms = Duration::from_millis;
        let (addr_a, addr_b) = (addr(A), addr(B));
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        a.add_remote(addr_b, t0);

        // The path takes 125 ms each way: the answer to a check comes after the check has
        // been sent again.
        let (mut first, mut again) = (Vec::new(), Vec::new());
        a.poll(t0, &mut first);
        a.poll(t0 + RTO_INITIAL, &mut again);
        assert_eq!((first.len(), again.len()), (1, 1));
        assert_ne!(first[0].2[8..20], again[0].2[8..20], "sent again, a check is a transaction of its own");

        let is_answer = |out: &Outgoing| out.2[..2] == BINDING_SUCCESS.to_be_bytes();
        let mut from_b = Vec::new();
        assert!(b.handle(0, addr_a, &first[0].2, t0 + ms(125), &mut from_b));
        let answer = from_b.iter().find(|out| is_answer(out)).unwrap();
        assert!(a.handle(0, addr_b, &answer.2, t0 + ms(250), &mut Vec::new()));
        // 250 ms, which is what the datagram and its answer took: not the 50 ms since the
        // check was last sent.
        assert_eq!(a.pairs[0].rtts.typical(), Some(ms(250)));
        // The check is answered. What comes back for its other transmission says nothing new.
        from_b.clear();
        assert!(b.handle(0, addr_a, &again[0].2, t0 + ms(325), &mut from_b));
        let late = from_b.iter().find(|out| is_answer(out)).unwrap();
        assert!(a.handle(0, addr_b, &late.2, t0 + ms(450), &mut Vec::new()));
        assert_eq!((a.pairs[0].rtts.len, a.pairs[0].rtts.typical()), (1, Some(ms(250))));
    }

    #[test]
    fn the_figure_of_a_pair_is_the_middle_of_its_last_round_trips() {
        let ms = Duration::from_millis;
        let mut rtts = RoundTrips::default();
        assert_eq!(rtts.typical(), None);
        // One answer in five that took long does not make the path a slow one ...
        for (rtt, figure) in [(30, 30), (400, 30), (34, 34), (31, 31), (36, 34)] {
            rtts.note(ms(rtt));
            assert_eq!(rtts.typical(), Some(ms(figure)), "after {rtt} ms");
        }
        // ... nor do two. Three in five do, and what was measured before them is forgotten.
        for (rtt, figure) in [(300, 36), (350, 36), (320, 300), (310, 310), (330, 320)] {
            rtts.note(ms(rtt));
            assert_eq!(rtts.typical(), Some(ms(figure)), "after {rtt} ms");
        }
    }

    #[test]
    fn a_peer_that_is_heard_keeps_the_path_while_its_own_checks_go_unanswered() {
        let (addr_a, addr_b) = (addr(A), addr(B));
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        a.add_remote(addr_b, t0);
        run(&mut a, &mut b, t0, Duration::from_secs(2), |_, _| false);
        let mut now = t0 + Duration::from_secs(2);
        assert!(a.connected(now) && b.connected(now));

        // What B sends stops arriving (the way down to a phone, held up for seconds), what A
        // sends still does. A hears nothing and counts the path out. B goes on hearing A's
        // checks, often enough at every moment to know that A is there.
        for _ in 0..80 {
            run_over(&mut a, &mut b, now, Duration::from_millis(100), |to_b, _, _| {
                to_b.then_some((0, addr_a, Duration::from_millis(15)))
            });
            now += Duration::from_millis(100);
            assert!(b.connected(now), "{:?} after B's packets stopped arriving", now - t0 - Duration::from_secs(2));
        }
        assert!(!a.connected(now));

        // The way back opens again: the next check is answered, within half a second.
        run(&mut a, &mut b, now, RTO_MAX_SELECTED + Duration::from_millis(50), |_, _| false);
        now += RTO_MAX_SELECTED + Duration::from_millis(50);
        assert!(a.connected(now) && b.connected(now));
        assert_eq!(a.rtt(), Some(Duration::from_millis(30)));
    }

    #[test]
    fn a_role_conflict_is_settled_and_forgeries_are_ignored() {
        let (mut a, mut b) = pair();
        b.controlling = true; // both believe they are in charge
        let t0 = Instant::now();
        a.add_remote(addr(B), t0);
        b.add_remote(addr(A), t0);
        run(&mut a, &mut b, t0, Duration::from_secs(2), |_, _| false);
        assert_ne!(a.controlling, b.controlling);
        assert_eq!(remote(&a), Some(addr(B)));
        assert_eq!(remote(&b), Some(addr(A)));

        // A check signed with the wrong password gets no answer and teaches nothing.
        let (mut victim, _) = pair();
        let forged = Builder::new(BINDING_REQUEST, [1; 12])
            .attr(ATTR_USERNAME, b"clientfrag:nodefrag")
            .attr(ATTR_USE_CANDIDATE, &[])
            .finish(Some(b"not the password"), true);
        let mut out = Vec::new();
        assert!(victim.handle(0, addr("203.0.113.5:9"), &forged, t0, &mut out));
        assert!(out.is_empty() && victim.pairs.is_empty());
        // Media is not STUN.
        assert!(!victim.handle(0, addr("203.0.113.5:9"), &[0x80, 96, 0, 1], t0, &mut out));
    }

    #[test]
    fn candidate_lines_are_the_standard_ones() {
        let host = format_candidate(addr("192.168.0.1:33179"), None, 0);
        assert!(host.ends_with(" 1 udp 2122317823 192.168.0.1 33179 typ host"), "{host}");
        let srflx = format_candidate(addr("203.0.113.7:4500"), Some(addr("192.168.0.1:33179")), 0);
        assert!(
            srflx.ends_with(" 1 udp 1686110207 203.0.113.7 4500 typ srflx raddr 192.168.0.1 rport 33179"),
            "{srflx}"
        );
        assert_eq!(parse_candidate(&host), Some((addr("192.168.0.1:33179"), 2122317823)));
        assert_eq!(parse_candidate(&format!("candidate:{srflx}")), Some((addr("203.0.113.7:4500"), 1686110207)));

        // An IPv6 address is written as it is, and comes before every IPv4 one; a second
        // address of a family comes after the first.
        let host6 = format_candidate(addr("[2001:db8::7]:4500"), None, 0);
        assert!(host6.ends_with(" 1 udp 2130706431 2001:db8::7 4500 typ host"), "{host6}");
        assert_eq!(parse_candidate(&host6), Some((addr("[2001:db8::7]:4500"), 2130706431)));
        let second = format_candidate(addr("10.0.0.1:33179"), None, 1);
        assert!(second.ends_with(" 1 udp 2122317567 10.0.0.1 33179 typ host"), "{second}");
        assert_ne!(host.split(' ').next(), second.split(' ').next(), "another base, another foundation");
        let locals = [addr("[2001:db8::7]:1"), addr("192.168.0.1:1"), addr("10.0.0.1:1")];
        assert_eq!([0, 1, 2].map(|index| local_place(&locals, index)), [0, 0, 1]);
        for bad in [
            "1 1 tcp 2130706431 192.168.0.1 9 typ host tcptype active",
            "1 2 udp 2130706431 192.168.0.1 9 typ host",
            "1 1 udp 2130706431 fe80::1 9 typ host",
            "1 1 udp 2130706431 printer.local 9 typ host",
            "garbage",
        ] {
            assert_eq!(parse_candidate(bad), None, "{bad}");
        }
    }
}
