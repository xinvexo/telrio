//! Binary framing and compile-time role-separated signaling schema for `Telrio`.
//!
//! Every frame travels sealed on a protected link (`link`), as one binary message on the
//! WebSocket (`ws`) a node or a client holds to the hub. Frame format:
//! - Byte 0: Channel tag
//!   - `0x01`: Control JSON (`UTF-8` encoded role-specific message)
//!   - `0x02`: A packet of a call's voice, which the hub passes on as it is:
//!     `[0x02][marker: 1 bit, payload type: 7 bits][seq: u16 BE][timestamp: u32 BE]`
//!     `[dev_len: u8][device_id...][call_len: u8][call_id...][payload...]`
//!   - `0x03`: Ping `[0x03][mono_ms: u64 BE]`
//!   - `0x04`: Pong `[0x04][mono_ms: u64 BE]`

#![deny(unsafe_code)]

pub mod ecdh;
pub mod endpoint;
pub mod esim;
pub mod gcm;
pub mod lanes;
pub mod link;
pub mod net;
pub mod otp;
pub mod p2p;
pub mod push;
pub mod random;
pub mod release;
pub mod voice;
pub mod ws;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use endpoint::{HubEndpoint, StunServer};
pub use esim::{
    sanitize_confirmation_code, sanitize_esim_nickname, ActivationCode, EsimInstallProgress,
    EsimInstallStage, EsimOp, EsimPreview, MAX_CONFIRMATION_CODE_BYTES, MAX_ESIM_NICKNAME_BYTES,
};
pub use release::{
    NewestRelease, Package, Release, ReleaseManifest, ReleaseSource, SemVer, Sha256Digest, Staged,
    UpdateFailure, UpdateStage, UpdateStatus, Upgrades,
};
pub use voice::{LineVoice, VoiceFormat, VoicePacket};

pub const MAX_CONTROL_FRAME_BYTES: usize = 131_072;
pub const MAX_AUDIO_FRAME_BYTES: usize = 1_024;
pub const MAX_WIRE_FRAME_BYTES: usize = 132_096;
pub const DEFAULT_HUB_PORT: u16 = 9472;
/// Each side of a link pings the other this often, and has its pings answered at once ...
pub const LINK_PING_EVERY: std::time::Duration = std::time::Duration::from_secs(25);
/// ... so a link on which nothing at all has arrived for this long is dead, whatever the
/// socket under it says (a path that changed leaves it open and mute for minutes).
pub const LINK_SILENCE_LIMIT: std::time::Duration = std::time::Duration::from_secs(45);
/// A link that carries a call's voice and has had something arrive within this long is taken
/// to be up without asking: voice goes out fifty times a second, and a peer that is heard
/// from as often needs no probe with each packet.
pub const LINK_FRESH_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);
/// A peer that is asked whether it is there (with whatever is sent that asks something of it)
/// and is not heard from within this long is gone, whatever the socket says: `4s` instead of
/// the `45s` of the silence limit.
pub const LINK_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
/// Records (uploads from a node, history for a client) travel in frames of about this size:
/// small enough (~96 ms at 1 Mbps) that interleaved voice packets never stall behind bulk sync.
pub const RECORD_FRAME_BYTES: usize = 12 * 1024;
/// Upper bound on a single SMS body accepted for storage and relay.
pub const MAX_SMS_TEXT_BYTES: usize = 16 * 1024;
pub const MAX_IN_FLIGHT: usize = 64;
pub const NODE_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(125);
/// Maximum character length of a user-assigned gateway display name (`""` restores default).
pub const MAX_DEVICE_NAME_CHARS: usize = 64;

/// Validate and normalize a client-editable gateway display name once at the boundary.
/// Empty (`""`) after trimming clears any custom override and restores the hardware/node default.
pub fn normalize_device_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_control) {
        return Err("invalid_device_name");
    }
    if trimmed.chars().count() > MAX_DEVICE_NAME_CHARS {
        return Err("device_name_too_long");
    }
    Ok(trimmed.to_string())
}

/// Current Unix epoch timestamp in whole seconds (`0` if the host wall clock precedes 1970).
#[inline]
pub fn now_unix_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Trailing 3 ASCII digits of a phone number for compact SIM pill disambiguation (falls back to
/// trimmed text when fewer than 3 digits exist).
pub fn tail_digits(num: &str) -> String {
    let digits: Vec<char> = num.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 3 {
        digits[digits.len() - 3..].iter().collect()
    } else {
        num.trim().to_string()
    }
}

/// Extract a card's genuine human profile/card name (e.g. `"VOXI"`, `"UK Line"`, `"中国电信"`),
/// returning `""` when `raw` is empty, repeats `number`, or is a legacy slot/ICCID placeholder
/// (`"SIM"`, `"SIM <n>"`, `"eSIM <hex>"`, `"…<hex>"`). Also strips a trailing `" · <tail>"`
/// matching `number` so [`format_card_compact`] is strictly idempotent (`f(f(x)) == f(x)`).
pub fn clean_card_name<'a>(raw: &'a str, number: &str) -> &'a str {
    let num = number.trim();
    let mut s = raw.trim();
    if !num.is_empty() {
        let tail = tail_digits(num);
        if !tail.is_empty() {
            if let Some(prefix) = s.strip_suffix(tail.as_str()) {
                if let Some(base) = prefix.strip_suffix(" · ") {
                    s = base.trim();
                }
            }
        }
    }
    if s.is_empty() || (!num.is_empty() && s == num) {
        return "";
    }
    if s.eq_ignore_ascii_case("SIM")
        || s.strip_prefix("SIM ")
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        || s.strip_prefix("eSIM ")
            .map(|r| r.strip_prefix('…').unwrap_or(r))
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_hexdigit()))
        || s.strip_prefix('…')
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return "";
    }
    s
}

fn iccid_tail_tag(iccid: &str) -> String {
    let s = iccid.trim();
    if s.len() >= 4 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("…{}", &s[s.len() - 4..])
    } else {
        String::new()
    }
}

/// Canonical short human-facing card badge:
/// - Named card with number: `"VOXI · 082"`
/// - Unnamed card with number: `"+8613800138001"`
/// - Named card without number: `"A1 1"`
/// - Unnamed card without number: `"…0101"`
pub fn format_card_compact(raw_name: &str, number: &str, iccid: &str) -> String {
    let name = clean_card_name(raw_name, number);
    let num = number.trim();
    match (!name.is_empty(), !num.is_empty()) {
        (true, true) => format!("{name} · {}", tail_digits(num)),
        (false, true) => num.to_string(),
        (true, false) => name.to_string(),
        (false, false) => iccid_tail_tag(iccid),
    }
}

/// Canonical full human-facing card title for outgoing line pickers:
/// - Named card with number: `"VOXI · +447700900082"`
/// - Unnamed card with number: `"+8613800138001"`
/// - Named card without number: `"A1 1"`
/// - Unnamed card without number: `"…0101"`
pub fn format_card_full(raw_name: &str, number: &str, iccid: &str) -> String {
    let name = clean_card_name(raw_name, number);
    let num = number.trim();
    match (!name.is_empty(), !num.is_empty()) {
        (true, true) => format!("{name} · {num}"),
        (false, true) => num.to_string(),
        (true, false) => name.to_string(),
        (false, false) => iccid_tail_tag(iccid),
    }
}

/// Normalize a record's `(number, label)` facts against optional gateway card metadata (`label`
/// holds strictly the clean card/profile name or `""`, never `"SIM <n>"` or a copy of `number`).
pub fn sanitize_record_card(
    dev: Option<&DeviceStatus>,
    iccid: &str,
    number: &mut String,
    label: &mut String,
) {
    let trimmed_num = number.trim();
    let (dev_name, dev_num) = dev.map_or(("", ""), |d| d.card_meta(iccid));
    let resolved_num = if !trimmed_num.is_empty() {
        trimmed_num.to_string()
    } else {
        dev_num.to_string()
    };
    let cleaned_lbl = clean_card_name(label, &resolved_num);
    let resolved_lbl = if !cleaned_lbl.is_empty() {
        cleaned_lbl.to_string()
    } else {
        dev_name.to_string()
    };
    *number = resolved_num;
    *label = resolved_lbl;
}

/// Locate the gateway in `devices` holding metadata for `iccid` (preferring an online gateway
/// that currently owns or registers `iccid`, then any gateway owning `iccid`, then `device_id`).
pub fn find_card_device<'a>(
    devices: &'a [DeviceStatus],
    device_id: &str,
    iccid: &str,
) -> Option<&'a DeviceStatus> {
    if !iccid.is_empty() {
        let holds = |d: &&DeviceStatus| {
            d.card_slot.owns_iccid(iccid) || d.lines.iter().any(|l| l.iccid == iccid)
        };
        if let Some(online) = devices.iter().filter(|d| d.online).find(holds) {
            return Some(online);
        }
        if let Some(any) = devices.iter().find(holds) {
            return Some(any);
        }
    }
    (!device_id.is_empty())
        .then(|| devices.iter().find(|d| d.device_id == device_id))
        .flatten()
}

/// Format a record's short human-facing card tag (`"VOXI · 082"`, `"+8613800138001"`, `"…0101"`),
/// backfilling card name or number from `dev` when `iccid` matches a known line or eUICC profile.
pub fn format_record_card(
    dev: Option<&DeviceStatus>,
    iccid: &str,
    number: &str,
    label: &str,
) -> String {
    let (dev_name, dev_num) = dev.map_or(("", ""), |d| d.card_meta(iccid));
    let num = if !number.trim().is_empty() {
        number.trim()
    } else {
        dev_num
    };
    let cleaned = clean_card_name(label, num);
    let name = if !cleaned.is_empty() {
        cleaned
    } else {
        dev_name
    };
    format_card_compact(name, num, iccid)
}

/// Validate and normalize an SMS/telephony recipient at the entry boundary:
/// strips whitespace, common visual separators (`-`, `(`, `)`, `.`), and invisible Unicode
/// directional formatting marks injected by OS address books (`U+200E`, `U+200F`,
/// `U+202A..=U+202E`, `U+2066..=U+2069`, `U+FEFF`), requiring optional leading `+` followed by
/// `1..=20` ASCII digits.
pub fn sanitize_phone_recipient(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !(c.is_whitespace()
                || matches!(
                    c,
                    '-' | '('
                        | ')'
                        | '.'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                ))
        })
        .collect();
    let rest = cleaned.strip_prefix('+').unwrap_or(&cleaned);
    if rest.is_empty() || rest.len() > 20 || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(cleaned)
}

/// Normalize pasted or typed dialer characters into canonical keypad form (optional leading `+`,
/// followed by ASCII digits, `*`, or `#`).
pub fn sanitize_dial_input(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '+' && out.is_empty() {
            out.push('+');
        } else if ch.is_ascii_digit() || matches!(ch, '*' | '#') {
            out.push(ch);
        }
    }
    out
}

/// Outbound QoS scheduling class for control frames multiplexed alongside real-time voice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlLane {
    /// Call signaling, authentication, state transitions, command ACKs, and keepalives.
    Urgent,
    /// Multi-record history synchronization, tombstones, and read-watermark convergence.
    Bulk,
}

/// Apply uniform ±25% jitter (`75%..=125%`) to a reconnect backoff duration using `sample`
/// so multiple peers never synchronize into reconnect storms.
#[inline]
pub fn jitter_backoff(base: std::time::Duration, sample: u32) -> std::time::Duration {
    let permille = 750 + u64::from(sample % 501);
    let ms = (base.as_millis() as u64).saturating_mul(permille) / 1_000;
    std::time::Duration::from_millis(ms.max(1))
}

#[inline]
pub fn random_jitter_backoff(base: std::time::Duration) -> std::time::Duration {
    jitter_backoff(base, random::random())
}

#[inline]
pub fn random_nonzero_u64() -> u64 {
    loop {
        let v: u64 = random::random();
        if v != 0 {
            return v;
        }
    }
}

/// Generate a fresh 128-bit lowercase hex identifier for a store epoch or unique operation token.
pub fn generate_epoch_hex() -> String {
    let mut bytes = [0u8; 16];
    loop {
        random::fill(&mut bytes);
        if bytes.iter().any(|&b| b != 0) {
            break;
        }
    }
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Process-wide strictly positive monotonic millisecond clock (`>= 1`, reserving `0` as "unset").
#[inline]
pub fn mono_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    1 + START.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

/// Externalized link keepalive and demand-driven half-open detection thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkTiming {
    pub ping_every: std::time::Duration,
    pub silence_limit: std::time::Duration,
    pub probe_fresh_window: std::time::Duration,
    pub probe_timeout: std::time::Duration,
}

impl Default for LinkTiming {
    fn default() -> Self {
        Self {
            ping_every: LINK_PING_EVERY,
            silence_limit: LINK_SILENCE_LIMIT,
            probe_fresh_window: LINK_FRESH_WINDOW,
            probe_timeout: LINK_PROBE_TIMEOUT,
        }
    }
}

/// Single-source-of-truth link liveness tracker shared by Hub, Node, and Client.
///
/// Steady-state idle links sleep once until `last_rx + silence_limit` with zero polling timers.
/// A frame that asks something of the peer goes with a 9-byte `Ping` and a `probe_timeout`
/// deadline, so a socket that leads nowhere any more fails in `4s` instead of `45s`; a call's
/// voice does the same on a link that has been quiet for `probe_fresh_window`.
pub struct LivenessTracker {
    timing: LinkTiming,
    last_rx_ms: std::sync::atomic::AtomicU64,
    probe_due_ms: std::sync::atomic::AtomicU64,
    armed_notify: tokio::sync::Notify,
}

impl LivenessTracker {
    pub fn new(timing: LinkTiming) -> Self {
        Self {
            timing,
            last_rx_ms: std::sync::atomic::AtomicU64::new(mono_ms()),
            probe_due_ms: std::sync::atomic::AtomicU64::new(0),
            armed_notify: tokio::sync::Notify::new(),
        }
    }

    #[inline]
    pub fn timing(&self) -> LinkTiming {
        self.timing
    }

    /// Record inbound wire activity and disarm any active demand probe.
    #[inline]
    pub fn note_rx(&self) {
        self.last_rx_ms
            .store(mono_ms(), std::sync::atomic::Ordering::Release);
        self.probe_due_ms
            .store(0, std::sync::atomic::Ordering::Release);
    }

    /// Something goes out that asks the peer to be there: a frame whose
    /// `demands_peer_liveness()` is `true`, or nothing but the question itself (a device that
    /// was asleep, or may be on another network, asks its link). The peer is to be heard
    /// from within `probe_timeout`. Returns the ping to send, which a peer that is there
    /// answers at once; `None` while one is on its way already.
    ///
    /// However lately the peer was heard from: a link that died a moment ago was heard from
    /// a moment ago, and what is asked on it then (a call hung up as the network went away)
    /// may be the last thing ever sent on it.
    pub fn note_demand_tx(&self) -> Option<[u8; 9]> {
        self.arm_at(mono_ms())
    }

    /// A packet of a call's voice goes out. On a link where something has arrived within
    /// `probe_fresh_window` that asks nothing: the next packet follows in 20 ms, and asks
    /// again. On one that has been quiet for that long the peer is asked as for a demand.
    pub fn note_voice_tx(&self) -> Option<[u8; 9]> {
        let now = mono_ms();
        let last = self.last_rx_ms.load(std::sync::atomic::Ordering::Acquire);
        let fresh_ms = (self.timing.probe_fresh_window.as_millis() as u64).max(1);
        if now.saturating_sub(last) < fresh_ms {
            return None;
        }
        self.arm_at(now)
    }

    fn arm_at(&self, now: u64) -> Option<[u8; 9]> {
        let timeout_ms = (self.timing.probe_timeout.as_millis() as u64).max(1);
        let due = now.saturating_add(timeout_ms);
        loop {
            let cur = self.probe_due_ms.load(std::sync::atomic::Ordering::Acquire);
            if cur != 0 && cur <= due {
                return None;
            }
            if self
                .probe_due_ms
                .compare_exchange(
                    cur,
                    due,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                )
                .is_ok()
            {
                self.armed_notify.notify_one();
                return Some(RawWireFrame::encode_ping(now));
            }
        }
    }

    fn deadline_ms(&self) -> u64 {
        let silence_ms = (self.timing.silence_limit.as_millis() as u64).max(1);
        let idle_due = self
            .last_rx_ms
            .load(std::sync::atomic::Ordering::Acquire)
            .saturating_add(silence_ms);
        let probe_due = self.probe_due_ms.load(std::sync::atomic::Ordering::Acquire);
        if probe_due > 0 {
            idle_due.min(probe_due)
        } else {
            idle_due
        }
    }

    /// Resolves once either the idle silence limit or an armed demand-probe deadline expires
    /// without intervening `note_rx()`. Cancel-safe and never touches the underlying I/O reader.
    pub async fn expired(&self) {
        loop {
            let notified = self.armed_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let now = mono_ms();
            let due = self.deadline_ms();
            if now >= due {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_millis(due - now)) => {
                    if mono_ms() >= self.deadline_ms() {
                        return;
                    }
                }
                _ = &mut notified => {}
            }
        }
    }
}

pub const TAG_CONTROL: u8 = 0x01;
pub const TAG_AUDIO: u8 = 0x02;
pub const TAG_PING: u8 = 0x03;
pub const TAG_PONG: u8 = 0x04;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("empty wire frame")]
    EmptyFrame,
    #[error("wire frame size {0} exceeds hard limit {MAX_WIRE_FRAME_BYTES}")]
    FrameTooLarge(usize),
    #[error("unknown frame channel tag 0x{0:02x}")]
    UnknownTag(u8),
    #[error("malformed audio packet header")]
    MalformedAudio,
    #[error("invalid audio sample rate tag {0}")]
    InvalidRateTag(u8),
    #[error("unknown voice format {0}")]
    UnknownVoiceFormat(u8),
    #[error("invalid ping/pong payload length {0}")]
    InvalidPingLen(usize),
    #[error("control JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SampleRate {
    #[serde(rename = "8000")]
    Hz8000,
    #[serde(rename = "16000")]
    Hz16000,
}

impl SampleRate {
    #[inline]
    pub const fn hz(self) -> u32 {
        match self {
            Self::Hz8000 => 8000,
            Self::Hz16000 => 16000,
        }
    }

    #[inline]
    pub const fn samples_per_20ms(self) -> usize {
        match self {
            Self::Hz8000 => 160,
            Self::Hz16000 => 320,
        }
    }

    #[inline]
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::Hz8000 => 1,
            Self::Hz16000 => 2,
        }
    }

    #[inline]
    pub const fn from_tag(tag: u8) -> Result<Self, ProtoError> {
        match tag {
            1 => Ok(Self::Hz8000),
            2 => Ok(Self::Hz16000),
            other => Err(ProtoError::InvalidRateTag(other)),
        }
    }
}

/// A packet of a call's voice on the link to the hub, which passes it on as it is: whose
/// call it is of, and the packet (`voice::VoicePacket`), borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioHeaderRef<'a> {
    pub device_id: &'a str,
    pub call_id: &'a str,
    pub format: VoiceFormat,
    pub marker: bool,
    pub seq: u16,
    pub timestamp: u32,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioPacket {
    pub device_id: String,
    pub call_id: String,
    pub voice: VoicePacket,
}

impl<'a> AudioHeaderRef<'a> {
    pub fn new(device_id: &'a str, call_id: &'a str, voice: &'a VoicePacket) -> Self {
        Self {
            device_id,
            call_id,
            format: voice.format,
            marker: voice.marker,
            seq: voice.seq,
            timestamp: voice.timestamp,
            payload: &voice.payload,
        }
    }

    /// The frame as it goes on the wire, into `out`: after the tag, the marker and the
    /// format's payload type in one octet (as in an RTP header), the sequence number, the
    /// timestamp, the two names with their lengths, and the payload.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        let dev_b = self.device_id.as_bytes();
        let call_b = self.call_id.as_bytes();
        if !(1..=64).contains(&dev_b.len()) || !(1..=64).contains(&call_b.len()) || self.payload.is_empty() {
            return Err(ProtoError::MalformedAudio);
        }
        let total = 1 + 1 + 2 + 4 + 1 + dev_b.len() + 1 + call_b.len() + self.payload.len();
        if total > MAX_AUDIO_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge(total));
        }
        out.clear();
        out.reserve(total);
        out.push(TAG_AUDIO);
        out.push(u8::from(self.marker) << 7 | self.format.payload_type());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.push(dev_b.len() as u8);
        out.extend_from_slice(dev_b);
        out.push(call_b.len() as u8);
        out.extend_from_slice(call_b);
        out.extend_from_slice(self.payload);
        Ok(())
    }

    pub fn voice(&self) -> VoicePacket {
        VoicePacket {
            format: self.format,
            marker: self.marker,
            seq: self.seq,
            timestamp: self.timestamp,
            payload: self.payload.to_vec(),
        }
    }
}

impl AudioPacket {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        AudioHeaderRef::new(&self.device_id, &self.call_id, &self.voice).encode(out)
    }

    /// Zero-copy header inspection on `body_after_tag` (`&raw[1..]`) for lock-free Hub audio relay.
    pub fn peek_header(body_after_tag: &[u8]) -> Result<AudioHeaderRef<'_>, ProtoError> {
        if body_after_tag.len() < 9 {
            return Err(ProtoError::MalformedAudio);
        }
        let kind = body_after_tag[0];
        let format = VoiceFormat::from_payload_type(kind & 0x7F).ok_or(ProtoError::UnknownVoiceFormat(kind & 0x7F))?;
        let seq = u16::from_be_bytes([body_after_tag[1], body_after_tag[2]]);
        let timestamp = u32::from_be_bytes([
            body_after_tag[3],
            body_after_tag[4],
            body_after_tag[5],
            body_after_tag[6],
        ]);
        let dev_len = body_after_tag[7] as usize;
        let pos_call_len = 8 + dev_len;
        if !(1..=64).contains(&dev_len) || body_after_tag.len() <= pos_call_len {
            return Err(ProtoError::MalformedAudio);
        }
        let device_id = std::str::from_utf8(&body_after_tag[8..pos_call_len])
            .map_err(|_| ProtoError::MalformedAudio)?;
        let call_len = body_after_tag[pos_call_len] as usize;
        let pos_payload = pos_call_len + 1 + call_len;
        if !(1..=64).contains(&call_len) || body_after_tag.len() <= pos_payload {
            return Err(ProtoError::MalformedAudio);
        }
        let call_id = std::str::from_utf8(&body_after_tag[pos_call_len + 1..pos_payload])
            .map_err(|_| ProtoError::MalformedAudio)?;
        Ok(AudioHeaderRef {
            device_id,
            call_id,
            format,
            marker: kind & 0x80 != 0,
            seq,
            timestamp,
            payload: &body_after_tag[pos_payload..],
        })
    }

    pub fn decode(body_after_tag: &[u8]) -> Result<Self, ProtoError> {
        let h = Self::peek_header(body_after_tag)?;
        Ok(Self {
            device_id: h.device_id.to_string(),
            call_id: h.call_id.to_string(),
            voice: h.voice(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawWireFrame {
    Control(Vec<u8>),
    Audio(AudioPacket),
    Ping(u64),
    Pong(u64),
}

impl RawWireFrame {
    pub fn encode_control<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtoError> {
        let json = serde_json::to_vec(msg)?;
        if json.len() + 1 > MAX_CONTROL_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge(json.len() + 1));
        }
        let mut out = Vec::with_capacity(1 + json.len());
        out.push(TAG_CONTROL);
        out.extend_from_slice(&json);
        Ok(out)
    }

    pub fn encode_ping(mono_ms: u64) -> [u8; 9] {
        let mut b = [0u8; 9];
        b[0] = TAG_PING;
        b[1..9].copy_from_slice(&mono_ms.to_be_bytes());
        b
    }

    pub fn encode_pong(mono_ms: u64) -> [u8; 9] {
        let mut b = [0u8; 9];
        b[0] = TAG_PONG;
        b[1..9].copy_from_slice(&mono_ms.to_be_bytes());
        b
    }

    pub fn decode(raw: &[u8]) -> Result<Self, ProtoError> {
        if raw.is_empty() {
            return Err(ProtoError::EmptyFrame);
        }
        if raw.len() > MAX_WIRE_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge(raw.len()));
        }
        let tag = raw[0];
        let body = &raw[1..];
        match tag {
            TAG_CONTROL => {
                if body.len() > MAX_CONTROL_FRAME_BYTES {
                    return Err(ProtoError::FrameTooLarge(body.len()));
                }
                Ok(Self::Control(body.to_vec()))
            }
            TAG_AUDIO => Ok(Self::Audio(AudioPacket::decode(body)?)),
            TAG_PING => {
                if body.len() != 8 {
                    return Err(ProtoError::InvalidPingLen(body.len()));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(body);
                Ok(Self::Ping(u64::from_be_bytes(arr)))
            }
            TAG_PONG => {
                if body.len() != 8 {
                    return Err(ProtoError::InvalidPingLen(body.len()));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(body);
                Ok(Self::Pong(u64::from_be_bytes(arr)))
            }
            other => Err(ProtoError::UnknownTag(other)),
        }
    }
}

/* ------------------------------------------------------------------ Domain Models */

/// How far a line has come in bringing itself up. Waiting is a stage like the others: a line
/// that waits for the card has not failed, and its `last_error` stays empty while it does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineStage {
    /// Waiting for its turn on the card: one line at a time brings itself up.
    #[default]
    Queued,
    /// The card will not change profiles just now (an eUICC that has only just started one,
    /// or a call that is up); the line asks again.
    CardBusy,
    /// Reading the subscriber off the card.
    Sim,
    /// The card is changing to the line's profile.
    Switching,
    /// VoLTE: the modem is registering on LTE with the line's profile.
    Attach,
    /// VoLTE: the IMS bearer is being set up.
    Bearer,
    /// VoWiFi: reaching the ePDG (`IKE_SA_INIT`).
    Ike,
    /// VoWiFi: authenticating to the ePDG and setting the tunnel up (`IKE_AUTH`, EAP-AKA).
    IkeAuth,
    /// Registering with the IMS network (SIP `REGISTER`, IMS AKA).
    Register,
    /// Registered: `SimLineStatus::registered` is true at this stage and at no other.
    Registered,
    /// Leaving the access it was on, to start over or to go to the other one: de-registering
    /// and taking its link down. It serves nothing any more.
    Leaving,
    /// The last attempt failed, for the reason in `last_error`; the next one follows.
    Retry,
}

/// One of the two ways a line reaches its IMS network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineAccess {
    /// Through a tunnel to the operator's ePDG, over whatever network the node has.
    Vowifi,
    /// Over the modem's own IMS bearer on LTE.
    Volte,
}

impl LineAccess {
    /// The access as it is written everywhere, in every language.
    pub fn name(self) -> &'static str {
        match self {
            Self::Vowifi => "VoWiFi",
            Self::Volte => "VoLTE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimLineStatus {
    pub slot_index: u8,
    pub iccid: String,
    pub imsi: String,
    pub number: String,
    pub label: String,
    pub carrier: String,
    pub registered: bool,
    /// The access chosen for the line: the one it goes for first, and returns to from the
    /// other. A line that is on the other one (`access`) is either on its way to this one, or
    /// kept from it for the reason in `mode_unavailable`.
    pub mode: LineAccess,
    /// The access the line is on, or is going for.
    pub access: LineAccess,
    pub stage: LineStage,
    /// Why the access chosen for the line is not to be had just now, as the line's last look
    /// at it found; the line looks again by itself. Empty when the line is on that access, or
    /// has yet to look.
    pub mode_unavailable: String,
    /// Why the last attempt failed; empty at every stage but `Retry`.
    pub last_error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsimProfileInfo {
    pub iccid: String,
    /// Display name: `nickname` when set, else `default_name`.
    pub name: String,
    /// User-assigned on-card nickname (`tag 0x90`, empty when unset).
    pub nickname: String,
    /// Carrier `profileName` (`tag 0x92`) or `serviceProviderName` (`tag 0x91`).
    pub default_name: String,
    pub provider: String,
    pub number: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryTelemetry {
    pub percent: u8,
    pub charging: bool,
    pub temp_c: i16,
    pub voltage_mv: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallPhase {
    Dialing,
    Ringing,
    Active,
    Ended,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveCallInfo {
    pub call_id: String,
    pub slot_index: u8,
    pub line_iccid: String,
    pub line_number: String,
    pub line_label: String,
    pub peer_number: String,
    pub direction: CallDirection,
    pub phase: CallPhase,
    /// How the call's voice is coded on its line, once the line and its network have agreed
    /// on that: what whoever takes the call speaks and hears it in.
    pub voice: Option<LineVoice>,
    pub started_unix_sec: u64,
    pub claimed_by_client_id: Option<String>,
    pub claimed_by_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineAccessMode {
    Off,
    Vowifi,
    Volte,
}

impl LineAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Vowifi => "vowifi",
            Self::Volte => "volte",
        }
    }
}

impl From<LineAccess> for LineAccessMode {
    fn from(access: LineAccess) -> Self {
        match access {
            LineAccess::Vowifi => Self::Vowifi,
            LineAccess::Volte => Self::Volte,
        }
    }
}

/// Why a card that is in the slot cannot be used. A client says it in its own language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardFault {
    /// The card does not answer its reset (no ATR): a damaged chip, a poor contact, or a card
    /// that was put in the wrong way round.
    NoAtr,
    /// Reaching the card failed otherwise; what the reader or the modem said of it.
    Access(String),
}

impl std::fmt::Display for CardFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAtr => f.write_str("the SIM card does not answer its reset (no ATR)"),
            Self::Access(said) => f.write_str(said),
        }
    }
}

/// Exhaustive, single-source-of-truth lifecycle state of a gateway's physical SIM / eUICC slot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CardSlot {
    /// Waiting for modem or smart-card reader hardware port.
    #[default]
    NoHardware,
    /// Hardware port is open; physical SIM tray is empty.
    Empty,
    /// Card is physically inserted and cannot be used.
    Fault {
        fault: CardFault,
    },
    /// Card detected in slot; reading EF_ICCID and probing SGP.22 ISD-R.
    Probing,
    /// Standard physical SIM/USIM card ready (confirmed non-eUICC).
    Physical {
        iccid: String,
    },
    /// GSMA SGP.22 eUICC chip ready (`profiles` may hold 0, 1, or N installed eSIM profiles).
    Euicc {
        eid: String,
        active_iccid: String,
        profiles: Vec<EsimProfileInfo>,
    },
}

impl CardSlot {
    pub fn eid(&self) -> Option<&str> {
        match self {
            Self::Euicc { eid, .. } if !eid.is_empty() => Some(eid),
            _ => None,
        }
    }

    /// ICCID currently active on the physical interface (`""` when no readable card/profile is active).
    pub fn active_iccid(&self) -> &str {
        match self {
            Self::Physical { iccid } => iccid.as_str(),
            Self::Euicc { active_iccid, .. } => active_iccid.as_str(),
            Self::NoHardware | Self::Empty | Self::Fault { .. } | Self::Probing => "",
        }
    }

    pub fn profiles(&self) -> &[EsimProfileInfo] {
        match self {
            Self::Euicc { profiles, .. } => profiles.as_slice(),
            _ => &[],
        }
    }

    pub fn has_usable_card(&self) -> bool {
        matches!(self, Self::Physical { .. } | Self::Euicc { .. })
    }

    /// True when the inserted card currently has an active USIM/ISIM profile (a physical SIM,
    /// or an eUICC with an enabled profile).
    pub fn has_enabled_sim(&self) -> bool {
        match self {
            Self::Physical { .. } => true,
            Self::Euicc {
                active_iccid,
                profiles,
                ..
            } => !active_iccid.is_empty() || profiles.iter().any(|p| p.enabled),
            Self::NoHardware | Self::Empty | Self::Fault { .. } | Self::Probing => false,
        }
    }

    /// Whether `id` belongs to the card currently in the slot (its physical ICCID, or one of
    /// the eUICC's installed profiles).
    pub fn owns_iccid(&self, id: &str) -> bool {
        if id.is_empty() {
            return false;
        }
        match self {
            Self::Physical { iccid } => iccid == id,
            Self::Euicc {
                active_iccid,
                profiles,
                ..
            } => active_iccid == id || profiles.iter().any(|p| p.iccid == id),
            Self::NoHardware | Self::Empty | Self::Fault { .. } | Self::Probing => false,
        }
    }

    pub fn is_fault(&self) -> bool {
        matches!(self, Self::Fault { .. })
    }

    /// True when `self` and `other` refer to the same physical UICC / eUICC chip (matching
    /// non-empty eUICC `eid`, physical `iccid`, or overlapping installed profile `iccid`),
    /// proving a card moved from an offline gateway to the gateway now reporting it.
    pub fn shares_physical_chip(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Physical { iccid: a }, Self::Physical { iccid: b }) => !a.is_empty() && a == b,
            (
                Self::Euicc {
                    eid: ea,
                    active_iccid: aa,
                    profiles: pa,
                },
                Self::Euicc {
                    eid: eb,
                    active_iccid: ab,
                    profiles: pb,
                },
            ) => {
                (!ea.is_empty() && ea == eb)
                    || (!aa.is_empty() && (aa == ab || pb.iter().any(|p| &p.iccid == aa)))
                    || pa
                        .iter()
                        .any(|p| !p.iccid.is_empty() && pb.iter().any(|q| q.iccid == p.iccid))
            }
            (Self::Physical { iccid }, Self::Euicc { .. }) => other.owns_iccid(iccid),
            (Self::Euicc { .. }, Self::Physical { iccid }) => self.owns_iccid(iccid),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub device_id: String,
    pub device_name: String,
    pub device_model: String,
    pub online: bool,
    pub last_seen_unix_sec: u64,
    pub flight_mode: bool,
    pub cellular_service: bool,
    pub cellular_roaming: bool,
    pub has_cellular: bool,
    pub card_slot: CardSlot,
    pub battery: Option<BatteryTelemetry>,
    pub lines: Vec<SimLineStatus>,
    pub active_calls: Vec<ActiveCallInfo>,
    /// The profile the card rests on, and the modem attaches to its cellular network with: the
    /// one whose line can be given VoLTE.
    pub home_iccid: String,
    /// Random per-daemon boot nonce identifying a single `telrio-node` process lifetime.
    pub boot_id: u64,
    /// Monotonically increasing snapshot revision within `boot_id`.
    pub state_rev: u64,
    /// The version of the node that runs on it.
    pub version: SemVer,
    /// Release target identifier (`release::target`).
    pub target: String,
    /// Hub-managed upgrade status for this node.
    pub update: UpdateStatus,
    /// Active `InstallEsim` progress on this node (`None` when idle).
    pub esim_install: Option<EsimInstallProgress>,
}

/// Hub version and upgrade status reported to connected clients.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStatus {
    /// Running hub version.
    pub version: SemVer,
    /// Current release check or self-upgrade status.
    pub update: UpdateStatus,
}

fn card_meta_in<'a>(lines: &'a [SimLineStatus], slot: &'a CardSlot, iccid: &str) -> (&'a str, &'a str) {
    if iccid.is_empty() {
        return ("", "");
    }
    let line = lines.iter().find(|l| l.iccid == iccid);
    let prof = slot.profiles().iter().find(|p| p.iccid == iccid);
    let num = line
        .map(|l| l.number.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| prof.map(|p| p.number.trim()).filter(|s| !s.is_empty()))
        .unwrap_or("");
    let name = prof
        .map(|p| clean_card_name(&p.name, num))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            line.map(|l| clean_card_name(&l.label, num))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");
    (name, num)
}

impl DeviceStatus {
    /// Clear node-owned activity. Upgrade status is owned by the hub, including during restart.
    pub fn mark_offline(&mut self) {
        self.online = false;
        self.active_calls.clear();
        self.esim_install = None;
    }

    /// Evict stale cached card/line state when another online gateway reports physically holding
    /// the exact same UICC / eUICC chip (`shares_physical_chip`). Returns `true` if mutated.
    pub fn evict_card_claimed_by(&mut self, active_owner: &Self) -> bool {
        if self.online
            || self.device_id == active_owner.device_id
            || !active_owner.online
            || !self.card_slot.shares_physical_chip(&active_owner.card_slot)
        {
            return false;
        }
        self.card_slot = CardSlot::Empty;
        self.lines.clear();
        self.home_iccid.clear();
        true
    }

    /// Look up `(card_name, number)` known on this gateway for `iccid` across active lines and eUICC profiles.
    pub fn card_meta(&self, iccid: &str) -> (&str, &str) {
        card_meta_in(&self.lines, &self.card_slot, iccid)
    }

    /// Normalize card/line metadata once at the entry boundary so `SimLineStatus.label` and
    /// `ActiveCallInfo.line_label` hold clean card names (`""` when unnamed, never `"SIM <n>"` or a duplicate of `number`).
    pub fn normalize_cards(&mut self) {
        if let CardSlot::Euicc { profiles, .. } = &mut self.card_slot {
            for p in profiles {
                p.number = p.number.trim().to_string();
                p.provider = p.provider.trim().to_string();
                p.nickname = p.nickname.trim().to_string();
                p.default_name = clean_card_name(&p.default_name, &p.number).to_string();
                let chosen = if !p.nickname.is_empty() {
                    p.nickname.as_str()
                } else {
                    p.default_name.as_str()
                };
                p.name = clean_card_name(chosen, &p.number).to_string();
            }
        }
        let profiles = match &self.card_slot {
            CardSlot::Euicc { profiles, .. } => profiles.as_slice(),
            _ => &[],
        };
        for line in &mut self.lines {
            line.number = line.number.trim().to_string();
            line.carrier = line.carrier.trim().to_string();
            if let Some(prof) = profiles
                .iter()
                .find(|p| !line.iccid.is_empty() && p.iccid == line.iccid)
            {
                if line.number.is_empty() && !prof.number.is_empty() {
                    line.number.clone_from(&prof.number);
                }
                if (line.carrier.is_empty() || line.carrier == prof.name)
                    && !prof.provider.is_empty()
                {
                    line.carrier.clone_from(&prof.provider);
                }
            }
            let cleaned = clean_card_name(&line.label, &line.number);
            line.label = if !cleaned.is_empty() {
                cleaned.to_string()
            } else if let Some(prof) = profiles
                .iter()
                .find(|p| !line.iccid.is_empty() && p.iccid == line.iccid)
            {
                prof.name.clone()
            } else {
                String::new()
            };
        }
        for call in &mut self.active_calls {
            let (dev_name, dev_num) = card_meta_in(&self.lines, &self.card_slot, &call.line_iccid);
            let num = call.line_number.trim();
            let resolved_num = if !num.is_empty() {
                num.to_string()
            } else {
                dev_num.to_string()
            };
            let cleaned = clean_card_name(&call.line_label, &resolved_num);
            let resolved_lbl = if !cleaned.is_empty() {
                cleaned.to_string()
            } else {
                dev_name.to_string()
            };
            call.line_number = resolved_num;
            call.line_label = resolved_lbl;
        }
    }

    /// Exhaustive structural equality ignoring `state_rev` and `last_seen_unix_sec` so callers
    /// bump `state_rev` strictly on genuine state changes (compile-time guarded on all fields).
    pub fn same_state_ignoring_rev(&self, other: &Self) -> bool {
        let Self {
            device_id,
            device_name,
            device_model,
            online,
            last_seen_unix_sec: _,
            flight_mode,
            cellular_service,
            cellular_roaming,
            has_cellular,
            card_slot,
            battery,
            lines,
            active_calls,
            home_iccid,
            boot_id,
            state_rev: _,
            version,
            target,
            update,
            esim_install,
        } = self;
        device_id == &other.device_id
            && device_name == &other.device_name
            && device_model == &other.device_model
            && online == &other.online
            && flight_mode == &other.flight_mode
            && cellular_service == &other.cellular_service
            && cellular_roaming == &other.cellular_roaming
            && has_cellular == &other.has_cellular
            && card_slot == &other.card_slot
            && battery == &other.battery
            && lines == &other.lines
            && active_calls == &other.active_calls
            && home_iccid == &other.home_iccid
            && boot_id == &other.boot_id
            && version == &other.version
            && target == &other.target
            && update == &other.update
            && esim_install == &other.esim_install
    }

    /// Exhaustive comparison of durable gateway inventory metadata (ignoring volatile `online`,
    /// `last_seen_unix_sec`, `battery` telemetry ticks, `active_calls`, `boot_id`, `state_rev`,
    /// and `update`).
    pub fn same_persistent_inventory(&self, other: &Self) -> bool {
        let Self {
            device_id,
            device_name,
            device_model,
            online: _,
            last_seen_unix_sec: _,
            flight_mode,
            cellular_service,
            cellular_roaming,
            has_cellular,
            card_slot,
            battery: _,
            lines,
            active_calls: _,
            home_iccid,
            boot_id: _,
            state_rev: _,
            version,
            target,
            update: _,
            esim_install: _,
        } = self;
        device_id == &other.device_id
            && device_name == &other.device_name
            && device_model == &other.device_model
            && flight_mode == &other.flight_mode
            && cellular_service == &other.cellular_service
            && cellular_roaming == &other.cellular_roaming
            && has_cellular == &other.has_cellular
            && card_slot == &other.card_slot
            && lines == &other.lines
            && home_iccid == &other.home_iccid
            && version == &other.version
            && target == &other.target
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmsDirection {
    In,
    Out,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSmsRecord {
    /// Device-assigned monotonic watermark `"<unix_ts>_<seq>"`.
    pub remote_id: String,
    pub line_iccid: String,
    pub line_number: String,
    pub line_label: String,
    pub direction: SmsDirection,
    pub peer_number: String,
    pub text: String,
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmsRecord {
    /// Hub-assigned strictly monotonic global cursor `1..`.
    pub seq: u64,
    pub device_id: String,
    pub remote_id: String,
    pub line_iccid: String,
    pub line_number: String,
    pub line_label: String,
    pub direction: SmsDirection,
    pub peer_number: String,
    pub text: String,
    pub otp_code: Option<String>,
    pub timestamp_sec: u64,
}

/// Stable line grouping key: prefers `iccid`, falling back to `number`, `label`, or `device_id`.
fn line_key<'a>(iccid: &'a str, number: &'a str, label: &'a str, device_id: &'a str) -> &'a str {
    [iccid, number, label].into_iter().find(|s| !s.is_empty()).unwrap_or(device_id)
}

impl SmsRecord {
    /// Stable line grouping key matching `SmsThreadKey::line_iccid`.
    pub fn line_key(&self) -> &str {
        line_key(&self.line_iccid, &self.line_number, &self.line_label, &self.device_id)
    }
}

/// A conversation: all texts between one SIM/eSIM card and one peer, regardless of which
/// physical gateway hosted the card when each message was sent or received.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SmsThreadKey {
    /// The card's ICCID, or failing that its number, or failing that its label or device.
    pub line_iccid: String,
    pub peer_number: String,
}

impl SmsThreadKey {
    pub fn of(rec: &SmsRecord) -> Self {
        Self {
            line_iccid: rec.line_key().to_string(),
            peer_number: rec.peer_number.clone(),
        }
    }

    /// Whether `rec` belongs to this conversation.
    pub fn holds(&self, rec: &SmsRecord) -> bool {
        self.peer_number == rec.peer_number && self.line_iccid == rec.line_key()
    }
}

/// How far a conversation has been read: its texts up to the one numbered `seq`. The ones
/// received after it are unread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadRead {
    pub thread: SmsThreadKey,
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCallRecord {
    pub remote_id: String,
    pub line_iccid: String,
    pub line_number: String,
    pub line_label: String,
    pub direction: CallDirection,
    pub peer_number: String,
    pub duration_sec: u32,
    pub answered: bool,
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallHistoryRecord {
    pub seq: u64,
    pub device_id: String,
    pub remote_id: String,
    pub line_iccid: String,
    pub line_number: String,
    pub line_label: String,
    pub direction: CallDirection,
    pub peer_number: String,
    pub duration_sec: u32,
    pub answered: bool,
    pub timestamp_sec: u64,
}

impl CallHistoryRecord {
    /// Stable line grouping key matching `SmsThreadKey::line_iccid`.
    pub fn line_key(&self) -> &str {
        line_key(&self.line_iccid, &self.line_number, &self.line_label, &self.device_id)
    }
}

/// How far a client has followed one of the hub's histories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryCursor {
    /// The newest record it has had.
    pub seq: u64,
    /// The newest deletion it has had. Deletions are numbered on their own, as they happen.
    pub del_seq: u64,
}

/// The next stretch of one of the hub's histories for a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPage<T> {
    /// Highest sequence number evicted by capacity overflow (`0`: none evicted).
    pub seq_floor: u64,
    /// The records after the cursor, in order, as many as go into a frame.
    pub records: Vec<T>,
    /// The sequence numbers of records deleted since the cursor, in the order they went.
    pub deleted_seqs: Vec<u64>,
    /// The deletion cursor from here on.
    pub del_seq: u64,
    pub reset: bool,
    /// More records or deletion tombstones follow this page, even if `records` is empty.
    pub more: bool,
}

impl<T> HistoryPage<T> {
    pub fn is_empty(&self) -> bool {
        self.records.is_empty() && self.deleted_seqs.is_empty() && !self.reset && self.seq_floor == 0
    }
}

/// Whether the record with the device-assigned id `id` comes after the one with id `than`
/// (after everything, when `than` is empty). Ids are `"<unix_ts>_<seq>"`; ones of another
/// make are compared as text.
pub fn record_id_newer(id: &str, than: &str) -> bool {
    fn parse(id: &str) -> Option<(u64, u32)> {
        let (ts, seq) = id.split_once('_')?;
        Some((ts.parse().ok()?, seq.parse().ok()?))
    }
    if than.is_empty() {
        return true;
    }
    match (parse(id), parse(than)) {
        (Some(a), Some(b)) => a > b,
        _ => id > than,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientSlot {
    Mobile,
    Desktop,
    Cli,
}

impl ClientSlot {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mobile => "mobile",
            Self::Desktop => "desktop",
            Self::Cli => "cli",
        }
    }

    pub fn from_key(s: &str) -> Option<Self> {
        match s {
            "mobile" => Some(Self::Mobile),
            "desktop" => Some(Self::Desktop),
            "cli" => Some(Self::Cli),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientPlatform {
    Macos,
    Ios,
    Android,
    Windows,
    Linux,
    Cli,
}

impl ClientPlatform {
    pub const fn slot(self) -> ClientSlot {
        match self {
            Self::Ios | Self::Android => ClientSlot::Mobile,
            Self::Macos | Self::Windows | Self::Linux => ClientSlot::Desktop,
            Self::Cli => ClientSlot::Cli,
        }
    }
}

/// Default validity window (seconds) for an incoming-call wakeup push (~30s 3GPP ringing + margin).
pub const DEFAULT_CALL_PUSH_TTL_SEC: u64 = 35;
/// Hard ceiling (seconds) on any call push TTL envelope accepted at a client trust boundary.
pub const MAX_CALL_PUSH_TTL_SEC: u64 = 120;
/// Maximum tolerated wall-clock skew (seconds) between Hub and client when admitting a call push.
pub const MAX_CALL_PUSH_CLOCK_SKEW_SEC: u64 = 15;

/// Canonical incoming-call push payload emitted by `telrio-hub` over APNs `voip`
/// and validated at the client core boundary before presenting OS ringing UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingCallPushPayload {
    pub telrio_event: String,
    pub device_id: String,
    pub call_id: String,
    pub peer_number: String,
    pub line_label: String,
    pub line_number: String,
    pub voice: Option<LineVoice>,
    /// Authoritative `DeviceStatus.boot_id` of the gateway snapshot announcing this call.
    pub device_boot_id: u64,
    /// Authoritative `DeviceStatus.state_rev` of the gateway snapshot announcing this call.
    pub device_state_rev: u64,
    /// Hub Unix timestamp (seconds) when the push was dispatched.
    pub pushed_unix_sec: u64,
    /// Hard expiration Unix timestamp (seconds) after which delayed/queued delivery is stale.
    pub expires_unix_sec: u64,
}

impl IncomingCallPushPayload {
    pub fn new(
        device_id: &str,
        device_boot_id: u64,
        device_state_rev: u64,
        call: &ActiveCallInfo,
        now_sec: u64,
        ttl_sec: u64,
    ) -> Self {
        let clamped_ttl = ttl_sec.clamp(1, MAX_CALL_PUSH_TTL_SEC);
        let cleaned_name = clean_card_name(&call.line_label, &call.line_number);
        let line_tag = if !cleaned_name.is_empty() {
            cleaned_name.to_string()
        } else {
            let fallback = format_card_compact("", &call.line_number, &call.line_iccid);
            if fallback.is_empty() {
                "SIM".to_string()
            } else {
                fallback
            }
        };
        Self {
            telrio_event: "incoming_call".to_string(),
            device_id: device_id.to_string(),
            call_id: call.call_id.clone(),
            peer_number: call.peer_number.clone(),
            line_label: line_tag,
            line_number: call.line_number.clone(),
            voice: call.voice,
            device_boot_id,
            device_state_rev,
            pushed_unix_sec: now_sec,
            expires_unix_sec: now_sec.saturating_add(clamped_ttl),
        }
    }

    pub fn is_fresh_at(&self, now_sec: u64, max_clock_skew_sec: u64) -> bool {
        if self.telrio_event != "incoming_call"
            || self.device_id.trim().is_empty()
            || self.call_id.trim().is_empty()
            || self.pushed_unix_sec == 0
            || self.expires_unix_sec <= self.pushed_unix_sec
        {
            return false;
        }
        let span = self.expires_unix_sec - self.pushed_unix_sec;
        if span > MAX_CALL_PUSH_TTL_SEC {
            return false;
        }
        if self.pushed_unix_sec > now_sec.saturating_add(max_clock_skew_sec) {
            return false;
        }
        now_sec < self.expires_unix_sec
    }
}

/* ------------------------------------------------------------------ Role-Separated Envelopes */

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // a message is made, written and gone: none is kept at the size of the largest
pub enum AgentToHub {
    /// The first message on a node's link: who it is.
    Hello {
        device_id: String,
    },
    /// `clock_unix_sec`, here and below: what the node's clock reads as it sends the message.
    /// The times inside are by that clock and the hub reads them against it, because a node's
    /// clock may be hours off, be set under it now and then, or not be set at all.
    StateSnapshot {
        device: DeviceStatus,
        clock_unix_sec: u64,
    },
    SmsUpsert {
        records: Vec<DeviceSmsRecord>,
        clock_unix_sec: u64,
    },
    CallHistoryUpsert {
        records: Vec<DeviceCallRecord>,
        clock_unix_sec: u64,
    },
    /// The ids of the texts and calls the node holds, said once the hub has what it had
    /// missed (`RequestSync`): the hub names the ones among them that were deleted on its
    /// side while the node was away.
    HistoryHeld {
        sms: Vec<String>,
        calls: Vec<String>,
    },
    CmdResult {
        req_id: u64,
        ok: bool,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        preview: Option<EsimPreview>,
    },
    P2pCandidates {
        session_id: u64,
        candidates: Vec<String>,
    },
    /// How much of the package of an upgrade the node has: none of it yet says that it is
    /// ready to be sent it.
    UpgradeAck {
        transfer: u64,
        received: u64,
    },
    /// The package has taken the node's place, and the node starts again as it.
    UpgradeApplied {
        transfer: u64,
    },
    UpgradeFailed {
        transfer: u64,
        reason: UpdateFailure,
    },
}

impl AgentToHub {
    pub const fn lane(&self) -> ControlLane {
        match self {
            Self::Hello { .. }
            | Self::StateSnapshot { .. }
            | Self::CmdResult { .. }
            | Self::P2pCandidates { .. }
            | Self::UpgradeAck { .. }
            | Self::UpgradeApplied { .. }
            | Self::UpgradeFailed { .. } => ControlLane::Urgent,
            Self::SmsUpsert { .. }
            | Self::CallHistoryUpsert { .. }
            | Self::HistoryHeld { .. } => ControlLane::Bulk,
        }
    }

    pub const fn demands_peer_liveness(&self) -> bool {
        match self {
            Self::Hello { .. }
            | Self::StateSnapshot { .. }
            | Self::SmsUpsert { .. }
            | Self::CallHistoryUpsert { .. }
            | Self::HistoryHeld { .. } => true,
            Self::CmdResult { .. }
            | Self::P2pCandidates { .. }
            | Self::UpgradeAck { .. }
            | Self::UpgradeApplied { .. }
            | Self::UpgradeFailed { .. } => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubToAgent {
    RequestSync {
        last_sms_remote_id: Option<String>,
        last_call_remote_id: Option<String>,
    },
    HistoryUpsertAck,
    Dial {
        req_id: u64,
        slot_selector: String,
        number: String,
    },
    Answer {
        req_id: u64,
        call_id: String,
    },
    Hangup {
        req_id: u64,
        call_id: String,
    },
    SendDtmf {
        req_id: u64,
        call_id: String,
        digit: char,
    },
    SendSms {
        req_id: u64,
        slot_selector: String,
        to: String,
        text: String,
    },
    Esim {
        req_id: u64,
        op: EsimOp,
    },
    SetLineMode {
        req_id: u64,
        iccid: String,
        mode: LineAccessMode,
    },
    SetFlightMode {
        req_id: u64,
        flight_mode: bool,
    },
    SmsDeleted {
        remote_ids: Vec<String>,
    },
    CallsDeleted {
        remote_ids: Vec<String>,
    },
    /// A client has taken the call: what is said on it from here on is that client's, with
    /// sequence numbers of its own.
    ClaimCall {
        call_id: String,
    },
    P2pStart {
        session_id: u64,
        call_id: String,
        local_ufrag: String,
        local_pwd: String,
        remote_ufrag: String,
        remote_pwd: String,
        tx_srtp_b64: String,
        rx_srtp_b64: String,
        /// STUN server to query for server-reflexive NAT candidates (`None` skips STUN).
        stun: Option<StunServer>,
    },
    P2pPeerCandidates {
        session_id: u64,
        candidates: Vec<String>,
    },
    P2pStop {
        session_id: u64,
    },
    /// Become the release of this manifest, as it was published: the node checks whose it
    /// is, and answers with an `UpgradeAck` once it is ready for its package.
    Upgrade {
        transfer: u64,
        manifest: String,
    },
    /// The package's next bytes, in Base64. The node knows from the manifest how many there
    /// are, and what they have to come to.
    UpgradeChunk {
        transfer: u64,
        data: String,
    },
}

impl HubToAgent {
    /// Both ends use the same budget. A download spans several HTTPS exchanges and a
    /// sequence of writes, and deleting the active profile can require two modem restarts.
    pub const fn command_timeout(&self) -> std::time::Duration {
        match self {
            Self::Esim { .. } => std::time::Duration::from_secs(300),
            _ => NODE_COMMAND_TIMEOUT,
        }
    }

    pub const fn lane(&self) -> ControlLane {
        match self {
            Self::Dial { .. }
            | Self::Answer { .. }
            | Self::Hangup { .. }
            | Self::SendDtmf { .. }
            | Self::SendSms { .. }
            | Self::Esim { .. }
            | Self::SetLineMode { .. }
            | Self::SetFlightMode { .. }
            | Self::ClaimCall { .. }
            | Self::P2pStart { .. }
            | Self::P2pPeerCandidates { .. }
            | Self::P2pStop { .. }
            | Self::Upgrade { .. } => ControlLane::Urgent,
            Self::RequestSync { .. }
            | Self::HistoryUpsertAck
            | Self::SmsDeleted { .. }
            | Self::CallsDeleted { .. }
            | Self::UpgradeChunk { .. } => ControlLane::Bulk,
        }
    }

    pub const fn demands_peer_liveness(&self) -> bool {
        match self {
            Self::RequestSync { .. }
            | Self::Dial { .. }
            | Self::Answer { .. }
            | Self::Hangup { .. }
            | Self::SendDtmf { .. }
            | Self::SendSms { .. }
            | Self::Esim { .. }
            | Self::SetLineMode { .. }
            | Self::SetFlightMode { .. }
            | Self::Upgrade { .. } => true,
            Self::HistoryUpsertAck
            | Self::SmsDeleted { .. }
            | Self::CallsDeleted { .. }
            | Self::ClaimCall { .. }
            | Self::P2pStart { .. }
            | Self::P2pPeerCandidates { .. }
            | Self::P2pStop { .. }
            | Self::UpgradeChunk { .. } => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientToHub {
    /// The first message on a client's link: who it is. (That it holds the token is settled
    /// by the link itself.)
    Auth {
        client_id: String,
        client_name: String,
        platform: ClientPlatform,
        /// `true` when initiated by an explicit user "Connect" click (allowed to take over the
        /// platform slot from another device); `false` on automatic startup/network reconnect.
        manual: bool,
        /// `true` while this client's interactive UI is actively visible in the foreground.
        /// Suppresses duplicate/conflicting APNs `voip` and `alert` pushes for this `client_id`
        /// while the live foreground WebSocket session already owns presentation.
        foreground: bool,
    },
    /// Synchronize immediate foreground (`true`) / background (`false`) UI visibility transitions.
    SetForeground {
        foreground: bool,
    },
    /// Ask for what the hub holds after these places in the two histories. The answer is
    /// one `History`; continue while either page has `more` set.
    FetchHistory {
        sms: HistoryCursor,
        calls: HistoryCursor,
    },
    RegisterPush {
        bundle_id: String,
        apns_voip_token: Option<String>,
        apns_alert_token: Option<String>,
        sandbox: bool,
    },
    /// The answer to `RequestPushAttest`: the App Attest attestation (Base64) of a key the app
    /// made for it, over `push::relay_attest_client_data_hash` of the tokens it registered.
    PushAttest {
        attestation: String,
    },
    Dial {
        req_id: u64,
        op_id: String,
        device_id: String,
        slot_selector: String,
        number: String,
    },
    AnswerCall {
        req_id: u64,
        device_id: String,
        call_id: String,
    },
    /// Seamlessly transfer active call audio & P2P ownership to this client without re-answering SIP.
    TakeoverCall {
        req_id: u64,
        device_id: String,
        call_id: String,
    },
    HangupCall {
        req_id: u64,
        device_id: String,
        call_id: String,
    },
    SendDtmf {
        req_id: u64,
        device_id: String,
        call_id: String,
        digit: char,
    },
    SendSms {
        req_id: u64,
        op_id: String,
        device_id: String,
        slot_selector: String,
        to: String,
        text: String,
    },
    MarkRead {
        reads: Vec<ThreadRead>,
    },
    DeleteSms {
        req_id: u64,
        seqs: Vec<u64>,
    },
    DeleteCalls {
        req_id: u64,
        seqs: Vec<u64>,
    },
    Esim {
        req_id: u64,
        device_id: String,
        op: EsimOp,
    },
    SetLineMode {
        req_id: u64,
        device_id: String,
        iccid: String,
        mode: LineAccessMode,
    },
    SetFlightMode {
        req_id: u64,
        device_id: String,
        flight_mode: bool,
    },
    /// Set (or clear when `name` trims to `""`) the cluster-wide display name of `device_id`.
    RenameDevice {
        req_id: u64,
        device_id: String,
        name: String,
    },
    /// Look at the releases again. What comes of this and of an upgrade is told to every
    /// client as it happens, as what the hub and each node then are (`HubUpdated`,
    /// `DeviceUpdated`), not answered to the one that asked.
    CheckUpdates,
    /// Become the newest release.
    UpgradeHub,
    /// Have a node become it.
    UpgradeNode {
        device_id: String,
    },
    /// Explicit user disconnect / logout: purge persisted APNs VoIP & Alert push registrations for
    /// this `client_id` so background pushes stop immediately until the user reconnects.
    Logout,
    P2pCandidates {
        session_id: u64,
        candidates: Vec<String>,
    },
}

impl ClientToHub {
    pub const fn lane(&self) -> ControlLane {
        match self {
            Self::Auth { .. }
            | Self::SetForeground { .. }
            | Self::RegisterPush { .. }
            | Self::PushAttest { .. }
            | Self::Dial { .. }
            | Self::AnswerCall { .. }
            | Self::TakeoverCall { .. }
            | Self::HangupCall { .. }
            | Self::SendDtmf { .. }
            | Self::SendSms { .. }
            | Self::Esim { .. }
            | Self::SetLineMode { .. }
            | Self::SetFlightMode { .. }
            | Self::RenameDevice { .. }
            | Self::CheckUpdates
            | Self::UpgradeHub
            | Self::UpgradeNode { .. }
            | Self::Logout
            | Self::P2pCandidates { .. } => ControlLane::Urgent,
            Self::FetchHistory { .. }
            | Self::MarkRead { .. }
            | Self::DeleteSms { .. }
            | Self::DeleteCalls { .. } => ControlLane::Bulk,
        }
    }

    pub const fn demands_peer_liveness(&self) -> bool {
        match self {
            Self::SetForeground { .. }
            | Self::PushAttest { .. }
            | Self::Logout
            | Self::P2pCandidates { .. } => false,
            Self::Auth { .. }
            | Self::FetchHistory { .. }
            | Self::RegisterPush { .. }
            | Self::Dial { .. }
            | Self::AnswerCall { .. }
            | Self::TakeoverCall { .. }
            | Self::HangupCall { .. }
            | Self::SendDtmf { .. }
            | Self::SendSms { .. }
            | Self::MarkRead { .. }
            | Self::DeleteSms { .. }
            | Self::DeleteCalls { .. }
            | Self::Esim { .. }
            | Self::SetLineMode { .. }
            | Self::SetFlightMode { .. }
            | Self::RenameDevice { .. }
            | Self::CheckUpdates
            | Self::UpgradeHub
            | Self::UpgradeNode { .. } => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubToClient {
    /// The first message on a client's link: where things stand. The texts and calls the
    /// client has missed are for it to fetch (`FetchHistory`).
    AuthOk {
        store_epoch: String,
        demo_mode: bool,
        apns_enabled: bool,
        hub: HubStatus,
        devices: Vec<DeviceStatus>,
        reads: Vec<ThreadRead>,
    },
    /// The hub sends its pushes through a relay, and has no ticket for a push token this
    /// client registered: the client is to prove that it is the app and holds its tokens.
    RequestPushAttest,
    /// Another device in the same form-factor slot (`Mobile` or `Desktop`) took over the slot;
    /// this client must transition to `Kicked` and stop automatic reconnection.
    SessionReplaced {
        by_client_name: String,
    },
    /// The answer to `FetchHistory`: the next of each history after the place asked from.
    /// Both pages have `more == false`: the client is caught up at this frame.
    History {
        sms: HistoryPage<SmsRecord>,
        calls: HistoryPage<CallHistoryRecord>,
    },
    DeviceUpdated {
        device: DeviceStatus,
    },
    HubUpdated {
        hub: HubStatus,
    },
    IncomingCallRinging {
        device_id: String,
        call: ActiveCallInfo,
    },
    SmsAppended {
        records: Vec<SmsRecord>,
        seq_floor: u64,
    },
    SmsDeleted {
        seqs: Vec<u64>,
        del_seq: u64,
    },
    ReadsUpdated {
        reads: Vec<ThreadRead>,
    },
    CallHistoryAppended {
        records: Vec<CallHistoryRecord>,
        seq_floor: u64,
    },
    CallsDeleted {
        seqs: Vec<u64>,
        del_seq: u64,
    },
    CmdAck {
        req_id: u64,
        ok: bool,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        preview: Option<EsimPreview>,
    },
    P2pStart {
        session_id: u64,
        device_id: String,
        call_id: String,
        local_ufrag: String,
        local_pwd: String,
        remote_ufrag: String,
        remote_pwd: String,
        tx_srtp_b64: String,
        rx_srtp_b64: String,
        /// STUN server to query for server-reflexive NAT candidates (`None` skips STUN).
        stun: Option<StunServer>,
    },
    P2pPeerCandidates {
        session_id: u64,
        candidates: Vec<String>,
    },
    P2pStop {
        session_id: u64,
    },
}

impl HubToClient {
    /// Strict domain separation: real-time signaling/RPCs ride `Urgent`; all history-stream
    /// frames (`History`, `SmsAppended`, `SmsDeleted`, `ReadsUpdated`, `CallHistoryAppended`,
    /// `CallsDeleted`) ride `Bulk` in strict causal FIFO order so a live delta can never overtake
    /// the final `History { more: false }` page on the wire.
    pub const fn lane(&self) -> ControlLane {
        match self {
            Self::AuthOk { .. }
            | Self::RequestPushAttest
            | Self::SessionReplaced { .. }
            | Self::DeviceUpdated { .. }
            | Self::HubUpdated { .. }
            | Self::IncomingCallRinging { .. }
            | Self::CmdAck { .. }
            | Self::P2pStart { .. }
            | Self::P2pPeerCandidates { .. }
            | Self::P2pStop { .. } => ControlLane::Urgent,
            Self::History { .. }
            | Self::SmsAppended { .. }
            | Self::SmsDeleted { .. }
            | Self::ReadsUpdated { .. }
            | Self::CallHistoryAppended { .. }
            | Self::CallsDeleted { .. } => ControlLane::Bulk,
        }
    }

    pub const fn demands_peer_liveness(&self) -> bool {
        match self {
            Self::IncomingCallRinging { .. } => true,
            Self::AuthOk { .. }
            | Self::RequestPushAttest
            | Self::SessionReplaced { .. }
            | Self::History { .. }
            | Self::DeviceUpdated { .. }
            | Self::HubUpdated { .. }
            | Self::SmsAppended { .. }
            | Self::SmsDeleted { .. }
            | Self::ReadsUpdated { .. }
            | Self::CallHistoryAppended { .. }
            | Self::CallsDeleted { .. }
            | Self::CmdAck { .. }
            | Self::P2pStart { .. }
            | Self::P2pPeerCandidates { .. }
            | Self::P2pStop { .. } => false,
        }
    }
}

/// Returns the maximum prefix count (at least 1) of `records` fitting within `budget` JSON bytes.
pub fn records_in_frame<T: Serialize>(records: &[T], budget: usize) -> usize {
    let mut bytes = 0;
    for (n, record) in records.iter().enumerate() {
        bytes += serde_json::to_vec(record).map_or(0, |json| json.len() + 1);
        if bytes > budget && n > 0 {
            return n;
        }
    }
    records.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_history_floor_and_call_identity_are_invalid() {
        assert!(serde_json::from_str::<HubToClient>(
            r#"{"type":"sms_appended","records":[]}"#
        ).is_err());
        assert!(serde_json::from_str::<ClientToHub>(
            r#"{"type":"hangup_call","req_id":1,"device_id":"node"}"#
        ).is_err());
    }

    #[test]
    fn records_are_counted_into_frames_by_their_size() {
        let records: Vec<String> = (0..100).map(|i| "x".repeat(98 + i % 2)).collect();
        // Each is 100 or 101 bytes of JSON, and a comma.
        assert_eq!(records_in_frame(&records, 1_020), 10);
        assert_eq!(records_in_frame(&records, 50), 1);
        assert_eq!(records_in_frame(&records, 1 << 20), 100);
        assert_eq!(records_in_frame::<String>(&[], 100), 0);
    }

    #[test]
    fn record_ids_are_ordered_by_time_then_count() {
        assert!(record_id_newer("1700000000_10", "1700000000_9"));
        assert!(record_id_newer("1700000001_1", "1700000000_9"));
        assert!(!record_id_newer("1700000000_9", "1700000000_9"));
        assert!(!record_id_newer("1700000000_2", "1700000000_10"));
        // Anything comes after nothing; ids of another make go by their text.
        assert!(record_id_newer("1_1", ""));
        assert!(record_id_newer("b", "a") && !record_id_newer("a", "b"));
    }

    #[test]
    fn line_stages_go_over_the_wire_by_their_names() {
        // Nodes, hubs and clients of different builds meet on these names.
        let names = [
            (LineStage::Queued, "queued"),
            (LineStage::CardBusy, "card_busy"),
            (LineStage::Sim, "sim"),
            (LineStage::Switching, "switching"),
            (LineStage::Attach, "attach"),
            (LineStage::Bearer, "bearer"),
            (LineStage::Ike, "ike"),
            (LineStage::IkeAuth, "ike_auth"),
            (LineStage::Register, "register"),
            (LineStage::Registered, "registered"),
            (LineStage::Leaving, "leaving"),
            (LineStage::Retry, "retry"),
        ];
        for (stage, name) in names {
            assert_eq!(serde_json::to_string(&stage).unwrap(), format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<LineStage>(&format!("\"{name}\"")).unwrap(), stage);
        }
    }

    #[test]
    fn a_card_fault_goes_over_the_wire_as_what_it_is_not_as_a_sentence() {
        // A node names the fault; the client that shows it says it in its own language.
        let faults = [
            (CardFault::NoAtr, r#"{"state":"fault","fault":"no_atr"}"#),
            (
                CardFault::Access("QMI UIM card error 5".into()),
                r#"{"state":"fault","fault":{"access":"QMI UIM card error 5"}}"#,
            ),
        ];
        for (fault, wire) in faults {
            let slot = CardSlot::Fault { fault };
            assert_eq!(serde_json::to_string(&slot).unwrap(), wire);
            assert_eq!(serde_json::from_str::<CardSlot>(wire).unwrap(), slot);
        }
    }

    #[test]
    fn wire_frame_roundtrips() {
        let pkt = AudioPacket {
            device_id: "node-alpha".into(),
            call_id: "c1".into(),
            voice: VoicePacket {
                format: VoiceFormat::AmrWbOctetAligned,
                marker: true,
                seq: 42,
                timestamp: 13440,
                payload: vec![0xF0, 0x14, 0xE4, 0x12, 0xAA, 0x55],
            },
        };
        let mut buf = Vec::new();
        pkt.encode(&mut buf).unwrap();
        match RawWireFrame::decode(&buf).unwrap() {
            RawWireFrame::Audio(dec) => assert_eq!(dec, pkt),
            other => panic!("unexpected frame {other:?}"),
        }

        let cmd = ClientToHub::Dial {
            req_id: 7,
            op_id: "op-7".into(),
            device_id: "node-alpha".into(),
            slot_selector: "0".into(),
            number: "+447700900123".into(),
        };
        let raw = RawWireFrame::encode_control(&cmd).unwrap();
        match RawWireFrame::decode(&raw).unwrap() {
            RawWireFrame::Control(json) => {
                let parsed: ClientToHub = serde_json::from_slice(&json).unwrap();
                assert_eq!(parsed, cmd);
            }
            other => panic!("unexpected frame {other:?}"),
        }
    }

    #[test]
    fn audio_peek_header_matches_decode_and_jitter_stays_within_bounds() {
        let pkt = AudioPacket {
            device_id: "ufi001c".into(),
            call_id: "call-99".into(),
            voice: VoicePacket {
                format: VoiceFormat::Pcmu,
                marker: false,
                seq: 513,
                timestamp: 164_160,
                payload: vec![0x48, 0x01, 0x02, 0x03, 0xAA, 0xBB],
            },
        };
        let mut wire = Vec::new();
        pkt.encode(&mut wire).unwrap();
        let hdr = AudioPacket::peek_header(&wire[1..]).unwrap();
        assert_eq!(hdr.device_id, "ufi001c");
        assert_eq!(hdr.call_id, "call-99");
        assert_eq!((hdr.format, hdr.marker), (VoiceFormat::Pcmu, false));
        assert_eq!(hdr.seq, 513);
        assert_eq!(hdr.timestamp, 164_160);
        assert_eq!(hdr.payload, &[0x48, 0x01, 0x02, 0x03, 0xAA, 0xBB]);
        assert_eq!(hdr.voice(), pkt.voice);

        // A payload type that is no format of a call's voice, a truncated or an oversized
        // device_id (>64 bytes) must fail cleanly
        let mut unknown = wire[1..].to_vec();
        unknown[0] = 111;
        assert!(matches!(AudioPacket::peek_header(&unknown), Err(ProtoError::UnknownVoiceFormat(111))));
        assert!(AudioPacket::peek_header(&[8, 0, 1, 0, 0, 0, 0, 4, b'a']).is_err());
        let mut oversize = vec![8, 0, 1, 0, 0, 0, 0, 65];
        oversize.extend_from_slice(&[b'x'; 70]);
        assert!(AudioPacket::peek_header(&oversize).is_err());

        // Exact ±25% jitter bounds (`750 ms ..= 1250 ms` for a `1000 ms` base)
        let base = std::time::Duration::from_millis(1_000);
        assert_eq!(jitter_backoff(base, 0), std::time::Duration::from_millis(750));
        assert_eq!(jitter_backoff(base, 250), std::time::Duration::from_millis(1_000));
        assert_eq!(jitter_backoff(base, 500), std::time::Duration::from_millis(1_250));
        assert_eq!(jitter_backoff(base, 501), std::time::Duration::from_millis(750));
    }

    #[tokio::test]
    async fn liveness_tracker_asks_with_every_demand_and_with_voice_on_a_quiet_link_and_disarms_on_rx() {
        let timing = LinkTiming {
            ping_every: std::time::Duration::from_secs(10),
            silence_limit: std::time::Duration::from_secs(5),
            probe_fresh_window: std::time::Duration::from_millis(35),
            probe_timeout: std::time::Duration::from_millis(90),
        };
        let tracker = std::sync::Arc::new(LivenessTracker::new(timing));

        // 1. A link that was heard from a moment ago (< 35ms): voice asks nothing of it. A
        //    demand asks all the same (the link may have died in that moment), once: what
        //    follows while the question is out, demand or voice, rides on it.
        assert!(tracker.note_voice_tx().is_none());
        assert!(tracker.note_demand_tx().is_some());
        assert!(tracker.note_demand_tx().is_none() && tracker.note_voice_tx().is_none());
        tracker.note_rx();

        // 2. Quiet past fresh window (>= 35ms): voice asks too, and a burst emits ONE ping.
        tokio::time::sleep(std::time::Duration::from_millis(45)).await;
        let first_ping = tracker.note_voice_tx();
        assert!(first_ping.is_some());
        for _ in 0..3 {
            assert!(
                tracker.note_demand_tx().is_none() && tracker.note_voice_tx().is_none(),
                "burst demand frames must coalesce into a single probe"
            );
        }

        // 3. Inbound frame disarms the 90ms probe deadline, restoring the 5s idle silence limit!
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        tracker.note_rx();
        let disarmed = tokio::time::timeout(
            std::time::Duration::from_millis(110),
            tracker.expired(),
        )
        .await;
        assert!(
            disarmed.is_err(),
            "note_rx must disarm probe deadline and restore 5s idle silence limit"
        );

        // 4. Re-arm on blackholed link -> must expire within ~90ms (not 5s!).
        let ping2 = tracker.note_demand_tx();
        assert!(ping2.is_some());
        let started = std::time::Instant::now();
        tokio::time::timeout(std::time::Duration::from_millis(400), tracker.expired())
            .await
            .expect("demand probe must expire within probe_timeout on a silent link");
        assert!(started.elapsed() < std::time::Duration::from_millis(350));
    }

    #[test]
    fn phone_number_boundary_normalizers_handle_bidi_separators_and_reject_invalid_inputs() {
        assert_eq!(tail_digits("+86 138-0013-8001"), "001");
        assert_eq!(tail_digits("101"), "101");
        assert_eq!(tail_digits(" 99 "), "99");

        assert_eq!(
            sanitize_phone_recipient("\u{202A}+86 (138) 0013-8001\u{202C}").as_deref(),
            Some("+8613800138001")
        );
        assert_eq!(sanitize_phone_recipient("10001").as_deref(), Some("10001"));
        assert_eq!(sanitize_phone_recipient("   "), None);
        assert_eq!(sanitize_phone_recipient("+"), None);
        assert_eq!(sanitize_phone_recipient("123456789012345678901"), None);
        assert_eq!(sanitize_phone_recipient("+44abc123"), None);

        assert_eq!(
            sanitize_dial_input("\u{202A}+44 (7700) 900-123 *100#\u{202C}"),
            "+447700900123*100#"
        );
        assert_eq!(sanitize_dial_input("12+34"), "1234");
        assert_eq!(sanitize_dial_input("hello"), "");
    }

    #[test]
    fn incoming_call_push_payload_requires_complete_and_fresh_envelopes() {
        let call = ActiveCallInfo {
            call_id: "sip-call-7".into(),
            slot_index: 0,
            line_iccid: "898603".into(),
            line_number: "+8613800138001".into(),
            line_label: "中国电信".into(),
            peer_number: "10000".into(),
            direction: CallDirection::Inbound,
            phase: CallPhase::Ringing,
            voice: Some(LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0)),
            started_unix_sec: 1_700_000_000,
            claimed_by_client_id: None,
            claimed_by_name: None,
        };
        let env = IncomingCallPushPayload::new(
            "1d2b8f2554679a07",
            0xB007,
            42,
            &call,
            1_700_000_100,
            DEFAULT_CALL_PUSH_TTL_SEC,
        );
        assert_eq!(env.expires_unix_sec, 1_700_000_135);
        assert!(env.is_fresh_at(1_700_000_100, MAX_CALL_PUSH_CLOCK_SKEW_SEC));
        assert!(env.is_fresh_at(1_700_000_134, MAX_CALL_PUSH_CLOCK_SKEW_SEC));
        // Slight client clock lag (client 5s behind Hub) is tolerated inside skew budget:
        assert!(env.is_fresh_at(1_700_000_095, MAX_CALL_PUSH_CLOCK_SKEW_SEC));
        // Far-future pushed_unix_sec beyond clock skew budget is rejected:
        assert!(!env.is_fresh_at(1_700_000_070, MAX_CALL_PUSH_CLOCK_SKEW_SEC));
        // At or past expires_unix_sec (e.g. apsd replay hours later) is rejected:
        assert!(!env.is_fresh_at(1_700_000_135, MAX_CALL_PUSH_CLOCK_SKEW_SEC));
        assert!(!env.is_fresh_at(1_700_050_000, MAX_CALL_PUSH_CLOCK_SKEW_SEC));

        assert!(serde_json::from_str::<IncomingCallPushPayload>(
            r#"{"telrio_event":"incoming_call","device_id":"dev1","call_id":"c1","peer_number":"123"}"#,
        ).is_err());
    }

    #[test]
    fn card_identity_formatting_is_idempotent_and_strips_legacy_slot_placeholders() {
        for raw in ["SIM", "SIM 0", "SIM 1", "SIM 12", "eSIM 0202", "eSIM …0202", "…0202", "+447700900082"] {
            assert_eq!(clean_card_name(raw, "+447700900082"), "");
            assert_eq!(
                format_card_compact(raw, "+447700900082", "89441000001234560202"),
                "+447700900082"
            );
            assert_eq!(
                format_card_full(raw, "+447700900082", "89441000001234560202"),
                "+447700900082"
            );
        }
        // Two VOXI profiles on the same eUICC stay distinct in both compact and full forms:
        let c1 = format_card_compact("VOXI", "+447700900082", "89441000001234560202");
        let c2 = format_card_compact("VOXI", "+447700900051", "89441000001234560201");
        assert_eq!(c1, "VOXI · 082");
        assert_eq!(c2, "VOXI · 051");
        assert_eq!(
            format_card_compact(&c1, "+447700900082", "89441000001234560202"),
            "VOXI · 082",
            "format_card_compact must be strictly idempotent"
        );
        assert_eq!(
            format_card_full("VOXI", "+447700900082", "89441000001234560202"),
            "VOXI · +447700900082"
        );
        // Profile with numeric suffix ("A1 1") without MSISDN yet keeps its profile name:
        assert_eq!(format_card_compact("A1 1", "", "8938590000000000301"), "A1 1");
        // Unnamed card without MSISDN yet falls back to trailing 4 ICCID digits:
        assert_eq!(format_card_compact("SIM 1", "", "89860300000000000101"), "…0101");
    }
}
