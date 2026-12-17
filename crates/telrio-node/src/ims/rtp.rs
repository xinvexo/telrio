//! RTP/AVP voice media for one call: SDP offer/answer, and the packets.
//!
//! The line neither makes the voice nor reads it. What the network sends is handed on as it
//! came (`receive`: what the packet says of itself, and its payload), for whoever has the
//! call to decode; what that end sends goes to the network as it came (`relay`), in this
//! line's own run of sequence numbers and timestamps. `AMR-WB` 16 kHz and `AMR` 8 kHz (RFC
//! 4867 octet-aligned and bandwidth-efficient) and `G.711` PCMA/PCMU are what it agrees to.
//!
//! What the line sends of its own is little: RFC 4733 `telephone-event` DTMF, and, when
//! whoever has the call goes quiet, the last frame that end sent of a pause (a SID frame,
//! which says what its silence is like), again, at the pace such frames have. The network
//! hears a pause that goes on, and not a line gone dead.
//!
//! Pure state: packets in, packets out. The line owns the socket and the 20 ms clock.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use telrio_proto::voice::MAX_VOICE_PAYLOAD_BYTES;
use telrio_proto::{LineVoice, VoiceFormat, VoicePacket};

/// Ticks without a packet after which the line takes whoever has the call to have gone
/// quiet (400 ms: more than two of the frames a pause is made of have not come).
const QUIET_AFTER_TICKS: u32 = 20;
/// Ticks between the frames of a pause (RFC 4867: a SID frame every 160 ms).
const PAUSE_EVERY_TICKS: u32 = 8;

struct Dtmf {
    event: u8,
    step: u8,
    start_ts: u32,
}

/// The stream of whoever has the call: its last packet's own numbers, and the ones the
/// packet went to the network under.
#[derive(Clone, Copy)]
struct Held {
    seq: u16,
    timestamp: u32,
    line_seq: u16,
    line_ts: u32,
}

pub struct RtpSession {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote: Option<SocketAddr>,
    /// How the call's voice is coded, once the far end's SDP has said.
    pub voice: Option<LineVoice>,
    /// The payload type that has on this line.
    pub payload_type: u8,
    pub dtmf_pt: u8,
    /// For the call summary: packets sent and received, sequence numbers that were skipped,
    /// and packets that came behind a later one.
    pub tx_packets: u32,
    pub rx_packets: u32,
    pub rx_lost: u32,
    pub rx_late: u32,
    seq: u16,
    /// The line's clock: the timestamp of what it sends of its own on the next tick.
    ts: u32,
    ssrc: u32,
    held: Option<Held>,
    /// Ticks since a packet was last sent.
    quiet_ticks: u32,
    /// The payload of the last packet of a pause from whoever has the call.
    pause: Vec<u8>,
    /// The line is sending that again, for want of anything else.
    repeating: bool,
    rx_seq_init: bool,
    rx_last_seq: u16,
    rx_ssrc: u32,
    dtmf_queue: VecDeque<u8>,
    dtmf: Option<Dtmf>,
    dtmf_gap: u8,
}

fn parse_amr_mode_set(fmtp: &str) -> u16 {
    let lower = fmtp.to_ascii_lowercase();
    let Some(pos) = lower.find("mode-set=") else {
        return 0;
    };
    let mut mask = 0u16;
    for ch in fmtp[pos + 9..].chars() {
        if ch == ';' || ch.is_ascii_whitespace() {
            break;
        }
        if ('0'..='8').contains(&ch) {
            mask |= 1u16 << ((ch as u8) - b'0');
        }
    }
    mask
}

/// The audio stream of a remote SDP: where to send, and what each payload type means.
struct RemoteAudio {
    addr: SocketAddr,
    /// `(payload type, lower-cased rtpmap, lower-cased fmtp)` in the peer's preference order.
    formats: Vec<(u8, String, String)>,
}

/// Minimal RFC 4566 reader: the first usable `m=audio ... RTP/AVP` section and its attributes.
/// Lines it does not need are skipped rather than validated.
fn parse_remote_audio(sdp: &[u8]) -> Result<RemoteAudio, String> {
    let text = String::from_utf8_lossy(sdp);
    let conn_addr = |line: &str| -> Option<String> {
        // c=IN IP4 203.0.113.5[/ttl]
        let addr = line.split_whitespace().nth(2)?;
        Some(addr.split('/').next().unwrap_or(addr).to_string())
    };

    let mut session_ip = String::new();
    let mut media_ip = String::new();
    let mut port = 0u16;
    let mut formats: Vec<(u8, String, String)> = Vec::new();
    let mut in_audio = false;
    let mut seen_media = false;

    for raw in text.lines() {
        let line = raw.trim();
        let Some((kind, val)) = line.split_once('=') else {
            continue;
        };
        match kind {
            "m" => {
                if in_audio {
                    break;
                }
                seen_media = true;
                let mut it = val.split_whitespace();
                let (media, mport, proto) = (it.next(), it.next(), it.next());
                let mport = mport
                    .and_then(|p| p.split('/').next())
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(0);
                if media.is_some_and(|m| m.eq_ignore_ascii_case("audio"))
                    && proto.is_some_and(|p| p.to_ascii_uppercase().starts_with("RTP/AVP"))
                    && mport != 0
                {
                    in_audio = true;
                    port = mport;
                    for pt in it.filter_map(|p| p.parse::<u8>().ok()) {
                        if pt <= 127 && !formats.iter().any(|f| f.0 == pt) {
                            formats.push((pt, String::new(), String::new()));
                        }
                    }
                }
            }
            "c" if !seen_media => session_ip = conn_addr(val).unwrap_or_default(),
            "c" if in_audio && media_ip.is_empty() => media_ip = conn_addr(val).unwrap_or_default(),
            "a" if in_audio => {
                let (attr, rest) = val.split_once(':').unwrap_or((val, ""));
                let (pt, params) = rest.trim().split_once(char::is_whitespace).unwrap_or((rest.trim(), ""));
                let Some(slot) = pt
                    .parse::<u8>()
                    .ok()
                    .and_then(|pt| formats.iter_mut().find(|f| f.0 == pt))
                else {
                    continue;
                };
                match attr {
                    "rtpmap" => slot.1 = params.trim().to_ascii_lowercase(),
                    "fmtp" => slot.2 = params.trim().to_ascii_lowercase(),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let ip_str = if !media_ip.is_empty() { &media_ip } else { &session_ip };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("invalid SDP remote IP '{ip_str}'"))?;
    if port == 0 || formats.is_empty() {
        return Err("no usable audio stream in SDP".into());
    }
    Ok(RemoteAudio {
        addr: SocketAddr::new(ip, port),
        formats,
    })
}

impl RtpSession {
    pub fn new(local_ip: IpAddr, local_port: u16) -> Self {
        let mut seed = [0u8; 10];
        telrio_proto::random::fill(&mut seed);
        Self {
            local_ip,
            local_port,
            remote: None,
            voice: None,
            payload_type: 0,
            dtmf_pt: 101,
            tx_packets: 0,
            rx_packets: 0,
            rx_lost: 0,
            rx_late: 0,
            seq: u16::from_be_bytes([seed[0], seed[1]]),
            ts: u32::from_be_bytes([seed[2], seed[3], seed[4], seed[5]]),
            ssrc: u32::from_be_bytes([seed[6], seed[7], seed[8], seed[9]]),
            held: None,
            quiet_ticks: 0,
            pause: Vec::new(),
            repeating: false,
            rx_seq_init: false,
            rx_last_seq: 0,
            rx_ssrc: 0,
            dtmf_queue: VecDeque::with_capacity(16),
            dtmf: None,
            dtmf_gap: 0,
        }
    }

    /// The name of the call's codec, for the log.
    pub fn codec_name(&self) -> &'static str {
        self.voice.map_or("", |voice| voice.format.name())
    }

    /// Timestamp units to 20 ms: the samples of a frame at the rate of the call's voice.
    fn step(&self) -> u32 {
        self.voice.map_or(320, |voice| voice.format.rate().samples_per_20ms() as u32)
    }

    fn sdp_session_id(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            * 1_000_000
            + u64::from(self.local_port)
    }

    pub fn build_offer_sdp(&self) -> String {
        let ipver = if self.local_ip.is_ipv6() { "IP6" } else { "IP4" };
        let sid = self.sdp_session_id();
        format!(
            "v=0\r\n\
             o=- {sid} {sid} IN {ipver} {ip}\r\n\
             s=telrio\r\n\
             c=IN {ipver} {ip}\r\n\
             t=0 0\r\n\
             m=audio {port} RTP/AVP 96 97 98 99 8 0 101 102\r\n\
             b=AS:128\r\n\
             b=RS:0\r\n\
             b=RR:0\r\n\
             a=rtpmap:96 AMR-WB/16000/1\r\n\
             a=fmtp:96 mode-change-capability=2; max-red=0; octet-align=1\r\n\
             a=rtpmap:97 AMR-WB/16000/1\r\n\
             a=fmtp:97 mode-change-capability=2; max-red=0; octet-align=0\r\n\
             a=rtpmap:98 AMR/8000/1\r\n\
             a=fmtp:98 mode-change-capability=2; max-red=0; octet-align=1\r\n\
             a=rtpmap:99 AMR/8000/1\r\n\
             a=fmtp:99 mode-change-capability=2; max-red=0; octet-align=0\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:101 telephone-event/16000\r\n\
             a=fmtp:101 0-16\r\n\
             a=rtpmap:102 telephone-event/8000\r\n\
             a=fmtp:102 0-16\r\n\
             a=ptime:20\r\n\
             a=maxptime:40\r\n\
             a=sendrecv\r\n",
            ip = self.local_ip,
            port = self.local_port
        )
    }

    pub fn build_answer_sdp(&self) -> String {
        let Some(voice) = self.voice else {
            return self.build_offer_sdp();
        };
        let ipver = if self.local_ip.is_ipv6() { "IP6" } else { "IP4" };
        let sid = self.sdp_session_id();
        let cname = voice.format.name();
        let rate = voice.format.rate().hz();
        let octet_aligned = match voice.format {
            VoiceFormat::AmrWbOctetAligned | VoiceFormat::AmrOctetAligned => Some(1),
            VoiceFormat::AmrWb | VoiceFormat::Amr => Some(0),
            VoiceFormat::Pcma | VoiceFormat::Pcmu => None,
        };
        let (rate_sfx, fmtp_line) = match octet_aligned {
            Some(aligned) => (
                "/1",
                format!(
                    "a=fmtp:{} octet-align={aligned}; mode-change-capability=2; max-red=0\r\n",
                    self.payload_type
                ),
            ),
            None => ("", String::new()),
        };
        let (dtmf_fmt, dtmf_lines) = if (96..=127).contains(&self.dtmf_pt) {
            (
                format!(" {}", self.dtmf_pt),
                format!(
                    "a=rtpmap:{dpt} telephone-event/{rate}\r\na=fmtp:{dpt} 0-16\r\n",
                    dpt = self.dtmf_pt
                ),
            )
        } else {
            (String::new(), String::new())
        };
        format!(
            "v=0\r\n\
             o=- {sid} {sid} IN {ipver} {ip}\r\n\
             s=telrio\r\n\
             c=IN {ipver} {ip}\r\n\
             t=0 0\r\n\
             m=audio {port} RTP/AVP {pt}{dtmf_fmt}\r\n\
             a=rtpmap:{pt} {cname}/{rate}{rate_sfx}\r\n\
             {fmtp_line}\
             {dtmf_lines}\
             a=ptime:20\r\n\
             a=sendrecv\r\n",
            ip = self.local_ip,
            port = self.local_port,
            pt = self.payload_type
        )
    }

    /// Adopt the peer's SDP: remote address, codec (AMR-WB > AMR > PCMA > PCMU) and DTMF type.
    pub fn configure_remote_sdp(&mut self, sdp_bytes: &[u8]) -> Result<(), String> {
        let audio = parse_remote_audio(sdp_bytes)?;
        if audio.addr.is_ipv6() != self.local_ip.is_ipv6() {
            return Err("incompatible SDP address family".into());
        }
        let fmts = &audio.formats;

        let dtmf_for = |rate: &str| {
            fmts.iter()
                .find(|f| f.1.starts_with(rate))
                .map_or(0, |f| f.0)
        };
        let dtmf16 = dtmf_for("telephone-event/16000");
        let dtmf8 = dtmf_for("telephone-event/8000");

        // Within a codec the peer's first listed variant wins.
        let pick = |name: &str| fmts.iter().find(|f| f.1.starts_with(name));
        let octet_aligned = |fmtp: &str| fmtp.contains("octet-align=1");
        let (format, pt, modes) = if let Some(f) = pick("amr-wb/16000") {
            let format = if octet_aligned(&f.2) { VoiceFormat::AmrWbOctetAligned } else { VoiceFormat::AmrWb };
            (format, f.0, parse_amr_mode_set(&f.2))
        } else if let Some(f) = pick("amr/8000") {
            let format = if octet_aligned(&f.2) { VoiceFormat::AmrOctetAligned } else { VoiceFormat::Amr };
            (format, f.0, parse_amr_mode_set(&f.2))
        } else if let Some(f) = fmts.iter().find(|f| {
            f.1.starts_with("pcma/8000")
                || f.1.starts_with("pcmu/8000")
                || (f.1.is_empty() && (f.0 == 8 || f.0 == 0))
        }) {
            let is_alaw = f.1.starts_with("pcma/8000") || (f.1.is_empty() && f.0 == 8);
            (if is_alaw { VoiceFormat::Pcma } else { VoiceFormat::Pcmu }, f.0, 0)
        } else {
            return Err("no compatible audio codec in SDP".into());
        };
        let voice = LineVoice::new(format, modes);

        if self.remote != Some(audio.addr) {
            self.rx_seq_init = false;
        }
        if self.voice.is_some_and(|was| was.format != voice.format) {
            // What was said of a pause in the old format says nothing in the new.
            self.pause.clear();
            self.held = None;
        }
        self.voice = Some(voice);
        self.dtmf_pt = if format.rate().hz() == 16_000 { dtmf16 } else { dtmf8 };
        self.payload_type = pt;
        self.remote = Some(audio.addr);
        Ok(())
    }

    /// One RTP packet from the network, handed on as it came: into `out`, what it says of
    /// itself and its payload. `false` for anything that is not voice of the stream agreed on
    /// (a DTMF event, another payload type, another sender).
    pub fn receive(&mut self, pkt: &[u8], src: SocketAddr, out: &mut VoicePacket) -> bool {
        let (Some(rem), Some(voice)) = (self.remote, self.voice) else {
            return false;
        };
        if src.ip() != rem.ip() || pkt.len() < 12 || pkt[0] >> 6 != 2 {
            return false;
        }
        let csrc = usize::from(pkt[0] & 0x0F) * 4;
        let mut hdr = 12 + csrc;
        if (pkt[0] & 0x10) != 0 {
            if pkt.len() < hdr + 4 {
                return false;
            }
            hdr += 4 + usize::from(u16::from_be_bytes([pkt[hdr + 2], pkt[hdr + 3]])) * 4;
        }
        let mut end = pkt.len();
        if (pkt[0] & 0x20) != 0 {
            end = end.saturating_sub(usize::from(pkt[end - 1]));
        }
        if hdr >= end || end - hdr > MAX_VOICE_PAYLOAD_BYTES || (pkt[1] & 0x7F) != self.payload_type {
            return false;
        }
        let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
        let ssrc = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);

        if src.port() != rem.port() {
            // Symmetric RTP: follow the port the media really comes from.
            self.remote = Some(src);
            self.rx_seq_init = false;
        }
        // For the summary. A packet that comes behind a later one is passed on like any
        // other: whoever has the call puts it in its place, if its turn has not passed.
        let ahead = seq.wrapping_sub(self.rx_last_seq) as i16;
        if self.rx_seq_init && ssrc == self.rx_ssrc && ahead <= 0 && ahead > -1000 {
            self.rx_late += u32::from(ahead < 0);
        } else {
            if self.rx_seq_init && ssrc == self.rx_ssrc && (2..1000).contains(&ahead) {
                self.rx_lost += (ahead - 1) as u32;
            }
            (self.rx_seq_init, self.rx_ssrc, self.rx_last_seq) = (true, ssrc, seq);
        }
        self.rx_packets += 1;

        out.format = voice.format;
        out.marker = (pkt[1] & 0x80) != 0;
        out.seq = seq;
        out.timestamp = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        out.payload.clear();
        out.payload.extend_from_slice(&pkt[hdr..end]);
        true
    }

    /// Queue an RFC 4733 DTMF digit; it has the line for the following ticks.
    pub fn queue_dtmf(&mut self, digit: char) -> bool {
        let event = match digit {
            '0'..='9' => (digit as u8) - b'0',
            '*' => 10,
            '#' => 11,
            'A'..='D' => 12 + (digit as u8 - b'A'),
            'a'..='d' => 12 + (digit as u8 - b'a'),
            _ => return false,
        };
        if self.dtmf_pt == 0 || self.dtmf_queue.len() >= 16 {
            return false;
        }
        self.dtmf_queue.push_back(event);
        true
    }

    fn write_header(&mut self, out: &mut Vec<u8>, pt: u8, marker: bool, seq: u16, ts: u32) {
        out.clear();
        out.push(0x80);
        out.push((u8::from(marker) << 7) | (pt & 0x7F));
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        self.seq = seq.wrapping_add(1);
        self.tx_packets += 1;
        self.quiet_ticks = 0;
    }

    /// A packet of the voice of whoever has the call, on its way to the network as it came:
    /// the RTP packet into `out`. Its place among its sender's packets and its time are kept
    /// (a packet its sender lost on the way here is a sequence number the far end misses, and
    /// makes up for), in this line's own numbers, which go on whoever sends. `false`: it is
    /// not for the network (it is not of the format agreed on, or a DTMF digit has the line).
    pub fn relay(&mut self, packet: &VoicePacket, out: &mut Vec<u8>) -> bool {
        let Some(voice) = self.voice else {
            return false;
        };
        if packet.format != voice.format || self.dtmf.is_some() || !self.dtmf_queue.is_empty() {
            return false;
        }
        // It follows on from the last one, or a stream starts (anew): at the line's next
        // sequence number, on the line's clock.
        let follows = self.held.and_then(|held| {
            let ahead = packet.seq.wrapping_sub(held.seq);
            let later = packet.timestamp.wrapping_sub(held.timestamp);
            ((1..1000).contains(&ahead) && (1..=10 * voice.format.rate().hz()).contains(&later))
                .then(|| (held.line_seq.wrapping_add(ahead), held.line_ts.wrapping_add(later)))
        });
        let (line_seq, line_ts) = follows.unwrap_or((self.seq, self.ts));
        self.held = Some(Held {
            seq: packet.seq,
            timestamp: packet.timestamp,
            line_seq,
            line_ts,
        });
        self.write_header(out, self.payload_type, packet.marker, line_seq, line_ts);
        out.extend_from_slice(&packet.payload);
        // What the line sends of its own comes after this in time.
        let next = line_ts.wrapping_add(self.step());
        if (next.wrapping_sub(self.ts) as i32) > 0 {
            self.ts = next;
        }
        self.repeating = false;
        if !packet.carries_speech() {
            self.pause.clone_from(&packet.payload);
        }
        true
    }

    /// The line's 20 ms clock ticks. `true`: the line has a packet of its own to send, in
    /// `out`: a DTMF event while a digit is in progress, or, when nothing has gone out for a
    /// while, the pause of whoever has the call once more.
    pub fn tick(&mut self, out: &mut Vec<u8>) -> bool {
        let ts_now = self.ts;
        let step = self.step();
        self.ts = self.ts.wrapping_add(step);

        if self.dtmf.is_none() && self.dtmf_gap == 0 {
            if let Some(event) = self.dtmf_queue.pop_front() {
                self.dtmf = Some(Dtmf {
                    event,
                    step: 0,
                    start_ts: ts_now,
                });
            }
        }
        if let Some(d) = &mut self.dtmf {
            let (event, at, start_ts) = (d.event, d.step, d.start_ts);
            d.step += 1;
            if d.step >= 6 {
                self.dtmf = None;
                self.dtmf_gap = 2;
            }
            // Three packets while the tone grows, then three end packets with the final duration.
            let end = at >= 3;
            let dur = (u32::from(at.min(3) + 1) * step) as u16;
            self.write_header(out, self.dtmf_pt, at == 0, self.seq, start_ts);
            out.extend_from_slice(&[event, (u8::from(end) << 7) | 10, (dur >> 8) as u8, dur as u8]);
            self.held = None;
            return true;
        }
        self.dtmf_gap = self.dtmf_gap.saturating_sub(1);

        self.quiet_ticks += 1;
        let due = if self.repeating { PAUSE_EVERY_TICKS } else { QUIET_AFTER_TICKS };
        if self.pause.is_empty() || self.quiet_ticks < due {
            return false;
        }
        self.write_header(out, self.payload_type, false, self.seq, ts_now);
        out.extend_from_slice(&self.pause);
        (self.repeating, self.held) = (true, None);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::voice::VoiceEncoder;

    const UE: &str = "10.0.0.2:50000";
    const NET: &str = "10.0.0.9:30000";

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// A line that has agreed on `media` with the network at `NET`.
    fn line(media: &str) -> RtpSession {
        let mut ue = RtpSession::new(addr(UE).ip(), addr(UE).port());
        let sdp = format!("v=0\r\no=- 1 1 IN IP4 10.0.0.9\r\ns=-\r\nc=IN IP4 10.0.0.9\r\nt=0 0\r\nm=audio 30000 {media}");
        ue.configure_remote_sdp(sdp.as_bytes()).unwrap();
        ue
    }

    const WB: &str = "RTP/AVP 96 101\r\na=rtpmap:96 AMR-WB/16000/1\r\na=fmtp:96 octet-align=1\r\na=rtpmap:101 telephone-event/16000\r\n";

    /// What an RTP packet says of itself: marker, payload type, sequence number, timestamp.
    fn said(pkt: &[u8]) -> (bool, u8, u16, u32) {
        (
            pkt[1] & 0x80 != 0,
            pkt[1] & 0x7F,
            u16::from_be_bytes([pkt[2], pkt[3]]),
            u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]),
        )
    }

    /// The packets a client makes of `frames` frames of a tone and then `quiet` of silence,
    /// numbered from `seq`: speech, and then the frames of a pause.
    fn client_packets(voice: LineVoice, seq: u16, frames: usize, quiet: usize) -> Vec<VoicePacket> {
        let n = voice.format.rate().samples_per_20ms();
        let mut enc = VoiceEncoder::new(voice);
        let mut packets = Vec::new();
        for i in 0..frames + quiet {
            let pcm: Vec<i16> = (0..n)
                .map(|s| if i < frames { ((s as f64 * 0.17).sin() * 9000.0) as i16 } else { 0 })
                .collect();
            let mut packet = VoicePacket::new(voice.format);
            if let Some(marker) = enc.encode(&pcm, &mut packet.payload) {
                packet.marker = marker;
                packet.seq = seq.wrapping_add(packets.len() as u16);
                packet.timestamp = 1000 + (i * n) as u32;
                packets.push(packet);
            }
        }
        packets
    }

    #[test]
    fn the_far_end_picks_from_what_is_offered_and_the_line_takes_that_up() {
        let ue_addr = addr(UE);
        let mut ue = RtpSession::new(ue_addr.ip(), ue_addr.port());
        let offer = ue.build_offer_sdp();
        assert_eq!(ue.voice, None);

        // The network is offered everything and would pick AMR-WB.
        let mut net = RtpSession::new("10.0.0.9".parse().unwrap(), 30000);
        net.configure_remote_sdp(offer.as_bytes()).unwrap();
        assert_eq!(net.voice, Some(LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0)));
        assert_eq!(net.remote, Some(ue_addr));
        // It answers picking AMR-WB octet-aligned with mode-set 0,1,2.
        let answer = "v=0\r\no=- 1 1 IN IP4 10.0.0.9\r\ns=-\r\nt=0 0\r\n\
                      m=audio 30000 RTP/AVP 96 101\r\nc=IN IP4 10.0.0.9\r\nb=AS:41\r\n\
                      a=rtpmap:96 AMR-WB/16000\r\na=fmtp:96 mode-set=0,1,2; octet-align=1\r\n\
                      a=rtpmap:101 telephone-event/16000\r\na=fmtp:101 0-15\r\na=sendrecv\r\n";
        ue.configure_remote_sdp(answer.as_bytes()).unwrap();
        assert_eq!(ue.voice, Some(LineVoice { format: VoiceFormat::AmrWbOctetAligned, modes: 0b111 }));
        assert_eq!((ue.payload_type, ue.dtmf_pt), (96, 101));
        assert_eq!(ue.remote, Some(addr(NET)));
        assert!(ue.build_answer_sdp().contains("m=audio 50000 RTP/AVP 96 101\r\n"));
        assert!(ue.build_answer_sdp().contains("a=rtpmap:96 AMR-WB/16000/1\r\na=fmtp:96 octet-align=1;"));

        // The other formats, as a network names them.
        for (media, format, pt) in [
            ("RTP/AVP 104\r\na=rtpmap:104 AMR-WB/16000/1\r\n", VoiceFormat::AmrWb, 104),
            ("RTP/AVP 98\r\na=rtpmap:98 AMR/8000/1\r\na=fmtp:98 octet-align=1\r\n", VoiceFormat::AmrOctetAligned, 98),
            ("RTP/AVP 102\r\na=rtpmap:102 AMR/8000\r\na=fmtp:102 mode-set=7\r\n", VoiceFormat::Amr, 102),
            ("RTP/AVP 8\r\n", VoiceFormat::Pcma, 8),
            ("RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n", VoiceFormat::Pcmu, 0),
        ] {
            let ue = line(media);
            assert_eq!((ue.voice.map(|v| v.format), ue.payload_type), (Some(format), pt), "{media}");
        }
        assert_eq!(line("RTP/AVP 102\r\na=rtpmap:102 AMR/8000\r\na=fmtp:102 mode-set=7\r\n").voice.unwrap().modes, 0x80);
        assert!(RtpSession::new(ue_addr.ip(), 1).configure_remote_sdp(b"v=0\r\nm=video 9 RTP/AVP 99\r\n").is_err());
    }

    #[test]
    fn what_the_network_sends_is_handed_on_as_it_came() {
        let mut ue = line(WB);
        let mut out = VoicePacket::new(VoiceFormat::Pcmu);
        let rtp = |pt: u8, marker: bool, seq: u16, ts: u32, payload: &[u8]| {
            let mut pkt = vec![0x80, u8::from(marker) << 7 | pt];
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.extend_from_slice(&ts.to_be_bytes());
            pkt.extend_from_slice(&[1, 2, 3, 4]);
            pkt.extend_from_slice(payload);
            pkt
        };
        assert!(ue.receive(&rtp(96, true, 700, 32_000, &[0xF0, 0x44, 9, 9]), addr(NET), &mut out));
        let handed_on = VoicePacket {
            format: VoiceFormat::AmrWbOctetAligned,
            marker: true,
            seq: 700,
            timestamp: 32_000,
            payload: vec![0xF0, 0x44, 9, 9],
        };
        assert_eq!(out, handed_on);

        // A DTMF event, a packet from a foreign address and one that is no RTP are nothing.
        assert!(!ue.receive(&rtp(101, false, 701, 32_320, &[1, 10, 0, 160]), addr(NET), &mut out));
        assert!(!ue.receive(&rtp(96, false, 701, 32_320, &[0xF0, 0x44]), addr("192.0.2.9:30000"), &mut out));
        assert!(!ue.receive(&[0x80, 96, 0], addr(NET), &mut out));

        // One lost, then one that comes behind a later one: both that came are passed on,
        // and the summary says what happened.
        assert!(ue.receive(&rtp(96, false, 702, 32_640, &[0xF0, 0x44, 2]), addr(NET), &mut out));
        assert!(ue.receive(&rtp(96, false, 701, 32_320, &[0xF0, 0x44, 1]), addr(NET), &mut out));
        assert_eq!((out.seq, out.timestamp, out.payload.as_slice()), (701, 32_320, &[0xF0, 0x44, 1][..]));
        assert_eq!((ue.rx_packets, ue.rx_lost, ue.rx_late), (3, 1, 1));
        // The media comes from another port than the SDP named: that is where to send.
        assert!(ue.receive(&rtp(96, false, 703, 32_960, &[0xF0, 0x44, 3]), addr("10.0.0.9:30044"), &mut out));
        assert_eq!(ue.remote, Some(addr("10.0.0.9:30044")));
    }

    #[test]
    fn what_whoever_has_the_call_sends_goes_to_the_network_in_the_lines_own_numbers() {
        let mut ue = line(WB);
        let voice = ue.voice.unwrap();
        let mut pkt = Vec::new();
        let packets = client_packets(voice, 40_000, 6, 0);

        assert!(ue.relay(&packets[0], &mut pkt));
        let (marker, pt, seq0, ts0) = said(&pkt);
        assert!(marker && pt == 96 && pkt[12..] == packets[0].payload[..]);
        // The third is lost on its way to the node: the far end sees one missing, in time.
        for (i, packet) in packets.iter().enumerate().skip(1).filter(|(i, _)| *i != 2) {
            assert!(ue.relay(packet, &mut pkt));
            assert_eq!(said(&pkt), (false, 96, seq0.wrapping_add(i as u16), ts0.wrapping_add(320 * i as u32)));
        }
        assert_eq!(ue.tx_packets, 5);

        // Another end takes the call, with numbers of its own: the line's go on.
        let other = client_packets(voice, 7, 2, 0);
        assert!(ue.relay(&other[0], &mut pkt));
        let (marker, _, seq, ts) = said(&pkt);
        assert!(marker && seq == seq0.wrapping_add(6) && ts.wrapping_sub(ts0) >= 6 * 320);
        // A packet of another format than the line's is not for the network.
        let stray = VoicePacket { payload: vec![0xD5; 160], ..VoicePacket::new(VoiceFormat::Pcma) };
        assert!(!ue.relay(&stray, &mut pkt));
    }

    #[test]
    fn a_digit_has_the_line_for_six_event_packets() {
        let mut ue = line(WB);
        let voice = ue.voice.unwrap();
        let packets = client_packets(voice, 0, 12, 0);
        let mut pkt = Vec::new();
        assert!(ue.relay(&packets[0], &mut pkt));
        let (_, _, seq0, ts0) = said(&pkt);

        assert!(ue.queue_dtmf('#'));
        assert!(!ue.queue_dtmf('x'));
        let mut seen = Vec::new();
        for (i, packet) in packets[1..7].iter().enumerate() {
            // The voice gives way to the digit, tick for tick.
            assert!(!ue.relay(packet, &mut pkt) || i == 0, "packet {i}");
            assert!(ue.tick(&mut pkt));
            let (marker, pt, seq, ts) = said(&pkt);
            assert_eq!((pt, seq, ts), (101, seq0.wrapping_add(1 + i as u16), ts0.wrapping_add(320)));
            seen.push((marker, pkt[12], pkt[13] >> 7, u16::from_be_bytes([pkt[14], pkt[15]])));
        }
        assert_eq!(
            seen,
            vec![(true, 11, 0, 320), (false, 11, 0, 640), (false, 11, 0, 960), (false, 11, 1, 1280), (false, 11, 1, 1280), (false, 11, 1, 1280)]
        );
        // The voice goes on after it, in the line's numbers and on its clock.
        assert!(!ue.tick(&mut pkt));
        assert!(ue.relay(&packets[8], &mut pkt));
        let (_, pt, seq, ts) = said(&pkt);
        assert_eq!((pt, seq), (96, seq0.wrapping_add(7)));
        assert!(ts.wrapping_sub(ts0) >= 7 * 320);
    }

    #[test]
    fn the_pause_of_whoever_has_the_call_goes_on_when_that_end_goes_quiet() {
        for media in [WB, "RTP/AVP 98\r\na=rtpmap:98 AMR/8000/1\r\n"] {
            let mut ue = line(media);
            let voice = ue.voice.unwrap();
            let mut pkt = Vec::new();
            // It talks, and nothing of its own does the line send, however long it waits.
            let talk = client_packets(voice, 0, 5, 0);
            talk.iter().for_each(|packet| assert!(ue.relay(packet, &mut pkt)));
            assert!((0..100).all(|_| !ue.tick(&mut pkt)), "{media}");

            // It falls silent, sends the frames of a pause, and is gone.
            let pause = client_packets(voice, 5, 5, 40);
            let last = pause.last().unwrap();
            assert!(!last.carries_speech(), "{media}");
            pause.iter().for_each(|packet| assert!(ue.relay(packet, &mut pkt)));
            let (_, _, seq, ts) = said(&pkt);
            // After 400 ms the line says the same again, and then every 160 ms.
            let sent: Vec<usize> = (0..60).filter(|_| ue.tick(&mut pkt)).collect();
            assert_eq!(sent.len(), 1 + (60 - 20) / 8, "{media}");
            assert_eq!(pkt[12..], last.payload[..], "{media}");
            let (marker, pt, seq_now, ts_now) = said(&pkt);
            assert!(!marker && pt == ue.payload_type, "{media}");
            assert_eq!(seq_now, seq.wrapping_add(sent.len() as u16), "{media}");
            assert!(ts_now.wrapping_sub(ts) as i32 > 0, "{media}");

            // It is back: its voice goes out again, and the line holds its peace.
            let back = client_packets(voice, 900, 3, 0);
            back.iter().for_each(|packet| assert!(ue.relay(packet, &mut pkt)));
            assert_eq!(said(&pkt).2, seq_now.wrapping_add(3), "{media}");
            assert!((0..19).all(|_| !ue.tick(&mut pkt)), "{media}");
        }
        // G.711 has no pause to speak of: nothing is repeated.
        let mut g = line("RTP/AVP 8\r\n");
        let mut pkt = Vec::new();
        client_packets(g.voice.unwrap(), 0, 3, 3).iter().for_each(|packet| assert!(g.relay(packet, &mut pkt)));
        assert!((0..100).all(|_| !g.tick(&mut pkt)));
    }
}
