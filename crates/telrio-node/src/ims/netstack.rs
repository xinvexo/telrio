//! Userspace IP host stack for one IMS line: IPv4 / IPv6, TCP, UDP and ICMP echo over a queue
//! of raw IP packets.
//!
//! It is sized for what a line carries — a few kilobytes of SIP per TCP connection and RTP over
//! UDP — not for throughput, and it knows where it sits:
//! - packet sizes follow the line's MTU, and TCP segments additionally leave room for the inner
//!   IMS ESP transform — in both directions, because the MSS we announce is derived from it;
//! - fragments are put back together before that transform is undone (`defrag`);
//! - a datagram for a port nobody listens on is dropped without an ICMP answer, so the tail of
//!   a call's RTP is not answered packet by packet;
//! - buffers grow with what is actually queued; an idle connection holds no memory.
//!
//! The stack never touches the network. The owner moves IP packets between it and a `Link`
//! (`ingest` / `take_tx`) and tells it the time (`poll`).

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::time::{Duration, Instant};

use crate::ims::esp::PacketBuf;

/// Default for the largest IP packet a line exchanges with the IMS network (inner ESP included).
/// Wrapped in an ePDG tunnel it becomes a UDP datagram of at most 1192 payload bytes: within
/// the 1200 any path fit for QUIC carries (RFC 9000 section 14), so it also survives the
/// proxies and tunnels a WAN may consist of. Larger packets are the first thing such a path
/// loses, and it loses them every time they are sent again; signalling and voice gain nothing
/// from them.
pub const DEFAULT_MTU: usize = 1140;
pub const MTU_RANGE: std::ops::RangeInclusive<usize> = 576..=1500;
/// The most transport-mode ESP adds to a packet: SPI and sequence number (8), IV (16), padding
/// and trailer (up to 17), ICV (12).
const ESP_ROOM: usize = 56;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_FRAGMENT: u8 = 44;
const PROTO_ICMP6: u8 = 58;

const POOL_MAX: usize = 16;
const EPHEMERAL: Range<u16> = 49152..61000;

/// RFC 6298 section 2.1.
const INITIAL_RTO: Duration = Duration::from_secs(1);
/// Below RFC 6298's one second, as common stacks set it: signalling is short request/response
/// bursts whose losses only the timer finds.
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(8);
const SYN_RETRIES: u8 = 5;
const DATA_RETRIES: u8 = 8;
/// RFC 6928.
const INITIAL_WINDOW: usize = 10;
/// Without window scaling this is all a peer may have in flight towards us.
const RECV_WINDOW: usize = 65535;
const SEND_BUFFER: usize = 128 * 1024;
const REORDER_MAX: usize = 16;
const MAX_CONNECTIONS: usize = 24;
/// TIME-WAIT after we closed first; a retransmitted FIN arrives within a few timeouts.
const TIME_WAIT: Duration = Duration::from_secs(2);
/// Maximum wait for graceful FIN close on a dropped socket before sending RST.
const LINGER: Duration = Duration::from_secs(5);

const FRAGMENT_DATAGRAMS: usize = 4;
const FRAGMENT_BYTES: usize = 16 * 1024;
const FRAGMENT_TTL: Duration = Duration::from_secs(5);

/* ------------------------------------------------------------------ Diagnostics */

/// Extracted IP header fields used for signaling packet trace logs.
pub struct IpSummary {
    /// TCP (signalling), fragments and anything that is neither UDP nor ESP: the packets worth
    /// a trace line (RTP would drown everything else).
    pub notable: bool,
    pub text: String,
}

/// Summarise an IP packet for the log.
pub fn summarize_ip(ip: &[u8]) -> IpSummary {
    let other = |text: String| IpSummary { notable: true, text };
    let (hdr, proto, src, dst, frag_off, more) = match ip.first().map(|b| b >> 4) {
        Some(4) if ip.len() >= 20 => {
            let fo = u16::from_be_bytes([ip[6], ip[7]]);
            (
                usize::from(ip[0] & 0x0F) * 4,
                ip[9],
                v4_at(ip, 12),
                v4_at(ip, 16),
                usize::from(fo & 0x1FFF) * 8,
                fo & 0x2000 != 0,
            )
        }
        Some(6) if ip.len() >= 40 => (40, ip[6], v6_at(ip, 8), v6_at(ip, 24), 0, false),
        _ => return other(format!("not an IP packet ({} bytes)", ip.len())),
    };
    let frag = if frag_off != 0 || more {
        format!(" fragment@{frag_off}{}", if more { "+" } else { "" })
    } else {
        String::new()
    };
    let l4 = ip.get(hdr..).unwrap_or(&[]);
    if frag_off != 0 {
        return other(format!("{src} > {dst} proto {proto}{frag}, {} bytes", ip.len()));
    }
    let port = |at: usize| u16::from_be_bytes([l4[at], l4[at + 1]]);
    match proto {
        PROTO_TCP if l4.len() >= 20 => {
            let flags: String = [(SYN, 'S'), (FIN, 'F'), (RST, 'R'), (ACK, 'A')]
                .iter()
                .filter(|(bit, _)| l4[13] & bit != 0)
                .map(|&(_, c)| c)
                .collect();
            let data = l4.len().saturating_sub(usize::from(l4[12] >> 4) * 4);
            other(format!(
                "{src}:{} > {dst}:{} TCP [{flags}] seq {} ack {} {data} bytes{frag}",
                port(0),
                port(2),
                u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
                u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]),
            ))
        }
        PROTO_UDP if l4.len() >= 8 => IpSummary {
            notable: !frag.is_empty(),
            text: format!("{src}:{} > {dst}:{} UDP {} bytes{frag}", port(0), port(2), l4.len() - 8),
        },
        50 if l4.len() >= 8 => IpSummary {
            notable: !frag.is_empty(),
            text: format!(
                "{src} > {dst} ESP spi {:08x} seq {}{frag}, {} bytes",
                u32::from_be_bytes([l4[0], l4[1], l4[2], l4[3]]),
                u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
                ip.len()
            ),
        },
        _ => other(format!("{src} > {dst} proto {proto}{frag}, {} bytes", ip.len())),
    }
}

/* ------------------------------------------------------------------ IP */

fn v4_at(b: &[u8], at: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]))
}

fn v6_at(b: &[u8], at: usize) -> IpAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[at..at + 16]);
    IpAddr::V6(Ipv6Addr::from(a))
}

/// One's complement sum of `data` as big-endian 16-bit words, added to `acc`.
fn sum_be(data: &[u8], mut acc: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for p in pairs {
        acc += u32::from(u16::from_be_bytes(*p));
    }
    if let [last] = rest {
        acc += u32::from(*last) << 8;
    }
    acc
}

/// The checksum field's value for a sum: zero when the summed data already carries a valid one.
fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

/// Sum of the TCP / UDP / ICMPv6 pseudo header.
fn pseudo(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    let acc = u32::from(proto) + len as u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum_be(&d.octets(), sum_be(&s.octets(), acc)),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum_be(&d.octets(), sum_be(&s.octets(), acc)),
        _ => acc,
    }
}

struct IpHdr {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    /// Byte range of the L4 header and payload within the IP packet.
    l4: Range<usize>,
}

/// Read the IP header of a whole (unfragmented) packet.
fn parse_ip(pkt: &[u8]) -> Option<IpHdr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            let fragment = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF != 0;
            if ihl < 20 || total < ihl || total > pkt.len() || fragment || fold(sum_be(&pkt[..ihl], 0)) != 0 {
                return None;
            }
            Some(IpHdr {
                src: v4_at(pkt, 12),
                dst: v4_at(pkt, 16),
                proto: pkt[9],
                l4: ihl..total,
            })
        }
        6 if pkt.len() >= 40 => {
            let end = 40 + usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            (end <= pkt.len()).then(|| IpHdr {
                src: v6_at(pkt, 8),
                dst: v6_at(pkt, 24),
                proto: pkt[6],
                l4: 40..end,
            })
        }
        _ => None,
    }
}

/// The sending side: builds IP packets from our address and queues them for the link.
struct Wire {
    local: IpAddr,
    out: VecDeque<PacketBuf>,
    pool: Vec<PacketBuf>,
    ip_id: u16,
}

impl Wire {
    fn alloc(&mut self) -> PacketBuf {
        let mut p = self.pool.pop().unwrap_or_default();
        p.reset();
        p
    }

    fn recycle(&mut self, pkt: PacketBuf) {
        if self.pool.len() < POOL_MAX {
            self.pool.push(pkt);
        }
    }

    /// Queue a packet to `dst`. `fill` writes the `l4_len` transport bytes (zeroed beforehand)
    /// and leaves the checksum field at `csum_at` alone.
    fn send(&mut self, dst: IpAddr, proto: u8, l4_len: usize, csum_at: usize, fill: impl FnOnce(&mut [u8])) {
        if self.local.is_ipv4() != dst.is_ipv4() {
            return;
        }
        let ip_len = if self.local.is_ipv4() { 20 } else { 40 };
        let mut p = self.alloc();
        p.resize(ip_len + l4_len);
        let b = p.bytes_mut();
        match (self.local, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                self.ip_id = self.ip_id.wrapping_add(1);
                b[0] = 0x45;
                b[2..4].copy_from_slice(&((ip_len + l4_len) as u16).to_be_bytes());
                b[4..6].copy_from_slice(&self.ip_id.to_be_bytes());
                b[6] = 0x40; // don't fragment
                b[8] = 64;
                b[9] = proto;
                b[12..16].copy_from_slice(&s.octets());
                b[16..20].copy_from_slice(&d.octets());
                let csum = fold(sum_be(&b[..20], 0));
                b[10..12].copy_from_slice(&csum.to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                b[0] = 0x60;
                b[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
                b[6] = proto;
                b[7] = 64;
                b[8..24].copy_from_slice(&s.octets());
                b[24..40].copy_from_slice(&d.octets());
            }
            _ => {}
        }
        let l4 = &mut b[ip_len..];
        fill(l4);
        let acc = if proto == PROTO_ICMP { 0 } else { pseudo(self.local, dst, proto, l4_len) };
        let mut csum = fold(sum_be(l4, acc));
        if proto == PROTO_UDP && csum == 0 {
            csum = 0xFFFF; // zero means "no checksum" in UDP
        }
        l4[csum_at..csum_at + 2].copy_from_slice(&csum.to_be_bytes());
        self.out.push_back(p);
    }
}

/* ------------------------------------------------------------------ Fragment reassembly */

struct Partial {
    /// Source, destination, upper-layer protocol and fragment identification.
    key: (IpAddr, IpAddr, u8, u32),
    /// IP header of the whole datagram, taken from the fragment at offset zero.
    head: Vec<u8>,
    data: Vec<u8>,
    /// Byte ranges of `data` received so far.
    have: Vec<(usize, usize)>,
    /// Payload length, known once the last fragment arrived.
    total: Option<usize>,
    expires: Instant,
}

struct Fragment<'a> {
    key: (IpAddr, IpAddr, u8, u32),
    /// The unfragmented datagram's IP header, as this fragment would carry it.
    head: Vec<u8>,
    offset: usize,
    more: bool,
    payload: &'a [u8],
}

/// `None` for a whole packet (or one too mangled to tell).
fn parse_fragment(b: &[u8]) -> Option<Fragment<'_>> {
    match b.first()? >> 4 {
        4 if b.len() >= 20 => {
            let ihl = usize::from(b[0] & 0x0F) * 4;
            let total = usize::from(u16::from_be_bytes([b[2], b[3]]));
            let fo = u16::from_be_bytes([b[6], b[7]]);
            let (offset, more) = (usize::from(fo & 0x1FFF) * 8, fo & 0x2000 != 0);
            if (offset == 0 && !more) || ihl < 20 || total < ihl || total > b.len() {
                return None;
            }
            let id = u32::from(u16::from_be_bytes([b[4], b[5]]));
            Some(Fragment {
                key: (v4_at(b, 12), v4_at(b, 16), b[9], id),
                head: b[..ihl].to_vec(),
                offset,
                more,
                payload: &b[ihl..total],
            })
        }
        6 if b.len() >= 48 && b[6] == PROTO_FRAGMENT => {
            let end = 40 + usize::from(u16::from_be_bytes([b[4], b[5]]));
            if end > b.len() || end < 48 {
                return None;
            }
            let of = u16::from_be_bytes([b[42], b[43]]);
            let id = u32::from_be_bytes([b[44], b[45], b[46], b[47]]);
            let mut head = b[..40].to_vec();
            head[6] = b[40];
            Some(Fragment {
                key: (v6_at(b, 8), v6_at(b, 24), b[40], id),
                head,
                offset: usize::from(of >> 3) * 8,
                more: of & 1 != 0,
                payload: &b[48..end],
            })
        }
        _ => None,
    }
}

/* ------------------------------------------------------------------ TCP */

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// A sequence number: arithmetic modulo 2^32, ordered within half the number space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Seq(u32);

impl Seq {
    fn add(self, n: usize) -> Self {
        Self(self.0.wrapping_add(n as u32))
    }

    /// Signed distance from `earlier` to `self`.
    fn since(self, earlier: Self) -> i32 {
        self.0.wrapping_sub(earlier.0) as i32
    }
}

struct Segment<'a> {
    sport: u16,
    dport: u16,
    seq: Seq,
    ack: Seq,
    flags: u8,
    window: usize,
    mss: Option<usize>,
    data: &'a [u8],
}

fn parse_tcp(l4: &[u8]) -> Option<Segment<'_>> {
    if l4.len() < 20 {
        return None;
    }
    let hdr = usize::from(l4[12] >> 4) * 4;
    if hdr < 20 || hdr > l4.len() {
        return None;
    }
    let mut mss = None;
    let mut opts = &l4[20..hdr];
    while let Some(&kind) = opts.first() {
        match kind {
            0 => break,
            1 => opts = &opts[1..],
            _ => {
                let len = usize::from(*opts.get(1)?);
                if len < 2 || len > opts.len() {
                    return None;
                }
                if kind == 2 && len == 4 {
                    mss = Some(usize::from(u16::from_be_bytes([opts[2], opts[3]])));
                }
                opts = &opts[len..];
            }
        }
    }
    Some(Segment {
        sport: u16::from_be_bytes([l4[0], l4[1]]),
        dport: u16::from_be_bytes([l4[2], l4[3]]),
        seq: Seq(u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]])),
        ack: Seq(u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]])),
        flags: l4[13],
        window: usize::from(u16::from_be_bytes([l4[14], l4[15]])),
        mss,
        data: &l4[hdr..],
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_tcp(
    wire: &mut Wire,
    local_port: u16,
    remote: SocketAddr,
    seq: Seq,
    ack: Option<Seq>,
    flags: u8,
    window: usize,
    mss: Option<usize>,
    data: &[u8],
) {
    let hdr = if mss.is_some() { 24 } else { 20 };
    wire.send(remote.ip(), PROTO_TCP, hdr + data.len(), 16, |l4| {
        l4[0..2].copy_from_slice(&local_port.to_be_bytes());
        l4[2..4].copy_from_slice(&remote.port().to_be_bytes());
        l4[4..8].copy_from_slice(&seq.0.to_be_bytes());
        l4[8..12].copy_from_slice(&ack.map_or(0, |a| a.0).to_be_bytes());
        l4[12] = ((hdr / 4) as u8) << 4;
        l4[13] = flags | if ack.is_some() { ACK } else { 0 };
        l4[14..16].copy_from_slice(&(window.min(RECV_WINDOW) as u16).to_be_bytes());
        if let Some(m) = mss {
            l4[20] = 2;
            l4[21] = 4;
            l4[22..24].copy_from_slice(&(m as u16).to_be_bytes());
        }
        l4[hdr..].copy_from_slice(data);
    });
}

/// Refuse a segment that belongs to no connection (RFC 9293 section 3.10.7.1).
fn reset_reply(wire: &mut Wire, local_port: u16, remote: SocketAddr, seg: &Segment) {
    if seg.flags & ACK != 0 {
        emit_tcp(wire, local_port, remote, seg.ack, None, RST, 0, None, &[]);
    } else {
        let len = seg.data.len() + usize::from(seg.flags & SYN != 0) + usize::from(seg.flags & FIN != 0);
        emit_tcp(wire, local_port, remote, Seq(0), Some(seg.seq.add(len)), RST, 0, None, &[]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    SynSent,
    SynReceived,
    Established,
    /// We closed; our FIN is not acknowledged yet.
    FinWait1,
    FinWait2,
    /// The peer closed; the application has not yet.
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

impl State {
    fn synchronized(self) -> bool {
        !matches!(self, Self::SynSent | Self::SynReceived | Self::Closed)
    }

    fn receives(self) -> bool {
        matches!(self, Self::Established | Self::FinWait1 | Self::FinWait2)
    }

    /// The peer will send nothing more on this connection.
    fn peer_done(self) -> bool {
        matches!(
            self,
            Self::CloseWait | Self::Closing | Self::LastAck | Self::TimeWait | Self::Closed
        )
    }
}

/// One TCP connection (RFC 9293), with RFC 6298 retransmission and a Reno congestion window.
/// Loss recovery is go-back-N: flows here are a handful of segments, so there is nothing a
/// selective scheme would save.
struct Tcb {
    id: u32,
    local_port: u16,
    remote: SocketAddr,
    state: State,
    /// Opened by the peer and not yet handed to the application.
    pending_accept: bool,
    /// Dropped by the application: the close finishes on its own, then the entry goes away.
    orphan: bool,
    linger_until: Option<Instant>,
    time_wait_until: Option<Instant>,

    snd_una: Seq,
    snd_nxt: Seq,
    /// Highest sequence number ever sent (`snd_nxt` steps back to retransmit).
    snd_max: Seq,
    snd_wnd: usize,
    /// Largest segment we send, and the one we ask the peer to send at most.
    mss: usize,
    offered_mss: usize,
    /// Unacknowledged and unsent bytes; `tx[0]` has sequence number `tx_seq`.
    tx: Vec<u8>,
    tx_seq: Seq,
    /// Nothing follows `tx`: our FIN goes out after its last byte.
    closing: bool,
    cwnd: usize,
    ssthresh: usize,
    dup_acks: u8,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    /// A segment being timed for the round-trip estimate: its end, and when it left.
    timed: Option<(Seq, Instant)>,
    /// Retransmission timer; with nothing in flight it is the zero-window persist timer.
    retx_at: Option<Instant>,
    retries: u8,
    probe: bool,

    rcv_nxt: Seq,
    rx: Vec<u8>,
    /// Segments that arrived ahead of `rcv_nxt`.
    ahead: Vec<(Seq, Vec<u8>)>,
    ack_due: bool,
}

impl Tcb {
    fn new(id: u32, local_port: u16, remote: SocketAddr, state: State, iss: Seq, mss: usize) -> Self {
        Self {
            id,
            local_port,
            remote,
            state,
            pending_accept: false,
            orphan: false,
            linger_until: None,
            time_wait_until: None,
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            snd_wnd: 0,
            mss,
            offered_mss: mss,
            tx: Vec::new(),
            tx_seq: iss.add(1),
            closing: false,
            cwnd: INITIAL_WINDOW * mss,
            ssthresh: usize::MAX,
            dup_acks: 0,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: INITIAL_RTO,
            timed: None,
            retx_at: None,
            retries: 0,
            probe: false,
            rcv_nxt: Seq(0),
            rx: Vec::new(),
            ahead: Vec::new(),
            ack_due: false,
        }
    }

    fn rcv_wnd(&self) -> usize {
        let held = self.rx.len() + self.ahead.iter().map(|(_, d)| d.len()).sum::<usize>();
        RECV_WINDOW.saturating_sub(held)
    }

    /// The peer's MSS option, or RFC 9293's default when it sent none.
    fn adopt_peer_mss(&mut self, mss: Option<usize>) {
        let default = if self.remote.is_ipv4() { 536 } else { 1220 };
        self.mss = self.mss.min(mss.unwrap_or(default).max(64));
    }

    fn fin_acked(&self) -> bool {
        self.closing && self.snd_una.since(self.tx_seq.add(self.tx.len())) > 0
    }

    fn rtt_sample(&mut self, r: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(s) => {
                self.rttvar = (self.rttvar * 3 + s.abs_diff(r)) / 4;
                self.srtt = Some((s * 7 + r) / 8);
            }
        }
    }

    fn computed_rto(&self) -> Duration {
        match self.srtt {
            Some(s) => (s + (self.rttvar * 4).max(Duration::from_millis(1))).clamp(MIN_RTO, MAX_RTO),
            None => INITIAL_RTO,
        }
    }

    /// Send again from the first unacknowledged byte with a window of `cwnd`.
    fn go_back(&mut self, cwnd: usize) {
        let flight = self.snd_max.since(self.snd_una).max(0) as usize;
        self.ssthresh = (flight / 2).max(2 * self.mss);
        self.cwnd = cwnd;
        self.snd_nxt = self.snd_una;
        self.timed = None;
        self.dup_acks = 0;
    }

    fn handshake_done(&mut self, seg: &Segment, now: Instant) {
        self.snd_una = seg.ack;
        self.snd_wnd = seg.window;
        self.retx_at = None;
        self.retries = 0;
        if let Some((_, at)) = self.timed.take() {
            self.rtt_sample(now.saturating_duration_since(at));
        }
        self.rto = self.computed_rto();
        self.cwnd = INITIAL_WINDOW * self.mss;
        self.state = State::Established;
    }

    fn on_acked(&mut self, ack: Seq, now: Instant) {
        let newly = ack.since(self.snd_una) as usize;
        self.snd_una = ack;
        if self.snd_nxt.since(ack) < 0 {
            self.snd_nxt = ack;
        }
        let data = (ack.since(self.tx_seq).max(0) as usize).min(self.tx.len());
        self.tx.drain(..data);
        self.tx_seq = self.tx_seq.add(data);
        if let Some((end, at)) = self.timed {
            if ack.since(end) >= 0 {
                self.timed = None;
                self.rtt_sample(now.saturating_duration_since(at));
            }
        }
        self.retries = 0;
        self.dup_acks = 0;
        self.rto = self.computed_rto();
        self.cwnd += if self.cwnd < self.ssthresh {
            newly.min(self.mss)
        } else {
            (self.mss * self.mss / self.cwnd).max(1)
        };
        self.retx_at = (self.snd_una != self.snd_nxt).then(|| now + self.rto);
        if self.fin_acked() {
            match self.state {
                State::FinWait1 => self.state = State::FinWait2,
                State::Closing => {
                    self.time_wait_until = Some(now + TIME_WAIT);
                    self.state = State::TimeWait;
                }
                State::LastAck => self.state = State::Closed,
                _ => {}
            }
        }
    }

    fn on_data(&mut self, seq: Seq, data: &[u8]) {
        let before = self.rcv_nxt.since(seq);
        let (seq, data) = if before > 0 {
            match data.get(before as usize..) {
                Some(rest) if !rest.is_empty() => (self.rcv_nxt, rest),
                _ => return,
            }
        } else {
            (seq, data)
        };
        if seq != self.rcv_nxt {
            let known = self.ahead.iter().any(|(s, d)| *s == seq && d.len() >= data.len());
            if !known && self.ahead.len() < REORDER_MAX && data.len() <= self.rcv_wnd() {
                self.ahead.push((seq, data.to_vec()));
            }
            return;
        }
        let take = data.len().min(self.rcv_wnd());
        self.deliver(&data[..take]);
        // Drain any buffered out-of-order segments that are now contiguous.
        while let Some(i) = self.ahead.iter().position(|(s, _)| self.rcv_nxt.since(*s) >= 0) {
            let (s, d) = self.ahead.swap_remove(i);
            if let Some(rest) = d.get(self.rcv_nxt.since(s) as usize..) {
                self.deliver(rest);
            }
        }
    }

    fn deliver(&mut self, data: &[u8]) {
        if !self.orphan {
            self.rx.extend_from_slice(data);
        }
        self.rcv_nxt = self.rcv_nxt.add(data.len());
    }

    fn on_segment(&mut self, seg: &Segment, wire: &mut Wire, now: Instant) {
        if self.state == State::SynSent {
            let acks_syn = seg.flags & ACK != 0 && seg.ack == self.snd_una.add(1);
            if seg.flags & ACK != 0 && !acks_syn {
                // An answer to some earlier connection on these ports: clear it out of the way.
                if seg.flags & RST == 0 {
                    reset_reply(wire, self.local_port, self.remote, seg);
                }
            } else if seg.flags & RST != 0 {
                if acks_syn {
                    self.state = State::Closed;
                }
            } else if seg.flags & SYN != 0 && acks_syn {
                self.rcv_nxt = seg.seq.add(1);
                self.adopt_peer_mss(seg.mss);
                self.handshake_done(seg, now);
                self.ack_due = true;
            }
            return;
        }

        let rel = seg.seq.since(self.rcv_nxt);
        let window = self.rcv_wnd() as i32;
        if seg.flags & RST != 0 {
            // RFC 5961: only an exactly placed reset is believed.
            if rel == 0 {
                self.state = State::Closed;
            } else if rel > 0 && rel < window {
                self.ack_due = true;
            }
            return;
        }
        if seg.flags & SYN != 0 {
            if self.state == State::SynReceived && rel == -1 {
                self.snd_nxt = self.snd_una; // our SYN|ACK got lost
            } else {
                self.ack_due = true;
            }
            return;
        }
        if seg.flags & ACK == 0 {
            return;
        }
        if rel > window {
            self.ack_due = true;
            return;
        }

        if self.state == State::SynReceived {
            if seg.ack != self.snd_una.add(1) {
                return reset_reply(wire, self.local_port, self.remote, seg);
            }
            self.handshake_done(seg, now);
        } else {
            if seg.ack.since(self.snd_max) > 0 {
                self.ack_due = true;
                return;
            }
            let acked = seg.ack.since(self.snd_una);
            if acked > 0 {
                self.on_acked(seg.ack, now);
            } else if acked == 0
                && seg.data.is_empty()
                && seg.flags & FIN == 0
                && seg.window == self.snd_wnd
                && self.snd_max != self.snd_una
            {
                self.dup_acks += 1;
                if self.dup_acks == 3 {
                    self.go_back(self.mss);
                    self.cwnd = self.ssthresh;
                }
            }
            if acked >= 0 {
                self.snd_wnd = seg.window;
            }
        }

        if !seg.data.is_empty() {
            if self.state.receives() {
                self.on_data(seg.seq, seg.data);
            }
            self.ack_due = true;
        } else if rel < 0 {
            self.ack_due = true; // keep-alive probe, or a FIN sent again
        }
        if seg.flags & FIN != 0 && self.state.receives() && seg.seq.add(seg.data.len()) == self.rcv_nxt {
            self.rcv_nxt = self.rcv_nxt.add(1);
            self.ack_due = true;
            self.state = match self.state {
                State::Established => State::CloseWait,
                State::FinWait1 if !self.fin_acked() => State::Closing,
                _ => {
                    self.time_wait_until = Some(now + TIME_WAIT);
                    State::TimeWait
                }
            };
        }
    }

    fn on_timer(&mut self, wire: &mut Wire, now: Instant) {
        if self.state == State::Closed {
            return;
        }
        if self.time_wait_until.is_some_and(|t| now >= t) {
            self.state = State::Closed;
            return;
        }
        if self.orphan && now >= *self.linger_until.get_or_insert(now + LINGER) {
            if self.state != State::TimeWait {
                let (seq, ack) = (self.snd_max, Some(self.rcv_nxt));
                emit_tcp(wire, self.local_port, self.remote, seq, ack, RST, 0, None, &[]);
            }
            self.state = State::Closed;
            return;
        }
        if !self.retx_at.is_some_and(|t| now >= t) {
            return;
        }
        self.retx_at = None;
        if self.state.synchronized() && self.snd_nxt == self.snd_una {
            self.probe = true; // nothing in flight: the peer's window is closed
            return;
        }
        let limit = if self.state.synchronized() { DATA_RETRIES } else { SYN_RETRIES };
        if self.retries >= limit {
            self.state = State::Closed;
            return;
        }
        self.retries += 1;
        self.rto = (self.rto * 2).min(MAX_RTO);
        self.go_back(self.mss);
    }

    /// Send what may go out now: the handshake, new or repeated data, our FIN, a due ACK.
    fn output(&mut self, wire: &mut Wire, now: Instant) {
        match self.state {
            State::Closed => return,
            State::SynSent | State::SynReceived => {
                if self.snd_nxt == self.snd_una {
                    let ack = (self.state == State::SynReceived).then_some(self.rcv_nxt);
                    let (wnd, mss) = (self.rcv_wnd(), Some(self.offered_mss));
                    emit_tcp(wire, self.local_port, self.remote, self.snd_una, ack, SYN, wnd, mss, &[]);
                    self.snd_nxt = self.snd_una.add(1);
                    self.snd_max = self.snd_nxt;
                    if self.retries == 0 {
                        self.timed = Some((self.snd_nxt, now));
                    }
                    self.retx_at = Some(now + self.rto);
                }
                self.ack_due = false;
                return;
            }
            _ => {}
        }

        let mut sent = false;
        loop {
            let off = self.snd_nxt.since(self.tx_seq).max(0) as usize;
            if off > self.tx.len() {
                break; // our FIN is out
            }
            let unsent = self.tx.len() - off;
            let flight = self.snd_nxt.since(self.snd_una).max(0) as usize;
            let peer = if self.probe { self.snd_wnd.max(1) } else { self.snd_wnd };
            let len = unsent.min(self.mss).min(self.cwnd.min(peer).saturating_sub(flight));
            let fin = self.closing && len == unsent;
            if len == 0 && !fin {
                break;
            }
            let flags = if fin { FIN } else { 0 } | if len > 0 && len == unsent { PSH } else { 0 };
            let wnd = self.rcv_wnd();
            emit_tcp(
                wire,
                self.local_port,
                self.remote,
                self.snd_nxt,
                Some(self.rcv_nxt),
                flags,
                wnd,
                None,
                &self.tx[off..off + len],
            );
            let fresh = self.snd_nxt == self.snd_max;
            self.snd_nxt = self.snd_nxt.add(len + usize::from(fin));
            if self.snd_nxt.since(self.snd_max) > 0 {
                self.snd_max = self.snd_nxt;
            }
            if fresh && self.timed.is_none() {
                self.timed = Some((self.snd_nxt, now));
            }
            self.retx_at.get_or_insert(now + self.rto);
            sent = true;
            if fin {
                break;
            }
        }
        self.probe = false;
        if self.ack_due && !sent {
            let (seq, ack, wnd) = (self.snd_max, Some(self.rcv_nxt), self.rcv_wnd());
            emit_tcp(wire, self.local_port, self.remote, seq, ack, 0, wnd, None, &[]);
        }
        self.ack_due = false;

        // Data waiting behind a closed window is probed when this timer runs out.
        let waiting = self.tx.len() > self.snd_nxt.since(self.tx_seq).max(0) as usize;
        if waiting && self.snd_wnd == 0 && self.retx_at.is_none() {
            self.retx_at = Some(now + self.rto);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        [self.retx_at, self.time_wait_until, self.linger_until]
            .into_iter()
            .flatten()
            .min()
    }
}

/* ------------------------------------------------------------------ Sockets */

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcpId(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpId(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpStatus {
    Connecting,
    Up,
    /// Reset, timed out, or closed by the peer. Buffered data may still be readable.
    Down,
}

struct UdpSocket {
    id: u32,
    port: u16,
    /// Received datagrams, still in the packet they arrived in.
    rx: VecDeque<(SocketAddr, PacketBuf, Range<usize>)>,
    slots: usize,
}

pub struct NetStack {
    wire: Wire,
    inbox: VecDeque<PacketBuf>,
    tcbs: Vec<Tcb>,
    /// `(port, connections that may wait to be accepted)`.
    listeners: Vec<(u16, usize)>,
    udp: Vec<UdpSocket>,
    partials: Vec<Partial>,
    /// Largest TCP segment that, with ESP around it, still fits the line's MTU.
    mss: usize,
    next_id: u32,
    next_ephemeral: u16,
}

impl NetStack {
    /// `local` is the single address of this host; every destination is reached over the link,
    /// which carries IP packets of up to `mtu` bytes.
    pub fn new(local: IpAddr, mtu: usize) -> Self {
        let ip_overhead = if local.is_ipv4() { 20 } else { 40 };
        let mtu = mtu.clamp(*MTU_RANGE.start(), *MTU_RANGE.end());
        Self {
            wire: Wire {
                local,
                out: VecDeque::with_capacity(16),
                pool: Vec::with_capacity(POOL_MAX),
                ip_id: telrio_proto::random::random(),
            },
            inbox: VecDeque::with_capacity(16),
            tcbs: Vec::new(),
            listeners: Vec::new(),
            udp: Vec::new(),
            partials: Vec::new(),
            mss: mtu - ESP_ROOM - ip_overhead - 20,
            next_id: 1,
            next_ephemeral: EPHEMERAL.start + telrio_proto::random::random::<u16>() % (EPHEMERAL.end - EPHEMERAL.start),
        }
    }

    pub fn local_ip(&self) -> IpAddr {
        self.wire.local
    }

    /* ---- packet plane ---- */

    /// A cleared buffer for the link to receive into.
    pub fn alloc(&mut self) -> PacketBuf {
        self.wire.alloc()
    }

    pub fn recycle(&mut self, pkt: PacketBuf) {
        self.wire.recycle(pkt);
    }

    /// Pass a whole packet through; collect fragments and hand back the datagram they form
    /// once it is complete. Runs on packets as the link delivers them, before any ESP is undone.
    pub fn defrag(&mut self, pkt: PacketBuf, now: Instant) -> Option<PacketBuf> {
        let Some(frag) = parse_fragment(pkt.bytes()) else {
            return Some(pkt);
        };
        self.partials.retain(|p| now < p.expires);
        let end = frag.offset + frag.payload.len();
        let known = self.partials.iter().position(|p| p.key == frag.key);
        if known.is_none() && self.partials.len() < FRAGMENT_DATAGRAMS {
            self.partials.push(Partial {
                key: frag.key,
                head: Vec::new(),
                data: Vec::new(),
                have: Vec::new(),
                total: None,
                expires: now + FRAGMENT_TTL,
            });
        }
        let mut whole = None;
        if let Some(i) = self
            .partials
            .iter()
            .position(|p| p.key == frag.key)
            .filter(|_| end <= FRAGMENT_BYTES)
        {
            let p = &mut self.partials[i];
            if p.data.len() < end {
                p.data.resize(end, 0);
            }
            p.data[frag.offset..end].copy_from_slice(frag.payload);
            if frag.offset == 0 {
                p.head = frag.head;
            }
            if !frag.more {
                p.total = Some(end);
            }
            p.have.push((frag.offset, end));
            p.have.sort_unstable();
            let mut covered = 0;
            for &(s, e) in &p.have {
                if s > covered {
                    break;
                }
                covered = covered.max(e);
            }
            if p.total == Some(covered) && !p.head.is_empty() {
                let mut done = self.partials.swap_remove(i);
                let total = done.data.len();
                let head = &mut done.head;
                if head[0] >> 4 == 4 {
                    let len = (head.len() + total) as u16;
                    head[2..4].copy_from_slice(&len.to_be_bytes());
                    head[6..8].fill(0);
                    head[10..12].fill(0);
                    let csum = fold(sum_be(head, 0));
                    head[10..12].copy_from_slice(&csum.to_be_bytes());
                } else {
                    head[4..6].copy_from_slice(&(total as u16).to_be_bytes());
                }
                let mut out = self.wire.alloc();
                out.extend(&done.head);
                out.extend(&done.data);
                whole = Some(out);
            }
        }
        self.wire.recycle(pkt);
        whole
    }

    /// Queue an inbound plain IP packet; `poll` processes it.
    pub fn ingest(&mut self, pkt: PacketBuf) {
        self.inbox.push_back(pkt);
    }

    /// Next outbound IP packet produced by the stack.
    pub fn take_tx(&mut self) -> Option<PacketBuf> {
        self.wire.out.pop_front()
    }

    /// Process what arrived, run the timers and send what is due.
    pub fn poll(&mut self, now: Instant) {
        while let Some(pkt) = self.inbox.pop_front() {
            self.input(pkt, now);
        }
        for t in &mut self.tcbs {
            t.on_timer(&mut self.wire, now);
            t.output(&mut self.wire, now);
        }
        self.tcbs
            .retain(|t| t.state != State::Closed || !(t.orphan || t.pending_accept));
    }

    /// When `poll` is next needed if nothing arrives first.
    pub fn poll_at(&self) -> Option<Instant> {
        self.tcbs.iter().filter_map(Tcb::deadline).min()
    }

    fn input(&mut self, pkt: PacketBuf, now: Instant) {
        let Some(ip) = parse_ip(pkt.bytes()).filter(|ip| ip.dst == self.wire.local) else {
            return self.wire.recycle(pkt);
        };
        match ip.proto {
            PROTO_UDP => return self.udp_input(pkt, &ip),
            PROTO_TCP => self.tcp_input(&pkt.bytes()[ip.l4.clone()], ip.src, now),
            PROTO_ICMP | PROTO_ICMP6 => self.icmp_input(&pkt.bytes()[ip.l4.clone()], &ip),
            _ => {}
        }
        self.wire.recycle(pkt);
    }

    /// Answer echo requests; everything else ICMP tells us is covered by timers.
    fn icmp_input(&mut self, msg: &[u8], ip: &IpHdr) {
        let (request, reply, acc) = if ip.proto == PROTO_ICMP {
            (8, 0, 0)
        } else {
            (128, 129, pseudo(ip.src, ip.dst, PROTO_ICMP6, msg.len()))
        };
        if msg.len() < 8 || msg[0] != request || fold(sum_be(msg, acc)) != 0 {
            return;
        }
        self.wire.send(ip.src, ip.proto, msg.len(), 2, |l4| {
            l4.copy_from_slice(msg);
            l4[0] = reply;
            l4[2..4].fill(0);
        });
    }

    /* ---- TCP ---- */

    fn find(&self, local_port: u16, remote: SocketAddr) -> Option<usize> {
        self.tcbs
            .iter()
            .position(|t| t.local_port == local_port && t.remote == remote && t.state != State::Closed)
    }

    fn tcb(&mut self, id: TcpId) -> Option<&mut Tcb> {
        self.tcbs.iter_mut().find(|t| t.id == id.0)
    }

    fn tcp_input(&mut self, l4: &[u8], src: IpAddr, now: Instant) {
        if fold(sum_be(l4, pseudo(src, self.wire.local, PROTO_TCP, l4.len()))) != 0 {
            return;
        }
        let Some(seg) = parse_tcp(l4) else {
            return;
        };
        let remote = SocketAddr::new(src, seg.sport);
        let opening = seg.flags & (SYN | ACK | RST) == SYN;
        if let Some(i) = self.find(seg.dport, remote) {
            let t = &mut self.tcbs[i];
            // A new SYN on ports whose connection the peer has finished with replaces it.
            if !(opening && t.state.peer_done() && seg.seq.since(t.rcv_nxt) > 0) {
                return t.on_segment(&seg, &mut self.wire, now);
            }
            t.state = State::Closed;
        }
        if opening {
            if let Some(&(_, backlog)) = self.listeners.iter().find(|l| l.0 == seg.dport) {
                let waiting = self
                    .tcbs
                    .iter()
                    .filter(|t| t.pending_accept && t.local_port == seg.dport)
                    .count();
                if waiting < backlog && self.tcbs.len() < MAX_CONNECTIONS {
                    let id = self.next_id;
                    self.next_id += 1;
                    let iss = Seq(telrio_proto::random::random());
                    let mut t = Tcb::new(id, seg.dport, remote, State::SynReceived, iss, self.mss);
                    t.pending_accept = true;
                    t.rcv_nxt = seg.seq.add(1);
                    t.snd_wnd = seg.window;
                    t.adopt_peer_mss(seg.mss);
                    self.tcbs.push(t);
                }
                return; // over the limit the peer simply tries again
            }
        }
        if seg.flags & RST == 0 {
            reset_reply(&mut self.wire, seg.dport, remote, &seg);
        }
    }

    fn port_in_use(&self, port: u16) -> bool {
        self.tcbs.iter().any(|t| t.local_port == port)
            || self.listeners.iter().any(|l| l.0 == port)
            || self.udp.iter().any(|u| u.port == port)
    }

    fn ephemeral_port(&mut self) -> u16 {
        for _ in EPHEMERAL {
            let p = self.next_ephemeral;
            self.next_ephemeral = if p + 1 >= EPHEMERAL.end { EPHEMERAL.start } else { p + 1 };
            if !self.port_in_use(p) {
                return p;
            }
        }
        self.next_ephemeral
    }

    /// Start an active open from `local_port` (`0` = ephemeral). Returns the socket and its port.
    pub fn tcp_connect(&mut self, local_port: u16, remote: SocketAddr) -> Result<(TcpId, u16), String> {
        if remote.is_ipv4() != self.wire.local.is_ipv4() {
            return Err(format!("TCP connect {remote}: address family mismatch"));
        }
        let port = if local_port == 0 { self.ephemeral_port() } else { local_port };
        let mut iss = Seq(telrio_proto::random::random());
        if let Some(i) = self.find(port, remote) {
            let old = &mut self.tcbs[i];
            if !old.orphan {
                return Err(format!("TCP connect {remote}: port {port} is already connected to it"));
            }
            // Reopening the same ports: end what is left of the old connection for the peer
            // too, and start beyond its sequence numbers, so a peer still holding it in
            // TIME-WAIT takes the SYN as a new one.
            if old.state.synchronized() && old.state != State::TimeWait {
                let (seq, ack) = (old.snd_max, Some(old.rcv_nxt));
                emit_tcp(&mut self.wire, port, remote, seq, ack, RST, 0, None, &[]);
            }
            iss = old.snd_max.add(0x1_0000 + usize::from(telrio_proto::random::random::<u16>()));
            old.state = State::Closed;
        }
        if self.tcbs.len() >= MAX_CONNECTIONS {
            return Err(format!("TCP connect {remote}: too many connections"));
        }
        let id = self.next_id;
        self.next_id += 1;
        self.tcbs
            .push(Tcb::new(id, port, remote, State::SynSent, iss, self.mss));
        Ok((TcpId(id), port))
    }

    /// Accept connections to `port`; at most `backlog` wait for `tcp_accept` at a time.
    pub fn tcp_listen(&mut self, port: u16, backlog: usize) {
        self.listeners.retain(|l| l.0 != port);
        self.listeners.push((port, backlog));
    }

    /// Hand out one established inbound connection on `port`.
    pub fn tcp_accept(&mut self, port: u16) -> Option<(TcpId, SocketAddr)> {
        let t = self
            .tcbs
            .iter_mut()
            .find(|t| t.pending_accept && t.local_port == port && t.state.synchronized())?;
        t.pending_accept = false;
        Some((TcpId(t.id), t.remote))
    }

    pub fn tcp_status(&self, id: TcpId) -> TcpStatus {
        match self.tcbs.iter().find(|t| t.id == id.0).map(|t| t.state) {
            Some(State::SynSent | State::SynReceived) => TcpStatus::Connecting,
            Some(State::Established) => TcpStatus::Up,
            _ => TcpStatus::Down,
        }
    }

    /// Queue as much of `data` as the send buffer accepts; returns the number of bytes taken.
    pub fn tcp_send(&mut self, id: TcpId, data: &[u8]) -> usize {
        match self.tcb(id) {
            Some(t) if matches!(t.state, State::Established | State::CloseWait) => {
                let n = data.len().min(SEND_BUFFER.saturating_sub(t.tx.len()));
                t.tx.extend_from_slice(&data[..n]);
                n
            }
            _ => 0,
        }
    }

    /// Move everything received so far to the end of `out`.
    pub fn tcp_recv(&mut self, id: TcpId, out: &mut Vec<u8>) -> usize {
        let Some(t) = self.tcb(id) else {
            return 0;
        };
        let n = t.rx.len();
        out.extend_from_slice(&t.rx);
        t.rx = Vec::new();
        // Tell a peer that had little window left that it is open again.
        t.ack_due |= n >= RECV_WINDOW / 2;
        n
    }

    /// Give the connection up: queued data is still delivered, then it closes in the background.
    pub fn tcp_drop(&mut self, id: TcpId) {
        let Some(t) = self.tcbs.iter_mut().find(|t| t.id == id.0) else {
            return;
        };
        t.orphan = true;
        t.rx = Vec::new();
        t.ahead = Vec::new();
        match t.state {
            State::Established => {
                t.closing = true;
                t.state = State::FinWait1;
            }
            State::CloseWait => {
                t.closing = true;
                t.state = State::LastAck;
            }
            State::SynReceived => {
                let (seq, ack) = (t.snd_max, Some(t.rcv_nxt));
                emit_tcp(&mut self.wire, t.local_port, t.remote, seq, ack, RST, 0, None, &[]);
                t.state = State::Closed;
            }
            State::SynSent => t.state = State::Closed,
            _ => {}
        }
    }

    /* ---- UDP ---- */

    fn udp_input(&mut self, pkt: PacketBuf, ip: &IpHdr) {
        let l4 = &pkt.bytes()[ip.l4.clone()];
        let len = if l4.len() >= 8 { usize::from(u16::from_be_bytes([l4[4], l4[5]])) } else { 0 };
        let valid = (8..=l4.len()).contains(&len)
            && ((l4[6..8] == [0, 0] && ip.src.is_ipv4())
                || fold(sum_be(&l4[..len], pseudo(ip.src, ip.dst, PROTO_UDP, len))) == 0);
        if valid {
            let src = SocketAddr::new(ip.src, u16::from_be_bytes([l4[0], l4[1]]));
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            if let Some(s) = self.udp.iter_mut().find(|s| s.port == dport && s.rx.len() < s.slots) {
                s.rx.push_back((src, pkt, ip.l4.start + 8..ip.l4.start + len));
                return;
            }
        }
        self.wire.recycle(pkt);
    }

    /// Bind a UDP socket on `port` (`0` = ephemeral) that holds up to `slots` unread datagrams.
    pub fn udp_bind(&mut self, port: u16, slots: usize) -> Result<(UdpId, u16), String> {
        let port = if port == 0 { self.ephemeral_port() } else { port };
        if self.udp.iter().any(|u| u.port == port) {
            return Err(format!("UDP bind {port}: port in use"));
        }
        let id = self.next_id;
        self.next_id += 1;
        self.udp.push(UdpSocket {
            id,
            port,
            rx: VecDeque::new(),
            slots,
        });
        Ok((UdpId(id), port))
    }

    /// Bind an even ephemeral UDP port (`2n`) whose companion RTCP port (`2n + 1`) is also free
    /// (RFC 3550 §11).
    pub fn udp_bind_rtp(&mut self, slots: usize) -> Result<(UdpId, u16), String> {
        for _ in 0..((EPHEMERAL.end - EPHEMERAL.start) / 2) {
            let base = self.next_ephemeral & !1;
            let p = if base < EPHEMERAL.start { EPHEMERAL.start } else { base };
            self.next_ephemeral = if p + 2 >= EPHEMERAL.end { EPHEMERAL.start } else { p + 2 };
            if !self.port_in_use(p) && !self.port_in_use(p + 1) {
                return self.udp_bind(p, slots);
            }
        }
        self.udp_bind(0, slots)
    }

    pub fn udp_send(&mut self, id: UdpId, dst: SocketAddr, data: &[u8]) -> bool {
        let Some(port) = self.udp.iter().find(|u| u.id == id.0).map(|u| u.port) else {
            return false;
        };
        self.wire.send(dst.ip(), PROTO_UDP, 8 + data.len(), 6, |l4| {
            l4[0..2].copy_from_slice(&port.to_be_bytes());
            l4[2..4].copy_from_slice(&dst.port().to_be_bytes());
            l4[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
            l4[8..].copy_from_slice(data);
        });
        true
    }

    /// Pop one datagram, if any, and hand it to `f`.
    pub fn udp_recv<R>(&mut self, id: UdpId, f: impl FnOnce(&[u8], SocketAddr) -> R) -> Option<R> {
        let (src, pkt, range) = self.udp.iter_mut().find(|u| u.id == id.0)?.rx.pop_front()?;
        let r = f(&pkt.bytes()[range], src);
        self.wire.recycle(pkt);
        Some(r)
    }

    pub fn udp_drop(&mut self, id: UdpId) {
        if let Some(i) = self.udp.iter().position(|u| u.id == id.0) {
            for (_, pkt, _) in self.udp.swap_remove(i).rx {
                self.wire.recycle(pkt);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEP: Duration = Duration::from_millis(10);

    /// Two stacks joined by a link the test may disturb. Time is simulated.
    struct Pair {
        a: NetStack,
        b: NetStack,
        now: Instant,
        /// Called with a packet counter; `true` loses that packet.
        lose: Box<dyn FnMut(u64) -> bool>,
        /// Deliver each batch in reverse order.
        reorder: bool,
        count: u64,
        largest: usize,
    }

    impl Pair {
        fn new(ip_a: &str, ip_b: &str) -> Self {
            Self {
                a: NetStack::new(ip_a.parse().unwrap(), DEFAULT_MTU),
                b: NetStack::new(ip_b.parse().unwrap(), DEFAULT_MTU),
                now: Instant::now(),
                lose: Box::new(|_| false),
                reorder: false,
                count: 0,
                largest: 0,
            }
        }

        fn carry(&mut self, from_a: bool) {
            let (src, dst) = if from_a { (&mut self.a, &mut self.b) } else { (&mut self.b, &mut self.a) };
            let mut batch: Vec<PacketBuf> = std::iter::from_fn(|| src.take_tx()).collect();
            if self.reorder {
                batch.reverse();
            }
            for p in batch {
                self.count += 1;
                self.largest = self.largest.max(p.len());
                if !(self.lose)(self.count) {
                    dst.ingest(p);
                }
            }
        }

        /// Advance simulated time by `steps` ticks, moving packets both ways on each.
        fn run(&mut self, steps: usize) {
            for _ in 0..steps {
                self.now += STEP;
                self.a.poll(self.now);
                self.b.poll(self.now);
                self.carry(true);
                self.carry(false);
            }
        }
    }

    fn pattern(n: usize, salt: u32) -> Vec<u8> {
        (0..n as u32)
            .map(|i| (i.wrapping_mul(31).wrapping_add(salt) % 251) as u8)
            .collect()
    }

    #[test]
    fn tcp_and_udp_between_two_stacks_over_ipv4_and_ipv6() {
        for (ua, ub) in [("10.0.0.2", "10.0.0.1"), ("2001:db8::2", "2001:db8::1")] {
            let mut p = Pair::new(ua, ub);
            let (ip_a, ip_b) = (p.a.local_ip(), p.b.local_ip());

            p.b.tcp_listen(5060, 2);
            let (conn, port) = p.a.tcp_connect(0, SocketAddr::new(ip_b, 5060)).unwrap();
            assert_eq!(p.a.tcp_status(conn), TcpStatus::Connecting);
            p.run(4);
            assert_eq!(p.a.tcp_status(conn), TcpStatus::Up);
            let (srv, peer) = p.b.tcp_accept(5060).expect("accepted");
            assert_eq!(peer, SocketAddr::new(ip_a, port));

            // Several segments each way.
            let big = pattern(5000, 1);
            assert_eq!(p.a.tcp_send(conn, &big), big.len());
            p.run(6);
            let mut got = Vec::new();
            p.b.tcp_recv(srv, &mut got);
            assert_eq!(got, big);
            // No packet may outgrow the bearer once ESP is added.
            assert!(p.largest <= DEFAULT_MTU - ESP_ROOM, "largest packet {}", p.largest);

            assert_eq!(p.b.tcp_send(srv, b"SIP/2.0 200 OK\r\n\r\n"), 18);
            p.run(4);
            let mut reply = Vec::new();
            p.a.tcp_recv(conn, &mut reply);
            assert_eq!(reply, b"SIP/2.0 200 OK\r\n\r\n");

            // A second connection is accepted too.
            let (conn2, _) = p.a.tcp_connect(0, SocketAddr::new(ip_b, 5060)).unwrap();
            p.run(4);
            assert_eq!(p.a.tcp_status(conn2), TcpStatus::Up);
            assert!(p.b.tcp_accept(5060).is_some());

            // Data queued before the drop still arrives, then the close is seen.
            p.b.tcp_send(srv, b"BYE");
            p.b.tcp_drop(srv);
            p.run(4);
            let mut last = Vec::new();
            p.a.tcp_recv(conn, &mut last);
            assert_eq!(last, b"BYE");
            assert_eq!(p.a.tcp_status(conn), TcpStatus::Down);
            p.a.tcp_drop(conn);
            p.run(4);

            let (ua_sock, ua_port) = p.a.udp_bind(0, 4).unwrap();
            let (ub_sock, _) = p.b.udp_bind(40000, 4).unwrap();
            assert!(p.a.udp_send(ua_sock, SocketAddr::new(ip_b, 40000), b"rtp"));
            p.run(2);
            let from = p.b.udp_recv(ub_sock, |d, src| {
                assert_eq!(d, b"rtp");
                src
            });
            assert_eq!(from, Some(SocketAddr::new(ip_a, ua_port)));
        }
    }

    #[test]
    fn tcp_delivers_everything_over_a_link_that_loses_and_reorders() {
        for (ua, ub) in [("10.0.0.2", "10.0.0.1"), ("2001:db8::2", "2001:db8::1")] {
            let mut p = Pair::new(ua, ub);
            p.lose = Box::new(|n| n % 4 == 0);
            p.reorder = true;
            let ip_b = p.b.local_ip();

            p.b.tcp_listen(5060, 2);
            let (conn, _) = p.a.tcp_connect(40001, SocketAddr::new(ip_b, 5060)).unwrap();
            let (up, down) = (pattern(40_000, 7), pattern(30_000, 9));
            let (mut got_up, mut got_down) = (Vec::new(), Vec::new());
            let (mut srv, mut sent_up, mut sent_down) = (None, 0, 0);
            // Ten simulated minutes at most; a quarter of all packets is lost.
            for _ in 0..60_000 {
                p.run(1);
                if srv.is_none() {
                    srv = p.b.tcp_accept(5060).map(|(id, _)| id);
                }
                sent_up += p.a.tcp_send(conn, &up[sent_up..]);
                p.a.tcp_recv(conn, &mut got_down);
                if let Some(s) = srv {
                    sent_down += p.b.tcp_send(s, &down[sent_down..]);
                    p.b.tcp_recv(s, &mut got_up);
                }
                if got_up.len() == up.len() && got_down.len() == down.len() {
                    break;
                }
            }
            assert_eq!(got_up, up);
            assert_eq!(got_down, down);
            assert_eq!(p.a.tcp_status(conn), TcpStatus::Up);
        }
    }

    #[test]
    fn closed_ports_stay_quiet_for_udp_refuse_tcp_and_ping_is_answered() {
        let mut p = Pair::new("10.0.0.2", "10.0.0.1");
        let ip_b = p.b.local_ip();

        // UDP to a port nobody bound: no answer at all.
        let (sock, _) = p.a.udp_bind(0, 4).unwrap();
        p.a.udp_send(sock, SocketAddr::new(ip_b, 40000), b"late rtp");
        p.now += STEP;
        p.a.poll(p.now);
        p.carry(true);
        p.b.poll(p.now);
        assert!(p.b.take_tx().is_none());

        // TCP to a closed port is refused at once.
        let (conn, _) = p.a.tcp_connect(0, SocketAddr::new(ip_b, 5060)).unwrap();
        p.run(3);
        assert_eq!(p.a.tcp_status(conn), TcpStatus::Down);

        // Echo request -> echo reply.
        let mut ping = p.a.alloc();
        let mut msg = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 1, b'h', b'i'];
        let csum = fold(sum_be(&msg, 0));
        msg[2..4].copy_from_slice(&csum.to_be_bytes());
        let mut ip = vec![0x45, 0, 0, 30, 0, 0, 0x40, 0, 64, PROTO_ICMP, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1];
        let hc = fold(sum_be(&ip, 0));
        ip[10..12].copy_from_slice(&hc.to_be_bytes());
        ping.extend(&ip);
        ping.extend(&msg);
        p.b.ingest(ping);
        p.b.poll(p.now);
        let reply = p.b.take_tx().expect("echo reply");
        let r = reply.bytes();
        assert_eq!((r[9], r[20]), (PROTO_ICMP, 0));
        assert_eq!(&r[24..], &msg[4..]);
        assert_eq!(fold(sum_be(&r[20..], 0)), 0);
    }

    #[test]
    fn connection_reopens_on_the_same_ports_after_the_peer_closed_it() {
        let mut p = Pair::new("10.0.0.2", "10.0.0.1");
        let dst = SocketAddr::new(p.b.local_ip(), 5060);
        p.b.tcp_listen(5060, 2);

        let (first, _) = p.a.tcp_connect(33000, dst).unwrap();
        p.run(4);
        let (srv, _) = p.b.tcp_accept(5060).unwrap();
        p.b.tcp_drop(srv);
        p.run(2);
        assert_eq!(p.a.tcp_status(first), TcpStatus::Down);

        // The owner reacts as a line does: drop the dead connection, open it again right away.
        p.a.tcp_drop(first);
        let (second, port) = p.a.tcp_connect(33000, dst).unwrap();
        assert_eq!(port, 33000);
        p.run(6);
        assert_eq!(p.a.tcp_status(second), TcpStatus::Up);
        let (srv2, _) = p.b.tcp_accept(5060).expect("second connection accepted");
        p.a.tcp_send(second, b"REGISTER");
        p.run(4);
        let mut got = Vec::new();
        p.b.tcp_recv(srv2, &mut got);
        assert_eq!(got, b"REGISTER");
    }

    /// Split an IP packet into fragments carrying at most `chunk` payload bytes (a multiple of 8).
    fn fragment(pkt: &[u8], chunk: usize) -> Vec<Vec<u8>> {
        let v4 = pkt[0] >> 4 == 4;
        let hdr = if v4 { 20 } else { 40 };
        let payload = &pkt[hdr..];
        let mut out = Vec::new();
        for (i, part) in payload.chunks(chunk).enumerate() {
            let (off, more) = (i * chunk, (i + 1) * chunk < payload.len());
            let mut f = pkt[..hdr].to_vec();
            if v4 {
                f[2..4].copy_from_slice(&((hdr + part.len()) as u16).to_be_bytes());
                let fo = (off / 8) as u16 | if more { 0x2000 } else { 0 };
                f[6..8].copy_from_slice(&fo.to_be_bytes());
                f[10..12].fill(0);
                let c = fold(sum_be(&f, 0));
                f[10..12].copy_from_slice(&c.to_be_bytes());
            } else {
                f[4..6].copy_from_slice(&((8 + part.len()) as u16).to_be_bytes());
                f[6] = PROTO_FRAGMENT;
                f.extend_from_slice(&[pkt[6], 0]);
                f.extend_from_slice(&((off as u16) | u16::from(more)).to_be_bytes());
                f.extend_from_slice(&0xABCD_0001u32.to_be_bytes());
            }
            f.extend_from_slice(part);
            out.push(f);
        }
        out
    }

    #[test]
    fn fragments_are_put_back_together_in_any_order() {
        for (ua, ub) in [("10.0.0.2", "10.0.0.1"), ("2001:db8::2", "2001:db8::1")] {
            let mut p = Pair::new(ua, ub);
            let ip_b = p.b.local_ip();
            let (tx, tx_port) = p.a.udp_bind_rtp(4).unwrap();
            assert_eq!(tx_port % 2, 0);
            let (rx, _) = p.b.udp_bind(5060, 4).unwrap();
            let body = pattern(3000, 3);
            p.a.udp_send(tx, SocketAddr::new(ip_b, 5060), &body);
            let whole = p.a.take_tx().unwrap();

            let mut pieces = fragment(whole.bytes(), 1024);
            assert_eq!(pieces.len(), 3);
            pieces.swap(0, 2);
            let mut delivered = 0;
            for piece in &pieces {
                if let Some(pkt) = p.b.defrag(PacketBuf::from_slice(piece), p.now) {
                    p.b.ingest(pkt);
                    delivered += 1;
                }
            }
            assert_eq!(delivered, 1);
            p.b.poll(p.now);
            let got = p.b.udp_recv(rx, |d, src| (d.to_vec(), src.port()));
            assert_eq!(got, Some((body, tx_port)));

            // A whole packet passes straight through.
            p.a.udp_send(tx, SocketAddr::new(ip_b, 5060), b"small");
            let small = p.a.take_tx().unwrap();
            assert!(p.b.defrag(small, p.now).is_some());
        }
    }
}
