//! The path between a line's userspace IP stack and the network.
//!
//! A `Link` moves whole IP packets. Everything above it (inner IMS ESP, TCP/UDP, SIP, RTP) is
//! identical for every access type:
//! - `SwuLink`: VoWiFi. IKEv2 + tunnel-mode ESP in UDP:4500 to the ePDG.
//! - `PdnLink` (see `pdn`): VoLTE. Raw IP on the modem's IMS PDN interface.

use std::future::Future;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::ims::esp::{OuterEsp, PacketBuf};
use crate::ims::ike::{open_epdg_socket, probe_local_addr, IkeEvent, IkeSa};
use crate::ims::ike_wire::IkeNetCfg;
use crate::ims::netstack::NetStack;

const NATT_KEEPALIVE: Duration = Duration::from_secs(25);
/// Traffic we sent that stays unanswered this long makes us look at the WAN address.
const WAN_SILENCE: Duration = Duration::from_secs(2);
/// That many packets without anything coming back is a stream going nowhere (a call's media),
/// not the last acknowledgement of an exchange: the path is checked at once.
const UNANSWERED_STREAM: u32 = 25;
const RX_BATCH: usize = 64;
const RX_BUF: usize = 2048;

pub trait Link: Send {
    /// Resolves when inbound data may be waiting.
    fn readable(&mut self) -> impl Future<Output = ()> + Send;

    /// Receive what is pending. Decapsulated IP packets are appended to `out`; link-internal
    /// control traffic is handled here. `Err` means the link is gone.
    fn drain_rx(&mut self, net: &mut NetStack, out: &mut Vec<PacketBuf>, now: Instant) -> Result<(), String>;

    /// Encapsulate (in place) and transmit one IP packet. Best effort, never blocks.
    fn send_ip(&mut self, pkt: &mut PacketBuf, now: Instant);

    /// Run link timers. `Err` means the link is gone.
    fn on_timer(&mut self, now: Instant) -> Result<(), String>;

    fn next_deadline(&self) -> Option<Instant>;

    /// Tell the network we are leaving (bounded, best effort).
    fn close(&mut self) -> impl Future<Output = ()> + Send;

    /// What the link knows of its own inbound traffic, where it numbers it: packets
    /// `(arrived, missing, late)` so far. A call sets its stream's gaps against it to tell a
    /// lossy path from a lossy sender.
    fn inbound(&self) -> Option<(u32, u32, u32)> {
        None
    }
}

pub struct SwuLink {
    sock: UdpSocket,
    ike: IkeSa,
    outer: OuterEsp,
    wan_iface: String,
    next_keepalive: Instant,
    /// Since when packets we sent have gone without anything coming back, and how many.
    unanswered_since: Option<Instant>,
    unanswered: u32,
    events: Vec<IkeEvent>,
}

impl SwuLink {
    /// Wrap a freshly authenticated IKE SA and its socket (connected to the ePDG on UDP:4500).
    pub fn new(sock: UdpSocket, ike: IkeSa, wan_iface: String) -> Result<Self, String> {
        let outer = OuterEsp::new(ike.local_esp_spi, &ike.esp_suite, &ike.child_keys)?;
        let now = Instant::now();
        Ok(Self {
            sock,
            ike,
            outer,
            wan_iface,
            next_keepalive: now + NATT_KEEPALIVE,
            unanswered_since: None,
            unanswered: 0,
            events: Vec::new(),
        })
    }

    /// Addresses the ePDG assigned in `CP(CFG_REPLY)`.
    pub fn net_cfg(&self) -> &IkeNetCfg {
        &self.ike.net_cfg
    }

    fn send_ike(sock: &UdpSocket, pkt: &[u8]) {
        let mut framed = Vec::with_capacity(4 + pkt.len());
        framed.extend_from_slice(&[0, 0, 0, 0]);
        framed.extend_from_slice(pkt);
        let _ = sock.try_send(&framed);
    }

    /// Put queued IKE messages on the wire and act on what the SA reported.
    fn settle(&mut self) -> Result<(), String> {
        for pkt in self.ike.take_tx() {
            Self::send_ike(&self.sock, &pkt);
        }
        for ev in self.events.drain(..) {
            match ev {
                IkeEvent::ChildRekeyed => {
                    log::debug!("SWu: Child SA rekeyed");
                    self.outer
                        .rekey(self.ike.local_esp_spi, &self.ike.esp_suite, &self.ike.child_keys)
                        .map_err(|e| format!("SWu outer rekey failed: {e}"))?;
                }
                IkeEvent::PruneOldEsp => self.outer.prune_old_in(),
                IkeEvent::Down(reason) => return Err(reason),
            }
        }
        Ok(())
    }

    /// Follow a WAN address change: rebind the socket and migrate the SAs (MOBIKE).
    fn check_wan(&mut self, now: Instant) -> Result<(), String> {
        let Some(ip) = probe_local_addr(self.ike.remote, &self.wan_iface) else {
            return Ok(());
        };
        if ip == self.ike.local.ip() {
            return Ok(());
        }
        if !self.ike.peer_mobike {
            return Err("WAN address changed".into());
        }
        let sock = open_epdg_socket(self.ike.remote, &self.wan_iface)?;
        let local = sock.local_addr().map_err(|e| e.to_string())?;
        log::info!("SWu: WAN address changed to {ip}, moving the tunnel (MOBIKE)");
        self.sock = sock;
        self.ike.start_mobike(local, now);
        Ok(())
    }
}

impl Link for SwuLink {
    async fn readable(&mut self) {
        let _ = self.sock.readable().await;
    }

    fn drain_rx(&mut self, net: &mut NetStack, out: &mut Vec<PacketBuf>, now: Instant) -> Result<(), String> {
        for _ in 0..RX_BATCH {
            let mut buf = net.alloc();
            buf.resize(RX_BUF);
            let n = match self.sock.try_recv(buf.bytes_mut()) {
                Ok(n) => n,
                // WouldBlock, or a transient ICMP error surfaced on the connected socket.
                Err(_) => {
                    net.recycle(buf);
                    break;
                }
            };
            buf.resize(n);
            let b = buf.bytes();
            if n == 1 && b[0] == 0xFF {
                // RFC 3948 NAT keepalive
            } else if n > 4 && b[..4] == [0, 0, 0, 0] {
                (self.unanswered_since, self.unanswered) = (None, 0);
                self.ike.on_packet(&b[4..], now, &mut self.events);
            } else {
                match self.outer.open(&mut buf) {
                    Ok(()) => {
                        (self.unanswered_since, self.unanswered) = (None, 0);
                        self.ike.note_peer_alive(now);
                        out.push(buf);
                        continue;
                    }
                    Err(why) => log::debug!("SWu: dropped {n}-byte datagram from the ePDG ({why})"),
                }
            }
            net.recycle(buf);
        }
        self.settle()
    }

    fn send_ip(&mut self, pkt: &mut PacketBuf, now: Instant) {
        self.outer.seal(pkt);
        let _ = self.sock.try_send(pkt.bytes());
        self.unanswered_since.get_or_insert(now);
        self.unanswered += 1;
    }

    fn on_timer(&mut self, now: Instant) -> Result<(), String> {
        // The WAN address is looked at when it matters: with every keepalive, and sooner while
        // what we send gets no answer (a call notices a new network within seconds).
        let silent = self.unanswered_since.is_some_and(|t| now >= t + WAN_SILENCE);
        if silent {
            if self.unanswered >= UNANSWERED_STREAM {
                log::debug!("SWu: {} packets unanswered, checking the path", self.unanswered);
                self.ike.probe(now);
            }
            // Looked at once; the next packet we send starts the wait again.
            (self.unanswered_since, self.unanswered) = (None, 0);
        }
        let keepalive = now >= self.next_keepalive;
        if keepalive {
            self.next_keepalive = now + NATT_KEEPALIVE;
            if let Err(e) = self.sock.try_send(&[0xFF]) {
                log::debug!("SWu: NAT keepalive not sent: {e}");
            }
        }
        if silent || keepalive {
            self.check_wan(now)?;
        }
        self.ike.on_timer(now, &mut self.events);
        self.settle()
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut at = self.next_keepalive.min(self.ike.next_deadline());
        if let Some(t) = self.unanswered_since {
            at = at.min(t + WAN_SILENCE);
        }
        Some(at)
    }

    fn inbound(&self) -> Option<(u32, u32, u32)> {
        Some(self.outer.inbound())
    }

    async fn close(&mut self) {
        let Some((msg_id, pkt)) = self.ike.build_delete() else {
            return;
        };
        Self::send_ike(&self.sock, &pkt);
        let mut raw = [0u8; RX_BUF];
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, self.sock.recv(&mut raw)).await {
            if n > 4 && raw[..4] == [0, 0, 0, 0] && self.ike.is_response_to(&raw[4..n], msg_id) {
                break;
            }
        }
    }
}
