//! VoLTE access: the modem's IMS bearer as a raw-IP `Link`.
//!
//! `PdnLink` is a packet socket on the bearer's network interface. IP packets go straight
//! between the interface and the line's userspace stack, so the host kernel needs no address,
//! route or IPsec state for IMS; the IPv6 prefix is learned with our own Router Solicitation.
//!
//! The bearer itself is the modem's (`Sim::bearer_up`), and lives only as long as the cellular
//! attach under it: the link follows what the SIM thread publishes about the card, the radio
//! switch and the bearer, and reports itself gone when one of them changes.

use std::net::Ipv6Addr;

use tokio::sync::watch;

use crate::ims::sim::SimStatus;
use crate::modem::Cell;

/// `P-Access-Network-Info` for an E-UTRAN cell (TS 24.229 §7.2A.4): PLMN, TAC and the 28-bit
/// cell identity. `home_plmn` stands in for a serving network the modem does not name.
pub fn eutran_pani(cell: &Cell, home_plmn: &str) -> String {
    let plmn = cell.plmn.as_deref().unwrap_or(home_plmn);
    let tac = if cell.tac.is_empty() { "0001" } else { &cell.tac };
    let eci = match cell.ci.len() {
        0 => "0000001",
        8 if cell.ci.starts_with('0') => &cell.ci[1..],
        _ => &cell.ci,
    };
    format!("3GPP-E-UTRAN-FDD;utran-cell-id-3gpp={plmn}{tac}{eci}")
}

/// Resolves, with the reason, once bearer `id` can no longer be carrying the line of profile
/// `iccid`: the radio was switched off, the card went to another profile, or the modem
/// reports the context down.
async fn bearer_lost(mut status: watch::Receiver<SimStatus>, iccid: String, id: u32) -> &'static str {
    loop {
        {
            let s = status.borrow_and_update();
            if s.flight_mode {
                return "Radio switched off";
            }
            if !s.card_slot.has_usable_card() {
                return "SIM card removed";
            }
            let active = s.card_slot.active_iccid();
            if !iccid.is_empty() && !active.is_empty() && active != iccid {
                return "SIM switched to another profile";
            }
            if s.bearer != id {
                return "IMS bearer is no longer active";
            }
        }
        if status.changed().await.is_err() {
            return "SIM worker stopped";
        }
    }
}

pub use imp::PdnLink;

/// RFC 4443 ICMPv6 checksum over the IPv6 pseudo-header and `msg`.
fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, msg: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut add = |bytes: &[u8]| {
        let (pairs, tail) = bytes.as_chunks::<2>();
        for p in pairs {
            sum += u32::from(u16::from_be_bytes(*p));
        }
        if let [last] = tail {
            sum += u32::from(*last) << 8;
        }
    };
    add(&src.octets());
    add(&dst.octets());
    add(&(msg.len() as u32).to_be_bytes());
    add(&[0, 0, 0, 58]);
    add(msg);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 4861 Router Solicitation as a complete IPv6 packet.
fn build_router_solicit(src: Ipv6Addr) -> Vec<u8> {
    let dst = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 2);
    let mut icmp = [133u8, 0, 0, 0, 0, 0, 0, 0];
    let csum = icmpv6_checksum(&src, &dst, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&[0x60, 0, 0, 0, 0, 8, 58, 255]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(&icmp);
    pkt
}

/// The `/64` autoconfiguration prefix advertised in an RFC 4861 Router Advertisement, if `ip`
/// is one.
fn router_advert_prefix(ip: &[u8]) -> Option<[u8; 8]> {
    if ip.len() < 56 || ip[0] >> 4 != 6 || ip[6] != 58 || ip[40] != 134 {
        return None;
    }
    let mut opts = &ip[56..];
    while opts.len() >= 8 {
        let len = usize::from(opts[1]) * 8;
        if len == 0 || len > opts.len() {
            break;
        }
        // Prefix Information: type 3, 32 bytes, A flag set, /64
        if opts[0] == 3 && len == 32 && opts[2] == 64 && (opts[3] & 0x40) != 0 {
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&opts[16..24]);
            return Some(prefix);
        }
        opts = &opts[len..];
    }
    None
}

#[cfg(target_os = "linux")]
mod imp {
    use std::net::Ipv6Addr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    use tokio::io::unix::AsyncFd;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    use super::{bearer_lost, build_router_solicit, router_advert_prefix};
    use crate::ims::esp::PacketBuf;
    use crate::ims::link::Link;
    use crate::ims::netstack::NetStack;
    use crate::ims::sim::Sim;

    const ETH_P_IP: u16 = 0x0800;
    const ETH_P_IPV6: u16 = 0x86DD;
    const RX_BATCH: usize = 64;
    const RX_BUF: usize = 2048;

    pub struct PdnLink {
        fd: AsyncFd<OwnedFd>,
        ifindex: i32,
        /// `true` on `ARPHRD_ETHER` interfaces (`usb1`), `false` on raw-IP WWAN (`wwan1`, `rmnet_data1`, `ccmni1`).
        is_ether: bool,
        /// Link-layer peer on Ethernet-framed modem interfaces, learned from the first inbound
        /// frame; broadcast until then. Raw-IP interfaces have no link-layer address at all.
        peer_mac: Option<[u8; 6]>,
        /// Expected IPv6 `/64` prefix of the bound IMS PDN session; an inbound Router Advertisement
        /// announcing a different `/64` signals silent PGW renumbering so the session re-binds.
        expected_prefix: Option<[u8; 8]>,
        sim: Sim,
        /// The bearer's id, to give exactly this one back.
        bearer: u32,
        /// Set by the watcher once the bearer is gone, to the reason.
        lost: watch::Receiver<Option<&'static str>>,
        watcher: JoinHandle<()>,
    }

    impl Drop for PdnLink {
        fn drop(&mut self) {
            self.watcher.abort();
        }
    }

    impl PdnLink {
        /// Open the interface of bearer `bearer`, which belongs to the line of profile `iccid`
        /// (empty: whatever SIM is present). Must be called from within the runtime: the
        /// bearer watch starts here.
        pub fn open(ifname: &str, sim: Sim, iccid: String, bearer: u32) -> Result<Self, String> {
            let cs = std::ffi::CString::new(ifname).map_err(|_| "bad interface name")?;
            let ifindex = unsafe { libc::if_nametoindex(cs.as_ptr()) } as i32;
            if ifindex == 0 {
                return Err(format!("IMS PDN interface '{ifname}' not found"));
            }
            let is_ether = crate::modem::netdev_is_ether(ifname);

            let proto = (libc::ETH_P_ALL as u16).to_be();
            let raw = unsafe {
                libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    i32::from(proto),
                )
            };
            if raw < 0 {
                return Err(format!("packet socket: {}", std::io::Error::last_os_error()));
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_protocol = proto;
            sll.sll_ifindex = ifindex;
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sll as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(format!("bind packet socket to {ifname}: {}", std::io::Error::last_os_error()));
            }
            // SAFETY: `fd` is the open socket created above; the `AsyncFd` owns it from here on.
            let fd = unsafe { AsyncFd::register(fd) }.map_err(|e| e.to_string())?;
            let (lost_tx, lost) = watch::channel(None);
            let status = sim.status();
            let watcher = tokio::spawn(async move {
                let why = bearer_lost(status, iccid, bearer).await;
                let _ = lost_tx.send(Some(why));
            });
            Ok(Self {
                fd,
                ifindex,
                is_ether,
                peer_mac: None,
                expected_prefix: None,
                sim,
                bearer,
                lost,
                watcher,
            })
        }

        pub fn set_expected_prefix(&mut self, prefix: [u8; 8]) {
            self.expected_prefix = Some(prefix);
        }

        /// Read one inbound IP packet into `buf`. `None` when nothing (more) is pending.
        fn recv_ip(&mut self, buf: &mut [u8]) -> Option<usize> {
            loop {
                let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                let mut from_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                let n = unsafe {
                    libc::recvfrom(
                        self.fd.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                        (&mut from as *mut libc::sockaddr_ll).cast(),
                        &mut from_len,
                    )
                };
                if n <= 0 {
                    return None;
                }
                let proto = u16::from_be(from.sll_protocol);
                if from.sll_pkttype == libc::PACKET_OUTGOING || (proto != ETH_P_IP && proto != ETH_P_IPV6) {
                    continue;
                }
                if from.sll_halen == 6 && self.peer_mac.is_none() {
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&from.sll_addr[..6]);
                    self.peer_mac = Some(mac);
                }
                return Some(n as usize);
            }
        }

        fn send_raw(&self, ip: &[u8]) {
            let Some(version) = ip.first().map(|b| b >> 4) else {
                return;
            };
            let mut to: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            to.sll_family = libc::AF_PACKET as u16;
            to.sll_protocol = (if version == 6 { ETH_P_IPV6 } else { ETH_P_IP }).to_be();
            to.sll_ifindex = self.ifindex;
            if self.is_ether {
                to.sll_halen = 6;
                to.sll_addr[..6].copy_from_slice(&self.peer_mac.unwrap_or([0xFF; 6]));
            } else {
                to.sll_halen = 0;
            }
            unsafe {
                let _ = libc::sendto(
                    self.fd.as_raw_fd(),
                    ip.as_ptr().cast(),
                    ip.len(),
                    0,
                    (&to as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                );
            }
        }

        /// Learn the bearer's `/64` prefix with a Router Solicitation (up to three, one second apart).
        pub async fn solicit_prefix(&mut self, src: Ipv6Addr) -> Result<[u8; 8], String> {
            let rs = build_router_solicit(src);
            let mut buf = [0u8; RX_BUF];
            for _ in 0..3 {
                self.send_raw(&rs);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
                loop {
                    while let Some(n) = self.recv_ip(&mut buf) {
                        if let Some(prefix) = router_advert_prefix(&buf[..n]) {
                            return Ok(prefix);
                        }
                    }
                    match tokio::time::timeout_at(deadline, self.fd.readable()).await {
                        Ok(Ok(mut guard)) => guard.clear_ready(),
                        _ => break,
                    }
                }
            }
            Err("no IPv6 Router Advertisement on the IMS PDN".into())
        }
    }

    impl Link for PdnLink {
        async fn readable(&mut self) {
            tokio::select! {
                ready = self.fd.readable() => {
                    if let Ok(mut guard) = ready {
                        // Readiness is re-armed here; `drain_rx` then reads until the socket is empty.
                        guard.clear_ready();
                    }
                }
                // The watcher's verdict wakes the session; `drain_rx` delivers it.
                _ = self.lost.changed() => {}
            }
        }

        fn drain_rx(&mut self, net: &mut NetStack, out: &mut Vec<PacketBuf>, _now: Instant) -> Result<(), String> {
            if let Some(why) = *self.lost.borrow() {
                return Err(why.into());
            }
            for _ in 0..RX_BATCH {
                let mut buf = net.alloc();
                buf.resize(RX_BUF);
                match self.recv_ip(buf.bytes_mut()) {
                    Some(n) => {
                        buf.resize(n);
                        if let Some(expected) = self.expected_prefix {
                            if let Some(adv) = router_advert_prefix(buf.bytes()) {
                                if adv != expected {
                                    net.recycle(buf);
                                    return Err("IMS bearer IPv6 prefix changed".into());
                                }
                            }
                        }
                        out.push(buf);
                    }
                    None => {
                        net.recycle(buf);
                        break;
                    }
                }
            }
            Ok(())
        }

        fn send_ip(&mut self, pkt: &mut PacketBuf, _now: Instant) {
            self.send_raw(pkt.bytes());
        }

        fn on_timer(&mut self, _now: Instant) -> Result<(), String> {
            Ok(())
        }

        fn next_deadline(&self) -> Option<Instant> {
            None
        }

        async fn close(&mut self) {
            self.sim.bearer_down(Some(self.bearer)).await;
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::net::Ipv6Addr;
    use std::time::Instant;

    use crate::ims::esp::PacketBuf;
    use crate::ims::link::Link;
    use crate::ims::netstack::NetStack;
    use crate::ims::sim::Sim;

    /// VoLTE needs a modem network interface and a packet socket; only Linux provides both.
    pub struct PdnLink(());

    impl PdnLink {
        pub fn open(_ifname: &str, _sim: Sim, _iccid: String, _bearer: u32) -> Result<Self, String> {
            let _ = (super::build_router_solicit, super::router_advert_prefix, super::bearer_lost);
            Err("VoLTE requires a Linux host".into())
        }

        pub async fn solicit_prefix(&mut self, _src: Ipv6Addr) -> Result<[u8; 8], String> {
            Err("VoLTE requires a Linux host".into())
        }

        pub fn set_expected_prefix(&mut self, _prefix: [u8; 8]) {}
    }

    impl Link for PdnLink {
        async fn readable(&mut self) {
            std::future::pending().await
        }

        fn drain_rx(&mut self, _net: &mut NetStack, _out: &mut Vec<PacketBuf>, _now: Instant) -> Result<(), String> {
            Ok(())
        }

        fn send_ip(&mut self, _pkt: &mut PacketBuf, _now: Instant) {}

        fn on_timer(&mut self, _now: Instant) -> Result<(), String> {
            Ok(())
        }

        fn next_deadline(&self) -> Option<Instant> {
            None
        }

        async fn close(&mut self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pani_names_the_serving_cell() {
        let cell = Cell {
            plmn: Some("46000".into()),
            tac: "1A2B".into(),
            ci: "01234567".into(),
            roaming: false,
        };
        assert_eq!(eutran_pani(&cell, "23415"), "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=460001A2B1234567");
        // A modem that reports neither the network nor the cell.
        assert_eq!(
            eutran_pani(&Cell::default(), "23415"),
            "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=2341500010000001"
        );
    }

    #[test]
    fn router_solicit_checksum_and_advert_prefix_parse() {
        let src: Ipv6Addr = "fe80::7".parse().unwrap();
        let rs = build_router_solicit(src);
        assert_eq!(rs.len(), 48);
        assert_eq!((rs[6], rs[7], rs[40]), (58, 255, 133));
        // A correct checksum makes the one's-complement sum over pseudo-header + message zero.
        let dst = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 2);
        assert_eq!(icmpv6_checksum(&src, &dst, &rs[40..]), 0);

        let mut ra = vec![0x60, 0, 0, 0, 0, 48, 58, 255];
        ra.extend_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        ra.extend_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        ra.extend_from_slice(&[134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0]);
        ra.extend_from_slice(&[5, 1, 0, 0, 0, 0, 0x05, 0xDC]); // MTU option first
        ra.extend_from_slice(&[3, 4, 64, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        ra.extend_from_slice(&"2409:8900:1234:5678::".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            router_advert_prefix(&ra),
            Some([0x24, 0x09, 0x89, 0x00, 0x12, 0x34, 0x56, 0x78])
        );
        assert_eq!(router_advert_prefix(&rs), None);
    }
}
