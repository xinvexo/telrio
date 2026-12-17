//! The addresses this host has, as its interfaces say now.
//!
//! A connection stands on one of them: what it sends leaves from that address, and what
//! answers comes back to it. When the host loses the address (a network is switched off or
//! left, a phone goes from one to another) the connection is dead from that moment, and
//! nothing tells it so: its socket stays open and mute until some timer of the protocol on it
//! runs out. Whoever holds a connection that matters can ask here instead, the same way on
//! every system, and know at once.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// How often the host's addresses are looked at while something waits on them: half a second
/// is what a call's voice is cut for at the most before its end knows why.
const LOOK_EVERY: Duration = Duration::from_millis(500);

/// The addresses of this host's interfaces that are up and have a link, the loopback one
/// aside. `None`: the system would not say.
#[allow(unsafe_code)]
pub(crate) fn interface_addrs() -> Option<Vec<IpAddr>> {
    let mut out = Vec::new();
    // SAFETY: `getifaddrs` hands out a list that stays valid until `freeifaddrs`; every pointer
    // read below comes from that list and is checked for null first, and an address is read
    // as the kind its family says it is.
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) != 0 {
            return None;
        }
        let mut cur = list;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            let flags = ifa.ifa_flags as libc::c_int;
            let live = libc::IFF_UP | libc::IFF_RUNNING;
            if ifa.ifa_addr.is_null() || flags & live != live || flags & libc::IFF_LOOPBACK != 0 {
                continue;
            }
            out.push(match libc::c_int::from((*ifa.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let sin = &*ifa.ifa_addr.cast::<libc::sockaddr_in>();
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
                }
                libc::AF_INET6 => {
                    let sin6 = &*ifa.ifa_addr.cast::<libc::sockaddr_in6>();
                    IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
                }
                _ => continue,
            });
        }
        libc::freeifaddrs(list);
    }
    Some(out)
}

/// This host's addresses now, in an order of their own: as long as two of these are equal,
/// the host stands in its networks as it did.
pub fn host_addrs() -> Vec<IpAddr> {
    let mut addrs = interface_addrs().unwrap_or_default();
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}

/// Whether this host has the address `ip` now. (The loopback address it always has, and
/// where the system would not say, nothing is taken to be gone.)
pub fn host_has(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || interface_addrs().is_none_or(|addrs| addrs.contains(&ip))
}

/// The address of this host that a connection stands on.
///
/// Taken when the connection is made, and only if the host is seen to have the address
/// then: what a system does not list among its addresses (whatever it has between a socket
/// and the network) cannot be seen to go either, and a connection on it is never said to be
/// lost from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stand(Option<IpAddr>);

impl Stand {
    /// Of a connection whose local address is `ip`.
    pub fn of(ip: IpAddr) -> Self {
        Self(host_has(ip).then(|| ip.to_canonical()))
    }

    /// Whether the host has lost the address since: the connection is dead.
    pub fn is_lost(&self) -> bool {
        self.0.is_some_and(|ip| !host_has(ip))
    }

    /// Returns when it has.
    pub async fn lost(&self) {
        let Some(ip) = self.0 else {
            return std::future::pending().await;
        };
        loop {
            tokio::time::sleep(LOOK_EVERY).await;
            if !host_has(ip) {
                return;
            }
        }
    }
}

/// Returns when this host's addresses are no longer `stood` (what `host_addrs` said at some
/// moment): it has come to a network or left one since. For whoever waits to try a peer
/// again, that is the moment.
pub async fn host_moved(stood: &[IpAddr]) {
    loop {
        tokio::time::sleep(LOOK_EVERY).await;
        if host_addrs() != stood {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_has_its_own_addresses_and_no_others() {
        assert!(host_has(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(host_has(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // The loopback address as an IPv6 socket names an IPv4 peer's.
        assert!(host_has(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())));
        for ip in host_addrs() {
            assert!(host_has(ip), "{ip}");
        }
        // An address kept for documentation (RFC 5737, RFC 3849) is nobody's.
        assert!(!host_has(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))));
        assert!(!host_has(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 77))));
        assert_eq!(host_addrs(), host_addrs());
    }

    #[tokio::test]
    async fn a_stand_is_lost_when_the_host_loses_the_address_it_was_seen_to_have() {
        let nobodys = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        // A connection on an address of this host stands, for as long as the host has it.
        for ip in host_addrs().into_iter().take(1).chain([IpAddr::V4(Ipv4Addr::LOCALHOST)]) {
            let stand = Stand::of(ip);
            assert_eq!(stand.0, Some(ip));
            assert!(!stand.is_lost(), "{ip}");
            assert!(tokio::time::timeout(LOOK_EVERY * 3, stand.lost()).await.is_err(), "{ip}");
        }
        // The host has lost the address: said when asked, and by itself at the next look.
        let stand = Stand(Some(nobodys));
        assert!(stand.is_lost());
        tokio::time::timeout(LOOK_EVERY * 3, stand.lost()).await.expect("lost at the first look");
        // An address the host was never seen to have is not one it can be seen to lose.
        let stand = Stand::of(nobodys);
        assert!(!stand.is_lost());
        assert!(tokio::time::timeout(LOOK_EVERY * 3, stand.lost()).await.is_err());

        // A host that stands as it stood has not moved; one that had another address has.
        assert!(tokio::time::timeout(LOOK_EVERY * 3, host_moved(&host_addrs())).await.is_err());
        tokio::time::timeout(LOOK_EVERY * 3, host_moved(&[nobodys])).await.expect("moved at the first look");
    }
}
