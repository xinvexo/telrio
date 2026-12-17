//! Where a hub is, as a node is started with it and a client is given it, and where a peer
//! of the hub asks which address a NAT gives it.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::DEFAULT_HUB_PORT;

/// The port TLS is spoken on where nothing else is said.
pub const DEFAULT_TLS_PORT: u16 = 443;
/// The port of a STUN server where nothing else is said (RFC 8489 §9).
pub const DEFAULT_STUN_PORT: u16 = 3478;

/// A hub's address: host, port, and whether the way there is TLS. The hub speaks none itself:
/// TLS is what a proxy in front of it speaks, a reverse proxy or a content delivery network.
/// The hub answers at the root of its host, so there is no path.
///
/// What a user types is checked once, here; everything behind passes the address on as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubEndpoint {
    /// An IPv4 address, an IPv6 address without brackets, or a name.
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl HubEndpoint {
    /// A host by itself: an IPv4 address, an IPv6 address with or without brackets, or a
    /// name. Not a URL, and nothing with a port or a path on it.
    pub fn validate_host(raw: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("missing host".into());
        }
        if trimmed.starts_with('[') || trimmed.ends_with(']') {
            let inner = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or_else(|| "unmatched bracket in IPv6 host".to_string())?;
            let v6 = inner.parse::<Ipv6Addr>().map_err(|_| format!("invalid IPv6 host: {trimmed}"))?;
            return Ok(v6.to_string());
        }
        if trimmed.contains(':') {
            let v6 = trimmed.parse::<Ipv6Addr>().map_err(|_| format!("invalid host: {trimmed}"))?;
            return Ok(v6.to_string());
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '@')) {
            return Err(format!("invalid character in host: {trimmed}"));
        }
        if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            let v4 = trimmed.parse::<Ipv4Addr>().map_err(|_| format!("invalid IPv4 address: {trimmed}"))?;
            return Ok(v4.to_string());
        }
        let core = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if core.is_empty() || core.split('.').any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-')) {
            return Err(format!("invalid host: {trimmed}"));
        }
        if core.contains('.') && core.rsplit('.').next().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
            return Err(format!("invalid numeric TLD in host: {trimmed}"));
        }
        if core.is_ascii() && !core.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
            return Err(format!("invalid character in host: {trimmed}"));
        }
        Ok(trimmed.to_string())
    }

    pub fn parse_port(raw: &str) -> Result<u16, String> {
        match raw.trim().parse::<u16>() {
            Ok(0) => Err("port must be between 1 and 65535".into()),
            Ok(port) => Ok(port),
            Err(_) => Err(format!("invalid port: {}", raw.trim())),
        }
    }

    /// The port a hub is at where none is given: its own where it is reached as it listens,
    /// the one of TLS where a proxy in front of it is.
    pub const fn default_port(tls: bool) -> u16 {
        if tls {
            DEFAULT_TLS_PORT
        } else {
            DEFAULT_HUB_PORT
        }
    }

    /// From the fields of a form: a host by itself, a port, and whether TLS is on.
    pub fn new(raw_host: &str, port: u16, tls: bool) -> Result<Self, String> {
        if port == 0 {
            return Err("port must be between 1 and 65535".into());
        }
        Ok(Self {
            host: Self::validate_host(raw_host)?,
            port,
            tls,
        })
    }

    /// From one piece of text, as a command line or a configuration file gives it:
    /// `host[:port]` for a hub reached as it listens (port 9472 where none is given), or
    /// `ws://host[:port]` (80) and `wss://host[:port]` (443) for one behind a proxy.
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim();
        if s.is_empty() {
            return Err("empty hub address".into());
        }
        let Some((scheme, rest)) = s.split_once("://") else {
            if s.contains('/') {
                return Err(format!("a hub address has no path: {s}"));
            }
            let (host, port) = split_host_port(s, DEFAULT_HUB_PORT)?;
            return Self::new(host, port, false);
        };
        let (tls, default_port) = match scheme.to_ascii_lowercase().as_str() {
            "wss" => (true, DEFAULT_TLS_PORT),
            "ws" => (false, 80),
            other => return Err(format!("a hub address is ws:// or wss://, not {other}://")),
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#']) {
            return Err(format!("a hub address has no path: {s}"));
        }
        let (host, port) = split_host_port(authority, default_port)?;
        Self::new(host, port, tls)
    }

    /// `host:port`, an IPv6 address in brackets.
    pub fn authority(&self) -> String {
        authority(&self.host, self.port)
    }

    /// What the `Host` header of a request there says: the host, and the port where it is
    /// not the one the scheme implies (RFC 9110 §7.2).
    pub fn host_header(&self) -> String {
        match (self.tls, self.port) {
            (true, DEFAULT_TLS_PORT) | (false, 80) => authority(&self.host, 0),
            _ => self.authority(),
        }
    }

    /// Whether the hub is on this very host.
    pub fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost") || self.host == "::1" || self.host.starts_with("127.")
    }
}

/// `host:port` with an IPv6 address in brackets; without the port where it is 0.
fn authority(host: &str, port: u16) -> String {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    match port {
        0 => host,
        port => format!("{host}:{port}"),
    }
}

/// `host[:port]` taken apart, the host still as it was written: an IPv6 address has its port
/// behind brackets, and without brackets it has none.
pub fn split_host_port(authority: &str, default_port: u16) -> Result<(&str, u16), String> {
    if authority.starts_with('[') {
        let close = authority.find(']').ok_or_else(|| "unmatched bracket in IPv6 host".to_string())?;
        let (host, tail) = authority.split_at(close + 1);
        return match tail.strip_prefix(':') {
            Some(port) => Ok((host, HubEndpoint::parse_port(port)?)),
            None if tail.is_empty() => Ok((host, default_port)),
            None => Err(format!("invalid address: {authority}")),
        };
    }
    if authority.parse::<Ipv6Addr>().is_ok() {
        return Ok((authority, default_port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((host, HubEndpoint::parse_port(port)?)),
        None => Ok((authority, default_port)),
    }
}

impl fmt::Display for HubEndpoint {
    /// The address as `parse` reads it back.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.tls {
            true => write!(f, "wss://{}", self.host_header()),
            false => f.write_str(&self.authority()),
        }
    }
}

impl From<SocketAddr> for HubEndpoint {
    /// The hub listening at `addr`, reached as it listens.
    fn from(addr: SocketAddr) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
            tls: false,
        }
    }
}

/// Where a peer of the hub asks which address a NAT gives its socket, for the direct path of
/// a call. The hub names it to both ends when the call starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "at", rename_all = "snake_case")]
pub enum StunServer {
    /// The hub's own, on this UDP port of the host the peer reaches the hub at.
    Hub { port: u16 },
    /// Another one, which the hub was started with: for a hub behind a proxy that passes no
    /// UDP on, where the hub's host is the proxy's.
    Server { host: String, port: u16 },
}

impl StunServer {
    /// `host[:port]`, as the hub is given it; port 3478 where none is.
    pub fn parse(input: &str) -> Result<Self, String> {
        let (host, port) = split_host_port(input.trim(), DEFAULT_STUN_PORT)?;
        Ok(Self::Server {
            host: HubEndpoint::validate_host(host)?,
            port,
        })
    }

    /// The host and port to ask, for a peer whose hub is at `hub`. `None`: the hub's own
    /// when the hub is on the peer's own host, where there is no NAT to learn anything of.
    pub fn address(&self, hub: &HubEndpoint) -> Option<(String, u16)> {
        match self {
            Self::Hub { .. } if hub.is_loopback() => None,
            Self::Hub { port } => Some((hub.host.clone(), *port)),
            Self::Server { host, port } => Some((host.clone(), *port)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(host: &str, port: u16, tls: bool) -> HubEndpoint {
        HubEndpoint {
            host: host.into(),
            port,
            tls,
        }
    }

    #[test]
    fn a_hub_address_is_a_host_and_a_port_or_a_websocket_url() {
        let parse = HubEndpoint::parse;
        // As the hub listens: the port is its own where none is given.
        assert_eq!(parse("192.168.30.245"), Ok(at("192.168.30.245", DEFAULT_HUB_PORT, false)));
        assert_eq!(parse(" hub.example:9470 "), Ok(at("hub.example", 9470, false)));
        assert_eq!(parse("[2001:db8::7]:9470"), Ok(at("2001:db8::7", 9470, false)));
        assert_eq!(parse("2001:db8::7"), Ok(at("2001:db8::7", DEFAULT_HUB_PORT, false)));
        // Behind a proxy: the port is the scheme's where none is given.
        assert_eq!(parse("wss://hub.example"), Ok(at("hub.example", 443, true)));
        assert_eq!(parse("WSS://hub.example:8443/"), Ok(at("hub.example", 8443, true)));
        assert_eq!(parse("ws://192.168.0.169:9472"), Ok(at("192.168.0.169", 9472, false)));
        assert_eq!(parse("ws://[2001:db8::7]"), Ok(at("2001:db8::7", 80, false)));
        assert_eq!(parse("wss://[::1]:9470"), Ok(at("::1", 9470, true)));

        for bad in [
            "",
            "https://hub.example",
            "ftp://hub.example",
            "wss://hub.example/telrio",
            "wss://hub.example?x=1",
            "hub.example/telrio",
            "ws://:9470",
            "ws://hub.example:port",
            "hub.example:0",
            "hub.example:70000",
            "[2001:db8::7",
            "[2001:db8::7]9470",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_host_of_a_form_is_a_host_alone() {
        let host = HubEndpoint::validate_host;
        assert_eq!(host(" telrio.example.com "), Ok("telrio.example.com".into()));
        assert_eq!(host("[2001:DB8::7]"), Ok("2001:db8::7".into()));
        assert_eq!(host("2001:db8::7"), Ok("2001:db8::7".into()));
        for bad in ["", "ws://192.168.30.245", "192.168.30.245:9472", "192.168.30", "192.168.30.256", "hub.example/x", "-hub.example"] {
            assert!(host(bad).is_err(), "{bad}");
        }
        assert_eq!(HubEndpoint::new("hub.example", 443, true), Ok(at("hub.example", 443, true)));
        assert!(HubEndpoint::new("hub.example", 0, false).is_err());
        assert!(HubEndpoint::parse_port("0").is_err() && HubEndpoint::parse_port("abc").is_err());
        assert_eq!(HubEndpoint::parse_port(" 9470 "), Ok(9470));
        assert_eq!((HubEndpoint::default_port(false), HubEndpoint::default_port(true)), (9472, 443));
    }

    #[test]
    fn an_address_is_written_as_it_is_dialled_asked_for_and_read_back() {
        // (address, where TCP goes, the Host header, the address as text)
        for (ep, authority, host_header, text) in [
            (at("hub.example", 9472, false), "hub.example:9472", "hub.example:9472", "hub.example:9472"),
            (at("hub.example", 80, false), "hub.example:80", "hub.example", "hub.example:80"),
            (at("hub.example", 443, true), "hub.example:443", "hub.example", "wss://hub.example"),
            (at("hub.example", 8443, true), "hub.example:8443", "hub.example:8443", "wss://hub.example:8443"),
            (at("2001:db8::7", 9472, false), "[2001:db8::7]:9472", "[2001:db8::7]:9472", "[2001:db8::7]:9472"),
            (at("2001:db8::7", 443, true), "[2001:db8::7]:443", "[2001:db8::7]", "wss://[2001:db8::7]"),
        ] {
            assert_eq!((ep.authority().as_str(), ep.host_header().as_str()), (authority, host_header));
            assert_eq!(ep.to_string(), text);
            assert_eq!(HubEndpoint::parse(text), Ok(ep));
        }
        let listening: SocketAddr = "127.0.0.1:9472".parse().unwrap();
        assert_eq!(HubEndpoint::from(listening), at("127.0.0.1", 9472, false));
        assert!(at("127.0.0.1", 1, false).is_loopback() && at("LocalHost", 1, true).is_loopback() && at("::1", 1, false).is_loopback());
        assert!(!at("2001:db8::7", 1, false).is_loopback() && !at("hub.example", 1, false).is_loopback());
    }

    #[test]
    fn a_stun_server_is_the_hubs_own_or_one_it_names() {
        let hub = at("hub.example", 443, true);
        assert_eq!(StunServer::Hub { port: 9472 }.address(&hub), Some(("hub.example".into(), 9472)));
        // A hub on this host has nothing to tell of a NAT.
        assert_eq!(StunServer::Hub { port: 9472 }.address(&at("127.0.0.1", 9472, false)), None);

        let named = StunServer::parse(" stun.example ").unwrap();
        assert_eq!(named, StunServer::Server { host: "stun.example".into(), port: DEFAULT_STUN_PORT });
        assert_eq!(named.address(&hub), Some(("stun.example".into(), 3478)));
        assert_eq!(named.address(&at("127.0.0.1", 9472, false)), Some(("stun.example".into(), 3478)));
        assert_eq!(
            StunServer::parse("[2001:db8::53]:19302"),
            Ok(StunServer::Server { host: "2001:db8::53".into(), port: 19302 })
        );
        assert!(StunServer::parse("stun://stun.example").is_err() && StunServer::parse("stun.example:0").is_err());

        // On the wire.
        assert_eq!(serde_json::to_string(&StunServer::Hub { port: 9472 }).unwrap(), r#"{"at":"hub","port":9472}"#);
        assert_eq!(serde_json::to_string(&named).unwrap(), r#"{"at":"server","host":"stun.example","port":3478}"#);
    }
}
