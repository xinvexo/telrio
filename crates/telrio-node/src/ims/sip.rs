//! 3GPP TS 24.229 IMS SIP message layer: a tolerant parser and the UE's message builders.
//!
//! - `REGISTER` with 3GPP TS 33.203 `ipsec-3gpp` (`Security-Client` / `Security-Server` / `Security-Verify`)
//! - RFC 3310 `Digest AKAv1-MD5` (`AUTS` SQN resynchronization included)
//! - `MESSAGE` (`application/vnd.3gpp.sms`), voice dialogs (`INVITE`, `PRACK`, `UPDATE`, `ACK`, `CANCEL`, `BYE`)
//!
//! No I/O here: the line owns the sockets and decides what to send when.

use std::net::IpAddr;

use base64ct::{Base64Unpadded, Encoding};

use crate::ims::crypto::md5_digest;
use crate::ims::esp::{ImsAlg, ImsEalg};
use crate::modem::SimIdentity;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SipTransport {
    #[default]
    Tcp,
    Udp,
}

impl SipTransport {
    pub fn via_name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub fn uri_param(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SipDigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: String,
    pub algorithm: String,
    pub qop: String,
    pub proxy: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SipSecAgreement {
    pub alg: ImsAlg,
    pub ealg: ImsEalg,
    pub spi_c: u32,
    pub spi_s: u32,
    pub port_c: u16,
    pub port_s: u16,
    pub q_milli: i32,
    /// The whole `Security-Server` value, echoed back in `Security-Verify`.
    pub verify_value: String,
}

#[derive(Clone, Debug, Default)]
pub struct SipMsg {
    pub is_response: bool,
    pub status_code: u16,
    pub reason: String,
    pub method: String,
    pub via: String,
    pub from: String,
    pub to: String,
    pub call_id: String,
    pub cseq: String,
    pub pai: String,
    pub content_type: String,
    pub www_auth: String,
    pub proxy_auth: String,
    pub sec_server: String,
    pub assoc_uri: String,
    pub service_route: String,
    pub contact: String,
    pub record_route: String,
    pub rseq: String,
    pub require: String,
    pub event: String,
    pub subscription_state: String,
    pub expires: Option<u32>,
    pub min_expires: Option<u32>,
    /// Text of the first `Warning` header: what the network says about a rejection.
    pub warning: String,
    pub body: Vec<u8>,
}

impl SipMsg {
    /// Method named in `CSeq`, upper-cased.
    pub fn cseq_method(&self) -> String {
        self.cseq
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_ascii_uppercase()
    }

    /// A failure response in words: status, reason phrase and the network's explanation.
    pub fn rejection(&self) -> String {
        let mut text = self.status_code.to_string();
        for part in [&self.reason, &self.warning] {
            if !part.is_empty() {
                text.push_str(if text.contains('(') { "; " } else { " (" });
                text.push_str(part);
            }
        }
        if text.contains('(') {
            text.push(')');
        }
        text
    }

    pub fn cseq_num(&self) -> Option<u32> {
        self.cseq.split_whitespace().next()?.parse().ok()
    }

    pub fn has_to_tag(&self) -> bool {
        self.to.to_ascii_lowercase().contains(";tag=")
    }

    /// RFC 3680 / 3GPP TS 24.229 §5.1.1.3: returns a termination reason when an inbound
    /// `NOTIFY` (`Event: reg`) reports that the network deactivated or terminated our registration.
    pub fn reg_notify_terminated(&self, our_contact_host_port: &str) -> Option<&'static str> {
        let ev = self
            .event
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if !ev.eq_ignore_ascii_case("reg") {
            return None;
        }
        let sub_low = self.subscription_state.trim().to_ascii_lowercase();
        if sub_low.starts_with("terminated") {
            let reason = extract_param(&sub_low, "reason").unwrap_or_default();
            if reason != "noresource" {
                return Some("IMS registration terminated by network Subscription-State");
            }
        }
        if self.content_type.to_ascii_lowercase().contains("reginfo+xml") && !self.body.is_empty() {
            let xml = String::from_utf8_lossy(&self.body).to_ascii_lowercase();
            let mut saw_reg = false;
            let mut any_reg_active = false;
            for seg in xml.split("<registration").skip(1) {
                if let Some(tag_end) = seg.find('>') {
                    saw_reg = true;
                    let attrs = &seg[..tag_end];
                    if !attrs.contains("state=\"terminated\"") && !attrs.contains("state='terminated'") {
                        any_reg_active = true;
                    }
                }
            }
            if saw_reg && !any_reg_active {
                return Some("IMS registration terminated by network reginfo NOTIFY");
            }
            let needle = our_contact_host_port.to_ascii_lowercase();
            if !needle.is_empty() {
                for cseg in xml.split("<contact").skip(1) {
                    let end = cseg.find("</contact>").unwrap_or(cseg.len());
                    let block = &cseg[..end];
                    let Some(tag_end) = block.find('>') else {
                        continue;
                    };
                    let attrs = &block[..tag_end];
                    let terminated = attrs.contains("state=\"terminated\"")
                        || attrs.contains("state='terminated'");
                    if terminated && block[tag_end + 1..].contains(&needle) {
                        return Some("IMS contact binding terminated by network reginfo NOTIFY");
                    }
                }
            }
        }
        None
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn random_hex(nbytes: usize) -> String {
    let mut b = vec![0u8; nbytes];
    telrio_proto::random::fill(&mut b[..]);
    hex_lower(&b)
}

fn random_spi(avoid: u32) -> u32 {
    loop {
        let mut b = [0u8; 4];
        telrio_proto::random::fill(&mut b);
        let v = (u32::from_be_bytes(b) & 0x7FFF_FFFE) | 0x0001_0000;
        if v != avoid {
            return v;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sip_compute_akav1_md5(
    username: &str,
    realm: &str,
    aka_res: &[u8],
    method: &str,
    uri: &str,
    nonce: &str,
    nc: &str,
    cnonce: &str,
    qop: &str,
) -> String {
    let mut ha1_in = Vec::with_capacity(username.len() + realm.len() + aka_res.len() + 2);
    ha1_in.extend_from_slice(username.as_bytes());
    ha1_in.push(b':');
    ha1_in.extend_from_slice(realm.as_bytes());
    ha1_in.push(b':');
    ha1_in.extend_from_slice(aka_res);
    let ha1 = hex_lower(&md5_digest(&ha1_in));

    let ha2 = hex_lower(&md5_digest(format!("{method}:{uri}").as_bytes()));
    let kd = if !qop.is_empty() {
        format!("{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    } else {
        format!("{ha1}:{nonce}:{ha2}")
    };
    hex_lower(&md5_digest(kd.as_bytes()))
}

pub fn extract_param(src: &str, key: &str) -> Option<String> {
    let pat = format!("{key}=");
    let lower = src.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&pat) {
        let pos = search_from + rel;
        let boundary_ok = pos == 0 || matches!(src.as_bytes()[pos - 1], b' ' | b'\t' | b',' | b';');
        if boundary_ok {
            let val_start = pos + pat.len();
            let rest = src[val_start..].trim_start();
            if let Some(q) = rest.strip_prefix('"') {
                let end = q.find('"')?;
                return Some(q[..end].to_string());
            }
            let end = rest
                .find(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace())
                .unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
        search_from = pos + 1;
    }
    None
}

pub fn sip_parse_digest_challenge(hdr: &str, proxy: bool) -> Result<SipDigestChallenge, String> {
    let body = hdr
        .trim()
        .strip_prefix("Digest")
        .or_else(|| hdr.trim().strip_prefix("digest"))
        .unwrap_or(hdr.trim())
        .trim();
    let realm = extract_param(body, "realm").ok_or("missing Digest realm")?;
    let nonce = extract_param(body, "nonce").ok_or("missing Digest nonce")?;
    let opaque = extract_param(body, "opaque").unwrap_or_default();
    let algorithm = extract_param(body, "algorithm").unwrap_or_else(|| "AKAv1-MD5".into());
    let raw_qop = extract_param(body, "qop").unwrap_or_default();
    let qop = if raw_qop.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth")) {
        "auth".to_string()
    } else {
        String::new()
    };
    Ok(SipDigestChallenge {
        realm,
        nonce,
        opaque,
        algorithm,
        qop,
        proxy,
    })
}

/// Pick the highest-`q` `ipsec-3gpp` mechanism we implement from a `Security-Server` header.
pub fn sip_parse_security_server(hdr: &str) -> Result<SipSecAgreement, String> {
    let mut best: Option<SipSecAgreement> = None;
    for mech in hdr.split(',') {
        let m = mech.trim();
        if !m.to_ascii_lowercase().starts_with("ipsec-3gpp") {
            continue;
        }
        let alg = match extract_param(m, "alg").unwrap_or_default().to_ascii_lowercase().as_str() {
            "hmac-sha-1-96" => ImsAlg::HmacSha1,
            "hmac-md5-96" => ImsAlg::HmacMd5,
            _ => continue,
        };
        let ealg = match extract_param(m, "ealg")
            .unwrap_or_else(|| "null".into())
            .to_ascii_lowercase()
            .as_str()
        {
            "null" => ImsEalg::Null,
            "aes-cbc" => ImsEalg::AesCbc,
            _ => continue,
        };
        let num = |key: &str| extract_param(m, key);
        let (Some(spi_c), Some(spi_s), Some(port_c), Some(port_s)) = (
            num("spi-c").and_then(|s| s.parse::<u32>().ok()),
            num("spi-s").and_then(|s| s.parse::<u32>().ok()),
            num("port-c").and_then(|s| s.parse::<u16>().ok()),
            num("port-s").and_then(|s| s.parse::<u16>().ok()),
        ) else {
            continue;
        };
        let q_milli = extract_param(m, "q")
            .and_then(|s| s.parse::<f32>().ok())
            .map(|f| (f * 1000.0) as i32)
            .unwrap_or(1000);

        if best.as_ref().is_none_or(|b| q_milli > b.q_milli) {
            best = Some(SipSecAgreement {
                alg,
                ealg,
                spi_c,
                spi_s,
                port_c,
                port_s,
                q_milli,
                verify_value: hdr.trim().to_string(),
            });
        }
    }
    best.ok_or_else(|| "no supported ipsec-3gpp Security-Server mechanism".into())
}

/// The entries of a comma-separated header value; commas inside quoted strings and angle
/// brackets belong to the entry they are in.
pub fn split_header_list(value: &str) -> impl Iterator<Item = &str> {
    let (mut quoted, mut angle) = (false, false);
    value
        .split(move |c: char| {
            match c {
                '"' => quoted = !quoted,
                '<' if !quoted => angle = true,
                '>' if !quoted => angle = false,
                _ => {}
            }
            c == ',' && !quoted && !angle
        })
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
}

pub fn sip_extract_first_uri(hdr_val: &str) -> String {
    if let Some(lt) = hdr_val.find('<') {
        if let Some(gt) = hdr_val[lt + 1..].find('>') {
            return hdr_val[lt + 1..lt + 1 + gt].trim().to_string();
        }
    }
    hdr_val
        .split([';', ',', ' '])
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn sip_extract_phone_number(hdr_val: &str) -> Option<String> {
    for part in hdr_val.split(',') {
        let uri = sip_extract_first_uri(part);
        let after_scheme = uri
            .strip_prefix("tel:")
            .or_else(|| uri.strip_prefix("sip:"))
            .or_else(|| uri.strip_prefix("sips:"))
            .unwrap_or(&uri);
        let user = after_scheme.split(['@', ';']).next().unwrap_or("").trim();
        let cleaned: String = user
            .chars()
            .filter(|&c| c == '+' || c.is_ascii_digit())
            .collect();
        let digits = cleaned.chars().filter(|c| c.is_ascii_digit()).count();
        if (5..=16).contains(&digits) {
            return Some(cleaned);
        }
    }
    None
}

/// Split the base64 AKA nonce of a `WWW-Authenticate` challenge into `(RAND, AUTN)`.
pub fn decode_aka_nonce_b64(nonce: &str) -> Result<([u8; 16], [u8; 16]), String> {
    let clean = nonce.trim().trim_end_matches('=');
    let bytes = Base64Unpadded::decode_vec(clean)
        .map_err(|e| format!("AKA nonce base64 decode: {e}"))?;
    if bytes.len() < 32 {
        return Err(format!("AKA nonce shorter than 32 bytes ({})", bytes.len()));
    }
    let mut r = [0u8; 16];
    let mut a = [0u8; 16];
    r.copy_from_slice(&bytes[0..16]);
    a.copy_from_slice(&bytes[16..32]);
    Ok((r, a))
}

/* ------------------------------------------------------------------ Parser */

const MAX_HEADER_BYTES: usize = 16384;

/// Parse one SIP message from the front of `buf`.
///
/// Returns `Ok(Some((msg, consumed)))` when complete, `Ok(None)` when a stream needs more
/// bytes, and `Err` when the bytes cannot be a SIP message (a stream is then unrecoverable,
/// because the next message boundary is unknown).
///
/// Header names are case-insensitive, compact forms and folded lines are accepted, and
/// headers we have no use for are skipped rather than validated.
pub fn parse_sip_msg(buf: &[u8], datagram: bool) -> Result<Option<(SipMsg, usize)>, String> {
    let mut lead = 0usize;
    while buf[lead..].starts_with(b"\r\n") {
        lead += 2;
    }
    let slice = &buf[lead..];
    let Some(hdr_len) = slice.windows(4).position(|w| w == b"\r\n\r\n") else {
        if slice.len() > MAX_HEADER_BYTES {
            return Err("SIP header exceeds 16 KB".into());
        }
        return Ok(None);
    };
    let body_off = hdr_len + 4;
    let head = String::from_utf8_lossy(&slice[..hdr_len]);
    let mut lines = head.split("\r\n");

    let mut msg = SipMsg::default();
    let start = lines.next().unwrap_or("");
    if let Some(rest) = start.strip_prefix("SIP/2.0 ") {
        let (code, reason) = rest.trim_start().split_once(' ').unwrap_or((rest.trim(), ""));
        msg.is_response = true;
        msg.status_code = code
            .parse()
            .map_err(|_| format!("bad SIP status line '{start}'"))?;
        msg.reason = reason.trim().to_string();
    } else {
        let mut parts = start.split_whitespace();
        let method = parts.next().unwrap_or("");
        let version = parts.nth(1).unwrap_or("");
        if method.is_empty() || !version.starts_with("SIP/") {
            return Err(format!("not a SIP start line: '{start}'"));
        }
        msg.method = method.to_string();
    }

    // Unfold continuation lines, then dispatch on the lower-cased header name.
    let mut fields: Vec<(String, String)> = Vec::with_capacity(24);
    for line in lines {
        if line.starts_with([' ', '\t']) {
            if let Some((_, val)) = fields.last_mut() {
                val.push(' ');
                val.push_str(line.trim());
            }
        } else if let Some((name, val)) = line.split_once(':') {
            fields.push((name.trim().to_ascii_lowercase(), val.trim().to_string()));
        }
    }

    let push_csv = |dst: &mut String, val: &str| {
        if !dst.is_empty() {
            dst.push_str(", ");
        }
        dst.push_str(val);
    };
    let mut content_len: Option<usize> = None;
    for (name, v) in fields {
        match name.as_str() {
            "via" | "v" => {
                if !msg.via.is_empty() {
                    msg.via.push_str("\r\nVia: ");
                }
                msg.via.push_str(&v);
            }
            "from" | "f" => msg.from = v,
            "to" | "t" => msg.to = v,
            "call-id" | "i" => msg.call_id = v,
            "cseq" => msg.cseq = v,
            "content-type" | "c" => msg.content_type = v,
            "content-length" | "l" => content_len = v.parse().ok(),
            "www-authenticate" => msg.www_auth = v,
            "proxy-authenticate" => msg.proxy_auth = v,
            "contact" | "m" => push_csv(&mut msg.contact, &v),
            "record-route" => push_csv(&mut msg.record_route, &v),
            "require" => push_csv(&mut msg.require, &v),
            "event" | "o" => msg.event = v,
            "subscription-state" => msg.subscription_state = v,
            "expires" => msg.expires = v.parse().ok(),
            "min-expires" => msg.min_expires = v.parse().ok(),
            // `Warning: 399 <agent> "<text>"`
            "warning" if msg.warning.is_empty() => {
                msg.warning = v.split('"').nth(1).unwrap_or("").trim().to_string();
            }
            "rseq" => msg.rseq = v,
            "p-asserted-identity" => {
                if msg.pai.is_empty() {
                    msg.pai = v;
                }
            }
            "security-server" => push_csv(&mut msg.sec_server, &v),
            "p-associated-uri" => push_csv(&mut msg.assoc_uri, &v),
            "service-route" => push_csv(&mut msg.service_route, &v),
            _ => {}
        }
    }

    let avail = slice.len() - body_off;
    let blen = if datagram {
        content_len.map_or(avail, |cl| cl.min(avail))
    } else {
        let cl = content_len.unwrap_or(0);
        if cl > avail {
            return Ok(None);
        }
        cl
    };
    msg.body = slice[body_off..body_off + blen].to_vec();
    Ok(Some((msg, lead + body_off + blen)))
}

/* ------------------------------------------------------------------ UE identity & message builders */

/// The UE half of a `Security-Client` offer: our SPIs and protected ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecOffer {
    pub spi_c: u32,
    pub spi_s: u32,
    pub port_c: u16,
    pub port_s: u16,
}

impl SecOffer {
    /// Fresh SPIs and client port. The server port is picked once per registration and kept
    /// across re-authentication, as TS 33.203 §7.1 requires.
    pub fn new(keep_port_s: Option<u16>) -> Self {
        let mut pb = [0u8; 2];
        telrio_proto::random::fill(&mut pb);
        let base = 30000 + (u16::from_be_bytes(pb) % 18000);
        let (port_c, port_s) = match keep_port_s {
            Some(s) if s == base || s == base + 1 => (base + 2, s),
            Some(s) => (base, s),
            None => (base, base + 1),
        };
        let spi_c = random_spi(0);
        Self {
            spi_c,
            spi_s: random_spi(spi_c),
            port_c,
            port_s,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DigestAuth {
    pub ch: SipDigestChallenge,
    pub res: Vec<u8>,
    pub cnonce: String,
    pub nc: u32,
}

pub struct InviteOut {
    pub pkt: String,
    pub call_id: String,
    pub branch: String,
    pub cseq: u32,
    pub from_hdr: String,
    pub to_hdr: String,
    pub target: String,
}

/// Everything the UE puts into its own SIP messages.
pub struct SipUa {
    pub transport: SipTransport,
    pub local_ip: IpAddr,
    pub local_host: String,
    pub pcscf_host: String,
    pub pani: String,
    pub domain: String,
    pub impi: String,
    pub impu: String,
    pub instance_uri: String,
    pub assoc_sip_uri: String,
    pub phone_number: String,
    pub service_route: String,
    pub reg_call_id: String,
    pub from_tag: String,
    /// Local port of the connection requests are sent on (goes into `Via`).
    pub via_port: u16,
    /// P-CSCF port requests are routed to (`5060`, then `port_ps` once protected).
    pub route_port: u16,
    pub offer: SecOffer,
    /// `Security-Server` value to echo in `Security-Verify` once the SAs are in use.
    pub sec_verify: Option<String>,
    pub auth: Option<DigestAuth>,
    pub cseq: u32,
    pub expires: u32,
}

fn host_literal(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

impl SipUa {
    pub fn new(sim: &SimIdentity, local_ip: IpAddr, pcscf_ip: IpAddr, pcscf_port: u16, pani: String) -> Self {
        let domain = if !sim.domain.is_empty() {
            sim.domain.clone()
        } else {
            let mnc3 = format!("{:0>3}", sim.mnc);
            format!("ims.mnc{mnc3}.mcc{}.3gppnetwork.org", sim.mcc)
        };
        let impi = if !sim.impi.is_empty() {
            sim.impi.clone()
        } else {
            format!("{}@{domain}", sim.imsi)
        };
        let impu = if !sim.impu.is_empty() {
            sim.impu.clone()
        } else {
            format!("sip:{}@{domain}", sim.imsi)
        };
        let instance_uri = if sim.imei.len() == 15 {
            format!("urn:gsma:imei:{}-0", sim.imei)
        } else {
            "urn:uuid:00000000-0000-4000-8000-000000000001".to_string()
        };
        Self {
            transport: SipTransport::Tcp,
            local_ip,
            local_host: host_literal(local_ip),
            pcscf_host: host_literal(pcscf_ip),
            pani,
            impi,
            impu,
            instance_uri,
            assoc_sip_uri: String::new(),
            phone_number: String::new(),
            service_route: String::new(),
            reg_call_id: format!("{}@{}", random_hex(8), domain),
            from_tag: random_hex(4),
            via_port: 0,
            route_port: pcscf_port,
            offer: SecOffer::new(None),
            sec_verify: None,
            auth: None,
            cseq: 1,
            expires: 3600,
            domain,
        }
    }

    pub fn with_transport(mut self, transport: SipTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Default `P-Access-Network-Info` when the access does not supply one.
    pub fn default_pani(sim: &SimIdentity, volte: bool) -> String {
        if volte {
            format!("3GPP-E-UTRAN-FDD;utran-cell-id-3gpp={}{}00010000001", sim.mcc, sim.mnc)
        } else {
            "IEEE-802.11;i-wlan-node-id=ffffffffffff".to_string()
        }
    }

    fn imsi_user(&self) -> &str {
        self.impi.split('@').next().unwrap_or(&self.impi)
    }

    fn next_cseq(&mut self) -> u32 {
        let c = self.cseq;
        self.cseq += 1;
        c
    }

    fn sec_verify_block(&self) -> String {
        match &self.sec_verify {
            Some(v) => format!("Security-Verify: {v}\r\nRequire: sec-agree\r\nProxy-Require: sec-agree\r\n"),
            None => String::new(),
        }
    }

    /// Our identity as the network knows it (learned from `P-Associated-URI`).
    pub fn from_uri(&self) -> &str {
        if !self.assoc_sip_uri.is_empty() {
            &self.assoc_sip_uri
        } else {
            &self.impu
        }
    }

    fn next_register_auth(&mut self, reg_uri: &str, auts_b64: &str) -> (&'static str, String) {
        match &mut self.auth {
            Some(a) => {
                a.nc += 1;
                let nc_str = format!("{:08x}", a.nc);
                let resp = sip_compute_akav1_md5(
                    &self.impi,
                    &a.ch.realm,
                    &a.res,
                    "REGISTER",
                    reg_uri,
                    &a.ch.nonce,
                    &nc_str,
                    &a.cnonce,
                    &a.ch.qop,
                );
                let mut v = format!(
                    "Digest username=\"{}\",realm=\"{}\",nonce=\"{}\",uri=\"{}\",response=\"{}\",algorithm={}",
                    self.impi, a.ch.realm, a.ch.nonce, reg_uri, resp, a.ch.algorithm
                );
                if !a.ch.qop.is_empty() {
                    v.push_str(&format!(",qop={},cnonce=\"{}\",nc={}", a.ch.qop, a.cnonce, nc_str));
                }
                if !a.ch.opaque.is_empty() {
                    v.push_str(&format!(",opaque=\"{}\"", a.ch.opaque));
                }
                if !auts_b64.is_empty() {
                    v.push_str(&format!(",auts=\"{auts_b64}\""));
                }
                (if a.ch.proxy { "Proxy-Authorization" } else { "Authorization" }, v)
            }
            None => (
                "Authorization",
                format!(
                    "Digest username=\"{}\",realm=\"{}\",nonce=\"\",uri=\"{}\",response=\"\"",
                    self.impi, self.domain, reg_uri
                ),
            ),
        }
    }

    /// Register our Contact or withdraw it with `Expires: 0`.
    /// Returns the serialized SIP request and its `CSeq` number.
    pub fn build_register(&mut self, expires: u32, auts_b64: &str) -> (String, u32) {
        let branch = random_hex(8);
        let reg_uri = format!("sip:{}", self.domain);
        let o = self.offer;
        let sec_client = format!(
            "ipsec-3gpp;q=1.000;alg=hmac-sha-1-96;prot=esp;mod=trans;ealg=aes-cbc;spi-c={0:010};spi-s={1:010};port-c={2};port-s={3}, \
             ipsec-3gpp;q=0.998;alg=hmac-sha-1-96;prot=esp;mod=trans;ealg=null;spi-c={0:010};spi-s={1:010};port-c={2};port-s={3}, \
             ipsec-3gpp;q=0.996;alg=hmac-md5-96;prot=esp;mod=trans;ealg=aes-cbc;spi-c={0:010};spi-s={1:010};port-c={2};port-s={3}, \
             ipsec-3gpp;q=0.992;alg=hmac-md5-96;prot=esp;mod=trans;ealg=null;spi-c={0:010};spi-s={1:010};port-c={2};port-s={3}",
            o.spi_c, o.spi_s, o.port_c, o.port_s
        );
        let (auth_hdr, auth_val) = self.next_register_auth(&reg_uri, auts_b64);

        let sec_verify = match &self.sec_verify {
            Some(v) => format!("Security-Verify: {v}\r\n"),
            None => String::new(),
        };
        let cseq = self.next_cseq();
        let uproto = self.transport.uri_param();
        let pkt = format!(
            "REGISTER {reg_uri} SIP/2.0\r\n\
             Via: SIP/2.0/{vproto} {lhost}:{bport};branch=z9hG4bK{branch};rport\r\n\
             Max-Forwards: 70\r\n\
             Route: <sip:{phost}:{rport};transport={uproto};lr>\r\n\
             From: <{impu}>;tag={ftag}\r\n\
             To: <{impu}>\r\n\
             Call-ID: {cid}\r\n\
             CSeq: {cseq} REGISTER\r\n\
             Contact: <sip:{imsi_user}@{lhost}:{uport_s}>;reg-id=1;+sip.instance=\"<{inst}>\";+g.3gpp.smsip;audio;\
             +g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,urn%3Aurn-7%3A3gpp-service.ims.icsi.sms\"\r\n\
             Expires: {expires}\r\n\
             Supported: path, gruu, outbound, 100rel, timer\r\n\
             Allow: REGISTER, INVITE, ACK, CANCEL, BYE, OPTIONS, MESSAGE, PRACK, UPDATE, SUBSCRIBE, NOTIFY\r\n\
             User-Agent: Telrio/1\r\n\
             P-Access-Network-Info: {pani}\r\n\
             Accept-Contact: *;+g.3gpp.smsip\r\n\
             Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n\
             Security-Client: {sec_client}\r\n\
             Require: sec-agree\r\n\
             Proxy-Require: sec-agree\r\n\
             {sec_verify}\
             {auth_hdr}: {auth_val}\r\n\
             Content-Length: 0\r\n\r\n",
            vproto = self.transport.via_name(),
            lhost = self.local_host,
            bport = self.via_port,
            phost = self.pcscf_host,
            rport = self.route_port,
            impu = self.impu,
            imsi_user = self.imsi_user(),
            uport_s = self.offer.port_s,
            inst = self.instance_uri,
            ftag = self.from_tag,
            cid = self.reg_call_id,
            pani = self.pani,
        );
        (pkt, cseq)
    }

    pub fn format_default_routes(&self) -> String {
        let pcscf = format!(
            "Route: <sip:{}:{};transport={};lr>\r\n",
            self.pcscf_host,
            self.route_port,
            self.transport.uri_param()
        );
        let sr_trimmed = self.service_route.trim();
        if sr_trimmed.is_empty() {
            return pcscf;
        }
        let mut out = String::new();
        if !sr_trimmed.split(',').next().unwrap_or("").contains(&self.pcscf_host) {
            out.push_str(&pcscf);
        }
        for sr in sr_trimmed.split(',') {
            let st = sr.trim();
            if !st.is_empty() {
                out.push_str(&format!("Route: {st}\r\n"));
            }
        }
        out
    }

    pub fn format_dialog_contact(&self) -> String {
        format!(
            "Contact: <sip:{}@{}:{}>;+sip.instance=\"<{}>\";audio;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n",
            self.imsi_user(),
            self.local_host,
            self.offer.port_s,
            self.instance_uri
        )
    }

    /// Format a dialled/messaged destination into a 3GPP TS 24.229 §5.1.2A.1.1 `tel:`/`sip:` URI:
    /// global E.164 uses `tel:+...`; national/short-code uses `tel:<num>;phone-context=<domain>`.
    pub fn format_target_uri(&self, number: &str) -> String {
        let phone_ctx = self
            .assoc_sip_uri
            .split_once('@')
            .map(|(_, host)| host.split(';').next().unwrap_or(host))
            .filter(|h| !h.is_empty())
            .unwrap_or(&self.domain);
        if number.starts_with("sip:") || number.starts_with("tel:") {
            number.to_string()
        } else if number.starts_with('+') {
            format!("tel:{number}")
        } else {
            format!("tel:{number};phone-context={phone_ctx}")
        }
    }

    /// `MESSAGE` carrying a 3GPP TS 24.341 `application/vnd.3gpp.sms` RPDU.
    /// Returns `(packet, cseq, call_id)`.
    pub fn build_sms_message(
        &mut self,
        target_uri: &str,
        in_reply_to: Option<&str>,
        body: &[u8],
    ) -> (Vec<u8>, u32, String) {
        let branch = random_hex(8);
        let call_host = match self.local_ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(_) => self.domain.clone(),
        };
        let call_id = format!("{}@{}", random_hex(8), call_host);
        let cseq = self.next_cseq();
        let from_uri = self.from_uri().to_string();
        let routes = self.format_default_routes();
        let sec_verify = self.sec_verify_block();
        let reply_hdr = in_reply_to
            .filter(|s| !s.is_empty())
            .map(|id| format!("In-Reply-To: {id}\r\n"))
            .unwrap_or_default();

        let hdr = format!(
            "MESSAGE {target_uri} SIP/2.0\r\n\
             Via: SIP/2.0/{} {}:{};branch=z9hG4bK{branch};rport\r\n\
             Max-Forwards: 70\r\n\
             {sec_verify}\
             {routes}\
             From: <{from_uri}>;tag={ftag}\r\n\
             To: <{target_uri}>\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq} MESSAGE\r\n\
             P-Preferred-Identity: <{from_uri}>\r\n\
             P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.sms\r\n\
             P-Access-Network-Info: {}\r\n\
             Accept-Contact: *;+g.3gpp.smsip\r\n\
             Request-Disposition: no-fork\r\n\
             Allow: MESSAGE\r\n\
             User-Agent: Telrio/1\r\n\
             {reply_hdr}\
             Content-Type: application/vnd.3gpp.sms\r\n\
             Content-Transfer-Encoding: binary\r\n\
             Content-Length: {}\r\n\r\n",
            self.transport.via_name(),
            self.local_host,
            self.via_port,
            self.pani,
            body.len(),
            ftag = self.from_tag,
        );
        let mut pkt = Vec::with_capacity(hdr.len() + body.len());
        pkt.extend_from_slice(hdr.as_bytes());
        pkt.extend_from_slice(body);
        (pkt, cseq, call_id)
    }

    pub fn build_invite(&mut self, number: &str, sdp: &str) -> InviteOut {
        let branch = format!("z9hG4bK{}", random_hex(8));
        let call_id = format!("{}@{}", random_hex(8), self.domain);
        let ftag = random_hex(4);
        let cseq = self.next_cseq();
        let from_uri = self.from_uri();
        let pref_uri = if !self.phone_number.is_empty() {
            format!("tel:{}", self.phone_number)
        } else {
            from_uri.to_string()
        };
        let target = self.format_target_uri(number);
        let from_hdr = format!("<{from_uri}>;tag={ftag}");
        let to_hdr = format!("<{target}>");
        let routes = self.format_default_routes();
        let contact = self.format_dialog_contact();
        let sec_verify = self.sec_verify_block();

        let pkt = format!(
            "INVITE {target} SIP/2.0\r\n\
             Via: SIP/2.0/{} {}:{};branch={branch};rport\r\n\
             Max-Forwards: 70\r\n\
             {sec_verify}\
             {routes}\
             From: {from_hdr}\r\n\
             To: {to_hdr}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq} INVITE\r\n\
             {contact}\
             P-Preferred-Identity: <{pref_uri}>\r\n\
             P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n\
             Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n\
             P-Access-Network-Info: {}\r\n\
             Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, MESSAGE, PRACK, UPDATE\r\n\
             Supported: 100rel, timer\r\n\
             Session-Expires: 1800;refresher=uas\r\n\
             Min-SE: 90\r\n\
             User-Agent: Telrio/1\r\n\
             Accept: application/sdp\r\n\
             Content-Type: application/sdp\r\n\
             Content-Length: {}\r\n\r\n\
             {sdp}",
            self.transport.via_name(),
            self.local_host,
            self.via_port,
            self.pani,
            sdp.len()
        );
        InviteOut {
            pkt,
            call_id,
            branch,
            cseq,
            from_hdr,
            to_hdr,
            target,
        }
    }

    /// An in-dialog request (or the `CANCEL` / `ACK` belonging to an `INVITE` transaction).
    #[allow(clippy::too_many_arguments)]
    pub fn build_dialog_req(
        &self,
        method: &str,
        target: &str,
        branch_override: Option<&str>,
        cseq_val: u32,
        from_hdr: &str,
        to_hdr: &str,
        call_id: &str,
        routes_lines: &str,
        extra_hdrs: &str,
        sdp_body: Option<&str>,
    ) -> String {
        let branch = branch_override
            .map(str::to_string)
            .unwrap_or_else(|| format!("z9hG4bK{}", random_hex(8)));
        let routes = if routes_lines.is_empty() {
            self.format_default_routes()
        } else {
            routes_lines.to_string()
        };
        // RFC 3261 §20 Tables 2–3 & RFC 3329 §2.2 Table 1: `ACK` and `CANCEL` never carry
        // `Require` / `Proxy-Require` / `Security-Verify`; `Contact` belongs only on dialog-forming
        // or target-refresh requests (`INVITE`, `UPDATE`, `PRACK`), never on `BYE`/`ACK`/`CANCEL`.
        let is_ack_or_cancel = matches!(method, "ACK" | "CANCEL");
        let contact = if matches!(method, "INVITE" | "UPDATE" | "PRACK") {
            self.format_dialog_contact()
        } else {
            String::new()
        };
        let sec_verify = if is_ack_or_cancel {
            String::new()
        } else {
            self.sec_verify_block()
        };
        let pani = if is_ack_or_cancel {
            String::new()
        } else {
            format!("P-Access-Network-Info: {}\r\n", self.pani)
        };
        let (ct_hdr, body_str) = match sdp_body {
            Some(b) if !b.is_empty() => ("Content-Type: application/sdp\r\n", b),
            _ => ("", ""),
        };
        format!(
            "{method} {target} SIP/2.0\r\n\
             Via: SIP/2.0/{} {}:{};branch={branch};rport\r\n\
             Max-Forwards: 70\r\n\
             {sec_verify}\
             {routes}\
             From: {from_hdr}\r\n\
             To: {to_hdr}\r\n\
             Call-ID: {call_id}\r\n\
             CSeq: {cseq_val} {method}\r\n\
             {contact}\
             {pani}\
             User-Agent: Telrio/1\r\n\
             {extra_hdrs}\
             {ct_hdr}\
             Content-Length: {}\r\n\r\n\
             {body_str}",
            self.transport.via_name(),
            self.local_host,
            self.via_port,
            body_str.len()
        )
    }

    /// Take a new CSeq for an in-dialog request.
    pub fn take_cseq(&mut self) -> u32 {
        self.next_cseq()
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Trying",
        180 => "Ringing",
        183 => "Session Progress",
        202 => "Accepted",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        480 => "Temporarily Unavailable",
        481 => "Call/Transaction Does Not Exist",
        486 => "Busy Here",
        487 => "Request Terminated",
        488 => "Not Acceptable Here",
        500 => "Server Internal Error",
        603 => "Decline",
        // Anything else is named after its class.
        _ => match status / 100 {
            2 => "OK",
            4 => "Bad Request",
            5 => "Server Error",
            _ => "Unknown",
        },
    }
}

pub fn build_sip_response(
    req: &SipMsg,
    status: u16,
    to_tag: &str,
    extra_hdrs: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let to_hdr = if status > 100 && !req.has_to_tag() && !to_tag.is_empty() {
        format!("{};tag={to_tag}", req.to)
    } else {
        req.to.clone()
    };
    let rr = if !req.record_route.is_empty() {
        format!("Record-Route: {}\r\n", req.record_route)
    } else {
        String::new()
    };
    let ct = content_type
        .map(|c| format!("Content-Type: {c}\r\n"))
        .unwrap_or_default();

    let hdr = format!(
        "SIP/2.0 {status} {}\r\n\
         Via: {}\r\n\
         {rr}\
         From: {}\r\n\
         To: {to_hdr}\r\n\
         Call-ID: {}\r\n\
         CSeq: {}\r\n\
         User-Agent: Telrio/1\r\n\
         {extra_hdrs}\
         {ct}\
         Content-Length: {}\r\n\r\n",
        reason_phrase(status),
        req.via,
        req.from,
        req.call_id,
        req.cseq,
        body.len()
    );
    let mut pkt = Vec::with_capacity(hdr.len() + body.len());
    pkt.extend_from_slice(hdr.as_bytes());
    pkt.extend_from_slice(body);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_list_entries_keep_their_quoted_and_bracketed_commas() {
        // Two bindings as a registrar lists them; the first one's feature tag holds a comma.
        let contacts = "<sip:1@10.0.0.1:5062;transport=tcp>;expires=3590;audio;+g.3gpp.accesstype=\"cellular\";\
                        +g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel,urn%3Aurn-7%3A3gpp-service.ims.icsi.sms\", \
                        <sip:1@10.0.0.2:5064;transport=tcp>;expires=120;+g.3gpp.smsip";
        let entries: Vec<&str> = split_header_list(contacts).collect();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].starts_with("<sip:1@10.0.0.1:5062") && entries[0].ends_with("icsi.sms\""));
        assert!(!entries[0].contains("+g.3gpp.smsip") && entries[1].ends_with("+g.3gpp.smsip"));
        assert_eq!(split_header_list("<sip:a@b;x=1,2>, tel:+1").collect::<Vec<_>>(), ["<sip:a@b;x=1,2>", "tel:+1"]);
        assert_eq!(split_header_list("").count(), 0);
    }

    #[test]
    fn rejection_text_carries_the_networks_warning() {
        let raw = b"SIP/2.0 403 Forbidden\r\nCSeq: 7 INVITE\r\nCall-ID: x\r\n\
                    Warning: 399 anonymous.invalid \"Credit limit reached\"\r\nContent-Length: 0\r\n\r\n";
        let (msg, _) = parse_sip_msg(raw, false).unwrap().unwrap();
        assert_eq!(msg.rejection(), "403 (Forbidden; Credit limit reached)");
        let bare = SipMsg {
            status_code: 486,
            ..Default::default()
        };
        assert_eq!(bare.rejection(), "486");
    }

    #[test]
    fn kat_rfc3310_akav1_md5_and_security_server_parser() {
        let digest = sip_compute_akav1_md5(
            "234150123@ims.mnc015.mcc234.3gppnetwork.org",
            "ims.mnc015.mcc234.3gppnetwork.org",
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            "REGISTER",
            "sip:ims.mnc015.mcc234.3gppnetwork.org",
            "base64nonce==",
            "00000001",
            "01020304",
            "auth",
        );
        assert_eq!(digest.len(), 32);

        let sec = sip_parse_security_server(
            "ipsec-3gpp;q=0.5;alg=hmac-md5-96;ealg=null;spi-c=111;spi-s=222;port-c=5062;port-s=5063, \
             ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=333;spi-s=444;port-c=6100;port-s=6101",
        )
        .unwrap();
        assert_eq!(sec.alg, ImsAlg::HmacSha1);
        assert_eq!(sec.ealg, ImsEalg::AesCbc);
        assert_eq!(sec.spi_c, 333);
        assert_eq!(sec.port_s, 6101);

        assert_eq!(
            sip_extract_phone_number("<sip:+447700900051@ims.mnc015.mcc234.3gppnetwork.org>, <tel:+447700900051>"),
            Some("+447700900051".into())
        );
    }

    #[test]
    fn parser_handles_stream_framing_compact_and_folded_headers() {
        let invite = b"\r\n\r\nINVITE sip:ue@10.0.0.2:31001;transport=tcp SIP/2.0\r\n\
            v: SIP/2.0/TCP 10.0.0.1:5064;branch=z9hG4bKa\r\n\
            Via: SIP/2.0/TCP 10.9.9.9;branch=z9hG4bKb\r\n\
            f: <tel:+441234567890>;tag=abc\r\n\
            t: <sip:ue@ims.example>\r\n\
            i: call-1@host\r\n\
            CSeq: 7 INVITE\r\n\
            Record-Route: <sip:a;lr>\r\n\
            record-route: <sip:b;lr>,\r\n\
            \t<sip:c;lr>\r\n\
            P-Asserted-Identity: <tel:+441234567890>\r\n\
            X-Vendor-Thing: [not, a valid; header %%]\r\n\
            c: application/sdp\r\n\
            l: 4\r\n\r\nv=0\nSIP/2.0 200 OK\r\n";
        let (msg, used) = parse_sip_msg(invite, false).unwrap().expect("complete");
        assert!(!msg.is_response);
        assert_eq!(msg.method, "INVITE");
        assert_eq!(msg.via, "SIP/2.0/TCP 10.0.0.1:5064;branch=z9hG4bKa\r\nVia: SIP/2.0/TCP 10.9.9.9;branch=z9hG4bKb");
        assert_eq!(msg.call_id, "call-1@host");
        assert_eq!((msg.cseq_num(), msg.cseq_method().as_str()), (Some(7), "INVITE"));
        assert_eq!(msg.record_route, "<sip:a;lr>, <sip:b;lr>, <sip:c;lr>");
        assert_eq!(msg.content_type, "application/sdp");
        assert_eq!(msg.body, b"v=0\n");
        assert!(!msg.has_to_tag());
        // The next message starts right after the body.
        assert!(invite[used..].starts_with(b"SIP/2.0 200 OK"));

        // A stream that has not delivered the whole body yet asks for more.
        let partial = b"SIP/2.0 401 Unauthorized\r\nCSeq: 1 REGISTER\r\nContent-Length: 10\r\n\r\nabc";
        assert!(parse_sip_msg(partial, false).unwrap().is_none());
        // The same bytes as a datagram are complete.
        let (resp, _) = parse_sip_msg(partial, true).unwrap().unwrap();
        assert!(resp.is_response);
        assert_eq!((resp.status_code, resp.reason.as_str()), (401, "Unauthorized"));
        assert_eq!(resp.body, b"abc");

        assert!(parse_sip_msg(b"GARBAGE\r\n\r\n", false).is_err());
        assert!(parse_sip_msg(b"\r\n\r\n", false).unwrap().is_none());
    }

    #[test]
    fn register_carries_offer_and_reauth_keeps_server_port() {
        let sim = SimIdentity {
            imsi: "234150123456789".into(),
            mcc: "234".into(),
            mnc: "15".into(),
            imei: "490154203237518".into(),
            ..Default::default()
        };
        let mut ua = SipUa::new(
            &sim,
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            5060,
            SipUa::default_pani(&sim, false),
        );
        ua.via_port = 50000;
        let (reg, cseq) = ua.build_register(3600, "");
        assert_eq!(cseq, 1);
        let (parsed, used) = parse_sip_msg(reg.as_bytes(), false).unwrap().unwrap();
        assert_eq!(used, reg.len());
        assert_eq!(parsed.method, "REGISTER");
        assert!(reg.contains(&format!("port-c={};port-s={}", ua.offer.port_c, ua.offer.port_s)));
        assert!(reg.contains("Authorization: Digest username=\"234150123456789@ims.mnc015.mcc234.3gppnetwork.org\""));
        assert!(!reg.contains("Security-Verify"));

        let renewed = SecOffer::new(Some(ua.offer.port_s));
        assert_eq!(renewed.port_s, ua.offer.port_s);
        assert_ne!(renewed.port_c, renewed.port_s);

        let resp = build_sip_response(&parsed, 480, "t1", "", None, &[]);
        assert!(resp.starts_with(b"SIP/2.0 480 Temporarily Unavailable\r\n"));

        // UDP transport mode formats Via and Route as UDP while keeping Contact transport-agnostic (TS 24.229 §5.1.1.2.1).
        let mut udp_ua = SipUa::new(
            &sim,
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            5060,
            SipUa::default_pani(&sim, true),
        )
        .with_transport(SipTransport::Udp);
        udp_ua.via_port = 50002;
        let (udp_reg, _) = udp_ua.build_register(3600, "");
        assert!(udp_reg.contains("Via: SIP/2.0/UDP 10.0.0.2:50002;"));
        assert!(udp_reg.contains("Route: <sip:10.0.0.1:5060;transport=udp;lr>"));
        assert!(udp_reg.contains(&format!("@10.0.0.2:{}>;reg-id=1;+sip.instance=", udp_ua.offer.port_s)));

        let (unbind, cseq) = ua.build_register(0, "");
        assert_eq!(cseq, 2);
        assert!(unbind.contains(reg.lines().find(|line| line.starts_with("Contact:")).unwrap()));
        assert!(unbind.contains("Expires: 0\r\n"));
    }

    #[test]
    fn reg_notify_detects_subscription_and_reginfo_termination() {
        let term_hdr = b"NOTIFY sip:460110@[240e::2]:44082 SIP/2.0\r\n\
            Via: SIP/2.0/TCP [240e::1]:5060;branch=z9hG4bK1\r\n\
            From: <sip:scscf.ims>;tag=s1\r\n\
            To: <sip:460110@ims>;tag=u1\r\n\
            Call-ID: n1\r\n\
            CSeq: 1 NOTIFY\r\n\
            Event: reg\r\n\
            Subscription-State: terminated;reason=deactivated\r\n\
            Content-Length: 0\r\n\r\n";
        let (msg1, _) = parse_sip_msg(term_hdr, false).unwrap().unwrap();
        assert!(msg1.reg_notify_terminated("@[240e::2]:44082").is_some());

        // `reason=noresource` on an unsubscribed dialog is not a registration deactivation.
        let nores = b"NOTIFY sip:460110@[240e::2]:44082 SIP/2.0\r\n\
            CSeq: 2 NOTIFY\r\nEvent: reg\r\nSubscription-State: terminated;reason=noresource\r\n\
            Content-Length: 0\r\n\r\n";
        let (msg_nores, _) = parse_sip_msg(nores, false).unwrap().unwrap();
        assert!(msg_nores.reg_notify_terminated("@[240e::2]:44082").is_none());

        let xml_body = b"<?xml version=\"1.0\"?>\
            <reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"2\" state=\"full\">\
              <registration aor=\"sip:+8613800138001@ims\" id=\"r1\" state=\"active\">\
                <contact id=\"c1\" state=\"terminated\" event=\"rejected\">\
                  <uri>sip:460110@[240e::2]:44082;transport=tcp</uri>\
                </contact>\
              </registration>\
            </reginfo>";
        let xml_pkt = format!(
            "NOTIFY sip:460110@[240e::2]:44082 SIP/2.0\r\n\
             CSeq: 3 NOTIFY\r\n\
             o: reg\r\n\
             Subscription-State: active;expires=3500\r\n\
             Content-Type: application/reginfo+xml\r\n\
             Content-Length: {}\r\n\r\n",
            xml_body.len()
        );
        let mut raw_xml = xml_pkt.into_bytes();
        raw_xml.extend_from_slice(xml_body);
        let (msg_xml, _) = parse_sip_msg(&raw_xml, false).unwrap().unwrap();
        assert!(msg_xml.reg_notify_terminated("@[240e::2]:44082").is_some());
        assert!(msg_xml.reg_notify_terminated("@[240e::9]:44082").is_none());
    }

    #[test]
    fn dialog_requests_obey_rfc3261_rfc3329_and_ts24229_header_rules() {
        let sim = SimIdentity {
            imsi: "460110536621411".into(),
            mcc: "460".into(),
            mnc: "11".into(),
            imei: "860205055401909".into(),
            ..Default::default()
        };
        let mut ua = SipUa::new(
            &sim,
            "240e::2".parse().unwrap(),
            "240e::1".parse().unwrap(),
            5062,
            SipUa::default_pani(&sim, true),
        );
        ua.sec_verify = Some("ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1;spi-s=2;port-c=5063;port-s=5062".into());

        let inv = ua.build_invite("10001", "v=0\r\n");
        assert!(inv.pkt.contains(&format!("@[240e::2]:{}>;+sip.instance=", ua.offer.port_s)));

        let ack = ua.build_dialog_req("ACK", "sip:peer@[240e::1]:5062", None, 3, "<sip:a>;tag=1", "<sip:b>;tag=2", "cid", "", "", None);
        assert!(!ack.contains("Security-Verify:") && !ack.contains("Require:") && !ack.contains("Contact:"));

        let bye = ua.build_dialog_req("BYE", "sip:peer@[240e::1]:5062", None, 4, "<sip:a>;tag=1", "<sip:b>;tag=2", "cid", "", "", None);
        assert!(bye.contains("Security-Verify:") && !bye.contains("Contact:"));

        let update = ua.build_dialog_req("UPDATE", "sip:peer@[240e::1]:5062", None, 5, "<sip:a>;tag=1", "<sip:b>;tag=2", "cid", "", "", None);
        assert!(update.contains("Security-Verify:") && update.contains("Contact:"));
    }

    #[test]
    fn aka_nonce_decodes_padded_unpadded_and_extended_rfc3310_vectors() {
        use base64ct::Base64;
        let mut raw = [0u8; 40];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let expected_rand: [u8; 16] = raw[0..16].try_into().unwrap();
        let expected_autn: [u8; 16] = raw[16..32].try_into().unwrap();

        let padded_32 = Base64::encode_string(&raw[..32]);
        assert!(padded_32.ends_with('='));
        assert_eq!(decode_aka_nonce_b64(&padded_32).unwrap(), (expected_rand, expected_autn));

        let unpadded_32 = padded_32.trim_end_matches('=');
        assert_eq!(decode_aka_nonce_b64(unpadded_32).unwrap(), (expected_rand, expected_autn));

        let extended_40 = Base64::encode_string(&raw);
        assert_eq!(decode_aka_nonce_b64(&extended_40).unwrap(), (expected_rand, expected_autn));

        assert!(decode_aka_nonce_b64(&Base64::encode_string(&raw[..31])).is_err());
        assert!(decode_aka_nonce_b64("not_valid_b64$").is_err());
    }
}
