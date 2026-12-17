//! IKEv2 SWu ePDG client.
//!
//! - `connect`: async `IKE_SA_INIT` (COOKIE, forced NAT-T float to 4500) and `IKE_AUTH` with
//!   EAP-AKA, RFC 7383 `SKF` reassembly, `CP(CFG_REQUEST)` and `DEVICE_IDENTITY`.
//! - `IkeSa`: the established SA as a sans-IO state machine — DPD, Child SA and IKE SA rekey,
//!   MOBIKE and peer-initiated exchanges. It consumes packets and timer ticks and queues the
//!   packets to send; the SWu link owns the socket.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use telrio_proto::LineStage;
use tokio::net::UdpSocket;

use crate::ims::dh::{IkeDh, IKE_DH_MODP_1024, IKE_DH_MODP_2048};
use crate::ims::crypto::eap_aka_format_nai;
use crate::ims::eap_aka::{EapAkaCtx, EapStep};
use crate::ims::ike_wire::*;
use crate::ims::sim::Sim;
use crate::modem::SimIdentity;

const MAX_SKF_FRAGS: usize = 16;
const MAX_SKF_TOTAL: usize = 16384;
const DEFAULT_CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

const DPD_IDLE: Duration = Duration::from_secs(90);
/// How long each transmission of a handshake request waits for its response. A lost datagram
/// costs a second, not five; a peer that stays silent for fifteen fails the attempt.
const RETRANSMIT: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];
/// The same for an established SA, which is given longer: giving up here takes a working
/// registration (and any call) down with it, so it has to outlast a path that stalls a while.
const SA_RETRANSMIT: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(16),
];
const CHILD_REKEY_EVERY: Duration = Duration::from_secs(2700);
const IKE_REKEY_EVERY: Duration = Duration::from_secs(10800);
const OLD_ESP_GRACE: Duration = Duration::from_secs(5);
const OLD_IKE_GRACE: Duration = Duration::from_secs(30);
const IKE_PORT: u16 = 500;
const NATT_PORT: u16 = 4500;

pub struct IkeCfg {
    pub epdg_host: String,
    pub apn: String,
    pub wan_iface: String,
    pub legacy_proposal: bool,
    pub eap_only: bool,
    pub verify_cert: bool,
}

/// Pin a socket to a specific network interface when `ifname` is non-empty.
pub fn bind_to_iface(fd: i32, is_ipv6: bool, ifname: &str) {
    if ifname.is_empty() {
        return;
    }
    let Ok(cs) = std::ffi::CString::new(ifname) else {
        return;
    };
    #[cfg(target_os = "linux")]
    {
        let _ = is_ipv6;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                cs.as_ptr().cast(),
                (ifname.len() + 1) as libc::socklen_t,
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let idx = unsafe { libc::if_nametoindex(cs.as_ptr()) };
        if idx != 0 {
            let (level, opt) = if is_ipv6 {
                (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
            } else {
                (libc::IPPROTO_IP, libc::IP_BOUND_IF)
            };
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    level,
                    opt,
                    (&idx as *const libc::c_uint).cast(),
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                );
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (fd, is_ipv6, cs);
}

/// Non-blocking UDP socket connected to the ePDG, optionally pinned to the WAN interface.
pub fn open_epdg_socket(remote: SocketAddr, wan_iface: &str) -> Result<UdpSocket, String> {
    let any: SocketAddr = if remote.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let sock = std::net::UdpSocket::bind(any).map_err(|e| format!("UDP bind failed: {e}"))?;
    bind_to_iface(sock.as_raw_fd(), remote.is_ipv6(), wan_iface);
    sock.connect(remote).map_err(|e| match e.kind() {
        std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable => {
            "Waiting for WAN network route".to_string()
        }
        _ => format!("UDP connect({remote}) failed: {e}"),
    })?;
    sock.set_nonblocking(true).map_err(|e| e.to_string())?;
    UdpSocket::from_std(sock).map_err(|e| e.to_string())
}

/// Local address the host would use to reach `remote` right now (routing lookup, no traffic).
pub fn probe_local_addr(remote: SocketAddr, wan_iface: &str) -> Option<IpAddr> {
    let any: SocketAddr = if remote.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let sock = std::net::UdpSocket::bind(any).ok()?;
    bind_to_iface(sock.as_raw_fd(), remote.is_ipv6(), wan_iface);
    sock.connect(remote).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn fill_nonzero(buf: &mut [u8]) {
    loop {
        telrio_proto::random::fill(buf);
        if buf.iter().any(|&b| b != 0) {
            return;
        }
    }
}

fn ke_body(group: u16, public: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + public.len());
    b.extend_from_slice(&group.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(public);
    b
}

fn notify(ntype: u16, data: &[u8]) -> IkePayload {
    IkePayload::new(IKE_PL_NOTIFY, ike_build_notify_body(0, &[], ntype, data))
}

/* ------------------------------------------------------------------ One IKE SA's crypto identity */

#[derive(Clone)]
struct Role {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    is_initiator: bool,
    suite: IkeSuite,
    keys: IkeKeys,
}

impl Role {
    fn owns(&self, hdr: &IkeHdr) -> bool {
        hdr.spi_i == self.spi_i && hdr.spi_r == self.spi_r
    }

    fn tx_keys(&self) -> (&[u8], &[u8]) {
        if self.is_initiator {
            (&self.keys.sk_ei, &self.keys.sk_ai)
        } else {
            (&self.keys.sk_er, &self.keys.sk_ar)
        }
    }

    fn rx_keys(&self) -> (&[u8], &[u8]) {
        if self.is_initiator {
            (&self.keys.sk_er, &self.keys.sk_ar)
        } else {
            (&self.keys.sk_ei, &self.keys.sk_ai)
        }
    }

    fn seal(&self, exchange: u8, msg_id: u32, response: bool, pls: &[IkePayload]) -> Result<Vec<u8>, String> {
        let mut flags = if self.is_initiator { IKE_FLAG_INITIATOR } else { 0 };
        if response {
            flags |= IKE_FLAG_RESPONSE;
        }
        let hdr = IkeHdr {
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            next_payload: 0,
            version: IKE_VERSION_2_0,
            exchange,
            flags,
            msg_id,
            length: 0,
        };
        let (enc, auth) = self.tx_keys();
        ike_encrypt_sk(&hdr, pls, &self.suite, enc, auth)
    }

    fn open(&self, pkt: &[u8]) -> Result<(IkeHdr, Vec<IkePayload>), String> {
        let (enc, auth) = self.rx_keys();
        let (hdr, first, plain) = ike_decrypt_sk(pkt, &self.suite, enc, auth)?;
        Ok((hdr, ike_parse_payloads(first, &plain)?))
    }
}

/* ------------------------------------------------------------------ Handshake */

/// Strip RFC 3948 framing: `Some(ike)` for an IKE message, `None` for keepalives and ESP.
fn natt_ike(raw: &[u8], natt: bool) -> Option<&[u8]> {
    if !natt {
        return Some(raw);
    }
    (raw.len() > 4 && raw[..4] == [0, 0, 0, 0]).then(|| &raw[4..])
}

async fn send_ike(sock: &UdpSocket, pkt: &[u8], natt: bool) -> Result<(), String> {
    let res = if natt {
        let mut framed = Vec::with_capacity(4 + pkt.len());
        framed.extend_from_slice(&[0, 0, 0, 0]);
        framed.extend_from_slice(pkt);
        sock.send(&framed).await
    } else {
        sock.send(pkt).await
    };
    res.map(|_| ()).map_err(|e| format!("UDP send failed: {e}"))
}

/// Send `req` and wait for a response accepted by `accept`, retransmitting on timeout.
async fn exchange<T>(
    sock: &UdpSocket,
    req: &[u8],
    natt: bool,
    mut accept: impl FnMut(&[u8]) -> Result<Option<T>, String>,
) -> Result<Option<T>, String> {
    let mut raw = [0u8; 4096];
    for (attempt, wait) in RETRANSMIT.into_iter().enumerate() {
        if attempt > 0 {
            log::debug!("IKE: no reply, retransmitting (attempt {})", attempt + 1);
        }
        send_ike(sock, req, natt).await?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let n = match tokio::time::timeout_at(deadline, sock.recv(&mut raw)).await {
                Err(_) => break,
                Ok(Err(e)) => return Err(format!("UDP recv failed: {e}")),
                Ok(Ok(n)) => n,
            };
            let Some(pkt) = natt_ike(&raw[..n], natt) else {
                continue;
            };
            if let Some(v) = accept(pkt)? {
                return Ok(Some(v));
            }
        }
    }
    Ok(None)
}

async fn exchange_encrypted(
    sock: &UdpSocket,
    role: &Role,
    exch: u8,
    msg_id: u32,
    pls: &[IkePayload],
) -> Result<Vec<IkePayload>, String> {
    let req = role.seal(exch, msg_id, false, pls)?;
    let (enc, auth) = role.rx_keys();
    let mut frags: Vec<Option<Vec<u8>>> = vec![None; MAX_SKF_FRAGS];
    let mut expected = 0u16;
    let mut got = 0u16;
    let mut frag1_next = IKE_PL_NONE;

    exchange(sock, &req, true, |pkt| {
        let Ok(h) = IkeHdr::parse(pkt) else {
            return Ok(None);
        };
        if !role.owns(&h)
            || h.exchange != exch
            || h.msg_id != msg_id
            || (h.flags & IKE_FLAG_RESPONSE) == 0
            || ((h.flags & IKE_FLAG_INITIATOR) != 0) == role.is_initiator
        {
            return Ok(None);
        }
        if h.next_payload == IKE_PL_SK {
            let Ok((_, first, plain)) = ike_decrypt_sk(pkt, &role.suite, enc, auth) else {
                return Ok(None);
            };
            return ike_parse_payloads(first, &plain).map(Some);
        }
        if h.next_payload != IKE_PL_SKF {
            return Ok(None);
        }
        let Ok((_, fnext, fnum, ftot, fplain)) = ike_decrypt_skf(pkt, &role.suite, enc, auth) else {
            return Ok(None);
        };
        if ftot == 0 || usize::from(ftot) > MAX_SKF_FRAGS || fnum == 0 || fnum > ftot {
            return Ok(None);
        }
        if expected == 0 {
            expected = ftot;
        } else if expected != ftot {
            return Ok(None);
        }
        let idx = usize::from(fnum - 1);
        if frags[idx].is_none() {
            if fnum == 1 {
                frag1_next = fnext;
            }
            frags[idx] = Some(fplain);
            got += 1;
        }
        if got < expected {
            return Ok(None);
        }
        let mut full = Vec::new();
        for part in frags.iter().take(usize::from(expected)).flatten() {
            if full.len() + part.len() > MAX_SKF_TOTAL {
                return Err("SKF reassembly exceeds 16 KB limit".into());
            }
            full.extend_from_slice(part);
        }
        ike_parse_payloads(frag1_next, &full).map(Some)
    })
    .await?
    .ok_or_else(|| format!("IKE exchange {exch} msg_id {msg_id} timed out"))
}

/// What `IKE_SA_INIT` leaves behind for `IKE_AUTH`.
struct InitExchange {
    sock: UdpSocket,
    local: SocketAddr,
    remote: SocketAddr,
    spi_i: [u8; 8],
    nonce_i: [u8; 32],
    dh: IkeDh,
    dh_group: u16,
    request: Vec<u8>,
    response: Vec<u8>,
    hdr: IkeHdr,
    payloads: Vec<IkePayload>,
}

/// Resolve the ePDG and run `IKE_SA_INIT` with it (cookie challenges included).
async fn sa_init(cfg: &IkeCfg) -> Result<InitExchange, String> {
    // 1. Resolve the ePDG (prefer IPv4)
    let dns_started = Instant::now();
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((cfg.epdg_host.as_str(), IKE_PORT))
        .await
        .map_err(|e| format!("Name does not resolve ({}): {e}", cfg.epdg_host))?
        .collect();
    log::debug!(
        "IKE: {} resolved to {:?} in {} ms",
        cfg.epdg_host,
        addrs.iter().map(SocketAddr::ip).collect::<Vec<_>>(),
        dns_started.elapsed().as_millis()
    );
    let remote_sa = addrs
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| format!("Name does not resolve ({})", cfg.epdg_host))?;

    let sock = open_epdg_socket(remote_sa, &cfg.wan_iface)?;
    let local_sa = sock.local_addr().map_err(|e| format!("local_addr: {e}"))?;

    let mut spi_i = [0u8; 8];
    fill_nonzero(&mut spi_i);
    let mut nonce_i = [0u8; 32];
    telrio_proto::random::fill(&mut nonce_i);

    let dh_group = if cfg.legacy_proposal {
        IKE_DH_MODP_1024
    } else {
        IKE_DH_MODP_2048
    };
    let dh = IkeDh::generate(dh_group)?;
    let sa_offer = ike_build_sa_ike_offer(dh_group, cfg.legacy_proposal, None);
    let ke = ke_body(dh_group, &dh.public_key);

    // Perturb NAT_DETECTION_SOURCE_IP by 1 byte so RFC 7296 §2.23 / RFC 3948 UDP:4500 ESP
    // encapsulation is negotiated uniformly on all hosts (behind NAT or on public IPv4).
    let zero_spi = [0u8; 8];
    let mut nat_src = ike_nat_hash(&spi_i, &zero_spi, &ip_bytes(local_sa.ip()), local_sa.port());
    nat_src[0] ^= 0xFF;
    let nat_dst = ike_nat_hash(&spi_i, &zero_spi, &ip_bytes(remote_sa.ip()), remote_sa.port());

    let mut cookie: Option<IkePayload> = None;
    let mut init_req = Vec::new();
    let mut init: Option<(Vec<u8>, IkeHdr, Vec<IkePayload>)> = None;

    for _ in 0..4 {
        let mut pls = Vec::with_capacity(7);
        pls.extend(cookie.clone());
        pls.push(IkePayload::new(IKE_PL_SA, sa_offer.clone()));
        pls.push(IkePayload::new(IKE_PL_KE, ke.clone()));
        pls.push(IkePayload::new(IKE_PL_NONCE, nonce_i.to_vec()));
        pls.push(notify(IKE_NOTIFY_NAT_DETECTION_SRC, &nat_src));
        pls.push(notify(IKE_NOTIFY_NAT_DETECTION_DST, &nat_dst));
        pls.push(notify(IKE_NOTIFY_FRAGMENTATION_SUPP, &[]));

        let (first_pl, body) = ike_marshal_payloads(&pls);
        let ih = IkeHdr {
            spi_i,
            spi_r: [0; 8],
            next_payload: first_pl,
            version: IKE_VERSION_2_0,
            exchange: IKE_EXCH_SA_INIT,
            flags: IKE_FLAG_INITIATOR,
            msg_id: 0,
            length: (IKE_HDR_LEN + body.len()) as u32,
        };
        let mut hb = [0u8; IKE_HDR_LEN];
        ih.write_into(&mut hb);
        init_req.clear();
        init_req.extend_from_slice(&hb);
        init_req.extend_from_slice(&body);

        let resp = exchange(&sock, &init_req, false, |pkt| {
            let Ok(h) = IkeHdr::parse(pkt) else {
                return Ok(None);
            };
            let ours = h.spi_i == spi_i
                && h.exchange == IKE_EXCH_SA_INIT
                && h.msg_id == 0
                && (h.flags & IKE_FLAG_RESPONSE) != 0
                && (h.flags & IKE_FLAG_INITIATOR) == 0;
            Ok(ours.then(|| pkt[..h.length as usize].to_vec()))
        })
        .await?
        .ok_or("IKE_SA_INIT timed out")?;

        let hdr = IkeHdr::parse(&resp)?;
        let resp_pls = ike_parse_payloads(hdr.next_payload, &resp[IKE_HDR_LEN..])?;
        if let Some(fatal) = ike_check_fatal_notifies(&resp_pls) {
            return Err(format!("IKE_SA_INIT rejected with notify {fatal}"));
        }
        let challenge = resp_pls.iter().find_map(|pl| match ike_parse_notify(pl) {
            Some((_, _, IKE_NOTIFY_COOKIE, c)) if !c.is_empty() && c.len() <= 240 => {
                Some(notify(IKE_NOTIFY_COOKIE, c))
            }
            _ => None,
        });
        match challenge {
            Some(c) => cookie = Some(c),
            None => {
                init = Some((resp, hdr, resp_pls));
                break;
            }
        }
    }
    let (init_resp, init_hdr, init_pls) = init.ok_or("too many IKE COOKIE challenges")?;
    log::debug!("IKE: SA_INIT done with {remote_sa}");
    Ok(InitExchange {
        sock,
        local: local_sa,
        remote: remote_sa,
        spi_i,
        nonce_i,
        dh,
        dh_group,
        request: init_req,
        response: init_resp,
        hdr: init_hdr,
        payloads: init_pls,
    })
}

/// Find out whether the ePDG can be reached at all: its name resolves and it answers
/// `IKE_SA_INIT`. Nothing is authenticated and the card is not involved.
pub async fn probe(cfg: &IkeCfg) -> Result<(), String> {
    match sa_init(cfg).await {
        Ok(_) => Ok(()),
        // A refusal is an answer too; `connect` deals with what the ePDG did not like.
        Err(e) if e.contains("rejected with notify") => Ok(()),
        Err(e) => Err(e),
    }
}

/// Establish the IKE SA and first Child SA with the ePDG.
/// `on_stage` is told `Ike` then `IkeAuth` as the handshake progresses.
pub async fn connect(
    cfg: &IkeCfg,
    sim: &Sim,
    id: &SimIdentity,
    target_iccid: &str,
    mut on_stage: impl FnMut(LineStage),
) -> Result<(UdpSocket, IkeSa), String> {
    let nai = eap_aka_format_nai(&id.imsi, &id.mcc, &id.mnc)?;
    let mut eap = EapAkaCtx::new(nai.clone());

    on_stage(LineStage::Ike);
    let InitExchange {
        sock,
        local: local_sa,
        remote: remote_sa,
        spi_i,
        nonce_i,
        dh,
        dh_group,
        request: init_req,
        response: init_resp,
        hdr: init_hdr,
        payloads: init_pls,
    } = sa_init(cfg).await?;


    let sa_pl = ike_find_one_payload(&init_pls, IKE_PL_SA).ok_or("missing SA in INIT")?;
    let ke_pl = ike_find_one_payload(&init_pls, IKE_PL_KE).ok_or("missing KE in INIT")?;
    let nr_pl = ike_find_one_payload(&init_pls, IKE_PL_NONCE).ok_or("missing Nonce in INIT")?;
    if ke_pl.body.len() < 4 || !(16..=256).contains(&nr_pl.body.len()) {
        return Err("invalid KE/Nonce in INIT".into());
    }
    let (_, suite) = ike_parse_selected_ike_sa(&sa_pl.body)?;
    if suite.dh_id != dh_group || u16::from_be_bytes([ke_pl.body[0], ke_pl.body[1]]) != dh_group {
        return Err("IKE DH group mismatch".into());
    }
    let shared = dh.compute_shared(&ke_pl.body[4..])?;
    let nonce_r = nr_pl.body.clone();
    let role = Role {
        spi_i,
        spi_r: init_hdr.spi_r,
        is_initiator: true,
        keys: ike_derive_keys(&suite, &shared, &nonce_i, &nonce_r, &spi_i, &init_hdr.spi_r)?,
        suite,
    };

    let remote_natt = SocketAddr::new(remote_sa.ip(), NATT_PORT);
    sock.connect(remote_natt)
        .await
        .map_err(|e| format!("NAT-T float to 4500 failed: {e}"))?;

    let mut spi_b = [0u8; 4];
    fill_nonzero(&mut spi_b);
    let local_esp_spi = u32::from_be_bytes(spi_b);

    // 2. IKE_AUTH: identities, Child SA offer, configuration request
    on_stage(LineStage::IkeAuth);
    let mut idi_body = Vec::with_capacity(4 + nai.len());
    idi_body.extend_from_slice(&[3, 0, 0, 0]);
    idi_body.extend_from_slice(nai.as_bytes());
    let apn = if cfg.apn.is_empty() { "ims" } else { &cfg.apn };
    let mut idr_body = Vec::with_capacity(4 + apn.len());
    idr_body.extend_from_slice(&[2, 0, 0, 0]);
    idr_body.extend_from_slice(apn.as_bytes());

    let mut auth1 = vec![
        IkePayload::new(IKE_PL_IDI, idi_body.clone()),
        IkePayload::new(IKE_PL_IDR, idr_body),
    ];
    if cfg.eap_only {
        auth1.push(notify(IKE_NOTIFY_EAP_ONLY_AUTH, &[]));
    }
    auth1.push(notify(IKE_NOTIFY_MOBIKE_SUPPORTED, &[]));
    auth1.push(notify(IKE_NOTIFY_INITIAL_CONTACT, &[]));
    auth1.push(IkePayload::new(
        IKE_PL_SA,
        ike_build_sa_esp_offer(local_esp_spi, cfg.legacy_proposal, 0),
    ));
    auth1.push(IkePayload::new(IKE_PL_TSI, ike_build_dual_ts_body()));
    auth1.push(IkePayload::new(IKE_PL_TSR, ike_build_dual_ts_body()));
    auth1.push(IkePayload::new(IKE_PL_CP, ike_build_cp_request_body()));

    let mut msg_id = 1u32;
    let mut cur = exchange_encrypted(&sock, &role, IKE_EXCH_AUTH, msg_id, &auth1).await?;

    let saved_idr = ike_find_one_payload(&cur, IKE_PL_IDR)
        .map(|p| p.body.clone())
        .unwrap_or_default();
    let peer = ike_verify_initial_responder_auth(
        &cur,
        &init_resp,
        &nonce_i,
        &role.suite,
        &role.keys.sk_pr,
        &cfg.epdg_host,
        Some(DEFAULT_CA_BUNDLE),
        cfg.verify_cert,
    )?;
    log::debug!(
        "IKE: ePDG {}",
        if peer.cert_trusted {
            "certificate chain and AUTH signature verified"
        } else {
            "not authenticated by a trusted certificate (the EAP key will have to do)"
        }
    );

    let mut dev_id_pending = false;
    let mut peer_mobike = ike_has_notify(&cur, IKE_NOTIFY_MOBIKE_SUPPORTED);

    // 3. EAP-AKA rounds
    let mut eap_success = false;
    for round in 0..10 {
        if let Some(fatal) = ike_check_fatal_notifies(&cur) {
            return Err(format!("IKE_AUTH round {} fatal notify {fatal}", round + 1));
        }
        let Some(eap_pl) = ike_find_one_payload(&cur, IKE_PL_EAP) else {
            return Err(format!("missing EAP payload in round {}", round + 1));
        };
        let aka = match EapAkaCtx::peek_challenge(&eap_pl.body) {
            Some((rand16, autn16)) => Some(sim.aka(id, target_iccid, rand16, autn16).await?),
            None => None,
        };
        match eap.handle(&eap_pl.body, |_, _| aka.clone().unwrap_or_default()) {
            EapStep::Success => {
                eap_success = true;
                break;
            }
            EapStep::Error(e) => return Err(format!("EAP-AKA error: {e}")),
            EapStep::Response(eap_resp) => {
                dev_id_pending |= ike_has_notify(&cur, IKE_NOTIFY_DEVICE_IDENTITY);
                let mut next = vec![IkePayload::new(IKE_PL_EAP, eap_resp)];
                if dev_id_pending {
                    if let Some(bcd) = ike_build_device_identity_imei(&id.imei) {
                        next.push(notify(IKE_NOTIFY_DEVICE_IDENTITY, &bcd));
                        dev_id_pending = false;
                    }
                }
                msg_id += 1;
                cur = exchange_encrypted(&sock, &role, IKE_EXCH_AUTH, msg_id, &next).await?;
            }
        }
    }
    if !eap_success || !eap.challenge_done {
        return Err("EAP-AKA did not complete".into());
    }
    log::debug!("IKE: EAP-AKA succeeded");
    let eap_keys = eap.keys.ok_or("missing EAP-AKA MSK")?;

    // 4. Final IKE_AUTH carrying the MSK-based AUTH
    let auth_body = ike_make_eap_auth_body(
        &eap_keys.msk,
        &init_req,
        &nonce_r,
        &role.suite,
        &role.keys.sk_pi,
        &idi_body,
    )?;
    msg_id += 1;
    cur = exchange_encrypted(
        &sock,
        &role,
        IKE_EXCH_AUTH,
        msg_id,
        &[IkePayload::new(IKE_PL_AUTH, auth_body)],
    )
    .await?;

    if let Some(fatal) = ike_check_fatal_notifies(&cur) {
        return Err(format!("final IKE_AUTH rejected with notify {fatal}"));
    }
    let final_auth = ike_find_one_payload(&cur, IKE_PL_AUTH).ok_or("missing final responder AUTH")?;
    if saved_idr.is_empty()
        || !ike_verify_eap_responder_auth(
            final_auth,
            &eap_keys.msk,
            &init_resp,
            &nonce_i,
            &role.suite,
            &role.keys.sk_pr,
            &saved_idr,
        )
    {
        return Err("final responder MSK AUTH verification failed".into());
    }
    peer_mobike |= ike_has_notify(&cur, IKE_NOTIFY_MOBIKE_SUPPORTED);

    let child_sa = ike_find_one_payload(&cur, IKE_PL_SA).ok_or("missing Child SA")?;
    let cp_pl = ike_find_one_payload(&cur, IKE_PL_CP).ok_or("missing CP reply")?;
    let (esp_suite, _) = ike_parse_selected_esp_sa(&child_sa.body)?;
    let net_cfg = ike_parse_cp_reply(cp_pl)?;
    let child_keys = ike_derive_child_keys_ex(
        &role.suite,
        &esp_suite,
        &role.keys.sk_d,
        None,
        &nonce_i,
        &nonce_r,
        true,
    )?;

    let now = Instant::now();
    let sa = IkeSa {
        cur: role,
        prev: None,
        next_msg_id: msg_id + 1,
        legacy_proposal: cfg.legacy_proposal,
        peer_mobike,
        local: local_sa,
        remote: remote_natt,
        local_esp_spi,
        esp_suite,
        child_keys,
        net_cfg,
        queue: VecDeque::new(),
        inflight: None,
        next_dpd: now + DPD_IDLE,
        next_child_rekey: now + CHILD_REKEY_EVERY,
        next_ike_rekey: now + IKE_REKEY_EVERY,
        prune_old_esp_at: None,
        pending_spi: 0,
        pending_ike_spi: [0; 8],
        pending_nonce: [0; 32],
        pending_dh: None,
        last_peer_mid: None,
        last_peer_reply: Vec::new(),
        tx: Vec::new(),
    };
    Ok((sock, sa))
}

/* ------------------------------------------------------------------ Established SA: sans-IO maintenance */

#[derive(Debug, PartialEq, Eq)]
pub enum IkeEvent {
    /// `local_esp_spi`, `esp_suite` and `child_keys` now describe a new Child SA.
    ChildRekeyed,
    /// The grace period for the pre-rekey inbound Child SA is over.
    PruneOldEsp,
    /// The SA is gone; the tunnel must be re-established.
    Down(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqKind {
    Dpd,
    ChildRekey,
    DeleteOldChild(u32),
    IkeRekey,
    Mobike,
}

struct PrevSa {
    role: Role,
    until: Instant,
    /// Last reply sent on it, replayed if the peer retransmits that request.
    last_reply: Option<(u32, Vec<u8>)>,
}

struct Inflight {
    kind: ReqKind,
    msg_id: u32,
    pkt: Vec<u8>,
    retries: u8,
    deadline: Instant,
}

pub struct IkeSa {
    cur: Role,
    /// SA replaced by a rekey, kept briefly to answer the peer's DELETE for it.
    prev: Option<PrevSa>,
    next_msg_id: u32,
    legacy_proposal: bool,
    pub peer_mobike: bool,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub local_esp_spi: u32,
    pub esp_suite: IkeEspSuite,
    pub child_keys: IkeChildKeys,
    pub net_cfg: IkeNetCfg,

    /// IKEv2 has a window of one: requests wait here until the previous exchange completes.
    queue: VecDeque<ReqKind>,
    inflight: Option<Inflight>,
    next_dpd: Instant,
    next_child_rekey: Instant,
    next_ike_rekey: Instant,
    prune_old_esp_at: Option<Instant>,
    pending_spi: u32,
    pending_ike_spi: [u8; 8],
    pending_nonce: [u8; 32],
    pending_dh: Option<IkeDh>,
    last_peer_mid: Option<u32>,
    last_peer_reply: Vec<u8>,
    tx: Vec<Vec<u8>>,
}

impl IkeSa {
    /// IKE messages to put on the wire (without the RFC 3948 non-ESP marker).
    pub fn take_tx(&mut self) -> std::vec::Drain<'_, Vec<u8>> {
        self.tx.drain(..)
    }

    pub fn next_deadline(&self) -> Instant {
        let mut d = self.next_dpd.min(self.next_child_rekey).min(self.next_ike_rekey);
        if let Some(i) = &self.inflight {
            d = d.min(i.deadline);
        }
        if let Some(p) = self.prune_old_esp_at {
            d = d.min(p);
        }
        d
    }

    /// Authenticated traffic from the peer (ESP included) proves liveness and defers DPD.
    pub fn note_peer_alive(&mut self, now: Instant) {
        self.next_dpd = now + DPD_IDLE;
    }

    fn enqueue(&mut self, kind: ReqKind) {
        let same = |k: &ReqKind| std::mem::discriminant(k) == std::mem::discriminant(&kind);
        if !self.queue.iter().any(same) {
            self.queue.push_back(kind);
        }
    }

    fn build(&mut self, kind: ReqKind) -> Option<(u8, Vec<IkePayload>)> {
        match kind {
            ReqKind::Dpd if !self.peer_mobike => Some((IKE_EXCH_INFORMATIONAL, Vec::new())),
            ReqKind::DeleteOldChild(spi) => Some((
                IKE_EXCH_INFORMATIONAL,
                vec![IkePayload::new(
                    IKE_PL_DELETE,
                    ike_build_delete_body(IKE_PROTO_ESP, 4, &spi.to_be_bytes()),
                )],
            )),
            ReqKind::ChildRekey => {
                let mut sb = [0u8; 4];
                fill_nonzero(&mut sb);
                self.pending_spi = u32::from_be_bytes(sb);
                telrio_proto::random::fill(&mut self.pending_nonce);
                let old_spi = self.local_esp_spi.to_be_bytes();
                Some((
                    IKE_EXCH_CREATE_CHILD_SA,
                    vec![
                        IkePayload::new(
                            IKE_PL_NOTIFY,
                            ike_build_notify_body(IKE_PROTO_ESP, &old_spi, IKE_NOTIFY_REKEY_SA, &[]),
                        ),
                        IkePayload::new(
                            IKE_PL_SA,
                            ike_build_sa_esp_offer(self.pending_spi, self.legacy_proposal, 0),
                        ),
                        IkePayload::new(IKE_PL_NONCE, self.pending_nonce.to_vec()),
                        IkePayload::new(IKE_PL_TSI, ike_build_dual_ts_body()),
                        IkePayload::new(IKE_PL_TSR, ike_build_dual_ts_body()),
                    ],
                ))
            }
            ReqKind::IkeRekey => {
                let dh_id = self.cur.suite.dh_id;
                let dh = IkeDh::generate(dh_id).ok()?;
                fill_nonzero(&mut self.pending_ike_spi);
                telrio_proto::random::fill(&mut self.pending_nonce);
                let pls = vec![
                    IkePayload::new(
                        IKE_PL_SA,
                        ike_build_sa_ike_offer(dh_id, self.legacy_proposal, Some(&self.pending_ike_spi)),
                    ),
                    IkePayload::new(IKE_PL_NONCE, self.pending_nonce.to_vec()),
                    IkePayload::new(IKE_PL_KE, ke_body(dh_id, &dh.public_key)),
                ];
                self.pending_dh = Some(dh);
                Some((IKE_EXCH_CREATE_CHILD_SA, pls))
            }
            // With a MOBIKE peer the liveness check is itself an address update (RFC 4555
            // section 3.5): our address as the ePDG sees it can change without anything
            // changing here (a NAT rebinds, a proxy on the way takes another exit), and such a
            // peer keeps sending to the old one until told. Silence is how that shows, so the
            // message that probes for it is the one that heals it.
            ReqKind::Dpd | ReqKind::Mobike => {
                let (i, r) = (&self.cur.spi_i, &self.cur.spi_r);
                let src = ike_nat_hash(i, r, &ip_bytes(self.local.ip()), self.local.port());
                let dst = ike_nat_hash(i, r, &ip_bytes(self.remote.ip()), self.remote.port());
                let mut c2 = [0u8; 16];
                telrio_proto::random::fill(&mut c2);
                Some((
                    IKE_EXCH_INFORMATIONAL,
                    vec![
                        notify(IKE_NOTIFY_UPDATE_SA_ADDRESSES, &[]),
                        notify(IKE_NOTIFY_NAT_DETECTION_SRC, &src),
                        notify(IKE_NOTIFY_NAT_DETECTION_DST, &dst),
                        notify(IKE_NOTIFY_COOKIE2, &c2),
                    ],
                ))
            }
        }
    }

    /// Start the next queued exchange when the window is free.
    fn kick(&mut self, now: Instant) {
        while self.inflight.is_none() {
            let Some(kind) = self.queue.pop_front() else {
                return;
            };
            let Some((exch, pls)) = self.build(kind) else {
                continue;
            };
            let msg_id = self.next_msg_id;
            let Ok(pkt) = self.cur.seal(exch, msg_id, false, &pls) else {
                continue;
            };
            self.next_msg_id = msg_id.wrapping_add(1);
            log::debug!("IKE: {kind:?} request #{msg_id}");
            self.tx.push(pkt.clone());
            self.inflight = Some(Inflight {
                kind,
                msg_id,
                pkt,
                retries: 0,
                deadline: now + SA_RETRANSMIT[0],
            });
        }
    }

    /// The local address changed: tell the ePDG to move the SAs (RFC 4555).
    pub fn start_mobike(&mut self, new_local: SocketAddr, now: Instant) {
        self.local = new_local;
        self.enqueue(ReqKind::Mobike);
        self.kick(now);
    }

    /// Check on the peer now instead of waiting for the idle timer.
    pub fn probe(&mut self, now: Instant) {
        if self.inflight.is_none() && self.queue.is_empty() {
            self.next_dpd = now + DPD_IDLE;
            self.enqueue(ReqKind::Dpd);
            self.kick(now);
        }
    }

    /// `DELETE` for the IKE SA, sent once on shutdown. Returns its message ID and the packet.
    pub fn build_delete(&mut self) -> Option<(u32, Vec<u8>)> {
        let del = IkePayload::new(IKE_PL_DELETE, ike_build_delete_body(IKE_PROTO_IKE, 0, &[]));
        let msg_id = self.next_msg_id;
        self.next_msg_id = msg_id.wrapping_add(1);
        let pkt = self.cur.seal(IKE_EXCH_INFORMATIONAL, msg_id, false, &[del]).ok()?;
        Some((msg_id, pkt))
    }

    /// Whether `pkt` is the peer's response to request `msg_id` on the current SA.
    pub fn is_response_to(&self, pkt: &[u8], msg_id: u32) -> bool {
        self.cur
            .open(pkt)
            .is_ok_and(|(h, _)| (h.flags & IKE_FLAG_RESPONSE) != 0 && h.msg_id == msg_id)
    }

    pub fn on_timer(&mut self, now: Instant, out: &mut Vec<IkeEvent>) {
        if self.prune_old_esp_at.is_some_and(|t| now >= t) {
            self.prune_old_esp_at = None;
            out.push(IkeEvent::PruneOldEsp);
        }
        if self.prev.as_ref().is_some_and(|p| now >= p.until) {
            self.prev = None;
        }

        if let Some(inf) = &mut self.inflight {
            if now >= inf.deadline {
                inf.retries += 1;
                let Some(&wait) = SA_RETRANSMIT.get(usize::from(inf.retries)) else {
                    out.push(IkeEvent::Down(format!("IKE {:?} timed out", inf.kind)));
                    self.inflight = None;
                    return;
                };
                log::debug!("IKE: {:?} request #{} sent again ({})", inf.kind, inf.msg_id, inf.retries);
                inf.deadline = now + wait;
                self.tx.push(inf.pkt.clone());
            }
        }

        if now >= self.next_ike_rekey {
            self.next_ike_rekey = now + IKE_REKEY_EVERY;
            self.enqueue(ReqKind::IkeRekey);
        }
        if now >= self.next_child_rekey {
            self.next_child_rekey = now + CHILD_REKEY_EVERY;
            self.enqueue(ReqKind::ChildRekey);
        }
        if now >= self.next_dpd {
            self.next_dpd = now + DPD_IDLE;
            if self.inflight.is_none() && self.queue.is_empty() {
                self.enqueue(ReqKind::Dpd);
            }
        }
        self.kick(now);
    }

    pub fn on_packet(&mut self, pkt: &[u8], now: Instant, out: &mut Vec<IkeEvent>) {
        let Ok(hdr) = IkeHdr::parse(pkt) else {
            return;
        };
        if !self.cur.owns(&hdr) {
            self.on_prev_packet(&hdr, pkt, now);
            return;
        }
        let Ok((hdr, pls)) = self.cur.open(pkt) else {
            log::debug!("IKE: dropped a message that does not authenticate");
            return;
        };
        self.next_dpd = now + DPD_IDLE;

        if (hdr.flags & IKE_FLAG_RESPONSE) != 0 {
            self.on_response(&hdr, &pls, now, out);
        } else if self.last_peer_mid == Some(hdr.msg_id) && !self.last_peer_reply.is_empty() {
            log::debug!("IKE: peer repeated request #{}, answering again", hdr.msg_id);
            self.tx.push(self.last_peer_reply.clone());
        } else {
            log::debug!("IKE: peer request #{} (exchange {})", hdr.msg_id, hdr.exchange);
            self.on_request(&hdr, &pls, now, out);
        }
        self.kick(now);
    }

    /// The replaced SA only needs retransmissions answered and its final `DELETE` acknowledged.
    fn on_prev_packet(&mut self, hdr: &IkeHdr, pkt: &[u8], now: Instant) {
        let Some(prev) = &self.prev else {
            log::debug!("IKE: dropped a message for an SA we do not have");
            return;
        };
        if now >= prev.until || !prev.role.owns(hdr) {
            return;
        }
        let Ok((h, pls)) = prev.role.open(pkt) else {
            return;
        };
        if (h.flags & IKE_FLAG_RESPONSE) == 0 {
            match &prev.last_reply {
                Some((mid, reply)) if *mid == h.msg_id => self.tx.push(reply.clone()),
                _ => {
                    if let Ok(reply) = prev.role.seal(h.exchange, h.msg_id, true, &[]) {
                        self.tx.push(reply);
                    }
                }
            }
        }
        if pls
            .iter()
            .filter_map(ike_parse_delete)
            .any(|(proto, ..)| proto == IKE_PROTO_IKE)
        {
            self.prev = None;
        }
    }

    /// Switch to a rekeyed IKE SA; message IDs restart and the old SA lingers for its DELETE.
    fn adopt(&mut self, new: Role, now: Instant) -> Role {
        let old = std::mem::replace(&mut self.cur, new);
        let last_reply = self
            .last_peer_mid
            .take()
            .map(|mid| (mid, std::mem::take(&mut self.last_peer_reply)));
        self.prev = Some(PrevSa {
            role: old.clone(),
            until: now + OLD_IKE_GRACE,
            last_reply,
        });
        self.next_msg_id = 0;
        self.next_ike_rekey = now + IKE_REKEY_EVERY;
        old
    }

    fn on_response(&mut self, hdr: &IkeHdr, pls: &[IkePayload], now: Instant, out: &mut Vec<IkeEvent>) {
        let Some(inf) = self.inflight.take_if(|i| i.msg_id == hdr.msg_id) else {
            log::debug!("IKE: response #{} matches no pending request", hdr.msg_id);
            return;
        };
        log::debug!("IKE: {:?} request #{} answered", inf.kind, inf.msg_id);
        match inf.kind {
            ReqKind::Dpd | ReqKind::DeleteOldChild(_) | ReqKind::Mobike => {}
            ReqKind::ChildRekey => {
                if ike_check_fatal_notifies(pls).is_some() {
                    return;
                }
                let (Some(sa_pl), Some(nr_pl)) = (
                    ike_find_one_payload(pls, IKE_PL_SA),
                    ike_find_one_payload(pls, IKE_PL_NONCE),
                ) else {
                    out.push(IkeEvent::Down("malformed Child SA rekey reply".into()));
                    return;
                };
                let Ok((new_esp, _)) = ike_parse_selected_esp_sa(&sa_pl.body) else {
                    out.push(IkeEvent::Down("unsupported rekeyed ESP SA".into()));
                    return;
                };
                let Ok(new_keys) = ike_derive_child_keys_ex(
                    &self.cur.suite,
                    &new_esp,
                    &self.cur.keys.sk_d,
                    None,
                    &self.pending_nonce,
                    &nr_pl.body,
                    true,
                ) else {
                    out.push(IkeEvent::Down("Child SA rekey KDF failed".into()));
                    return;
                };
                let old_local_spi = std::mem::replace(&mut self.local_esp_spi, self.pending_spi);
                self.esp_suite = new_esp;
                self.child_keys = new_keys;
                self.prune_old_esp_at = Some(now + OLD_ESP_GRACE);
                self.enqueue(ReqKind::DeleteOldChild(old_local_spi));
                out.push(IkeEvent::ChildRekeyed);
            }
            ReqKind::IkeRekey => {
                let (Some(sa_pl), Some(nr_pl), Some(ke_pl), Some(dh)) = (
                    ike_find_one_payload(pls, IKE_PL_SA),
                    ike_find_one_payload(pls, IKE_PL_NONCE),
                    ike_find_one_payload(pls, IKE_PL_KE),
                    self.pending_dh.take(),
                ) else {
                    return;
                };
                if ke_pl.body.len() < 4 {
                    return;
                }
                let Ok((Some(peer_spi), new_suite)) = ike_parse_selected_ike_sa(&sa_pl.body) else {
                    return;
                };
                let Ok(shared) = dh.compute_shared(&ke_pl.body[4..]) else {
                    return;
                };
                let Ok(new_keys) = ike_derive_rekey_ike_keys(
                    &self.cur.suite,
                    &new_suite,
                    &self.cur.keys.sk_d,
                    &shared,
                    &self.pending_nonce,
                    &nr_pl.body,
                    &self.pending_ike_spi,
                    &peer_spi,
                ) else {
                    return;
                };
                let old_next_mid = self.next_msg_id;
                let old = self.adopt(
                    Role {
                        spi_i: self.pending_ike_spi,
                        spi_r: peer_spi,
                        is_initiator: true,
                        suite: new_suite,
                        keys: new_keys,
                    },
                    now,
                );
                // RFC 7296 §2.8: the side that rekeyed deletes the replaced IKE SA.
                let del = IkePayload::new(IKE_PL_DELETE, ike_build_delete_body(IKE_PROTO_IKE, 0, &[]));
                if let Ok(pkt) = old.seal(IKE_EXCH_INFORMATIONAL, old_next_mid, false, &[del]) {
                    self.tx.push(pkt);
                }
            }
        }
    }

    fn reply(&mut self, req: &IkeHdr, pls: &[IkePayload]) {
        if let Ok(pkt) = self.cur.seal(req.exchange, req.msg_id, true, pls) {
            self.tx.push(pkt.clone());
            self.last_peer_mid = Some(req.msg_id);
            self.last_peer_reply = pkt;
        }
    }

    fn on_request(&mut self, req: &IkeHdr, pls: &[IkePayload], now: Instant, out: &mut Vec<IkeEvent>) {
        if req.exchange == IKE_EXCH_INFORMATIONAL {
            let mut resp = Vec::new();
            let mut down = None;
            for pl in pls {
                if let Some((proto, spi_sz, count, spis)) = ike_parse_delete(pl) {
                    if proto == IKE_PROTO_IKE {
                        down = Some("ePDG deleted IKE SA");
                    } else if proto == IKE_PROTO_ESP && spi_sz == 4 && count > 0 {
                        let peer_spi = u32::from_be_bytes([spis[0], spis[1], spis[2], spis[3]]);
                        if peer_spi == self.esp_suite.peer_spi {
                            resp.push(IkePayload::new(
                                IKE_PL_DELETE,
                                ike_build_delete_body(IKE_PROTO_ESP, 4, &self.local_esp_spi.to_be_bytes()),
                            ));
                            down = down.or(Some("ePDG deleted Child SA"));
                        }
                    }
                } else if let Some((_, _, IKE_NOTIFY_COOKIE2, data)) = ike_parse_notify(pl) {
                    // RFC 4555 §3.5 return routability check: echo the cookie.
                    resp.push(notify(IKE_NOTIFY_COOKIE2, data));
                }
            }
            self.reply(req, &resp);
            if let Some(reason) = down {
                out.push(IkeEvent::Down(reason.into()));
            }
            return;
        }
        if req.exchange != IKE_EXCH_CREATE_CHILD_SA {
            return;
        }

        let refuse = [notify(IKE_NOTIFY_NO_PROPOSAL_CHOSEN, &[])];
        let (Some(sa_pl), Some(ni_pl)) = (
            ike_find_one_payload(pls, IKE_PL_SA),
            ike_find_one_payload(pls, IKE_PL_NONCE),
        ) else {
            self.reply(req, &refuse);
            return;
        };
        let ke_pl = ike_find_one_payload(pls, IKE_PL_KE).filter(|k| k.body.len() >= 4);
        let mut nr = [0u8; 32];
        telrio_proto::random::fill(&mut nr);

        if ike_find_one_payload(pls, IKE_PL_TSI).is_some() {
            // Peer rekeys the Child SA
            let Ok((pnum, chosen, pfs_dh)) = ike_select_esp_proposal(&sa_pl.body) else {
                self.reply(req, &refuse);
                return;
            };
            let mut sb = [0u8; 4];
            fill_nonzero(&mut sb);
            let new_local_spi = u32::from_be_bytes(sb);

            let mut pfs = None;
            if pfs_dh != 0 {
                pfs = ke_pl.and_then(|k| {
                    let dh = IkeDh::generate(pfs_dh).ok()?;
                    let shared = dh.compute_shared(&k.body[4..]).ok()?;
                    Some((shared, IkePayload::new(IKE_PL_KE, ke_body(pfs_dh, &dh.public_key))))
                });
                if pfs.is_none() {
                    self.reply(req, &refuse);
                    return;
                }
            }
            let Ok(new_keys) = ike_derive_child_keys_ex(
                &self.cur.suite,
                &chosen,
                &self.cur.keys.sk_d,
                pfs.as_ref().map(|(s, _)| s.as_slice()),
                &ni_pl.body,
                &nr,
                false,
            ) else {
                self.reply(req, &refuse);
                return;
            };
            let mut rpls = vec![
                IkePayload::new(
                    IKE_PL_SA,
                    ike_build_sa_esp_single(pnum, new_local_spi, &chosen, pfs_dh),
                ),
                IkePayload::new(IKE_PL_NONCE, nr.to_vec()),
            ];
            rpls.extend(pfs.map(|(_, ke)| ke));
            rpls.push(IkePayload::new(IKE_PL_TSI, ike_build_dual_ts_body()));
            rpls.push(IkePayload::new(IKE_PL_TSR, ike_build_dual_ts_body()));
            self.reply(req, &rpls);

            self.local_esp_spi = new_local_spi;
            self.esp_suite = chosen;
            self.child_keys = new_keys;
            self.prune_old_esp_at = Some(now + OLD_ESP_GRACE);
            self.next_child_rekey = now + CHILD_REKEY_EVERY;
            out.push(IkeEvent::ChildRekeyed);
            return;
        }

        // Peer rekeys the IKE SA
        let rekeyed = (|| {
            let (pnum, peer_spi_i, chosen) = ike_select_ike_proposal(&sa_pl.body).ok()?;
            let ke = ke_pl?;
            if u16::from_be_bytes([ke.body[0], ke.body[1]]) != chosen.dh_id {
                return None;
            }
            let dh = IkeDh::generate(chosen.dh_id).ok()?;
            let shared = dh.compute_shared(&ke.body[4..]).ok()?;
            let mut new_spi_r = [0u8; 8];
            fill_nonzero(&mut new_spi_r);
            let keys = ike_derive_rekey_ike_keys(
                &self.cur.suite,
                &chosen,
                &self.cur.keys.sk_d,
                &shared,
                &ni_pl.body,
                &nr,
                &peer_spi_i,
                &new_spi_r,
            )
            .ok()?;
            let rpls = vec![
                IkePayload::new(IKE_PL_SA, ike_build_sa_ike_single(pnum, &new_spi_r, &chosen)),
                IkePayload::new(IKE_PL_NONCE, nr.to_vec()),
                IkePayload::new(IKE_PL_KE, ke_body(chosen.dh_id, &dh.public_key)),
            ];
            let role = Role {
                spi_i: peer_spi_i,
                spi_r: new_spi_r,
                is_initiator: false,
                suite: chosen,
                keys,
            };
            Some((rpls, role))
        })();
        match rekeyed {
            Some((rpls, role)) => {
                self.reply(req, &rpls);
                self.adopt(role, now);
                // Anything we had outstanding on the replaced SA will never be answered.
                self.inflight = None;
            }
            None => self.reply(req, &refuse),
        }
    }
}
