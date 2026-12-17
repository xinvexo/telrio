//! Full-stack End-to-End verification across the Telrio architecture:
//! 1. Built-in `Engine` channel harness driving `telrio-node` (`crates/telrio-node`) over a real SOCKS5 TCP proxy
//! 2. Official `telrio-hub` server + local TLS HTTP/2 mock Apple APNs endpoint verifying ES256 `.p8` JWT
//! 3. Two concurrent `TelrioClient` instances (`Mac` + `iPhone`) testing Call Forking, OTP push,
//!    bidirectional 16 kHz audio waveform SNR, negative auth rejection, disconnect recovery, and `--demo`.

use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use p256::ecdsa::{signature::Verifier, DerSignature, Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use std::str::FromStr;
use x509_cert::builder::{Builder, CertificateBuilder, profile};
use x509_cert::der::{asn1::Ia5String, Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;
use telrio_core::{ClientCallView, ClientEvent, ConnectionState, TelrioClient};
use telrio_hub::apns::{ApnsConfig, ApnsPusher};
use telrio_hub::hub::{HubRuntime, HubServerConfig};
use telrio_node::{
    run_node, run_node_with_harness, test_engine_harness, EngineHarness, EngineRequest, NodeConfig,
};
use telrio_proto::p2p::handle_rfc5389_stun_binding;
use telrio_proto::voice::{VoiceDecoder, VoiceEncoder};
use telrio_proto::{
    ActiveCallInfo, CallDirection, CallPhase, ClientPlatform, DeviceSmsRecord, HubEndpoint, LineAccess, LineStage,
    LineVoice, LinkTiming, SimLineStatus, SmsDirection, StunServer, VoiceFormat, VoicePacket,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone)]
struct RecordedApnsPush {
    path: String,
    push_type: String,
    topic: String,
    expiration: String,
    body_json: String,
}

/// The call a recorded VoIP push announces, as a client that holds the hub's token reads it.
fn announced_call(push: &RecordedApnsPush, client: &TelrioClient) -> Option<telrio_proto::IncomingCallPushPayload> {
    let key = telrio_proto::push::derive_push_key(client.snapshot().prefs.token.trim());
    telrio_proto::push::decode_incoming_call_push(&key, &push.body_json)
}

/// A TLS server for `names`, speaking `alpn`, with a certificate from an authority made here,
/// which this process trusts from now on. It is of another make of TLS than the workspace's
/// own: what the workspace speaks as a client is then checked against it.
fn tls_server(names: &[&str], alpn: &[u8]) -> TlsAcceptor {
    let (acceptor, authority_der) = tls_server_of_an_authority(names, alpn);
    telrio_tls::trust_also(&authority_der);
    acceptor
}

/// The server of `tls_server` and the certificate of its authority, which nobody trusts yet.
fn tls_server_of_an_authority(names: &[&str], alpn: &[u8]) -> (TlsAcceptor, Vec<u8>) {
    // A key of its own for each authority: two of them are then two.
    let root_sk = SigningKey::from_slice(&telrio_proto::random::random::<[u8; 32]>()).unwrap();
    let root_spki_der = root_sk.verifying_key().to_public_key_der().unwrap();
    let root_spki = SubjectPublicKeyInfoOwned::from_der(root_spki_der.as_bytes()).unwrap();
    let root_name = Name::from_str("CN=Telrio Test Root CA,O=Telrio,C=US").unwrap();
    let root_prof = profile::cabf::Root::new(false, root_name.clone()).unwrap();
    let root_cert_der = CertificateBuilder::new(
        root_prof,
        SerialNumber::from(1u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        root_spki,
    )
    .unwrap()
    .build::<_, DerSignature>(&root_sk)
    .unwrap()
    .to_der()
    .unwrap();

    let leaf_sk = SigningKey::from_slice(&[0x77u8; 32]).unwrap();
    let leaf_spki_der = leaf_sk.verifying_key().to_public_key_der().unwrap();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_der(leaf_spki_der.as_bytes()).unwrap();
    let leaf_subj = Name::from_str("C=US").unwrap();
    let dns_names = || names.iter().map(|name| GeneralName::DnsName(Ia5String::new(name.as_bytes()).unwrap())).collect::<Vec<_>>();
    let leaf_prof = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(leaf_subj, dns_names()).unwrap(),
        issuer: root_name,
        client_auth: false,
    };
    let mut leaf_builder = CertificateBuilder::new(
        leaf_prof,
        SerialNumber::from(2u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        leaf_spki,
    )
    .unwrap();
    leaf_builder
        .add_extension(&x509_cert::ext::pkix::SubjectAltName(dns_names()))
        .unwrap();
    let leaf_cert_der = leaf_builder
        .build::<_, DerSignature>(&root_sk)
        .unwrap()
        .to_der()
        .unwrap();
    let key_pkcs8 = leaf_sk.to_pkcs8_der().unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pkcs8.as_bytes().to_vec());

    #[allow(deprecated)]
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(leaf_cert_der)],
        key_der.into(),
    )
    .unwrap();
    server_cfg.alpn_protocols = vec![alpn.to_vec()];
    (TlsAcceptor::from(Arc::new(server_cfg)), root_cert_der)
}

/// What stands in front of a hub that is reached over TLS: a proxy that ends the TLS and
/// passes what is inside on to the hub at `hub`, as a reverse proxy or a content delivery
/// network does. Its certificate is for `localhost`.
async fn spawn_tls_proxy(acceptor: TlsAcceptor, hub: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let Ok(mut upstream) = TcpStream::connect(hub).await else { return };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
            });
        }
    });
    addr
}

/// The hub listening on this host's `port`, reached as it listens.
/// The round trip of the direct path of the call the client has on stage, while it has one.
fn direct_ms(client: &TelrioClient) -> Option<u32> {
    client.snapshot().active_call.and_then(|call| call.direct_rtt_ms())
}

fn local_hub(port: u16) -> HubEndpoint {
    SocketAddr::from(([127, 0, 0, 1], port)).into()
}

async fn spawn_mock_apns_h2(expected_pub_key: VerifyingKey) -> (SocketAddr, Arc<Mutex<Vec<RecordedApnsPush>>>) {
    let acceptor = tls_server(&["api.sandbox.push.apple.com", "api.push.apple.com"], b"h2");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&recorded);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let rec = Arc::clone(&rec_clone);
            let pub_k = expected_pub_key;
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else { return };
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let rec_in = Arc::clone(&rec);
                    let pk = pub_k;
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let jwt = auth.strip_prefix("bearer ").unwrap_or("");
                        let parts: Vec<&str> = jwt.split('.').collect();
                        assert_eq!(parts.len(), 3, "APNs request missing ES256 JWT");
                        let msg = format!("{}.{}", parts[0], parts[1]);
                        let sig = Base64UrlUnpadded::decode_vec(parts[2]).unwrap();
                        let parsed_sig = Signature::from_slice(&sig).unwrap();
                        pk.verify(msg.as_bytes(), &parsed_sig)
                            .expect("APNs ES256 signature verification failed");

                        let path = req.uri().path().to_string();
                        let push_type = req
                            .headers()
                            .get("apns-push-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let topic = req
                            .headers()
                            .get("apns-topic")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let expiration = req
                            .headers()
                            .get("apns-expiration")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body_json = String::from_utf8_lossy(&body_bytes).to_string();

                        rec_in.lock().unwrap().push(RecordedApnsPush {
                            path,
                            push_type,
                            topic,
                            expiration,
                            body_json,
                        });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    (addr, recorded)
}

async fn spawn_socks5_proxy() -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (kill_tx, kill_rx) = tokio::sync::watch::channel(false);

    tokio::spawn(async move {
        loop {
            let mut rx = kill_rx.clone();
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() { break; }
                }
                acc = listener.accept() => {
                    let Ok((mut client, _)) = acc else { break };
                    let mut rx_conn = kill_rx.clone();
                    tokio::spawn(async move {
                        let mut greet = [0u8; 2];
                        if client.read_exact(&mut greet).await.is_err() || greet[0] != 0x05 { return; }
                        let mut methods = vec![0u8; greet[1] as usize];
                        if client.read_exact(&mut methods).await.is_err() { return; }
                        if client.write_all(&[0x05, 0x00]).await.is_err() { return; }

                        let mut rh = [0u8; 4];
                        if client.read_exact(&mut rh).await.is_err() || rh[1] != 0x01 { return; }
                        let target_host = match rh[3] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                if client.read_exact(&mut ip).await.is_err() { return; }
                                std::net::Ipv4Addr::from(ip).to_string()
                            }
                            0x03 => {
                                let mut l = [0u8; 1];
                                if client.read_exact(&mut l).await.is_err() { return; }
                                let mut d = vec![0u8; l[0] as usize];
                                if client.read_exact(&mut d).await.is_err() { return; }
                                String::from_utf8_lossy(&d).to_string()
                            }
                            _ => return,
                        };
                        let mut pb = [0u8; 2];
                        if client.read_exact(&mut pb).await.is_err() { return; }
                        let port = u16::from_be_bytes(pb);

                        let Ok(mut upstream) = TcpStream::connect((target_host.as_str(), port)).await else {
                            return;
                        };
                        let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                        if client.write_all(&reply).await.is_err() { return; }

                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                            _ = rx_conn.changed() => {}
                        }
                    });
                }
            }
        }
    });

    (addr, kill_tx)
}

/// How the voice of the calls on the harness's lines is coded.
const WIDE: LineVoice = LineVoice::new(VoiceFormat::AmrWbOctetAligned, 0);

/// The network beyond the harness's lines: the far end of each call. What it says reaches
/// whoever has the call as the line's own packets, and what that end says, which a line
/// would send to the network as it came, is heard here as the far end would hear it.
#[derive(Default)]
struct Network {
    saying: std::collections::HashMap<String, (VoiceEncoder, VoicePacket)>,
    hearing: std::collections::HashMap<String, (VoiceDecoder, Vec<i16>)>,
}

impl Network {
    /// 20 ms of sound from the far end of `call_id`.
    fn say(&mut self, harness: &EngineHarness, call_id: &str, pcm: &[i16]) {
        let (encoder, packet) = self
            .saying
            .entry(call_id.to_string())
            .or_insert_with(|| (VoiceEncoder::new(WIDE), VoicePacket::new(WIDE.format)));
        if let Some(marker) = encoder.encode(pcm, &mut packet.payload) {
            packet.marker = marker;
            harness.downlink(call_id, packet);
            packet.seq = packet.seq.wrapping_add(1);
        }
        packet.timestamp = packet.timestamp.wrapping_add(pcm.len() as u32);
    }

    /// Take what the lines were handed since the last time, each call's as the far end of
    /// that call hears it.
    fn listen(&mut self, harness: &EngineHarness) {
        while let Some((call_id, packet)) = harness.spoken() {
            let (decoder, heard) = self
                .hearing
                .entry(call_id)
                .or_insert_with(|| (VoiceDecoder::new(WIDE.format), Vec::new()));
            let mut pcm = Vec::new();
            for frame in VoiceDecoder::frames(packet.format, &packet.payload).0 {
                decoder.decode(&frame, &mut pcm);
                heard.extend_from_slice(&pcm);
            }
        }
    }

    /// What the far end of `call_id` has heard since this was last asked.
    fn heard(&mut self, harness: &EngineHarness, call_id: &str) -> Vec<i16> {
        self.listen(harness);
        self.hearing.get_mut(call_id).map(|(_, heard)| std::mem::take(heard)).unwrap_or_default()
    }

    /// Whether the far end of `call_id` hears a voice within a second.
    async fn hears_a_voice(&mut self, harness: &EngineHarness, call_id: &str) -> bool {
        let mut loud = 0;
        for _ in 0..100 {
            loud += voiced(&self.heard(harness, call_id));
            if loud >= VOICED {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// What was said on `call_id` until now is of the past; whether there was a voice in it.
    async fn settle(&mut self, harness: &EngineHarness, call_id: &str) -> bool {
        tokio::time::sleep(Duration::from_millis(80)).await;
        voiced(&self.heard(harness, call_id)) >= VOICED
    }
}

/// Loud samples that make a voice of a sound: 25 ms of them. (The last of a voice that has
/// just ended, dying away in the far end's decoder, is shorter.)
const VOICED: usize = 400;

fn voiced(pcm: &[i16]) -> usize {
    pcm.iter().filter(|s| s.unsigned_abs() > 1_500).count()
}

/// A tenth of a second of a voice at the microphone, at 16 kHz.
fn a_word() -> Vec<i16> {
    (0..1_600).map(|i| (9_000.0 * (std::f64::consts::TAU * 440.0 * i as f64 / 16_000.0).sin()) as i16).collect()
}

fn tone_snr_db(samples: &[i16], freq_hz: f64, sample_rate_hz: f64) -> f64 {
    let active: Vec<f64> = samples
        .iter()
        .copied()
        .skip_while(|&s| s.unsigned_abs() < 300)
        .map(|s| s as f64)
        .collect();
    if active.len() < 640 {
        return -100.0;
    }
    let w = 2.0 * std::f64::consts::PI * freq_hz / sample_rate_hz;
    let (mut s_sin, mut s_cos, mut sin2, mut cos2) = (0.0, 0.0, 0.0, 0.0);
    for (n, &y) in active.iter().enumerate() {
        let sn = (w * (n as f64)).sin();
        let cs = (w * (n as f64)).cos();
        s_sin += y * sn;
        s_cos += y * cs;
        sin2 += sn * sn;
        cos2 += cs * cs;
    }
    let a = s_sin / sin2;
    let b = s_cos / cos2;

    let (mut sig_pow, mut noise_pow) = (0.0, 0.0);
    for (n, &y) in active.iter().enumerate().skip(80) {
        let fitted = a * (w * (n as f64)).sin() + b * (w * (n as f64)).cos();
        sig_pow += fitted * fitted;
        let err = y - fitted;
        noise_pow += err * err;
    }
    if noise_pow <= 1.0 {
        return 60.0;
    }
    10.0 * (sig_pow / noise_pow).log10()
}

fn spawn_harness_node(
    node_cfg: NodeConfig,
    link_timing: LinkTiming,
) -> (tokio::sync::watch::Sender<bool>, EngineHarness) {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (backend, harness) = test_engine_harness(node_cfg.node_id.clone());
    tokio::spawn(async move {
        let _ = run_node_with_harness(node_cfg, backend, link_timing, stop_rx).await;
    });
    (stop_tx, harness)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_lifecycle_telrio_node_socks5_hub_apns_forking_and_audio_snr() {
    let sandbox = PathBuf::from(format!("/tmp/tr_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&sandbox);
    fs::create_dir_all(&sandbox).unwrap();

    // 1. Local TLS HTTP/2 mock Apple APNs server + real `.p8` ES256 key
    let apns_sk = SigningKey::from_slice(&[0x66u8; 32]).unwrap();
    let pkcs8 = apns_sk.to_pkcs8_der().unwrap();
    let p8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        Base64::encode_string(pkcs8.as_bytes())
    );
    let pub_key = *apns_sk.verifying_key();
    let (apns_addr, apns_pushes) = spawn_mock_apns_h2(pub_key).await;

    let apns = ApnsPusher::new(ApnsConfig {
        team_id: "TEAM888888".into(),
        key_id: "KEY1122334".into(),
        p8_pem,
        endpoint_override: Some(apns_addr.to_string()),
    })
    .unwrap();

    // 2. Start live `telrio-hub`
    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: sandbox.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "node-shared-secret-2026".into(),
        client_token: "client-bearer-tok-2026".into(),
        demo_mode: false,
        apns: Some(apns),
        upgrades: None,
    })
    .await
    .unwrap();

    // 3. Start SOCKS5 proxy + `telrio-node` daemon!
    let (socks_addr, socks_kill_tx) = spawn_socks5_proxy().await;
    let node_cfg = NodeConfig {
        node_id: "node-uk-01".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "node-shared-secret-2026".into(),
        socks5_addr: Some(("127.0.0.1".into(), socks_addr.port())),
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: sandbox.join("node-state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, mut harness) = spawn_harness_node(node_cfg, LinkTiming::default());

    harness.set_lines(vec![
        SimLineStatus {
            slot_index: 0,
            iccid: "line-uk".into(),
            imsi: String::new(),
            number: "+447700900111".into(),
            label: "Line 1".into(),
            carrier: "Vodafone".into(),
            registered: true,
            mode: LineAccess::Vowifi,
            access: LineAccess::Vowifi,
            mode_unavailable: String::new(),
            stage: LineStage::Registered,
            last_error: String::new(),
        },
        SimLineStatus {
            slot_index: 1,
            iccid: "line-us".into(),
            imsi: String::new(),
            number: "+14155550199".into(),
            label: "Line 2".into(),
            carrier: "SIP Trunk".into(),
            registered: true,
            mode: LineAccess::Vowifi,
            access: LineAccess::Vowifi,
            mode_unavailable: String::new(),
            stage: LineStage::Registered,
            last_error: String::new(),
        },
    ]);

    harness.push_sms([DeviceSmsRecord {
        remote_id: "1765000001_1".into(),
        line_iccid: "line-uk".into(),
        line_number: "+447700900111".into(),
        line_label: "Line 1".into(),
        direction: SmsDirection::In,
        peer_number: "Carrier".into(),
        text: "Line ready".into(),
        timestamp_sec: 1765000001,
    }]);

    // 4. Negative check: bad client token fails fast into `AuthFailed`
    let ws_url = format!("ws://127.0.0.1:{}", bound_hub.addr.port());
    let bad_client =
        TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), None, ClientPlatform::Cli);
    bad_client.connect(HubEndpoint::parse(&ws_url).unwrap(), "wrong-token", Some("Intruder"));
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(bad_client.snapshot().connection, ConnectionState::AuthFailed(_)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    bad_client.shutdown();

    // 5. Connect Mac & iPhone clients
    let mac_client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(sandbox.join("mac_cache")),
        ClientPlatform::Macos,
    );
    mac_client.connect(HubEndpoint::parse(&ws_url).unwrap(), "client-bearer-tok-2026", Some("MacBook Pro"));

    let ios_client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(sandbox.join("ios_cache")),
        ClientPlatform::Ios,
    );
    ios_client.connect(HubEndpoint::parse(&ws_url).unwrap(), "client-bearer-tok-2026", Some("iPhone"));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s1 = mac_client.snapshot();
            let s2 = ios_client.snapshot();
            if s1
                .devices
                .iter()
                .any(|d| d.device_id == "node-uk-01" && d.online && d.lines.len() == 2)
                && s2.sms_records.len() == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    ios_client.register_ios_push(
        "io.telrio.app",
        Some("deadbeef00112233voiptoken".into()),
        Some("cafebabe88990011alerttoken".into()),
        true,
    );
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 6. Push new OTP SMS from engine -> `telrio-node` -> `telrio-hub` -> HTTP/2 APNs & clients!
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    harness.push_sms([DeviceSmsRecord {
        remote_id: format!("{now_ts}_2"),
        line_iccid: "line-uk".into(),
        line_number: "+447700900111".into(),
        line_label: "Line 1".into(),
        direction: SmsDirection::In,
        peer_number: "Apple".into(),
        text: "【Apple】您的验证码为：739205，请勿向他人泄露。".into(),
        timestamp_sec: now_ts,
    }]);

    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let has_otp = mac_client
                .snapshot()
                .sms_records
                .iter()
                .any(|m| m.otp_code.as_deref() == Some("739205"));
            let apns_ok = apns_pushes.lock().unwrap().iter().any(|p| {
                p.path == "/3/device/cafebabe88990011alerttoken"
                    && p.push_type == "alert"
                    && p.body_json.contains("739205")
            });
            if has_otp && apns_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Verify outbound SMS command reaches `EngineRequest::SendSms`
    mac_client.send_sms("node-uk-01", "line-uk", "+447700900222", "Hello Engine");
    let (got_send, send_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request())
        .await
        .unwrap()
        .unwrap();
    match got_send {
        EngineRequest::SendSms {
            slot_selector,
            to,
            text,
        } => {
            assert_eq!(slot_selector, "line-uk");
            assert_eq!(to, "+447700900222");
            assert_eq!(text, "Hello Engine");
            let _ = send_reply.send(Ok("sent".into()));
        }
        other => panic!("expected SendSms, got {}", std::any::type_name_of_val(&other)),
    }

    // 7. Inbound Call + APNs VoIP PushKit + Call Forking + Full-Duplex 16 kHz Audio via `MediaSink`!
    let _ = ios_client.drain_events();
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call_live_99".into(),
        slot_index: 0,
        line_iccid: "line-uk".into(),
        line_number: "+447700900111".into(),
        line_label: "Line 1".into(),
        peer_number: "+447700900888".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_ts,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);

    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let mac_ringing = mac_client
                .snapshot()
                .active_call
                .as_ref()
                .is_some_and(|c| c.call_id == "call_live_99");
            let voip_pushed = apns_pushes.lock().unwrap().iter().any(|p| {
                p.push_type == "voip"
                    && p.topic == "io.telrio.app.voip"
                    // Sealed: what Apple carries names neither the call nor who is calling.
                    && !p.body_json.contains("call_live_99")
                    && announced_call(p, &mac_client).is_some_and(|call| call.telrio_event == "incoming_call" && call.call_id == "call_live_99")
            });
            if mac_ringing && voip_pushed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Mac answers -> engine receives `EngineRequest::Answer`, iPhone receives `CallClaimedElsewhere`!
    mac_client.answer_call("node-uk-01", "call_live_99");
    let (ans_req, ans_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request())
        .await
        .unwrap()
        .unwrap();
    match ans_req {
        EngineRequest::Answer { call_id } => {
            assert_eq!(call_id, "call_live_99");
            harness.set_calls(vec![ActiveCallInfo {
                call_id: "call_live_99".into(),
                slot_index: 0,
                line_iccid: "line-uk".into(),
                line_number: "+447700900111".into(),
                line_label: "Line 1".into(),
                peer_number: "+447700900888".into(),
                direction: CallDirection::Inbound,
                phase: CallPhase::Active,
                voice: Some(WIDE),
                started_unix_sec: now_ts,
                claimed_by_client_id: None,
                claimed_by_name: None,
            }]);
            let _ = ans_reply.send(Ok("answered".into()));
        }
        _ => panic!("expected Answer"),
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let evs = ios_client.drain_events();
            if evs
                .iter()
                .any(|e| matches!(e, ClientEvent::CallClaimedElsewhere { .. }))
                || ios_client
                    .snapshot()
                    .active_call
                    .as_ref()
                    .and_then(|c| c.claimed_by_other.as_deref())
                    == Some("MacBook Pro")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // A second client must not steal an already claimed call or its audio path.
    let duplicate_answer = ios_client.answer_call("node-uk-01", "call_live_99");
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if ios_client.drain_events().iter().any(|e| matches!(e,
                ClientEvent::CommandFeedback { req_id, ok: false, message, .. }
                    if *req_id == duplicate_answer && message == "call_already_claimed"
            )) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("duplicate answer was not rejected");
    assert!(mac_client.snapshot().active_call.as_ref().unwrap().claimed_by_other.is_none());
    assert_eq!(ios_client.audio_mode(), telrio_core::AudioMode::Idle);

    // Engine opens `MediaSink`, streams 440 Hz PCM16 downlink, and takes the 660 Hz uplink on
    // its 20 ms clock the way a line's RTP tick does!
    harness.open_media("call_live_99", WIDE);
    let mut network = Network::default();
    let mut ul_samples = Vec::<i16>::new();
    line_starts_sending(&harness);

    let mut downlink_pcm = Vec::with_capacity(16000);
    for frame_idx in 0..32usize {
        let dl_16k: Vec<i16> = (0..320usize)
            .map(|i| {
                let t = ((frame_idx * 320 + i) as f64) / 16000.0;
                (14000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()).round() as i16
            })
            .collect();
        network.say(&harness, "call_live_99", &dl_16k);

        if frame_idx < 26 {
            let mic_48k: Vec<i16> = (0..960usize)
                .map(|i| {
                    let g = frame_idx * 960 + i;
                    let t = g as f64 / 48000.0;
                    (13000.0 * (2.0 * std::f64::consts::PI * 660.0 * t).sin()).round() as i16
                })
                .collect();
            mac_client.push_mic_pcm(&mic_48k, 48_000);
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
        if frame_idx < 26 {
            let mut spk_chunk = [0i16; 320];
            mac_client.pull_speaker_pcm(&mut spk_chunk, 16_000);
            downlink_pcm.extend_from_slice(&spk_chunk);
            ul_samples.extend(network.heard(&harness, "call_live_99"));
        }
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    ul_samples.extend(network.heard(&harness, "call_live_99"));
    harness.close_media("call_live_99");

    let dl_snr = tone_snr_db(&downlink_pcm, 440.0, 16000.0);
    let ul_snr = tone_snr_db(&ul_samples, 660.0, 16000.0);
    assert!(dl_snr > 26.0, "downlink E2E 440 Hz SNR too low: {dl_snr:.2} dB");
    assert!(ul_snr > 25.0, "uplink E2E 660 Hz SNR too low: {ul_snr:.2} dB");

    // 8. Tunnel drop cleanup
    let _ = socks_kill_tx.send(true);
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let snap = mac_client.snapshot();
            if snap
                .devices
                .iter()
                .any(|d| d.device_id == "node-uk-01" && !d.online)
                && snap.active_call.is_none()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    let _ = node_stop_tx.send(true);
    mac_client.shutdown();
    ios_client.shutdown();
    let _ = fs::remove_dir_all(&sandbox);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demo_sandbox_echo_and_live_macos_appkit_selftest() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let sandbox = PathBuf::from(format!("/tmp/tr_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&sandbox);

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: sandbox.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "demo".into(),
        client_token: "reviewer-demo-token".into(),
        demo_mode: true,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", bound_hub.addr.port());

    let reviewer =
        TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), None, ClientPlatform::Ios);
    reviewer.connect(HubEndpoint::parse(&ws_url).unwrap(), "reviewer-demo-token", Some("App Review iPhone"));

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(
                reviewer.snapshot().connection,
                ConnectionState::Connected { demo_mode: true }
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    reviewer.send_sms("telrio-demo", "0", "10000", "Please send OTP code");
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if reviewer
                .snapshot()
                .sms_records
                .iter()
                .any(|m| m.otp_code.as_deref() == Some("648291"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    reviewer.dial("telrio-demo", "0", "10000");
    tokio::time::sleep(Duration::from_millis(450)).await;
    let mut greeting_pcm = vec![0i16; 320 * 10];
    reviewer.pull_speaker_pcm(&mut greeting_pcm, 16_000);
    let energy: f64 = greeting_pcm.iter().map(|&s| (s as f64) * (s as f64)).sum();
    assert!(energy > 1e8);
    reviewer.shutdown();

    // The desktop client's own self-test against this hub, if a build of it is at hand.
    let mac_bin_debug = workspace_root.join("target/debug/telrio");
    if mac_bin_debug.exists() {
        let out = Command::new(&mac_bin_debug)
            .args([
                "--self-test",
                "--hub-url",
                &ws_url,
                "--token",
                "reviewer-demo-token",
                "--data-dir",
                sandbox.join("mac_gui").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("TELRIO_MACOS_APPKIT_SELFTEST=OK"),
            "the desktop client's self-test failed against this hub. A target/debug/telrio left over from \
             before a protocol change fails like this: `cargo build -p telrio` brings it up to date.\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = fs::remove_dir_all(&sandbox);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_client_tracks_history_retention_without_reconnecting() {
    use telrio_hub::store::HubStoreConfig;

    let dir = std::env::temp_dir().join(format!("telrio-retention-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let bound = HubRuntime::bind_and_spawn_with_store_config(
        HubServerConfig {
            data_dir: dir.join("hub"),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: String::new(),
            client_token: "retention".into(),
            demo_mode: true,
            apns: None,
            upgrades: None,
        },
        HubStoreConfig {
            max_sms_records: 2,
            max_call_records: 1,
            ..HubStoreConfig::default()
        },
    ).await.unwrap();
    let client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(), Some(dir.join("client")), ClientPlatform::Ios,
    );
    client.connect(local_hub(bound.addr.port()), "retention", None);
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.snapshot().sms_records.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for index in 1..=2 {
            client.send_sms("telrio-demo", "0", "10000", &format!("message {index}"));
            while client.snapshot().sms_records.last().unwrap().seq < 1 + 2 * index {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            client.dial("telrio-demo", "0", "10000");
            let call_id = loop {
                if let Some(call) = client.snapshot().active_call.filter(|call| call.phase == CallPhase::Active) {
                    break call.call_id;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            client.hangup_call("telrio-demo", &call_id);
            while client.snapshot().calls.calls().next().is_none_or(|call| call.seq < index) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }).await.unwrap();
    let snapshot = client.snapshot();
    assert_eq!(snapshot.sms_records.len(), 2);
    assert_eq!(snapshot.threads.len(), 1);
    assert_eq!(snapshot.unread_total, 1);
    assert_eq!(snapshot.calls.calls().count(), 1);
    client.shutdown();
    bound.shutdown().await;
    fs::remove_dir_all(dir).unwrap();
}

/// What stands between the hub of `direct_call` and its two peers.
enum Front {
    /// Nothing: both reach the hub where it listens.
    Nothing,
    /// A proxy that ends TLS and passes no UDP on, as a content delivery network does: both
    /// reach the hub over TLS at the proxy's name (the node through a SOCKS5 proxy besides),
    /// and the hub names them this STUN server, which is not its own.
    TlsProxy { stun: StunServer },
}

async fn direct_call(name: &str, front: Front) -> (
    PathBuf, telrio_hub::hub::BoundHub, tokio::sync::watch::Sender<bool>, EngineHarness, Arc<TelrioClient>,
) {
    let sandbox = std::env::temp_dir().join(format!("tr_p2p_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&sandbox);
    fs::create_dir_all(&sandbox).unwrap();

    // 1. Start `telrio-hub` (with embedded RFC 5389 STUN UDP responder)
    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: sandbox.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: match &front {
            Front::Nothing => None,
            Front::TlsProxy { stun } => Some(stun.clone()),
        },
        agent_secret: "p2p-secret-2026".into(),
        client_token: "p2p-client-tok-2026".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    assert!(bound_hub.runtime.stun_port() > 0);
    assert_eq!(bound_hub.runtime.active_p2p_session_count().await, 0);
    // Where the peers find the hub, and the proxy the node goes through on its way there.
    let (hub_address, socks5_addr) = match front {
        Front::Nothing => (local_hub(bound_hub.addr.port()), None),
        Front::TlsProxy { .. } => {
            let proxy = spawn_tls_proxy(tls_server(&["localhost"], b"http/1.1"), bound_hub.addr).await;
            let (socks, keep_serving) = spawn_socks5_proxy().await;
            std::mem::forget(keep_serving);
            let address = HubEndpoint::parse(&format!("wss://localhost:{}", proxy.port())).unwrap();
            (address, Some(("127.0.0.1".to_string(), socks.port())))
        }
    };

    // 2. Start `telrio-node` + engine harness
    let node_cfg = NodeConfig {
        node_id: "node-p2p-01".into(),
        hub: hub_address.clone(),
        secret: "p2p-secret-2026".into(),
        socks5_addr,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: sandbox.join("node-state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, mut harness) = spawn_harness_node(node_cfg, LinkTiming::default());

    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "89441000001234560201".into(),
        imsi: String::new(),
        number: "+447700900051".into(),
        label: "SIM 1".into(),
        carrier: "Vodafone".into(),
        registered: true,
        mode: LineAccess::Vowifi,
        access: LineAccess::Vowifi,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    // 3. Connect `TelrioClient` — verify 0 idle P2P sessions while online without a call
    let client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        None,
        ClientPlatform::Macos,
    );
    client.connect(hub_address, "p2p-client-tok-2026", Some("MacBook"));

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let s = client.snapshot();
            if s.devices
                .iter()
                .any(|d| d.device_id == "node-p2p-01" && d.online && d.lines.len() == 1)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(direct_ms(&client), None);
    assert_eq!(bound_hub.runtime.active_p2p_session_count().await, 0);

    // 4. Dial a call -> Hub brokers per-call ICE + AEAD-AES-128-GCM SRTP credentials
    client.dial("node-p2p-01", "89441000001234560201", "121");
    let dialled = client.snapshot().active_call.expect("a dial is on show at once");
    assert!(dialled.call_id.starts_with("pending-dial-"));
    let (dial_req, dial_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request())
        .await
        .unwrap()
        .unwrap();
    match dial_req {
        EngineRequest::Dial { number, .. } => assert_eq!(number, "121"),
        _ => panic!("expected Dial"),
    }
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call_p2p_121".into(),
        slot_index: 0,
        line_iccid: "89441000001234560201".into(),
        line_number: "+447700900051".into(),
        line_label: "SIM 1".into(),
        peer_number: "121".into(),
        direction: CallDirection::Outbound,
        phase: CallPhase::Active,
        voice: Some(WIDE),
        started_unix_sec: now_ts,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    let _ = dial_reply.send(Ok("call_p2p_121".into()));

    // Wait for ICE to nominate direct UDP pair, and for the call to say so
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = client.snapshot();
            if s.active_call
                .as_ref()
                .is_some_and(|c| c.call_id == "call_p2p_121" && c.phase == CallPhase::Active)
                && s.active_call.as_ref().is_some_and(|call| call.direct_rtt_ms().is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client.snapshot().active_call.map(|call| call.view_id),
        Some(dialled.view_id),
        "the dial and the call the node made of it are one call to a page"
    );
    assert_eq!(bound_hub.runtime.active_p2p_session_count().await, 1);
    (sandbox, bound_hub, node_stop_tx, harness, client)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_behind_a_tls_proxy_is_reached_over_tls_and_names_the_stun_server_of_its_calls() {
    // A STUN server that is not the hub's, keeping who asked it.
    let stun = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let stun_port = stun.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(HashSet::new()));
    let (answering, asked_of_it) = (Arc::clone(&stun), Arc::clone(&asked));
    let stun_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = answering.recv_from(&mut buf).await {
            if let Some(answer) = handle_rfc5389_stun_binding(&buf[..n], from) {
                asked_of_it.lock().unwrap().insert(from);
                let _ = answering.send_to(&answer, from).await;
            }
        }
    });
    let named = StunServer::parse(&format!("127.0.0.1:{stun_port}")).unwrap();

    // The node (SOCKS5, TLS, WebSocket) and the client (TLS, WebSocket) come to the hub
    // through the proxy, the call is made over those links, and its voice finds a direct path.
    let front = Front::TlsProxy { stun: named };
    let (sandbox, bound_hub, node_stop_tx, harness, client) = direct_call("tls", front).await;
    let prefs = client.snapshot().prefs;
    assert!(prefs.hub_tls && prefs.hub_host == "localhost", "{prefs:?}");

    // Each end asked the server the hub named, from the socket of its direct path.
    tokio::time::timeout(Duration::from_secs(3), async {
        while asked.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the node and the client both ask the STUN server the hub names");

    // What answers at the hub's name with a certificate nobody vouches for is not the hub: a
    // client goes no further than the certificate, and says so.
    let (stranger, _its_authority) = tls_server_of_an_authority(&["localhost"], b"http/1.1");
    let imposter = spawn_tls_proxy(stranger, bound_hub.addr).await;
    let wary = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), None, ClientPlatform::Cli);
    wary.connect(
        HubEndpoint::parse(&format!("wss://localhost:{}", imposter.port())).unwrap(),
        "p2p-client-tok-2026",
        Some("Wary"),
    );
    let refused = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match wary.snapshot().connection {
                ConnectionState::Reconnecting { last_error, .. } => break last_error,
                ConnectionState::Connected { .. } => panic!("connected through a proxy nobody vouches for"),
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .unwrap();
    assert!(refused.contains("TLS") && refused.contains("certificate"), "{refused}");
    wary.shutdown();

    harness.set_calls(vec![]);
    let _ = node_stop_tx.send(true);
    client.shutdown();
    bound_hub.shutdown().await;
    stun_task.abort();
    let _ = fs::remove_dir_all(&sandbox);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ephemeral_call_p2p_ice_srtp_bypasses_hub_and_falls_back_on_udp_blackhole() {
    let (sandbox, bound_hub, node_stop_tx, harness, client) = direct_call("relay", Front::Nothing).await;
    // 5. Open `MediaSink` and verify bidirectional 16 kHz audio COMPLETELY BYPASSES `telrio-hub`!
    harness.open_media("call_p2p_121", WIDE);
    let mut network = Network::default();
    let mut uplink_pcm = Vec::<i16>::new();
    line_starts_sending(&harness);

    let hub_counts_before_p2p_audio = bound_hub.runtime.relayed_audio_counts();
    let mut downlink_p2p_pcm = Vec::with_capacity(9600);
    for f in 0..24usize {
        let dl_16k: Vec<i16> = (0..320usize)
            .map(|i| {
                let t = ((f * 320 + i) as f64) / 16000.0;
                (14000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()).round() as i16
            })
            .collect();
        network.say(&harness, "call_p2p_121", &dl_16k);

        let mic_48k: Vec<i16> = (0..960usize)
            .map(|i| {
                let t = ((f * 960 + i) as f64) / 48000.0;
                (13000.0 * (2.0 * std::f64::consts::PI * 660.0 * t).sin()).round() as i16
            })
            .collect();
        client.push_mic_pcm(&mic_48k, 48_000);

        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut spk = [0i16; 320];
        client.pull_speaker_pcm(&mut spk, 16_000);
        downlink_p2p_pcm.extend_from_slice(&spk);
        uplink_pcm.extend(network.heard(&harness, "call_p2p_121"));
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    uplink_pcm.extend(network.heard(&harness, "call_p2p_121"));

    let hub_counts_after_p2p_audio = bound_hub.runtime.relayed_audio_counts();
    assert_eq!(
        hub_counts_after_p2p_audio, hub_counts_before_p2p_audio,
        "direct ICE+SRTP P2P voice frames must completely bypass telrio-hub relay"
    );
    let dl_p2p_snr = tone_snr_db(&downlink_p2p_pcm, 440.0, 16000.0);
    let ul_p2p_snr = tone_snr_db(&uplink_pcm, 660.0, 16000.0);
    assert!(dl_p2p_snr > 26.0, "P2P downlink SNR too low: {dl_p2p_snr:.2} dB");
    assert!(ul_p2p_snr > 25.0, "P2P uplink SNR too low: {ul_p2p_snr:.2} dB");

    verify_relay_fallback(&harness, &mut network, &client, &bound_hub.runtime, hub_counts_after_p2p_audio).await;
    harness.close_media("call_p2p_121");
    harness.set_calls(vec![]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while client.snapshot().active_call.is_some() || bound_hub.runtime.active_p2p_session_count().await != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    assert_eq!(direct_ms(&client), None);
    let _ = node_stop_tx.send(true);
    client.shutdown();
    bound_hub.shutdown().await;
    let _ = fs::remove_dir_all(&sandbox);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_calls_keep_independent_media_when_switching_focus_and_hanging_up() {
    let (sandbox, bound_hub, node_stop_tx, mut harness, client) = direct_call("parallel", Front::Nothing).await;
    harness.open_media("call_p2p_121", WIDE);
    let mut network = Network::default();
    line_starts_sending(&harness);
    let baseline = bound_hub.runtime.relayed_audio_counts();
    client.push_mic_pcm(&a_word(), 16_000);
    assert!(network.hears_a_voice(&harness, "call_p2p_121").await);
    harness.update_snapshot(|snapshot| {
        let mut waiting = snapshot.calls[0].clone();
        waiting.call_id = "second".into();
        waiting.direction = CallDirection::Inbound;
        waiting.phase = CallPhase::Ringing;
        snapshot.calls.push(waiting);
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.snapshot().live_calls.len() != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    assert_eq!(bound_hub.runtime.active_p2p_session_count().await, 1);
    assert!(direct_ms(&client).is_some());
    client.answer_call("node-p2p-01", "second");
    let (answer, reply) = tokio::time::timeout(Duration::from_secs(2), harness.next_request())
        .await.unwrap().unwrap();
    assert!(matches!(answer, EngineRequest::Answer { call_id } if call_id == "second"));
    harness.open_media("second", WIDE);
    harness.update_snapshot(|snapshot| snapshot.calls[1].phase = CallPhase::Active);
    reply.send(Ok("answered".into())).unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            client.focus_call("node-p2p-01", "second");
            let snapshot = client.snapshot();
            let direct = |call: ClientCallView| {
                call.call_id == "second" && call.phase == CallPhase::Active && call.direct_rtt_ms().is_some()
            };
            if snapshot.active_call.is_some_and(direct) && bound_hub.runtime.active_p2p_session_count().await == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("each owned call needs a separate direct path");
    // The microphone goes to the call in front, and to that one alone: the other call's
    // far end is sent the silence of somebody who is there and says nothing.
    network.settle(&harness, "call_p2p_121").await;
    client.push_mic_pcm(&a_word(), 16_000);
    assert!(network.hears_a_voice(&harness, "second").await);
    assert!(!network.settle(&harness, "call_p2p_121").await);
    network.settle(&harness, "second").await;
    client.focus_call("node-p2p-01", "call_p2p_121");
    client.push_mic_pcm(&a_word(), 16_000);
    assert!(network.hears_a_voice(&harness, "call_p2p_121").await);
    assert!(!network.settle(&harness, "second").await);
    assert_eq!(bound_hub.runtime.relayed_audio_counts(), baseline);
    harness.close_media("second");
    harness.update_snapshot(|snapshot| snapshot.calls.truncate(1));
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.snapshot().live_calls.len() != 1 || bound_hub.runtime.active_p2p_session_count().await != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    assert!(direct_ms(&client).is_some());
    network.settle(&harness, "call_p2p_121").await;
    client.push_mic_pcm(&a_word(), 16_000);
    assert!(network.hears_a_voice(&harness, "call_p2p_121").await);
    assert_eq!(bound_hub.runtime.relayed_audio_counts(), baseline);
    let _ = node_stop_tx.send(true);
    client.shutdown();
    bound_hub.shutdown().await;
    let _ = fs::remove_dir_all(&sandbox);
}

/// The lines begin to send. What whoever has a call said before this moment (a caller's
/// microphone is open while the far end rings) went nowhere.
fn line_starts_sending(harness: &EngineHarness) {
    while harness.spoken().is_some() {}
}

async fn verify_relay_fallback(
    harness: &EngineHarness,
    network: &mut Network,
    client: &TelrioClient,
    runtime: &HubRuntime,
    hub_counts_after_p2p_audio: (u64, u64),
) {
    // 6. Simulate sudden asymmetric UDP blackhole (`client.stop_p2p()` without signaling Node):
    //    Client uplink must fall back immediately (`0 ms`), and Node downlink must detect dead ICE
    //    within `disconnected_timeout` (~1.2s) and fall back seamlessly to Hub relay!
    client.stop_p2p();
    assert_eq!(direct_ms(client), None);
    let mut uplink_pcm = Vec::<i16>::new();

    // Wait >1.2s `disconnected_timeout` for Node's ICE agent to detect dead peer
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    // Drain any buffered samples from JitterBuffer before measuring fallback wave
    for _ in 0..8 {
        let mut drain = [0i16; 320];
        client.pull_speaker_pcm(&mut drain, 16_000);
    }

    let mut downlink_relay_pcm = Vec::with_capacity(9600);
    for f in 24..48usize {
        let dl_16k: Vec<i16> = (0..320usize)
            .map(|i| {
                let t = ((f * 320 + i) as f64) / 16000.0;
                (14000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()).round() as i16
            })
            .collect();
        network.say(harness, "call_p2p_121", &dl_16k);

        let mic_48k: Vec<i16> = (0..960usize)
            .map(|i| {
                let t = ((f * 960 + i) as f64) / 48000.0;
                (13000.0 * (2.0 * std::f64::consts::PI * 660.0 * t).sin()).round() as i16
            })
            .collect();
        client.push_mic_pcm(&mic_48k, 48_000);

        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut spk = [0i16; 320];
        client.pull_speaker_pcm(&mut spk, 16_000);
        downlink_relay_pcm.extend_from_slice(&spk);
        uplink_pcm.extend(network.heard(harness, "call_p2p_121"));
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    uplink_pcm.extend(network.heard(harness, "call_p2p_121"));

    let (relayed_a1, relayed_c1) = runtime.relayed_audio_counts();
    assert!(
        relayed_c1 > hub_counts_after_p2p_audio.1 && relayed_a1 > hub_counts_after_p2p_audio.0,
        "both uplink and downlink must fall back automatically to Hub relay on UDP drop: before={hub_counts_after_p2p_audio:?}, after=({relayed_a1}, {relayed_c1})"
    );
    let dl_relay_snr = tone_snr_db(&downlink_relay_pcm, 440.0, 16000.0);
    let ul_relay_snr = tone_snr_db(&uplink_pcm, 660.0, 16000.0);
    assert!(dl_relay_snr > 25.0, "Fallback relay downlink SNR too low: {dl_relay_snr:.2} dB");
    assert!(ul_relay_snr > 25.0, "Fallback relay uplink SNR too low: {ul_relay_snr:.2} dB");

}

/// A client that knows nothing meets a hub that has years of history: all of it arrives, in
/// as many pieces as it takes, and what happens meanwhile is not lost between the pieces.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_history_reaches_a_new_client_whole() {
    use telrio_hub::store::{HubStore, HubStoreConfig};
    use telrio_proto::DeviceCallRecord;

    let dir = PathBuf::from(format!("/tmp/tr_history_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let sms = |i: u32| DeviceSmsRecord {
        remote_id: format!("1790000000_{i}"),
        line_iccid: "8944000000000000001".into(),
        line_number: "100".into(),
        line_label: "Line 1".into(),
        direction: if i.is_multiple_of(3) { SmsDirection::Out } else { SmsDirection::In },
        peer_number: format!("2{:04}", i % 50),
        // Long enough to be two or three parts on the air, as many texts are.
        text: format!("第 {i} 条：{}", "您的验证码为 482913，请勿向他人泄露。".repeat(1 + (i % 4) as usize)),
        timestamp_sec: 1_790_000_000 + u64::from(i),
    };
    {
        let mut store = HubStore::open(dir.join("hub"), HubStoreConfig::default()).unwrap();
        for batch in (0..3_000u32).collect::<Vec<_>>().chunks(40) {
            store.ingest_device_sms("node", batch.iter().map(|&i| sms(i)).collect()).unwrap();
        }
        let calls = (0..500u32)
            .map(|i| DeviceCallRecord {
                remote_id: format!("1790000000_{i}"),
                line_iccid: "8944000000000000001".into(),
                line_number: "100".into(),
                line_label: "Line 1".into(),
                direction: CallDirection::Inbound,
                peer_number: format!("3{:04}", i % 40),
                duration_sec: i,
                answered: i.is_multiple_of(2),
                timestamp_sec: 1_790_000_000 + u64::from(i),
            })
            .collect();
        store.ingest_device_calls("node", calls).unwrap();
    }

    let hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "history-node".into(),
        client_token: "history-client".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let url = format!("ws://127.0.0.1:{}", hub.addr.port());

    let fresh = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), Some(dir.join("client")), ClientPlatform::Macos);
    fresh.connect(HubEndpoint::parse(&url).unwrap(), "history-client", Some("New Mac"));
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let s = fresh.snapshot();
            if s.sms_records.len() == 3_000 && s.calls.calls().count() == 500 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        let s = fresh.snapshot();
        panic!(
            "history did not arrive: {} texts, {} calls, connection {:?}",
            s.sms_records.len(),
            s.calls.calls().count(),
            s.connection
        )
    });
    let s = fresh.snapshot();
    assert!(s.sms_records.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(s.sms_records[2_999].text, sms(2_999).text);
    // History is not news: nothing of it was announced as a text that has just come in.
    assert!(!fresh.drain_events().iter().any(|e| matches!(e, ClientEvent::NewInboundSms { .. })));
    fresh.shutdown();

    // The same client again, with what it has on disk: it asks for nothing it already holds.
    let again = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), Some(dir.join("client")), ClientPlatform::Macos);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(again.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the client did not come back on its stored settings");
    assert_eq!((again.snapshot().sms_records.len(), again.snapshot().calls.calls().count()), (3_000, 500));
    again.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/// Offline SMS deletion synchronization across three peers:
/// 1. `mac` (stays online) deletes single SMS & a full conversation while `ios` is offline;
/// 2. `ipad` deletes another SMS locally *while offline*, shuts down, and relaunches;
/// 3. When `ios` and `ipad` reconnect, incremental tombstones + persisted offline deletes
///    converge all three clients and the Hub to the exact remaining set, and incremental
///    domain patches (`UiStatePatch`) deliver battery/SMS updates isolated by domain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_sms_deletions_and_domain_patches_converge_across_reconnect_and_tombstone_eviction() {
    use telrio_hub::store::{HubStore, HubStoreConfig};
    use telrio_proto::{BatteryTelemetry, DeviceCallRecord};

    // --- Part 1: Incremental Tombstone Catch-up + Offline Local Delete Persistence ---
    let dir = PathBuf::from(format!("/tmp/tr_offline_del_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    {
        let mut store = HubStore::open(dir.join("hub"), HubStoreConfig::default()).unwrap();
        let records: Vec<DeviceSmsRecord> = (1..=8u64)
            .map(|i| DeviceSmsRecord {
                remote_id: format!("1791000000_{i}"),
                line_iccid: "line-uk".into(),
                line_number: "+447700900111".into(),
                line_label: "UK".into(),
                direction: SmsDirection::In,
                peer_number: if i <= 5 { "Apple".into() } else { "Bank".into() },
                text: format!("Msg #{i} code {:06}", 200000 + i),
                timestamp_sec: 1_791_000_000 + i,
            })
            .collect();
        store.ingest_device_sms("node-uk-01", records).unwrap();
        let calls: Vec<DeviceCallRecord> = (1..=4u64)
            .map(|i| DeviceCallRecord {
                remote_id: format!("1791000100_{i}"),
                line_iccid: "line-uk".into(),
                line_number: "+447700900111".into(),
                line_label: "UK".into(),
                direction: CallDirection::Inbound,
                peer_number: format!("+44770090020{i}"),
                duration_sec: (i * 10) as u32,
                answered: true,
                timestamp_sec: 1_791_000_100 + i,
            })
            .collect();
        store.ingest_device_calls("node-uk-01", calls).unwrap();
    }

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "del-secret-2026".into(),
        client_token: "del-token-2026".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", bound_hub.addr.port());

    let node_cfg = NodeConfig {
        node_id: "node-uk-01".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "del-secret-2026".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node-state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, harness) = spawn_harness_node(node_cfg, LinkTiming::default());
    harness.update_snapshot(|s| {
        s.battery = Some(BatteryTelemetry {
            percent: 88,
            charging: false,
            temp_c: 30,
            voltage_mv: 4050,
        });
        s.flight_mode = false;
        s.cellular_service = true;
        s.cellular_roaming = false;
    });

    let mac = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("mac_cache")),
        ClientPlatform::Macos,
    );
    let ios = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("ios_cache")),
        ClientPlatform::Ios,
    );
    let ipad = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("ipad_cache")),
        ClientPlatform::Cli,
    );
    mac.connect(HubEndpoint::parse(&ws_url).unwrap(), "del-token-2026", Some("Mac"));
    ios.connect(HubEndpoint::parse(&ws_url).unwrap(), "del-token-2026", Some("iPhone"));
    ipad.connect(HubEndpoint::parse(&ws_url).unwrap(), "del-token-2026", Some("iPad"));

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(mac.snapshot().sms_records.len() == 8
            && ios.snapshot().sms_records.len() == 8
            && ipad.snapshot().sms_records.len() == 8
            && mac.snapshot().calls.calls().count() == 4
            && ios.snapshot().calls.calls().count() == 4
            && ipad.snapshot().calls.calls().count() == 4
            && mac
                .snapshot()
                .devices
                .iter()
                .any(|d| d.battery.as_ref().is_some_and(|b| b.percent == 88)))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    // Wait >150ms for debounced disk_writer_loop to persist client_cache.json
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Verify typed domain isolation on live `mac`: battery drop 88% -> 87% emits ONLY `devices`!
    let mac_sub = mac.subscribe_ui();
    let _boot = mac.pull_ui_patch(mac_sub);
    harness.update_snapshot(|s| {
        s.battery = Some(BatteryTelemetry {
            percent: 87,
            charging: false,
            temp_c: 31,
            voltage_mv: 4030,
        });
        s.flight_mode = false;
        s.cellular_service = true;
        s.cellular_roaming = false;
    });
    let bat_patch = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let p = mac.pull_ui_patch(mac_sub);
            if !p.is_empty() {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(bat_patch.devices.is_some(), "expected devices patch on battery drop");
    assert!(bat_patch.sms.is_none(), "battery drop must NEVER carry SMS payload");
    assert!(bat_patch.live_calls.is_none(), "battery drop must NEVER carry live_calls payload");
    assert!(bat_patch.calls.is_none());

    // Take `ios` and `ipad` offline!
    ios.shutdown();
    ipad.shutdown();

    // While `ios` and `ipad` are offline, `mac` deletes single SMS #2, batch-deletes the "Bank" thread (#6, #7, #8), and deletes call #1
    mac.delete_sms(&[2]);
    mac.delete_sms_threads(&[telrio_core::state::SmsThreadKey {
        line_iccid: "line-uk".into(),
        peer_number: "Bank".into(),
    }]);
    mac.delete_calls(&[1]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while mac.snapshot().sms_records.len() != 4 || mac.snapshot().calls.calls().count() != 3 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let del_patch = mac.pull_ui_patch(mac_sub);
    assert!(del_patch.sms.is_some());
    assert!(del_patch.calls.is_some());
    assert!(del_patch.devices.is_none());

    // Launch `ipad` against an unreachable port: offline delete MUST fail immediately (`not_connected`),
    // leave local cached records untouched, and NEVER re-push on reconnect!
    {
        let ipad_offline = TelrioClient::start_with_handle(
            &tokio::runtime::Handle::current(),
            Some(dir.join("ipad_cache")),
            ClientPlatform::Cli,
        );
        ipad_offline.connect(HubEndpoint::parse("ws://127.0.0.1:1").unwrap(), "del-token-2026", Some("iPad"));
        assert_eq!(ipad_offline.snapshot().sms_records.len(), 8);
        assert_eq!(ipad_offline.snapshot().calls.calls().count(), 4);
        let req_sms = ipad_offline.delete_sms(&[4]);
        let req_call = ipad_offline.delete_calls(&[3]);
        assert_eq!(
            ipad_offline.snapshot().sms_records.len(),
            8,
            "offline SMS delete must not mutate local cache"
        );
        assert_eq!(
            ipad_offline.snapshot().calls.calls().count(),
            4,
            "offline call delete must not mutate local cache"
        );
        let evs = ipad_offline.drain_events();
        assert!(evs.iter().any(|e| matches!(
            e,
            ClientEvent::CommandFeedback {
                req_id,
                kind: telrio_core::CommandKind::DeleteSms,
                ok: false,
                message,
            } if *req_id == req_sms && message == "not_connected"
        )));
        assert!(evs.iter().any(|e| matches!(
            e,
            ClientEvent::CommandFeedback {
                req_id,
                kind: telrio_core::CommandKind::DeleteCalls,
                ok: false,
                message,
            } if *req_id == req_call && message == "not_connected"
        )));
        ipad_offline.shutdown();
    }

    // Reconnect `ipad` and `ios` to the real Hub:
    // - `ipad` and `ios` pull ONLY the Hub-authoritative tombstones committed by online `mac`
    //   (SMS `[2, 6, 7, 8]`, Calls `[1]`); offline `ipad`'s failed deletes `[4]` / `[3]` are NOT re-pushed!
    let ipad_back = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("ipad_cache")),
        ClientPlatform::Cli,
    );
    ipad_back.connect(HubEndpoint::parse(&ws_url).unwrap(), "del-token-2026", Some("iPad"));

    let ios_back = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("ios_cache")),
        ClientPlatform::Ios,
    );

    let expected_after_reconnect_sms = vec![1u64, 3, 4, 5];
    let expected_after_reconnect_calls = vec![4u64, 3, 2];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let m: Vec<u64> = mac.snapshot().sms_records.iter().map(|r| r.seq).collect();
            let i: Vec<u64> = ios_back.snapshot().sms_records.iter().map(|r| r.seq).collect();
            let p: Vec<u64> = ipad_back.snapshot().sms_records.iter().map(|r| r.seq).collect();
            let mc: Vec<u64> = mac.snapshot().calls.calls().map(|c| c.seq).collect();
            let ic: Vec<u64> = ios_back.snapshot().calls.calls().map(|c| c.seq).collect();
            let pc: Vec<u64> = ipad_back.snapshot().calls.calls().map(|c| c.seq).collect();
            if m == expected_after_reconnect_sms
                && i == expected_after_reconnect_sms
                && p == expected_after_reconnect_sms
                && mc == expected_after_reconnect_calls
                && ic == expected_after_reconnect_calls
                && pc == expected_after_reconnect_calls
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("mac, ios, and ipad must converge on Hub truth without re-pushing failed offline deletes");

    // Now that `ipad_back` IS connected, deleting SMS #4 and Call #3 succeeds and syncs across all 3 clients
    ipad_back.delete_sms(&[4]);
    ipad_back.delete_calls(&[3]);
    let expected_seqs = vec![1u64, 3, 5];
    let expected_calls = vec![4u64, 2];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let m: Vec<u64> = mac.snapshot().sms_records.iter().map(|r| r.seq).collect();
            let i: Vec<u64> = ios_back.snapshot().sms_records.iter().map(|r| r.seq).collect();
            let p: Vec<u64> = ipad_back.snapshot().sms_records.iter().map(|r| r.seq).collect();
            let mc: Vec<u64> = mac.snapshot().calls.calls().map(|c| c.seq).collect();
            let ic: Vec<u64> = ios_back.snapshot().calls.calls().map(|c| c.seq).collect();
            let pc: Vec<u64> = ipad_back.snapshot().calls.calls().map(|c| c.seq).collect();
            if m == expected_seqs
                && i == expected_seqs
                && p == expected_seqs
                && mc == expected_calls
                && ic == expected_calls
                && pc == expected_calls
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("online delete from ipad_back must sync SMS [1, 3, 5] and Calls [4, 2] across all clients");

    // Clear all remaining call records and verify empty call list persists across client restart without rewinding cursor
    mac.delete_calls(&[2, 4]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while !(mac.snapshot().calls.all.is_empty()
            && ios_back.snapshot().calls.all.is_empty()
            && ipad_back.snapshot().calls.all.is_empty())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("all clients must converge to an empty call history after clear-all");

    assert_eq!(ios_back.snapshot().threads.len(), 1);
    assert_eq!(ios_back.snapshot().threads[0].peer_number, "Apple");
    assert_eq!(ios_back.snapshot().threads[0].line_iccid, "line-uk");
    let page = ios_back.thread_messages("line-uk", "Apple", 0, 2);
    assert_eq!(
        page.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
        vec![3, 5]
    );
    assert!(page.has_older);
    let older = ios_back.thread_messages("line-uk", "Apple", 3, 2);
    assert_eq!(
        older.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
        vec![1]
    );
    assert!(!older.has_older);

    let _ = node_stop_tx.send(true);
    mac.shutdown();
    ios_back.shutdown();
    ipad_back.shutdown();
    let _ = fs::remove_dir_all(&dir);

    // --- Part 2: Tombstone Ring Eviction (`max_sms_tombstones = 3`) -> Automatic `reset_sms` Resync ---
    let dir2 = PathBuf::from(format!("/tmp/tr_tomb_evict_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir2);
    let short_cfg = HubStoreConfig {
        max_sms_records: 100,
        max_call_records: 100,
        max_sms_tombstones: 3,
        max_call_tombstones: 3,
    };
    {
        let mut store = HubStore::open(dir2.join("hub"), short_cfg).unwrap();
        let records: Vec<DeviceSmsRecord> = (1..=7u64)
            .map(|i| DeviceSmsRecord {
                remote_id: format!("1792000000_{i}"),
                line_iccid: "line-uk".into(),
                line_number: "+447700900111".into(),
                line_label: "UK".into(),
                direction: SmsDirection::In,
                peer_number: "Carrier".into(),
                text: format!("Short window #{i}"),
                timestamp_sec: 1_792_000_000 + i,
            })
            .collect();
        store.ingest_device_sms("node-01", records).unwrap();
    }
    let hub2 = HubRuntime::bind_and_spawn_with_store_config(
        HubServerConfig {
            data_dir: dir2.join("hub"),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: "s".into(),
            client_token: "t".into(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        },
        short_cfg,
    )
    .await
    .unwrap();
    let url2 = format!("ws://127.0.0.1:{}", hub2.addr.port());

    let c_a = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir2.join("ca")),
        ClientPlatform::Macos,
    );
    let c_b = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir2.join("cb")),
        ClientPlatform::Ios,
    );
    c_a.connect(HubEndpoint::parse(&url2).unwrap(), "t", Some("A"));
    c_b.connect(HubEndpoint::parse(&url2).unwrap(), "t", Some("B"));
    tokio::time::timeout(Duration::from_secs(4), async {
        while !(c_a.snapshot().sms_records.len() == 7 && c_b.snapshot().sms_records.len() == 7) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    c_b.shutdown();

    // Delete 5 SMS while B is offline (> max_sms_tombstones = 3, evicting del_seq 1 & 2!)
    c_a.delete_sms(&[1, 2, 3, 4, 5]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while c_a.snapshot().sms_records.len() != 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Reconnect B: out-of-window cursor must trigger clean `reset_sms` resync to [6, 7]
    let c_b2 = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir2.join("cb")),
        ClientPlatform::Ios,
    );
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let seqs: Vec<u64> = c_b2.snapshot().sms_records.iter().map(|r| r.seq).collect();
            if seqs == vec![6, 7] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("long-offline client failed to resync via reset_sms after tombstone eviction");

    c_a.shutdown();
    c_b2.shutdown();
    let _ = fs::remove_dir_all(&dir2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slot_mutual_exclusion_disconnect_persistence_and_seamless_call_handoff() {
    let dir = PathBuf::from(format!("/tmp/tr_slot_handoff_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "slot-secret-2026".into(),
        client_token: "slot-token-2026".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", bound_hub.addr.port());

    let node_cfg = NodeConfig {
        node_id: "node-handoff".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "slot-secret-2026".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node_state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, mut harness) = spawn_harness_node(node_cfg, LinkTiming::default());
    harness.update_snapshot(|s| {
        s.flight_mode = false;
        s.cellular_service = true;
        s.cellular_roaming = false;
    });

    // 1. `iPhone 13` (Mobile slot) + `MacBook Air` (Desktop slot) connect concurrently and coexist.
    let ip13_dir = dir.join("ip13");
    let ip15_dir = dir.join("ip15");
    let mba_dir = dir.join("mba");
    let mini_dir = dir.join("mini");

    let ip13 = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(ip13_dir.clone()),
        ClientPlatform::Ios,
    );
    let mba = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(mba_dir.clone()),
        ClientPlatform::Macos,
    );
    let hub_port = bound_hub.addr.port();
    ip13.connect(local_hub(hub_port), "slot-token-2026", Some("iPhone 13"));
    ip13.register_ios_push("io.telrio.app", Some("voip-ip13".into()), None, true);
    mba.connect(local_hub(hub_port), "slot-token-2026", Some("MacBook Air"));

    tokio::time::timeout(Duration::from_secs(4), async {
        while !(matches!(ip13.snapshot().connection, ConnectionState::Connected { .. })
            && matches!(mba.snapshot().connection, ConnectionState::Connected { .. })
            && mba.snapshot().devices.iter().any(|d| d.online))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Re-calling `connect` with identical parameters while Connected must NEVER get stuck in `Connecting`!
    mba.connect(local_hub(hub_port), "slot-token-2026", Some("MacBook Air"));
    assert!(
        matches!(mba.snapshot().connection, ConnectionState::Connected { .. }),
        "same-target connect clobbered Connected state!"
    );

    // 2. `iPhone 15` logs in (`Mobile` slot) -> kicks `iPhone 13` into `Kicked`, does NOT kick `MacBook Air`,
    //    and `iPhone 13` never ping-pong reconnects!
    let ip15 = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(ip15_dir.clone()),
        ClientPlatform::Ios,
    );
    ip15.connect(local_hub(hub_port), "slot-token-2026", Some("iPhone 15"));

    tokio::time::timeout(Duration::from_secs(4), async {
        while !(matches!(ip15.snapshot().connection, ConnectionState::Connected { .. })
            && matches!(
                &ip13.snapshot().connection,
                ConnectionState::Kicked { by_client_name } if by_client_name == "iPhone 15"
            ))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("iPhone 13 was not kicked into Kicked('iPhone 15') state");

    assert!(!ip13.snapshot().prefs.auto_connect);
    assert!(
        ip13.snapshot().devices.iter().all(|d| !d.online),
        "kicked client must clear online device indicators"
    );
    assert!(matches!(mba.snapshot().connection, ConnectionState::Connected { .. }));
    // Hold 600ms (> 400ms first reconnect backoff) to prove zero ping-pong loop!
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(matches!(ip15.snapshot().connection, ConnectionState::Connected { .. }));
    assert!(matches!(ip13.snapshot().connection, ConnectionState::Kicked { .. }));
    ip13.shutdown();

    // 3. Simulate an old phone that had been offline (`auto_connect = true` on disk, `manual = false` startup):
    //    Hub must reject its automatic reconnect with `SessionReplaced("iPhone 15")` without disturbing `iPhone 15`!
    {
        let cache_file = ip13_dir.join("client_cache.json");
        let mut raw: serde_json::Value =
            serde_json::from_slice(&fs::read(&cache_file).unwrap()).unwrap();
        raw["prefs"]["auto_connect"] = serde_json::Value::Bool(true);
        fs::write(&cache_file, serde_json::to_vec(&raw).unwrap()).unwrap();

        let ip13_auto = TelrioClient::start_with_handle(
            &tokio::runtime::Handle::current(),
            Some(ip13_dir.clone()),
            ClientPlatform::Ios,
        );
        tokio::time::timeout(Duration::from_secs(4), async {
            while !matches!(
                &ip13_auto.snapshot().connection,
                ConnectionState::Kicked { by_client_name } if by_client_name == "iPhone 15"
            ) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("stale offline device auto-reconnect was not turned away");
        assert!(matches!(ip15.snapshot().connection, ConnectionState::Connected { .. }));
        ip13_auto.shutdown();
    }

    // 4. `Mac mini` (`Desktop` slot) logs in -> kicks `MacBook Air`, leaves `iPhone 15` untouched!
    let mini = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(mini_dir.clone()),
        ClientPlatform::Macos,
    );
    mini.connect(HubEndpoint::parse(&ws_url).unwrap(), "slot-token-2026", Some("Mac mini"));
    tokio::time::timeout(Duration::from_secs(4), async {
        while !(matches!(mini.snapshot().connection, ConnectionState::Connected { .. })
            && matches!(
                &mba.snapshot().connection,
                ConnectionState::Kicked { by_client_name } if by_client_name == "Mac mini"
            ))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("MacBook Air was not kicked by Mac mini");
    assert!(matches!(ip15.snapshot().connection, ConnectionState::Connected { .. }));
    mba.shutdown();

    // 4b. Exact hardware dial race: `iPhone 15` invokes `ip15.dial(...)`, and the node emits its
    //     `Snapshot` (`ActiveCalls` with `claimed_by_client_id: None`) BEFORE sending `CmdResult`!
    //     `Mac mini` must NEVER see a transient `LocalStage` / `is_local_audio_owner()` call
    //     (which would otherwise trigger a macOS TCC microphone permission prompt on Mac!).
    let pending_dial = ip15.dial("node-handoff", "0", "10086");
    let (dial_req, dial_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request())
        .await
        .unwrap()
        .unwrap();
    match dial_req {
        EngineRequest::Dial { number, .. } => assert_eq!(number, "10086"),
        _ => panic!("expected Dial"),
    }
    let cancel = ip15.hangup_call("node-handoff", &format!("pending-dial-{pending_dial}"));
    assert!(ip15.snapshot().active_call.is_none());

    // Node sends `ActiveCalls` (`claimed_by_client_id: None`) BEFORE `CmdResult`!
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call_outbound_pre_answer".into(),
        slot_index: 0,
        line_iccid: "894410".into(),
        line_number: "+447700900123".into(),
        line_label: "SIM 1".into(),
        peer_number: "10086".into(),
        direction: CallDirection::Outbound,
        phase: CallPhase::Dialing,
        voice: Some(WIDE),
        started_unix_sec: 1_796_800_000,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while mini.snapshot().live_calls.len() != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mini_snap_before_ack = mini.snapshot();
    let early_call = mini_snap_before_ack.devices.iter()
        .flat_map(|device| &device.active_calls)
        .find(|call| call.call_id == "call_outbound_pre_answer")
        .unwrap();
    assert_eq!(early_call.claimed_by_client_id, None);
    assert!(
        mini_snap_before_ack.active_call.is_none()
            && !mini_snap_before_ack.has_visible_calls()
            && !mini_snap_before_ack
                .live_calls
                .iter()
                .any(|c| c.is_local_audio_owner()),
        "Mac mini saw transient unclaimed outbound call before CmdResult: {:?}",
        mini_snap_before_ack.live_calls
    );

    // Now finish the dial reply and clear the call
    let _ = dial_reply.send(Ok("call_outbound_pre_answer".into()));
    let (hangup, reply) = tokio::time::timeout(Duration::from_secs(2), harness.next_request())
        .await.expect("the cancelled dial must be hung up once its id is known").unwrap();
    assert!(matches!(hangup, EngineRequest::Hangup { call_id } if call_id == "call_outbound_pre_answer"));
    harness.set_calls(vec![]);
    reply.send(Ok("hung_up".into())).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !ip15.drain_events().iter().any(|event| matches!(event,
            ClientEvent::CommandFeedback { req_id, ok: true, .. } if *req_id == cancel
        )) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !(ip15.snapshot().live_calls.is_empty() && mini.snapshot().live_calls.is_empty()) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // 5. Inbound call rings on `iPhone 15` & `Mac mini` -> `iPhone 15` answers -> `Mac mini` clicks
    //    `takeover_call` ("转接到本机") -> `Mac mini` clicks `disconnect()` -> `iPhone 15` takes it back!
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call_handoff_1".into(),
        slot_index: 0,
        line_iccid: "894410".into(),
        line_number: "+447700900123".into(),
        line_label: "SIM 1".into(),
        peer_number: "+447700900999".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: 1_796_800_000,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while !(ip15.snapshot().active_call.is_some() && mini.snapshot().active_call.is_some()) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // `iPhone 15` answers
    let ans_req = ip15.answer_call("node-handoff", "call_handoff_1");
    let (ans_cmd, ans_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request())
        .await
        .unwrap()
        .unwrap();
    match ans_cmd {
        EngineRequest::Answer { call_id } => assert_eq!(call_id, "call_handoff_1"),
        _ => panic!("expected Answer"),
    }
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call_handoff_1".into(),
        slot_index: 0,
        line_iccid: "894410".into(),
        line_number: "+447700900123".into(),
        line_label: "SIM 1".into(),
        peer_number: "+447700900999".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Active,
        voice: Some(WIDE),
        started_unix_sec: 1_796_800_002,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    let _ = ans_reply.send(Ok("answered".into()));
    let _ = ans_req;

    tokio::time::timeout(Duration::from_secs(3), async {
        while !(ip15
            .snapshot()
            .active_call
            .as_ref()
            .is_some_and(|c| c.is_local_audio_owner())
            && mini
                .snapshot()
                .active_call
                .as_ref()
                .and_then(|c| c.claimed_by_other.as_deref())
                == Some("iPhone 15"))
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("call ownership did not settle on iPhone 15");

    // `Mac mini` seamlessly takes over the active call ("转接到本机") WITHOUT issuing any SIP Answer!
    let _take_req = mini.takeover_call("node-handoff", "call_handoff_1");
    tokio::time::timeout(Duration::from_secs(3), async {
        while !(mini
            .snapshot()
            .active_call
            .as_ref()
            .is_some_and(|c| c.is_local_audio_owner())
            && ip15
                .snapshot()
                .active_call
                .as_ref()
                .is_some_and(|c| {
                    !c.is_local_audio_owner() && c.claimed_by_other.as_deref() == Some("Mac mini")
                }))
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("TakeoverCall did not transfer active audio ownership to Mac mini");

    // `Mac mini` explicitly clicks Disconnect (`disconnect()`) -> transitions to `Disconnected`,
    // persists `auto_connect == false` across restart, while carrier call stays alive & unheld on Hub!
    mini.disconnect();
    assert_eq!(mini.snapshot().connection, ConnectionState::Disconnected);
    assert!(mini.snapshot().live_calls.is_empty());
    assert!(mini.snapshot().devices.iter().all(|d| !d.online));

    tokio::time::timeout(Duration::from_secs(3), async {
        while !ip15
            .snapshot()
            .active_call
            .as_ref()
            .is_some_and(|c| c.unclaimed_active && !c.is_local_audio_owner())
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("iPhone 15 did not see call transition to unclaimed_active when Mac mini disconnected");

    // Restarting `Mac mini` from disk must remain `Disconnected` (never secretly auto-connect)!
    mini.shutdown();
    let mini_restarted = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(mini_dir.clone()),
        ClientPlatform::Macos,
    );
    assert_eq!(mini_restarted.snapshot().connection, ConnectionState::Disconnected);
    assert!(!mini_restarted.snapshot().prefs.auto_connect);
    mini_restarted.shutdown();

    // `iPhone 15` takes over the held call and finishes cleanly!
    ip15.takeover_call("node-handoff", "call_handoff_1");
    tokio::time::timeout(Duration::from_secs(3), async {
        while !ip15
            .snapshot()
            .active_call
            .as_ref()
            .is_some_and(|c| c.is_local_audio_owner() && !c.unclaimed_active)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("iPhone 15 failed to reclaim held call");

    ip15.shutdown();
    let _ = node_stop_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
}

/// Controllable TCP forwarder that can transiently drop active connections (`drop_gen`),
/// permanently refuse (`dead`), or freeze into a half-open silent blackhole (`blackhole`).
struct FaultProxy {
    addr: SocketAddr,
    drop_gen: tokio::sync::watch::Sender<u64>,
    blackhole: Arc<std::sync::atomic::AtomicBool>,
    dead: Arc<std::sync::atomic::AtomicBool>,
}

impl FaultProxy {
    async fn spawn(upstream_addr: SocketAddr) -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (drop_tx, drop_rx) = tokio::sync::watch::channel(0u64);
        let blackhole = Arc::new(AtomicBool::new(false));
        let dead = Arc::new(AtomicBool::new(false));
        let bh_loop = Arc::clone(&blackhole);
        let dead_loop = Arc::clone(&dead);

        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if dead_loop.load(Ordering::Acquire) {
                    drop(client);
                    continue;
                }
                let Ok(upstream) = TcpStream::connect(upstream_addr).await else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = upstream.set_nodelay(true);
                let mut rx_drop = drop_rx.clone();
                let _ = rx_drop.borrow_and_update();
                let bh = Arc::clone(&bh_loop);
                tokio::spawn(async move {
                    let (mut cr, mut cw) = client.into_split();
                    let (mut ur, mut uw) = upstream.into_split();
                    let bh_up = Arc::clone(&bh);
                    let c2u = async move {
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = cr.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if bh_up.load(Ordering::Acquire) {
                                // Drain into blackhole without forwarding (simulates dead NAT path).
                                continue;
                            }
                            if uw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let bh_down = Arc::clone(&bh);
                    let u2c = async move {
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = ur.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if bh_down.load(Ordering::Acquire) {
                                continue;
                            }
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        _ = c2u => {}
                        _ = u2c => {}
                        _ = rx_drop.changed() => {}
                    }
                });
            }
        });

        Self {
            addr,
            drop_gen: drop_tx,
            blackhole,
            dead,
        }
    }

    fn bounce_active(&self) {
        self.drop_gen.send_modify(|g| *g += 1);
    }

    fn set_blackhole(&self, on: bool) {
        self.blackhole
            .store(on, std::sync::atomic::Ordering::Release);
    }

    fn kill_permanently(&self) {
        self.set_dead(true);
    }

    fn set_dead(&self, on: bool) {
        self.dead.store(on, std::sync::atomic::Ordering::Release);
        if on {
            self.bounce_active();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_node_and_client_blips_preserve_live_p2p_call_and_expire_cleanly_after_lease() {
    use telrio_hub::hub::HubTimingConfig;
    use telrio_hub::store::HubStoreConfig;
    use telrio_proto::LinkTiming;

    let dir = PathBuf::from(format!("/tmp/tr_lease_p2p_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let fast_link = LinkTiming {
        ping_every: Duration::from_secs(20),
        silence_limit: Duration::from_secs(30),
        probe_fresh_window: Duration::from_millis(60),
        probe_timeout: Duration::from_millis(250),
    };
    let hub_timing = HubTimingConfig {
        link: fast_link,
        node_lease_grace: Duration::from_millis(1_400),
        client_call_lease_grace: Duration::from_millis(1_400),
        ..HubTimingConfig::default()
    };

    let bound_hub = HubRuntime::bind_and_spawn_with_configs(
        HubServerConfig {
            data_dir: dir.join("hub"),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: "lease-secret".into(),
            client_token: "lease-token".into(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        },
        HubStoreConfig::default(),
        hub_timing,
    )
    .await
    .unwrap();

    let node_proxy = FaultProxy::spawn(bound_hub.addr).await;
    let iphone_proxy = FaultProxy::spawn(bound_hub.addr).await;

    let node_cfg = NodeConfig {
        node_id: "node-lease-01".into(),
        hub: local_hub(node_proxy.addr.port()),
        secret: "lease-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node_state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, mut harness) = spawn_harness_node(node_cfg, fast_link);

    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "898603".into(),
        imsi: String::new(),
        number: "+8613800138001".into(),
        label: "中国电信".into(),
        carrier: "China Telecom".into(),
        registered: true,
        mode: LineAccess::Volte,
        access: LineAccess::Volte,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    let iphone = TelrioClient::start_with_timing(
        &tokio::runtime::Handle::current(),
        Some(dir.join("iphone")),
        ClientPlatform::Ios,
        fast_link,
    );
    let mac = TelrioClient::start_with_timing(
        &tokio::runtime::Handle::current(),
        Some(dir.join("mac")),
        ClientPlatform::Macos,
        fast_link,
    );
    iphone
        .connect(local_hub(iphone_proxy.addr.port()), "lease-token", Some("iPhone"));
    mac.connect(
        local_hub(bound_hub.addr.port()),
        "lease-token",
        Some("Mac"),
    );

    tokio::time::timeout(Duration::from_secs(4), async {
        while !(iphone.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty())
            && mac.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty()))
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Start an active call owned by `iPhone` and wait for direct ICE+SRTP P2P path to come up!
    iphone.dial("node-lease-01", "0", "10000");
    let (dial_cmd, dial_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(dial_cmd, EngineRequest::Dial { .. }));

    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call_lease_live".into(),
        slot_index: 0,
        line_iccid: "898603".into(),
        line_number: "+8613800138001".into(),
        line_label: "中国电信".into(),
        peer_number: "10000".into(),
        direction: CallDirection::Outbound,
        phase: CallPhase::Active,
        voice: Some(WIDE),
        started_unix_sec: 1_796_800_000,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    let _ = dial_reply.send(Ok("call_lease_live".into()));
    harness.open_media("call_lease_live", WIDE);
    let mut network = Network::default();

    tokio::time::timeout(Duration::from_secs(4), async {
        while direct_ms(&iphone).is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("direct P2P ICE+SRTP path did not come up");
    let _ = iphone.drain_events();
    let _ = mac.drain_events();

    // 1. Abruptly drop Node <-> Hub TCP connection during the live P2P call!
    //    `node` reconnects in ~500ms (< 1400ms lease). Neither client may see `CallEnded`, and
    //    direct UDP P2P audio MUST continue flowing even while Node <-> Hub TCP is down!
    node_proxy.bounce_active();

    let mut p2p_pcm_during_blip = Vec::with_capacity(6400);
    for f in 0..18usize {
        let dl_16k: Vec<i16> = (0..320usize)
            .map(|i| {
                let t = ((f * 320 + i) as f64) / 16000.0;
                (14000.0 * (std::f64::consts::TAU * 440.0 * t).sin()).round() as i16
            })
            .collect();
        network.say(&harness, "call_lease_live", &dl_16k);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut spk = [0i16; 320];
        iphone.pull_speaker_pcm(&mut spk, 16_000);
        p2p_pcm_during_blip.extend_from_slice(&spk);
    }
    let snr_during_hub_drop = tone_snr_db(&p2p_pcm_during_blip, 440.0, 16000.0);
    assert!(
        snr_during_hub_drop > 25.0,
        "direct P2P audio broke during Node<->Hub TCP reconnect blip: SNR={snr_during_hub_drop:.2} dB"
    );

    // Wait past the initial 1.4s lease duration to prove the node reconnected and cancelled lease expiry!
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert!(
        !iphone
            .drain_events()
            .iter()
            .any(|e| matches!(e, ClientEvent::CallEnded { .. })),
        "iPhone must never receive spurious CallEnded across transient Node TCP blip"
    );
    assert!(
        !mac.drain_events()
            .iter()
            .any(|e| matches!(e, ClientEvent::CallEnded { .. })),
        "Mac must never receive spurious CallEnded across transient Node TCP blip"
    );
    assert!(
        iphone
            .snapshot()
            .active_call
            .as_ref()
            .is_some_and(|c| c.is_local_audio_owner()),
        "iPhone must retain active call ownership across Node TCP blip"
    );

    // 2. Abruptly drop `iPhone` <-> Hub WebSocket (simulated Wi-Fi -> 5G switch, no WS OP_CLOSE)!
    //    `iPhone` reconnects in ~400ms (< 1400ms client lease) and seamlessly resumes call ownership!
    iphone_proxy.bounce_active();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(iphone.snapshot().connection, ConnectionState::Connected { .. })
                && iphone
                    .snapshot()
                    .active_call
                    .as_ref()
                    .is_some_and(|c| c.is_local_audio_owner())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("iPhone did not seamlessly reclaim its leased call after Wi-Fi->5G reconnect");

    // Hold past `client_call_lease_grace` (1.4s) to prove the old lease timer was disarmed on reconnect!
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        iphone
            .snapshot()
            .active_call
            .as_ref()
            .is_some_and(|c| c.is_local_audio_owner() && !c.unclaimed_active),
        "expired old lease timer stripped ownership from already-reconnected iPhone!"
    );

    // 3. Permanently kill Node <-> Hub link -> once `node_lease_grace` (1.4s) expires, Hub cleans up!
    node_proxy.kill_permanently();
    tokio::time::timeout(Duration::from_secs(4), async {
        while !(iphone.snapshot().active_call.is_none()
            && mac.snapshot().active_call.is_none()
            && mac.snapshot().devices.iter().all(|d| !d.online))
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("permanent Node outage did not clean up active call after node_lease_grace expired");

    let _ = node_stop_tx.send(true);
    iphone.shutdown();
    mac.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/// A phone in a call leaves the network its link stood on (Wi-Fi is switched off, cellular
/// takes over). The link's socket stays open and says nothing; here the voice goes through
/// the hub, so the link is all the call has. The call is to stay on the phone's stage until
/// a new link says what became of it, to go on from there, and to be asked back from a hub
/// that has let it go meanwhile; a call hung up into a dead link is to be hung up; and a call
/// whose client never comes back is not to be kept for nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_outlives_the_network_its_client_was_on_and_what_was_asked_of_it_is_done_on_the_next_link() {
    use telrio_core::state::CallPath;
    use telrio_core::AudioMode;
    use telrio_hub::hub::HubTimingConfig;
    use telrio_hub::store::HubStoreConfig;

    let dir = PathBuf::from(format!("/tmp/tr_roam_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let fast_link = LinkTiming {
        ping_every: Duration::from_secs(20),
        silence_limit: Duration::from_secs(30),
        probe_fresh_window: Duration::from_millis(60),
        probe_timeout: Duration::from_millis(250),
    };
    let lease = Duration::from_millis(1_400);
    let bound_hub = HubRuntime::bind_and_spawn_with_configs(
        HubServerConfig {
            data_dir: dir.join("hub"),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: "roam-secret".into(),
            client_token: "roam-token".into(),
            demo_mode: false,
            apns: None,
            upgrades: None,
        },
        HubStoreConfig::default(),
        HubTimingConfig {
            link: fast_link,
            client_call_lease_grace: lease,
            orphan_call_hold: Duration::from_secs(2),
            ..HubTimingConfig::default()
        },
    )
    .await
    .unwrap();
    let phone_proxy = FaultProxy::spawn(bound_hub.addr).await;
    let node_cfg = NodeConfig {
        node_id: "node-roam".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "roam-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node_state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, mut harness) = spawn_harness_node(node_cfg, fast_link);
    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "898603".into(),
        imsi: String::new(),
        number: "+8613800138001".into(),
        label: "SIM 1".into(),
        carrier: "Carrier".into(),
        registered: true,
        mode: LineAccess::Vowifi,
        access: LineAccess::Vowifi,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    let runtime = tokio::runtime::Handle::current();
    let phone = TelrioClient::start_with_timing(&runtime, Some(dir.join("phone")), ClientPlatform::Ios, fast_link);
    let mac = TelrioClient::start_with_timing(&runtime, Some(dir.join("mac")), ClientPlatform::Macos, fast_link);
    phone.set_preferences(|prefs| prefs.enable_p2p_media = false);
    phone.connect(local_hub(phone_proxy.addr.port()), "roam-token", Some("Phone"));
    mac.connect(local_hub(bound_hub.addr.port()), "roam-token", Some("Mac"));
    let online = |client: &TelrioClient| client.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty());
    tokio::time::timeout(Duration::from_secs(4), async {
        while !(online(&phone) && online(&mac)) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    const CALL: &str = "call_roam";
    phone.dial("node-roam", "0", "10000");
    let (dial, dial_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request()).await.unwrap().unwrap();
    assert!(matches!(dial, EngineRequest::Dial { .. }));
    let on_the_line = ActiveCallInfo {
        call_id: CALL.into(),
        slot_index: 0,
        line_iccid: "898603".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "10000".into(),
        direction: CallDirection::Outbound,
        phase: CallPhase::Active,
        voice: Some(WIDE),
        started_unix_sec: 1_796_800_000,
        claimed_by_client_id: None,
        claimed_by_name: None,
    };
    harness.set_calls(vec![on_the_line]);
    let _ = dial_reply.send(Ok(CALL.into()));
    harness.open_media(CALL, WIDE);
    let mut network = Network::default();

    // What the phone has on its stage: the call it carries the voice of, and by which way.
    let staged = |phone: &TelrioClient| phone.snapshot().active_call.filter(|call| call.call_id == CALL && call.is_local_audio_owner());
    let path = |phone: &TelrioClient| staged(phone).and_then(|call| call.path);
    let link_up = |phone: &TelrioClient| matches!(phone.snapshot().connection, ConnectionState::Connected { .. });
    // 20 ms of a call in which both ends talk: the far end a tone of 440 Hz, the phone one of
    // 660 Hz. What the phone's loudspeaker gets and what the far end hears are kept.
    let mut frame = 0usize;
    let mut tick = async |network: &mut Network, harness: &EngineHarness, speaker: &mut Vec<i16>, far_end: &mut Vec<i16>| {
        let tone = |hz: f64, level: f64| -> Vec<i16> {
            (0..320usize)
                .map(|i| (level * (std::f64::consts::TAU * hz * (frame * 320 + i) as f64 / 16_000.0).sin()).round() as i16)
                .collect()
        };
        network.say(harness, CALL, &tone(440.0, 14_000.0));
        phone.push_mic_pcm(&tone(660.0, 13_000.0), 16_000);
        frame += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut out = [0i16; 320];
        phone.pull_speaker_pcm(&mut out, 16_000);
        speaker.extend_from_slice(&out);
        far_end.extend(network.heard(harness, CALL));
    };
    // The call carries voice both ways, by the way it says it goes.
    macro_rules! talks {
        ($why:literal) => {{
            let (mut speaker, mut far_end) = (Vec::new(), Vec::new());
            for _ in 0..12 {
                tick(&mut network, &harness, &mut Vec::new(), &mut Vec::new()).await;
            }
            for _ in 0..30 {
                tick(&mut network, &harness, &mut speaker, &mut far_end).await;
            }
            let (down, up) = (tone_snr_db(&speaker, 440.0, 16_000.0), tone_snr_db(&far_end, 660.0, 16_000.0));
            assert!(down > 20.0 && up > 20.0, "{}: the phone hears {down:.1} dB, the far end {up:.1} dB", $why);
        }};
    }
    // Talk on until `$until` holds, and all the while the call is on the phone's stage with
    // the microphone open.
    macro_rules! holds_until {
        ($until:expr, $why:literal) => {{
            let started = std::time::Instant::now();
            while !$until {
                assert!(started.elapsed() < Duration::from_secs(6), "{}: {:?}", $why, phone.snapshot().connection);
                tick(&mut network, &harness, &mut Vec::new(), &mut Vec::new()).await;
                assert!(staged(&phone).is_some(), "{}: the call left the phone's stage", $why);
                assert_eq!(phone.audio_mode(), AudioMode::VoiceCall, "{}", $why);
            }
        }};
    }
    let ended = |events: Vec<ClientEvent>| events.iter().any(|event| matches!(event, ClientEvent::CallEnded { .. }));

    tokio::time::timeout(Duration::from_secs(4), async {
        while path(&phone) != Some(CallPath::Hub) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the call is the phone's, through the hub");
    talks!("before anything happens");
    let (_, _) = (phone.drain_events(), mac.drain_events());

    // 1. The network under the link goes away without a word. What the phone says into the
    //    link finds that out within the probe's time; the call stays, with no way for its
    //    voice, and goes on when a link is up again, which the hub takes for the same client.
    phone_proxy.set_blackhole(true);
    holds_until!(!link_up(&phone), "the phone never found its link dead");
    assert_eq!(path(&phone), Some(CallPath::Down));
    phone_proxy.set_blackhole(false);
    holds_until!(path(&phone) == Some(CallPath::Hub), "the phone did not come back to its call");
    talks!("after the link came back");
    assert!(!ended(phone.drain_events()) && !ended(mac.drain_events()));

    // 2. This time no link is to be had for longer than the hub keeps a call in its client's
    //    name: the hub lets the call go, and the other client sees a call nobody has. The
    //    phone has it on its stage all the while, and asks it back as soon as it is there.
    let held_by = |mac: &TelrioClient, id: &str| {
        let call = mac.snapshot().live_calls.iter().find(|call| call.call_id == id).cloned();
        call.map(|call| (call.claimed_by_other, call.unclaimed_active))
    };
    assert_eq!(held_by(&mac, CALL), Some((Some("Phone".into()), false)));
    phone_proxy.set_dead(true);
    holds_until!(held_by(&mac, CALL) == Some((None, true)), "the hub never let the call go");
    assert_eq!(path(&phone), Some(CallPath::Down));
    phone_proxy.set_dead(false);
    phone.notify_resumed();
    holds_until!(
        path(&phone) == Some(CallPath::Hub) && held_by(&mac, CALL) == Some((Some("Phone".into()), false)),
        "the phone did not take its call back"
    );
    talks!("after the call was taken back");
    assert!(!ended(phone.drain_events()) && !ended(mac.drain_events()));

    // 3. The user hangs up, and the link is dead without anyone knowing: the call is off
    //    the phone's stage at once, the next link carries the hangup, and nobody is told
    //    that it failed.
    phone_proxy.set_blackhole(true);
    let hangup = phone.hangup_call("node-roam", CALL);
    assert!(phone.snapshot().live_calls.is_empty());
    tokio::time::timeout(Duration::from_secs(3), async {
        while link_up(&phone) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the hangup found the link dead");
    phone_proxy.set_blackhole(false);
    let (request, reply) = tokio::time::timeout(Duration::from_secs(4), harness.next_request())
        .await
        .expect("the call hung up into a dead link is hung up on the next one")
        .unwrap();
    assert!(matches!(request, EngineRequest::Hangup { call_id } if call_id == CALL));
    harness.set_calls(Vec::new());
    reply.send(Ok("hung_up".into())).unwrap();
    let mut answers = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            answers.extend(phone.drain_events().into_iter().filter_map(|event| match event {
                ClientEvent::CommandFeedback { req_id, ok, message, .. } if req_id == hangup => Some((ok, message)),
                _ => None,
            }));
            if !answers.is_empty() && mac.snapshot().live_calls.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("the hangup is answered, and the call is gone everywhere");
    assert_eq!(answers, [(true, "hung_up".to_string())]);
    assert!(phone.snapshot().live_calls.is_empty());

    // 4. A call whose client is gone for good is nobody's. The other client sees it so, to
    //    take it or hang it up; when it does neither, the hub has the call hung up: no line
    //    is held for nobody.
    const LEFT: &str = "call_left";
    phone.dial("node-roam", "0", "10000");
    let (dial, dial_reply) = tokio::time::timeout(Duration::from_secs(3), harness.next_request()).await.unwrap().unwrap();
    assert!(matches!(dial, EngineRequest::Dial { .. }));
    harness.set_calls(vec![ActiveCallInfo {
        call_id: LEFT.into(),
        slot_index: 0,
        line_iccid: "898603".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "10000".into(),
        direction: CallDirection::Outbound,
        phase: CallPhase::Active,
        voice: Some(WIDE),
        started_unix_sec: 1_796_800_100,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    let _ = dial_reply.send(Ok(LEFT.into()));
    let left_alone = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(3), async {
        while held_by(&mac, LEFT) != Some((Some("Phone".into()), false)) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        phone.disconnect();
        while held_by(&mac, LEFT) != Some((None, true)) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("the call the phone left is nobody's");
    let (request, reply) = tokio::time::timeout(Duration::from_secs(5), harness.next_request())
        .await
        .expect("a call nobody has is hung up")
        .unwrap();
    assert!(matches!(request, EngineRequest::Hangup { call_id } if call_id == LEFT));
    assert!(left_alone.elapsed() >= Duration::from_secs(2), "it is kept for a client to take it first");
    harness.set_calls(Vec::new());
    reply.send(Ok("hung_up".into())).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !mac.snapshot().live_calls.is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("the call is gone");

    let _ = node_stop_tx.send(true);
    phone.shutdown();
    mac.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demand_driven_liveness_detects_half_open_blackhole_in_subsecond_probe_window() {
    use telrio_proto::LinkTiming;

    let dir = PathBuf::from(format!("/tmp/tr_fast_probe_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "probe-s".into(),
        client_token: "probe-t".into(),
        demo_mode: true,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();

    let proxy = FaultProxy::spawn(bound_hub.addr).await;

    // Idle silence limit is 30s, so passive timers could NEVER fire within 1 second;
    // demand-driven probe timeout is 180ms after 40ms quiet window!
    let client = TelrioClient::start_with_timing(
        &tokio::runtime::Handle::current(),
        None,
        ClientPlatform::Macos,
        LinkTiming {
            ping_every: Duration::from_secs(30),
            silence_limit: Duration::from_secs(30),
            probe_fresh_window: Duration::from_millis(40),
            probe_timeout: Duration::from_millis(180),
        },
    );
    client
        .connect(local_hub(proxy.addr.port()), "probe-t", Some("ProbeMac"));

    tokio::time::timeout(Duration::from_secs(3), async {
        while !matches!(client.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Wait past `probe_fresh_window` (40ms), then silently blackhole the TCP stream (no FIN/RST).
    tokio::time::sleep(Duration::from_millis(80)).await;
    proxy.set_blackhole(true);

    // Trigger user demand command -> must detect half-open blackhole in ~180ms (<< 30s silence limit)!
    let t0 = std::time::Instant::now();
    let _ = client.set_flight_mode("telrio-demo", true);

    let err_reason = tokio::time::timeout(Duration::from_millis(1_200), async {
        loop {
            if let ConnectionState::Reconnecting { last_error, .. } = client.snapshot().connection {
                break last_error;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("demand-driven liveness probe failed to detect half-open blackhole within 1.2s");

    assert_eq!(err_reason, "hub_silent");
    assert!(
        t0.elapsed() < Duration::from_millis(900),
        "half-open detection took too long: {:?}",
        t0.elapsed()
    );

    // Clear blackhole -> client reconnects automatically!
    proxy.set_blackhole(false);
    proxy.bounce_active();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !matches!(client.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("client did not recover after blackhole cleared");

    client.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idempotent_op_id_deduplicates_retried_sms_across_drop_and_hub_recreate_resets_epoch_cache() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use telrio_hub::store::{HubStore, HubStoreConfig};

    let dir = PathBuf::from(format!("/tmp/tr_idemp_epoch_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "idemp-secret".into(),
        client_token: "idemp-token".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let client_proxy = FaultProxy::spawn(bound_hub.addr).await;

    let node_cfg = NodeConfig {
        node_id: "ufi001c".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "idemp-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node_state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, mut harness) = spawn_harness_node(node_cfg, LinkTiming::default());
    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "89860300000000000101".into(),
        imsi: "460110000000001".into(),
        number: "+8613800138001".into(),
        label: "中国电信".into(),
        carrier: "China Telecom".into(),
        registered: true,
        mode: LineAccess::Volte,
        access: LineAccess::Volte,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    // Engine harness counts how many carrier `SendSms` commands arrive, delaying 250ms before replying.
    let carrier_sms_sends = Arc::new(AtomicUsize::new(0));
    let sends_counter = Arc::clone(&carrier_sms_sends);
    tokio::spawn(async move {
        let mut seq = 0u64;
        while let Some((req, reply)) = harness.next_request().await {
            if let EngineRequest::SendSms { to, text, .. } = req {
                sends_counter.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(250)).await;
                seq += 1;
                harness.push_sms([DeviceSmsRecord {
                    remote_id: format!("1798000000_{seq}"),
                    line_iccid: "89860300000000000101".into(),
                    line_number: "+8613800138001".into(),
                    line_label: "中国电信".into(),
                    direction: SmsDirection::Out,
                    peer_number: to,
                    text,
                    timestamp_sec: 1_798_000_000 + seq,
                }]);
                let _ = reply.send(Ok("sent".into()));
            }
        }
    });

    let client_dir = dir.join("client_cache");
    let client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(client_dir.clone()),
        ClientPlatform::Ios,
    );
    client
        .connect(
            local_hub(client_proxy.addr.port()),
            "idemp-token",
            Some("iPhone"),
        );

    tokio::time::timeout(Duration::from_secs(3), async {
        while !client.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty()) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let _ = client.drain_events();

    // 1. Send SMS #1, then drop the client's WebSocket 60ms later (WHILE Node is still executing the 250ms carrier send)!
    //    Client must NOT emit a false `"disconnected"` error; upon reconnecting ~400ms later, it replays
    //    the exact `op_id`, Hub returns the cached `"sent"` receipt, and carrier executes ONLY ONCE!
    let sms_req_1 = client.send_sms_with_op_id("ufi001c", "0", "10000", "查话费", "op-sms-1");
    tokio::time::sleep(Duration::from_millis(60)).await;
    client_proxy.bounce_active();

    let mut all_evs = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            all_evs.extend(client.drain_events());
            let got_ok = all_evs.iter().any(|e| {
                matches!(
                    e,
                    ClientEvent::CommandFeedback {
                        req_id,
                        kind: telrio_core::CommandKind::SendSms,
                        ok: true,
                        message,
                    } if *req_id == sms_req_1 && message == "sent"
                )
            });
            if got_ok && client.snapshot().sms_records.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("in-flight SendSms failed to recover its idempotent CmdAck across WebSocket drop");

    assert!(
        !all_evs.iter().any(|e| matches!(
            e,
            ClientEvent::CommandFeedback {
                req_id,
                ok: false,
                ..
            } if *req_id == sms_req_1
        )),
        "client emitted false failure feedback for an SMS that succeeded: {all_evs:?}"
    );
    assert_eq!(
        carrier_sms_sends.load(Ordering::SeqCst),
        1,
        "carrier adapter must execute SendSms at-most-once across reconnect replay"
    );

    // 2. Explicit duplicate submission with the same `op_id` ("op-sms-1") also deduplicates on Hub!
    let dup_req = client.send_sms_with_op_id("ufi001c", "0", "10000", "查话费", "op-sms-1");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            all_evs.extend(client.drain_events());
            if all_evs.iter().any(|e| {
                matches!(
                    e,
                    ClientEvent::CommandFeedback {
                        req_id,
                        kind: telrio_core::CommandKind::SendSms,
                        ok: true,
                        message,
                    } if *req_id == dup_req && message == "sent"
                )
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        carrier_sms_sends.load(Ordering::SeqCst),
        1,
        "duplicate op_id must not re-invoke carrier SendSms"
    );
    assert!(client.snapshot().pending_sms.is_empty());

    // 3. Verify unified `CmdAck` feedback on `delete_sms`!
    let seq_to_del = client.snapshot().sms_records[0].seq;
    let del_req = client.delete_sms(&[seq_to_del]);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            all_evs.extend(client.drain_events());
            if all_evs.iter().any(|e| {
                matches!(
                    e,
                    ClientEvent::CommandFeedback {
                        req_id,
                        kind: telrio_core::CommandKind::DeleteSms,
                        ok: true,
                        message,
                    } if *req_id == del_req && message == "deleted"
                )
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("delete_sms must emit unified positive CommandFeedback on commit");

    // Seed 3 more SMS so client_cache.json holds seqs up to 4 on `hub` #1, then shut down node & client
    let repeated = [(); 2].map(|_| client.send_sms_with_op_id("ufi001c", "0", "10000", "Msg 2", "op-sms-2"));
    for index in 3..=4 {
        client.send_sms("ufi001c", "0", "10000", &format!("Msg {index}"));
    }
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            all_evs.extend(client.drain_events());
            if client.snapshot().sms_records.len() == 3 && repeated.iter().all(|id| {
                all_evs.iter().any(|event| matches!(event,
                    ClientEvent::CommandFeedback { req_id, ok: true, message, .. }
                    if req_id == id && message == "sent"
                ))
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("each in-flight retry must receive a receipt");
    assert_eq!(carrier_sms_sends.load(Ordering::SeqCst), 4);
    assert!(client.snapshot().pending_sms.is_empty());
    client.set_foreground(true);
    client.set_viewed_thread(Some(telrio_proto::SmsThreadKey {
        line_iccid: String::new(),
        peer_number: "10000".into(),
    }));
    assert_eq!(client.snapshot().unread_total, 0);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let _ = node_stop_tx.send(true);
    client.shutdown();
    drop(bound_hub);

    // 4. Wipe `hub` directory completely and create a BRAND-NEW Hub DB on a new port with 8 completely
    //    different messages (`seq 1..=8`, higher than client's cached `seq=4`!).
    //    Reconnecting client MUST detect `store_epoch` mismatch, discard old cached messages, and load `1..=8`!
    let new_hub_dir = dir.join("hub_recreated");
    {
        let mut fresh_store = HubStore::open(&new_hub_dir, HubStoreConfig::default()).unwrap();
        let fresh_sms: Vec<DeviceSmsRecord> = (1..=8u64)
            .map(|i| DeviceSmsRecord {
                remote_id: format!("1799000000_{i}"),
                line_iccid: "89860300000000000101".into(),
                line_number: "+8613800138001".into(),
                line_label: "中国电信".into(),
                direction: SmsDirection::In,
                peer_number: "10001".into(),
                text: format!("Recreated Hub SMS #{i}"),
                timestamp_sec: 1_799_000_000 + i,
            })
            .collect();
        fresh_store.ingest_device_sms("ufi001c", fresh_sms).unwrap();
        fresh_store
            .advance_reads(&[telrio_proto::ThreadRead {
                thread: telrio_proto::SmsThreadKey {
                    line_iccid: "89860300000000000101".into(),
                    peer_number: "10001".into(),
                },
                seq: 1,
            }])
            .unwrap();
    }

    let bound_new_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: new_hub_dir,
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "idemp-secret".into(),
        client_token: "idemp-token".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();

    let client_reconnected = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(client_dir),
        ClientPlatform::Ios,
    );
    client_reconnected
        .connect(
            local_hub(bound_new_hub.addr.port()),
            "idemp-token",
            Some("iPhone"),
        );

    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let recs = client_reconnected.snapshot().sms_records;
            if recs.len() == 8 && recs.iter().all(|r| r.text.starts_with("Recreated Hub SMS #")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("client failed to reset stale local cache when connecting to a recreated Hub database");
    let snapshot = client_reconnected.snapshot();
    assert_eq!(snapshot.unread_total, 7);

    client_reconnected.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rename_device_persists_across_clients_offline_reset_and_hub_restart() {
    use telrio_core::CommandKind;

    let dir = PathBuf::from(format!("/tmp/tr_rename_dev_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let hub_data = dir.join("hub");

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: hub_data.clone(),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "ren-secret".into(),
        client_token: "ren-token".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let hub_port = bound_hub.addr.port();

    let spawn_gateway = |_idx: u32, dir: PathBuf| {
        let cfg = NodeConfig {
            node_id: "ufi001c".into(),
            hub: local_hub(hub_port),
            secret: "ren-secret".into(),
            socks5_addr: None,
            ims: telrio_node::EngineConfig {
                modem_spec: "none".into(),
                state_dir: dir.join("node_state"),
                ..Default::default()
            },
            upgrades: None,
        };
        spawn_harness_node(cfg, LinkTiming::default())
    };

    let (stop_tx1, harness1) = spawn_gateway(1, dir.clone());

    let mac = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("mac")),
        ClientPlatform::Macos,
    );
    let iphone = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("iphone")),
        ClientPlatform::Ios,
    );
    mac.connect(local_hub(hub_port), "ren-token", Some("Mac"));
    iphone
        .connect(local_hub(hub_port), "ren-token", Some("iPhone"));

    let default_hw_model = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let m_dev = mac
                .snapshot()
                .devices
                .iter()
                .find(|d| d.device_id == "ufi001c" && d.online)
                .cloned();
            let i_ok = iphone
                .snapshot()
                .devices
                .iter()
                .any(|d| d.device_id == "ufi001c" && d.online);
            if let (Some(d), true) = (m_dev, i_ok) {
                break if d.device_model.is_empty() {
                    "Gateway".to_string()
                } else {
                    d.device_model
                };
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // 1. Boundary validation: control chars, > 64 chars, and nonexistent device fail fast.
    mac.drain_events();
    let bad_ctrl = mac.rename_device("ufi001c", "Bad\nName");
    let bad_long = mac.rename_device("ufi001c", &"名".repeat(65));
    let bad_missing = mac.rename_device("no-such-node", "Office");

    tokio::time::timeout(Duration::from_secs(2), async {
        let mut evs = Vec::new();
        loop {
            evs.extend(mac.drain_events());
            let has = |req: u64, msg: &str| {
                evs.iter().any(|e| {
                    matches!(
                        e,
                        ClientEvent::CommandFeedback {
                            req_id,
                            kind: CommandKind::DeviceConfig,
                            ok: false,
                            message,
                        } if *req_id == req && message == msg
                    )
                })
            };
            if has(bad_ctrl, "invalid_device_name")
                && has(bad_long, "device_name_too_long")
                && has(bad_missing, "device_not_found")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("boundary validation errors not surfaced cleanly");

    // 2. Rename live gateway on Mac -> syncs to iPhone and survives subsequent Node snapshots.
    let ren_ok = mac.rename_device("ufi001c", "  电信主力卡  ");
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut acked = false;
        loop {
            for ev in mac.drain_events() {
                if matches!(
                    ev,
                    ClientEvent::CommandFeedback {
                        req_id,
                        kind: CommandKind::DeviceConfig,
                        ok: true,
                        ref message,
                    } if req_id == ren_ok && message == "电信主力卡"
                ) {
                    acked = true;
                }
            }
            let mac_ok = mac
                .snapshot()
                .devices
                .iter()
                .any(|d| d.device_id == "ufi001c" && d.device_name == "电信主力卡");
            let ios_ok = iphone
                .snapshot()
                .devices
                .iter()
                .any(|d| d.device_id == "ufi001c" && d.device_name == "电信主力卡");
            if acked && mac_ok && ios_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("live rename did not converge across Mac and iPhone");

    harness1.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "89860300000000000101".into(),
        imsi: "460110000000001".into(),
        number: "+8613800138001".into(),
        label: "SIM 1".into(),
        carrier: "中国电信".into(),
        registered: true,
        mode: LineAccess::Volte,
        access: LineAccess::Volte,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while !iphone
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi001c" && d.lines.len() == 1)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        iphone
            .snapshot()
            .devices
            .iter()
            .find(|d| d.device_id == "ufi001c")
            .unwrap()
            .device_name,
        "电信主力卡",
        "subsequent Node StateSnapshot must never clobber user-assigned gateway name"
    );

    // 3. Stop gateway (offline), rename while offline from iPhone, reconnect -> keeps new name!
    let _ = stop_tx1.send(true);
    drop(harness1);
    tokio::time::timeout(Duration::from_secs(4), async {
        while mac.snapshot().devices.iter().any(|d| d.device_id == "ufi001c" && d.online) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    iphone.rename_device("ufi001c", "随身网关 B");
    tokio::time::timeout(Duration::from_secs(3), async {
        while !mac
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi001c" && !d.online && d.device_name == "随身网关 B")
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("renaming an offline gateway must succeed immediately");

    let (stop_tx2, _harness2) = spawn_gateway(2, dir.clone());
    tokio::time::timeout(Duration::from_secs(3), async {
        while !mac
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi001c" && d.online && d.device_name == "随身网关 B")
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("reconnecting gateway did not preserve offline-assigned custom name");

    // 4. Stop gateway again, reset ("") while offline, reconnect -> hardware default restored!
    let _ = stop_tx2.send(true);
    drop(_harness2);
    tokio::time::timeout(Duration::from_secs(4), async {
        while mac.snapshot().devices.iter().any(|d| d.device_id == "ufi001c" && d.online) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    mac.rename_device("ufi001c", "");
    tokio::time::timeout(Duration::from_secs(3), async {
        while !iphone
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi001c" && d.device_name == default_hw_model)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("resetting gateway name while offline did not restore hardware model");

    let (stop_tx3, _harness3) = spawn_gateway(3, dir.clone());
    tokio::time::timeout(Duration::from_secs(3), async {
        while !iphone
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi001c" && d.online && d.device_name == default_hw_model)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("offline reset did not stay at hardware default across reconnect");

    // 5. Rename to "书房网关", stop gateway & reopen HubRuntime from disk (`hub.redb`) -> persists across Hub cold boot!
    mac.rename_device("ufi001c", "书房网关");
    tokio::time::timeout(Duration::from_secs(3), async {
        while !iphone
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi001c" && d.device_name == "书房网关")
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let _ = stop_tx3.send(true);
    mac.shutdown();
    iphone.shutdown();
    bound_hub.shutdown().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let bound_hub2 = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: hub_data,
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "ren-secret".into(),
        client_token: "ren-token".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let cli = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        None,
        ClientPlatform::Cli,
    );
    cli.connect(
        local_hub(bound_hub2.addr.port()),
        "ren-token",
        Some("ColdBootVerifier"),
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while !cli
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi001c" && !d.online && d.device_name == "书房网关")
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("custom device name did not persist across HubRuntime cold restart");

    cli.shutdown();
    drop(bound_hub2);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_config_nodes_derive_distinct_persistent_hardware_ids_across_restarts() {
    let dir = PathBuf::from(format!("/tmp/tr_zero_cfg_id_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "auto-id-secret".into(),
        client_token: "auto-id-token".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let hub_port = bound_hub.addr.port();

    let spawn_zero_cfg = |slot: &str| {
        let state_dir = dir.join(format!("node_{slot}"));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let cfg = NodeConfig {
            node_id: String::new(),
            hub: local_hub(hub_port),
            secret: "auto-id-secret".into(),
            socks5_addr: None,
            ims: telrio_node::EngineConfig {
                modem_spec: "none".into(),
                state_dir,
                ..Default::default()
            },
            upgrades: None,
        };
        tokio::spawn(async move {
            let _ = run_node(cfg, stop_rx).await;
        });
        stop_tx
    };

    let stop_a1 = spawn_zero_cfg("a");
    let stop_b1 = spawn_zero_cfg("b");

    let cli = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        None,
        ClientPlatform::Cli,
    );
    cli.connect(
        local_hub(bound_hub.addr.port()),
        "auto-id-token",
        Some("AutoIdVerifier"),
    );

    let (id_a, id_b) = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let online: Vec<String> = cli
                .snapshot()
                .devices
                .iter()
                .filter(|d| d.online)
                .map(|d| d.device_id.clone())
                .collect();
            if online.len() == 2 {
                let a: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("node_a/history.json")).unwrap())
                        .unwrap();
                let b: serde_json::Value =
                    serde_json::from_slice(&fs::read(dir.join("node_b/history.json")).unwrap())
                        .unwrap();
                break (
                    a["device_id"].as_str().unwrap_or("").to_string(),
                    b["device_id"].as_str().unwrap_or("").to_string(),
                );
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("two zero-config nodes did not register with distinct auto-derived IDs");

    assert_eq!(id_a.len(), 16);
    assert_eq!(id_b.len(), 16);
    assert_ne!(id_a, id_b);
    assert!(!dir.join("node_a/node_id").exists(), "must not create extra sidecar files");

    // Restart node A with empty `node_id` -> must reload exact same persisted `id_a` from `history.json`!
    let _ = stop_a1.send(true);
    tokio::time::timeout(Duration::from_secs(3), async {
        while cli.snapshot().devices.iter().any(|d| d.device_id == id_a && d.online) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let stop_a2 = spawn_zero_cfg("a");
    tokio::time::timeout(Duration::from_secs(3), async {
        while !cli.snapshot().devices.iter().any(|d| d.device_id == id_a && d.online) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("restarted zero-config node did not reuse persisted node_id");
    assert_eq!(cli.snapshot().devices.len(), 2, "must not create a duplicate 3rd device on restart");

    let _ = stop_a2.send(true);
    let _ = stop_b1.send(true);
    cli.shutdown();
    bound_hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_disconnect_purges_apns_pushes_and_ringing_predicate_tracks_call_forking() {
    let dir = PathBuf::from(format!("/tmp/tr_logout_ring_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let apns_sk = SigningKey::from_slice(&[0x77u8; 32]).unwrap();
    let pkcs8 = apns_sk.to_pkcs8_der().unwrap();
    let p8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        Base64::encode_string(pkcs8.as_bytes())
    );
    let pub_key = *apns_sk.verifying_key();
    let (apns_addr, apns_pushes) = spawn_mock_apns_h2(pub_key).await;

    let apns = ApnsPusher::new(ApnsConfig {
        team_id: "TEAM999999".into(),
        key_id: "KEY9988776".into(),
        p8_pem,
        endpoint_override: Some(apns_addr.to_string()),
    })
    .unwrap();

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "logout-secret".into(),
        client_token: "logout-token".into(),
        demo_mode: false,
        apns: Some(apns),
        upgrades: None,
    })
    .await
    .unwrap();

    let node_cfg = NodeConfig {
        node_id: "gw-01".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "logout-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node_state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, mut harness) = spawn_harness_node(node_cfg, LinkTiming::default());

    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "89860300000000000101".into(),
        imsi: "460110000000001".into(),
        number: "+8613800138001".into(),
        label: "SIM 1".into(),
        carrier: "中国电信".into(),
        registered: true,
        mode: LineAccess::Volte,
        access: LineAccess::Volte,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    let mac = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("mac")),
        ClientPlatform::Macos,
    );
    let iphone = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("iphone")),
        ClientPlatform::Ios,
    );
    let cport = bound_hub.addr.port();
    mac.connect(local_hub(cport), "logout-token", Some("Mac"));
    iphone
        .connect(local_hub(cport), "logout-token", Some("iPhone"));
    iphone.register_ios_push(
        "com.xinvexo.telrio",
        Some("aa11bb22cc33dd44".into()),
        Some("ee55ff6677889900".into()),
        true,
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        while !(mac.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty())
            && iphone.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty()))
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    assert!(!mac.snapshot().has_local_ringing_inbound());
    assert!(!iphone.snapshot().has_local_ringing_inbound());

    // 1. Incoming call rings -> BOTH Mac and iPhone enter ringing state AND iPhone receives APNs VoIP push!
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "in-call-1".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "+8613800138000".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_sec,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);

    tokio::time::timeout(Duration::from_secs(3), async {
        while !(mac.audio_mode() == telrio_core::AudioMode::Ringing
            && iphone.audio_mode() == telrio_core::AudioMode::Ringing
            && !apns_pushes.lock().unwrap().is_empty())
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("both Mac and iPhone must enter AudioMode::Ringing and APNs VoIP push must fire");

    // Verify shared `telrio-core` `Downlink` + `RealtimeAudio::render` synthesize real non-zero G5 bell ringtone PCM on BOTH clients!
    let mut mac_ring_pcm = [0i16; 1600];
    let mut ios_ring_pcm = [0i16; 1600];
    mac.pull_speaker_pcm(&mut mac_ring_pcm, 16_000);
    iphone.pull_speaker_pcm(&mut ios_ring_pcm, 16_000);
    let mac_peak = mac_ring_pcm.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
    let ios_peak = ios_ring_pcm.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
    assert!(
        mac_peak > 4_000 && ios_peak > 4_000,
        "expected non-zero synthesized ringtone PCM from shared telrio-core Downlink, got mac_peak={mac_peak}, ios_peak={ios_peak}"
    );
    assert_eq!(
        mac_ring_pcm, ios_ring_pcm,
        "cross-platform telrio-core ringtone synthesis must be deterministic across OS hosts"
    );
    let ios_rt = telrio_core::RealtimeAudio::start(Arc::clone(&iphone));
    let rt_peak = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let mut rt_block = [0i16; 320];
            ios_rt.render(&mut rt_block);
            let p = rt_block.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
            if p > 2_000 {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("RealtimeAudio::render must deliver non-zero ringtone samples while AudioMode::Ringing");
    assert!(rt_peak > 2_000);
    drop(ios_rt);

    // 2. Mac answers `in-call-1` -> Mac enters `AudioMode::VoiceCall`, iPhone immediately returns to `AudioMode::Idle` & silence!
    mac.answer_call("gw-01", "in-call-1");
    if let Ok(Some((EngineRequest::Answer { call_id }, reply))) =
        tokio::time::timeout(Duration::from_secs(2), harness.next_request()).await
    {
        harness.set_calls(vec![ActiveCallInfo {
            call_id,
            slot_index: 0,
            line_iccid: "89860300000000000101".into(),
            line_number: "+8613800138001".into(),
            line_label: "SIM 1".into(),
            peer_number: "+8613800138000".into(),
            direction: CallDirection::Inbound,
            phase: CallPhase::Active,
            voice: Some(WIDE),
            started_unix_sec: now_sec,
            claimed_by_client_id: None,
            claimed_by_name: None,
        }]);
        let _ = reply.send(Ok("answered".into()));
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while !(mac.audio_mode() == telrio_core::AudioMode::VoiceCall
            && iphone.audio_mode() == telrio_core::AudioMode::Idle)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("answering on Mac must switch Mac to AudioMode::VoiceCall and silence iPhone to AudioMode::Idle");

    let mut ios_after_fork = [99i16; 320];
    iphone.pull_speaker_pcm(&mut ios_after_fork, 16_000);
    assert!(
        ios_after_fork.iter().all(|&s| s == 0),
        "fork-claimed call must immediately silence Downlink ringtone on non-answering client"
    );

    harness.set_calls(vec![]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while !mac.snapshot().live_calls.is_empty() || !iphone.snapshot().live_calls.is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // 3. Explicit user disconnect on iPhone (`iphone.disconnect()`) -> sends `ClientToHub::Logout`
    //    and purges APNs VoIP & Alert registrations on Hub!
    iphone.disconnect();
    tokio::time::sleep(Duration::from_millis(120)).await;
    apns_pushes.lock().unwrap().clear();

    // Inject BOTH a brand-new incoming call AND a fresh inbound SMS while iPhone is disconnected!
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "in-call-after-logout".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "+8613900139000".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_sec + 5,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    harness.push_sms([DeviceSmsRecord {
        remote_id: format!("{}_99", now_sec + 5),
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        direction: SmsDirection::In,
        peer_number: "+8613900139000".into(),
        text: "After logout SMS".into(),
        timestamp_sec: now_sec + 5,
    }]);

    // Wait for Mac to observe BOTH the ringing call and the new SMS, confirming Hub processed them!
    tokio::time::timeout(Duration::from_secs(3), async {
        while !(mac.snapshot().has_local_ringing_inbound()
            && mac.snapshot().sms_records.iter().any(|s| s.text == "After logout SMS"))
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert!(
        apns_pushes.lock().unwrap().is_empty(),
        "explicitly disconnected iPhone MUST NOT receive any APNs VoIP or SMS push! got: {:?}",
        *apns_pushes.lock().unwrap()
    );
    assert!(iphone.snapshot().live_calls.is_empty());
    assert!(!iphone.snapshot().has_local_ringing_inbound());

    harness.set_calls(vec![]);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !mac.snapshot().live_calls.is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // 4. Reconnect iPhone + re-register push -> APNs VoIP push resumes working cleanly!
    iphone
        .connect(local_hub(cport), "logout-token", Some("iPhone"));
    iphone.register_ios_push(
        "com.xinvexo.telrio",
        Some("aa11bb22cc33dd44".into()),
        Some("ee55ff6677889900".into()),
        true,
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while !matches!(iphone.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    harness.set_calls(vec![ActiveCallInfo {
        call_id: "in-call-reconnected".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "+8613700137000".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_sec + 10,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    tokio::time::timeout(Duration::from_secs(3), async {
        while !(iphone.snapshot().has_local_ringing_inbound()
            && !apns_pushes.lock().unwrap().is_empty())
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("reconnected iPhone must resume receiving incoming calls and APNs VoIP pushes");

    let _ = node_stop_tx.send(true);
    mac.shutdown();
    iphone.shutdown();
    bound_hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_stale_voip_push_rejection_and_reconnect_call_reconciliation() {
    use p256::pkcs8::EncodePrivateKey;
    use telrio_core::{ClientEvent, ConnectionState, TelrioClient};
    use telrio_hub::hub::HubTimingConfig;
    use telrio_hub::store::HubStoreConfig;

    let dir = std::env::temp_dir().join(format!("telrio_e2e_stale_push_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let apns_sk = SigningKey::from_slice(&[0x63u8; 32]).unwrap();
    let pkcs8 = apns_sk.to_pkcs8_der().unwrap();
    let p8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        Base64::encode_string(pkcs8.as_bytes())
    );
    let pub_key = *apns_sk.verifying_key();
    let (apns_addr, apns_pushes) = spawn_mock_apns_h2(pub_key).await;

    let apns = ApnsPusher::new(ApnsConfig {
        team_id: "TEAM777777".into(),
        key_id: "KEY7766554".into(),
        p8_pem,
        endpoint_override: Some(apns_addr.to_string()),
    })
    .unwrap();

    let hub_timing = HubTimingConfig {
        call_push_ttl: Duration::from_secs(2),
        ..HubTimingConfig::default()
    };
    let bound_hub = HubRuntime::bind_and_spawn_with_configs(
        HubServerConfig {
            data_dir: dir.join("hub"),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: "stale-push-secret".into(),
            client_token: "stale-push-token".into(),
            demo_mode: false,
            apns: Some(apns),
            upgrades: None,
        },
        HubStoreConfig::default(),
        hub_timing,
    )
    .await
    .unwrap();

    let node_cfg = NodeConfig {
        node_id: "gw-push".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "stale-push-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node_state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, harness) = spawn_harness_node(node_cfg, LinkTiming::default());

    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "89860300000000000101".into(),
        imsi: "460110000000001".into(),
        number: "+8613800138001".into(),
        label: "SIM 1".into(),
        carrier: "中国电信".into(),
        registered: true,
        mode: LineAccess::Volte,
        access: LineAccess::Volte,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    let iphone_proxy = FaultProxy::spawn(bound_hub.addr).await;
    let iphone = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("iphone")),
        ClientPlatform::Ios,
    );
    let cport = iphone_proxy.addr.port();
    iphone
        .connect(local_hub(cport), "stale-push-token", Some("iPhone"));
    iphone.register_ios_push(
        "com.xinvexo.telrio",
        Some("1122334455667788".into()),
        Some("8877665544332211".into()),
        true,
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        while !iphone.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty()) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Simulate iPhone losing network connectivity WITHOUT logging out (e.g. out of LAN range / app force-quit).
    iphone_proxy.set_dead(true);
    tokio::time::timeout(Duration::from_secs(2), async {
        while matches!(iphone.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // 2. While iPhone is offline, `call-stale-1` rings and ends. Hub sends VoIP push to APNs.
    let now_sec = telrio_proto::now_unix_sec();
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call-stale-1".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "10000".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_sec,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);

    let push1 = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(p) = apns_pushes.lock().unwrap().first().cloned() {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Hub must emit VoIP push while iPhone is offline without Logout");

    let env1 = announced_call(&push1, &iphone).unwrap();
    assert_eq!(env1.call_id, "call-stale-1");
    assert!(env1.device_boot_id != 0 && env1.device_state_rev > 0);
    assert_eq!(env1.expires_unix_sec, env1.pushed_unix_sec + 2);
    assert_eq!(push1.expiration, env1.expires_unix_sec.to_string());

    harness.set_calls(vec![]);
    tokio::time::sleep(Duration::from_millis(2200)).await; // Exceeds 2s `call_push_ttl`!

    // iPhone reconnects to Hub and `apsd` replays the buffered `push1` -> MUST BE REJECTED (`false`)!
    iphone_proxy.set_dead(false);
    iphone.notify_resumed();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !matches!(iphone.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        !iphone.admit_incoming_call_push_json(&push1.body_json),
        "expired VoIP push replayed by apsd upon reconnecting to Hub must be rejected"
    );
    assert!(iphone.snapshot().live_calls.is_empty());

    // 3. Within-TTL race: iPhone goes offline briefly, `call-raced-2` rings (`push2`) and hangs up
    //    within 80ms (still well inside the 2s TTL!).
    //    3a. Push arrives while offline -> admitted into `live_calls`, then reconnect `AuthOk`
    //        removes it from `live_calls` and emits `ClientEvent::CallEnded`!
    apns_pushes.lock().unwrap().clear();
    iphone_proxy.set_dead(true);
    tokio::time::timeout(Duration::from_secs(2), async {
        while matches!(iphone.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call-raced-2".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "10001".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: telrio_proto::now_unix_sec(),
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    let push2 = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(p) = apns_pushes.lock().unwrap().first().cloned() {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    harness.set_calls(vec![]);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let _ = iphone.drain_events();
    assert!(iphone.admit_incoming_call_push_json(&push2.body_json));
    assert_eq!(iphone.snapshot().live_calls.len(), 1);

    iphone_proxy.set_dead(false);
    iphone.notify_resumed();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !matches!(iphone.snapshot().connection, ConnectionState::Connected { .. }) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        iphone.snapshot().live_calls.is_empty(),
        "AuthOk snapshot past push2's state_rev must clear live_calls"
    );
    let evs = iphone.drain_events();
    assert!(
        evs.iter().any(|e| matches!(
            e,
            ClientEvent::CallEnded {
                device_id,
                call_id,
                ..
            } if device_id == "gw-push" && call_id == "call-raced-2"
        )),
        "AuthOk reconciliation must emit standard ClientEvent::CallEnded, got: {evs:?}"
    );
    //    3b. If `apsd` delivers `push2` AFTER reconnect already completed (even though 2s TTL hasn't expired!),
    //        causal `(boot_id, state_rev)` + tombstone check rejects it synchronously!
    assert!(
        !iphone.admit_incoming_call_push_json(&push2.body_json),
        "within-TTL push whose call already ended on connected Hub must be rejected synchronously"
    );

    let _ = node_stop_tx.send(true);
    iphone.shutdown();
    bound_hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_on_screen_is_read_on_every_client_and_no_other_conversation_is() {
    let dir = PathBuf::from(format!("/tmp/tr_reads_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let bound_hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "read-secret".into(),
        client_token: "read-token".into(),
        demo_mode: false,
        apns: None,
        upgrades: None,
    })
    .await
    .unwrap();

    let node_cfg = NodeConfig {
        node_id: "node-read-01".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "read-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node-state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, harness) = spawn_harness_node(node_cfg, LinkTiming::default());
    let text = |index: u64, peer: &str| DeviceSmsRecord {
        remote_id: format!("1797000000_{index}"),
        line_iccid: "894410".into(),
        line_number: "+447700900111".into(),
        line_label: "VOXI".into(),
        direction: SmsDirection::In,
        peer_number: peer.into(),
        text: format!("Text {index}"),
        timestamp_sec: 1_797_000_000 + index,
    };
    harness.push_sms([text(1, "10086"), text(2, "10086"), text(3, "Apple")]);

    let hub_ep = local_hub(bound_hub.addr.port());
    let start = |name: &str, platform| {
        let client = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), Some(dir.join(name)), platform);
        client.connect(hub_ep.clone(), "read-token", Some(name));
        client
    };
    let (iphone, mac) = (start("iphone", ClientPlatform::Ios), start("mac", ClientPlatform::Macos));
    // How many texts a client has, and how many of them unread: in all, of Apple's
    // conversation, of 10086's.
    let unread = |client: &TelrioClient| {
        let snap = client.snapshot();
        let of = |peer: &str| snap.threads.iter().find(|t| t.peer_number == peer).map_or(0, |t| t.unread_count);
        (snap.sms_records.len(), snap.unread_total, of("Apple"), of("10086"))
    };
    let all_have = async |clients: &[&TelrioClient], expected: (usize, usize, usize, usize), what: &str| {
        let reached = async {
            while clients.iter().any(|client| unread(client) != expected) {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(4), reached).await.is_err() {
            panic!("{what}: {:?}", clients.iter().map(|client| unread(client)).collect::<Vec<_>>());
        }
    };
    let thread = |peer: &str| telrio_proto::SmsThreadKey {
        line_iccid: "894410".into(),
        peer_number: peer.into(),
    };
    all_have(&[&iphone, &mac], (3, 3, 1, 2), "three texts in two conversations, none read").await;

    // The phone has Apple's conversation on screen, in the user's pocket: nothing is read.
    // In front of the user it is read, on the phone and on the Mac, and 10086's is not.
    iphone.set_viewed_thread(Some(thread("Apple")));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(unread(&mac), (3, 3, 1, 2));
    iphone.set_foreground(true);
    all_have(&[&iphone, &mac], (3, 2, 0, 2), "Apple's conversation read on the phone").await;

    // A text that comes to the conversation on screen is read as it comes; one that comes
    // while the app is out of sight waits until it is seen.
    harness.push_sms([text(4, "Apple")]);
    all_have(&[&iphone, &mac], (4, 2, 0, 2), "a text to the conversation on screen").await;
    iphone.set_foreground(false);
    harness.push_sms([text(5, "Apple")]);
    all_have(&[&iphone, &mac], (5, 3, 1, 2), "a text while the app is out of sight").await;
    iphone.set_foreground(true);
    all_have(&[&iphone, &mac], (5, 2, 0, 2), "the app is seen again").await;

    // A client that connects now (in a slot of its own: it takes neither one's place) is
    // told how far each conversation has been read.
    let later = start("later", ClientPlatform::Cli);
    all_have(&[&later], (5, 2, 0, 2), "a client that comes later").await;

    // The Mac shows the other conversation, and nothing is left unread anywhere.
    mac.set_viewed_thread(Some(thread("10086")));
    all_have(&[&iphone, &mac, &later], (5, 0, 0, 0), "10086's conversation read on the Mac").await;

    let _ = node_stop_tx.send(true);
    iphone.shutdown();
    mac.shutdown();
    later.shutdown();
    bound_hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreground_presence_suppresses_apns_banner_and_recovers_on_background_or_blackhole() {
    use telrio_hub::hub::HubTimingConfig;
    use telrio_hub::store::HubStoreConfig;

    let dir = std::env::temp_dir().join(format!("telrio_e2e_fg_push_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let apns_sk = SigningKey::from_slice(&[0x59u8; 32]).unwrap();
    let pkcs8 = apns_sk.to_pkcs8_der().unwrap();
    let p8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        Base64::encode_string(pkcs8.as_bytes())
    );
    let pub_key = *apns_sk.verifying_key();
    let (apns_addr, apns_pushes) = spawn_mock_apns_h2(pub_key).await;

    let apns = ApnsPusher::new(ApnsConfig {
        team_id: "TEAM888888".into(),
        key_id: "KEY8877665".into(),
        p8_pem,
        endpoint_override: Some(apns_addr.to_string()),
    })
    .unwrap();

    let fast_link = LinkTiming {
        ping_every: Duration::from_secs(10),
        silence_limit: Duration::from_secs(20),
        probe_fresh_window: Duration::from_millis(80),
        probe_timeout: Duration::from_millis(250),
    };
    let hub_timing = HubTimingConfig {
        link: fast_link,
        ..HubTimingConfig::default()
    };
    let bound_hub = HubRuntime::bind_and_spawn_with_configs(
        HubServerConfig {
            data_dir: dir.join("hub"),
            bind: "127.0.0.1:0".parse().unwrap(),
            stun: None,
            agent_secret: "fg-push-secret".into(),
            client_token: "fg-push-token".into(),
            demo_mode: false,
            apns: Some(apns),
            upgrades: None,
        },
        HubStoreConfig::default(),
        hub_timing,
    )
    .await
    .unwrap();

    let node_cfg = NodeConfig {
        node_id: "gw-fg".into(),
        hub: local_hub(bound_hub.addr.port()),
        secret: "fg-push-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node_state"),
            ..Default::default()
        },
        upgrades: None,
    };
    let (node_stop_tx, harness) = spawn_harness_node(node_cfg, LinkTiming::default());

    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "89860300000000000101".into(),
        imsi: "460110000000001".into(),
        number: "+8613800138001".into(),
        label: "SIM 1".into(),
        carrier: "中国电信".into(),
        registered: true,
        mode: LineAccess::Volte,
        access: LineAccess::Volte,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    let iphone_proxy = FaultProxy::spawn(bound_hub.addr).await;
    let iphone = TelrioClient::start_with_timing(
        &tokio::runtime::Handle::current(),
        Some(dir.join("iphone")),
        ClientPlatform::Ios,
        fast_link,
    );
    // Mobile clients start fail-safe in background (`foreground == false`) until UIKit reports `.active`.
    assert!(!iphone.is_foreground());
    iphone.set_foreground(true);
    assert!(iphone.is_foreground());

    iphone
        .connect(local_hub(iphone_proxy.addr.port()), "fg-push-token", Some("iPhone"));
    iphone.register_ios_push(
        "com.xinvexo.telrio",
        Some("aa00bb11cc22dd33".into()),
        Some("ee44ff5566778899".into()),
        true,
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        while !iphone.snapshot().devices.iter().any(|d| d.online && !d.lines.is_empty()) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(iphone.connection_view().apns_enabled);
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 1. Foreground active (`foreground == true`): incoming call & SMS arrive over WebSocket ONLY
    //    with ZERO APNs `voip` or `alert` pushes (preventing PushKit banner flash in foreground!).
    let now_ts = telrio_proto::now_unix_sec();
    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call-fg-1".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "13800138002".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_ts,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    harness.push_sms([DeviceSmsRecord {
        remote_id: format!("{now_ts}_fg1"),
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        direction: SmsDirection::In,
        peer_number: "10001".into(),
        text: "前台短信测试 882190".into(),
        timestamp_sec: now_ts,
    }]);

    tokio::time::timeout(Duration::from_secs(3), async {
        while !(iphone.snapshot().has_local_ringing_inbound()
            && iphone.snapshot().sms_records.iter().any(|s| s.text.contains("882190")))
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(apns_pushes.lock().unwrap().is_empty());
    iphone.set_foreground(false);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !apns_pushes.lock().unwrap().iter().any(|push| {
            push.push_type == "voip" && announced_call(push, &iphone).is_some_and(|call| call.call_id == "call-fg-1")
        }) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }).await.expect("backgrounding during ringing must transfer presentation to iOS");
    assert_eq!(apns_pushes.lock().unwrap().len(), 1);

    harness.set_calls(vec![]);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !iphone.snapshot().live_calls.is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // 2. User swipes Home / locks screen (`set_foreground(false)`) while WebSocket stays open in
    //    iOS background grace window -> APNs `voip` and `alert` pushes fire immediately!
    iphone.set_foreground(false);
    tokio::time::sleep(Duration::from_millis(60)).await;

    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call-bg-2".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "13800138002".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_ts + 2,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);
    harness.push_sms([DeviceSmsRecord {
        remote_id: format!("{now_ts}_bg2"),
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        direction: SmsDirection::In,
        peer_number: "10001".into(),
        text: "后台短信测试 664411".into(),
        timestamp_sec: now_ts + 2,
    }]);

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (has_voip, has_alert) = {
                let guard = apns_pushes.lock().unwrap();
                let voip = guard
                    .iter()
                    .any(|p| p.push_type == "voip" && announced_call(p, &iphone).is_some_and(|call| call.call_id == "call-bg-2"));
                let alert = guard
                    .iter()
                    .any(|p| p.push_type == "alert" && p.body_json.contains("664411"));
                (voip, alert)
            };
            if has_voip && has_alert {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("backgrounded client with open WebSocket must immediately receive APNs VoIP & Alert pushes");

    harness.set_calls(vec![]);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !iphone.snapshot().live_calls.is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    apns_pushes.lock().unwrap().clear();

    // 3. Adversarial NAT blackhole while foreground (`foreground == true`):
    //    Client enters foreground, then its socket blackholes silently without FIN.
    //    When `call-bh-3` rings, Hub's demand liveness probe detects the dead foreground socket
    //    within `probe_timeout` (250ms) and dispatches the fallback APNs VoIP push!
    iphone.set_foreground(true);
    tokio::time::sleep(Duration::from_millis(120)).await;
    iphone_proxy.set_dead(true);
    iphone_proxy.set_blackhole(true);

    harness.set_calls(vec![ActiveCallInfo {
        call_id: "call-bh-3".into(),
        slot_index: 0,
        line_iccid: "89860300000000000101".into(),
        line_number: "+8613800138001".into(),
        line_label: "SIM 1".into(),
        peer_number: "13800138002".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: Some(WIDE),
        started_unix_sec: now_ts + 5,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let has_fallback_voip = apns_pushes
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.push_type == "voip" && announced_call(p, &iphone).is_some_and(|call| call.call_id == "call-bh-3"));
            if has_fallback_voip {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("dead half-open foreground socket must trigger fallback APNs VoIP push upon probe timeout");

    let _ = node_stop_tx.send(true);
    iphone.shutdown();
    bound_hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
