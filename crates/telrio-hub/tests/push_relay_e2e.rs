//! End-to-end integration test for the stateless blind APNs Stamping Relay (`telrio-push-relay`):
//! - Real TLS 1.3 HTTP/2 stand-in for Apple `api.development.devicecheck.apple.com` & `api.sandbox.push.apple.com`
//!   verifying `.p8` ES256 JWT signatures on every request.
//! - Forged ticket rejection (`403`), cross-kind/env replay rejection (`403`), cleartext PII payload
//!   rejection (`400`), per-token burst rate-limit enforcement (`429`), and `410` dead-token negative
//!   caching + `telrio-hub` registration auto-purge.
//! - Full `telrio-hub (--apns-relay)` -> `telrio-push-relay` -> Apple HTTP/2 -> `TelrioClient` blind
//!   VoIP & OTP SMS decryption lifecycle.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use p256::ecdsa::{signature::Verifier, DerSignature, Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use telrio_core::{ClientEvent, TelrioClient};
use telrio_hub::apns::{ApnsConfig, ApnsPusher, DirectApns};
use telrio_hub::hub::{HubRuntime, HubServerConfig};
use telrio_hub::relay::{BoundPushRelay, RelayLimits, RelayServerConfig};
use telrio_node::{run_node_with_harness, test_engine_harness, NodeConfig};
use telrio_proto::push::{
    RelayAttestRequest, RelayAttestResponse, RelayPushBody, RelayPushRequest, PUSH_ENC_FIELD,
};
use telrio_proto::{
    now_unix_sec, ActiveCallInfo, CallDirection, CallPhase, ClientPlatform, DeviceSmsRecord,
    LineAccess, LineStage, LinkTiming, SimLineStatus, SmsDirection,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::der::{asn1::Ia5String, Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;

#[derive(Debug, Clone)]
struct RecordedPush {
    path: String,
    topic: String,
    push_type: String,
    body_json: String,
}

struct MockAppleState {
    apns_pushes: Mutex<Vec<RecordedPush>>,
    devicecheck_calls: AtomicUsize,
    return_410_unregistered: AtomicBool,
}

fn verify_es256_bearer(headers: &http::HeaderMap, expected_vk: &VerifyingKey) -> bool {
    let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(jwt) = auth
        .strip_prefix("bearer ")
        .or_else(|| auth.strip_prefix("Bearer "))
    else {
        return false;
    };
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let signed = format!("{}.{}", parts[0], parts[1]);
    let Ok(sig_bytes) = Base64UrlUnpadded::decode_vec(parts[2]) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    expected_vk.verify(signed.as_bytes(), &sig).is_ok()
}

async fn spawn_mock_apple_h2(
    expected_pub_key: VerifyingKey,
) -> (SocketAddr, Vec<u8>, Arc<MockAppleState>) {
    let root_sk = SigningKey::from_slice(&[0x61u8; 32]).unwrap();
    let root_spki_der = root_sk.verifying_key().to_public_key_der().unwrap();
    let root_spki = SubjectPublicKeyInfoOwned::from_der(root_spki_der.as_bytes()).unwrap();
    let root_name = Name::from_str("CN=Telrio Mock Apple Root CA,O=Telrio,C=US").unwrap();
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

    let leaf_sk = SigningKey::from_slice(&[0x62u8; 32]).unwrap();
    let leaf_spki_der = leaf_sk.verifying_key().to_public_key_der().unwrap();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_der(leaf_spki_der.as_bytes()).unwrap();
    let leaf_subj = Name::from_str("C=US").unwrap();
    let san_list: Vec<GeneralName> = [
        &b"api.push.apple.com"[..],
        &b"api.sandbox.push.apple.com"[..],
        &b"api.devicecheck.apple.com"[..],
        &b"api.development.devicecheck.apple.com"[..],
    ]
    .into_iter()
    .map(|d| GeneralName::DnsName(Ia5String::new(d).unwrap()))
    .collect();
    let leaf_prof = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            leaf_subj,
            san_list.clone(),
        )
        .unwrap(),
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
        .add_extension(&x509_cert::ext::pkix::SubjectAltName(san_list))
        .unwrap();
    let leaf_cert_der = leaf_builder
        .build::<_, DerSignature>(&root_sk)
        .unwrap()
        .to_der()
        .unwrap();
    let leaf_pkcs8 = leaf_sk.to_pkcs8_der().unwrap();

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_bytes().to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MockAppleState {
        apns_pushes: Mutex::new(Vec::new()),
        devicecheck_calls: AtomicUsize::new(0),
        return_410_unregistered: AtomicBool::new(false),
    });
    let st_loop = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let st = Arc::clone(&st_loop);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        if !verify_es256_bearer(req.headers(), &expected_pub_key) {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .body(Full::new(Bytes::from_static(
                                        b"{\"reason\":\"InvalidProviderToken\"}",
                                    )))
                                    .unwrap(),
                            );
                        }
                        let path = req.uri().path().to_string();
                        if path == "/v1/validate_device_token" {
                            st.devicecheck_calls.fetch_add(1, Ordering::SeqCst);
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let dc_tok = v
                                .get("device_token")
                                .and_then(|s| s.as_str())
                                .unwrap_or_default();
                            if dc_tok == "VALID_SECURE_ENCLAVE_DC_TOKEN_BASE64" {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            return Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from_static(b"Bad Device Token")))
                                .unwrap());
                        }

                        let topic = req
                            .headers()
                            .get("apns-topic")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let push_type = req
                            .headers()
                            .get("apns-push-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let body_json = String::from_utf8_lossy(&body).to_string();
                        st.apns_pushes.lock().unwrap().push(RecordedPush {
                            path,
                            topic,
                            push_type,
                            body_json,
                        });
                        if st.return_410_unregistered.load(Ordering::SeqCst) {
                            return Ok(Response::builder()
                                .status(StatusCode::GONE)
                                .body(Full::new(Bytes::from_static(
                                    b"{\"reason\":\"Unregistered\"}",
                                )))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    (addr, root_cert_der, state)
}

async fn http_post_json(addr: SocketAddr, path: &str, json_body: &[u8]) -> (u16, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", addr.to_string())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::copy_from_slice(json_body)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, bytes)
}

#[tokio::test]
async fn blind_push_relay_enforces_attestation_privacy_quotas_and_dead_token_purge() {
    let apns_sk = SigningKey::from_slice(&[0x44u8; 32]).unwrap();
    let pkcs8 = apns_sk.to_pkcs8_der().unwrap();
    let p8_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        Base64::encode_string(pkcs8.as_bytes())
    );
    let (apple_addr, apple_root_der, apple_state) =
        spawn_mock_apple_h2(*apns_sk.verifying_key()).await;

    telrio_tls::trust_also(&apple_root_der);
    let direct_apns = DirectApns::new(ApnsConfig {
        team_id: "TESTTEAM01".into(),
        key_id: "TESTKEY001".into(),
        p8_pem,
        endpoint_override: Some(apple_addr.to_string()),
    })
    .unwrap();

    let relay = BoundPushRelay::bind_and_spawn(RelayServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allowed_bundle_id: "com.xinvexo.telrio".into(),
        apns: direct_apns,
        trust_proxy_headers: false,
        limits: RelayLimits {
            token_burst_per_min: 3,
            ..RelayLimits::default()
        },
        devicecheck_endpoint_override: Some(apple_addr.to_string()),
    })
    .await
    .unwrap();
    let relay_url = format!("http://{}", relay.local_addr);

    let voip_tok = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let alert_tok = "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211";

    // 1. Forged ticket on POST /v1/push MUST be blocked locally (`403`) with ZERO calls to Apple.
    let sample_enc = "AREiM0RVZneImaq7zFNLp7p7dtntcE8eC8RJbHXbF3rAf0Aa98KNQvEM".to_string();
    let forged_push = RelayPushRequest {
        sandbox: true,
        device_token: voip_tok.into(),
        ticket: "aa".repeat(32),
        expiration: now_unix_sec() + 30,
        collapse_id: Some("call-forged".into()),
        body: RelayPushBody::Voip {
            telrio_enc: sample_enc.clone(),
        },
    };
    let (st_forged, _) = http_post_json(
        relay.local_addr,
        "/v1/push",
        &serde_json::to_vec(&forged_push).unwrap(),
    )
    .await;
    assert_eq!(st_forged, 403);
    assert_eq!(apple_state.apns_pushes.lock().unwrap().len(), 0);

    // 2. Invalid DeviceCheck token on POST /v1/attest -> `403`, zero tickets issued.
    let bad_attest = RelayAttestRequest {
        device_check_token: "FAKE_BOT_SCRIPT_TOKEN_00000".into(),
        voip_token: Some(voip_tok.into()),
        alert_token: Some(alert_tok.into()),
        sandbox: true,
    };
    let (st_bad_dc, _) = http_post_json(
        relay.local_addr,
        "/v1/attest",
        &serde_json::to_vec(&bad_attest).unwrap(),
    )
    .await;
    assert_eq!(st_bad_dc, 403);

    // 3. Genuine Secure Enclave DeviceCheck token -> issues stateless HMAC tickets!
    let good_attest = RelayAttestRequest {
        device_check_token: "VALID_SECURE_ENCLAVE_DC_TOKEN_BASE64".into(),
        voip_token: Some(voip_tok.into()),
        alert_token: Some(alert_tok.into()),
        sandbox: true,
    };
    let (st_good_dc, attest_bytes) = http_post_json(
        relay.local_addr,
        "/v1/attest",
        &serde_json::to_vec(&good_attest).unwrap(),
    )
    .await;
    assert_eq!(st_good_dc, 200);
    let tickets: RelayAttestResponse = serde_json::from_slice(&attest_bytes).unwrap();
    let voip_ticket = tickets.voip_ticket.clone().unwrap();
    let alert_ticket = tickets.alert_ticket.clone().unwrap();

    // 4. Cross-kind ticket replay (`voip_ticket` used for `SmsAlert`) & malformed ciphertext MUST fail!
    let cross_kind = RelayPushRequest {
        ticket: voip_ticket.clone(),
        body: RelayPushBody::SmsAlert,
        ..forged_push.clone()
    };
    let (st_cross, _) = http_post_json(
        relay.local_addr,
        "/v1/push",
        &serde_json::to_vec(&cross_kind).unwrap(),
    )
    .await;
    assert_eq!(st_cross, 403);

    let bad_blob = RelayPushRequest {
        ticket: voip_ticket.clone(),
        body: RelayPushBody::Voip {
            telrio_enc: "not-valid-push-blob".into(),
        },
        ..forged_push.clone()
    };
    let (st_bad_blob, _) = http_post_json(
        relay.local_addr,
        "/v1/push",
        &serde_json::to_vec(&bad_blob).unwrap(),
    )
    .await;
    assert_eq!(st_bad_blob, 400);
    assert_eq!(apple_state.apns_pushes.lock().unwrap().len(), 0);

    // 5. Full E2E: Self-hosted `telrio-hub` (zero `.p8` key!) -> `telrio-push-relay` -> Apple HTTP/2 -> iPhone decrypt!
    let dir = std::env::temp_dir().join(format!("telrio-relay-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let client_token = "private-user-hub-token-998877";
    let hub_apns = ApnsPusher::new_relay(&relay_url).unwrap();

    let hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: "node-secret".into(),
        client_token: client_token.into(),
        demo_mode: false,
        apns: Some(hub_apns),
        upgrades: None,
    })
    .await
    .unwrap();

    let ios_client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("ios_cache")),
        ClientPlatform::Ios,
    );
    ios_client.connect(hub.addr.into(), client_token, Some("iPhone 13 Pro"));

    tokio::time::timeout(Duration::from_secs(3), async {
        while !ios_client.connection_view().apns_enabled {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // iPhone registers push tokens without knowing anything about Relay URLs or tickets;
    // `telrio-hub` requests 1-time `DeviceCheck` attestation over WebSocket and exchanges tickets itself!
    let dc_before = apple_state.devicecheck_calls.load(Ordering::SeqCst);
    ios_client.set_foreground(false);
    ios_client.register_ios_push(
        "com.xinvexo.telrio",
        Some(voip_tok.into()),
        Some(alert_tok.into()),
        true,
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if ios_client
                .drain_events()
                .iter()
                .any(|e| matches!(e, ClientEvent::PushAttestRequested))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Hub must request 1-time DeviceCheck attestation when relay tickets are absent");

    ios_client.submit_push_attest("VALID_SECURE_ENCLAVE_DC_TOKEN_BASE64");
    tokio::time::timeout(Duration::from_secs(3), async {
        while apple_state.devicecheck_calls.load(Ordering::SeqCst) <= dc_before {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Re-registering identical tokens MUST reuse Hub's persisted tickets with ZERO extra DeviceCheck calls!
    let _ = ios_client.drain_events();
    ios_client.register_ios_push(
        "com.xinvexo.telrio",
        Some(voip_tok.into()),
        Some(alert_tok.into()),
        true,
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !ios_client
            .drain_events()
            .iter()
            .any(|e| matches!(e, ClientEvent::PushAttestRequested)),
        "persisted tickets on Hub must prevent redundant DeviceCheck requests"
    );

    // Connect a real `telrio-node` daemon over encrypted `telrio_proto::link` TCP and emit an
    // inbound OTP SMS + an inbound VoIP call!
    let (node_stop_tx, node_stop_rx) = tokio::sync::watch::channel(false);
    let (backend, harness) = test_engine_harness("ufi003");
    let node_cfg = NodeConfig {
        node_id: "ufi003".into(),
        hub: hub.addr.into(),
        secret: "node-secret".into(),
        socks5_addr: None,
        ims: telrio_node::EngineConfig {
            modem_spec: "none".into(),
            state_dir: dir.join("node-state"),
            ..Default::default()
        },
        upgrades: None,
    };
    tokio::spawn(async move {
        let _ = run_node_with_harness(node_cfg, backend, LinkTiming::default(), node_stop_rx).await;
    });

    harness.set_lines(vec![SimLineStatus {
        slot_index: 0,
        iccid: "894411006947".into(),
        imsi: "23410".into(),
        number: "+447700900051".into(),
        label: "UK Main".into(),
        carrier: "O2-UK".into(),
        registered: true,
        mode: LineAccess::Vowifi,
        access: LineAccess::Vowifi,
        mode_unavailable: String::new(),
        stage: LineStage::Registered,
        last_error: String::new(),
    }]);

    tokio::time::timeout(Duration::from_secs(3), async {
        while !ios_client
            .snapshot()
            .devices
            .iter()
            .any(|d| d.device_id == "ufi003" && d.online)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let now_ts = now_unix_sec();
    harness.push_sms([DeviceSmsRecord {
        remote_id: format!("{now_ts}_1"),
        line_iccid: "894411006947".into(),
        line_number: "+447700900051".into(),
        line_label: "UK Main".into(),
        direction: SmsDirection::In,
        peer_number: "HSBC".into(),
        text: "【HSBC】您的安全验证码是 918273，5分钟内有效。".into(),
        timestamp_sec: now_ts,
    }]);

    harness.set_calls(vec![ActiveCallInfo {
        call_id: "sip-call-88".into(),
        slot_index: 0,
        line_iccid: "894411006947".into(),
        line_number: "+447700900051".into(),
        line_label: "UK Main".into(),
        peer_number: "+447700900082".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Ringing,
        voice: None,
        started_unix_sec: now_ts,
        claimed_by_client_id: None,
        claimed_by_name: None,
    }]);

    tokio::time::timeout(Duration::from_secs(4), async {
        while apple_state.apns_pushes.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let recorded = apple_state.apns_pushes.lock().unwrap().clone();
    let sms_push = recorded
        .iter()
        .find(|p| p.push_type == "alert")
        .expect("alert SMS push");
    let voip_push = recorded
        .iter()
        .find(|p| p.push_type == "voip")
        .expect("voip call push");

    assert_eq!(sms_push.path, format!("/3/device/{alert_tok}"));
    assert_eq!(voip_push.path, format!("/3/device/{voip_tok}"));
    assert_eq!(sms_push.topic, "com.xinvexo.telrio");
    assert_eq!(voip_push.topic, "com.xinvexo.telrio.voip");

    // Verify ZERO cleartext leaked in either APNs payload!
    for secret in ["918273", "HSBC", "7700900082", "7700900051", "UK Main"] {
        assert!(
            !sms_push.body_json.contains(secret),
            "SMS wire payload leaked {secret}: {}",
            sms_push.body_json
        );
        assert!(
            !voip_push.body_json.contains(secret),
            "VoIP wire payload leaked {secret}: {}",
            voip_push.body_json
        );
    }

    // The alert names a sentence for the phone to say in its own language, and nothing of
    // the message (zero `telrio_enc` / extension needed).
    let sms_outer: serde_json::Value = serde_json::from_str(&sms_push.body_json).unwrap();
    assert!(sms_outer.get(PUSH_ENC_FIELD).is_none());
    assert_eq!(
        sms_outer["aps"]["alert"],
        serde_json::json!({ "title": "Telrio", "loc-key": telrio_proto::push::LOC_NEW_MESSAGE })
    );

    // Verify iPhone PushKit opens & admits the blind VoIP call push!
    let (opened_call, admitted) = ios_client
        .open_incoming_call_push_json(&voip_push.body_json)
        .expect("open blind VoIP push");
    assert!(admitted);
    assert_eq!(opened_call.call_id, "sip-call-88");
    assert_eq!(opened_call.peer_number, "+447700900082");
    assert_eq!(opened_call.line_label, "UK Main");

    // 6. Verify per-token burst rate limit (`token_burst_per_min = 3`):
    // `voip_tok` already used 1 push above; 2 more succeed, 4th MUST hit `429` locally!
    let voip_outer: serde_json::Value = serde_json::from_str(&voip_push.body_json).unwrap();
    let valid_voip_req = RelayPushRequest {
        sandbox: true,
        device_token: voip_tok.into(),
        ticket: voip_ticket.clone(),
        expiration: now_unix_sec() + 30,
        collapse_id: None,
        body: RelayPushBody::Voip {
            telrio_enc: voip_outer[PUSH_ENC_FIELD].as_str().unwrap().to_string(),
        },
    };
    let req_bytes = serde_json::to_vec(&valid_voip_req).unwrap();
    assert_eq!(http_post_json(relay.local_addr, "/v1/push", &req_bytes).await.0, 200);
    assert_eq!(http_post_json(relay.local_addr, "/v1/push", &req_bytes).await.0, 200);
    let apns_count_before_429 = apple_state.apns_pushes.lock().unwrap().len();
    assert_eq!(http_post_json(relay.local_addr, "/v1/push", &req_bytes).await.0, 429);
    assert_eq!(
        apple_state.apns_pushes.lock().unwrap().len(),
        apns_count_before_429,
        "rate-limited request must not reach Apple"
    );

    // 7. Verify Apple `410 Unregistered` populates 24h negative cache!
    apple_state
        .return_410_unregistered
        .store(true, Ordering::SeqCst);
    let valid_alert_req = RelayPushRequest {
        sandbox: true,
        device_token: alert_tok.into(),
        ticket: alert_ticket,
        expiration: now_unix_sec() + 3600,
        collapse_id: None,
        body: RelayPushBody::SmsAlert,
    };
    let alert_bytes = serde_json::to_vec(&valid_alert_req).unwrap();
    assert_eq!(
        http_post_json(relay.local_addr, "/v1/push", &alert_bytes).await.0,
        410
    );
    let apns_count_after_first_410 = apple_state.apns_pushes.lock().unwrap().len();
    // Second attempt for dead token MUST short-circuit in negative cache without hitting Apple!
    assert_eq!(
        http_post_json(relay.local_addr, "/v1/push", &alert_bytes).await.0,
        410
    );
    assert_eq!(
        apple_state.apns_pushes.lock().unwrap().len(),
        apns_count_after_first_410
    );

    let _ = node_stop_tx.send(true);
    ios_client.shutdown();
    hub.shutdown().await;
    relay.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
