//! The push relay (`telrio-hub relay`) from end to end, against stand-ins for Apple:
//! - an HTTP/2 server under TLS 1.3 in the place of `api.push.apple.com`, which checks the
//!   `.p8` key's signature on every request and counts what reaches it;
//! - an authority in the place of Apple's App Attest, which attests keys as Apple's does.
//!
//! What is forged gets no ticket and reaches Apple with nothing; a hub without a key wakes
//! its iPhone through the relay without the relay or Apple reading what it says; and what a
//! token, a source and Apple's patience allow is kept to.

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
use sha2::{Digest, Sha256};
use telrio_core::{ClientEvent, TelrioClient};
use telrio_hub::apns::{ApnsConfig, ApnsPusher, DirectApns};
use telrio_hub::hub::{HubRuntime, HubServerConfig};
use telrio_hub::relay::{BoundPushRelay, RelayLimits, RelayServerConfig};
use telrio_node::{run_node_with_harness, test_engine_harness, NodeConfig};
use telrio_proto::push::{
    relay_attest_client_data_hash, RelayAttestRequest, RelayAttestResponse, RelayPushBody, RelayPushRequest,
    PUSH_ENC_FIELD,
};
use telrio_proto::{
    now_unix_sec, ActiveCallInfo, CallDirection, CallPhase, ClientPlatform, DeviceSmsRecord,
    LineAccess, LineStage, LinkTiming, SimLineStatus, SmsDirection,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier, OctetString};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

const TEAM_ID: &str = "TESTTEAM01";
const BUNDLE_ID: &str = "com.xinvexo.telrio";
const APP_ID: &str = "TESTTEAM01.com.xinvexo.telrio";

#[derive(Debug, Clone)]
struct RecordedPush {
    path: String,
    topic: String,
    push_type: String,
    body_json: String,
}

/// What the stand-in for Apple's push server has seen. It takes a push for any device token
/// but one that begins with `dead`, which it says is no token.
struct MockAppleState {
    /// Every request that reached it, whatever it was.
    requests: AtomicUsize,
    apns_pushes: Mutex<Vec<RecordedPush>>,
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
    let san_list: Vec<GeneralName> = [&b"api.push.apple.com"[..], &b"api.sandbox.push.apple.com"[..]]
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
        requests: AtomicUsize::new(0),
        apns_pushes: Mutex::new(Vec::new()),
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
                        st.requests.fetch_add(1, Ordering::SeqCst);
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
                        let no_such_token = path.starts_with("/3/device/dead");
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
                        if no_such_token {
                            return Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from_static(b"{\"reason\":\"BadDeviceToken\"}")))
                                .unwrap());
                        }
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


/// A certificate with the extensions it is given and no others.
struct Plain {
    issuer: Name,
    subject: Name,
    extensions: Vec<Extension>,
}

impl BuilderProfile for Plain {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(self.extensions.clone())
    }
}

fn spki(key: &SigningKey) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned::from_der(key.verifying_key().to_public_key_der().unwrap().as_bytes()).unwrap()
}

fn extension(oid: &str, critical: bool, value: Vec<u8>) -> Extension {
    Extension {
        extn_id: ObjectIdentifier::new_unwrap(oid),
        critical,
        extn_value: OctetString::new(value).unwrap(),
    }
}

fn certificate(profile: impl BuilderProfile, serial: u32, valid: Duration, key: &SigningKey, issuer: &SigningKey) -> Vec<u8> {
    CertificateBuilder::new(profile, SerialNumber::from(serial), Validity::from_now(valid).unwrap(), spki(key))
        .unwrap()
        .build::<_, DerSignature>(issuer)
        .unwrap()
        .to_der()
        .unwrap()
}

fn cbor_head(out: &mut Vec<u8>, major: u8, len: usize) {
    match len {
        0..24 => out.push(major << 5 | len as u8),
        24..256 => out.extend([major << 5 | 24, len as u8]),
        _ => out.extend([major << 5 | 25, (len >> 8) as u8, len as u8]),
    }
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

/// Apple's App Attest for the tests: an authority of its own (a root, and the authority under
/// it that issues to keys) which attests keys the way Apple's does (`telrio_hub::attest`).
struct MockAppAttest {
    root_der: Vec<u8>,
    ca_name: Name,
    ca_key: SigningKey,
    ca_der: Vec<u8>,
    keys: AtomicUsize,
}

impl MockAppAttest {
    fn new(seed: u8) -> Self {
        let hour = Duration::from_secs(3600);
        let root_key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let root_name = Name::from_str("CN=Mock App Attestation Root CA,O=Telrio,C=US").unwrap();
        let root = profile::cabf::Root::new(false, root_name.clone()).unwrap();
        let root_der = certificate(root, 1, hour, &root_key, &root_key);

        let ca_key = SigningKey::from_slice(&[seed + 1; 32]).unwrap();
        let ca_name = Name::from_str("CN=Mock App Attestation CA 1,O=Telrio,C=US").unwrap();
        let is_authority = BasicConstraints { ca: true, path_len_constraint: Some(0) }.to_der().unwrap();
        let ca = Plain {
            issuer: root_name,
            subject: ca_name.clone(),
            extensions: vec![extension("2.5.29.19", true, is_authority)],
        };
        let ca_der = certificate(ca, 2, hour, &ca_key, &root_key);
        Self { root_der, ca_name, ca_key, ca_der, keys: AtomicUsize::new(0) }
    }

    /// What `DCAppAttestService.attestKey` gives an app of `app_id` for `client_data_hash`:
    /// the attestation of a key made for it, in Base64.
    fn attest(&self, app_id: &str, sandbox: bool, client_data_hash: &[u8]) -> String {
        let nth = self.keys.fetch_add(1, Ordering::SeqCst) as u32;
        let mut secret: [u8; 32] = Sha256::digest(nth.to_be_bytes()).into();
        secret[0] &= 0x7F;
        let key = SigningKey::from_slice(&secret).unwrap();
        let key_der = key.verifying_key().to_public_key_der().unwrap();
        let point = &key_der.as_bytes()[key_der.as_bytes().len() - 65..];
        let key_id = Sha256::digest(point);

        let mut auth_data = Sha256::digest(app_id).to_vec();
        auth_data.push(0x40);
        auth_data.extend([0u8; 4]);
        auth_data.extend(if sandbox { b"appattestdevelop" } else { b"appattest\0\0\0\0\0\0\0" });
        auth_data.extend([0x00, 0x20]);
        auth_data.extend_from_slice(&key_id);
        // The key once more, as COSE writes it.
        auth_data.extend([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        auth_data.extend_from_slice(&point[1..33]);
        auth_data.extend([0x22, 0x58, 0x20]);
        auth_data.extend_from_slice(&point[33..]);

        let nonce = Sha256::new().chain_update(&auth_data).chain_update(client_data_hash).finalize();
        let mut sealed = vec![0x30, 0x24, 0xA1, 0x22, 0x04, 0x20];
        sealed.extend_from_slice(&nonce);
        let name = key_id.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let leaf = Plain {
            issuer: self.ca_name.clone(),
            subject: Name::from_str(&format!("CN={name},O=Telrio,C=US")).unwrap(),
            extensions: vec![
                extension("2.5.29.19", true, BasicConstraints { ca: false, path_len_constraint: None }.to_der().unwrap()),
                extension("1.2.840.113635.100.8.2", false, sealed),
            ],
        };
        let leaf_der = certificate(leaf, nth + 3, Duration::from_secs(3 * 86_400), &key, &self.ca_key);

        let mut object = vec![0xA3];
        cbor_text(&mut object, "fmt");
        cbor_text(&mut object, "apple-appattest");
        cbor_text(&mut object, "attStmt");
        object.push(0xA2);
        cbor_text(&mut object, "x5c");
        object.push(0x82);
        cbor_bytes(&mut object, &leaf_der);
        cbor_bytes(&mut object, &self.ca_der);
        cbor_text(&mut object, "receipt");
        cbor_bytes(&mut object, b"what Apple could be asked about the device with");
        cbor_text(&mut object, "authData");
        cbor_bytes(&mut object, &auth_data);
        Base64::encode_string(&object)
    }
}

/// The relay, and the stand-ins for Apple it talks to and is attested to under.
struct Stage {
    apple: Arc<MockAppleState>,
    attest: MockAppAttest,
    relay: BoundPushRelay,
}

async fn stage(limits: RelayLimits) -> Stage {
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
        team_id: TEAM_ID.into(),
        key_id: "TESTKEY001".into(),
        p8_pem,
        endpoint_override: Some(apple_addr.to_string()),
    })
    .unwrap();

    let attest = MockAppAttest::new(0x21);
    let relay = BoundPushRelay::bind_and_spawn(RelayServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allowed_bundle_id: BUNDLE_ID.into(),
        apns: direct_apns,
        trust_proxy_headers: false,
        limits,
        attest_root_override: Some(attest.root_der.clone()),
    })
    .await
    .unwrap();
    Stage { apple: apple_state, attest, relay }
}

/// What an app attests to for these tokens.
fn said(sandbox: bool, voip: Option<&str>, alert: Option<&str>) -> [u8; 32] {
    relay_attest_client_data_hash(sandbox, voip, alert).unwrap()
}

/// Ask the relay for tickets as a hub does: the tickets, or the status and the relay's word
/// for why there are none.
async fn ask_tickets(
    relay: SocketAddr,
    sandbox: bool,
    voip: Option<&str>,
    alert: Option<&str>,
    attestation: String,
) -> Result<RelayAttestResponse, (u16, String)> {
    let asked = RelayAttestRequest {
        sandbox,
        voip_token: voip.map(str::to_owned),
        alert_token: alert.map(str::to_owned),
        attestation,
    };
    let (status, body) = http_post_json(relay, "/v1/attest", &serde_json::to_vec(&asked).unwrap()).await;
    if status == 200 {
        return Ok(serde_json::from_slice(&body).unwrap());
    }
    let said: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let why = said.get("reason").unwrap_or(&said["error"]).as_str().unwrap().to_string();
    Err((status, why))
}

fn refused(status: u16, why: &str) -> Result<RelayAttestResponse, (u16, String)> {
    Err((status, why.to_string()))
}

async fn push(relay: SocketAddr, req: &RelayPushRequest) -> u16 {
    http_post_json(relay, "/v1/push", &serde_json::to_vec(req).unwrap()).await.0
}

const VOIP_TOKEN: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
const ALERT_TOKEN: &str = "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211";
const SEALED: &str = "AREiM0RVZneImaq7zFNLp7p7dtntcE8eC8RJbHXbF3rAf0Aa98KNQvEM";

#[tokio::test]
async fn what_is_forged_gets_no_ticket_and_reaches_apple_with_nothing() {
    let stage = stage(RelayLimits { source_attests_per_min: 100, ..RelayLimits::default() }).await;
    let relay = stage.relay.local_addr;
    let (voip, alert) = (Some(VOIP_TOKEN), Some(ALERT_TOKEN));
    let mine = said(true, voip, alert);

    // A push with a ticket nobody gave.
    let call = RelayPushRequest {
        sandbox: true,
        device_token: VOIP_TOKEN.into(),
        ticket: "aa".repeat(32),
        expiration: now_unix_sec() + 30,
        collapse_id: Some("call-forged".into()),
        body: RelayPushBody::Voip { telrio_enc: SEALED.into() },
    };
    assert_eq!(push(relay, &call).await, 403);

    // What is no attestation: not Base64, and Base64 of anything.
    let nothing = || Base64::encode_string(&[0xA3; 600]);
    assert_eq!(
        ask_tickets(relay, true, voip, alert, "FAKE_BOT_SCRIPT_TOKEN_00000".into()).await,
        refused(400, "invalid_attestation")
    );
    assert_eq!(ask_tickets(relay, true, voip, alert, nothing()).await, refused(403, "not an attestation"));

    // An attestation that says all the right things, made under an authority that is not
    // Apple's.
    let forged = MockAppAttest::new(0x51).attest(APP_ID, true, &mine);
    assert_eq!(
        ask_tickets(relay, true, voip, alert, forged).await,
        refused(403, "not issued by Apple, or no longer valid")
    );

    // Apple's word, but not for this: some phone's attestation with tokens of the asker's
    // making, one of another app, one of the other environment, and this one's for the
    // other environment's tokens.
    let other_voip = Some("00".repeat(32));
    let theirs = stage.attest.attest(APP_ID, true, &said(true, other_voip.as_deref(), alert));
    assert_eq!(ask_tickets(relay, true, voip, alert, theirs).await, refused(403, "about something else"));
    let other_app = stage.attest.attest("TESTTEAM01.com.example.other", true, &mine);
    assert_eq!(ask_tickets(relay, true, voip, alert, other_app).await, refused(403, "of another app"));
    let distributed = stage.attest.attest(APP_ID, false, &mine);
    assert_eq!(ask_tickets(relay, true, voip, alert, distributed).await, refused(403, "of the other environment"));
    let developed = stage.attest.attest(APP_ID, true, &mine);
    assert_eq!(
        ask_tickets(relay, false, voip, alert, developed.clone()).await,
        refused(403, "of the other environment")
    );

    // The app's word for the tokens it holds: a ticket for each. Asked again, the same
    // tickets: a ticket is of its token, and nothing is kept of who asked.
    let tickets = ask_tickets(relay, true, voip, alert, developed.clone()).await.unwrap();
    let (voip_ticket, alert_ticket) = (tickets.voip_ticket.clone().unwrap(), tickets.alert_ticket.clone().unwrap());
    assert_eq!(ask_tickets(relay, true, voip, alert, developed).await, Ok(tickets));

    // A ticket is for its kind of push and its environment, and a call is sealed.
    let cross_kind = RelayPushRequest { ticket: alert_ticket, ..call.clone() };
    assert_eq!(push(relay, &cross_kind).await, 403);
    let cross_environment = RelayPushRequest { sandbox: false, ticket: voip_ticket.clone(), ..call.clone() };
    assert_eq!(push(relay, &cross_environment).await, 403);
    let in_the_clear = RelayPushRequest {
        ticket: voip_ticket.clone(),
        body: RelayPushBody::Voip { telrio_enc: "not-valid-push-blob".into() },
        ..call.clone()
    };
    assert_eq!(push(relay, &in_the_clear).await, 400);

    // Apple has heard of none of it. Then the one push that is in order.
    assert_eq!(stage.apple.requests.load(Ordering::SeqCst), 0);
    assert_eq!(push(relay, &RelayPushRequest { ticket: voip_ticket, ..call }).await, 200);
    assert_eq!(stage.apple.requests.load(Ordering::SeqCst), 1);
    let sent = stage.apple.apns_pushes.lock().unwrap().clone();
    assert_eq!(sent[0].path, format!("/3/device/{VOIP_TOKEN}"));
    assert_eq!(sent[0].topic, "com.xinvexo.telrio.voip");
    stage.relay.shutdown().await;

    // A source asks for tickets so often in a minute, whatever it asks with.
    let stage = self::stage(RelayLimits { source_attests_per_min: 2, ..RelayLimits::default() }).await;
    let relay = stage.relay.local_addr;
    for expected in [403, 403, 429, 429] {
        let status = ask_tickets(relay, true, voip, alert, nothing()).await.unwrap_err().0;
        assert_eq!(status, expected);
    }
    stage.relay.shutdown().await;
}

#[tokio::test]
async fn a_hub_without_a_key_wakes_its_iphone_through_the_relay() {
    let stage = stage(RelayLimits { token_pushes_per_min: 3, ..RelayLimits::default() }).await;
    let relay = stage.relay.local_addr;
    let (apple_state, voip_tok, alert_tok) = (Arc::clone(&stage.apple), VOIP_TOKEN, ALERT_TOKEN);

    let dir = std::env::temp_dir().join(format!("telrio-relay-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let client_token = "private-user-hub-token-998877";
    let hub_apns = ApnsPusher::new_relay(&format!("http://{relay}")).unwrap();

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

    ios_client.set_foreground(false);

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

    // A call comes in for a phone that is not looking, before the phone has said where
    // it can be woken.
    let now_ts = now_unix_sec();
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

    // The iPhone registers its push tokens and knows of no relay. The hub has no ticket for
    // them and asks the app to attest to them: to its own tokens, whatever the hub holds.
    ios_client.register_ios_push(BUNDLE_ID, Some(voip_tok.into()), Some(alert_tok.into()), true);
    let asked = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let asked = ios_client.drain_events().into_iter().find_map(|event| match event {
                ClientEvent::PushAttestRequested { client_data_hash } => Some(client_data_hash),
                _ => None,
            });
            if let Some(asked) = asked {
                break asked;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("the hub asks for an attestation when it has no tickets");
    assert_eq!(asked, Base64::encode_string(&said(true, Some(voip_tok), Some(alert_tok))));

    // The phone has Apple attest a key for it, and the hub takes that to the relay. With the
    // tickets it gets, the hub sends the push for the call that is ringing: the first word
    // Apple hears of any of this.
    assert_eq!(apple_state.requests.load(Ordering::SeqCst), 0);
    let attestation = stage.attest.attest(APP_ID, true, &Base64::decode_vec(&asked).unwrap());
    ios_client.submit_push_attest(&asked, &attestation);
    let pushes = |count: usize| {
        let apple_state = Arc::clone(&apple_state);
        tokio::time::timeout(Duration::from_secs(4), async move {
            while apple_state.apns_pushes.lock().unwrap().len() < count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    pushes(1).await.expect("the call is announced once the hub has its tickets");

    // The hub asks no more: registering the same tokens again is answered by nothing.
    let _ = ios_client.drain_events();
    ios_client.register_ios_push(BUNDLE_ID, Some(voip_tok.into()), Some(alert_tok.into()), true);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let asked_again = |event: &ClientEvent| matches!(event, ClientEvent::PushAttestRequested { .. });
    assert!(!ios_client.drain_events().iter().any(asked_again), "the hub has tickets for these tokens");

    // A text comes in.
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

    pushes(2).await.unwrap();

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

    // A token is sent to so often in a minute (three times, here): the call above was once,
    // two more go through, and the next is refused without Apple hearing of it. The tickets
    // are the hub's own: asked for these tokens, the relay gives the same.
    let again = stage.attest.attest(APP_ID, true, &said(true, Some(voip_tok), Some(alert_tok)));
    let tickets = ask_tickets(relay, true, Some(voip_tok), Some(alert_tok), again).await.unwrap();
    let (voip_ticket, alert_ticket) = (tickets.voip_ticket.unwrap(), tickets.alert_ticket.unwrap());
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
    assert_eq!(http_post_json(relay, "/v1/push", &req_bytes).await.0, 200);
    assert_eq!(http_post_json(relay, "/v1/push", &req_bytes).await.0, 200);
    let apns_count_before_429 = apple_state.apns_pushes.lock().unwrap().len();
    assert_eq!(http_post_json(relay, "/v1/push", &req_bytes).await.0, 429);
    assert_eq!(
        apple_state.apns_pushes.lock().unwrap().len(),
        apns_count_before_429,
        "rate-limited request must not reach Apple"
    );

    // A token Apple says is gone is not asked about again for a day.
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
        http_post_json(relay, "/v1/push", &alert_bytes).await.0,
        410
    );
    let apns_count_after_first_410 = apple_state.apns_pushes.lock().unwrap().len();
    // Second attempt for dead token MUST short-circuit in negative cache without hitting Apple!
    assert_eq!(
        http_post_json(relay, "/v1/push", &alert_bytes).await.0,
        410
    );
    assert_eq!(
        apple_state.apns_pushes.lock().unwrap().len(),
        apns_count_after_first_410
    );

    let _ = node_stop_tx.send(true);
    ios_client.shutdown();
    hub.shutdown().await;
    stage.relay.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn what_apple_refuses_in_an_hour_is_bounded() {
    let limits = RelayLimits {
        refusals_per_hour: 3,
        source_attests_per_min: 100,
        source_pushes_per_min: 100,
        ..RelayLimits::default()
    };
    let stage = stage(limits).await;
    let relay = stage.relay.local_addr;
    let reached_apple = || stage.apple.requests.load(Ordering::SeqCst);

    // Tickets for tokens that an app attested to and that are none: an app that was got at
    // on a phone that was, since no other attests to what it did not get from Apple. And for
    // two that are tokens.
    let mut alerts = Vec::new();
    for name in ["feed0", "dead1", "dead2", "dead3", "dead4", "feed5"] {
        let token = format!("{name}{}", "0".repeat(59));
        let attestation = stage.attest.attest(APP_ID, false, &said(false, None, Some(&token)));
        let tickets = ask_tickets(relay, false, None, Some(&token), attestation).await.unwrap();
        alerts.push(RelayPushRequest {
            sandbox: false,
            device_token: token,
            ticket: tickets.alert_ticket.unwrap(),
            expiration: now_unix_sec() + 3600,
            collapse_id: None,
            body: RelayPushBody::SmsAlert,
        });
    }
    let [taken, dead1, dead2, dead3, dead4, unproven] = alerts.try_into().ok().unwrap();

    // A token Apple takes a push for, and three it refuses: each is asked about once.
    assert_eq!(push(relay, &taken).await, 200);
    for dead in [&dead1, &dead2, &dead3] {
        assert_eq!(push(relay, dead).await, 410);
    }
    assert_eq!(reached_apple(), 4);

    // That is the hour's refusals. Apple is now asked about no token it has not taken a
    // push for: not a fourth of that kind, and not one it would take.
    assert_eq!(push(relay, &dead4).await, 503);
    assert_eq!(push(relay, &unproven).await, 503);
    assert_eq!(reached_apple(), 4);
    // The token it has taken is sent to as before, and the refused ones are not tried again.
    assert_eq!(push(relay, &taken).await, 200);
    assert_eq!(push(relay, &dead1).await, 410);
    assert_eq!(reached_apple(), 5);

    stage.relay.shutdown().await;
}
