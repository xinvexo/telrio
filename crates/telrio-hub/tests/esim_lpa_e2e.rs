//! Full-stack GSMA SGP.22 LPA end-to-end integration test:
//! `TelrioClient` <-> `telrio-hub` <-> `telrio-node` (`Engine` + `Sim` + `at-unix` virtual eUICC)
//! <-> SOCKS5 proxy <-> TLS 1.2-only Mock SM-DP+ signed by a GSMA-style Root CI with a `critical`
//! `certificatePolicies` extension.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use telrio_core::{project_cards, ClientEvent, CommandKind, EsimAddStage, HubEndpoint, TelrioClient};
use telrio_hub::hub::{HubRuntime, HubServerConfig};
use telrio_node::ims::engine::EngineConfig;
use telrio_node::modem::card::bcd_decode;
use telrio_node::modem::euicc::{compute_confirmation_code_hash, gsm_bcd_encode_iccid, ISD_R_AID};
use telrio_node::modem::tlv::{next as next_tlv, push as push_tlv, wrap as wrap_tlv};
use telrio_node::{run_node, NodeConfig};
use telrio_proto::ClientPlatform;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

const TEST_EID: [u8; 16] = [
    0x89, 0x04, 0x90, 0x32, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x77,
];
const TEST_CI_PKID: [u8; 20] = [0x81; 20];
const HOME_ICCID: &str = "89441000001234560201";
const NEW_ICCID: &str = "89441000001234560299";
const SMDP_HOST: &str = "smdp.gsma.test";
const MATCHING_ID: &str = "MATCH-UK-01";
const CONFIRM_CODE: &str = "849201";

/* ------------------------------------------------------------------ GSMA Critical-Policy CA */

struct GsmaRootProfile {
    subject: Name,
}

impl BuilderProfile for GsmaRootProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, x509_cert::builder::Error> {
        let mut exts = vec![
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            }
            .to_extension(tbs.subject(), &[])?,
            KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                .to_extension(tbs.subject(), &[])?,
        ];
        // Mark `certificatePolicies (2.5.29.32)` CRITICAL just like `GSM Association - RSP2 Root CI1`,
        // forcing standard `rustls-webpki` to fail with `UnsupportedCriticalExtension` so `Es9pVerifier`
        // must validate the chain through its GSMA X.509 verifier.
        exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.32"),
            critical: true,
            // SEQUENCE { PolicyInformation { policyIdentifier: 2.23.146.1.2.1.0 } }
            extn_value: x509_cert::der::asn1::OctetString::new(vec![
                0x30, 0x0B, 0x30, 0x09, 0x06, 0x07, 0x67, 0x81, 0x12, 0x01, 0x02, 0x01, 0x00,
            ])
            .unwrap(),
        });
        Ok(exts)
    }
}

struct GsmaInterProfile {
    issuer: Name,
    subject: Name,
}

impl BuilderProfile for GsmaInterProfile {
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
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, x509_cert::builder::Error> {
        Ok(vec![
            BasicConstraints {
                ca: true,
                path_len_constraint: Some(0),
            }
            .to_extension(tbs.subject(), &[])?,
            KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                .to_extension(tbs.subject(), &[])?,
        ])
    }
}

struct GsmaLeafProfile {
    issuer: Name,
    subject: Name,
    dns_name: String,
}

impl BuilderProfile for GsmaLeafProfile {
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
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, x509_cert::builder::Error> {
        let san = SubjectAltName(vec![
            GeneralName::DnsName(Ia5String::new(&self.dns_name).unwrap()),
            GeneralName::RegisteredId(ObjectIdentifier::new_unwrap("1.3.6.1.4.1.30277.1.1.1")),
        ]);
        let mut eku_ext = ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")])
            .to_extension(tbs.subject(), &[])?;
        eku_ext.critical = true;
        Ok(vec![
            KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(tbs.subject(), &[])?,
            eku_ext,
            san.to_extension(tbs.subject(), &[])?,
            // Non-critical `certificatePolicies` on leaf + CRITICAL on GSMA Root CI (exact SGP.22 profile).
            Extension {
                extn_id: ObjectIdentifier::new_unwrap("2.5.29.32"),
                critical: false,
                extn_value: x509_cert::der::asn1::OctetString::new(vec![
                    0x30, 0x0B, 0x30, 0x09, 0x06, 0x07, 0x67, 0x81, 0x12, 0x01, 0x02, 0x01, 0x03,
                ])
                .unwrap(),
            },
        ])
    }
}

/* ------------------------------------------------------------------ TLS 1.2 Mock SM-DP+ */

#[derive(Default)]
struct MockSmdpState {
    next_tx: u32,
    canceled_reasons: Vec<u8>,
    notifications: Vec<Vec<u8>>,
    installed_count: usize,
    pause_download: Option<tokio::sync::oneshot::Receiver<()>>,
}

async fn spawn_mock_smdp() -> (SocketAddr, Vec<u8>, Arc<Mutex<MockSmdpState>>) {
    let root_sk = SigningKey::from_slice(&[0x41u8; 32]).unwrap();
    let root_spki = SubjectPublicKeyInfoOwned::from_der(
        root_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
    )
    .unwrap();
    let root_name = Name::from_str("CN=GSMA Mock RSP2 Root CI1,O=GSM Association").unwrap();
    let root_der = CertificateBuilder::new(
        GsmaRootProfile {
            subject: root_name.clone(),
        },
        SerialNumber::from(1u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        root_spki,
    )
    .unwrap()
    .build::<_, DerSignature>(&root_sk)
    .unwrap()
    .to_der()
    .unwrap();

    let decoy_sk = SigningKey::from_slice(&[0x43u8; 32]).unwrap();
    let decoy_spki = SubjectPublicKeyInfoOwned::from_der(
        decoy_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
    )
    .unwrap();
    let decoy_inter_der = CertificateBuilder::new(
        GsmaInterProfile {
            issuer: Name::from_str("CN=Unrelated Cross CA,O=Other").unwrap(),
            subject: Name::from_str("CN=Unrelated Sub CA,O=Other").unwrap(),
        },
        SerialNumber::from(99u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        decoy_spki,
    )
    .unwrap()
    .build::<_, DerSignature>(&decoy_sk)
    .unwrap()
    .to_der()
    .unwrap();

    let inter_sk = SigningKey::from_slice(&[0x44u8; 32]).unwrap();
    let inter_spki = SubjectPublicKeyInfoOwned::from_der(
        inter_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
    )
    .unwrap();
    let inter_name = Name::from_str("CN=GSMA Mock Sub CA,O=DigiCert").unwrap();
    let inter_der = CertificateBuilder::new(
        GsmaInterProfile {
            issuer: root_name,
            subject: inter_name.clone(),
        },
        SerialNumber::from(2u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        inter_spki,
    )
    .unwrap()
    .build::<_, DerSignature>(&root_sk)
    .unwrap()
    .to_der()
    .unwrap();

    let leaf_sk = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_der(
        leaf_sk.verifying_key().to_public_key_der().unwrap().as_bytes(),
    )
    .unwrap();
    let leaf_der = CertificateBuilder::new(
        GsmaLeafProfile {
            issuer: inter_name,
            subject: Name::from_str("CN=Mock SM-DP,O=Vodafone,C=GB").unwrap(),
            dns_name: SMDP_HOST.into(),
        },
        SerialNumber::from(3u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        leaf_spki,
    )
    .unwrap()
    .build::<_, DerSignature>(&inter_sk)
    .unwrap()
    .to_der()
    .unwrap();

    let pkcs8 = leaf_sk.to_pkcs8_der().unwrap();
    // Pin server strictly to TLS 1.2 so the node's new TLS 1.2 RustCrypto provider is exercised,
    // and place an unrelated cross-certificate ahead of the real intermediate to verify RFC 5280
    // non-linear path resolution in `verify_gsma_chain`.
    #[allow(deprecated)]
    let ring_provider = rustls::crypto::ring::default_provider();
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![
            CertificateDer::from(leaf_der.clone()),
            CertificateDer::from(decoy_inter_der),
            CertificateDer::from(inter_der),
            CertificateDer::from(root_der.clone()),
        ],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec())),
    )
    .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockSmdpState::default()));
    let state_bg = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let st = Arc::clone(&state_bg);
            let leaf_cert = leaf_der.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    let leaf_cert = leaf_cert.clone();
                    async move { handle_es9p(req, st, leaf_cert).await }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    (addr, root_der, state)
}

async fn handle_es9p(
    req: Request<Incoming>,
    state: Arc<Mutex<MockSmdpState>>,
    leaf_cert: Vec<u8>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    assert_eq!(
        req.headers()
            .get("x-admin-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("gsma/rsp/v2.2.0"),
        "missing SGP.22 X-Admin-Protocol header"
    );
    let path = req.uri().path().to_string();
    let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
    let payload: Value = serde_json::from_slice(&body_bytes).unwrap();

    let ok_header = json!({
        "functionExecutionStatus": { "status": "Executed-Success" }
    });

    let resp_json = match path.as_str() {
        "/gsma/rsp2/es9plus/initiateAuthentication" => {
            assert_eq!(payload["smdpAddress"].as_str(), Some(SMDP_HOST));
            let tx_num = {
                let mut st = state.lock().unwrap();
                st.next_tx += 1;
                st.next_tx
            };
            let tx_hex = format!("CAFE{:04X}", tx_num);
            let tx_bytes = decode_hex(&tx_hex);
            let server_signed1 = wrap_tlv(&[0x30], &wrap_tlv(&[0x80], &tx_bytes));
            let server_sig1 = wrap_tlv(&[0x5F, 0x37], &[0xAA; 64]);
            let ci_pkid = wrap_tlv(&[0x04], &TEST_CI_PKID);
            json!({
                "header": ok_header,
                "transactionId": tx_hex,
                "serverSigned1": Base64::encode_string(&server_signed1),
                "serverSignature1": Base64::encode_string(&server_sig1),
                "euiccCiPKIdToBeUsed": Base64::encode_string(&ci_pkid),
                "serverCertificate": Base64::encode_string(&leaf_cert),
            })
        }
        "/gsma/rsp2/es9plus/authenticateClient" => {
            let auth_resp =
                Base64::decode_vec(payload["authenticateServerResponse"].as_str().unwrap())
                    .unwrap();
            if !String::from_utf8_lossy(&auth_resp).contains(MATCHING_ID) {
                json!({
                    "header": { "functionExecutionStatus": {
                        "status": "Failed",
                        "statusCodeData": { "subjectCode": "8.2.6", "reasonCode": "3.8", "message": "MatchingID refused" }
                    }}
                })
            } else {
                let tx_bytes = decode_hex(payload["transactionId"].as_str().unwrap());
                let mut meta_inner = Vec::new();
                push_tlv(&mut meta_inner, &[0x5A], &gsm_bcd_encode_iccid(NEW_ICCID).unwrap());
                push_tlv(&mut meta_inner, &[0x91], b"Vodafone UK");
                push_tlv(&mut meta_inner, &[0x92], b"VOXI Travel");
                let meta = wrap_tlv(&[0xBF, 0x25], &meta_inner);

                let mut signed2_inner = Vec::new();
                push_tlv(&mut signed2_inner, &[0x80], &tx_bytes);
                push_tlv(&mut signed2_inner, &[0x01], &[0xFF]);
                let smdp_signed2 = wrap_tlv(&[0x30], &signed2_inner);
                let smdp_sig2 = wrap_tlv(&[0x5F, 0x37], &[0xBB; 64]);

                json!({
                    "header": ok_header,
                    "profileMetadata": Base64::encode_string(&meta),
                    "smdpSigned2": Base64::encode_string(&smdp_signed2),
                    "smdpSignature2": Base64::encode_string(&smdp_sig2),
                    "smdpCertificate": Base64::encode_string(&leaf_cert),
                })
            }
        }
        "/gsma/rsp2/es9plus/cancelSession" => {
            let cancel_der =
                Base64::decode_vec(payload["cancelSessionResponse"].as_str().unwrap()).unwrap();
            state.lock().unwrap().canceled_reasons.push(*cancel_der.last().unwrap());
            return Ok(Response::builder().status(StatusCode::NO_CONTENT).body(Full::new(Bytes::new())).unwrap());
        }
        "/gsma/rsp2/es9plus/getBoundProfilePackage" => {
            let tx_bytes = decode_hex(payload["transactionId"].as_str().unwrap());
            let prep_der =
                Base64::decode_vec(payload["prepareDownloadResponse"].as_str().unwrap()).unwrap();
            let want_hash = compute_confirmation_code_hash(CONFIRM_CODE, &tx_bytes);
            if !prep_der.windows(32).any(|w| w == want_hash) {
                json!({
                    "header": { "functionExecutionStatus": {
                        "status": "Failed",
                        "statusCodeData": { "subjectCode": "8.2.7", "reasonCode": "1.2", "message": "Confirmation code mismatch" }
                    }}
                })
            } else {
                let paused = state.lock().unwrap().pause_download.take();
                if let Some(resume) = paused {
                    resume.await.unwrap();
                }
                state.lock().unwrap().installed_count += 1;
                let bf23 = wrap_tlv(&[0xBF, 0x23], &[0x10, 0x20, 0x30]);
                let a0 = wrap_tlv(&[0xA0], &[0x87, 0x02, 0xCA, 0xFE]);
                let a1 = wrap_tlv(&[0xA1], &[wrap_tlv(&[0x88], b"VOXI-META-1"), wrap_tlv(&[0x88], b"VOXI-META-2")].concat());
                let a3 = wrap_tlv(&[0xA3], &[wrap_tlv(&[0x86], &[0xA1; 320]), wrap_tlv(&[0x86], &[0xA2; 320]), wrap_tlv(&[0x86], &[0xA3; 180])].concat());
                let bpp = wrap_tlv(&[0xBF, 0x36], &[bf23, a0, a1, a3].concat());
                json!({ "header": ok_header, "boundProfilePackage": Base64::encode_string(&bpp) })
            }
        }
        "/gsma/rsp2/es9plus/handleNotification" => {
            let notif = Base64::decode_vec(payload["pendingNotification"].as_str().unwrap()).unwrap();
            state.lock().unwrap().notifications.push(notif);
            return Ok(Response::builder().status(StatusCode::NO_CONTENT).body(Full::new(Bytes::new())).unwrap());
        }
        other => panic!("unexpected ES9+ endpoint {other}"),
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&resp_json).unwrap())))
        .unwrap())
}

/* ------------------------------------------------------------------ SOCKS5 Router */

async fn spawn_smdp_socks5(smdp_ip_target: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hello = [0u8; 2];
                if client.read_exact(&mut hello).await.is_err() || hello[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; usize::from(hello[1])];
                let _ = client.read_exact(&mut methods).await;
                let _ = client.write_all(&[5, 0]).await;

                let mut head = [0u8; 4];
                if client.read_exact(&mut head).await.is_err() || head[1] != 1 {
                    return;
                }
                let dest = match head[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        let _ = client.read_exact(&mut ip).await;
                        let mut p = [0u8; 2];
                        let _ = client.read_exact(&mut p).await;
                        SocketAddr::from((ip, u16::from_be_bytes(p)))
                    }
                    3 => {
                        let n = usize::from(client.read_u8().await.unwrap_or(0));
                        let mut host = vec![0u8; n];
                        let _ = client.read_exact(&mut host).await;
                        let mut p = [0u8; 2];
                        let _ = client.read_exact(&mut p).await;
                        let port = u16::from_be_bytes(p);
                        let host_str = String::from_utf8_lossy(&host);
                        if host_str == SMDP_HOST {
                            SocketAddr::new(smdp_ip_target.ip(), port)
                        } else {
                            format!("{host_str}:{port}").parse().unwrap()
                        }
                    }
                    _ => return,
                };
                let Ok(mut upstream) = TcpStream::connect(dest).await else {
                    let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    addr
}

/* ------------------------------------------------------------------ Virtual SGP.22 eUICC */

#[derive(Clone)]
struct VirtualProfile {
    iccid: String,
    provider: String,
    profile_name: String,
    nickname: String,
    enabled: bool,
}

struct VirtualEuicc {
    smdp_authority: String,
    profiles: Vec<VirtualProfile>,
    refuse_delete: bool,
    refuse_switch: bool,
    awaiting_profile_ready: bool,
    store_buf: Vec<u8>,
    bpp_segments_seen: usize,
    last_matching_id: String,
    last_cc_hash: Vec<u8>,
    // `(seq, event_bit: 0=install, 1=enable, 3=delete, iccid)`
    notifications: Vec<(u8, u8, String)>,
    next_notif_seq: u8,
}

impl VirtualEuicc {
    fn new(smdp_authority: String) -> Self {
        Self {
            smdp_authority,
            refuse_delete: false,
            refuse_switch: false,
            awaiting_profile_ready: false,
            profiles: vec![VirtualProfile {
                iccid: HOME_ICCID.into(),
                provider: "Vodafone UK".into(),
                profile_name: "UK Primary".into(),
                nickname: String::new(),
                enabled: true,
            }],
            store_buf: Vec::new(),
            bpp_segments_seen: 0,
            last_matching_id: String::new(),
            last_cc_hash: Vec::new(),
            // Pre-populate an `Enable` notification (`event_bit = 1`) to verify our LPA leaves
            // line-switching `enable` notifications alone!
            notifications: vec![(1, 1, HOME_ICCID.into())],
            next_notif_seq: 1,
        }
    }

    fn active_iccid(&self) -> Option<&str> {
        self.profiles
            .iter()
            .find(|p| p.enabled)
            .map(|p| p.iccid.as_str())
    }

    fn push_notification(&mut self, event_bit: u8, iccid: &str) {
        self.next_notif_seq += 1;
        self.notifications
            .push((self.next_notif_seq, event_bit, iccid.to_string()));
    }

    fn handle_apdu(&mut self, apdu: &[u8]) -> Vec<u8> {
        let ok = |mut body: Vec<u8>| {
            body.extend_from_slice(&[0x90, 0x00]);
            body
        };
        if apdu.len() < 4 {
            return vec![0x6F, 0x00];
        }
        let (cla, ins, p1, p2) = (apdu[0], apdu[1], apdu[2], apdu[3]);
        // MANAGE CHANNEL
        if ins == 0x70 {
            return if p1 == 0x00 {
                ok(vec![0x01])
            } else {
                ok(Vec::new())
            };
        }
        // SELECT by AID
        if ins == 0xA4 && p1 == 0x04 {
            let lc = usize::from(*apdu.get(4).unwrap_or(&0));
            let aid = apdu.get(5..5 + lc).unwrap_or(&[]);
            return if aid == ISD_R_AID {
                self.store_buf.clear();
                self.bpp_segments_seen = 0;
                ok(Vec::new())
            } else {
                vec![0x6A, 0x82]
            };
        }
        // GlobalPlatform STORE DATA (`80/81 E2 11/91 <seq> <Lc> <data>`)
        if (cla & 0xFC) == 0x80 && ins == 0xE2 {
            let lc = usize::from(*apdu.get(4).unwrap_or(&0));
            let chunk = apdu.get(5..5 + lc).unwrap_or(&[]);
            if p2 == 0 {
                self.store_buf.clear();
            }
            self.store_buf.extend_from_slice(chunk);
            if p1 == 0x11 {
                return ok(Vec::new());
            }
            let cmd = std::mem::take(&mut self.store_buf);
            return ok(self.handle_es10(&cmd));
        }
        // GET RESPONSE
        if ins == 0xC0 {
            return ok(Vec::new());
        }
        vec![0x6D, 0x00]
    }

    fn handle_es10(&mut self, cmd: &[u8]) -> Vec<u8> {
        // Segmented BPP (`BF36+BF23`, `A0`, `A1` header, `88`s, `A3` header, `86`s)
        if cmd.starts_with(&[0xBF, 0x36]) {
            self.bpp_segments_seen = 1;
            return Vec::new();
        }
        if self.bpp_segments_seen > 0
            && matches!(cmd.first().copied(), Some(0xA0 | 0xA1 | 0x88 | 0xA2 | 0xA3 | 0x86))
        {
            self.bpp_segments_seen += 1;
            // Our Mock SM-DP+ sends:
            // 1: BF36+BF23, 2: A0, 3: A1 hdr, 4: 88#1, 5: 88#2, 6: A3 hdr, 7: 86#1, 8: 86#2, 9: 86#3
            if self.bpp_segments_seen < 9 {
                return Vec::new();
            }
            self.bpp_segments_seen = 0;
            self.profiles.push(VirtualProfile {
                iccid: NEW_ICCID.into(),
                provider: "Vodafone UK".into(),
                profile_name: "VOXI Travel".into(),
                nickname: String::new(),
                enabled: false,
            });
            self.push_notification(0, NEW_ICCID);
            let a2 = wrap_tlv(&[0xA2], &wrap_tlv(&[0xA0], &[]));
            return wrap_tlv(&[0xBF, 0x37], &wrap_tlv(&[0xBF, 0x27], &a2));
        }

        let Some(outer) = next_tlv(cmd) else { return Vec::new() };
        let (tag, body) = (outer.tag, outer.value);
        match tag {
            [0xBF, 0x3E] => wrap_tlv(&[0xBF, 0x3E], &wrap_tlv(&[0x5A], &TEST_EID)),
            [0xBF, 0x2D] => {
                let mut entries = Vec::new();
                for p in &self.profiles {
                    let mut fields = Vec::new();
                    push_tlv(&mut fields, &[0x5A], &gsm_bcd_encode_iccid(&p.iccid).unwrap());
                    push_tlv(&mut fields, &[0x9F, 0x70], &[u8::from(p.enabled)]);
                    if !p.nickname.is_empty() {
                        push_tlv(&mut fields, &[0x90], p.nickname.as_bytes());
                    }
                    push_tlv(&mut fields, &[0x91], p.provider.as_bytes());
                    push_tlv(&mut fields, &[0x92], p.profile_name.as_bytes());
                    push_tlv(&mut entries, &[0xE3], &fields);
                }
                wrap_tlv(&[0xBF, 0x2D], &wrap_tlv(&[0xA0], &entries))
            }
            [0xBF, 0x20] => {
                let mut inner = Vec::new();
                push_tlv(&mut inner, &[0x82], &[0x02, 0x02, 0x00]);
                push_tlv(&mut inner, &[0xA9], &wrap_tlv(&[0x04], &TEST_CI_PKID));
                push_tlv(&mut inner, &[0xAA], &wrap_tlv(&[0x04], &TEST_CI_PKID));
                wrap_tlv(&[0xBF, 0x20], &inner)
            }
            [0xBF, 0x2E] => wrap_tlv(&[0xBF, 0x2E], &wrap_tlv(&[0x80], &[0x55; 16])),
            [0xBF, 0x38] => {
                let signed = next_tlv(body).unwrap();
                let signature = next_tlv(signed.rest).unwrap();
                let ci_key = next_tlv(signature.rest).unwrap();
                assert_eq!(ci_key.tag, [0x04]);
                assert_eq!(ci_key.value, TEST_CI_PKID);
                self.last_matching_id = String::from_utf8_lossy(body).into_owned();
                wrap_tlv(&[0xBF, 0x38], &wrap_tlv(&[0xA0], &wrap_tlv(&[0x80], self.last_matching_id.as_bytes())))
            }
            [0xBF, 0x41] => {
                let reason = *body.last().unwrap_or(&0xFF);
                wrap_tlv(&[0xBF, 0x41], &wrap_tlv(&[0xA0], &wrap_tlv(&[0x81], &[reason])))
            }
            [0xBF, 0x21] => {
                self.last_cc_hash.clear();
                let mut cur = body;
                while let Some(child) = next_tlv(cur) {
                    cur = child.rest;
                    if child.tag == [0x04] && child.value.len() == 32 {
                        self.last_cc_hash = child.value.to_vec();
                    }
                }
                wrap_tlv(&[0xBF, 0x21], &wrap_tlv(&[0xA0], &wrap_tlv(&[0x04], &self.last_cc_hash)))
            }
            [0xBF, 0x29] => {
                let (mut iccid, mut nick, mut cur) = (String::new(), String::new(), body);
                while let Some(child) = next_tlv(cur) {
                    cur = child.rest;
                    if child.tag == [0x5A] {
                        iccid = bcd_decode(child.value);
                    } else if child.tag == [0x90] {
                        nick = String::from_utf8_lossy(child.value).into_owned();
                    }
                }
                let code = match self.profiles.iter_mut().find(|p| p.iccid == iccid) {
                    Some(p) => { p.nickname = nick; 0x00 }
                    None => 0x01,
                };
                wrap_tlv(&[0xBF, 0x29], &wrap_tlv(&[0x80], &[code]))
            }
            [0xBF, 0x31] => {
                if self.refuse_switch {
                    return wrap_tlv(tag, &wrap_tlv(&[0x80], &[5]));
                }
                let iccid = extract_nested_iccid(body);
                let code = if self.profiles.iter().any(|p| p.iccid == iccid) {
                    for p in &mut self.profiles { p.enabled = p.iccid == iccid; }
                    self.awaiting_profile_ready = true;
                    0x00
                } else {
                    0x01
                };
                wrap_tlv(&[0xBF, 0x31], &wrap_tlv(&[0x80], &[code]))
            }
            [0xBF, 0x32] => {
                let iccid = extract_nested_iccid(body);
                let code = match self.profiles.iter_mut().find(|p| p.iccid == iccid) {
                    Some(p) => { p.enabled = false; 0x00 }
                    None => 0x01,
                };
                wrap_tlv(&[0xBF, 0x32], &wrap_tlv(&[0x80], &[code]))
            }
            [0xBF, 0x33] => {
                let iccid = next_tlv(body).filter(|t| t.tag == [0x5A]).map(|t| bcd_decode(t.value)).unwrap_or_default();
                let code = match self.profiles.iter().position(|p| p.iccid == iccid) {
                    None => 0x01,
                    Some(idx) if self.profiles[idx].enabled => 0x02,
                    Some(_) if self.refuse_delete => 0x03,
                    Some(idx) => {
                        self.profiles.remove(idx);
                        self.push_notification(3, &iccid);
                        0x00
                    }
                };
                wrap_tlv(&[0xBF, 0x33], &wrap_tlv(&[0x80], &[code]))
            }
            [0xBF, 0x28] => {
                let mut list = Vec::new();
                for &(seq, ev_bit, ref iccid) in &self.notifications {
                    let mut meta = Vec::new();
                    push_tlv(&mut meta, &[0x80], &[seq]);
                    push_tlv(&mut meta, &[0x81], &[0x04, 0x80 >> ev_bit]);
                    push_tlv(&mut meta, &[0x0C], self.smdp_authority.as_bytes());
                    push_tlv(&mut meta, &[0x5A], &gsm_bcd_encode_iccid(iccid).unwrap());
                    push_tlv(&mut list, &[0xBF, 0x2F], &meta);
                }
                wrap_tlv(&[0xBF, 0x28], &wrap_tlv(&[0xA0], &list))
            }
            [0xBF, 0x2B] => {
                let want_seq = next_tlv(body)
                    .filter(|t| t.tag == [0xA0])
                    .and_then(|a0| next_tlv(a0.value).filter(|t| t.tag == [0x80]))
                    .and_then(|s| s.value.first().copied());
                let mut list = Vec::new();
                for &(seq, ev_bit, ref iccid) in &self.notifications {
                    if want_seq.is_some_and(|w| w != seq) {
                        continue;
                    }
                    let mut meta = Vec::new();
                    push_tlv(&mut meta, &[0x80], &[seq]);
                    push_tlv(&mut meta, &[0x81], &[0x04, 0x80 >> ev_bit]);
                    push_tlv(&mut meta, &[0x0C], self.smdp_authority.as_bytes());
                    push_tlv(&mut meta, &[0x5A], &gsm_bcd_encode_iccid(iccid).unwrap());
                    list.extend_from_slice(&wrap_tlv(&[0x30], &wrap_tlv(&[0xBF, 0x2F], &meta)));
                }
                let inner_tag = if list.is_empty() { [0x81] } else { [0xA0] };
                wrap_tlv(&[0xBF, 0x2B], &wrap_tlv(&inner_tag, &list))
            }
            [0xBF, 0x30] => {
                let seq = body.last().copied().unwrap_or(0);
                let before = self.notifications.len();
                self.notifications.retain(|(s, _, _)| *s != seq);
                wrap_tlv(&[0xBF, 0x30], &wrap_tlv(&[0x80], &[u8::from(self.notifications.len() == before)]))
            }
            _ => Vec::new(),
        }
    }
}

fn extract_nested_iccid(body: &[u8]) -> String {
    next_tlv(body)
        .filter(|t| t.tag == [0xA0])
        .and_then(|a0| next_tlv(a0.value).filter(|t| t.tag == [0x5A]))
        .map(|bcd| bcd_decode(bcd.value))
        .unwrap_or_default()
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
    clean
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

async fn spawn_virtual_euicc_modem(
    sock_path: &std::path::Path,
    euicc: Arc<Mutex<VirtualEuicc>>,
) {
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path).unwrap();
    tokio::spawn(async move {
        let mut radio_flight = true;
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let Ok(n) = stream.read(&mut buf).await else {
                continue;
            };
            let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
            let reply = if cmd == "AT" || cmd.starts_with("ATE") || cmd.starts_with("AT+CMEE") {
                "\r\nOK\r\n".to_string()
            } else if cmd == "AT+CFUN?" {
                format!("\r\n+CFUN: {}\r\n\r\nOK\r\n", if radio_flight { 4 } else { 1 })
            } else if cmd == "AT+CFUN=4" || cmd == "AT+CFUN=0" {
                radio_flight = cmd == "AT+CFUN=4";
                "\r\nOK\r\n".to_string()
            } else if cmd == "AT+CFUN=1" {
                radio_flight = false;
                "\r\nOK\r\n".to_string()
            } else if cmd == "AT+CPIN?" {
                "\r\n+CPIN: READY\r\n\r\nOK\r\n".to_string()
            } else if cmd == "AT+CGMI" {
                "\r\nTelrioTest\r\n\r\nOK\r\n".to_string()
            } else if cmd == "AT+CGMM" {
                "\r\neUICC-Stick\r\n\r\nOK\r\n".to_string()
            } else if cmd == "AT+CGSN" {
                "\r\n352906110099881\r\n\r\nOK\r\n".to_string()
            } else if cmd.starts_with("AT+CRSM=176,12258") {
                let bcd = {
                    let st = euicc.lock().unwrap();
                    st.active_iccid()
                        .and_then(|id| gsm_bcd_encode_iccid(id).ok())
                };
                match bcd {
                    Some(b) => format!("\r\n+CRSM: 144,0,{}\r\n\r\nOK\r\n", encode_hex_upper(&b)),
                    None => "\r\n+CME ERROR: 22\r\n".to_string(),
                }
            } else if cmd == "AT+CIMI" {
                // Confirm a switch to the modem, but leave the virtual subscriber without
                // IMS service. No live ePDG lookup or registration should hold the SIM lease.
                if std::mem::take(&mut euicc.lock().unwrap().awaiting_profile_ready) {
                    "\r\n234159000000111\r\n\r\nOK\r\n".to_string()
                } else {
                    "\r\n+CME ERROR: 10\r\n".to_string()
                }
            } else if cmd.starts_with("AT+CCHO=") {
                "\r\n+CME ERROR: 3\r\n".to_string()
            } else if let Some(rest) = cmd.strip_prefix("AT+CSIM=") {
                let hex_part = rest
                    .split_once(',')
                    .map(|(_, q)| q.trim_matches('"'))
                    .unwrap_or("");
                let apdu = decode_hex(hex_part);
                let out = euicc.lock().unwrap().handle_apdu(&apdu);
                let hex_out = encode_hex_upper(&out);
                format!("\r\n+CSIM: {},\"{hex_out}\"\r\n\r\nOK\r\n", hex_out.len())
            } else {
                "\r\nOK\r\n".to_string()
            };
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
}

/* ------------------------------------------------------------------ Full-Stack E2E Test */

#[tokio::test]
async fn full_stack_sgp22_preview_postponed_segmented_install_rename_and_delete_enabled_profile() {
    let (smdp_addr, gsma_root_der, smdp_state) = spawn_mock_smdp().await;
    telrio_tls::trust_also(&gsma_root_der);
    let socks_addr = spawn_smdp_socks5(smdp_addr).await;

    let tmp = std::env::temp_dir().join(format!(
        "telrio-esim-e2e-{}-{}",
        std::process::id(),
        telrio_proto::random_nonzero_u64()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock_path = tmp.join("euicc.sock");
    let smdp_authority = format!("{SMDP_HOST}:{}", smdp_addr.port());
    let euicc = Arc::new(Mutex::new(VirtualEuicc::new(smdp_authority.clone())));
    spawn_virtual_euicc_modem(&sock_path, Arc::clone(&euicc)).await;

    // 1. Start Hub
    let hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: tmp.join("hub"),
        bind: "127.0.0.1:0".parse().unwrap(),
        agent_secret: "esim-agent-sec".into(),
        client_token: "esim-client-tok".into(),
        apns: None,
        demo_mode: false,
        stun: None,
        upgrades: None,
    })
    .await
    .unwrap();
    let hub_addr = hub.addr;

    // 2. Start real `telrio-node` routed through the SOCKS5 proxy
    let (stop_tx, stop_rx) = watch::channel(false);
    let node_cfg = NodeConfig {
        node_id: "euicc-stick-01".into(),
        hub: HubEndpoint::from(hub_addr),
        secret: "esim-agent-sec".into(),
        socks5_addr: Some(("127.0.0.1".into(), socks_addr.port())),
        ims: EngineConfig {
            modem_spec: format!("at-unix:{}", sock_path.display()),
            modem_lock: String::new(),
            state_dir: tmp.join("node"),
            home_iccid: HOME_ICCID.into(),
            iccids: vec![HOME_ICCID.into()],
            allow_private_es9p: true,
            ..EngineConfig::default()
        },
        upgrades: None,
    };
    let node_task = tokio::spawn(run_node(node_cfg, stop_rx));

    // 3. Connect `TelrioClient`
    let client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(tmp.join("client")),
        ClientPlatform::Ios,
    );
    client.connect(
        HubEndpoint::from(hub_addr),
        "esim-client-tok",
        Some("Test iPhone"),
    );

    // Wait for `euicc-stick-01` to appear online with its initial `CardSlot::Euicc`
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let _ = client.drain_events();
        let snap = client.snapshot();
        if let Some(dev) = snap.devices.iter().find(|d| d.device_id == "euicc-stick-01" && d.online)
        {
            let proj = project_cards(dev);
            if proj.is_euicc && proj.cards.len() == 1 {
                assert_eq!(
                    proj.euicc_eid.as_deref(),
                    Some("89049032000001000000000000000077")
                );
                assert_eq!(proj.cards[0].iccid, HOME_ICCID);
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for eUICC discovery"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let valid_code = format!("LPA:1${smdp_authority}${MATCHING_ID}");

    // 4. Stage 1: PreviewEsim -> authenticates over SOCKS5 + TLS 1.2 + critical-policy GSMA root,
    //    advances `ClientState.esim_add` directly to `EsimAddStage::Confirm`, and immediately
    //    releases the SM-DP+ session with `Postponed (0x01)`!
    let wrong = valid_code.replace(MATCHING_ID, "WRONG-ID");
    let refused = client.preview_esim("euicc-stick-01", &wrong, "");
    assert_eq!(
        wait_for_feedback(&client, refused, CommandKind::Esim).await,
        (false, "esim_code_refused".into())
    );
    assert_eq!(smdp_state.lock().unwrap().canceled_reasons, [1]);
    let preview_req = client.preview_esim("euicc-stick-01", &valid_code, "");
    let (prev_ok, prev_msg) =
        wait_for_feedback(&client, preview_req, CommandKind::Esim).await;
    assert!(prev_ok, "PreviewEsim failed: {prev_msg}");
    let esim_add = client
        .snapshot()
        .esim_add
        .expect("esim_add must transition to Confirm");
    assert_eq!(esim_add.stage, EsimAddStage::Confirm);
    assert!(esim_add.smdp.is_empty() && esim_add.matching_code.is_empty());
    let preview = esim_add.preview.expect("ProjectedEsimPreview present");
    assert_eq!(preview.provider, "Vodafone UK");
    assert_eq!(preview.profile_name, "VOXI Travel");
    assert_eq!(preview.iccid, NEW_ICCID);
    assert!(preview.confirmation_code_required);
    assert_eq!(
        smdp_state.lock().unwrap().canceled_reasons,
        vec![0x01, 0x01],
        "PreviewEsim must release session with Postponed (1), never EndUserRejection (0)"
    );

    // 5. Missing confirmation code -> rejected cleanly by `telrio-core` before burning a second
    //    SM-DP+ round trip, keeping `esim_add` in `Confirm` so the user can enter the code!
    let missing_cc_req = client.install_esim("euicc-stick-01", None);
    let (ok, msg) = wait_for_feedback(&client, missing_cc_req, CommandKind::Esim).await;
    assert!(!ok);
    assert_eq!(msg, "confirmation_code_required");
    assert_eq!(
        client.snapshot().esim_add.as_ref().map(|a| a.stage),
        Some(EsimAddStage::Confirm)
    );

    // 6. Full InstallEsim with confirmation code -> segmented BPP written + HTTP 204 Install
    //    notification delivered + `esim_add` automatically closes!
    let wrong_cc = client.install_esim("euicc-stick-01", Some("000000"));
    assert_eq!(
        wait_for_feedback(&client, wrong_cc, CommandKind::Esim).await,
        (false, "esim_wrong_confirmation_code".into())
    );
    assert_eq!(smdp_state.lock().unwrap().canceled_reasons, [1, 1, 1]);
    assert_eq!(smdp_state.lock().unwrap().installed_count, 0);
    let (resume, pause) = tokio::sync::oneshot::channel();
    smdp_state.lock().unwrap().pause_download = Some(pause);
    let install_req = client.install_esim("euicc-stick-01", Some(CONFIRM_CODE));
    tokio::time::timeout(Duration::from_secs(8), async {
        while smdp_state.lock().unwrap().pause_download.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("download request reached the mock carrier");
    let switch = client.switch_esim("euicc-stick-01", HOME_ICCID);
    assert_eq!(
        wait_for_feedback(&client, switch, CommandKind::CardConfig).await,
        (false, "euicc_busy".into())
    );
    assert_eq!(client.snapshot().esim_add.unwrap().stage, EsimAddStage::Installing);
    resume.send(()).unwrap();
    let (ok, _) = wait_for_feedback(&client, install_req, CommandKind::Esim).await;
    assert!(ok, "InstallEsim failed");
    assert!(
        client.snapshot().esim_add.is_none(),
        "esim_add must auto-close once InstallEsim succeeds"
    );

    let snap = client.snapshot();
    let dev = snap
        .devices
        .iter()
        .find(|d| d.device_id == "euicc-stick-01")
        .unwrap();
    assert!(dev.esim_install.is_none(), "esim_install must return to None");
    let proj = project_cards(dev);
    assert_eq!(proj.cards.len(), 2);
    assert!(proj.cards.iter().any(|c| c.iccid == NEW_ICCID && c.name == "VOXI Travel"));
    assert_eq!(smdp_state.lock().unwrap().notifications.len(), 1);
    assert_eq!(
        euicc.lock().unwrap().notifications.len(),
        0,
        "Install notification delivered & removed, and local Enable switch notification purged from card without sending to SM-DP+"
    );

    // 7. RenameEsim (set custom UTF-8 nickname, then clear back to carrier default)
    let ren_req = client.rename_esim("euicc-stick-01", NEW_ICCID, "英国备用号");
    let (ok, _) = wait_for_feedback(&client, ren_req, CommandKind::Esim).await;
    assert!(ok);
    let proj = project_cards(
        client
            .snapshot()
            .devices
            .iter()
            .find(|d| d.device_id == "euicc-stick-01")
            .unwrap(),
    );
    let row = proj.cards.iter().find(|c| c.iccid == NEW_ICCID).unwrap();
    assert_eq!(row.name, "英国备用号");
    assert_eq!(row.nickname, "英国备用号");
    assert_eq!(row.default_name, "VOXI Travel");

    let clr_req = client.rename_esim("euicc-stick-01", NEW_ICCID, "   ");
    let (ok, _) = wait_for_feedback(&client, clr_req, CommandKind::Esim).await;
    assert!(ok);
    let proj = project_cards(
        client
            .snapshot()
            .devices
            .iter()
            .find(|d| d.device_id == "euicc-stick-01")
            .unwrap(),
    );
    let row = proj.cards.iter().find(|c| c.iccid == NEW_ICCID).unwrap();
    assert_eq!(row.name, "VOXI Travel");
    assert_eq!(row.nickname, "");

    // A refusal comes after the card has temporarily enabled the other profile.
    let settings = tmp.join("node/engine-state.json");
    let before = std::fs::read(&settings).unwrap();
    euicc.lock().unwrap().refuse_switch = true;
    let switch = client.switch_esim("euicc-stick-01", NEW_ICCID);
    assert!(!wait_for_feedback(&client, switch, CommandKind::CardConfig).await.0);
    assert_eq!(client.snapshot().devices[0].home_iccid, HOME_ICCID);
    assert_eq!(std::fs::read(&settings).unwrap(), before);
    euicc.lock().unwrap().refuse_switch = false;
    euicc.lock().unwrap().refuse_delete = true;
    let refused = client.delete_esim("euicc-stick-01", HOME_ICCID);
    assert_eq!(
        wait_for_feedback(&client, refused, CommandKind::Esim).await,
        (false, "esim_delete_disallowed".into())
    );
    assert_eq!(euicc.lock().unwrap().active_iccid(), Some(HOME_ICCID));
    assert_eq!(std::fs::read(&settings).unwrap(), before);
    let snap = client.snapshot();
    assert_eq!(snap.devices[0].home_iccid, HOME_ICCID);
    assert!(snap.devices[0].lines.iter().any(|line| line.iccid == HOME_ICCID));
    euicc.lock().unwrap().refuse_delete = false;

    // 8. DeleteEsim on the CURRENTLY ENABLED home profile (`HOME_ICCID`) -> node switches card to
    //    `NEW_ICCID` first, deletes `HOME_ICCID`, and delivers `Delete` notification (`204 No Content`)!
    let del_req = client.delete_esim("euicc-stick-01", HOME_ICCID);
    let (ok, err_msg) = wait_for_feedback(&client, del_req, CommandKind::Esim).await;
    assert!(ok, "DeleteEsim failed: {err_msg}");

    let snap = client.snapshot();
    let dev = snap
        .devices
        .iter()
        .find(|d| d.device_id == "euicc-stick-01")
        .unwrap();
    let proj = project_cards(dev);
    assert_eq!(proj.cards.len(), 1);
    assert_eq!(proj.cards[0].iccid, NEW_ICCID);
    assert!(proj.cards[0].is_current);
    assert_eq!(dev.home_iccid, NEW_ICCID);
    assert_eq!(
        smdp_state.lock().unwrap().notifications.len(),
        2,
        "both Install and Delete notifications must reach SM-DP+ handleNotification"
    );

    // Remove the last profile. A freshly installed profile has no active EF_ICCID yet.
    let delete = client.delete_esim("euicc-stick-01", NEW_ICCID);
    assert!(wait_for_feedback(&client, delete, CommandKind::Esim).await.0);
    assert!(client.snapshot().devices[0].card_slot.profiles().is_empty());
    assert!(client.snapshot().devices[0].home_iccid.is_empty());
    let preview = client.preview_esim("euicc-stick-01", &valid_code, "");
    assert!(wait_for_feedback(&client, preview, CommandKind::Esim).await.0);
    let install = client.install_esim("euicc-stick-01", Some(CONFIRM_CODE));
    assert!(wait_for_feedback(&client, install, CommandKind::Esim).await.0);
    assert_eq!(euicc.lock().unwrap().active_iccid(), None);
    let switch = client.switch_esim("euicc-stick-01", NEW_ICCID);
    let (ok, message) = wait_for_feedback(&client, switch, CommandKind::CardConfig).await;
    assert!(ok, "enabling the first profile: {message}");
    assert_eq!(euicc.lock().unwrap().active_iccid(), Some(NEW_ICCID));
    assert_eq!(client.snapshot().devices[0].home_iccid, NEW_ICCID);

    client.shutdown();
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), node_task).await;
    hub.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

async fn wait_for_feedback(
    client: &TelrioClient,
    want_req: u64,
    want_kind: CommandKind,
) -> (bool, String) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        for event in client.drain_events() {
            if let ClientEvent::CommandFeedback { req_id, kind, ok, message } = event {
                if req_id == want_req {
                    assert_eq!(kind, want_kind);
                    return (ok, message);
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {want_kind:?} request {want_req}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
