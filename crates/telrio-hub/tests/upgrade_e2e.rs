//! Upgrades, end to end: per-component releases published on a server of the tests' own, and
//! apps, a hub and nodes that find their own track there and become it without disturbing
//! unchanged components; what keeps one of them from it; and mirror failover.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use telrio_core::{
    project_cards, ClientEvent, ConnectionState, HubEndpoint, SoftwareAction, SoftwareTone,
    TelrioClient,
};
use telrio_hub::hub::{BoundHub, HubRuntime, HubServerConfig};
use telrio_node::{
    run_node, run_node_with_harness, test_engine_harness, EngineConfig, EngineHarness, NodeConfig,
    NodeEnd,
};
use telrio_proto::release::{
    self, component_of_target, Package, Release, ReleaseManifest, ReleaseSource, SemVer,
    Sha256Digest, UpdateFailure, UpdateStage, UpdateStatus, Upgrades,
};
use telrio_proto::{
    ActiveCallInfo, CallDirection, CallPhase, ClientPlatform, LineAccess, LineStage, LinkTiming,
    SimLineStatus,
};
use telrio_tls::https;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::der::{asn1::Ia5String, Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;

const SECRET: &str = "the nodes' secret";
const TOKEN: &str = "the clients' token";
const NOTES: &str = "Nodes are upgraded through their hub";
const CURRENT: SemVer = SemVer::new(0, 1, 2);

fn next() -> SemVer {
    SemVer::new(CURRENT.major, CURRENT.minor + 1, 0)
}

fn newer() -> Option<Release> {
    Some(Release {
        version: next(),
        notes: NOTES.into(),
    })
}

fn package_file(target: &str) -> String {
    format!("telrio-{target}")
}

/// Reads the projected `UpdateStatus` of `device_id` from `client`.
fn node_update(client: &TelrioClient, device_id: &str) -> UpdateStatus {
    let devices = client.snapshot().devices;
    let device = devices.iter().find(|device| device.device_id == device_id);
    device
        .map(|device| device.update.clone())
        .unwrap_or_default()
}

/// A program of a release, as far as an upgrade cares what one is: it says which version it
/// is when asked. Long enough to go to a node in a good many frames.
fn program(name: &str, version: SemVer) -> Vec<u8> {
    let mut program = format!("#!/bin/sh\necho {name} {version}\nexit 0\n#").into_bytes();
    program.resize(330_000, b'#');
    program
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "telrio-upgrade-{name}-{}",
        telrio_proto::random_nonzero_u64()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A file a program runs from, as far as the tests are concerned: there to be replaced.
fn installed(dir: &Path, name: &str) -> PathBuf {
    let exe = dir.join(name).join(name);
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, b"the program that runs").unwrap();
    exe
}

async fn until(what: &str, holds: impl FnMut() -> bool) {
    until_within(Duration::from_secs(15), what, holds).await;
}

async fn until_within(limit: Duration, what: &str, mut holds: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !holds() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/* ------------------------------------------------------------------ where releases are published */

/// Mock GitHub-layout HTTPS release server supporting `/latest/download/manifest.json`
/// and `/download/<tag>/<file>` with 302 redirects and chunked/identity transfers.
#[derive(Default)]
struct Releases {
    /// `https://localhost:<port>`: the place, as a program is told of it.
    at: String,
    manifest: Mutex<Option<String>>,
    packages: Mutex<HashMap<String, Vec<u8>>>,
    /// How often each store item (`manifest.json` or `telrio-<target>`) was asked for.
    asked: Mutex<HashMap<String, usize>>,
    /// The next package goes out with a byte of it changed.
    damage_next: AtomicBool,
    hold_manifest_ms: AtomicU64,
}

impl Releases {
    fn source(&self, key: &SigningKey) -> ReleaseSource {
        ReleaseSource {
            at: vec![self.at.clone()],
            key: release::public_key(key),
        }
    }

    /// Publish a unified snapshot release under `tag`.
    fn publish_snapshot(
        &self,
        key: &SigningKey,
        tag: &str,
        components: &[(&str, SemVer, &str)],
        packages: &[(String, &[u8])],
    ) {
        let manifest = ReleaseManifest {
            tag: tag.into(),
            components: components
                .iter()
                .map(|&(name, version, notes)| {
                    (
                        name.to_string(),
                        Release {
                            version,
                            notes: notes.into(),
                        },
                    )
                })
                .collect(),
            packages: packages
                .iter()
                .map(|(target, bytes)| {
                    let file = package_file(target);
                    let package = Package {
                        file,
                        size: bytes.len() as u64,
                        sha256: Sha256Digest::of(bytes),
                    };
                    (target.clone(), package)
                })
                .collect(),
        };
        let mut published = self.packages.lock().unwrap();
        for (target, bytes) in packages {
            published.insert(format!("{tag}/{}", package_file(target)), bytes.to_vec());
        }
        *self.manifest.lock().unwrap() = Some(manifest.signed(key));
    }

    fn publish(&self, key: &SigningKey, packages: &[(String, &[u8])]) {
        let ver = next();
        let tag = format!("v{ver}");
        let mut comps: BTreeMap<&str, (SemVer, &str)> = BTreeMap::new();
        for (target, _) in packages {
            let comp = component_of_target(target).expect("valid target");
            comps.insert(comp, (ver, NOTES));
        }
        let components: Vec<_> = comps
            .into_iter()
            .map(|(c, (v, n))| (c, v, n))
            .collect();
        self.publish_snapshot(key, &tag, &components, packages);
    }

    fn asked(&self, name: &str) -> usize {
        self.asked.lock().unwrap().get(name).copied().unwrap_or(0)
    }

    /// The answer to a request for `path`.
    async fn answer(&self, path: &str) -> Vec<u8> {
        let not_found = || b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        let redirect = |to: String| {
            format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n").into_bytes()
        };
        if path == "/latest/download/manifest.json" {
            return redirect(format!("{}/store/manifest.json", self.at));
        }
        if let Some(asset_path) = path.strip_prefix("/download/") {
            if asset_path.contains('/') {
                return redirect(format!("/store/packages/{asset_path}"));
            }
            return not_found();
        }
        if path == "/store/manifest.json" {
            *self
                .asked
                .lock()
                .unwrap()
                .entry("manifest.json".into())
                .or_default() += 1;
            tokio::time::sleep(Duration::from_millis(
                self.hold_manifest_ms.load(Ordering::Acquire),
            ))
            .await;
            return match self.manifest.lock().unwrap().as_ref() {
                Some(manifest) => [b"HTTP/1.1 200 OK\r\n\r\n", manifest.as_bytes()].concat(),
                None => not_found(),
            };
        }
        let Some(asset_key) = path.strip_prefix("/store/packages/") else {
            return not_found();
        };
        let file_name = asset_key
            .split_once('/')
            .map_or(asset_key, |(_, file)| file);
        *self
            .asked
            .lock()
            .unwrap()
            .entry(file_name.to_string())
            .or_default() += 1;
        let Some(mut package) = self.packages.lock().unwrap().get(asset_key).cloned() else {
            return not_found();
        };
        if self.damage_next.swap(false, Ordering::AcqRel) {
            *package.last_mut().unwrap() ^= 0xff;
        }
        if file_name.starts_with("telrio-node-") {
            let mut chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for chunk in package.chunks(7001) {
                chunked.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                chunked.extend_from_slice(chunk);
                chunked.extend_from_slice(b"\r\n");
            }
            chunked.extend_from_slice(b"0\r\n\r\n");
            return chunked;
        }
        [
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                package.len()
            )
            .as_bytes(),
            &package,
        ]
        .concat()
    }
}

/// TLS as `localhost`, with a certificate of an authority the workspace's clients are told to
/// trust.
fn tls_as_localhost() -> TlsAcceptor {
    let spki = |key: &SigningKey| {
        let der = key.verifying_key().to_public_key_der().unwrap();
        SubjectPublicKeyInfoOwned::from_der(der.as_bytes()).unwrap()
    };
    let valid = || Validity::from_now(Duration::from_secs(3600)).unwrap();
    let authority_key = SigningKey::from_slice(&[0x71; 32]).unwrap();
    let authority_name = Name::from_str("CN=Telrio Release Test CA,O=Telrio,C=US").unwrap();
    let authority = profile::cabf::Root::new(false, authority_name.clone()).unwrap();
    let authority = CertificateBuilder::new(
        authority,
        SerialNumber::from(10u32),
        valid(),
        spki(&authority_key),
    )
    .unwrap()
    .build::<_, DerSignature>(&authority_key)
    .unwrap();
    telrio_tls::trust_also(&authority.to_der().unwrap());

    let key = SigningKey::from_slice(&[0x72; 32]).unwrap();
    let names = vec![GeneralName::DnsName(Ia5String::new("localhost").unwrap())];
    let server = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            Name::from_str("C=US").unwrap(),
            names.clone(),
        )
        .unwrap(),
        issuer: authority_name,
        client_auth: false,
    };
    let mut server =
        CertificateBuilder::new(server, SerialNumber::from(11u32), valid(), spki(&key)).unwrap();
    server.add_extension(&SubjectAltName(names)).unwrap();
    let certificate = server
        .build::<_, DerSignature>(&authority_key)
        .unwrap()
        .to_der()
        .unwrap();
    let key = PrivatePkcs8KeyDer::from(key.to_pkcs8_der().unwrap().as_bytes().to_vec());

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(certificate)], PrivateKeyDer::Pkcs8(key))
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

async fn serve_releases() -> Arc<Releases> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let releases = Arc::new(Releases {
        at: format!("https://localhost:{}", listener.local_addr().unwrap().port()),
        ..Releases::default()
    });
    let tls = tls_as_localhost();
    let served = Arc::clone(&releases);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (tls, releases) = (tls.clone(), Arc::clone(&served));
            tokio::spawn(async move {
                let Ok(mut tls) = tls.accept(tcp).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let answer = releases
                    .answer(request.split(' ').nth(1).unwrap_or("/"))
                    .await;
                let _ = tls.write_all(&answer).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    releases
}

/* ------------------------------------------------------------------ more places than one */

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_is_read_at_the_next_place_where_one_does_not_give_it() {
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let (first, second) = (serve_releases().await, serve_releases().await);
    let nowhere = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("https://localhost:{}", listener.local_addr().unwrap().port())
    };
    let source = ReleaseSource {
        at: vec![nowhere.clone(), first.at.clone(), second.at.clone()],
        key: release::public_key(&key),
    };
    let dir = dir("places");
    let path = dir.join("telrio-node");
    fs::write(&path, b"the program that runs").unwrap();
    let files = || fs::read_dir(&dir).unwrap().count();
    let target = release::target("node");
    let file = package_file(&target);
    let program = program("telrio-node", next());

    let nothing = https::latest_release(&source).await.unwrap_err();
    assert!(
        matches!(&nothing, UpdateFailure::Unreachable(why) if why.starts_with("localhost: ")),
        "{nothing:?}"
    );

    first.publish(
        &SigningKey::from_slice(&[0x56; 32]).unwrap(),
        &[(target.clone(), &program)],
    );
    second.publish(&key, &[(target.clone(), &program)]);
    let newest = https::latest_release(&source).await.unwrap();
    assert_eq!(newest.manifest.components["node"].version, next());
    assert_eq!(
        newest.at,
        [second.at.clone(), nowhere.clone(), first.at.clone()]
    );
    assert_eq!(
        (first.asked("manifest.json"), second.asked("manifest.json")),
        (2, 2)
    );
    let package = &newest.manifest.packages[&target];

    second.damage_next.store(true, Ordering::Release);
    let mut told = Vec::new();
    let staged = https::download(&newest, package, &path, |received| told.push(received))
        .await
        .unwrap();
    assert!(staged.is_the_package());
    assert_eq!((second.asked(&file), first.asked(&file)), (1, 1));
    assert!(
        told.windows(2).any(|pair| pair[1] < pair[0]),
        "it is begun anew"
    );
    assert_eq!(told.last(), Some(&package.size));
    assert_eq!(fs::read(&path).unwrap(), b"the program that runs");
    staged.commit().unwrap();
    assert_eq!(fs::read(&path).unwrap(), program);

    first.damage_next.store(true, Ordering::Release);
    second.damage_next.store(true, Ordering::Release);
    assert_eq!(
        https::download(&newest, package, &path, |_| {}).await.err(),
        Some(UpdateFailure::Corrupt)
    );
    assert_eq!((second.asked(&file), first.asked(&file)), (2, 2));
    assert_eq!(files(), 1);

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(dir.join("writable"), b"").is_err() {
        let refused = https::download(&newest, package, &path, |_| {}).await.err();
        assert_eq!(refused, Some(UpdateFailure::PermissionDenied));
        assert_eq!((second.asked(&file), first.asked(&file)), (2, 2));
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/* ------------------------------------------------------------------ a hub, its nodes and a client */

async fn hub(dir: &Path, upgrades: Upgrades) -> BoundHub {
    HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub-data"),
        bind: "127.0.0.1:0".parse().unwrap(),
        stun: None,
        agent_secret: SECRET.into(),
        client_token: TOKEN.into(),
        demo_mode: false,
        apns: None,
        upgrades: Some(upgrades),
    })
    .await
    .unwrap()
}

fn node_config(id: &str, hub: &BoundHub, dir: &Path, upgrades: Upgrades) -> NodeConfig {
    NodeConfig {
        node_id: id.into(),
        hub: HubEndpoint::from(hub.addr),
        secret: SECRET.into(),
        socks5_addr: None,
        ims: EngineConfig {
            state_dir: dir.join(format!("{id}-state")),
            modem_spec: "none".into(),
            ..Default::default()
        },
        upgrades: Some(upgrades),
    }
}

struct Node {
    engine: EngineHarness,
    _stop: watch::Sender<bool>,
    end: JoinHandle<std::io::Result<NodeEnd>>,
}

fn node(config: NodeConfig) -> Node {
    let (backend, engine) = test_engine_harness(config.node_id.clone());
    let (stop, stopped) = watch::channel(false);
    Node {
        engine,
        _stop: stop,
        end: tokio::spawn(run_node_with_harness(
            config,
            backend,
            LinkTiming::default(),
            stopped,
        )),
    }
}

fn client(hub: &BoundHub, dir: Option<PathBuf>, platform: ClientPlatform) -> Arc<TelrioClient> {
    let client =
        TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), dir, platform);
    client.connect(HubEndpoint::from(hub.addr), TOKEN, Some("Test"));
    client
}

fn a_call_on(iccid: &str) -> (SimLineStatus, ActiveCallInfo) {
    let line = SimLineStatus {
        slot_index: 0,
        iccid: iccid.into(),
        imsi: String::new(),
        number: "+447000000001".into(),
        label: "Line".into(),
        carrier: "Carrier".into(),
        registered: true,
        mode: LineAccess::Vowifi,
        access: LineAccess::Vowifi,
        stage: LineStage::Registered,
        mode_unavailable: String::new(),
        last_error: String::new(),
    };
    let call = ActiveCallInfo {
        call_id: "a-call".into(),
        slot_index: 0,
        line_iccid: iccid.into(),
        line_number: line.number.clone(),
        line_label: line.label.clone(),
        peer_number: "10000".into(),
        direction: CallDirection::Inbound,
        phase: CallPhase::Active,
        voice: None,
        started_unix_sec: 1_770_000_010,
        claimed_by_client_id: None,
        claimed_by_name: None,
    };
    (line, call)
}

/* ------------------------------------------------------------------ the app */

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_finds_a_newer_release_and_fetches_its_package() {
    let platform = match std::env::consts::OS {
        "macos" => ClientPlatform::Macos,
        "android" => ClientPlatform::Android,
        other => panic!("standalone app self-update test requires macos or android target, got {other}"),
    };

    let releases = serve_releases().await;
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let dir = dir("app");
    let app = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.clone()),
        platform,
    );
    app.set_app_version(CURRENT);
    let status = || app.snapshot().app.unwrap_or_default();
    let stage = || status().stage;
    let failed = |reason| UpdateStage::Failed { reason };
    let ready = || {
        app.drain_events().into_iter().find_map(|event| match event {
            ClientEvent::UpdateReady { path } => Some(PathBuf::from(path)),
            _ => None,
        })
    };

    assert_eq!(app.snapshot().app, None);
    let row = app.snapshot().app_software().unwrap();
    assert_eq!((row.version, row.action), (CURRENT.to_string(), None));

    app.look_for_releases(CURRENT, releases.source(&key));
    until("the app has looked", || {
        releases.asked("manifest.json") == 1 && stage() == UpdateStage::Idle
    })
    .await;
    assert_eq!(
        app.snapshot().app_software().unwrap().action,
        Some(SoftwareAction::Check)
    );
    app.check_app_update();
    until("nothing is found", || {
        stage() == failed(UpdateFailure::Unreachable("HTTP 404".into()))
    })
    .await;

    let target = release::target("app");
    let file = package_file(&target);
    let package = b"the app of the next release".to_vec();
    releases.publish(
        &SigningKey::from_slice(&[0x56; 32]).unwrap(),
        &[(target.clone(), &package)],
    );
    app.check_app_update();
    until("another key's is refused", || {
        stage() == failed(UpdateFailure::InvalidManifest)
    })
    .await;

    releases.publish(&key, &[(target.clone(), &package)]);
    app.check_app_update();
    let found = UpdateStatus {
        newer: newer(),
        stage: UpdateStage::Checked,
    };
    until("the release is found", || status() == found).await;
    assert_eq!(releases.asked(&file), 0);
    let row = app.snapshot().app_software().unwrap();
    assert_eq!(row.version, CURRENT.to_string());
    assert_eq!(
        (row.tone, row.action),
        (SoftwareTone::Available, Some(SoftwareAction::Upgrade))
    );
    let release = row.newer.unwrap();
    assert_eq!(release.version, next().to_string());
    assert!(
        release.confirm_title.contains(&release.version) && release.confirm_body.ends_with(NOTES)
    );

    releases.damage_next.store(true, Ordering::Release);
    app.upgrade_app();
    until("a damaged package is refused", || {
        stage() == failed(UpdateFailure::Corrupt)
    })
    .await;
    assert_eq!(fs::read_dir(dir.join("updates")).unwrap().count(), 0);
    assert_eq!(status().newer, newer());

    assert!(ready().is_none());
    app.upgrade_app();
    let mut path = None;
    until("the package is handed over", || {
        path = ready();
        path.is_some()
    })
    .await;
    assert_eq!(fs::read(path.as_ref().unwrap()).unwrap(), package);
    assert_eq!(stage(), UpdateStage::Checked);
    app.upgrade_app();
    until("the package is handed over again", || ready() == path).await;
    assert_eq!(releases.asked(&file), 2);

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/* ------------------------------------------------------------------ orthogonal component tracks */

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn components_evolve_independently_without_prompting_unchanged_peers() {
    let releases = serve_releases().await;
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let source = releases.source(&key);
    let (hub_target, node_target) = (release::target("hub"), release::target("node"));
    let hub_v = SemVer::new(0, 1, 3);
    let node_v = SemVer::new(0, 2, 1);

    // Snapshot `hub-v0.1.3`: `hub` bumped to 0.1.3, `android` is at 0.1.5, while `node` and
    // `macos` remain at 0.1.2 with reused packages.
    let hub_prog = program("telrio-hub", hub_v);
    let node_base = program("telrio-node", CURRENT);
    releases.publish_snapshot(
        &key,
        "hub-v0.1.3",
        &[
            ("hub", hub_v, "Hub APNs fix"),
            ("node", CURRENT, "Baseline node"),
            ("macos", CURRENT, "Baseline macOS"),
            ("android", SemVer::new(0, 1, 5), "Android dark banner fix"),
        ],
        &[
            (hub_target.clone(), &hub_prog),
            (node_target.clone(), &node_base),
            ("app-macos-aarch64".into(), b"mac-arm"),
            ("app-macos-x86_64".into(), b"mac-x64"),
            ("app-android-aarch64".into(), b"apk-bytes"),
        ],
    );

    let dir = dir("orthogonal");
    let upgrades = |exe: &Path, version| Upgrades {
        source: source.clone(),
        version,
        exe: exe.to_path_buf(),
    };
    let hub = hub(&dir, upgrades(&installed(&dir, "telrio-hub"), CURRENT)).await;
    let mf932_exe = installed(&dir, "mf932");
    let mf932 = node(node_config(
        "mf932",
        &hub,
        &dir,
        upgrades(&mf932_exe, CURRENT),
    ));

    let mac_app = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.join("mac-app")),
        ClientPlatform::Macos,
    );
    mac_app.look_for_releases(CURRENT, source.clone());
    mac_app.connect(HubEndpoint::from(hub.addr), TOKEN, Some("Mac"));

    // Hub sees 0.1.3 ("Hub APNs fix"); Node sees NO update; macOS app sees NO update despite Android 0.1.5!
    until("hub checked and macos app checked", || {
        matches!(mac_app.snapshot().connection, ConnectionState::Connected { .. })
            && mac_app.snapshot().hub.as_ref().is_some_and(|h| h.update.stage == UpdateStage::Checked)
            && mac_app.snapshot().devices.iter().any(|d| d.online)
            && mac_app.snapshot().app.as_ref().is_some_and(|a| a.stage == UpdateStage::Checked)
    })
    .await;

    let snap = mac_app.snapshot();
    assert_eq!(
        snap.hub.as_ref().unwrap().update.newer,
        Some(Release {
            version: hub_v,
            notes: "Hub APNs fix".into()
        })
    );
    assert_eq!(
        node_update(&mac_app, "mf932"),
        UpdateStatus::default(),
        "node must not show a false update when only hub and android bumped"
    );
    assert_eq!(
        snap.app.as_ref().unwrap().newer,
        None,
        "macOS app must not show a false update when android bumped to 0.1.5"
    );

    // Next snapshot `node-v0.2.1`: `node` bumps to 0.2.1 while `hub` retains 0.1.3 & its own notes,
    // and `macos` stays at 0.1.2.
    let node_prog = program("telrio-node", node_v);
    releases.publish_snapshot(
        &key,
        "node-v0.2.1",
        &[
            ("hub", hub_v, "Hub APNs fix"),
            ("node", node_v, "Node VoWiFi keepalive fix"),
            ("macos", CURRENT, "Baseline macOS"),
            ("android", SemVer::new(0, 1, 5), "Android dark banner fix"),
        ],
        &[
            (hub_target, &hub_prog),
            (node_target, &node_prog),
            ("app-macos-aarch64".into(), b"mac-arm"),
            ("app-macos-x86_64".into(), b"mac-x64"),
            ("app-android-aarch64".into(), b"apk-bytes"),
        ],
    );
    mac_app.check_hub_updates();
    until("node sees its independent 0.2.1 release", || {
        node_update(&mac_app, "mf932").newer.as_ref().map(|r| r.version) == Some(node_v)
    })
    .await;
    assert_eq!(
        node_update(&mac_app, "mf932").newer.unwrap().notes,
        "Node VoWiFi keepalive fix"
    );
    assert_eq!(
        mac_app.snapshot().hub.unwrap().update.newer.unwrap(),
        Release {
            version: hub_v,
            notes: "Hub APNs fix".into()
        }
    );

    // Node actually upgrades to 0.2.1 from the multi-component snapshot (verifying node's own
    // component version 0.2.1, not hub's 0.1.3 or android's 0.1.5).
    drop(mf932.engine);
    mac_app.upgrade_node("mf932");
    assert_eq!(mf932.end.await.unwrap().unwrap(), NodeEnd::Upgraded);
    assert_eq!(fs::read(&mf932_exe).unwrap(), node_prog);

    mac_app.shutdown();
    hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

/* ------------------------------------------------------------------ the hub and its nodes */

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_upgrades_its_nodes_and_itself() {
    let releases = serve_releases().await;
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let source = releases.source(&key);
    let (hub_target, node_target) = (release::target("hub"), release::target("node"));
    let (hub_file, node_file) = (package_file(&hub_target), package_file(&node_target));
    let (hub_program, node_program) = (
        program("telrio-hub", next()),
        program("telrio-node", next()),
    );
    releases.publish(
        &key,
        &[(hub_target, &hub_program), (node_target, &node_program)],
    );

    let dir = dir("cluster");
    let upgrades = |exe: &Path, version| Upgrades {
        source: source.clone(),
        version,
        exe: exe.to_path_buf(),
    };
    let hub_exe = installed(&dir, "telrio-hub");
    let hub = hub(&dir, upgrades(&hub_exe, CURRENT)).await;
    let first_exe = installed(&dir, "first");
    let first = node(node_config("first", &hub, &dir, upgrades(&first_exe, CURRENT)));

    let client = client(&hub, None, ClientPlatform::Macos);
    let hub_update = || client.snapshot().hub.unwrap_or_default().update;
    let node_status = |id: &str| node_update(&client, id);
    let found = UpdateStatus {
        newer: newer(),
        stage: UpdateStage::Checked,
    };
    let offered = UpdateStatus {
        newer: newer(),
        stage: UpdateStage::Idle,
    };
    let failed = |reason| UpdateStatus {
        newer: newer(),
        stage: UpdateStage::Failed { reason },
    };
    until("the hub finds the release for itself and its node", || {
        matches!(client.snapshot().connection, ConnectionState::Connected { .. })
            && hub_update() == found
            && node_status("first") == offered
    })
    .await;
    assert_eq!(client.snapshot().hub.unwrap().version, CURRENT);
    let row = client.snapshot().hub_software().unwrap();
    assert_eq!(
        (row.tone, row.action),
        (SoftwareTone::Available, Some(SoftwareAction::Upgrade))
    );
    let row = project_cards(&client.snapshot().devices[0]).software;
    assert_eq!(row.version, CURRENT.to_string());
    assert_eq!(
        (row.tone, row.action),
        (SoftwareTone::Available, Some(SoftwareAction::Upgrade))
    );
    let release = row.newer.unwrap();
    assert_eq!(release.version, next().to_string());
    assert!(release.confirm_body.ends_with(NOTES));

    let looked = releases.asked("manifest.json");
    releases.hold_manifest_ms.store(150, Ordering::Release);
    for _ in 0..3 {
        client.check_hub_updates();
    }
    until("the hub is looking", || {
        hub_update().stage == UpdateStage::Checking
    })
    .await;
    assert_eq!(
        node_status("first"),
        offered,
        "a node is not the one that looks"
    );
    until("the hub has looked", || hub_update() == found).await;
    releases.hold_manifest_ms.store(0, Ordering::Release);
    assert_eq!(releases.asked("manifest.json"), looked + 1);

    let (line, call) = a_call_on("898603");
    first.engine.set_lines(vec![line]);
    first.engine.set_calls(vec![call]);
    until("the call is up", || !client.snapshot().live_calls.is_empty()).await;
    client.upgrade_node("first");
    until("no upgrade during a call", || {
        node_status("first") == failed(UpdateFailure::CallInProgress)
    })
    .await;
    client.upgrade_hub();
    until("nor of the hub", || {
        hub_update() == failed(UpdateFailure::CallInProgress)
    })
    .await;
    first.engine.set_calls(vec![]);
    until("the call is over", || {
        client
            .snapshot()
            .devices
            .iter()
            .all(|device| device.active_calls.is_empty())
    })
    .await;

    let node_dir = first_exe.parent().unwrap();
    fs::set_permissions(node_dir, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(node_dir.join("writable"), b"").is_err() {
        client.upgrade_node("first");
        until("no room for the package", || {
            node_status("first") == failed(UpdateFailure::PermissionDenied)
        })
        .await;
    }
    fs::set_permissions(node_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_file(node_dir.join("writable"));
    assert_eq!(fs::read(&first_exe).unwrap(), b"the program that runs");

    drop(first.engine);
    client.upgrade_node("first");
    assert_eq!(first.end.await.unwrap().unwrap(), NodeEnd::Upgraded);
    assert_eq!(fs::read(&first_exe).unwrap(), node_program);
    assert_eq!(
        fs::metadata(&first_exe).unwrap().permissions().mode() & 0o111,
        0o111
    );
    assert_eq!(fs::read_dir(node_dir).unwrap().count(), 1);
    until("the node is restarting", || {
        node_status("first").stage == UpdateStage::Restarting
    })
    .await;

    let _first = node(node_config("first", &hub, &dir, upgrades(&first_exe, next())));
    until("the node is the release", || {
        let devices = client.snapshot().devices;
        devices[0].version == next() && devices[0].update == UpdateStatus::default()
    })
    .await;
    let row = project_cards(&client.snapshot().devices[0]).software;
    assert_eq!(
        (row.version, row.tone, row.action),
        (next().to_string(), SoftwareTone::Idle, None)
    );

    let second_exe = installed(&dir, "second");
    let second = node(node_config(
        "second",
        &hub,
        &dir,
        upgrades(&second_exe, CURRENT),
    ));
    until("the second node is there", || node_status("second") == offered).await;
    drop(second.engine);
    client.upgrade_node("second");
    assert_eq!(second.end.await.unwrap().unwrap(), NodeEnd::Upgraded);
    assert_eq!(fs::read(&second_exe).unwrap(), node_program);
    assert_eq!(releases.asked(&node_file), 1);
    let _second = node(node_config(
        "second",
        &hub,
        &dir,
        upgrades(&second_exe, CURRENT),
    ));
    until("the second node is as it was", || {
        node_status("second") == failed(UpdateFailure::NotApplied)
    })
    .await;

    let mut restarts = hub.restarts();
    client.upgrade_hub();
    until("the clients hear that the hub restarts", || {
        hub_update().stage == UpdateStage::Restarting
    })
    .await;
    tokio::time::timeout(Duration::from_secs(5), restarts.wait_for(|restart| *restart))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fs::read(&hub_exe).unwrap(), hub_program);
    assert_eq!(releases.asked(&hub_file), 1);

    client.shutdown();
    hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_could_not_read_the_releases_does_not_ask_again_for_every_client() {
    let releases = serve_releases().await;
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let dir = dir("unread");
    let hub = hub(
        &dir,
        Upgrades {
            source: releases.source(&key),
            version: CURRENT,
            exe: installed(&dir, "telrio-hub"),
        },
    )
    .await;
    let unread = UpdateStage::Failed {
        reason: UpdateFailure::Unreachable("HTTP 404".into()),
    };
    let hub_stage = |client: &TelrioClient| client.snapshot().hub.unwrap_or_default().update.stage;
    let node_dir = dir.join("node");
    fs::create_dir_all(&node_dir).unwrap();
    let node_upgrades = Upgrades {
        source: releases.source(&key),
        version: CURRENT,
        exe: installed(&node_dir, "telrio-node"),
    };
    let _node = node(node_config("a-node", &hub, &node_dir, node_upgrades));

    let first = client(&hub, None, ClientPlatform::Macos);
    let looked_once = || releases.asked("manifest.json") == 1 && hub_stage(&first) == UpdateStage::Idle;
    until("the hub has looked", looked_once).await;
    for _ in 0..3 {
        let next = client(&hub, None, ClientPlatform::Ios);
        until("the next client is there", || next.snapshot().hub.is_some()).await;
        assert_eq!(hub_stage(&next), UpdateStage::Idle);
        next.shutdown();
    }
    assert_eq!(releases.asked("manifest.json"), 1);

    first.check_hub_updates();
    until("the hub has looked again", || {
        releases.asked("manifest.json") == 2 && hub_stage(&first) == unread
    })
    .await;
    until("the node is there", || {
        first.snapshot().devices.iter().any(|device| device.online)
    })
    .await;
    assert_eq!(node_update(&first, "a-node"), UpdateStatus::default());

    first.shutdown();
    hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

/* ------------------------------------------------------------------ a node that starts again */

const AS_A_NODE: &str = "TELRIO_TEST_NODE";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn as_a_node_in_a_process_of_its_own() {
    let Ok(hub) = std::env::var(AS_A_NODE) else {
        return;
    };
    let said = |name: &str| std::env::var(format!("{AS_A_NODE}_{name}")).unwrap();
    let dir = PathBuf::from(said("DIR"));
    let exe = PathBuf::from(said("EXE"));
    let key: Vec<u8> = (0..130)
        .step_by(2)
        .map(|at| u8::from_str_radix(&said("KEY")[at..at + 2], 16).unwrap())
        .collect();
    let config = NodeConfig {
        node_id: "in-a-process".into(),
        hub: HubEndpoint::parse(&hub).unwrap(),
        secret: SECRET.into(),
        socks5_addr: None,
        ims: EngineConfig {
            state_dir: dir.join("state"),
            modem_spec: "none".into(),
            ..Default::default()
        },
        upgrades: Some(Upgrades {
            source: ReleaseSource {
                at: Vec::new(),
                key: key.try_into().unwrap(),
            },
            version: std::env::var("NODE_VERSION")
                .map_or(CURRENT, |version| version.parse().unwrap()),
            exe: exe.clone(),
        }),
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_stop, stopped) = watch::channel(false);
    let end = runtime.block_on(run_node(config, stopped)).unwrap();
    drop(runtime);
    assert_eq!(end, NodeEnd::Upgraded);
    panic!("could not start again: {}", release::restart(&exe));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_starts_again_in_its_process_as_the_release_it_became() {
    let releases = serve_releases().await;
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let dir = PathBuf::from(format!(
        "/tmp/tln-{:x}",
        telrio_proto::random_nonzero_u64() as u32
    ));
    fs::create_dir_all(&dir).unwrap();

    let (exe, release_exe) = (dir.join("node"), dir.join("node-of-the-release"));
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    fs::copy(&exe, &release_exe).unwrap();
    let mut package = format!(
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo telrio-node {next}; exit 0; fi\nNODE_VERSION={next} exec '{}' \"$@\"\n#",
        release_exe.display(),
        next = next(),
    )
    .into_bytes();
    package.resize(200_000, b'#');
    releases.publish(&key, &[(release::target("node"), &package)]);

    let hub = hub(
        &dir,
        Upgrades {
            source: releases.source(&key),
            version: CURRENT,
            exe: installed(&dir, "telrio-hub"),
        },
    )
    .await;
    let mut process = Command::new(&exe)
        .args(["--exact", "as_a_node_in_a_process_of_its_own", "--nocapture"])
        .env(AS_A_NODE, hub.addr.to_string())
        .env(format!("{AS_A_NODE}_DIR"), &dir)
        .env(format!("{AS_A_NODE}_EXE"), &exe)
        .env(format!("{AS_A_NODE}_KEY"), hex(&release::public_key(&key)))
        .stdout(Stdio::null())
        .spawn()
        .unwrap();

    let client = client(&hub, None, ClientPlatform::Macos);
    let node = || {
        client
            .snapshot()
            .devices
            .iter()
            .find(|device| device.device_id == "in-a-process")
            .cloned()
    };
    let status = || node_update(&client, "in-a-process");
    let offered = UpdateStatus {
        newer: newer(),
        stage: UpdateStage::Idle,
    };
    until("the node is there, with a release for it", || {
        node().is_some_and(|node| node.online) && status() == offered
    })
    .await;
    let started = node().unwrap();
    assert_eq!(started.version, CURRENT);

    client.upgrade_node("in-a-process");
    until("the node is back as the release", || {
        node().is_some_and(|node| {
            node.online && node.version == next() && node.boot_id != started.boot_id
        }) && status() == UpdateStatus::default()
    })
    .await;
    assert!(process.try_wait().unwrap().is_none());
    assert_eq!(fs::read(&exe).unwrap(), package);
    assert!(telrio_node::InstanceLock::acquire(&dir.join("state")).is_err());

    let _ = process.kill();
    let _ = process.wait();
    client.shutdown();
    hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

/* ------------------------------------------------------------------ a node on a device */

/// A node on a device of its own is upgraded by a hub here, from a release in a directory:
/// what a release will do to that device, seen before one is published. Run with
/// `--ignored --nocapture`, and
/// - `TELRIO_LIVE_RELEASE`: a directory with the release's packages and its `manifest.json`,
///   signed with the key the node's build carries (`sign_release sign ...`);
/// - `TELRIO_LIVE_BIND`: the address of this host the hub listens on, which is the node's
///   `hub=`;
///   `TELRIO_AGENT_SECRET`: the node's `secret=`; `TELRIO_LIVE_DEVICE`: the node's id;
/// - `TELRIO_LIVE_UNRUNNABLE`, set when the package is one the device cannot run: the node
///   is then to refuse it and stay as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a node on a device"]
async fn live_upgrade_of_a_node() {
    let said = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let release_dir = PathBuf::from(said("TELRIO_LIVE_RELEASE"));
    let device_id = said("TELRIO_LIVE_DEVICE");
    let unrunnable = std::env::var_os("TELRIO_LIVE_UNRUNNABLE").is_some();

    let releases = serve_releases().await;
    let mut raw_files = Vec::new();
    let mut signed_manifest = None;
    for file in fs::read_dir(&release_dir).unwrap().flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        if name == "manifest.json" {
            signed_manifest = Some(fs::read_to_string(file.path()).unwrap());
        } else {
            raw_files.push((name, fs::read(file.path()).unwrap()));
        }
    }
    let published = signed_manifest.expect("TELRIO_LIVE_RELEASE must contain manifest.json");
    let verified = ReleaseManifest::verified(published.as_bytes(), &release::RELEASE_PUBLIC_KEY)
        .expect("valid signed manifest");
    *releases.manifest.lock().unwrap() = Some(published);
    for (name, bytes) in raw_files {
        releases
            .packages
            .lock()
            .unwrap()
            .insert(format!("{}/{name}", verified.tag), bytes);
    }

    let dir = dir("live");
    let hub = HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir: dir.join("hub-data"),
        bind: said("TELRIO_LIVE_BIND").parse().unwrap(),
        stun: None,
        agent_secret: said("TELRIO_AGENT_SECRET"),
        client_token: TOKEN.into(),
        demo_mode: false,
        apns: None,
        upgrades: Some(Upgrades {
            source: ReleaseSource {
                at: vec![releases.at.clone()],
                key: release::RELEASE_PUBLIC_KEY,
            },
            version: telrio_hub::VERSION,
            exe: installed(&dir, "telrio-hub"),
        }),
    })
    .await
    .unwrap();
    let client = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        None,
        ClientPlatform::Cli,
    );
    client.connect(HubEndpoint::from(hub.addr), TOKEN, Some("Test"));

    let began = Instant::now();
    let mut last = None;
    let mut look = || {
        let snapshot = client.snapshot();
        let node = snapshot
            .devices
            .iter()
            .find(|device| device.device_id == device_id);
        let seen = node.map(|node| (node.online, node.version, node.boot_id));
        let status = node.map(|node| node.update.clone()).unwrap_or_default();
        if last.as_ref() != Some(&(seen, status.clone())) {
            println!(
                "LIVE_UPGRADE {:6.1}s {seen:?} {status:?}",
                began.elapsed().as_secs_f32()
            );
            last = Some((seen, status.clone()));
        }
        (seen, status)
    };
    let patience = Duration::from_secs(300);
    let mut started = None;
    until_within(patience, "the node is there, with a release for it", || {
        let (seen, status) = look();
        let offered = status.newer.is_some() && status.stage == UpdateStage::Idle;
        started = seen.filter(|(online, ..)| *online && offered);
        started.is_some()
    })
    .await;
    let started = started.unwrap();
    client.upgrade_node(&device_id);
    if unrunnable {
        let refused = UpdateStage::Failed {
            reason: UpdateFailure::Unrunnable,
        };
        until_within(patience, "the node refuses the package", || {
            look().1.stage == refused
        })
        .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(look().0, Some(started), "the node stays as it was");
    } else {
        until_within(patience, "the node is back as the release", || {
            let (seen, status) = look();
            let back = |(online, version, boot)| online && version > started.1 && boot != started.2;
            seen.is_some_and(back) && status == UpdateStatus::default()
        })
        .await;
    }
    client.shutdown();
    hub.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
