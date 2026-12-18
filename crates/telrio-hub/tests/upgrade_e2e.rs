//! Upgrades, end to end: a release published on a server of the tests' own, and an app, a hub
//! and nodes that find it there and become it, each as it does in use; what keeps one of
//! them from it; and a release read at the next place where one place does not give it.

use std::collections::HashMap;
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
    project_cards, ClientEvent, ConnectionState, HubEndpoint, SoftwareAction, SoftwareTone, TelrioClient,
};
use telrio_hub::hub::{BoundHub, HubRuntime, HubServerConfig};
use telrio_node::{
    run_node, run_node_with_harness, test_engine_harness, EngineConfig, EngineHarness, NodeConfig, NodeEnd,
};
use telrio_proto::release::{
    self, Package, Release, ReleaseManifest, ReleaseSource, SemVer, Sha256Digest, UpdateFailure, UpdateStage,
    UpdateStatus, Upgrades,
};
use telrio_proto::{
    ActiveCallInfo, CallDirection, CallPhase, ClientPlatform, LineAccess, LineStage, LinkTiming, SimLineStatus,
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

/// The release the tests publish: the one after this build.
fn next() -> SemVer {
    SemVer::new(release::VERSION.major, release::VERSION.minor + 1, 0)
}

/// That release, as a program that can become it is told of it.
fn newer() -> Option<Release> {
    Some(Release { version: next(), notes: NOTES.into() })
}

/// Where a client has been told the node on `device_id` stands with the releases.
fn node_update(client: &TelrioClient, device_id: &str) -> UpdateStatus {
    let devices = client.snapshot().devices;
    let device = devices.iter().find(|device| device.device_id == device_id);
    device.map(|device| device.update.clone()).unwrap_or_default()
}

/// A program of a release, as far as an upgrade cares what one is: it says which version it
/// is when asked. Long enough to go to a node in a good many frames.
fn program(name: &str, version: SemVer) -> Vec<u8> {
    let mut program = format!("#!/bin/sh\necho {name} {version}\nexit 0\n#").into_bytes();
    program.resize(330_000, b'#');
    program
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("telrio-upgrade-{name}-{}", telrio_proto::random_nonzero_u64()));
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

/// Where the tests publish their releases: an HTTPS server laid out as GitHub lays its
/// releases out, that redirects to what it has the way GitHub does, and sends it in each of
/// HTTP's ways.
#[derive(Default)]
struct Releases {
    /// `https://localhost:<port>`: the place, as a program is told of it.
    at: String,
    manifest: Mutex<Option<String>>,
    packages: Mutex<HashMap<String, Vec<u8>>>,
    /// How often each thing it has was asked for.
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

    /// Publish the next release with these packages, each for its target and in a file named
    /// as that is, signed with `key`.
    fn publish(&self, key: &SigningKey, packages: &[(String, &[u8])]) {
        let manifest = ReleaseManifest {
            version: next(),
            notes: NOTES.into(),
            packages: packages
                .iter()
                .map(|(target, package)| {
                    let package = Package {
                        file: target.clone(),
                        size: package.len() as u64,
                        sha256: Sha256Digest::of(package),
                    };
                    (target.clone(), package)
                })
                .collect(),
        };
        let mut published = self.packages.lock().unwrap();
        for (target, package) in packages {
            published.insert(target.clone(), package.to_vec());
        }
        *self.manifest.lock().unwrap() = Some(manifest.signed(key));
    }

    fn asked(&self, name: &str) -> usize {
        self.asked.lock().unwrap().get(name).copied().unwrap_or(0)
    }

    /// The answer to a request for `path`.
    async fn answer(&self, path: &str) -> Vec<u8> {
        let not_found = || b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec();
        let redirect = |to: String| format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n").into_bytes();
        let Some(name) = path.strip_prefix("/store/") else {
            // The newest release's manifest and a release's file are each kept somewhere
            // else: the one is answered with a whole URL, the other with a path of this server.
            let file = path.strip_prefix("/download/v").and_then(|of_a_release| of_a_release.split_once('/'));
            return match file {
                _ if path == "/latest/download/manifest.json" => redirect(format!("{}/store/manifest.json", self.at)),
                Some((_version, name)) => redirect(format!("/store/{name}")),
                None => not_found(),
            };
        };
        *self.asked.lock().unwrap().entry(name.to_string()).or_default() += 1;
        if name == "manifest.json" {
            tokio::time::sleep(Duration::from_millis(self.hold_manifest_ms.load(Ordering::Acquire))).await;
            // To the end of the connection, its length not given.
            return match self.manifest.lock().unwrap().as_ref() {
                Some(manifest) => [b"HTTP/1.1 200 OK\r\n\r\n", manifest.as_bytes()].concat(),
                None => not_found(),
            };
        }
        let Some(mut package) = self.packages.lock().unwrap().get(name).cloned() else {
            return not_found();
        };
        if self.damage_next.swap(false, Ordering::AcqRel) {
            *package.last_mut().unwrap() ^= 0xff;
        }
        if name.starts_with("node") {
            let mut chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for chunk in package.chunks(7001) {
                chunked.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                chunked.extend_from_slice(chunk);
                chunked.extend_from_slice(b"\r\n");
            }
            chunked.extend_from_slice(b"0\r\n\r\n");
            return chunked;
        }
        [format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", package.len()).as_bytes(), &package].concat()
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
    let authority = CertificateBuilder::new(authority, SerialNumber::from(10u32), valid(), spki(&authority_key))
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
    let mut server = CertificateBuilder::new(server, SerialNumber::from(11u32), valid(), spki(&key)).unwrap();
    server.add_extension(&SubjectAltName(names)).unwrap();
    let certificate = server.build::<_, DerSignature>(&authority_key).unwrap().to_der().unwrap();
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
                let answer = releases.answer(request.split(' ').nth(1).unwrap_or("/")).await;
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
    // A place where nothing listens: a port that was this test's, and is nobody's now.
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
    let program = program("telrio-node", next());

    // No place has a release: what is said is what kept the first of them from one.
    let nothing = https::latest_release(&source).await.unwrap_err();
    assert!(matches!(&nothing, UpdateFailure::Unreachable(why) if why.starts_with("localhost: ")), "{nothing:?}");

    // One has a release of another key's, and the one after it the release: that one is
    // where the release is read, and so the place its packages are asked for first.
    first.publish(&SigningKey::from_slice(&[0x56; 32]).unwrap(), &[(target.clone(), &program)]);
    second.publish(&key, &[(target.clone(), &program)]);
    let newest = https::latest_release(&source).await.unwrap();
    assert_eq!(newest.manifest.version, next());
    assert_eq!(newest.at, [second.at.clone(), nowhere.clone(), first.at.clone()]);
    assert_eq!((first.asked("manifest.json"), second.asked("manifest.json")), (2, 2));
    let package = &newest.manifest.packages[&target];

    // A place that gives the package damaged is as good as one that gives nothing: the
    // package is begun anew at the next that answers, and is whole once it is handed over.
    second.damage_next.store(true, Ordering::Release);
    let mut told = Vec::new();
    let staged = https::download(&newest, package, &path, |received| told.push(received)).await.unwrap();
    assert!(staged.is_the_package());
    assert_eq!((second.asked(&target), first.asked(&target)), (1, 1));
    assert!(told.windows(2).any(|pair| pair[1] < pair[0]), "it is begun anew");
    assert_eq!(told.last(), Some(&package.size));
    assert_eq!(fs::read(&path).unwrap(), b"the program that runs");
    staged.commit().unwrap();
    assert_eq!(fs::read(&path).unwrap(), program);

    // Where no place gives it as the manifest says, nothing of it is left.
    first.damage_next.store(true, Ordering::Release);
    second.damage_next.store(true, Ordering::Release);
    assert_eq!(https::download(&newest, package, &path, |_| {}).await.err(), Some(UpdateFailure::Corrupt));
    assert_eq!((second.asked(&target), first.asked(&target)), (2, 2));
    assert_eq!(files(), 1);

    // What stands in the package's way at this end is not put to another place.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(dir.join("writable"), b"").is_err() {
        let refused = https::download(&newest, package, &path, |_| {}).await.err();
        assert_eq!(refused, Some(UpdateFailure::PermissionDenied));
        assert_eq!((second.asked(&target), first.asked(&target)), (2, 2));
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

/// A node inside the test: it does all a node does up to starting again, which is how it ends.
/// Its engine is the test's to speak for, or to let go of: a node that ends waits for its
/// engine to have left the network.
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
        end: tokio::spawn(run_node_with_harness(config, backend, LinkTiming::default(), stopped)),
    }
}

fn client(hub: &BoundHub, dir: Option<PathBuf>, platform: ClientPlatform) -> Arc<TelrioClient> {
    let client = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), dir, platform);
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
    let releases = serve_releases().await;
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let dir = dir("app");
    let app = TelrioClient::start_with_handle(
        &tokio::runtime::Handle::current(),
        Some(dir.clone()),
        ClientPlatform::Macos,
    );
    let status = || app.snapshot().app.unwrap_or_default();
    let stage = || status().stage;
    let failed = |reason| UpdateStage::Failed { reason };
    let ready = || {
        app.drain_events().into_iter().find_map(|event| match event {
            ClientEvent::UpdateReady { path } => Some(PathBuf::from(path)),
            _ => None,
        })
    };

    // An app that has not been told to look at the releases has a version, and nothing to
    // do about it.
    assert_eq!(app.snapshot().app, None);
    let row = app.snapshot().app_software();
    assert_eq!((row.version, row.action), (release::VERSION.to_string(), None));

    // Nothing is published. The app looks by itself and says nothing of what it did not
    // find; asked to look, it says so, and not that the app is up to date.
    app.look_for_releases(releases.source(&key));
    until("the app has looked", || releases.asked("manifest.json") == 1 && stage() == UpdateStage::Idle).await;
    assert_eq!(app.snapshot().app_software().action, Some(SoftwareAction::Check));
    app.check_app_update();
    until("nothing is found", || stage() == failed(UpdateFailure::Unreachable("HTTP 404".into()))).await;

    // A release another key has signed is none.
    let target = release::target("app");
    let package = b"the app of the next release".to_vec();
    releases.publish(&SigningKey::from_slice(&[0x56; 32]).unwrap(), &[(target.clone(), &package)]);
    app.check_app_update();
    until("another key's is refused", || stage() == failed(UpdateFailure::InvalidManifest)).await;

    // The release is found, and nothing of it is fetched until it is asked for.
    releases.publish(&key, &[(target.clone(), &package)]);
    app.check_app_update();
    let found = UpdateStatus { newer: newer(), stage: UpdateStage::Checked };
    until("the release is found", || status() == found).await;
    assert_eq!(releases.asked(&target), 0);
    // Its row says so, and what the user is asked before the app becomes it.
    let row = app.snapshot().app_software();
    assert_eq!(row.version, release::VERSION.to_string());
    assert_eq!((row.tone, row.action), (SoftwareTone::Available, Some(SoftwareAction::Upgrade)));
    let release = row.newer.unwrap();
    assert_eq!(release.version, next().to_string());
    assert!(release.confirm_title.contains(&release.version) && release.confirm_body.ends_with(NOTES));

    // A package that is not what was published is not kept.
    releases.damage_next.store(true, Ordering::Release);
    app.upgrade_app();
    until("a damaged package is refused", || stage() == failed(UpdateFailure::Corrupt)).await;
    assert_eq!(fs::read_dir(dir.join("updates")).unwrap().count(), 0);
    assert_eq!(status().newer, newer());

    // The package is fetched and handed to the platform; asked for again, it is handed over
    // again as it is.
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
    assert_eq!(releases.asked(&target), 2);

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/* ------------------------------------------------------------------ the hub and its nodes */

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_upgrades_its_nodes_and_itself() {
    let releases = serve_releases().await;
    let key = SigningKey::from_slice(&[0x55; 32]).unwrap();
    let source = releases.source(&key);
    let (hub_target, node_target) = (release::target("hub"), release::target("node"));
    let (hub_program, node_program) = (program("telrio-hub", next()), program("telrio-node", next()));
    releases.publish(&key, &[(hub_target.clone(), &hub_program), (node_target.clone(), &node_program)]);

    let dir = dir("cluster");
    let upgrades = |exe: &Path, version| Upgrades {
        source: source.clone(),
        version,
        exe: exe.to_path_buf(),
    };
    let hub_exe = installed(&dir, "telrio-hub");
    let hub = hub(&dir, upgrades(&hub_exe, release::VERSION)).await;
    let first_exe = installed(&dir, "first");
    let first = node(node_config("first", &hub, &dir, upgrades(&first_exe, release::VERSION)));

    // The hub looks at the releases when a client connects. What it found is a part of what
    // it says of itself and of its node: the hub has looked, the node is told.
    let client = client(&hub, None, ClientPlatform::Macos);
    let hub_update = || client.snapshot().hub.unwrap_or_default().update;
    let node_status = |id: &str| node_update(&client, id);
    let found = UpdateStatus { newer: newer(), stage: UpdateStage::Checked };
    let offered = UpdateStatus { newer: newer(), stage: UpdateStage::Idle };
    let failed = |reason| UpdateStatus { newer: newer(), stage: UpdateStage::Failed { reason } };
    until("the hub finds the release for itself and its node", || {
        matches!(client.snapshot().connection, ConnectionState::Connected { .. })
            && hub_update() == found
            && node_status("first") == offered
    })
    .await;
    assert_eq!(client.snapshot().hub.unwrap().version, release::VERSION);
    // The hub's row is the one to look again from, or to upgrade it from; a node's has the
    // upgrade and nothing else.
    let row = client.snapshot().hub_software().unwrap();
    assert_eq!((row.tone, row.action), (SoftwareTone::Available, Some(SoftwareAction::Upgrade)));
    let row = project_cards(&client.snapshot().devices[0]).software;
    assert_eq!(row.version, release::VERSION.to_string());
    assert_eq!((row.tone, row.action), (SoftwareTone::Available, Some(SoftwareAction::Upgrade)));
    let release = row.newer.unwrap();
    assert_eq!(release.version, next().to_string());
    assert!(release.confirm_body.ends_with(NOTES));

    // Asked to look again while it is looking, it looks once.
    let looked = releases.asked("manifest.json");
    releases.hold_manifest_ms.store(150, Ordering::Release);
    for _ in 0..3 {
        client.check_hub_updates();
    }
    until("the hub is looking", || hub_update().stage == UpdateStage::Checking).await;
    assert_eq!(node_status("first"), offered, "a node is not the one that looks");
    until("the hub has looked", || hub_update() == found).await;
    releases.hold_manifest_ms.store(0, Ordering::Release);
    assert_eq!(releases.asked("manifest.json"), looked + 1);

    // Not while the node has a call.
    let (line, call) = a_call_on("898603");
    first.engine.set_lines(vec![line]);
    first.engine.set_calls(vec![call]);
    until("the call is up", || !client.snapshot().live_calls.is_empty()).await;
    client.upgrade_node("first");
    until("no upgrade during a call", || node_status("first") == failed(UpdateFailure::CallInProgress)).await;
    client.upgrade_hub();
    until("nor of the hub", || hub_update() == failed(UpdateFailure::CallInProgress)).await;
    first.engine.set_calls(vec![]);
    until("the call is over", || client.snapshot().devices.iter().all(|device| device.active_calls.is_empty())).await;

    // Not where the node cannot put the package: said before any of it is sent.
    let node_dir = first_exe.parent().unwrap();
    fs::set_permissions(node_dir, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(node_dir.join("writable"), b"").is_err() {
        client.upgrade_node("first");
        until("no room for the package", || node_status("first") == failed(UpdateFailure::PermissionDenied)).await;
    }
    fs::set_permissions(node_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_file(node_dir.join("writable"));
    assert_eq!(fs::read(&first_exe).unwrap(), b"the program that runs");

    // The node is sent the package and becomes it: the file it runs from is the release's,
    // and the node ends to be started again.
    drop(first.engine);
    client.upgrade_node("first");
    assert_eq!(first.end.await.unwrap().unwrap(), NodeEnd::Upgraded);
    assert_eq!(fs::read(&first_exe).unwrap(), node_program);
    assert_eq!(fs::metadata(&first_exe).unwrap().permissions().mode() & 0o111, 0o111);
    assert_eq!(fs::read_dir(node_dir).unwrap().count(), 1);
    until("the node is restarting", || node_status("first").stage == UpdateStage::Restarting).await;

    // Back as the release, it has nothing newer to become, and nothing to say of it.
    let _first = node(node_config("first", &hub, &dir, upgrades(&first_exe, next())));
    until("the node is the release", || {
        let devices = client.snapshot().devices;
        devices[0].version == next() && devices[0].update == UpdateStatus::default()
    })
    .await;
    let row = project_cards(&client.snapshot().devices[0]).software;
    assert_eq!((row.version, row.tone, row.action), (next().to_string(), SoftwareTone::Idle, None));

    // The next node's package is the one the hub has kept. A node that comes back as the
    // version it was has not become the release.
    let second_exe = installed(&dir, "second");
    let second = node(node_config("second", &hub, &dir, upgrades(&second_exe, release::VERSION)));
    until("the second node is there", || node_status("second") == offered).await;
    drop(second.engine);
    client.upgrade_node("second");
    assert_eq!(second.end.await.unwrap().unwrap(), NodeEnd::Upgraded);
    assert_eq!(fs::read(&second_exe).unwrap(), node_program);
    assert_eq!(releases.asked(&node_target), 1);
    let _second = node(node_config("second", &hub, &dir, upgrades(&second_exe, release::VERSION)));
    until("the second node is as it was", || node_status("second") == failed(UpdateFailure::NotApplied)).await;

    // The hub becomes the release, and says that it is to be started again.
    let mut restarts = hub.restarts();
    client.upgrade_hub();
    until("the clients hear that the hub restarts", || hub_update().stage == UpdateStage::Restarting).await;
    tokio::time::timeout(Duration::from_secs(5), restarts.wait_for(|restart| *restart)).await.unwrap().unwrap();
    assert_eq!(fs::read(&hub_exe).unwrap(), hub_program);
    assert_eq!(releases.asked(&hub_target), 1);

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
            version: release::VERSION,
            exe: installed(&dir, "telrio-hub"),
        },
    )
    .await;
    let unread = UpdateStage::Failed { reason: UpdateFailure::Unreachable("HTTP 404".into()) };
    let hub_stage = |client: &TelrioClient| client.snapshot().hub.unwrap_or_default().update.stage;
    let node_dir = dir.join("node");
    fs::create_dir_all(&node_dir).unwrap();
    let node_upgrades = Upgrades {
        source: releases.source(&key),
        version: release::VERSION,
        exe: installed(&node_dir, "telrio-node"),
    };
    let _node = node(node_config("a-node", &hub, &node_dir, node_upgrades));

    // Nothing is published. The first client has the hub look, and the next ones do not: it
    // has only just looked. Nobody asked it to, so what it did not find is said to nobody.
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

    // A client that asks has it look again, and is told what came of it: that the hub could
    // not read the releases, which is said of the hub and not of its node.
    first.check_hub_updates();
    until("the hub has looked again", || releases.asked("manifest.json") == 2 && hub_stage(&first) == unread).await;
    until("the node is there", || first.snapshot().devices.iter().any(|device| device.online)).await;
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

/// This test binary, run as a node in a process of its own by the test below: one that
/// trusts the test's release key, says it is the version it is told to be, and starts again
/// as whatever has taken its place.
#[test]
fn as_a_node_in_a_process_of_its_own() {
    let Ok(hub) = std::env::var(AS_A_NODE) else {
        return;
    };
    let said = |name: &str| std::env::var(format!("{AS_A_NODE}_{name}")).unwrap();
    let dir = PathBuf::from(said("DIR"));
    let exe = PathBuf::from(said("EXE"));
    let key: Vec<u8> = (0..130).step_by(2).map(|at| u8::from_str_radix(&said("KEY")[at..at + 2], 16).unwrap()).collect();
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
            source: ReleaseSource { at: Vec::new(), key: key.try_into().unwrap() },
            version: std::env::var("NODE_VERSION").map_or(release::VERSION, |version| version.parse().unwrap()),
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
    let dir = PathBuf::from(format!("/tmp/tln-{:x}", telrio_proto::random_nonzero_u64() as u32));
    fs::create_dir_all(&dir).unwrap();

    // The node that runs is this test binary, and so is the release: behind a few lines that
    // answer for its version as a program of a release does, and have it say so to the hub.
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
            version: release::VERSION,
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
    let node = || client.snapshot().devices.iter().find(|device| device.device_id == "in-a-process").cloned();
    let status = || node_update(&client, "in-a-process");
    let offered = UpdateStatus { newer: newer(), stage: UpdateStage::Idle };
    until("the node is there, with a release for it", || node().is_some_and(|node| node.online) && status() == offered).await;
    let started = node().unwrap();
    assert_eq!(started.version, release::VERSION);

    client.upgrade_node("in-a-process");
    until("the node is back as the release", || {
        node().is_some_and(|node| node.online && node.version == next() && node.boot_id != started.boot_id)
            && status() == UpdateStatus::default()
    })
    .await;
    // In the process it was, and it holds the lock on its state again.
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
///   signed with the key the node's build carries (as `sign_release` writes it);
/// - `TELRIO_LIVE_BIND`: the address of this host the hub listens on, which is the node's
///   `hub=`;
///   `TELRIO_AGENT_SECRET`: the node's `secret=`; `TELRIO_LIVE_DEVICE`: the node's id;
/// - `TELRIO_LIVE_UNRUNNABLE`, set when the package is one the device cannot run: the node
///   is then to refuse it and stay as it is.
/// It prints where the node stands at every change (`LIVE_UPGRADE ...`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a node on a device"]
async fn live_upgrade_of_a_node() {
    let said = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let release_dir = PathBuf::from(said("TELRIO_LIVE_RELEASE"));
    let device_id = said("TELRIO_LIVE_DEVICE");
    let unrunnable = std::env::var_os("TELRIO_LIVE_UNRUNNABLE").is_some();

    let releases = serve_releases().await;
    for file in fs::read_dir(&release_dir).unwrap().flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        if name == "manifest.json" {
            *releases.manifest.lock().unwrap() = Some(fs::read_to_string(file.path()).unwrap());
        } else {
            releases.packages.lock().unwrap().insert(name, fs::read(file.path()).unwrap());
        }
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
            version: release::VERSION,
            exe: installed(&dir, "telrio-hub"),
        }),
    })
    .await
    .unwrap();
    let client = TelrioClient::start_with_handle(&tokio::runtime::Handle::current(), None, ClientPlatform::Cli);
    client.connect(HubEndpoint::from(hub.addr), TOKEN, Some("Test"));

    // The node and where it stands, said whenever either changes.
    let began = Instant::now();
    let mut last = None;
    let mut look = || {
        let snapshot = client.snapshot();
        let node = snapshot.devices.iter().find(|device| device.device_id == device_id);
        let seen = node.map(|node| (node.online, node.version, node.boot_id));
        let status = node.map(|node| node.update.clone()).unwrap_or_default();
        if last.as_ref() != Some(&(seen, status.clone())) {
            println!("LIVE_UPGRADE {:6.1}s {seen:?} {status:?}", began.elapsed().as_secs_f32());
            last = Some((seen, status.clone()));
        }
        (seen, status)
    };
    // A device takes its time over a package: to write it, and to start again.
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
        let refused = UpdateStage::Failed { reason: UpdateFailure::Unrunnable };
        until_within(patience, "the node refuses the package", || look().1.stage == refused).await;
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
