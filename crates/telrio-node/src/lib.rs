//! `telrio-node`: the on-device daemon that puts phone lines behind a `telrio-hub`.
//!
//! - `ims`: the built-in telephony backend — VoWiFi / VoLTE registration, calls and SMS in
//!   userspace.
//! - `modem`: the device the SIM sits in (a cellular modem or a card reader), as typed
//!   operations on the card and the baseband.
//! - `node`: the device's state and the hub's commands; `history`: the texts and calls it
//!   keeps for the hub.
//! - `hub_link` / `audio`: the authenticated link to the hub, and the passing on of a call's
//!   voice between its line and the client that has the call.
//! - `console`: the engine driven from a terminal, with no hub involved.

pub mod ims;
pub mod modem;

mod audio;
mod console;
mod hex;
mod history;
mod hub_link;
mod node;

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use telrio_proto::net::{host_addrs, host_moved};
use telrio_proto::release::Upgrades;
use telrio_proto::{random_jitter_backoff, BatteryTelemetry, HubEndpoint, LinkTiming};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::audio::AudioRouter;
use crate::hub_link::{run_hub_session, HubOutcome};
use crate::ims::engine::{Engine, EngineRecord};
use crate::ims::line::MediaSink;
use crate::node::Node;

pub use crate::console::run_console;
pub use crate::ims::engine::{EngineConfig, EngineHarness, EngineRequest, EngineSnapshot};

/// The version of this `telrio-node` build.
pub const VERSION: telrio_proto::SemVer = telrio_proto::SemVer::must_parse(env!("CARGO_PKG_VERSION"));

/// Process-wide exclusive file lock on `<state_dir>/node.lock` (`flock(LOCK_EX | LOCK_NB)`).
/// Prevents two `telrio-node` processes (or a CLI card command against a live daemon) from
/// racing over the same AT/QMI ports, eUICC logical channels, or Hub node identity.
pub struct InstanceLock {
    _fd: OwnedFd,
}

impl InstanceLock {
    pub fn acquire(state_dir: &Path) -> Result<Self, String> {
        if state_dir.as_os_str().is_empty() {
            return Err("state_dir cannot be empty".into());
        }
        fs::create_dir_all(state_dir)
            .map_err(|e| format!("create state_dir {}: {e}", state_dir.display()))?;
        let lock_path = state_dir.join("node.lock");
        let c_path = CString::new(lock_path.to_string_lossy().as_bytes())
            .map_err(|_| format!("invalid lock path {}", lock_path.display()))?;
        // SAFETY: `c_path` is a valid NUL-terminated path; descriptor is wrapped immediately.
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return Err(format!(
                "open {}: {}",
                lock_path.display(),
                io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `fd` is a valid open file descriptor.
        if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let mut buf = [0u8; 32];
            // SAFETY: `buf` is valid for 32 bytes.
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            let holder = (n > 0)
                .then(|| String::from_utf8_lossy(&buf[..n as usize]).trim().to_string())
                .filter(|s| !s.is_empty());
            let who = match holder {
                Some(pid) => format!(" (pid {pid})"),
                None => String::new(),
            };
            return Err(format!(
                "another telrio-node instance{who} already holds {}",
                lock_path.display()
            ));
        }
        let pid_line = format!("{}\n", std::process::id());
        unsafe {
            let _ = libc::ftruncate(fd.as_raw_fd(), 0);
            let _ = libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET);
            let _ = libc::write(fd.as_raw_fd(), pid_line.as_ptr().cast(), pid_line.len());
        }
        Ok(Self { _fd: fd })
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub node_id: String,
    pub hub: HubEndpoint,
    pub secret: String,
    pub socks5_addr: Option<(String, u16)>,
    pub ims: EngineConfig,
    /// Self-upgrade target configuration (`None` rejects remote upgrades).
    pub upgrades: Option<Upgrades>,
}

/// How a node came to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeEnd {
    /// It was told to stop.
    Stopped,
    /// It has become a newer release, and is to be started again as it (`release::restart`).
    Upgraded,
}

pub fn read_linux_battery_telemetry() -> Option<BatteryTelemetry> {
    let base = Path::new("/sys/class/power_supply");
    for name in ["battery", "BAT0", "BAT1"] {
        let dir = base.join(name);
        let read = |file: &str| fs::read_to_string(dir.join(file)).ok();
        let Some(pct) = read("capacity")
            .and_then(|s| s.trim().parse::<u8>().ok())
            .filter(|p| *p <= 100)
        else {
            continue;
        };
        let charger_present = fs::read_to_string(base.join("charger/present"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let charging = charger_present > 0 || read("status").is_some_and(|s| s.contains("Charging"));
        // Vendors report tenths of a degree and micro- or millivolts; normalise both.
        let raw_t = read("temp").and_then(|s| s.trim().parse::<i32>().ok()).unwrap_or(28);
        let temp_c = if (-40..=120).contains(&raw_t) { raw_t } else { raw_t / 10 } as i16;
        let raw_v = read("voltage_now").and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        let voltage_mv = if raw_v > 20_000 { raw_v / 1000 } else { raw_v } as u16;
        return Some(BatteryTelemetry {
            percent: pct,
            charging,
            temp_c,
            voltage_mv,
        });
    }
    None
}

pub async fn run_node(cfg: NodeConfig, shutdown_rx: watch::Receiver<bool>) -> std::io::Result<NodeEnd> {
    run_node_with_timing(cfg, LinkTiming::default(), shutdown_rx).await
}

pub async fn run_node_with_timing(
    cfg: NodeConfig,
    link_timing: LinkTiming,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<NodeEnd> {
    run_node_inner(cfg, None, link_timing, shutdown_rx).await
}

/// Pre-constructed `Engine` + `AudioRouter` bundle for full-stack integration tests.
pub struct TestNodeBackend {
    audio: Arc<AudioRouter>,
    engine: Engine,
    records: mpsc::UnboundedReceiver<EngineRecord>,
}

pub fn test_engine_harness(device_id: impl Into<String>) -> (TestNodeBackend, EngineHarness) {
    let audio = Arc::new(AudioRouter::new());
    let (engine, records, harness) =
        Engine::harness(device_id, Arc::clone(&audio) as Arc<dyn MediaSink>);
    (
        TestNodeBackend {
            audio,
            engine,
            records,
        },
        harness,
    )
}

pub async fn run_node_with_harness(
    cfg: NodeConfig,
    backend: TestNodeBackend,
    link_timing: LinkTiming,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<NodeEnd> {
    run_node_inner(cfg, Some(backend), link_timing, shutdown_rx).await
}

async fn run_node_inner(
    cfg: NodeConfig,
    backend: Option<TestNodeBackend>,
    link_timing: LinkTiming,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<NodeEnd> {
    let _instance_lock = if !cfg.ims.state_dir.as_os_str().is_empty() {
        Some(
            InstanceLock::acquire(&cfg.ims.state_dir)
                .map_err(|e| io::Error::new(io::ErrorKind::AddrInUse, e))?,
        )
    } else {
        None
    };

    let (audio, engine, records) = match backend {
        Some(backend) => (backend.audio, Some(backend.engine), Some(backend.records)),
        None if cfg.ims.enabled() => {
            let audio = Arc::new(AudioRouter::new());
            let mut ims_cfg = cfg.ims.clone();
            if ims_cfg.socks5_addr.is_none() {
                ims_cfg.socks5_addr.clone_from(&cfg.socks5_addr);
            }
            let (engine, records) = Engine::start(ims_cfg, audio.clone()).await;
            (audio, Some(engine), Some(records))
        }
        None => (Arc::new(AudioRouter::new()), None, None),
    };

    let poll_host_battery = engine.is_none() || cfg.ims.enabled();
    let node = Arc::new(Node::new(cfg, audio, engine));

    let mut tasks = JoinSet::new();
    if let Some(engine) = node.engine() {
        let mut snap_rx = engine.snapshot();
        let n = Arc::clone(&node);
        tasks.spawn(async move {
            loop {
                let _ = snap_rx.borrow_and_update();
                n.apply_engine();
                if snap_rx.changed().await.is_err() {
                    break;
                }
            }
        });
    }
    let (finish_records, mut finished) = oneshot::channel();
    let mut writers = JoinSet::new();
    if let Some(mut records) = records {
        let target = Arc::clone(&node);
        writers.spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut finished, if !records.is_closed() => records.close(),
                    record = records.recv() => match record {
                        Some(EngineRecord::Sms(record)) => target.take_sms(vec![record]),
                        Some(EngineRecord::Call(record)) => target.take_calls(vec![record]),
                        None => break,
                    }
                }
            }
        });
    }
    if poll_host_battery && Path::new("/sys/class/power_supply").exists() {
        let n = Arc::clone(&node);
        tasks.spawn(async move {
            loop {
                let battery = read_linux_battery_telemetry();
                n.update_device(|d| d.battery = battery);
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
    }

    // The link to the hub, brought up again whenever it goes down.
    let initial_backoff = Duration::from_millis(500);
    let mut backoff = initial_backoff;
    // A node that has become a newer release has closed its link, and brings up no other.
    while !*shutdown_rx.borrow() && !node.upgraded() {
        let started = std::time::Instant::now();
        let outcome = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = run_hub_session(&node, link_timing) => res,
        };
        if node.upgraded() {
            break;
        }
        backoff = match outcome {
            HubOutcome::NoRoute => initial_backoff,
            // The next link is tried at once, from whatever network the host is on now.
            HubOutcome::NetworkChanged => {
                backoff = initial_backoff;
                continue;
            }
            HubOutcome::Untrusted => Duration::from_secs(15),
            HubOutcome::Disconnected if started.elapsed() > Duration::from_secs(30) => initial_backoff,
            HubOutcome::Disconnected => backoff,
        };
        let sleep_for = random_jitter_backoff(backoff);
        // A host whose addresses change while the hub is waited for has come to a network
        // or left one: the moment to try, however long the wait had grown.
        let stood = host_addrs();
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = tokio::time::sleep(sleep_for) => {}
            _ = host_moved(&stood) => backoff = initial_backoff,
        }
        backoff = (backoff * 2).min(Duration::from_secs(15));
    }

    node.audio.stop_p2p();
    node.set_hub(None);
    tasks.shutdown().await;
    if let Some(engine) = node.engine() {
        // Leave the network politely: de-register every line and delete its tunnel.
        engine.shutdown().await;
    }
    let _ = finish_records.send(());
    if let Some(result) = writers.join_next().await {
        result.map_err(io::Error::other)?;
    }
    Ok(if node.upgraded() { NodeEnd::Upgraded } else { NodeEnd::Stopped })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn shutdown_drains_the_record_queue_even_with_a_live_sender() {
        let dir = PathBuf::from(format!("/tmp/telrio-drain-{}", std::process::id()));
        let config = NodeConfig {
            node_id: "test".into(),
            hub: HubEndpoint::parse("127.0.0.1").unwrap(),
            secret: "secret".into(),
            socks5_addr: None,
            ims: EngineConfig {
                state_dir: dir.clone(),
                modem_spec: "none".into(),
                ..Default::default()
            },
            upgrades: None,
        };
        let (backend, mut harness) = test_engine_harness("test");
        let (stop, stopped) = watch::channel(false);
        let node = tokio::spawn(run_node_with_harness(config, backend, LinkTiming::default(), stopped));
        stop.send_replace(true);
        harness.push_calls([telrio_proto::DeviceCallRecord {
            remote_id: "1_1".into(),
            line_iccid: "line".into(),
            line_number: String::new(),
            line_label: String::new(),
            direction: telrio_proto::CallDirection::Inbound,
            peer_number: "1234".into(),
            duration_sec: 3,
            answered: true,
            timestamp_sec: 1,
        }]);
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(harness.next_request().await.is_none());
            node.await.unwrap().unwrap();
        }).await.unwrap();
        assert!(fs::read_to_string(dir.join("calls.jsonl")).unwrap().contains("1234"));
        drop(InstanceLock::acquire(&dir).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn instance_lock_prevents_concurrent_owners_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "telrio-instance-lock-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let first = InstanceLock::acquire(&dir).expect("first lock succeeds");
        let err = match InstanceLock::acquire(&dir) {
            Ok(_) => panic!("second concurrent InstanceLock must fail"),
            Err(e) => e,
        };
        assert!(
            err.contains(&format!("pid {}", std::process::id())),
            "unexpected error: {err}"
        );
        drop(first);
        let _reacquired = InstanceLock::acquire(&dir).expect("lock succeeds after first drops");
        let _ = fs::remove_dir_all(&dir);
    }
}
