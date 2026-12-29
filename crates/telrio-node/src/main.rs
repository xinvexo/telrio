use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use telrio_node::modem::{Modem, Radio};
use telrio_node::{run_console, run_node, EngineConfig, InstanceLock, NodeConfig, NodeEnd};
use telrio_proto::release::{self, Upgrades};
use telrio_proto::{HubEndpoint, DEFAULT_HUB_PORT};

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[unsafe(export_name = "getrandom")]
unsafe extern "C" fn linux_getrandom(buffer: *mut libc::c_void, length: usize, flags: libc::c_uint) -> isize {
    let mut probe = 0u8;
    let destination = if length == 0 { std::ptr::from_mut(&mut probe).cast() } else { buffer };
    let result = unsafe { libc::syscall(libc::SYS_getrandom, destination, length.max(1), flags) };
    if result == 0 {
        unsafe { *libc::__errno_location() = libc::ENOSYS };
        return -1;
    }
    if length == 0 && result > 0 { 0 } else { result as isize }
}

/// Timestamped lines on stderr. Our own crates log at the chosen level; dependencies only get a
/// say for errors (their warnings are mostly routine ICE chatter).
struct StderrLog {
    /// Monotonic and wall-clock time of the previous line: a wall clock that was set in between
    /// (NITZ, NTP) is called out, or the stamps around it would tell a wrong story.
    last: Mutex<Option<(Instant, Duration)>>,
}

static LOGGER: StderrLog = StderrLog { last: Mutex::new(None) };

impl log::Log for StderrLog {
    fn enabled(&self, meta: &log::Metadata) -> bool {
        meta.target().starts_with("telrio") || meta.level() <= log::Level::Error
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let mono = Instant::now();
        let stepped = self
            .last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace((mono, now))
            .map(|(m, w)| (now.as_secs_f64() - w.as_secs_f64()) - (mono - m).as_secs_f64())
            .filter(|step| step.abs() >= 2.0);
        if let Some(step) = stepped {
            eprintln!("(system clock set {step:+.0} s)");
        }
        // Whatever width `time_t` has on this target.
        let secs = now.as_secs() as _;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        unsafe { libc::localtime_r(&secs, &mut tm) };
        eprintln!(
            "{:02}:{:02}:{:02}.{:03} {:<5} {}",
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            now.subsec_millis(),
            record.level(),
            record.args()
        );
    }

    fn flush(&self) {}
}

fn set_log_level(name: &str) -> bool {
    match name.parse::<log::LevelFilter>() {
        Ok(level) => {
            log::set_max_level(level);
            true
        }
        Err(_) => false,
    }
}

fn print_usage() {
    eprintln!(
        "telrio-node — on-device VoWiFi / VoLTE, SMS and eUICC daemon for Telrio\n\n\
         Usage:\n\
           telrio-node [OPTIONS]                 run as a node of a Telrio Hub\n\
           telrio-node console [OPTIONS]         run the lines from this terminal, no hub\n\
           telrio-node probe [OPTIONS]           detect modem/reader, model and active SIM\n\
           telrio-node euicc-list [OPTIONS]      list the eUICC's profiles\n\
           telrio-node euicc-enable <ICCID> [OPTIONS]\n\
           telrio-node at <COMMAND> [OPTIONS]    send one AT command, print the answer\n\n\
         Options:\n\
           --config <PATH>          Optional key=value config file\n\
           --node-id <ID>           Optional explicit node ID override (default: hardware-derived)\n\
           --hub <ADDRESS>          Telrio Hub: HOST[:PORT] where it listens (default: 127.0.0.1:9472),\n\
                                    or wss://HOST[:PORT] behind a TLS proxy or a CDN\n\
           --secret <SECRET>        Shared secret matching telrio-hub --agent-secret\n\
           --socks5 <HOST:PORT>     Optional local SOCKS5 tunnel proxy (e.g. 127.0.0.1:7890)\n\
           --modem <SPEC>           SIM / modem access: auto (default), wwan[:wwan0], qmi:<at>,<qmi>,\n\
                                    pcsc[:<reader>], serial:/dev/ttyUSB2, at-unix[-framed]:/path,\n\
                                    cmd:/path, or none\n\
           --iccids <CSV>           eUICC profiles to keep registered as lines (default: the\n\
                                    one line follows whatever SIM is present)\n\
           --home-iccid <ICCID>     Profile that stays enabled on the modem and may use VoLTE\n\
           --home-volte             Prefer cellular VoLTE over VoWiFi on --home-iccid\n\
           --epdg <HOST>            ePDG hostname override\n\
           --apn <APN>              IMS APN (default: ims)\n\
           --wan-iface <IFACE>      Network interface VoWiFi tunnels are pinned to\n\
           --volte-iface <IFACE>    Network interface of the modem's IMS bearer\n\
           --legacy-ike             Offer the SHA-1 / MODP-1024 IKE proposal first\n\
           --mtu <BYTES>            Largest IP packet exchanged with the IMS network (default\n\
                                    1140); lower it on a WAN path that drops large datagrams\n\
           --state-dir <DIR>        Message / call history and runtime line settings\n\
           --log-level <LEVEL>      error, warn, info (default), debug or trace (full SIP)\n\
           --record-dir <DIR>       console: save received call audio as WAV files\n\
           -V, --version            Say which version this is\n\
           -h, --help               Show this message"
    );
}

fn parse_host_port(s: &str) -> Option<(String, u16)> {
    let (h, p) = s.rsplit_once(':')?;
    let port: u16 = p.parse().ok()?;
    if h.is_empty() || port == 0 {
        return None;
    }
    Some((h.to_string(), port))
}

fn parse_iccids(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "auto")
        .map(str::to_string)
        .collect()
}

fn is_true(v: &str) -> bool {
    v != "0" && v != "false"
}

fn apply_config_file(path: &str, cfg: &mut NodeConfig) {
    let Ok(raw) = fs::read_to_string(path) else {
        eprintln!("warning: cannot read config file {path}");
        return;
    };
    let mut use_socks = cfg.socks5_addr.is_some();
    let (mut socks_host, mut socks_port) = cfg.socks5_addr.clone().unwrap_or_else(|| ("127.0.0.1".into(), 7890));

    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "node_id" | "device_id" => cfg.node_id = v.to_string(),
            "hub" => match HubEndpoint::parse(v) {
                Ok(hub) => cfg.hub = hub,
                Err(e) => eprintln!("warning: invalid hub '{v}' in {path}: {e}"),
            },
            "secret" => cfg.secret = v.to_string(),
            "modem" => cfg.ims.modem_spec = v.to_string(),
            "sim_lock" => cfg.ims.modem_lock = v.to_string(),
            "epdg" => cfg.ims.epdg_override = v.to_string(),
            "apn" => cfg.ims.apn = v.to_string(),
            "wan_iface" => cfg.ims.wan_iface = v.to_string(),
            "volte_iface" => cfg.ims.volte_iface = v.to_string(),
            "iccids" => cfg.ims.iccids = parse_iccids(v),
            "home_iccid" => cfg.ims.home_iccid = v.to_string(),
            "home_volte" => cfg.ims.home_volte = is_true(v),
            "legacy_ike" => cfg.ims.legacy_ike = is_true(v),
            "mtu" => cfg.ims.mtu = v.parse().unwrap_or(cfg.ims.mtu),
            "state_dir" => cfg.ims.state_dir = PathBuf::from(v),
            "log_level" => {
                if !set_log_level(v) {
                    eprintln!("warning: invalid log_level '{v}' in {path}");
                }
            }
            "use_socks5" => use_socks = is_true(v),
            "socks_host" => socks_host = v.to_string(),
            "socks_port" => socks_port = v.parse().unwrap_or(socks_port),
            "socks5" => {
                if let Some((h, p)) = parse_host_port(v) {
                    (use_socks, socks_host, socks_port) = (true, h, p);
                }
            }
            _ => {}
        }
    }
    cfg.socks5_addr = use_socks.then_some((socks_host, socks_port));
}

/// Selected CLI subcommand mode.
enum Mode {
    Node,
    Console,
    Probe,
    EuiccList,
    EuiccEnable(String),
    At(String),
}

/// One-shot access to the card or modem, without starting the daemon.
fn run_card_command(mode: &Mode, cfg: &EngineConfig) -> ExitCode {
    let _instance_lock = if !cfg.state_dir.as_os_str().is_empty() {
        match InstanceLock::acquire(&cfg.state_dir) {
            Ok(lock) => Some(lock),
            Err(e) => {
                eprintln!("error: {e} (stop the running telrio-node service before direct port access)");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let Some(mut modem) = Modem::open(&cfg.modem_spec, &cfg.modem_lock) else {
        eprintln!("error: no modem or card reader found (tried '{}')", cfg.modem_spec);
        return ExitCode::FAILURE;
    };
    let result = match mode {
        Mode::At(cmd) => match modem.baseband() {
            Some(bb) => bb.raw(cmd, Duration::from_secs(30)).map(|answer| answer.trim().to_string()),
            None => Err("a card reader takes no AT commands".into()),
        },
        Mode::Probe => {
            let model = modem.hardware_model();
            let has_cellular = modem.has_baseband();
            let qmi = modem.baseband().is_some_and(|bb| bb.has_qmi());
            // Equipment identity remains useful even when the SIM slot is empty.
            let imei = modem.baseband().and_then(|bb| bb.imei()).unwrap_or_default();
            let identity = modem.identity().ok();
            let euicc = modem.profiles().ok();
            Ok(serde_json::json!({
                "ok": true,
                "driver": modem.name(),
                "has_cellular": has_cellular,
                "qmi_uim": qmi,
                "model": model,
                "iccid": identity.as_ref().map(|i| i.iccid.as_str()).unwrap_or(""),
                "imsi": identity.as_ref().map(|i| i.imsi.as_str()).unwrap_or(""),
                "imei": if imei.is_empty() { identity.as_ref().map(|i| i.imei.as_str()).unwrap_or("") } else { imei.as_str() },
                "mcc": identity.as_ref().map(|i| i.mcc.as_str()).unwrap_or(""),
                "mnc": identity.as_ref().map(|i| i.mnc.as_str()).unwrap_or(""),
                "impi": identity.as_ref().map(|i| i.impi.as_str()).unwrap_or(""),
                "domain": identity.as_ref().map(|i| i.domain.as_str()).unwrap_or(""),
                "impu": identity.as_ref().map(|i| i.impu.as_str()).unwrap_or(""),
                "psi_smsc": identity.as_ref().map(|i| i.psi_smsc.as_str()).unwrap_or(""),
                "smsc": identity.as_ref().map(|i| i.smsc.as_str()).unwrap_or(""),
                "epdg": identity.as_ref().map(|i| i.default_epdg_host()).unwrap_or_default(),
                "eid": euicc.as_ref().map(|(eid, _)| eid.as_str()).unwrap_or(""),
                "esim_profiles": euicc.map(|(_, p)| p).unwrap_or_default(),
            })
            .to_string())
        }
        Mode::EuiccEnable(iccid) => {
            // The radio goes back to where it is found: on, unless the modem is in flight mode.
            let radio_on = modem.baseband().is_none_or(|bb| bb.radio() != Ok(Radio::Flight));
            modem.enable_profile(iccid).map(|()| {
                // How the restart went is the card's to show (`probe`), not this answer's.
                let _ = modem.restart_card(radio_on);
                serde_json::json!({ "ok": true, "enabled": iccid }).to_string()
            })
        }
        _ => {
            let model = modem.hardware_model();
            modem.profiles().map(|(eid, profiles)| {
                serde_json::json!({
                    "ok": true,
                    "driver": modem.name(),
                    "model": model,
                    "eid": eid,
                    "profiles": profiles,
                })
                .to_string()
            })
        }
    };
    match result {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Resolves on Ctrl-C, SIGTERM, or SIGHUP, so service-manager stops and session teardowns
/// always de-register active IMS lines and tear down bearers cleanly before exit.
async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    let terminated = async {
        match term.as_mut() {
            Some(t) => {
                t.recv().await;
            }
            None => std::future::pending().await,
        }
    };
    let hung_up = async {
        match hup.as_mut() {
            Some(h) => {
                h.recv().await;
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminated => {}
        _ = hung_up => {}
    }
}

fn main() -> ExitCode {
    let mut raw_args: Vec<String> = env::args().skip(1).collect();
    let mode = match raw_args.first().map(String::as_str) {
        Some("console") => Mode::Console,
        Some("probe") => Mode::Probe,
        Some("euicc-list") => Mode::EuiccList,
        Some(sub @ ("euicc-enable" | "at")) => {
            let Some(operand) = raw_args.get(1).filter(|a| !a.starts_with('-')).cloned() else {
                eprintln!("usage: telrio-node euicc-enable <ICCID> [OPTIONS] | telrio-node at <COMMAND> [OPTIONS]");
                return ExitCode::FAILURE;
            };
            let at = sub == "at";
            raw_args.remove(1);
            if at {
                Mode::At(operand)
            } else {
                Mode::EuiccEnable(operand)
            }
        }
        _ => Mode::Node,
    };
    if !matches!(mode, Mode::Node) {
        raw_args.remove(0);
    }
    let console = matches!(mode, Mode::Console);
    let _ = log::set_logger(&LOGGER);
    if !env::var("TELRIO_LOG").is_ok_and(|v| set_log_level(&v)) {
        log::set_max_level(log::LevelFilter::Info);
    }
    let mut record_dir = None;

    let mut cfg = NodeConfig {
        node_id: String::new(),
        hub: HubEndpoint::from(SocketAddr::from(([127, 0, 0, 1], DEFAULT_HUB_PORT))),
        secret: env::var("TELRIO_AGENT_SECRET").unwrap_or_default(),
        socks5_addr: None,
        ims: EngineConfig::default(),
        upgrades: Upgrades::of_this_program(telrio_node::VERSION)
            .inspect_err(|e| eprintln!("telrio-node cannot tell which file it runs from, and will not upgrade: {e}"))
            .ok(),
    };
    let exe = cfg.upgrades.as_ref().map(|upgrades| upgrades.exe.clone());

    let mut args = raw_args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_default();
        match arg.as_str() {
            "--config" => apply_config_file(&value(), &mut cfg),
            "--node-id" => cfg.node_id = value(),
            "--hub" => match HubEndpoint::parse(&value()) {
                Ok(hub) => cfg.hub = hub,
                Err(e) => {
                    eprintln!("invalid --hub <ADDRESS>: {e}");
                    return ExitCode::FAILURE;
                }
            },
            "--secret" => cfg.secret = value(),
            "--socks5" => {
                let Some(v) = parse_host_port(&value()) else {
                    eprintln!("invalid --socks5 <HOST:PORT>");
                    return ExitCode::FAILURE;
                };
                cfg.socks5_addr = Some(v);
            }
            "--modem" => cfg.ims.modem_spec = value(),
            "--sim-lock" => cfg.ims.modem_lock = value(),
            "--iccids" => cfg.ims.iccids = parse_iccids(&value()),
            "--home-iccid" => cfg.ims.home_iccid = value(),
            "--home-volte" => cfg.ims.home_volte = true,
            "--epdg" => cfg.ims.epdg_override = value(),
            "--apn" => cfg.ims.apn = value(),
            "--wan-iface" => cfg.ims.wan_iface = value(),
            "--volte-iface" => cfg.ims.volte_iface = value(),
            "--legacy-ike" => cfg.ims.legacy_ike = true,
            "--mtu" => match value().parse() {
                Ok(mtu) => cfg.ims.mtu = mtu,
                Err(_) => {
                    eprintln!("invalid --mtu <BYTES>");
                    return ExitCode::FAILURE;
                }
            },
            "--state-dir" => cfg.ims.state_dir = PathBuf::from(value()),
            "--log-level" => {
                if !set_log_level(&value()) {
                    eprintln!("invalid --log-level (error, warn, info, debug or trace)");
                    return ExitCode::FAILURE;
                }
            }
            "--record-dir" => record_dir = Some(PathBuf::from(value())),
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            // Pre-commit smoke check invoked during in-place self-upgrade.
            "-V" | "--version" => {
                release::say_version("telrio-node", telrio_node::VERSION);
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_usage();
                return ExitCode::FAILURE;
            }
        }
    }

    if matches!(mode, Mode::Probe | Mode::EuiccList | Mode::EuiccEnable(_) | Mode::At(_)) {
        return run_card_command(&mode, &cfg.ims);
    }
    if console && !cfg.ims.enabled() {
        eprintln!("error: the console needs a SIM (--modem auto, pcsc, serial:..., ...)");
        return ExitCode::FAILURE;
    }
    if !console && cfg.secret.is_empty() {
        eprintln!("error: --secret (or TELRIO_AGENT_SECRET) is required");
        return ExitCode::FAILURE;
    }

    // A worker for every core, and two at the least. A line in a call keeps one busy for
    // milliseconds at a time (the codecs), and what arrives meanwhile for another task, a
    // voice packet or a check of the direct path, is taken by a worker that is free. On one
    // core the second is the system's way of letting that happen.
    let workers = std::thread::available_parallelism().map_or(2, |cores| cores.get().max(2));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("build telrio-node runtime");

    rt.block_on(async move {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = stop_tx.send(true);
        });
        if console {
            cfg.ims.socks5_addr = cfg.socks5_addr;
            let _lock = if !cfg.ims.state_dir.as_os_str().is_empty() {
                match InstanceLock::acquire(&cfg.ims.state_dir) {
                    Ok(lock) => Some(lock),
                    Err(e) => {
                        eprintln!("telrio-node fatal error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };
            run_console(cfg.ims, record_dir, stop_rx).await;
            return ExitCode::SUCCESS;
        }
        match run_node(cfg, stop_rx).await {
            Ok(NodeEnd::Stopped) => ExitCode::SUCCESS,
            Ok(NodeEnd::Upgraded) => {
                let exe = exe.unwrap_or_default();
                eprintln!("telrio-node could not start again as {}: {}", exe.display(), release::restart(&exe));
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("telrio-node fatal error: {e}");
                ExitCode::FAILURE
            }
        }
    })
}
