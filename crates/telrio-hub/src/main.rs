use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use telrio_hub::apns::{ApnsConfig, ApnsPusher, DirectApns};
use telrio_hub::hub::{HubRuntime, HubServerConfig};
use telrio_hub::relay::{
    BoundPushRelay, RelayLimits, RelayServerConfig, DEFAULT_ALLOWED_BUNDLE_ID, DEFAULT_RELAY_PORT,
};
use telrio_proto::release::{self, Upgrades};
use telrio_proto::StunServer;

/// The date of a day counted from 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn date_of_day(day: u64) -> (u64, u64, u64) {
    let z = day + 719_468;
    let (era, day_of_era) = (z / 146_097, z % 146_097);
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months counted from March, so that the leap day comes last.
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day_of_month = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 { month_from_march + 3 } else { month_from_march - 9 };
    (year_of_era + era * 400 + u64::from(month <= 2), month, day_of_month)
}

/// Lines on stderr, stamped in UTC: what the hub's own crates have to say, and errors of others.
struct StderrLog;

impl log::Log for StderrLog {
    fn enabled(&self, meta: &log::Metadata) -> bool {
        meta.target().starts_with("telrio") || meta.level() <= log::Level::Error
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let (year, month, day) = date_of_day(now / 86_400);
        let (hour, minute, second) = (now / 3600 % 24, now / 60 % 60, now % 60);
        eprintln!(
            "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}Z {:<5} {}",
            record.level(),
            record.args()
        );
    }

    fn flush(&self) {}
}

fn init_logger() {
    let _ = log::set_logger(&StderrLog);
    log::set_max_level(log::LevelFilter::Info);
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    let terminated = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminated = std::future::pending::<()>();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminated => {}
    }
}

fn print_usage() {
    eprintln!(
        "telrio-hub — Private VoIP & SMS Relay Hub for Telrio\n\n\
         Usage:\n\
           telrio-hub [OPTIONS]\n\
           telrio-hub relay [RELAY_OPTIONS]\n\n\
         Hub Options:\n\
           --data-dir <DIR>         Where messages and call history are kept (default: ./telrio-data)\n\
           --bind <ADDR>            Address nodes and clients connect to, WebSocket over TCP, with\n\
                                    STUN on the same UDP port (default: 0.0.0.0:9472)\n\
           --stun <HOST[:PORT]>     STUN server the two ends of a call ask instead of the hub's own\n\
                                    (port 3478 unless given): for a hub behind a proxy or a CDN,\n\
                                    which passes no UDP on\n\
           --agent-secret <SECRET>  Secret shared with the nodes (or TELRIO_AGENT_SECRET)\n\
           --client-token <TOKEN>   Secret shared with the clients (or TELRIO_CLIENT_TOKEN)\n\
           --apns-relay <URL>       Stateless blind Push Relay URL (or TELRIO_APNS_RELAY)\n\
           --apns-team-id <TEAM>    Apple Developer Team ID for direct APNs HTTP/2 push\n\
           --apns-key-id <KID>      Apple APNs .p8 Key ID\n\
           --apns-key-file <PATH>   Path to Apple AuthKey_<KID>.p8 file\n\
           --demo                   Enable App Store Review Sandbox device (Echo Test & Auto-Reply SMS)\n\
           -V, --version            Say which version this is\n\
           -h, --help               Show this message"
    );
}

fn print_relay_usage() {
    eprintln!(
        "telrio-hub relay — Stateless Blind APNs Stamping Relay\n\n\
         Usage:\n\
           telrio-hub relay [OPTIONS]\n\n\
         Options:\n\
           --bind <ADDR>            HTTP listen address (default: 127.0.0.1:9473 or TELRIO_RELAY_BIND)\n\
           --bundle-id <BUNDLE>     Locked App Store bundle ID (default: com.xinvexo.telrio)\n\
           --apns-team-id <TEAM>    Apple Developer Team ID (or TELRIO_APNS_TEAM_ID)\n\
           --apns-key-id <KID>      Apple .p8 Key ID with APNs (or TELRIO_APNS_KEY_ID)\n\
           --apns-key-file <PATH>   Path to AuthKey_<KID>.p8 file (or TELRIO_APNS_KEY_FILE)\n\
           --trust-proxy-headers    Take the last address in X-Forwarded-For as the client's\n\
           -h, --help               Show this message"
    );
}

async fn run_relay(mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut bind = SocketAddr::from(([127, 0, 0, 1], DEFAULT_RELAY_PORT));
    if let Ok(raw) = env::var("TELRIO_RELAY_BIND") {
        match raw.parse() {
            Ok(a) => bind = a,
            Err(e) => {
                eprintln!("invalid TELRIO_RELAY_BIND {raw}: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let mut bundle_id =
        env::var("TELRIO_APNS_BUNDLE_ID").unwrap_or_else(|_| DEFAULT_ALLOWED_BUNDLE_ID.to_string());
    let mut apns_team_id = env::var("TELRIO_APNS_TEAM_ID").unwrap_or_default();
    let mut apns_key_id = env::var("TELRIO_APNS_KEY_ID").unwrap_or_default();
    let mut apns_key_file = env::var("TELRIO_APNS_KEY_FILE").unwrap_or_default();
    let mut trust_proxy_headers = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => {
                let Some(v) = args.next() else {
                    eprintln!("missing value for --bind");
                    return ExitCode::FAILURE;
                };
                match v.parse() {
                    Ok(a) => bind = a,
                    Err(e) => {
                        eprintln!("invalid --bind {v}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--bundle-id" => bundle_id = args.next().unwrap_or_default(),
            "--apns-team-id" => apns_team_id = args.next().unwrap_or_default(),
            "--apns-key-id" => apns_key_id = args.next().unwrap_or_default(),
            "--apns-key-file" => apns_key_file = args.next().unwrap_or_default(),
            "--trust-proxy-headers" => trust_proxy_headers = true,
            "-h" | "--help" => {
                print_relay_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown relay argument: {other}");
                print_relay_usage();
                return ExitCode::FAILURE;
            }
        }
    }

    if apns_team_id.trim().is_empty()
        || apns_key_id.trim().is_empty()
        || apns_key_file.trim().is_empty()
    {
        eprintln!("error: --apns-team-id, --apns-key-id, and --apns-key-file are required");
        return ExitCode::FAILURE;
    }

    init_logger();
    let p8_pem = match fs::read_to_string(&apns_key_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read APNs .p8 key {apns_key_file}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let apns = match DirectApns::new(ApnsConfig {
        team_id: apns_team_id,
        key_id: apns_key_id,
        p8_pem,
        endpoint_override: None,
    }) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("failed to initialize APNs signer: {e}");
            return ExitCode::FAILURE;
        }
    };

    let bound = match BoundPushRelay::bind_and_spawn(RelayServerConfig {
        bind,
        allowed_bundle_id: bundle_id.clone(),
        apns,
        trust_proxy_headers,
        limits: RelayLimits::default(),
        attest_root_override: None,
    })
    .await
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to start push relay: {e}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "telrio-hub relay listening on {} (bundle={})",
        bound.local_addr, bundle_id
    );
    wait_for_shutdown_signal().await;
    eprintln!("telrio-hub relay shutting down");
    bound.shutdown().await;
    ExitCode::SUCCESS
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("relay") {
        let _ = args.next();
        return run_relay(args).await;
    }

    let mut data_dir = PathBuf::from("./telrio-data");
    let mut bind = SocketAddr::from(([0, 0, 0, 0], telrio_proto::DEFAULT_HUB_PORT));
    let mut stun = None;
    let mut agent_secret = env::var("TELRIO_AGENT_SECRET").unwrap_or_default();
    let mut client_token = env::var("TELRIO_CLIENT_TOKEN").unwrap_or_default();
    let mut apns_relay = env::var("TELRIO_APNS_RELAY").ok().filter(|s| !s.trim().is_empty());
    let mut apns_team_id = env::var("TELRIO_APNS_TEAM_ID").ok().filter(|s| !s.trim().is_empty());
    let mut apns_key_id = env::var("TELRIO_APNS_KEY_ID").ok().filter(|s| !s.trim().is_empty());
    let mut apns_key_file = env::var("TELRIO_APNS_KEY_FILE").ok().filter(|s| !s.trim().is_empty());
    let mut demo_mode = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => {
                let Some(v) = args.next() else {
                    eprintln!("missing value for --data-dir");
                    return ExitCode::FAILURE;
                };
                data_dir = PathBuf::from(v);
            }
            "--bind" => {
                let Some(v) = args.next() else {
                    eprintln!("missing value for --bind");
                    return ExitCode::FAILURE;
                };
                match v.parse() {
                    Ok(a) => bind = a,
                    Err(e) => {
                        eprintln!("invalid --bind {v}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--stun" => match StunServer::parse(&args.next().unwrap_or_default()) {
                Ok(server) => stun = Some(server),
                Err(e) => {
                    eprintln!("invalid --stun <HOST[:PORT]>: {e}");
                    return ExitCode::FAILURE;
                }
            },
            "--agent-secret" => agent_secret = args.next().unwrap_or_default(),
            "--client-token" => client_token = args.next().unwrap_or_default(),
            "--apns-relay" => apns_relay = args.next().filter(|s| !s.trim().is_empty()),
            "--apns-team-id" => apns_team_id = args.next().filter(|s| !s.trim().is_empty()),
            "--apns-key-id" => apns_key_id = args.next().filter(|s| !s.trim().is_empty()),
            "--apns-key-file" => apns_key_file = args.next().filter(|s| !s.trim().is_empty()),
            "--demo" => demo_mode = true,
            // Pre-commit smoke check invoked during in-place self-upgrade.
            "-V" | "--version" => {
                release::say_version("telrio-hub", telrio_hub::VERSION);
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_usage();
                return ExitCode::FAILURE;
            }
        }
    }

    if client_token.is_empty() {
        eprintln!("error: --client-token (or TELRIO_CLIENT_TOKEN) is required");
        return ExitCode::FAILURE;
    }
    if agent_secret.is_empty() && !demo_mode {
        eprintln!("error: --agent-secret (or TELRIO_AGENT_SECRET) is required unless --demo is set");
        return ExitCode::FAILURE;
    }
    init_logger();

    let has_direct_apns_arg =
        apns_team_id.is_some() || apns_key_id.is_some() || apns_key_file.is_some();
    if apns_relay.is_some() && has_direct_apns_arg {
        eprintln!("error: --apns-relay cannot be combined with direct --apns-team-id/--apns-key-id/--apns-key-file");
        return ExitCode::FAILURE;
    }

    let apns = if let Some(relay_url) = apns_relay {
        match ApnsPusher::new_relay(&relay_url) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("failed to initialize APNs relay client: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match (apns_team_id, apns_key_id, apns_key_file) {
            (Some(team_id), Some(key_id), Some(path)) => {
                let pem = match fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("failed to read APNs .p8 key {path}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match ApnsPusher::new(ApnsConfig {
                    team_id,
                    key_id,
                    p8_pem: pem,
                    endpoint_override: None,
                }) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("failed to initialize APNs pusher: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            (None, None, None) => None,
            _ => {
                eprintln!("error: direct APNs requires all of --apns-team-id, --apns-key-id, and --apns-key-file");
                return ExitCode::FAILURE;
            }
        }
    };

    let named_stun = match &stun {
        Some(StunServer::Server { host, port }) => format!(" stun={host}:{port}"),
        _ => String::new(),
    };
    let upgrades = Upgrades::of_this_program(telrio_hub::VERSION)
        .inspect_err(|e| eprintln!("telrio-hub cannot tell which file it runs from, and will not upgrade: {e}"))
        .ok();
    let exe = upgrades.as_ref().map(|upgrades| upgrades.exe.clone());
    let bound = match HubRuntime::bind_and_spawn(HubServerConfig {
        data_dir,
        bind,
        stun,
        agent_secret,
        client_token,
        demo_mode,
        apns,
        upgrades,
    })
    .await
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to start telrio-hub: {e}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!("telrio-hub {} listening on {} demo={demo_mode}{named_stun}", telrio_hub::VERSION, bound.addr);
    let mut restarts = bound.restarts();
    tokio::select! {
        _ = wait_for_shutdown_signal() => {}
        _ = restarts.wait_for(|restart| *restart) => {}
    }
    let upgraded = *restarts.borrow();
    eprintln!("telrio-hub shutting down");
    bound.shutdown().await;
    if let Some(exe) = exe.filter(|_| upgraded) {
        eprintln!("telrio-hub could not start again as {}: {}", exe.display(), release::restart(&exe));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::date_of_day;

    #[test]
    fn days_since_1970_are_dates() {
        assert_eq!(date_of_day(0), (1970, 1, 1));
        assert_eq!(date_of_day(59), (1970, 3, 1));
        assert_eq!(date_of_day(11_016), (2000, 2, 29));
        assert_eq!(date_of_day(11_017), (2000, 3, 1));
        assert_eq!(date_of_day(19_782), (2024, 2, 29));
        assert_eq!(date_of_day(20_453), (2025, 12, 31));
        assert_eq!(date_of_day(20_454), (2026, 1, 1));
        assert_eq!(date_of_day(47_541), (2100, 3, 1));
    }
}
