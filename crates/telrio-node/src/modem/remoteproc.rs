//! Read-only observer of Linux's `/sys/class/remoteproc` ABI for SoC WWAN modems (e.g. Qualcomm
//! MSM8916 `4080000.remoteproc`).
//!
//! When an embedded baseband processor crashes and is restarted by the kernel, `/dev/wwan0at0`
//! and `/dev/wwan0qmi0` reappear before the modem's NV and UIM subsystems finish initializing.
//! `RemoteprocMonitor` tracks the owning remote processor's crash generation (ignoring unrelated
//! remote processors such as Wi-Fi `wcnss`) and enforces a post-recovery settle window before
//! sessions reopen.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const DEFAULT_REMOTEPROC_SETTLE: Duration = Duration::from_secs(4);

struct OwnerHistory {
    generation: u64,
    interrupted: bool,
    running_since: Option<Instant>,
}

pub(crate) struct RemoteprocMonitor {
    sys_root: PathBuf,
    settle: Duration,
    seen: HashMap<PathBuf, OwnerHistory>,
    port_owners: HashMap<String, PathBuf>,
}

impl RemoteprocMonitor {
    pub(crate) fn new(settle: Duration) -> Self {
        Self::with_sys_root(PathBuf::from("/sys"), settle)
    }

    pub(crate) fn with_sys_root(sys_root: PathBuf, settle: Duration) -> Self {
        Self {
            sys_root,
            settle,
            seen: HashMap::new(),
            port_owners: HashMap::new(),
        }
    }

    /// Check the remote processor owning `port_path` (`/dev/wwan0qmi0`, `/dev/wwan0at0`, ...).
    /// Returns:
    /// - `Ok(None)` when `port_path` is not a WWAN port or has no `remoteproc` ancestor
    /// - `Ok(Some(generation))` when the owning `remoteproc` is healthy and settled
    /// - `Err(reason)` while the owning `remoteproc` is crashed/offline or inside its settle window.
    pub(crate) fn check_port(&mut self, port_path: &str, now: Instant) -> Result<Option<u64>, String> {
        let Some(name) = Path::new(port_path).file_name().and_then(|n| n.to_str()) else {
            return Ok(None);
        };
        if !name.starts_with("wwan") {
            return Ok(None);
        }
        let key_end = "wwan".len()
            + name["wwan".len()..]
                .bytes()
                .take_while(u8::is_ascii_digit)
                .count();
        let key = if key_end > "wwan".len() {
            &name[..key_end]
        } else {
            name
        };

        let Ok(dev_canon) = fs::canonicalize(self.sys_root.join("class/wwan").join(name)) else {
            return self.missing_topology(key);
        };
        let Ok(rproc_entries) = fs::read_dir(self.sys_root.join("class/remoteproc")) else {
            return self.missing_topology(key);
        };

        let mut best_owner: Option<(PathBuf, usize)> = None;
        for entry in rproc_entries.flatten() {
            let class_path = entry.path();
            let Ok(real_path) = fs::canonicalize(&class_path) else {
                continue;
            };
            if real_path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) != Some("remoteproc") {
                continue;
            }
            let Some(hw_root) = real_path.parent().and_then(Path::parent) else {
                continue;
            };
            let depth = hw_root.as_os_str().len();
            if dev_canon.starts_with(hw_root)
                && best_owner.as_ref().is_none_or(|(_, best_d)| depth > *best_d)
            {
                best_owner = Some((class_path, depth));
            }
        }

        let Some((owner, _)) = best_owner else {
            return self.missing_topology(key);
        };
        self.port_owners.insert(key.to_string(), owner.clone());

        let state_raw = match fs::read_to_string(owner.join("state")) {
            Ok(s) => s,
            Err(_) => {
                if self.seen.get(&owner).is_some_and(|h| h.interrupted) {
                    return Err("modem remote processor state unreadable during recovery".into());
                }
                return Ok(None);
            }
        };
        let state = state_raw.trim();
        let hist = self.seen.entry(owner).or_insert(OwnerHistory {
            generation: 1,
            interrupted: false,
            running_since: None,
        });

        match state {
            "crashed" | "offline" | "suspended" | "invalid" | "deleted" | "detached" => {
                if !hist.interrupted {
                    hist.generation += 1;
                }
                hist.interrupted = true;
                hist.running_since = None;
                Err(format!("modem remote processor is {state}"))
            }
            "running" | "attached" => {
                if hist.interrupted {
                    let since = *hist.running_since.get_or_insert(now);
                    if now.saturating_duration_since(since) < self.settle {
                        return Err("waiting for modem remote processor to settle after crash".into());
                    }
                    hist.interrupted = false;
                    hist.running_since = None;
                }
                Ok(Some(hist.generation))
            }
            _ => {
                if hist.interrupted {
                    hist.running_since = None;
                    return Err(format!("modem remote processor in transitional state '{state}'"));
                }
                Ok(Some(hist.generation))
            }
        }
    }

    fn missing_topology(&self, key: &str) -> Result<Option<u64>, String> {
        if let Some(owner) = self.port_owners.get(key) {
            if self.seen.get(owner).is_some_and(|h| h.interrupted) {
                return Err("modem WWAN sysfs disappeared during remoteproc recovery".into());
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn remoteproc_tracks_crash_generation_enforces_settle_and_ignores_wifi_rproc() {
        let root = std::env::temp_dir().join(format!(
            "telrio-rproc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mpss_port = root.join("devices/platform/soc@0/4080000.remoteproc/wwan/wwan0/wwan0qmi0");
        let mpss_rproc = root.join("devices/platform/soc@0/4080000.remoteproc/remoteproc/remoteproc0");
        let wifi_rproc = root.join("devices/platform/soc@0/a204000.remoteproc/remoteproc/remoteproc1");
        fs::create_dir_all(&mpss_port).unwrap();
        fs::create_dir_all(&mpss_rproc).unwrap();
        fs::create_dir_all(&wifi_rproc).unwrap();
        fs::create_dir_all(root.join("class/wwan")).unwrap();
        fs::create_dir_all(root.join("class/remoteproc")).unwrap();

        symlink(&mpss_port, root.join("class/wwan/wwan0qmi0")).unwrap();
        symlink(&mpss_rproc, root.join("class/remoteproc/remoteproc0")).unwrap();
        symlink(&wifi_rproc, root.join("class/remoteproc/remoteproc1")).unwrap();

        fs::write(mpss_rproc.join("state"), "running\n").unwrap();
        // Wi-Fi remoteproc crashing must never block the cellular WWAN port.
        fs::write(wifi_rproc.join("state"), "crashed\n").unwrap();

        let settle = Duration::from_secs(4);
        let mut mon = RemoteprocMonitor::with_sys_root(root.clone(), settle);
        let t0 = Instant::now();

        assert_eq!(mon.check_port("/dev/ttyUSB2", t0), Ok(None));
        assert_eq!(mon.check_port("/dev/wwan0qmi0", t0), Ok(Some(1)));

        // MPSS crashes -> generation increments to 2 and port is gated.
        fs::write(mpss_rproc.join("state"), "crashed\n").unwrap();
        assert!(mon.check_port("/dev/wwan0qmi0", t0 + Duration::from_secs(1)).is_err());

        // MPSS comes back `running`, but remains gated until the full 4s settle window passes.
        let t_up = t0 + Duration::from_secs(2);
        fs::write(mpss_rproc.join("state"), "running\n").unwrap();
        assert!(mon.check_port("/dev/wwan0qmi0", t_up).is_err());
        assert!(mon.check_port("/dev/wwan0qmi0", t_up + Duration::from_millis(3900)).is_err());
        assert_eq!(
            mon.check_port("/dev/wwan0qmi0", t_up + Duration::from_secs(4)),
            Ok(Some(2))
        );

        let _ = fs::remove_dir_all(&root);
    }
}
