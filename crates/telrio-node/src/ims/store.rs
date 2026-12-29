//! Durable state owned by the engine: `Persisted`, the settings changed at runtime (which
//! profiles are lines, the home profile, flight mode) and the phone numbers learned from the
//! network, so the user's config file is never rewritten. And how a file is replaced whole.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use serde::{Deserialize, Serialize};
pub use telrio_proto::now_unix_sec;

/// Replace the file at `path` with `data` in one step: what is found there is the old content
/// or the new, never a part of either, and the new content is on the disk before it takes the
/// old one's place (state that must outlive a power cut).
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if path.parent().is_some() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    {
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| format!("sync parent directory: {e}"))?;
    Ok(())
}

/// Restrict an existing file that may have been created by an older release or a broad umask.
pub fn protect_file(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    match fs::metadata(path) {
        Ok(metadata) => {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(path, permissions).map_err(|e| e.to_string())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Runtime-changeable settings plus learned numbers, stored as one small JSON file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Persisted {
    /// Hardware-derived persistent node identity (`engine-state.json` is its single disk home).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_id: String,
    /// eUICC profiles kept registered as lines. Empty means "follow whatever SIM is present"
    /// unless `disabled_iccid` matches the present card.
    #[serde(default)]
    pub iccids: Vec<String>,
    #[serde(default)]
    pub home_iccid: String,
    #[serde(default)]
    pub home_volte: bool,
    /// When non-empty, the user explicitly turned all lines Off while this card was present.
    /// Preserves the all-Off choice across restarts for that card, while automatically resuming
    /// auto-follow if a different physical card is swapped in.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub disabled_iccid: String,
    /// Flight mode, as the user last asked for it through the node.
    #[serde(default)]
    pub flight_mode: bool,
    /// ICCID -> MSISDN learned from `P-Associated-URI`.
    #[serde(default)]
    pub numbers: BTreeMap<String, String>,
    /// The config-file values these settings started from. When the config is edited the
    /// seed no longer matches, and the config wins again.
    #[serde(default)]
    pub seed: Option<Box<Persisted>>,
}

impl Persisted {
    pub fn load(path: &Path) -> Option<Self> {
        if let Err(e) = protect_file(path) {
            log::warn!("protect IMS settings {}: {e}", path.display());
        }
        serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
    }

    pub fn save(&self, path: &Path) {
        let saved = serde_json::to_vec_pretty(self)
            .map_err(|e| e.to_string())
            .and_then(|json| write_atomic(path, &json));
        if let Err(err) = saved {
            log::error!("saving IMS settings {}: {err}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn settings_come_back_as_they_were_saved() {
        let dir = std::env::temp_dir().join(format!("telrio-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state = dir.join("state.json");
        let mut p = Persisted {
            iccids: vec!["89441".into()],
            home_iccid: "89441".into(),
            ..Default::default()
        };
        p.numbers.insert("89441".into(), "+44".into());
        p.save(&state);
        assert_eq!(Persisted::load(&state), Some(p));
        #[cfg(unix)]
        assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
