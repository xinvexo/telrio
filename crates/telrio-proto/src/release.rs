//! Signed release manifests and atomic in-place binary upgrades.
//!
//! Each release publishes per-target binaries alongside a P-256-signed `manifest.json`
//! recording version, filename, byte length, and SHA-256 digest. Because trust is anchored in
//! `RELEASE_PUBLIC_KEY`, manifests and packages can be fetched from GitHub Releases or any
//! mirror in `PUBLISHED_AT`. Nodes receive packages and the signed manifest from their hub and
//! verify the signature independently.
//!
//! Downloads stream into a sibling `.part` file (`Staged`), verify size and SHA-256, run a
//! `--version` smoke check (`say_version`) for executables, atomically rename into place, and
//! `exec` into the new binary (`restart`).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Ordered release base URLs (GitHub Releases primary, project mirror fallback).
/// Both expose `latest/download/manifest.json` and `download/v<version>/<file>`.
pub const PUBLISHED_AT: [&str; 2] = [
    "https://github.com/xinvexo/telrio/releases",
    "https://telrio.xinvexo.com/releases",
];

/// Uncompressed P-256 public key (SEC1, 65 bytes) used to verify release manifests.
pub const RELEASE_PUBLIC_KEY: [u8; 65] = [
    0x04, 0x07, 0x93, 0x10, 0x4f, 0xa0, 0xbc, 0x68, 0x12, 0x83, 0x20, 0xc5, 0xba, 0xe6, 0x54, 0x4a,
    0x8c, 0x75, 0xeb, 0x90, 0xe2, 0x1d, 0x99, 0x65, 0xb0, 0xe5, 0xa3, 0xe7, 0xa3, 0x31, 0xab, 0x0b,
    0x5a, 0x26, 0x98, 0xcc, 0x49, 0x2b, 0xd5, 0x8b, 0xd2, 0x95, 0xf7, 0x35, 0x4c, 0x9c, 0xc3, 0x23,
    0x92, 0xba, 0x9e, 0x80, 0xee, 0x9c, 0x82, 0x87, 0x69, 0x8b, 0x9c, 0xd3, 0xfb, 0x6d, 0xdd, 0xea,
    0x60,
];

/// Upper bound on downloaded `manifest.json` response size.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Domain-separation prefix prepended to manifest JSON before signing/verifying.
const SIGNED_AS: &[u8] = b"telrio-release-manifest-v1\n";

/// Minimum free filesystem headroom required beyond the package size.
const ROOM_TO_SPARE: u64 = 64 * 1024;

/// Timeout for the pre-commit `<binary> --version` smoke check.
const SAYS_WITHIN: Duration = Duration::from_secs(5);

/// Automatic update check interval after a successful check, and retry backoff after failure.
const LOOK_EVERY: Duration = Duration::from_secs(12 * 3600);
const LOOK_AGAIN_AFTER: Duration = Duration::from_secs(600);

/* ------------------------------------------------------------------ versions and targets */

/// A version: `major.minor.patch`, compared part by part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

/// The version of this build: the workspace's.
pub const VERSION: SemVer = match SemVer::parse(env!("CARGO_PKG_VERSION")) {
    Some(version) => version,
    None => panic!("the workspace's version is major.minor.patch"),
};

impl SemVer {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self { major, minor, patch }
    }

    /// `None` unless `text` is three numbers with a dot between them.
    pub const fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let mut parts = [0u32; 3];
        let (mut part, mut digits, mut at) = (0, 0, 0);
        while at < bytes.len() {
            match bytes[at] {
                digit @ b'0'..=b'9' if digits < 9 => {
                    parts[part] = parts[part] * 10 + (digit - b'0') as u32;
                    digits += 1;
                }
                b'.' if digits > 0 && part < 2 => {
                    part += 1;
                    digits = 0;
                }
                _ => return None,
            }
            at += 1;
        }
        if part == 2 && digits > 0 {
            Some(Self::new(parts[0], parts[1], parts[2]))
        } else {
            None
        }
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for SemVer {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text).ok_or("not a version")
    }
}

impl Serialize for SemVer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SemVer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
    }
}

/// Prints `<program> <VERSION>` after exercising both internal and stdlib CSPRNG paths,
/// ensuring broken `getrandom` builds fail during `Staged::commit_program` before replacing
/// a working binary.
pub fn say_version(program: &str) {
    let drawn: [u8; 32] = crate::random::random();
    let _ = std::collections::hash_map::RandomState::new();
    assert_ne!(drawn, [0; 32], "the system gives no random numbers");
    println!("{program} {VERSION}");
}

/// Whether the program at `path` says, within `within`, that it is `version`.
fn says_it_is(path: &Path, version: SemVer, within: Duration) -> bool {
    let asked = Command::new(path).arg("--version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
    let Ok(mut asked) = asked else {
        return false;
    };
    let since = Instant::now();
    let answered = loop {
        match asked.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if since.elapsed() < within => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = asked.kill();
                let _ = asked.wait();
                break false;
            }
        }
    };
    let mut said = String::new();
    answered
        && asked.stdout.take().is_some_and(|mut out| out.read_to_string(&mut said).is_ok())
        && said.split_whitespace().last() == Some(&version.to_string())
}

/// Target identifier (`<program>-<os>-<arch>`) used to look up release packages.
pub fn target(program: &str) -> String {
    format!("{program}-{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/* ------------------------------------------------------------------ the manifest */

/// A SHA-256, written as 64 hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Sha256Digest {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("not a SHA-256");
        }
        let mut digest = [0u8; 32];
        for (byte, at) in digest.iter_mut().zip((0..64).step_by(2)) {
            *byte = u8::from_str_radix(&text[at..at + 2], 16).map_err(|_| "not a SHA-256")?;
        }
        Ok(Self(digest))
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(de::Error::custom)
    }
}

/// A release's package for one target: which of the release's files it is, how long it is,
/// and what its SHA-256 is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    /// The file's name.
    pub file: String,
    pub size: u64,
    pub sha256: Sha256Digest,
}

impl Package {
    /// Whether the file at `path` is this package.
    pub fn is_at(&self, path: &Path) -> bool {
        let Ok(mut file) = File::open(path) else {
            return false;
        };
        if file.metadata().map_or(true, |meta| meta.len() != self.size) {
            return false;
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => return Sha256Digest(hasher.finalize().into()) == self.sha256,
                Ok(n) => hasher.update(&buf[..n]),
                Err(_) => return false,
            }
        }
    }
}

/// Parsed release manifest payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: SemVer,
    /// Release notes shown in upgrade prompts.
    pub notes: String,
    /// Map of `<program>-<os>-<arch>` targets to package metadata.
    pub packages: BTreeMap<String, Package>,
}

/// A manifest as it is published: its JSON, and the release key's signature of that.
#[derive(Serialize, Deserialize)]
struct Signed {
    manifest: String,
    signature: String,
}

fn signed_bytes(manifest: &str) -> Vec<u8> {
    [SIGNED_AS, manifest.as_bytes()].concat()
}

/// The public half of a release key, as a program carries it.
pub fn public_key(key: &SigningKey) -> [u8; 65] {
    let point = key.verifying_key().to_sec1_point(false);
    point.as_bytes().try_into().expect("an uncompressed P-256 point")
}

impl ReleaseManifest {
    /// The manifest in `published`, if `key` signed it.
    pub fn verified(published: &[u8], key: &[u8; 65]) -> Result<Self, UpdateFailure> {
        let read = || {
            let signed: Signed = serde_json::from_slice(published).ok()?;
            let key = VerifyingKey::from_sec1_bytes(key).ok()?;
            let signature = Signature::from_der(&Base64::decode_vec(&signed.signature).ok()?).ok()?;
            key.verify(&signed_bytes(&signed.manifest), &signature).ok()?;
            serde_json::from_str(&signed.manifest).ok()
        };
        read().ok_or(UpdateFailure::InvalidManifest)
    }

    /// The manifest as it is published, signed with `key`.
    pub fn signed(&self, key: &SigningKey) -> String {
        let manifest = serde_json::to_string(self).expect("a manifest is plain data");
        let signature: Signature = key.sign(&signed_bytes(&manifest));
        let signature = Base64::encode_string(signature.to_der().as_bytes());
        serde_json::to_string(&Signed { manifest, signature }).expect("two strings")
    }

    /// This release's package for `target`, if the release is newer than `version`.
    pub fn newer_for(&self, version: SemVer, target: &str) -> Option<&Package> {
        self.packages.get(target).filter(|_| self.version > version)
    }

    /// This release, if a program of `version` on `target` can become it.
    pub fn release_for(&self, version: SemVer, target: &str) -> Option<Release> {
        self.newer_for(version, target).map(|_| Release {
            version: self.version,
            notes: self.notes.clone(),
        })
    }
}

/// Whether it is time for a program to look at the releases again by itself (when a client
/// connects to a hub, when an app comes to the foreground), having last looked `ago`, which
/// `read` them or did not; `None`: never.
pub fn is_stale(looked: Option<(Duration, bool)>) -> bool {
    looked.is_none_or(|(ago, read)| ago >= if read { LOOK_EVERY } else { LOOK_AGAIN_AFTER })
}

/// Release mirror URLs and pinned manifest verification public key.
#[derive(Debug, Clone)]
pub struct ReleaseSource {
    /// Base URLs queried in order.
    pub at: Vec<String>,
    pub key: [u8; 65],
}

impl ReleaseSource {
    /// Default Telrio release endpoints and public key.
    pub fn telrio() -> Self {
        Self {
            at: PUBLISHED_AT.map(String::from).into(),
            key: RELEASE_PUBLIC_KEY,
        }
    }

    /// Returns the `manifest.json` URL for `place`.
    pub fn manifest_url(place: &str) -> String {
        format!("{place}/latest/download/manifest.json")
    }
}

/// Verified latest release manifest and ordered download mirrors.
#[derive(Debug, Clone)]
pub struct NewestRelease {
    /// Raw signed JSON envelope forwarded verbatim to nodes.
    pub published: String,
    pub manifest: ReleaseManifest,
    /// Base URLs ordered starting with the endpoint that served the manifest.
    pub at: Vec<String>,
}

impl NewestRelease {
    /// Candidate download URLs for `package` across configured mirrors.
    pub fn urls_of<'a>(&'a self, package: &'a Package) -> impl Iterator<Item = String> + 'a {
        let version = self.manifest.version;
        self.at.iter().map(move |place| format!("{place}/download/v{version}/{}", package.file))
    }
}

/// Self-upgrade configuration for a running `telrio-hub` or `telrio-node` process.
#[derive(Debug, Clone)]
pub struct Upgrades {
    /// Release source and verification key.
    pub source: ReleaseSource,
    /// Currently running version.
    pub version: SemVer,
    /// Canonical path of the running executable to replace.
    pub exe: PathBuf,
}

impl Upgrades {
    /// Those of the program that runs.
    pub fn of_this_program() -> io::Result<Self> {
        Ok(Self {
            source: ReleaseSource::telrio(),
            version: VERSION,
            exe: fs::canonicalize(std::env::current_exe()?)?,
        })
    }
}

/* ------------------------------------------------------------------ where a program stands */

/// Structured upgrade failure code localized by `telrio_core::text`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", content = "detail", rename_all = "snake_case")]
pub enum UpdateFailure {
    /// Network/HTTP error fetching a release or node timeout during package transfer.
    Unreachable(String),
    /// The manifest is not one the release key signed.
    InvalidManifest,
    /// A package is not what its manifest says.
    Corrupt,
    /// The package does not run where it was to take the program's place, or is not the
    /// version it was said to be.
    Unrunnable,
    /// There is no release newer than what runs, with a package for it.
    NotNewer,
    CallInProgress,
    /// Another upgrade is under way.
    Busy,
    NodeOffline,
    ReadOnlyFilesystem,
    PermissionDenied,
    InsufficientSpace,
    /// The node came back as the version it was.
    NotApplied,
    /// Something else, as the system said it.
    Failed(String),
}

impl From<io::Error> for UpdateFailure {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::ReadOnlyFilesystem => Self::ReadOnlyFilesystem,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::InsufficientSpace,
            _ => Self::Failed(error.to_string()),
        }
    }
}

/// Upgrade lifecycle stage for a hub, node, or standalone client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum UpdateStage {
    #[default]
    Idle,
    Checking,
    /// The releases have been looked at: `UpdateStatus::newer` is what was found.
    Checked,
    /// The package is on its way to where the program is.
    Downloading { received: u64, size: u64 },
    Verifying,
    Restarting,
    Failed { reason: UpdateFailure },
}

impl UpdateStage {
    pub const fn is_busy(&self) -> bool {
        matches!(self, Self::Checking | Self::Downloading { .. } | Self::Verifying | Self::Restarting)
    }
}

/// Version and release notes of an available upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: SemVer,
    pub notes: String,
}

/// Current update check/install status published for a component.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// Available newer release for this target, if any.
    pub newer: Option<Release>,
    pub stage: UpdateStage,
}

/* ------------------------------------------------------------------ a package taking its place */

fn part_of(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".part");
    path.with_file_name(name)
}

/// The directory has to have room for `size` bytes: a package that cannot fit is not begun.
#[allow(unsafe_code)]
fn require_room(dir: &Path, size: u64) -> Result<(), UpdateFailure> {
    let path = CString::new(dir.as_os_str().as_bytes()).map_err(|e| UpdateFailure::Failed(e.to_string()))?;
    // SAFETY: `path` is a C string, and `stat` is where `statvfs` writes all it has to say.
    let stat = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut stat) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        stat
    };
    #[allow(clippy::unnecessary_cast)]
    let free = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    if free < size.saturating_add(ROOM_TO_SPARE) {
        return Err(UpdateFailure::InsufficientSpace);
    }
    Ok(())
}

/// A package on its way to a file: written beside it, and put in its place once all of it is
/// there and is what the manifest says. Left unfinished, it is removed.
pub struct Staged {
    file: Option<File>,
    part: PathBuf,
    path: PathBuf,
    size: u64,
    sha256: Sha256Digest,
    hasher: Sha256,
    written: u64,
}

impl Staged {
    /// Begin on `package` for the file at `path`, whose directory has to take it.
    pub fn create(path: &Path, package: &Package) -> Result<Self, UpdateFailure> {
        let dir = path.parent().ok_or_else(|| UpdateFailure::Failed("no directory".into()))?;
        fs::create_dir_all(dir)?;
        require_room(dir, package.size)?;
        let part = part_of(path);
        let file = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&part)?;
        Ok(Self {
            file: Some(file),
            part,
            path: path.to_path_buf(),
            size: package.size,
            sha256: package.sha256,
            hasher: Sha256::new(),
            written: 0,
        })
    }

    /// Remove what an upgrade that was cut short has left beside `path`.
    pub fn discard(path: &Path) {
        let _ = fs::remove_file(part_of(path));
    }

    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn is_complete(&self) -> bool {
        self.written == self.size
    }

    /// All of it is there, and it is what the manifest says.
    pub fn is_the_package(&self) -> bool {
        self.is_complete() && Sha256Digest(self.hasher.clone().finalize().into()) == self.sha256
    }

    /// The package's next bytes.
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), UpdateFailure> {
        let written = self.written + bytes.len() as u64;
        let file = self.file.as_mut().filter(|_| written <= self.size).ok_or(UpdateFailure::Corrupt)?;
        file.write_all(bytes)?;
        self.hasher.update(bytes);
        self.written = written;
        Ok(())
    }

    /// All of it is there: put it in the file's place.
    pub fn commit(self) -> Result<(), UpdateFailure> {
        self.finish(None)
    }

    /// The same for a program that is to take the place of the one that runs: it is run
    /// first, and has to say that it is `version`.
    pub fn commit_program(self, version: SemVer) -> Result<(), UpdateFailure> {
        self.finish(Some(version))
    }

    fn finish(mut self, program: Option<SemVer>) -> Result<(), UpdateFailure> {
        let file = self.file.take().filter(|_| self.is_the_package()).ok_or(UpdateFailure::Corrupt)?;
        if program.is_some() {
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        file.sync_all()?;
        // A program cannot be run while it is open to be written.
        drop(file);
        if program.is_some_and(|version| !says_it_is(&self.part, version, SAYS_WITHIN)) {
            return Err(UpdateFailure::Unrunnable);
        }
        fs::rename(&self.part, &self.path)?;
        if let Some(dir) = self.path.parent().and_then(|dir| File::open(dir).ok()) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Nothing is there to remove once it has taken the file's place.
        let _ = fs::remove_file(&self.part);
    }
}

/// Start again as the program now at `exe`, with the arguments this one was started with.
/// Comes back only with why that could not be done.
pub fn restart(exe: &Path) -> io::Error {
    Command::new(exe).args(std::env::args_os().skip(1)).exec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_slice(&[0x42; 32]).unwrap()
    }

    fn manifest(package: &[u8]) -> ReleaseManifest {
        ReleaseManifest {
            version: SemVer::new(0, 2, 0),
            notes: "Nodes are upgraded through their hub".into(),
            packages: BTreeMap::from([(
                "node-linux-arm".to_string(),
                Package {
                    file: "telrio-node-linux-arm".into(),
                    size: package.len() as u64,
                    sha256: Sha256Digest::of(package),
                },
            )]),
        }
    }

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("telrio-release-{name}-{}", crate::random_nonzero_u64()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn versions_are_compared_by_their_numbers() {
        let read = |text: &str| text.parse::<SemVer>().unwrap();
        assert!(read("0.2.0") < read("0.10.0") && read("0.10.0") < read("1.0.1"));
        assert_eq!(read("0.2.0").to_string(), "0.2.0");
        assert_eq!(VERSION.to_string(), env!("CARGO_PKG_VERSION"));
        for not_one in ["", "1.2", "1.2.3.4", "1..3", "1.2.", "v1.2.3", "1.2.3-beta", "1.a.0", "1.2.4294967296"] {
            assert!(not_one.parse::<SemVer>().is_err(), "{not_one:?}");
        }
    }

    #[test]
    fn a_look_that_failed_is_repeated_sooner_than_one_that_did_not() {
        let ago = |minutes: u64, read: bool| Some((Duration::from_secs(minutes * 60), read));
        assert!(is_stale(None));
        assert!(!is_stale(ago(1, false)) && is_stale(ago(10, false)));
        assert!(!is_stale(ago(10, true)) && !is_stale(ago(11 * 60, true)) && is_stale(ago(12 * 60, true)));
    }

    #[test]
    fn a_manifest_is_read_only_as_the_release_key_signed_it() {
        let manifest = manifest(b"a node");
        let published = manifest.signed(&key());
        assert_eq!(ReleaseManifest::verified(published.as_bytes(), &public_key(&key())), Ok(manifest.clone()));

        // Another key's, one that was changed after it was signed, and one cut short.
        let invalid = Err(UpdateFailure::InvalidManifest);
        assert_eq!(ReleaseManifest::verified(published.as_bytes(), &RELEASE_PUBLIC_KEY), invalid);
        let changed = published.replace("0.2.0", "0.2.1");
        assert_eq!(ReleaseManifest::verified(changed.as_bytes(), &public_key(&key())), invalid);
        let cut = &published.as_bytes()[..published.len() / 2];
        assert_eq!(ReleaseManifest::verified(cut, &public_key(&key())), invalid);

        // A package is there for an older program of its target, and for no other.
        assert!(manifest.newer_for(SemVer::new(0, 1, 9), "node-linux-arm").is_some());
        assert!(manifest.newer_for(SemVer::new(0, 2, 0), "node-linux-arm").is_none());
        assert!(manifest.newer_for(SemVer::new(0, 3, 0), "node-linux-arm").is_none());
        assert!(manifest.newer_for(SemVer::new(0, 1, 9), "node-linux-riscv64").is_none());
    }

    #[test]
    fn a_release_is_asked_for_at_each_place_as_github_lays_its_releases_out() {
        let telrio = ReleaseSource::telrio();
        assert_eq!(
            telrio.at.iter().map(|place| ReleaseSource::manifest_url(place)).collect::<Vec<_>>(),
            [
                "https://github.com/xinvexo/telrio/releases/latest/download/manifest.json",
                "https://telrio.xinvexo.com/releases/latest/download/manifest.json",
            ]
        );
        let manifest = manifest(b"a node");
        let package = manifest.packages["node-linux-arm"].clone();
        let newest = NewestRelease { published: manifest.signed(&key()), manifest, at: telrio.at };
        assert_eq!(
            newest.urls_of(&package).collect::<Vec<_>>(),
            [
                "https://github.com/xinvexo/telrio/releases/download/v0.2.0/telrio-node-linux-arm",
                "https://telrio.xinvexo.com/releases/download/v0.2.0/telrio-node-linux-arm",
            ]
        );
    }

    #[test]
    fn a_manifest_with_targets_unheard_of_is_still_read() {
        let mut manifest = manifest(b"a node");
        let unheard_of = manifest.packages["node-linux-arm"].clone();
        manifest.packages.insert("node-plan9-mips".into(), unheard_of);
        let published = manifest.signed(&key());
        let read = ReleaseManifest::verified(published.as_bytes(), &public_key(&key())).unwrap();
        assert!(read.newer_for(SemVer::new(0, 1, 0), "node-linux-arm").is_some());
    }

    #[test]
    fn a_package_takes_a_files_place_only_whole_and_as_the_manifest_says() {
        let dir = dir("package");
        let path = dir.join("package");
        fs::write(&path, b"the old one").unwrap();
        let manifest = manifest(b"the new one");
        let package = &manifest.packages["node-linux-arm"];
        assert!(!package.is_at(&path));

        // Cut short: the file stays, and nothing is left beside it.
        let mut staged = Staged::create(&path, package).unwrap();
        staged.write(b"the new").unwrap();
        assert!(!staged.is_complete());
        assert_eq!(staged.commit(), Err(UpdateFailure::Corrupt));
        // As long, and not the same.
        let mut staged = Staged::create(&path, package).unwrap();
        staged.write(b"the new 0ne").unwrap();
        assert!(staged.is_complete() && !staged.is_the_package());
        assert_eq!(staged.commit(), Err(UpdateFailure::Corrupt));
        // Longer than it was said to be.
        let mut staged = Staged::create(&path, package).unwrap();
        assert_eq!(staged.write(b"the new one and more"), Err(UpdateFailure::Corrupt));
        drop(staged);
        assert_eq!(fs::read(&path).unwrap(), b"the old one");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        let mut staged = Staged::create(&path, package).unwrap();
        staged.write(b"the new").unwrap();
        staged.write(b" one").unwrap();
        assert!(staged.is_the_package());
        staged.commit().unwrap();
        assert!(package.is_at(&path));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_program_takes_anothers_place_only_if_it_runs_and_is_the_version() {
        let dir = dir("program");
        let path = dir.join("telrio-node");
        fs::write(&path, b"the old one").unwrap();
        let stage = |program: &[u8], version| {
            let manifest = manifest(program);
            let mut staged = Staged::create(&path, &manifest.packages["node-linux-arm"]).unwrap();
            staged.write(program).unwrap();
            staged.commit_program(version)
        };

        let unrunnable = Err(UpdateFailure::Unrunnable);
        assert_eq!(stage(b"\x7fELF, and nothing a processor can make sense of", SemVer::new(0, 2, 0)), unrunnable);
        assert_eq!(stage(b"#!/bin/sh\nexit 1\n", SemVer::new(0, 2, 0)), unrunnable);
        let says_so = b"#!/bin/sh\necho telrio-node 0.2.0\n";
        assert_eq!(stage(says_so, SemVer::new(0, 3, 0)), unrunnable);
        assert_eq!(fs::read(&path).unwrap(), b"the old one");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

        stage(says_so, SemVer::new(0, 2, 0)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), says_so);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o755);

        // One that never gets to say it is not waited for.
        fs::write(&path, b"#!/bin/sh\nsleep 60\necho telrio-node 0.2.0\n").unwrap();
        let asked = Instant::now();
        assert!(!says_it_is(&path, SemVer::new(0, 2, 0), Duration::from_millis(300)));
        assert!(asked.elapsed() < Duration::from_secs(5));
        let _ = fs::remove_dir_all(&dir);
    }
}
