//! Plans selective per-component builds and signs the unified v2 `manifest.json` snapshot.
//!
//! Subcommands:
//!
//!     sign_release plan <workspace_root> [--tag <tag>] [--prev <manifest.json>] [--component <all|hub|node|macos|android>]
//!     sign_release sign <workspace_root> <tag> <notes> [--prev <manifest.json>] <packages_dir>
//!
//! Tag conventions:
//! - `<hub|node|macos|android>-v<major.minor.patch>`: single-component incremental release.
//!   Requires a verified v2 `--prev` manifest; only that component's declared version may have
//!   increased (and must match `<major.minor.patch>`), while unchanged components reuse their
//!   verified packages, versions, and release notes from `--prev`.
//! - `v<major.minor.patch>`: baseline or multi-component release. Builds every component whose
//!   declared version increased over `--prev` (or all 4 components when cutting over from v1 or
//!   bootstrapping with no `--prev`), reusing any unchanged v2 components after verifying them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64ct::{Base64, Encoding};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use serde::Deserialize;
use telrio_proto::release::{
    self, component_of_target, Package, Release, ReleaseManifest, SemVer, Sha256Digest,
};

const USAGE: &str = "usage:\n  \
  sign_release plan <workspace_root> [--tag <tag>] [--prev <manifest.json>] [--component <all|hub|node|macos|android>]\n  \
  sign_release sign <workspace_root> <tag> <notes> [--prev <manifest.json>] <packages_dir>";

const SIGNED_AS_V1: &[u8] = b"telrio-release-manifest-v1\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Component {
    Hub,
    Node,
    Macos,
    Android,
}

impl Component {
    const ALL: [Self; 4] = [Self::Hub, Self::Node, Self::Macos, Self::Android];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Hub => "hub",
            Self::Node => "node",
            Self::Macos => "macos",
            Self::Android => "android",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Hub => "Hub",
            Self::Node => "Node",
            Self::Macos => "macOS",
            Self::Android => "Android",
        }
    }

    const fn expected_targets(self) -> &'static [&'static str] {
        match self {
            Self::Hub => &[
                "hub-linux-aarch64",
                "hub-linux-x86_64",
                "hub-macos-aarch64",
                "hub-macos-x86_64",
            ],
            Self::Node => &[
                "node-linux-aarch64",
                "node-linux-arm",
                "node-linux-x86_64",
                "node-macos-aarch64",
                "node-macos-x86_64",
            ],
            Self::Macos => &["app-macos-aarch64", "app-macos-x86_64"],
            Self::Android => &["app-android-aarch64"],
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "hub" => Some(Self::Hub),
            "node" => Some(Self::Node),
            "macos" => Some(Self::Macos),
            "android" => Some(Self::Android),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct SignedEnvelope {
    manifest: String,
    signature: String,
}

#[derive(Deserialize)]
struct LegacyV1Manifest {
    version: SemVer,
    packages: BTreeMap<String, Package>,
}

enum PrevManifest {
    V1(SemVer),
    V2(ReleaseManifest),
}

struct Plan {
    title: String,
    declared: BTreeMap<Component, SemVer>,
    build: BTreeSet<Component>,
    prev_v2: Option<ReleaseManifest>,
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("sign_release: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: impl Iterator<Item = String>) -> Result<String, String> {
    match args.next().as_deref() {
        Some("plan") => cmd_plan(args),
        Some("sign") => cmd_sign(args),
        _ => Err(USAGE.into()),
    }
}

fn read_cargo_pkg_version(path: &Path) -> Result<SemVer, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut in_pkg = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_pkg = trimmed == "[package]";
            continue;
        }
        if in_pkg {
            if let Some(ver) = trimmed
                .strip_prefix("version")
                .and_then(|rest| rest.trim_start().strip_prefix('='))
                .map(str::trim)
                .and_then(|val| val.strip_prefix('"'))
                .and_then(|val| val.strip_suffix('"'))
            {
                return ver
                    .parse()
                    .map_err(|_| format!("{}: invalid SemVer {ver:?}", path.display()));
            }
        }
    }
    Err(format!("{}: missing [package] version", path.display()))
}

fn read_declared_versions(root: &Path) -> Result<BTreeMap<Component, SemVer>, String> {
    let android_path = root.join("mobile/android/VERSION");
    let android_raw = fs::read_to_string(&android_path)
        .map_err(|e| format!("{}: {e}", android_path.display()))?;
    let android_ver: SemVer = android_raw
        .trim()
        .parse()
        .map_err(|_| format!("{}: invalid SemVer {:?}", android_path.display(), android_raw.trim()))?;
    Ok(BTreeMap::from([
        (Component::Hub, read_cargo_pkg_version(&root.join("crates/telrio-hub/Cargo.toml"))?),
        (Component::Node, read_cargo_pkg_version(&root.join("crates/telrio-node/Cargo.toml"))?),
        (Component::Macos, read_cargo_pkg_version(&root.join("desktop/telrio/Cargo.toml"))?),
        (Component::Android, android_ver),
    ]))
}

fn load_prev_manifest(path: &Path, key: &[u8; 65]) -> Result<PrevManifest, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Ok(v2) = ReleaseManifest::verified(&bytes, key) {
        for comp in Component::ALL {
            if !v2.components.contains_key(comp.as_str()) {
                return Err(format!(
                    "previous v2 manifest is missing component '{}'",
                    comp.as_str()
                ));
            }
            for &target in comp.expected_targets() {
                if !v2.packages.contains_key(target) {
                    return Err(format!("previous v2 manifest is missing target '{target}'"));
                }
            }
        }
        return Ok(PrevManifest::V2(v2));
    }

    // Legacy v1 cutover verification: accept ONLY if signed by the pinned release key under v1.
    let v1 = (|| -> Option<SemVer> {
        let signed: SignedEnvelope = serde_json::from_slice(&bytes).ok()?;
        let vk = VerifyingKey::from_sec1_bytes(key).ok()?;
        let sig = Signature::from_der(&Base64::decode_vec(&signed.signature).ok()?).ok()?;
        let payload = [SIGNED_AS_V1, signed.manifest.as_bytes()].concat();
        vk.verify(&payload, &sig).ok()?;
        let parsed: LegacyV1Manifest = serde_json::from_str(&signed.manifest).ok()?;
        (!parsed.packages.is_empty()).then_some(parsed.version)
    })();

    v1.map(PrevManifest::V1).ok_or_else(|| {
        format!(
            "{}: manifest does not bear a valid v2 (or legacy v1) signature from RELEASE_PUBLIC_KEY",
            path.display()
        )
    })
}

fn format_title(declared: &BTreeMap<Component, SemVer>, build: &BTreeSet<Component>) -> String {
    if build.len() == Component::ALL.len() {
        let first = declared[&Component::Hub];
        if declared.values().all(|&v| v == first) {
            return format!("Telrio {first}");
        }
    }
    let parts: Vec<String> = build
        .iter()
        .map(|&c| format!("{} {}", c.title(), declared[&c]))
        .collect();
    format!("Telrio {}", parts.join(", "))
}

fn resolve_plan(
    root: &Path,
    tag: Option<&str>,
    prev_path: Option<&Path>,
    dry_run_filter: Option<&str>,
    pub_key: &[u8; 65],
) -> Result<Plan, String> {
    let declared = read_declared_versions(root)?;
    let prev = match prev_path {
        Some(p) => Some(load_prev_manifest(p, pub_key)?),
        None => None,
    };

    let Some(tag) = tag.filter(|t| !t.is_empty()) else {
        let build: BTreeSet<Component> = match dry_run_filter.unwrap_or("all") {
            "all" => Component::ALL.into_iter().collect(),
            one => {
                let comp = Component::parse(one)
                    .ok_or_else(|| format!("unknown component '{one}'"))?;
                BTreeSet::from([comp])
            }
        };
        let title = format_title(&declared, &build);
        return Ok(Plan {
            title,
            declared,
            build,
            prev_v2: None,
        });
    };

    if let Some(tag_ver) = tag.strip_prefix('v') {
        let tag_ver: SemVer = tag_ver
            .parse()
            .map_err(|_| format!("tag '{tag}' must be v<major.minor.patch> or <comp>-v<major.minor.patch>"))?;
        match prev {
            None => {
                let build: BTreeSet<Component> = Component::ALL.into_iter().collect();
                if !declared.values().any(|&v| v == tag_ver) {
                    return Err(format!(
                        "tag '{tag}' does not match any declared component version ({declared:?})"
                    ));
                }
                Ok(Plan {
                    title: format_title(&declared, &build),
                    declared,
                    build,
                    prev_v2: None,
                })
            }
            Some(PrevManifest::V1(v1_ver)) => {
                for (&comp, &ver) in &declared {
                    if ver <= v1_ver {
                        return Err(format!(
                            "{} version {ver} must be greater than previous v1 version {v1_ver}",
                            comp.as_str()
                        ));
                    }
                }
                if !declared.values().any(|&v| v == tag_ver) {
                    return Err(format!(
                        "tag '{tag}' does not match any declared component version ({declared:?})"
                    ));
                }
                let build: BTreeSet<Component> = Component::ALL.into_iter().collect();
                Ok(Plan {
                    title: format_title(&declared, &build),
                    declared,
                    build,
                    prev_v2: None,
                })
            }
            Some(PrevManifest::V2(prev_v2)) => {
                let mut build = BTreeSet::new();
                for comp in Component::ALL {
                    let cur = declared[&comp];
                    let old = prev_v2.components[comp.as_str()].version;
                    if cur < old {
                        return Err(format!(
                            "{} version regressed from {old} to {cur}",
                            comp.as_str()
                        ));
                    }
                    if cur > old {
                        build.insert(comp);
                    }
                }
                if build.is_empty() {
                    return Err("no component version increased over the previous release".into());
                }
                if !build.iter().any(|c| declared[c] == tag_ver) {
                    return Err(format!(
                        "tag '{tag}' does not match any bumped component version"
                    ));
                }
                Ok(Plan {
                    title: format_title(&declared, &build),
                    declared,
                    build,
                    prev_v2: Some(prev_v2),
                })
            }
        }
    } else if let Some((comp_str, ver_str)) = tag.split_once("-v") {
        let comp = Component::parse(comp_str).ok_or_else(|| {
            format!("tag '{tag}' must start with hub-v, node-v, macos-v, android-v, or v")
        })?;
        let tag_ver: SemVer = ver_str
            .parse()
            .map_err(|_| format!("tag '{tag}' does not end with <major.minor.patch>"))?;
        let cur = declared[&comp];
        if cur != tag_ver {
            return Err(format!(
                "tag '{tag}' does not match declared {} version {cur}",
                comp.as_str()
            ));
        }
        let Some(PrevManifest::V2(prev_v2)) = prev else {
            return Err(format!(
                "single-component tag '{tag}' requires an existing v2 release snapshot (publish initial v2 baseline with v<version> first)"
            ));
        };
        let old = prev_v2.components[comp.as_str()].version;
        if cur <= old {
            return Err(format!(
                "{} version {cur} must be greater than previous release {old}",
                comp.as_str()
            ));
        }
        for other in Component::ALL {
            if other != comp {
                let other_cur = declared[&other];
                let other_old = prev_v2.components[other.as_str()].version;
                if other_cur != other_old {
                    return Err(format!(
                        "tag '{tag}' targets only {}, but {} also changed ({other_old} -> {other_cur}); revert it or use a multi-component v<version> tag",
                        comp.as_str(),
                        other.as_str()
                    ));
                }
            }
        }
        let build = BTreeSet::from([comp]);
        Ok(Plan {
            title: format_title(&declared, &build),
            declared,
            build,
            prev_v2: Some(prev_v2),
        })
    } else {
        Err(format!(
            "tag '{tag}' must match <hub|node|macos|android>-v<major.minor.patch> or v<major.minor.patch>"
        ))
    }
}

fn cmd_plan(mut args: impl Iterator<Item = String>) -> Result<String, String> {
    let Some(root) = args.next() else {
        return Err(USAGE.into());
    };
    let mut tag: Option<String> = None;
    let mut prev: Option<PathBuf> = None;
    let mut dry_comp: Option<String> = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--tag" => tag = Some(args.next().ok_or(USAGE)?),
            "--prev" => prev = Some(PathBuf::from(args.next().ok_or(USAGE)?)),
            "--component" => dry_comp = Some(args.next().ok_or(USAGE)?),
            _ => return Err(USAGE.into()),
        }
    }

    let plan = resolve_plan(
        Path::new(&root),
        tag.as_deref(),
        prev.as_deref(),
        dry_comp.as_deref(),
        &release::RELEASE_PUBLIC_KEY,
    )?;

    let build_hub = plan.build.contains(&Component::Hub);
    let build_node = plan.build.contains(&Component::Node);
    let build_macos_app = plan.build.contains(&Component::Macos);
    let build_android = plan.build.contains(&Component::Android);

    let build_linux = build_hub || build_node;
    let mut linux_entries = Vec::new();
    if build_linux {
        let progs_64 = match (build_hub, build_node) {
            (true, true) => "hub node",
            (true, false) => "hub",
            (false, true) => "node",
            (false, false) => unreachable!(),
        };
        linux_entries.push(serde_json::json!({
            "arch": "x86_64",
            "target": "x86_64-unknown-linux-musl",
            "programs": progs_64,
        }));
        linux_entries.push(serde_json::json!({
            "arch": "aarch64",
            "target": "aarch64-unknown-linux-musl",
            "programs": progs_64,
        }));
        if build_node {
            linux_entries.push(serde_json::json!({
                "arch": "arm",
                "target": "armv7-unknown-linux-musleabi",
                "programs": "node",
            }));
        }
    } else {
        // Non-empty placeholder so GitHub Actions parses `fromJson` cleanly before skipping on `if:`.
        linux_entries.push(serde_json::json!({
            "arch": "skip",
            "target": "x86_64-unknown-linux-musl",
            "programs": "",
        }));
    }

    let mut macos_components = Vec::new();
    if build_hub {
        macos_components.push("hub");
    }
    if build_node {
        macos_components.push("node");
    }
    if build_macos_app {
        macos_components.push("macos");
    }
    let build_macos = !macos_components.is_empty();

    let (prev_tag, reuse_files) = match &plan.prev_v2 {
        Some(prev_v2) => {
            let mut files = Vec::new();
            for comp in Component::ALL {
                if !plan.build.contains(&comp) {
                    for &target in comp.expected_targets() {
                        files.push(prev_v2.packages[target].file.clone());
                    }
                }
            }
            (prev_v2.tag.clone(), files.join(" "))
        }
        None => (String::new(), String::new()),
    };

    let linux_matrix = serde_json::to_string(&linux_entries).unwrap();
    Ok(format!(
        "title={}\n\
         prev_tag={prev_tag}\n\
         reuse_files={reuse_files}\n\
         build_linux={build_linux}\n\
         linux_matrix={linux_matrix}\n\
         build_macos={build_macos}\n\
         macos_components={}\n\
         build_android={build_android}\n",
        plan.title,
        macos_components.join(" "),
    ))
}

fn cmd_sign(mut args: impl Iterator<Item = String>) -> Result<String, String> {
    let (Some(root), Some(tag), Some(notes)) = (args.next(), args.next(), args.next()) else {
        return Err(USAGE.into());
    };
    let mut prev: Option<PathBuf> = None;
    let mut packages_dir: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "--prev" {
            prev = Some(PathBuf::from(args.next().ok_or(USAGE)?));
        } else if packages_dir.is_none() {
            packages_dir = Some(PathBuf::from(arg));
        } else {
            return Err(USAGE.into());
        }
    }
    let Some(packages_dir) = packages_dir else {
        return Err(USAGE.into());
    };

    let key_pem = std::env::var("TELRIO_RELEASE_SIGNING_KEY")
        .map_err(|_| "TELRIO_RELEASE_SIGNING_KEY is not set")?;
    let key = SigningKey::from_pkcs8_pem(key_pem.trim())
        .map_err(|e| format!("TELRIO_RELEASE_SIGNING_KEY: {e}"))?;
    let public = release::public_key(&key);
    if public != release::RELEASE_PUBLIC_KEY {
        let formatted: Vec<_> = public.iter().map(|byte| format!("0x{byte:02x}")).collect();
        return Err(format!(
            "the programs carry another key than this one's public half:\n{}",
            formatted.join(", ")
        ));
    }

    let plan = resolve_plan(
        Path::new(&root),
        Some(&tag),
        prev.as_deref(),
        None,
        &public,
    )?;

    let mut disk_files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir(&packages_dir)
        .map_err(|e| format!("{}: {e}", packages_dir.display()))?
    {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("telrio-") {
            continue;
        }
        let target = name
            .split('.')
            .next()
            .and_then(|stem| stem.strip_prefix("telrio-"))
            .unwrap_or_default()
            .to_string();
        if component_of_target(&target).is_none() {
            return Err(format!(
                "{name} is not named telrio-<hub|node|app>-<system>-<processor>"
            ));
        }
        if disk_files.insert(target.clone(), path).is_some() {
            return Err(format!("two packages for {target}"));
        }
    }

    let trimmed_notes = notes.trim();
    let mut components = BTreeMap::new();
    let mut packages = BTreeMap::new();

    for comp in Component::ALL {
        if plan.build.contains(&comp) {
            let ver = plan.declared[&comp];
            let comp_notes = if trimmed_notes.is_empty() {
                format!("Telrio {} {ver}", comp.title())
            } else {
                trimmed_notes.to_string()
            };
            components.insert(
                comp.as_str().to_string(),
                Release {
                    version: ver,
                    notes: comp_notes,
                },
            );
            for &target in comp.expected_targets() {
                let path = disk_files.remove(target).ok_or_else(|| {
                    format!("missing built package for {target} in {}", packages_dir.display())
                })?;
                let name = path.file_name().unwrap().to_str().unwrap().to_string();
                let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                packages.insert(
                    target.to_string(),
                    Package {
                        file: name,
                        size: bytes.len() as u64,
                        sha256: Sha256Digest::of(&bytes),
                    },
                );
            }
        } else {
            let prev_v2 = plan
                .prev_v2
                .as_ref()
                .ok_or_else(|| format!("missing previous v2 manifest for unchanged {}", comp.as_str()))?;
            let prev_rel = prev_v2.components[comp.as_str()].clone();
            components.insert(comp.as_str().to_string(), prev_rel);
            for &target in comp.expected_targets() {
                let prev_pkg = prev_v2.packages[target].clone();
                let path = disk_files.remove(target).ok_or_else(|| {
                    format!(
                        "missing reused package '{}' for {target} in {}",
                        prev_pkg.file,
                        packages_dir.display()
                    )
                })?;
                let actual_name = path.file_name().unwrap().to_str().unwrap();
                if actual_name != prev_pkg.file || !prev_pkg.is_at(&path) {
                    return Err(format!(
                        "reused package '{}' failed SHA-256 / size verification against previous signed manifest",
                        path.display()
                    ));
                }
                packages.insert(target.to_string(), prev_pkg);
            }
        }
    }

    if !disk_files.is_empty() {
        let extra: Vec<_> = disk_files.keys().collect();
        return Err(format!("unexpected extra packages in directory: {extra:?}"));
    }

    let published = ReleaseManifest {
        tag,
        components,
        packages,
    }
    .signed(&key);
    ReleaseManifest::verified(published.as_bytes(), &release::RELEASE_PUBLIC_KEY)
        .map_err(|e| format!("manifest failed self-verification: {e:?}"))?;
    Ok(format!("{published}\n"))
}
