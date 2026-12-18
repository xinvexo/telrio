//! Signs the manifest of a release: what the release workflow publishes beside the packages,
//! and the programs upgrade themselves by.
//!
//!     sign_release <version> <notes> <package>...
//!
//! A package is a file named for its target: `telrio-<target>`, and whatever a file of its
//! kind ends in (`telrio-hub-linux-x86_64`, `telrio-app-macos-aarch64.tar.gz`). The manifest
//! names it by that name, which is the one it is published under wherever the release is
//! (`release::PUBLISHED_AT`), and goes to standard output. The key comes from
//! `TELRIO_RELEASE_SIGNING_KEY`: a P-256 private key as PKCS#8 PEM, whose public half the
//! programs carry (`release::RELEASE_PUBLIC_KEY`).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey;
use telrio_proto::release::{self, Package, ReleaseManifest, Sha256Digest};

const USAGE: &str = "usage: sign_release <version> <notes> <package>...";

fn main() -> ExitCode {
    match manifest(std::env::args().skip(1)) {
        Ok(manifest) => {
            println!("{manifest}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("sign_release: {why}");
            ExitCode::FAILURE
        }
    }
}

fn manifest(mut args: impl Iterator<Item = String>) -> Result<String, String> {
    let (Some(version), Some(notes)) = (args.next(), args.next()) else {
        return Err(USAGE.into());
    };
    let version = version.parse().map_err(|_| format!("{version} is not a version"))?;
    let key = std::env::var("TELRIO_RELEASE_SIGNING_KEY").map_err(|_| "TELRIO_RELEASE_SIGNING_KEY is not set")?;
    let key = SigningKey::from_pkcs8_pem(key.trim()).map_err(|e| format!("TELRIO_RELEASE_SIGNING_KEY: {e}"))?;
    // A manifest that no program takes is not one to publish.
    let public = release::public_key(&key);
    if public != release::RELEASE_PUBLIC_KEY {
        let public: Vec<_> = public.iter().map(|byte| format!("0x{byte:02x}")).collect();
        return Err(format!("the programs carry another key than this one's public half:\n{}", public.join(", ")));
    }

    let mut packages = BTreeMap::new();
    for file in args {
        let name = Path::new(&file).file_name().and_then(|name| name.to_str()).unwrap_or_default();
        let target = name.split('.').next().and_then(|stem| stem.strip_prefix("telrio-"));
        let Some(target) = target.filter(|target| ["hub-", "node-", "app-"].iter().any(|program| target.starts_with(program))) else {
            return Err(format!("{file} is not named telrio-<hub|node|app>-<system>-<processor>"));
        };
        let bytes = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
        let package = Package {
            file: name.to_string(),
            size: bytes.len() as u64,
            sha256: Sha256Digest::of(&bytes),
        };
        if packages.insert(target.to_string(), package).is_some() {
            return Err(format!("two packages for {target}"));
        }
    }
    if packages.is_empty() {
        return Err(USAGE.into());
    }
    Ok(ReleaseManifest { version, notes, packages }.signed(&key))
}
