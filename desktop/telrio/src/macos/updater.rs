//! The app putting a newer release of itself in its place. The package `telrio-core` has
//! fetched and checked against the release's manifest is a `.tar.gz` of the app's bundle: it
//! is unpacked beside the bundle that runs and the two are swapped. The app then ends, and
//! is opened again as the new one.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use telrio_proto::release::UpdateFailure;

fn is_app(path: &Path) -> bool {
    path.extension().is_some_and(|extension| extension == "app")
}

/// The bundle this program runs from, as `<bundle>.app/Contents/MacOS/<program>`.
pub fn bundle() -> Result<PathBuf, UpdateFailure> {
    let exe = fs::canonicalize(std::env::current_exe()?)?;
    exe.ancestors()
        .nth(3)
        .filter(|bundle| is_app(bundle) && exe.starts_with(bundle.join("Contents/MacOS")))
        .map(Path::to_path_buf)
        .ok_or_else(|| UpdateFailure::Failed("not run from an app bundle".into()))
}

/// Whether a release may take this app's place: it runs from a bundle, and that bundle is
/// not signed with a developer's certificate. A release is signed ad hoc. An app signed
/// with a certificate is one built where it runs, and what it was given leave for under
/// that signature (the microphone) it would lose to an app signed another way.
pub fn takes_releases() -> bool {
    let Ok(bundle) = bundle() else {
        return false;
    };
    let Ok(signed) = Command::new("/usr/bin/codesign").arg("-dv").arg(bundle).output() else {
        return false;
    };
    let by_a_team = |line: &str| line.strip_prefix("TeamIdentifier=").is_some_and(|team| team != "not set");
    !String::from_utf8_lossy(&signed.stderr).lines().any(by_a_team)
}

/// Put the app of `package` in the place of the one at `bundle`, which stays until the new
/// one is there and is put back if it cannot be.
pub fn install(package: &Path, bundle: &Path) -> Result<(), UpdateFailure> {
    let beside = |what: &str| bundle.with_file_name(format!(".telrio-{what}-{}", std::process::id()));
    let (unpacked, old) = (beside("new"), beside("old"));
    let _ = fs::remove_dir_all(&unpacked);
    fs::create_dir(&unpacked)?;
    let swap = || {
        let tar = Command::new("/usr/bin/tar").arg("-xzf").arg(package).arg("-C").arg(&unpacked).status()?;
        let new = fs::read_dir(&unpacked)?.flatten().map(|entry| entry.path()).find(|path| is_app(path));
        let new = new.filter(|new| tar.success() && new.join("Contents/MacOS").is_dir()).ok_or(UpdateFailure::Corrupt)?;
        fs::rename(bundle, &old)?;
        fs::rename(new, bundle).inspect_err(|_| {
            let _ = fs::rename(&old, bundle);
        })?;
        Ok(())
    };
    let swapped = swap();
    let _ = fs::remove_dir_all(&unpacked);
    let _ = fs::remove_dir_all(&old);
    swapped
}

/// End this app, and have the one now at `bundle` opened once it has ended.
pub fn relaunch(bundle: &Path) -> ! {
    let _ = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"while kill -0 "$1" 2>/dev/null; do sleep 0.1; done; exec /usr/bin/open "$2""#)
        .arg("sh")
        .arg(std::process::id().to_string())
        .arg(bundle)
        .spawn();
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(at: &Path, program: &[u8]) {
        fs::create_dir_all(at.join("Contents/MacOS")).unwrap();
        fs::write(at.join("Contents/MacOS/telrio"), program).unwrap();
    }

    #[test]
    fn a_packaged_app_takes_the_installed_ones_place() {
        let dir = std::env::temp_dir().join(format!("telrio-app-update-{}", telrio_proto::random_nonzero_u64()));
        let installed = dir.join("Applications/Telrio.app");
        app(&installed, b"the old app");
        fs::write(installed.join("Contents/left-by-the-old-app"), b"").unwrap();

        app(&dir.join("release/Telrio.app"), b"the new app");
        let package = dir.join("telrio-app.tar.gz");
        let packed = Command::new("/usr/bin/tar").arg("-czf").arg(&package).arg("-C").arg(dir.join("release")).arg("Telrio.app").status();
        assert!(packed.unwrap().success());

        install(&package, &installed).unwrap();
        assert_eq!(fs::read(installed.join("Contents/MacOS/telrio")).unwrap(), b"the new app");
        assert!(!installed.join("Contents/left-by-the-old-app").exists());

        // Corrupted archives leave the existing `.app` bundle untouched with no leftover staging files.
        fs::write(&package, b"not a package").unwrap();
        assert_eq!(install(&package, &installed), Err(UpdateFailure::Corrupt));
        assert_eq!(fs::read(installed.join("Contents/MacOS/telrio")).unwrap(), b"the new app");
        assert_eq!(fs::read_dir(dir.join("Applications")).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
