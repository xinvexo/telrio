//! The app's own upgrade, and the word a client has in the hub's and its nodes'.
//!
//! The app looks at the releases for itself, where they are published, once its platform
//! has said it may (`look_for_releases`): when it comes to the foreground and what it knows
//! of them is old, and when the user asks; what a look the user did not ask for fails at is
//! not said. When the user says so the newest one's package for this platform is fetched
//! where the release was read, or at the next place it is published at, checked against the
//! manifest, and handed to the platform (`ClientEvent::UpdateReady`), which installs it its
//! own way.
//!
//! The hub looks for itself and for its nodes, and says where each stands as a part of what
//! it says of itself and of that node (`HubStatus`, `DeviceStatus::update`). A client only
//! asks it to look again, or to upgrade one of them.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use telrio_proto::release::{self, NewestRelease, ReleaseSource, UpdateFailure, UpdateStage, UpdateStatus};
use telrio_proto::ClientToHub;
use telrio_tls::https;

use super::{ClientEvent, ClientInner, TelrioClient};

pub(super) struct Updater {
    /// Where the releases are read (`look_for_releases`); `None`: nowhere.
    source: Mutex<Option<ReleaseSource>>,
    /// Where a release's package is kept for the platform to install.
    package: Option<PathBuf>,
    /// The newest release, once it has been read.
    known: Mutex<Option<NewestRelease>>,
    /// When the releases were last looked at, and whether they could be read.
    looked: Mutex<Option<(Instant, bool)>>,
    /// The user asked for the look that is under way.
    asked: AtomicBool,
    /// The releases are being looked at, or a package is being fetched.
    busy: AtomicBool,
}

/// What an `Updater` is busy with, for as long as this is held.
struct Busy<'a>(&'a AtomicBool);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Updater {
    pub(super) fn new(data_dir: Option<&Path>) -> Self {
        Self {
            source: Mutex::new(None),
            package: data_dir.map(|dir| dir.join("updates").join("package")),
            known: Mutex::new(None),
            looked: Mutex::new(None),
            asked: AtomicBool::new(false),
            busy: AtomicBool::new(false),
        }
    }

    fn begin(&self) -> Option<Busy<'_>> {
        (!self.busy.swap(true, Ordering::AcqRel)).then_some(Busy(&self.busy))
    }
}

impl TelrioClient {
    /// Have the app look for newer releases of itself at `source` from now on. For a
    /// platform that can install the package of one (`ClientEvent::UpdateReady`): an app
    /// that comes from a store is the store's to bring up to date.
    pub fn look_for_releases(&self, source: ReleaseSource) {
        *self.inner.updater.source.lock().unwrap() = Some(source);
        let news = self.inner.state.lock().unwrap().app_looks_at_releases();
        if news {
            self.inner.emit(ClientEvent::SnapshotChanged);
        }
        if self.is_foreground() {
            self.check_app_update_if_stale();
        }
    }

    /// Look at the releases for a newer app, because the user asks: unless that or a
    /// download is under way.
    pub fn check_app_update(&self) {
        self.inner.updater.asked.store(true, Ordering::Release);
        self.look_at_releases();
    }

    /// The same, unasked, if what the app knows of the releases is old, or nothing.
    pub(super) fn check_app_update_if_stale(&self) {
        let looked = *self.inner.updater.looked.lock().unwrap();
        if release::is_stale(looked.map(|(at, read)| (at.elapsed(), read))) {
            self.look_at_releases();
        }
    }

    fn look_at_releases(&self) {
        let inner = Arc::clone(&self.inner);
        self.rt_handle.spawn(async move { inner.check_app_update().await });
    }

    /// Fetch the newest release's package for this app and hand it to the platform to
    /// install (`ClientEvent::UpdateReady`).
    pub fn upgrade_app(&self) {
        let inner = Arc::clone(&self.inner);
        self.rt_handle.spawn(async move { inner.upgrade_app().await });
    }

    /// The platform could not install the package it was handed.
    pub fn app_update_failed(&self, reason: UpdateFailure) {
        self.inner.change_app(|app| app.stage = UpdateStage::Failed { reason });
    }

    /// Have the hub look at the releases again, for itself and for its nodes. What comes of
    /// this and of the two below is what the hub then says of itself and of its nodes.
    pub fn check_hub_updates(&self) {
        self.inner.enqueue_control(None, ClientToHub::CheckUpdates);
    }

    pub fn upgrade_hub(&self) {
        self.inner.enqueue_control(None, ClientToHub::UpgradeHub);
    }

    pub fn upgrade_node(&self, device_id: &str) {
        let device_id = device_id.to_string();
        self.inner.enqueue_control(None, ClientToHub::UpgradeNode { device_id });
    }
}

impl ClientInner {
    fn change_app(&self, change: impl FnOnce(&mut UpdateStatus)) {
        let changed = self.state.lock().unwrap().change_app(change);
        if changed {
            self.emit(ClientEvent::SnapshotChanged);
        }
    }

    async fn check_app_update(&self) {
        let Some(source) = self.updater.source.lock().unwrap().clone() else {
            return;
        };
        let Some(_busy) = self.updater.begin() else {
            return;
        };
        self.change_app(|app| app.stage = UpdateStage::Checking);
        let found = https::latest_release(&source).await;
        let asked = self.updater.asked.swap(false, Ordering::AcqRel);
        *self.updater.looked.lock().unwrap() = Some((Instant::now(), found.is_ok()));
        match found {
            Ok(newest) => {
                self.change_app(|app| {
                    app.newer = newest.manifest.release_for(release::VERSION, &release::target("app"));
                    app.stage = UpdateStage::Checked;
                });
                *self.updater.known.lock().unwrap() = Some(newest);
            }
            Err(reason) if asked => self.change_app(|app| app.stage = UpdateStage::Failed { reason }),
            // Nobody asked: the app knows what it knew.
            Err(_) => {
                let known = self.updater.known.lock().unwrap().is_some();
                self.change_app(|app| app.stage = if known { UpdateStage::Checked } else { UpdateStage::Idle });
            }
        }
    }

    async fn upgrade_app(&self) {
        let Some(_busy) = self.updater.begin() else {
            return;
        };
        match self.fetch_app_package().await {
            Ok(path) => {
                self.change_app(|app| app.stage = UpdateStage::Checked);
                let path = path.to_string_lossy().into_owned();
                self.emit(ClientEvent::UpdateReady { path });
            }
            Err(reason) => self.change_app(|app| app.stage = UpdateStage::Failed { reason }),
        }
    }

    /// The newest release's package for this app, where it is kept: fetched, unless it is
    /// there from the last time. Not during a call, which installing it would end.
    async fn fetch_app_package(&self) -> Result<PathBuf, UpdateFailure> {
        let in_a_call = || !self.state.lock().unwrap().live_calls.is_empty();
        let newer = self.updater.known.lock().unwrap().as_ref().and_then(|newest| {
            let package = newest.manifest.newer_for(release::VERSION, &release::target("app"))?;
            Some((newest.clone(), package.clone()))
        });
        let (Some((newest, package)), Some(path)) = (newer, self.updater.package.clone()) else {
            return Err(UpdateFailure::NotNewer);
        };
        if in_a_call() {
            return Err(UpdateFailure::CallInProgress);
        }
        if !package.is_at(&path) {
            let size = package.size;
            let mut percent = None;
            let staged = https::download(&newest, &package, &path, |received| {
                let now = received * 100 / size.max(1);
                if percent.replace(now) != Some(now) {
                    self.change_app(|app| app.stage = UpdateStage::Downloading { received, size });
                }
            })
            .await?;
            self.change_app(|app| app.stage = UpdateStage::Verifying);
            staged.commit()?;
        }
        if in_a_call() {
            return Err(UpdateFailure::CallInProgress);
        }
        Ok(path)
    }
}
