//! The hub's part in upgrades. It looks at the releases for itself and for its nodes, and
//! when a client says so becomes the newest release itself or has a node become it. Where
//! each stands is a part of what the hub says of itself (`HubStatus`) and of that node
//! (`DeviceStatus::update`), and is told as they are.
//!
//! A release is read at the first of the places it is published at that gives it
//! (`telrio_tls::https`), and its packages are asked for there first.
//!
//! A node is not asked to fetch anything: the link to its hub is the one way out it is sure
//! to have. The hub fetches the node's package, checks it against the manifest, and passes it
//! on in frames the node answers for, a few ahead of the node's answers at most. The node is
//! handed the manifest as it was published and checks whose it is for itself.
//!
//! One upgrade is under way at a time, and none while a call is.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use telrio_proto::release::{
    self, NewestRelease, Package, Release, SemVer, UpdateFailure, UpdateStage, UpdateStatus,
};
use telrio_proto::{DeviceStatus, HubStatus, HubToAgent, HubToClient};
use telrio_tls::https;
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};

use super::{HubInner, HubRuntime};
use crate::peer::PeerSink;

/// The bytes of a package in one frame to a node.
const CHUNK_BYTES: usize = 16 * 1024;
/// The steps a package's way to a node is told in: a node's state goes to every client whole.
const STEPS_TOLD: u64 = 20;
/// How far the frames sent may be ahead of what the node has answered for.
const BYTES_AHEAD: u64 = 8 * CHUNK_BYTES as u64;
/// How long a node may leave a step of its upgrade unanswered.
const NODE_ANSWERS_WITHIN: Duration = Duration::from_secs(60);
/// How long a node may take to come back as the release it became.
const NODE_BACK_WITHIN: Duration = Duration::from_secs(30);
/// How long the clients are given to hear that the hub restarts, before it does.
const LAST_WORDS: Duration = Duration::from_millis(100);

/// What a node says of the package it is being sent.
pub(super) enum NodeReply {
    /// How much of it the node has: none of it says that the node is ready for it.
    Received(u64),
    Applied,
    Failed(UpdateFailure),
}

/// The upgrade of a node that is under way: which node's, and where its answers go.
struct Transfer {
    device_id: String,
    id: u64,
    replies: mpsc::UnboundedSender<NodeReply>,
}

#[derive(Default)]
pub(super) struct Updates {
    /// The newest release, once it has been read.
    newest: Option<NewestRelease>,
    /// What looking at the releases last came to: `Idle`, `Checking`, `Checked` or `Failed`.
    check: UpdateStage,
    /// A client asked for the look that is under way.
    asked: bool,
    /// When the releases were last looked at, and whether they could be read.
    looked: Option<(Instant, bool)>,
    /// What is being done about the hub's own upgrade, or what came of it. Where there is
    /// nothing, `check` says where the hub stands: it is the one that looks.
    hub: Option<UpdateStage>,
    /// The same of each node's upgrade. A node with nothing here is `Idle`.
    nodes: HashMap<String, UpdateStage>,
    transfer: Option<Transfer>,
    transfers: u64,
    /// What the clients were last told of the hub.
    told: HubStatus,
}

impl Updates {
    fn release_for(&self, version: SemVer, target: &str) -> Option<Release> {
        self.newest.as_ref()?.manifest.release_for(version, target)
    }

    /// Where the node on `device` stands with the releases.
    pub(super) fn of_node(&self, device: &DeviceStatus) -> UpdateStatus {
        UpdateStatus {
            newer: self.release_for(device.version, &device.target),
            stage: self.nodes.get(&device.device_id).cloned().unwrap_or_default(),
        }
    }

    /// The node on `device` has said where it stands, and `restarted` if it is not the one
    /// that said so last. One that restarted to become a release has become it, or has not.
    pub(super) fn node_seen(&mut self, device: &DeviceStatus, restarted: bool) {
        match self.nodes.get(&device.device_id) {
            Some(UpdateStage::Restarting) if restarted => {
                self.nodes.remove(&device.device_id);
                if self.release_for(device.version, &device.target).is_some() {
                    let reason = UpdateFailure::NotApplied;
                    self.nodes.insert(device.device_id.clone(), UpdateStage::Failed { reason });
                }
            }
            Some(UpdateStage::Failed { reason: UpdateFailure::NodeOffline }) => {
                self.nodes.remove(&device.device_id);
            }
            _ => {}
        }
    }
}

fn in_a_call(inner: &HubInner) -> bool {
    inner.devices.values().any(|device| !device.active_calls.is_empty())
}

impl HubRuntime {
    fn version(&self) -> SemVer {
        self.cfg.upgrades.as_ref().map_or(release::VERSION, |upgrades| upgrades.version)
    }

    /// What the hub says of itself, noted as what the clients know: for a client that has
    /// just come, and for all of them when it is news.
    pub(super) fn hub_status(&self, inner: &mut HubInner) -> HubStatus {
        let updates = &mut inner.updates;
        let version = self.version();
        let update = UpdateStatus {
            newer: updates.release_for(version, &release::target("hub")),
            stage: updates.hub.as_ref().unwrap_or(&updates.check).clone(),
        };
        updates.told = HubStatus { version, update };
        updates.told.clone()
    }

    /// Tell the clients where the hub and each node now stand with the releases, where that
    /// is not what they know.
    pub(super) fn publish_updates(&self, inner: &mut HubInner) {
        let told = std::mem::take(&mut inner.updates.told);
        let hub = self.hub_status(inner);
        if hub != told {
            Self::broadcast_to_clients(inner, &HubToClient::HubUpdated { hub });
        }
        let HubInner { devices, updates, .. } = &mut *inner;
        let mut changed = Vec::new();
        for device in devices.values_mut() {
            let update = updates.of_node(device);
            if device.update != update {
                device.update = update;
                changed.push(device.clone());
            }
        }
        for device in changed {
            Self::broadcast_to_clients(inner, &HubToClient::DeviceUpdated { device });
        }
    }

    /// Look at the releases, unless that is being done: because a client asked, or because
    /// one is there to see it (it has connected, or come to the foreground) and what the hub
    /// knows is old. What a look nobody asked for fails at is not said to anybody: the hub
    /// knows what it knew.
    pub(super) fn check_updates(self: &Arc<Self>, inner: &mut HubInner, asked: bool) {
        let Some(upgrades) = &self.cfg.upgrades else {
            return;
        };
        let updates = &mut inner.updates;
        let stale = release::is_stale(updates.looked.map(|(at, read)| (at.elapsed(), read)));
        if !(asked || stale) {
            return;
        }
        updates.asked |= asked;
        if updates.check == UpdateStage::Checking {
            return;
        }
        updates.check = UpdateStage::Checking;
        // What failed before stands until something is done about it, which this is.
        updates.hub.take_if(|stage| matches!(stage, UpdateStage::Failed { .. }));
        updates.nodes.retain(|_, stage| !matches!(stage, UpdateStage::Failed { .. }));
        self.publish_updates(inner);

        let hub = Arc::clone(self);
        let source = upgrades.source.clone();
        tokio::spawn(async move {
            let found = https::latest_release(&source).await;
            let mut inner = hub.inner.lock().await;
            let updates = &mut inner.updates;
            let asked = std::mem::take(&mut updates.asked);
            updates.looked = Some((Instant::now(), found.is_ok()));
            updates.check = match found {
                Ok(newest) => {
                    log::info!("releases: the newest is {}, read at {}", newest.manifest.version, newest.at[0]);
                    updates.newest = Some(newest);
                    UpdateStage::Checked
                }
                Err(reason) => {
                    log::warn!("releases: {reason:?}");
                    match &updates.newest {
                        _ if asked => UpdateStage::Failed { reason },
                        Some(_) => UpdateStage::Checked,
                        None => UpdateStage::Idle,
                    }
                }
            };
            hub.publish_updates(&mut inner);
        });
    }

    /// Become the newest release.
    pub(super) fn upgrade_hub(self: &Arc<Self>, inner: &mut HubInner) {
        if inner.updates.hub.as_ref().is_some_and(UpdateStage::is_busy) {
            return;
        }
        let newer = || {
            let upgrades = self.cfg.upgrades.as_ref()?;
            let newest = inner.updates.newest.as_ref()?;
            let package = newest.manifest.newer_for(upgrades.version, &release::target("hub"))?;
            Some((upgrades.exe.clone(), newest.clone(), package.clone()))
        };
        let begun = match newer() {
            None => Err(UpdateFailure::NotNewer),
            Some(_) if inner.updates.transfer.is_some() => Err(UpdateFailure::Busy),
            Some(_) if in_a_call(inner) => Err(UpdateFailure::CallInProgress),
            Some(newer) => Ok(newer),
        };
        inner.updates.hub = Some(match begun {
            Err(reason) => UpdateStage::Failed { reason },
            Ok((exe, newest, package)) => {
                let stage = UpdateStage::Downloading { received: 0, size: package.size };
                let hub = Arc::clone(self);
                tokio::spawn(async move {
                    log::info!("upgrade: the hub, to {}", newest.manifest.version);
                    if let Err(reason) = hub.become_release(&exe, &newest, &package).await {
                        log::warn!("upgrade: the hub: {reason:?}");
                        let mut inner = hub.inner.lock().await;
                        inner.updates.hub = Some(UpdateStage::Failed { reason });
                        hub.publish_updates(&mut inner);
                    }
                });
                stage
            }
        });
        self.publish_updates(inner);
    }

    async fn become_release(self: &Arc<Self>, exe: &Path, newest: &NewestRelease, package: &Package) -> Result<(), UpdateFailure> {
        let version = newest.manifest.version;
        let mut percent = 0;
        let staged = https::download(newest, package, exe, |received| {
            // Told by the hundredth, when the hub has a moment for it: as it grows, and from
            // nothing again where another place is asked.
            let now = received * 100 / package.size.max(1);
            if let Some(mut inner) = self.inner.try_lock().ok().filter(|_| now != percent) {
                percent = now;
                inner.updates.hub = Some(UpdateStage::Downloading { received, size: package.size });
                self.publish_updates(&mut inner);
            }
        })
        .await?;
        {
            let mut inner = self.inner.lock().await;
            if in_a_call(&inner) {
                return Err(UpdateFailure::CallInProgress);
            }
            inner.updates.hub = Some(UpdateStage::Verifying);
            self.publish_updates(&mut inner);
        }
        tokio::task::spawn_blocking(move || staged.commit_program(version))
            .await
            .map_err(|e| UpdateFailure::Failed(e.to_string()))??;
        let mut inner = self.inner.lock().await;
        inner.updates.hub = Some(UpdateStage::Restarting);
        self.publish_updates(&mut inner);
        drop(inner);
        tokio::time::sleep(LAST_WORDS).await;
        self.restart.send_replace(true);
        Ok(())
    }

    /// Have a node become the newest release.
    pub(super) fn upgrade_node(self: &Arc<Self>, inner: &mut HubInner, device_id: String) {
        let Some(device) = inner.devices.get(&device_id) else {
            return;
        };
        if inner.updates.transfer.as_ref().is_some_and(|transfer| transfer.device_id == device_id) {
            return;
        }
        let newer = || {
            let newest = inner.updates.newest.as_ref()?;
            let package = newest.manifest.newer_for(device.version, &device.target)?;
            Some((newest.clone(), package.clone()))
        };
        let node = inner.agents.get(&device_id).filter(|_| device.online);
        let begun = match (newer(), node) {
            (None, _) => Err(UpdateFailure::NotNewer),
            (_, None) => Err(UpdateFailure::NodeOffline),
            _ if inner.updates.transfer.is_some() => Err(UpdateFailure::Busy),
            _ if inner.updates.hub.as_ref().is_some_and(UpdateStage::is_busy) => Err(UpdateFailure::Busy),
            _ if !device.active_calls.is_empty() => Err(UpdateFailure::CallInProgress),
            (Some(newer), Some(node)) => Ok((newer, Arc::clone(&node.sink))),
        };
        let stage = match begun {
            Err(reason) => UpdateStage::Failed { reason },
            Ok(((newest, package), node)) => {
                let stage = UpdateStage::Downloading { received: 0, size: package.size };
                let kept = self.cfg.data_dir.join("updates").join(&device.target);
                let (replies, answers) = mpsc::unbounded_channel();
                inner.updates.transfers += 1;
                let id = inner.updates.transfers;
                inner.updates.transfer = Some(Transfer { device_id: device_id.clone(), id, replies });
                let hub = Arc::clone(self);
                let device_id = device_id.clone();
                tokio::spawn(async move {
                    log::info!("upgrade: {device_id}");
                    let sent = hub.send_release(&device_id, &node, id, &newest, &package, kept, answers).await;
                    hub.transfer_ended(device_id, sent).await;
                });
                stage
            }
        };
        inner.updates.nodes.insert(device_id, stage);
        self.publish_updates(inner);
    }

    /// Pass a node the release: the manifest, and when the node is ready for it the package,
    /// kept at `kept` once it has been fetched. Done when the node has become the release.
    #[allow(clippy::too_many_arguments)]
    async fn send_release(
        &self,
        device_id: &str,
        node: &PeerSink,
        id: u64,
        newest: &NewestRelease,
        package: &Package,
        kept: PathBuf,
        mut answers: mpsc::UnboundedReceiver<NodeReply>,
    ) -> Result<(), UpdateFailure> {
        if !package.is_at(&kept) {
            https::download(newest, package, &kept, |_| {}).await?.commit()?;
        }
        let mut file = std::fs::File::open(&kept)?;
        let send = |message: HubToAgent| node.send(&message).then_some(()).ok_or(UpdateFailure::NodeOffline);
        send(HubToAgent::Upgrade { transfer: id, manifest: newest.published.clone() })?;

        let mut chunk = vec![0u8; CHUNK_BYTES];
        let (mut ready, mut sent, mut received, mut told) = (false, 0, 0, 0);
        loop {
            while ready && sent < package.size && sent - received < BYTES_AHEAD {
                let next = &mut chunk[..(package.size - sent).min(CHUNK_BYTES as u64) as usize];
                file.read_exact(next)?;
                send(HubToAgent::UpgradeChunk { transfer: id, data: Base64::encode_string(next) })?;
                sent += next.len() as u64;
            }
            let answer = timeout(NODE_ANSWERS_WITHIN, answers.recv())
                .await
                .map_err(|_| UpdateFailure::Unreachable("node timeout".into()))?;
            match answer {
                Some(NodeReply::Received(bytes)) => {
                    ready = true;
                    received = bytes.min(sent);
                    let now = received * STEPS_TOLD / package.size.max(1);
                    if now > told {
                        told = now;
                        let mut inner = self.inner.lock().await;
                        let stage = UpdateStage::Downloading { received, size: package.size };
                        inner.updates.nodes.insert(device_id.to_string(), stage);
                        self.publish_updates(&mut inner);
                    }
                }
                Some(NodeReply::Applied) => return Ok(()),
                Some(NodeReply::Failed(reason)) => return Err(reason),
                None => return Err(UpdateFailure::NodeOffline),
            }
        }
    }

    async fn transfer_ended(self: &Arc<Self>, device_id: String, sent: Result<(), UpdateFailure>) {
        let mut inner = self.inner.lock().await;
        inner.updates.transfer = None;
        match sent {
            Err(reason) => {
                log::warn!("upgrade: {device_id}: {reason:?}");
                inner.updates.nodes.insert(device_id, UpdateStage::Failed { reason });
                self.publish_updates(&mut inner);
            }
            // The node restarts (`node_replied`). One that does not come back is offline.
            Ok(()) => {
                let hub = Arc::downgrade(self);
                tokio::spawn(async move {
                    tokio::time::sleep(NODE_BACK_WITHIN).await;
                    let Some(hub) = hub.upgrade() else {
                        return;
                    };
                    let mut inner = hub.inner.lock().await;
                    if inner.updates.nodes.get(&device_id) == Some(&UpdateStage::Restarting) {
                        let reason = UpdateFailure::NodeOffline;
                        inner.updates.nodes.insert(device_id, UpdateStage::Failed { reason });
                        hub.publish_updates(&mut inner);
                    }
                });
            }
        }
    }

    /// A node has answered for the package it is being sent.
    pub(super) fn node_replied(&self, inner: &mut HubInner, device_id: &str, transfer: u64, reply: NodeReply) {
        let updates = &mut inner.updates;
        let Some(active) = updates.transfer.as_ref().filter(|t| t.id == transfer && t.device_id == device_id) else {
            return;
        };
        // Noted here, in the order the node says things: it is gone next, and back before long.
        let applied = matches!(reply, NodeReply::Applied);
        let _ = active.replies.send(reply);
        if applied {
            updates.nodes.insert(device_id.to_string(), UpdateStage::Restarting);
            self.publish_updates(inner);
        }
    }

    /// A node's link is gone.
    pub(super) fn node_gone(inner: &HubInner, device_id: &str) {
        if let Some(active) = inner.updates.transfer.as_ref().filter(|t| t.device_id == device_id) {
            let _ = active.replies.send(NodeReply::Failed(UpdateFailure::NodeOffline));
        }
    }
}
