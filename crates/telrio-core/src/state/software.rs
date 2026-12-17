//! A program's version, and where the program stands with the releases, as a platform shows
//! them: one row among what else is known of the program, said the same way whichever
//! program it is. A node's is a part of its device's projection
//! (`DeviceCardProjection::software`), the hub's of the view of the connection to it
//! (`ConnectionView::software`), and the app's is its own (`ClientState::app_software`).

use serde::{Deserialize, Serialize};
use telrio_proto::release::{self, SemVer, UpdateFailure, UpdateStage, UpdateStatus};
use telrio_proto::{DeviceStatus, HubStatus};

use super::ClientState;
use crate::text::t;

/// What a row's standing amounts to: what a platform colours it by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareTone {
    /// There is nothing to say.
    #[default]
    Idle,
    /// The releases have been looked at, and there is nothing newer.
    Ready,
    Available,
    Busy,
    Failed,
}

/// The one thing that can be done about a program's version as things stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareAction {
    /// Look at the releases again.
    Check,
    /// Become the newer release, once the user has agreed to it (`ProjectedRelease`).
    Upgrade,
}

/// The release a program can become, and what the user is asked before it does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedRelease {
    pub version: String,
    pub confirm_title: String,
    /// What will happen, and what is new in the release.
    pub confirm_body: String,
}

/// One program's row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedSoftware {
    /// The version that runs.
    pub version: String,
    /// Where it stands with the releases, in words; empty when there is nothing to say.
    pub status: String,
    pub tone: SoftwareTone,
    /// How much of the package is there, while it is on its way.
    pub progress_percent: Option<u8>,
    pub newer: Option<ProjectedRelease>,
    /// `None`: there is nothing to do, or something is being done.
    pub action: Option<SoftwareAction>,
}

/// Why an update did not come about, in the user's words.
pub fn update_failure_text(reason: &UpdateFailure) -> String {
    let t = t();
    match reason {
        UpdateFailure::Unreachable(detail) => t.with_detail(t.err_update_unreachable, detail),
        UpdateFailure::InvalidManifest => t.err_invalid_manifest.into(),
        UpdateFailure::Corrupt => t.err_update_corrupt.into(),
        UpdateFailure::Unrunnable => t.err_update_unrunnable.into(),
        UpdateFailure::NotNewer => t.err_update_not_newer.into(),
        UpdateFailure::CallInProgress => t.err_update_in_call.into(),
        UpdateFailure::Busy => t.err_update_busy.into(),
        UpdateFailure::NodeOffline => t.err_update_node_offline.into(),
        UpdateFailure::ReadOnlyFilesystem => t.err_read_only_fs.into(),
        UpdateFailure::PermissionDenied => t.err_permission_denied.into(),
        UpdateFailure::InsufficientSpace => t.err_insufficient_space.into(),
        UpdateFailure::NotApplied => t.err_update_not_applied.into(),
        UpdateFailure::Failed(detail) => t.with_detail(t.err_update_failed, detail),
    }
}

impl ProjectedSoftware {
    /// A node's: it is told of a release by its hub and becomes it through the hub, so it
    /// has nothing to look at, and can be upgraded while it is there.
    pub fn of_node(device: &DeviceStatus) -> Self {
        let about = t().confirm_upgrade_node(&device.device_name);
        project(device.version, &device.update, false, device.online, &about)
    }

    /// The hub's, while the link to it holds: it looks at the releases for itself and for
    /// its nodes.
    pub fn of_hub(hub: &HubStatus) -> Self {
        project(hub.version, &hub.update, true, true, t().confirm_upgrade_hub)
    }

    /// The app's own. `update` is where it stands if it looks at the releases for itself;
    /// one that a store keeps up to date does not, and only has a version.
    pub fn of_app(update: Option<&UpdateStatus>) -> Self {
        let looks = update.is_some();
        let nothing = UpdateStatus::default();
        project(release::VERSION, update.unwrap_or(&nothing), looks, looks, t().confirm_upgrade_app)
    }

    pub fn has_newer(&self) -> bool {
        self.newer.is_some()
    }
}

fn project(version: SemVer, update: &UpdateStatus, can_check: bool, can_upgrade: bool, about: &str) -> ProjectedSoftware {
    let t = t();
    let newer = update.newer.as_ref().map(|release| {
        let version = release.version.to_string();
        let notes = release.notes.trim();
        ProjectedRelease {
            confirm_title: t.upgrade_to(&version),
            confirm_body: if notes.is_empty() { about.to_string() } else { format!("{about}\n\n{notes}") },
            version,
        }
    });
    let (status, tone, progress_percent) = match (&update.stage, &newer) {
        (UpdateStage::Checking, _) => (t.checking_updates.into(), SoftwareTone::Busy, None),
        (UpdateStage::Downloading { received, size }, _) => {
            let percent = (received * 100).checked_div(*size).unwrap_or(0).min(100) as u8;
            (t.update_downloading(percent), SoftwareTone::Busy, Some(percent))
        }
        (UpdateStage::Verifying, _) => (t.update_verifying.into(), SoftwareTone::Busy, None),
        (UpdateStage::Restarting, _) => (t.update_restarting.into(), SoftwareTone::Busy, None),
        (UpdateStage::Failed { reason }, _) => (update_failure_text(reason), SoftwareTone::Failed, None),
        (UpdateStage::Idle | UpdateStage::Checked, Some(newer)) => {
            (t.update_available(&newer.version), SoftwareTone::Available, None)
        }
        (UpdateStage::Checked, None) => (t.up_to_date.into(), SoftwareTone::Ready, None),
        (UpdateStage::Idle, None) => (String::new(), SoftwareTone::Idle, None),
    };
    let action = if update.stage.is_busy() {
        None
    } else if newer.is_some() {
        can_upgrade.then_some(SoftwareAction::Upgrade)
    } else {
        can_check.then_some(SoftwareAction::Check)
    };
    ProjectedSoftware {
        version: version.to_string(),
        status,
        tone,
        progress_percent,
        newer,
        action,
    }
}

impl ClientState {
    /// The app's own row.
    pub fn app_software(&self) -> ProjectedSoftware {
        ProjectedSoftware::of_app(self.app.as_ref())
    }

    /// The app looks at the releases for itself from now on. `true` if that is news, which
    /// every subscriber is then told, as with the two below.
    pub fn app_looks_at_releases(&mut self) -> bool {
        let news = self.app.is_none();
        if news {
            self.app = Some(UpdateStatus::default());
            self.notify_app_changed();
        }
        news
    }

    /// Change where the app stands with the releases, if it looks at them.
    pub fn change_app(&mut self, change: impl FnOnce(&mut UpdateStatus)) -> bool {
        let Some(app) = &mut self.app else {
            return false;
        };
        let before = app.clone();
        change(app);
        let changed = *app != before;
        if changed {
            self.notify_app_changed();
        }
        changed
    }

    fn notify_app_changed(&mut self) {
        for sub in self.subscribers.values_mut() {
            sub.app = true;
        }
    }

    /// Take what the hub says of itself; `None`: there is no hub to say it. It is told
    /// with the connection.
    pub fn set_hub(&mut self, hub: Option<HubStatus>) -> bool {
        let changed = self.hub != hub;
        if changed {
            self.hub = hub;
            for sub in self.subscribers.values_mut() {
                sub.connection = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use telrio_proto::release::Release;
    use telrio_proto::ClientPlatform;

    use super::super::ConnectionState;
    use super::*;

    const ABOUT: &str = "What will happen.";

    fn row(newer: bool, stage: UpdateStage, can_check: bool, can_upgrade: bool) -> ProjectedSoftware {
        let newer = newer.then(|| Release {
            version: SemVer::new(0, 2, 0),
            notes: "What is new".into(),
        });
        project(SemVer::new(0, 1, 0), &UpdateStatus { newer, stage }, can_check, can_upgrade, ABOUT)
    }

    #[test]
    fn a_row_says_where_the_program_stands_and_offers_the_one_thing_to_do() {
        let failed = |reason| UpdateStage::Failed { reason };

        // A node: nothing to say until there is a release for it, and nothing to look at.
        let node = row(false, UpdateStage::Idle, false, true);
        assert_eq!((node.version.as_str(), node.status.as_str()), ("0.1.0", ""));
        assert_eq!((node.tone, node.action, node.has_newer()), (SoftwareTone::Idle, None, false));

        // Told of a release, it can become it while it is there.
        let offered = row(true, UpdateStage::Idle, false, true);
        assert_eq!((offered.tone, offered.action), (SoftwareTone::Available, Some(SoftwareAction::Upgrade)));
        assert!(offered.status.contains("0.2.0"));
        let release = offered.newer.unwrap();
        assert_eq!(release.version, "0.2.0");
        assert!(release.confirm_title.contains("0.2.0"));
        assert_eq!(release.confirm_body, format!("{ABOUT}\n\nWhat is new"));
        let offline = row(true, UpdateStage::Idle, false, false);
        assert_eq!((offline.tone, offline.action), (SoftwareTone::Available, None));

        // The package on its way: how far it is, and nothing to do meanwhile.
        let coming = row(true, UpdateStage::Downloading { received: 42, size: 100 }, false, true);
        assert_eq!((coming.tone, coming.progress_percent, coming.action), (SoftwareTone::Busy, Some(42), None));

        // What kept it from the release stands in the row, and it can be tried again.
        let kept = row(true, failed(UpdateFailure::Unrunnable), false, true);
        assert_eq!((kept.tone, kept.action), (SoftwareTone::Failed, Some(SoftwareAction::Upgrade)));
        assert!(!kept.status.is_empty());

        // A program that looks at the releases for itself: looking, having found nothing
        // newer, and having failed to read them, after which it can look again.
        let looking = row(false, UpdateStage::Checking, true, true);
        assert_eq!((looking.tone, looking.action), (SoftwareTone::Busy, None));
        let current = row(false, UpdateStage::Checked, true, true);
        assert_eq!((current.tone, current.action), (SoftwareTone::Ready, Some(SoftwareAction::Check)));
        let unread = row(false, failed(UpdateFailure::Unreachable("timeout".into())), true, true);
        assert_eq!((unread.tone, unread.action), (SoftwareTone::Failed, Some(SoftwareAction::Check)));
        assert!(unread.status.contains("timeout"));
    }

    #[test]
    fn a_release_without_notes_is_asked_about_in_the_program_s_own_words() {
        let update = UpdateStatus {
            newer: Some(Release {
                version: SemVer::new(0, 2, 0),
                notes: "  ".into(),
            }),
            stage: UpdateStage::Idle,
        };
        let row = project(SemVer::new(0, 1, 0), &update, false, true, ABOUT);
        assert_eq!(row.newer.unwrap().confirm_body, ABOUT);
    }

    #[test]
    fn what_the_hub_says_of_itself_holds_while_the_link_to_it_does() {
        let hub = |stage| HubStatus {
            version: SemVer::new(0, 1, 0),
            update: UpdateStatus { newer: None, stage },
        };
        let away = || ConnectionState::Reconnecting {
            attempt: 1,
            last_error: "closed".into(),
        };
        let mut st = ClientState::load(None, ClientPlatform::Cli);
        assert_eq!(st.connection_view().software, None);

        st.set_connection(ConnectionState::Connected { demo_mode: false });
        st.set_hub(Some(hub(UpdateStage::Checked)));
        assert_eq!(st.connection_view().software.unwrap().version, "0.1.0");
        st.set_connection(away());
        assert_eq!(st.hub, None);

        // A hub that is away to start again as a newer release is still said to be that.
        st.set_connection(ConnectionState::Connected { demo_mode: false });
        st.set_hub(Some(hub(UpdateStage::Restarting)));
        st.set_connection(away());
        assert_eq!(st.connection_view().software.unwrap().tone, SoftwareTone::Busy);
        st.set_connection(ConnectionState::Disconnected);
        assert_eq!(st.hub, None);
    }

    #[test]
    fn an_app_that_does_not_look_at_the_releases_has_a_version_and_no_more() {
        let mut st = ClientState::load(None, ClientPlatform::Cli);
        assert_eq!(st.app_software().action, None);
        assert!(!st.change_app(|app| app.stage = UpdateStage::Checking));

        assert!(st.app_looks_at_releases());
        assert!(!st.app_looks_at_releases());
        assert_eq!(st.app_software().action, Some(SoftwareAction::Check));
        assert!(st.change_app(|app| app.stage = UpdateStage::Checked));
        assert_eq!(st.app_software().tone, SoftwareTone::Ready);
    }
}
