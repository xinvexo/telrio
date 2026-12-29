//! Add-eSIM flow bound to the selected gateway and chip. The activation code belongs to
//! the local form. Only outgoing preview and installation requests need to carry it.

use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};
use telrio_proto::{sanitize_confirmation_code, ActivationCode, DeviceStatus, EsimOp, EsimPreview};

use super::{ClientState, ConnectionState, ProjectedEsimInstall};
use crate::text::t;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsimAddState {
    pub device_id: String,
    eid: String,
    phase: EsimAddPhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EsimAddPhase {
    Input {
        generation: u64,
        smdp: String,
        matching_code: String,
    },
    Checking {
        req_id: u64,
        code: ActivationCode,
    },
    Reviewed {
        code: ActivationCode,
        preview: EsimPreview,
        installing: Option<u64>,
    },
}

impl EsimAddState {
    fn matches(&self, dev: &DeviceStatus) -> bool {
        self.device_id == dev.device_id && dev.card_slot.eid() == Some(self.eid.as_str())
    }

    fn installing(&self) -> bool {
        matches!(
            self.phase,
            EsimAddPhase::Reviewed {
                installing: Some(_),
                ..
            }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EsimAddStage {
    Input,
    Checking,
    Confirm,
    Installing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedEsimPreview {
    pub smdp: String,
    pub provider: String,
    pub profile_name: String,
    pub iccid: String,
    pub confirmation_code_required: bool,
    pub confirmation_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedEsimAdd {
    pub device_id: String,
    pub stage: EsimAddStage,
    pub smdp: String,
    pub matching_code: String,
    pub preview: Option<ProjectedEsimPreview>,
    pub install: Option<ProjectedEsimInstall>,
    pub can_submit: bool,
    pub can_cancel: bool,
}

pub(crate) fn project_esim_add(
    dev: &DeviceStatus,
    connected: bool,
    flow: Option<&EsimAddState>,
    live_install: Option<&ProjectedEsimInstall>,
) -> Option<ProjectedEsimAdd> {
    let flow = flow.filter(|flow| flow.matches(dev))?;
    let t = t();
    let (stage, smdp, matching_code, preview, install) = match &flow.phase {
        EsimAddPhase::Input {
            smdp,
            matching_code,
            ..
        } => (
            EsimAddStage::Input,
            smdp.clone(),
            matching_code.clone(),
            None,
            None,
        ),
        EsimAddPhase::Checking { code, .. } => (
            EsimAddStage::Checking,
            code.smdp().to_owned(),
            code.manual_code_tail(),
            None,
            None,
        ),
        EsimAddPhase::Reviewed {
            code,
            preview,
            installing,
        } => {
            let preview = ProjectedEsimPreview {
                smdp: code.smdp().into(),
                provider: preview.provider.clone(),
                profile_name: preview.profile_name.clone(),
                iccid: preview.iccid.clone(),
                confirmation_code_required: preview.confirmation_code_required,
                confirmation_hint: if preview.confirmation_code_required {
                    t.confirmation_code_required_hint.into()
                } else {
                    t.confirmation_code_optional.into()
                },
            };
            if installing.is_some() {
                let progress = live_install
                    .cloned()
                    .unwrap_or_else(|| ProjectedEsimInstall {
                        smdp: preview.smdp.clone(),
                        iccid: preview.iccid.clone(),
                        status: t.esim_stage_auth.into(),
                        step_done: 0,
                        step_total: 0,
                    });
                (
                    EsimAddStage::Installing,
                    String::new(),
                    String::new(),
                    Some(preview),
                    Some(progress),
                )
            } else {
                (
                    EsimAddStage::Confirm,
                    String::new(),
                    String::new(),
                    Some(preview),
                    None,
                )
            }
        }
    };
    let online_ready = connected && dev.online && live_install.is_none();
    Some(ProjectedEsimAdd {
        device_id: dev.device_id.clone(),
        stage,
        smdp,
        matching_code,
        preview,
        install,
        can_submit: online_ready && matches!(stage, EsimAddStage::Input | EsimAddStage::Confirm),
        can_cancel: stage != EsimAddStage::Installing && live_install.is_none(),
    })
}

impl ClientState {
    fn notify_esim_changed(&mut self, device_id: &str) {
        for sub in self.subscribers.values_mut() {
            if !sub.devices_replace_all {
                sub.dirty_device_ids.insert(device_id.to_owned());
            }
        }
    }

    fn ready_eid(&self, device_id: &str) -> Result<&str, &'static str> {
        if !matches!(self.connection, ConnectionState::Connected { .. }) {
            return Err("not_connected");
        }
        let dev = self
            .devices
            .iter()
            .find(|d| d.device_id == device_id && d.online)
            .ok_or("device_offline")?;
        if dev.esim_install.is_some() {
            return Err("euicc_busy");
        }
        dev.card_slot.eid().ok_or("sim_not_ready")
    }

    /// Scanning runs outside the state lock. A decoded frame belongs to a single attempt,
    /// even when the user cancels and reopens the dialog on the same gateway.
    pub(crate) fn esim_scan_generation(&self, device_id: &str) -> Option<u64> {
        let flow = self.esim_add.as_ref()?;
        let EsimAddPhase::Input { generation, .. } = flow.phase else {
            return None;
        };
        (flow.device_id == device_id && self.ready_eid(device_id).ok()? == flow.eid)
            .then_some(generation)
    }

    pub fn start_add_esim(&mut self, device_id: &str) -> bool {
        if self
            .esim_add
            .as_ref()
            .is_some_and(|f| f.installing() || f.device_id == device_id)
        {
            return false;
        }
        let Ok(eid) = self.ready_eid(device_id) else {
            return false;
        };
        let next = EsimAddState {
            device_id: device_id.into(),
            eid: eid.into(),
            phase: EsimAddPhase::Input {
                generation: self.req_ids.fetch_add(1, Ordering::Relaxed),
                smdp: String::new(),
                matching_code: String::new(),
            },
        };
        self.clear_esim_add();
        self.esim_add = Some(next);
        self.notify_esim_changed(device_id);
        true
    }

    pub(super) fn clear_esim_add(&mut self) -> bool {
        let Some(flow) = self.esim_add.take() else {
            return false;
        };
        self.notify_esim_changed(&flow.device_id);
        true
    }

    pub fn cancel_add_esim(&mut self, device_id: &str) -> bool {
        let Some(flow) = &self.esim_add else {
            return false;
        };
        if (!device_id.is_empty() && flow.device_id != device_id) || flow.installing() {
            return false;
        }
        if self
            .devices
            .iter()
            .any(|d| flow.matches(d) && d.online && d.esim_install.is_some())
        {
            return false;
        }
        self.clear_esim_add()
    }

    pub fn begin_preview_esim(
        &mut self,
        device_id: &str,
        code: &ActivationCode,
        req_id: u64,
    ) -> Result<(), &'static str> {
        let eid = self.ready_eid(device_id)?;
        if self.esim_add.as_ref().is_some_and(|f| {
            f.device_id != device_id
                || f.eid != eid
                || !matches!(f.phase, EsimAddPhase::Input { .. })
        }) {
            return Err("euicc_busy");
        }
        self.esim_add = Some(EsimAddState {
            device_id: device_id.into(),
            eid: eid.into(),
            phase: EsimAddPhase::Checking {
                req_id,
                code: code.clone(),
            },
        });
        self.notify_esim_changed(device_id);
        Ok(())
    }

    pub fn begin_install_esim(
        &mut self,
        device_id: &str,
        confirmation_code: Option<&str>,
        req_id: u64,
    ) -> Result<EsimOp, &'static str> {
        let expected_eid = self.ready_eid(device_id)?.to_owned();
        let confirmation_code = sanitize_confirmation_code(confirmation_code)?;
        let flow = self
            .esim_add
            .as_mut()
            .filter(|f| f.device_id == device_id && f.eid == expected_eid)
            .ok_or("invalid_activation_code")?;
        let EsimAddPhase::Reviewed {
            code,
            preview,
            installing,
        } = &mut flow.phase
        else {
            return Err("euicc_busy");
        };
        if installing.is_some() {
            return Err("euicc_busy");
        }
        if preview.confirmation_code_required && confirmation_code.is_none() {
            return Err("confirmation_code_required");
        }
        *installing = Some(req_id);
        let op = EsimOp::Install {
            activation_code: code.clone(),
            expected_eid,
            expected_iccid: preview.iccid.clone(),
            confirmation_code,
        };
        self.notify_esim_changed(device_id);
        Ok(op)
    }

    pub fn settle_esim_add_rpc(
        &mut self,
        req_id: u64,
        ok: bool,
        preview: Option<EsimPreview>,
    ) -> bool {
        let Some(flow) = &mut self.esim_add else {
            return false;
        };
        match &mut flow.phase {
            EsimAddPhase::Checking {
                req_id: active,
                code,
            } if *active == req_id => {
                flow.phase = match preview.filter(|p| ok && !p.iccid.is_empty()) {
                    Some(mut preview) => {
                        preview.confirmation_code_required |= code.confirmation_code_required();
                        EsimAddPhase::Reviewed {
                            code: code.clone(),
                            preview,
                            installing: None,
                        }
                    }
                    None => EsimAddPhase::Input {
                        generation: req_id,
                        smdp: code.smdp().to_owned(),
                        matching_code: code.manual_code_tail(),
                    },
                };
            }
            EsimAddPhase::Reviewed { installing, .. } if *installing == Some(req_id) => {
                if ok {
                    return self.clear_esim_add();
                }
                *installing = None;
            }
            _ => return false,
        }
        let device_id = flow.device_id.clone();
        self.notify_esim_changed(&device_id);
        true
    }

    pub(super) fn prune_esim_add_for_devices(&mut self) -> bool {
        let Some(flow) = &self.esim_add else {
            return false;
        };
        let Some(dev) = self.devices.iter().find(|d| flow.matches(d)) else {
            return self.clear_esim_add();
        };
        // A lost command reply may have left the form ready to retry an already installed profile.
        if let EsimAddPhase::Reviewed {
            preview,
            installing: None,
            ..
        } = &flow.phase
        {
            if dev.online && dev.esim_install.is_none() && dev.card_slot.owns_iccid(&preview.iccid)
            {
                return self.clear_esim_add();
            }
        }
        false
    }
}
