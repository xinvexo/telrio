//! GSMA SGP.22 Local Profile Assistant (`ES9+` HTTPS <-> `ES10b/c` eUICC `ISD-R` channel).
//!
//! Runs exclusively inside `telrio-node` (both daemon and `console`), reusing the node's optional
//! `--socks5` proxy. `preview_profile` releases the RSP session immediately via `Postponed` so no
//! logical channel or card lock is held while the user inspects the confirmation dialog.

use std::time::Duration;

use base64ct::{Base64, Encoding};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use telrio_proto::{
    sanitize_confirmation_code, ActivationCode, EsimInstallProgress, EsimInstallStage, EsimPreview,
};

use crate::hex;
use crate::modem::es9p::{post_es9p, Es9pNet};
use crate::modem::euicc::{
    self, Isdr, NotificationFilter, GET_EUICC_CHALLENGE_REQ, GET_EUICC_INFO1_REQ,
    LIST_NOTIFICATIONS_REQ,
};

/* ------------------------------------------------------------------ ES9+ JSON Wire Schema */

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Es9pHeader {
    function_execution_status: FunctionExecutionStatus,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FunctionExecutionStatus {
    status: String,
    #[serde(default)]
    status_code_data: Option<StatusCodeData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusCodeData {
    #[serde(default)]
    subject_code: String,
    #[serde(default)]
    reason_code: String,
    #[serde(default)]
    subject_identifier: String,
    #[serde(default)]
    message: String,
}

impl FunctionExecutionStatus {
    fn check(&self) -> Result<(), String> {
        if self.status == "Executed-Success" || self.status == "Executed-WithWarning" {
            return Ok(());
        }
        let Some(data) = &self.status_code_data else {
            return Err(format!("SM-DP+ returned {}", self.status));
        };
        let sc = data.subject_code.trim();
        let rc = data.reason_code.trim();
        if sc == "8.1" && rc == "4.8" {
            return Err("esim_insufficient_memory".into());
        }
        if sc == "8.2.6" && matches!(rc, "3.1" | "3.3" | "3.8") {
            return Err("esim_code_refused".into());
        }
        if (sc == "8.2" && matches!(rc, "1.2" | "3.7"))
            || (matches!(sc, "8.1.1" | "8.2.1") && matches!(rc, "3.1" | "3.8"))
        {
            return Err("esim_profile_in_use".into());
        }
        if sc == "8.2.7" {
            return Err("esim_wrong_confirmation_code".into());
        }
        if matches!(sc, "8.8.2" | "8.8.4" | "8.8.5") || (sc == "8.2.1" && rc == "3.3") {
            return Err("esim_profile_unavailable".into());
        }
        let msg = data.message.trim();
        let sid = data.subject_identifier.trim();
        let detail = if !msg.is_empty() && !msg.eq_ignore_ascii_case("Function") {
            msg
        } else if !sid.is_empty() && !sid.eq_ignore_ascii_case("Function") {
            sid
        } else {
            msg
        };
        if !detail.is_empty() {
            Err(format!("SM-DP+ refused ({sc}/{rc}): {detail}"))
        } else {
            Err(format!("SM-DP+ refused ({sc}/{rc})"))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitiateAuthResp {
    header: Es9pHeader,
    #[serde(default)]
    transaction_id: String,
    #[serde(default)]
    server_signed1: String,
    #[serde(default)]
    server_signature1: String,
    #[serde(default, rename = "euiccCiPKIdToBeUsed")]
    euicc_ci_pkid_to_be_used: String,
    #[serde(default)]
    server_certificate: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthClientResp {
    header: Es9pHeader,
    #[serde(default)]
    profile_metadata: String,
    #[serde(default)]
    smdp_signed2: String,
    #[serde(default)]
    smdp_signature2: String,
    #[serde(default)]
    smdp_certificate: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetBppResp {
    header: Es9pHeader,
    #[serde(default)]
    bound_profile_package: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenericEs9pResp {
    header: Es9pHeader,
}

/* ------------------------------------------------------------------ LPA Operations */

struct Transaction<'a> {
    smdp: &'a str,
    net: &'a Es9pNet,
    tx_str: String,
    tx_bytes: Vec<u8>,
    ci_keys: Vec<[u8; 20]>,
}

struct Authenticated {
    preview: EsimPreview,
    smdp_signed2: Vec<u8>,
    smdp_signature2: Vec<u8>,
    smdp_certificate: Vec<u8>,
}

fn b64_decode(field: &str, value: &str) -> Result<Vec<u8>, String> {
    let clean: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Err(format!("SM-DP+ omitted {field}"));
    }
    Base64::decode_vec(&clean).map_err(|_| format!("SM-DP+ returned invalid Base64 {field}"))
}

async fn es9p_post(
    authority: &str,
    endpoint: &str,
    req: &serde_json::Value,
    net: &Es9pNet,
    ci_keys: &[[u8; 20]],
) -> Result<(u16, Vec<u8>), String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let url = format!("https://{authority}/gsma/rsp2/es9plus/{endpoint}");
    let (status, resp_bytes) = post_es9p(&url, &body, net, ci_keys).await?;
    if !(200..300).contains(&status) {
        return Err(format!("SM-DP+ {endpoint} returned HTTP {status}"));
    }
    Ok((status, resp_bytes))
}

async fn es9p_call<Resp: DeserializeOwned>(
    authority: &str,
    endpoint: &str,
    req: serde_json::Value,
    net: &Es9pNet,
    ci_keys: &[[u8; 20]],
) -> Result<Resp, String> {
    let (_, resp_bytes) = es9p_post(authority, endpoint, &req, net, ci_keys).await?;
    serde_json::from_slice(&resp_bytes).map_err(|e| format!("SM-DP+ {endpoint} invalid JSON: {e}"))
}

async fn es9p_call_empty_ok(
    authority: &str,
    endpoint: &str,
    req: serde_json::Value,
    net: &Es9pNet,
    ci_keys: &[[u8; 20]],
) -> Result<(), String> {
    let (status, resp_bytes) = es9p_post(authority, endpoint, &req, net, ci_keys).await?;
    if status == 204 || resp_bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let parsed: GenericEs9pResp = serde_json::from_slice(&resp_bytes)
        .map_err(|e| format!("SM-DP+ {endpoint} invalid JSON: {e}"))?;
    parsed.header.function_execution_status.check()
}

async fn authenticate<'a>(
    ch: &mut Isdr<'_>,
    ac: &'a ActivationCode,
    net: &'a Es9pNet,
) -> Result<(Transaction<'a>, Authenticated), String> {
    let info1_raw = ch.store_data(&GET_EUICC_INFO1_REQ)?;
    let ci_keys = euicc::parse_euicc_info1_ci_keys(&info1_raw)?;
    // Deliver any deferred/undelivered Delete or Install notifications still queued on the chip
    // so carriers like Thales/A1 see `DeleteSucceeded` before authenticating a re-download.
    flush_notifications(ch, NotificationFilter::InstallAndDelete, &ci_keys, net).await;

    let mut last_err = String::new();
    for attempt in 0..2 {
        let reopens_before = ch.reopen_count();
        let chal_raw = ch.store_data(&GET_EUICC_CHALLENGE_REQ)?;
        let challenge = euicc::parse_euicc_challenge(&chal_raw)?;

        let init_resp: InitiateAuthResp = es9p_call(
            ac.smdp(),
            "initiateAuthentication",
            json!({
                "euiccChallenge": Base64::encode_string(&challenge),
                "euiccInfo1": Base64::encode_string(&info1_raw),
                "smdpAddress": ac.smdp_host(),
            }),
            net,
            &ci_keys,
        )
        .await?;
        init_resp.header.function_execution_status.check()?;

        let tx_str = init_resp.transaction_id.trim().to_string();
        let tx_bytes = hex::decode(&tx_str).ok_or("SM-DP+ returned non-hex transactionId")?;
        if tx_bytes.is_empty() || tx_bytes.len() > 16 {
            return Err("SM-DP+ returned out-of-range transactionId".into());
        }

        let auth_srv_req = euicc::encode_authenticate_server_der(
            &b64_decode("serverSigned1", &init_resp.server_signed1)?,
            &b64_decode("serverSignature1", &init_resp.server_signature1)?,
            &b64_decode("euiccCiPKIdToBeUsed", &init_resp.euicc_ci_pkid_to_be_used)?,
            &b64_decode("serverCertificate", &init_resp.server_certificate)?,
            ac.matching_id(),
        );
        match ch
            .store_data(&auth_srv_req)
            .and_then(|resp| euicc::check_authenticate_server_response(&resp).map(|()| resp))
        {
            Ok(auth_srv_resp) => {
                let tx = Transaction {
                    smdp: ac.smdp(),
                    net,
                    tx_str,
                    tx_bytes,
                    ci_keys,
                };
                return match tx
                    .authenticate_client(&auth_srv_resp, ac.confirmation_code_required())
                    .await
                {
                    Ok(auth) => Ok((tx, auth)),
                    Err(err) => {
                        tx.cancel_after_error(ch).await;
                        Err(err)
                    }
                };
            }
            // If the baseband reset the UICC during `initiateAuthentication`, `euiccChallenge` in
            // JavaCard CLEAR_ON_DESELECT RAM was wiped; retry `GetEuiccChallenge` once cleanly.
            Err(err) if attempt == 0 && ch.reopen_count() != reopens_before => {
                log::warn!("eUICC reset during initiateAuthentication ({err}); retrying challenge");
                last_err = err;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err)
}

impl Transaction<'_> {
    async fn authenticate_client(
        &self,
        response: &[u8],
        require_cc: bool,
    ) -> Result<Authenticated, String> {
        let client: AuthClientResp = es9p_call(
            self.smdp,
            "authenticateClient",
            json!({
                "transactionId": self.tx_str,
                "authenticateServerResponse": Base64::encode_string(response),
            }),
            self.net,
            &self.ci_keys,
        )
        .await?;
        client.header.function_execution_status.check()?;
        let meta = b64_decode("profileMetadata", &client.profile_metadata)?;
        let (iccid, provider, profile_name) = euicc::parse_store_metadata_der(&meta)?;
        let smdp_signed2 = b64_decode("smdpSigned2", &client.smdp_signed2)?;
        let cc_required = euicc::parse_smdp_signed2_cc_required(&smdp_signed2, &self.tx_bytes)?;
        Ok(Authenticated {
            preview: EsimPreview {
                iccid,
                provider,
                profile_name,
                confirmation_code_required: cc_required || require_cc,
            },
            smdp_signed2,
            smdp_signature2: b64_decode("smdpSignature2", &client.smdp_signature2)?,
            smdp_certificate: b64_decode("smdpCertificate", &client.smdp_certificate)?,
        })
    }

    async fn postpone(&self, ch: &mut Isdr<'_>) -> Result<(), String> {
        let response = ch.store_data(&euicc::encode_cancel_session_der(&self.tx_bytes))?;
        euicc::check_cancel_session_response(&response)?;
        es9p_call_empty_ok(
            self.smdp,
            "cancelSession",
            json!({
                "transactionId": self.tx_str,
                "cancelSessionResponse": Base64::encode_string(&response),
            }),
            self.net,
            &self.ci_keys,
        )
        .await
    }

    async fn cancel_after_error(&self, ch: &mut Isdr<'_>) {
        if let Err(e) = self.postpone(ch).await {
            // Stateless SM-DP+ servers never persist `transactionId` when `authenticateClient` fails.
            if !e.contains("(8.10.1/3.9)") {
                log::warn!("eUICC cancelSession ({}): {e}", self.smdp);
            }
        }
    }

    async fn download(
        &self,
        ch: &mut Isdr<'_>,
        auth: &Authenticated,
        expected_iccid: &str,
        confirmation_code: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        if !expected_iccid.is_empty() && auth.preview.iccid != expected_iccid {
            return Err("esim_iccid_mismatch".into());
        }
        if auth.preview.confirmation_code_required && confirmation_code.is_none() {
            return Err("confirmation_code_required".into());
        }
        let cc_hash =
            confirmation_code.map(|cc| euicc::compute_confirmation_code_hash(cc, &self.tx_bytes));
        let prep_req = euicc::encode_prepare_download_der(
            &auth.smdp_signed2,
            &auth.smdp_signature2,
            cc_hash.as_ref(),
            &auth.smdp_certificate,
        );
        let prep_resp = ch.store_data(&prep_req)?;
        euicc::check_prepare_download_response(&prep_resp)?;
        let bpp: GetBppResp = es9p_call(
            self.smdp,
            "getBoundProfilePackage",
            json!({
                "transactionId": self.tx_str,
                "prepareDownloadResponse": Base64::encode_string(&prep_resp),
            }),
            self.net,
            &self.ci_keys,
        )
        .await?;
        bpp.header.function_execution_status.check()?;
        b64_decode("boundProfilePackage", &bpp.bound_profile_package)
    }
}

/// Release the RSP session before offering the profile to the user.
pub(crate) async fn preview_profile(
    ch: &mut Isdr<'_>,
    ac: &ActivationCode,
    net: &Es9pNet,
) -> Result<EsimPreview, String> {
    let (tx, auth) = authenticate(ch, ac, net).await?;
    tx.postpone(ch).await?;
    Ok(auth.preview)
}

pub(crate) async fn install_profile(
    ch: &mut Isdr<'_>,
    ac: &ActivationCode,
    expected_iccid: &str,
    confirmation_code: Option<&str>,
    net: &Es9pNet,
    mut on_progress: impl FnMut(EsimInstallProgress),
) -> Result<(), String> {
    let clean_cc = sanitize_confirmation_code(confirmation_code)?;
    let mut progress = EsimInstallProgress {
        smdp: ac.smdp().to_owned(),
        iccid: expected_iccid.to_owned(),
        stage: EsimInstallStage::Authenticating,
        step_done: 0,
        step_total: 0,
    };
    on_progress(progress.clone());
    let (tx, auth) = authenticate(ch, ac, net).await?;
    progress.iccid.clone_from(&auth.preview.iccid);
    progress.stage = EsimInstallStage::Downloading;
    on_progress(progress.clone());

    // Keep package slices borrowed from a single allocation until the last STORE DATA.
    let write = async {
        let bpp = tx
            .download(ch, &auth, expected_iccid, clean_cc.as_deref())
            .await?;
        let segments = euicc::split_bpp_segments(&bpp)?;
        progress.step_total = u16::try_from(segments.len()).map_err(|_| "too many BPP segments")?;
        progress.stage = EsimInstallStage::Writing;
        for segment in segments {
            on_progress(progress.clone());
            let response = ch.store_data(segment)?;
            progress.step_done += 1;
            if !response.is_empty() {
                return Ok(response);
            }
        }
        Err(String::from(
            "eUICC did not return ProfileInstallationResult after BPP load",
        ))
    }
    .await;
    let response = match write {
        Ok(response) => response,
        Err(err) => {
            tx.cancel_after_error(ch).await;
            return Err(err);
        }
    };
    // The card queues a notification for either terminal result. Deliver failures too.
    let result = euicc::check_installation_result(&response).and_then(|()| {
        if progress.step_done != progress.step_total {
            return Err("premature eUICC installation success".into());
        }
        on_progress(progress);
        Ok(())
    });
    flush_notifications(ch, NotificationFilter::Install, &tx.ci_keys, net).await;
    result
}

pub(crate) async fn delete_profile_and_notify(
    ch: &mut Isdr<'_>,
    iccid: &str,
    net: &Es9pNet,
) -> Result<(), String> {
    let ci_keys = ch
        .store_data(&GET_EUICC_INFO1_REQ)
        .and_then(|raw| euicc::parse_euicc_info1_ci_keys(&raw))
        .unwrap_or_default();
    let del_resp = ch.store_data(&euicc::encode_delete_profile_der(iccid)?)?;
    euicc::check_delete_profile_response(&del_resp)?;
    flush_notifications(ch, NotificationFilter::Delete, &ci_keys, net).await;
    Ok(())
}

/// List lightweight metadata via `0xBF28`, then fetch and deliver matching `Install` / `Delete`
/// notifications one `seqNumber` at a time via `0xBF2B` -> `ES9+.handleNotification` -> `0xBF30`.
pub(crate) async fn flush_notifications(
    ch: &mut Isdr<'_>,
    filter: NotificationFilter,
    ci_keys: &[[u8; 20]],
    net: &Es9pNet,
) {
    let list = match ch
        .store_data(&LIST_NOTIFICATIONS_REQ)
        .and_then(|raw| euicc::parse_list_notifications_der(&raw))
    {
        Ok(list) => list,
        Err(e) => {
            log::warn!("eUICC listing notifications (0xBF28): {e}");
            return;
        }
    };
    let (mut n_inst, mut n_en, mut n_dis, mut n_del) = (0usize, 0usize, 0usize, 0usize);
    for m in &list {
        if (m.op_mask & 0x80) != 0 {
            n_inst += 1;
        }
        if (m.op_mask & 0x40) != 0 {
            n_en += 1;
        }
        if (m.op_mask & 0x20) != 0 {
            n_dis += 1;
        }
        if (m.op_mask & 0x10) != 0 {
            n_del += 1;
        }
    }
    if !list.is_empty() || matches!(filter, NotificationFilter::InstallAndDelete) {
        log::info!(
            "eUICC notifications on card: total={} (delete={n_del}, install={n_inst}, enable={n_en}, disable={n_dis})",
            list.len()
        );
    }
    let mut purged_switch = 0usize;
    for item in list {
        if (item.op_mask & 0x90) == 0 && (item.op_mask & 0x60) != 0 {
            let removed = ch
                .store_data(&euicc::encode_remove_notification_der(&item.seq_bytes))
                .and_then(|resp| euicc::check_remove_notification_response(&resp));
            match removed {
                Ok(()) => purged_switch += 1,
                Err(e) => log::warn!(
                    "eUICC removing switch notification seq={}: {e}",
                    hex::encode_upper(&item.seq_bytes)
                ),
            }
            continue;
        }
        if !filter.matches(item.op_mask) {
            continue;
        }
        let op_label = if (item.op_mask & 0x10) != 0 { "delete" } else { "install" };
        let seq_hex = hex::encode_upper(&item.seq_bytes);
        let Ok(authority) = telrio_proto::esim::validate_smdp_authority(&item.address) else {
            log::warn!(
                "eUICC {op_label} notification seq={seq_hex} iccid={} has invalid SM-DP+ address '{}'",
                item.iccid,
                item.address
            );
            continue;
        };
        let raw_der = match ch
            .store_data(&euicc::encode_retrieve_notification_by_seq_der(&item.seq_bytes))
            .and_then(|raw| euicc::parse_single_pending_notification_der(&raw))
        {
            Ok(Some(der)) => der,
            Ok(None) => {
                log::warn!("eUICC {op_label} notification seq={seq_hex} returned empty BF2B");
                continue;
            }
            Err(e) => {
                log::warn!("eUICC retrieving {op_label} notification seq={seq_hex}: {e}");
                continue;
            }
        };
        let send = es9p_call_empty_ok(
            &authority,
            "handleNotification",
            json!({ "pendingNotification": Base64::encode_string(&raw_der) }),
            net,
            ci_keys,
        );
        match tokio::time::timeout(Duration::from_secs(15), send).await {
            Ok(Ok(())) => {
                let removed = ch
                    .store_data(&euicc::encode_remove_notification_der(&item.seq_bytes))
                    .and_then(|resp| euicc::check_remove_notification_response(&resp));
                match removed {
                    Ok(()) => log::info!(
                        "eUICC delivered & removed {op_label} notification seq={seq_hex} iccid={} -> {authority}",
                        item.iccid
                    ),
                    Err(e) => log::warn!(
                        "eUICC delivered {op_label} notification seq={seq_hex} -> {authority}, remove failed: {e}"
                    ),
                }
            }
            Ok(Err(e)) => log::warn!(
                "eUICC {op_label} handleNotification seq={seq_hex} iccid={} -> {authority} failed: {e}",
                item.iccid
            ),
            Err(_) => log::warn!(
                "eUICC {op_label} handleNotification seq={seq_hex} iccid={} -> {authority} timed out",
                item.iccid
            ),
        }
    }
    if purged_switch > 0 {
        log::info!("eUICC cleared {purged_switch} local enable/disable switch notification(s) from card");
    }
}
