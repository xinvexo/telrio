//! GSMA SGP.22 activation codes (`LPA:1$...`), nickname validation, and remote eSIM
//! preview / installation state types shared across node, hub, and clients.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

/// GSMA SGP.22 §5.7.14 `SetNicknameRequest`: `profileNickname UTF8String (SIZE(0..64))`.
pub const MAX_ESIM_NICKNAME_BYTES: usize = 64;

/// Upper bound on an optional user-supplied confirmation code (`PrepareDownload`).
pub const MAX_CONFIRMATION_CODE_BYTES: usize = 128;

/// Validate and normalize an eSIM profile nickname (`""` clears the custom nickname on the chip).
pub fn sanitize_esim_nickname(raw: &str) -> Result<String, &'static str> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() > MAX_ESIM_NICKNAME_BYTES {
        return Err("esim_nickname_too_long");
    }
    Ok(trimmed.to_string())
}

/// Validate an optional SGP.22 confirmation code (`None` when blank).
pub fn sanitize_confirmation_code(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_CONFIRMATION_CODE_BYTES || trimmed.chars().any(char::is_control) {
        return Err("invalid_confirmation_code");
    }
    Ok(Some(trimmed.to_string()))
}

/// Validated GSMA SGP.22 §4.1 activation code (`LPA:1$<smdp>$<matching_id>[$<oid>][$<cc_flag>]`).
///
/// Constructed exclusively via [`ActivationCode::parse`] (and `FromStr` / `Deserialize`) so
/// every boundary validates the SM-DP+ authority, matching ID, OID, and confirmation-code flag once.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ActivationCode {
    smdp: String,
    matching_id: String,
    oid: Option<String>,
    confirmation_code_required: bool,
}

impl fmt::Debug for ActivationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivationCode")
            .field("smdp", &self.smdp)
            .finish_non_exhaustive()
    }
}

impl ActivationCode {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        let body = if let Some(rest) = trimmed
            .strip_prefix("LPA:")
            .or_else(|| trimmed.strip_prefix("lpa:"))
        {
            rest
        } else {
            trimmed
        };
        let rest = body.strip_prefix("1$").ok_or("invalid_activation_code")?;
        let mut parts = rest.split('$').map(str::trim);
        let smdp = validate_smdp_authority(parts.next().unwrap_or_default())?;
        let matching_id = parts.next().ok_or("invalid_activation_code")?;
        if matching_id.len() > 255
            || !matching_id
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b) && b != b'$')
        {
            return Err("invalid_activation_code");
        }

        let oid = match parts.next().unwrap_or_default() {
            "" => None,
            raw_oid => {
                if !is_valid_oid(raw_oid) {
                    return Err("invalid_activation_code");
                }
                Some(raw_oid.to_string())
            }
        };

        let confirmation_code_required = match parts.next().unwrap_or_default() {
            "" | "0" => false,
            "1" => true,
            _ => return Err("invalid_activation_code"),
        };

        if !parts.next().unwrap_or_default().is_empty() || parts.next().is_some() {
            return Err("invalid_activation_code");
        }
        Ok(Self {
            smdp,
            matching_id: matching_id.to_string(),
            oid,
            confirmation_code_required,
        })
    }

    /// SM-DP+ authority (`host` or `host:port`), normalized to lowercase host.
    pub fn smdp(&self) -> &str {
        &self.smdp
    }

    /// Host part of `smdp` without brackets or `:port` (matches SM-DP+ `serverSigned1.smdpAddress`).
    pub fn smdp_host(&self) -> &str {
        if let Some(bracketed) = self.smdp.strip_prefix('[') {
            bracketed
                .split_once(']')
                .map_or(self.smdp.as_str(), |(h, _)| h)
        } else {
            self.smdp
                .rsplit_once(':')
                .map_or(self.smdp.as_str(), |(h, _)| h)
        }
    }

    pub fn matching_id(&self) -> &str {
        &self.matching_id
    }

    pub fn oid(&self) -> Option<&str> {
        self.oid.as_deref()
    }

    pub fn confirmation_code_required(&self) -> bool {
        self.confirmation_code_required
    }

    /// Reconstructs the second manual-entry field (`matching_id` plus any optional `$oid` / `$1`
    /// tail) so splitting and re-submitting via [`Self::parse_manual`] is lossless.
    pub fn manual_code_tail(&self) -> String {
        match (&self.oid, self.confirmation_code_required) {
            (Some(oid), true) => format!("{}${oid}$1", self.matching_id),
            (Some(oid), false) => format!("{}${oid}", self.matching_id),
            (None, true) => format!("{}$$1", self.matching_id),
            (None, false) => self.matching_id.clone(),
        }
    }

    /// If `raw` begins with `LPA:1$` (case-insensitive) or `1$` followed by `<smdp>$<tail>`,
    /// splits it into `(smdp, tail)` so pasting a complete activation code string into either
    /// manual entry field populates both `SM-DP+` and `Activation Code` automatically.
    pub fn try_split_lpa(raw: &str) -> Option<(String, String)> {
        let trimmed = raw.trim();
        let body = if trimmed.len() >= 4 && trimmed.as_bytes()[..4].eq_ignore_ascii_case(b"lpa:") {
            trimmed[4..].trim_start()
        } else {
            trimmed
        };
        let rest = body.strip_prefix("1$")?;
        let (smdp, tail) = rest.split_once('$')?;
        let smdp = Self::strip_url_wrapper(smdp);
        if smdp.is_empty() {
            return None;
        }
        Some((smdp.to_string(), tail.trim().to_string()))
    }

    fn strip_url_wrapper(raw: &str) -> &str {
        let trimmed = raw.trim();
        let without_scheme =
            if trimmed.len() >= 8 && trimmed.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
                &trimmed[8..]
            } else if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
            {
                &trimmed[7..]
            } else {
                trimmed
            };
        without_scheme.trim_end_matches('/').trim()
    }

    /// Parse manual two-field entry (`smdp_field`, `code_field`) — accepting separate `SM-DP+`
    /// and `Matching ID` inputs, an `https://` SM-DP+ URL copied from a carrier email, or a full
    /// `LPA:1$...` string pasted into either field.
    pub fn parse_manual(smdp_field: &str, code_field: &str) -> Result<Self, &'static str> {
        if let Some((smdp, tail)) = Self::try_split_lpa(smdp_field) {
            return Self::parse(&format!("LPA:1${smdp}${tail}"));
        }
        if let Some((smdp, tail)) = Self::try_split_lpa(code_field) {
            if smdp_field.trim().is_empty()
                || Self::strip_url_wrapper(smdp_field).eq_ignore_ascii_case(&smdp)
            {
                return Self::parse(&format!("LPA:1${smdp}${tail}"));
            }
        }
        let smdp = Self::strip_url_wrapper(smdp_field);
        let code = code_field.trim();
        Self::parse(&format!("LPA:1${smdp}${code}"))
    }
}

/// Normalize the authority used in activation codes and on-card notification addresses.
pub fn validate_smdp_authority(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 260
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'+')
    {
        return Err("invalid_activation_code");
    }
    let (host, port) =
        crate::endpoint::split_host_port(trimmed, 443).map_err(|_| "invalid_activation_code")?;
    let normalized = if let Some(bracketed) = host.strip_prefix('[') {
        let literal = bracketed
            .strip_suffix(']')
            .ok_or("invalid_activation_code")?;
        let v6: std::net::Ipv6Addr = literal.parse().map_err(|_| "invalid_activation_code")?;
        format!("[{v6}]")
    } else {
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid_activation_code");
        }
        host.to_ascii_lowercase()
    };
    Ok(if port == 443 {
        normalized
    } else {
        format!("{normalized}:{port}")
    })
}

fn is_valid_oid(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let mut arcs = s.split('.');
    let Some(first @ ("0" | "1" | "2")) = arcs.next() else {
        return false;
    };
    let Some(second) = arcs.next() else {
        return false;
    };
    let valid = |arc: &str| {
        !arc.is_empty()
            && (arc == "0" || !arc.starts_with('0'))
            && arc.bytes().all(|b| b.is_ascii_digit())
    };
    valid(second)
        && (first == "2" || second.parse::<u8>().is_ok_and(|v| v <= 39))
        && arcs.all(valid)
}

impl fmt::Display for ActivationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LPA:1${}${}", self.smdp, self.manual_code_tail())
    }
}

impl FromStr for ActivationCode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ActivationCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ActivationCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

/// Remote eUICC operation routed across `ClientToHub::Esim`, `HubToAgent::Esim`, and node `Engine`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EsimOp {
    Switch {
        iccid: String,
    },
    Preview {
        activation_code: ActivationCode,
    },
    Install {
        activation_code: ActivationCode,
        expected_eid: String,
        expected_iccid: String,
        confirmation_code: Option<String>,
    },
    Rename {
        iccid: String,
        nickname: String,
    },
    Delete {
        iccid: String,
    },
}

impl fmt::Debug for EsimOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self {
            Self::Switch { .. } => "Switch",
            Self::Preview { .. } => "Preview",
            Self::Install { .. } => "Install",
            Self::Rename { .. } => "Rename",
            Self::Delete { .. } => "Delete",
        };
        f.debug_struct(operation).finish_non_exhaustive()
    }
}

/// Metadata returned by `EsimOp::Preview` after mutual authentication with the carrier SM-DP+ and
/// immediate `Postponed` session release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsimPreview {
    pub provider: String,
    pub profile_name: String,
    pub iccid: String,
    pub confirmation_code_required: bool,
}

/// Stage of an in-flight `InstallEsim` operation on a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EsimInstallStage {
    Authenticating,
    Downloading,
    Writing,
}

/// Live progress of an active `InstallEsim` operation published on `DeviceStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsimInstallProgress {
    pub smdp: String,
    pub iccid: String,
    pub stage: EsimInstallStage,
    pub step_done: u16,
    pub step_total: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_code_round_trips_and_rejects_malformed_inputs() {
        let ac = ActivationCode::parse(
            "  LPA:1$RSP.Truphone.com:443$MATCH-123$1.3.6.1.4.1.30277.1.1.1$1  ",
        )
        .unwrap();
        assert_eq!(ac.smdp(), "rsp.truphone.com");
        assert_eq!(ac.smdp_host(), "rsp.truphone.com");
        assert_eq!(ac.matching_id(), "MATCH-123");
        assert!(!format!("{ac:?}").contains("MATCH-123"));
        assert_eq!(ac.oid(), Some("1.3.6.1.4.1.30277.1.1.1"));
        assert!(ac.confirmation_code_required());
        assert_eq!(
            ac.to_string(),
            "LPA:1$rsp.truphone.com$MATCH-123$1.3.6.1.4.1.30277.1.1.1$1"
        );
        let reparsed: ActivationCode =
            serde_json::from_str(&serde_json::to_string(&ac).unwrap()).unwrap();
        assert_eq!(reparsed, ac);

        // Without `LPA:` prefix, empty matching_id (default SM-DP+ binding), custom port, trailing `$`
        let bare = ActivationCode::parse("1$smdp.example.net:8443$$$").unwrap();
        assert_eq!(bare.smdp(), "smdp.example.net:8443");
        assert_eq!(bare.smdp_host(), "smdp.example.net");
        assert_eq!(bare.matching_id(), "");
        assert_eq!(bare.oid(), None);
        assert!(!bare.confirmation_code_required());
        assert_eq!(bare.to_string(), "LPA:1$smdp.example.net:8443$");

        // Bracketed IPv6 loopback for local mock SM-DP+ tests
        let v6 = ActivationCode::parse("LPA:1$[::1]:19443$TEST-01").unwrap();
        assert_eq!(v6.smdp(), "[::1]:19443");
        assert_eq!(v6.smdp_host(), "::1");

        for bad in [
            "",
            "LPA:2$rsp.truphone.com$ABC",
            "LPA:1$$ABC",
            "LPA:1$https://rsp.truphone.com$ABC",
            "LPA:1$rsp.truphone.com/path$ABC",
            "LPA:1$rsp.truphone.com:0$ABC",
            "LPA:1$-bad.host$ABC",
            "LPA:1$bad.host..$ABC",
            "LPA:1$bad.host$ABC$3.1.2",
            "LPA:1$bad.host$ABC$1.40.3",
            "LPA:1$bad.host$ABC$2.03.4",
            "LPA:1$rsp.truphone.com$ABC$not_an_oid",
            "LPA:1$rsp.truphone.com$ABC$$2",
        ] {
            assert!(ActivationCode::parse(bad).is_err(), "{bad} must fail");
        }
    }

    #[test]
    fn nickname_sanitizer_enforces_64_utf8_byte_sgp22_bound_and_strips_bidi() {
        assert_eq!(sanitize_esim_nickname("   ").unwrap(), "");
        assert_eq!(
            sanitize_esim_nickname("\u{202E}英国 VOXI\u{202C}").unwrap(),
            "英国 VOXI"
        );
        // 21 CJK chars = 63 UTF-8 bytes (ok); 22 CJK chars = 66 UTF-8 bytes (rejected)
        assert!(sanitize_esim_nickname(&"卡".repeat(21)).is_ok());
        assert_eq!(
            sanitize_esim_nickname(&"卡".repeat(22)),
            Err("esim_nickname_too_long")
        );
    }

    #[test]
    fn manual_fields_split_pasted_lpa_and_strip_url_wrappers() {
        assert_eq!(
            ActivationCode::try_split_lpa("  lpa:1$mka.prod.ondemandconnectivity.com$59E2B6B9  "),
            Some((
                "mka.prod.ondemandconnectivity.com".into(),
                "59E2B6B9".into()
            ))
        );
        assert_eq!(
            ActivationCode::try_split_lpa("LPA:1$smdp.io$MATCH-1$1.3.6.1$1"),
            Some(("smdp.io".into(), "MATCH-1$1.3.6.1$1".into()))
        );
        assert_eq!(ActivationCode::try_split_lpa("rsp.truphone.com"), None);
        assert_eq!(ActivationCode::try_split_lpa("LPA:1$$ABC"), None);

        let from_two = ActivationCode::parse_manual(
            "  https://MKA.prod.ondemandconnectivity.com/  ",
            "  59E2B6B9  ",
        )
        .unwrap();
        assert_eq!(from_two.smdp(), "mka.prod.ondemandconnectivity.com");
        assert_eq!(from_two.matching_id(), "59E2B6B9");

        let from_tail = ActivationCode::parse_manual(
            from_two.smdp(),
            &ActivationCode::parse("LPA:1$mka.prod.ondemandconnectivity.com$59E2B6B9$$1")
                .unwrap()
                .manual_code_tail(),
        )
        .unwrap();
        assert!(from_tail.confirmation_code_required());

        let pasted_in_code = ActivationCode::parse_manual(
            "",
            "LPA:1$rsp.truphone.com$WQ-1234",
        )
        .unwrap();
        assert_eq!(pasted_in_code.smdp(), "rsp.truphone.com");
        assert_eq!(pasted_in_code.matching_id(), "WQ-1234");

        assert!(ActivationCode::parse_manual("", "WQ-1234").is_err());
    }
}
