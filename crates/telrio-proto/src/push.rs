//! End-to-end blind APNs call push encryption (`HKDF-SHA256` + `AES-128-GCM`), and what a hub
//! and a stateless push relay say to each other: the tickets a relay gives for the push tokens
//! an instance of the app has proven to hold, and the pushes sent with them.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::gcm::{Gcm, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::link::{hkdf, hmac_sha256};
use crate::IncomingCallPushPayload;

pub const PUSH_BLOB_VERSION: u8 = 0x01;
pub const PUSH_ENC_FIELD: &str = "telrio_enc";
pub const AAD_CALL: &[u8] = b"call";

/// What an alert push says is a sentence's name (APNs `loc-key`), never the sentence: the
/// phone says it in its own language, from the app's files. The title of a message that
/// carries a code, filled with the code, the sender and the line; and all that is said of a
/// message whose content the sender of the push is not shown.
pub const LOC_CODE_TITLE: &str = "push_code_title";
pub const LOC_NEW_MESSAGE: &str = "push_new_message";

const PUSH_KEY_SALT: &[u8] = b"telrio-push-e2ee-v1";
const PUSH_KEY_INFO: &[u8] = b"aes-128-gcm";
const RELAY_TICKET_SALT: &[u8] = b"telrio-relay-ticket-v1";
const RELAY_ATTEST_DOMAIN: &[u8] = b"telrio-relay-attest-v1";
const MAX_SEALED_WIRE_BYTES: usize = 3072;

/// Derive the 128-bit AES-GCM blind-push key from `client_token` via RFC 5869 HKDF-SHA256.
pub fn derive_push_key(client_token: &str) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    hkdf(
        PUSH_KEY_SALT,
        client_token.trim().as_bytes(),
        PUSH_KEY_INFO,
        &mut key,
    );
    key
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_decode_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let raw = hex.trim().as_bytes();
    if raw.len() != N * 2 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; N];
    for (i, &[hi, lo]) in raw.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (val(hi)? << 4) | val(lo)?;
    }
    Some(out)
}

/// Validate and normalize an Apple APNs device token hex string (`32..=80` bytes -> `64..=160` lowercase hex chars).
pub fn normalize_apns_token_hex(raw: &str) -> Option<String> {
    let s = raw.trim();
    if !(64..=160).contains(&s.len()) || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

pub fn seal_push_blob_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> String {
    let gcm = Gcm::new(key);
    let mut body = plaintext.to_vec();
    gcm.seal(nonce, aad, &mut body);

    let mut wire = Vec::with_capacity(1 + NONCE_LEN + body.len());
    wire.push(PUSH_BLOB_VERSION);
    wire.extend_from_slice(nonce);
    wire.extend_from_slice(&body);
    Base64UrlUnpadded::encode_string(&wire)
}

pub fn seal_push_blob(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> String {
    let mut nonce = [0u8; NONCE_LEN];
    crate::random::fill(&mut nonce);
    seal_push_blob_with_nonce(key, &nonce, aad, plaintext)
}

pub fn open_push_blob(key: &[u8; KEY_LEN], aad: &[u8], encoded: &str) -> Option<Vec<u8>> {
    let trimmed = encoded.trim().trim_end_matches('=');
    let wire = Base64UrlUnpadded::decode_vec(trimmed).ok()?;
    if wire.len() < 1 + NONCE_LEN + TAG_LEN || wire[0] != PUSH_BLOB_VERSION {
        return None;
    }
    let nonce: [u8; NONCE_LEN] = wire[1..1 + NONCE_LEN].try_into().ok()?;
    let mut body = wire[1 + NONCE_LEN..].to_vec();
    let gcm = Gcm::new(key);
    gcm.open(&nonce, aad, &mut body).then_some(body)
}

pub fn is_valid_push_blob(encoded: &str) -> bool {
    let trimmed = encoded.trim().trim_end_matches('=');
    Base64UrlUnpadded::decode_vec(trimmed).is_ok_and(|wire| {
        (1 + NONCE_LEN + 2 + TAG_LEN..=MAX_SEALED_WIRE_BYTES).contains(&wire.len())
            && wire[0] == PUSH_BLOB_VERSION
    })
}

pub fn seal_incoming_call_push(
    key: &[u8; KEY_LEN],
    payload: &IncomingCallPushPayload,
) -> Result<String, serde_json::Error> {
    let plain = serde_json::to_vec(payload)?;
    Ok(seal_push_blob(key, AAD_CALL, &plain))
}

/// Open the payload of an incoming-call push. A call is announced sealed under the key that
/// only the hub and its clients hold, whoever carried the push (Apple alone, or a relay
/// before it): what is not sealed under it announces nothing.
pub fn decode_incoming_call_push(key: &[u8; KEY_LEN], raw_json: &str) -> Option<IncomingCallPushPayload> {
    let val: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let enc = val.get(PUSH_ENC_FIELD)?.as_str()?;
    serde_json::from_slice(&open_push_blob(key, AAD_CALL, enc)?).ok()
}

/* ------------------------------------------------------------------ Stateless Push Relay Wire Types */

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayPushKind {
    Voip,
    Alert,
}

impl RelayPushKind {
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Voip => 1,
            Self::Alert => 2,
        }
    }

    pub const fn apns_push_type(self) -> &'static str {
        match self {
            Self::Voip => "voip",
            Self::Alert => "alert",
        }
    }
}

/// Closed, PII-free push body accepted by `POST /v1/push`. Cleartext SMS bodies, OTP codes, and
/// phone numbers are unrepresentable in this schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayPushBody {
    Voip { telrio_enc: String },
    SmsAlert,
}

impl RelayPushBody {
    pub const fn kind(&self) -> RelayPushKind {
        match self {
            Self::Voip { .. } => RelayPushKind::Voip,
            Self::SmsAlert => RelayPushKind::Alert,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Voip { telrio_enc } => {
                if is_valid_push_blob(telrio_enc) {
                    Ok(())
                } else {
                    Err("invalid_blind_ciphertext")
                }
            }
            Self::SmsAlert => Ok(()),
        }
    }
}

/// What a hub asks a relay for tickets with: the push tokens one of its clients registered,
/// and that client's proof of holding them. The proof is the App Attest attestation (Base64)
/// of a key made for it, whose client data is `relay_attest_client_data_hash` of these very
/// tokens: Apple signed it, so the relay judges it by itself and asks Apple nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAttestRequest {
    pub sandbox: bool,
    pub voip_token: Option<String>,
    pub alert_token: Option<String>,
    pub attestation: String,
}

/// What an instance of the app attests to when tickets are asked for it (the `clientDataHash`
/// of its attestation): the push tokens it holds, and which of Apple's two environments they
/// are of. The app makes it of its own tokens, never of what it is handed: a ticket is for a
/// token the app itself got from Apple. `None` when a token is not one, or there is none.
pub fn relay_attest_client_data_hash(
    sandbox: bool,
    voip_token: Option<&str>,
    alert_token: Option<&str>,
) -> Option<[u8; 32]> {
    let token = |raw: Option<&str>| match raw {
        Some(raw) => normalize_apns_token_hex(raw).map(Some),
        None => Some(None),
    };
    let tokens = [token(voip_token)?, token(alert_token)?];
    if tokens.iter().all(Option::is_none) {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(RELAY_ATTEST_DOMAIN);
    hash.update([u8::from(sandbox)]);
    for token in tokens {
        let token = token.unwrap_or_default();
        hash.update([token.len() as u8]);
        hash.update(token);
    }
    Some(hash.finalize().into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAttestResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voip_ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_ticket: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPushRequest {
    pub sandbox: bool,
    pub device_token: String,
    pub ticket: String,
    pub expiration: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapse_id: Option<String>,
    pub body: RelayPushBody,
}

pub fn derive_relay_ticket_key(pkcs8_der: &[u8], team_id: &str, key_id: &str) -> [u8; 32] {
    let info = format!("{}:{}", team_id.trim(), key_id.trim());
    let mut out = [0u8; 32];
    hkdf(RELAY_TICKET_SALT, pkcs8_der, info.as_bytes(), &mut out);
    out
}

fn compute_relay_ticket_mac(
    ticket_key: &[u8; 32],
    sandbox: bool,
    kind: RelayPushKind,
    normalized_token: &str,
) -> [u8; 32] {
    let env_byte = [u8::from(sandbox)];
    let kind_byte = [kind.tag_byte()];
    hmac_sha256(
        ticket_key,
        &[b"v1", &env_byte, &kind_byte, normalized_token.as_bytes()],
    )
}

pub fn issue_relay_ticket(
    ticket_key: &[u8; 32],
    sandbox: bool,
    kind: RelayPushKind,
    device_token: &str,
) -> Option<String> {
    let norm = normalize_apns_token_hex(device_token)?;
    Some(hex_encode(&compute_relay_ticket_mac(
        ticket_key,
        sandbox,
        kind,
        &norm,
    )))
}

pub fn verify_relay_ticket(
    ticket_key: &[u8; 32],
    sandbox: bool,
    kind: RelayPushKind,
    device_token: &str,
    ticket_hex: &str,
) -> bool {
    let Some(norm) = normalize_apns_token_hex(device_token) else {
        return false;
    };
    let Some(given) = hex_decode_exact::<32>(ticket_hex) else {
        return false;
    };
    let expected = compute_relay_ticket_mac(ticket_key, sandbox, kind, &norm);
    given
        .iter()
        .zip(expected)
        .fold(0u8, |diff, (a, b)| diff | (*a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActiveCallInfo, CallDirection, CallPhase};

    #[test]
    fn blind_push_matches_apple_cryptokit_kat_and_enforces_domain_separation() {
        // Independent authoritative KAT computed via Apple CryptoKit (`HKDF<SHA256>` + `AES.GCM`).
        let key = derive_push_key("my-private-hub-token-2026");
        assert_eq!(hex_encode(&key), "5d480d0401b57138388848f1df55a1d1");
        assert_eq!(
            hex_decode_exact::<16>("5d480d0401b57138388848f1df55a1d1"),
            Some(key)
        );

        let nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc];
        let clear = br#"{"title":"[OTP 839201]","body":"Code 839201"}"#;
        let sealed = seal_push_blob_with_nonce(&key, &nonce, b"alert", clear);
        assert_eq!(
            sealed,
            "AREiM0RVZneImaq7zFNLp7p7dtntcE8eC8RJbHXbF3rAf0Aa98KNQvEM2mKIWIjtxDhAoPsvKVaXF6MVeSpi8mJ6v6Xq2oNLOaU"
        );
        assert!(is_valid_push_blob(&sealed));

        assert_eq!(
            open_push_blob(&key, b"alert", &sealed).as_deref(),
            Some(&clear[..])
        );
        assert!(open_push_blob(&key, AAD_CALL, &sealed).is_none());
        let other_key = derive_push_key("another-token");
        assert!(open_push_blob(&other_key, b"alert", &sealed).is_none());
    }

    #[test]
    fn incoming_call_push_seals_and_opens_exclusively_via_blind_blob() {
        let key = derive_push_key("secret-token");
        let call = ActiveCallInfo {
            call_id: "c-42".into(),
            slot_index: 0,
            line_iccid: "894411".into(),
            line_number: "+447700900111".into(),
            line_label: "UK SIM".into(),
            peer_number: "+447700900222".into(),
            direction: CallDirection::Inbound,
            phase: CallPhase::Ringing,
            voice: None,
            started_unix_sec: 1_797_000_000,
            claimed_by_client_id: None,
            claimed_by_name: None,
        };
        let payload = IncomingCallPushPayload::new(
            "ufi001c",
            9,
            12,
            &call,
            1_797_000_000,
            30,
        );
        let enc = seal_incoming_call_push(&key, &payload).unwrap();
        let wire = serde_json::json!({ PUSH_ENC_FIELD: enc }).to_string();
        assert!(!wire.contains("900222"));

        assert_eq!(decode_incoming_call_push(&key, &wire).unwrap(), payload);
        assert!(decode_incoming_call_push(&derive_push_key("another-token"), &wire).is_none());
        // Whoever carries the push cannot announce a call of its own making in the clear.
        let forged = serde_json::to_string(&payload).unwrap();
        assert!(decode_incoming_call_push(&key, &forged).is_none());
    }

    #[test]
    fn relay_ticket_binds_environment_kind_and_normalized_device_token() {
        let tk = derive_relay_ticket_key(b"fake-pkcs8-der", "TESTTEAM01", "TESTKEY001");
        let dev_tok = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        let ticket = issue_relay_ticket(&tk, false, RelayPushKind::Voip, dev_tok).unwrap();

        assert!(verify_relay_ticket(
            &tk,
            false,
            RelayPushKind::Voip,
            &dev_tok.to_ascii_lowercase(),
            &ticket
        ));
        assert!(!verify_relay_ticket(&tk, true, RelayPushKind::Voip, dev_tok, &ticket));
        assert!(!verify_relay_ticket(&tk, false, RelayPushKind::Alert, dev_tok, &ticket));
    }
    #[test]
    fn what_an_app_attests_to_is_its_tokens_and_their_environment() {
        let (voip, alert) = ("ab".repeat(32), "cd".repeat(32));
        let said = |sandbox, voip: Option<&str>, alert: Option<&str>| relay_attest_client_data_hash(sandbox, voip, alert);
        let both = said(false, Some(&voip), Some(&alert)).unwrap();
        // However the tokens are written.
        assert_eq!(said(false, Some(&voip.to_ascii_uppercase()), Some(&format!(" {alert}\n"))), Some(both));
        // Another environment, another token, one token less, and the two the other way
        // round are each something else.
        let others = [
            said(true, Some(&voip), Some(&alert)),
            said(false, Some(&"ab".repeat(33)), Some(&alert)),
            said(false, Some(&voip), None),
            said(false, None, Some(&alert)),
            said(false, Some(&alert), Some(&voip)),
            said(false, None, Some(&voip)),
        ];
        for (i, other) in others.iter().enumerate() {
            assert!(other.is_some() && *other != Some(both));
            assert!(others[..i].iter().all(|earlier| earlier != other));
        }
        // No token, or what is none: nothing to attest to.
        assert_eq!(said(false, None, None), None);
        assert_eq!(said(false, Some("not a token"), Some(&alert)), None);
    }

}
