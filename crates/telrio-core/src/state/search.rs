//! Full-history SMS & conversation metadata search (`search_sms_history` / `SmsSearchHit`).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use telrio_proto::SmsRecord;

use super::{flatten_single_line, ClientState, SmsThreadKey, SmsThreadSummary};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmsSearchHit {
    pub thread_key: SmsThreadKey,
    /// `Some(seq)` when a specific historical SMS body/OTP matched;
    /// `None` when the conversation's peer number / SIM line / gateway metadata matched.
    pub matched_seq: Option<u64>,
    pub line_number: String,
    pub line_label: String,
    pub snippet: String,
    pub timestamp_sec: u64,
    pub unread_count: usize,
}

fn extract_match_snippet(raw: &str, needle_lower: &str) -> String {
    const MAX_SNIPPET_CHARS: usize = 64;
    const CONTEXT_BEFORE_CHARS: usize = 6;

    let flat = flatten_single_line(raw);
    let chars: Vec<char> = flat.chars().collect();
    if chars.is_empty() {
        return flat;
    }

    let needle_chars: Vec<char> = needle_lower.chars().collect();
    let lower_chars: Vec<char> = chars
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect();

    let hit_pos = if needle_chars.is_empty() || needle_chars.len() > lower_chars.len() {
        None
    } else {
        lower_chars
            .windows(needle_chars.len())
            .position(|w| w == needle_chars.as_slice())
    };

    let start = match hit_pos {
        Some(pos) if pos > CONTEXT_BEFORE_CHARS + 2 => pos - CONTEXT_BEFORE_CHARS,
        _ => 0,
    };
    let end = (start + MAX_SNIPPET_CHARS).min(chars.len());
    let mut out = String::with_capacity((end - start) * 3 + 6);
    if start > 0 {
        out.push('…');
    }
    out.extend(&chars[start..end]);
    if end < chars.len() {
        out.push('…');
    }
    out
}

fn strip_digits_only(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// Case-insensitive containment without allocating a lowercase copy for common ASCII and
/// caseless-script searches (SMS bodies may be 16 KiB and there can be 10,000 of them).
fn contains_folded(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_lower.is_ascii() {
        return haystack
            .as_bytes()
            .windows(needle_lower.len())
            .any(|window| window.eq_ignore_ascii_case(needle_lower.as_bytes()));
    }
    if !haystack.chars().any(char::is_uppercase) {
        return haystack.contains(needle_lower);
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Authoritative full-history SMS search shared across desktop (`telrio-ui`) and mobile (`telrio-ffi`).
///
/// - Historical message body/OTP hits are returned newest-first (`matched_seq = Some(seq)`) with a
///   centered Unicode-safe context snippet so keywords buried inside long messages are never hidden.
/// - Conversation metadata hits (peer number / SIM label / SIM number / gateway name) emit a single
///   conversation hit (`matched_seq = None`) without flooding duplicate rows for every message in that thread.
pub fn search_sms_history(
    threads: &[SmsThreadSummary],
    sms_records: &[SmsRecord],
    raw_query: &str,
    limit: usize,
) -> Vec<SmsSearchHit> {
    let tokens: Vec<String> = raw_query
        .split_whitespace()
        .map(|t| t.to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return Vec::new();
    }
    let cap = limit.clamp(1, 500);
    let digit_tokens: Vec<Option<String>> = tokens
        .iter()
        .map(|t| {
            let d = strip_digits_only(t);
            (d.len() >= 3
                && t.chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')')))
            .then_some(d)
        })
        .collect();

    let unread_by_thread: HashMap<SmsThreadKey, usize> = threads
        .iter()
        .map(|t| {
            (
                SmsThreadKey {
                    line_iccid: t.line_iccid.clone(),
                    peer_number: t.peer_number.clone(),
                },
                t.unread_count,
            )
        })
        .collect();

    let mut hits = Vec::new();
    let mut threads_with_msg_hits: HashSet<SmsThreadKey> = HashSet::new();

    for rec in sms_records.iter().rev() {
        if hits.len() >= cap {
            break;
        }
        let otp_l = rec.otp_code.as_deref().unwrap_or("").to_lowercase();
        let peer_l = rec.peer_number.to_lowercase();
        let peer_digits = strip_digits_only(&rec.peer_number);
        let lbl_l = rec.line_label.to_lowercase();
        let lnum_l = rec.line_number.to_lowercase();
        let lnum_digits = strip_digits_only(&rec.line_number);

        let mut matched_body_token: Option<&str> = None;
        let all_match = tokens.iter().enumerate().all(|(i, tok)| {
            let in_body = contains_folded(&rec.text, tok)
                || (!otp_l.is_empty() && otp_l.contains(tok.as_str()));
            if in_body && matched_body_token.is_none() {
                matched_body_token = Some(tok.as_str());
            }
            if in_body
                || peer_l.contains(tok.as_str())
                || lbl_l.contains(tok.as_str())
                || lnum_l.contains(tok.as_str())
            {
                return true;
            }
            if let Some(ref dt) = digit_tokens[i] {
                if peer_digits.contains(dt.as_str()) || lnum_digits.contains(dt.as_str()) {
                    return true;
                }
            }
            false
        });

        if all_match {
            if let Some(body_tok) = matched_body_token {
                let th_key = SmsThreadKey::of(rec);
                let unread = unread_by_thread.get(&th_key).copied().unwrap_or(0);
                threads_with_msg_hits.insert(th_key.clone());
                hits.push(SmsSearchHit {
                    thread_key: th_key,
                    matched_seq: Some(rec.seq),
                    line_number: rec.line_number.clone(),
                    line_label: rec.line_label.clone(),
                    snippet: extract_match_snippet(&rec.text, body_tok),
                    timestamp_sec: rec.timestamp_sec,
                    unread_count: unread,
                });
            }
        }
    }

    for th in threads {
        if hits.len() >= cap {
            break;
        }
        let th_key = SmsThreadKey {
            line_iccid: th.line_iccid.clone(),
            peer_number: th.peer_number.clone(),
        };
        if threads_with_msg_hits.contains(&th_key) {
            continue;
        }
        let peer_l = th.peer_number.to_lowercase();
        let peer_digits = strip_digits_only(&th.peer_number);
        let lbl_l = th.line_label.to_lowercase();
        let lnum_l = th.line_number.to_lowercase();
        let lnum_digits = strip_digits_only(&th.line_number);
        let last_l = th.last_text.to_lowercase();

        let all_match = tokens.iter().enumerate().all(|(i, tok)| {
            if peer_l.contains(tok.as_str())
                || lbl_l.contains(tok.as_str())
                || lnum_l.contains(tok.as_str())
                || last_l.contains(tok.as_str())
            {
                return true;
            }
            if let Some(ref dt) = digit_tokens[i] {
                if peer_digits.contains(dt.as_str()) || lnum_digits.contains(dt.as_str()) {
                    return true;
                }
            }
            false
        });

        if all_match {
            hits.push(SmsSearchHit {
                thread_key: th_key,
                matched_seq: None,
                line_number: th.line_number.clone(),
                line_label: th.line_label.clone(),
                snippet: flatten_single_line(&th.last_text),
                timestamp_sec: th.last_timestamp_sec,
                unread_count: th.unread_count,
            });
        }
    }

    hits
}

impl ClientState {
    pub fn search_sms(&mut self, query: &str, limit: usize) -> Vec<SmsSearchHit> {
        self.rebuild_caches_if_needed();
        search_sms_history(&self.threads_arc, &self.sms, query, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telrio_proto::{ClientPlatform, SmsDirection};

    #[test]
    fn folded_search_matches_ascii_without_copying_and_preserves_unicode_case_behavior() {
        assert!(contains_folded("Your OTP is A7B9", "otp"));
        assert!(contains_folded("验证码 １２３４", "验证码"));
        assert!(contains_folded("ÉCOLE", "école"));
        assert!(!contains_folded("message body", "missing"));
    }

    #[test]
    fn search_sms_finds_buried_historical_messages_without_duplicating_peer_only_matches() {
        let mut st = ClientState::load(None, ClientPlatform::Macos);
        st.merge_sms(vec![
            SmsRecord {
                seq: 1,
                device_id: "uk-node".into(),
                remote_id: "1".into(),
                line_iccid: "894410".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::In,
                peer_number: "+447700900888".into(),
                text: "这是一段很长的前缀通知文本，您的工商银行历史登录验证码是 482910，请在五分钟内输入完成校验。".into(),
                otp_code: Some("482910".into()),
                timestamp_sec: 1_796_800_100,
            },
            SmsRecord {
                seq: 2,
                device_id: "uk-node".into(),
                remote_id: "2".into(),
                line_iccid: "894410".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::In,
                peer_number: "+447700900888".into(),
                text: "您的第二次动态验证码是 991204。".into(),
                otp_code: Some("991204".into()),
                timestamp_sec: 1_796_800_200,
            },
            SmsRecord {
                seq: 3,
                device_id: "uk-node".into(),
                remote_id: "3".into(),
                line_iccid: "894410".into(),
                line_number: "+447700900051".into(),
                line_label: "SIM 1".into(),
                direction: SmsDirection::Out,
                peer_number: "+447700900888".into(),
                text: "收到，谢谢！".into(),
                otp_code: None,
                timestamp_sec: 1_796_800_300,
            },
        ]);

        // 1. Buried historical message #1 (invisible in thread.last_text == "收到，谢谢！") is found with centered snippet
        let hits_old = st.search_sms("482910", 50);
        assert_eq!(hits_old.len(), 1);
        assert_eq!(hits_old[0].matched_seq, Some(1));
        assert!(hits_old[0].snippet.contains("482910"));
        assert!(hits_old[0].snippet.starts_with('…'));

        // 2. Keyword matching multiple historical messages in one thread returns both newest-first
        let hits_multi = st.search_sms("验证码", 50);
        assert_eq!(
            hits_multi.iter().map(|h| h.matched_seq).collect::<Vec<_>>(),
            vec![Some(2), Some(1)]
        );

        // 3. Searching by peer number returns 1 conversation hit (`matched_seq: None`), not 3 duplicate rows
        let hits_peer = st.search_sms("900888", 50);
        assert_eq!(hits_peer.len(), 1);
        assert_eq!(hits_peer[0].matched_seq, None);
        assert_eq!(hits_peer[0].snippet, "收到，谢谢！");
    }
}
