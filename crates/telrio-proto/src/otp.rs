//! Single-source-of-truth OTP / verification code extractor for Chinese & international SMS.

const KEYWORDS: &[&str] = &[
    "验证码",
    "校验码",
    "动态码",
    "确认码",
    "安全码",
    "认证码",
    "登录码",
    "提取码",
    "verification",
    "verify",
    "passcode",
    "security code",
    "auth code",
    "login code",
    "one-time",
    "otp",
    "code",
    "pin",
];

/// Extract a 4..=8 digit verification code when the message carries verification semantics
/// (or explicit prefix formats like `G-482910`). Avoids dates, times, prices, and phone numbers.
pub fn extract_otp(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Fast path for Google / Microsoft / Apple style `G-123456` tokens.
    let bytes = trimmed.as_bytes();
    for i in 0..bytes.len().saturating_sub(5) {
        if bytes[i].is_ascii_uppercase()
            && bytes[i + 1] == b'-'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let len = end - start;
            if (4..=8).contains(&len) && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric())
            {
                return Some(trimmed[start..end].to_string());
            }
        }
    }

    let lower = trimmed.to_lowercase();
    let has_keyword = KEYWORDS.iter().any(|kw| lower.contains(kw));
    if !has_keyword {
        return None;
    }

    // Collect candidate 4..=8 digit spans and score by proximity to keyword & absence of date/money suffixes.
    let keyword_byte_pos = KEYWORDS
        .iter()
        .filter_map(|kw| lower.find(kw))
        .min()
        .unwrap_or(0);

    let mut best: Option<(usize, String)> = None;
    let mut idx = 0;
    while idx < bytes.len() {
        if !bytes[idx].is_ascii_digit() {
            idx += 1;
            continue;
        }
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        let end = idx;
        let len = end - start;
        if !(4..=8).contains(&len) {
            continue;
        }

        // Reject decimal numbers (`1250.00`), dates (`2026-12`, `2026/12`), clock times (`13:45`), or phone prefixes (`+44...`).
        let prev = if start > 0 { Some(bytes[start - 1]) } else { None };
        let next = if end < bytes.len() { Some(bytes[end]) } else { None };
        let prev_is_decimal = prev == Some(b'.')
            && start >= 2
            && bytes[start - 2].is_ascii_digit();
        let next_is_decimal = next == Some(b'.')
            && bytes.get(end + 1).is_some_and(|c| c.is_ascii_digit());
        if prev_is_decimal
            || next_is_decimal
            || matches!(prev, Some(b':' | b'/' | b'-' | b'$' | b'+'))
            || matches!(next, Some(b':' | b'/' | b'-' | b'%'))
        {
            continue;
        }
        if prev.is_some_and(|c| c.is_ascii_alphabetic())
            || next.is_some_and(|c| c.is_ascii_alphabetic())
        {
            continue;
        }

        // Reject Chinese currency / duration / year units right after the digits (`2026年`, `5000元`, `15分钟`).
        let after_str = &trimmed[end..];
        if after_str.starts_with('年')
            || after_str.starts_with('月')
            || after_str.starts_with('日')
            || after_str.starts_with('元')
            || after_str.starts_with("分钟")
            || after_str.starts_with("小时")
        {
            continue;
        }

        let dist = start.abs_diff(keyword_byte_pos);
        let candidate = trimmed[start..end].to_string();
        match &best {
            None => best = Some((dist, candidate)),
            Some((best_dist, _)) if dist < *best_dist => best = Some((dist, candidate)),
            _ => {}
        }
    }

    best.map(|(_, code)| code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_valid_otps_and_rejects_noise() {
        assert_eq!(
            extract_otp("【Apple】您的 Apple 账户验证码为：482910。请勿与他人共享。"),
            Some("482910".into())
        );
        assert_eq!(
            extract_otp("G-739204 is your Google verification code."),
            Some("739204".into())
        );
        assert_eq!(
            extract_otp("Your Vodafone security code is 9182. Valid for 5 minutes."),
            Some("9182".into())
        );
        assert_eq!(
            extract_otp("【招商银行】您于2026年12月07日消费5000元，动态码830195，15分钟内有效。"),
            Some("830195".into())
        );
        // Plain chat or parcel notification without verification keyword -> None
        assert_eq!(extract_otp("今天下午 1430 在 2048 房间开会"), None);
        assert_eq!(extract_otp("Your balance is $1250.00 as of 2026-12-07."), None);
    }
}
