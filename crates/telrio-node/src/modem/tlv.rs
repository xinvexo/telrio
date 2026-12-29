//! Single zero-copy ISO 7816-4 / ASN.1 BER-TLV and DER reader and encoder shared across
//! `card`, `euicc` (`ES10b`/`ES10c`), and `es9p` X.509 certificate verification.

/// One decoded BER/DER TLV slice borrowing verbatim from the input buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BerTlv<'a> {
    pub tag: &'a [u8],
    pub header: &'a [u8],
    pub value: &'a [u8],
    pub raw: &'a [u8],
    pub rest: &'a [u8],
}

/// Parse the next BER/DER TLV from `input` without copying or re-encoding.
pub fn next(input: &[u8]) -> Option<BerTlv<'_>> {
    let (&first_tag, mut rest) = input.split_first()?;
    let mut tag_len = 1usize;
    if (first_tag & 0x1F) == 0x1F {
        loop {
            let (&b, after) = rest.split_first()?;
            rest = after;
            tag_len += 1;
            if tag_len > 4 {
                return None;
            }
            if (b & 0x80) == 0 {
                break;
            }
        }
    }
    let (&len_first, mut after_len) = rest.split_first()?;
    let value_len = if (len_first & 0x80) == 0 {
        usize::from(len_first)
    } else {
        let count = usize::from(len_first & 0x7F);
        if count == 0 || count > 4 || after_len.len() < count {
            return None;
        }
        let mut n = 0usize;
        for &b in &after_len[..count] {
            n = (n << 8) | usize::from(b);
        }
        after_len = &after_len[count..];
        n
    };
    if after_len.len() < value_len {
        return None;
    }
    let hdr_len = input.len() - after_len.len();
    let total_len = hdr_len + value_len;
    Some(BerTlv {
        tag: &input[..tag_len],
        header: &input[..hdr_len],
        value: &after_len[..value_len],
        raw: &input[..total_len],
        rest: &after_len[value_len..],
    })
}

/// Parse a buffer containing exactly one TLV with `expected_tag`, returning its `value`.
pub fn single<'a>(input: &'a [u8], expected_tag: &[u8]) -> Option<&'a [u8]> {
    let tlv = next(input)?;
    (tlv.tag == expected_tag && tlv.rest.is_empty()).then_some(tlv.value)
}

/// Find the first direct child TLV with `want_tag` inside `body`, returning its `value`.
pub fn find_child<'a>(mut body: &'a [u8], want_tag: &[u8]) -> Option<&'a [u8]> {
    while !body.is_empty() {
        let tlv = next(body)?;
        if tlv.tag == want_tag {
            return Some(tlv.value);
        }
        body = tlv.rest;
    }
    None
}

/// Find the first direct child TLV with `want_tag` inside `body`, returning its first byte.
pub fn find_u8(body: &[u8], want_tag: &[u8]) -> Option<u8> {
    find_child(body, want_tag)?.first().copied()
}

/// Append a definite-length DER/BER TLV (`tag || length || value`) to `out`.
pub fn push(out: &mut Vec<u8>, tag: &[u8], value: &[u8]) {
    out.extend_from_slice(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.extend_from_slice(&[0x81, len as u8]);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    } else {
        let len32 = u32::try_from(len).expect("BER TLV length exceeds u32");
        out.push(0x84);
        out.extend_from_slice(&len32.to_be_bytes());
    }
    out.extend_from_slice(value);
}

/// Allocate and encode a single DER/BER TLV (`tag || length || value`).
pub fn wrap(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len() + 4 + value.len());
    push(&mut out, tag, value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_round_trips_across_all_ber_length_widths() {
        for len in [0usize, 127, 128, 255, 256, 65_535, 65_536] {
            let payload = vec![0x5Au8; len];
            let encoded = wrap(&[0xBF, 0x36], &payload);
            let parsed = next(&encoded).unwrap();
            assert_eq!(parsed.tag, [0xBF, 0x36]);
            assert_eq!(parsed.value.len(), len);
            assert!(parsed.rest.is_empty());
        }
    }
}
