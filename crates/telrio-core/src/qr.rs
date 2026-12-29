//! Pure-Rust QR code decoder (`rqrr`) shared across macOS, iOS, and Android:
//! - [`scan_activation_code_luma`]: live camera 8-bit `Y` plane scanner (triggers strictly on
//!   valid GSMA SGP.22 `LPA:1$...` activation codes so unrelated QR codes never interrupt the
//!   camera or cause error-toast loops).
//! - [`decode_activation_code_rgba`]: static image decoder operating on premultiplied 4-byte
//!   `[R, G, B, A]` buffers, compositing transparent alpha onto pure white (`255`) on the fly and
//!   distinguishing `"qr_not_found"` from `"invalid_activation_code"`.

use rqrr::PreparedImage;
use telrio_proto::ActivationCode;

/// Maximum input dimension accepted before rejecting pathological buffers.
const MAX_QR_DIMENSION: u32 = 16_384;

#[derive(Debug, PartialEq, Eq)]
enum ScanOutcome {
    Activation(ActivationCode),
    OtherQr,
    NoQr,
}

fn plane_bounds(
    buf_len: usize,
    width: u32,
    height: u32,
    row_stride: u32,
    bpp: usize,
) -> Option<(usize, usize, usize)> {
    if width < 21 || height < 21 || width > MAX_QR_DIMENSION || height > MAX_QR_DIMENSION {
        return None;
    }
    let (w, h, stride) = (width as usize, height as usize, row_stride as usize);
    let row_bytes = w.checked_mul(bpp)?;
    if stride < row_bytes
        || buf_len
            < h.checked_sub(1)?
                .checked_mul(stride)?
                .checked_add(row_bytes)?
    {
        return None;
    }
    Some((w, h, stride))
}

/// Live camera frame scanner: returns `Some(ActivationCode)` strictly when a valid `LPA:1$...`
/// QR code appears in the 8-bit luminance (`Y`) plane (`row_stride >= width`).
pub fn scan_activation_code_luma(
    luma: &[u8],
    width: u32,
    height: u32,
    row_stride: u32,
) -> Option<ActivationCode> {
    let (w, h, stride) = plane_bounds(luma.len(), width, height, row_stride, 1)?;
    match scan_multi_scale(w, h, |x, y| luma[y * stride + x]) {
        ScanOutcome::Activation(code) => Some(code),
        ScanOutcome::OtherQr | ScanOutcome::NoQr => None,
    }
}

/// Static image QR decoder: composites premultiplied 4-byte `[R, G, B, A]` pixels over pure white
/// (`255`), computes BT.601 luminance on the fly, and validates the `LPA:1$...` payload.
pub fn decode_activation_code_rgba(
    rgba: &[u8],
    width: u32,
    height: u32,
    row_stride: u32,
) -> Result<ActivationCode, &'static str> {
    let (w, h, stride) =
        plane_bounds(rgba.len(), width, height, row_stride, 4).ok_or("qr_not_found")?;
    let outcome = scan_multi_scale(w, h, |x, y| {
        let idx = y * stride + x * 4;
        let inv_a = 255u8.saturating_sub(rgba[idx + 3]);
        let r = u32::from(rgba[idx].saturating_add(inv_a));
        let g = u32::from(rgba[idx + 1].saturating_add(inv_a));
        let b = u32::from(rgba[idx + 2].saturating_add(inv_a));
        ((77 * r + 150 * g + 29 * b) >> 8) as u8
    });
    match outcome {
        ScanOutcome::Activation(code) => Ok(code),
        ScanOutcome::OtherQr => Err("invalid_activation_code"),
        ScanOutcome::NoQr => Err("qr_not_found"),
    }
}

fn scan_multi_scale(
    width: usize,
    height: usize,
    pixel: impl Fn(usize, usize) -> u8,
) -> ScanOutcome {
    let max_dim = width.max(height);
    let step = (max_dim / 1000).max(1);
    let first = scan_with_step(width, height, step, &pixel);
    if matches!(first, ScanOutcome::Activation(_)) || step == 1 || max_dim > 3200 {
        return first;
    }
    let full = scan_with_step(width, height, 1, &pixel);
    if matches!(full, ScanOutcome::NoQr) {
        first
    } else {
        full
    }
}

fn scan_with_step(
    width: usize,
    height: usize,
    step: usize,
    pixel: &impl Fn(usize, usize) -> u8,
) -> ScanOutcome {
    let sw = width / step;
    let sh = height / step;
    if sw < 21 || sh < 21 {
        return ScanOutcome::NoQr;
    }
    let mut img = PreparedImage::prepare_from_greyscale(sw, sh, |x, y| pixel(x * step, y * step));
    let grids = img.detect_grids();
    let mut saw_other = false;
    for grid in grids {
        if let Ok((_, content)) = grid.decode() {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(code) = ActivationCode::parse(trimmed) {
                return ScanOutcome::Activation(code);
            }
            saw_other = true;
        }
    }
    if saw_other {
        ScanOutcome::OtherQr
    } else {
        ScanOutcome::NoQr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camera_plane_and_transparent_image_decode_the_same_activation_code() {
        // Version 1-L symbol from Core Image, with a four-module quiet zone added below.
        let rows = [
            "111111100010101111111",
            "100000101010101000001",
            "101110101011001011101",
            "101110100000101011101",
            "101110101111101011101",
            "100000101110001000001",
            "111111101010101111111",
            "000000001000000000000",
            "110100110011101110110",
            "001001000001011011011",
            "011110110111001011010",
            "100101000000110101111",
            "100111110011000111110",
            "000000001101010110111",
            "111111101011110001100",
            "100000100101011001001",
            "101110100111100011111",
            "101110101000000001011",
            "101110100110101010101",
            "100000101100001111101",
            "111111101111110010100",
        ];
        const SIDE: usize = 29 * 6;
        const STRIDE: usize = SIDE + 10;
        let mut luma = vec![255; STRIDE * (SIDE - 1) + SIDE];
        let mut rgba = vec![0; luma.len() * 4];
        for y in 24..SIDE - 24 {
            for x in 24..SIDE - 24 {
                if rows[y / 6 - 4].as_bytes()[x / 6 - 4] == b'1' {
                    let at = y * STRIDE + x;
                    luma[at] = 0;
                    rgba[4 * at + 3] = 255;
                }
            }
        }
        let side = SIDE as u32;
        let expected = ActivationCode::parse("LPA:1$a.io$A").unwrap();
        assert_eq!(
            scan_activation_code_luma(&luma, side, side, STRIDE as u32),
            Some(expected.clone())
        );
        assert_eq!(
            decode_activation_code_rgba(&rgba, side, side, STRIDE as u32 * 4),
            Ok(expected.clone())
        );

        // Small QR embedded inside a 2400px full-screen screenshot where coarse steps alias modules:
        const BIG: usize = 2200;
        let mut big_luma = vec![255u8; BIG * BIG];
        for y in 0..21 {
            for x in 0..21 {
                if rows[y].as_bytes()[x] == b'1' {
                    for dy in 0..3 {
                        for dx in 0..3 {
                            big_luma[(100 + y * 3 + dy) * BIG + (100 + x * 3 + dx)] = 0;
                        }
                    }
                }
            }
        }
        assert_eq!(
            scan_activation_code_luma(&big_luma, BIG as u32, BIG as u32, BIG as u32),
            Some(expected)
        );
    }

    #[test]
    fn rejects_invalid_dimensions_and_blank_rgba_images() {
        assert_eq!(scan_activation_code_luma(&[255; 100], 10, 10, 10), None);
        assert_eq!(scan_activation_code_luma(&[255; 400], 30, 30, 29), None);
        assert_eq!(scan_activation_code_luma(&[255; 400], 30, 30, 30), None);
        assert_eq!(
            decode_activation_code_rgba(&[0; 30 * 30 * 4], 30, 30, 30 * 4),
            Err("qr_not_found")
        );
    }
}
