// Changed from the amr-wb crate as published (0.4.4): `highpass_400hz_at_12k8`, which only
// the tests against the reference C called, is not kept.

//! Synthesis of one subframe (`synthesis_amr_wb.cpp`): the 12.8 kHz LP synthesis in double
//! precision (`Syn_filt_32`), de-emphasis (`deemphasis_32`), 50 Hz high-pass, oversampling to
//! 16 kHz (`oversamp_12k8_to_16k`), and the 6.4–7 kHz band from shaped noise (`wb_syn_filt`,
//! `highpass_400Hz_at_12k8`, `band_pass_6k_7k`, `low_pass_filt_7k`).
//!
//! The C's sums of products (`fxp_mac_16by16`) wrap, so their order is free; each filter here
//! computes one output at a time instead of the C's unrolled blocks.

use crate::basic_op::*;
use crate::cnst::{L_SUBFR, L_SUBFR16K, M, M16K, NBBITS_7K, NBBITS_24K, PREEMPH_FAC};
use crate::dtx::SPEECH;
use crate::excitation::noise_gen_amrwb;
use crate::lpc::{isf_extrapolation, isp_az, weight_amrwb_lpc};
use crate::tables::{FIR_6K_7K, FIR_7K, FIR_UP, HP_GAIN};

const L_FILT: usize = 12;
pub(crate) const L_FIR: usize = 30;

/// Synthesis filter memories (part of `Decoder_State`).
#[derive(Clone)]
pub(crate) struct SynthState {
    pub mem_syn_hi: [i16; M],
    pub mem_syn_lo: [i16; M],
    pub mem_deemph: i16,
    pub mem_sig_out: [i16; 6],
    pub mem_oversamp: [i16; 2 * L_FILT],
    pub mem_syn_hf: [i16; M16K],
    pub mem_hf: [i16; L_FIR],
    pub mem_hf3: [i16; L_FIR],
    pub mem_hp400: [i16; 6],
    pub seed2: i16,
}

impl Default for SynthState {
    fn default() -> Self {
        Self {
            mem_syn_hi: [0; M],
            mem_syn_lo: [0; M],
            mem_deemph: 0,
            mem_sig_out: [0; 6],
            mem_oversamp: [0; 2 * L_FILT],
            mem_syn_hf: [0; M16K],
            mem_hf: [0; L_FIR],
            mem_hf3: [0; L_FIR],
            mem_hp400: [0; 6],
            seed2: 0,
        }
    }
}

/// `Syn_filt_32`: 1/A(z) on `exc` (`>> q_new`) into (hi, lo) halves; `hi`/`lo` hold `m` past
/// samples, then the `lg` new ones. As TS 26.173: the input and output scaling follow `a[0]`
/// (which `Isp_Az`'s adaptive scaling lowers for comfort noise), and the sums saturate.
/// opencore assumed `a[0]` = 4096 and summed plainly (louder comfort noise after rescaling).
///
/// Fast path (exact): with `|lo| <= Lmax` (4095 for every output, `lo` is the low 12 bits),
/// `|hi| <= H` and `|exc| <= E`, no partial sum of the chains reaches
/// `2·Lmax·A` (low halves) or `2·Lmax·A/4096 + 1 + 2·E·|a0| + 2·H·A` (A = Σ|a[1..=16]|); below
/// 2^31 the chains are plain
/// sums. H is checked after the fast pass, over the history and the outputs it made: the first
/// output that differed from the chains would have read only exact ones, all within H.
pub(crate) fn syn_filt_32(
    a: &[i16],
    m: usize,
    exc: &[i16],
    q_new: i16,
    hi: &mut [i16],
    lo: &mut [i16],
    lg: usize,
) {
    syn_filt_32_then(a, m, exc, q_new, hi, lo, lg, |_, _, _| {});
}

/// `syn_filt_32`, calling `post(n0, hi, lo)` on each block of B outputs of the fast path (for
/// the filters that follow it, so their chains run beside this one). Returns false if the
/// exact chains made the outputs instead (then `post` saw void values).
#[allow(clippy::needless_range_loop)] // i is the sample: it indexes exc and the outputs
#[allow(clippy::too_many_arguments)] // syn_filt_32's, and the block hook
#[inline(always)]
fn syn_filt_32_then(
    a: &[i16],
    m: usize,
    exc: &[i16],
    q_new: i16,
    hi: &mut [i16],
    lo: &mut [i16],
    lg: usize,
    post: impl FnMut(usize, &[i32; B], &[i32; B]),
) -> bool {
    let s = norm_s(a[0]) - 2;
    let a0 = shl_int16(a[0], -(4 + q_new));
    if m == M && lg.is_multiple_of(B) {
        let sum_a: i64 = a[1..=M].iter().map(|&c| (c as i64).abs()).sum();
        let lmax = max_abs(&lo[..M]).max(4095);
        let fixed = 2 * lmax * sum_a / 4096 + 1 + 2 * max_abs(&exc[..lg]) * (a0 as i64).abs();
        // (the history's H alone already too large: no fast pass; the check after it decides)
        if 2 * lmax * sum_a < 1 << 31 && fixed + 2 * max_abs(&hi[..M]) * sum_a < 1 << 31 {
            syn32_fast(a, a0, s, exc, hi, lo, lg, post);
            if fixed + 2 * max_abs(&hi[..M + lg]) * sum_a < 1 << 31 {
                return true;
            }
        }
    }
    for i in 0..lg {
        let n = m + i;
        let mut l = 0i32;
        for j in 1..=m {
            l = msu_16by16_from_int32(l, lo[n - j], a[j]);
        }
        l >>= 12;
        l = mac_16by16_to_int32(l, exc[i], a0);
        for j in 1..=m {
            l = msu_16by16_from_int32(l, hi[n - j], a[j]);
        }
        l = shl_int32(l, 3 + s);
        hi[n] = extract_h(l);
        lo[n] = msu_16by16_from_int32(l >> 4, hi[n], 2048) as i16;
    }
    false
}

/// max |v| (0 for none).
#[inline(always)]
fn max_abs(v: &[i16]) -> i64 {
    v.iter().map(|&x| (x as i32).abs()).max().unwrap_or(0) as i64
}

/// Outputs per block of the fast synthesis filters.
const B: usize = 8;

// The terms of the N outputs before a block: per build, the layout its kernel runs fastest
// on. With the AVX2 copy, history pairs for `simd::hist_terms`' `pmaddwd`s (dec 1.073);
// without (portable, aarch64), doubled i32 coefficients, one tap per pass of i32 lanes
// (the pair layout was 0.975–0.985 there).
#[cfg(all(target_arch = "x86_64", not(portable)))]
use crate::simd::hist_terms;

/// The coefficients of the N outputs before a block (N even), as history pairs: `c[p][2i + e]`
/// is the coefficient of y[n0 - N + 2p + e] in output n0 + i, 0 where that sample is not
/// among output i's N predecessors outside the block (`simd::hist_terms`' layout).
#[cfg(all(target_arch = "x86_64", not(portable)))]
#[inline(always)]
fn hist_coefs<const N: usize>(a: &[i16]) -> [[i16; 2 * B]; HIST_PAIRS] {
    const { assert!(N.is_multiple_of(2) && N <= 2 * HIST_PAIRS) };
    std::array::from_fn(|p| {
        std::array::from_fn(|k| {
            let (i, j) = (k / 2, 2 * p + k % 2);
            if j < N && j >= i { a[N + i - j] } else { 0 }
        })
    })
}

/// `hist_coefs`' capacity: the pairs of the highest order (M16K); lower orders use a prefix.
#[cfg(all(target_arch = "x86_64", not(portable)))]
pub(crate) const HIST_PAIRS: usize = M16K / 2;

/// `simd::hist_terms`' contract and non-AVX2 body: `acc[i] -= 2·Σ_j c(j, i)·h[j]` over the
/// pairs of `c` (`hist_coefs`), wrapping (`pmaddwd`'s one overflow, 2·(-32768)², wraps as the
/// wrapping sums do), doubled once. The callers' bounds keep every partial sum in range, so
/// wrapping gives the true sums.
#[cfg(all(target_arch = "x86_64", not(portable)))]
#[inline(always)]
pub(crate) fn hist_terms_portable<const N: usize>(
    acc: &mut [i32; B],
    c: &[[i16; 2 * B]; HIST_PAIRS],
    h: &[i16; N],
) {
    const { assert!(N.is_multiple_of(2) && N <= 2 * HIST_PAIRS) };
    let mut t = [0i32; B];
    for (cp, hp) in c[..N / 2].iter().zip(h.as_chunks::<2>().0) {
        for e in 0..2 {
            for i in 0..B {
                t[i] = t[i].wrapping_add((cp[2 * i + e] as i32).wrapping_mul(hp[e] as i32));
            }
        }
    }
    for (s, t) in acc.iter_mut().zip(t) {
        *s = s.wrapping_sub(t.wrapping_shl(1));
    }
}

/// `c[j][i]`: 2·(the coefficient of y[n0 - N + j] in output n0 + i) for the N outputs before
/// a block, 0 where that sample is not among output i's N predecessors outside the block.
#[cfg(not(all(target_arch = "x86_64", not(portable))))]
#[inline(always)]
fn hist_coefs<const N: usize>(a: &[i16]) -> [[i32; B]; N] {
    std::array::from_fn(|j| {
        std::array::from_fn(|i| if j >= i { 2 * a[N + i - j] as i32 } else { 0 })
    })
}

/// `acc[i] -= Σ_j c[j][i]·h[j]`: the terms of the N outputs before a block, one pass of B
/// lanes per history sample (wrapping: the callers' bounds keep every partial sum in range).
#[cfg(not(all(target_arch = "x86_64", not(portable))))]
#[inline(always)]
fn hist_terms<const N: usize>(acc: &mut [i32; B], c: &[[i32; B]; N], h: &[i16; N]) {
    for (cj, &hj) in c.iter().zip(h) {
        for (s, &cji) in acc.iter_mut().zip(cj) {
            *s = s.wrapping_sub(cji.wrapping_mul(hj as i32));
        }
    }
}

/// `syn_filt_32`'s fast path (`lg` a multiple of B): blocks of B outputs, the terms of the M
/// outputs before the block for both halves as `hist_terms`, then per output only the terms
/// on earlier outputs of its block, the y[n-1] ones last (the serial chain). The same plain
/// sums as the C's chains reordered (exact under the caller's bound); the low-half sum is
/// complete before its `>> 12`. `post` gets each block's outputs.
#[allow(clippy::too_many_arguments)] // syn_filt_32's, and the block hook
#[inline(always)]
fn syn32_fast(
    a: &[i16],
    a0: i16,
    s: i16,
    exc: &[i16],
    hi: &mut [i16],
    lo: &mut [i16],
    lg: usize,
    mut post: impl FnMut(usize, &[i32; B], &[i32; B]),
) {
    let c = hist_coefs::<M>(a);
    let a2: [i32; B] = std::array::from_fn(|k| 2 * a[k] as i32);
    for n0 in (0..lg).step_by(B) {
        let mut acc_lo = [0i32; B];
        let mut acc_hi: [i32; B] = std::array::from_fn(|i| 2 * exc[n0 + i] as i32 * a0 as i32);
        hist_terms::<M>(&mut acc_lo, &c, lo[n0..n0 + M].try_into().unwrap());
        hist_terms::<M>(&mut acc_hi, &c, hi[n0..n0 + M].try_into().unwrap());
        let (mut yh, mut yl) = ([0i32; B], [0i32; B]);
        for m in 0..B {
            let (mut sl, mut sh) = (acc_lo[m], acc_hi[m]);
            for k in (1..=m).rev() {
                sl = sl.wrapping_sub(a2[k].wrapping_mul(yl[m - k]));
                sh = sh.wrapping_sub(a2[k].wrapping_mul(yh[m - k]));
            }
            let l = shl_int32((sl >> 12).wrapping_add(sh), 3 + s);
            yh[m] = l >> 16;
            yl[m] = (l >> 4) - (yh[m] << 12);
        }
        for m in 0..B {
            hi[M + n0 + m] = yh[m] as i16;
            lo[M + n0 + m] = yl[m] as i16;
        }
        post(n0, &yh, &yl);
    }
}

/// `wb_syn_filt` (in place, `update` = 1): 1/A(z) of order `m` = `a.len() - 1` on `xy`. As
/// TS 26.173's `Syn_filt`: scaled by `a[0]` (lowered by `Isp_Az`'s adaptive scaling for comfort
/// noise) and saturating; opencore assumed `a[0]` = 4096 and summed plainly.
///
/// Fast path (exact): with `|x| <= X` and `|y| <= Y` no partial sum reaches
/// `2·X·|a0| + 2·Y·Σ|a[1..]|`; below 2^31 the chain is a plain sum. Y is checked after the fast
/// pass, over the memory and the outputs it made (as in `syn_filt_32`).
#[inline(always)] // into simd::decode's AVX2 copy
pub(crate) fn wb_syn_filt(a: &[i16], xy: &mut [i16], mem: &mut [i16]) {
    let m = a.len() - 1;
    let lg = xy.len();
    let s = norm_s(a[0]) - 2;
    let a0 = a[0] >> 1;
    let mut yy = [0i16; M16K + L_SUBFR16K];
    yy[..m].copy_from_slice(mem);
    let sum_a: i64 = a[1..].iter().map(|&c| (c as i64).abs()).sum();
    let fixed = 2 * max_abs(xy) * (a0 as i64).abs();
    if lg.is_multiple_of(B) && lg <= L_SUBFR16K && fixed + 2 * max_abs(mem) * sum_a < 1 << 31 {
        let mut x = [0i16; L_SUBFR16K];
        x[..lg].copy_from_slice(xy);
        match m {
            M => wb_syn_fast::<M>(a, a0, s, xy, &mut yy),
            M16K => wb_syn_fast::<M16K>(a, a0, s, xy, &mut yy),
            _ => unreachable!("order {m}"),
        }
        // as in `syn_filt_32`: the bound over the outputs made
        if fixed + 2 * max_abs(xy) * sum_a < 1 << 31 {
            mem.copy_from_slice(&xy[lg - m..]);
            return;
        }
        xy.copy_from_slice(&x[..lg]);
    }
    for n in 0..lg {
        let mut l = mul_16by16_to_int32(xy[n], a0);
        for j in 1..=m {
            l = msu_16by16_from_int32(l, a[j], yy[m + n - j]);
        }
        let y = amr_wb_round(shl_int32(l, 3 + s));
        yy[m + n] = y;
        xy[n] = y;
    }
    mem.copy_from_slice(&xy[lg - m..]);
}

/// `wb_syn_filt`'s fast path at order `N` (`yy` holds the memory, then the outputs; `xy` a
/// multiple of B long): blocks of B outputs as in `syn32_fast`.
pub(crate) fn wb_syn_fast<const N: usize>(
    a: &[i16],
    a0: i16,
    s: i16,
    xy: &mut [i16],
    yy: &mut [i16],
) {
    let c = hist_coefs::<N>(a);
    let a2: [i32; B] = std::array::from_fn(|k| 2 * a[k] as i32);
    for (n0, xb) in (0..).step_by(B).zip(xy.as_chunks_mut::<B>().0) {
        let mut acc: [i32; B] = std::array::from_fn(|i| 2 * xb[i] as i32 * a0 as i32);
        hist_terms::<N>(&mut acc, &c, yy[n0..n0 + N].try_into().unwrap());
        let mut y = [0i32; B];
        for m in 0..B {
            let mut l = acc[m];
            for k in (1..=m).rev() {
                l = l.wrapping_sub(a2[k].wrapping_mul(y[m - k]));
            }
            y[m] = amr_wb_round(shl_int32(l, 3 + s)) as i32;
        }
        for m in 0..B {
            xb[m] = y[m] as i16;
            yy[N + n0 + m] = y[m] as i16;
        }
    }
}

/// `deemphasis_32`: `y[i] = x[i] + mu·y[i-1]` on the (hi, lo) signal. Both additions
/// saturate as in TS 26.173 (`L_mac`); opencore adds plainly and wraps on loud signals.
pub(crate) fn deemphasis_32(x_hi: &[i16], x_lo: &[i16], y: &mut [i16], mu: i16, mem: &mut i16) {
    for i in 0..y.len() {
        y[i] = deemph_step(x_hi[i], x_lo[i], mu, mem);
    }
}

/// One `deemphasis_32` sample; `mem` is the previous output.
#[inline(always)]
fn deemph_step(x_hi: i16, x_lo: i16, mu: i16, mem: &mut i16) -> i16 {
    let mut l = mac_16by16_to_int32((x_hi as i32) << 16, x_lo, 8);
    l = shl_int32(l, 3);
    // round(L_shl(L_mac(l, mem, mu >> 1), 1)) as one clamp: saturation is a monotone clamp,
    // so clamp(2·clamp(v)) = clamp(2v), and the rounded high half of clamp(w) + 0x8000 is that
    // of w + 0x8000 clamped to 16 bits (mu >> 1 != -32768: L_mult is 2·a·b).
    let v = l as i64 + 2 * (*mem as i64 * (mu >> 1) as i64);
    *mem = ((2 * v + 0x8000) >> 16).clamp(-32768, 32767) as i16;
    *mem
}

/// `highpass_50Hz_at_12k8`: 2nd-order IIR, double-precision feedback, in place. The output
/// sum saturates as in TS 26.173 (an `L_mac` chain, then `L_shl`); opencore wraps there (plain
/// products, `<< 2`), which conformance vectors expose.
pub(crate) fn highpass_50hz_at_12k8(signal: &mut [i16], mem: &mut [i16; 6]) {
    let mut m = *mem;
    for s in signal.iter_mut() {
        *s = hp50_step(&mut m, *s);
    }
    *mem = m;
}

/// One `highpass_50Hz_at_12k8` sample; `mem` = [y2_hi, y2_lo, y1_hi, y1_lo, x0, x1].
#[inline(always)]
fn hp50_step(mem: &mut [i16; 6], x: i16) -> i16 {
    const A1: i16 = 16211;
    const A2: i16 = -8021;
    const B: [i16; 3] = [4053, -8106, 4053];
    let [y2_hi, y2_lo, y1_hi, y1_lo, x0, x1] = *mem;
    let (x2, x1, x0) = (x1, x0, x);
    // The C's chain: the low halves (|.| <= lo_max), then L_mac of y1_hi, y2_hi, x0, x1, x2.
    // Its first four partial sums are bounded by p3_max < 2^31 (y_lo in [0, 2^15), 16-bit rest):
    // they cannot saturate. Then L_shl(sat(sat(p3 + t4) + t5), 2) = clamp(4·(p3 + t4 + t5)):
    // clamp(4·clamp(u)) = clamp(4u), and if p3 + t4 saturates, |t5| < 3/4·2^31 keeps
    // 4·(±2^31 + t5) past the same end. So the step is one plain sum (any order: the y1 terms,
    // the feedback chain, last) and one clamp.
    const _: () = {
        let lo_max = ((1 << 15) * (A1 as i64 - A2 as i64) + 8192) >> 14;
        let p3_max = lo_max + 65536 * (A1 as i64 - A2 as i64 + B[0] as i64);
        assert!(p3_max < 1 << 31 && 65536 * (B[2] as i64).abs() < 3 << 29);
    };
    let off = 2 * (y2_hi as i64 * A2 as i64 + x0 as i64 * B[0] as i64)
        + 2 * (x1 as i64 * B[1] as i64 + x2 as i64 * B[2] as i64);
    let lo = fxp_mac_16by16(y2_lo, A2, fxp_mac_16by16(y1_lo, A1, 8192)) >> 14;
    let s = lo as i64 + off + 2 * (y1_hi as i64 * A1 as i64);
    let l = (4 * s).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let (hi, lo) = int32_to_dpf(l);
    *mem = [y1_hi, y1_lo, hi, lo, x0, x1];
    amr_wb_shl1_round(l)
}

/// One `highpass_400Hz_at_12k8` sample; `mem` as `hp50_step`'s.
#[inline(always)]
fn hp400_step(mem: &mut [i16; 6], x: i16) -> i16 {
    let [y2_hi, y2_lo, y1_hi, y1_lo, x0, x1] = *mem;
    let mut l1 = fxp_mac_16by16(y1_lo, 29280, 8192);
    let mut l2 = fxp_mul_16by16(y1_hi, 29280);
    l1 = fxp_mac_16by16(y2_lo, -14160, l1);
    l2 = fxp_mac_16by16(y2_hi, -14160, l2);
    let (x2, x1, x0) = (x1, x0, x);
    l2 = fxp_mac_16by16(x2, 915, l2);
    l2 = fxp_mac_16by16(x1, -1830, l2);
    l2 = fxp_mac_16by16(x0, 915, l2);
    l1 = (l1 >> 13).wrapping_add(l2.wrapping_shl(2));
    let hi = (l1 >> 16) as i16;
    let lo = (l1.wrapping_sub((hi as i32) << 16) >> 1) as i16;
    *mem = [y1_hi, y1_lo, hi, lo, x0, x1];
    (l1.wrapping_add(0x8000) >> 16) as i16
}

/// The 12.8 kHz synthesis: `syn_filt_32` on `exc` (its memories in `st`), then `deemphasis_32`, `highpass_50Hz_at_12k8` (into `synth`) and
/// `highpass_400Hz_at_12k8` (into `synth400`), one sample at a time: on `syn_filt_32`'s fast
/// path per block of its outputs, so the four serial chains run side by side.
#[inline(always)]
fn lf_synthesis(
    aq: &[i16],
    exc: &[i16],
    q_new: i16,
    synth: &mut [i16; L_SUBFR],
    synth400: &mut [i16; L_SUBFR],
    st: &mut SynthState,
) {
    let mut hi = [0i16; M + L_SUBFR];
    let mut lo = [0i16; M + L_SUBFR];
    hi[..M].copy_from_slice(&st.mem_syn_hi);
    lo[..M].copy_from_slice(&st.mem_syn_lo);
    // (deemphasis, 50 Hz, 400 Hz) memories
    type Mems = (i16, [i16; 6], [i16; 6]);
    let step = |(md, m50, m400): &mut Mems, x_hi: i16, x_lo: i16| {
        let s50 = hp50_step(m50, deemph_step(x_hi, x_lo, PREEMPH_FAC, md));
        (s50, hp400_step(m400, s50))
    };
    let mems: Mems = (st.mem_deemph, st.mem_sig_out, st.mem_hp400);
    let mut mm = mems;
    let fused = syn_filt_32_then(
        aq,
        M,
        exc,
        q_new,
        &mut hi,
        &mut lo,
        L_SUBFR,
        |n0, yh, yl| {
            for m in 0..B {
                (synth[n0 + m], synth400[n0 + m]) = step(&mut mm, yh[m] as i16, yl[m] as i16);
            }
        },
    );
    if !fused {
        mm = mems;
        for i in 0..L_SUBFR {
            (synth[i], synth400[i]) = step(&mut mm, hi[M + i], lo[M + i]);
        }
    }
    (st.mem_deemph, st.mem_sig_out, st.mem_hp400) = mm;
    st.mem_syn_hi.copy_from_slice(&hi[L_SUBFR..]);
    st.mem_syn_lo.copy_from_slice(&lo[L_SUBFR..]);
}

/// `oversamp_12k8_to_16k` (`AmrWbUp_samp`, `AmrWbInterpol`): 64 samples at 12.8 kHz to 80 at
/// 16 kHz; every fifth output copies an input, the others are 24-tap interpolations.
pub(crate) fn oversamp_12k8_to_16k(
    sig12k8: &[i16; L_SUBFR],
    sig16k: &mut [i16],
    mem: &mut [i16; 2 * L_FILT],
) {
    let mut signal = [0i16; OVERSAMP_IN];
    signal[..2 * L_FILT].copy_from_slice(mem);
    signal[2 * L_FILT..].copy_from_slice(sig12k8);
    let out: &mut [i16; L_SUBFR16K] = (&mut sig16k[..L_SUBFR16K]).try_into().unwrap();
    crate::simd::oversamp_interpolate(&signal, out);
    for m in 0..L_SUBFR16K / 5 {
        out[5 * m] = signal[L_FILT + 4 * m];
    }
    mem.copy_from_slice(&signal[L_SUBFR..L_SUBFR + 2 * L_FILT]);
}

/// `oversamp_12k8_to_16k`'s input: the filter memory, then the subframe.
pub(crate) const OVERSAMP_IN: usize = 2 * L_FILT + L_SUBFR;

/// The interpolated outputs j = 5m + p (p = 1..=4, m < 16) of `oversamp_12k8_to_16k`
/// (`crate::simd::oversamp_interpolate` dispatches; this is its portable body and oracle):
/// `(shl(0x2000 + Σ_{t<24} FIR_UP[24(p-1) + t]·signal[4m + p + t], 2) >> 16`, plain sums as
/// the C. Outputs 5m are left alone. Polyphase: with the input split by index mod 4, each tap
/// of a phase is one pass over 16 contiguous lanes (m).
#[inline(always)]
pub(crate) fn oversamp_interpolate_portable(
    signal: &[i16; OVERSAMP_IN],
    sig16k: &mut [i16; L_SUBFR16K],
) {
    const N: usize = L_SUBFR16K / 5;
    let ph: [[i16; 22]; 4] = std::array::from_fn(|r| std::array::from_fn(|q| signal[4 * q + r]));
    for p in 1..5 {
        let fir = &FIR_UP[(p - 1) * 24..p * 24];
        let mut acc = [0x2000i32; N];
        for (t, &c) in fir.iter().enumerate() {
            let r = p + t; // 1 + d + t
            let w: &[i16; N] = ph[r % 4][r / 4..r / 4 + N].try_into().unwrap();
            for (s, &v) in acc.iter_mut().zip(w) {
                *s = fxp_mac_16by16(v, c, *s);
            }
        }
        for (m, &s) in acc.iter().enumerate() {
            sig16k[5 * m + p] = (shl_int32(s, 2) >> 16) as i16;
        }
    }
}

/// A 31-tap FIR over `x` (30 past samples, then 80 new) into `out`: TS 26.173's `L_mac`
/// chain and `round`. Fast path (exact): while `2·max|x|·Σ|c| < 2^31` no partial sum
/// saturates and the chain is the plain dot product. opencore summed plainly (wrapping on loud
/// input) and, at 7 kHz, pre-added the end taps' samples in 16 bits.
/// `x` ends in one zero of slack: the fast path runs 32 taps (the last coefficient 0), one
/// whole vector width.
#[inline(always)] // into simd::decode's AVX2 copy
fn fir31(x: &[i16; L_FIR + L_SUBFR16K + 1], fir: &[i16; L_FIR + 1], out: &mut [i16; L_SUBFR16K]) {
    let abs_sum: i64 = fir.iter().map(|&c| (c as i64).abs()).sum();
    let max = x.iter().map(|&v| (v as i64).abs()).max().unwrap();
    let fir32: [i16; L_FIR + 2] = std::array::from_fn(|k| if k <= L_FIR { fir[k] } else { 0 });
    if 2 * max * abs_sum < 1 << 31 {
        // round(2l) = clamp16((2l + 2^15) >> 16) = clamp16((l + 2^14) >> 15), |l| < 2^30
        crate::simd::fir32::<L_SUBFR16K, 15>(x, &fir32, out);
        return;
    }
    for (n, o) in out.iter_mut().enumerate() {
        let w = &x[n..n + L_FIR + 1];
        let l = w
            .iter()
            .zip(fir)
            .fold(0, |l, (&a, &c)| mac_16by16_to_int32(l, a, c));
        *o = amr_wb_round(l);
    }
}

/// The 32-tap FIRs' fast path (`crate::simd::fir32` dispatches; this is its portable body
/// and oracle): out[n] = clamp16((Σ_{k<32} c[k]·x[n + k] + 2^(SH-1)) >> SH) with wrapping
/// sums, exact while |Σ| + 2^(SH-1) < 2^31 (`fir31`: round(2l), SH = 15, its callers bound
/// |Σ| below 2^30; `pred_lt4`: round(4l), SH = 14, |Σ| <= 32768·Σ|c| < 2^31 - 2^13). Transposed: the outputs in lanes, one pass per tap.
#[inline(always)]
pub(crate) fn fir32_portable<const NO: usize, const SH: i32>(
    x: &[i16],
    c: &[i16; L_FIR + 2],
    out: &mut [i16; NO],
) {
    let mut acc = [0i32; NO];
    for (k, &c) in c.iter().enumerate() {
        let w: &[i16; NO] = x[k..k + NO].try_into().unwrap();
        for (s, &v) in acc.iter_mut().zip(w) {
            *s = s.wrapping_add(v as i32 * c as i32);
        }
    }
    for (o, &l) in out.iter_mut().zip(&acc) {
        *o = (l.wrapping_add(1 << (SH - 1)) >> SH).clamp(-32768, 32767) as i16;
    }
}

/// `band_pass_6k_7k`: 31-tap FIR on `signal >> 2`, in place.
pub(crate) fn band_pass_6k_7k(signal: &mut [i16; L_SUBFR16K], mem: &mut [i16; L_FIR]) {
    // the table holds taps 0..=29; the filter is symmetric (tap 30 = tap 0)
    let fir: [i16; L_FIR + 1] = std::array::from_fn(|k| FIR_6K_7K[k.min(L_FIR - k)]);
    let mut x = [0i16; L_FIR + L_SUBFR16K + 1];
    x[..L_FIR].copy_from_slice(mem);
    for (d, &s) in x[L_FIR..].iter_mut().zip(signal.iter()) {
        *d = s >> 2;
    }
    fir31(&x, &fir, signal);
    mem.copy_from_slice(&x[L_SUBFR16K..L_SUBFR16K + L_FIR]);
}

/// `low_pass_filt_7k`: 31-tap FIR, in place (23.85 kbit/s).
pub(crate) fn low_pass_filt_7k(signal: &mut [i16; L_SUBFR16K], mem: &mut [i16; L_FIR]) {
    let mut x = [0i16; L_FIR + L_SUBFR16K + 1];
    x[..L_FIR].copy_from_slice(mem);
    x[L_FIR..L_FIR + L_SUBFR16K].copy_from_slice(signal);
    fir31(&x, &FIR_7K, signal);
    mem.copy_from_slice(&x[L_SUBFR16K..L_SUBFR16K + L_FIR]);
}

/// `noise_gen_amrwb(seed) >> 3` for each of `hf` in turn, as 8 interleaved generators: the LCG
/// s' = 31821·s + 13849 (mod 2^16) jumps 8 steps as s' = A8·s + C8, so after the first 8
/// samples each lane steps on its own (no serial multiply chain).
fn noise_block(hf: &mut [i16; L_SUBFR16K], seed: &mut i16) {
    const J: (i16, i16) = {
        let (mut a, mut c, mut k) = (1i16, 0i16, 0);
        while k < 8 {
            (a, c) = (
                a.wrapping_mul(31821),
                c.wrapping_mul(31821).wrapping_add(13849),
            );
            k += 1;
        }
        (a, c)
    };
    let mut lane = [0i16; 8];
    for v in lane.iter_mut() {
        *v = noise_gen_amrwb(seed);
    }
    for (b, blk) in hf.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        if b > 0 {
            for s in lane.iter_mut() {
                *s = s.wrapping_mul(J.0).wrapping_add(J.1);
            }
        }
        for (o, &s) in blk.iter_mut().zip(&lane) {
            *o = s >> 3;
        }
    }
    *seed = lane[7];
}

#[cfg(test)]
#[test]
fn noise_block_is_the_generator() {
    for seed0 in [0i16, 1, -1, 21845, i16::MIN, i16::MAX, 12345] {
        let (mut s, mut t) = (seed0, seed0);
        let mut hf = [0i16; L_SUBFR16K];
        noise_block(&mut hf, &mut s);
        let want: [i16; L_SUBFR16K] = std::array::from_fn(|_| noise_gen_amrwb(&mut t) >> 3);
        assert_eq!((hf, s), (want, t), "seed {seed0}");
    }
}

/// `simd::oversamp_interpolate` (the AVX2 body where available) against its portable body:
/// edge-biased samples, full scale with each phase's tap signs (the sums past the 2^29 clamp,
/// both signs), quiet random; outputs 5m keep the caller's values.
#[cfg(test)]
#[test]
fn oversamp_interpolate_matches_portable() {
    let mut r = crate::testutil::Rng::new(9);
    let mut clamped = [false; 2];
    for k in 0..50_000 {
        let p = 1 + k % 4; // the phase whose tap signs a full-scale input follows
        let sign = if (k / 4) % 2 == 0 { 1 } else { -1 };
        let signal: [i16; OVERSAMP_IN] = std::array::from_fn(|i| match k % 3 {
            0 => r.i16(),
            1 => {
                // aligned for outputs m = 0, 6, 12 of phase p (4m = 0 mod 24)
                let c = FIR_UP[24 * (p - 1) + (i + 24 - p) % 24];
                if (c < 0) == (sign < 0) {
                    i16::MAX
                } else {
                    i16::MIN
                }
            }
            _ => r.i16() >> 6,
        });
        let fill: [i16; L_SUBFR16K] = std::array::from_fn(|_| r.i16());
        let (mut a, mut b) = (fill, fill);
        crate::simd::oversamp_interpolate(&signal, &mut a);
        oversamp_interpolate_portable(&signal, &mut b);
        assert_eq!(a, b, "case {k}");
        // the raw sums past the clamp (not just ±32768 outputs, which near-limit sums give too)
        for q in 1..5 {
            for m in 0..16 {
                let t = (0..24).fold(0x2000i64, |a, t| {
                    a + FIR_UP[24 * (q - 1) + t] as i64 * signal[4 * m + q + t] as i64
                });
                clamped[0] |= t > (1 << 29) + (1 << 20);
                clamped[1] |= t < -(1 << 29) - (1 << 20);
            }
        }
    }
    assert_eq!(
        clamped, [true; 2],
        "sums well past the 2^29 clamp, both signs"
    );
}

/// `hist_terms` (the AVX2 body on AVX2 hosts) and, in builds with the AVX2 copy, its non-AVX2
/// body against the direct sum `acc - 2·Σ c·h` mod 2^32, both orders: full-scale (-32768
/// pairs: `pmaddwd`'s wrap) and random coefficients and history.
#[cfg(test)]
#[test]
fn hist_terms_matches_direct_sum() {
    fn case<const N: usize>(r: &mut crate::testutil::Rng, k: usize) {
        let a: [i16; M16K + 1] = std::array::from_fn(|_| match k % 3 {
            0 => i16::MIN,
            1 => [i16::MIN, i16::MAX][(r.u64() & 1) as usize],
            _ => r.i16(),
        });
        let h: [i16; N] = std::array::from_fn(|_| match k % 3 {
            0 => i16::MIN,
            _ => r.i16(),
        });
        let acc0: [i32; B] = std::array::from_fn(|_| r.u64() as i32);
        let c = hist_coefs::<N>(&a);
        let (mut x, mut y) = (acc0, acc0);
        hist_terms::<N>(&mut x, &c, &h);
        #[cfg(all(target_arch = "x86_64", not(portable)))]
        hist_terms_portable::<N>(&mut y, &c, &h); // the AVX2 copy's fallback and oracle
        #[cfg(not(all(target_arch = "x86_64", not(portable))))]
        hist_terms::<N>(&mut y, &c, &h);
        let want: [i32; B] = std::array::from_fn(|i| {
            let d: i64 = (i..N).map(|j| a[N + i - j] as i64 * h[j] as i64).sum();
            (acc0[i] as i64 - 2 * d) as i32
        });
        assert_eq!((x, y), (want, want), "order {N} case {k}");
    }
    let mut r = crate::testutil::Rng::new(9);
    for k in 0..20_000 {
        case::<M>(&mut r, k);
        case::<M16K>(&mut r, k);
    }
}

/// `simd::fir32` (the AVX2 body where available) against its portable body on inputs up to
/// the fast path's bound `2·max|x|·Σ|c| < 2^31` (full-range taps, then x scaled to it).
#[cfg(test)]
#[test]
fn fir32_matches_portable() {
    let mut r = crate::testutil::Rng::new(8);
    for k in 0..20_000 {
        let c: [i16; L_FIR + 2] = std::array::from_fn(|i| match (k % 4, i) {
            (_, 31) => 0,
            (0, _) => [i16::MIN, i16::MAX][(r.u64() & 1) as usize],
            _ => r.i16() >> (r.u64() % 8),
        });
        let abs_sum: i64 = c.iter().map(|&v| (v as i64).abs()).sum();
        let lim = (((1i64 << 30) - 1) / abs_sum.max(1)).min(32768) as i32;
        // k % 3 == 0: x[n + k] = ±lim with c[k]'s sign, so the sums reach the bound (the
        // rounding's saturation edge); else random signs, then scaled random values
        let s = if r.u64() & 1 == 0 { 1 } else { -1 };
        let x: [i16; L_FIR + L_SUBFR16K + 1] = std::array::from_fn(|i| match k % 3 {
            0 => (s * (lim - 1) * if c[i % 32] < 0 { -1 } else { 1 }) as i16,
            1 => [-lim, lim - 1][(r.u64() & 1) as usize] as i16,
            _ => (r.i16() as i32 * lim / 32768) as i16,
        });
        let max = x.iter().map(|&v| (v as i64).abs()).max().unwrap();
        assert!(
            2 * max * abs_sum < 1 << 31,
            "case {k}: outside the fast path"
        );
        let (mut a, mut b) = ([0i16; L_SUBFR16K], [0i16; L_SUBFR16K]);
        crate::simd::fir32::<L_SUBFR16K, 15>(&x, &c, &mut a);
        fir32_portable::<L_SUBFR16K, 15>(&x, &c, &mut b);
        let want: [i16; L_SUBFR16K] = std::array::from_fn(|n| {
            let l = (0..32).fold(0i32, |s, k| s + c[k] as i32 * x[n + k] as i32);
            amr_wb_round(l.wrapping_shl(1))
        });
        assert_eq!(b, want, "case {k}: the portable rounding");
        // pred_lt4's instantiations: 16 and 32 outputs, round(4l), on its rows at full
        // scale (x sign-aligned to the row every other case: |Σ| up to 32768·Σ|c|)
        let c: &[i16; 32] = crate::tables::INTER4_2[(k % 4) * 32..][..32]
            .try_into()
            .unwrap();
        let x: [i16; 80] = std::array::from_fn(|i| match (k / 4) % 2 {
            0 if c[i % 32] < 0 => [i16::MIN, i16::MAX][(k / 8) % 2],
            0 => [i16::MAX, i16::MIN][(k / 8) % 2],
            _ => r.i16(),
        });
        let want = |n: usize| {
            let d = (0..32).fold(0i64, |s, j| s + c[j] as i64 * x[n + j] as i64);
            ((d + (1 << 13)) >> 14).clamp(-32768, 32767) as i16
        };
        let (mut a16, mut b16) = ([0i16; 16], [0i16; 16]);
        crate::simd::fir32::<16, 14>(&x[k % 33..], c, &mut a16);
        fir32_portable::<16, 14>(&x[k % 33..], c, &mut b16);
        assert_eq!(a16, b16, "case {k}: 16 outputs");
        assert_eq!(
            b16,
            std::array::from_fn(|n| want(n + k % 33)),
            "case {k}: 16, i64"
        );
        let (mut a32, mut b32) = ([0i16; 32], [0i16; 32]);
        crate::simd::fir32::<32, 14>(&x[k % 17..], c, &mut a32);
        fir32_portable::<32, 14>(&x[k % 17..], c, &mut b32);
        assert_eq!(a32, b32, "case {k}: 32 outputs");
        assert_eq!(
            b32,
            std::array::from_fn(|n| want(n + k % 17)),
            "case {k}: 32, i64"
        );
        assert_eq!(a, b, "case {k}");
    }
}

/// The high-band gain's energy and neighbour correlation of `synth`: the C's chains
/// `L_mac(1, s[0], s[0])`, then per i >= 1 `L_mac(l, s[i], s[i])` and `L_mac(l2, s[i], s[i-1])`
/// (from 1). The energy's terms are >= 0: it is min(1 + Σ 2·s², MAX_32). Below MAX_32 no
/// partial sum of the correlation saturates either (|2·s[i]·s[i-1]| <= s[i]² + s[i-1]²), so it
/// is a plain sum; past it, the chain.
fn tilt_energies(synth: &[i16; L_SUBFR]) -> (i32, i32) {
    let e: u64 = synth.iter().map(|&v| (v as i32 * v as i32) as u64).sum();
    if 2 * e < MAX_32 as u64 {
        let c = synth
            .windows(2)
            .map(|w| w[0] as i32 * w[1] as i32)
            .sum::<i32>();
        ((1 + 2 * e) as i32, 1 + 2 * c)
    } else {
        let l2 = (1..L_SUBFR).fold(1, |l2, i| mac_16by16_to_int32(l2, synth[i], synth[i - 1]));
        (MAX_32, l2)
    }
}

#[cfg(test)]
#[test]
fn tilt_energies_match_the_chains() {
    let mut r = crate::testutil::Rng::new(7);
    for k in 0..20_000 {
        // quiet to full scale: the shift; k % 3 == 0 pins samples to the extremes
        let shift = (r.u64() % 12) as u32;
        let s: [i16; L_SUBFR] = std::array::from_fn(|_| match (k % 3, r.u64() % 4) {
            (0, 0) => i16::MIN,
            (0, 1) => i16::MAX,
            _ => r.i16() >> shift,
        });
        let mut l = mac_16by16_to_int32(1, s[0], s[0]);
        let mut l2 = 1;
        for i in 1..L_SUBFR {
            l = mac_16by16_to_int32(l, s[i], s[i]);
            l2 = mac_16by16_to_int32(l2, s[i], s[i - 1]);
        }
        assert_eq!(tilt_energies(&s), (l, l2), "case {k}");
    }
}

/// `synthesis_amr_wb`: one subframe from the excitation `exc` (12.8 kHz, modified in place as
/// the C does) to 80 samples at 16 kHz in `synth16k`.
#[allow(clippy::too_many_arguments)] // the C's signature
#[inline(always)] // into simd::decode's AVX2 copy
pub(crate) fn synthesis_amr_wb(
    aq: &[i16],
    exc: &mut [i16],
    q_new: i16,
    synth16k: &mut [i16],
    prms: i16,
    hf_isf: &mut [i16; M16K],
    nb_bits: i16,
    new_dtx_state: i16,
    st: &mut SynthState,
    vad_hist: i16,
    bfi: bool,
) {
    let mut synth = [0i16; L_SUBFR];
    let mut hf = [0i16; L_SUBFR16K];
    let mut synth400 = [0i16; L_SUBFR];
    lf_synthesis(aq, exc, q_new, &mut synth, &mut synth400, st);
    crate::stages::mark(crate::stages::D_LF);
    oversamp_12k8_to_16k(&synth, synth16k, &mut st.mem_oversamp);
    crate::stages::mark(crate::stages::D_OVERSAMP);

    // high band: white noise scaled to the excitation energy
    noise_block(&mut hf, &mut st.seed2);
    for v in exc[..L_SUBFR].iter_mut() {
        *v = crate::excitation::shr3_round(*v);
    }
    let q_new = q_new.wrapping_sub(3);
    let (mut exp_ener, mut exp) = (0i16, 0i16);
    let ener = extract_h(dot_product12(
        &exc[..L_SUBFR],
        &exc[..L_SUBFR],
        &mut exp_ener,
    ));
    exp_ener = exp_ener.wrapping_sub(q_new.wrapping_shl(1));
    let mut tmp = extract_h(dot_product12(&hf, &hf, &mut exp));
    if tmp > ener {
        tmp >>= 1;
        exp += 1;
    }
    let mut l = l_deposit_h(div_16by16(tmp, ener));
    exp = exp.wrapping_sub(exp_ener);
    one_ov_sqrt_norm(&mut l, &mut exp);
    let l = shl_int32(l, exp.wrapping_add(1));
    let tmp = (l >> 16) as i16;
    for v in hf.iter_mut() {
        *v = (fxp_mul_16by16(*v, tmp) >> 15) as i16;
    }

    // tilt of the 12.8 kHz synthesis above 400 Hz sets the high-band gain
    let (l, l2) = tilt_energies(&synth400);
    let exp = normalize_amr_wb(l);
    let ener = (l.wrapping_shl(exp as u32) >> 16) as i16;
    let tmp = (l2.wrapping_shl(exp as u32) >> 16) as i16;
    let fac = if tmp > 0 { div_16by16(tmp, ener) } else { 0 };
    let gain1 = 32767 - fac;
    let gain2 = shl_int16(mult_int16(gain1, 20480), 1);
    let mut tmp = if vad_hist > 0 {
        gain2.wrapping_sub(1)
    } else {
        gain1.wrapping_sub(1)
    };
    if tmp != 0 {
        tmp = tmp.wrapping_add(1);
    }
    if tmp < 3277 {
        tmp = 3277;
    }
    if nb_bits >= NBBITS_24K && !bfi {
        let g = HP_GAIN[prms as usize];
        for v in hf.iter_mut() {
            *v = mult_int16(*v, g).wrapping_shl(1);
        }
    } else {
        for v in hf.iter_mut() {
            *v = mult_int16(*v, tmp);
        }
    }

    crate::stages::mark(crate::stages::D_HF_GAIN);
    let mut ap = [0i16; M16K + 1];
    if nb_bits <= NBBITS_7K && new_dtx_state == SPEECH {
        let mut hf_a = [0i16; M16K + 1];
        isf_extrapolation(hf_isf);
        isp_az(hf_isf, &mut hf_a, false);
        weight_amrwb_lpc(&hf_a, &mut ap, 29491);
        wb_syn_filt(&ap, &mut hf, &mut st.mem_syn_hf);
    } else {
        weight_amrwb_lpc(&aq[..M + 1], &mut ap[..M + 1], 19661);
        wb_syn_filt(&ap[..M + 1], &mut hf, &mut st.mem_syn_hf[M16K - M..]);
    }
    crate::stages::mark(crate::stages::D_HF_SYN);
    band_pass_6k_7k(&mut hf, &mut st.mem_hf);
    if nb_bits >= NBBITS_24K {
        low_pass_filt_7k(&mut hf, &mut st.mem_hf3);
    }
    for (s, &h) in synth16k[..L_SUBFR16K].iter_mut().zip(&hf) {
        *s = add_int16(*s, h);
    }
    crate::stages::mark(crate::stages::D_HF_FIR);
}
