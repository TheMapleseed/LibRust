//! Binary128 evaluations on top of the `127`-bit [`Fp128`](super::Fp128) engine.
//!
//! Inputs that are already IEEE binary128 round-trip exactly. Transcendental results
//! are the engine value rounded once to `113` significand bits.

use core::cmp::Ordering;
use core::ffi::c_int;

use crate::math::{RoundMode, fp_invalid_f64, raise_inexact_f32, raise_inexact_f64};

use super::{
    C_LN2, C_LN10, C_LOG2E, C_LOG10E, C_PI, Fp128, HALF, Kind, ONE, ZERO, add, atan, atan2, cbrt,
    ceil, cmp, div, emit_binary128, exp, expm1, floor, log1p, log2, mul, pow, remquo, round_away,
    round_even, scalbn, sqrt, sqrt_raw, sub, trunc,
};

/// Domain error: quiet NaN, `FE_INVALID`, and `errno = EDOM`.
///
/// Same helper as [`super::domain_error`], so `sqrt`/`powr`/`rootn` cannot drift
/// from `acos`/`sin`/`log`.
fn domain_error() -> Fp128 {
    super::domain_error()
}

/// `sqrt` rounded directly to binary128 (avoids a second rounding of the raw root).
pub fn sqrt_binary128(x: Fp128, mode: RoundMode) -> u128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x.to_binary128(mode),
        Kind::Inf => {
            if x.neg {
                domain_error().to_binary128(mode)
            } else {
                x.to_binary128(mode)
            }
        }
        Kind::Normal => {
            if x.neg {
                return domain_error().to_binary128(mode);
            }
            let (q, out_exp, rem_nz) = sqrt_raw(x);
            emit_binary128(out_exp, false, q, out_exp - 127, rem_nz, mode, true)
        }
    }
}

/// Fused multiply-add rounded directly to binary128.
pub fn fma_binary128(a: Fp128, b: Fp128, c: Fp128, mode: RoundMode) -> u128 {
    if let Some(bits) = fma_special(a, b, c, mode) {
        return bits;
    }
    match fma_wide(a, b, c, mode) {
        FmaWide::Zero { neg } => Fp128::zero(neg).to_binary128(mode),
        FmaWide::Finite {
            neg,
            exp,
            mant,
            sticky,
            force_inexact,
            opposite_sticky,
        } => {
            let bits = emit_binary128(exp, neg, mant, exp - 126, sticky, mode, true);
            if force_inexact {
                fma_signal_forced_inexact_f128(bits);
            } else if opposite_sticky {
                fma_f128_opposite_sticky_before_rounding_uf(bits);
            }
            bits
        }
    }
}

/// Before-rounding UF when opposite sticky left an exact binary128 min_normal.
/// Biased exp 1 with a non-zero fraction is still in the normal range.
#[inline(never)]
fn fma_f128_opposite_sticky_before_rounding_uf(bits: u128) {
    if cfg!(target_arch = "x86_64") {
        return;
    }
    let neg = (bits >> 127) != 0;
    let exp = (bits >> 112) & 0x7fff;
    let frac = bits & ((1u128 << 112) - 1);
    if exp == 1 && frac == 0 {
        crate::math::raise_underflow_inexact_f64_no_errno(neg);
    }
}

/// Pack a wide 127-bit significand once into `long double` (x87 / binary128).
fn emit_ldbl(
    msb_exp: i32,
    neg: bool,
    mant: u128,
    exp2: i32,
    sticky: bool,
    mode: RoundMode,
) -> crate::ldbl::LongDouble {
    let (val, range_err, inexact) = crate::ldbl::pack_ldbl_mode(neg, mant, exp2, sticky, mode);
    if range_err {
        if val.is_inf {
            super::overflow_error(neg);
        } else if !val.is_zero && msb_exp > 0 {
            // Directed saturation to ±max: OF without errno.
            crate::math::raise_overflow_inexact_f64_no_errno(neg);
        } else {
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = crate::math::fp_underflow_f64(neg);
        }
    } else if inexact {
        raise_inexact_f64();
    }
    val
}

/// Exact `a*b+c` with `_Float128` operands, rounded **once** to `long double`.
///
/// Used by x86_64 `f64xfmaf128` so the result is not double-rounded through
/// binary128 before the x87 pack.
pub fn fma_to_ldbl(a: Fp128, b: Fp128, c: Fp128, mode: RoundMode) -> crate::ldbl::LongDouble {
    // Zero×finite + c: narrow `c` once to ldbl with inexact signaling (a binary128
    // intermediate would hide bits that x87 must round away).
    if a.kind != Kind::Nan
        && b.kind != Kind::Nan
        && c.kind != Kind::Nan
        && (a.kind == Kind::Zero || b.kind == Kind::Zero)
        && a.kind != Kind::Inf
        && b.kind != Kind::Inf
    {
        if c.kind == Kind::Zero {
            let sp = a.neg ^ b.neg;
            let zneg = if sp == c.neg {
                sp
            } else {
                mode == RoundMode::Downward
            };
            return crate::ldbl::LongDouble::zero(zneg);
        }
        return c.to_ldbl_mode(mode, true);
    }
    if let Some(bits) = fma_special(a, b, c, mode) {
        return Fp128::from_binary128(bits).to_ldbl_mode(mode, false);
    }
    match fma_wide(a, b, c, mode) {
        FmaWide::Zero { neg } => crate::ldbl::LongDouble::zero(neg),
        FmaWide::Finite {
            neg,
            exp,
            mant,
            sticky,
            force_inexact,
            opposite_sticky,
        } => {
            let val = emit_ldbl(exp, neg, mant, exp - 126, sticky, mode);
            if force_inexact {
                fma_signal_forced_inexact_ldbl(&val);
            } else if opposite_sticky && fma_ldbl_before_rounding_min_normal_uf(&val) {
                // Sticky packing of min_normal only raised IX; exact sum was tiny.
                crate::math::raise_underflow_inexact_f64_no_errno(val.neg);
            }
            val
        }
    }
}

/// Exact `a+b` with `_Float128` operands, rounded once to `long double`.
pub fn add_to_ldbl(a: Fp128, b: Fp128, mode: RoundMode) -> crate::ldbl::LongDouble {
    if a.kind == Kind::Nan {
        return a.to_ldbl_mode(mode, false);
    }
    if b.kind == Kind::Nan {
        return b.to_ldbl_mode(mode, false);
    }
    if a.kind == Kind::Inf && b.kind == Kind::Inf {
        return if a.neg == b.neg {
            a.to_ldbl_mode(mode, false)
        } else {
            domain_error().to_ldbl_mode(mode, false)
        };
    }
    if a.kind == Kind::Inf {
        return a.to_ldbl_mode(mode, false);
    }
    if b.kind == Kind::Inf {
        return b.to_ldbl_mode(mode, false);
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        let neg = if a.neg == b.neg {
            a.neg
        } else {
            mode == RoundMode::Downward
        };
        return crate::ldbl::LongDouble::zero(neg);
    }
    if a.kind == Kind::Zero {
        return b.to_ldbl_mode(mode, false);
    }
    if b.kind == Kind::Zero {
        return a.to_ldbl_mode(mode, false);
    }

    let (hi, lo) = if super::cmp_abs(a, b) != Ordering::Less {
        (a, b)
    } else {
        (b, a)
    };
    let diff = hi.exp - lo.exp;
    // Threshold vs x87 64-bit precision (not binary128's 113): keep sticky so
    // halfway packs round correctly.
    if diff > 70 {
        if hi.neg == lo.neg {
            return emit_ldbl(hi.exp, hi.neg, hi.mant, hi.exp - 126, true, mode);
        }
        let toward_zero = matches!(mode, RoundMode::TowardZero)
            || (mode == RoundMode::Downward && !hi.neg)
            || (mode == RoundMode::Upward && hi.neg);
        let r = if toward_zero {
            super::nudge_toward_zero(hi)
        } else {
            hi
        };
        let val = r.to_ldbl_mode(mode, false);
        if fma_ldbl_before_rounding_min_normal_uf(&val) {
            crate::math::raise_underflow_inexact_f64_no_errno(val.neg);
        } else {
            raise_inexact_f64();
        }
        return val;
    }

    let d = diff as u32;
    let hi_hi = hi.mant;
    let (lo_hi, lo_lo, extra_sticky) = if d == 0 {
        (lo.mant, 0u128, false)
    } else if d < 128 {
        (lo.mant >> d, lo.mant << (128 - d), false)
    } else {
        let s = d - 128;
        let stk = s > 0 && (lo.mant & ((1u128 << s) - 1)) != 0;
        (0u128, lo.mant >> s, stk)
    };

    let (res_neg, mut r_hi, mut r_lo, mut sticky) = if hi.neg == lo.neg {
        (hi.neg, hi_hi + lo_hi, lo_lo, extra_sticky)
    } else {
        if d == 0 && hi_hi == lo_hi && lo_lo == 0 && !extra_sticky {
            return crate::ldbl::LongDouble::zero(mode == RoundMode::Downward);
        }
        let (dl, b1) = 0u128.overflowing_sub(lo_lo);
        let (dl2, b2) = dl.overflowing_sub(u128::from(extra_sticky));
        let dh = hi_hi - lo_hi - u128::from(b1 || b2);
        (hi.neg, dh, dl2, extra_sticky)
    };

    let mut exp = hi.exp;
    if r_hi == 0 && r_lo == 0 {
        if sticky {
            return emit_ldbl(exp - 384 + 126, res_neg, 1u128 << 126, exp - 384, true, mode);
        }
        return crate::ldbl::LongDouble::zero(mode == RoundMode::Downward);
    }
    if r_hi == 0 {
        r_hi = r_lo;
        r_lo = 0;
        exp -= 128;
    }
    let lz = r_hi.leading_zeros() as i32;
    if lz == 0 {
        if (r_lo & 1) != 0 {
            sticky = true;
        }
        r_lo = (r_lo >> 1) | (r_hi << 127);
        r_hi >>= 1;
        exp += 1;
    } else if lz > 1 {
        let sh = (lz - 1) as u32;
        r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
        r_lo <<= sh;
        exp -= sh as i32;
    }
    let sticky = sticky || r_lo != 0;
    emit_ldbl(exp, res_neg, r_hi, exp - 126, sticky, mode)
}

/// Exact `a-b`, rounded once to `long double`.
#[inline]
pub fn sub_to_ldbl(a: Fp128, b: Fp128, mode: RoundMode) -> crate::ldbl::LongDouble {
    add_to_ldbl(a, b.neg(), mode)
}

/// Exact `a*b`, rounded once to `long double`.
pub fn mul_to_ldbl(a: Fp128, b: Fp128, mode: RoundMode) -> crate::ldbl::LongDouble {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false).to_ldbl_mode(mode, false);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Inf && b.kind == Kind::Zero)
        || (b.kind == Kind::Inf && a.kind == Kind::Zero)
    {
        return domain_error().to_ldbl_mode(mode, false);
    }
    if a.kind == Kind::Inf || b.kind == Kind::Inf {
        return Fp128::inf(neg).to_ldbl_mode(mode, false);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Zero {
        return crate::ldbl::LongDouble::zero(neg);
    }
    // ±1 is an exact scale: preserve the other operand (avoid a 256-bit product
    // sticky that would spuriously under/overflow). Signal inexact when the
    // destination format cannot hold every source bit (f128 → x87).
    let is_one = |x: Fp128| x.kind == Kind::Normal && x.exp == 0 && x.mant == (1u128 << 126);
    if is_one(a) {
        return Fp128::from_parts(neg, b.exp, b.mant).to_ldbl_mode(mode, true);
    }
    if is_one(b) {
        return Fp128::from_parts(neg, a.exp, a.mant).to_ldbl_mode(mode, true);
    }
    let (hi, lo) = super::mul_u128(a.mant, b.mant);
    let mut exp = a.exp + b.exp;
    let (mant, sticky) = if (hi >> 125) != 0 {
        exp += 1;
        let m = (hi << 1) | (lo >> 127);
        let s = (lo & ((1u128 << 127) - 1)) != 0;
        (m, s)
    } else {
        let m = (hi << 2) | (lo >> 126);
        let s = (lo & ((1u128 << 126) - 1)) != 0;
        (m, s)
    };
    emit_ldbl(exp, neg, mant, exp - 126, sticky, mode)
}

/// Exact `a/b`, rounded once to `long double`.
pub fn div_to_ldbl(a: Fp128, b: Fp128, mode: RoundMode) -> crate::ldbl::LongDouble {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false).to_ldbl_mode(mode, false);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Zero && b.kind == Kind::Zero)
        || (a.kind == Kind::Inf && b.kind == Kind::Inf)
    {
        return domain_error().to_ldbl_mode(mode, false);
    }
    if b.kind == Kind::Zero {
        // 0/0 already handled above. ±Inf/±0 is ±Inf with no exception.
        // Finite/±0 raises DIVBYZERO + ERANGE.
        if a.kind == Kind::Inf {
            return Fp128::inf(neg).to_ldbl_mode(mode, false);
        }
        return super::pole_error(neg).to_ldbl_mode(mode, false);
    }
    if a.kind == Kind::Inf {
        return Fp128::inf(neg).to_ldbl_mode(mode, false);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Inf {
        return crate::ldbl::LongDouble::zero(neg);
    }
    // Reuse Fp128 div then pack once — quotient already carries sticky via
    // inexact from the soft div; pack with signal_inexact from the residual.
    let q = super::div(a, b);
    q.to_ldbl_mode(mode, true)
}

/// IEC 60559 narrowing FMA: exact `a*b+c`, rounded once to binary64.
pub fn fma_narrow_f64(a: Fp128, b: Fp128, c: Fp128, mode: RoundMode) -> f64 {
    if let Some(bits) = fma_special(a, b, c, mode) {
        return crate::math::fp128_narrow_f64_mode(Fp128::from_binary128(bits), false, mode);
    }
    match fma_wide(a, b, c, mode) {
        FmaWide::Zero { neg } => {
            crate::math::fp128_narrow_f64_mode(Fp128::zero(neg), false, mode)
        }
        FmaWide::Finite {
            neg,
            exp,
            mant,
            sticky,
            force_inexact,
            opposite_sticky,
        } => {
            let wide = Fp128::from_parts(neg, exp, mant);
            // Opposite tiny sticky exactly at a binary64 midpoint: sticky packing
            // rounds away, but the exact sum is below the tie and must tip toward
            // zero (glibc `fma(0x1.0000002p+0, 0xf.fffffep-4, -0x1p-300)`).
            if sticky
                && opposite_sticky
                && !force_inexact
                && matches!(mode, RoundMode::ToNearest)
                && fma_narrow_f64_at_midpoint(wide)
            {
                let y = crate::math::fp128_narrow_f64_mode(wide, false, mode);
                if y != 0.0 && !y.is_nan() && !y.is_infinite() {
                    raise_inexact_f64();
                    return crate::math::nextafter(y, 0.0);
                }
            }
            let r = crate::math::fp128_narrow_f64_mode(wide, sticky, mode);
            if force_inexact {
                fma_signal_forced_inexact_f64(r);
            } else if opposite_sticky
                && !cfg!(target_arch = "x86_64")
                && r.is_finite()
                && r.abs() == f64::MIN_POSITIVE
            {
                crate::math::raise_underflow_inexact_f64_no_errno(r.is_sign_negative());
            }
            r
        }
    }
}

/// Next f64 toward zero without raising FE_UNDERFLOW / FE_INEXACT (midpoint probe).
#[inline]
fn silent_nextafter_toward_zero_f64(y: f64) -> f64 {
    if y == 0.0 || !y.is_finite() {
        return y;
    }
    let bits = y.to_bits();
    let sign = bits & (1u64 << 63);
    let mag = bits & !(1u64 << 63);
    f64::from_bits(sign | (mag - 1))
}

/// True when `wide` is exactly the midpoint between its ToNearest binary64
/// value and the next value toward zero.
fn fma_narrow_f64_at_midpoint(wide: Fp128) -> bool {
    let y = crate::math::fp128_narrow_f64_mode(wide, false, RoundMode::ToNearest);
    if y == 0.0 || y.is_nan() || y.is_infinite() {
        return false;
    }
    // Must not call `nextafter`: stepping min_normal→subnormal raises UF even
    // when the probe ultimately rejects the tip (spurious flags on exact mins).
    let lo = silent_nextafter_toward_zero_f64(y);
    let sum = super::add(Fp128::from_f64(y), Fp128::from_f64(lo));
    let twice = super::mul(wide, super::TWO);
    matches!(super::cmp(twice, sum), Some(Ordering::Equal))
}

/// IEC 60559 narrowing FMA: exact `a*b+c`, rounded once to binary32.
pub fn fma_narrow_f32(a: Fp128, b: Fp128, c: Fp128, mode: RoundMode) -> f32 {
    if let Some(bits) = fma_special(a, b, c, mode) {
        return crate::math::fp128_narrow_f32_mode(Fp128::from_binary128(bits), false, mode);
    }
    match fma_wide(a, b, c, mode) {
        FmaWide::Zero { neg } => {
            crate::math::fp128_narrow_f32_mode(Fp128::zero(neg), false, mode)
        }
        FmaWide::Finite {
            neg,
            exp,
            mant,
            sticky,
            force_inexact,
            opposite_sticky,
        } => {
            let r = crate::math::fp128_narrow_f32_mode(
                Fp128::from_parts(neg, exp, mant),
                sticky,
                mode,
            );
            if force_inexact {
                fma_signal_forced_inexact_f32(r);
            } else if opposite_sticky
                && !cfg!(target_arch = "x86_64")
                && r.is_finite()
                && r.abs() == f32::MIN_POSITIVE
            {
                crate::math::raise_underflow_inexact_f32_no_errno(r.is_sign_negative());
            }
            r
        }
    }
}

/// Unrounded wide FMA significand (MSB at bit 126) plus sticky below.
enum FmaWide {
    Zero { neg: bool },
    Finite {
        neg: bool,
        exp: i32,
        mant: u128,
        sticky: bool,
        /// Away-from-zero opposite-tiny: keep `mant` exact (sticky would round
        /// away) but still signal inexact; UF only if the packed result stays
        /// subnormal (x87 may graduate the same value to `min_normal`).
        force_inexact: bool,
        /// Sticky residue came from an opposite-sign addend (exact sum lies
        /// toward zero from `mant`). Same-sign sticky must not tip midpoints.
        opposite_sticky: bool,
    },
}

/// Signal inexact for an away-mode sticky-only FMA whose significand was kept
/// exact. Raise underflow when the delivered value is still subnormal, or — on
/// before-rounding targets — when it is a min_normal that an opposite sticky
/// pulled below the normal threshold in the exact sum.
fn fma_signal_forced_inexact_ldbl(val: &crate::ldbl::LongDouble) {
    if val.is_nan || val.is_inf {
        return;
    }
    let mb = crate::ldbl::MANT_BITS;
    let sub = !val.is_zero && val.sig < (1u128 << (mb - 1));
    if sub {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = crate::math::fp_underflow_f64(val.neg);
    } else if fma_ldbl_before_rounding_min_normal_uf(val) {
        crate::math::raise_underflow_inexact_f64_no_errno(val.neg);
    } else {
        raise_inexact_f64();
    }
}

/// Opposite sticky kept an exact min_normal: exact |sum| < min_normal, so
/// before-rounding (AArch64) raises UF even though the delivered value is normal.
/// Other normals in the min binade (`sig >` implicit-1) are not tiny.
#[inline]
fn fma_ldbl_before_rounding_min_normal_uf(val: &crate::ldbl::LongDouble) -> bool {
    if cfg!(target_arch = "x86_64") || val.is_zero || val.is_nan || val.is_inf {
        return false;
    }
    let mb = crate::ldbl::MANT_BITS;
    let min_exp2 = -16_382 - (mb as i32 - 1);
    val.exp2 == min_exp2 && val.sig == (1u128 << (mb - 1))
}

fn fma_signal_forced_inexact_f128(bits: u128) {
    let neg = (bits >> 127) != 0;
    let exp = (bits >> 112) & 0x7fff;
    let frac = bits & ((1u128 << 112) - 1);
    if exp == 0 && frac != 0 {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = crate::math::fp_underflow_f64(neg);
    } else if !cfg!(target_arch = "x86_64") && exp == 1 && frac == 0 {
        // Exact min normal binary128: opposite sticky ⇒ before-rounding UF.
        crate::math::raise_underflow_inexact_f64_no_errno(neg);
    } else {
        raise_inexact_f64();
    }
}

fn fma_signal_forced_inexact_f64(r: f64) {
    if r.is_nan() || r.is_infinite() {
        return;
    }
    if r.is_subnormal() {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = crate::math::fp_underflow_f64(r.is_sign_negative());
    } else if !cfg!(target_arch = "x86_64") && r.abs() == f64::MIN_POSITIVE {
        crate::math::raise_underflow_inexact_f64_no_errno(r.is_sign_negative());
    } else {
        raise_inexact_f64();
    }
}

fn fma_signal_forced_inexact_f32(r: f32) {
    if r.is_nan() || r.is_infinite() {
        return;
    }
    if r.is_subnormal() {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = crate::math::fp_underflow_f32(r.is_sign_negative());
    } else if !cfg!(target_arch = "x86_64") && r.abs() == f32::MIN_POSITIVE {
        crate::math::raise_underflow_inexact_f32_no_errno(r.is_sign_negative());
    } else {
        raise_inexact_f32();
    }
}

/// Addition rounded directly to binary128 under `mode` (sticky preserved for
/// directed rounding when the addend is far below 1 ULP).
pub fn add_binary128(a: Fp128, b: Fp128, mode: RoundMode) -> u128 {
    if a.kind == Kind::Nan {
        return a.to_binary128(mode);
    }
    if b.kind == Kind::Nan {
        return b.to_binary128(mode);
    }
    if a.kind == Kind::Inf && b.kind == Kind::Inf {
        if a.neg == b.neg {
            return a.to_binary128(mode);
        }
        return domain_error().to_binary128(mode);
    }
    if a.kind == Kind::Inf {
        return a.to_binary128(mode);
    }
    if b.kind == Kind::Inf {
        return b.to_binary128(mode);
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        let neg = if a.neg == b.neg {
            a.neg
        } else {
            mode == RoundMode::Downward
        };
        return Fp128::zero(neg).to_binary128(mode);
    }
    if a.kind == Kind::Zero {
        return b.to_binary128(mode);
    }
    if b.kind == Kind::Zero {
        return a.to_binary128(mode);
    }

    let (hi, lo) = if super::cmp_abs(a, b) != Ordering::Less {
        (a, b)
    } else {
        (b, a)
    };
    let diff = hi.exp - lo.exp;
    if diff > 132 {
        // Tiny addend cannot change a 113-bit significand under round-to-nearest,
        // but directed modes still need a correct next value / sticky.
        if hi.neg == lo.neg {
            return emit_binary128(hi.exp, hi.neg, hi.mant, hi.exp - 126, true, mode, true);
        }
        // Opposite signs: infinite-precision sum is strictly between `hi` and
        // `nexttoward(hi, 0)`. Pick the already-rounded float, then raise inexact
        // (do not re-sticky-pack — that would push Downward+neg past `hi`).
        let toward_zero = matches!(mode, RoundMode::TowardZero)
            || (mode == RoundMode::Downward && !hi.neg)
            || (mode == RoundMode::Upward && hi.neg);
        let r = if toward_zero {
            super::nudge_toward_zero(hi)
        } else {
            hi
        };
        let bits = r.to_binary128(mode);
        // Opposite tiny: exact |sum| < |hi|. Before-rounding UF at exact min_normal.
        let exp = (bits >> 112) & 0x7fff;
        let frac = bits & ((1u128 << 112) - 1);
        if !cfg!(target_arch = "x86_64") && exp == 1 && frac == 0 {
            crate::math::raise_underflow_inexact_f64_no_errno(r.neg);
        } else {
            raise_inexact_f64();
        }
        return bits;
    }

    let d = diff as u32;
    let hi_hi = hi.mant;
    let (lo_hi, lo_lo, extra_sticky) = if d == 0 {
        (lo.mant, 0u128, false)
    } else if d < 128 {
        (lo.mant >> d, lo.mant << (128 - d), false)
    } else {
        let s = d - 128;
        let stk = s > 0 && (lo.mant & ((1u128 << s) - 1)) != 0;
        (0u128, lo.mant >> s, stk)
    };

    let (res_neg, mut r_hi, mut r_lo, mut sticky) = if hi.neg == lo.neg {
        (hi.neg, hi_hi + lo_hi, lo_lo, extra_sticky)
    } else {
        if d == 0 && hi_hi == lo_hi && lo_lo == 0 && !extra_sticky {
            return Fp128::zero(mode == RoundMode::Downward).to_binary128(mode);
        }
        let (dl, b1) = 0u128.overflowing_sub(lo_lo);
        let (dl2, b2) = dl.overflowing_sub(u128::from(extra_sticky));
        let dh = hi_hi - lo_hi - u128::from(b1 || b2);
        (hi.neg, dh, dl2, extra_sticky)
    };

    let mut exp = hi.exp;
    if r_hi == 0 && r_lo == 0 {
        if sticky {
            return emit_binary128(exp - 384 + 126, res_neg, 1u128 << 126, exp - 384, true, mode, true);
        }
        return Fp128::zero(mode == RoundMode::Downward).to_binary128(mode);
    }
    if r_hi == 0 {
        r_hi = r_lo;
        r_lo = 0;
        exp -= 128;
    }
    let lz = r_hi.leading_zeros() as i32;
    if lz == 0 {
        if (r_lo & 1) != 0 {
            sticky = true;
        }
        r_lo = (r_lo >> 1) | (r_hi << 127);
        r_hi >>= 1;
        exp += 1;
    } else if lz > 1 {
        let sh = (lz - 1) as u32;
        r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
        r_lo <<= sh;
        exp -= sh as i32;
    }
    let sticky = sticky || r_lo != 0;
    emit_binary128(exp, res_neg, r_hi, exp - 126, sticky, mode, true)
}

/// Subtraction rounded directly to binary128 under `mode`.
#[inline]
pub fn sub_binary128(a: Fp128, b: Fp128, mode: RoundMode) -> u128 {
    add_binary128(a, b.neg(), mode)
}

/// Multiplication rounded directly to binary128 under `mode`.
pub fn mul_binary128(a: Fp128, b: Fp128, mode: RoundMode) -> u128 {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false).to_binary128(mode);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Inf && b.kind == Kind::Zero)
        || (b.kind == Kind::Inf && a.kind == Kind::Zero)
    {
        return domain_error().to_binary128(mode);
    }
    if a.kind == Kind::Inf || b.kind == Kind::Inf {
        return Fp128::inf(neg).to_binary128(mode);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Zero {
        return Fp128::zero(neg).to_binary128(mode);
    }

    let (hi, lo) = super::mul_u128(a.mant, b.mant);
    let mut exp = a.exp + b.exp;
    let (mant, sticky) = if (hi >> 125) != 0 {
        exp += 1;
        let m = (hi << 1) | (lo >> 127);
        let s = (lo & ((1u128 << 127) - 1)) != 0;
        (m, s)
    } else {
        let m = (hi << 2) | (lo >> 126);
        let s = (lo & ((1u128 << 126) - 1)) != 0;
        (m, s)
    };
    emit_binary128(exp, neg, mant, exp - 126, sticky, mode, true)
}

/// Division rounded directly to binary128 under `mode`.
pub fn div_binary128(a: Fp128, b: Fp128, mode: RoundMode) -> u128 {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false).to_binary128(mode);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Zero && b.kind == Kind::Zero)
        || (a.kind == Kind::Inf && b.kind == Kind::Inf)
    {
        return domain_error().to_binary128(mode);
    }
    if a.kind == Kind::Inf {
        // ±∞ / ±0 is still ±∞ with no divide-by-zero exception (IEC 60559).
        return Fp128::inf(neg).to_binary128(mode);
    }
    if b.kind == Kind::Zero {
        // Finite / ±0 → ±∞ with `FE_DIVBYZERO` and `errno = ERANGE`.
        return super::pole_error(neg).to_binary128(mode);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Inf {
        return Fp128::zero(neg).to_binary128(mode);
    }

    let mut rem = a.mant;
    let d = b.mant;
    let mut exp = a.exp - b.exp;
    if rem < d {
        rem <<= 1;
        exp -= 1;
    }

    let mut q: u128 = 0;
    for _ in 0..127 {
        q <<= 1;
        if rem >= d {
            rem -= d;
            q |= 1;
        }
        rem <<= 1;
    }
    // After 127 steps `rem` holds the doubled remainder; sticky if nonzero.
    let sticky = rem != 0;
    emit_binary128(exp, neg, q, exp - 126, sticky, mode, true)
}

fn fma_special(a: Fp128, b: Fp128, c: Fp128, mode: RoundMode) -> Option<u128> {
    if a.kind == Kind::Nan || b.kind == Kind::Nan || c.kind == Kind::Nan {
        if (a.kind == Kind::Inf && b.kind == Kind::Zero)
            || (b.kind == Kind::Inf && a.kind == Kind::Zero)
        {
            let _ = fp_invalid_f64(1.0);
            return Some(Fp128::nan(false).to_binary128(mode));
        }
        let nan = if a.kind == Kind::Nan {
            a
        } else if b.kind == Kind::Nan {
            b
        } else {
            c
        };
        return Some(nan.to_binary128(mode));
    }
    if a.kind == Kind::Inf || b.kind == Kind::Inf {
        if (a.kind == Kind::Inf && b.kind == Kind::Zero)
            || (b.kind == Kind::Inf && a.kind == Kind::Zero)
        {
            let _ = fp_invalid_f64(1.0);
            return Some(Fp128::nan(false).to_binary128(mode));
        }
        let sp = a.neg ^ b.neg;
        if c.kind == Kind::Inf && c.neg != sp {
            let _ = fp_invalid_f64(1.0);
            return Some(Fp128::nan(false).to_binary128(mode));
        }
        return Some(Fp128::inf(sp).to_binary128(mode));
    }
    if c.kind == Kind::Inf {
        return Some(c.to_binary128(mode));
    }
    if a.kind == Kind::Zero || b.kind == Kind::Zero {
        let sp = a.neg ^ b.neg;
        if c.kind == Kind::Zero {
            let zneg = if sp == c.neg {
                sp
            } else {
                mode == RoundMode::Downward
            };
            return Some(Fp128::zero(zneg).to_binary128(mode));
        }
        return Some(c.to_binary128(mode));
    }
    None
}

fn fma_wide(a: Fp128, b: Fp128, c: Fp128, mode: RoundMode) -> FmaWide {
    let (mut p_hi, mut p_lo) = super::mul_u128(a.mant, b.mant);
    let mut p_exp = a.exp + b.exp;
    let p_neg = a.neg ^ b.neg;
    if (p_hi >> 125) != 0 {
        p_exp += 1;
        p_hi = (p_hi << 1) | (p_lo >> 127);
        p_lo <<= 1;
    } else {
        p_hi = (p_hi << 2) | (p_lo >> 126);
        p_lo <<= 2;
    }
    if c.kind == Kind::Zero {
        return FmaWide::Finite {
            neg: p_neg,
            exp: p_exp,
            mant: p_hi,
            sticky: p_lo != 0,
            force_inexact: false,
            opposite_sticky: false,
        };
    }

    let top_exp = if p_exp >= c.exp { p_exp } else { c.exp };
    let sh_p = (top_exp - p_exp) as u32;
    let sh_c = (top_exp - c.exp) as u32;
    // Completely shifted-out addend is sticky-only. Folding that sticky as a
    // 1-ULP borrow at the bottom of the 256-bit window would incorrectly pull
    // a min-normal result into the subnormal range (spurious FE_UNDERFLOW).
    if sh_p >= 256 {
        return fma_dominant_with_tiny_sticky(c.neg, c.exp, c.mant, false, p_neg, mode);
    }
    if sh_c >= 256 {
        return fma_dominant_with_tiny_sticky(p_neg, p_exp, p_hi, p_lo != 0, c.neg, mode);
    }
    let (ap_hi, ap_lo, ap_stk) = shr_256(p_hi, p_lo, sh_p);
    let (ac_hi, ac_lo, ac_stk) = shr_256(c.mant, 0, sh_c);

    let (r_neg, mut r_hi, mut r_lo, mut r_stk) = if p_neg == c.neg {
        let (sl, carry) = ap_lo.overflowing_add(ac_lo);
        let sh = ap_hi + ac_hi + u128::from(carry);
        (p_neg, sh, sl, ap_stk || ac_stk)
    } else {
        match cmp_256(ap_hi, ap_lo, ap_stk, ac_hi, ac_lo, ac_stk) {
            Ordering::Equal => {
                return FmaWide::Zero {
                    neg: mode == RoundMode::Downward,
                };
            }
            Ordering::Greater => {
                let (dl, b1) = ap_lo.overflowing_sub(ac_lo);
                let (dl2, b2) = dl.overflowing_sub(u128::from(ac_stk && !ap_stk));
                let dh = ap_hi - ac_hi - u128::from(b1 || b2);
                (p_neg, dh, dl2, ap_stk || ac_stk)
            }
            Ordering::Less => {
                let (dl, b1) = ac_lo.overflowing_sub(ap_lo);
                let (dl2, b2) = dl.overflowing_sub(u128::from(ap_stk && !ac_stk));
                let dh = ac_hi - ap_hi - u128::from(b1 || b2);
                (c.neg, dh, dl2, ap_stk || ac_stk)
            }
        }
    };

    let mut r_exp = top_exp;
    if r_hi == 0 && r_lo == 0 {
        if r_stk {
            let exp2 = r_exp - 384;
            return FmaWide::Finite {
                neg: r_neg,
                exp: exp2 + 126,
                mant: 1u128 << 126,
                sticky: true,
                force_inexact: false,
                opposite_sticky: false,
            };
        }
        return FmaWide::Zero {
            neg: mode == RoundMode::Downward,
        };
    }
    if r_hi == 0 {
        r_hi = r_lo;
        r_lo = 0;
        r_exp -= 128;
    }
    let lz = r_hi.leading_zeros() as i32;
    if lz == 0 {
        if (r_lo & 1) != 0 {
            r_stk = true;
        }
        r_lo = (r_lo >> 1) | (r_hi << 127);
        r_hi >>= 1;
        r_exp += 1;
    } else if lz > 1 {
        let sh = (lz - 1) as u32;
        r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
        r_lo <<= sh;
        r_exp -= sh as i32;
    }
    FmaWide::Finite {
        neg: r_neg,
        exp: r_exp,
        mant: r_hi,
        sticky: r_stk || r_lo != 0,
        force_inexact: false,
        opposite_sticky: false,
    }
}

fn shr_256(hi: u128, lo: u128, sh: u32) -> (u128, u128, bool) {
    if sh == 0 {
        (hi, lo, false)
    } else if sh < 128 {
        let stk = (lo & ((1u128 << sh) - 1)) != 0;
        (hi >> sh, (lo >> sh) | (hi << (128 - sh)), stk)
    } else if sh < 256 {
        let s = sh - 128;
        let stk = lo != 0 || (s > 0 && (hi & ((1u128 << s) - 1)) != 0);
        (0, hi >> s, stk)
    } else {
        (0, 0, hi != 0 || lo != 0)
    }
}

/// Dominant FMA operand plus a tinier addend that sits entirely below the
/// 256-bit alignment window (sticky contribution only).
fn fma_dominant_with_tiny_sticky(
    hi_neg: bool,
    hi_exp: i32,
    hi_mant: u128,
    hi_sticky: bool,
    tiny_neg: bool,
    mode: RoundMode,
) -> FmaWide {
    // Same-sign tiny: keep `hi` and set sticky.
    if hi_neg == tiny_neg {
        return FmaWide::Finite {
            neg: hi_neg,
            exp: hi_exp,
            mant: hi_mant,
            sticky: true,
            force_inexact: false,
            opposite_sticky: false,
        };
    }
    // Opposite tiny: exact sum is strictly toward zero from the product-only
    // value. Tip a binary128 ToNearest midpoint (or a `hi` whose low 14 bits
    // are clear with residue only in `p_lo`) down — glibc
    // `fmaf128(0x1.ffffffffffffffp+0, 0x1.000000000000008p+0, -0x1p-1000)`.
    if matches!(mode, RoundMode::ToNearest) {
        const HALF_ULP: u128 = 1u128 << 13;
        const BELOW_HALF: u128 = HALF_ULP - 1;
        const ROUND_ZONE: u128 = (1u128 << 14) - 1;
        let at_midpoint = (hi_mant & HALF_ULP) != 0 && (hi_mant & BELOW_HALF) == 0;
        let sticky_below_round_zone = hi_sticky && (hi_mant & ROUND_ZONE) == 0;
        if at_midpoint || sticky_below_round_zone {
            let hi = Fp128::from_parts(hi_neg, hi_exp, hi_mant);
            let r = super::nudge_toward_zero(hi);
            return FmaWide::Finite {
                neg: r.neg,
                exp: r.exp,
                mant: r.mant,
                sticky: true,
                force_inexact: false,
                opposite_sticky: true,
            };
        }
        return FmaWide::Finite {
            neg: hi_neg,
            exp: hi_exp,
            mant: hi_mant,
            sticky: true,
            force_inexact: false,
            opposite_sticky: true,
        };
    }
    if hi_sticky {
        return FmaWide::Finite {
            neg: hi_neg,
            exp: hi_exp,
            mant: hi_mant,
            sticky: true,
            force_inexact: false,
            opposite_sticky: true,
        };
    }
    // Opposite signs: exact sum lies strictly between `hi` and `nexttoward(hi, 0)`.
    // Toward-zero directed modes nudge; otherwise keep `hi`. Always mark sticky
    // so packing raises `FE_INEXACT` and, when the delivered value is subnormal,
    // `FE_UNDERFLOW` (after-rounding tininess) — a bare `raise_inexact` would
    // miss underflow for subnormal `hi`.
    let toward_zero = matches!(mode, RoundMode::TowardZero)
        || (mode == RoundMode::Downward && !hi_neg)
        || (mode == RoundMode::Upward && hi_neg);
    let hi = Fp128::from_parts(hi_neg, hi_exp, hi_mant);
    if toward_zero {
        let r = super::nudge_toward_zero(hi);
        // Nudged value is exact at the new significand; force inexact+range via
        // a sticky bit that cannot change a already-rounded 113-bit packing
        // under toward-zero (round-up is false for TowardZero).
        return FmaWide::Finite {
            neg: r.neg,
            exp: r.exp,
            mant: r.mant,
            sticky: true,
            force_inexact: false,
            opposite_sticky: true,
        };
    }
    // Away-from-zero directed: sticky on `hi` would round away and overshoot.
    // Keep the exact significand and let the emit path raise IX; UF only when
    // the packed result remains subnormal (intel96 may graduate `…cp` to
    // `min_normal`, which is `underflow:before-rounding` only).
    let away = matches!(mode, RoundMode::Upward | RoundMode::Downward);
    if away {
        return FmaWide::Finite {
            neg: hi_neg,
            exp: hi_exp,
            mant: hi_mant,
            sticky: false,
            force_inexact: true,
            opposite_sticky: true,
        };
    }
    FmaWide::Finite {
        neg: hi_neg,
        exp: hi_exp,
        mant: hi_mant,
        sticky: true,
        force_inexact: false,
        opposite_sticky: true,
    }
}

fn cmp_256(h1: u128, l1: u128, s1: bool, h2: u128, l2: u128, s2: bool) -> Ordering {
    h1.cmp(&h2)
        .then_with(|| l1.cmp(&l2))
        .then_with(|| s1.cmp(&s2))
}

/// `fdim(x, y)` in `Fp128`.
pub fn fdim(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if y.kind == Kind::Nan {
        return y;
    }
    if cmp(x, y) != Some(Ordering::Greater) {
        return ZERO;
    }
    if x.kind == Kind::Inf {
        return Fp128::inf(false);
    }
    sub(x, y)
}

/// IEEE remainder (`remquo` without the quotient).
pub fn remainder(x: Fp128, y: Fp128) -> Fp128 {
    remquo(x, y).0
}

/// `frexp`: significand in `[0.5, 1)` and the power-of-two exponent.
pub fn frexp(x: Fp128) -> (Fp128, c_int) {
    if !x.is_finite() || x.kind == Kind::Zero {
        return (x, 0);
    }
    let exp = x.exp.saturating_add(1);
    (Fp128::from_parts(x.neg, -1, x.mant), exp)
}

/// `modf`: `(fractional, integral)` parts, each carrying `x`'s sign.
pub fn modf(x: Fp128) -> (Fp128, Fp128) {
    if x.kind == Kind::Nan {
        return (x, x);
    }
    if x.kind == Kind::Inf {
        return (Fp128::zero(x.neg), x);
    }
    if x.kind == Kind::Zero {
        return (x, x);
    }
    let int_part = trunc(x);
    let frac = if cmp(x, int_part) == Some(Ordering::Equal) {
        Fp128::zero(x.neg)
    } else {
        sub(x, int_part)
    };
    (frac, int_part)
}

/// Unbiased exponent as an `Fp128` integer (`logb`).
pub fn logb(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Inf => Fp128::inf(false),
        Kind::Zero => super::pole_error(true),
        Kind::Normal => Fp128::from_i64(i64::from(x.exp)),
    }
}

/// Current-mode `rint`. `raise_inexact` matches `rintl` versus `nearbyintl`.
pub fn rint(x: Fp128, mode: RoundMode, raise_inexact: bool) -> Fp128 {
    if x.kind != Kind::Normal {
        return x;
    }
    let r = match mode {
        RoundMode::ToNearest => round_even(x),
        RoundMode::Downward => floor(x),
        RoundMode::Upward => ceil(x),
        RoundMode::TowardZero => trunc(x),
    };
    if raise_inexact && cmp(x, r) != Some(Ordering::Equal) {
        raise_inexact_f64();
    }
    r
}

/// TS 18661-1 / glibc rounding direction for `fromfp` / `ufromfp`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FromFpRound {
    /// `FP_INT_UPWARD`
    Upward,
    /// `FP_INT_DOWNWARD`
    Downward,
    /// `FP_INT_TOWARDZERO`
    TowardZero,
    /// `FP_INT_TONEARESTFROMZERO`
    NearestFromZero,
    /// `FP_INT_TONEAREST` (ties to even)
    Nearest,
}

impl FromFpRound {
    /// Map the C `FP_INT_*` integer. Unknown values mean unspecified → truncate
    /// (glibc `fromfp.h`).
    pub fn from_c_int(round: c_int) -> Self {
        match round {
            0 => Self::Upward,
            1 => Self::Downward,
            2 => Self::TowardZero,
            3 => Self::NearestFromZero,
            4 => Self::Nearest,
            _ => Self::TowardZero,
        }
    }
}

/// Round `f` per `fromfp` direction.
fn round_for_fromfp(f: Fp128, round: FromFpRound) -> Fp128 {
    match round {
        FromFpRound::Upward => ceil(f),
        FromFpRound::Downward => floor(f),
        FromFpRound::TowardZero => trunc(f),
        FromFpRound::Nearest => round_even(f),
        FromFpRound::NearestFromZero => round_away(f),
    }
}

/// Binary128 `LDBL_MAX_EXP` (unbiased max exponent + 1 in `<float.h>` terms).
const FROMFP_MAX_EXP: u32 = 16384;

/// Domain error for glibc-style `fromfp`: `errno = EDOM`, `FE_INVALID`, quiet NaN.
#[cold]
#[inline(never)]
fn fromfp_domain_error() -> u128 {
    crate::errno::set_errno(crate::errno::EDOM);
    let _ = fp_invalid_f64(1.0);
    Fp128::nan(false).to_binary128(RoundMode::ToNearest)
}

/// Signed `fromfp` / `fromfpx` → binary128 bits of the integer-valued float (glibc ABI).
///
/// glibc returns the floating type (not `intmax_t`): domain failures yield a quiet
/// NaN with `FE_INVALID` / `EDOM`. `width` is clamped to `MAX_EXP[+1]`.
pub fn fromfp_bits(bits: u128, round: FromFpRound, width: u32, raise_inexact: bool) -> u128 {
    let width = if width > FROMFP_MAX_EXP + 1 {
        FROMFP_MAX_EXP + 1
    } else {
        width
    };
    let f = Fp128::from_binary128(bits);
    let r = round_for_fromfp(f, round);
    if width == 0 || matches!(r.kind, Kind::Nan | Kind::Inf) {
        return fromfp_domain_error();
    }
    if r.kind == Kind::Zero {
        if raise_inexact && f.kind == Kind::Normal {
            raise_inexact_f64();
        }
        return r.to_binary128(RoundMode::ToNearest);
    }
    // `fromfp_max_exponent` (signed): neg → width-1, pos → width-2.
    let max_exponent = if r.neg {
        width as i32 - 1
    } else {
        width as i32 - 2
    };
    // Pure power of two has zero fraction; at the negative bound that is `-2^(width-1)`.
    let frac_nonzero = r.mant != (1u128 << 126);
    if r.exp > max_exponent || (r.neg && r.exp == max_exponent && frac_nonzero) {
        return fromfp_domain_error();
    }
    if raise_inexact && cmp(f, r) != Some(Ordering::Equal) {
        raise_inexact_f64();
    }
    r.to_binary128(RoundMode::ToNearest)
}

/// Pre-C23 `compat_fromfp` for binary64 (`double`) → `intmax_t`.
#[inline]
pub fn compat_fromfp_f64(x: f64, round: FromFpRound, width: u32, raise_inexact: bool) -> i64 {
    compat_fromfp_bits(
        Fp128::from_f64(x).to_binary128(RoundMode::ToNearest),
        round,
        width,
        raise_inexact,
    )
}

/// Pre-C23 `compat_ufromfp` for binary64 → `uintmax_t`.
#[inline]
pub fn compat_ufromfp_f64(x: f64, round: FromFpRound, width: u32, raise_inexact: bool) -> u64 {
    compat_ufromfp_bits(
        Fp128::from_f64(x).to_binary128(RoundMode::ToNearest),
        round,
        width,
        raise_inexact,
    )
}

/// Pre-C23 / `compat_fromfp`: signed conversion capped at `intmax_t` width (64).
///
/// Returns the integer (`i64`); domain errors raise `FE_INVALID` / `EDOM` and
/// saturate to the width bound (glibc `compat_fromfp.h`).
pub fn compat_fromfp_bits(bits: u128, round: FromFpRound, width: u32, raise_inexact: bool) -> i64 {
    if width == 0 {
        return compat_fromfp_domain(true, 0);
    }
    let width = width.min(64);
    let f = Fp128::from_binary128(bits);
    if matches!(f.kind, Kind::Nan | Kind::Inf) {
        return compat_fromfp_domain(f.neg, width);
    }
    let r = round_for_fromfp(f, round);
    if r.kind == Kind::Zero {
        if raise_inexact && f.kind == Kind::Normal {
            raise_inexact_f64();
        }
        return 0;
    }
    if r.kind != Kind::Normal || r.exp < 0 {
        if raise_inexact && f.kind == Kind::Normal {
            raise_inexact_f64();
        }
        return 0;
    }
    let max_exponent = if r.neg {
        width as i32 - 1
    } else {
        width as i32 - 2
    };
    let frac_nonzero = r.mant != (1u128 << 126);
    if r.exp > max_exponent || (r.neg && r.exp == max_exponent && frac_nonzero) {
        return compat_fromfp_domain(r.neg, width);
    }
    if r.exp > 63 {
        return compat_fromfp_domain(r.neg, width);
    }
    if raise_inexact && cmp(f, r) != Some(Ordering::Equal) {
        raise_inexact_f64();
    }
    let mag = r.mant >> (126 - r.exp as u32);
    if r.neg {
        // Exact `-2^63`: `mag as i64` is `i64::MIN`; do not negate (overflow/panic).
        if r.exp == 63 {
            i64::MIN
        } else {
            -(mag as i64)
        }
    } else {
        mag as i64
    }
}

/// Pre-C23 / `compat_ufromfp`: unsigned conversion capped at `uintmax_t` width (64).
pub fn compat_ufromfp_bits(bits: u128, round: FromFpRound, width: u32, raise_inexact: bool) -> u64 {
    if width == 0 {
        return compat_ufromfp_domain(true, 0);
    }
    let width = width.min(64);
    let f = Fp128::from_binary128(bits);
    if matches!(f.kind, Kind::Nan | Kind::Inf) {
        return compat_ufromfp_domain(f.neg, width);
    }
    let r = round_for_fromfp(f, round);
    if r.kind == Kind::Zero {
        if raise_inexact && f.kind == Kind::Normal {
            raise_inexact_f64();
        }
        return 0;
    }
    if r.neg {
        return compat_ufromfp_domain(true, width);
    }
    if r.kind != Kind::Normal || r.exp < 0 {
        if raise_inexact && f.kind == Kind::Normal {
            raise_inexact_f64();
        }
        return 0;
    }
    if r.exp > width as i32 - 1 || r.exp > 63 {
        return compat_ufromfp_domain(false, width);
    }
    if raise_inexact && cmp(f, r) != Some(Ordering::Equal) {
        raise_inexact_f64();
    }
    (r.mant >> (126 - r.exp as u32)) as u64
}

/// Saturating domain error for signed compat `fromfp`.
#[cold]
#[inline(never)]
fn compat_fromfp_domain(negative: bool, width: u32) -> i64 {
    crate::errno::set_errno(crate::errno::EDOM);
    let _ = fp_invalid_f64(1.0);
    if width == 0 {
        return 0;
    }
    if negative {
        if width >= 64 {
            i64::MIN
        } else {
            -(1i64 << (width - 1))
        }
    } else if width >= 64 {
        i64::MAX
    } else {
        (1i64 << (width - 1)) - 1
    }
}

/// Saturating domain error for unsigned compat `ufromfp`.
#[cold]
#[inline(never)]
fn compat_ufromfp_domain(negative: bool, width: u32) -> u64 {
    crate::errno::set_errno(crate::errno::EDOM);
    let _ = fp_invalid_f64(1.0);
    if negative || width == 0 {
        return 0;
    }
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// Unsigned `ufromfp` / `ufromfpx` → binary128 bits of the integer-valued float (glibc ABI).
pub fn ufromfp_bits(bits: u128, round: FromFpRound, width: u32, raise_inexact: bool) -> u128 {
    let width = if width > FROMFP_MAX_EXP {
        FROMFP_MAX_EXP
    } else {
        width
    };
    let f = Fp128::from_binary128(bits);
    let r = round_for_fromfp(f, round);
    if width == 0 || matches!(r.kind, Kind::Nan | Kind::Inf) {
        return fromfp_domain_error();
    }
    if r.kind == Kind::Zero {
        // ±0 is in range for unsigned; preserve the sign of zero (glibc).
        if raise_inexact && f.kind == Kind::Normal {
            raise_inexact_f64();
        }
        return r.to_binary128(RoundMode::ToNearest);
    }
    if r.neg {
        return fromfp_domain_error();
    }
    // Unsigned: max exponent is `width - 1`.
    if r.exp > width as i32 - 1 {
        return fromfp_domain_error();
    }
    if raise_inexact && cmp(f, r) != Some(Ordering::Equal) {
        raise_inexact_f64();
    }
    r.to_binary128(RoundMode::ToNearest)
}

/// ISO C `compoundn(x, n)` = `(1 + x)^n` on binary128 bits.
///
/// Domain: `x < -1` (and signaling NaN) raise invalid; `n == 0` yields `1`.
/// Uses `exp(n·log1p(x))` so tiny `x` with huge `|n|` keeps `n·x` accuracy.
pub fn compoundn_bits(bits: u128, n: i64) -> u128 {
    compoundn_bits_mode(bits, n, RoundMode::ToNearest)
}

/// `compoundn` under an explicit rounding mode (overflow respects the mode).
pub fn compoundn_bits_mode(bits: u128, n: i64, mode: RoundMode) -> u128 {
    let x = Fp128::from_binary128(bits);
    if x.kind == Kind::Nan {
        if crate::classify::issignaling_f128(bits) != 0 {
            let _ = fp_invalid_f64(1.0);
            return crate::classify::quiet_f128(bits);
        }
        if n == 0 {
            return ONE.to_binary128_mode(mode, true);
        }
        return bits;
    }
    // `x < -1` is a domain error (including −∞).
    if matches!(cmp(x, ONE.neg()), Some(Ordering::Less)) {
        return domain_error().to_binary128_mode(mode, true);
    }
    if n == 0 {
        return ONE.to_binary128_mode(mode, true);
    }
    if matches!(cmp(x, ONE.neg()), Some(Ordering::Equal)) {
        if n > 0 {
            return ZERO.to_binary128_mode(mode, true);
        }
        return super::pole_error(false).to_binary128_mode(mode, true);
    }
    if x.kind == Kind::Inf {
        return if n > 0 {
            x.to_binary128_mode(mode, true)
        } else {
            ZERO.to_binary128_mode(mode, true)
        };
    }
    // `exp(n * log1p(x))` keeps `n·x` when `1+x` would round to 1.
    let r = exp(mul(Fp128::from_i64(n), log1p(x)));
    r.to_binary128_mode(mode, true)
}

/// Rounds to `i64`, raising `FE_INVALID` when the result does not fit.
pub fn fp_to_i64(f: Fp128, mode: Option<RoundMode>) -> i64 {
    if f.kind == Kind::Nan || f.kind == Kind::Inf {
        let _ = fp_invalid_f64(1.0);
        return 0;
    }
    if f.kind == Kind::Zero {
        return 0;
    }
    let r = match mode {
        Some(RoundMode::ToNearest) => round_even(f),
        Some(RoundMode::Downward) => floor(f),
        Some(RoundMode::Upward) => ceil(f),
        Some(RoundMode::TowardZero) => trunc(f),
        None => round_away(f),
    };
    if r.kind != Kind::Normal || r.exp < 0 {
        if mode.is_some() && f.kind == Kind::Normal {
            raise_inexact_f64();
        }
        return 0;
    }
    if r.exp > 63 || (r.exp == 63 && (!r.neg || r.mant != (1u128 << 126))) {
        let _ = fp_invalid_f64(1.0);
        return 0;
    }
    if mode.is_some() && cmp(f, r) != Some(Ordering::Equal) {
        raise_inexact_f64();
    }
    let mag = (r.mant >> (126 - r.exp as u32)) as u64;
    if r.neg {
        if r.exp == 63 { i64::MIN } else { -(mag as i64) }
    } else {
        mag as i64
    }
}

/// `fmax` on raw binary128 bits.
///
/// A signaling NaN raises `FE_INVALID` and yields a quiet NaN (TS 18661-1 /
/// glibc `fmax`). Otherwise a quiet NaN is discarded in favour of the numeric
/// operand; both quiet NaNs return `y`.
pub fn fmax_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    let a = Fp128::from_binary128(x);
    let b = Fp128::from_binary128(y);
    if a.kind == Kind::Nan {
        return y;
    }
    if b.kind == Kind::Nan {
        return x;
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        return if a.neg { y } else { x };
    }
    if cmp(a, b) == Some(Ordering::Less) {
        y
    } else {
        x
    }
}

/// `fmin` on raw binary128 bits.
///
/// Signaling-NaN rules match [`fmax_bits`].
pub fn fmin_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    let a = Fp128::from_binary128(x);
    let b = Fp128::from_binary128(y);
    if a.kind == Kind::Nan {
        return y;
    }
    if b.kind == Kind::Nan {
        return x;
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        return if a.neg { x } else { y };
    }
    if cmp(a, b) == Some(Ordering::Greater) {
        y
    } else {
        x
    }
}

/// IEEE binary128 NaN payload width (fraction bits below the quiet bit).
const F128_PAYLOAD_BITS: u32 = 111;

/// Extract the integer NaN payload from binary128 `bits`, or `-1` when not a NaN.
///
/// The payload is returned as a non-negative integer value encoded in binary128
/// (or a quiet `-1` encoding when `bits` is not a NaN).
pub fn getpayload_bits(bits: u128) -> u128 {
    let exp = (bits >> 112) & 0x7fff;
    let frac = bits & ((1u128 << 112) - 1);
    if exp != 0x7fff || frac == 0 {
        // −1.0
        return (1u128 << 127) | (0x3fffu128 << 112);
    }
    let payload = frac & ((1u128 << F128_PAYLOAD_BITS) - 1);
    if payload == 0 {
        return 0;
    }
    let lz = payload.leading_zeros() as i32;
    // Same layout as `Fp128::from_i64`: MSB at bit 126, unbiased exp.
    let shift = lz - 1;
    Fp128::from_parts(false, 126 - shift, payload << (shift as u32))
        .to_binary128(RoundMode::ToNearest)
}

/// Extract a non-negative integer magnitude from a binary128 payload argument.
///
/// Returns `None` when the value is negative, non-finite, non-integral, or
/// outside `[0, 2^111)`.
fn integer_payload_mag(payload: u128) -> Option<u128> {
    let p = Fp128::from_binary128(payload);
    // glibc rejects −0 (and all negatives); only +0 is the integer payload 0.
    if p.kind == Kind::Zero {
        return if p.neg { None } else { Some(0) };
    }
    if p.neg || matches!(p.kind, Kind::Nan | Kind::Inf) {
        return None;
    }
    // Integer payload in `[0, 2^111)`.
    if p.kind != Kind::Normal || p.exp < 0 || p.exp >= 111 {
        return None;
    }
    let shift = 126 - p.exp as u32;
    // Reject non-integers (fraction bits below the binary point).
    if shift < 127 && (p.mant & ((1u128 << shift) - 1)) != 0 {
        return None;
    }
    let mag = p.mant >> shift;
    if mag >= (1u128 << F128_PAYLOAD_BITS) {
        return None;
    }
    Some(mag)
}

/// Install a quiet-NaN payload into `out`. Returns `0` on success, `1` on range error.
///
/// On failure, stores `+0` in `out` (IEC 60559 / glibc `setpayload`).
pub fn setpayload_bits(out: &mut u128, payload: u128) -> i32 {
    let Some(mag) = integer_payload_mag(payload) else {
        *out = 0;
        return 1;
    };
    *out = (0x7fffu128 << 112) | (1u128 << 111) | mag;
    0
}

/// Install a signaling-NaN payload. Payload must be nonzero and in range.
///
/// On failure, stores `+0` in `out`.
pub fn setpayloadsig_bits(out: &mut u128, payload: u128) -> i32 {
    let Some(mag) = integer_payload_mag(payload) else {
        *out = 0;
        return 1;
    };
    if mag == 0 {
        *out = 0;
        return 1;
    }
    *out = (0x7fffu128 << 112) | mag;
    0
}

/// Total order on binary128 bit patterns (`totalorder`).
///
/// IEEE 754 totalOrder: −∞ < … < −0 < +0 < … < +∞ < NaNs. Implemented by
/// mapping each encoding to a monotonically comparable unsigned key.
pub fn totalorder_bits(x: u128, y: u128) -> bool {
    fn key(bits: u128) -> u128 {
        if bits >> 127 != 0 {
            !bits
        } else {
            bits | (1u128 << 127)
        }
    }
    key(x) <= key(y)
}

/// Magnitude total order (`totalordermag`).
pub fn totalordermag_bits(x: u128, y: u128) -> bool {
    let ax = x & !(1u128 << 127);
    let bx = y & !(1u128 << 127);
    ax <= bx
}

/// Canonicalize a binary128 encoding into `out`.
///
/// Returns `0` on success. A signaling NaN is quieted and raises `FE_INVALID`.
/// Every IEEE binary128 bit pattern is canonical, so this never fails for a
/// non-null `out` / `x` pair.
pub fn canonicalize_bits(out: &mut u128, x: u128) -> i32 {
    if crate::classify::issignaling_f128(x) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        *out = crate::classify::quiet_f128(x);
    } else {
        *out = x;
    }
    0
}

/// IEEE 754-2019 `fmaximum`: NaNs propagate (sNaN → invalid + qNaN); `+0 > -0`.
pub fn fmaximum_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    if crate::classify::isnan_f128(x) != 0 || crate::classify::isnan_f128(y) != 0 {
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    fmax_bits(x, y)
}

/// IEEE 754-2019 `fminimum`: NaNs propagate; `-0 < +0`.
pub fn fminimum_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    if crate::classify::isnan_f128(x) != 0 || crate::classify::isnan_f128(y) != 0 {
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    fmin_bits(x, y)
}

/// `fmaximum_num`: prefer a number over any NaN; sNaN still raises invalid but
/// a numeric co-operand is returned (glibc / IEEE 754-2019 `maximumNumber`).
pub fn fmaximum_num_bits(x: u128, y: u128) -> u128 {
    let x_snan = crate::classify::issignaling_f128(x) != 0;
    let y_snan = crate::classify::issignaling_f128(y) != 0;
    if x_snan || y_snan {
        let _ = crate::math::fp_invalid_f64(1.0);
    }
    let x_nan = crate::classify::isnan_f128(x) != 0;
    let y_nan = crate::classify::isnan_f128(y) != 0;
    if x_nan && !y_nan {
        return y;
    }
    if y_nan && !x_nan {
        return x;
    }
    if x_nan {
        return crate::classify::quiet_f128(x);
    }
    fmax_bits(
        if x_snan {
            crate::classify::quiet_f128(x)
        } else {
            x
        },
        if y_snan {
            crate::classify::quiet_f128(y)
        } else {
            y
        },
    )
}

/// `fminimum_num`.
pub fn fminimum_num_bits(x: u128, y: u128) -> u128 {
    let x_snan = crate::classify::issignaling_f128(x) != 0;
    let y_snan = crate::classify::issignaling_f128(y) != 0;
    if x_snan || y_snan {
        let _ = crate::math::fp_invalid_f64(1.0);
    }
    let x_nan = crate::classify::isnan_f128(x) != 0;
    let y_nan = crate::classify::isnan_f128(y) != 0;
    if x_nan && !y_nan {
        return y;
    }
    if y_nan && !x_nan {
        return x;
    }
    if x_nan {
        return crate::classify::quiet_f128(x);
    }
    fmin_bits(
        if x_snan {
            crate::classify::quiet_f128(x)
        } else {
            x
        },
        if y_snan {
            crate::classify::quiet_f128(y)
        } else {
            y
        },
    )
}

fn abs_bits(x: u128) -> u128 {
    x & !(1u128 << 127)
}

/// `fmaximum_mag`: compare by magnitude; ties use `fmaximum` total order.
pub fn fmaximum_mag_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    if crate::classify::isnan_f128(x) != 0 || crate::classify::isnan_f128(y) != 0 {
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    let ax = abs_bits(x);
    let ay = abs_bits(y);
    match ax.cmp(&ay) {
        Ordering::Greater => x,
        Ordering::Less => y,
        Ordering::Equal => fmaximum_bits(x, y),
    }
}

/// `fminimum_mag`.
pub fn fminimum_mag_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    if crate::classify::isnan_f128(x) != 0 || crate::classify::isnan_f128(y) != 0 {
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    let ax = abs_bits(x);
    let ay = abs_bits(y);
    match ax.cmp(&ay) {
        Ordering::Less => x,
        Ordering::Greater => y,
        Ordering::Equal => fminimum_bits(x, y),
    }
}

/// TS 18661-1 `fmaxmag`: magnitude max that discards quiet NaN (like `fmax`).
pub fn fmaxmag_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    if crate::classify::isnan_f128(x) != 0 {
        return y;
    }
    if crate::classify::isnan_f128(y) != 0 {
        return x;
    }
    let ax = abs_bits(x);
    let ay = abs_bits(y);
    match ax.cmp(&ay) {
        Ordering::Greater => x,
        Ordering::Less => y,
        Ordering::Equal => fmax_bits(x, y),
    }
}

/// TS 18661-1 `fminmag`: magnitude min that discards quiet NaN (like `fmin`).
pub fn fminmag_bits(x: u128, y: u128) -> u128 {
    if crate::classify::issignaling_f128(x) != 0 || crate::classify::issignaling_f128(y) != 0 {
        let _ = crate::math::fp_invalid_f64(1.0);
        return crate::classify::quiet_f128(if crate::classify::isnan_f128(x) != 0 {
            x
        } else {
            y
        });
    }
    if crate::classify::isnan_f128(x) != 0 {
        return y;
    }
    if crate::classify::isnan_f128(y) != 0 {
        return x;
    }
    let ax = abs_bits(x);
    let ay = abs_bits(y);
    match ax.cmp(&ay) {
        Ordering::Less => x,
        Ordering::Greater => y,
        Ordering::Equal => fmin_bits(x, y),
    }
}

/// `fmaximum_mag_num`.
pub fn fmaximum_mag_num_bits(x: u128, y: u128) -> u128 {
    let x_snan = crate::classify::issignaling_f128(x) != 0;
    let y_snan = crate::classify::issignaling_f128(y) != 0;
    if x_snan || y_snan {
        let _ = crate::math::fp_invalid_f64(1.0);
    }
    let x_nan = crate::classify::isnan_f128(x) != 0;
    let y_nan = crate::classify::isnan_f128(y) != 0;
    if x_nan && !y_nan {
        return y;
    }
    if y_nan && !x_nan {
        return x;
    }
    if x_nan {
        return crate::classify::quiet_f128(x);
    }
    fmaximum_mag_bits(x, y)
}

/// `fminimum_mag_num`.
pub fn fminimum_mag_num_bits(x: u128, y: u128) -> u128 {
    let x_snan = crate::classify::issignaling_f128(x) != 0;
    let y_snan = crate::classify::issignaling_f128(y) != 0;
    if x_snan || y_snan {
        let _ = crate::math::fp_invalid_f64(1.0);
    }
    let x_nan = crate::classify::isnan_f128(x) != 0;
    let y_nan = crate::classify::isnan_f128(y) != 0;
    if x_nan && !y_nan {
        return y;
    }
    if y_nan && !x_nan {
        return x;
    }
    if x_nan {
        return crate::classify::quiet_f128(x);
    }
    fminimum_mag_bits(x, y)
}

fn half_turn_residue(x: Fp128) -> Fp128 {
    // At this magnitude every binary128 value is an even integer.
    if x.exp >= 113 {
        return ZERO;
    }
    let n = round_away(scalbn(x, -1));
    sub(x, scalbn(n, 1))
}

fn is_pm(x: Fp128, mag: Fp128) -> bool {
    cmp(x, mag) == Some(Ordering::Equal) || cmp(x, mag.neg()) == Some(Ordering::Equal)
}

/// `sin(π·x)`.
pub fn sinpi(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => domain_error(),
        Kind::Normal => {
            let mut r = half_turn_residue(x);
            if r.kind == Kind::Zero || is_pm(r, ONE) {
                return Fp128::zero(x.neg);
            }
            if cmp(r, HALF) == Some(Ordering::Equal) {
                return ONE;
            }
            if cmp(r, HALF.neg()) == Some(Ordering::Equal) {
                return ONE.neg();
            }
            // Fold into (−½, ½] so `sin(π·r)` is never evaluated near ±π
            // (residue `1−δ` after reducing past an odd integer would lose all
            // digits of tiny `δ` — critical for `lgamma` reflection).
            // Identities: `sin(π(1−r')) = sin(π r')`, `sin(π(−1−r')) = sin(π r')`.
            if matches!(cmp(r, HALF), Some(Ordering::Greater)) {
                r = sub(ONE, r);
            } else if matches!(cmp(r, HALF.neg()), Some(Ordering::Less)) {
                r = sub(ONE.neg(), r);
            }
            super::sin(mul(r, C_PI))
        }
    }
}

/// `cos(π·x)`.
pub fn cospi(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Inf => domain_error(),
        Kind::Zero => ONE,
        Kind::Normal => {
            let r = half_turn_residue(x);
            if r.kind == Kind::Zero {
                return ONE;
            }
            if is_pm(r, ONE) {
                return ONE.neg();
            }
            if is_pm(r, HALF) {
                return ZERO;
            }
            super::cos(mul(r, C_PI))
        }
    }
}

/// `tan(π·x)`.
pub fn tanpi(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Inf => domain_error(),
        Kind::Zero => x,
        Kind::Normal => {
            let r = half_turn_residue(x);
            if r.kind == Kind::Zero {
                return Fp128::zero(x.neg);
            }
            if is_pm(r, ONE) {
                return Fp128::zero(!x.neg);
            }
            if cmp(r, HALF) == Some(Ordering::Equal) {
                return super::pole_error(false);
            }
            if cmp(r, HALF.neg()) == Some(Ordering::Equal) {
                return super::pole_error(true);
            }
            super::tan(mul(r, C_PI))
        }
    }
}

/// `acos(x)/π`, with the exact endpoints `acospi(±1)` and `acospi(0)`.
pub fn acospi(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if cmp(x, ONE) == Some(Ordering::Equal) {
        return ZERO;
    }
    if cmp(x, ONE.neg()) == Some(Ordering::Equal) {
        return ONE;
    }
    if x.kind == Kind::Zero {
        return HALF;
    }
    div(super::acos(x), C_PI)
}

/// `asin(x)/π`.
pub fn asinpi(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    if cmp(x, ONE) == Some(Ordering::Equal) {
        return HALF;
    }
    if cmp(x, ONE.neg()) == Some(Ordering::Equal) {
        return HALF.neg();
    }
    div(super::asin(x), C_PI)
}

/// `atan(x)/π`.
pub fn atanpi(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => {
            if x.neg {
                HALF.neg()
            } else {
                HALF
            }
        }
        Kind::Normal => div(atan(x), C_PI),
    }
}

/// `atan2(y, x)/π`, with exact signed zeros and the `±1` results on the negative axis.
pub fn atan2pi(y: Fp128, x: Fp128) -> Fp128 {
    if y.kind == Kind::Nan {
        return y;
    }
    if x.kind == Kind::Nan {
        return x;
    }
    if y.kind == Kind::Zero {
        if x.neg {
            return if y.neg { ONE.neg() } else { ONE };
        }
        return y;
    }
    div(atan2(y, x), C_PI)
}

/// Annex F `powr`: a negative base, and the `0^0` / `inf^0` / `1^inf` cases, are invalid.
///
/// Any negative base, including −∞, is a domain error before NaN quieting.
/// −0 is not a negative number; it is canonicalized to +0 for the `pow` path.
pub fn powr(x: Fp128, y: Fp128) -> Fp128 {
    if x.neg && matches!(x.kind, Kind::Normal | Kind::Inf) {
        return domain_error();
    }
    if x.kind == Kind::Nan {
        return x;
    }
    if y.kind == Kind::Nan {
        return y;
    }
    let x_one = x.kind == Kind::Normal && cmp(x, ONE) == Some(Ordering::Equal);
    let bad = (x.kind == Kind::Zero && y.kind == Kind::Zero)
        || (x.kind == Kind::Inf && !x.neg && y.kind == Kind::Zero)
        || (x_one && y.kind == Kind::Inf);
    if bad {
        return domain_error();
    }
    let base = if x.kind == Kind::Zero { ZERO } else { x };
    pow(base, y)
}

/// `2^x - 1` without cancellation for small `x`.
pub fn exp2m1(x: Fp128) -> Fp128 {
    // `2^16384 - 1` lies in `(LDBL_MAX, 2^16384)`. Directed packing must
    // saturate to max with inexact only (unbounded rounded result equals max);
    // nearest/upward still overflow. Going through `expm1(x·ln2)` loses the
    // `-1` in 127-bit arithmetic and can round slightly above `2^16384`, which
    // spuriously raises `FE_OVERFLOW` under directed modes (glibc
    // `exp2m1(0x4p+12)` on intel96).
    if x.kind == Kind::Normal && !x.neg {
        let thresh = Fp128::from_i64(16_384);
        match cmp(x, thresh) {
            Some(Ordering::Equal) => {
                return Fp128::from_parts(false, 16_383, (1u128 << 127) - 1);
            }
            Some(Ordering::Greater) => {
                return Fp128::from_parts(false, 1_000_000, 1u128 << 126);
            }
            _ => {}
        }
    }
    expm1(mul(x, C_LN2))
}

/// `10^x - 1` without cancellation for small `x`.
pub fn exp10m1(x: Fp128) -> Fp128 {
    expm1(mul(x, C_LN10))
}

/// `log2(1 + x)`.
///
/// For `|x| < 1/4` keep `log1p` so `1 + x` cannot flush low bits. At
/// `|x| ∈ [1/4, 1/2)` (notably `x ≈ -1/2`), `log1p(x)·log2(e)` cancels near
/// `-1`; [`log2`] of `1 + x` with `\sqrt{2}` reduction stays within budget.
pub fn log2p1(x: Fp128) -> Fp128 {
    if x.kind == Kind::Zero {
        x
    } else if x.kind == Kind::Normal && x.exp <= -3 {
        mul(log1p(x), C_LOG2E)
    } else {
        log2(add(ONE, x))
    }
}

/// `log10(1 + x)`.
pub fn log10p1(x: Fp128) -> Fp128 {
    mul(log1p(x), C_LOG10E)
}

/// Reciprocal square root.
pub fn rsqrt(x: Fp128) -> Fp128 {
    Fp128::from_binary128(rsqrt_binary128(x, RoundMode::ToNearest))
}

/// Reciprocal square root rounded directly to binary128 under `mode`.
pub fn rsqrt_binary128(x: Fp128, mode: RoundMode) -> u128 {
    match x.kind {
        Kind::Nan => x.to_binary128(mode),
        Kind::Inf => {
            if x.neg {
                domain_error().to_binary128(mode)
            } else {
                Fp128::zero(false).to_binary128(mode)
            }
        }
        Kind::Zero => super::pole_error(x.neg).to_binary128(mode),
        Kind::Normal => {
            if x.neg {
                return domain_error().to_binary128(mode);
            }
            let (q, out_exp, rem_nz) = sqrt_raw(x);
            let round_bit = (q & 1) != 0;
            let mut root = q >> 1;
            if round_bit && (rem_nz || (root & 1) != 0) {
                root += 1;
                if (root >> 127) != 0 {
                    root >>= 1;
                    // exp bump absorbed into from_parts below via out_exp+1
                    let sqrt_v = Fp128::from_parts(false, out_exp + 1, root);
                    let bits = div_binary128(ONE, sqrt_v, mode);
                    if rem_nz || round_bit {
                        raise_inexact_f64();
                    }
                    return bits;
                }
            }
            let sqrt_v = Fp128::from_parts(false, out_exp, root);
            let bits = div_binary128(ONE, sqrt_v, mode);
            // Root residual or discarded round bit ⇒ reciprocal is inexact even if
            // the 127-bit quotient happened to pack cleanly to 113 bits.
            if rem_nz || round_bit {
                raise_inexact_f64();
            }
            bits
        }
    }
}

/// `x^n` for an integer power (`pown`; `n` is C `long long`).
pub fn pown(x: Fp128, n: i64) -> Fp128 {
    pow(x, Fp128::from_i64(n))
}

/// `x^(1/n)`. Even roots of negatives are a domain error; `n == 0` is too.
pub fn rootn(x: Fp128, n: i64) -> Fp128 {
    if n == 0 || x.kind == Kind::Nan {
        return if n == 0 { domain_error() } else { x };
    }
    let odd = (n & 1) != 0;
    // Even root of ±0 is +0; odd roots keep the sign. Negative `n` is a pole.
    if x.kind == Kind::Zero {
        let neg = x.neg && odd;
        return if n < 0 {
            super::pole_error(neg)
        } else {
            Fp128::zero(neg)
        };
    }
    match n {
        1 => return x,
        2 => return sqrt(x),
        3 => return cbrt(x),
        -1 => {
            let r = div(ONE, x);
            // `1/±max` is a subnormal; force underflow when the 127-bit
            // reciprocal packs without a sticky bit (glibc rootn).
            // Min normal binary128 is `2^-16382` ⇒ Fp128 `exp == -16256`.
            if r.kind == Kind::Normal && r.exp < -16_256 {
                crate::errno::set_errno(crate::errno::ERANGE);
                let _ = crate::math::fp_underflow_f64(r.neg);
            }
            return r;
        }
        _ => {}
    }
    if x.neg && !odd && matches!(x.kind, Kind::Normal | Kind::Inf) {
        return domain_error();
    }
    if x.kind == Kind::Inf {
        let neg = x.neg && odd;
        return if n < 0 {
            Fp128::zero(neg)
        } else {
            Fp128::inf(neg)
        };
    }
    let expn = div(ONE, Fp128::from_i64(n));
    if x.neg {
        pow(x.abs(), expn).neg()
    } else {
        pow(x, expn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(bits: u128) {
        let back = Fp128::from_binary128(bits).to_binary128(RoundMode::ToNearest);
        assert_eq!(back, bits, "{bits:#x}");
    }

    #[test]
    fn binary128_encodings_roundtrip() {
        roundtrip(0);
        roundtrip(1u128 << 127);
        roundtrip(0x7fffu128 << 112);
        roundtrip((1u128 << 127) | (0x7fffu128 << 112));
        roundtrip((0x7fffu128 << 112) | (1u128 << 111) | 0x42);
        for exp in [1i32, 2, 0x3ffe, 0x3fff, 0x4000, 0x7ffd, 0x7ffe] {
            roundtrip((exp as u128) << 112);
            roundtrip(((exp as u128) << 112) | (1u128 << 127));
        }
        for bit in 0..112 {
            roundtrip(1u128 << bit);
            let f = Fp128::from_binary128(1u128 << bit);
            assert_eq!(f.exp, -16_494 + bit, "subnormal bit {bit}");
        }
        let messy = (0x4001u128 << 112) | 0x1234_5678_9abc_def0_1111;
        roundtrip(messy);
    }

    #[test]
    fn binary128_tie_rounds_to_even() {
        // Value 1 + 2^-113 (the binary128 tie bit sits at mant bit 13, result LSB clear).
        let mant = (1u128 << 126) | (1u128 << 13);
        let bits = Fp128::from_parts(false, 0, mant).to_binary128(RoundMode::ToNearest);
        assert_eq!(bits, 0x3fffu128 << 112);
        let mant_odd = (1u128 << 126) | (1u128 << 14) | (1u128 << 13);
        let up = Fp128::from_parts(false, 0, mant_odd).to_binary128(RoundMode::ToNearest);
        assert_eq!(up, (0x3fffu128 << 112) | 2);
    }

    #[test]
    fn elementary_specials_and_small_integers() {
        let _errno = lock_errno();
        let mode = RoundMode::ToNearest;
        let two = Fp128::from_i64(2);
        let three = Fp128::from_i64(3);
        let four = Fp128::from_i64(4);
        assert_eq!(
            fma_binary128(two, three, four, mode),
            Fp128::from_i64(10).to_binary128(mode)
        );
        assert_eq!(sqrt_binary128(four, mode), two.to_binary128(mode));
        assert_eq!(sinpi(ZERO).kind, Kind::Zero);
        assert_eq!(cmp(sinpi(HALF), ONE), Some(Ordering::Equal));
        assert_eq!(sinpi(ONE).kind, Kind::Zero);
        assert!(!sinpi(ONE).neg);
        assert_eq!(cmp(cospi(ZERO), ONE), Some(Ordering::Equal));
        assert_eq!(cmp(cospi(ONE), ONE.neg()), Some(Ordering::Equal));
        assert_eq!(cmp(acospi(ONE), ZERO), Some(Ordering::Equal));
        assert_eq!(cmp(acospi(ONE.neg()), ONE), Some(Ordering::Equal));
        assert_eq!(cmp(acospi(ZERO), HALF), Some(Ordering::Equal));
        assert_eq!(powr(ONE.neg(), two).kind, Kind::Nan);
        assert_eq!(fp_to_i64(Fp128::from_f64(1.5), Some(mode)), 2);
        assert_eq!(fp_to_i64(Fp128::from_f64(-1.5), None), -2);
        let (frac, int_part) = modf(Fp128::from_f64(2.5));
        assert_eq!(cmp(int_part, two), Some(Ordering::Equal));
        assert_eq!(cmp(frac, HALF), Some(Ordering::Equal));
        let (m, e) = frexp(Fp128::from_i64(8));
        assert_eq!(e, 4);
        assert_eq!(cmp(m, HALF), Some(Ordering::Equal));
    }

    #[test]
    fn binary128_nan_packing_is_quiet() {
        let snan = (0x7fffu128 << 112) | 0x42;
        let back = Fp128::from_binary128(snan).to_binary128(RoundMode::ToNearest);
        assert_eq!(back, snan | (1u128 << 111));
        let neg = (1u128 << 127) | (0x7fffu128 << 112) | (1u128 << 110);
        let back_neg = Fp128::from_binary128(neg).to_binary128(RoundMode::ToNearest);
        assert_eq!(back_neg, neg | (1u128 << 111));
        let canon = Fp128::nan(true).to_binary128(RoundMode::ToNearest);
        assert_eq!(canon, (1u128 << 127) | (0x7fffu128 << 112) | (1u128 << 111));
        assert_eq!(canon & (1u128 << 111), 1u128 << 111);
    }

    #[test]
    fn fmax_fmin_snan_yield_qnan_and_canonicalize_preserves() {
        let _errno = lock_errno();
        let zero = 0u128;
        let snan = (0x7fffu128 << 112) | 0x42;
        let q = fmax_bits(zero, snan);
        assert_ne!(q & (1u128 << 111), 0, "fmax(0, sNaN) must be quiet");
        assert_eq!((q >> 112) & 0x7fff, 0x7fff);
        let q2 = fmin_bits(snan, zero);
        assert_ne!(q2 & (1u128 << 111), 0, "fmin(sNaN, 0) must be quiet");
        let one = Fp128::from_i64(1).to_binary128(RoundMode::ToNearest);
        assert_eq!(fmax_bits(one, zero), one);
        let mut out = 0u128;
        assert_eq!(canonicalize_bits(&mut out, one), 0);
        assert_eq!(out, one);
        assert_eq!(canonicalize_bits(&mut out, snan), 0);
        assert_eq!(out, snan | (1u128 << 111));
        let pinf = 0x7fffu128 << 112;
        assert_eq!(canonicalize_bits(&mut out, pinf), 0);
        assert_eq!(out, pinf);
    }

    #[test]
    fn getpayload_encodes_large_integer_payloads() {
        // 111-bit payload `0x7fffffffffffffffffffffffffff`.
        let payload = (1u128 << 111) - 1;
        let qnan = (0x7fffu128 << 112) | (1u128 << 111) | payload;
        let got = getpayload_bits(qnan);
        let expect =
            Fp128::from_parts(false, 110, payload << 16).to_binary128(RoundMode::ToNearest);
        assert_eq!(got, expect);
        assert_eq!(fmaxmag_bits(0, qnan), 0);
        assert_eq!(fminmag_bits(0, qnan), 0);

        let mut out = 0u128;
        assert_eq!(setpayload_bits(&mut out, got), 0);
        assert_eq!(out, qnan);
        let one_half =
            Fp128::from_parts(false, -1, 1u128 << 126).to_binary128(RoundMode::ToNearest);
        assert_eq!(setpayload_bits(&mut out, one_half), 1);
        assert_eq!(out, 0, "invalid setpayload stores +0");
        assert_eq!(setpayloadsig_bits(&mut out, expect), 0);
        assert_eq!(out & (1u128 << 111), 0);
        assert_eq!(out & payload, payload);
    }

    /// `errno` is process-global. Domain-error tests must not clear each other's `EDOM`.
    fn lock_errno() -> std::sync::MutexGuard<'static, ()> {
        crate::mathl::lock_errno()
    }

    #[test]
    fn sqrt_negative_sets_edom() {
        use crate::errno::{EDOM, get_errno, set_errno};

        let _errno = lock_errno();
        let mode = RoundMode::ToNearest;
        let qnan = Fp128::nan(false).to_binary128(mode);

        set_errno(0);
        assert_eq!(sqrt_binary128(Fp128::from_i64(-4), mode), qnan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        assert_eq!(sqrt_binary128(Fp128::inf(true), mode), qnan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        assert_eq!(
            sqrt_binary128(Fp128::from_i64(4), mode),
            Fp128::from_i64(2).to_binary128(mode)
        );
        assert_eq!(get_errno(), 0);

        set_errno(0);
        assert_eq!(
            sqrt_binary128(Fp128::zero(true), mode),
            Fp128::zero(true).to_binary128(mode)
        );
        assert_eq!(get_errno(), 0);
    }

    #[test]
    fn powr_negative_base_is_domain_error_before_nan() {
        use crate::errno::{EDOM, get_errno, set_errno};

        let _errno = lock_errno();
        set_errno(0);
        assert_eq!(powr(ONE.neg(), Fp128::nan(false)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        assert_eq!(powr(Fp128::inf(true), Fp128::nan(false)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        assert_eq!(powr(Fp128::inf(true), ZERO).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        assert_eq!(powr(ZERO.neg(), ZERO).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        assert_eq!(powr(Fp128::inf(false), ZERO).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        assert_eq!(powr(ONE, Fp128::inf(false)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);

        set_errno(0);
        let z = powr(ZERO.neg(), Fp128::from_i64(3));
        assert_eq!(z.kind, Kind::Zero);
        assert!(!z.neg);
        assert_eq!(get_errno(), 0);

        set_errno(0);
        assert_eq!(powr(Fp128::nan(true), ONE).kind, Kind::Nan);
        assert_eq!(get_errno(), 0);
    }

    #[test]
    fn exp2m1_at_16384_directed_saturates_without_overflow_exp() {
        // Exact `2^16384 - 1` must pack under directed modes to ±max with an
        // exponent below the overflow threshold (glibc intel96 expects no
        // `FE_OVERFLOW` for `exp2m1(0x4p+12)` downward/towardzero).
        let y = exp2m1(Fp128::from_i64(16_384));
        assert_eq!(y.kind, Kind::Normal);
        assert_eq!(y.exp, 16_383);
        let down = y.to_ldbl_mode(RoundMode::Downward, false);
        assert!(!down.is_inf);
        assert_eq!(down.sig, (1u128 << 64) - 1);
        let near = y.to_ldbl_mode(RoundMode::ToNearest, false);
        assert!(near.is_inf);
    }
}
