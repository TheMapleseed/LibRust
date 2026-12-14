//! C23 / TS 18661-4 libm additions and narrowing helpers.

use core::ffi::{c_double, c_float, c_int, c_long, c_longlong, c_uint, c_void};

use purelibc_core::math as core_math;

use crate::math::{
    exp2, exp10, exp10f, fma, fmax, fmaxf, fmin, fminf, ilogb, ilogbf, lgamma, lgamma_r, lgammaf,
    lgammaf_r, log1p, log1pf, log2, log10, log10f, pow, powf, scalbn, scalbnf, sqrt, sqrtf,
};
/// `FP_INT_UPWARD`.
pub const FP_INT_UPWARD: c_int = 0;
/// `FP_INT_DOWNWARD`.
pub const FP_INT_DOWNWARD: c_int = 1;
/// `FP_INT_TOWARDZERO`.
pub const FP_INT_TOWARDZERO: c_int = 2;
/// `FP_INT_TONEARESTFROMZERO`.
pub const FP_INT_TONEARESTFROMZERO: c_int = 3;
/// `FP_INT_TONEAREST`.
pub const FP_INT_TONEAREST: c_int = 4;

/// `FP_LLOGB0` on two's-complement long.
pub const FP_LLOGB0: c_long = c_long::MIN;
/// `FP_LLOGBNAN` on two's-complement long.
pub const FP_LLOGBNAN: c_long = c_long::MAX;

/// Obsolete `gamma` → `lgamma`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gamma(x: c_double) -> c_double {
    lgamma(x)
}

/// Obsolete `gammaf` → `lgammaf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gammaf(x: c_float) -> c_float {
    lgammaf(x)
}

/// Obsolete SVID math error callback (`matherr`); always reports "no handler".
///
/// # Safety
///
/// `exc` may be null; when non-null it is unread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn matherr(_exc: *mut c_void) -> c_int {
    0
}

/// Narrowing add (`fadd`): `(float)(x + y)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fadd(x: c_double, y: c_double) -> c_float {
    (x + y) as c_float
}

/// Narrowing subtract (`fsub`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fsub(x: c_double, y: c_double) -> c_float {
    (x - y) as c_float
}

/// Narrowing divide (`fdiv`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdiv(x: c_double, y: c_double) -> c_float {
    (x / y) as c_float
}

/// Narrowing fused multiply-add (`ffma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ffma(x: c_double, y: c_double, z: c_double) -> c_float {
    fma(x, y, z) as c_float
}

/// Narrowing square root (`fsqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fsqrt(x: c_double) -> c_float {
    sqrt(x) as c_float
}

/// TS 18661-1 `fmaxmag`: magnitude max that discards quiet NaN (like `fmax`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaxmag(x: c_double, y: c_double) -> c_double {
    if core_math::is_signaling_f64(x) || core_math::is_signaling_f64(y) {
        return core_math::fp_invalid_f64(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax > ay {
        x
    } else if ay > ax {
        y
    } else {
        fmax(x, y)
    }
}

/// Single-precision `fmaxmagf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaxmagf(x: c_float, y: c_float) -> c_float {
    if core_math::is_signaling_f32(x) || core_math::is_signaling_f32(y) {
        return core_math::fp_invalid_f32(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax > ay {
        x
    } else if ay > ax {
        y
    } else {
        fmaxf(x, y)
    }
}

/// TS 18661-1 `fminmag`: magnitude min that discards quiet NaN (like `fmin`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminmag(x: c_double, y: c_double) -> c_double {
    if core_math::is_signaling_f64(x) || core_math::is_signaling_f64(y) {
        return core_math::fp_invalid_f64(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax < ay {
        x
    } else if ay < ax {
        y
    } else {
        fmin(x, y)
    }
}

/// Single-precision `fminmagf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminmagf(x: c_float, y: c_float) -> c_float {
    if core_math::is_signaling_f32(x) || core_math::is_signaling_f32(y) {
        return core_math::fp_invalid_f32(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax < ay {
        x
    } else if ay < ax {
        y
    } else {
        fminf(x, y)
    }
}

/// `exp10(x) - 1` (`exp10m1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10m1(x: c_double) -> c_double {
    exp10(x) - 1.0
}

/// Single-precision `exp10m1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10m1f(x: c_float) -> c_float {
    exp10f(x) - 1.0
}

/// `exp2(x) - 1` (`exp2m1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp2m1(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    // Large negative: `2^x - 1 → -1` without a spurious `FE_UNDERFLOW` from a
    // vanishing `exp2(x)` intermediate (glibc `e_exp2m1`).
    if x <= -54.0 {
        if x.is_infinite() || x < -1075.0 {
            return -1.0;
        }
        // Inexact `-1` for finite large negatives (directed modes still land on -1).
        return -1.0 + core::hint::black_box(f64::from_bits(0x3cb0_0000_0000_0000));
    }
    // Moderate/large positive: `2^x - 1` has no cancellation; prefer `exp2`.
    if x >= 1.0 {
        // glibc: at the overflow boundary, downward / toward-zero return `+max`
        // without raising `FE_OVERFLOW` (the exact `2^1024 - 1` is finite in
        // unbounded exponent arithmetic before the final binary64 round).
        if x == 1024.0 {
            let rm = crate::fenv::current_round_mode();
            if matches!(
                rm,
                purelibc_core::math::RoundMode::Downward
                    | purelibc_core::math::RoundMode::TowardZero
            ) {
                return f64::MAX;
            }
        }
        let e = exp2(x);
        if !e.is_finite() {
            return e;
        }
        return e - 1.0;
    }
    // Near zero: `expm1(x · ln2)` keeps full precision (unlike `exp2(x) - 1`).
    crate::math::expm1(x * core::f64::consts::LN_2)
}

/// Single-precision `exp2m1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp2m1f(x: c_float) -> c_float {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    if x <= -24.0 {
        if x.is_infinite() {
            return -1.0;
        }
        // Exact result lies in (−1, 0). FE_TONEAREST / FE_DOWNWARD → −1;
        // FE_TOWARDZERO / FE_UPWARD → nextafterf(−1, 0).
        purelibc_core::math::raise_inexact_f32();
        let rm = crate::fenv::current_round_mode();
        if matches!(
            rm,
            purelibc_core::math::RoundMode::TowardZero | purelibc_core::math::RoundMode::Upward
        ) {
            return purelibc_core::math::nextafterf(-1.0, 0.0);
        }
        return -1.0;
    }
    if x >= 1.0 {
        if x.is_infinite() {
            return x;
        }
        let rm = crate::fenv::current_round_mode();
        let directed_max = matches!(
            rm,
            purelibc_core::math::RoundMode::Downward | purelibc_core::math::RoundMode::TowardZero
        );
        // At the overflow boundary `x == 128`, exact `2^128 − 1` is finite in
        // unbounded exponent; deliver `+max` without FE_OVERFLOW. For `x > 128`,
        // raise FE_OVERFLOW as well.
        if x == 128.0 && directed_max {
            purelibc_core::math::raise_inexact_f32();
            return f32::MAX;
        }
        if x > 128.0 && directed_max {
            let _ = purelibc_core::math::fp_overflow_f32(false);
            return f32::MAX;
        }
    }
    // High-precision `2^x − 1` via binary128, then mode-aware binary32 narrow.
    let x128 = purelibc_core::mathl::Fp128::from_f32(x);
    let one = purelibc_core::mathl::Fp128::from_f32(1.0);
    let y128 = if x.abs() >= 1.0 {
        // `|x| ≥ 1`: `exp2` is accurate and `exp2 − 1` has no catastrophic cancel.
        purelibc_core::mathl::sub(purelibc_core::mathl::exp2(x128), one)
    } else {
        // Near zero: `expm1(x · ln2)` keeps full significance.
        let ln2 = purelibc_core::mathl::Fp128::from_f64(core::f64::consts::LN_2);
        purelibc_core::mathl::expm1(purelibc_core::mathl::mul(x128, ln2))
    };
    purelibc_core::math::fp128_narrow_f32_mode(y128, false, crate::fenv::current_round_mode())
}

/// `log(1 + x)` alias preferred by C23 (`logp1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn logp1(x: c_double) -> c_double {
    log1p(x)
}

/// Single-precision `logp1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn logp1f(x: c_float) -> c_float {
    log1pf(x)
}

/// `log2(1 + x)` (`log2p1`).
///
/// Preserves signed zero. Tiny `|x|` uses a linear or `log1p` path so `1 + x`
/// cannot flush the addend. Huge positive `x` uses `log2(x)` because `1 + x`
/// overflows to infinity while `log2(1 + x)` stays finite (~1024).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2p1(x: c_double) -> c_double {
    if x == 0.0 {
        return x;
    }
    let ax = x.abs();
    // Linear region: avoids spurious underflow from `log1p` on tiny normals.
    if ax < f64::EPSILON * 0.5 {
        return x * core::f64::consts::LOG2_E;
    }
    if ax < 0.25 {
        return log1p(x) * core::f64::consts::LOG2_E;
    }
    // `2^53`: above this, `1 + x` is either `x` or overflows while `log2(1+x)` is finite.
    if x >= (1u64 << 53) as f64 {
        return log2(x);
    }
    log2(1.0 + x)
}

/// Single-precision `log2p1f`.
///
/// Evaluates in binary128 and narrows under the active rounding mode so
/// near-power-of-two vectors (glibc `max.ulp = 0`) stay exact.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2p1f(x: c_float) -> c_float {
    if x == 0.0 {
        return x;
    }
    let y = purelibc_core::mathl::log2p1(purelibc_core::mathl::Fp128::from_f32(x));
    purelibc_core::math::fp128_narrow_f32_mode(y, false, crate::fenv::current_round_mode())
}

/// `log10(1 + x)` (`log10p1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10p1(x: c_double) -> c_double {
    if x == 0.0 {
        return x;
    }
    let ax = x.abs();
    if ax < f64::EPSILON * 0.5 {
        return x * core::f64::consts::LOG10_E;
    }
    if ax < 0.25 {
        return log1p(x) * core::f64::consts::LOG10_E;
    }
    if x >= (1u64 << 53) as f64 {
        return log10(x);
    }
    log10(1.0 + x)
}

/// Single-precision `log10p1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10p1f(x: c_float) -> c_float {
    if x == 0.0 {
        return x;
    }
    let ax = x.abs();
    if ax < f32::EPSILON * 0.5 {
        return (f64::from(x) * core::f64::consts::LOG10_E) as c_float;
    }
    if ax < 0.25 {
        return (log1p(f64::from(x)) * core::f64::consts::LOG10_E) as c_float;
    }
    if x >= (1u32 << 24) as f32 {
        return log10f(x);
    }
    log10f(1.0 + x)
}

/// Reciprocal square root (`rsqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rsqrt(x: c_double) -> c_double {
    1.0 / sqrt(x)
}

/// Single-precision `rsqrtf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rsqrtf(x: c_float) -> c_float {
    1.0 / sqrtf(x)
}

/// `x^n` for integer `n` (`pown`; `n` is C `long long`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pown(x: c_double, n: c_longlong) -> c_double {
    pow(x, n as f64)
}

/// Single-precision `pownf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pownf(x: c_float, n: c_longlong) -> c_float {
    powf(x, n as c_float)
}

/// Power for positive bases (`powr`); domain errors become NaN + `FE_INVALID`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn powr(x: c_double, y: c_double) -> c_double {
    // Annex F / glibc: a negative base is a domain error even when `y` is NaN
    // (`powr(-1, qNaN)` must raise `FE_INVALID` and set `EDOM`).
    if x < 0.0 {
        return sqrt(-1.0);
    }
    // Remaining NaN operands quiet via `x + y` (unlike `pow`, which has 1/0 shortcuts).
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    // Annex F: `(±0,±0)`, `(+∞,±0)`, and `(1,±∞)` are invalid.
    // `-0` is not `< 0`, so treat signed zero via `x == 0.0` separately from negativity.
    if (x == 0.0 && y == 0.0)
        || (x.is_infinite() && x > 0.0 && y == 0.0)
        || (x == 1.0 && y.is_infinite())
    {
        return sqrt(-1.0);
    }
    // Canonicalize `-0` so `powr(-0, odd)` is `+0` / `+∞`, not the `pow` signed-zero path.
    let base = if x == 0.0 { 0.0 } else { x };
    pow(base, y)
}

/// Single-precision `powrf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn powrf(x: c_float, y: c_float) -> c_float {
    if x < 0.0 {
        return sqrtf(-1.0);
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if (x == 0.0 && y == 0.0)
        || (x.is_infinite() && x > 0.0 && y == 0.0)
        || (x == 1.0 && y.is_infinite())
    {
        return sqrtf(-1.0);
    }
    let base = if x == 0.0 { 0.0 } else { x };
    powf(base, y)
}

/// `x^(1/n)` (`rootn`; `n` is C `long long`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rootn(x: c_double, n: c_longlong) -> c_double {
    if n == 0 {
        return f64::NAN;
    }
    pow(x, 1.0 / (n as f64))
}

/// Single-precision `rootnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rootnf(x: c_float, n: c_longlong) -> c_float {
    if n == 0 {
        return f32::NAN;
    }
    powf(x, 1.0 / (n as c_float))
}

/// ISO C `compoundn(x, n)` = `(1 + x)^n` (`n` is C `long long`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compoundn(x: c_double, n: c_longlong) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    if x < -1.0 {
        return sqrt(-1.0);
    }
    if n == 0 {
        return 1.0;
    }
    if x.is_nan() {
        return x;
    }
    if x == -1.0 {
        return if n > 0 { 0.0 } else { 1.0 / 0.0 };
    }
    if x.is_infinite() {
        return if n > 0 { x } else { 0.0 };
    }
    pow(1.0 + x, n as f64)
}

/// Single-precision `compoundnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compoundnf(x: c_float, n: c_longlong) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    if x < -1.0 {
        return sqrtf(-1.0);
    }
    if n == 0 {
        return 1.0;
    }
    if x.is_nan() {
        return x;
    }
    if x == -1.0 {
        return if n > 0 { 0.0 } else { 1.0 / 0.0 };
    }
    if x.is_infinite() {
        return if n > 0 { x } else { 0.0 };
    }
    powf(1.0 + x, n as c_float)
}

/// Long `ilogb` (`llogb`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llogb(x: c_double) -> c_long {
    if x == 0.0 {
        return FP_LLOGB0;
    }
    if x.is_nan() {
        return FP_LLOGBNAN;
    }
    if x.is_infinite() {
        return c_long::MAX;
    }
    c_long::from(ilogb(x))
}

/// Single-precision `llogbf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llogbf(x: c_float) -> c_long {
    if x == 0.0 {
        return FP_LLOGB0;
    }
    if x.is_nan() {
        return FP_LLOGBNAN;
    }
    if x.is_infinite() {
        return c_long::MAX;
    }
    c_long::from(ilogbf(x))
}

/// Fractional significand in `[1, 2)` (`significand`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn significand(x: c_double) -> c_double {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    scalbn(x, -ilogb(x))
}

/// Single-precision `significandf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn significandf(x: c_float) -> c_float {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    scalbnf(x, -ilogbf(x))
}

/// Extract IEEE payload (`getpayload`).
///
/// # Safety
///
/// `x` must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpayload(x: *const c_double) -> c_double {
    if x.is_null() {
        return -1.0;
    }
    // SAFETY: caller provides a readable double.
    let v = unsafe { *x };
    if !v.is_nan() {
        return -1.0;
    }
    let bits = v.to_bits() & ((1u64 << 51) - 1);
    bits as c_double
}

/// Single-precision `getpayloadf`.
///
/// # Safety
///
/// `x` must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpayloadf(x: *const c_float) -> c_float {
    if x.is_null() {
        return -1.0;
    }
    // SAFETY: readable.
    let v = unsafe { *x };
    if !v.is_nan() {
        return -1.0;
    }
    let bits = v.to_bits() & 0x3f_ffff;
    bits as c_float
}

fn payload_ok_f64(payload: c_double, allow_zero: bool) -> bool {
    matches!(
        payload.partial_cmp(&0.0),
        Some(core::cmp::Ordering::Greater) | Some(core::cmp::Ordering::Equal)
    ) && (allow_zero || payload != 0.0)
        && payload == crate::math::floor(payload)
        && payload < ((1u64 << 51) as f64)
}

fn payload_ok_f32(payload: c_float, allow_zero: bool) -> bool {
    matches!(
        payload.partial_cmp(&0.0),
        Some(core::cmp::Ordering::Greater) | Some(core::cmp::Ordering::Equal)
    ) && (allow_zero || payload != 0.0)
        && payload == crate::math::floorf(payload)
        && payload < 0x40_0000 as f32
}

/// Install a quiet-NaN payload (`setpayload`).
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayload(x: *mut c_double, payload: c_double) -> c_int {
    if x.is_null() || !payload_ok_f64(payload, true) {
        return 1;
    }
    let bits = (0x7ffu64 << 52) | (1u64 << 51) | (payload as u64);
    // SAFETY: writable.
    unsafe { *x = f64::from_bits(bits) };
    0
}

/// Single-precision `setpayloadf`.
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadf(x: *mut c_float, payload: c_float) -> c_int {
    if x.is_null() || !payload_ok_f32(payload, true) {
        return 1;
    }
    let bits = (0xffu32 << 23) | (1u32 << 22) | (payload as u32);
    // SAFETY: writable.
    unsafe { *x = f32::from_bits(bits) };
    0
}

/// Install a signaling-NaN payload (`setpayloadsig`).
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsig(x: *mut c_double, payload: c_double) -> c_int {
    if x.is_null() || !payload_ok_f64(payload, false) {
        return 1;
    }
    let bits = (0x7ffu64 << 52) | (payload as u64);
    // SAFETY: writable.
    unsafe { *x = f64::from_bits(bits) };
    0
}

/// Single-precision `setpayloadsigf`.
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsigf(x: *mut c_float, payload: c_float) -> c_int {
    if x.is_null() || !payload_ok_f32(payload, false) {
        return 1;
    }
    let bits = (0xffu32 << 23) | (payload as u32);
    // SAFETY: writable.
    unsafe { *x = f32::from_bits(bits) };
    0
}

/// Total ordering of floating values (`totalorder`).
///
/// # Safety
///
/// Both pointers must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn totalorder(x: *const c_double, y: *const c_double) -> c_int {
    if x.is_null() || y.is_null() {
        return 0;
    }
    // SAFETY: readable.
    let (a, b) = unsafe { (*x, *y) };
    let mut ax = a.to_bits() as i64;
    let mut bx = b.to_bits() as i64;
    if ax < 0 {
        ax = i64::MIN - ax;
    }
    if bx < 0 {
        bx = i64::MIN - bx;
    }
    i32::from(ax <= bx)
}

/// Single-precision `totalorderf`.
///
/// # Safety
///
/// Both pointers must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn totalorderf(x: *const c_float, y: *const c_float) -> c_int {
    if x.is_null() || y.is_null() {
        return 0;
    }
    // SAFETY: readable.
    let (a, b) = unsafe { (*x, *y) };
    let mut ax = a.to_bits() as i32;
    let mut bx = b.to_bits() as i32;
    if ax < 0 {
        ax = i32::MIN - ax;
    }
    if bx < 0 {
        bx = i32::MIN - bx;
    }
    i32::from(ax <= bx)
}

/// Total ordering of magnitudes (`totalordermag`).
///
/// # Safety
///
/// Both pointers must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermag(x: *const c_double, y: *const c_double) -> c_int {
    if x.is_null() || y.is_null() {
        return 0;
    }
    // SAFETY: readable.
    let (a, b) = unsafe { (*x, *y) };
    let ax = a.to_bits() & 0x7fff_ffff_ffff_ffff;
    let bx = b.to_bits() & 0x7fff_ffff_ffff_ffff;
    i32::from(ax <= bx)
}

/// Single-precision `totalordermagf`.
///
/// # Safety
///
/// Both pointers must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermagf(x: *const c_float, y: *const c_float) -> c_int {
    if x.is_null() || y.is_null() {
        return 0;
    }
    // SAFETY: readable.
    let (a, b) = unsafe { (*x, *y) };
    let ax = a.to_bits() & 0x7fff_ffff;
    let bx = b.to_bits() & 0x7fff_ffff;
    i32::from(ax <= bx)
}

fn round_ties_even(x: c_double) -> c_double {
    let t = crate::math::trunc(x);
    let frac = x - t;
    let af = frac.abs();
    if af < 0.5 {
        return t;
    }
    if af > 0.5 {
        return t + frac.signum();
    }
    // Tie: round to even integer.
    if (t as i64) & 1 == 0 {
        t
    } else {
        t + frac.signum()
    }
}

fn round_for_fromfp(x: c_double, round: c_int) -> c_double {
    match round {
        FP_INT_UPWARD => crate::math::ceil(x),
        FP_INT_DOWNWARD => crate::math::floor(x),
        FP_INT_TOWARDZERO => crate::math::trunc(x),
        FP_INT_TONEARESTFROMZERO => {
            let t = crate::math::trunc(x);
            let f = x - t;
            if f.abs() >= 0.5 {
                t + f.signum()
            } else {
                t
            }
        }
        FP_INT_TONEAREST => round_ties_even(x),
        // Unspecified rounding direction → truncate (glibc).
        _ => crate::math::trunc(x),
    }
}

/// glibc-style domain error: `EDOM` + invalid → quiet NaN.
fn fromfp_domain_f64() -> c_double {
    purelibc_core::errno::set_errno(purelibc_core::errno::EDOM);
    purelibc_core::math::fp_invalid_f64(1.0)
}

fn fromfp_domain_f32() -> c_float {
    purelibc_core::errno::set_errno(purelibc_core::errno::EDOM);
    purelibc_core::math::fp_invalid_f32(1.0)
}

/// Adjust `width` like glibc `fromfp_adjust_width` for binary64 (`DBL_MAX_EXP = 1024`).
fn fromfp_adjust_width_dbl(width: u32, unsigned: bool) -> u32 {
    let max = if unsigned { 1024u32 } else { 1025 };
    if width > max { max } else { width }
}

fn fromfp_in_range_signed(rx: c_double, width: u32) -> bool {
    if width == 0 || !rx.is_finite() {
        return false;
    }
    if rx == 0.0 {
        return true;
    }
    let exp = crate::math::ilogb(rx.abs());
    let max_e = if rx.is_sign_negative() {
        width as i32 - 1
    } else {
        width as i32 - 2
    };
    if exp > max_e {
        return false;
    }
    if rx.is_sign_negative() && exp == max_e {
        // Only exact `-2^(width-1)` is in range at the bound.
        let bound = -crate::math::scalbn(1.0, max_e);
        return rx == bound;
    }
    true
}

fn fromfp_in_range_unsigned(rx: c_double, width: u32) -> bool {
    if width == 0 || !rx.is_finite() || rx.is_sign_negative() {
        return false;
    }
    if rx == 0.0 {
        return true;
    }
    crate::math::ilogb(rx) <= width as i32 - 1
}

/// Convert floating value to signed integer as a `double` (glibc ABI).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfp(x: c_double, round: c_int, width: c_uint) -> c_double {
    let width = fromfp_adjust_width_dbl(width, false);
    let rx = round_for_fromfp(x, round);
    if !fromfp_in_range_signed(rx, width) {
        return fromfp_domain_f64();
    }
    rx
}

/// Single-precision `fromfpf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfpf(x: c_float, round: c_int, width: c_uint) -> c_float {
    let width = {
        let max = 129u32; // FLT_MAX_EXP + 1
        if width > max { max } else { width }
    };
    let rx = round_for_fromfp(f64::from(x), round) as c_float;
    if width == 0 || !rx.is_finite() {
        return fromfp_domain_f32();
    }
    if rx == 0.0 {
        return rx;
    }
    let exp = crate::math::ilogbf(rx.abs());
    let max_e = if rx.is_sign_negative() {
        width as i32 - 1
    } else {
        width as i32 - 2
    };
    if exp > max_e
        || (rx.is_sign_negative()
            && exp == max_e
            && rx != -crate::math::scalbnf(1.0, max_e))
    {
        return fromfp_domain_f32();
    }
    rx
}

/// Raise inexact when conversion is not exact (`fromfpx`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfpx(x: c_double, round: c_int, width: c_uint) -> c_double {
    let r = fromfp(x, round, width);
    if r.is_nan() {
        return r;
    }
    if r != x {
        purelibc_core::math::raise_inexact_f64();
    }
    r
}

/// Single-precision `fromfpxf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfpxf(x: c_float, round: c_int, width: c_uint) -> c_float {
    let r = fromfpf(x, round, width);
    if r.is_nan() {
        return r;
    }
    if r != x {
        purelibc_core::math::raise_inexact_f32();
    }
    r
}

/// Convert floating value to unsigned integer as a `double` (glibc ABI).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfp(x: c_double, round: c_int, width: c_uint) -> c_double {
    let width = fromfp_adjust_width_dbl(width, true);
    let rx = round_for_fromfp(x, round);
    if !fromfp_in_range_unsigned(rx, width) {
        return fromfp_domain_f64();
    }
    rx
}

/// Single-precision `ufromfpf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfpf(x: c_float, round: c_int, width: c_uint) -> c_float {
    let r = ufromfp(f64::from(x), round, width);
    if r.is_nan() {
        fromfp_domain_f32()
    } else {
        r as c_float
    }
}

/// Raise inexact when conversion is not exact (`ufromfpx`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfpx(x: c_double, round: c_int, width: c_uint) -> c_double {
    let r = ufromfp(x, round, width);
    if r.is_nan() {
        return r;
    }
    if r != x {
        purelibc_core::math::raise_inexact_f64();
    }
    r
}

/// Single-precision `ufromfpxf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfpxf(x: c_float, round: c_int, width: c_uint) -> c_float {
    let r = ufromfpf(x, round, width);
    if r.is_nan() {
        return r;
    }
    if r != x {
        purelibc_core::math::raise_inexact_f32();
    }
    r
}

/// Reentrant `lgamma` for `_Float32` (`lgammaf32_r`).
///
/// # Safety
///
/// `signp` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf32_r(x: c_float, signp: *mut c_int) -> c_float {
    // SAFETY: forwarded.
    unsafe { lgammaf_r(x, signp) }
}

/// Reentrant `lgamma` for `_Float64` (`lgammaf64_r`).
///
/// # Safety
///
/// `signp` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf64_r(x: c_double, signp: *mut c_int) -> c_double {
    // SAFETY: forwarded.
    unsafe { lgamma_r(x, signp) }
}

c_function_alias! {
    "gammaf32" => gammaf,
    "gammaf32x" => gamma,
    "gammaf64" => gamma,
    // `*f64x` for TS 18661 extras: `long double` ABI in `purelibc-arch` (not binary64).
    "exp10m1f32" => exp10m1f,
    "exp10m1f32x" => exp10m1,
    "exp10m1f64" => exp10m1,
    "exp2m1f32" => exp2m1f,
    "exp2m1f32x" => exp2m1,
    "exp2m1f64" => exp2m1,
    "logp1f32" => logp1f,
    "logp1f32x" => logp1,
    "logp1f64" => logp1,
    "log2p1f32" => log2p1f,
    "log2p1f32x" => log2p1,
    "log2p1f64" => log2p1,
    "log10p1f32" => log10p1f,
    "log10p1f32x" => log10p1,
    "log10p1f64" => log10p1,
    "rsqrtf32" => rsqrtf,
    "rsqrtf32x" => rsqrt,
    "rsqrtf64" => rsqrt,
    "pownf32" => pownf,
    "pownf32x" => pown,
    "pownf64" => pown,
    "powrf32" => powrf,
    "powrf32x" => powr,
    "powrf64" => powr,
    "rootnf32" => rootnf,
    "rootnf32x" => rootn,
    "rootnf64" => rootn,
    "compoundnf32" => compoundnf,
    "compoundnf32x" => compoundn,
    "compoundnf64" => compoundn,
    "llogbf32" => llogbf,
    "llogbf32x" => llogb,
    "llogbf64" => llogb,
    "significandf32" => significandf,
    "significandf32x" => significand,
    "significandf64" => significand,
    "fmaxmagf32" => fmaxmagf,
    "fmaxmagf32x" => fmaxmag,
    "fmaxmagf64" => fmaxmag,
    "fminmagf32" => fminmagf,
    "fminmagf32x" => fminmag,
    "fminmagf64" => fminmag,
    "fromfpf32" => fromfpf,
    "fromfpf32x" => fromfp,
    "fromfpf64" => fromfp,
    "fromfpxf32" => fromfpxf,
    "fromfpxf32x" => fromfpx,
    "fromfpxf64" => fromfpx,
    "ufromfpf32" => ufromfpf,
    "ufromfpf32x" => ufromfp,
    "ufromfpf64" => ufromfp,
    "ufromfpxf32" => ufromfpxf,
    "ufromfpxf32x" => ufromfpx,
    "ufromfpxf64" => ufromfpx,
    "getpayloadf32" => getpayloadf,
    "getpayloadf32x" => getpayload,
    "getpayloadf64" => getpayload,
    "setpayloadf32" => setpayloadf,
    "setpayloadf32x" => setpayload,
    "setpayloadf64" => setpayload,
    "setpayloadsigf32" => setpayloadsigf,
    "setpayloadsigf32x" => setpayloadsig,
    "setpayloadsigf64" => setpayloadsig,
    "totalorderf32" => totalorderf,
    "totalorderf32x" => totalorder,
    "totalorderf64" => totalorder,
    "totalordermagf32" => totalordermagf,
    "totalordermagf32x" => totalordermag,
    "totalordermagf64" => totalordermag,
    // Pre-C23 / SHLIB_COMPAT entry points used by `libm-test-compat_*`.
    // `*f64x` / `*f128` / `*l` payload and fromfp need binary128 bodies in arch.
    "compat_fromfp" => fromfp,
    "compat_fromfpf" => fromfpf,
    "compat_fromfpf32" => fromfpf,
    "compat_fromfpf32x" => fromfp,
    "compat_fromfpf64" => fromfp,
    "compat_fromfpx" => fromfpx,
    "compat_fromfpxf" => fromfpxf,
    "compat_fromfpxf32" => fromfpxf,
    "compat_fromfpxf32x" => fromfpx,
    "compat_fromfpxf64" => fromfpx,
    "compat_ufromfp" => ufromfp,
    "compat_ufromfpf" => ufromfpf,
    "compat_ufromfpf32" => ufromfpf,
    "compat_ufromfpf32x" => ufromfp,
    "compat_ufromfpf64" => ufromfp,
    "compat_ufromfpx" => ufromfpx,
    "compat_ufromfpxf" => ufromfpxf,
    "compat_ufromfpxf32" => ufromfpxf,
    "compat_ufromfpxf32x" => ufromfpx,
    "compat_ufromfpxf64" => ufromfpx,
    "compat_totalorder" => totalorder,
    "compat_totalorderf" => totalorderf,
    "compat_totalorderf32" => totalorderf,
    "compat_totalorderf32x" => totalorder,
    "compat_totalorderf64" => totalorder,
    "compat_totalordermag" => totalordermag,
    "compat_totalordermagf" => totalordermagf,
    "compat_totalordermagf32" => totalordermagf,
    "compat_totalordermagf32x" => totalordermag,
    "compat_totalordermagf64" => totalordermag,
}

/// Narrowing multiply (`fmul`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmul(x: c_double, y: c_double) -> c_float {
    (x * y) as c_float
}

/// Double-width add returning `double` (`f64add`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64add(x: c_double, y: c_double) -> c_double {
    x + y
}

/// Double-width subtract (`f64sub`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64sub(x: c_double, y: c_double) -> c_double {
    x - y
}

/// Double-width multiply (`f64mul`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64mul(x: c_double, y: c_double) -> c_double {
    x * y
}

/// Double-width divide (`f64div`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64div(x: c_double, y: c_double) -> c_double {
    x / y
}

/// Double-width fused multiply-add (`f64fma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64fma(x: c_double, y: c_double, z: c_double) -> c_double {
    fma(x, y, z)
}

/// Double-width square root (`f64sqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64sqrt(x: c_double) -> c_double {
    sqrt(x)
}

c_function_alias! {
    "f32add" => fadd,
    "f32sub" => fsub,
    "f32mul" => fmul,
    "f32div" => fdiv,
    "f32fma" => ffma,
    "f32sqrt" => fsqrt,
    "f32addf64" => fadd,
    "f32subf64" => fsub,
    "f32mulf64" => fmul,
    "f32divf64" => fdiv,
    "f32fmaf64" => ffma,
    "f32sqrtf64" => fsqrt,
    // `f32*f64x` / `f32x*f64x` / `f64*f64x` / `f64x*`: real `_Float64x` bodies in
    // `purelibc-arch` (binary128 on aarch64; x87 on x86_64).
    "f32xadd" => f64add,
    "f32xsub" => f64sub,
    "f32xmul" => f64mul,
    "f32xdiv" => f64div,
    "f32xfma" => f64fma,
    "f32xsqrt" => f64sqrt,
    "f32xaddf64" => f64add,
    "f32xsubf64" => f64sub,
    "f32xmulf64" => f64mul,
    "f32xdivf64" => f64div,
    "f32xfmaf64" => f64fma,
    "f32xsqrtf64" => f64sqrt,
    // `f64x*f128` narrowing and `frexp`/`modf`/`sincos`/`nan`/`lgamma*_r` for
    // `_Float64x`: real binary128/`long double` bodies in `purelibc-arch`.
}
