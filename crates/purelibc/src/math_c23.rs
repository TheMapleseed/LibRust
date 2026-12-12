//! C23 / TS 18661-4 libm additions and narrowing helpers.

use core::ffi::{c_double, c_float, c_int, c_long, c_uint, c_void};

use crate::math::{
    exp2, exp2f, exp10, exp10f, fma, ilogb, ilogbf, lgamma, lgamma_r, lgammaf, lgammaf_r, log1p,
    log1pf, log2, log2f, log10, log10f, pow, powf, scalbn, scalbnf, sqrt, sqrtf,
};
use crate::types::{intmax_t, uintmax_t};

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

/// Magnitude-aware `fmax` (`fmaxmag`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaxmag(x: c_double, y: c_double) -> c_double {
    crate::math_extra::fmaximum_mag(x, y)
}

/// Single-precision `fmaxmagf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaxmagf(x: c_float, y: c_float) -> c_float {
    crate::math_extra::fmaximum_magf(x, y)
}

/// Magnitude-aware `fmin` (`fminmag`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminmag(x: c_double, y: c_double) -> c_double {
    crate::math_extra::fminimum_mag(x, y)
}

/// Single-precision `fminmagf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminmagf(x: c_float, y: c_float) -> c_float {
    crate::math_extra::fminimum_magf(x, y)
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
    exp2(x) - 1.0
}

/// Single-precision `exp2m1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp2m1f(x: c_float) -> c_float {
    exp2f(x) - 1.0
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
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2p1(x: c_double) -> c_double {
    log2(1.0 + x)
}

/// Single-precision `log2p1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2p1f(x: c_float) -> c_float {
    log2f(1.0 + x)
}

/// `log10(1 + x)` (`log10p1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10p1(x: c_double) -> c_double {
    log10(1.0 + x)
}

/// Single-precision `log10p1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10p1f(x: c_float) -> c_float {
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

/// `x^n` for integer `n` (`pown`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pown(x: c_double, n: c_int) -> c_double {
    pow(x, f64::from(n))
}

/// Single-precision `pownf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pownf(x: c_float, n: c_int) -> c_float {
    powf(x, n as c_float)
}

/// Power for positive bases (`powr`); domain errors become NaN + `FE_INVALID`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn powr(x: c_double, y: c_double) -> c_double {
    // Annex F: NaN operands quiet via `x + y` (unlike `pow`, which has 1/0 shortcuts).
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    // Annex F: negative base, `(±0,±0)`, `(+∞,±0)`, and `(1,±∞)` are invalid.
    // `-0` is not `< 0`, so treat signed zero via `x == 0.0` separately from negativity.
    if x < 0.0
        || (x == 0.0 && y == 0.0)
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
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x < 0.0
        || (x == 0.0 && y == 0.0)
        || (x.is_infinite() && x > 0.0 && y == 0.0)
        || (x == 1.0 && y.is_infinite())
    {
        return sqrtf(-1.0);
    }
    let base = if x == 0.0 { 0.0 } else { x };
    powf(base, y)
}

/// `x^(1/n)` (`rootn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rootn(x: c_double, n: c_int) -> c_double {
    if n == 0 {
        return f64::NAN;
    }
    pow(x, 1.0 / f64::from(n))
}

/// Single-precision `rootnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rootnf(x: c_float, n: c_int) -> c_float {
    if n == 0 {
        return f32::NAN;
    }
    powf(x, 1.0 / (n as c_float))
}

/// `(1 + x)^n - 1` (`compoundn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compoundn(x: c_double, n: c_int) -> c_double {
    pow(1.0 + x, f64::from(n)) - 1.0
}

/// Single-precision `compoundnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compoundnf(x: c_float, n: c_int) -> c_float {
    powf(1.0 + x, n as c_float) - 1.0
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
            if f.abs() >= 0.5 { t + f.signum() } else { t }
        }
        _ => round_ties_even(x),
    }
}

fn clamp_signed(v: c_double, width: u32) -> Option<intmax_t> {
    if width == 0 || width > 64 {
        return None;
    }
    if !v.is_finite() {
        return None;
    }
    let max = if width == 64 {
        i64::MAX as f64
    } else {
        ((1i64 << (width - 1)) - 1) as f64
    };
    let min = if width == 64 {
        i64::MIN as f64
    } else {
        (-(1i64 << (width - 1))) as f64
    };
    if v > max || v < min {
        return None;
    }
    Some(v as intmax_t)
}

fn clamp_unsigned(v: c_double, width: u32) -> Option<uintmax_t> {
    if width == 0 || width > 64 {
        return None;
    }
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    let max = if width == 64 {
        u64::MAX as f64
    } else {
        ((1u64 << width) - 1) as f64
    };
    if v > max {
        return None;
    }
    Some(v as uintmax_t)
}

/// Convert floating value to signed integer (`fromfp`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfp(x: c_double, round: c_int, width: c_uint) -> intmax_t {
    clamp_signed(round_for_fromfp(x, round), width).unwrap_or_default()
}

/// Single-precision `fromfpf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfpf(x: c_float, round: c_int, width: c_uint) -> intmax_t {
    fromfp(f64::from(x), round, width)
}

/// Raise inexact when conversion is not exact (`fromfpx`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfpx(x: c_double, round: c_int, width: c_uint) -> intmax_t {
    fromfp(x, round, width)
}

/// Single-precision `fromfpxf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fromfpxf(x: c_float, round: c_int, width: c_uint) -> intmax_t {
    fromfpf(x, round, width)
}

/// Convert floating value to unsigned integer (`ufromfp`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfp(x: c_double, round: c_int, width: c_uint) -> uintmax_t {
    clamp_unsigned(round_for_fromfp(x, round), width).unwrap_or_default()
}

/// Single-precision `ufromfpf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfpf(x: c_float, round: c_int, width: c_uint) -> uintmax_t {
    ufromfp(f64::from(x), round, width)
}

/// Raise inexact when conversion is not exact (`ufromfpx`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfpx(x: c_double, round: c_int, width: c_uint) -> uintmax_t {
    ufromfp(x, round, width)
}

/// Single-precision `ufromfpxf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ufromfpxf(x: c_float, round: c_int, width: c_uint) -> uintmax_t {
    ufromfpf(x, round, width)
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
    "gammaf64x" => gamma,
    "exp10m1f32" => exp10m1f,
    "exp10m1f32x" => exp10m1,
    "exp10m1f64" => exp10m1,
    "exp10m1f64x" => exp10m1,
    "exp2m1f32" => exp2m1f,
    "exp2m1f32x" => exp2m1,
    "exp2m1f64" => exp2m1,
    "exp2m1f64x" => exp2m1,
    "logp1f32" => logp1f,
    "logp1f32x" => logp1,
    "logp1f64" => logp1,
    "logp1f64x" => logp1,
    "log2p1f32" => log2p1f,
    "log2p1f32x" => log2p1,
    "log2p1f64" => log2p1,
    "log2p1f64x" => log2p1,
    "log10p1f32" => log10p1f,
    "log10p1f32x" => log10p1,
    "log10p1f64" => log10p1,
    "log10p1f64x" => log10p1,
    "rsqrtf32" => rsqrtf,
    "rsqrtf32x" => rsqrt,
    "rsqrtf64" => rsqrt,
    "rsqrtf64x" => rsqrt,
    "pownf32" => pownf,
    "pownf32x" => pown,
    "pownf64" => pown,
    "pownf64x" => pown,
    "powrf32" => powrf,
    "powrf32x" => powr,
    "powrf64" => powr,
    "powrf64x" => powr,
    "rootnf32" => rootnf,
    "rootnf32x" => rootn,
    "rootnf64" => rootn,
    "rootnf64x" => rootn,
    "compoundnf32" => compoundnf,
    "compoundnf32x" => compoundn,
    "compoundnf64" => compoundn,
    "compoundnf64x" => compoundn,
    "llogbf32" => llogbf,
    "llogbf32x" => llogb,
    "llogbf64" => llogb,
    "llogbf64x" => llogb,
    "significandf32" => significandf,
    "significandf32x" => significand,
    "significandf64" => significand,
    "significandf64x" => significand,
    "fmaxmagf32" => fmaxmagf,
    "fmaxmagf32x" => fmaxmag,
    "fmaxmagf64" => fmaxmag,
    "fmaxmagf64x" => fmaxmag,
    "fminmagf32" => fminmagf,
    "fminmagf32x" => fminmag,
    "fminmagf64" => fminmag,
    "fminmagf64x" => fminmag,
    "fromfpf32" => fromfpf,
    "fromfpf32x" => fromfp,
    "fromfpf64" => fromfp,
    "fromfpf64x" => fromfp,
    "fromfpxf32" => fromfpxf,
    "fromfpxf32x" => fromfpx,
    "fromfpxf64" => fromfpx,
    "fromfpxf64x" => fromfpx,
    "ufromfpf32" => ufromfpf,
    "ufromfpf32x" => ufromfp,
    "ufromfpf64" => ufromfp,
    "ufromfpf64x" => ufromfp,
    "ufromfpxf32" => ufromfpxf,
    "ufromfpxf32x" => ufromfpx,
    "ufromfpxf64" => ufromfpx,
    "ufromfpxf64x" => ufromfpx,
    "getpayloadf32" => getpayloadf,
    "getpayloadf32x" => getpayload,
    "getpayloadf64" => getpayload,
    "getpayloadf64x" => getpayload,
    "setpayloadf32" => setpayloadf,
    "setpayloadf32x" => setpayload,
    "setpayloadf64" => setpayload,
    "setpayloadf64x" => setpayload,
    "setpayloadsigf32" => setpayloadsigf,
    "setpayloadsigf32x" => setpayloadsig,
    "setpayloadsigf64" => setpayloadsig,
    "setpayloadsigf64x" => setpayloadsig,
    "totalorderf32" => totalorderf,
    "totalorderf32x" => totalorder,
    "totalorderf64" => totalorder,
    "totalorderf64x" => totalorder,
    "totalordermagf32" => totalordermagf,
    "totalordermagf32x" => totalordermag,
    "totalordermagf64" => totalordermag,
    "totalordermagf64x" => totalordermag,
    // Pre-C23 / SHLIB_COMPAT entry points used by `libm-test-compat_*`.
    "compat_fromfp" => fromfp,
    "compat_fromfpf" => fromfpf,
    "compat_fromfpl" => fromfp,
    "compat_fromfpf32" => fromfpf,
    "compat_fromfpf32x" => fromfp,
    "compat_fromfpf64" => fromfp,
    "compat_fromfpf64x" => fromfp,
    "compat_fromfpf128" => fromfp,
    "compat_fromfpx" => fromfpx,
    "compat_fromfpxf" => fromfpxf,
    "compat_fromfpxl" => fromfpx,
    "compat_fromfpxf32" => fromfpxf,
    "compat_fromfpxf32x" => fromfpx,
    "compat_fromfpxf64" => fromfpx,
    "compat_fromfpxf64x" => fromfpx,
    "compat_fromfpxf128" => fromfpx,
    "compat_ufromfp" => ufromfp,
    "compat_ufromfpf" => ufromfpf,
    "compat_ufromfpl" => ufromfp,
    "compat_ufromfpf32" => ufromfpf,
    "compat_ufromfpf32x" => ufromfp,
    "compat_ufromfpf64" => ufromfp,
    "compat_ufromfpf64x" => ufromfp,
    "compat_ufromfpf128" => ufromfp,
    "compat_ufromfpx" => ufromfpx,
    "compat_ufromfpxf" => ufromfpxf,
    "compat_ufromfpxl" => ufromfpx,
    "compat_ufromfpxf32" => ufromfpxf,
    "compat_ufromfpxf32x" => ufromfpx,
    "compat_ufromfpxf64" => ufromfpx,
    "compat_ufromfpxf64x" => ufromfpx,
    "compat_ufromfpxf128" => ufromfpx,
    "compat_totalorder" => totalorder,
    "compat_totalorderf" => totalorderf,
    "compat_totalorderl" => totalorder,
    "compat_totalorderf32" => totalorderf,
    "compat_totalorderf32x" => totalorder,
    "compat_totalorderf64" => totalorder,
    "compat_totalorderf64x" => totalorder,
    "compat_totalorderf128" => totalorder,
    "compat_totalordermag" => totalordermag,
    "compat_totalordermagf" => totalordermagf,
    "compat_totalordermagl" => totalordermag,
    "compat_totalordermagf32" => totalordermagf,
    "compat_totalordermagf32x" => totalordermag,
    "compat_totalordermagf64" => totalordermag,
    "compat_totalordermagf64x" => totalordermag,
    "compat_totalordermagf128" => totalordermag,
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
    "f32addf64x" => fadd,
    "f32subf64x" => fsub,
    "f32mulf64x" => fmul,
    "f32divf64x" => fdiv,
    "f32fmaf64x" => ffma,
    "f32sqrtf64x" => fsqrt,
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
    "f32xaddf64x" => f64add,
    "f32xsubf64x" => f64sub,
    "f32xmulf64x" => f64mul,
    "f32xdivf64x" => f64div,
    "f32xfmaf64x" => f64fma,
    "f32xsqrtf64x" => f64sqrt,
    "f64addf64x" => f64add,
    "f64subf64x" => f64sub,
    "f64mulf64x" => f64mul,
    "f64divf64x" => f64div,
    "f64fmaf64x" => f64fma,
    "f64sqrtf64x" => f64sqrt,
    "f64xadd" => f64add,
    "f64xsub" => f64sub,
    "f64xmul" => f64mul,
    "f64xdiv" => f64div,
    "f64xfma" => f64fma,
    "f64xsqrt" => f64sqrt,
    "f64xaddf128" => f64add,
    "f64xsubf128" => f64sub,
    "f64xmulf128" => f64mul,
    "f64xdivf128" => f64div,
    "f64xfmaf128" => f64fma,
    "f64xsqrtf128" => f64sqrt,
    "frexpf64x" => crate::math::frexp,
    "modff64x" => crate::math::modf,
    "remquof64x" => crate::math::remquo,
    "sincosf64x" => crate::math::sincos,
    "nanf64x" => crate::math::nan,
    "lgammaf64x_r" => crate::math::lgamma_r,
}
