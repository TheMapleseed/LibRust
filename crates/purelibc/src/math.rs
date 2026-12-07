//! Pure-Rust IEEE-754 math library (`<math.h>`), delegating safe core math to
//! [`purelibc_core::math`], hardware square root to [`purelibc_arch::fenv`], and
//! `long double` ABI shims to [`purelibc_arch::ldbl`].

use core::ffi::{c_char, c_double, c_float, c_int, c_long, c_longlong};

pub use purelibc_arch::ldbl::signgam;
#[cfg(target_arch = "aarch64")]
pub use purelibc_arch::ldbl::{
    acosl, asinhl, asinl, atan2l, atanhl, atanl, cbrtl, ceill, copysignl, coshl, cosl, erfcl, erfl,
    exp2l, exp10l, expl, expm1l, fabsl, fdiml, floorl, fmal, fmaxl, fminl, fmodl, frexpl, hypotl,
    ilogbl, ldexpl, lgammal, lgammal_r, llrintl, llroundl, log1pl, log2l, log10l, logbl, logl,
    lrintl, lroundl, modfl, nanl, nearbyintl, nextafterl, nexttoward, nexttowardf, nexttowardl,
    pow10l, powl, remainderl, remquol, rintl, roundl, scalblnl, scalbnl, sincosl, sinhl, sinl,
    sqrtl, tanhl, tanl, tgammal, truncl,
};
use purelibc_core::math::{self as core_math, RoundMode};

use crate::fenv::{FE_DOWNWARD, FE_TOWARDZERO, FE_UPWARD, fegetround};
use crate::ffi::{cstr, write_out};

#[inline]
fn active_round_mode() -> RoundMode {
    match fegetround() {
        FE_DOWNWARD => RoundMode::Downward,
        FE_UPWARD => RoundMode::Upward,
        FE_TOWARDZERO => RoundMode::TowardZero,
        _ => RoundMode::ToNearest,
    }
}

#[cold]
#[inline(never)]
fn nudge_f32_subnormal(v: f64, factor: f64) -> c_float {
    (core::hint::black_box(v) * core::hint::black_box(factor)) as c_float
}

#[inline]
fn narrow_f32_below(v: f64) -> c_float {
    const BELOW_ONE: f64 = f64::from_bits(0x3fef_ffff_ffff_ffff);
    if v != 0.0 && core_math::f64_abs(v) < f64::from(f32::MIN_POSITIVE) {
        let f = v as c_float;
        if v == f64::from(f) {
            return nudge_f32_subnormal(v, BELOW_ONE);
        }
        return f;
    }
    v as c_float
}

#[inline]
fn narrow_f32_above(v: f64) -> c_float {
    const ABOVE_ONE: f64 = f64::from_bits(0x3ff0_0000_0000_0001);
    if v != 0.0 && core_math::f64_abs(v) < f64::from(f32::MIN_POSITIVE) {
        let f = v as c_float;
        if v == f64::from(f) {
            return nudge_f32_subnormal(v, ABOVE_ONE);
        }
        return f;
    }
    v as c_float
}

/// Absolute value (`fabs`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fabs(x: c_double) -> c_double {
    core_math::f64_abs(x)
}

/// Single-precision absolute value (`fabsf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fabsf(x: c_float) -> c_float {
    core_math::f32_abs(x)
}

/// Copies sign of `y` onto `x` (`copysign`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn copysign(x: c_double, y: c_double) -> c_double {
    core_math::f64_copysign(x, y)
}

/// Single-precision `copysignf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn copysignf(x: c_float, y: c_float) -> c_float {
    core_math::f32_copysign(x, y)
}

/// TS 18661 `_Float32` `copysign` (`copysignf32`): same ABI as `copysignf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn copysignf32(x: c_float, y: c_float) -> c_float {
    core_math::f32_copysign(x, y)
}

/// TS 18661 `_Float64` `copysign` (`copysignf64`): same ABI as `copysign`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn copysignf64(x: c_double, y: c_double) -> c_double {
    core_math::f64_copysign(x, y)
}

/// TS 18661 `_Float32x` `copysign` (`copysignf32x`): same ABI as `copysign`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn copysignf32x(x: c_double, y: c_double) -> c_double {
    core_math::f64_copysign(x, y)
}

/// Square root (`sqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sqrt(x: c_double) -> c_double {
    purelibc_arch::fenv::sqrt_f64(x)
}

/// Single-precision square root (`sqrtf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sqrtf(x: c_float) -> c_float {
    purelibc_arch::fenv::sqrt_f32(x)
}

/// Cube root (`cbrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cbrt(x: c_double) -> c_double {
    core_math::f64_cbrt(x)
}

/// Single-precision cube root (`cbrtf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cbrtf(x: c_float) -> c_float {
    core_math::f64_cbrt(f64::from(x)) as c_float
}

/// Floating-point remainder of `x / y` (`fmod`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmod(x: c_double, y: c_double) -> c_double {
    core_math::f64_fmod(x, y)
}

/// Single-precision `fmodf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmodf(x: c_float, y: c_float) -> c_float {
    core_math::f32_fmod(x, y)
}

/// Truncate toward `-infinity` (`floor`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn floor(x: c_double) -> c_double {
    core_math::f64_floor(x)
}

/// Single-precision `floorf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn floorf(x: c_float) -> c_float {
    core_math::f32_floor(x)
}

/// Truncate toward `+infinity` (`ceil`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ceil(x: c_double) -> c_double {
    core_math::f64_ceil(x)
}

/// Single-precision `ceilf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ceilf(x: c_float) -> c_float {
    core_math::f32_ceil(x)
}

/// Truncate toward zero (`trunc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn trunc(x: c_double) -> c_double {
    core_math::f64_trunc(x)
}

/// Single-precision `truncf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn truncf(x: c_float) -> c_float {
    core_math::f32_trunc(x)
}

/// Round to nearest integer, ties away from zero (`round`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn round(x: c_double) -> c_double {
    core_math::f64_round(x)
}

/// Single-precision `roundf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn roundf(x: c_float) -> c_float {
    core_math::f32_round(x)
}

/// Round to nearest integer, ties to even (`roundeven`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn roundeven(x: c_double) -> c_double {
    core_math::f64_round_even(x)
}

/// Single-precision `roundevenf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn roundevenf(x: c_float) -> c_float {
    core_math::f32_round_even(x)
}

/// Round according to active rounding direction (`rint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rint(x: c_double) -> c_double {
    let r = core_math::f64_rint_mode(x, active_round_mode());
    if x.is_finite() && r != x {
        core_math::raise_inexact_f64();
    }
    r
}

/// Single-precision `rintf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rintf(x: c_float) -> c_float {
    let r = core_math::f32_rint_mode(x, active_round_mode());
    if x.is_finite() && r != x {
        core_math::raise_inexact_f32();
    }
    r
}

/// Round according to active rounding direction without raising `FE_INEXACT` (`nearbyint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nearbyint(x: c_double) -> c_double {
    core_math::f64_rint_mode(x, active_round_mode())
}

/// Single-precision `nearbyintf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nearbyintf(x: c_float) -> c_float {
    core_math::f32_rint_mode(x, active_round_mode())
}

/// Round to `long` using active rounding mode (`lrint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lrint(x: c_double) -> c_long {
    core_math::f64_rint_to_i64(x, active_round_mode()) as c_long
}

/// Single-precision `lrintf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lrintf(x: c_float) -> c_long {
    core_math::f32_rint_to_i64(x, active_round_mode()) as c_long
}

/// Round to `long long` using active rounding mode (`llrint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llrint(x: c_double) -> c_longlong {
    core_math::f64_rint_to_i64(x, active_round_mode()) as c_longlong
}

/// Single-precision `llrintf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llrintf(x: c_float) -> c_longlong {
    core_math::f32_rint_to_i64(x, active_round_mode()) as c_longlong
}

/// Round to `long`, ties away from zero (`lround`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lround(x: c_double) -> c_long {
    core_math::f64_round_to_i64(x) as c_long
}

/// Single-precision `lroundf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lroundf(x: c_float) -> c_long {
    core_math::f32_round_to_i64(x) as c_long
}

/// Round to `long long`, ties away from zero (`llround`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llround(x: c_double) -> c_longlong {
    core_math::f64_round_to_i64(x) as c_longlong
}

/// Single-precision `llroundf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llroundf(x: c_float) -> c_longlong {
    core_math::f32_round_to_i64(x) as c_longlong
}

/// Positive difference (`fdim`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdim(x: c_double, y: c_double) -> c_double {
    core_math::f64_fdim(x, y)
}

/// Single-precision `fdimf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdimf(x: c_float, y: c_float) -> c_float {
    core_math::f32_fdim(x, y)
}

/// Maximum of two doubles, propagating non-NaN (`fmax`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmax(x: c_double, y: c_double) -> c_double {
    core_math::f64_fmax(x, y)
}

/// Single-precision `fmaxf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaxf(x: c_float, y: c_float) -> c_float {
    core_math::f32_fmax(x, y)
}

/// Minimum of two doubles, propagating non-NaN (`fmin`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmin(x: c_double, y: c_double) -> c_double {
    core_math::f64_fmin(x, y)
}

/// Single-precision `fminf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminf(x: c_float, y: c_float) -> c_float {
    core_math::f32_fmin(x, y)
}

/// Fused multiply-add `(x * y) + z` (`fma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fma(x: c_double, y: c_double, z: c_double) -> c_double {
    core_math::f64_fma_mode(x, y, z, active_round_mode())
}

/// Single-precision fused multiply-add (`fmaf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaf(x: c_float, y: c_float, z: c_float) -> c_float {
    core_math::f32_fma_mode(x, y, z, active_round_mode())
}

/// IEEE-754 remainder (`remainder`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn remainder(x: c_double, y: c_double) -> c_double {
    core_math::f64_remquo(x, y).0
}

/// Single-precision IEEE-754 remainder (`remainderf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn remainderf(x: c_float, y: c_float) -> c_float {
    core_math::f32_remquo(x, y).0
}

/// Legacy alias for `remainder` (`drem`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn drem(x: c_double, y: c_double) -> c_double {
    remainder(x, y)
}

/// Legacy alias for `remainderf` (`dremf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dremf(x: c_float, y: c_float) -> c_float {
    remainderf(x, y)
}

/// Remainder and quotient bits (`remquo`).
///
/// # Safety
///
/// `quo` must be null or writable for `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn remquo(x: c_double, y: c_double, quo: *mut c_int) -> c_double {
    let (r, q) = core_math::f64_remquo(x, y);
    // SAFETY: `quo` is null or writable per caller contract.
    unsafe { write_out(quo, q) };
    r
}

/// Single-precision remainder and quotient bits (`remquof`).
///
/// # Safety
///
/// `quo` must be null or writable for `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn remquof(x: c_float, y: c_float, quo: *mut c_int) -> c_float {
    let (r, q) = core_math::f32_remquo(x, y);
    // SAFETY: `quo` is null or writable per caller contract.
    unsafe { write_out(quo, q) };
    r
}

/// Scales `x` by `2^n` (`scalbn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalbn(x: c_double, n: c_int) -> c_double {
    core_math::scalbn(x, n)
}

/// Scales `x` by `2^n` (`scalbnf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalbnf(x: c_float, n: c_int) -> c_float {
    core_math::scalbnf(x, n)
}

/// Scales `x` by `2^n` (`scalbln`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalbln(x: c_double, n: c_long) -> c_double {
    let clamped = n.clamp(i64::from(c_int::MIN), i64::from(c_int::MAX)) as c_int;
    core_math::scalbn(x, clamped)
}

/// Scales `x` by `2^n` (`scalblnf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalblnf(x: c_float, n: c_long) -> c_float {
    let clamped = n.clamp(i64::from(c_int::MIN), i64::from(c_int::MAX)) as c_int;
    core_math::scalbnf(x, clamped)
}

/// Scales `x` by `2^exp` (`ldexp`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ldexp(x: c_double, exp: c_int) -> c_double {
    core_math::scalbn(x, exp)
}

/// Scales `x` by `2^exp` (`ldexpf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ldexpf(x: c_float, exp: c_int) -> c_float {
    core_math::scalbnf(x, exp)
}

/// Legacy POSIX `scalb(x, exp)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalb(x: c_double, exp: c_double) -> c_double {
    core_math::f64_scalb(x, exp)
}

/// Legacy POSIX `scalbf(x, exp)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalbf(x: c_float, exp: c_float) -> c_float {
    core_math::f32_scalb(x, exp)
}

/// Splits `x` into normalized fraction `[0.5, 1)` and integral power of 2 in `*exp` (`frexp`).
///
/// # Safety
///
/// `exp` must point to writable `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn frexp(x: c_double, exp: *mut c_int) -> c_double {
    let (frac, e) = core_math::frexp_pair(x);
    // SAFETY: `exp` is null or writable per caller contract.
    unsafe { write_out(exp, e) };
    frac
}

/// Splits `x` into normalized fraction `[0.5, 1)` and integral power of 2 in `*exp` (`frexpf`).
///
/// # Safety
///
/// `exp` must point to writable `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn frexpf(x: c_float, exp: *mut c_int) -> c_float {
    let (frac, e) = core_math::frexpf_pair(x);
    // SAFETY: `exp` is null or writable per caller contract.
    unsafe { write_out(exp, e) };
    frac
}

/// Splits `x` into integral (`*iptr`) and fractional return value (`modf`).
///
/// # Safety
///
/// `iptr` must point to writable `c_double`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn modf(x: c_double, iptr: *mut c_double) -> c_double {
    let (frac, int_part) = core_math::modf_pair(x);
    // SAFETY: `iptr` is null or writable per caller contract.
    unsafe { write_out(iptr, int_part) };
    frac
}

/// Splits `x` into integral (`*iptr`) and fractional return value (`modff`).
///
/// # Safety
///
/// `iptr` must point to writable `c_float`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn modff(x: c_float, iptr: *mut c_float) -> c_float {
    let (frac, int_part) = core_math::modf_pair(f64::from(x));
    // SAFETY: `iptr` is null or writable per caller contract.
    unsafe { write_out(iptr, int_part as c_float) };
    frac as c_float
}

/// Binary exponent of `x` as `c_int` (`ilogb`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ilogb(x: c_double) -> c_int {
    core_math::ilogb(x)
}

/// Binary exponent of `x` as `c_int` (`ilogbf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ilogbf(x: c_float) -> c_int {
    core_math::ilogbf(x)
}

/// Unbiased exponent of `x` (`logb`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn logb(x: c_double) -> c_double {
    core_math::logb(x)
}

/// Unbiased exponent of `x` (`logbf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn logbf(x: c_float) -> c_float {
    core_math::logbf(x)
}

/// Next representable double after `x` toward `y` (`nextafter`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nextafter(x: c_double, y: c_double) -> c_double {
    core_math::nextafter(x, y)
}

/// Next representable float after `x` toward `y` (`nextafterf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nextafterf(x: c_float, y: c_float) -> c_float {
    core_math::nextafterf(x, y)
}

/// Quiet NaN (`nan`).
///
/// # Safety
///
/// `tagp` must be null or point to a NUL-terminated tag string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nan(tagp: *const c_char) -> c_double {
    // SAFETY: `tagp` is null or NUL-terminated per caller contract.
    core_math::nan_f64_from_bytes(unsafe { cstr(tagp) })
}

/// Quiet NaN (`nanf`).
///
/// # Safety
///
/// `tagp` must be null or point to a NUL-terminated tag string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nanf(tagp: *const c_char) -> c_float {
    // SAFETY: `tagp` is null or NUL-terminated per caller contract.
    core_math::nan_f32_from_bytes(unsafe { cstr(tagp) })
}

/// Sine (`sin`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sin(x: c_double) -> c_double {
    core_math::sin(x)
}

/// Single-precision sine (`sinf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinf(x: c_float) -> c_float {
    narrow_f32_below(core_math::sin(f64::from(x)))
}

/// Cosine (`cos`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cos(x: c_double) -> c_double {
    core_math::cos(x)
}

/// Single-precision cosine (`cosf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cosf(x: c_float) -> c_float {
    core_math::cos(f64::from(x)) as c_float
}

/// Simultaneous sine and cosine (`sincos`).
///
/// # Safety
///
/// `sinp` and `cosp` must be null or writable for `c_double`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sincos(x: c_double, sinp: *mut c_double, cosp: *mut c_double) {
    let s = core_math::sin(x);
    let c = core_math::cos(x);
    // SAFETY: `sinp` and `cosp` are null or writable per caller contract.
    unsafe {
        write_out(sinp, s);
        write_out(cosp, c);
    }
}

/// Simultaneous single-precision sine and cosine (`sincosf`).
///
/// # Safety
///
/// `sinp` and `cosp` must be null or writable for `c_float`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sincosf(x: c_float, sinp: *mut c_float, cosp: *mut c_float) {
    let xf = f64::from(x);
    let s = narrow_f32_below(core_math::sin(xf));
    let c = core_math::cos(xf) as c_float;
    // SAFETY: `sinp` and `cosp` are null or writable per caller contract.
    unsafe {
        write_out(sinp, s);
        write_out(cosp, c);
    }
}

/// Tangent (`tan`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tan(x: c_double) -> c_double {
    core_math::tan(x)
}

/// Single-precision tangent (`tanf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanf(x: c_float) -> c_float {
    narrow_f32_above(core_math::tan(f64::from(x)))
}

/// Arc tangent (`atan`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atan(x: c_double) -> c_double {
    core_math::atan(x)
}

/// Single-precision arc tangent (`atanf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atanf(x: c_float) -> c_float {
    narrow_f32_below(core_math::atan(f64::from(x)))
}

/// Two-argument arc tangent `atan2(y, x)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atan2(y: c_double, x: c_double) -> c_double {
    core_math::atan2(y, x)
}

/// Single-precision two-argument arc tangent (`atan2f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atan2f(y: c_float, x: c_float) -> c_float {
    narrow_f32_below(core_math::atan2(f64::from(y), f64::from(x)))
}

/// Arc sine (`asin`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asin(x: c_double) -> c_double {
    core_math::asin(x)
}

/// Single-precision arc sine (`asinf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinf(x: c_float) -> c_float {
    narrow_f32_above(core_math::asin(f64::from(x)))
}

/// Arc cosine (`acos`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acos(x: c_double) -> c_double {
    core_math::acos(x)
}

/// Single-precision arc cosine (`acosf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acosf(x: c_float) -> c_float {
    core_math::acos(f64::from(x)) as c_float
}

/// Base-$e$ exponential (`exp`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp(x: c_double) -> c_double {
    core_math::exp(x)
}

/// Single-precision base-$e$ exponential (`expf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn expf(x: c_float) -> c_float {
    core_math::exp(f64::from(x)) as c_float
}

/// Base-2 exponential (`exp2`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp2(x: c_double) -> c_double {
    core_math::exp2(x)
}

/// Single-precision base-2 exponential (`exp2f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp2f(x: c_float) -> c_float {
    core_math::exp2(f64::from(x)) as c_float
}

/// Base-10 exponential (`exp10`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10(x: c_double) -> c_double {
    core_math::exp10(x)
}

/// Single-precision base-10 exponential (`exp10f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10f(x: c_float) -> c_float {
    core_math::exp10(f64::from(x)) as c_float
}

/// Legacy GNU alias for `exp10` (`pow10`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pow10(x: c_double) -> c_double {
    core_math::exp10(x)
}

/// Legacy GNU alias for `exp10f` (`pow10f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pow10f(x: c_float) -> c_float {
    core_math::exp10(f64::from(x)) as c_float
}

/// Accurate `exp(x) - 1` (`expm1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn expm1(x: c_double) -> c_double {
    core_math::expm1(x)
}

/// Single-precision accurate `exp(x) - 1` (`expm1f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn expm1f(x: c_float) -> c_float {
    let v = core_math::expm1(f64::from(x));
    if x < 0.0 {
        narrow_f32_below(v)
    } else {
        narrow_f32_above(v)
    }
}

/// Natural logarithm (`log`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log(x: c_double) -> c_double {
    core_math::log(x)
}

/// Single-precision natural logarithm (`logf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn logf(x: c_float) -> c_float {
    core_math::log(f64::from(x)) as c_float
}

/// Base-2 logarithm (`log2`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2(x: c_double) -> c_double {
    core_math::log2(x)
}

/// Single-precision base-2 logarithm (`log2f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2f(x: c_float) -> c_float {
    core_math::log2(f64::from(x)) as c_float
}

/// Base-10 logarithm (`log10`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10(x: c_double) -> c_double {
    core_math::log10(x)
}

/// Single-precision base-10 logarithm (`log10f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10f(x: c_float) -> c_float {
    core_math::log10(f64::from(x)) as c_float
}

/// Accurate `log(1 + x)` (`log1p`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log1p(x: c_double) -> c_double {
    core_math::log1p(x)
}

/// Single-precision accurate `log(1 + x)` (`log1pf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log1pf(x: c_float) -> c_float {
    let v = core_math::log1p(f64::from(x));
    if x < 0.0 {
        narrow_f32_above(v)
    } else {
        narrow_f32_below(v)
    }
}

/// Power function `x^y` (`pow`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pow(x: c_double, y: c_double) -> c_double {
    core_math::pow(x, y)
}

/// Single-precision power function `x^y` (`powf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn powf(x: c_float, y: c_float) -> c_float {
    core_math::pow(f64::from(x), f64::from(y)) as c_float
}

/// Hyperbolic sine (`sinh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinh(x: c_double) -> c_double {
    core_math::sinh(x)
}

/// Single-precision hyperbolic sine (`sinhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinhf(x: c_float) -> c_float {
    narrow_f32_above(core_math::sinh(f64::from(x)))
}

/// Hyperbolic cosine (`cosh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cosh(x: c_double) -> c_double {
    core_math::cosh(x)
}

/// Single-precision hyperbolic cosine (`coshf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn coshf(x: c_float) -> c_float {
    core_math::cosh(f64::from(x)) as c_float
}

/// Hyperbolic tangent (`tanh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanh(x: c_double) -> c_double {
    core_math::tanh(x)
}

/// Single-precision hyperbolic tangent (`tanhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanhf(x: c_float) -> c_float {
    narrow_f32_below(core_math::tanh(f64::from(x)))
}

/// Inverse hyperbolic sine (`asinh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinh(x: c_double) -> c_double {
    core_math::f64_asinh(x)
}

/// Single-precision `asinhf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinhf(x: c_float) -> c_float {
    narrow_f32_below(core_math::f64_asinh(f64::from(x)))
}

/// Inverse hyperbolic cosine (`acosh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acosh(x: c_double) -> c_double {
    core_math::f64_acosh(x)
}

/// Single-precision `acoshf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acoshf(x: c_float) -> c_float {
    core_math::f64_acosh(f64::from(x)) as c_float
}

/// Inverse hyperbolic tangent (`atanh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atanh(x: c_double) -> c_double {
    core_math::f64_atanh(x)
}

/// Single-precision `atanhf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atanhf(x: c_float) -> c_float {
    narrow_f32_above(core_math::f64_atanh(f64::from(x)))
}

/// Euclidean norm `sqrt(x^2 + y^2)` without spurious overflow/underflow (`hypot`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn hypot(x: c_double, y: c_double) -> c_double {
    core_math::hypot(x, y)
}

/// Single-precision Euclidean norm (`hypotf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn hypotf(x: c_float, y: c_float) -> c_float {
    core_math::hypot(f64::from(x), f64::from(y)) as c_float
}

/// Error function (`erf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erf(x: c_double) -> c_double {
    core_math::f64_erf(x)
}

/// Single-precision error function (`erff`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erff(x: c_float) -> c_float {
    narrow_f32_above(core_math::f64_erf(f64::from(x)))
}

/// Complementary error function (`erfc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erfc(x: c_double) -> c_double {
    core_math::f64_erfc(x)
}

/// Single-precision complementary error function (`erfcf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erfcf(x: c_float) -> c_float {
    core_math::f64_erfc(f64::from(x)) as c_float
}

/// Reentrant natural log of `|Gamma(x)|` (`lgamma_r`).
///
/// # Safety
///
/// `signp` must be null or writable for `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lgamma_r(x: c_double, signp: *mut c_int) -> c_double {
    let (v, s) = core_math::f64_lgamma_r(x);
    // SAFETY: `signp` is null or writable per caller contract.
    unsafe { write_out(signp, s) };
    v
}

/// Single-precision reentrant `lgammaf_r`.
///
/// # Safety
///
/// `signp` must be null or writable for `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf_r(x: c_float, signp: *mut c_int) -> c_float {
    let (v, s) = core_math::f64_lgamma_r(f64::from(x));
    // SAFETY: `signp` is null or writable per caller contract.
    unsafe { write_out(signp, s) };
    v as c_float
}

/// Natural log of `|Gamma(x)|`, storing sign in global `signgam` (`lgamma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lgamma(x: c_double) -> c_double {
    let (v, s) = core_math::f64_lgamma_r(x);
    // SAFETY: `signgam` is a single global integer required by POSIX `<math.h>`.
    unsafe { signgam = s };
    v
}

/// Single-precision `lgammaf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lgammaf(x: c_float) -> c_float {
    let (v, s) = core_math::f64_lgamma_r(f64::from(x));
    // SAFETY: `signgam` is a single global integer required by POSIX `<math.h>`.
    unsafe { signgam = s };
    v as c_float
}

/// Gamma function (`tgamma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tgamma(x: c_double) -> c_double {
    core_math::f64_tgamma(x)
}

/// Single-precision gamma function (`tgammaf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tgammaf(x: c_float) -> c_float {
    core_math::f64_tgamma(f64::from(x)) as c_float
}

/// Bessel function of the first kind of order 0 (`j0`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn j0(x: c_double) -> c_double {
    core_math::f64_j0(x)
}

/// Single-precision Bessel function `j0f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn j0f(x: c_float) -> c_float {
    core_math::f64_j0(f64::from(x)) as c_float
}

/// Bessel function of the first kind of order 1 (`j1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn j1(x: c_double) -> c_double {
    core_math::f64_j1(x)
}

/// Single-precision Bessel function `j1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn j1f(x: c_float) -> c_float {
    narrow_f32_below(core_math::f64_j1(f64::from(x)))
}

/// Bessel function of the first kind of order `n` (`jn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn jn(n: c_int, x: c_double) -> c_double {
    core_math::f64_jn(n, x)
}

/// Single-precision Bessel function `jnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn jnf(n: c_int, x: c_float) -> c_float {
    core_math::f64_jn(n, f64::from(x)) as c_float
}

/// Bessel function of the second kind of order 0 (`y0`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y0(x: c_double) -> c_double {
    core_math::f64_y0(x)
}

/// Single-precision Bessel function `y0f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y0f(x: c_float) -> c_float {
    core_math::f64_y0(f64::from(x)) as c_float
}

/// Bessel function of the second kind of order 1 (`y1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y1(x: c_double) -> c_double {
    core_math::f64_y1(x)
}

/// Single-precision Bessel function `y1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y1f(x: c_float) -> c_float {
    core_math::f64_y1(f64::from(x)) as c_float
}

/// Bessel function of the second kind of order `n` (`yn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn yn(n: c_int, x: c_double) -> c_double {
    core_math::f64_yn(n, x)
}

/// Single-precision Bessel function `ynf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ynf(n: c_int, x: c_float) -> c_float {
    core_math::f64_yn(n, f64::from(x)) as c_float
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::f64::consts::{FRAC_PI_2, FRAC_PI_4, PI};

    #[test]
    fn trig_exp_log_pow_match_ieee_values() {
        assert!((sin(0.0)).abs() < 1e-15);
        assert!((sin(FRAC_PI_2) - 1.0).abs() < 1e-15);
        assert!((cos(0.0) - 1.0).abs() < 1e-15);
        assert!((cos(PI) + 1.0).abs() < 1e-15);
        assert!((tan(FRAC_PI_4) - 1.0).abs() < 1e-15);
        assert!((atan(1.0) - FRAC_PI_4).abs() < 1e-15);
        assert!((atan2(1.0, -1.0) - 3.0 * FRAC_PI_4).abs() < 1e-15);
        assert!((asin(0.5) - PI / 6.0).abs() < 1e-15);
        assert!((acos(0.5) - PI / 3.0).abs() < 1e-15);
        assert!((exp(1.0) - core::f64::consts::E).abs() < 1e-15);
        assert!((log(core::f64::consts::E) - 1.0).abs() < 1e-15);
        assert!((log2(1024.0) - 10.0).abs() < 1e-15);
        assert!((pow(2.0, 10.0) - 1024.0).abs() < 1e-12);
        assert!((pow(-2.0, 3.0) + 8.0).abs() < 1e-12);
        assert!((hypot(3.0, 4.0) - 5.0).abs() < 1e-15);
        assert!((remainder(13.0, 4.0) - 1.0).abs() < 1e-15);
        assert!((j0(0.0) - 1.0).abs() < 1e-15);
    }

    #[test]
    fn rounding_fma_erf_gamma_and_remquo_work() {
        assert_eq!(floor(-1.5), -2.0);
        assert_eq!(ceil(-1.5), -1.0);
        assert_eq!(round(-2.5), -3.0);
        assert_eq!(roundeven(2.5), 2.0);
        assert_eq!(fmax(f64::NAN, 3.0), 3.0);
        assert_eq!(fmin(3.0, f64::NAN), 3.0);
        assert_eq!(
            fma(1.0 + f64::EPSILON, 1.0 - f64::EPSILON, -1.0),
            -(f64::EPSILON * f64::EPSILON)
        );
        assert!((cbrt(125.0) - 5.0).abs() < 1e-14);
        assert!((erf(1.0) - 0.842_700_792_949_714_9).abs() < 1e-14);
        assert!((tgamma(6.0) - 120.0).abs() < 1e-11);
        let mut q = 0;
        // SAFETY: `q` is valid stack storage.
        let r = unsafe { remquo(13.0, 4.0, &mut q) };
        assert_eq!(r, 1.0);
        assert_eq!(q, 3);
    }
}
