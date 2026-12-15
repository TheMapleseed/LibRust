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
use purelibc_core::classify;
use purelibc_core::math::{self as core_math, RoundMode};

use crate::errno::{EDOM, ERANGE, set_errno};
use crate::fenv::{
    FE_DIVBYZERO, FE_DOWNWARD, FE_INEXACT, FE_INVALID, FE_OVERFLOW, FE_TOWARDZERO, FE_UNDERFLOW,
    FE_UPWARD, feclearexcept, fegetround, feraiseexcept, fetestexcept,
};
use crate::ffi::{cstr, write_out};

/// Domain error for IEEE math: set `errno` and raise `FE_INVALID` (glibc).
#[inline]
pub(crate) fn math_domain_error() {
    set_errno(EDOM);
    let _ = feraiseexcept(FE_INVALID);
    // SVID `matherr` only for binaries that reference the pre-2.27 compat
    // symbols (`purelibc_enable_svid_matherr` via the test shim) and set
    // `_LIB_VERSION == _SVID_` (0). Modern binaries (glibc `test-matherr-3`)
    // must not observe a callback even when they define `matherr` themselves.
    // SAFETY: `_LIB_VERSION` is the process-global libm mode word.
    if crate::math_c23::svid_matherr_enabled() && unsafe { crate::math_extra::_LIB_VERSION } == 0 {
        let mut exc = crate::math_c23::MathException {
            type_: crate::math_c23::DOMAIN,
            name: core::ptr::null_mut(),
            arg1: 0.0,
            arg2: 0.0,
            retval: f64::NAN,
        };
        // SAFETY: default/`matherr` interposers accept a writable exception.
        let _ = unsafe { crate::math_c23::call_matherr(&mut exc) };
    }
}

/// Range error: overflow (`FE_OVERFLOW`) or underflow (`FE_UNDERFLOW`).
#[inline]
fn math_range_overflow() {
    set_errno(ERANGE);
    let _ = feraiseexcept(FE_OVERFLOW);
}

/// Range error for pole / divide-by-zero cases (`log(0)`, `atanh(±1)`).
#[inline]
fn math_range_divbyzero() {
    set_errno(ERANGE);
    let _ = feraiseexcept(FE_DIVBYZERO);
}

/// Range error for gradual underflow to zero.
#[inline]
fn math_range_underflow() {
    set_errno(ERANGE);
    let _ = feraiseexcept(FE_UNDERFLOW);
}

/// After an exponential-family call: set `ERANGE` when the result overflowed
/// or underflowed to zero from a non-zero finite input.
#[inline]
fn check_exp_range(x: c_double, r: c_double) -> c_double {
    if r.is_infinite() && x.is_finite() {
        math_range_overflow();
    } else if r == 0.0 && x.is_finite() && x != 0.0 {
        math_range_underflow();
    }
    r
}

/// Float variant of [`check_exp_range`].
#[inline]
fn check_expf_range(x: c_float, r: c_float) -> c_float {
    if r.is_infinite() && x.is_finite() {
        math_range_overflow();
    } else if r == 0.0 && x.is_finite() && x != 0.0 {
        math_range_underflow();
    }
    r
}

/// True when `x` is a signaling NaN (IEEE 754 binary64).
#[inline]
fn is_signaling_f64(x: c_double) -> bool {
    let bits = x.to_bits();
    let exp = (bits >> 52) & 0x7ff;
    let sig = bits & ((1u64 << 52) - 1);
    exp == 0x7ff && sig != 0 && (sig & (1u64 << 51)) == 0
}

/// True when `x` is a signaling NaN (IEEE 754 binary32).
#[inline]
fn is_signaling_f32(x: c_float) -> bool {
    let bits = x.to_bits();
    let exp = (bits >> 23) & 0xff;
    let sig = bits & ((1u32 << 23) - 1);
    exp == 0xff && sig != 0 && (sig & (1u32 << 22)) == 0
}

/// Quiet a signaling NaN operand and raise `FE_INVALID` (no `errno` change).
#[inline]
fn quiet_signaling_f64(x: c_double, y: c_double) -> Option<c_double> {
    if is_signaling_f64(x) || is_signaling_f64(y) {
        let _ = feraiseexcept(FE_INVALID);
        return Some(c_double::NAN);
    }
    None
}

/// Float variant of [`quiet_signaling_f64`].
#[inline]
fn quiet_signaling_f32(x: c_float, y: c_float) -> Option<c_float> {
    if is_signaling_f32(x) || is_signaling_f32(y) {
        let _ = feraiseexcept(FE_INVALID);
        return Some(c_float::NAN);
    }
    None
}

#[inline]
pub(crate) fn active_round_mode() -> RoundMode {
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
pub(crate) fn narrow_f32_below(v: f64) -> c_float {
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
pub(crate) fn narrow_f32_above(v: f64) -> c_float {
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

/// Narrow `f64 → f32` for complex float results that may underflow.
///
/// Rust `as f32` ignores the active rounding mode, so tinies that should become
/// a directed min-subnormal (glibc `clogf` / `clog10f`) are adjusted here and
/// `FE_UNDERFLOW`/`ERANGE` are raised when the binary32 result underflows.
#[inline]
pub(crate) fn narrow_f32_complex_part(v: f64) -> c_float {
    if !v.is_finite() || v == 0.0 {
        return v as c_float;
    }
    let av = core_math::f64_abs(v);
    if av >= f64::from(f32::MIN_POSITIVE) {
        return v as c_float;
    }
    // Below the binary32 min normal: result is subnormal or flushes to zero.
    let mode = active_round_mode();
    let f = match mode {
        RoundMode::Upward => {
            if v > 0.0 {
                let u = narrow_f32_above(v);
                if u == 0.0 {
                    f32::from_bits(1)
                } else {
                    u
                }
            } else {
                narrow_f32_above(v)
            }
        }
        RoundMode::Downward => {
            if v < 0.0 {
                let u = narrow_f32_below(v);
                if u == 0.0 {
                    f32::from_bits(0x8000_0001)
                } else {
                    u
                }
            } else {
                narrow_f32_below(v)
            }
        }
        RoundMode::TowardZero => narrow_f32_below(v),
        RoundMode::ToNearest => v as c_float,
    };
    if f == 0.0 || !f.is_normal() {
        set_errno(ERANGE);
        let _ = feraiseexcept(FE_UNDERFLOW);
    }
    f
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

/// `__isinf` (and `isinf`): 1 for +inf, -1 for -inf, else 0.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __isinf(x: c_double) -> c_int {
    classify::isinf_f64(x.to_bits())
}

/// `__isinff` (and `isinff`): 1 for +inf, -1 for -inf, else 0.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __isinff(x: c_float) -> c_int {
    classify::isinf_f32(x.to_bits())
}

/// `__isnan` (and `isnan`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __isnan(x: c_double) -> c_int {
    classify::isnan_f64(x.to_bits())
}

/// `__isnanf` (and `isnanf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __isnanf(x: c_float) -> c_int {
    classify::isnan_f32(x.to_bits())
}

/// `__finite` (and `finite`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __finite(x: c_double) -> c_int {
    classify::finite_f64(x.to_bits())
}

/// `__finitef` (and `finitef`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __finitef(x: c_float) -> c_int {
    classify::finite_f32(x.to_bits())
}

/// `__signbit`: the sign bit, as 0 or 1.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __signbit(x: c_double) -> c_int {
    (x.to_bits() >> 63) as c_int
}

/// `__signbitf`: the sign bit, as 0 or 1.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __signbitf(x: c_float) -> c_int {
    (x.to_bits() >> 31) as c_int
}

c_function_alias! {
    "isinf" => __isinf,
    "isinff" => __isinff,
    "isnan" => __isnan,
    "isnanf" => __isnanf,
    "finite" => __finite,
    "finitef" => __finitef,
    "__acos_finite" => acos,
    "__acosf_finite" => acosf,
    "__acosh_finite" => acosh,
    "__acoshf_finite" => acoshf,
    "__asin_finite" => asin,
    "__asinf_finite" => asinf,
    "__atan2_finite" => atan2,
    "__atan2f_finite" => atan2f,
    "__atanh_finite" => atanh,
    "__atanhf_finite" => atanhf,
    "__cosh_finite" => cosh,
    "__coshf_finite" => coshf,
    "__exp_finite" => exp,
    "__exp10_finite" => exp10,
    "__exp10f_finite" => exp10f,
    "__exp2_finite" => exp2,
    "__exp2f_finite" => exp2f,
    "__expf_finite" => expf,
    "__fmod_finite" => fmod,
    "__fmodf_finite" => fmodf,
    "__hypot_finite" => hypot,
    "__hypotf_finite" => hypotf,
    "__j0_finite" => j0,
    "__j0f_finite" => j0f,
    "__j1_finite" => j1,
    "__j1f_finite" => j1f,
    "__jn_finite" => jn,
    "__jnf_finite" => jnf,
    "__log_finite" => log,
    "__log10_finite" => log10,
    "__log10f_finite" => log10f,
    "__log2_finite" => log2,
    "__log2f_finite" => log2f,
    "__logf_finite" => logf,
    "__pow_finite" => pow,
    "__powf_finite" => powf,
    "__remainder_finite" => remainder,
    "__remainderf_finite" => remainderf,
    "__scalb_finite" => scalb,
    "__scalbf_finite" => scalbf,
    "__sinh_finite" => sinh,
    "__sinhf_finite" => sinhf,
    "__sqrt_finite" => sqrt,
    "__sqrtf_finite" => sqrtf,
    "__y0_finite" => y0,
    "__y0f_finite" => y0f,
    "__y1_finite" => y1,
    "__y1f_finite" => y1f,
    "__yn_finite" => yn,
    "__ynf_finite" => ynf,
    // `_Float64x` ≡ `long double` here (binary128 on aarch64, x87 on x86_64).
    // Real `*f64x` bodies are `.set` aliases to `*l` in `purelibc-arch::ldbl`.
    // Do not alias them to binary64 `*` — wrong ABI (see float64x canonicalize).
    // Bessel `j0l`/`y0l`/… and `*f64x` aliases live in `purelibc-arch`.
    // `roundevenf64x`: real `_Float64x` body in `purelibc-arch` (not binary64).
    // TS 18661 _FloatN aliases onto the matching float/double entry points.
    "acosf32" => acosf,
    "acosf32x" => acos,
    "acosf64" => acos,
    "acoshf32" => acoshf,
    "acoshf32x" => acosh,
    "acoshf64" => acosh,
    "asinf32" => asinf,
    "asinf32x" => asin,
    "asinf64" => asin,
    "asinhf32" => asinhf,
    "asinhf32x" => asinh,
    "asinhf64" => asinh,
    "atan2f32" => atan2f,
    "atan2f32x" => atan2,
    "atan2f64" => atan2,
    "atanf32" => atanf,
    "atanf32x" => atan,
    "atanf64" => atan,
    "atanhf32" => atanhf,
    "atanhf32x" => atanh,
    "atanhf64" => atanh,
    "cbrtf32" => cbrtf,
    "cbrtf32x" => cbrt,
    "cbrtf64" => cbrt,
    "ceilf32" => ceilf,
    "ceilf32x" => ceil,
    "ceilf64" => ceil,
    "cosf32" => cosf,
    "cosf32x" => cos,
    "cosf64" => cos,
    "coshf32" => coshf,
    "coshf32x" => cosh,
    "coshf64" => cosh,
    "erfcf32" => erfcf,
    "erfcf32x" => erfc,
    "erfcf64" => erfc,
    "erff32" => erff,
    "erff32x" => erf,
    "erff64" => erf,
    "exp10f32" => exp10f,
    "exp10f32x" => exp10,
    "exp10f64" => exp10,
    "exp2f32" => exp2f,
    "exp2f32x" => exp2,
    "exp2f64" => exp2,
    "expf32" => expf,
    "expf32x" => exp,
    "expf64" => exp,
    "expm1f32" => expm1f,
    "expm1f32x" => expm1,
    "expm1f64" => expm1,
    "fabsf32" => fabsf,
    "fabsf32x" => fabs,
    "fabsf64" => fabs,
    "fdimf32" => fdimf,
    "fdimf32x" => fdim,
    "fdimf64" => fdim,
    "floorf32" => floorf,
    "floorf32x" => floor,
    "floorf64" => floor,
    "fmaf32" => fmaf,
    "fmaf32x" => fma,
    "fmaf64" => fma,
    "fmaxf32" => fmaxf,
    "fmaxf32x" => fmax,
    "fmaxf64" => fmax,
    "fminf32" => fminf,
    "fminf32x" => fmin,
    "fminf64" => fmin,
    "fmodf32" => fmodf,
    "fmodf32x" => fmod,
    "fmodf64" => fmod,
    "hypotf32" => hypotf,
    "hypotf32x" => hypot,
    "hypotf64" => hypot,
    "ilogbf32" => ilogbf,
    "ilogbf32x" => ilogb,
    "ilogbf64" => ilogb,
    "j0f32" => j0f,
    "j0f32x" => j0,
    "j0f64" => j0,
    "j1f32" => j1f,
    "j1f32x" => j1,
    "j1f64" => j1,
    "jnf32" => jnf,
    "jnf32x" => jn,
    "jnf64" => jn,
    "ldexpf32" => ldexpf,
    "ldexpf32x" => ldexp,
    "ldexpf64" => ldexp,
    "lgammaf32" => lgammaf,
    "lgammaf32x" => lgamma,
    "lgammaf64" => lgamma,
    "llrintf32" => llrintf,
    "llrintf32x" => llrint,
    "llrintf64" => llrint,
    "llroundf32" => llroundf,
    "llroundf32x" => llround,
    "llroundf64" => llround,
    "log10f32" => log10f,
    "log10f32x" => log10,
    "log10f64" => log10,
    "log1pf32" => log1pf,
    "log1pf32x" => log1p,
    "log1pf64" => log1p,
    "log2f32" => log2f,
    "log2f32x" => log2,
    "log2f64" => log2,
    "logbf32" => logbf,
    "logbf32x" => logb,
    "logbf64" => logb,
    "logf32" => logf,
    "logf32x" => log,
    "logf64" => log,
    "lrintf32" => lrintf,
    "lrintf32x" => lrint,
    "lrintf64" => lrint,
    "lroundf32" => lroundf,
    "lroundf32x" => lround,
    "lroundf64" => lround,
    "nearbyintf32" => nearbyintf,
    "nearbyintf32x" => nearbyint,
    "nearbyintf64" => nearbyint,
    "nextafterf32" => nextafterf,
    "nextafterf32x" => nextafter,
    "nextafterf64" => nextafter,
    "powf32" => powf,
    "powf32x" => pow,
    "powf64" => pow,
    "remainderf32" => remainderf,
    "remainderf32x" => remainder,
    "remainderf64" => remainder,
    "rintf32" => rintf,
    "rintf32x" => rint,
    "rintf64" => rint,
    "roundevenf32" => roundevenf,
    "roundevenf32x" => roundeven,
    "roundevenf64" => roundeven,
    "roundf32" => roundf,
    "roundf32x" => round,
    "roundf64" => round,
    "scalblnf32" => scalblnf,
    "scalblnf32x" => scalbln,
    "scalblnf64" => scalbln,
    "scalbnf32" => scalbnf,
    "scalbnf32x" => scalbn,
    "scalbnf64" => scalbn,
    "sinf32" => sinf,
    "sinf32x" => sin,
    "sinf64" => sin,
    "sinhf32" => sinhf,
    "sinhf32x" => sinh,
    "sinhf64" => sinh,
    "sqrtf32" => sqrtf,
    "sqrtf32x" => sqrt,
    "sqrtf64" => sqrt,
    "tanf32" => tanf,
    "tanf32x" => tan,
    "tanf64" => tan,
    "tanhf32" => tanhf,
    "tanhf32x" => tanh,
    "tanhf64" => tanh,
    "tgammaf32" => tgammaf,
    "tgammaf32x" => tgamma,
    "tgammaf64" => tgamma,
    "truncf32" => truncf,
    "truncf32x" => trunc,
    "truncf64" => trunc,
    "y0f32" => y0f,
    "y0f32x" => y0,
    "y0f64" => y0,
    "y1f32" => y1f,
    "y1f32x" => y1,
    "y1f64" => y1,
    "ynf32" => ynf,
    "ynf32x" => yn,
    "ynf64" => yn,
}

/// Square root (`sqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sqrt(x: c_double) -> c_double {
    if x < 0.0 {
        math_domain_error();
        return c_double::NAN;
    }
    purelibc_arch::fenv::sqrt_f64(x)
}

/// Single-precision square root (`sqrtf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sqrtf(x: c_float) -> c_float {
    if x < 0.0 {
        math_domain_error();
        return c_float::NAN;
    }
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
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    core_math::f64_floor(x)
}

/// Single-precision `floorf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn floorf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    core_math::f32_floor(x)
}

/// Truncate toward `+infinity` (`ceil`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ceil(x: c_double) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    core_math::f64_ceil(x)
}

/// Single-precision `ceilf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ceilf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    core_math::f32_ceil(x)
}

/// Truncate toward zero (`trunc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn trunc(x: c_double) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    core_math::f64_trunc(x)
}

/// Single-precision `truncf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn truncf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    core_math::f32_trunc(x)
}

/// Round to nearest integer, ties away from zero (`round`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn round(x: c_double) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    core_math::f64_round(x)
}

/// Single-precision `roundf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn roundf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    core_math::f32_round(x)
}

/// Round to nearest integer, ties to even (`roundeven`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn roundeven(x: c_double) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    core_math::f64_round_even(x)
}

/// Single-precision `roundevenf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn roundevenf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    core_math::f32_round_even(x)
}

/// Round according to active rounding direction (`rint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rint(x: c_double) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    let r = core_math::f64_rint_mode(x, active_round_mode());
    if x.is_finite() && r != x {
        core_math::raise_inexact_f64();
    }
    r
}

/// Single-precision `rintf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rintf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    let r = core_math::f32_rint_mode(x, active_round_mode());
    if x.is_finite() && r != x {
        core_math::raise_inexact_f32();
    }
    r
}

/// Round according to active rounding direction without raising `FE_INEXACT` (`nearbyint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nearbyint(x: c_double) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    core_math::f64_rint_mode(x, active_round_mode())
}

/// Single-precision `nearbyintf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nearbyintf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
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
    let had_inexact = fetestexcept(FE_INEXACT) != 0;
    let r = core_math::f64_remquo(x, y).0;
    if !had_inexact {
        let _ = feclearexcept(FE_INEXACT);
    }
    r
}

/// Single-precision IEEE-754 remainder (`remainderf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn remainderf(x: c_float, y: c_float) -> c_float {
    let had_inexact = fetestexcept(FE_INEXACT) != 0;
    let r = core_math::f32_remquo(x, y).0;
    if !had_inexact {
        let _ = feclearexcept(FE_INEXACT);
    }
    r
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
    // IEEE remainder is always exact for finite y≠0; suppress spurious INEXACT
    // from intermediate compares/multiplies in the algorithm.
    let had_inexact = fetestexcept(FE_INEXACT) != 0;
    let (r, q) = core_math::f64_remquo(x, y);
    if !had_inexact {
        let _ = feclearexcept(FE_INEXACT);
    }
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
    let had_inexact = fetestexcept(FE_INEXACT) != 0;
    let (r, q) = core_math::f32_remquo(x, y);
    if !had_inexact {
        let _ = feclearexcept(FE_INEXACT);
    }
    // SAFETY: `quo` is null or writable per caller contract.
    unsafe { write_out(quo, q) };
    r
}

/// Set `ERANGE` when `scalbn`/`ldexp` overflows to Inf or underflows to zero.
///
/// Gradual underflow to a non-zero subnormal does not set `errno` (glibc).
#[inline]
fn scalbn_range_errno(x: c_double, r: c_double) {
    if !x.is_finite() || x == 0.0 || r.is_nan() {
        return;
    }
    if r.is_infinite() || r == 0.0 {
        set_errno(ERANGE);
    }
}

/// Float variant of [`scalbn_range_errno`].
#[inline]
fn scalbnf_range_errno(x: c_float, r: c_float) {
    if !x.is_finite() || x == 0.0 || r.is_nan() {
        return;
    }
    if r.is_infinite() || r == 0.0 {
        set_errno(ERANGE);
    }
}

/// Scales `x` by `2^n` (`scalbn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalbn(x: c_double, n: c_int) -> c_double {
    let r = core_math::scalbn(x, n);
    scalbn_range_errno(x, r);
    r
}

/// Scales `x` by `2^n` (`scalbnf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalbnf(x: c_float, n: c_int) -> c_float {
    let r = core_math::scalbnf(x, n);
    scalbnf_range_errno(x, r);
    r
}

/// Scales `x` by `2^n` (`scalbln`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalbln(x: c_double, n: c_long) -> c_double {
    let clamped = n.clamp(i64::from(c_int::MIN), i64::from(c_int::MAX)) as c_int;
    scalbn(x, clamped)
}

/// Scales `x` by `2^n` (`scalblnf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn scalblnf(x: c_float, n: c_long) -> c_float {
    let clamped = n.clamp(i64::from(c_int::MIN), i64::from(c_int::MAX)) as c_int;
    scalbnf(x, clamped)
}

/// Scales `x` by `2^exp` (`ldexp`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ldexp(x: c_double, exp: c_int) -> c_double {
    scalbn(x, exp)
}

/// Scales `x` by `2^exp` (`ldexpf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ldexpf(x: c_float, exp: c_int) -> c_float {
    scalbnf(x, exp)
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
    if x.is_infinite() {
        math_domain_error();
        return c_double::NAN;
    }
    core_math::sin(x)
}

/// Single-precision sine (`sinf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinf(x: c_float) -> c_float {
    if x.is_infinite() {
        math_domain_error();
        return c_float::NAN;
    }
    narrow_f32_below(core_math::sin(f64::from(x)))
}

/// Cosine (`cos`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cos(x: c_double) -> c_double {
    if x.is_infinite() {
        math_domain_error();
        return c_double::NAN;
    }
    core_math::cos(x)
}

/// Single-precision cosine (`cosf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cosf(x: c_float) -> c_float {
    if x.is_infinite() {
        math_domain_error();
        return c_float::NAN;
    }
    core_math::cos(f64::from(x)) as c_float
}

/// Simultaneous sine and cosine (`sincos`).
///
/// # Safety
///
/// `sinp` and `cosp` must be null or writable for `c_double`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sincos(x: c_double, sinp: *mut c_double, cosp: *mut c_double) {
    let (s, c) = if x.is_infinite() {
        math_domain_error();
        (c_double::NAN, c_double::NAN)
    } else {
        (core_math::sin(x), core_math::cos(x))
    };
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
    let (s, c) = if x.is_infinite() {
        math_domain_error();
        (c_float::NAN, c_float::NAN)
    } else {
        let xf = f64::from(x);
        (
            narrow_f32_below(core_math::sin(xf)),
            core_math::cos(xf) as c_float,
        )
    };
    // SAFETY: `sinp` and `cosp` are null or writable per caller contract.
    unsafe {
        write_out(sinp, s);
        write_out(cosp, c);
    }
}

/// Tangent (`tan`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tan(x: c_double) -> c_double {
    if x.is_infinite() {
        math_domain_error();
        return c_double::NAN;
    }
    core_math::tan(x)
}

/// Single-precision tangent (`tanf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanf(x: c_float) -> c_float {
    if x.is_infinite() {
        math_domain_error();
        return c_float::NAN;
    }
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
    let r = narrow_f32_below(core_math::atan2(f64::from(y), f64::from(x)));
    // `atan2` in binary64 may not underflow when the binary32 result does.
    if y != 0.0
        && y.is_finite()
        && x.is_finite()
        && r.is_finite()
        && (r == 0.0 || !r.is_normal())
    {
        set_errno(ERANGE);
        let _ = feraiseexcept(FE_UNDERFLOW);
    }
    r
}

/// Arc sine (`asin`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asin(x: c_double) -> c_double {
    if x.abs() > 1.0 {
        math_domain_error();
        return c_double::NAN;
    }
    core_math::asin(x)
}

/// Single-precision arc sine (`asinf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinf(x: c_float) -> c_float {
    if x.abs() > 1.0 {
        math_domain_error();
        return c_float::NAN;
    }
    narrow_f32_above(core_math::asin(f64::from(x)))
}

/// Arc cosine (`acos`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acos(x: c_double) -> c_double {
    if x.abs() > 1.0 {
        math_domain_error();
        return c_double::NAN;
    }
    core_math::acos(x)
}

/// Single-precision arc cosine (`acosf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acosf(x: c_float) -> c_float {
    if x.abs() > 1.0 {
        math_domain_error();
        return c_float::NAN;
    }
    core_math::acos(f64::from(x)) as c_float
}

/// Base-$e$ exponential (`exp`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp(x: c_double) -> c_double {
    check_exp_range(x, core_math::exp(x))
}

/// Single-precision base-$e$ exponential (`expf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn expf(x: c_float) -> c_float {
    check_expf_range(x, core_math::exp(f64::from(x)) as c_float)
}

/// Base-2 exponential (`exp2`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp2(x: c_double) -> c_double {
    check_exp_range(x, core_math::exp2(x))
}

/// Single-precision base-2 exponential (`exp2f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp2f(x: c_float) -> c_float {
    check_expf_range(x, core_math::exp2(f64::from(x)) as c_float)
}

/// Base-10 exponential (`exp10`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10(x: c_double) -> c_double {
    check_exp_range(x, core_math::exp10(x))
}

/// Single-precision base-10 exponential (`exp10f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10f(x: c_float) -> c_float {
    check_expf_range(x, core_math::exp10(f64::from(x)) as c_float)
}

/// Legacy GNU alias for `exp10` (`pow10`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pow10(x: c_double) -> c_double {
    exp10(x)
}

/// Legacy GNU alias for `exp10f` (`pow10f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pow10f(x: c_float) -> c_float {
    exp10f(x)
}

/// Accurate `exp(x) - 1` (`expm1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn expm1(x: c_double) -> c_double {
    check_exp_range(x, core_math::expm1(x))
}

/// Single-precision accurate `exp(x) - 1` (`expm1f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn expm1f(x: c_float) -> c_float {
    let v = core_math::expm1(f64::from(x));
    let r = if x < 0.0 {
        narrow_f32_below(v)
    } else {
        narrow_f32_above(v)
    };
    check_expf_range(x, r)
}

/// Natural logarithm (`log`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log(x: c_double) -> c_double {
    if x < 0.0 {
        math_domain_error();
        return c_double::NAN;
    }
    if x == 0.0 {
        math_range_divbyzero();
        return c_double::NEG_INFINITY;
    }
    core_math::log(x)
}

/// Single-precision natural logarithm (`logf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn logf(x: c_float) -> c_float {
    if x < 0.0 {
        math_domain_error();
        return c_float::NAN;
    }
    if x == 0.0 {
        math_range_divbyzero();
        return c_float::NEG_INFINITY;
    }
    core_math::log(f64::from(x)) as c_float
}

/// Base-2 logarithm (`log2`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2(x: c_double) -> c_double {
    if x < 0.0 {
        math_domain_error();
        return c_double::NAN;
    }
    if x == 0.0 {
        math_range_divbyzero();
        return c_double::NEG_INFINITY;
    }
    core_math::log2(x)
}

/// Single-precision base-2 logarithm (`log2f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log2f(x: c_float) -> c_float {
    if x < 0.0 {
        math_domain_error();
        return c_float::NAN;
    }
    if x == 0.0 {
        math_range_divbyzero();
        return c_float::NEG_INFINITY;
    }
    core_math::log2(f64::from(x)) as c_float
}

/// Base-10 logarithm (`log10`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10(x: c_double) -> c_double {
    if x < 0.0 {
        math_domain_error();
        return c_double::NAN;
    }
    if x == 0.0 {
        math_range_divbyzero();
        return c_double::NEG_INFINITY;
    }
    core_math::log10(x)
}

/// Single-precision base-10 logarithm (`log10f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log10f(x: c_float) -> c_float {
    if x < 0.0 {
        math_domain_error();
        return c_float::NAN;
    }
    if x == 0.0 {
        math_range_divbyzero();
        return c_float::NEG_INFINITY;
    }
    core_math::log10(f64::from(x)) as c_float
}

/// Accurate `log(1 + x)` (`log1p`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log1p(x: c_double) -> c_double {
    // Quiet sNaN + `FE_INVALID`; pass quiet NaN through unchanged.
    if x.is_nan() {
        return core_math::log1p(x);
    }
    if x < -1.0 {
        math_domain_error();
        return c_double::NAN;
    }
    if x == -1.0 {
        math_range_divbyzero();
        return c_double::NEG_INFINITY;
    }
    core_math::log1p(x)
}

/// Single-precision accurate `log(1 + x)` (`log1pf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn log1pf(x: c_float) -> c_float {
    // Widen after quieting: `f32 as f64` can drop the signaling bit silently.
    if x.is_nan() {
        return if core_math::is_signaling_f32(x) {
            core_math::fp_invalid_f32(x)
        } else {
            x
        };
    }
    if x < -1.0 {
        math_domain_error();
        return c_float::NAN;
    }
    if x == -1.0 {
        math_range_divbyzero();
        return c_float::NEG_INFINITY;
    }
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
    // Signaling NaNs must raise INVALID even for the `y==0` / `x==1` shortcuts.
    if let Some(nan) = quiet_signaling_f64(x, y) {
        return nan;
    }
    // Finite negative base with a non-integer exponent is a domain error.
    // `-inf` is not a domain error (IEEE: `pow(-inf, ±0.5)` is `±inf` / `0`).
    if x.is_finite() && x < 0.0 && y.is_finite() && y != core_math::f64_trunc(y) {
        math_domain_error();
        return c_double::NAN;
    }
    let r = core_math::pow(x, y);
    if x.is_finite() && y.is_finite() {
        if x == 0.0 && r.is_infinite() {
            // Pole: errno ERANGE; FE_DIVBYZERO comes from the core eval — no OVERFLOW.
            set_errno(ERANGE);
        } else if x != 0.0 {
            if r.is_infinite() {
                math_range_overflow();
            } else if r == 0.0 && y != 0.0 {
                math_range_underflow();
            }
        }
    }
    r
}

/// Single-precision power function `x^y` (`powf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn powf(x: c_float, y: c_float) -> c_float {
    if let Some(nan) = quiet_signaling_f32(x, y) {
        return nan;
    }
    let y64 = f64::from(y);
    if x.is_finite() && x < 0.0 && y.is_finite() && y64 != core_math::f64_trunc(y64) {
        math_domain_error();
        return c_float::NAN;
    }
    let r = core_math::pow(f64::from(x), y64) as c_float;
    if x.is_finite() && y.is_finite() {
        if x == 0.0 && r.is_infinite() {
            set_errno(ERANGE);
        } else if x != 0.0 {
            if r.is_infinite() {
                math_range_overflow();
            } else if r == 0.0 && y != 0.0 {
                math_range_underflow();
            }
        }
    }
    r
}

/// Hyperbolic sine (`sinh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinh(x: c_double) -> c_double {
    check_exp_range(x, core_math::sinh_mode(x, active_round_mode()))
}

/// Single-precision hyperbolic sine (`sinhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinhf(x: c_float) -> c_float {
    let mode = active_round_mode();
    // Evaluate in binary128 and narrow to binary32 under the active mode so
    // mid-range values (glibc `sinhf(0x2.4a17fcp-12)`) stay within 0 ULP.
    let r = core_math::fp128_narrow_f32_mode(
        purelibc_core::mathl::sinh(purelibc_core::mathl::Fp128::from_f64(f64::from(x))),
        false,
        mode,
    );
    check_expf_range(x, r)
}

/// Hyperbolic cosine (`cosh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cosh(x: c_double) -> c_double {
    check_exp_range(x, core_math::cosh_mode(x, active_round_mode()))
}

/// Single-precision hyperbolic cosine (`coshf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn coshf(x: c_float) -> c_float {
    check_expf_range(
        x,
        core_math::cosh_mode(f64::from(x), active_round_mode()) as c_float,
    )
}

/// Hyperbolic tangent (`tanh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanh(x: c_double) -> c_double {
    core_math::tanh_mode(x, active_round_mode())
}

/// Single-precision hyperbolic tangent (`tanhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanhf(x: c_float) -> c_float {
    narrow_f32_below(core_math::tanh_mode(f64::from(x), active_round_mode()))
}

/// Inverse hyperbolic sine (`asinh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinh(x: c_double) -> c_double {
    core_math::f64_asinh_mode(x, active_round_mode())
}

/// Single-precision `asinhf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinhf(x: c_float) -> c_float {
    narrow_f32_below(core_math::f64_asinh_mode(f64::from(x), active_round_mode()))
}

/// Inverse hyperbolic cosine (`acosh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acosh(x: c_double) -> c_double {
    if x < 1.0 {
        math_domain_error();
        return c_double::NAN;
    }
    core_math::f64_acosh_mode(x, active_round_mode())
}

/// Single-precision `acoshf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acoshf(x: c_float) -> c_float {
    if x < 1.0 {
        math_domain_error();
        return c_float::NAN;
    }
    core_math::f64_acosh_mode(f64::from(x), active_round_mode()) as c_float
}

/// Inverse hyperbolic tangent (`atanh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atanh(x: c_double) -> c_double {
    if x.abs() > 1.0 {
        math_domain_error();
        return c_double::NAN;
    }
    if x.abs() == 1.0 {
        math_range_divbyzero();
        return c_double::INFINITY.copysign(x);
    }
    core_math::f64_atanh_mode(x, active_round_mode())
}

/// Single-precision `atanhf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atanhf(x: c_float) -> c_float {
    if x.abs() > 1.0 {
        math_domain_error();
        return c_float::NAN;
    }
    if x.abs() == 1.0 {
        math_range_divbyzero();
        return c_float::INFINITY.copysign(x);
    }
    narrow_f32_above(core_math::f64_atanh_mode(f64::from(x), active_round_mode()))
}

/// Euclidean norm `sqrt(x^2 + y^2)` without spurious overflow/underflow (`hypot`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn hypot(x: c_double, y: c_double) -> c_double {
    let r = core_math::hypot(x, y);
    if r.is_infinite() && x.is_finite() && y.is_finite() {
        math_range_overflow();
    }
    r
}

/// Single-precision Euclidean norm (`hypotf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn hypotf(x: c_float, y: c_float) -> c_float {
    // Widen after quieting: `f32 as f64` can drop a signaling bit silently.
    if core_math::is_signaling_f32(x) || core_math::is_signaling_f32(y) {
        let nan = if x.is_nan() { x } else { y };
        return core_math::fp_invalid_f32(nan);
    }
    if x.is_infinite() || y.is_infinite() {
        return c_float::INFINITY;
    }
    let r = core_math::hypot(f64::from(x), f64::from(y)) as c_float;
    if r.is_infinite() && x.is_finite() && y.is_finite() {
        math_range_overflow();
    }
    r
}

/// Error function (`erf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erf(x: c_double) -> c_double {
    core_math::f64_erf_mode(x, active_round_mode())
}

/// Single-precision error function (`erff`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erff(x: c_float) -> c_float {
    narrow_f32_above(core_math::f64_erf_mode(f64::from(x), active_round_mode()))
}

/// Complementary error function (`erfc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erfc(x: c_double) -> c_double {
    core_math::f64_erfc_mode(x, active_round_mode())
}

/// Single-precision complementary error function (`erfcf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn erfcf(x: c_float) -> c_float {
    let mode = active_round_mode();
    let r = core_math::f64_erfc_mode(f64::from(x), mode);
    // Raise `ERANGE` when the binary32 result underflows (glibc `erfcf` large-x).
    let f = r as c_float;
    if r != 0.0 && r.is_finite() && (f == 0.0 || !f.is_normal()) {
        set_errno(ERANGE);
        let _ = feraiseexcept(FE_UNDERFLOW);
    }
    f
}

/// Reentrant natural log of `|Gamma(x)|` (`lgamma_r`).
///
/// # Safety
///
/// `signp` must be null or writable for `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lgamma_r(x: c_double, signp: *mut c_int) -> c_double {
    let (v, s) = core_math::f64_lgamma_r_mode(x, active_round_mode());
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
    let (v, s) = core_math::f64_lgamma_r_mode(f64::from(x), active_round_mode());
    // SAFETY: `signp` is null or writable per caller contract.
    unsafe { write_out(signp, s) };
    let f = v as c_float;
    // `lgammaf(±Inf)` keeps errno unchanged; only finite→Inf needs `ERANGE`.
    if x.is_finite() && v.is_finite() && f.is_infinite() {
        set_errno(ERANGE);
        let _ = feraiseexcept(FE_OVERFLOW);
    }
    f
}

/// Natural log of `|Gamma(x)|`, storing sign in global `signgam` (`lgamma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lgamma(x: c_double) -> c_double {
    let (v, s) = core_math::f64_lgamma_r_mode(x, active_round_mode());
    // SAFETY: `signgam` is a single global integer required by POSIX `<math.h>`.
    unsafe { signgam = s };
    v
}

/// Single-precision `lgammaf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lgammaf(x: c_float) -> c_float {
    let (v, s) = core_math::f64_lgamma_r_mode(f64::from(x), active_round_mode());
    // SAFETY: `signgam` is a single global integer required by POSIX `<math.h>`.
    unsafe { signgam = s };
    let f = v as c_float;
    if x.is_finite() && v.is_finite() && f.is_infinite() {
        set_errno(ERANGE);
        let _ = feraiseexcept(FE_OVERFLOW);
    }
    f
}

/// Gamma function (`tgamma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tgamma(x: c_double) -> c_double {
    core_math::f64_tgamma_mode(x, active_round_mode())
}

/// Single-precision gamma function (`tgammaf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tgammaf(x: c_float) -> c_float {
    let mode = active_round_mode();
    let r = core_math::f64_tgamma_mode(f64::from(x), mode);
    // Narrow with the active mode so binary32 directed tests match glibc.
    let f = match mode {
        RoundMode::Upward => narrow_f32_above(r),
        RoundMode::Downward | RoundMode::TowardZero => narrow_f32_below(r),
        RoundMode::ToNearest => r as c_float,
    };
    // Binary64 may stay finite while binary32 overflows / underflows.
    if x.is_finite()
        && x != 0.0
        && ((f.is_infinite() && r.is_finite())
            || (f == 0.0 && r != 0.0)
            || (f != 0.0 && f.is_finite() && !f.is_normal()))
    {
        set_errno(ERANGE);
    }
    f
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

/// Set `ERANGE` when a Bessel evaluation underflows a finite nonzero input.
#[inline]
fn bessel_underflow_errno(x: c_double, r: c_double) {
    if x.is_finite()
        && x != 0.0
        && r.is_finite()
        && r != 0.0
        && !r.is_normal()
    {
        set_errno(ERANGE);
    } else if x.is_finite() && x != 0.0 && r == 0.0 {
        set_errno(ERANGE);
    }
}

/// Bessel function of the first kind of order 1 (`j1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn j1(x: c_double) -> c_double {
    let r = core_math::f64_j1(x);
    bessel_underflow_errno(x, r);
    r
}

/// Single-precision Bessel function `j1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn j1f(x: c_float) -> c_float {
    let r = narrow_f32_below(core_math::f64_j1(f64::from(x)));
    if x.is_finite() && x != 0.0 && (r == 0.0 || (r.is_finite() && !r.is_normal() && r != 0.0)) {
        set_errno(ERANGE);
    }
    r
}

/// Bessel function of the first kind of order `n` (`jn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn jn(n: c_int, x: c_double) -> c_double {
    let r = core_math::f64_jn(n, x);
    bessel_underflow_errno(x, r);
    r
}

/// Narrow a binary64 Bessel result to binary32, raising OF/UF + `ERANGE` when
/// the delivery underflows or overflows the destination format.
#[inline]
fn narrow_bessel_f32(x: c_float, r64: c_double) -> c_float {
    let r = r64 as c_float;
    if !x.is_finite() {
        return r;
    }
    if r64.is_finite() && !r.is_finite() {
        set_errno(ERANGE);
        return core_math::fp_overflow_f32(r64.is_sign_negative());
    }
    if x != 0.0 && r64 != 0.0 && (r == 0.0 || (r.is_finite() && !r.is_normal())) {
        set_errno(ERANGE);
        let _ = core_math::fp_underflow_f32(r.is_sign_negative());
    }
    r
}

/// Single-precision Bessel function `jnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn jnf(n: c_int, x: c_float) -> c_float {
    narrow_bessel_f32(x, core_math::f64_jn(n, f64::from(x)))
}

/// Domain/pole handling for Bessel `Y` of the second kind (glibc `y0`/`y1`/`yn`).
#[inline]
fn bessel_y_special(x: c_double) -> Option<c_double> {
    if x.is_nan() {
        return Some(x + x);
    }
    if x < 0.0 {
        math_domain_error();
        return Some(c_double::NAN);
    }
    if x == 0.0 {
        math_range_divbyzero();
        return Some(c_double::NEG_INFINITY);
    }
    None
}

/// Bessel function of the second kind of order 0 (`y0`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y0(x: c_double) -> c_double {
    if let Some(v) = bessel_y_special(x) {
        return v;
    }
    core_math::f64_y0(x)
}

/// Single-precision Bessel function `y0f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y0f(x: c_float) -> c_float {
    if let Some(v) = bessel_y_special(f64::from(x)) {
        return v as c_float;
    }
    narrow_bessel_f32(x, core_math::f64_y0(f64::from(x)))
}

/// Bessel function of the second kind of order 1 (`y1`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y1(x: c_double) -> c_double {
    if let Some(v) = bessel_y_special(x) {
        return v;
    }
    let r = core_math::f64_y1(x);
    bessel_underflow_errno(x, r);
    r
}

/// Single-precision Bessel function `y1f`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn y1f(x: c_float) -> c_float {
    if let Some(v) = bessel_y_special(f64::from(x)) {
        return v as c_float;
    }
    narrow_bessel_f32(x, core_math::f64_y1(f64::from(x)))
}

/// Bessel function of the second kind of order `n` (`yn`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn yn(n: c_int, x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        math_domain_error();
        return c_double::NAN;
    }
    if x == 0.0 {
        // Sign of the pole depends on `n` (odd negative order flips).
        let abs_n = n.unsigned_abs();
        let neg = !(n < 0 && (abs_n & 1) != 0);
        math_range_divbyzero();
        return if neg {
            c_double::NEG_INFINITY
        } else {
            c_double::INFINITY
        };
    }
    let r = core_math::f64_yn(n, x);
    bessel_underflow_errno(x, r);
    r
}

/// Single-precision Bessel function `ynf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ynf(n: c_int, x: c_float) -> c_float {
    let xd = f64::from(x);
    if xd.is_nan() {
        return (xd + xd) as c_float;
    }
    if xd < 0.0 {
        math_domain_error();
        return c_float::NAN;
    }
    if xd == 0.0 {
        let abs_n = n.unsigned_abs();
        let neg = !(n < 0 && (abs_n & 1) != 0);
        math_range_divbyzero();
        return if neg {
            c_float::NEG_INFINITY
        } else {
            c_float::INFINITY
        };
    }
    narrow_bessel_f32(x, core_math::f64_yn(n, xd))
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
