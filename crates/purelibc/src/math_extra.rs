//! Additional libm ABI: classification helpers, `_LIB_VERSION`, and C23 extras.

use core::ffi::{c_double, c_float, c_int};

use purelibc_core::classify::{self, SigEq};
use purelibc_core::math as core_math;

use crate::complex::{Complex32, Complex64, cimagf, clog, clogf, crealf};
use crate::errno::{EDOM, set_errno};
use crate::fenv::{FE_INVALID, FE_UNDERFLOW, feraiseexcept};

/// `FP_NAN`.
const FP_NAN: c_int = 0;
/// `FP_INFINITE`.
const FP_INFINITE: c_int = 1;
/// `FP_ZERO`.
const FP_ZERO: c_int = 2;
/// `FP_SUBNORMAL`.
const FP_SUBNORMAL: c_int = 3;
/// `FP_NORMAL`.
const FP_NORMAL: c_int = 4;

c_data_object! {
    /// Global libm error-handling mode (`_LIB_VERSION`).
    #[allow(non_upper_case_globals)]
    pub static mut _LIB_VERSION: c_int = zeroed(0);
    strong = "_LIB_VERSION";
    weak = [];
}

/// Floating-point classification (`__fpclassify`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __fpclassify(x: c_double) -> c_int {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as u32;
    let frac = bits & ((1u64 << 52) - 1);
    match exp {
        0x7ff => {
            if frac == 0 {
                FP_INFINITE
            } else {
                FP_NAN
            }
        }
        0 => {
            if frac == 0 {
                FP_ZERO
            } else {
                FP_SUBNORMAL
            }
        }
        _ => FP_NORMAL,
    }
}

/// Single-precision classification (`__fpclassifyf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __fpclassifyf(x: c_float) -> c_int {
    let bits = x.to_bits();
    let exp = (bits >> 23) & 0xff;
    let frac = bits & 0x7f_ffff;
    match exp {
        0xff => {
            if frac == 0 {
                FP_INFINITE
            } else {
                FP_NAN
            }
        }
        0 => {
            if frac == 0 {
                FP_ZERO
            } else {
                FP_SUBNORMAL
            }
        }
        _ => FP_NORMAL,
    }
}

/// Signaling-NaN test (`__issignaling`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __issignaling(x: c_double) -> c_int {
    let bits = x.to_bits();
    let exp = (bits >> 52) & 0x7ff;
    let quiet = (bits >> 51) & 1;
    i32::from(exp == 0x7ff && (bits & ((1u64 << 51) - 1)) != 0 && quiet == 0)
}

/// Single-precision signaling-NaN test (`__issignalingf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __issignalingf(x: c_float) -> c_int {
    let bits = x.to_bits();
    let exp = (bits >> 23) & 0xff;
    let quiet = (bits >> 22) & 1;
    i32::from(exp == 0xff && (bits & 0x3f_ffff) != 0 && quiet == 0)
}

/// Maps a [`SigEq`] to glibc's `__iseqsig` result.
///
/// Unordered operands (any NaN) return 0, set `EDOM`, then raise `FE_INVALID`.
///
/// `errno` is stored first so an unmasked invalid-operation trap observes `EDOM`.
fn iseqsig_result(kind: SigEq) -> c_int {
    match kind {
        SigEq::Equal => 1,
        SigEq::Unequal => 0,
        SigEq::Unordered => {
            set_errno(EDOM);
            let _ = feraiseexcept(FE_INVALID);
            0
        }
    }
}

/// Equality that signals on NaN (`__iseqsig`).
///
/// glibc compares with ordered `<=` and `>=`, so a quiet or signaling NaN
/// sets `errno` to `EDOM` and then raises `FE_INVALID`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __iseqsig(x: c_double, y: c_double) -> c_int {
    iseqsig_result(classify::iseqsig_f64(x.to_bits(), y.to_bits()))
}

/// Single-precision equality that signals on NaN (`__iseqsigf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __iseqsigf(x: c_float, y: c_float) -> c_int {
    iseqsig_result(classify::iseqsig_f32(x.to_bits(), y.to_bits()))
}

/// Complex log base 10 (`clog10`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clog10(z: Complex64) -> Complex64 {
    let ln = clog(z);
    Complex64 {
        re: ln.re / core::f64::consts::LN_10,
        im: ln.im / core::f64::consts::LN_10,
    }
}

/// Single-precision complex log base 10 (`clog10f`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clog10f(z: Complex32) -> Complex32 {
    let ln = clogf(z);
    let ln10 = core::f64::consts::LN_10 as c_float;
    Complex32::from_parts(crealf(ln) / ln10, cimagf(ln) / ln10)
}

c_function_alias! {
    "__clog10" => clog10,
    "__clog10f" => clog10f,
}

/// Whether `x` is in canonical form (`__iscanonical`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __iscanonical(x: c_double) -> c_int {
    // IEEE binary64 has no non-canonical encodings.
    let _ = x;
    1
}

/// `__iscanonicalf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __iscanonicalf(x: c_float) -> c_int {
    let _ = x;
    1
}

c_function_alias! {
    "iscanonical" => __iscanonical,
    "iscanonicalf" => __iscanonicalf,
    "__iscanonicall" => __iscanonical,
    // `roundevenl`: real binary128 / x87 body in `purelibc-arch`.
    "dreml" => crate::math::drem,
}

/// Canonicalize a floating value (`canonicalize`).
///
/// # Safety
///
/// `cx` writable; `x` readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalize(cx: *mut c_double, x: *const c_double) -> c_int {
    if cx.is_null() || x.is_null() {
        return 1;
    }
    // SAFETY: pointers writable/readable per caller.
    let v = unsafe { *x };
    let out = if v.is_nan() {
        f64::from_bits(v.to_bits() | 0x0008_0000_0000_0000)
    } else {
        v
    };
    // SAFETY: writable.
    unsafe { *cx = out };
    0
}

/// Single-precision canonicalize (`canonicalizef`).
///
/// # Safety
///
/// `cx` writable; `x` readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalizef(cx: *mut c_float, x: *const c_float) -> c_int {
    if cx.is_null() || x.is_null() {
        return 1;
    }
    // SAFETY: pointers writable/readable per caller.
    let v = unsafe { *x };
    let out = if v.is_nan() {
        f32::from_bits(v.to_bits() | 0x0040_0000)
    } else {
        v
    };
    // SAFETY: writable.
    unsafe { *cx = out };
    0
}

fn max_num(a: c_double, b: c_double) -> c_double {
    if a.is_nan() {
        return b;
    }
    if b.is_nan() {
        return a;
    }
    a.max(b)
}

fn min_num(a: c_double, b: c_double) -> c_double {
    if a.is_nan() {
        return b;
    }
    if b.is_nan() {
        return a;
    }
    a.min(b)
}

/// IEEE maximum (`fmaximum`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximum(x: c_double, y: c_double) -> c_double {
    if core_math::is_signaling_f64(x) || core_math::is_signaling_f64(y) {
        return core_math::fp_invalid_f64(if x.is_nan() { x } else { y });
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    x.max(y)
}

/// Single-precision IEEE maximum (`fmaximumf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximumf(x: c_float, y: c_float) -> c_float {
    if core_math::is_signaling_f32(x) || core_math::is_signaling_f32(y) {
        return core_math::fp_invalid_f32(if x.is_nan() { x } else { y });
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    x.max(y)
}

/// Number-aware maximum (`fmaximum_num`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximum_num(x: c_double, y: c_double) -> c_double {
    if core_math::is_signaling_f64(x) || core_math::is_signaling_f64(y) {
        let _ = core_math::fp_invalid_f64(1.0);
    }
    max_num(x, y)
}

/// Single-precision number-aware maximum (`fmaximum_numf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximum_numf(x: c_float, y: c_float) -> c_float {
    max_num(f64::from(x), f64::from(y)) as c_float
}

/// Magnitude maximum (`fmaximum_mag`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximum_mag(x: c_double, y: c_double) -> c_double {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x.abs() > y.abs() {
        x
    } else if y.abs() > x.abs() {
        y
    } else {
        x.max(y)
    }
}

/// Single-precision magnitude maximum (`fmaximum_magf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximum_magf(x: c_float, y: c_float) -> c_float {
    fmaximum_mag(f64::from(x), f64::from(y)) as c_float
}

/// Number-aware magnitude maximum (`fmaximum_mag_num`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximum_mag_num(x: c_double, y: c_double) -> c_double {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    fmaximum_mag(x, y)
}

/// Single-precision number-aware magnitude maximum (`fmaximum_mag_numf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmaximum_mag_numf(x: c_float, y: c_float) -> c_float {
    fmaximum_mag_num(f64::from(x), f64::from(y)) as c_float
}

/// IEEE minimum (`fminimum`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimum(x: c_double, y: c_double) -> c_double {
    if core_math::is_signaling_f64(x) || core_math::is_signaling_f64(y) {
        return core_math::fp_invalid_f64(if x.is_nan() { x } else { y });
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    x.min(y)
}

/// Single-precision IEEE minimum (`fminimumf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimumf(x: c_float, y: c_float) -> c_float {
    if core_math::is_signaling_f32(x) || core_math::is_signaling_f32(y) {
        return core_math::fp_invalid_f32(if x.is_nan() { x } else { y });
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    x.min(y)
}

/// Number-aware minimum (`fminimum_num`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimum_num(x: c_double, y: c_double) -> c_double {
    if core_math::is_signaling_f64(x) || core_math::is_signaling_f64(y) {
        let _ = core_math::fp_invalid_f64(1.0);
    }
    min_num(x, y)
}

/// Single-precision number-aware minimum (`fminimum_numf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimum_numf(x: c_float, y: c_float) -> c_float {
    min_num(f64::from(x), f64::from(y)) as c_float
}

/// Magnitude minimum (`fminimum_mag`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimum_mag(x: c_double, y: c_double) -> c_double {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x.abs() < y.abs() {
        x
    } else if y.abs() < x.abs() {
        y
    } else {
        x.min(y)
    }
}

/// Single-precision magnitude minimum (`fminimum_magf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimum_magf(x: c_float, y: c_float) -> c_float {
    fminimum_mag(f64::from(x), f64::from(y)) as c_float
}

/// Number-aware magnitude minimum (`fminimum_mag_num`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimum_mag_num(x: c_double, y: c_double) -> c_double {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    fminimum_mag(x, y)
}

/// Single-precision number-aware magnitude minimum (`fminimum_mag_numf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fminimum_mag_numf(x: c_float, y: c_float) -> c_float {
    fminimum_mag_num(f64::from(x), f64::from(y)) as c_float
}

/// Reduce `x` into roughly `[-1, 1]` half-turns for Annex F `*pi` evaluation.
#[inline]
fn reduce_half_turns(x: c_double) -> c_double {
    let half = x * 0.5;
    let n = crate::math::round(half);
    x - 2.0 * n
}

/// `π·r` with a Dekker-style split so `sin`/`cos` of the product stay inside
/// glibc's max-ULP budgets near awkward half-turn residues.
#[inline]
fn pi_times(r: c_double) -> c_double {
    // `π ≈ PI_HI + PI_LO` with `PI_HI` the rounded double and `PI_LO` the
    // residual of true π (Dekker-style product).
    const PI_HI: c_double = core::f64::consts::PI;
    const PI_LO: f64 = f64::from_bits(0x3ca1_a626_3314_5c07);
    // Skip `r * PI_LO` when that product would underflow: a denormal/zero
    // residual raises a spurious `FE_UNDERFLOW` that glibc rejects for
    // `sinpi(0x2p-972)` and friends, while `r * PI_HI` alone is exact enough.
    const SKIP_LO: f64 = f64::MIN_POSITIVE / PI_LO;
    if r.abs() < SKIP_LO {
        return r * PI_HI;
    }
    crate::math::fma(r, PI_HI, r * PI_LO)
}

/// Cosine of π·x (`cospi`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cospi(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        crate::math::math_domain_error();
        return c_double::NAN;
    }
    let r = reduce_half_turns(x);
    if r == 0.0 {
        return 1.0;
    }
    if r == 1.0 || r == -1.0 {
        return -1.0;
    }
    if r == 0.5 || r == -0.5 {
        return 0.0;
    }
    crate::math::cos(pi_times(r))
}

/// Single-precision `cospif`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cospif(x: c_float) -> c_float {
    cospi(f64::from(x)) as c_float
}

/// Sine of π·x (`sinpi`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinpi(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        crate::math::math_domain_error();
        return c_double::NAN;
    }
    let r = reduce_half_turns(x);
    // Annex F: exact zeros carry the integer's sign (`sinpi(±n)` → `±0`).
    if r == 0.0 || r == 1.0 || r == -1.0 {
        return 0.0_f64.copysign(x);
    }
    if r == 0.5 {
        return 1.0;
    }
    if r == -0.5 {
        return -1.0;
    }
    // Tiny half-turns: `sin(π·r) ≈ π·r`. Going through `sin` raises a spurious
    // `FE_UNDERFLOW` for some normals that glibc rejects; multiply instead.
    // `2^-53` as bits (hex floats need a radix point in Rust).
    if r.abs() < f64::from_bits(0x3ca0_0000_0000_0000) {
        let y = pi_times(r);
        // Subnormal/inexact tinies must still raise `FE_UNDERFLOW` (glibc
        // `sinpi(min_subnorm)` / `0x1p-1024`); do not set `ERANGE`.
        if y != 0.0 && y.abs() < f64::MIN_POSITIVE {
            let _ = feraiseexcept(FE_UNDERFLOW);
        }
        return y;
    }
    crate::math::sin(pi_times(r))
}

/// Single-precision `sinpif`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sinpif(x: c_float) -> c_float {
    sinpi(f64::from(x)) as c_float
}

/// Tangent of π·x (`tanpi`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanpi(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        crate::math::math_domain_error();
        return c_double::NAN;
    }
    let r = reduce_half_turns(x);
    if r == 0.0 {
        return 0.0_f64.copysign(x);
    }
    // Odd integers: Annex F wants the opposite sign of `x` (`tanpi(+1)` → `−0`).
    if r == 1.0 || r == -1.0 {
        return 0.0_f64.copysign(-x);
    }
    // Half-integers are poles: keep a live zero divisor for `FE_DIVBYZERO`.
    if r == 0.5 {
        return 1.0 / core::hint::black_box(0.0_f64);
    }
    if r == -0.5 {
        return -1.0 / core::hint::black_box(0.0_f64);
    }
    crate::math::tan(pi_times(r))
}

/// Single-precision `tanpif`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tanpif(x: c_float) -> c_float {
    tanpi(f64::from(x)) as c_float
}

/// `acos(x)/π` (`acospi`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acospi(x: c_double) -> c_double {
    crate::math::acos(x) / core::f64::consts::PI
}

/// Single-precision `acospif`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn acospif(x: c_float) -> c_float {
    crate::math::acosf(x) / core::f32::consts::PI
}

/// `asin(x)/π` (`asinpi`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinpi(x: c_double) -> c_double {
    crate::math::asin(x) / core::f64::consts::PI
}

/// Single-precision `asinpif`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn asinpif(x: c_float) -> c_float {
    crate::math::asinf(x) / core::f32::consts::PI
}

/// `atan(x)/π` (`atanpi`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atanpi(x: c_double) -> c_double {
    crate::math::atan(x) / core::f64::consts::PI
}

/// Single-precision `atanpif`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atanpif(x: c_float) -> c_float {
    crate::math::atanf(x) / core::f32::consts::PI
}

/// `atan2(y,x)/π` (`atan2pi`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atan2pi(y: c_double, x: c_double) -> c_double {
    crate::math::atan2(y, x) / core::f64::consts::PI
}

/// Single-precision `atan2pif`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atan2pif(y: c_float, x: c_float) -> c_float {
    crate::math::atan2f(y, x) / core::f32::consts::PI
}

/// Next representable value toward +∞ (`nextup`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nextup(x: c_double) -> c_double {
    if x.is_nan() {
        return x;
    }
    if x == f64::INFINITY {
        return x;
    }
    let bits = if x == 0.0 {
        1u64
    } else if x > 0.0 {
        x.to_bits() + 1
    } else {
        x.to_bits() - 1
    };
    f64::from_bits(bits)
}

/// Single-precision `nextupf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nextupf(x: c_float) -> c_float {
    if x.is_nan() {
        return x;
    }
    if x == f32::INFINITY {
        return x;
    }
    let bits = if x == 0.0 {
        1u32
    } else if x > 0.0 {
        x.to_bits() + 1
    } else {
        x.to_bits() - 1
    };
    f32::from_bits(bits)
}

/// Next representable value toward −∞ (`nextdown`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nextdown(x: c_double) -> c_double {
    if x.is_nan() {
        return x;
    }
    if x == f64::NEG_INFINITY {
        return x;
    }
    let bits = if x == 0.0 {
        0x8000_0000_0000_0001u64
    } else if x > 0.0 {
        x.to_bits() - 1
    } else {
        x.to_bits() + 1
    };
    f64::from_bits(bits)
}

/// Single-precision `nextdownf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nextdownf(x: c_float) -> c_float {
    if x.is_nan() {
        return x;
    }
    if x == f32::NEG_INFINITY {
        return x;
    }
    let bits = if x == 0.0 {
        0x8000_0001u32
    } else if x > 0.0 {
        x.to_bits() - 1
    } else {
        x.to_bits() + 1
    };
    f32::from_bits(bits)
}

c_function_alias! {
    "cospif32" => cospif,
    "cospif32x" => cospi,
    "cospif64" => cospi,
    "sinpif32" => sinpif,
    "sinpif32x" => sinpi,
    "sinpif64" => sinpi,
    "tanpif32" => tanpif,
    "tanpif32x" => tanpi,
    "tanpif64" => tanpi,
    "acospif32" => acospif,
    "acospif32x" => acospi,
    "acospif64" => acospi,
    "asinpif32" => asinpif,
    "asinpif32x" => asinpi,
    "asinpif64" => asinpi,
    "atanpif32" => atanpif,
    "atanpif32x" => atanpi,
    "atanpif64" => atanpi,
    "atan2pif32" => atan2pif,
    "atan2pif32x" => atan2pi,
    "atan2pif64" => atan2pi,
    "nextupf32" => nextupf,
    "nextupf32x" => nextup,
    "nextupf64" => nextup,
    "nextdownf32" => nextdownf,
    "nextdownf32x" => nextdown,
    "nextdownf64" => nextdown,
    // `*pif64x` / `nextupf64x` / `nextdownf64x`: `long double` ABI in `purelibc-arch`.
}

c_function_alias! {
    "fmaximumf32" => fmaximumf,
    "fmaximumf32x" => fmaximum,
    "fmaximumf64" => fmaximum,
    // `fmaximum*f64x` / `fminimum*f64x`: binary128/`long double` in `purelibc-arch`.
    "fmaximum_numf32" => fmaximum_numf,
    "fmaximum_numf32x" => fmaximum_num,
    "fmaximum_numf64" => fmaximum_num,
    "fmaximum_magf32" => fmaximum_magf,
    "fmaximum_magf32x" => fmaximum_mag,
    "fmaximum_magf64" => fmaximum_mag,
    "fmaximum_mag_numf32" => fmaximum_mag_numf,
    "fmaximum_mag_numf32x" => fmaximum_mag_num,
    "fmaximum_mag_numf64" => fmaximum_mag_num,
    "fminimumf32" => fminimumf,
    "fminimumf32x" => fminimum,
    "fminimumf64" => fminimum,
    "fminimum_numf32" => fminimum_numf,
    "fminimum_numf32x" => fminimum_num,
    "fminimum_numf64" => fminimum_num,
    "fminimum_magf32" => fminimum_magf,
    "fminimum_magf32x" => fminimum_mag,
    "fminimum_magf64" => fminimum_mag,
    "fminimum_mag_numf32" => fminimum_mag_numf,
    "fminimum_mag_numf32x" => fminimum_mag_num,
    "fminimum_mag_numf64" => fminimum_mag_num,
    "canonicalizef32" => canonicalizef,
    "canonicalizef32x" => canonicalize,
    "canonicalizef64" => canonicalize,
    // `canonicalizef64x` / `canonicalizel`: binary128 on aarch64 via
    // `purelibc-arch::canonicalizel`; must not alias the binary64 body.
}

// `clog10f64x`: complex `_Float64x` → `clog10l` in `purelibc-arch` (not binary64).
