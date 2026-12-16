//! C23 / TS 18661-4 libm additions and narrowing helpers.

use core::ffi::{c_char, c_double, c_float, c_int, c_long, c_longlong, c_uint};

use purelibc_core::math as core_math;

use crate::math::{
    exp2, exp10, ilogb, ilogbf, lgamma, lgamma_r, lgammaf, lgammaf_r, log1p, log1pf, log2,
    log10, pow, powf, scalbn, scalbnf, sqrt, sqrtf,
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

// Match `<bits/fp-logb.h>`: aarch64 uses `-LONG_MAX` / `LONG_MAX`;
// x86_64 uses `LONG_MIN` for both (`__FP_LOGB{0,NAN}_IS_MIN`).
#[cfg(target_arch = "aarch64")]
/// `FP_LLOGB0` on aarch64.
pub const FP_LLOGB0: c_long = -c_long::MAX;
#[cfg(target_arch = "aarch64")]
/// `FP_LLOGBNAN` on aarch64.
pub const FP_LLOGBNAN: c_long = c_long::MAX;
#[cfg(target_arch = "x86_64")]
/// `FP_LLOGB0` on x86_64.
pub const FP_LLOGB0: c_long = c_long::MIN;
#[cfg(target_arch = "x86_64")]
/// `FP_LLOGBNAN` on x86_64.
pub const FP_LLOGBNAN: c_long = c_long::MIN;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
/// `FP_LLOGB0` default.
pub const FP_LLOGB0: c_long = -c_long::MAX;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
/// `FP_LLOGBNAN` default.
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

/// SVID `struct exception` passed to [`matherr`].
#[repr(C)]
pub struct MathException {
    /// Error type (`DOMAIN`, `SING`, `OVERFLOW`, `UNDERFLOW`, `TLOSS`, `PLOSS`).
    pub type_: c_int,
    /// Name of the function that failed.
    pub name: *mut c_char,
    /// First argument.
    pub arg1: c_double,
    /// Second argument.
    pub arg2: c_double,
    /// Proposed return value (handler may modify).
    pub retval: c_double,
}

/// Domain error type for [`MathException::type_`].
pub const DOMAIN: c_int = 1;
/// Singularity / pole for [`MathException::type_`].
pub const SING: c_int = 2;
/// Overflow for [`MathException::type_`].
pub const OVERFLOW: c_int = 3;
/// Underflow for [`MathException::type_`].
pub const UNDERFLOW: c_int = 4;

/// Default SVID `matherr` body (no-op). Exposed as the weak `matherr` via asm.
///
/// # Safety
///
/// `exc` may be null; unread by the default handler.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_matherr_default(_exc: *mut MathException) -> c_int {
    0
}

// Weak `matherr` → default body so applications/tests may interpose a strong
// definition (glibc SVID compat / `test-matherr`).
#[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
core::arch::global_asm!(
    ".weak matherr",
    ".type matherr,%function",
    ".set matherr, purelibc_matherr_default",
);
#[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".weak matherr",
    ".type matherr,@function",
    ".set matherr, purelibc_matherr_default",
);

/// Set when a binary references the pre-2.27 SVID compat symbols (see the
/// `compat_symbol_reference` shim). Default libm never calls [`matherr`]; only
/// compat-era tests that opt in via that reference get the SVID callback.
static SVID_MATHERR_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Enable SVID `matherr` callbacks (compat-symbol shim constructor).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn purelibc_enable_svid_matherr() {
    SVID_MATHERR_ENABLED.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Whether the compat SVID `matherr` path is active for this process.
#[inline]
pub fn svid_matherr_enabled() -> bool {
    SVID_MATHERR_ENABLED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Call the interposed/weak `matherr` (resolved at link time).
///
/// # Safety
///
/// `exc` must be null or a valid writable [`MathException`].
pub unsafe fn call_matherr(exc: *mut MathException) -> c_int {
    unsafe extern "C" {
        fn matherr(exc: *mut MathException) -> c_int;
    }
    // SAFETY: forwarded to the link-time `matherr`.
    unsafe { matherr(exc) }
}

fn raise_if_invalid_nan_f128(
    a: purelibc_core::mathl::Fp128,
    b: purelibc_core::mathl::Fp128,
    r: purelibc_core::mathl::Fp128,
) {
    use purelibc_core::mathl::Kind;
    if r.kind != Kind::Nan {
        return;
    }
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return;
    }
    purelibc_core::errno::set_errno(purelibc_core::errno::EDOM);
    let _ = core_math::fp_invalid_f64(1.0);
    crate::fenv::trap_if_unmasked(crate::fenv::FE_INVALID);
}

/// Raise `FE_INVALID` for any binary64 signaling NaN operand; return quiet `f32`.
fn narrow_snan_f32(args: &[c_double]) -> Option<c_float> {
    for &x in args {
        if core_math::is_signaling_f64(x) {
            let q = core_math::fp_invalid_f64(x);
            return Some(q as c_float);
        }
    }
    None
}

/// Narrowing add/sub of two binary64 values into binary32 (one rounding).
fn narrow_addsub_f64_to_f32(x: c_double, y: c_double, is_sub: bool) -> c_float {
    use purelibc_core::math::{RoundMode, fp128_narrow_f32_mode};
    use purelibc_core::mathl::{self, Fp128, Kind};

    if let Some(nan) = narrow_snan_f32(&[x, y]) {
        return nan;
    }
    let mode = crate::fenv::current_round_mode();
    let a = Fp128::from_f64(x);
    let b = Fp128::from_f64(y);
    let (ea, eb) = if is_sub { (a, b.neg()) } else { (a, b) };
    if ea.kind == Kind::Zero && eb.kind == Kind::Zero {
        let neg = if ea.neg == eb.neg {
            ea.neg
        } else {
            matches!(mode, RoundMode::Downward)
        };
        return if neg { -0.0 } else { 0.0 };
    }
    let r = mathl::add(ea, eb);
    raise_if_invalid_nan_f128(ea, eb, r);
    if r.kind == Kind::Zero && ea.neg != eb.neg {
        return if matches!(mode, RoundMode::Downward) {
            -0.0
        } else {
            0.0
        };
    }
    let sticky = ea.kind == Kind::Normal
        && eb.kind == Kind::Normal
        && (ea.exp - eb.exp).unsigned_abs() > 132;
    let opposite = sticky && ea.neg != eb.neg;
    if opposite {
        let toward_zero = matches!(mode, RoundMode::TowardZero)
            || (matches!(mode, RoundMode::Downward) && !r.neg)
            || (matches!(mode, RoundMode::Upward) && r.neg);
        let out = if toward_zero {
            let truncated = fp128_narrow_f32_mode(r, false, mode);
            let back = Fp128::from_f32(truncated);
            let exact_f32 = r.kind == Kind::Normal
                && back.kind == Kind::Normal
                && back.neg == r.neg
                && back.exp == r.exp
                && back.mant == r.mant;
            if exact_f32 {
                core_math::nextafterf(truncated, 0.0)
            } else {
                truncated
            }
        } else {
            fp128_narrow_f32_mode(r, false, mode)
        };
        // After-rounding (x86): UF only for delivered subnormal/zero.
        // Before-rounding (AArch64): also UF when opposite sticky kept min_normal.
        if out == 0.0 || out.is_subnormal() {
            let _ = core_math::fp_underflow_f32(out.is_sign_negative());
            if out == 0.0 {
                purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
            }
        } else if !cfg!(target_arch = "x86_64") && out.abs() == f32::MIN_POSITIVE {
            purelibc_core::math::raise_underflow_inexact_f32_no_errno(out.is_sign_negative());
        } else {
            purelibc_core::math::raise_inexact_f32();
        }
        return out;
    }
    fp128_narrow_f32_mode(r, sticky && ea.neg == eb.neg, mode)
}

/// Narrowing add (`fadd`): `(float)(x + y)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fadd(x: c_double, y: c_double) -> c_float {
    narrow_addsub_f64_to_f32(x, y, false)
}

/// Narrowing subtract (`fsub`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fsub(x: c_double, y: c_double) -> c_float {
    narrow_addsub_f64_to_f32(x, y, true)
}

/// Narrowing multiply (`fmul`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fmul(x: c_double, y: c_double) -> c_float {
    use purelibc_core::mathl::{self, Fp128};

    if let Some(nan) = narrow_snan_f32(&[x, y]) {
        return nan;
    }
    let mode = crate::fenv::current_round_mode();
    let a = Fp128::from_f64(x);
    let b = Fp128::from_f64(y);
    let r = mathl::mul_mode(a, b, mode);
    raise_if_invalid_nan_f128(a, b, r);
    core_math::fp128_narrow_f32_mode(r, false, mode)
}

/// Narrowing divide (`fdiv`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdiv(x: c_double, y: c_double) -> c_float {
    use purelibc_core::mathl::{self, Fp128, Kind};

    if let Some(nan) = narrow_snan_f32(&[x, y]) {
        return nan;
    }
    let mode = crate::fenv::current_round_mode();
    let a = Fp128::from_f64(x);
    let b = Fp128::from_f64(y);
    if b.kind == Kind::Zero && a.kind == Kind::Normal {
        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
        let neg = a.neg ^ b.neg;
        let _ = core_math::fp_divbyzero_f32(neg);
        return if neg {
            f32::NEG_INFINITY
        } else {
            f32::INFINITY
        };
    }
    let r = mathl::div(a, b);
    raise_if_invalid_nan_f128(a, b, r);
    core_math::fp128_narrow_f32_mode(r, false, mode)
}

/// Narrowing fused multiply-add (`ffma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ffma(x: c_double, y: c_double, z: c_double) -> c_float {
    use purelibc_core::mathl::Fp128;

    if let Some(nan) = narrow_snan_f32(&[x, y, z]) {
        return nan;
    }
    let mode = crate::fenv::current_round_mode();
    purelibc_core::mathl::fma_narrow_f32(
        Fp128::from_f64(x),
        Fp128::from_f64(y),
        Fp128::from_f64(z),
        mode,
    )
}

/// Narrowing square root (`fsqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fsqrt(x: c_double) -> c_float {
    use purelibc_core::mathl::{self, Fp128};

    if let Some(nan) = narrow_snan_f32(&[x]) {
        return nan;
    }
    let mode = crate::fenv::current_round_mode();
    let a = Fp128::from_f64(x);
    let r = mathl::sqrt(a);
    if r.kind == purelibc_core::mathl::Kind::Nan && a.kind != purelibc_core::mathl::Kind::Nan {
        purelibc_core::errno::set_errno(purelibc_core::errno::EDOM);
        let _ = core_math::fp_invalid_f32(1.0);
    }
    core_math::fp128_narrow_f32_mode(r, false, mode)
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
        // Prefer +0 over −0; do not use `f64::max` / MAXSD.
        core_math::f64_fmax(x, y)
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
        core_math::f32_fmax(x, y)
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
        core_math::f64_fmin(x, y)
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
        core_math::f32_fmin(x, y)
    }
}

/// `exp10(x) - 1` (`exp10m1`) — glibc `s_exp10m1_template` thresholds.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10m1(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    // `|x| ≤ 1/2`: `expm1(x · ln10)` keeps full precision near zero.
    if (-0.5..=0.5).contains(&x) {
        let r = crate::math::expm1(x * core::f64::consts::LN_10);
        if r != 0.0 && !r.is_normal() {
            purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
            let _ = crate::fenv::feraiseexcept(crate::fenv::FE_UNDERFLOW);
        }
        return r;
    }
    // Large positive: `exp10(x)` alone (no cancellation with −1).
    // `DBL_MANT_DIG/3 + 2` ≈ 19.666…
    if x > (53.0 / 3.0) + 2.0 {
        let r = exp10(x);
        if !r.is_finite() && x.is_finite() {
            purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
        }
        return r;
    }
    // Large negative: `10^x − 1 → −1` without a vanishing intermediate.
    if x < -(53.0 / 3.0) - 2.0 {
        return -1.0;
    }
    exp10(x) - 1.0
}

/// Single-precision `exp10m1f` — evaluate in binary64 then narrow.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exp10m1f(x: c_float) -> c_float {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    // Large negative: exact result ∈ (−1, 0). Match `exp2m1f` directed rounding.
    if x < -(24.0 / 3.0) - 2.0 {
        if x.is_infinite() {
            return -1.0;
        }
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
    let r64 = exp10m1(f64::from(x));
    let r32 = r64 as c_float;
    // A finite binary64 result may still overflow binary32.
    if x.is_finite() && r64.is_finite() && !r32.is_finite() {
        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
        let _ = purelibc_core::math::fp_overflow_f32(r64.is_sign_negative());
    } else if x.is_finite() && r64 != 0.0 && r32 == 0.0 {
        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
        let _ = purelibc_core::math::fp_underflow_f32(r64.is_sign_negative());
    }
    r32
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
        let r = x * core::f64::consts::LOG10_E;
        // Tiny inputs underflow the scaled result (glibc `log10p1`).
        if r != 0.0 && !r.is_normal() {
            purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
            let _ = crate::fenv::feraiseexcept(crate::fenv::FE_UNDERFLOW);
        } else if r == 0.0 {
            return purelibc_core::math::fp_underflow_f64(x.is_sign_negative());
        }
        return r;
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
    use purelibc_core::mathl::{self, Fp128};

    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    if x == 0.0 {
        return x;
    }
    let mode = crate::fenv::current_round_mode();
    let r = mathl::log10p1(Fp128::from_f32(x));
    core_math::fp128_narrow_f32_mode(r, false, mode)
}

/// Reciprocal square root (`rsqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rsqrt(x: c_double) -> c_double {
    use purelibc_core::mathl::{self, Fp128};

    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    if x == 0.0 {
        // Pole: ±Inf with `ERANGE` / `FE_DIVBYZERO` (glibc `rsqrt(±0)`).
        return purelibc_core::math::fp_divbyzero_f64(x.is_sign_negative());
    }
    if x < 0.0 {
        crate::math::math_domain_error();
        return f64::NAN;
    }
    if x.is_nan() {
        return x;
    }
    let mode = crate::fenv::current_round_mode();
    let bits = mathl::rsqrt_binary128(Fp128::from_f64(x), mode);
    core_math::fp128_narrow_f64_mode(Fp128::from_binary128(bits), false, mode)
}

/// Single-precision `rsqrtf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rsqrtf(x: c_float) -> c_float {
    use purelibc_core::mathl::{self, Fp128};

    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    if x == 0.0 {
        return purelibc_core::math::fp_divbyzero_f32(x.is_sign_negative());
    }
    if x < 0.0 {
        crate::math::math_domain_error();
        return f32::NAN;
    }
    if x.is_nan() {
        return x;
    }
    let mode = crate::fenv::current_round_mode();
    // Unrounded `1/sqrt` via wide Fp128, then one binary32 rounding.
    let one = Fp128::from_f64(1.0);
    let r = mathl::div(one, mathl::sqrt(Fp128::from_f32(x)));
    core_math::fp128_narrow_f32_mode(r, false, mode)
}

/// `x^n` for integer `n` (`pown`; `n` is C `long long`).
///
/// Do not cast `n` through `f64`/`f32` — `|n| > 2^53` would round the exponent.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pown(x: c_double, n: c_longlong) -> c_double {
    core_math::f64_pown(x, n as i64)
}

/// Single-precision `pownf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pownf(x: c_float, n: c_longlong) -> c_float {
    core_math::f32_pown(x, n as i64)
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

/// Signed fifth root via scaled Newton (avoids `pow` ULP errors on ±5).
fn root5_signed(x: c_double) -> c_double {
    let ax = core_math::f64_abs(x);
    if ax == 0.0 || !ax.is_finite() {
        return x;
    }
    // Reduce to mantissa in [1, 32) with exponent multiple of 5.
    let bits = ax.to_bits();
    let mut exp = ((bits >> 52) & 0x7ff) as i32;
    let mut mant = bits & ((1u64 << 52) - 1);
    if exp == 0 {
        let lz = mant.leading_zeros() as i32 - 11;
        mant <<= lz as u32;
        exp = 1 - lz;
        mant &= (1u64 << 52) - 1;
    }
    let unbiased = exp - 1023;
    let e_mod = unbiased.rem_euclid(5);
    let exp_out = unbiased - e_mod;
    let mut m = f64::from_bits((0x3ffu64 << 52) | mant);
    let mut k = e_mod;
    while k > 0 {
        m *= 2.0;
        k -= 1;
    }
    // m ∈ [1, 32). Seed with pow, then Halley/Newton polish.
    let mut r = pow(m, 0.2);
    for _ in 0..6 {
        let r2 = r * r;
        let r4 = r2 * r2;
        // Newton for r^5 = m: r <- (4r + m/r^4) / 5
        r = (4.0 * r + m / r4) / 5.0;
    }
    let scale_exp = exp_out / 5;
    let scale = if scale_exp == 0 {
        1.0
    } else {
        f64::from_bits(((1023 + scale_exp) as u64) << 52)
    };
    let mut out = r * scale;
    if x.is_sign_negative() {
        out = -out;
    }
    out
}

/// `x^(1/n)` (`rootn`; `n` is C `long long`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rootn(x: c_double, n: c_longlong) -> c_double {
    if n == 0 {
        crate::math::math_domain_error();
        return f64::NAN;
    }
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    if x.is_nan() {
        return x;
    }
    let neg_exp = n < 0;
    // `unsigned_abs` returns `u64` and correctly handles `LLONG_MIN` (= 2^63).
    let abs_n = n.unsigned_abs();
    let odd = (abs_n & 1) != 0;
    if x < 0.0 && !odd {
        crate::math::math_domain_error();
        return f64::NAN;
    }
    if x == 0.0 {
        if !neg_exp {
            return if odd { x } else { 0.0 };
        }
        // pole: |0|^negative → ±Inf
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = crate::fenv::feraiseexcept(crate::fenv::FE_DIVBYZERO);
        return if odd {
            core_math::f64_copysign(f64::INFINITY, x)
        } else {
            f64::INFINITY
        };
    }
    if x.is_infinite() {
        if !neg_exp {
            return if odd { x } else { f64::INFINITY };
        }
        return if odd {
            core_math::f64_copysign(0.0, x)
        } else {
            0.0
        };
    }
    // Prefer exact special cases: n=±1 is identity/reciprocal; n=±3 uses `cbrt`
    // (preserves sign and matches glibc ULP). Otherwise pow(|x|, 1/|n|).
    let r = if abs_n == 1 {
        x
    } else if abs_n == 3 {
        crate::math::cbrt(x)
    } else if abs_n == 5 {
        root5_signed(x)
    } else {
        // High-precision |x|^(1/|n|) via binary128 pow, then re-apply sign.
        core_math::f64_rootn_abs_pow(x, abs_n)
    };
    if neg_exp {
        if r == 0.0 {
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = crate::fenv::feraiseexcept(crate::fenv::FE_DIVBYZERO);
            return core_math::f64_copysign(f64::INFINITY, r);
        }
        let inv = 1.0 / r;
        if inv.is_infinite() && r.is_finite() {
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = crate::fenv::feraiseexcept(crate::fenv::FE_OVERFLOW);
        }
        inv
    } else {
        r
    }
}

/// Single-precision `rootnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn rootnf(x: c_float, n: c_longlong) -> c_float {
    use purelibc_core::mathl::{self, Fp128};

    if n == 0 {
        crate::math::math_domain_error();
        return f32::NAN;
    }
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
    if x.is_nan() {
        return x;
    }
    let mode = crate::fenv::current_round_mode();
    let r = mathl::rootn(Fp128::from_f32(x), n as i64);
    core_math::fp128_narrow_f32_mode(r, false, mode)
}

/// ISO C `compoundn(x, n)` = `(1 + x)^n` (`n` is C `long long`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compoundn(x: c_double, n: c_longlong) -> c_double {
    core_math::f64_compoundn_mode(x, n as i64, crate::math::active_round_mode())
}

/// Single-precision `compoundnf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compoundnf(x: c_float, n: c_longlong) -> c_float {
    core_math::f32_compoundn_mode(x, n as i64, crate::math::active_round_mode())
}

/// Long `ilogb` (`llogb`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llogb(x: c_double) -> c_long {
    if x == 0.0 {
        crate::errno::set_errno(crate::errno::EDOM);
        core_math::raise_invalid();
        return FP_LLOGB0;
    }
    let bits = x.to_bits() & !(1u64 << 63);
    let e = (bits >> 52) as i32;
    if e == 0x7ff {
        crate::errno::set_errno(crate::errno::EDOM);
        core_math::raise_invalid();
        return if (bits & 0x000f_ffff_ffff_ffff) != 0 {
            FP_LLOGBNAN
        } else {
            c_long::MAX
        };
    }
    c_long::from(ilogb(x))
}

/// Single-precision `llogbf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn llogbf(x: c_float) -> c_long {
    if x == 0.0 {
        crate::errno::set_errno(crate::errno::EDOM);
        core_math::raise_invalid();
        return FP_LLOGB0;
    }
    let bits = x.to_bits() & !(1u32 << 31);
    let e = (bits >> 23) as i32;
    if e == 0xff {
        crate::errno::set_errno(crate::errno::EDOM);
        core_math::raise_invalid();
        return if (bits & 0x007f_ffff) != 0 {
            FP_LLOGBNAN
        } else {
            c_long::MAX
        };
    }
    c_long::from(ilogbf(x))
}

/// Fractional significand in `[1, 2)` (`significand`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn significand(x: c_double) -> c_double {
    if core_math::is_signaling_f64(x) {
        return core_math::fp_invalid_f64(x);
    }
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    scalbn(x, -ilogb(x))
}

/// Single-precision `significandf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn significandf(x: c_float) -> c_float {
    if core_math::is_signaling_f32(x) {
        return core_math::fp_invalid_f32(x);
    }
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
    // Bit test only — must not raise `FE_INVALID` on sNaN (TS 18661-1).
    let bits = v.to_bits();
    let exp = (bits >> 52) & 0x7ff;
    let sig = bits & ((1u64 << 52) - 1);
    if exp != 0x7ff || sig == 0 {
        return -1.0;
    }
    (bits & ((1u64 << 51) - 1)) as c_double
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
    let bits = v.to_bits();
    let exp = (bits >> 23) & 0xff;
    let sig = bits & 0x7f_ffff;
    if exp != 0xff || sig == 0 {
        return -1.0;
    }
    (bits & 0x3f_ffff) as c_float
}

/// Install a NaN payload into `*x` (glibc `s_setpayload_main` algorithm).
///
/// On failure, stores `+0.0` into `*x` and returns 1.
fn setpayload_bits_f64(payload: c_double, quiet: bool) -> Result<u64, ()> {
    const BIAS: u32 = 1023;
    const MANT: u32 = 52;
    const PAYLOAD_DIG: u32 = 51;
    let mut ix = payload.to_bits();
    let exponent = (ix >> MANT) as u32;
    // Reject negatives (sign bit), oversize, non-integers, and disallowed zero.
    let shift = BIAS.wrapping_add(MANT).wrapping_sub(exponent);
    let frac_mask = if shift < 64 {
        (1u64 << shift).wrapping_sub(1)
    } else {
        u64::MAX
    };
    if exponent >= BIAS + PAYLOAD_DIG
        || (exponent < BIAS && !(quiet && ix == 0))
        || (ix & frac_mask) != 0
    {
        return Err(());
    }
    if ix != 0 {
        ix &= (1u64 << MANT) - 1;
        ix |= 1u64 << MANT;
        ix >>= shift;
    }
    ix |= 0x7ff0_0000_0000_0000u64;
    if quiet {
        ix |= 1u64 << 51;
    }
    Ok(ix)
}

fn setpayload_bits_f32(payload: c_float, quiet: bool) -> Result<u32, ()> {
    const BIAS: u32 = 127;
    const MANT: u32 = 23;
    const PAYLOAD_DIG: u32 = 22;
    let mut ix = payload.to_bits();
    let exponent = (ix >> MANT) as u32;
    let shift = BIAS.wrapping_add(MANT).wrapping_sub(exponent);
    let frac_mask = if shift < 32 {
        (1u32 << shift).wrapping_sub(1)
    } else {
        u32::MAX
    };
    if exponent >= BIAS + PAYLOAD_DIG
        || (exponent < BIAS && !(quiet && ix == 0))
        || (ix & frac_mask) != 0
    {
        return Err(());
    }
    if ix != 0 {
        ix &= (1u32 << MANT) - 1;
        ix |= 1u32 << MANT;
        ix >>= shift;
    }
    ix |= 0x7f80_0000u32;
    if quiet {
        ix |= 1u32 << 22;
    }
    Ok(ix)
}

/// Install a quiet-NaN payload (`setpayload`).
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayload(x: *mut c_double, payload: c_double) -> c_int {
    if x.is_null() {
        return 1;
    }
    match setpayload_bits_f64(payload, true) {
        Ok(bits) => {
            // SAFETY: writable.
            unsafe { *x = f64::from_bits(bits) };
            0
        }
        Err(()) => {
            // glibc stores +0 on failure.
            unsafe { *x = 0.0 };
            1
        }
    }
}

/// Single-precision `setpayloadf`.
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadf(x: *mut c_float, payload: c_float) -> c_int {
    if x.is_null() {
        return 1;
    }
    match setpayload_bits_f32(payload, true) {
        Ok(bits) => {
            unsafe { *x = f32::from_bits(bits) };
            0
        }
        Err(()) => {
            unsafe { *x = 0.0 };
            1
        }
    }
}

/// Install a signaling-NaN payload (`setpayloadsig`).
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsig(x: *mut c_double, payload: c_double) -> c_int {
    if x.is_null() {
        return 1;
    }
    match setpayload_bits_f64(payload, false) {
        Ok(bits) => {
            unsafe { *x = f64::from_bits(bits) };
            0
        }
        Err(()) => {
            unsafe { *x = 0.0 };
            1
        }
    }
}

/// Single-precision `setpayloadsigf`.
///
/// # Safety
///
/// `x` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsigf(x: *mut c_float, payload: c_float) -> c_int {
    if x.is_null() {
        return 1;
    }
    match setpayload_bits_f32(payload, false) {
        Ok(bits) => {
            unsafe { *x = f32::from_bits(bits) };
            0
        }
        Err(()) => {
            unsafe { *x = 0.0 };
            1
        }
    }
}

/// Map IEEE bits to an unsigned key where totalOrder becomes integer `<=`.
///
/// Matches glibc `s_totalorder.c` (preferred quiet-NaN, high order bit clear for sNaN).
#[inline]
fn totalorder_key_f64(bits: u64) -> u64 {
    // Equivalent to glibc: `ix ^= (ix >> 63) >> 1` then signed `<=`, expressed as unsigned key.
    if bits & (1u64 << 63) != 0 {
        !bits
    } else {
        bits | (1u64 << 63)
    }
}

#[inline]
fn totalorder_key_f32(bits: u32) -> u32 {
    if bits & (1u32 << 31) != 0 {
        !bits
    } else {
        bits | (1u32 << 31)
    }
}

/// Read `double` object representation without an FP load (preserves sNaN payloads).
#[inline]
unsafe fn load_f64_bits(p: *const c_double) -> u64 {
    // SAFETY: caller guarantees a readable `double`-sized object; integer load avoids quieting.
    unsafe { p.cast::<u64>().read_unaligned() }
}

/// Read `float` object representation without an FP load.
#[inline]
unsafe fn load_f32_bits(p: *const c_float) -> u32 {
    // SAFETY: caller guarantees a readable `float`-sized object.
    unsafe { p.cast::<u32>().read_unaligned() }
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
    // SAFETY: readable double objects.
    let (a, b) = unsafe { (load_f64_bits(x), load_f64_bits(y)) };
    i32::from(totalorder_key_f64(a) <= totalorder_key_f64(b))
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
    // SAFETY: readable float objects.
    let (a, b) = unsafe { (load_f32_bits(x), load_f32_bits(y)) };
    i32::from(totalorder_key_f32(a) <= totalorder_key_f32(b))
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
    // SAFETY: readable double objects.
    let (a, b) = unsafe { (load_f64_bits(x), load_f64_bits(y)) };
    i32::from((a & 0x7fff_ffff_ffff_ffff) <= (b & 0x7fff_ffff_ffff_ffff))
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
    // SAFETY: readable float objects.
    let (a, b) = unsafe { (load_f32_bits(x), load_f32_bits(y)) };
    i32::from((a & 0x7fff_ffff) <= (b & 0x7fff_ffff))
}

/// Pre-C23 `totalorder` — by-value ABI (`compat_totalorder`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_totalorder(x: c_double, y: c_double) -> c_int {
    i32::from(totalorder_key_f64(x.to_bits()) <= totalorder_key_f64(y.to_bits()))
}

/// Pre-C23 `totalorderf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_totalorderf(x: c_float, y: c_float) -> c_int {
    i32::from(totalorder_key_f32(x.to_bits()) <= totalorder_key_f32(y.to_bits()))
}

/// Pre-C23 `totalordermag`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_totalordermag(x: c_double, y: c_double) -> c_int {
    let ax = x.to_bits() & 0x7fff_ffff_ffff_ffff;
    let bx = y.to_bits() & 0x7fff_ffff_ffff_ffff;
    i32::from(ax <= bx)
}

/// Pre-C23 `totalordermagf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_totalordermagf(x: c_float, y: c_float) -> c_int {
    let ax = x.to_bits() & 0x7fff_ffff;
    let bx = y.to_bits() & 0x7fff_ffff;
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
    if width == 0 || !rx.is_finite() {
        return false;
    }
    // ±0 is in range for any positive width (glibc `ufromfp(-0, …)`).
    if rx == 0.0 {
        return true;
    }
    if rx.is_sign_negative() {
        return false;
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

/// Pre-C23 `fromfp` — returns `intmax_t`, width capped at 64 (glibc `compat_fromfp.h`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_fromfp(x: c_double, round: c_int, width: c_uint) -> i64 {
    purelibc_core::mathl::compat_fromfp_f64(
        x,
        purelibc_core::mathl::FromFpRound::from_c_int(round),
        width,
        false,
    )
}

/// Pre-C23 `ufromfp` — returns `uintmax_t`, width capped at 64.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_ufromfp(x: c_double, round: c_int, width: c_uint) -> u64 {
    purelibc_core::mathl::compat_ufromfp_f64(
        x,
        purelibc_core::mathl::FromFpRound::from_c_int(round),
        width,
        false,
    )
}

/// Pre-C23 `fromfpx` (`intmax_t`, raises inexact).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_fromfpx(x: c_double, round: c_int, width: c_uint) -> i64 {
    purelibc_core::mathl::compat_fromfp_f64(
        x,
        purelibc_core::mathl::FromFpRound::from_c_int(round),
        width,
        true,
    )
}

/// Pre-C23 `ufromfpx` (`uintmax_t`, raises inexact).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_ufromfpx(x: c_double, round: c_int, width: c_uint) -> u64 {
    purelibc_core::mathl::compat_ufromfp_f64(
        x,
        purelibc_core::mathl::FromFpRound::from_c_int(round),
        width,
        true,
    )
}

/// Pre-C23 float `fromfpf` → `intmax_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_fromfpf_alias(x: c_float, round: c_int, width: c_uint) -> i64 {
    compat_fromfp(f64::from(x), round, width)
}

/// Pre-C23 float `ufromfpf` → `uintmax_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_ufromfpf_alias(x: c_float, round: c_int, width: c_uint) -> u64 {
    compat_ufromfp(f64::from(x), round, width)
}

/// Pre-C23 float `fromfpxf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_fromfpxf_alias(x: c_float, round: c_int, width: c_uint) -> i64 {
    compat_fromfpx(f64::from(x), round, width)
}

/// Pre-C23 float `ufromfpxf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn compat_ufromfpxf_alias(x: c_float, round: c_int, width: c_uint) -> u64 {
    compat_ufromfpx(f64::from(x), round, width)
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
    // Pre-C23 / SHLIB_COMPAT entry points (`INTMAX_WIDTH` cap).
    "compat_fromfpf" => compat_fromfpf_alias,
    "compat_fromfpf32" => compat_fromfpf_alias,
    "compat_fromfpf32x" => compat_fromfp,
    "compat_fromfpf64" => compat_fromfp,
    "compat_fromfpxf" => compat_fromfpxf_alias,
    "compat_fromfpxf32" => compat_fromfpxf_alias,
    "compat_fromfpxf32x" => compat_fromfpx,
    "compat_fromfpxf64" => compat_fromfpx,
    "compat_ufromfpf" => compat_ufromfpf_alias,
    "compat_ufromfpf32" => compat_ufromfpf_alias,
    "compat_ufromfpf32x" => compat_ufromfp,
    "compat_ufromfpf64" => compat_ufromfp,
    "compat_ufromfpxf" => compat_ufromfpxf_alias,
    "compat_ufromfpxf32" => compat_ufromfpxf_alias,
    "compat_ufromfpxf32x" => compat_ufromfpx,
    "compat_ufromfpxf64" => compat_ufromfpx,
    "compat_totalorderf32" => compat_totalorderf,
    "compat_totalorderf32x" => compat_totalorder,
    "compat_totalorderf64" => compat_totalorder,
    "compat_totalordermagf32" => compat_totalordermagf,
    "compat_totalordermagf32x" => compat_totalordermag,
    "compat_totalordermagf64" => compat_totalordermag,
}

fn f64_addsub_mode(x: c_double, y: c_double, is_sub: bool) -> c_double {
    use purelibc_core::math::{RoundMode, fp128_narrow_f64_mode};
    use purelibc_core::mathl::{self, Fp128, Kind};

    if let Some(nan) = narrow_snan_f32(&[x, y]) {
        return f64::from(nan);
    }
    let mode = crate::fenv::current_round_mode();
    let a = Fp128::from_f64(x);
    let b = Fp128::from_f64(y);
    let (ea, eb) = if is_sub { (a, b.neg()) } else { (a, b) };
    if ea.kind == Kind::Zero && eb.kind == Kind::Zero {
        let neg = if ea.neg == eb.neg {
            ea.neg
        } else {
            matches!(mode, RoundMode::Downward)
        };
        return if neg { -0.0 } else { 0.0 };
    }
    let r = mathl::add(ea, eb);
    raise_if_invalid_nan_f128(ea, eb, r);
    if r.kind == Kind::Zero && ea.neg != eb.neg {
        return if matches!(mode, RoundMode::Downward) {
            -0.0
        } else {
            0.0
        };
    }
    // Far addend below 1 ULP of binary64: preserve sticky for directed modes.
    let sticky = ea.kind == Kind::Normal
        && eb.kind == Kind::Normal
        && (ea.exp - eb.exp).unsigned_abs() > 60;
    let opposite = sticky && ea.neg != eb.neg;
    if opposite {
        let toward_zero = matches!(mode, RoundMode::TowardZero)
            || (matches!(mode, RoundMode::Downward) && !r.neg)
            || (matches!(mode, RoundMode::Upward) && r.neg);
        let out = if toward_zero {
            let truncated = fp128_narrow_f64_mode(r, false, mode);
            let back = Fp128::from_f64(truncated);
            let exact = r.kind == Kind::Normal
                && back.kind == Kind::Normal
                && back.neg == r.neg
                && back.exp == r.exp
                && back.mant == r.mant;
            if exact {
                core_math::nextafter(truncated, 0.0)
            } else {
                truncated
            }
        } else {
            fp128_narrow_f64_mode(r, false, mode)
        };
        if out == 0.0 || out.is_subnormal() {
            let _ = core_math::fp_underflow_f64(out.is_sign_negative());
            if out == 0.0 {
                purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
            }
        } else if !cfg!(target_arch = "x86_64") && out.abs() == f64::MIN_POSITIVE {
            purelibc_core::math::raise_underflow_inexact_f64_no_errno(out.is_sign_negative());
        } else if out != 0.0 && out.is_finite() {
            purelibc_core::math::raise_inexact_f64();
        }
        return out;
    }
    fp128_narrow_f64_mode(r, sticky && ea.neg == eb.neg, mode)
}

/// Same-format add returning `double` (`f64add` / `f32xadd`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64add(x: c_double, y: c_double) -> c_double {
    f64_addsub_mode(x, y, false)
}

/// Same-format subtract (`f64sub`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64sub(x: c_double, y: c_double) -> c_double {
    f64_addsub_mode(x, y, true)
}

/// Same-format multiply (`f64mul`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64mul(x: c_double, y: c_double) -> c_double {
    use purelibc_core::mathl::{self, Fp128};

    if let Some(nan) = narrow_snan_f32(&[x, y]) {
        return f64::from(nan);
    }
    let mode = crate::fenv::current_round_mode();
    let a = Fp128::from_f64(x);
    let b = Fp128::from_f64(y);
    let r = mathl::mul_mode(a, b, mode);
    raise_if_invalid_nan_f128(a, b, r);
    core_math::fp128_narrow_f64_mode(r, false, mode)
}

/// Same-format divide (`f64div`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64div(x: c_double, y: c_double) -> c_double {
    use purelibc_core::mathl::{self, Fp128, Kind};

    if let Some(nan) = narrow_snan_f32(&[x, y]) {
        return f64::from(nan);
    }
    let mode = crate::fenv::current_round_mode();
    let a = Fp128::from_f64(x);
    let b = Fp128::from_f64(y);
    if b.kind == Kind::Zero && a.kind == Kind::Normal {
        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
        let neg = a.neg ^ b.neg;
        let _ = core_math::fp_divbyzero_f64(neg);
        return if neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let r = mathl::div(a, b);
    raise_if_invalid_nan_f128(a, b, r);
    core_math::fp128_narrow_f64_mode(r, false, mode)
}

/// Same-format fused multiply-add (`f64fma` / `f32xfma`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn f64fma(x: c_double, y: c_double, z: c_double) -> c_double {
    use purelibc_core::mathl::Fp128;

    if let Some(nan) = narrow_snan_f32(&[x, y, z]) {
        return f64::from(nan);
    }
    let mode = crate::fenv::current_round_mode();
    // Exact `a*b+c` then one binary64 rounding (preserves tiny sticky / UF).
    purelibc_core::mathl::fma_narrow_f64(
        Fp128::from_f64(x),
        Fp128::from_f64(y),
        Fp128::from_f64(z),
        mode,
    )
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
