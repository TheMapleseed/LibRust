//! AArch64 Advanced SIMD (NEON) libmvec entry points
//! (`_ZGVnN2v_*` / `_ZGVnN2vv_*` / `_ZGVnN4v_*` / `_ZGVnN4vv_*`).
//!
//! glibc's math tests link against the ABI names from libmvec. Provide
//! scalar-lane wrappers so the tests build and run against purelibc's scalar
//! math (correctness over peak throughput).

#![cfg(target_arch = "aarch64")]

use core::arch::aarch64::{
    float32x4_t, float64x2_t, vdupq_n_f32, vdupq_n_f64, vgetq_lane_f32, vgetq_lane_f64,
    vsetq_lane_f32, vsetq_lane_f64,
};
use core::ffi::c_double;

macro_rules! vec2_unary {
    ($abi:ident, $scalar:ident) => {
        /// NEON 2×f64 libmvec entry.
        ///
        /// # Safety
        ///
        /// `x` is a caller-owned AdvSIMD register; lanes are independent.
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        #[allow(
            improper_ctypes_definitions,
            non_snake_case,
            reason = "AArch64 NEON libmvec ABI names"
        )]
        pub unsafe extern "C" fn $abi(x: float64x2_t) -> float64x2_t {
            // SAFETY: lane extract/insert on a caller-owned NEON register.
            unsafe {
                let a = $scalar(vgetq_lane_f64::<0>(x));
                let b = $scalar(vgetq_lane_f64::<1>(x));
                let mut v = vdupq_n_f64(0.0);
                v = vsetq_lane_f64::<0>(a, v);
                v = vsetq_lane_f64::<1>(b, v);
                v
            }
        }
    };
}

macro_rules! vec2_binary {
    ($abi:ident, $scalar:ident) => {
        /// NEON 2×f64 libmvec binary entry.
        ///
        /// # Safety
        ///
        /// `x`/`y` are caller-owned AdvSIMD registers; lanes are independent.
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        #[allow(
            improper_ctypes_definitions,
            non_snake_case,
            reason = "AArch64 NEON libmvec ABI names"
        )]
        pub unsafe extern "C" fn $abi(x: float64x2_t, y: float64x2_t) -> float64x2_t {
            // SAFETY: lane extract/insert on caller-owned NEON registers.
            unsafe {
                let a = $scalar(vgetq_lane_f64::<0>(x), vgetq_lane_f64::<0>(y));
                let b = $scalar(vgetq_lane_f64::<1>(x), vgetq_lane_f64::<1>(y));
                let mut v = vdupq_n_f64(0.0);
                v = vsetq_lane_f64::<0>(a, v);
                v = vsetq_lane_f64::<1>(b, v);
                v
            }
        }
    };
}

macro_rules! vec4_unary {
    ($abi:ident, $scalar:ident) => {
        /// NEON 4×f32 libmvec entry.
        ///
        /// # Safety
        ///
        /// `x` is a caller-owned AdvSIMD register; lanes are independent.
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        #[allow(
            improper_ctypes_definitions,
            non_snake_case,
            reason = "AArch64 NEON libmvec ABI names"
        )]
        pub unsafe extern "C" fn $abi(x: float32x4_t) -> float32x4_t {
            // SAFETY: lane extract/insert on a caller-owned NEON register.
            unsafe {
                let mut v = vdupq_n_f32(0.0);
                v = vsetq_lane_f32::<0>($scalar(vgetq_lane_f32::<0>(x)), v);
                v = vsetq_lane_f32::<1>($scalar(vgetq_lane_f32::<1>(x)), v);
                v = vsetq_lane_f32::<2>($scalar(vgetq_lane_f32::<2>(x)), v);
                v = vsetq_lane_f32::<3>($scalar(vgetq_lane_f32::<3>(x)), v);
                v
            }
        }
    };
}

macro_rules! vec4_binary {
    ($abi:ident, $scalar:ident) => {
        /// NEON 4×f32 libmvec binary entry.
        ///
        /// # Safety
        ///
        /// `x`/`y` are caller-owned AdvSIMD registers; lanes are independent.
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        #[allow(
            improper_ctypes_definitions,
            non_snake_case,
            reason = "AArch64 NEON libmvec ABI names"
        )]
        pub unsafe extern "C" fn $abi(x: float32x4_t, y: float32x4_t) -> float32x4_t {
            // SAFETY: lane extract/insert on caller-owned NEON registers.
            unsafe {
                let a0 = $scalar(vgetq_lane_f32::<0>(x), vgetq_lane_f32::<0>(y));
                let a1 = $scalar(vgetq_lane_f32::<1>(x), vgetq_lane_f32::<1>(y));
                let a2 = $scalar(vgetq_lane_f32::<2>(x), vgetq_lane_f32::<2>(y));
                let a3 = $scalar(vgetq_lane_f32::<3>(x), vgetq_lane_f32::<3>(y));
                let mut v = vdupq_n_f32(0.0);
                v = vsetq_lane_f32::<0>(a0, v);
                v = vsetq_lane_f32::<1>(a1, v);
                v = vsetq_lane_f32::<2>(a2, v);
                v = vsetq_lane_f32::<3>(a3, v);
                v
            }
        }
    };
}

unsafe extern "C" {
    fn sin(x: c_double) -> c_double;
    fn cos(x: c_double) -> c_double;
    fn tan(x: c_double) -> c_double;
    fn asin(x: c_double) -> c_double;
    fn acos(x: c_double) -> c_double;
    fn atan(x: c_double) -> c_double;
    fn atan2(y: c_double, x: c_double) -> c_double;
    fn sinh(x: c_double) -> c_double;
    fn cosh(x: c_double) -> c_double;
    fn tanh(x: c_double) -> c_double;
    fn asinh(x: c_double) -> c_double;
    fn acosh(x: c_double) -> c_double;
    fn atanh(x: c_double) -> c_double;
    fn exp(x: c_double) -> c_double;
    fn exp2(x: c_double) -> c_double;
    fn exp10(x: c_double) -> c_double;
    fn expm1(x: c_double) -> c_double;
    fn exp2m1(x: c_double) -> c_double;
    fn exp10m1(x: c_double) -> c_double;
    fn log(x: c_double) -> c_double;
    fn log2(x: c_double) -> c_double;
    fn log10(x: c_double) -> c_double;
    fn log1p(x: c_double) -> c_double;
    fn log2p1(x: c_double) -> c_double;
    fn log10p1(x: c_double) -> c_double;
    fn cbrt(x: c_double) -> c_double;
    fn hypot(x: c_double, y: c_double) -> c_double;
    fn pow(x: c_double, y: c_double) -> c_double;
    fn powr(x: c_double, y: c_double) -> c_double;
    fn erf(x: c_double) -> c_double;
    fn erfc(x: c_double) -> c_double;
    fn sqrt(x: c_double) -> c_double;
    fn sinpi(x: c_double) -> c_double;
    fn cospi(x: c_double) -> c_double;
    fn tanpi(x: c_double) -> c_double;
    fn sinf(x: f32) -> f32;
    fn cosf(x: f32) -> f32;
    fn tanf(x: f32) -> f32;
    fn asinf(x: f32) -> f32;
    fn acosf(x: f32) -> f32;
    fn atanf(x: f32) -> f32;
    fn atan2f(y: f32, x: f32) -> f32;
    fn sinhf(x: f32) -> f32;
    fn coshf(x: f32) -> f32;
    fn tanhf(x: f32) -> f32;
    fn asinhf(x: f32) -> f32;
    fn acoshf(x: f32) -> f32;
    fn atanhf(x: f32) -> f32;
    fn expf(x: f32) -> f32;
    fn exp2f(x: f32) -> f32;
    fn exp10f(x: f32) -> f32;
    fn expm1f(x: f32) -> f32;
    fn exp2m1f(x: f32) -> f32;
    fn exp10m1f(x: f32) -> f32;
    fn logf(x: f32) -> f32;
    fn log2f(x: f32) -> f32;
    fn log10f(x: f32) -> f32;
    fn log1pf(x: f32) -> f32;
    fn log2p1f(x: f32) -> f32;
    fn log10p1f(x: f32) -> f32;
    fn cbrtf(x: f32) -> f32;
    fn hypotf(x: f32, y: f32) -> f32;
    fn powf(x: f32, y: f32) -> f32;
    fn powrf(x: f32, y: f32) -> f32;
    fn erff(x: f32) -> f32;
    fn erfcf(x: f32) -> f32;
    fn sinpif(x: f32) -> f32;
    fn cospif(x: f32) -> f32;
    fn tanpif(x: f32) -> f32;
    fn asinpif(x: f32) -> f32;
    fn acospif(x: f32) -> f32;
    fn atanpif(x: f32) -> f32;
    fn atan2pif(y: f32, x: f32) -> f32;
    fn rsqrtf(x: f32) -> f32;
}

#[inline]
fn s_sin(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    // SAFETY: linked C ABI from purelibc.
    unsafe { sin(x) }
}
#[inline]
fn s_cos(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { cos(x) }
}
#[inline]
fn s_tan(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { tan(x) }
}
#[inline]
fn s_asin(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { asin(x) }
}
#[inline]
fn s_acos(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { acos(x) }
}
#[inline]
fn s_atan(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { atan(x) }
}
#[inline]
fn s_atan2(y: c_double, x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { atan2(y, x) }
}
#[inline]
fn s_sinh(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { sinh(x) }
}
#[inline]
fn s_cosh(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { cosh(x) }
}
#[inline]
fn s_tanh(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { tanh(x) }
}
#[inline]
fn s_asinh(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { asinh(x) }
}
#[inline]
fn s_acosh(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { acosh(x) }
}
#[inline]
fn s_atanh(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { atanh(x) }
}
#[inline]
fn s_exp(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { exp(x) }
}
#[inline]
fn s_exp2(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { exp2(x) }
}
#[inline]
fn s_exp10(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { exp10(x) }
}
#[inline]
fn s_expm1(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { expm1(x) }
}
#[inline]
fn s_log(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { log(x) }
}
#[inline]
fn s_log2(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { log2(x) }
}
#[inline]
fn s_log10(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { log10(x) }
}
#[inline]
fn s_log1p(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { log1p(x) }
}
#[inline]
fn s_cbrt(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { cbrt(x) }
}
#[inline]
fn s_hypot(x: c_double, y: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { hypot(x, y) }
}
#[inline]
fn s_pow(x: c_double, y: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { pow(x, y) }
}
#[inline]
fn s_erf(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { erf(x) }
}
#[inline]
fn s_erfc(x: c_double) -> c_double {
    // SAFETY: linked C ABI from purelibc.
    unsafe { erfc(x) }
}
#[inline]
fn s_sinf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { sinf(x) }
}
#[inline]
fn s_cosf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { cosf(x) }
}
#[inline]
fn s_tanf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { tanf(x) }
}
#[inline]
fn s_expf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { expf(x) }
}
#[inline]
fn s_logf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { logf(x) }
}
#[inline]
fn s_asinf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { asinf(x) }
}
#[inline]
fn s_acosf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { acosf(x) }
}
#[inline]
fn s_atanf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { atanf(x) }
}
#[inline]
fn s_atan2f(y: f32, x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { atan2f(y, x) }
}
#[inline]
fn s_sinhf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { sinhf(x) }
}
#[inline]
fn s_coshf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { coshf(x) }
}
#[inline]
fn s_tanhf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { tanhf(x) }
}
#[inline]
fn s_asinhf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { asinhf(x) }
}
#[inline]
fn s_acoshf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { acoshf(x) }
}
#[inline]
fn s_atanhf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { atanhf(x) }
}
#[inline]
fn s_exp2f(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { exp2f(x) }
}
#[inline]
fn s_exp10f(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { exp10f(x) }
}
#[inline]
fn s_expm1f(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { expm1f(x) }
}
#[inline]
fn s_exp2m1f(x: f32) -> f32 {
    // SAFETY: Annex F `exp2m1f` from purelibc.
    unsafe { exp2m1f(x) }
}
#[inline]
fn s_exp10m1f(x: f32) -> f32 {
    // SAFETY: Annex F `exp10m1f` from purelibc.
    unsafe { exp10m1f(x) }
}
#[inline]
fn s_log2f(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { log2f(x) }
}
#[inline]
fn s_log10f(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { log10f(x) }
}
#[inline]
fn s_log1pf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { log1pf(x) }
}
#[inline]
fn s_log2p1f(x: f32) -> f32 {
    // SAFETY: Annex F `log2p1f` from purelibc.
    unsafe { log2p1f(x) }
}
#[inline]
fn s_log10p1f(x: f32) -> f32 {
    // SAFETY: Annex F `log10p1f` from purelibc.
    unsafe { log10p1f(x) }
}
#[inline]
fn s_cbrtf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { cbrtf(x) }
}
#[inline]
fn s_hypotf(x: f32, y: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { hypotf(x, y) }
}
#[inline]
fn s_powf(x: f32, y: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { powf(x, y) }
}
#[inline]
fn s_powrf(x: f32, y: f32) -> f32 {
    // SAFETY: Annex F `powrf` from purelibc.
    unsafe { powrf(x, y) }
}
#[inline]
fn s_erff(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { erff(x) }
}
#[inline]
fn s_erfcf(x: f32) -> f32 {
    // SAFETY: linked C ABI from purelibc.
    unsafe { erfcf(x) }
}
#[inline]
fn s_sinpif(x: f32) -> f32 {
    // SAFETY: Annex F `sinpif` from purelibc.
    unsafe { sinpif(x) }
}
#[inline]
fn s_cospif(x: f32) -> f32 {
    // SAFETY: Annex F `cospif` from purelibc.
    unsafe { cospif(x) }
}
#[inline]
fn s_tanpif(x: f32) -> f32 {
    // SAFETY: Annex F `tanpif` from purelibc.
    unsafe { tanpif(x) }
}
#[inline]
fn s_asinpif(x: f32) -> f32 {
    // SAFETY: Annex F `asinpif` from purelibc.
    unsafe { asinpif(x) }
}
#[inline]
fn s_acospif(x: f32) -> f32 {
    // SAFETY: Annex F `acospif` from purelibc.
    unsafe { acospif(x) }
}
#[inline]
fn s_atanpif(x: f32) -> f32 {
    // SAFETY: Annex F `atanpif` from purelibc.
    unsafe { atanpif(x) }
}
#[inline]
fn s_atan2pif(y: f32, x: f32) -> f32 {
    // SAFETY: Annex F `atan2pif` from purelibc.
    unsafe { atan2pif(y, x) }
}
#[inline]
fn s_rsqrtf(x: f32) -> f32 {
    // SAFETY: Annex F `rsqrtf` from purelibc.
    unsafe { rsqrtf(x) }
}

#[inline]
fn rsqrt(x: c_double) -> c_double {
    // SAFETY: `sqrt` is exported by purelibc; dividing by a zero sqrt raises
    // `FE_DIVBYZERO` for the `±0` pole (do not special-case around the divide).
    let s = unsafe { sqrt(x) };
    1.0 / s
}

#[inline]
fn s_sinpi(x: c_double) -> c_double {
    // SAFETY: Annex F `sinpi` from purelibc (reduction + EDOM on ±∞).
    unsafe { sinpi(x) }
}
#[inline]
fn s_cospi(x: c_double) -> c_double {
    // SAFETY: Annex F `cospi` from purelibc.
    unsafe { cospi(x) }
}
#[inline]
fn s_tanpi(x: c_double) -> c_double {
    // SAFETY: Annex F `tanpi` from purelibc.
    unsafe { tanpi(x) }
}
#[inline]
fn asinpi(x: c_double) -> c_double {
    s_asin(x) / core::f64::consts::PI
}
#[inline]
fn acospi(x: c_double) -> c_double {
    s_acos(x) / core::f64::consts::PI
}
#[inline]
fn atanpi(x: c_double) -> c_double {
    s_atan(x) / core::f64::consts::PI
}
#[inline]
fn atan2pi(y: c_double, x: c_double) -> c_double {
    s_atan2(y, x) / core::f64::consts::PI
}
#[inline]
fn s_exp2m1(x: c_double) -> c_double {
    // SAFETY: Annex F `exp2m1` from purelibc (not `expm1(x·ln2)`, which loses
    // digits for large |x| — glibc `test-double-advsimd-exp2m1`).
    unsafe { exp2m1(x) }
}
#[inline]
fn s_exp10m1(x: c_double) -> c_double {
    // SAFETY: Annex F `exp10m1` from purelibc (not `expm1(x·ln10)`).
    unsafe { exp10m1(x) }
}
#[inline]
fn s_log2p1(x: c_double) -> c_double {
    // SAFETY: Annex F `log2p1` from purelibc.
    unsafe { log2p1(x) }
}
#[inline]
fn s_log10p1(x: c_double) -> c_double {
    // SAFETY: Annex F `log10p1` from purelibc.
    unsafe { log10p1(x) }
}
#[inline]
fn s_powr(x: c_double, y: c_double) -> c_double {
    // SAFETY: Annex F `powr` from purelibc.
    unsafe { powr(x, y) }
}

vec2_unary!(_ZGVnN2v_sin, s_sin);
vec2_unary!(_ZGVnN2v_cos, s_cos);
vec2_unary!(_ZGVnN2v_tan, s_tan);
vec2_unary!(_ZGVnN2v_asin, s_asin);
vec2_unary!(_ZGVnN2v_acos, s_acos);
vec2_unary!(_ZGVnN2v_atan, s_atan);
vec2_unary!(_ZGVnN2v_sinh, s_sinh);
vec2_unary!(_ZGVnN2v_cosh, s_cosh);
vec2_unary!(_ZGVnN2v_tanh, s_tanh);
vec2_unary!(_ZGVnN2v_asinh, s_asinh);
vec2_unary!(_ZGVnN2v_acosh, s_acosh);
vec2_unary!(_ZGVnN2v_atanh, s_atanh);
vec2_unary!(_ZGVnN2v_exp, s_exp);
vec2_unary!(_ZGVnN2v_exp2, s_exp2);
vec2_unary!(_ZGVnN2v_exp10, s_exp10);
vec2_unary!(_ZGVnN2v_expm1, s_expm1);
vec2_unary!(_ZGVnN2v_log, s_log);
vec2_unary!(_ZGVnN2v_log2, s_log2);
vec2_unary!(_ZGVnN2v_log10, s_log10);
vec2_unary!(_ZGVnN2v_log1p, s_log1p);
vec2_unary!(_ZGVnN2v_cbrt, s_cbrt);
vec2_unary!(_ZGVnN2v_erf, s_erf);
vec2_unary!(_ZGVnN2v_erfc, s_erfc);
vec2_unary!(_ZGVnN2v_rsqrt, rsqrt);
vec2_unary!(_ZGVnN2v_sinpi, s_sinpi);
vec2_unary!(_ZGVnN2v_cospi, s_cospi);
vec2_unary!(_ZGVnN2v_tanpi, s_tanpi);
vec2_unary!(_ZGVnN2v_asinpi, asinpi);
vec2_unary!(_ZGVnN2v_acospi, acospi);
vec2_unary!(_ZGVnN2v_atanpi, atanpi);
vec2_unary!(_ZGVnN2v_exp2m1, s_exp2m1);
vec2_unary!(_ZGVnN2v_exp10m1, s_exp10m1);
vec2_unary!(_ZGVnN2v_log2p1, s_log2p1);
vec2_unary!(_ZGVnN2v_log10p1, s_log10p1);

vec2_binary!(_ZGVnN2vv_atan2, s_atan2);
vec2_binary!(_ZGVnN2vv_atan2pi, atan2pi);
vec2_binary!(_ZGVnN2vv_hypot, s_hypot);
vec2_binary!(_ZGVnN2vv_pow, s_pow);
vec2_binary!(_ZGVnN2vv_powr, s_powr);

vec4_unary!(_ZGVnN4v_sinf, s_sinf);
vec4_unary!(_ZGVnN4v_cosf, s_cosf);
vec4_unary!(_ZGVnN4v_tanf, s_tanf);
vec4_unary!(_ZGVnN4v_asinf, s_asinf);
vec4_unary!(_ZGVnN4v_acosf, s_acosf);
vec4_unary!(_ZGVnN4v_atanf, s_atanf);
vec4_unary!(_ZGVnN4v_sinhf, s_sinhf);
vec4_unary!(_ZGVnN4v_coshf, s_coshf);
vec4_unary!(_ZGVnN4v_tanhf, s_tanhf);
vec4_unary!(_ZGVnN4v_asinhf, s_asinhf);
vec4_unary!(_ZGVnN4v_acoshf, s_acoshf);
vec4_unary!(_ZGVnN4v_atanhf, s_atanhf);
vec4_unary!(_ZGVnN4v_expf, s_expf);
vec4_unary!(_ZGVnN4v_exp2f, s_exp2f);
vec4_unary!(_ZGVnN4v_exp10f, s_exp10f);
vec4_unary!(_ZGVnN4v_expm1f, s_expm1f);
vec4_unary!(_ZGVnN4v_exp2m1f, s_exp2m1f);
vec4_unary!(_ZGVnN4v_exp10m1f, s_exp10m1f);
vec4_unary!(_ZGVnN4v_logf, s_logf);
vec4_unary!(_ZGVnN4v_log2f, s_log2f);
vec4_unary!(_ZGVnN4v_log10f, s_log10f);
vec4_unary!(_ZGVnN4v_log1pf, s_log1pf);
vec4_unary!(_ZGVnN4v_log2p1f, s_log2p1f);
vec4_unary!(_ZGVnN4v_log10p1f, s_log10p1f);
vec4_unary!(_ZGVnN4v_cbrtf, s_cbrtf);
vec4_unary!(_ZGVnN4v_erff, s_erff);
vec4_unary!(_ZGVnN4v_erfcf, s_erfcf);
vec4_unary!(_ZGVnN4v_rsqrtf, s_rsqrtf);
vec4_unary!(_ZGVnN4v_sinpif, s_sinpif);
vec4_unary!(_ZGVnN4v_cospif, s_cospif);
vec4_unary!(_ZGVnN4v_tanpif, s_tanpif);
vec4_unary!(_ZGVnN4v_asinpif, s_asinpif);
vec4_unary!(_ZGVnN4v_acospif, s_acospif);
vec4_unary!(_ZGVnN4v_atanpif, s_atanpif);

vec4_binary!(_ZGVnN4vv_atan2f, s_atan2f);
vec4_binary!(_ZGVnN4vv_atan2pif, s_atan2pif);
vec4_binary!(_ZGVnN4vv_hypotf, s_hypotf);
vec4_binary!(_ZGVnN4vv_powf, s_powf);
vec4_binary!(_ZGVnN4vv_powrf, s_powrf);
