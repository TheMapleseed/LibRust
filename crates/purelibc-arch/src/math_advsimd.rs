//! AArch64 Advanced SIMD (NEON) libmvec entry points (`_ZGVnN2v_*` / `_ZGVnN4v_*`).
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
    fn log(x: c_double) -> c_double;
    fn log2(x: c_double) -> c_double;
    fn log10(x: c_double) -> c_double;
    fn log1p(x: c_double) -> c_double;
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
    fn expf(x: f32) -> f32;
    fn logf(x: f32) -> f32;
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
fn exp2m1(x: c_double) -> c_double {
    s_expm1(x * core::f64::consts::LN_2)
}
#[inline]
fn exp10m1(x: c_double) -> c_double {
    s_expm1(x * core::f64::consts::LN_10)
}
#[inline]
fn log2p1(x: c_double) -> c_double {
    s_log1p(x) * core::f64::consts::LOG2_E
}
#[inline]
fn log10p1(x: c_double) -> c_double {
    s_log1p(x) * core::f64::consts::LOG10_E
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
vec2_unary!(_ZGVnN2v_exp2m1, exp2m1);
vec2_unary!(_ZGVnN2v_exp10m1, exp10m1);
vec2_unary!(_ZGVnN2v_log2p1, log2p1);
vec2_unary!(_ZGVnN2v_log10p1, log10p1);

vec2_binary!(_ZGVnN2vv_atan2, s_atan2);
vec2_binary!(_ZGVnN2vv_atan2pi, atan2pi);
vec2_binary!(_ZGVnN2vv_hypot, s_hypot);
vec2_binary!(_ZGVnN2vv_pow, s_pow);
vec2_binary!(_ZGVnN2vv_powr, s_powr);

vec4_unary!(_ZGVnN4v_sinf, s_sinf);
vec4_unary!(_ZGVnN4v_cosf, s_cosf);
vec4_unary!(_ZGVnN4v_tanf, s_tanf);
vec4_unary!(_ZGVnN4v_expf, s_expf);
vec4_unary!(_ZGVnN4v_logf, s_logf);
