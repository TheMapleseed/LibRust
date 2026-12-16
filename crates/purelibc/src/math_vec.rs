//! glibc libmvec ABI symbols (x86_64).
//!
//! Each entry applies the matching scalar libm function per SIMD lane. The old
//! `jmp`-to-scalar aliases only computed lane 0 and broke `test-*-vlen2/4-*`.
//! `sincos` / `sincosf` `vvv` bodies live in [`sincos`].

#[cfg(target_arch = "x86_64")]
#[allow(
    dead_code,
    reason = "C ABI entry points; linked by name when export-symbols is enabled"
)]
pub(crate) mod sincos;

#[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
#[allow(
    dead_code,
    improper_ctypes_definitions,
    non_snake_case,
    reason = "libmvec symbol names and SIMD C ABI types"
)]
mod lanes {
    use core::arch::x86_64::{__m128, __m128d, __m256, __m256d, __m512, __m512d};

    #[inline]
    fn f64x2(x: __m128d) -> [f64; 2] {
        // SAFETY: `__m128d` is two little-endian `f64` lanes.
        unsafe { core::mem::transmute::<__m128d, [f64; 2]>(x) }
    }

    #[inline]
    fn to_f64x2(v: [f64; 2]) -> __m128d {
        // SAFETY: two `f64` lanes pack as `__m128d`.
        unsafe { core::mem::transmute::<[f64; 2], __m128d>(v) }
    }

    #[inline]
    fn f32x4(x: __m128) -> [f32; 4] {
        // SAFETY: `__m128` is four little-endian `f32` lanes.
        unsafe { core::mem::transmute::<__m128, [f32; 4]>(x) }
    }

    #[inline]
    fn to_f32x4(v: [f32; 4]) -> __m128 {
        // SAFETY: four `f32` lanes pack as `__m128`.
        unsafe { core::mem::transmute::<[f32; 4], __m128>(v) }
    }

    #[inline]
    #[target_feature(enable = "avx")]
    fn f64x4(x: __m256d) -> [f64; 4] {
        // SAFETY: `__m256d` is four little-endian `f64` lanes.
        unsafe { core::mem::transmute::<__m256d, [f64; 4]>(x) }
    }

    #[inline]
    #[target_feature(enable = "avx")]
    fn to_f64x4(v: [f64; 4]) -> __m256d {
        // SAFETY: four `f64` lanes pack as `__m256d`.
        unsafe { core::mem::transmute::<[f64; 4], __m256d>(v) }
    }

    #[inline]
    #[target_feature(enable = "avx")]
    fn f32x8(x: __m256) -> [f32; 8] {
        // SAFETY: `__m256` is eight little-endian `f32` lanes.
        unsafe { core::mem::transmute::<__m256, [f32; 8]>(x) }
    }

    #[inline]
    #[target_feature(enable = "avx")]
    fn to_f32x8(v: [f32; 8]) -> __m256 {
        // SAFETY: eight `f32` lanes pack as `__m256`.
        unsafe { core::mem::transmute::<[f32; 8], __m256>(v) }
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn f64x8(x: __m512d) -> [f64; 8] {
        // SAFETY: `__m512d` is eight little-endian `f64` lanes.
        unsafe { core::mem::transmute::<__m512d, [f64; 8]>(x) }
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn to_f64x8(v: [f64; 8]) -> __m512d {
        // SAFETY: eight `f64` lanes pack as `__m512d`.
        unsafe { core::mem::transmute::<[f64; 8], __m512d>(v) }
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn f32x16(x: __m512) -> [f32; 16] {
        // SAFETY: `__m512` is sixteen little-endian `f32` lanes.
        unsafe { core::mem::transmute::<__m512, [f32; 16]>(x) }
    }

    #[inline]
    #[target_feature(enable = "avx512f")]
    fn to_f32x16(v: [f32; 16]) -> __m512 {
        // SAFETY: sixteen `f32` lanes pack as `__m512`.
        unsafe { core::mem::transmute::<[f32; 16], __m512>(v) }
    }

    macro_rules! sse2_f64_u {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name(x: __m128d) -> __m128d {
                let v = f64x2(x);
                to_f64x2([$scalar(v[0]), $scalar(v[1])])
            }
        )+};
    }

    macro_rules! sse2_f64_b {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name(x: __m128d, y: __m128d) -> __m128d {
                let a = f64x2(x);
                let b = f64x2(y);
                to_f64x2([$scalar(a[0], b[0]), $scalar(a[1], b[1])])
            }
        )+};
    }

    macro_rules! sse_f32_u {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name(x: __m128) -> __m128 {
                let v = f32x4(x);
                to_f32x4([
                    $scalar(v[0]),
                    $scalar(v[1]),
                    $scalar(v[2]),
                    $scalar(v[3]),
                ])
            }
        )+};
    }

    macro_rules! sse_f32_b {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name(x: __m128, y: __m128) -> __m128 {
                let a = f32x4(x);
                let b = f32x4(y);
                to_f32x4([
                    $scalar(a[0], b[0]),
                    $scalar(a[1], b[1]),
                    $scalar(a[2], b[2]),
                    $scalar(a[3], b[3]),
                ])
            }
        )+};
    }

    macro_rules! avx_f64_u {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx")]
            pub unsafe extern "C" fn $name(x: __m256d) -> __m256d {
                let v = f64x4(x);
                to_f64x4([
                    $scalar(v[0]),
                    $scalar(v[1]),
                    $scalar(v[2]),
                    $scalar(v[3]),
                ])
            }
        )+};
    }

    macro_rules! avx_f64_b {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx")]
            pub unsafe extern "C" fn $name(x: __m256d, y: __m256d) -> __m256d {
                let a = f64x4(x);
                let b = f64x4(y);
                to_f64x4([
                    $scalar(a[0], b[0]),
                    $scalar(a[1], b[1]),
                    $scalar(a[2], b[2]),
                    $scalar(a[3], b[3]),
                ])
            }
        )+};
    }

    macro_rules! avx_f32_u {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx")]
            pub unsafe extern "C" fn $name(x: __m256) -> __m256 {
                let v = f32x8(x);
                to_f32x8([
                    $scalar(v[0]),
                    $scalar(v[1]),
                    $scalar(v[2]),
                    $scalar(v[3]),
                    $scalar(v[4]),
                    $scalar(v[5]),
                    $scalar(v[6]),
                    $scalar(v[7]),
                ])
            }
        )+};
    }

    macro_rules! avx_f32_b {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx")]
            pub unsafe extern "C" fn $name(x: __m256, y: __m256) -> __m256 {
                let a = f32x8(x);
                let b = f32x8(y);
                to_f32x8([
                    $scalar(a[0], b[0]),
                    $scalar(a[1], b[1]),
                    $scalar(a[2], b[2]),
                    $scalar(a[3], b[3]),
                    $scalar(a[4], b[4]),
                    $scalar(a[5], b[5]),
                    $scalar(a[6], b[6]),
                    $scalar(a[7], b[7]),
                ])
            }
        )+};
    }

    macro_rules! avx512_f64_u {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx512f")]
            pub unsafe extern "C" fn $name(x: __m512d) -> __m512d {
                let v = f64x8(x);
                to_f64x8([
                    $scalar(v[0]),
                    $scalar(v[1]),
                    $scalar(v[2]),
                    $scalar(v[3]),
                    $scalar(v[4]),
                    $scalar(v[5]),
                    $scalar(v[6]),
                    $scalar(v[7]),
                ])
            }
        )+};
    }

    macro_rules! avx512_f64_b {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx512f")]
            pub unsafe extern "C" fn $name(x: __m512d, y: __m512d) -> __m512d {
                let a = f64x8(x);
                let b = f64x8(y);
                to_f64x8([
                    $scalar(a[0], b[0]),
                    $scalar(a[1], b[1]),
                    $scalar(a[2], b[2]),
                    $scalar(a[3], b[3]),
                    $scalar(a[4], b[4]),
                    $scalar(a[5], b[5]),
                    $scalar(a[6], b[6]),
                    $scalar(a[7], b[7]),
                ])
            }
        )+};
    }

    macro_rules! avx512_f32_u {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx512f")]
            pub unsafe extern "C" fn $name(x: __m512) -> __m512 {
                let v = f32x16(x);
                to_f32x16([
                    $scalar(v[0]),
                    $scalar(v[1]),
                    $scalar(v[2]),
                    $scalar(v[3]),
                    $scalar(v[4]),
                    $scalar(v[5]),
                    $scalar(v[6]),
                    $scalar(v[7]),
                    $scalar(v[8]),
                    $scalar(v[9]),
                    $scalar(v[10]),
                    $scalar(v[11]),
                    $scalar(v[12]),
                    $scalar(v[13]),
                    $scalar(v[14]),
                    $scalar(v[15]),
                ])
            }
        )+};
    }

    macro_rules! avx512_f32_b {
        ($($name:ident => $scalar:path),+ $(,)?) => {$(
            #[unsafe(no_mangle)]
            #[target_feature(enable = "avx512f")]
            pub unsafe extern "C" fn $name(x: __m512, y: __m512) -> __m512 {
                let a = f32x16(x);
                let b = f32x16(y);
                to_f32x16([
                    $scalar(a[0], b[0]),
                    $scalar(a[1], b[1]),
                    $scalar(a[2], b[2]),
                    $scalar(a[3], b[3]),
                    $scalar(a[4], b[4]),
                    $scalar(a[5], b[5]),
                    $scalar(a[6], b[6]),
                    $scalar(a[7], b[7]),
                    $scalar(a[8], b[8]),
                    $scalar(a[9], b[9]),
                    $scalar(a[10], b[10]),
                    $scalar(a[11], b[11]),
                    $scalar(a[12], b[12]),
                    $scalar(a[13], b[13]),
                    $scalar(a[14], b[14]),
                    $scalar(a[15], b[15]),
                ])
            }
        )+};
    }

    // SSE: 2×f64 (`bN2`) and 4×f32 (`bN4`) — exercised by test-*-vlen2/4-*.
    sse2_f64_u! {
        _ZGVbN2v_acos => crate::math::acos,
        _ZGVbN2v_acosh => crate::math::acosh,
        _ZGVbN2v_asin => crate::math::asin,
        _ZGVbN2v_asinh => crate::math::asinh,
        _ZGVbN2v_atan => crate::math::atan,
        _ZGVbN2v_atanh => crate::math::atanh,
        _ZGVbN2v_cbrt => crate::math::cbrt,
        _ZGVbN2v_cos => crate::math::cos,
        _ZGVbN2v_cosh => crate::math::cosh,
        _ZGVbN2v_erf => crate::math::erf,
        _ZGVbN2v_erfc => crate::math::erfc,
        _ZGVbN2v_exp => crate::math::exp,
        _ZGVbN2v_exp10 => crate::math::exp10,
        _ZGVbN2v_exp2 => crate::math::exp2,
        _ZGVbN2v_expm1 => crate::math::expm1,
        _ZGVbN2v_log => crate::math::log,
        _ZGVbN2v_log10 => crate::math::log10,
        _ZGVbN2v_log1p => crate::math::log1p,
        _ZGVbN2v_log2 => crate::math::log2,
        _ZGVbN2v_sin => crate::math::sin,
        _ZGVbN2v_sinh => crate::math::sinh,
        _ZGVbN2v_tan => crate::math::tan,
        _ZGVbN2v_tanh => crate::math::tanh,
    }
    sse2_f64_b! {
        _ZGVbN2vv_atan2 => crate::math::atan2,
        _ZGVbN2vv_hypot => crate::math::hypot,
        _ZGVbN2vv_pow => crate::math::pow,
    }
    sse_f32_u! {
        _ZGVbN4v_acosf => crate::math::acosf,
        _ZGVbN4v_acoshf => crate::math::acoshf,
        _ZGVbN4v_asinf => crate::math::asinf,
        _ZGVbN4v_asinhf => crate::math::asinhf,
        _ZGVbN4v_atanf => crate::math::atanf,
        _ZGVbN4v_atanhf => crate::math::atanhf,
        _ZGVbN4v_cbrtf => crate::math::cbrtf,
        _ZGVbN4v_cosf => crate::math::cosf,
        _ZGVbN4v_coshf => crate::math::coshf,
        _ZGVbN4v_erfcf => crate::math::erfcf,
        _ZGVbN4v_erff => crate::math::erff,
        _ZGVbN4v_exp10f => crate::math::exp10f,
        _ZGVbN4v_exp2f => crate::math::exp2f,
        _ZGVbN4v_expf => crate::math::expf,
        _ZGVbN4v_expm1f => crate::math::expm1f,
        _ZGVbN4v_log10f => crate::math::log10f,
        _ZGVbN4v_log1pf => crate::math::log1pf,
        _ZGVbN4v_log2f => crate::math::log2f,
        _ZGVbN4v_logf => crate::math::logf,
        _ZGVbN4v_sinf => crate::math::sinf,
        _ZGVbN4v_sinhf => crate::math::sinhf,
        _ZGVbN4v_tanf => crate::math::tanf,
        _ZGVbN4v_tanhf => crate::math::tanhf,
    }
    sse_f32_b! {
        _ZGVbN4vv_atan2f => crate::math::atan2f,
        _ZGVbN4vv_hypotf => crate::math::hypotf,
        _ZGVbN4vv_powf => crate::math::powf,
    }

    // AVX (`c` / `d` ISA letters): 4×f64 and 8×f32.
    avx_f64_u! {
        _ZGVcN4v_acos => crate::math::acos,
        _ZGVcN4v_acosh => crate::math::acosh,
        _ZGVcN4v_asin => crate::math::asin,
        _ZGVcN4v_asinh => crate::math::asinh,
        _ZGVcN4v_atan => crate::math::atan,
        _ZGVcN4v_atanh => crate::math::atanh,
        _ZGVcN4v_cbrt => crate::math::cbrt,
        _ZGVcN4v_cos => crate::math::cos,
        _ZGVcN4v_cosh => crate::math::cosh,
        _ZGVcN4v_erf => crate::math::erf,
        _ZGVcN4v_erfc => crate::math::erfc,
        _ZGVcN4v_exp => crate::math::exp,
        _ZGVcN4v_exp10 => crate::math::exp10,
        _ZGVcN4v_exp2 => crate::math::exp2,
        _ZGVcN4v_expm1 => crate::math::expm1,
        _ZGVcN4v_log => crate::math::log,
        _ZGVcN4v_log10 => crate::math::log10,
        _ZGVcN4v_log1p => crate::math::log1p,
        _ZGVcN4v_log2 => crate::math::log2,
        _ZGVcN4v_sin => crate::math::sin,
        _ZGVcN4v_sinh => crate::math::sinh,
        _ZGVcN4v_tan => crate::math::tan,
        _ZGVcN4v_tanh => crate::math::tanh,
        _ZGVdN4v_acos => crate::math::acos,
        _ZGVdN4v_acosh => crate::math::acosh,
        _ZGVdN4v_asin => crate::math::asin,
        _ZGVdN4v_asinh => crate::math::asinh,
        _ZGVdN4v_atan => crate::math::atan,
        _ZGVdN4v_atanh => crate::math::atanh,
        _ZGVdN4v_cbrt => crate::math::cbrt,
        _ZGVdN4v_cos => crate::math::cos,
        _ZGVdN4v_cosh => crate::math::cosh,
        _ZGVdN4v_erf => crate::math::erf,
        _ZGVdN4v_erfc => crate::math::erfc,
        _ZGVdN4v_exp => crate::math::exp,
        _ZGVdN4v_exp10 => crate::math::exp10,
        _ZGVdN4v_exp2 => crate::math::exp2,
        _ZGVdN4v_expm1 => crate::math::expm1,
        _ZGVdN4v_log => crate::math::log,
        _ZGVdN4v_log10 => crate::math::log10,
        _ZGVdN4v_log1p => crate::math::log1p,
        _ZGVdN4v_log2 => crate::math::log2,
        _ZGVdN4v_sin => crate::math::sin,
        _ZGVdN4v_sinh => crate::math::sinh,
        _ZGVdN4v_tan => crate::math::tan,
        _ZGVdN4v_tanh => crate::math::tanh,
    }
    avx_f64_b! {
        _ZGVcN4vv_atan2 => crate::math::atan2,
        _ZGVcN4vv_hypot => crate::math::hypot,
        _ZGVcN4vv_pow => crate::math::pow,
        _ZGVdN4vv_atan2 => crate::math::atan2,
        _ZGVdN4vv_hypot => crate::math::hypot,
        _ZGVdN4vv_pow => crate::math::pow,
    }
    avx_f32_u! {
        _ZGVcN8v_acosf => crate::math::acosf,
        _ZGVcN8v_acoshf => crate::math::acoshf,
        _ZGVcN8v_asinf => crate::math::asinf,
        _ZGVcN8v_asinhf => crate::math::asinhf,
        _ZGVcN8v_atanf => crate::math::atanf,
        _ZGVcN8v_atanhf => crate::math::atanhf,
        _ZGVcN8v_cbrtf => crate::math::cbrtf,
        _ZGVcN8v_cosf => crate::math::cosf,
        _ZGVcN8v_coshf => crate::math::coshf,
        _ZGVcN8v_erfcf => crate::math::erfcf,
        _ZGVcN8v_erff => crate::math::erff,
        _ZGVcN8v_exp10f => crate::math::exp10f,
        _ZGVcN8v_exp2f => crate::math::exp2f,
        _ZGVcN8v_expf => crate::math::expf,
        _ZGVcN8v_expm1f => crate::math::expm1f,
        _ZGVcN8v_log10f => crate::math::log10f,
        _ZGVcN8v_log1pf => crate::math::log1pf,
        _ZGVcN8v_log2f => crate::math::log2f,
        _ZGVcN8v_logf => crate::math::logf,
        _ZGVcN8v_sinf => crate::math::sinf,
        _ZGVcN8v_sinhf => crate::math::sinhf,
        _ZGVcN8v_tanf => crate::math::tanf,
        _ZGVcN8v_tanhf => crate::math::tanhf,
        _ZGVdN8v_acosf => crate::math::acosf,
        _ZGVdN8v_acoshf => crate::math::acoshf,
        _ZGVdN8v_asinf => crate::math::asinf,
        _ZGVdN8v_asinhf => crate::math::asinhf,
        _ZGVdN8v_atanf => crate::math::atanf,
        _ZGVdN8v_atanhf => crate::math::atanhf,
        _ZGVdN8v_cbrtf => crate::math::cbrtf,
        _ZGVdN8v_cosf => crate::math::cosf,
        _ZGVdN8v_coshf => crate::math::coshf,
        _ZGVdN8v_erfcf => crate::math::erfcf,
        _ZGVdN8v_erff => crate::math::erff,
        _ZGVdN8v_exp10f => crate::math::exp10f,
        _ZGVdN8v_exp2f => crate::math::exp2f,
        _ZGVdN8v_expf => crate::math::expf,
        _ZGVdN8v_expm1f => crate::math::expm1f,
        _ZGVdN8v_log10f => crate::math::log10f,
        _ZGVdN8v_log1pf => crate::math::log1pf,
        _ZGVdN8v_log2f => crate::math::log2f,
        _ZGVdN8v_logf => crate::math::logf,
        _ZGVdN8v_sinf => crate::math::sinf,
        _ZGVdN8v_sinhf => crate::math::sinhf,
        _ZGVdN8v_tanf => crate::math::tanf,
        _ZGVdN8v_tanhf => crate::math::tanhf,
    }
    avx_f32_b! {
        _ZGVcN8vv_atan2f => crate::math::atan2f,
        _ZGVcN8vv_hypotf => crate::math::hypotf,
        _ZGVcN8vv_powf => crate::math::powf,
        _ZGVdN8vv_atan2f => crate::math::atan2f,
        _ZGVdN8vv_hypotf => crate::math::hypotf,
        _ZGVdN8vv_powf => crate::math::powf,
    }

    // AVX-512: 8×f64 and 16×f32.
    avx512_f64_u! {
        _ZGVeN8v_acos => crate::math::acos,
        _ZGVeN8v_acosh => crate::math::acosh,
        _ZGVeN8v_asin => crate::math::asin,
        _ZGVeN8v_asinh => crate::math::asinh,
        _ZGVeN8v_atan => crate::math::atan,
        _ZGVeN8v_atanh => crate::math::atanh,
        _ZGVeN8v_cbrt => crate::math::cbrt,
        _ZGVeN8v_cos => crate::math::cos,
        _ZGVeN8v_cosh => crate::math::cosh,
        _ZGVeN8v_erf => crate::math::erf,
        _ZGVeN8v_erfc => crate::math::erfc,
        _ZGVeN8v_exp => crate::math::exp,
        _ZGVeN8v_exp10 => crate::math::exp10,
        _ZGVeN8v_exp2 => crate::math::exp2,
        _ZGVeN8v_expm1 => crate::math::expm1,
        _ZGVeN8v_log => crate::math::log,
        _ZGVeN8v_log10 => crate::math::log10,
        _ZGVeN8v_log1p => crate::math::log1p,
        _ZGVeN8v_log2 => crate::math::log2,
        _ZGVeN8v_sin => crate::math::sin,
        _ZGVeN8v_sinh => crate::math::sinh,
        _ZGVeN8v_tan => crate::math::tan,
        _ZGVeN8v_tanh => crate::math::tanh,
    }
    avx512_f64_b! {
        _ZGVeN8vv_atan2 => crate::math::atan2,
        _ZGVeN8vv_hypot => crate::math::hypot,
        _ZGVeN8vv_pow => crate::math::pow,
    }
    avx512_f32_u! {
        _ZGVeN16v_acosf => crate::math::acosf,
        _ZGVeN16v_acoshf => crate::math::acoshf,
        _ZGVeN16v_asinf => crate::math::asinf,
        _ZGVeN16v_asinhf => crate::math::asinhf,
        _ZGVeN16v_atanf => crate::math::atanf,
        _ZGVeN16v_atanhf => crate::math::atanhf,
        _ZGVeN16v_cbrtf => crate::math::cbrtf,
        _ZGVeN16v_cosf => crate::math::cosf,
        _ZGVeN16v_coshf => crate::math::coshf,
        _ZGVeN16v_erfcf => crate::math::erfcf,
        _ZGVeN16v_erff => crate::math::erff,
        _ZGVeN16v_exp10f => crate::math::exp10f,
        _ZGVeN16v_exp2f => crate::math::exp2f,
        _ZGVeN16v_expf => crate::math::expf,
        _ZGVeN16v_expm1f => crate::math::expm1f,
        _ZGVeN16v_log10f => crate::math::log10f,
        _ZGVeN16v_log1pf => crate::math::log1pf,
        _ZGVeN16v_log2f => crate::math::log2f,
        _ZGVeN16v_logf => crate::math::logf,
        _ZGVeN16v_sinf => crate::math::sinf,
        _ZGVeN16v_sinhf => crate::math::sinhf,
        _ZGVeN16v_tanf => crate::math::tanf,
        _ZGVeN16v_tanhf => crate::math::tanhf,
    }
    avx512_f32_b! {
        _ZGVeN16vv_atan2f => crate::math::atan2f,
        _ZGVeN16vv_hypotf => crate::math::hypotf,
        _ZGVeN16vv_powf => crate::math::powf,
    }
}
