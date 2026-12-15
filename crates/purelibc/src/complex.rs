//! Pure-Rust C99 `<complex.h>` library.
//!
//! Portable algorithms live in [`purelibc_core::complex`]; `long double _Complex`
//! ABI shims live in [`purelibc_arch::ldbl`].

use core::ffi::{c_double, c_float};

#[cfg(target_arch = "aarch64")]
pub use purelibc_arch::ldbl::{
    cabsl, cacoshl, cacosl, cargl, casinhl, casinl, catanhl, catanl, ccoshl, ccosl, cexpl, cimagl,
    clogl, conjl, cpowl, cprojl, creall, csinhl, csinl, csqrtl, ctanhl, ctanl,
};

use purelibc_core::complex::{
    C64, c32_from_x86_f64_bits, c32_to_x86_f64_bits, c64_abs, c64_acos, c64_acosh, c64_arg,
    c64_asin, c64_asinh, c64_atan, c64_atanh, c64_conj, c64_cos, c64_cosh, c64_exp, c64_log,
    c64_pow, c64_proj, c64_sin, c64_sinh, c64_sqrt, c64_tan, c64_tanh,
};
use purelibc_core::math::{self as core_math};

/// ABI-matched `double _Complex` (`re`, `im`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Complex64 {
    /// Real part.
    pub re: c_double,
    /// Imaginary part.
    pub im: c_double,
}

impl Complex64 {
    #[inline]
    const fn to_core(self) -> C64 {
        C64::new(self.re, self.im)
    }

    #[inline]
    const fn from_core(z: C64) -> Self {
        Self { re: z.re, im: z.im }
    }
}

/// ABI-matched `float _Complex` on `x86_64` (two `f32` packed into one `xmm` register).
#[cfg(target_arch = "x86_64")]
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Complex32(pub f64);

/// ABI-matched `float _Complex` on `aarch64` (2-element HFA in `s0`, `s1`).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Complex32 {
    /// Real part.
    pub re: c_float,
    /// Imaginary part.
    pub im: c_float,
}

impl Complex32 {
    #[inline]
    pub(crate) fn from_parts(re: c_float, im: c_float) -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self(c32_to_x86_f64_bits(re, im))
        }
        #[cfg(target_arch = "aarch64")]
        {
            Self { re, im }
        }
    }

    #[inline]
    fn parts(self) -> (c_float, c_float) {
        #[cfg(target_arch = "x86_64")]
        {
            c32_from_x86_f64_bits(self.0)
        }
        #[cfg(target_arch = "aarch64")]
        {
            (self.re, self.im)
        }
    }

    #[inline]
    pub(crate) fn to_core64(self) -> C64 {
        let (re, im) = self.parts();
        C64::new(f64::from(re), f64::from(im))
    }

    #[inline]
    fn from_core64(z: C64) -> Self {
        Self::from_parts(z.re as c_float, z.im as c_float)
    }
}

// Unused import suppression across target arches (`c32_*_x86_f64_bits` only called on `x86_64`).
#[cfg(target_arch = "aarch64")]
const _: fn(f32, f32) -> f64 = c32_to_x86_f64_bits;
#[cfg(target_arch = "aarch64")]
const _: fn(f64) -> (f32, f32) = c32_from_x86_f64_bits;

/// Complex magnitude (`cabs`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cabs(z: Complex64) -> c_double {
    c64_abs(z.to_core())
}

/// Single-precision complex magnitude (`cabsf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cabsf(z: Complex32) -> c_float {
    let (re, im) = z.parts();
    core_math::hypot(f64::from(re), f64::from(im)) as c_float
}

/// Complex phase angle (`carg`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn carg(z: Complex64) -> c_double {
    c64_arg(z.to_core())
}

/// Single-precision complex phase angle (`cargf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cargf(z: Complex32) -> c_float {
    let (re, im) = z.parts();
    core_math::atan2(f64::from(im), f64::from(re)) as c_float
}

/// Imaginary part (`cimag`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cimag(z: Complex64) -> c_double {
    z.im
}

/// Single-precision imaginary part (`cimagf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cimagf(z: Complex32) -> c_float {
    z.parts().1
}

/// Real part (`creal`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn creal(z: Complex64) -> c_double {
    z.re
}

/// Single-precision real part (`crealf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn crealf(z: Complex32) -> c_float {
    z.parts().0
}

/// Complex conjugate (`conj`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn conj(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_conj(z.to_core()))
}

/// Single-precision complex conjugate (`conjf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn conjf(z: Complex32) -> Complex32 {
    let (re, im) = z.parts();
    Complex32::from_parts(re, -im)
}

/// Riemann-sphere projection (`cproj`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cproj(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_proj(z.to_core()))
}

/// Single-precision Riemann-sphere projection (`cprojf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cprojf(z: Complex32) -> Complex32 {
    let (re, im) = z.parts();
    if re.is_infinite() || im.is_infinite() {
        Complex32::from_parts(c_float::INFINITY, core_math::f32_copysign(0.0, im))
    } else {
        z
    }
}

/// Complex exponential (`cexp`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cexp(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_exp(z.to_core()))
}

/// Single-precision complex exponential (`cexpf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cexpf(z: Complex32) -> Complex32 {
    let r = c64_exp(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex natural logarithm (`clog`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clog(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_log(z.to_core()))
}

/// Single-precision complex natural logarithm (`clogf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clogf(z: Complex32) -> Complex32 {
    let r = c64_log(z.to_core64());
    // Binary64 evaluation can leave a normal that underflows in binary32; narrow
    // with the active rounding mode and raise `FE_UNDERFLOW` (glibc `clogf`).
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex power `x^y` (`cpow`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cpow(x: Complex64, y: Complex64) -> Complex64 {
    Complex64::from_core(c64_pow(x.to_core(), y.to_core()))
}

/// Single-precision complex power `x^y` (`cpowf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cpowf(x: Complex32, y: Complex32) -> Complex32 {
    Complex32::from_core64(c64_pow(x.to_core64(), y.to_core64()))
}

/// Complex square root (`csqrt`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn csqrt(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_sqrt(z.to_core()))
}

/// Single-precision complex square root (`csqrtf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn csqrtf(z: Complex32) -> Complex32 {
    let r = c64_sqrt(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex sine (`csin`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn csin(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_sin(z.to_core()))
}

/// Single-precision complex sine (`csinf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn csinf(z: Complex32) -> Complex32 {
    let r = c64_sin(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex cosine (`ccos`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ccos(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_cos(z.to_core()))
}

/// Single-precision complex cosine (`ccosf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ccosf(z: Complex32) -> Complex32 {
    let r = c64_cos(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex tangent (`ctan`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ctan(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_tan(z.to_core()))
}

/// Single-precision complex tangent (`ctanf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ctanf(z: Complex32) -> Complex32 {
    let r = c64_tan(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex arc sine (`casin`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn casin(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_asin(z.to_core()))
}

/// Single-precision complex arc sine (`casinf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn casinf(z: Complex32) -> Complex32 {
    let r = c64_asin(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex arc cosine (`cacos`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cacos(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_acos(z.to_core()))
}

/// Single-precision complex arc cosine (`cacosf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cacosf(z: Complex32) -> Complex32 {
    let r = c64_acos(z.to_core64());
    // Binary64 evaluation can leave a normal that underflows in binary32.
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex arc tangent (`catan`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn catan(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_atan(z.to_core()))
}

/// Single-precision complex arc tangent (`catanf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn catanf(z: Complex32) -> Complex32 {
    let r = c64_atan(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex hyperbolic sine (`csinh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn csinh(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_sinh(z.to_core()))
}

/// Single-precision complex hyperbolic sine (`csinhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn csinhf(z: Complex32) -> Complex32 {
    let r = c64_sinh(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex hyperbolic cosine (`ccosh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ccosh(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_cosh(z.to_core()))
}

/// Single-precision complex hyperbolic cosine (`ccoshf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ccoshf(z: Complex32) -> Complex32 {
    let r = c64_cosh(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex hyperbolic tangent (`ctanh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ctanh(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_tanh(z.to_core()))
}

/// Single-precision complex hyperbolic tangent (`ctanhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ctanhf(z: Complex32) -> Complex32 {
    let r = c64_tanh(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex inverse hyperbolic sine (`casinh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn casinh(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_asinh(z.to_core()))
}

/// Single-precision complex inverse hyperbolic sine (`casinhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn casinhf(z: Complex32) -> Complex32 {
    let r = c64_asinh(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex inverse hyperbolic cosine (`cacosh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cacosh(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_acosh(z.to_core()))
}

/// Single-precision complex inverse hyperbolic cosine (`cacoshf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn cacoshf(z: Complex32) -> Complex32 {
    let r = c64_acosh(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

/// Complex inverse hyperbolic tangent (`catanh`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn catanh(z: Complex64) -> Complex64 {
    Complex64::from_core(c64_atanh(z.to_core()))
}

/// Single-precision complex inverse hyperbolic tangent (`catanhf`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn catanhf(z: Complex32) -> Complex32 {
    let r = c64_atanh(z.to_core64());
    Complex32::from_parts(
        crate::math::narrow_f32_complex_part(r.re),
        crate::math::narrow_f32_complex_part(r.im),
    )
}

c_function_alias! {
    "cabsf32" => crate::complex::cabsf,
    "cabsf32x" => crate::complex::cabs,
    "cabsf64" => crate::complex::cabs,
    "cacosf32" => crate::complex::cacosf,
    "cacosf32x" => crate::complex::cacos,
    "cacosf64" => crate::complex::cacos,
    "cacoshf32" => crate::complex::cacoshf,
    "cacoshf32x" => crate::complex::cacosh,
    "cacoshf64" => crate::complex::cacosh,
    "cargf32" => crate::complex::cargf,
    "cargf32x" => crate::complex::carg,
    "cargf64" => crate::complex::carg,
    "casinf32" => crate::complex::casinf,
    "casinf32x" => crate::complex::casin,
    "casinf64" => crate::complex::casin,
    "casinhf32" => crate::complex::casinhf,
    "casinhf32x" => crate::complex::casinh,
    "casinhf64" => crate::complex::casinh,
    "catanf32" => crate::complex::catanf,
    "catanf32x" => crate::complex::catan,
    "catanf64" => crate::complex::catan,
    "catanhf32" => crate::complex::catanhf,
    "catanhf32x" => crate::complex::catanh,
    "catanhf64" => crate::complex::catanh,
    "ccosf32" => crate::complex::ccosf,
    "ccosf32x" => crate::complex::ccos,
    "ccosf64" => crate::complex::ccos,
    "ccoshf32" => crate::complex::ccoshf,
    "ccoshf32x" => crate::complex::ccosh,
    "ccoshf64" => crate::complex::ccosh,
    "cexpf32" => crate::complex::cexpf,
    "cexpf32x" => crate::complex::cexp,
    "cexpf64" => crate::complex::cexp,
    "cimagf32" => crate::complex::cimagf,
    "cimagf32x" => crate::complex::cimag,
    "cimagf64" => crate::complex::cimag,
    "clogf32" => crate::complex::clogf,
    "clogf32x" => crate::complex::clog,
    "clogf64" => crate::complex::clog,
    "conjf32" => crate::complex::conjf,
    "conjf32x" => crate::complex::conj,
    "conjf64" => crate::complex::conj,
    "cpowf32" => crate::complex::cpowf,
    "cpowf32x" => crate::complex::cpow,
    "cpowf64" => crate::complex::cpow,
    "cprojf32" => crate::complex::cprojf,
    "cprojf32x" => crate::complex::cproj,
    "cprojf64" => crate::complex::cproj,
    "crealf32" => crate::complex::crealf,
    "crealf32x" => crate::complex::creal,
    "crealf64" => crate::complex::creal,
    "csinf32" => crate::complex::csinf,
    "csinf32x" => crate::complex::csin,
    "csinf64" => crate::complex::csin,
    "csinhf32" => crate::complex::csinhf,
    "csinhf32x" => crate::complex::csinh,
    "csinhf64" => crate::complex::csinh,
    "csqrtf32" => crate::complex::csqrtf,
    "csqrtf32x" => crate::complex::csqrt,
    "csqrtf64" => crate::complex::csqrt,
    "ctanf32" => crate::complex::ctanf,
    "ctanf32x" => crate::complex::ctan,
    "ctanf64" => crate::complex::ctan,
    "ctanhf32" => crate::complex::ctanhf,
    "ctanhf32x" => crate::complex::ctanh,
    "ctanhf64" => crate::complex::ctanh,
    // `c*f64x`: `_Float64x` complex ≡ `long double` complex; `.set` to `*l`
    // in `purelibc-arch::ldbl`.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complex_c_wrappers_work() {
        let z = Complex64 { re: 3.0, im: 4.0 };
        assert!((cabs(z) - 5.0).abs() < 1e-15);
        let zf = Complex32::from_parts(3.0, 4.0);
        assert!((cabsf(zf) - 5.0).abs() < 1e-6);
        assert_eq!(crealf(zf), 3.0);
        assert_eq!(cimagf(zf), 4.0);
        let c = conjf(zf);
        assert_eq!(c.parts(), (3.0, -4.0));
    }
}
