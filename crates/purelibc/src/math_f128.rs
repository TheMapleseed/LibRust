//! `_Float128` names that still jump at a binary64 body.
//!
//! Real binary128 entry points live in `purelibc-arch`: on `aarch64` they alias
//! the IEEE binary128 `*l` functions, and on `x86_64` they pack XMM `_Float128`
//! through the `Fp128` engine. Complex `*f128` on `x86_64` stays here because
//! that ABI is not the 80-bit x87 `*l` convention.

// On aarch64, `purelibc-arch::ldbl` already `.set`s `j*f128`/`y*f128` (and the
// `*l` finite aliases) onto real binary128 `*l`. Emitting binary64 trampolines
// here races link order and can bind the wrong ABI. Keep trampolines only where
// arch does not yet provide a true `_Float128` Bessel body (x86_64 today).
#[cfg(not(target_arch = "aarch64"))]
c_function_alias! {
    "__j0f128_finite" => crate::math::j0,
    "__j1f128_finite" => crate::math::j1,
    "__jnf128_finite" => crate::math::jn,
    "__y0f128_finite" => crate::math::y0,
    "__y1f128_finite" => crate::math::y1,
    "__ynf128_finite" => crate::math::yn,
    "j0f128" => crate::math::j0,
    "j1f128" => crate::math::j1,
    "jnf128" => crate::math::jn,
    "y0f128" => crate::math::y0,
    "y1f128" => crate::math::y1,
    "ynf128" => crate::math::yn,
}

#[cfg(target_arch = "x86_64")]
c_function_alias! {
    "cabsf128" => crate::complex::cabs,
    "cacosf128" => crate::complex::cacos,
    "cacoshf128" => crate::complex::cacosh,
    "cargf128" => crate::complex::carg,
    "casinf128" => crate::complex::casin,
    "casinhf128" => crate::complex::casinh,
    "catanf128" => crate::complex::catan,
    "catanhf128" => crate::complex::catanh,
    "ccosf128" => crate::complex::ccos,
    "ccoshf128" => crate::complex::ccosh,
    "cexpf128" => crate::complex::cexp,
    // `cimagf128` / `conjf128` / `crealf128`: real `_Float128` complex ABI in
    // `purelibc-arch::f128_math` (must not alias binary64 `complex`).
    "clogf128" => crate::complex::clog,
    "cpowf128" => crate::complex::cpow,
    "cprojf128" => crate::complex::cproj,
    "csinf128" => crate::complex::csin,
    "csinhf128" => crate::complex::csinh,
    "csqrtf128" => crate::complex::csqrt,
    "ctanf128" => crate::complex::ctan,
    "ctanhf128" => crate::complex::ctanh,
}

// On aarch64, `long double` is binary128: `__*l_finite` must `.set` to real `*l`
// in `purelibc-arch` (same ABI as the non-finite entry points). Binary64
// trampolines here would win the link and break `-ffinite-math-only`.
#[cfg(not(target_arch = "aarch64"))]
c_function_alias! {
    "__acoshl_finite" => crate::math::acosh,
    "__acosl_finite" => crate::math::acos,
    "__asinl_finite" => crate::math::asin,
    "__atan2l_finite" => crate::math::atan2,
    "__atanhl_finite" => crate::math::atanh,
    "__coshl_finite" => crate::math::cosh,
    "__exp10l_finite" => crate::math::exp10,
    "__exp2l_finite" => crate::math::exp2,
    "__expl_finite" => crate::math::exp,
    "__fmodl_finite" => crate::math::fmod,
    "__hypotl_finite" => crate::math::hypot,
    "__log10l_finite" => crate::math::log10,
    "__log2l_finite" => crate::math::log2,
    "__logl_finite" => crate::math::log,
    "__powl_finite" => crate::math::pow,
    "__remainderl_finite" => crate::math::remainder,
    "__scalbl_finite" => crate::math::scalb,
    "__sinhl_finite" => crate::math::sinh,
    "__sqrtl_finite" => crate::math::sqrt,
}

c_function_alias! {
    "frexpf32" => crate::math::frexpf,
    "frexpf32x" => crate::math::frexp,
    "frexpf64" => crate::math::frexp,
    "modff32" => crate::math::modff,
    "modff32x" => crate::math::modf,
    "modff64" => crate::math::modf,
    "nanf32" => crate::math::nanf,
    "nanf32x" => crate::math::nan,
    "nanf64" => crate::math::nan,
    "remquof32" => crate::math::remquof,
    "remquof32x" => crate::math::remquo,
    "remquof64" => crate::math::remquo,
    "sincosf32" => crate::math::sincosf,
    "sincosf32x" => crate::math::sincos,
    "sincosf64" => crate::math::sincos,
    "lgammaf32x_r" => crate::math::lgamma_r,
    "clog10f32" => crate::math_extra::clog10f,
    "clog10f32x" => crate::math_extra::clog10,
    "clog10f64" => crate::math_extra::clog10,
    // `clog10l` / `__clog10l`: real binary128 complex body in `purelibc-arch`.
    "__gamma_r_finite" => crate::math::lgamma_r,
    "__gammaf_r_finite" => crate::math::lgammaf_r,
    "__lgamma_r_finite" => crate::math::lgamma_r,
    "__lgammaf_r_finite" => crate::math::lgammaf_r,
    "f32addf32x" => crate::math_c23::fadd,
    "f32subf32x" => crate::math_c23::fsub,
    "f32mulf32x" => crate::math_c23::fmul,
    "f32divf32x" => crate::math_c23::fdiv,
    "f32fmaf32x" => crate::math_c23::ffma,
    "f32sqrtf32x" => crate::math_c23::fsqrt,
    // `fmaximuml` / `fminimuml` / `fmaxmagl` family: real binary128 in arch.
    // `compoundnl` / `fromfp*l` / `ufromfp*l`: real binary128 in `purelibc-arch`.
    // `getpayloadl` / `setpayloadl` / `totalorderl`: binary128 in `purelibc-arch`.

    // `*addl` / `daddl` and friends: aarch64 aliases binary128 narrowing in
    // `ldbl`; x86_64 uses 80-bit `long double` bodies in `ldbl`.
    // `j0l` / `j1l` / `jnl` / `y0l` / `y1l` / `ynl`: real binary128/`long double`
    // bodies in `purelibc-arch` (not binary64 trampolines).
}

// aarch64: `__gammal_r_finite` / `__lgammal_r_finite` / `significandl` are real
// binary128 aliases in `purelibc-arch` (must not trampoline to binary64).
#[cfg(not(target_arch = "aarch64"))]
c_function_alias! {
    "__gammal_r_finite" => crate::math::lgamma_r,
    "__lgammal_r_finite" => crate::math::lgamma_r,
    "significandl" => crate::math_c23::significand,
}

// `scalbl`: real binary128 body in `purelibc-arch` on aarch64.
#[cfg(not(target_arch = "aarch64"))]
c_function_alias! {
    "scalbl" => crate::math::scalb,
}
