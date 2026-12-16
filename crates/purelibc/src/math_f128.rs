//! `_Float128` names that still jump at a binary64 body.
//!
//! Real binary128 entry points live in `purelibc-arch`: on `aarch64` they alias
//! the IEEE binary128 `*l` functions, and on `x86_64` they pack XMM `_Float128`
//! through the `Fp128` engine (including complex and Bessel `*f128`).

// On aarch64 and x86_64, `__*l_finite` must `.set` to real `*l` in
// `purelibc-arch` (same ABI as the non-finite entry points). Binary64
// trampolines here would win the link and break `-ffinite-math-only`
// / x87 `long double` (e.g. `__sqrtl_finite` → `sqrt` mis-ABI).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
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

// aarch64 / x86_64: real `long double` bodies in `purelibc-arch` (must not
// trampoline `significandl` / `scalbl` to binary64).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
c_function_alias! {
    "__gammal_r_finite" => crate::math::lgamma_r,
    "__lgammal_r_finite" => crate::math::lgamma_r,
    "significandl" => crate::math_c23::significand,
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
c_function_alias! {
    "scalbl" => crate::math::scalb,
}

// x86_64: keep the finite-entry aliases that aarch64 maps in-arch.
#[cfg(target_arch = "x86_64")]
c_function_alias! {
    "__gammal_r_finite" => crate::math::lgamma_r,
    "__lgammal_r_finite" => crate::math::lgamma_r,
}
