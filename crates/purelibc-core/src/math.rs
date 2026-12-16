//! Pure-Rust, `#![forbid(unsafe_code)]` IEEE-754 mathematical algorithms.

use core::ffi::{c_double, c_float, c_int};

/// Mathematical constant `pi`.
pub const PI: f64 = core::f64::consts::PI;
/// `pi / 2`.
pub const FRAC_PI_2: f64 = core::f64::consts::FRAC_PI_2;
/// `pi / 4`.
pub const FRAC_PI_4: f64 = core::f64::consts::FRAC_PI_4;
/// `ln(2)`.
pub const LN_2: f64 = core::f64::consts::LN_2;
/// `log2(e)`.
pub const LOG2_E: f64 = core::f64::consts::LOG2_E;
/// `log10(e)`.
pub const LOG10_E: f64 = core::f64::consts::LOG10_E;

#[inline]
const fn p2(exp: i32) -> f64 {
    f64::from_bits(((1023 + exp) as u64) << 52)
}

/// True when `x` is a binary64 signaling NaN (quiet bit clear).
#[inline]
pub fn is_signaling_f64(x: f64) -> bool {
    let b = x.to_bits();
    ((b >> 52) & 0x7ff) == 0x7ff && (b & (1u64 << 51)) == 0 && (b & ((1u64 << 51) - 1)) != 0
}

/// Quiets a binary64 NaN payload (sets the quiet bit). Non-NaNs are unchanged.
#[inline]
fn quiet_nan_f64(x: f64) -> f64 {
    f64::from_bits(x.to_bits() | (1u64 << 51))
}

/// Triggers runtime `FE_INVALID` when `x` is not already quiet NaN and returns quiet NaN.
///
/// Soft-float / some aarch64 paths leave `sNaN + sNaN` signaling; quiet the
/// payload in software and raise via `0/0` so Annex F tests see `qNaN` + invalid.
#[cold]
#[inline(never)]
pub fn fp_invalid_f64(x: f64) -> f64 {
    if x.is_nan() {
        let _ =
            core::hint::black_box(core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64));
        quiet_nan_f64(x)
    } else {
        core::hint::black_box(core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64))
    }
}

/// True when `x` is a binary32 signaling NaN (quiet bit clear).
#[inline]
pub fn is_signaling_f32(x: f32) -> bool {
    let b = x.to_bits();
    ((b >> 23) & 0xff) == 0xff && (b & (1u32 << 22)) == 0 && (b & ((1u32 << 22) - 1)) != 0
}

/// Quiets a binary32 NaN payload (sets the quiet bit).
#[inline]
fn quiet_nan_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() | (1u32 << 22))
}

/// Triggers runtime `FE_INVALID` when `x` is not already quiet NaN and returns `f32` quiet NaN.
#[cold]
#[inline(never)]
pub fn fp_invalid_f32(x: f32) -> f32 {
    if x.is_nan() {
        let _ =
            core::hint::black_box(core::hint::black_box(0.0_f32) / core::hint::black_box(0.0_f32));
        quiet_nan_f32(x)
    } else {
        core::hint::black_box(core::hint::black_box(0.0_f32) / core::hint::black_box(0.0_f32))
    }
}

/// Triggers runtime `FE_DIVBYZERO` and returns signed infinity (`f64`).
///
/// Also sets `errno = ERANGE` (glibc pole / divide-by-zero range error).
#[cold]
#[inline(never)]
pub fn fp_divbyzero_f64(neg: bool) -> f64 {
    crate::errno::set_errno(crate::errno::ERANGE);
    let n = core::hint::black_box(if neg { -1.0_f64 } else { 1.0_f64 });
    core::hint::black_box(n / core::hint::black_box(0.0_f64))
}

/// Triggers runtime `FE_DIVBYZERO` and returns signed infinity (`f32`).
///
/// Also sets `errno = ERANGE` (glibc pole / divide-by-zero range error).
#[cold]
#[inline(never)]
pub fn fp_divbyzero_f32(neg: bool) -> f32 {
    crate::errno::set_errno(crate::errno::ERANGE);
    let n = core::hint::black_box(if neg { -1.0_f32 } else { 1.0_f32 });
    core::hint::black_box(n / core::hint::black_box(0.0_f32))
}

/// Triggers runtime `FE_OVERFLOW | FE_INEXACT` respecting active rounding mode (`f64`).
///
/// Also sets `errno = ERANGE` (glibc libm range error).
#[cold]
#[inline(never)]
pub fn fp_overflow_f64(neg: bool) -> f64 {
    crate::errno::set_errno(crate::errno::ERANGE);
    let big = core::hint::black_box(if neg { -1e300_f64 } else { 1e300_f64 });
    core::hint::black_box(big * core::hint::black_box(1e300_f64))
}

/// Triggers runtime `FE_OVERFLOW | FE_INEXACT` respecting active rounding mode (`f32`).
///
/// Also sets `errno = ERANGE` (glibc libm range error).
#[cold]
#[inline(never)]
pub fn fp_overflow_f32(neg: bool) -> f32 {
    crate::errno::set_errno(crate::errno::ERANGE);
    let big = core::hint::black_box(if neg { -1e30_f32 } else { 1e30_f32 });
    core::hint::black_box(big * core::hint::black_box(1e30_f32))
}

/// Triggers runtime `FE_UNDERFLOW | FE_INEXACT` respecting active rounding mode (`f64`).
///
/// Also sets `errno = ERANGE` (glibc libm range error).
#[cold]
#[inline(never)]
pub fn fp_underflow_f64(neg: bool) -> f64 {
    crate::errno::set_errno(crate::errno::ERANGE);
    let tiny = core::hint::black_box(if neg { -1e-300_f64 } else { 1e-300_f64 });
    core::hint::black_box(tiny * core::hint::black_box(1e-300_f64))
}

/// Triggers runtime `FE_UNDERFLOW | FE_INEXACT` respecting active rounding mode (`f32`).
///
/// Also sets `errno = ERANGE` (glibc libm range error).
#[cold]
#[inline(never)]
pub fn fp_underflow_f32(neg: bool) -> f32 {
    crate::errno::set_errno(crate::errno::ERANGE);
    let tiny = core::hint::black_box(if neg { -1e-30_f32 } else { 1e-30_f32 });
    core::hint::black_box(tiny * core::hint::black_box(1e-30_f32))
}

/// Raises `FE_OVERFLOW | FE_INEXACT` without writing `errno`.
///
/// Directed saturation to ±max (glibc `tgamma_towardzero` of a tiny) must raise
/// the overflow flag while leaving `errno` unchanged.
#[cold]
#[inline(never)]
pub fn raise_overflow_inexact_f64_no_errno(neg: bool) {
    let big = core::hint::black_box(if neg { -1e300_f64 } else { 1e300_f64 });
    let _ = core::hint::black_box(big * core::hint::black_box(1e300_f64));
}

/// Raises `FE_UNDERFLOW | FE_INEXACT` without writing `errno`.
///
/// Used when tininess-before-rounding fires but the rounded result is still a
/// normal (glibc `fma` leaves `errno` unchanged in that case).
#[cold]
#[inline(never)]
pub fn raise_underflow_inexact_f64_no_errno(neg: bool) {
    let saved = crate::errno::get_errno();
    let _ = fp_underflow_f64(neg);
    crate::errno::set_errno(saved);
}

/// Raises `FE_UNDERFLOW | FE_INEXACT` without writing `errno` (`f32`).
#[cold]
#[inline(never)]
pub fn raise_underflow_inexact_f32_no_errno(neg: bool) {
    let saved = crate::errno::get_errno();
    let _ = fp_underflow_f32(neg);
    crate::errno::set_errno(saved);
}

/// Triggers runtime `FE_INEXACT` (`f64`).
#[cold]
#[inline(never)]
pub fn raise_inexact_f64() {
    let _ =
        core::hint::black_box(core::hint::black_box(1.0_f64) + core::hint::black_box(1e-100_f64));
}

/// Triggers runtime `FE_INEXACT` (`f32`).
#[cold]
#[inline(never)]
pub fn raise_inexact_f32() {
    let _ =
        core::hint::black_box(core::hint::black_box(1.0_f32) + core::hint::black_box(1e-30_f32));
}

/// Triggers runtime `FE_INVALID`.
#[cold]
#[inline(never)]
pub fn raise_invalid() {
    let _ = core::hint::black_box(core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64));
}

/// Adjusts a tiny non-zero `f64` value (`0 < |x| < 2^-27`) by an infinitesimal perturbation of
/// sign `delta_neg` (`true` if `f(x) < x`, `false` if `f(x) > x`), raising `FE_INEXACT` and
/// `FE_UNDERFLOW` when `|result| < f64::MIN_POSITIVE` across all 4 IEEE-754 rounding modes.
#[cold]
#[inline(never)]
pub(crate) fn tiny_step(x: f64, delta_neg: bool) -> f64 {
    let ax = f64_abs(x);
    let base = core::hint::black_box(1.0_f64);
    let eps = core::hint::black_box(p2(-60));
    let move_mag = if delta_neg {
        if x > 0.0 {
            (base - eps) < 1.0
        } else {
            (-base - eps) < -1.0
        }
    } else if x > 0.0 {
        (base + eps) > 1.0
    } else {
        (-base + eps) > -1.0
    };
    let toward_zero = (x > 0.0) == delta_neg;
    let res = if move_mag {
        let bits = x.to_bits();
        f64::from_bits(if toward_zero { bits - 1 } else { bits + 1 })
    } else {
        x
    };
    if ax < f64::MIN_POSITIVE || f64_abs(res) < f64::MIN_POSITIVE {
        let _ = fp_underflow_f64(x < 0.0);
    } else {
        raise_inexact_f64();
    }
    res
}

/// Absolute value of `f64` via sign bit mask.
#[inline]
pub const fn f64_abs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & !(1u64 << 63))
}

/// Copies sign of `y` onto `x` (`f64`).
#[inline]
pub const fn f64_copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & !(1u64 << 63)) | (y.to_bits() & (1u64 << 63)))
}

/// Copies sign of `y` onto `x` (`f32`).
#[inline]
pub const fn f32_copysign(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & !(1u32 << 31)) | (y.to_bits() & (1u32 << 31)))
}

/// Truncates `x` toward zero without FPU intrinsics or `unsafe`.
#[inline]
pub const fn f64_trunc(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = bits & (1u64 << 63);
    let exp = (((bits >> 52) & 0x7ff) as i32) - 1023;
    if exp < 0 {
        return f64::from_bits(sign);
    }
    if exp >= 52 {
        return x;
    }
    let mask = !((1u64 << (52 - exp as u32)) - 1);
    f64::from_bits(bits & mask)
}

/// IEEE-754 round-to-nearest, ties-to-even (independent of active FPU rounding mode).
#[inline]
pub const fn f64_round_even(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = bits & (1u64 << 63);
    let abs_bits = bits & !(1u64 << 63);
    let exp = (((abs_bits >> 52) & 0x7ff) as i32) - 1023;
    if exp >= 52 {
        return x;
    }
    if exp < -1 {
        return f64::from_bits(sign);
    }
    if exp == -1 {
        let frac = abs_bits & ((1u64 << 52) - 1);
        return if frac == 0 {
            f64::from_bits(sign)
        } else {
            f64::from_bits(sign | (1023u64 << 52))
        };
    }
    let frac_bits = (52 - exp) as u32;
    let half = 1u64 << (frac_bits - 1);
    let int_lsb = 1u64 << frac_bits;
    let rem = abs_bits & (int_lsb - 1);
    let mut trunc = abs_bits & !(int_lsb - 1);
    if rem > half || (rem == half && (trunc & int_lsb) != 0) {
        trunc += int_lsb;
    }
    f64::from_bits(sign | trunc)
}

/// Exact integer floor(sqrt(n)) for `u128`.
#[inline]
const fn isqrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut bit = 1u128 << ((127 - n.leading_zeros()) & !1);
    let mut rem = n;
    let mut res = 0u128;
    while bit != 0 {
        if rem >= res + bit {
            rem -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Pure IEEE-754 correctly-rounded `sqrt(x)` without `unsafe` or external intrinsics.
pub fn f64_sqrt(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }

    let bits = x.to_bits();
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);

    let (mut m, mut e) = if exp_bits == 0 {
        let lz = (frac.leading_zeros() as i32) - 11;
        (frac << (lz as u32), 1 - 1023 - lz)
    } else {
        ((1u64 << 52) | frac, exp_bits - 1023)
    };

    if (e & 1) != 0 {
        m <<= 1;
        e -= 1;
    }

    let m_big = u128::from(m) << 54;
    let q = isqrt_u128(m_big);
    if q * q != m_big {
        raise_inexact_f64();
    }
    let mant = ((q + 1) >> 1) as u64;
    let out_exp = ((e >> 1) + 1023) as u64;
    f64::from_bits((out_exp << 52) | (mant & ((1u64 << 52) - 1)))
}

/// Pure IEEE-754 `fmod(x, y)` using bit-level modulo reduction.
pub fn f64_fmod(x: f64, y: f64) -> f64 {
    let mut ux = x.to_bits();
    let mut uy = y.to_bits();
    let sx = ux & (1u64 << 63);
    ux &= !(1u64 << 63);
    uy &= !(1u64 << 63);

    let mut ex = (ux >> 52) as i32;
    let mut ey = (uy >> 52) as i32;

    // NaN operands: return a quiet NaN, no errno (glibc).
    if uy > 0x7ff0_0000_0000_0000 || (ex == 0x7ff && ux > 0x7ff0_0000_0000_0000) {
        #[allow(
            clippy::eq_op,
            reason = "propagates/quietens NaN via invalid-producing ops"
        )]
        return (x * y) / (x * y);
    }
    // Domain error: fmod(±Inf, y) or fmod(x, ±0) with non-NaN operands.
    if uy == 0 || ex == 0x7ff {
        crate::errno::set_errno(crate::errno::EDOM);
        #[allow(
            clippy::eq_op,
            reason = "raises FE_INVALID on 0/0 or Inf/finite per IEEE 754"
        )]
        return (x * y) / (x * y);
    }
    if ux <= uy {
        return if ux == uy { f64::from_bits(sx) } else { x };
    }

    let mut ix = if ex == 0 {
        let mut i = ux << 12;
        while (i >> 63) == 0 {
            ex -= 1;
            i <<= 1;
        }
        i >> 11
    } else {
        (ux & ((1u64 << 52) - 1)) | (1u64 << 52)
    };

    let iy = if ey == 0 {
        let mut i = uy << 12;
        while (i >> 63) == 0 {
            ey -= 1;
            i <<= 1;
        }
        i >> 11
    } else {
        (uy & ((1u64 << 52) - 1)) | (1u64 << 52)
    };

    let mut n = ex - ey;
    while n > 0 {
        if ix >= iy {
            ix -= iy;
            if ix == 0 {
                return f64::from_bits(sx);
            }
        }
        ix <<= 1;
        n -= 1;
    }
    if ix >= iy {
        ix -= iy;
    }
    if ix == 0 {
        return f64::from_bits(sx);
    }

    while (ix >> 52) == 0 {
        ix <<= 1;
        ey -= 1;
    }

    if ey > 0 {
        f64::from_bits(sx | ((ey as u64) << 52) | (ix & ((1u64 << 52) - 1)))
    } else {
        let shift = (1 - ey) as u32;
        f64::from_bits(sx | (ix >> shift))
    }
}

/// Pure IEEE-754 `fmodf(x, y)`.
pub fn f32_fmod(x: f32, y: f32) -> f32 {
    let mut ux = x.to_bits();
    let mut uy = y.to_bits();
    let sx = ux & (1u32 << 31);
    ux &= !(1u32 << 31);
    uy &= !(1u32 << 31);

    let mut ex = (ux >> 23) as i32;
    let mut ey = (uy >> 23) as i32;

    if uy > 0x7f80_0000 || (ex == 0xff && ux > 0x7f80_0000) {
        #[allow(
            clippy::eq_op,
            reason = "propagates/quietens NaN via invalid-producing ops"
        )]
        return (x * y) / (x * y);
    }
    if uy == 0 || ex == 0xff {
        crate::errno::set_errno(crate::errno::EDOM);
        #[allow(
            clippy::eq_op,
            reason = "raises FE_INVALID on 0/0 or Inf/finite per IEEE 754"
        )]
        return (x * y) / (x * y);
    }
    if ux <= uy {
        return if ux == uy { f32::from_bits(sx) } else { x };
    }

    let mut ix = if ex == 0 {
        let mut i = ux << 9;
        while (i >> 31) == 0 {
            ex -= 1;
            i <<= 1;
        }
        i >> 8
    } else {
        (ux & ((1u32 << 23) - 1)) | (1u32 << 23)
    };

    let iy = if ey == 0 {
        let mut i = uy << 9;
        while (i >> 31) == 0 {
            ey -= 1;
            i <<= 1;
        }
        i >> 8
    } else {
        (uy & ((1u32 << 23) - 1)) | (1u32 << 23)
    };

    let mut n = ex - ey;
    while n > 0 {
        if ix >= iy {
            ix -= iy;
            if ix == 0 {
                return f32::from_bits(sx);
            }
        }
        ix <<= 1;
        n -= 1;
    }
    if ix >= iy {
        ix -= iy;
    }
    if ix == 0 {
        return f32::from_bits(sx);
    }

    while (ix >> 23) == 0 {
        ix <<= 1;
        ey -= 1;
    }

    if ey > 0 {
        f32::from_bits(sx | ((ey as u32) << 23) | (ix & ((1u32 << 23) - 1)))
    } else {
        let shift = (1 - ey) as u32;
        f32::from_bits(sx | (ix >> shift))
    }
}

#[cold]
#[inline(never)]
fn scalbn_up_far(mut x: c_double, mut n: c_int) -> c_double {
    const TWO1023: f64 = f64::from_bits(0x7fe0_0000_0000_0000);
    x *= TWO1023;
    n -= 1023;
    if n > 1023 {
        x *= TWO1023;
        n -= 1023;
        if n > 1023 {
            n = 1023;
        }
    }
    let scale = f64::from_bits(((1023 + n) as u64) << 52);
    x * scale
}

#[cold]
#[inline(never)]
fn scalbn_up(mut x: c_double, mut n: c_int) -> c_double {
    const TWO1023: f64 = f64::from_bits(0x7fe0_0000_0000_0000);
    if n > 2046 {
        return scalbn_up_far(x, n);
    }
    x *= TWO1023;
    n -= 1023;
    let scale = f64::from_bits(((1023 + n) as u64) << 52);
    x * scale
}

#[cold]
#[inline(never)]
fn scalbn_down_far(mut x: c_double, mut n: c_int) -> c_double {
    const TWO54: f64 = f64::from_bits(0x4350_0000_0000_0000);
    const TWOM1022: f64 = f64::from_bits(0x0010_0000_0000_0000);
    x *= TWOM1022 * TWO54;
    n += 1022 - 54;
    if n < -1022 {
        x *= TWOM1022 * TWO54;
        n += 1022 - 54;
        if n < -1022 {
            n = -1022;
        }
    }
    let scale = f64::from_bits(((1023 + n) as u64) << 52);
    x * scale
}

#[cold]
#[inline(never)]
fn scalbn_down(mut x: c_double, mut n: c_int) -> c_double {
    const TWO54: f64 = f64::from_bits(0x4350_0000_0000_0000);
    const TWOM1022: f64 = f64::from_bits(0x0010_0000_0000_0000);
    if n < -1990 {
        return scalbn_down_far(x, n);
    }
    x *= TWOM1022 * TWO54;
    n += 1022 - 54;
    let scale = f64::from_bits(((1023 + n) as u64) << 52);
    x * scale
}

/// Scales `x` by `2^n` (`scalbn`).
pub fn scalbn(x: c_double, n: c_int) -> c_double {
    if n > 1023 {
        return scalbn_up(x, n);
    }
    if n < -1022 {
        return scalbn_down(x, n);
    }
    let scale = f64::from_bits(((1023 + n) as u64) << 52);
    x * scale
}

#[cold]
#[inline(never)]
fn scalbnf_up_far(mut x: c_float, mut n: c_int) -> c_float {
    const TWO127: f32 = f32::from_bits(0x7f00_0000);
    x *= TWO127;
    n -= 127;
    if n > 127 {
        x *= TWO127;
        n -= 127;
        if n > 127 {
            n = 127;
        }
    }
    let scale = f32::from_bits(((127 + n) as u32) << 23);
    x * scale
}

#[cold]
#[inline(never)]
fn scalbnf_up(mut x: c_float, mut n: c_int) -> c_float {
    const TWO127: f32 = f32::from_bits(0x7f00_0000);
    if n > 254 {
        return scalbnf_up_far(x, n);
    }
    x *= TWO127;
    n -= 127;
    let scale = f32::from_bits(((127 + n) as u32) << 23);
    x * scale
}

#[cold]
#[inline(never)]
fn scalbnf_down_far(mut x: c_float, mut n: c_int) -> c_float {
    const TWO23: f32 = f32::from_bits(0x4b00_0000);
    const TWOM126: f32 = f32::from_bits(0x0080_0000);
    x *= TWOM126 * TWO23;
    n += 126 - 23;
    if n < -126 {
        x *= TWOM126 * TWO23;
        n += 126 - 23;
        if n < -126 {
            n = -126;
        }
    }
    let scale = f32::from_bits(((127 + n) as u32) << 23);
    x * scale
}

#[cold]
#[inline(never)]
fn scalbnf_down(mut x: c_float, mut n: c_int) -> c_float {
    const TWO23: f32 = f32::from_bits(0x4b00_0000);
    const TWOM126: f32 = f32::from_bits(0x0080_0000);
    if n < -229 {
        return scalbnf_down_far(x, n);
    }
    x *= TWOM126 * TWO23;
    n += 126 - 23;
    let scale = f32::from_bits(((127 + n) as u32) << 23);
    x * scale
}

/// Scales `x` by `2^n` (`scalbnf`).
pub fn scalbnf(x: c_float, n: c_int) -> c_float {
    if n > 127 {
        return scalbnf_up(x, n);
    }
    if n < -126 {
        return scalbnf_down(x, n);
    }
    let scale = f32::from_bits(((127 + n) as u32) << 23);
    x * scale
}

/// Safe `frexp(x)` returning `(mantissa, exp)`.
pub fn frexp_pair(x: c_double) -> (c_double, c_int) {
    if is_signaling_f64(x) {
        return (fp_invalid_f64(x), 0);
    }
    let bits = x.to_bits();
    let ee = ((bits >> 52) & 0x7ff) as i32;
    if ee == 0 {
        if x != 0.0 {
            let sign = bits & (1u64 << 63);
            let frac = bits & ((1u64 << 52) - 1);
            let lz = (frac.leading_zeros() as i32) - 11;
            let norm_frac = (frac << (lz as u32)) & ((1u64 << 52) - 1);
            return (
                f64::from_bits(sign | 0x3fe0_0000_0000_0000 | norm_frac),
                -1021 - lz,
            );
        }
        return (x, 0);
    } else if ee == 0x7ff {
        return (x, 0);
    }
    (
        f64::from_bits((bits & 0x800f_ffff_ffff_ffff) | 0x3fe0_0000_0000_0000),
        ee - 1022,
    )
}

/// Safe `frexpf(x)` returning `(mantissa, exp)`.
pub fn frexpf_pair(x: c_float) -> (c_float, c_int) {
    if is_signaling_f32(x) {
        return (fp_invalid_f32(x), 0);
    }
    let bits = x.to_bits();
    let ee = ((bits >> 23) & 0xff) as i32;
    if ee == 0 {
        if x != 0.0 {
            let sign = bits & (1u32 << 31);
            let frac = bits & ((1u32 << 23) - 1);
            let lz = (frac.leading_zeros() as i32) - 8;
            let norm_frac = (frac << (lz as u32)) & ((1u32 << 23) - 1);
            return (f32::from_bits(sign | 0x3f00_0000 | norm_frac), -125 - lz);
        }
        return (x, 0);
    } else if ee == 0xff {
        return (x, 0);
    }
    (f32::from_bits((bits & 0x807f_ffff) | 0x3f00_0000), ee - 126)
}

/// Safe `modf(x)` returning `(frac, int)`.
pub fn modf_pair(x: c_double) -> (c_double, c_double) {
    if is_signaling_f64(x) {
        let q = fp_invalid_f64(x);
        return (q, q);
    }
    if x.is_nan() || x.is_infinite() {
        return (if x.is_nan() { x } else { f64_copysign(0.0, x) }, x);
    }
    let int_part = f64_trunc(x);
    let frac = if f64_abs(int_part) == f64_abs(x) {
        f64_copysign(0.0, x)
    } else {
        x - int_part
    };
    (frac, int_part)
}

// Match `<bits/fp-logb.h>`: aarch64 uses `-INT_MAX` / `INT_MAX`; x86_64 uses
// `INT_MIN` for both (`__FP_LOGB{0,NAN}_IS_MIN`).
#[cfg(target_arch = "aarch64")]
const FP_ILOGB0: c_int = -i32::MAX;
#[cfg(target_arch = "aarch64")]
const FP_ILOGBNAN: c_int = i32::MAX;
#[cfg(target_arch = "x86_64")]
const FP_ILOGB0: c_int = i32::MIN;
#[cfg(target_arch = "x86_64")]
const FP_ILOGBNAN: c_int = i32::MIN;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const FP_ILOGB0: c_int = -i32::MAX;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const FP_ILOGBNAN: c_int = i32::MAX;

/// Binary exponent of `x` (`ilogb`).
pub fn ilogb(x: c_double) -> c_int {
    let bits = x.to_bits() & !(1u64 << 63);
    if bits == 0 {
        crate::errno::set_errno(crate::errno::EDOM);
        raise_invalid();
        return FP_ILOGB0;
    }
    let e = (bits >> 52) as i32;
    if e == 0x7ff {
        crate::errno::set_errno(crate::errno::EDOM);
        raise_invalid();
        return if (bits & 0x000f_ffff_ffff_ffff) != 0 {
            FP_ILOGBNAN
        } else {
            i32::MAX
        };
    }
    if e == 0 {
        return -1022 - (bits.leading_zeros() as i32 - 11);
    }
    e - 1023
}

/// Binary exponent of `x` (`ilogbf`).
pub fn ilogbf(x: c_float) -> c_int {
    let bits = x.to_bits() & !(1u32 << 31);
    if bits == 0 {
        crate::errno::set_errno(crate::errno::EDOM);
        raise_invalid();
        return FP_ILOGB0;
    }
    let e = (bits >> 23) as i32;
    if e == 0xff {
        crate::errno::set_errno(crate::errno::EDOM);
        raise_invalid();
        return if (bits & 0x007f_ffff) != 0 {
            FP_ILOGBNAN
        } else {
            i32::MAX
        };
    }
    if e == 0 {
        return -126 - (bits.leading_zeros() as i32 - 8);
    }
    e - 127
}

/// Unbiased exponent of `x` (`logb`).
pub fn logb(x: c_double) -> c_double {
    if is_signaling_f64(x) {
        return fp_invalid_f64(x);
    }
    if !x.is_finite() {
        return x * x;
    }
    if x == 0.0 {
        return fp_divbyzero_f64(true);
    }
    f64::from(ilogb(x))
}

/// Unbiased exponent of `x` (`logbf`).
pub fn logbf(x: c_float) -> c_float {
    if is_signaling_f32(x) {
        return fp_invalid_f32(x);
    }
    if !x.is_finite() {
        return x * x;
    }
    if x == 0.0 {
        return fp_divbyzero_f32(true);
    }
    ilogbf(x) as c_float
}

/// Next representable double after `x` toward `y` (`nextafter`).
pub fn nextafter(x: c_double, y: c_double) -> c_double {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == y {
        return y;
    }
    let res = if x == 0.0 {
        f64_copysign(f64::from_bits(1), y)
    } else {
        let mut bits = x.to_bits();
        if (x > 0.0) == (x < y) {
            bits += 1;
        } else {
            bits -= 1;
        }
        f64::from_bits(bits)
    };
    if res.is_infinite() {
        let _ = fp_overflow_f64(res.is_sign_negative());
    } else if (res.to_bits() & !(1u64 << 63)) < 0x0010_0000_0000_0000 {
        let _ = fp_underflow_f64(res.is_sign_negative());
    }
    res
}

/// Next representable float after `x` toward `y` (`nextafterf`).
pub fn nextafterf(x: c_float, y: c_float) -> c_float {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == y {
        return y;
    }
    let res = if x == 0.0 {
        f32_copysign(f32::from_bits(1), y)
    } else {
        let mut bits = x.to_bits();
        if (x > 0.0) == (x < y) {
            bits += 1;
        } else {
            bits -= 1;
        }
        f32::from_bits(bits)
    };
    if res.is_infinite() {
        let _ = fp_overflow_f32(res.is_sign_negative());
    } else if (res.to_bits() & !(1u32 << 31)) < 0x0080_0000 {
        let _ = fp_underflow_f32(res.is_sign_negative());
    }
    res
}

/// IEEE remainder (`remainder`).
pub fn remainder(x: c_double, y: c_double) -> c_double {
    f64_remquo(x, y).0
}

/// IEEE remainder (`remainderf`).
pub fn remainderf(x: c_float, y: c_float) -> c_float {
    f32_remquo(x, y).0
}

/// Quiet NaN `f64` from optional tag bytes (`nan("")`).
pub fn nan_f64_from_bytes(tag: Option<&[u8]>) -> c_double {
    let payload = match tag {
        Some(b) if !b.is_empty() => {
            let p = crate::strtol::parse_u64_slice(b, 0, false);
            // Entire tag must be a valid integer (`nan("123)")` → default qNaN).
            if p.consumed == b.len() {
                p.value & 0x0007_ffff_ffff_ffff
            } else {
                0
            }
        }
        _ => 0,
    };
    f64::from_bits(0x7ff8_0000_0000_0000 | payload)
}

/// Quiet NaN `f32` from optional tag bytes (`nanf("")`).
pub fn nan_f32_from_bytes(tag: Option<&[u8]>) -> c_float {
    let payload = match tag {
        Some(b) if !b.is_empty() => {
            let p = crate::strtol::parse_u64_slice(b, 0, false);
            if p.consumed == b.len() {
                (p.value as u32) & 0x003f_ffff
            } else {
                0
            }
        }
        _ => 0,
    };
    f32::from_bits(0x7fc0_0000 | payload)
}

#[path = "two_over_pi.rs"]
mod two_over_pi;
pub(crate) use two_over_pi::TWO_OVER_PI_U32;

#[inline]
pub(crate) const fn shl_or_shr_u128(v: u128, s: i32) -> u128 {
    if s >= 128 || s <= -128 {
        0
    } else if s >= 0 {
        v << (s as u32)
    } else {
        v >> ((-s) as u32)
    }
}

/// Payne-Hanek range reduction modulo `pi / 2` for large `f64` values (`|x| >= 2^19`).
/// Returns `(quadrant_n, rem_neg, rem_exp, rem_norm_u128)` where `rem_norm_u128` has bit 127 set
/// (or `0` on exact zero).
pub(crate) fn rem_pio2_large_core(x: f64) -> (i64, bool, i32, u128) {
    const PI2_HI: u64 = 0xc90f_daa2_2168_c234;
    const PI2_LO: u64 = 0xc4c6_628b_80dc_1cd1;

    let bits = f64_abs(x).to_bits();
    let exp = (((bits >> 52) & 0x7ff) as i32) - 1023;
    let mant = (1u64 << 52) | (bits & 0x000f_ffff_ffff_ffff);
    let mut hi: u64 = 0;
    let mut mid: u64 = 0;
    let mut lo: u64 = 0;
    for (i, &w) in TWO_OVER_PI_U32.iter().enumerate() {
        let shift_i = exp - 52 - 32 * ((i as i32) + 1);
        let pos = shift_i + 188;
        if pos >= 190 || pos <= -86 {
            continue;
        }
        let p = u128::from(mant) * u128::from(w);
        let add_lo = shl_or_shr_u128(p, pos) as u64;
        let add_mid = shl_or_shr_u128(p, pos - 64) as u64;
        let add_hi = shl_or_shr_u128(p, pos - 128) as u64;
        let c0 = u128::from(lo) + u128::from(add_lo);
        lo = c0 as u64;
        let c1 = u128::from(mid) + u128::from(add_mid) + (c0 >> 64);
        mid = c1 as u64;
        hi = hi.wrapping_add(add_hi).wrapping_add((c1 >> 64) as u64);
    }

    let mut n = ((hi >> 60) & 3) as i64;
    let mut f_hi = hi & ((1u64 << 60) - 1);
    let mut f_mid = mid;
    let mut f_lo = lo;
    let mut neg = false;
    if f_hi >= (1u64 << 59) {
        n = (n + 1) & 3;
        neg = true;
        let (nl, c0) = (!f_lo).overflowing_add(1);
        let (nm, c1) = (!f_mid).overflowing_add(u64::from(c0));
        let nh = ((!f_hi).wrapping_add(u64::from(c1))) & ((1u64 << 60) - 1);
        f_lo = nl;
        f_mid = nm;
        f_hi = nh;
    }

    let mut shift = 0i32;
    while f_hi == 0 {
        f_hi = f_mid;
        f_mid = f_lo;
        f_lo = 0;
        shift += 64;
        if shift >= 192 {
            return (if x < 0.0 { -n } else { n }, false, 0, 0);
        }
    }
    let lz = f_hi.leading_zeros() as i32;
    if lz > 0 {
        f_hi = (f_hi << (lz as u32)) | (f_mid >> ((64 - lz) as u32));
        f_mid = (f_mid << (lz as u32)) | (f_lo >> ((64 - lz) as u32));
        shift += lz;
    }

    let p_hh = u128::from(f_hi) * u128::from(PI2_HI);
    let p_hl = (u128::from(f_hi) * u128::from(PI2_LO)) >> 64;
    let p_lh = (u128::from(f_mid) * u128::from(PI2_HI)) >> 64;
    let prod = p_hh + p_hl + p_lh;
    if prod == 0 {
        return (if x < 0.0 { -n } else { n }, false, 0, 0);
    }
    let p_lz = prod.leading_zeros() as i32;
    let norm = prod << (p_lz as u32);
    let e_res = 4 - shift - p_lz;
    let res_neg = neg ^ (x < 0.0);
    if x < 0.0 {
        n = -n;
    }
    (n, res_neg, e_res, norm)
}

fn rem_pio2_large(x: f64) -> (i64, f64, f64) {
    let (n, res_neg, e_res, norm) = rem_pio2_large_core(x);
    if norm == 0 {
        return (n, 0.0, 0.0);
    }
    let hi53 = (norm >> 75) as u64;
    let round_bit = ((norm >> 74) & 1) as u64;
    let mut m_hi = hi53 + round_bit;
    let mut e_hi = e_res;
    if m_hi >= (1u64 << 53) {
        m_hi >>= 1;
        e_hi += 1;
    }
    let y0_mag = if e_hi < -1022 {
        0.0
    } else {
        f64::from_bits((((1023 + e_hi) as u64) << 52) | (m_hi & ((1u64 << 52) - 1)))
    };
    let m_shifted = u128::from(m_hi) << ((75 + (e_hi - e_res)) as u32);
    let (diff_neg, diff) = if norm >= m_shifted {
        (false, norm - m_shifted)
    } else {
        (true, m_shifted - norm)
    };
    let y1_mag = if diff == 0 {
        0.0
    } else {
        let dlz = diff.leading_zeros() as i32;
        let d_norm = diff << (dlz as u32);
        let mut dm = ((d_norm >> 75) as u64) + (((d_norm >> 74) & 1) as u64);
        let mut de = e_res - dlz;
        if dm >= (1u64 << 53) {
            dm >>= 1;
            de += 1;
        }
        if de < -1022 {
            0.0
        } else {
            let v = f64::from_bits((((1023 + de) as u64) << 52) | (dm & ((1u64 << 52) - 1)));
            if diff_neg { -v } else { v }
        }
    };
    if res_neg {
        (n, -y0_mag, -y1_mag)
    } else {
        (n, y0_mag, y1_mag)
    }
}

#[inline]
fn exp_diff_nz(r: f64, y0: f64) -> i32 {
    if y0 == 0.0 {
        return 100;
    }
    (((r.to_bits() >> 52) & 0x7ff) as i32) - (((y0.to_bits() >> 52) & 0x7ff) as i32)
}

fn rem_pio2(x: f64) -> (i64, f64, f64) {
    const INV_PIO2: f64 = f64::from_bits(0x3fe4_5f30_6dc9_c883);
    const PIO2_1: f64 = f64::from_bits(0x3ff9_21fb_5440_0000);
    const PIO2_1T: f64 = f64::from_bits(0x3dd0_b461_1a62_6331);
    const PIO2_2: f64 = f64::from_bits(0x3dd0_b461_1a60_0000);
    const PIO2_2T: f64 = f64::from_bits(0x3ba3_198a_2e03_7073);
    const PIO2_3: f64 = f64::from_bits(0x3ba3_198a_2e00_0000);
    const PIO2_3T: f64 = f64::from_bits(0x397b_839a_2520_49c1);

    let ax = f64_abs(x);
    if ax <= FRAC_PI_4 {
        return (0, x, 0.0);
    }
    if ax < p2(19) {
        let fn_ = f64_round_even(x * INV_PIO2);
        let n = fn_ as i64;
        let mut r = x - fn_ * PIO2_1;
        let mut w = fn_ * PIO2_1T;
        let mut y0 = r - w;
        if r == 0.0 || exp_diff_nz(r, y0) > 0 {
            let t = r;
            w = fn_ * PIO2_2;
            r = t - w;
            w = fn_ * PIO2_2T - ((t - r) - w);
            y0 = r - w;
            if r == 0.0 || exp_diff_nz(r, y0) > 0 {
                let t = r;
                w = fn_ * PIO2_3;
                r = t - w;
                w = fn_ * PIO2_3T - ((t - r) - w);
                y0 = r - w;
            }
        }
        let y1 = (r - y0) - w;
        return (n, y0, y1);
    }
    rem_pio2_large(x)
}

#[inline]
fn kernel_sin(x: f64, y: f64) -> f64 {
    const S1: f64 = -1.666_666_666_666_663_2e-1;
    const S2: f64 = 8.333_333_333_322_49e-3;
    const S3: f64 = -1.984_126_982_985_795e-4;
    const S4: f64 = 2.755_731_370_707_006_8e-6;
    const S5: f64 = -2.505_076_025_340_686_3e-8;
    const S6: f64 = 1.589_690_995_211_55e-10;
    let z = x * x;
    let v = z * x;
    let r = S2 + z * (S3 + z * (S4 + z * (S5 + z * S6)));
    x - (((z * (0.5 * y - v * r)) - y) - v * S1)
}

#[inline]
fn kernel_cos(x: f64, y: f64) -> f64 {
    const C1: f64 = 4.166_666_666_666_66e-2;
    const C2: f64 = -1.388_888_888_887_411e-3;
    const C3: f64 = 2.480_158_728_947_673e-5;
    const C4: f64 = -2.755_731_435_139_066_3e-7;
    const C5: f64 = 2.087_572_321_298_175e-9;
    const C6: f64 = -1.135_964_755_778_819_5e-11;
    let z = x * x;
    let r = z * (C1 + z * (C2 + z * (C3 + z * (C4 + z * (C5 + z * C6)))));
    let hz = 0.5 * z;
    let w = 1.0 - hz;
    w + (((1.0 - w) - hz) + (z * r - x * y))
}

#[inline]
fn kernel_tan(mut x: f64, mut y: f64, iy: i32) -> f64 {
    const PIO4: f64 = f64::from_bits(0x3fe9_21fb_5444_2d18);
    const PIO4LO: f64 = f64::from_bits(0x3c81_a626_3314_5c07);
    const T: [f64; 22] = [
        f64::from_bits(0x3fd5_5555_5555_5555),
        f64::from_bits(0x3fc1_1111_1111_1111),
        f64::from_bits(0x3fab_a1ba_1ba1_ba1c),
        f64::from_bits(0x3f96_64f4_882c_10fa),
        f64::from_bits(0x3f82_26e3_55e6_c23d),
        f64::from_bits(0x3f6d_6d3d_0e15_7de0),
        f64::from_bits(0x3f57_da36_452b_75e3),
        f64::from_bits(0x3f43_5582_4803_6744),
        f64::from_bits(0x3f2f_57d7_734d_1664),
        f64::from_bits(0x3f19_67e1_8afc_afad),
        f64::from_bits(0x3f04_97d8_eea2_5259),
        f64::from_bits(0x3ef0_b132_d39a_6050),
        f64::from_bits(0x3edb_0f72_d3ee_24e9),
        f64::from_bits(0x3ec5_ef2d_a474_e5b7),
        f64::from_bits(0x3eb1_c77d_f95c_1c0d),
        f64::from_bits(0x3e9c_d299_de4a_e6bb),
        f64::from_bits(0x3e87_5cde_6563_fed9),
        f64::from_bits(0x3e72_efe8_db3a_ff1f),
        f64::from_bits(0x3e5e_b322_9047_434c),
        f64::from_bits(0x3e48_e25f_f932_7e2c),
        f64::from_bits(0x3e34_2ba1_a349_b490),
        f64::from_bits(0x3e20_597b_61cb_3092),
    ];
    let hx = ((x.to_bits() >> 32) & 0x7fff_ffff) as u32;
    let ix = (x.to_bits() >> 63) != 0;
    if hx >= 0x3fe5_9428 {
        if x < 0.0 {
            x = -x;
            y = -y;
        }
        let z = PIO4 - x;
        let w = PIO4LO - y;
        x = z + w;
        y = 0.0;
    }
    let z = x * x;
    let mut acc = T[21];
    let mut k = 20usize;
    while k >= 1 {
        acc = T[k] + z * acc;
        k -= 1;
    }
    let s = z * x;
    let mut r = y + z * (s * acc + y);
    r += T[0] * s;
    let w = x + r;
    if hx >= 0x3fe5_9428 {
        let v = f64::from(iy);
        let res = v - 2.0 * (x - (w * w / (w + v) - r));
        return if ix { -res } else { res };
    }
    if iy == 1 {
        w
    } else {
        let z_hi = f64::from_bits(w.to_bits() & 0xffff_ffff_0000_0000);
        let v = r - (z_hi - x);
        let a = -1.0 / w;
        let t = f64::from_bits(a.to_bits() & 0xffff_ffff_0000_0000);
        let s_prod = 1.0 + t * z_hi;
        t + a * (s_prod + t * v)
    }
}

/// Quiet NaN → pass through; signaling NaN / ±Inf → `FE_INVALID`.
#[inline]
fn trig_nonfinite_f64(x: f64) -> f64 {
    if x.is_nan() {
        if is_signaling_f64(x) {
            fp_invalid_f64(x)
        } else {
            x
        }
    } else {
        // ±Inf
        fp_invalid_f64(x)
    }
}

/// Sine (`sin`).
pub fn sin(x: c_double) -> c_double {
    if !x.is_finite() {
        return trig_nonfinite_f64(x);
    }
    let ax = f64_abs(x);
    if ax < p2(-27) {
        if x == 0.0 {
            return x;
        }
        if ax < p2(-200) {
            return tiny_step(x, x > 0.0);
        }
        return x - x * (x * x * (1.0 / 6.0));
    }
    if ax <= FRAC_PI_4 {
        return kernel_sin(x, 0.0);
    }
    let (n, y0, y1) = rem_pio2(x);
    match n.rem_euclid(4) {
        0 => kernel_sin(y0, y1),
        1 => kernel_cos(y0, y1),
        2 => -kernel_sin(y0, y1),
        _ => -kernel_cos(y0, y1),
    }
}

/// Cosine (`cos`).
pub fn cos(x: c_double) -> c_double {
    if !x.is_finite() {
        return trig_nonfinite_f64(x);
    }
    let ax = f64_abs(x);
    if ax < p2(-27) {
        if x == 0.0 {
            return 1.0;
        }
        return 1.0 - core::hint::black_box(p2(-60));
    }
    if ax <= FRAC_PI_4 {
        return kernel_cos(x, 0.0);
    }
    let (n, y0, y1) = rem_pio2(x);
    match n.rem_euclid(4) {
        0 => kernel_cos(y0, y1),
        1 => -kernel_sin(y0, y1),
        2 => -kernel_cos(y0, y1),
        _ => kernel_sin(y0, y1),
    }
}

/// Tangent (`tan`).
pub fn tan(x: c_double) -> c_double {
    if !x.is_finite() {
        return trig_nonfinite_f64(x);
    }
    let ax = f64_abs(x);
    if ax < p2(-27) {
        if x == 0.0 {
            return x;
        }
        if ax < p2(-200) {
            return tiny_step(x, x < 0.0);
        }
        return x + x * (x * x * (1.0 / 3.0));
    }
    if ax <= FRAC_PI_4 {
        return kernel_tan(x, 0.0, 1);
    }
    let (n, y0, y1) = rem_pio2(x);
    kernel_tan(y0, y1, if (n & 1) == 0 { 1 } else { -1 })
}

/// Simultaneous `(sin(x), cos(x))` (`sincos`).
pub fn sincos_pair(x: c_double) -> (c_double, c_double) {
    if !x.is_finite() {
        let v = trig_nonfinite_f64(x);
        return (v, v);
    }
    let ax = f64_abs(x);
    if ax < p2(-27) {
        if x == 0.0 {
            return (x, 1.0);
        }
        return (sin(x), cos(x));
    }
    if ax <= FRAC_PI_4 {
        return (kernel_sin(x, 0.0), kernel_cos(x, 0.0));
    }
    let (n, y0, y1) = rem_pio2(x);
    let s = kernel_sin(y0, y1);
    let c = kernel_cos(y0, y1);
    match n.rem_euclid(4) {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

const PIO2_HI: f64 = f64::from_bits(0x3ff9_21fb_5444_2d18);
const PIO2_LO: f64 = f64::from_bits(0x3c91_a626_3314_5c07);
const PI_HI: f64 = f64::from_bits(0x4009_21fb_5444_2d18);
const PI_LO: f64 = f64::from_bits(0x3ca1_a626_3314_5c07);

/// Inverse tangent (`atan`).
pub fn atan(x: c_double) -> c_double {
    const ATANHI: [f64; 4] = [
        4.636_476_090_008_061e-1,
        FRAC_PI_4,
        9.827_937_232_473_29e-1,
        FRAC_PI_2,
    ];
    const ATANLO: [f64; 4] = [
        2.269_877_745_296_168_7e-17,
        3.061_616_997_868_383e-17,
        1.390_331_103_123_099_8e-17,
        6.123_233_995_736_766e-17,
    ];
    const AT: [f64; 11] = [
        3.333_333_333_333_293e-1,
        -1.999_999_999_987_648_3e-1,
        1.428_571_427_250_346_6e-1,
        -1.111_111_040_546_235_6e-1,
        9.090_887_133_436_507e-2,
        -7.691_876_205_044_83e-2,
        6.661_073_137_387_531e-2,
        -5.833_570_133_790_573e-2,
        4.976_877_994_615_932_4e-2,
        -3.653_157_274_421_691_6e-2,
        1.628_582_011_536_578_2e-2,
    ];

    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return f64_copysign(PIO2_HI, x);
    }
    let ax = f64_abs(x);
    if ax < p2(-29) {
        if x == 0.0 {
            return x;
        }
        if ax < p2(-200) {
            return tiny_step(x, x > 0.0);
        }
        return x - x * (x * x * (1.0 / 3.0));
    }
    if ax >= p2(56) {
        return f64_copysign(PIO2_HI, x) + f64_copysign(PIO2_LO, x);
    }
    let (id, rx) = if ax < 0.4375 {
        (-1isize, ax)
    } else if ax < 0.6875 {
        (0, (2.0 * ax - 1.0) / (2.0 + ax))
    } else if ax < 1.1875 {
        (1, (ax - 1.0) / (ax + 1.0))
    } else if ax < 2.4375 {
        (2, (ax - 1.5) / (1.0 + 1.5 * ax))
    } else {
        (3, -1.0 / ax)
    };
    let z = rx * rx;
    let w = z * z;
    let s1 = z * (AT[0] + w * (AT[2] + w * (AT[4] + w * (AT[6] + w * (AT[8] + w * AT[10])))));
    let s2 = w * (AT[1] + w * (AT[3] + w * (AT[5] + w * (AT[7] + w * AT[9]))));
    let res = if id < 0 {
        ax - ax * (s1 + s2)
    } else {
        ATANHI[id as usize] - ((rx * (s1 + s2) - ATANLO[id as usize]) - rx)
    };
    f64_copysign(res, x)
}

/// Two-argument inverse tangent (`atan2`).
pub fn atan2(y: c_double, x: c_double) -> c_double {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == 0.0 && y == 0.0 {
        return if x.is_sign_negative() {
            f64_copysign(PI_HI, y)
        } else {
            y
        };
    }
    if x.is_infinite() && y.is_infinite() {
        let ang = if x > 0.0 { FRAC_PI_4 } else { 3.0 * FRAC_PI_4 };
        return f64_copysign(ang, y);
    }
    if x == 0.0 {
        return f64_copysign(PIO2_HI, y);
    }
    if y == 0.0 {
        return if x.is_sign_negative() {
            f64_copysign(PI_HI, y)
        } else {
            y
        };
    }
    if x.is_infinite() {
        return if x < 0.0 {
            f64_copysign(PI_HI, y)
        } else {
            f64_copysign(0.0, y)
        };
    }
    if y.is_infinite() {
        return f64_copysign(PIO2_HI, y);
    }

    let ediff = ilogb(y) - ilogb(x);
    if ediff > 60 {
        return f64_copysign(PIO2_HI, y) + f64_copysign(PIO2_LO, y);
    }
    if ediff < -60 {
        return if x > 0.0 {
            let q = y / x;
            if q == 0.0 {
                fp_underflow_f64(y.is_sign_negative())
            } else if f64_abs(q) < p2(-200) {
                tiny_step(q, q > 0.0)
            } else {
                q - q * (q * q * (1.0 / 3.0))
            }
        } else {
            f64_copysign(PI_HI, y) - f64_copysign(PI_LO, y)
        };
    }
    let z = atan(f64_abs(y / x));
    if x > 0.0 {
        f64_copysign(z, y)
    } else {
        f64_copysign(PI_HI - (z - PI_LO), y)
    }
}

#[inline]
fn asin_acos_r(z: f64) -> f64 {
    const P0: f64 = f64::from_bits(0x3fc5_5555_5555_5549);
    const P1: f64 = f64::from_bits(0xbfd4_d612_03eb_6f7d);
    const P2: f64 = f64::from_bits(0x3fc9_c155_0e88_4455);
    const P3: f64 = f64::from_bits(0xbfa4_8228_b568_8f3b);
    const P4: f64 = f64::from_bits(0x3f49_efe0_7501_b288);
    const P5: f64 = f64::from_bits(0x3f02_3de1_0dfd_f709);
    const Q1: f64 = f64::from_bits(0xc003_3a27_1c8a_2d4b);
    const Q2: f64 = f64::from_bits(0x4000_2ae5_9c59_8ac8);
    const Q3: f64 = f64::from_bits(0xbfe6_066c_1b8d_0159);
    const Q4: f64 = f64::from_bits(0x3fb3_b8c5_b12e_9282);
    let p = z * (P0 + z * (P1 + z * (P2 + z * (P3 + z * (P4 + z * P5)))));
    let q = 1.0 + z * (Q1 + z * (Q2 + z * (Q3 + z * Q4)));
    p / q
}

/// Inverse sine (`asin`).
pub fn asin(x: c_double) -> c_double {
    let ax = f64_abs(x);
    if x.is_nan() {
        return x + x;
    }
    if ax > 1.0 {
        return fp_invalid_f64(x);
    }
    if ax == 1.0 {
        return f64_copysign(PIO2_HI, x) + f64_copysign(PIO2_LO, x);
    }
    if ax < 0.25 {
        if ax < p2(-27) {
            if x == 0.0 {
                return x;
            }
            return tiny_step(x, x < 0.0);
        }
        let z = ax * ax;
        return f64_copysign(ax + ax * asin_acos_r(z), x);
    }
    fp128_to_f64_checked(crate::mathl::asin(crate::mathl::Fp128::from_f64(x)))
}

/// Inverse cosine (`acos`).
pub fn acos(x: c_double) -> c_double {
    let ax = f64_abs(x);
    if x.is_nan() {
        return x + x;
    }
    if ax > 1.0 {
        return fp_invalid_f64(x);
    }
    if x == 1.0 {
        return 0.0;
    }
    if x == -1.0 {
        return PI_HI + PI_LO;
    }
    if ax < 0.5 {
        if ax < p2(-57) {
            return PIO2_HI + PIO2_LO;
        }
        let z = x * x;
        let p = asin_acos_r(z);
        let r = x * p;
        let q = PIO2_LO - r;
        return PIO2_HI - (x - q);
    }
    let w = 1.0 - ax;
    let z = w * 0.5;
    let p = asin_acos_r(z);
    let s = f64_sqrt(z);
    if x < 0.0 {
        let w2 = p * s - PIO2_LO;
        let q = PIO2_HI - (s + w2);
        return 2.0 * q;
    }
    let df = f64::from_bits(s.to_bits() & 0xffff_ffff_0000_0000);
    let c = (z - df * df) / (s + df);
    let w2 = p * s + c;
    2.0 * (df + w2)
}

#[inline]
const fn f64_is_odd_int(y: f64) -> bool {
    let ab = y.to_bits() & !(1u64 << 63);
    let exp = ((ab >> 52) as i32) - 1023;
    if exp < 0 || exp >= 53 {
        return false;
    }
    let mant = (1u64 << 52) | (ab & ((1u64 << 52) - 1));
    let bit = 1u64 << (52 - exp as u32);
    (mant & bit) != 0 && (mant & (bit - 1)) == 0
}

#[inline]
pub(crate) fn fp128_to_f64_checked(r: crate::mathl::Fp128) -> f64 {
    match r.kind {
        crate::mathl::Kind::Nan => fp_invalid_f64(0.0),
        crate::mathl::Kind::Inf => fp_overflow_f64(r.neg),
        crate::mathl::Kind::Zero => {
            if r.neg {
                -0.0
            } else {
                0.0
            }
        }
        crate::mathl::Kind::Normal => {
            if r.exp >= 1024 {
                return fp_overflow_f64(r.neg);
            }
            if r.exp < -1075 {
                return fp_underflow_f64(r.neg);
            }
            let out = r.to_f64();
            if !out.is_finite() {
                return fp_overflow_f64(r.neg);
            }
            if r.exp < -1022 {
                let shift = (-1022 - r.exp) as u32;
                let dropped = (r.mant & ((1u128 << shift) - 1)) != 0;
                let rem = ((r.mant >> shift) & ((1u128 << 74) - 1)) != 0;
                if dropped || rem {
                    let _ = fp_underflow_f64(r.neg);
                }
                return out;
            }
            if (r.mant & ((1u128 << 74) - 1)) != 0 {
                raise_inexact_f64();
            }
            out
        }
    }
}

/// Narrow an `Fp128` result to `f64` for IEC 60559 narrowing ops (`daddl`, …).
///
/// Unlike [`fp128_to_f64_checked`], a quiet NaN result does not raise `FE_INVALID`
/// (signaling NaNs must already have been handled by the caller).
///
/// `extra_sticky` is set when a prior exact infinite-precision operation discarded
/// a nonzero term that does not affect the binary128 encoding of `r` but must
/// still participate in the binary64 round (and its underflow/inexact flags).
#[inline]
pub fn fp128_narrow_f64(r: crate::mathl::Fp128) -> f64 {
    fp128_narrow_f64_sticky(r, false)
}

/// Like [`fp128_narrow_f64`], with an extra sticky bit from a discarded addend.
#[inline]
pub fn fp128_narrow_f64_sticky(r: crate::mathl::Fp128, extra_sticky: bool) -> f64 {
    fp128_narrow_f64_mode(r, extra_sticky, RoundMode::ToNearest)
}

/// Narrow `Fp128` to `f64` under `mode`, with optional extra sticky.
#[inline]
pub fn fp128_narrow_f64_mode(r: crate::mathl::Fp128, extra_sticky: bool, mode: RoundMode) -> f64 {
    match r.kind {
        crate::mathl::Kind::Nan => {
            if r.neg {
                f64::from_bits(0xfff8_0000_0000_0000)
            } else {
                f64::from_bits(0x7ff8_0000_0000_0000)
            }
        }
        crate::mathl::Kind::Inf => {
            if r.neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        }
        crate::mathl::Kind::Zero => signed_zero_f64(r.neg, mode),
        crate::mathl::Kind::Normal => {
            let mut mant = r.mant;
            if extra_sticky {
                mant |= 1;
            }
            // `mant` is normalized with MSB at bit 126; that bit weighs `2^exp`.
            let o = crate::fpconv::round_binary(
                r.neg,
                mant,
                i64::from(r.exp - 126),
                extra_sticky,
                &crate::fpconv::F64,
                mode,
            );
            if o.overflow {
                match o.value {
                    crate::fpconv::Value::Inf => {
                        // True overflow to ±∞: `FE_OVERFLOW` + `ERANGE`.
                        return fp_overflow_f64(r.neg);
                    }
                    crate::fpconv::Value::Finite { sig, exp2 } => {
                        // Directed saturation to ±max: `FE_OVERFLOW` without
                        // changing errno (glibc `tgamma_downward` tinies).
                        raise_overflow_inexact_f64_no_errno(r.neg);
                        let mag = scalbn(sig as u64 as f64, exp2);
                        return if o.neg { -mag } else { mag };
                    }
                    crate::fpconv::Value::Zero => {
                        return fp_overflow_f64(r.neg);
                    }
                }
            }
            let mag = match o.value {
                crate::fpconv::Value::Zero => {
                    return {
                        if o.underflow {
                            let _ = fp_underflow_f64(o.neg);
                            crate::errno::set_errno(crate::errno::ERANGE);
                        } else if o.inexact {
                            raise_inexact_f64();
                        }
                        signed_zero_f64(o.neg, mode)
                    };
                }
                crate::fpconv::Value::Inf => f64::INFINITY,
                crate::fpconv::Value::Finite { sig, exp2 } => {
                    if sig == 0 {
                        0.0
                    } else {
                        // `sig` fits in 53 bits for binary64; cast via `u64` so the
                        // archive never pulls `__floatuntidf` (u128 → f64).
                        scalbn(sig as u64 as f64, exp2)
                    }
                }
            };
            let out = if o.neg { -mag } else { mag };
            if o.underflow {
                let _ = fp_underflow_f64(r.neg);
                crate::errno::set_errno(crate::errno::ERANGE);
            } else if o.inexact {
                raise_inexact_f64();
            }
            out
        }
    }
}

/// IEEE signed zero from a signedness flag.
///
/// Rounding mode must not rewrite an exact `+0` (e.g. `(+0)+(+0)` under
/// `FE_DOWNWARD`) into `-0`. Sign flips for inexact underflow belong in the
/// conversion that produced `neg`, not here.
#[inline]
fn signed_zero_f64(neg: bool, _mode: RoundMode) -> f64 {
    if neg { -0.0 } else { 0.0 }
}

/// Narrow an `Fp128` result to `f32` for IEC 60559 narrowing ops (`faddl`, …).
#[inline]
pub fn fp128_narrow_f32(r: crate::mathl::Fp128) -> f32 {
    fp128_narrow_f32_mode(r, false, RoundMode::ToNearest)
}

/// Narrow `Fp128` to `f32` under `mode`, with optional extra sticky.
#[inline]
pub fn fp128_narrow_f32_mode(r: crate::mathl::Fp128, extra_sticky: bool, mode: RoundMode) -> f32 {
    match r.kind {
        crate::mathl::Kind::Nan => {
            if r.neg {
                f32::from_bits(0xffc0_0000)
            } else {
                f32::from_bits(0x7fc0_0000)
            }
        }
        crate::mathl::Kind::Inf => {
            if r.neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            }
        }
        crate::mathl::Kind::Zero => signed_zero_f32(r.neg),
        crate::mathl::Kind::Normal => {
            let mut mant = r.mant;
            if extra_sticky {
                mant |= 1;
            }
            let o = crate::fpconv::round_binary(
                r.neg,
                mant,
                i64::from(r.exp - 126),
                extra_sticky,
                &crate::fpconv::F32,
                mode,
            );
            if o.overflow {
                crate::errno::set_errno(crate::errno::ERANGE);
                return fp_overflow_f32(r.neg);
            }
            let mag = match o.value {
                crate::fpconv::Value::Zero => {
                    return {
                        if o.underflow {
                            let _ = fp_underflow_f32(o.neg);
                            crate::errno::set_errno(crate::errno::ERANGE);
                        } else if o.inexact {
                            raise_inexact_f32();
                        }
                        signed_zero_f32(o.neg)
                    };
                }
                crate::fpconv::Value::Inf => f32::INFINITY,
                crate::fpconv::Value::Finite { sig, exp2 } => {
                    if sig == 0 {
                        0.0
                    } else {
                        // `sig` fits in 24 bits for binary32; cast via `u32` so the
                        // archive never pulls `__floatuntisf` (u128 → f32).
                        scalbnf(sig as u32 as f32, exp2)
                    }
                }
            };
            let out = if o.neg { -mag } else { mag };
            if o.underflow {
                let _ = fp_underflow_f32(r.neg);
                crate::errno::set_errno(crate::errno::ERANGE);
            } else if o.inexact {
                raise_inexact_f32();
            }
            out
        }
    }
}

#[inline]
fn signed_zero_f32(neg: bool) -> f32 {
    if neg { -0.0 } else { 0.0 }
}

#[inline]
fn exp_parts(x: c_double) -> (f64, c_int) {
    const LN2_HI: f64 = 6.931_471_803_691_238e-1;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const P1: f64 = 1.666_666_666_666_660_2e-1;
    const P2: f64 = -2.777_777_777_701_559_3e-3;
    const P3: f64 = 6.613_756_321_437_934e-5;
    const P4: f64 = -1.653_390_220_546_525_2e-6;
    const P5: f64 = 4.138_136_797_057_238_5e-8;

    let k = f64_round_even(x * LOG2_E) as c_int;
    let kf = f64::from(k);
    let hi = x - kf * LN2_HI;
    let lo = kf * LN2_LO;
    let r = hi - lo;
    let t = r * r;
    let c = r - t * (P1 + t * (P2 + t * (P3 + t * (P4 + t * P5))));
    let y = 1.0 - ((lo - (r * c) / (2.0 - c)) - hi);
    (y, k)
}

/// Base-e exponential (`exp`).
pub fn exp(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x > 709.782_712_893_384 {
        return if x.is_infinite() {
            x
        } else {
            fp_overflow_f64(false)
        };
    }
    if x < -745.133_219_101_941_2 {
        return if x.is_infinite() {
            0.0
        } else {
            fp_underflow_f64(false)
        };
    }
    if x == 0.0 {
        return 1.0;
    }
    if f64_abs(x) < p2(-54) {
        return 1.0 + x;
    }
    let (y, k) = exp_parts(x);
    let res = scalbn(y, k);
    if !res.is_finite() {
        return fp_overflow_f64(false);
    }
    if res == 0.0 || f64_abs(res) < f64::MIN_POSITIVE {
        let _ = fp_underflow_f64(false);
    }
    res
}

/// Base-2 exponential (`exp2`).
pub fn exp2(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x >= 1024.0 {
        return if x.is_infinite() {
            x
        } else {
            fp_overflow_f64(false)
        };
    }
    if x <= -1075.0 {
        return if x.is_infinite() {
            0.0
        } else {
            fp_underflow_f64(false)
        };
    }
    if x == 0.0 {
        return 1.0;
    }
    // Avoid spurious FE_UNDERFLOW from `(x - k) * LN_2` / `exp(r)` when `|x|` is
    // so small that `2^x` rounds to a normal value near 1 (glibc e_exp2.c).
    if f64_abs(x) < p2(-54) {
        return 1.0 + x;
    }
    let k = f64_round_even(x);
    let r = (x - k) * LN_2;
    let res = scalbn(if r == 0.0 { 1.0 } else { exp(r) }, k as c_int);
    if !res.is_finite() {
        return fp_overflow_f64(false);
    }
    if r != 0.0 && (res == 0.0 || f64_abs(res) < f64::MIN_POSITIVE) {
        let _ = fp_underflow_f64(false);
    }
    res
}

/// Base-10 exponential (`exp10` / `pow10`).
pub fn exp10(x: c_double) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return if x > 0.0 { x } else { 0.0 };
    }
    if x == 0.0 {
        return 1.0;
    }
    let fx = crate::mathl::Fp128::from_f64(x);
    let r = crate::mathl::exp10(fx);
    if r.kind == crate::mathl::Kind::Zero {
        return fp_underflow_f64(false);
    }
    if x > 0.0 && f64_trunc(x) == x && x <= 22.0 {
        return r.to_f64();
    }
    fp128_to_f64_checked(r)
}

/// `exp(x) - 1` (fdlibm rational reduction over `[-ln2/2, ln2/2]`).
pub fn expm1(x: c_double) -> c_double {
    const LN2_HI: f64 = 6.931_471_803_691_238e-1;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const Q1: f64 = -3.333_333_333_333_313e-2;
    const Q2: f64 = 1.587_301_587_254_814_6e-3;
    const Q3: f64 = -7.936_507_578_674_88e-5;
    const Q4: f64 = 4.008_217_827_329_362e-6;
    const Q5: f64 = -2.010_992_181_836_273_7e-7;

    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    if x.is_infinite() {
        return if x > 0.0 { x } else { -1.0 };
    }
    if x > 709.782_712_893_384 {
        return fp_overflow_f64(false);
    }
    if x < -56.0 * LN_2 {
        return -1.0 + core::hint::black_box(p2(-60));
    }
    let ax = f64_abs(x);
    if ax < 0.5 * LN_2 {
        if ax < p2(-54) {
            if ax < p2(-200) {
                return tiny_step(x, false);
            }
            return x + 0.5 * x * x;
        }
        let hfx = 0.5 * x;
        let hxs = x * hfx;
        let r1 = 1.0 + hxs * (Q1 + hxs * (Q2 + hxs * (Q3 + hxs * (Q4 + hxs * Q5))));
        let t = 3.0 - r1 * hfx;
        let e = hxs * ((r1 - t) / (6.0 - x * t));
        return x - (x * e - hxs);
    }
    let k = f64_round_even(x * LOG2_E) as c_int;
    let kf = f64::from(k);
    let hi = x - kf * LN2_HI;
    let lo = kf * LN2_LO;
    let r = hi - lo;
    let hfx = 0.5 * r;
    let hxs = r * hfx;
    let r1 = 1.0 + hxs * (Q1 + hxs * (Q2 + hxs * (Q3 + hxs * (Q4 + hxs * Q5))));
    let t = 3.0 - r1 * hfx;
    let e_term = hxs * ((r1 - t) / (6.0 - r * t));
    let c = (hi - r) - lo;
    let e = (r * e_term - c) - hxs;
    if k == 0 {
        return r - e;
    }
    if k == -1 {
        return 0.5 * ((r - e) - 1.0);
    }
    if k < -1 {
        return scalbn(1.0 + (r - e), k) - 1.0;
    }
    if k == 1 {
        if r < -0.25 {
            return -2.0 * (e - (r + 0.5));
        }
        return 1.0 + 2.0 * (r - e);
    }
    if k <= 53 {
        let twopm = f64::from_bits(((1023 - k) as u64) << 52);
        return scalbn((1.0 - twopm) - (e - r), k);
    }
    let res = scalbn(1.0 - (e - r), k);
    if !res.is_finite() {
        return fp_overflow_f64(false);
    }
    res - 1.0
}

/// Natural logarithm (`log`).
pub fn log(x: c_double) -> c_double {
    const LN2_HI: f64 = 6.931_471_803_691_238e-1;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const LG1: f64 = 6.666_666_666_666_735e-1;
    const LG2: f64 = 3.999_999_999_940_942e-1;
    const LG3: f64 = 2.857_142_874_366_239e-1;
    const LG4: f64 = 2.222_219_843_214_978_4e-1;
    const LG5: f64 = 1.818_357_216_161_805e-1;
    const LG6: f64 = 1.531_383_769_920_937_3e-1;
    const LG7: f64 = 1.479_819_860_511_658_6e-1;

    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return fp_divbyzero_f64(true);
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    if x.is_infinite() {
        return x;
    }
    let mut bits = x.to_bits();
    let e = (bits >> 52) as i32;
    let mut k: c_int = if e == 0 {
        let lz = (bits.leading_zeros() as i32) - 11;
        bits <<= lz as u32;
        -1022 - lz
    } else {
        e - 1023
    };
    let mut f = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    if f > core::f64::consts::SQRT_2 {
        f *= 0.5;
        k += 1;
    }
    f -= 1.0;
    if f == 0.0 {
        if k == 0 {
            return 0.0;
        }
        let dk = f64::from(k);
        return dk * LN2_HI + dk * LN2_LO;
    }
    let s = f / (2.0 + f);
    let z = s * s;
    let w = z * z;
    let t1 = w * (LG2 + w * (LG4 + w * LG6));
    let t2 = z * (LG1 + w * (LG3 + w * (LG5 + w * LG7)));
    let r = t2 + t1;
    let hfsq = 0.5 * f * f;
    let dk = f64::from(k);
    dk * LN2_HI - ((hfsq - (s * (hfsq + r) + dk * LN2_LO)) - f)
}

/// Base-2 logarithm (`log2`).
///
/// `frexp` alone cancels when the mantissa sits just above `0.5` (result near
/// an integer). Scale into `[1/√2, √2)` like [`log`] before multiplying by
/// `log2(e)`.
pub fn log2(x: c_double) -> c_double {
    if !x.is_finite() || x <= 0.0 {
        return log(x);
    }
    let (mut m, mut exp_part) = frexp_pair(x);
    if m < core::f64::consts::FRAC_1_SQRT_2 {
        m *= 2.0;
        exp_part -= 1;
    }
    if m == 1.0 {
        return f64::from(exp_part);
    }
    log(m) * LOG2_E + f64::from(exp_part)
}

/// Base-10 logarithm (`log10`).
pub fn log10(x: c_double) -> c_double {
    if !x.is_finite() || x <= 0.0 {
        return log(x);
    }
    let fx = crate::mathl::Fp128::from_f64(x);
    let r = crate::mathl::log10(fx);
    if crate::mathl::cmp(r, crate::mathl::trunc(r)) == Some(core::cmp::Ordering::Equal) {
        return r.to_f64();
    }
    let out = r.to_f64();
    raise_inexact_f64();
    out
}

/// `log(1 + x)` (fdlibm range reduction avoiding small-`x` cancellation).
pub fn log1p(x: c_double) -> c_double {
    const LP1: f64 = 6.666_666_666_666_735e-1;
    const LP2: f64 = 3.999_999_999_940_942e-1;
    const LP3: f64 = 2.857_142_874_366_239e-1;
    const LP4: f64 = 2.222_219_843_214_978_4e-1;
    const LP5: f64 = 1.818_357_216_161_805e-1;
    const LP6: f64 = 1.531_383_769_920_937_3e-1;
    const LP7: f64 = 1.479_819_860_511_658_6e-1;

    if x.is_nan() {
        return if is_signaling_f64(x) {
            fp_invalid_f64(x)
        } else {
            x
        };
    }
    if x == 0.0 {
        return x;
    }
    if x < -1.0 {
        return fp_invalid_f64(x);
    }
    if x == -1.0 {
        return fp_divbyzero_f64(true);
    }
    if x.is_infinite() {
        return x;
    }
    let ax = f64_abs(x);
    if ax < p2(-54) {
        if ax < p2(-200) {
            return tiny_step(x, true);
        }
        return x - 0.5 * x * x;
    }
    if (-0.2929..=0.4142).contains(&x) {
        let f = x;
        let s = f / (2.0 + f);
        let z = s * s;
        let w = z * z;
        let t1 = w * (LP2 + w * (LP4 + w * LP6));
        let t2 = z * (LP1 + w * (LP3 + w * (LP5 + w * LP7)));
        let r = t2 + t1;
        let hfsq = 0.5 * f * f;
        return f - (hfsq - s * (hfsq + r));
    }
    // `1 + x` overflows near `DBL_MAX` and equals `x` for `|x| >= 2^53`; use `log(x)`.
    if x >= p2(53) {
        return log(x);
    }
    let u = 1.0 + x;
    let c = if x >= 1.0 {
        1.0 - (u - x)
    } else {
        x - (u - 1.0)
    };
    log(u) + c / u
}

/// Power `x^y` (`pow`).
pub fn pow(x: c_double, y: c_double) -> c_double {
    if y == 0.0 || x == 1.0 {
        return 1.0;
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == -1.0 && y.is_infinite() {
        return 1.0;
    }
    let y_is_int = y.is_finite() && f64_trunc(y) == y;
    let y_is_odd = y_is_int && f64_is_odd_int(y);
    if y.is_infinite() {
        let ax = f64_abs(x);
        return if (ax > 1.0) == (y > 0.0) {
            f64::INFINITY
        } else {
            0.0
        };
    }
    if x == 0.0 {
        if y < 0.0 {
            return fp_divbyzero_f64(y_is_odd && x.is_sign_negative());
        }
        return if y_is_odd { x } else { 0.0 };
    }
    if x.is_infinite() {
        let neg_res = x < 0.0 && y_is_odd;
        let mag = if y > 0.0 { f64::INFINITY } else { 0.0 };
        return if neg_res { -mag } else { mag };
    }
    if x < 0.0 && !y_is_int {
        return fp_invalid_f64(x);
    }
    let ax = f64_abs(x);
    let neg_res = x < 0.0 && y_is_odd;
    let (_, kx_norm, ma) = decode_f64_norm(ax);
    if (ma & ((1u64 << 52) - 1)) == 0 && y_is_int {
        let kx = i64::from(kx_norm);
        if kx == 0 {
            return if neg_res { -1.0 } else { 1.0 };
        }
        if f64_abs(y) < 1e8 {
            let p = kx.saturating_mul(y as i64);
            if p >= 1024 {
                return fp_overflow_f64(neg_res);
            }
            if p <= -1075 {
                return fp_underflow_f64(neg_res);
            }
            return scalbn(if neg_res { -1.0 } else { 1.0 }, p as c_int);
        }
    }
    let r = crate::mathl::pow(
        crate::mathl::Fp128::from_f64(ax),
        crate::mathl::Fp128::from_f64(y),
    );
    if r.kind == crate::mathl::Kind::Zero {
        return fp_underflow_f64(neg_res);
    }
    fp128_to_f64_checked(if neg_res { r.neg() } else { r })
}

/// Hyperbolic sine (`sinh`) in round-to-nearest.
pub fn sinh(x: c_double) -> c_double {
    sinh_mode(x, RoundMode::ToNearest)
}

/// Hyperbolic sine under `mode` (final binary64 rounding).
pub fn sinh_mode(x: c_double, mode: RoundMode) -> c_double {
    let ax = f64_abs(x);
    if ax.is_nan() {
        // Quiet sNaN (glibc returns qNaN + FE_INVALID).
        return x + x;
    }
    if ax.is_infinite() {
        return x;
    }
    if ax < p2(-27) {
        if x == 0.0 {
            return x;
        }
        if ax < p2(-200) {
            return tiny_step(x, x < 0.0);
        }
        return x + x * (x * x * (1.0 / 6.0));
    }
    // Binary128 through the overflow boundary; narrow with `mode` so directed
    // near-overflow vectors (glibc `max.ulp = 0`) stay exact.
    if ax <= 710.475_860_073_943_9 {
        let r = fp128_narrow_f64_mode(
            crate::mathl::sinh(crate::mathl::Fp128::from_f64(x)),
            false,
            mode,
        );
        if !r.is_finite() {
            return fp_overflow_f64(x < 0.0);
        }
        return r;
    }
    fp_overflow_f64(x < 0.0)
}

/// Hyperbolic cosine (`cosh`) in round-to-nearest.
pub fn cosh(x: c_double) -> c_double {
    cosh_mode(x, RoundMode::ToNearest)
}

/// Hyperbolic cosine under `mode` (final binary64 rounding).
pub fn cosh_mode(x: c_double, mode: RoundMode) -> c_double {
    let ax = f64_abs(x);
    if ax.is_nan() {
        return x + x;
    }
    if ax.is_infinite() {
        return ax;
    }
    if ax < p2(-27) {
        if ax == 0.0 {
            return 1.0;
        }
        return 1.0 + core::hint::black_box(p2(-60));
    }
    if ax <= 710.475_860_073_943_9 {
        let r = fp128_narrow_f64_mode(
            crate::mathl::cosh(crate::mathl::Fp128::from_f64(x)),
            false,
            mode,
        );
        if !r.is_finite() {
            return fp_overflow_f64(false);
        }
        return r;
    }
    fp_overflow_f64(false)
}

/// Hyperbolic tangent (`tanh`).
pub fn tanh(x: c_double) -> c_double {
    tanh_mode(x, RoundMode::ToNearest)
}

/// Hyperbolic tangent under `mode` (binary128 mid-range + mode-aware narrow).
pub fn tanh_mode(x: c_double, mode: RoundMode) -> c_double {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    let ax = f64_abs(x);
    // `|tanh(x)| < |x|`; once `x³/3` is lost against `x`, directed modes must
    // still step one ULP toward zero (glibc `tanh_downward(0x1p-100)`).
    if ax < p2(-53) {
        let keep_x = matches!(
            (mode, x > 0.0),
            (RoundMode::ToNearest, _)
                | (RoundMode::Upward, true)
                | (RoundMode::Downward, false)
        );
        if keep_x {
            if ax < f64::MIN_POSITIVE {
                let _ = fp_underflow_f64(x < 0.0);
            } else {
                raise_inexact_f64();
            }
            return x;
        }
        return tiny_step(x, x > 0.0);
    }
    if ax < p2(-27) {
        let xf = crate::mathl::Fp128::from_f64(x);
        let x3 = crate::mathl::mul(crate::mathl::mul(xf, xf), xf);
        let r = crate::mathl::sub(xf, crate::mathl::div(x3, crate::mathl::Fp128::from_i64(3)));
        return fp128_narrow_f64_mode(r, true, mode);
    }
    if ax > 22.0 {
        let one = f64_copysign(1.0, x);
        if ax.is_infinite() {
            return one;
        }
        return one - f64_copysign(core::hint::black_box(p2(-60)), x);
    }
    fp128_narrow_f64_mode(
        crate::mathl::tanh(crate::mathl::Fp128::from_f64(x)),
        false,
        mode,
    )
}

/// Euclidean norm `sqrt(x^2 + y^2)` (`hypot`).
pub fn hypot(x: c_double, y: c_double) -> c_double {
    // Annex F: `hypot(±Inf, sNaN)` is qNaN + invalid; quiet NaN with Inf stays Inf.
    if is_signaling_f64(x) || is_signaling_f64(y) {
        let nan = if x.is_nan() { x } else { y };
        return fp_invalid_f64(nan);
    }
    if x.is_infinite() || y.is_infinite() {
        return f64::INFINITY;
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    let mut a = f64_abs(x);
    let mut b = f64_abs(y);
    if a < b {
        core::mem::swap(&mut a, &mut b);
    }
    if b == 0.0 {
        return a;
    }
    let (_, ea, ma) = decode_f64_norm(a);
    let (_, eb, mb) = decode_f64_norm(b);
    let d = ea - eb;
    if d > 60 {
        if a == f64::MAX {
            return a + core::hint::black_box(p2(960));
        }
        return tiny_step(a, false);
    }

    let ma2 = u128::from(ma) * u128::from(ma);
    let mb2 = u128::from(mb) * u128::from(mb);
    let s = 2 * d - 20;
    let (mb2_scaled, rem_mb) = if s <= 0 {
        (mb2 << ((-s) as u32), false)
    } else {
        let su = s as u32;
        (mb2 >> su, (mb2 & ((1u128 << su) - 1)) != 0)
    };
    let sum = (ma2 << 20) + mb2_scaled;
    let q = isqrt_u128(sum);
    let gt = q * q < sum || rem_mb;

    let (mut e_res, mut drop) = if q >= (1u128 << 63) {
        (ea + 1, 11u32)
    } else {
        (ea, 10u32)
    };
    if e_res < -1022 {
        drop += (-1022 - e_res) as u32;
        e_res = -1023;
    }
    let rem = q & ((1u128 << drop) - 1);
    let half = 1u128 << (drop - 1);
    let mut mant = (q >> drop) as u64;
    let inexact = rem != 0 || gt;
    if inexact {
        let probe_b = if (mant & 1) != 0 { 1.0 + p2(-52) } else { 1.0 };
        let probe_d = if rem > half || (rem == half && gt) {
            3.0 * p2(-54)
        } else if rem == half {
            p2(-53)
        } else {
            p2(-54)
        };
        if (core::hint::black_box(probe_b) + core::hint::black_box(probe_d)) > probe_b {
            mant += 1;
            if e_res == -1023 {
                if mant >= (1u64 << 52) {
                    e_res = -1022;
                }
            } else if mant >= (1u64 << 53) {
                mant >>= 1;
                e_res += 1;
            }
        }
    }
    if e_res >= 1024 {
        return fp_overflow_f64(false);
    }
    if e_res == -1023 {
        if inexact {
            let _ = fp_underflow_f64(false);
        }
        return f64::from_bits(mant);
    }
    f64::from_bits((((1023 + e_res) as u64) << 52) | (mant & ((1u64 << 52) - 1)))
}

/// Legacy POSIX `scalb(x, fn)` (`x * 2^fn`).
pub fn f64_scalb(x: c_double, fn_val: c_double) -> c_double {
    if x.is_nan() || fn_val.is_nan() {
        return x + fn_val;
    }
    if !fn_val.is_finite() {
        if fn_val > 0.0 {
            return if x == 0.0 {
                crate::errno::set_errno(crate::errno::EDOM);
                fp_invalid_f64(x)
            } else {
                f64_copysign(f64::INFINITY, x)
            };
        }
        return if x.is_infinite() {
            crate::errno::set_errno(crate::errno::EDOM);
            fp_invalid_f64(x)
        } else {
            f64_copysign(0.0, x)
        };
    }
    if f64_trunc(fn_val) != fn_val {
        crate::errno::set_errno(crate::errno::EDOM);
        raise_inexact_f64();
        return fp_invalid_f64(0.0);
    }
    if fn_val > 65000.0 {
        return if x == 0.0 || x.is_infinite() {
            x
        } else {
            fp_overflow_f64(x < 0.0)
        };
    }
    if fn_val < -65000.0 {
        return if x == 0.0 || x.is_infinite() {
            x
        } else {
            fp_underflow_f64(x < 0.0)
        };
    }
    scalbn(x, fn_val as c_int)
}

/// Legacy POSIX `scalbf(x, fn)` (`x * 2^fn`).
pub fn f32_scalb(x: f32, fn_val: f32) -> f32 {
    if x.is_nan() || fn_val.is_nan() {
        return x + fn_val;
    }
    if !fn_val.is_finite() {
        if fn_val > 0.0 {
            return if x == 0.0 {
                crate::errno::set_errno(crate::errno::EDOM);
                fp_invalid_f32(x)
            } else {
                f32_copysign(f32::INFINITY, x)
            };
        }
        return if x.is_infinite() {
            crate::errno::set_errno(crate::errno::EDOM);
            fp_invalid_f32(x)
        } else {
            f32_copysign(0.0, x)
        };
    }
    if f32_trunc(fn_val) != fn_val {
        crate::errno::set_errno(crate::errno::EDOM);
        raise_inexact_f32();
        return fp_invalid_f32(0.0);
    }
    if fn_val > 65000.0 {
        return if x == 0.0 || x.is_infinite() {
            x
        } else {
            fp_overflow_f32(x < 0.0)
        };
    }
    if fn_val < -65000.0 {
        return if x == 0.0 || x.is_infinite() {
            x
        } else {
            fp_underflow_f32(x < 0.0)
        };
    }
    scalbnf(x, fn_val as c_int)
}

/// IEEE binary128 `copysignl` on raw 128-bit representation.
#[inline]
pub const fn copysignl_f128_bits(bx: u128, by: u128) -> u128 {
    (bx & !(1u128 << 127)) | (by & (1u128 << 127))
}

/// IEEE binary128 `fabsl` on raw 128-bit representation.
#[inline]
pub const fn fabsl_f128_bits(bx: u128) -> u128 {
    bx & !(1u128 << 127)
}

/// IEEE binary128 `scalbnl` on raw 128-bit representation.
pub const fn scalbnl_f128_bits(bits: u128, n: c_int) -> u128 {
    let sign = bits & (1u128 << 127);
    let abs_bits = bits & !(1u128 << 127);
    let exp = (abs_bits >> 112) as i32;
    if abs_bits == 0 || exp == 0x7fff {
        return bits;
    }
    let mut mant = abs_bits & ((1u128 << 112) - 1);
    let mut e = if exp == 0 {
        let lead = mant.leading_zeros() as i32 - 15;
        mant <<= lead as u32;
        mant &= (1u128 << 112) - 1;
        1 - 16383 - lead
    } else {
        exp - 16383
    };
    e += n;
    if e >= 16384 {
        return sign | (0x7fffu128 << 112);
    }
    if e < -16382 {
        let shift = (-16382 - e) as u32;
        if shift >= 113 {
            return sign;
        }
        let full = (1u128 << 112) | mant;
        return sign | (full >> shift);
    }
    sign | (((e + 16383) as u128) << 112) | mant
}

/// Rounding mode selector matching `<fenv.h>` modes independently of target flag bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundMode {
    /// Round to nearest, ties to even.
    ToNearest,
    /// Round toward `-infinity`.
    Downward,
    /// Round toward `+infinity`.
    Upward,
    /// Round toward zero.
    TowardZero,
}

/// Absolute value of `f32` (`fabsf`).
#[inline]
pub const fn f32_abs(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & !(1u32 << 31))
}

/// Truncates `f32` toward zero (`truncf`).
#[inline]
pub const fn f32_trunc(x: f32) -> f32 {
    let bits = x.to_bits();
    let sign = bits & (1u32 << 31);
    let exp = (((bits >> 23) & 0xff) as i32) - 127;
    if exp < 0 {
        return f32::from_bits(sign);
    }
    if exp >= 23 {
        return x;
    }
    let mask = !((1u32 << (23 - exp as u32)) - 1);
    f32::from_bits(bits & mask)
}

/// Round `f32` to nearest, ties to even (`roundevenf`).
#[inline]
pub const fn f32_round_even(x: f32) -> f32 {
    let bits = x.to_bits();
    let sign = bits & (1u32 << 31);
    let abs_bits = bits & !(1u32 << 31);
    let exp = (((abs_bits >> 23) & 0xff) as i32) - 127;
    if exp >= 23 {
        return x;
    }
    if exp < -1 {
        return f32::from_bits(sign);
    }
    if exp == -1 {
        let frac = abs_bits & ((1u32 << 23) - 1);
        return if frac == 0 {
            f32::from_bits(sign)
        } else {
            f32::from_bits(sign | (127u32 << 23))
        };
    }
    let frac_bits = (23 - exp) as u32;
    let half = 1u32 << (frac_bits - 1);
    let int_lsb = 1u32 << frac_bits;
    let rem = abs_bits & (int_lsb - 1);
    let mut trunc = abs_bits & !(int_lsb - 1);
    if rem > half || (rem == half && (trunc & int_lsb) != 0) {
        trunc += int_lsb;
    }
    f32::from_bits(sign | trunc)
}

/// Floor of `f64` (`floor`).
#[inline]
pub const fn f64_floor(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = (bits >> 63) != 0;
    let abs_bits = bits & !(1u64 << 63);
    let exp = (((abs_bits >> 52) & 0x7ff) as i32) - 1023;
    if exp >= 52 {
        return x;
    }
    if exp < 0 {
        if abs_bits == 0 {
            return x;
        }
        return if sign { -1.0 } else { 0.0 };
    }
    let frac_mask = (1u64 << (52 - exp as u32)) - 1;
    let rem = abs_bits & frac_mask;
    if rem == 0 {
        return x;
    }
    if !sign {
        return f64::from_bits(bits & !frac_mask);
    }
    let mut i = (bits & !frac_mask) + (1u64 << (52 - exp as u32));
    if (i & !(1u64 << 63)) >= (0x7ffu64 << 52) {
        i = (1u64 << 63) | (0x7ffu64 << 52);
    }
    f64::from_bits(i)
}

/// Floor of `f32` (`floorf`).
#[inline]
pub const fn f32_floor(x: f32) -> f32 {
    let bits = x.to_bits();
    let sign = (bits >> 31) != 0;
    let abs_bits = bits & !(1u32 << 31);
    let exp = (((abs_bits >> 23) & 0xff) as i32) - 127;
    if exp >= 23 {
        return x;
    }
    if exp < 0 {
        if abs_bits == 0 {
            return x;
        }
        return if sign { -1.0 } else { 0.0 };
    }
    let frac_mask = (1u32 << (23 - exp as u32)) - 1;
    let rem = abs_bits & frac_mask;
    if rem == 0 {
        return x;
    }
    if !sign {
        return f32::from_bits(bits & !frac_mask);
    }
    let mut i = (bits & !frac_mask) + (1u32 << (23 - exp as u32));
    if (i & !(1u32 << 31)) >= (0xffu32 << 23) {
        i = (1u32 << 31) | (0xffu32 << 23);
    }
    f32::from_bits(i)
}

/// Ceiling of `f64` (`ceil`).
#[inline]
pub const fn f64_ceil(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = (bits >> 63) != 0;
    let abs_bits = bits & !(1u64 << 63);
    let exp = (((abs_bits >> 52) & 0x7ff) as i32) - 1023;
    if exp >= 52 {
        return x;
    }
    if exp < 0 {
        if abs_bits == 0 {
            return x;
        }
        return if sign { -0.0 } else { 1.0 };
    }
    let frac_mask = (1u64 << (52 - exp as u32)) - 1;
    let rem = abs_bits & frac_mask;
    if rem == 0 {
        return x;
    }
    if sign {
        return f64::from_bits(bits & !frac_mask);
    }
    let i = (bits & !frac_mask) + (1u64 << (52 - exp as u32));
    f64::from_bits(i)
}

/// Ceiling of `f32` (`ceilf`).
#[inline]
pub const fn f32_ceil(x: f32) -> f32 {
    let bits = x.to_bits();
    let sign = (bits >> 31) != 0;
    let abs_bits = bits & !(1u32 << 31);
    let exp = (((abs_bits >> 23) & 0xff) as i32) - 127;
    if exp >= 23 {
        return x;
    }
    if exp < 0 {
        if abs_bits == 0 {
            return x;
        }
        return if sign { -0.0 } else { 1.0 };
    }
    let frac_mask = (1u32 << (23 - exp as u32)) - 1;
    let rem = abs_bits & frac_mask;
    if rem == 0 {
        return x;
    }
    if sign {
        return f32::from_bits(bits & !frac_mask);
    }
    let i = (bits & !frac_mask) + (1u32 << (23 - exp as u32));
    f32::from_bits(i)
}

/// Rounds `f64` to nearest integer, ties away from zero (`round`).
#[inline]
pub const fn f64_round(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let bits = x.to_bits();
    let sign = bits & (1u64 << 63);
    let ax = f64::from_bits(bits & !(1u64 << 63));
    if ax >= 4_503_599_627_370_496.0 {
        return x;
    }
    let t = f64_trunc(ax);
    let r = if ax - t >= 0.5 { t + 1.0 } else { t };
    f64::from_bits(r.to_bits() | sign)
}

/// Rounds `f32` to nearest integer, ties away from zero (`roundf`).
#[inline]
pub const fn f32_round(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let bits = x.to_bits();
    let sign = bits & (1u32 << 31);
    let ax = f32::from_bits(bits & !(1u32 << 31));
    if ax >= 8_388_608.0 {
        return x;
    }
    let t = f32_trunc(ax);
    let r = if ax - t >= 0.5 { t + 1.0 } else { t };
    f32::from_bits(r.to_bits() | sign)
}

/// Rounds `f64` according to `mode` (`rint` / `nearbyint`).
#[inline]
pub const fn f64_rint_mode(x: f64, mode: RoundMode) -> f64 {
    match mode {
        RoundMode::ToNearest => f64_round_even(x),
        RoundMode::Downward => f64_floor(x),
        RoundMode::Upward => f64_ceil(x),
        RoundMode::TowardZero => f64_trunc(x),
    }
}

/// Rounds `f32` according to `mode` (`rintf` / `nearbyintf`).
#[inline]
pub const fn f32_rint_mode(x: f32, mode: RoundMode) -> f32 {
    match mode {
        RoundMode::ToNearest => f32_round_even(x),
        RoundMode::Downward => f32_floor(x),
        RoundMode::Upward => f32_ceil(x),
        RoundMode::TowardZero => f32_trunc(x),
    }
}

/// Converts rounded `f64` to `i64` (`llrint` / `lrint` on 64-bit Linux).
#[inline]
pub const fn f64_to_i64_saturating(x: f64) -> i64 {
    if x.is_nan() {
        return 0;
    }
    if x >= 9_223_372_036_854_775_808.0 {
        return i64::MAX;
    }
    if x < -9_223_372_036_854_775_808.0 {
        return i64::MIN;
    }
    x as i64
}

/// Rounds `f64` using `mode` and converts to `i64`, raising `FE_INVALID` when out of range
/// or non-finite, and `FE_INEXACT` when `x` has a non-zero fractional difference.
#[inline]
pub fn f64_rint_to_i64(x: f64, mode: RoundMode) -> i64 {
    let r = f64_rint_mode(x, mode);
    if r.is_nan() || r >= 9_223_372_036_854_775_808.0 || r < -9_223_372_036_854_775_808.0 {
        raise_invalid();
        return f64_to_i64_saturating(r);
    }
    if r != x {
        raise_inexact_f64();
    }
    r as i64
}

/// Rounds `f32` using `mode` and converts to `i64`, raising `FE_INVALID` / `FE_INEXACT`.
#[inline]
pub fn f32_rint_to_i64(x: f32, mode: RoundMode) -> i64 {
    let r = f32_rint_mode(x, mode);
    if r.is_nan() || r >= 9_223_372_036_854_775_808.0_f32 || r < -9_223_372_036_854_775_808.0_f32 {
        raise_invalid();
        return f64_to_i64_saturating(f64::from(r));
    }
    if r != x {
        raise_inexact_f32();
    }
    r as i64
}

/// Rounds `f64` ties away from zero (`lround`/`llround`) and converts to `i64`,
/// raising `FE_INVALID` when non-finite or out of `i64` range.
#[inline]
pub fn f64_round_to_i64(x: f64) -> i64 {
    let r = f64_round(x);
    if r.is_nan() || r >= 9_223_372_036_854_775_808.0 || r < -9_223_372_036_854_775_808.0 {
        raise_invalid();
        return f64_to_i64_saturating(r);
    }
    r as i64
}

/// Rounds `f32` ties away from zero (`lroundf`/`llroundf`) and converts to `i64`,
/// raising `FE_INVALID` when non-finite or out of `i64` range.
#[inline]
pub fn f32_round_to_i64(x: f32) -> i64 {
    let r = f32_round(x);
    if r.is_nan() || r >= 9_223_372_036_854_775_808.0_f32 || r < -9_223_372_036_854_775_808.0_f32 {
        raise_invalid();
        return f64_to_i64_saturating(f64::from(r));
    }
    r as i64
}

/// Pure IEEE-754 `sqrtf(x)`.
pub fn f32_sqrt(x: f32) -> f32 {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f32(x);
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    let bits = x.to_bits();
    let exp_bits = ((bits >> 23) & 0xff) as i32;
    let frac = bits & ((1u32 << 23) - 1);
    let (mut m, mut e) = if exp_bits == 0 {
        let lz = (frac.leading_zeros() as i32) - 8;
        (frac << (lz as u32), 1 - 127 - lz)
    } else {
        ((1u32 << 23) | frac, exp_bits - 127)
    };
    if (e & 1) != 0 {
        m <<= 1;
        e -= 1;
    }
    let rad = u128::from(m) << 25;
    let q = isqrt_u128(rad);
    let inexact = q * q != rad || (q & 1) != 0;
    let mant = ((q + 1) >> 1) as u32;
    let out_exp = ((e >> 1) + 127) as u32;
    if inexact {
        raise_inexact_f32();
    }
    f32::from_bits((out_exp << 23) | (mant & ((1u32 << 23) - 1)))
}

/// Positive difference `max(x - y, 0)` (`fdim`).
#[inline]
pub fn f64_fdim(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if core::hint::black_box(x > y) {
        let r = x - y;
        if !r.is_finite() && x.is_finite() && y.is_finite() {
            return fp_overflow_f64(false);
        }
        r
    } else {
        0.0
    }
}

/// Positive difference `max(x - y, 0)` (`fdimf`).
#[inline]
pub fn f32_fdim(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if core::hint::black_box(x > y) {
        let r = x - y;
        if !r.is_finite() && x.is_finite() && y.is_finite() {
            return fp_overflow_f32(false);
        }
        r
    } else {
        0.0
    }
}

/// IEEE-754 / TS 18661-1 `fmax(x, y)`.
///
/// Signaling NaN → `FE_INVALID` + quiet NaN. Quiet NaN yields the other operand.
/// Implemented without `f64::max` / `MAXSD` so `fmax(−0, +0)` is `+0` on x86.
#[inline]
pub fn f64_fmax(x: f64, y: f64) -> f64 {
    if is_signaling_f64(x) || is_signaling_f64(y) {
        return fp_invalid_f64(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let xb = x.to_bits();
    let yb = y.to_bits();
    // Both ±0: `fmax(−0,−0)=−0`, otherwise +0.
    if (xb | yb) << 1 == 0 {
        return if (xb & yb) >> 63 != 0 { -0.0 } else { 0.0 };
    }
    if x > y {
        x
    } else if y > x {
        y
    } else {
        x
    }
}

/// IEEE-754 / TS 18661-1 `fmaxf(x, y)`.
#[inline]
pub fn f32_fmax(x: f32, y: f32) -> f32 {
    if is_signaling_f32(x) || is_signaling_f32(y) {
        return fp_invalid_f32(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let xb = x.to_bits();
    let yb = y.to_bits();
    if (xb | yb) << 1 == 0 {
        return if (xb & yb) >> 31 != 0 { -0.0 } else { 0.0 };
    }
    if x > y {
        x
    } else if y > x {
        y
    } else {
        x
    }
}

/// IEEE-754 / TS 18661-1 `fmin(x, y)`.
///
/// Avoid `f64::min` / `MINSD` so `fmin(+0, −0)` is `−0` on x86.
#[inline]
pub fn f64_fmin(x: f64, y: f64) -> f64 {
    if is_signaling_f64(x) || is_signaling_f64(y) {
        return fp_invalid_f64(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let xb = x.to_bits();
    let yb = y.to_bits();
    // Both ±0: `fmin(+0,+0)=+0`, otherwise −0.
    if (xb | yb) << 1 == 0 {
        return if (xb | yb) >> 63 != 0 { -0.0 } else { 0.0 };
    }
    if x < y {
        x
    } else if y < x {
        y
    } else {
        x
    }
}

/// IEEE-754 / TS 18661-1 `fminf(x, y)`.
#[inline]
pub fn f32_fmin(x: f32, y: f32) -> f32 {
    if is_signaling_f32(x) || is_signaling_f32(y) {
        return fp_invalid_f32(if x.is_nan() { x } else { y });
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let xb = x.to_bits();
    let yb = y.to_bits();
    if (xb | yb) << 1 == 0 {
        return if (xb | yb) >> 31 != 0 { -0.0 } else { 0.0 };
    }
    if x < y {
        x
    } else if y < x {
        y
    } else {
        x
    }
}

/// IEEE remainder plus low quotient bits (`remquo`).
pub fn f64_remquo(x: f64, y: f64) -> (f64, c_int) {
    if x.is_nan() || y.is_nan() {
        return (x + y, 0);
    }
    if x.is_infinite() || y == 0.0 {
        crate::errno::set_errno(crate::errno::EDOM);
        return (fp_invalid_f64(x), 0);
    }
    if y.is_infinite() {
        return (x, 0);
    }
    let sx = (x.to_bits() >> 63) != 0;
    let sy = (y.to_bits() >> 63) != 0;
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    let mut q: u32 = 0;
    // Avoid `8*ay` overflow/underflow: only use the octet reduction when it is
    // exact and finite. Otherwise fall back to a direct compare/subtract path.
    let ey = ((ay.to_bits() >> 52) & 0x7ff) as i32;
    let mut r = if ey != 0 && ey < 0x7ff - 3 {
        let rem8 = f64_fmod(ax, 8.0 * ay);
        let mut cur = rem8;
        if cur >= 4.0 * ay {
            cur -= 4.0 * ay;
            q |= 4;
        }
        if cur >= 2.0 * ay {
            cur -= 2.0 * ay;
            q |= 2;
        }
        if cur >= ay {
            cur -= ay;
            q |= 1;
        }
        cur
    } else if ax == ay {
        // Exact multiple: rem 0, quotient ±1 (sign applied later).
        q = 1;
        0.0
    } else if ax < ay {
        ax
    } else if ey == 0 {
        // Subnormal divisor: every finite value is an integer multiple of
        // `min_subnorm`, so rem is exact via bit-level `fmod`. Huge ratios
        // leave the low quotient bits unspecified in POSIX; glibc expects 0.
        let rem = f64_fmod(ax, ay);
        q = 0;
        rem
    } else {
        // Huge divisor (|y| >= 2^1020): at most a couple of subtracts.
        let mut cur = ax - ay;
        q = 1;
        if cur >= ay {
            cur -= ay;
            q = 2;
        }
        cur
    };
    // Round remainder to nearest even quotient without `ay/2` underflowing
    // when `ay` is a tiny subnormal (`ay *= 0.5` would raise FE_UNDERFLOW).
    if r != 0.0 {
        let twice_r = r + r;
        if twice_r > ay || (twice_r == ay && (q & 1) != 0) {
            r -= ay;
            q = q.wrapping_add(1);
        }
    }
    let quo = ((q & 0x7f) as i32) * if sx ^ sy { -1 } else { 1 };
    // Exact zero remainder takes the sign of `x` (IEEE remainder / glibc remquo).
    let res = if r == 0.0 {
        f64_copysign(0.0, x)
    } else if sx {
        -r
    } else {
        r
    };
    (res, quo)
}

/// Single-precision `remquof`.
pub fn f32_remquo(x: f32, y: f32) -> (f32, c_int) {
    if x.is_nan() || y.is_nan() {
        return (x + y, 0);
    }
    if x.is_infinite() || y == 0.0 {
        crate::errno::set_errno(crate::errno::EDOM);
        return (fp_invalid_f32(x), 0);
    }
    if y.is_infinite() {
        return (x, 0);
    }
    let sx = (x.to_bits() >> 31) != 0;
    let sy = (y.to_bits() >> 31) != 0;
    let ax = f32_abs(x);
    let ay = f32_abs(y);
    let mut q: u32 = 0;
    let ey = ((ay.to_bits() >> 23) & 0xff) as i32;
    let mut r = if ey != 0 && ey < 0xff - 3 {
        let rem8 = f32_fmod(ax, 8.0 * ay);
        let mut cur = rem8;
        if cur >= 4.0 * ay {
            cur -= 4.0 * ay;
            q |= 4;
        }
        if cur >= 2.0 * ay {
            cur -= 2.0 * ay;
            q |= 2;
        }
        if cur >= ay {
            cur -= ay;
            q |= 1;
        }
        cur
    } else if ax == ay {
        q = 1;
        0.0
    } else if ax < ay {
        ax
    } else if ey == 0 {
        let rem = f32_fmod(ax, ay);
        q = 0;
        rem
    } else {
        let mut cur = ax - ay;
        q = 1;
        if cur >= ay {
            cur -= ay;
            q = 2;
        }
        cur
    };
    if r != 0.0 {
        let twice_r = r + r;
        if twice_r > ay || (twice_r == ay && (q & 1) != 0) {
            r -= ay;
            q = q.wrapping_add(1);
        }
    }
    let quo = ((q & 0x7f) as i32) * if sx ^ sy { -1 } else { 1 };
    let res = if r == 0.0 {
        f32_copysign(0.0, x)
    } else if sx {
        -r
    } else {
        r
    };
    (res, quo)
}

fn decode_f64_norm(x: f64) -> (bool, i32, u64) {
    let bits = x.to_bits();
    let sign = (bits >> 63) != 0;
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if exp_bits == 0 {
        let lz = (frac.leading_zeros() as i32) - 11;
        (sign, 1 - 1023 - lz, frac << (lz as u32))
    } else {
        (sign, exp_bits - 1023, (1u64 << 52) | frac)
    }
}

fn shr_256(hi: u128, lo: u128, shift: u32) -> (u128, u128, bool) {
    if shift == 0 {
        return (hi, lo, false);
    }
    if shift < 128 {
        let sticky = (lo & ((1u128 << shift) - 1)) != 0;
        let new_lo = (lo >> shift) | (hi << (128 - shift));
        let new_hi = hi >> shift;
        (new_hi, new_lo, sticky)
    } else if shift < 256 {
        let s = shift - 128;
        let sticky = lo != 0 || (s > 0 && (hi & ((1u128 << s) - 1)) != 0);
        let new_lo = hi >> s;
        (0, new_lo, sticky)
    } else {
        (0, 0, hi != 0 || lo != 0)
    }
}

/// Exact IEEE-754 fused multiply-add `a * b + c` (`fma`) using `RoundMode::ToNearest`.
pub fn f64_fma(a: f64, b: f64, c: f64) -> f64 {
    f64_fma_mode(a, b, c, RoundMode::ToNearest)
}

/// Exact IEEE-754 fused multiply-add `a * b + c` (`fma`) honoring explicit `RoundMode`.
pub fn f64_fma_mode(a: f64, b: f64, c: f64, mode: RoundMode) -> f64 {
    // Quiet NaNs without evaluating `a*b` (MAX*MAX+qNaN must not raise OF).
    if is_signaling_f64(a) || is_signaling_f64(b) || is_signaling_f64(c) {
        let nan = if a.is_nan() {
            a
        } else if b.is_nan() {
            b
        } else {
            c
        };
        return fp_invalid_f64(nan);
    }
    // `Inf × 0 + x` is invalid for any `x` (including quiet NaN) — check before
    // the quiet-NaN early returns (libc-test `fma(inf,0,nan)`).
    if (a.is_infinite() && b == 0.0) || (b.is_infinite() && a == 0.0) {
        let _ = fp_invalid_f64(a);
        return f64::NAN;
    }
    if a.is_nan() {
        return a + a;
    }
    if b.is_nan() {
        return b + b;
    }
    if c.is_nan() {
        return c + c;
    }
    if a.is_infinite() || b.is_infinite() || c.is_infinite() {
        // `Inf×0` already handled above.
        // Finite×finite + ±Inf is exactly ±Inf; do not evaluate `a*b` in f64
        // (MAX*MAX overflows and would spuriously raise OF then Invalid with −Inf).
        if c.is_infinite() && a.is_finite() && b.is_finite() {
            return c;
        }
        let prod = a * b;
        if prod.is_infinite() && c.is_infinite() && (prod.to_bits() >> 63) != (c.to_bits() >> 63) {
            let _ = fp_invalid_f64(c);
            return f64::NAN;
        }
        return prod + c;
    }
    if a == 0.0 || b == 0.0 {
        let prod_sign = ((a.to_bits() ^ b.to_bits()) >> 63) != 0;
        if c == 0.0 {
            let c_sign = (c.to_bits() >> 63) != 0;
            return if prod_sign == c_sign {
                if prod_sign { -0.0 } else { 0.0 }
            } else if mode == RoundMode::Downward {
                -0.0
            } else {
                0.0
            };
        }
        return c;
    }
    let (sa, ea, ma) = decode_f64_norm(a);
    let (sb, eb, mb) = decode_f64_norm(b);
    let sp = sa ^ sb;
    let mut prod = u128::from(ma) * u128::from(mb); // bit 104 or 105 set
    let mut ep = ea + eb;
    if (prod & (1u128 << 105)) != 0 {
        ep += 1;
        prod <<= 21; // top bit at 126
    } else {
        prod <<= 22; // top bit at 126
    }

    if c == 0.0 {
        return encode_f64_round_mode(sp, ep, prod << 1, false, mode);
    }

    let (sc, ec, mc) = decode_f64_norm(c);
    let c_shifted = u128::from(mc) << 74; // top bit at 126

    let (hi_s, hi_e, hi_m, lo_s, lo_e, lo_m) = if ep >= ec {
        (sp, ep, prod, sc, ec, c_shifted)
    } else {
        (sc, ec, c_shifted, sp, ep, prod)
    };

    let diff = (hi_e - lo_e) as u32;
    // Completely shifted-out addend is sticky-only (no 1-ULP borrow from `hi`).
    // Match the `c == 0` encode convention: significand top bit at 127 via `<< 1`,
    // exponent = `hi_e` (using `hi_e + 1` with bit-126-top doubled the magnitude).
    if diff >= 256 {
        if hi_s == lo_s {
            return encode_f64_round_mode(hi_s, hi_e, hi_m << 1, true, mode);
        }
        // Opposite tiny sticky. After `<< 1` the f64 round bit is at bit 74 of the
        // encode significand (= bit 73 of `hi_m`).
        const HALF_ULP: u128 = 1u128 << 73;
        const BELOW_HALF: u128 = HALF_ULP - 1;
        const ROUND_ZONE: u128 = (1u128 << 74) - 1;
        if matches!(mode, RoundMode::ToNearest) {
            // Only tip at an exact f64 midpoint: a clear round-zone with opposite
            // sticky is still nearer to `hi` than to its neighbor (keep `hi`).
            let at_midpoint = (hi_m & HALF_ULP) != 0 && (hi_m & BELOW_HALF) == 0;
            if at_midpoint {
                let mut m = hi_m & !ROUND_ZONE;
                if m == 0 {
                    // Borrow into the exponent: max significand at `hi_e - 1`.
                    return encode_f64_round_mode(
                        hi_s,
                        hi_e - 1,
                        ((1u128 << 126) - 1) << 1,
                        true,
                        mode,
                    );
                }
                m -= 1;
                let lz = m.leading_zeros();
                if lz > 1 {
                    m <<= lz - 1;
                    return encode_f64_round_mode(hi_s, hi_e - (lz as i32 - 1), m << 1, true, mode);
                }
                return encode_f64_round_mode(hi_s, hi_e, m << 1, true, mode);
            }
            let r = encode_f64_round_mode(hi_s, hi_e, hi_m << 1, true, mode);
            // Exact |sum| < |hi|. Before-rounding (AArch64): min_normal − ε is
            // tiny even when the delivered value stays min_normal.
            fma_opposite_sticky_before_rounding_uf(r);
            return r;
        }
        let toward_zero = matches!(mode, RoundMode::TowardZero)
            || (mode == RoundMode::Downward && !hi_s)
            || (mode == RoundMode::Upward && hi_s);
        if toward_zero {
            // Pack exact `hi`, then step 1 ULP toward zero when `hi` sits on an
            // f64 grid point (clear round zone). Truncating rem already moved
            // toward zero — do not tip again. Overflowing `hi` saturates to ±max.
            let hi_val = encode_f64_round_mode(hi_s, hi_e, hi_m << 1, false, RoundMode::TowardZero);
            if !hi_val.is_finite() {
                // Magnitude overflows: toward-zero delivers ±max, not Inf.
                raise_overflow_inexact_f64_no_errno(hi_s);
                let max = f64::from_bits(0x7fefffffffffffff);
                return if hi_s { -max } else { max };
            }
            if (hi_m & ROUND_ZONE) != 0 {
                let r = encode_f64_round_mode(hi_s, hi_e, hi_m << 1, true, mode);
                fma_opposite_sticky_before_rounding_uf(r);
                return r;
            }
            let tipped = nextafter(hi_val, 0.0);
            if tipped.is_subnormal() || tipped == 0.0 {
                crate::errno::set_errno(crate::errno::ERANGE);
                let _ = fp_underflow_f64(hi_s);
            } else {
                raise_inexact_f64();
            }
            return tipped;
        }
        // Away-from-zero directed: keep `hi` (sticky would overshoot). Signal IX,
        // and UF when the delivered value is still subnormal — or, on
        // before-rounding targets, when `hi` is min_normal (exact sum is tiny).
        let r = encode_f64_round_mode(hi_s, hi_e, hi_m << 1, false, mode);
        if r.is_subnormal() {
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = fp_underflow_f64(hi_s);
        } else if !cfg!(target_arch = "x86_64") && r.abs() == f64::MIN_POSITIVE {
            raise_underflow_inexact_f64_no_errno(hi_s);
        } else if r != 0.0 {
            raise_inexact_f64();
        }
        return r;
    }
    let (lo_hi, lo_lo, mut sticky) = shr_256(lo_m, 0, diff);

    let (res_sign, mut res_hi, mut res_lo) = if hi_s == lo_s {
        let (sum_lo, carry) = 0u128.overflowing_add(lo_lo);
        let sum_hi = hi_m + lo_hi + u128::from(carry);
        (hi_s, sum_hi, sum_lo)
    } else if diff > 0 || hi_m > lo_hi {
        let (diff_lo, borrow1) = 0u128.overflowing_sub(lo_lo);
        let (diff_lo2, borrow2) = diff_lo.overflowing_sub(u128::from(sticky));
        let diff_hi = hi_m - lo_hi - u128::from(borrow1 || borrow2);
        (hi_s, diff_hi, diff_lo2)
    } else if hi_m == lo_hi {
        return if mode == RoundMode::Downward {
            -0.0
        } else {
            0.0
        };
    } else {
        (lo_s, lo_hi - hi_m, 0)
    };

    if res_hi == 0 && res_lo == 0 {
        return if sticky {
            let _ = fp_underflow_f64(res_sign);
            f64::from_bits(if res_sign { 1u64 << 63 } else { 0 })
        } else if mode == RoundMode::Downward {
            -0.0
        } else {
            0.0
        };
    }

    let mut res_e = hi_e + 1;
    if res_hi == 0 {
        sticky |= (res_lo & 1) != 0;
        res_hi = res_lo;
        res_lo = 0;
        res_e -= 128;
    }
    let lz = res_hi.leading_zeros();
    if lz > 0 {
        res_hi = (res_hi << lz) | (res_lo >> (128 - lz));
        res_lo <<= lz;
        res_e -= lz as i32;
    }
    sticky |= res_lo != 0;

    encode_f64_round_mode(res_sign, res_e, res_hi, sticky, mode)
}

/// Round-up decision for the soft `fma` encoder (`f64` / `f32` shared rules).
#[inline]
fn soft_fma_round_up(
    rem: u128,
    half: u128,
    sticky: bool,
    mant_lsb: bool,
    sign: bool,
    mode: RoundMode,
) -> bool {
    let inexact = rem != 0 || sticky;
    match mode {
        RoundMode::ToNearest => rem > half || (rem == half && (sticky || mant_lsb)),
        RoundMode::TowardZero => false,
        RoundMode::Downward => sign && inexact,
        RoundMode::Upward => !sign && inexact,
    }
}

/// Opposite sticky kept `|hi|` unchanged, so the exact sum is strictly smaller.
/// On before-rounding targets that is tininess only when the delivered value is
/// exactly min_normal (exact |sum| < min_normal). Other values in the min binade
/// stay non-tiny — raising UF there fails libc-test `special/fma.h`.
#[inline]
fn fma_opposite_sticky_before_rounding_uf(r: f64) {
    if cfg!(target_arch = "x86_64") || !r.is_finite() || r.abs() != f64::MIN_POSITIVE {
        return;
    }
    raise_underflow_inexact_f64_no_errno(r.is_sign_negative());
}

fn encode_f64_round_mode(
    sign: bool,
    mut exp: i32,
    mut norm_hi: u128,
    mut sticky: bool,
    mode: RoundMode,
) -> f64 {
    let sbit = if sign { 1u64 << 63 } else { 0 };
    // Soft `fma` tininess: before rounding on AArch64; after rounding on x86
    // (soft-fp `_FP_TININESS_AFTER_ROUNDING` / glibc `tininess.h`).
    const TININESS_AFTER_ROUNDING: bool = cfg!(target_arch = "x86_64");
    let mut tiny_before = exp < -1022;
    if exp < -1022 {
        let shift = (-1022 - exp) as u32;
        if shift >= 128 {
            let _ = fp_underflow_f64(sign);
            let away =
                (mode == RoundMode::Downward && sign) || (mode == RoundMode::Upward && !sign);
            return f64::from_bits(sbit | if away { 1 } else { 0 });
        }
        sticky |= (norm_hi & ((1u128 << shift) - 1)) != 0;
        norm_hi >>= shift;
        exp = -1023;
    }
    if exp == -1023 {
        tiny_before = true;
    }

    let rem = norm_hi & ((1u128 << 75) - 1);
    let half = 1u128 << 74;
    let mut mant = (norm_hi >> 75) as u64;
    let inexact = rem != 0 || sticky;
    // Strictly above the tie midpoint (used for x86 after-rounding tininess).
    let above_mid = rem > half || (rem == half && sticky);

    let round_up = soft_fma_round_up(rem, half, sticky, (mant & 1) != 0, sign, mode);
    if round_up {
        mant += 1;
        if exp == -1023 {
            if mant >= (1u64 << 52) {
                exp = -1022;
            }
        } else if mant >= (1u64 << 53) {
            mant >>= 1;
            exp += 1;
        }
    }

    if exp >= 1024 {
        return fp_overflow_f64(sign);
    }
    // AArch64: before-rounding tininess. x86 after-rounding: keep UF for a
    // still-subnormal result; when rounding lifts to min_normal, suppress UF
    // for directed modes above the mid-tie, and for nearest/toward-zero when
    // the unrounded value is already in the upper quarter toward min_normal
    // (glibc `underflow:before-rounding` on those vectors).
    let tiny = if !TININESS_AFTER_ROUNDING {
        tiny_before
    } else if exp == -1023 {
        tiny_before
    } else if tiny_before && inexact {
        // Inclusive ¾ boundary (matches soft-fp after-rounding on x86).
        let upper_quarter = rem >= half + (half >> 1);
        let suppress = match mode {
            RoundMode::Upward | RoundMode::Downward => above_mid,
            RoundMode::ToNearest | RoundMode::TowardZero => upper_quarter,
        };
        !suppress
    } else {
        false
    };
    if exp == -1023 {
        if tiny && inexact {
            let _ = fp_underflow_f64(sign);
        } else if inexact {
            raise_inexact_f64();
        }
        return f64::from_bits(sbit | (mant & ((1u64 << 52) - 1)));
    }
    if tiny && inexact {
        // Tininess with a normal result: UF+IX, errno unchanged.
        raise_underflow_inexact_f64_no_errno(sign);
        let ebits = ((exp + 1023) as u64) << 52;
        return f64::from_bits(sbit | ebits | (mant & ((1u64 << 52) - 1)));
    }
    if inexact {
        raise_inexact_f64();
    }
    let ebits = ((exp + 1023) as u64) << 52;
    f64::from_bits(sbit | ebits | (mant & ((1u64 << 52) - 1)))
}

/// Exact IEEE-754 single-precision fused multiply-add (`fmaf`) using `RoundMode::ToNearest`.
pub fn f32_fma(a: f32, b: f32, c: f32) -> f32 {
    f32_fma_mode(a, b, c, RoundMode::ToNearest)
}

/// Exact IEEE-754 single-precision fused multiply-add (`fmaf`) honoring explicit `RoundMode`.
pub fn f32_fma_mode(a: f32, b: f32, c: f32, mode: RoundMode) -> f32 {
    if is_signaling_f32(a) || is_signaling_f32(b) || is_signaling_f32(c) {
        let nan = if a.is_nan() {
            a
        } else if b.is_nan() {
            b
        } else {
            c
        };
        return fp_invalid_f32(nan);
    }
    // `Inf × 0 + x` is invalid for any `x` (including quiet NaN).
    if (a.is_infinite() && b == 0.0) || (b.is_infinite() && a == 0.0) {
        let _ = fp_invalid_f32(a);
        return f32::NAN;
    }
    if a.is_nan() {
        return a + a;
    }
    if b.is_nan() {
        return b + b;
    }
    if c.is_nan() {
        return c + c;
    }
    if a.is_infinite() || b.is_infinite() || c.is_infinite() {
        // `Inf×0` already handled above.
        // Finite×finite + ±Inf is exactly ±Inf; skip `a*b` (avoids spurious OF).
        if c.is_infinite() && a.is_finite() && b.is_finite() {
            return c;
        }
        let prod = a * b;
        if prod.is_infinite() && c.is_infinite() && (prod.to_bits() >> 31) != (c.to_bits() >> 31) {
            let _ = fp_invalid_f32(c);
            return f32::NAN;
        }
        return prod + c;
    }
    if a == 0.0 || b == 0.0 {
        let prod_sign = ((a.to_bits() ^ b.to_bits()) >> 31) != 0;
        if c == 0.0 {
            let c_sign = (c.to_bits() >> 31) != 0;
            return if prod_sign == c_sign {
                if prod_sign { -0.0 } else { 0.0 }
            } else if mode == RoundMode::Downward {
                -0.0
            } else {
                0.0
            };
        }
        return c;
    }
    let decode32 = |x: f32| -> (bool, i32, u64) {
        let bits = x.to_bits();
        let sign = (bits >> 31) != 0;
        let eb = ((bits >> 23) & 0xff) as i32;
        let frac = bits & ((1u32 << 23) - 1);
        if eb == 0 {
            let lz = (frac.leading_zeros() as i32) - 8;
            (sign, 1 - 127 - lz, u64::from(frac << (lz as u32)))
        } else {
            (sign, eb - 127, u64::from((1u32 << 23) | frac))
        }
    };
    let (sa, ea, ma) = decode32(a);
    let (sb, eb, mb) = decode32(b);
    let sp = sa ^ sb;
    let mut prod = u128::from(ma) * u128::from(mb); // bit 46 or 47
    let mut ep = ea + eb;
    if (prod & (1u128 << 47)) != 0 {
        ep += 1;
        prod <<= 79; // top bit at 126
    } else {
        prod <<= 80; // top bit at 126
    }
    let (res_sign, mut res_e, mut res_m, mut sticky) = if c == 0.0 {
        (sp, ep, prod << 1, false)
    } else {
        let (sc, ec, mc) = decode32(c);
        let cm = u128::from(mc) << 103; // top bit at 126
        let (hs, he, hm, ls, le, lm) = if ep >= ec {
            (sp, ep, prod, sc, ec, cm)
        } else {
            (sc, ec, cm, sp, ep, prod)
        };
        let diff = (he - le) as u32;
        let (lshifted, stk) = if diff == 0 {
            (lm, false)
        } else if diff < 128 {
            (lm >> diff, (lm & ((1u128 << diff) - 1)) != 0)
        } else {
            (0, lm != 0)
        };
        if hs == ls {
            (hs, he + 1, hm + lshifted, stk)
        } else if hm > lshifted {
            let m = hm - lshifted - u128::from(stk);
            (hs, he + 1, m, stk)
        } else if hm == lshifted && !stk {
            return if mode == RoundMode::Downward {
                -0.0
            } else {
                0.0
            };
        } else {
            (ls, he + 1, lshifted - hm, stk)
        }
    };
    if res_m == 0 {
        if sticky {
            let _ = fp_underflow_f32(res_sign);
        }
        return if !sticky && mode == RoundMode::Downward {
            -0.0
        } else {
            f32::from_bits(if res_sign { 1u32 << 31 } else { 0 })
        };
    }
    let lz = res_m.leading_zeros();
    res_m <<= lz;
    res_e -= lz as i32;
    let sbit = if res_sign { 1u32 << 31 } else { 0 };
    // Soft `fmaf`: before-rounding on AArch64; after-rounding probe on x86.
    const TININESS_AFTER_ROUNDING: bool = cfg!(target_arch = "x86_64");
    let mut tiny_before = res_e < -126;
    if res_e < -126 {
        let shift = (-126 - res_e) as u32;
        if shift >= 128 {
            let _ = fp_underflow_f32(res_sign);
            let away = (mode == RoundMode::Downward && res_sign)
                || (mode == RoundMode::Upward && !res_sign);
            return f32::from_bits(sbit | if away { 1 } else { 0 });
        }
        sticky |= (res_m & ((1u128 << shift) - 1)) != 0;
        res_m >>= shift;
        res_e = -127;
    }
    if res_e == -127 {
        tiny_before = true;
    }
    let rem = res_m & ((1u128 << 104) - 1);
    let half = 1u128 << 103;
    let mut mant = (res_m >> 104) as u32;
    let inexact = rem != 0 || sticky;
    let above_mid = rem > half || (rem == half && sticky);

    let round_up = soft_fma_round_up(rem, half, sticky, (mant & 1) != 0, res_sign, mode);
    if round_up {
        mant += 1;
        if res_e == -127 {
            if mant >= (1u32 << 23) {
                res_e = -126;
            }
        } else if mant >= (1u32 << 24) {
            mant >>= 1;
            res_e += 1;
        }
    }
    if res_e >= 128 {
        return fp_overflow_f32(res_sign);
    }
    let tiny = if !TININESS_AFTER_ROUNDING {
        tiny_before
    } else if res_e == -127 {
        tiny_before
    } else if tiny_before && inexact {
        let upper_quarter = rem >= half + (half >> 1);
        let suppress = match mode {
            RoundMode::Upward | RoundMode::Downward => above_mid,
            RoundMode::ToNearest | RoundMode::TowardZero => upper_quarter,
        };
        !suppress
    } else {
        false
    };
    if res_e == -127 {
        if tiny && inexact {
            let _ = fp_underflow_f32(res_sign);
        } else if inexact {
            raise_inexact_f32();
        }
        return f32::from_bits(sbit | (mant & ((1u32 << 23) - 1)));
    }
    if tiny && inexact {
        raise_underflow_inexact_f32_no_errno(res_sign);
        return f32::from_bits(
            sbit | (((res_e + 127) as u32) << 23) | (mant & ((1u32 << 23) - 1)),
        );
    }
    if inexact {
        raise_inexact_f32();
    }
    f32::from_bits(sbit | (((res_e + 127) as u32) << 23) | (mant & ((1u32 << 23) - 1)))
}

/// Cube root of `f64` (`cbrt`).
pub fn f64_cbrt(x: f64) -> f64 {
    if is_signaling_f64(x) {
        return fp_invalid_f64(x);
    }
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let sign = x.to_bits() & (1u64 << 63);
    let ax = f64_abs(x);
    // Reduce to mantissa in [1, 8) via integer exponent so Newton never sees
    // subnormals or near-overflow values (avoids spurious FE_UNDERFLOW /
    // FE_OVERFLOW on |x| near the ends of the binary64 range).
    let bits = ax.to_bits();
    let mut exp = ((bits >> 52) & 0x7ff) as i32;
    let mut mant_bits = bits & ((1u64 << 52) - 1);
    if exp == 0 {
        // Subnormal: normalize.
        let lz = mant_bits.leading_zeros() as i32 - 11;
        mant_bits <<= lz as u32;
        exp = 1 - lz;
        mant_bits &= (1u64 << 52) - 1;
    }
    let unbiased = exp - 1023;
    // Write exponent so mantissa*2^e ∈ [1, 8): e ≡ unbiased (mod 3), e in {0,1,2}.
    let mut e_mod = unbiased.rem_euclid(3);
    let exp_out = unbiased - e_mod;
    let mut m = f64::from_bits((0x3ffu64 << 52) | mant_bits); // [1, 2)
    while e_mod > 0 {
        m *= 2.0;
        e_mod -= 1;
    }
    // m ∈ [1, 8). Halley iteration for cbrt.
    let hx = (m.to_bits() >> 32) as u32;
    let t_hi = hx / 3 + 715_094_163;
    let mut r = f64::from_bits(u64::from(t_hi) << 32);
    for _ in 0..6 {
        let r3 = r * r * r;
        r *= (r3 + 2.0 * m) / (2.0 * r3 + m);
    }
    // Perfect power-of-two cubes reduce to m==1 → cbrt must be exact 1
    // (e.g. cbrt(8)=2, cbrt(2^-126)=2^-42) so directed f32 casts stay exact.
    if m == 1.0 {
        r = 1.0;
    } else {
        // ULP-correct so r^3 is the float on the correct side of m.
        while r * r * r < m {
            r = f64::from_bits(r.to_bits() + 1);
        }
        loop {
            let prev = f64::from_bits(r.to_bits() - 1);
            if prev * prev * prev >= m {
                r = prev;
            } else {
                break;
            }
        }
    }
    // Scale by 2^(exp_out/3); exp_out is divisible by 3.
    let scale_exp = exp_out / 3;
    let scale = if scale_exp == 0 {
        1.0
    } else {
        f64::from_bits(((1023 + scale_exp) as u64) << 52)
    };
    f64::from_bits((r * scale).to_bits() | sign)
}

/// Inverse hyperbolic sine (`asinh`) in round-to-nearest.
pub fn f64_asinh(x: f64) -> f64 {
    f64_asinh_mode(x, RoundMode::ToNearest)
}

/// Inverse hyperbolic sine under `mode`.
pub fn f64_asinh_mode(x: f64, mode: RoundMode) -> f64 {
    let ax = f64_abs(x);
    if ax.is_nan() || ax.is_infinite() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    if ax < p2(-28) {
        if ax < p2(-200) {
            return tiny_step(x, x > 0.0);
        }
        return x - (x * x * x) / 6.0;
    }
    fp128_narrow_f64_mode(
        crate::mathl::asinh(crate::mathl::Fp128::from_f64(x)),
        false,
        mode,
    )
}

/// Inverse hyperbolic cosine (`acosh`) in round-to-nearest.
pub fn f64_acosh(x: f64) -> f64 {
    f64_acosh_mode(x, RoundMode::ToNearest)
}

/// Inverse hyperbolic cosine under `mode`.
pub fn f64_acosh_mode(x: f64, mode: RoundMode) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x < 1.0 {
        return fp_invalid_f64(x);
    }
    if x == 1.0 {
        return 0.0;
    }
    fp128_narrow_f64_mode(
        crate::mathl::acosh(crate::mathl::Fp128::from_f64(x)),
        false,
        mode,
    )
}

/// Inverse hyperbolic tangent (`atanh`).
pub fn f64_atanh(x: f64) -> f64 {
    f64_atanh_mode(x, RoundMode::ToNearest)
}

/// `atanh` under an explicit rounding mode.
pub fn f64_atanh_mode(x: f64, mode: RoundMode) -> f64 {
    let ax = f64_abs(x);
    if ax.is_nan() {
        return x + x;
    }
    if ax > 1.0 {
        return fp_invalid_f64(x);
    }
    if ax == 1.0 {
        return fp_divbyzero_f64(x < 0.0);
    }
    if x == 0.0 {
        return x;
    }
    // Binary128 evaluation, then mode-aware narrow (directed modes need the
    // extra ULP from `x³/3` on tiny inputs).
    fp128_narrow_f64_mode(
        crate::mathl::atanh(crate::mathl::Fp128::from_f64(x)),
        false,
        mode,
    )
}

/// Error function `erf(x)` computed via 127-bit intermediate arithmetic.
pub fn f64_erf(x: f64) -> f64 {
    f64_erf_mode(x, RoundMode::ToNearest)
}

/// `erf` under an explicit rounding mode (glibc directed-rounding ULP).
pub fn f64_erf_mode(x: f64, mode: RoundMode) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return x;
    }
    if x.is_infinite() {
        return f64_copysign(1.0, x);
    }
    let ax = f64_abs(x);
    if ax >= 6.0 {
        return f64_copysign(1.0, x) - f64_copysign(core::hint::black_box(p2(-60)), x);
    }
    fp128_narrow_f64_mode(
        crate::mathl::erf(crate::mathl::Fp128::from_f64(x)),
        false,
        mode,
    )
}

/// Complementary error function `erfc(x)` computed via 127-bit intermediate arithmetic.
pub fn f64_erfc(x: f64) -> f64 {
    f64_erfc_mode(x, RoundMode::ToNearest)
}

/// `erfc` under an explicit rounding mode.
pub fn f64_erfc_mode(x: f64, mode: RoundMode) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return 1.0;
    }
    if x.is_infinite() {
        return if x > 0.0 { 0.0 } else { 2.0 };
    }
    if x <= -6.0 {
        return 2.0 - core::hint::black_box(p2(-60));
    }
    if x >= 27.5 {
        return fp_underflow_f64(false);
    }
    // Tiny `|x|`: `1 − erf(x)` collapses to 1 in binary128; restore the
    // directed ULP (`erfc_downward(tiny) → nextDown(1)`).
    let ax = f64_abs(x);
    if ax < p2(-60) {
        if x > 0.0 {
            return match mode {
                RoundMode::Downward | RoundMode::TowardZero => tiny_step(1.0, true),
                _ => {
                    raise_inexact_f64();
                    1.0
                }
            };
        }
        // erfc(−ε) = 1 + erf(ε) > 1
        return match mode {
            RoundMode::Upward => tiny_step(1.0, false),
            RoundMode::Downward | RoundMode::TowardZero => {
                raise_inexact_f64();
                1.0
            }
            RoundMode::ToNearest => {
                raise_inexact_f64();
                1.0
            }
        };
    }
    let r = crate::mathl::erfc(crate::mathl::Fp128::from_f64(x));
    if r.kind == crate::mathl::Kind::Zero {
        return fp_underflow_f64(false);
    }
    fp128_narrow_f64_mode(r, false, mode)
}

/// Natural log of `|Gamma(x)|` plus `signgam` (`lgamma_r`) via 127-bit intermediate arithmetic.
pub fn f64_lgamma_r(x: f64) -> (f64, c_int) {
    f64_lgamma_r_mode(x, RoundMode::ToNearest)
}

/// `lgamma_r` under an explicit rounding mode.
pub fn f64_lgamma_r_mode(x: f64, mode: RoundMode) -> (f64, c_int) {
    if x.is_nan() {
        return (x + x, 1);
    }
    if x.is_infinite() {
        return (f64::INFINITY, 1);
    }
    if x == 1.0 || x == 2.0 {
        return (0.0, 1);
    }
    if x == 0.0 {
        return (
            fp_divbyzero_f64(false),
            if x.is_sign_negative() { -1 } else { 1 },
        );
    }
    if x < 0.0 && f64_trunc(x) == x {
        return (fp_divbyzero_f64(false), 1);
    }
    let (r, sgn) = crate::mathl::lgamma_r(crate::mathl::Fp128::from_f64(x));
    (fp128_narrow_f64_mode(r, false, mode), sgn)
}

/// Gamma function `tgamma(x)` via 127-bit intermediate arithmetic.
#[inline]
pub fn f64_tgamma(x: f64) -> f64 {
    f64_tgamma_mode(x, RoundMode::ToNearest)
}

/// Gamma function `tgamma(x)` honoring `mode` when narrowing from binary128.
pub fn f64_tgamma_mode(x: f64, mode: RoundMode) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x == 0.0 {
        return fp_divbyzero_f64(x.is_sign_negative());
    }
    // Non-positive integers and −∞: `FE_INVALID` + `errno = EDOM` (glibc).
    if x < 0.0 && f64_trunc(x) == x {
        crate::errno::set_errno(crate::errno::EDOM);
        return fp_invalid_f64(x);
    }
    if x.is_infinite() {
        return if x > 0.0 {
            x
        } else {
            crate::errno::set_errno(crate::errno::EDOM);
            fp_invalid_f64(x)
        };
    }
    if x > 171.6243769563027 {
        return fp_overflow_f64(false);
    }
    // Tiny `|x|`: `Γ(x)≈1/x−γ` with `Γ < 1/x`. At `|1/x|≳2^60`, `γ` is below an
    // f128 ULP, so apply the directed-rounding nudge in binary64.
    // Overflow only when `|x| ≤ 2^-1024` (`1/|x| ≥ 2^1024`); values just above
    // (e.g. libc-test `0x1.000000000001p-1024`) yield a finite reciprocal with
    // only `FE_INEXACT` — do not use `ilogb <= -1024` (that binade is mostly finite).
    if f64_abs(x) < f64::from_bits((1023u64 - 60) << 52) {
        const RECIP_OVERFLOW: f64 = f64::from_bits(0x0004_0000_0000_0000); // 2^-1024
        let ax = f64_abs(x);
        if ax <= RECIP_OVERFLOW {
            // `|Γ|` overflows binary64; exact magnitude is just below ∞.
            let neg = x.is_sign_negative();
            return match mode {
                RoundMode::Upward if !neg => fp_overflow_f64(false),
                RoundMode::Downward if neg => fp_overflow_f64(true),
                RoundMode::ToNearest => fp_overflow_f64(neg),
                RoundMode::Upward | RoundMode::Downward | RoundMode::TowardZero => {
                    let saved = crate::errno::get_errno();
                    let _ = fp_overflow_f64(neg);
                    crate::errno::set_errno(saved);
                    if neg {
                        -f64::MAX
                    } else {
                        f64::MAX
                    }
                }
            };
        }
        let inv = 1.0 / x;
        // Exact lies just below `inv` (toward −∞).
        let next_down = f64::from_bits(if inv.is_sign_negative() {
            inv.to_bits() + 1
        } else {
            inv.to_bits() - 1
        });
        return match mode {
            RoundMode::Downward => next_down,
            RoundMode::TowardZero if inv > 0.0 => next_down,
            _ => inv,
        };
    }
    let r = crate::mathl::tgamma(crate::mathl::Fp128::from_f64(x));
    if r.kind == crate::mathl::Kind::Zero {
        return fp_underflow_f64(r.neg);
    }
    // Positive integers in this range are exact factorials — mode-independent.
    if x > 0.0 && x <= 23.0 && f64_trunc(x) == x {
        return r.to_f64();
    }
    // Sticky bit: f128 `tgamma` may land on a binary64 midpoint / power of two
    // while the exact Γ is slightly below (glibc directed 0-ulp tinies).
    fp128_narrow_f64_mode(r, true, mode)
}

/// Bessel function of the first kind of order 0 (`j0`).
pub fn f64_j0(x: f64) -> f64 {
    crate::mathl::bessel_j0(x)
}

/// Bessel function of the first kind of order 1 (`j1`).
pub fn f64_j1(x: f64) -> f64 {
    crate::mathl::bessel_j1(x)
}

/// Bessel function of the first kind of order `n` (`jn`).
pub fn f64_jn(n: c_int, x: f64) -> f64 {
    crate::mathl::bessel_jn(n, x)
}

/// Bessel function of the second kind of order 0 (`y0`).
pub fn f64_y0(x: f64) -> f64 {
    crate::mathl::bessel_y0(x)
}

/// Bessel function of the second kind of order 1 (`y1`).
pub fn f64_y1(x: f64) -> f64 {
    crate::mathl::bessel_y1(x)
}

/// Bessel function of the second kind of order `n` (`yn`).
pub fn f64_yn(n: c_int, x: f64) -> f64 {
    crate::mathl::bessel_yn(n, x)
}

/// Narrow an `Fp128` power result to `f64`.
///
/// Unlike [`fp128_to_f64_checked`], quiet NaN and ±Inf from the *input* specials
/// (`pown(qNaN,…)`, `pown(±Inf,…)`) must not raise `FE_INVALID` / `FE_OVERFLOW`.
/// Range errors are raised only when a finite nonzero `x` overflows or underflows.
fn fp128_to_f64_pow_result(r: crate::mathl::Fp128, x_finite_nonzero: bool) -> f64 {
    match r.kind {
        crate::mathl::Kind::Nan => f64::NAN,
        crate::mathl::Kind::Inf => {
            if x_finite_nonzero {
                fp_overflow_f64(r.neg)
            } else if r.neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        }
        crate::mathl::Kind::Zero => {
            if x_finite_nonzero {
                // Exact zero from a finite nonzero base is underflow (glibc `pown`).
                let _ = fp_underflow_f64(r.neg);
            }
            if r.neg {
                -0.0
            } else {
                0.0
            }
        }
        crate::mathl::Kind::Normal => {
            if x_finite_nonzero {
                fp128_to_f64_checked(r)
            } else {
                r.to_f64()
            }
        }
    }
}

/// `x^n` for integer `n` (`pown`); keeps full `i64` exponent precision.
pub fn f64_pown(x: f64, n: i64) -> f64 {
    // Probe sNaN on the original encoding before any lift that might quiet it.
    if is_signaling_f64(x) {
        return fp_invalid_f64(x);
    }
    let r = crate::mathl::pown(crate::mathl::Fp128::from_f64(x), n);
    let finite_nz = x.is_finite() && x != 0.0;
    fp128_to_f64_pow_result(r, finite_nz)
}

/// Single-precision `pown`.
pub fn f32_pown(x: f32, n: i64) -> f32 {
    if is_signaling_f32(x) {
        return fp_invalid_f32(x);
    }
    let r64 = f64_pown(f64::from(x), n);
    let finite_nz = x.is_finite() && x != 0.0;
    // A result that fits in binary64 may still overflow binary32.
    if finite_nz && r64.is_finite() {
        let r32 = r64 as f32;
        if !r32.is_finite() {
            return fp_overflow_f32(r64.is_sign_negative());
        }
        if r32 == 0.0 && r64 != 0.0 {
            return fp_underflow_f32(r64.is_sign_negative());
        }
        return r32;
    }
    r64 as f32
}

/// `(1 + x)^n` (`compoundn`) via the binary128 `log1p`/`exp` form.
pub fn f64_compoundn(x: f64, n: i64) -> f64 {
    f64_compoundn_mode(x, n, RoundMode::ToNearest)
}

/// `compoundn` under an explicit rounding mode (overflow respects the mode).
pub fn f64_compoundn_mode(x: f64, n: i64, mode: RoundMode) -> f64 {
    if is_signaling_f64(x) {
        return fp_invalid_f64(x);
    }
    if x.is_nan() {
        // qNaN^0 → 1 (glibc); other exponents propagate the quiet NaN.
        return if n == 0 { 1.0 } else { x };
    }
    // Domain: `x < -1` (including −∞) → invalid + qNaN (glibc `compoundn`).
    if x < -1.0 {
        return fp_invalid_f64(f64::NAN);
    }
    // `compoundn(-1, n)`: 1 for n==0; +0 for n>0; pole for n<0.
    if x == -1.0 {
        return if n == 0 {
            1.0
        } else if n > 0 {
            0.0
        } else {
            fp_divbyzero_f64(false)
        };
    }
    // `n == 1` is exactly `1+x` — honor the active rounding mode so near-max `x`
    // overflows under `FE_UPWARD` (glibc `compoundn_upward`).
    // Do not shortcut `n == -1`: `(1+x)` can overflow and wrongly flush `1/(1+x)`.
    if n == 1 {
        let r = x + 1.0;
        if x.is_finite() && !r.is_finite() {
            crate::errno::set_errno(crate::errno::ERANGE);
        }
        return r;
    }
    let bits = crate::mathl::Fp128::from_f64(x).to_binary128(mode);
    let out_bits = crate::mathl::compoundn_bits_mode(bits, n, mode);
    let r = crate::mathl::Fp128::from_binary128(out_bits);
    let finite_nz = x.is_finite() && x != 0.0 && x != -1.0;
    // Narrow under `mode` so directed overflow from a huge `exp(n log1p x)` is seen.
    match r.kind {
        crate::mathl::Kind::Nan => f64::NAN,
        crate::mathl::Kind::Inf => {
            if finite_nz {
                fp_overflow_f64(r.neg)
            } else if r.neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        }
        crate::mathl::Kind::Zero => fp128_to_f64_pow_result(r, finite_nz),
        crate::mathl::Kind::Normal => {
            if !finite_nz {
                return r.to_f64();
            }
            // Pack with the caller's mode; `to_f64` is nearest-even only.
            let out = fp128_narrow_f64_mode(r, false, mode);
            if !out.is_finite() {
                crate::errno::set_errno(crate::errno::ERANGE);
            } else if out == 0.0 {
                crate::errno::set_errno(crate::errno::ERANGE);
            }
            out
        }
    }
}

/// Single-precision `compoundn`.
pub fn f32_compoundn(x: f32, n: i64) -> f32 {
    f32_compoundn_mode(x, n, RoundMode::ToNearest)
}

/// Single-precision `compoundn` under `mode`.
pub fn f32_compoundn_mode(x: f32, n: i64, mode: RoundMode) -> f32 {
    if is_signaling_f32(x) {
        return fp_invalid_f32(x);
    }
    if x.is_nan() {
        return if n == 0 { 1.0 } else { x };
    }
    if x < -1.0 {
        return fp_invalid_f32(f32::NAN);
    }
    if x == -1.0 {
        return if n == 0 {
            1.0
        } else if n > 0 {
            0.0
        } else {
            fp_divbyzero_f32(false)
        };
    }
    if n == 1 {
        let r = x + 1.0;
        if x.is_finite() && !r.is_finite() {
            crate::errno::set_errno(crate::errno::ERANGE);
        }
        return r;
    }
    let r64 = f64_compoundn_mode(f64::from(x), n, mode);
    let finite_nz = x.is_finite() && x != 0.0 && x != -1.0;
    if finite_nz && r64.is_finite() {
        let r32 = r64 as f32;
        if !r32.is_finite() {
            return fp_overflow_f32(r64.is_sign_negative());
        }
        if r32 == 0.0 && r64 != 0.0 {
            return fp_underflow_f32(r64.is_sign_negative());
        }
        return r32;
    }
    r64 as f32
}

/// Compute `copysign(|x|^(1/abs_n), x)` via binary128 `pow` for odd-root ULP.
///
/// Caller must reject even `abs_n` with `x < 0`.
pub fn f64_rootn_abs_pow(x: f64, abs_n: u64) -> f64 {
    let ax = f64_abs(x);
    // `abs_n` as f64 is exact for every `|long long|` magnitude we accept.
    let inv_n = crate::mathl::div(
        crate::mathl::Fp128::from_f64(1.0),
        crate::mathl::Fp128::from_f64(abs_n as f64),
    );
    let r = crate::mathl::pow(crate::mathl::Fp128::from_f64(ax), inv_n);
    let out = fp128_to_f64_checked(r);
    if x.is_sign_negative() {
        -out
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_sqrt_fmod_roundeven_and_trig_are_exact() {
        for &v in &[0.0_f64, -0.0, 1.0, 2.0, 3.0, 4.0, 1e-308, 1e300, 123456.789] {
            let s = f64_sqrt(v);
            assert!((s * s - v).abs() <= v * 1e-15 + f64::MIN_POSITIVE);
        }
        assert!(f64_sqrt(-1.0).is_nan());
        assert_eq!(f64_sqrt(f64::INFINITY), f64::INFINITY);
        assert_eq!(f64_sqrt(-0.0).to_bits(), (-0.0_f64).to_bits());

        assert_eq!(f64_round_even(0.5).to_bits(), 0.0_f64.to_bits());
        assert_eq!(f64_round_even(-0.5).to_bits(), (-0.0_f64).to_bits());
        assert_eq!(f64_round_even(2.5), 2.0);
        assert_eq!(f64_round_even(3.5), 4.0);

        assert!((f64_fmod(5.5, 2.0) - 1.5).abs() < 1e-15);
        assert!((f64_fmod(-5.5, 2.0) + 1.5).abs() < 1e-15);
        assert!((sin(FRAC_PI_2) - 1.0).abs() < 1e-15);
        assert!((pow(2.0, 10.0) - 1024.0).abs() < 1e-12);
    }

    #[test]
    fn fma_cbrt_erf_gamma_and_hyperbolic_inverses_are_accurate() {
        // Cancellation that naive `a * b + c` fails completely:
        let x = 1.0 + f64::EPSILON;
        let y = 1.0 - f64::EPSILON;
        assert_eq!(f64_fma(x, y, -1.0), -(f64::EPSILON * f64::EPSILON));
        assert!((f64_cbrt(27.0) - 3.0).abs() < 1e-15);
        assert!((f64_cbrt(-8.0) + 2.0).abs() < 1e-15);
        assert!((f64_erf(1.0) - 0.842_700_792_949_714_9).abs() < 1e-14);
        assert!((f64_erfc(2.0) - 0.004_677_734_981_047_266).abs() < 1e-15);
        assert!((f64_tgamma(5.0) - 24.0).abs() < 1e-12);
        assert!((f64_tgamma(0.5) - f64_sqrt(PI)).abs() < 1e-14);
        let (lg, sgn) = f64_lgamma_r(-0.5);
        assert_eq!(sgn, -1);
        assert!((lg - log(2.0 * f64_sqrt(PI))).abs() < 1e-13);
        assert!((f64_asinh(sinh(1.5)) - 1.5).abs() < 1e-14);
        assert!((f64_acosh(cosh(1.5)) - 1.5).abs() < 1e-14);
        assert!((f64_atanh(tanh(0.75)) - 0.75).abs() < 1e-14);
    }
}
