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
pub fn f64_sqrt(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x < 0.0 {
        return f64::NAN;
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
    // Bit 0 of `q` is the half-ULP bit; odd `q` cannot be exact because `m_big` is even,
    // so odd `q` always rounds up and even `q` always truncates.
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

    if uy == 0 || uy > 0x7ff0_0000_0000_0000 || ex == 0x7ff {
        #[allow(
            clippy::eq_op,
            reason = "raises FE_INVALID on 0/0 or inf/inf per IEEE 754"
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

    if uy == 0 || uy > 0x7f80_0000 || ex == 0xff {
        #[allow(
            clippy::eq_op,
            reason = "raises FE_INVALID on 0/0 or inf/inf per IEEE 754"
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

/// Scales `x` by `2^n` (`scalbn`).
pub fn scalbn(mut x: c_double, mut n: c_int) -> c_double {
    const TWO54: f64 = f64::from_bits(0x4350_0000_0000_0000);
    const TWO1023: f64 = f64::from_bits(0x7fe0_0000_0000_0000);
    const TWOM1022: f64 = f64::from_bits(0x0010_0000_0000_0000);

    if n > 1023 {
        x *= TWO1023;
        n -= 1023;
        if n > 1023 {
            x *= TWO1023;
            n -= 1023;
            if n > 1023 {
                n = 1023;
            }
        }
    } else if n < -1022 {
        x *= TWOM1022 * TWO54;
        n += 1022 - 54;
        if n < -1022 {
            x *= TWOM1022 * TWO54;
            n += 1022 - 54;
            if n < -1022 {
                n = -1022;
            }
        }
    }
    let scale = f64::from_bits(((1023 + n) as u64) << 52);
    x * scale
}

/// Scales `x` by `2^n` (`scalbnf`).
pub fn scalbnf(mut x: c_float, mut n: c_int) -> c_float {
    const TWO23: f32 = f32::from_bits(0x4b00_0000);
    const TWO127: f32 = f32::from_bits(0x7f00_0000);
    const TWOM126: f32 = f32::from_bits(0x0080_0000);

    if n > 127 {
        x *= TWO127;
        n -= 127;
        if n > 127 {
            x *= TWO127;
            n -= 127;
            if n > 127 {
                n = 127;
            }
        }
    } else if n < -126 {
        x *= TWOM126 * TWO23;
        n += 126 - 23;
        if n < -126 {
            x *= TWOM126 * TWO23;
            n += 126 - 23;
            if n < -126 {
                n = -126;
            }
        }
    }
    let scale = f32::from_bits(((127 + n) as u32) << 23);
    x * scale
}

/// Safe `frexp(x)` returning `(mantissa, exp)`.
pub fn frexp_pair(mut x: c_double) -> (c_double, c_int) {
    let mut bits = x.to_bits();
    let ee = ((bits >> 52) & 0x7ff) as i32;
    if ee == 0 {
        if x != 0.0 {
            x = scalbn(x, 64);
            bits = x.to_bits();
            let e2 = (((bits >> 52) & 0x7ff) as i32) - 1022 - 64;
            return (
                f64::from_bits((bits & 0x800f_ffff_ffff_ffff) | 0x3fe0_0000_0000_0000),
                e2,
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
pub fn frexpf_pair(mut x: c_float) -> (c_float, c_int) {
    let mut bits = x.to_bits();
    let ee = ((bits >> 23) & 0xff) as i32;
    if ee == 0 {
        if x != 0.0 {
            x = scalbnf(x, 64);
            bits = x.to_bits();
            let e2 = (((bits >> 23) & 0xff) as i32) - 126 - 64;
            return (f32::from_bits((bits & 0x807f_ffff) | 0x3f00_0000), e2);
        }
        return (x, 0);
    } else if ee == 0xff {
        return (x, 0);
    }
    (f32::from_bits((bits & 0x807f_ffff) | 0x3f00_0000), ee - 126)
}

/// Safe `modf(x)` returning `(frac, int)`.
pub fn modf_pair(x: c_double) -> (c_double, c_double) {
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

/// Binary exponent of `x` (`ilogb`).
pub fn ilogb(x: c_double) -> c_int {
    let bits = x.to_bits() & !(1u64 << 63);
    if bits == 0 {
        return i32::MIN;
    }
    let e = (bits >> 52) as i32;
    if e == 0x7ff {
        return if (bits & 0x000f_ffff_ffff_ffff) != 0 {
            i32::MIN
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
        return i32::MIN;
    }
    let e = (bits >> 23) as i32;
    if e == 0xff {
        return if (bits & 0x007f_ffff) != 0 {
            i32::MIN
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
    if !x.is_finite() {
        return x * x;
    }
    if x == 0.0 {
        return -1.0 / 0.0;
    }
    f64::from(ilogb(x))
}

/// Unbiased exponent of `x` (`logbf`).
pub fn logbf(x: c_float) -> c_float {
    if !x.is_finite() {
        return x * x;
    }
    if x == 0.0 {
        return -1.0 / 0.0;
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
    if x == 0.0 {
        return f64_copysign(f64::from_bits(1), y);
    }
    let mut bits = x.to_bits();
    if (x > 0.0) == (x < y) {
        bits += 1;
    } else {
        bits -= 1;
    }
    f64::from_bits(bits)
}

/// Next representable float after `x` toward `y` (`nextafterf`).
pub fn nextafterf(x: c_float, y: c_float) -> c_float {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == y {
        return y;
    }
    if x == 0.0 {
        return f32_copysign(f32::from_bits(1), y);
    }
    let mut bits = x.to_bits();
    if (x > 0.0) == (x < y) {
        bits += 1;
    } else {
        bits -= 1;
    }
    f32::from_bits(bits)
}

/// IEEE remainder (`remainder`).
pub fn remainder(x: c_double, mut y: c_double) -> c_double {
    y = f64_abs(y);
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return f64::NAN;
    }
    let mut r = f64_fmod(x, y);
    let ar = f64_abs(r);
    if ar * 2.0 > y || (ar * 2.0 == y && (f64_abs(f64_trunc(x / y)) % 2.0) != 0.0) {
        r -= f64_copysign(y, r);
    }
    r
}

/// IEEE remainder (`remainderf`).
pub fn remainderf(x: c_float, mut y: c_float) -> c_float {
    y = f32::from_bits(y.to_bits() & !(1u32 << 31));
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return f32::NAN;
    }
    let mut r = f32_fmod(x, y);
    let ar = f32::from_bits(r.to_bits() & !(1u32 << 31));
    if ar * 2.0 > y {
        r -= f32_copysign(y, r);
    }
    r
}

/// Quiet NaN `f64` from optional tag bytes (`nan("")`).
pub fn nan_f64_from_bytes(tag: Option<&[u8]>) -> c_double {
    let payload = match tag {
        Some(b) if !b.is_empty() => {
            crate::strtol::parse_u64_slice(b, 0, false).value & 0x0007_ffff_ffff_ffff
        }
        _ => 0,
    };
    f64::from_bits(0x7ff8_0000_0000_0000 | payload)
}

/// Quiet NaN `f32` from optional tag bytes (`nanf("")`).
pub fn nan_f32_from_bytes(tag: Option<&[u8]>) -> c_float {
    let payload = match tag {
        Some(b) if !b.is_empty() => {
            (crate::strtol::parse_u64_slice(b, 0, false).value as u32) & 0x003f_ffff
        }
        _ => 0,
    };
    f32::from_bits(0x7fc0_0000 | payload)
}

fn rem_pio2(x: f64) -> (i64, f64, f64) {
    const INV_PIO2: f64 = core::f64::consts::FRAC_2_PI;
    const PIO2_1: f64 = f64::from_bits(0x3ff9_21fb_5440_0000);
    const PIO2_1T: f64 = f64::from_bits(0x3dd0_b461_1a62_6331);

    if f64_abs(x) <= FRAC_PI_4 {
        return (0, x, 0.0);
    }
    if f64_abs(x) < 1e9 {
        let fn_ = f64_round_even(x * INV_PIO2);
        let n = fn_ as i64;
        let r = x - fn_ * PIO2_1;
        let w = fn_ * PIO2_1T;
        let y0 = r - w;
        let y1 = (r - y0) - w;
        return (n, y0, y1);
    }
    let two_pi = 2.0 * PI;
    let mut r = f64_fmod(x, two_pi);
    if r > PI {
        r -= two_pi;
    } else if r < -PI {
        r += two_pi;
    }
    let fn_ = f64_round_even(r * INV_PIO2);
    let n = fn_ as i64;
    let r2 = r - fn_ * PIO2_1;
    let w = fn_ * PIO2_1T;
    let y0 = r2 - w;
    let y1 = (r2 - y0) - w;
    (n, y0, y1)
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
fn kernel_tan(x: f64, y: f64, invert: bool) -> f64 {
    let s = kernel_sin(x, y);
    let c = kernel_cos(x, y);
    if invert { -c / s } else { s / c }
}

/// Sine (`sin`).
pub fn sin(x: c_double) -> c_double {
    if !x.is_finite() {
        return f64::NAN;
    }
    if f64_abs(x) <= FRAC_PI_4 {
        return if x == 0.0 { x } else { kernel_sin(x, 0.0) };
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
        return f64::NAN;
    }
    if f64_abs(x) <= FRAC_PI_4 {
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
        return f64::NAN;
    }
    if f64_abs(x) <= FRAC_PI_4 {
        return if x == 0.0 {
            x
        } else {
            kernel_tan(x, 0.0, false)
        };
    }
    let (n, y0, y1) = rem_pio2(x);
    kernel_tan(y0, y1, (n & 1) != 0)
}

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
        return x;
    }
    let ax = f64_abs(x);
    if ax < 1e-9 {
        return x;
    }
    if ax >= 1e16 {
        return f64_copysign(FRAC_PI_2, x);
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
            f64_copysign(PI, y)
        } else {
            y
        };
    }
    if x.is_infinite() && y.is_infinite() {
        let ang = if x > 0.0 { FRAC_PI_4 } else { 3.0 * FRAC_PI_4 };
        return f64_copysign(ang, y);
    }
    if x == 0.0 {
        return f64_copysign(FRAC_PI_2, y);
    }
    let z = atan(f64_abs(y / x));
    if x > 0.0 {
        f64_copysign(z, y)
    } else {
        f64_copysign(PI - z, y)
    }
}

/// Inverse sine (`asin`).
pub fn asin(x: c_double) -> c_double {
    let ax = f64_abs(x);
    if ax > 1.0 || x.is_nan() {
        return f64::NAN;
    }
    if ax == 1.0 {
        return f64_copysign(FRAC_PI_2, x);
    }
    atan2(x, f64_sqrt((1.0 - ax) * (1.0 + ax)))
}

/// Inverse cosine (`acos`).
pub fn acos(x: c_double) -> c_double {
    let ax = f64_abs(x);
    if ax > 1.0 || x.is_nan() {
        return f64::NAN;
    }
    if x == 1.0 {
        return 0.0;
    }
    if x == -1.0 {
        return PI;
    }
    atan2(f64_sqrt((1.0 - ax) * (1.0 + ax)), x)
}

/// Base-e exponential (`exp`).
pub fn exp(x: c_double) -> c_double {
    const LN2_HI: f64 = 6.931_471_803_691_238e-1;
    const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
    const P1: f64 = 1.666_666_666_666_660_2e-1;
    const P2: f64 = -2.777_777_777_701_559_3e-3;
    const P3: f64 = 6.613_756_321_437_934e-5;
    const P4: f64 = -1.653_390_220_546_525_2e-6;
    const P5: f64 = 4.138_136_797_057_238_5e-8;

    if x.is_nan() {
        return x;
    }
    if x > 709.782_712_893_384 {
        return f64::INFINITY;
    }
    if x < -745.133_219_101_941_2 {
        return 0.0;
    }
    if f64_abs(x) < 1e-16 {
        return 1.0 + x;
    }
    let k = f64_round_even(x * LOG2_E) as c_int;
    let kf = f64::from(k);
    let hi = x - kf * LN2_HI;
    let lo = kf * LN2_LO;
    let r = hi - lo;
    let t = r * r;
    let c = r - t * (P1 + t * (P2 + t * (P3 + t * (P4 + t * P5))));
    let y = 1.0 - ((lo - (r * c) / (2.0 - c)) - hi);
    scalbn(y, k)
}

/// Base-2 exponential (`exp2`).
pub fn exp2(x: c_double) -> c_double {
    if x.is_nan() {
        return x;
    }
    if x >= 1024.0 {
        return f64::INFINITY;
    }
    if x <= -1075.0 {
        return 0.0;
    }
    let k = f64_round_even(x);
    let r = (x - k) * LN_2;
    scalbn(exp(r), k as c_int)
}

/// `exp(x) - 1`.
pub fn expm1(x: c_double) -> c_double {
    if f64_abs(x) < 1e-5 {
        let x2 = x * x;
        return x + 0.5 * x2 + x2 * x * (1.0 / 6.0 + x * (1.0 / 24.0 + x / 120.0));
    }
    exp(x) - 1.0
}

/// Natural logarithm (`log`).
pub fn log(mut x: c_double) -> c_double {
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
        return x;
    }
    if x == 0.0 {
        return -f64::INFINITY;
    }
    if x < 0.0 {
        return f64::NAN;
    }
    if x.is_infinite() {
        return x;
    }
    let mut k: c_int = 0;
    let bits = x.to_bits();
    let e = (bits >> 52) as i32;
    if e == 0 {
        x = scalbn(x, 54);
        k -= 54;
    }
    let bits = x.to_bits();
    k += ((bits >> 52) as c_int) - 1023;
    let mut f = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    if f > core::f64::consts::SQRT_2 {
        f *= 0.5;
        k += 1;
    }
    f -= 1.0;
    if f == 0.0 {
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
pub fn log2(x: c_double) -> c_double {
    if !x.is_finite() || x <= 0.0 {
        return log(x);
    }
    let (m, exp_part) = frexp_pair(x);
    if m == 0.5 {
        return f64::from(exp_part - 1);
    }
    log(m) * LOG2_E + f64::from(exp_part)
}

/// Base-10 logarithm (`log10`).
pub fn log10(x: c_double) -> c_double {
    log(x) * LOG10_E
}

/// `log(1 + x)`.
pub fn log1p(x: c_double) -> c_double {
    if f64_abs(x) < 1e-4 {
        let x2 = x * x;
        return x - 0.5 * x2 + x2 * x * (1.0 / 3.0 - x * (0.25 - x * (0.2 - x / 6.0)));
    }
    let u = 1.0 + x;
    if u == 1.0 {
        x
    } else {
        log(u) * (x / (u - 1.0))
    }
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
    let y_is_int = f64_trunc(y) == y;
    let y_is_odd = y_is_int && (f64_fmod(f64_abs(y), 2.0) == 1.0);
    if x == 0.0 {
        if y < 0.0 {
            return if y_is_odd {
                f64_copysign(f64::INFINITY, x)
            } else {
                f64::INFINITY
            };
        }
        return if y_is_odd { x } else { 0.0 };
    }
    if x.is_infinite() {
        let neg_res = x < 0.0 && y_is_odd;
        let mag = if y > 0.0 { f64::INFINITY } else { 0.0 };
        return if neg_res { -mag } else { mag };
    }
    if y.is_infinite() {
        let ax = f64_abs(x);
        return if (ax > 1.0) == (y > 0.0) {
            f64::INFINITY
        } else {
            0.0
        };
    }
    if x < 0.0 {
        if !y_is_int {
            return f64::NAN;
        }
        let mag = exp(y * log(-x));
        return if y_is_odd { -mag } else { mag };
    }
    exp(y * log(x))
}

/// Hyperbolic sine (`sinh`).
pub fn sinh(x: c_double) -> c_double {
    let ax = f64_abs(x);
    if ax.is_nan() || ax.is_infinite() {
        return x;
    }
    if ax < 22.0 {
        let t = expm1(ax);
        if ax < 1.0 {
            return f64_copysign(0.5 * (2.0 * t - t * t / (t + 1.0)), x);
        }
        return f64_copysign(0.5 * (t + t / (t + 1.0)), x);
    }
    let w = exp(0.5 * ax);
    let t = 0.5 * w;
    f64_copysign(t * w, x)
}

/// Hyperbolic cosine (`cosh`).
pub fn cosh(x: c_double) -> c_double {
    let ax = f64_abs(x);
    if ax.is_nan() {
        return x;
    }
    if ax < 22.0 {
        let t = exp(ax);
        return 0.5 * (t + 1.0 / t);
    }
    let w = exp(0.5 * ax);
    (0.5 * w) * w
}

/// Hyperbolic tangent (`tanh`).
pub fn tanh(x: c_double) -> c_double {
    if x.is_nan() {
        return x;
    }
    let ax = f64_abs(x);
    if ax > 22.0 {
        return f64_copysign(1.0, x);
    }
    let t = expm1(2.0 * ax);
    f64_copysign(t / (t + 2.0), x)
}

/// Euclidean norm `sqrt(x^2 + y^2)` (`hypot`).
pub fn hypot(x: c_double, y: c_double) -> c_double {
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
    if a == 0.0 {
        return 0.0;
    }
    let r = b / a;
    a * f64_sqrt(1.0 + r * r)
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
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = f64_trunc(x);
    if x < 0.0 && t != x { t - 1.0 } else { t }
}

/// Floor of `f32` (`floorf`).
#[inline]
pub const fn f32_floor(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = f32_trunc(x);
    if x < 0.0 && t != x { t - 1.0 } else { t }
}

/// Ceiling of `f64` (`ceil`).
#[inline]
pub const fn f64_ceil(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = f64_trunc(x);
    if x > 0.0 && t != x { t + 1.0 } else { t }
}

/// Ceiling of `f32` (`ceilf`).
#[inline]
pub const fn f32_ceil(x: f32) -> f32 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = f32_trunc(x);
    if x > 0.0 && t != x { t + 1.0 } else { t }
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

/// Pure IEEE-754 `sqrtf(x)`.
pub fn f32_sqrt(x: f32) -> f32 {
    if x.is_nan() {
        return x;
    }
    if x < 0.0 {
        return f32::NAN;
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
    let q = isqrt_u128(u128::from(m) << 25);
    let mant = ((q + 1) >> 1) as u32;
    let out_exp = ((e >> 1) + 127) as u32;
    f32::from_bits((out_exp << 23) | (mant & ((1u32 << 23) - 1)))
}

/// Positive difference `max(x - y, 0)` (`fdim`).
#[inline]
pub fn f64_fdim(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x > y { x - y } else { 0.0 }
}

/// Positive difference `max(x - y, 0)` (`fdimf`).
#[inline]
pub fn f32_fdim(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x > y { x - y } else { 0.0 }
}

/// IEEE-754 `fmax(x, y)`.
#[inline]
pub fn f64_fmax(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x == 0.0 && y == 0.0 {
        if (x.to_bits() >> 63) == 0 { x } else { y }
    } else if x >= y {
        x
    } else {
        y
    }
}

/// IEEE-754 `fmaxf(x, y)`.
#[inline]
pub fn f32_fmax(x: f32, y: f32) -> f32 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x == 0.0 && y == 0.0 {
        if (x.to_bits() >> 31) == 0 { x } else { y }
    } else if x >= y {
        x
    } else {
        y
    }
}

/// IEEE-754 `fmin(x, y)`.
#[inline]
pub fn f64_fmin(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x == 0.0 && y == 0.0 {
        if (x.to_bits() >> 63) != 0 { x } else { y }
    } else if x <= y {
        x
    } else {
        y
    }
}

/// IEEE-754 `fminf(x, y)`.
#[inline]
pub fn f32_fmin(x: f32, y: f32) -> f32 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x == 0.0 && y == 0.0 {
        if (x.to_bits() >> 31) != 0 { x } else { y }
    } else if x <= y {
        x
    } else {
        y
    }
}

/// IEEE remainder plus low quotient bits (`remquo`).
pub fn f64_remquo(x: f64, y: f64) -> (f64, c_int) {
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return (remainder(x, y), 0);
    }
    let sx = (x.to_bits() >> 63) != 0;
    let sy = (y.to_bits() >> 63) != 0;
    let ax = f64_abs(x);
    let mut ay = f64_abs(y);
    if ay >= f64::from_bits(0x7fc0_0000_0000_0000) {
        return (x, 0);
    }
    let mut q: u32 = 0;
    let mut r = if ay < f64::from_bits(0x7fe0_0000_0000_0000) {
        let period = 8.0 * ay;
        let rem8 = f64_fmod(ax, if period.is_finite() { period } else { ay });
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
    } else {
        ax
    };
    ay *= 0.5;
    if r > ay || (r == ay && (q & 1) != 0) {
        r -= 2.0 * ay;
        q = q.wrapping_add(1);
    }
    let quo = ((q & 0x7f) as i32) * if sx ^ sy { -1 } else { 1 };
    let res = if sx { -r } else { r };
    (res, quo)
}

/// Single-precision `remquof`.
pub fn f32_remquo(x: f32, y: f32) -> (f32, c_int) {
    let (r, q) = f64_remquo(f64::from(x), f64::from(y));
    (r as f32, q)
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

/// Exact IEEE-754 fused multiply-add `a * b + c` (`fma`).
pub fn f64_fma(a: f64, b: f64, c: f64) -> f64 {
    if a.is_nan() || b.is_nan() || c.is_nan() {
        return a * b + c;
    }
    if a.is_infinite() || b.is_infinite() || c.is_infinite() {
        return a * b + c;
    }
    if a == 0.0 || b == 0.0 {
        let prod_sign = ((a.to_bits() ^ b.to_bits()) >> 63) != 0;
        if c == 0.0 {
            let c_sign = (c.to_bits() >> 63) != 0;
            return if prod_sign && c_sign { -0.0 } else { 0.0 };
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
        return encode_f64_round(sp, ep, prod << 1, false);
    }

    let (sc, ec, mc) = decode_f64_norm(c);
    let c_shifted = u128::from(mc) << 74; // top bit at 126

    let (hi_s, hi_e, hi_m, lo_s, lo_e, lo_m) = if ep >= ec {
        (sp, ep, prod, sc, ec, c_shifted)
    } else {
        (sc, ec, c_shifted, sp, ep, prod)
    };

    let diff = (hi_e - lo_e) as u32;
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
        return 0.0;
    } else {
        (lo_s, lo_hi - hi_m, 0)
    };

    if res_hi == 0 && res_lo == 0 {
        return if sticky {
            f64::from_bits(if res_sign { 1u64 << 63 } else { 0 })
        } else {
            0.0
        };
    }

    // `hi_m` had its MSB at bit 126, so `res_hi` may have carry at bit 127 or leading zeros.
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

    encode_f64_round(res_sign, res_e, res_hi, sticky)
}

fn encode_f64_round(sign: bool, mut exp: i32, mut norm_hi: u128, mut sticky: bool) -> f64 {
    let sbit = if sign { 1u64 << 63 } else { 0 };
    if exp < -1022 {
        let shift = (-1022 - exp) as u32;
        if shift >= 128 {
            return f64::from_bits(sbit);
        }
        sticky |= (norm_hi & ((1u128 << shift) - 1)) != 0;
        norm_hi >>= shift;
        exp = -1023;
    }

    // `norm_hi` has mantissa bits in `127..75` (53 bits).
    let rem = norm_hi & ((1u128 << 75) - 1);
    let half = 1u128 << 74;
    let mut mant = (norm_hi >> 75) as u64;
    if rem > half || (rem == half && (sticky || (mant & 1) != 0)) {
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
        return f64::from_bits(sbit | (0x7ffu64 << 52));
    }
    if exp == -1023 {
        return f64::from_bits(sbit | (mant & ((1u64 << 52) - 1)));
    }
    let ebits = ((exp + 1023) as u64) << 52;
    f64::from_bits(sbit | ebits | (mant & ((1u64 << 52) - 1)))
}

/// Exact IEEE-754 single-precision fused multiply-add (`fmaf`).
pub fn f32_fma(a: f32, b: f32, c: f32) -> f32 {
    if a.is_nan()
        || b.is_nan()
        || c.is_nan()
        || a.is_infinite()
        || b.is_infinite()
        || c.is_infinite()
    {
        return a * b + c;
    }
    if a == 0.0 || b == 0.0 {
        let prod_sign = ((a.to_bits() ^ b.to_bits()) >> 31) != 0;
        if c == 0.0 {
            let c_sign = (c.to_bits() >> 31) != 0;
            return if prod_sign && c_sign { -0.0 } else { 0.0 };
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
            return 0.0;
        } else {
            (ls, he + 1, lshifted - hm, stk)
        }
    };
    if res_m == 0 {
        return 0.0;
    }
    let lz = res_m.leading_zeros();
    res_m <<= lz;
    res_e -= lz as i32;
    let sbit = if res_sign { 1u32 << 31 } else { 0 };
    if res_e < -126 {
        let shift = (-126 - res_e) as u32;
        if shift >= 128 {
            return f32::from_bits(sbit);
        }
        sticky |= (res_m & ((1u128 << shift) - 1)) != 0;
        res_m >>= shift;
        res_e = -127;
    }
    let rem = res_m & ((1u128 << 104) - 1);
    let half = 1u128 << 103;
    let mut mant = (res_m >> 104) as u32;
    if rem > half || (rem == half && (sticky || (mant & 1) != 0)) {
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
        return f32::from_bits(sbit | (0xffu32 << 23));
    }
    if res_e == -127 {
        return f32::from_bits(sbit | (mant & ((1u32 << 23) - 1)));
    }
    f32::from_bits(sbit | (((res_e + 127) as u32) << 23) | (mant & ((1u32 << 23) - 1)))
}

/// Cube root of `f64` (`cbrt`).
pub fn f64_cbrt(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let sign = x.to_bits() & (1u64 << 63);
    let mut ax = f64_abs(x);
    let mut scale = 1.0_f64;
    if ax < f64::from_bits(0x0010_0000_0000_0000) {
        ax *= 18014398509481984.0; // 2^54
        scale = 1.0 / 262144.0; // 2^-18
    }
    let hx = (ax.to_bits() >> 32) as u32;
    let t_hi = hx / 3 + 715_094_163;
    let mut r = f64::from_bits(u64::from(t_hi) << 32);
    for _ in 0..4 {
        let r3 = r * r * r;
        r *= (r3 + 2.0 * ax) / (2.0 * r3 + ax);
    }
    f64::from_bits((r * scale).to_bits() | sign)
}

/// Inverse hyperbolic sine (`asinh`).
pub fn f64_asinh(x: f64) -> f64 {
    let ax = f64_abs(x);
    if ax.is_nan() || ax.is_infinite() || ax < 1.86e-9 {
        return x;
    }
    let res = if ax > 268_435_456.0 {
        log(ax) + LN_2
    } else if ax > 2.0 {
        log(2.0 * ax + 1.0 / (f64_sqrt(ax * ax + 1.0) + ax))
    } else {
        let t = ax * ax;
        log1p(ax + t / (1.0 + f64_sqrt(1.0 + t)))
    };
    f64_copysign(res, x)
}

/// Inverse hyperbolic cosine (`acosh`).
pub fn f64_acosh(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x < 1.0 {
        return f64::NAN;
    }
    if x == 1.0 {
        return 0.0;
    }
    if x > 268_435_456.0 {
        return log(x) + LN_2;
    }
    if x > 2.0 {
        return log(2.0 * x - 1.0 / (x + f64_sqrt(x * x - 1.0)));
    }
    let t = x - 1.0;
    log1p(t + f64_sqrt(2.0 * t + t * t))
}

/// Inverse hyperbolic tangent (`atanh`).
pub fn f64_atanh(x: f64) -> f64 {
    let ax = f64_abs(x);
    if ax.is_nan() {
        return x;
    }
    if ax > 1.0 {
        return f64::NAN;
    }
    if ax == 1.0 {
        return f64_copysign(f64::INFINITY, x);
    }
    if ax < 1.86e-9 {
        return x;
    }
    let res = if ax < 0.5 {
        let t = ax + ax;
        0.5 * log1p(t + t * ax / (1.0 - ax))
    } else {
        0.5 * log1p((ax + ax) / (1.0 - ax))
    };
    f64_copysign(res, x)
}

const TWO_OVER_SQRT_PI: f64 = core::f64::consts::FRAC_2_SQRT_PI;
const INV_SQRT_PI: f64 = 0.564_189_583_547_756_3;

fn erf_small_pos(x: f64) -> f64 {
    let x2 = x * x;
    let two_x2 = 2.0 * x2;
    let mut term = 1.0;
    let mut sum = 1.0;
    for k in 1..40 {
        term *= two_x2 / f64::from(2 * k + 1);
        sum += term;
        if term < 1e-17 * sum {
            break;
        }
    }
    TWO_OVER_SQRT_PI * exp(-x2) * x * sum
}

fn erfc_cf_pos(x: f64) -> f64 {
    let mut f = 0.0_f64;
    let steps = if x >= 4.0 { 28 } else { 52 };
    let mut n = steps;
    while n >= 1 {
        f = (f64::from(n) * 0.5) / (x + f);
        n -= 1;
    }
    exp(-x * x) * INV_SQRT_PI / (x + f)
}

/// Error function `erf(x)`.
pub fn f64_erf(x: f64) -> f64 {
    if x.is_nan() || x == 0.0 {
        return x;
    }
    let ax = f64_abs(x);
    if ax >= 6.0 {
        return f64_copysign(1.0, x);
    }
    let res = if ax < 1.5 {
        erf_small_pos(ax)
    } else {
        1.0 - erfc_cf_pos(ax)
    };
    f64_copysign(res, x)
}

/// Complementary error function `erfc(x)`.
pub fn f64_erfc(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x <= -6.0 {
        return 2.0;
    }
    if x >= 27.5 {
        return 0.0;
    }
    if x < 0.0 {
        return 2.0 - f64_erfc(-x);
    }
    if x < 1.5 {
        1.0 - erf_small_pos(x)
    } else {
        erfc_cf_pos(x)
    }
}

const LANCZOS_G: f64 = 7.0;
const LANCZOS_C: [f64; 9] = [
    0.999_999_999_999_809_9,
    676.520_368_121_885_1,
    -1_259.139_216_722_402_8,
    771.323_428_777_653_1,
    -176.615_029_162_140_6,
    12.507_343_278_686_905,
    -0.138_571_095_265_720_12,
    9.984_369_578_019_572e-6,
    1.505_632_735_149_311_6e-7,
];
const SQRT_2_PI: f64 = 2.506_628_274_631_000_7;
const LN_SQRT_2_PI: f64 = 0.918_938_533_204_672_7;

fn lanczos_sum(z: f64) -> f64 {
    let mut acc = LANCZOS_C[0];
    for (i, &c) in LANCZOS_C.iter().enumerate().skip(1) {
        acc += c / (z + i as f64);
    }
    acc
}

/// Natural log of `|Gamma(x)|` plus `signgam` (`lgamma_r`).
pub fn f64_lgamma_r(x: f64) -> (f64, c_int) {
    if x.is_nan() {
        return (x, 1);
    }
    if x.is_infinite() {
        return (f64::INFINITY, 1);
    }
    if x == 1.0 || x == 2.0 {
        return (0.0, 1);
    }
    if x <= 0.0 && f64_trunc(x) == x {
        return (f64::INFINITY, 1);
    }
    if x < 0.5 {
        let sin_pi = sin(PI * x);
        let sign = if sin_pi < 0.0 { -1 } else { 1 };
        let (lg_comp, _) = f64_lgamma_r(1.0 - x);
        return (log(PI / f64_abs(sin_pi)) - lg_comp, sign);
    }
    let z = x - 1.0;
    let t = z + LANCZOS_G + 0.5;
    let val = LN_SQRT_2_PI + (z + 0.5) * log(t) - t + log(lanczos_sum(z));
    (val, 1)
}

/// Gamma function `tgamma(x)`.
pub fn f64_tgamma(x: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if x == 0.0 {
        return f64_copysign(f64::INFINITY, x);
    }
    if x < 0.0 && f64_trunc(x) == x {
        return f64::NAN;
    }
    if x.is_infinite() {
        return if x > 0.0 { f64::INFINITY } else { f64::NAN };
    }
    if x > 171.6243769563027 {
        return f64::INFINITY;
    }
    if x < 0.5 {
        let s = sin(PI * x);
        return PI / (s * f64_tgamma(1.0 - x));
    }
    let z = x - 1.0;
    let t = z + LANCZOS_G + 0.5;
    SQRT_2_PI * pow(t, z + 0.5) * exp(-t) * lanczos_sum(z)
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
