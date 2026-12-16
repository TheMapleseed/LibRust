//! Extended/quad-precision `long double` soft representation, encoding, and decoding
//! for `x86_64` (80-bit x87) and `aarch64` (128-bit IEEE binary128).

/// Number of significand precision bits in `long double` on the active target.
#[cfg(target_arch = "x86_64")]
pub const MANT_BITS: u32 = 64;
/// Number of significand precision bits in `long double` on the active target.
#[cfg(target_arch = "aarch64")]
pub const MANT_BITS: u32 = 113;

/// Portable unpacked `long double` representation:
/// finite value is `(-1)^neg * sig * 2^exp2`, with `sig` normalized to `MANT_BITS`
/// (MSB at bit `MANT_BITS - 1`) for normal numbers, or `< 2^(MANT_BITS - 1)` for subnormals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongDouble {
    /// Sign bit (`true` for negative).
    pub neg: bool,
    /// Zero sentinel.
    pub is_zero: bool,
    /// Infinity sentinel.
    pub is_inf: bool,
    /// NaN sentinel.
    pub is_nan: bool,
    /// Unpacked significand bits.
    pub sig: u128,
    /// Unbiased binary exponent of the LSB of `sig`.
    pub exp2: i32,
}

impl LongDouble {
    /// Constructs a signed zero `LongDouble`.
    #[inline]
    pub const fn zero(neg: bool) -> Self {
        Self {
            neg,
            is_zero: true,
            is_inf: false,
            is_nan: false,
            sig: 0,
            exp2: 0,
        }
    }

    /// Constructs a signed infinity `LongDouble`.
    #[inline]
    pub const fn infinity(neg: bool) -> Self {
        Self {
            neg,
            is_zero: false,
            is_inf: true,
            is_nan: false,
            sig: 0,
            exp2: 0,
        }
    }

    /// Constructs a quiet NaN `LongDouble`.
    #[inline]
    pub const fn nan(neg: bool) -> Self {
        Self {
            neg,
            is_zero: false,
            is_inf: false,
            is_nan: true,
            sig: 0,
            exp2: 0,
        }
    }
}

/// Converts a `LongDouble` to `f64`, rounding to the nearest representable value.
///
/// For NaN, infinity, and zero, the standard IEEE 754 special values are returned.
/// For finite values, the conversion truncates the mantissa to 52 bits (double precision),
/// which is sufficient for monetary values up to ~10^15.
pub fn ldbl_to_f64(ld: &LongDouble) -> f64 {
    if ld.is_nan {
        return f64::NAN;
    }
    if ld.is_inf {
        return if ld.neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    if ld.is_zero || ld.sig == 0 {
        return if ld.neg { -0.0_f64 } else { 0.0_f64 };
    }
    // `value = (-1)^neg * sig * 2^exp2`, sig has MSB at bit `MANT_BITS - 1` (normalized).
    // Find position of MSB in sig (0-indexed within u128).
    let msb_pos = 127 - ld.sig.leading_zeros() as i32; // position of leading 1 bit
    // Unbiased exponent of the implicit leading bit in f64 format
    let f64_exp_unbiased = ld.exp2 as i64 + msb_pos as i64;
    // f64 biased exponent (bias = 1023, normal range 1–2046)
    let biased = f64_exp_unbiased + 1023;
    if biased <= 0 {
        // Underflow to zero (subnormals not needed for monetary formatting).
        return if ld.neg { -0.0_f64 } else { 0.0_f64 };
    }
    if biased >= 2047 {
        return if ld.neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    // Extract the top 52 mantissa bits (excluding the implicit leading 1).
    // sig has its implicit-1 at bit msb_pos within the u128.
    let mantissa: u64 = if msb_pos >= 52 {
        // Shift right so that bit msb_pos becomes the implicit bit at position 52.
        let shift = msb_pos - 52;
        // Round-to-nearest: check the guard bit and sticky bits.
        let guard = (ld.sig >> (shift - 1) as u32) & 1;
        let sticky = (ld.sig & ((1u128 << (shift - 1)) - 1)) != 0;
        let m = (ld.sig >> shift as u32) as u64 & 0x000F_FFFF_FFFF_FFFF;
        // Add rounding increment.
        let round = if guard == 1 && (sticky || (m & 1) == 1) {
            1u64
        } else {
            0
        };
        m.wrapping_add(round)
    } else {
        // sig smaller than f64 mantissa; shift left to fill.
        let shift = 52 - msb_pos;
        (ld.sig << shift as u32) as u64 & 0x000F_FFFF_FFFF_FFFF
    };
    // Check for mantissa overflow (carry into exponent after rounding).
    let (biased_final, mantissa_final) = if mantissa >> 52 != 0 {
        (biased + 1, mantissa & 0x000F_FFFF_FFFF_FFFF)
    } else {
        (biased, mantissa)
    };
    if biased_final >= 2047 {
        return if ld.neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let bits: u64 = ((ld.neg as u64) << 63) | ((biased_final as u64) << 52) | mantissa_final;
    f64::from_bits(bits)
}

/// Packs `(neg, sig, exp2, sticky)` into an exact `LongDouble` rounded to `MANT_BITS`
/// using round-to-nearest-ties-to-even, returning `(value, range_error)`.
pub fn pack_ldbl(neg: bool, sig: u128, exp2: i32, sticky: bool) -> (LongDouble, bool) {
    let (v, range_err, _inexact) =
        pack_ldbl_mode(neg, sig, exp2, sticky, crate::math::RoundMode::ToNearest);
    (v, range_err)
}

/// Packs `(neg, sig, exp2, sticky)` into `LongDouble` using the specified rounding mode,
/// returning `(value, range_error, inexact)`.
pub fn pack_ldbl_mode(
    neg: bool,
    sig: u128,
    exp2: i32,
    sticky: bool,
    mode: crate::math::RoundMode,
) -> (LongDouble, bool, bool) {
    pack_mant_bits::<MANT_BITS>(neg, sig, exp2, sticky, mode)
}

/// Packs into IEEE binary128 bits (`113`-bit significand), independent of `long double` width.
///
/// Returns `(bits, range_error, inexact)`.
pub fn pack_binary128_mode(
    neg: bool,
    sig: u128,
    exp2: i32,
    sticky: bool,
    mode: crate::math::RoundMode,
) -> (u128, bool, bool) {
    let (v, range_err, inexact) = pack_mant_bits::<113>(neg, sig, exp2, sticky, mode);
    (to_raw_u128(v), range_err, inexact)
}

/// Rounds `(neg, sig, exp2, sticky)` to `MB` significand bits.
fn pack_mant_bits<const MB: u32>(
    neg: bool,
    mut sig: u128,
    mut exp2: i32,
    mut sticky: bool,
    mode: crate::math::RoundMode,
) -> (LongDouble, bool, bool) {
    if sig == 0 {
        return (LongDouble::zero(neg), false, false);
    }

    let lz = sig.leading_zeros() as i32;
    if lz == 0 {
        if (sig & 1) != 0 {
            sticky = true;
        }
        sig >>= 1;
        exp2 += 1;
    } else if lz > 1 {
        sig <<= (lz - 1) as u32;
        exp2 -= lz - 1;
    }

    let mut unbiased = exp2 + 126;
    let mut shift = 126 - (MB as i32 - 1);
    let min_exp = -16382i32;
    // Tininess detection matches glibc `tininess.h`: before rounding on
    // AArch64, after rounding on x86. Before-rounding records tininess from the
    // unbounded magnitude; after-rounding only raises when the delivered value
    // remains subnormal (rounding may graduate a tiny value to `min_normal`).
    let tiny_before_rounding = unbiased < min_exp;

    if unbiased < min_exp {
        let extra = min_exp - unbiased;
        if extra > MB as i32 {
            let away = (mode == crate::math::RoundMode::Downward && neg)
                || (mode == crate::math::RoundMode::Upward && !neg);
            let out = if away {
                LongDouble {
                    neg,
                    is_zero: false,
                    is_inf: false,
                    is_nan: false,
                    sig: 1,
                    exp2: min_exp - (MB as i32 - 1),
                }
            } else {
                LongDouble::zero(neg)
            };
            return (out, true, true);
        }
        shift += extra;
        unbiased = min_exp - 1;
    }

    let round_pos = (shift - 1) as u32;
    let round_mask = 1u128 << round_pos;
    let sticky_mask = round_mask - 1;
    let rem_below = sig & (round_mask | sticky_mask);
    let dropped_low = (sig & sticky_mask) != 0;
    let round = (sig & round_mask) != 0;
    if dropped_low {
        sticky = true;
    }
    let inexact = sticky || round;
    let mut mant = sig >> (shift as u32);
    // Soft-fp after-rounding helpers (`_FP_TININESS_AFTER_ROUNDING`).
    let above_mid = rem_below > round_mask || (rem_below == round_mask && sticky);
    // Inclusive: `…ep-16384` lands exactly on the ¾ boundary and must stay
    // quiet under after-rounding tininess (glibc `underflow:before-rounding`).
    let upper_quarter = rem_below >= round_mask + (round_mask >> 1);

    let round_up = match mode {
        crate::math::RoundMode::ToNearest => round && (sticky || (mant & 1) != 0),
        crate::math::RoundMode::TowardZero => false,
        crate::math::RoundMode::Downward => neg && inexact,
        crate::math::RoundMode::Upward => !neg && inexact,
    };
    if round_up {
        mant += 1;
        if unbiased == min_exp - 1 && mant == (1u128 << (MB - 1)) {
            unbiased = min_exp;
        } else if mant == (1u128 << MB) {
            mant >>= 1;
            unbiased += 1;
        }
    }

    if unbiased > 16383 {
        let trunc_max = (mode == crate::math::RoundMode::TowardZero)
            || (mode == crate::math::RoundMode::Downward && !neg)
            || (mode == crate::math::RoundMode::Upward && neg);
        let val = if trunc_max {
            LongDouble {
                neg,
                is_zero: false,
                is_inf: false,
                is_nan: false,
                sig: (1u128 << MB) - 1,
                exp2: 16383 - (MB as i32 - 1),
            }
        } else {
            LongDouble::infinity(neg)
        };
        return (val, true, true);
    }
    if mant == 0 {
        return (LongDouble::zero(neg), true, inexact);
    }

    let final_exp2 = if unbiased == min_exp - 1 {
        min_exp - (MB as i32 - 1)
    } else {
        unbiased - (MB as i32 - 1)
    };
    let delivered_subnormal = unbiased < min_exp;
    // AArch64: before-rounding. x86 after-rounding: always UF for a still-
    // subnormal result; when rounding lifts to `min_normal`, match soft-fp —
    // directed modes suppress above the mid-tie; nearest/toward-zero suppress
    // from the inclusive upper-quarter boundary (`…ep-16384 × 1` is quiet,
    // `…cp-16384 × 1` and `…cp × (1+ε)` still raise).
    let range_err = inexact
        && if cfg!(target_arch = "x86_64") {
            if delivered_subnormal {
                true
            } else if tiny_before_rounding {
                let suppress = match mode {
                    crate::math::RoundMode::Upward | crate::math::RoundMode::Downward => {
                        above_mid
                    }
                    crate::math::RoundMode::ToNearest
                    | crate::math::RoundMode::TowardZero => upper_quarter,
                };
                !suppress
            } else {
                false
            }
        } else {
            tiny_before_rounding
        };
    (
        LongDouble {
            neg,
            is_zero: false,
            is_inf: false,
            is_nan: false,
            sig: mant,
            exp2: final_exp2,
        },
        range_err,
        inexact,
    )
}

/// Converts significant decimal digits `digits[..]` (`digits[0] != b'0'`,
/// with optional sticky tail already accounted for via trailing `'1'`) where
/// the least-significant digit is at `10^p10`.
pub fn dec_to_ldbl(digits: &[u8], p10: i32, neg: bool) -> (LongDouble, bool) {
    if digits.is_empty() {
        return (LongDouble::zero(neg), false);
    }
    let ndig = digits.len() as i32;
    let hi10 = p10.saturating_add(ndig).saturating_sub(1);
    if hi10 > 4935 {
        return (LongDouble::infinity(neg), true);
    }
    if hi10 < -4970 {
        return (LongDouble::zero(neg), true);
    }

    const BASE: u64 = 1_000_000_000;
    const POW10: [u32; 9] = [
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
    ];
    const R: usize = 640;
    let mut x = [0u32; 1300];
    let mut a = x.len();
    let mut z = 0usize;

    for (idx, &dch) in digits.iter().enumerate() {
        let d = u32::from(dch - b'0');
        if d == 0 {
            continue;
        }
        let pos = p10 + (ndig - 1 - idx as i32);
        let limb = ((R as i32) - pos.div_euclid(9)) as usize;
        let p = POW10[pos.rem_euclid(9) as usize];
        x[limb] += d * p;
        if limb < a {
            a = limb;
        }
        if limb + 1 > z {
            z = limb + 1;
        }
    }
    if a >= z {
        return (LongDouble::zero(neg), false);
    }

    let read_int_u128 = |buf: &[u32; 1300], lo: usize| -> Option<u128> {
        if lo > R {
            return Some(0);
        }
        if R - lo >= 5 {
            return None;
        }
        let mut acc: u128 = 0;
        for &limb in &buf[lo..=R] {
            acc = acc.checked_mul(u128::from(BASE))?;
            acc = acc.checked_add(u128::from(limb))?;
        }
        Some(acc)
    };

    let limit_hi = 1u128 << (MANT_BITS + 2);
    let limit_lo = 1u128 << (MANT_BITS + 1);
    let fast_div_thresh = 1u128 << (MANT_BITS + 11);
    let fast_mul_thresh = 1u128 << (MANT_BITS - 28);

    let mut e2: i32 = 0;
    let mut sticky = false;

    loop {
        let too_big = match read_int_u128(&x, a) {
            None => true,
            Some(v) => v >= limit_hi,
        };
        if !too_big {
            break;
        }
        let sh: u32 = match read_int_u128(&x, a) {
            None => 9,
            Some(v) if v >= fast_div_thresh => 9,
            Some(_) => 1,
        };
        let div = 1u64 << sh;
        let mut rem: u64 = 0;
        for limb in &mut x[a..z] {
            let v = rem * BASE + u64::from(*limb);
            *limb = (v / div) as u32;
            rem = v % div;
        }
        if rem != 0 {
            if z <= R + 4 {
                x[z] = (rem * (BASE >> sh)) as u32;
                z += 1;
            } else {
                sticky = true;
            }
        }
        while a < z && a <= R && x[a] == 0 {
            a += 1;
        }
        while z > R + 4 {
            if x[z - 1] != 0 {
                sticky = true;
            }
            z -= 1;
        }
        while z > a + 1 && x[z - 1] == 0 {
            z -= 1;
        }
        e2 += sh as i32;
    }

    loop {
        let int_val = read_int_u128(&x, a).unwrap_or(u128::MAX);
        if int_val >= limit_lo {
            break;
        }
        let sh: u32 = if a > R || int_val < fast_mul_thresh {
            29
        } else {
            1
        };
        let mut carry: u64 = 0;
        let mut i = z;
        while i > a {
            i -= 1;
            let v = (u64::from(x[i]) << sh) + carry;
            x[i] = (v % BASE) as u32;
            carry = v / BASE;
        }
        if carry > 0 {
            a -= 1;
            x[a] = carry as u32;
        }
        while z > a + 1 && x[z - 1] == 0 {
            z -= 1;
        }
        e2 -= sh as i32;
        if e2 < -17_000 {
            return (LongDouble::zero(neg), true);
        }
    }

    let sig = read_int_u128(&x, a).unwrap_or(0);
    if z > R + 1 && x[R + 1..z].iter().any(|&v| v != 0) {
        sticky = true;
    }
    pack_ldbl(neg, sig, e2, sticky)
}

/// Packs `(neg, sig, exp2, sticky)` into an exact IEEE binary32 `f32` using
/// round-to-nearest-ties-to-even, returning `(value, range_error)`.
pub fn pack_f32(neg: bool, mut sig: u64, mut exp2: i32, mut sticky: bool) -> (f32, bool) {
    let sign_bit = u32::from(neg) << 31;
    if sig == 0 {
        return (f32::from_bits(sign_bit), false);
    }

    let lz = sig.leading_zeros() as i32;
    if lz == 0 {
        if (sig & 1) != 0 {
            sticky = true;
        }
        sig >>= 1;
        exp2 += 1;
    } else if lz > 1 {
        sig <<= (lz - 1) as u32;
        exp2 -= lz - 1;
    }

    // `sig` now has MSB at bit 62 (`shift` = 39 to get 24-bit mantissa).
    let mut unbiased = exp2 + 62;
    let mut shift = 39i32;

    if unbiased < -126 {
        let extra = -126 - unbiased;
        if extra > 25 {
            return (f32::from_bits(sign_bit), true);
        }
        shift += extra;
        unbiased = -127;
    }

    let round_pos = (shift - 1) as u32;
    let round_mask = 1u64 << round_pos;
    let sticky_mask = round_mask - 1;
    if (sig & sticky_mask) != 0 {
        sticky = true;
    }
    let round = (sig & round_mask) != 0;
    let mut mant = (sig >> (shift as u32)) as u32;

    if round && (sticky || (mant & 1) != 0) {
        mant += 1;
        if unbiased == -127 && mant == (1u32 << 23) {
            unbiased = -126;
        } else if mant == (1u32 << 24) {
            mant >>= 1;
            unbiased += 1;
        }
    }

    if unbiased > 127 {
        return (f32::from_bits(sign_bit | (0xffu32 << 23)), true);
    }
    if unbiased == -127 {
        let underflow = mant == 0;
        return (f32::from_bits(sign_bit | mant), underflow);
    }

    let biased = (unbiased + 127) as u32;
    let bits = sign_bit | (biased << 23) | (mant & ((1u32 << 23) - 1));
    (f32::from_bits(bits), false)
}

/// Converts significant decimal digits `digits[..]` (`digits[0] != b'0'`) where
/// the least-significant digit is at `10^p10` directly into IEEE binary32 `f32`
/// without intermediate `f64` double-rounding.
pub fn dec_to_f32(digits: &[u8], p10: i32, neg: bool) -> (f32, bool) {
    if digits.is_empty() {
        return (if neg { -0.0 } else { 0.0 }, false);
    }
    let ndig = digits.len() as i32;
    let hi10 = p10.saturating_add(ndig).saturating_sub(1);
    if hi10 > 45 {
        return (
            if neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            },
            true,
        );
    }
    if hi10 < -52 {
        return (if neg { -0.0 } else { 0.0 }, true);
    }

    const BASE: u64 = 1_000_000_000;
    const POW10: [u32; 9] = [
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
    ];
    const R: usize = 16;
    let mut x = [0u32; 40];
    let mut a = x.len();
    let mut z = 0usize;

    // Nonzero digits below the limb window cannot be stored exactly. They are folded into
    // `below_window`, which acts as a sticky bit: the true value is strictly above the
    // truncated one, and that is all the final rounding needs to know about them.
    let mut below_window = false;
    for (idx, &dch) in digits.iter().enumerate() {
        let d = u32::from(dch - b'0');
        if d == 0 {
            continue;
        }
        let pos = p10 + (ndig - 1 - idx as i32);
        let limb = ((R as i32) - pos.div_euclid(9)) as usize;
        if limb >= x.len() {
            below_window = true;
            continue;
        }
        let p = POW10[pos.rem_euclid(9) as usize];
        x[limb] += d * p;
        if limb < a {
            a = limb;
        }
        if limb + 1 > z {
            z = limb + 1;
        }
    }
    if a >= z {
        return (if neg { -0.0 } else { 0.0 }, false);
    }

    let read_int_u64 = |buf: &[u32; 40], lo: usize| -> Option<u64> {
        if lo > R {
            return Some(0);
        }
        if R - lo >= 3 {
            return None;
        }
        let mut acc: u64 = 0;
        for &limb in &buf[lo..=R] {
            acc = acc.checked_mul(BASE)?;
            acc = acc.checked_add(u64::from(limb))?;
        }
        Some(acc)
    };

    // Keep 26+ bits above radix (`limit_lo = 2^25`, `limit_hi = 2^26`, matching `pack_f32`!).
    const F32_BITS: u32 = 24;
    let limit_hi = 1u64 << (F32_BITS + 2);
    let limit_lo = 1u64 << (F32_BITS + 1);
    let fast_div_thresh = 1u64 << (F32_BITS + 11);

    let mut e2: i32 = 0;
    let mut sticky = false;

    loop {
        let too_big = match read_int_u64(&x, a) {
            None => true,
            Some(v) => v >= limit_hi,
        };
        if !too_big {
            break;
        }
        let sh: u32 = match read_int_u64(&x, a) {
            None => 9,
            Some(v) if v >= fast_div_thresh => 9,
            Some(_) => 1,
        };
        let div = 1u64 << sh;
        let mut rem: u64 = 0;
        for limb in &mut x[a..z] {
            let v = rem * BASE + u64::from(*limb);
            *limb = (v / div) as u32;
            rem = v % div;
        }
        if rem != 0 {
            if z <= R + 3 {
                x[z] = (rem * (BASE >> sh)) as u32;
                z += 1;
            } else {
                sticky = true;
            }
        }
        while a < z && a <= R && x[a] == 0 {
            a += 1;
        }
        while z > R + 3 {
            if x[z - 1] != 0 {
                sticky = true;
            }
            z -= 1;
        }
        while z > a + 1 && x[z - 1] == 0 {
            z -= 1;
        }
        e2 += sh as i32;
    }

    loop {
        let int_val = read_int_u64(&x, a).unwrap_or(u64::MAX);
        if int_val >= limit_lo {
            break;
        }
        let sh: u32 = if a > R || int_val < (1u64 << 2) {
            24
        } else {
            1
        };
        let mut carry: u64 = 0;
        let mut i = z;
        while i > a {
            i -= 1;
            let v = (u64::from(x[i]) << sh) + carry;
            x[i] = (v % BASE) as u32;
            carry = v / BASE;
        }
        if carry > 0 {
            a -= 1;
            x[a] = carry as u32;
        }
        while z > a + 1 && x[z - 1] == 0 {
            z -= 1;
        }
        e2 -= sh as i32;
        if e2 < -200 {
            return (if neg { -0.0 } else { 0.0 }, true);
        }
    }

    let sig = read_int_u64(&x, a).unwrap_or(0);
    if z > R + 1 && x[R + 1..z].iter().any(|&v| v != 0) {
        sticky = true;
    }
    pack_f32(neg, sig, e2, sticky || below_window)
}

/// Decodes an IEEE binary128 `long double` from its raw 128-bit representation.
///
/// A signaling NaN becomes a quiet NaN and does not raise `FE_INVALID`.
/// Math entry points test the raw bits first via
/// [`crate::mathl::Fp128::load_ldbl_f128`].
pub fn from_raw_u128(bits: u128) -> LongDouble {
    let neg = (bits >> 127) != 0;
    let exp = ((bits >> 112) & 0x7fff) as i32;
    let frac = bits & ((1u128 << 112) - 1);
    if exp == 0x7fff {
        return if frac != 0 {
            // Keep the 112-bit payload (including the quiet bit) so callers can
            // still distinguish a signaling NaN before it is re-encoded quiet.
            LongDouble {
                neg,
                is_zero: false,
                is_inf: false,
                is_nan: true,
                sig: frac,
                exp2: 0,
            }
        } else {
            LongDouble::infinity(neg)
        };
    }
    if exp == 0 {
        if frac == 0 {
            return LongDouble::zero(neg);
        }
        return LongDouble {
            neg,
            is_zero: false,
            is_inf: false,
            is_nan: false,
            sig: frac,
            exp2: 1 - 16383 - 112,
        };
    }
    LongDouble {
        neg,
        is_zero: false,
        is_inf: false,
        is_nan: false,
        sig: (1u128 << 112) | frac,
        exp2: exp - 16383 - 112,
    }
}

/// Encodes `LongDouble` into IEEE binary128 `u128`.
pub fn to_raw_u128(v: LongDouble) -> u128 {
    let sign = u128::from(v.neg) << 127;
    if v.is_nan {
        let frac = v.sig & ((1u128 << 112) - 1);
        return sign | (0x7fffu128 << 112) | frac | (1u128 << 111);
    }
    if v.is_inf {
        return sign | (0x7fffu128 << 112);
    }
    if v.is_zero || v.sig == 0 {
        return sign;
    }
    let implicit = 1u128 << 112;
    if (v.sig & implicit) == 0 {
        return sign | (v.sig & ((1u128 << 112) - 1));
    }
    let biased = (v.exp2 + 112 + 16383) as u128;
    sign | (biased << 112) | (v.sig & ((1u128 << 112) - 1))
}

/// Decodes an 80-bit x87 extended `long double` from its 10 memory bytes.
pub fn from_x87_bytes(bytes: [u8; 10]) -> LongDouble {
    let sig = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u16::from_le_bytes([bytes[8], bytes[9]]);
    let neg = (hi & 0x8000) != 0;
    let exp = (hi & 0x7fff) as i32;
    if exp == 0x7fff {
        return if sig == (1u64 << 63) {
            LongDouble::infinity(neg)
        } else {
            // Preserve quiet vs signaling: x87 quiet bit is significand bit 62,
            // mapped to binary128-style quiet @ bit 111 so `is_signaling_nan`
            // still works after `from_ldbl` (needed for `hypot(Inf, sNaN)`).
            let payload = u128::from(sig & ((1u64 << 62) - 1));
            let quiet = (sig & (1u64 << 62)) != 0;
            LongDouble {
                neg,
                is_zero: false,
                is_inf: false,
                is_nan: true,
                sig: if quiet {
                    (1u128 << 111) | payload
                } else {
                    payload
                },
                exp2: 0,
            }
        };
    }
    if exp == 0 {
        if sig == 0 {
            return LongDouble::zero(neg);
        }
        return LongDouble {
            neg,
            is_zero: false,
            is_inf: false,
            is_nan: false,
            sig: u128::from(sig),
            exp2: 1 - 16383 - 63,
        };
    }
    if (sig & (1u64 << 63)) == 0 {
        return LongDouble::nan(neg);
    }
    LongDouble {
        neg,
        is_zero: false,
        is_inf: false,
        is_nan: false,
        sig: u128::from(sig),
        exp2: exp - 16383 - 63,
    }
}

/// Encodes `LongDouble` into 80-bit x87 extended 10-byte representation.
pub fn to_x87_bytes(v: LongDouble) -> [u8; 10] {
    let sign: u16 = if v.neg { 0x8000 } else { 0 };
    let (sig, hi): (u64, u16) = if v.is_nan {
        // x87 quiet NaN: integer bit (63) + quiet bit (62) + 62-bit payload.
        // `v.sig` uses the binary128 quiet@111 layout shared with `strtold` /
        // `ldbl_nan_from_bytes`; map the low 62 payload bits into the x87 image.
        let payload = (v.sig & ((1u128 << 111) - 1)) as u64 & ((1u64 << 62) - 1);
        (0xc000_0000_0000_0000 | payload, sign | 0x7fff)
    } else if v.is_inf {
        (0x8000_0000_0000_0000, sign | 0x7fff)
    } else if v.is_zero || v.sig == 0 {
        (0, sign)
    } else if (v.sig & (1u128 << 63)) == 0 {
        (v.sig as u64, sign)
    } else {
        let biased = (v.exp2 + 63 + 16383) as u16;
        (v.sig as u64, sign | (biased & 0x7fff))
    };
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&sig.to_le_bytes());
    out[8..10].copy_from_slice(&hi.to_le_bytes());
    out
}
