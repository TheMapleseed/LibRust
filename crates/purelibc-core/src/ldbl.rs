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

/// Packs `(neg, sig, exp2, sticky)` into an exact `LongDouble` rounded to `MANT_BITS`
/// using round-to-nearest-ties-to-even, returning `(value, range_error)`.
pub fn pack_ldbl(neg: bool, mut sig: u128, mut exp2: i32, mut sticky: bool) -> (LongDouble, bool) {
    if sig == 0 {
        return (LongDouble::zero(neg), false);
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
    let mut shift = 126 - (MANT_BITS as i32 - 1);
    let min_exp = -16382i32;

    if unbiased < min_exp {
        let extra = min_exp - unbiased;
        if extra > MANT_BITS as i32 {
            return (LongDouble::zero(neg), true);
        }
        shift += extra;
        unbiased = min_exp - 1;
    }

    let round_pos = (shift - 1) as u32;
    let round_mask = 1u128 << round_pos;
    let sticky_mask = round_mask - 1;
    if (sig & sticky_mask) != 0 {
        sticky = true;
    }
    let round = (sig & round_mask) != 0;
    let mut mant = sig >> (shift as u32);

    if round && (sticky || (mant & 1) != 0) {
        mant += 1;
        if unbiased == min_exp - 1 && mant == (1u128 << (MANT_BITS - 1)) {
            unbiased = min_exp;
        } else if mant == (1u128 << MANT_BITS) {
            mant >>= 1;
            unbiased += 1;
        }
    }

    if unbiased > 16383 {
        return (LongDouble::infinity(neg), true);
    }
    if mant == 0 {
        return (LongDouble::zero(neg), true);
    }

    let final_exp2 = if unbiased == min_exp - 1 {
        min_exp - (MANT_BITS as i32 - 1)
    } else {
        unbiased - (MANT_BITS as i32 - 1)
    };
    let range_err = unbiased == min_exp - 1 && mant == 0;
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

/// Decodes an IEEE binary128 `long double` from its raw 128-bit representation.
pub fn from_raw_u128(bits: u128) -> LongDouble {
    let neg = (bits >> 127) != 0;
    let exp = ((bits >> 112) & 0x7fff) as i32;
    let frac = bits & ((1u128 << 112) - 1);
    if exp == 0x7fff {
        return if frac != 0 {
            LongDouble::nan(neg)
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
        return sign | (0x7fffu128 << 112) | (1u128 << 111);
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
            LongDouble::nan(neg)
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
        (0xc000_0000_0000_0000, sign | 0x7fff)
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
