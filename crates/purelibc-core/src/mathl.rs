//! Pure-Rust (`#![forbid(unsafe_code)]`) 127-bit quad/extended-precision math engine
//! backing `long double` (`<math.h>`) and high-accuracy special functions (`<math.h>`).

use core::ffi::c_int;

use crate::ldbl::{LongDouble, pack_ldbl_mode};
use crate::math::{
    RoundMode, fp_divbyzero_f64, fp_invalid_f64, fp_overflow_f64, fp_underflow_f64,
    raise_inexact_f64,
};

/// Classification of an [`Fp128`] number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Positive or negative zero.
    Zero,
    /// Finite normalized number (`mant` has MSB at bit 126).
    Normal,
    /// Positive or negative infinity.
    Inf,
    /// Quiet/signaling NaN.
    Nan,
}

/// Internal normalized 127-bit significand floating-point number (`14` guard bits over IEEE binary128).
///
/// For `Kind::Normal`, value is `(-1)^neg * mant * 2^(exp - 126)` with `2^126 <= mant < 2^127`.
#[derive(Clone, Copy, Debug)]
pub struct Fp128 {
    /// Sign bit (`true` if negative).
    pub neg: bool,
    /// Value category.
    pub kind: Kind,
    /// Binary exponent (`floor(log2(|x|))`).
    pub exp: i32,
    /// Normalized 127-bit significand with MSB at bit 126.
    pub mant: u128,
}

impl Fp128 {
    /// Signed zero.
    #[inline]
    pub const fn zero(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Zero,
            exp: 0,
            mant: 0,
        }
    }

    /// Signed infinity.
    #[inline]
    pub const fn inf(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Inf,
            exp: 0,
            mant: 0,
        }
    }

    /// Quiet NaN.
    #[inline]
    pub const fn nan(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Nan,
            exp: 0,
            mant: 0,
        }
    }

    /// Constructs normalized finite value from `(neg, exp, mant)` with MSB at bit 126.
    #[inline]
    pub const fn from_parts(neg: bool, exp: i32, mant: u128) -> Self {
        Self {
            neg,
            kind: Kind::Normal,
            exp,
            mant,
        }
    }

    /// Constructs `Fp128` from a signed 64-bit integer.
    pub const fn from_i64(n: i64) -> Self {
        if n == 0 {
            return Self::zero(false);
        }
        let neg = n < 0;
        let mag = n.unsigned_abs() as u128;
        let lz = mag.leading_zeros() as i32;
        let sh = lz - 1;
        Self::from_parts(neg, 126 - sh, mag << (sh as u32))
    }

    /// Negates sign bit (including zero/inf/nan).
    #[inline]
    pub const fn neg(mut self) -> Self {
        self.neg = !self.neg;
        self
    }

    /// Absolute value.
    #[inline]
    pub const fn abs(mut self) -> Self {
        self.neg = false;
        self
    }

    /// Returns `true` for finite numbers (`Zero` or `Normal`).
    #[inline]
    pub const fn is_finite(self) -> bool {
        matches!(self.kind, Kind::Zero | Kind::Normal)
    }

    /// Converts `f64` to exact `Fp128`.
    pub fn from_f64(x: f64) -> Self {
        let bits = x.to_bits();
        let neg = (bits >> 63) != 0;
        let eb = ((bits >> 52) & 0x7ff) as i32;
        let frac = bits & ((1u64 << 52) - 1);
        if eb == 0x7ff {
            return if frac == 0 {
                Self::inf(neg)
            } else {
                Self::nan(neg)
            };
        }
        if eb == 0 {
            if frac == 0 {
                return Self::zero(neg);
            }
            let lz = (frac.leading_zeros() as i32) - 11;
            let mant = u128::from(frac) << (74 + lz as u32);
            return Self::from_parts(neg, 1 - 1023 - lz, mant);
        }
        let sig = u128::from((1u64 << 52) | frac);
        Self::from_parts(neg, eb - 1023, sig << 74)
    }

    /// Rounds `Fp128` to `f64` (round-to-nearest-ties-to-even).
    pub fn to_f64(self) -> f64 {
        match self.kind {
            Kind::Nan => f64::NAN,
            Kind::Inf => {
                if self.neg {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            }
            Kind::Zero => {
                if self.neg {
                    -0.0
                } else {
                    0.0
                }
            }
            Kind::Normal => {
                let sbit = if self.neg { 1u64 << 63 } else { 0 };
                let mut exp = self.exp;
                let mut m = self.mant;
                if exp < -1022 {
                    let shift = (-1022 - exp) as u32;
                    if shift >= 127 {
                        return f64::from_bits(sbit);
                    }
                    let sticky = (m & ((1u128 << shift) - 1)) != 0;
                    m >>= shift;
                    if sticky {
                        m |= 1;
                    }
                    exp = -1023;
                }
                let rem = m & ((1u128 << 74) - 1);
                let half = 1u128 << 73;
                let mut mant = (m >> 74) as u64;
                if rem > half || (rem == half && (mant & 1) != 0) {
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
                f64::from_bits(sbit | (((exp + 1023) as u64) << 52) | (mant & ((1u64 << 52) - 1)))
            }
        }
    }

    /// Converts portable [`LongDouble`] to exact `Fp128`.
    pub fn from_ldbl(v: LongDouble) -> Self {
        if v.is_nan {
            return Self::nan(v.neg);
        }
        if v.is_inf {
            return Self::inf(v.neg);
        }
        if v.is_zero || v.sig == 0 {
            return Self::zero(v.neg);
        }
        let lz = v.sig.leading_zeros() as i32;
        if lz == 0 {
            Self::from_parts(v.neg, v.exp2 + 127, v.sig >> 1)
        } else {
            let sh = lz - 1;
            Self::from_parts(v.neg, v.exp2 + 126 - sh, v.sig << (sh as u32))
        }
    }

    /// Packs `Fp128` into [`LongDouble`] with target precision and raises hardware FP exceptions if needed.
    pub fn to_ldbl(self) -> LongDouble {
        self.to_ldbl_mode(RoundMode::ToNearest, false)
    }

    /// Packs `Fp128` into [`LongDouble`] under `mode`, raising `FE_OVERFLOW`/`FE_UNDERFLOW` and
    /// optionally `FE_INEXACT`.
    pub fn to_ldbl_mode(self, mode: RoundMode, signal_inexact: bool) -> LongDouble {
        match self.kind {
            Kind::Nan => LongDouble::nan(self.neg),
            Kind::Inf => LongDouble::infinity(self.neg),
            Kind::Zero => LongDouble::zero(self.neg),
            Kind::Normal => {
                let (val, range_err, inexact) =
                    pack_ldbl_mode(self.neg, self.mant, self.exp - 126, false, mode);
                if range_err {
                    if self.exp > 0 {
                        let _ = fp_overflow_f64(self.neg);
                    } else {
                        let _ = fp_underflow_f64(self.neg);
                    }
                } else if signal_inexact && inexact {
                    raise_inexact_f64();
                }
                val
            }
        }
    }
}

#[inline]
fn nudge_toward_zero(v: Fp128) -> Fp128 {
    if v.kind != Kind::Normal {
        return v;
    }
    if v.mant == (1u128 << 126) {
        Fp128::from_parts(v.neg, v.exp - 1, (1u128 << 127) - 1)
    } else {
        Fp128::from_parts(v.neg, v.exp, v.mant - 1)
    }
}

#[inline]
fn nudge_away(v: Fp128) -> Fp128 {
    if v.kind != Kind::Normal {
        return v;
    }
    let m = v.mant + 1;
    if (m >> 127) != 0 {
        Fp128::from_parts(v.neg, v.exp + 1, m >> 1)
    } else {
        Fp128::from_parts(v.neg, v.exp, m)
    }
}

const ZERO: Fp128 = Fp128::zero(false);
const ONE: Fp128 = Fp128::from_parts(false, 0, 1u128 << 126);
const TWO: Fp128 = Fp128::from_parts(false, 1, 1u128 << 126);
const HALF: Fp128 = Fp128::from_parts(false, -1, 1u128 << 126);

/// 127-bit `pi`.
const C_PI: Fp128 = Fp128::from_parts(false, 1, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e69);
/// 127-bit `pi / 2`.
const C_PI_2: Fp128 = Fp128::from_parts(false, 0, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e69);
/// High 127 bits of `pi / 2` and low 127 bits tail (`C_PI_2_HI + C_PI_2_LO`).
const C_PI_2_HI: Fp128 = Fp128::from_parts(false, 0, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e68);
const C_PI_2_LO: Fp128 = Fp128::from_parts(false, -127, 0x5204_9c11_14cf_98e8_0417_7d4c_7627_3645);
/// 127-bit `pi / 4`.
const C_PI_4: Fp128 = Fp128::from_parts(false, -1, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e69);
/// 127-bit `pi / 6`.
const C_PI_6: Fp128 = Fp128::from_parts(false, -1, 0x4305_48e0_b5cd_9611_96ec_cb83_d59e_b446);
/// 127-bit `2 / pi`.
const C_2_PI: Fp128 = Fp128::from_parts(false, -1, 0x517c_c1b7_2722_0a94_fe13_abe8_fa9a_6ee0);
/// 127-bit `ln(2)`.
const C_LN2: Fp128 = Fp128::from_parts(false, -1, 0x58b9_0bfb_e8e7_bcd5_e4f1_d9cc_01f9_7b58);
/// High and low split of `ln(2)` (`~220` bits).
const C_LN2_HI: Fp128 = Fp128::from_parts(false, -1, 0x58b9_0bfb_e8e7_bcd5_e4f1_d9cc_0000_0000);
const C_LN2_LO: Fp128 = Fp128::from_parts(false, -103, 0x7e5e_d5ea_81e6_864c_e531_6c5b_141a_2eb7);
/// 127-bit `log2(e)`.
const C_LOG2E: Fp128 = Fp128::from_parts(false, 0, 0x5c55_1d94_ae0b_f85d_df43_ff68_348e_9f44);
/// 127-bit `log10(e)`.
const C_LOG10E: Fp128 = Fp128::from_parts(false, -2, 0x6f2d_ec54_9b94_38ca_9aad_d557_d699_ee19);
/// 127-bit `ln(10)`.
const C_LN10: Fp128 = Fp128::from_parts(false, 1, 0x49ae_c6ee_d554_560b_752b_6b15_c169_8515);
/// 127-bit `sqrt(2)`.
const C_SQRT2: Fp128 = Fp128::from_parts(false, 0, 0x5a82_7999_fcef_3242_2cbe_c4d9_baa5_5f4e);
/// 127-bit `sqrt(3)`.
const C_SQRT3: Fp128 = Fp128::from_parts(false, 0, 0x6ed9_eba1_6132_a9ce_c95d_0b5c_1e2e_0ee3);
/// 127-bit `tan(pi/12) = 2 - sqrt(3)`.
const C_TAN_PI12: Fp128 = Fp128::from_parts(false, -2, 0x4498_517a_7b35_58c4_da8b_d28f_8747_c474);
/// 127-bit `2 / sqrt(pi)`.
const C_2_SQRT_PI: Fp128 = Fp128::from_parts(false, 0, 0x4837_5d41_0a6d_b446_b8ea_453f_b5ff_61a3);
/// 127-bit `1 / sqrt(pi)`.
const C_INV_SQRT_PI: Fp128 =
    Fp128::from_parts(false, -1, 0x4837_5d41_0a6d_b446_b8ea_453f_b5ff_61a3);
/// 127-bit `ln(sqrt(2*pi))`.
const C_LN_SQRT_2PI: Fp128 =
    Fp128::from_parts(false, -1, 0x759f_c721_92fa_d29a_4a5e_4800_a20c_9012);

#[inline]
fn mul_u128(a: u128, b: u128) -> (u128, u128) {
    let a0 = a & 0xffff_ffff_ffff_ffff;
    let a1 = a >> 64;
    let b0 = b & 0xffff_ffff_ffff_ffff;
    let b1 = b >> 64;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let mid = (p00 >> 64) + (p01 & 0xffff_ffff_ffff_ffff) + (p10 & 0xffff_ffff_ffff_ffff);
    let lo = (p00 & 0xffff_ffff_ffff_ffff) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (hi, lo)
}

#[inline]
fn cmp_abs(a: Fp128, b: Fp128) -> core::cmp::Ordering {
    match (a.kind, b.kind) {
        (Kind::Zero, Kind::Zero) => core::cmp::Ordering::Equal,
        (Kind::Zero, Kind::Normal) => core::cmp::Ordering::Less,
        (Kind::Normal, Kind::Zero) => core::cmp::Ordering::Greater,
        (Kind::Normal, Kind::Normal) => a.exp.cmp(&b.exp).then_with(|| a.mant.cmp(&b.mant)),
        (Kind::Inf, Kind::Inf) => core::cmp::Ordering::Equal,
        (Kind::Inf, _) => core::cmp::Ordering::Greater,
        (_, Kind::Inf) => core::cmp::Ordering::Less,
        _ => core::cmp::Ordering::Equal,
    }
}

/// Compares two finite/infinite `Fp128` numbers (returns `None` if either is NaN).
pub fn cmp(a: Fp128, b: Fp128) -> Option<core::cmp::Ordering> {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return None;
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        return Some(core::cmp::Ordering::Equal);
    }
    if a.neg != b.neg {
        return Some(if a.neg {
            core::cmp::Ordering::Less
        } else {
            core::cmp::Ordering::Greater
        });
    }
    let o = cmp_abs(a, b);
    Some(if a.neg { o.reverse() } else { o })
}

/// Adds two `Fp128` values (`a + b`) with 127-bit round-to-nearest-even via 256-bit intermediate.
pub fn add(a: Fp128, b: Fp128) -> Fp128 {
    if a.kind == Kind::Nan {
        return a;
    }
    if b.kind == Kind::Nan {
        return b;
    }
    if a.kind == Kind::Inf && b.kind == Kind::Inf {
        return if a.neg == b.neg { a } else { Fp128::nan(false) };
    }
    if a.kind == Kind::Inf {
        return a;
    }
    if b.kind == Kind::Inf {
        return b;
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        return Fp128::zero(a.neg && b.neg);
    }
    if a.kind == Kind::Zero {
        return b;
    }
    if b.kind == Kind::Zero {
        return a;
    }

    let (hi, lo) = if cmp_abs(a, b) != core::cmp::Ordering::Less {
        (a, b)
    } else {
        (b, a)
    };
    let diff = hi.exp - lo.exp;
    if diff > 132 {
        return hi;
    }

    let d = diff as u32;
    let hi_hi = hi.mant;
    let (lo_hi, lo_lo, extra_sticky) = if d == 0 {
        (lo.mant, 0u128, false)
    } else if d < 128 {
        (lo.mant >> d, lo.mant << (128 - d), false)
    } else {
        let s = d - 128;
        let stk = s > 0 && (lo.mant & ((1u128 << s) - 1)) != 0;
        (0u128, lo.mant >> s, stk)
    };

    let (res_neg, mut r_hi, mut r_lo, mut sticky) = if hi.neg == lo.neg {
        (hi.neg, hi_hi + lo_hi, lo_lo, extra_sticky)
    } else {
        if d == 0 && hi_hi == lo_hi {
            return Fp128::zero(false);
        }
        let (dl, b1) = 0u128.overflowing_sub(lo_lo);
        let (dl2, b2) = dl.overflowing_sub(u128::from(extra_sticky));
        let dh = hi_hi - lo_hi - u128::from(b1 || b2);
        (hi.neg, dh, dl2, extra_sticky)
    };

    let mut exp = hi.exp;
    if r_hi == 0 && r_lo == 0 {
        return Fp128::zero(false);
    }
    if r_hi == 0 {
        r_hi = r_lo;
        r_lo = 0;
        exp -= 128;
    }
    let lz = r_hi.leading_zeros() as i32;
    if lz == 0 {
        sticky |= (r_lo & 1) != 0;
        let round_bit = (r_hi & 1) != 0;
        let tail = r_lo != 0 || sticky;
        r_hi >>= 1;
        exp += 1;
        if round_bit && (tail || (r_hi & 1) != 0) {
            r_hi += 1;
            if (r_hi >> 127) != 0 {
                r_hi >>= 1;
                exp += 1;
            }
        }
        return Fp128::from_parts(res_neg, exp, r_hi);
    }
    if lz > 1 {
        let sh = (lz - 1) as u32;
        r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
        r_lo <<= sh;
        exp -= sh as i32;
    }
    let half = 1u128 << 127;
    if r_lo > half || (r_lo == half && (sticky || (r_hi & 1) != 0)) {
        r_hi += 1;
        if (r_hi >> 127) != 0 {
            r_hi >>= 1;
            exp += 1;
        }
    }
    Fp128::from_parts(res_neg, exp, r_hi)
}

/// Subtracts `b` from `a` (`a - b`).
#[inline]
pub fn sub(a: Fp128, b: Fp128) -> Fp128 {
    add(a, b.neg())
}

/// Multiplies two `Fp128` values (`a * b`) with 127-bit round-to-nearest-even.
pub fn mul(a: Fp128, b: Fp128) -> Fp128 {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Inf && b.kind == Kind::Zero)
        || (b.kind == Kind::Inf && a.kind == Kind::Zero)
    {
        return Fp128::nan(false);
    }
    if a.kind == Kind::Inf || b.kind == Kind::Inf {
        return Fp128::inf(neg);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Zero {
        return Fp128::zero(neg);
    }

    let (hi, lo) = mul_u128(a.mant, b.mant);
    let mut exp = a.exp + b.exp;
    let (mut mant, g, sticky) = if (hi >> 125) != 0 {
        exp += 1;
        let m = (hi << 1) | (lo >> 127);
        let g = ((lo >> 126) & 1) != 0;
        let s = (lo & ((1u128 << 126) - 1)) != 0;
        (m, g, s)
    } else {
        let m = (hi << 2) | (lo >> 126);
        let g = ((lo >> 125) & 1) != 0;
        let s = (lo & ((1u128 << 125) - 1)) != 0;
        (m, g, s)
    };
    if g && (sticky || (mant & 1) != 0) {
        mant += 1;
        if (mant >> 127) != 0 {
            mant >>= 1;
            exp += 1;
        }
    }
    Fp128::from_parts(neg, exp, mant)
}

/// Divides `a` by `b` (`a / b`) using exact restoring division to 127 bits.
pub fn div(a: Fp128, b: Fp128) -> Fp128 {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Zero && b.kind == Kind::Zero)
        || (a.kind == Kind::Inf && b.kind == Kind::Inf)
    {
        return Fp128::nan(false);
    }
    if a.kind == Kind::Inf || b.kind == Kind::Zero {
        return Fp128::inf(neg);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Inf {
        return Fp128::zero(neg);
    }

    let mut rem = a.mant;
    let d = b.mant;
    let mut exp = a.exp - b.exp;
    if rem < d {
        rem <<= 1;
        exp -= 1;
    }

    let mut q: u128 = 0;
    for _ in 0..127 {
        q <<= 1;
        if rem >= d {
            rem -= d;
            q |= 1;
        }
        rem <<= 1;
    }
    if rem > d || (rem == d && (q & 1) != 0) {
        q += 1;
        if (q >> 127) != 0 {
            q >>= 1;
            exp += 1;
        }
    }
    Fp128::from_parts(neg, exp, q)
}

fn sqrt_raw(a: Fp128) -> (u128, i32, bool) {
    let mut exp = a.exp;
    let mut m = a.mant;
    if (exp & 1) != 0 {
        m <<= 1;
        exp -= 1;
    }
    // Bit-by-bit restoring sqrt of `(m << 128)` -> 128-bit integer root `q`.
    let hi = m;
    let lo = 0u128;
    let mut rem_hi = 0u128;
    let mut q = 0u128;
    for step in 0..128 {
        let next_pair = if step < 64 {
            (hi >> (126 - step * 2)) & 3
        } else {
            (lo >> (126 - (step - 64) * 2)) & 3
        };
        rem_hi = (rem_hi << 2) | next_pair;
        let cand = (q << 2) | 1;
        q <<= 1;
        if rem_hi >= cand {
            rem_hi -= cand;
            q |= 1;
        }
    }
    (q, exp >> 1, rem_hi != 0)
}

/// Exact 127-bit square root (`sqrt(a)`).
pub fn sqrt(a: Fp128) -> Fp128 {
    match a.kind {
        Kind::Nan => a,
        Kind::Zero => a,
        Kind::Inf => {
            if a.neg {
                let _ = fp_invalid_f64(1.0);
                Fp128::nan(false)
            } else {
                a
            }
        }
        Kind::Normal => {
            if a.neg {
                let _ = fp_invalid_f64(1.0);
                return Fp128::nan(false);
            }
            let (q, mut out_exp, rem_nz) = sqrt_raw(a);
            // `q` has bit 127 set (`[2^127, 2^128)`); round to bit 126.
            let round_up = (q & 1) != 0 && (rem_nz || ((q >> 1) & 1) != 0);
            let mut res = q >> 1;
            if round_up {
                res += 1;
                if (res >> 127) != 0 {
                    res >>= 1;
                    out_exp += 1;
                }
            }
            Fp128::from_parts(false, out_exp, res)
        }
    }
}

/// Truncates `x` toward zero (`trunc`).
pub fn trunc(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < 0 {
        return Fp128::zero(x.neg);
    }
    let frac_bits = (126 - x.exp) as u32;
    let mask = !((1u128 << frac_bits) - 1);
    Fp128::from_parts(x.neg, x.exp, x.mant & mask)
}

/// Truncates toward `-infinity` (`floor`).
pub fn floor(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < 0 {
        return if x.neg { ONE.neg() } else { ZERO };
    }
    let frac_bits = (126 - x.exp) as u32;
    let mask = (1u128 << frac_bits) - 1;
    if (x.mant & mask) == 0 {
        return x;
    }
    let mut m = x.mant & !mask;
    let mut e = x.exp;
    if x.neg {
        m += 1u128 << frac_bits;
        if (m >> 127) != 0 {
            m >>= 1;
            e += 1;
        }
    }
    Fp128::from_parts(x.neg, e, m)
}

/// Truncates toward `+infinity` (`ceil`).
pub fn ceil(x: Fp128) -> Fp128 {
    floor(x.neg()).neg()
}

/// Rounds to nearest integer, ties to even (`roundeven`).
pub fn round_even(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < -1 {
        return Fp128::zero(x.neg);
    }
    if x.exp == -1 {
        let frac = x.mant & ((1u128 << 126) - 1);
        return if frac == 0 {
            Fp128::zero(x.neg)
        } else {
            Fp128::from_parts(x.neg, 0, 1u128 << 126)
        };
    }
    let frac_bits = (126 - x.exp) as u32;
    let half = 1u128 << (frac_bits - 1);
    let int_lsb = 1u128 << frac_bits;
    let rem = x.mant & (int_lsb - 1);
    let mut m = x.mant & !(int_lsb - 1);
    let mut e = x.exp;
    if rem > half || (rem == half && (m & int_lsb) != 0) {
        m += int_lsb;
        if (m >> 127) != 0 {
            m >>= 1;
            e += 1;
        }
    }
    Fp128::from_parts(x.neg, e, m)
}

/// Rounds to nearest integer, ties away from zero (`round`).
pub fn round_away(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < -1 {
        return Fp128::zero(x.neg);
    }
    if x.exp == -1 {
        return Fp128::from_parts(x.neg, 0, 1u128 << 126);
    }
    let frac_bits = (126 - x.exp) as u32;
    let half = 1u128 << (frac_bits - 1);
    let int_lsb = 1u128 << frac_bits;
    let rem = x.mant & (int_lsb - 1);
    let mut m = x.mant & !(int_lsb - 1);
    let mut e = x.exp;
    if rem >= half {
        m += int_lsb;
        if (m >> 127) != 0 {
            m >>= 1;
            e += 1;
        }
    }
    Fp128::from_parts(x.neg, e, m)
}

/// Rounds `LongDouble` directly to target [`RoundMode`].
pub fn ldbl_rint_mode(v: LongDouble, mode: RoundMode, raise_inexact: bool) -> LongDouble {
    if v.is_nan || v.is_inf || v.is_zero {
        return v;
    }
    let f = Fp128::from_ldbl(v);
    let r = match mode {
        RoundMode::ToNearest => round_even(f),
        RoundMode::Downward => floor(f),
        RoundMode::Upward => ceil(f),
        RoundMode::TowardZero => trunc(f),
    };
    if raise_inexact && cmp(f, r) != Some(core::cmp::Ordering::Equal) {
        raise_inexact_f64();
    }
    r.to_ldbl()
}

/// Converts `LongDouble` to signed 64-bit integer with `FE_INVALID` when out of range.
pub fn ldbl_to_i64(v: LongDouble, mode: Option<RoundMode>) -> i64 {
    if v.is_nan || v.is_inf {
        let _ = fp_invalid_f64(1.0);
        return 0;
    }
    if v.is_zero || v.sig == 0 {
        return 0;
    }
    let f = Fp128::from_ldbl(v);
    let r = match mode {
        Some(m) => match m {
            RoundMode::ToNearest => round_even(f),
            RoundMode::Downward => floor(f),
            RoundMode::Upward => ceil(f),
            RoundMode::TowardZero => trunc(f),
        },
        None => round_away(f),
    };
    if r.kind == Kind::Zero {
        if mode.is_some() && f.kind != Kind::Zero {
            raise_inexact_f64();
        }
        return 0;
    }
    if r.exp > 63 || (r.exp == 63 && (!r.neg || r.mant != (1u128 << 126))) {
        let _ = fp_invalid_f64(1.0);
        return 0;
    }
    if mode.is_some() && cmp(f, r) != Some(core::cmp::Ordering::Equal) {
        raise_inexact_f64();
    }
    let mag = (r.mant >> (126 - r.exp as u32)) as u64;
    if r.neg {
        if r.exp == 63 { i64::MIN } else { -(mag as i64) }
    } else {
        mag as i64
    }
}

/// Scales `Fp128` by `2^n`.
#[inline]
pub fn scalbn(mut x: Fp128, n: i32) -> Fp128 {
    if x.kind == Kind::Normal {
        x.exp = x.exp.saturating_add(n);
    }
    x
}

/// `fmod` in `Fp128`.
pub fn fmod(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    if x.kind == Kind::Inf || y.kind == Kind::Zero {
        let _ = fp_invalid_f64(1.0);
        return Fp128::nan(false);
    }
    if x.kind == Kind::Zero || y.kind == Kind::Inf {
        return x;
    }
    if cmp_abs(x, y) == core::cmp::Ordering::Less {
        return x;
    }
    let mut rem = x.mant;
    let d = y.mant;
    let mut exp = y.exp;
    let mut n = x.exp - y.exp;
    while n > 0 {
        if rem >= d {
            rem -= d;
            if rem == 0 {
                return Fp128::zero(x.neg);
            }
        }
        rem <<= 1;
        n -= 1;
    }
    if rem >= d {
        rem -= d;
    }
    if rem == 0 {
        return Fp128::zero(x.neg);
    }
    let lz = rem.leading_zeros() as i32;
    let sh = lz - 1;
    rem <<= sh as u32;
    exp -= sh;
    Fp128::from_parts(x.neg, exp, rem)
}

/// `remquo` in `Fp128`.
pub fn remquo(x: Fp128, y: Fp128) -> (Fp128, c_int) {
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return (Fp128::nan(false), 0);
    }
    if x.kind == Kind::Inf || y.kind == Kind::Zero {
        let _ = fp_invalid_f64(1.0);
        return (Fp128::nan(false), 0);
    }
    if y.kind == Kind::Inf {
        return (x, 0);
    }
    let ax = x.abs();
    let ay = y.abs();
    let period = scalbn(ay, 3);
    let mut cur = fmod(ax, period);
    let mut q: u32 = 0;
    let four_y = scalbn(ay, 2);
    if cmp(cur, four_y) != Some(core::cmp::Ordering::Less) {
        cur = sub(cur, four_y);
        q |= 4;
    }
    let two_y = scalbn(ay, 1);
    if cmp(cur, two_y) != Some(core::cmp::Ordering::Less) {
        cur = sub(cur, two_y);
        q |= 2;
    }
    if cmp(cur, ay) != Some(core::cmp::Ordering::Less) {
        cur = sub(cur, ay);
        q |= 1;
    }
    let half_y = scalbn(ay, -1);
    let ord = cmp(cur, half_y);
    if ord == Some(core::cmp::Ordering::Greater)
        || (ord == Some(core::cmp::Ordering::Equal) && (q & 1) != 0)
    {
        cur = sub(cur, ay);
        q = q.wrapping_add(1);
    }
    let quo = ((q & 0x7f) as i32) * if x.neg ^ y.neg { -1 } else { 1 };
    let res = if x.neg { cur.neg() } else { cur };
    (res, quo)
}

/// Exact square root of `LongDouble` under rounding direction `mode` (`sqrtl`).
pub fn ldbl_sqrt_mode(x: LongDouble, mode: RoundMode) -> LongDouble {
    if x.is_nan {
        return x;
    }
    if x.is_zero {
        return x;
    }
    if x.neg {
        let _ = fp_invalid_f64(1.0);
        return LongDouble::nan(false);
    }
    if x.is_inf {
        return x;
    }
    let (q, out_exp, rem_nz) = sqrt_raw(Fp128::from_ldbl(x));
    let (val, range_err, inexact) = pack_ldbl_mode(false, q, out_exp - 127, rem_nz, mode);
    if range_err {
        if val.is_inf || out_exp > 0 {
            let _ = fp_overflow_f64(false);
        } else {
            let _ = fp_underflow_f64(false);
        }
    } else if inexact {
        raise_inexact_f64();
    }
    val
}

/// Exact fused multiply-add `(a * b + c)` in `LongDouble` precision (`fmal`).
pub fn ldbl_fma(a: LongDouble, b: LongDouble, c: LongDouble) -> LongDouble {
    ldbl_fma_mode(a, b, c, RoundMode::ToNearest)
}

/// Exact fused multiply-add `(a * b + c)` in `LongDouble` precision under `mode`.
pub fn ldbl_fma_mode(a: LongDouble, b: LongDouble, c: LongDouble, mode: RoundMode) -> LongDouble {
    if a.is_nan || b.is_nan || c.is_nan {
        if (a.is_inf && b.is_zero) || (b.is_inf && a.is_zero) {
            let _ = fp_invalid_f64(1.0);
        }
        return LongDouble::nan(false);
    }
    if a.is_inf || b.is_inf {
        if (a.is_inf && b.is_zero) || (b.is_inf && a.is_zero) {
            let _ = fp_invalid_f64(1.0);
            return LongDouble::nan(false);
        }
        let sp = a.neg ^ b.neg;
        if c.is_inf && c.neg != sp {
            let _ = fp_invalid_f64(1.0);
            return LongDouble::nan(false);
        }
        return LongDouble::infinity(sp);
    }
    if c.is_inf {
        return c;
    }
    if a.is_zero || b.is_zero {
        let sp = a.neg ^ b.neg;
        if c.is_zero {
            let zneg = if sp == c.neg {
                sp
            } else {
                mode == RoundMode::Downward
            };
            return LongDouble::zero(zneg);
        }
        return c;
    }

    let fa = Fp128::from_ldbl(a);
    let fb = Fp128::from_ldbl(b);
    let (mut p_hi, mut p_lo) = mul_u128(fa.mant, fb.mant);
    let mut p_exp = fa.exp + fb.exp;
    let p_neg = fa.neg ^ fb.neg;
    // Normalize `(p_hi, p_lo)` so bit 126 of `p_hi` is MSB (representing value * 2^(p_exp - 252)).
    if (p_hi >> 125) != 0 {
        p_exp += 1;
        p_hi = (p_hi << 1) | (p_lo >> 127);
        p_lo <<= 1;
    } else {
        p_hi = (p_hi << 2) | (p_lo >> 126);
        p_lo <<= 2;
    }

    let finish = |neg: bool, hi: u128, exp2: i32, sticky: bool| -> LongDouble {
        let (val, range_err, inexact) = pack_ldbl_mode(neg, hi, exp2, sticky, mode);
        if range_err {
            if val.is_inf || (!val.is_zero && exp2 > 0) {
                let _ = fp_overflow_f64(neg);
            } else {
                let _ = fp_underflow_f64(neg);
            }
        } else if inexact {
            raise_inexact_f64();
        }
        val
    };

    if c.is_zero {
        return finish(p_neg, p_hi, p_exp - 126, p_lo != 0);
    }

    let fc = Fp128::from_ldbl(c);
    // Align both into 3-limb (384-bit) window shifted right by 4 bits so carry/borrow never overflows.
    let top_exp = if p_exp >= fc.exp { p_exp } else { fc.exp };
    let sh_p = (top_exp - p_exp) as u32;
    let sh_c = (top_exp - fc.exp) as u32;

    let shr_256 = |hi: u128, lo: u128, sh: u32| -> (u128, u128, bool) {
        if sh == 0 {
            (hi, lo, false)
        } else if sh < 128 {
            let stk = (lo & ((1u128 << sh) - 1)) != 0;
            (hi >> sh, (lo >> sh) | (hi << (128 - sh)), stk)
        } else if sh < 256 {
            let s = sh - 128;
            let stk = lo != 0 || (s > 0 && (hi & ((1u128 << s) - 1)) != 0);
            (0, hi >> s, stk)
        } else {
            (0, 0, hi != 0 || lo != 0)
        }
    };

    let (ap_hi, ap_lo, ap_stk) = shr_256(p_hi, p_lo, sh_p);
    let (ac_hi, ac_lo, ac_stk) = shr_256(fc.mant, 0, sh_c);

    let cmp_256 = |h1: u128, l1: u128, s1: bool, h2: u128, l2: u128, s2: bool| {
        h1.cmp(&h2)
            .then_with(|| l1.cmp(&l2))
            .then_with(|| s1.cmp(&s2))
    };

    let (r_neg, mut r_hi, mut r_lo, mut r_stk) = if p_neg == fc.neg {
        let (sl, carry) = ap_lo.overflowing_add(ac_lo);
        let sh = ap_hi + ac_hi + u128::from(carry);
        (p_neg, sh, sl, ap_stk || ac_stk)
    } else {
        match cmp_256(ap_hi, ap_lo, ap_stk, ac_hi, ac_lo, ac_stk) {
            core::cmp::Ordering::Equal => {
                return LongDouble::zero(mode == RoundMode::Downward);
            }
            core::cmp::Ordering::Greater => {
                let (dl, b1) = ap_lo.overflowing_sub(ac_lo);
                let (dl2, b2) = dl.overflowing_sub(u128::from(ac_stk && !ap_stk));
                let dh = ap_hi - ac_hi - u128::from(b1 || b2);
                (p_neg, dh, dl2, ap_stk || ac_stk)
            }
            core::cmp::Ordering::Less => {
                let (dl, b1) = ac_lo.overflowing_sub(ap_lo);
                let (dl2, b2) = dl.overflowing_sub(u128::from(ap_stk && !ac_stk));
                let dh = ac_hi - ap_hi - u128::from(b1 || b2);
                (fc.neg, dh, dl2, ap_stk || ac_stk)
            }
        }
    };

    let mut r_exp = top_exp;
    if r_hi == 0 && r_lo == 0 {
        if r_stk {
            // Cancelled down below bit 0 of `r_lo`: infinitesimal non-zero tail.
            return finish(r_neg, 1u128 << 126, r_exp - 384, true);
        }
        return LongDouble::zero(mode == RoundMode::Downward);
    }
    if r_hi == 0 {
        r_hi = r_lo;
        r_lo = 0;
        r_exp -= 128;
    }
    let lz = r_hi.leading_zeros() as i32;
    if lz == 0 {
        if (r_lo & 1) != 0 {
            r_stk = true;
        }
        r_lo = (r_lo >> 1) | (r_hi << 127);
        r_hi >>= 1;
        r_exp += 1;
    } else if lz > 1 {
        let sh = (lz - 1) as u32;
        r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
        r_lo <<= sh;
        r_exp -= sh as i32;
    }
    let sticky = r_stk || r_lo != 0;
    finish(r_neg, r_hi, r_exp - 126, sticky)
}

/// Evaluates `exp(x)` on `Fp128`.
pub fn exp(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => ONE,
        Kind::Inf => {
            if x.neg {
                ZERO
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp >= 15 {
                return Fp128::from_parts(
                    false,
                    if x.neg { -1_000_000 } else { 1_000_000 },
                    1u128 << 126,
                );
            }
            if x.exp <= -128 {
                return if x.neg {
                    nudge_toward_zero(ONE)
                } else {
                    nudge_away(ONE)
                };
            }
            let kf = round_even(mul(x, C_LOG2E));
            let k = if kf.kind == Kind::Zero {
                0
            } else {
                let mag = (kf.mant >> (126 - kf.exp as u32)) as i32;
                if kf.neg { -mag } else { mag }
            };
            let kfp = Fp128::from_i64(i64::from(k));
            let hi = sub(x, mul(kfp, C_LN2_HI));
            let lo = mul(kfp, C_LN2_LO);
            let r = sub(hi, lo);

            let mut term = ONE;
            let mut sum = ONE;
            for n in 1..=36i64 {
                term = div(mul(term, r), Fp128::from_i64(n));
                sum = add(sum, term);
                if term.kind == Kind::Zero || term.exp < -132 {
                    break;
                }
            }
            scalbn(sum, k)
        }
    }
}

/// Evaluates `exp(x) - 1` cleanly without small-`x` cancellation (`expm1`).
pub fn expm1(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => {
            if x.neg {
                ONE.neg()
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp <= -2 {
                if x.exp <= -132 {
                    return if x.neg {
                        nudge_toward_zero(x)
                    } else {
                        nudge_away(x)
                    };
                }
                let mut term = x;
                let mut sum = x;
                for n in 2..=36i64 {
                    term = div(mul(term, x), Fp128::from_i64(n));
                    sum = add(sum, term);
                    if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
                        break;
                    }
                }
                sum
            } else {
                sub(exp(x), ONE)
            }
        }
    }
}

/// Evaluates `2^x` on `Fp128`.
pub fn exp2(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => ONE,
        Kind::Inf => {
            if x.neg {
                ZERO
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp >= 15 {
                return Fp128::from_parts(
                    false,
                    if x.neg { -1_000_000 } else { 1_000_000 },
                    1u128 << 126,
                );
            }
            let kf = round_even(x);
            let k = if kf.kind == Kind::Zero {
                0
            } else {
                let mag = (kf.mant >> (126 - kf.exp as u32)) as i32;
                if kf.neg { -mag } else { mag }
            };
            let rem = sub(x, kf);
            let r = mul(rem, C_LN2);
            scalbn(exp(r), k)
        }
    }
}

/// Evaluates `10^x` on `Fp128`.
pub fn exp10(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => ONE,
        Kind::Inf => {
            if x.neg {
                ZERO
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp >= 14 {
                return Fp128::from_parts(
                    false,
                    if x.neg { -1_000_000 } else { 1_000_000 },
                    1u128 << 126,
                );
            }
            if x.exp >= 0 && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) {
                let n = (x.mant >> (126 - x.exp as u32)) as i32;
                if !x.neg && n <= 35 {
                    let mut p = ONE;
                    let ten = Fp128::from_i64(10);
                    for _ in 0..n {
                        p = mul(p, ten);
                    }
                    return p;
                }
            }
            exp(mul(x, C_LN10))
        }
    }
}

/// Evaluates `ln(x)` on `Fp128`.
pub fn log(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => {
            let _ = fp_divbyzero_f64(true);
            Fp128::inf(true)
        }
        Kind::Inf => {
            if x.neg {
                let _ = fp_invalid_f64(1.0);
                Fp128::nan(false)
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.neg {
                let _ = fp_invalid_f64(1.0);
                return Fp128::nan(false);
            }
            let mut k = x.exp;
            let mut f = Fp128::from_parts(false, 0, x.mant);
            if cmp(f, C_SQRT2) == Some(core::cmp::Ordering::Greater) {
                f = scalbn(f, -1);
                k += 1;
            }
            if k == 0 && cmp(f, ONE) == Some(core::cmp::Ordering::Equal) {
                return ZERO;
            }
            let xm1 = sub(f, ONE);
            let xp1 = add(f, ONE);
            let s = div(xm1, xp1);
            let z = mul(s, s);
            let mut term = s;
            let mut sum = s;
            for n in 1..=30i64 {
                term = mul(term, z);
                let addend = div(term, Fp128::from_i64(2 * n + 1));
                sum = add(sum, addend);
                if addend.kind == Kind::Zero || addend.exp < sum.exp - 130 {
                    break;
                }
            }
            let log_f = scalbn(sum, 1);
            let kf = Fp128::from_i64(i64::from(k));
            add(add(mul(kf, C_LN2_HI), mul(kf, C_LN2_LO)), log_f)
        }
    }
}

/// Evaluates `log1p(x)` on `Fp128`.
pub fn log1p(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => {
            if x.neg {
                let _ = fp_invalid_f64(1.0);
                Fp128::nan(false)
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.neg {
                let c = cmp(x, ONE.neg());
                if c == Some(core::cmp::Ordering::Less) {
                    let _ = fp_invalid_f64(1.0);
                    return Fp128::nan(false);
                }
                if c == Some(core::cmp::Ordering::Equal) {
                    let _ = fp_divbyzero_f64(true);
                    return Fp128::inf(true);
                }
            }
            if x.exp <= -2 {
                if x.exp <= -132 {
                    return if x.neg {
                        nudge_away(x)
                    } else {
                        nudge_toward_zero(x)
                    };
                }
                let s = div(x, add(TWO, x));
                let z = mul(s, s);
                let mut term = s;
                let mut sum = s;
                for n in 1..=30i64 {
                    term = mul(term, z);
                    let addend = div(term, Fp128::from_i64(2 * n + 1));
                    sum = add(sum, addend);
                    if addend.kind == Kind::Zero || addend.exp < sum.exp - 130 {
                        break;
                    }
                }
                scalbn(sum, 1)
            } else {
                log(add(ONE, x))
            }
        }
    }
}

/// Evaluates `log2(x)` on `Fp128`.
pub fn log2(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.neg {
        return log(x);
    }
    if x.mant == (1u128 << 126) {
        return Fp128::from_i64(i64::from(x.exp));
    }
    let norm = Fp128::from_parts(false, 0, x.mant);
    add(Fp128::from_i64(i64::from(x.exp)), mul(log(norm), C_LOG2E))
}

/// Evaluates `log10(x)` on `Fp128`.
pub fn log10(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.neg {
        return log(x);
    }
    mul(log(x), C_LOG10E)
}

/// Reduces `x` modulo `pi / 2`, returning `(quadrant_mod_4, r_hi, r_lo)`.
fn rem_pio2(x: Fp128) -> (i64, Fp128, Fp128) {
    if cmp_abs(x, C_PI_4) != core::cmp::Ordering::Greater {
        return (0, x, ZERO);
    }
    let fn_ = round_even(mul(x, C_2_PI));
    let n = if fn_.kind == Kind::Zero || fn_.exp < 0 {
        0i64
    } else if fn_.exp >= 60 {
        // Large arguments fall back cleanly via 2*pi modulo in integer chunks.
        let two_pi = scalbn(C_PI, 1);
        let rem = fmod(x, two_pi);
        let fn2 = round_even(mul(rem, C_2_PI));
        let n2 = if fn2.kind == Kind::Zero {
            0i64
        } else {
            let m = (fn2.mant >> (126 - fn2.exp as u32)) as i64;
            if fn2.neg { -m } else { m }
        };
        let r = sub(rem, mul(fn2, C_PI_2_HI));
        let w = mul(fn2, C_PI_2_LO);
        return (n2, sub(r, w), ZERO);
    } else {
        let m = (fn_.mant >> (126 - fn_.exp as u32)) as i64;
        if fn_.neg { -m } else { m }
    };
    let r = sub(x, mul(fn_, C_PI_2_HI));
    let w = mul(fn_, C_PI_2_LO);
    let y0 = sub(r, w);
    let y1 = sub(sub(r, y0), w);
    (n, y0, y1)
}

fn kernel_sin(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Normal && x.exp <= -70 && y.kind == Kind::Zero {
        return nudge_toward_zero(x);
    }
    let x2 = mul(x, x);
    let mut term = x;
    let mut sum = x;
    for k in 1..=20i64 {
        let denom = Fp128::from_i64((2 * k) * (2 * k + 1));
        term = div(mul(term, x2), denom).neg();
        sum = add(sum, term);
        if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
            break;
        }
    }
    if y.kind == Kind::Zero {
        sum
    } else {
        // `sin(x + y) ≈ sin(x) + y * cos(x)`
        add(sum, mul(y, sub(ONE, scalbn(x2, -1))))
    }
}

fn kernel_cos(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Normal && x.exp <= -70 && y.kind == Kind::Zero {
        return nudge_toward_zero(ONE);
    }
    let x2 = mul(x, x);
    let mut term = ONE;
    let mut sum = ONE;
    for k in 1..=20i64 {
        let denom = Fp128::from_i64((2 * k - 1) * (2 * k));
        term = div(mul(term, x2), denom).neg();
        sum = add(sum, term);
        if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
            break;
        }
    }
    if y.kind == Kind::Zero {
        sum
    } else {
        sub(sum, mul(y, x))
    }
}

/// Evaluates `(sin(x), cos(x))` on `Fp128`.
pub fn sincos(x: Fp128) -> (Fp128, Fp128) {
    if x.kind == Kind::Nan {
        return (x, x);
    }
    if x.kind == Kind::Inf {
        let _ = fp_invalid_f64(1.0);
        return (Fp128::nan(false), Fp128::nan(false));
    }
    if x.kind == Kind::Zero {
        return (x, ONE);
    }
    let (n, y0, y1) = rem_pio2(x);
    let s = kernel_sin(y0, y1);
    let c = kernel_cos(y0, y1);
    match n.rem_euclid(4) {
        0 => (s, c),
        1 => (c, s.neg()),
        2 => (s.neg(), c.neg()),
        _ => (c.neg(), s),
    }
}

/// Evaluates `sin(x)` on `Fp128`.
#[inline]
pub fn sin(x: Fp128) -> Fp128 {
    sincos(x).0
}

/// Evaluates `cos(x)` on `Fp128`.
#[inline]
pub fn cos(x: Fp128) -> Fp128 {
    sincos(x).1
}

/// Evaluates `tan(x)` on `Fp128`.
pub fn tan(x: Fp128) -> Fp128 {
    if x.kind == Kind::Normal && x.exp <= -70 {
        return nudge_away(x);
    }
    let (s, c) = sincos(x);
    if s.kind == Kind::Nan {
        return s;
    }
    div(s, c)
}

/// Evaluates `atan(x)` on `Fp128`.
pub fn atan(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => {
            let mut r = C_PI_2;
            r.neg = x.neg;
            r
        }
        Kind::Normal => {
            if x.exp <= -70 {
                return nudge_toward_zero(x);
            }
            let ax = x.abs();
            let recip = cmp(ax, ONE) == Some(core::cmp::Ordering::Greater);
            let mut u = if recip { div(ONE, ax) } else { ax };
            let shifted = cmp(u, C_TAN_PI12) == Some(core::cmp::Ordering::Greater);
            if shifted {
                u = div(sub(mul(u, C_SQRT3), ONE), add(C_SQRT3, u));
            }
            let u2 = mul(u, u);
            let mut term = u;
            let mut sum = u;
            for k in 1..=36i64 {
                term = mul(term, u2).neg();
                let addend = div(term, Fp128::from_i64(2 * k + 1));
                sum = add(sum, addend);
                if addend.kind == Kind::Zero || addend.exp < sum.exp - 130 {
                    break;
                }
            }
            let mut res = if shifted { add(C_PI_6, sum) } else { sum };
            if recip {
                res = sub(C_PI_2, res);
            }
            res.neg = x.neg;
            res
        }
    }
}

/// Evaluates `atan2(y, x)` on `Fp128`.
pub fn atan2(y: Fp128, x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    if x.kind == Kind::Zero && y.kind == Kind::Zero {
        return if x.neg {
            Fp128 { neg: y.neg, ..C_PI }
        } else {
            y
        };
    }
    if x.kind == Kind::Inf && y.kind == Kind::Inf {
        let mut ang = if x.neg {
            mul(Fp128::from_i64(3), C_PI_4)
        } else {
            C_PI_4
        };
        ang.neg = y.neg;
        return ang;
    }
    if x.kind == Kind::Zero {
        let mut r = C_PI_2;
        r.neg = y.neg;
        return r;
    }
    if y.kind == Kind::Zero {
        return if x.neg {
            Fp128 { neg: y.neg, ..C_PI }
        } else {
            y
        };
    }
    if x.kind == Kind::Inf {
        return if x.neg {
            Fp128 { neg: y.neg, ..C_PI }
        } else {
            Fp128::zero(y.neg)
        };
    }
    if y.kind == Kind::Inf {
        let mut r = C_PI_2;
        r.neg = y.neg;
        return r;
    }

    let ediff = y.exp - x.exp;
    if ediff > 140 {
        let mut r = C_PI_2;
        r.neg = y.neg;
        return r;
    }
    if ediff < -140 {
        return if !x.neg {
            nudge_toward_zero(div(y, x))
        } else {
            Fp128 { neg: y.neg, ..C_PI }
        };
    }
    let z = atan(div(y.abs(), x.abs()));
    let mut res = if x.neg { sub(C_PI, z) } else { z };
    res.neg = y.neg;
    res
}

/// Evaluates `asin(x)` on `Fp128`.
pub fn asin(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    match cmp(ax, ONE) {
        Some(core::cmp::Ordering::Greater) | None => {
            let _ = fp_invalid_f64(1.0);
            Fp128::nan(false)
        }
        Some(core::cmp::Ordering::Equal) => Fp128 {
            neg: x.neg,
            ..C_PI_2
        },
        Some(core::cmp::Ordering::Less) => {
            if ax.exp <= -70 {
                return nudge_away(x);
            }
            let root = sqrt(mul(sub(ONE, ax), add(ONE, ax)));
            atan2(x, root)
        }
    }
}

/// Evaluates `acos(x)` on `Fp128`.
pub fn acos(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    let ax = x.abs();
    match cmp(ax, ONE) {
        Some(core::cmp::Ordering::Greater) | None => {
            let _ = fp_invalid_f64(1.0);
            Fp128::nan(false)
        }
        Some(core::cmp::Ordering::Equal) => {
            if x.neg {
                C_PI
            } else {
                ZERO
            }
        }
        Some(core::cmp::Ordering::Less) => {
            let root = sqrt(mul(sub(ONE, ax), add(ONE, ax)));
            atan2(root, x)
        }
    }
}

/// Evaluates `sinh(x)` on `Fp128`.
pub fn sinh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero || x.kind == Kind::Inf {
        return x;
    }
    let ax = x.abs();
    if ax.exp <= -70 {
        return nudge_away(x);
    }
    let res = if ax.exp <= 4 {
        let t = expm1(ax);
        if ax.exp < 0 {
            scalbn(sub(scalbn(t, 1), div(mul(t, t), add(t, ONE))), -1)
        } else {
            scalbn(add(t, div(t, add(t, ONE))), -1)
        }
    } else {
        exp(sub(ax, C_LN2))
    };
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `cosh(x)` on `Fp128`.
pub fn cosh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Zero {
        return ONE;
    }
    if x.kind == Kind::Inf {
        return Fp128::inf(false);
    }
    let ax = x.abs();
    if ax.exp <= 4 {
        let t = exp(ax);
        scalbn(add(t, div(ONE, t)), -1)
    } else {
        exp(sub(ax, C_LN2))
    }
}

/// Evaluates `tanh(x)` on `Fp128`.
pub fn tanh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    if x.kind == Kind::Inf {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let ax = x.abs();
    if ax.exp <= -70 {
        return nudge_toward_zero(x);
    }
    if ax.exp >= 7 {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let t = expm1(scalbn(ax, 1));
    let res = div(t, add(t, TWO));
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `asinh(x)` on `Fp128`.
pub fn asinh(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    if ax.exp <= -70 {
        return nudge_toward_zero(x);
    }
    let res = if ax.exp > 60 {
        add(log(ax), C_LN2)
    } else if ax.exp > 0 {
        log(add(
            scalbn(ax, 1),
            div(ONE, add(sqrt(add(mul(ax, ax), ONE)), ax)),
        ))
    } else {
        let t = mul(ax, ax);
        log1p(add(ax, div(t, add(ONE, sqrt(add(ONE, t))))))
    };
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `acosh(x)` on `Fp128`.
pub fn acosh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    match cmp(x, ONE) {
        Some(core::cmp::Ordering::Less) | None => {
            let _ = fp_invalid_f64(1.0);
            Fp128::nan(false)
        }
        Some(core::cmp::Ordering::Equal) => ZERO,
        Some(core::cmp::Ordering::Greater) => {
            if x.kind == Kind::Inf {
                return x;
            }
            if x.exp > 60 {
                add(log(x), C_LN2)
            } else if x.exp > 0 {
                log(sub(
                    scalbn(x, 1),
                    div(ONE, add(x, sqrt(sub(mul(x, x), ONE)))),
                ))
            } else {
                let t = sub(x, ONE);
                log1p(add(t, sqrt(add(scalbn(t, 1), mul(t, t)))))
            }
        }
    }
}

/// Evaluates `atanh(x)` on `Fp128`.
pub fn atanh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    match cmp(ax, ONE) {
        Some(core::cmp::Ordering::Greater) | None => {
            let _ = fp_invalid_f64(1.0);
            Fp128::nan(false)
        }
        Some(core::cmp::Ordering::Equal) => {
            let _ = fp_divbyzero_f64(x.neg);
            Fp128::inf(x.neg)
        }
        Some(core::cmp::Ordering::Less) => {
            if ax.exp <= -70 {
                return nudge_away(x);
            }
            let two_ax = scalbn(ax, 1);
            let res = if ax.exp < -1 {
                scalbn(log1p(add(two_ax, div(mul(two_ax, ax), sub(ONE, ax)))), -1)
            } else {
                scalbn(log1p(div(two_ax, sub(ONE, ax))), -1)
            };
            Fp128 { neg: x.neg, ..res }
        }
    }
}

/// Evaluates `pow(x, y)` on `Fp128`.
pub fn pow(x: Fp128, y: Fp128) -> Fp128 {
    if y.kind == Kind::Zero
        || (x.kind == Kind::Normal && !x.neg && cmp(x, ONE) == Some(core::cmp::Ordering::Equal))
    {
        return ONE;
    }
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    if cmp(x, ONE.neg()) == Some(core::cmp::Ordering::Equal) && y.kind == Kind::Inf {
        return ONE;
    }
    if cmp(y, ONE) == Some(core::cmp::Ordering::Equal) {
        return x;
    }
    let y_is_int = y.is_finite() && cmp(y, trunc(y)) == Some(core::cmp::Ordering::Equal);
    let y_is_odd = y_is_int && y.kind == Kind::Normal && y.exp >= 0 && y.exp < 126 && {
        let lsb_bit = (y.mant >> (126 - y.exp as u32)) & 1;
        lsb_bit != 0
    };
    if y.kind == Kind::Inf {
        let ax = x.abs();
        let gt1 = cmp(ax, ONE) == Some(core::cmp::Ordering::Greater);
        return if gt1 == !y.neg {
            Fp128::inf(false)
        } else {
            ZERO
        };
    }
    if x.kind == Kind::Zero {
        if y.neg {
            let _ = fp_divbyzero_f64(x.neg && y_is_odd);
            return Fp128::inf(x.neg && y_is_odd);
        }
        return Fp128::zero(x.neg && y_is_odd);
    }
    if x.kind == Kind::Inf {
        let neg_res = x.neg && y_is_odd;
        return if y.neg {
            Fp128::zero(neg_res)
        } else {
            Fp128::inf(neg_res)
        };
    }
    if x.neg {
        if !y_is_int {
            let _ = fp_invalid_f64(1.0);
            return Fp128::nan(false);
        }
        let mag = exp2(mul(y, log2(x.abs())));
        return if y_is_odd { mag.neg() } else { mag };
    }
    exp2(mul(y, log2(x)))
}

/// Evaluates `hypot(x, y)` on `Fp128`.
pub fn hypot(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Inf || y.kind == Kind::Inf {
        return Fp128::inf(false);
    }
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    let mut a = x.abs();
    let mut b = y.abs();
    if cmp_abs(a, b) == core::cmp::Ordering::Less {
        core::mem::swap(&mut a, &mut b);
    }
    if a.kind == Kind::Zero {
        return ZERO;
    }
    if b.kind == Kind::Zero || a.exp - b.exp > 130 {
        return a;
    }
    let r = div(b, a);
    mul(a, sqrt(add(ONE, mul(r, r))))
}

/// Evaluates cube root `cbrt(x)` on `Fp128`.
pub fn cbrt(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    let rem = ax.exp.rem_euclid(3);
    let q = (ax.exp - rem) / 3;
    let norm = Fp128::from_parts(false, rem, ax.mant);
    let mut r = Fp128::from_f64(crate::math::f64_cbrt(norm.to_f64()));
    for _ in 0..3 {
        let r3 = mul(mul(r, r), r);
        let num = add(r3, scalbn(norm, 1));
        let den = add(scalbn(r3, 1), norm);
        r = mul(r, div(num, den));
    }
    Fp128 {
        neg: x.neg,
        ..scalbn(r, q)
    }
}

fn erf_pos_series(x: Fp128) -> Fp128 {
    let x2 = mul(x, x);
    let two_x2 = scalbn(x2, 1);
    let mut term = ONE;
    let mut sum = ONE;
    for k in 1..=90i64 {
        term = div(mul(term, two_x2), Fp128::from_i64(2 * k + 1));
        sum = add(sum, term);
        if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
            break;
        }
    }
    mul(mul(C_2_SQRT_PI, exp(x2.neg())), mul(x, sum))
}

fn erfc_pos_cf(x: Fp128) -> Fp128 {
    let steps = if x.exp >= 3 { 48 } else { 96 };
    let mut f = ZERO;
    let mut n = steps;
    while n >= 1 {
        let half_n = scalbn(Fp128::from_i64(n), -1);
        f = div(half_n, add(x, f));
        n -= 1;
    }
    let x2 = mul(x, x);
    div(mul(exp(x2.neg()), C_INV_SQRT_PI), add(x, f))
}

/// Evaluates `erf(x)` on `Fp128`.
pub fn erf(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    if x.kind == Kind::Inf {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let ax = x.abs();
    if ax.exp >= 3 && cmp(ax, Fp128::from_i64(12)) == Some(core::cmp::Ordering::Greater) {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let three = Fp128::from_i64(3);
    let res = if cmp(ax, three) == Some(core::cmp::Ordering::Less) {
        erf_pos_series(ax)
    } else {
        sub(ONE, erfc_pos_cf(ax))
    };
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `erfc(x)` on `Fp128`.
pub fn erfc(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Inf {
        return if x.neg { TWO } else { ZERO };
    }
    if x.neg {
        if x.exp >= 4 {
            return TWO;
        }
        return sub(TWO, erfc(x.abs()));
    }
    if cmp(x, Fp128::from_i64(108)) == Some(core::cmp::Ordering::Greater) {
        return ZERO;
    }
    if cmp(x, Fp128::from_i64(3)) == Some(core::cmp::Ordering::Less) {
        sub(ONE, erf_pos_series(x))
    } else {
        erfc_pos_cf(x)
    }
}

/// Exact even Bernoulli ratios `B_{2k} / (2k * (2k - 1))` for Stirling series `k = 1..=14`.
const STIRLING_COEFFS: [(i128, i128); 14] = [
    (1, 12),
    (-1, 360),
    (1, 1260),
    (-1, 1680),
    (1, 1188),
    (-691, 360_360),
    (1, 156),
    (-3617, 122_400),
    (43_867, 244_188),
    (-174_611, 125_400),
    (77_683, 5_796),
    (-236_364_091, 1_506_960),
    (657_931, 300),
    (-3_392_780_147, 93_960),
];

fn fp128_from_ratio(num: i128, den: i128) -> Fp128 {
    let neg = (num < 0) ^ (den < 0);
    let an = num.unsigned_abs();
    let ad = den.unsigned_abs();
    let lz_n = an.leading_zeros() as i32;
    let lz_d = ad.leading_zeros() as i32;
    let fn_ = Fp128::from_parts(neg, 126 - (lz_n - 1), an << ((lz_n - 1) as u32));
    let fd = Fp128::from_parts(false, 126 - (lz_d - 1), ad << ((lz_d - 1) as u32));
    div(fn_, fd)
}

/// Evaluates `lgamma_r(x)` on `Fp128`.
pub fn lgamma_r(x: Fp128) -> (Fp128, c_int) {
    if x.kind == Kind::Nan {
        return (x, 1);
    }
    if x.kind == Kind::Inf {
        return (Fp128::inf(false), 1);
    }
    if x.kind == Kind::Zero {
        let _ = fp_divbyzero_f64(false);
        return (Fp128::inf(false), if x.neg { -1 } else { 1 });
    }
    if x.neg && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) {
        let _ = fp_divbyzero_f64(false);
        return (Fp128::inf(false), 1);
    }
    if cmp(x, ONE) == Some(core::cmp::Ordering::Equal)
        || cmp(x, TWO) == Some(core::cmp::Ordering::Equal)
    {
        return (ZERO, 1);
    }
    if cmp(x, HALF) == Some(core::cmp::Ordering::Less) {
        let (sin_pi, _) = sincos(mul(C_PI, x));
        let sign = if sin_pi.neg { -1 } else { 1 };
        let (lg_comp, _) = lgamma_r(sub(ONE, x));
        return (sub(log(div(C_PI, sin_pi.abs())), lg_comp), sign);
    }
    let mut z = x;
    let mut shift = ONE;
    let thresh = Fp128::from_i64(26);
    while cmp(z, thresh) == Some(core::cmp::Ordering::Less) {
        shift = mul(shift, z);
        z = add(z, ONE);
    }
    let inv_z = div(ONE, z);
    let inv_z2 = mul(inv_z, inv_z);
    let mut p = inv_z;
    let mut series = ZERO;
    for &(num, den) in &STIRLING_COEFFS {
        let term = mul(fp128_from_ratio(num, den), p);
        series = add(series, term);
        p = mul(p, inv_z2);
    }
    let half_log_z = mul(sub(z, HALF), log(z));
    let base = add(sub(add(C_LN_SQRT_2PI, half_log_z), z), series);
    (sub(base, log(shift)), 1)
}

/// Evaluates `tgamma(x)` on `Fp128`.
pub fn tgamma(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Zero {
        let _ = fp_divbyzero_f64(x.neg);
        return Fp128::inf(x.neg);
    }
    if x.kind == Kind::Inf {
        return if x.neg {
            let _ = fp_invalid_f64(1.0);
            Fp128::nan(false)
        } else {
            x
        };
    }
    if x.neg && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) {
        let _ = fp_invalid_f64(1.0);
        return Fp128::nan(false);
    }
    if cmp(x, Fp128::from_i64(1800)) == Some(core::cmp::Ordering::Greater) {
        return Fp128::inf(false);
    }
    if !x.neg && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) && x.exp <= 5 {
        let n = (x.mant >> (126 - x.exp as u32)) as i64;
        if (1..=34).contains(&n) {
            let mut acc = ONE;
            for k in 2..n {
                acc = mul(acc, Fp128::from_i64(k));
            }
            return acc;
        }
    }
    if cmp(x, HALF) == Some(core::cmp::Ordering::Less) {
        let (sin_pi, _) = sincos(mul(C_PI, x));
        return div(C_PI, mul(sin_pi, tgamma(sub(ONE, x))));
    }
    let mut z = x;
    let mut shift = ONE;
    let thresh = Fp128::from_i64(26);
    while cmp(z, thresh) == Some(core::cmp::Ordering::Less) {
        shift = mul(shift, z);
        z = add(z, ONE);
    }
    let inv_z = div(ONE, z);
    let inv_z2 = mul(inv_z, inv_z);
    let mut p = inv_z;
    let mut series = ZERO;
    for &(num, den) in &STIRLING_COEFFS {
        series = add(series, mul(fp128_from_ratio(num, den), p));
        p = mul(p, inv_z2);
    }
    let log_res = sub(
        add(
            sub(add(C_LN_SQRT_2PI, mul(sub(z, HALF), log(z))), z),
            series,
        ),
        log(shift),
    );
    exp(log_res)
}

/// Evaluates Bessel function `J0(x)`.
pub fn bessel_j0(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return 0.0;
    }
    if x == 0.0 {
        return 1.0;
    }
    if crate::math::f64_abs(x) < f64::from_bits(0x3c30_0000_0000_0000) {
        return 1.0 - core::hint::black_box(f64::from_bits(0x3c30_0000_0000_0000));
    }
    crate::math::fp128_to_f64_checked(bessel_jn_fp(0, Fp128::from_f64(x.abs())))
}

/// Evaluates Bessel function `Y0(x)`.
pub fn bessel_y0(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    if x == 0.0 {
        return fp_divbyzero_f64(true);
    }
    if x.is_infinite() {
        return 0.0;
    }
    crate::math::fp128_to_f64_checked(bessel_y0_fp(Fp128::from_f64(x)))
}

/// Evaluates Bessel function `J1(x)`.
pub fn bessel_j1(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return 0.0;
    }
    if x == 0.0 {
        return x;
    }
    if crate::math::f64_abs(x) < f64::from_bits(0x39b0_0000_0000_0000) {
        let half_x = 0.5 * x;
        return if half_x == 0.0 {
            fp_underflow_f64(x < 0.0)
        } else {
            crate::math::tiny_step(half_x, x > 0.0)
        };
    }
    let r = bessel_jn_fp(1, Fp128::from_f64(x.abs()));
    crate::math::fp128_to_f64_checked(if x.is_sign_negative() { r.neg() } else { r })
}

/// Evaluates Bessel function `Y1(x)`.
pub fn bessel_y1(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    if x == 0.0 {
        return fp_divbyzero_f64(true);
    }
    if x.is_infinite() {
        return 0.0;
    }
    crate::math::fp128_to_f64_checked(bessel_y1_fp(Fp128::from_f64(x)))
}

/// Evaluates Bessel functions `(J0(x), Y0(x))` in 127-bit intermediate precision.
pub fn bessel_j0_y0(x: f64) -> (f64, f64) {
    (bessel_j0(x), bessel_y0(x))
}

/// Evaluates Bessel `J1(x)` and `Y1(x)`.
pub fn bessel_j1_y1(x: f64) -> (f64, f64) {
    (bessel_j1(x), bessel_y1(x))
}

/// Evaluates Bessel `jn(n, x)`.
pub fn bessel_jn(n: c_int, x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return 0.0;
    }
    let abs_n = n.unsigned_abs();
    if abs_n == 0 {
        return bessel_j0(x);
    }
    if abs_n == 1 {
        return bessel_j1(if n < 0 { -x } else { x });
    }
    let odd_neg = (n < 0) ^ x.is_sign_negative();
    if x == 0.0 {
        return if (abs_n & 1) != 0 && odd_neg {
            -0.0
        } else {
            0.0
        };
    }
    let mut res = bessel_jn_fp(abs_n, Fp128::from_f64(x.abs()));
    if res.kind == Kind::Zero {
        return fp_underflow_f64(odd_neg && (abs_n & 1) != 0);
    }
    if odd_neg && (abs_n & 1) != 0 {
        res = res.neg();
    }
    crate::math::fp128_to_f64_checked(res)
}

/// Evaluates Bessel `yn(n, x)`.
pub fn bessel_yn(n: c_int, x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    let abs_n = n.unsigned_abs();
    if x == 0.0 {
        return fp_divbyzero_f64(!(n < 0 && (abs_n & 1) != 0));
    }
    if x.is_infinite() {
        return 0.0;
    }
    if abs_n == 0 {
        return bessel_y0(x);
    }
    let fx = Fp128::from_f64(x);
    let mut cur = if abs_n == 1 {
        bessel_y1_fp(fx)
    } else {
        let mut y_prev = bessel_y0_fp(fx);
        let mut y_cur = bessel_y1_fp(fx);
        let two_over_x = div(TWO, fx);
        for k in 1..abs_n {
            let next = sub(
                mul(mul(Fp128::from_i64(i64::from(k)), two_over_x), y_cur),
                y_prev,
            );
            y_prev = y_cur;
            y_cur = next;
            if y_cur.kind == Kind::Inf {
                break;
            }
        }
        y_cur
    };
    if n < 0 && (abs_n & 1) != 0 {
        cur = cur.neg();
    }
    crate::math::fp128_to_f64_checked(cur)
}

fn bessel_sincos_chi(nu: u32, x_fp: Fp128) -> (Fp128, Fp128) {
    if x_fp.exp >= 19 {
        let xf = x_fp.to_f64();
        if xf.is_finite() && cmp(Fp128::from_f64(xf), x_fp) == Some(core::cmp::Ordering::Equal) {
            let (n, neg, e_res, norm) = crate::math::rem_pio2_large_core(xf);
            let r = if norm == 0 {
                ZERO
            } else {
                Fp128::from_parts(neg, e_res, norm >> 1)
            };
            let r_chi = sub(r, C_PI_4);
            let (s, c) = sincos(r_chi);
            let k = (n - i64::from(nu)).rem_euclid(4);
            return match k {
                0 => (s, c),
                1 => (c, s.neg()),
                2 => (s.neg(), c.neg()),
                _ => (c.neg(), s),
            };
        }
    }
    let chi = sub(x_fp, mul(Fp128::from_f64(0.5 * f64::from(nu) + 0.25), C_PI));
    sincos(chi)
}

fn hankel_pq(nu: u32, x: Fp128) -> (Fp128, Fp128) {
    // Asymptotic expansion: P_nu(x), Q_nu(x) for large x >= 28
    let mu = 4.0 * f64::from(nu) * f64::from(nu);
    let fmu = Fp128::from_f64(mu);
    let eight_x = scalbn(x, 3);
    let inv_64x2 = div(ONE, mul(eight_x, eight_x));

    let mut term = ONE;
    let mut p = ONE;
    let mut q = ZERO;
    let mut k = 1i64;
    // Start Q with first term (mu - 1) / (8x)
    let first_q = div(sub(fmu, ONE), eight_x);
    q = add(q, first_q);
    let mut q_term = first_q;
    let mut p_term = ONE;
    while k <= 12 {
        let odd1 = Fp128::from_i64(4 * k - 3);
        let odd2 = Fp128::from_i64(4 * k - 1);
        let f1 = sub(fmu, mul(odd1, odd1));
        let f2 = sub(fmu, mul(odd2, odd2));
        let denom_p = Fp128::from_i64((2 * k - 1) * (2 * k));
        p_term = div(mul(mul(p_term, mul(f1, f2)), inv_64x2), denom_p).neg();
        p = add(p, p_term);

        let odd3 = Fp128::from_i64(4 * k + 1);
        let f3 = sub(fmu, mul(odd3, odd3));
        let denom_q = Fp128::from_i64((2 * k) * (2 * k + 1));
        q_term = div(mul(mul(q_term, mul(f2, f3)), inv_64x2), denom_q).neg();
        q = add(q, q_term);
        let _ = term;
        term = p_term;
        if p_term.kind == Kind::Zero || p_term.exp < -130 {
            break;
        }
        k += 1;
    }
    (p, q)
}

fn bessel_jn_fp(n: u32, x: Fp128) -> Fp128 {
    if x.kind == Kind::Inf {
        return ZERO;
    }
    if x.kind == Kind::Zero {
        return if n == 0 { ONE } else { ZERO };
    }
    if n <= 1 && cmp(x, Fp128::from_i64(28)) != Some(core::cmp::Ordering::Less) {
        let (p, q) = hankel_pq(n, x);
        let (s, c) = bessel_sincos_chi(n, x);
        let scale = sqrt(div(TWO, mul(C_PI, x)));
        return mul(scale, sub(mul(p, c), mul(q, s)));
    }
    if cmp(x, Fp128::from_i64(28)) == Some(core::cmp::Ordering::Less) {
        // Power series for J_n(x) in 127-bit precision (<= ~28 cancellation bits, > 95 exact bits left).
        let xh = scalbn(x, -1);
        let xh2 = mul(xh, xh);
        let mut init = ONE;
        for j in 1..=n {
            init = div(mul(init, xh), Fp128::from_i64(i64::from(j)));
            if init.kind == Kind::Zero {
                return ZERO;
            }
        }
        let mut term = init;
        let mut sum = init;
        for k in 1..=80u32 {
            let denom = mul(
                Fp128::from_i64(i64::from(k)),
                Fp128::from_i64(i64::from(n + k)),
            );
            term = div(mul(term, xh2), denom).neg();
            sum = add(sum, term);
            if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
                break;
            }
        }
        return sum;
    }
    // Miller backward recurrence for large x >= 28 and n >= 2.
    let m_top = n.max(x.to_f64() as u32) + 80;
    let two_over_x = div(TWO, x);
    let mut b_next = ZERO;
    let mut b_cur = ONE;
    let mut jn_unnorm = ZERO;
    let mut sum_even = ZERO;
    for k in (1..=m_top).rev() {
        let b_prev = sub(
            mul(mul(Fp128::from_i64(i64::from(k)), two_over_x), b_cur),
            b_next,
        );
        b_next = b_cur;
        b_cur = b_prev;
        if k - 1 == n {
            jn_unnorm = b_cur;
        }
        if ((k - 1) & 1) == 0 && (k - 1) > 0 {
            sum_even = add(sum_even, b_cur);
        }
        if b_cur.exp > 5000 {
            b_cur = scalbn(b_cur, -4000);
            b_next = scalbn(b_next, -4000);
            jn_unnorm = scalbn(jn_unnorm, -4000);
            sum_even = scalbn(sum_even, -4000);
        }
    }
    let norm = add(b_cur, scalbn(sum_even, 1));
    div(jn_unnorm, norm)
}

const C_EULER_GAMMA: Fp128 =
    Fp128::from_parts(false, -1, 0x49e2_33f1_bed8_63d2_68df_1fc0_80a9_65ab);

fn bessel_y0_fp(x: Fp128) -> Fp128 {
    if x.kind == Kind::Inf {
        return ZERO;
    }
    if cmp(x, Fp128::from_i64(28)) != Some(core::cmp::Ordering::Less) {
        let (p, q) = hankel_pq(0, x);
        let (s, c) = bessel_sincos_chi(0, x);
        let scale = sqrt(div(TWO, mul(C_PI, x)));
        return mul(scale, add(mul(p, s), mul(q, c)));
    }
    // Y0(x) = (2/pi) * (ln(x/2) + gamma) * J0(x) - (2/pi) * sum_{k>=1} (-1)^k H_k (x/2)^(2k)/(k!)^2
    let xh = scalbn(x, -1);
    let xh2 = mul(xh, xh);
    let mut j_term = ONE;
    let mut j0 = ONE;
    let mut h_k = ZERO;
    let mut s_sum = ZERO;
    for k in 1..=80i64 {
        let fk = Fp128::from_i64(k);
        h_k = add(h_k, div(ONE, fk));
        j_term = div(mul(j_term, xh2), mul(fk, fk)).neg();
        j0 = add(j0, j_term);
        s_sum = add(s_sum, mul(j_term, h_k));
        if j_term.kind == Kind::Zero || j_term.exp < -130 {
            break;
        }
    }
    let first = mul(add(log(xh), C_EULER_GAMMA), j0);
    mul(C_2_PI, sub(first, s_sum))
}

fn bessel_y1_fp(x: Fp128) -> Fp128 {
    if x.kind == Kind::Inf {
        return ZERO;
    }
    if cmp(x, Fp128::from_i64(28)) != Some(core::cmp::Ordering::Less) {
        let (p, q) = hankel_pq(1, x);
        let (s, c) = bessel_sincos_chi(1, x);
        let scale = sqrt(div(TWO, mul(C_PI, x)));
        return mul(scale, add(mul(p, s), mul(q, c)));
    }
    // Y1(x) via Wronskian J1(x)*Y0(x) - J0(x)*Y1(x) = 2/(pi*x) => Y1 = (J1*Y0 - 2/(pi*x)) / J0?
    // To avoid dividing near J0 zeros, compute standard Neumann series directly!
    let xh = scalbn(x, -1);
    let xh2 = mul(xh, xh);
    let j1 = bessel_jn_fp(1, x);
    let mut term = xh;
    let mut sum = mul(term, ONE);
    let mut h_k = ZERO;
    for k in 1..=80i64 {
        let fk = Fp128::from_i64(k);
        let fk1 = Fp128::from_i64(k + 1);
        h_k = add(h_k, div(ONE, fk));
        let h_k1 = add(h_k, div(ONE, fk1));
        term = div(mul(term, xh2), mul(fk, fk1)).neg();
        sum = add(sum, mul(term, add(h_k, h_k1)));
        if term.kind == Kind::Zero || term.exp < -130 {
            break;
        }
    }
    let main = sub(mul(add(log(xh), C_EULER_GAMMA), j1), scalbn(sum, -1));
    let lead = div(ONE, x);
    mul(C_2_PI, sub(main, lead))
}

/// Evaluates `fdiml(x, y)` using round-to-nearest-even.
pub fn ldbl_fdim(x: LongDouble, y: LongDouble) -> LongDouble {
    ldbl_fdim_mode(x, y, RoundMode::ToNearest)
}

/// Evaluates `fdiml(x, y)` under rounding direction `mode`.
pub fn ldbl_fdim_mode(x: LongDouble, y: LongDouble, mode: RoundMode) -> LongDouble {
    if x.is_nan || y.is_nan {
        return if x.is_nan { x } else { y };
    }
    let fx = Fp128::from_ldbl(x);
    let fy = Fp128::from_ldbl(y);
    if cmp(fx, fy) != Some(core::cmp::Ordering::Greater) {
        return LongDouble::zero(false);
    }
    if fx.kind == Kind::Inf || fy.kind == Kind::Inf {
        return LongDouble::infinity(false);
    }
    if fx.kind == Kind::Zero {
        return LongDouble { neg: false, ..y };
    }
    if fy.kind == Kind::Zero {
        return x;
    }

    let b = fy.neg();
    let (hi, lo) = if cmp_abs(fx, b) != core::cmp::Ordering::Less {
        (fx, b)
    } else {
        (b, fx)
    };
    let diff = hi.exp - lo.exp;
    let (sig, exp2, sticky) = if diff > 132 {
        if hi.neg == lo.neg {
            (hi.mant, hi.exp - 126, true)
        } else if hi.mant == (1u128 << 126) {
            ((1u128 << 127) - 1, hi.exp - 1 - 126, true)
        } else {
            (hi.mant - 1, hi.exp - 126, true)
        }
    } else {
        let d = diff as u32;
        let hi_hi = hi.mant;
        let (lo_hi, lo_lo, extra_sticky) = if d == 0 {
            (lo.mant, 0u128, false)
        } else if d < 128 {
            (lo.mant >> d, lo.mant << (128 - d), false)
        } else {
            let s = d - 128;
            let stk = s > 0 && (lo.mant & ((1u128 << s) - 1)) != 0;
            (0u128, lo.mant >> s, stk)
        };
        let (mut r_hi, mut r_lo, extra) = if hi.neg == lo.neg {
            (hi_hi + lo_hi, lo_lo, extra_sticky)
        } else {
            let (dl, b1) = 0u128.overflowing_sub(lo_lo);
            let (dl2, b2) = dl.overflowing_sub(u128::from(extra_sticky));
            let dh = hi_hi - lo_hi - u128::from(b1 || b2);
            (dh, dl2, extra_sticky)
        };
        if r_hi == 0 && r_lo == 0 {
            return LongDouble::zero(false);
        }
        let mut exp = hi.exp;
        if r_hi == 0 {
            r_hi = r_lo;
            r_lo = 0;
            exp -= 128;
        }
        let lz = r_hi.leading_zeros() as i32;
        if lz > 1 {
            let sh = (lz - 1) as u32;
            r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
            r_lo <<= sh;
            exp -= sh as i32;
        }
        (r_hi, exp - 126, r_lo != 0 || extra)
    };

    let (val, range_err, inexact) = pack_ldbl_mode(false, sig, exp2, sticky, mode);
    if range_err {
        if val.is_inf || exp2 > 0 {
            let _ = fp_overflow_f64(false);
        } else {
            let _ = fp_underflow_f64(false);
        }
    } else if inexact {
        raise_inexact_f64();
    }
    val
}

/// Evaluates `fmaxl(x, y)`.
pub fn ldbl_fmax(x: LongDouble, y: LongDouble) -> LongDouble {
    if x.is_nan {
        return y;
    }
    if y.is_nan {
        return x;
    }
    if x.is_zero && y.is_zero {
        return if !x.neg { x } else { y };
    }
    if cmp(Fp128::from_ldbl(x), Fp128::from_ldbl(y)) != Some(core::cmp::Ordering::Less) {
        x
    } else {
        y
    }
}

/// Evaluates `fminl(x, y)`.
pub fn ldbl_fmin(x: LongDouble, y: LongDouble) -> LongDouble {
    if x.is_nan {
        return y;
    }
    if y.is_nan {
        return x;
    }
    if x.is_zero && y.is_zero {
        return if x.neg { x } else { y };
    }
    if cmp(Fp128::from_ldbl(x), Fp128::from_ldbl(y)) != Some(core::cmp::Ordering::Greater) {
        x
    } else {
        y
    }
}

/// Evaluates `frexpl(x)` returning `(mantissa in [0.5, 1), exp)`.
pub fn ldbl_frexp(x: LongDouble) -> (LongDouble, c_int) {
    if x.is_nan || x.is_inf || x.is_zero || x.sig == 0 {
        return (x, 0);
    }
    let f = Fp128::from_ldbl(x);
    let e = f.exp + 1;
    let m = Fp128::from_parts(f.neg, -1, f.mant).to_ldbl();
    (m, e)
}

/// Evaluates `modfl(x)` returning `(frac, int_part)`.
pub fn ldbl_modf(x: LongDouble) -> (LongDouble, LongDouble) {
    if x.is_nan || x.is_inf {
        return (if x.is_nan { x } else { LongDouble::zero(x.neg) }, x);
    }
    let f = Fp128::from_ldbl(x);
    let i = trunc(f);
    let frac = if cmp(f, i) == Some(core::cmp::Ordering::Equal) {
        Fp128::zero(x.neg)
    } else {
        sub(f, i)
    };
    (frac.to_ldbl(), i.to_ldbl())
}

/// Evaluates `ilogbl(x)`.
pub fn ldbl_ilogb(x: LongDouble) -> c_int {
    // Same `FP_ILOGB*` policy as [`crate::math::ilogb`].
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

    if x.is_nan {
        let _ = fp_invalid_f64(1.0);
        return FP_ILOGBNAN;
    }
    if x.is_inf {
        let _ = fp_invalid_f64(1.0);
        return i32::MAX;
    }
    if x.is_zero || x.sig == 0 {
        let _ = fp_invalid_f64(1.0);
        return FP_ILOGB0;
    }
    Fp128::from_ldbl(x).exp
}

/// Evaluates `logbl(x)`.
pub fn ldbl_logb(x: LongDouble) -> LongDouble {
    if x.is_nan {
        return x;
    }
    if x.is_inf {
        return LongDouble::infinity(false);
    }
    if x.is_zero || x.sig == 0 {
        let _ = fp_divbyzero_f64(true);
        return LongDouble::infinity(true);
    }
    Fp128::from_i64(i64::from(Fp128::from_ldbl(x).exp)).to_ldbl()
}

/// Parses quiet NaN `nanl(tagp)`.
pub fn ldbl_nan_from_bytes(tag: Option<&[u8]>) -> LongDouble {
    let _ = tag;
    LongDouble::nan(false)
}

/// Evaluates `nextafterl(x, y)` / `nexttowardl(x, y)`.
pub fn ldbl_nextafter(x: LongDouble, y: LongDouble) -> LongDouble {
    if x.is_nan || y.is_nan {
        return if x.is_nan { x } else { y };
    }
    let fx = Fp128::from_ldbl(x);
    let fy = Fp128::from_ldbl(y);
    let Some(ord) = cmp(fx, fy) else {
        return LongDouble::nan(false);
    };
    if ord == core::cmp::Ordering::Equal {
        return y;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let mut bits = crate::ldbl::to_raw_u128(x);
        let away = (fx.neg && ord == core::cmp::Ordering::Greater)
            || (!fx.neg && ord == core::cmp::Ordering::Less);
        if !x.is_inf && (x.is_zero || x.sig == 0) {
            bits = (u128::from(y.neg) << 127) | 1;
            let _ = fp_underflow_f64(y.neg);
            return crate::ldbl::from_raw_u128(bits);
        }
        if away {
            bits += 1;
        } else {
            bits -= 1;
        }
        let abs = bits & !(1u128 << 127);
        if abs >= (0x7fffu128 << 112) {
            let _ = fp_overflow_f64(x.neg);
        } else if (abs >> 112) == 0 {
            let _ = fp_underflow_f64(x.neg);
        }
        crate::ldbl::from_raw_u128(bits)
    }

    #[cfg(target_arch = "x86_64")]
    {
        if !x.is_inf && (x.is_zero || x.sig == 0) {
            let _ = fp_underflow_f64(y.neg);
            return LongDouble {
                neg: y.neg,
                is_zero: false,
                is_inf: false,
                is_nan: false,
                sig: 1,
                exp2: 1 - 16383 - 63,
            };
        }
        let bytes = crate::ldbl::to_x87_bytes(x);
        let mut sig = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let hi = u16::from_le_bytes([bytes[8], bytes[9]]);
        let sign = hi & 0x8000;
        let mut exp = hi & 0x7fff;
        let away = (fx.neg && ord == core::cmp::Ordering::Greater)
            || (!fx.neg && ord == core::cmp::Ordering::Less);
        if away {
            if sig == u64::MAX {
                exp += 1;
                sig = 1u64 << 63;
            } else {
                sig += 1;
                if exp == 0 && (sig & (1u64 << 63)) != 0 {
                    exp = 1;
                }
            }
        } else if exp == 0 {
            sig -= 1;
        } else if sig == (1u64 << 63) {
            if exp == 1 {
                exp = 0;
                sig = (1u64 << 63) - 1;
            } else {
                exp -= 1;
                sig = u64::MAX;
            }
        } else {
            sig -= 1;
        }
        if exp >= 0x7fff {
            let _ = fp_overflow_f64(x.neg);
        } else if exp == 0 {
            let _ = fp_underflow_f64(x.neg);
        }
        let mut out = [0u8; 10];
        out[..8].copy_from_slice(&sig.to_le_bytes());
        out[8..10].copy_from_slice(&(sign | exp).to_le_bytes());
        crate::ldbl::from_x87_bytes(out)
    }
}

/// Evaluates `nexttoward(double x, long double y)`.
pub fn f64_nexttoward(x: f64, y: LongDouble) -> f64 {
    if x.is_nan() || y.is_nan {
        return if x.is_nan() {
            x + x
        } else {
            Fp128::from_ldbl(y).to_f64()
        };
    }
    let fx = Fp128::from_f64(x);
    let fy = Fp128::from_ldbl(y);
    match cmp(fx, fy) {
        None => f64::NAN,
        Some(core::cmp::Ordering::Equal) => {
            if x == 0.0 {
                if y.neg { -0.0 } else { 0.0 }
            } else {
                x
            }
        }
        Some(core::cmp::Ordering::Less) => crate::math::nextafter(x, f64::INFINITY),
        Some(core::cmp::Ordering::Greater) => crate::math::nextafter(x, f64::NEG_INFINITY),
    }
}

/// Evaluates `nexttowardf(float x, long double y)`.
pub fn f32_nexttoward(x: f32, y: LongDouble) -> f32 {
    if x.is_nan() || y.is_nan {
        return if x.is_nan() { x + x } else { f32::NAN };
    }
    let fx = Fp128::from_f64(f64::from(x));
    let fy = Fp128::from_ldbl(y);
    match cmp(fx, fy) {
        None => f32::NAN,
        Some(core::cmp::Ordering::Equal) => {
            if x == 0.0 {
                if y.neg { -0.0 } else { 0.0 }
            } else {
                x
            }
        }
        Some(core::cmp::Ordering::Less) => crate::math::nextafterf(x, f32::INFINITY),
        Some(core::cmp::Ordering::Greater) => crate::math::nextafterf(x, f32::NEG_INFINITY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_near_128(a: Fp128, b: Fp128, tol_exp: i32) {
        let diff = sub(a, b);
        assert!(
            diff.kind == Kind::Zero || diff.exp < tol_exp,
            "expected difference exp < {tol_exp}, got {:?} ({:?} vs {:?})",
            diff,
            a,
            b
        );
    }

    #[test]
    fn fp128_constants_and_basic_ops_match_high_precision() {
        let two_sqrt = sqrt(TWO);
        assert_near_128(two_sqrt, C_SQRT2, -123);
        let three_sqrt = sqrt(Fp128::from_i64(3));
        assert_near_128(three_sqrt, C_SQRT3, -123);
        let ln2_calc = log(TWO);
        assert_near_128(ln2_calc, C_LN2, -123);
        let ln10_calc = log(Fp128::from_i64(10));
        assert_near_128(ln10_calc, C_LN10, -123);
        let tan_pi12 = sub(TWO, three_sqrt);
        assert_near_128(tan_pi12, C_TAN_PI12, -123);

        // Verify `exp`, `log`, `sin`, `cos`, `tgamma` at 120+ bits.
        let s = sincos(C_PI_6);
        assert_near_128(s.0, HALF, -122);
        assert_near_128(s.1, scalbn(three_sqrt, -1), -122);
        assert_near_128(log(exp(ONE)), ONE, -122);
        assert_near_128(tgamma(Fp128::from_i64(6)), Fp128::from_i64(120), -125);
        // Verify non-integer Stirling evaluation: Gamma(2.5) = 0.75 * sqrt(pi)
        let gamma_2_5 = tgamma(add(TWO, HALF));
        let expected_2_5 = mul(
            div(Fp128::from_i64(3), Fp128::from_i64(4)),
            div(TWO, C_2_SQRT_PI),
        );
        assert_near_128(gamma_2_5, expected_2_5, -116);

        let (j0, y0) = bessel_j0_y0(2.0);
        assert!((j0 - 0.223_890_779_141_235_67).abs() < 1e-14);
        assert!((y0 - 0.510_375_672_649_745_1).abs() < 1e-14);
        let (j1, y1) = bessel_j1_y1(2.0);
        assert!((j1 - 0.576_724_807_756_873_4).abs() < 1e-14);
        assert!((y1 + 0.107_032_431_540_937_56).abs() < 1e-14);
    }

    #[test]
    fn ldbl_edge_cases_preserve_invariants() {
        assert_eq!(ldbl_ilogb(LongDouble::infinity(false)), i32::MAX);
        assert_eq!(ldbl_ilogb(LongDouble::infinity(true)), i32::MAX);
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(ldbl_ilogb(LongDouble::nan(false)), i32::MAX);
            assert_eq!(ldbl_ilogb(LongDouble::zero(false)), -i32::MAX);
        }
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(ldbl_ilogb(LongDouble::nan(false)), i32::MIN);
            assert_eq!(ldbl_ilogb(LongDouble::zero(false)), i32::MIN);
        }

        let pred = ldbl_nextafter(LongDouble::infinity(false), LongDouble::infinity(true));
        assert!(!pred.is_inf && !pred.is_zero && !pred.neg);

        let (sn, cn) = sincos(Fp128::nan(false));
        assert_eq!(sn.kind, Kind::Nan);
        assert_eq!(cn.kind, Kind::Nan);

        let over = exp(Fp128::from_i64(50_000));
        assert_eq!(over.kind, Kind::Normal);
        assert!(over.exp > 16_384);

        let under = exp(Fp128::from_i64(-50_000));
        assert_eq!(under.kind, Kind::Normal);
        assert!(under.exp < -16_500);

        let tiny = Fp128::from_parts(false, -16_384, 1u128 << 126);
        let at_tiny = atanh(tiny);
        assert_eq!(cmp(at_tiny, tiny), Some(core::cmp::Ordering::Greater));
    }
}
