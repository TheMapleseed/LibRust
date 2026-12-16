//! glibc's bit-level floating-point classification (`isinf`, `isnan`,
//! `finite`, `signbit` and their `f`/`l`/`f128` forms), on raw encodings.
//!
//! The results match glibc's integer values, not just their truth: `isinf`
//! is -1 for negative infinity, and the x87 forms treat pseudo-normals (a
//! non-zero exponent without the explicit integer bit) as NaN.

use core::ffi::c_int;

/// `__isinf`: 1 for +inf, -1 for -inf, else 0.
pub const fn isinf_f64(bits: u64) -> c_int {
    let ix = bits as i64;
    let mut t = ix & 0x7fff_ffff_ffff_ffff;
    t ^= 0x7ff0_0000_0000_0000;
    t |= t.wrapping_neg();
    (!(t >> 63) & (ix >> 62)) as c_int
}

/// `__isnan`.
pub const fn isnan_f64(bits: u64) -> c_int {
    let hx = bits & 0x7fff_ffff_ffff_ffff;
    (0x7ff0_0000_0000_0000_u64.wrapping_sub(hx) >> 63) as c_int
}

/// `__finite`.
pub const fn finite_f64(bits: u64) -> c_int {
    ((bits & 0x7ff0_0000_0000_0000).wrapping_sub(0x7ff0_0000_0000_0000) >> 63) as c_int
}

/// `__isinff`: 1 for +inf, -1 for -inf, else 0.
pub const fn isinf_f32(bits: u32) -> c_int {
    let ix = bits as i32;
    let mut t = ix & 0x7fff_ffff;
    t ^= 0x7f80_0000;
    t |= t.wrapping_neg();
    !(t >> 31) & (ix >> 30)
}

/// `__isnanf`.
pub const fn isnan_f32(bits: u32) -> c_int {
    let ix = bits & 0x7fff_ffff;
    (0x7f80_0000_u32.wrapping_sub(ix) >> 31) as c_int
}

/// `__finitef`.
pub const fn finite_f32(bits: u32) -> c_int {
    ((bits & 0x7f80_0000).wrapping_sub(0x7f80_0000) >> 31) as c_int
}

/// The x87 80-bit image as glibc's `GET_LDOUBLE_WORDS` splits it: sign and
/// exponent, then the high and low 32 bits of the significand (whose top bit
/// is the explicit integer bit).
#[derive(Clone, Copy)]
pub struct X87Words {
    /// Sign bit and 15-bit biased exponent.
    pub se: u16,
    /// Integer bit and the top 31 fraction bits.
    pub hx: u32,
    /// The low 32 fraction bits.
    pub lx: u32,
}

impl X87Words {
    /// Splits the little-endian 10-byte image.
    pub const fn from_bytes(b: [u8; 10]) -> Self {
        Self {
            lx: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            hx: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            se: u16::from_le_bytes([b[8], b[9]]),
        }
    }
}

/// x87 `__isinfl`: 1 for +inf, -1 for -inf, else 0. Only the canonical
/// infinity (integer bit set, fraction clear) counts.
pub const fn isinf_x87(w: X87Words) -> c_int {
    let se = w.se as i32;
    let mut lx = w.lx as i32;
    lx |= ((w.hx ^ 0x8000_0000) as i32) | ((se & 0x7fff) ^ 0x7fff);
    lx |= lx.wrapping_neg();
    let sign = se & 0x8000;
    !(lx >> 31) & (1 - (sign >> 14))
}

/// x87 `__isnanl`: 0xffff for NaNs and pseudo-NaNs, 1 for pseudo-infinities
/// and pseudo-normals, else 0.
pub const fn isnan_x87(w: X87Words) -> c_int {
    let mut se = ((w.se as i32) & 0x7fff) << 1;
    let pn = (((!w.hx) & 0x8000_0000) & ((se | se.wrapping_neg()) as u32)) >> 31;
    let lx = (w.lx | (w.hx & 0x7fff_ffff)) as i32;
    se |= ((lx | lx.wrapping_neg()) as u32 >> 31) as i32;
    se = 0xfffe - se;
    (((se as u32) >> 16) | pn) as c_int
}

/// x87 `__finitel`: the exponent is not all ones.
pub const fn finite_x87(w: X87Words) -> c_int {
    (((w.se as u32) | 0xffff_8000).wrapping_add(1) >> 31) as c_int
}

/// x87 `__signbitl`.
pub const fn signbit_x87(w: X87Words) -> c_int {
    (w.se >> 15) as c_int
}

/// binary128 `__isinfl`/`__isinff128`: 1 for +inf, -1 for -inf, else 0.
pub const fn isinf_f128(bits: u128) -> c_int {
    let hx = (bits >> 64) as i64;
    let mut lx = bits as u64 as i64;
    lx |= (hx & 0x7fff_ffff_ffff_ffff) ^ 0x7fff_0000_0000_0000;
    lx |= lx.wrapping_neg();
    (!(lx >> 63) & (hx >> 62)) as c_int
}

/// binary128 `__isnanl`/`__isnanf128`.
pub const fn isnan_f128(bits: u128) -> c_int {
    let lx = bits as u64 as i64;
    let mut hx = ((bits >> 64) as u64) & 0x7fff_ffff_ffff_ffff;
    hx |= (lx | lx.wrapping_neg()) as u64 >> 63;
    (0x7fff_0000_0000_0000_u64.wrapping_sub(hx) >> 63) as c_int
}

/// binary128 `__finitel`.
pub const fn finite_f128(bits: u128) -> c_int {
    let hx = (bits >> 64) as u64;
    ((hx & 0x7fff_0000_0000_0000).wrapping_sub(0x7fff_0000_0000_0000) >> 63) as c_int
}

/// binary128 `__signbitl`.
pub const fn signbit_f128(bits: u128) -> c_int {
    (bits >> 127) as c_int
}

/// `FP_NAN`.
pub const FP_NAN: c_int = 0;
/// `FP_INFINITE`.
pub const FP_INFINITE: c_int = 1;
/// `FP_ZERO`.
pub const FP_ZERO: c_int = 2;
/// `FP_SUBNORMAL`.
pub const FP_SUBNORMAL: c_int = 3;
/// `FP_NORMAL`.
pub const FP_NORMAL: c_int = 4;

/// glibc `__iseqsig`: ordered equality, with NaNs reported separately so the
/// caller can raise `FE_INVALID` and set `errno` to `EDOM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigEq {
    /// Operands compare equal, including `+0 == -0`.
    Equal,
    /// Operands are ordered and unequal.
    Unequal,
    /// At least one operand is a NaN (quiet or signaling).
    Unordered,
}

/// binary128 `__fpclassifyl` / `__fpclassifyf128` (`sysdeps/ieee754/ldbl-128/s_fpclassifyl.c`).
pub const fn fpclassify_f128(bits: u128) -> c_int {
    let mut hx = (bits >> 64) as u64;
    let mut lx = bits as u64;
    lx |= hx & 0x0000_ffff_ffff_ffff;
    hx &= 0x7fff_0000_0000_0000;
    if (hx | lx) == 0 {
        FP_ZERO
    } else if hx == 0 {
        FP_SUBNORMAL
    } else if hx == 0x7fff_0000_0000_0000 {
        if lx != 0 { FP_NAN } else { FP_INFINITE }
    } else {
        FP_NORMAL
    }
}

/// binary128 `__issignalingl` / `__issignalingf128`.
///
/// Quiet bit is the top fraction bit (bit 111). Signaling when the exponent is
/// all ones, the fraction is nonzero, and that bit is clear. Matches
/// `sysdeps/ieee754/ldbl-128/s_issignalingl.c` (`HIGH_ORDER_BIT_IS_SET_FOR_SNAN` off).
pub const fn issignaling_f128(bits: u128) -> c_int {
    let mut hxi = (bits >> 64) as u64;
    let lxi = bits as u64;
    hxi ^= 0x0000_8000_0000_0000;
    hxi |= (lxi | lxi.wrapping_neg()) >> 63;
    if (hxi & 0x7fff_ffff_ffff_ffff) > 0x7fff_8000_0000_0000 {
        1
    } else {
        0
    }
}

/// x87 `__fpclassifyl` (`sysdeps/x86/fpu/s_fpclassifyl.c`).
///
/// A clear integer bit with a nonzero exponent is a pseudo-number and is `FP_NAN`.
/// A pseudo-denormal (exponent 0, integer bit set) is `FP_NORMAL`, as in glibc.
pub const fn fpclassify_x87(w: X87Words) -> c_int {
    let ex = (w.se & 0x7fff) as u32;
    let hx = w.hx;
    let lx = w.lx;
    if (ex | lx | hx) == 0 {
        FP_ZERO
    } else if ex == 0 && (hx & 0x8000_0000) == 0 {
        FP_SUBNORMAL
    } else if (hx & 0x8000_0000) == 0 {
        FP_NAN
    } else if ex == 0x7fff {
        if ((hx & 0x7fff_ffff) | lx) != 0 {
            FP_NAN
        } else {
            FP_INFINITE
        }
    } else {
        FP_NORMAL
    }
}

/// x87 `__issignalingl` (`sysdeps/ieee754/ldbl-96/s_issignalingl.c` plus
/// `sysdeps/x86/fpu/nan-pseudo-number.h`).
///
/// Canonical NaNs signal when the exponent is all ones, the fraction (ignoring
/// the integer bit) is nonzero, and bit 62 of the significand is clear.
/// Intel ldbl-96 `__iscanonicall`: the explicit integer bit is clear iff the
/// biased exponent is zero (and set for every nonzero exponent, including NaN
/// / Inf). The m68k variant is not implemented here.
pub const fn iscanonical_x87(w: X87Words) -> c_int {
    let exp = w.se & 0x7fff;
    let high = (w.hx & 0x8000_0000) != 0;
    if (exp == 0 && !high) || (exp != 0 && high) {
        1
    } else {
        0
    }
}

/// On x86 every pseudo-number (nonzero exponent, integer bit clear) also signals.
pub const fn issignaling_x87(w: X87Words) -> c_int {
    let exi = w.se as u32;
    let mut hxi = w.hx;
    let lxi = w.lx;
    let pseudo = (exi & 0x7fff) != 0 && (hxi & 0x8000_0000) == 0;
    hxi ^= 0x4000_0000;
    hxi |= (lxi | lxi.wrapping_neg()) >> 31;
    let snan = (exi & 0x7fff) == 0x7fff && hxi > 0xc000_0000;
    if pseudo || snan { 1 } else { 0 }
}

/// binary64 `__iseqsig` on raw bits.
pub const fn iseqsig_f64(a: u64, b: u64) -> SigEq {
    if isnan_f64(a) != 0 || isnan_f64(b) != 0 {
        return SigEq::Unordered;
    }
    if (a << 1) == 0 && (b << 1) == 0 {
        return SigEq::Equal;
    }
    if a == b { SigEq::Equal } else { SigEq::Unequal }
}

/// binary32 `__iseqsigf` on raw bits.
pub const fn iseqsig_f32(a: u32, b: u32) -> SigEq {
    if isnan_f32(a) != 0 || isnan_f32(b) != 0 {
        return SigEq::Unordered;
    }
    if (a << 1) == 0 && (b << 1) == 0 {
        return SigEq::Equal;
    }
    if a == b { SigEq::Equal } else { SigEq::Unequal }
}

/// binary128 `__iseqsigl` / `__iseqsigf128` on raw bits.
pub const fn iseqsig_f128(a: u128, b: u128) -> SigEq {
    if isnan_f128(a) != 0 || isnan_f128(b) != 0 {
        return SigEq::Unordered;
    }
    if (a << 1) == 0 && (b << 1) == 0 {
        return SigEq::Equal;
    }
    if a == b { SigEq::Equal } else { SigEq::Unequal }
}

/// x87 `__iseqsigl`. Pseudo-numbers classify as NaN and are unordered.
pub const fn iseqsig_x87(a: X87Words, b: X87Words) -> SigEq {
    if fpclassify_x87(a) == FP_NAN || fpclassify_x87(b) == FP_NAN {
        return SigEq::Unordered;
    }
    if fpclassify_x87(a) == FP_ZERO && fpclassify_x87(b) == FP_ZERO {
        return SigEq::Equal;
    }
    if a.se == b.se && a.hx == b.hx && a.lx == b.lx {
        SigEq::Equal
    } else {
        SigEq::Unequal
    }
}

/// Class of `ilogb` for a binary128 encoding, before the arch-specific
/// `FP_ILOGB0` / `FP_ILOGBNAN` sentinels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IlogbClass {
    /// Unbiased exponent of a finite nonzero value.
    Exponent(i32),
    /// Zero.
    Zero,
    /// Infinity.
    Infinite,
    /// NaN.
    Nan,
}

/// `ilogb` of an IEEE binary128 value.
///
/// The exponent of bit 0 of a subnormal is `1 - 16383 - 112` (`-16494`).
pub const fn ilogb_f128(bits: u128) -> IlogbClass {
    let abs = bits & !(1u128 << 127);
    let exp = (abs >> 112) as i32;
    let frac = abs & ((1u128 << 112) - 1);
    if exp == 0x7fff {
        if frac == 0 {
            IlogbClass::Infinite
        } else {
            IlogbClass::Nan
        }
    } else if abs == 0 {
        IlogbClass::Zero
    } else if exp == 0 {
        let msb = 127 - abs.leading_zeros() as i32;
        IlogbClass::Exponent(-16494 + msb)
    } else {
        IlogbClass::Exponent(exp - 16383)
    }
}

/// `nextafter` step on IEEE binary128 bits, plus the exceptions glibc raises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextAfterF128 {
    /// Result encoding. A NaN operand is returned with the quiet bit set.
    pub bits: u128,
    /// `FE_INVALID`: an operand was a signaling NaN. A quiet NaN does not raise.
    pub invalid: bool,
    /// `FE_UNDERFLOW` (and inexact): the result is subnormal or zero after a step.
    pub underflow: bool,
    /// `FE_OVERFLOW` (and inexact): the result is infinite.
    pub overflow: bool,
}

/// Total-order key for a binary128 value. `+0` and `-0` compare equal.
const fn f128_key(bits: u128) -> i128 {
    let mag = bits & ((1u128 << 127) - 1);
    // Bit 127 is clear, so `mag` is in range for `i128`.
    let mag = mag as i128;
    if (bits >> 127) == 0 {
        mag
    } else {
        mag.wrapping_neg()
    }
}

/// Quiet a binary128 NaN. Non-NaN encodings are unchanged.
pub const fn quiet_f128(bits: u128) -> u128 {
    let exp = (bits >> 112) & 0x7fff;
    let frac = bits & ((1u128 << 112) - 1);
    if exp == 0x7fff && frac != 0 {
        bits | (1u128 << 111)
    } else {
        bits
    }
}

/// binary128 `nextafter` / `nextafterf128`.
pub const fn nextafter_f128(x: u128, y: u128) -> NextAfterF128 {
    if isnan_f128(x) != 0 || isnan_f128(y) != 0 {
        let nan = if isnan_f128(x) != 0 { x } else { y };
        // glibc `nextafter` is `x + y` for a NaN operand: invalid only for sNaN.
        return NextAfterF128 {
            bits: quiet_f128(nan),
            invalid: issignaling_f128(x) != 0 || issignaling_f128(y) != 0,
            underflow: false,
            overflow: false,
        };
    }
    let x_key = f128_key(x);
    let y_key = f128_key(y);
    if x_key == y_key {
        return NextAfterF128 {
            bits: y,
            invalid: false,
            underflow: false,
            overflow: false,
        };
    }
    let neg = (x >> 127) != 0;
    let away = (neg && x_key > y_key) || (!neg && x_key < y_key);
    let bits = if (x << 1) == 0 {
        ((y >> 127) << 127) | 1
    } else if away {
        x.wrapping_add(1)
    } else {
        x.wrapping_sub(1)
    };
    let exp = (bits >> 112) & 0x7fff;
    NextAfterF128 {
        bits,
        invalid: false,
        underflow: exp == 0,
        overflow: exp == 0x7fff,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x87(se: u16, mant: u64) -> X87Words {
        X87Words {
            se,
            hx: (mant >> 32) as u32,
            lx: mant as u32,
        }
    }

    #[test]
    fn double_and_float_match_glibc_values() {
        assert_eq!(isinf_f64(f64::INFINITY.to_bits()), 1);
        assert_eq!(isinf_f64(f64::NEG_INFINITY.to_bits()), -1);
        assert_eq!(isinf_f64(f64::NAN.to_bits()), 0);
        assert_eq!(isinf_f64(f64::MAX.to_bits()), 0);
        assert_eq!(isnan_f64(f64::NAN.to_bits()), 1);
        assert_eq!(isnan_f64((-f64::NAN).to_bits()), 1);
        assert_eq!(isnan_f64(f64::INFINITY.to_bits()), 0);
        assert_eq!(finite_f64(1.5f64.to_bits()), 1);
        assert_eq!(finite_f64((-0.0f64).to_bits()), 1);
        assert_eq!(finite_f64(f64::NEG_INFINITY.to_bits()), 0);
        assert_eq!(finite_f64(f64::NAN.to_bits()), 0);

        assert_eq!(isinf_f32(f32::INFINITY.to_bits()), 1);
        assert_eq!(isinf_f32(f32::NEG_INFINITY.to_bits()), -1);
        assert_eq!(isinf_f32(f32::MIN_POSITIVE.to_bits()), 0);
        assert_eq!(isnan_f32(f32::NAN.to_bits()), 1);
        assert_eq!(isnan_f32(f32::INFINITY.to_bits()), 0);
        assert_eq!(finite_f32(f32::MAX.to_bits()), 1);
        assert_eq!(finite_f32(f32::INFINITY.to_bits()), 0);
    }

    #[test]
    fn x87_handles_pseudo_encodings_like_glibc() {
        const INT_BIT: u64 = 1 << 63;
        // +inf, -inf, quiet NaN, 1.0, max finite, zero, denormal.
        assert_eq!(isinf_x87(x87(0x7fff, INT_BIT)), 1);
        assert_eq!(isinf_x87(x87(0xffff, INT_BIT)), -1);
        assert_eq!(isinf_x87(x87(0x7fff, INT_BIT | 1 << 62)), 0);
        // glibc's x87 `__isnanl` yields 0xffff for a NaN.
        assert_eq!(isnan_x87(x87(0x7fff, INT_BIT | 1 << 62)), 0xffff);
        assert_eq!(isnan_x87(x87(0xffff, INT_BIT | 1)), 0xffff);
        assert_eq!(isnan_x87(x87(0x7fff, INT_BIT)), 0);
        assert_eq!(isnan_x87(x87(0x3fff, INT_BIT)), 0);
        assert_eq!(isnan_x87(x87(0, 0)), 0);
        assert_eq!(isnan_x87(x87(0, 1)), 0);
        assert_eq!(finite_x87(x87(0x7ffe, u64::MAX)), 1);
        assert_eq!(finite_x87(x87(0xffff, INT_BIT)), 0);
        assert_eq!(finite_x87(x87(0x8000, 0)), 1);
        // Pseudo-infinity and pseudo-normal (integer bit clear): 1, not inf.
        assert_eq!(isinf_x87(x87(0x7fff, 0)), 0);
        assert_eq!(isnan_x87(x87(0x7fff, 0)), 1);
        assert_eq!(isnan_x87(x87(0x3fff, 1 << 62)), 1);
        // A pseudo-denormal (exponent 0, integer bit set) is not NaN.
        assert_eq!(isnan_x87(x87(0, INT_BIT)), 0);
        assert_eq!(signbit_x87(x87(0x8000, 0)), 1);
        assert_eq!(signbit_x87(x87(0x7fff, INT_BIT)), 0);
    }

    #[test]
    fn binary128_matches_glibc_values() {
        let inf = 0x7fff_u128 << 112;
        let neg = 1u128 << 127;
        let one = 0x3fff_u128 << 112;
        assert_eq!(isinf_f128(inf), 1);
        assert_eq!(isinf_f128(inf | neg), -1);
        assert_eq!(isinf_f128(inf | 1), 0);
        assert_eq!(isnan_f128(inf | 1), 1);
        assert_eq!(isnan_f128(inf | 1 << 111 | neg), 1);
        assert_eq!(isnan_f128(inf), 0);
        assert_eq!(isnan_f128(one), 0);
        assert_eq!(finite_f128(one | neg), 1);
        assert_eq!(finite_f128(inf), 0);
        assert_eq!(finite_f128(inf | 1), 0);
        assert_eq!(signbit_f128(neg), 1);
        assert_eq!(signbit_f128(one), 0);
    }

    #[test]
    fn binary128_classify_matches_glibc_fp_classes() {
        let inf = 0x7fff_u128 << 112;
        let neg = 1u128 << 127;
        let one = 0x3fff_u128 << 112;
        let qnan = inf | (1u128 << 111);
        let snan = inf | 1;
        let snan_hi = inf | (1u128 << 110);
        assert_eq!(fpclassify_f128(0), FP_ZERO);
        assert_eq!(fpclassify_f128(neg), FP_ZERO);
        assert_eq!(fpclassify_f128(1), FP_SUBNORMAL);
        assert_eq!(fpclassify_f128(1u128 << 111), FP_SUBNORMAL);
        assert_eq!(fpclassify_f128(0x0001_u128 << 112), FP_NORMAL);
        assert_eq!(fpclassify_f128(one), FP_NORMAL);
        assert_eq!(fpclassify_f128(inf), FP_INFINITE);
        assert_eq!(fpclassify_f128(inf | neg), FP_INFINITE);
        assert_eq!(fpclassify_f128(qnan), FP_NAN);
        assert_eq!(fpclassify_f128(snan | neg), FP_NAN);
        assert_eq!(issignaling_f128(qnan), 0);
        assert_eq!(issignaling_f128(qnan | 1 | neg), 0);
        assert_eq!(issignaling_f128(snan), 1);
        assert_eq!(issignaling_f128(snan | neg), 1);
        assert_eq!(issignaling_f128(snan_hi), 1);
        assert_eq!(issignaling_f128(inf), 0);
        assert_eq!(issignaling_f128(one), 0);
        assert_eq!(issignaling_f128(1), 0);
        assert_eq!(iseqsig_f128(one, one), SigEq::Equal);
        assert_eq!(iseqsig_f128(0, neg), SigEq::Equal);
        assert_eq!(iseqsig_f128(one, one | 1), SigEq::Unequal);
        assert_eq!(iseqsig_f128(inf, inf), SigEq::Equal);
        assert_eq!(iseqsig_f128(inf, inf | neg), SigEq::Unequal);
        assert_eq!(iseqsig_f128(qnan, one), SigEq::Unordered);
        assert_eq!(iseqsig_f128(snan, snan), SigEq::Unordered);
        assert_eq!(ilogb_f128(one), IlogbClass::Exponent(0));
        assert_eq!(ilogb_f128(1), IlogbClass::Exponent(-16494));
        assert_eq!(ilogb_f128(1u128 << 111), IlogbClass::Exponent(-16383));
        assert_eq!(ilogb_f128(0), IlogbClass::Zero);
        assert_eq!(ilogb_f128(inf), IlogbClass::Infinite);
        assert_eq!(ilogb_f128(qnan), IlogbClass::Nan);
        let step = nextafter_f128(0, one);
        assert_eq!(step.bits, 1);
        assert!(step.underflow && !step.overflow && !step.invalid);
        let same = nextafter_f128(one, one);
        assert_eq!(same.bits, one);
        assert!(!same.underflow && !same.invalid);
        let neg_zero = nextafter_f128(0, neg);
        assert_eq!(neg_zero.bits, neg);
        assert!(!neg_zero.underflow);
        let nan_step = nextafter_f128(snan, one);
        assert_eq!(nan_step.bits, qnan | 1);
        assert!(nan_step.invalid);
        let q_step = nextafter_f128(qnan | 0x42, one);
        assert_eq!(q_step.bits, qnan | 0x42);
        assert!(!q_step.invalid && !q_step.underflow && !q_step.overflow);
        let q_then_s = nextafter_f128(qnan, snan);
        assert_eq!(q_then_s.bits, qnan);
        assert!(q_then_s.invalid);
    }

    #[test]
    fn x87_classify_matches_glibc_nan_rules() {
        const INT_BIT: u64 = 1 << 63;
        let qnan = x87(0x7fff, INT_BIT | (1 << 62));
        let snan = x87(0x7fff, INT_BIT | 1);
        let snan_hi = x87(0x7fff, INT_BIT | (1 << 61));
        let neg_snan = x87(0xffff, INT_BIT | 1);
        assert_eq!(fpclassify_x87(x87(0, 0)), FP_ZERO);
        assert_eq!(fpclassify_x87(x87(0x8000, 0)), FP_ZERO);
        assert_eq!(fpclassify_x87(x87(0, 1)), FP_SUBNORMAL);
        assert_eq!(fpclassify_x87(x87(0, INT_BIT)), FP_NORMAL);
        assert_eq!(fpclassify_x87(x87(0x3fff, INT_BIT)), FP_NORMAL);
        assert_eq!(fpclassify_x87(x87(0x7fff, INT_BIT)), FP_INFINITE);
        assert_eq!(fpclassify_x87(x87(0xffff, INT_BIT)), FP_INFINITE);
        // Intel: integer bit clear iff exponent is zero.
        assert_eq!(iscanonical_x87(x87(0, 0)), 1);
        assert_eq!(iscanonical_x87(x87(0, INT_BIT)), 0);
        assert_eq!(iscanonical_x87(x87(1, INT_BIT)), 1);
        assert_eq!(iscanonical_x87(x87(1, 0)), 0);
        assert_eq!(iscanonical_x87(x87(0x7fff, INT_BIT)), 1);
        assert_eq!(iscanonical_x87(x87(0x7fff, 0)), 0);
        assert_eq!(iscanonical_x87(x87(0x7ffe, 1)), 0);
        assert_eq!(fpclassify_x87(qnan), FP_NAN);
        assert_eq!(fpclassify_x87(snan), FP_NAN);
        assert_eq!(fpclassify_x87(x87(0x7fff, 0)), FP_NAN);
        assert_eq!(fpclassify_x87(x87(0x3fff, 1 << 62)), FP_NAN);
        assert_eq!(issignaling_x87(qnan), 0);
        assert_eq!(issignaling_x87(x87(0x7fff, INT_BIT | (1 << 62) | 1)), 0);
        assert_eq!(issignaling_x87(snan), 1);
        assert_eq!(issignaling_x87(snan_hi), 1);
        assert_eq!(issignaling_x87(neg_snan), 1);
        assert_eq!(issignaling_x87(x87(0x7fff, INT_BIT)), 0);
        assert_eq!(issignaling_x87(x87(0x3fff, INT_BIT)), 0);
        assert_eq!(issignaling_x87(x87(0, 1)), 0);
        assert_eq!(issignaling_x87(x87(0, INT_BIT)), 0);
        // Nonzero exponent, integer bit clear: x86 pseudo-numbers signal.
        assert_eq!(issignaling_x87(x87(0x3fff, 1 << 62)), 1);
        assert_eq!(issignaling_x87(x87(0x7fff, 0)), 1);
        assert_eq!(issignaling_x87(x87(0x7fff, 1 << 62)), 1);
        assert_eq!(iseqsig_x87(x87(0, 0), x87(0x8000, 0)), SigEq::Equal);
        assert_eq!(
            iseqsig_x87(x87(0x3fff, INT_BIT), x87(0x3fff, INT_BIT)),
            SigEq::Equal
        );
        assert_eq!(
            iseqsig_x87(x87(0x3fff, INT_BIT), x87(0x4000, INT_BIT)),
            SigEq::Unequal
        );
        assert_eq!(iseqsig_x87(qnan, snan), SigEq::Unordered);
        assert_eq!(iseqsig_x87(x87(0x3fff, 1), x87(0, 1)), SigEq::Unordered);
    }

    #[test]
    fn binary64_iseqsig_treats_nan_as_unordered() {
        assert_eq!(
            iseqsig_f64(0.0f64.to_bits(), (-0.0f64).to_bits()),
            SigEq::Equal
        );
        assert_eq!(
            iseqsig_f64(1.0f64.to_bits(), 1.0f64.to_bits()),
            SigEq::Equal
        );
        assert_eq!(
            iseqsig_f64(1.0f64.to_bits(), 2.0f64.to_bits()),
            SigEq::Unequal
        );
        let snan = 0x7ff0_0000_0000_0001u64;
        let qnan = f64::NAN.to_bits();
        assert_eq!(iseqsig_f64(snan, 1.0f64.to_bits()), SigEq::Unordered);
        assert_eq!(iseqsig_f64(qnan, qnan), SigEq::Unordered);
        assert_eq!(
            iseqsig_f32(0.0f32.to_bits(), (-0.0f32).to_bits()),
            SigEq::Equal
        );
        assert_eq!(iseqsig_f32(0x7f80_0001, 1.0f32.to_bits()), SigEq::Unordered);
    }
}
