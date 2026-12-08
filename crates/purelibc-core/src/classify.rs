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
}
