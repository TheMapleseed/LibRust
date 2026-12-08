//! C23 bit and byte utilities (`<stdbit.h>`, C23 §7.18).
//!
//! Every function is defined for the five standard unsigned integer types;
//! [`Word`] abstracts over their fixed-width Rust counterparts so each
//! operation is written once. Positions reported by the `first_*` functions
//! are 1-based (counted from the most significant bit for `leading`, from the
//! least significant bit for `trailing`) with 0 meaning "no such bit", and
//! `bit_ceil` yields 0 when the result does not fit, matching glibc.

/// An unsigned machine word as used by `<stdbit.h>`.
pub trait Word: Copy + Eq {
    /// Width of the type in bits.
    const BITS: u32;
    /// The value 0.
    const ZERO: Self;
    /// The value 1.
    const ONE: Self;
    /// The value with every bit set.
    const MAX: Self;
    /// Number of leading 0 bits.
    fn lz(self) -> u32;
    /// Number of trailing 0 bits.
    fn tz(self) -> u32;
    /// Number of 1 bits.
    fn ones(self) -> u32;
    /// Bitwise complement.
    fn complement(self) -> Self;
    /// `self - 1`, wrapping.
    fn dec(self) -> Self;
    /// `1 << shift`; `shift` must be below [`Word::BITS`].
    fn bit(shift: u32) -> Self;
}

macro_rules! word_impl {
    ($($t:ty),+) => {$(
        impl Word for $t {
            const BITS: u32 = <$t>::BITS;
            const ZERO: Self = 0;
            const ONE: Self = 1;
            const MAX: Self = <$t>::MAX;
            fn lz(self) -> u32 { self.leading_zeros() }
            fn tz(self) -> u32 { self.trailing_zeros() }
            fn ones(self) -> u32 { self.count_ones() }
            fn complement(self) -> Self { !self }
            fn dec(self) -> Self { self.wrapping_sub(1) }
            fn bit(shift: u32) -> Self { 1 << shift }
        }
    )+};
}

word_impl!(u8, u16, u32, u64);

/// `stdc_leading_zeros`: number of consecutive 0 bits from the top.
pub fn leading_zeros<T: Word>(x: T) -> u32 {
    x.lz()
}

/// `stdc_leading_ones`: number of consecutive 1 bits from the top.
pub fn leading_ones<T: Word>(x: T) -> u32 {
    x.complement().lz()
}

/// `stdc_trailing_zeros`: number of consecutive 0 bits from the bottom.
pub fn trailing_zeros<T: Word>(x: T) -> u32 {
    x.tz()
}

/// `stdc_trailing_ones`: number of consecutive 1 bits from the bottom.
pub fn trailing_ones<T: Word>(x: T) -> u32 {
    x.complement().tz()
}

/// `stdc_first_leading_zero`: 1-based position of the highest 0 bit.
pub fn first_leading_zero<T: Word>(x: T) -> u32 {
    if x == T::MAX { 0 } else { leading_ones(x) + 1 }
}

/// `stdc_first_leading_one`: 1-based position of the highest 1 bit.
pub fn first_leading_one<T: Word>(x: T) -> u32 {
    if x == T::ZERO {
        0
    } else {
        leading_zeros(x) + 1
    }
}

/// `stdc_first_trailing_zero`: 1-based position of the lowest 0 bit.
pub fn first_trailing_zero<T: Word>(x: T) -> u32 {
    if x == T::MAX { 0 } else { trailing_ones(x) + 1 }
}

/// `stdc_first_trailing_one`: 1-based position of the lowest 1 bit.
pub fn first_trailing_one<T: Word>(x: T) -> u32 {
    if x == T::ZERO {
        0
    } else {
        trailing_zeros(x) + 1
    }
}

/// `stdc_count_zeros`: number of 0 bits.
pub fn count_zeros<T: Word>(x: T) -> u32 {
    x.complement().ones()
}

/// `stdc_count_ones`: number of 1 bits.
pub fn count_ones<T: Word>(x: T) -> u32 {
    x.ones()
}

/// `stdc_has_single_bit`: whether `x` is a power of two.
pub fn has_single_bit<T: Word>(x: T) -> bool {
    x.ones() == 1
}

/// `stdc_bit_width`: bits needed to represent `x` (0 for 0).
pub fn bit_width<T: Word>(x: T) -> u32 {
    T::BITS - x.lz()
}

/// `stdc_bit_floor`: the largest power of two not above `x` (0 for 0).
pub fn bit_floor<T: Word>(x: T) -> T {
    if x == T::ZERO {
        T::ZERO
    } else {
        T::bit(bit_width(x) - 1)
    }
}

/// `stdc_bit_ceil`: the smallest power of two not below `x`, or 0 when that
/// power is not representable in `T`.
pub fn bit_ceil<T: Word>(x: T) -> T {
    if x == T::ZERO || x == T::ONE {
        return T::ONE;
    }
    let width = bit_width(x.dec());
    if width >= T::BITS {
        T::ZERO
    } else {
        T::bit(width)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_on_edges() {
        assert_eq!(leading_zeros(0u8), 8);
        assert_eq!(leading_zeros(1u64), 63);
        assert_eq!(leading_ones(0xf0u8), 4);
        assert_eq!(trailing_zeros(0u16), 16);
        assert_eq!(trailing_ones(0x0fu8), 4);
        assert_eq!(count_ones(u32::MAX), 32);
        assert_eq!(count_zeros(0u64), 64);
    }

    #[test]
    fn first_positions() {
        assert_eq!(first_leading_zero(u8::MAX), 0);
        assert_eq!(first_leading_zero(0xf0u8), 5);
        assert_eq!(first_leading_one(0u32), 0);
        assert_eq!(first_leading_one(0x80u8), 1);
        assert_eq!(first_leading_one(1u16), 16);
        assert_eq!(first_trailing_zero(u64::MAX), 0);
        assert_eq!(first_trailing_zero(0b0111u8), 4);
        assert_eq!(first_trailing_one(0u8), 0);
        assert_eq!(first_trailing_one(0b1000u32), 4);
    }

    #[test]
    fn powers_of_two() {
        assert!(has_single_bit(64u8));
        assert!(!has_single_bit(0u8));
        assert!(!has_single_bit(3u64));
        assert_eq!(bit_width(0u32), 0);
        assert_eq!(bit_width(255u8), 8);
        assert_eq!(bit_floor(0u16), 0);
        assert_eq!(bit_floor(1000u16), 512);
        assert_eq!(bit_ceil(0u8), 1);
        assert_eq!(bit_ceil(1u8), 1);
        assert_eq!(bit_ceil(5u8), 8);
        assert_eq!(bit_ceil(128u8), 128);
        assert_eq!(bit_ceil(129u8), 0);
        assert_eq!(bit_ceil(u64::MAX), 0);
        assert_eq!(bit_ceil((1u64 << 63) - 1), 1u64 << 63);
    }
}
