//! Exact decimal / hexadecimal to binary floating-point conversion.
//!
//! One implementation serves every format libc exposes (`float`, `double` and
//! `long double`, i.e. x87 extended or IEEE binary128): it is parameterised by
//! the significand precision and exponent range ([`Format`]) and honours all four
//! IEEE rounding directions ([`RoundMode`]). Besides the rounded value it reports
//! whether the result is inexact, overflowed, or underflowed (tiny and inexact),
//! which is what `strtod`-style functions need in order to set `errno` and raise
//! `FE_INEXACT` / `FE_OVERFLOW` / `FE_UNDERFLOW` like glibc.
//!
//! The decimal path is an arbitrary-precision decimal shifted by powers of two
//! until it fits the target significand, so the result is correctly rounded for
//! any input length (digits beyond the working buffer only contribute a sticky
//! bit, which is exact for round-to-nearest and for the directed modes).

use crate::math::RoundMode;

/// Parameters of a binary interchange format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    /// Significand precision in bits, including the leading bit.
    pub precision: u32,
    /// Exponent of the smallest normal number (`2^emin`).
    pub emin: i32,
    /// Exponent of the largest finite number's leading bit.
    pub emax: i32,
}

/// IEEE binary32 (`float`).
pub const F32: Format = Format {
    precision: 24,
    emin: -126,
    emax: 127,
};
/// IEEE binary64 (`double`).
pub const F64: Format = Format {
    precision: 53,
    emin: -1022,
    emax: 1023,
};
/// x87 80-bit extended precision (`long double` on `x86_64`).
pub const X87: Format = Format {
    precision: 64,
    emin: -16382,
    emax: 16383,
};
/// IEEE binary128 (`long double` on `aarch64`).
pub const BINARY128: Format = Format {
    precision: 113,
    emin: -16382,
    emax: 16383,
};
/// The `long double` format of the active target.
#[cfg(target_arch = "x86_64")]
pub const LDBL: Format = X87;
/// The `long double` format of the active target.
#[cfg(target_arch = "aarch64")]
pub const LDBL: Format = BINARY128;

/// Whether underflow is detected after rounding (x86) or before (AArch64),
/// matching the architecture's hardware and glibc's `TININESS_AFTER_ROUNDING`.
const TININESS_AFTER_ROUNDING: bool = cfg!(target_arch = "x86_64");

/// A converted magnitude (the sign is carried separately in [`Outcome`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// Exact or rounded-to-zero result.
    Zero,
    /// Overflowed to infinity.
    Inf,
    /// `sig * 2^exp2`, with `sig < 2^precision` (and `sig < 2^(precision-1)`
    /// exactly for subnormals, where `exp2 == emin - (precision - 1)`).
    Finite {
        /// Significand.
        sig: u128,
        /// Binary exponent of the significand's least significant bit.
        exp2: i32,
    },
}

/// Result of a conversion with its IEEE status flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Sign of the result.
    pub neg: bool,
    /// Rounded magnitude.
    pub value: Value,
    /// The result differs from the exact input value.
    pub inexact: bool,
    /// The result is tiny and inexact (raises `FE_UNDERFLOW`, sets `ERANGE`).
    pub underflow: bool,
    /// The exact value exceeds the format's range (`FE_OVERFLOW`, `ERANGE`).
    pub overflow: bool,
}

impl Outcome {
    /// An exact signed zero.
    pub const fn zero(neg: bool) -> Self {
        Self {
            neg,
            value: Value::Zero,
            inexact: false,
            underflow: false,
            overflow: false,
        }
    }
}

/// Exponents beyond this magnitude are clamped: every such value overflows or
/// vanishes below the smallest subnormal in every supported format.
const EXP_CLAMP: i64 = 2_000_000;

/// Rounding decision for dropping `shift` low bits of the normalised `sig`.
///
/// Returns `(inexact, round_up)`. `kept` is the value of the retained bits.
fn rounding_decision(
    sig: u128,
    shift: i64,
    sticky: bool,
    neg: bool,
    mode: RoundMode,
    kept: u128,
) -> (bool, bool) {
    // `Cmp` of the dropped bits against one half of the retained LSB.
    enum Half {
        Below,
        Exactly,
        Above,
    }
    let (rem_nonzero, half) = if shift >= 129 {
        (true, Half::Below)
    } else if shift == 128 {
        let half_bit = 1u128 << 127;
        let h = match sig.cmp(&half_bit) {
            core::cmp::Ordering::Greater => Half::Above,
            core::cmp::Ordering::Equal if sticky => Half::Above,
            core::cmp::Ordering::Equal => Half::Exactly,
            core::cmp::Ordering::Less => Half::Below,
        };
        (true, h)
    } else {
        let rem = sig & ((1u128 << shift) - 1);
        let half_bit = 1u128 << (shift - 1);
        let h = match rem.cmp(&half_bit) {
            core::cmp::Ordering::Greater => Half::Above,
            core::cmp::Ordering::Equal if sticky => Half::Above,
            core::cmp::Ordering::Equal => Half::Exactly,
            core::cmp::Ordering::Less => Half::Below,
        };
        (rem != 0 || sticky, h)
    };
    let up = match mode {
        RoundMode::ToNearest => match half {
            Half::Above => true,
            Half::Exactly => (kept & 1) == 1,
            Half::Below => false,
        },
        RoundMode::Upward => !neg && rem_nonzero,
        RoundMode::Downward => neg && rem_nonzero,
        RoundMode::TowardZero => false,
    };
    (rem_nonzero, up)
}

/// The largest finite value of `fmt`.
fn max_finite(fmt: &Format) -> Value {
    Value::Finite {
        sig: (1u128 << fmt.precision) - 1,
        exp2: fmt.emax - (fmt.precision as i32 - 1),
    }
}

/// Rounds `(sig + sticky_fraction) * 2^exp2` to `fmt` under `mode`.
///
/// `sticky` states that the exact value lies strictly between `sig * 2^exp2`
/// and `(sig + 1) * 2^exp2`. `sig` may carry up to 128 significant bits.
pub fn round_binary(
    neg: bool,
    sig: u128,
    exp2: i64,
    sticky: bool,
    fmt: &Format,
    mode: RoundMode,
) -> Outcome {
    let (mut sig, mut exp2, mut sticky) = (sig, exp2, sticky);
    if sig == 0 {
        if !sticky {
            return Outcome::zero(neg);
        }
        // Nonzero but far below `sig`'s resolution: a vanishing positive value.
        sig = 1;
        exp2 = -EXP_CLAMP;
        sticky = false;
    }
    let exp2 = exp2.clamp(-EXP_CLAMP, EXP_CLAMP);
    let lz = i64::from(sig.leading_zeros());
    let sig = sig << lz;
    let exp2 = exp2 - lz;
    let p = i64::from(fmt.precision);
    let emin = i64::from(fmt.emin);
    // Exponent of the leading bit, and of the retained LSB (clamped to the
    // subnormal quantum).
    let lead = exp2 + 127;
    let q_min = emin - (p - 1);
    let mut q = (lead - (p - 1)).max(q_min);
    let shift = q - exp2;
    let mut kept = if shift >= 128 { 0 } else { sig >> shift };
    let (inexact, up) = rounding_decision(sig, shift, sticky, neg, mode, kept);
    if up {
        kept += 1;
        if kept == (1u128 << p) {
            kept >>= 1;
            q += 1;
        }
    }

    let tiny = if TININESS_AFTER_ROUNDING {
        // Tiny unless rounding to the full precision (unbounded exponent range)
        // already reaches the smallest normal number.
        if lead < emin - 1 {
            true
        } else if lead == emin - 1 {
            let shift_unbounded = 127 - (p - 1);
            let kept_unbounded = sig >> shift_unbounded;
            let (_, up_unbounded) =
                rounding_decision(sig, shift_unbounded, sticky, neg, mode, kept_unbounded);
            !(up_unbounded && kept_unbounded + 1 == (1u128 << p))
        } else {
            false
        }
    } else {
        lead < emin
    };
    let underflow = tiny && inexact;

    if kept == 0 {
        return Outcome {
            neg,
            value: Value::Zero,
            inexact,
            underflow,
            overflow: false,
        };
    }
    let top = q + (127 - i64::from(kept.leading_zeros()));
    if top > i64::from(fmt.emax) {
        let to_max = match mode {
            RoundMode::ToNearest => false,
            RoundMode::TowardZero => true,
            RoundMode::Upward => neg,
            RoundMode::Downward => !neg,
        };
        return Outcome {
            neg,
            value: if to_max { max_finite(fmt) } else { Value::Inf },
            inexact: true,
            underflow: false,
            overflow: true,
        };
    }
    Outcome {
        neg,
        value: Value::Finite {
            sig: kept,
            exp2: q as i32,
        },
        inexact,
        underflow,
        overflow: false,
    }
}

/// Maximum shift applied to the decimal in one step (keeps `u64` arithmetic exact).
const MAX_SHIFT: u32 = 60;
/// Binary shift used while scaling large decimal exponents: 2^27 < 10^9, so a
/// step never overshoots the target.
const SCALE_SHIFT: u32 = 27;
/// Binary shift that roughly cancels a decimal exponent `dp` (index = `dp`).
const POWTAB: [u32; 9] = [1, 3, 6, 9, 13, 16, 19, 23, 26];

/// Arbitrary-precision decimal `0.d[0]d[1]... * 10^dp` held in `N` digits.
///
/// Digits that do not fit are dropped and recorded in `trunc`.
pub struct Decimal<const N: usize> {
    d: [u8; N],
    nd: usize,
    dp: i64,
    trunc: bool,
    seen_nonzero: bool,
    seen_radix: bool,
}

impl<const N: usize> Default for Decimal<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Decimal<N> {
    /// An empty decimal (value zero).
    pub const fn new() -> Self {
        Self {
            d: [0; N],
            nd: 0,
            dp: 0,
            trunc: false,
            seen_nonzero: false,
            seen_radix: false,
        }
    }

    /// Marks that the radix point has been seen; following digits are fractional.
    pub fn radix_point(&mut self) {
        self.seen_radix = true;
    }

    /// Appends one ASCII digit of the mantissa, in textual order.
    pub fn push_digit(&mut self, b: u8) {
        debug_assert!(b.is_ascii_digit());
        if b == b'0' && !self.seen_nonzero {
            if self.seen_radix {
                self.dp -= 1;
            }
            return;
        }
        self.seen_nonzero = true;
        if !self.seen_radix {
            self.dp += 1;
        }
        if self.nd < N {
            self.d[self.nd] = b;
            self.nd += 1;
        } else if b != b'0' {
            self.trunc = true;
        }
    }

    /// Whether any nonzero digit was pushed.
    pub fn is_zero(&self) -> bool {
        !self.seen_nonzero
    }

    fn trim(&mut self) {
        while self.nd > 0 && self.d[self.nd - 1] == b'0' {
            self.nd -= 1;
        }
        if self.nd == 0 {
            self.dp = 0;
        }
    }

    /// Divides by `2^k` (`1 <= k <= MAX_SHIFT`).
    fn right_shift(&mut self, k: u32) {
        let mut r = 0usize;
        let mut w = 0usize;
        let mut n: u64 = 0;
        // Read enough leading digits that `n >> k` is nonzero.
        while (n >> k) == 0 {
            if r >= self.nd {
                if n == 0 {
                    self.nd = 0;
                    return;
                }
                while (n >> k) == 0 {
                    n *= 10;
                    r += 1;
                }
                break;
            }
            n = n * 10 + u64::from(self.d[r] - b'0');
            r += 1;
        }
        self.dp -= r as i64 - 1;
        let mask = (1u64 << k) - 1;
        // Pick up a digit, put down a digit.
        while r < self.nd {
            let dig = n >> k;
            n &= mask;
            self.d[w] = b'0' + dig as u8;
            w += 1;
            n = n * 10 + u64::from(self.d[r] - b'0');
            r += 1;
        }
        // Put down the remaining digits of the expansion.
        while n > 0 {
            let dig = n >> k;
            n &= mask;
            if w < N {
                self.d[w] = b'0' + dig as u8;
                w += 1;
            } else if dig > 0 {
                self.trunc = true;
            }
            n *= 10;
        }
        self.nd = w;
        self.trim();
    }

    /// Multiplies by `2^k` (`1 <= k <= MAX_SHIFT`).
    fn left_shift(&mut self, k: u32) {
        // A shift by at most 60 bits adds at most 19 decimal digits.
        const EXTRA: usize = 20;
        if self.nd == 0 {
            return;
        }
        let nd = self.nd;
        let mut carry: u64 = 0;
        for i in (0..nd).rev() {
            let n = (u64::from(self.d[i] - b'0') << k) + carry;
            let q = n / 10;
            let digit = (n - 10 * q) as u8;
            carry = q;
            let j = i + EXTRA;
            if j < N {
                self.d[j] = b'0' + digit;
            } else if digit != 0 {
                self.trunc = true;
            }
        }
        let mut j = EXTRA;
        while j > 0 {
            j -= 1;
            if j < N {
                self.d[j] = b'0' + (carry % 10) as u8;
            }
            carry /= 10;
        }
        let new_nd = (nd + EXTRA).min(N);
        let mut zeros = 0usize;
        while zeros < new_nd && self.d[zeros] == b'0' {
            zeros += 1;
        }
        self.d.copy_within(zeros..new_nd, 0);
        self.nd = new_nd - zeros;
        self.dp += EXTRA as i64 - zeros as i64;
        self.trim();
    }

    /// Converts the decimal `self * 10^exp10` (the sign is `neg`) to `fmt`.
    pub fn convert(mut self, neg: bool, exp10: i64, fmt: &Format, mode: RoundMode) -> Outcome {
        if self.is_zero() {
            return Outcome::zero(neg);
        }
        self.trim();
        self.dp = self.dp.saturating_add(exp10);
        // Beyond these decimal magnitudes every supported format overflows, or
        // the value lies below half the smallest subnormal.
        if self.dp > 6000 {
            return round_binary(neg, 1, EXP_CLAMP, false, fmt, mode);
        }
        if self.dp < -6000 {
            return round_binary(neg, 0, 0, true, fmt, mode);
        }

        // Scale into [0.5, 1) by powers of two.
        let mut exp2: i64 = 0;
        while self.dp > 0 {
            let n = if self.dp >= POWTAB.len() as i64 {
                SCALE_SHIFT
            } else {
                POWTAB[self.dp as usize]
            };
            self.right_shift(n);
            exp2 += i64::from(n);
        }
        while self.dp < 0 || (self.dp == 0 && self.d[0] < b'5') {
            let n = if -self.dp >= POWTAB.len() as i64 {
                SCALE_SHIFT
            } else {
                POWTAB[(-self.dp) as usize]
            };
            self.left_shift(n);
            exp2 -= i64::from(n);
        }

        // value = V * 2^exp2 with V in [0.5, 1); take V * 2^120 as an integer.
        self.left_shift(MAX_SHIFT);
        self.left_shift(MAX_SHIFT);
        exp2 -= 120;
        let int_digits = self.dp as usize;
        let mut sig: u128 = 0;
        for i in 0..int_digits {
            let digit = if i < self.nd {
                u128::from(self.d[i] - b'0')
            } else {
                0
            };
            sig = sig * 10 + digit;
        }
        let sticky = self.trunc
            || self
                .d
                .get(int_digits..self.nd)
                .is_some_and(|frac| frac.iter().any(|&b| b != b'0'));
        round_binary(neg, sig, exp2, sticky, fmt, mode)
    }
}

/// Decimal digits kept for `float`: more than any binary32 rounding boundary needs.
pub const CAP_F32: usize = 256;
/// Decimal digits kept for `double`.
pub const CAP_F64: usize = 1024;
/// Decimal digits kept for the extended formats (x87 and binary128): enough to
/// hold the exact expansion of any rounding boundary down to the smallest
/// subnormal, so truncation never changes the result.
pub const CAP_WIDE: usize = 11_776;

/// Number of decimal digits kept for `fmt`.
pub const fn decimal_capacity(fmt: &Format) -> usize {
    if fmt.precision <= 24 {
        CAP_F32
    } else if fmt.precision <= 53 {
        CAP_F64
    } else {
        CAP_WIDE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec<const N: usize>(text: &str) -> Decimal<N> {
        let mut d = Decimal::<N>::new();
        for b in text.bytes() {
            if b == b'.' {
                d.radix_point();
            } else {
                d.push_digit(b);
            }
        }
        d
    }

    fn f64_of(o: &Outcome) -> f64 {
        match o.value {
            Value::Zero => {
                if o.neg {
                    -0.0
                } else {
                    0.0
                }
            }
            Value::Inf => {
                if o.neg {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            }
            Value::Finite { sig, exp2 } => {
                let m = sig as f64 * libm_pow2(exp2);
                if o.neg { -m } else { m }
            }
        }
    }

    fn libm_pow2(e: i32) -> f64 {
        // Exact for the exponents used in these tests.
        let mut r = 1.0f64;
        if e >= 0 {
            for _ in 0..e {
                r *= 2.0;
            }
        } else {
            for _ in 0..(-e) {
                r /= 2.0;
            }
        }
        r
    }

    #[test]
    fn simple_decimals_are_exact() {
        let o = dec::<1024>("1.5").convert(false, 0, &F64, RoundMode::ToNearest);
        assert_eq!(f64_of(&o), 1.5);
        assert!(!o.inexact);
        let o = dec::<1024>("0.1").convert(false, 0, &F64, RoundMode::ToNearest);
        assert_eq!(f64_of(&o), 0.1);
        assert!(o.inexact);
    }

    #[test]
    fn directed_modes_bracket_the_exact_value() {
        let down = dec::<1024>("0.1").convert(false, 0, &F64, RoundMode::Downward);
        let up = dec::<1024>("0.1").convert(false, 0, &F64, RoundMode::Upward);
        assert!(f64_of(&down) < 0.1 && f64_of(&up) >= 0.1);
        assert_eq!(f64_of(&up) - f64_of(&down), f64::EPSILON / 16.0);
    }

    #[test]
    fn overflow_and_underflow_flags() {
        let o = dec::<1024>("1").convert(false, 400, &F64, RoundMode::ToNearest);
        assert!(o.overflow && o.value == Value::Inf);
        let o = dec::<1024>("1").convert(false, 400, &F64, RoundMode::TowardZero);
        assert!(o.overflow && matches!(o.value, Value::Finite { .. }));
        let o = dec::<1024>("1").convert(false, -400, &F64, RoundMode::ToNearest);
        assert!(o.underflow && o.value == Value::Zero);
        let o = dec::<1024>("1").convert(false, -400, &F64, RoundMode::Upward);
        assert!(o.underflow && matches!(o.value, Value::Finite { sig: 1, .. }));
    }

    #[test]
    fn exact_subnormals_do_not_underflow() {
        // 2^-1074 is the smallest subnormal and exactly representable.
        let o = round_binary(false, 1, -1074, false, &F64, RoundMode::ToNearest);
        assert!(!o.inexact && !o.underflow);
        let o = round_binary(false, 3, -1076, false, &F64, RoundMode::ToNearest);
        assert!(o.inexact && o.underflow);
    }

    #[test]
    fn ties_round_to_even() {
        // 2^53 + 1 is exactly half way between two doubles.
        let o = round_binary(
            false,
            (1u128 << 53) + 1,
            0,
            false,
            &F64,
            RoundMode::ToNearest,
        );
        assert_eq!(
            o.value,
            Value::Finite {
                sig: 1 << 52,
                exp2: 1
            }
        );
        let o = round_binary(
            false,
            (1u128 << 53) + 3,
            0,
            false,
            &F64,
            RoundMode::ToNearest,
        );
        assert_eq!(
            o.value,
            Value::Finite {
                sig: (1 << 52) + 2,
                exp2: 1
            }
        );
    }

    #[test]
    fn long_inputs_do_not_panic() {
        let mut long = std::string::String::from("1");
        long.push_str(&"0".repeat(4000));
        let o = dec::<1024>(&long).convert(false, 0, &F64, RoundMode::ToNearest);
        assert!(o.overflow);
        let o = dec::<11_776>(&long).convert(false, 0, &BINARY128, RoundMode::ToNearest);
        assert!(!o.overflow);
    }
}
