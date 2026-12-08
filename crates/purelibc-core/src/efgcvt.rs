//! glibc `misc/efgcvt*`: the legacy `ecvt` / `fcvt` / `gcvt` conversions, their
//! reentrant `_r` forms and the `long double` (`q`) variants.
//!
//! The algorithms follow glibc's templates step by step, including the scaling
//! arithmetic, which is carried out in the argument's own floating type under the
//! caller's rounding mode, so every digit and `decpt` matches glibc.

use core::ffi::c_int;

use crate::ldbl::{LongDouble, dec_to_ldbl, pack_ldbl_mode};
use crate::math::{RoundMode, raise_inexact_f64};
use crate::mathl::{self, Fp128, Kind};
use crate::printf::{LenMod, PrintArgs, format_fp_into_with};
use crate::strtod::NumFormat;

/// Floating type converted by the `*cvt` family, with the operations glibc's
/// templates perform on it (`FLOAT_TYPE` and its macros).
pub trait CvtFloat: Copy {
    /// `NDIGIT_MAX`: the most significant digits ever formatted.
    const NDIGIT_MAX: c_int;
    /// `FLOAT_MIN_10_EXP`.
    const MIN_10_EXP: c_int;
    /// `MAXDIG`: size of the static `ecvt` / `fcvt` result buffers.
    const MAXDIG: usize;
    /// `FCVT_MAXDIG`: size of the overflow buffer `fcvt` falls back to.
    const FCVT_MAXDIG: usize;
    /// printf conversion `"%.*" FLOAT_FMT_FLAG "f"`.
    const FMT_F: &'static [u8];
    /// printf conversion `"%.*" FLOAT_FMT_FLAG "g"`.
    const FMT_G: &'static [u8];

    /// `FLOAT_MIN_10_NORM`.
    fn min_10_norm() -> Self;
    /// Converts an exactly representable `double` constant.
    fn from_f64(x: f64) -> Self;
    /// `isfinite`.
    fn is_finite(self) -> bool;
    /// `signbit`.
    fn sign_bit(self) -> bool;
    /// Unary minus.
    fn negate(self) -> Self;
    /// `self * rhs` rounded to this type under `mode`.
    fn mul(self, rhs: Self, mode: RoundMode) -> Self;
    /// `self / rhs` rounded to this type under `mode`.
    fn div(self, rhs: Self, mode: RoundMode) -> Self;
    /// `self < rhs` (false when either is NaN).
    fn less(self, rhs: Self) -> bool;
    /// `self == 0.0`.
    fn is_zero(self) -> bool;
    /// The value as a printf argument.
    fn print_value(self) -> PrintValue;
}

/// A floating value handed to the printf engine.
#[derive(Clone, Copy)]
pub enum PrintValue {
    /// `double`.
    Double(f64),
    /// `long double`.
    Long(LongDouble),
}

impl CvtFloat for f64 {
    const NDIGIT_MAX: c_int = 17;
    const MIN_10_EXP: c_int = -307;
    const MAXDIG: usize = 17 + 3;
    const FCVT_MAXDIG: usize = 308 + Self::MAXDIG;
    const FMT_F: &'static [u8] = b"%.*f";
    const FMT_G: &'static [u8] = b"%.*g";

    fn min_10_norm() -> Self {
        1.0e-307
    }
    fn from_f64(x: f64) -> Self {
        x
    }
    fn is_finite(self) -> bool {
        f64::is_finite(self)
    }
    fn sign_bit(self) -> bool {
        self.is_sign_negative()
    }
    fn negate(self) -> Self {
        -self
    }
    fn mul(self, rhs: Self, _mode: RoundMode) -> Self {
        self * rhs
    }
    fn div(self, rhs: Self, _mode: RoundMode) -> Self {
        self / rhs
    }
    fn less(self, rhs: Self) -> bool {
        self < rhs
    }
    fn is_zero(self) -> bool {
        self == 0.0
    }
    fn print_value(self) -> PrintValue {
        PrintValue::Double(self)
    }
}

/// `NDIGIT_MAX` for `long double` (`LDBL_MANT_DIG` 64 on `x86_64`).
#[cfg(target_arch = "x86_64")]
const LDBL_NDIGIT_MAX: c_int = 21;
/// `NDIGIT_MAX` for `long double` (`LDBL_MANT_DIG` 113 on `aarch64`).
#[cfg(not(target_arch = "x86_64"))]
const LDBL_NDIGIT_MAX: c_int = 36;

/// Rounds the exact `Fp128` product or quotient significand to `long double`,
/// raising `FE_INEXACT` as the hardware operation would.
fn pack_exact(neg: bool, sig: u128, exp2: i32, sticky: bool, mode: RoundMode) -> LongDouble {
    let (value, _range, inexact) = pack_ldbl_mode(neg, sig, exp2, sticky, mode);
    if inexact {
        raise_inexact_f64();
    }
    value
}

/// 128 x 128 -> 256-bit unsigned product as `(high, low)`.
fn wide_mul(a: u128, b: u128) -> (u128, u128) {
    const LO: u128 = u64::MAX as u128;
    let (a0, a1) = (a & LO, a >> 64);
    let (b0, b1) = (b & LO, b >> 64);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & LO) + (p10 & LO);
    let low = (p00 & LO) | (mid << 64);
    let high = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (high, low)
}

/// Correctly rounded `long double` multiplication.
fn ldbl_mul(a: LongDouble, b: LongDouble, mode: RoundMode) -> LongDouble {
    let (x, y) = (Fp128::from_ldbl(a), Fp128::from_ldbl(b));
    if x.kind != Kind::Normal || y.kind != Kind::Normal {
        return mathl::mul(x, y).to_ldbl();
    }
    // Both significands have their MSB at bit 126, so the product's MSB is at
    // bit 252 or 253 of the 256-bit result: the high word keeps at least 124
    // bits (more than `MANT_BITS + 2`) and the low word folds into `sticky`.
    let (high, low) = wide_mul(x.mant, y.mant);
    pack_exact(x.neg ^ y.neg, high, x.exp + y.exp - 124, low != 0, mode)
}

/// Correctly rounded `long double` division.
fn ldbl_div(a: LongDouble, b: LongDouble, mode: RoundMode) -> LongDouble {
    let (x, y) = (Fp128::from_ldbl(a), Fp128::from_ldbl(b));
    if x.kind != Kind::Normal || y.kind != Kind::Normal {
        return mathl::div(x, y).to_ldbl();
    }
    let mut rem = x.mant;
    let d = y.mant;
    let mut exp = x.exp - y.exp;
    if rem < d {
        rem <<= 1;
        exp -= 1;
    }
    // 127 quotient bits (MSB at bit 126); the remainder becomes `sticky`.
    let mut q: u128 = 0;
    for _ in 0..127 {
        q <<= 1;
        if rem >= d {
            rem -= d;
            q |= 1;
        }
        rem <<= 1;
    }
    pack_exact(x.neg ^ y.neg, q, exp - 126, rem != 0, mode)
}

impl CvtFloat for LongDouble {
    const NDIGIT_MAX: c_int = LDBL_NDIGIT_MAX;
    const MIN_10_EXP: c_int = -4931;
    const MAXDIG: usize = LDBL_NDIGIT_MAX as usize + 12;
    const FCVT_MAXDIG: usize = 4932 + Self::MAXDIG;
    const FMT_F: &'static [u8] = b"%.*Lf";
    const FMT_G: &'static [u8] = b"%.*Lg";

    fn min_10_norm() -> Self {
        dec_to_ldbl(b"1", -4931, false).0
    }
    fn from_f64(x: f64) -> Self {
        Fp128::from_f64(x).to_ldbl()
    }
    fn is_finite(self) -> bool {
        !self.is_inf && !self.is_nan
    }
    fn sign_bit(self) -> bool {
        self.neg
    }
    fn negate(mut self) -> Self {
        self.neg = !self.neg;
        self
    }
    fn mul(self, rhs: Self, mode: RoundMode) -> Self {
        ldbl_mul(self, rhs, mode)
    }
    fn div(self, rhs: Self, mode: RoundMode) -> Self {
        ldbl_div(self, rhs, mode)
    }
    fn less(self, rhs: Self) -> bool {
        mathl::cmp(Fp128::from_ldbl(self), Fp128::from_ldbl(rhs)) == Some(core::cmp::Ordering::Less)
    }
    fn is_zero(self) -> bool {
        Fp128::from_ldbl(self).kind == Kind::Zero
    }
    fn print_value(self) -> PrintValue {
        PrintValue::Long(self)
    }
}

/// The two printf arguments of glibc's `"%.*f"` / `"%.*g"` calls.
struct CvtArgs {
    precision: c_int,
    value: PrintValue,
}

impl PrintArgs for CvtArgs {
    fn next_cint(&mut self) -> c_int {
        self.precision
    }
    fn next_i64(&mut self, _: LenMod) -> i64 {
        0
    }
    fn next_u64(&mut self, _: LenMod) -> u64 {
        0
    }
    fn next_ptr_addr(&mut self) -> usize {
        0
    }
    fn next_f64(&mut self) -> f64 {
        match self.value {
            PrintValue::Double(v) => v,
            PrintValue::Long(v) => Fp128::from_ldbl(v).to_f64(),
        }
    }
    fn next_ldbl(&mut self) -> LongDouble {
        match self.value {
            PrintValue::Double(v) => Fp128::from_f64(v).to_ldbl(),
            PrintValue::Long(v) => v,
        }
    }
    fn with_next_cstr(&mut self, _: Option<usize>, f: &mut dyn FnMut(&[u8])) {
        f(b"");
    }
    fn write_count(&mut self, _: LenMod, _: usize) {}
}

/// `snprintf (buf, buf.len(), fmt, precision, value)`: writes at most
/// `buf.len() - 1` bytes plus a NUL and returns the untruncated length.
fn snprintf_value(
    buf: &mut [u8],
    fmt: &[u8],
    precision: c_int,
    value: PrintValue,
    nf: NumFormat<'static>,
) -> usize {
    let cap = buf.len().saturating_sub(1);
    let total = format_fp_into_with(&mut buf[..cap], fmt, &mut CvtArgs { precision, value }, nf);
    if let Some(end) = buf.get_mut(total.min(cap)) {
        *end = 0;
    }
    total
}

/// Results of `ecvt_r` / `fcvt_r`. glibc stores `*decpt` and `*sign` as it
/// goes, even on some failure paths; `None` marks an output it leaves alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CvtOutput {
    /// Return value: 0 on success, -1 on failure.
    pub status: c_int,
    /// Value for `*decpt`, if written.
    pub decpt: Option<c_int>,
    /// Value for `*sign`, if written.
    pub sign: Option<c_int>,
}

/// glibc `fcvt_r` / `qfcvt_r` on the caller's `len`-byte buffer `buf`.
pub fn fcvt_r<T: CvtFloat>(
    value: T,
    ndigit: c_int,
    buf: &mut [u8],
    mode: RoundMode,
    nf: NumFormat<'static>,
) -> CvtOutput {
    let mut out = CvtOutput {
        status: -1,
        decpt: None,
        sign: None,
    };
    let mut value = value;
    let mut ndigit = ndigit;
    let mut left: c_int = 0;
    if value.is_finite() {
        let negative = value.sign_bit();
        out.sign = Some(c_int::from(negative));
        if negative {
            value = value.negate();
        }
        if ndigit < 0 {
            // Rounding to the left of the decimal point.
            let tenth = T::from_f64(0.1);
            let one = T::from_f64(1.0);
            while ndigit < 0 {
                let new_value = value.mul(tenth, mode);
                if new_value.less(one) {
                    ndigit = 0;
                    break;
                }
                value = new_value;
                left += 1;
                ndigit += 1;
            }
        }
    } else {
        // Inf or NaN.
        out.sign = Some(0);
    }

    let len = buf.len();
    let n = snprintf_value(
        buf,
        T::FMT_F,
        ndigit.min(T::NDIGIT_MAX),
        value.print_value(),
        nf,
    );
    if n >= len {
        return out;
    }

    let mut i = 0;
    while i < n && buf[i].is_ascii_digit() {
        i += 1;
    }
    let mut decpt = i as c_int;
    if i == 0 {
        // Inf or NaN.
        out.decpt = Some(decpt);
        out.status = 0;
        return out;
    }

    if i < n {
        loop {
            i += 1;
            if !(i < n && !buf[i].is_ascii_digit()) {
                break;
            }
        }
        if decpt == 1 && buf[0] == b'0' && !value.is_zero() {
            // No leading zeroes: strip them and move the decimal point.
            decpt -= 1;
            while i < n && buf[i] == b'0' {
                decpt -= 1;
                i += 1;
            }
        }
        let start = decpt.max(0) as usize;
        buf.copy_within(i..n, start);
        buf[n - (i - start)] = 0;
    }

    if left > 0 {
        decpt += left;
        out.decpt = Some(decpt);
        // Room for the trailing zeroes and the terminating NUL.
        let left = left as usize;
        if n + left >= len {
            return out;
        }
        buf[n..n + left].fill(b'0');
        buf[n + left] = 0;
    }

    out.decpt = Some(decpt);
    out.status = 0;
    out
}

/// glibc `ecvt_r` / `qecvt_r` on the caller's `len`-byte buffer `buf`.
pub fn ecvt_r<T: CvtFloat>(
    value: T,
    ndigit: c_int,
    buf: &mut [u8],
    mode: RoundMode,
    nf: NumFormat<'static>,
) -> CvtOutput {
    let mut value = value;
    let mut exponent: c_int = 0;
    let zero = T::from_f64(0.0);
    if value.is_finite() && !value.is_zero() {
        let one = T::from_f64(1.0);
        let ten = T::from_f64(10.0);
        let mut f = one;
        let magnitude = |v: T| if v.less(zero) { v.negate() } else { v };
        let mut d = magnitude(value);
        // Subnormals would overflow `f` in the `d < 1.0` loop below.
        if d.less(T::min_10_norm()) {
            value = value.div(T::min_10_norm(), mode);
            d = magnitude(value);
            exponent += T::MIN_10_EXP;
        }
        if d.less(one) {
            loop {
                f = f.mul(ten, mode);
                exponent -= 1;
                if !d.mul(f, mode).less(one) {
                    break;
                }
            }
            value = value.mul(f, mode);
        } else if !d.less(ten) {
            loop {
                f = f.mul(ten, mode);
                exponent += 1;
                if d.less(f.mul(ten, mode)) {
                    break;
                }
            }
            value = value.div(f, mode);
        }
    }

    let mut out = if ndigit <= 0 && !buf.is_empty() {
        buf[0] = 0;
        CvtOutput {
            status: 0,
            decpt: Some(1),
            sign: Some(c_int::from(value.is_finite() && value.sign_bit())),
        }
    } else {
        let out = fcvt_r(value, ndigit.min(T::NDIGIT_MAX) - 1, buf, mode, nf);
        if out.status != 0 {
            return out;
        }
        out
    };
    out.decpt = out.decpt.map(|d| d + exponent);
    out
}

/// glibc `gcvt` / `qgcvt`: `sprintf (buf, "%.*g", MIN (ndigit, NDIGIT_MAX), value)`.
/// Returns the formatted length (excluding the NUL), writing as much of it as
/// fits in `buf` followed by a NUL.
pub fn gcvt<T: CvtFloat>(value: T, ndigit: c_int, buf: &mut [u8], nf: NumFormat<'static>) -> usize {
    snprintf_value(
        buf,
        T::FMT_G,
        ndigit.min(T::NDIGIT_MAX),
        value.print_value(),
        nf,
    )
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;

    type Conv<T> = fn(T, c_int, &mut [u8], RoundMode, NumFormat<'static>) -> CvtOutput;

    fn run<T: CvtFloat>(
        conv: Conv<T>,
        v: T,
        nd: c_int,
        len: usize,
    ) -> (c_int, String, c_int, c_int) {
        let mut buf = [0xffu8; 1024];
        let out = conv(v, nd, &mut buf[..len], RoundMode::ToNearest, NumFormat::C);
        let end = buf.iter().position(|&b| b == 0).unwrap_or(0);
        (
            out.status,
            String::from_utf8_lossy(&buf[..end]).into_owned(),
            out.decpt.unwrap_or(i32::MIN),
            out.sign.unwrap_or(i32::MIN),
        )
    }

    /// glibc `misc/tst-efgcvt-template.c` `ecvt_tests` (with the binary64 extras).
    const ECVT_TESTS: &[(f64, c_int, c_int, &str)] = &[
        (0.0, 0, 1, ""),
        (10.0, 0, 2, ""),
        (10.0, 1, 2, "1"),
        (10.0, 5, 2, "10000"),
        (-12.0, 5, 2, "12000"),
        (0.2, 4, 0, "2000"),
        (0.02, 4, -1, "2000"),
        (5.5, 1, 1, "6"),
        (1.0, -1, 1, ""),
        (0.01, 2, -1, "10"),
        (100.0, -2, 3, ""),
        (100.0, -5, 3, ""),
        (100.0, -4, 3, ""),
        (100.01, -4, 3, ""),
        (123.01, -4, 3, ""),
        (126.71, -4, 3, ""),
        (0.0, 4, 1, "0000"),
        (f64::from_bits(1), 3, -323, "494"),
        (-f64::from_bits(1), 3, -323, "494"),
    ];

    /// glibc `misc/tst-efgcvt-template.c` `fcvt_tests`.
    const FCVT_TESTS: &[(f64, c_int, c_int, &str)] = &[
        (0.0, 0, 1, "0"),
        (10.0, 0, 2, "10"),
        (10.0, 1, 2, "100"),
        (10.0, 4, 2, "100000"),
        (-12.0, 5, 2, "1200000"),
        (0.2, 4, 0, "2000"),
        (0.02, 4, -1, "200"),
        (5.5, 1, 1, "55"),
        (5.5, 0, 1, "6"),
        (0.01, 2, -1, "1"),
        (100.0, -2, 3, "100"),
        (100.0, -5, 3, "100"),
        (100.0, -4, 3, "100"),
        (100.01, -4, 3, "100"),
        (123.01, -4, 3, "100"),
        (126.71, -4, 3, "100"),
        (322.5, 16, 3, "3225000000000000000"),
    ];

    fn check_table<T: CvtFloat>(
        conv: Conv<T>,
        table: &[(f64, c_int, c_int, &str)],
        lift: fn(f64) -> T,
    ) {
        for &(v, nd, decpt, digits) in table {
            let expect = (0, String::from(digits), decpt, c_int::from(v < 0.0));
            assert_eq!(
                run(conv, lift(v), nd, 1024),
                expect,
                "value {v} ndigit {nd}"
            );
        }
    }

    #[test]
    fn glibc_vectors_double() {
        check_table::<f64>(ecvt_r, ECVT_TESTS, |v| v);
        check_table::<f64>(fcvt_r, FCVT_TESTS, |v| v);
    }

    #[test]
    fn glibc_vectors_long_double() {
        // The `q` tests reuse the table minus the binary64 subnormal extras.
        let lift = <LongDouble as CvtFloat>::from_f64;
        check_table::<LongDouble>(ecvt_r, &ECVT_TESTS[..17], lift);
        check_table::<LongDouble>(fcvt_r, FCVT_TESTS, lift);
    }

    #[test]
    fn glibc_special_cases() {
        let nan = run::<f64>(ecvt_r, f64::NAN, 10, 1024);
        assert_eq!((nan.0, nan.1.as_str(), nan.3), (0, "nan", 0));
        let inf = run::<f64>(ecvt_r, f64::INFINITY, 10, 1024);
        assert_eq!((inf.0, inf.1.as_str(), inf.3), (0, "inf", 0));
        assert_eq!(run::<f64>(ecvt_r, 123.456, 10, 1).0, -1);
        assert_eq!(run::<f64>(fcvt_r, 123.456, 10, 1).0, -1);
        assert_eq!(run::<f64>(fcvt_r, 100.0, -2, 3).0, -1);
        assert_eq!(
            run::<f64>(fcvt_r, 100.0, -2, 4),
            (0, String::from("100"), 3, 0)
        );
        // Large ndigit values are clamped to NDIGIT_MAX rather than overrunning.
        assert_eq!(run::<f64>(ecvt_r, 123.456, 10000, 1024).0, 0);
        assert_eq!(run::<f64>(fcvt_r, 123.456, 10000, 1024).0, 0);
    }

    #[test]
    fn gcvt_formats_like_sprintf_g() {
        let mut buf = [0xffu8; 16];
        assert_eq!(gcvt(0.000_012_5_f64, 3, &mut buf, NumFormat::C), 8);
        assert_eq!(&buf[..9], b"1.25e-05\0");
        assert_eq!(gcvt(-1234.5_f64, 30, &mut buf, NumFormat::C), 7);
        assert_eq!(&buf[..8], b"-1234.5\0");
    }
}
