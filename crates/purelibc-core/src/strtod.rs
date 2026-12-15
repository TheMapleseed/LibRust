//! Safe byte-slice floating-point parsing (`strtod`, `strtof`, `strtold`).
//!
//! Scanning (whitespace, sign, `inf`/`nan`, decimal and hexadecimal syntax, locale
//! radix character and digit grouping) lives here; the numeric conversion is the
//! exact, rounding-mode aware [`crate::fpconv`] converter, so every format
//! reports the same IEEE status (`inexact`, `underflow`, `overflow`).

use core::ffi::c_int;

use crate::errno::ERANGE;
use crate::fpconv::{
    self, CAP_F32, CAP_F64, CAP_WIDE, Decimal, F32, F64, Format, LDBL, Outcome, Value,
};
use crate::ldbl::LongDouble;
use crate::math::RoundMode;

#[inline]
const fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// IEEE status of a conversion; what a caller turns into `FE_*` flags and `errno`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpStatus {
    /// The result differs from the exact input (`FE_INEXACT`).
    pub inexact: bool,
    /// The result is tiny and inexact (`FE_UNDERFLOW`, `ERANGE`).
    pub underflow: bool,
    /// The exact value exceeds the format's range (`FE_OVERFLOW`, `ERANGE`).
    pub overflow: bool,
}

impl FpStatus {
    const NONE: Self = Self {
        inexact: false,
        underflow: false,
        overflow: false,
    };

    fn of(o: &Outcome) -> Self {
        Self {
            inexact: o.inexact,
            underflow: o.underflow,
            overflow: o.overflow,
        }
    }

    /// `ERANGE` when the conversion overflowed or underflowed.
    fn errno(self) -> Option<c_int> {
        (self.overflow || self.underflow).then_some(ERANGE)
    }
}

/// Locale-dependent number syntax (`LC_NUMERIC`).
#[derive(Clone, Copy, Debug)]
pub struct NumFormat<'a> {
    /// Radix character sequence (`decimal_point`); empty means `"."`.
    pub radix: &'a [u8],
    /// Thousands separator sequence (`thousands_sep`).
    pub thousands: &'a [u8],
    /// Digit grouping, glibc style: sizes from the right, last entry repeats,
    /// `CHAR_MAX` (127) ends grouping. Empty disables grouping.
    pub grouping: &'a [u8],
}

impl NumFormat<'static> {
    /// The `"C"` locale: radix `.`, no grouping.
    pub const C: Self = Self {
        radix: b".",
        thousands: b"",
        grouping: b"",
    };
}

/// What the subject sequence turned out to be.
enum Class {
    /// No valid subject sequence.
    None,
    /// `nan` / `nan(...)` with optional IEEE payload (quiet NaN).
    Nan {
        /// Sign bit of the NaN.
        neg: bool,
        /// Payload bits to install (already masked by the caller format).
        payload: u64,
    },
    /// `inf` / `infinity`.
    Inf(bool),
    /// A number, converted.
    Number(Outcome),
}

struct Converted {
    class: Class,
    consumed: usize,
}

/// Limit on digit groups tracked while validating thousands grouping.
const MAX_GROUPS: usize = 256;
/// glibc's `CHAR_MAX` terminator in grouping strings.
const GROUP_END: u8 = 127;

/// Scans a hexadecimal mantissa (after `0x`): `(sig, exp2, sticky, consumed)`.
///
/// Up to ~120 significant bits are kept; the rest only feeds `sticky`.
fn scan_hex(s: &[u8], radix: &[u8]) -> Option<(u128, i64, bool, usize)> {
    let mut i = 0usize;
    let mut saw_digit = false;
    let mut saw_radix = false;
    let mut sig: u128 = 0;
    let mut sticky = false;
    let mut exp2: i64 = 0;

    while i < s.len() {
        if !saw_radix && s[i..].starts_with(radix) {
            saw_radix = true;
            i += radix.len();
            continue;
        }
        let Some(d) = hex_val(s[i]) else {
            break;
        };
        saw_digit = true;
        if sig == 0 && d == 0 {
            if saw_radix {
                exp2 = exp2.saturating_sub(4);
            }
        } else if sig < (1u128 << 120) {
            sig = (sig << 4) | u128::from(d);
            if saw_radix {
                exp2 = exp2.saturating_sub(4);
            }
        } else {
            if d != 0 {
                sticky = true;
            }
            if !saw_radix {
                exp2 = exp2.saturating_add(4);
            }
        }
        i += 1;
    }
    if !saw_digit {
        return None;
    }
    if i < s.len()
        && (s[i] == b'p' || s[i] == b'P')
        && let Some((e, used)) = scan_exponent(&s[i + 1..])
    {
        exp2 = exp2.saturating_add(e);
        i += 1 + used;
    }
    Some((sig, exp2, sticky, i))
}

/// Scans `[+-]digits`, returning the saturated value and bytes used.
fn scan_exponent(s: &[u8]) -> Option<(i64, usize)> {
    let mut j = 0usize;
    let mut neg = false;
    if j < s.len() && (s[j] == b'+' || s[j] == b'-') {
        neg = s[j] == b'-';
        j += 1;
    }
    let start = j;
    let mut v: i64 = 0;
    while j < s.len() && s[j].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add(i64::from(s[j] - b'0'));
        j += 1;
    }
    if j == start {
        return None;
    }
    Some((if neg { -v } else { v }, j))
}

/// Decides how much of an integer part with thousands separators is validly
/// grouped; returns the end offset of the accepted prefix.
///
/// Separators are only recognised between digits. Groups are checked right to
/// left against `grouping` (sizes repeat; `CHAR_MAX` ends the checks); the
/// leftmost group may be shorter. On the first wrong group the number ends at
/// the separator in front of it.
fn grouped_int_end(s: &[u8], nf: &NumFormat<'_>) -> (usize, bool) {
    let tlen = nf.thousands.len();
    let mut glens = [0usize; MAX_GROUPS];
    let mut seps = [0usize; MAX_GROUPS];
    let mut ng = 0usize;
    let mut glen = 0usize;
    let mut i = 0usize;
    loop {
        if i < s.len() && s[i].is_ascii_digit() {
            glen += 1;
            i += 1;
        } else if glen > 0
            && ng + 1 < MAX_GROUPS
            && s[i..].starts_with(nf.thousands)
            && s.get(i + tlen).is_some_and(u8::is_ascii_digit)
        {
            glens[ng] = glen;
            seps[ng] = i;
            ng += 1;
            glen = 0;
            i += tlen;
        } else {
            break;
        }
    }
    glens[ng] = glen;
    if ng == 0 || nf.grouping.is_empty() {
        return (i, false);
    }
    let size_for = |k: usize| -> usize {
        let idx = k.min(nf.grouping.len() - 1);
        usize::from(nf.grouping[idx])
    };
    // Group `ng` is the rightmost; walk towards the leftmost (index 0).
    for idx in (1..=ng).rev() {
        let e = size_for(ng - idx);
        if e == usize::from(GROUP_END) {
            // Grouping stops here: everything to the left is one free group.
            return (i, false);
        }
        if glens[idx] != e {
            return (seps[idx - 1], true);
        }
    }
    let e = size_for(ng);
    if e != usize::from(GROUP_END) && glens[0] > e {
        return (seps[0], true);
    }
    (i, false)
}

/// Length of the correctly grouped prefix of `s`, a run of ASCII digits and
/// `nf.thousands` separators (glibc `__correctly_grouped_prefixmb`).
pub fn grouped_prefix_len(s: &[u8], nf: &NumFormat<'_>) -> usize {
    // A first group size of 0 or `CHAR_MAX` (or a negative `char`) disables grouping.
    let no_grouping = nf
        .grouping
        .first()
        .is_none_or(|&g| g == 0 || g >= GROUP_END);
    if nf.thousands.is_empty() || no_grouping {
        return s.iter().take_while(|b| b.is_ascii_digit()).count();
    }
    grouped_int_end(s, nf).0
}

/// Scans a decimal mantissa and exponent into a [`Decimal`]; returns
/// `(decimal, exp10, consumed)`.
fn scan_decimal<const N: usize>(
    s: &[u8],
    nf: &NumFormat<'_>,
    group: bool,
) -> Option<(Decimal<N>, i64, usize)> {
    let radix: &[u8] = if nf.radix.is_empty() { b"." } else { nf.radix };
    let grouping_on = group && !nf.thousands.is_empty();

    // Integer part (with optional thousands separators).
    let (int_end, cut_short) = if grouping_on {
        grouped_int_end(s, nf)
    } else {
        let mut i = 0usize;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        (i, false)
    };
    let mut dec = Decimal::<N>::new();
    let mut int_digits = 0usize;
    let mut j = 0usize;
    while j < int_end {
        if s[j].is_ascii_digit() {
            dec.push_digit(s[j]);
            int_digits += 1;
            j += 1;
        } else {
            j += nf.thousands.len();
        }
    }
    if cut_short {
        // A misgrouped tail ends the number at the last valid separator.
        return (int_digits > 0).then_some((dec, 0, int_end));
    }

    let mut end = int_end;
    if s[end..].starts_with(radix) {
        let frac_start = end + radix.len();
        let mut k = frac_start;
        while k < s.len() && s[k].is_ascii_digit() {
            k += 1;
        }
        if int_digits > 0 || k > frac_start {
            dec.radix_point();
            for &b in &s[frac_start..k] {
                dec.push_digit(b);
            }
            end = k;
        }
    }
    if int_digits == 0 && end == int_end {
        return None;
    }

    let mut exp10: i64 = 0;
    if end < s.len()
        && (s[end] == b'e' || s[end] == b'E')
        && let Some((e, used)) = scan_exponent(&s[end + 1..])
    {
        exp10 = e;
        end += 1 + used;
    }
    Some((dec, exp10, end))
}

/// Scans and converts a decimal number with a digit buffer of `N` digits.
fn convert_decimal<const N: usize>(
    s: &[u8],
    neg: bool,
    fmt: &Format,
    mode: RoundMode,
    nf: &NumFormat<'_>,
    group: bool,
) -> Option<(Outcome, usize)> {
    let (dec, exp10, consumed) = scan_decimal::<N>(s, nf, group)?;
    Some((dec.convert(neg, exp10, fmt, mode), consumed))
}

/// Parses a subject sequence (C11 7.22.1.3) and converts it to `fmt`.
fn convert(
    bytes: &[u8],
    fmt: &Format,
    mode: RoundMode,
    nf: &NumFormat<'_>,
    group: bool,
) -> Converted {
    let mut i = 0usize;
    while i < bytes.len() && is_c_space(bytes[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let rest = &bytes[i..];

    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"inf") {
        let adv = if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"infinity") {
            8
        } else {
            3
        };
        return Converted {
            class: Class::Inf(neg),
            consumed: i + adv,
        };
    }

    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"nan") {
        let mut adv = 3usize;
        let mut payload = 0u64;
        if rest.get(3) == Some(&b'(') {
            let mut j = 4usize;
            while j < rest.len() && (rest[j].is_ascii_alphanumeric() || rest[j] == b'_') {
                j += 1;
            }
            if j < rest.len() && rest[j] == b')' {
                let tag = &rest[4..j];
                if !tag.is_empty() {
                    let p = crate::strtol::parse_u64_slice(tag, 0, false);
                    // Whole `n-char-sequence` must be a valid integer (glibc).
                    if p.consumed == tag.len() {
                        payload = p.value;
                    }
                }
                adv = j + 1;
            }
        }
        return Converted {
            class: Class::Nan { neg, payload },
            consumed: i + adv,
        };
    }

    if rest.len() >= 2
        && rest[0] == b'0'
        && (rest[1] == b'x' || rest[1] == b'X')
        && let radix = if nf.radix.is_empty() {
            b".".as_slice()
        } else {
            nf.radix
        }
        && let Some((sig, exp2, sticky, used)) = scan_hex(&rest[2..], radix)
    {
        let outcome = if sig == 0 && !sticky {
            Outcome::zero(neg)
        } else {
            fpconv::round_binary(neg, sig, exp2, sticky, fmt, mode)
        };
        return Converted {
            class: Class::Number(outcome),
            consumed: i + 2 + used,
        };
    }

    let converted = match fpconv::decimal_capacity(fmt) {
        CAP_F32 => convert_decimal::<CAP_F32>(rest, neg, fmt, mode, nf, group),
        CAP_F64 => convert_decimal::<CAP_F64>(rest, neg, fmt, mode, nf, group),
        _ => convert_decimal::<CAP_WIDE>(rest, neg, fmt, mode, nf, group),
    };
    if let Some((outcome, used)) = converted {
        return Converted {
            class: Class::Number(outcome),
            consumed: i + used,
        };
    }
    Converted {
        class: Class::None,
        consumed: 0,
    }
}

fn f64_from_outcome(o: &Outcome) -> f64 {
    let sign = u64::from(o.neg) << 63;
    match o.value {
        Value::Zero => f64::from_bits(sign),
        Value::Inf => f64::from_bits(sign | (0x7ff << 52)),
        Value::Finite { sig, exp2 } => {
            let sig = sig as u64;
            if sig < (1 << 52) {
                f64::from_bits(sign | sig)
            } else {
                let biased = (exp2 + 52 + 1023) as u64;
                f64::from_bits(sign | (biased << 52) | (sig & ((1 << 52) - 1)))
            }
        }
    }
}

fn f32_from_outcome(o: &Outcome) -> f32 {
    let sign = u32::from(o.neg) << 31;
    match o.value {
        Value::Zero => f32::from_bits(sign),
        Value::Inf => f32::from_bits(sign | (0xff << 23)),
        Value::Finite { sig, exp2 } => {
            let sig = sig as u32;
            if sig < (1 << 23) {
                f32::from_bits(sign | sig)
            } else {
                let biased = (exp2 + 23 + 127) as u32;
                f32::from_bits(sign | (biased << 23) | (sig & ((1 << 23) - 1)))
            }
        }
    }
}

fn ldbl_from_outcome(o: &Outcome) -> LongDouble {
    match o.value {
        Value::Zero => LongDouble::zero(o.neg),
        Value::Inf => LongDouble::infinity(o.neg),
        Value::Finite { sig, exp2 } => LongDouble {
            neg: o.neg,
            is_zero: false,
            is_inf: false,
            is_nan: false,
            sig,
            exp2,
        },
    }
}

/// Parsed `f64` result from a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ParsedF64 {
    /// Parsed `f64` value (`0.0` if no valid subject sequence).
    pub value: f64,
    /// Bytes consumed (`0` if no valid subject sequence).
    pub consumed: usize,
    /// Optional `errno` (`ERANGE` on overflow/underflow).
    pub errno: Option<c_int>,
    /// IEEE status of the conversion.
    pub status: FpStatus,
}

/// Parses an IEEE-754 `double` from a byte slice according to C11 `strtod`
/// (round to nearest, `"C"` number syntax).
pub fn parse_f64_slice(bytes: &[u8]) -> ParsedF64 {
    parse_f64_with(bytes, RoundMode::ToNearest, &NumFormat::C, false)
}

/// Parses a `double` under rounding mode `mode` and locale number syntax `nf`
/// (`group` enables thousands grouping, as for `__strtod_internal(.., 1)`).
pub fn parse_f64_with(bytes: &[u8], mode: RoundMode, nf: &NumFormat<'_>, group: bool) -> ParsedF64 {
    let c = convert(bytes, &F64, mode, nf, group);
    let (value, status) = match &c.class {
        Class::None => (0.0, FpStatus::NONE),
        Class::Nan { neg, payload } => {
            let bits = 0x7ff8_0000_0000_0000u64 | (*payload & 0x0007_ffff_ffff_ffff);
            let v = f64::from_bits(if *neg { bits | (1u64 << 63) } else { bits });
            (v, FpStatus::NONE)
        }
        Class::Inf(neg) => (
            if *neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            },
            FpStatus::NONE,
        ),
        Class::Number(o) => (f64_from_outcome(o), FpStatus::of(o)),
    };
    ParsedF64 {
        value,
        consumed: c.consumed,
        errno: status.errno(),
        status,
    }
}

/// Parsed `f32` result from a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ParsedF32 {
    /// Parsed `f32` value (`0.0` if no valid subject sequence).
    pub value: f32,
    /// Bytes consumed (`0` if no valid subject sequence).
    pub consumed: usize,
    /// Optional `errno` (`ERANGE` on overflow/underflow).
    pub errno: Option<c_int>,
    /// IEEE status of the conversion.
    pub status: FpStatus,
}

/// Parses an IEEE-754 `float` from a byte slice with exact single-rounding (`strtof`).
pub fn parse_f32_slice(bytes: &[u8]) -> ParsedF32 {
    parse_f32_with(bytes, RoundMode::ToNearest, &NumFormat::C, false)
}

/// Parses a `float` under rounding mode `mode` and locale number syntax `nf`.
pub fn parse_f32_with(bytes: &[u8], mode: RoundMode, nf: &NumFormat<'_>, group: bool) -> ParsedF32 {
    let c = convert(bytes, &F32, mode, nf, group);
    let (value, status) = match &c.class {
        Class::None => (0.0, FpStatus::NONE),
        Class::Nan { neg, payload } => {
            let bits = 0x7fc0_0000u32 | (*payload as u32 & 0x003f_ffff);
            let v = f32::from_bits(if *neg { bits | (1u32 << 31) } else { bits });
            (v, FpStatus::NONE)
        }
        Class::Inf(neg) => (
            if *neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            },
            FpStatus::NONE,
        ),
        Class::Number(o) => (f32_from_outcome(o), FpStatus::of(o)),
    };
    ParsedF32 {
        value,
        consumed: c.consumed,
        errno: status.errno(),
        status,
    }
}

/// Parsed `LongDouble` result from a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ParsedLdbl {
    /// Parsed `LongDouble` value.
    pub value: LongDouble,
    /// Bytes consumed (`0` if no valid subject sequence).
    pub consumed: usize,
    /// Optional `errno` (`ERANGE` on overflow/underflow).
    pub errno: Option<c_int>,
    /// IEEE status of the conversion.
    pub status: FpStatus,
}

/// Parses a `long double` from a byte slice according to C11 `strtold`.
pub fn parse_ldbl_slice(bytes: &[u8]) -> ParsedLdbl {
    parse_ldbl_with(bytes, RoundMode::ToNearest, &NumFormat::C, false)
}

/// Parses a `long double` under rounding mode `mode` and locale number syntax `nf`.
pub fn parse_ldbl_with(
    bytes: &[u8],
    mode: RoundMode,
    nf: &NumFormat<'_>,
    group: bool,
) -> ParsedLdbl {
    let c = convert(bytes, &LDBL, mode, nf, group);
    let (value, status) = match &c.class {
        Class::None => (LongDouble::zero(false), FpStatus::NONE),
        Class::Nan { neg, payload } => {
            // Quiet binary128 NaN: bit 111 is quiet; lower bits are payload.
            (
                LongDouble {
                    neg: *neg,
                    is_zero: false,
                    is_inf: false,
                    is_nan: true,
                    sig: (1u128 << 111) | (u128::from(*payload) & ((1u128 << 111) - 1)),
                    exp2: 0,
                },
                FpStatus::NONE,
            )
        }
        Class::Inf(neg) => (LongDouble::infinity(*neg), FpStatus::NONE),
        Class::Number(o) => (ldbl_from_outcome(o), FpStatus::of(o)),
    };
    ParsedLdbl {
        value,
        consumed: c.consumed,
        errno: status.errno(),
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtod_handles_forty_thousand_digits_and_hex() {
        assert!((parse_f64_slice(b"0x1.8p+2").value - 6.0).abs() < 1e-12);
        let mut big = std::vec![b'0'; 40_000];
        big[0] = b'1';
        let r = parse_f64_slice(&big);
        assert!(r.value.is_infinite());
        assert_eq!(r.errno, Some(ERANGE));
    }

    #[test]
    fn strtod_subnormal_round_trip_does_not_panic() {
        // Long subnormal input from glibc `tst-strtod-round` (wide variant).
        let s = b"-3.50324616081204267730932395822479032820065485469128942939267070972447770671465150371659547090530395507812501e-45";
        let d = parse_f64_slice(s);
        let f = parse_f32_slice(s);
        let l = parse_ldbl_slice(s);
        assert_eq!(d.consumed, s.len());
        assert_eq!(f.consumed, s.len());
        assert_eq!(l.consumed, s.len());
        assert!(d.value < 0.0 && f.value < 0.0);
    }

    #[test]
    fn decimal_matches_hardware_rounding() {
        for text in [
            "0.1",
            "3.14159265358979323846",
            "1e22",
            "1e23",
            "123456789012345678901234567890",
            "4.9406564584124654e-324",
            "2.2250738585072011e-308",
            "1.7976931348623157e308",
            "8.5e-5",
            "0.30000000000000004",
            "9007199254740993",
            "1.0000000000000002220446049250313e0",
        ] {
            let ours = parse_f64_slice(text.as_bytes());
            let expected: f64 = text.parse().unwrap();
            assert_eq!(ours.value.to_bits(), expected.to_bits(), "{text}");
            assert_eq!(ours.consumed, text.len());
        }
        for text in ["0.1", "1e-45", "3.4028235e38", "16777217", "1.17549435e-38"] {
            let ours = parse_f32_slice(text.as_bytes());
            let expected: f32 = text.parse().unwrap();
            assert_eq!(ours.value.to_bits(), expected.to_bits(), "{text}");
        }
    }

    #[test]
    fn status_flags_follow_glibc() {
        let r = parse_f64_slice(b"0.1");
        assert!(r.status.inexact && r.errno.is_none());
        let r = parse_f64_slice(b"0.5");
        assert!(!r.status.inexact);
        let r = parse_f64_slice(b"1e-400");
        assert!(r.status.underflow && r.errno == Some(ERANGE));
        let r = parse_f64_slice(b"4.9406564584124654e-324");
        assert!(r.status.underflow, "inexact subnormal underflows");
        let r = parse_f64_slice(b"0x1p-1074");
        assert!(!r.status.underflow && r.errno.is_none(), "exact subnormal");
    }

    #[test]
    fn rounding_modes_apply() {
        let nf = NumFormat::C;
        let down = parse_f64_with(b"0.1", RoundMode::Downward, &nf, false).value;
        let up = parse_f64_with(b"0.1", RoundMode::Upward, &nf, false).value;
        assert!(down < 0.1 && up >= 0.1 && down < up);
        let zero = parse_f64_with(b"-0.1", RoundMode::TowardZero, &nf, false).value;
        assert!(zero > -0.1);
    }

    #[test]
    fn locale_radix_and_grouping() {
        let nf = NumFormat {
            radix: b",",
            thousands: b".",
            grouping: &[3, 3],
        };
        let r = parse_f64_with(b"1,5", RoundMode::ToNearest, &nf, false);
        assert_eq!((r.value, r.consumed), (1.5, 3));
        let r = parse_f64_with(b"1.500", RoundMode::ToNearest, &nf, true);
        assert_eq!((r.value, r.consumed), (1500.0, 5));
        // Without the grouping flag the separator ends the number.
        let r = parse_f64_with(b"1.500", RoundMode::ToNearest, &nf, false);
        assert_eq!((r.value, r.consumed), (1.0, 1));
        let r = parse_f64_with(
            b"36.893.488.147.419.103.232",
            RoundMode::ToNearest,
            &nf,
            true,
        );
        assert_eq!(r.consumed, 26);
        assert!((r.value - 36893488147419103232.0).abs() < 1.0);
    }
}
