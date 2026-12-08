//! Safe byte-slice integer parsing (`strtol`, `strtoul`, `strtoll`, `strtoull`, `strtoimax`, `strtoumax`).

use core::ffi::c_int;

use crate::errno::{EINVAL, ERANGE};
use crate::strtod::{NumFormat, grouped_prefix_len};

/// glibc's `CHAR_MAX` grouping terminator.
const GROUP_END: u8 = 127;

#[inline]
const fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline]
const fn digit_val(b: u8, base: u32) -> Option<u32> {
    let d = match b {
        b'0'..=b'9' => (b - b'0') as u32,
        b'a'..=b'z' => (b - b'a') as u32 + 10,
        b'A'..=b'Z' => (b - b'A') as u32 + 10,
        _ => return None,
    };
    if d < base { Some(d) } else { None }
}

/// Result of parsing an integer from a byte slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedInt {
    /// Parsed 64-bit value (two's complement when `signed = true`).
    pub value: u64,
    /// Number of bytes consumed (`0` if no valid subject sequence).
    pub consumed: usize,
    /// Optional `errno` (`EINVAL` for bad base, `ERANGE` on overflow).
    pub errno: Option<c_int>,
}

/// Parses an integer according to POSIX `strtol`/`strtoul` rules.
///
/// When `allow_binary` is `true` (C23 / `__isoc23_strtol`), accepts the `0b`/`0B`
/// prefix in bases 0 and 2. Pre-C23 `strtol` passes `false`.
pub fn parse_u64_slice(bytes: &[u8], base: c_int, signed: bool) -> ParsedInt {
    parse_u64_slice_ex(bytes, base, signed, false)
}

/// Like [`parse_u64_slice`], with explicit C23 binary-prefix control.
pub fn parse_u64_slice_ex(
    bytes: &[u8],
    base: c_int,
    signed: bool,
    allow_binary: bool,
) -> ParsedInt {
    if base != 0 && !(2..=36).contains(&base) {
        return ParsedInt {
            value: 0,
            consumed: 0,
            errno: Some(EINVAL),
        };
    }

    let mut i = 0usize;
    while i < bytes.len() && is_c_space(bytes[i]) {
        i += 1;
    }

    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }

    let mut rbase = base as u32;
    if (rbase == 0 || rbase == 16)
        && i + 2 < bytes.len()
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        && digit_val(bytes[i + 2], 16).is_some()
    {
        rbase = 16;
        i += 2;
    } else if allow_binary
        && (rbase == 0 || rbase == 2)
        && i + 2 < bytes.len()
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'b' || bytes[i + 1] == b'B')
        && digit_val(bytes[i + 2], 2).is_some()
    {
        // C23 binary integer constant prefix (`0b` / `0B`).
        rbase = 2;
        i += 2;
    } else if rbase == 0 {
        rbase = if i < bytes.len() && bytes[i] == b'0' {
            8
        } else {
            10
        };
    }

    let mut acc: u64 = 0;
    let mut any = false;
    let mut overflow = false;
    let limit = if signed {
        if neg {
            (i64::MAX as u64) + 1
        } else {
            i64::MAX as u64
        }
    } else {
        u64::MAX
    };

    let cutoff = limit / u64::from(rbase);
    let cutlim = limit % u64::from(rbase);

    while i < bytes.len() {
        let Some(d) = digit_val(bytes[i], rbase) else {
            break;
        };
        any = true;
        let d64 = u64::from(d);
        if overflow || acc > cutoff || (acc == cutoff && d64 > cutlim) {
            overflow = true;
        } else {
            acc = acc * u64::from(rbase) + d64;
        }
        i += 1;
    }

    if !any {
        return ParsedInt {
            value: 0,
            consumed: 0,
            errno: None,
        };
    }

    if overflow {
        let value = if signed {
            if neg {
                i64::MIN as u64
            } else {
                i64::MAX as u64
            }
        } else {
            u64::MAX
        };
        return ParsedInt {
            value,
            consumed: i,
            errno: Some(ERANGE),
        };
    }

    ParsedInt {
        value: if neg { acc.wrapping_neg() } else { acc },
        consumed: i,
        errno: None,
    }
}

/// [`parse_u64_slice_ex`] with glibc's `group` flag (`__strtol_internal(..., 1)`):
/// in base 10, the digits may carry `nf.thousands` separators as far as they
/// are grouped by `nf.grouping`; the separators are skipped. Other bases, and
/// locales without grouping, parse exactly as without the flag.
pub fn parse_u64_grouped(
    bytes: &[u8],
    base: c_int,
    signed: bool,
    allow_binary: bool,
    nf: &NumFormat<'_>,
) -> ParsedInt {
    let grouping_off = nf.thousands.is_empty()
        || nf
            .grouping
            .first()
            .is_none_or(|&g| g == 0 || g >= GROUP_END);
    if grouping_off || !(base == 0 || base == 10) {
        return parse_u64_slice_ex(bytes, base, signed, allow_binary);
    }

    let mut i = 0usize;
    while i < bytes.len() && is_c_space(bytes[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    // Base 0 resolves to 10 only without a `0` prefix (octal, hex, binary).
    if base == 0 && bytes.get(i) == Some(&b'0') {
        return parse_u64_slice_ex(bytes, base, signed, allow_binary);
    }

    let digits = &bytes[i..];
    let none = ParsedInt {
        value: 0,
        consumed: 0,
        errno: None,
    };
    if digits.starts_with(nf.thousands) {
        return none;
    }
    let end = grouped_prefix_len(digits, nf);

    let limit = if !signed {
        u64::MAX
    } else if neg {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    let (cutoff, cutlim) = (limit / 10, limit % 10);
    let mut acc: u64 = 0;
    let mut any = false;
    let mut overflow = false;
    let mut k = 0usize;
    while k < end {
        if digits[k..end].starts_with(nf.thousands) {
            k += nf.thousands.len();
            continue;
        }
        let d = u64::from(digits[k] - b'0');
        any = true;
        if overflow || acc > cutoff || (acc == cutoff && d > cutlim) {
            overflow = true;
        } else {
            acc = acc * 10 + d;
        }
        k += 1;
    }
    if !any {
        return none;
    }
    let consumed = i + end;
    if overflow {
        let value = match (signed, neg) {
            (false, _) => u64::MAX,
            (true, true) => i64::MIN as u64,
            (true, false) => i64::MAX as u64,
        };
        return ParsedInt {
            value,
            consumed,
            errno: Some(ERANGE),
        };
    }
    ParsedInt {
        value: if neg { acc.wrapping_neg() } else { acc },
        consumed,
        errno: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_int_handles_bases_signs_and_overflow() {
        let p = parse_u64_slice(b"  -0x1aZ", 0, true);
        assert_eq!(p.value as i64, -26);
        assert_eq!(p.consumed, 7);
        assert_eq!(p.errno, None);

        let ov = parse_u64_slice(b"9999999999999999999999", 10, true);
        assert_eq!(ov.value as i64, i64::MAX);
        assert_eq!(ov.errno, Some(ERANGE));
    }

    #[test]
    fn parse_c23_binary_prefix() {
        // Pre-C23: `0b` is not a prefix.
        let pre = parse_u64_slice(b"0b101", 0, true);
        assert_eq!(pre.value, 0);
        assert_eq!(pre.consumed, 1);

        let bare = parse_u64_slice_ex(b"0b", 0, true, true);
        assert_eq!(bare.value, 0);
        assert_eq!(bare.consumed, 1); // only the `0`; `b` is not a digit

        let p = parse_u64_slice_ex(b"0b101", 0, true, true);
        assert_eq!(p.value, 5);
        assert_eq!(p.consumed, 5);

        let p2 = parse_u64_slice_ex(b"-0B11111", 2, true, true);
        assert_eq!(p2.value as i64, -31);
        assert_eq!(p2.consumed, 8);
    }

    #[test]
    fn grouped_parse_follows_the_locale_grouping() {
        let de = NumFormat {
            radix: b",",
            thousands: b".",
            grouping: &[3, 3],
        };
        let p = parse_u64_grouped(b" -1.234.567x", 10, true, false, &de);
        assert_eq!(
            (p.value as i64, p.consumed, p.errno),
            (-1_234_567, 11, None)
        );
        // A wrong group ends the number at the separator in front of it.
        let p = parse_u64_grouped(b"12.34", 10, true, false, &de);
        assert_eq!((p.value, p.consumed), (12, 2));
        // A leading separator is no number at all.
        let p = parse_u64_grouped(b".123", 10, true, false, &de);
        assert_eq!((p.value, p.consumed), (0, 0));
        // Other bases, a `0` prefix under base 0, and the C locale ignore it.
        let p = parse_u64_grouped(b"1.234", 16, true, false, &de);
        assert_eq!((p.value, p.consumed), (1, 1));
        let p = parse_u64_grouped(b"01.234", 0, true, false, &de);
        assert_eq!((p.value, p.consumed), (1, 2));
        let p = parse_u64_grouped(b"1.234", 10, true, false, &NumFormat::C);
        assert_eq!((p.value, p.consumed), (1, 1));
        let p = parse_u64_grouped(b"18.446.744.073.709.551.616", 10, false, false, &de);
        assert_eq!((p.value, p.errno), (u64::MAX, Some(ERANGE)));
    }
}
