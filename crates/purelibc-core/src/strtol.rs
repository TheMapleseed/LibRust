//! Safe byte-slice integer parsing (`strtol`, `strtoul`, `strtoll`, `strtoull`, `strtoimax`, `strtoumax`).

use core::ffi::c_int;

use crate::errno::{EINVAL, ERANGE};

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
pub fn parse_u64_slice(bytes: &[u8], base: c_int, signed: bool) -> ParsedInt {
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
}
