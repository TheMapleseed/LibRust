//! Pure-Rust `#![forbid(unsafe_code)]` UTF-8 <-> UTF-32 multibyte/wide codecs,
//! wide Unicode classification (`<wctype.h>`), and wide formatting.

use core::ffi::{c_int, c_long, c_longlong, c_ulong, c_ulonglong};

use crate::types::{mbstate_t, size_t, wchar_t, wctype_t, wint_t};

/// `mbrtowc` decode status returned to C FFI layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MbDecode {
    /// NUL character decoded (`consumed` bytes = 1 when `n > 0` and `*s == 0`, POSIX return 0).
    Nul,
    /// Complete codepoint decoded (`consumed` bytes, scalar value).
    Char(usize, u32),
    /// Incomplete multibyte sequence; state updated (`(size_t)-2`).
    Incomplete,
    /// Invalid byte sequence (`(size_t)-1`, `EILSEQ`).
    Invalid,
}

/// Decodes up to `bytes.len()` UTF-8 bytes incrementally using `state`.
pub fn mbrtowc_slice(state: &mut mbstate_t, bytes: &[u8]) -> MbDecode {
    if bytes.is_empty() {
        return MbDecode::Incomplete;
    }

    let mut pos = 0usize;
    let (expected, mut received, mut val) = if state.__count == 0 {
        let b0 = bytes[0];
        pos = 1;
        if b0 == 0 {
            return MbDecode::Nul;
        }
        if b0 < 0x80 {
            return MbDecode::Char(1, u32::from(b0));
        }
        let exp = if (0xc2..=0xdf).contains(&b0) {
            2u32
        } else if (0xe0..=0xef).contains(&b0) {
            3u32
        } else if (0xf0..=0xf4).contains(&b0) {
            4u32
        } else {
            return MbDecode::Invalid;
        };
        let mask = match exp {
            2 => 0x1f,
            3 => 0x0f,
            _ => 0x07,
        };
        (exp, 1u32, u32::from(b0 & mask))
    } else {
        let packed = state.__count as u32;
        let exp = packed >> 8;
        let rec = packed & 0xff;
        if !(2..=4).contains(&exp) || rec == 0 || rec >= exp {
            *state = mbstate_t::default();
            return MbDecode::Invalid;
        }
        (exp, rec, state.__value)
    };

    while received < expected {
        if pos >= bytes.len() {
            state.__count = ((expected << 8) | received) as c_int;
            state.__value = val;
            return MbDecode::Incomplete;
        }
        let b = bytes[pos];
        if (b & 0xc0) != 0x80 {
            *state = mbstate_t::default();
            return MbDecode::Invalid;
        }
        val = (val << 6) | u32::from(b & 0x3f);
        received += 1;
        pos += 1;
    }

    // Validate minimum codepoint for UTF-8 length and forbid surrogates / > U+10FFFF.
    let min_cp = match expected {
        2 => 0x80,
        3 => 0x800,
        4 => 0x1_0000,
        _ => return MbDecode::Invalid,
    };
    *state = mbstate_t::default();
    if val < min_cp || val > 0x10_ffff || (0xd800..=0xdfff).contains(&val) {
        return MbDecode::Invalid;
    }
    MbDecode::Char(pos, val)
}

/// Encodes Unicode codepoint `wc` as UTF-8 into `out`, returning byte count.
#[must_use]
pub fn wcrtomb_slice(wc: u32, out: &mut [u8; 4]) -> Option<usize> {
    let ch = char::from_u32(wc)?;
    let s = ch.encode_utf8(out);
    Some(s.len())
}

/// Class constants returned by `wctype(3)`.
pub const WCTYPE_ALNUM: wctype_t = 1;
/// `alpha`.
pub const WCTYPE_ALPHA: wctype_t = 2;
/// `blank`.
pub const WCTYPE_BLANK: wctype_t = 3;
/// `cntrl`.
pub const WCTYPE_CNTRL: wctype_t = 4;
/// `digit`.
pub const WCTYPE_DIGIT: wctype_t = 5;
/// `graph`.
pub const WCTYPE_GRAPH: wctype_t = 6;
/// `lower`.
pub const WCTYPE_LOWER: wctype_t = 7;
/// `print`.
pub const WCTYPE_PRINT: wctype_t = 8;
/// `punct`.
pub const WCTYPE_PUNCT: wctype_t = 9;
/// `space`.
pub const WCTYPE_SPACE: wctype_t = 10;
/// `upper`.
pub const WCTYPE_UPPER: wctype_t = 11;
/// `xdigit`.
pub const WCTYPE_XDIGIT: wctype_t = 12;

/// Maps `<wctype.h>` property name to descriptor, or `0` if unknown.
#[must_use]
pub fn wctype_from_name(name: &[u8]) -> wctype_t {
    match name {
        b"alnum" => WCTYPE_ALNUM,
        b"alpha" => WCTYPE_ALPHA,
        b"blank" => WCTYPE_BLANK,
        b"cntrl" => WCTYPE_CNTRL,
        b"digit" => WCTYPE_DIGIT,
        b"graph" => WCTYPE_GRAPH,
        b"lower" => WCTYPE_LOWER,
        b"print" => WCTYPE_PRINT,
        b"punct" => WCTYPE_PUNCT,
        b"space" => WCTYPE_SPACE,
        b"upper" => WCTYPE_UPPER,
        b"xdigit" => WCTYPE_XDIGIT,
        _ => 0,
    }
}

/// Tests whether wide character `wc` is alphabetic.
#[must_use]
pub fn iswalpha_cp(wc: wint_t) -> bool {
    char::from_u32(wc).is_some_and(char::is_alphabetic)
}

/// Tests whether wide character `wc` is a decimal digit (`'0'..='9'`).
#[must_use]
pub const fn iswdigit_cp(wc: wint_t) -> bool {
    wc >= b'0' as u32 && wc <= b'9' as u32
}

/// Tests whether wide character `wc` is alphanumeric.
#[must_use]
pub fn iswalnum_cp(wc: wint_t) -> bool {
    iswdigit_cp(wc) || iswalpha_cp(wc)
}

/// Tests whether wide character `wc` is horizontal blank whitespace.
#[must_use]
pub const fn iswblank_cp(wc: wint_t) -> bool {
    wc == b' ' as u32
        || wc == b'\t' as u32
        || wc == 0x1680
        || (wc >= 0x2000 && wc <= 0x200a)
        || wc == 0x205f
        || wc == 0x3000
}

/// Tests whether wide character `wc` is a control character.
#[must_use]
pub fn iswcntrl_cp(wc: wint_t) -> bool {
    char::from_u32(wc).is_some_and(char::is_control)
}

/// Tests whether wide character `wc` is whitespace.
#[must_use]
pub fn iswspace_cp(wc: wint_t) -> bool {
    char::from_u32(wc).is_some_and(char::is_whitespace)
}

/// Tests whether wide character `wc` is printable.
#[must_use]
pub fn iswprint_cp(wc: wint_t) -> bool {
    let Some(ch) = char::from_u32(wc) else {
        return false;
    };
    !ch.is_control()
}

/// Tests whether wide character `wc` has visible graphic representation.
#[must_use]
pub fn iswgraph_cp(wc: wint_t) -> bool {
    iswprint_cp(wc) && !iswspace_cp(wc)
}

/// Tests whether wide character `wc` is lowercase.
#[must_use]
pub fn iswlower_cp(wc: wint_t) -> bool {
    char::from_u32(wc).is_some_and(char::is_lowercase)
}

/// Tests whether wide character `wc` is uppercase.
#[must_use]
pub fn iswupper_cp(wc: wint_t) -> bool {
    char::from_u32(wc).is_some_and(char::is_uppercase)
}

/// Tests whether wide character `wc` is punctuation.
#[must_use]
pub fn iswpunct_cp(wc: wint_t) -> bool {
    iswgraph_cp(wc) && !iswalnum_cp(wc)
}

/// Tests whether wide character `wc` is a hexadecimal digit.
#[must_use]
pub const fn iswxdigit_cp(wc: wint_t) -> bool {
    (wc >= b'0' as u32 && wc <= b'9' as u32)
        || (wc >= b'a' as u32 && wc <= b'f' as u32)
        || (wc >= b'A' as u32 && wc <= b'F' as u32)
}

/// Tests wide character against dynamic `wctype_t` property.
#[must_use]
pub fn iswctype_cp(wc: wint_t, desc: wctype_t) -> bool {
    match desc {
        WCTYPE_ALNUM => iswalnum_cp(wc),
        WCTYPE_ALPHA => iswalpha_cp(wc),
        WCTYPE_BLANK => iswblank_cp(wc),
        WCTYPE_CNTRL => iswcntrl_cp(wc),
        WCTYPE_DIGIT => iswdigit_cp(wc),
        WCTYPE_GRAPH => iswgraph_cp(wc),
        WCTYPE_LOWER => iswlower_cp(wc),
        WCTYPE_PRINT => iswprint_cp(wc),
        WCTYPE_PUNCT => iswpunct_cp(wc),
        WCTYPE_SPACE => iswspace_cp(wc),
        WCTYPE_UPPER => iswupper_cp(wc),
        WCTYPE_XDIGIT => iswxdigit_cp(wc),
        _ => false,
    }
}

/// Converts wide character `wc` to lowercase (1-to-1 Unicode mapping when unique).
#[must_use]
pub fn towlower_cp(wc: wint_t) -> wint_t {
    let Some(ch) = char::from_u32(wc) else {
        return wc;
    };
    let mut it = ch.to_lowercase();
    match (it.next(), it.next()) {
        (Some(c), None) => c as u32,
        _ => wc,
    }
}

/// Converts wide character `wc` to uppercase (1-to-1 Unicode mapping when unique).
#[must_use]
pub fn towupper_cp(wc: wint_t) -> wint_t {
    let Some(ch) = char::from_u32(wc) else {
        return wc;
    };
    let mut it = ch.to_uppercase();
    match (it.next(), it.next()) {
        (Some(c), None) => c as u32,
        _ => wc,
    }
}

/// Parses wide integer slice matching `wcstol` / `wcstoul` semantics.
pub fn parse_wide_int(src: &[wchar_t], base: c_int, signed: bool) -> (u64, bool, bool, size_t) {
    // Convert ASCII prefix up to 256 codepoints (or end of digits) and delegate to `strtol`.
    let mut i = 0usize;
    #[allow(
        clippy::unnecessary_cast,
        reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
    )]
    while i < src.len() && iswspace_cp(src[i] as u32) {
        i += 1;
    }
    let mut ascii = [0u8; 256];
    let mut alen = 0usize;
    let start = i;
    while i < src.len() && alen < ascii.len() {
        #[allow(
            clippy::unnecessary_cast,
            reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
        )]
        let cp = src[i] as u32;
        if cp == 0 || cp >= 0x80 {
            break;
        }
        ascii[alen] = cp as u8;
        alen += 1;
        i += 1;
    }
    let parsed = crate::strtol::parse_u64_slice(&ascii[..alen], base, signed);
    if parsed.consumed == 0 {
        (0, false, false, 0)
    } else {
        let ov = parsed.errno == Some(crate::errno::ERANGE);
        (parsed.value, false, ov, start + parsed.consumed)
    }
}

/// Signed helper returning `(c_long, overflow, consumed)` for `wcstol`.
#[must_use]
pub fn wcstol_slice(src: &[wchar_t], base: c_int) -> (c_long, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int(src, base, true);
    (val as i64 as c_long, ov, consumed)
}

/// Signed helper returning `(c_longlong, overflow, consumed)` for `wcstoll`.
#[must_use]
pub fn wcstoll_slice(src: &[wchar_t], base: c_int) -> (c_longlong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int(src, base, true);
    (val as i64 as c_longlong, ov, consumed)
}

/// Unsigned helper returning `(c_ulong, overflow, consumed)` for `wcstoul`.
#[must_use]
pub fn wcstoul_slice(src: &[wchar_t], base: c_int) -> (c_ulong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int(src, base, false);
    (val as c_ulong, ov, consumed)
}

/// Unsigned helper returning `(c_ulonglong, overflow, consumed)` for `wcstoull`.
#[must_use]
pub fn wcstoull_slice(src: &[wchar_t], base: c_int) -> (c_ulonglong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int(src, base, false);
    (val as c_ulonglong, ov, consumed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_incremental_decode_and_encode_round_trip() {
        let mut st = mbstate_t::default();
        // U+1F980 CRAB = F0 9F A6 80
        assert_eq!(mbrtowc_slice(&mut st, &[0xf0, 0x9f]), MbDecode::Incomplete);
        assert_eq!(
            mbrtowc_slice(&mut st, &[0xa6, 0x80]),
            MbDecode::Char(2, 0x1_f980)
        );
        assert_eq!(st, mbstate_t::default());

        let mut out = [0u8; 4];
        assert_eq!(wcrtomb_slice(0x1_f980, &mut out), Some(4));
        assert_eq!(out, [0xf0, 0x9f, 0xa6, 0x80]);

        // Overlong encoding must fail cleanly.
        assert_eq!(mbrtowc_slice(&mut st, &[0xc0, 0xaf]), MbDecode::Invalid);
    }

    #[test]
    fn unicode_wctype_and_case_folding_work() {
        assert!(iswalpha_cp('é' as u32));
        assert!(iswlower_cp('é' as u32));
        assert_eq!(towupper_cp('é' as u32), 'É' as u32);
        assert_eq!(towlower_cp('É' as u32), 'é' as u32);
        assert!(iswspace_cp(0x3000));
        assert!(iswblank_cp(0x2003));
        assert!(!iswprint_cp(0x07));
    }
}
