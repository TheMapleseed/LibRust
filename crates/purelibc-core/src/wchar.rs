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

/// Encodes Unicode codepoint `wc` into `out`, returning byte count.
/// When `utf8` is `false` (`"C"` locale), only `0..=0x7F` and byte-preserving
/// surrogates `0xDF80..=0xDFFF` map to a single byte; all others return `None`.
#[must_use]
pub fn wcrtomb_slice_locale(wc: u32, utf8: bool, out: &mut [u8; 4]) -> Option<usize> {
    if !utf8 {
        if wc < 0x80 {
            out[0] = wc as u8;
            return Some(1);
        }
        if (0xdf80..=0xdfff).contains(&wc) {
            out[0] = (wc - 0xdf00) as u8;
            return Some(1);
        }
        return None;
    }
    let ch = char::from_u32(wc)?;
    let s = ch.encode_utf8(out);
    Some(s.len())
}

/// Encodes Unicode codepoint `wc` as UTF-8 into `out`, returning byte count.
#[must_use]
pub fn wcrtomb_slice(wc: u32, out: &mut [u8; 4]) -> Option<usize> {
    wcrtomb_slice_locale(wc, true, out)
}

/// Decodes up to `bytes.len()` bytes according to active locale (`utf8 = true` for UTF-8,
/// `false` for POSIX `"C"` single-byte locale mapping `0x80..=0xFF` -> `0xDF80..=0xDFFF`).
pub fn mbrtowc_slice_locale(state: &mut mbstate_t, bytes: &[u8], utf8: bool) -> MbDecode {
    if !utf8 {
        if bytes.is_empty() {
            return MbDecode::Incomplete;
        }
        *state = mbstate_t::default();
        let b = bytes[0];
        if b == 0 {
            return MbDecode::Nul;
        }
        let cp = if b < 0x80 {
            u32::from(b)
        } else {
            0xdf00 | u32::from(b)
        };
        return MbDecode::Char(1, cp);
    }
    mbrtowc_slice(state, bytes)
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
/// Returns `(value, is_invalid_base, overflow, consumed)`.
pub fn parse_wide_int(src: &[wchar_t], base: c_int, signed: bool) -> (u64, bool, bool, size_t) {
    if base != 0 && !(2..=36).contains(&base) {
        return (0, true, false, 0);
    }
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
    let (val, _bad_base, ov, consumed) = parse_wide_int(src, base, true);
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

/// Returns display column width of Unicode scalar `cp` (`wcwidth(3)` semantics):
/// `0` for NUL and zero-width/combining marks, `-1` for non-printable controls,
/// `2` for East Asian Wide / Fullwidth / emoji blocks, and `1` otherwise.
#[must_use]
pub const fn wcwidth_cp(cp: u32) -> c_int {
    if cp == 0 {
        return 0;
    }
    if cp < 0x20 || (cp >= 0x7f && cp < 0xa0) {
        return -1;
    }
    // Common zero-width combining and format characters.
    if (cp >= 0x0300 && cp <= 0x036f)
        || (cp >= 0x0483 && cp <= 0x0489)
        || (cp >= 0x0591 && cp <= 0x05bd)
        || cp == 0x05bf
        || (cp >= 0x05c1 && cp <= 0x05c2)
        || (cp >= 0x05c4 && cp <= 0x05c5)
        || cp == 0x05c7
        || (cp >= 0x0610 && cp <= 0x061a)
        || (cp >= 0x064b && cp <= 0x065f)
        || cp == 0x0670
        || (cp >= 0x06d6 && cp <= 0x06dc)
        || (cp >= 0x06df && cp <= 0x06e4)
        || (cp >= 0x06e7 && cp <= 0x06e8)
        || (cp >= 0x06ea && cp <= 0x06ed)
        || cp == 0x0711
        || (cp >= 0x0730 && cp <= 0x074a)
        || (cp >= 0x07a6 && cp <= 0x07b0)
        || (cp >= 0x07eb && cp <= 0x07f3)
        || (cp >= 0x0900 && cp <= 0x0902)
        || cp == 0x093c
        || (cp >= 0x0941 && cp <= 0x0948)
        || cp == 0x094d
        || (cp >= 0x0951 && cp <= 0x0957)
        || (cp >= 0x0962 && cp <= 0x0963)
        || cp == 0x200b
        || cp == 0x200c
        || cp == 0x200d
        || (cp >= 0x202a && cp <= 0x202e)
        || (cp >= 0x2060 && cp <= 0x2064)
        || (cp >= 0x20d0 && cp <= 0x20ff)
        || (cp >= 0xfe00 && cp <= 0xfe0f)
        || (cp >= 0xfe20 && cp <= 0xfe2f)
        || cp == 0xfeff
        || (cp >= 0xe0100 && cp <= 0xe01ef)
    {
        return 0;
    }
    // East Asian Wide / Fullwidth / CJK / Hangul / Pictographs.
    if (cp >= 0x1100 && cp <= 0x115f)
        || cp == 0x231a
        || cp == 0x231b
        || (cp >= 0x2329 && cp <= 0x232a)
        || (cp >= 0x23e9 && cp <= 0x23ec)
        || cp == 0x23f0
        || cp == 0x23f3
        || (cp >= 0x25fd && cp <= 0x25fe)
        || (cp >= 0x2614 && cp <= 0x2615)
        || (cp >= 0x2648 && cp <= 0x2653)
        || cp == 0x267f
        || cp == 0x2693
        || cp == 0x26a1
        || (cp >= 0x26aa && cp <= 0x26ab)
        || (cp >= 0x26bd && cp <= 0x26be)
        || (cp >= 0x26c4 && cp <= 0x26c5)
        || cp == 0x26ce
        || cp == 0x26d4
        || cp == 0x26ea
        || (cp >= 0x26f2 && cp <= 0x26f3)
        || cp == 0x26f5
        || cp == 0x26fa
        || cp == 0x26fd
        || cp == 0x2705
        || (cp >= 0x270a && cp <= 0x270b)
        || cp == 0x2728
        || cp == 0x274c
        || cp == 0x274e
        || (cp >= 0x2753 && cp <= 0x2755)
        || cp == 0x2757
        || (cp >= 0x2795 && cp <= 0x2797)
        || cp == 0x27b0
        || cp == 0x27bf
        || (cp >= 0x2b1b && cp <= 0x2b1c)
        || cp == 0x2b50
        || cp == 0x2b55
        || (cp >= 0x2e80 && cp <= 0xa4cf && cp != 0x303f)
        || (cp >= 0xac00 && cp <= 0xd7a3)
        || (cp >= 0xf900 && cp <= 0xfaff)
        || (cp >= 0xfe10 && cp <= 0xfe19)
        || (cp >= 0xfe30 && cp <= 0xfe6f)
        || (cp >= 0xff01 && cp <= 0xff60)
        || (cp >= 0xffe0 && cp <= 0xffe6)
        || (cp >= 0x1f300 && cp <= 0x1f64f)
        || (cp >= 0x1f900 && cp <= 0x1f9ff)
        || (cp >= 0x20000 && cp <= 0x3fffd)
    {
        return 2;
    }
    1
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
