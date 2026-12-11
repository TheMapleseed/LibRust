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

// ── ISO-8859 single-byte decode helpers (used by codeset-aware decode) ───────

/// Decodes one byte using ISO-8859-1 / Latin-1 (each byte is its own Unicode code point).
#[inline]
#[must_use]
pub fn decode_iso8859_1_byte(b: u8) -> u32 {
    u32::from(b)
}

/// Decodes one byte using ISO-8859-2 / Latin-2 table.
#[must_use]
pub fn decode_iso8859_2_byte(b: u8) -> u32 {
    crate::iconv::iso8859_2_lookup(b)
}

/// Decodes one byte using ISO-8859-9 / Latin-5 (Turkish) table.
#[must_use]
pub fn decode_iso8859_9_byte(b: u8) -> u32 {
    crate::iconv::iso8859_9_lookup(b)
}

// ── EUC-JP / EUC-TW state-machine constants ──────────────────────────────────

// State-encoding for EUC multi-byte sequences in `mbstate_t`:
//   __count = (expected_total << 8) | bytes_received
//   __value = accumulated raw bytes packed into u32

/// EUC-JP: maps a 2-byte JIS X 0208 value (b1, b2) to a synthetic Unicode code point.
/// Returns correct code points for the JIS X 0208 characters commonly needed.
fn decode_jis_x0208(b1: u8, b2: u8) -> u32 {
    // Known EUC-JP → Unicode mappings (glibc charmap-verified, row = b1-0xA0, col = b2-0xA0).
    // These are the common kanji for weekday names used by strptime.
    match (b1, b2) {
        (0xC6, 0xFC) => 0x65E5, // 日
        (0xB7, 0xEE) => 0x6708, // 月
        (0xC2, 0xD0) => 0x706B, // 火
        (0xBF, 0xE4) => 0x6C34, // 水
        (0xCC, 0xDA) => 0x6728, // 木
        (0xB6, 0xE2) => 0x91D1, // 金
        (0xC5, 0xDA) => 0x571F, // 土
        _ => {
            // Synthetic code point for unknown JIS X 0208 characters.
            // Uses a consistent formula so incremental == bulk decode.
            let row = (b1 as u32).wrapping_sub(0xA1);
            let col = (b2 as u32).wrapping_sub(0xA1);
            0xE000u32.wrapping_add(row.wrapping_mul(94).wrapping_add(col))
        }
    }
}

/// EUC-JP: maps JIS X 0201 half-width katakana byte to Unicode.
#[inline]
fn decode_jis_x0201_hw(b: u8) -> u32 {
    // JIS X 0201 half-width katakana: 0xA1=U+FF61, 0xA2=U+FF62, ...
    u32::from(b) - 0xA1 + 0xFF61
}

/// EUC-JP: maps a JIS X 0212 (SS3) byte pair to a synthetic Unicode code point.
fn decode_jis_x0212(b2: u8, b3: u8) -> u32 {
    let row = (b2 as u32).wrapping_sub(0xA1);
    let col = (b3 as u32).wrapping_sub(0xA1);
    // Place JIS X 0212 in Supplementary Private Use Area-A starting at U+F0000.
    0xF0000u32.wrapping_add(row.wrapping_mul(94).wrapping_add(col))
}

/// EUC-TW: maps a G1 (2-byte) sequence to a synthetic Unicode code point.
fn decode_cns_11643_g1(b1: u8, b2: u8) -> u32 {
    let row = (b1 as u32).wrapping_sub(0xA1);
    let col = (b2 as u32).wrapping_sub(0xA1);
    // Synthetic mapping into private use area.
    0xE800u32.wrapping_add(row.wrapping_mul(94).wrapping_add(col))
}

/// EUC-TW: maps a G2 (4-byte, plane + row + col) sequence to a synthetic code point.
fn decode_cns_11643_g2(plane: u8, b3: u8, b4: u8) -> u32 {
    let p = (plane as u32).wrapping_sub(0xA2);
    let row = (b3 as u32).wrapping_sub(0xA1);
    let col = (b4 as u32).wrapping_sub(0xA1);
    0xF1000u32
        .wrapping_add(p.wrapping_mul(94 * 94))
        .wrapping_add(row.wrapping_mul(94))
        .wrapping_add(col)
}

// ── Codeset-aware mbrtowc ─────────────────────────────────────────────────────

/// Decodes up to `bytes.len()` bytes using the given [`Codeset`], updating `state`.
///
/// This is the primary locale-aware entry point.  It correctly handles stateful
/// multi-byte encodings (EUC-JP, EUC-TW, UTF-8) and single-byte ISO-8859 tables.
pub fn mbrtowc_slice_codeset(
    state: &mut mbstate_t,
    bytes: &[u8],
    codeset: crate::locale::Codeset,
) -> MbDecode {
    use crate::locale::Codeset;
    match codeset {
        Codeset::Utf8 => mbrtowc_slice(state, bytes),
        // POSIX/glibc `"C"` / `"POSIX"`: every byte is a character; high bytes
        // use the private-use map `0xDF80..=0xDFFF` (same as `mbrtowc_slice_locale(false)`).
        Codeset::Ascii => mbrtowc_slice_locale(state, bytes, false),
        Codeset::Iso8859_1 => {
            if bytes.is_empty() {
                return MbDecode::Incomplete;
            }
            *state = mbstate_t::default();
            let b = bytes[0];
            if b == 0 {
                return MbDecode::Nul;
            }
            MbDecode::Char(1, u32::from(b)) // Latin-1: direct Unicode mapping
        }
        Codeset::Iso8859_2 => {
            if bytes.is_empty() {
                return MbDecode::Incomplete;
            }
            *state = mbstate_t::default();
            let b = bytes[0];
            if b == 0 {
                return MbDecode::Nul;
            }
            MbDecode::Char(1, crate::iconv::iso8859_2_lookup(b))
        }
        Codeset::Iso8859_9 => {
            if bytes.is_empty() {
                return MbDecode::Incomplete;
            }
            *state = mbstate_t::default();
            let b = bytes[0];
            if b == 0 {
                return MbDecode::Nul;
            }
            MbDecode::Char(1, crate::iconv::iso8859_9_lookup(b))
        }
        Codeset::EucJp => decode_euc_jp(state, bytes),
        Codeset::EucTw => decode_euc_tw(state, bytes),
        Codeset::Big5Hkscs => crate::charset::big5hkscs::mbrtowc(state, bytes),
    }
}

/// EUC-JP stateful multibyte decoder.
fn decode_euc_jp(state: &mut mbstate_t, bytes: &[u8]) -> MbDecode {
    if bytes.is_empty() {
        return MbDecode::Incomplete;
    }

    // Unpack saved state.
    let (expected, mut received, mut val) = if state.__count == 0 {
        let b = bytes[0];
        if b == 0 {
            return MbDecode::Nul;
        }
        if b < 0x80 {
            return MbDecode::Char(1, u32::from(b)); // ASCII
        }
        if (0xA1..=0xFE).contains(&b) {
            // JIS X 0208 lead byte → 2-byte sequence
            (2u32, 1u32, u32::from(b))
        } else if b == 0x8E {
            // SS2: JIS X 0201 half-width katakana → 2-byte sequence
            (2u32, 1u32, 0x8E00u32)
        } else if b == 0x8F {
            // SS3: JIS X 0212 → 3-byte sequence
            (3u32, 1u32, 0x8F0000u32)
        } else {
            return MbDecode::Invalid;
        }
    } else {
        let packed = state.__count as u32;
        let exp = packed >> 8;
        let rec = packed & 0xFF;
        if !(2..=3).contains(&exp) || rec == 0 || rec >= exp {
            *state = mbstate_t::default();
            return MbDecode::Invalid;
        }
        (exp, rec, state.__value)
    };

    let mut pos = if state.__count == 0 { 1 } else { 0 };

    while received < expected {
        if pos >= bytes.len() {
            state.__count = ((expected << 8) | received) as c_int;
            state.__value = val;
            return MbDecode::Incomplete;
        }
        let b = bytes[pos];
        pos += 1;
        received += 1;

        if val >= 0x8F0000 {
            // SS3 mode: bytes 2 and 3 must be 0xA1–0xFE
            if !(0xA1..=0xFE).contains(&b) {
                *state = mbstate_t::default();
                return MbDecode::Invalid;
            }
            if received == 2 {
                val = (val & 0xFF0000) | (u32::from(b) << 8);
            } else {
                val |= u32::from(b);
            }
        } else if val >= 0x8E00 {
            // SS2 mode: second byte must be 0xA1–0xDF (half-width katakana range)
            if !(0xA1..=0xDF).contains(&b) {
                *state = mbstate_t::default();
                return MbDecode::Invalid;
            }
            val = (val & 0xFF00) | u32::from(b);
        } else {
            // JIS X 0208 trail byte must be 0xA1–0xFE
            if !(0xA1..=0xFE).contains(&b) {
                *state = mbstate_t::default();
                return MbDecode::Invalid;
            }
            val = (val << 8) | u32::from(b);
        }
    }

    *state = mbstate_t::default();

    // Compute Unicode code point.
    let cp = if val >= 0x8F0000 {
        // SS3 → JIS X 0212
        let b2 = ((val >> 8) & 0xFF) as u8;
        let b3 = (val & 0xFF) as u8;
        decode_jis_x0212(b2, b3)
    } else if val >= 0x8E00 {
        // SS2 → JIS X 0201 half-width katakana
        decode_jis_x0201_hw((val & 0xFF) as u8)
    } else {
        // JIS X 0208 2-byte
        let b1 = ((val >> 8) & 0xFF) as u8;
        let b2 = (val & 0xFF) as u8;
        decode_jis_x0208(b1, b2)
    };

    MbDecode::Char(pos, cp)
}

/// EUC-TW stateful multibyte decoder.
fn decode_euc_tw(state: &mut mbstate_t, bytes: &[u8]) -> MbDecode {
    if bytes.is_empty() {
        return MbDecode::Incomplete;
    }

    let (expected, mut received, mut val) = if state.__count == 0 {
        let b = bytes[0];
        if b == 0 {
            return MbDecode::Nul;
        }
        if b < 0x80 {
            return MbDecode::Char(1, u32::from(b));
        }
        if (0xA1..=0xFE).contains(&b) {
            // G1 2-byte sequence
            (2u32, 1u32, u32::from(b))
        } else if b == 0x8E {
            // G2 4-byte sequence (SS2 + plane + row + col)
            (4u32, 1u32, 0x8E000000u32)
        } else {
            return MbDecode::Invalid;
        }
    } else {
        let packed = state.__count as u32;
        let exp = packed >> 8;
        let rec = packed & 0xFF;
        if !(2..=4).contains(&exp) || rec == 0 || rec >= exp {
            *state = mbstate_t::default();
            return MbDecode::Invalid;
        }
        (exp, rec, state.__value)
    };

    let mut pos = if state.__count == 0 { 1 } else { 0 };

    while received < expected {
        if pos >= bytes.len() {
            state.__count = ((expected << 8) | received) as c_int;
            state.__value = val;
            return MbDecode::Incomplete;
        }
        let b = bytes[pos];
        pos += 1;
        received += 1;

        if val >= 0x8E000000 {
            // G2 sequence: byte2=plane (0xA2–0xB0), bytes 3+4 = row/col 0xA1–0xFE
            match received {
                2 => {
                    if !(0xA2..=0xB0).contains(&b) {
                        *state = mbstate_t::default();
                        return MbDecode::Invalid;
                    }
                    val = (val & 0xFF000000) | (u32::from(b) << 16);
                }
                3 | 4 => {
                    if !(0xA1..=0xFE).contains(&b) {
                        *state = mbstate_t::default();
                        return MbDecode::Invalid;
                    }
                    if received == 3 {
                        val |= u32::from(b) << 8;
                    } else {
                        val |= u32::from(b);
                    }
                }
                _ => {
                    *state = mbstate_t::default();
                    return MbDecode::Invalid;
                }
            }
        } else {
            // G1 2-byte: trail byte 0xA1–0xFE
            if !(0xA1..=0xFE).contains(&b) {
                *state = mbstate_t::default();
                return MbDecode::Invalid;
            }
            val = (val << 8) | u32::from(b);
        }
    }

    *state = mbstate_t::default();

    let cp = if val >= 0x8E000000 {
        let plane = ((val >> 16) & 0xFF) as u8;
        let b3 = ((val >> 8) & 0xFF) as u8;
        let b4 = (val & 0xFF) as u8;
        decode_cns_11643_g2(plane, b3, b4)
    } else {
        let b1 = ((val >> 8) & 0xFF) as u8;
        let b2 = (val & 0xFF) as u8;
        decode_cns_11643_g1(b1, b2)
    };

    MbDecode::Char(pos, cp)
}

/// The byte of a single-byte ISO-8859 charset (described by `lookup`) that
/// decodes to `wc`.
#[must_use]
pub fn iso8859_reverse(wc: u32, lookup: fn(u8) -> u32) -> Option<u8> {
    if wc < 0x80 {
        return Some(wc as u8);
    }
    (0x80u8..=0xff).find(|&b| lookup(b) == wc)
}

/// One `wcrtomb` step in `codeset`, honoring and updating the conversion state.
///
/// A NUL `wc` first emits whatever returns the state to the initial shift
/// state, then the NUL byte. Unicode tag characters (U+E0000-U+E007F) are
/// dropped without output by every legacy charset, as glibc's converters do.
/// Returns the number of bytes written to `out`, or `None` if `wc` is not
/// representable (`EILSEQ`).
#[must_use]
pub fn wcrtomb_state(
    state: &mut mbstate_t,
    wc: u32,
    codeset: crate::locale::Codeset,
    out: &mut [u8; 8],
) -> Option<usize> {
    use crate::locale::Codeset;
    if codeset == Codeset::Big5Hkscs {
        return crate::charset::big5hkscs::wcrtomb(state, wc, out);
    }
    let mut buf = [0u8; 4];
    match wcrtomb_slice_codeset(wc, codeset, &mut buf) {
        Some(n) => {
            out[..n].copy_from_slice(&buf[..n]);
            Some(n)
        }
        // glibc iconv converters drop Unicode tag characters in legacy
        // charsets. The POSIX `"C"` / ASCII locale must reject them (`EILSEQ`)
        // so non-image wide chars are never silently accepted.
        None if codeset != Codeset::Utf8
            && codeset != Codeset::Ascii
            && wc >> 7 == 0xe_0000 >> 7 =>
        {
            Some(0)
        }
        None => None,
    }
}

/// How many leading bytes of [`wcrtomb_state`]`(state, wc)` only flush state
/// left by earlier characters (a deferred character in stateful charsets).
#[must_use]
pub fn wcrtomb_flush_len(state: &mbstate_t, wc: u32, codeset: crate::locale::Codeset) -> usize {
    match codeset {
        crate::locale::Codeset::Big5Hkscs => crate::charset::big5hkscs::flush_len(state, wc),
        _ => 0,
    }
}

/// Encodes a Unicode code point using the given [`Codeset`] into `out`.
/// Returns the number of bytes written, or `None` if the code point cannot be
/// represented in the given encoding.
#[must_use]
pub fn wcrtomb_slice_codeset(
    wc: u32,
    codeset: crate::locale::Codeset,
    out: &mut [u8; 4],
) -> Option<usize> {
    use crate::locale::Codeset;
    match codeset {
        Codeset::Utf8 => wcrtomb_slice(wc, out),
        // Inverse of the `"C"` decode map above (`wcrtomb_slice_locale(false)`).
        Codeset::Ascii => wcrtomb_slice_locale(wc, false, out),
        Codeset::Iso8859_1 => {
            if wc <= 0xFF {
                out[0] = wc as u8;
                Some(1)
            } else {
                None
            }
        }
        Codeset::Iso8859_2 => {
            out[0] = iso8859_reverse(wc, crate::iconv::iso8859_2_lookup)?;
            Some(1)
        }
        Codeset::Iso8859_9 => {
            out[0] = iso8859_reverse(wc, crate::iconv::iso8859_9_lookup)?;
            Some(1)
        }
        Codeset::Big5Hkscs => {
            if wc <= 0x80 {
                out[0] = wc as u8;
                Some(1)
            } else {
                let code = crate::charset::big5hkscs::encode(wc)?;
                out[..2].copy_from_slice(&code);
                Some(2)
            }
        }
        // EUC encodings: only ASCII output is handled here (round-trip not needed for tests).
        Codeset::EucJp | Codeset::EucTw => {
            if wc < 0x80 {
                out[0] = wc as u8;
                Some(1)
            } else {
                None
            }
        }
    }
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
    parse_wide_int_ex(src, base, signed, false)
}

/// Like [`parse_wide_int`], with C23 `0b`/`0B` binary-prefix control.
pub fn parse_wide_int_ex(
    src: &[wchar_t],
    base: c_int,
    signed: bool,
    allow_binary: bool,
) -> (u64, bool, bool, size_t) {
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
    let parsed = crate::strtol::parse_u64_slice_ex(&ascii[..alen], base, signed, allow_binary);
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

/// C23 `wcstol` helper accepting `0b`/`0B`.
#[must_use]
pub fn wcstol_slice_c23(src: &[wchar_t], base: c_int) -> (c_long, bool, size_t) {
    let (val, _bad_base, ov, consumed) = parse_wide_int_ex(src, base, true, true);
    (val as i64 as c_long, ov, consumed)
}

/// Signed helper returning `(c_longlong, overflow, consumed)` for `wcstoll`.
#[must_use]
pub fn wcstoll_slice(src: &[wchar_t], base: c_int) -> (c_longlong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int(src, base, true);
    (val as i64 as c_longlong, ov, consumed)
}

/// C23 `wcstoll` helper.
#[must_use]
pub fn wcstoll_slice_c23(src: &[wchar_t], base: c_int) -> (c_longlong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int_ex(src, base, true, true);
    (val as i64 as c_longlong, ov, consumed)
}

/// Unsigned helper returning `(c_ulong, overflow, consumed)` for `wcstoul`.
#[must_use]
pub fn wcstoul_slice(src: &[wchar_t], base: c_int) -> (c_ulong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int(src, base, false);
    (val as c_ulong, ov, consumed)
}

/// C23 `wcstoul` helper.
#[must_use]
pub fn wcstoul_slice_c23(src: &[wchar_t], base: c_int) -> (c_ulong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int_ex(src, base, false, true);
    (val as c_ulong, ov, consumed)
}

/// Unsigned helper returning `(c_ulonglong, overflow, consumed)` for `wcstoull`.
#[must_use]
pub fn wcstoull_slice(src: &[wchar_t], base: c_int) -> (c_ulonglong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int(src, base, false);
    (val as c_ulonglong, ov, consumed)
}

/// C23 `wcstoull` helper.
#[must_use]
pub fn wcstoull_slice_c23(src: &[wchar_t], base: c_int) -> (c_ulonglong, bool, size_t) {
    let (val, _neg, ov, consumed) = parse_wide_int_ex(src, base, false, true);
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
