//! Unicode character conversions (`<uchar.h>`, C11 §7.28).
//!
//! `char16_t` maps to UTF-16 (surrogate pairs for codepoints above U+FFFF).
//! `char32_t` maps directly to Unicode scalar values (UTF-32).
//! Both conversion families delegate to the existing `mbrtowc`/`wcrtomb`
//! infrastructure which uses the current locale codeset (UTF-8 by default).

use core::ffi::c_char;

use crate::errno::{EILSEQ, set_errno};
use crate::ffi::SyncCell;
use crate::types::{mbstate_t, size_t};

// ─── Type aliases matching the C standard ────────────────────────────────────

/// C11 `char16_t` (UTF-16 code unit).
#[allow(non_camel_case_types)]
pub type char16_t = u16;
/// C11 `char32_t` (UTF-32 scalar value).
#[allow(non_camel_case_types)]
pub type char32_t = u32;

// ─── Default states for the stateless (ps = NULL) variants ───────────────────

static DEFAULT_MBRTOC16_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_C16RTOMB_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_MBRTOC32_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_C32RTOMB_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});

// ─── Shared UTF-8 → Unicode codepoint decoder ────────────────────────────────

/// Decodes one UTF-8 sequence from `bytes`, returning `(codepoint, consumed)`.
/// Returns `(0, 0)` for an empty slice, `(!0, 0)` for an incomplete sequence,
/// and `(!0, !0)` for an invalid byte.
fn decode_utf8(bytes: &[u8]) -> (u32, usize) {
    if bytes.is_empty() {
        return (0, 0);
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        return (u32::from(b0), 1);
    }
    let (cp_start, need) = if b0 >= 0xF0 {
        (u32::from(b0 & 0x07), 4)
    } else if b0 >= 0xE0 {
        (u32::from(b0 & 0x0F), 3)
    } else if b0 >= 0xC2 {
        (u32::from(b0 & 0x1F), 2)
    } else {
        // 0x80..=0xC1 — overlong or bare continuation
        return (!0, !0);
    };
    if bytes.len() < need {
        return (!0, 0); // incomplete
    }
    let mut cp = cp_start;
    for b in bytes.iter().take(need).skip(1) {
        if (*b & 0xC0) != 0x80 {
            return (!0, !0); // invalid continuation
        }
        cp = (cp << 6) | u32::from(b & 0x3F);
    }
    // Reject overlong encodings and surrogate halves.
    if (need == 2 && cp < 0x80)
        || (need == 3 && cp < 0x800)
        || (need == 4 && cp < 0x10000)
        || (0xD800..=0xDFFF).contains(&cp)
        || cp > 0x10FFFF
    {
        return (!0, !0);
    }
    (cp, need)
}

/// Encodes `cp` as UTF-8, writing into `buf`.  Returns the number of bytes
/// written or 0 on failure (invalid codepoint or buffer too small).
fn encode_utf8(buf: &mut [u8], cp: u32) -> usize {
    if cp < 0x80 {
        if buf.is_empty() { return 0; }
        buf[0] = cp as u8;
        1
    } else if cp < 0x800 {
        if buf.len() < 2 { return 0; }
        buf[0] = 0xC0 | (cp >> 6) as u8;
        buf[1] = 0x80 | (cp & 0x3F) as u8;
        2
    } else if cp < 0x10000 {
        if buf.len() < 3 { return 0; }
        buf[0] = 0xE0 | (cp >> 12) as u8;
        buf[1] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        buf[2] = 0x80 | (cp & 0x3F) as u8;
        3
    } else if cp <= 0x10FFFF {
        if buf.len() < 4 { return 0; }
        buf[0] = 0xF0 | (cp >> 18) as u8;
        buf[1] = 0x80 | ((cp >> 12) & 0x3F) as u8;
        buf[2] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        buf[3] = 0x80 | (cp & 0x3F) as u8;
        4
    } else {
        0
    }
}

// ─── mbrtoc32 ────────────────────────────────────────────────────────────────

/// Converts one multibyte character to `char32_t` (UTF-32 scalar value).
///
/// Uses an independent internal `mbstate_t` when `ps` is NULL, completely
/// separate from the state used by `mbrtowc` (required by POSIX).
///
/// # Safety
///
/// `pc32` must be null or point to a writable `char32_t`; `s` must be null or
/// readable for `n` bytes; `ps` must be null or point to a valid `mbstate_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc32(
    pc32: *mut char32_t,
    s: *const c_char,
    n: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_MBRTOC32_STATE.as_ptr()
    } else {
        ps
    };

    // Null `s` → reset state (stateless for UTF-8).
    if s.is_null() {
        // SAFETY: `state_ptr` is valid.
        unsafe { *state_ptr = mbstate_t { __count: 0, __value: 0 } };
        return 0;
    }

    if n == 0 {
        return !0 - 1; // (size_t)-2 — incomplete
    }

    // SAFETY: `s` is readable for `n` bytes per caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(s.cast::<u8>(), n) };

    // SAFETY: `state_ptr` is valid.
    let state = unsafe { &mut *state_ptr };

    // Use the stateful UTF-8 decoder shared with mbrtowc.
    match purelibc_core::wchar::mbrtowc_slice(state, bytes) {
        purelibc_core::wchar::MbDecode::Nul => {
            if !pc32.is_null() {
                // SAFETY: `pc32` is non-null and writable.
                unsafe { *pc32 = 0 };
            }
            0
        }
        purelibc_core::wchar::MbDecode::Char(consumed, cp) => {
            if !pc32.is_null() {
                // SAFETY: `pc32` is non-null and writable.
                unsafe { *pc32 = cp };
            }
            consumed
        }
        purelibc_core::wchar::MbDecode::Incomplete => {
            !0 - 1 // (size_t)-2
        }
        purelibc_core::wchar::MbDecode::Invalid => {
            set_errno(EILSEQ);
            !0 // (size_t)-1
        }
    }
}

// ─── c32rtomb ────────────────────────────────────────────────────────────────

/// Converts a `char32_t` scalar value to its multibyte representation.
///
/// # Safety
///
/// `s` must be null or writable for at least `MB_CUR_MAX` (4) bytes;
/// `ps` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn c32rtomb(s: *mut c_char, c32: char32_t, ps: *mut mbstate_t) -> size_t {
    let _state_ptr = if ps.is_null() {
        DEFAULT_C32RTOMB_STATE.as_ptr()
    } else {
        ps
    };

    if s.is_null() {
        // Reset state (stateless for UTF-8).
        return 1;
    }

    let cp = c32;
    if (0xD800..=0xDFFF).contains(&cp) || cp > 0x10FFFF {
        set_errno(EILSEQ);
        return !0;
    }

    let mut buf = [0u8; 4];
    let len = encode_utf8(&mut buf, cp);
    if len == 0 {
        set_errno(EILSEQ);
        return !0;
    }
    // SAFETY: `s` is writable for `len` bytes.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr().cast::<c_char>(), s, len) };
    len
}

// ─── mbrtoc16 ────────────────────────────────────────────────────────────────

/// Internal `mbstate_t` extension for tracking pending low surrogate.
///
/// We use `__value` to hold the pending low surrogate (UTF-16) when the input
/// codepoint was above U+FFFF and was split into a surrogate pair.  The first
/// call returns the high surrogate and stores the low surrogate; the second call
/// (with `s = NULL` or any input) returns the stored low surrogate.
///
/// Bit layout of `__value`:
/// * 0: no pending surrogate
/// * 0xDC00..=0xDFFF: pending low surrogate
const SURROGATE_MASK: u32 = 0xFFFF;

/// Converts one multibyte character to `char16_t` (UTF-16).  Codepoints above
/// U+FFFF produce two calls: the first returns the high surrogate and the second
/// returns the stored low surrogate.
///
/// # Safety
///
/// `pc16` must be null or point to a writable `char16_t`; `s` must be null or
/// readable for `n` bytes; `ps` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc16(
    pc16: *mut char16_t,
    s: *const c_char,
    n: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_MBRTOC16_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: `state_ptr` is valid.
    let state = unsafe { &mut *state_ptr };

    // If there is a pending low surrogate from the previous call, return it.
    if state.__value != 0 {
        let lo = (state.__value & SURROGATE_MASK) as char16_t;
        state.__value = 0;
        if !pc16.is_null() {
            // SAFETY: `pc16` is non-null and writable.
            unsafe { *pc16 = lo };
        }
        // Return (size_t)-3 to indicate that no input bytes were consumed.
        return !0 - 2; // (size_t)-3
    }

    // Null `s` → reset state.
    if s.is_null() {
        state.__value = 0;
        state.__count = 0;
        return 0;
    }

    // SAFETY: `s` is readable for `n` bytes per caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(s.cast::<u8>(), n) };
    let (cp, consumed) = decode_utf8(bytes);

    if consumed == 0 {
        return !0 - 1; // (size_t)-2 — incomplete
    }
    if consumed == !0 {
        set_errno(EILSEQ);
        return !0; // (size_t)-1
    }

    if cp <= 0xFFFF {
        // BMP codepoint: direct UTF-16 encoding.
        if !pc16.is_null() {
            // SAFETY: `pc16` is non-null.
            unsafe { *pc16 = cp as char16_t };
        }
        if cp == 0 { 0 } else { consumed }
    } else {
        // Supplementary codepoint: split into surrogate pair.
        let adjusted = cp - 0x10000;
        let hi = (0xD800 + (adjusted >> 10)) as char16_t;
        let lo = (0xDC00 + (adjusted & 0x3FF)) as char16_t;
        // Store the low surrogate for the next call.
        state.__value = u32::from(lo);
        if !pc16.is_null() {
            // SAFETY: `pc16` is non-null.
            unsafe { *pc16 = hi };
        }
        consumed
    }
}

// ─── c16rtomb ────────────────────────────────────────────────────────────────

/// Converts a `char16_t` (UTF-16 unit) to its multibyte representation.
/// High surrogates are buffered in `*ps`; the low surrogate completes the pair.
///
/// # Safety
///
/// `s` must be null or writable for at least 4 bytes; `ps` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn c16rtomb(s: *mut c_char, c16: char16_t, ps: *mut mbstate_t) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_C16RTOMB_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: `state_ptr` is valid.
    let state = unsafe { &mut *state_ptr };

    if s.is_null() {
        // Reset; return 1 to signal stateless reset completed.
        state.__value = 0;
        state.__count = 0;
        return 1;
    }

    let u = u32::from(c16);

    if (0xD800..=0xDBFF).contains(&u) {
        // High surrogate: if one is already pending, that's an error.
        if (0xD800..=0xDBFF).contains(&state.__value) {
            // Previous high surrogate + new high surrogate = EILSEQ.
            set_errno(EILSEQ);
            return !0;
        }
        // Store high surrogate and wait for the matching low surrogate.
        state.__value = u;
        return 0; // No bytes emitted yet; 0 is documented for this case.
    }

    let cp = if (0xDC00..=0xDFFF).contains(&u) {
        // Low surrogate: combine with stored high surrogate.
        let hi = state.__value;
        state.__value = 0;
        if !(0xD800..=0xDBFF).contains(&hi) {
            // Low surrogate without preceding high surrogate = EILSEQ.
            set_errno(EILSEQ);
            return !0;
        }
        0x10000 + ((hi - 0xD800) << 10) + (u - 0xDC00)
    } else {
        // BMP codepoint (not a surrogate).
        // If a high surrogate is pending and we receive a non-surrogate, that's EILSEQ.
        if (0xD800..=0xDBFF).contains(&state.__value) {
            set_errno(EILSEQ);
            return !0;
        }
        state.__value = 0;
        u
    };

    let mut buf = [0u8; 4];
    let len = encode_utf8(&mut buf, cp);
    if len == 0 {
        set_errno(EILSEQ);
        return !0;
    }
    // SAFETY: `s` is writable for `len` bytes.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr().cast::<c_char>(), s, len) };
    len
}
