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
        if buf.is_empty() {
            return 0;
        }
        buf[0] = cp as u8;
        1
    } else if cp < 0x800 {
        if buf.len() < 2 {
            return 0;
        }
        buf[0] = 0xC0 | (cp >> 6) as u8;
        buf[1] = 0x80 | (cp & 0x3F) as u8;
        2
    } else if cp < 0x10000 {
        if buf.len() < 3 {
            return 0;
        }
        buf[0] = 0xE0 | (cp >> 12) as u8;
        buf[1] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        buf[2] = 0x80 | (cp & 0x3F) as u8;
        3
    } else if cp <= 0x10FFFF {
        if buf.len() < 4 {
            return 0;
        }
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
        unsafe {
            *state_ptr = mbstate_t {
                __count: 0,
                __value: 0,
            }
        };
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

// ─── mbrtoc8 / c8rtomb (C23 char8_t = UTF-8 code unit) ──────────────────────

/// C23 `char8_t`: one UTF-8 code unit.
#[allow(non_camel_case_types)]
pub type char8_t = u8;

static DEFAULT_MBRTOC8_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_C8RTOMB_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});

/// `mbrtoc8` state layout in `__count`: low bits hold how many bytes are held in
/// `__value`; `MB8_OUT_FLAG` is set when those bytes are pending output code units
/// (clear: partial input bytes of an incomplete character).
const MB8_COUNT_MASK: u32 = 0xFF;
const MB8_OUT_FLAG: u32 = 0x100;

/// Whether `b` is a legal second byte after `lead` (RFC 3629 table: rejects
/// overlong forms, surrogates, and code points above U+10FFFF).
fn utf8_second_byte_ok(lead: u32, b: u32) -> bool {
    match lead {
        0xE0 => (0xA0..=0xBF).contains(&b),
        0xED => (0x80..=0x9F).contains(&b),
        0xF0 => (0x90..=0xBF).contains(&b),
        0xF4 => (0x80..=0x8F).contains(&b),
        _ => (0x80..=0xBF).contains(&b),
    }
}

/// Length of a UTF-8 sequence from its lead byte, or `0` if `lead` cannot start one.
fn utf8_seq_len(lead: u32) -> usize {
    match lead {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

/// Converts one multibyte character to a single `char8_t` per call (C23 `mbrtoc8`).
///
/// A character whose UTF-8 encoding is longer than one byte is consumed in
/// full by the first call, which stores its first code unit; the remaining code
/// units are returned by subsequent calls, which consume no input and return
/// `(size_t)-3`.
///
/// # Safety
///
/// `pc8` must be null or point to a writable `char8_t`; `s` must be null or
/// readable for `n` bytes; `ps` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc8(
    pc8: *mut char8_t,
    s: *const c_char,
    n: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_MBRTOC8_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: `state_ptr` is valid.
    let state = unsafe { &mut *state_ptr };

    let raw = state.__count as u32;
    let held = (raw & MB8_COUNT_MASK) as usize;
    let out_mode = raw & MB8_OUT_FLAG != 0;

    // Emit the next pending code unit of a previously consumed character.
    if out_mode && held > 0 {
        let unit = (state.__value & 0xFF) as u8;
        state.__value >>= 8;
        let left = held - 1;
        state.__count = if left == 0 {
            0
        } else {
            (MB8_OUT_FLAG | left as u32) as _
        };
        if !pc8.is_null() {
            // SAFETY: `pc8` is non-null and writable.
            unsafe { *pc8 = unit };
        }
        return !0 - 2; // (size_t)-3: no input consumed
    }

    if s.is_null() {
        state.__value = 0;
        state.__count = 0;
        return 0;
    }

    // Partial input from earlier calls (input mode) is prepended to the new bytes.
    let prefix_len = if out_mode { 0 } else { held };
    let new_take = n.min(4);
    // SAFETY: `s` is readable for `n` bytes per caller contract.
    let new_bytes = unsafe { core::slice::from_raw_parts(s.cast::<u8>(), new_take) };
    let mut combined = [0u8; 8];
    for (i, slot) in combined.iter_mut().enumerate().take(prefix_len) {
        *slot = ((state.__value >> (8 * i)) & 0xFF) as u8;
    }
    combined[prefix_len..prefix_len + new_take].copy_from_slice(new_bytes);
    let total = prefix_len + new_take;

    let (cp, consumed) = decode_utf8(&combined[..total]);

    if consumed == 0 {
        // Incomplete: keep every byte of the input (C requires -2 with all n consumed).
        let keep = prefix_len + n;
        if keep > 4 {
            state.__value = 0;
            state.__count = 0;
            set_errno(EILSEQ);
            return !0;
        }
        let mut packed = 0u32;
        // SAFETY: `s` is readable for `n` bytes per caller contract.
        let all = unsafe { core::slice::from_raw_parts(s.cast::<u8>(), n) };
        for i in 0..keep {
            let b = if i < prefix_len {
                combined[i]
            } else {
                all[i - prefix_len]
            };
            packed |= u32::from(b) << (8 * i);
        }
        state.__value = packed;
        state.__count = keep as _;
        return !0 - 1; // (size_t)-2: incomplete
    }
    if consumed == !0 || consumed < prefix_len {
        state.__value = 0;
        state.__count = 0;
        set_errno(EILSEQ);
        return !0;
    }

    let mut buf = [0u8; 4];
    let len = encode_utf8(&mut buf, cp);
    if !pc8.is_null() {
        // SAFETY: `pc8` is non-null and writable.
        unsafe { *pc8 = buf[0] };
    }
    // Keep code units 1..len for subsequent calls, packed one byte each.
    let mut packed = 0u32;
    for (i, &b) in buf.iter().enumerate().take(len).skip(1) {
        packed |= u32::from(b) << (8 * (i - 1));
    }
    let pending = len - 1;
    state.__value = packed;
    state.__count = if pending == 0 {
        0
    } else {
        (MB8_OUT_FLAG | pending as u32) as _
    };

    // Bytes consumed from the caller's input (excluding the buffered prefix).
    let new_consumed = consumed - prefix_len;
    if cp == 0 { 0 } else { new_consumed }
}

/// Converts one `char8_t` (UTF-8 code unit) to its multibyte form (C23 `c8rtomb`).
///
/// Bytes of a multi-byte character are buffered in `*ps` until the sequence is
/// complete; the call that completes it writes the whole character to `s`.
/// Incomplete calls return `0` and write nothing.
///
/// # Safety
///
/// `s` must be null or writable for at least 4 bytes; `ps` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn c8rtomb(s: *mut c_char, c8: char8_t, ps: *mut mbstate_t) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_C8RTOMB_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: `state_ptr` is valid.
    let state = unsafe { &mut *state_ptr };

    // C23 7.28.3.3: a null `s` is equivalent to converting the NUL code unit into
    // an internal buffer, so the state is advanced (and may be rejected) exactly
    // as for `c8rtomb(buf, u8'\0', ps)`.
    let mut scratch = [0 as c_char; 4];
    let (s, unit) = if s.is_null() {
        (scratch.as_mut_ptr(), 0u32)
    } else {
        (s, u32::from(c8))
    };
    let collected = state.__count as usize;

    if collected == 0 {
        if unit < 0x80 {
            // SAFETY: `s` is writable for at least one byte.
            unsafe { *s = unit as u8 as c_char };
            return 1;
        }
        if utf8_seq_len(unit) == 0 {
            set_errno(EILSEQ);
            return !0;
        }
        state.__value = unit;
        state.__count = 1;
        return 0;
    }

    // Continuation byte required inside a multi-byte sequence; the second byte
    // additionally has a lead-dependent range (overlong / surrogate rejection).
    let lead_now = state.__value & 0xFF;
    let continuation_ok = if collected == 1 {
        utf8_second_byte_ok(lead_now, unit)
    } else {
        (0x80..=0xBF).contains(&unit)
    };
    if !continuation_ok {
        state.__value = 0;
        state.__count = 0;
        set_errno(EILSEQ);
        return !0;
    }
    state.__value |= unit << (8 * collected);
    let collected = collected + 1;
    state.__count = collected as _;

    let lead = state.__value & 0xFF;
    let expected = utf8_seq_len(lead);
    if collected < expected {
        return 0;
    }

    let mut buf = [0u8; 4];
    for (i, slot) in buf.iter_mut().enumerate().take(expected) {
        *slot = ((state.__value >> (8 * i)) & 0xFF) as u8;
    }
    state.__value = 0;
    state.__count = 0;
    let (_, consumed) = decode_utf8(&buf[..expected]);
    if consumed != expected {
        set_errno(EILSEQ);
        return !0;
    }
    for (i, &b) in buf.iter().enumerate().take(expected) {
        // SAFETY: `s` is writable for at least 4 bytes per caller contract.
        unsafe { *s.add(i) = b as c_char };
    }
    expected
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
