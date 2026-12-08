//! Unicode character conversions (`<uchar.h>`, C11 §7.28 and C23 `char8_t`).
//!
//! Layered on [`mbrtowc`] and [`wcrtomb`] exactly as glibc does, so every
//! conversion follows the charset of the current locale. `mbrtoc32` and
//! `c32rtomb` are those functions with their own internal states; the UTF-16
//! and UTF-8 variants keep the code units still to be delivered or collected in
//! the top bit of `mbstate_t::__count` and in `__value`, which the underlying
//! converters never use.

use core::ffi::c_char;
use core::ptr::null_mut;

use crate::errno::{EILSEQ, set_errno};
use crate::ffi::SyncCell;
use crate::types::{mbstate_t, size_t, wchar_t};
use crate::wchar::{mbrtowc, wcrtomb};

/// C11 `char16_t` (UTF-16 code unit).
#[allow(non_camel_case_types)]
pub type char16_t = u16;
/// C11 `char32_t` (UTF-32 scalar value).
#[allow(non_camel_case_types)]
pub type char32_t = u32;
/// C23 `char8_t`: one UTF-8 code unit.
#[allow(non_camel_case_types)]
pub type char8_t = u8;

static MBRTOC32_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static C32RTOMB_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static MBRTOC16_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static C16RTOMB_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static MBRTOC8_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static C8RTOMB_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});

/// Top bit of `__count`: code units are pending in `__value`.
const UNITS_PENDING: u32 = 0x8000_0000;

/// `(size_t)-3`: a code unit was delivered without consuming input.
const DELIVERED_PENDING: size_t = usize::MAX - 2;

fn units_pending(st: &mbstate_t) -> bool {
    st.__count as u32 & UNITS_PENDING != 0
}

fn set_units_pending(st: &mut mbstate_t, on: bool) {
    let count = st.__count as u32;
    st.__count = if on {
        count | UNITS_PENDING
    } else {
        count & !UNITS_PENDING
    } as i32;
}

/// `__value` viewed as glibc's `__wchb[4]` bytes.
fn value_bytes(st: &mbstate_t) -> [u8; 4] {
    st.__value.to_le_bytes()
}

fn set_value_bytes(st: &mut mbstate_t, bytes: [u8; 4]) {
    st.__value = u32::from_le_bytes(bytes);
}

/// Converts one multibyte character to `char32_t` (`mbrtoc32`): [`mbrtowc`]
/// with its own internal state.
///
/// # Safety
///
/// As for [`mbrtowc`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc32(
    pc32: *mut char32_t,
    s: *const c_char,
    n: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    let ps = if ps.is_null() {
        MBRTOC32_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: `char32_t` and `wchar_t` are both 32-bit; contracts as for `mbrtowc`.
    unsafe { mbrtowc(pc32.cast::<wchar_t>(), s, n, ps) }
}

/// Converts a `char32_t` to its multibyte form (`c32rtomb`): [`wcrtomb`] with
/// its own internal state.
///
/// # Safety
///
/// As for [`wcrtomb`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn c32rtomb(s: *mut c_char, c32: char32_t, ps: *mut mbstate_t) -> size_t {
    let ps = if ps.is_null() {
        C32RTOMB_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: contracts as for `wcrtomb`.
    unsafe { wcrtomb(s, c32 as wchar_t, ps) }
}

/// Converts one multibyte character to `char16_t` (`mbrtoc16`). A character
/// outside the BMP yields its high surrogate first; the next call delivers the
/// low surrogate without consuming input and returns `(size_t)-3`.
///
/// # Safety
///
/// `pc16` must be null or writable; `s` must be null or readable for `n` bytes
/// (or up to a NUL byte); `ps` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc16(
    pc16: *mut char16_t,
    s: *const c_char,
    n: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    let ps = if ps.is_null() {
        MBRTOC16_STATE.as_ptr()
    } else {
        ps
    };
    {
        // SAFETY: `ps` points to a valid `mbstate_t`.
        let st = unsafe { &mut *ps };
        // A pending low surrogate is delivered first, even for a null `s`.
        if units_pending(st) {
            set_units_pending(st, false);
            let low = st.__value as char16_t;
            st.__value = 0;
            if !pc16.is_null() {
                // SAFETY: `pc16` is non-null and writable.
                unsafe { *pc16 = low };
            }
            return DELIVERED_PENDING;
        }
    }
    let (pc16, s, n) = if s.is_null() {
        (null_mut(), c"".as_ptr(), 1)
    } else {
        (pc16, s, n)
    };
    let mut wc: wchar_t = 0;
    // SAFETY: `s` is readable per caller contract; `ps` is valid.
    let result = unsafe { mbrtowc(&mut wc, s, n, ps) };
    if result >= usize::MAX - 1 {
        return result;
    }
    #[allow(
        clippy::unnecessary_cast,
        reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
    )]
    let wc = wc as u32;
    let unit = if wc < 0x1_0000 {
        wc as char16_t
    } else {
        // SAFETY: `ps` points to a valid `mbstate_t`.
        let st = unsafe { &mut *ps };
        set_units_pending(st, true);
        st.__value = 0xdc00 + (wc & 0x3ff);
        (0xd7c0 + (wc >> 10)) as char16_t
    };
    if !pc16.is_null() {
        // SAFETY: `pc16` is non-null and writable.
        unsafe { *pc16 = unit };
    }
    result
}

/// Converts a `char16_t` to its multibyte form (`c16rtomb`). A high surrogate
/// is kept until its low surrogate arrives; an unpaired surrogate fails with
/// `EILSEQ` from the underlying conversion, as in glibc.
///
/// # Safety
///
/// As for [`wcrtomb`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn c16rtomb(s: *mut c_char, c16: char16_t, ps: *mut mbstate_t) -> size_t {
    let ps = if ps.is_null() {
        C16RTOMB_STATE.as_ptr()
    } else {
        ps
    };
    let mut wc = u32::from(c16);
    {
        // SAFETY: `ps` points to a valid `mbstate_t`.
        let st = unsafe { &mut *ps };
        if s.is_null() {
            set_units_pending(st, false);
            st.__value = 0;
            wc = 0;
        }
        if units_pending(st) {
            set_units_pending(st, false);
            let high = st.__value;
            wc = if (0xdc00..0xe000).contains(&wc) {
                0x1_0000 + ((high & 0x3ff) << 10) + (wc & 0x3ff)
            } else {
                // Not a low surrogate: converting the lone high surrogate fails.
                high
            };
            st.__value = 0;
        } else if (0xd800..0xdc00).contains(&wc) {
            set_units_pending(st, true);
            st.__value = wc;
            return 0;
        }
    }
    // SAFETY: contracts as for `wcrtomb`.
    unsafe { wcrtomb(s, wc as wchar_t, ps) }
}

/// Converts one multibyte character to UTF-8 code units, one per call (C23
/// `mbrtoc8`). The first call consumes the character and yields its first code
/// unit; later calls deliver the rest without consuming input and return
/// `(size_t)-3`.
///
/// # Safety
///
/// `pc8` must be null or writable; `s` must be null or readable for `n` bytes
/// (or up to a NUL byte); `ps` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc8(
    pc8: *mut char8_t,
    s: *const c_char,
    n: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    let ps = if ps.is_null() {
        MBRTOC8_STATE.as_ptr()
    } else {
        ps
    };
    {
        // SAFETY: `ps` points to a valid `mbstate_t`.
        let st = unsafe { &mut *ps };
        if units_pending(st) {
            // `__wchb[3]` indexes the next unit; units are stored in reverse.
            let mut b = value_bytes(st);
            let i = usize::from(b[3]).min(2);
            if !pc8.is_null() {
                // SAFETY: `pc8` is non-null and writable.
                unsafe { *pc8 = b[i] };
            }
            if i == 0 {
                set_units_pending(st, false);
                st.__value = 0;
            } else {
                b[3] -= 1;
                set_value_bytes(st, b);
            }
            return DELIVERED_PENDING;
        }
    }
    let (pc8, s, n) = if s.is_null() {
        (null_mut(), c"".as_ptr(), 1)
    } else {
        (pc8, s, n)
    };
    let mut wc: wchar_t = 0;
    // SAFETY: `s` is readable per caller contract; `ps` is valid.
    let mut result = unsafe { mbrtowc(&mut wc, s, n, ps) };
    #[allow(
        clippy::unnecessary_cast,
        reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
    )]
    let wc = wc as u32;
    if result <= n {
        let (first, rest): (u32, &[u32]) = match wc {
            0..=0x7f => (wc, &[]),
            0x80..=0x7ff => (0xc0 + ((wc >> 6) & 0x1f), &[0x80 + (wc & 0x3f)]),
            0x800..=0xffff => (
                0xe0 + ((wc >> 12) & 0x0f),
                &[0x80 + ((wc >> 6) & 0x3f), 0x80 + (wc & 0x3f)],
            ),
            _ => (
                0xf0 + ((wc >> 18) & 0x07),
                &[
                    0x80 + ((wc >> 12) & 0x3f),
                    0x80 + ((wc >> 6) & 0x3f),
                    0x80 + (wc & 0x3f),
                ],
            ),
        };
        if wc <= 0x10_ffff {
            if !pc8.is_null() {
                // SAFETY: `pc8` is non-null and writable.
                unsafe { *pc8 = first as char8_t };
            }
            if !rest.is_empty() {
                // SAFETY: `ps` points to a valid `mbstate_t`.
                let st = unsafe { &mut *ps };
                let mut b = [0u8; 4];
                for (k, &unit) in rest.iter().rev().enumerate() {
                    b[k] = unit as u8;
                }
                b[3] = (rest.len() - 1) as u8;
                set_value_bytes(st, b);
                set_units_pending(st, true);
            }
        }
    }
    if result == 0 && wc != 0 {
        // A second character of one multibyte sequence: no input was consumed.
        result = DELIVERED_PENDING;
    }
    result
}

/// Converts one UTF-8 code unit to multibyte form (C23 `c8rtomb`). Units of a
/// multi-unit character are collected in `*ps` (returning 0) until the
/// character is complete; invalid sequences fail with `EILSEQ`.
///
/// # Safety
///
/// As for [`wcrtomb`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn c8rtomb(s: *mut c_char, c8: char8_t, ps: *mut mbstate_t) -> size_t {
    let ps = if ps.is_null() {
        C8RTOMB_STATE.as_ptr()
    } else {
        ps
    };
    let c8 = if s.is_null() { 0 } else { c8 };
    let wc;
    {
        // SAFETY: `ps` points to a valid `mbstate_t`.
        let st = unsafe { &mut *ps };
        if !units_pending(st) {
            if (0x80..=0xc1).contains(&c8) || c8 >= 0xf5 {
                set_errno(EILSEQ);
                return usize::MAX;
            }
            if c8 >= 0xc2 {
                set_units_pending(st, true);
                set_value_bytes(st, [c8, 0, 0, 1]);
                return 0;
            }
            wc = u32::from(c8);
        } else {
            let mut b = value_bytes(st);
            let cu1 = b[0];
            if b[3] == 1 {
                if !(0x80..=0xbf).contains(&c8)
                    || (cu1 == 0xe0 && c8 < 0xa0)
                    || (cu1 == 0xed && c8 > 0x9f)
                    || (cu1 == 0xf0 && c8 < 0x90)
                    || (cu1 == 0xf4 && c8 > 0x8f)
                {
                    set_errno(EILSEQ);
                    return usize::MAX;
                }
                if cu1 >= 0xe0 {
                    b[1] = c8;
                    b[3] += 1;
                    set_value_bytes(st, b);
                    return 0;
                }
                wc = (u32::from(cu1 & 0x1f) << 6) + u32::from(c8 & 0x3f);
            } else {
                let cu2 = b[1];
                if !(0x80..=0xbf).contains(&c8) {
                    set_errno(EILSEQ);
                    return usize::MAX;
                }
                if b[3] == 2 && cu1 >= 0xf0 {
                    b[2] = c8;
                    b[3] += 1;
                    set_value_bytes(st, b);
                    return 0;
                }
                wc = if cu1 < 0xf0 {
                    (u32::from(cu1 & 0x0f) << 12)
                        + (u32::from(cu2 & 0x3f) << 6)
                        + u32::from(c8 & 0x3f)
                } else {
                    (u32::from(cu1 & 0x07) << 18)
                        + (u32::from(cu2 & 0x3f) << 12)
                        + (u32::from(b[2] & 0x3f) << 6)
                        + u32::from(c8 & 0x3f)
                };
            }
            set_units_pending(st, false);
            st.__value = 0;
        }
    }
    // SAFETY: contracts as for `wcrtomb`.
    unsafe { wcrtomb(s, wc as wchar_t, ps) }
}
