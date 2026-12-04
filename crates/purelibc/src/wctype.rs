//! Wide character classification and case conversion (`<wctype.h>`).

use core::ffi::{c_char, c_int};

use purelibc_core::wchar::{
    iswalnum_cp, iswalpha_cp, iswblank_cp, iswcntrl_cp, iswctype_cp, iswdigit_cp, iswgraph_cp,
    iswlower_cp, iswprint_cp, iswpunct_cp, iswspace_cp, iswupper_cp, iswxdigit_cp, towlower_cp,
    towupper_cp, wctype_from_name,
};

use crate::ffi::cstr;
use crate::types::{wctrans_t, wctype_t, wint_t};

const WCTRANS_TOLOWER_VAL: i32 = 1;
const WCTRANS_TOUPPER_VAL: i32 = 2;
static WCTRANS_TOLOWER: i32 = WCTRANS_TOLOWER_VAL;
static WCTRANS_TOUPPER: i32 = WCTRANS_TOUPPER_VAL;

/// Alphanumeric test (`iswalnum`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswalnum(wc: wint_t) -> c_int {
    c_int::from(iswalnum_cp(wc))
}

/// Alphabetic test (`iswalpha`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswalpha(wc: wint_t) -> c_int {
    c_int::from(iswalpha_cp(wc))
}

/// Blank test (`iswblank`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswblank(wc: wint_t) -> c_int {
    c_int::from(iswblank_cp(wc))
}

/// Control character test (`iswcntrl`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswcntrl(wc: wint_t) -> c_int {
    c_int::from(iswcntrl_cp(wc))
}

/// Decimal digit test (`iswdigit`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswdigit(wc: wint_t) -> c_int {
    c_int::from(iswdigit_cp(wc))
}

/// Graphic printable character test (`iswgraph`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswgraph(wc: wint_t) -> c_int {
    c_int::from(iswgraph_cp(wc))
}

/// Lowercase test (`iswlower`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswlower(wc: wint_t) -> c_int {
    c_int::from(iswlower_cp(wc))
}

/// Printable character test (`iswprint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswprint(wc: wint_t) -> c_int {
    c_int::from(iswprint_cp(wc))
}

/// Punctuation test (`iswpunct`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswpunct(wc: wint_t) -> c_int {
    c_int::from(iswpunct_cp(wc))
}

/// Whitespace test (`iswspace`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswspace(wc: wint_t) -> c_int {
    c_int::from(iswspace_cp(wc))
}

/// Uppercase test (`iswupper`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswupper(wc: wint_t) -> c_int {
    c_int::from(iswupper_cp(wc))
}

/// Hexadecimal digit test (`iswxdigit`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswxdigit(wc: wint_t) -> c_int {
    c_int::from(iswxdigit_cp(wc))
}

/// Converts wide character `wc` to lowercase (`towlower`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn towlower(wc: wint_t) -> wint_t {
    towlower_cp(wc)
}

/// Converts wide character `wc` to uppercase (`towupper`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn towupper(wc: wint_t) -> wint_t {
    towupper_cp(wc)
}

/// Resolves property name to a `wctype_t` descriptor (`wctype`).
///
/// # Safety
///
/// `name` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wctype(name: *const c_char) -> wctype_t {
    // SAFETY: `name` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(name) }) else {
        return 0;
    };
    wctype_from_name(bytes)
}

/// Tests wide character against property descriptor `desc` (`iswctype`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswctype(wc: wint_t, desc: wctype_t) -> c_int {
    c_int::from(iswctype_cp(wc, desc))
}

/// Resolves case transformation name (`"tolower"` / `"toupper"`) to `wctrans_t` (`wctrans`).
///
/// # Safety
///
/// `charclass` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wctrans(charclass: *const c_char) -> wctrans_t {
    // SAFETY: `charclass` is null or NUL-terminated per caller contract.
    match unsafe { cstr(charclass) } {
        Some(b"tolower") => &raw const WCTRANS_TOLOWER,
        Some(b"toupper") => &raw const WCTRANS_TOUPPER,
        _ => core::ptr::null(),
    }
}

/// Applies case transformation `desc` to `wc` (`towctrans`).
///
/// # Safety
///
/// `desc` must be null or a descriptor returned by [`wctrans`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn towctrans(wc: wint_t, desc: wctrans_t) -> wint_t {
    if desc.is_null() {
        return wc;
    }
    // SAFETY: `desc` points to one of our static descriptor constants per caller contract.
    match unsafe { *desc } {
        WCTRANS_TOLOWER_VAL => towlower_cp(wc),
        WCTRANS_TOUPPER_VAL => towupper_cp(wc),
        _ => wc,
    }
}
