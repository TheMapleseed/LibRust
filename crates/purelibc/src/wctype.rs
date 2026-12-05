//! Wide character classification and case conversion (`<wctype.h>`).

use core::ffi::{c_char, c_int};

use purelibc_core::wchar::{
    iswalnum_cp, iswalpha_cp, iswblank_cp, iswcntrl_cp, iswctype_cp, iswdigit_cp, iswgraph_cp,
    iswlower_cp, iswprint_cp, iswpunct_cp, iswspace_cp, iswupper_cp, iswxdigit_cp, towlower_cp,
    towupper_cp, wctype_from_name,
};

use crate::ffi::cstr;
use crate::locale::{locale_is_utf8, locale_t};
use crate::types::{wctrans_t, wctype_t, wint_t};

const WCTRANS_TOLOWER_VAL: i32 = 1;
const WCTRANS_TOUPPER_VAL: i32 = 2;
static WCTRANS_TOLOWER: i32 = WCTRANS_TOLOWER_VAL;
static WCTRANS_TOUPPER: i32 = WCTRANS_TOUPPER_VAL;

#[inline]
fn allow_wide_prop(wc: wint_t) -> bool {
    wc < 0x80 || crate::locale::is_utf8_locale()
}

#[inline]
unsafe fn allow_wide_prop_l(wc: wint_t, loc: locale_t) -> bool {
    // SAFETY: `loc` is valid per caller contract.
    wc < 0x80 || unsafe { locale_is_utf8(loc) }
}

/// Alphanumeric test (`iswalnum`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswalnum(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswalnum_cp(wc))
}

/// Alphabetic test (`iswalpha`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswalpha(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswalpha_cp(wc))
}

/// Blank test (`iswblank`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswblank(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswblank_cp(wc))
}

/// Control character test (`iswcntrl`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswcntrl(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswcntrl_cp(wc))
}

/// Decimal digit test (`iswdigit`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswdigit(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswdigit_cp(wc))
}

/// Graphic printable character test (`iswgraph`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswgraph(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswgraph_cp(wc))
}

/// Lowercase test (`iswlower`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswlower(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswlower_cp(wc))
}

/// Printable character test (`iswprint`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswprint(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswprint_cp(wc))
}

/// Punctuation test (`iswpunct`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswpunct(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswpunct_cp(wc))
}

/// Whitespace test (`iswspace`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswspace(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswspace_cp(wc))
}

/// Uppercase test (`iswupper`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswupper(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswupper_cp(wc))
}

/// Hexadecimal digit test (`iswxdigit`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iswxdigit(wc: wint_t) -> c_int {
    c_int::from(allow_wide_prop(wc) && iswxdigit_cp(wc))
}

/// Converts wide character `wc` to lowercase (`towlower`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn towlower(wc: wint_t) -> wint_t {
    if allow_wide_prop(wc) {
        towlower_cp(wc)
    } else {
        wc
    }
}

/// Converts wide character `wc` to uppercase (`towupper`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn towupper(wc: wint_t) -> wint_t {
    if allow_wide_prop(wc) {
        towupper_cp(wc)
    } else {
        wc
    }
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
    c_int::from(allow_wide_prop(wc) && iswctype_cp(wc, desc))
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
        WCTRANS_TOLOWER_VAL => towlower(wc),
        WCTRANS_TOUPPER_VAL => towupper(wc),
        _ => wc,
    }
}

/// Locale-parameterized `iswalnum_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswalnum_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswalnum_cp(wc))
}

/// Locale-parameterized `iswalpha_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswalpha_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswalpha_cp(wc))
}

/// Locale-parameterized `iswblank_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswblank_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswblank_cp(wc))
}

/// Locale-parameterized `iswcntrl_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswcntrl_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswcntrl_cp(wc))
}

/// Locale-parameterized `iswdigit_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswdigit_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswdigit_cp(wc))
}

/// Locale-parameterized `iswgraph_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswgraph_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswgraph_cp(wc))
}

/// Locale-parameterized `iswlower_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswlower_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswlower_cp(wc))
}

/// Locale-parameterized `iswprint_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswprint_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswprint_cp(wc))
}

/// Locale-parameterized `iswpunct_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswpunct_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswpunct_cp(wc))
}

/// Locale-parameterized `iswspace_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswspace_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswspace_cp(wc))
}

/// Locale-parameterized `iswupper_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswupper_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswupper_cp(wc))
}

/// Locale-parameterized `iswxdigit_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswxdigit_l(wc: wint_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswxdigit_cp(wc))
}

/// Locale-parameterized `towlower_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn towlower_l(wc: wint_t, loc: locale_t) -> wint_t {
    // SAFETY: `loc` is valid per caller contract.
    if unsafe { allow_wide_prop_l(wc, loc) } {
        towlower_cp(wc)
    } else {
        wc
    }
}

/// Locale-parameterized `towupper_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn towupper_l(wc: wint_t, loc: locale_t) -> wint_t {
    // SAFETY: `loc` is valid per caller contract.
    if unsafe { allow_wide_prop_l(wc, loc) } {
        towupper_cp(wc)
    } else {
        wc
    }
}

/// Locale-parameterized `wctype_l`.
///
/// # Safety
///
/// `name` must be null or NUL-terminated; `loc` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wctype_l(name: *const c_char, _loc: locale_t) -> wctype_t {
    // SAFETY: forwarded to `wctype`.
    unsafe { wctype(name) }
}

/// Locale-parameterized `iswctype_l`.
///
/// # Safety
///
/// `loc` must be a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn iswctype_l(wc: wint_t, desc: wctype_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is valid per caller contract.
    c_int::from(unsafe { allow_wide_prop_l(wc, loc) } && iswctype_cp(wc, desc))
}

/// Locale-parameterized `wctrans_l`.
///
/// # Safety
///
/// `name` must be null or NUL-terminated; `loc` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wctrans_l(name: *const c_char, _loc: locale_t) -> wctrans_t {
    // SAFETY: forwarded to `wctrans`.
    unsafe { wctrans(name) }
}

/// Locale-parameterized `towctrans_l`.
///
/// # Safety
///
/// `desc` must be null or a valid `wctrans_t`; `loc` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn towctrans_l(wc: wint_t, desc: wctrans_t, loc: locale_t) -> wint_t {
    if desc.is_null() {
        return wc;
    }
    // SAFETY: `desc` points to static descriptor; `loc` is valid per caller contract.
    unsafe {
        match *desc {
            WCTRANS_TOLOWER_VAL => towlower_l(wc, loc),
            WCTRANS_TOUPPER_VAL => towupper_l(wc, loc),
            _ => wc,
        }
    }
}
