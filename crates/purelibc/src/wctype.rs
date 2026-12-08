//! Wide character classification and case conversion (`<wctype.h>`).

use core::ffi::{c_char, c_int};
use core::ptr::{null, null_mut};

use purelibc_core::locfile::LocFile;
use purelibc_core::wchar::{
    iswalnum_cp, iswalpha_cp, iswblank_cp, iswcntrl_cp, iswctype_cp, iswdigit_cp, iswgraph_cp,
    iswlower_cp, iswprint_cp, iswpunct_cp, iswspace_cp, iswupper_cp, iswxdigit_cp, towlower_cp,
    towupper_cp, wctype_from_name,
};

use crate::errno::{ENOMEM, set_errno};
use crate::ffi::cstr;
use crate::locale::{LC_CTYPE, LocaleObject, locale_is_utf8, locale_t, object_of};
use crate::malloc::malloc;
use crate::sync::SpinLock;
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

/// A character map of a loaded `LC_CTYPE` file (`to_inpunct`, `to_outpunct`, ...)
/// handed out by `wctrans`. Nodes are never freed, so descriptors stay valid for
/// the life of the process, like glibc's pointers into locale data.
#[repr(C)]
struct LocaleMap {
    /// First field, so a descriptor reads as `WCTRANS_LOCALE_VAL` through `*const i32`.
    tag: i32,
    file: LocFile,
    item: usize,
    next: *mut LocaleMap,
}

const WCTRANS_LOCALE_VAL: i32 = 3;

struct LocaleMaps(*mut LocaleMap);

// SAFETY: the list only links leaked, immutable nodes and is accessed under its lock.
unsafe impl Send for LocaleMaps {}

static LOCALE_MAPS: SpinLock<LocaleMaps> = SpinLock::new(LocaleMaps(null_mut()));

/// `wctrans` in `loc`: the case maps are built in; any other map is looked up
/// by name in the locale's `LC_CTYPE` data.
fn wctrans_in(name: &[u8], loc: &LocaleObject) -> wctrans_t {
    match name {
        b"tolower" => return &raw const WCTRANS_TOLOWER,
        b"toupper" => return &raw const WCTRANS_TOUPPER,
        _ => {}
    }
    let Some(file) = loc.file(LC_CTYPE) else {
        return null();
    };
    let Some(item) = file.ctype_map_item(name) else {
        return null();
    };
    let key = file.item_ptr(item);
    let mut maps = LOCALE_MAPS.lock();
    let mut node = maps.0;
    while !node.is_null() {
        // SAFETY: list nodes are leaked, initialized and never mutated after linking.
        let n = unsafe { &*node };
        if n.file.item_ptr(n.item) == key {
            return node.cast_const().cast();
        }
        node = n.next;
    }
    let raw = malloc(size_of::<LocaleMap>()).cast::<LocaleMap>();
    if raw.is_null() {
        set_errno(ENOMEM);
        return null();
    }
    // SAFETY: `raw` is a fresh allocation suitably sized and aligned for `LocaleMap`.
    unsafe {
        raw.write(LocaleMap {
            tag: WCTRANS_LOCALE_VAL,
            file: *file,
            item,
            next: maps.0,
        });
    }
    maps.0 = raw;
    raw.cast_const().cast()
}

/// The locale map behind descriptor `desc`, if `wctrans` handed it out.
fn locale_map_of(desc: wctrans_t) -> Option<(LocFile, usize)> {
    let maps = LOCALE_MAPS.lock();
    let mut node = maps.0;
    while !node.is_null() {
        // SAFETY: list nodes are leaked, initialized and never mutated after linking.
        let n = unsafe { &*node };
        if core::ptr::eq(node.cast_const().cast(), desc) {
            return Some((n.file, n.item));
        }
        node = n.next;
    }
    None
}

/// Applies a locale map descriptor; unknown descriptors leave `wc` unchanged.
fn towctrans_locale(wc: wint_t, desc: wctrans_t) -> wint_t {
    match locale_map_of(desc) {
        Some((file, item)) => file.ctype_map_apply(item, wc),
        None => wc,
    }
}

/// Resolves a character map name (`"tolower"`, `"toupper"`, or a map of the
/// current locale such as `"to_inpunct"`) to `wctrans_t` (`wctrans`).
///
/// # Safety
///
/// `charclass` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wctrans(charclass: *const c_char) -> wctrans_t {
    // SAFETY: `charclass` is null or NUL-terminated per caller contract.
    match unsafe { cstr(charclass) } {
        Some(name) => wctrans_in(name, crate::locale::active()),
        None => null(),
    }
}

/// Applies character map `desc` to `wc` (`towctrans`).
///
/// # Safety
///
/// `desc` must be null or a descriptor returned by [`wctrans`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn towctrans(wc: wint_t, desc: wctrans_t) -> wint_t {
    if desc.is_null() {
        return wc;
    }
    // SAFETY: `desc` is a descriptor from `wctrans` per caller contract; each
    // begins with an `i32` tag.
    match unsafe { *desc } {
        WCTRANS_TOLOWER_VAL => towlower(wc),
        WCTRANS_TOUPPER_VAL => towupper(wc),
        _ => towctrans_locale(wc, desc),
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
pub unsafe extern "C" fn wctrans_l(name: *const c_char, loc: locale_t) -> wctrans_t {
    // SAFETY: `name` is null or NUL-terminated per caller contract.
    let Some(name) = (unsafe { cstr(name) }) else {
        return null();
    };
    // SAFETY: `loc` is a valid locale handle per caller contract.
    wctrans_in(name, unsafe { object_of(loc) })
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
    // SAFETY: `desc` is a descriptor from `wctrans`/`wctrans_l` (each begins with
    // an `i32` tag); `loc` is valid per caller contract.
    unsafe {
        match *desc {
            WCTRANS_TOLOWER_VAL => towlower_l(wc, loc),
            WCTRANS_TOUPPER_VAL => towupper_l(wc, loc),
            _ => towctrans_locale(wc, desc),
        }
    }
}

c_function_alias! {
    "__iswctype" => iswctype,
    "__iswctype_l" => iswctype_l,
    "__iswalnum_l" => iswalnum_l,
    "__iswalpha_l" => iswalpha_l,
    "__iswblank_l" => iswblank_l,
    "__iswcntrl_l" => iswcntrl_l,
    "__iswdigit_l" => iswdigit_l,
    "__iswgraph_l" => iswgraph_l,
    "__iswlower_l" => iswlower_l,
    "__iswprint_l" => iswprint_l,
    "__iswpunct_l" => iswpunct_l,
    "__iswspace_l" => iswspace_l,
    "__iswupper_l" => iswupper_l,
    "__iswxdigit_l" => iswxdigit_l,
    "__towctrans" => towctrans,
    "__towctrans_l" => towctrans_l,
    "__towlower_l" => towlower_l,
    "__towupper_l" => towupper_l,
    "__wctrans_l" => wctrans_l,
    "__wctype_l" => wctype_l,
}
