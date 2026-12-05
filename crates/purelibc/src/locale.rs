//! Locale and language-information routines (`<locale.h>`, `<langinfo.h>`).
//!
//! Provides POSIX `"C"` / `"POSIX"` and `"C.UTF-8"` locales, thread-safe global locale
//! state, `localeconv()`, `nl_langinfo()`, and `newlocale()`/`uselocale()`/`freelocale()`.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_uint};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

pub use purelibc_core::locale::{
    ABDAY_1, ABDAY_2, ABDAY_3, ABDAY_4, ABDAY_5, ABDAY_6, ABDAY_7, ABMON_1, ABMON_2, ABMON_3,
    ABMON_4, ABMON_5, ABMON_6, ABMON_7, ABMON_8, ABMON_9, ABMON_10, ABMON_11, ABMON_12, ALT_DIGITS,
    AM_STR, CODESET, CRNCYSTR, D_FMT, D_T_FMT, DAY_1, DAY_2, DAY_3, DAY_4, DAY_5, DAY_6, DAY_7,
    ERA, ERA_D_FMT, ERA_D_T_FMT, ERA_T_FMT, LC_ADDRESS, LC_ALL, LC_ALL_MASK, LC_COLLATE,
    LC_COLLATE_MASK, LC_CTYPE, LC_CTYPE_MASK, LC_IDENTIFICATION, LC_MEASUREMENT, LC_MESSAGES,
    LC_MESSAGES_MASK, LC_MONETARY, LC_MONETARY_MASK, LC_NAME, LC_NUMERIC, LC_NUMERIC_MASK,
    LC_PAPER, LC_TELEPHONE, LC_TIME, LC_TIME_MASK, MON_1, MON_2, MON_3, MON_4, MON_5, MON_6, MON_7,
    MON_8, MON_9, MON_10, MON_11, MON_12, NOEXPR, PM_STR, RADIXCHAR, T_FMT, T_FMT_AMPM, THOUSEP,
    YESEXPR, lconv, nl_item,
};
use purelibc_core::locale::{env_is_utf8, langinfo_cstr, parse_explicit_locale_name};

use crate::errno::{EINVAL, ENOENT, set_errno};
use crate::ffi::{SyncCell, cstr};
use crate::malloc::{free, malloc};

/// Sentinel returned by `uselocale` for the process-global locale.
pub const LC_GLOBAL_LOCALE: locale_t = (-1isize) as locale_t;

/// Opaque locale handle (`locale_t`).
pub type locale_t = *mut LocaleObject;

/// Internal locale representation backing `locale_t`.
#[repr(C)]
pub struct LocaleObject {
    utf8: bool,
    managed: bool,
}

static C_LOCALE_OBJ: LocaleObject = LocaleObject {
    utf8: false,
    managed: false,
};

static UTF8_LOCALE_OBJ: LocaleObject = LocaleObject {
    utf8: true,
    managed: false,
};

static GLOBAL_UTF8: AtomicBool = AtomicBool::new(false);

const CHAR_MAX_VAL: c_char = c_char::MAX;

static C_LCONV: SyncCell<lconv> = SyncCell::new(lconv {
    decimal_point: c".".as_ptr().cast_mut(),
    thousands_sep: c"".as_ptr().cast_mut(),
    grouping: c"".as_ptr().cast_mut(),
    int_curr_symbol: c"".as_ptr().cast_mut(),
    currency_symbol: c"".as_ptr().cast_mut(),
    mon_decimal_point: c"".as_ptr().cast_mut(),
    mon_thousands_sep: c"".as_ptr().cast_mut(),
    mon_grouping: c"".as_ptr().cast_mut(),
    positive_sign: c"".as_ptr().cast_mut(),
    negative_sign: c"".as_ptr().cast_mut(),
    int_frac_digits: CHAR_MAX_VAL,
    frac_digits: CHAR_MAX_VAL,
    p_cs_precedes: CHAR_MAX_VAL,
    p_sep_by_space: CHAR_MAX_VAL,
    n_cs_precedes: CHAR_MAX_VAL,
    n_sep_by_space: CHAR_MAX_VAL,
    p_sign_posn: CHAR_MAX_VAL,
    n_sign_posn: CHAR_MAX_VAL,
    int_p_cs_precedes: CHAR_MAX_VAL,
    int_p_sep_by_space: CHAR_MAX_VAL,
    int_n_cs_precedes: CHAR_MAX_VAL,
    int_n_sep_by_space: CHAR_MAX_VAL,
    int_p_sign_posn: CHAR_MAX_VAL,
    int_n_sign_posn: CHAR_MAX_VAL,
});

fn parse_locale_name(bytes: &[u8]) -> Option<bool> {
    if bytes.is_empty() {
        // Under AT_SECURE / setuid, ignore attacker-controlled locale environment
        // (glibc/musl policy) and stay in the `"C"` locale.
        if crate::secure::is_secure_execution() {
            return Some(false);
        }
        for key in [c"LC_ALL", c"LC_CTYPE", c"LANG"] {
            // SAFETY: static NUL-terminated env key.
            let val = unsafe { crate::stdlib::getenv(key.as_ptr()) };
            // SAFETY: `getenv` returns null or a NUL-terminated value.
            if let Some(s) = unsafe { cstr(val) }
                && !s.is_empty()
            {
                return Some(env_is_utf8(s));
            }
        }
        return Some(false);
    }
    parse_explicit_locale_name(bytes)
}

/// Returns `true` if the active locale (thread `uselocale` or global `setlocale`) uses UTF-8.
#[inline]
pub(crate) fn is_utf8_locale() -> bool {
    let active =
        core::ptr::with_exposed_provenance::<LocaleObject>(crate::pthread::get_thread_locale_raw());
    if active.is_null() || active == LC_GLOBAL_LOCALE {
        GLOBAL_UTF8.load(Ordering::Acquire)
    } else {
        // SAFETY: `active` points to a valid `LocaleObject` installed via `uselocale`.
        unsafe { (*active).utf8 }
    }
}

/// Returns `true` if explicit locale handle `loc` uses UTF-8.
#[inline]
pub(crate) unsafe fn locale_is_utf8(loc: locale_t) -> bool {
    if loc.is_null() || loc == LC_GLOBAL_LOCALE {
        GLOBAL_UTF8.load(Ordering::Acquire)
    } else {
        // SAFETY: `loc` is valid per caller's contract.
        unsafe { (*loc).utf8 }
    }
}

/// Returns `MB_CUR_MAX` (`1` for `"C"`/`"POSIX"`, `4` for `"C.UTF-8"`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __ctype_get_mb_cur_max() -> crate::types::size_t {
    if is_utf8_locale() { 4 } else { 1 }
}

/// Sets or queries the process locale (`setlocale`).
///
/// # Safety
///
/// `locale` must be null or point to a valid NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char {
    if !(0..=LC_IDENTIFICATION).contains(&category) {
        return null_mut();
    }
    // SAFETY: `locale` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(locale) }) else {
        return if GLOBAL_UTF8.load(Ordering::Acquire) {
            c"C.UTF-8".as_ptr().cast_mut()
        } else {
            c"C".as_ptr().cast_mut()
        };
    };
    let Some(utf8) = parse_locale_name(bytes) else {
        return null_mut();
    };
    GLOBAL_UTF8.store(utf8, Ordering::Release);
    if utf8 {
        c"C.UTF-8".as_ptr().cast_mut()
    } else {
        c"C".as_ptr().cast_mut()
    }
}

/// Returns numeric and monetary formatting conventions for the current locale.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn localeconv() -> *mut lconv {
    C_LCONV.as_ptr()
}

/// Queries locale string attributes (`nl_langinfo`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nl_langinfo(item: nl_item) -> *mut c_char {
    let active = core::ptr::with_exposed_provenance_mut::<LocaleObject>(
        crate::pthread::get_thread_locale_raw(),
    );
    let loc = if active.is_null() || active == LC_GLOBAL_LOCALE {
        if GLOBAL_UTF8.load(Ordering::Acquire) {
            (&raw const UTF8_LOCALE_OBJ).cast_mut()
        } else {
            (&raw const C_LOCALE_OBJ).cast_mut()
        }
    } else {
        active
    };
    // SAFETY: `loc` points to either a static `LocaleObject` or live allocated one.
    unsafe { nl_langinfo_l(item, loc) }
}

/// Queries locale string attributes using explicit locale handle `loc` (`nl_langinfo_l`).
///
/// # Safety
///
/// `loc` must be a valid `locale_t` handle.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nl_langinfo_l(item: nl_item, loc: locale_t) -> *mut c_char {
    let utf8 = if loc.is_null() || loc == LC_GLOBAL_LOCALE {
        GLOBAL_UTF8.load(Ordering::Acquire)
    } else {
        // SAFETY: `loc` is valid per caller's contract.
        unsafe { (*loc).utf8 }
    };
    langinfo_cstr(item, utf8).as_ptr().cast_mut()
}

/// Creates or modifies a locale object (`newlocale`).
///
/// # Safety
///
/// `locale` must be null or NUL-terminated; `base` must be null or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn newlocale(
    category_mask: c_int,
    locale: *const c_char,
    base: locale_t,
) -> locale_t {
    if (category_mask & !LC_ALL_MASK) != 0 {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `locale` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(locale) }) else {
        set_errno(EINVAL);
        return null_mut();
    };
    let Some(utf8) = parse_locale_name(bytes) else {
        set_errno(ENOENT);
        return null_mut();
    };
    // POSIX: never mutate `base`; allocate a new object (dup + apply mask).
    let base_utf8 = if base.is_null() {
        false
    } else if base == LC_GLOBAL_LOCALE {
        GLOBAL_UTF8.load(Ordering::Acquire)
    } else {
        // SAFETY: `base` is a valid `locale_t` per caller contract.
        unsafe { (*base).utf8 }
    };
    let result_utf8 = if category_mask == 0 {
        base_utf8
    } else if (category_mask & (LC_CTYPE_MASK | LC_ALL_MASK)) != 0 {
        utf8
    } else {
        // Only `LC_CTYPE` / `LC_ALL` affect the encoding bit we track.
        base_utf8
    };
    let obj = malloc(core::mem::size_of::<LocaleObject>()).cast::<LocaleObject>();
    if obj.is_null() {
        return null_mut();
    }
    // SAFETY: newly allocated `LocaleObject`.
    unsafe {
        obj.write(LocaleObject {
            utf8: result_utf8,
            managed: true,
        });
    }
    obj
}

/// Duplicates an existing locale object (`duplocale`).
///
/// # Safety
///
/// `loc` must be `LC_GLOBAL_LOCALE` or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn duplocale(loc: locale_t) -> locale_t {
    let utf8 = if loc == LC_GLOBAL_LOCALE || loc.is_null() {
        GLOBAL_UTF8.load(Ordering::Acquire)
    } else {
        // SAFETY: `loc` is valid per caller's contract.
        unsafe { (*loc).utf8 }
    };
    let obj = malloc(core::mem::size_of::<LocaleObject>()).cast::<LocaleObject>();
    if obj.is_null() {
        return null_mut();
    }
    // SAFETY: newly allocated `LocaleObject`.
    unsafe {
        obj.write(LocaleObject {
            utf8,
            managed: true,
        });
    }
    obj
}

/// Releases a locale object allocated by `newlocale` or `duplocale` (`freelocale`).
///
/// # Safety
///
/// `loc` must be valid and not used after freeing.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn freelocale(loc: locale_t) {
    if loc.is_null() || loc == LC_GLOBAL_LOCALE {
        return;
    }
    // SAFETY: `loc` is valid; only free heap-allocated `managed` objects.
    if unsafe { (*loc).managed } {
        // SAFETY: `loc` was allocated by `malloc`.
        unsafe { free(loc.cast()) };
    }
}

/// Installs `newloc` as the active locale (or queries without changing if `newloc == NULL`).
///
/// # Safety
///
/// `newloc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn uselocale(newloc: locale_t) -> locale_t {
    if newloc.is_null() {
        let cur = core::ptr::with_exposed_provenance_mut::<LocaleObject>(
            crate::pthread::get_thread_locale_raw(),
        );
        return if cur.is_null() { LC_GLOBAL_LOCALE } else { cur };
    }
    let next_raw = if newloc == LC_GLOBAL_LOCALE {
        0
    } else {
        newloc.expose_provenance()
    };
    let prev_raw = crate::pthread::set_thread_locale_raw(next_raw);
    if prev_raw == 0 {
        LC_GLOBAL_LOCALE
    } else {
        core::ptr::with_exposed_provenance_mut(prev_raw)
    }
}

/// Evaluates a gettext plural expression `s` for count `n` (`__pleval`).
///
/// # Safety
///
/// `s` must point to a valid NUL-terminated expression string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __pleval(s: *const c_char, n: core::ffi::c_ulong) -> core::ffi::c_ulong {
    if s.is_null() {
        return core::ffi::c_ulong::MAX;
    }
    // SAFETY: `s` is NUL-terminated per caller contract.
    let bytes = unsafe { core::ffi::CStr::from_ptr(s) }.to_bytes();
    purelibc_core::pleval::eval_plural(bytes, n)
}

const _: c_uint = 0;

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn locale_and_langinfo_round_trip() {
        let _serial = crate::errno_test_guard();
        // SAFETY: passing static NUL-terminated locale strings.
        unsafe {
            assert_eq!(
                CStr::from_ptr(setlocale(LC_ALL, c"C".as_ptr())).to_bytes(),
                b"C"
            );
            assert_eq!(
                CStr::from_ptr(nl_langinfo(CODESET)).to_bytes(),
                b"ANSI_X3.4-1968"
            );
            assert_eq!(
                CStr::from_ptr(setlocale(LC_CTYPE, c"C.UTF-8".as_ptr())).to_bytes(),
                b"C.UTF-8"
            );
            assert_eq!(CStr::from_ptr(nl_langinfo(CODESET)).to_bytes(), b"UTF-8");

            let loc = newlocale(LC_ALL_MASK, c"C".as_ptr(), core::ptr::null_mut());
            assert!(!loc.is_null());
            let prev = uselocale(loc);
            assert_eq!(prev, LC_GLOBAL_LOCALE);
            assert_eq!(
                CStr::from_ptr(nl_langinfo(CODESET)).to_bytes(),
                b"ANSI_X3.4-1968"
            );
            assert_eq!(uselocale(prev), loc);
            freelocale(loc);
            assert_eq!(
                CStr::from_ptr(setlocale(LC_ALL, c"C".as_ptr())).to_bytes(),
                b"C"
            );

            // `newlocale` must copy `base`, never mutate it in place.
            let base = newlocale(LC_ALL_MASK, c"C".as_ptr(), core::ptr::null_mut());
            assert!(!base.is_null());
            let base_utf8 = (*base).utf8;
            let derived = newlocale(LC_ALL_MASK, c"C.UTF-8".as_ptr(), base);
            assert!(!derived.is_null());
            assert_ne!(base, derived);
            assert_eq!((*base).utf8, base_utf8);
            assert!((*derived).utf8);
            freelocale(derived);
            freelocale(base);
        }
    }
}
