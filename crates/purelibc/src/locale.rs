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
use purelibc_core::locale::{
    Codeset, LangId, LocaleSpec, env_is_utf8, langinfo_cstr_spec, parse_locale_spec,
};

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
    spec: LocaleSpec,
    managed: bool,
}

impl LocaleObject {
    /// Returns the codeset of this locale.
    #[inline]
    pub fn codeset(&self) -> Codeset {
        self.spec.codeset
    }

    /// Returns the language identifier of this locale.
    #[inline]
    pub fn lang(&self) -> LangId {
        self.spec.lang
    }

    /// Returns `true` if this locale uses UTF-8 encoding.
    #[inline]
    pub fn is_utf8(&self) -> bool {
        self.spec.is_utf8()
    }
}

/// Static C locale object; kept for ABI compatibility (external code may hold pointers to it).
#[allow(dead_code)]
static C_LOCALE_OBJ: LocaleObject = LocaleObject {
    spec: LocaleSpec::c(),
    managed: false,
};

/// Static C.UTF-8 locale object; kept for ABI compatibility.
#[allow(dead_code)]
static UTF8_LOCALE_OBJ: LocaleObject = LocaleObject {
    spec: LocaleSpec::c_utf8(),
    managed: false,
};

/// Global locale spec (tracks the most recently set locale via `setlocale`).
/// We store it in a 32-bit atomic: upper 16 bits = LangId (u8), lower 16 bits = Codeset (u8).
/// Packed as: `(lang as u8 as u32) << 8 | (codeset as u8 as u32)`.
static GLOBAL_SPEC: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(encode_spec(LocaleSpec::c()));

/// Packs a `LocaleSpec` into a `u32` suitable for atomic storage.
const fn encode_spec(s: LocaleSpec) -> u32 {
    (s.lang as u32) << 8 | (s.codeset as u32)
}

/// Unpacks a `LocaleSpec` from atomic `u32` storage.
fn decode_spec(v: u32) -> LocaleSpec {
    let codeset = match (v & 0xFF) as u8 {
        0 => Codeset::Ascii,
        1 => Codeset::Utf8,
        2 => Codeset::Iso8859_1,
        3 => Codeset::Iso8859_2,
        4 => Codeset::Iso8859_9,
        5 => Codeset::EucJp,
        6 => Codeset::EucTw,
        _ => Codeset::Ascii,
    };
    let lang = match ((v >> 8) & 0xFF) as u8 {
        0 => LangId::C,
        1 => LangId::En,
        2 => LangId::De,
        3 => LangId::Fr,
        4 => LangId::Es,
        5 => LangId::Pl,
        6 => LangId::Ru,
        7 => LangId::Ja,
        8 => LangId::Zh,
        9 => LangId::Tr,
        10 => LangId::Hr,
        11 => LangId::Hi,
        12 => LangId::El,
        13 => LangId::Tg,
        _ => LangId::Unknown,
    };
    LocaleSpec { codeset, lang }
}

/// Legacy compatibility shim: returns `true` when the global locale is UTF-8.
#[allow(dead_code)]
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

fn parse_locale_name(bytes: &[u8]) -> Option<LocaleSpec> {
    if bytes.is_empty() {
        // Under AT_SECURE / setuid, ignore attacker-controlled locale environment
        // (glibc/musl policy) and stay in the `"C"` locale.
        if crate::secure::is_secure_execution() {
            return Some(LocaleSpec::c());
        }
        for key in [c"LC_ALL", c"LC_CTYPE", c"LANG"] {
            // SAFETY: static NUL-terminated env key.
            let val = unsafe { crate::stdlib::getenv(key.as_ptr()) };
            // SAFETY: `getenv` returns null or a NUL-terminated value.
            if let Some(s) = unsafe { cstr(val) }
                && !s.is_empty()
            {
                let is_utf8 = env_is_utf8(s);
                return Some(if is_utf8 { LocaleSpec::c_utf8() } else { LocaleSpec::c() });
            }
        }
        return Some(LocaleSpec::c());
    }
    parse_locale_spec(bytes)
}

/// Returns the active locale spec (thread `uselocale` or global `setlocale`).
#[inline]
pub(crate) fn get_locale_spec() -> LocaleSpec {
    let active =
        core::ptr::with_exposed_provenance::<LocaleObject>(crate::pthread::get_thread_locale_raw());
    if active.is_null() || active == LC_GLOBAL_LOCALE {
        decode_spec(GLOBAL_SPEC.load(Ordering::Acquire))
    } else {
        // SAFETY: `active` points to a valid `LocaleObject` installed via `uselocale`.
        unsafe { (*active).spec }
    }
}

/// Returns the codeset of the active locale.
#[inline]
pub(crate) fn get_locale_codeset() -> Codeset {
    get_locale_spec().codeset
}

/// Returns `true` if the active locale (thread `uselocale` or global `setlocale`) uses UTF-8.
#[inline]
pub(crate) fn is_utf8_locale() -> bool {
    get_locale_spec().is_utf8()
}

/// Returns the locale spec of an explicit locale handle.
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[inline]
pub(crate) unsafe fn locale_spec(loc: locale_t) -> LocaleSpec {
    if loc.is_null() || loc == LC_GLOBAL_LOCALE {
        decode_spec(GLOBAL_SPEC.load(Ordering::Acquire))
    } else {
        // SAFETY: `loc` is valid per caller's contract.
        unsafe { (*loc).spec }
    }
}

/// Returns `true` if explicit locale handle `loc` uses UTF-8.
#[inline]
pub(crate) unsafe fn locale_is_utf8(loc: locale_t) -> bool {
    // SAFETY: forwarded to `locale_spec` which has the same safety contract.
    unsafe { locale_spec(loc) }.is_utf8()
}

/// Returns `MB_CUR_MAX` for the given codeset:
/// - UTF-8  → 4
/// - EUC-JP → 3
/// - EUC-TW → 4
/// - other  → 1
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __ctype_get_mb_cur_max() -> crate::types::size_t {
    match get_locale_codeset() {
        Codeset::Utf8 | Codeset::EucTw => 4,
        Codeset::EucJp => 3,
        _ => 1,
    }
}

/// Returns a static C-string for the name of `spec` suitable for returning from `setlocale`.
fn locale_name_cstr(spec: LocaleSpec) -> *mut c_char {
    // We only need to return a string that, if passed back to `setlocale`, would
    // reproduce the same spec.  Map to a canonical representative locale name.
    match (spec.codeset, spec.lang) {
        (Codeset::Ascii, LangId::C)   | (Codeset::Ascii, LangId::Unknown) => c"C",
        (Codeset::Utf8,  LangId::C)   | (Codeset::Utf8,  LangId::Unknown) => c"C.UTF-8",
        (Codeset::Ascii, LangId::En)  => c"en_US.ANSI_X3.4-1968",
        (Codeset::Utf8,  LangId::En)  => c"en_US.UTF-8",
        (Codeset::Iso8859_1, LangId::En)  => c"en_US.ISO-8859-1",
        (Codeset::Utf8,  LangId::De)  => c"de_DE.UTF-8",
        (Codeset::Iso8859_1, LangId::De)  => c"de_DE.ISO-8859-1",
        (Codeset::Iso8859_2, LangId::De)  => c"de_DE.ISO-8859-2",
        (Codeset::Utf8,  LangId::Fr)  => c"fr_FR.UTF-8",
        (Codeset::Utf8,  LangId::Es)  => c"es_ES.UTF-8",
        (Codeset::Utf8,  LangId::Pl)  => c"pl_PL.UTF-8",
        (Codeset::Utf8,  LangId::Ru)  => c"ru_RU.UTF-8",
        (Codeset::EucJp, LangId::Ja)  => c"ja_JP.EUC-JP",
        (Codeset::Utf8,  LangId::Ja)  => c"ja_JP.UTF-8",
        (Codeset::EucTw, LangId::Zh)  => c"zh_TW.EUC-TW",
        (Codeset::Utf8,  LangId::Zh)  => c"zh_TW.UTF-8",
        (Codeset::Iso8859_9, LangId::Tr)  => c"tr_TR.ISO-8859-9",
        (Codeset::Utf8,  LangId::Tr)  => c"tr_TR.UTF-8",
        (Codeset::Iso8859_2, LangId::Hr)  => c"hr_HR.ISO-8859-2",
        (Codeset::Utf8,  LangId::Hr)  => c"hr_HR.UTF-8",
        (Codeset::Utf8,  LangId::Hi)  => c"hi_IN.UTF-8",
        (Codeset::Utf8,  LangId::El)  => c"el_GR.UTF-8",
        (Codeset::Utf8,  LangId::Tg)  => c"tg_TJ.UTF-8",
        // Remaining combinations: produce a generic "lang.codeset" key.
        // Fall back to "C" to never return null.
        _ => c"C",
    }
    .as_ptr()
    .cast_mut()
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
        // Query: return current locale name.
        let spec = decode_spec(GLOBAL_SPEC.load(Ordering::Acquire));
        return locale_name_cstr(spec);
    };
    let Some(spec) = parse_locale_name(bytes) else {
        return null_mut();
    };
    GLOBAL_SPEC.store(encode_spec(spec), Ordering::Release);
    // Keep the legacy GLOBAL_UTF8 in sync for any consumers that still read it.
    GLOBAL_UTF8.store(spec.is_utf8(), Ordering::Release);
    locale_name_cstr(spec)
}

/// Returns numeric and monetary formatting conventions for the current locale.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn localeconv() -> *mut lconv {
    C_LCONV.as_ptr()
}

/// Queries locale string attributes (`nl_langinfo`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn nl_langinfo(item: nl_item) -> *mut c_char {
    let spec = get_locale_spec();
    langinfo_cstr_spec(item, spec).as_ptr().cast_mut()
}

/// Queries locale string attributes using explicit locale handle `loc` (`nl_langinfo_l`).
///
/// # Safety
///
/// `loc` must be a valid `locale_t` handle.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nl_langinfo_l(item: nl_item, loc: locale_t) -> *mut c_char {
    // SAFETY: `locale_spec` has the same safety requirement.
    let spec = unsafe { locale_spec(loc) };
    langinfo_cstr_spec(item, spec).as_ptr().cast_mut()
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
    let Some(new_spec) = parse_locale_name(bytes) else {
        set_errno(ENOENT);
        return null_mut();
    };
    // Never mutate `base` in place: allocate a fresh object (dup + apply mask).
    // On success, free a managed `base` so `loc = newlocale(mask, name, loc)` does
    // not leak (glibc/POSIX allow consuming `base`; `LC_GLOBAL_LOCALE` / null stay).
    // SAFETY: `locale_spec` has the same safety requirement as this function.
    let base_spec = unsafe { locale_spec(base) };
    let result_spec = if category_mask == 0 {
        base_spec
    } else if (category_mask & (LC_CTYPE_MASK | LC_ALL_MASK)) != 0 {
        // LC_CTYPE / LC_ALL affect the encoding; propagate new spec.
        // For non-LC_CTYPE/LC_ALL masks keep the base encoding.
        new_spec
    } else {
        // Only monetary/time/collate etc. — keep encoding from base.
        // (In full glibc each category has independent state; we share one encoding.)
        base_spec
    };
    let obj = malloc(core::mem::size_of::<LocaleObject>()).cast::<LocaleObject>();
    if obj.is_null() {
        return null_mut();
    }
    // SAFETY: newly allocated `LocaleObject`.
    unsafe {
        obj.write(LocaleObject {
            spec: result_spec,
            managed: true,
        });
    }
    if !base.is_null() && base != LC_GLOBAL_LOCALE && base != obj {
        // SAFETY: managed heap locale from a prior `newlocale`/`duplocale`.
        unsafe { freelocale(base) };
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
    // SAFETY: `locale_spec` has the same safety requirement.
    let spec = unsafe { locale_spec(loc) };
    let obj = malloc(core::mem::size_of::<LocaleObject>()).cast::<LocaleObject>();
    if obj.is_null() {
        return null_mut();
    }
    // SAFETY: newly allocated `LocaleObject`.
    unsafe {
        obj.write(LocaleObject {
            spec,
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

            // `newlocale` allocates a fresh object (never mutates `base` in place)
            // and consumes a managed `base` on success (glibc idiom).
            let base = newlocale(LC_ALL_MASK, c"C".as_ptr(), core::ptr::null_mut());
            assert!(!base.is_null());
            let base_ptr = base;
            let derived = newlocale(LC_ALL_MASK, c"C.UTF-8".as_ptr(), base);
            assert!(!derived.is_null());
            assert_ne!(base_ptr, derived);
            assert!((*derived).is_utf8());
            freelocale(derived);
            // `base` was freed by the successful `newlocale` above.
        }
    }
}
