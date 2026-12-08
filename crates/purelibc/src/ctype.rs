//! Character classification and conversion (`<ctype.h>`) through the `LC_CTYPE`
//! byte tables of the active or given locale, with glibc's ABI: the macros of
//! glibc's `<ctype.h>` index the tables returned by `__ctype_b_loc()`,
//! `__ctype_toupper_loc()` and `__ctype_tolower_loc()`, and the `is*` functions
//! return the masked class bit rather than 1.

use core::ffi::c_int;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::ctype_table::{
    CtypePtrs, IS_ALNUM, IS_ALPHA, IS_BLANK, IS_CNTRL, IS_DIGIT, IS_GRAPH, IS_LOWER, IS_PRINT,
    IS_PUNCT, IS_SPACE, IS_UPPER, IS_XDIGIT, class_at, map_at,
};
use crate::locale::{locale_t, object_of};

c_data_object! {
    /// Compatibility pointer to the `"C"` locale class table (`__ctype_b`).
    #[allow(non_upper_case_globals)]
    pub static mut __ctype_b: *const u16 = data(crate::ctype_table::c_ptrs().class)
        [".quad {tbl} + 256"], tbl = sym crate::ctype_table::C_TABLES;
    strong = "__ctype_b";
    weak = [];
}

c_data_object! {
    /// Compatibility pointer to the `"C"` locale `toupper` map (`__ctype_toupper`).
    #[allow(non_upper_case_globals)]
    pub static mut __ctype_toupper: *const i32 = data(crate::ctype_table::c_ptrs().toupper)
        [".quad {tbl} + 1280"], tbl = sym crate::ctype_table::C_TABLES;
    strong = "__ctype_toupper";
    weak = [];
}

c_data_object! {
    /// Compatibility pointer to the `"C"` locale `tolower` map (`__ctype_tolower`).
    #[allow(non_upper_case_globals)]
    pub static mut __ctype_tolower: *const i32 = data(crate::ctype_table::c_ptrs().tolower)
        [".quad {tbl} + 2816"], tbl = sym crate::ctype_table::C_TABLES;
    strong = "__ctype_tolower";
    weak = [];
}

c_data_object! {
    /// Legacy wide-character class table pointer (`__ctype32_b`); null when unused.
    #[allow(non_upper_case_globals)]
    pub static mut __ctype32_b: *const u32 = data(core::ptr::null())
        [".quad 0"];
    strong = "__ctype32_b";
    weak = [];
}

c_data_object! {
    /// Legacy wide-character `tolower` pointer (`__ctype32_tolower`); null when unused.
    #[allow(non_upper_case_globals)]
    pub static mut __ctype32_tolower: *const i32 = data(core::ptr::null())
        [".quad 0"];
    strong = "__ctype32_tolower";
    weak = [];
}

c_data_object! {
    /// Legacy wide-character `toupper` pointer (`__ctype32_toupper`); null when unused.
    #[allow(non_upper_case_globals)]
    pub static mut __ctype32_toupper: *const i32 = data(core::ptr::null())
        [".quad 0"];
    strong = "__ctype32_toupper";
    weak = [];
}

/// One thread's targets of `__ctype_b_loc`, `__ctype_toupper_loc` and
/// `__ctype_tolower_loc`: pointers to index 0 of the active locale's tables.
pub(crate) struct CtypeSlots {
    class: AtomicPtr<u16>,
    toupper: AtomicPtr<i32>,
    tolower: AtomicPtr<i32>,
}

impl CtypeSlots {
    /// Slots pointing at the `"C"` locale's tables.
    pub(crate) const fn new() -> Self {
        let c = crate::ctype_table::c_ptrs();
        Self {
            class: AtomicPtr::new(c.class.cast_mut()),
            toupper: AtomicPtr::new(c.toupper.cast_mut()),
            tolower: AtomicPtr::new(c.tolower.cast_mut()),
        }
    }

    /// Copies `other`'s table pointers (the forking thread's, into the child).
    pub(crate) fn copy_from(&self, other: &Self) {
        self.class
            .store(other.class.load(Ordering::Relaxed), Ordering::Relaxed);
        self.toupper
            .store(other.toupper.load(Ordering::Relaxed), Ordering::Relaxed);
        self.tolower
            .store(other.tolower.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    fn set(&self, t: CtypePtrs) {
        self.class.store(t.class.cast_mut(), Ordering::Relaxed);
        self.toupper.store(t.toupper.cast_mut(), Ordering::Relaxed);
        self.tolower.store(t.tolower.cast_mut(), Ordering::Relaxed);
    }
}

/// Points the calling thread's slots at its active locale's tables; called
/// whenever `setlocale` or `uselocale` changes that locale, because compilers
/// treat `__ctype_b_loc()` as `const` and may reuse an earlier result.
pub(crate) fn refresh_thread_tables() {
    let t = crate::locale::active().ctype_tables();
    crate::pthread::with_ctype_slots(|s| s.set(t));
}

/// Address of the calling thread's pointer to its locale's class table,
/// indexable from -128 to 255 (`__ctype_b_loc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __ctype_b_loc() -> *mut *const u16 {
    let t = crate::locale::active().ctype_tables();
    crate::pthread::with_ctype_slots(|s| {
        s.set(t);
        s.class.as_ptr().cast::<*const u16>()
    })
}

/// Address of the calling thread's pointer to its locale's `tolower` map,
/// indexable from -128 to 255 (`__ctype_tolower_loc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __ctype_tolower_loc() -> *mut *const i32 {
    let t = crate::locale::active().ctype_tables();
    crate::pthread::with_ctype_slots(|s| {
        s.set(t);
        s.tolower.as_ptr().cast::<*const i32>()
    })
}

/// Address of the calling thread's pointer to its locale's `toupper` map,
/// indexable from -128 to 255 (`__ctype_toupper_loc`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __ctype_toupper_loc() -> *mut *const i32 {
    let t = crate::locale::active().ctype_tables();
    crate::pthread::with_ctype_slots(|s| {
        s.set(t);
        s.toupper.as_ptr().cast::<*const i32>()
    })
}

#[inline]
fn active_tables() -> CtypePtrs {
    crate::locale::active().ctype_tables()
}

/// Tables of `loc`.
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[inline]
unsafe fn tables_of(loc: locale_t) -> CtypePtrs {
    // SAFETY: forwarded caller contract.
    unsafe { object_of(loc) }.ctype_tables()
}

/// Class bits `mask` of `ch` in the active locale (`__isctype`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __isctype(ch: c_int, mask: c_int) -> c_int {
    class_at(active_tables().class, ch) & mask
}

/// Class bits `mask` of `ch` in the active locale (`isctype`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isctype(ch: c_int, mask: c_int) -> c_int {
    __isctype(ch, mask)
}

macro_rules! classifiers {
    ($($bit:ident: $name:ident, $name_l:ident, $glibc_l:ident, $what:literal;)*) => {$(
        #[doc = concat!("Checks whether `c` is ", $what, " in the active locale; returns the")]
        #[doc = "class bit (non-zero) or 0. `c` must be `EOF` or an `unsigned char` value;"]
        #[doc = "anything outside -128..=255 is in no class."]
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        pub extern "C" fn $name(c: c_int) -> c_int {
            class_at(active_tables().class, c) & c_int::from($bit)
        }

        #[doc = concat!("Checks whether `c` is ", $what, " in locale `loc`.")]
        ///
        /// # Safety
        ///
        /// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        pub unsafe extern "C" fn $glibc_l(c: c_int, loc: locale_t) -> c_int {
            // SAFETY: forwarded caller contract.
            class_at(unsafe { tables_of(loc) }.class, c) & c_int::from($bit)
        }

        #[doc = concat!("Checks whether `c` is ", $what, " in locale `loc`.")]
        ///
        /// # Safety
        ///
        /// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        pub unsafe extern "C" fn $name_l(c: c_int, loc: locale_t) -> c_int {
            // SAFETY: forwarded caller contract.
            unsafe { $glibc_l(c, loc) }
        }
    )*};
}

classifiers! {
    IS_ALNUM: isalnum, isalnum_l, __isalnum_l, "alphanumeric";
    IS_ALPHA: isalpha, isalpha_l, __isalpha_l, "alphabetic";
    IS_BLANK: isblank, isblank_l, __isblank_l, "a blank";
    IS_CNTRL: iscntrl, iscntrl_l, __iscntrl_l, "a control character";
    IS_DIGIT: isdigit, isdigit_l, __isdigit_l, "a decimal digit";
    IS_GRAPH: isgraph, isgraph_l, __isgraph_l, "graphic (printable, not space)";
    IS_LOWER: islower, islower_l, __islower_l, "a lower-case letter";
    IS_PRINT: isprint, isprint_l, __isprint_l, "printable (including space)";
    IS_PUNCT: ispunct, ispunct_l, __ispunct_l, "punctuation";
    IS_SPACE: isspace, isspace_l, __isspace_l, "white space";
    IS_UPPER: isupper, isupper_l, __isupper_l, "an upper-case letter";
    IS_XDIGIT: isxdigit, isxdigit_l, __isxdigit_l, "a hexadecimal digit";
}

/// Checks whether `c` is a 7-bit ASCII value.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isascii(c: c_int) -> c_int {
    purelibc_core::ctype::isascii(c)
}

/// `isascii` under its glibc locale-variant name (the locale is irrelevant).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __isascii_l(c: c_int, _loc: locale_t) -> c_int {
    isascii(c)
}

/// Masks `c` to a 7-bit ASCII value.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn toascii(c: c_int) -> c_int {
    purelibc_core::ctype::toascii(c)
}

/// `toascii` under its glibc locale-variant name (the locale is irrelevant).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __toascii_l(c: c_int, _loc: locale_t) -> c_int {
    toascii(c)
}

/// Lower-case counterpart of `c` in the active locale; `c` itself if it has none
/// or lies outside -128..=255.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tolower(c: c_int) -> c_int {
    map_at(active_tables().tolower, c)
}

/// Upper-case counterpart of `c` in the active locale; `c` itself if it has none
/// or lies outside -128..=255.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn toupper(c: c_int) -> c_int {
    map_at(active_tables().toupper, c)
}

/// `tolower` for a `c` the caller knows to be upper case (`_tolower`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _tolower(c: c_int) -> c_int {
    tolower(c)
}

/// `toupper` for a `c` the caller knows to be lower case (`_toupper`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _toupper(c: c_int) -> c_int {
    toupper(c)
}

/// Lower-case counterpart of `c` in locale `loc` (`__tolower_l`).
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __tolower_l(c: c_int, loc: locale_t) -> c_int {
    // SAFETY: forwarded caller contract.
    map_at(unsafe { tables_of(loc) }.tolower, c)
}

/// Upper-case counterpart of `c` in locale `loc` (`__toupper_l`).
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __toupper_l(c: c_int, loc: locale_t) -> c_int {
    // SAFETY: forwarded caller contract.
    map_at(unsafe { tables_of(loc) }.toupper, c)
}

/// Lower-case counterpart of `c` in locale `loc` (`tolower_l`).
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tolower_l(c: c_int, loc: locale_t) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { __tolower_l(c, loc) }
}

/// Upper-case counterpart of `c` in locale `loc` (`toupper_l`).
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn toupper_l(c: c_int, loc: locale_t) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { __toupper_l(c, loc) }
}

/// Byte-wise `tolower` through the map `t`.
fn lower_by(t: CtypePtrs) -> impl Fn(u8) -> u8 {
    move |b| u8::try_from(map_at(t.tolower, c_int::from(b))).unwrap_or(b)
}

/// Byte-wise `tolower` of the active locale, as used by `strcasecmp` and friends.
pub(crate) fn active_lower() -> impl Fn(u8) -> u8 {
    lower_by(active_tables())
}

/// Byte-wise `tolower` of the explicit locale handle `loc`.
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
pub(crate) unsafe fn locale_lower(loc: locale_t) -> impl Fn(u8) -> u8 {
    // SAFETY: forwarded caller contract.
    lower_by(unsafe { tables_of(loc) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_and_case_conversion_handle_eof_and_ascii() {
        assert_eq!(isalpha(-1), 0);
        assert_eq!(isdigit(-1), 0);
        assert_eq!(tolower(-1), -1);
        assert_eq!(toupper(-1), -1);
        assert_ne!(isspace(0x0b), 0);
        assert_ne!(isblank(b'\t' as c_int), 0);
        assert_eq!(isblank(b'\n' as c_int), 0);
        assert_eq!(tolower(b'Z' as c_int), b'z' as c_int);
        assert_eq!(toupper(b'a' as c_int), b'A' as c_int);
        assert_eq!(toupper(300), 300);
        assert_eq!(isalpha(300), 0);
    }

    #[test]
    fn glibc_masked_results_and_table_slots() {
        assert_eq!(isalpha(c_int::from(b'a')), c_int::from(IS_ALPHA));
        assert_eq!(
            __isctype(c_int::from(b'7'), c_int::from(IS_DIGIT)),
            c_int::from(IS_DIGIT)
        );
        let b = __ctype_b_loc();
        let up = __ctype_toupper_loc();
        // SAFETY: the slots hold pointers to index 0 of -128..=255 tables.
        unsafe {
            assert_eq!(
                *(*b).offset(c_int::from(b'A') as isize),
                IS_UPPER | IS_ALPHA | IS_ALNUM | IS_PRINT | IS_GRAPH | IS_XDIGIT
            );
            assert_eq!(*(*b).offset(-1), 0);
            assert_eq!(*(*up).offset(c_int::from(b'z') as isize), c_int::from(b'Z'));
            assert_eq!(*(*up).offset(-1), -1);
            assert_eq!(
                __toupper_l(c_int::from(b'q'), crate::locale::LC_GLOBAL_LOCALE),
                c_int::from(b'Q')
            );
        }
    }
}
