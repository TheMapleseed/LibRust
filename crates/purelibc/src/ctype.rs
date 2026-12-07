//! Character classification and conversion (`<ctype.h>`), for the `"C"` / POSIX locale.

use core::ffi::c_int;

/// Checks whether `c` is an alphanumeric character.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isalnum(c: c_int) -> c_int {
    purelibc_core::ctype::isalnum(c)
}

/// Checks whether `c` is an alphabetic character.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isalpha(c: c_int) -> c_int {
    purelibc_core::ctype::isalpha(c)
}

/// Checks whether `c` is a 7-bit ASCII byte.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isascii(c: c_int) -> c_int {
    purelibc_core::ctype::isascii(c)
}

/// Checks whether `c` is a blank character (`' '` or `'\t'`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isblank(c: c_int) -> c_int {
    purelibc_core::ctype::isblank(c)
}

/// Checks whether `c` is a control character.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iscntrl(c: c_int) -> c_int {
    purelibc_core::ctype::iscntrl(c)
}

/// Checks whether `c` is a decimal digit (`0`..=`9`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isdigit(c: c_int) -> c_int {
    purelibc_core::ctype::isdigit(c)
}

/// Checks whether `c` has a graphical representation (printable and not space).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isgraph(c: c_int) -> c_int {
    purelibc_core::ctype::isgraph(c)
}

/// Checks whether `c` is a lowercase letter.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn islower(c: c_int) -> c_int {
    purelibc_core::ctype::islower(c)
}

/// Checks whether `c` is a printable character (including space).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isprint(c: c_int) -> c_int {
    purelibc_core::ctype::isprint(c)
}

/// Checks whether `c` is a punctuation character.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ispunct(c: c_int) -> c_int {
    purelibc_core::ctype::ispunct(c)
}

/// Checks whether `c` is whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`, `'\x0b'`, `'\x0c'`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isspace(c: c_int) -> c_int {
    purelibc_core::ctype::isspace(c)
}

/// Checks whether `c` is an uppercase letter.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isupper(c: c_int) -> c_int {
    purelibc_core::ctype::isupper(c)
}

/// Checks whether `c` is a hexadecimal digit.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isxdigit(c: c_int) -> c_int {
    purelibc_core::ctype::isxdigit(c)
}

/// Case conversion of `c` in a locale whose charset is `codeset`: ASCII everywhere,
/// bytes `0x80..=0xFF` through the charset's own case tables, anything else unchanged.
fn locale_case(c: c_int, upper: bool, codeset: purelibc_core::locale::Codeset) -> c_int {
    if (0x80..=0xff).contains(&c) {
        return crate::locale::narrow_case(c as u32, upper, codeset) as c_int;
    }
    if upper {
        purelibc_core::ctype::toupper(c)
    } else {
        purelibc_core::ctype::tolower(c)
    }
}

/// Byte-wise `tolower` table of a locale whose charset is `codeset`.
fn lower_in(codeset: purelibc_core::locale::Codeset) -> impl Fn(u8) -> u8 {
    move |b| u8::try_from(locale_case(c_int::from(b), false, codeset)).unwrap_or(b)
}

/// Byte-wise `tolower` of the active locale, as used by `strcasecmp` and friends.
pub(crate) fn active_lower() -> impl Fn(u8) -> u8 {
    lower_in(crate::locale::active_category_spec(crate::locale::LC_CTYPE).codeset)
}

/// Byte-wise `tolower` of the explicit locale handle `loc`.
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
pub(crate) unsafe fn locale_lower(loc: crate::locale::locale_t) -> impl Fn(u8) -> u8 {
    // SAFETY: forwarded caller contract.
    lower_in(unsafe { crate::locale::category_spec_of(loc, crate::locale::LC_CTYPE) }.codeset)
}

/// Masks `c` to a 7-bit ASCII value.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn toascii(c: c_int) -> c_int {
    purelibc_core::ctype::toascii(c)
}

/// Converts an uppercase ASCII letter to lowercase; returns `c` unchanged otherwise.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tolower(c: c_int) -> c_int {
    locale_case(
        c,
        false,
        crate::locale::active_category_spec(crate::locale::LC_CTYPE).codeset,
    )
}

/// Converts a lowercase ASCII letter to uppercase; returns `c` unchanged otherwise.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn toupper(c: c_int) -> c_int {
    locale_case(
        c,
        true,
        crate::locale::active_category_spec(crate::locale::LC_CTYPE).codeset,
    )
}

/// Locale-parameterized `isalnum_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isalnum_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isalnum(c)
}

/// Locale-parameterized `isalpha_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isalpha_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isalpha(c)
}

/// Locale-parameterized `isblank_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isblank_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isblank(c)
}

/// Locale-parameterized `iscntrl_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn iscntrl_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::iscntrl(c)
}

/// Locale-parameterized `isdigit_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isdigit_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isdigit(c)
}

/// Locale-parameterized `isgraph_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isgraph_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isgraph(c)
}

/// Locale-parameterized `islower_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn islower_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::islower(c)
}

/// Locale-parameterized `isprint_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isprint_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isprint(c)
}

/// Locale-parameterized `ispunct_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ispunct_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::ispunct(c)
}

/// Locale-parameterized `isspace_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isspace_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isspace(c)
}

/// Locale-parameterized `isupper_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isupper_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isupper(c)
}

/// Locale-parameterized `isxdigit_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isxdigit_l(c: c_int, _loc: crate::locale::locale_t) -> c_int {
    purelibc_core::ctype::isxdigit(c)
}

/// Locale-parameterized `tolower_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tolower_l(c: c_int, loc: crate::locale::locale_t) -> c_int {
    // SAFETY: `loc` is null, `LC_GLOBAL_LOCALE`, or a valid `locale_t` per the C contract.
    let codeset = unsafe { crate::locale::category_spec_of(loc, crate::locale::LC_CTYPE) }.codeset;
    locale_case(c, false, codeset)
}

/// Locale-parameterized `toupper_l`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn toupper_l(c: c_int, loc: crate::locale::locale_t) -> c_int {
    // SAFETY: `loc` is null, `LC_GLOBAL_LOCALE`, or a valid `locale_t` per the C contract.
    let codeset = unsafe { crate::locale::category_spec_of(loc, crate::locale::LC_CTYPE) }.codeset;
    locale_case(c, true, codeset)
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
    }
}
