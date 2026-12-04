//! Safe locale constants and lookup helpers (`<locale.h>`, `<langinfo.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int};

/// Character classification and case conversion category.
pub const LC_CTYPE: c_int = 0;
/// Numeric formatting category.
pub const LC_NUMERIC: c_int = 1;
/// Date and time formatting category.
pub const LC_TIME: c_int = 2;
/// String collation category.
pub const LC_COLLATE: c_int = 3;
/// Monetary formatting category.
pub const LC_MONETARY: c_int = 4;
/// Message catalog category.
pub const LC_MESSAGES: c_int = 5;
/// Composite of all locale categories.
pub const LC_ALL: c_int = 6;
/// Paper size category.
pub const LC_PAPER: c_int = 7;
/// Name format category.
pub const LC_NAME: c_int = 8;
/// Address format category.
pub const LC_ADDRESS: c_int = 9;
/// Telephone format category.
pub const LC_TELEPHONE: c_int = 10;
/// Measurement unit category.
pub const LC_MEASUREMENT: c_int = 11;
/// Metadata identification category.
pub const LC_IDENTIFICATION: c_int = 12;

/// Bitmasks for `newlocale`.
pub const LC_CTYPE_MASK: c_int = 1 << LC_CTYPE;
/// Numeric mask for `newlocale`.
pub const LC_NUMERIC_MASK: c_int = 1 << LC_NUMERIC;
/// Time mask for `newlocale`.
pub const LC_TIME_MASK: c_int = 1 << LC_TIME;
/// Collation mask for `newlocale`.
pub const LC_COLLATE_MASK: c_int = 1 << LC_COLLATE;
/// Monetary mask for `newlocale`.
pub const LC_MONETARY_MASK: c_int = 1 << LC_MONETARY;
/// Messages mask for `newlocale`.
pub const LC_MESSAGES_MASK: c_int = 1 << LC_MESSAGES;
/// Mask covering every locale category.
pub const LC_ALL_MASK: c_int = 0x1fff;

/// `nl_langinfo` item identifier (`nl_item`).
pub type nl_item = c_int;

/// `nl_langinfo`: codeset name.
pub const CODESET: nl_item = 14;
/// `nl_langinfo`: radix character (`"."`).
pub const RADIXCHAR: nl_item = 65536;
/// `nl_langinfo`: thousands separator (`""`).
pub const THOUSEP: nl_item = 65537;

/// Locale formatting conventions (`struct lconv`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct lconv {
    /// Decimal point character (`"."`).
    pub decimal_point: *mut c_char,
    /// Thousands grouping separator (`""`).
    pub thousands_sep: *mut c_char,
    /// Digit grouping array (`""`).
    pub grouping: *mut c_char,
    /// International currency symbol (`""`).
    pub int_curr_symbol: *mut c_char,
    /// Local currency symbol (`""`).
    pub currency_symbol: *mut c_char,
    /// Monetary decimal point (`""`).
    pub mon_decimal_point: *mut c_char,
    /// Monetary thousands separator (`""`).
    pub mon_thousands_sep: *mut c_char,
    /// Monetary grouping (`""`).
    pub mon_grouping: *mut c_char,
    /// Positive sign (`""`).
    pub positive_sign: *mut c_char,
    /// Negative sign (`""`).
    pub negative_sign: *mut c_char,
    /// International fractional digits (`CHAR_MAX`).
    pub int_frac_digits: c_char,
    /// Local fractional digits (`CHAR_MAX`).
    pub frac_digits: c_char,
    /// Currency symbol precedes positive value (`CHAR_MAX`).
    pub p_cs_precedes: c_char,
    /// Space separates currency symbol from positive value (`CHAR_MAX`).
    pub p_sep_by_space: c_char,
    /// Currency symbol precedes negative value (`CHAR_MAX`).
    pub n_cs_precedes: c_char,
    /// Space separates currency symbol from negative value (`CHAR_MAX`).
    pub n_sep_by_space: c_char,
    /// Positive sign position (`CHAR_MAX`).
    pub p_sign_posn: c_char,
    /// Negative sign position (`CHAR_MAX`).
    pub n_sign_posn: c_char,
    /// International positive cs precedes (`CHAR_MAX`).
    pub int_p_cs_precedes: c_char,
    /// International positive sep by space (`CHAR_MAX`).
    pub int_p_sep_by_space: c_char,
    /// International negative cs precedes (`CHAR_MAX`).
    pub int_n_cs_precedes: c_char,
    /// International negative sep by space (`CHAR_MAX`).
    pub int_n_sep_by_space: c_char,
    /// International positive sign posn (`CHAR_MAX`).
    pub int_p_sign_posn: c_char,
    /// International negative sign posn (`CHAR_MAX`).
    pub int_n_sign_posn: c_char,
}

/// Checks whether an environment locale value selects UTF-8.
pub fn env_is_utf8(val: &[u8]) -> bool {
    val.ends_with(b"UTF-8") || val.ends_with(b"utf8") || val.ends_with(b"UTF8")
}

/// Maps an explicit non-empty locale name (`"C"`, `"POSIX"`, `"C.UTF-8"`, ...) to `Some(is_utf8)`,
/// returning `None` if unsupported (empty string `""` means caller should inspect `LC_ALL`/`LC_CTYPE`/`LANG`).
pub fn parse_explicit_locale_name(bytes: &[u8]) -> Option<bool> {
    match bytes {
        b"C" | b"POSIX" => Some(false),
        b"C.UTF-8" | b"POSIX.UTF-8" | b"en_US.UTF-8" | b"en_GB.UTF-8" | b"en.UTF-8" | b"UTF-8" => {
            Some(true)
        }
        _ => None,
    }
}

/// Returns the static C string literal for `nl_langinfo_l`.
pub const fn langinfo_cstr(item: nl_item, utf8: bool) -> &'static core::ffi::CStr {
    match item {
        CODESET => {
            if utf8 {
                c"UTF-8"
            } else {
                c"ANSI_X3.4-1968"
            }
        }
        RADIXCHAR => c".",
        _ => c"",
    }
}
