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
/// Mask covering every locale category (`LC_ALL_MASK`).
pub const LC_ALL_MASK: c_int = 0x1fbf;

/// `nl_langinfo` item identifier (`nl_item`).
pub type nl_item = c_int;

/// `nl_langinfo`: codeset name.
pub const CODESET: nl_item = 14;
/// `nl_langinfo`: abbreviated weekday 1 (Sun).
pub const ABDAY_1: nl_item = 0x20000;
/// `nl_langinfo`: abbreviated weekday 2 (Mon).
pub const ABDAY_2: nl_item = 0x20001;
/// `nl_langinfo`: abbreviated weekday 3 (Tue).
pub const ABDAY_3: nl_item = 0x20002;
/// `nl_langinfo`: abbreviated weekday 4 (Wed).
pub const ABDAY_4: nl_item = 0x20003;
/// `nl_langinfo`: abbreviated weekday 5 (Thu).
pub const ABDAY_5: nl_item = 0x20004;
/// `nl_langinfo`: abbreviated weekday 6 (Fri).
pub const ABDAY_6: nl_item = 0x20005;
/// `nl_langinfo`: abbreviated weekday 7 (Sat).
pub const ABDAY_7: nl_item = 0x20006;
/// `nl_langinfo`: full weekday 1 (Sunday).
pub const DAY_1: nl_item = 0x20007;
/// `nl_langinfo`: full weekday 2 (Monday).
pub const DAY_2: nl_item = 0x20008;
/// `nl_langinfo`: full weekday 3 (Tuesday).
pub const DAY_3: nl_item = 0x20009;
/// `nl_langinfo`: full weekday 4 (Wednesday).
pub const DAY_4: nl_item = 0x2000a;
/// `nl_langinfo`: full weekday 5 (Thursday).
pub const DAY_5: nl_item = 0x2000b;
/// `nl_langinfo`: full weekday 6 (Friday).
pub const DAY_6: nl_item = 0x2000c;
/// `nl_langinfo`: full weekday 7 (Saturday).
pub const DAY_7: nl_item = 0x2000d;
/// `nl_langinfo`: abbreviated month 1 (Jan).
pub const ABMON_1: nl_item = 0x2000e;
/// `nl_langinfo`: abbreviated month 2 (Feb).
pub const ABMON_2: nl_item = 0x2000f;
/// `nl_langinfo`: abbreviated month 3 (Mar).
pub const ABMON_3: nl_item = 0x20010;
/// `nl_langinfo`: abbreviated month 4 (Apr).
pub const ABMON_4: nl_item = 0x20011;
/// `nl_langinfo`: abbreviated month 5 (May).
pub const ABMON_5: nl_item = 0x20012;
/// `nl_langinfo`: abbreviated month 6 (Jun).
pub const ABMON_6: nl_item = 0x20013;
/// `nl_langinfo`: abbreviated month 7 (Jul).
pub const ABMON_7: nl_item = 0x20014;
/// `nl_langinfo`: abbreviated month 8 (Aug).
pub const ABMON_8: nl_item = 0x20015;
/// `nl_langinfo`: abbreviated month 9 (Sep).
pub const ABMON_9: nl_item = 0x20016;
/// `nl_langinfo`: abbreviated month 10 (Oct).
pub const ABMON_10: nl_item = 0x20017;
/// `nl_langinfo`: abbreviated month 11 (Nov).
pub const ABMON_11: nl_item = 0x20018;
/// `nl_langinfo`: abbreviated month 12 (Dec).
pub const ABMON_12: nl_item = 0x20019;
/// `nl_langinfo`: full month 1 (January).
pub const MON_1: nl_item = 0x2001a;
/// `nl_langinfo`: full month 2 (February).
pub const MON_2: nl_item = 0x2001b;
/// `nl_langinfo`: full month 3 (March).
pub const MON_3: nl_item = 0x2001c;
/// `nl_langinfo`: full month 4 (April).
pub const MON_4: nl_item = 0x2001d;
/// `nl_langinfo`: full month 5 (May).
pub const MON_5: nl_item = 0x2001e;
/// `nl_langinfo`: full month 6 (June).
pub const MON_6: nl_item = 0x2001f;
/// `nl_langinfo`: full month 7 (July).
pub const MON_7: nl_item = 0x20020;
/// `nl_langinfo`: full month 8 (August).
pub const MON_8: nl_item = 0x20021;
/// `nl_langinfo`: full month 9 (September).
pub const MON_9: nl_item = 0x20022;
/// `nl_langinfo`: full month 10 (October).
pub const MON_10: nl_item = 0x20023;
/// `nl_langinfo`: full month 11 (November).
pub const MON_11: nl_item = 0x20024;
/// `nl_langinfo`: full month 12 (December).
pub const MON_12: nl_item = 0x20025;
/// `nl_langinfo`: AM string (`"AM"`).
pub const AM_STR: nl_item = 0x20026;
/// `nl_langinfo`: PM string (`"PM"`).
pub const PM_STR: nl_item = 0x20027;
/// `nl_langinfo`: date and time format (`"%a %b %e %H:%M:%S %Y"`).
pub const D_T_FMT: nl_item = 0x20028;
/// `nl_langinfo`: date format (`"%m/%d/%y"`).
pub const D_FMT: nl_item = 0x20029;
/// `nl_langinfo`: time format (`"%H:%M:%S"`).
pub const T_FMT: nl_item = 0x2002a;
/// `nl_langinfo`: 12-hour time format (`"%I:%M:%S %p"`).
pub const T_FMT_AMPM: nl_item = 0x2002b;
/// `nl_langinfo`: era description segments.
pub const ERA: nl_item = 0x2002c;
/// `nl_langinfo`: era date format.
pub const ERA_D_FMT: nl_item = 0x2002e;
/// `nl_langinfo`: alternative symbols for digits.
pub const ALT_DIGITS: nl_item = 0x2002f;
/// `nl_langinfo`: era date and time format.
pub const ERA_D_T_FMT: nl_item = 0x20030;
/// `nl_langinfo`: era time format.
pub const ERA_T_FMT: nl_item = 0x20031;
/// `nl_langinfo`: currency symbol string (`CRNCYSTR`).
pub const CRNCYSTR: nl_item = 0x4000f;
/// `nl_langinfo`: positive response regex (`"^[yY]"`).
pub const YESEXPR: nl_item = 0x50000;
/// `nl_langinfo`: negative response regex (`"^[nN]"`).
pub const NOEXPR: nl_item = 0x50001;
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
        ABDAY_1 => c"Sun",
        ABDAY_2 => c"Mon",
        ABDAY_3 => c"Tue",
        ABDAY_4 => c"Wed",
        ABDAY_5 => c"Thu",
        ABDAY_6 => c"Fri",
        ABDAY_7 => c"Sat",
        DAY_1 => c"Sunday",
        DAY_2 => c"Monday",
        DAY_3 => c"Tuesday",
        DAY_4 => c"Wednesday",
        DAY_5 => c"Thursday",
        DAY_6 => c"Friday",
        DAY_7 => c"Saturday",
        ABMON_1 => c"Jan",
        ABMON_2 => c"Feb",
        ABMON_3 => c"Mar",
        ABMON_4 => c"Apr",
        ABMON_5 => c"May",
        ABMON_6 => c"Jun",
        ABMON_7 => c"Jul",
        ABMON_8 => c"Aug",
        ABMON_9 => c"Sep",
        ABMON_10 => c"Oct",
        ABMON_11 => c"Nov",
        ABMON_12 => c"Dec",
        MON_1 => c"January",
        MON_2 => c"February",
        MON_3 => c"March",
        MON_4 => c"April",
        MON_5 => c"May",
        MON_6 => c"June",
        MON_7 => c"July",
        MON_8 => c"August",
        MON_9 => c"September",
        MON_10 => c"October",
        MON_11 => c"November",
        MON_12 => c"December",
        AM_STR => c"AM",
        PM_STR => c"PM",
        D_T_FMT => c"%a %b %e %H:%M:%S %Y",
        D_FMT => c"%m/%d/%y",
        T_FMT => c"%H:%M:%S",
        T_FMT_AMPM => c"%I:%M:%S %p",
        YESEXPR => c"^[yY]",
        NOEXPR => c"^[nN]",
        RADIXCHAR => c".",
        _ => c"",
    }
}
