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

/// Character encoding for a locale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codeset {
    /// US-ASCII / ANSI_X3.4-1968 (7-bit only; bytes 0x80-0xFF are invalid).
    Ascii,
    /// UTF-8 (variable-width; `MB_CUR_MAX` = 4).
    Utf8,
    /// ISO-8859-1 / Latin-1 (8-bit; every byte maps directly to its Unicode code point).
    Iso8859_1,
    /// ISO-8859-2 / Latin-2 (Central European).
    Iso8859_2,
    /// ISO-8859-9 / Latin-5 (Turkish).
    Iso8859_9,
    /// EUC-JP (Japanese; `MB_CUR_MAX` = 3).
    EucJp,
    /// EUC-TW (Traditional Chinese; `MB_CUR_MAX` = 4).
    EucTw,
    /// BIG5-HKSCS (Hong Kong Traditional Chinese; `MB_CUR_MAX` = 2, stateful).
    Big5Hkscs,
}

impl Codeset {
    /// Returns `true` when the codeset is UTF-8.
    #[inline]
    pub const fn is_utf8(self) -> bool {
        matches!(self, Codeset::Utf8)
    }

    /// Returns the maximum multibyte sequence length for `MB_CUR_MAX`.
    #[inline]
    pub const fn mb_cur_max(self) -> usize {
        match self {
            Codeset::Utf8 => 4,
            Codeset::EucJp => 3,
            Codeset::EucTw => 4,
            Codeset::Big5Hkscs => 2,
            _ => 1,
        }
    }
}

/// Language identifier (ISO 639-1 two-letter code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LangId {
    /// C / POSIX pseudo-locale.
    C,
    /// English.
    En,
    /// German.
    De,
    /// French.
    Fr,
    /// Spanish.
    Es,
    /// Polish.
    Pl,
    /// Russian.
    Ru,
    /// Japanese.
    Ja,
    /// Chinese.
    Zh,
    /// Turkish.
    Tr,
    /// Croatian / Bosnian / Serbian (Latin).
    Hr,
    /// Hindi.
    Hi,
    /// Greek.
    El,
    /// Tajik.
    Tg,
    /// Unknown / other.
    Unknown,
}

/// Parsed locale specification (codeset + language).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocaleSpec {
    /// Character encoding for this locale.
    pub codeset: Codeset,
    /// Language identifier.
    pub lang: LangId,
}

impl LocaleSpec {
    /// C / POSIX locale with ASCII encoding.
    pub const fn c() -> Self {
        Self {
            codeset: Codeset::Ascii,
            lang: LangId::C,
        }
    }
    /// C.UTF-8 locale.
    pub const fn c_utf8() -> Self {
        Self {
            codeset: Codeset::Utf8,
            lang: LangId::C,
        }
    }
    /// Returns `true` when the codeset is UTF-8.
    #[inline]
    pub const fn is_utf8(self) -> bool {
        self.codeset.is_utf8()
    }
}

/// Locale-specific monetary formatting data (safe, no raw pointers).
#[derive(Clone, Copy, Debug)]
pub struct LocaleMonetary {
    /// ISO 4217 currency code, e.g. `b"USD"`.
    pub int_curr_symbol: &'static [u8],
    /// Separator inserted between int_curr_symbol and value (e.g. `b' '` for `"USD "`).
    pub int_curr_sep: u8,
    /// National currency symbol (UTF-8), e.g. `b"$"`, `b"\xe2\x82\xac"` (€).
    pub currency_symbol: &'static [u8],
    /// Monetary decimal point bytes, e.g. `b"."` or `b","`.
    pub mon_decimal_point: &'static [u8],
    /// Monetary thousands separator bytes.
    pub mon_thousands_sep: &'static [u8],
    /// Grouping array: each byte is a group size from the right; `0` = repeat last;
    /// `127` = no further grouping.
    pub mon_grouping: &'static [u8],
    /// String prepended for positive values (usually empty).
    pub positive_sign: &'static [u8],
    /// String prepended/appended for negative values, e.g. `b"-"`.
    pub negative_sign: &'static [u8],
    /// Fractional digits for `%n` (national).
    pub frac_digits: u8,
    /// Fractional digits for `%i` (international).
    pub int_frac_digits: u8,
    // ---- national currency (%n) ----
    /// `true` if currency symbol precedes the value.
    pub p_cs_precedes: bool,
    /// Spacing for positive: 0=none, 1=space, 2=use `int_curr_sep`.
    pub p_sep_by_space: u8,
    /// `true` if currency symbol precedes negative value.
    pub n_cs_precedes: bool,
    /// Spacing for negative.
    pub n_sep_by_space: u8,
    /// Sign position for positive: 1=sign precedes value+symbol, 4=sign follows symbol.
    pub p_sign_posn: u8,
    /// Sign position for negative.
    pub n_sign_posn: u8,
    // ---- international currency (%i) ----
    /// `true` if int_curr_symbol precedes positive value.
    pub int_p_cs_precedes: bool,
    /// Spacing for positive international.
    pub int_p_sep_by_space: u8,
    /// `true` if int_curr_symbol precedes negative value.
    pub int_n_cs_precedes: bool,
    /// Spacing for negative international.
    pub int_n_sep_by_space: u8,
    /// Sign position for positive international.
    pub int_p_sign_posn: u8,
    /// Sign position for negative international.
    pub int_n_sign_posn: u8,
}

// ── Monetary locale data ─────────────────────────────────────────────────────

/// en_US monetary conventions (ISO-8859-1 and UTF-8 share the same monetary data).
pub static MONETARY_EN_US: LocaleMonetary = LocaleMonetary {
    int_curr_symbol: b"USD",
    int_curr_sep: b' ',
    currency_symbol: b"$",
    mon_decimal_point: b".",
    mon_thousands_sep: b",",
    mon_grouping: &[3, 0],
    positive_sign: b"",
    negative_sign: b"-",
    frac_digits: 2,
    int_frac_digits: 2,
    p_cs_precedes: true,
    p_sep_by_space: 0,
    n_cs_precedes: true,
    n_sep_by_space: 0,
    p_sign_posn: 1,
    n_sign_posn: 1,
    int_p_cs_precedes: true,
    int_p_sep_by_space: 2,
    int_n_cs_precedes: true,
    int_n_sep_by_space: 2,
    int_p_sign_posn: 1,
    int_n_sign_posn: 1,
};

/// de_DE monetary conventions (UTF-8; euro, German grouping).
pub static MONETARY_DE_DE: LocaleMonetary = LocaleMonetary {
    int_curr_symbol: b"EUR",
    int_curr_sep: b' ',
    currency_symbol: b"\xe2\x82\xac", // €
    mon_decimal_point: b",",
    mon_thousands_sep: b".",
    mon_grouping: &[3, 0],
    positive_sign: b"",
    negative_sign: b"-",
    frac_digits: 2,
    int_frac_digits: 2,
    p_cs_precedes: false,
    p_sep_by_space: 1,
    n_cs_precedes: false,
    n_sep_by_space: 1,
    p_sign_posn: 1,
    n_sign_posn: 1,
    int_p_cs_precedes: false,
    int_p_sep_by_space: 2,
    int_n_cs_precedes: false,
    int_n_sep_by_space: 2,
    int_p_sign_posn: 1,
    int_n_sign_posn: 1,
};

/// tg_TJ monetary conventions (Tajik; narrow no-break space U+202F as thousands sep).
pub static MONETARY_TG_TJ: LocaleMonetary = LocaleMonetary {
    int_curr_symbol: b"TJS",
    int_curr_sep: b' ',
    currency_symbol: b"\xd1\x80\xd1\x83\xd0\xb1", // руб
    mon_decimal_point: b".",
    mon_thousands_sep: b"\xe2\x80\xaf", // U+202F narrow no-break space
    mon_grouping: &[3, 0],
    positive_sign: b"",
    negative_sign: b"-",
    frac_digits: 2,
    int_frac_digits: 2,
    p_cs_precedes: false,
    p_sep_by_space: 1,
    n_cs_precedes: false,
    n_sep_by_space: 1,
    p_sign_posn: 1,
    n_sign_posn: 1,
    int_p_cs_precedes: false,
    int_p_sep_by_space: 2,
    int_n_cs_precedes: false,
    int_n_sep_by_space: 2,
    int_p_sign_posn: 1,
    int_n_sign_posn: 1,
};

/// hr_HR monetary conventions (Croatian; euro, German-style grouping).
pub static MONETARY_HR_HR: LocaleMonetary = LocaleMonetary {
    int_curr_symbol: b"EUR",
    int_curr_sep: b' ',
    currency_symbol: b"\xe2\x82\xac", // €
    mon_decimal_point: b",",
    mon_thousands_sep: b".",
    mon_grouping: &[3, 0],
    positive_sign: b"",
    negative_sign: b"-",
    frac_digits: 2,
    int_frac_digits: 2,
    p_cs_precedes: false,
    p_sep_by_space: 1,
    n_cs_precedes: false,
    n_sep_by_space: 1,
    p_sign_posn: 1,
    n_sign_posn: 1,
    int_p_cs_precedes: true,
    int_p_sep_by_space: 2,
    int_n_cs_precedes: true,
    int_n_sep_by_space: 2,
    int_p_sign_posn: 1,
    int_n_sign_posn: 1,
};

/// hi_IN monetary conventions (Indian; Indian grouping 3,2,2,...).
pub static MONETARY_HI_IN: LocaleMonetary = LocaleMonetary {
    int_curr_symbol: b"INR",
    int_curr_sep: b' ',
    currency_symbol: b"\xe2\x82\xb9", // ₹ U+20B9
    mon_decimal_point: b".",
    mon_thousands_sep: b",",
    mon_grouping: &[3, 2, 0],
    positive_sign: b"",
    negative_sign: b"-",
    frac_digits: 2,
    int_frac_digits: 2,
    p_cs_precedes: true,
    p_sep_by_space: 0,
    n_cs_precedes: true,
    n_sep_by_space: 0,
    p_sign_posn: 1,
    n_sign_posn: 1,
    int_p_cs_precedes: true,
    int_p_sep_by_space: 0,
    int_n_cs_precedes: true,
    int_n_sep_by_space: 0,
    int_p_sign_posn: 1,
    int_n_sign_posn: 1,
};

/// el_GR monetary conventions (Greek; euro, no space between value and symbol).
pub static MONETARY_EL_GR: LocaleMonetary = LocaleMonetary {
    int_curr_symbol: b"EUR",
    int_curr_sep: b' ',
    currency_symbol: b"\xe2\x82\xac", // €
    mon_decimal_point: b",",
    mon_thousands_sep: b".",
    mon_grouping: &[3, 0],
    positive_sign: b"",
    negative_sign: b"-",
    frac_digits: 2,
    int_frac_digits: 2,
    p_cs_precedes: false,
    p_sep_by_space: 0,
    n_cs_precedes: false,
    n_sep_by_space: 0,
    p_sign_posn: 1,
    n_sign_posn: 1,
    int_p_cs_precedes: false,
    int_p_sep_by_space: 0,
    int_n_cs_precedes: false,
    int_n_sep_by_space: 0,
    int_p_sign_posn: 1,
    int_n_sign_posn: 1,
};

/// C/POSIX monetary conventions (all CHAR_MAX / empty).
pub static MONETARY_C: LocaleMonetary = LocaleMonetary {
    int_curr_symbol: b"",
    int_curr_sep: b' ',
    currency_symbol: b"",
    mon_decimal_point: b".",
    mon_thousands_sep: b"",
    mon_grouping: &[127],
    positive_sign: b"",
    negative_sign: b"",
    frac_digits: 127,
    int_frac_digits: 127,
    p_cs_precedes: true,
    p_sep_by_space: 0,
    n_cs_precedes: true,
    n_sep_by_space: 0,
    p_sign_posn: 1,
    n_sign_posn: 1,
    int_p_cs_precedes: true,
    int_p_sep_by_space: 0,
    int_n_cs_precedes: true,
    int_n_sep_by_space: 0,
    int_p_sign_posn: 1,
    int_n_sign_posn: 1,
};

/// Returns the monetary conventions for a [`LocaleSpec`].
pub fn locale_monetary(spec: LocaleSpec) -> &'static LocaleMonetary {
    match spec.lang {
        LangId::En => &MONETARY_EN_US,
        LangId::De => &MONETARY_DE_DE,
        LangId::Tg => &MONETARY_TG_TJ,
        LangId::Hr => &MONETARY_HR_HR,
        LangId::Hi => &MONETARY_HI_IN,
        LangId::El => &MONETARY_EL_GR,
        _ => &MONETARY_C,
    }
}

// ── Locale name parsing ───────────────────────────────────────────────────────

/// Normalizes a codeset name (strips `-`, `_`, `.`, spaces; uppercases).
///
/// Dots are stripped so `ANSI_X3.4-1968` normalizes to `ANSIX341968`.
fn normalize_codeset(raw: &[u8], out: &mut [u8; 32]) -> usize {
    let mut n = 0usize;
    for &b in raw {
        if matches!(b, b'-' | b'_' | b'.' | b' ') {
            continue;
        }
        if n >= out.len() {
            return n;
        }
        out[n] = b.to_ascii_uppercase();
        n += 1;
    }
    n
}

/// Parses a codeset suffix (the part after `.` in a locale name).
fn parse_codeset_part(raw: &[u8]) -> Option<Codeset> {
    let mut norm = [0u8; 32];
    let n = normalize_codeset(raw, &mut norm);
    Some(match &norm[..n] {
        b"UTF8" => Codeset::Utf8,
        b"ANSIX341968" | b"ANSI" | b"ASCII" | b"USASCII" | b"ISO646US" | b"646" => Codeset::Ascii,
        b"ISO88591" | b"LATIN1" | b"L1" => Codeset::Iso8859_1,
        b"ISO88592" | b"LATIN2" | b"L2" => Codeset::Iso8859_2,
        b"ISO88599" | b"LATIN5" | b"L5" => Codeset::Iso8859_9,
        b"EUCJP" | b"UJIS" => Codeset::EucJp,
        b"EUCTW" => Codeset::EucTw,
        b"BIG5HKSCS" => Codeset::Big5Hkscs,
        _ => return None,
    })
}

/// Parses a locale language prefix (up to the first `.` or end of string).
fn parse_lang_part(raw: &[u8]) -> LangId {
    if raw.len() < 2 {
        return LangId::Unknown;
    }
    let lo = [raw[0].to_ascii_lowercase(), raw[1].to_ascii_lowercase()];
    match &lo {
        b"en" => LangId::En,
        b"de" => LangId::De,
        b"fr" => LangId::Fr,
        b"es" => LangId::Es,
        b"pl" => LangId::Pl,
        b"ru" => LangId::Ru,
        b"ja" => LangId::Ja,
        b"zh" => LangId::Zh,
        b"tr" => LangId::Tr,
        b"hr" | b"bs" | b"sr" => LangId::Hr,
        b"hi" | b"mr" | b"ne" => LangId::Hi,
        b"el" => LangId::El,
        b"tg" => LangId::Tg,
        _ => LangId::Unknown,
    }
}

/// Parses an explicit locale name into a [`LocaleSpec`].
///
/// Returns `None` for unsupported encodings. An empty `bytes` slice should be
/// handled by the caller (inspect `LC_ALL`/`LC_CTYPE`/`LANG` environment).
pub fn parse_locale_spec(bytes: &[u8]) -> Option<LocaleSpec> {
    // Fast path for exact matches.
    match bytes {
        b"C" | b"POSIX" => return Some(LocaleSpec::c()),
        b"C.UTF-8" | b"POSIX.UTF-8" | b"UTF-8" => return Some(LocaleSpec::c_utf8()),
        _ => {}
    }
    // Find the codeset part after the first '.'.
    let Some(dot) = bytes.iter().position(|&b| b == b'.') else {
        // No dot → try to interpret the whole string as a codeset (e.g. "UTF-8").
        let codeset = parse_codeset_part(bytes)?;
        return Some(LocaleSpec {
            codeset,
            lang: LangId::Unknown,
        });
    };
    let lang_country = &bytes[..dot];
    let codeset_part = &bytes[dot + 1..];
    let codeset = parse_codeset_part(codeset_part)?;
    let lang = parse_lang_part(lang_country);
    // Reject locales whose language prefix we do not recognise.  Returning
    // `None` causes `setlocale` to return NULL (locale not supported), which
    // is the POSIX-specified behaviour for unsupported locales.  Without this
    // guard, unknown-language locales would silently fall back to the C locale
    // while still returning a non-NULL pointer, causing callers to believe the
    // locale was successfully installed and then produce wrong output.
    if lang == LangId::Unknown {
        return None;
    }
    Some(LocaleSpec { codeset, lang })
}

/// Checks whether an environment locale value selects UTF-8.
pub fn env_is_utf8(val: &[u8]) -> bool {
    val.ends_with(b"UTF-8") || val.ends_with(b"utf8") || val.ends_with(b"UTF8")
}

/// Maps an explicit non-empty locale name to `Some(is_utf8)`.
///
/// Returns `None` if unsupported (empty `""` means caller should inspect the environment).
/// Calls [`parse_locale_spec`] internally.
pub fn parse_explicit_locale_name(bytes: &[u8]) -> Option<bool> {
    parse_locale_spec(bytes).map(|s| s.codeset.is_utf8())
}

/// Returns the static C string literal for `nl_langinfo_l` given a full [`LocaleSpec`].
pub fn langinfo_cstr_spec(item: nl_item, spec: LocaleSpec) -> &'static core::ffi::CStr {
    if item == CODESET {
        return match spec.codeset {
            Codeset::Utf8 => c"UTF-8",
            Codeset::Ascii => c"ANSI_X3.4-1968",
            Codeset::Iso8859_1 => c"ISO-8859-1",
            Codeset::Iso8859_2 => c"ISO-8859-2",
            Codeset::Iso8859_9 => c"ISO-8859-9",
            Codeset::EucJp => c"EUC-JP",
            Codeset::EucTw => c"EUC-TW",
            Codeset::Big5Hkscs => c"BIG5-HKSCS",
        };
    }
    langinfo_cstr(item, spec.codeset.is_utf8())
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

/// Maps a codeset name (`UTF-8`, `ISO-8859-1`, `EUC-JP`, ...) to a [`Codeset`].
///
/// Accepts the spellings found in locale names and in the `CODESET` item of
/// compiled locale files. Returns `None` for charsets without built-in support.
pub fn codeset_from_name(raw: &[u8]) -> Option<Codeset> {
    parse_codeset_part(raw)
}

/// Maps the language prefix of a locale name (`de_DE`, `ja`) to a [`LangId`].
pub fn lang_from_locale_name(raw: &[u8]) -> LangId {
    parse_lang_part(raw)
}
