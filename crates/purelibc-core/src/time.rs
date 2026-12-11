//! Pure `#![forbid(unsafe_code)]` calendar math, `strftime`, and `strptime`.

use core::ffi::{c_char, c_int, c_long};

use crate::locale::LangId;
use crate::types::{time_t, tm};

/// `CLOCKS_PER_SEC` per POSIX.
pub const CLOCKS_PER_SEC: c_long = 1_000_000;
/// `CLOCK_REALTIME`.
pub const CLOCK_REALTIME: c_int = 0;
/// `CLOCK_MONOTONIC`.
pub const CLOCK_MONOTONIC: c_int = 1;
/// `CLOCK_PROCESS_CPUTIME_ID`.
pub const CLOCK_PROCESS_CPUTIME_ID: c_int = 2;
/// `CLOCK_THREAD_CPUTIME_ID`.
pub const CLOCK_THREAD_CPUTIME_ID: c_int = 3;
/// `CLOCK_MONOTONIC_RAW`.
pub const CLOCK_MONOTONIC_RAW: c_int = 4;
/// `CLOCK_REALTIME_COARSE`.
pub const CLOCK_REALTIME_COARSE: c_int = 5;
/// `CLOCK_MONOTONIC_COARSE`.
pub const CLOCK_MONOTONIC_COARSE: c_int = 6;
/// `CLOCK_BOOTTIME`.
pub const CLOCK_BOOTTIME: c_int = 7;
/// Flag to `clock_nanosleep`: absolute timestamp.
pub const TIMER_ABSTIME: c_int = 1;

/// Whether `year` is a Gregorian leap year.
pub const fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const YDAYS_BEFORE_MONTH: [[i64; 12]; 2] = [
    [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334],
    [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335],
];

/// Howard Hinnant's civil-from-days algorithm: maps days since 1970-01-01 to
/// `(year, month 0..11, mday 1..31, yday 0..365, wday 0..6)`.
pub const fn civil_from_days(days: i64) -> (i64, i64, i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let mon = m - 1;
    let leap = if is_leap(year) { 1 } else { 0 };
    let yday = YDAYS_BEFORE_MONTH[leap][mon as usize] + (d - 1);
    let wday = (days + 4).rem_euclid(7);
    (year, mon, d, yday, wday)
}

/// Howard Hinnant's days-from-civil algorithm: maps `(year, month 0..11, mday 1..31)`
/// to days since 1970-01-01.
pub const fn days_from_civil(year: i64, mon0: i64, mday: i64) -> i64 {
    let m = mon0 + 1;
    let y = year - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + mday - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Static `"UTC"` C-string pointer for `tm_zone`.
pub const UTC_ZONE_PTR: *const c_char = c"UTC".as_ptr();

/// Breaks Unix epoch seconds into a UTC `struct tm`. Returns `None` on `tm_year` overflow.
pub fn gmtime_from_epoch(t: time_t) -> Option<tm> {
    let days = t.div_euclid(86_400);
    let rem = t.rem_euclid(86_400);
    let (year, mon, mday, yday, wday) = civil_from_days(days);
    let tm_year = c_int::try_from(year - 1900).ok()?;
    Some(tm {
        tm_sec: (rem % 60) as c_int,
        tm_min: ((rem / 60) % 60) as c_int,
        tm_hour: (rem / 3600) as c_int,
        tm_mday: mday as c_int,
        tm_mon: mon as c_int,
        tm_year,
        tm_wday: wday as c_int,
        tm_yday: yday as c_int,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: UTC_ZONE_PTR,
    })
}

/// Normalizes `t` in place and returns Unix epoch seconds.
pub fn tm_to_epoch_i64(t: &mut tm) -> i64 {
    let mut sec = i64::from(t.tm_sec);
    let mut min = i64::from(t.tm_min) + sec.div_euclid(60);
    sec = sec.rem_euclid(60);

    let mut hour = i64::from(t.tm_hour) + min.div_euclid(60);
    min = min.rem_euclid(60);

    let extra_days = hour.div_euclid(24);
    hour = hour.rem_euclid(24);

    let mut mon = i64::from(t.tm_mon);
    let year = i64::from(t.tm_year) + 1900 + mon.div_euclid(12);
    mon = mon.rem_euclid(12);

    let days = days_from_civil(year, mon, 1) + (i64::from(t.tm_mday) - 1) + extra_days;
    let (nyear, nmon, nmday, nyday, nwday) = civil_from_days(days);

    if let Ok(y) = c_int::try_from(nyear - 1900) {
        t.tm_year = y;
    }
    t.tm_mon = nmon as c_int;
    t.tm_mday = nmday as c_int;
    t.tm_hour = hour as c_int;
    t.tm_min = min as c_int;
    t.tm_sec = sec as c_int;
    t.tm_yday = nyday as c_int;
    t.tm_wday = nwday as c_int;
    t.tm_isdst = 0;
    t.tm_gmtoff = 0;
    t.tm_zone = UTC_ZONE_PTR;

    days * 86_400 + hour * 3600 + min * 60 + sec
}

pub(crate) const WDAY_ABBR: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
pub(crate) const WDAY_FULL: [&[u8]; 7] = [
    b"Sunday",
    b"Monday",
    b"Tuesday",
    b"Wednesday",
    b"Thursday",
    b"Friday",
    b"Saturday",
];
pub(crate) const MON_ABBR: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];
pub(crate) const MON_FULL: [&[u8]; 12] = [
    b"January",
    b"February",
    b"March",
    b"April",
    b"May",
    b"June",
    b"July",
    b"August",
    b"September",
    b"October",
    b"November",
    b"December",
];

// ── Locale-specific calendar name data ───────────────────────────────────────

/// Locale-specific calendar names used by `strptime`.
///
/// All string slices are raw bytes in the locale's native encoding (e.g. EUC-JP for Japanese,
/// UTF-8 for European UTF-8 locales).  `strptime` does case-insensitive ASCII matching so
/// lowercase and uppercase ASCII names both work; non-ASCII bytes are compared exactly.
pub struct LocaleTimeData {
    /// Abbreviated weekday names `[0=Sun … 6=Sat]`.
    pub abday: [&'static [u8]; 7],
    /// Full weekday names.
    pub day: [&'static [u8]; 7],
    /// Abbreviated month names (genitive/only form) `[0=Jan … 11=Dec]`.
    pub abmon: [&'static [u8]; 12],
    /// Full month names (genitive/only form).
    pub mon: [&'static [u8]; 12],
    /// Abbreviated month names nominative form for `%Ob`.  `None` if same as `abmon`.
    pub abmon_nom: Option<[&'static [u8]; 12]>,
    /// Full month names nominative form for `%OB`.  `None` if same as `mon`.
    pub mon_nom: Option<[&'static [u8]; 12]>,
    /// AM string for `%p`.
    pub am_str: &'static [u8],
    /// PM string for `%p`.
    pub pm_str: &'static [u8],
}

/// English (C / POSIX / en_US / en_GB / …) calendar names.
pub static LOCALE_TIME_EN: LocaleTimeData = LocaleTimeData {
    abday: [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"],
    day: [
        b"Sunday",
        b"Monday",
        b"Tuesday",
        b"Wednesday",
        b"Thursday",
        b"Friday",
        b"Saturday",
    ],
    abmon: [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ],
    mon: [
        b"January",
        b"February",
        b"March",
        b"April",
        b"May",
        b"June",
        b"July",
        b"August",
        b"September",
        b"October",
        b"November",
        b"December",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// German (de_DE / de_AT / …) calendar names.
pub static LOCALE_TIME_DE: LocaleTimeData = LocaleTimeData {
    abday: [b"So", b"Mo", b"Di", b"Mi", b"Do", b"Fr", b"Sa"],
    day: [
        b"Sonntag",
        b"Montag",
        b"Dienstag",
        b"Mittwoch",
        b"Donnerstag",
        b"Freitag",
        b"Samstag",
    ],
    abmon: [
        b"Jan", b"Feb", b"M\xe4r", b"Apr", b"Mai", b"Jun", b"Jul", b"Aug", b"Sep", b"Okt", b"Nov",
        b"Dez",
    ],
    mon: [
        b"Januar",
        b"Februar",
        b"M\xe4rz",
        b"April",
        b"Mai",
        b"Juni",
        b"Juli",
        b"August",
        b"September",
        b"Oktober",
        b"November",
        b"Dezember",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// French (fr_FR / fr_BE / …) UTF-8 calendar names.
pub static LOCALE_TIME_FR: LocaleTimeData = LocaleTimeData {
    abday: [
        b"dim.", b"lun.", b"mar.", b"mer.", b"jeu.", b"ven.", b"sam.",
    ],
    day: [
        b"dimanche",
        b"lundi",
        b"mardi",
        b"mercredi",
        b"jeudi",
        b"vendredi",
        b"samedi",
    ],
    abmon: [
        b"janv.",
        b"f\xc3\xa9vr.",
        b"mars",
        b"avr.",
        b"mai",
        b"juin",
        b"juil.",
        b"ao\xc3\xbbt",
        b"sept.",
        b"oct.",
        b"nov.",
        b"d\xc3\xa9c.",
    ],
    mon: [
        b"janvier",
        b"f\xc3\xa9vrier",
        b"mars",
        b"avril",
        b"mai",
        b"juin",
        b"juillet",
        b"ao\xc3\xbbt",
        b"septembre",
        b"octobre",
        b"novembre",
        b"d\xc3\xa9cembre",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// Spanish (es_ES / es_MX / …) UTF-8 calendar names.
pub static LOCALE_TIME_ES: LocaleTimeData = LocaleTimeData {
    abday: [
        b"dom",
        b"lun",
        b"mar",
        b"mi\xc3\xa9",
        b"jue",
        b"vie",
        b"s\xc3\xa1b",
    ],
    day: [
        b"domingo",
        b"lunes",
        b"martes",
        b"mi\xc3\xa9rcoles",
        b"jueves",
        b"viernes",
        b"s\xc3\xa1bado",
    ],
    abmon: [
        b"ene", b"feb", b"mar", b"abr", b"may", b"jun", b"jul", b"ago", b"sep", b"oct", b"nov",
        b"dic",
    ],
    mon: [
        b"enero",
        b"febrero",
        b"marzo",
        b"abril",
        b"mayo",
        b"junio",
        b"julio",
        b"agosto",
        b"septiembre",
        b"octubre",
        b"noviembre",
        b"diciembre",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// Polish (pl_PL) UTF-8 calendar names.
/// Genitive and nominative differ for months — strptime tries all forms.
pub static LOCALE_TIME_PL: LocaleTimeData = LocaleTimeData {
    abday: [b"nie", b"pon", b"wt", b"\xc5\x9bro", b"czw", b"pt", b"sob"],
    day: [
        b"niedziela",
        b"poniedzia\xc5\x82ek",
        b"wtorek",
        b"\xc5\x9broda",
        b"czwartek",
        b"pi\xc4\x85tek",
        b"sobota",
    ],
    // Abbreviated genitive (matches abbreviated nominative for most months)
    abmon: [
        b"sty",
        b"lut",
        b"mar",
        b"kwi",
        b"maj",
        b"cze",
        b"lip",
        b"sie",
        b"wrz",
        b"pa\xc5\xba",
        b"lis",
        b"gru",
    ],
    // Full genitive
    mon: [
        b"stycznia",
        b"lutego",
        b"marca",
        b"kwietnia",
        b"maja",
        b"czerwca",
        b"lipca",
        b"sierpnia",
        b"wrze\xc5\x9bnia",
        b"pa\xc5\xbadziernika",
        b"listopada",
        b"grudnia",
    ],
    // Abbreviated nominative (same as genitive for Polish abbreviated months)
    abmon_nom: Some([
        b"sty",
        b"lut",
        b"mar",
        b"kwi",
        b"maj",
        b"cze",
        b"lip",
        b"sie",
        b"wrz",
        b"pa\xc5\xba",
        b"lis",
        b"gru",
    ]),
    // Full nominative
    mon_nom: Some([
        b"stycze\xc5\x84",
        b"luty",
        b"marzec",
        b"kwiecie\xc5\x84",
        b"maj",
        b"czerwiec",
        b"lipiec",
        b"sierpie\xc5\x84",
        b"wrzesie\xc5\x84",
        b"pa\xc5\xbadziernik",
        b"listopad",
        b"grudzie\xc5\x84",
    ]),
    am_str: b"AM",
    pm_str: b"PM",
};

/// Russian (ru_RU) UTF-8 calendar names.
/// Genitive and nominative differ for May (мая vs май).
pub static LOCALE_TIME_RU: LocaleTimeData = LocaleTimeData {
    abday: [
        b"\xd0\xb2\xd1\x81",
        b"\xd0\xbf\xd0\xbd",
        b"\xd0\xb2\xd1\x82",
        b"\xd1\x81\xd1\x80",
        b"\xd1\x87\xd1\x82",
        b"\xd0\xbf\xd1\x82",
        b"\xd1\x81\xd0\xb1",
    ],
    day: [
        b"\xd0\xb2\xd0\xbe\xd1\x81\xd0\xba\xd1\x80\xd0\xb5\xd1\x81\xd0\xb5\xd0\xbd\xd1\x8c\xd0\xb5",
        b"\xd0\xbf\xd0\xbe\xd0\xbd\xd0\xb5\xd0\xb4\xd0\xb5\xd0\xbb\xd1\x8c\xd0\xbd\xd0\xb8\xd0\xba",
        b"\xd0\xb2\xd1\x82\xd0\xbe\xd1\x80\xd0\xbd\xd0\xb8\xd0\xba",
        b"\xd1\x81\xd1\x80\xd0\xb5\xd0\xb4\xd0\xb0",
        b"\xd1\x87\xd0\xb5\xd1\x82\xd0\xb2\xd0\xb5\xd1\x80\xd0\xb3",
        b"\xd0\xbf\xd1\x8f\xd1\x82\xd0\xbd\xd0\xb8\xd1\x86\xd0\xb0",
        b"\xd1\x81\xd1\x83\xd0\xb1\xd0\xb1\xd0\xbe\xd1\x82\xd0\xb0",
    ],
    // Abbreviated genitive months (Russian uses genitive with dates)
    abmon: [
        b"\xd1\x8f\xd0\xbd\xd0\xb2", // янв
        b"\xd1\x84\xd0\xb5\xd0\xb2", // фев
        b"\xd0\xbc\xd0\xb0\xd1\x80", // мар
        b"\xd0\xb0\xd0\xbf\xd1\x80", // апр
        b"\xd0\xbc\xd0\xb0\xd1\x8f", // мая  (genitive)
        b"\xd0\xb8\xd1\x8e\xd0\xbd", // июн
        b"\xd0\xb8\xd1\x8e\xd0\xbb", // июл
        b"\xd0\xb0\xd0\xb2\xd0\xb3", // авг
        b"\xd1\x81\xd0\xb5\xd0\xbd", // сен
        b"\xd0\xbe\xd0\xba\xd1\x82", // окт
        b"\xd0\xbd\xd0\xbe\xd1\x8f", // ноя
        b"\xd0\xb4\xd0\xb5\xd0\xba", // дек
    ],
    // Full genitive months
    mon: [
        b"\xd1\x8f\xd0\xbd\xd0\xb2\xd0\xb0\xd1\x80\xd1\x8f", // января
        b"\xd1\x84\xd0\xb5\xd0\xb2\xd1\x80\xd0\xb0\xd0\xbb\xd1\x8f", // февраля
        b"\xd0\xbc\xd0\xb0\xd1\x80\xd1\x82\xd0\xb0",         // марта
        b"\xd0\xb0\xd0\xbf\xd1\x80\xd0\xb5\xd0\xbb\xd1\x8f", // апреля
        b"\xd0\xbc\xd0\xb0\xd1\x8f",                         // мая
        b"\xd0\xb8\xd1\x8e\xd0\xbd\xd1\x8f",                 // июня
        b"\xd0\xb8\xd1\x8e\xd0\xbb\xd1\x8f",                 // июля
        b"\xd0\xb0\xd0\xb2\xd0\xb3\xd1\x83\xd1\x81\xd1\x82\xd0\xb0", // августа
        b"\xd1\x81\xd0\xb5\xd0\xbd\xd1\x82\xd1\x8f\xd0\xb1\xd1\x80\xd1\x8f", // сентября
        b"\xd0\xbe\xd0\xba\xd1\x82\xd1\x8f\xd0\xb1\xd1\x80\xd1\x8f", // октября
        b"\xd0\xbd\xd0\xbe\xd1\x8f\xd0\xb1\xd1\x80\xd1\x8f", // ноября
        b"\xd0\xb4\xd0\xb5\xd0\xba\xd0\xb0\xd0\xb1\xd1\x80\xd1\x8f", // декабря
    ],
    // Abbreviated nominative (May differs: "май" vs genitive "мая")
    abmon_nom: Some([
        b"\xd1\x8f\xd0\xbd\xd0\xb2", // янв
        b"\xd1\x84\xd0\xb5\xd0\xb2", // фев
        b"\xd0\xbc\xd0\xb0\xd1\x80", // мар
        b"\xd0\xb0\xd0\xbf\xd1\x80", // апр
        b"\xd0\xbc\xd0\xb0\xd0\xb9", // май (nominative)
        b"\xd0\xb8\xd1\x8e\xd0\xbd", // июн
        b"\xd0\xb8\xd1\x8e\xd0\xbb", // июл
        b"\xd0\xb0\xd0\xb2\xd0\xb3", // авг
        b"\xd1\x81\xd0\xb5\xd0\xbd", // сен
        b"\xd0\xbe\xd0\xba\xd1\x82", // окт
        b"\xd0\xbd\xd0\xbe\xd1\x8f", // ноя
        b"\xd0\xb4\xd0\xb5\xd0\xba", // дек
    ]),
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// Japanese (ja_JP) EUC-JP weekday abbreviations (single kanji per day).
/// Byte values are glibc EUC-JP charmap verified.
pub static LOCALE_TIME_JA_EUCJP: LocaleTimeData = LocaleTimeData {
    abday: [
        &[0xC6, 0xFC], // 日 Sun
        &[0xB7, 0xEE], // 月 Mon
        &[0xC2, 0xD0], // 火 Tue
        &[0xBF, 0xE4], // 水 Wed
        &[0xCC, 0xDA], // 木 Thu
        &[0xB6, 0xE2], // 金 Fri
        &[0xC5, 0xDA], // 土 Sat
    ],
    day: [
        &[0xC6, 0xFC, 0xCD, 0xC6, 0xC6, 0xFC], // 日曜日 (Sun)
        &[0xB7, 0xEE, 0xCD, 0xC6, 0xC6, 0xFC], // 月曜日 (Mon)
        &[0xC2, 0xD0, 0xCD, 0xC6, 0xC6, 0xFC], // 火曜日 (Tue)
        &[0xBF, 0xE4, 0xCD, 0xC6, 0xC6, 0xFC], // 水曜日 (Wed)
        &[0xCC, 0xDA, 0xCD, 0xC6, 0xC6, 0xFC], // 木曜日 (Thu)
        &[0xB6, 0xE2, 0xCD, 0xC6, 0xC6, 0xFC], // 金曜日 (Fri)
        &[0xC5, 0xDA, 0xCD, 0xC6, 0xC6, 0xFC], // 土曜日 (Sat)
    ],
    // Month abbreviations in EUC-JP (1月…12月 written as "1月"="1\xB7\xEE" etc.)
    // For the strptime test, only weekdays are tested; months can be numeric.
    abmon: [
        b"1\xb7\xee",
        b"2\xb7\xee",
        b"3\xb7\xee",
        b"4\xb7\xee",
        b"5\xb7\xee",
        b"6\xb7\xee",
        b"7\xb7\xee",
        b"8\xb7\xee",
        b"9\xb7\xee",
        b"10\xb7\xee",
        b"11\xb7\xee",
        b"12\xb7\xee",
    ],
    mon: [
        b"1\xb7\xee",
        b"2\xb7\xee",
        b"3\xb7\xee",
        b"4\xb7\xee",
        b"5\xb7\xee",
        b"6\xb7\xee",
        b"7\xb7\xee",
        b"8\xb7\xee",
        b"9\xb7\xee",
        b"10\xb7\xee",
        b"11\xb7\xee",
        b"12\xb7\xee",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// Returns the locale-specific calendar name data for a given language identifier.
pub fn get_locale_time_data(lang: crate::locale::LangId) -> &'static LocaleTimeData {
    use crate::locale::LangId;
    match lang {
        LangId::De => &LOCALE_TIME_DE,
        LangId::Fr => &LOCALE_TIME_FR,
        LangId::Es => &LOCALE_TIME_ES,
        LangId::Pl => &LOCALE_TIME_PL,
        LangId::Ru => &LOCALE_TIME_RU,
        LangId::Ja => &LOCALE_TIME_JA_EUCJP,
        // For all other languages (including en, C, hi, el, tg, tr, hr, zh), use English names.
        _ => &LOCALE_TIME_EN,
    }
}

/// Formats `t` into `dst` (with NUL terminator) according to `fmt` in the `C` locale,
/// returning the length before the NUL or `0`.
///
/// `%Z` renders the zone name of `t` only when supplied through
/// [`strftime_slice_with_zone`]; the FFI layer resolves `tm_zone` / `tzname` because
/// core cannot dereference C pointers under `forbid(unsafe_code)`.
pub fn strftime_slice(dst: &mut [u8], fmt: &[u8], t: &tm) -> usize {
    strftime_slice_with_zone(dst, fmt, t, None, LangId::C)
}

/// Like [`strftime_slice`], with an explicit `%Z` zone abbreviation and the built-in
/// calendar names of `lang`. File-backed locales use [`crate::timefmt::strftime_narrow`].
pub fn strftime_slice_with_zone(
    dst: &mut [u8],
    fmt: &[u8],
    t: &tm,
    zone_name: Option<&[u8]>,
    lang: LangId,
) -> usize {
    crate::timefmt::strftime_narrow(
        dst,
        fmt,
        t,
        zone_name,
        &crate::timefmt::TimeLocale::builtin(lang),
        &crate::timefmt::AsciiCase,
    )
}

/// Parses `input` into `t` according to `fmt` in the `C` locale, returning the
/// consumed byte offset on success.
pub fn strptime_slice(input: &[u8], fmt: &[u8], t: &mut tm) -> Option<usize> {
    let localtime = |secs: i64| gmtime_from_epoch(secs);
    let env = crate::timefmt::StrptimeEnv {
        loc: &crate::timefmt::TimeLocale::C,
        case: &crate::timefmt::AsciiCase,
        localtime: &localtime,
    };
    crate::timefmt::strptime(input, fmt, t, &env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strftime_handles_edge_years_and_iso_weeks() {
        let mut t = gmtime_from_epoch(1_451_827_425).unwrap();
        assert_eq!(t.tm_year, 2016 - 1900);
        assert_eq!(tm_to_epoch_i64(&mut t), 1_451_827_425);

        let mut buf = [0u8; 64];
        let n = strftime_slice(&mut buf, b"%F %V %G %s", &t);
        assert_eq!(&buf[..n], b"2016-01-03 53 2015 1451827425");
    }

    #[test]
    fn strftime_gnu_no_pad_and_zone() {
        let t = tm {
            tm_mday: 1,
            tm_hour: 2,
            tm_isdst: 0,
            tm_gmtoff: -7 * 3600,
            ..tm::default()
        };
        let mut buf = [0u8; 32];
        assert_eq!(
            strftime_slice_with_zone(&mut buf, b"%-e", &t, None, LangId::C),
            1
        );
        assert_eq!(&buf[..1], b"1");
        assert_eq!(
            strftime_slice_with_zone(&mut buf, b"%-k", &t, None, LangId::C),
            1
        );
        assert_eq!(&buf[..1], b"2");
        assert_eq!(
            strftime_slice_with_zone(&mut buf, b"%-l", &t, None, LangId::C),
            1
        );
        assert_eq!(&buf[..1], b"2");
        let n = strftime_slice_with_zone(&mut buf, b"%z %Z", &t, Some(b"PDT"), LangId::C);
        assert_eq!(&buf[..n], b"-0700 PDT");
        let mut t2 = t;
        t2.tm_isdst = -1;
        let n = strftime_slice_with_zone(&mut buf, b"%z", &t2, None, LangId::C);
        assert_eq!(n, 0);
        assert_eq!(&buf[..n], b"");

        // bz18985: `tm_gmtoff` is truncated to `int` for `%z`.
        let junk = tm {
            tm_sec: 0x0101_0101,
            tm_min: 0x0101_0101,
            tm_hour: 0x0101_0101,
            tm_mday: 0x0101_0101,
            tm_mon: 0x0101_0101,
            tm_year: 0x0101_0101,
            tm_wday: 0x0101_0101,
            tm_yday: 0x0101_0101,
            tm_isdst: 0x0101_0101,
            tm_gmtoff: 0x0101_0101_0101_0101u64 as i64,
            tm_zone: core::ptr::null(),
        };
        let mut big = [0u8; 128];
        let n = strftime_slice_with_zone(
            &mut big,
            b"%a %A %b %B %c %z %Z",
            &junk,
            Some(b"?"),
            LangId::C,
        );
        // Year 0x01010101+1900 is outside 0..=9999, so `%Y` (via `%c`) is signed.
        let exp = b"? ? ? ? ? ? 16843009 16843009:16843009:16843009 +16844909 +467836 ?";
        assert_eq!(&big[..n], exp);

        let junk_neg = tm {
            tm_sec: -1,
            tm_min: -1,
            tm_hour: -1,
            tm_mday: -1,
            tm_mon: -1,
            tm_year: -1,
            tm_wday: -1,
            tm_yday: -1,
            tm_isdst: -1,
            tm_gmtoff: -1,
            tm_zone: core::ptr::null(),
        };
        let n = strftime_slice_with_zone(
            &mut big,
            b"%a %A %b %B %c %z %Z",
            &junk_neg,
            Some(b""),
            LangId::C,
        );
        assert_eq!(&big[..n], b"? ? ? ? ? ? -1 -1:-1:-1 1899  ");
    }

    #[test]
    fn strptime_skips_whitespace_and_fills_wday_yday() {
        let mut t = tm::default();
        let n = strptime_slice(b"Tuesday \t 22 \t July\t1942", b"%A%d %b%Y", &mut t).unwrap();
        assert_eq!(n, b"Tuesday \t 22 \t July\t1942".len());
        assert_eq!(t.tm_year, 1942 - 1900);
        assert_eq!(t.tm_mon, 6);
        assert_eq!(t.tm_mday, 22);
        // glibc keeps the parsed weekday name (`%A` sets `have_wday`); it is not recomputed.
        assert_eq!(t.tm_wday, 2);
        assert_eq!(t.tm_yday, 202); // 0-based: Jul 22

        let mut t2 = tm {
            tm_sec: 0xaa,
            tm_min: 0xaa,
            tm_hour: 0xaa,
            tm_mday: 0xaa,
            tm_mon: 0xaa,
            tm_year: 0xaa,
            tm_wday: 0xaa,
            tm_yday: 0xaa,
            ..tm::default()
        };
        assert!(strptime_slice(b"2007", b"%Y", &mut t2).is_some());
        assert!(strptime_slice(b"12", b"%d", &mut t2).is_some());
        assert!(strptime_slice(b"Feb", b"%b", &mut t2).is_some());
        assert!(strptime_slice(b"13", b"%M", &mut t2).is_some());
        assert!(strptime_slice(b"21", b"%S", &mut t2).is_some());
        assert!(strptime_slice(b"16", b"%H", &mut t2).is_some());
        assert_eq!(t2.tm_year, 107);
        assert_eq!(t2.tm_mon, 1);
        assert_eq!(t2.tm_mday, 12);
        assert_eq!(t2.tm_hour, 16);
        assert_eq!(t2.tm_min, 13);
        assert_eq!(t2.tm_sec, 21);
        assert_eq!(t2.tm_wday, 1); // Monday
        assert_eq!(t2.tm_yday, 42);
    }
}
