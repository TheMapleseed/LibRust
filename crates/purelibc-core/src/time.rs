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

const fn is_leap(year: i64) -> bool {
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

const WDAY_ABBR: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const WDAY_FULL: [&[u8]; 7] = [
    b"Sunday",
    b"Monday",
    b"Tuesday",
    b"Wednesday",
    b"Thursday",
    b"Friday",
    b"Saturday",
];
const MON_ABBR: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];
const MON_FULL: [&[u8]; 12] = [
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
    day: [b"Sunday", b"Monday", b"Tuesday", b"Wednesday", b"Thursday", b"Friday", b"Saturday"],
    abmon: [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun",
        b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
    ],
    mon: [
        b"January", b"February", b"March", b"April", b"May", b"June",
        b"July", b"August", b"September", b"October", b"November", b"December",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// German (de_DE / de_AT / …) calendar names.
pub static LOCALE_TIME_DE: LocaleTimeData = LocaleTimeData {
    abday: [b"So", b"Mo", b"Di", b"Mi", b"Do", b"Fr", b"Sa"],
    day: [b"Sonntag", b"Montag", b"Dienstag", b"Mittwoch", b"Donnerstag", b"Freitag", b"Samstag"],
    abmon: [
        b"Jan", b"Feb", b"M\xe4r", b"Apr", b"Mai", b"Jun",
        b"Jul", b"Aug", b"Sep", b"Okt", b"Nov", b"Dez",
    ],
    mon: [
        b"Januar", b"Februar", b"M\xe4rz", b"April", b"Mai", b"Juni",
        b"Juli", b"August", b"September", b"Oktober", b"November", b"Dezember",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// French (fr_FR / fr_BE / …) UTF-8 calendar names.
pub static LOCALE_TIME_FR: LocaleTimeData = LocaleTimeData {
    abday: [b"dim.", b"lun.", b"mar.", b"mer.", b"jeu.", b"ven.", b"sam."],
    day: [b"dimanche", b"lundi", b"mardi", b"mercredi", b"jeudi", b"vendredi", b"samedi"],
    abmon: [
        b"janv.", b"f\xc3\xa9vr.", b"mars", b"avr.", b"mai", b"juin",
        b"juil.", b"ao\xc3\xbbt", b"sept.", b"oct.", b"nov.", b"d\xc3\xa9c.",
    ],
    mon: [
        b"janvier", b"f\xc3\xa9vrier", b"mars", b"avril", b"mai", b"juin",
        b"juillet", b"ao\xc3\xbbt", b"septembre", b"octobre", b"novembre", b"d\xc3\xa9cembre",
    ],
    abmon_nom: None,
    mon_nom: None,
    am_str: b"AM",
    pm_str: b"PM",
};

/// Spanish (es_ES / es_MX / …) UTF-8 calendar names.
pub static LOCALE_TIME_ES: LocaleTimeData = LocaleTimeData {
    abday: [b"dom", b"lun", b"mar", b"mi\xc3\xa9", b"jue", b"vie", b"s\xc3\xa1b"],
    day: [b"domingo", b"lunes", b"martes", b"mi\xc3\xa9rcoles", b"jueves", b"viernes", b"s\xc3\xa1bado"],
    abmon: [
        b"ene", b"feb", b"mar", b"abr", b"may", b"jun",
        b"jul", b"ago", b"sep", b"oct", b"nov", b"dic",
    ],
    mon: [
        b"enero", b"febrero", b"marzo", b"abril", b"mayo", b"junio",
        b"julio", b"agosto", b"septiembre", b"octubre", b"noviembre", b"diciembre",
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
        b"niedziela", b"poniedzia\xc5\x82ek", b"wtorek",
        b"\xc5\x9broda", b"czwartek", b"pi\xc4\x85tek", b"sobota",
    ],
    // Abbreviated genitive (matches abbreviated nominative for most months)
    abmon: [
        b"sty", b"lut", b"mar", b"kwi", b"maj", b"cze",
        b"lip", b"sie", b"wrz", b"pa\xc5\xba", b"lis", b"gru",
    ],
    // Full genitive
    mon: [
        b"stycznia", b"lutego", b"marca", b"kwietnia", b"maja", b"czerwca",
        b"lipca", b"sierpnia", b"wrze\xc5\x9bnia", b"pa\xc5\xbadziernika",
        b"listopada", b"grudnia",
    ],
    // Abbreviated nominative (same as genitive for Polish abbreviated months)
    abmon_nom: Some([
        b"sty", b"lut", b"mar", b"kwi", b"maj", b"cze",
        b"lip", b"sie", b"wrz", b"pa\xc5\xba", b"lis", b"gru",
    ]),
    // Full nominative
    mon_nom: Some([
        b"stycze\xc5\x84", b"luty", b"marzec", b"kwiecie\xc5\x84", b"maj", b"czerwiec",
        b"lipiec", b"sierpie\xc5\x84", b"wrzesie\xc5\x84", b"pa\xc5\xbadziernik",
        b"listopad", b"grudzie\xc5\x84",
    ]),
    am_str: b"AM",
    pm_str: b"PM",
};

/// Russian (ru_RU) UTF-8 calendar names.
/// Genitive and nominative differ for May (мая vs май).
pub static LOCALE_TIME_RU: LocaleTimeData = LocaleTimeData {
    abday: [
        b"\xd0\xb2\xd1\x81", b"\xd0\xbf\xd0\xbd",
        b"\xd0\xb2\xd1\x82", b"\xd1\x81\xd1\x80",
        b"\xd1\x87\xd1\x82", b"\xd0\xbf\xd1\x82",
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
        b"\xd1\x8f\xd0\xbd\xd0\xb2",  // янв
        b"\xd1\x84\xd0\xb5\xd0\xb2",  // фев
        b"\xd0\xbc\xd0\xb0\xd1\x80",  // мар
        b"\xd0\xb0\xd0\xbf\xd1\x80",  // апр
        b"\xd0\xbc\xd0\xb0\xd1\x8f",  // мая  (genitive)
        b"\xd0\xb8\xd1\x8e\xd0\xbd",  // июн
        b"\xd0\xb8\xd1\x8e\xd0\xbb",  // июл
        b"\xd0\xb0\xd0\xb2\xd0\xb3",  // авг
        b"\xd1\x81\xd0\xb5\xd0\xbd",  // сен
        b"\xd0\xbe\xd0\xba\xd1\x82",  // окт
        b"\xd0\xbd\xd0\xbe\xd1\x8f",  // ноя
        b"\xd0\xb4\xd0\xb5\xd0\xba",  // дек
    ],
    // Full genitive months
    mon: [
        b"\xd1\x8f\xd0\xbd\xd0\xb2\xd0\xb0\xd1\x80\xd1\x8f",    // января
        b"\xd1\x84\xd0\xb5\xd0\xb2\xd1\x80\xd0\xb0\xd0\xbb\xd1\x8f", // февраля
        b"\xd0\xbc\xd0\xb0\xd1\x80\xd1\x82\xd0\xb0",              // марта
        b"\xd0\xb0\xd0\xbf\xd1\x80\xd0\xb5\xd0\xbb\xd1\x8f",      // апреля
        b"\xd0\xbc\xd0\xb0\xd1\x8f",                               // мая
        b"\xd0\xb8\xd1\x8e\xd0\xbd\xd1\x8f",                      // июня
        b"\xd0\xb8\xd1\x8e\xd0\xbb\xd1\x8f",                      // июля
        b"\xd0\xb0\xd0\xb2\xd0\xb3\xd1\x83\xd1\x81\xd1\x82\xd0\xb0", // августа
        b"\xd1\x81\xd0\xb5\xd0\xbd\xd1\x82\xd1\x8f\xd0\xb1\xd1\x80\xd1\x8f", // сентября
        b"\xd0\xbe\xd0\xba\xd1\x82\xd1\x8f\xd0\xb1\xd1\x80\xd1\x8f", // октября
        b"\xd0\xbd\xd0\xbe\xd1\x8f\xd0\xb1\xd1\x80\xd1\x8f",      // ноября
        b"\xd0\xb4\xd0\xb5\xd0\xba\xd0\xb0\xd0\xb1\xd1\x80\xd1\x8f", // декабря
    ],
    // Abbreviated nominative (May differs: "май" vs genitive "мая")
    abmon_nom: Some([
        b"\xd1\x8f\xd0\xbd\xd0\xb2",  // янв
        b"\xd1\x84\xd0\xb5\xd0\xb2",  // фев
        b"\xd0\xbc\xd0\xb0\xd1\x80",  // мар
        b"\xd0\xb0\xd0\xbf\xd1\x80",  // апр
        b"\xd0\xbc\xd0\xb0\xd0\xb9",  // май (nominative)
        b"\xd0\xb8\xd1\x8e\xd0\xbd",  // июн
        b"\xd0\xb8\xd1\x8e\xd0\xbb",  // июл
        b"\xd0\xb0\xd0\xb2\xd0\xb3",  // авг
        b"\xd1\x81\xd0\xb5\xd0\xbd",  // сен
        b"\xd0\xbe\xd0\xba\xd1\x82",  // окт
        b"\xd0\xbd\xd0\xbe\xd1\x8f",  // ноя
        b"\xd0\xb4\xd0\xb5\xd0\xba",  // дек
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
        b"1\xb7\xee", b"2\xb7\xee", b"3\xb7\xee", b"4\xb7\xee",
        b"5\xb7\xee", b"6\xb7\xee", b"7\xb7\xee", b"8\xb7\xee",
        b"9\xb7\xee", b"10\xb7\xee", b"11\xb7\xee", b"12\xb7\xee",
    ],
    mon: [
        b"1\xb7\xee", b"2\xb7\xee", b"3\xb7\xee", b"4\xb7\xee",
        b"5\xb7\xee", b"6\xb7\xee", b"7\xb7\xee", b"8\xb7\xee",
        b"9\xb7\xee", b"10\xb7\xee", b"11\xb7\xee", b"12\xb7\xee",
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

fn iso_week(year: i64, yday: i64, wday: i64) -> (i64, i64) {
    let dow = (wday + 6).rem_euclid(7);
    let thursday_yday = yday + (3 - dow);
    if thursday_yday < 0 {
        let prev_year = year - 1;
        let prev_days = if is_leap(prev_year) { 366 } else { 365 };
        let prev_thurs = thursday_yday + prev_days;
        (prev_year, prev_thurs / 7 + 1)
    } else {
        let cur_days = if is_leap(year) { 366 } else { 365 };
        if thursday_yday >= cur_days {
            (year + 1, 1)
        } else {
            (year, thursday_yday / 7 + 1)
        }
    }
}

struct StrftimeWriter<'a> {
    dst: &'a mut [u8],
    pos: usize,
}

impl StrftimeWriter<'_> {
    fn push_byte(&mut self, b: u8) -> bool {
        if self.pos >= self.dst.len() {
            return false;
        }
        self.dst[self.pos] = b;
        self.pos += 1;
        true
    }

    fn push_slice(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            if !self.push_byte(b) {
                return false;
            }
        }
        true
    }

    fn push_dec(&mut self, val: i64, min_digits: usize, pad_char: u8, force_plus: bool) -> bool {
        let mut buf = [0u8; 24];
        let mut n = 0usize;
        let neg = val < 0;
        let mut mag = val.unsigned_abs();
        loop {
            buf[n] = b'0' + (mag % 10) as u8;
            n += 1;
            mag /= 10;
            if mag == 0 {
                break;
            }
        }
        let sign = if neg {
            Some(b'-')
        } else if force_plus {
            Some(b'+')
        } else {
            None
        };
        let total_with_sign = n + usize::from(sign.is_some());
        if pad_char == b'0' {
            if let Some(s) = sign
                && !self.push_byte(s)
            {
                return false;
            }
            for _ in total_with_sign..min_digits {
                if !self.push_byte(b'0') {
                    return false;
                }
            }
        } else if pad_char != 0 {
            for _ in total_with_sign..min_digits {
                if !self.push_byte(pad_char) {
                    return false;
                }
            }
            if let Some(s) = sign
                && !self.push_byte(s)
            {
                return false;
            }
        } else if let Some(s) = sign
            && !self.push_byte(s)
        {
            return false;
        }
        while n > 0 {
            n -= 1;
            if !self.push_byte(buf[n]) {
                return false;
            }
        }
        true
    }

    fn push_year(&mut self, year: i64, pad_char: u8, width: usize, explicit_plus: bool) -> bool {
        // glibc `%Y` default minimum width is 1 (via DO_NUMBER(1,…)); we keep 4 when
        // no width is given so ordinary years stay zero-padded, matching common POSIX.
        let effective_width = if width == 0 { 4 } else { width };
        // GNU `+` flag: emit a leading '+' for years beyond 9999 (or when width > 4).
        let force_plus = explicit_plus
            && year >= 0
            && (year >= 10000 || effective_width > 4);
        self.push_dec(year, effective_width, pad_char, force_plus)
    }
}

/// Formats `t` into `dst` (with NUL terminator) according to `fmt`, returning length before NUL or `0`.
///
/// `zone_name` is the `%Z` abbreviation bytes (without NUL). The FFI layer resolves
/// `tm_zone` / `tzname` because core cannot dereference C pointers under
/// `forbid(unsafe_code)`.
pub fn strftime_slice(dst: &mut [u8], fmt: &[u8], t: &tm) -> usize {
    strftime_slice_with_zone(dst, fmt, t, None, LangId::C)
}

/// Like [`strftime_slice`], with an explicit `%Z` zone abbreviation.
pub fn strftime_slice_with_zone(
    dst: &mut [u8],
    fmt: &[u8],
    t: &tm,
    zone_name: Option<&[u8]>,
    lang: LangId,
) -> usize {
    if dst.is_empty() {
        return 0;
    }
    let mut w = StrftimeWriter { dst, pos: 0 };

    let year = i64::from(t.tm_year) + 1900;
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            if !w.push_byte(fmt[i]) {
                return 0;
            }
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() {
            return 0;
        }
        let mut pad_char = b'0';
        let mut explicit_plus = false;
        let mut no_pad = false;
        // GNU flags: `+` (sign), `0` (zero pad), `_` (space pad), `-` (no pad).
        loop {
            if i >= fmt.len() {
                break;
            }
            match fmt[i] {
                b'+' => {
                    explicit_plus = true;
                    i += 1;
                }
                b'0' => {
                    pad_char = b'0';
                    no_pad = false;
                    i += 1;
                }
                b'_' => {
                    pad_char = b' ';
                    no_pad = false;
                    i += 1;
                }
                b'-' => {
                    no_pad = true;
                    i += 1;
                }
                _ => break,
            }
        }
        let mut width: usize = 0;
        let mut has_width = false;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            has_width = true;
            width = width
                .saturating_mul(10)
                .saturating_add(usize::from(fmt[i] - b'0'));
            i += 1;
        }
        // GNU `%-N`: suppress zero-pad for numeric defaults, but an explicit width
        // still expands the field (glibc `add()` space-pads to `width`).
        let digit_width = |default: usize| -> usize {
            if no_pad && !has_width {
                1
            } else if has_width {
                width.max(1)
            } else {
                default
            }
        };
        let digit_pad = |default_pad: u8| -> u8 {
            if no_pad && !has_width {
                0
            } else if no_pad && has_width {
                b' '
            } else if has_width || pad_char != b'0' {
                pad_char
            } else {
                default_pad
            }
        };
        // Track E/O alternative-representation modifier separately so that
        // %EY can produce locale-specific era-year output.
        let has_e_mod = i < fmt.len() && fmt[i] == b'E';
        if i < fmt.len() && (fmt[i] == b'E' || fmt[i] == b'O') {
            i += 1;
        }
        if i >= fmt.len() {
            return 0;
        }
        let spec = fmt[i];
        i += 1;
        let ok = match spec {
            b'%' => w.push_byte(b'%'),
            b'n' => w.push_byte(b'\n'),
            b't' => w.push_byte(b'\t'),
            b'a' => w.push_slice(WDAY_ABBR.get(t.tm_wday as usize).copied().unwrap_or(b"?")),
            b'A' => w.push_slice(WDAY_FULL.get(t.tm_wday as usize).copied().unwrap_or(b"?")),
            b'b' | b'h' => w.push_slice(MON_ABBR.get(t.tm_mon as usize).copied().unwrap_or(b"?")),
            b'B' => w.push_slice(MON_FULL.get(t.tm_mon as usize).copied().unwrap_or(b"?")),
            b'C' => {
                let century = year.div_euclid(100);
                let cw = if has_width { width } else { 2 };
                let plus = explicit_plus && century >= 0 && cw > 2;
                w.push_dec(century, cw, pad_char, plus)
            }
            b'd' => w.push_dec(
                i64::from(t.tm_mday),
                digit_width(2),
                digit_pad(b'0'),
                false,
            ),
            b'e' => w.push_dec(
                i64::from(t.tm_mday),
                digit_width(2),
                digit_pad(b' '),
                false,
            ),
            b'D' | b'x' => {
                w.push_dec(i64::from(t.tm_mon) + 1, 2, b'0', false)
                    && w.push_byte(b'/')
                    && w.push_dec(i64::from(t.tm_mday), 2, b'0', false)
                    && w.push_byte(b'/')
                    && w.push_dec(year.rem_euclid(100), 2, b'0', false)
            }
            b'F' => {
                let yw = if has_width {
                    width.saturating_sub(6).max(1)
                } else {
                    0
                };
                let yplus = explicit_plus && (width > 10 || year >= 10000);
                let yw_final = if has_width {
                    if year >= 0 && !yplus && yw == 0 {
                        1
                    } else {
                        yw
                    }
                } else {
                    0
                };
                w.push_year(year, pad_char, yw_final, yplus)
                    && w.push_byte(b'-')
                    && w.push_dec(i64::from(t.tm_mon) + 1, 2, b'0', false)
                    && w.push_byte(b'-')
                    && w.push_dec(i64::from(t.tm_mday), 2, b'0', false)
            }
            b'G' => {
                let (iy, _) = iso_week(year, i64::from(t.tm_yday), i64::from(t.tm_wday));
                w.push_year(
                    iy,
                    pad_char,
                    if has_width { width } else { 0 },
                    explicit_plus,
                )
            }
            b'g' => {
                let (iy, _) = iso_week(year, i64::from(t.tm_yday), i64::from(t.tm_wday));
                w.push_dec(iy.rem_euclid(100), 2, b'0', false)
            }
            b'H' => w.push_dec(
                i64::from(t.tm_hour),
                digit_width(2),
                digit_pad(b'0'),
                false,
            ),
            b'k' => w.push_dec(
                i64::from(t.tm_hour),
                digit_width(2),
                digit_pad(b' '),
                false,
            ),
            b'I' => {
                let h = i64::from(t.tm_hour).rem_euclid(12);
                w.push_dec(
                    if h == 0 { 12 } else { h },
                    digit_width(2),
                    digit_pad(b'0'),
                    false,
                )
            }
            b'l' => {
                let h = i64::from(t.tm_hour).rem_euclid(12);
                w.push_dec(
                    if h == 0 { 12 } else { h },
                    digit_width(2),
                    digit_pad(b' '),
                    false,
                )
            }
            b'j' => w.push_dec(i64::from(t.tm_yday) + 1, 3, b'0', false),
            b'm' => w.push_dec(i64::from(t.tm_mon) + 1, 2, b'0', false),
            b'M' => w.push_dec(i64::from(t.tm_min), 2, b'0', false),
            b'p' => w.push_slice(if t.tm_hour < 12 { b"AM" } else { b"PM" }),
            b'r' => {
                let h = i64::from(t.tm_hour).rem_euclid(12);
                w.push_dec(if h == 0 { 12 } else { h }, 2, b'0', false)
                    && w.push_byte(b':')
                    && w.push_dec(i64::from(t.tm_min), 2, b'0', false)
                    && w.push_byte(b':')
                    && w.push_dec(i64::from(t.tm_sec), 2, b'0', false)
                    && w.push_byte(b' ')
                    && w.push_slice(if t.tm_hour < 12 { b"AM" } else { b"PM" })
            }
            b'R' => {
                w.push_dec(i64::from(t.tm_hour), 2, b'0', false)
                    && w.push_byte(b':')
                    && w.push_dec(i64::from(t.tm_min), 2, b'0', false)
            }
            b'S' => w.push_dec(i64::from(t.tm_sec), 2, b'0', false),
            b'T' | b'X' => {
                w.push_dec(i64::from(t.tm_hour), 2, b'0', false)
                    && w.push_byte(b':')
                    && w.push_dec(i64::from(t.tm_min), 2, b'0', false)
                    && w.push_byte(b':')
                    && w.push_dec(i64::from(t.tm_sec), 2, b'0', false)
            }
            b'u' => {
                let u = if t.tm_wday == 0 { 7 } else { t.tm_wday };
                w.push_dec(i64::from(u), 1, b'0', false)
            }
            b'U' => {
                let u = (i64::from(t.tm_yday) + 7 - i64::from(t.tm_wday)) / 7;
                w.push_dec(u, 2, b'0', false)
            }
            b'V' => {
                let (_, iw) = iso_week(year, i64::from(t.tm_yday), i64::from(t.tm_wday));
                w.push_dec(iw, 2, b'0', false)
            }
            b'w' => w.push_dec(i64::from(t.tm_wday), 1, b'0', false),
            b'W' => {
                let mon_wday = (i64::from(t.tm_wday) + 6).rem_euclid(7);
                let wnum = (i64::from(t.tm_yday) + 7 - mon_wday) / 7;
                w.push_dec(wnum, 2, b'0', false)
            }
            b'y' => w.push_dec(year.rem_euclid(100), 2, b'0', false),
            b'Y' if has_e_mod => {
                // %EY — locale-specific era-based year.
                // Padding rules (same as digit_width/digit_pad for a 2-digit default):
                //   %EY   → zero-padded to 2 digits
                //   %_EY  → space-padded to 2 digits
                //   %-EY  → no padding (minimum 1 digit)
                let era_min_w: usize = if no_pad && !has_width {
                    1
                } else if has_width {
                    width.max(1)
                } else {
                    2
                };
                let era_pad: u8 = if no_pad && !has_width {
                    0
                } else if no_pad && has_width {
                    b' '
                } else if has_width || pad_char != b'0' {
                    pad_char
                } else {
                    b'0'
                };
                match lang {
                    LangId::Ja => {
                        // Japanese era names and start dates (checked newest-first).
                        // Era names are encoded as UTF-8 byte slices.
                        //   明治 (Meiji)   U+660E U+6CBB
                        //   大正 (Taisho)  U+5927 U+6B63
                        //   昭和 (Showa)   U+662D U+548C
                        //   平成 (Heisei)  U+5E73 U+6210
                        //   令和 (Reiwa)   U+4EE4 U+548C
                        let g_year = year; // already i64 = tm_year + 1900
                        let g_mon = i64::from(t.tm_mon) + 1; // 1-based
                        let g_day = i64::from(t.tm_mday);
                        // Determine era name and year-within-era.
                        let (era_name, era_yr): (&[u8], i64) =
                            if g_year > 2019
                                || (g_year == 2019
                                    && (g_mon > 5 || (g_mon == 5 && g_day >= 1)))
                            {
                                // 令和 starts 2019-05-01
                                (b"\xe4\xbb\xa4\xe5\x92\x8c", g_year - 2018)
                            } else if g_year > 1989
                                || (g_year == 1989
                                    && (g_mon > 1 || (g_mon == 1 && g_day >= 8)))
                            {
                                // 平成 starts 1989-01-08
                                (b"\xe5\xb9\xb3\xe6\x88\x90", g_year - 1988)
                            } else if g_year > 1926
                                || (g_year == 1926
                                    && (g_mon > 12 || (g_mon == 12 && g_day >= 25)))
                            {
                                // 昭和 starts 1926-12-25
                                (b"\xe6\x98\xad\xe5\x92\x8c", g_year - 1925)
                            } else if g_year > 1912
                                || (g_year == 1912
                                    && (g_mon > 7 || (g_mon == 7 && g_day >= 30)))
                            {
                                // 大正 starts 1912-07-30
                                (b"\xe5\xa4\xa7\xe6\xad\xa3", g_year - 1911)
                            } else {
                                // 明治 (1868 onwards); era year 1 = 1868
                                (b"\xe6\x98\x8e\xe6\xb2\xbb", g_year - 1867)
                            };
                        // 年 suffix = U+5E74 → \xe5\xb9\xb4
                        // 元 for year 1 = U+5143 → \xe5\x85\x83
                        w.push_slice(era_name)
                            && if era_yr == 1 {
                                // 元年
                                w.push_slice(b"\xe5\x85\x83\xe5\xb9\xb4")
                            } else {
                                w.push_dec(era_yr, era_min_w, era_pad, false)
                                    && w.push_slice(b"\xe5\xb9\xb4")
                            }
                    }
                    LangId::Zh => {
                        // ROC (Republic of China) calendar.
                        //   民國 (Minguo)  U+6C11 U+570B — from 1912-01-01
                        //   民前 (pre-ROC) U+6C11 U+524D — before 1912
                        // ROC year for Gregorian year G:
                        //   G >= 1912 → era = 民國, year = G - 1911
                        //   G <  1912 → era = 民前, year = 1912 - G
                        // 元年 (first year) ONLY applies to 民國 year 1; the
                        // 民前 era does NOT use 元年 (glibc reference table uses
                        // yrc[k] == 1 as the trigger, where negative = 民前).
                        let g_year = year;
                        let is_minguo = g_year >= 1912;
                        let (era_name, roc_yr): (&[u8], i64) = if is_minguo {
                            (b"\xe6\xb0\x91\xe5\x9c\x8b", g_year - 1911)
                        } else {
                            (b"\xe6\xb0\x91\xe5\x89\x8d", 1912 - g_year)
                        };
                        w.push_slice(era_name)
                            && if is_minguo && roc_yr == 1 {
                                // 元年 — only for 民國 year 1 (1912).
                                w.push_slice(b"\xe5\x85\x83\xe5\xb9\xb4")
                            } else {
                                w.push_dec(roc_yr, era_min_w, era_pad, false)
                                    && w.push_slice(b"\xe5\xb9\xb4")
                            }
                    }
                    _ => {
                        // No locale-specific era data: fall back to Gregorian year.
                        let yw = if has_width { width } else { 0 };
                        let pc = if no_pad && !has_width {
                            0
                        } else if pad_char != b'0' {
                            pad_char
                        } else {
                            b'0'
                        };
                        w.push_year(year, pc, yw, explicit_plus)
                    }
                }
            }
            b'Y' => {
                let yw = if has_width { width } else { 0 };
                let pc = digit_pad(b'0');
                w.push_year(year, pc, yw, explicit_plus)
            }
            b'c' => {
                w.push_slice(WDAY_ABBR.get(t.tm_wday as usize).copied().unwrap_or(b"?"))
                    && w.push_byte(b' ')
                    && w.push_slice(MON_ABBR.get(t.tm_mon as usize).copied().unwrap_or(b"?"))
                    && w.push_byte(b' ')
                    && w.push_dec(i64::from(t.tm_mday), 2, b' ', false)
                    && w.push_byte(b' ')
                    && w.push_dec(i64::from(t.tm_hour), 2, b'0', false)
                    && w.push_byte(b':')
                    && w.push_dec(i64::from(t.tm_min), 2, b'0', false)
                    && w.push_byte(b':')
                    && w.push_dec(i64::from(t.tm_sec), 2, b'0', false)
                    && w.push_byte(b' ')
                    && w.push_year(year, b'0', 0, false)
            }
            b's' => {
                let mut copy = *t;
                let epoch = tm_to_epoch_i64(&mut copy);
                w.push_dec(epoch, 1, b'0', false)
            }
            b'z' => {
                // glibc: `%z` is omitted when `tm_isdst < 0` (DST unknown).
                if t.tm_isdst < 0 {
                    true
                } else {
                    // glibc stores `diff` in `int` (truncates `tm_gmtoff` on LP64).
                    let off = t.tm_gmtoff as i32;
                    let sign = if off < 0 { b'-' } else { b'+' };
                    let abs = off.unsigned_abs();
                    let hours = i64::from(abs / 3600);
                    let mins = i64::from((abs % 3600) / 60);
                    // Emit ±HHMM with hours allowed to exceed 2 digits (glibc DO_NUMBER(4,…)).
                    w.push_byte(sign)
                        && w.push_dec(hours, 2, b'0', false)
                        && w.push_dec(mins, 2, b'0', false)
                }
            }
            b'Z' => match zone_name {
                Some(z) => w.push_slice(z),
                None => {
                    if t.tm_isdst > 1 {
                        w.push_slice(b"?")
                    } else {
                        w.push_slice(b"")
                    }
                }
            },
            _ => return 0,
        };
        if !ok {
            return 0;
        }
    }
    let out_len = w.pos;
    if !w.push_byte(0) {
        return 0;
    }
    out_len
}

/// Parses `input` into `t` according to `fmt` using locale-specific calendar names.
///
/// Returns the consumed byte offset on success, `None` on failure.
/// Identical to [`strptime_slice`] but uses locale-specific month/weekday name arrays.
pub fn strptime_slice_locale(
    input: &[u8],
    fmt: &[u8],
    t: &mut tm,
    locale: &LocaleTimeData,
) -> Option<usize> {
    // Delegate to the shared implementation with injected locale data.
    strptime_impl(input, fmt, t, locale)
}

/// Parses `input` into `t` according to `fmt`, returning the consumed byte offset on success.
pub fn strptime_slice(input: &[u8], fmt: &[u8], t: &mut tm) -> Option<usize> {
    strptime_impl(input, fmt, t, &LOCALE_TIME_EN)
}

fn strptime_impl(input: &[u8], fmt: &[u8], t: &mut tm, locale: &LocaleTimeData) -> Option<usize> {
    fn parse_uint(bytes: &[u8], pos: &mut usize, max_digits: usize) -> Option<i64> {
        let start = *pos;
        let mut val: i64 = 0;
        let mut count = 0;
        while *pos < bytes.len() && count < max_digits && bytes[*pos].is_ascii_digit() {
            val = val * 10 + i64::from(bytes[*pos] - b'0');
            *pos += 1;
            count += 1;
        }
        if *pos == start { None } else { Some(val) }
    }

    fn skip_input_ws(bytes: &[u8], pos: &mut usize) {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
    }

    let mut si = 0usize;
    let mut fi = 0usize;
    // When `%U`/`%W` appears with `%a`/`%w` and a year, derive calendar date later.
    let mut week_num: Option<i64> = None;
    let mut week_monday_based = false;
    let mut saw_wday = false;
    while fi < fmt.len() {
        if fmt[fi].is_ascii_whitespace() {
            while si < input.len() && input[si].is_ascii_whitespace() {
                si += 1;
            }
            while fi < fmt.len() && fmt[fi].is_ascii_whitespace() {
                fi += 1;
            }
            continue;
        }
        if fmt[fi] != b'%' {
            if si >= input.len() || input[si] != fmt[fi] {
                return None;
            }
            si += 1;
            fi += 1;
            continue;
        }
        fi += 1;
        if fi >= fmt.len() {
            return None;
        }
        // Skip GNU flags / width / E|O modifiers so `%2000Y` / `%^Y` still parse.
        // Track `O` modifier for nominative month/weekday forms.
        let mut is_nominative = false;
        loop {
            if fi >= fmt.len() {
                return None;
            }
            match fmt[fi] {
                b'+' | b'0' | b'_' | b'-' | b'^' | b'#' => fi += 1,
                _ => break,
            }
        }
        while fi < fmt.len() && fmt[fi].is_ascii_digit() {
            fi += 1;
        }
        if fi < fmt.len() && fmt[fi] == b'E' {
            fi += 1;
        } else if fi < fmt.len() && fmt[fi] == b'O' {
            is_nominative = true;
            fi += 1;
        }
        if fi >= fmt.len() {
            return None;
        }
        let spec = fmt[fi];
        let _ = is_nominative; // used below in %b/%B/%h match arms
        // glibc: leading whitespace is ignored before most conversion specs (not `%%`).
        if spec != b'%' {
            skip_input_ws(input, &mut si);
        }
        match spec {
            b'%' => {
                if si >= input.len() || input[si] != b'%' {
                    return None;
                }
                si += 1;
            }
            b'Y' => {
                let y = parse_uint(input, &mut si, 4)?;
                t.tm_year = (y - 1900) as c_int;
            }
            b'y' => {
                let y = parse_uint(input, &mut si, 2)?;
                t.tm_year = (if y < 69 { y + 100 } else { y }) as c_int;
            }
            b'm' => {
                let m = parse_uint(input, &mut si, 2)?;
                if !(1..=12).contains(&m) {
                    return None;
                }
                t.tm_mon = (m - 1) as c_int;
            }
            b'd' | b'e' => {
                while si < input.len() && input[si] == b' ' {
                    si += 1;
                }
                let d = parse_uint(input, &mut si, 2)?;
                if !(1..=31).contains(&d) {
                    return None;
                }
                t.tm_mday = d as c_int;
            }
            b'H' => {
                let h = parse_uint(input, &mut si, 2)?;
                if !(0..=23).contains(&h) {
                    return None;
                }
                t.tm_hour = h as c_int;
            }
            b'I' => {
                let h = parse_uint(input, &mut si, 2)?;
                if !(1..=12).contains(&h) {
                    return None;
                }
                t.tm_hour = (h % 12) as c_int;
            }
            b'M' => {
                let m = parse_uint(input, &mut si, 2)?;
                if !(0..=59).contains(&m) {
                    return None;
                }
                t.tm_min = m as c_int;
            }
            b'S' => {
                let sec = parse_uint(input, &mut si, 2)?;
                if !(0..=60).contains(&sec) {
                    return None;
                }
                t.tm_sec = sec as c_int;
            }
            b'R' => {
                let h = parse_uint(input, &mut si, 2)?;
                if !(0..=23).contains(&h) || si >= input.len() || input[si] != b':' {
                    return None;
                }
                si += 1;
                let m = parse_uint(input, &mut si, 2)?;
                if !(0..=59).contains(&m) {
                    return None;
                }
                t.tm_hour = h as c_int;
                t.tm_min = m as c_int;
            }
            b'T' | b'X' => {
                let h = parse_uint(input, &mut si, 2)?;
                if !(0..=23).contains(&h) || si >= input.len() || input[si] != b':' {
                    return None;
                }
                si += 1;
                let m = parse_uint(input, &mut si, 2)?;
                if !(0..=59).contains(&m) || si >= input.len() || input[si] != b':' {
                    return None;
                }
                si += 1;
                let sec = parse_uint(input, &mut si, 2)?;
                if !(0..=60).contains(&sec) {
                    return None;
                }
                t.tm_hour = h as c_int;
                t.tm_min = m as c_int;
                t.tm_sec = sec as c_int;
            }
            b'D' | b'x' => {
                let m = parse_uint(input, &mut si, 2)?;
                if !(1..=12).contains(&m) || si >= input.len() || input[si] != b'/' {
                    return None;
                }
                si += 1;
                let d = parse_uint(input, &mut si, 2)?;
                if !(1..=31).contains(&d) || si >= input.len() || input[si] != b'/' {
                    return None;
                }
                si += 1;
                let y = parse_uint(input, &mut si, 2)?;
                t.tm_mon = (m - 1) as c_int;
                t.tm_mday = d as c_int;
                t.tm_year = (if y < 69 { y + 100 } else { y }) as c_int;
            }
            b'p' => {
                if input[si..].len() >= 2 && input[si..si + 2].eq_ignore_ascii_case(b"am") {
                    if t.tm_hour >= 12 {
                        t.tm_hour -= 12;
                    }
                    si += 2;
                } else if input[si..].len() >= 2 && input[si..si + 2].eq_ignore_ascii_case(b"pm") {
                    if t.tm_hour < 12 {
                        t.tm_hour += 12;
                    }
                    si += 2;
                } else {
                    return None;
                }
            }
            b'j' => {
                let yd = parse_uint(input, &mut si, 3)?;
                if !(1..=366).contains(&yd) {
                    return None;
                }
                t.tm_yday = (yd - 1) as c_int;
            }
            b'w' => {
                let wd = parse_uint(input, &mut si, 1)?;
                if !(0..=6).contains(&wd) {
                    return None;
                }
                t.tm_wday = wd as c_int;
            }
            b'C' => {
                let c = parse_uint(input, &mut si, 2)?;
                let rem = (t.tm_year + 1900).rem_euclid(100);
                t.tm_year = ((c * 100 + i64::from(rem)) - 1900) as c_int;
            }
            b'b' | b'B' | b'h' => {
                // Try all name forms: nominative and genitive, full and abbreviated.
                // Longer matches win; use locale-specific data.
                let rem = &input[si..];
                let mut best: Option<(usize, usize)> = None; // (idx, len)

                // Helper: try to match one candidate, keeping the longest match.
                let mut try_match = |idx: usize, name: &[u8]| {
                    if rem.len() >= name.len()
                        && rem[..name.len()].eq_ignore_ascii_case(name)
                        && best.is_none_or(|(_, blen)| name.len() > blen)
                    {
                        best = Some((idx, name.len()));
                    }
                };

                // Choose which name arrays to search based on is_nominative.
                // Always search all forms so that %B in Polish can match "LIS" via abbreviations.
                for idx in 0..12 {
                    // Full genitive (mon)
                    try_match(idx, locale.mon[idx]);
                    // Abbreviated genitive (abmon)
                    try_match(idx, locale.abmon[idx]);
                    // Full nominative (mon_nom)
                    if let Some(ref nom) = locale.mon_nom {
                        try_match(idx, nom[idx]);
                    }
                    // Abbreviated nominative (abmon_nom)
                    if let Some(ref nom) = locale.abmon_nom {
                        try_match(idx, nom[idx]);
                    }
                    // Always try English as a fallback for locales sharing ASCII names.
                    try_match(idx, MON_FULL[idx]);
                    try_match(idx, MON_ABBR[idx]);
                }

                let (idx, adv) = best?;
                t.tm_mon = idx as c_int;
                si += adv;
            }
            b'a' | b'A' => {
                let rem = &input[si..];
                let mut best: Option<(usize, usize)> = None;

                let mut try_match = |idx: usize, name: &[u8]| {
                    if rem.len() >= name.len()
                        && rem[..name.len()].eq_ignore_ascii_case(name)
                        && best.is_none_or(|(_, blen)| name.len() > blen)
                    {
                        best = Some((idx, name.len()));
                    }
                };

                for idx in 0..7 {
                    try_match(idx, locale.day[idx]);
                    try_match(idx, locale.abday[idx]);
                    // English fallback
                    try_match(idx, WDAY_FULL[idx]);
                    try_match(idx, WDAY_ABBR[idx]);
                }

                let (idx, adv) = best?;
                t.tm_wday = idx as c_int;
                si += adv;
            }
            b'F' => {
                let y = parse_uint(input, &mut si, 4)?;
                if si >= input.len() || input[si] != b'-' {
                    return None;
                }
                si += 1;
                let m = parse_uint(input, &mut si, 2)?;
                if si >= input.len() || input[si] != b'-' {
                    return None;
                }
                si += 1;
                let d = parse_uint(input, &mut si, 2)?;
                t.tm_year = (y - 1900) as c_int;
                t.tm_mon = (m - 1) as c_int;
                t.tm_mday = d as c_int;
            }
            b's' => {
                let mut neg = false;
                if si < input.len() && (input[si] == b'-' || input[si] == b'+') {
                    neg = input[si] == b'-';
                    si += 1;
                }
                let start = si;
                let mut val: u64 = 0;
                while si < input.len() && input[si].is_ascii_digit() {
                    val = val
                        .checked_mul(10)?
                        .checked_add(u64::from(input[si] - b'0'))?;
                    si += 1;
                }
                if si == start {
                    return None;
                }
                let epoch: time_t = if neg {
                    if val == (i64::MAX as u64) + 1 {
                        i64::MIN
                    } else {
                        -(i64::try_from(val).ok()?)
                    }
                } else {
                    i64::try_from(val).ok()?
                };
                *t = gmtime_from_epoch(epoch)?;
            }
            b'z' => {
                if si >= input.len() {
                    return None;
                }
                if input[si] == b'Z' || input[si] == b'z' {
                    t.tm_gmtoff = 0;
                    si += 1;
                } else {
                    let sign: c_long = match input[si] {
                        b'+' => 1,
                        b'-' => -1,
                        _ => return None,
                    };
                    si += 1;
                    if si + 2 > input.len()
                        || !input[si].is_ascii_digit()
                        || !input[si + 1].is_ascii_digit()
                    {
                        return None;
                    }
                    let hh =
                        c_long::from(input[si] - b'0') * 10 + c_long::from(input[si + 1] - b'0');
                    if hh > 23 {
                        return None;
                    }
                    si += 2;
                    let mut mm: c_long = 0;
                    if si + 3 <= input.len()
                        && input[si] == b':'
                        && input[si + 1].is_ascii_digit()
                        && input[si + 2].is_ascii_digit()
                    {
                        si += 1;
                        mm = c_long::from(input[si] - b'0') * 10
                            + c_long::from(input[si + 1] - b'0');
                        if mm > 59 {
                            return None;
                        }
                        si += 2;
                    } else if si + 2 <= input.len()
                        && input[si].is_ascii_digit()
                        && input[si + 1].is_ascii_digit()
                    {
                        mm = c_long::from(input[si] - b'0') * 10
                            + c_long::from(input[si + 1] - b'0');
                        if mm > 59 {
                            return None;
                        }
                        si += 2;
                    }
                    t.tm_gmtoff = sign * (hh * 3600 + mm * 60);
                }
            }
            b'n' | b't' => {
                while si < input.len() && input[si].is_ascii_whitespace() {
                    si += 1;
                }
            }
            b'Z' => {
                // Accept a run of alphanumeric zone abbreviation characters.
                let start = si;
                while si < input.len()
                    && (input[si].is_ascii_alphanumeric()
                        || input[si] == b'+'
                        || input[si] == b'-')
                {
                    si += 1;
                }
                if si == start {
                    return None;
                }
            }
            b'U' => {
                let w = parse_uint(input, &mut si, 2)?;
                if !(0..=53).contains(&w) {
                    return None;
                }
                week_num = Some(w);
                week_monday_based = false;
            }
            b'W' => {
                let w = parse_uint(input, &mut si, 2)?;
                if !(0..=53).contains(&w) {
                    return None;
                }
                week_num = Some(w);
                week_monday_based = true;
            }
            _ => return None,
        }
        // Track that a weekday conversion was seen (also set in %a/%A/%w arms).
        if matches!(spec, b'a' | b'A' | b'w') {
            saw_wday = true;
        }
        fi += 1;
    }
    // Derive calendar fields from `%U`/`%W` + weekday + year when mday was not set.
    if let Some(week) = week_num
        && saw_wday
        && t.tm_mday == 0
    {
        let year = i64::from(t.tm_year) + 1900;
        if let Some(yday) =
            yday_from_year_week_wday(year, week, i64::from(t.tm_wday), week_monday_based)
        {
            let days = days_from_civil(year, 0, 1) + yday;
            let (y, mon, mday, yday2, wday) = civil_from_days(days);
            let _ = y;
            t.tm_mon = mon as c_int;
            t.tm_mday = mday as c_int;
            t.tm_yday = yday2 as c_int;
            t.tm_wday = wday as c_int;
        }
    }
    // Derive `tm_wday` / `tm_yday` when a calendar date is present (glibc does this).
    if (0..12).contains(&t.tm_mon) && (1..=31).contains(&t.tm_mday) {
        let year = i64::from(t.tm_year) + 1900;
        let days = days_from_civil(year, i64::from(t.tm_mon), i64::from(t.tm_mday));
        let (_, _, _, yday, wday) = civil_from_days(days);
        t.tm_yday = yday as c_int;
        t.tm_wday = wday as c_int;
    }
    Some(si)
}

/// Maps `(year, week, wday, monday_based)` to 0-based yday for POSIX `%U`/`%W`.
fn yday_from_year_week_wday(
    year: i64,
    week: i64,
    wday: i64,
    monday_based: bool,
) -> Option<i64> {
    if !(0..=6).contains(&wday) || !(0..=53).contains(&week) {
        return None;
    }
    let jan1 = days_from_civil(year, 0, 1);
    let (_, _, _, _, jan1_wday) = civil_from_days(jan1);
    let yday = if monday_based {
        // `%W`: Monday is first day of week; days before first Monday are week 0.
        let jan1_mon = (jan1_wday + 6).rem_euclid(7); // Mon=0 … Sun=6
        let first_monday = if jan1_mon == 0 {
            0
        } else {
            7 - jan1_mon
        };
        let wday_mon = (wday + 6).rem_euclid(7);
        if week == 0 {
            if first_monday == 0 {
                // Year starts on Monday; week 0 Monday is Jan 1.
                if wday_mon == 0 {
                    0
                } else {
                    return None;
                }
            } else {
                let y = (wday_mon - jan1_mon).rem_euclid(7);
                if y < first_monday {
                    y
                } else {
                    return None;
                }
            }
        } else {
            first_monday + (week - 1) * 7 + wday_mon
        }
    } else {
        // `%U`: Sunday is first day of week; days before first Sunday are week 0.
        let first_sunday = if jan1_wday == 0 {
            0
        } else {
            7 - jan1_wday
        };
        if week == 0 {
            if first_sunday == 0 {
                // Year starts on Sunday; week 0 Sunday is Jan 1.
                if wday == 0 {
                    0
                } else {
                    return None;
                }
            } else {
                let y = (wday - jan1_wday).rem_euclid(7);
                if y < first_sunday {
                    y
                } else {
                    return None;
                }
            }
        } else {
            first_sunday + (week - 1) * 7 + wday
        }
    };
    let diy = if is_leap(year) { 366 } else { 365 };
    if (0..diy).contains(&yday) {
        Some(yday)
    } else {
        None
    }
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
        assert_eq!(strftime_slice_with_zone(&mut buf, b"%-e", &t, None, LangId::C), 1);
        assert_eq!(&buf[..1], b"1");
        assert_eq!(strftime_slice_with_zone(&mut buf, b"%-k", &t, None, LangId::C), 1);
        assert_eq!(&buf[..1], b"2");
        assert_eq!(strftime_slice_with_zone(&mut buf, b"%-l", &t, None, LangId::C), 1);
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
        let exp = b"? ? ? ? ? ? 16843009 16843009:16843009:16843009 16844909 +467836 ?";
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
        assert_eq!(t.tm_wday, 3); // Thursday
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
