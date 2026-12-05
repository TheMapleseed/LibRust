//! Pure `#![forbid(unsafe_code)]` calendar math, `strftime`, and `strptime`.

use core::ffi::{c_char, c_int, c_long};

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
        } else {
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
        let effective_width = if width == 0 { 4 } else { width };
        let force_plus = year >= 0
            && ((explicit_plus && (year >= 10000 || effective_width > 4))
                || (width == 0 && year >= 10000));
        self.push_dec(year, effective_width, pad_char, force_plus)
    }
}

/// Formats `t` into `dst` (with NUL terminator) according to `fmt`, returning length before NUL or `0`.
pub fn strftime_slice(dst: &mut [u8], fmt: &[u8], t: &tm) -> usize {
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
        if fmt[i] == b'+' {
            explicit_plus = true;
            i += 1;
        } else if fmt[i] == b'0' {
            pad_char = b'0';
            i += 1;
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
            b'd' => w.push_dec(i64::from(t.tm_mday), 2, b'0', false),
            b'e' => w.push_dec(i64::from(t.tm_mday), 2, b' ', false),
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
            b'H' => w.push_dec(i64::from(t.tm_hour), 2, b'0', false),
            b'I' => {
                let h = i64::from(t.tm_hour).rem_euclid(12);
                w.push_dec(if h == 0 { 12 } else { h }, 2, b'0', false)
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
            b'Y' => w.push_year(
                year,
                pad_char,
                if has_width { width } else { 0 },
                explicit_plus,
            ),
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
            b'z' => w.push_slice(b"+0000"),
            b'Z' => w.push_slice(b"UTC"),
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

/// Parses `input` into `t` according to `fmt`, returning the consumed byte offset on success.
pub fn strptime_slice(input: &[u8], fmt: &[u8], t: &mut tm) -> Option<usize> {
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

    let mut si = 0usize;
    let mut fi = 0usize;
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
        match fmt[fi] {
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
                let mut found = None;
                for (idx, full) in MON_FULL.iter().enumerate() {
                    if input[si..].len() >= full.len()
                        && input[si..si + full.len()].eq_ignore_ascii_case(full)
                    {
                        found = Some((idx, full.len()));
                        break;
                    }
                }
                if found.is_none() {
                    for (idx, abbr) in MON_ABBR.iter().enumerate() {
                        if input[si..].len() >= abbr.len()
                            && input[si..si + abbr.len()].eq_ignore_ascii_case(abbr)
                        {
                            found = Some((idx, abbr.len()));
                            break;
                        }
                    }
                }
                let (idx, adv) = found?;
                t.tm_mon = idx as c_int;
                si += adv;
            }
            b'a' | b'A' => {
                let mut found = None;
                for (idx, full) in WDAY_FULL.iter().enumerate() {
                    if input[si..].len() >= full.len()
                        && input[si..si + full.len()].eq_ignore_ascii_case(full)
                    {
                        found = Some((idx, full.len()));
                        break;
                    }
                }
                if found.is_none() {
                    for (idx, abbr) in WDAY_ABBR.iter().enumerate() {
                        if input[si..].len() >= abbr.len()
                            && input[si..si + abbr.len()].eq_ignore_ascii_case(abbr)
                        {
                            found = Some((idx, abbr.len()));
                            break;
                        }
                    }
                }
                let (idx, adv) = found?;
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
            _ => return None,
        }
        fi += 1;
    }
    Some(si)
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
}
