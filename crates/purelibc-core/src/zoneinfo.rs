//! Bounded TZif (zoneinfo) reader for `tzset` / `localtime`.
//!
//! Parses version 2/3 TZif files well enough to resolve the UTC offset and DST
//! flag at a given Unix epoch. Hostile/truncated files fail closed as `None`.
//! Post-last-transition times use the POSIX TZ footer when present (RFC 8536).

/// Local-time type selected for a Unix timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneLocalTime {
    /// Seconds east of UTC (`tm_gmtoff`).
    pub gmt_offset: i32,
    /// Whether daylight saving time applies.
    pub is_dst: bool,
    /// Abbreviation bytes (not NUL-terminated); length in [`Self::abbr_len`].
    pub abbr: [u8; 16],
    /// Valid prefix length of [`Self::abbr`].
    pub abbr_len: usize,
}

fn be32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn be64(data: &[u8], off: usize) -> Option<i64> {
    let b = data.get(off..off + 8)?;
    Some(i64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_header(data: &[u8], off: usize) -> Option<(u8, usize, usize, usize, usize, usize, usize)> {
    if data.len() < off + 44 || &data[off..off + 4] != b"TZif" {
        return None;
    }
    let ver = data[off + 4];
    let isutccnt = be32(data, off + 20)? as usize;
    let isstdcnt = be32(data, off + 24)? as usize;
    let leapcnt = be32(data, off + 28)? as usize;
    let timecnt = be32(data, off + 32)? as usize;
    let typecnt = be32(data, off + 36)? as usize;
    let charcnt = be32(data, off + 40)? as usize;
    // Bound hostile counts.
    if timecnt > 4096 || typecnt == 0 || typecnt > 256 || charcnt > 512 || leapcnt > 1024 {
        return None;
    }
    if isutccnt > typecnt || isstdcnt > typecnt {
        return None;
    }
    Some((ver, isutccnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt))
}

fn section_v1_size(
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
    leapcnt: usize,
    isstdcnt: usize,
    isutccnt: usize,
) -> Option<usize> {
    timecnt
        .checked_mul(4)?
        .checked_add(timecnt)?
        .checked_add(typecnt.checked_mul(6)?)?
        .checked_add(charcnt)?
        .checked_add(leapcnt.checked_mul(8)?)?
        .checked_add(isstdcnt)?
        .checked_add(isutccnt)
}

fn section_v2_size(
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
    leapcnt: usize,
    isstdcnt: usize,
    isutccnt: usize,
) -> Option<usize> {
    timecnt
        .checked_mul(8)?
        .checked_add(timecnt)?
        .checked_add(typecnt.checked_mul(6)?)?
        .checked_add(charcnt)?
        .checked_add(leapcnt.checked_mul(12)?)?
        .checked_add(isstdcnt)?
        .checked_add(isutccnt)
}

fn copy_abbr(src: &[u8]) -> ([u8; 16], usize) {
    let mut abbr = [0u8; 16];
    let mut abbr_len = 0usize;
    for &b in src.iter().take(abbr.len()) {
        if b == 0 {
            break;
        }
        abbr[abbr_len] = b;
        abbr_len += 1;
    }
    (abbr, abbr_len)
}

fn ttinfo_at(
    data: &[u8],
    ttinfo_off: usize,
    chars_off: usize,
    chars_end: usize,
    body_typecnt: usize,
    body_charcnt: usize,
    type_index: u8,
) -> Option<ZoneLocalTime> {
    if usize::from(type_index) >= body_typecnt {
        return None;
    }
    let ti = ttinfo_off + usize::from(type_index) * 6;
    let gmt_offset = be32(data, ti)? as i32;
    let is_dst = *data.get(ti + 4)? != 0;
    let abbr_idx = usize::from(*data.get(ti + 5)?);
    if abbr_idx >= body_charcnt {
        return None;
    }
    let abbr_slice = &data[chars_off..chars_end];
    let (abbr, abbr_len) = copy_abbr(&abbr_slice[abbr_idx..]);
    Some(ZoneLocalTime {
        gmt_offset,
        is_dst,
        abbr,
        abbr_len,
    })
}

#[derive(Clone, Copy)]
enum PosixRule {
    /// Julian day 1..=365, never Feb 29.
    JulianNoLeap(u16),
    /// Day of year 0..=365, counts Feb 29 in leap years.
    JulianLeap(u16),
    /// Month 1..=12, week 1..=5 (5 = last), weekday 0..=6 (Sun..=Sat).
    MonthWeekDay { month: u8, week: u8, day: u8 },
}

#[derive(Clone, Copy)]
struct PosixTz {
    std_off: i32,
    dst_off: i32,
    has_dst: bool,
    std_abbr: [u8; 16],
    std_abbr_len: usize,
    dst_abbr: [u8; 16],
    dst_abbr_len: usize,
    start: PosixRule,
    start_time: i32,
    end: PosixRule,
    end_time: i32,
}

fn is_leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_before_month(year: i32, month: u8) -> i32 {
    static CUM: [i32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let m = month.saturating_sub(1) as usize;
    let mut d = CUM.get(m).copied().unwrap_or(0);
    if month > 2 && is_leap(year) {
        d += 1;
    }
    d
}

fn weekday_of_ymd(year: i32, month: u8, day: u8) -> i32 {
    // Civil from days (Howard Hinnant): days since 1970-01-01 → weekday.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 {
        i32::from(month) - 3
    } else {
        i32::from(month) + 9
    };
    let doy = (153 * mp + 2) / 5 + i32::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let z = era * 146_097 + doe - 719_468;
    // 1970-01-01 was Thursday; weekday 0=Sun.
    (z + 4).rem_euclid(7)
}

fn secs_at_rule(year: i32, rule: PosixRule, time_of_day: i32, offset: i32) -> Option<i64> {
    let day_index = match rule {
        PosixRule::JulianNoLeap(n) => {
            if !(1..=365).contains(&n) {
                return None;
            }
            let mut d = i32::from(n) - 1;
            if is_leap(year) && d >= 59 {
                d += 1;
            }
            d
        }
        PosixRule::JulianLeap(n) => {
            let max = if is_leap(year) { 365 } else { 364 };
            if i32::from(n) > max {
                return None;
            }
            i32::from(n)
        }
        PosixRule::MonthWeekDay { month, week, day } => {
            if !(1..=12).contains(&month) || !(1..=5).contains(&week) || day > 6 {
                return None;
            }
            let dim = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 => {
                    if is_leap(year) {
                        29
                    } else {
                        28
                    }
                }
                _ => return None,
            };
            let first_w = weekday_of_ymd(year, month, 1);
            let mut dom = 1 + (i32::from(day) - first_w).rem_euclid(7);
            if week < 5 {
                dom += i32::from(week - 1) * 7;
            } else {
                while dom + 7 <= dim {
                    dom += 7;
                }
            }
            if dom < 1 || dom > dim {
                return None;
            }
            days_before_month(year, month) + dom - 1
        }
    };
    // Days from 1970-01-01 to year-01-01.
    let y = i64::from(year);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = 0i64;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let jan1 = era * 146_097 + doe - 719_468;
    let local_midnight = (jan1 + i64::from(day_index)) * 86_400;
    // Rule times are wall-clock relative to the offset *before* the transition.
    Some(local_midnight + i64::from(time_of_day) - i64::from(offset))
}

fn year_of_unix(at: i64) -> i32 {
    // Approximate then correct; sufficient for footer rule evaluation.
    // Guard against i32 overflow: `at / 31_557_600` may exceed i32::MAX for
    // extreme time_t values (beyond year ±2.15e9).  In that case clamp to
    // i32::MAX / i32::MIN so the caller still gets a terminating answer; the
    // returned struct tm will be rejected by `gmtime_from_epoch` anyway.
    let approx = at / 31_557_600;
    let mut y: i32 = if approx > i32::MAX as i64 {
        i32::MAX
    } else if approx < i32::MIN as i64 {
        i32::MIN
    } else {
        1970i32.saturating_add(approx as i32)
    };
    // Iterative correction: at most a couple of steps for in-range values.
    // For clamped/extreme years the loop exits immediately because `at` is
    // outside the interval [jan1, next).
    for _ in 0..8 {
        let jan1 = secs_at_rule(y, PosixRule::JulianLeap(0), 0, 0).unwrap_or(i64::MIN);
        let next = secs_at_rule(y.saturating_add(1), PosixRule::JulianLeap(0), 0, 0)
            .unwrap_or(i64::MAX);
        if at < jan1 {
            if y == i32::MIN {
                break;
            }
            y -= 1;
            continue;
        }
        if at >= next {
            if y == i32::MAX {
                break;
            }
            y += 1;
            continue;
        }
        return y;
    }
    y
}

fn parse_abbr<'a>(bytes: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    if *i >= bytes.len() {
        return None;
    }
    if bytes[*i] == b'<' {
        *i += 1;
        let start = *i;
        while *i < bytes.len() && bytes[*i] != b'>' {
            *i += 1;
        }
        if *i >= bytes.len() {
            return None;
        }
        let name = &bytes[start..*i];
        *i += 1;
        if name.is_empty() || name.len() > 16 {
            return None;
        }
        Some(name)
    } else {
        let start = *i;
        while *i < bytes.len() && bytes[*i].is_ascii_alphabetic() {
            *i += 1;
        }
        let name = &bytes[start..*i];
        if name.len() < 3 {
            return None;
        }
        Some(name)
    }
}

fn parse_offset(bytes: &[u8], i: &mut usize) -> Option<i32> {
    if *i >= bytes.len() {
        return None;
    }
    let sign = match bytes[*i] {
        b'-' => {
            *i += 1;
            -1i32
        }
        b'+' => {
            *i += 1;
            1i32
        }
        b'0'..=b'9' => 1i32,
        _ => return None,
    };
    let mut hours = 0i32;
    let start = *i;
    while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - start < 2 {
        hours = hours * 10 + i32::from(bytes[*i] - b'0');
        *i += 1;
    }
    if *i == start || hours > 24 {
        return None;
    }
    let mut mins = 0i32;
    let mut secs = 0i32;
    if *i < bytes.len() && bytes[*i] == b':' {
        *i += 1;
        let ms = *i;
        while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - ms < 2 {
            mins = mins * 10 + i32::from(bytes[*i] - b'0');
            *i += 1;
        }
        if *i == ms || mins > 59 {
            return None;
        }
        if *i < bytes.len() && bytes[*i] == b':' {
            *i += 1;
            let ss = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - ss < 2 {
                secs = secs * 10 + i32::from(bytes[*i] - b'0');
                *i += 1;
            }
            if *i == ss || secs > 59 {
                return None;
            }
        }
    }
    // POSIX: positive offset is west of UTC → seconds east is negated.
    Some(-sign * (hours * 3600 + mins * 60 + secs))
}

fn parse_time(bytes: &[u8], i: &mut usize) -> i32 {
    // Default 02:00:00.
    if *i >= bytes.len() || bytes[*i] != b'/' {
        return 2 * 3600;
    }
    *i += 1;
    let neg = if *i < bytes.len() && bytes[*i] == b'-' {
        *i += 1;
        true
    } else {
        if *i < bytes.len() && bytes[*i] == b'+' {
            *i += 1;
        }
        false
    };
    let mut hours = 0i32;
    let start = *i;
    while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - start < 2 {
        hours = hours * 10 + i32::from(bytes[*i] - b'0');
        *i += 1;
    }
    let mut mins = 0i32;
    let mut secs = 0i32;
    if *i < bytes.len() && bytes[*i] == b':' {
        *i += 1;
        let ms = *i;
        while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - ms < 2 {
            mins = mins * 10 + i32::from(bytes[*i] - b'0');
            *i += 1;
        }
        if *i < bytes.len() && bytes[*i] == b':' {
            *i += 1;
            let ss = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - ss < 2 {
                secs = secs * 10 + i32::from(bytes[*i] - b'0');
                *i += 1;
            }
        }
    }
    let v = hours * 3600 + mins * 60 + secs;
    if neg { -v } else { v }
}

fn parse_rule(bytes: &[u8], i: &mut usize) -> Option<PosixRule> {
    if *i >= bytes.len() {
        return None;
    }
    match bytes[*i] {
        b'M' => {
            *i += 1;
            let mut month = 0u8;
            let start = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - start < 2 {
                month = month * 10 + (bytes[*i] - b'0');
                *i += 1;
            }
            if *i >= bytes.len() || bytes[*i] != b'.' {
                return None;
            }
            *i += 1;
            let mut week = 0u8;
            let ws = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - ws < 1 {
                week = bytes[*i] - b'0';
                *i += 1;
            }
            if *i >= bytes.len() || bytes[*i] != b'.' {
                return None;
            }
            *i += 1;
            if *i >= bytes.len() || !bytes[*i].is_ascii_digit() {
                return None;
            }
            let day = bytes[*i] - b'0';
            *i += 1;
            Some(PosixRule::MonthWeekDay { month, week, day })
        }
        b'J' => {
            *i += 1;
            let mut n = 0u16;
            let start = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - start < 3 {
                n = n * 10 + u16::from(bytes[*i] - b'0');
                *i += 1;
            }
            if *i == start {
                return None;
            }
            Some(PosixRule::JulianNoLeap(n))
        }
        b'0'..=b'9' => {
            let mut n = 0u16;
            let start = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() && *i - start < 3 {
                n = n * 10 + u16::from(bytes[*i] - b'0');
                *i += 1;
            }
            Some(PosixRule::JulianLeap(n))
        }
        _ => None,
    }
}

fn parse_posix_tz(bytes: &[u8]) -> Option<PosixTz> {
    let mut i = 0usize;
    let std_name = parse_abbr(bytes, &mut i)?;
    let std_off = parse_offset(bytes, &mut i)?;
    let (std_abbr, std_abbr_len) = copy_abbr(std_name);
    if i >= bytes.len() {
        return Some(PosixTz {
            std_off,
            dst_off: std_off,
            has_dst: false,
            std_abbr,
            std_abbr_len,
            dst_abbr: std_abbr,
            dst_abbr_len: std_abbr_len,
            start: PosixRule::JulianLeap(0),
            start_time: 0,
            end: PosixRule::JulianLeap(0),
            end_time: 0,
        });
    }
    let dst_name = parse_abbr(bytes, &mut i)?;
    let (dst_abbr, dst_abbr_len) = copy_abbr(dst_name);
    let dst_off =
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-' || bytes[i].is_ascii_digit()) {
            parse_offset(bytes, &mut i)?
        } else {
            std_off + 3600
        };
    if i >= bytes.len() || bytes[i] != b',' {
        // DST name without rules: treat as always-std (fail soft).
        return Some(PosixTz {
            std_off,
            dst_off: std_off,
            has_dst: false,
            std_abbr,
            std_abbr_len,
            dst_abbr: std_abbr,
            dst_abbr_len: std_abbr_len,
            start: PosixRule::JulianLeap(0),
            start_time: 0,
            end: PosixRule::JulianLeap(0),
            end_time: 0,
        });
    }
    i += 1;
    let start = parse_rule(bytes, &mut i)?;
    let start_time = parse_time(bytes, &mut i);
    if i >= bytes.len() || bytes[i] != b',' {
        return None;
    }
    i += 1;
    let end = parse_rule(bytes, &mut i)?;
    let end_time = parse_time(bytes, &mut i);
    Some(PosixTz {
        std_off,
        dst_off,
        has_dst: true,
        std_abbr,
        std_abbr_len,
        dst_abbr,
        dst_abbr_len,
        start,
        start_time,
        end,
        end_time,
    })
}

fn posix_local_time(tz: &PosixTz, at: i64) -> ZoneLocalTime {
    if !tz.has_dst {
        return ZoneLocalTime {
            gmt_offset: tz.std_off,
            is_dst: false,
            abbr: tz.std_abbr,
            abbr_len: tz.std_abbr_len,
        };
    }
    let y = year_of_unix(at);
    // Transition times are expressed in the offset of the regime being left.
    let start = secs_at_rule(y, tz.start, tz.start_time, tz.std_off).unwrap_or(i64::MIN);
    let end = secs_at_rule(y, tz.end, tz.end_time, tz.dst_off).unwrap_or(i64::MAX);
    let in_dst = if start < end {
        at >= start && at < end
    } else {
        // Southern hemisphere: DST wraps year boundary.
        at >= start || at < end
    };
    if in_dst {
        ZoneLocalTime {
            gmt_offset: tz.dst_off,
            is_dst: true,
            abbr: tz.dst_abbr,
            abbr_len: tz.dst_abbr_len,
        }
    } else {
        ZoneLocalTime {
            gmt_offset: tz.std_off,
            is_dst: false,
            abbr: tz.std_abbr,
            abbr_len: tz.std_abbr_len,
        }
    }
}

fn extract_posix_footer(data: &[u8], body_end: usize) -> Option<PosixTz> {
    if body_end >= data.len() {
        return None;
    }
    let rest = &data[body_end..];
    // Footer is `\n<POSIX TZ>\n` (RFC 8536); tolerate a trailing NUL.
    let mut s = rest;
    if s.first() == Some(&b'\n') {
        s = &s[1..];
    }
    let end = s
        .iter()
        .position(|&b| b == b'\n' || b == 0)
        .unwrap_or(s.len());
    let line = &s[..end];
    if line.is_empty() || line.len() > 255 {
        return None;
    }
    parse_posix_tz(line)
}

/// Resolves local time fields from a TZif blob at Unix epoch `at`.
pub fn tzif_local_time(data: &[u8], at: i64) -> Option<ZoneLocalTime> {
    let (ver, isutccnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt) = read_header(data, 0)?;
    let v1_body = section_v1_size(timecnt, typecnt, charcnt, leapcnt, isstdcnt, isutccnt)?;
    let mut body_off = 44usize;

    // Prefer the 64-bit (v2/v3) section when present.
    let (
        time_size,
        leap_size,
        body_timecnt,
        body_typecnt,
        body_charcnt,
        body_leapcnt,
        body_isstd,
        body_isutc,
        footer_off,
    ) = if ver >= b'2' {
        body_off = body_off.checked_add(v1_body)?;
        let (ver2, isutccnt2, isstdcnt2, leapcnt2, timecnt2, typecnt2, charcnt2) =
            read_header(data, body_off)?;
        let _ = ver2;
        body_off = body_off.checked_add(44)?;
        let v2_body =
            section_v2_size(timecnt2, typecnt2, charcnt2, leapcnt2, isstdcnt2, isutccnt2)?;
        let end = body_off.checked_add(v2_body)?;
        if data.len() < end {
            return None;
        }
        (
            8usize, 12usize, timecnt2, typecnt2, charcnt2, leapcnt2, isstdcnt2, isutccnt2, end,
        )
    } else {
        if data.len() < body_off.checked_add(v1_body)? {
            return None;
        }
        (
            4usize,
            8usize,
            timecnt,
            typecnt,
            charcnt,
            leapcnt,
            isstdcnt,
            isutccnt,
            body_off + v1_body,
        )
    };
    let _ = (body_leapcnt, body_isstd, body_isutc, leap_size);

    let times_off = body_off;
    let types_idx_off = times_off.checked_add(body_timecnt.checked_mul(time_size)?)?;
    let ttinfo_off = types_idx_off.checked_add(body_timecnt)?;
    let chars_off = ttinfo_off.checked_add(body_typecnt.checked_mul(6)?)?;
    let chars_end = chars_off.checked_add(body_charcnt)?;
    if data.len() < chars_end {
        return None;
    }

    let posix = extract_posix_footer(data, footer_off);

    if body_timecnt == 0 {
        if let Some(ref tz) = posix {
            return Some(posix_local_time(tz, at));
        }
        return ttinfo_at(
            data,
            ttinfo_off,
            chars_off,
            chars_end,
            body_typecnt,
            body_charcnt,
            0,
        );
    }

    let first_t = if time_size == 8 {
        be64(data, times_off)?
    } else {
        be32(data, times_off)? as i32 as i64
    };
    let last_t = if time_size == 8 {
        be64(data, times_off + (body_timecnt - 1) * 8)?
    } else {
        be32(data, times_off + (body_timecnt - 1) * 4)? as i32 as i64
    };

    // Beyond the last tabulated transition: prefer the POSIX TZ footer.
    // When `at == last_t`, the table's type for that instant is authoritative;
    // footer rules apply strictly after the last transition.
    if at > last_t
        && let Some(ref tz) = posix
    {
        return Some(posix_local_time(tz, at));
    }

    let type_index = if at < first_t {
        0u8
    } else {
        // Binary search for the last transition whose time is <= `at`.
        // This reduces O(N) → O(log N) for TZif files with many transitions.
        let mut lo = 0usize;
        let mut hi = body_timecnt; // exclusive upper bound
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            let t = if time_size == 8 {
                match be64(data, times_off + mid * 8) {
                    Some(v) => v,
                    None => break,
                }
            } else {
                match be32(data, times_off + mid * 4) {
                    Some(v) => v as i32 as i64,
                    None => break,
                }
            };
            if t <= at {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        *data.get(types_idx_off + lo)?
    };
    ttinfo_at(
        data,
        ttinfo_off,
        chars_off,
        chars_end,
        body_typecnt,
        body_charcnt,
        type_index,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_tzif() {
        assert!(tzif_local_time(b"not a tz file", 0).is_none());
    }

    #[test]
    fn parses_posix_footer_cst6cdt() {
        let tz = parse_posix_tz(b"CST6CDT,M3.2.0,M11.1.0").unwrap();
        assert!(tz.has_dst);
        assert_eq!(tz.std_off, -6 * 3600);
        assert_eq!(tz.dst_off, -5 * 3600);
        // 2024-01-15 12:00 UTC → CST
        let winter = posix_local_time(&tz, 1_705_320_000);
        assert!(!winter.is_dst);
        assert_eq!(winter.gmt_offset, -6 * 3600);
        // 2024-07-01 12:00 UTC → CDT
        let summer = posix_local_time(&tz, 1_719_835_200);
        assert!(summer.is_dst);
        assert_eq!(summer.gmt_offset, -5 * 3600);
    }
}
