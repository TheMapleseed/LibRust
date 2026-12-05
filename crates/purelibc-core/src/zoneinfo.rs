//! Bounded TZif (zoneinfo) reader for `tzset` / `localtime`.
//!
//! Parses version 2/3 TZif files well enough to resolve the UTC offset and DST
//! flag at a given Unix epoch. Hostile/truncated files fail closed as `None`.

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
    ) = if ver >= b'2' {
        body_off = body_off.checked_add(v1_body)?;
        let (ver2, isutccnt2, isstdcnt2, leapcnt2, timecnt2, typecnt2, charcnt2) =
            read_header(data, body_off)?;
        let _ = ver2;
        body_off = body_off.checked_add(44)?;
        let v2_body =
            section_v2_size(timecnt2, typecnt2, charcnt2, leapcnt2, isstdcnt2, isutccnt2)?;
        if data.len() < body_off.checked_add(v2_body)? {
            return None;
        }
        (
            8usize, 12usize, timecnt2, typecnt2, charcnt2, leapcnt2, isstdcnt2, isutccnt2,
        )
    } else {
        if data.len() < body_off.checked_add(v1_body)? {
            return None;
        }
        (
            4usize, 8usize, timecnt, typecnt, charcnt, leapcnt, isstdcnt, isutccnt,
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

    let type_index = if body_timecnt == 0 {
        0u8
    } else {
        // Find last transition <= `at`.
        let mut chosen = 0usize;
        for i in 0..body_timecnt {
            let t = if time_size == 8 {
                be64(data, times_off + i * 8)?
            } else {
                be32(data, times_off + i * 4)? as i32 as i64
            };
            if t <= at {
                chosen = i;
            } else {
                break;
            }
        }
        // Before the first transition, use type 0 (safe default).
        let first_t = if time_size == 8 {
            be64(data, times_off)?
        } else {
            be32(data, times_off)? as i32 as i64
        };
        if at < first_t {
            0u8
        } else {
            *data.get(types_idx_off + chosen)?
        }
    };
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
    let mut abbr = [0u8; 16];
    let mut abbr_len = 0usize;
    let mut i = abbr_idx;
    while i < abbr_slice.len() && abbr_slice[i] != 0 && abbr_len < abbr.len() {
        abbr[abbr_len] = abbr_slice[i];
        abbr_len += 1;
        i += 1;
    }
    Some(ZoneLocalTime {
        gmt_offset,
        is_dst,
        abbr,
        abbr_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_tzif() {
        assert!(tzif_local_time(b"not a tz file", 0).is_none());
    }
}
