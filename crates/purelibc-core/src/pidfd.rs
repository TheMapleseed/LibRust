//! Process file descriptor helpers (`<sys/pidfd.h>`).

use core::ffi::c_int;

/// Result of scanning `/proc/self/fdinfo/<fd>` for the `Pid:` field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FdinfoPid {
    /// A well-formed `Pid:` field was found.
    pub found: bool,
    /// The parsed value (`-1` for a terminated process, `0` for another
    /// PID namespace); meaningful only when `found` is set.
    pub pid: c_int,
}

/// Inspects one fdinfo `line`, returning `true` once the scan should stop.
///
/// Mirrors glibc `parse_fdinfo`: the field is parsed without locale-dependent
/// conversions, a `+` sign, junk, overflow or a negative value other than `-1`
/// stop the scan without recording a value, and an empty value is skipped.
pub fn parse_fdinfo_line(line: &[u8], out: &mut FdinfoPid) -> bool {
    let line = match line.iter().position(|&b| b == 0) {
        Some(nul) => &line[..nul],
        None => line,
    };
    let Some(rest) = line.strip_prefix(b"Pid:") else {
        return false;
    };
    let mut i = 0;
    while i < rest.len() && (rest[i] == b' ' || rest[i].wrapping_sub(b'\t') < 5) {
        i += 1;
    }
    let mut neg = false;
    match rest.get(i) {
        Some(b'-') => {
            neg = true;
            i += 1;
        }
        Some(b'+') => return true,
        _ => {}
    }
    if i == rest.len() {
        return false;
    }
    let mut n: c_int = 0;
    for &b in &rest[i..] {
        if !b.is_ascii_digit() {
            return true;
        }
        match n
            .checked_mul(10)
            .and_then(|v| v.checked_add(c_int::from(b - b'0')))
        {
            Some(v) => n = v,
            None => return true,
        }
    }
    if neg && n != 1 {
        return true;
    }
    out.pid = if neg { -n } else { n };
    out.found = true;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &[u8]) -> (bool, FdinfoPid) {
        let mut out = FdinfoPid::default();
        let stop = parse_fdinfo_line(line, &mut out);
        (stop, out)
    }

    #[test]
    fn parses_like_glibc() {
        assert_eq!(parse(b"flags:\t02"), (false, FdinfoPid::default()));
        assert_eq!(
            parse(b"Pid:\t1234"),
            (
                true,
                FdinfoPid {
                    found: true,
                    pid: 1234
                }
            )
        );
        assert_eq!(
            parse(b"Pid:\t-1").1,
            FdinfoPid {
                found: true,
                pid: -1
            }
        );
        assert_eq!(
            parse(b"Pid:\t0").1,
            FdinfoPid {
                found: true,
                pid: 0
            }
        );
        assert_eq!(parse(b"Pid:\t-2"), (true, FdinfoPid::default()));
        assert_eq!(parse(b"Pid:\t+5"), (true, FdinfoPid::default()));
        assert_eq!(parse(b"Pid:\t12x"), (true, FdinfoPid::default()));
        assert_eq!(parse(b"Pid:\t99999999999"), (true, FdinfoPid::default()));
        assert_eq!(parse(b"Pid:   \t"), (false, FdinfoPid::default()));
        assert_eq!(
            parse(b"Pid:\t7\0junk").1,
            FdinfoPid {
                found: true,
                pid: 7
            }
        );
        assert_eq!(parse(b"Pid:\t2147483647").1.pid, c_int::MAX);
    }
}
