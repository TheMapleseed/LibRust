//! Pure slice-based string, path, and bit operations (`#![forbid(unsafe_code)]`).

use core::ffi::{c_int, c_long, c_longlong};

/// Compares two byte slices lexicographically as unsigned bytes, returning `c_int`.
pub fn cmp_bytes(a: &[u8], b: &[u8]) -> c_int {
    for (&x, &y) in a.iter().zip(b.iter()) {
        if x != y {
            return c_int::from(x) - c_int::from(y);
        }
    }
    match a.len().cmp(&b.len()) {
        core::cmp::Ordering::Less => -c_int::from(b[a.len()]),
        core::cmp::Ordering::Greater => c_int::from(a[b.len()]),
        core::cmp::Ordering::Equal => 0,
    }
}

/// Compares at most `n` bytes of two C-string byte slices (stopping after first mismatch).
pub fn cmp_bytes_n(a: &[u8], b: &[u8], n: usize) -> c_int {
    let mut i = 0;
    while i < n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return c_int::from(x) - c_int::from(y);
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

/// Case-insensitive comparison of two NUL-free C-string byte slices (ASCII folding).
pub fn casecmp_bytes(a: &[u8], b: &[u8]) -> c_int {
    casecmp_bytes_by(a, b, |c| c.to_ascii_lowercase())
}

/// Case-insensitive comparison of two NUL-free C-string byte slices, folding every
/// byte through `lower` (the locale's `tolower` table).
pub fn casecmp_bytes_by(a: &[u8], b: &[u8], lower: impl Fn(u8) -> u8) -> c_int {
    casecmp_bytes_n_by(a, b, usize::MAX, lower)
}

/// Bounded case-insensitive comparison of up to `n` bytes of two C-string byte slices
/// (ASCII folding).
pub fn casecmp_bytes_n(a: &[u8], b: &[u8], n: usize) -> c_int {
    casecmp_bytes_n_by(a, b, n, |c| c.to_ascii_lowercase())
}

/// Bounded case-insensitive comparison of up to `n` bytes, folding every byte through
/// `lower`. Bytes past the end of a slice read as the terminating NUL.
pub fn casecmp_bytes_n_by(a: &[u8], b: &[u8], n: usize, lower: impl Fn(u8) -> u8) -> c_int {
    let mut i = 0;
    while i < n {
        let x = lower(a.get(i).copied().unwrap_or(0));
        let y = lower(b.get(i).copied().unwrap_or(0));
        if x != y {
            return c_int::from(x) - c_int::from(y);
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

/// Finds the first offset of `needle` inside `haystack` in linear time (Two-Way).
pub fn memmem_offset(hay: &[u8], ndl: &[u8]) -> Option<usize> {
    crate::two_way::find(hay, ndl)
}

/// Case-insensitive substring search returning byte offset inside `hay` (ASCII folding).
pub fn strcasestr_offset(hay: &[u8], ndl: &[u8]) -> Option<usize> {
    strcasestr_offset_by(hay, ndl, |c| c.to_ascii_lowercase())
}

/// Case-insensitive substring search folding every byte through `lower`.
pub fn strcasestr_offset_by(hay: &[u8], ndl: &[u8], lower: impl Fn(u8) -> u8) -> Option<usize> {
    if ndl.is_empty() {
        return Some(0);
    }
    if hay.len() < ndl.len() {
        return None;
    }
    hay.windows(ndl.len())
        .position(|w| w.iter().zip(ndl).all(|(&x, &y)| lower(x) == lower(y)))
}

/// Returns the length of the initial segment of `hay` whose bytes all appear in `accept`.
pub fn strspn_bytes(hay: &[u8], accept: &[u8]) -> usize {
    let mut table = [false; 256];
    for &b in accept {
        table[usize::from(b)] = true;
    }
    hay.iter().take_while(|&&b| table[usize::from(b)]).count()
}

/// Returns the length of the initial segment of `hay` containing none of the bytes in `reject`.
pub fn strcspn_bytes(hay: &[u8], reject: &[u8]) -> usize {
    let mut table = [false; 256];
    for &b in reject {
        table[usize::from(b)] = true;
    }
    hay.iter().take_while(|&&b| !table[usize::from(b)]).count()
}

/// GNU version-string comparison (`strverscmp(3)`).
pub fn strverscmp_bytes(a: &[u8], b: &[u8]) -> c_int {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        N,
        I,
        F,
        Z,
    }

    let mut i = 0usize;
    let mut state = State::N;
    while i < a.len() && i < b.len() && a[i] == b[i] {
        let c = a[i];
        state = if c == b'0' {
            match state {
                State::N | State::Z => State::Z,
                State::I => State::I,
                State::F => State::F,
            }
        } else if c.is_ascii_digit() {
            match state {
                State::N | State::I => State::I,
                State::Z | State::F => State::F,
            }
        } else {
            State::N
        };
        i += 1;
    }

    let ca = a.get(i).copied().unwrap_or(0);
    let cb = b.get(i).copied().unwrap_or(0);
    if ca == cb {
        return 0;
    }
    let diff = c_int::from(ca) - c_int::from(cb);

    let cmp_digit_len = |idx: usize| -> c_int {
        let mut j = idx;
        while a.get(j).is_some_and(u8::is_ascii_digit) && b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        let alen_more = a.get(j).is_some_and(u8::is_ascii_digit);
        let blen_more = b.get(j).is_some_and(u8::is_ascii_digit);
        if alen_more != blen_more {
            if alen_more { 1 } else { -1 }
        } else {
            diff
        }
    };

    match state {
        State::N => {
            if (b'1'..=b'9').contains(&ca) && (b'1'..=b'9').contains(&cb) {
                cmp_digit_len(i)
            } else {
                diff
            }
        }
        State::I => {
            let da = ca.is_ascii_digit();
            let db = cb.is_ascii_digit();
            if da && db {
                cmp_digit_len(i)
            } else if da {
                1
            } else if db {
                -1
            } else {
                diff
            }
        }
        State::F => diff,
        State::Z => {
            if ca == b'0' {
                -1
            } else if cb == b'0' {
                1
            } else if ca.is_ascii_digit() && !cb.is_ascii_digit() {
                -1
            } else if !ca.is_ascii_digit() && cb.is_ascii_digit() {
                1
            } else {
                diff
            }
        }
    }
}

/// Formats `"Unknown error N"` / `"Unknown signal N"` with trailing NUL, returning length before NUL.
pub fn write_unknown(buf: &mut [u8], prefix: &[u8], num: c_int) -> usize {
    if buf.is_empty() {
        return 0;
    }
    let mut pos = 0;
    for &b in prefix {
        if pos + 1 >= buf.len() {
            break;
        }
        buf[pos] = b;
        pos += 1;
    }
    let mut digits = [0u8; 16];
    let mut n = 0;
    let neg = num < 0;
    let mut mag = num.unsigned_abs();
    loop {
        digits[n] = b'0' + (mag % 10) as u8;
        n += 1;
        mag /= 10;
        if mag == 0 {
            break;
        }
    }
    if neg && pos + 1 < buf.len() {
        buf[pos] = b'-';
        pos += 1;
    }
    while n > 0 && pos + 1 < buf.len() {
        n -= 1;
        buf[pos] = digits[n];
        pos += 1;
    }
    buf[pos] = 0;
    pos
}

/// Classification of POSIX `basename` result on a mutable buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathSlice {
    /// Return `"."`.
    Dot,
    /// Return `"/"`.
    Slash,
    /// Return `&buf[start..]`, optionally truncating `buf[nul_at]` to NUL first if `Some`.
    Slice {
        /// Starting byte offset into the mutable input buffer.
        start: usize,
        /// Optional index where a NUL terminator should be written.
        nul_at: Option<usize>,
    },
}

/// Computes POSIX `basename` range and optional trailing-slash truncation index.
pub fn basename_plan(bytes: &[u8]) -> PathSlice {
    let mut len = bytes.len();
    if len == 0 {
        return PathSlice::Dot;
    }
    while len > 1 && bytes[len - 1] == b'/' {
        len -= 1;
    }
    if len == 1 && bytes[0] == b'/' {
        return PathSlice::Slash;
    }
    let nul_at = if len < bytes.len() { Some(len) } else { None };
    let mut i = len;
    while i > 0 {
        i -= 1;
        if bytes[i] == b'/' {
            return PathSlice::Slice {
                start: i + 1,
                nul_at,
            };
        }
    }
    PathSlice::Slice { start: 0, nul_at }
}

/// Computes POSIX `dirname` truncation index (or `"."` / `"/"`).
pub fn dirname_plan(bytes: &[u8]) -> PathSlice {
    let mut len = bytes.len();
    if len == 0 {
        return PathSlice::Dot;
    }
    while len > 1 && bytes[len - 1] == b'/' {
        len -= 1;
    }
    if len == 1 && bytes[0] == b'/' {
        return PathSlice::Slash;
    }
    while len > 0 && bytes[len - 1] != b'/' {
        len -= 1;
    }
    while len > 1 && bytes[len - 1] == b'/' {
        len -= 1;
    }
    if len == 0 {
        return PathSlice::Dot;
    }
    PathSlice::Slice {
        start: 0,
        nul_at: Some(len),
    }
}

/// Finds first set bit (1-indexed, or 0 if `i == 0`).
pub const fn ffs(i: c_int) -> c_int {
    if i == 0 {
        0
    } else {
        (i.trailing_zeros() + 1) as c_int
    }
}

/// Finds first set bit in a `long`.
pub const fn ffsl(i: c_long) -> c_int {
    if i == 0 {
        0
    } else {
        (i.trailing_zeros() + 1) as c_int
    }
}

/// Finds first set bit in a `long long`.
pub const fn ffsll(i: c_longlong) -> c_int {
    if i == 0 {
        0
    } else {
        (i.trailing_zeros() + 1) as c_int
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strverscmp_matches_gnu_leading_zero_semantics() {
        let ordered: [&[u8]; 10] = [
            b"000", b"00", b"01", b"010", b"09", b"0", b"0a", b"1", b"1a", b"10",
        ];
        for (i, &lhs) in ordered.iter().enumerate() {
            for (j, &rhs) in ordered.iter().enumerate() {
                assert_eq!(
                    strverscmp_bytes(lhs, rhs).signum(),
                    (i as c_int - j as c_int).signum()
                );
            }
        }
        assert!(strverscmp_bytes(b"foobar-1.1.2", b"foobar-1.01.3") > 0);
        assert!(strverscmp_bytes(b"012", b"01") > 0);
        assert!(strverscmp_bytes(b"012", b"01a") < 0);
    }
}
