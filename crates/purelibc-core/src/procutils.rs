//! Line-oriented reading of small `/proc` files (glibc `procutils.c`).
//!
//! The reader works in a caller-provided buffer, so it never allocates. A line
//! longer than the buffer is handed to the closure once, truncated to the
//! buffer size minus one byte (the byte glibc reserves for the terminator),
//! and the rest of that line is discarded.

/// Outcome of [`read_lines`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadResult {
    /// The closure asked to stop.
    Stop,
    /// Every line was consumed without the closure stopping.
    Eof,
    /// The underlying read failed.
    Error,
}

/// Feeds each line produced by `read` (without its `'\n'`) to `closure` until
/// the closure returns `true`, the input ends, or `read` fails.
///
/// `read` fills the given slice and returns the byte count (`0` at end of
/// input); it must retry interrupted reads itself.
pub fn read_lines<E>(
    buffer: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, E>,
    mut closure: impl FnMut(&[u8]) -> bool,
) -> ReadResult {
    let end = buffer.len().saturating_sub(1);
    let mut cp = 0usize;
    let mut re = 0usize;
    let mut eof = false;
    let mut skip = false;
    loop {
        if let Some(offset) = buffer[cp..re].iter().position(|&b| b == b'\n') {
            let line = cp..cp + offset;
            cp += offset + 1;
            if skip {
                skip = false;
                continue;
            }
            if closure(&buffer[line]) {
                return ReadResult::Stop;
            }
            continue;
        }
        if eof {
            if cp == re || skip {
                return ReadResult::Eof;
            }
            let line = cp..re;
            cp = re;
            if closure(&buffer[line]) {
                return ReadResult::Stop;
            }
            continue;
        }
        if cp != 0 {
            buffer.copy_within(cp..re, 0);
            re -= cp;
            cp = 0;
        }
        if re == end {
            cp = 0;
            re = 0;
            if !skip {
                skip = true;
                if closure(&buffer[..end]) {
                    return ReadResult::Stop;
                }
                continue;
            }
        }
        match read(&mut buffer[re..end]) {
            Ok(0) => eof = true,
            Ok(n) => re += n.min(end - re),
            Err(_) => return ReadResult::Error,
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn collect(input: &[u8], buf_len: usize, chunk: usize) -> (Vec<Vec<u8>>, ReadResult) {
        let mut buffer = std::vec![0u8; buf_len];
        let mut pos = 0;
        let mut lines = Vec::new();
        let result = read_lines::<()>(
            &mut buffer,
            |dst| {
                let n = dst.len().min(chunk).min(input.len() - pos);
                dst[..n].copy_from_slice(&input[pos..pos + n]);
                pos += n;
                Ok(n)
            },
            |line| {
                lines.push(line.to_vec());
                false
            },
        );
        (lines, result)
    }

    #[test]
    fn splits_lines_across_reads() {
        for chunk in [1, 3, 64] {
            let (lines, result) = collect(b"pos:\t0\nflags:\t02\nPid:\t42", 16, chunk);
            assert_eq!(result, ReadResult::Eof);
            assert_eq!(
                lines,
                [
                    b"pos:\t0".to_vec(),
                    b"flags:\t02".to_vec(),
                    b"Pid:\t42".to_vec()
                ]
            );
        }
    }

    #[test]
    fn truncates_overlong_lines_once() {
        let (lines, result) = collect(b"abcdefghijkl\nxy\n", 6, 4);
        assert_eq!(result, ReadResult::Eof);
        assert_eq!(lines, [b"abcde".to_vec(), b"xy".to_vec()]);
    }

    #[test]
    fn stops_and_reports_errors() {
        let mut buffer = [0u8; 8];
        let r = read_lines::<()>(&mut buffer, |_| Err(()), |_| false);
        assert_eq!(r, ReadResult::Error);
        let mut fed = false;
        let r = read_lines::<()>(
            &mut buffer,
            |dst| {
                if fed {
                    return Ok(0);
                }
                fed = true;
                dst[..2].copy_from_slice(b"a\n");
                Ok(2)
            },
            |line| line == b"a",
        );
        assert_eq!(r, ReadResult::Stop);
    }
}
