//! Kernel random bytes (`getrandom(2)`, `getentropy(3)`).

use core::ffi::{c_int, c_uint, c_void};

use pure_syscall::{nr, syscall6};

use crate::errno::{EFAULT, EIO, set_errno};
use crate::types::{size_t, ssize_t};

/// Fail with `EAGAIN` instead of blocking if the pool is not yet initialized.
pub const GRND_NONBLOCK: c_uint = 0x0001;
/// Draw from the `/dev/random` pool instead of `/dev/urandom`.
pub const GRND_RANDOM: c_uint = 0x0002;

/// Fills `buf` with random bytes. Returns the number of bytes written, or `-1` with
/// `errno` set.
///
/// # Safety
///
/// `buf` must be valid for writes of `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getrandom(buf: *mut c_void, buflen: size_t, flags: c_uint) -> ssize_t {
    // SAFETY: the caller guarantees `buf` is writable for `buflen` bytes, as
    // documented above. The kernel writes at most `buflen` bytes.
    let raw = unsafe { syscall6(nr::GETRANDOM, buf as usize, buflen, flags as usize, 0, 0, 0) };
    crate::ret_ssize(raw)
}

/// Fills `buffer` with `length` cryptographically strong random bytes (`getentropy(3)`).
///
/// `length` must be at most 256. Returns `0` on success, or `-1` with `errno` set.
///
/// # Safety
///
/// `buffer` must be valid for writes of `length` bytes when `length > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getentropy(buffer: *mut c_void, length: size_t) -> c_int {
    if length > 256 {
        set_errno(EIO);
        return -1;
    }
    if length == 0 {
        return 0;
    }
    if buffer.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let mut filled = 0usize;
    while filled < length {
        // SAFETY: remaining subslice of `buffer` is writable.
        let n = unsafe { getrandom(buffer.cast::<u8>().add(filled).cast(), length - filled, 0) };
        if n < 0 {
            return -1;
        }
        if n == 0 {
            set_errno(EIO);
            return -1;
        }
        filled += n as usize;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getrandom_fills_the_buffer_with_non_zero_bytes() {
        let mut buf = [0u8; 64];
        // SAFETY: `buf` is valid for writes of its full length.
        let n = unsafe { getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert_eq!(n, buf.len() as ssize_t);
        // 64 zero bytes from a CSPRNG has probability 2^-512: treat it as a failure.
        assert!(buf.iter().any(|&b| b != 0));
    }
}
