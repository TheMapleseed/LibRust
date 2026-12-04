//! Kernel random bytes (`getrandom(2)`).

use core::ffi::{c_uint, c_void};

use pure_syscall::{nr, syscall6};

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
