//! `/proc/self/fd/N` path construction (`__fd_to_filename`).

use core::ffi::{c_char, c_int};

/// Caller-owned buffer for [`__fd_to_filename`] (`struct fd_to_filename`).
///
/// Sized for `"/proc/self/fd/"` plus the decimal digits of a positive `int`.
#[repr(C)]
pub struct FdToFilename {
    /// Path buffer (`FD_TO_FILENAME_PREFIX` + digits + NUL).
    pub buffer: [c_char; 32],
}

const PREFIX: &[u8] = b"/proc/self/fd/";

/// Write `/proc/self/fd/<descriptor>` into `storage` (`__fd_to_filename`).
///
/// # Safety
///
/// `storage` must be writable; `descriptor` must be non-negative.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fd_to_filename(
    descriptor: c_int,
    storage: *mut FdToFilename,
) -> *mut c_char {
    // SAFETY: caller owns `storage`.
    let buf = unsafe { &mut (*storage).buffer };
    let mut i = 0usize;
    for &b in PREFIX {
        buf[i] = b as c_char;
        i += 1;
    }
    let mut n = descriptor as u32;
    let mut tmp = [0u8; 10];
    let mut tlen = 0usize;
    if n == 0 {
        tmp[0] = b'0';
        tlen = 1;
    } else {
        while n > 0 {
            tmp[tlen] = b'0' + (n % 10) as u8;
            tlen += 1;
            n /= 10;
        }
        tmp[..tlen].reverse();
    }
    for &d in &tmp[..tlen] {
        buf[i] = d as c_char;
        i += 1;
    }
    buf[i] = 0;
    buf.as_mut_ptr()
}
