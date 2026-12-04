//! Scatter/gather vector I/O (`<sys/uio.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall3, syscall5};

use crate::types::{iovec, off_t, ssize_t};

/// Reads data from `fd` into `iovcnt` buffers (`readv(2)`).
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readv(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t {
    // SAFETY: kernel validates `iovcnt` and each `iovec` pointer/length.
    let raw = unsafe { syscall3(nr::READV, fd as usize, iov as usize, iovcnt as usize) };
    crate::ret_ssize(raw)
}

/// Writes data to `fd` from `iovcnt` buffers (`writev(2)`).
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn writev(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t {
    // SAFETY: kernel validates `iovcnt` and each `iovec` pointer/length.
    let raw = unsafe { syscall3(nr::WRITEV, fd as usize, iov as usize, iovcnt as usize) };
    crate::ret_ssize(raw)
}

/// Positional scatter read from `fd` at `offset` (`preadv(2)`).
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn preadv(
    fd: c_int,
    iov: *const iovec,
    iovcnt: c_int,
    offset: off_t,
) -> ssize_t {
    // SAFETY: on 64-bit Linux `pos_l` carries the full 64-bit `off_t` and `pos_h = 0`.
    let raw = unsafe {
        syscall5(
            nr::PREADV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
            0,
        )
    };
    crate::ret_ssize(raw)
}

/// 64-bit alias (`preadv64`).
///
/// # Safety
///
/// See [`preadv`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn preadv64(
    fd: c_int,
    iov: *const iovec,
    iovcnt: c_int,
    offset: off_t,
) -> ssize_t {
    // SAFETY: `off_t` is 64-bit on every supported target.
    unsafe { preadv(fd, iov, iovcnt, offset) }
}

/// Positional gather write to `fd` at `offset` (`pwritev(2)`).
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pwritev(
    fd: c_int,
    iov: *const iovec,
    iovcnt: c_int,
    offset: off_t,
) -> ssize_t {
    // SAFETY: on 64-bit Linux `pos_l` carries the full 64-bit `off_t` and `pos_h = 0`.
    let raw = unsafe {
        syscall5(
            nr::PWRITEV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
            0,
        )
    };
    crate::ret_ssize(raw)
}

/// 64-bit alias (`pwritev64`).
///
/// # Safety
///
/// See [`pwritev`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pwritev64(
    fd: c_int,
    iov: *const iovec,
    iovcnt: c_int,
    offset: off_t,
) -> ssize_t {
    // SAFETY: `off_t` is 64-bit on every supported target.
    unsafe { pwritev(fd, iov, iovcnt, offset) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stdlib::mkstemp;
    use crate::unistd::{close, unlink};

    #[test]
    fn pwritev_and_preadv_round_trip_at_offset() {
        let mut tmpl = *b"/tmp/purelibc-uio-XXXXXX\0";
        // SAFETY: valid mutable `XXXXXX` template.
        let fd = unsafe { mkstemp(tmpl.as_mut_ptr().cast()) };
        assert!(fd >= 0);

        let a = b"abc";
        let b = b"defg";
        let wiov = [
            iovec {
                iov_base: a.as_ptr().cast_mut().cast(),
                iov_len: a.len(),
            },
            iovec {
                iov_base: b.as_ptr().cast_mut().cast(),
                iov_len: b.len(),
            },
        ];
        // SAFETY: `wiov` entries point to readable static slices.
        assert_eq!(unsafe { pwritev(fd, wiov.as_ptr(), 2, 4) }, 7);

        let mut r1 = [0u8; 3];
        let mut r2 = [0u8; 4];
        let riov = [
            iovec {
                iov_base: r1.as_mut_ptr().cast(),
                iov_len: r1.len(),
            },
            iovec {
                iov_base: r2.as_mut_ptr().cast(),
                iov_len: r2.len(),
            },
        ];
        // SAFETY: `riov` entries point to writable buffers.
        assert_eq!(unsafe { preadv(fd, riov.as_ptr(), 2, 4) }, 7);
        assert_eq!(&r1, b"abc");
        assert_eq!(&r2, b"defg");

        // SAFETY: `fd` and `tmpl` were created above.
        unsafe {
            assert_eq!(close(fd), 0);
            assert_eq!(unlink(tmpl.as_ptr().cast()), 0);
        }
    }
}
