//! Scatter/gather vector I/O (`<sys/uio.h>`).

use core::ffi::{c_int, c_ulong};

use pure_syscall::{decode, nr, syscall3, syscall6};

use crate::errno::{EINTR, ENOSYS, ENOTSUP, set_errno};
use crate::pthread::syscall_cp;
use crate::types::{iovec, off_t, pid_t, ssize_t};

/// Reads data from `fd` into `iovcnt` buffers (`readv(2)`). A cancellation point.
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readv(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t {
    // SAFETY: kernel validates `iovcnt` and each `iovec` pointer/length.
    crate::ret_ssize(unsafe {
        syscall_cp(
            nr::READV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            0,
            0,
            0,
        )
    })
}

/// Writes data to `fd` from `iovcnt` buffers (`writev(2)`). A cancellation point.
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn writev(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t {
    // SAFETY: kernel validates `iovcnt` and each `iovec` pointer/length.
    crate::ret_ssize(unsafe {
        syscall_cp(
            nr::WRITEV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            0,
            0,
            0,
        )
    })
}

/// `writev` that is not a cancellation point and retries `EINTR`, for fatal
/// diagnostics (glibc `WRITEV_FOR_FATAL`).
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are readable.
pub(crate) unsafe fn writev_nocancel(fd: c_int, iov: *const iovec, iovcnt: c_int) -> ssize_t {
    loop {
        // SAFETY: kernel validates `iovcnt` and each `iovec` pointer/length.
        let raw = unsafe { syscall3(nr::WRITEV, fd as usize, iov as usize, iovcnt as usize) };
        match decode(raw) {
            Err(e) if e.0 == EINTR => continue,
            _ => return crate::ret_ssize(raw),
        }
    }
}

/// Positional scatter read from `fd` at `offset` (`preadv(2)`). A cancellation point.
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
    crate::ret_ssize(unsafe {
        syscall_cp(
            nr::PREADV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
            0,
            0,
        )
    })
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

/// Positional gather write to `fd` at `offset` (`pwritev(2)`). A cancellation point.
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
    crate::ret_ssize(unsafe {
        syscall_cp(
            nr::PWRITEV,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
            0,
            0,
        )
    })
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

/// Issues `preadv2`/`pwritev2` and, on kernels without them, falls back the
/// way glibc does: flags cannot be emulated (`ENOTSUP`), offset `-1` means the
/// current file position, anything else is a plain positional transfer.
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries with the access `nr`
/// requires.
unsafe fn rw_v2(
    nr: usize,
    fd: c_int,
    iov: *const iovec,
    iovcnt: c_int,
    offset: off_t,
    flags: c_int,
) -> ssize_t {
    // SAFETY: kernel validates the vector; `pos_l` carries the whole offset.
    let raw = unsafe {
        syscall_cp(
            nr,
            fd as usize,
            iov as usize,
            iovcnt as usize,
            offset as usize,
            0,
            flags as usize,
        )
    };
    match decode(raw) {
        Err(e) if e.0 == ENOSYS => {}
        _ => return crate::ret_ssize(raw),
    }
    if flags != 0 {
        set_errno(ENOTSUP);
        return -1;
    }
    let read = nr == nr::PREADV2;
    // SAFETY: forwarded under the caller's contract.
    unsafe {
        match (read, offset == -1) {
            (true, true) => readv(fd, iov, iovcnt),
            (true, false) => preadv(fd, iov, iovcnt, offset),
            (false, true) => writev(fd, iov, iovcnt),
            (false, false) => pwritev(fd, iov, iovcnt, offset),
        }
    }
}

/// Positional scatter read with `RWF_*` flags (`preadv2(2)`); offset `-1`
/// reads at the current file position. A cancellation point.
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn preadv64v2(
    fd: c_int,
    iov: *const iovec,
    iovcnt: c_int,
    offset: off_t,
    flags: c_int,
) -> ssize_t {
    // SAFETY: forwarded under the caller's contract.
    unsafe { rw_v2(nr::PREADV2, fd, iov, iovcnt, offset, flags) }
}

/// Positional gather write with `RWF_*` flags (`pwritev2(2)`); offset `-1`
/// writes at the current file position. A cancellation point.
///
/// # Safety
///
/// `iov` must point to `iovcnt` valid `iovec` entries whose buffers are readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pwritev64v2(
    fd: c_int,
    iov: *const iovec,
    iovcnt: c_int,
    offset: off_t,
    flags: c_int,
) -> ssize_t {
    // SAFETY: forwarded under the caller's contract.
    unsafe { rw_v2(nr::PWRITEV2, fd, iov, iovcnt, offset, flags) }
}

c_function_alias! {
    "preadv2" => preadv64v2,
    "pwritev2" => pwritev64v2,
}

/// Copies data from another process's address space (`process_vm_readv(2)`).
///
/// # Safety
///
/// `local_iov` must point to `liovcnt` entries describing writable buffers and
/// `remote_iov` to `riovcnt` readable entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn process_vm_readv(
    pid: pid_t,
    local_iov: *const iovec,
    liovcnt: c_ulong,
    remote_iov: *const iovec,
    riovcnt: c_ulong,
    flags: c_ulong,
) -> ssize_t {
    // SAFETY: kernel validates both vectors against their counts.
    crate::ret_ssize(unsafe {
        syscall6(
            nr::PROCESS_VM_READV,
            pid as usize,
            local_iov as usize,
            liovcnt as usize,
            remote_iov as usize,
            riovcnt as usize,
            flags as usize,
        )
    })
}

/// Copies data into another process's address space (`process_vm_writev(2)`).
///
/// # Safety
///
/// `local_iov` must point to `liovcnt` entries describing readable buffers and
/// `remote_iov` to `riovcnt` readable entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn process_vm_writev(
    pid: pid_t,
    local_iov: *const iovec,
    liovcnt: c_ulong,
    remote_iov: *const iovec,
    riovcnt: c_ulong,
    flags: c_ulong,
) -> ssize_t {
    // SAFETY: kernel validates both vectors against their counts.
    crate::ret_ssize(unsafe {
        syscall6(
            nr::PROCESS_VM_WRITEV,
            pid as usize,
            local_iov as usize,
            liovcnt as usize,
            remote_iov as usize,
            riovcnt as usize,
            flags as usize,
        )
    })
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

        // SAFETY: `wiov`/`riov` describe live buffers; offset -1 uses the file position.
        unsafe {
            assert_eq!(crate::unistd::lseek(fd, 0, 0), 0);
            assert_eq!(pwritev64v2(fd, wiov.as_ptr(), 1, -1, 0), 3);
            assert_eq!(crate::unistd::lseek(fd, 0, 1), 3);
            r1 = [0; 3];
            assert_eq!(preadv64v2(fd, riov.as_ptr(), 1, 0, 0), 3);
            assert_eq!(crate::unistd::lseek(fd, 0, 1), 3);
            assert_eq!(&r1, b"abc");
            assert_eq!(preadv64v2(fd, riov.as_ptr(), 1, 0, -1), -1);
        }

        // SAFETY: `fd` and `tmpl` were created above.
        unsafe {
            assert_eq!(close(fd), 0);
            assert_eq!(unlink(tmpl.as_ptr().cast()), 0);
        }
    }
}
