//! Synchronous descriptor-set multiplexing (`<sys/select.h>`).

use core::ffi::c_int;

use pure_syscall::nr;
pub use purelibc_core::io_events::{FD_SETSIZE, fd_set};
use purelibc_core::io_events::{fd_clr_bit, fd_isset_bit, fd_set_bit, fd_zero};

use crate::errno::{EINVAL, set_errno};
use crate::types::{sigset_t, timespec, timeval};

#[repr(C)]
struct PselectSigMask {
    ss: usize,
    ss_len: usize,
}

/// Clears all descriptors in `set` (`FD_ZERO`).
///
/// # Safety
///
/// `set` must be valid for writes of one `fd_set`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn FD_ZERO(set: *mut fd_set) {
    if !set.is_null() {
        // SAFETY: `set` is non-null and writable.
        fd_zero(unsafe { &mut *set });
    }
}

/// Adds descriptor `fd` to `set` (`FD_SET`).
///
/// # Safety
///
/// `set` must point to a valid `fd_set`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn FD_SET(fd: c_int, set: *mut fd_set) {
    if !set.is_null() {
        // SAFETY: `set` is non-null and writable.
        fd_set_bit(fd, unsafe { &mut *set });
    }
}

/// Removes descriptor `fd` from `set` (`FD_CLR`).
///
/// # Safety
///
/// `set` must point to a valid `fd_set`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn FD_CLR(fd: c_int, set: *mut fd_set) {
    if !set.is_null() {
        // SAFETY: `set` is non-null and writable.
        fd_clr_bit(fd, unsafe { &mut *set });
    }
}

/// Returns non-zero if `fd` is present in `set` (`FD_ISSET`).
///
/// # Safety
///
/// `set` must point to a valid `fd_set`.
#[allow(non_snake_case)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn FD_ISSET(fd: c_int, set: *const fd_set) -> c_int {
    if set.is_null() {
        return 0;
    }
    // SAFETY: `set` is non-null and readable.
    c_int::from(fd_isset_bit(fd, unsafe { &*set }))
}

/// Monitors descriptor sets with nanosecond timeout and temporary signal mask (`pselect(2)`).
///
/// # Safety
///
/// Non-null descriptor sets, `timeout`, and `sigmask` must point to valid initialized objects.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pselect(
    nfds: c_int,
    readfds: *mut fd_set,
    writefds: *mut fd_set,
    errorfds: *mut fd_set,
    timeout: *const timespec,
    sigmask: *const sigset_t,
) -> c_int {
    let mut local_ts = if timeout.is_null() {
        None
    } else {
        // SAFETY: `timeout` is non-null and readable.
        let copy = unsafe { *timeout };
        if copy.tv_sec < 0 || copy.tv_nsec < 0 || copy.tv_nsec >= 1_000_000_000 {
            set_errno(EINVAL);
            return -1;
        }
        Some(copy)
    };
    let ts_ptr = local_ts
        .as_mut()
        .map_or(0, |t| core::ptr::from_mut(t) as usize);
    // Strip libc-internal signals so a temporary mask cannot block `SIGSETXID`.
    let mut stripped_word = crate::signal::kernel_sigmask_stripped(sigmask);
    let sig_arg = stripped_word.as_mut().map(|ss| PselectSigMask {
        ss: core::ptr::from_mut(ss) as usize,
        ss_len: core::mem::size_of::<u64>(),
    });
    let sig_ptr = sig_arg
        .as_ref()
        .map_or(0, |a| core::ptr::from_ref(a) as usize);
    // SAFETY: pointers and `PselectSigMask` match Linux `pselect6(2)` ABI.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::PSELECT6,
            nfds as usize,
            readfds as usize,
            writefds as usize,
            errorfds as usize,
            ts_ptr,
            sig_ptr,
        )
    };
    crate::ret_c_int(raw)
}

/// Monitors descriptor sets up to `timeout` (`select(2)`).
///
/// # Safety
///
/// Non-null descriptor sets and `timeout` must point to valid objects.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn select(
    nfds: c_int,
    readfds: *mut fd_set,
    writefds: *mut fd_set,
    errorfds: *mut fd_set,
    timeout: *mut timeval,
) -> c_int {
    let mut local_ts = timespec::default();
    let ts_ptr = if timeout.is_null() {
        0
    } else {
        // SAFETY: `timeout` is non-null and readable.
        let tv = unsafe { *timeout };
        if tv.tv_sec < 0 || tv.tv_usec < 0 {
            set_errno(EINVAL);
            return -1;
        }
        local_ts.tv_sec = tv.tv_sec + tv.tv_usec / 1_000_000;
        local_ts.tv_nsec = (tv.tv_usec % 1_000_000) * 1_000;
        (&raw mut local_ts) as usize
    };
    // SAFETY: forwarded to `pselect6(2)`.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::PSELECT6,
            nfds as usize,
            readfds as usize,
            writefds as usize,
            errorfds as usize,
            ts_ptr,
            0,
        )
    };
    if !timeout.is_null() {
        // SAFETY: `timeout` is writable; Linux updates remaining time in `timeout`.
        unsafe {
            (*timeout).tv_sec = local_ts.tv_sec;
            (*timeout).tv_usec = local_ts.tv_nsec / 1_000;
        }
    }
    crate::ret_c_int(raw)
}

c_function_alias! {
    "__select" => select,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unistd::{close, pipe, write};

    #[test]
    fn select_reports_ready_pipe_reader() {
        let mut fds = [0 as c_int; 2];
        // SAFETY: `fds` has space for 2 descriptors.
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: pipe write end is valid.
        assert_eq!(unsafe { write(fds[1], c"x".as_ptr().cast(), 1) }, 1);

        let mut rfds = fd_set::default();
        // SAFETY: `rfds` is valid.
        unsafe {
            FD_ZERO(&mut rfds);
            FD_SET(fds[0], &mut rfds);
            let mut tv = timeval {
                tv_sec: 0,
                tv_usec: 100_000,
            };
            let n = select(
                fds[0] + 1,
                &mut rfds,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut tv,
            );
            assert_eq!(n, 1);
            assert_ne!(FD_ISSET(fds[0], &rfds), 0);
            assert_eq!(close(fds[0]), 0);
            assert_eq!(close(fds[1]), 0);
        }
    }
}
