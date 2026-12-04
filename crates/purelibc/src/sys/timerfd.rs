//! Kernel timer descriptors (`<sys/timerfd.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall2, syscall4};
pub use purelibc_core::io_events::{
    TFD_CLOEXEC, TFD_NONBLOCK, TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET,
};

use crate::types::{clockid_t, itimerspec};

/// Creates a new timer descriptor driven by `clockid` (`timerfd_create(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn timerfd_create(clockid: clockid_t, flags: c_int) -> c_int {
    // SAFETY: `timerfd_create` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::TIMERFD_CREATE, clockid as usize, flags as usize) })
}

/// Arms or disarms timer `fd` (`timerfd_settime(2)`).
///
/// # Safety
///
/// `new_value` must point to a readable `itimerspec`; `old_value` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timerfd_settime(
    fd: c_int,
    flags: c_int,
    new_value: *const itimerspec,
    old_value: *mut itimerspec,
) -> c_int {
    // SAFETY: kernel validates `fd`, `new_value`, and optional `old_value`.
    let raw = unsafe {
        syscall4(
            nr::TIMERFD_SETTIME,
            fd as usize,
            flags as usize,
            new_value as usize,
            old_value as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Queries the remaining expiration time of timer `fd` (`timerfd_gettime(2)`).
///
/// # Safety
///
/// `curr_value` must point to a writable `itimerspec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timerfd_gettime(fd: c_int, curr_value: *mut itimerspec) -> c_int {
    // SAFETY: kernel validates `fd` and `curr_value`.
    let raw = unsafe { syscall2(nr::TIMERFD_GETTIME, fd as usize, curr_value as usize) };
    crate::ret_c_int(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::CLOCK_MONOTONIC;
    use crate::types::timespec;
    use crate::unistd::{close, read};

    #[test]
    fn timerfd_fires_expiration_count() {
        let fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
        assert!(fd >= 0);
        let new_val = itimerspec {
            it_interval: timespec::default(),
            it_value: timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000,
            },
        };
        let mut cur = itimerspec::default();
        // SAFETY: `new_val` and `cur` are valid stack structs.
        unsafe {
            assert_eq!(timerfd_settime(fd, 0, &new_val, core::ptr::null_mut()), 0);
            assert_eq!(timerfd_gettime(fd, &mut cur), 0);
            let mut expirations = 0u64;
            assert_eq!(
                read(
                    fd,
                    (&raw mut expirations).cast(),
                    core::mem::size_of::<u64>()
                ),
                8
            );
            assert!(expirations >= 1);
            assert_eq!(close(fd), 0);
        }
    }
}
