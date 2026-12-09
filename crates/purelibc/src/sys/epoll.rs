//! Event poll API (`<sys/epoll.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall1, syscall4, syscall6};
pub use purelibc_core::io_events::{
    EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLERR, EPOLLET, EPOLLEXCLUSIVE,
    EPOLLHUP, EPOLLIN, EPOLLMSG, EPOLLONESHOT, EPOLLOUT, EPOLLPRI, EPOLLRDBAND, EPOLLRDHUP,
    EPOLLRDNORM, EPOLLWAKEUP, EPOLLWRBAND, EPOLLWRNORM, epoll_data_t, epoll_event,
};

use crate::errno::{EINVAL, set_errno};
use crate::types::{sigset_t, timespec};

/// Opens a new epoll instance with `flags` (`EPOLL_CLOEXEC`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn epoll_create1(flags: c_int) -> c_int {
    // SAFETY: `epoll_create1` takes no pointers.
    crate::ret_c_int(unsafe { syscall1(nr::EPOLL_CREATE1, flags as usize) })
}

/// Opens a new epoll instance (`size > 0` required by POSIX/Linux wrapper).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn epoll_create(size: c_int) -> c_int {
    if size <= 0 {
        set_errno(EINVAL);
        return -1;
    }
    epoll_create1(0)
}

/// Controls target descriptor `fd` on epoll instance `epfd`.
///
/// # Safety
///
/// `event` must point to a readable `epoll_event` whenever `op` is `EPOLL_CTL_ADD` or
/// `EPOLL_CTL_MOD` (and may be null for `EPOLL_CTL_DEL`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn epoll_ctl(
    epfd: c_int,
    op: c_int,
    fd: c_int,
    event: *mut epoll_event,
) -> c_int {
    // SAFETY: kernel validates `epfd`, `op`, `fd`, and `event`.
    let raw = unsafe {
        syscall4(
            nr::EPOLL_CTL,
            epfd as usize,
            op as usize,
            fd as usize,
            event as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Waits for up to `maxevents` events on `epfd`, atomically applying optional `sigmask`.
///
/// # Safety
///
/// `events` must point to `maxevents` writable `epoll_event` entries; `sigmask` must be
/// null or readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn epoll_pwait(
    epfd: c_int,
    events: *mut epoll_event,
    maxevents: c_int,
    timeout: c_int,
    sigmask: *const sigset_t,
) -> c_int {
    // Strip libc-internal signals so a temporary mask cannot block `SIGSETXID`.
    let stripped = crate::signal::kernel_sigmask_stripped(sigmask);
    let mask_ptr = stripped
        .as_ref()
        .map_or(0, |m| core::ptr::from_ref(m) as usize);
    // SAFETY: matches Linux `epoll_pwait(2)` ABI (`sigsetsize = 8`).
    let raw = unsafe {
        syscall6(
            nr::EPOLL_PWAIT,
            epfd as usize,
            events as usize,
            maxevents as usize,
            timeout as usize,
            mask_ptr,
            core::mem::size_of::<u64>(),
        )
    };
    crate::ret_c_int(raw)
}

/// Waits for up to `maxevents` events on `epfd` up to `timeout` milliseconds.
///
/// # Safety
///
/// `events` must point to `maxevents` writable `epoll_event` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn epoll_wait(
    epfd: c_int,
    events: *mut epoll_event,
    maxevents: c_int,
    timeout: c_int,
) -> c_int {
    // SAFETY: `events` matches `epoll_pwait`.
    unsafe { epoll_pwait(epfd, events, maxevents, timeout, core::ptr::null()) }
}

/// Waits for events with nanosecond timeout (`epoll_pwait2(2)`).
///
/// # Safety
///
/// `events` must point to `maxevents` writable `epoll_event` entries; `timeout` and
/// `sigmask` must be null or readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn epoll_pwait2(
    epfd: c_int,
    events: *mut epoll_event,
    maxevents: c_int,
    timeout: *const timespec,
    sigmask: *const sigset_t,
) -> c_int {
    let stripped = crate::signal::kernel_sigmask_stripped(sigmask);
    let mask_ptr = stripped
        .as_ref()
        .map_or(0, |m| core::ptr::from_ref(m) as usize);
    // SAFETY: matches Linux `epoll_pwait2(2)` ABI (`sigsetsize = 8`).
    let raw = unsafe {
        syscall6(
            nr::EPOLL_PWAIT2,
            epfd as usize,
            events as usize,
            maxevents as usize,
            timeout as usize,
            mask_ptr,
            core::mem::size_of::<u64>(),
        )
    };
    crate::ret_c_int(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::eventfd::{EFD_CLOEXEC, eventfd, eventfd_read, eventfd_write};
    use crate::unistd::close;

    #[test]
    fn epoll_observes_eventfd_readiness() {
        let ep = epoll_create1(EPOLL_CLOEXEC);
        assert!(ep >= 0);
        let efd = eventfd(0, EFD_CLOEXEC);
        assert!(efd >= 0);

        let mut ev = epoll_event {
            events: EPOLLIN as u32,
            u64: 0x1234_5678,
        };
        // SAFETY: `ev` is valid on stack.
        assert_eq!(unsafe { epoll_ctl(ep, EPOLL_CTL_ADD, efd, &mut ev) }, 0);
        assert_eq!(eventfd_write(efd, 7), 0);

        let mut out = [epoll_event::default(); 4];
        // SAFETY: `out` holds 4 writable `epoll_event`s.
        let n = unsafe { epoll_wait(ep, out.as_mut_ptr(), 4, 100) };
        assert_eq!(n, 1);
        let got_events = out[0].events;
        let got_data = out[0].u64;
        assert_ne!(got_events & (EPOLLIN as u32), 0);
        assert_eq!(got_data, 0x1234_5678);

        let mut val = 0u64;
        // SAFETY: `val` is valid on stack.
        assert_eq!(unsafe { eventfd_read(efd, &mut val) }, 0);
        assert_eq!(val, 7);

        // SAFETY: descriptors were opened above.
        unsafe {
            assert_eq!(close(efd), 0);
            assert_eq!(close(ep), 0);
        }
    }
}
