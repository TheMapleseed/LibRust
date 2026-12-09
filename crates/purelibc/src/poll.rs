//! Synchronous I/O multiplexing (`<poll.h>`).

use core::ffi::c_int;

use pure_syscall::nr;
pub use purelibc_core::io_events::{
    POLLERR, POLLHUP, POLLIN, POLLMSG, POLLNVAL, POLLOUT, POLLPRI, POLLRDBAND, POLLRDHUP,
    POLLRDNORM, POLLWRBAND, POLLWRNORM, nfds_t, pollfd,
};

use crate::types::{sigset_t, timespec};

/// Waits for events on `nfds` file descriptors, optionally honoring `timeout` and `sigmask`.
///
/// # Safety
///
/// `fds` must point to `nfds` writable `pollfd` structs (when `nfds > 0`); `tmo_p` and
/// `sigmask` must each be null or point to valid structs.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ppoll(
    fds: *mut pollfd,
    nfds: nfds_t,
    tmo_p: *const timespec,
    sigmask: *const sigset_t,
) -> c_int {
    let mut local_ts = if tmo_p.is_null() {
        None
    } else {
        // SAFETY: `tmo_p` is non-null and readable; copy locally because Linux `ppoll`
        // may update the timeout struct in place.
        Some(unsafe { *tmo_p })
    };
    let ts_ptr = local_ts
        .as_mut()
        .map_or(0, |t| core::ptr::from_mut(t) as usize);
    // Strip libc-internal signals so a temporary mask cannot block `SIGSETXID`.
    let stripped = crate::signal::kernel_sigmask_stripped(sigmask);
    let mask_ptr = stripped
        .as_ref()
        .map_or(0, |m| core::ptr::from_ref(m) as usize);
    // SAFETY: pointers and lengths match the Linux `ppoll(2)` ABI (`sigsetsize = 8`).
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::PPOLL,
            fds as usize,
            nfds as usize,
            ts_ptr,
            mask_ptr,
            core::mem::size_of::<u64>(),
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Waits for events on `nfds` file descriptors up to `timeout` milliseconds.
///
/// # Safety
///
/// `fds` must point to `nfds` writable `pollfd` structs (when `nfds > 0`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn poll(fds: *mut pollfd, nfds: nfds_t, timeout: c_int) -> c_int {
    if timeout < 0 {
        // SAFETY: `fds` contract matches `ppoll`.
        return unsafe { ppoll(fds, nfds, core::ptr::null(), core::ptr::null()) };
    }
    let ts = timespec {
        tv_sec: i64::from(timeout / 1000),
        tv_nsec: i64::from(timeout % 1000) * 1_000_000,
    };
    // SAFETY: `ts` is on stack and `fds` matches `ppoll`.
    unsafe { ppoll(fds, nfds, &ts, core::ptr::null()) }
}

c_function_alias! {
    "__poll" => poll,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unistd::{close, pipe, write};

    #[test]
    fn poll_detects_readable_pipe_data() {
        let mut fds = [0 as c_int; 2];
        // SAFETY: `fds` has space for 2 `c_int` descriptors.
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        let msg = b"ping";
        // SAFETY: `msg` has 4 readable bytes.
        assert_eq!(unsafe { write(fds[1], msg.as_ptr().cast(), msg.len()) }, 4);

        let mut pfd = [pollfd {
            fd: fds[0],
            events: POLLIN,
            revents: 0,
        }];
        // SAFETY: `pfd` has length 1.
        let ready = unsafe { poll(pfd.as_mut_ptr(), 1, 100) };
        assert_eq!(ready, 1);
        assert_ne!(pfd[0].revents & POLLIN, 0);

        // SAFETY: descriptors were opened above.
        unsafe {
            assert_eq!(close(fds[0]), 0);
            assert_eq!(close(fds[1]), 0);
        }
    }
}
