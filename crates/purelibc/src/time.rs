//! Time functions (`<time.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall6};

use crate::errno::EFAULT;
use crate::types::{clockid_t, timespec};

/// Wall-clock time, settable by the system administrator.
pub const CLOCK_REALTIME: clockid_t = 0;
/// Time since an unspecified starting point. It never goes backwards.
pub const CLOCK_MONOTONIC: clockid_t = 1;

/// Reads the clock `clk_id` into `tp`. Returns `0`, or `-1` with `errno` set.
///
/// # Safety
///
/// `tp` must be valid for writes of one `struct timespec`. A null pointer is
/// rejected with `EFAULT`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clock_gettime(clk_id: clockid_t, tp: *mut timespec) -> c_int {
    if tp.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `tp` is non-null and the caller guarantees it is writable for one
    // `timespec`, as documented above.
    let raw = unsafe { syscall6(nr::CLOCK_GETTIME, clk_id as usize, tp as usize, 0, 0, 0, 0) };
    crate::ret_c_int(raw)
}

/// Suspends the calling thread for the interval in `req`. If interrupted, stores the
/// remaining time in `rem` when it is non-null. Returns `0`, or `-1` with `errno` set
/// (`EINTR` when interrupted).
///
/// # Safety
///
/// `req` must be valid for reads of one `timespec`. `rem`, if non-null, must be valid
/// for writes of one `timespec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nanosleep(req: *const timespec, rem: *mut timespec) -> c_int {
    if req.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `req` is non-null and readable for one `timespec`; `rem` is either null
    // (the kernel accepts that) or writable, per the caller's contract.
    let raw = unsafe { syscall6(nr::NANOSLEEP, req as usize, rem as usize, 0, 0, 0, 0) };
    crate::ret_c_int(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realtime_clock_agrees_with_the_standard_library() {
        let mut now = timespec::default();
        // SAFETY: `now` is a live, writable `timespec`.
        let rc = unsafe { clock_gettime(CLOCK_REALTIME, &mut now) };
        assert_eq!(rc, 0);
        let std_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch");
        let diff = std_now.as_secs().abs_diff(now.tv_sec as u64);
        assert!(diff <= 5, "clock disagrees by {diff} s");
    }

    #[test]
    fn clock_gettime_rejects_a_null_pointer() {
        let _serial = crate::errno_test_guard();
        // SAFETY: a null pointer is rejected before any memory is touched.
        let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, core::ptr::null_mut()) };
        assert_eq!(rc, -1);
    }

    #[test]
    fn nanosleep_sleeps_for_the_requested_time() {
        let req = timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        let start = std::time::Instant::now();
        // SAFETY: `req` is a live `timespec`; `rem` may be null.
        let rc = unsafe { nanosleep(&req, core::ptr::null_mut()) };
        assert_eq!(rc, 0);
        assert!(start.elapsed() >= std::time::Duration::from_millis(1));
    }
}
