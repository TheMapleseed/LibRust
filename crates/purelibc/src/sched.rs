//! Scheduling controls and CPU affinity (`<sched.h>`).

use core::ffi::c_int;
use core::ptr::null_mut;

use pure_syscall::{nr, syscall0, syscall1, syscall2, syscall3};
pub use purelibc_core::pthread::{
    SCHED_BATCH, SCHED_FIFO, SCHED_IDLE, SCHED_OTHER, SCHED_RR, cpu_set_t, sched_param,
};

use crate::errno::EFAULT;
use crate::types::{pid_t, size_t, timespec};

/// Yields the processor voluntarily to another runnable thread (`sched_yield(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sched_yield() -> c_int {
    // SAFETY: `sched_yield` takes no arguments.
    crate::ret_c_int(unsafe { syscall0(nr::SCHED_YIELD) })
}

/// Returns the minimum static priority for `policy` (`sched_get_priority_min(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sched_get_priority_min(policy: c_int) -> c_int {
    // SAFETY: `sched_get_priority_min` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SCHED_GET_PRIORITY_MIN, policy as usize) })
}

/// Returns the maximum static priority for `policy` (`sched_get_priority_max(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sched_get_priority_max(policy: c_int) -> c_int {
    // SAFETY: `sched_get_priority_max` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SCHED_GET_PRIORITY_MAX, policy as usize) })
}

/// Returns the scheduling policy for `pid` (`0` for calling thread).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sched_getscheduler(pid: pid_t) -> c_int {
    // SAFETY: `sched_getscheduler` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SCHED_GETSCHEDULER, pid as usize) })
}

/// Sets scheduling policy and parameters for `pid`.
///
/// # Safety
///
/// `param` must point to a readable `sched_param`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_setscheduler(
    pid: pid_t,
    policy: c_int,
    param: *const sched_param,
) -> c_int {
    if param.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel reads `sched_param` from `param`.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::SCHED_SETSCHEDULER,
            pid as usize,
            policy as usize,
            param as usize,
        )
    })
}

/// Retrieves scheduling parameters for `pid` (`sched_getparam(2)`).
///
/// # Safety
///
/// `param` must point to a writable `sched_param`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_getparam(pid: pid_t, param: *mut sched_param) -> c_int {
    if param.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel writes `sched_param` into `param`.
    crate::ret_c_int(unsafe { syscall2(nr::SCHED_GETPARAM, pid as usize, param as usize) })
}

/// Sets scheduling parameters for `pid` (`sched_setparam(2)`).
///
/// # Safety
///
/// `param` must point to a readable `sched_param`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_setparam(pid: pid_t, param: *const sched_param) -> c_int {
    if param.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel reads `sched_param` from `param`.
    crate::ret_c_int(unsafe { syscall2(nr::SCHED_SETPARAM, pid as usize, param as usize) })
}

/// Retrieves the SCHED_RR time quantum for `pid` (`sched_rr_get_interval(2)`).
///
/// # Safety
///
/// `interval` must point to a writable `struct timespec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_rr_get_interval(pid: pid_t, interval: *mut timespec) -> c_int {
    if interval.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel writes `timespec` into `interval`.
    crate::ret_c_int(unsafe {
        syscall2(nr::SCHED_RR_GET_INTERVAL, pid as usize, interval as usize)
    })
}

/// Retrieves the CPU affinity mask for `pid` (`0` for calling thread).
///
/// # Safety
///
/// `mask` must be valid for writes of `cpusetsize` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_getaffinity(
    pid: pid_t,
    cpusetsize: size_t,
    mask: *mut cpu_set_t,
) -> c_int {
    if mask.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel writes at most `cpusetsize` bytes into `mask`.
    let raw = unsafe {
        syscall3(
            nr::SCHED_GETAFFINITY,
            pid as usize,
            cpusetsize,
            mask as usize,
        )
    };
    if raw < 0 { crate::ret_c_int(raw) } else { 0 }
}

/// Sets the CPU affinity mask for `pid` (`0` for calling thread).
///
/// # Safety
///
/// `mask` must point to `cpusetsize` readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_setaffinity(
    pid: pid_t,
    cpusetsize: size_t,
    mask: *const cpu_set_t,
) -> c_int {
    if mask.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel reads `cpusetsize` bytes from `mask`.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::SCHED_SETAFFINITY,
            pid as usize,
            cpusetsize,
            mask as usize,
        )
    })
}

/// Returns the CPU number on which the calling thread is currently executing.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sched_getcpu() -> c_int {
    let mut cpu: u32 = 0;
    // SAFETY: `cpu` is a valid `u32`; node and tcache pointers are null per Linux `getcpu(2)`.
    let raw = unsafe {
        syscall3(
            nr::GETCPU,
            (&raw mut cpu) as usize,
            null_mut::<u32>() as usize,
            0,
        )
    };
    if raw < 0 {
        crate::ret_c_int(raw)
    } else {
        cpu as c_int
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sched_yield_and_getaffinity_succeed() {
        assert_eq!(sched_yield(), 0);
        let mut set = cpu_set_t::default();
        let size = core::mem::size_of::<cpu_set_t>();
        // SAFETY: `set` is valid for writes of `size` bytes.
        let rc = unsafe { sched_getaffinity(0, size, &mut set) };
        assert_eq!(rc, 0);
        assert!(set.__bits.iter().any(|&w| w != 0));
    }
}
