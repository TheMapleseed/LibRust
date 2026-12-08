//! Scheduling controls and CPU affinity (`<sched.h>`).

use core::ffi::{c_int, c_uint, c_void};
use core::ptr::null_mut;

use pure_syscall::{nr, syscall0, syscall1, syscall2, syscall3, syscall4};
pub use purelibc_core::pthread::{
    SCHED_BATCH, SCHED_FIFO, SCHED_IDLE, SCHED_OTHER, SCHED_RR, cpu_set_t, sched_param,
};

use crate::errno::EFAULT;
use crate::types::{pid_t, size_t, timespec};

/// Counts the CPUs set in the `setsize`-byte mask `setp` (`CPU_COUNT`).
///
/// # Safety
///
/// `setp` must be readable for `setsize` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_cpucount(setsize: size_t, setp: *const cpu_set_t) -> c_int {
    if setp.is_null() {
        return 0;
    }
    // SAFETY: `setp` is readable for `setsize` bytes per the caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(setp.cast::<u8>(), setsize) };
    bytes.iter().map(|b| b.count_ones() as c_int).sum()
}

/// Allocates a CPU set able to hold `count` CPUs (`CPU_ALLOC`); null on failure.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __sched_cpualloc(count: size_t) -> *mut cpu_set_t {
    const MASK_BITS: size_t = 8 * core::mem::size_of::<core::ffi::c_ulong>();
    let Some(words) = count.checked_add(MASK_BITS - 1).map(|n| n / MASK_BITS) else {
        crate::errno::set_errno(crate::errno::ENOMEM);
        return null_mut();
    };
    let bytes = words.saturating_mul(core::mem::size_of::<core::ffi::c_ulong>());
    // SAFETY: plain allocation through the linker-resolved (interposable) allocator.
    unsafe { crate::interpose::malloc(bytes) }.cast()
}

/// Releases a set obtained from [`__sched_cpualloc`] (`CPU_FREE`).
///
/// # Safety
///
/// `set` must be null or come from `__sched_cpualloc` and not be used afterwards.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_cpufree(set: *mut cpu_set_t) {
    // SAFETY: per the caller contract.
    unsafe { crate::interpose::free(set.cast()) };
}

/// Creates a child that runs `func(arg)` on `child_stack` (`clone(2)` wrapper, GNU).
///
/// `child_stack` is the high end of the child's stack. The trailing `parent_tid`, `tls`
/// and `child_tid` arguments of the C prototype are read only when the matching `flags`
/// (`CLONE_PARENT_SETTID`, `CLONE_SETTLS`, `CLONE_CHILD_*`) ask for them. Returns the
/// child's thread id, or `-1` with `errno` set (`EINVAL` for a null function or stack).
///
/// # Safety
///
/// `child_stack` must stay valid and writable for the child, and the pointer arguments
/// must satisfy `clone(2)` for the given `flags`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clone(
    func: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    child_stack: *mut c_void,
    flags: c_int,
    arg: *mut c_void,
    parent_tid: *mut pid_t,
    tls: *mut c_void,
    child_tid: *mut pid_t,
) -> c_int {
    let Some(func) = func else {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    };
    // SAFETY: forwarded under this function's contract; the child never returns here.
    crate::ret_c_int(unsafe {
        purelibc_arch::thread::purelibc_clone_fn(
            func,
            child_stack,
            flags,
            arg,
            parent_tid,
            tls,
            child_tid,
        )
    })
}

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

/// Stores the CPU and NUMA node the caller is running on (`getcpu(2)`);
/// either pointer may be null.
///
/// # Safety
///
/// `cpu` and `node` must each be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getcpu(cpu: *mut c_uint, node: *mut c_uint) -> c_int {
    // SAFETY: the kernel writes only through non-null pointers and reports
    // `EFAULT` for bad ones; the third (cache) argument is unused.
    crate::ret_c_int(unsafe { syscall3(nr::GETCPU, cpu as usize, node as usize, 0) })
}

/// Extended scheduling attributes (`struct sched_attr`, `SCHED_ATTR_SIZE_VER1`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct sched_attr {
    /// Size of the structure as understood by the caller.
    pub size: u32,
    /// Scheduling policy.
    pub sched_policy: u32,
    /// `SCHED_FLAG_*` bits.
    pub sched_flags: u64,
    /// Nice value (`SCHED_OTHER`, `SCHED_BATCH`).
    pub sched_nice: i32,
    /// Static priority (`SCHED_FIFO`, `SCHED_RR`).
    pub sched_priority: u32,
    /// `SCHED_DEADLINE` runtime (ns).
    pub sched_runtime: u64,
    /// `SCHED_DEADLINE` deadline (ns).
    pub sched_deadline: u64,
    /// `SCHED_DEADLINE` period (ns).
    pub sched_period: u64,
    /// Utilization clamp minimum.
    pub sched_util_min: u32,
    /// Utilization clamp maximum.
    pub sched_util_max: u32,
}

const _: () = assert!(core::mem::size_of::<sched_attr>() == 56);

/// Sets the scheduling policy and attributes of thread `tid` (`sched_setattr(2)`).
///
/// # Safety
///
/// `attr` must point to a readable `struct sched_attr` of `attr->size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_setattr(tid: pid_t, attr: *mut sched_attr, flags: c_uint) -> c_int {
    // SAFETY: kernel validates the sized attribute structure.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::SCHED_SETATTR,
            tid as usize,
            attr as usize,
            flags as usize,
        )
    })
}

/// Reads the scheduling policy and attributes of thread `tid` (`sched_getattr(2)`).
///
/// # Safety
///
/// `attr` must point to `size` writable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sched_getattr(
    tid: pid_t,
    attr: *mut sched_attr,
    size: c_uint,
    flags: c_uint,
) -> c_int {
    // SAFETY: kernel writes at most `size` bytes to `attr`.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::SCHED_GETATTR,
            tid as usize,
            attr as usize,
            size as usize,
            flags as usize,
        )
    })
}

c_function_alias! {
    "__clone" => clone,
    "__sched_get_priority_max" => sched_get_priority_max,
    "__sched_get_priority_min" => sched_get_priority_min,
    "__sched_getparam" => sched_getparam,
    "__sched_getscheduler" => sched_getscheduler,
    "__sched_setscheduler" => sched_setscheduler,
    "__sched_yield" => sched_yield,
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
