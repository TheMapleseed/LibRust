//! Scheduling controls and CPU affinity (`<sched.h>`).

use core::ffi::{c_int, c_uint, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicI32, Ordering};

use pure_syscall::{nr, syscall0, syscall1, syscall2, syscall3, syscall4};
pub use purelibc_core::pthread::{
    SCHED_BATCH, SCHED_FIFO, SCHED_IDLE, SCHED_OTHER, SCHED_RR, cpu_set_t, sched_param,
};

use crate::errno::{EFAULT, EINVAL, ENOSYS, get_errno, set_errno};
use crate::types::{pid_t, size_t, timespec};

/// Kernel `struct clone_args` (`CLONE_ARGS_SIZE_VER2`, 88 bytes, 8-byte aligned).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct clone_args {
    /// Flags bit mask.
    pub flags: u64,
    /// Where to store PID file descriptor (`pid_t *`).
    pub pidfd: u64,
    /// Where to store child TID in the child's memory (`pid_t *`).
    pub child_tid: u64,
    /// Where to store child TID in the parent's memory (`pid_t *`).
    pub parent_tid: u64,
    /// Signal delivered to the parent on child termination.
    pub exit_signal: u64,
    /// Lowest address of the child's stack.
    pub stack: u64,
    /// Size of the child's stack in bytes.
    pub stack_size: u64,
    /// Location of new TLS.
    pub tls: u64,
    /// Pointer to a `pid_t` array (Linux 5.5+).
    pub set_tid: u64,
    /// Number of elements in `set_tid` (Linux 5.5+).
    pub set_tid_size: u64,
    /// File descriptor for the target cgroup (Linux 5.7+).
    pub cgroup: u64,
}

const _: () = assert!(core::mem::size_of::<clone_args>() == 88);
const _: () = assert!(core::mem::align_of::<clone_args>() == 8);

/// Sticky latch: `1` = try `clone3`, `0` = known-unsupported (`ENOSYS`).
static CLONE3_SUPPORTED: AtomicI32 = AtomicI32::new(1);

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

/// `clone3(2)` wrapper that starts `func(arg)` on the stack described by `cl_args`.
///
/// Returns the child's tid, or `-1` with `errno` set. Unlike [`__clone_internal`],
/// this does not fall back to `clone(2)` and does not adjust stack alignment.
///
/// # Safety
///
/// `cl_args` must point to `size` readable bytes of a kernel [`clone_args`] whose
/// stack stays valid for the child; `func` must be non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __clone3(
    cl_args: *mut clone_args,
    size: size_t,
    func: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    arg: *mut c_void,
) -> c_int {
    let Some(func) = func else {
        set_errno(EINVAL);
        return -1;
    };
    if cl_args.is_null() || size < core::mem::size_of::<clone_args>() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller owns `cl_args`/`size` and a valid child entry.
    crate::ret_c_int(unsafe {
        purelibc_arch::thread::purelibc_clone3_fn(cl_args.cast(), size, func, arg)
    })
}

/// Sticky `clone3` attempt used by [`__clone_internal`].
///
/// # Safety
///
/// Same contract as [`__clone3`].
unsafe fn clone3_internal(
    cl_args: *mut clone_args,
    func: unsafe extern "C" fn(*mut c_void) -> c_int,
    arg: *mut c_void,
) -> c_int {
    if CLONE3_SUPPORTED.load(Ordering::Relaxed) == 0 {
        set_errno(ENOSYS);
        return -1;
    }
    // SAFETY: forwarded under `__clone3`'s contract.
    let ret = unsafe { __clone3(cl_args, core::mem::size_of::<clone_args>(), Some(func), arg) };
    if ret != -1 || get_errno() != ENOSYS {
        return ret;
    }
    CLONE3_SUPPORTED.store(0, Ordering::Relaxed);
    -1
}

/// Maps [`clone_args`] onto the classic [`clone`] ABI (stack grows down).
///
/// # Safety
///
/// `cl_args` must be non-null and readable; `func` must be non-null; pointer
/// fields must satisfy `clone(2)` for the requested flags.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __clone_internal_fallback(
    cl_args: *mut clone_args,
    func: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    arg: *mut c_void,
) -> c_int {
    let Some(func) = func else {
        set_errno(EINVAL);
        return -1;
    };
    if cl_args.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `cl_args` is a valid clone_args per the caller contract.
    let args = unsafe { &*cl_args };
    let flags = (args.flags | args.exit_signal) as c_int;
    // Linux stacks grow down: classic `clone` wants the high end of the region.
    let stack = (args.stack as usize).wrapping_add(args.stack_size as usize) as *mut c_void;
    // SAFETY: pointers come from kernel-facing clone_args fields.
    unsafe {
        clone(
            Some(func),
            stack,
            flags,
            arg,
            args.parent_tid as *mut pid_t,
            args.tls as *mut c_void,
            args.child_tid as *mut pid_t,
        )
    }
}

/// Internal `clone`/`clone3` wrapper used by glibc in-tree tests.
///
/// Tries `clone3` first; on `ENOSYS`, restores the prior errno and falls back
/// to classic `clone` with a high-end stack pointer.
///
/// # Safety
///
/// Same contract as [`__clone_internal_fallback`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __clone_internal(
    cl_args: *mut clone_args,
    func: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    arg: *mut c_void,
) -> c_int {
    let Some(func) = func else {
        set_errno(EINVAL);
        return -1;
    };
    if cl_args.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let saved = get_errno();
    // SAFETY: null checks above; `cl_args`/`func` meet `__clone3`'s contract.
    let ret = unsafe { clone3_internal(cl_args, func, arg) };
    if ret != -1 || get_errno() != ENOSYS {
        return ret;
    }
    set_errno(saved);
    // SAFETY: same validated arguments as above.
    unsafe { __clone_internal_fallback(cl_args, Some(func), arg) }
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
