//! Process resource limits and usage (`<sys/resource.h>`).

use core::ffi::{c_int, c_long};

use pure_syscall::{decode, nr, syscall2, syscall3, syscall4};

use crate::errno::set_errno;
use crate::types::{id_t, pid_t, rlim_t, rlimit, rusage};

/// Unlimited resource value.
pub const RLIM_INFINITY: rlim_t = u64::MAX;
/// Saved soft limit sentinel (`RLIM_SAVED_MAX`).
pub const RLIM_SAVED_MAX: rlim_t = RLIM_INFINITY;
/// Saved hard limit sentinel (`RLIM_SAVED_CUR`).
pub const RLIM_SAVED_CUR: rlim_t = RLIM_INFINITY;

/// Process scheduling priority target (`PRIO_PROCESS`).
pub const PRIO_PROCESS: c_int = 0;
/// Process group scheduling priority target (`PRIO_PGRP`).
pub const PRIO_PGRP: c_int = 1;
/// User scheduling priority target (`PRIO_USER`).
pub const PRIO_USER: c_int = 2;

/// CPU time limit (seconds).
pub const RLIMIT_CPU: c_int = 0;
/// Maximum file size.
pub const RLIMIT_FSIZE: c_int = 1;
/// Maximum data segment size.
pub const RLIMIT_DATA: c_int = 2;
/// Maximum stack size.
pub const RLIMIT_STACK: c_int = 3;
/// Maximum core file size.
pub const RLIMIT_CORE: c_int = 4;
/// Maximum resident set size.
pub const RLIMIT_RSS: c_int = 5;
/// Maximum processes.
pub const RLIMIT_NPROC: c_int = 6;
/// Maximum open file descriptors.
pub const RLIMIT_NOFILE: c_int = 7;
/// Maximum locked memory.
pub const RLIMIT_MEMLOCK: c_int = 8;
/// Maximum address space.
pub const RLIMIT_AS: c_int = 9;

/// Calling process usage (`getrusage`).
pub const RUSAGE_SELF: c_int = 0;
/// Terminated waited-for children (`getrusage`).
pub const RUSAGE_CHILDREN: c_int = -1;
/// Calling thread (`getrusage`).
pub const RUSAGE_THREAD: c_int = 1;

/// Gets and/or sets resource limits for `pid` (`0` for calling process).
///
/// # Safety
///
/// `new_limit`, if non-null, must point to a readable `rlimit`. `old_limit`, if
/// non-null, must point to a writable `rlimit`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn prlimit(
    pid: pid_t,
    resource: c_int,
    new_limit: *const rlimit,
    old_limit: *mut rlimit,
) -> c_int {
    // Rosetta / VirtualApple traps inside `prlimit(RLIMIT_DATA, 0)` itself (and on
    // the next anonymous RW mmap). Emulate a successful zero soft-limit locally
    // so libc-test OOM probes never reach that host bug. Real kernels keep the
    // syscall path.
    if resource == RLIMIT_DATA && !new_limit.is_null() {
        purelibc_alloc::ensure_anon_mmap_budget_policy();
        // SAFETY: `new_limit` is non-null per the branch above.
        let cur = unsafe { (*new_limit).rlim_cur };
        // Soft-emulate for the calling process (`pid == 0` or self).
        let self_pid = crate::unistd::getpid();
        if cur == 0
            && purelibc_core::mman::anon_mmap_budget_enabled()
            && (pid == 0 || pid == self_pid)
        {
            if !old_limit.is_null() {
                // SAFETY: `old_limit` is non-null; report the previous soft view.
                unsafe {
                    (*old_limit).rlim_cur = if purelibc_core::mman::data_limit_exhausted() {
                        0
                    } else {
                        RLIM_INFINITY
                    };
                    (*old_limit).rlim_max = RLIM_INFINITY;
                }
            }
            purelibc_alloc::notify_rlimit_data_pair(0, RLIM_INFINITY);
            return 0;
        }
    }

    // SAFETY: kernel checks both pointers and handles null values cleanly.
    let raw = unsafe {
        syscall4(
            nr::PRLIMIT64,
            pid as usize,
            resource as usize,
            new_limit as usize,
            old_limit as usize,
        )
    };
    let rc = crate::ret_c_int(raw);
    if rc == 0 && !new_limit.is_null() && resource == RLIMIT_DATA {
        // SAFETY: `new_limit` is non-null and was accepted by the kernel.
        let lim = unsafe { &*new_limit };
        // Notify the allocator in-process so OOM probes that zero `RLIMIT_DATA`
        // fail soft before Rosetta traps on anonymous mmap.
        purelibc_alloc::notify_rlimit_data_pair(lim.rlim_cur, lim.rlim_max);
    }
    rc
}

/// Retrieves resource limit `resource` into `rlim`.
///
/// # Safety
///
/// `rlim` must point to a writable `rlimit`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getrlimit(resource: c_int, rlim: *mut rlimit) -> c_int {
    if rlim.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    // Reflect the soft-zero `RLIMIT_DATA` view used on Rosetta (see `prlimit`).
    if resource == RLIMIT_DATA && purelibc_core::mman::data_limit_exhausted() {
        // SAFETY: `rlim` is non-null and writable per caller's contract.
        unsafe {
            (*rlim).rlim_cur = 0;
            (*rlim).rlim_max = purelibc_alloc::cached_rlimit_data_max();
        }
        return 0;
    }
    // SAFETY: `rlim` is non-null and writable per caller's contract.
    unsafe { prlimit(0, resource, core::ptr::null(), rlim) }
}

/// 64-bit alias (`getrlimit64`).
///
/// # Safety
///
/// See [`getrlimit`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getrlimit64(resource: c_int, rlim: *mut rlimit) -> c_int {
    // SAFETY: forwarded to `getrlimit`.
    unsafe { getrlimit(resource, rlim) }
}

/// Sets resource limit `resource` from `rlim`.
///
/// # Safety
///
/// `rlim` must point to a readable `rlimit`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setrlimit(resource: c_int, rlim: *const rlimit) -> c_int {
    if rlim.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    // SAFETY: `rlim` is non-null and readable per caller's contract.
    unsafe { prlimit(0, resource, rlim, core::ptr::null_mut()) }
}

/// 64-bit alias (`setrlimit64`).
///
/// # Safety
///
/// See [`setrlimit`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setrlimit64(resource: c_int, rlim: *const rlimit) -> c_int {
    // SAFETY: forwarded to `setrlimit`.
    unsafe { setrlimit(resource, rlim) }
}

/// Retrieves resource usage statistics into `usage`.
///
/// # Safety
///
/// `usage` must point to a writable `rusage`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getrusage(who: c_int, usage: *mut rusage) -> c_int {
    if usage.is_null() {
        crate::errno::set_errno(crate::errno::EFAULT);
        return -1;
    }
    // SAFETY: `usage` is non-null and writable per caller's contract.
    let raw = unsafe { syscall2(nr::GETRUSAGE, who as isize as usize, usage as usize) };
    crate::ret_c_int(raw)
}

/// Returns scheduling priority for process, process group, or user (`getpriority(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpriority(which: c_int, who: id_t) -> c_int {
    // SAFETY: `getpriority(2)` takes no pointer arguments; Linux encodes `20 - nice`.
    let raw = unsafe { syscall2(nr::GETPRIORITY, which as usize, who as usize) };
    match decode(raw) {
        Ok(val) => 20 - (val as c_int),
        Err(err) => {
            set_errno(err.0);
            -1
        }
    }
}

/// Sets scheduling priority for process, process group, or user (`setpriority(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setpriority(which: c_int, who: id_t, prio: c_int) -> c_int {
    // SAFETY: `setpriority(2)` takes no pointer arguments.
    let raw = unsafe {
        syscall3(
            nr::SETPRIORITY,
            which as usize,
            who as usize,
            prio as isize as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// `<ulimit.h>`: get the file size limit in 512-byte blocks.
pub const UL_GETFSIZE: c_int = 1;
/// `<ulimit.h>`: set the file size limit in 512-byte blocks.
pub const UL_SETFSIZE: c_int = 2;
/// glibc's `__UL_GETOPENMAX`: the maximum number of open files.
pub const UL_GETOPENMAX: c_int = 4;

/// Obsolete System V `ulimit`, implemented on `RLIMIT_FSIZE` exactly as
/// glibc does; `UL_SETFSIZE` takes the new limit as a `long` argument.
///
/// # Safety
///
/// For `UL_SETFSIZE` the caller must pass a `long` after `cmd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ulimit(cmd: c_int, mut ap: ...) -> c_long {
    let mut limit = rlimit::default();
    match cmd {
        UL_GETFSIZE => {
            // SAFETY: `limit` is a writable local.
            if unsafe { getrlimit(RLIMIT_FSIZE, &mut limit) } != 0 {
                return -1;
            }
            if limit.rlim_cur == RLIM_INFINITY {
                c_long::MAX
            } else {
                (limit.rlim_cur / 512) as c_long
            }
        }
        UL_SETFSIZE => {
            // SAFETY: the caller passes a `long` for `UL_SETFSIZE`.
            let newlimit = unsafe { ap.next_arg::<c_long>() };
            let newlen = if newlimit as rlim_t > RLIM_INFINITY / 512 {
                limit.rlim_cur = RLIM_INFINITY;
                c_long::MAX
            } else {
                limit.rlim_cur = (newlimit as rlim_t) * 512;
                newlimit
            };
            limit.rlim_max = limit.rlim_cur;
            // SAFETY: `limit` is a readable local.
            if unsafe { setrlimit(RLIMIT_FSIZE, &limit) } == -1 {
                -1
            } else {
                newlen
            }
        }
        UL_GETOPENMAX => crate::unistd::sysconf(crate::unistd::_SC_OPEN_MAX),
        _ => {
            set_errno(crate::errno::EINVAL);
            -1
        }
    }
}

/// First `enum __vlimit_resource` value backed by an rlimit (`LIM_CPU`).
const LIM_CPU: c_int = 1;
/// Last `enum __vlimit_resource` value backed by an rlimit (`LIM_MAXRSS`).
const LIM_MAXRSS: c_int = 6;

/// Sets the soft limit of a BSD `LIM_*` resource to `value` (`vlimit(3)`).
///
/// Each `LIM_*` code is one more than the matching `RLIMIT_*` code;
/// `LIM_NORAISE` and unknown codes fail with `EINVAL`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn vlimit(resource: c_int, value: c_int) -> c_int {
    if !(LIM_CPU..=LIM_MAXRSS).contains(&resource) {
        set_errno(crate::errno::EINVAL);
        return -1;
    }
    let rlimit_res = resource - 1;
    let mut lims = rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lims` is a writable `rlimit`.
    if unsafe { getrlimit(rlimit_res, &raw mut lims) } < 0 {
        return -1;
    }
    lims.rlim_cur = i64::from(value) as rlim_t;
    // SAFETY: `lims` is a readable `rlimit`.
    unsafe { setrlimit(rlimit_res, &raw const lims) }
}

/// BSD resource usage snapshot (`struct vtimes`); times are in 1/60 s.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct vtimes {
    /// User time.
    pub vm_utime: c_int,
    /// System time.
    pub vm_stime: c_int,
    /// Data and stack memory used (kilobyte-seconds).
    pub vm_idsrss: core::ffi::c_uint,
    /// Text memory used (kilobyte-seconds).
    pub vm_ixrss: core::ffi::c_uint,
    /// Maximum resident set size (kilobytes).
    pub vm_maxrss: c_int,
    /// Hard page faults.
    pub vm_majflt: c_int,
    /// Soft page faults.
    pub vm_minflt: c_int,
    /// Swap-outs.
    pub vm_nswap: c_int,
    /// File system input operations.
    pub vm_inblk: c_int,
    /// File system output operations.
    pub vm_oublk: c_int,
}

/// Units of `vtimes` time fields per second.
const VTIMES_UNITS_PER_SECOND: c_long = 60;

fn timeval_to_vtimes(tv: crate::types::timeval) -> c_int {
    (tv.tv_sec * VTIMES_UNITS_PER_SECOND + tv.tv_usec * VTIMES_UNITS_PER_SECOND / 1_000_000)
        as c_int
}

/// Fills `vt` (when non-null) from `getrusage(who)`. Like glibc, the text
/// size and maximum resident set fields are left untouched.
unsafe fn vtimes_one(vt: *mut vtimes, who: c_int) -> c_int {
    // SAFETY: the caller guarantees a non-null `vt` is writable.
    let Some(vt) = (unsafe { vt.as_mut() }) else {
        return 0;
    };
    let mut usage = rusage::default();
    // SAFETY: `usage` is a writable `rusage`.
    if unsafe { getrusage(who, &raw mut usage) } < 0 {
        return -1;
    }
    vt.vm_utime = timeval_to_vtimes(usage.ru_utime);
    vt.vm_stime = timeval_to_vtimes(usage.ru_stime);
    vt.vm_idsrss = (usage.ru_idrss + usage.ru_isrss) as core::ffi::c_uint;
    vt.vm_majflt = usage.ru_majflt as c_int;
    vt.vm_minflt = usage.ru_minflt as c_int;
    vt.vm_nswap = usage.ru_nswap as c_int;
    vt.vm_inblk = usage.ru_inblock as c_int;
    vt.vm_oublk = usage.ru_oublock as c_int;
    0
}

/// Reports BSD-style resource usage of the process into `current` and of its
/// terminated children into `child`; either may be null (`vtimes(3)`).
///
/// # Safety
///
/// Non-null pointers must be writable `struct vtimes`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vtimes(current: *mut vtimes, child: *mut vtimes) -> c_int {
    // SAFETY: forwarded under the caller's contract.
    let self_rc = unsafe { vtimes_one(current, RUSAGE_SELF) };
    if self_rc < 0 {
        return -1;
    }
    // SAFETY: forwarded under the caller's contract.
    let child_rc = unsafe { vtimes_one(child, RUSAGE_CHILDREN) };
    if child_rc < 0 {
        return -1;
    }
    0
}

c_function_alias! {
    "prlimit64" => prlimit,
}
