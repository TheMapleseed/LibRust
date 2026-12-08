//! Process waiting (`<sys/wait.h>`).

use core::ffi::{c_int, c_uint};

use pure_syscall::nr;

use crate::types::{id_t, pid_t, rusage, siginfo_t};

/// Do not block if no child has exited.
pub const WNOHANG: c_int = 1;
/// Report stopped children.
pub const WUNTRACED: c_int = 2;
/// Report continued children.
pub const WCONTINUED: c_int = 8;

/// `idtype_t`: wait on any child.
pub const P_ALL: c_uint = 0;
/// `idtype_t`: wait on a specific PID.
pub const P_PID: c_uint = 1;
/// `idtype_t`: wait on a process group.
pub const P_PGID: c_uint = 2;
/// `idtype_t`: wait on the process a pidfd refers to.
pub const P_PIDFD: c_uint = 3;

/// Wait for exited children (`waitid`).
pub const WEXITED: c_int = 4;
/// Report stopped children (`waitid`).
pub const WSTOPPED: c_int = 2;
/// Leave the child waitable (`waitid`).
pub const WNOWAIT: c_int = 0x0100_0000;
/// Wait only for the calling thread's own children (`__WNOTHREAD`).
pub const __WNOTHREAD: c_int = 0x2000_0000;
/// Wait for any child, whatever signal it reports its exit with (`__WALL`).
pub const __WALL: c_int = 0x4000_0000;
/// Wait only for children that report their exit with a signal other than
/// `SIGCHLD`, or none (`__WCLONE`).
pub const __WCLONE: c_int = 0x8000_0000_u32 as c_int;

/// Waits for a child process and optionally fills `rusage`.
///
/// # Safety
///
/// `wstatus` and `usage` must each be null or valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wait4(
    pid: pid_t,
    wstatus: *mut c_int,
    options: c_int,
    usage: *mut rusage,
) -> pid_t {
    // SAFETY: kernel checks `wstatus` and `usage` (returning `EFAULT` on bad addresses).
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::WAIT4,
            pid as isize as usize,
            wstatus as usize,
            options as usize,
            usage as usize,
            0,
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Waits for child `pid` (`-1` for any child).
///
/// # Safety
///
/// `wstatus` must be null or valid for writes of one `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn waitpid(pid: pid_t, wstatus: *mut c_int, options: c_int) -> pid_t {
    // SAFETY: forwarded to `wait4` with null `rusage`.
    unsafe { wait4(pid, wstatus, options, core::ptr::null_mut()) }
}

/// Waits for any child process.
///
/// # Safety
///
/// `wstatus` must be null or valid for writes of one `c_int`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wait(wstatus: *mut c_int) -> pid_t {
    // SAFETY: forwarded to `waitpid(-1, wstatus, 0)`.
    unsafe { waitpid(-1, wstatus, 0) }
}

/// General wait interface (`waitid(2)`).
///
/// # Safety
///
/// `infop` must be null or valid for writes of one `siginfo_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn waitid(
    idtype: c_uint,
    id: id_t,
    infop: *mut siginfo_t,
    options: c_int,
) -> c_int {
    // SAFETY: kernel validates `infop` and ignores null rusage pointer (5th arg = 0).
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::WAITID,
            idtype as usize,
            id as usize,
            infop as usize,
            options as usize,
            0,
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Returns `true` if `status` indicates normal termination (`WIFEXITED`).
#[inline]
#[allow(non_snake_case)]
pub const fn WIFEXITED(status: c_int) -> bool {
    (status & 0x7f) == 0
}

/// Returns the exit code from a normally terminated child (`WEXITSTATUS`).
#[inline]
#[allow(non_snake_case)]
pub const fn WEXITSTATUS(status: c_int) -> c_int {
    (status & 0xff00) >> 8
}

/// Returns `true` if `status` indicates termination by a signal (`WIFSIGNALED`).
#[inline]
#[allow(non_snake_case)]
pub const fn WIFSIGNALED(status: c_int) -> bool {
    ((status & 0x7f) + 1) as i8 >= 2
}

/// Returns the signal number that terminated the child (`WTERMSIG`).
#[inline]
#[allow(non_snake_case)]
pub const fn WTERMSIG(status: c_int) -> c_int {
    status & 0x7f
}

/// Returns `true` if the child dumped core (`WCOREDUMP`).
#[inline]
#[allow(non_snake_case)]
pub const fn WCOREDUMP(status: c_int) -> bool {
    (status & 0x80) != 0
}

/// Returns `true` if the child is currently stopped (`WIFSTOPPED`).
#[inline]
#[allow(non_snake_case)]
pub const fn WIFSTOPPED(status: c_int) -> bool {
    (status & 0xff) == 0x7f
}

/// Returns the signal number that stopped the child (`WSTOPSIG`).
#[inline]
#[allow(non_snake_case)]
pub const fn WSTOPSIG(status: c_int) -> c_int {
    WEXITSTATUS(status)
}

/// Returns `true` if the stopped child was resumed by `SIGCONT` (`WIFCONTINUED`).
#[inline]
#[allow(non_snake_case)]
pub const fn WIFCONTINUED(status: c_int) -> bool {
    status == 0xffff
}

/// BSD `wait3`: [`wait4`] for any child.
///
/// # Safety
///
/// `wstatus` and `usage` must each be null or valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wait3(wstatus: *mut c_int, options: c_int, usage: *mut rusage) -> pid_t {
    // SAFETY: forwarded under this function's contract.
    unsafe { wait4(-1, wstatus, options, usage) }
}

c_function_alias! {
    "__wait" => wait,
    "__waitpid" => waitpid,
}
