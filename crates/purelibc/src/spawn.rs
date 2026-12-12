//! POSIX process spawning (`<spawn.h>`).
//!
//! As in glibc, the child is created with `clone3(CLONE_VM | CLONE_VFORK)` on
//! a private stack (plain `clone` where `clone3` is unavailable): the parent
//! stays suspended until the child execs or exits, and a child that fails
//! writes its error into the argument block both share. Because the child runs
//! in the parent's memory with the parent's thread pointer, it uses raw system
//! calls only: it never takes a library lock, claims an `errno` slot, runs a
//! signal handler, or signals the parent's threads.
//!
//! Emulators such as qemu-user and Rosetta run `CLONE_VM | CLONE_VFORK` as a
//! plain `fork`, which would lose the child's error. A one-time probe detects
//! that, and only then does the child report through a close-on-exec pipe
//! (as musl's does), kept clear of the descriptors the file actions use.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_long, c_short, c_uint, c_void};
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicI32, Ordering};

use pure_syscall::{decode, nr, syscall0, syscall1, syscall2, syscall3, syscall4, syscall5};
use purelibc_arch::thread::{purelibc_clone_fn, purelibc_clone3_fn};
pub use purelibc_core::io_events::{
    POSIX_SPAWN_CLOEXEC_DEFAULT, POSIX_SPAWN_RESETIDS, POSIX_SPAWN_SETCGROUP,
    POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSCHEDPARAM, POSIX_SPAWN_SETSCHEDULER, POSIX_SPAWN_SETSID,
    POSIX_SPAWN_SETSIGDEF, POSIX_SPAWN_SETSIGMASK, POSIX_SPAWN_USEVFORK,
    posix_spawn_file_actions_t, posix_spawnattr_t,
};
use purelibc_core::mman::{
    MAP_ANONYMOUS, MAP_PRIVATE, MAP_STACK, PROT_NONE, PROT_READ, PROT_WRITE,
};
use purelibc_core::pthread::{
    CLONE_CLEAR_SIGHAND, CLONE_INTO_CGROUP, CLONE_PIDFD, CLONE_VFORK, CLONE_VM,
    PTHREAD_CANCEL_DISABLE, sched_param,
};
use purelibc_core::signal::{INTERNAL_SIG_MASK, NSIG, SIG_SETMASK, mask_for_procmask};

use crate::errno::{
    E2BIG, EBADF, ECHILD, EINTR, EINVAL, EIO, ENOMEM, ENOSYS, ENOTSUP, get_errno, set_errno,
};
use crate::fcntl::{
    AT_FDCWD, F_DUPFD_CLOEXEC, F_GETFD, F_SETFD, FD_CLOEXEC, O_CLOEXEC, O_DIRECTORY, O_RDONLY,
};
use crate::malloc::{free, malloc, realloc};
use crate::signal::{
    SIG_BLOCK, SIG_DFL, SIG_IGN, SIGCHLD, SIGKILL, SIGSTOP, block_all_signals_raw, kernel_handler,
    set_kernel_handler, set_signal_mask_raw,
};
use crate::string::{memcpy, strlen};
use crate::sys::ioctl::TIOCSPGRP;
use crate::sys::resource::RLIMIT_NOFILE;
use crate::sys::wait::{__WALL, P_PID, P_PIDFD, WEXITED, WNOHANG};
use crate::types::{mode_t, pid_t, rlimit, sigset_t};

#[derive(Clone, Copy)]
enum SpawnAction {
    Close {
        fd: c_int,
    },
    Dup2 {
        fd: c_int,
        newfd: c_int,
    },
    Open {
        fd: c_int,
        path: *mut c_char,
        oflag: c_int,
        mode: mode_t,
    },
    Chdir {
        path: *mut c_char,
    },
    Fchdir {
        fd: c_int,
    },
    Closefrom {
        from: c_int,
    },
    Tcsetpgrp {
        fd: c_int,
    },
}

unsafe fn clone_cstr(src: *const c_char) -> *mut c_char {
    if src.is_null() {
        return null_mut();
    }
    // SAFETY: `src` is a readable NUL-terminated C string.
    let len = unsafe { strlen(src) } + 1;
    let dst = malloc(len).cast::<c_char>();
    if !dst.is_null() {
        // SAFETY: `src` and `dst` cover `len` non-overlapping bytes.
        unsafe { memcpy(dst.cast(), src.cast(), len) };
    }
    dst
}

unsafe fn push_action(fa: &mut posix_spawn_file_actions_t, action: SpawnAction) -> c_int {
    let used = fa.__used.max(0) as usize;
    let cap = fa.__allocated.max(0) as usize;
    if used >= cap {
        let new_cap = (cap * 2).max(8);
        let bytes = new_cap * core::mem::size_of::<SpawnAction>();
        // SAFETY: `fa.__actions` is null or allocated via `malloc`/`realloc`.
        let mem = unsafe { realloc(fa.__actions, bytes) };
        if mem.is_null() {
            return ENOMEM;
        }
        fa.__actions = mem;
        fa.__allocated = new_cap as c_int;
    }
    // SAFETY: `fa.__actions` has room for `used + 1` `SpawnAction` entries.
    unsafe { ptr::write(fa.__actions.cast::<SpawnAction>().add(used), action) };
    fa.__used = (used + 1) as c_int;
    0
}

/// glibc's `__spawn_valid_fd`: `fd` is non-negative and below `_SC_OPEN_MAX`
/// when that limit is set.
fn valid_fd(fd: c_int) -> bool {
    let max = crate::unistd::sysconf(crate::unistd::_SC_OPEN_MAX);
    fd >= 0 && (max < 0 || c_long::from(fd) < max)
}

/// The `posix_spawn_file_actions_t::__actions` entries in use.
///
/// # Safety
///
/// `fa` must be initialized by `posix_spawn_file_actions_init` and not be
/// modified while the slice is alive.
unsafe fn actions(fa: &posix_spawn_file_actions_t) -> &[SpawnAction] {
    let used = fa.__used.max(0) as usize;
    if used == 0 || fa.__actions.is_null() {
        return &[];
    }
    // SAFETY: entries `0..used` are initialized `SpawnAction` values.
    unsafe { core::slice::from_raw_parts(fa.__actions.cast::<SpawnAction>(), used) }
}

// ---------------------------------------------------------------------------
// Attributes
// ---------------------------------------------------------------------------

/// Initializes `attr` with default spawn attributes.
///
/// # Safety
///
/// `attr` must be valid for writes of one `posix_spawnattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_init(attr: *mut posix_spawnattr_t) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is writable.
    unsafe { ptr::write(attr, posix_spawnattr_t::default()) };
    0
}

/// Destroys spawn attributes `attr`.
///
/// # Safety
///
/// `attr` must point to an initialized `posix_spawnattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_destroy(attr: *mut posix_spawnattr_t) -> c_int {
    if attr.is_null() { EINVAL } else { 0 }
}

/// Sets option flags in `attr`.
///
/// # Safety
///
/// `attr` must point to an initialized `posix_spawnattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setflags(
    attr: *mut posix_spawnattr_t,
    flags: c_short,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    let allowed = POSIX_SPAWN_RESETIDS
        | POSIX_SPAWN_SETPGROUP
        | POSIX_SPAWN_SETSIGDEF
        | POSIX_SPAWN_SETSIGMASK
        | POSIX_SPAWN_SETSCHEDPARAM
        | POSIX_SPAWN_SETSCHEDULER
        | POSIX_SPAWN_SETSID
        | POSIX_SPAWN_USEVFORK
        | POSIX_SPAWN_SETCGROUP
        | POSIX_SPAWN_CLOEXEC_DEFAULT;
    if (flags & !allowed) != 0 {
        return EINVAL;
    }
    // SAFETY: `attr` is writable.
    unsafe { (*attr).__flags = flags };
    0
}

/// Retrieves option flags from `attr`.
///
/// # Safety
///
/// `attr` and `flags` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getflags(
    attr: *const posix_spawnattr_t,
    flags: *mut c_short,
) -> c_int {
    if attr.is_null() || flags.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    unsafe { *flags = (*attr).__flags };
    0
}

/// Sets target process group in `attr`.
///
/// # Safety
///
/// `attr` must point to an initialized `posix_spawnattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setpgroup(
    attr: *mut posix_spawnattr_t,
    pgroup: pid_t,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is writable.
    unsafe { (*attr).__pgrp = pgroup };
    0
}

/// Retrieves target process group from `attr`.
///
/// # Safety
///
/// `attr` and `pgroup` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getpgroup(
    attr: *const posix_spawnattr_t,
    pgroup: *mut pid_t,
) -> c_int {
    if attr.is_null() || pgroup.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are non-null and valid.
    unsafe { *pgroup = (*attr).__pgrp };
    0
}

/// Sets signals to reset to `SIG_DFL` in `attr`.
///
/// # Safety
///
/// `attr` and `sigdefault` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setsigdefault(
    attr: *mut posix_spawnattr_t,
    sigdefault: *const sigset_t,
) -> c_int {
    if attr.is_null() || sigdefault.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { (*attr).__sd = *sigdefault };
    0
}

/// Retrieves `sigdefault` from `attr`.
///
/// # Safety
///
/// `attr` and `sigdefault` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getsigdefault(
    attr: *const posix_spawnattr_t,
    sigdefault: *mut sigset_t,
) -> c_int {
    if attr.is_null() || sigdefault.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { *sigdefault = (*attr).__sd };
    0
}

/// Sets child signal mask in `attr`.
///
/// # Safety
///
/// `attr` and `sigmask` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setsigmask(
    attr: *mut posix_spawnattr_t,
    sigmask: *const sigset_t,
) -> c_int {
    if attr.is_null() || sigmask.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { (*attr).__ss = *sigmask };
    0
}

/// Retrieves child signal mask from `attr`.
///
/// # Safety
///
/// `attr` and `sigmask` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getsigmask(
    attr: *const posix_spawnattr_t,
    sigmask: *mut sigset_t,
) -> c_int {
    if attr.is_null() || sigmask.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { *sigmask = (*attr).__ss };
    0
}

/// Sets scheduler policy in `attr`.
///
/// # Safety
///
/// `attr` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setschedpolicy(
    attr: *mut posix_spawnattr_t,
    schedpolicy: c_int,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is writable.
    unsafe { (*attr).__policy = schedpolicy };
    0
}

/// Gets scheduler policy from `attr`.
///
/// # Safety
///
/// `attr` and `schedpolicy` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getschedpolicy(
    attr: *const posix_spawnattr_t,
    schedpolicy: *mut c_int,
) -> c_int {
    if attr.is_null() || schedpolicy.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { *schedpolicy = (*attr).__policy };
    0
}

/// Sets scheduler parameters in `attr`.
///
/// # Safety
///
/// `attr` and `schedparam` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setschedparam(
    attr: *mut posix_spawnattr_t,
    schedparam: *const sched_param,
) -> c_int {
    if attr.is_null() || schedparam.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { (*attr).__sp = *schedparam };
    0
}

/// Gets scheduler parameters from `attr`.
///
/// # Safety
///
/// `attr` and `schedparam` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getschedparam(
    attr: *const posix_spawnattr_t,
    schedparam: *mut sched_param,
) -> c_int {
    if attr.is_null() || schedparam.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { *schedparam = (*attr).__sp };
    0
}

/// Sets the cgroup descriptor `POSIX_SPAWN_SETCGROUP` starts the child in.
///
/// # Safety
///
/// `attr` must point to an initialized `posix_spawnattr_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_setcgroup_np(
    attr: *mut posix_spawnattr_t,
    cgroup: c_int,
) -> c_int {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: `attr` is writable.
    unsafe { (*attr).__cgroup = cgroup };
    0
}

/// Retrieves the cgroup descriptor stored in `attr`.
///
/// # Safety
///
/// `attr` and `cgroup` must be valid non-null pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnattr_getcgroup_np(
    attr: *const posix_spawnattr_t,
    cgroup: *mut c_int,
) -> c_int {
    if attr.is_null() || cgroup.is_null() {
        return EINVAL;
    }
    // SAFETY: both pointers are valid.
    unsafe { *cgroup = (*attr).__cgroup };
    0
}

// ---------------------------------------------------------------------------
// File actions
// ---------------------------------------------------------------------------

/// Initializes `file_actions` as an empty action list.
///
/// # Safety
///
/// `file_actions` must be valid for writes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_init(
    file_actions: *mut posix_spawn_file_actions_t,
) -> c_int {
    if file_actions.is_null() {
        return EINVAL;
    }
    // SAFETY: `file_actions` is writable.
    unsafe { ptr::write(file_actions, posix_spawn_file_actions_t::default()) };
    0
}

/// Destroys `file_actions` and frees internal memory.
///
/// # Safety
///
/// `file_actions` must point to an initialized `posix_spawn_file_actions_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_destroy(
    file_actions: *mut posix_spawn_file_actions_t,
) -> c_int {
    if file_actions.is_null() {
        return EINVAL;
    }
    // SAFETY: `file_actions` is initialized.
    let fa = unsafe { &mut *file_actions };
    // SAFETY: `fa` is initialized and not modified while the entries are read.
    for action in unsafe { actions(fa) } {
        match *action {
            SpawnAction::Open { path, .. } | SpawnAction::Chdir { path } => {
                if !path.is_null() {
                    // SAFETY: `path` was allocated via `clone_cstr`.
                    unsafe { free(path.cast()) };
                }
            }
            SpawnAction::Close { .. }
            | SpawnAction::Dup2 { .. }
            | SpawnAction::Fchdir { .. }
            | SpawnAction::Closefrom { .. }
            | SpawnAction::Tcsetpgrp { .. } => {}
        }
    }
    if !fa.__actions.is_null() {
        // SAFETY: `fa.__actions` was allocated via `realloc`.
        unsafe { free(fa.__actions) };
    }
    fa.__actions = null_mut();
    fa.__allocated = 0;
    fa.__used = 0;
    0
}

/// Queues closing `fd` in the spawned child.
///
/// # Safety
///
/// `file_actions` must be initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addclose(
    file_actions: *mut posix_spawn_file_actions_t,
    fd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return EINVAL;
    }
    if !valid_fd(fd) {
        return EBADF;
    }
    // SAFETY: `file_actions` is initialized and valid.
    unsafe { push_action(&mut *file_actions, SpawnAction::Close { fd }) }
}

/// Queues `dup2(fd, newfd)` in the spawned child; `fd == newfd` clears
/// `FD_CLOEXEC` instead (Austin Group issue 411).
///
/// # Safety
///
/// `file_actions` must be initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_adddup2(
    file_actions: *mut posix_spawn_file_actions_t,
    fd: c_int,
    newfd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return EINVAL;
    }
    if !valid_fd(fd) || !valid_fd(newfd) {
        return EBADF;
    }
    // SAFETY: `file_actions` is initialized and valid.
    unsafe { push_action(&mut *file_actions, SpawnAction::Dup2 { fd, newfd }) }
}

/// Queues opening `path` as descriptor `fd` in the spawned child.
///
/// # Safety
///
/// `file_actions` must be initialized; `path` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addopen(
    file_actions: *mut posix_spawn_file_actions_t,
    fd: c_int,
    path: *const c_char,
    oflag: c_int,
    mode: mode_t,
) -> c_int {
    if file_actions.is_null() || path.is_null() {
        return EINVAL;
    }
    if !valid_fd(fd) {
        return EBADF;
    }
    // SAFETY: `path` is NUL-terminated.
    let copy = unsafe { clone_cstr(path) };
    if copy.is_null() {
        return ENOMEM;
    }
    // SAFETY: `file_actions` is initialized.
    let rc = unsafe {
        push_action(
            &mut *file_actions,
            SpawnAction::Open {
                fd,
                path: copy,
                oflag,
                mode,
            },
        )
    };
    if rc != 0 {
        // SAFETY: `copy` was allocated via `clone_cstr`.
        unsafe { free(copy.cast()) };
    }
    rc
}

/// Queues `chdir(path)` in the spawned child (`posix_spawn_file_actions_addchdir`).
///
/// # Safety
///
/// `file_actions` must be initialized; `path` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addchdir_np(
    file_actions: *mut posix_spawn_file_actions_t,
    path: *const c_char,
) -> c_int {
    if file_actions.is_null() || path.is_null() {
        return EINVAL;
    }
    // SAFETY: `path` is NUL-terminated.
    let copy = unsafe { clone_cstr(path) };
    if copy.is_null() {
        return ENOMEM;
    }
    // SAFETY: `file_actions` is initialized.
    let rc = unsafe { push_action(&mut *file_actions, SpawnAction::Chdir { path: copy }) };
    if rc != 0 {
        // SAFETY: `copy` was allocated via `clone_cstr`.
        unsafe { free(copy.cast()) };
    }
    rc
}

/// Queues `fchdir(fd)` in the spawned child (`posix_spawn_file_actions_addfchdir`).
/// As in glibc, `fd` is checked only when the child runs the action.
///
/// # Safety
///
/// `file_actions` must be initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addfchdir_np(
    file_actions: *mut posix_spawn_file_actions_t,
    fd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return EINVAL;
    }
    // SAFETY: `file_actions` is initialized.
    unsafe { push_action(&mut *file_actions, SpawnAction::Fchdir { fd }) }
}

/// Queues closing every descriptor from `from` up in the spawned child.
///
/// # Safety
///
/// `file_actions` must be initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addclosefrom_np(
    file_actions: *mut posix_spawn_file_actions_t,
    from: c_int,
) -> c_int {
    if file_actions.is_null() {
        return EINVAL;
    }
    if !valid_fd(from) {
        return EBADF;
    }
    // SAFETY: `file_actions` is initialized.
    unsafe { push_action(&mut *file_actions, SpawnAction::Closefrom { from }) }
}

/// Queues making the child's process group the foreground group of the
/// terminal `tcfd` in the spawned child.
///
/// # Safety
///
/// `file_actions` must be initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn_file_actions_addtcsetpgrp_np(
    file_actions: *mut posix_spawn_file_actions_t,
    tcfd: c_int,
) -> c_int {
    if file_actions.is_null() {
        return EINVAL;
    }
    if !valid_fd(tcfd) {
        return EBADF;
    }
    // SAFETY: `file_actions` is initialized.
    unsafe { push_action(&mut *file_actions, SpawnAction::Tcsetpgrp { fd: tcfd }) }
}

c_function_alias! {
    "posix_spawn_file_actions_addchdir" => posix_spawn_file_actions_addchdir_np,
    "posix_spawn_file_actions_addfchdir" => posix_spawn_file_actions_addfchdir_np,
}

// ---------------------------------------------------------------------------
// Spawning implementation
// ---------------------------------------------------------------------------

/// The exit status of a child that could not exec.
const SPAWN_ERROR: c_int = 127;

/// Search `PATH` for the file (`posix_spawnp`).
const SPAWN_XFLAGS_USE_PATH: c_int = 0x1;
/// Return a pidfd instead of a process id (`pidfd_spawn`).
const SPAWN_XFLAGS_RET_PIDFD: c_int = 0x4;

/// Kernel `struct clone_args` (`CLONE_ARGS_SIZE_VER2`).
#[repr(C)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

const _: () = assert!(core::mem::size_of::<CloneArgs>() == 88);

/// What the parent hands the child, and the child hands back. The child sees
/// it through the shared address space while the parent is suspended.
struct SpawnArgs {
    oldmask: u64,
    file: *const c_char,
    search_path: *const u8,
    search_path_len: usize,
    use_path: bool,
    fa: *const posix_spawn_file_actions_t,
    attr: *const posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
    use_clone3: bool,
    /// The `errno` the child starts with: in glibc it shares the parent's.
    errno_in: c_int,
    /// The child's `errno` when it execs or gives up, which glibc's parent
    /// observes through the shared thread state.
    errno_out: AtomicI32,
    /// The error the child failed with, or 0.
    err: AtomicI32,
    /// Written by the kernel for `CLONE_PIDFD`.
    pidfd: c_int,
    /// Write end of the close-on-exec pipe the child reports through when
    /// the child does not share the parent's memory, or -1.
    report_fd: c_int,
    /// Read end of that pipe, which the child closes first, or -1.
    report_peer: c_int,
}

/// One message on the report pipe: `[error, errno]`. The child sends
/// `[0, errno]` just before it execs and `[error, errno]` when it gives up.
type ReportRecord = [c_int; 2];

/// Whether `fd` is the child's report descriptor, which the file actions must
/// see as closed: the caller never had it open.
fn is_report_fd(fd: c_int, report: c_int) -> bool {
    report >= 0 && fd == report
}

/// Moves the report descriptor to the lowest free number so a file action can
/// claim its old one. Fail closed if it cannot be moved: dropping the report
/// fd would let a later failed `exec` look like success to the parent.
fn relocate_report_fd(report: &mut c_int, errno: &mut ChildErrno) -> Result<(), ()> {
    // SAFETY: `F_DUPFD_CLOEXEC` takes an integer argument.
    let moved =
        decode(unsafe { syscall3(nr::FCNTL, *report as usize, F_DUPFD_CLOEXEC as usize, 0) });
    let _ = raw_close(*report);
    match moved {
        Ok(fd) => {
            *report = fd as c_int;
            Ok(())
        }
        Err(e) => {
            *report = -1;
            errno.0 = e.0;
            Err(())
        }
    }
}

/// Closes every descriptor from `from` up except `keep` (or all when `keep`
/// is negative), recording failures in `errno`.
fn close_from_except(from: c_int, keep: c_int, errno: &mut ChildErrno) -> Result<(), ()> {
    let close_range = |low: c_int, high: c_uint, errno: &mut ChildErrno| {
        // SAFETY: `close_range` takes no pointer arguments.
        errno.check(unsafe { syscall3(nr::CLOSE_RANGE, low as c_uint as usize, high as usize, 0) })
    };
    let closed = if keep < from {
        close_range(from, c_uint::MAX, errno)
    } else {
        let below = if keep > from {
            close_range(from, (keep - 1) as c_uint, errno)
        } else {
            Ok(0)
        };
        below.and_then(|_| close_range(keep.saturating_add(1), c_uint::MAX, errno))
    };
    if closed.is_ok() {
        return Ok(());
    }
    // `close_range` arrived in Linux 5.9.
    let rest = if keep < from {
        from
    } else {
        for fd in from..keep {
            // Same policy as `SpawnAction::Close`: only `EBADF` is ignorable.
            if errno.check(raw_close(fd)).is_err() {
                if errno.0 != EBADF {
                    return Err(());
                }
                errno.0 = 0;
            }
        }
        keep.saturating_add(1)
    };
    crate::unistd::closefrom_fallback(rest, false).map_err(|e| errno.0 = e)
}

/// The child's `errno`: every failing call records its error here, as the
/// `errno` the child shares with the parent in glibc would.
struct ChildErrno(c_int);

impl ChildErrno {
    fn check(&mut self, raw: isize) -> Result<usize, ()> {
        decode(raw).map_err(|e| self.0 = e.0)
    }
}

fn raw_close(fd: c_int) -> isize {
    // SAFETY: `close` takes no pointer arguments.
    unsafe { syscall1(nr::CLOSE, fd as usize) }
}

/// Sets `FD_CLOEXEC` on every open descriptor listed in `/proc/self/fd`,
/// except the spawn error-report pipe. Fails closed if the listing cannot be
/// opened or any `F_SETFD` fails.
fn mark_cloexec_via_procfd(report: c_int, errno: &mut ChildErrno) -> Result<(), ()> {
    // SAFETY: literal path; raw open avoids errno TLS in the spawn child.
    let dirfd = match decode(unsafe {
        syscall4(
            nr::OPENAT,
            AT_FDCWD as usize,
            c"/proc/self/fd".as_ptr() as usize,
            (O_RDONLY | O_DIRECTORY | O_CLOEXEC) as usize,
            0,
        )
    }) {
        Ok(fd) => fd as c_int,
        Err(e) => {
            // No `/proc`: fall back to a dense walk up to the hard ceiling.
            let mut lim = rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: kernel writes one `rlimit`.
            let got = unsafe {
                syscall4(
                    nr::PRLIMIT64,
                    0,
                    RLIMIT_NOFILE as usize,
                    0,
                    (&raw mut lim) as usize,
                )
            };
            if got < 0 {
                // Cannot bound the walk — refuse rather than claim CLOEXEC_DEFAULT.
                errno.0 = ENOSYS;
                let _ = e;
                return Err(());
            }
            if lim.rlim_cur == u64::MAX || lim.rlim_max == u64::MAX {
                errno.0 = ENOSYS;
                let _ = e;
                return Err(());
            }
            let mut limit = lim.rlim_cur.max(1024);
            if lim.rlim_max > limit {
                limit = lim.rlim_max;
            }
            let _ = e;
            let until = limit.min(c_int::MAX as u64) as c_int;
            mark_cloexec_dense(0, until, report, errno)?;
            // Descriptors already open above a lowered `RLIMIT_NOFILE` hard
            // ceiling are invisible to the dense walk — mark them via
            // `close_range`, or refuse to claim `CLOEXEC_DEFAULT`.
            const CLOSE_RANGE_CLOEXEC: usize = 1 << 2;
            // SAFETY: `close_range` takes no pointer arguments.
            let cr = unsafe {
                syscall3(
                    nr::CLOSE_RANGE,
                    until.max(0) as c_uint as usize,
                    c_uint::MAX as usize,
                    CLOSE_RANGE_CLOEXEC,
                )
            };
            if cr < 0 {
                errno.0 = match decode(cr) {
                    Err(e) => e.0,
                    Ok(_) => ENOSYS,
                };
                return Err(());
            }
            return Ok(());
        }
    };
    let mut buf = [0u8; 1024];
    let result = 'dents: loop {
        // SAFETY: `buf` is writable for its full length.
        let n = match decode(unsafe {
            syscall3(
                nr::GETDENTS64,
                dirfd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            )
        }) {
            Ok(0) => break 'dents Ok(()),
            Ok(n) => n,
            Err(e) => break 'dents Err(e.0),
        };
        let mut off = 0usize;
        while off + 19 < n {
            let reclen = usize::from(u16::from_ne_bytes([buf[off + 16], buf[off + 17]]));
            if reclen == 0 || off + reclen > n {
                // Corrupt/truncated dent — do not claim every FD was marked.
                break 'dents Err(EINVAL);
            }
            let name_start = off + 19;
            let raw_name = &buf[name_start..off + reclen];
            let name_len = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let name = &raw_name[..name_len];
            off += reclen;
            if name == b"." || name == b".." {
                continue;
            }
            let mut fd_num: u32 = 0;
            let mut ok = !name.is_empty();
            for &b in name {
                if !b.is_ascii_digit() {
                    ok = false;
                    break;
                }
                fd_num = match fd_num
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u32::from(b - b'0')))
                {
                    Some(v) => v,
                    None => {
                        ok = false;
                        break;
                    }
                };
            }
            if !ok {
                continue;
            }
            let fd = fd_num as c_int;
            if fd == dirfd || is_report_fd(fd, report) {
                continue;
            }
            // SAFETY: `F_GETFD` takes no pointer arguments.
            let cur = unsafe { syscall2(nr::FCNTL, fd as usize, F_GETFD as usize) };
            if cur < 0 {
                // Race: dent listed a descriptor that closed — skip. Any other
                // `F_GETFD` failure means we cannot claim CLOEXEC_DEFAULT.
                match decode(cur) {
                    Err(e) if e.0 == EBADF => continue,
                    Err(e) => break 'dents Err(e.0),
                    Ok(_) => continue,
                }
            }
            // SAFETY: `F_SETFD` takes an integer argument.
            let set = unsafe {
                syscall3(
                    nr::FCNTL,
                    fd as usize,
                    F_SETFD as usize,
                    (cur as usize) | (FD_CLOEXEC as usize),
                )
            };
            if set < 0 {
                break 'dents Err(match decode(set) {
                    Err(e) => e.0,
                    Ok(_) => EINVAL,
                });
            }
        }
    };
    // SAFETY: `dirfd` was opened above.
    let _ = unsafe { syscall1(nr::CLOSE, dirfd as usize) };
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            errno.0 = e;
            Err(())
        }
    }
}

/// Dense `F_SETFD|FD_CLOEXEC` walk used when `/proc/self/fd` is unavailable.
fn mark_cloexec_dense(
    from: c_int,
    until: c_int,
    report: c_int,
    errno: &mut ChildErrno,
) -> Result<(), ()> {
    for fd in from..until {
        if is_report_fd(fd, report) {
            continue;
        }
        // SAFETY: `F_GETFD` takes no pointer arguments.
        let cur = unsafe { syscall2(nr::FCNTL, fd as usize, F_GETFD as usize) };
        if cur < 0 {
            // Not open: skip. Any other error: refuse CLOEXEC_DEFAULT.
            match decode(cur) {
                Err(e) if e.0 == EBADF => continue,
                Err(e) => {
                    errno.0 = e.0;
                    return Err(());
                }
                Ok(_) => continue,
            }
        }
        // SAFETY: `F_SETFD` takes an integer argument.
        let set = unsafe {
            syscall3(
                nr::FCNTL,
                fd as usize,
                F_SETFD as usize,
                (cur as usize) | (FD_CLOEXEC as usize),
            )
        };
        if set < 0 {
            errno.0 = match decode(set) {
                Err(e) => e.0,
                Ok(_) => EINVAL,
            };
            return Err(());
        }
    }
    Ok(())
}

/// glibc's `__spawni_child` up to the `exec`: signal dispositions, scheduling,
/// session, process group, credentials, file actions and the signal mask.
///
/// # Safety
///
/// `args` must describe live attributes, file actions and strings.
unsafe fn child_setup(
    args: &SpawnArgs,
    errno: &mut ChildErrno,
    report: &mut c_int,
) -> Result<(), ()> {
    // SAFETY: the parent always passes an attribute block.
    let attr = unsafe { &*args.attr };
    let flags = attr.__flags;

    // No handler may run in the child: it would run on the parent's memory.
    // `CLONE_CLEAR_SIGHAND` already reset them when `clone3` was used.
    let mut hset = 0u64;
    // SAFETY: the kernel writes the current 8-byte mask into `hset`.
    let _ = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            SIG_BLOCK as usize,
            0,
            (&raw mut hset) as usize,
            core::mem::size_of::<u64>(),
        )
    };
    for sig in 1..NSIG {
        // Dispositions for SIGKILL/SIGSTOP are fixed by the kernel; attempting
        // to change them always fails and must not abort an otherwise-valid
        // spawn (including when SETSIGDEF lists those bits).
        if sig == SIGKILL || sig == SIGSTOP {
            continue;
        }
        let bit = 1u64 << (sig - 1);
        // `CLONE_CLEAR_SIGHAND` resets caught handlers (including SIGCANCEL /
        // SIGSETXID) to SIG_DFL. Keep internals ignored across exec, and never
        // let SETSIGDEF force them back to default.
        let handler = if (INTERNAL_SIG_MASK & bit) != 0 {
            SIG_IGN
        } else if (flags & POSIX_SPAWN_SETSIGDEF) != 0 && (attr.__sd.__val[0] & bit) != 0 {
            SIG_DFL
        } else if !args.use_clone3 && (hset & bit) != 0 {
            match kernel_handler(sig) {
                Ok(SIG_IGN | SIG_DFL) => continue,
                Ok(_) => SIG_DFL,
                Err(e) => {
                    // Signal sanitization is part of spawn's security
                    // contract; soft-continuing would exec with unknown
                    // handlers still installed in the parent's address space.
                    errno.0 = e;
                    return Err(());
                }
            }
        } else {
            continue;
        };
        if let Err(e) = set_kernel_handler(sig, handler) {
            errno.0 = e;
            return Err(());
        }
    }

    if (flags & (POSIX_SPAWN_SETSCHEDPARAM | POSIX_SPAWN_SETSCHEDULER)) == POSIX_SPAWN_SETSCHEDPARAM
    {
        // SAFETY: the kernel reads one `sched_param`.
        errno.check(unsafe { syscall2(nr::SCHED_SETPARAM, 0, (&raw const attr.__sp) as usize) })?;
    } else if (flags & POSIX_SPAWN_SETSCHEDULER) != 0 {
        // SAFETY: the kernel reads one `sched_param`.
        errno.check(unsafe {
            syscall3(
                nr::SCHED_SETSCHEDULER,
                0,
                attr.__policy as usize,
                (&raw const attr.__sp) as usize,
            )
        })?;
    }

    if (flags & POSIX_SPAWN_SETSID) != 0 {
        // SAFETY: `setsid` takes no arguments.
        errno.check(unsafe { syscall0(nr::SETSID) })?;
    }
    if (flags & POSIX_SPAWN_SETPGROUP) != 0 {
        // SAFETY: `setpgid` takes no pointer arguments.
        errno.check(unsafe { syscall2(nr::SETPGID, 0, attr.__pgrp as usize) })?;
    }
    if (flags & POSIX_SPAWN_RESETIDS) != 0 {
        // Reset real, effective, and saved IDs to the real uid/gid (POSIX
        // `posix_spawn` RESETIDS / glibc `setuid(getuid())` semantics). Leaving
        // the saved ID elevated would let a setuid child `seteuid` back up.
        // The child is single-threaded: change its own credentials only.
        // SAFETY: none of these calls takes pointer arguments.
        unsafe {
            let uid = syscall0(nr::GETUID) as usize;
            errno.check(syscall3(nr::SETRESUID, uid, uid, uid))?;
            let gid = syscall0(nr::GETGID) as usize;
            errno.check(syscall3(nr::SETRESGID, gid, gid, gid))?;
        }
    }

    // Before file actions so a later `dup2`/`open` without `O_CLOEXEC` can
    // clear the bit on FDs the caller intends to keep across exec.
    if (flags & POSIX_SPAWN_CLOEXEC_DEFAULT) != 0 {
        // Linux `CLOSE_RANGE_CLOEXEC` (1 << 2): mark, do not close.
        const CLOSE_RANGE_CLOEXEC: usize = 1 << 2;
        // SAFETY: `close_range` takes no pointer arguments.
        let marked = unsafe {
            syscall3(
                nr::CLOSE_RANGE,
                0,
                c_uint::MAX as usize,
                CLOSE_RANGE_CLOEXEC,
            )
        };
        if errno.check(marked).is_err() {
            // Kernels without CLOSE_RANGE_CLOEXEC: mark every open FD via
            // `/proc/self/fd` (covers FDs above the soft RLIMIT_NOFILE ceiling).
            mark_cloexec_via_procfd(*report, errno)?;
            errno.0 = 0;
        }
    }

    if !args.fa.is_null() {
        // SAFETY: the parent keeps the file actions alive and unmodified.
        let fa = unsafe { &*args.fa };
        // SAFETY: as above.
        for action in unsafe { actions(fa) } {
            match *action {
                SpawnAction::Close { fd } if is_report_fd(fd, *report) => {
                    // Not open as far as the caller knows: ignored `EBADF`,
                    // without poisoning the spawn errno for a later success.
                }
                SpawnAction::Dup2 { fd, .. }
                | SpawnAction::Fchdir { fd }
                | SpawnAction::Tcsetpgrp { fd }
                    if is_report_fd(fd, *report) =>
                {
                    errno.0 = EBADF;
                    return Err(());
                }
                SpawnAction::Close { fd } => {
                    // POSIX/glibc: `EBADF` for an already-closed fd is ignored.
                    // Any other close failure must fail the spawn so the fd is
                    // not inherited across `exec`.
                    if errno.check(raw_close(fd)).is_err() {
                        if errno.0 != EBADF {
                            return Err(());
                        }
                        errno.0 = 0;
                    }
                }
                SpawnAction::Open {
                    fd,
                    path,
                    oflag,
                    mode,
                } => {
                    if is_report_fd(fd, *report) {
                        relocate_report_fd(report, errno)?;
                    }
                    // POSIX: an open `fd` is closed before the file is opened.
                    // Match `Close`: ignore `EBADF` only; any other error fails
                    // the spawn so an ambiguous descriptor is not inherited.
                    if errno.check(raw_close(fd)).is_err() {
                        if errno.0 != EBADF {
                            return Err(());
                        }
                        errno.0 = 0;
                    }
                    // SAFETY: `path` is the NUL-terminated copy the action owns.
                    let opened = errno.check(unsafe {
                        syscall4(
                            nr::OPENAT,
                            AT_FDCWD as usize,
                            path as usize,
                            oflag as usize,
                            mode as usize,
                        )
                    })? as c_int;
                    if opened != fd {
                        // POSIX: `O_CLOEXEC` in `oflag` must survive relocation onto `fd`.
                        // `dup3(..., 0)` would clear `FD_CLOEXEC` and leak the descriptor
                        // across a later `exec`.
                        let dup_flags = if oflag & O_CLOEXEC != 0 { O_CLOEXEC } else { 0 };
                        // SAFETY: `dup3` takes no pointer arguments.
                        errno.check(unsafe {
                            syscall3(nr::DUP3, opened as usize, fd as usize, dup_flags as usize)
                        })?;
                        errno.check(raw_close(opened))?;
                    }
                }
                SpawnAction::Dup2 { fd, newfd } => {
                    if fd == newfd {
                        // SAFETY: `F_GETFD` takes no argument.
                        let fdflags = errno
                            .check(unsafe { syscall2(nr::FCNTL, fd as usize, F_GETFD as usize) })?;
                        // SAFETY: `F_SETFD` takes an integer argument.
                        errno.check(unsafe {
                            syscall3(
                                nr::FCNTL,
                                fd as usize,
                                F_SETFD as usize,
                                fdflags & !(FD_CLOEXEC as usize),
                            )
                        })?;
                    } else {
                        if is_report_fd(newfd, *report) {
                            relocate_report_fd(report, errno)?;
                        }
                        // SAFETY: `dup3` takes no pointer arguments.
                        let raw = unsafe { syscall3(nr::DUP3, fd as usize, newfd as usize, 0) };
                        errno.check(raw)?;
                    }
                }
                SpawnAction::Chdir { path } => {
                    // SAFETY: `path` is the NUL-terminated copy the action owns.
                    errno.check(unsafe { syscall1(nr::CHDIR, path as usize) })?;
                }
                SpawnAction::Fchdir { fd } => {
                    // SAFETY: `fchdir` takes no pointer arguments.
                    errno.check(unsafe { syscall1(nr::FCHDIR, fd as usize) })?;
                }
                SpawnAction::Closefrom { from } => {
                    if *report >= from {
                        // Below the range if there is a free number there;
                        // otherwise fail closed rather than lose the report.
                        relocate_report_fd(report, errno)?;
                    }
                    close_from_except(from, *report, errno)?;
                }
                SpawnAction::Tcsetpgrp { fd } => {
                    let pgrp: pid_t = if (flags & POSIX_SPAWN_SETPGROUP) != 0 && attr.__pgrp != 0 {
                        attr.__pgrp
                    } else {
                        // SAFETY: `getpgid` takes no pointer arguments.
                        errno
                            .check(unsafe { syscall1(nr::GETPGID, 0) })
                            .map_or(-1, |p| p as pid_t)
                    };
                    // SAFETY: the kernel reads the `pid_t` at `&pgrp`.
                    errno.check(unsafe {
                        syscall3(
                            nr::IOCTL,
                            fd as usize,
                            TIOCSPGRP as usize,
                            (&raw const pgrp) as usize,
                        )
                    })?;
                }
            }
        }
    }

    if (flags & POSIX_SPAWN_SETSIGMASK) != 0 {
        set_signal_mask_raw(mask_for_procmask(SIG_SETMASK, attr.__ss.__val[0]));
    } else {
        set_signal_mask_raw(args.oldmask);
    }
    Ok(())
}

/// glibc's `__spawni_child`: prepares the child and execs the file. Never
/// returns: on failure it reports the error through `SpawnArgs::err` and exits
/// with status 127.
///
/// # Safety
///
/// `arguments` must point to the suspended parent's `SpawnArgs`.
unsafe extern "C" fn spawni_child(arguments: *mut c_void) -> c_int {
    // SAFETY: the parent stays suspended (`CLONE_VFORK`) while this runs, so
    // its `SpawnArgs` is live; the child writes only the atomic fields.
    let args = unsafe { &*arguments.cast::<SpawnArgs>() };
    let mut errno = ChildErrno(args.errno_in);
    let mut report = args.report_fd;
    if args.report_peer >= 0 {
        let _ = raw_close(args.report_peer);
    }
    // SAFETY: the parent passes live attributes, actions and strings.
    if unsafe { child_setup(args, &mut errno, &mut report) }.is_ok() {
        args.errno_out.store(errno.0, Ordering::Release);
        send_report(report, [0, errno.0]);
        let failed = if args.use_path {
            // SAFETY: the parent keeps the search list alive.
            let path =
                unsafe { core::slice::from_raw_parts(args.search_path, args.search_path_len) };
            // SAFETY: `file`, `argv` and `envp` come from the caller of `posix_spawnp`.
            unsafe { crate::unistd::execvpe_raw(args.file, args.argv, args.envp, path, false) }
        } else {
            // SAFETY: `file`, `argv` and `envp` come from the caller of `posix_spawn`.
            Some(unsafe { crate::unistd::execve_raw(args.file, args.argv, args.envp) })
        };
        if let Some(e) = failed {
            errno.0 = e;
        }
    }
    args.errno_out.store(errno.0, Ordering::Release);
    let err = if errno.0 != 0 { errno.0 } else { ECHILD };
    args.err.store(err, Ordering::Release);
    send_report(report, [err, errno.0]);
    crate::unistd::_exit(SPAWN_ERROR)
}

/// Writes one record to the report pipe, if there is one. The pipe's buffer
/// always has room for the two records a child sends.
fn send_report(report: c_int, record: ReportRecord) {
    if report < 0 {
        return;
    }
    loop {
        // SAFETY: the kernel reads `size_of::<ReportRecord>()` bytes of `record`.
        let raw = unsafe {
            syscall3(
                nr::WRITE,
                report as usize,
                (&raw const record) as usize,
                core::mem::size_of::<ReportRecord>(),
            )
        };
        if raw != -(EINTR as isize) {
            return;
        }
    }
}

/// Reads the child's records until it execs or exits and returns the last
/// one, or `None` if it sent none.
fn receive_report(fd: c_int) -> Option<ReportRecord> {
    let mut records = [[0 as c_int; 2]; 2];
    let total = core::mem::size_of_val(&records);
    let base = (&raw mut records).cast::<u8>();
    let mut got = 0usize;
    while got < total {
        // SAFETY: the kernel writes at most `total - got` bytes past `got`,
        // inside `records`.
        let raw = unsafe {
            syscall3(
                nr::READ,
                fd as usize,
                base.wrapping_add(got) as usize,
                total - got,
            )
        };
        match decode(raw) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.0 == EINTR => {}
            Err(_) => break,
        }
    }
    let complete = got / core::mem::size_of::<ReportRecord>();
    complete.checked_sub(1).map(|last| records[last])
}

/// 0 until probed; 1 when a `CLONE_VM | CLONE_VFORK` child shares its
/// parent's memory, as the kernel specifies; -1 under emulators (qemu-user,
/// Rosetta) that silently run it as a plain `fork`.
static VFORK_SHARES_MEMORY: AtomicI32 = AtomicI32::new(0);

/// The probe child: marks the flag it is given and exits.
///
/// # Safety
///
/// `flag` must point to an `AtomicI32`.
unsafe extern "C" fn vfork_probe_child(flag: *mut c_void) -> c_int {
    // SAFETY: the caller passes the probing parent's flag (or, without a
    // shared address space, the child's own copy of it).
    unsafe { &*flag.cast::<AtomicI32>() }.store(1, Ordering::Release);
    0
}

/// Whether the spawn child can hand its error back through shared memory,
/// probed once with a child that only sets a flag. The probe has no exit
/// signal, so it never raises `SIGCHLD` and only `__WALL` reaps it.
///
/// # Safety
///
/// `stack_top` must be the top of an unused, writable stack, and every signal
/// must be blocked.
unsafe fn vfork_shares_memory(stack_top: usize) -> bool {
    let state = VFORK_SHARES_MEMORY.load(Ordering::Relaxed);
    if state != 0 {
        return state > 0;
    }
    let seen = AtomicI32::new(0);
    // SAFETY: the stack is unused; the child only stores to `seen`, which
    // outlives it because `CLONE_VFORK` (or the wait below) holds us here.
    let pid = unsafe {
        purelibc_clone_fn(
            vfork_probe_child,
            ptr::with_exposed_provenance_mut(stack_top),
            (CLONE_VM | CLONE_VFORK) as c_int,
            (&raw const seen).cast_mut().cast(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    if pid <= 0 {
        // Unknown: rely on the kernel's semantics, and probe again next time.
        return true;
    }
    loop {
        // SAFETY: `waitid` with a null `infop`.
        let raw = unsafe {
            syscall5(
                nr::WAITID,
                P_PID as usize,
                pid as usize,
                0,
                (WEXITED | __WALL) as usize,
                0,
            )
        };
        if raw != -(EINTR as isize) {
            break;
        }
    }
    let shares = seen.load(Ordering::Acquire) != 0;
    VFORK_SHARES_MEMORY.store(if shares { 1 } else { -1 }, Ordering::Relaxed);
    shares
}

static WAITID_PIDFD_SUPPORTED: AtomicI32 = AtomicI32::new(0);

/// glibc's `__clone_pidfd_supported`: whether `waitid(P_PIDFD)` works, probed
/// once with a descriptor number the kernel never allocates.
fn clone_pidfd_supported() -> bool {
    let mut state = WAITID_PIDFD_SUPPORTED.load(Ordering::Relaxed);
    if state == 0 {
        // SAFETY: `waitid` with a null `infop`; `INT_MAX` is never open.
        let raw = unsafe {
            syscall5(
                nr::WAITID,
                P_PIDFD as usize,
                c_int::MAX as usize,
                0,
                (WEXITED | WNOHANG) as usize,
                0,
            )
        };
        state = if raw == -(EBADF as isize) { 1 } else { -1 };
        WAITID_PIDFD_SUPPORTED.store(state, Ordering::Relaxed);
    }
    state > 0
}

/// Exported glibc probe: whether `CLONE_PIDFD` / `P_PIDFD` work on this kernel.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __clone_pidfd_supported() -> bool {
    clone_pidfd_supported()
}

/// glibc's `__spawnix`: spawns `file` and returns 0 or an error number.
///
/// # Safety
///
/// `pid` may be null or writable; `file`, `argv` and `envp` must satisfy
/// `execve`; `file_actions` and `attrp` must be null or initialized.
unsafe fn spawnix(
    pid: *mut pid_t,
    file: *const c_char,
    file_actions: *const posix_spawn_file_actions_t,
    attrp: *const posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
    xflags: c_int,
) -> c_int {
    let use_pidfd = (xflags & SPAWN_XFLAGS_RET_PIDFD) != 0;
    if use_pidfd && !clone_pidfd_supported() {
        return ENOSYS;
    }

    // Leave room for the extra argument a script fallback would need.
    let limit = c_int::MAX as usize - 1;
    let mut argc = 0usize;
    loop {
        // SAFETY: `argv` is NULL-terminated.
        let entry = unsafe { *argv.add(argc) };
        argc += 1;
        if entry.is_null() {
            break;
        }
        if argc == limit {
            set_errno(E2BIG);
            return E2BIG;
        }
    }

    let page = crate::unistd::getpagesize() as usize;
    let wanted = argc * core::mem::size_of::<*mut c_char>()
        + 512
        + 32 * 1024
        + purelibc_core::exec::SEARCH_BUFFER_LEN;
    let stack_size = wanted.div_ceil(page) * page;
    // One inaccessible page below the stack stops an overflowing child from
    // writing into whatever is mapped there.
    let map_len = stack_size + page;
    // SAFETY: anonymous private mapping; no user pointers are passed.
    let mapped = decode(unsafe {
        pure_syscall::syscall6(
            nr::MMAP,
            0,
            map_len,
            (PROT_READ | PROT_WRITE) as usize,
            (MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK) as usize,
            usize::MAX,
            0,
        )
    });
    let base = match mapped {
        Ok(addr) => addr,
        Err(e) => {
            set_errno(e.0);
            return e.0;
        }
    };
    let unmap = || {
        // SAFETY: unmaps exactly the stack mapped above, which nothing references.
        let _ = unsafe { syscall2(nr::MUNMAP, base, map_len) };
    };
    // SAFETY: changes the protection of the first page of our own mapping.
    if let Err(e) = decode(unsafe { syscall3(nr::MPROTECT, base, page, PROT_NONE as usize) }) {
        unmap();
        set_errno(e.0);
        return e.0;
    }
    let stack = base + page;

    let mut cancel_state = 0;
    // SAFETY: `cancel_state` is writable.
    let _ = unsafe {
        crate::pthread::pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &mut cancel_state)
    };

    let use_path = (xflags & SPAWN_XFLAGS_USE_PATH) != 0;
    let search: &[u8] = if use_path {
        // SAFETY: the calling thread does not change `PATH` while it spawns.
        unsafe { crate::unistd::exec_search_path() }
    } else {
        &[]
    };
    let default_attr = posix_spawnattr_t::default();
    let attr = if attrp.is_null() {
        &raw const default_attr
    } else {
        attrp
    };
    let mut cur_errno = get_errno();

    // Blocking every signal keeps handlers out of the child until it resets
    // them (glibc takes `__abort_lock_rdlock` for the same mask).
    let oldmask = block_all_signals_raw();
    let mut report = [-1 as c_int; 2];
    // SAFETY: the stack is unused and every signal is blocked.
    let channel = if unsafe { vfork_shares_memory(stack + stack_size) } {
        Ok(())
    } else {
        // SAFETY: the kernel writes two descriptors into `report`.
        decode(unsafe { syscall2(nr::PIPE2, report.as_mut_ptr() as usize, O_CLOEXEC as usize) })
            .map(|_| ())
            .map_err(|e| e.0)
    };
    let mut args = SpawnArgs {
        oldmask,
        file,
        search_path: search.as_ptr(),
        search_path_len: search.len(),
        use_path,
        fa: file_actions,
        attr,
        argv,
        envp,
        use_clone3: true,
        errno_in: cur_errno,
        errno_out: AtomicI32::new(cur_errno),
        err: AtomicI32::new(0),
        pidfd: -1,
        report_fd: report[1],
        report_peer: report[0],
    };
    let args_ptr = &raw mut args;
    // SAFETY: `attr` is the caller's initialized attributes or `default_attr`.
    let attr_ref = unsafe { &*attr };
    let set_cgroup = (attr_ref.__flags & POSIX_SPAWN_SETCGROUP) != 0;
    let pidfd_ptr: *mut c_int = if use_pidfd {
        // SAFETY: `args_ptr` points to the live `args`.
        unsafe { &raw mut (*args_ptr).pidfd }
    } else {
        null_mut()
    };
    let pidfd_slot = pidfd_ptr.expose_provenance() as u64;
    let mut cl = CloneArgs {
        flags: (if set_cgroup { CLONE_INTO_CGROUP } else { 0 })
            | (if use_pidfd { CLONE_PIDFD as u64 } else { 0 })
            | CLONE_CLEAR_SIGHAND
            | CLONE_VM as u64
            | CLONE_VFORK as u64,
        pidfd: pidfd_slot,
        child_tid: 0,
        // Plain `clone` returns the pidfd through `parent_tid`.
        parent_tid: pidfd_slot,
        exit_signal: SIGCHLD as u64,
        stack: stack as u64,
        stack_size: stack_size as u64,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: if set_cgroup {
            attr_ref.__cgroup as u64
        } else {
            0
        },
    };

    let mut new_pid = match channel {
        // SAFETY: `cl` describes the stack mapped above; `spawni_child` only
        // touches `args` while this thread is suspended by `CLONE_VFORK`.
        Ok(()) => unsafe {
            purelibc_clone3_fn(
                (&raw mut cl).cast(),
                core::mem::size_of::<CloneArgs>(),
                spawni_child,
                args_ptr.cast(),
            )
        },
        Err(e) => -(e as isize),
    };
    // `clone3` arrived in Linux 5.3 and `CLONE_CLEAR_SIGHAND` in 5.5.
    if channel.is_ok() && (new_pid == -(ENOSYS as isize) || new_pid == -(EINVAL as isize)) {
        let clone3_err = (-new_pid) as c_int;
        cur_errno = clone3_err;
        if set_cgroup {
            // `CLONE_INTO_CGROUP` has no `clone` equivalent.
            new_pid = -((if clone3_err == ENOSYS {
                ENOTSUP
            } else {
                clone3_err
            }) as isize);
        } else {
            // SAFETY: `args_ptr` points to the live `args`; the child is not running.
            unsafe {
                (*args_ptr).use_clone3 = false;
                (*args_ptr).errno_in = cur_errno;
                (*args_ptr).errno_out.store(cur_errno, Ordering::Relaxed);
            }
            // The `c_int` conversion drops the `clone3`-only flags, as glibc's
            // `__clone_internal_fallback` does.
            let flags = (cl.flags | cl.exit_signal) as c_int;
            // SAFETY: as for `clone3`; the stack top is the end of the mapping.
            new_pid = unsafe {
                purelibc_clone_fn(
                    spawni_child,
                    ptr::with_exposed_provenance_mut(stack + stack_size),
                    flags,
                    args_ptr.cast(),
                    pidfd_ptr,
                    null_mut(),
                    null_mut(),
                )
            };
        }
    }

    if report[1] >= 0 {
        let _ = raw_close(report[1]);
    }
    let ec;
    if new_pid > 0 {
        // SAFETY: the child has exec'd or exited; `args` is ours again.
        let args = unsafe { &*args_ptr };
        if report[0] >= 0 {
            // The child runs on a copy of our memory: wait for its records.
            // Fail closed on a missing report — treating EOF as success would
            // leave a failed/`exec`-error child unreaped and look like success.
            match receive_report(report[0]) {
                Some([err, child_errno]) => {
                    ec = err;
                    cur_errno = child_errno;
                }
                None => {
                    ec = EIO;
                    cur_errno = EIO;
                }
            }
        } else {
            ec = args.err.load(Ordering::Acquire);
            cur_errno = args.errno_out.load(Ordering::Acquire);
        }
        if ec > 0 {
            // SAFETY: the kernel stored the pidfd before the child ran.
            let pidfd = unsafe { ptr::read_volatile(&raw const args.pidfd) };
            let (idtype, id) = if use_pidfd {
                (P_PIDFD, pidfd as usize)
            } else {
                (P_PID, new_pid as usize)
            };
            // The child already exited: reap it so it does not linger.
            // SAFETY: `waitid` with a null `infop`.
            let _ = unsafe { syscall5(nr::WAITID, idtype as usize, id, 0, WEXITED as usize, 0) };
            if use_pidfd && pidfd >= 0 {
                let _ = raw_close(pidfd);
            }
        }
    } else {
        ec = (-new_pid) as c_int;
        cur_errno = ec;
    }
    if report[0] >= 0 {
        let _ = raw_close(report[0]);
    }

    unmap();
    if ec == 0 {
        if use_pidfd {
            // SAFETY: kernel stored the pidfd for `CLONE_PIDFD` on success.
            let child_pidfd = unsafe { ptr::read_volatile(&raw const (*args_ptr).pidfd) };
            if child_pidfd >= 0 {
                if !pid.is_null() {
                    // SAFETY: `pid` is writable per the spawn contract.
                    unsafe { *pid = child_pidfd };
                } else {
                    // No output slot — close the descriptor rather than leak it.
                    let _ = raw_close(child_pidfd);
                }
            }
        } else if !pid.is_null() {
            // SAFETY: `pid` is writable; plain spawn returns the process id.
            unsafe { *pid = new_pid as pid_t };
        }
    }
    set_signal_mask_raw(oldmask);
    // SAFETY: restores the state saved above.
    let _ = unsafe { crate::pthread::pthread_setcancelstate(cancel_state, null_mut()) };
    set_errno(cur_errno);
    ec
}

/// Spawns a child process executing `path` (`posix_spawn(3)`).
///
/// # Safety
///
/// `pid` may be null or writable; `path`, `argv`, and `envp` must be valid NUL/NULL-terminated
/// arguments; `file_actions` and `attrp` must be null or initialized.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn(
    pid: *mut pid_t,
    path: *const c_char,
    file_actions: *const posix_spawn_file_actions_t,
    attrp: *const posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    if path.is_null() || argv.is_null() {
        return EINVAL;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { spawnix(pid, path, file_actions, attrp, argv, envp, 0) }
}

/// Spawns a child process searching `PATH` for `file` (`posix_spawnp(3)`).
///
/// # Safety
///
/// See [`posix_spawn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnp(
    pid: *mut pid_t,
    file: *const c_char,
    file_actions: *const posix_spawn_file_actions_t,
    attrp: *const posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    if file.is_null() || argv.is_null() {
        return EINVAL;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe {
        spawnix(
            pid,
            file,
            file_actions,
            attrp,
            argv,
            envp,
            SPAWN_XFLAGS_USE_PATH,
        )
    }
}

/// Like [`posix_spawn`], but stores a pidfd for the child in `*pidfd`
/// (`pidfd_spawn`). Returns `ENOSYS` when the kernel cannot wait on pidfds.
///
/// # Safety
///
/// See [`posix_spawn`]; `pidfd` may be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pidfd_spawn(
    pidfd: *mut c_int,
    path: *const c_char,
    file_actions: *const posix_spawn_file_actions_t,
    attrp: *const posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    if path.is_null() || argv.is_null() {
        return EINVAL;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe {
        spawnix(
            pidfd,
            path,
            file_actions,
            attrp,
            argv,
            envp,
            SPAWN_XFLAGS_RET_PIDFD,
        )
    }
}

/// Like [`posix_spawnp`], but stores a pidfd for the child in `*pidfd`
/// (`pidfd_spawnp`).
///
/// # Safety
///
/// See [`pidfd_spawn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pidfd_spawnp(
    pidfd: *mut c_int,
    file: *const c_char,
    file_actions: *const posix_spawn_file_actions_t,
    attrp: *const posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    if file.is_null() || argv.is_null() {
        return EINVAL;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe {
        spawnix(
            pidfd,
            file,
            file_actions,
            attrp,
            argv,
            envp,
            SPAWN_XFLAGS_USE_PATH | SPAWN_XFLAGS_RET_PIDFD,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::wait::waitpid;

    fn wait_status(child: pid_t) -> c_int {
        let mut status: c_int = 0;
        // SAFETY: `status` is valid on stack.
        assert_eq!(unsafe { waitpid(child, &mut status, 0) }, child);
        status
    }

    unsafe fn spawn_sh(
        script: &core::ffi::CStr,
        fa: *const posix_spawn_file_actions_t,
    ) -> Result<pid_t, c_int> {
        let mut argv = [
            c"sh".as_ptr().cast_mut(),
            c"-c".as_ptr().cast_mut(),
            script.as_ptr().cast_mut(),
            null_mut(),
        ];
        let mut child: pid_t = 0;
        // SAFETY: `argv` is NULL-terminated; `fa` per the caller.
        let rc = unsafe {
            posix_spawn(
                &mut child,
                c"/bin/sh".as_ptr(),
                fa,
                core::ptr::null(),
                argv.as_mut_ptr(),
                core::ptr::null(),
            )
        };
        if rc == 0 { Ok(child) } else { Err(rc) }
    }

    #[test]
    fn posix_spawnp_runs_true_and_reports_missing_binary() {
        let mut child: pid_t = 0;
        let mut argv = [c"true".as_ptr().cast_mut(), null_mut()];
        // SAFETY: `argv` is NULL-terminated and `c"true"` is NUL-terminated.
        let rc = unsafe {
            posix_spawnp(
                &mut child,
                c"true".as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                argv.as_mut_ptr(),
                core::ptr::null(),
            )
        };
        assert_eq!(rc, 0);
        assert!(child > 0);
        assert_eq!(wait_status(child), 0);

        let mut bad_argv = [c"purelibc-no-such-binary".as_ptr().cast_mut(), null_mut()];
        // SAFETY: `bad_argv` is NULL-terminated.
        let err = unsafe {
            posix_spawn(
                &mut child,
                c"/nonexistent/purelibc-no-such-binary".as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                bad_argv.as_mut_ptr(),
                core::ptr::null(),
            )
        };
        assert_eq!(err, crate::errno::ENOENT);
        assert_eq!(get_errno(), crate::errno::ENOENT);
    }

    #[test]
    fn file_actions_validate_like_glibc() {
        let mut fa = posix_spawn_file_actions_t::default();
        // SAFETY: `fa` is a live, initialized action list.
        unsafe {
            assert_eq!(posix_spawn_file_actions_init(&mut fa), 0);
            assert_eq!(posix_spawn_file_actions_addclose(&mut fa, -1), EBADF);
            assert_eq!(posix_spawn_file_actions_adddup2(&mut fa, 0, -1), EBADF);
            assert_eq!(posix_spawn_file_actions_addclosefrom_np(&mut fa, -1), EBADF);
            assert_eq!(posix_spawn_file_actions_addtcsetpgrp_np(&mut fa, -1), EBADF);
            assert_eq!(posix_spawn_file_actions_addfchdir_np(&mut fa, -1), 0);
            assert_eq!(spawn_sh(c"exit 0", &fa), Err(EBADF));
            assert_eq!(posix_spawn_file_actions_destroy(&mut fa), 0);
        }
    }

    #[test]
    fn dup2_onto_itself_clears_close_on_exec() {
        use crate::fcntl::{F_DUPFD_CLOEXEC, O_CLOEXEC, O_RDONLY, fcntl, openat_raw};
        // A high descriptor keeps clear of the ones concurrent tests use.
        // SAFETY: the path is a NUL-terminated literal.
        let fd = unsafe { openat_raw(AT_FDCWD, c"/dev/null".as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
        assert!(fd >= 0);
        // SAFETY: `F_DUPFD_CLOEXEC` takes one `c_int` argument.
        let high = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 100) };
        assert!(high >= 100);
        let script = std::ffi::CString::new(std::format!(
            "[ -e /proc/self/fd/{high} ] && [ \"$(pwd)\" = / ]"
        ))
        .unwrap();
        let mut fa = posix_spawn_file_actions_t::default();
        // SAFETY: `fa` is a live action list; the descriptors are ours.
        unsafe {
            assert_eq!(posix_spawn_file_actions_init(&mut fa), 0);
            assert_eq!(
                posix_spawn_file_actions_addchdir_np(&mut fa, c"/".as_ptr()),
                0
            );
            let child = spawn_sh(&script, &fa).unwrap();
            assert_ne!(wait_status(child), 0);
            assert_eq!(posix_spawn_file_actions_adddup2(&mut fa, high, high), 0);
            let child = spawn_sh(&script, &fa).unwrap();
            assert_eq!(wait_status(child), 0);
            assert_eq!(posix_spawn_file_actions_destroy(&mut fa), 0);
            let _ = crate::unistd::close(high);
            let _ = crate::unistd::close(fd);
        }
    }

    #[test]
    fn failing_open_action_reports_its_error() {
        let mut fa = posix_spawn_file_actions_t::default();
        // SAFETY: `fa` is a live, initialized action list.
        unsafe {
            assert_eq!(posix_spawn_file_actions_init(&mut fa), 0);
            assert_eq!(
                posix_spawn_file_actions_addopen(
                    &mut fa,
                    3,
                    c"/nonexistent/purelibc".as_ptr(),
                    crate::fcntl::O_RDONLY,
                    0
                ),
                0
            );
            assert_eq!(spawn_sh(c"exit 0", &fa), Err(crate::errno::ENOENT));
            assert_eq!(posix_spawn_file_actions_destroy(&mut fa), 0);
        }
    }

    #[test]
    fn report_pipe_survives_file_actions_on_its_descriptor() {
        // Force the path emulators take; concurrent spawns use it too, which
        // they must survive. The next spawn after the test probes again.
        VFORK_SHARES_MEMORY.store(-1, Ordering::Relaxed);
        let missing = c"/nonexistent/purelibc-no-such-binary";
        let spawn_missing = |fa: *const posix_spawn_file_actions_t| {
            let mut argv = [missing.as_ptr().cast_mut(), null_mut()];
            let mut child: pid_t = 0;
            // SAFETY: `argv` is NULL-terminated; `fa` is initialized.
            unsafe {
                posix_spawn(
                    &mut child,
                    missing.as_ptr(),
                    fa,
                    core::ptr::null(),
                    argv.as_mut_ptr(),
                    core::ptr::null(),
                )
            }
        };
        // The pipe takes the lowest free numbers, so every action below
        // lands on it in some child.
        let mut fa = posix_spawn_file_actions_t::default();
        // SAFETY: `fa` is a live action list; each child changes only its
        // own descriptors.
        unsafe {
            assert_eq!(spawn_missing(core::ptr::null()), crate::errno::ENOENT);
            assert_eq!(get_errno(), crate::errno::ENOENT);

            assert_eq!(posix_spawn_file_actions_init(&mut fa), 0);
            for fd in 3..64 {
                assert_eq!(posix_spawn_file_actions_adddup2(&mut fa, 2, fd), 0);
            }
            assert_eq!(spawn_missing(&fa), crate::errno::ENOENT);
            assert_eq!(posix_spawn_file_actions_destroy(&mut fa), 0);

            assert_eq!(posix_spawn_file_actions_init(&mut fa), 0);
            for fd in 3..64 {
                assert_eq!(posix_spawn_file_actions_addclose(&mut fa, fd), 0);
            }
            assert_eq!(spawn_missing(&fa), crate::errno::ENOENT);
            assert_eq!(posix_spawn_file_actions_destroy(&mut fa), 0);

            assert_eq!(posix_spawn_file_actions_init(&mut fa), 0);
            assert_eq!(posix_spawn_file_actions_addclosefrom_np(&mut fa, 3), 0);
            assert_eq!(spawn_missing(&fa), crate::errno::ENOENT);
            let child = spawn_sh(c"exit 4", &fa).unwrap();
            assert_eq!(crate::sys::wait::WEXITSTATUS(wait_status(child)), 4);
            assert_eq!(posix_spawn_file_actions_destroy(&mut fa), 0);
        }
        VFORK_SHARES_MEMORY.store(0, Ordering::Relaxed);
    }

    #[test]
    fn pidfd_spawn_returns_a_waitable_descriptor() {
        let mut pidfd: c_int = -1;
        let mut argv = [c"true".as_ptr().cast_mut(), null_mut()];
        // SAFETY: `argv` is NULL-terminated.
        let rc = unsafe {
            pidfd_spawnp(
                &mut pidfd,
                c"true".as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                argv.as_mut_ptr(),
                core::ptr::null(),
            )
        };
        if rc == ENOSYS {
            assert!(!clone_pidfd_supported());
            return;
        }
        assert_eq!(rc, 0);
        assert!(pidfd >= 0);
        // SAFETY: `waitid` with a null `infop`.
        let raw = unsafe {
            syscall5(
                nr::WAITID,
                P_PIDFD as usize,
                pidfd as usize,
                0,
                WEXITED as usize,
                0,
            )
        };
        assert_eq!(decode(raw).ok(), Some(0));
        let _ = raw_close(pidfd);
    }

    #[test]
    fn cgroup_attribute_round_trips() {
        let mut attr = posix_spawnattr_t::default();
        let mut cg = 0;
        // SAFETY: `attr` and `cg` are live locals.
        unsafe {
            assert_eq!(posix_spawnattr_setcgroup_np(&mut attr, 7), 0);
            assert_eq!(posix_spawnattr_getcgroup_np(&attr, &mut cg), 0);
            assert_eq!(
                posix_spawnattr_setflags(&mut attr, POSIX_SPAWN_SETCGROUP),
                0
            );
        }
        assert_eq!(cg, 7);
    }
}
