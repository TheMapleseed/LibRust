//! POSIX process spawning (`<spawn.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_short};
use core::ptr::{self, null_mut};

pub use purelibc_core::io_events::{
    POSIX_SPAWN_RESETIDS, POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSCHEDPARAM,
    POSIX_SPAWN_SETSCHEDULER, POSIX_SPAWN_SETSID, POSIX_SPAWN_SETSIGDEF, POSIX_SPAWN_SETSIGMASK,
    POSIX_SPAWN_USEVFORK, posix_spawn_file_actions_t, posix_spawnattr_t,
};
use purelibc_core::pthread::sched_param;

use crate::errno::{EBADF, EINTR, EINVAL, ENOMEM, get_errno};
use crate::fcntl::{F_DUPFD_CLOEXEC, O_CLOEXEC, fcntl, openat_raw};
use crate::malloc::{free, malloc, realloc};
use crate::sched::{sched_setparam, sched_setscheduler};
use crate::signal::{SIG_DFL, SIG_SETMASK, sigaction as c_sigaction, sigismember, sigprocmask};
use crate::string::{memcpy, strlen};
use crate::sys::wait::waitpid;
use crate::types::{mode_t, pid_t, sigaction, sigset_t};
use crate::unistd::{
    _exit, chdir, close, dup2, environ, execve, execvpe, fchdir, fork, getgid, getuid, pipe2, read,
    setgid, setpgid, setsid, setuid, write,
};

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
        | POSIX_SPAWN_USEVFORK
        | POSIX_SPAWN_SETSID;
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
    if !fa.__actions.is_null() {
        let used = fa.__used.max(0) as usize;
        let ptr = fa.__actions.cast::<SpawnAction>();
        for i in 0..used {
            // SAFETY: elements `0..used` are initialized `SpawnAction` values.
            match unsafe { *ptr.add(i) } {
                SpawnAction::Open { path, .. } | SpawnAction::Chdir { path } => {
                    if !path.is_null() {
                        // SAFETY: `path` was allocated via `clone_cstr`.
                        unsafe { free(path.cast()) };
                    }
                }
                SpawnAction::Close { .. }
                | SpawnAction::Dup2 { .. }
                | SpawnAction::Fchdir { .. } => {}
            }
        }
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
    if fd < 0 {
        return EBADF;
    }
    // SAFETY: `file_actions` is initialized and valid.
    unsafe { push_action(&mut *file_actions, SpawnAction::Close { fd }) }
}

/// Queues `dup2(fd, newfd)` in the spawned child.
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
    if fd < 0 || newfd < 0 {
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
    if fd < 0 {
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

/// Queues `chdir(path)` in the spawned child (`posix_spawn_file_actions_addchdir_np`).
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

/// Queues `fchdir(fd)` in the spawned child (`posix_spawn_file_actions_addfchdir_np`).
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
    if fd < 0 {
        return EBADF;
    }
    // SAFETY: `file_actions` is initialized.
    unsafe { push_action(&mut *file_actions, SpawnAction::Fchdir { fd }) }
}

// ---------------------------------------------------------------------------
// Spawning implementation
// ---------------------------------------------------------------------------

unsafe fn apply_attributes(attr: &posix_spawnattr_t) -> c_int {
    let flags = attr.__flags;
    if (flags & POSIX_SPAWN_SETSID) != 0 && setsid() < 0 {
        return get_errno();
    }
    if (flags & POSIX_SPAWN_SETPGROUP) != 0 && setpgid(0, attr.__pgrp) < 0 {
        return get_errno();
    }
    if (flags & POSIX_SPAWN_RESETIDS) != 0 && (setgid(getgid()) < 0 || setuid(getuid()) < 0) {
        return get_errno();
    }
    if (flags & POSIX_SPAWN_SETSIGDEF) != 0 {
        let dfl = sigaction {
            sa_handler: SIG_DFL,
            sa_mask: sigset_t::default(),
            sa_flags: 0,
            sa_restorer: None,
        };
        for sig in 1..65 {
            // SAFETY: `attr.__sd` is a valid `sigset_t`.
            if unsafe { sigismember(&attr.__sd, sig) } == 1 {
                // SAFETY: `dfl` is a valid `sigaction`.
                let _ = unsafe { c_sigaction(sig, &dfl, null_mut()) };
            }
        }
    }
    if (flags & POSIX_SPAWN_SETSIGMASK) != 0 {
        // SAFETY: `attr.__ss` is a valid `sigset_t`.
        if unsafe { sigprocmask(SIG_SETMASK, &attr.__ss, null_mut()) } < 0 {
            return get_errno();
        }
    }
    if (flags & POSIX_SPAWN_SETSCHEDULER) != 0 {
        // SAFETY: `attr.__sp` is a valid `sched_param`.
        if unsafe { sched_setscheduler(0, attr.__policy, &attr.__sp) } < 0 {
            return get_errno();
        }
    } else if (flags & POSIX_SPAWN_SETSCHEDPARAM) != 0 {
        // SAFETY: `attr.__sp` is a valid `sched_param`.
        if unsafe { sched_setparam(0, &attr.__sp) } < 0 {
            return get_errno();
        }
    }
    0
}

unsafe fn apply_file_actions(fa: &posix_spawn_file_actions_t) -> c_int {
    let used = fa.__used.max(0) as usize;
    let ptr = fa.__actions.cast::<SpawnAction>();
    for i in 0..used {
        // SAFETY: `0..used` are initialized actions.
        match unsafe { *ptr.add(i) } {
            SpawnAction::Close { fd } => {
                // SAFETY: caller requested closing `fd`.
                let _ = unsafe { close(fd) };
            }
            SpawnAction::Dup2 { fd, newfd } => {
                if fd == newfd {
                    // SAFETY: `F_GETFD` takes no trailing argument.
                    if unsafe { fcntl(fd, crate::fcntl::F_GETFD) } < 0 {
                        return get_errno();
                    }
                } else if dup2(fd, newfd) < 0 {
                    return get_errno();
                }
            }
            SpawnAction::Open {
                fd,
                path,
                oflag,
                mode,
            } => {
                // SAFETY: `path` is NUL-terminated.
                let opened = unsafe { openat_raw(crate::fcntl::AT_FDCWD, path, oflag, mode) };
                if opened < 0 {
                    return get_errno();
                }
                if opened != fd {
                    if dup2(opened, fd) < 0 {
                        let e = get_errno();
                        // SAFETY: close temp fd on error.
                        let _ = unsafe { close(opened) };
                        return e;
                    }
                    // SAFETY: close temporary fd.
                    let _ = unsafe { close(opened) };
                }
            }
            SpawnAction::Chdir { path } => {
                // SAFETY: `path` is NUL-terminated.
                if unsafe { chdir(path) } < 0 {
                    return get_errno();
                }
            }
            SpawnAction::Fchdir { fd } => {
                if fchdir(fd) < 0 {
                    return get_errno();
                }
            }
        }
    }
    0
}

unsafe fn spawn_common(
    pid: *mut pid_t,
    path: *const c_char,
    file_actions: *const posix_spawn_file_actions_t,
    attrp: *const posix_spawnattr_t,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
    search_path: bool,
) -> c_int {
    if path.is_null() || argv.is_null() {
        return EINVAL;
    }

    // Determine an error-pipe descriptor higher than any explicit fd in `file_actions`
    // so `addclose` / `adddup2` / `addopen` cannot clobber it.
    let mut min_err_fd = 16;
    if !file_actions.is_null() {
        // SAFETY: `file_actions` is initialized.
        let fa = unsafe { &*file_actions };
        let used = fa.__used.max(0) as usize;
        let ptr = fa.__actions.cast::<SpawnAction>();
        for i in 0..used {
            // SAFETY: `0..used` are valid entries.
            match unsafe { *ptr.add(i) } {
                SpawnAction::Close { fd }
                | SpawnAction::Open { fd, .. }
                | SpawnAction::Fchdir { fd } => {
                    min_err_fd = min_err_fd.max(fd + 1);
                }
                SpawnAction::Dup2 { fd, newfd } => {
                    min_err_fd = min_err_fd.max(fd + 1).max(newfd + 1);
                }
                SpawnAction::Chdir { .. } => {}
            }
        }
    }

    let mut pipefds = [0 as c_int; 2];
    // SAFETY: `pipefds` has space for 2 descriptors.
    if unsafe { pipe2(pipefds.as_mut_ptr(), O_CLOEXEC) } < 0 {
        return get_errno();
    }
    let err_r = pipefds[0];
    let mut err_w = pipefds[1];
    if err_w < min_err_fd {
        // SAFETY: `F_DUPFD_CLOEXEC` expects one `c_int` minimum fd argument.
        let moved = unsafe { fcntl(err_w, F_DUPFD_CLOEXEC, min_err_fd) };
        if moved >= 0 {
            // SAFETY: replace lower `err_w` with `moved`.
            let _ = unsafe { close(err_w) };
            err_w = moved;
        }
    }

    let child = fork();
    if child < 0 {
        let e = get_errno();
        // SAFETY: descriptors opened above.
        unsafe {
            let _ = close(err_r);
            let _ = close(err_w);
        }
        return e;
    }

    if child == 0 {
        // SAFETY: child closes read end.
        let _ = unsafe { close(err_r) };
        if !attrp.is_null() {
            // SAFETY: `attrp` points to initialized `posix_spawnattr_t`.
            let e = unsafe { apply_attributes(&*attrp) };
            if e != 0 {
                // SAFETY: write errno to parent over cloexec pipe.
                let _ =
                    unsafe { write(err_w, (&raw const e).cast(), core::mem::size_of::<c_int>()) };
                _exit(127);
            }
        }
        if !file_actions.is_null() {
            // SAFETY: `file_actions` points to initialized `posix_spawn_file_actions_t`.
            let e = unsafe { apply_file_actions(&*file_actions) };
            if e != 0 {
                // SAFETY: write errno to parent over cloexec pipe.
                let _ =
                    unsafe { write(err_w, (&raw const e).cast(), core::mem::size_of::<c_int>()) };
                _exit(127);
            }
        }

        let effective_envp = if envp.is_null() {
            // SAFETY: fallback to global `environ` when caller passes null.
            unsafe { environ }
        } else {
            envp
        };
        // SAFETY: `path`, `argv`, and `effective_envp` match `execve`/`execvpe` contracts.
        unsafe {
            if search_path {
                let _ = execvpe(path, argv, effective_envp);
            } else {
                let _ = execve(path, argv, effective_envp);
            }
        }
        let e = get_errno();
        // SAFETY: write exec failure errno before `_exit`.
        let _ = unsafe { write(err_w, (&raw const e).cast(), core::mem::size_of::<c_int>()) };
        _exit(127);
    }

    // SAFETY: parent closes write end and waits for either EOF (`exec` succeeded) or errno.
    unsafe {
        let _ = close(err_w);
        let mut child_err: c_int = 0;
        let need = core::mem::size_of::<c_int>();
        let mut got = 0usize;
        loop {
            let n = read(
                err_r,
                (&raw mut child_err).cast::<u8>().add(got).cast(),
                need - got,
            );
            if n < 0 {
                if get_errno() == EINTR {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            got += n as usize;
            if got >= need {
                break;
            }
        }
        let _ = close(err_r);
        if got == need {
            let mut status: c_int = 0;
            let _ = waitpid(child, &mut status, 0);
            return child_err;
        }
        if !pid.is_null() {
            *pid = child;
        }
    }
    0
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
    // SAFETY: forwarded to `spawn_common`.
    unsafe { spawn_common(pid, path, file_actions, attrp, argv, envp, false) }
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
    // SAFETY: forwarded to `spawn_common`.
    unsafe { spawn_common(pid, file, file_actions, attrp, argv, envp, true) }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut status: c_int = 0;
        // SAFETY: `status` is valid on stack.
        assert_eq!(unsafe { waitpid(child, &mut status, 0) }, child);
        assert_eq!(status, 0);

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
    }
}
