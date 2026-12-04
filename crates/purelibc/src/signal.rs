//! Signals (`<signal.h>`): signal sets, masks, dispositions, and delivery.

use core::ffi::{c_int, c_uint, c_ulong, c_void};
use core::ptr::null_mut;

use pure_syscall::{nr, syscall2, syscall3, syscall4};
use purelibc_arch::sigreturn::purelibc_restore_rt;
pub use purelibc_core::signal::{
    NSIG, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART,
    SA_RESTORER, SA_SIGINFO, SIG_BLOCK, SIG_DFL, SIG_ERR, SIG_IGN, SIG_SETMASK, SIG_UNBLOCK,
    SIGABRT, SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGFPE, SIGHUP, SIGILL, SIGINT, SIGIO, SIGKILL,
    SIGPIPE, SIGPROF, SIGPWR, SIGQUIT, SIGRTMAX, SIGRTMIN, SIGSEGV, SIGSTOP, SIGSYS, SIGTERM,
    SIGTRAP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGUSR1, SIGUSR2, SIGVTALRM, SIGWINCH, SIGXCPU,
    SIGXFSZ, SS_DISABLE, SS_ONSTACK,
};
use purelibc_core::signal::{
    mask_for_procmask, sigaddset_safe, sigdelset_safe, sigemptyset_safe, sigfillset_safe,
    sigismember_safe, signal_description, valid_user_signal,
};

use crate::errno::{EFAULT, EINVAL, get_errno, set_errno};
use crate::ffi::cstr;
use crate::types::{pid_t, sigaction as c_sigaction, siginfo_t, sigset_t, stack_t, timespec};

/// Kernel `rt_sigaction` layout (32 bytes, 8-byte `sigset_t`).
#[repr(C)]
#[derive(Clone, Copy)]
struct KernelSigAction {
    handler: usize,
    flags: c_ulong,
    restorer: unsafe extern "C" fn(),
    mask: u64,
}

#[inline]
const fn size_of_kernel_sigset() -> usize {
    core::mem::size_of::<u64>()
}

/// Empties signal set `set`.
///
/// # Safety
///
/// `set` must be valid for writes of one `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigemptyset(set: *mut sigset_t) -> c_int {
    if set.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `set` is non-null and writable.
    sigemptyset_safe(unsafe { &mut *set });
    0
}

/// Fills signal set `set` with all user-maskable signals.
///
/// # Safety
///
/// `set` must be valid for writes of one `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigfillset(set: *mut sigset_t) -> c_int {
    if set.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `set` is non-null and writable.
    sigfillset_safe(unsafe { &mut *set });
    0
}

/// Adds signal `signum` to `set`.
///
/// # Safety
///
/// `set` must point to a valid, initialized `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigaddset(set: *mut sigset_t, signum: c_int) -> c_int {
    if set.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `set` is non-null and writable.
    match sigaddset_safe(unsafe { &mut *set }, signum) {
        Ok(()) => 0,
        Err(err) => {
            set_errno(err);
            -1
        }
    }
}

/// Removes signal `signum` from `set`.
///
/// # Safety
///
/// `set` must point to a valid, initialized `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigdelset(set: *mut sigset_t, signum: c_int) -> c_int {
    if set.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `set` is non-null and writable.
    match sigdelset_safe(unsafe { &mut *set }, signum) {
        Ok(()) => 0,
        Err(err) => {
            set_errno(err);
            -1
        }
    }
}

/// Tests whether `signum` is in `set`. Returns `1`, `0`, or `-1` with `errno = EINVAL`.
///
/// # Safety
///
/// `set` must point to a readable `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigismember(set: *const sigset_t, signum: c_int) -> c_int {
    if set.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `set` is non-null and readable.
    match sigismember_safe(unsafe { &*set }, signum) {
        Ok(present) => c_int::from(present),
        Err(err) => {
            set_errno(err);
            -1
        }
    }
}

/// Examines or changes blocked signals (`sigprocmask(2)`).
///
/// # Safety
///
/// `set` and `oldset` must each be null or valid pointers to `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigprocmask(
    how: c_int,
    set: *const sigset_t,
    oldset: *mut sigset_t,
) -> c_int {
    let kset: u64 = if set.is_null() {
        0
    } else {
        // SAFETY: `set` is non-null and readable.
        mask_for_procmask(how, unsafe { (*set).__val[0] })
    };
    let kset_ptr = if set.is_null() {
        0
    } else {
        (&raw const kset) as usize
    };
    let mut kold: u64 = 0;
    let kold_ptr = if oldset.is_null() {
        0
    } else {
        (&raw mut kold) as usize
    };
    // SAFETY: kernel accesses only the 8-byte words at `kset_ptr`/`kold_ptr` when non-zero.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            how as usize,
            kset_ptr,
            kold_ptr,
            size_of_kernel_sigset(),
        )
    };
    let rc = crate::ret_c_int(raw);
    if rc == 0 && !oldset.is_null() {
        let mut out = sigset_t::default();
        out.__val[0] = kold;
        // SAFETY: `oldset` is non-null and writable.
        unsafe { *oldset = out };
    }
    rc
}

/// Inspects or changes the action taken for `signum` (`sigaction(2)`).
///
/// # Safety
///
/// `act` and `oldact` must each be null or valid pointers to `struct sigaction`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigaction(
    signum: c_int,
    act: *const c_sigaction,
    oldact: *mut c_sigaction,
) -> c_int {
    if !valid_user_signal(signum) || signum == SIGKILL || signum == SIGSTOP {
        set_errno(EINVAL);
        return -1;
    }

    let mut kact = KernelSigAction {
        handler: 0,
        flags: 0,
        restorer: purelibc_restore_rt,
        mask: 0,
    };
    let kact_ptr = if act.is_null() {
        0
    } else {
        // SAFETY: `act` is non-null and readable.
        let a = unsafe { &*act };
        kact.handler = a.sa_handler;
        // Linux x86_64 requires `SA_RESTORER`; providing it on aarch64 as well is safe.
        kact.flags = (a.sa_flags | SA_RESTORER) as c_uint as c_ulong;
        kact.restorer = purelibc_restore_rt;
        kact.mask = mask_for_procmask(SIG_SETMASK, a.sa_mask.__val[0]);
        (&raw const kact) as usize
    };

    let mut kold = KernelSigAction {
        handler: 0,
        flags: 0,
        restorer: purelibc_restore_rt,
        mask: 0,
    };
    let kold_ptr = if oldact.is_null() {
        0
    } else {
        (&raw mut kold) as usize
    };

    // SAFETY: `kact_ptr`/`kold_ptr` point to valid 32-byte kernel sigaction structs or 0.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGACTION,
            signum as usize,
            kact_ptr,
            kold_ptr,
            size_of_kernel_sigset(),
        )
    };
    let rc = crate::ret_c_int(raw);
    if rc == 0 && !oldact.is_null() {
        let mut mask = sigset_t::default();
        mask.__val[0] = kold.mask;
        let out = c_sigaction {
            sa_handler: kold.handler,
            sa_mask: mask,
            sa_flags: kold.flags as c_int,
            sa_restorer: Some(kold.restorer),
        };
        // SAFETY: `oldact` is non-null and writable.
        unsafe { *oldact = out };
    }
    rc
}

/// Installs a BSD-style simple signal handler `handler` for `signum`.
///
/// # Safety
///
/// `handler` must be `SIG_DFL`, `SIG_IGN`, or an async-signal-safe `extern "C" fn(c_int)`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn signal(signum: c_int, handler: usize) -> usize {
    let act = c_sigaction {
        sa_handler: handler,
        sa_mask: sigset_t::default(),
        sa_flags: SA_RESTART,
        sa_restorer: None,
    };
    let mut old = c_sigaction {
        sa_handler: 0,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    // SAFETY: `act` and `old` are valid local structs.
    if unsafe { sigaction(signum, &act, &mut old) } < 0 {
        return SIG_ERR;
    }
    old.sa_handler
}

/// Defines or queries an alternate signal stack (`sigaltstack(2)`).
///
/// # Safety
///
/// `ss` and `old_ss` must each be null or valid pointers to `stack_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigaltstack(ss: *const stack_t, old_ss: *mut stack_t) -> c_int {
    // SAFETY: kernel validates both pointers (allowing null).
    let raw = unsafe { syscall2(nr::SIGALTSTACK, ss as usize, old_ss as usize) };
    crate::ret_c_int(raw)
}

/// Retrieves pending signals (`sigpending(2)`).
///
/// # Safety
///
/// `set` must point to a writable `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigpending(set: *mut sigset_t) -> c_int {
    if set.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let mut kset: u64 = 0;
    // SAFETY: `kset` is a valid 8-byte kernel sigset buffer.
    let raw = unsafe {
        syscall2(
            nr::RT_SIGPENDING,
            (&raw mut kset) as usize,
            size_of_kernel_sigset(),
        )
    };
    let rc = crate::ret_c_int(raw);
    if rc == 0 {
        let mut out = sigset_t::default();
        out.__val[0] = kset;
        // SAFETY: `set` is non-null and writable.
        unsafe { *set = out };
    }
    rc
}

/// Replaces the signal mask temporarily and waits for a signal (`sigsuspend(2)`).
///
/// # Safety
///
/// `mask` must point to a readable `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigsuspend(mask: *const sigset_t) -> c_int {
    if mask.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `mask` is non-null and readable.
    let kmask: u64 = unsafe { (*mask).__val[0] };
    // SAFETY: `kmask` is a valid 8-byte kernel sigset buffer.
    let raw = unsafe {
        syscall2(
            nr::RT_SIGSUSPEND,
            (&raw const kmask) as usize,
            size_of_kernel_sigset(),
        )
    };
    crate::ret_c_int(raw)
}

/// Synchronously waits for one of the signals in `set` up to `timeout` (`sigtimedwait(2)`).
///
/// # Safety
///
/// `set` must be readable; `info` and `timeout` must each be null or valid pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigtimedwait(
    set: *const sigset_t,
    info: *mut siginfo_t,
    timeout: *const timespec,
) -> c_int {
    if set.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `set` is non-null and readable.
    let kset: u64 = unsafe { (*set).__val[0] };
    // SAFETY: kernel reads 8 bytes from `kset`, checks `info` and `timeout`.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGTIMEDWAIT,
            (&raw const kset) as usize,
            info as usize,
            timeout as usize,
            size_of_kernel_sigset(),
        )
    };
    crate::ret_c_int(raw)
}

/// Synchronously waits for a signal in `set` and populates `info`.
///
/// # Safety
///
/// `set` must be readable; `info` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigwaitinfo(set: *const sigset_t, info: *mut siginfo_t) -> c_int {
    // SAFETY: forwarded with null `timeout`.
    unsafe { sigtimedwait(set, info, core::ptr::null()) }
}

/// Synchronously waits for a signal in `set` and stores its number in `*sig`.
///
/// # Safety
///
/// `set` must be readable and `sig` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigwait(set: *const sigset_t, sig: *mut c_int) -> c_int {
    if sig.is_null() {
        return EINVAL;
    }
    let saved_errno = get_errno();
    // SAFETY: `set` is readable; `info` is null.
    let rc = unsafe { sigtimedwait(set, null_mut(), core::ptr::null()) };
    if rc > 0 {
        // SAFETY: `sig` is non-null and writable.
        unsafe { *sig = rc };
        set_errno(saved_errno);
        0
    } else {
        let err = get_errno();
        set_errno(saved_errno);
        err
    }
}

/// Sends `sig` to process `pid`. Returns `0`, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn kill(pid: pid_t, sig: c_int) -> c_int {
    // SAFETY: `kill` takes no pointer arguments.
    let raw = unsafe { syscall2(nr::KILL, pid as isize as usize, sig as usize) };
    crate::ret_c_int(raw)
}

/// Sends `sig` to process group `pgrp`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn killpg(pgrp: pid_t, sig: c_int) -> c_int {
    if pgrp < 0 {
        set_errno(EINVAL);
        return -1;
    }
    kill(-pgrp, sig)
}

/// Sends `sig` to the calling process. Returns `0`, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn raise(sig: c_int) -> c_int {
    let tid = crate::unistd::gettid();
    let pid = crate::unistd::getpid();
    // SAFETY: `tgkill` takes no pointer arguments.
    let raw = unsafe { syscall3(nr::TGKILL, pid as usize, tid as usize, sig as usize) };
    crate::ret_c_int(raw)
}

/// Writes `s` (if non-empty) and the signal description for `sig` to stderr.
///
/// # Safety
///
/// `s`, if non-null, must point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn psignal(sig: c_int, s: *const core::ffi::c_char) {
    // SAFETY: `s` is null or NUL-terminated per caller's contract.
    if let Some(prefix) = unsafe { cstr(s) }
        && !prefix.is_empty()
    {
        // SAFETY: valid slice bytes.
        let _ = unsafe { crate::unistd::write(2, prefix.as_ptr().cast(), prefix.len()) };
        // SAFETY: static byte literal.
        let _ = unsafe { crate::unistd::write(2, b": ".as_ptr().cast(), 2) };
    }
    let desc = signal_description(sig);
    // SAFETY: `desc` is a valid byte slice.
    let _ = unsafe { crate::unistd::write(2, desc.as_ptr().cast(), desc.len()) };
    // SAFETY: static newline literal.
    let _ = unsafe { crate::unistd::write(2, b"\n".as_ptr().cast(), 1) };
}

/// Silences unused `c_void` if not referenced directly outside tests.
const _: Option<*mut c_void> = None;

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, Ordering};

    static HANDLED: AtomicBool = AtomicBool::new(false);

    extern "C" fn usr1_handler(sig: c_int) {
        if sig == SIGUSR1 {
            HANDLED.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn sigaction_and_raise_deliver_signal_and_return_cleanly() {
        HANDLED.store(false, Ordering::SeqCst);
        let act = c_sigaction {
            sa_handler: usr1_handler as *const () as usize,
            sa_mask: sigset_t::default(),
            sa_flags: 0,
            sa_restorer: None,
        };
        let mut old = c_sigaction {
            sa_handler: 0,
            sa_mask: sigset_t::default(),
            sa_flags: 0,
            sa_restorer: None,
        };
        // SAFETY: installing a real handler for `SIGUSR1` and saving the old one.
        assert_eq!(unsafe { sigaction(SIGUSR1, &act, &mut old) }, 0);
        assert_eq!(raise(SIGUSR1), 0);
        assert!(HANDLED.load(Ordering::SeqCst));
        // SAFETY: restoring previous disposition.
        assert_eq!(unsafe { sigaction(SIGUSR1, &old, null_mut()) }, 0);
    }

    #[test]
    fn sigset_operations_manipulate_bits() {
        let mut set = sigset_t::default();
        // SAFETY: `set` is valid and writable.
        unsafe {
            assert_eq!(sigemptyset(&mut set), 0);
            assert_eq!(sigismember(&set, SIGTERM), 0);
            assert_eq!(sigaddset(&mut set, SIGTERM), 0);
            assert_eq!(sigismember(&set, SIGTERM), 1);
            assert_eq!(sigdelset(&mut set, SIGTERM), 0);
            assert_eq!(sigismember(&set, SIGTERM), 0);
        }
    }
}
