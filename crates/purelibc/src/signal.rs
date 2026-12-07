//! Signals (`<signal.h>`): signal sets, masks, dispositions, and delivery.

use core::ffi::{c_int, c_uint, c_ulong, c_void};
use core::ptr::null_mut;

use pure_syscall::{nr, syscall2, syscall3, syscall4};
use purelibc_arch::sigreturn::purelibc_restore_rt;
pub use purelibc_core::signal::{
    BUS_ADRALN, BUS_ADRERR, BUS_OBJERR, CLD_CONTINUED, CLD_DUMPED, CLD_EXITED, CLD_KILLED,
    CLD_STOPPED, CLD_TRAPPED, FPE_FLTDIV, FPE_FLTINV, FPE_FLTOVF, FPE_FLTRES, FPE_FLTSUB,
    FPE_FLTUND, FPE_INTDIV, FPE_INTOVF, ILL_BADSTK, ILL_COPROC, ILL_ILLADR, ILL_ILLOPC, ILL_ILLOPN,
    ILL_ILLTRP, ILL_PRVOPC, ILL_PRVREG, MINSIGSTKSZ, NSIG, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER,
    SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_RESTORER, SA_SIGINFO, SEGV_ACCERR, SEGV_MAPERR,
    SI_ASYNCIO, SI_MESGQ, SI_QUEUE, SI_TIMER, SI_USER, SIG_BLOCK, SIG_DFL, SIG_ERR, SIG_HOLD,
    SIG_IGN, SIG_SETMASK, SIG_UNBLOCK, SIGABRT, SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGEV_NONE,
    SIGEV_SIGNAL, SIGEV_THREAD, SIGFPE, SIGHUP, SIGILL, SIGINT, SIGIO, SIGKILL, SIGPIPE, SIGPROF,
    SIGPWR, SIGQUIT, SIGRTMAX, SIGRTMIN, SIGSEGV, SIGSTKSZ, SIGSTOP, SIGSYS, SIGTERM, SIGTRAP,
    SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGUSR1, SIGUSR2, SIGVTALRM, SIGWINCH, SIGXCPU, SIGXFSZ,
    SS_DISABLE, SS_ONSTACK, TRAP_BRKPT, TRAP_TRACE, mcontext_t, ucontext_t,
};
use purelibc_core::signal::{
    format_signal_text, mask_for_procmask, sigaddset_safe, sigdelset_safe, sigemptyset_safe,
    sigfillset_safe, sigismember_safe, valid_user_signal,
};
pub use purelibc_core::types::{SigevThread, SigevUn, sigevent, sigval};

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
/// Matches Linux glibc/musl `signal(2)`: the handler stays installed (not
/// one-shot) and interrupted syscalls restart (`SA_RESTART`). Use
/// [`siginterrupt`] or [`sigaction`] when `EINTR` visibility is required.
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
        crate::pthread::syscall_cp(
            nr::RT_SIGSUSPEND,
            (&raw const kmask) as usize,
            size_of_kernel_sigset(),
            0,
            0,
            0,
            0,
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
        crate::pthread::syscall_cp(
            nr::RT_SIGTIMEDWAIT,
            (&raw const kset) as usize,
            info as usize,
            timeout as usize,
            size_of_kernel_sigset(),
            0,
            0,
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

/// Sends `sig` to the calling thread (`raise(3)`), blocking signals across
/// `(getpid, gettid, tgkill)` so an async `fork()` in a signal handler cannot race.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn raise(sig: c_int) -> c_int {
    let mut old_mask = 0u64;
    let all_user_mask = !purelibc_core::signal::INTERNAL_SIG_MASK;
    // SAFETY: kernel reads `all_user_mask` and writes `old_mask` on stack.
    let _ = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            SIG_BLOCK as usize,
            (&raw const all_user_mask) as usize,
            (&raw mut old_mask) as usize,
            size_of_kernel_sigset(),
        )
    };
    let tid = crate::unistd::gettid();
    let pid = crate::unistd::getpid();
    // SAFETY: `tgkill` takes no pointer arguments.
    let raw = unsafe { syscall3(nr::TGKILL, pid as usize, tid as usize, sig as usize) };
    let rc = crate::ret_c_int(raw);
    // SAFETY: restoring previous signal mask from stack `old_mask`.
    let _ = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            SIG_SETMASK as usize,
            (&raw const old_mask) as usize,
            0,
            size_of_kernel_sigset(),
        )
    };
    rc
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
    let mut desc = [0u8; 64];
    let desc_len = format_signal_text(sig, &mut desc);
    // SAFETY: `desc[..desc_len]` is initialised text inside the local buffer.
    let _ = unsafe { crate::unistd::write(2, desc.as_ptr().cast(), desc_len) };
    // SAFETY: static newline literal.
    let _ = unsafe { crate::unistd::write(2, b"\n".as_ptr().cast(), 1) };
}

/// Writes `s` (if non-empty) and the signal description for `pinfo->si_signo` to stderr.
///
/// # Safety
///
/// `pinfo` must point to a valid `siginfo_t` (or be null); `s`, if non-null, must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn psiginfo(pinfo: *const siginfo_t, s: *const core::ffi::c_char) {
    let sig = if pinfo.is_null() {
        -1
    } else {
        // SAFETY: `pinfo` is non-null and readable.
        unsafe { (*pinfo).si_signo }
    };
    // SAFETY: forwarded to `psignal` with caller's `s`.
    unsafe { psignal(sig, s) };
}

/// Controls whether `sig` restarts interrupted system calls (`siginterrupt(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn siginterrupt(sig: c_int, flag: c_int) -> c_int {
    let mut act = c_sigaction {
        sa_handler: 0,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    // SAFETY: `act` is writable and valid.
    if unsafe { sigaction(sig, core::ptr::null(), &mut act) } < 0 {
        return -1;
    }
    if flag != 0 {
        act.sa_flags &= !SA_RESTART;
    } else {
        act.sa_flags |= SA_RESTART;
    }
    // SAFETY: `act` is readable and valid.
    unsafe { sigaction(sig, &act, null_mut()) }
}

/// Adds `sig` to the calling thread's signal mask (`sighold`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sighold(sig: c_int) -> c_int {
    let mut set = sigset_t::default();
    // SAFETY: `set` is valid and writable.
    if unsafe { sigaddset(&mut set, sig) } < 0 {
        return -1;
    }
    // SAFETY: `set` is valid and readable.
    unsafe { sigprocmask(SIG_BLOCK, &set, null_mut()) }
}

/// Removes `sig` from the calling thread's signal mask (`sigrelse`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigrelse(sig: c_int) -> c_int {
    let mut set = sigset_t::default();
    // SAFETY: `set` is valid and writable.
    if unsafe { sigaddset(&mut set, sig) } < 0 {
        return -1;
    }
    // SAFETY: `set` is valid and readable.
    unsafe { sigprocmask(SIG_UNBLOCK, &set, null_mut()) }
}

/// Sets the disposition of `sig` to `SIG_IGN` (`sigignore`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigignore(sig: c_int) -> c_int {
    let act = c_sigaction {
        sa_handler: SIG_IGN,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    // SAFETY: `act` is readable and valid.
    unsafe { sigaction(sig, &act, null_mut()) }
}

/// Temporarily removes `sig` from the signal mask and suspends until a signal arrives (`sigpause`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigpause(sig: c_int) -> c_int {
    if !valid_user_signal(sig) {
        set_errno(EINVAL);
        return -1;
    }
    let mut old = sigset_t::default();
    // SAFETY: `old` is writable.
    if unsafe { sigprocmask(0, core::ptr::null(), &mut old) } < 0 {
        return -1;
    }
    // SAFETY: `old` is writable and initialized.
    if unsafe { sigdelset(&mut old, sig) } < 0 {
        return -1;
    }
    // SAFETY: `old` is readable and valid.
    unsafe { sigsuspend(&old) }
}

/// Legacy System V signal disposition setter (`sigset(3)`).
///
/// # Safety
///
/// `disp` must be `SIG_DFL`, `SIG_IGN`, `SIG_HOLD`, or a valid signal handler function pointer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigset(sig: c_int, disp: usize) -> usize {
    if !valid_user_signal(sig) || sig == SIGKILL || sig == SIGSTOP {
        set_errno(EINVAL);
        return SIG_ERR;
    }
    let mut set = sigset_t::default();
    // SAFETY: `set` is valid and writable.
    if unsafe { sigaddset(&mut set, sig) } < 0 {
        return SIG_ERR;
    }
    let mut old_mask = sigset_t::default();
    // SAFETY: `old_mask` is writable.
    if unsafe { sigprocmask(0, core::ptr::null(), &mut old_mask) } < 0 {
        return SIG_ERR;
    }
    // SAFETY: `old_mask` is readable.
    let was_blocked = unsafe { sigismember(&old_mask, sig) } == 1;
    let mut old_act = c_sigaction {
        sa_handler: 0,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    if disp == SIG_HOLD {
        // SAFETY: `old_act` is writable.
        if unsafe { sigaction(sig, core::ptr::null(), &mut old_act) } < 0 {
            return SIG_ERR;
        }
        // SAFETY: `set` is readable.
        if unsafe { sigprocmask(SIG_BLOCK, &set, null_mut()) } < 0 {
            return SIG_ERR;
        }
    } else {
        let act = c_sigaction {
            sa_handler: disp,
            sa_mask: sigset_t::default(),
            sa_flags: 0,
            sa_restorer: None,
        };
        // SAFETY: `act` is readable and `old_act` is writable.
        if unsafe { sigaction(sig, &act, &mut old_act) } < 0 {
            return SIG_ERR;
        }
        if was_blocked {
            // SAFETY: `set` is readable.
            if unsafe { sigprocmask(SIG_UNBLOCK, &set, null_mut()) } < 0 {
                return SIG_ERR;
            }
        }
    }
    if was_blocked {
        SIG_HOLD
    } else {
        old_act.sa_handler
    }
}

/// Queues signal `sig` with associated payload `value` to `pid` (`sigqueue(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigqueue(pid: pid_t, sig: c_int, value: sigval) -> c_int {
    if !(0..NSIG).contains(&sig) {
        set_errno(EINVAL);
        return -1;
    }
    let mut info = siginfo_t::default();
    info.si_signo = sig;
    info.si_code = SI_QUEUE;
    let sender_pid = crate::unistd::getpid() as u32 as u64;
    let sender_uid = crate::unistd::getuid() as u32 as u64;
    info._fields[0] = sender_pid | (sender_uid << 32);
    // SAFETY: reading `sival_ptr` reads the full 8-byte union representation on 64-bit Linux.
    info._fields[1] = unsafe { value.sival_ptr as usize as u64 };
    // SAFETY: `info` is valid 128-byte `siginfo_t`.
    let raw = unsafe {
        syscall3(
            nr::RT_SIGQUEUEINFO,
            pid as isize as usize,
            sig as usize,
            (&raw const info) as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Sends signal `sig` to thread `tid` (`tkill(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tkill(tid: pid_t, sig: c_int) -> c_int {
    // SAFETY: `tkill` takes scalar integer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::TKILL, tid as isize as usize, sig as usize) })
}

/// Sends signal `sig` to thread `tid` in thread group `tgid` (`tgkill(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tgkill(tgid: pid_t, tid: pid_t, sig: c_int) -> c_int {
    // SAFETY: `tgkill` takes scalar integer arguments.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::TGKILL,
            tgid as isize as usize,
            tid as isize as usize,
            sig as usize,
        )
    })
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
