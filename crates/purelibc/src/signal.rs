//! Signals (`<signal.h>`): signal sets, masks, dispositions, and delivery.

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::ptr::null_mut;

use pure_syscall::{decode, nr, syscall0, syscall2, syscall3, syscall4};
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
    INTERNAL_SIG_MASK, format_signal_text, mask_for_procmask, sigaddset_safe, sigdelset_safe,
    sigemptyset_safe, sigfillset_safe, sigismember_safe, sigset_and, sigset_from_old_mask,
    sigset_is_empty, sigset_old_mask, sigset_or, sigset_raw_bit, valid_user_signal,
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

/// Returns 1 if `set` contains no signals, 0 if it does, or -1 with
/// `errno = EINVAL` for a null `set`.
///
/// # Safety
///
/// `set` must be null or point to a readable `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigisemptyset(set: *const sigset_t) -> c_int {
    if set.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `set` is non-null and readable.
    c_int::from(sigset_is_empty(unsafe { &*set }))
}

/// Applies `op` to `left` and `right` and stores the result in `dest`; the
/// operands are copied first, so `dest` may alias either of them.
///
/// # Safety
///
/// Each pointer must be null or valid for one `sigset_t`.
unsafe fn combine_sigsets(
    dest: *mut sigset_t,
    left: *const sigset_t,
    right: *const sigset_t,
    op: fn(&sigset_t, &sigset_t) -> sigset_t,
) -> c_int {
    if dest.is_null() || left.is_null() || right.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: all three pointers are non-null and valid per the contract.
    unsafe {
        let (l, r) = (left.read(), right.read());
        dest.write(op(&l, &r));
    }
    0
}

/// Stores the intersection of `left` and `right` in `dest` (GNU).
///
/// # Safety
///
/// Each pointer must be null or valid for one `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigandset(
    dest: *mut sigset_t,
    left: *const sigset_t,
    right: *const sigset_t,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe { combine_sigsets(dest, left, right, sigset_and) }
}

/// Stores the union of `left` and `right` in `dest` (GNU).
///
/// # Safety
///
/// Each pointer must be null or valid for one `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigorset(
    dest: *mut sigset_t,
    left: *const sigset_t,
    right: *const sigset_t,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe { combine_sigsets(dest, left, right, sigset_or) }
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

/// Blocks every signal, the internal ones included, in the calling thread and
/// returns the previous kernel mask (glibc `internal_signal_block_all`).
///
/// Fail-closed: if `rt_sigprocmask` fails the process aborts rather than
/// continuing with an open raise/fork race window or a half-applied mask.
/// Never touches `errno`.
pub(crate) fn block_all_signals_raw() -> u64 {
    let full = u64::MAX;
    let mut old = 0u64;
    // SAFETY: the kernel reads `full` and writes `old`, both live 8-byte words.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            SIG_BLOCK as usize,
            (&raw const full) as usize,
            (&raw mut old) as usize,
            size_of_kernel_sigset(),
        )
    };
    if decode(raw).is_err() {
        // Cannot guarantee the raise/fork critical section or create trampoline.
        // Do not call `abort()`: it begins with `raise(SIGABRT)` → `raise_direct`
        // → this helper again, which would recurse if the mask syscall stays
        // failing (e.g. seccomp `EPERM`). Trap and `_exit` instead.
        fatal_signal_mask_failure();
    }
    old
}

/// Installs the kernel mask `mask` verbatim, internal signals included
/// (glibc `internal_sigprocmask`).
///
/// Fail-closed: a failed restore after `block_all_signals_raw` would leave
/// `SIGCANCEL`/`SIGSETXID` blocked forever — abort rather than desync setxid.
/// Never touches `errno`.
pub(crate) fn set_signal_mask_raw(mask: u64) {
    // SAFETY: the kernel reads one live 8-byte word.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            SIG_SETMASK as usize,
            (&raw const mask) as usize,
            0,
            size_of_kernel_sigset(),
        )
    };
    if decode(raw).is_err() {
        fatal_signal_mask_failure();
    }
}

/// Ends the process without going through [`crate::stdlib::abort`] / `raise`,
/// so a broken `rt_sigprocmask` cannot recurse through `raise_direct`.
#[inline(never)]
fn fatal_signal_mask_failure() -> ! {
    crate::stdlib::abort_instruction();
    crate::unistd::_exit(127);
}

/// Returns the kernel's handler for `sig` (`SIG_DFL`, `SIG_IGN` or a function),
/// or the error `rt_sigaction` failed with. Never touches `errno`.
pub(crate) fn kernel_handler(sig: c_int) -> Result<usize, c_int> {
    let mut old = KernelSigAction {
        handler: 0,
        flags: 0,
        restorer: purelibc_restore_rt,
        mask: 0,
    };
    // SAFETY: the kernel writes one 32-byte sigaction into `old`.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGACTION,
            sig as usize,
            0,
            (&raw mut old) as usize,
            size_of_kernel_sigset(),
        )
    };
    decode(raw).map(|_| old.handler).map_err(|e| e.0)
}

/// Sets `sig` to `handler` (`SIG_DFL` or `SIG_IGN`) with an empty mask and no
/// flags, internal signals included. Never touches `errno`, so it is usable
/// from a `CLONE_VM` child (glibc `__libc_sigaction`).
pub(crate) fn set_kernel_handler(sig: c_int, handler: usize) -> Result<(), c_int> {
    let act = KernelSigAction {
        handler,
        flags: SA_RESTORER as c_uint as c_ulong,
        restorer: purelibc_restore_rt,
        mask: 0,
    };
    // SAFETY: the kernel reads one 32-byte sigaction from `act`.
    let raw = unsafe {
        syscall4(
            nr::RT_SIGACTION,
            sig as usize,
            (&raw const act) as usize,
            0,
            size_of_kernel_sigset(),
        )
    };
    decode(raw).map(|_| ()).map_err(|e| e.0)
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

/// Kernel `sigset_t` word with libc-internal signals cleared (glibc strips
/// `SIGCANCEL` / `SIGSETXID` from temporary masks so `set*id` cannot be blocked).
#[inline]
pub(crate) fn kernel_sigmask_stripped(set: *const sigset_t) -> Option<u64> {
    if set.is_null() {
        return None;
    }
    // SAFETY: `set` is non-null and readable for one `sigset_t`.
    Some(unsafe { (*set).__val[0] } & !INTERNAL_SIG_MASK)
}

/// Replaces the signal mask temporarily and waits for a signal (`sigsuspend(2)`).
///
/// # Safety
///
/// `mask` must point to a readable `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigsuspend(mask: *const sigset_t) -> c_int {
    let Some(kmask) = kernel_sigmask_stripped(mask) else {
        set_errno(EFAULT);
        return -1;
    };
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
    // SAFETY: `set` is non-null and readable. Strip libc-internal signals so a
    // wait cannot dequeue SIGCANCEL / SIGSETXID (glibc `INTERNAL_SYSCALL` mask).
    let kset: u64 = unsafe { (*set).__val[0] } & !purelibc_core::signal::INTERNAL_SIG_MASK;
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
    // Signal 0: existence check. Reject libc-internal signals (setxid/cancel).
    if sig != 0 && !valid_user_signal(sig) {
        set_errno(EINVAL);
        return -1;
    }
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

/// Lowest realtime signal not yet handed out by [`__libc_allocate_rtsig`].
static CURRENT_RTMIN: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(SIGRTMIN);
/// Highest realtime signal not yet handed out by [`__libc_allocate_rtsig`].
static CURRENT_RTMAX: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(SIGRTMAX);

/// Current lowest application realtime signal (`SIGRTMIN` in `<signal.h>`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libc_current_sigrtmin() -> c_int {
    CURRENT_RTMIN.load(core::sync::atomic::Ordering::Acquire)
}

/// Current highest application realtime signal (`SIGRTMAX` in `<signal.h>`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libc_current_sigrtmax() -> c_int {
    CURRENT_RTMAX.load(core::sync::atomic::Ordering::Acquire)
}

/// Reserves a realtime signal for a library, taking it from the low end when
/// `high` is non-zero and from the high end otherwise; `-1` when none is left
/// (`__libc_allocate_rtsig`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libc_allocate_rtsig(high: c_int) -> c_int {
    use core::sync::atomic::Ordering;
    loop {
        let lo = CURRENT_RTMIN.load(Ordering::Acquire);
        let hi = CURRENT_RTMAX.load(Ordering::Acquire);
        if lo > hi {
            return -1;
        }
        let taken = if high != 0 {
            CURRENT_RTMIN.compare_exchange(lo, lo + 1, Ordering::AcqRel, Ordering::Acquire)
        } else {
            CURRENT_RTMAX.compare_exchange(hi, hi - 1, Ordering::AcqRel, Ordering::Acquire)
        };
        if let Ok(sig) = taken {
            return sig;
        }
    }
}

/// Sends `sig` to the calling thread (glibc `__raise_direct` / musl `raise`).
///
/// Blocks every other signal around the tid/`tkill` window so a concurrent
/// handler that `fork`s cannot observe a stale tid and signal the wrong task
/// (libc-test `raise-race`). The signal being raised is left unblocked before
/// `tkill` so delivery is synchronous: unblocking a *pending* oneshot
/// (`SA_RESETHAND`) signal after `tkill` can take the default action on some
/// kernels instead of running the handler (breaks `sysv_signal` + `raise`,
/// libc-test `sigreturn`). `tkill` is used instead of `tgkill(getpid,…)` so a
/// post-fork resume in the child still targets this thread's current tid.
/// Returns 0 or the error number; never touches `errno`.
pub(crate) fn raise_direct(sig: c_int) -> c_int {
    let saved = block_all_signals_raw();
    // SAFETY: `gettid` takes no pointer arguments.
    let tid = unsafe { syscall0(nr::GETTID) as usize };
    // Unblock only `sig` (kernel bit `sig-1`) so `tkill` delivers under the
    // still-blocked mask for every other signal. Signal 0 is the POSIX
    // existence check and never delivers.
    if (1..=64).contains(&sig) {
        set_signal_mask_raw(!(1u64 << (sig - 1)));
    }
    // SAFETY: `tkill` takes scalar integer arguments.
    let raw = unsafe { syscall2(nr::TKILL, tid, sig as usize) };
    set_signal_mask_raw(saved);
    match decode(raw) {
        Ok(_) => 0,
        Err(e) => e.0,
    }
}

/// Sends `sig` to the calling thread (`raise(3)`); handlers run before it returns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn raise(sig: c_int) -> c_int {
    // Signal 0 is the POSIX existence check. Reject libc-internal signals so
    // `raise(SIGSETXID)` cannot desync setxid.
    if sig != 0 && !valid_user_signal(sig) {
        set_errno(EINVAL);
        return -1;
    }
    match raise_direct(sig) {
        0 => 0,
        err => {
            set_errno(err);
            -1
        }
    }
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

/// Suspends until a signal arrives with a temporary mask: the current mask
/// less signal `sig_or_mask` when `is_sig` is nonzero (X/Open), otherwise the
/// BSD `int` mask `sig_or_mask`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __sigpause(sig_or_mask: c_int, is_sig: c_int) -> c_int {
    let mut set = sigset_t::default();
    if is_sig != 0 {
        // SAFETY: `set` is a writable local.
        if unsafe { sigprocmask(SIG_BLOCK, core::ptr::null(), &mut set) } < 0 {
            return -1;
        }
        // SAFETY: `set` is a writable, initialised local.
        if unsafe { sigdelset(&mut set, sig_or_mask) } < 0 {
            return -1;
        }
    } else {
        set = sigset_from_old_mask(sig_or_mask);
    }
    // SAFETY: `set` is a readable local.
    unsafe { sigsuspend(&set) }
}

/// X/Open `sigpause`: removes `sig` from the mask and suspends until a signal
/// arrives. `<signal.h>` binds C callers' `sigpause` to this symbol.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __xpg_sigpause(sig: c_int) -> c_int {
    __sigpause(sig, 1)
}

/// BSD `sigpause`: suspends with the old-style signal mask `mask` installed,
/// which is what glibc's plain `sigpause` symbol does.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigpause(mask: c_int) -> c_int {
    __sigpause(mask, 0)
}

/// Replaces the blocked set as `how` says using a BSD `int` mask, returning
/// the previous mask or -1.
fn change_old_mask(how: c_int, mask: c_int) -> c_int {
    let set = sigset_from_old_mask(mask);
    let mut old = sigset_t::default();
    // SAFETY: both sets are locals.
    if unsafe { sigprocmask(how, &set, &mut old) } < 0 {
        return -1;
    }
    sigset_old_mask(&old)
}

/// BSD `sigblock`: adds the signals in `mask` to the blocked set and returns
/// the previous mask.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigblock(mask: c_int) -> c_int {
    change_old_mask(SIG_BLOCK, mask)
}

/// BSD `sigsetmask`: sets the blocked set to `mask` and returns the previous
/// mask.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigsetmask(mask: c_int) -> c_int {
    change_old_mask(SIG_SETMASK, mask)
}

/// BSD `siggetmask`: the blocked set as an old-style mask.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn siggetmask() -> c_int {
    sigblock(0)
}

/// Legacy BSD `struct sigvec`. glibc dropped it from `<signal.h>` but still
/// exports `sigvec` for binary compatibility.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct sigvec {
    /// Handler, `SIG_DFL` or `SIG_IGN`.
    pub sv_handler: usize,
    /// Old-style mask of signals blocked while the handler runs.
    pub sv_mask: c_int,
    /// `SV_*` flags.
    pub sv_flags: c_int,
}

/// Run the handler on the alternate signal stack.
pub const SV_ONSTACK: c_int = 1 << 0;
/// Do not restart interrupted system calls.
pub const SV_INTERRUPT: c_int = 1 << 1;
/// Reset the handler to `SIG_DFL` on delivery.
pub const SV_RESETHAND: c_int = 1 << 2;

/// BSD `sigvec`: installs `vec` for `sig` and reports the old action in
/// `ovec`, translating flags and masks exactly as glibc does.
///
/// # Safety
///
/// `vec` and `ovec` must each be null or valid for one `struct sigvec`;
/// `vec->sv_handler` must be a valid disposition.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigvec(sig: c_int, vec: *const sigvec, ovec: *mut sigvec) -> c_int {
    let new = if vec.is_null() {
        None
    } else {
        // SAFETY: `vec` is non-null and readable per the contract.
        let v = unsafe { &*vec };
        let mut flags = 0;
        if v.sv_flags & SV_ONSTACK != 0 {
            flags |= SA_ONSTACK;
        }
        if v.sv_flags & SV_INTERRUPT == 0 {
            flags |= SA_RESTART;
        }
        if v.sv_flags & SV_RESETHAND != 0 {
            flags |= SA_RESETHAND;
        }
        Some(c_sigaction {
            sa_handler: v.sv_handler,
            sa_mask: sigset_from_old_mask(v.sv_mask),
            sa_flags: flags,
            sa_restorer: None,
        })
    };
    let mut old = c_sigaction {
        sa_handler: 0,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    let new_ptr = new
        .as_ref()
        .map_or(core::ptr::null(), |a| a as *const c_sigaction);
    // SAFETY: `new_ptr` is null or a local; `old` is a writable local.
    if unsafe { sigaction(sig, new_ptr, &mut old) } < 0 {
        return -1;
    }
    if !ovec.is_null() {
        let mut sv_flags = 0;
        if old.sa_flags & SA_RESETHAND != 0 {
            sv_flags |= SV_RESETHAND;
        }
        if old.sa_flags & SA_ONSTACK != 0 {
            sv_flags |= SV_ONSTACK;
        }
        if old.sa_flags & SA_RESTART == 0 {
            sv_flags |= SV_INTERRUPT;
        }
        // SAFETY: `ovec` is non-null and writable per the contract.
        unsafe {
            ovec.write(sigvec {
                sv_handler: old.sa_handler,
                sv_mask: sigset_old_mask(&old.sa_mask),
                sv_flags,
            });
        }
    }
    0
}

/// `struct sigstack` from `<bits/types/struct_sigstack.h>`.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct sigstack {
    /// Base of the signal stack.
    pub ss_sp: *mut c_void,
    /// Nonzero while executing on the signal stack.
    pub ss_onstack: c_int,
}

/// Obsolete `sigstack`: installs `ss` as the signal stack and reports the old
/// one in `oss`. The size is unknown, so like glibc it hands the kernel all
/// memory below `ss_sp`.
///
/// # Safety
///
/// `ss` and `oss` must each be null or valid for one `struct sigstack`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sigstack(ss: *const sigstack, oss: *mut sigstack) -> c_int {
    let new = if ss.is_null() {
        None
    } else {
        // SAFETY: `ss` is non-null and readable per the contract.
        let s = unsafe { &*ss };
        Some(stack_t {
            ss_sp: s.ss_sp,
            ss_flags: if s.ss_onstack != 0 { SS_ONSTACK } else { 0 },
            ss_size: s.ss_sp.addr(),
        })
    };
    let mut old = stack_t {
        ss_sp: null_mut(),
        ss_flags: 0,
        ss_size: 0,
    };
    let new_ptr = new
        .as_ref()
        .map_or(core::ptr::null(), |s| s as *const stack_t);
    let old_ptr = if oss.is_null() {
        null_mut()
    } else {
        &raw mut old
    };
    // SAFETY: both pointers are null or locals.
    let rc = unsafe { sigaltstack(new_ptr, old_ptr) };
    if rc == 0 && !oss.is_null() {
        // SAFETY: `oss` is non-null and writable per the contract.
        unsafe {
            oss.write(sigstack {
                ss_sp: old.ss_sp,
                ss_onstack: c_int::from(old.ss_flags & SS_ONSTACK != 0),
            });
        }
    }
    rc
}

/// `SA_INTERRUPT` from glibc's `<bits/sigaction.h>`: a historical no-op bit
/// that `sysv_signal` still passes to the kernel.
const SA_INTERRUPT: c_int = 0x2000_0000;

/// System V `signal`: a one-shot handler (reset to `SIG_DFL` on delivery and
/// not masked while running) whose interrupted system calls fail with
/// `EINTR`. Returns the previous handler or `SIG_ERR`.
///
/// # Safety
///
/// `handler` must be `SIG_DFL`, `SIG_IGN`, or a valid signal handler.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sysv_signal(sig: c_int, handler: usize) -> usize {
    if handler == SIG_ERR || !(1..NSIG).contains(&sig) {
        set_errno(EINVAL);
        return SIG_ERR;
    }
    let act = c_sigaction {
        sa_handler: handler,
        sa_mask: sigset_t::default(),
        sa_flags: (SA_RESETHAND | SA_NODEFER | SA_INTERRUPT) & !SA_RESTART,
        sa_restorer: None,
    };
    let mut old = c_sigaction {
        sa_handler: 0,
        sa_mask: sigset_t::default(),
        sa_flags: 0,
        sa_restorer: None,
    };
    // SAFETY: `act` and `old` are locals.
    if unsafe { sigaction(sig, &act, &mut old) } < 0 {
        return SIG_ERR;
    }
    old.sa_handler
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
    // Signal 0: existence check. Reject libc-internal signals (32/33).
    if !(0..NSIG).contains(&sig) || (sig != 0 && !valid_user_signal(sig)) {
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
    // Signal 0: existence check. Block libc-internal signals (setxid/cancel).
    if sig != 0 && !valid_user_signal(sig) {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `tkill` takes scalar integer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::TKILL, tid as isize as usize, sig as usize) })
}

/// Sends signal `sig` to thread `tid` in thread group `tgid` (`tgkill(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tgkill(tgid: pid_t, tid: pid_t, sig: c_int) -> c_int {
    if sig != 0 && !valid_user_signal(sig) {
        set_errno(EINVAL);
        return -1;
    }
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

/// Resolves `sig` to its word and bit for the legacy `__sig*set` entry
/// points, which accept any signal a set can hold; `EINVAL` for a null set
/// or an out-of-range signal.
fn raw_sigset_slot(set_is_null: bool, sig: c_int) -> Option<(usize, c_ulong)> {
    let slot = sigset_raw_bit(sig).filter(|_| !set_is_null);
    if slot.is_none() {
        set_errno(EINVAL);
    }
    slot
}

/// Legacy glibc `__sigaddset`: sets bit `sig` in `set`.
///
/// # Safety
///
/// `set` must be null or valid for one `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sigaddset(set: *mut sigset_t, sig: c_int) -> c_int {
    let Some((word, bit)) = raw_sigset_slot(set.is_null(), sig) else {
        return -1;
    };
    // SAFETY: `set` is non-null and writable per the contract; `word < 16`.
    unsafe { (*set).__val[word] |= bit };
    0
}

/// Legacy glibc `__sigdelset`: clears bit `sig` in `set`.
///
/// # Safety
///
/// `set` must be null or valid for one `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sigdelset(set: *mut sigset_t, sig: c_int) -> c_int {
    let Some((word, bit)) = raw_sigset_slot(set.is_null(), sig) else {
        return -1;
    };
    // SAFETY: `set` is non-null and writable per the contract; `word < 16`.
    unsafe { (*set).__val[word] &= !bit };
    0
}

/// Legacy glibc `__sigismember`: 1 if bit `sig` is set in `set`, else 0.
///
/// # Safety
///
/// `set` must be null or valid for one `sigset_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sigismember(set: *const sigset_t, sig: c_int) -> c_int {
    let Some((word, bit)) = raw_sigset_slot(set.is_null(), sig) else {
        return -1;
    };
    // SAFETY: `set` is non-null and readable per the contract; `word < 16`.
    c_int::from(unsafe { (*set).__val[word] } & bit != 0)
}

c_data_object! {
    /// Historical `sys_siglist` table of signal descriptions.
    #[allow(non_upper_case_globals)]
    pub static mut sys_siglist: [*const c_char; NSIG as usize] =
        zeroed([core::ptr::null(); NSIG as usize]);
    strong = "sys_siglist";
    weak = ["_sys_siglist"];
}

c_data_object! {
    /// Historical `sys_sigabbrev` table of signal abbreviations.
    #[allow(non_upper_case_globals)]
    pub static mut sys_sigabbrev: [*const c_char; NSIG as usize] =
        zeroed([core::ptr::null(); NSIG as usize]);
    strong = "sys_sigabbrev";
    weak = [];
}

c_function_alias! {
    "__sigaction" => sigaction,
    "__sigsuspend" => sigsuspend,
    "__sysv_signal" => sysv_signal,
    "bsd_signal" => signal,
    "ssignal" => signal,
    "gsignal" => raise,
}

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
    fn sigvec_round_trips_flags_and_mask() {
        let vec = sigvec {
            sv_handler: SIG_IGN,
            sv_mask: 1 << (SIGUSR1 - 1),
            sv_flags: SV_INTERRUPT | SV_RESETHAND,
        };
        let mut prev = sigvec {
            sv_handler: 0,
            sv_mask: 0,
            sv_flags: 0,
        };
        let mut now = sigvec {
            sv_handler: 0,
            sv_mask: 0,
            sv_flags: 0,
        };
        // SAFETY: all three structs are locals; SIGUSR2 is restored below.
        unsafe {
            assert_eq!(sigvec(SIGUSR2, &vec, &mut prev), 0);
            assert_eq!(sigvec(SIGUSR2, &prev, &mut now), 0);
        }
        assert_eq!(now.sv_handler, SIG_IGN);
        assert_eq!(now.sv_mask, 1 << (SIGUSR1 - 1));
        assert_eq!(now.sv_flags, SV_INTERRUPT | SV_RESETHAND);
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
