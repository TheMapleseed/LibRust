//! Signal constants, set operations, and descriptions (`<signal.h>`).

use core::ffi::c_int;

use crate::errno::EINVAL;
use crate::types::sigset_t;

/// Hangup.
pub const SIGHUP: c_int = 1;
/// Interactive attention (Ctrl-C).
pub const SIGINT: c_int = 2;
/// Quit.
pub const SIGQUIT: c_int = 3;
/// Illegal instruction.
pub const SIGILL: c_int = 4;
/// Trace/breakpoint trap.
pub const SIGTRAP: c_int = 5;
/// Abnormal termination, as raised by `abort`.
pub const SIGABRT: c_int = 6;
/// Bus error.
pub const SIGBUS: c_int = 7;
/// Floating-point exception.
pub const SIGFPE: c_int = 8;
/// Kill; cannot be caught or ignored.
pub const SIGKILL: c_int = 9;
/// User-defined signal 1.
pub const SIGUSR1: c_int = 10;
/// Segmentation fault.
pub const SIGSEGV: c_int = 11;
/// User-defined signal 2.
pub const SIGUSR2: c_int = 12;
/// Broken pipe.
pub const SIGPIPE: c_int = 13;
/// Alarm clock.
pub const SIGALRM: c_int = 14;
/// Polite termination request.
pub const SIGTERM: c_int = 15;
/// Child stopped or terminated.
pub const SIGCHLD: c_int = 17;
/// Continue if stopped.
pub const SIGCONT: c_int = 18;
/// Stop executing; cannot be caught or ignored.
pub const SIGSTOP: c_int = 19;
/// Terminal stop.
pub const SIGTSTP: c_int = 20;
/// Background read from tty.
pub const SIGTTIN: c_int = 21;
/// Background write to tty.
pub const SIGTTOU: c_int = 22;
/// Urgent condition on socket.
pub const SIGURG: c_int = 23;
/// CPU time limit exceeded.
pub const SIGXCPU: c_int = 24;
/// File size limit exceeded.
pub const SIGXFSZ: c_int = 25;
/// Virtual alarm clock.
pub const SIGVTALRM: c_int = 26;
/// Profiling timer expired.
pub const SIGPROF: c_int = 27;
/// Window size change.
pub const SIGWINCH: c_int = 28;
/// I/O possible.
pub const SIGIO: c_int = 29;
/// Power failure.
pub const SIGPWR: c_int = 30;
/// Bad system call.
pub const SIGSYS: c_int = 31;

/// Highest standard+realtime signal number on Linux (`_NSIG`).
pub const NSIG: c_int = 65;

/// Minimum usable realtime signal (`SIGRTMIN`). Signals `32..35` are reserved internally.
pub const SIGRTMIN: c_int = 35;

/// Maximum usable realtime signal (`SIGRTMAX`).
pub const SIGRTMAX: c_int = 64;

/// Bitmask of reserved internal runtime signals (32, 33, 34 -> bits 31, 32, 33).
pub const INTERNAL_SIG_MASK: u64 = 0b111u64 << 31;

/// Default signal disposition (`SIG_DFL`).
pub const SIG_DFL: usize = 0;
/// Ignore signal (`SIG_IGN`).
pub const SIG_IGN: usize = 1;
/// Error return from `signal` (`SIG_ERR`).
pub const SIG_ERR: usize = usize::MAX;

/// Add signals to blocked mask.
pub const SIG_BLOCK: c_int = 0;
/// Remove signals from blocked mask.
pub const SIG_UNBLOCK: c_int = 1;
/// Replace blocked mask.
pub const SIG_SETMASK: c_int = 2;

/// Do not create zombie / wait status on child stop.
pub const SA_NOCLDSTOP: c_int = 1;
/// Do not transform children into zombies when they terminate.
pub const SA_NOCLDWAIT: c_int = 2;
/// Pass three arguments (`sig, siginfo_t *, ucontext_t *`) to the handler.
pub const SA_SIGINFO: c_int = 4;
/// Kernel-internal restorer flag.
pub const SA_RESTORER: c_int = 0x0400_0000;
/// Execute handler on alternate signal stack.
pub const SA_ONSTACK: c_int = 0x0800_0000;
/// Restart certain interrupted system calls.
pub const SA_RESTART: c_int = 0x1000_0000;
/// Do not block the signal while its own handler runs.
pub const SA_NODEFER: c_int = 0x4000_0000;
/// Reset disposition to `SIG_DFL` once handler is entered.
pub const SA_RESETHAND: c_int = 0x8000_0000u32 as c_int;

/// Currently executing on alternate signal stack.
pub const SS_ONSTACK: c_int = 1;
/// Alternate signal stack is disabled.
pub const SS_DISABLE: c_int = 2;

/// Returns `true` if `signum` is a valid user-controllable signal (`1..NSIG`, excluding internal signals `32..35`).
#[inline]
pub const fn valid_user_signal(signum: c_int) -> bool {
    signum >= 1 && signum < NSIG && !(signum >= 32 && signum < SIGRTMIN)
}

/// Empties `set`.
pub fn sigemptyset_safe(set: &mut sigset_t) {
    *set = sigset_t::default();
}

/// Fills `set` with all user-maskable signals.
pub fn sigfillset_safe(set: &mut sigset_t) {
    *set = sigset_t::default();
    set.__val[0] = !INTERNAL_SIG_MASK;
}

/// Adds `signum` to `set`, returning `Err(EINVAL)` for invalid or internal signals.
pub fn sigaddset_safe(set: &mut sigset_t, signum: c_int) -> Result<(), c_int> {
    if !valid_user_signal(signum) {
        return Err(EINVAL);
    }
    set.__val[0] |= 1u64 << ((signum - 1) as u32);
    Ok(())
}

/// Removes `signum` from `set`, returning `Err(EINVAL)` for invalid or internal signals.
pub fn sigdelset_safe(set: &mut sigset_t, signum: c_int) -> Result<(), c_int> {
    if !valid_user_signal(signum) {
        return Err(EINVAL);
    }
    set.__val[0] &= !(1u64 << ((signum - 1) as u32));
    Ok(())
}

/// Tests whether `signum` is in `set`.
pub fn sigismember_safe(set: &sigset_t, signum: c_int) -> Result<bool, c_int> {
    if !valid_user_signal(signum) {
        return Err(EINVAL);
    }
    Ok((set.__val[0] & (1u64 << ((signum - 1) as u32))) != 0)
}

/// Strips reserved internal signals from a `sigprocmask` input word when blocking/setting.
#[inline]
pub const fn mask_for_procmask(how: c_int, raw_mask: u64) -> u64 {
    if how == SIG_BLOCK || how == SIG_SETMASK {
        raw_mask & !INTERNAL_SIG_MASK
    } else {
        raw_mask
    }
}

/// Returns a short description for `sig` (without trailing NUL).
pub fn signal_description(sig: c_int) -> &'static [u8] {
    match sig {
        SIGHUP => b"Hangup",
        SIGINT => b"Interrupt",
        SIGQUIT => b"Quit",
        SIGILL => b"Illegal instruction",
        SIGTRAP => b"Trace/breakpoint trap",
        SIGABRT => b"Aborted",
        SIGBUS => b"Bus error",
        SIGFPE => b"Floating point exception",
        SIGKILL => b"Killed",
        SIGUSR1 => b"User defined signal 1",
        SIGSEGV => b"Segmentation fault",
        SIGUSR2 => b"User defined signal 2",
        SIGPIPE => b"Broken pipe",
        SIGALRM => b"Alarm clock",
        SIGTERM => b"Terminated",
        SIGCHLD => b"Child exited",
        SIGCONT => b"Continued",
        SIGSTOP => b"Stopped (signal)",
        SIGTSTP => b"Stopped",
        SIGTTIN => b"Stopped (tty input)",
        SIGTTOU => b"Stopped (tty output)",
        SIGURG => b"Urgent I/O condition",
        SIGXCPU => b"CPU time limit exceeded",
        SIGXFSZ => b"File size limit exceeded",
        SIGVTALRM => b"Virtual timer expired",
        SIGPROF => b"Profiling timer expired",
        SIGWINCH => b"Window changed",
        SIGIO => b"I/O possible",
        SIGPWR => b"Power failure",
        SIGSYS => b"Bad system call",
        _ => b"Unknown signal",
    }
}
