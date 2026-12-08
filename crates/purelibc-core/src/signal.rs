//! Signal constants, set operations, and descriptions (`<signal.h>`).

use core::ffi::c_int;

use crate::errno::EINVAL;
use crate::types::{c_ulong, sigset_t, stack_t};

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

/// Coprocessor stack fault (Linux `SIGSTKFLT`).
pub const SIGSTKFLT: c_int = 16;
/// Bad system call.
pub const SIGSYS: c_int = 31;

/// Highest standard+realtime signal number on Linux (`_NSIG`).
pub const NSIG: c_int = 65;

/// Thread cancellation, also used for `SIGEV_THREAD` timers (glibc's
/// `SIGCANCEL` and `SIGTIMER`, kernel `__SIGRTMIN`).
pub const SIGCANCEL: c_int = 32;
/// Broadcast of `set*id` credential changes to every thread (`SIGSETXID`).
pub const SIGSETXID: c_int = 33;

/// Minimum usable realtime signal (`SIGRTMIN`), above the two reserved
/// internal signals, as returned by glibc's `__libc_current_sigrtmin`.
pub const SIGRTMIN: c_int = 34;

/// Maximum usable realtime signal (`SIGRTMAX`).
pub const SIGRTMAX: c_int = 64;

/// Bitmask of reserved internal runtime signals (32, 33 -> bits 31, 32).
pub const INTERNAL_SIG_MASK: u64 = 0b11u64 << 31;

/// Default signal disposition (`SIG_DFL`).
pub const SIG_DFL: usize = 0;
/// Ignore signal (`SIG_IGN`).
pub const SIG_IGN: usize = 1;
/// Hold signal sentinel (`SIG_HOLD`).
pub const SIG_HOLD: usize = 2;
/// Error return from `signal` (`SIG_ERR`).
pub const SIG_ERR: usize = usize::MAX;

/// Minimum alternate signal stack size (`MINSIGSTKSZ`).
pub const MINSIGSTKSZ: usize = 2048;
/// Default alternate signal stack size (`SIGSTKSZ`).
pub const SIGSTKSZ: usize = 8192;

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

/// Notify via signal (`SIGEV_SIGNAL`).
pub const SIGEV_SIGNAL: c_int = 0;
/// Do not notify (`SIGEV_NONE`).
pub const SIGEV_NONE: c_int = 1;
/// Notify via new thread (`SIGEV_THREAD`).
pub const SIGEV_THREAD: c_int = 2;

/// `si_code`: signal sent by `kill`, `raise`, etc. (`SI_USER`).
pub const SI_USER: c_int = 0;
/// `si_code`: sent by `sigqueue` (`SI_QUEUE`).
pub const SI_QUEUE: c_int = -1;
/// `si_code`: timer expiration (`SI_TIMER`).
pub const SI_TIMER: c_int = -2;
/// `si_code`: message queue state change (`SI_MESGQ`).
pub const SI_MESGQ: c_int = -3;
/// `si_code`: AIO completion (`SI_ASYNCIO`).
pub const SI_ASYNCIO: c_int = -4;
/// `si_code`: sent by `tkill`/`tgkill` (`SI_TKILL`).
pub const SI_TKILL: c_int = -6;

/// `SIGILL`: illegal opcode.
pub const ILL_ILLOPC: c_int = 1;
/// `SIGILL`: illegal operand.
pub const ILL_ILLOPN: c_int = 2;
/// `SIGILL`: illegal addressing mode.
pub const ILL_ILLADR: c_int = 3;
/// `SIGILL`: illegal trap.
pub const ILL_ILLTRP: c_int = 4;
/// `SIGILL`: privileged opcode.
pub const ILL_PRVOPC: c_int = 5;
/// `SIGILL`: privileged register.
pub const ILL_PRVREG: c_int = 6;
/// `SIGILL`: coprocessor error.
pub const ILL_COPROC: c_int = 7;
/// `SIGILL`: internal stack error.
pub const ILL_BADSTK: c_int = 8;

/// `SIGFPE`: integer divide by zero.
pub const FPE_INTDIV: c_int = 1;
/// `SIGFPE`: integer overflow.
pub const FPE_INTOVF: c_int = 2;
/// `SIGFPE`: floating-point divide by zero.
pub const FPE_FLTDIV: c_int = 3;
/// `SIGFPE`: floating-point overflow.
pub const FPE_FLTOVF: c_int = 4;
/// `SIGFPE`: floating-point underflow.
pub const FPE_FLTUND: c_int = 5;
/// `SIGFPE`: floating-point inexact result.
pub const FPE_FLTRES: c_int = 6;
/// `SIGFPE`: invalid floating-point operation.
pub const FPE_FLTINV: c_int = 7;
/// `SIGFPE`: subscript out of range.
pub const FPE_FLTSUB: c_int = 8;

/// `SIGSEGV`: address not mapped to object.
pub const SEGV_MAPERR: c_int = 1;
/// `SIGSEGV`: invalid permissions for mapped object.
pub const SEGV_ACCERR: c_int = 2;

/// `SIGBUS`: invalid address alignment.
pub const BUS_ADRALN: c_int = 1;
/// `SIGBUS`: nonexistent physical address.
pub const BUS_ADRERR: c_int = 2;
/// `SIGBUS`: object-specific hardware error.
pub const BUS_OBJERR: c_int = 3;

/// `SIGTRAP`: process breakpoint.
pub const TRAP_BRKPT: c_int = 1;
/// `SIGTRAP`: process trace trap.
pub const TRAP_TRACE: c_int = 2;

/// `SIGCHLD`: child has exited.
pub const CLD_EXITED: c_int = 1;
/// `SIGCHLD`: child terminated abnormally without core dump.
pub const CLD_KILLED: c_int = 2;
/// `SIGCHLD`: child terminated abnormally with core dump.
pub const CLD_DUMPED: c_int = 3;
/// `SIGCHLD`: traced child has trapped.
pub const CLD_TRAPPED: c_int = 4;
/// `SIGCHLD`: child has stopped.
pub const CLD_STOPPED: c_int = 5;
/// `SIGCHLD`: stopped child has continued.
pub const CLD_CONTINUED: c_int = 6;

/// Returns `true` if `signum` is a valid user-controllable signal (`1..NSIG`, excluding internal signals `32..34`).
#[inline]
pub const fn valid_user_signal(signum: c_int) -> bool {
    signum >= 1 && signum < NSIG && !(signum >= 32 && signum < SIGRTMIN)
}

/// Empties `set`.
pub fn sigemptyset_safe(set: &mut sigset_t) {
    *set = sigset_t::default();
}

/// Fills `set` with all user-maskable signals: every bit of every word, as
/// glibc does, less the implementation's internal signals.
pub fn sigfillset_safe(set: &mut sigset_t) {
    set.__val = [c_ulong::MAX; 16];
    set.__val[0] = !INTERNAL_SIG_MASK;
}

/// `sigisemptyset`: whether no bit of `set` is set.
pub fn sigset_is_empty(set: &sigset_t) -> bool {
    set.__val.iter().all(|word| *word == 0)
}

/// `sigandset`: the intersection of `left` and `right`.
pub fn sigset_and(left: &sigset_t, right: &sigset_t) -> sigset_t {
    let mut out = sigset_t::default();
    for ((o, l), r) in out.__val.iter_mut().zip(left.__val).zip(right.__val) {
        *o = l & r;
    }
    out
}

/// `sigorset`: the union of `left` and `right`.
pub fn sigset_or(left: &sigset_t, right: &sigset_t) -> sigset_t {
    let mut out = sigset_t::default();
    for ((o, l), r) in out.__val.iter_mut().zip(left.__val).zip(right.__val) {
        *o = l | r;
    }
    out
}

/// Word index and bit of signal `sig` anywhere in a `sigset_t` (1 to 1024),
/// without the user-signal restrictions of `sigaddset`.
pub fn sigset_raw_bit(sig: c_int) -> Option<(usize, c_ulong)> {
    let index = usize::try_from(sig.checked_sub(1)?).ok()?;
    let word = index / c_ulong::BITS as usize;
    (word < 16).then(|| (word, 1 << (index % c_ulong::BITS as usize)))
}

/// The set named by a BSD `int` signal mask (bit `n - 1` for signal `n`).
pub fn sigset_from_old_mask(mask: c_int) -> sigset_t {
    let mut set = sigset_t::default();
    set.__val[0] = c_ulong::from(mask as u32);
    set
}

/// The BSD `int` signal mask covering signals 1 to 32 of `set`.
pub fn sigset_old_mask(set: &sigset_t) -> c_int {
    set.__val[0] as u32 as c_int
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

/// Strips reserved internal signals (`SIGCANCEL` and friends) from a `sigprocmask` input.
///
/// Applications must never block or unblock libc-internal signals for any `how` value.
#[inline]
pub const fn mask_for_procmask(_how: c_int, raw_mask: u64) -> u64 {
    raw_mask & !INTERNAL_SIG_MASK
}

/// Canonical signal names and descriptions, in glibc's `sysdeps/generic/siglist.h`
/// order: `(signal, abbreviation, description)`. Both strings carry a trailing
/// NUL so the C ABI can return them directly. When two rows share a number the
/// first wins, matching glibc (`SIGIO` is `SIGPOLL` on Linux, abbreviated `POLL`).
const SIGNAL_TABLE: &[(c_int, &[u8], &[u8])] = &[
    (SIGHUP, b"HUP\0", b"Hangup\0"),
    (SIGINT, b"INT\0", b"Interrupt\0"),
    (SIGQUIT, b"QUIT\0", b"Quit\0"),
    (SIGILL, b"ILL\0", b"Illegal instruction\0"),
    (SIGTRAP, b"TRAP\0", b"Trace/breakpoint trap\0"),
    (SIGABRT, b"ABRT\0", b"Aborted\0"),
    (SIGFPE, b"FPE\0", b"Floating point exception\0"),
    (SIGKILL, b"KILL\0", b"Killed\0"),
    (SIGBUS, b"BUS\0", b"Bus error\0"),
    (SIGSYS, b"SYS\0", b"Bad system call\0"),
    (SIGSEGV, b"SEGV\0", b"Segmentation fault\0"),
    (SIGPIPE, b"PIPE\0", b"Broken pipe\0"),
    (SIGALRM, b"ALRM\0", b"Alarm clock\0"),
    (SIGTERM, b"TERM\0", b"Terminated\0"),
    (SIGURG, b"URG\0", b"Urgent I/O condition\0"),
    (SIGSTOP, b"STOP\0", b"Stopped (signal)\0"),
    (SIGTSTP, b"TSTP\0", b"Stopped\0"),
    (SIGCONT, b"CONT\0", b"Continued\0"),
    (SIGCHLD, b"CHLD\0", b"Child exited\0"),
    (SIGTTIN, b"TTIN\0", b"Stopped (tty input)\0"),
    (SIGTTOU, b"TTOU\0", b"Stopped (tty output)\0"),
    (SIGIO, b"POLL\0", b"I/O possible\0"),
    (SIGXCPU, b"XCPU\0", b"CPU time limit exceeded\0"),
    (SIGXFSZ, b"XFSZ\0", b"File size limit exceeded\0"),
    (SIGVTALRM, b"VTALRM\0", b"Virtual timer expired\0"),
    (SIGPROF, b"PROF\0", b"Profiling timer expired\0"),
    (SIGUSR1, b"USR1\0", b"User defined signal 1\0"),
    (SIGUSR2, b"USR2\0", b"User defined signal 2\0"),
    (SIGWINCH, b"WINCH\0", b"Window changed\0"),
    (SIGSTKFLT, b"STKFLT\0", b"Stack fault\0"),
    (SIGPWR, b"PWR\0", b"Power failure\0"),
];

/// Returns the NUL-terminated `(abbreviation, description)` pair for `sig`, or
/// `None` when `sig` is not in glibc's canonical table (real-time and unknown
/// signals have no table row).
pub fn signal_names(sig: c_int) -> Option<(&'static [u8], &'static [u8])> {
    SIGNAL_TABLE
        .iter()
        .find(|row| row.0 == sig)
        .map(|row| (row.1, row.2))
}

/// Returns the fixed description for `sig` (without trailing NUL), or `None` when
/// `sig` has no fixed text (real-time and unknown signals are formatted by
/// [`format_signal_text`]).
pub fn signal_description(sig: c_int) -> Option<&'static [u8]> {
    signal_names(sig).map(|(_, descr)| &descr[..descr.len() - 1])
}

/// Formats the `strsignal(3)` text for `sig` into `buf`, NUL-terminated.
///
/// Returns the length before the NUL. Known signals use their fixed text;
/// realtime signals `SIGRTMIN..=SIGRTMAX` read `Real-time signal N` where `N`
/// counts from `SIGRTMIN`; anything else reads `Unknown signal N`.
pub fn format_signal_text(sig: c_int, buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    if let Some(text) = signal_description(sig) {
        let n = text.len().min(buf.len() - 1);
        buf[..n].copy_from_slice(&text[..n]);
        buf[n] = 0;
        return n;
    }
    if (SIGRTMIN..=SIGRTMAX).contains(&sig) {
        return crate::string::write_unknown(buf, b"Real-time signal ", sig - SIGRTMIN);
    }
    crate::string::write_unknown(buf, b"Unknown signal ", sig)
}

/// 16-byte-aligned AArch64 FPSIMD extension buffer inside `mcontext_t`.
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Aarch64McontextExt {
    /// Raw kernel extension state (`fpsimd_context`, etc.).
    pub __reserved: [u8; 4096],
}

/// Architecture machine context (`mcontext_t`) for AArch64.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct mcontext_t {
    /// Faulting virtual address.
    pub fault_address: u64,
    /// General-purpose registers `x0`..`x30`.
    pub regs: [u64; 31],
    /// Stack pointer `sp`.
    pub sp: u64,
    /// Program counter `pc`.
    pub pc: u64,
    /// Processor state `pstate`.
    pub pstate: u64,
    /// 16-byte-aligned FP/SIMD extension area.
    pub __ext: Aarch64McontextExt,
}

/// One x87 register slot of the FXSAVE image (`struct _libc_fpxreg`).
#[cfg(target_arch = "x86_64")]
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct _libc_fpxreg {
    /// 64-bit significand.
    pub significand: [u16; 4],
    /// Sign and 15-bit exponent.
    pub exponent: u16,
    /// Reserved (`__glibc_reserved1`).
    pub __glibc_reserved1: [u16; 3],
}

/// One SSE register slot of the FXSAVE image (`struct _libc_xmmreg`).
#[cfg(target_arch = "x86_64")]
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct _libc_xmmreg {
    /// The register as four 32-bit lanes.
    pub element: [u32; 4],
}

/// 64-bit FXSAVE image of the x87/SSE state (`struct _libc_fpstate`).
#[cfg(target_arch = "x86_64")]
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct _libc_fpstate {
    /// x87 control word.
    pub cwd: u16,
    /// x87 status word.
    pub swd: u16,
    /// Abridged x87 tag word.
    pub ftw: u16,
    /// Last x87 opcode.
    pub fop: u16,
    /// Last x87 instruction pointer.
    pub rip: u64,
    /// Last x87 data pointer.
    pub rdp: u64,
    /// SSE control and status register.
    pub mxcsr: u32,
    /// Writable `mxcsr` bits.
    pub mxcr_mask: u32,
    /// x87 registers `st(0)`..`st(7)`.
    pub _st: [_libc_fpxreg; 8],
    /// SSE registers `xmm0`..`xmm15`.
    pub _xmm: [_libc_xmmreg; 16],
    /// Reserved (`__glibc_reserved1`).
    pub __glibc_reserved1: [u32; 24],
}

/// Pointer to the floating-point state of an x86_64 `mcontext_t` (`fpregset_t`).
#[cfg(target_arch = "x86_64")]
#[allow(non_camel_case_types)]
pub type fpregset_t = *mut _libc_fpstate;

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(core::mem::size_of::<_libc_fpstate>() == 512);
    assert!(core::mem::offset_of!(_libc_fpstate, mxcsr) == 24);
    assert!(core::mem::offset_of!(_libc_fpstate, _st) == 32);
    assert!(core::mem::offset_of!(_libc_fpstate, _xmm) == 160);
};

/// Architecture machine context (`mcontext_t`) for x86_64.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct mcontext_t {
    /// General-purpose registers and segment/flag slots.
    pub gregs: [c_ulong; 23],
    /// Pointer to floating-point state: `ucontext_t::__fpregs_mem` for contexts
    /// saved by `getcontext`, the kernel's XSAVE area for signal frames.
    pub fpregs: fpregset_t,
    /// Reserved kernel slots.
    pub __reserved1: [c_ulong; 8],
}

/// Signal execution context (`ucontext_t`) for AArch64.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ucontext_t {
    /// Context flags.
    pub uc_flags: c_ulong,
    /// Next context to resume on return.
    pub uc_link: *mut ucontext_t,
    /// Alternate signal stack descriptor.
    pub uc_stack: stack_t,
    /// Blocked signal mask.
    pub uc_sigmask: sigset_t,
    /// Saved CPU registers and extension state.
    pub uc_mcontext: mcontext_t,
}

/// Signal execution context (`ucontext_t`) for x86_64.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ucontext_t {
    /// Context flags.
    pub uc_flags: c_ulong,
    /// Next context to resume on return.
    pub uc_link: *mut ucontext_t,
    /// Alternate signal stack descriptor.
    pub uc_stack: stack_t,
    /// Saved CPU registers.
    pub uc_mcontext: mcontext_t,
    /// Blocked signal mask.
    pub uc_sigmask: sigset_t,
    /// Floating-point state saved by `getcontext`/`swapcontext`.
    pub __fpregs_mem: _libc_fpstate,
    /// CET shadow-stack state: pointer, base and size of the shadow stack.
    pub __ssp: [u64; 4],
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<ucontext_t>() == 968);
    assert!(offset_of!(ucontext_t, uc_mcontext) == 40);
    assert!(offset_of!(ucontext_t, uc_sigmask) == 296);
    assert!(offset_of!(ucontext_t, __fpregs_mem) == 424);
    assert!(offset_of!(ucontext_t, __ssp) == 936);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_covers_every_word_except_internal_signals() {
        let mut set = sigset_t::default();
        sigfillset_safe(&mut set);
        assert_eq!(set.__val[0], !INTERNAL_SIG_MASK);
        assert!(set.__val[1..].iter().all(|w| *w == c_ulong::MAX));
        assert!(!sigset_is_empty(&set));
        assert!(sigset_is_empty(&sigset_t::default()));
    }

    #[test]
    fn set_algebra_and_old_masks() {
        let a = sigset_from_old_mask(0b0110);
        let b = sigset_from_old_mask(0b0011);
        assert_eq!(sigset_old_mask(&sigset_and(&a, &b)), 0b0010);
        assert_eq!(sigset_old_mask(&sigset_or(&a, &b)), 0b0111);
        assert_eq!(sigset_from_old_mask(-1).__val[0], 0xffff_ffff);
        assert_eq!(sigset_old_mask(&sigset_from_old_mask(i32::MIN)), i32::MIN);
    }

    #[test]
    fn raw_bits_span_the_whole_set() {
        assert_eq!(sigset_raw_bit(0), None);
        assert_eq!(sigset_raw_bit(-5), None);
        assert_eq!(sigset_raw_bit(1), Some((0, 1)));
        assert_eq!(sigset_raw_bit(64), Some((0, 1 << 63)));
        assert_eq!(sigset_raw_bit(65), Some((1, 1)));
        assert_eq!(sigset_raw_bit(1024), Some((15, 1 << 63)));
        assert_eq!(sigset_raw_bit(1025), None);
    }
}
