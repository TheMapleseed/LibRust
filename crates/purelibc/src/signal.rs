//! Signals (`<signal.h>`), limited to sending them.

use core::ffi::c_int;

use pure_syscall::{nr, syscall6};

use crate::types::pid_t;

/// Interactive attention (Ctrl-C).
pub const SIGINT: c_int = 2;
/// Abnormal termination, as raised by `abort`.
pub const SIGABRT: c_int = 6;
/// Kill; cannot be caught or ignored.
pub const SIGKILL: c_int = 9;
/// Polite termination request.
pub const SIGTERM: c_int = 15;

/// Sends `sig` to process `pid`. Returns `0`, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn kill(pid: pid_t, sig: c_int) -> c_int {
    // SAFETY: `kill` takes no pointer arguments. The kernel checks the signal number
    // and the caller's permission to signal the target.
    let raw = unsafe { syscall6(nr::KILL, pid as usize, sig as usize, 0, 0, 0, 0) };
    crate::ret_c_int(raw)
}

/// Sends `sig` to the calling process. Returns `0`, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn raise(sig: c_int) -> c_int {
    kill(crate::unistd::getpid(), sig)
}
