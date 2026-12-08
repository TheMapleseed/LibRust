//! Process tracing (`<sys/ptrace.h>`).

use core::ffi::{c_int, c_long, c_void};

use pure_syscall::{decode, nr, syscall4};

use crate::errno::set_errno;
use crate::types::pid_t;

/// `PTRACE_PEEKTEXT`, `PTRACE_PEEKDATA` and `PTRACE_PEEKUSER` return the
/// word read instead of storing it through `data`.
const fn is_peek(request: c_int) -> bool {
    request > 0 && request < 4
}

/// `PTRACE_TRACEME` is the only request that takes no further arguments.
const PTRACE_TRACEME: c_int = 0;

/// Traces or controls another process (`ptrace(2)`).
///
/// Every request except `PTRACE_TRACEME` reads `pid`, `addr` and `data` from
/// the variadic arguments, as glibc does. On the supported ABIs those are the
/// second to fourth argument registers, which the variadic prologue always
/// spills to the register save area, so the reads stay in bounds even when a
/// caller omits trailing arguments the request ignores. For the peek requests
/// the word read is returned and `errno` is cleared, so callers distinguish a
/// `-1` word from an error by checking `errno`.
///
/// # Safety
///
/// The arguments must satisfy the kernel contract of `request`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ptrace(request: c_int, mut ap: ...) -> c_long {
    let (pid, addr, mut data): (pid_t, *mut c_void, *mut c_void) = if request == PTRACE_TRACEME {
        (0, core::ptr::null_mut(), core::ptr::null_mut())
    } else {
        // SAFETY: see above; the three words come from the register save area.
        unsafe {
            (
                ap.next_arg::<pid_t>(),
                ap.next_arg::<*mut c_void>(),
                ap.next_arg::<*mut c_void>(),
            )
        }
    };
    let mut word: c_long = 0;
    if is_peek(request) {
        data = (&raw mut word).cast();
    }
    // SAFETY: the kernel validates `addr`/`data` for `request`; for peeks
    // `data` points at the local `word`.
    let raw = unsafe {
        syscall4(
            nr::PTRACE,
            request as usize,
            pid as usize,
            addr as usize,
            data as usize,
        )
    };
    match decode(raw) {
        Ok(_) if is_peek(request) => {
            set_errno(0);
            word
        }
        Ok(value) => value as c_long,
        Err(e) => {
            set_errno(e.0);
            -1
        }
    }
}
