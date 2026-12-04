//! General utilities (`<stdlib.h>`): process termination, environment, and heap
//! entry points. The heap itself lives in [`crate::malloc`].

use core::ffi::{CStr, c_char, c_int};
use core::ptr;

use crate::signal::{SIGABRT, raise};
use crate::sync::SpinLock;
use crate::unistd::{_exit, STDERR_FILENO, environ, write};

pub use crate::malloc::{aligned_alloc, calloc, free, malloc, posix_memalign, realloc};

/// Number of `atexit` registrations guaranteed by the C standard (`ATEXIT_MAX` is at
/// least 32).
pub const ATEXIT_MAX: usize = 32;

/// Process exit status for success.
pub const EXIT_SUCCESS: c_int = 0;
/// Process exit status for failure.
pub const EXIT_FAILURE: c_int = 1;

struct AtExitTable {
    handlers: [Option<extern "C" fn()>; ATEXIT_MAX],
    len: usize,
}

static ATEXIT: SpinLock<AtExitTable> = SpinLock::new(AtExitTable {
    handlers: [None; ATEXIT_MAX],
    len: 0,
});

/// Registers `function` to run at normal process exit. Handlers run in reverse order
/// of registration. Returns `0`, or nonzero if the table is full.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn atexit(function: extern "C" fn()) -> c_int {
    let mut table = ATEXIT.lock();
    if table.len == ATEXIT_MAX {
        return crate::errno::ENOMEM;
    }
    let slot = table.len;
    table.handlers[slot] = Some(function);
    table.len += 1;
    0
}

/// Runs the `atexit` handlers in reverse order, then terminates the process with
/// `status`. Never returns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn exit(status: c_int) -> ! {
    loop {
        // Take each handler out of the table before calling it. The lock is not held
        // during the call, and a handler that calls `exit` cannot run twice.
        let next = {
            let mut table = ATEXIT.lock();
            if table.len == 0 {
                break;
            }
            table.len -= 1;
            let slot = table.len;
            table.handlers[slot].take()
        };
        if let Some(handler) = next {
            handler();
        }
    }
    _exit(status)
}

/// Terminates the process abnormally. It raises `SIGABRT` and, if the signal does
/// not end the process, exits with status `128 + SIGABRT`. Never returns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn abort() -> ! {
    let _ = raise(SIGABRT);
    _exit(128 + SIGABRT)
}

/// Returns a pointer to the value of environment variable `name`, or null if it is not
/// set. The pointer refers into the process environment and must not be modified.
///
/// # Safety
///
/// `name` must point to a NUL-terminated string. The environment must not change
/// while the returned pointer is in use.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getenv(name: *const c_char) -> *mut c_char {
    if name.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: a plain read of the global, which the C runtime sets once before `main`.
    let envp = unsafe { environ };
    if envp.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the caller guarantees `name` is a NUL-terminated string.
    let key = unsafe { CStr::from_ptr(name) }.to_bytes();
    if key.is_empty() || key.contains(&b'=') {
        return ptr::null_mut();
    }

    let mut cursor = envp;
    loop {
        // SAFETY: the environment array is NULL-terminated, and the C runtime
        // guarantees each entry is a NUL-terminated string.
        let entry = unsafe { *cursor };
        if entry.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `entry` is a NUL-terminated string, per the environment invariant above.
        let bytes = unsafe { CStr::from_ptr(entry) }.to_bytes();
        if bytes.len() > key.len() && bytes.starts_with(key) && bytes[key.len()] == b'=' {
            // SAFETY: `key.len() + 1` is inside `entry`, which is NUL-terminated.
            return unsafe { entry.add(key.len() + 1) };
        }
        // SAFETY: the loop stops at the NULL terminator, so this stays in the array.
        cursor = unsafe { cursor.add(1) };
    }
}

/// Writes `message` to standard error and aborts. Used by the runtime when it detects
/// corruption that it cannot recover from.
pub(crate) fn fatal(message: &[u8]) -> ! {
    // SAFETY: `message` is a valid byte slice. A failed write is ignored, because the
    // process is about to abort anyway.
    let _ = unsafe { write(STDERR_FILENO, message.as_ptr().cast(), message.len()) };
    abort()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test owns `environ`, because the test harness runs tests in parallel.
    #[test]
    fn getenv_respects_the_installed_environment() {
        let key = b"PURELIBC_ALPHA\0";
        let missing = b"PURELIBC_BETA\0";

        // SAFETY: no environment is installed yet, so `environ` is null and the lookup
        // must fail without reading anything.
        assert!(unsafe { getenv(key.as_ptr().cast()) }.is_null());

        let a = b"PURELIBC_ALPHA=one\0";
        let b = b"PURELIBC_ALPHAX=two\0";
        let mut envp: [*mut c_char; 3] = [
            a.as_ptr().cast_mut().cast(),
            b.as_ptr().cast_mut().cast(),
            ptr::null_mut(),
        ];
        // SAFETY: a plain read of the global, saved so it can be restored below.
        let saved = unsafe { environ };
        // SAFETY: `envp` is a NULL-terminated array of NUL-terminated strings. It outlives
        // every use of `environ` in this test, and the saved value is restored below.
        unsafe { environ = envp.as_mut_ptr() };

        // SAFETY: `key` is NUL-terminated.
        let found = unsafe { getenv(key.as_ptr().cast()) };
        // SAFETY: `found` points into `a`, which is NUL-terminated.
        let value = unsafe { CStr::from_ptr(found) };
        assert_eq!(value.to_bytes(), b"one");
        // SAFETY: `missing` is NUL-terminated.
        assert!(unsafe { getenv(missing.as_ptr().cast()) }.is_null());

        // SAFETY: restores the value saved above, so later tests see the original state.
        unsafe { environ = saved };
    }

    #[test]
    fn atexit_accepts_the_guaranteed_minimum_then_refuses() {
        extern "C" fn noop() {}
        for _ in 0..ATEXIT_MAX {
            assert_eq!(atexit(noop), 0);
        }
        assert_eq!(atexit(noop), crate::errno::ENOMEM);
        // Empty the table so that no handler is left for the process to run.
        ATEXIT.lock().len = 0;
    }
}
