//! GNU error reporting (`<error.h>`): `error`, `error_at_line`.
//!
//! As glibc's `misc/error.c`: cancellation is disabled for the call, `stdout`
//! is flushed, and the whole message is written under the `stderr` lock:
//! `program_invocation_name: ` (or `error_print_progname ()`), for
//! `error_at_line` `file:line: `, the formatted message, `: strerror (errnum)`
//! when `errnum` is nonzero and a newline. `stderr` is then flushed and, when
//! `status` is nonzero, the process exits with it.

use core::ffi::{CStr, VaList, c_char, c_int, c_uint};
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use purelibc_core::pthread::PTHREAD_CANCEL_DISABLE;

use crate::errno::program_invocation_name;
use crate::pthread::pthread_setcancelstate;
use crate::stdio::fx::{fx_puts, vfx_printf};
use crate::stdio::{fflush, flockfile, funlockfile, stderr, stdout};
use crate::stdlib::exit;
use crate::string::strerror_r;

/// Called instead of printing the program name, when set
/// (`error_print_progname`).
#[allow(non_upper_case_globals, reason = "C ABI variable name")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut error_print_progname: Option<unsafe extern "C" fn()> = None;

/// Number of messages `error` and `error_at_line` have printed
/// (`error_message_count`).
#[allow(non_upper_case_globals, reason = "C ABI variable name")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut error_message_count: c_uint = 0;

/// When nonzero, `error_at_line` prints one message per file and line
/// (`error_one_per_line`).
#[allow(non_upper_case_globals, reason = "C ABI variable name")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut error_one_per_line: c_int = 0;

/// Location of the last `error_at_line` message, for `error_one_per_line`.
static OLD_FILE_NAME: AtomicPtr<c_char> = AtomicPtr::new(core::ptr::null_mut());
static OLD_LINE_NUMBER: AtomicU32 = AtomicU32::new(0);

/// The program name prefix, or the user's `error_print_progname`.
///
/// # Safety
///
/// `stderr` must be locked by the caller.
unsafe fn print_progname(err: *mut crate::stdio::FILE, suffix: &[u8]) {
    // SAFETY: plain read of the C variable.
    if let Some(f) = unsafe { error_print_progname } {
        // SAFETY: user callback taking no arguments.
        unsafe { f() };
        return;
    }
    // SAFETY: plain read of the C variable, set by startup code.
    let name = unsafe { program_invocation_name };
    if !name.is_null() {
        // SAFETY: startup code points it at the NUL-terminated `argv[0]`.
        let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
        // SAFETY: `err` is the open `stderr`.
        let _ = unsafe { fx_puts(err, bytes) };
    }
    // SAFETY: `err` is the open `stderr`.
    let _ = unsafe { fx_puts(err, suffix) };
}

/// Message, errno text, newline and exit (glibc's `error_tail`).
///
/// # Safety
///
/// `stderr` must be locked by the caller; `message`/`args` must form a valid
/// `printf` call.
unsafe fn error_tail(
    err: *mut crate::stdio::FILE,
    status: c_int,
    errnum: c_int,
    message: *const c_char,
    args: VaList<'_>,
) {
    // SAFETY: caller contract.
    let _ = unsafe { vfx_printf(err, message, args) };
    // SAFETY: plain update of the C variable; glibc does not synchronize it.
    unsafe { error_message_count = error_message_count.wrapping_add(1) };
    if errnum != 0 {
        let mut buf = [0 as c_char; 1024];
        // SAFETY: `buf` is writable for its length; GNU `strerror_r` returns a
        // NUL-terminated string (static or in `buf`).
        let text = unsafe { strerror_r(errnum, buf.as_mut_ptr(), buf.len()) };
        // SAFETY: `err` is the open `stderr`.
        let _ = unsafe { fx_puts(err, b": ") };
        if !text.is_null() {
            // SAFETY: see above.
            let bytes = unsafe { CStr::from_ptr(text) }.to_bytes();
            // SAFETY: `err` is the open `stderr`.
            let _ = unsafe { fx_puts(err, bytes) };
        }
    }
    // SAFETY: `err` is the open `stderr`.
    unsafe {
        let _ = fx_puts(err, b"\n");
        let _ = fflush(err);
    }
    if status != 0 {
        // SAFETY: process termination; the recursive `stderr` lock is held by
        // this thread, which `exit`'s stream flush takes again.
        unsafe { exit(status) };
    }
}

/// Runs `body` with cancellation disabled, `stdout` flushed and `stderr`
/// locked.
///
/// # Safety
///
/// Called only from the `error` entry points.
unsafe fn with_stderr(body: impl FnOnce(*mut crate::stdio::FILE)) {
    let mut state: c_int = 0;
    // SAFETY: `state` is writable.
    let _ = unsafe { pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &raw mut state) };
    // SAFETY: plain reads of the standard stream pointers.
    let (out, err) = unsafe { (stdout, stderr) };
    // SAFETY: the standard streams are always open.
    unsafe {
        let _ = fflush(out);
        flockfile(err);
    }
    body(err);
    // SAFETY: locked above by this thread.
    unsafe { funlockfile(err) };
    // SAFETY: restores the state saved above.
    let _ = unsafe { pthread_setcancelstate(state, core::ptr::null_mut()) };
}

/// Prints a diagnostic and, if `status` is nonzero, exits (`error(3)`).
///
/// # Safety
///
/// `message` and the variadic arguments must form a valid `printf` call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn error(status: c_int, errnum: c_int, message: *const c_char, args: ...) {
    // SAFETY: caller contract.
    unsafe {
        with_stderr(|err| {
            print_progname(err, b": ");
            error_tail(err, status, errnum, message, args);
        });
    }
}

/// Prints a diagnostic naming `file_name:line_number` and, if `status` is
/// nonzero, exits (`error_at_line(3)`).
///
/// # Safety
///
/// `file_name` must be null or NUL-terminated; `message` and the variadic
/// arguments must form a valid `printf` call.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn error_at_line(
    status: c_int,
    errnum: c_int,
    file_name: *const c_char,
    line_number: c_uint,
    message: *const c_char,
    args: ...
) {
    // SAFETY: plain read of the C variable.
    if unsafe { error_one_per_line } != 0 {
        let old_file = OLD_FILE_NAME.load(Ordering::Relaxed);
        let same_file = core::ptr::eq(old_file, file_name)
            || (!old_file.is_null()
                && !file_name.is_null()
                // SAFETY: both are NUL-terminated file names from callers.
                && unsafe { CStr::from_ptr(old_file) == CStr::from_ptr(file_name) });
        if OLD_LINE_NUMBER.load(Ordering::Relaxed) == line_number && same_file {
            return;
        }
        OLD_FILE_NAME.store(file_name.cast_mut(), Ordering::Relaxed);
        OLD_LINE_NUMBER.store(line_number, Ordering::Relaxed);
    }
    // SAFETY: caller contract.
    unsafe {
        with_stderr(|err| {
            print_progname(err, b":");
            if file_name.is_null() {
                let _ = fx_puts(err, b" ");
            } else {
                let _ = fx_puts(err, CStr::from_ptr(file_name).to_bytes());
                let _ = fx_puts(err, b":");
                let mut digits = [0u8; 10];
                let mut i = digits.len();
                let mut n = line_number;
                loop {
                    i -= 1;
                    digits[i] = b'0' + (n % 10) as u8;
                    n /= 10;
                    if n == 0 {
                        break;
                    }
                }
                let _ = fx_puts(err, &digits[i..]);
                let _ = fx_puts(err, b": ");
            }
            error_tail(err, status, errnum, message, args);
        });
    }
}
