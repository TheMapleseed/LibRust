//! Error reporting helpers (`<err.h>`).
//!
//! As glibc's `misc/err.c`: each message is written under the `stderr` lock
//! as `program_invocation_short_name: `, the formatted text and, for the
//! `warn`/`err` forms, `: strerror (errno)` with `errno` as it was on entry,
//! then a newline. Streams of either orientation are supported.

use core::ffi::{CStr, VaList, c_char, c_int};

use crate::errno::{get_errno, program_invocation_short_name, set_errno};
use crate::stdio::fx::{fx_puts, vfx_printf};
use crate::stdio::{FILE, flockfile, funlockfile, stderr};
use crate::stdlib::exit;
use crate::string::strerror;

/// `program_invocation_short_name: ` (glibc's `__progname`).
///
/// # Safety
///
/// `err` must be the open `stderr`.
unsafe fn progname_prefix(err: *mut FILE) {
    // SAFETY: plain read of the C variable, set by startup code.
    let name = unsafe { program_invocation_short_name };
    if !name.is_null() {
        // SAFETY: startup code points it at a NUL-terminated basename of `argv[0]`.
        let _ = unsafe { fx_puts(err, CStr::from_ptr(name).to_bytes()) };
    }
    // SAFETY: caller contract.
    let _ = unsafe { fx_puts(err, b": ") };
}

/// `strerror (saved)` followed by a newline (glibc's `"%m\n"`).
///
/// # Safety
///
/// `err` must be the open `stderr`.
unsafe fn errno_text(err: *mut FILE, saved: c_int) {
    let msg = strerror(saved);
    if !msg.is_null() {
        // SAFETY: `strerror` returns a NUL-terminated string.
        let _ = unsafe { fx_puts(err, CStr::from_ptr(msg).to_bytes()) };
    }
    // SAFETY: caller contract.
    let _ = unsafe { fx_puts(err, b"\n") };
    set_errno(saved);
}

/// Prints a warning with errno text (`vwarn(3)`).
///
/// # Safety
///
/// `fmt`/`ap` must form a valid printf call when `fmt` is non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vwarn(fmt: *const c_char, ap: VaList<'_>) {
    let saved = get_errno();
    // SAFETY: plain read of the standard stream pointer.
    let err = unsafe { stderr };
    // SAFETY: `stderr` is always open; caller's format contract.
    unsafe {
        flockfile(err);
        progname_prefix(err);
        if !fmt.is_null() {
            let _ = vfx_printf(err, fmt, ap);
            let _ = fx_puts(err, b": ");
        }
        errno_text(err, saved);
        funlockfile(err);
    }
}

/// Prints a warning with errno text (`warn(3)`).
///
/// # Safety
///
/// See [`vwarn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn warn(fmt: *const c_char, ap: ...) {
    // SAFETY: forwarded to `vwarn`.
    unsafe { vwarn(fmt, ap) };
}

/// Prints a warning without errno (`vwarnx(3)`).
///
/// # Safety
///
/// See [`vwarn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vwarnx(fmt: *const c_char, ap: VaList<'_>) {
    // SAFETY: plain read of the standard stream pointer.
    let err = unsafe { stderr };
    // SAFETY: `stderr` is always open; caller's format contract.
    unsafe {
        flockfile(err);
        progname_prefix(err);
        if !fmt.is_null() {
            let _ = vfx_printf(err, fmt, ap);
        }
        let _ = fx_puts(err, b"\n");
        funlockfile(err);
    }
}

/// Prints a warning without errno (`warnx(3)`).
///
/// # Safety
///
/// See [`vwarn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn warnx(fmt: *const c_char, ap: ...) {
    // SAFETY: forwarded to `vwarnx`.
    unsafe { vwarnx(fmt, ap) };
}

/// Prints an error with errno and exits (`verr(3)`).
///
/// # Safety
///
/// See [`vwarn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn verr(eval: c_int, fmt: *const c_char, ap: VaList<'_>) -> ! {
    // SAFETY: forwarded to `vwarn`.
    unsafe { vwarn(fmt, ap) };
    // SAFETY: process termination.
    unsafe { exit(eval) };
}

/// Prints an error with errno and exits (`err(3)`).
///
/// # Safety
///
/// See [`vwarn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn err(eval: c_int, fmt: *const c_char, ap: ...) -> ! {
    // SAFETY: forwarded to `verr`.
    unsafe { verr(eval, fmt, ap) };
}

/// Prints an error without errno and exits (`verrx(3)`).
///
/// # Safety
///
/// See [`vwarn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn verrx(eval: c_int, fmt: *const c_char, ap: VaList<'_>) -> ! {
    // SAFETY: forwarded to `vwarnx`.
    unsafe { vwarnx(fmt, ap) };
    // SAFETY: process termination.
    unsafe { exit(eval) };
}

/// Prints an error without errno and exits (`errx(3)`).
///
/// # Safety
///
/// See [`vwarn`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn errx(eval: c_int, fmt: *const c_char, ap: ...) -> ! {
    // SAFETY: forwarded to `verrx`.
    unsafe { verrx(eval, fmt, ap) };
}
