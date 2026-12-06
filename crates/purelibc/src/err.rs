//! Error reporting helpers (`<err.h>`).

use core::ffi::{VaList, c_char, c_int};

use crate::errno::{get_errno, program_invocation_short_name};
use crate::stdio::printf::vfprintf;
use crate::stdio::{fputc, stderr};
use crate::stdlib::exit;
use crate::string::strerror;
use crate::unistd::{STDERR_FILENO, write};

fn write_stderr(msg: &[u8]) {
    // SAFETY: stderr fd; `msg` is a local byte slice.
    let _ = unsafe { write(STDERR_FILENO, msg.as_ptr().cast(), msg.len()) };
}

fn prog_prefix() {
    // SAFETY: CRT sets `program_invocation_short_name` before user code; may be null.
    let name = unsafe { program_invocation_short_name };
    if !name.is_null() {
        let mut p = name;
        // SAFETY: CRT pointer to argv[0] basename; `stderr` is live.
        unsafe {
            while *p != 0 {
                let _ = fputc(c_int::from(*p), stderr);
                p = p.add(1);
            }
        }
    } else {
        write_stderr(b"purelibc");
    }
    write_stderr(b": ");
}

fn emit_errno_suffix() {
    write_stderr(b": ");
    let e = get_errno();
    let msg = strerror(e);
    if !msg.is_null() {
        let mut p = msg;
        // SAFETY: `strerror` returns a static C string; `stderr` is live.
        unsafe {
            while *p != 0 {
                let _ = fputc(c_int::from(*p as u8), stderr);
                p = p.add(1);
            }
        }
    }
    write_stderr(b"\n");
}

/// Prints a warning with errno text (`vwarn(3)`).
///
/// # Safety
///
/// `fmt`/`ap` must form a valid printf call when `fmt` is non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vwarn(fmt: *const c_char, ap: VaList<'_>) {
    prog_prefix();
    if !fmt.is_null() {
        // SAFETY: stderr + caller format contract.
        let _ = unsafe { vfprintf(stderr, fmt, ap) };
    }
    emit_errno_suffix();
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
    prog_prefix();
    if !fmt.is_null() {
        // SAFETY: stderr + caller format contract.
        let _ = unsafe { vfprintf(stderr, fmt, ap) };
    }
    write_stderr(b"\n");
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
