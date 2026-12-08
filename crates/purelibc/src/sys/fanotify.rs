//! File system event notification (`<sys/fanotify.h>`).

use core::ffi::{c_char, c_int, c_uint};

use pure_syscall::{nr, syscall2, syscall5};

/// Creates a fanotify notification group (`fanotify_init(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fanotify_init(flags: c_uint, event_f_flags: c_uint) -> c_int {
    // SAFETY: `fanotify_init` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::FANOTIFY_INIT, flags as usize, event_f_flags as usize) })
}

/// Adds, removes or modifies a fanotify mark (`fanotify_mark(2)`).
///
/// # Safety
///
/// `pathname` must be null or a NUL-terminated path.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fanotify_mark(
    fanotify_fd: c_int,
    flags: c_uint,
    mask: u64,
    dfd: c_int,
    pathname: *const c_char,
) -> c_int {
    // SAFETY: kernel validates the optional path; the 64-bit mask fits one register.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::FANOTIFY_MARK,
            fanotify_fd as usize,
            flags as usize,
            mask as usize,
            dfd as usize,
            pathname as usize,
        )
    })
}
