//! Disk quota control (`<sys/quota.h>`).

use core::ffi::{c_char, c_int, c_void};

use pure_syscall::{nr, syscall4};

/// Manipulates disk quotas on the device `special` (`quotactl(2)`).
///
/// # Safety
///
/// `special` must be null or NUL-terminated and `addr` must satisfy `cmd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn quotactl(
    cmd: c_int,
    special: *const c_char,
    id: c_int,
    addr: *mut c_char,
) -> c_int {
    // SAFETY: kernel validates `special` and `addr` against `cmd`.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::QUOTACTL,
            cmd as usize,
            special as usize,
            id as usize,
            addr as usize,
        )
    })
}

/// Manipulates disk quotas on the file system containing `fd` (`quotactl_fd(2)`).
///
/// # Safety
///
/// `addr` must satisfy `cmd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn quotactl_fd(fd: c_int, cmd: c_int, id: c_int, addr: *mut c_void) -> c_int {
    // SAFETY: kernel validates `addr` against `cmd`.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::QUOTACTL_FD,
            fd as usize,
            cmd as usize,
            id as usize,
            addr as usize,
        )
    })
}
