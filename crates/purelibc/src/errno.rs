//! Error numbers (`<errno.h>`) and the `errno` location.
//!
//! Limitation: `errno` is one process-wide cell, not per-thread storage. That is
//! correct for single-threaded programs. Per-thread `errno` needs thread-local
//! storage, which comes with threading support.

use core::ffi::c_int;
use core::sync::atomic::{AtomicI32, Ordering};

/// Operation not permitted.
pub const EPERM: c_int = 1;
/// No such file or directory.
pub const ENOENT: c_int = 2;
/// No such process.
pub const ESRCH: c_int = 3;
/// Interrupted system call.
pub const EINTR: c_int = 4;
/// Input/output error.
pub const EIO: c_int = 5;
/// No such device or address.
pub const ENXIO: c_int = 6;
/// Argument list too long.
pub const E2BIG: c_int = 7;
/// Exec format error.
pub const ENOEXEC: c_int = 8;
/// Bad file descriptor.
pub const EBADF: c_int = 9;
/// No child processes.
pub const ECHILD: c_int = 10;
/// Resource temporarily unavailable.
pub const EAGAIN: c_int = 11;
/// Cannot allocate memory.
pub const ENOMEM: c_int = 12;
/// Permission denied.
pub const EACCES: c_int = 13;
/// Bad address.
pub const EFAULT: c_int = 14;
/// Device or resource busy.
pub const EBUSY: c_int = 16;
/// File exists.
pub const EEXIST: c_int = 17;
/// Cross-device link.
pub const EXDEV: c_int = 18;
/// No such device.
pub const ENODEV: c_int = 19;
/// Not a directory.
pub const ENOTDIR: c_int = 20;
/// Is a directory.
pub const EISDIR: c_int = 21;
/// Invalid argument.
pub const EINVAL: c_int = 22;
/// Too many open files in system.
pub const ENFILE: c_int = 23;
/// Too many open files.
pub const EMFILE: c_int = 24;
/// Inappropriate ioctl for device.
pub const ENOTTY: c_int = 25;
/// File too large.
pub const EFBIG: c_int = 27;
/// No space left on device.
pub const ENOSPC: c_int = 28;
/// Illegal seek.
pub const ESPIPE: c_int = 29;
/// Read-only file system.
pub const EROFS: c_int = 30;
/// Too many links.
pub const EMLINK: c_int = 31;
/// Broken pipe.
pub const EPIPE: c_int = 32;
/// Numerical argument out of domain.
pub const EDOM: c_int = 33;
/// Numerical result out of range.
pub const ERANGE: c_int = 34;
/// Function not implemented.
pub const ENOSYS: c_int = 38;
/// Value too large for defined data type.
pub const EOVERFLOW: c_int = 75;
/// Connection timed out.
pub const ETIMEDOUT: c_int = 110;

static ERRNO: AtomicI32 = AtomicI32::new(0);

/// Stores `value` as the current error number.
pub(crate) fn set_errno(value: c_int) {
    ERRNO.store(value, Ordering::Relaxed);
}

/// Returns the address of the `errno` cell, as `__errno_location(3)` does.
///
/// The C macro `errno` expands to `(*__errno_location())`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __errno_location() -> *mut c_int {
    ERRNO.as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_location_reads_and_writes_the_shared_cell() {
        let _serial = crate::errno_test_guard();
        set_errno(EINVAL);
        // SAFETY: `__errno_location` returns a pointer to a live static `AtomicI32`,
        // whose address is valid for reads and writes.
        let value = unsafe { *__errno_location() };
        assert_eq!(value, EINVAL);
        // SAFETY: as above.
        unsafe { *__errno_location() = ENOENT };
        assert_eq!(ERRNO.load(Ordering::Relaxed), ENOENT);
        set_errno(0);
    }
}
