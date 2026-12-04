//! Kernel event-counter descriptors (`<sys/eventfd.h>`).

use core::ffi::{c_int, c_uint};

use pure_syscall::{nr, syscall2};
pub use purelibc_core::io_events::{EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, eventfd_t};

use crate::errno::{EINVAL, set_errno};
use crate::unistd::{read, write};

/// Creates a new eventfd object initialized to `initval` (`eventfd(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn eventfd(initval: c_uint, flags: c_int) -> c_int {
    // SAFETY: `eventfd2` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::EVENTFD2, initval as usize, flags as usize) })
}

/// Reads an 8-byte counter value from eventfd `fd` into `*value`.
///
/// # Safety
///
/// `value` must be valid for writes of one `eventfd_t` (`u64`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn eventfd_read(fd: c_int, value: *mut eventfd_t) -> c_int {
    if value.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `value` points to 8 writable bytes.
    let n = unsafe { read(fd, value.cast(), core::mem::size_of::<eventfd_t>()) };
    if n == core::mem::size_of::<eventfd_t>() as isize {
        0
    } else {
        if n >= 0 {
            set_errno(EINVAL);
        }
        -1
    }
}

/// Adds 8-byte `value` to eventfd `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn eventfd_write(fd: c_int, value: eventfd_t) -> c_int {
    // SAFETY: `value` is a stack `u64` readable for 8 bytes.
    let n = unsafe {
        write(
            fd,
            core::ptr::from_ref(&value).cast(),
            core::mem::size_of::<eventfd_t>(),
        )
    };
    if n == core::mem::size_of::<eventfd_t>() as isize {
        0
    } else {
        if n >= 0 {
            set_errno(EINVAL);
        }
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unistd::close;

    #[test]
    fn eventfd_write_and_semaphore_read_work() {
        let fd = eventfd(2, EFD_CLOEXEC | EFD_SEMAPHORE);
        assert!(fd >= 0);
        assert_eq!(eventfd_write(fd, 3), 0);
        let mut out: eventfd_t = 0;
        // SAFETY: `out` is valid.
        assert_eq!(unsafe { eventfd_read(fd, &mut out) }, 0);
        assert_eq!(out, 1);
        // SAFETY: `fd` was opened above.
        assert_eq!(unsafe { close(fd) }, 0);
    }
}
