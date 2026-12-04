//! Advisory file locking (`<sys/file.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall2};
pub use purelibc_core::io_events::{LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN};

/// Applies or removes an advisory lock on open file descriptor `fd` (`flock(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn flock(fd: c_int, operation: c_int) -> c_int {
    // SAFETY: `flock` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::FLOCK, fd as usize, operation as usize) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stdlib::mkstemp;
    use crate::unistd::{close, unlink};

    #[test]
    fn flock_locks_and_unlocks_temp_file() {
        let mut tmpl = *b"/tmp/purelibc-flock-XXXXXX\0";
        // SAFETY: mutable NUL-terminated buffer ending in `XXXXXX`.
        let fd = unsafe { mkstemp(tmpl.as_mut_ptr().cast()) };
        assert!(fd >= 0);
        assert_eq!(flock(fd, LOCK_EX | LOCK_NB), 0);
        assert_eq!(flock(fd, LOCK_UN), 0);
        // SAFETY: `fd` and `tmpl` were created above.
        unsafe {
            assert_eq!(close(fd), 0);
            assert_eq!(unlink(tmpl.as_ptr().cast()), 0);
        }
    }
}
