//! Filesystem event monitoring (`<sys/inotify.h>`).

use core::ffi::{c_char, c_int};

use pure_syscall::{nr, syscall1, syscall2, syscall3};
pub use purelibc_core::io_events::{
    IN_ACCESS, IN_ALL_EVENTS, IN_ATTRIB, IN_CLOEXEC, IN_CLOSE, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE,
    IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_IGNORED, IN_ISDIR,
    IN_MASK_ADD, IN_MASK_CREATE, IN_MODIFY, IN_MOVE, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO,
    IN_NONBLOCK, IN_ONESHOT, IN_ONLYDIR, IN_OPEN, IN_Q_OVERFLOW, IN_UNMOUNT, inotify_event,
};

/// Initializes a new inotify instance with `flags` (`IN_CLOEXEC`, `IN_NONBLOCK`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inotify_init1(flags: c_int) -> c_int {
    // SAFETY: `inotify_init1` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::INOTIFY_INIT1, flags as usize) })
}

/// Initializes a new inotify instance (`inotify_init(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inotify_init() -> c_int {
    inotify_init1(0)
}

/// Adds or updates a watch on `pathname` for `mask` events (`inotify_add_watch(2)`).
///
/// # Safety
///
/// `pathname` must point to a NUL-terminated path string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int {
    // SAFETY: kernel validates `fd`, `pathname`, and `mask`.
    let raw = unsafe {
        syscall3(
            nr::INOTIFY_ADD_WATCH,
            fd as usize,
            pathname as usize,
            mask as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Removes watch descriptor `wd` from inotify instance `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inotify_rm_watch(fd: c_int, wd: c_int) -> c_int {
    // SAFETY: `inotify_rm_watch` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::INOTIFY_RM_WATCH, fd as usize, wd as usize) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unistd::close;
    use std::ffi::CString;

    #[test]
    fn inotify_watches_and_unwatches_temp_dir() {
        let fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
        assert!(fd >= 0);
        let dir = CString::new(std::env::temp_dir().to_str().expect("utf8")).expect("nul");
        // SAFETY: `dir` is NUL-terminated.
        let wd = unsafe { inotify_add_watch(fd, dir.as_ptr(), IN_CREATE) };
        assert!(wd >= 0);
        assert_eq!(inotify_rm_watch(fd, wd), 0);
        // SAFETY: `fd` was opened above.
        assert_eq!(unsafe { close(fd) }, 0);
    }
}
