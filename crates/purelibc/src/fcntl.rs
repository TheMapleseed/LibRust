//! File control options, `open`, and `fcntl` (`<fcntl.h>`).

use core::ffi::{VaList, c_char, c_int, c_uint, c_void};

use pure_syscall::{nr, syscall3, syscall4, syscall6};
pub use purelibc_core::fcntl::{
    AT_EACCESS, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, F_DUPFD,
    F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_GETLK, F_GETOWN, F_RDLCK, F_SETFD, F_SETFL, F_SETLK,
    F_SETLKW, F_SETOWN, F_UNLCK, F_WRLCK, FD_CLOEXEC, O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT,
    O_DIRECT, O_DIRECTORY, O_DSYNC, O_EXCL, O_NOCTTY, O_NOFOLLOW, O_NONBLOCK, O_PATH, O_RDONLY,
    O_RDWR, O_SYNC, O_TMPFILE, O_TRUNC, O_WRONLY,
};
pub use purelibc_core::io_events::{
    SPLICE_F_GIFT, SPLICE_F_MORE, SPLICE_F_MOVE, SPLICE_F_NONBLOCK,
};

use crate::types::{mode_t, off_t, size_t, ssize_t};

/// Internal `openat` taking a resolved `mode`.
pub(crate) unsafe fn openat_raw(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mode: mode_t,
) -> c_int {
    // SAFETY: caller guarantees `pathname` is a NUL-terminated C string.
    let raw = unsafe {
        syscall4(
            nr::OPENAT,
            dirfd as usize,
            pathname as usize,
            flags as usize,
            mode as usize,
        )
    };
    crate::ret_c_int(raw)
}

#[inline]
const fn needs_mode(flags: c_int) -> bool {
    (flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE
}

/// Opens `pathname` relative to `dirfd`. Returns a file descriptor, or `-1` with
/// `errno` set.
///
/// # Safety
///
/// `pathname` must point to a NUL-terminated string, and a `mode_t` argument must be
/// supplied when `flags` includes `O_CREAT` or `O_TMPFILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn openat(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mut ap: ...
) -> c_int {
    let mode = if needs_mode(flags) {
        // SAFETY: caller must supply `mode_t` when `O_CREAT` or `O_TMPFILE` is set.
        unsafe { ap.next_arg::<mode_t>() }
    } else {
        0
    };
    // SAFETY: forwarded with verified contract on `pathname`.
    unsafe { openat_raw(dirfd, pathname, flags, mode) }
}

/// 64-bit alias (`openat64`).
///
/// # Safety
///
/// See [`openat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn openat64(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mut ap: ...
) -> c_int {
    let mode = if needs_mode(flags) {
        // SAFETY: caller supplies `mode_t` when `O_CREAT` or `O_TMPFILE` is set.
        unsafe { ap.next_arg::<mode_t>() }
    } else {
        0
    };
    // SAFETY: Linux 64-bit `openat` handles large files natively.
    unsafe { openat_raw(dirfd, pathname, flags, mode) }
}

/// Opens `pathname` relative to the current directory.
///
/// # Safety
///
/// `pathname` must point to a NUL-terminated string, and a `mode_t` argument must be
/// supplied when `flags` includes `O_CREAT` or `O_TMPFILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open(pathname: *const c_char, flags: c_int, mut ap: ...) -> c_int {
    let mode = if needs_mode(flags) {
        // SAFETY: caller supplies `mode_t` when `O_CREAT` or `O_TMPFILE` is set.
        unsafe { ap.next_arg::<mode_t>() }
    } else {
        0
    };
    // SAFETY: forwarded to `openat_raw` with `AT_FDCWD`.
    unsafe { openat_raw(AT_FDCWD, pathname, flags, mode) }
}

/// 64-bit alias (`open64`).
///
/// # Safety
///
/// See [`open`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open64(pathname: *const c_char, flags: c_int, mut ap: ...) -> c_int {
    let mode = if needs_mode(flags) {
        // SAFETY: caller supplies `mode_t` when `O_CREAT` or `O_TMPFILE` is set.
        unsafe { ap.next_arg::<mode_t>() }
    } else {
        0
    };
    // SAFETY: forwarded to `openat_raw` with `AT_FDCWD`.
    unsafe { openat_raw(AT_FDCWD, pathname, flags, mode) }
}

/// Creates or truncates a file (`creat(2)`).
///
/// # Safety
///
/// `pathname` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn creat(pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: POSIX defines `creat(path, mode)` as `open(path, O_WRONLY|O_CREAT|O_TRUNC, mode)`.
    unsafe { openat_raw(AT_FDCWD, pathname, O_WRONLY | O_CREAT | O_TRUNC, mode) }
}

/// Manipulates file descriptor `fd` (`fcntl(2)`).
///
/// # Safety
///
/// Any argument required by `cmd` (such as an `int` or pointer to `struct flock`) must
/// be supplied and valid for that command.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fcntl(fd: c_int, cmd: c_int, ap: ...) -> c_int {
    // SAFETY: forwarded to helper taking `VaList`.
    unsafe { vfcntl(fd, cmd, ap) }
}

unsafe fn vfcntl(fd: c_int, cmd: c_int, mut ap: VaList<'_>) -> c_int {
    let arg: usize = match cmd {
        F_GETFD | F_GETFL | F_GETOWN => 0,
        F_DUPFD | F_DUPFD_CLOEXEC | F_SETFD | F_SETFL | F_SETOWN => {
            // SAFETY: caller supplies an `int` for integer-argument commands.
            unsafe { ap.next_arg::<c_int>() as isize as usize }
        }
        _ => {
            // SAFETY: pointer-argument commands (`F_GETLK`, `F_SETLK`, `F_SETLKW`, etc.)
            // pass a pointer or long-sized argument.
            unsafe { ap.next_arg::<*mut c_void>() as usize }
        }
    };
    // SAFETY: kernel validates `fd`, `cmd`, and `arg`.
    let raw = unsafe { syscall3(nr::FCNTL, fd as usize, cmd as usize, arg) };
    crate::ret_c_int(raw)
}

/// Transfers bytes between pipe `fd_in`/`fd_out` in kernel space (`splice(2)`).
///
/// # Safety
///
/// `off_in` and `off_out` must each be null or valid readable/writable `off_t` pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn splice(
    fd_in: c_int,
    off_in: *mut off_t,
    fd_out: c_int,
    off_out: *mut off_t,
    len: size_t,
    flags: c_uint,
) -> ssize_t {
    // SAFETY: kernel validates descriptors and optional offset pointers.
    let raw = unsafe {
        syscall6(
            nr::SPLICE,
            fd_in as usize,
            off_in as usize,
            fd_out as usize,
            off_out as usize,
            len,
            flags as usize,
        )
    };
    crate::ret_ssize(raw)
}

/// Copies up to `len` bytes between two file descriptors in kernel space (`copy_file_range(2)`).
///
/// # Safety
///
/// `off_in` and `off_out` must each be null or valid readable/writable `off_t` pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn copy_file_range(
    fd_in: c_int,
    off_in: *mut off_t,
    fd_out: c_int,
    off_out: *mut off_t,
    len: size_t,
    flags: c_uint,
) -> ssize_t {
    // SAFETY: kernel validates descriptors and optional offset pointers.
    let raw = unsafe {
        syscall6(
            nr::COPY_FILE_RANGE,
            fd_in as usize,
            off_in as usize,
            fd_out as usize,
            off_out as usize,
            len,
            flags as usize,
        )
    };
    crate::ret_ssize(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn open_creates_a_file_that_the_standard_library_can_read() {
        let path = std::env::temp_dir().join(format!("purelibc-open-{}", std::process::id()));
        let c_path = CString::new(path.to_str().expect("utf-8 temp path")).expect("no NUL");
        let _ = std::fs::remove_file(&path);

        // SAFETY: `c_path` is a NUL-terminated string that outlives the call.
        let fd = unsafe { open(c_path.as_ptr(), O_CREAT | O_WRONLY | O_TRUNC, 0o600) };
        assert!(fd >= 0, "open failed");
        let data = b"created by purelibc";
        // SAFETY: `data` is readable for its full length.
        let n = unsafe { crate::unistd::write(fd, data.as_ptr().cast(), data.len()) };
        assert_eq!(n, data.len() as isize);

        // SAFETY: `F_GETFD` takes no variadic argument.
        let flags = unsafe { fcntl(fd, F_GETFD) };
        assert_eq!(flags, 0);
        // SAFETY: `F_SETFD` sets close-on-exec.
        assert_eq!(unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) }, 0);
        // SAFETY: verify flag persisted.
        assert_eq!(unsafe { fcntl(fd, F_GETFD) }, FD_CLOEXEC);

        // SAFETY: `fd` was opened by this test and is no longer needed.
        assert_eq!(unsafe { crate::unistd::close(fd) }, 0);

        assert_eq!(std::fs::read(&path).expect("read back"), data);
        std::fs::remove_file(&path).expect("remove temp file");
    }

    #[test]
    fn open_missing_file_reports_enoent() {
        let _serial = crate::errno_test_guard();
        let path = std::env::temp_dir().join(format!("purelibc-missing-{}", std::process::id()));
        let c_path = CString::new(path.to_str().expect("utf-8 temp path")).expect("no NUL");
        crate::errno::set_errno(0);
        // SAFETY: `c_path` is a NUL-terminated string that outlives the call.
        let fd = unsafe { open(c_path.as_ptr(), O_RDONLY) };
        assert_eq!(fd, -1);
        // SAFETY: `__errno_location` returns the address of the live errno cell.
        let errno_now = unsafe { *crate::errno::__errno_location() };
        assert_eq!(errno_now, crate::errno::ENOENT);
    }
}
