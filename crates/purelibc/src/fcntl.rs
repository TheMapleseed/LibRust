//! File control options and `open` (`<fcntl.h>`).

use core::ffi::{c_char, c_int};

use pure_syscall::{nr, syscall6};

use crate::types::mode_t;

/// Open for reading only.
pub const O_RDONLY: c_int = 0o0;
/// Open for writing only.
pub const O_WRONLY: c_int = 0o1;
/// Open for reading and writing.
pub const O_RDWR: c_int = 0o2;
/// Create the file if it does not exist.
pub const O_CREAT: c_int = 0o100;
/// With `O_CREAT`, fail if the file already exists.
pub const O_EXCL: c_int = 0o200;
/// Do not make the terminal the controlling terminal.
pub const O_NOCTTY: c_int = 0o400;
/// Truncate the file to zero length.
pub const O_TRUNC: c_int = 0o1000;
/// Writes always append to the end of the file.
pub const O_APPEND: c_int = 0o2000;
/// Non-blocking I/O.
pub const O_NONBLOCK: c_int = 0o4000;
/// Fail unless the path is a directory.
pub const O_DIRECTORY: c_int = 0o200000;
/// Close the descriptor automatically on `execve`.
pub const O_CLOEXEC: c_int = 0o2000000;

/// Resolve relative paths against the current working directory.
pub const AT_FDCWD: c_int = -100;

/// Opens `pathname` relative to `dirfd`. Returns a file descriptor, or `-1` with
/// `errno` set.
///
/// # Safety
///
/// `pathname` must point to a NUL-terminated string that is readable for its full
/// length.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn openat(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mode: mode_t,
) -> c_int {
    // SAFETY: the caller guarantees `pathname` is a readable C string. The kernel
    // reads it up to the NUL terminator and returns `EFAULT` for bad addresses.
    let raw = unsafe {
        syscall6(
            nr::OPENAT,
            dirfd as usize,
            pathname as usize,
            flags as usize,
            mode as usize,
            0,
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Opens `pathname` relative to the current directory. Returns a file descriptor,
/// or `-1` with `errno` set.
///
/// C declares `open` as variadic, and the third argument matters only when `flags`
/// contains `O_CREAT`. Rust cannot define C-variadic functions on stable, so this
/// takes `mode` as a fixed argument. On x86_64 and aarch64, the calling conventions
/// pass integer arguments in the same registers either way. The kernel ignores
/// `mode` unless the call creates a file.
///
/// # Safety
///
/// `pathname` must point to a NUL-terminated string that is readable for its full
/// length.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open(pathname: *const c_char, flags: c_int, mode: mode_t) -> c_int {
    // SAFETY: forwarded; the caller upholds the contract of `openat`.
    unsafe { openat(AT_FDCWD, pathname, flags, mode) }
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
        assert_eq!(crate::unistd::close(fd), 0);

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
        let fd = unsafe { open(c_path.as_ptr(), O_RDONLY, 0) };
        assert_eq!(fd, -1);
        // SAFETY: `__errno_location` returns the address of the live errno cell.
        let errno_now = unsafe { *crate::errno::__errno_location() };
        assert_eq!(errno_now, crate::errno::ENOENT);
    }
}
