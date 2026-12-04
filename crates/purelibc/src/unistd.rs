//! POSIX operating-system API (`<unistd.h>`).

use core::ffi::{c_char, c_int, c_void};

use pure_syscall::{nr, syscall6};

use crate::types::{off_t, pid_t, size_t, ssize_t};

/// Standard input.
pub const STDIN_FILENO: c_int = 0;
/// Standard output.
pub const STDOUT_FILENO: c_int = 1;
/// Standard error.
pub const STDERR_FILENO: c_int = 2;

/// Set the offset to `offset` bytes from the start of the file.
pub const SEEK_SET: c_int = 0;
/// Set the offset relative to the current position.
pub const SEEK_CUR: c_int = 1;
/// Set the offset relative to the end of the file.
pub const SEEK_END: c_int = 2;

/// Process-wide environment, in the `environ` form C programs expect.
///
/// It is a `NULL`-terminated array of `"NAME=value"` strings. The C runtime (`crt`)
/// sets it before `main` runs. It is null until then.
// The name is fixed by POSIX: C programs refer to the symbol `environ`.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut environ: *mut *mut c_char = core::ptr::null_mut();

/// Returns the process ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpid() -> pid_t {
    // SAFETY: `getpid` takes no arguments and cannot fail.
    let raw = unsafe { syscall6(nr::GETPID, 0, 0, 0, 0, 0, 0) };
    raw as pid_t
}

/// Closes a file descriptor. Returns `0`, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn close(fd: c_int) -> c_int {
    // SAFETY: `close` takes no pointer arguments. A wrong `fd` makes the kernel
    // return `EBADF`. Using a descriptor after closing it is a logic error, not
    // memory unsafety.
    let raw = unsafe { syscall6(nr::CLOSE, fd as usize, 0, 0, 0, 0, 0) };
    crate::ret_c_int(raw)
}

/// Repositions the file offset. Returns the new offset, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t {
    // SAFETY: `lseek` takes no pointer arguments.
    let raw = unsafe {
        syscall6(
            nr::LSEEK,
            fd as usize,
            offset as usize,
            whence as usize,
            0,
            0,
            0,
        )
    };
    match pure_syscall::decode(raw) {
        Ok(position) => position as off_t,
        Err(error) => {
            crate::errno::set_errno(error.0);
            -1
        }
    }
}

/// Reads up to `count` bytes from `fd` into `buf`. Returns the number of bytes read,
/// `0` at end of file, or `-1` with `errno` set.
///
/// # Safety
///
/// `buf` must be valid for writes of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t {
    if count > isize::MAX as usize {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    // SAFETY: the caller guarantees `buf` is writable for `count` bytes, which the
    // length check above keeps within `isize::MAX`. The kernel writes at most `count`.
    let raw = unsafe { syscall6(nr::READ, fd as usize, buf as usize, count, 0, 0, 0) };
    crate::ret_ssize(raw)
}

/// Writes up to `count` bytes from `buf` to `fd`. Returns the number of bytes written,
/// or `-1` with `errno` set.
///
/// # Safety
///
/// `buf` must be valid for reads of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t {
    if count > isize::MAX as usize {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    // SAFETY: the caller guarantees `buf` is readable for `count` bytes, which the
    // length check above keeps within `isize::MAX`. The kernel reads at most `count`.
    let raw = unsafe { syscall6(nr::WRITE, fd as usize, buf as usize, count, 0, 0, 0) };
    crate::ret_ssize(raw)
}

/// Terminates every thread in the process with `status`. Never returns.
///
/// This does not run `atexit` handlers. Use [`crate::stdlib::exit`] for that.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _exit(status: c_int) -> ! {
    loop {
        // SAFETY: `exit_group` takes no pointer arguments and does not return.
        unsafe { syscall6(nr::EXIT_GROUP, status as usize, 0, 0, 0, 0, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn getpid_matches_the_standard_library() {
        assert_eq!(getpid() as u32, std::process::id());
    }

    #[test]
    fn write_read_seek_and_close_round_trip_through_a_file() {
        let path = std::env::temp_dir().join(format!("purelibc-unistd-{}", std::process::id()));
        // Read-write, because the test reads back what it writes.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("create temp file");
        let fd = file.as_raw_fd();

        let payload = b"purelibc round trip";
        // SAFETY: `payload` is readable for its full length.
        let written = unsafe { write(fd, payload.as_ptr().cast(), payload.len()) };
        assert_eq!(written, payload.len() as ssize_t);

        assert_eq!(lseek(fd, 0, SEEK_SET), 0);

        let mut back = [0u8; 32];
        // SAFETY: `back` is writable for its full length.
        let read_bytes = unsafe { read(fd, back.as_mut_ptr().cast(), back.len()) };
        assert_eq!(read_bytes, payload.len() as ssize_t);
        assert_eq!(&back[..payload.len()], payload);

        // The descriptor is owned by `file`; close it through the library and then
        // forget the `File` so it is not closed a second time.
        assert_eq!(close(fd), 0);
        core::mem::forget(file);
        std::fs::remove_file(&path).expect("remove temp file");
    }

    #[test]
    fn read_rejects_counts_above_isize_max_with_einval() {
        let _serial = crate::errno_test_guard();
        crate::errno::set_errno(0);
        let mut byte = 0u8;
        // SAFETY: the length check fails before the kernel is entered, so `buf` is
        // never accessed.
        let rc = unsafe { read(0, (&mut byte as *mut u8).cast(), usize::MAX) };
        assert_eq!(rc, -1);
        // SAFETY: `__errno_location` returns the address of the live errno cell.
        let errno_now = unsafe { *crate::errno::__errno_location() };
        assert_eq!(errno_now, crate::errno::EINVAL);
    }
}
