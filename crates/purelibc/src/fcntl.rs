//! File control options, `open`, and `fcntl` (`<fcntl.h>`).

use core::ffi::{VaList, c_char, c_int, c_uint, c_void};

use pure_syscall::{decode, nr, syscall2, syscall3, syscall4, syscall6};
pub use purelibc_core::fcntl::{
    AT_EACCESS, AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT, AT_RECURSIVE, AT_REMOVEDIR,
    AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_GETLK,
    F_GETOWN, F_RDLCK, F_SETFD, F_SETFL, F_SETLK, F_SETLKW, F_SETOWN, F_UNLCK, F_WRLCK, FD_CLOEXEC,
    O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECT, O_DIRECTORY, O_DSYNC, O_EXCL, O_EXEC,
    O_NOCTTY, O_NOFOLLOW, O_NONBLOCK, O_PATH, O_RDONLY, O_RDWR, O_RSYNC, O_SEARCH, O_SYNC,
    O_TMPFILE, O_TRUNC, O_TTY_INIT, O_WRONLY, POSIX_FADV_DONTNEED, POSIX_FADV_NOREUSE,
    POSIX_FADV_NORMAL, POSIX_FADV_RANDOM, POSIX_FADV_SEQUENTIAL, POSIX_FADV_WILLNEED,
};
pub use purelibc_core::io_events::{
    SPLICE_F_GIFT, SPLICE_F_MORE, SPLICE_F_MOVE, SPLICE_F_NONBLOCK,
};

use crate::errno::set_errno;
use crate::types::{mode_t, off_t, pid_t, size_t, ssize_t};

/// Linux `F_GETOWN_EX` — returns owner via [`f_owner_ex`] (avoids negative-pgid errno clash).
const F_GETOWN_EX: c_int = 16;
/// `f_owner_ex.type`: process-group owner (`F_OWNER_PGRP`).
const F_OWNER_PGRP: c_int = 2;

#[repr(C)]
struct f_owner_ex {
    type_: c_int,
    pid: pid_t,
}

/// Internal `openat` taking a resolved `mode`.
pub(crate) unsafe fn openat_raw(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mode: mode_t,
) -> c_int {
    // SAFETY: caller guarantees `pathname` is a NUL-terminated C string.
    let raw = unsafe {
        crate::pthread::syscall_cp(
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

#[inline]
pub(crate) const fn needs_mode(flags: c_int) -> bool {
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

/// 64-bit alias (`creat64`).
///
/// # Safety
///
/// See [`creat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn creat64(pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: forwarded to `creat`.
    unsafe { creat(pathname, mode) }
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

/// 64-bit alias (`fcntl64`).
///
/// # Safety
///
/// See [`fcntl`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fcntl64(fd: c_int, cmd: c_int, ap: ...) -> c_int {
    // SAFETY: forwarded to helper taking `VaList`.
    unsafe { vfcntl(fd, cmd, ap) }
}

/// Linux `fcntl` commands that take no third argument (values from
/// `linux/fcntl.h`). Pulling a vararg for these is undefined behaviour.
const F_GETSIG: c_int = 11;
const F_GETLEASE: c_int = 1025;
const F_GETPIPE_SZ: c_int = 1032;
const F_GET_SEALS: c_int = 1034;
/// Linux `fcntl` commands that take an `int` third argument.
const F_SETSIG: c_int = 10;
const F_SETLEASE: c_int = 1024;
const F_NOTIFY: c_int = 1026;
const F_SETPIPE_SZ: c_int = 1031;
const F_ADD_SEALS: c_int = 1033;

unsafe fn vfcntl(fd: c_int, cmd: c_int, mut ap: VaList<'_>) -> c_int {
    // `F_GETOWN` returns a negative value for process-group owners. Going through
    // `decode` would treat that as errno; use `F_GETOWN_EX` and map the type.
    if cmd == F_GETOWN {
        let mut owner = f_owner_ex {
            type_: 0,
            pid: 0,
        };
        // SAFETY: kernel writes one `f_owner_ex` at `owner`.
        let raw = unsafe {
            syscall3(
                nr::FCNTL,
                fd as usize,
                F_GETOWN_EX as usize,
                (&raw mut owner) as *mut _ as usize,
            )
        };
        return match decode(raw) {
            Ok(_) => {
                if owner.type_ == F_OWNER_PGRP {
                    -owner.pid
                } else {
                    owner.pid
                }
            }
            Err(err) => {
                set_errno(err.0);
                -1
            }
        };
    }
    // Cascade rule: never invent a vararg for no-arg commands. Unknown cmds
    // still take a pointer/long (lock ops, `F_GETOWN_EX`, …) as before so
    // existing callers keep working.
    let arg: usize = match cmd {
        F_GETFD | F_GETFL | F_GETSIG | F_GETLEASE | F_GETPIPE_SZ | F_GET_SEALS => 0,
        F_DUPFD | F_DUPFD_CLOEXEC | F_SETFD | F_SETFL | F_SETOWN | F_SETSIG | F_SETLEASE
        | F_NOTIFY | F_SETPIPE_SZ | F_ADD_SEALS => {
            // SAFETY: caller supplies an `int` for integer-argument commands.
            unsafe { ap.next_arg::<c_int>() as isize as usize }
        }
        _ => {
            // SAFETY: pointer-argument commands (`F_GETLK`, `F_SETLK`, `F_SETLKW`,
            // `F_GETOWN_EX`, …) pass a pointer or long-sized argument.
            unsafe { ap.next_arg::<*mut c_void>() as usize }
        }
    };
    // SAFETY: kernel validates `fd`, `cmd`, and `arg`.
    let raw = if cmd == F_SETLKW {
        // SAFETY: `F_SETLKW` is a blocking POSIX cancellation point.
        unsafe { crate::pthread::syscall_cp(nr::FCNTL, fd as usize, cmd as usize, arg, 0, 0, 0) }
    } else {
        // SAFETY: non-blocking `fcntl` command.
        unsafe { syscall3(nr::FCNTL, fd as usize, cmd as usize, arg) }
    };
    crate::ret_c_int(raw)
}

/// Predeclares an access pattern for file data (`posix_fadvise`).
///
/// Returns `0` on success or a positive `errno` error number directly without setting `errno`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn posix_fadvise(fd: c_int, offset: off_t, len: off_t, advice: c_int) -> c_int {
    // SAFETY: `fadvise64` takes no pointer arguments; returns negative errno on error.
    let raw = unsafe {
        syscall4(
            nr::FADVISE64,
            fd as usize,
            offset as usize,
            len as usize,
            advice as usize,
        )
    };
    match decode(raw) {
        Ok(_) => 0,
        Err(err) => err.0,
    }
}

/// Ensures disk space is allocated for `[offset, offset + len)` on open file `fd` (`posix_fallocate`).
///
/// Returns `0` on success or a positive `errno` error number directly without modifying `errno`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn posix_fallocate(fd: c_int, offset: off_t, len: off_t) -> c_int {
    if offset < 0 || len <= 0 {
        return crate::errno::EINVAL;
    }
    let Some(end) = offset.checked_add(len) else {
        return crate::errno::EFBIG;
    };
    // SAFETY: `fallocate` takes no user pointers and returns negative errno on error.
    let raw = unsafe { syscall4(nr::FALLOCATE, fd as usize, 0, offset as usize, len as usize) };
    match decode(raw) {
        Ok(_) => 0,
        Err(err) if err.0 == crate::errno::EOPNOTSUPP || err.0 == crate::errno::ENOSYS => {
            posix_fallocate_fallback(fd, offset, end)
        }
        Err(err) => err.0,
    }
}

/// 64-bit alias (`posix_fallocate64`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn posix_fallocate64(fd: c_int, offset: off_t, len: off_t) -> c_int {
    posix_fallocate(fd, offset, len)
}

fn posix_fallocate_fallback(fd: c_int, offset: off_t, end: off_t) -> c_int {
    let mut st = core::mem::MaybeUninit::<crate::sys::stat::stat>::uninit();
    // SAFETY: `st` is writable for `size_of::<stat>()`.
    let fstat_raw = unsafe { syscall2(nr::FSTAT, fd as usize, st.as_mut_ptr() as usize) };
    if let Err(err) = decode(fstat_raw) {
        return err.0;
    }
    // SAFETY: `fstat` succeeded, so `st` is initialized.
    let st = unsafe { st.assume_init() };
    let ftype = st.st_mode & crate::sys::stat::S_IFMT;
    if ftype == crate::sys::stat::S_IFIFO {
        return crate::errno::ESPIPE;
    }
    if ftype != crate::sys::stat::S_IFREG {
        return crate::errno::ENODEV;
    }
    if let Err(err) = decode(unsafe {
        // SAFETY: `fcntl(fd, F_GETFL)` takes no pointer arguments.
        syscall3(nr::FCNTL, fd as usize, F_GETFL as usize, 0)
    }) {
        return err.0;
    }
    let step = if st.st_blksize > 0 {
        off_t::from(st.st_blksize)
    } else {
        4096
    };
    let mut pos = offset;
    let mut byte = [0u8; 1];
    while pos < end {
        let write_pos = (pos.saturating_add(step).min(end)) - 1;
        // SAFETY: `byte` is valid for 1-byte read/write.
        let rraw = unsafe {
            syscall4(
                nr::PREAD64,
                fd as usize,
                byte.as_mut_ptr() as usize,
                1,
                write_pos as usize,
            )
        };
        let b = match decode(rraw) {
            Ok(0) => 0u8,
            Ok(_) => byte[0],
            Err(err) => return err.0,
        };
        byte[0] = b;
        // SAFETY: `byte` holds 1 byte to materialize block without altering file contents.
        let wraw = unsafe {
            syscall4(
                nr::PWRITE64,
                fd as usize,
                byte.as_ptr() as usize,
                1,
                write_pos as usize,
            )
        };
        if let Err(err) = decode(wraw) {
            return err.0;
        }
        pos = write_pos + 1;
    }
    0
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

/// Allocates disk space on `fd` (`fallocate(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fallocate(fd: c_int, mode: c_int, offset: off_t, len: off_t) -> c_int {
    // SAFETY: no user pointers; kernel validates mode/offset/len.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::FALLOCATE,
            fd as usize,
            mode as usize,
            offset as usize,
            len as usize,
        )
    })
}

/// Duplicates pipe data (`tee(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tee(fd_in: c_int, fd_out: c_int, len: size_t, flags: c_uint) -> ssize_t {
    // SAFETY: kernel validates pipe descriptors and flags.
    crate::ret_ssize(unsafe {
        syscall4(
            nr::TEE,
            fd_in as usize,
            fd_out as usize,
            len,
            flags as usize,
        )
    })
}

/// Splices user iovecs into a pipe (`vmsplice(2)`).
///
/// # Safety
///
/// `iov` must point to `nr_segs` valid `iovec`s.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vmsplice(
    fd: c_int,
    iov: *const crate::types::iovec,
    nr_segs: size_t,
    flags: c_uint,
) -> ssize_t {
    // SAFETY: caller provides `nr_segs` valid iovecs; kernel validates fd/flags.
    crate::ret_ssize(unsafe {
        syscall4(
            nr::VMSPLICE,
            fd as usize,
            iov as usize,
            nr_segs,
            flags as usize,
        )
    })
}

/// Initiates readahead on `fd` (`readahead(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn readahead(fd: c_int, offset: off_t, count: size_t) -> ssize_t {
    // SAFETY: no user pointers; kernel validates fd/offset/count.
    crate::ret_ssize(unsafe { syscall3(nr::READAHEAD, fd as usize, offset as usize, count) })
}

/// Syncs a file range (`sync_file_range(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sync_file_range(fd: c_int, offset: off_t, nbytes: off_t, flags: c_uint) -> c_int {
    // SAFETY: no user pointers; kernel validates fd/range/flags.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::SYNC_FILE_RANGE,
            fd as usize,
            offset as usize,
            nbytes as usize,
            flags as usize,
        )
    })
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

/// Opaque file handle header (`struct file_handle`); `f_handle` holds
/// `handle_bytes` bytes of file-system specific data.
#[repr(C)]
#[derive(Debug)]
pub struct file_handle {
    /// Size of `f_handle` in bytes.
    pub handle_bytes: c_uint,
    /// Handle type.
    pub handle_type: c_int,
    /// File identifier (flexible array member).
    pub f_handle: [u8; 0],
}

/// Obtains a persistent handle for `name` relative to `dfd` (`name_to_handle_at(2)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `handle` must be writable for
/// `handle->handle_bytes` bytes beyond its header; `mnt_id` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn name_to_handle_at(
    dfd: c_int,
    name: *const c_char,
    handle: *mut file_handle,
    mnt_id: *mut c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates the path, the sized handle buffer and `mnt_id`.
    crate::ret_c_int(unsafe {
        pure_syscall::syscall5(
            nr::NAME_TO_HANDLE_AT,
            dfd as usize,
            name as usize,
            handle as usize,
            mnt_id as usize,
            flags as usize,
        )
    })
}

/// Opens the file referred to by `handle` (`open_by_handle_at(2)`). A
/// cancellation point.
///
/// # Safety
///
/// `handle` must point to a complete handle obtained from `name_to_handle_at`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open_by_handle_at(
    mount_fd: c_int,
    handle: *mut file_handle,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates the handle against its declared size.
    crate::ret_c_int(unsafe {
        crate::pthread::syscall_cp(
            nr::OPEN_BY_HANDLE_AT,
            mount_fd as usize,
            handle as usize,
            flags as usize,
            0,
            0,
            0,
        )
    })
}

/// Extended open parameters for `openat2` (`struct open_how`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct open_how {
    /// `O_*` open flags.
    pub flags: u64,
    /// File mode for `O_CREAT` / `O_TMPFILE`.
    pub mode: u64,
    /// `RESOLVE_*` path resolution restrictions.
    pub resolve: u64,
}

/// Opens `filename` relative to `dfd` with extended parameters (`openat2(2)`).
/// A cancellation point.
///
/// # Safety
///
/// `filename` must be NUL-terminated; `how` must point to `how_size` readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn openat2(
    dfd: c_int,
    filename: *const c_char,
    how: *const open_how,
    how_size: size_t,
) -> c_int {
    // SAFETY: kernel validates the path and the sized `open_how` block.
    crate::ret_c_int(unsafe {
        crate::pthread::syscall_cp(
            nr::OPENAT2,
            dfd as usize,
            filename as usize,
            how as usize,
            how_size,
            0,
            0,
        )
    })
}

c_function_alias! {
    "__fcntl" => fcntl,
    "__open" => open,
    "__open64" => open64,
    "fallocate64" => fallocate,
    "posix_fadvise64" => posix_fadvise,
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
