//! POSIX operating-system API (`<unistd.h>`).

use core::ffi::{CStr, VaList, c_char, c_int, c_long, c_uint, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use pure_syscall::{decode, nr, syscall0, syscall1, syscall2, syscall3, syscall4};
pub use purelibc_arch::syscall_asm::{purelibc_set_errno_neg1, purelibc_syscall, purelibc_vfork};

use crate::errno::{EFAULT, EINVAL, ENAMETOOLONG, ENOENT, ENOTTY, ERANGE, set_errno};
use crate::fcntl::{AT_FDCWD, AT_REMOVEDIR, fcntl};
use crate::signal::SIGCHLD;
use crate::sys::auxv::{AT_PAGESZ, getauxval};
use crate::sys::ioctl::{TCGETS, TIOCGPGRP, TIOCSPGRP, ioctl};
use crate::types::{gid_t, off_t, pid_t, size_t, ssize_t, timespec, uid_t};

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

/// Test for existence (`access`).
pub const F_OK: c_int = 0;
/// Test for execute permission (`access`).
pub const X_OK: c_int = 1;
/// Test for write permission (`access`).
pub const W_OK: c_int = 2;
/// Test for read permission (`access`).
pub const R_OK: c_int = 4;

/// `sysconf`: clock ticks per second.
pub const _SC_CLK_TCK: c_int = 2;
/// `sysconf`: max open files per process.
pub const _SC_OPEN_MAX: c_int = 4;
/// `sysconf`: memory page size in bytes.
pub const _SC_PAGESIZE: c_int = 30;
/// `sysconf`: alias of `_SC_PAGESIZE`.
pub const _SC_PAGE_SIZE: c_int = 30;
/// `sysconf`: online CPU count.
pub const _SC_NPROCESSORS_ONLN: c_int = 84;
/// `sysconf`: configured CPU count.
pub const _SC_NPROCESSORS_CONF: c_int = 83;
/// `sysconf`: host name max length.
pub const _SC_HOST_NAME_MAX: c_int = 180;

/// Process-wide environment (`environ`).
///
/// The C runtime sets this before `main` runs. Environment mutators (`setenv`, `putenv`,
/// `unsetenv`, `clearenv`) maintain it on the heap once modified.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut environ: *mut *mut c_char = null_mut();

/// `getopt`: current option argument.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut optarg: *mut c_char = null_mut();

/// `getopt`: index of next `argv` element to process.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut optind: c_int = 1;

/// `getopt`: nonzero to print diagnostic errors.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut opterr: c_int = 1;

/// `getopt`: last unrecognized option character.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut optopt: c_int = 0;

static OPTPOS: AtomicUsize = AtomicUsize::new(1);

/// Returns the process ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpid() -> pid_t {
    // SAFETY: `getpid` takes no arguments and cannot fail.
    let raw = unsafe { syscall0(nr::GETPID) };
    raw as pid_t
}

/// Returns the parent process ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getppid() -> pid_t {
    // SAFETY: `getppid` takes no arguments.
    unsafe { syscall0(nr::GETPPID) as pid_t }
}

/// Returns the calling thread ID (`gettid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gettid() -> pid_t {
    // SAFETY: `gettid` takes no arguments.
    unsafe { syscall0(nr::GETTID) as pid_t }
}

/// Returns the real user ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getuid() -> uid_t {
    // SAFETY: `getuid` takes no arguments.
    unsafe { syscall0(nr::GETUID) as uid_t }
}

/// Returns the effective user ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn geteuid() -> uid_t {
    // SAFETY: `geteuid` takes no arguments.
    unsafe { syscall0(nr::GETEUID) as uid_t }
}

/// Returns the real group ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getgid() -> gid_t {
    // SAFETY: `getgid` takes no arguments.
    unsafe { syscall0(nr::GETGID) as gid_t }
}

/// Returns the effective group ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getegid() -> gid_t {
    // SAFETY: `getegid` takes no arguments.
    unsafe { syscall0(nr::GETEGID) as gid_t }
}

/// Sets the user ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setuid(uid: uid_t) -> c_int {
    // SAFETY: `setuid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SETUID, uid as usize) })
}

/// Sets the group ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setgid(gid: gid_t) -> c_int {
    // SAFETY: `setgid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SETGID, gid as usize) })
}

/// Returns the process group ID of `pid` (`0` for caller).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpgid(pid: pid_t) -> pid_t {
    // SAFETY: `getpgid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::GETPGID, pid as usize) })
}

/// Sets the process group ID of `pid`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setpgid(pid: pid_t, pgid: pid_t) -> c_int {
    // SAFETY: `setpgid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::SETPGID, pid as usize, pgid as usize) })
}

/// Returns the process group ID of the calling process.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpgrp() -> pid_t {
    getpgid(0)
}

/// Creates a new session and returns its ID.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setsid() -> pid_t {
    // SAFETY: `setsid` takes no arguments.
    crate::ret_c_int(unsafe { syscall0(nr::SETSID) })
}

/// Returns the session ID of `pid` (`0` for caller).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getsid(pid: pid_t) -> pid_t {
    // SAFETY: `getsid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::GETSID, pid as usize) })
}

/// Closes a file descriptor. Returns `0`, or `-1` with `errno` set.
///
/// # Safety
///
/// `fd` must not be owned concurrently by another caller assuming it remains open.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn close(fd: c_int) -> c_int {
    // SAFETY: `close` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::CLOSE, fd as usize) })
}

/// Repositions the file offset. Returns the new offset, or `-1` with `errno` set.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t {
    // SAFETY: `lseek` takes no pointer arguments.
    let raw = unsafe { syscall3(nr::LSEEK, fd as usize, offset as usize, whence as usize) };
    match decode(raw) {
        Ok(position) => position as off_t,
        Err(error) => {
            set_errno(error.0);
            -1
        }
    }
}

/// 64-bit alias (`lseek64`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lseek64(fd: c_int, offset: off_t, whence: c_int) -> off_t {
    lseek(fd, offset, whence)
}

/// Reads up to `count` bytes from `fd` into `buf`.
///
/// # Safety
///
/// `buf` must be valid for writes of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is writable for `count` bytes.
    let raw = unsafe { syscall3(nr::READ, fd as usize, buf as usize, count) };
    crate::ret_ssize(raw)
}

/// Writes up to `count` bytes from `buf` to `fd`.
///
/// # Safety
///
/// `buf` must be valid for reads of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is readable for `count` bytes.
    let raw = unsafe { syscall3(nr::WRITE, fd as usize, buf as usize, count) };
    crate::ret_ssize(raw)
}

/// Reads from `fd` at `offset` without changing the file offset.
///
/// # Safety
///
/// `buf` must be valid for writes of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pread(
    fd: c_int,
    buf: *mut c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is writable for `count` bytes.
    let raw = unsafe {
        syscall4(
            nr::PREAD64,
            fd as usize,
            buf as usize,
            count,
            offset as usize,
        )
    };
    crate::ret_ssize(raw)
}

/// 64-bit alias (`pread64`).
///
/// # Safety
///
/// See [`pread`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pread64(
    fd: c_int,
    buf: *mut c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    // SAFETY: forwarded to `pread`.
    unsafe { pread(fd, buf, count, offset) }
}

/// Writes to `fd` at `offset` without changing the file offset.
///
/// # Safety
///
/// `buf` must be valid for reads of `count` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pwrite(
    fd: c_int,
    buf: *const c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    if count > isize::MAX as usize {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees `buf` is readable for `count` bytes.
    let raw = unsafe {
        syscall4(
            nr::PWRITE64,
            fd as usize,
            buf as usize,
            count,
            offset as usize,
        )
    };
    crate::ret_ssize(raw)
}

/// 64-bit alias (`pwrite64`).
///
/// # Safety
///
/// See [`pwrite`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pwrite64(
    fd: c_int,
    buf: *const c_void,
    count: size_t,
    offset: off_t,
) -> ssize_t {
    // SAFETY: forwarded to `pwrite`.
    unsafe { pwrite(fd, buf, count, offset) }
}

/// Duplicates open file descriptor `oldfd` to the lowest unused descriptor.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dup(oldfd: c_int) -> c_int {
    // SAFETY: `dup` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::DUP, oldfd as usize) })
}

/// Duplicates `oldfd` onto `newfd` with `flags` (`O_CLOEXEC`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int {
    // SAFETY: `dup3` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall3(nr::DUP3, oldfd as usize, newfd as usize, flags as usize) })
}

/// Duplicates `oldfd` onto `newfd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dup2(oldfd: c_int, newfd: c_int) -> c_int {
    if oldfd == newfd {
        // SAFETY: `F_GETFD` takes no variadic arguments.
        if unsafe { fcntl(oldfd, crate::fcntl::F_GETFD) } < 0 {
            return -1;
        }
        return newfd;
    }
    dup3(oldfd, newfd, 0)
}

/// Creates a pipe with flags (`O_CLOEXEC`, `O_NONBLOCK`).
///
/// # Safety
///
/// `pipefd` must be valid for writing two `c_int` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pipe2(pipefd: *mut c_int, flags: c_int) -> c_int {
    if pipefd.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `pipefd` is non-null and writable for 2 `c_int`s.
    let raw = unsafe { syscall2(nr::PIPE2, pipefd as usize, flags as usize) };
    crate::ret_c_int(raw)
}

/// Creates a unidirectional pipe (`pipe2(pipefd, 0)`).
///
/// # Safety
///
/// `pipefd` must be valid for writing two `c_int` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pipe(pipefd: *mut c_int) -> c_int {
    // SAFETY: forwarded to `pipe2`.
    unsafe { pipe2(pipefd, 0) }
}

/// Tests whether `fd` refers to a terminal.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn isatty(fd: c_int) -> c_int {
    let mut termios_buf = [0u8; 64];
    let saved = crate::errno::get_errno();
    // SAFETY: `termios_buf` is large enough for Linux `struct termios` / `termios2`.
    let rc = unsafe { ioctl(fd, TCGETS, termios_buf.as_mut_ptr()) };
    if rc == 0 {
        1
    } else {
        set_errno(saved);
        0
    }
}

/// Writes the current working directory into `buf` (up to `size` bytes).
///
/// # Safety
///
/// If `buf` is non-null, it must be writable for `size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getcwd(buf: *mut c_char, size: size_t) -> *mut c_char {
    if buf.is_null() {
        let cap = if size == 0 { 4096 } else { size };
        let mem = crate::malloc::malloc(cap).cast::<c_char>();
        if mem.is_null() {
            return null_mut();
        }
        // SAFETY: `mem` is writable for `cap` bytes.
        let raw = unsafe { syscall2(nr::GETCWD, mem as usize, cap) };
        return match decode(raw) {
            Ok(_) => mem,
            Err(err) => {
                // SAFETY: `mem` came from `malloc`.
                unsafe { crate::malloc::free(mem.cast()) };
                set_errno(err.0);
                null_mut()
            }
        };
    }
    if size == 0 {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `buf` is non-null and writable for `size` bytes.
    let raw = unsafe { syscall2(nr::GETCWD, buf as usize, size) };
    match decode(raw) {
        Ok(_) => buf,
        Err(err) => {
            set_errno(err.0);
            null_mut()
        }
    }
}

/// Changes the current working directory to `path`.
///
/// # Safety
///
/// `path` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn chdir(path: *const c_char) -> c_int {
    // SAFETY: kernel validates `path`.
    crate::ret_c_int(unsafe { syscall1(nr::CHDIR, path as usize) })
}

/// Changes the current working directory to open directory descriptor `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fchdir(fd: c_int) -> c_int {
    // SAFETY: `fchdir` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::FCHDIR, fd as usize) })
}

/// Removes directory entry `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int {
    // SAFETY: kernel validates `pathname`.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::UNLINKAT,
            dirfd as usize,
            pathname as usize,
            flags as usize,
        )
    })
}

/// Unlinks `pathname`.
///
/// # Safety
///
/// `pathname` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn unlink(pathname: *const c_char) -> c_int {
    // SAFETY: forwarded to `unlinkat`.
    unsafe { unlinkat(AT_FDCWD, pathname, 0) }
}

/// Removes an empty directory `pathname`.
///
/// # Safety
///
/// `pathname` must point to a readable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rmdir(pathname: *const c_char) -> c_int {
    // SAFETY: forwarded to `unlinkat` with `AT_REMOVEDIR`.
    unsafe { unlinkat(AT_FDCWD, pathname, AT_REMOVEDIR) }
}

/// Creates a hard link relative to directory descriptors.
///
/// # Safety
///
/// `oldpath` and `newpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn linkat(
    olddirfd: c_int,
    oldpath: *const c_char,
    newdirfd: c_int,
    newpath: *const c_char,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates pointers.
    let raw = unsafe {
        pure_syscall::syscall5(
            nr::LINKAT,
            olddirfd as usize,
            oldpath as usize,
            newdirfd as usize,
            newpath as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Creates a hard link `newpath` to `oldpath`.
///
/// # Safety
///
/// `oldpath` and `newpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn link(oldpath: *const c_char, newpath: *const c_char) -> c_int {
    // SAFETY: forwarded to `linkat`.
    unsafe { linkat(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0) }
}

/// Creates a symbolic link relative to `newdirfd`.
///
/// # Safety
///
/// `target` and `linkpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn symlinkat(
    target: *const c_char,
    newdirfd: c_int,
    linkpath: *const c_char,
) -> c_int {
    // SAFETY: kernel validates pointers.
    let raw = unsafe {
        syscall3(
            nr::SYMLINKAT,
            target as usize,
            newdirfd as usize,
            linkpath as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Creates a symbolic link `linkpath` pointing to `target`.
///
/// # Safety
///
/// `target` and `linkpath` must point to readable NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn symlink(target: *const c_char, linkpath: *const c_char) -> c_int {
    // SAFETY: forwarded to `symlinkat`.
    unsafe { symlinkat(target, AT_FDCWD, linkpath) }
}

/// Reads the target of symbolic link `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be NUL-terminated; `buf` must be writable for `bufsiz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readlinkat(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut c_char,
    bufsiz: size_t,
) -> ssize_t {
    // SAFETY: kernel checks pointers and writes at most `bufsiz` bytes.
    let raw = unsafe {
        syscall4(
            nr::READLINKAT,
            dirfd as usize,
            pathname as usize,
            buf as usize,
            bufsiz,
        )
    };
    crate::ret_ssize(raw)
}

/// Reads the target of symbolic link `pathname`.
///
/// # Safety
///
/// `pathname` must be NUL-terminated; `buf` must be writable for `bufsiz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn readlink(
    pathname: *const c_char,
    buf: *mut c_char,
    bufsiz: size_t,
) -> ssize_t {
    // SAFETY: forwarded to `readlinkat`.
    unsafe { readlinkat(AT_FDCWD, pathname, buf, bufsiz) }
}

/// Checks file accessibility relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn faccessat(
    dirfd: c_int,
    pathname: *const c_char,
    mode: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates `pathname`.
    let raw = unsafe {
        syscall4(
            nr::FACCESSAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Checks accessibility of `pathname` using real UID/GID.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn access(pathname: *const c_char, mode: c_int) -> c_int {
    // SAFETY: forwarded to `faccessat`.
    unsafe { faccessat(AT_FDCWD, pathname, mode, 0) }
}

/// Changes ownership of `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fchownat(
    dirfd: c_int,
    pathname: *const c_char,
    owner: uid_t,
    group: gid_t,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates `pathname`.
    let raw = unsafe {
        pure_syscall::syscall5(
            nr::FCHOWNAT,
            dirfd as usize,
            pathname as usize,
            owner as usize,
            group as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Changes ownership of `pathname`, following symlinks.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn chown(pathname: *const c_char, owner: uid_t, group: gid_t) -> c_int {
    // SAFETY: forwarded to `fchownat`.
    unsafe { fchownat(AT_FDCWD, pathname, owner, group, 0) }
}

/// Changes ownership of `pathname`, without following symlinks.
///
/// # Safety
///
/// `pathname` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lchown(pathname: *const c_char, owner: uid_t, group: gid_t) -> c_int {
    // SAFETY: forwarded to `fchownat` with `AT_SYMLINK_NOFOLLOW`.
    unsafe {
        fchownat(
            AT_FDCWD,
            pathname,
            owner,
            group,
            crate::fcntl::AT_SYMLINK_NOFOLLOW,
        )
    }
}

/// Changes ownership of open descriptor `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fchown(fd: c_int, owner: uid_t, group: gid_t) -> c_int {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `fchown` takes no pointer arguments.
        crate::ret_c_int(unsafe {
            syscall3(nr::FCHOWN, fd as usize, owner as usize, group as usize)
        })
    }
    #[cfg(target_arch = "aarch64")]
    {
        const AT_EMPTY_PATH: c_int = 0x1000;
        // SAFETY: empty NUL string with `AT_EMPTY_PATH` operates directly on `fd`.
        unsafe { fchownat(fd, c"".as_ptr(), owner, group, AT_EMPTY_PATH) }
    }
}

/// Truncates `path` to `length` bytes.
///
/// # Safety
///
/// `path` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn truncate(path: *const c_char, length: off_t) -> c_int {
    // SAFETY: kernel validates `path`.
    crate::ret_c_int(unsafe { syscall2(nr::TRUNCATE, path as usize, length as usize) })
}

/// Truncates open file `fd` to `length` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ftruncate(fd: c_int, length: off_t) -> c_int {
    // SAFETY: `ftruncate` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall2(nr::FTRUNCATE, fd as usize, length as usize) })
}

/// 64-bit alias (`ftruncate64`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ftruncate64(fd: c_int, length: off_t) -> c_int {
    ftruncate(fd, length)
}

/// Flushes file data and metadata to disk.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fsync(fd: c_int) -> c_int {
    // SAFETY: `fsync` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::FSYNC, fd as usize) })
}

/// Flushes file data to disk.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fdatasync(fd: c_int) -> c_int {
    // SAFETY: `fdatasync` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::FDATASYNC, fd as usize) })
}

/// Forks the calling process (`fork(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fork() -> pid_t {
    // SAFETY: creating a child process via `clone(SIGCHLD)` shares no user pointers.
    let raw = unsafe { pure_syscall::syscall5(nr::CLONE, SIGCHLD as usize, 0, 0, 0, 0) };
    crate::ret_c_int(raw)
}

/// Replaces the current process image (`execve(2)`).
///
/// # Safety
///
/// `pathname`, `argv`, and `envp` must be valid NUL-terminated / NULL-terminated arrays.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execve(
    pathname: *const c_char,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    // SAFETY: kernel reads `pathname`, `argv`, and `envp` per caller's contract.
    let raw = unsafe { syscall3(nr::EXECVE, pathname as usize, argv as usize, envp as usize) };
    crate::ret_c_int(raw)
}

/// Executes `pathname` with `argv` and the current `environ`.
///
/// # Safety
///
/// `pathname` and `argv` must be valid C string / NULL-terminated pointer array.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execv(pathname: *const c_char, argv: *const *mut c_char) -> c_int {
    // SAFETY: `environ` is NULL-terminated; `pathname`/`argv` validated by caller.
    unsafe { execve(pathname, argv, environ) }
}

/// Executes `file` (searching `PATH` if it contains no `'/'`) with `argv` and `envp`.
///
/// # Safety
///
/// `file`, `argv`, and `envp` must be valid C string / NULL-terminated pointer arrays.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execvpe(
    file: *const c_char,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    if file.is_null() || argv.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `file` is a readable NUL-terminated string.
    let name = unsafe { CStr::from_ptr(file) }.to_bytes();
    if name.is_empty() {
        set_errno(ENOENT);
        return -1;
    }
    if name.contains(&b'/') {
        // SAFETY: forwarded directly when path has a slash.
        return unsafe { execve(file, argv, envp) };
    }

    // SAFETY: literal is NUL-terminated.
    let path_ptr = unsafe { crate::stdlib::getenv(c"PATH".as_ptr()) };
    let path_bytes = if path_ptr.is_null() {
        b"/bin:/usr/bin".as_slice()
    } else {
        // SAFETY: `getenv` returns a NUL-terminated value.
        unsafe { CStr::from_ptr(path_ptr) }.to_bytes()
    };

    let mut buf = [0u8; 4096];
    let mut saw_eacces = false;

    for dir in path_bytes.split(|&b| b == b':') {
        let dir = if dir.is_empty() { b".".as_slice() } else { dir };
        let need = dir.len() + 1 + name.len() + 1;
        if need > buf.len() {
            set_errno(ENAMETOOLONG);
            continue;
        }
        buf[..dir.len()].copy_from_slice(dir);
        buf[dir.len()] = b'/';
        buf[dir.len() + 1..dir.len() + 1 + name.len()].copy_from_slice(name);
        buf[dir.len() + 1 + name.len()] = 0;
        // SAFETY: `buf` holds a NUL-terminated candidate path.
        unsafe { execve(buf.as_ptr().cast(), argv, envp) };
        let err = crate::errno::get_errno();
        if err == crate::errno::EACCES {
            saw_eacces = true;
        } else if err != ENOENT && err != crate::errno::ENOTDIR {
            return -1;
        }
    }
    if saw_eacces {
        set_errno(crate::errno::EACCES);
    } else {
        set_errno(ENOENT);
    }
    -1
}

/// Executes `file` (searching `PATH`) with `argv` and `environ`.
///
/// # Safety
///
/// `file` and `argv` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execvp(file: *const c_char, argv: *const *mut c_char) -> c_int {
    // SAFETY: `environ` is maintained as NULL-terminated.
    unsafe { execvpe(file, argv, environ) }
}

unsafe fn collect_and_exec(
    path: *const c_char,
    arg0: *const c_char,
    mut ap: VaList<'_>,
    has_envp: bool,
    search_path: bool,
) -> c_int {
    const MAX_STACK_ARGS: usize = 256;
    let mut stack_argv: [*mut c_char; MAX_STACK_ARGS] = [null_mut(); MAX_STACK_ARGS];
    stack_argv[0] = arg0.cast_mut();
    let mut count = 1usize;
    while !arg0.is_null() {
        // SAFETY: caller passes `char *` args terminated by a NULL pointer.
        let next = unsafe { ap.next_arg::<*mut c_char>() };
        if count >= MAX_STACK_ARGS {
            set_errno(crate::errno::E2BIG);
            return -1;
        }
        stack_argv[count] = next;
        count += 1;
        if next.is_null() {
            break;
        }
    }
    let envp = if has_envp {
        // SAFETY: `execle` passes `char *const envp[]` immediately after the terminating NULL.
        unsafe { ap.next_arg::<*const *mut c_char>() }
    } else {
        // SAFETY: `environ` is global NULL-terminated array.
        unsafe { environ }
    };
    if search_path {
        // SAFETY: `stack_argv` is NULL-terminated; `path`/`envp` per caller's contract.
        unsafe { execvpe(path, stack_argv.as_ptr(), envp) }
    } else {
        // SAFETY: `stack_argv` is NULL-terminated; `path`/`envp` per caller's contract.
        unsafe { execve(path, stack_argv.as_ptr(), envp) }
    }
}

/// Variadic `execl(path, arg0, ..., NULL)`.
///
/// # Safety
///
/// Arguments must be `const char *` strings terminated by `(char *)NULL`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execl(path: *const c_char, arg0: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `collect_and_exec`.
    unsafe { collect_and_exec(path, arg0, ap, false, false) }
}

/// Variadic `execlp(file, arg0, ..., NULL)`.
///
/// # Safety
///
/// Arguments must be `const char *` strings terminated by `(char *)NULL`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execlp(file: *const c_char, arg0: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `collect_and_exec`.
    unsafe { collect_and_exec(file, arg0, ap, false, true) }
}

/// Variadic `execle(path, arg0, ..., NULL, envp)`.
///
/// # Safety
///
/// Arguments must be `const char *` strings terminated by `(char *)NULL` followed by `envp`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn execle(path: *const c_char, arg0: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `collect_and_exec`.
    unsafe { collect_and_exec(path, arg0, ap, true, false) }
}

/// Terminates every thread in the process with `status`. Never returns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _exit(status: c_int) -> ! {
    loop {
        // SAFETY: `exit_group` takes no pointer arguments and does not return.
        unsafe { syscall1(nr::EXIT_GROUP, status as usize) };
    }
}

/// Sleeps for `seconds` seconds; returns unslept seconds if interrupted by a signal.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sleep(seconds: c_uint) -> c_uint {
    let req = timespec {
        tv_sec: i64::from(seconds),
        tv_nsec: 0,
    };
    let mut rem = timespec::default();
    // SAFETY: `req` and `rem` are valid stack structs.
    if unsafe { crate::time::nanosleep(&req, &mut rem) } == 0 {
        0
    } else {
        rem.tv_sec.max(0) as c_uint
    }
}

/// Sleeps for `usec` microseconds.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn usleep(usec: c_uint) -> c_int {
    let req = timespec {
        tv_sec: i64::from(usec / 1_000_000),
        tv_nsec: i64::from(usec % 1_000_000) * 1_000,
    };
    // SAFETY: `req` is valid; `rem` may be null.
    unsafe { crate::time::nanosleep(&req, null_mut()) }
}

/// Suspends the calling thread until a signal arrives (`pause(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pause() -> c_int {
    let mut mask = crate::types::sigset_t::default();
    // SAFETY: query current mask then `sigsuspend` with it.
    unsafe {
        let _ =
            crate::signal::sigprocmask(crate::signal::SIG_SETMASK, core::ptr::null(), &mut mask);
        crate::signal::sigsuspend(&mask)
    }
}

/// Returns the system page size in bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpagesize() -> c_int {
    let saved = crate::errno::get_errno();
    let val = getauxval(AT_PAGESZ);
    set_errno(saved);
    if val != 0 { val as c_int } else { 4096 }
}

/// Queries system configuration parameters (`sysconf(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sysconf(name: c_int) -> c_long {
    match name {
        _SC_PAGESIZE => c_long::from(getpagesize()),
        _SC_CLK_TCK => 100,
        _SC_OPEN_MAX => {
            let mut rl = crate::types::rlimit::default();
            // SAFETY: `rl` is a valid stack `rlimit`.
            if unsafe {
                crate::sys::resource::getrlimit(crate::sys::resource::RLIMIT_NOFILE, &mut rl)
            } == 0
            {
                rl.rlim_cur as c_long
            } else {
                1024
            }
        }
        _SC_NPROCESSORS_ONLN | _SC_NPROCESSORS_CONF => {
            let mut set = crate::sched::cpu_set_t::default();
            // SAFETY: `set` is writable for `size_of::<cpu_set_t>()` bytes.
            if unsafe {
                crate::sched::sched_getaffinity(
                    0,
                    core::mem::size_of::<crate::sched::cpu_set_t>(),
                    &mut set,
                )
            } == 0
            {
                let count: u32 = set.__bits.iter().map(|w| w.count_ones()).sum();
                c_long::from(count.max(1))
            } else {
                1
            }
        }
        _SC_HOST_NAME_MAX => 64,
        _ => {
            set_errno(EINVAL);
            -1
        }
    }
}

/// Flushes all modified cached filesystem data (`sync(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sync() {
    // SAFETY: `sync` takes no arguments.
    let _ = unsafe { syscall0(nr::SYNC) };
}

/// Flushes all modified filesystem data on the mount containing `fd` (`syncfs(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn syncfs(fd: c_int) -> c_int {
    // SAFETY: `syncfs` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SYNCFS, fd as usize) })
}

/// Changes the root directory of the calling process (`chroot(2)`).
///
/// # Safety
///
/// `path` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn chroot(path: *const c_char) -> c_int {
    // SAFETY: kernel validates `path`.
    crate::ret_c_int(unsafe { syscall1(nr::CHROOT, path as usize) })
}

/// Sets the system hostname (`sethostname(2)`).
///
/// # Safety
///
/// `name` must be readable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sethostname(name: *const c_char, len: size_t) -> c_int {
    // SAFETY: kernel validates `name` and `len`.
    crate::ret_c_int(unsafe { syscall2(nr::SETHOSTNAME, name as usize, len) })
}

/// Returns the foreground process group ID of terminal `fd` (`tcgetpgrp(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcgetpgrp(fd: c_int) -> pid_t {
    let mut pgrp: pid_t = 0;
    // SAFETY: `TIOCGPGRP` writes one `pid_t`.
    if unsafe { ioctl(fd, TIOCGPGRP, &raw mut pgrp) } < 0 {
        -1
    } else {
        pgrp
    }
}

/// Sets the foreground process group ID of terminal `fd` (`tcsetpgrp(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tcsetpgrp(fd: c_int, pgrp: pid_t) -> c_int {
    let p = pgrp;
    // SAFETY: `TIOCSPGRP` reads one `pid_t`.
    unsafe { ioctl(fd, TIOCSPGRP, &raw const p) }
}

/// Writes the pathname of terminal `fd` into `buf` (`ttyname_r(3)`).
///
/// # Safety
///
/// `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ttyname_r(fd: c_int, buf: *mut c_char, buflen: size_t) -> c_int {
    if buf.is_null() {
        return EFAULT;
    }
    if isatty(fd) == 0 {
        return crate::errno::get_errno();
    }
    let mut proc_path = [0u8; 48];
    let prefix = b"/proc/self/fd/";
    proc_path[..prefix.len()].copy_from_slice(prefix);
    let mut n = prefix.len();
    let mut digits = [0u8; 16];
    let mut dc = 0usize;
    let mut v = fd as u32;
    loop {
        digits[dc] = b'0' + (v % 10) as u8;
        dc += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while dc > 0 {
        dc -= 1;
        proc_path[n] = digits[dc];
        n += 1;
    }
    proc_path[n] = 0;

    let mut tmp = [0u8; 4096];
    let saved = crate::errno::get_errno();
    // SAFETY: `proc_path` is NUL-terminated and `tmp` has 4096 bytes.
    let rlen = unsafe {
        readlink(
            proc_path.as_ptr().cast(),
            tmp.as_mut_ptr().cast(),
            tmp.len() - 1,
        )
    };
    if rlen < 0 {
        let e = crate::errno::get_errno();
        set_errno(saved);
        return if e == ENOENT { ENOTTY } else { e };
    }
    set_errno(saved);
    let out_len = rlen as usize;
    if out_len + 1 > buflen {
        return ERANGE;
    }
    tmp[out_len] = 0;
    // SAFETY: `buf` is writable for `buflen >= out_len + 1` bytes.
    unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr().cast::<c_char>(), buf, out_len + 1) };
    0
}

/// Returns a static string containing the terminal pathname of `fd` (`ttyname(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ttyname(fd: c_int) -> *mut c_char {
    static TTY_BUF: crate::ffi::SyncCell<[c_char; 512]> = crate::ffi::SyncCell::new([0; 512]);
    // SAFETY: `TTY_BUF` has 512 writable bytes per POSIX static-buffer semantics.
    let err = unsafe { ttyname_r(fd, TTY_BUF.as_ptr().cast(), 512) };
    if err != 0 {
        set_errno(err);
        null_mut()
    } else {
        TTY_BUF.as_ptr().cast()
    }
}

/// Sets supplementary group IDs (`setgroups(2)`).
///
/// # Safety
///
/// `list` must be readable for `size` `gid_t` entries when `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setgroups(size: size_t, list: *const gid_t) -> c_int {
    // SAFETY: kernel reads `size` `gid_t` values from `list`.
    crate::ret_c_int(unsafe { syscall2(nr::SETGROUPS, size, list as usize) })
}

/// Gets supplementary group IDs (`getgroups(2)`).
///
/// # Safety
///
/// `list` must be writable for `size` `gid_t` entries when `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getgroups(size: c_int, list: *mut gid_t) -> c_int {
    if size < 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: kernel writes up to `size` `gid_t` entries into `list`.
    crate::ret_c_int(unsafe { syscall2(nr::GETGROUPS, size as usize, list as usize) })
}

/// Copies the system hostname into `name` (up to `len` bytes).
///
/// # Safety
///
/// `name` must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostname(name: *mut c_char, len: size_t) -> c_int {
    if name.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: zeroed `utsname` is valid.
    let mut uts: crate::sys::utsname::utsname = unsafe { core::mem::zeroed() };
    // SAFETY: `uts` is live and writable.
    if unsafe { crate::sys::utsname::uname(&mut uts) } < 0 {
        return -1;
    }
    // SAFETY: `uname` NUL-terminates `nodename`.
    let node = unsafe { CStr::from_ptr(uts.nodename.as_ptr()) }.to_bytes_with_nul();
    if node.len() > len {
        set_errno(ENAMETOOLONG);
        return -1;
    }
    // SAFETY: `name` is writable for `len >= node.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(node.as_ptr().cast::<c_char>(), name, node.len()) };
    0
}

/// Parses POSIX command-line option characters (`getopt(3)`).
///
/// # Safety
///
/// `argv` must hold `argc` valid NUL-terminated strings; `optstring` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getopt(
    argc: c_int,
    argv: *const *mut c_char,
    optstring: *const c_char,
) -> c_int {
    // SAFETY: accesses to `optind`, `optarg`, `optopt`, `opterr` follow the single-threaded
    // POSIX `getopt` global protocol.
    unsafe {
        optarg = null_mut();
        if optind == 0 {
            optind = 1;
            OPTPOS.store(1, Ordering::Relaxed);
        }
        if optind >= argc || argv.is_null() || optstring.is_null() {
            return -1;
        }
        let arg = *argv.add(optind as usize);
        if arg.is_null() {
            return -1;
        }
        let arg_bytes = CStr::from_ptr(arg).to_bytes();
        if arg_bytes == b"--" {
            optind += 1;
            OPTPOS.store(1, Ordering::Relaxed);
            return -1;
        }
        if arg_bytes.len() < 2 || arg_bytes[0] != b'-' {
            return -1;
        }

        let spec = CStr::from_ptr(optstring).to_bytes();
        let mut optpos = OPTPOS.load(Ordering::Relaxed);
        let ch = arg_bytes[optpos];
        optpos += 1;
        if optpos >= arg_bytes.len() {
            optind += 1;
            optpos = 1;
        }
        OPTPOS.store(optpos, Ordering::Relaxed);

        let spec_body = if spec.first() == Some(&b':') {
            &spec[1..]
        } else {
            spec
        };
        let Some(pos) = spec_body.iter().position(|&b| b == ch && b != b':') else {
            optopt = c_int::from(ch);
            return c_int::from(b'?');
        };
        if spec_body.get(pos + 1) == Some(&b':') {
            if optpos > 1 {
                optarg = arg.add(optpos);
                optind += 1;
                OPTPOS.store(1, Ordering::Relaxed);
            } else if optind < argc {
                optarg = *argv.add(optind as usize);
                optind += 1;
            } else {
                optopt = c_int::from(ch);
                return if spec.first() == Some(&b':') {
                    c_int::from(b':')
                } else {
                    c_int::from(b'?')
                };
            }
        }
        c_int::from(ch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fcntl::O_CLOEXEC;

    #[test]
    fn getpid_matches_the_standard_library() {
        assert_eq!(getpid() as u32, std::process::id());
    }

    #[test]
    fn write_read_seek_and_close_round_trip_through_a_file() {
        let path = std::env::temp_dir().join(format!("purelibc-unistd-{}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("create temp file");
        use std::os::fd::AsRawFd;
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

        // SAFETY: `fd` was opened above and is not closed elsewhere.
        assert_eq!(unsafe { close(fd) }, 0);
        core::mem::forget(file);
        std::fs::remove_file(&path).expect("remove temp file");
    }

    #[test]
    fn pipe_and_dup2_transfer_bytes() {
        let mut fds = [-1 as c_int; 2];
        // SAFETY: `fds` is valid for 2 ints.
        assert_eq!(unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) }, 0);
        let msg = b"pipe-ok";
        // SAFETY: `msg` is readable.
        assert_eq!(unsafe { write(fds[1], msg.as_ptr().cast(), msg.len()) }, 7);
        let mut out = [0u8; 7];
        // SAFETY: `out` is writable.
        assert_eq!(unsafe { read(fds[0], out.as_mut_ptr().cast(), 7) }, 7);
        assert_eq!(&out, msg);
        // SAFETY: both pipe fds were opened by `pipe2`.
        assert_eq!(unsafe { close(fds[0]) }, 0);
        // SAFETY: `fds[1]` was opened by `pipe2`.
        assert_eq!(unsafe { close(fds[1]) }, 0);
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
