//! File-control constants (`<fcntl.h>`) and pure `fopen` mode parsing.

use core::ffi::c_int;

/// Open for reading only.
pub const O_RDONLY: c_int = 0o0;
/// Open for writing only.
pub const O_WRONLY: c_int = 0o1;
/// Open for reading and writing.
pub const O_RDWR: c_int = 0o2;
/// Mask for access mode (`O_RDONLY`, `O_WRONLY`, `O_RDWR`).
pub const O_ACCMODE: c_int = 0o3;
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
/// Synchronized data writes.
pub const O_DSYNC: c_int = 0o10000;
/// Synchronized file integrity writes.
pub const O_SYNC: c_int = 0o4010000;
/// Synchronized read/write I/O data integrity (`O_RSYNC`).
pub const O_RSYNC: c_int = O_SYNC;
/// Initialize terminal device attributes (`O_TTY_INIT`, no-op on Linux).
pub const O_TTY_INIT: c_int = 0;
/// Open for execute only (`O_EXEC`, mapped to `O_PATH` on Linux).
pub const O_EXEC: c_int = O_PATH;
/// Open directory for search only (`O_SEARCH`, mapped to `O_PATH` on Linux).
pub const O_SEARCH: c_int = O_PATH;

/// Close the descriptor automatically on `execve`.
pub const O_CLOEXEC: c_int = 0o2000000;
/// Obtain a descriptor for path resolution only.
pub const O_PATH: c_int = 0o10000000;

/// Normal file access pattern (`POSIX_FADV_NORMAL`).
pub const POSIX_FADV_NORMAL: c_int = 0;
/// Random file access pattern (`POSIX_FADV_RANDOM`).
pub const POSIX_FADV_RANDOM: c_int = 1;
/// Sequential file access pattern (`POSIX_FADV_SEQUENTIAL`).
pub const POSIX_FADV_SEQUENTIAL: c_int = 2;
/// Expect data soon (`POSIX_FADV_WILLNEED`).
pub const POSIX_FADV_WILLNEED: c_int = 3;
/// Data will not be accessed soon (`POSIX_FADV_DONTNEED`).
pub const POSIX_FADV_DONTNEED: c_int = 4;
/// Access specified data once (`POSIX_FADV_NOREUSE`).
pub const POSIX_FADV_NOREUSE: c_int = 5;

/// Fail unless the path is a directory (architecture-specific value on Linux).
#[cfg(target_arch = "x86_64")]
pub const O_DIRECTORY: c_int = 0o200000;
/// Fail unless the path is a directory (architecture-specific value on Linux).
#[cfg(target_arch = "aarch64")]
pub const O_DIRECTORY: c_int = 0o40000;

/// Do not follow symbolic links (architecture-specific value on Linux).
#[cfg(target_arch = "x86_64")]
pub const O_NOFOLLOW: c_int = 0o400000;
/// Do not follow symbolic links (architecture-specific value on Linux).
#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: c_int = 0o100000;

/// Direct I/O (architecture-specific value on Linux).
#[cfg(target_arch = "x86_64")]
pub const O_DIRECT: c_int = 0o40000;
/// Direct I/O (architecture-specific value on Linux).
#[cfg(target_arch = "aarch64")]
pub const O_DIRECT: c_int = 0o200000;

/// Create an unnamed temporary file (architecture-specific value on Linux).
#[cfg(target_arch = "x86_64")]
pub const O_TMPFILE: c_int = 0o20200000;
/// Create an unnamed temporary file (architecture-specific value on Linux).
#[cfg(target_arch = "aarch64")]
pub const O_TMPFILE: c_int = 0o20040000;

/// Resolve relative paths against the current working directory.
pub const AT_FDCWD: c_int = -100;
/// Do not follow symbolic links in `*at` syscalls.
pub const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
/// Remove directory rather than unlinking file (`unlinkat`).
pub const AT_REMOVEDIR: c_int = 0x200;
/// Follow symbolic links in `linkat`.
pub const AT_SYMLINK_FOLLOW: c_int = 0x400;
/// Test access using effective UID/GID (`faccessat`).
pub const AT_EACCESS: c_int = 0x200;

/// Duplicate file descriptor.
pub const F_DUPFD: c_int = 0;
/// Get file descriptor flags.
pub const F_GETFD: c_int = 1;
/// Set file descriptor flags.
pub const F_SETFD: c_int = 2;
/// Get file status flags.
pub const F_GETFL: c_int = 3;
/// Set file status flags.
pub const F_SETFL: c_int = 4;
/// Test for an advisory lock.
pub const F_GETLK: c_int = 5;
/// Acquire or release an advisory lock (non-blocking).
pub const F_SETLK: c_int = 6;
/// Acquire or release an advisory lock (blocking).
pub const F_SETLKW: c_int = 7;
/// Set process receiving `SIGIO`/`SIGURG`.
pub const F_SETOWN: c_int = 8;
/// Get process receiving `SIGIO`/`SIGURG`.
pub const F_GETOWN: c_int = 9;
/// Duplicate file descriptor with `FD_CLOEXEC` set.
pub const F_DUPFD_CLOEXEC: c_int = 1030;

/// Close-on-exec file descriptor flag.
pub const FD_CLOEXEC: c_int = 1;

/// Shared / read lock (`struct flock::l_type`).
pub const F_RDLCK: c_int = 0;
/// Exclusive / write lock (`struct flock::l_type`).
pub const F_WRLCK: c_int = 1;
/// Unlock (`struct flock::l_type`).
pub const F_UNLCK: c_int = 2;

/// Stream open flag: readable.
pub const F_READ: u32 = 0x0001;
/// Stream open flag: writable.
pub const F_WRITE: u32 = 0x0002;
/// Stream open flag: append mode.
pub const F_APPEND: u32 = 0x0004;

/// Parsed result of an ANSI/POSIX `fopen` mode string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedFopenMode {
    /// Linux `openat` flags (`O_RDONLY`, `O_CREAT`, ...).
    pub oflags: c_int,
    /// `FILE` capability flags (`F_READ`, `F_WRITE`, `F_APPEND`).
    pub sflags: u32,
}

/// Parses an `fopen`/`fdopen`/`freopen`/`fmemopen` mode string slice.
pub fn parse_fopen_mode(mode: &[u8]) -> Option<ParsedFopenMode> {
    let first = *mode.first()?;
    let (mut oflags, mut sflags) = match first {
        b'r' => (O_RDONLY, F_READ),
        b'w' => (O_WRONLY | O_CREAT | O_TRUNC, F_WRITE),
        b'a' => (O_WRONLY | O_CREAT | O_APPEND, F_WRITE | F_APPEND),
        _ => return None,
    };

    for &b in &mode[1..] {
        match b {
            b'+' => {
                oflags = (oflags & !O_ACCMODE) | O_RDWR;
                sflags |= F_READ | F_WRITE;
            }
            b'x' => {
                oflags |= O_EXCL;
            }
            b'e' => {
                oflags |= O_CLOEXEC;
            }
            // glibc accepts `c` (commit-to-disk hint) and `m` (mmap hint) as no-ops,
            // and `b` (binary) has no effect on POSIX systems.
            b'b' | b'c' | b'm' => {}
            _ => return None,
        }
    }
    Some(ParsedFopenMode { oflags, sflags })
}
