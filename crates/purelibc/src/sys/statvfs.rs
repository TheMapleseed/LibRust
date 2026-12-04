//! POSIX filesystem statistics (`<sys/statvfs.h>`).

use core::ffi::{c_char, c_int};

pub use purelibc_core::io_events::{
    ST_MANDLOCK, ST_NOATIME, ST_NODEV, ST_NODIRATIME, ST_NOEXEC, ST_NOSUID, ST_RDONLY, ST_RELATIME,
    ST_SYNCHRONOUS, statvfs,
};
use purelibc_core::io_events::{statfs as raw_statfs, statfs_to_statvfs};

use crate::errno::{EFAULT, set_errno};
use crate::sys::statfs::{fstatfs, statfs};

/// Queries POSIX filesystem statistics for `path` (`statvfs(3)`).
///
/// # Safety
///
/// `path` must point to a NUL-terminated string; `buf` must be writable for one `statvfs`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn statvfs(path: *const c_char, buf: *mut statvfs) -> c_int {
    if buf.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let mut kbuf = raw_statfs::default();
    // SAFETY: `path` contract matches `statfs`, `kbuf` is valid on stack.
    if unsafe { statfs(path, &mut kbuf) } < 0 {
        return -1;
    }
    // SAFETY: `buf` is non-null and writable per caller contract.
    unsafe { *buf = statfs_to_statvfs(&kbuf) };
    0
}

/// 64-bit alias (`statvfs64`).
///
/// # Safety
///
/// See [`statvfs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn statvfs64(path: *const c_char, buf: *mut statvfs) -> c_int {
    // SAFETY: `statvfs` already uses 64-bit block/inode counters.
    unsafe { statvfs(path, buf) }
}

/// Queries POSIX filesystem statistics for descriptor `fd` (`fstatvfs(3)`).
///
/// # Safety
///
/// `buf` must be writable for one `statvfs`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstatvfs(fd: c_int, buf: *mut statvfs) -> c_int {
    if buf.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let mut kbuf = raw_statfs::default();
    // SAFETY: `kbuf` is valid on stack.
    if unsafe { fstatfs(fd, &mut kbuf) } < 0 {
        return -1;
    }
    // SAFETY: `buf` is non-null and writable.
    unsafe { *buf = statfs_to_statvfs(&kbuf) };
    0
}

/// 64-bit alias (`fstatvfs64`).
///
/// # Safety
///
/// See [`fstatvfs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstatvfs64(fd: c_int, buf: *mut statvfs) -> c_int {
    // SAFETY: forwarded to `fstatvfs`.
    unsafe { fstatvfs(fd, buf) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statvfs_succeeds_on_root() {
        let mut buf = statvfs::default();
        // SAFETY: `c"/"` is NUL-terminated and `buf` is writable.
        assert_eq!(unsafe { statvfs(c"/".as_ptr(), &mut buf) }, 0);
        assert!(buf.f_frsize > 0);
        assert!(buf.f_namemax > 0);
    }
}
