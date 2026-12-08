//! Filesystem statistics (`<sys/statfs.h>`).

use core::ffi::{c_char, c_int};

use pure_syscall::{nr, syscall2};
pub use purelibc_core::io_events::{fsid_t, statfs};

/// Queries filesystem statistics for `path` (`statfs(2)`).
///
/// # Safety
///
/// `path` must point to a NUL-terminated path; `buf` must be valid for writes of one `statfs`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn statfs(path: *const c_char, buf: *mut statfs) -> c_int {
    // SAFETY: kernel validates `path` and writes `statfs` into `buf`.
    let raw = unsafe { syscall2(nr::STATFS, path as usize, buf as usize) };
    crate::ret_c_int(raw)
}

/// 64-bit alias (`statfs64`).
///
/// # Safety
///
/// See [`statfs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn statfs64(path: *const c_char, buf: *mut statfs) -> c_int {
    // SAFETY: Linux 64-bit `statfs` already uses 64-bit block/inode counters.
    unsafe { statfs(path, buf) }
}

/// Queries filesystem statistics for open descriptor `fd` (`fstatfs(2)`).
///
/// # Safety
///
/// `buf` must be valid for writes of one `statfs`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstatfs(fd: c_int, buf: *mut statfs) -> c_int {
    // SAFETY: kernel validates `fd` and writes `statfs` into `buf`.
    let raw = unsafe { syscall2(nr::FSTATFS, fd as usize, buf as usize) };
    crate::ret_c_int(raw)
}

/// 64-bit alias (`fstatfs64`).
///
/// # Safety
///
/// See [`fstatfs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstatfs64(fd: c_int, buf: *mut statfs) -> c_int {
    // SAFETY: forwarded to `fstatfs`.
    unsafe { fstatfs(fd, buf) }
}

c_function_alias! {
    "__statfs" => statfs,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statfs_succeeds_on_root() {
        let mut buf = statfs::default();
        // SAFETY: `c"/"` is NUL-terminated and `buf` is writable.
        assert_eq!(unsafe { statfs(c"/".as_ptr(), &mut buf) }, 0);
        assert!(buf.f_bsize > 0);
    }
}
