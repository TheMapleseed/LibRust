//! File-change detection helpers (`file_change_detection.h`).
//!
//! Used by glibc's nss/locale caches and the `tst-file_change_detection` suite.

use core::ffi::{c_char, c_long};

use purelibc_core::types::{ino_t, off_t, stat, time_t};

use crate::errno::{EACCES, EISDIR, ELOOP, ENOENT, ENOTDIR, EPERM, get_errno, set_errno};
use crate::stdio::FILE;
use crate::sys::stat::{S_IFDIR, S_IFMT, S_IFREG, fstat64, stat64};

/// Y2038 timespec matching the shim/`struct __timespec64`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timespec64 {
    tv_sec: time_t,
    tv_nsec: c_long,
}

/// Snapshot of inode metadata used to detect content changes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FileChangeDetection {
    /// `0` missing/empty, `-1` force mismatch, else regular-file size.
    pub size: off_t,
    /// Inode number when `size > 0`.
    pub ino: ino_t,
    mtime: Timespec64,
    ctime: Timespec64,
}

/// Returns true when `left` and `right` describe the same file version.
///
/// # Safety
///
/// Both pointers must be valid for reads of [`FileChangeDetection`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __file_is_unchanged(
    left: *const FileChangeDetection,
    right: *const FileChangeDetection,
) -> bool {
    if left.is_null() || right.is_null() {
        return false;
    }
    // SAFETY: caller owns both snapshots.
    let left = unsafe { &*left };
    // SAFETY: caller owns both snapshots.
    let right = unsafe { &*right };
    if left.size < 0 || right.size < 0 {
        return false;
    }
    if left.size == 0 && right.size == 0 {
        return true;
    }
    left.size == right.size
        && left.ino == right.ino
        && left.mtime.tv_sec == right.mtime.tv_sec
        && left.mtime.tv_nsec == right.mtime.tv_nsec
        && left.ctime.tv_sec == right.ctime.tv_sec
        && left.ctime.tv_nsec == right.ctime.tv_nsec
}

/// Fill `file` from a `stat` buffer.
///
/// # Safety
///
/// `file` and `st` must be valid for the respective object sizes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __file_change_detection_for_stat(
    file: *mut FileChangeDetection,
    st: *const stat,
) {
    if file.is_null() || st.is_null() {
        return;
    }
    // SAFETY: caller owns both objects.
    let file = unsafe { &mut *file };
    // SAFETY: caller owns the stat buffer.
    let st = unsafe { &*st };
    let mode = st.st_mode;
    if mode & S_IFMT == S_IFDIR {
        *file = FileChangeDetection {
            size: 0,
            ..FileChangeDetection::default()
        };
        return;
    }
    if mode & S_IFMT != S_IFREG {
        *file = FileChangeDetection {
            size: -1,
            ..FileChangeDetection::default()
        };
        return;
    }
    file.size = st.st_size;
    file.ino = st.st_ino;
    file.mtime = Timespec64 {
        tv_sec: st.st_mtim.tv_sec,
        tv_nsec: st.st_mtim.tv_nsec,
    };
    file.ctime = Timespec64 {
        tv_sec: st.st_ctim.tv_sec,
        tv_nsec: st.st_ctim.tv_nsec,
    };
}

/// Write change information for `path` into `file`.
///
/// # Safety
///
/// `file` must be writable; `path` must be NUL-terminated when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __file_change_detection_for_path(
    file: *mut FileChangeDetection,
    path: *const c_char,
) -> bool {
    if file.is_null() {
        return false;
    }
    let mut st = stat::default();
    // SAFETY: `path` is NUL-terminated; `st` is a local buffer.
    let rc = unsafe { stat64(path, &mut st) };
    if rc != 0 {
        match get_errno() {
            EACCES | EISDIR | ELOOP | ENOENT | ENOTDIR | EPERM => {
                // SAFETY: clear to "empty / missing".
                unsafe {
                    *file = FileChangeDetection {
                        size: 0,
                        ..FileChangeDetection::default()
                    };
                }
                true
            }
            _ => false,
        }
    } else {
        // SAFETY: both pointers are valid.
        unsafe { __file_change_detection_for_stat(file, &st) };
        true
    }
}

/// Write change information for stream `fp` into `file`.
///
/// # Safety
///
/// `file` must be writable; `fp` may be null (treated as missing) or a live `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __file_change_detection_for_fp(
    file: *mut FileChangeDetection,
    fp: *mut FILE,
) -> bool {
    if file.is_null() {
        return false;
    }
    if fp.is_null() {
        // SAFETY: mark as non-existing.
        unsafe {
            *file = FileChangeDetection {
                size: 0,
                ..FileChangeDetection::default()
            };
        }
        return true;
    }
    // SAFETY: `fp` is a live stdio stream.
    let fd = unsafe { crate::stdio::fileno(fp) };
    if fd < 0 {
        return false;
    }
    let mut st = stat::default();
    let saved = get_errno();
    // SAFETY: `fd` from fileno; `st` is local.
    let rc = unsafe { fstat64(fd, &mut st) };
    if rc != 0 {
        return false;
    }
    set_errno(saved);
    // SAFETY: both pointers are valid.
    unsafe { __file_change_detection_for_stat(file, &st) };
    true
}
