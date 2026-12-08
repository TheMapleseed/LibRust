//! File system inode attributes (`<sys/file_attr.h>`).

use core::ffi::{c_char, c_int, c_uint};

use pure_syscall::{nr, syscall5};

use crate::types::size_t;

/// Extended inode attributes (`struct file_attr`, `FILE_ATTR_SIZE_VER0`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct file_attr {
    /// `FS_XFLAG_*` flags.
    pub fa_xflags: u64,
    /// Extent size hint.
    pub fa_extsize: u32,
    /// Number of extents (read-only).
    pub fa_nextents: u32,
    /// Project identifier.
    pub fa_projid: u32,
    /// Copy-on-write extent size hint.
    pub fa_cowextsize: u32,
}

const _: () = assert!(core::mem::size_of::<file_attr>() == 24);

/// Reads the extended attributes of `path` relative to `dfd` (`file_getattr(2)`).
///
/// # Safety
///
/// `path` must be NUL-terminated (or empty with `AT_EMPTY_PATH`); `fattr`
/// must point to `size` writable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn file_getattr(
    dfd: c_int,
    path: *const c_char,
    fattr: *mut file_attr,
    size: size_t,
    at_flags: c_uint,
) -> c_int {
    // SAFETY: kernel validates the path and writes at most `size` bytes.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::FILE_GETATTR,
            dfd as usize,
            path as usize,
            fattr as usize,
            size,
            at_flags as usize,
        )
    })
}

/// Sets the extended attributes of `path` relative to `dfd` (`file_setattr(2)`).
///
/// # Safety
///
/// `path` must be NUL-terminated (or empty with `AT_EMPTY_PATH`); `fattr`
/// must point to `size` readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn file_setattr(
    dfd: c_int,
    path: *const c_char,
    fattr: *const file_attr,
    size: size_t,
    at_flags: c_uint,
) -> c_int {
    // SAFETY: kernel validates the path and reads at most `size` bytes.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::FILE_SETATTR,
            dfd as usize,
            path as usize,
            fattr as usize,
            size,
            at_flags as usize,
        )
    })
}
