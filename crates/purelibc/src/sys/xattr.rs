//! Extended attributes (`<sys/xattr.h>`).

use core::ffi::{c_char, c_int, c_uint, c_void};

use pure_syscall::{nr, syscall2, syscall3, syscall4, syscall5, syscall6};

use crate::types::{size_t, ssize_t};

/// Fail `setxattr` if the attribute already exists (`XATTR_CREATE`).
pub const XATTR_CREATE: c_int = 1;
/// Fail `setxattr` if the attribute does not exist (`XATTR_REPLACE`).
pub const XATTR_REPLACE: c_int = 2;

/// Reads an extended attribute (`getxattr(2)`).
///
/// # Safety
///
/// Path/`name` NUL-terminated; `value` writable for `size` when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getxattr(
    path: *const c_char,
    name: *const c_char,
    value: *mut c_void,
    size: size_t,
) -> ssize_t {
    // SAFETY: kernel validates path/name/value buffers.
    crate::ret_ssize(unsafe {
        syscall4(
            nr::GETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
        )
    })
}

/// Reads an extended attribute without following symlinks (`lgetxattr(2)`).
///
/// # Safety
///
/// See [`getxattr`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lgetxattr(
    path: *const c_char,
    name: *const c_char,
    value: *mut c_void,
    size: size_t,
) -> ssize_t {
    // SAFETY: kernel validates path/name/value buffers.
    crate::ret_ssize(unsafe {
        syscall4(
            nr::LGETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
        )
    })
}

/// Reads an extended attribute by fd (`fgetxattr(2)`).
///
/// # Safety
///
/// `name` NUL-terminated; `value` writable for `size` when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetxattr(
    fd: c_int,
    name: *const c_char,
    value: *mut c_void,
    size: size_t,
) -> ssize_t {
    // SAFETY: kernel validates name/value buffers.
    crate::ret_ssize(unsafe {
        syscall4(
            nr::FGETXATTR,
            fd as usize,
            name as usize,
            value as usize,
            size,
        )
    })
}

/// Sets an extended attribute (`setxattr(2)`).
///
/// # Safety
///
/// Path/`name` NUL-terminated; `value` readable for `size`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setxattr(
    path: *const c_char,
    name: *const c_char,
    value: *const c_void,
    size: size_t,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates path/name/value buffers.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::SETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
            flags as usize,
        )
    })
}

/// Sets an extended attribute without following symlinks (`lsetxattr(2)`).
///
/// # Safety
///
/// See [`setxattr`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lsetxattr(
    path: *const c_char,
    name: *const c_char,
    value: *const c_void,
    size: size_t,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates path/name/value buffers.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::LSETXATTR,
            path as usize,
            name as usize,
            value as usize,
            size,
            flags as usize,
        )
    })
}

/// Sets an extended attribute by fd (`fsetxattr(2)`).
///
/// # Safety
///
/// `name` NUL-terminated; `value` readable for `size`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fsetxattr(
    fd: c_int,
    name: *const c_char,
    value: *const c_void,
    size: size_t,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel validates name/value buffers.
    crate::ret_c_int(unsafe {
        syscall5(
            nr::FSETXATTR,
            fd as usize,
            name as usize,
            value as usize,
            size,
            flags as usize,
        )
    })
}

/// Lists extended attribute names (`listxattr(2)`).
///
/// # Safety
///
/// Path NUL-terminated; `list` writable for `size` when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn listxattr(
    path: *const c_char,
    list: *mut c_char,
    size: size_t,
) -> ssize_t {
    // SAFETY: kernel validates path/list buffers.
    crate::ret_ssize(unsafe { syscall3(nr::LISTXATTR, path as usize, list as usize, size) })
}

/// Lists extended attribute names without following symlinks (`llistxattr(2)`).
///
/// # Safety
///
/// See [`listxattr`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn llistxattr(
    path: *const c_char,
    list: *mut c_char,
    size: size_t,
) -> ssize_t {
    // SAFETY: kernel validates path/list buffers.
    crate::ret_ssize(unsafe { syscall3(nr::LLISTXATTR, path as usize, list as usize, size) })
}

/// Lists extended attribute names by fd (`flistxattr(2)`).
///
/// # Safety
///
/// `list` writable for `size` when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn flistxattr(fd: c_int, list: *mut c_char, size: size_t) -> ssize_t {
    // SAFETY: kernel validates list buffer.
    crate::ret_ssize(unsafe { syscall3(nr::FLISTXATTR, fd as usize, list as usize, size) })
}

/// Removes an extended attribute (`removexattr(2)`).
///
/// # Safety
///
/// Path/`name` NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn removexattr(path: *const c_char, name: *const c_char) -> c_int {
    // SAFETY: kernel validates path/name.
    crate::ret_c_int(unsafe { syscall2(nr::REMOVEXATTR, path as usize, name as usize) })
}

/// Removes an extended attribute without following symlinks (`lremovexattr(2)`).
///
/// # Safety
///
/// See [`removexattr`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lremovexattr(path: *const c_char, name: *const c_char) -> c_int {
    // SAFETY: kernel validates path/name.
    crate::ret_c_int(unsafe { syscall2(nr::LREMOVEXATTR, path as usize, name as usize) })
}

/// Removes an extended attribute by fd (`fremovexattr(2)`).
///
/// # Safety
///
/// `name` NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fremovexattr(fd: c_int, name: *const c_char) -> c_int {
    // SAFETY: kernel validates name.
    crate::ret_c_int(unsafe { syscall2(nr::FREMOVEXATTR, fd as usize, name as usize) })
}

/// Value buffer description for the `*xattrat` calls (`struct xattr_args`).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct xattr_args {
    /// Address of the attribute value buffer.
    pub value: u64,
    /// Size of the value (or of the buffer).
    pub size: u32,
    /// `XATTR_CREATE` / `XATTR_REPLACE` for `setxattrat`, zero for `getxattrat`.
    pub flags: u32,
}

/// Sets an extended attribute relative to `dfd` (`setxattrat(2)`).
///
/// # Safety
///
/// `path` (unless `AT_EMPTY_PATH` allows null) and `name` must be NUL-terminated;
/// `args` must point to `size` readable bytes describing a readable value buffer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setxattrat(
    dfd: c_int,
    path: *const c_char,
    at_flags: c_uint,
    name: *const c_char,
    args: *const xattr_args,
    size: size_t,
) -> c_int {
    // SAFETY: kernel validates every pointer and the sized argument block.
    crate::ret_c_int(unsafe {
        syscall6(
            nr::SETXATTRAT,
            dfd as usize,
            path as usize,
            at_flags as usize,
            name as usize,
            args as usize,
            size,
        )
    })
}

/// Reads an extended attribute relative to `dfd` (`getxattrat(2)`).
///
/// # Safety
///
/// `path` (unless `AT_EMPTY_PATH` allows null) and `name` must be NUL-terminated;
/// `args` must point to `size` bytes describing a writable value buffer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getxattrat(
    dfd: c_int,
    path: *const c_char,
    at_flags: c_uint,
    name: *const c_char,
    args: *mut xattr_args,
    size: size_t,
) -> ssize_t {
    // SAFETY: kernel validates every pointer and the sized argument block.
    crate::ret_ssize(unsafe {
        syscall6(
            nr::GETXATTRAT,
            dfd as usize,
            path as usize,
            at_flags as usize,
            name as usize,
            args as usize,
            size,
        )
    })
}

/// Lists extended attribute names relative to `dfd` (`listxattrat(2)`).
///
/// # Safety
///
/// `path` (unless `AT_EMPTY_PATH` allows null) must be NUL-terminated; `list`
/// must be writable for `size` bytes when `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn listxattrat(
    dfd: c_int,
    path: *const c_char,
    at_flags: c_uint,
    list: *mut c_char,
    size: size_t,
) -> ssize_t {
    // SAFETY: kernel validates the path and writes at most `size` bytes.
    crate::ret_ssize(unsafe {
        syscall5(
            nr::LISTXATTRAT,
            dfd as usize,
            path as usize,
            at_flags as usize,
            list as usize,
            size,
        )
    })
}

/// Removes an extended attribute relative to `dfd` (`removexattrat(2)`).
///
/// # Safety
///
/// `path` (unless `AT_EMPTY_PATH` allows null) and `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn removexattrat(
    dfd: c_int,
    path: *const c_char,
    at_flags: c_uint,
    name: *const c_char,
) -> c_int {
    // SAFETY: kernel validates both C strings.
    crate::ret_c_int(unsafe {
        syscall4(
            nr::REMOVEXATTRAT,
            dfd as usize,
            path as usize,
            at_flags as usize,
            name as usize,
        )
    })
}
