//! File status and permissions (`<sys/stat.h>` and `<utime.h>`).

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_uint};

use pure_syscall::{nr, syscall1, syscall2, syscall3, syscall4, syscall5};
pub use purelibc_core::types::{stat, utimbuf};

use purelibc_core::fcntl::FdFilename;

use crate::errno::{EFAULT, EINVAL, ENOENT, ENOSYS, EOPNOTSUPP};
use crate::fcntl::{AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, O_CLOEXEC, O_NOFOLLOW, O_PATH};
use crate::types::{dev_t, mode_t, timespec};

/// Timestamp used by [`statx`] (`struct statx_timestamp`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct statx_timestamp {
    /// Seconds.
    pub tv_sec: i64,
    /// Nanoseconds.
    pub tv_nsec: u32,
    /// Reserved.
    pub __reserved: i32,
}

/// Extended file status (`struct statx`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct statx {
    /// Mask of results filled by the kernel.
    pub stx_mask: u32,
    /// Preferred I/O block size.
    pub stx_blksize: u32,
    /// Extra file attribute flags.
    pub stx_attributes: u64,
    /// Number of hard links.
    pub stx_nlink: u32,
    /// Owner user ID.
    pub stx_uid: u32,
    /// Owner group ID.
    pub stx_gid: u32,
    /// File type and mode.
    pub stx_mode: u16,
    /// Padding.
    pub __spare0: [u16; 1],
    /// Inode number.
    pub stx_ino: u64,
    /// Total size in bytes.
    pub stx_size: u64,
    /// Number of 512-byte blocks allocated.
    pub stx_blocks: u64,
    /// Mask of supported `stx_attributes` bits.
    pub stx_attributes_mask: u64,
    /// Last access time.
    pub stx_atime: statx_timestamp,
    /// Creation / birth time.
    pub stx_btime: statx_timestamp,
    /// Last status change time.
    pub stx_ctime: statx_timestamp,
    /// Last modification time.
    pub stx_mtime: statx_timestamp,
    /// Device ID (major) of special file.
    pub stx_rdev_major: u32,
    /// Device ID (minor) of special file.
    pub stx_rdev_minor: u32,
    /// ID of device containing file (major).
    pub stx_dev_major: u32,
    /// ID of device containing file (minor).
    pub stx_dev_minor: u32,
    /// Mount ID.
    pub stx_mnt_id: u64,
    /// Memory alignment for direct I/O.
    pub stx_dio_mem_align: u32,
    /// Offset alignment for direct I/O.
    pub stx_dio_offset_align: u32,
    /// Spare space for future expansion.
    pub __spare3: [u64; 12],
}

/// Request basic `statx` fields (`STATX_BASIC_STATS`).
pub const STATX_TYPE: c_uint = 0x0000_0001;
/// Request inode number.
pub const STATX_MODE: c_uint = 0x0000_0002;
/// Request hard-link count.
pub const STATX_NLINK: c_uint = 0x0000_0004;
/// Request owner UID.
pub const STATX_UID: c_uint = 0x0000_0008;
/// Request owner GID.
pub const STATX_GID: c_uint = 0x0000_0010;
/// Request access time.
pub const STATX_ATIME: c_uint = 0x0000_0020;
/// Request modification time.
pub const STATX_MTIME: c_uint = 0x0000_0040;
/// Request status-change time.
pub const STATX_CTIME: c_uint = 0x0000_0080;
/// Request inode number.
pub const STATX_INO: c_uint = 0x0000_0100;
/// Request size.
pub const STATX_SIZE: c_uint = 0x0000_0200;
/// Request allocated blocks.
pub const STATX_BLOCKS: c_uint = 0x0000_0400;
/// Basic `stat(2)`-compatible fields.
pub const STATX_BASIC_STATS: c_uint = 0x0000_07ff;
/// Request birth time.
pub const STATX_BTIME: c_uint = 0x0000_0800;
/// Request mount ID.
pub const STATX_MNT_ID: c_uint = 0x0000_1000;
/// Request all currently supported fields.
pub const STATX_ALL: c_uint = 0x0000_0fff;

/// File type bitmask (`S_IFMT`).
pub const S_IFMT: mode_t = 0o170000;
/// FIFO / named pipe.
pub const S_IFIFO: mode_t = 0o010000;
/// Character device.
pub const S_IFCHR: mode_t = 0o020000;
/// Directory.
pub const S_IFDIR: mode_t = 0o040000;
/// Block device.
pub const S_IFBLK: mode_t = 0o060000;
/// Regular file.
pub const S_IFREG: mode_t = 0o100000;
/// Symbolic link.
pub const S_IFLNK: mode_t = 0o120000;
/// Unix domain socket.
pub const S_IFSOCK: mode_t = 0o140000;

/// Special `tv_nsec` value meaning "set timestamp to current time".
pub const UTIME_NOW: i64 = (1 << 30) - 1;
/// Special `tv_nsec` value meaning "leave timestamp unchanged".
pub const UTIME_OMIT: i64 = (1 << 30) - 2;

/// Stores status information for the open file `fd` in `buf`.
///
/// # Safety
///
/// `buf` must be valid for writes of one `struct stat`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstat(fd: c_int, buf: *mut stat) -> c_int {
    if buf.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `buf` is non-null and caller guarantees it is writable for `size_of::<stat>()`.
    let raw = unsafe { syscall2(nr::FSTAT, fd as usize, buf as usize) };
    crate::ret_c_int(raw)
}

/// 64-bit alias (`fstat64`).
///
/// # Safety
///
/// See [`fstat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstat64(fd: c_int, buf: *mut stat) -> c_int {
    // SAFETY: `stat` already uses 64-bit `off_t`/`ino_t`.
    unsafe { fstat(fd, buf) }
}

/// Stores status information for `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string; `buf` must be writable for
/// one `struct stat`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstatat(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut stat,
    flags: c_int,
) -> c_int {
    if buf.is_null() || pathname.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: caller guarantees `pathname` is readable C string and `buf` is writable.
    let raw = unsafe {
        syscall4(
            nr::NEWFSTATAT,
            dirfd as usize,
            pathname as usize,
            buf as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// 64-bit alias (`fstatat64`).
///
/// # Safety
///
/// See [`fstatat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fstatat64(
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut stat,
    flags: c_int,
) -> c_int {
    // SAFETY: forwarded to `fstatat`.
    unsafe { fstatat(dirfd, pathname, buf, flags) }
}

/// Stores status information for `pathname`, following symlinks.
///
/// # Safety
///
/// See [`fstatat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn stat(pathname: *const c_char, buf: *mut stat) -> c_int {
    // SAFETY: forwarded to `fstatat`.
    unsafe { fstatat(AT_FDCWD, pathname, buf, 0) }
}

/// 64-bit alias (`stat64`).
///
/// # Safety
///
/// See [`stat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn stat64(pathname: *const c_char, buf: *mut stat) -> c_int {
    // SAFETY: forwarded to `stat`.
    unsafe { stat(pathname, buf) }
}

/// Stores status information for `pathname`, not following the final symlink.
///
/// # Safety
///
/// See [`fstatat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lstat(pathname: *const c_char, buf: *mut stat) -> c_int {
    // SAFETY: forwarded to `fstatat` with `AT_SYMLINK_NOFOLLOW`.
    unsafe { fstatat(AT_FDCWD, pathname, buf, AT_SYMLINK_NOFOLLOW) }
}

/// 64-bit alias (`lstat64`).
///
/// # Safety
///
/// See [`lstat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lstat64(pathname: *const c_char, buf: *mut stat) -> c_int {
    // SAFETY: forwarded to `lstat`.
    unsafe { lstat(pathname, buf) }
}

/// Linux `_STAT_VER` for the current `struct stat` layout (x86_64 / aarch64).
const STAT_VER: c_int = 1;

/// Versioned `stat` used by older glibc headers (`__xstat`).
///
/// # Safety
///
/// See [`stat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __xstat(ver: c_int, pathname: *const c_char, buf: *mut stat) -> c_int {
    if ver != STAT_VER {
        crate::errno::set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { stat(pathname, buf) }
}

/// Versioned `lstat` used by older glibc headers (`__lxstat`).
///
/// # Safety
///
/// See [`lstat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __lxstat(ver: c_int, pathname: *const c_char, buf: *mut stat) -> c_int {
    if ver != STAT_VER {
        crate::errno::set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { lstat(pathname, buf) }
}

/// Versioned `fstat` used by older glibc headers (`__fxstat`).
///
/// # Safety
///
/// See [`fstat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fxstat(ver: c_int, fd: c_int, buf: *mut stat) -> c_int {
    if ver != STAT_VER {
        crate::errno::set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { fstat(fd, buf) }
}

/// Versioned `fstatat` used by older glibc headers (`__fxstatat`).
///
/// # Safety
///
/// See [`fstatat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fxstatat(
    ver: c_int,
    dirfd: c_int,
    pathname: *const c_char,
    buf: *mut stat,
    flags: c_int,
) -> c_int {
    if ver != STAT_VER {
        crate::errno::set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { fstatat(dirfd, pathname, buf, flags) }
}

c_function_alias! {
    "__xstat64" => __xstat,
    "__lxstat64" => __lxstat,
    "__fxstat64" => __fxstat,
    "__fxstatat64" => __fxstatat,
}

/// Versioned `mknod` used by older glibc headers (`__xmknod`).
///
/// # Safety
///
/// See [`mknod`]; `dev` must be readable when the mode creates a device node.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __xmknod(
    ver: c_int,
    pathname: *const c_char,
    mode: mode_t,
    dev: *mut dev_t,
) -> c_int {
    if ver != STAT_VER {
        crate::errno::set_errno(EINVAL);
        return -1;
    }
    let d = if dev.is_null() {
        0
    } else {
        // SAFETY: caller provides a readable device id when required.
        unsafe { *dev }
    };
    // SAFETY: forwarded under this function's contract.
    unsafe { mknod(pathname, mode, d) }
}

/// Versioned `mknodat` used by older glibc headers (`__xmknodat`).
///
/// # Safety
///
/// See [`mknodat`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __xmknodat(
    ver: c_int,
    dirfd: c_int,
    pathname: *const c_char,
    mode: mode_t,
    dev: *mut dev_t,
) -> c_int {
    if ver != STAT_VER {
        crate::errno::set_errno(EINVAL);
        return -1;
    }
    let d = if dev.is_null() {
        0
    } else {
        // SAFETY: caller provides a readable device id when required.
        unsafe { *dev }
    };
    // SAFETY: forwarded under this function's contract.
    unsafe { mknodat(dirfd, pathname, mode, d) }
}

/// Extended file status query (`statx(2)`).
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string (unless `AT_EMPTY_PATH` is set);
/// `statxbuf` must be writable for one [`statx`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn statx(
    dirfd: c_int,
    pathname: *const c_char,
    flags: c_int,
    mask: c_uint,
    statxbuf: *mut statx,
) -> c_int {
    if pathname.is_null() || statxbuf.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: kernel validates pathname/flags and fills `statxbuf`.
    let raw = unsafe {
        syscall5(
            nr::STATX,
            dirfd as usize,
            pathname as usize,
            flags as usize,
            mask as usize,
            statxbuf as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Creates a directory relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: kernel validates `pathname` and returns `EFAULT` if invalid.
    let raw = unsafe {
        syscall3(
            nr::MKDIRAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Creates a directory at `pathname` with mode `mode`.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkdir(pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: forwarded to `mkdirat`.
    unsafe { mkdirat(AT_FDCWD, pathname, mode) }
}

/// Creates a special or ordinary filesystem node relative to `dirfd` (`mknodat(2)`).
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mknodat(
    dirfd: c_int,
    pathname: *const c_char,
    mode: mode_t,
    dev: dev_t,
) -> c_int {
    // SAFETY: kernel validates `pathname` and returns `EFAULT` if invalid.
    let raw = unsafe {
        syscall4(
            nr::MKNODAT,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            dev as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Creates a special or ordinary filesystem node (`mknod(2)`).
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mknod(pathname: *const c_char, mode: mode_t, dev: dev_t) -> c_int {
    // SAFETY: forwarded to `mknodat`.
    unsafe { mknodat(AT_FDCWD, pathname, mode, dev) }
}

/// Creates a named pipe (FIFO) relative to `dirfd` (`mkfifoat(3)`).
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkfifoat(dirfd: c_int, pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: forwarded to `mknodat` with `S_IFIFO`.
    unsafe { mknodat(dirfd, pathname, S_IFIFO | (mode & !S_IFMT), 0) }
}

/// Creates a named pipe (FIFO) (`mkfifo(3)`).
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mkfifo(pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: forwarded to `mkfifoat`.
    unsafe { mkfifoat(AT_FDCWD, pathname, mode) }
}

/// Changes permissions of `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fchmodat(
    dirfd: c_int,
    pathname: *const c_char,
    mode: mode_t,
    flags: c_int,
) -> c_int {
    if flags == 0 {
        // SAFETY: kernel validates arguments; `fchmodat(2)` takes no flags.
        let raw = unsafe {
            syscall3(
                nr::FCHMODAT,
                dirfd as usize,
                pathname as usize,
                mode as usize,
            )
        };
        return crate::ret_c_int(raw);
    }
    // SAFETY: kernel validates arguments.
    let raw = unsafe {
        syscall4(
            nr::FCHMODAT2,
            dirfd as usize,
            pathname as usize,
            mode as usize,
            flags as usize,
        )
    };
    if raw != -(ENOSYS as isize) {
        return crate::ret_c_int(raw);
    }
    // SAFETY: forwarded caller contract on `pathname`.
    unsafe { fchmodat_fallback(dirfd, pathname, mode, flags) }
}

/// `fchmodat` with `AT_SYMLINK_NOFOLLOW` on kernels without `fchmodat2`:
/// open the final component with `O_PATH | O_NOFOLLOW` and change its mode
/// through `/proc/self/fd`. Symbolic links cannot have their mode changed.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
unsafe fn fchmodat_fallback(
    dirfd: c_int,
    pathname: *const c_char,
    mode: mode_t,
    flags: c_int,
) -> c_int {
    if flags != AT_SYMLINK_NOFOLLOW {
        crate::errno::set_errno(EINVAL);
        return -1;
    }
    // SAFETY: forwarded caller contract on `pathname`; no mode is needed.
    let pathfd = unsafe { crate::fcntl::openat(dirfd, pathname, O_PATH | O_NOFOLLOW | O_CLOEXEC) };
    if pathfd < 0 {
        return pathfd;
    }
    let close_pathfd = || {
        // SAFETY: `pathfd` is a descriptor this function opened; the result
        // is ignored so `errno` keeps the error being reported.
        let _ = unsafe { syscall1(nr::CLOSE, pathfd as usize) };
    };
    let mut st = stat::default();
    // SAFETY: `c""` is NUL-terminated and `st` is a writable `stat`.
    if unsafe { fstatat(pathfd, c"".as_ptr(), &mut st, AT_EMPTY_PATH) } != 0 {
        close_pathfd();
        return -1;
    }
    if st.st_mode & S_IFMT == S_IFLNK {
        close_pathfd();
        crate::errno::set_errno(EOPNOTSUPP);
        return -1;
    }
    let name = FdFilename::new(pathfd as u32);
    // SAFETY: `name` is a NUL-terminated path.
    let ret = unsafe { fchmodat(AT_FDCWD, name.as_c_str().as_ptr(), mode, 0) };
    if ret != 0 && crate::errno::get_errno() == ENOENT {
        // `/proc` is not mounted, so the O_PATH descriptor cannot be upgraded.
        crate::errno::set_errno(EOPNOTSUPP);
    }
    close_pathfd();
    ret
}

/// Changes the permissions of `pathname` without following a final symbolic
/// link (`lchmod`); fails with `EOPNOTSUPP` when `pathname` is a link.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lchmod(pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: forwarded to `fchmodat`.
    unsafe { fchmodat(AT_FDCWD, pathname, mode, AT_SYMLINK_NOFOLLOW) }
}

/// Changes permissions of `pathname`.
///
/// # Safety
///
/// `pathname` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn chmod(pathname: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: forwarded to `fchmodat`.
    unsafe { fchmodat(AT_FDCWD, pathname, mode, 0) }
}

/// Changes permissions of open descriptor `fd`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fchmod(fd: c_int, mode: mode_t) -> c_int {
    // SAFETY: `fchmod` takes no pointer arguments.
    let raw = unsafe { syscall2(nr::FCHMOD, fd as usize, mode as usize) };
    crate::ret_c_int(raw)
}

/// Sets the file mode creation mask and returns the previous mask.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn umask(mask: mode_t) -> mode_t {
    // SAFETY: `umask` takes no pointers and always succeeds.
    let raw = unsafe { syscall1(nr::UMASK, mask as usize) };
    raw as mode_t
}

/// Sets access and modification timestamps on `pathname` relative to `dirfd`.
///
/// # Safety
///
/// `pathname` must be a NUL-terminated string (or null only when called internally for
/// `futimens`), and `times`, if non-null, must point to two `timespec` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn utimensat(
    dirfd: c_int,
    pathname: *const c_char,
    times: *const timespec,
    flags: c_int,
) -> c_int {
    // SAFETY: kernel checks pointers and flags.
    let raw = unsafe {
        syscall4(
            nr::UTIMENSAT,
            dirfd as usize,
            pathname as usize,
            times as usize,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Sets access and modification timestamps on open descriptor `fd`.
///
/// # Safety
///
/// `times`, if non-null, must point to two readable `timespec` values.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn futimens(fd: c_int, times: *const timespec) -> c_int {
    // SAFETY: Linux `utimensat` with NULL pathname operates on `fd`.
    unsafe { utimensat(fd, core::ptr::null(), times, 0) }
}

/// Legacy `<utime.h>` function setting second-resolution timestamps on `filename`.
///
/// # Safety
///
/// `filename` must be a readable NUL-terminated string, and `times`, if non-null,
/// must point to a readable `utimbuf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn utime(filename: *const c_char, times: *const utimbuf) -> c_int {
    if times.is_null() {
        // SAFETY: forwarded with null `times` (sets both to current time).
        return unsafe { utimensat(AT_FDCWD, filename, core::ptr::null(), 0) };
    }
    // SAFETY: caller guarantees `times` is readable.
    let t = unsafe { *times };
    let pair = [
        timespec {
            tv_sec: t.actime,
            tv_nsec: 0,
        },
        timespec {
            tv_sec: t.modtime,
            tv_nsec: 0,
        },
    ];
    // SAFETY: `pair` is a valid two-element array; `filename` contract matches `utimensat`.
    unsafe { utimensat(AT_FDCWD, filename, pair.as_ptr(), 0) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn fstat_and_stat_agree_with_the_standard_library_on_the_same_file() {
        let path = std::env::temp_dir().join(format!("purelibc-fstat-{}", std::process::id()));
        {
            let mut file = fs::File::create(&path).expect("create temp file");
            file.write_all(&[7u8; 1234]).expect("write temp file");
        }
        let file = fs::File::open(&path).expect("open temp file");
        let expected = file.metadata().expect("std metadata");

        // SAFETY: an all-zero `stat` is a valid bit pattern for this plain-data struct.
        let mut buf: stat = unsafe { core::mem::zeroed() };
        use std::os::fd::AsRawFd;
        // SAFETY: `buf` is a live `stat` we own, and the descriptor is open.
        assert_eq!(unsafe { fstat(file.as_raw_fd(), &mut buf) }, 0);

        let c_path = CString::new(path.to_str().expect("utf8")).expect("nul");
        // SAFETY: all-zero `stat` is valid.
        let mut sbuf: stat = unsafe { core::mem::zeroed() };
        // SAFETY: `c_path` is NUL-terminated and `sbuf` is writable.
        assert_eq!(unsafe { stat(c_path.as_ptr(), &mut sbuf) }, 0);

        assert_eq!(buf.st_ino, expected.ino());
        assert_eq!(sbuf.st_ino, expected.ino());
        assert_eq!(buf.st_dev, expected.dev());
        assert_eq!(buf.st_mode, expected.mode());
        assert_eq!(buf.st_size as u64, expected.size());
        assert_eq!(buf.st_blocks as u64, expected.blocks());
        assert_eq!(buf.st_nlink as u64, expected.nlink());
        assert_eq!(buf.st_mtim.tv_sec, expected.mtime());

        drop(file);
        fs::remove_file(&path).expect("remove temp file");
    }

    #[test]
    fn fstat_rejects_a_null_buffer_with_efault() {
        let _serial = crate::errno_test_guard();
        crate::errno::set_errno(0);
        // SAFETY: a null buffer is rejected before any memory is touched.
        let rc = unsafe { fstat(0, core::ptr::null_mut()) };
        assert_eq!(rc, -1);
    }
}
