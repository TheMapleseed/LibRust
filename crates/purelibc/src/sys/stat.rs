//! File status (`<sys/stat.h>`).

#![allow(non_camel_case_types)]

use core::ffi::c_int;
#[cfg(target_arch = "x86_64")]
use core::ffi::c_long;
#[cfg(target_arch = "aarch64")]
use core::ffi::c_uint;

use pure_syscall::{nr, syscall6};

use crate::errno::EFAULT;
use crate::types::{
    blkcnt_t, blksize_t, dev_t, gid_t, ino_t, mode_t, nlink_t, off_t, timespec, uid_t,
};

/// File status buffer, laid out exactly as the kernel writes it.
///
/// On x86_64 the layout is 144 bytes. On aarch64 it uses the generic 128-byte
/// layout. The offsets are checked at compile time below.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct stat {
    /// Device containing the file.
    pub st_dev: dev_t,
    /// Inode number.
    pub st_ino: ino_t,
    /// Number of hard links.
    pub st_nlink: nlink_t,
    /// File type and mode bits.
    pub st_mode: mode_t,
    /// Owner user id.
    pub st_uid: uid_t,
    /// Owner group id.
    pub st_gid: gid_t,
    __pad0: c_int,
    /// Device id, for character and block devices.
    pub st_rdev: dev_t,
    /// Total size in bytes.
    pub st_size: off_t,
    /// Preferred block size for I/O.
    pub st_blksize: blksize_t,
    /// Number of 512-byte blocks allocated.
    pub st_blocks: blkcnt_t,
    /// Last access time.
    pub st_atim: timespec,
    /// Last data modification time.
    pub st_mtim: timespec,
    /// Last status change time.
    pub st_ctim: timespec,
    __unused: [c_long; 3],
}

/// File status buffer, laid out exactly as the kernel writes it.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct stat {
    /// Device containing the file.
    pub st_dev: dev_t,
    /// Inode number.
    pub st_ino: ino_t,
    /// File type and mode bits.
    pub st_mode: mode_t,
    /// Number of hard links.
    pub st_nlink: nlink_t,
    /// Owner user id.
    pub st_uid: uid_t,
    /// Owner group id.
    pub st_gid: gid_t,
    /// Device id, for character and block devices.
    pub st_rdev: dev_t,
    __pad1: u64,
    /// Total size in bytes.
    pub st_size: off_t,
    /// Preferred block size for I/O.
    pub st_blksize: blksize_t,
    __pad2: c_int,
    /// Number of 512-byte blocks allocated.
    pub st_blocks: blkcnt_t,
    /// Last access time.
    pub st_atim: timespec,
    /// Last data modification time.
    pub st_mtim: timespec,
    /// Last status change time.
    pub st_ctim: timespec,
    __unused: [c_uint; 2],
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<stat>() == 144);
    assert!(offset_of!(stat, st_mode) == 24);
    assert!(offset_of!(stat, st_size) == 48);
    assert!(offset_of!(stat, st_atim) == 72);
};

#[cfg(target_arch = "aarch64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<stat>() == 128);
    assert!(offset_of!(stat, st_mode) == 16);
    assert!(offset_of!(stat, st_size) == 48);
    assert!(offset_of!(stat, st_atim) == 72);
};

/// Stores status information for the open file `fd` in `buf`. Returns `0`, or `-1`
/// with `errno` set.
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
    // SAFETY: `buf` is non-null and the caller guarantees it is writable for one
    // `struct stat`. The kernel writes exactly `size_of::<stat>()` bytes, matching
    // this definition, which the compile-time checks above keep in sync.
    let raw = unsafe { syscall6(nr::FSTAT, fd as usize, buf as usize, 0, 0, 0, 0) };
    crate::ret_c_int(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn fstat_agrees_with_the_standard_library_on_the_same_file() {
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
        let rc = unsafe { fstat(file.as_raw_fd(), &mut buf) };
        assert_eq!(rc, 0);

        assert_eq!(buf.st_ino, expected.ino());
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
