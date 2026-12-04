//! C scalar and structure types for Linux on 64-bit targets (`<sys/types.h>`,
//! `<stdint.h>`, `<time.h>`, `<stddef.h>`).
//!
//! Field types and layouts match the kernel ABI for each supported architecture.

#![allow(non_camel_case_types)]

pub use core::ffi::{c_char, c_int, c_long, c_uint, c_void};

/// Unsigned size of an object (`size_t`).
pub type size_t = usize;
/// Signed size, or an error indicator (`ssize_t`).
pub type ssize_t = isize;
/// File offset (`off_t`), 64-bit on every supported target.
pub type off_t = i64;
/// Process identifier (`pid_t`).
pub type pid_t = i32;
/// User identifier (`uid_t`).
pub type uid_t = u32;
/// Group identifier (`gid_t`).
pub type gid_t = u32;
/// File mode bits (`mode_t`).
pub type mode_t = u32;
/// Device identifier (`dev_t`).
pub type dev_t = u64;
/// Inode number (`ino_t`).
pub type ino_t = u64;
/// Seconds since the epoch (`time_t`).
pub type time_t = i64;
/// Clock identifier (`clockid_t`).
pub type clockid_t = c_int;
/// Count of 512-byte blocks (`blkcnt_t`).
pub type blkcnt_t = i64;

/// Hard-link count (`nlink_t`): `unsigned long` on x86_64, `unsigned int` on aarch64.
#[cfg(target_arch = "x86_64")]
pub type nlink_t = u64;
/// Hard-link count (`nlink_t`): `unsigned long` on x86_64, `unsigned int` on aarch64.
#[cfg(target_arch = "aarch64")]
pub type nlink_t = u32;

/// Preferred I/O block size (`blksize_t`): `long` on x86_64, `int` on aarch64.
#[cfg(target_arch = "x86_64")]
pub type blksize_t = i64;
/// Preferred I/O block size (`blksize_t`): `long` on x86_64, `int` on aarch64.
#[cfg(target_arch = "aarch64")]
pub type blksize_t = i32;

/// A point in time with nanosecond precision (`struct timespec`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct timespec {
    /// Whole seconds.
    pub tv_sec: time_t,
    /// Nanoseconds in `0..1_000_000_000`.
    pub tv_nsec: c_long,
}

/// Pointer-sized signed integer (`intptr_t`).
pub type intptr_t = isize;
/// Pointer-sized unsigned integer (`uintptr_t`).
pub type uintptr_t = usize;

// Compile-time checks that the scalar types agree with the kernel ABI.
const _: () = assert!(core::mem::size_of::<timespec>() == 16);
const _: () = assert!(core::mem::size_of::<c_long>() == 8);
const _: () = assert!(core::mem::size_of::<c_uint>() == 4);
