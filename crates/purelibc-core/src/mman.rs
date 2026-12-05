//! Memory protection and mapping flag constants (`<sys/mman.h>`).

use core::ffi::c_int;

/// Pages may not be accessed.
pub const PROT_NONE: c_int = 0x0;
/// Pages may be read.
pub const PROT_READ: c_int = 0x1;
/// Pages may be written.
pub const PROT_WRITE: c_int = 0x2;
/// Pages may be executed.
pub const PROT_EXEC: c_int = 0x4;

/// Share changes with other processes mapping the same object.
pub const MAP_SHARED: c_int = 0x01;
/// Changes are private to this process (copy on write).
pub const MAP_PRIVATE: c_int = 0x02;
/// Place the mapping exactly at the requested address.
pub const MAP_FIXED: c_int = 0x10;
/// The mapping is not backed by a file; `fd` is ignored and must be `-1`.
pub const MAP_ANONYMOUS: c_int = 0x20;

/// Allow `mremap` to move the mapping if it cannot grow in place.
pub const MREMAP_MAYMOVE: c_int = 1;
/// Move the mapping to a fixed address (`mremap`).
pub const MREMAP_FIXED: c_int = 2;

/// Schedule asynchronous flush (`msync`).
pub const MS_ASYNC: c_int = 1;
/// Invalidate other mappings (`msync`).
pub const MS_INVALIDATE: c_int = 2;
/// Wait for writes to complete (`msync`).
pub const MS_SYNC: c_int = 4;

/// Advice constants (`madvise`).
pub const MADV_NORMAL: c_int = 0;
/// Expect random page references.
pub const MADV_RANDOM: c_int = 1;
/// Expect sequential page references.
pub const MADV_SEQUENTIAL: c_int = 2;
/// Expect pages to be needed soon.
pub const MADV_WILLNEED: c_int = 3;
/// Pages are no longer needed and may be discarded.
pub const MADV_DONTNEED: c_int = 4;

/// Lock all pages currently mapped (`mlockall`).
pub const MCL_CURRENT: c_int = 1;
/// Lock all pages mapped in the future (`mlockall`).
pub const MCL_FUTURE: c_int = 2;

/// POSIX normal memory access pattern (`posix_madvise`).
pub const POSIX_MADV_NORMAL: c_int = MADV_NORMAL;
/// POSIX random memory access pattern (`posix_madvise`).
pub const POSIX_MADV_RANDOM: c_int = MADV_RANDOM;
/// POSIX sequential memory access pattern (`posix_madvise`).
pub const POSIX_MADV_SEQUENTIAL: c_int = MADV_SEQUENTIAL;
/// POSIX expect pages soon (`posix_madvise`).
pub const POSIX_MADV_WILLNEED: c_int = MADV_WILLNEED;
/// POSIX pages no longer needed (`posix_madvise`).
pub const POSIX_MADV_DONTNEED: c_int = MADV_DONTNEED;
