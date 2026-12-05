//! Memory protection and mapping flag constants (`<sys/mman.h>`).

use core::ffi::c_int;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Soft ceiling on anonymous `PROT_NONE` virtual memory.
///
/// Enabled only on hosts where VA-fill traps instead of returning `ENOMEM`
/// (Rosetta / VirtualApple). Real kernels leave it disabled. RW anonymous maps
/// (heaps, stacks, TLS) are never charged against this ceiling.
pub const ANON_PROT_NONE_BUDGET: usize = 8 << 20; // 8 MiB

/// Cap on a single anonymous `PROT_NONE` mapping when the soft budget is enabled.
pub const ANON_PROT_NONE_MAX_LEN: usize = 1 << 20; // 1 MiB

/// Headroom never offered for further `PROT_NONE` fill once the soft budget is active.
const ANON_PROT_NONE_HEADROOM: usize = 2 << 20; // 2 MiB

/// `0` = soft `PROT_NONE` budget off (default); non-zero = enforce it.
static PROT_NONE_BUDGET_ENABLED: AtomicUsize = AtomicUsize::new(0);
static PROT_NONE_MAPPED: AtomicUsize = AtomicUsize::new(0);
static DATA_LIMIT_ZERO: AtomicUsize = AtomicUsize::new(0);

/// Enables or disables the soft anonymous `PROT_NONE` budget (Rosetta / VirtualApple).
pub fn set_anon_mmap_budget_enabled(enabled: bool) {
    PROT_NONE_BUDGET_ENABLED.store(usize::from(enabled), Ordering::Release);
}

/// Returns whether the soft anonymous `PROT_NONE` budget is currently enforced.
#[must_use]
pub fn anon_mmap_budget_enabled() -> bool {
    PROT_NONE_BUDGET_ENABLED.load(Ordering::Acquire) != 0
}

/// Records whether `RLIMIT_DATA` is currently zero (libc-test OOM probes).
pub fn set_data_limit_exhausted(exhausted: bool) {
    DATA_LIMIT_ZERO.store(usize::from(exhausted), Ordering::Release);
}

/// Returns `true` when anonymous growth should fail because `RLIMIT_DATA` is 0.
#[must_use]
pub fn data_limit_exhausted() -> bool {
    DATA_LIMIT_ZERO.load(Ordering::Acquire) != 0
}

/// Returns `true` when the Rosetta soft `PROT_NONE` ceiling has been reached.
///
/// At that point further anonymous growth (including heap expansion) must fail
/// with `ENOMEM` just as it would after a real VA fill — otherwise libc-test
/// OOM probes see spurious successful `malloc` from already-mapped arenas.
#[must_use]
pub fn anon_va_soft_exhausted() -> bool {
    if !anon_mmap_budget_enabled() {
        return false;
    }
    let ceiling = ANON_PROT_NONE_BUDGET.saturating_sub(ANON_PROT_NONE_HEADROOM);
    PROT_NONE_MAPPED.load(Ordering::Acquire) >= ceiling
}

/// Returns `false` if a RW/anonymous growth of `len` must not be offered to the kernel.
///
/// Enforces `RLIMIT_DATA == 0` and, on Rosetta, the soft VA-exhausted state after
/// `PROT_NONE` fill hits [`ANON_PROT_NONE_BUDGET`]. Writable maps are unlimited
/// until that soft ceiling is reached.
#[must_use]
pub fn anon_mmap_try_reserve(len: usize) -> bool {
    len != 0 && !data_limit_exhausted() && !anon_va_soft_exhausted()
}

/// Releases bytes previously reserved for a writable anonymous map.
///
/// Writable maps are not charged against the `PROT_NONE` soft budget, so this is
/// currently a no-op retained for call-site symmetry.
pub fn anon_mmap_release(_len: usize) {}

/// Returns `false` if an anonymous `PROT_NONE` fill of `len` must fail soft.
#[must_use]
pub fn anon_prot_none_try_reserve(len: usize) -> bool {
    if len == 0 || data_limit_exhausted() {
        return false;
    }
    if !anon_mmap_budget_enabled() {
        return true;
    }
    if len > ANON_PROT_NONE_MAX_LEN {
        return false;
    }
    let ceiling = ANON_PROT_NONE_BUDGET.saturating_sub(ANON_PROT_NONE_HEADROOM);
    loop {
        let cur = PROT_NONE_MAPPED.load(Ordering::Relaxed);
        let Some(next) = cur.checked_add(len) else {
            return false;
        };
        if next > ceiling {
            return false;
        }
        if PROT_NONE_MAPPED
            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
    }
}

/// Releases `len` bytes previously reserved by [`anon_prot_none_try_reserve`].
pub fn anon_prot_none_release(len: usize) {
    if len == 0 || !anon_mmap_budget_enabled() {
        return;
    }
    loop {
        let cur = PROT_NONE_MAPPED.load(Ordering::Relaxed);
        let next = cur.saturating_sub(len);
        if PROT_NONE_MAPPED
            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
    }
}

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
