//! Memory protection and mapping flag constants (`<sys/mman.h>`).

use core::ffi::c_int;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Tracks live soft-budget `PROT_NONE` anonymous maps so `munmap` only releases
/// bytes that were actually charged (RW munmaps must not loosen the ceiling).
const PROT_NONE_TRACK_SLOTS: usize = 256;

struct ProtNoneTrack {
    addr: AtomicUsize,
    len: AtomicUsize,
}

#[allow(clippy::declare_interior_mutable_const)]
const PROT_NONE_TRACK_INIT: ProtNoneTrack = ProtNoneTrack {
    addr: AtomicUsize::new(0),
    len: AtomicUsize::new(0),
};

static PROT_NONE_TRACK: [ProtNoneTrack; PROT_NONE_TRACK_SLOTS] =
    [PROT_NONE_TRACK_INIT; PROT_NONE_TRACK_SLOTS];

/// Soft ceiling on anonymous `PROT_NONE` virtual memory.
///
/// Enabled only on hosts where VA-fill traps instead of returning `ENOMEM`
/// (Rosetta / VirtualApple / OrbStack). Real kernels leave it disabled.
/// `PROT_NONE` maps are charged against this ceiling; once it is exhausted,
/// RW anonymous growth is also refused so heap arenas cannot keep serving
/// `malloc` after a VA-fill probe.
///
/// Sized for parallel glibc/libc-test runs on OrbStack (many small `PROT_NONE`
/// maps plus occasional ~2 MiB signal stacks) without starving RW growth.
pub const ANON_PROT_NONE_BUDGET: usize = 256 << 20; // 256 MiB

/// Cap on a single anonymous `PROT_NONE` mapping when the soft budget is enabled.
///
/// Must clear `support/tst-xsigstack` (~2 MiB + 8 KiB guard) while still
/// bounding Rosetta/OrbStack VA-fill probes to coarse chunks under the
/// overall [`ANON_PROT_NONE_BUDGET`].
pub const ANON_PROT_NONE_MAX_LEN: usize = 4 << 20; // 4 MiB

/// Headroom never offered for further `PROT_NONE` fill once the soft budget is active.
const ANON_PROT_NONE_HEADROOM: usize = 16 << 20; // 16 MiB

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

/// Records a successful anonymous `PROT_NONE` mapping charged against the soft budget.
///
/// Returns `true` when tracking is unnecessary (budget off / zero length) or the
/// slot was claimed. Returns `false` only if the budget is on and the tracking
/// table is full — callers must then undo the map and
/// [`anon_prot_none_release`] the charge; leaving bytes charged but untracked
/// would pin `anon_va_soft_exhausted` forever.
pub fn anon_prot_none_register(addr: usize, len: usize) -> bool {
    if !anon_mmap_budget_enabled() || addr == 0 || len == 0 {
        return true;
    }
    for slot in &PROT_NONE_TRACK {
        if slot
            .addr
            .compare_exchange(0, addr, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            slot.len.store(len, Ordering::Release);
            return true;
        }
    }
    false
}

/// Releases soft-budget charge for any tracked anonymous `PROT_NONE` range overlapping
/// `[addr, addr + len)`.
///
/// Handles partial `munmap` (e.g. libc-test `malloc-brk-fail` freeing the tail of a
/// fill region) by shrinking or splitting tracked entries. Non-overlapping (e.g. RW)
/// munmaps do not loosen the ceiling.
pub fn anon_prot_none_release_range(addr: usize, len: usize) {
    if addr == 0 || len == 0 || !anon_mmap_budget_enabled() {
        return;
    }
    let Some(unmap_end) = addr.checked_add(len) else {
        return;
    };
    // Collect split tails that need a free slot after the main pass.
    let mut splits: [(usize, usize); 4] = [(0, 0); 4];
    let mut split_n = 0usize;

    for slot in &PROT_NONE_TRACK {
        let cur_addr = slot.addr.load(Ordering::Acquire);
        if cur_addr == 0 {
            continue;
        }
        let cur_len = slot.len.load(Ordering::Acquire);
        let Some(cur_end) = cur_addr.checked_add(cur_len) else {
            continue;
        };
        let lo = cur_addr.max(addr);
        let hi = cur_end.min(unmap_end);
        if lo >= hi {
            continue;
        }
        if slot
            .addr
            .compare_exchange(cur_addr, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        slot.len.store(0, Ordering::Release);
        let overlap = hi - lo;
        anon_prot_none_release(overlap);

        // Left remnant `[cur_addr, lo)`.
        if lo > cur_addr {
            let left_len = lo - cur_addr;
            if !anon_prot_none_register(cur_addr, left_len) {
                // Untracked remnant: drop its charge so the ceiling cannot stick
                // after a later munmap that will not find a track slot.
                anon_prot_none_release(left_len);
            }
        }
        // Right remnant `[hi, cur_end)` — may need a deferred slot if left also remains.
        if hi < cur_end {
            let right_len = cur_end - hi;
            if split_n < splits.len() {
                splits[split_n] = (hi, right_len);
                split_n += 1;
            } else if !anon_prot_none_register(hi, right_len) {
                anon_prot_none_release(right_len);
            }
        }
    }

    for &(a, l) in splits.iter().take(split_n) {
        if !anon_prot_none_register(a, l) {
            anon_prot_none_release(l);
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
/// The mapping is a thread or process stack.
pub const MAP_STACK: c_int = 0x20000;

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
