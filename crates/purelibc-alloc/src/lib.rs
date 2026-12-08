//! Isolated synchronization primitives and dynamic heap allocator for [`purelibc`](../purelibc/index.html).
//!
//! All raw memory management (`mmap`/`munmap` regions, free lists, forwarding headers,
//! and [`Malloc`] `GlobalAlloc`) and [`SpinLock`] live here so that allocator `unsafe`
//! invariants are audited in one minimal, self-contained crate.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod heap;
pub mod mtrace;
pub mod sync;

pub use heap::{
    Malloc, aligned_alloc, cached_rlimit_data_max, calloc, ensure_anon_mmap_budget_policy, free,
    lock_heap_for_fork, malloc, memalign, notify_rlimit_data, notify_rlimit_data_pair,
    posix_memalign, prepare_anon_mmap_growth, purelibc_aligned_alloc, purelibc_calloc,
    purelibc_free, purelibc_malloc, purelibc_memalign, purelibc_posix_memalign, purelibc_realloc,
    purelibc_reallocarray, realloc, reallocarray, unlock_heap_for_fork,
};
pub use sync::{SpinGuard, SpinLock};
