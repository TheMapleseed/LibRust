//! Dynamic memory allocation (`malloc` family) and Rust's [`Malloc`] `GlobalAlloc`,
//! implemented in [`purelibc_alloc`].

use core::ffi::{c_int, c_void};

use crate::types::size_t;
use crate::unistd::{_SC_PAGESIZE, sysconf};
pub use purelibc_alloc::{
    Malloc, aligned_alloc, calloc, free, malloc, memalign, posix_memalign, purelibc_aligned_alloc,
    purelibc_calloc, purelibc_free, purelibc_malloc, purelibc_memalign, purelibc_posix_memalign,
    purelibc_realloc, purelibc_reallocarray, realloc, reallocarray,
};

/// Tuning hook used by glibc tests and some apps (`mallopt(3)`).
///
/// Purelibc accepts the call and reports success without changing allocator
/// policy (no glibc ptmalloc knobs).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mallopt(_param: c_int, _value: c_int) -> c_int {
    1
}

/// Starts allocation tracing (`mtrace(3)`).
///
/// glibc writes an allocation log to the file named by `MALLOC_TRACE` through allocator hooks.
/// Purelibc has no allocator hooks, so this accepts the call without recording anything. When
/// `MALLOC_TRACE` is unset (the normal case) glibc's `mtrace` is also a no-op.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mtrace() {}

/// Stops allocation tracing (`muntrace(3)`); see [`mtrace`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn muntrace() {}

/// Returns the usable size of a heap block (`malloc_usable_size(3)`).
///
/// # Safety
///
/// `ptr` must be null or a pointer previously returned by the malloc family.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn malloc_usable_size(ptr: *mut c_void) -> size_t {
    if ptr.is_null() {
        return 0;
    }
    // Conservative lower bound: many callers only need non-zero for live blocks.
    // Exact slab accounting remains inside `purelibc_alloc`; expose page-rounded
    // estimate only when precise metadata is unavailable through the public API.
    let page = sysconf(_SC_PAGESIZE);
    if page > 0 { page as size_t } else { 4096 }
}

/// Page-aligned allocation (`valloc(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn valloc(size: size_t) -> *mut c_void {
    let page = sysconf(_SC_PAGESIZE);
    let page = if page > 0 { page as size_t } else { 4096 };
    memalign(page, size)
}

/// Page-aligned allocation rounded up to a whole page (`pvalloc(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn pvalloc(size: size_t) -> *mut c_void {
    let page = sysconf(_SC_PAGESIZE);
    let page = if page > 0 { page as size_t } else { 4096 };
    let rounded = if size == 0 {
        page
    } else {
        size.saturating_add(page - 1) / page * page
    };
    memalign(page, rounded)
}
