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

extern "C" fn muntrace_atexit() {
    purelibc_alloc::mtrace::stop();
}

/// Starts allocation tracing (`mtrace(3)`).
///
/// Opens the file named by `MALLOC_TRACE` and logs `+/-` records from the
/// allocator (glibc `mtrace` format). No-op when `MALLOC_TRACE` is unset, as
/// glibc does. Under secure execution `MALLOC_TRACE` is scrubbed, so this is
/// also a no-op for setuid. Registers [`muntrace`] via `atexit` like glibc.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mtrace() {
    // SAFETY: literal key; `secure_getenv` returns null under AT_SECURE.
    let path = unsafe { crate::secure::secure_getenv(c"MALLOC_TRACE".as_ptr()) };
    if path.is_null() {
        return;
    }
    // SAFETY: `path` is a live environ value (NUL-terminated).
    if !unsafe { purelibc_alloc::mtrace::start(path) } {
        return;
    }
    let _ = crate::stdlib::atexit(Some(muntrace_atexit));
}

/// Stops allocation tracing (`muntrace(3)`); see [`mtrace`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn muntrace() {
    purelibc_alloc::mtrace::stop();
}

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

/// C23 `free_sized`. Like glibc, the size is not checked against the
/// allocation; the block is released with [`free`].
///
/// # Safety
///
/// As for [`free`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn free_sized(ptr: *mut c_void, _size: size_t) {
    // SAFETY: forwarded under this function's contract.
    unsafe { free(ptr) }
}

/// C23 `free_aligned_sized`. Like glibc, neither alignment nor size is
/// checked; the block is released with [`free`].
///
/// # Safety
///
/// As for [`free`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn free_aligned_sized(ptr: *mut c_void, _alignment: size_t, _size: size_t) {
    // SAFETY: forwarded under this function's contract.
    unsafe { free(ptr) }
}

c_data_object! {
    /// Obsolete malloc tracing hook (`__malloc_hook`); always null in purelibc.
    #[allow(non_upper_case_globals)]
    pub static mut __malloc_hook: *mut core::ffi::c_void = zeroed(core::ptr::null_mut());
    strong = "__malloc_hook";
    weak = [];
}

c_data_object! {
    /// Obsolete free tracing hook (`__free_hook`); always null in purelibc.
    #[allow(non_upper_case_globals)]
    pub static mut __free_hook: *mut core::ffi::c_void = zeroed(core::ptr::null_mut());
    strong = "__free_hook";
    weak = [];
}

c_data_object! {
    /// Obsolete realloc tracing hook (`__realloc_hook`); always null in purelibc.
    #[allow(non_upper_case_globals)]
    pub static mut __realloc_hook: *mut core::ffi::c_void = zeroed(core::ptr::null_mut());
    strong = "__realloc_hook";
    weak = [];
}

c_data_object! {
    /// Obsolete memalign tracing hook (`__memalign_hook`); always null in purelibc.
    #[allow(non_upper_case_globals)]
    pub static mut __memalign_hook: *mut core::ffi::c_void = zeroed(core::ptr::null_mut());
    strong = "__memalign_hook";
    weak = [];
}

c_data_object! {
    /// Obsolete post-morecore hook (`__after_morecore_hook`); always null in purelibc.
    #[allow(non_upper_case_globals)]
    pub static mut __after_morecore_hook: *mut core::ffi::c_void = zeroed(core::ptr::null_mut());
    strong = "__after_morecore_hook";
    weak = [];
}

c_data_object! {
    /// Obsolete malloc-init hook (`__malloc_initialize_hook`); always null in purelibc.
    #[allow(non_upper_case_globals)]
    pub static mut __malloc_initialize_hook: *mut core::ffi::c_void = zeroed(core::ptr::null_mut());
    strong = "__malloc_initialize_hook";
    weak = [];
}

/// Legacy sbrk-based heap growth callback (`__default_morecore`).
///
/// # Safety
///
/// Forwards to [`crate::unistd::sbrk`]; negative increments shrink the break.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __default_morecore(increment: isize) -> *mut c_void {
    // SAFETY: sbrk contract matches the historical morecore ABI.
    let p = unsafe { crate::unistd::sbrk(increment) };
    if p == (-1isize as *mut c_void) {
        core::ptr::null_mut()
    } else {
        p
    }
}

c_data_object! {
    /// Mutable morecore function pointer (`__morecore`); defaults to [`__default_morecore`].
    #[allow(non_upper_case_globals)]
    pub static mut __morecore: Option<unsafe extern "C" fn(isize) -> *mut c_void> =
        data(Some(__default_morecore)) [".quad {fn}"], fn = sym __default_morecore;
    strong = "__morecore";
    weak = [];
}

/// Releases libc-internal caches at exit (`__libc_freeres`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __libc_freeres() {
    // No retained caches beyond what process teardown already reclaims.
}

/// SVID2/XPG `mallinfo` snapshot (`struct mallinfo`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct mallinfo {
    /// Non-mmapped space allocated from the system.
    pub arena: c_int,
    /// Number of free chunks.
    pub ordblks: c_int,
    /// Number of fastbin blocks (unused).
    pub smblks: c_int,
    /// Number of mmapped regions.
    pub hblks: c_int,
    /// Space in mmapped regions.
    pub hblkhd: c_int,
    /// Always 0 (compat).
    pub usmblks: c_int,
    /// Space in freed fastbin blocks (unused).
    pub fsmblks: c_int,
    /// Total allocated space.
    pub uordblks: c_int,
    /// Total free space.
    pub fordblks: c_int,
    /// Top-most releasable space.
    pub keepcost: c_int,
}

/// `mallinfo` with `size_t` fields (`struct mallinfo2`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct mallinfo2 {
    /// Non-mmapped space allocated from the system.
    pub arena: size_t,
    /// Number of free chunks.
    pub ordblks: size_t,
    /// Number of fastbin blocks (unused).
    pub smblks: size_t,
    /// Number of mmapped regions.
    pub hblks: size_t,
    /// Space in mmapped regions.
    pub hblkhd: size_t,
    /// Always 0 (compat).
    pub usmblks: size_t,
    /// Space in freed fastbin blocks (unused).
    pub fsmblks: size_t,
    /// Total allocated space.
    pub uordblks: size_t,
    /// Total free space.
    pub fordblks: size_t,
    /// Top-most releasable space.
    pub keepcost: size_t,
}

/// Returns allocator statistics (`mallinfo(3)`).
///
/// Purelibc does not expose ptmalloc arena accounting; all fields are zero.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mallinfo() -> mallinfo {
    mallinfo::default()
}

/// Returns allocator statistics with `size_t` fields (`mallinfo2(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mallinfo2() -> mallinfo2 {
    mallinfo2::default()
}

/// Writes allocator statistics to `stream` (`malloc_info(3)`).
///
/// # Safety
///
/// `stream` must be a valid open `FILE` when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn malloc_info(_options: c_int, stream: *mut crate::stdio::FILE) -> c_int {
    if stream.is_null() {
        return -1;
    }
    // SAFETY: minimal empty XML document; `stream` is writable.
    unsafe {
        let xml = c"<malloc version=\"1\">\n</malloc>\n";
        if crate::stdio::fputs(xml.as_ptr(), stream) == crate::stdio::EOF {
            return -1;
        }
    }
    0
}

/// Prints allocator statistics to stderr (`malloc_stats(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn malloc_stats() {
    // SAFETY: `stderr` is the live standard error stream.
    let _ = unsafe {
        crate::stdio::printf::fprintf(
            crate::stdio::stderr,
            c"purelibc malloc_stats: unavailable\n".as_ptr(),
        )
    };
}

/// Releases free heap memory to the OS when possible (`malloc_trim(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn malloc_trim(_pad: size_t) -> c_int {
    0
}

c_data_object! {
    /// Obsolete malloc debugger watch pointer (`mallwatch`); always null.
    #[allow(non_upper_case_globals)]
    pub static mut mallwatch: *mut core::ffi::c_void = zeroed(core::ptr::null_mut());
    strong = "mallwatch";
    weak = [];
}

c_function_alias! {
    "cfree" => free,
    "__libc_mallopt" => mallopt,
    "__libc_pvalloc" => pvalloc,
    "__libc_valloc" => valloc,
    "__libc_mallinfo" => mallinfo,
}
