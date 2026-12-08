//! Object stacks (`<obstack.h>`, glibc's `malloc/obstack.c` and
//! `libio/obprintf.c`).
//!
//! The `obstack_*` macros in the header manipulate `struct obstack` directly
//! and call into this module only to begin a stack, add a chunk, free objects
//! and print into the growing object, so the structure layout and the chunk
//! arithmetic follow glibc exactly.

#![allow(non_camel_case_types, non_upper_case_globals)]

use core::ffi::{VaList, c_char, c_int, c_long, c_uint, c_void};
use core::ptr::null_mut;

use purelibc_core::printf::PrintSink;

/// Header at the front of every chunk (`struct _obstack_chunk`).
#[repr(C)]
pub struct _obstack_chunk {
    /// One past the end of this chunk.
    pub limit: *mut c_char,
    /// The previous chunk, or null.
    pub prev: *mut _obstack_chunk,
    /// Objects begin here.
    pub contents: [c_char; 4],
}

/// Control block of an object stack (`struct obstack`).
#[repr(C)]
pub struct obstack {
    /// Preferred size of new chunks.
    pub chunk_size: c_long,
    /// The current chunk.
    pub chunk: *mut _obstack_chunk,
    /// Start of the object being built.
    pub object_base: *mut c_char,
    /// Where the next byte of the current object goes.
    pub next_free: *mut c_char,
    /// One past the end of the current chunk.
    pub chunk_limit: *mut c_char,
    /// Scratch word used by the header macros (`temp`).
    pub temp: usize,
    /// Objects start on multiples of `alignment_mask + 1`.
    pub alignment_mask: c_int,
    /// Chunk allocator, `(long)` or `(extra_arg, long)` by `use_extra_arg`.
    pub chunkfun: *mut c_void,
    /// Chunk release, `(chunk)` or `(extra_arg, chunk)` by `use_extra_arg`.
    pub freefun: *mut c_void,
    /// First argument of the chunk functions when `use_extra_arg` is set.
    pub extra_arg: *mut c_void,
    /// `use_extra_arg:1`, `maybe_empty_object:1`, `alloc_failed:1`.
    pub flags: c_uint,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<obstack>() == 88);
    assert!(offset_of!(obstack, alignment_mask) == 48);
    assert!(offset_of!(obstack, flags) == 80);
    assert!(offset_of!(_obstack_chunk, contents) == 16);
};

const USE_EXTRA_ARG: c_uint = 1 << 0;
const MAYBE_EMPTY_OBJECT: c_uint = 1 << 1;
const ALLOC_FAILED: c_uint = 1 << 2;

/// `offsetof (struct fooalign, u)` for `union { uintmax_t; long double; void * }`.
const DEFAULT_ALIGNMENT: c_int = 16;
/// `sizeof` that union.
const DEFAULT_ROUNDING: c_int = 16;
/// Default chunk size: a 4096-byte request less glibc's malloc overhead estimate.
const DEFAULT_CHUNK_SIZE: c_int = 4096
    - ((((12 + DEFAULT_ROUNDING - 1) & !(DEFAULT_ROUNDING - 1)) + 4 + DEFAULT_ROUNDING - 1)
        & !(DEFAULT_ROUNDING - 1));

type ChunkFun = unsafe extern "C" fn(c_long) -> *mut _obstack_chunk;
type ChunkFunArg = unsafe extern "C" fn(*mut c_void, c_long) -> *mut _obstack_chunk;
type FreeFun = unsafe extern "C" fn(*mut c_void);
type FreeFunArg = unsafe extern "C" fn(*mut c_void, *mut c_void);

/// Called when a chunk cannot be allocated; it must not return.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut obstack_alloc_failed_handler: Option<unsafe extern "C" fn()> = Some(print_and_abort);

/// Exit status used by the default allocation-failure handler.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut obstack_exit_failure: c_int = 1;

/// Legacy scratch pointer for non-GNU compilers (`_obstack`, GLIBC_2.0 compat).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut _obstack: *mut obstack = null_mut();

/// Default `obstack_alloc_failed_handler`: reports and exits.
unsafe extern "C" fn print_and_abort() {
    let msg = crate::intl::libc_gettext_active(c"memory exhausted");
    // SAFETY: `stderr` is the live error stream; both strings are terminated.
    unsafe {
        let _ = crate::stdio::printf::fprintf(crate::stdio::stderr, c"%s\n".as_ptr(), msg.as_ptr());
    }
    // SAFETY: reading the exported status by value; `exit` runs the normal
    // process teardown.
    unsafe { crate::stdlib::exit((&raw const obstack_exit_failure).read()) }
}

/// Runs the allocation-failure handler. A handler that returns would leave
/// the caller writing through a missing chunk, so the process is aborted.
fn alloc_failed(h: &mut obstack) -> ! {
    h.flags |= ALLOC_FAILED;
    // SAFETY: reading the exported handler by value.
    if let Some(handler) = unsafe { (&raw const obstack_alloc_failed_handler).read() } {
        // SAFETY: the handler is a C function taking no arguments.
        unsafe { handler() };
    }
    crate::stdlib::abort()
}

/// `__PTR_ALIGN (0, p, mask)`: `p` rounded up to a multiple of `mask + 1`.
fn ptr_align(p: *mut c_char, mask: c_int) -> *mut c_char {
    let mask = mask as usize;
    p.wrapping_add(((p.addr().wrapping_add(mask)) & !mask).wrapping_sub(p.addr()))
}

/// Allocates a chunk of `size` bytes through `h`'s chunk function.
///
/// # Safety
///
/// `h` was set up by `_obstack_begin`/`_obstack_begin_1`.
unsafe fn call_chunkfun(h: &obstack, size: c_long) -> *mut _obstack_chunk {
    if h.chunkfun.is_null() {
        return null_mut();
    }
    // SAFETY: `chunkfun` is a non-null function supplied with the signature
    // `use_extra_arg` selects.
    unsafe {
        if h.flags & USE_EXTRA_ARG != 0 {
            let f = core::mem::transmute::<*mut c_void, ChunkFunArg>(h.chunkfun);
            f(h.extra_arg, size)
        } else {
            let f = core::mem::transmute::<*mut c_void, ChunkFun>(h.chunkfun);
            f(size)
        }
    }
}

/// Releases `chunk` through `h`'s free function.
///
/// # Safety
///
/// `h` was set up by `_obstack_begin`/`_obstack_begin_1`; `chunk` came from it.
unsafe fn call_freefun(h: &obstack, chunk: *mut _obstack_chunk) {
    if h.freefun.is_null() {
        return;
    }
    // SAFETY: `freefun` is a non-null function supplied with the signature
    // `use_extra_arg` selects.
    unsafe {
        if h.flags & USE_EXTRA_ARG != 0 {
            let f = core::mem::transmute::<*mut c_void, FreeFunArg>(h.freefun);
            f(h.extra_arg, chunk.cast());
        } else {
            let f = core::mem::transmute::<*mut c_void, FreeFun>(h.freefun);
            f(chunk.cast());
        }
    }
}

/// Common body of `_obstack_begin` and `_obstack_begin_1`.
///
/// # Safety
///
/// `h` is writable; the function pointers match `extra`.
unsafe fn begin(
    h: *mut obstack,
    size: c_int,
    alignment: c_int,
    chunkfun: *mut c_void,
    freefun: *mut c_void,
    extra: Option<*mut c_void>,
) -> c_int {
    // SAFETY: `h` is writable per the contract.
    let h = unsafe { &mut *h };
    let alignment = if alignment == 0 {
        DEFAULT_ALIGNMENT
    } else {
        alignment
    };
    let size = if size == 0 { DEFAULT_CHUNK_SIZE } else { size };
    h.chunkfun = chunkfun;
    h.freefun = freefun;
    h.chunk_size = c_long::from(size);
    h.alignment_mask = alignment - 1;
    match extra {
        Some(arg) => {
            h.extra_arg = arg;
            h.flags |= USE_EXTRA_ARG;
        }
        None => h.flags &= !USE_EXTRA_ARG,
    }
    // SAFETY: the chunk functions were just installed.
    let chunk = unsafe { call_chunkfun(h, h.chunk_size) };
    h.chunk = chunk;
    if chunk.is_null() {
        alloc_failed(h);
    }
    // SAFETY: the allocator returned `chunk_size` bytes for the chunk.
    unsafe {
        let contents = (&raw mut (*chunk).contents).cast::<c_char>();
        h.object_base = ptr_align(contents, h.alignment_mask);
        h.next_free = h.object_base;
        let limit = chunk.cast::<c_char>().wrapping_add(h.chunk_size as usize);
        (*chunk).limit = limit;
        h.chunk_limit = limit;
        (*chunk).prev = null_mut();
    }
    h.flags &= !(MAYBE_EMPTY_OBJECT | ALLOC_FAILED);
    1
}

/// Initializes `h` with chunk functions `chunkfun(size)` / `freefun(chunk)`.
///
/// # Safety
///
/// `h` must be writable; the functions must allocate and free chunks.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_begin(
    h: *mut obstack,
    size: c_int,
    alignment: c_int,
    chunkfun: Option<unsafe extern "C" fn(c_long) -> *mut c_void>,
    freefun: Option<unsafe extern "C" fn(*mut c_void)>,
) -> c_int {
    let chunkfun = chunkfun.map_or(null_mut(), |f| f as *mut c_void);
    let freefun = freefun.map_or(null_mut(), |f| f as *mut c_void);
    // SAFETY: forwarded caller contract.
    unsafe { begin(h, size, alignment, chunkfun, freefun, None) }
}

/// Initializes `h` with chunk functions taking `arg` first.
///
/// # Safety
///
/// `h` must be writable; the functions must allocate and free chunks.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_begin_1(
    h: *mut obstack,
    size: c_int,
    alignment: c_int,
    chunkfun: Option<unsafe extern "C" fn(*mut c_void, c_long) -> *mut c_void>,
    freefun: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    arg: *mut c_void,
) -> c_int {
    let chunkfun = chunkfun.map_or(null_mut(), |f| f as *mut c_void);
    let freefun = freefun.map_or(null_mut(), |f| f as *mut c_void);
    // SAFETY: forwarded caller contract.
    unsafe { begin(h, size, alignment, chunkfun, freefun, Some(arg)) }
}

/// Moves the current object to a new chunk with room for `length` more bytes.
///
/// # Safety
///
/// `h` must be an initialized obstack.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_newchunk(h: *mut obstack, length: c_int) {
    // SAFETY: `h` is an initialized obstack.
    let h = unsafe { &mut *h };
    let old_chunk = h.chunk;
    let obj_size = h.next_free.addr().wrapping_sub(h.object_base.addr()) as c_long;
    let new_size = obj_size
        .checked_add(c_long::from(length))
        .and_then(|n| n.checked_add(obj_size >> 3))
        .and_then(|n| n.checked_add(c_long::from(h.alignment_mask) + 100))
        .map(|n| n.max(h.chunk_size));
    let Some(new_size) = new_size else {
        alloc_failed(h);
    };
    // SAFETY: the chunk functions were installed by `_obstack_begin`.
    let new_chunk = unsafe { call_chunkfun(h, new_size) };
    if new_chunk.is_null() {
        alloc_failed(h);
    }
    h.chunk = new_chunk;
    // SAFETY: `new_chunk` spans `new_size` bytes; the old object spans
    // `obj_size` bytes and fits after the aligned contents start.
    unsafe {
        (*new_chunk).prev = old_chunk;
        let limit = new_chunk.cast::<c_char>().wrapping_add(new_size as usize);
        (*new_chunk).limit = limit;
        h.chunk_limit = limit;
        let contents = (&raw mut (*new_chunk).contents).cast::<c_char>();
        let object_base = ptr_align(contents, h.alignment_mask);
        core::ptr::copy_nonoverlapping(h.object_base, object_base, obj_size as usize);

        let old_contents = (&raw mut (*old_chunk).contents).cast::<c_char>();
        if h.flags & MAYBE_EMPTY_OBJECT == 0
            && h.object_base == ptr_align(old_contents, h.alignment_mask)
        {
            (*new_chunk).prev = (*old_chunk).prev;
            call_freefun(h, old_chunk);
        }
        h.object_base = object_base;
        h.next_free = object_base.add(obj_size as usize);
    }
    h.flags &= !MAYBE_EMPTY_OBJECT;
}

/// Whether `obj` lies inside one of `h`'s chunks (`_obstack_allocated_p`).
///
/// # Safety
///
/// `h` must be an initialized obstack.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_allocated_p(h: *mut obstack, obj: *mut c_void) -> c_int {
    // SAFETY: `h` and its chunk chain are valid.
    unsafe {
        let mut lp = (*h).chunk;
        while !lp.is_null() && (lp.addr() >= obj.addr() || (*lp).limit.addr() < obj.addr()) {
            lp = (*lp).prev;
        }
        c_int::from(!lp.is_null())
    }
}

/// Frees `obj` and everything allocated after it; a null `obj` frees all.
///
/// # Safety
///
/// `h` must be an initialized obstack; `obj` null or an object of `h`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn obstack_free(h: *mut obstack, obj: *mut c_void) {
    // SAFETY: `h` is an initialized obstack.
    let h = unsafe { &mut *h };
    let mut lp = h.chunk;
    // SAFETY: the chunk chain is valid; freed chunks are not touched again.
    unsafe {
        while !lp.is_null() && (lp.addr() >= obj.addr() || (*lp).limit.addr() < obj.addr()) {
            let plp = (*lp).prev;
            call_freefun(h, lp);
            lp = plp;
            h.flags |= MAYBE_EMPTY_OBJECT;
        }
        if !lp.is_null() {
            h.object_base = obj.cast();
            h.next_free = obj.cast();
            h.chunk_limit = (*lp).limit;
            h.chunk = lp;
        } else if !obj.is_null() {
            crate::stdlib::abort();
        }
    }
}

/// Legacy name of [`obstack_free`] (`_obstack_free`).
///
/// # Safety
///
/// As [`obstack_free`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_free(h: *mut obstack, obj: *mut c_void) {
    // SAFETY: forwarded caller contract.
    unsafe { obstack_free(h, obj) }
}

/// Total bytes in `h`'s chunks (`_obstack_memory_used`).
///
/// # Safety
///
/// `h` must be an initialized obstack.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_memory_used(h: *mut obstack) -> c_int {
    let mut nbytes: c_int = 0;
    // SAFETY: `h` and its chunk chain are valid.
    unsafe {
        let mut lp = (*h).chunk;
        while !lp.is_null() {
            let len = (*lp).limit.addr().wrapping_sub(lp.addr()) as c_int;
            nbytes = nbytes.wrapping_add(len);
            lp = (*lp).prev;
        }
    }
    nbytes
}

/// Printf destination appending to the growing object of an obstack.
struct ObstackSink<'a> {
    h: &'a mut obstack,
    total: usize,
}

impl PrintSink for ObstackSink<'_> {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for piece in bytes.chunks(c_int::MAX as usize) {
            let room = self
                .h
                .chunk_limit
                .addr()
                .wrapping_sub(self.h.next_free.addr());
            if room < piece.len() {
                // SAFETY: `h` is an initialized obstack; `piece.len() <= INT_MAX`.
                unsafe { _obstack_newchunk(self.h, piece.len() as c_int) };
            }
            // SAFETY: the current chunk has room for `piece` at `next_free`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    piece.as_ptr().cast::<c_char>(),
                    self.h.next_free,
                    piece.len(),
                );
                self.h.next_free = self.h.next_free.add(piece.len());
            }
        }
        self.total = self.total.saturating_add(bytes.len());
    }

    fn written(&self) -> usize {
        self.total
    }
}

/// `obstack_vprintf` with `PRINTF_FORTIFY` selected by `fortify`.
///
/// # Safety
///
/// `h` must be an initialized obstack; `format` must match `ap`.
pub(crate) unsafe fn vprintf_mode(
    h: *mut obstack,
    format: *const c_char,
    ap: VaList<'_>,
    fortify: bool,
) -> c_int {
    // SAFETY: `h` is an initialized obstack.
    let h = unsafe { &mut *h };
    let mut sink = ObstackSink { h, total: 0 };
    // SAFETY: forwarded caller contract.
    unsafe { crate::stdio::printf::run_printf(&mut sink, format, ap, fortify) }
}

/// Formats onto the growing object of `h` (`obstack_vprintf`).
///
/// # Safety
///
/// `h` must be an initialized obstack; `format` must match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn obstack_vprintf(
    h: *mut obstack,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vprintf_mode(h, format, ap, false) }
}

/// Formats onto the growing object of `h` (`obstack_printf`).
///
/// # Safety
///
/// `h` must be an initialized obstack; `format` must match the arguments.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn obstack_printf(h: *mut obstack, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vprintf_mode(h, format, ap, false) }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn chunk_alloc(size: c_long) -> *mut c_void {
        crate::malloc::malloc(size as usize)
    }

    unsafe extern "C" fn chunk_free(p: *mut c_void) {
        // SAFETY: `p` came from `chunk_alloc`.
        unsafe { crate::malloc::free(p) }
    }

    #[test]
    fn grows_objects_across_chunks_and_frees() {
        // SAFETY: zeroed is a valid starting state for `_obstack_begin`.
        let mut h: obstack = unsafe { core::mem::zeroed() };
        // SAFETY: `h` is writable; the chunk functions use malloc/free.
        unsafe {
            assert_eq!(
                _obstack_begin(&mut h, 0, 0, Some(chunk_alloc), Some(chunk_free)),
                1
            );
            assert_eq!(h.chunk_size, 4064);
            assert_eq!(h.object_base.addr() % 16, 0);
            let first = h.object_base;
            let mut sink = ObstackSink {
                h: &mut h,
                total: 0,
            };
            sink.write_bytes(&[b'x'; 10_000]);
            assert_eq!(sink.written(), 10_000);
            assert_eq!(h.next_free.addr() - h.object_base.addr(), 10_000);
            assert_ne!(h.object_base, first);
            assert_eq!((*h.object_base.add(9_999)).to_ne_bytes()[0], b'x');
            assert_eq!(_obstack_allocated_p(&mut h, h.object_base.add(1).cast()), 1);
            assert!(_obstack_memory_used(&mut h) >= 10_000);
            obstack_free(&mut h, null_mut());
        }
    }
}
