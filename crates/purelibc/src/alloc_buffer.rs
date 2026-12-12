//! Fixed-size allocation buffers (`<alloc_buffer.h>`).
//!
//! Carves sub-allocations from a caller-owned region (NSS result buffers) or
//! from a single `malloc` slab. Matches glibc's `__libc_alloc_buffer_*` ABI.

use core::ffi::c_void;
use core::ptr;

use crate::fortify::libc_fatal;
use crate::string::strlen;
use purelibc_alloc::{free, malloc};
use purelibc_core::types::{c_char, size_t};

/// Marks a buffer as failed (`__ALLOC_BUFFER_INVALID_POINTER`).
const INVALID: usize = 0;

/// `struct alloc_buffer`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AllocBuffer {
    /// Next byte available for allocation.
    pub current: usize,
    /// One past the last byte of the region.
    pub end: usize,
}

impl AllocBuffer {
    const fn failed() -> Self {
        Self {
            current: INVALID,
            end: INVALID,
        }
    }

    fn mark_failed(&mut self) {
        self.current = INVALID;
        self.end = INVALID;
    }
}

/// Terminate on an overflowed create (`__libc_alloc_buffer_create_failure`).
///
/// # Safety
///
/// Always aborts; pointer arguments are unused diagnostic context only.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_alloc_buffer_create_failure(
    _start: *mut c_void,
    _size: size_t,
) -> ! {
    libc_fatal(b"Fatal glibc error: invalid allocation buffer of size\n");
}

/// Heap-backed buffer (`__libc_alloc_buffer_allocate`).
///
/// # Safety
///
/// `pptr` must be writable. On success `*pptr` owns a `malloc` block of `size`
/// bytes that the caller must `free`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_alloc_buffer_allocate(
    size: size_t,
    pptr: *mut *mut c_void,
) -> AllocBuffer {
    // SAFETY: caller guarantees `pptr` is writable.
    unsafe {
        let p = malloc(size);
        *pptr = p;
        if p.is_null() {
            return AllocBuffer::failed();
        }
        let current = p as usize;
        let end = current.wrapping_add(size);
        if end < current {
            free(p);
            *pptr = ptr::null_mut();
            __libc_alloc_buffer_create_failure(ptr::null_mut(), size);
        }
        AllocBuffer { current, end }
    }
}

fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

/// Array carve (`__libc_alloc_buffer_alloc_array`).
///
/// # Safety
///
/// `buf` must be a live allocation buffer. `align` must be a power of two.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_alloc_buffer_alloc_array(
    buf: *mut AllocBuffer,
    element_size: size_t,
    align: size_t,
    count: size_t,
) -> *mut c_void {
    // SAFETY: caller owns `buf`.
    let b = unsafe { &mut *buf };
    let current = b.current;
    let aligned = align_up(current, align);
    let (size, overflow) = element_size.overflowing_mul(count);
    let new_current = aligned.wrapping_add(size);
    if !overflow && aligned >= current && new_current >= size && new_current <= b.end {
        b.current = new_current;
        aligned as *mut c_void
    } else {
        b.mark_failed();
        ptr::null_mut()
    }
}

/// Byte copy into the buffer (`__libc_alloc_buffer_copy_bytes`).
///
/// # Safety
///
/// `src` must point to at least `len` readable bytes when `len > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_alloc_buffer_copy_bytes(
    mut buf: AllocBuffer,
    src: *const c_void,
    len: size_t,
) -> AllocBuffer {
    let ptr = alloc_bytes(&mut buf, len);
    if !ptr.is_null() && len > 0 {
        // SAFETY: `src` has `len` readable bytes; `ptr` has `len` writable.
        unsafe {
            ptr::copy_nonoverlapping(src.cast::<u8>(), ptr.cast::<u8>(), len);
        }
    }
    buf
}

/// NUL-terminated string copy (`__libc_alloc_buffer_copy_string`).
///
/// # Safety
///
/// `src` must be a valid NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_alloc_buffer_copy_string(
    buf: AllocBuffer,
    src: *const c_char,
) -> AllocBuffer {
    // SAFETY: `src` is a C string per the caller contract.
    let len = unsafe { strlen(src) }.saturating_add(1);
    // SAFETY: `src`/`len` cover the string including the NUL terminator.
    unsafe { __libc_alloc_buffer_copy_bytes(buf, src.cast(), len) }
}

fn alloc_bytes(buf: &mut AllocBuffer, len: size_t) -> *mut c_void {
    let current = buf.current;
    let new_current = current.wrapping_add(len);
    if new_current >= current && new_current <= buf.end {
        buf.current = new_current;
        current as *mut c_void
    } else {
        buf.mark_failed();
        ptr::null_mut()
    }
}
