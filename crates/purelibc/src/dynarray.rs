//! Dynamic array runtime (`malloc/dynarray_*.c`).
//!
//! glibc exports these as `GLIBC_PRIVATE` helpers for its `dynarray-skeleton.c`
//! template, which glibc's own support library and test programs instantiate. The
//! C declarations live in glibc's internal `<malloc/dynarray.h>`; this module
//! provides the matching ABI.

use core::ffi::c_void;
use core::ptr;

use crate::errno::{ENOMEM, set_errno};
use crate::interpose::{free, malloc, realloc};
use crate::types::size_t;

/// `struct dynarray_header`: the type-independent part of a dynamic array.
#[repr(C)]
pub struct dynarray_header {
    /// Number of elements in use.
    pub used: size_t,
    /// Number of elements the allocation can hold (`size_t::MAX` marks an error).
    pub allocated: size_t,
    /// Element storage: either the caller's scratch area or a heap block.
    pub array: *mut c_void,
}

/// `struct dynarray_finalize_result`: heap array handed back by finalization.
#[repr(C)]
pub struct dynarray_finalize_result {
    /// Exactly-sized heap array (null for an empty list).
    pub array: *mut c_void,
    /// Number of elements.
    pub length: size_t,
}

/// Replaces `list.array` by a heap block of `new_size` bytes, preserving the
/// `list.used` elements of `element_size` bytes already stored.
///
/// # Safety
///
/// `list` must describe a valid array whose first `used * element_size` bytes are
/// readable; `scratch` is the (non-heap) scratch area the array may still live in.
unsafe fn grow_array(
    list: &mut dynarray_header,
    scratch: *mut c_void,
    new_size: size_t,
    element_size: size_t,
) -> bool {
    let new_array = if list.array == scratch {
        // The previous array was not heap-allocated.
        // SAFETY: plain allocation; checked for failure below.
        let p = unsafe { malloc(new_size) };
        if !p.is_null() && !list.array.is_null() {
            // SAFETY: the old array holds `used * element_size` bytes (caller
            // contract) and `p` holds at least as many (`new_size` is larger).
            unsafe {
                ptr::copy_nonoverlapping(
                    list.array.cast::<u8>(),
                    p.cast::<u8>(),
                    list.used * element_size,
                );
            }
        }
        p
    } else {
        // SAFETY: `list.array` is null or a heap block from this allocator.
        unsafe { realloc(list.array, new_size) }
    };
    if new_array.is_null() {
        return false;
    }
    list.array = new_array;
    true
}

/// Enlarges the array to make room for one more element.
///
/// # Safety
///
/// `list` must point to a valid, initialised dynamic array header.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dynarray_emplace_enlarge(
    list: *mut dynarray_header,
    scratch: *mut c_void,
    element_size: size_t,
) -> bool {
    // SAFETY: `list` is valid per the caller contract.
    let list = unsafe { &mut *list };
    let new_allocated = if list.allocated == 0 {
        // No scratch buffer provided: choose a reasonable default size.
        if element_size < 4 {
            16
        } else if element_size < 8 {
            8
        } else {
            4
        }
    } else {
        // Exponential growth policy.
        let grown = list
            .allocated
            .wrapping_add(list.allocated / 2)
            .wrapping_add(1);
        if grown <= list.allocated {
            set_errno(ENOMEM);
            return false;
        }
        grown
    };
    let Some(new_size) = new_allocated.checked_mul(element_size) else {
        return false;
    };
    // SAFETY: `list` and `scratch` satisfy `grow_array`'s contract.
    if !unsafe { grow_array(list, scratch, new_size, element_size) } {
        return false;
    }
    list.allocated = new_allocated;
    true
}

/// Resizes the array to exactly `size` elements.
///
/// # Safety
///
/// `list` must point to a valid, initialised dynamic array header.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dynarray_resize(
    list: *mut dynarray_header,
    size: size_t,
    scratch: *mut c_void,
    element_size: size_t,
) -> bool {
    // SAFETY: `list` is valid per the caller contract.
    let list = unsafe { &mut *list };
    // The existing allocation provides sufficient room.
    if size <= list.allocated {
        list.used = size;
        return true;
    }
    // The caller supplies the final size, so there is no over-allocation.
    let Some(new_size) = size.checked_mul(element_size) else {
        set_errno(ENOMEM);
        return false;
    };
    // SAFETY: `list` and `scratch` satisfy `grow_array`'s contract.
    if !unsafe { grow_array(list, scratch, new_size, element_size) } {
        return false;
    }
    list.allocated = size;
    list.used = size;
    true
}

/// Resizes the array to `size` elements and zeroes the newly added part.
///
/// # Safety
///
/// `list` must point to a valid, initialised dynamic array header.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dynarray_resize_clear(
    list: *mut dynarray_header,
    size: size_t,
    scratch: *mut c_void,
    element_size: size_t,
) -> bool {
    // SAFETY: `list` is valid per the caller contract.
    let old_size = unsafe { (*list).used };
    // SAFETY: forwarded with the caller's contract.
    if !unsafe { __libc_dynarray_resize(list, size, scratch, element_size) } {
        return false;
    }
    // SAFETY: the resize succeeded, so `array` holds `size * element_size` bytes
    // and that product did not overflow; `old_size` is the previous element
    // count, so the cleared range stays inside the allocation. If the array
    // shrank nothing is cleared (`size - old_size` wraps only when growing).
    unsafe {
        let array = (*list).array.cast::<u8>();
        if size > old_size {
            ptr::write_bytes(
                array.add(old_size * element_size),
                0,
                (size - old_size) * element_size,
            );
        }
    }
    true
}

/// Copies the array to an exactly-sized heap allocation.
///
/// # Safety
///
/// `list` and `result` must be valid; `result` is written on success only.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dynarray_finalize(
    list: *mut dynarray_header,
    scratch: *mut c_void,
    element_size: size_t,
    result: *mut dynarray_finalize_result,
) -> bool {
    // SAFETY: `list` is valid per the caller contract.
    let list = unsafe { &mut *list };
    if list.allocated == size_t::MAX {
        // The caller reports the deferred error.
        return false;
    }
    let used = list.used;
    if used == 0 {
        // An empty list may still be backed by a heap array.
        if list.array != scratch {
            // SAFETY: a non-scratch array is a heap block (or null).
            unsafe { free(list.array) };
        }
        // SAFETY: `result` is valid per the caller contract.
        unsafe {
            *result = dynarray_finalize_result {
                array: ptr::null_mut(),
                length: 0,
            };
        }
        return true;
    }
    let Some(allocation_size) = used.checked_mul(element_size) else {
        return false;
    };
    // SAFETY: plain allocation; checked for failure below.
    let heap_array = unsafe { malloc(allocation_size) };
    if heap_array.is_null() {
        // The caller performs the freeing.
        return false;
    }
    // SAFETY: the list holds `allocation_size` readable bytes; `heap_array`
    // holds the same amount; the blocks are distinct.
    unsafe {
        if !list.array.is_null() {
            ptr::copy_nonoverlapping(
                list.array.cast::<u8>(),
                heap_array.cast::<u8>(),
                allocation_size,
            );
        }
        if list.array != scratch {
            free(list.array);
        }
        *result = dynarray_finalize_result {
            array: heap_array,
            length: used,
        };
    }
    true
}

/// Writes `value` in decimal to `out`, returning the number of bytes used.
fn format_decimal(mut value: size_t, out: &mut [u8; 20]) -> usize {
    let mut tmp = [0u8; 20];
    let mut n = 0;
    loop {
        tmp[n] = b'0' + (value % 10) as u8;
        n += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    n
}

/// Reports an out-of-range index and terminates the process.
///
/// # Safety
///
/// Always safe to call; marked `unsafe` only to match the exported C ABI shape.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dynarray_at_failure(size: size_t, index: size_t) -> ! {
    let mut msg = [0u8; 160];
    let mut len = 0usize;
    let mut push = |bytes: &[u8]| {
        let take = bytes.len().min(msg.len() - len);
        msg[len..len + take].copy_from_slice(&bytes[..take]);
        len += take;
    };
    let mut digits = [0u8; 20];
    push(b"Fatal glibc error: array index ");
    let n = format_decimal(index, &mut digits);
    push(&digits[..n]);
    push(b" not less than array length ");
    let n = format_decimal(size, &mut digits);
    push(&digits[..n]);
    push(b"\n");
    // SAFETY: `msg[..len]` is initialised; fd 2 is stderr.
    let _ = unsafe { crate::unistd::write(2, msg.as_ptr().cast(), len) };
    crate::stdlib::abort()
}
