//! One-time lazy allocation (`misc/allocate_once.c`).
//!
//! glibc's `GLIBC_PRIVATE` `__libc_allocate_once_slow` backs the inline
//! `allocate_once` helper of its internal `<allocate_once.h>`, which glibc's support
//! library and test programs use for lazily created, process-wide objects.

use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::interpose::free;

/// Allocation callback: returns the new object or null.
pub type AllocateFn = unsafe extern "C" fn(closure: *mut c_void) -> *mut c_void;
/// Deallocation callback for an object that lost the publication race.
pub type DeallocateFn = unsafe extern "C" fn(closure: *mut c_void, ptr: *mut c_void);

/// Slow path of `allocate_once`: creates the object with `allocate(closure)` and
/// publishes it in `*place` with a release store. If another thread published first,
/// the new object is released (`deallocate`, or `free` when null) and the winner is
/// returned. Returns null when `allocate` fails.
///
/// # Safety
///
/// `place` must point to a pointer-sized slot that is only accessed atomically and
/// starts out null; `allocate`/`deallocate` must be safe to call with `closure`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_allocate_once_slow(
    place: *mut *mut c_void,
    allocate: AllocateFn,
    deallocate: Option<DeallocateFn>,
    closure: *mut c_void,
) -> *mut c_void {
    // SAFETY: the caller guarantees `allocate(closure)` is callable.
    let result = unsafe { allocate(closure) };
    if result.is_null() {
        return null_mut();
    }
    // SAFETY: `place` is a valid, aligned pointer slot used only atomically.
    let slot = unsafe { AtomicPtr::from_ptr(place) };
    match slot.compare_exchange(null_mut(), result, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => result,
        Err(other) => {
            // Lost the race: undo our allocation and use the published object.
            // SAFETY: `result` is ours and unpublished; callbacks per caller contract.
            unsafe {
                match deallocate {
                    Some(dealloc) => dealloc(closure, result),
                    None => free(result),
                }
            }
            other
        }
    }
}
