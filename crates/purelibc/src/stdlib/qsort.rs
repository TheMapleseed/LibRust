//! Sorting and binary search (`qsort`, `qsort_r`, `bsearch`), delegating core algorithms
//! to [`purelibc_core::qsort`].

use core::ffi::{c_int, c_void};
use core::ptr::null_mut;

use purelibc_core::qsort::{bsearch_bytes, sort_bytes};

use crate::ffi::{slice_from, slice_mut};
use crate::types::size_t;

/// Sorts an array of `nmemb` elements of size `size` using reentrant `compar`.
///
/// # Safety
///
/// `base` must point to `nmemb * size` valid writable bytes, and `compar` must define
/// a consistent total order.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn qsort_r(
    base: *mut c_void,
    nmemb: size_t,
    size: size_t,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void, *mut c_void) -> c_int>,
    arg: *mut c_void,
) {
    let Some(cmp) = compar else {
        return;
    };
    if nmemb < 2 || size == 0 {
        return;
    }
    let Some(total) = nmemb.checked_mul(size) else {
        return;
    };
    // SAFETY: `base` spans `nmemb * size` writable bytes per caller's contract.
    let Some(data) = (unsafe { slice_mut(base.cast::<u8>(), total) }) else {
        return;
    };
    sort_bytes(data, nmemb, size, &mut |a, b| {
        // SAFETY: `a` and `b` point to distinct elements inside `data`.
        unsafe { cmp(a.as_ptr().cast(), b.as_ptr().cast(), arg) }
    });
}

unsafe extern "C" fn qsort_trampoline(
    a: *const c_void,
    b: *const c_void,
    ctx: *mut c_void,
) -> c_int {
    // SAFETY: `ctx` holds the non-null function pointer passed to `qsort`.
    let cmp: unsafe extern "C" fn(*const c_void, *const c_void) -> c_int =
        unsafe { core::mem::transmute(ctx) };
    // SAFETY: forwarded to caller's comparator.
    unsafe { cmp(a, b) }
}

/// Sorts an array of `nmemb` elements of size `size` (`qsort(3)`).
///
/// # Safety
///
/// See [`qsort_r`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn qsort(
    base: *mut c_void,
    nmemb: size_t,
    size: size_t,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) {
    let Some(cmp) = compar else {
        return;
    };
    // SAFETY: passes `cmp` pointer via `ctx` to `qsort_trampoline`.
    unsafe {
        qsort_r(
            base,
            nmemb,
            size,
            Some(qsort_trampoline),
            cmp as *mut c_void,
        )
    };
}

/// Searches sorted array `base` of `nmemb` elements of `size` bytes for `key`.
///
/// # Safety
///
/// `key` must point to a valid element; `base` must point to `nmemb * size` readable
/// bytes sorted according to `compar`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bsearch(
    key: *const c_void,
    base: *const c_void,
    nmemb: size_t,
    size: size_t,
    compar: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
) -> *mut c_void {
    let Some(cmp) = compar else {
        return null_mut();
    };
    if nmemb == 0 || size == 0 {
        return null_mut();
    }
    let Some(total) = nmemb.checked_mul(size) else {
        return null_mut();
    };
    // SAFETY: `base` spans `nmemb * size` readable bytes per caller's contract.
    let Some(data) = (unsafe { slice_from(base.cast::<u8>(), total) }) else {
        return null_mut();
    };
    let hit = bsearch_bytes(data, nmemb, size, &mut |elem| {
        // SAFETY: `key` and `elem` are valid element pointers.
        unsafe { cmp(key, elem.as_ptr().cast()) }
    });
    match hit {
        // SAFETY: `idx < nmemb`, so `idx * size < total` within `base`.
        Some(idx) => unsafe { base.cast::<u8>().add(idx * size) }
            .cast_mut()
            .cast(),
        None => null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn cmp_i32(a: *const c_void, b: *const c_void) -> c_int {
        // SAFETY: pointers are valid `i32` elements.
        let (x, y) = unsafe { (*a.cast::<i32>(), *b.cast::<i32>()) };
        x.cmp(&y) as i32
    }

    #[test]
    fn qsort_and_bsearch_work_on_unsorted_array() {
        let mut arr = [879045i32, 394, 22, 343, 99405644, 343, 1, -5];
        // SAFETY: valid array and comparator.
        unsafe {
            qsort(
                arr.as_mut_ptr().cast(),
                arr.len(),
                core::mem::size_of::<i32>(),
                Some(cmp_i32),
            );
        }
        assert_eq!(arr, [-5, 1, 22, 343, 343, 394, 879045, 99405644]);
        let key = 394i32;
        // SAFETY: sorted array and valid key.
        let hit = unsafe {
            bsearch(
                (&raw const key).cast(),
                arr.as_ptr().cast(),
                arr.len(),
                core::mem::size_of::<i32>(),
                Some(cmp_i32),
            )
        };
        assert!(!hit.is_null());
        // SAFETY: `hit` points into `arr`.
        assert_eq!(unsafe { *hit.cast::<i32>() }, 394);
    }
}
