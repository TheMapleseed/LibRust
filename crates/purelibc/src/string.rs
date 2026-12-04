//! Memory and string operations (`<string.h>`).
//!
//! The byte loops use volatile accesses. LLVM otherwise recognises a plain copy or
//! fill loop and rewrites it as a call to `memcpy` or `memset`. Inside those
//! functions that call would be infinite recursion.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

/// Copies `n` bytes from `src` to `dest`. The regions must not overlap.
///
/// # Safety
///
/// `dest` must be valid for writes of `n` bytes, `src` must be valid for reads of
/// `n` bytes, and the two ranges must not overlap.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dest.cast::<u8>();
    let s = src.cast::<u8>();
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, and the caller guarantees both ranges are valid for `n` bytes.
        unsafe { ptr::write_volatile(d.add(i), ptr::read_volatile(s.add(i))) };
        i += 1;
    }
    dest
}

/// Copies `n` bytes from `src` to `dest`. The regions may overlap.
///
/// # Safety
///
/// `dest` must be valid for writes of `n` bytes and `src` must be valid for reads of
/// `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dest.cast::<u8>();
    let s = src.cast::<u8>();
    // `d - s` wraps to a large value unless `d` lies in `[s, s + n)`. In that one
    // case the regions overlap with `d` above `s`, so copy backwards.
    if (d as usize).wrapping_sub(s as usize) >= n {
        let mut i = 0;
        while i < n {
            // SAFETY: `i < n`, and the caller guarantees both ranges are valid.
            unsafe { ptr::write_volatile(d.add(i), ptr::read_volatile(s.add(i))) };
            i += 1;
        }
    } else {
        let mut i = n;
        while i > 0 {
            i -= 1;
            // SAFETY: `i < n`, and the caller guarantees both ranges are valid.
            unsafe { ptr::write_volatile(d.add(i), ptr::read_volatile(s.add(i))) };
        }
    }
    dest
}

/// Fills the first `n` bytes of `s` with the byte value `c`.
///
/// # Safety
///
/// `s` must be valid for writes of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memset(s: *mut c_void, c: c_int, n: usize) -> *mut c_void {
    let d = s.cast::<u8>();
    let byte = c as u8;
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, and the caller guarantees `s` is valid for `n` bytes.
        unsafe { ptr::write_volatile(d.add(i), byte) };
        i += 1;
    }
    s
}

/// Compares the first `n` bytes of `a` and `b` as unsigned characters. Returns a
/// negative, zero, or positive value.
///
/// # Safety
///
/// `a` and `b` must each be valid for reads of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    let pa = a.cast::<u8>();
    let pb = b.cast::<u8>();
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, and the caller guarantees both ranges are valid for `n` bytes.
        let (x, y) = unsafe { (ptr::read_volatile(pa.add(i)), ptr::read_volatile(pb.add(i))) };
        if x != y {
            return c_int::from(x) - c_int::from(y);
        }
        i += 1;
    }
    0
}

/// Compares the first `n` bytes of `a` and `b`, returning zero if they are equal.
///
/// The compiler emits calls to `bcmp` for slice equality. It is not part of the C
/// standard, but compiler-generated code depends on it.
///
/// # Safety
///
/// `a` and `b` must each be valid for reads of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int {
    // SAFETY: forwarded; the caller upholds the contract of `memcmp`.
    unsafe { memcmp(a, b, n) }
}

/// Finds the first occurrence of byte `c` in the first `n` bytes of `s`.
///
/// # Safety
///
/// `s` must be valid for reads of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memchr(s: *const c_void, c: c_int, n: usize) -> *mut c_void {
    let p = s.cast::<u8>();
    let target = c as u8;
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, and the caller guarantees `s` is valid for `n` bytes.
        if unsafe { ptr::read_volatile(p.add(i)) } == target {
            // SAFETY: `i < n`, so the result points inside the same valid range.
            return unsafe { p.add(i) }.cast_mut().cast();
        }
        i += 1;
    }
    ptr::null_mut()
}

/// Returns the length of the NUL-terminated string `s`, not counting the terminator.
///
/// # Safety
///
/// `s` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    let mut len = 0;
    // SAFETY: the caller guarantees a NUL terminator, which stops the scan in bounds.
    while unsafe { *s.add(len) } != 0 {
        len += 1;
    }
    len
}

/// Returns the length of `s`, but never scans past `maxlen` bytes.
///
/// # Safety
///
/// `s` must be readable up to the first NUL or `maxlen` bytes, whichever comes first.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strnlen(s: *const c_char, maxlen: usize) -> usize {
    let mut len = 0;
    while len < maxlen {
        // SAFETY: `len < maxlen`, and the caller guarantees the scan stops at a NUL
        // or within `maxlen` bytes.
        if unsafe { *s.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    len
}

/// Compares two NUL-terminated strings as unsigned characters.
///
/// # Safety
///
/// `a` and `b` must both point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcmp(a: *const c_char, b: *const c_char) -> c_int {
    // `c_char` is signed on x86_64 and unsigned on aarch64. Compare as `u8` on both.
    let (pa, pb) = (a.cast::<u8>(), b.cast::<u8>());
    let mut i = 0;
    loop {
        // SAFETY: both strings end at a NUL, which stops the loop in bounds.
        let (x, y) = unsafe { (*pa.add(i), *pb.add(i)) };
        if x != y {
            return c_int::from(x) - c_int::from(y);
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
}

/// Compares at most `n` bytes of two strings as unsigned characters.
///
/// # Safety
///
/// Both pointers must be readable up to the first NUL or `n` bytes, whichever is first.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strncmp(a: *const c_char, b: *const c_char, n: usize) -> c_int {
    // `c_char` is signed on x86_64 and unsigned on aarch64. Compare as `u8` on both.
    let (pa, pb) = (a.cast::<u8>(), b.cast::<u8>());
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, and the strings stop at a NUL within the caller's bounds.
        let (x, y) = unsafe { (*pa.add(i), *pb.add(i)) };
        if x != y {
            return c_int::from(x) - c_int::from(y);
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memcpy_copies_exactly_n_bytes() {
        let src = *b"abcdefgh";
        let mut dst = [0xEEu8; 10];
        // SAFETY: both buffers are valid for 8 bytes and do not overlap.
        unsafe { memcpy(dst.as_mut_ptr().cast(), src.as_ptr().cast(), 8) };
        assert_eq!(&dst, b"abcdefgh\xEE\xEE");
    }

    #[test]
    fn memmove_handles_overlap_in_both_directions() {
        let mut forward = *b"0123456789";
        // SAFETY: the same buffer is valid for the whole range; overlap is the point.
        unsafe {
            memmove(
                forward.as_mut_ptr().add(2).cast(),
                forward.as_ptr().cast(),
                6,
            )
        };
        assert_eq!(&forward, b"0101234589");

        let mut backward = *b"0123456789";
        // SAFETY: as above.
        unsafe {
            memmove(
                backward.as_mut_ptr().cast(),
                backward.as_ptr().add(2).cast(),
                6,
            )
        };
        assert_eq!(&backward, b"2345676789");
    }

    #[test]
    fn memset_and_memcmp_behave_like_libc() {
        let mut buf = [0u8; 16];
        // SAFETY: `buf` is valid for its full length.
        unsafe { memset(buf.as_mut_ptr().cast(), 0x7f, 8) };
        assert_eq!(
            &buf[..9],
            &[0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0]
        );

        let a = [1u8, 2, 3];
        let b = [1u8, 2, 4];
        // SAFETY: both arrays are valid for 3 bytes.
        unsafe {
            assert!(memcmp(a.as_ptr().cast(), b.as_ptr().cast(), 3) < 0);
            assert!(memcmp(b.as_ptr().cast(), a.as_ptr().cast(), 3) > 0);
            assert_eq!(memcmp(a.as_ptr().cast(), b.as_ptr().cast(), 2), 0);
        }
    }

    #[test]
    fn memchr_finds_first_match_or_null() {
        let hay = *b"hello";
        // SAFETY: `hay` is valid for 5 bytes.
        let hit = unsafe { memchr(hay.as_ptr().cast(), b'l' as c_int, 5) };
        assert_eq!(hit.cast::<u8>(), hay.as_ptr().wrapping_add(2).cast_mut());
        // SAFETY: as above.
        let miss = unsafe { memchr(hay.as_ptr().cast(), b'z' as c_int, 5) };
        assert!(miss.is_null());
    }

    #[test]
    fn string_functions_stop_at_nul() {
        let s = b"purelibc\0";
        let t = b"purelibd\0";
        // SAFETY: both are NUL-terminated.
        unsafe {
            assert_eq!(strlen(s.as_ptr().cast()), 8);
            assert_eq!(strnlen(s.as_ptr().cast(), 3), 3);
            assert_eq!(strnlen(s.as_ptr().cast(), 100), 8);
            assert!(strcmp(s.as_ptr().cast(), t.as_ptr().cast()) < 0);
            assert_eq!(strcmp(s.as_ptr().cast(), s.as_ptr().cast()), 0);
            assert_eq!(strncmp(s.as_ptr().cast(), t.as_ptr().cast(), 7), 0);
            assert!(strncmp(s.as_ptr().cast(), t.as_ptr().cast(), 8) < 0);
        }
    }
}
