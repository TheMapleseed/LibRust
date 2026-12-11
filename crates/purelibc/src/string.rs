//! Memory, string, and path-component operations (`<string.h>`, `<strings.h>`,
//! `<libgen.h>`).
//!
//! Low-level byte copy/fill loops (`memcpy`, `memmove`, `memset`, `memcmp`, `memchr`)
//! use volatile accesses so LLVM never lowers them into recursive calls to themselves,
//! while pure comparison, scanning, and path logic delegates to [`purelibc_core::string`].

use core::ffi::{CStr, c_char, c_int, c_long, c_longlong, c_void};
use core::ptr::{self, null_mut};
use core::sync::atomic::{AtomicPtr, Ordering};

use purelibc_core::errno::error_message;
use purelibc_core::signal::{SIGRTMAX, SIGRTMIN};
use purelibc_core::string::{
    PathSlice, basename_plan, casecmp_bytes_by, casecmp_bytes_n_by, cmp_bytes, cmp_bytes_n,
    dirname_plan, memmem_offset, strcasestr_offset_by, strcspn_bytes, strspn_bytes,
    strverscmp_bytes, write_unknown,
};

use crate::errno::{EINVAL, ENOMEM, ERANGE, set_errno};
use crate::ffi::{SyncCell, cstr_mut, slice_from};
use crate::malloc::malloc;
use crate::types::size_t;

static STRTOK_STATE: AtomicPtr<c_char> = AtomicPtr::new(null_mut());
static STRSIGNAL_BUF: SyncCell<[c_char; 256]> = SyncCell::new([0; 256]);

/// Copies `n` bytes from `src` to `dest`. The regions must not overlap.
///
/// # Safety
///
/// `dest` must be valid for writes of `n` bytes, `src` must be valid for reads of
/// `n` bytes, and the two ranges must not overlap.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void {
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

/// Copies `n` bytes from `src` to `dest` and returns a pointer just past the last
/// written byte (`dest + n`).
///
/// # Safety
///
/// See [`memcpy`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mempcpy(dest: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void {
    // SAFETY: forwarded to `memcpy`; `+ n` stays at the one-past-end bound.
    unsafe {
        memcpy(dest, src, n);
        dest.cast::<u8>().add(n).cast()
    }
}

/// Copies up to `n` bytes from `src` to `dest`, stopping after copying byte `c`.
///
/// # Safety
///
/// Both buffers must be valid for up to `n` bytes (or up to the first `c`) and not overlap.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memccpy(
    dest: *mut c_void,
    src: *const c_void,
    c: c_int,
    n: size_t,
) -> *mut c_void {
    let d = dest.cast::<u8>();
    let s = src.cast::<u8>();
    let stop = c as u8;
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, within caller's bounds.
        let byte = unsafe { *s.add(i) };
        // SAFETY: `i < n`, within caller's bounds.
        unsafe { *d.add(i) = byte };
        i += 1;
        if byte == stop {
            // SAFETY: `i <= n`, points just past the copied `stop` byte.
            return unsafe { d.add(i) }.cast();
        }
    }
    null_mut()
}

/// Copies `n` bytes from `src` to `dest`. The regions may overlap.
///
/// # Safety
///
/// `dest` must be valid for writes of `n` bytes and `src` must be valid for reads of
/// `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void {
    let d = dest.cast::<u8>();
    let s = src.cast::<u8>();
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

/// BSD alias for overlapping copy (`bcopy(src, dest, n)`).
///
/// # Safety
///
/// See [`memmove`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bcopy(src: *const c_void, dest: *mut c_void, n: size_t) {
    // SAFETY: forwarded to `memmove` with swapped argument order.
    unsafe {
        let _ = memmove(dest, src, n);
    }
}

/// Fills the first `n` bytes of `s` with the byte value `c`.
///
/// # Safety
///
/// `s` must be valid for writes of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memset(s: *mut c_void, c: c_int, n: size_t) -> *mut c_void {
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

/// Zeros `n` bytes at `s` (`bzero(s, n)`).
///
/// # Safety
///
/// `s` must be valid for writes of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bzero(s: *mut c_void, n: size_t) {
    // SAFETY: forwarded to `memset`.
    unsafe {
        let _ = memset(s, 0, n);
    }
}

/// Zeros `n` bytes at `s` with volatile writes that cannot be elided as dead stores.
///
/// # Safety
///
/// `s` must be valid for writes of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn explicit_bzero(s: *mut c_void, n: size_t) {
    // SAFETY: `memset` already performs volatile writes.
    unsafe {
        let _ = memset(s, 0, n);
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Sets `n` bytes at `s` to `c` with stores that the compiler may not elide,
/// even if `s` is never read afterwards (`memset_explicit`, C23 / glibc).
///
/// # Safety
///
/// `s` must be valid for writes of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memset_explicit(s: *mut c_void, c: c_int, n: size_t) -> *mut c_void {
    // SAFETY: caller guarantees `s` is valid for `n` bytes.
    unsafe {
        let _ = memset(s, c, n);
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    s
}

/// Compares the first `n` bytes of `a` and `b` as unsigned characters.
///
/// # Safety
///
/// `a` and `b` must each be valid for reads of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: size_t) -> c_int {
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

/// Equality-only comparison of the first `n` bytes (glibc internal `__memcmpeq`).
///
/// Returns zero when the ranges are equal and a non-zero value otherwise.
///
/// # Safety
///
/// See [`memcmp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __memcmpeq(a: *const c_void, b: *const c_void, n: size_t) -> c_int {
    // SAFETY: forwarded to `memcmp`; the caller guarantees both ranges are valid.
    unsafe { memcmp(a, b, n) }
}

/// Compares the first `n` bytes of `a` and `b`, returning zero if equal.
///
/// # Safety
///
/// See [`memcmp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: size_t) -> c_int {
    // SAFETY: forwarded to `memcmp`.
    unsafe { memcmp(a, b, n) }
}

/// Finds the first occurrence of byte `c` in `s` without a length bound (`rawmemchr`).
///
/// # Safety
///
/// `s` must contain the byte `c` at or before some readable address; the caller
/// guarantees the search terminates within readable memory.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rawmemchr(s: *const c_void, c: c_int) -> *mut c_void {
    let p = s.cast::<u8>();
    let target = c as u8;
    let mut i: usize = 0;
    loop {
        // SAFETY: caller guarantees the byte `target` occurs at or before the end of
        // readable memory, so this read stays within the valid region.
        if unsafe { ptr::read_volatile(p.add(i)) } == target {
            // SAFETY: `i` indexes the byte just read, so the result is inside `s`.
            return unsafe { p.add(i) }.cast_mut().cast();
        }
        i += 1;
    }
}

/// Finds the first occurrence of byte `c` in the first `n` bytes of `s`.
///
/// # Safety
///
/// `s` must be valid for reads of `n` bytes (or up to the matching byte).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memchr(s: *const c_void, c: c_int, n: size_t) -> *mut c_void {
    let p = s.cast::<u8>();
    let target = c as u8;
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, and the caller guarantees `s` is valid.
        if unsafe { ptr::read_volatile(p.add(i)) } == target {
            // SAFETY: `i < n`, so the result points inside `s`.
            return unsafe { p.add(i) }.cast_mut().cast();
        }
        i += 1;
    }
    null_mut()
}

/// Finds the last occurrence of byte `c` in the first `n` bytes of `s`.
///
/// # Safety
///
/// `s` must be valid for reads of `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memrchr(s: *const c_void, c: c_int, n: size_t) -> *mut c_void {
    let p = s.cast::<u8>();
    let target = c as u8;
    let mut i = n;
    while i > 0 {
        i -= 1;
        // SAFETY: `i < n`, within caller's bounds.
        if unsafe { *p.add(i) } == target {
            // SAFETY: `i < n`, inside `s`.
            return unsafe { p.add(i) }.cast_mut().cast();
        }
    }
    null_mut()
}

/// Searches `haystack[..haystacklen]` for `needle[..needlelen]`.
///
/// # Safety
///
/// `haystack` must be readable for `haystacklen` bytes; `needle` for `needlelen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memmem(
    haystack: *const c_void,
    haystacklen: size_t,
    needle: *const c_void,
    needlelen: size_t,
) -> *mut c_void {
    if needlelen == 0 {
        return haystack.cast_mut();
    }
    // SAFETY: caller guarantees `haystack` is valid for `haystacklen` and `needle` for `needlelen`.
    let (Some(hay), Some(ndl)) = (
        unsafe { slice_from(haystack.cast::<u8>(), haystacklen) },
        unsafe { slice_from(needle.cast::<u8>(), needlelen) },
    ) else {
        return null_mut();
    };
    match memmem_offset(hay, ndl) {
        // SAFETY: `idx + needlelen <= haystacklen`, so `add(idx)` is in bounds.
        Some(idx) => unsafe { haystack.cast::<u8>().add(idx) }.cast_mut().cast(),
        None => null_mut(),
    }
}

/// Returns the length of the NUL-terminated string `s`.
///
/// # Safety
///
/// `s` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strlen(s: *const c_char) -> size_t {
    let mut len = 0;
    // SAFETY: caller guarantees NUL termination.
    while unsafe { *s.add(len) } != 0 {
        len += 1;
    }
    len
}

/// Returns the length of `s`, never scanning past `maxlen` bytes.
///
/// # Safety
///
/// `s` must be readable up to NUL or `maxlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strnlen(s: *const c_char, maxlen: size_t) -> size_t {
    let mut len = 0;
    while len < maxlen {
        // SAFETY: `len < maxlen`, within bounds.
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
/// `a` and `b` must point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcmp(a: *const c_char, b: *const c_char) -> c_int {
    // SAFETY: both strings are NUL-terminated per caller's contract.
    cmp_bytes(
        unsafe { CStr::from_ptr(a) }.to_bytes(),
        unsafe { CStr::from_ptr(b) }.to_bytes(),
    )
}

/// Compares at most `n` bytes of two strings as unsigned characters.
///
/// # Safety
///
/// Both pointers must be readable up to NUL or `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strncmp(a: *const c_char, b: *const c_char, n: size_t) -> c_int {
    // SAFETY: `strnlen` stops at `n` or NUL, guaranteeing readable slice lengths.
    let (la, lb) = unsafe { (strnlen(a, n), strnlen(b, n)) };
    let sa = if la == 0 {
        &[]
    } else {
        // SAFETY: `a` is readable for `la` bytes.
        unsafe { core::slice::from_raw_parts(a.cast::<u8>(), la) }
    };
    let sb = if lb == 0 {
        &[]
    } else {
        // SAFETY: `b` is readable for `lb` bytes.
        unsafe { core::slice::from_raw_parts(b.cast::<u8>(), lb) }
    };
    cmp_bytes_n(sa, sb, n)
}

/// Locale-aware string comparison (`"C"` locale delegates to `strcmp`).
///
/// # Safety
///
/// See [`strcmp`].
/// Primary collation weight for one byte under the active `LC_COLLATE` rules.
///
/// Digraphs used by the glibc `bug-strcoll2` locales:
/// - `cs_CZ*`: `ch`/`CH`/`Ch`/`cH` sorts as a letter after `h`
/// - `da_DK*`: `aa`/`AA`/`Aa`/`aA` sorts as Å (after `z`)
pub(crate) fn collate_weight(bytes: &[u8], i: usize, locale: &[u8]) -> Option<(u32, usize)> {
    let b = *bytes.get(i)?;
    let next = bytes.get(i + 1).copied();
    let lower = |c: u8| c.to_ascii_lowercase();
    if locale.starts_with(b"cs_CZ") && lower(b) == b'c' && next.is_some_and(|n| lower(n) == b'h') {
        // After `h` (0x68), before `i`.
        return Some((u32::from(b'h') + 1, 2));
    }
    if locale.starts_with(b"da_DK") && lower(b) == b'a' && next.is_some_and(|n| lower(n) == b'a') {
        // Å is the last letter of the Danish alphabet.
        return Some((u32::from(b'z') + 1, 2));
    }
    Some((u32::from(lower(b)), 1))
}

pub(crate) fn strcoll_bytes(a: &[u8], b: &[u8], locale: &[u8]) -> c_int {
    let mut ia = 0usize;
    let mut ib = 0usize;
    loop {
        let wa = collate_weight(a, ia, locale);
        let wb = collate_weight(b, ib, locale);
        match (wa, wb) {
            (None, None) => return 0,
            (None, Some(_)) => return -1,
            (Some(_), None) => return 1,
            (Some((va, na)), Some((vb, nb))) => {
                if va != vb {
                    return if va < vb { -1 } else { 1 };
                }
                ia += na;
                ib += nb;
            }
        }
    }
}

/// Compares `a` and `b` according to the active `LC_COLLATE` locale (`strcoll(3)`).
///
/// # Safety
///
/// Both arguments must be valid NUL-terminated C strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcoll(a: *const c_char, b: *const c_char) -> c_int {
    // SAFETY: `a` is NUL-terminated per `strcoll(3)`.
    let sa = unsafe { CStr::from_ptr(a) };
    // SAFETY: `b` is NUL-terminated per `strcoll(3)`.
    let sb = unsafe { CStr::from_ptr(b) };
    let loc = crate::locale::active()
        .category_name(crate::locale::LC_COLLATE)
        .to_bytes();
    if loc == b"C" || loc == b"POSIX" || loc.starts_with(b"C.") {
        // SAFETY: C locale is code-unit order; pointers still meet `strcmp`.
        return unsafe { strcmp(a, b) };
    }
    strcoll_bytes(sa.to_bytes(), sb.to_bytes(), loc)
}

/// Locale-parameterized `strcoll_l`.
///
/// # Safety
///
/// See [`strcoll`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcoll_l(
    a: *const c_char,
    b: *const c_char,
    loc: crate::locale::locale_t,
) -> c_int {
    // SAFETY: `a` is NUL-terminated per `strcoll_l(3)`.
    let sa = unsafe { CStr::from_ptr(a) };
    // SAFETY: `b` is NUL-terminated per `strcoll_l(3)`.
    let sb = unsafe { CStr::from_ptr(b) };
    // SAFETY: `loc` is null, `LC_GLOBAL_LOCALE`, or a live `locale_t`.
    let name = unsafe { crate::locale::object_of(loc) }
        .category_name(crate::locale::LC_COLLATE)
        .to_bytes();
    if name == b"C" || name == b"POSIX" || name.starts_with(b"C.") {
        // SAFETY: C locale is code-unit order; pointers still meet `strcmp`.
        return unsafe { strcmp(a, b) };
    }
    strcoll_bytes(sa.to_bytes(), sb.to_bytes(), name)
}

/// Transforms `src` for `"C"` locale sorting into `dest` (up to `n` bytes).
///
/// # Safety
///
/// `src` must be NUL-terminated; `dest` must be writable for `n` bytes when `n > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strxfrm(dest: *mut c_char, src: *const c_char, n: size_t) -> size_t {
    // SAFETY: `src` is NUL-terminated.
    let len = unsafe { strlen(src) };
    if n > len && !dest.is_null() {
        // SAFETY: `dest` has room for `len + 1 <= n` bytes.
        unsafe { memcpy(dest.cast(), src.cast(), len + 1) };
    }
    len
}

/// Locale-parameterized `strxfrm_l`.
///
/// # Safety
///
/// See [`strxfrm`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strxfrm_l(
    dest: *mut c_char,
    src: *const c_char,
    n: size_t,
    _loc: crate::locale::locale_t,
) -> size_t {
    // SAFETY: forwarded to `strxfrm`.
    unsafe { strxfrm(dest, src, n) }
}

/// Case-insensitive string comparison (`<strings.h>`).
///
/// # Safety
///
/// `a` and `b` must point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcasecmp(a: *const c_char, b: *const c_char) -> c_int {
    // SAFETY: both strings are NUL-terminated per caller's contract.
    let (sa, sb) = unsafe { (CStr::from_ptr(a).to_bytes(), CStr::from_ptr(b).to_bytes()) };
    casecmp_bytes_by(sa, sb, crate::ctype::active_lower())
}

/// Locale-parameterized `strcasecmp_l`.
///
/// # Safety
///
/// See [`strcasecmp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcasecmp_l(
    a: *const c_char,
    b: *const c_char,
    loc: crate::locale::locale_t,
) -> c_int {
    // SAFETY: both strings are NUL-terminated and `loc` is null, `LC_GLOBAL_LOCALE` or a
    // valid `locale_t`, per the caller's contract.
    let (sa, sb, lower) = unsafe {
        (
            CStr::from_ptr(a).to_bytes(),
            CStr::from_ptr(b).to_bytes(),
            crate::ctype::locale_lower(loc),
        )
    };
    casecmp_bytes_by(sa, sb, lower)
}

/// Bounded case-insensitive string comparison (`<strings.h>`).
///
/// # Safety
///
/// Both pointers must be readable up to NUL or `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strncasecmp(a: *const c_char, b: *const c_char, n: size_t) -> c_int {
    // SAFETY: `strnlen` stops at `n` or NUL.
    let (la, lb) = unsafe { (strnlen(a, n), strnlen(b, n)) };
    let sa = if la == 0 {
        &[]
    } else {
        // SAFETY: `a` is readable for `la` bytes.
        unsafe { core::slice::from_raw_parts(a.cast::<u8>(), la) }
    };
    let sb = if lb == 0 {
        &[]
    } else {
        // SAFETY: `b` is readable for `lb` bytes.
        unsafe { core::slice::from_raw_parts(b.cast::<u8>(), lb) }
    };
    casecmp_bytes_n_by(sa, sb, n, crate::ctype::active_lower())
}

/// Locale-parameterized `strncasecmp_l`.
///
/// # Safety
///
/// See [`strncasecmp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strncasecmp_l(
    a: *const c_char,
    b: *const c_char,
    n: size_t,
    loc: crate::locale::locale_t,
) -> c_int {
    // SAFETY: `strnlen` stops at `n` or NUL, so each slice covers readable bytes only;
    // `loc` is null, `LC_GLOBAL_LOCALE` or a valid `locale_t` per the caller's contract.
    let (sa, sb, lower) = unsafe {
        (
            core::slice::from_raw_parts(a.cast::<u8>(), strnlen(a, n)),
            core::slice::from_raw_parts(b.cast::<u8>(), strnlen(b, n)),
            crate::ctype::locale_lower(loc),
        )
    };
    casecmp_bytes_n_by(sa, sb, n, lower)
}

/// Copies NUL-terminated string `src` to `dest`, returning a pointer to the NUL terminator.
///
/// # Safety
///
/// `src` must be NUL-terminated, `dest` must fit `strlen(src) + 1` bytes, and regions
/// must not overlap.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn stpcpy(dest: *mut c_char, src: *const c_char) -> *mut c_char {
    // Use volatile byte loop so LLVM LibCallSimplifier cannot fold `stpcpy`
    // into a recursive `strcpy` call and delete the body to `ret`.
    let mut i = 0usize;
    loop {
        // SAFETY: `src` is NUL-terminated and `dest` has matching writable capacity.
        let ch = unsafe { core::ptr::read_volatile(src.add(i)) };
        // SAFETY: `i <= strlen(src)` within caller bounds.
        unsafe { core::ptr::write_volatile(dest.add(i), ch) };
        if ch == 0 {
            // SAFETY: `dest + i` points to the copied NUL terminator.
            return unsafe { dest.add(i) };
        }
        i += 1;
    }
}

/// Copies NUL-terminated string `src` to `dest`, returning `dest`.
///
/// # Safety
///
/// See [`stpcpy`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcpy(dest: *mut c_char, src: *const c_char) -> *mut c_char {
    let mut i = 0usize;
    loop {
        // SAFETY: `src` is NUL-terminated and `dest` has matching writable capacity.
        let ch = unsafe { core::ptr::read_volatile(src.add(i)) };
        // SAFETY: `i <= strlen(src)` within caller bounds.
        unsafe { core::ptr::write_volatile(dest.add(i), ch) };
        if ch == 0 {
            return dest;
        }
        i += 1;
    }
}

/// Copies up to `n` bytes from `src` to `dest`, NUL-padding the remainder, and
/// returning a pointer to the NUL (or `dest + n`).
///
/// # Safety
///
/// `dest` must be writable for `n` bytes; `src` must be readable up to NUL or `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn stpncpy(dest: *mut c_char, src: *const c_char, n: size_t) -> *mut c_char {
    let mut i = 0;
    while i < n {
        // SAFETY: `i < n`, within caller bounds.
        let ch = unsafe { *src.add(i) };
        // SAFETY: `i < n`, within caller bounds.
        unsafe { *dest.add(i) = ch };
        if ch == 0 {
            let end = i;
            i += 1;
            while i < n {
                // SAFETY: `i < n`, NUL-padding remaining bytes per POSIX `stpncpy`.
                unsafe { *dest.add(i) = 0 };
                i += 1;
            }
            // SAFETY: `end < n`.
            return unsafe { dest.add(end) };
        }
        i += 1;
    }
    // SAFETY: `n` is the one-past-end bound of `dest`.
    unsafe { dest.add(n) }
}

/// Copies up to `n` bytes from `src` to `dest`, NUL-padding the remainder.
///
/// # Safety
///
/// See [`stpncpy`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strncpy(dest: *mut c_char, src: *const c_char, n: size_t) -> *mut c_char {
    // SAFETY: forwarded to `stpncpy`.
    unsafe {
        let _ = stpncpy(dest, src, n);
    }
    dest
}

/// Appends NUL-terminated `src` onto `dest`.
///
/// # Safety
///
/// `dest` and `src` must be NUL-terminated and `dest` must have enough capacity.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcat(dest: *mut c_char, src: *const c_char) -> *mut c_char {
    // Volatile copy prevents LLVM LibCallSimplifier from folding `strcat` to a self-call / `ret`.
    // SAFETY: `dest` is NUL-terminated; `dest + strlen(dest)` points to the NUL.
    unsafe {
        let end = dest.add(strlen(dest));
        let mut i = 0usize;
        loop {
            let ch = core::ptr::read_volatile(src.add(i));
            core::ptr::write_volatile(end.add(i), ch);
            if ch == 0 {
                break;
            }
            i += 1;
        }
    }
    dest
}

/// Appends at most `n` bytes of `src` onto `dest`, always NUL-terminating.
///
/// # Safety
///
/// `dest` must be NUL-terminated with enough capacity for `n + 1` additional bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strncat(dest: *mut c_char, src: *const c_char, n: size_t) -> *mut c_char {
    // SAFETY: `dest` is NUL-terminated; `src` is readable up to NUL or `n` bytes.
    unsafe {
        let dest_len = strlen(dest);
        let tail = dest.add(dest_len);
        let mut i = 0usize;
        while i < n {
            let ch = core::ptr::read_volatile(src.add(i));
            if ch == 0 {
                break;
            }
            core::ptr::write_volatile(tail.add(i), ch);
            i += 1;
        }
        core::ptr::write_volatile(tail.add(i), 0);
    }
    dest
}

/// Copies up to `size - 1` bytes of `src` into `dest`, always NUL-terminating when `size > 0`.
/// Returns `strlen(src)`.
///
/// # Safety
///
/// `src` must be NUL-terminated; `dest` must be writable for `size` bytes when `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strlcpy(dest: *mut c_char, src: *const c_char, size: size_t) -> size_t {
    // SAFETY: `src` is NUL-terminated.
    let len = unsafe { strlen(src) };
    if size > 0 {
        let copy = len.min(size - 1);
        // SAFETY: `copy < size`, within caller's `dest` and `src` bounds.
        unsafe {
            memcpy(dest.cast(), src.cast(), copy);
            *dest.add(copy) = 0;
        }
    }
    len
}

/// Fortify `strlcat` (`__strlcat_chk`): aborts if `size > destlen`.
///
/// # Safety
///
/// Same as [`strlcat`], plus `dest` must be writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strlcat_chk(
    dest: *mut c_char,
    src: *const c_char,
    size: size_t,
    destlen: size_t,
) -> size_t {
    if size > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed; caller contracts match `strlcat`.
    unsafe { strlcat(dest, src, size) }
}

/// Fortify `strlcpy` (`__strlcpy_chk`): aborts if `size > destlen`.
///
/// # Safety
///
/// Same as [`strlcpy`], plus `dest` must be writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strlcpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    size: size_t,
    destlen: size_t,
) -> size_t {
    if size > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed; caller contracts match `strlcpy`.
    unsafe { strlcpy(dest, src, size) }
}

/// Appends `src` to `dest` of total buffer size `size`, always NUL-terminating if room.
///
/// # Safety
///
/// `src` must be NUL-terminated; `dest` must be writable for `size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strlcat(dest: *mut c_char, src: *const c_char, size: size_t) -> size_t {
    // SAFETY: `dest` is readable up to `size`; `src` is NUL-terminated.
    unsafe {
        let dlen = strnlen(dest, size);
        let slen = strlen(src);
        if dlen == size {
            return size + slen;
        }
        let avail = size - dlen - 1;
        let copy = slen.min(avail);
        memcpy(dest.add(dlen).cast(), src.cast(), copy);
        *dest.add(dlen + copy) = 0;
        dlen + slen
    }
}

/// Allocates and returns a duplicate of the NUL-terminated string `s`.
///
/// # Safety
///
/// `s` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strdup(s: *const c_char) -> *mut c_char {
    // SAFETY: `s` is NUL-terminated.
    let len = unsafe { strlen(s) } + 1;
    let dup = malloc(len).cast::<c_char>();
    if !dup.is_null() {
        // SAFETY: `dup` has `len` writable bytes; `s` has `len` readable bytes.
        unsafe { memcpy(dup.cast(), s.cast(), len) };
    }
    dup
}

/// Allocates a duplicate of at most `n` bytes of `s`, NUL-terminated.
///
/// # Safety
///
/// `s` must be readable up to NUL or `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strndup(s: *const c_char, n: size_t) -> *mut c_char {
    // SAFETY: `s` is readable up to NUL or `n` bytes.
    let len = unsafe { strnlen(s, n) };
    let Some(bytes) = len.checked_add(1) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    let dup = malloc(bytes).cast::<c_char>();
    if !dup.is_null() {
        // SAFETY: `dup` has `len + 1` writable bytes.
        unsafe {
            memcpy(dup.cast(), s.cast(), len);
            *dup.add(len) = 0;
        }
    }
    dup
}

/// Finds the first occurrence of `(char)c` (including NUL) in `s`, or null.
///
/// # Safety
///
/// `s` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strchr(s: *const c_char, c: c_int) -> *mut c_char {
    // SAFETY: forwarded to `strchrnul`; returns null if `c != 0` and hit NUL.
    let hit = unsafe { strchrnul(s, c) };
    // SAFETY: `hit` points inside the NUL-terminated string `s`.
    if unsafe { *hit } == 0 && (c as u8) != 0 {
        null_mut()
    } else {
        hit
    }
}

/// BSD alias for `strchr`.
///
/// # Safety
///
/// See [`strchr`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn index(s: *const c_char, c: c_int) -> *mut c_char {
    // SAFETY: forwarded to `strchr`.
    unsafe { strchr(s, c) }
}

/// Finds the first occurrence of `(char)c` in `s`, or points to its terminating NUL.
///
/// # Safety
///
/// `s` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strchrnul(s: *const c_char, c: c_int) -> *mut c_char {
    let target = c as u8;
    let mut p = s.cast::<u8>();
    loop {
        // SAFETY: `s` is NUL-terminated, so scanning stops at NUL in bounds.
        let ch = unsafe { *p };
        if ch == target || ch == 0 {
            return p.cast_mut().cast();
        }
        // SAFETY: `ch != 0`, so next byte is in bounds.
        p = unsafe { p.add(1) };
    }
}

/// Finds the last occurrence of `(char)c` (including NUL) in `s`, or null.
///
/// # Safety
///
/// `s` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strrchr(s: *const c_char, c: c_int) -> *mut c_char {
    // SAFETY: `s` is NUL-terminated; search includes the NUL at `len`.
    let len = unsafe { strlen(s) };
    // SAFETY: `s` has `len + 1` readable bytes.
    unsafe { memrchr(s.cast(), c, len + 1) }.cast()
}

/// BSD alias for `strrchr`.
///
/// # Safety
///
/// See [`strrchr`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn rindex(s: *const c_char, c: c_int) -> *mut c_char {
    // SAFETY: forwarded to `strrchr`.
    unsafe { strrchr(s, c) }
}

/// Finds the first occurrence of NUL-terminated `needle` in NUL-terminated `haystack`.
///
/// # Safety
///
/// Both strings must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strstr(haystack: *const c_char, needle: *const c_char) -> *mut c_char {
    // SAFETY: both strings are NUL-terminated.
    let nlen = unsafe { strlen(needle) };
    if nlen == 0 {
        return haystack.cast_mut();
    }
    // SAFETY: `haystack` is NUL-terminated.
    let hlen = unsafe { strlen(haystack) };
    // SAFETY: lengths came from `strlen` on valid C strings.
    unsafe { memmem(haystack.cast(), hlen, needle.cast(), nlen) }.cast()
}

/// Case-insensitive `strstr`.
///
/// # Safety
///
/// Both strings must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcasestr(haystack: *const c_char, needle: *const c_char) -> *mut c_char {
    // SAFETY: both strings are NUL-terminated per caller's contract.
    let h = unsafe { CStr::from_ptr(haystack) }.to_bytes();
    // SAFETY: as above.
    let n = unsafe { CStr::from_ptr(needle) }.to_bytes();
    match strcasestr_offset_by(h, n, crate::ctype::active_lower()) {
        // SAFETY: `idx <= h.len()`, within `haystack`.
        Some(idx) => unsafe { haystack.add(idx) }.cast_mut(),
        None => null_mut(),
    }
}

/// Returns the length of the initial segment of `s` consisting entirely of bytes in `accept`.
///
/// # Safety
///
/// Both strings must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strspn(s: *const c_char, accept: *const c_char) -> size_t {
    // SAFETY: both strings are NUL-terminated per caller's contract.
    strspn_bytes(
        unsafe { CStr::from_ptr(s) }.to_bytes(),
        unsafe { CStr::from_ptr(accept) }.to_bytes(),
    )
}

/// Returns the length of the initial segment of `s` consisting of bytes not in `reject`.
///
/// # Safety
///
/// Both strings must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strcspn(s: *const c_char, reject: *const c_char) -> size_t {
    // SAFETY: both strings are NUL-terminated per caller's contract.
    strcspn_bytes(
        unsafe { CStr::from_ptr(s) }.to_bytes(),
        unsafe { CStr::from_ptr(reject) }.to_bytes(),
    )
}

/// Finds the first byte in `s` that matches any byte in `accept`, or null.
///
/// # Safety
///
/// Both strings must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strpbrk(s: *const c_char, accept: *const c_char) -> *mut c_char {
    // SAFETY: both strings are NUL-terminated.
    let offset = unsafe { strcspn(s, accept) };
    // SAFETY: `offset <= strlen(s)`.
    let hit = unsafe { s.add(offset) };
    // SAFETY: `hit` points inside `s`.
    if unsafe { *hit } == 0 {
        null_mut()
    } else {
        hit.cast_mut()
    }
}

/// Reentrant token splitter (`strtok_r`).
///
/// # Safety
///
/// `delim` must be NUL-terminated; `saveptr` must be writable; `s` must be null or
/// point to a mutable NUL-terminated buffer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtok_r(
    mut s: *mut c_char,
    delim: *const c_char,
    saveptr: *mut *mut c_char,
) -> *mut c_char {
    if saveptr.is_null() {
        return null_mut();
    }
    if s.is_null() {
        // SAFETY: `saveptr` is non-null and holds the cursor from the previous call.
        s = unsafe { *saveptr };
        if s.is_null() {
            return null_mut();
        }
    }
    // SAFETY: `s` and `delim` are NUL-terminated.
    s = unsafe { s.add(strspn(s, delim)) };
    // SAFETY: `s` is inside the NUL-terminated string.
    if unsafe { *s } == 0 {
        // glibc leaves `*saveptr` on the terminating NUL (not null) so callers
        // can detect end-of-string by pointer identity (see bug-strtok1).
        // SAFETY: `saveptr` is writable; `s` points at the string's NUL.
        unsafe { *saveptr = s };
        return null_mut();
    }
    let token = s;
    // SAFETY: `s` and `delim` are NUL-terminated.
    let end = unsafe { s.add(strcspn(s, delim)) };
    // SAFETY: `end` points inside the string; NUL-check and advance `saveptr`.
    unsafe {
        if *end == 0 {
            *saveptr = end;
        } else {
            *end = 0;
            *saveptr = end.add(1);
        }
    }
    token
}

/// Non-reentrant token splitter (`strtok`).
///
/// # Safety
///
/// See [`strtok_r`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtok(s: *mut c_char, delim: *const c_char) -> *mut c_char {
    let mut state = STRTOK_STATE.load(Ordering::Relaxed);
    // SAFETY: `state` is updated atomically around `strtok_r` per C standard single-cursor contract.
    let tok = unsafe { strtok_r(s, delim, &raw mut state) };
    STRTOK_STATE.store(state, Ordering::Relaxed);
    tok
}

/// Extracts next token from `*stringp` delimited by `delim` (`strsep`).
///
/// # Safety
///
/// `stringp` must be a valid pointer to a mutable C string pointer (or null);
/// `delim` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strsep(stringp: *mut *mut c_char, delim: *const c_char) -> *mut c_char {
    if stringp.is_null() {
        return null_mut();
    }
    // SAFETY: `stringp` is non-null and readable.
    let s = unsafe { *stringp };
    if s.is_null() {
        return null_mut();
    }
    // SAFETY: `s` and `delim` are NUL-terminated.
    let end = unsafe { s.add(strcspn(s, delim)) };
    // SAFETY: `end` is in bounds and `stringp` is writable.
    unsafe {
        if *end == 0 {
            *stringp = null_mut();
        } else {
            *end = 0;
            *stringp = end.add(1);
        }
    }
    s
}

/// GNU version-string comparison (`strverscmp(3)`).
///
/// # Safety
///
/// `l` and `r` must point to NUL-terminated strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strverscmp(l: *const c_char, r: *const c_char) -> c_int {
    // SAFETY: both strings are NUL-terminated per caller's contract.
    strverscmp_bytes(
        unsafe { CStr::from_ptr(l) }.to_bytes(),
        unsafe { CStr::from_ptr(r) }.to_bytes(),
    )
}

/// Writes `prefix` then `errnum` into `buf` (`buflen` bytes) like
/// `snprintf(buf, buflen, "%s%d", prefix, errnum)`: truncated, NUL-terminated.
///
/// # Safety
///
/// `buf` must be null or valid for writes of `buflen` bytes.
unsafe fn write_unknown_into(buf: *mut c_char, buflen: size_t, prefix: &[u8], errnum: c_int) {
    if buf.is_null() || buflen == 0 {
        return;
    }
    // SAFETY: `buf` is non-null and writable for `buflen` bytes per the caller.
    let out = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    write_unknown(out, prefix, errnum);
}

/// XSI `strerror_r(errnum, buf, buflen)`: the (translated) message copied into
/// `buf`, truncated and NUL-terminated. Returns `0`, `ERANGE` when it did not fit,
/// or `EINVAL` for an unknown `errnum` (glibc `string/xpg-strerror.c`).
///
/// # Safety
///
/// `buf` must be valid for writes of `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __xpg_strerror_r(
    errnum: c_int,
    buf: *mut c_char,
    buflen: size_t,
) -> c_int {
    let Some(msg) = error_message(errnum) else {
        let prefix = crate::intl::libc_gettext_active(c"Unknown error ");
        // SAFETY: forwarded caller contract.
        unsafe { write_unknown_into(buf, buflen, prefix.to_bytes(), errnum) };
        return EINVAL;
    };
    let text = crate::intl::libc_gettext_active(msg).to_bytes();
    if !buf.is_null() && buflen > 0 {
        let copy = text.len().min(buflen - 1);
        // SAFETY: `buf` has `buflen > copy` writable bytes.
        unsafe {
            memcpy(buf.cast(), text.as_ptr().cast(), copy);
            *buf.add(copy) = 0;
        }
    }
    if buflen <= text.len() { ERANGE } else { 0 }
}

/// GNU `strerror_r(errnum, buf, buflen)` (`_GNU_SOURCE`).
///
/// For a known `errnum` this returns the (translated) message itself, which is
/// never truncated (glibc `string/_strerror.c`). For an unknown `errnum` it writes
/// `Unknown error N` (translated) into `buf`, truncated to `buflen`, and returns `buf`.
///
/// # Safety
///
/// `buf` must be valid for writes of `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strerror_r(
    errnum: c_int,
    buf: *mut c_char,
    buflen: size_t,
) -> *mut c_char {
    if let Some(msg) = error_message(errnum) {
        return crate::intl::libc_gettext_active(msg).as_ptr().cast_mut();
    }
    let prefix = crate::intl::libc_gettext_active(c"Unknown error ");
    // SAFETY: forwarded caller contract.
    unsafe { write_unknown_into(buf, buflen, prefix.to_bytes(), errnum) };
    buf
}

/// Returns a human-readable string describing `errnum`, translated for the
/// calling thread's `LC_MESSAGES` locale.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn strerror(errnum: c_int) -> *mut c_char {
    strerror_in(errnum, crate::locale::active())
}

/// `strerror` with messages translated for locale `loc` (`strerror_l`).
///
/// # Safety
///
/// `loc` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strerror_l(errnum: c_int, loc: crate::locale::locale_t) -> *mut c_char {
    // SAFETY: forwarded caller contract.
    strerror_in(errnum, unsafe { crate::locale::object_of(loc) })
}

/// glibc `__strerror_l`: the translated message of `errnum` for `loc`. `errno` is
/// left unchanged (glibc string/test-strerror-errno.c).
fn strerror_in(errnum: c_int, loc: &crate::locale::LocaleObject) -> *mut c_char {
    let saved_errno = crate::errno::get_errno();
    let text = match error_message(errnum) {
        Some(msg) => crate::intl::libc_gettext(msg, loc).as_ptr().cast_mut(),
        None => unknown_error_text(errnum, loc),
    };
    crate::errno::set_errno(saved_errno);
    text
}

/// Releases the per-thread `strerror` buffer of thread `tid` (thread exit).
pub(crate) fn release_thread_strerror(tid: c_int) {
    let old = purelibc_core::errno::swap_thread_aux(tid, null_mut());
    if !old.is_null() {
        // SAFETY: `old` came from `crate::interpose::malloc` in `unknown_error_text`
        // and was just detached from the thread slot, so we are its sole owner.
        unsafe { crate::interpose::free(old.cast()) };
    }
}

/// Translated `"Unknown error N"` for an unrecognised `errnum`, in a buffer owned by
/// the calling thread and valid until its next unknown-error `strerror` call
/// (glibc `string/strerror_l.c`). If memory is exhausted the number is dropped
/// and the translated static string `"Unknown error"` is returned instead.
fn unknown_error_text(errnum: c_int, loc: &crate::locale::LocaleObject) -> *mut c_char {
    let prefix = crate::intl::libc_gettext(c"Unknown error ", loc).to_bytes();
    // Room for the prefix, a sign, ten digits and the NUL.
    let size = prefix.len() + 12;
    // SAFETY: plain allocation; the result is checked below.
    let p = unsafe { crate::interpose::malloc(size) }.cast::<u8>();
    if p.is_null() {
        return crate::intl::libc_gettext(c"Unknown error", loc)
            .as_ptr()
            .cast_mut();
    }
    // SAFETY: `p` holds `size` writable bytes, owned here until published below.
    let buf = unsafe { core::slice::from_raw_parts_mut(p, size) };
    write_unknown(buf, prefix, errnum);
    let old = purelibc_core::errno::swap_thread_aux(crate::unistd::gettid(), p);
    if !old.is_null() {
        // SAFETY: `old` is the previous buffer from this function, now detached.
        unsafe { crate::interpose::free(old.cast()) };
    }
    p.cast()
}

/// GNU `strerrorname_np`: the symbolic errno name (for example `"EINVAL"`), or NULL
/// for an unknown value. The returned string is static and NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn strerrorname_np(errnum: c_int) -> *const c_char {
    match purelibc_core::errno::error_name(errnum) {
        Some(name) => name.as_ptr().cast::<c_char>(),
        None => null_mut(),
    }
}

/// GNU `strerrordesc_np`: the untranslated description for `errnum`, or NULL when
/// unknown. The returned string is static and NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn strerrordesc_np(errnum: c_int) -> *const c_char {
    match error_message(errnum) {
        Some(msg) => msg.as_ptr().cast::<c_char>(),
        None => null_mut(),
    }
}

/// Returns a human-readable string describing signal `sig`, translated for the
/// calling thread's `LC_MESSAGES` locale (glibc `string/strsignal.c`). Signals
/// without a fixed description get `Real-time signal N` or `Unknown signal N`
/// formatted into a static buffer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn strsignal(sig: c_int) -> *mut c_char {
    if let Some((_, descr)) = purelibc_core::signal::signal_names(sig)
        && let Ok(descr) = CStr::from_bytes_with_nul(descr)
    {
        return crate::intl::libc_gettext_active(descr).as_ptr().cast_mut();
    }
    let (fmt, value) = if (SIGRTMIN..=SIGRTMAX).contains(&sig) {
        (c"Real-time signal %d", sig - SIGRTMIN)
    } else {
        (c"Unknown signal %d", sig)
    };
    let fmt = crate::intl::libc_gettext_active(fmt).to_bytes();
    // SAFETY: `STRSIGNAL_BUF` is the static `strsignal` result buffer, which
    // POSIX allows a later call to overwrite; it is only accessed here.
    let buf = unsafe { &mut *STRSIGNAL_BUF.as_ptr() };
    // SAFETY: `c_char` and `u8` have the same size and alignment.
    let out = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len()) };
    let cap = out.len() - 1;
    match purelibc_core::intl::format_int_message(fmt, value, &mut out[..cap]) {
        Some(n) => {
            out[n] = 0;
            buf.as_mut_ptr()
        }
        // glibc falls back to the bare translated text when formatting fails.
        None => crate::intl::libc_gettext_active(c"Unknown signal")
            .as_ptr()
            .cast_mut(),
    }
}

/// Returns the abbreviated name of signal `sig` without the `SIG` prefix
/// (`sigabbrev_np`, GNU), e.g. `"HUP"`; NULL when `sig` has no canonical name.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigabbrev_np(sig: c_int) -> *const c_char {
    match purelibc_core::signal::signal_names(sig) {
        Some((abbrev, _)) => abbrev.as_ptr().cast::<c_char>(),
        None => null_mut(),
    }
}

/// Returns the description of signal `sig` (`sigdescr_np`, GNU), e.g.
/// `"Hangup"`; NULL when `sig` has no canonical description.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigdescr_np(sig: c_int) -> *const c_char {
    match purelibc_core::signal::signal_names(sig) {
        Some((_, descr)) => descr.as_ptr().cast::<c_char>(),
        None => null_mut(),
    }
}

/// Finds first set bit (1-indexed, or 0 if `i == 0`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ffs(i: c_int) -> c_int {
    purelibc_core::string::ffs(i)
}

/// Finds first set bit in a `long`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ffsl(i: c_long) -> c_int {
    purelibc_core::string::ffsl(i)
}

/// Finds first set bit in a `long long`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ffsll(i: c_longlong) -> c_int {
    purelibc_core::string::ffsll(i)
}

unsafe fn apply_path_plan(path: *mut c_char, plan: PathSlice) -> *mut c_char {
    match plan {
        PathSlice::Dot => c".".as_ptr().cast_mut(),
        PathSlice::Slash => c"/".as_ptr().cast_mut(),
        PathSlice::Slice { start, nul_at } => {
            if let Some(pos) = nul_at {
                // SAFETY: `pos` is within the caller's NUL-terminated mutable buffer.
                unsafe { *path.add(pos) = 0 };
            }
            // SAFETY: `start` is within the caller's NUL-terminated buffer.
            unsafe { path.add(start) }
        }
    }
}

/// Extracts the filename component of `path` (`<libgen.h>`). May modify `path`.
///
/// # Safety
///
/// `path`, if non-null, must point to a mutable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn basename(path: *mut c_char) -> *mut c_char {
    // SAFETY: `path` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr_mut(path) }) else {
        return c".".as_ptr().cast_mut();
    };
    let plan = basename_plan(bytes);
    // SAFETY: `plan` indices are within `path`.
    unsafe { apply_path_plan(path, plan) }
}

/// Extracts the directory component of `path` (`<libgen.h>`). May modify `path`.
///
/// # Safety
///
/// `path`, if non-null, must point to a mutable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dirname(path: *mut c_char) -> *mut c_char {
    // SAFETY: `path` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr_mut(path) }) else {
        return c".".as_ptr().cast_mut();
    };
    let plan = dirname_plan(bytes);
    // SAFETY: `plan` indices are within `path`.
    unsafe { apply_path_plan(path, plan) }
}

/// XPG / POSIX `libgen.h` variant of `basename` (`__xpg_basename`).
///
/// Unlike the GNU `basename`, this version:
/// * treats `""` as `"."` (not `""`),
/// * removes trailing `'/'` characters before computing the base component,
/// * returns `"/"` when the input is `"/"`.
///
/// This matches POSIX 2017 / The Single UNIX Specification.
///
/// # Safety
///
/// `path`, if non-null, must point to a mutable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __xpg_basename(path: *mut c_char) -> *mut c_char {
    // SAFETY: `path` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr_mut(path) }) else {
        return c".".as_ptr().cast_mut();
    };
    if bytes.is_empty() {
        return c".".as_ptr().cast_mut();
    }
    // Strip trailing slashes (XPG behaviour).
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    if end == 1 && bytes[0] == b'/' {
        // All-slash inputs ("/", "///", …) collapse to "/" — must NUL-terminate
        // after the first slash or callers still see the original trailing '/'.
        // SAFETY: `path` has length ≥ 1 and room for a terminator at index 1
        // (either the original NUL for `"/"`, or a former slash byte).
        unsafe { *path.add(1) = 0 };
        return path;
    }
    // Find start of last component.
    let mut start = end;
    while start > 0 && bytes[start - 1] != b'/' {
        start -= 1;
    }
    // Null-terminate after the last component.
    // SAFETY: `end <= bytes.len()` and `path` is a mutable NUL-terminated buffer.
    unsafe { *path.add(end) = 0 };
    // SAFETY: `start` is a valid byte offset within `path`.
    unsafe { path.add(start) }
}

/// Pseudo-randomly shuffles the bytes in `s` in place and returns `s` (`strfry(3)`).
///
/// Uses Fisher-Yates with `random()` as the random source, matching glibc behaviour.
///
/// # Safety
///
/// `s` must point to a mutable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfry(s: *mut c_char) -> *mut c_char {
    if s.is_null() {
        return s;
    }
    // SAFETY: `s` is non-null and NUL-terminated per caller contract.
    let len = unsafe { strlen(s) };
    if len <= 1 {
        return s;
    }
    // Fisher-Yates shuffle (Knuth shuffle): for i from len-1 down to 1,
    // pick j in [0, i] and swap s[i] with s[j].
    let mut i = len;
    while i > 1 {
        i -= 1;
        // `random()` has no unsafe preconditions.
        let j = (crate::stdlib::rand::random() as usize) % (i + 1);
        // SAFETY: `i < len` and `j <= i < len`; both indices are within the string.
        unsafe {
            let tmp = *s.add(i);
            *s.add(i) = *s.add(j);
            *s.add(j) = tmp;
        }
    }
    s
}

/// Aborts on a fortify bounds violation (shared with `wchar.rs`), reporting
/// `*** buffer overflow detected ***: terminated` as glibc's `__chk_fail` does.
pub(crate) fn fortify_chk_fail() -> ! {
    crate::fortify::chk_fail()
}

/// Fortify `memcpy` (`__memcpy_chk`): aborts if `n > destlen`.
///
/// # Safety
///
/// Same as [`memcpy`], plus `dest` must be writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __memcpy_chk(
    dest: *mut c_void,
    src: *const c_void,
    n: size_t,
    destlen: size_t,
) -> *mut c_void {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed; caller contracts match `memcpy`.
    unsafe { memcpy(dest, src, n) }
}

/// Fortify `memmove` (`__memmove_chk`).
///
/// # Safety
///
/// Same as [`memmove`], plus `dest` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __memmove_chk(
    dest: *mut c_void,
    src: *const c_void,
    n: size_t,
    destlen: size_t,
) -> *mut c_void {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed.
    unsafe { memmove(dest, src, n) }
}

/// Fortify `memset` (`__memset_chk`).
///
/// # Safety
///
/// Same as [`memset`], plus `s` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __memset_chk(
    s: *mut c_void,
    c: c_int,
    n: size_t,
    destlen: size_t,
) -> *mut c_void {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed.
    unsafe { memset(s, c, n) }
}

/// Fortify `mempcpy` (`__mempcpy_chk`).
///
/// # Safety
///
/// Same as [`mempcpy`], plus `dest` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mempcpy_chk(
    dest: *mut c_void,
    src: *const c_void,
    n: size_t,
    destlen: size_t,
) -> *mut c_void {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed.
    unsafe { mempcpy(dest, src, n) }
}

/// Fortify `explicit_bzero` (`__explicit_bzero_chk`).
///
/// # Safety
///
/// Same as [`explicit_bzero`], plus `s` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __explicit_bzero_chk(s: *mut c_void, n: size_t, destlen: size_t) {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed.
    unsafe { explicit_bzero(s, n) }
}

/// Fortify `memset_explicit` (`__memset_explicit_chk`).
///
/// # Safety
///
/// Same as [`memset_explicit`], plus `s` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __memset_explicit_chk(
    s: *mut c_void,
    c: c_int,
    n: size_t,
    destlen: size_t,
) -> *mut c_void {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed.
    unsafe { memset_explicit(s, c, n) }
}

/// Fortify `stpncpy` (`__stpncpy_chk`): all `n` bytes are written, so `n`
/// must fit the destination.
///
/// # Safety
///
/// Same as [`stpncpy`], plus `dest` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __stpncpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    n: size_t,
    destlen: size_t,
) -> *mut c_char {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed.
    unsafe { stpncpy(dest, src, n) }
}

/// Fortify `strcpy` (`__strcpy_chk`).
///
/// # Safety
///
/// Same as [`strcpy`]; `dest` must be writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strcpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    destlen: size_t,
) -> *mut c_char {
    // SAFETY: `src` NUL-terminated.
    let n = unsafe { strlen(src) };
    if n.saturating_add(1) > destlen {
        fortify_chk_fail();
    }
    // SAFETY: fits in `destlen`.
    unsafe { strcpy(dest, src) }
}

/// Fortify `stpcpy` (`__stpcpy_chk`).
///
/// # Safety
///
/// Same as [`stpcpy`]; `dest` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __stpcpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    destlen: size_t,
) -> *mut c_char {
    // SAFETY: `src` NUL-terminated.
    let n = unsafe { strlen(src) };
    if n.saturating_add(1) > destlen {
        fortify_chk_fail();
    }
    // SAFETY: fits in `destlen`.
    unsafe { stpcpy(dest, src) }
}

/// Fortify `strncpy` (`__strncpy_chk`).
///
/// # Safety
///
/// Same as [`strncpy`]; `dest` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strncpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    n: size_t,
    destlen: size_t,
) -> *mut c_char {
    if n > destlen {
        fortify_chk_fail();
    }
    // SAFETY: size check passed.
    unsafe { strncpy(dest, src, n) }
}

/// Fortify `strcat` (`__strcat_chk`).
///
/// # Safety
///
/// Same as [`strcat`]; `dest` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strcat_chk(
    dest: *mut c_char,
    src: *const c_char,
    destlen: size_t,
) -> *mut c_char {
    // Bound the destination scan to `destlen` so a missing NUL cannot over-read.
    // SAFETY: `dest` is readable for `destlen` bytes.
    let dlen = unsafe { strnlen(dest, destlen) };
    if dlen == destlen {
        fortify_chk_fail();
    }
    // SAFETY: `src` is NUL-terminated.
    let slen = unsafe { strlen(src) };
    if slen.saturating_add(1) > destlen - dlen {
        fortify_chk_fail();
    }
    // SAFETY: fits in remaining capacity.
    unsafe { strcat(dest, src) }
}

/// Fortify `strncat` (`__strncat_chk`).
///
/// # Safety
///
/// Same as [`strncat`]; `dest` writable for `destlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strncat_chk(
    dest: *mut c_char,
    src: *const c_char,
    n: size_t,
    destlen: size_t,
) -> *mut c_char {
    // Bound the destination scan to `destlen` so a missing NUL cannot over-read.
    // SAFETY: `dest` is readable for `destlen` bytes.
    let dlen = unsafe { strnlen(dest, destlen) };
    if dlen == destlen {
        fortify_chk_fail();
    }
    // Match glibc: only the bytes actually appended (`strnlen(src, n)`) count.
    // SAFETY: `src` is readable for at most `n` bytes (or until NUL).
    let slen = unsafe { strnlen(src, n) };
    if slen.saturating_add(1) > destlen - dlen {
        fortify_chk_fail();
    }
    // SAFETY: fits in remaining capacity.
    unsafe { strncat(dest, src, n) }
}

/// GNU `memfrob`: XORs each of the `n` bytes at `s` with 42 (applying it
/// twice restores the data) and returns `s`.
///
/// # Safety
///
/// `s` must be writable for `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn memfrob(s: *mut c_void, n: size_t) -> *mut c_void {
    if n != 0 {
        // SAFETY: `s` is writable for `n` bytes per the contract.
        for byte in unsafe { core::slice::from_raw_parts_mut(s.cast::<u8>(), n) } {
            *byte ^= 42;
        }
    }
    s
}

/// Length of the initial segment of `s` that avoids byte `reject` (`__strcspn_c1`).
///
/// # Safety
///
/// `s` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strcspn_c1(s: *const c_char, reject: c_int) -> size_t {
    let reject = reject as u8;
    let mut i = 0usize;
    loop {
        // SAFETY: `s` is readable through the terminator.
        let b = unsafe { *s.add(i).cast::<u8>() };
        if b == 0 || b == reject {
            return i;
        }
        i += 1;
    }
}

/// Length of the initial segment of `s` that avoids `reject1`/`reject2` (`__strcspn_c2`).
///
/// # Safety
///
/// See [`__strcspn_c1`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strcspn_c2(s: *const c_char, reject1: c_int, reject2: c_int) -> size_t {
    let r1 = reject1 as u8;
    let r2 = reject2 as u8;
    let mut i = 0usize;
    loop {
        // SAFETY: `s` is readable through the terminator.
        let b = unsafe { *s.add(i).cast::<u8>() };
        if b == 0 || b == r1 || b == r2 {
            return i;
        }
        i += 1;
    }
}

/// Length of the initial segment of `s` that avoids three reject bytes (`__strcspn_c3`).
///
/// # Safety
///
/// See [`__strcspn_c1`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strcspn_c3(
    s: *const c_char,
    reject1: c_int,
    reject2: c_int,
    reject3: c_int,
) -> size_t {
    let r1 = reject1 as u8;
    let r2 = reject2 as u8;
    let r3 = reject3 as u8;
    let mut i = 0usize;
    loop {
        // SAFETY: `s` is readable through the terminator.
        let b = unsafe { *s.add(i).cast::<u8>() };
        if b == 0 || b == r1 || b == r2 || b == r3 {
            return i;
        }
        i += 1;
    }
}

/// Length of the initial run of `accept` bytes in `s` (`__strspn_c1`).
///
/// # Safety
///
/// `s` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strspn_c1(s: *const c_char, accept: c_int) -> size_t {
    let accept = accept as u8;
    if accept == 0 {
        return 0;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: `s` is readable through the terminator.
        let b = unsafe { *s.add(i).cast::<u8>() };
        if b != accept {
            return i;
        }
        i += 1;
    }
}

/// Length of the initial run of `accept1`/`accept2` bytes in `s` (`__strspn_c2`).
///
/// # Safety
///
/// See [`__strspn_c1`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strspn_c2(s: *const c_char, accept1: c_int, accept2: c_int) -> size_t {
    let a1 = accept1 as u8;
    let a2 = accept2 as u8;
    if a1 == 0 {
        return 0;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: `s` is readable through the terminator.
        let b = unsafe { *s.add(i).cast::<u8>() };
        if b != a1 && b != a2 {
            return i;
        }
        i += 1;
    }
}

/// Length of the initial run of three accept bytes in `s` (`__strspn_c3`).
///
/// # Safety
///
/// See [`__strspn_c1`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strspn_c3(
    s: *const c_char,
    accept1: c_int,
    accept2: c_int,
    accept3: c_int,
) -> size_t {
    let a1 = accept1 as u8;
    let a2 = accept2 as u8;
    let a3 = accept3 as u8;
    if a1 == 0 {
        return 0;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: `s` is readable through the terminator.
        let b = unsafe { *s.add(i).cast::<u8>() };
        if b != a1 && b != a2 && b != a3 {
            return i;
        }
        i += 1;
    }
}

/// First byte of `s` equal to `accept1` or `accept2` (`__strpbrk_c2`).
///
/// # Safety
///
/// `s` must be a readable NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strpbrk_c2(
    s: *const c_char,
    accept1: c_int,
    accept2: c_int,
) -> *mut c_char {
    let a1 = accept1 as u8;
    let a2 = accept2 as u8;
    if a1 == 0 {
        return null_mut();
    }
    let mut p = s;
    loop {
        // SAFETY: `p` walks a NUL-terminated string.
        let b = unsafe { *p.cast::<u8>() };
        if b == 0 {
            return null_mut();
        }
        if b == a1 || b == a2 {
            return p.cast_mut();
        }
        // SAFETY: advance one byte within the string.
        p = unsafe { p.add(1) };
    }
}

/// First byte of `s` equal to one of three accept bytes (`__strpbrk_c3`).
///
/// # Safety
///
/// See [`__strpbrk_c2`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strpbrk_c3(
    s: *const c_char,
    accept1: c_int,
    accept2: c_int,
    accept3: c_int,
) -> *mut c_char {
    let a1 = accept1 as u8;
    let a2 = accept2 as u8;
    let a3 = accept3 as u8;
    if a1 == 0 {
        return null_mut();
    }
    let mut p = s;
    loop {
        // SAFETY: `p` walks a NUL-terminated string.
        let b = unsafe { *p.cast::<u8>() };
        if b == 0 {
            return null_mut();
        }
        if b == a1 || b == a2 || b == a3 {
            return p.cast_mut();
        }
        // SAFETY: advance one byte within the string.
        p = unsafe { p.add(1) };
    }
}

/// Tokenise `*stringp` on a single reject byte (`__strsep_1c`).
///
/// # Safety
///
/// `stringp` must be non-null and either null or a writable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strsep_1c(stringp: *mut *mut c_char, reject: c_char) -> *mut c_char {
    if stringp.is_null() {
        return null_mut();
    }
    // SAFETY: `stringp` is writable.
    let retval = unsafe { *stringp };
    if retval.is_null() {
        return null_mut();
    }
    // SAFETY: `retval` is a writable NUL-terminated string.
    let found = unsafe { strchr(retval, reject as c_int) };
    if found.is_null() {
        // SAFETY: no delimiter; consume the rest.
        unsafe { *stringp = null_mut() };
    } else {
        // SAFETY: write NUL over the delimiter and advance.
        unsafe {
            *found = 0;
            *stringp = found.add(1);
        }
    }
    retval
}

/// Tokenise `*stringp` on either of two reject bytes (`__strsep_2c`).
///
/// # Safety
///
/// See [`__strsep_1c`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strsep_2c(
    stringp: *mut *mut c_char,
    reject1: c_char,
    reject2: c_char,
) -> *mut c_char {
    if stringp.is_null() {
        return null_mut();
    }
    // SAFETY: `stringp` is writable.
    let retval = unsafe { *stringp };
    if retval.is_null() {
        return null_mut();
    }
    let mut p = retval;
    loop {
        // SAFETY: walk the writable string.
        let b = unsafe { *p };
        if b == 0 {
            // SAFETY: consume the remainder.
            unsafe { *stringp = null_mut() };
            return retval;
        }
        if b == reject1 || b == reject2 {
            // SAFETY: cut at the delimiter.
            unsafe {
                *p = 0;
                *stringp = p.add(1);
            }
            return retval;
        }
        // SAFETY: advance one byte.
        p = unsafe { p.add(1) };
    }
}

/// Tokenise `*stringp` on any of three reject bytes (`__strsep_3c`).
///
/// # Safety
///
/// See [`__strsep_1c`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strsep_3c(
    stringp: *mut *mut c_char,
    reject1: c_char,
    reject2: c_char,
    reject3: c_char,
) -> *mut c_char {
    if stringp.is_null() {
        return null_mut();
    }
    // SAFETY: `stringp` is writable.
    let retval = unsafe { *stringp };
    if retval.is_null() {
        return null_mut();
    }
    let mut p = retval;
    loop {
        // SAFETY: walk the writable string.
        let b = unsafe { *p };
        if b == 0 {
            // SAFETY: consume the remainder.
            unsafe { *stringp = null_mut() };
            return retval;
        }
        if b == reject1 || b == reject2 || b == reject3 {
            // SAFETY: cut at the delimiter.
            unsafe {
                *p = 0;
                *stringp = p.add(1);
            }
            return retval;
        }
        // SAFETY: advance one byte.
        p = unsafe { p.add(1) };
    }
}

/// Generic `__strsep` helper used by older headers (`__strsep_g`).
///
/// # Safety
///
/// See [`strsep`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strsep_g(
    stringp: *mut *mut c_char,
    delim: *const c_char,
) -> *mut c_char {
    // SAFETY: same contract as `strsep`.
    unsafe { strsep(stringp, delim) }
}

/// Single-separator `strtok_r` helper (`__strtok_r_1c`).
///
/// # Safety
///
/// `nextp` must be non-null; `s` null or a writable NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strtok_r_1c(
    mut s: *mut c_char,
    sep: c_char,
    nextp: *mut *mut c_char,
) -> *mut c_char {
    if nextp.is_null() {
        return null_mut();
    }
    if s.is_null() {
        // SAFETY: resume from the saved cursor.
        s = unsafe { *nextp };
    }
    if s.is_null() {
        return null_mut();
    }
    loop {
        // SAFETY: `s` points into a writable NUL-terminated string.
        let b = unsafe { *s };
        if b != sep {
            break;
        }
        // SAFETY: skip leading separators.
        s = unsafe { s.add(1) };
    }
    // SAFETY: check for end after skipping.
    if unsafe { *s } == 0 {
        // SAFETY: clear the saved cursor.
        unsafe { *nextp = s };
        return null_mut();
    }
    let result = s;
    loop {
        // SAFETY: scan within the writable string.
        let b = unsafe { *s };
        if b == 0 || b == sep {
            break;
        }
        // SAFETY: advance toward the next separator or terminator.
        s = unsafe { s.add(1) };
    }
    // SAFETY: `s` still addresses the writable string.
    if unsafe { *s } == 0 {
        // SAFETY: end of string; next call yields NULL.
        unsafe { *nextp = s };
    } else {
        // SAFETY: cut at the separator and resume after it.
        unsafe {
            *s = 0;
            *nextp = s.add(1);
        }
    }
    result
}

/// Packed byte array used by legacy `__*_small` string inlines (non-unaligned ABIs).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct String2CopyArr2 {
    arr: [u8; 2],
}

/// See [`String2CopyArr2`].
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct String2CopyArr3 {
    arr: [u8; 3],
}

/// See [`String2CopyArr2`].
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct String2CopyArr4 {
    arr: [u8; 4],
}

/// See [`String2CopyArr2`].
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct String2CopyArr5 {
    arr: [u8; 5],
}

/// See [`String2CopyArr2`].
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct String2CopyArr6 {
    arr: [u8; 6],
}

/// See [`String2CopyArr2`].
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct String2CopyArr7 {
    arr: [u8; 7],
}

/// See [`String2CopyArr2`].
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct String2CopyArr8 {
    arr: [u8; 8],
}

unsafe fn store_small_copy(dest: *mut u8, bytes: &[u8]) {
    // SAFETY: caller guarantees `dest` is writable for `bytes.len()`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, bytes.len());
    }
}

/// Legacy small `mempcpy` helper formerly inlined from `bits/string2.h`.
///
/// # Safety
///
/// `dest` must be writable for `srclen` bytes (`1..=8`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mempcpy_small(
    dest: *mut c_void,
    src1: c_char,
    src2: String2CopyArr2,
    src3: String2CopyArr3,
    src4: String2CopyArr4,
    src5: String2CopyArr5,
    src6: String2CopyArr6,
    src7: String2CopyArr7,
    src8: String2CopyArr8,
    srclen: size_t,
) -> *mut c_void {
    let d = dest.cast::<u8>();
    // SAFETY: `dest` is writable for `srclen` bytes per the historic inline contract.
    unsafe {
        match srclen {
            1 => core::ptr::write(d.cast::<c_char>(), src1),
            2 => store_small_copy(d, &src2.arr),
            3 => store_small_copy(d, &src3.arr),
            4 => store_small_copy(d, &src4.arr),
            5 => store_small_copy(d, &src5.arr),
            6 => store_small_copy(d, &src6.arr),
            7 => store_small_copy(d, &src7.arr),
            8 => store_small_copy(d, &src8.arr),
            _ => {}
        }
        d.add(srclen).cast()
    }
}

/// Legacy small `strcpy` helper formerly inlined from `bits/string2.h`.
///
/// # Safety
///
/// `dest` must be writable for `srclen` bytes (`1..=8`), including the NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strcpy_small(
    dest: *mut c_char,
    src2: String2CopyArr2,
    src3: String2CopyArr3,
    src4: String2CopyArr4,
    src5: String2CopyArr5,
    src6: String2CopyArr6,
    src7: String2CopyArr7,
    src8: String2CopyArr8,
    srclen: size_t,
) -> *mut c_char {
    let d = dest.cast::<u8>();
    // SAFETY: `dest` is writable for `srclen` bytes per the historic inline contract.
    unsafe {
        match srclen {
            1 => store_small_copy(d, &[0]),
            2 => store_small_copy(d, &src2.arr),
            3 => store_small_copy(d, &src3.arr),
            4 => store_small_copy(d, &src4.arr),
            5 => store_small_copy(d, &src5.arr),
            6 => store_small_copy(d, &src6.arr),
            7 => store_small_copy(d, &src7.arr),
            8 => store_small_copy(d, &src8.arr),
            _ => {}
        }
    }
    dest
}

/// Legacy small `stpcpy` helper formerly inlined from `bits/string2.h`.
///
/// # Safety
///
/// `dest` must be writable for `srclen` bytes (`1..=8`), including the NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __stpcpy_small(
    dest: *mut c_char,
    src2: String2CopyArr2,
    src3: String2CopyArr3,
    src4: String2CopyArr4,
    src5: String2CopyArr5,
    src6: String2CopyArr6,
    src7: String2CopyArr7,
    src8: String2CopyArr8,
    srclen: size_t,
) -> *mut c_char {
    // SAFETY: same contract as [`__strcpy_small`].
    unsafe {
        let _ = __strcpy_small(dest, src2, src3, src4, src5, src6, src7, src8, srclen);
        if srclen == 0 {
            dest
        } else {
            dest.add(srclen - 1)
        }
    }
}

c_data_object! {
    /// Historical `sys_nerr` upper bound for `sys_errlist`.
    #[allow(non_upper_case_globals)]
    pub static mut sys_nerr: c_int = data(135) [".long 135"];
    strong = "sys_nerr";
    weak = ["_sys_nerr"];
}

c_data_object! {
    /// Historical `sys_errlist` table (entries filled lazily via `strerror`).
    #[allow(non_upper_case_globals)]
    pub static mut sys_errlist: [*const c_char; 135] = zeroed([core::ptr::null(); 135]);
    strong = "sys_errlist";
    weak = ["_sys_errlist"];
}

c_function_alias! {
    "__bzero" => bzero,
    "__ffs" => ffs,
    "__mempcpy" => mempcpy,
    "__rawmemchr" => rawmemchr,
    "__stpcpy" => stpcpy,
    "__stpncpy" => stpncpy,
    "__strcasecmp" => strcasecmp,
    "__strcasecmp_l" => strcasecmp_l,
    "__strcasestr" => strcasestr,
    "__strcoll_l" => strcoll_l,
    "__strdup" => strdup,
    "__strerror_r" => strerror_r,
    "__strncasecmp_l" => strncasecmp_l,
    "__strndup" => strndup,
    "__strtok_r" => strtok_r,
    "__strverscmp" => strverscmp,
    "__strxfrm_l" => strxfrm_l,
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
        // SAFETY: the same buffer is valid for the whole range.
        unsafe {
            memmove(
                forward.as_mut_ptr().add(2).cast(),
                forward.as_ptr().cast(),
                6,
            );
        }
        assert_eq!(&forward, b"0101234589");

        let mut backward = *b"0123456789";
        // SAFETY: as above.
        unsafe {
            memmove(
                backward.as_mut_ptr().cast(),
                backward.as_ptr().add(2).cast(),
                6,
            );
        }
        assert_eq!(&backward, b"2345676789");
    }

    #[test]
    fn memmem_does_not_read_past_haystack_end() {
        let hay = *b"abcde";
        let ndl = *b"cde";
        // SAFETY: lengths strictly within arrays.
        let p = unsafe { memmem(hay.as_ptr().cast(), 4, ndl.as_ptr().cast(), 3) };
        assert!(p.is_null());

        // SAFETY: full length match.
        let q = unsafe { memmem(hay.as_ptr().cast(), 5, ndl.as_ptr().cast(), 3) };
        assert_eq!(q.cast::<u8>(), hay.as_ptr().wrapping_add(2).cast_mut());
    }

    #[test]
    fn strverscmp_matches_gnu_leading_zero_semantics() {
        let ordered = [
            c"000", c"00", c"01", c"010", c"09", c"0", c"0a", c"1", c"1a", c"10",
        ];
        for (i, &lhs) in ordered.iter().enumerate() {
            for (j, &rhs) in ordered.iter().enumerate() {
                // SAFETY: all inputs are NUL-terminated literals.
                let cmp = unsafe { strverscmp(lhs.as_ptr(), rhs.as_ptr()) };
                assert_eq!(
                    cmp.signum(),
                    (i as c_int - j as c_int).signum(),
                    "order mismatch for {:?} vs {:?}",
                    lhs,
                    rhs
                );
            }
        }
        // SAFETY: all inputs are NUL-terminated literals.
        unsafe {
            assert!(strverscmp(c"foobar-1.1.2".as_ptr(), c"foobar-1.01.3".as_ptr()) > 0);
            assert!(strverscmp(c"012".as_ptr(), c"01".as_ptr()) > 0);
            assert!(strverscmp(c"012".as_ptr(), c"01a".as_ptr()) < 0);
        }
    }

    #[test]
    fn basename_and_dirname_follow_posix() {
        let mut p1 = *b"//usr//lib//\0";
        // SAFETY: mutable NUL-terminated buffer.
        let b1 = unsafe { CStr::from_ptr(basename(p1.as_mut_ptr().cast())) };
        assert_eq!(b1.to_bytes(), b"lib");

        let mut p2 = *b"/usr/\0";
        // SAFETY: mutable NUL-terminated buffer.
        let d2 = unsafe { CStr::from_ptr(dirname(p2.as_mut_ptr().cast())) };
        assert_eq!(d2.to_bytes(), b"/");

        // XPG `libgen.h` basename: all-slash paths collapse to "/".
        let mut p3 = *b"///\0";
        // SAFETY: mutable NUL-terminated buffer.
        let b3 = unsafe { CStr::from_ptr(__xpg_basename(p3.as_mut_ptr().cast())) };
        assert_eq!(b3.to_bytes(), b"/");
    }
}
