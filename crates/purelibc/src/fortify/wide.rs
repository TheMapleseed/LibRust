//! Checked `<wchar.h>` string, memory and conversion functions (glibc's
//! `debug/wc*_chk.c`, `wmem*_chk.c`, `mbs*_chk.c`). Object sizes are counted in
//! the destination's element type: wide characters for `wchar_t` buffers,
//! bytes for `char` buffers.

use core::ffi::{c_char, c_int};

use super::{check_len, chk_fail};
use crate::types::{mbstate_t, size_t, wchar_t};
use crate::wchar::{
    mbsnrtowcs, mbsrtowcs, mbstowcs, wcpcpy, wcpncpy, wcrtomb, wcscat, wcscpy, wcslen, wcsncat,
    wcsncpy, wcsnlen, wcsnrtombs, wcsrtombs, wcstombs, wctomb, wmemcpy, wmemmove, wmempcpy,
    wmemset,
};

/// `MB_LEN_MAX`: the longest multibyte character of any locale.
const MB_LEN_MAX: usize = 16;

/// Length of the string at `dest`, failing when no terminator lies within the
/// `destlen` elements of its object.
///
/// # Safety
///
/// `dest` is readable for `destlen` wide characters.
unsafe fn dest_len(dest: *const wchar_t, destlen: size_t) -> usize {
    // SAFETY: the scan stays within the object.
    let len = unsafe { wcsnlen(dest, destlen) };
    if len == destlen {
        chk_fail();
    }
    len
}

/// Checked `wcscpy` (`__wcscpy_chk`).
///
/// # Safety
///
/// `src` is NUL-terminated; `dest` is writable for `n` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcscpy_chk(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
) -> *mut wchar_t {
    // SAFETY: `src` is NUL-terminated.
    check_len(unsafe { wcslen(src) }.saturating_add(1), n);
    // SAFETY: the string and its terminator fit `dest`.
    unsafe { wcscpy(dest, src) }
}

/// Checked `wcpcpy` (`__wcpcpy_chk`).
///
/// # Safety
///
/// `src` is NUL-terminated; `dest` is writable for `destlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcpcpy_chk(
    dest: *mut wchar_t,
    src: *const wchar_t,
    destlen: size_t,
) -> *mut wchar_t {
    // SAFETY: `src` is NUL-terminated.
    check_len(unsafe { wcslen(src) }.saturating_add(1), destlen);
    // SAFETY: the string and its terminator fit `dest`.
    unsafe { wcpcpy(dest, src) }
}

/// Checked `wcsncpy` (`__wcsncpy_chk`): all `n` elements are written.
///
/// # Safety
///
/// As `wcsncpy`; `dest` is writable for `destlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsncpy_chk(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
    destlen: size_t,
) -> *mut wchar_t {
    check_len(n, destlen);
    // SAFETY: `n` elements fit `dest`.
    unsafe { wcsncpy(dest, src, n) }
}

/// Checked `wcpncpy` (`__wcpncpy_chk`): all `n` elements are written.
///
/// # Safety
///
/// As `wcpncpy`; `dest` is writable for `destlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcpncpy_chk(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
    destlen: size_t,
) -> *mut wchar_t {
    check_len(n, destlen);
    // SAFETY: `n` elements fit `dest`.
    unsafe { wcpncpy(dest, src, n) }
}

/// Checked `wcscat` (`__wcscat_chk`).
///
/// # Safety
///
/// `dest` (readable and writable for `destlen` wide characters) and `src` are
/// NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcscat_chk(
    dest: *mut wchar_t,
    src: *const wchar_t,
    destlen: size_t,
) -> *mut wchar_t {
    // SAFETY: `dest` is readable for `destlen`; `src` is NUL-terminated.
    let total = unsafe { dest_len(dest, destlen) }
        .saturating_add(unsafe { wcslen(src) })
        .saturating_add(1);
    check_len(total, destlen);
    // SAFETY: the joined string and its terminator fit `dest`.
    unsafe { wcscat(dest, src) }
}

/// Checked `wcsncat` (`__wcsncat_chk`).
///
/// # Safety
///
/// `dest` is NUL-terminated within `destlen` writable wide characters; `src`
/// is readable up to `n` elements or its terminator.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsncat_chk(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
    destlen: size_t,
) -> *mut wchar_t {
    // SAFETY: `dest` is readable for `destlen`; `src` for `min(n, len)`.
    let total = unsafe { dest_len(dest, destlen) }
        .saturating_add(unsafe { wcsnlen(src, n) })
        .saturating_add(1);
    check_len(total, destlen);
    // SAFETY: the appended part and the terminator fit `dest`.
    unsafe { wcsncat(dest, src, n) }
}

/// Checked `wmemcpy` (`__wmemcpy_chk`).
///
/// # Safety
///
/// As `wmemcpy`; `s1` is writable for `ns1` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wmemcpy_chk(
    s1: *mut wchar_t,
    s2: *const wchar_t,
    n: size_t,
    ns1: size_t,
) -> *mut wchar_t {
    check_len(n, ns1);
    // SAFETY: `n` elements fit `s1`.
    unsafe { wmemcpy(s1, s2, n) }
}

/// Checked `wmemmove` (`__wmemmove_chk`).
///
/// # Safety
///
/// As `wmemmove`; `s1` is writable for `ns1` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wmemmove_chk(
    s1: *mut wchar_t,
    s2: *const wchar_t,
    n: size_t,
    ns1: size_t,
) -> *mut wchar_t {
    check_len(n, ns1);
    // SAFETY: `n` elements fit `s1`.
    unsafe { wmemmove(s1, s2, n) }
}

/// Checked `wmempcpy` (`__wmempcpy_chk`).
///
/// # Safety
///
/// As `wmempcpy`; `s1` is writable for `ns1` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wmempcpy_chk(
    s1: *mut wchar_t,
    s2: *const wchar_t,
    n: size_t,
    ns1: size_t,
) -> *mut wchar_t {
    check_len(n, ns1);
    // SAFETY: `n` elements fit `s1`.
    unsafe { wmempcpy(s1, s2, n) }
}

/// Checked `wmemset` (`__wmemset_chk`).
///
/// # Safety
///
/// `s` is writable for `dstlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wmemset_chk(
    s: *mut wchar_t,
    c: wchar_t,
    n: size_t,
    dstlen: size_t,
) -> *mut wchar_t {
    check_len(n, dstlen);
    // SAFETY: `n` elements fit `s`.
    unsafe { wmemset(s, c, n) }
}

/// Checked `wcrtomb` (`__wcrtomb_chk`): the character is converted into a
/// private buffer and only copied out when it fits the `buflen` bytes at `s`.
///
/// # Safety
///
/// `s` is null or writable for `buflen` bytes; `ps` is null or a valid state.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcrtomb_chk(
    s: *mut c_char,
    wc: wchar_t,
    ps: *mut mbstate_t,
    buflen: size_t,
) -> size_t {
    if s.is_null() {
        // SAFETY: a null destination only resets `ps`.
        return unsafe { wcrtomb(s, wc, ps) };
    }
    let mut buf = [0 as c_char; MB_LEN_MAX];
    // SAFETY: `buf` holds `MB_LEN_MAX >= MB_CUR_MAX` bytes.
    let result = unsafe { wcrtomb(buf.as_mut_ptr(), wc, ps) };
    if result == usize::MAX {
        return result;
    }
    check_len(result, buflen);
    // SAFETY: `result <= buflen` bytes fit `s`; `buf` holds them.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), s, result) };
    result
}

/// Checked `wctomb` (`__wctomb_chk`): the destination must hold `MB_CUR_MAX` bytes.
///
/// # Safety
///
/// `s` is null or writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wctomb_chk(s: *mut c_char, wc: wchar_t, buflen: size_t) -> c_int {
    check_len(crate::locale::__ctype_get_mb_cur_max(), buflen);
    // SAFETY: `s` holds `MB_CUR_MAX` bytes.
    unsafe { wctomb(s, wc) }
}

/// Checked `mbstowcs` (`__mbstowcs_chk`).
///
/// # Safety
///
/// As `mbstowcs`; `dst` is null or writable for `dstlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mbstowcs_chk(
    dst: *mut wchar_t,
    src: *const c_char,
    len: size_t,
    dstlen: size_t,
) -> size_t {
    check_len(len, dstlen);
    // SAFETY: `len` elements fit `dst`.
    unsafe { mbstowcs(dst, src, len) }
}

/// Checked `wcstombs` (`__wcstombs_chk`).
///
/// # Safety
///
/// As `wcstombs`; `dst` is null or writable for `dstlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstombs_chk(
    dst: *mut c_char,
    src: *const wchar_t,
    len: size_t,
    dstlen: size_t,
) -> size_t {
    check_len(len, dstlen);
    // SAFETY: `len` bytes fit `dst`.
    unsafe { wcstombs(dst, src, len) }
}

/// Checked `mbsrtowcs` (`__mbsrtowcs_chk`).
///
/// # Safety
///
/// As `mbsrtowcs`; `dst` is null or writable for `dstlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mbsrtowcs_chk(
    dst: *mut wchar_t,
    src: *mut *const c_char,
    len: size_t,
    ps: *mut mbstate_t,
    dstlen: size_t,
) -> size_t {
    check_len(len, dstlen);
    // SAFETY: `len` elements fit `dst`.
    unsafe { mbsrtowcs(dst, src, len, ps) }
}

/// Checked `wcsrtombs` (`__wcsrtombs_chk`).
///
/// # Safety
///
/// As `wcsrtombs`; `dst` is null or writable for `dstlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsrtombs_chk(
    dst: *mut c_char,
    src: *mut *const wchar_t,
    len: size_t,
    ps: *mut mbstate_t,
    dstlen: size_t,
) -> size_t {
    check_len(len, dstlen);
    // SAFETY: `len` bytes fit `dst`.
    unsafe { wcsrtombs(dst, src, len, ps) }
}

/// Checked `mbsnrtowcs` (`__mbsnrtowcs_chk`).
///
/// # Safety
///
/// As `mbsnrtowcs`; `dst` is null or writable for `dstlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mbsnrtowcs_chk(
    dst: *mut wchar_t,
    src: *mut *const c_char,
    nmc: size_t,
    len: size_t,
    ps: *mut mbstate_t,
    dstlen: size_t,
) -> size_t {
    check_len(len, dstlen);
    // SAFETY: `len` elements fit `dst`.
    unsafe { mbsnrtowcs(dst, src, nmc, len, ps) }
}

/// Checked `wcsnrtombs` (`__wcsnrtombs_chk`).
///
/// # Safety
///
/// As `wcsnrtombs`; `dst` is null or writable for `dstlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsnrtombs_chk(
    dst: *mut c_char,
    src: *mut *const wchar_t,
    nwc: size_t,
    len: size_t,
    ps: *mut mbstate_t,
    dstlen: size_t,
) -> size_t {
    check_len(len, dstlen);
    // SAFETY: `len` bytes fit `dst`.
    unsafe { wcsnrtombs(dst, src, nwc, len, ps) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_copies_within_bounds_succeed() {
        let src: [wchar_t; 4] = [b'a' as wchar_t, b'b' as wchar_t, b'c' as wchar_t, 0];
        let mut dst = [0 as wchar_t; 8];
        // SAFETY: `dst` holds 8 elements and `src` is terminated.
        unsafe {
            __wcscpy_chk(dst.as_mut_ptr(), src.as_ptr(), dst.len());
            __wcsncat_chk(dst.as_mut_ptr(), src.as_ptr(), 2, dst.len());
        }
        assert_eq!(&dst[..6], &[97, 98, 99, 97, 98, 0]);
        let mut mb = [0 as c_char; 4];
        // SAFETY: `mb` holds 4 bytes; the state is the internal one.
        let n =
            unsafe { __wcrtomb_chk(mb.as_mut_ptr(), b'z' as wchar_t, core::ptr::null_mut(), 4) };
        assert_eq!((n, mb[0].to_ne_bytes()[0]), (1, b'z'));
    }
}
