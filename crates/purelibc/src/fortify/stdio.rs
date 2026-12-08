//! Checked `<stdio.h>` input (glibc's `debug/fgets_chk.c`, `fread_chk.c`,
//! `gets_chk.c`, `fgetws_chk.c` and their `_unlocked` forms): the read may not
//! fill more of the caller's buffer than the compiler-known object size.

use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;

use super::chk_fail;
use crate::errno::{EAGAIN, get_errno};
use crate::stdio::{EOF, FILE, fgetc_unlocked_inner, fread, fread_unlocked, getline_bytes, stdin};
use crate::types::{size_t, wchar_t};
use crate::wchar::getwline;

/// `fgets` body on a locked stream: at most `min(n - 1, size)` bytes are read,
/// and filling all `size` bytes of the object (no room for the NUL) is fatal.
///
/// # Safety
///
/// `buf` is writable for `size` bytes; `n > 0`; the caller holds the stream lock.
unsafe fn fgets_chk_locked(buf: *mut c_char, size: size_t, n: c_int, f: &mut FILE) -> *mut c_char {
    let old_error = f.take_error();
    let max = ((n - 1) as usize).min(size);
    // SAFETY: `max <= size`, within `buf`; forwarded lock contract.
    let count = unsafe { getline_bytes(f, buf.cast::<u8>(), max, true) };
    let result = if count == 0 || (f.has_error() && get_errno() != EAGAIN) {
        null_mut()
    } else if count >= size {
        chk_fail()
    } else {
        // SAFETY: `count < size`.
        unsafe { *buf.add(count) = 0 };
        buf
    };
    f.merge_error(old_error);
    result
}

/// Checked `fgets` (`__fgets_chk`): `size` is the size of the object at `buf`.
///
/// # Safety
///
/// `buf` must be writable for `size` bytes; `fp` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fgets_chk(
    buf: *mut c_char,
    size: size_t,
    n: c_int,
    fp: *mut FILE,
) -> *mut c_char {
    if fp.is_null() || n <= 0 {
        return null_mut();
    }
    // SAFETY: `fp` is an open stream; `buf` holds `size` bytes.
    unsafe {
        (*fp).lock();
        let r = fgets_chk_locked(buf, size, n, &mut *fp);
        (*fp).unlock();
        r
    }
}

/// Checked `fgets_unlocked` (`__fgets_unlocked_chk`).
///
/// # Safety
///
/// As [`__fgets_chk`], and the caller has locked `fp` or owns it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fgets_unlocked_chk(
    buf: *mut c_char,
    size: size_t,
    n: c_int,
    fp: *mut FILE,
) -> *mut c_char {
    if fp.is_null() || n <= 0 {
        return null_mut();
    }
    // SAFETY: the caller has exclusive access to `fp`; `buf` holds `size` bytes.
    unsafe {
        (*fp).enter();
        let r = fgets_chk_locked(buf, size, n, &mut *fp);
        (*fp).leave();
        r
    }
}

/// Fails unless `size * n` bytes fit in an object of `ptrlen` bytes; returns
/// the byte count.
fn fread_request(ptrlen: size_t, size: size_t, n: size_t) -> size_t {
    let Some(bytes) = size.checked_mul(n) else {
        chk_fail();
    };
    if bytes > ptrlen {
        chk_fail();
    }
    bytes
}

/// Checked `fread` (`__fread_chk`): `ptrlen` is the size of the object at `ptr`.
///
/// # Safety
///
/// `ptr` must be writable for `ptrlen` bytes; `stream` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fread_chk(
    ptr: *mut c_void,
    ptrlen: size_t,
    size: size_t,
    n: size_t,
    stream: *mut FILE,
) -> size_t {
    if fread_request(ptrlen, size, n) == 0 {
        return 0;
    }
    // SAFETY: the request fits the caller's object; forwarded stream contract.
    unsafe { fread(ptr, size, n, stream) }
}

/// Checked `fread_unlocked` (`__fread_unlocked_chk`).
///
/// # Safety
///
/// As [`__fread_chk`], and the caller has locked `stream` or owns it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fread_unlocked_chk(
    ptr: *mut c_void,
    ptrlen: size_t,
    size: size_t,
    n: size_t,
    stream: *mut FILE,
) -> size_t {
    if fread_request(ptrlen, size, n) == 0 {
        return 0;
    }
    // SAFETY: the request fits the caller's object; forwarded stream contract.
    unsafe { fread_unlocked(ptr, size, n, stream) }
}

/// Checked `gets` (`__gets_chk`): reads a line from `stdin` into the object of
/// `size` bytes at `buf`, failing instead of overflowing it.
///
/// # Safety
///
/// `buf` must be writable for `size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __gets_chk(buf: *mut c_char, size: size_t) -> *mut c_char {
    if size == 0 {
        chk_fail();
    }
    // SAFETY: `stdin` is the live standard input stream.
    let fp = unsafe { stdin };
    // SAFETY: `fp` is live; `buf` holds `size` bytes.
    unsafe {
        (*fp).lock();
        let f = &mut *fp;
        f.ensure_byte_orient();
        let ch = fgetc_unlocked_inner(f);
        let count = if ch == EOF {
            f.unlock();
            return null_mut();
        } else if ch == c_int::from(b'\n') {
            0
        } else {
            let old_error = f.take_error();
            *buf = ch as u8 as c_char;
            let more = getline_bytes(f, buf.add(1).cast::<u8>(), size - 1, false);
            if f.has_error() {
                f.unlock();
                return null_mut();
            }
            f.merge_error(old_error);
            more + 1
        };
        if count >= size {
            chk_fail();
        }
        *buf.add(count) = 0;
        f.unlock();
        buf
    }
}

/// `fgetws` body on a locked stream with the object-size check of `__fgetws_chk`
/// (`size` in wide characters).
///
/// # Safety
///
/// `buf` is writable for `size` wide characters; `n > 0`; the caller holds the
/// stream lock.
unsafe fn fgetws_chk_locked(
    buf: *mut wchar_t,
    size: size_t,
    n: c_int,
    f: &mut FILE,
) -> *mut wchar_t {
    let old_error = f.take_error();
    let max = ((n - 1) as usize).min(size);
    // SAFETY: `max <= size`, within `buf`; forwarded lock contract.
    let count = unsafe { getwline(f, buf, max) };
    let result = if count == 0 || (f.has_error() && get_errno() != EAGAIN) {
        null_mut()
    } else if count >= size {
        chk_fail()
    } else {
        // SAFETY: `count < size`.
        unsafe { *buf.add(count) = 0 };
        buf
    };
    f.merge_error(old_error);
    result
}

/// Checked `fgetws` (`__fgetws_chk`): `size` is the object size in wide characters.
///
/// # Safety
///
/// `buf` must be writable for `size` wide characters; `fp` must be an open `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fgetws_chk(
    buf: *mut wchar_t,
    size: size_t,
    n: c_int,
    fp: *mut FILE,
) -> *mut wchar_t {
    if fp.is_null() || n <= 0 {
        return null_mut();
    }
    // SAFETY: `fp` is an open stream; `buf` holds `size` wide characters.
    unsafe {
        (*fp).lock();
        let r = fgetws_chk_locked(buf, size, n, &mut *fp);
        (*fp).unlock();
        r
    }
}

/// Checked `fgetws_unlocked` (`__fgetws_unlocked_chk`).
///
/// # Safety
///
/// As [`__fgetws_chk`], and the caller has locked `fp` or owns it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fgetws_unlocked_chk(
    buf: *mut wchar_t,
    size: size_t,
    n: c_int,
    fp: *mut FILE,
) -> *mut wchar_t {
    if fp.is_null() || n <= 0 {
        return null_mut();
    }
    // SAFETY: the caller has exclusive access to `fp`; `buf` holds `size` wide characters.
    unsafe {
        (*fp).enter();
        let r = fgetws_chk_locked(buf, size, n, &mut *fp);
        (*fp).leave();
        r
    }
}
