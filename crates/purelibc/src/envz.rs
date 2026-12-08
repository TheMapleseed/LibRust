//! `\0`-separated environment vectors (`<envz.h>`).
//!
//! An envz is an argz whose entries are `NAME=value` (or name-only null entries).

use core::ffi::{c_char, c_int};
use core::ptr::{self, null_mut};

use crate::argz::{argz_add, argz_append, argz_delete};
use crate::errno::{EINVAL, ENOMEM};
use crate::malloc::realloc;
use crate::string::{strchr, strlen};
use crate::types::size_t;

#[allow(non_camel_case_types)]
type error_t = c_int;

const SEP: c_char = b'=' as c_char;

/// Returns a pointer to the entry in `envz` for `name`, or null (`envz_entry(3)`).
///
/// # Safety
///
/// `envz` must be readable for `envz_len` bytes; `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn envz_entry(
    envz: *const c_char,
    mut envz_len: size_t,
    name: *const c_char,
) -> *mut c_char {
    if envz.is_null() || name.is_null() || envz_len == 0 {
        return null_mut();
    }
    let mut cur = envz;
    while envz_len > 0 {
        let entry = cur;
        // SAFETY: `name` is NUL-terminated; compare against the current entry.
        let mut p = name;
        while envz_len > 0 {
            // SAFETY: read current envz byte.
            let ez = unsafe { *cur };
            // SAFETY: read current name byte.
            let n = unsafe { *p };
            if n == 0 || n == SEP || ez != n {
                break;
            }
            // SAFETY: advance both cursors.
            unsafe {
                p = p.add(1);
                cur = cur.add(1);
            }
            envz_len -= 1;
        }
        let ez = if envz_len > 0 {
            // SAFETY: read the first unmatched envz byte.
            unsafe { *cur }
        } else {
            0
        };
        // SAFETY: name cursor is still inside `name`.
        let n = unsafe { *p };
        if (ez == 0 || ez == SEP) && (n == 0 || n == SEP) {
            return entry.cast_mut();
        }
        while envz_len > 0 {
            // SAFETY: skip rest of this entry.
            if unsafe { *cur } == 0 {
                break;
            }
            // SAFETY: advance within the vector.
            unsafe {
                cur = cur.add(1);
            }
            envz_len -= 1;
        }
        if envz_len > 0 {
            // SAFETY: skip the entry's terminating NUL.
            unsafe {
                cur = cur.add(1);
            }
            envz_len -= 1;
        }
    }
    null_mut()
}

/// Returns a pointer to the value of `name`, or null for missing/null entries (`envz_get(3)`).
///
/// # Safety
///
/// See [`envz_entry`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn envz_get(
    envz: *const c_char,
    envz_len: size_t,
    name: *const c_char,
) -> *mut c_char {
    // SAFETY: forwarded.
    let mut entry = unsafe { envz_entry(envz, envz_len, name) };
    if entry.is_null() {
        return null_mut();
    }
    loop {
        // SAFETY: walk to `=` or end of entry.
        let ch = unsafe { *entry };
        if ch == 0 {
            return null_mut();
        }
        if ch == SEP {
            // SAFETY: value starts after `=`.
            return unsafe { entry.add(1) };
        }
        // SAFETY: advance within the entry.
        entry = unsafe { entry.add(1) };
    }
}

/// Removes the entry for `name` if present (`envz_remove(3)`).
///
/// # Safety
///
/// `envz`/`envz_len` must be writable; `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn envz_remove(
    envz: *mut *mut c_char,
    envz_len: *mut size_t,
    name: *const c_char,
) {
    if envz.is_null() || envz_len.is_null() || name.is_null() {
        return;
    }
    // SAFETY: load current vector pointer.
    let base = unsafe { *envz };
    // SAFETY: load current vector length.
    let len = unsafe { *envz_len };
    // SAFETY: find the named entry.
    let entry = unsafe { envz_entry(base, len, name) };
    if !entry.is_null() {
        // SAFETY: delete the located entry.
        unsafe { argz_delete(envz, envz_len, entry) };
    }
}

/// Adds or replaces `name=value` (or a null name-only entry) (`envz_add(3)`).
///
/// # Safety
///
/// `envz`/`envz_len` must be writable; `name` must be NUL-terminated; `value` null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn envz_add(
    envz: *mut *mut c_char,
    envz_len: *mut size_t,
    name: *const c_char,
    value: *const c_char,
) -> error_t {
    if envz.is_null() || envz_len.is_null() || name.is_null() {
        return EINVAL;
    }
    // SAFETY: drop any existing entry for `name`.
    unsafe { envz_remove(envz, envz_len, name) };
    if value.is_null() {
        // SAFETY: null entry is just the name.
        return unsafe { argz_add(envz, envz_len, name) };
    }
    // SAFETY: measure name.
    let name_len = unsafe { strlen(name) };
    // SAFETY: measure value.
    let value_len = unsafe { strlen(value) };
    // SAFETY: load current length.
    let old_len = unsafe { *envz_len };
    let new_len = old_len + name_len + 1 + value_len + 1;
    // SAFETY: load current pointer.
    let base = unsafe { *envz };
    // SAFETY: grow the envz allocation.
    let mem = unsafe { realloc(base.cast(), new_len.max(1)) }.cast::<c_char>();
    if mem.is_null() {
        return ENOMEM;
    }
    // SAFETY: write `name=value\0` at the end.
    unsafe {
        ptr::copy_nonoverlapping(name, mem.add(old_len), name_len);
        *mem.add(old_len + name_len) = SEP;
        ptr::copy_nonoverlapping(value, mem.add(old_len + name_len + 1), value_len);
        *mem.add(new_len - 1) = 0;
        *envz = mem;
        *envz_len = new_len;
    }
    0
}

/// Merges `envz2` into `envz` (`envz_merge(3)`).
///
/// # Safety
///
/// `envz`/`envz_len` writable; `envz2` readable for `envz2_len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn envz_merge(
    envz: *mut *mut c_char,
    envz_len: *mut size_t,
    mut envz2: *const c_char,
    mut envz2_len: size_t,
    override_: c_int,
) -> error_t {
    if envz.is_null() || envz_len.is_null() {
        return EINVAL;
    }
    if envz2.is_null() || envz2_len == 0 {
        return 0;
    }
    while envz2_len > 0 {
        // SAFETY: load destination pointer.
        let base = unsafe { *envz };
        // SAFETY: load destination length.
        let len = unsafe { *envz_len };
        // SAFETY: look up this source name in the destination.
        let old = unsafe { envz_entry(base, len, envz2) };
        // SAFETY: measure this source entry including NUL.
        let new_len = unsafe { strlen(envz2) } + 1;
        if old.is_null() {
            // SAFETY: append the whole source entry.
            let rc = unsafe { argz_append(envz, envz_len, envz2, new_len) };
            if rc != 0 {
                return rc;
            }
        } else if override_ != 0 {
            // SAFETY: remove the superseded destination entry.
            unsafe { argz_delete(envz, envz_len, old) };
            // SAFETY: append the overriding source entry.
            let rc = unsafe { argz_append(envz, envz_len, envz2, new_len) };
            if rc != 0 {
                return rc;
            }
        }
        // SAFETY: advance to the next source entry.
        unsafe {
            envz2 = envz2.add(new_len);
        }
        envz2_len -= new_len;
    }
    0
}

/// Removes name-only (null) entries (`envz_strip(3)`).
///
/// # Safety
///
/// `envz`/`envz_len` must be writable and describe a valid envz.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn envz_strip(envz: *mut *mut c_char, envz_len: *mut size_t) {
    if envz.is_null() || envz_len.is_null() {
        return;
    }
    // SAFETY: load current vector pointer.
    let base = unsafe { *envz };
    // SAFETY: load current vector length.
    let mut left = unsafe { *envz_len };
    if base.is_null() || left == 0 {
        return;
    }
    let mut entry = base;
    while left > 0 {
        // SAFETY: measure current entry.
        let entry_len = unsafe { strlen(entry) } + 1;
        left -= entry_len;
        // SAFETY: null entries have no `=`.
        let has_sep = unsafe { strchr(entry, SEP as c_int) };
        if has_sep.is_null() {
            // SAFETY: slide the remainder down over the null entry.
            unsafe {
                ptr::copy(entry.add(entry_len), entry, left);
            }
        } else {
            // SAFETY: keep this entry.
            entry = unsafe { entry.add(entry_len) };
        }
    }
    // SAFETY: publish the new length.
    unsafe {
        *envz_len = entry.offset_from(base) as size_t;
    }
}
