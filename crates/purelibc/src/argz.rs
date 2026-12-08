//! `\0`-separated argument vectors (`<argz.h>`).

use core::ffi::{c_char, c_int, c_uint};
use core::ptr::{self, null_mut};

use crate::errno::{EINVAL, ENOMEM};
use crate::ffi::cstr;
use crate::malloc::{free, malloc, realloc};
use crate::string::{strchr, strlen};
use crate::types::size_t;

#[allow(non_camel_case_types)]
type error_t = c_int;

fn grow(argz: &mut *mut c_char, argz_len: &mut size_t, add: &[u8]) -> error_t {
    let new_len = argz_len.saturating_add(add.len());
    let mem = if argz.is_null() {
        malloc(new_len.max(1))
    } else {
        // SAFETY: `*argz` came from malloc/realloc for `*argz_len` bytes.
        unsafe { realloc((*argz).cast(), new_len.max(1)) }
    }
    .cast::<c_char>();
    if mem.is_null() {
        return ENOMEM;
    }
    if !add.is_empty() {
        // SAFETY: `mem` is writable for `new_len`; copy the appended bytes.
        unsafe {
            ptr::copy_nonoverlapping(add.as_ptr().cast::<c_char>(), mem.add(*argz_len), add.len());
        }
    }
    *argz = mem;
    *argz_len = new_len;
    0
}

fn append_entry(argz: &mut *mut c_char, argz_len: &mut size_t, s: &[u8]) -> error_t {
    let rc = grow(argz, argz_len, s);
    if rc != 0 {
        return rc;
    }
    grow(argz, argz_len, &[0])
}

/// Builds an argz vector from a UNIX `argv` (`argz_create(3)`).
///
/// # Safety
///
/// `argv` must be a NULL-terminated pointer array of NUL-terminated strings;
/// `argz`/`len` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_create(
    argv: *const *mut c_char,
    argz: *mut *mut c_char,
    len: *mut size_t,
) -> error_t {
    if argz.is_null() || len.is_null() {
        return EINVAL;
    }
    // SAFETY: clear outputs first.
    unsafe {
        *argz = null_mut();
        *len = 0;
    }
    if argv.is_null() {
        return 0;
    }
    let mut owned = null_mut::<c_char>();
    let mut owned_len = 0usize;
    let mut i = 0usize;
    loop {
        // SAFETY: `argv` is NULL-terminated.
        let p = unsafe { *argv.add(i) };
        if p.is_null() {
            break;
        }
        // SAFETY: each entry is a NUL-terminated C string.
        let Some(bytes) = (unsafe { cstr(p) }) else {
            break;
        };
        let rc = append_entry(&mut owned, &mut owned_len, bytes);
        if rc != 0 {
            // SAFETY: free partial result.
            unsafe { free(owned.cast()) };
            return rc;
        }
        i += 1;
    }
    // SAFETY: publish the vector.
    unsafe {
        *argz = owned;
        *len = owned_len;
    }
    0
}

/// Builds an argz vector from a `sep`-separated list (`argz_create_sep(3)`).
///
/// # Safety
///
/// `string` must be NUL-terminated; `argz`/`len` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_create_sep(
    string: *const c_char,
    sep: c_int,
    argz: *mut *mut c_char,
    len: *mut size_t,
) -> error_t {
    if argz.is_null() || len.is_null() {
        return EINVAL;
    }
    // SAFETY: clear outputs.
    unsafe {
        *argz = null_mut();
        *len = 0;
    }
    // SAFETY: `string` is null or NUL-terminated.
    let Some(bytes) = (unsafe { cstr(string) }) else {
        return 0;
    };
    let sep = sep as u8;
    let mut owned = null_mut::<c_char>();
    let mut owned_len = 0usize;
    for part in bytes.split(|&b| b == sep) {
        let rc = append_entry(&mut owned, &mut owned_len, part);
        if rc != 0 {
            // SAFETY: free partial result.
            unsafe { free(owned.cast()) };
            return rc;
        }
    }
    // SAFETY: publish.
    unsafe {
        *argz = owned;
        *len = owned_len;
    }
    0
}

/// Counts entries in an argz vector (`argz_count(3)`).
///
/// # Safety
///
/// `argz` must be readable for `len` bytes when `len > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_count(argz: *const c_char, len: size_t) -> size_t {
    if argz.is_null() || len == 0 {
        return 0;
    }
    let mut count = 0usize;
    let mut i = 0usize;
    while i < len {
        // SAFETY: walk the `len`-byte vector.
        if unsafe { *argz.add(i) } == 0 {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Fills `argv` with pointers into `argz` (`argz_extract(3)`).
///
/// # Safety
///
/// `argv` must have room for `argz_count(argz, len) + 1` pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_extract(argz: *const c_char, len: size_t, argv: *mut *mut c_char) {
    if argv.is_null() {
        return;
    }
    if argz.is_null() || len == 0 {
        // SAFETY: terminate.
        unsafe { *argv = null_mut() };
        return;
    }
    let mut out = 0usize;
    let mut i = 0usize;
    let mut start = 0usize;
    while i < len {
        // SAFETY: walk entries.
        if unsafe { *argz.add(i) } == 0 {
            // SAFETY: store pointer to the entry start.
            unsafe { *argv.add(out) = argz.add(start).cast_mut() };
            out += 1;
            start = i + 1;
        }
        i += 1;
    }
    // SAFETY: NULL-terminate argv.
    unsafe { *argv.add(out) = null_mut() };
}

/// Replaces interior NULs with `sep` (`argz_stringify(3)`).
///
/// # Safety
///
/// `argz` must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_stringify(argz: *mut c_char, len: size_t, sep: c_int) {
    if argz.is_null() || len == 0 {
        return;
    }
    let sep = sep as c_char;
    let mut i = 0usize;
    while i + 1 < len {
        // SAFETY: read interior byte.
        let ch = unsafe { *argz.add(i) };
        if ch == 0 {
            // SAFETY: rewrite interior terminator.
            unsafe { *argz.add(i) = sep };
        }
        i += 1;
    }
}

/// Appends `buf_len` bytes from `buf` (`argz_append(3)`).
///
/// # Safety
///
/// `argz`/`argz_len` must be writable; `buf` readable for `buf_len` when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_append(
    argz: *mut *mut c_char,
    argz_len: *mut size_t,
    buf: *const c_char,
    buf_len: size_t,
) -> error_t {
    if argz.is_null() || argz_len.is_null() {
        return EINVAL;
    }
    if buf_len == 0 {
        return 0;
    }
    if buf.is_null() {
        return EINVAL;
    }
    // SAFETY: `buf` is readable for `buf_len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), buf_len) };
    // SAFETY: load current vector pointer.
    let mut owned = unsafe { *argz };
    // SAFETY: load current vector length.
    let mut owned_len = unsafe { *argz_len };
    let rc = grow(&mut owned, &mut owned_len, slice);
    // SAFETY: publish.
    unsafe {
        *argz = owned;
        *argz_len = owned_len;
    }
    rc
}

/// Appends a NUL-terminated `str` including its terminator (`argz_add(3)`).
///
/// # Safety
///
/// See [`argz_append`]; `str` must be NUL-terminated when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_add(
    argz: *mut *mut c_char,
    argz_len: *mut size_t,
    s: *const c_char,
) -> error_t {
    if s.is_null() {
        return EINVAL;
    }
    // SAFETY: measure and include the terminator.
    let n = unsafe { strlen(s) } + 1;
    // SAFETY: forwarded.
    unsafe { argz_append(argz, argz_len, s, n) }
}

/// Appends a `delim`-separated list (`argz_add_sep(3)`).
///
/// # Safety
///
/// See [`argz_create_sep`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_add_sep(
    argz: *mut *mut c_char,
    argz_len: *mut size_t,
    string: *const c_char,
    delim: c_int,
) -> error_t {
    if argz.is_null() || argz_len.is_null() {
        return EINVAL;
    }
    let mut tmp: *mut c_char = null_mut();
    let mut tmp_len = 0usize;
    // SAFETY: build a temporary argz from the separated string.
    let rc = unsafe { argz_create_sep(string, delim, &raw mut tmp, &raw mut tmp_len) };
    if rc != 0 {
        return rc;
    }
    if tmp_len == 0 {
        return 0;
    }
    // SAFETY: append the temporary vector bytes.
    let rc = unsafe { argz_append(argz, argz_len, tmp, tmp_len) };
    // SAFETY: free the temporary.
    unsafe { free(tmp.cast()) };
    rc
}

/// Deletes `entry` from the vector when present (`argz_delete(3)`).
///
/// # Safety
///
/// `entry` must be null or point inside `*argz`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_delete(
    argz: *mut *mut c_char,
    argz_len: *mut size_t,
    entry: *mut c_char,
) {
    if argz.is_null() || argz_len.is_null() || entry.is_null() {
        return;
    }
    // SAFETY: load current vector pointer.
    let base = unsafe { *argz };
    // SAFETY: load current vector length.
    let len = unsafe { *argz_len };
    if base.is_null() || len == 0 {
        return;
    }
    // SAFETY: end of the vector.
    let end = unsafe { base.add(len) };
    if entry < base || entry >= end {
        return;
    }
    // SAFETY: measure the entry including its NUL.
    let entry_len = unsafe { strlen(entry) } + 1;
    // SAFETY: entry is inside `[base, end)`.
    let offset = unsafe { entry.offset_from(base) as usize };
    let rest = len - offset - entry_len;
    if rest > 0 {
        // SAFETY: slide the tail down over the removed entry.
        unsafe {
            ptr::copy(base.add(offset + entry_len), base.add(offset), rest);
        }
    }
    let new_len = len - entry_len;
    if new_len == 0 {
        // SAFETY: free empty vector.
        unsafe {
            free(base.cast());
            *argz = null_mut();
            *argz_len = 0;
        }
        return;
    }
    // SAFETY: shrink allocation; failure keeps the larger block.
    let shrunk = unsafe { realloc(base.cast(), new_len) }.cast::<c_char>();
    // SAFETY: publish.
    unsafe {
        *argz = if shrunk.is_null() { base } else { shrunk };
        *argz_len = new_len;
    }
}

/// Inserts `entry` before `before` (`argz_insert(3)`).
///
/// # Safety
///
/// `before` must be null or point inside `*argz`; `entry` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_insert(
    argz: *mut *mut c_char,
    argz_len: *mut size_t,
    before: *mut c_char,
    entry: *const c_char,
) -> error_t {
    if argz.is_null() || argz_len.is_null() || entry.is_null() {
        return EINVAL;
    }
    if before.is_null() {
        // SAFETY: append when `before` is null.
        return unsafe { argz_add(argz, argz_len, entry) };
    }
    // SAFETY: load current vector pointer.
    let base = unsafe { *argz };
    // SAFETY: load current vector length.
    let len = unsafe { *argz_len };
    let end = if base.is_null() {
        null_mut()
    } else {
        // SAFETY: end of the vector.
        unsafe { base.add(len) }
    };
    if base.is_null() || before < base || before >= end {
        return EINVAL;
    }
    // SAFETY: measure new entry.
    let entry_len = unsafe { strlen(entry) } + 1;
    // SAFETY: `before` is inside `[base, end)`.
    let offset = unsafe { before.offset_from(base) as usize };
    let new_len = len + entry_len;
    // SAFETY: grow the existing allocation.
    let mem = unsafe { realloc(base.cast(), new_len) }.cast::<c_char>();
    if mem.is_null() {
        return ENOMEM;
    }
    // SAFETY: make room and copy the new entry.
    unsafe {
        ptr::copy(mem.add(offset), mem.add(offset + entry_len), len - offset);
        ptr::copy_nonoverlapping(entry, mem.add(offset), entry_len);
        *argz = mem;
        *argz_len = new_len;
    }
    0
}

/// Returns the next entry after `entry` (`argz_next(3)`).
///
/// # Safety
///
/// `argz` must be readable for `argz_len` bytes; `entry` null or inside it.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_next(
    argz: *const c_char,
    argz_len: size_t,
    entry: *const c_char,
) -> *mut c_char {
    if argz.is_null() || argz_len == 0 {
        return null_mut();
    }
    if entry.is_null() {
        return argz.cast_mut();
    }
    // SAFETY: end of the vector.
    let end = unsafe { argz.add(argz_len) };
    if entry < argz || entry >= end {
        return null_mut();
    }
    // SAFETY: find the end of the current entry.
    let next = unsafe { strchr(entry, 0) };
    if next.is_null() {
        return null_mut();
    }
    // SAFETY: advance past the NUL.
    let next = unsafe { next.add(1) };
    if (next as usize) >= (end as usize) {
        null_mut()
    } else {
        next
    }
}

/// Replaces occurrences of `str` with `with` (`argz_replace(3)`).
///
/// # Safety
///
/// `str`/`with` must be NUL-terminated; `argz`/`argz_len` writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn argz_replace(
    argz: *mut *mut c_char,
    argz_len: *mut size_t,
    s: *const c_char,
    with: *const c_char,
    replace_count: *mut c_uint,
) -> error_t {
    if argz.is_null() || argz_len.is_null() || s.is_null() || with.is_null() {
        return EINVAL;
    }
    // SAFETY: measure needle.
    let needle = unsafe { cstr(s) }.unwrap_or(b"");
    // SAFETY: measure replacement.
    let replacement = unsafe { cstr(with) }.unwrap_or(b"");
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0u32;
    let mut out = null_mut::<c_char>();
    let mut out_len = 0usize;
    let mut entry = null_mut();
    loop {
        // SAFETY: load source vector pointer.
        let base = unsafe { *argz };
        // SAFETY: load source vector length.
        let len = unsafe { *argz_len };
        // SAFETY: iterate source entries.
        entry = unsafe { argz_next(base, len, entry) };
        if entry.is_null() {
            break;
        }
        // SAFETY: current entry without terminator.
        let entry_bytes = unsafe { cstr(entry) }.unwrap_or(b"");
        let mut rebuilt = null_mut::<c_char>();
        let mut rebuilt_len = 0usize;
        let mut pos = 0usize;
        while pos < entry_bytes.len() {
            if let Some(rel) = find_subslice(&entry_bytes[pos..], needle) {
                let abs = pos + rel;
                let rc = grow(&mut rebuilt, &mut rebuilt_len, &entry_bytes[pos..abs]);
                if rc != 0 {
                    // SAFETY: free partial rebuilds from this call.
                    unsafe {
                        free(rebuilt.cast());
                        free(out.cast());
                    }
                    return rc;
                }
                let rc = grow(&mut rebuilt, &mut rebuilt_len, replacement);
                if rc != 0 {
                    // SAFETY: free partial rebuilds from this call.
                    unsafe {
                        free(rebuilt.cast());
                        free(out.cast());
                    }
                    return rc;
                }
                pos = abs + needle.len();
                count += 1;
            } else {
                let rc = grow(&mut rebuilt, &mut rebuilt_len, &entry_bytes[pos..]);
                if rc != 0 {
                    // SAFETY: free partial rebuilds from this call.
                    unsafe {
                        free(rebuilt.cast());
                        free(out.cast());
                    }
                    return rc;
                }
                break;
            }
        }
        let slice = if rebuilt.is_null() {
            &[][..]
        } else {
            // SAFETY: `rebuilt` holds `rebuilt_len` initialized bytes.
            unsafe { core::slice::from_raw_parts(rebuilt.cast::<u8>(), rebuilt_len) }
        };
        let rc = append_entry(&mut out, &mut out_len, slice);
        // SAFETY: `rebuilt` came from `grow`/`malloc` in this loop.
        unsafe { free(rebuilt.cast()) };
        if rc != 0 {
            // SAFETY: free the partial output vector.
            unsafe { free(out.cast()) };
            return rc;
        }
    }
    // SAFETY: free old vector and publish the replacement.
    unsafe {
        free((*argz).cast());
        *argz = out;
        *argz_len = out_len;
    }
    if !replace_count.is_null() {
        // SAFETY: publish replacement count.
        unsafe { *replace_count = (*replace_count).saturating_add(count) };
    }
    0
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

c_function_alias! {
    "__argz_count" => argz_count,
    "__argz_next" => argz_next,
    "__argz_stringify" => argz_stringify,
    "__argz_create" => argz_create,
    "__argz_extract" => argz_extract,
}
