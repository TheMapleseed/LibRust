//! Mail alias database (`<aliases.h>`).

use core::ffi::{CStr, c_char, c_int};
use core::ptr::null_mut;

use purelibc_core::pwd_grp::pack_cstr_into;

use crate::errno::{EINVAL, ERANGE};
use crate::ffi::{SyncCell, cstr};
use crate::owned::OwnedBytes;
use crate::sync::SpinLock;
use crate::types::size_t;

const ALIAS_PATH: &CStr = c"/etc/aliases";
const ALIAS_MAX: usize = 8 * 1024 * 1024;
const MAX_MEMBERS: usize = 256;

/// Alias database entry (`struct aliasent`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct aliasent {
    /// Alias name.
    pub alias_name: *mut c_char,
    /// Number of members.
    pub alias_members_len: size_t,
    /// Member list.
    pub alias_members: *mut *mut c_char,
    /// Nonzero when the alias is local.
    pub alias_local: c_int,
}

struct AliasLine<'a> {
    name: &'a [u8],
    members: &'a [u8],
    local: bool,
}

static AL_LOCK: SpinLock<()> = SpinLock::new(());
static AL_OFF: SyncCell<usize> = SyncCell::new(0);
static AL_STATIC: SyncCell<aliasent> = SyncCell::new(aliasent {
    alias_name: null_mut(),
    alias_members_len: 0,
    alias_members: null_mut(),
    alias_local: 0,
});
static AL_BUF: SyncCell<[u8; 4096]> = SyncCell::new([0; 4096]);

fn trim_bytes(mut s: &[u8]) -> &[u8] {
    while s.first().is_some_and(|b| b.is_ascii_whitespace()) {
        s = &s[1..];
    }
    while s.last().is_some_and(|b| b.is_ascii_whitespace()) {
        s = &s[..s.len() - 1];
    }
    s
}

fn parse_alias_line(line: &[u8]) -> Option<AliasLine<'_>> {
    let line = match line.iter().position(|&b| b == b'#').unwrap_or(line.len()) {
        0 => return None,
        n => &line[..n],
    };
    let line = trim_bytes(line);
    if line.is_empty() {
        return None;
    }
    let colon = line.iter().position(|&b| b == b':')?;
    let name = trim_bytes(&line[..colon]);
    let members = trim_bytes(&line[colon + 1..]);
    if name.is_empty() {
        return None;
    }
    Some(AliasLine {
        name,
        members,
        local: true,
    })
}

fn split_members<'a>(raw: &'a [u8], out: &mut [&'a [u8]; MAX_MEMBERS]) -> usize {
    let mut n = 0usize;
    for part in raw.split(|&b| b == b',') {
        let m = trim_bytes(part);
        if m.is_empty() {
            continue;
        }
        if n >= out.len() {
            break;
        }
        out[n] = m;
        n += 1;
    }
    n
}

fn fill_alias(entry: &AliasLine<'_>, out: &mut aliasent, buf: &mut [u8]) -> Result<(), c_int> {
    let mut members = [b"".as_slice(); MAX_MEMBERS];
    let mcnt = split_members(entry.members, &mut members);
    let base_addr = buf.as_ptr() as usize;
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let align = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    let ptr_bytes = (mcnt + 1) * ptr_size;
    if align + ptr_bytes > buf.len() {
        return Err(ERANGE);
    }
    let mut off = align + ptr_bytes;
    let name_off = pack_cstr_into(buf, &mut off, entry.name)?;
    let mut mem_offs = [0usize; MAX_MEMBERS];
    for i in 0..mcnt {
        mem_offs[i] = pack_cstr_into(buf, &mut off, members[i])?;
    }
    let base = buf.as_mut_ptr();
    // SAFETY: aligned pointer table inside `buf`.
    let mem_ptr = unsafe { base.add(align).cast::<*mut c_char>() };
    for (i, &moff) in mem_offs.iter().enumerate().take(mcnt) {
        // SAFETY: offsets inside `buf`.
        unsafe { *mem_ptr.add(i) = base.add(moff).cast() };
    }
    // SAFETY: terminating NULL.
    unsafe { *mem_ptr.add(mcnt) = null_mut() };
    // SAFETY: name offset inside `buf`.
    unsafe {
        out.alias_name = base.add(name_off).cast();
        out.alias_members_len = mcnt;
        out.alias_members = mem_ptr;
        out.alias_local = c_int::from(entry.local);
    }
    Ok(())
}

fn read_db() -> Result<OwnedBytes, c_int> {
    OwnedBytes::read_path(ALIAS_PATH, 4096, ALIAS_MAX)
}

/// Opens/rewinds the alias database (`setaliasent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setaliasent() {
    let _g = AL_LOCK.lock();
    // SAFETY: guarded by `AL_LOCK`.
    unsafe { *AL_OFF.as_ptr() = 0 };
}

/// Closes the alias database (`endaliasent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endaliasent() {
    setaliasent();
}

/// Reentrant next alias entry (`getaliasent_r(3)`).
///
/// # Safety
///
/// Buffers must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getaliasent_r(
    result_buf: *mut aliasent,
    buffer: *mut c_char,
    buflen: size_t,
    result: *mut *mut aliasent,
) -> c_int {
    if result_buf.is_null() || buffer.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    let file = match read_db() {
        Ok(f) => f,
        Err(crate::errno::ENOENT) => return 0,
        Err(err) => return err,
    };
    let data = file.as_slice();
    let _g = AL_LOCK.lock();
    // SAFETY: guarded.
    let mut off = unsafe { *AL_OFF.as_ptr() };
    while off < data.len() {
        let rest = &data[off..];
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let next = off + line_len + usize::from(off + line_len < data.len());
        let line = &rest[..line_len];
        off = next;
        let Some(entry) = parse_alias_line(line) else {
            continue;
        };
        // SAFETY: guarded.
        unsafe { *AL_OFF.as_ptr() = off };
        // SAFETY: caller buffer.
        let slice = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buflen) };
        // SAFETY: writable.
        let out = unsafe { &mut *result_buf };
        return match fill_alias(&entry, out, slice) {
            Ok(()) => {
                // SAFETY: writable.
                unsafe { *result = result_buf };
                0
            }
            Err(err) => err,
        };
    }
    // SAFETY: guarded.
    unsafe { *AL_OFF.as_ptr() = data.len() };
    0
}

/// Next alias entry (`getaliasent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getaliasent() -> *mut aliasent {
    let mut res: *mut aliasent = null_mut();
    // SAFETY: static buffers.
    let rc = unsafe { getaliasent_r(AL_STATIC.as_ptr(), AL_BUF.as_ptr().cast(), 4096, &mut res) };
    if rc != 0 {
        return null_mut();
    }
    res
}

/// Reentrant alias lookup by name (`getaliasbyname_r(3)`).
///
/// # Safety
///
/// `name` NUL-terminated; buffers writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getaliasbyname_r(
    name: *const c_char,
    result_buf: *mut aliasent,
    buffer: *mut c_char,
    buflen: size_t,
    result: *mut *mut aliasent,
) -> c_int {
    if result_buf.is_null() || buffer.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    // SAFETY: null or NUL-terminated.
    let Some(target) = (unsafe { cstr(name) }) else {
        return EINVAL;
    };
    let file = match read_db() {
        Ok(f) => f,
        Err(crate::errno::ENOENT) => return 0,
        Err(err) => return err,
    };
    for line in file.as_slice().split(|&b| b == b'\n') {
        let Some(entry) = parse_alias_line(line) else {
            continue;
        };
        if entry.name != target {
            continue;
        }
        // SAFETY: caller buffer.
        let slice = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buflen) };
        // SAFETY: writable.
        let out = unsafe { &mut *result_buf };
        return match fill_alias(&entry, out, slice) {
            Ok(()) => {
                // SAFETY: writable.
                unsafe { *result = result_buf };
                0
            }
            Err(err) => err,
        };
    }
    0
}

/// Alias lookup by name (`getaliasbyname(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getaliasbyname(name: *const c_char) -> *mut aliasent {
    let _g = AL_LOCK.lock();
    let mut res: *mut aliasent = null_mut();
    // SAFETY: static buffers; `name` per caller.
    let rc = unsafe {
        getaliasbyname_r(
            name,
            AL_STATIC.as_ptr(),
            AL_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        return null_mut();
    }
    res
}
