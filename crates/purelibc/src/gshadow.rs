//! Shadow group database (`<gshadow.h>`).

use core::ffi::{CStr, c_char, c_int};
use core::ptr::null_mut;

use purelibc_core::pwd_grp::{collect_group_members, pack_cstr_into};

use crate::errno::{EINVAL, ERANGE, set_errno};
use crate::ffi::{SyncCell, cstr};
use crate::owned::OwnedBytes;
use crate::stdio::printf::fprintf;
use crate::stdio::{FILE, fgets, fputc};
use crate::sync::SpinLock;
use crate::types::size_t;

const GSHADOW_PATH: &CStr = c"/etc/gshadow";
const GSHADOW_MAX: usize = 32 * 1024 * 1024;
const MAX_LIST: usize = 1024;

/// Shadow group entry (`struct sgrp`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sgrp {
    /// Group name.
    pub sg_namp: *mut c_char,
    /// Encrypted password.
    pub sg_passwd: *mut c_char,
    /// Administrator list.
    pub sg_adm: *mut *mut c_char,
    /// Member list.
    pub sg_mem: *mut *mut c_char,
}

struct SgEntry<'a> {
    name: &'a [u8],
    passwd: &'a [u8],
    admins: &'a [u8],
    members: &'a [u8],
}

static SG_LOCK: SpinLock<()> = SpinLock::new(());
static SG_ENT_OFFSET: SyncCell<usize> = SyncCell::new(0);
static SG_STATIC: SyncCell<sgrp> = SyncCell::new(sgrp {
    sg_namp: null_mut(),
    sg_passwd: null_mut(),
    sg_adm: null_mut(),
    sg_mem: null_mut(),
});
static SG_STATIC_BUF: SyncCell<[u8; 4096]> = SyncCell::new([0; 4096]);

fn parse_sg_line(line: &[u8]) -> Option<SgEntry<'_>> {
    let line = match line.iter().position(|&b| b == b'#').unwrap_or(line.len()) {
        0 => return None,
        n => &line[..n],
    };
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() || line.starts_with(b"#") {
        return None;
    }
    let mut parts = [0usize; 3];
    let mut n = 0usize;
    for (i, &b) in line.iter().enumerate() {
        if b == b':' {
            if n >= parts.len() {
                return None;
            }
            parts[n] = i;
            n += 1;
        }
    }
    if n != 3 {
        return None;
    }
    Some(SgEntry {
        name: &line[..parts[0]],
        passwd: &line[parts[0] + 1..parts[1]],
        admins: &line[parts[1] + 1..parts[2]],
        members: &line[parts[2] + 1..],
    })
}

fn fill_sgrp(entry: &SgEntry<'_>, out: &mut sgrp, buf: &mut [u8]) -> Result<(), c_int> {
    let mut adm = [b"".as_slice(); MAX_LIST];
    let mut mem = [b"".as_slice(); MAX_LIST];
    let acnt = collect_group_members(entry.admins, &mut adm);
    let mcnt = collect_group_members(entry.members, &mut mem);
    if acnt > MAX_LIST || mcnt > MAX_LIST {
        return Err(ERANGE);
    }

    let base_addr = buf.as_ptr() as usize;
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let align = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    let ptr_bytes = (acnt + 1 + mcnt + 1) * ptr_size;
    if align + ptr_bytes > buf.len() {
        return Err(ERANGE);
    }
    let mut off = align + ptr_bytes;
    let name_off = pack_cstr_into(buf, &mut off, entry.name)?;
    let pw_off = pack_cstr_into(buf, &mut off, entry.passwd)?;
    let mut adm_offs = [0usize; MAX_LIST];
    let mut mem_offs = [0usize; MAX_LIST];
    for i in 0..acnt {
        adm_offs[i] = pack_cstr_into(buf, &mut off, adm[i])?;
    }
    for i in 0..mcnt {
        mem_offs[i] = pack_cstr_into(buf, &mut off, mem[i])?;
    }

    let base = buf.as_mut_ptr();
    // SAFETY: `align` keeps pointer tables aligned inside `buf`.
    let adm_ptr = unsafe { base.add(align).cast::<*mut c_char>() };
    // SAFETY: second table immediately follows the first.
    let mem_ptr = unsafe { adm_ptr.add(acnt + 1) };
    for (i, &aoff) in adm_offs.iter().enumerate().take(acnt) {
        // SAFETY: offsets inside `buf`.
        unsafe { *adm_ptr.add(i) = base.add(aoff).cast() };
    }
    // SAFETY: terminating NULL.
    unsafe { *adm_ptr.add(acnt) = null_mut() };
    for (i, &moff) in mem_offs.iter().enumerate().take(mcnt) {
        // SAFETY: offsets inside `buf`.
        unsafe { *mem_ptr.add(i) = base.add(moff).cast() };
    }
    // SAFETY: terminating NULL.
    unsafe { *mem_ptr.add(mcnt) = null_mut() };

    // SAFETY: name/passwd offsets inside `buf`.
    unsafe {
        out.sg_namp = base.add(name_off).cast();
        out.sg_passwd = base.add(pw_off).cast();
        out.sg_adm = adm_ptr;
        out.sg_mem = mem_ptr;
    }
    Ok(())
}

fn read_db() -> Result<OwnedBytes, c_int> {
    OwnedBytes::read_path(GSHADOW_PATH, 64 * 1024, GSHADOW_MAX)
}

/// Rewinds `/etc/gshadow` (`setsgent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setsgent() {
    let (_cancel, _g) = crate::pthread::cancel_safe_lock(&SG_LOCK);
    // SAFETY: guarded by `SG_LOCK`.
    unsafe { *SG_ENT_OFFSET.as_ptr() = 0 };
}

/// Closes `/etc/gshadow` enumeration (`endsgent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endsgent() {
    setsgent();
}

/// Reentrant next shadow-group entry (`getsgent_r(3)`).
///
/// # Safety
///
/// `result_buf`, `buffer`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getsgent_r(
    result_buf: *mut sgrp,
    buffer: *mut c_char,
    buflen: size_t,
    result: *mut *mut sgrp,
) -> c_int {
    if result_buf.is_null() || buffer.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    let file = match read_db() {
        Ok(f) => f,
        Err(err) => return err,
    };
    let data = file.as_slice();
    let (_cancel, _g) = crate::pthread::cancel_safe_lock(&SG_LOCK);
    // SAFETY: guarded by `SG_LOCK`.
    let mut off = unsafe { *SG_ENT_OFFSET.as_ptr() };
    while off < data.len() {
        let rest = &data[off..];
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let next = off + line_len + usize::from(off + line_len < data.len());
        let line = &rest[..line_len];
        off = next;
        let Some(entry) = parse_sg_line(line) else {
            continue;
        };
        // SAFETY: guarded by `SG_LOCK`.
        unsafe { *SG_ENT_OFFSET.as_ptr() = off };
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buflen) };
        // SAFETY: `result_buf` writable.
        let out = unsafe { &mut *result_buf };
        return match fill_sgrp(&entry, out, slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = result_buf };
                0
            }
            Err(err) => err,
        };
    }
    // SAFETY: guarded by `SG_LOCK`.
    unsafe { *SG_ENT_OFFSET.as_ptr() = data.len() };
    0
}

/// Next shadow-group entry (`getsgent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getsgent() -> *mut sgrp {
    let mut res: *mut sgrp = null_mut();
    // SAFETY: static buffers under lock taken inside `getsgent_r`.
    let rc = unsafe {
        getsgent_r(
            SG_STATIC.as_ptr(),
            SG_STATIC_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
        return null_mut();
    }
    res
}

/// Reentrant lookup by name (`getsgnam_r(3)`).
///
/// # Safety
///
/// `name` NUL-terminated; buffers writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getsgnam_r(
    name: *const c_char,
    result_buf: *mut sgrp,
    buffer: *mut c_char,
    buflen: size_t,
    result: *mut *mut sgrp,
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
        Err(err) => return err,
    };
    for line in file.as_slice().split(|&b| b == b'\n') {
        let Some(entry) = parse_sg_line(line) else {
            continue;
        };
        if entry.name != target {
            continue;
        }
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buflen) };
        // SAFETY: writable.
        let out = unsafe { &mut *result_buf };
        return match fill_sgrp(&entry, out, slice) {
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

/// Lookup by name (`getsgnam(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getsgnam(name: *const c_char) -> *mut sgrp {
    let (_cancel, _g) = crate::pthread::cancel_safe_lock(&SG_LOCK);
    let mut res: *mut sgrp = null_mut();
    // SAFETY: static buffers under lock; `name` per caller.
    let rc = unsafe {
        getsgnam_r(
            name,
            SG_STATIC.as_ptr(),
            SG_STATIC_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
        return null_mut();
    }
    res
}

/// Parse a line into a shadow-group entry (`sgetsgent_r(3)`).
///
/// # Safety
///
/// `string` NUL-terminated; buffers writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sgetsgent_r(
    string: *const c_char,
    result_buf: *mut sgrp,
    buffer: *mut c_char,
    buflen: size_t,
    result: *mut *mut sgrp,
) -> c_int {
    if result_buf.is_null() || buffer.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    // SAFETY: null or NUL-terminated.
    let Some(bytes) = (unsafe { cstr(string) }) else {
        return EINVAL;
    };
    let Some(entry) = parse_sg_line(bytes) else {
        return 0;
    };
    // SAFETY: caller buffer writable.
    let slice = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buflen) };
    // SAFETY: writable.
    let out = unsafe { &mut *result_buf };
    match fill_sgrp(&entry, out, slice) {
        Ok(()) => {
            // SAFETY: writable.
            unsafe { *result = result_buf };
            0
        }
        Err(err) => err,
    }
}

/// Parse a line into a static shadow-group entry (`sgetsgent(3)`).
///
/// # Safety
///
/// `string` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sgetsgent(string: *const c_char) -> *mut sgrp {
    let (_cancel, _g) = crate::pthread::cancel_safe_lock(&SG_LOCK);
    let mut res: *mut sgrp = null_mut();
    // SAFETY: static buffers under lock.
    let rc = unsafe {
        sgetsgent_r(
            string,
            SG_STATIC.as_ptr(),
            SG_STATIC_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
        return null_mut();
    }
    res
}

/// Reentrant read from a stream (`fgetsgent_r(3)`).
///
/// # Safety
///
/// `stream` live `FILE *`; buffers writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetsgent_r(
    stream: *mut FILE,
    result_buf: *mut sgrp,
    buffer: *mut c_char,
    buflen: size_t,
    result: *mut *mut sgrp,
) -> c_int {
    if stream.is_null() || result_buf.is_null() || buffer.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    let mut line = [0 as c_char; 1024];
    loop {
        // SAFETY: `stream` live; `line` writable.
        let got = unsafe { fgets(line.as_mut_ptr(), line.len() as c_int, stream) };
        if got.is_null() {
            return 0;
        }
        // SAFETY: `fgets` NUL-terminated `line`.
        let bytes = unsafe { CStr::from_ptr(line.as_ptr()) }.to_bytes();
        let Some(entry) = parse_sg_line(bytes) else {
            continue;
        };
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buflen) };
        // SAFETY: writable.
        let out = unsafe { &mut *result_buf };
        return match fill_sgrp(&entry, out, slice) {
            Ok(()) => {
                // SAFETY: writable.
                unsafe { *result = result_buf };
                0
            }
            Err(err) => err,
        };
    }
}

/// Read next shadow-group entry from a stream (`fgetsgent(3)`).
///
/// # Safety
///
/// `stream` must be a live `FILE *`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetsgent(stream: *mut FILE) -> *mut sgrp {
    let (_cancel, _g) = crate::pthread::cancel_safe_lock(&SG_LOCK);
    let mut res: *mut sgrp = null_mut();
    // SAFETY: static buffers under lock; `stream` per caller.
    let rc = unsafe {
        fgetsgent_r(
            stream,
            SG_STATIC.as_ptr(),
            SG_STATIC_BUF.as_ptr().cast(),
            4096,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
        return null_mut();
    }
    res
}

fn write_list(stream: *mut FILE, list: *mut *mut c_char) -> bool {
    if list.is_null() {
        return true;
    }
    let mut i = 0isize;
    let mut first = true;
    loop {
        // SAFETY: NULL-terminated list of C strings.
        let p = unsafe { *list.offset(i) };
        if p.is_null() {
            break;
        }
        if !first {
            // SAFETY: live stream.
            if unsafe { fputc(b',' as c_int, stream) } < 0 {
                return false;
            }
        }
        first = false;
        // SAFETY: `p` NUL-terminated; stream live.
        if unsafe { fprintf(stream, c"%s".as_ptr(), p) } < 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Writes a shadow-group entry (`putsgent(3)`).
///
/// # Safety
///
/// `g` readable with NUL-terminated fields; `stream` live.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putsgent(g: *const sgrp, stream: *mut FILE) -> c_int {
    if g.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `g` readable.
    let sg = unsafe { &*g };
    if sg.sg_namp.is_null() || sg.sg_passwd.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: fields NUL-terminated; stream live.
    if unsafe { fprintf(stream, c"%s:%s:".as_ptr(), sg.sg_namp, sg.sg_passwd) } < 0 {
        return -1;
    }
    if !write_list(stream, sg.sg_adm) {
        return -1;
    }
    // SAFETY: live stream.
    if unsafe { fputc(b':' as c_int, stream) } < 0 {
        return -1;
    }
    if !write_list(stream, sg.sg_mem) {
        return -1;
    }
    // SAFETY: live stream.
    if unsafe { fputc(b'\n' as c_int, stream) } < 0 {
        return -1;
    }
    0
}
