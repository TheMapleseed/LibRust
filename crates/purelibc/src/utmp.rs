//! Legacy user accounting database (`<utmp.h>`), sharing the Linux record layout with `utmpx`.

use core::ffi::{CStr, c_char, c_int, c_short};
use core::ptr::{copy_nonoverlapping, null_mut};

use crate::errno::{EINVAL, set_errno};
use crate::fcntl::{O_APPEND, O_CLOEXEC, O_CREAT, O_NOFOLLOW, O_NONBLOCK, O_WRONLY, open};
use crate::types::timeval;
use crate::sys::stat::{S_IFMT, S_IFREG, fstat};
use crate::unistd::{close, getpid, write};
use crate::utmpx::{
    DEAD_PROCESS, USER_PROCESS, endutxent, getutxent, getutxid, getutxline, pututxline, setutxent,
    ut_timeval, ut_timeval_from, utmpx, utmpxname,
};

/// Accounting record type (legacy alias of [`utmpx`]).
#[allow(non_camel_case_types)]
pub type utmp = utmpx;

/// Accounting type: system accounting (`ACCOUNTING`).
pub const ACCOUNTING: c_short = 9;

fn copy_field(dst: &mut [c_char], src: &[u8]) {
    dst.fill(0);
    let n = src.len().min(dst.len());
    for (i, &b) in src.iter().take(n).enumerate() {
        dst[i] = b as c_char;
    }
}

fn now_tv() -> ut_timeval {
    let mut tv = timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    // SAFETY: `tv` is a writable `timeval`; timezone ignored.
    let _ = unsafe { crate::time::gettimeofday(&mut tv, null_mut()) };
    ut_timeval_from(tv)
}

/// Appends `ut` to a wtmp-style file (`updwtmp(3)`).
///
/// # Safety
///
/// `wtmp_file` must be a NUL-terminated pathname; `ut` must point to a readable record.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn updwtmp(wtmp_file: *const c_char, ut: *const utmp) {
    if wtmp_file.is_null() || ut.is_null() {
        return;
    }
    // SAFETY: pathname is NUL-terminated.
    let fd = unsafe {
        open(
            wtmp_file,
            O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
            0o644,
        )
    };
    if fd < 0 {
        return;
    }
    let mut st = crate::types::stat::default();
    // SAFETY: `fd` is open; `st` is writable.
    if unsafe { fstat(fd, &raw mut st) } != 0 || (st.st_mode & S_IFMT) != S_IFREG {
        // SAFETY: `fd` opened above.
        unsafe { close(fd) };
        return;
    }
    let rec_sz = core::mem::size_of::<utmp>();
    // SAFETY: `ut` points to a full record; `fd` is open.
    let _ = unsafe { write(fd, ut.cast(), rec_sz) };
    // SAFETY: `fd` is open.
    unsafe { close(fd) };
}

/// Writes `entry` into utmp and appends it to wtmp (`login(3)`).
///
/// # Safety
///
/// `entry` must point to a readable `struct utmp`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn login(entry: *const utmp) {
    if entry.is_null() {
        return;
    }
    // SAFETY: `entry` is readable.
    let _ = unsafe { pututxline(entry) };
    // SAFETY: default wtmp path and `entry` are valid.
    unsafe { updwtmp(c"/var/log/wtmp".as_ptr(), entry) };
}

/// Marks the utmp slot matching `ut_line` as logged out (`logout(3)`).
///
/// # Safety
///
/// `ut_line` must be a NUL-terminated line name (e.g. `"tty1"`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn logout(ut_line: *const c_char) -> c_int {
    // SAFETY: null or NUL-terminated.
    let Some(line) = (unsafe {
        if ut_line.is_null() {
            None
        } else {
            Some(CStr::from_ptr(ut_line).to_bytes())
        }
    }) else {
        set_errno(EINVAL);
        return 0;
    };
    setutxent();
    let mut key = utmpx::zeroed();
    copy_field(&mut key.ut_line, line);
    // SAFETY: `key` is a local readable record.
    let found = unsafe { getutxline(&key) };
    if found.is_null() {
        endutxent();
        return 0;
    }
    // SAFETY: `found` points at the process-static utmpx buffer.
    let mut entry = unsafe { *found };
    entry.ut_type = DEAD_PROCESS;
    entry.ut_user = [0; 32];
    entry.ut_host = [0; 256];
    entry.ut_tv = now_tv();
    // SAFETY: local `entry` is a complete record.
    let wrote = unsafe { pututxline(&entry) };
    if !wrote.is_null() {
        // SAFETY: default wtmp path and local record.
        unsafe { updwtmp(c"/var/log/wtmp".as_ptr(), &entry) };
    }
    endutxent();
    i32::from(!wrote.is_null())
}

/// Appends a wtmp login/logout-style record (`logwtmp(3)`).
///
/// # Safety
///
/// `ut_line`, `ut_name`, and `ut_host` must be NUL-terminated (empty string allowed).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn logwtmp(
    ut_line: *const c_char,
    ut_name: *const c_char,
    ut_host: *const c_char,
) {
    let mut entry = utmpx::zeroed();
    entry.ut_type = if ut_name.is_null() {
        DEAD_PROCESS
    } else {
        // SAFETY: null checked above; remaining path uses CStr below.
        let name = unsafe { CStr::from_ptr(ut_name) }.to_bytes();
        if name.is_empty() {
            DEAD_PROCESS
        } else {
            USER_PROCESS
        }
    };
    entry.ut_pid = getpid();
    entry.ut_tv = now_tv();
    if !ut_line.is_null() {
        // SAFETY: NUL-terminated.
        copy_field(
            &mut entry.ut_line,
            unsafe { CStr::from_ptr(ut_line) }.to_bytes(),
        );
    }
    if !ut_name.is_null() {
        // SAFETY: NUL-terminated.
        copy_field(
            &mut entry.ut_user,
            unsafe { CStr::from_ptr(ut_name) }.to_bytes(),
        );
    }
    if !ut_host.is_null() {
        // SAFETY: NUL-terminated.
        copy_field(
            &mut entry.ut_host,
            unsafe { CStr::from_ptr(ut_host) }.to_bytes(),
        );
    }
    // SAFETY: default wtmp path and local record.
    unsafe { updwtmp(c"/var/log/wtmp".as_ptr(), &entry) };
}

/// Changes the utmp filename (`utmpname(3)`).
///
/// # Safety
///
/// `file` must be a valid NUL-terminated pathname.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn utmpname(file: *const c_char) -> c_int {
    // SAFETY: forwarded to `utmpxname`.
    unsafe { utmpxname(file) }
}

/// Rewinds the utmp stream (`setutent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setutent() {
    setutxent();
}

/// Closes the utmp stream (`endutent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endutent() {
    endutxent();
}

/// Reads the next utmp entry (`getutent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getutent() -> *mut utmp {
    getutxent()
}

/// Searches for a matching id entry (`getutid(3)`).
///
/// # Safety
///
/// `id` must point to a readable record.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutid(id: *const utmp) -> *mut utmp {
    // SAFETY: forwarded to `getutxid`.
    unsafe { getutxid(id) }
}

/// Searches for a matching line entry (`getutline(3)`).
///
/// # Safety
///
/// `line` must point to a readable record.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutline(line: *const utmp) -> *mut utmp {
    // SAFETY: forwarded to `getutxline`.
    unsafe { getutxline(line) }
}

/// Writes a utmp entry (`pututline(3)`).
///
/// # Safety
///
/// `ut` must point to a readable record.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn pututline(ut: *const utmp) -> *mut utmp {
    // SAFETY: forwarded to `pututxline`.
    unsafe { pututxline(ut) }
}

fn copy_result(src: *mut utmp, buffer: *mut utmp, result: *mut *mut utmp) -> c_int {
    if buffer.is_null() || result.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    if src.is_null() {
        // SAFETY: `result` writable.
        unsafe { *result = null_mut() };
        return -1;
    }
    // SAFETY: both point to full records; `result` writable.
    unsafe {
        copy_nonoverlapping(src, buffer, 1);
        *result = buffer;
    }
    0
}

/// Reentrant next-entry reader (`getutent_r(3)`).
///
/// # Safety
///
/// `buffer` and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutent_r(buffer: *mut utmp, result: *mut *mut utmp) -> c_int {
    copy_result(getutent(), buffer, result)
}

/// Reentrant id search (`getutid_r(3)`).
///
/// # Safety
///
/// `id` readable; `buffer` and `result` writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutid_r(
    id: *const utmp,
    buffer: *mut utmp,
    result: *mut *mut utmp,
) -> c_int {
    // SAFETY: forwarded with caller guarantees.
    let src = unsafe { getutid(id) };
    copy_result(src, buffer, result)
}

/// Reentrant line search (`getutline_r(3)`).
///
/// # Safety
///
/// `line` readable; `buffer` and `result` writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutline_r(
    line: *const utmp,
    buffer: *mut utmp,
    result: *mut *mut utmp,
) -> c_int {
    // SAFETY: forwarded with caller guarantees.
    let src = unsafe { getutline(line) };
    copy_result(src, buffer, result)
}

/// Copies a Linux `utmpx` record into a legacy `utmp` (`getutmp(3)`).
///
/// On this platform the layouts are identical.
///
/// # Safety
///
/// `ux` and `u` must be valid for read/write of one record.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutmp(ux: *const utmpx, u: *mut utmp) {
    if ux.is_null() || u.is_null() {
        return;
    }
    // SAFETY: identical Linux layouts; both pointers are valid.
    unsafe {
        copy_nonoverlapping(ux, u, 1);
    }
}

/// Copies a legacy `utmp` record into a `utmpx` (`getutmpx(3)`).
///
/// # Safety
///
/// `u` and `ux` must be valid for read/write of one record.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getutmpx(u: *const utmp, ux: *mut utmpx) {
    if u.is_null() || ux.is_null() {
        return;
    }
    // SAFETY: identical Linux layouts; both pointers are valid.
    unsafe {
        copy_nonoverlapping(u, ux, 1);
    }
}
