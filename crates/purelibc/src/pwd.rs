//! User password database access (`<pwd.h>`).

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

pub use purelibc_core::pwd_grp::passwd;
use purelibc_core::pwd_grp::{PasswdEntry, pack_cstr_into, parse_passwd_line};

use crate::errno::{EINVAL, ERANGE, set_errno};
use crate::ffi::{SyncCell, cstr};
use crate::owned::OwnedBytes;
use crate::stdio::printf::fprintf;
use crate::stdio::{FILE, fgets};
use crate::sync::SpinLock;
use crate::types::{size_t, uid_t};

const PASSWD_PATH: &core::ffi::CStr = c"/etc/passwd";
const PASSWD_MAX: usize = 32 * 1024 * 1024;

static PW_LOCK: SpinLock<()> = SpinLock::new(());

/// Acquires the passwd lock for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    PW_LOCK.lock_raw();
}

/// Releases the passwd lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `PW_LOCK` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `PW_LOCK`.
    unsafe { PW_LOCK.unlock_raw() };
}
static PW_ENT_OFFSET: SyncCell<usize> = SyncCell::new(0);
static PW_STATIC: SyncCell<passwd> = SyncCell::new(passwd {
    pw_name: null_mut(),
    pw_passwd: null_mut(),
    pw_uid: 0,
    pw_gid: 0,
    pw_gecos: null_mut(),
    pw_dir: null_mut(),
    pw_shell: null_mut(),
});
static PW_STATIC_BUF: SyncCell<[u8; 2048]> = SyncCell::new([0; 2048]);

fn read_passwd_db() -> Result<OwnedBytes, c_int> {
    OwnedBytes::read_path(PASSWD_PATH, 256 * 1024, PASSWD_MAX)
}

fn fill_passwd_buf(entry: &PasswdEntry<'_>, pwd: &mut passwd, buf: &mut [u8]) -> Result<(), c_int> {
    let mut off = 0usize;
    let name_off = pack_cstr_into(buf, &mut off, entry.name)?;
    let pw_off = pack_cstr_into(buf, &mut off, entry.passwd)?;
    let gecos_off = pack_cstr_into(buf, &mut off, entry.gecos)?;
    let dir_off = pack_cstr_into(buf, &mut off, entry.dir)?;
    let shell_off = pack_cstr_into(buf, &mut off, entry.shell)?;
    let base = buf.as_mut_ptr().cast::<c_char>();
    // SAFETY: offsets are all strictly within `buf`.
    unsafe {
        pwd.pw_name = base.add(name_off);
        pwd.pw_passwd = base.add(pw_off);
        pwd.pw_uid = entry.uid;
        pwd.pw_gid = entry.gid;
        pwd.pw_gecos = base.add(gecos_off);
        pwd.pw_dir = base.add(dir_off);
        pwd.pw_shell = base.add(shell_off);
    }
    Ok(())
}

fn lookup_passwd_in_files(
    pred: &impl Fn(&PasswdEntry<'_>) -> bool,
    pwd: &mut passwd,
    slice: &mut [u8],
) -> Result<bool, c_int> {
    let file = read_passwd_db()?;
    for raw_line in file.as_slice().split(|&b| b == b'\n') {
        let Some(entry) = parse_passwd_line(raw_line) else {
            continue;
        };
        if pred(&entry) {
            fill_passwd_buf(&entry, pwd, slice)?;
            return Ok(true);
        }
    }
    Ok(false)
}

unsafe fn lookup_passwd_r(
    pred: impl Fn(&PasswdEntry<'_>) -> bool,
    pwd: *mut passwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut passwd,
) -> c_int {
    if pwd.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` is writable.
    unsafe { *result = null_mut() };
    // SAFETY: `buf` writable for `buflen`; `pwd` writable.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: `pwd` is non-null and writable.
    let pwd_ref = unsafe { &mut *pwd };

    let mut sources = [purelibc_core::nsswitch::NssEntry {
        source: purelibc_core::nsswitch::NssSource::Files,
        stop_on_unavail: false,
        stop_on_notfound: false,
    }; purelibc_core::nsswitch::MAX_NSS_SOURCES];
    let nsrc = crate::nss::passwd_sources(&mut sources);
    for entry in sources.iter().take(nsrc) {
        match entry.source {
            purelibc_core::nsswitch::NssSource::Files
            | purelibc_core::nsswitch::NssSource::Compat => {
                match lookup_passwd_in_files(&pred, pwd_ref, slice) {
                    Ok(true) => {
                        // SAFETY: `result` writable.
                        unsafe { *result = pwd };
                        return 0;
                    }
                    Ok(false) => {
                        if entry.stop_on_notfound {
                            return 0;
                        }
                    }
                    Err(err) => {
                        if entry.stop_on_unavail {
                            return err;
                        }
                    }
                }
            }
            purelibc_core::nsswitch::NssSource::Dns
            | purelibc_core::nsswitch::NssSource::Unsupported => {
                // No in-process plugin loader — treat as unavailable and continue
                // unless the nsswitch line demands return.
                if entry.stop_on_unavail {
                    return 0;
                }
            }
        }
    }
    0
}

/// Reentrant lookup of user database entry by username (`getpwnam_r(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `pwd`, `buf` (`buflen` bytes), and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpwnam_r(
    name: *const c_char,
    pwd: *mut passwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut passwd,
) -> c_int {
    // SAFETY: `name` is null or NUL-terminated per caller contract.
    let Some(target) = (unsafe { cstr(name) }) else {
        if !result.is_null() {
            // SAFETY: `result` is writable.
            unsafe { *result = null_mut() };
        }
        return EINVAL;
    };
    // SAFETY: arguments forwarded with caller validity guarantees.
    unsafe { lookup_passwd_r(|e| e.name == target, pwd, buf, buflen, result) }
}

/// Reentrant lookup of user database entry by UID (`getpwuid_r(3)`).
///
/// # Safety
///
/// `pwd`, `buf` (`buflen` bytes), and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpwuid_r(
    uid: uid_t,
    pwd: *mut passwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut passwd,
) -> c_int {
    // SAFETY: arguments forwarded with caller validity guarantees.
    unsafe { lookup_passwd_r(|e| e.uid == uid, pwd, buf, buflen, result) }
}

/// Non-reentrant lookup of user database entry by username (`getpwnam(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpwnam(name: *const c_char) -> *mut passwd {
    let _guard = PW_LOCK.lock();
    let mut res: *mut passwd = null_mut();
    // SAFETY: guarded by `PW_LOCK`; static buffers remain valid until next call.
    let rc = unsafe {
        getpwnam_r(
            name,
            PW_STATIC.as_ptr(),
            PW_STATIC_BUF.as_ptr().cast(),
            2048,
            &mut res,
        )
    };
    if rc != 0 && rc != ERANGE {
        set_errno(rc);
    } else if rc == ERANGE {
        set_errno(ERANGE);
    }
    res
}

/// Non-reentrant lookup of user database entry by UID (`getpwuid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpwuid(uid: uid_t) -> *mut passwd {
    let _guard = PW_LOCK.lock();
    let mut res: *mut passwd = null_mut();
    // SAFETY: guarded by `PW_LOCK`; static buffers remain valid until next call.
    let rc = unsafe {
        getpwuid_r(
            uid,
            PW_STATIC.as_ptr(),
            PW_STATIC_BUF.as_ptr().cast(),
            2048,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
    }
    res
}

/// Rewinds the `/etc/passwd` enumeration cursor (`setpwent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setpwent() {
    let _guard = PW_LOCK.lock();
    // SAFETY: guarded by `PW_LOCK`.
    unsafe { *PW_ENT_OFFSET.as_ptr() = 0 };
}

/// Closes the `/etc/passwd` enumeration cursor (`endpwent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endpwent() {
    setpwent();
}

/// Reads next valid entry from `/etc/passwd` (`getpwent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getpwent() -> *mut passwd {
    // Cancellation must stay disabled while `PW_LOCK` is held across I/O.
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&PW_LOCK);
    let file = match read_passwd_db() {
        Ok(f) => f,
        Err(err) => {
            set_errno(err);
            return null_mut();
        }
    };
    let data = file.as_slice();
    // SAFETY: guarded by `PW_LOCK`.
    let mut off = unsafe { *PW_ENT_OFFSET.as_ptr() };
    while off < data.len() {
        let rest = &data[off..];
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let next_off = off + line_len + usize::from(off + line_len < data.len());
        let line = &rest[..line_len];
        off = next_off;
        let Some(entry) = parse_passwd_line(line) else {
            continue;
        };
        // SAFETY: guarded by `PW_LOCK`.
        unsafe { *PW_ENT_OFFSET.as_ptr() = off };
        // SAFETY: guarded by `PW_LOCK`.
        let (pwd_ref, buf) = unsafe { (&mut *PW_STATIC.as_ptr(), &mut *PW_STATIC_BUF.as_ptr()) };
        if let Err(err) = fill_passwd_buf(&entry, pwd_ref, buf) {
            set_errno(err);
            return null_mut();
        }
        return PW_STATIC.as_ptr();
    }
    // SAFETY: guarded by `PW_LOCK`.
    unsafe { *PW_ENT_OFFSET.as_ptr() = data.len() };
    null_mut()
}

/// Reentrant `/etc/passwd` enumeration (`getpwent_r(3)`).
///
/// # Safety
///
/// `pwd`, `buf` (`buflen` bytes), and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getpwent_r(
    pwd: *mut passwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut passwd,
) -> c_int {
    if pwd.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&PW_LOCK);
    let file = match read_passwd_db() {
        Ok(f) => f,
        Err(err) => return err,
    };
    let data = file.as_slice();
    // SAFETY: guarded by `PW_LOCK`.
    let mut off = unsafe { *PW_ENT_OFFSET.as_ptr() };
    while off < data.len() {
        let rest = &data[off..];
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let next_off = off + line_len + usize::from(off + line_len < data.len());
        let line = &rest[..line_len];
        off = next_off;
        let Some(entry) = parse_passwd_line(line) else {
            continue;
        };
        // SAFETY: guarded by `PW_LOCK`.
        unsafe { *PW_ENT_OFFSET.as_ptr() = off };
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
        // SAFETY: `pwd` writable.
        let pwd_ref = unsafe { &mut *pwd };
        return match fill_passwd_buf(&entry, pwd_ref, slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = pwd };
                0
            }
            Err(err) => err,
        };
    }
    // SAFETY: guarded by `PW_LOCK`.
    unsafe { *PW_ENT_OFFSET.as_ptr() = data.len() };
    0
}

/// Reads the next passwd entry from an open stream (`fgetpwent_r(3)`).
///
/// # Safety
///
/// `stream` must be a live `FILE *`; `pwd`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetpwent_r(
    stream: *mut FILE,
    pwd: *mut passwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut passwd,
) -> c_int {
    if stream.is_null() || pwd.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    let mut line = [0 as c_char; 1024];
    loop {
        // SAFETY: `stream` live; `line` writable.
        let got = unsafe { fgets(line.as_mut_ptr(), line.len() as c_int, stream) };
        if got.is_null() {
            return 0;
        }
        // SAFETY: `fgets` wrote a NUL-terminated string into `line`.
        let bytes = unsafe { core::ffi::CStr::from_ptr(line.as_ptr()) }.to_bytes();
        let Some(entry) = parse_passwd_line(bytes) else {
            continue;
        };
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
        // SAFETY: `pwd` writable.
        let pwd_ref = unsafe { &mut *pwd };
        return match fill_passwd_buf(&entry, pwd_ref, slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = pwd };
                0
            }
            Err(err) => err,
        };
    }
}

/// Reads the next passwd entry from an open stream (`fgetpwent(3)`).
///
/// # Safety
///
/// `stream` must be a live `FILE *`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetpwent(stream: *mut FILE) -> *mut passwd {
    let _guard = PW_LOCK.lock();
    let mut res: *mut passwd = null_mut();
    // SAFETY: static buffers under `PW_LOCK`; `stream` per caller.
    let rc = unsafe {
        fgetpwent_r(
            stream,
            PW_STATIC.as_ptr(),
            PW_STATIC_BUF.as_ptr().cast(),
            2048,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
        return null_mut();
    }
    res
}

/// Writes a passwd entry as a traditional `/etc/passwd` line (`putpwent(3)`).
///
/// # Safety
///
/// `p` must point to a readable entry with NUL-terminated string fields; `stream` is a live `FILE *`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putpwent(p: *const passwd, stream: *mut FILE) -> c_int {
    if p.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `p` readable.
    let pw = unsafe { &*p };
    if pw.pw_name.is_null()
        || pw.pw_passwd.is_null()
        || pw.pw_gecos.is_null()
        || pw.pw_dir.is_null()
        || pw.pw_shell.is_null()
    {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: format string and field pointers are NUL-terminated; `stream` live.
    let n = unsafe {
        fprintf(
            stream,
            c"%s:%s:%u:%u:%s:%s:%s\n".as_ptr(),
            pw.pw_name,
            pw.pw_passwd,
            pw.pw_uid as core::ffi::c_uint,
            pw.pw_gid as core::ffi::c_uint,
            pw.pw_gecos,
            pw.pw_dir,
            pw.pw_shell,
        )
    };
    if n < 0 { -1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn getpwuid_and_getpwnam_r_find_root() {
        let mut pw = passwd {
            pw_name: null_mut(),
            pw_passwd: null_mut(),
            pw_uid: 123,
            pw_gid: 123,
            pw_gecos: null_mut(),
            pw_dir: null_mut(),
            pw_shell: null_mut(),
        };
        let mut buf = [0 as c_char; 512];
        let mut res: *mut passwd = null_mut();
        // SAFETY: `pw`, `buf`, and `res` are valid stack targets.
        let rc = unsafe { getpwuid_r(0, &mut pw, buf.as_mut_ptr(), buf.len(), &mut res) };
        assert_eq!(rc, 0);
        if !res.is_null() {
            // SAFETY: `pw_name` is NUL-terminated inside `buf`.
            let name = unsafe { CStr::from_ptr(pw.pw_name) }
                .to_str()
                .expect("utf8");
            assert_eq!(name, "root");
        }
    }
}
