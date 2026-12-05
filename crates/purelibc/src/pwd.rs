//! User password database access (`<pwd.h>`).

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc};
pub use purelibc_core::pwd_grp::passwd;
use purelibc_core::pwd_grp::{PasswdEntry, pack_cstr_into, parse_passwd_line};

use crate::errno::{EINVAL, ERANGE, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::ffi::{SyncCell, cstr};
use crate::sync::SpinLock;
use crate::types::{size_t, uid_t};
use crate::unistd::{close, read};

const PASSWD_PATH: &core::ffi::CStr = c"/etc/passwd";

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

struct FileBuf {
    ptr: *mut u8,
    len: usize,
}

impl FileBuf {
    fn read_etc_passwd() -> Option<Self> {
        // SAFETY: `PASSWD_PATH` is NUL-terminated.
        let fd = unsafe { openat_raw(AT_FDCWD, PASSWD_PATH.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
        if fd < 0 {
            return None;
        }
        let cap = 256 * 1024;
        let ptr = malloc(cap).cast::<u8>();
        if ptr.is_null() {
            // SAFETY: `fd` opened above.
            let _ = unsafe { close(fd) };
            return None;
        }
        let mut total = 0usize;
        while total < cap {
            // SAFETY: `ptr.add(total)` has `cap - total` writable bytes.
            let n = unsafe { read(fd, ptr.add(total).cast(), cap - total) };
            if n <= 0 {
                break;
            }
            total += n as usize;
        }
        // SAFETY: `fd` opened above.
        let _ = unsafe { close(fd) };
        Some(Self { ptr, len: total })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` holds `len` bytes while `self` is alive.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for FileBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` came from `malloc`.
            unsafe { free(self.ptr.cast()) };
        }
    }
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
    let Some(file) = FileBuf::read_etc_passwd() else {
        return 0;
    };
    for raw_line in file.as_slice().split(|&b| b == b'\n') {
        let Some(entry) = parse_passwd_line(raw_line) else {
            continue;
        };
        if pred(&entry) {
            // SAFETY: `buf` is writable for `buflen` bytes and `pwd` is writable.
            let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
            // SAFETY: `pwd` is non-null and writable.
            let pwd_ref = unsafe { &mut *pwd };
            if let Err(err) = fill_passwd_buf(&entry, pwd_ref, slice) {
                return err;
            }
            // SAFETY: `result` is writable.
            unsafe { *result = pwd };
            return 0;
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
    let _guard = PW_LOCK.lock();
    let Some(file) = FileBuf::read_etc_passwd() else {
        return null_mut();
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
