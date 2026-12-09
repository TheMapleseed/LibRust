//! Shadow password database access (`<shadow.h>`).

use core::ffi::{CStr, c_char, c_int};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicI32, Ordering};

pub use purelibc_core::pwd_grp::spwd;
use purelibc_core::pwd_grp::{ShadowEntry, pack_cstr_into, parse_shadow_line};

use crate::errno::{EINVAL, ENOSYS, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_NOFOLLOW, O_RDWR, openat_raw};
use crate::ffi::{SyncCell, cstr};
use crate::owned::OwnedBytes;
use crate::stdio::printf::fprintf;
use crate::stdio::{FILE, fgets};
use crate::sync::SpinLock;
use crate::sys::file::{LOCK_EX, LOCK_UN, flock};
use crate::types::{c_long, size_t};
use crate::unistd::close;

const SHADOW_PATH: &core::ffi::CStr = c"/etc/shadow";
const SHADOW_MAX: usize = 32 * 1024 * 1024;
const PWD_LOCK_PATH: &core::ffi::CStr = c"/etc/.pwd.lock";

static SP_LOCK: SpinLock<()> = SpinLock::new(());
static SP_ENT_OFFSET: SyncCell<usize> = SyncCell::new(0);
static SP_STATIC: SyncCell<spwd> = SyncCell::new(spwd {
    sp_namp: null_mut(),
    sp_pwdp: null_mut(),
    sp_lstchg: -1,
    sp_min: -1,
    sp_max: -1,
    sp_warn: -1,
    sp_inact: -1,
    sp_expire: -1,
    sp_flag: 0,
});
static SP_STATIC_BUF: SyncCell<[u8; 2048]> = SyncCell::new([0; 2048]);
static PWD_LOCK_FD: AtomicI32 = AtomicI32::new(-1);
static PWD_LOCK_DEPTH: AtomicI32 = AtomicI32::new(0);
/// Serializes in-process `lckpwdf`/`ulckpwdf` nesting; `flock` covers cross-process.
static PWD_LOCK_GATE: SpinLock<()> = SpinLock::new(());

/// Acquires the shadow lock for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    SP_LOCK.lock_raw();
}

/// Releases the shadow lock acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `SP_LOCK` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `SP_LOCK`.
    unsafe { SP_LOCK.unlock_raw() };
}

fn read_shadow_db() -> Result<OwnedBytes, c_int> {
    OwnedBytes::read_path(SHADOW_PATH, 64 * 1024, SHADOW_MAX)
}

fn fill_shadow_buf(entry: &ShadowEntry<'_>, sp: &mut spwd, buf: &mut [u8]) -> Result<(), c_int> {
    let need = entry
        .name
        .len()
        .saturating_add(1)
        .saturating_add(entry.passwd.len())
        .saturating_add(1);
    if need > buf.len() {
        return Err(crate::errno::ERANGE);
    }
    let mut off = 0usize;
    let name_off = pack_cstr_into(buf, &mut off, entry.name)?;
    let pw_off = pack_cstr_into(buf, &mut off, entry.passwd)?;
    let base = buf.as_mut_ptr().cast::<c_char>();
    // SAFETY: offsets are strictly within `buf`.
    unsafe {
        sp.sp_namp = base.add(name_off);
        sp.sp_pwdp = base.add(pw_off);
        sp.sp_lstchg = entry.lstchg;
        sp.sp_min = entry.min;
        sp.sp_max = entry.max;
        sp.sp_warn = entry.warn;
        sp.sp_inact = entry.inact;
        sp.sp_expire = entry.expire;
        sp.sp_flag = entry.flag;
    }
    Ok(())
}

/// Reentrant lookup of shadow entry by username (`getspnam_r(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `spbuf`, `buf` (`buflen` bytes), and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getspnam_r(
    name: *const c_char,
    spbuf: *mut spwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut spwd,
) -> c_int {
    if spbuf.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` is writable.
    unsafe { *result = null_mut() };
    // SAFETY: `name` is null or NUL-terminated per caller contract.
    let Some(target) = (unsafe { cstr(name) }) else {
        return EINVAL;
    };
    // SAFETY: `buf` / `spbuf` writable.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: `spbuf` is non-null and writable.
    let sp_ref = unsafe { &mut *spbuf };

    let mut sources = [purelibc_core::nsswitch::NssEntry {
        source: purelibc_core::nsswitch::NssSource::Files,
        stop_on_unavail: false,
        stop_on_notfound: false,
        stop_on_tryagain: false,
        continue_on_success: false,
    }; purelibc_core::nsswitch::MAX_NSS_SOURCES];
    let nsrc = crate::nss::shadow_sources(&mut sources);
    // Empty / aborted nsswitch line is UNAVAIL, not a forged not-found.
    if nsrc == 0 {
        return ENOSYS;
    }
    let mut last_unavail = 0;
    let mut saw_notfound = false;
    let mut found_any = false;
    let mut continue_on_success = false;
    for nss_ent in sources.iter().take(nsrc) {
        if found_any && !continue_on_success {
            break;
        }
        continue_on_success = false;
        match nss_ent.source {
            purelibc_core::nsswitch::NssSource::Files
            | purelibc_core::nsswitch::NssSource::Compat => {
                let file = match read_shadow_db() {
                    Ok(f) => f,
                    Err(err) => {
                        if err == crate::errno::EAGAIN && nss_ent.stop_on_tryagain {
                            if found_any {
                                break;
                            }
                            return err;
                        }
                        last_unavail = err;
                        if nss_ent.stop_on_unavail {
                            if found_any {
                                break;
                            }
                            return err;
                        }
                        continue;
                    }
                };
                let mut found = false;
                for raw_line in file.as_slice().split(|&b| b == b'\n') {
                    let Some(entry) = parse_shadow_line(raw_line) else {
                        continue;
                    };
                    if entry.name != target {
                        continue;
                    }
                    if let Err(err) = fill_shadow_buf(&entry, sp_ref, slice) {
                        // Keep a prior `[SUCCESS=continue]` hit if this buffer
                        // cannot hold a later source's larger entry.
                        if found_any {
                            break;
                        }
                        return err;
                    }
                    // SAFETY: `result` writable.
                    unsafe { *result = spbuf };
                    found = true;
                    break;
                }
                if found {
                    found_any = true;
                    if nss_ent.continue_on_success {
                        continue_on_success = true;
                        continue;
                    }
                    return 0;
                }
                saw_notfound = true;
                if nss_ent.stop_on_notfound {
                    return 0;
                }
            }
            purelibc_core::nsswitch::NssSource::Dns
            | purelibc_core::nsswitch::NssSource::Unsupported => {
                last_unavail = ENOSYS;
                if nss_ent.stop_on_unavail {
                    if found_any {
                        break;
                    }
                    return ENOSYS;
                }
            }
        }
    }
    if found_any {
        return 0;
    }
    if !saw_notfound && last_unavail != 0 {
        last_unavail
    } else {
        0
    }
}

/// Non-reentrant lookup of shadow entry by username (`getspnam(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getspnam(name: *const c_char) -> *mut spwd {
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&SP_LOCK);
    let mut res: *mut spwd = null_mut();
    // SAFETY: guarded by `SP_LOCK`; static buffers remain valid until next call.
    let rc = unsafe {
        getspnam_r(
            name,
            SP_STATIC.as_ptr(),
            SP_STATIC_BUF.as_ptr().cast(),
            2048,
            &mut res,
        )
    };
    if rc != 0 {
        set_errno(rc);
    }
    res
}

/// Rewinds the `/etc/shadow` enumeration cursor (`setspent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setspent() {
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&SP_LOCK);
    // SAFETY: guarded by `SP_LOCK`.
    unsafe { *SP_ENT_OFFSET.as_ptr() = 0 };
}

/// Closes the `/etc/shadow` enumeration cursor (`endspent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endspent() {
    setspent();
}

fn shadow_files_configured() -> Result<bool, c_int> {
    let mut sources = [purelibc_core::nsswitch::NssEntry {
        source: purelibc_core::nsswitch::NssSource::Files,
        stop_on_unavail: false,
        stop_on_notfound: false,
        stop_on_tryagain: false,
        continue_on_success: false,
    }; purelibc_core::nsswitch::MAX_NSS_SOURCES];
    let nsrc = crate::nss::shadow_sources(&mut sources);
    if nsrc == 0 {
        return Err(ENOSYS);
    }
    Ok(sources.iter().take(nsrc).any(|e| {
        matches!(
            e.source,
            purelibc_core::nsswitch::NssSource::Files | purelibc_core::nsswitch::NssSource::Compat
        )
    }))
}

/// Reads next valid entry from `/etc/shadow` (`getspent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getspent() -> *mut spwd {
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&SP_LOCK);
    match shadow_files_configured() {
        Ok(true) => {}
        Ok(false) => return null_mut(),
        Err(err) => {
            set_errno(err);
            return null_mut();
        }
    }
    let file = match read_shadow_db() {
        Ok(f) => f,
        Err(err) => {
            set_errno(err);
            return null_mut();
        }
    };
    let data = file.as_slice();
    // SAFETY: guarded by `SP_LOCK`.
    let mut off = unsafe { *SP_ENT_OFFSET.as_ptr() };
    while off < data.len() {
        let rest = &data[off..];
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let next_off = off + line_len + usize::from(off + line_len < data.len());
        let line = &rest[..line_len];
        off = next_off;
        let Some(entry) = parse_shadow_line(line) else {
            continue;
        };
        // SAFETY: guarded by `SP_LOCK`.
        unsafe { *SP_ENT_OFFSET.as_ptr() = off };
        // SAFETY: guarded by `SP_LOCK`.
        let (sp_ref, buf) = unsafe { (&mut *SP_STATIC.as_ptr(), &mut *SP_STATIC_BUF.as_ptr()) };
        if let Err(err) = fill_shadow_buf(&entry, sp_ref, buf) {
            set_errno(err);
            return null_mut();
        }
        return SP_STATIC.as_ptr();
    }
    // SAFETY: guarded by `SP_LOCK`.
    unsafe { *SP_ENT_OFFSET.as_ptr() = data.len() };
    null_mut()
}

fn fmt_shadow_num(buf: &mut [u8], v: c_long) -> &[u8] {
    if v < 0 {
        return b"";
    }
    fmt_shadow_u64(buf, v as u64)
}

fn fmt_shadow_u64(buf: &mut [u8], mut n: u64) -> &[u8] {
    let mut tmp = [0u8; 32];
    let mut i = tmp.len();
    if n == 0 {
        i -= 1;
        tmp[i] = b'0';
    } else {
        while n > 0 && i > 0 {
            i -= 1;
            tmp[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    let out = &tmp[i..];
    let len = out.len().min(buf.len());
    buf[..len].copy_from_slice(&out[..len]);
    &buf[..len]
}

/// Reads the next shadow entry from an open stream (`fgetspent_r(3)`).
///
/// # Safety
///
/// `stream` must be a live `FILE *`; `spbuf`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetspent_r(
    stream: *mut FILE,
    spbuf: *mut spwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut spwd,
) -> c_int {
    if stream.is_null() || spbuf.is_null() || buf.is_null() || result.is_null() {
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
        let Some(entry) = parse_shadow_line(bytes) else {
            continue;
        };
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
        // SAFETY: `spbuf` writable.
        let sp_ref = unsafe { &mut *spbuf };
        return match fill_shadow_buf(&entry, sp_ref, slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = spbuf };
                0
            }
            Err(err) => err,
        };
    }
}

/// Reads the next shadow entry from an open stream (`fgetspent(3)`).
///
/// # Safety
///
/// `stream` must be a live `FILE *`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetspent(stream: *mut FILE) -> *mut spwd {
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&SP_LOCK);
    let mut res: *mut spwd = null_mut();
    // SAFETY: static buffers under `SP_LOCK`; `stream` per caller.
    let rc = unsafe {
        fgetspent_r(
            stream,
            SP_STATIC.as_ptr(),
            SP_STATIC_BUF.as_ptr().cast(),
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

/// Writes a shadow entry as a traditional `/etc/shadow` line (`putspent(3)`).
///
/// # Safety
///
/// `p` must point to a readable entry with NUL-terminated string fields; `stream` is a live `FILE *`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putspent(p: *const spwd, stream: *mut FILE) -> c_int {
    if p.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `p` readable.
    let sp = unsafe { &*p };
    if sp.sp_namp.is_null() || sp.sp_pwdp.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // Reject field separators so one call cannot append forged shadow lines.
    // SAFETY: both pointers are non-null NUL-terminated strings.
    let name = unsafe { CStr::from_ptr(sp.sp_namp) }.to_bytes();
    // SAFETY: `sp_pwdp` checked non-null above; NUL-terminated per contract.
    let pw = unsafe { CStr::from_ptr(sp.sp_pwdp) }.to_bytes();
    if name.is_empty()
        || name.iter().any(|&b| b == b':' || b == b'\n')
        || pw.iter().any(|&b| b == b':' || b == b'\n')
    {
        set_errno(EINVAL);
        return -1;
    }
    let mut n1 = [0u8; 32];
    let mut n2 = [0u8; 32];
    let mut n3 = [0u8; 32];
    let mut n4 = [0u8; 32];
    let mut n5 = [0u8; 32];
    let mut n6 = [0u8; 32];
    let mut n7 = [0u8; 32];
    let s1 = fmt_shadow_num(&mut n1, sp.sp_lstchg);
    let s2 = fmt_shadow_num(&mut n2, sp.sp_min);
    let s3 = fmt_shadow_num(&mut n3, sp.sp_max);
    let s4 = fmt_shadow_num(&mut n4, sp.sp_warn);
    let s5 = fmt_shadow_num(&mut n5, sp.sp_inact);
    let s6 = fmt_shadow_num(&mut n6, sp.sp_expire);
    let s7 = if sp.sp_flag == !0 {
        &b""[..]
    } else {
        fmt_shadow_u64(&mut n7, sp.sp_flag)
    };
    // SAFETY: field pointers are NUL-terminated; precision strings are raw bytes; `stream` live.
    let n = unsafe {
        fprintf(
            stream,
            c"%s:%s:%.*s:%.*s:%.*s:%.*s:%.*s:%.*s:%.*s\n".as_ptr(),
            sp.sp_namp,
            sp.sp_pwdp,
            s1.len() as c_int,
            s1.as_ptr().cast::<c_char>(),
            s2.len() as c_int,
            s2.as_ptr().cast::<c_char>(),
            s3.len() as c_int,
            s3.as_ptr().cast::<c_char>(),
            s4.len() as c_int,
            s4.as_ptr().cast::<c_char>(),
            s5.len() as c_int,
            s5.as_ptr().cast::<c_char>(),
            s6.len() as c_int,
            s6.as_ptr().cast::<c_char>(),
            s7.len() as c_int,
            s7.as_ptr().cast::<c_char>(),
        )
    };
    if n < 0 { -1 } else { 0 }
}

/// Reentrant next shadow entry (`getspent_r(3)`).
///
/// # Safety
///
/// `spbuf`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getspent_r(
    spbuf: *mut spwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut spwd,
) -> c_int {
    if spbuf.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    match shadow_files_configured() {
        Ok(true) => {}
        Ok(false) => return 0,
        Err(err) => return err,
    }
    let file = match read_shadow_db() {
        Ok(f) => f,
        Err(err) => return err,
    };
    let data = file.as_slice();
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&SP_LOCK);
    // SAFETY: guarded by `SP_LOCK`.
    let mut off = unsafe { *SP_ENT_OFFSET.as_ptr() };
    while off < data.len() {
        let rest = &data[off..];
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let next_off = off + line_len + usize::from(off + line_len < data.len());
        let line = &rest[..line_len];
        off = next_off;
        let Some(entry) = parse_shadow_line(line) else {
            continue;
        };
        // SAFETY: guarded by `SP_LOCK`.
        unsafe { *SP_ENT_OFFSET.as_ptr() = off };
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
        // SAFETY: `spbuf` writable.
        let sp_ref = unsafe { &mut *spbuf };
        return match fill_shadow_buf(&entry, sp_ref, slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = spbuf };
                0
            }
            Err(err) => err,
        };
    }
    // SAFETY: guarded by `SP_LOCK`.
    unsafe { *SP_ENT_OFFSET.as_ptr() = data.len() };
    0
}

/// Parse a shadow line into caller buffers (`sgetspent_r(3)`).
///
/// # Safety
///
/// `string` NUL-terminated; buffers writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sgetspent_r(
    string: *const c_char,
    spbuf: *mut spwd,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut spwd,
) -> c_int {
    if spbuf.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    // SAFETY: null or NUL-terminated.
    let Some(bytes) = (unsafe { cstr(string) }) else {
        return EINVAL;
    };
    let Some(entry) = parse_shadow_line(bytes) else {
        return 0;
    };
    // SAFETY: caller buffer writable.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: writable.
    let sp_ref = unsafe { &mut *spbuf };
    match fill_shadow_buf(&entry, sp_ref, slice) {
        Ok(()) => {
            // SAFETY: writable.
            unsafe { *result = spbuf };
            0
        }
        Err(err) => err,
    }
}

/// Parse a shadow line into static storage (`sgetspent(3)`).
///
/// # Safety
///
/// `string` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sgetspent(string: *const c_char) -> *mut spwd {
    let (_cancel, _guard) = crate::pthread::cancel_safe_lock(&SP_LOCK);
    let mut res: *mut spwd = null_mut();
    // SAFETY: static buffers under lock; `string` per caller.
    let rc = unsafe {
        sgetspent_r(
            string,
            SP_STATIC.as_ptr(),
            SP_STATIC_BUF.as_ptr().cast(),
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

/// Locks the password database (`lckpwdf(3)`).
///
/// Nested calls from the same process increment a depth counter; only the
/// outermost unlock releases the `flock`. Concurrent threads serialize on an
/// in-process gate so a loser never reports success without holding the lock.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn lckpwdf() -> c_int {
    let _gate = PWD_LOCK_GATE.lock();
    let depth = PWD_LOCK_DEPTH.load(Ordering::Relaxed);
    if depth > 0 && PWD_LOCK_FD.load(Ordering::Relaxed) >= 0 {
        PWD_LOCK_DEPTH.store(depth + 1, Ordering::Relaxed);
        return 0;
    }
    // SAFETY: `PWD_LOCK_PATH` is NUL-terminated.
    let fd = unsafe {
        openat_raw(
            AT_FDCWD,
            PWD_LOCK_PATH.as_ptr(),
            O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
            0o600,
        )
    };
    if fd < 0 {
        return -1;
    }
    if flock(fd, LOCK_EX) != 0 {
        // SAFETY: `fd` opened above.
        let _ = unsafe { close(fd) };
        return -1;
    }
    PWD_LOCK_FD.store(fd, Ordering::Release);
    PWD_LOCK_DEPTH.store(1, Ordering::Release);
    0
}

/// Unlocks the password database (`ulckpwdf(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ulckpwdf() -> c_int {
    let _gate = PWD_LOCK_GATE.lock();
    let depth = PWD_LOCK_DEPTH.load(Ordering::Relaxed);
    if depth == 0 || PWD_LOCK_FD.load(Ordering::Relaxed) < 0 {
        set_errno(EINVAL);
        return -1;
    }
    if depth > 1 {
        PWD_LOCK_DEPTH.store(depth - 1, Ordering::Relaxed);
        return 0;
    }
    let fd = PWD_LOCK_FD.swap(-1, Ordering::AcqRel);
    PWD_LOCK_DEPTH.store(0, Ordering::Release);
    if fd < 0 {
        set_errno(EINVAL);
        return -1;
    }
    let _ = flock(fd, LOCK_UN);
    // SAFETY: `fd` was opened by `lckpwdf`.
    unsafe { close(fd) }
}
