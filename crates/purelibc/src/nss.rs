//! Name Service Switch configuration (`/etc/nsswitch.conf`).

use purelibc_alloc::sync::Mutex;
use purelibc_core::nsswitch::{MAX_NSS_SOURCES, NssEntry, NssSource, sources_for};

use crate::owned::OwnedBytes;

struct NssCache {
    passwd: ([NssEntry; MAX_NSS_SOURCES], usize),
    group: ([NssEntry; MAX_NSS_SOURCES], usize),
    shadow: ([NssEntry; MAX_NSS_SOURCES], usize),
    hosts: ([NssEntry; MAX_NSS_SOURCES], usize),
}

static NSS_STATE: Mutex<Option<NssCache>> = Mutex::new(None);

fn empty_entry() -> NssEntry {
    NssEntry {
        source: NssSource::Files,
        stop_on_unavail: false,
        stop_on_notfound: false,
        stop_on_tryagain: false,
        continue_on_success: false,
    }
}

fn load_cache() -> NssCache {
    let mut passwd = [empty_entry(); MAX_NSS_SOURCES];
    let mut group = [empty_entry(); MAX_NSS_SOURCES];
    let mut shadow = [empty_entry(); MAX_NSS_SOURCES];
    let mut hosts = [empty_entry(); MAX_NSS_SOURCES];
    let text = OwnedBytes::read_path(c"/etc/nsswitch.conf", 4096, 256 * 1024).ok();
    let body = text.as_ref().map(OwnedBytes::as_slice).unwrap_or(b"");
    let p_len = sources_for(body, b"passwd", &mut passwd);
    let g_len = sources_for(body, b"group", &mut group);
    let s_len = sources_for(body, b"shadow", &mut shadow);
    let h_len = sources_for(body, b"hosts", &mut hosts);
    NssCache {
        passwd: (passwd, p_len),
        group: (group, g_len),
        shadow: (shadow, s_len),
        hosts: (hosts, h_len),
    }
}

fn with_cache<R>(f: impl FnOnce(&NssCache) -> R) -> R {
    let mut guard = NSS_STATE.lock();
    let cache = guard.get_or_insert_with(load_cache);
    f(cache)
}

/// Returns configured `passwd` sources.
pub(crate) fn passwd_sources(out: &mut [NssEntry; MAX_NSS_SOURCES]) -> usize {
    with_cache(|c| {
        out[..c.passwd.1].copy_from_slice(&c.passwd.0[..c.passwd.1]);
        c.passwd.1
    })
}

/// Returns configured `group` sources.
pub(crate) fn group_sources(out: &mut [NssEntry; MAX_NSS_SOURCES]) -> usize {
    with_cache(|c| {
        out[..c.group.1].copy_from_slice(&c.group.0[..c.group.1]);
        c.group.1
    })
}

/// Returns configured `shadow` sources.
pub(crate) fn shadow_sources(out: &mut [NssEntry; MAX_NSS_SOURCES]) -> usize {
    with_cache(|c| {
        out[..c.shadow.1].copy_from_slice(&c.shadow.0[..c.shadow.1]);
        c.shadow.1
    })
}

/// Returns configured `hosts` sources.
pub(crate) fn hosts_sources(out: &mut [NssEntry; MAX_NSS_SOURCES]) -> usize {
    with_cache(|c| {
        out[..c.hosts.1].copy_from_slice(&c.hosts.0[..c.hosts.1]);
        c.hosts.1
    })
}

/// Acquires NSS cache lock for fork bundling.
pub(crate) fn lock_for_fork() {
    NSS_STATE.lock_raw();
}

/// Releases NSS cache lock after fork.
///
/// # Safety
///
/// Caller must hold the lock via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds lock.
    unsafe { NSS_STATE.unlock_raw() };
}

use core::ffi::{c_char, c_int, c_void};

use crate::errno::{EINVAL, ENOSYS, EPERM, set_errno};
use crate::ffi::cstr;

/// glibc NSS status codes used by the exported stubs below.
const NSS_STATUS_TRYAGAIN: c_int = -2;
const NSS_STATUS_UNAVAIL: c_int = -1;
const NSS_STATUS_NOTFOUND: c_int = 0;

/// Configures an NSS override lookup (`__nss_configure_lookup`).
///
/// Replaces the cached source list for `dbname` with the sources parsed from
/// `service_line` (same syntax as the right-hand side of an `nsswitch.conf`
/// database line).
///
/// # Safety
///
/// `dbname`/`service_line` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_configure_lookup(
    dbname: *const c_char,
    service_line: *const c_char,
) -> c_int {
    // Under AT_SECURE / setxid, rewriting NSS must not drop `files` pins or
    // force attacker-chosen `dns`-only resolution.
    if crate::secure::is_secure_execution() {
        set_errno(EPERM);
        return -1;
    }
    // SAFETY: pointers are null or NUL-terminated per caller contract.
    let (Some(db), Some(services)) = (unsafe { cstr(dbname) }, unsafe { cstr(service_line) })
    else {
        set_errno(EINVAL);
        return -1;
    };
    if db.is_empty() || services.len() > 512 || db.len() > 32 {
        set_errno(EINVAL);
        return -1;
    }
    // Build a one-line synthetic `nsswitch.conf` fragment: `dbname: services`.
    let mut frag = [0u8; 576];
    let need = db.len() + 2 + services.len() + 1;
    if need > frag.len() {
        set_errno(EINVAL);
        return -1;
    }
    frag[..db.len()].copy_from_slice(db);
    frag[db.len()] = b':';
    frag[db.len() + 1] = b' ';
    frag[db.len() + 2..db.len() + 2 + services.len()].copy_from_slice(services);
    frag[db.len() + 2 + services.len()] = b'\n';
    let frag_len = db.len() + 2 + services.len() + 1;

    let mut entries = [empty_entry(); MAX_NSS_SOURCES];
    let n = sources_for(&frag[..frag_len], db, &mut entries);
    if n == 0 {
        set_errno(EINVAL);
        return -1;
    }

    let mut guard = NSS_STATE.lock();
    let cache = guard.get_or_insert_with(load_cache);
    match db {
        b"passwd" => {
            cache.passwd.0 = entries;
            cache.passwd.1 = n;
        }
        b"group" => {
            cache.group.0 = entries;
            cache.group.1 = n;
        }
        b"shadow" => {
            cache.shadow.0 = entries;
            cache.shadow.1 = n;
        }
        b"hosts" => {
            cache.hosts.0 = entries;
            cache.hosts.1 = n;
        }
        _ => {
            set_errno(EINVAL);
            return -1;
        }
    }
    0
}

/// Database lookup stub (`__nss_database_lookup`).
///
/// # Safety
///
/// Pointers follow the glibc NSS internal contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_database_lookup(
    _database: *const c_char,
    _alternative: *const c_char,
    _default_config: *const c_char,
    _ni: *mut *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Next NSS module stub (`__nss_next`).
///
/// # Safety
///
/// Pointers follow the glibc NSS internal contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_next(
    _ni: *mut *mut c_void,
    _fct_name: *const c_char,
    _fctp: *mut *mut c_void,
    _status: c_int,
    _all_values: c_int,
) -> c_int {
    NSS_STATUS_UNAVAIL
}

/// Passwd service lookup stub (`__nss_passwd_lookup`).
///
/// # Safety
///
/// Pointers follow the glibc NSS internal contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_passwd_lookup(
    _ni: *mut *mut c_void,
    _fct_name: *const c_char,
    _fctp: *mut *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Group service lookup stub (`__nss_group_lookup`).
///
/// # Safety
///
/// Pointers follow the glibc NSS internal contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_group_lookup(
    _ni: *mut *mut c_void,
    _fct_name: *const c_char,
    _fctp: *mut *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Hosts service lookup stub (`__nss_hosts_lookup`).
///
/// # Safety
///
/// Pointers follow the glibc NSS internal contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_hosts_lookup(
    _ni: *mut *mut c_void,
    _fct_name: *const c_char,
    _fctp: *mut *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Digits-and-dots hostname helper (`__nss_hostname_digits_dots`).
///
/// # Safety
///
/// `name` must be NUL-terminated when non-null; result pointers optional.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_hostname_digits_dots(
    name: *const c_char,
    _res: *mut *mut c_void,
    _tmpbuf: *mut c_void,
    _status: *mut c_int,
    _af: c_int,
    _h_errnop: *mut c_int,
) -> c_int {
    if name.is_null() {
        return NSS_STATUS_NOTFOUND;
    }
    // SAFETY: inspect presentation name.
    let bytes = unsafe { crate::ffi::cstr(name) }.unwrap_or(b"");
    if bytes.is_empty() {
        return NSS_STATUS_NOTFOUND;
    }
    let digits_dots = bytes.iter().all(|&b| {
        b.is_ascii_digit()
            || b == b'.'
            || b == b':'
            || (b'a'..=b'f').contains(&b)
            || (b'A'..=b'F').contains(&b)
    });
    if digits_dots {
        // Defer numeric-host handling to the caller's normal resolver path.
        NSS_STATUS_TRYAGAIN
    } else {
        NSS_STATUS_NOTFOUND
    }
}
