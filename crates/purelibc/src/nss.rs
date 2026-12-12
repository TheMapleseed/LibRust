//! Name Service Switch configuration (`/etc/nsswitch.conf`).

use core::ffi::{c_char, c_int, c_void};

use purelibc_alloc::sync::Mutex;
use purelibc_core::nsswitch::{MAX_NSS_SOURCES, NssEntry, NssSource, sources_for};

use crate::ctype::isspace;
use crate::errno::{EINVAL, ENOENT, ENOSYS, ENOTDIR, EPERM, ERANGE, ESPIPE, get_errno, set_errno};
use crate::ffi::cstr;
use crate::owned::OwnedBytes;
use crate::stdio::{FILE, feof_unlocked, fgets_unlocked, fseeko64, ftello64};
use crate::string::{memmove, strlen};
use crate::types::{off_t, size_t};

/// Bit flags for databases overridden by [`__nss_configure_lookup`].
const OVR_PASSWD: u8 = 1 << 0;
const OVR_GROUP: u8 = 1 << 1;
const OVR_SHADOW: u8 = 1 << 2;
const OVR_HOSTS: u8 = 1 << 3;

struct NssCache {
    passwd: ([NssEntry; MAX_NSS_SOURCES], usize),
    group: ([NssEntry; MAX_NSS_SOURCES], usize),
    shadow: ([NssEntry; MAX_NSS_SOURCES], usize),
    hosts: ([NssEntry; MAX_NSS_SOURCES], usize),
    /// Last observed `/etc/nsswitch.conf` mtime (`tv_sec`/`tv_nsec`), or
    /// `None` when the file was missing at load time.
    conf_mtime: Option<(i64, i64)>,
    /// Consecutive dual-confirmed-missing probes while a real config was cached.
    /// Blank only after this reaches [`NSS_MISSING_CONFIRM`] so a single
    /// transient `stat`+`ENOENT` glitch cannot wipe a loaded nsswitch.conf, while
    /// a permanently deleted file still converges to empty defaults.
    missing_hits: u8,
    /// Databases patched by `__nss_configure_lookup` (skip on file reload).
    overridden: u8,
}

/// Dual-confirmed absences required before blanking a previously loaded config.
const NSS_MISSING_CONFIRM: u8 = 2;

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

type DbSources = ([NssEntry; MAX_NSS_SOURCES], usize);

fn parse_db(body: &[u8], name: &[u8]) -> DbSources {
    let mut entries = [empty_entry(); MAX_NSS_SOURCES];
    let n = sources_for(body, name, &mut entries);
    (entries, n)
}

/// Open + `fstat` + read on one fd so content and mtime stay consistent.
fn load_conf_file() -> Result<(OwnedBytes, (i64, i64)), c_int> {
    OwnedBytes::read_path_mtime(c"/etc/nsswitch.conf", 4096, 256 * 1024)
}

fn apply_conf_body(cache: &mut NssCache, body: &[u8], mtime: Option<(i64, i64)>) {
    if cache.overridden & OVR_PASSWD == 0 {
        cache.passwd = parse_db(body, b"passwd");
    }
    if cache.overridden & OVR_GROUP == 0 {
        cache.group = parse_db(body, b"group");
    }
    if cache.overridden & OVR_SHADOW == 0 {
        cache.shadow = parse_db(body, b"shadow");
    }
    if cache.overridden & OVR_HOSTS == 0 {
        cache.hosts = parse_db(body, b"hosts");
    }
    cache.conf_mtime = mtime;
    cache.missing_hits = 0;
}

/// Sentinel mtime meaning "cold load failed transiently — retry on next use".
const NSS_RETRY_MTIME: (i64, i64) = (i64::MIN, i64::MIN);

fn load_cache() -> NssCache {
    let mut cache = NssCache {
        passwd: parse_db(b"", b"passwd"),
        group: parse_db(b"", b"group"),
        shadow: parse_db(b"", b"shadow"),
        hosts: parse_db(b"", b"hosts"),
        conf_mtime: None,
        missing_hits: 0,
        overridden: 0,
    };
    match load_conf_file() {
        Ok((text, mtime)) => apply_conf_body(&mut cache, text.as_slice(), Some(mtime)),
        Err(ENOENT) | Err(ENOTDIR) => {
            // Confirmed missing → conventional empty-body defaults.
            apply_conf_body(&mut cache, b"", None);
        }
        Err(_) => {
            // Transient I/O on first load: use empty-body defaults temporarily
            // but force a reload attempt on the next lookup.
            apply_conf_body(&mut cache, b"", Some(NSS_RETRY_MTIME));
        }
    }
    cache
}

/// Outcome of the cheap `/etc/nsswitch.conf` `stat` probe.
enum ConfProbe {
    /// File present; mtime from `stat`.
    Present((i64, i64)),
    /// `stat` returned `ENOENT`/`ENOTDIR` — positively absent.
    Missing,
    /// Other `stat` failure (EIO, EACCES, …) — do not treat as deletion.
    Unknown,
}

/// Reloads non-overridden databases when `/etc/nsswitch.conf` changes.
fn refresh_cache_if_needed(cache: &mut NssCache) {
    // Cheap path probe: if a standalone `stat` matches the cached mtime, skip
    // the open/read. Content is still bound to mtime via `read_path_mtime`
    // whenever we do reload. The retry sentinel never matches a real mtime.
    let mut st = crate::types::stat::default();
    // SAFETY: writable `stat`; path is a literal.
    let probe = unsafe { crate::sys::stat::stat(c"/etc/nsswitch.conf".as_ptr(), &mut st) };
    let probed = if probe == 0 {
        ConfProbe::Present((st.st_mtim.tv_sec, st.st_mtim.tv_nsec))
    } else {
        match crate::errno::get_errno() {
            ENOENT | ENOTDIR => ConfProbe::Missing,
            _ => ConfProbe::Unknown,
        }
    };
    if let ConfProbe::Present(mtime) = probed
        && Some(mtime) == cache.conf_mtime
    {
        // File still present at the cached mtime — clear any deletion streak
        // (e.g. after a prior dual-miss that did not yet blank).
        cache.missing_hits = 0;
        return;
    }
    match load_conf_file() {
        Ok((text, mtime)) => {
            if Some(mtime) == cache.conf_mtime {
                // File is back (or unchanged) — clear deletion streak.
                cache.missing_hits = 0;
                return;
            }
            apply_conf_body(cache, text.as_slice(), Some(mtime));
        }
        Err(ENOENT) | Err(ENOTDIR) if matches!(probed, ConfProbe::Missing) => {
            // `stat` and open both say missing. Blank immediately if we never
            // held a real config; otherwise require [`NSS_MISSING_CONFIRM`]
            // consecutive dual-misses so permanent deletion converges while a
            // one-shot transient glitch cannot wipe a loaded file.
            // Non-ENOENT/ENOTDIR `stat` failures are `Unknown` and never enter
            // this arm (keep cache; do not credit the streak).
            let had_real = match cache.conf_mtime {
                None | Some(NSS_RETRY_MTIME) => false,
                Some(_) => true,
            };
            if !had_real {
                apply_conf_body(cache, b"", None);
            } else {
                cache.missing_hits = cache.missing_hits.saturating_add(1);
                if cache.missing_hits >= NSS_MISSING_CONFIRM {
                    apply_conf_body(cache, b"", None);
                }
            }
        }
        Err(_) => {
            // Transient open/read failure (or open miss after Unknown/Present
            // probe): keep the prior cache rather than blanking to defaults.
            // Leave conf_mtime unchanged so a later successful read can apply.
        }
    }
}

fn with_cache<R>(f: impl FnOnce(&NssCache) -> R) -> R {
    let (_cancel, mut guard) = crate::pthread::cancel_safe_lock(&NSS_STATE);
    let cache = guard.get_or_insert_with(load_cache);
    refresh_cache_if_needed(cache);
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

/// Previous cancel state saved across [`lock_for_fork`] / [`unlock_for_fork`].
static NSS_FORK_CANCEL_PREV: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

/// Acquires NSS cache lock for fork bundling.
pub(crate) fn lock_for_fork() {
    // Disable cancel for the hold — matches `cancel_safe_lock` on hot paths
    // (fork already blocks signals, but async cancel must not orphan the lock).
    let prev = crate::pthread::cancel_disable_swap();
    NSS_FORK_CANCEL_PREV.store(prev, core::sync::atomic::Ordering::Release);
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
    crate::pthread::cancel_restore(
        NSS_FORK_CANCEL_PREV.load(core::sync::atomic::Ordering::Acquire),
    );
}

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

    let (_cancel, mut guard) = crate::pthread::cancel_safe_lock(&NSS_STATE);
    let cache = guard.get_or_insert_with(load_cache);
    match db {
        b"passwd" => {
            cache.passwd.0 = entries;
            cache.passwd.1 = n;
            cache.overridden |= OVR_PASSWD;
        }
        b"group" => {
            cache.group.0 = entries;
            cache.group.1 = n;
            cache.overridden |= OVR_GROUP;
        }
        b"shadow" => {
            cache.shadow.0 = entries;
            cache.shadow.1 = n;
            cache.overridden |= OVR_SHADOW;
        }
        b"hosts" => {
            cache.hosts.0 = entries;
            cache.hosts.1 = n;
            cache.overridden |= OVR_HOSTS;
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

/// DJB-style NSS string hash (`__nss_hash`).
///
/// # Safety
///
/// `key` must be readable for `len` bytes when `len > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_hash(key: *const c_void, len: size_t) -> u32 {
    if key.is_null() || len == 0 {
        return 0;
    }
    // SAFETY: caller owns `len` readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(key.cast::<u8>(), len) };
    let mut h: u32 = 0;
    for &b in bytes {
        h = u32::from(b).wrapping_add(h.wrapping_mul(65599));
    }
    h
}

/// Rewinds `fp` to `offset` after a truncated NSS line read.
///
/// # Safety
///
/// `fp` must be a valid open stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_readline_seek(fp: *mut FILE, offset: off_t) -> c_int {
    // SAFETY: null-checked below; otherwise `fp` is a live stream per the ABI.
    unsafe {
        if fp.is_null() || offset < 0 {
            if !fp.is_null() {
                (*fp).mark_error();
            }
            set_errno(ESPIPE);
            return ESPIPE;
        }
        if fseeko64(fp, offset, crate::unistd::SEEK_SET) < 0 {
            (*fp).mark_error();
            set_errno(ESPIPE);
            return ESPIPE;
        }
    }
    set_errno(ERANGE);
    ERANGE
}

/// Reads the next non-comment NSS files database line into `buf`.
///
/// Returns `0` on success, `ENOENT` at EOF, `ERANGE` when `buf` is too small
/// (with `*poffset` set so a retry can re-read the same line), or another
/// errno value on hard failure.
///
/// # Safety
///
/// `fp` must be a valid stream; `buf` must be writable for `len` bytes;
/// `poffset` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_readline(
    fp: *mut FILE,
    buf: *mut c_char,
    len: size_t,
    poffset: *mut off_t,
) -> c_int {
    if fp.is_null() || buf.is_null() || poffset.is_null() {
        set_errno(EINVAL);
        return EINVAL;
    }
    if len < 3 {
        // SAFETY: `poffset` is writable.
        unsafe { *poffset = -1 };
        set_errno(ERANGE);
        return ERANGE;
    }
    // SAFETY: `fp`/`buf`/`poffset` validated above; buffer has `len` bytes.
    unsafe {
        loop {
            let off = ftello64(fp);
            *poffset = off;

            // Marker to detect truncation (glibc idiom).
            *buf.add(len - 1) = 0xffu8 as c_char;
            let got = fgets_unlocked(buf, len as c_int, fp);
            if got.is_null() {
                if feof_unlocked(fp) != 0 {
                    set_errno(ENOENT);
                    return ENOENT;
                }
                let mut err = get_errno();
                if err == ERANGE {
                    err = EINVAL;
                    set_errno(EINVAL);
                }
                return err;
            }
            if *buf.add(len - 1) != 0xffu8 as c_char {
                // Truncated: restore position so the caller can grow the buffer.
                return __nss_readline_seek(fp, off);
            }

            // Strip leading whitespace; skip empty lines and comments.
            // NSS databases are ASCII; casting `c_char` to `c_int` matches ctype.
            let mut p = buf;
            while isspace(*p as c_int) != 0 {
                p = p.add(1);
            }
            let ch = *p;
            if ch == 0 || ch == b'#' as c_char {
                continue;
            }
            if p != buf {
                let n = strlen(p) + 1;
                memmove(buf.cast(), p.cast(), n);
            }
            return 0;
        }
    }
}
