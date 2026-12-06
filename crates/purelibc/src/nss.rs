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
    if guard.is_none() {
        *guard = Some(load_cache());
    }
    f(guard.as_ref().expect("NSS cache just installed"))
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
