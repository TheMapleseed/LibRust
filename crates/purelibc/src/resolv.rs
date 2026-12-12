//! DNS resolver and domain-name wire compression (`<resolv.h>`).

use core::ffi::{CStr, c_char, c_int, c_uchar, c_uint, c_ulong, c_ushort, c_void};
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

use purelibc_core::pthread::pthread_key_t;
use purelibc_core::resolv::{
    dn_comp_simple, dn_expand as core_dn_expand, dn_skipname as core_dn_skipname,
};

use crate::arpa::inet::htons;
use crate::errno::{EADDRINUSE, EINTR, EINVAL, EMSGSIZE, ENOSYS, get_errno, set_errno};
use crate::netinet::in_::{IPPROTO_TCP, in_addr, in6_addr, sockaddr_in, sockaddr_in6};
use crate::poll::{POLLIN, poll, pollfd};
use crate::sync::SpinLock;
use crate::sys::socket::{
    AF_INET, AF_INET6, MSG_TRUNC, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_STREAM, bind, connect, recv, send,
    socket,
};
use crate::types::{size_t, socklen_t};
use crate::unistd::close;

/// Maximum packet buffer size.
pub const PACKETSZ: c_int = 512;
/// Maximum presentation domain name length.
pub const MAXDNAME: c_int = 1025;
/// Maximum compressed domain name length.
pub const MAXCDNAME: c_int = 255;
/// Maximum DNS label length.
pub const MAXLABEL: c_int = 63;

/// Max nameservers stored in `__res_state`.
pub const MAXNS: usize = 3;
/// Max DNS search list items.
pub const MAXDNSRCH: usize = 6;
/// Max resolver sort list items.
pub const MAXRESOLVSORT: usize = 10;

/// Default resolver options (`RES_RECURSE | RES_DEFNAMES | RES_DNSRCH`).
pub const RES_DEFAULT: c_ulong = 0x0000_0040 | 0x0000_0080 | 0x0000_0200;
/// Resolver initialized flag.
pub const RES_INIT: c_ulong = 0x0000_0001;

/// Query opcode.
pub const QUERY: c_int = 0;

/// Sort list entry inside `__res_state`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct res_sort_entry {
    /// Network address.
    pub addr: in_addr,
    /// Network mask.
    pub mask: u32,
}

/// Global resolver state (`struct __res_state`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct __res_state {
    /// Retransmission interval in seconds.
    pub retrans: c_int,
    /// Number of retransmissions.
    pub retry: c_int,
    /// Option flags.
    pub options: c_ulong,
    /// Active nameserver count.
    pub nscount: c_int,
    /// Nameserver IPv4 addresses.
    pub nsaddr_list: [sockaddr_in; MAXNS],
    /// Current query ID.
    pub id: c_ushort,
    /// Search domain list.
    pub dnsrch: [*mut c_char; MAXDNSRCH + 1],
    /// Default domain name.
    pub defdname: [c_char; 256],
    /// Policy flags.
    pub pfcode: c_ulong,
    /// Packed `ndots:4 | nsort:4` bitfield.
    pub ndots_nsort: u8,
    /// Padding.
    pub unused: [c_char; 3],
    /// Sort list.
    pub sort_list: [res_sort_entry; MAXRESOLVSORT],
    /// Query hook.
    pub qhook: *mut c_void,
    /// Response hook.
    pub rhook: *mut c_void,
    /// Resolver `h_errno`.
    pub res_h_errno: c_int,
    /// Virtual circuit socket.
    pub _vcsock: c_int,
    /// Internal flags.
    pub _flags: c_uint,
    /// Extension area (`_u`: 52-byte pad overlaid by the 8-byte-aligned
    /// `_ext` record).
    pub _u: [u64; 7],
}

/// Pointer alias `res_state`.
#[allow(non_camel_case_types)]
pub type res_state = *mut __res_state;

impl __res_state {
    const fn empty() -> Self {
        Self {
            retrans: 5,
            retry: 4,
            options: RES_DEFAULT,
            nscount: 0,
            nsaddr_list: [sockaddr_in {
                sin_family: 0,
                sin_port: 0,
                sin_addr: in_addr { s_addr: 0 },
                sin_zero: [0; 8],
            }; MAXNS],
            id: 1,
            dnsrch: [null_mut(); MAXDNSRCH + 1],
            defdname: [0; 256],
            pfcode: 0,
            ndots_nsort: 1,
            unused: [0; 3],
            sort_list: [res_sort_entry {
                addr: in_addr { s_addr: 0 },
                mask: 0,
            }; MAXRESOLVSORT],
            qhook: null_mut(),
            rhook: null_mut(),
            res_h_errno: 0,
            _vcsock: -1,
            _flags: 0,
            _u: [0; 7],
        }
    }
}

/// Global resolver state symbol (`_res`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut _res: __res_state = __res_state::empty();

/// Backing storage for `_res.dnsrch` / `defdname` search strings.
static mut SEARCH_BUFS: [[u8; 256]; MAXDNSRCH] = [[0; 256]; MAXDNSRCH];

/// Serializes libc-internal `_res` / `SEARCH_BUFS` updates and snapshots.
///
/// Per-thread state from [`__res_state`] owns private `dnsrch` copies; the
/// process-wide `_res` symbol remains the template updated by [`res_init`].
/// Header clients use `#define _res (*__res_state())`, so concurrent threads
/// no longer share one mutable resolver object through the documented API.
static RES_LOCK: SpinLock<()> = SpinLock::new(());

/// `pthread_key_t` for per-thread `__res_state`, or `-1` before creation.
static RES_TLS_KEY: AtomicI32 = AtomicI32::new(-1);

/// Sticky per-task fallback when `pthread_setspecific` fails after a private
/// `__res_state` was allocated — prevents unbounded re-allocation.
///
/// Slots are keyed by `(tid, task-inode cookie)` so tid reuse after exit cannot
/// inherit another thread's resolver. Cleared on thread exit and when cookies
/// no longer match.
const RES_STICKY_SLOTS: usize = 64;
static RES_STICKY_TID: [AtomicI32; RES_STICKY_SLOTS] =
    [const { AtomicI32::new(0) }; RES_STICKY_SLOTS];
static RES_STICKY_COOKIE: [AtomicU64; RES_STICKY_SLOTS] =
    [const { AtomicU64::new(0) }; RES_STICKY_SLOTS];
static RES_STICKY_PTR: [AtomicUsize; RES_STICKY_SLOTS] =
    [const { AtomicUsize::new(0) }; RES_STICKY_SLOTS];

fn sticky_free_state(ptr: *mut __res_state) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: sticky/TLS-owned `__res_state` from `__res_state` allocation.
    unsafe {
        res_nclose(ptr);
        crate::malloc::free(ptr.cast());
    }
}

fn sticky_slot_clear(i: usize) -> *mut __res_state {
    let p = RES_STICKY_PTR[i].swap(0, Ordering::AcqRel) as *mut __res_state;
    RES_STICKY_COOKIE[i].store(0, Ordering::Release);
    RES_STICKY_TID[i].store(0, Ordering::Release);
    p
}

/// Free a sticky slot only with positive evidence the stored task is gone.
///
/// Reclaims when `task_cookie(tid)` differs from the stored cookie (tid reuse),
/// or when the cookie is unreadable and `/proc/self/task` listing succeeded
/// without `tid` (exited without sticky cleanup). Never frees on listing or
/// `task_cookie` failure alone, or when `cookie == 0` (publish in flight).
fn sticky_try_reclaim_slot(i: usize) -> bool {
    let tid = RES_STICKY_TID[i].load(Ordering::Acquire);
    if tid <= 0 {
        return false;
    }
    let stored = RES_STICKY_COOKIE[i].load(Ordering::Acquire);
    if stored == 0 {
        // Incomplete publish (tid reserved, cookie/ptr not yet stored) — leave.
        return false;
    }
    if RES_STICKY_PTR[i].load(Ordering::Acquire) == 0 {
        return false;
    }
    match crate::pthread::task_cookie(tid) {
        Some(live) if live != stored => {
            let stale = sticky_slot_clear(i);
            sticky_free_state(stale);
            true
        }
        Some(_) => false,
        None => match crate::pthread::kernel_tid_present(tid) {
            Some(false) => {
                let stale = sticky_slot_clear(i);
                sticky_free_state(stale);
                true
            }
            _ => false,
        },
    }
}

fn sticky_res_get(tid: c_int, cookie: u64) -> *mut __res_state {
    if tid <= 0 || cookie == 0 {
        return null_mut();
    }
    for i in 0..RES_STICKY_SLOTS {
        if RES_STICKY_TID[i].load(Ordering::Acquire) != tid {
            continue;
        }
        let stored = RES_STICKY_COOKIE[i].load(Ordering::Acquire);
        if stored == 0 {
            // Publish in flight — not ours yet.
            continue;
        }
        if stored != cookie {
            // Only drop on confirmed tid reuse (live cookie ≠ stored).
            let _ = sticky_try_reclaim_slot(i);
            continue;
        }
        let p = RES_STICKY_PTR[i].load(Ordering::Acquire);
        if p != 0 {
            return p as *mut __res_state;
        }
    }
    null_mut()
}

fn sticky_res_reclaim_dead() {
    for i in 0..RES_STICKY_SLOTS {
        let _ = sticky_try_reclaim_slot(i);
    }
}

/// Install `ptr` into an empty sticky slot.
///
/// Order: CAS `tid`, then store `cookie`, then `ptr`. Reclaim treats
/// `cookie == 0` as incomplete, so a concurrent reclaim cannot free mid-publish.
fn sticky_try_claim_empty(tid: c_int, cookie: u64, addr: usize) -> bool {
    for i in 0..RES_STICKY_SLOTS {
        if RES_STICKY_TID[i]
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        // Order: cookie, then ptr. Reclaim skips `cookie == 0`, so a concurrent
        // reclaim cannot free mid-publish after seeing tid alone.
        RES_STICKY_COOKIE[i].store(cookie, Ordering::Release);
        RES_STICKY_PTR[i].store(addr, Ordering::Release);
        return true;
    }
    false
}

fn sticky_res_put(tid: c_int, cookie: u64, ptr: *mut __res_state) -> bool {
    if tid <= 0 || cookie == 0 || ptr.is_null() {
        return false;
    }
    let addr = ptr as usize;
    for i in 0..RES_STICKY_SLOTS {
        if RES_STICKY_TID[i].load(Ordering::Acquire) == tid
            && RES_STICKY_COOKIE[i].load(Ordering::Acquire) == cookie
        {
            let old = RES_STICKY_PTR[i].swap(addr, Ordering::AcqRel) as *mut __res_state;
            if !old.is_null() && old != ptr {
                sticky_free_state(old);
            }
            return true;
        }
    }
    if sticky_try_claim_empty(tid, cookie, addr) {
        return true;
    }
    sticky_res_reclaim_dead();
    sticky_try_claim_empty(tid, cookie, addr)
}

fn sticky_res_clear(tid: c_int, cookie: u64) {
    if tid <= 0 {
        return;
    }
    for i in 0..RES_STICKY_SLOTS {
        if RES_STICKY_TID[i].load(Ordering::Acquire) == tid
            && (cookie == 0 || RES_STICKY_COOKIE[i].load(Ordering::Acquire) == cookie)
        {
            // Detach without freeing — caller still owns `ptr` (e.g. moved to TLS).
            let _ = sticky_slot_clear(i);
        }
    }
}

/// Releases any sticky `__res_state` for `tid` on thread exit (prevents TID reuse).
pub(crate) fn sticky_res_on_thread_exit(tid: c_int) {
    if tid <= 0 {
        return;
    }
    for (i, slot_tid) in RES_STICKY_TID.iter().enumerate() {
        if slot_tid.load(Ordering::Acquire) == tid {
            let stale = sticky_slot_clear(i);
            sticky_free_state(stale);
        }
    }
}

/// Clears the sticky table in a `fork` child (only the forking thread survives).
///
/// Slots for vanished parent threads are freed. If a slot holds the calling
/// thread's TLS `__res_state`, it is detached without freeing (TLS owns it).
pub(crate) fn sticky_res_reset_after_fork_child() {
    let tls = match res_tls_key() {
        Some(key) => crate::pthread::pthread_getspecific(key),
        None => null_mut(),
    };
    for i in 0..RES_STICKY_SLOTS {
        let p = sticky_slot_clear(i);
        if p.is_null() {
            continue;
        }
        if p.cast::<c_void>() == tls {
            // TLS destructor still owns this allocation.
            continue;
        }
        sticky_free_state(p);
    }
}

/// Frees a thread's resolver state installed via [`__res_state`].
///
/// # Safety
///
/// `p` is null or a `__res_state` allocated by [`__res_state`].
unsafe extern "C" fn res_state_tls_dtor(p: *mut c_void) {
    if p.is_null() {
        return;
    }
    // Sticky slots are detached (not freed) when TLS install succeeds, and
    // freed from `pthread_exit` via [`sticky_res_on_thread_exit`] when TLS
    // install never happened — never free the same pointer twice here.
    let state = p.cast::<__res_state>();
    // SAFETY: TLS value was allocated + `res_ninit`'d by `__res_state`.
    unsafe { res_nclose(state) };
    // SAFETY: matching `malloc` from `__res_state`.
    unsafe { crate::malloc::free(p) };
}

fn res_tls_key() -> Option<pthread_key_t> {
    let existing = RES_TLS_KEY.load(Ordering::Acquire);
    if existing >= 0 {
        return Some(existing as pthread_key_t);
    }
    let mut key: pthread_key_t = 0;
    // SAFETY: `key` is writable; dtor matches the TLS allocation contract.
    let rc = unsafe { crate::pthread::pthread_key_create(&mut key, Some(res_state_tls_dtor)) };
    if rc != 0 {
        return None;
    }
    match RES_TLS_KEY.compare_exchange(-1, key as i32, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(key),
        Err(winner) => {
            let _ = crate::pthread::pthread_key_delete(key);
            Some(winner as pthread_key_t)
        }
    }
}

/// Returns pointer to current thread's resolver state (`__res_state(3)`).
///
/// Matches `<resolv.h>` `#define _res (*__res_state())`: each thread receives
/// a private state initialized from the process template. Falls back to the
/// global `_res` only when a TLS key cannot be created or allocation fails;
/// libc query paths still serialize global `_res` under `RES_LOCK`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __res_state() -> *mut __res_state {
    let tid = crate::unistd::gettid();
    let cookie = crate::pthread::task_cookie(tid).unwrap_or(0);
    let Some(key) = res_tls_key() else {
        // No TLS key: still prefer a cookie-keyed sticky private state over
        // sharing `_res` across threads when allocation succeeds.
        if cookie != 0 {
            let sticky = sticky_res_get(tid, cookie);
            if !sticky.is_null() {
                return sticky;
            }
            if let Some(ptr) = alloc_private_res_state() {
                if sticky_res_put(tid, cookie, ptr) {
                    return ptr;
                }
                sticky_free_state(ptr);
            }
        }
        return core::ptr::addr_of_mut!(_res);
    };
    let existing = crate::pthread::pthread_getspecific(key);
    if !existing.is_null() {
        return existing.cast();
    }
    // Reclaim a sticky private state from a prior `setspecific` failure.
    if cookie != 0 {
        let sticky = sticky_res_get(tid, cookie);
        if !sticky.is_null() {
            if crate::pthread::pthread_setspecific(key, sticky.cast()) == 0 {
                sticky_res_clear(tid, cookie);
            }
            return sticky;
        }
    }
    let Some(ptr) = alloc_private_res_state() else {
        return core::ptr::addr_of_mut!(_res);
    };
    if crate::pthread::pthread_setspecific(key, ptr.cast()) != 0 {
        // Keep one private state per live task via sticky table. If the table
        // is full after reclaim, free and fall back to locked global `_res`
        // rather than leaking unbounded allocations.
        if cookie != 0 && sticky_res_put(tid, cookie, ptr) {
            return ptr;
        }
        sticky_free_state(ptr);
        return core::ptr::addr_of_mut!(_res);
    }
    ptr
}

fn alloc_private_res_state() -> Option<*mut __res_state> {
    let size = core::mem::size_of::<__res_state>();
    let ptr = crate::malloc::malloc(size).cast::<__res_state>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: fresh allocation of exactly one `__res_state`.
    unsafe { ptr.write(__res_state::empty()) };
    // SAFETY: `ptr` is a writable `__res_state`.
    if unsafe { res_ninit(ptr) } != 0 {
        // SAFETY: allocation unused after failed init.
        unsafe { crate::malloc::free(ptr.cast()) };
        return None;
    }
    Some(ptr)
}

/// Maps a null `res_state` to the calling thread's [`__res_state`].
fn resolve_res_state(state: res_state) -> res_state {
    if state.is_null() {
        __res_state()
    } else {
        state
    }
}

fn res_ensure_init_locked() {
    // SAFETY: caller holds `RES_LOCK`.
    unsafe {
        if (_res.options & RES_INIT) == 0 {
            res_init_unlocked();
        }
    }
}

fn is_global_res_state(state: *mut __res_state) -> bool {
    core::ptr::eq(state, core::ptr::addr_of_mut!(_res))
}

fn dnsrch_points_at_global(p: *mut c_char) -> bool {
    if p.is_null() {
        return false;
    }
    let base = core::ptr::addr_of!(SEARCH_BUFS) as usize;
    let end = base + core::mem::size_of::<[[u8; 256]; MAXDNSRCH]>();
    let addr = p as usize;
    addr >= base && addr < end
}

/// Frees `dnsrch` strings owned by a per-state context (not the global buffers).
///
/// # Safety
///
/// `state` must be a live `__res_state` previously filled by [`res_ninit`].
unsafe fn free_owned_dnsrch(state: *mut __res_state) {
    // SAFETY: caller guarantees `state` is live.
    let st = unsafe { &mut *state };
    for slot in st.dnsrch.iter_mut() {
        let p = *slot;
        if p.is_null() {
            continue;
        }
        if !dnsrch_points_at_global(p) {
            // SAFETY: owned copy from `strdup` in [`own_dnsrch_copies`].
            unsafe { crate::malloc::free(p.cast()) };
        }
        *slot = null_mut();
    }
}

/// Replace global `SEARCH_BUFS` aliases in `state` with private `strdup` copies.
///
/// # Safety
///
/// Caller holds `RES_LOCK` when `state` was just copied from `_res`.
unsafe fn own_dnsrch_copies(state: *mut __res_state) -> c_int {
    // SAFETY: caller guarantees `state` is live.
    let st = unsafe { &mut *state };
    for slot in st.dnsrch.iter_mut().take(MAXDNSRCH) {
        let p = *slot;
        if p.is_null() {
            break;
        }
        if !dnsrch_points_at_global(p) {
            continue;
        }
        // SAFETY: `p` is a NUL-terminated search string from `res_init`.
        let dup = unsafe { crate::string::strdup(p) };
        if dup.is_null() {
            // SAFETY: roll back copies installed earlier in this call.
            unsafe { free_owned_dnsrch(state) };
            set_errno(crate::errno::ENOMEM);
            return -1;
        }
        *slot = dup;
    }
    0
}

fn parse_ipv4(s: &[u8]) -> Option<u32> {
    let mut parts = [0u8; 4];
    let mut idx = 0usize;
    let mut val = 0u32;
    let mut has_digit = false;
    for &b in s {
        if b == b'.' {
            if !has_digit || idx >= 3 || val > 255 {
                return None;
            }
            parts[idx] = val as u8;
            idx += 1;
            val = 0;
            has_digit = false;
        } else if b.is_ascii_digit() {
            val = val * 10 + u32::from(b - b'0');
            has_digit = true;
            if val > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if !has_digit || idx != 3 || val > 255 {
        return None;
    }
    parts[3] = val as u8;
    Some(u32::from_ne_bytes(parts))
}

/// Nameserver endpoint used by the internal `res_send` path (IPv4 ABI list +
/// IPv6 packed into `__res_state._u`).
#[derive(Clone, Copy)]
enum ResNs {
    V4(sockaddr_in),
    V6(sockaddr_in6),
}

/// `_u` private layout for IPv6 nameservers (56 bytes):
/// `count:u8`, then up to [`MAXNS`] × (`addr:[u8;16]` + `scope:u16`).
const NS6_REC: usize = 18;
const NS6_HDR: usize = 1;

fn clear_ns6(st: &mut __res_state) {
    st._u = [0; 7];
}

fn ns6_count(st: &__res_state) -> usize {
    // SAFETY: `_u` is a plain byte pad we own for IPv6 NS storage.
    let bytes =
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(&st._u).cast::<u8>(), 56) };
    (bytes[0] as usize).min(MAXNS)
}

fn push_ns6(st: &mut __res_state, addr: [u8; 16], scope: u32) -> bool {
    let n = ns6_count(st);
    if n >= MAXNS {
        return false;
    }
    // SAFETY: exclusive writer under `RES_LOCK` / per-state owner.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(core::ptr::from_mut(&mut st._u).cast::<u8>(), 56)
    };
    let off = NS6_HDR + n * NS6_REC;
    if off + NS6_REC > 56 {
        return false;
    }
    bytes[off..off + 16].copy_from_slice(&addr);
    let Ok(scope16) = u16::try_from(scope) else {
        // Reject scopes that cannot be represented — do not clamp.
        return false;
    };
    bytes[off + 16..off + 18].copy_from_slice(&scope16.to_ne_bytes());
    bytes[0] = (n + 1) as u8;
    true
}

fn collect_ns(st: &__res_state, out: &mut [ResNs; MAXNS]) -> usize {
    let mut n = 0usize;
    let v6_n = ns6_count(st).min(MAXNS);
    let v4_n = (st.nscount as usize).min(MAXNS);
    // Reserve slots for every packed IPv6 NS so three IPv4 lines cannot
    // starve dual-stack `res_send` of configured IPv6 nameservers.
    let v4_take = v4_n.min(MAXNS.saturating_sub(v6_n));
    for sa in st.nsaddr_list.iter().take(v4_take) {
        if sa.sin_family == AF_INET as u16 && n < MAXNS {
            out[n] = ResNs::V4(*sa);
            n += 1;
        }
    }
    // SAFETY: `_u` layout written only by `push_ns6` / `clear_ns6`.
    let bytes =
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(&st._u).cast::<u8>(), 56) };
    for i in 0..v6_n {
        if n >= MAXNS {
            break;
        }
        let off = NS6_HDR + i * NS6_REC;
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&bytes[off..off + 16]);
        let scope = u16::from_ne_bytes([bytes[off + 16], bytes[off + 17]]) as u32;
        out[n] = ResNs::V6(sockaddr_in6 {
            sin6_family: AF_INET6 as _,
            sin6_port: 53u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: in6_addr { s6_addr: addr },
            sin6_scope_id: scope,
        });
        n += 1;
    }
    n
}

/// Resolve a `%scope` token to an interface index; `None` → skip the NS.
fn resolve_ns6_scope(scope: &[u8]) -> Option<u32> {
    if scope.is_empty() {
        return None;
    }
    if scope.iter().all(|b| b.is_ascii_digit()) {
        let mut val = 0u32;
        for &b in scope {
            val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        }
        return Some(val);
    }
    if scope.len() >= crate::net::if_::IF_NAMESIZE {
        return None;
    }
    let mut buf = [0u8; crate::net::if_::IF_NAMESIZE];
    buf[..scope.len()].copy_from_slice(scope);
    // SAFETY: `buf` is NUL-terminated within `IF_NAMESIZE`.
    let idx = unsafe { crate::net::if_::if_nametoindex(buf.as_ptr().cast()) };
    if idx == 0 { None } else { Some(idx) }
}

/// Initializes resolver configuration from `/etc/resolv.conf` (`res_init(3)`).
///
/// Updates the process template and the calling thread's [`__res_state`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn res_init() -> c_int {
    // SAFETY: `__res_state` returns a live per-thread (or global fallback) object.
    unsafe { res_ninit(__res_state()) }
}

/// Body of [`res_init`]; caller must hold [`RES_LOCK`].
fn res_init_unlocked() -> c_int {
    let st = core::ptr::addr_of_mut!(_res);
    // SAFETY: `_res` is initialized on startup/call; `RES_LOCK` is held.
    unsafe {
        (*st).retrans = 5;
        (*st).retry = 2;
        (*st).options = RES_DEFAULT | RES_INIT;
        (*st).nscount = 0;
        (*st).dnsrch = [null_mut(); MAXDNSRCH + 1];
        (*st).defdname = [0; 256];
        (*st).ndots_nsort = 1;
        clear_ns6(&mut *st);
        // SAFETY: unique writer during `res_init`.
        core::ptr::write_bytes((&raw mut SEARCH_BUFS).cast::<u8>(), 0, MAXDNSRCH * 256);
    }
    if let Ok(file) = crate::owned::OwnedBytes::read_path(c"/etc/resolv.conf", 4096, 1024 * 1024) {
        let text = file.as_slice();
        if !text.is_empty() {
            for line in text.split(|&b| b == b'\n') {
                let mut s = line;
                while let Some(rest) = s.strip_prefix(b" ").or_else(|| s.strip_prefix(b"\t")) {
                    s = rest;
                }
                if let Some(rest) = s.strip_prefix(b"nameserver")
                    && rest.first().is_some_and(|c| matches!(c, b' ' | b'\t'))
                {
                    let mut ip = rest;
                    while let Some(r) = ip.strip_prefix(b" ").or_else(|| ip.strip_prefix(b"\t")) {
                        ip = r;
                    }
                    let end = ip
                        .iter()
                        .position(|c| matches!(c, b' ' | b'\t' | b'\r' | b'#'))
                        .unwrap_or(ip.len());
                    let token = &ip[..end];
                    if let Some(addr) = parse_ipv4(token) {
                        // SAFETY: `_res` access under `RES_LOCK`.
                        unsafe {
                            let idx = (*st).nscount as usize;
                            if idx < MAXNS {
                                (*st).nsaddr_list[idx] = sockaddr_in {
                                    sin_family: AF_INET as u16,
                                    sin_port: 53u16.to_be(),
                                    sin_addr: in_addr { s_addr: addr },
                                    sin_zero: [0; 8],
                                };
                                (*st).nscount += 1;
                            }
                        }
                    } else {
                        let (ip_part, scope_part) = purelibc_core::net::split_ipv6_scope(token);
                        if let Some(v6) = purelibc_core::net::parse_ipv6(ip_part) {
                            // Unresolvable `%iface` scopes are skipped (same
                            // fail-closed policy as `netdb`), not forced to 0.
                            let scope = match scope_part {
                                None => 0,
                                Some(s) => match resolve_ns6_scope(s) {
                                    Some(id) => id,
                                    None => continue,
                                },
                            };
                            // SAFETY: `_res` write under `RES_LOCK`.
                            unsafe {
                                let _ = push_ns6(&mut *st, v6, scope);
                            }
                        }
                    }
                } else if let Some(rest) = s
                    .strip_prefix(b"search")
                    .or_else(|| s.strip_prefix(b"domain"))
                    && rest.first().is_some_and(|c| matches!(c, b' ' | b'\t'))
                {
                    let mut rest = rest;
                    while let Some(r) = rest.strip_prefix(b" ").or_else(|| rest.strip_prefix(b"\t"))
                    {
                        rest = r;
                    }
                    let is_domain = s.starts_with(b"domain");
                    let mut search_i = 0usize;
                    // SAFETY: counting existing search entries.
                    unsafe {
                        while search_i < MAXDNSRCH && !(*st).dnsrch[search_i].is_null() {
                            search_i += 1;
                        }
                    }
                    for tok in rest.split(|&b| matches!(b, b' ' | b'\t' | b'\r')) {
                        if tok.is_empty() || tok.starts_with(b"#") {
                            break;
                        }
                        if search_i >= MAXDNSRCH || tok.len() >= 255 {
                            continue;
                        }
                        // SAFETY: unique write during `res_init`.
                        unsafe {
                            let buf = &raw mut SEARCH_BUFS[search_i];
                            core::ptr::copy_nonoverlapping(
                                tok.as_ptr(),
                                (*buf).as_mut_ptr(),
                                tok.len(),
                            );
                            (*buf)[tok.len()] = 0;
                            (*st).dnsrch[search_i] = (*buf).as_mut_ptr().cast();
                            if is_domain && search_i == 0 {
                                let n = tok.len().min(255);
                                core::ptr::copy_nonoverlapping(
                                    tok.as_ptr().cast::<c_char>(),
                                    (*st).defdname.as_mut_ptr(),
                                    n,
                                );
                                (*st).defdname[n] = 0;
                            }
                        }
                        search_i += 1;
                        if is_domain {
                            break;
                        }
                    }
                } else if let Some(rest) = s.strip_prefix(b"options")
                    && rest.first().is_some_and(|c| matches!(c, b' ' | b'\t'))
                {
                    for tok in rest.split(|&b| matches!(b, b' ' | b'\t' | b'\r')) {
                        if let Some(n) = tok.strip_prefix(b"ndots:")
                            && let Some(v) = core::str::from_utf8(n)
                                .ok()
                                .and_then(|s| s.parse::<u8>().ok())
                        {
                            // SAFETY: `_res` write during init.
                            unsafe {
                                (*st).ndots_nsort = ((*st).ndots_nsort & 0xf0) | (v.min(15));
                            }
                        }
                    }
                }
            }
        }
    }
    // SAFETY: fallback to loopback 127.0.0.1:53 only when neither IPv4 nor IPv6 NS.
    unsafe {
        if (*st).nscount == 0 && ns6_count(&*st) == 0 {
            (*st).nsaddr_list[0] = sockaddr_in {
                sin_family: AF_INET as u16,
                sin_port: 53u16.to_be(),
                sin_addr: in_addr {
                    s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                },
                sin_zero: [0; 8],
            };
            (*st).nscount = 1;
        }
    }
    0
}

/// Skips a compressed DNS domain name in wire format (`dn_skipname(3)`).
///
/// # Safety
///
/// `ptr` and `eom` must bound a readable DNS packet buffer with `ptr <= eom`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dn_skipname(ptr: *const c_uchar, eom: *const c_uchar) -> c_int {
    if ptr.is_null() || eom.is_null() || ptr > eom {
        return -1;
    }
    // SAFETY: caller guarantees `ptr..eom` is valid readable memory.
    let len = unsafe { eom.offset_from(ptr) } as usize;
    // SAFETY: slice covers `ptr..eom`.
    let buf = unsafe { core::slice::from_raw_parts(ptr, len) };
    core_dn_skipname(buf).map_or(-1, |n| n as c_int)
}

/// Expands a compressed DNS domain name from wire format (`dn_expand(3)`).
///
/// # Safety
///
/// `msg..eomorig` and `comp_dn` must lie inside a valid DNS packet; `exp_dn` must be writable for `length` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dn_expand(
    msg: *const c_uchar,
    eomorig: *const c_uchar,
    comp_dn: *const c_uchar,
    exp_dn: *mut c_char,
    length: c_int,
) -> c_int {
    if msg.is_null()
        || eomorig.is_null()
        || comp_dn.is_null()
        || exp_dn.is_null()
        || length <= 0
        || comp_dn < msg
        || comp_dn >= eomorig
    {
        return -1;
    }
    // SAFETY: caller guarantees `msg..eomorig` is readable.
    let msg_len = unsafe { eomorig.offset_from(msg) } as usize;
    // SAFETY: `comp_dn >= msg`.
    let off = unsafe { comp_dn.offset_from(msg) } as usize;
    // SAFETY: valid slice covering DNS message.
    let msg_slice = unsafe { core::slice::from_raw_parts(msg, msg_len) };
    // SAFETY: `exp_dn` is writable for `length` bytes.
    let out_slice =
        unsafe { core::slice::from_raw_parts_mut(exp_dn.cast::<u8>(), length as usize) };
    core_dn_expand(msg_slice, off, out_slice).map_or(-1, |(consumed, _)| consumed as c_int)
}

/// Compresses a presentation domain name into DNS wire format (`dn_comp(3)`).
///
/// # Safety
///
/// `exp_dn` must be NUL-terminated; `comp_dn` must be writable for `length` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dn_comp(
    exp_dn: *const c_char,
    comp_dn: *mut c_uchar,
    length: c_int,
    _dnptrs: *mut *mut c_uchar,
    _lastdnptr: *mut *mut c_uchar,
) -> c_int {
    if exp_dn.is_null() || comp_dn.is_null() || length <= 0 {
        return -1;
    }
    // SAFETY: `exp_dn` is NUL-terminated.
    let src = unsafe { CStr::from_ptr(exp_dn) }.to_bytes();
    // SAFETY: `comp_dn` is writable for `length` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(comp_dn, length as usize) };
    dn_comp_simple(src, out).map_or(-1, |n| n as c_int)
}

fn random_txid() -> Option<u16> {
    let mut b = [0u8; 2];
    if crate::sys::random::fill_exact(&mut b) {
        Some(u16::from_ne_bytes(b))
    } else {
        // Fail closed: predictable TXIDs enable Kaminsky spoofing.
        None
    }
}

/// True when the answer echoes the query's question section (QNAME/type/class).
fn dns_question_matches(
    query: *const c_uchar,
    qlen: usize,
    answer: *const c_uchar,
    alen: usize,
) -> bool {
    if qlen < 12 || alen < 12 {
        return false;
    }
    // SAFETY: caller bounds `qlen` to a readable query buffer.
    let q = unsafe { core::slice::from_raw_parts(query, qlen) };
    // SAFETY: caller bounds `alen` to a readable answer buffer.
    let a = unsafe { core::slice::from_raw_parts(answer, alen) };
    let qqd = u16::from_be_bytes([q[4], q[5]]) as usize;
    let aqd = u16::from_be_bytes([a[4], a[5]]) as usize;
    if qqd == 0 || qqd != aqd {
        return false;
    }
    let mut qpos = 12usize;
    let mut apos = 12usize;
    for _ in 0..qqd {
        let mut qname = [0u8; 256];
        let mut aname = [0u8; 256];
        let Some((qcons, qnlen)) = core_dn_expand(q, qpos, &mut qname) else {
            return false;
        };
        let Some((acons, anlen)) = core_dn_expand(a, apos, &mut aname) else {
            return false;
        };
        if qnlen != anlen || !qname[..qnlen].eq_ignore_ascii_case(&aname[..anlen]) {
            return false;
        }
        let qnext = qpos + qcons;
        let anext = apos + acons;
        if qnext + 4 > q.len() || anext + 4 > a.len() {
            return false;
        }
        if q[qnext..qnext + 4] != a[anext..anext + 4] {
            return false;
        }
        qpos = qnext + 4;
        apos = anext + 4;
    }
    true
}

fn ephemeral_sport() -> Option<u16> {
    let mut b = [0u8; 2];
    if !crate::sys::random::fill_exact(&mut b) {
        return None;
    }
    let v = u16::from_ne_bytes(b);
    // Ephemeral range 49152–65535 (Kaminsky: port + txid entropy).
    Some(49152 + (v % (65535 - 49152 + 1)))
}

/// Bind an explicit ephemeral IPv4 source port with collision retries.
///
/// Never falls back to kernel port `0` (same Kaminsky policy as `netdb`).
fn bind_ephemeral_v4(fd: c_int) -> bool {
    for _ in 0..64 {
        let Some(sport) = ephemeral_sport() else {
            return false;
        };
        let bind_sa = sockaddr_in {
            sin_family: AF_INET as _,
            sin_port: htons(sport),
            sin_addr: in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        // SAFETY: `bind_sa` is a valid IPv4 sockaddr for this datagram socket.
        let rc = unsafe {
            bind(
                fd,
                (&raw const bind_sa).cast(),
                core::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        if rc == 0 {
            return true;
        }
        if get_errno() != EADDRINUSE {
            return false;
        }
    }
    false
}

/// Bind an explicit ephemeral IPv6 source port with collision retries.
fn bind_ephemeral_v6(fd: c_int) -> bool {
    for _ in 0..64 {
        let Some(sport) = ephemeral_sport() else {
            return false;
        };
        let bind_sa = sockaddr_in6 {
            sin6_family: AF_INET6 as _,
            sin6_port: htons(sport),
            sin6_flowinfo: 0,
            sin6_addr: in6_addr { s6_addr: [0; 16] },
            sin6_scope_id: 0,
        };
        // SAFETY: `bind_sa` is a valid IPv6 sockaddr for this datagram socket.
        let rc = unsafe {
            bind(
                fd,
                (&raw const bind_sa).cast(),
                core::mem::size_of::<sockaddr_in6>() as socklen_t,
            )
        };
        if rc == 0 {
            return true;
        }
        if get_errno() != EADDRINUSE {
            return false;
        }
    }
    false
}

/// Builds a DNS query into `buf` once recurse/txid are known.
///
/// # Safety
///
/// `dname` must be NUL-terminated; `buf` must be writable for `buflen` bytes.
#[allow(clippy::too_many_arguments)]
unsafe fn res_mkquery_build(
    op: c_int,
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    buf: *mut c_uchar,
    buflen: c_int,
    recurse: bool,
    id: u16,
) -> c_int {
    // SAFETY: `buf` is writable for `buflen` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, buflen as usize) };
    out[..12].fill(0);
    out[0..2].copy_from_slice(&id.to_be_bytes());
    let flags: u16 = (((op as u16) & 0xf) << 11) | if recurse { 0x0100 } else { 0 };
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes());

    // SAFETY: `dname` is NUL-terminated.
    let dbytes = unsafe { CStr::from_ptr(dname) }.to_bytes();
    let Some(qlen) = dn_comp_simple(dbytes, &mut out[12..]) else {
        set_errno(EMSGSIZE);
        return -1;
    };
    if 12 + qlen + 4 > out.len() {
        set_errno(EMSGSIZE);
        return -1;
    }
    let pos = 12 + qlen;
    out[pos..pos + 2].copy_from_slice(&(type_val as u16).to_be_bytes());
    out[pos + 2..pos + 4].copy_from_slice(&(class_val as u16).to_be_bytes());
    (pos + 4) as c_int
}

/// Constructs a DNS query message in `buf` (`res_mkquery(3)`).
///
/// # Safety
///
/// `dname` must be NUL-terminated; `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_mkquery(
    op: c_int,
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    _data: *const c_uchar,
    _datalen: c_int,
    _newrr: *const c_uchar,
    buf: *mut c_uchar,
    buflen: c_int,
) -> c_int {
    // SAFETY: forwarded to the global-state form.
    unsafe {
        res_nmkquery(
            core::ptr::null_mut(),
            op,
            dname,
            class_val,
            type_val,
            _data,
            _datalen,
            _newrr,
            buf,
            buflen,
        )
    }
}

/// Sends a pre-formatted DNS query and receives the answer (`res_send(3)`).
///
/// # Safety
///
/// `msg` must be readable for `msglen` bytes; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_send(
    msg: *const c_uchar,
    msglen: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    // SAFETY: forwarded to the global-state form.
    unsafe { res_nsend(core::ptr::null_mut(), msg, msglen, answer, anslen) }
}

/// Snapshot nameserver list / retransmit from `state` (or global `_res`).
///
/// # Safety
///
/// `state` is null/`_res` or a live per-state object from [`res_ninit`].
unsafe fn snapshot_ns(state: res_state, ns_copy: &mut [ResNs; MAXNS]) -> (usize, i32) {
    let state = resolve_res_state(state);
    if is_global_res_state(state) {
        let _guard = RES_LOCK.lock();
        res_ensure_init_locked();
        // SAFETY: `_res` is initialized; `RES_LOCK` held.
        let retrans = unsafe { (*core::ptr::addr_of!(_res)).retrans.max(1) * 1000 };
        // SAFETY: `_res` is initialized; `RES_LOCK` held.
        let ns_len = unsafe { collect_ns(&*core::ptr::addr_of!(_res), ns_copy) };
        return (ns_len, retrans);
    }
    // Per-state object must be `res_ninit`'d; do not snapshot an uninitialized
    // struct after only refreshing the process template.
    // SAFETY: `state` is a writable non-global `__res_state`.
    if unsafe { ((*state).options & RES_INIT) == 0 } {
        // SAFETY: same contract as public `res_ninit`.
        if unsafe { res_ninit(state) } != 0 {
            return (0, 1000);
        }
    }
    // SAFETY: per-state object is live and initialized; caller owns sync.
    let st = unsafe { &*state };
    let retrans = st.retrans.max(1) * 1000;
    let ns_len = collect_ns(st, ns_copy);
    (ns_len, retrans)
}

/// Internal send using an explicit resolver state.
///
/// # Safety
///
/// See [`res_send`]; `state` is null/`_res` or a live per-state object.
unsafe fn res_send_with(
    state: res_state,
    msg: *const c_uchar,
    msglen: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    if msg.is_null() || answer.is_null() || msglen < 12 || anslen <= 0 {
        set_errno(EINVAL);
        return -1;
    }
    let mut ns_copy = [ResNs::V4(sockaddr_in {
        sin_family: 0,
        sin_port: 0,
        sin_addr: in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    }); MAXNS];
    // SAFETY: `state` contract as documented.
    let (ns_len, retrans) = unsafe { snapshot_ns(state, &mut ns_copy) };
    // SAFETY: `msglen >= 12` checked above.
    let expected_id = u16::from_be_bytes(unsafe { [*msg, *msg.add(1)] });
    'ns: for &ns in &ns_copy[..ns_len] {
        let (fd, bound, conn) = match ns {
            ResNs::V4(sa) => {
                let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if fd < 0 {
                    continue;
                }
                let bound = bind_ephemeral_v4(fd);
                let conn = if bound {
                    // SAFETY: `sa` is stack-allocated `sockaddr_in`.
                    unsafe {
                        connect(
                            fd,
                            (&raw const sa).cast(),
                            core::mem::size_of::<sockaddr_in>() as socklen_t,
                        )
                    }
                } else {
                    -1
                };
                (fd, bound, conn)
            }
            ResNs::V6(sa) => {
                let fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if fd < 0 {
                    continue;
                }
                let bound = bind_ephemeral_v6(fd);
                let conn = if bound {
                    // SAFETY: `sa` is stack-allocated `sockaddr_in6`.
                    unsafe {
                        connect(
                            fd,
                            (&raw const sa).cast(),
                            core::mem::size_of::<sockaddr_in6>() as socklen_t,
                        )
                    }
                } else {
                    -1
                };
                (fd, bound, conn)
            }
        };
        if !bound {
            // SAFETY: `fd` was just opened.
            unsafe { close(fd) };
            set_errno(crate::errno::EAGAIN);
            return -1;
        }
        if conn < 0 {
            // SAFETY: `fd` was just opened.
            unsafe { close(fd) };
            continue;
        }
        // SAFETY: `msg` is readable for `msglen` bytes.
        let s = unsafe { send(fd, msg.cast(), msglen as usize, 0) };
        if s != msglen as isize {
            // SAFETY: `fd` was just opened.
            unsafe { close(fd) };
            continue;
        }
        // Poll within the retransmit window; discard spoofed / mismatched TXIDs.
        // `discard_budget` bounds short-packet floods that would otherwise spin
        // forever because `poll` returns immediately when tiny datagrams queue.
        let mut remaining = retrans;
        let mut discard_budget = (retrans as u32).saturating_mul(8).max(32);
        while remaining > 0 && discard_budget > 0 {
            let mut pfd = pollfd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is stack-allocated.
            let pr = unsafe { poll(&mut pfd, 1, remaining) };
            if pr <= 0 || (pfd.revents & POLLIN) == 0 {
                break;
            }
            // SAFETY: `answer` is writable for `anslen` bytes. `MSG_TRUNC`
            // returns the wire length even when the datagram exceeds `anslen`.
            let r = unsafe { recv(fd, answer.cast(), anslen as usize, MSG_TRUNC) };
            if r < 12 {
                // Truncated or error: consume budget so floods cannot hang.
                if r < 0 {
                    break;
                }
                discard_budget -= 1;
                remaining = remaining.saturating_sub(1);
                continue;
            }
            let copied = (r as usize).min(anslen as usize);
            // SAFETY: at least 12 bytes were written into `answer`.
            let got_id = u16::from_be_bytes(unsafe { [*answer, *answer.add(1)] });
            // SAFETY: header bytes 2..4 are within the received datagram.
            let flags = u16::from_be_bytes(unsafe { [*answer.add(2), *answer.add(3)] });
            // Require matching TXID, QR=1, and echoed question (QNAME/type/class).
            // Question check uses only the bytes present in `answer`.
            if got_id == expected_id
                && (flags & 0x8000) != 0
                && dns_question_matches(msg, msglen as usize, answer.cast_const(), copied)
            {
                // SAFETY: `fd` was opened above.
                unsafe { close(fd) };
                // TC bit or a short caller buffer that clipped the datagram —
                // retry over TCP rather than returning a partial RRset.
                if (flags & 0x0200) != 0 || r > anslen as isize {
                    // SAFETY: `msg`/`answer` bounds match `res_send_with` contract.
                    let tcp = unsafe { res_send_tcp(ns, msg, msglen, answer, anslen, expected_id) };
                    if let Some(n) = tcp {
                        return n;
                    }
                    continue 'ns;
                }
                return r as c_int;
            }
            // Mismatched spoof: continue polling for the real answer.
            discard_budget -= 1;
            remaining = remaining.saturating_sub(1);
        }
        // SAFETY: `fd` was opened above.
        unsafe { close(fd) };
    }
    set_errno(crate::errno::EAGAIN);
    -1
}

/// TCP fallback for a truncated UDP DNS reply (`res_send` path).
///
/// # Safety
///
/// `msg` readable for `msglen`; `answer` writable for `anslen`.
unsafe fn res_send_tcp(
    ns: ResNs,
    msg: *const c_uchar,
    msglen: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
    expected_id: u16,
) -> Option<c_int> {
    if msglen < 12 || msglen as usize > 512 || anslen < 12 {
        return None;
    }
    let (fd, conn) = match ns {
        ResNs::V4(sa) => {
            let fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
            if fd < 0 {
                return None;
            }
            // SAFETY: `sa` is a stack `sockaddr_in`.
            let conn = unsafe {
                connect(
                    fd,
                    (&raw const sa).cast(),
                    core::mem::size_of::<sockaddr_in>() as socklen_t,
                )
            };
            (fd, conn)
        }
        ResNs::V6(sa) => {
            let fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
            if fd < 0 {
                return None;
            }
            // SAFETY: `sa` is a stack `sockaddr_in6`.
            let conn = unsafe {
                connect(
                    fd,
                    (&raw const sa).cast(),
                    core::mem::size_of::<sockaddr_in6>() as socklen_t,
                )
            };
            (fd, conn)
        }
    };
    if conn < 0 {
        // SAFETY: `fd` was just opened.
        unsafe { close(fd) };
        return None;
    }
    let mut framed = [0u8; 514];
    framed[0..2].copy_from_slice(&(msglen as u16).to_be_bytes());
    // SAFETY: `msg` is readable for `msglen` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(msg, framed.as_mut_ptr().add(2), msglen as usize);
    }
    let total = 2 + msglen as usize;
    let mut sent = 0usize;
    while sent < total {
        // SAFETY: remaining framed query is readable.
        let n = unsafe { send(fd, framed.as_ptr().add(sent).cast(), total - sent, 0) };
        if n <= 0 {
            if n < 0 && get_errno() == EINTR {
                continue;
            }
            // SAFETY: `fd` opened above.
            unsafe { close(fd) };
            return None;
        }
        sent += n as usize;
    }
    let mut hdr = [0u8; 2];
    let mut hdr_got = 0usize;
    while hdr_got < 2 {
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is stack-allocated.
        if unsafe { poll(&mut pfd, 1, 3000) } <= 0 {
            // SAFETY: `fd` opened above.
            unsafe { close(fd) };
            return None;
        }
        // SAFETY: remainder of `hdr` is writable.
        let n = unsafe { recv(fd, hdr.as_mut_ptr().add(hdr_got).cast(), 2 - hdr_got, 0) };
        if n <= 0 {
            // SAFETY: `fd` opened above.
            unsafe { close(fd) };
            return None;
        }
        hdr_got += n as usize;
    }
    let resp_len = u16::from_be_bytes(hdr) as usize;
    if resp_len < 12 || resp_len > anslen as usize {
        // SAFETY: `fd` opened above.
        unsafe { close(fd) };
        return None;
    }
    let mut got = 0usize;
    while got < resp_len {
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is stack-allocated.
        if unsafe { poll(&mut pfd, 1, 3000) } <= 0 {
            // SAFETY: `fd` opened above.
            unsafe { close(fd) };
            return None;
        }
        // SAFETY: `answer` has `anslen` writable bytes; `got < resp_len <= anslen`.
        let n = unsafe { recv(fd, answer.add(got).cast(), resp_len - got, 0) };
        if n <= 0 {
            // SAFETY: `fd` opened above.
            unsafe { close(fd) };
            return None;
        }
        got += n as usize;
    }
    // SAFETY: `fd` opened above.
    unsafe { close(fd) };
    // SAFETY: full response is in `answer` for `resp_len >= 12` bytes.
    let got_id = u16::from_be_bytes(unsafe { [*answer, *answer.add(1)] });
    // SAFETY: header bytes 2..4 are within the received response.
    let flags = u16::from_be_bytes(unsafe { [*answer.add(2), *answer.add(3)] });
    if got_id == expected_id
        && (flags & 0x8000) != 0
        && dns_question_matches(msg, msglen as usize, answer.cast_const(), resp_len)
    {
        Some(resp_len as c_int)
    } else {
        None
    }
}

/// Formats and sends a DNS query for `dname` (`res_query(3)`).
///
/// # Safety
///
/// `dname` must be NUL-terminated; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_query(
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    // SAFETY: forwarded to the global-state form.
    unsafe {
        res_nquery(
            core::ptr::null_mut(),
            dname,
            class_val,
            type_val,
            answer,
            anslen,
        )
    }
}

/// Queries DNS with search-domain resolution (`res_search(3)`).
///
/// # Safety
///
/// `dname` must be NUL-terminated; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_search(
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    // SAFETY: forwarded to the global-state form.
    unsafe {
        res_nsearch(
            core::ptr::null_mut(),
            dname,
            class_val,
            type_val,
            answer,
            anslen,
        )
    }
}

/// Queries DNS for `name` concatenated with optional `domain` (`res_querydomain(3)`).
///
/// # Safety
///
/// `name` and optional `domain` must be NUL-terminated; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_querydomain(
    name: *const c_char,
    domain: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    if name.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    if domain.is_null() {
        // SAFETY: `name` and `answer` satisfy contract.
        return unsafe { res_query(name, class_val, type_val, answer, anslen) };
    }
    // SAFETY: `name` and `domain` are NUL-terminated.
    let nb = unsafe { CStr::from_ptr(name) }.to_bytes();
    // SAFETY: see above.
    let db = unsafe { CStr::from_ptr(domain) }.to_bytes();
    let mut joined = [0u8; 512];
    if nb.len() + db.len() + 2 > joined.len() {
        set_errno(EMSGSIZE);
        return -1;
    }
    joined[..nb.len()].copy_from_slice(nb);
    joined[nb.len()] = b'.';
    joined[nb.len() + 1..nb.len() + 1 + db.len()].copy_from_slice(db);
    joined[nb.len() + 1 + db.len()] = 0;
    // SAFETY: `joined` is NUL-terminated.
    unsafe { res_query(joined.as_ptr().cast(), class_val, type_val, answer, anslen) }
}

fn label_ok(bytes: &[u8], host: bool) -> bool {
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        let alnum = b.is_ascii_alphanumeric();
        let hyphen = b == b'-';
        let under = !host && b == b'_';
        if !(alnum || hyphen || under) {
            return false;
        }
        if (i == 0 || i + 1 == bytes.len()) && (hyphen || under) {
            return false;
        }
    }
    true
}

fn domain_labels_ok(dn: *const c_char, host: bool) -> c_int {
    if dn.is_null() {
        return 0;
    }
    // SAFETY: `dn` is NUL-terminated.
    let bytes = unsafe { CStr::from_ptr(dn) }.to_bytes();
    if bytes.is_empty() {
        return c_int::from(!host);
    }
    for label in bytes.split(|&b| b == b'.') {
        if !label_ok(label, host) {
            return 0;
        }
    }
    1
}

/// Validates a hostname-shaped domain (`res_hnok(3)`).
///
/// # Safety
///
/// `dn` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_hnok(dn: *const c_char) -> c_int {
    domain_labels_ok(dn, true)
}

/// Validates a DNS domain name (`res_dnok(3)`).
///
/// # Safety
///
/// `dn` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_dnok(dn: *const c_char) -> c_int {
    domain_labels_ok(dn, false)
}

/// Validates a mailbox domain (`res_mailok(3)`).
///
/// # Safety
///
/// `dn` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_mailok(dn: *const c_char) -> c_int {
    if dn.is_null() {
        return 0;
    }
    // SAFETY: `dn` is NUL-terminated.
    let bytes = unsafe { CStr::from_ptr(dn) }.to_bytes();
    let Some(at) = bytes.iter().position(|&b| b == b'@') else {
        // SAFETY: no `@`; treat as a host label list.
        return unsafe { res_hnok(dn) };
    };
    if at == 0 || at + 1 >= bytes.len() {
        return 0;
    }
    let mut local = [0u8; 256];
    if at + 1 > local.len() {
        return 0;
    }
    local[..at].copy_from_slice(&bytes[..at]);
    local[at] = 0;
    // SAFETY: local part is copied and NUL-terminated for `res_dnok`.
    let local_ok = unsafe { res_dnok(local.as_ptr().cast()) };
    if local_ok == 0 {
        return 0;
    }
    // SAFETY: domain after `@` remains NUL-terminated inside `bytes`.
    unsafe { res_hnok(dn.add(at + 1)) }
}

/// Validates an in-addr owner name (`res_ownok(3)`).
///
/// # Safety
///
/// `dn` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_ownok(dn: *const c_char) -> c_int {
    // SAFETY: same contract as `res_hnok`.
    unsafe { res_hnok(dn) }
}

/// Returns a 16-bit resolver query id (`res_randomid(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn res_randomid() -> c_uint {
    let mut buf = [0u8; 2];
    // CSPRNG: never return a zeroed id after a failed `getrandom`.
    crate::sys::random::fill_exact_or_abort(&mut buf);
    u16::from_ne_bytes(buf) as c_uint
}

/// Closes a per-state resolver context (`res_nclose(3)`).
///
/// # Safety
///
/// `state` must be null or a valid `__res_state`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_nclose(state: res_state) {
    // Null / process `_res` template: nothing to free (search strings live in
    // `SEARCH_BUFS`). Do not resolve null through [`__res_state`] here — that
    // would tear down the calling thread's live TLS context on a no-op close.
    if state.is_null() || is_global_res_state(state) {
        return;
    }
    // SAFETY: non-global `state` owns any non-`SEARCH_BUFS` `dnsrch` pointers.
    unsafe { free_owned_dnsrch(state) };
    // Clear `RES_INIT` so a later send/search re-runs `res_ninit` rather than
    // observing an empty search list with a stale "initialized" flag.
    // SAFETY: `state` is a live non-global object we just closed.
    unsafe {
        (*state).options &= !RES_INIT;
    }
}

/// Internal `res_nclose` with an address-free flag (`__res_iclose`).
///
/// # Safety
///
/// Same contract as [`res_nclose`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __res_iclose(state: res_state, _free_addr: c_int) {
    // SAFETY: forwarded; purelibc has no resolver sockets to tear down.
    unsafe { res_nclose(state) };
}

/// Initializes a per-state resolver context (`res_ninit(3)`).
///
/// # Safety
///
/// `state` must point to a writable `__res_state`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_ninit(state: res_state) -> c_int {
    if state.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // Initialize and copy under one critical section so `state` cannot observe a
    // half-updated global `_res`.
    let _guard = RES_LOCK.lock();
    let rc = res_init_unlocked();
    if rc != 0 {
        return rc;
    }
    if is_global_res_state(state) {
        return 0;
    }
    // Only free prior owned `dnsrch` strings when this object was already
    // initialized. A first-time caller often passes an uninitialized
    // `__res_state`; freeing its garbage pointers would corrupt the heap.
    // SAFETY: reading `options` is fine on any writable `state`; we only free
    // when `RES_INIT` marks a previous successful `res_ninit`.
    let previously_inited = unsafe { ((*state).options & RES_INIT) != 0 };
    if previously_inited {
        // SAFETY: prior `res_ninit` installed owned (or null) `dnsrch` entries.
        unsafe { free_owned_dnsrch(state) };
    }
    // SAFETY: both sides are live `__res_state` objects; `RES_LOCK` is held.
    unsafe {
        *state = _res;
    }
    // SAFETY: replace aliases into `SEARCH_BUFS` with private copies.
    unsafe { own_dnsrch_copies(state) }
}

/// Per-state `res_mkquery` (`res_nmkquery(3)`).
///
/// # Safety
///
/// See [`res_mkquery`]; `state` may be null (falls back to `_res`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_nmkquery(
    state: res_state,
    op: c_int,
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    _data: *const c_uchar,
    _datalen: c_int,
    _newrr: *const c_uchar,
    buf: *mut c_uchar,
    buflen: c_int,
) -> c_int {
    if dname.is_null() || buf.is_null() || buflen < 17 {
        set_errno(EINVAL);
        return -1;
    }
    let state = resolve_res_state(state);
    let Some(id) = random_txid() else {
        set_errno(crate::errno::EAGAIN);
        return -1;
    };
    let recurse = if is_global_res_state(state) {
        let _guard = RES_LOCK.lock();
        res_ensure_init_locked();
        // SAFETY: `RES_LOCK` held while reading/writing `_res`.
        unsafe {
            _res.id = id;
            (_res.options & 0x40) != 0
        }
    } else {
        // SAFETY: writable per-state object.
        if unsafe { ((*state).options & RES_INIT) == 0 } && unsafe { res_ninit(state) } != 0 {
            return -1;
        }
        // SAFETY: per-state object is initialized.
        unsafe {
            (*state).id = id;
            ((*state).options & 0x40) != 0
        }
    };
    // SAFETY: arguments validated above.
    unsafe { res_mkquery_build(op, dname, class_val, type_val, buf, buflen, recurse, id) }
}

/// Per-state `res_send` (`res_nsend(3)`).
///
/// # Safety
///
/// See [`res_send`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_nsend(
    state: res_state,
    msg: *const c_uchar,
    msglen: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    // SAFETY: forwarded with explicit state.
    unsafe { res_send_with(state, msg, msglen, answer, anslen) }
}

/// DNS header RCODE from a successful `res_nquery` wire buffer.
fn dns_wire_rcode(answer: *const c_uchar, nbytes: c_int) -> Option<u16> {
    if answer.is_null() || nbytes < 12 {
        return None;
    }
    // SAFETY: caller supplied a successful `res_nquery` length (≥ 12) into `answer`.
    let flags = u16::from_be_bytes(unsafe { [*answer.add(2), *answer.add(3)] });
    Some(flags & 0x000f)
}

/// True when `answer` holds a DNS header with RCODE=NXDOMAIN (`3`).
///
/// `nbytes` is the length returned by `res_nquery` / `res_nsend` (≥ 12 on success).
fn dns_wire_is_nxdomain(answer: *const c_uchar, nbytes: c_int) -> bool {
    dns_wire_rcode(answer, nbytes) == Some(3)
}

/// BIND/glibc `res_search`: continue the search list on NXDOMAIN, SERVFAIL, and
/// REFUSED. NODATA (NOERROR + empty answer) is a final positive result.
fn dns_wire_continue_search(answer: *const c_uchar, nbytes: c_int) -> bool {
    matches!(dns_wire_rcode(answer, nbytes), Some(2 | 3 | 5))
}

/// Per-state `res_query` (`res_nquery(3)`).
///
/// # Safety
///
/// See [`res_query`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_nquery(
    state: res_state,
    name: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    let mut qbuf = [0u8; 280];
    // SAFETY: `name` is NUL-terminated; `qbuf` is writable.
    let qlen = unsafe {
        res_nmkquery(
            state,
            QUERY,
            name,
            class_val,
            type_val,
            core::ptr::null(),
            0,
            core::ptr::null(),
            qbuf.as_mut_ptr(),
            qbuf.len() as c_int,
        )
    };
    if qlen < 0 {
        return -1;
    }
    // SAFETY: `qbuf` has `qlen` bytes; `answer` is writable for `anslen` bytes.
    unsafe { res_nsend(state, qbuf.as_ptr(), qlen, answer, anslen) }
}

/// Per-state `res_search` (`res_nsearch(3)`).
///
/// # Safety
///
/// See [`res_search`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_nsearch(
    state: res_state,
    name: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    if name.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let state = resolve_res_state(state);
    // SAFETY: `name` is NUL-terminated.
    let name_bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    let dots = name_bytes.iter().filter(|&&b| b == b'.').count();
    let trailing_dot = name_bytes.last() == Some(&b'.');
    // Snapshot search domains so concurrent `res_init` cannot rewrite buffers
    // while we walk the list (and so per-state uses its own owned strings).
    let mut search_bufs = [[0u8; 256]; MAXDNSRCH];
    let mut search_count = 0usize;
    let try_as_is = if is_global_res_state(state) {
        let _guard = RES_LOCK.lock();
        res_ensure_init_locked();
        // SAFETY: reading `_res` under `RES_LOCK`.
        let ndots = unsafe { (_res.ndots_nsort & 0x0f) as usize };
        let try_as_is = trailing_dot || dots >= ndots;
        // SAFETY: `_res.dnsrch` entries are null or NUL-terminated from init.
        let search = unsafe { _res.dnsrch };
        for &dom in search.iter() {
            if dom.is_null() || search_count >= MAXDNSRCH {
                break;
            }
            // SAFETY: domain entry is NUL-terminated when set by `res_init`.
            let bytes = unsafe { CStr::from_ptr(dom) }.to_bytes();
            let n = bytes.len().min(255);
            search_bufs[search_count][..n].copy_from_slice(&bytes[..n]);
            search_bufs[search_count][n] = 0;
            search_count += 1;
        }
        try_as_is
    } else {
        // SAFETY: writable per-state object.
        if unsafe { ((*state).options & RES_INIT) == 0 } && unsafe { res_ninit(state) } != 0 {
            return -1;
        }
        // SAFETY: per-state object is live with owned `dnsrch` strings.
        let st = unsafe { &*state };
        let ndots = (st.ndots_nsort & 0x0f) as usize;
        let try_as_is = trailing_dot || dots >= ndots;
        for &dom in st.dnsrch.iter() {
            if dom.is_null() || search_count >= MAXDNSRCH {
                break;
            }
            // SAFETY: owned NUL-terminated search string from `res_ninit`.
            let bytes = unsafe { CStr::from_ptr(dom) }.to_bytes();
            let n = bytes.len().min(255);
            search_bufs[search_count][..n].copy_from_slice(&bytes[..n]);
            search_bufs[search_count][n] = 0;
            search_count += 1;
        }
        try_as_is
    };
    // Remember the last NXDOMAIN wire answer so we can return it if every
    // search suffix also NXDOMAINs (BIND/glibc `res_search` behaviour).
    let mut last_nx: Option<c_int> = None;
    let mut last_soft: Option<c_int> = None;
    let mut last_err: Option<c_int> = None;
    if try_as_is {
        // SAFETY: same contract as `res_nquery`.
        let rc = unsafe { res_nquery(state, name, class_val, type_val, answer, anslen) };
        if rc >= 0 {
            // Absolute names stop even on NXDOMAIN/SERVFAIL. Otherwise continue
            // the search list for NXDOMAIN / SERVFAIL / REFUSED.
            if trailing_dot || !dns_wire_continue_search(answer, rc) {
                return rc;
            }
            last_soft = Some(rc);
            if dns_wire_is_nxdomain(answer, rc) {
                last_nx = Some(rc);
            }
        } else if trailing_dot {
            return rc;
        } else {
            // Non-absolute as-is transport failure: keep it so a later
            // suffix-only NXDOMAIN cannot false-negative-cache the name.
            last_err = Some(rc);
        }
    }
    for buf in search_bufs.iter().take(search_count) {
        let dom = buf.as_ptr().cast::<c_char>();
        // SAFETY: `dom` is a NUL-terminated local snapshot.
        let rc = unsafe { res_nquerydomain(state, name, dom, class_val, type_val, answer, anslen) };
        if rc >= 0 {
            if !dns_wire_continue_search(answer, rc) {
                return rc;
            }
            last_soft = Some(rc);
            if dns_wire_is_nxdomain(answer, rc) {
                last_nx = Some(rc);
            }
            continue;
        }
        last_err = Some(rc);
    }
    if !try_as_is {
        // Prefer a later absolute query, but if it soft-fails after a suffix
        // transport failure, surface the transport error.
        // SAFETY: final absolute attempt.
        let rc = unsafe { res_nquery(state, name, class_val, type_val, answer, anslen) };
        if rc < 0 {
            return last_err.unwrap_or(rc);
        }
        if dns_wire_continue_search(answer, rc)
            && let Some(e) = last_err
        {
            return e;
        }
        return rc;
    }
    // Prefer a real later transport failure over an earlier soft DNS status.
    if let Some(e) = last_err {
        return e;
    }
    if let Some(n) = last_nx {
        return n;
    }
    if let Some(n) = last_soft {
        return n;
    }
    -1
}

/// Per-state `res_querydomain` (`res_nquerydomain(3)`).
///
/// # Safety
///
/// See [`res_querydomain`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_nquerydomain(
    state: res_state,
    name: *const c_char,
    domain: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    if name.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    if domain.is_null() {
        // SAFETY: `name` and `answer` satisfy contract.
        return unsafe { res_nquery(state, name, class_val, type_val, answer, anslen) };
    }
    // SAFETY: `name` and `domain` are NUL-terminated.
    let nb = unsafe { CStr::from_ptr(name) }.to_bytes();
    // SAFETY: see above.
    let db = unsafe { CStr::from_ptr(domain) }.to_bytes();
    let mut joined = [0u8; 512];
    if nb.len() + db.len() + 2 > joined.len() {
        set_errno(EMSGSIZE);
        return -1;
    }
    joined[..nb.len()].copy_from_slice(nb);
    joined[nb.len()] = b'.';
    joined[nb.len() + 1..nb.len() + 1 + db.len()].copy_from_slice(db);
    joined[nb.len() + 1 + db.len()] = 0;
    // SAFETY: `joined` is NUL-terminated.
    unsafe {
        res_nquery(
            state,
            joined.as_ptr().cast(),
            class_val,
            type_val,
            answer,
            anslen,
        )
    }
}

/// Converts a compressed DNS name to presentation form (`ns_name_ntop`).
///
/// # Safety
///
/// `src` is a wire name; `dst` writable for `dstsiz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_ntop(
    src: *const c_uchar,
    dst: *mut c_char,
    dstsiz: size_t,
) -> c_int {
    if src.is_null() || dst.is_null() || dstsiz == 0 {
        set_errno(EINVAL);
        return -1;
    }
    // Build a tiny fake message so `dn_expand` can decode a single uncompressed name.
    let mut msg = [0u8; 256];
    let mut i = 0usize;
    // SAFETY: walk labels until root or overflow.
    unsafe {
        loop {
            let len = *src.add(i) as usize;
            if i + 1 + len > msg.len() {
                set_errno(EMSGSIZE);
                return -1;
            }
            msg[i] = len as u8;
            if len == 0 {
                i += 1;
                break;
            }
            if len > 63 {
                set_errno(EINVAL);
                return -1;
            }
            core::ptr::copy_nonoverlapping(src.add(i + 1), msg.as_mut_ptr().add(i + 1), len);
            i += 1 + len;
        }
    }
    // SAFETY: expand into caller buffer.
    let rc = unsafe {
        dn_expand(
            msg.as_ptr(),
            msg.as_ptr().add(i),
            msg.as_ptr(),
            dst,
            dstsiz as c_int,
        )
    };
    if rc < 0 {
        -1
    } else {
        // Return bytes written excluding NUL when possible.
        // SAFETY: `dst` is NUL-terminated on success.
        unsafe { crate::string::strlen(dst) as c_int }
    }
}

/// Converts presentation form to a compressed DNS name (`ns_name_pton`).
///
/// # Safety
///
/// `src` NUL-terminated; `dst` writable for `dstsiz` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_pton(
    src: *const c_char,
    dst: *mut c_uchar,
    dstsiz: size_t,
) -> c_int {
    if src.is_null() || dst.is_null() || dstsiz == 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: compress presentation name into `dst`.
    let rc = unsafe { dn_comp(src, dst, dstsiz as c_int, null_mut(), null_mut()) };
    if rc < 0 { -1 } else { rc }
}

/// Unpacks a compressed name (`ns_name_unpack`).
///
/// # Safety
///
/// Message/name pointers follow the BIND `ns_name_unpack` contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_unpack(
    msg: *const c_uchar,
    eom: *const c_uchar,
    src: *const c_uchar,
    dst: *mut c_uchar,
    dstsiz: size_t,
) -> c_int {
    if msg.is_null() || eom.is_null() || src.is_null() || dst.is_null() || dstsiz == 0 {
        set_errno(EINVAL);
        return -1;
    }
    let mut tmp = [0 as c_char; MAXDNAME as usize];
    // SAFETY: expand then re-encode without compression pointers.
    let consumed = unsafe { dn_expand(msg, eom, src, tmp.as_mut_ptr(), tmp.len() as c_int) };
    if consumed < 0 {
        return -1;
    }
    // SAFETY: encode presentation form into `dst`.
    let packed = unsafe { dn_comp(tmp.as_ptr(), dst, dstsiz as c_int, null_mut(), null_mut()) };
    if packed < 0 { -1 } else { consumed }
}

/// Packs an uncompressed name (`ns_name_pack`).
///
/// # Safety
///
/// Pointers follow the BIND `ns_name_pack` contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_pack(
    src: *const c_uchar,
    dst: *mut c_uchar,
    dstsiz: c_int,
    _dnptrs: *mut *mut c_uchar,
    _lastdnptr: *mut *mut c_uchar,
) -> c_int {
    if src.is_null() || dst.is_null() || dstsiz <= 0 {
        set_errno(EINVAL);
        return -1;
    }
    let mut tmp = [0 as c_char; MAXDNAME as usize];
    // SAFETY: convert wire name to presentation then compress.
    let ntop = unsafe { ns_name_ntop(src, tmp.as_mut_ptr(), tmp.len()) };
    if ntop < 0 {
        return -1;
    }
    // SAFETY: compress into destination.
    unsafe { dn_comp(tmp.as_ptr(), dst, dstsiz, null_mut(), null_mut()) }
}

/// Compresses a presentation name (`ns_name_compress`).
///
/// # Safety
///
/// See [`dn_comp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_compress(
    src: *const c_char,
    dst: *mut c_uchar,
    dstsiz: size_t,
    dnptrs: *mut *mut c_uchar,
    lastdnptr: *mut *mut c_uchar,
) -> c_int {
    // SAFETY: forwarded to `dn_comp`.
    unsafe { dn_comp(src, dst, dstsiz as c_int, dnptrs, lastdnptr) }
}

/// Uncompresses a wire name (`ns_name_uncompress`).
///
/// # Safety
///
/// See [`dn_expand`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_uncompress(
    msg: *const c_uchar,
    eom: *const c_uchar,
    src: *const c_uchar,
    dst: *mut c_char,
    dstsiz: size_t,
) -> c_int {
    // SAFETY: forwarded to `dn_expand`.
    unsafe { dn_expand(msg, eom, src, dst, dstsiz as c_int) }
}

/// Skips a compressed name (`ns_name_skip`).
///
/// # Safety
///
/// `ptrptr` points into `[..eom]`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_skip(ptrptr: *mut *const c_uchar, eom: *const c_uchar) -> c_int {
    if ptrptr.is_null() || eom.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: current pointer inside the message.
    let src = unsafe { *ptrptr };
    if src.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: skip one name.
    let n = unsafe { dn_skipname(src, eom) };
    if n < 0 {
        return -1;
    }
    // SAFETY: advance caller's cursor.
    unsafe {
        *ptrptr = src.add(n as usize);
    }
    0
}

c_data_object! {
    /// Resolver host-configuration knobs (`_res_hconf`).
    #[allow(non_upper_case_globals)]
    pub static mut _res_hconf: [u8; 64] = zeroed([0u8; 64]);
    strong = "_res_hconf";
    weak = [];
}

c_function_alias! {
    "__dn_comp" => dn_comp,
    "__dn_expand" => dn_expand,
    "__dn_skipname" => dn_skipname,
    "__res_dnok" => res_dnok,
    "__res_hnok" => res_hnok,
    "__res_init" => res_init,
    "__res_mailok" => res_mailok,
    "__res_mkquery" => res_mkquery,
    "__res_nclose" => res_nclose,
    "__res_ninit" => res_ninit,
    "__res_nmkquery" => res_nmkquery,
    "__res_nquery" => res_nquery,
    "__res_nquerydomain" => res_nquerydomain,
    "__res_nsearch" => res_nsearch,
    "__res_nsend" => res_nsend,
    "__res_ownok" => res_ownok,
    "__res_query" => res_query,
    "__res_querydomain" => res_querydomain,
    "__res_randomid" => res_randomid,
    "__res_search" => res_search,
    "__res_send" => res_send,
    "__b64_ntop" => b64_ntop,
    "__b64_pton" => b64_pton,
    "__putlong" => putlong,
    "__putshort" => putshort,
    "_getlong" => ns_get32,
    "_getshort" => ns_get16,
}

/// Reads a network-order 16-bit value (`ns_get16`).
///
/// # Safety
///
/// `src` must point to at least 2 readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_get16(src: *const u8) -> c_uint {
    // SAFETY: caller provides 2 readable bytes.
    let b = unsafe { core::slice::from_raw_parts(src, 2) };
    u16::from_be_bytes([b[0], b[1]]) as c_uint
}

/// Reads a network-order 32-bit value (`ns_get32`).
///
/// # Safety
///
/// `src` must point to at least 4 readable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_get32(src: *const u8) -> c_ulong {
    // SAFETY: caller provides 4 readable bytes.
    let b = unsafe { core::slice::from_raw_parts(src, 4) };
    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as c_ulong
}

/// Writes a network-order 16-bit value (`ns_put16`).
///
/// # Safety
///
/// `dst` must point to at least 2 writable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_put16(src: c_uint, dst: *mut u8) {
    let bytes = (src as u16).to_be_bytes();
    // SAFETY: caller provides 2 writable bytes.
    unsafe {
        *dst = bytes[0];
        *dst.add(1) = bytes[1];
    }
}

/// Writes a network-order 32-bit value (`ns_put32`).
///
/// # Safety
///
/// `dst` must point to at least 4 writable bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_put32(src: c_ulong, dst: *mut u8) {
    let bytes = (src as u32).to_be_bytes();
    // SAFETY: caller provides 4 writable bytes.
    unsafe {
        *dst = bytes[0];
        *dst.add(1) = bytes[1];
        *dst.add(2) = bytes[2];
        *dst.add(3) = bytes[3];
    }
}

/// Writes a network-order 32-bit value (`putlong` / `__putlong`).
///
/// # Safety
///
/// See [`ns_put32`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putlong(src: u32, dst: *mut u8) {
    // SAFETY: same as `ns_put32`.
    unsafe { ns_put32(src as c_ulong, dst) }
}

/// Writes a network-order 16-bit value (`putshort` / `__putshort`).
///
/// # Safety
///
/// See [`ns_put16`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putshort(src: c_uint, dst: *mut u8) {
    // SAFETY: same as `ns_put16`.
    unsafe { ns_put16(src, dst) }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 encode (`b64_ntop` / `__b64_ntop`).
///
/// # Safety
///
/// `src` readable for `srclength`; `target` writable for `targsize`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn b64_ntop(
    src: *const u8,
    srclength: size_t,
    target: *mut c_char,
    targsize: size_t,
) -> c_int {
    if src.is_null() || target.is_null() {
        return -1;
    }
    // SAFETY: readable input per caller.
    let input = unsafe { core::slice::from_raw_parts(src, srclength) };
    // SAFETY: writable output per caller.
    let out = unsafe { core::slice::from_raw_parts_mut(target.cast::<u8>(), targsize) };
    let need = input.len().div_ceil(3) * 4 + 1;
    if need > out.len() {
        return -1;
    }
    let mut o = 0usize;
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out[o] = B64[((n >> 18) & 0x3f) as usize];
        out[o + 1] = B64[((n >> 12) & 0x3f) as usize];
        out[o + 2] = B64[((n >> 6) & 0x3f) as usize];
        out[o + 3] = B64[(n & 0x3f) as usize];
        o += 4;
        i += 3;
    }
    if i < input.len() {
        let mut n = u32::from(input[i]) << 16;
        out[o] = B64[((n >> 18) & 0x3f) as usize];
        if i + 1 < input.len() {
            n |= u32::from(input[i + 1]) << 8;
            out[o + 1] = B64[((n >> 12) & 0x3f) as usize];
            out[o + 2] = B64[((n >> 6) & 0x3f) as usize];
            out[o + 3] = b'=';
        } else {
            out[o + 1] = B64[((n >> 12) & 0x3f) as usize];
            out[o + 2] = b'=';
            out[o + 3] = b'=';
        }
        o += 4;
    }
    out[o] = 0;
    o as c_int
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Base64 decode (`b64_pton` / `__b64_pton`).
///
/// # Safety
///
/// `src` NUL-terminated; `target` writable for `targsize`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn b64_pton(src: *const c_char, target: *mut u8, targsize: size_t) -> c_int {
    if src.is_null() || target.is_null() {
        return -1;
    }
    // SAFETY: NUL-terminated.
    let Some(bytes) = (unsafe { crate::ffi::cstr(src) }) else {
        return -1;
    };
    // SAFETY: writable output.
    let out = unsafe { core::slice::from_raw_parts_mut(target, targsize) };
    let mut vals = [0u8; 4];
    let mut vn = 0usize;
    let mut o = 0usize;
    for &b in bytes {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let Some(v) = b64_val(b) else {
            return -1;
        };
        vals[vn] = v;
        vn += 1;
        if vn == 4 {
            if o + 3 > out.len() {
                return -1;
            }
            out[o] = (vals[0] << 2) | (vals[1] >> 4);
            out[o + 1] = (vals[1] << 4) | (vals[2] >> 2);
            out[o + 2] = (vals[2] << 6) | vals[3];
            o += 3;
            vn = 0;
        }
    }
    if vn >= 2 {
        if o >= out.len() {
            return -1;
        }
        out[o] = (vals[0] << 2) | (vals[1] >> 4);
        o += 1;
        if vn >= 3 {
            if o >= out.len() {
                return -1;
            }
            out[o] = (vals[1] << 4) | (vals[2] >> 2);
            o += 1;
        }
    }
    o as c_int
}

/// Case-insensitive domain equality (`ns_samename`).
///
/// # Safety
///
/// Both arguments must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_samename(a: *const c_char, b: *const c_char) -> c_int {
    // SAFETY: null or NUL-terminated.
    let (Some(aa), Some(bb)) = (unsafe { crate::ffi::cstr(a) }, unsafe {
        crate::ffi::cstr(b)
    }) else {
        return -1;
    };
    i32::from(aa.eq_ignore_ascii_case(bb))
}

/// Whether `a` is `b` or a subdomain of `b` (`ns_samedomain`).
///
/// # Safety
///
/// Both arguments must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_samedomain(a: *const c_char, b: *const c_char) -> c_int {
    // SAFETY: null or NUL-terminated.
    let (Some(aa), Some(bb)) = (unsafe { crate::ffi::cstr(a) }, unsafe {
        crate::ffi::cstr(b)
    }) else {
        return 0;
    };
    if aa.eq_ignore_ascii_case(bb) {
        return 1;
    }
    if bb.is_empty() {
        return 1;
    }
    if aa.len() <= bb.len() {
        return 0;
    }
    let prefix = aa.len() - bb.len();
    if aa[prefix - 1] != b'.' {
        return 0;
    }
    i32::from(aa[prefix..].eq_ignore_ascii_case(bb))
}

/// Whether `a` is a strict subdomain of `b` (`ns_subdomain`).
///
/// # Safety
///
/// Both arguments must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_subdomain(a: *const c_char, b: *const c_char) -> c_int {
    // SAFETY: forwarded.
    if unsafe { ns_samename(a, b) } != 0 {
        return 0;
    }
    // SAFETY: forwarded.
    unsafe { ns_samedomain(a, b) }
}

/// Lowercases a DNS wire name (`ns_name_ntol`).
///
/// # Safety
///
/// `src` readable compressed name; `dst` writable for `dstsiz`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_ntol(src: *const u8, dst: *mut u8, dstsiz: size_t) -> c_int {
    if src.is_null() || dst.is_null() || dstsiz == 0 {
        return -1;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: walk labels inside caller buffer.
        let lab = unsafe { *src.add(i) } as usize;
        if lab == 0 {
            if i + 1 > dstsiz {
                return -1;
            }
            // SAFETY: writable.
            unsafe { *dst.add(i) = 0 };
            return (i + 1) as c_int;
        }
        if lab > 63 || i + 1 + lab > dstsiz {
            return -1;
        }
        // SAFETY: writable.
        unsafe { *dst.add(i) = lab as u8 };
        for j in 0..lab {
            // SAFETY: label bytes readable inside the source name.
            let c = unsafe { *src.add(i + 1 + j) };
            // SAFETY: destination slot writable for this label byte.
            unsafe { *dst.add(i + 1 + j) = c.to_ascii_lowercase() };
        }
        i += 1 + lab;
    }
}

/// Canonicalizes a presentation name (`ns_makecanon`).
///
/// # Safety
///
/// `src` NUL-terminated; `dst` writable for `dstsize`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_makecanon(
    src: *const c_char,
    dst: *mut c_char,
    dstsize: size_t,
) -> c_int {
    // SAFETY: null or NUL-terminated.
    let Some(bytes) = (unsafe { crate::ffi::cstr(src) }) else {
        return -1;
    };
    if dst.is_null() || dstsize == 0 {
        return -1;
    }
    let need = bytes.len() + 1 + usize::from(!bytes.ends_with(b"."));
    if need > dstsize {
        set_errno(EMSGSIZE);
        return -1;
    }
    // SAFETY: writable output.
    let out = unsafe { core::slice::from_raw_parts_mut(dst.cast::<u8>(), dstsize) };
    for (i, &b) in bytes.iter().enumerate() {
        out[i] = b.to_ascii_lowercase();
    }
    let mut n = bytes.len();
    if !bytes.ends_with(b".") {
        out[n] = b'.';
        n += 1;
    }
    out[n] = 0;
    0
}

/// Closes the global resolver (`__res_close`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __res_close() {
    // SAFETY: operate on the process resolver state.
    unsafe { res_nclose(__res_state()) };
}

/// Hosts-file enumeration hooks used by older resolvers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _sethtent(_stayopen: c_int) {}

/// Ends hosts-file enumeration (`_gethtent` companion).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _gethtent() -> *mut crate::netdb::hostent {
    null_mut()
}

/// Hosts-file lookup by name (`_gethtbyname`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _gethtbyname(name: *const c_char) -> *mut crate::netdb::hostent {
    // SAFETY: forwarded to `gethostbyname`.
    unsafe { crate::netdb::gethostbyname(name) }
}

/// Hosts-file lookup by name and family (`_gethtbyname2`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _gethtbyname2(
    name: *const c_char,
    af: c_int,
) -> *mut crate::netdb::hostent {
    // SAFETY: forwarded.
    unsafe { crate::netdb::gethostbyname2(name, af) }
}

/// Hosts-file lookup by address (`_gethtbyaddr`).
///
/// # Safety
///
/// `addr` readable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _gethtbyaddr(
    addr: *const c_void,
    len: socklen_t,
    typ: c_int,
) -> *mut crate::netdb::hostent {
    // SAFETY: forwarded.
    unsafe { crate::netdb::gethostbyaddr(addr, len, typ) }
}

c_function_alias! {
    "res_gethostbyname" => crate::netdb::gethostbyname,
    "res_gethostbyname2" => crate::netdb::gethostbyname2,
    "res_gethostbyaddr" => crate::netdb::gethostbyaddr,
}

/// Installs an optional query hook (`res_send_setqhook`).
///
/// # Safety
///
/// `hook` must be null or remain valid for the process lifetime.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_send_setqhook(_hook: *mut c_void) {}

/// Installs an optional response hook (`res_send_setrhook`).
///
/// # Safety
///
/// `hook` must be null or remain valid for the process lifetime.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_send_setrhook(_hook: *mut c_void) {}

c_data_object! {
    /// Opcode name table (`_res_opcodes`).
    #[allow(non_upper_case_globals)]
    pub static mut _res_opcodes: [*const c_char; 16] = zeroed([core::ptr::null(); 16]);
    strong = "_res_opcodes";
    weak = [];
}

// ---- remaining libresolv print/parse ABI stubs ----
/// Resolver helper stub (`__dn_count_labels`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __dn_count_labels(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`__fp_nquery`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fp_nquery(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__fp_query`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fp_query(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__fp_resstat`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fp_resstat(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__hostalias`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __hostalias(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__loc_aton`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __loc_aton(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`__loc_ntoa`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __loc_ntoa(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_cdname`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_cdname(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_cdnname`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_cdnname(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_class`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_class(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

c_data_object! {
    /// Class-symbol table for DNS printers (`__p_class_syms`).
    #[allow(non_upper_case_globals)]
    pub static mut __p_class_syms: *mut c_void = zeroed(core::ptr::null_mut());
    strong = "__p_class_syms";
    weak = [];
}

/// Resolver helper stub (`__p_fqname`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_fqname(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_fqnname`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_fqnname(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_option`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_option(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_query`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_query(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_rcode`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_rcode(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_secstodate`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_secstodate(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_time`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_time(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__p_type`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __p_type(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

c_data_object! {
    /// Type-symbol table for DNS printers (`__p_type_syms`).
    #[allow(non_upper_case_globals)]
    pub static mut __p_type_syms: *mut c_void = zeroed(core::ptr::null_mut());
    strong = "__p_type_syms";
    weak = [];
}

/// Resolver helper stub (`__res_hostalias`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __res_hostalias(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__res_isourserver`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __res_isourserver(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`__res_nameinquery`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __res_nameinquery(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`__res_queriesmatch`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __res_queriesmatch(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`__sym_ntop`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sym_ntop(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__sym_ntos`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sym_ntos(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`__sym_ston`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sym_ston(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`inet_net_ntop`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_net_ntop(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`inet_net_pton`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_net_pton(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`inet_neta`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_neta(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`ns_datetosecs`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_datetosecs(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`ns_format_ttl`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_format_ttl(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`ns_initparse`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_initparse(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`ns_msg_getflag`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_msg_getflag(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`ns_name_rollback`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_rollback(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`ns_parse_ttl`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_parse_ttl(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`ns_parserr`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_parserr(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`ns_skiprr`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_skiprr(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Resolver helper stub (`ns_sprintrr`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_sprintrr(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Resolver helper stub (`ns_sprintrrf`).
///
/// # Safety
///
/// Pointer arguments follow the BIND/libresolv contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ns_sprintrrf(
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
) -> *mut c_char {
    set_errno(ENOSYS);
    null_mut()
}

/// Temporary resolver context (`struct resolv_context`).
#[repr(C)]
pub struct ResolvContext {
    /// Backing `__res_state`.
    pub resp: *mut __res_state,
    /// Extended conf (optional).
    pub conf: *mut c_void,
    /// Nested get refcount.
    pub refcount: size_t,
    /// True when created from `_res`.
    pub from_res: bool,
    /// Thread list link (unused).
    pub next: *mut ResolvContext,
}

fn ctx_new(resp: *mut __res_state, from_res: bool) -> *mut ResolvContext {
    let p = crate::malloc::malloc(core::mem::size_of::<ResolvContext>()).cast::<ResolvContext>();
    if p.is_null() {
        return null_mut();
    }
    // SAFETY: freshly allocated context.
    unsafe {
        *p = ResolvContext {
            resp,
            conf: null_mut(),
            refcount: 1,
            from_res,
            next: null_mut(),
        };
    }
    p
}

/// Current temporary resolver context (`__resolv_context_get`).
///
/// Each call allocates a fresh context bound to the calling thread's
/// `__res_state()`. Nested gets intentionally do not share storage so
/// concurrent threads never race on a process-wide context pointer.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __resolv_context_get() -> *mut ResolvContext {
    ctx_new(__res_state(), true)
}

/// Pre-init temporary context (`__resolv_context_get_preinit`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __resolv_context_get_preinit() -> *mut ResolvContext {
    ctx_new(__res_state(), true)
}

/// Context wrapping an explicit `res_state` (`__resolv_context_get_override`).
///
/// # Safety
///
/// `resp` must be a live resolver state for the duration of the context.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __resolv_context_get_override(
    resp: *mut __res_state,
) -> *mut ResolvContext {
    if resp.is_null() {
        return null_mut();
    }
    ctx_new(resp, false)
}

/// Release a temporary resolver context (`__resolv_context_put`).
///
/// # Safety
///
/// `ctx` must be null or a context from the get helpers above.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __resolv_context_put(ctx: *mut ResolvContext) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: context owned by caller from get helpers.
    unsafe {
        (*ctx).refcount = (*ctx).refcount.saturating_sub(1);
        if (*ctx).refcount == 0 {
            crate::malloc::free(ctx.cast());
        }
    }
}

/// Context-aware DNS send used by glibc internals (`__res_context_send`).
///
/// Sends `buf` (and optionally `buf2`) through the context's `res_state`.
/// Dual-query/`ansp` reallocation paths used by some glibc callers are
/// approximated: the primary answer lands in `ans`, and a second query is
/// attempted into a heap buffer when `ansp2`/`nansp2` are provided.
///
/// # Safety
///
/// `ctx` must be a live context; query/answer pointers must satisfy
/// [`res_nsend`]. Optional out-params may be null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __res_context_send(
    ctx: *mut ResolvContext,
    buf: *const c_uchar,
    buflen: c_int,
    buf2: *const c_uchar,
    buflen2: c_int,
    ans: *mut c_uchar,
    anssiz: c_int,
    ansp: *mut *mut c_uchar,
    ansp2: *mut *mut c_uchar,
    nansp2: *mut c_int,
    resplen2: *mut c_int,
    ansp2_malloced: *mut c_int,
) -> c_int {
    if ctx.is_null() || buf.is_null() || ans.is_null() || anssiz < 12 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `ctx` is live; query/answer buffers and optional outs follow the ABI.
    unsafe {
        let state = (*ctx).resp;
        if state.is_null() {
            set_errno(EINVAL);
            return -1;
        }
        let n = res_nsend(state, buf, buflen, ans, anssiz);
        if !ansp.is_null() {
            *ansp = ans;
        }
        if n < 0 {
            return n;
        }
        if !buf2.is_null() && buflen2 > 0 && !ansp2.is_null() && !nansp2.is_null() {
            let cap = anssiz.max(512) as usize;
            let second = crate::malloc::malloc(cap).cast::<c_uchar>();
            if second.is_null() {
                return n;
            }
            let n2 = res_nsend(state, buf2, buflen2, second, cap as c_int);
            if n2 < 0 {
                crate::malloc::free(second.cast());
                if !resplen2.is_null() {
                    *resplen2 = -1;
                }
            } else {
                *ansp2 = second;
                *nansp2 = cap as c_int;
                if !resplen2.is_null() {
                    *resplen2 = n2;
                }
                if !ansp2_malloced.is_null() {
                    *ansp2_malloced = 1;
                }
            }
        }
        n
    }
}

/// DNS packet RR iterator (`struct ns_rr_cursor`).
#[repr(C)]
pub struct NsRrCursor {
    /// First byte of the packet.
    pub begin: *const c_uchar,
    /// One past the last byte of the packet.
    pub end: *const c_uchar,
    /// First resource record (or packet end).
    pub first_rr: *const c_uchar,
    /// Current parse position.
    pub current: *const c_uchar,
}

/// Wire-format resource record (`struct ns_rr_wire`).
#[repr(C)]
pub struct NsRrWire {
    /// Owner name of the record (uncompressed wire form).
    pub rname: [c_uchar; 255],
    /// Resource record type (`T_*`).
    pub rtype: c_ushort,
    /// Resource record class (`C_*`).
    pub rclass: c_ushort,
    /// Time-to-live field.
    pub ttl: c_uint,
    /// Start of resource record data.
    pub rdata: *const c_uchar,
    /// Length of the data at `rdata`, in bytes.
    pub rdlength: c_ushort,
}

/// Length of an uncompressed wire domain name, or `-1` on error.
///
/// # Safety
///
/// `p`/`eom` must bound a readable packet slice (`p <= eom`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_length_uncompressed(
    p: *const c_uchar,
    eom: *const c_uchar,
) -> c_int {
    if p.is_null() || eom.is_null() || p > eom {
        set_errno(EMSGSIZE);
        return -1;
    }
    let mut cur = p;
    // SAFETY: walk labels until NUL within `[p, eom)`, measuring the
    // remainder before any `add` so a truncated label cannot overflow.
    unsafe {
        while cur < eom {
            let remain = eom.offset_from(cur) as usize;
            let lab = *cur as usize;
            if lab == 0 {
                return cur.offset_from(p) as c_int + 1;
            }
            // Compression pointers are rejected for uncompressed names.
            if lab >= 0x40 {
                set_errno(EMSGSIZE);
                return -1;
            }
            if remain < 1 + lab {
                set_errno(EMSGSIZE);
                return -1;
            }
            cur = cur.add(1 + lab);
        }
    }
    set_errno(EMSGSIZE);
    -1
}

/// Initialize a DNS RR cursor (`__ns_rr_cursor_init`).
///
/// # Safety
///
/// `c` must be writable; `buf` must be readable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_rr_cursor_init(
    c: *mut NsRrCursor,
    buf: *const c_uchar,
    len: size_t,
) -> bool {
    if c.is_null() || buf.is_null() {
        return false;
    }
    // SAFETY: write cursor fields for the caller-owned packet.
    unsafe {
        (*c).begin = buf;
        (*c).end = buf.add(len);
        if len < 12 || *buf.add(4) != 0 || *buf.add(5) != 1 {
            set_errno(EMSGSIZE);
            (*c).current = (*c).end;
            (*c).first_rr = null();
            return false;
        }
        (*c).current = buf.add(12);
        let consumed = __ns_name_length_uncompressed((*c).current, (*c).end);
        if consumed < 0 {
            set_errno(EMSGSIZE);
            (*c).current = (*c).end;
            (*c).first_rr = null();
            return false;
        }
        (*c).current = (*c).current.add(consumed as usize);
        if (*c).end.offset_from((*c).current) < 4 {
            set_errno(EMSGSIZE);
            (*c).current = (*c).end;
            (*c).first_rr = null();
            return false;
        }
        (*c).current = (*c).current.add(4);
        (*c).first_rr = (*c).current;
        true
    }
}

/// Parse the next wire RR (`__ns_rr_cursor_next`).
///
/// # Safety
///
/// `c`/`rr` must be writable; `c` must come from [`__ns_rr_cursor_init`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_rr_cursor_next(c: *mut NsRrCursor, rr: *mut NsRrWire) -> bool {
    if c.is_null() {
        return false;
    }
    if rr.is_null() {
        // SAFETY: exhaust a live cursor when the output slot is missing.
        unsafe { (*c).current = (*c).end };
        return false;
    }
    // SAFETY: parse one RR from the cursor into `rr`.
    unsafe {
        (*rr).rdata = null();
        let consumed = ns_name_unpack(
            (*c).begin,
            (*c).end,
            (*c).current,
            (*rr).rname.as_mut_ptr(),
            (*rr).rname.len(),
        );
        if consumed < 0 {
            core::ptr::write_bytes(rr.cast::<u8>(), 0, core::mem::size_of::<NsRrWire>());
            (*c).current = (*c).end;
            set_errno(EMSGSIZE);
            return false;
        }
        (*c).current = (*c).current.add(consumed as usize);
        if (*c).end.offset_from((*c).current) < 10 {
            core::ptr::write_bytes(rr.cast::<u8>(), 0, core::mem::size_of::<NsRrWire>());
            (*c).current = (*c).end;
            set_errno(EMSGSIZE);
            return false;
        }
        let b = core::slice::from_raw_parts((*c).current, 10);
        (*rr).rtype = u16::from_be_bytes([b[0], b[1]]);
        (*rr).rclass = u16::from_be_bytes([b[2], b[3]]);
        (*rr).ttl = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        (*rr).rdlength = u16::from_be_bytes([b[8], b[9]]);
        (*c).current = (*c).current.add(10);
        if (*c).end.offset_from((*c).current) < (*rr).rdlength as isize {
            core::ptr::write_bytes(rr.cast::<u8>(), 0, core::mem::size_of::<NsRrWire>());
            // Exhaust the cursor so a short rdata cannot be re-parsed as a
            // subsequent record on the next call.
            (*c).current = (*c).end;
            set_errno(EMSGSIZE);
            return false;
        }
        (*rr).rdata = (*c).current;
        (*c).current = (*c).current.add((*rr).rdlength as usize);
        true
    }
}

/// Compare two uncompressed wire names (`__ns_samebinaryname`).
///
/// # Safety
///
/// `a`/`b` must point at readable uncompressed DNS names.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_samebinaryname(a: *const c_uchar, b: *const c_uchar) -> c_int {
    if a.is_null() || b.is_null() {
        return 0;
    }
    let mut pa = a;
    let mut pb = b;
    let mut seen = 0usize;
    // SAFETY: walk both names label-by-label case-insensitively, capped at
    // `NS_MAXCDNAME` (255) so a missing root label cannot walk forever.
    unsafe {
        loop {
            if seen >= 255 {
                return 0;
            }
            let la = *pa as usize;
            let lb = *pb as usize;
            if la != lb {
                return 0;
            }
            if la == 0 {
                return 1;
            }
            if la >= 0x40 {
                return 0;
            }
            // Label length byte plus payload must fit in the remaining budget.
            if seen.saturating_add(1 + la) > 255 {
                return 0;
            }
            pa = pa.add(1);
            pb = pb.add(1);
            for i in 0..la {
                let ca = (*pa.add(i)).to_ascii_lowercase();
                let cb = (*pb.add(i)).to_ascii_lowercase();
                if ca != cb {
                    return 0;
                }
            }
            pa = pa.add(la);
            pb = pb.add(la);
            seen = seen.saturating_add(1 + la);
        }
    }
}
