//! Time functions (`<time.h>` and `<sys/time.h>`), delegating pure calendar,
//! formatting, and parsing logic to [`purelibc_core::time`].

use core::ffi::{CStr, c_char, c_int, c_long, c_uint, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use pure_syscall::{nr, syscall1, syscall2, syscall3, syscall4};
use purelibc_core::pthread::{FUTEX_PRIVATE_FLAG, FUTEX_WAIT, FUTEX_WAKE};
pub use purelibc_core::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
    CLOCKS_PER_SEC, TIMER_ABSTIME,
};

/// Identifier for the UTC wall-clock time base (`timespec_get` / `timespec_getres`, C11/C23).
pub const TIME_UTC: c_int = 1;
/// C23 time base: monotonic clock (`CLOCK_MONOTONIC`).
pub const TIME_MONOTONIC: c_int = 2;
/// C23 time base: process CPU time (`CLOCK_PROCESS_CPUTIME_ID`).
pub const TIME_ACTIVE: c_int = 3;
/// C23 time base: thread CPU time (`CLOCK_THREAD_CPUTIME_ID`).
pub const TIME_THREAD_ACTIVE: c_int = 4;

/// Maps a `timespec_get`/`timespec_getres` time base to the clock it reads.
/// Unknown bases map to `None`, which the callers report as `0`.
fn timebase_clock(base: c_int) -> Option<c_int> {
    match base {
        TIME_UTC => Some(CLOCK_REALTIME),
        TIME_MONOTONIC => Some(CLOCK_MONOTONIC),
        TIME_ACTIVE => Some(CLOCK_PROCESS_CPUTIME_ID),
        TIME_THREAD_ACTIVE => Some(CLOCK_THREAD_CPUTIME_ID),
        _ => None,
    }
}
use purelibc_core::time::{gmtime_from_epoch, tm_to_epoch_i64};
use purelibc_core::timefmt::{Str, StrptimeEnv, strftime_narrow};
use purelibc_core::zoneinfo::tzif_local_time;

use crate::errno::{EFAULT, EINVAL, EOVERFLOW, ESRCH, get_errno, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_DIRECTORY, O_RDONLY, open_how, openat_raw, openat2};
use crate::ffi::{SyncCell, cstr, slice_mut, write_out};
use crate::locale::locale_t;
use crate::malloc::{free, malloc};
use crate::pthread::{PTHREAD_CREATE_DETACHED, pthread_attr_t, pthread_create, pthread_t};
use crate::signal::{SIG_BLOCK, SIGALRM, SIGEV_NONE, SIGEV_SIGNAL, SIGEV_THREAD, sigevent};
use crate::sync::SpinLock;
use crate::sys::stat::{S_IFMT, S_IFREG, fstat, stat};
use crate::types::{
    clock_t, clockid_t, itimerspec, itimerval, pid_t, siginfo_t, sigval, size_t, time_t, timeb,
    timer_t, timespec, timeval, tm,
};
use crate::unistd::{close, getpid, gettid, read};

static STATIC_TM: SyncCell<tm> = SyncCell::new(tm {
    tm_sec: 0,
    tm_min: 0,
    tm_hour: 0,
    tm_mday: 0,
    tm_mon: 0,
    tm_year: 0,
    tm_wday: 0,
    tm_yday: 0,
    tm_isdst: 0,
    tm_gmtoff: 0,
    tm_zone: core::ptr::null(),
});

static STATIC_ASCTIME: SyncCell<[c_char; 32]> = SyncCell::new([0; 32]);

/// Stable storage for `tzname[]` string bytes (not interior to `TZ_STATE`).
static TZNAME_STD_BUF: SyncCell<[u8; 16]> = SyncCell::new(*b"UTC\0\0\0\0\0\0\0\0\0\0\0\0\0");
static TZNAME_DST_BUF: SyncCell<[u8; 16]> = SyncCell::new(*b"UTC\0\0\0\0\0\0\0\0\0\0\0\0\0");

c_data_object! {
    /// Current timezone names (`tzname[0]`, `tzname[1]`), exported as
    /// `__tzname` with `tzname` naming the same array.
    ///
    /// Pointers always address [`TZNAME_STD_BUF`] / [`TZNAME_DST_BUF`]; `tzset` only
    /// rewrites those buffers under `TZ_STATE` so the published pointers stay valid.
    #[allow(non_upper_case_globals)]
    pub static mut tzname: [*mut c_char; 2] = data([
        TZNAME_STD_BUF.as_ptr().cast::<c_char>(),
        TZNAME_DST_BUF.as_ptr().cast::<c_char>(),
    ]) [".quad {std}", ".quad {dst}"], std = sym TZNAME_STD_BUF, dst = sym TZNAME_DST_BUF;
    strong = "__tzname";
    weak = ["tzname"];
}

c_data_object! {
    /// Seconds west of UTC (`timezone`), exported as `__timezone` with
    /// `timezone` naming the same object.
    #[allow(non_upper_case_globals)]
    pub static mut timezone: c_long = zeroed(0);
    strong = "__timezone";
    weak = ["timezone"];
}

c_data_object! {
    /// Nonzero if daylight saving time is active (`daylight`), exported as
    /// `__daylight` with `daylight` naming the same object.
    #[allow(non_upper_case_globals)]
    pub static mut daylight: c_int = zeroed(0);
    strong = "__daylight";
    weak = ["daylight"];
}

/// glibc `getdate_r(3)`: parses `string` with `getdate` and copies the result
/// into the caller's `resbufp`.
///
/// Returns `0` on success, or the `getdate_err` code (non-zero) on failure.
/// Note: the parse itself runs through `getdate`, which keeps its result in
/// shared storage, so concurrent calls to `getdate`/`getdate_r` are not safe.
///
/// # Safety
///
/// `string` must be null or a NUL-terminated C string; `resbufp` must be
/// null or point to a writable `struct tm`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getdate_r(string: *const c_char, resbufp: *mut tm) -> c_int {
    if resbufp.is_null() {
        return 1;
    }
    // SAFETY: `string` meets the caller contract.
    let parsed = unsafe { getdate(string) };
    if parsed.is_null() {
        // SAFETY: reading the static error code set by `getdate`.
        let err = unsafe { getdate_err };
        return if err == 0 { 1 } else { err };
    }
    // SAFETY: `parsed` is a valid `tm` returned by `getdate`; `resbufp` is writable.
    unsafe { *resbufp = *parsed };
    0
}

/// Error code set by `getdate(3)` (`getdate_err`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut getdate_err: c_int = 0;

/// Generation counter bumped by `setenv`/`unsetenv`/`putenv`/`clearenv` whenever the
/// TZ or TZDIR environment variable is modified.  `tzset` compares this against its own
/// cached generation to decide whether to skip the (expensive) environment re-read.
/// Starts at 1 so the initial `tz_gen = 0` in `TzState` forces one full initialization.
pub(crate) static TZ_ENV_GEN: AtomicU64 = AtomicU64::new(1);

static GETDATE_TM: SyncCell<tm> = SyncCell::new(tm {
    tm_sec: 0,
    tm_min: 0,
    tm_hour: 0,
    tm_mday: 0,
    tm_mon: 0,
    tm_year: 0,
    tm_wday: 0,
    tm_yday: 0,
    tm_isdst: 0,
    tm_gmtoff: 0,
    tm_zone: core::ptr::null(),
});

struct TzState {
    /// Cached zoneinfo file bytes (owned), or null when using POSIX/`UTC` only.
    file: *mut u8,
    file_len: usize,
    /// `0` = fixed offset, `1` = TZif file, `2` = POSIX DST rules.
    mode: u8,
    std_abbr: [u8; 16],
    std_abbr_len: usize,
    dst_abbr: [u8; 16],
    dst_abbr_len: usize,
    /// STD (or fixed) offset east of UTC when `mode == 0` or `2`.
    fixed_east: i32,
    /// DST offset east of UTC when `mode == 2`.
    dst_east: i32,
    /// POSIX `Mm.n.d` start rule (month 1–12, week 1–5, dow 0–6) and local TOD.
    posix_start_month: u8,
    posix_start_week: u8,
    posix_start_dow: u8,
    posix_start_tod: i32,
    /// POSIX `Mm.n.d` end rule.
    posix_end_month: u8,
    posix_end_week: u8,
    posix_end_dow: u8,
    posix_end_tod: i32,
    /// Cached TZ env value from the most recent `tzset` call, used to skip
    /// redundant re-initialization when TZ hasn't changed.
    /// Empty (`tz_cache_len == 0`) means TZ was unset (use /etc/localtime).
    tz_cache: [u8; 512],
    tz_cache_len: usize,
    /// True once `tzset` has completed at least one full initialization pass.
    tz_initialized: bool,
    /// Cached TZDIR env value, included in the cache key so that a TZDIR
    /// change also triggers re-initialization.
    tzdir_cache: [u8; 400],
    tzdir_cache_len: usize,
    /// Snapshot of `TZ_ENV_GEN` from the last full initialization.  When the
    /// current generation matches this, TZ/TZDIR cannot have changed and we
    /// can skip the entire environment read.
    tz_gen: u64,
}

// SAFETY: all access is under `TZ_STATE`.
unsafe impl Send for TzState {}

static TZ_STATE: SpinLock<TzState> = SpinLock::new(TzState {
    file: core::ptr::null_mut(),
    file_len: 0,
    mode: 0,
    std_abbr: *b"UTC\0\0\0\0\0\0\0\0\0\0\0\0\0",
    std_abbr_len: 3,
    dst_abbr: *b"UTC\0\0\0\0\0\0\0\0\0\0\0\0\0",
    dst_abbr_len: 3,
    fixed_east: 0,
    dst_east: 0,
    posix_start_month: 3,
    posix_start_week: 2,
    posix_start_dow: 0,
    posix_start_tod: 2 * 3600,
    posix_end_month: 11,
    posix_end_week: 1,
    posix_end_dow: 0,
    posix_end_tod: 2 * 3600,
    tz_cache: [0; 512],
    tz_cache_len: 0,
    tz_initialized: false,
    tzdir_cache: [0; 400],
    tzdir_cache_len: 0,
    tz_gen: 0,
});

/// Acquires timezone state for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    TZ_STATE.lock_raw();
}

/// Releases timezone state acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold `TZ_STATE` via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: caller holds `TZ_STATE`.
    unsafe { TZ_STATE.unlock_raw() };
}

fn clear_tz_file(st: &mut TzState) {
    if !st.file.is_null() {
        // SAFETY: `file` was allocated by `malloc`.
        unsafe { free(st.file.cast()) };
        st.file = core::ptr::null_mut();
        st.file_len = 0;
    }
}

fn set_abbr_pair(st: &mut TzState, std: &[u8], dst: &[u8]) {
    st.std_abbr = [0; 16];
    st.dst_abbr = [0; 16];
    st.std_abbr_len = std.len().min(15);
    st.dst_abbr_len = dst.len().min(15);
    st.std_abbr[..st.std_abbr_len].copy_from_slice(&std[..st.std_abbr_len]);
    st.dst_abbr[..st.dst_abbr_len].copy_from_slice(&dst[..st.dst_abbr_len]);
    st.std_abbr[st.std_abbr_len] = 0;
    st.dst_abbr[st.dst_abbr_len] = 0;
}

/// `RESOLVE_BENEATH` — path must stay under the dirfd (allows in-tree symlinks).
const RESOLVE_BENEATH: u64 = 0x08;
/// `RESOLVE_NO_MAGICLINKS` — block procfs-style magic links.
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

fn read_tz_file(path: &[u8]) -> Option<(*mut u8, usize)> {
    if path.is_empty() || path.contains(&0) || path.len() >= 512 {
        return None;
    }
    let mut cpath = [0u8; 512];
    cpath[..path.len()].copy_from_slice(path);
    // Under AT_SECURE: `/etc/localtime` is the fixed system default (trusted
    // path); other names open under `/usr/share/zoneinfo` with
    // `RESOLVE_BENEATH` so a planted symlink cannot escape that tree while
    // still allowing ordinary in-tree zone aliases (`US/Eastern` → …).
    let fd = if crate::secure::is_secure_execution() && path == b"/etc/localtime" {
        // SAFETY: `cpath` is NUL-terminated `/etc/localtime`.
        unsafe { openat_raw(AT_FDCWD, cpath.as_ptr().cast(), O_RDONLY | O_CLOEXEC, 0) }
    } else if crate::secure::is_secure_execution() {
        const PREFIX: &[u8] = b"/usr/share/zoneinfo/";
        let rel = path.strip_prefix(PREFIX)?;
        // Reject absolute or `..` relative components so the `openat2` ENOSYS
        // fallback (`openat` + `O_NOFOLLOW`) cannot ignore the zoneinfo dirfd.
        if rel.is_empty()
            || rel.contains(&0)
            || rel.starts_with(b"/")
            || rel
                .split(|&b| b == b'/')
                .any(|c| c == b".." || c.is_empty())
        {
            return None;
        }
        let mut rel_buf = [0u8; 512];
        if rel.len() >= rel_buf.len() {
            return None;
        }
        rel_buf[..rel.len()].copy_from_slice(rel);
        // SAFETY: system zoneinfo directory path is a literal.
        let dirfd = unsafe {
            openat_raw(
                AT_FDCWD,
                c"/usr/share/zoneinfo".as_ptr(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                0,
            )
        };
        if dirfd < 0 {
            return None;
        }
        let how = open_how {
            flags: (O_RDONLY | O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
        };
        // SAFETY: `rel_buf` is NUL-terminated; `how` is a stack `open_how`.
        let mut fd = unsafe {
            openat2(
                dirfd,
                rel_buf.as_ptr().cast(),
                &raw const how,
                core::mem::size_of::<open_how>(),
            )
        };
        // Kernels without `openat2`: fall back to `O_NOFOLLOW` (stricter — in-tree
        // alias symlinks fail closed rather than following an escape).
        if fd < 0 && get_errno() == crate::errno::ENOSYS {
            // SAFETY: relative path under the zoneinfo dirfd.
            fd = unsafe {
                openat_raw(
                    dirfd,
                    rel_buf.as_ptr().cast(),
                    O_RDONLY | O_CLOEXEC | crate::fcntl::O_NOFOLLOW,
                    0,
                )
            };
        }
        // SAFETY: `dirfd` was opened above.
        let _ = unsafe { close(dirfd) };
        fd
    } else {
        // SAFETY: `cpath` is NUL-terminated.
        unsafe { openat_raw(AT_FDCWD, cpath.as_ptr().cast(), O_RDONLY | O_CLOEXEC, 0) }
    };
    if fd < 0 {
        return None;
    }
    let mut st = stat::default();
    // SAFETY: `fstat` into stack `stat`.
    if unsafe { fstat(fd, &mut st) } != 0 || (st.st_mode & S_IFMT) != S_IFREG || st.st_size <= 0 {
        // SAFETY: `fd` was opened above.
        let _ = unsafe { close(fd) };
        return None;
    }
    let len = st.st_size as usize;
    if len > 256 * 1024 {
        // SAFETY: `fd` was opened above.
        let _ = unsafe { close(fd) };
        return None;
    }
    let buf = malloc(len);
    if buf.is_null() {
        // SAFETY: `fd` was opened above.
        let _ = unsafe { close(fd) };
        return None;
    }
    let mut got = 0usize;
    while got < len {
        // SAFETY: buffer has `len` bytes.
        let n = unsafe { read(fd, buf.add(got), len - got) };
        if n <= 0 {
            // SAFETY: `fd` open; `buf` from `malloc`.
            let _ = unsafe { close(fd) };
            // SAFETY: `buf` from `malloc` above.
            unsafe { free(buf) };
            return None;
        }
        got += n as usize;
    }
    // SAFETY: `fd` was opened above.
    let _ = unsafe { close(fd) };
    Some((buf.cast(), len))
}

fn path_has_dotdot(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(|c| c == b"..")
}

/// Builds a zoneinfo path. `tzdir` is a snapshot taken **outside** `TZ_STATE`
/// so this never calls `getenv` while holding the timezone lock (avoids
/// `TZ_STATE → ENV_LOCK` vs fork's `ENV_LOCK → TZ_STATE` ABBA).
fn zoneinfo_path_for_tz(tz: &[u8], tzdir: Option<&[u8]>) -> Option<[u8; 512]> {
    let mut out = [0u8; 512];
    if tz.first() == Some(&b':') {
        let rest = &tz[1..];
        if rest.is_empty() || rest.contains(&0) || rest.len() >= 511 || path_has_dotdot(rest) {
            return None;
        }
        // Under AT_SECURE, only absolute paths under the system zoneinfo tree
        // (or relative zone names resolved below) are accepted — never arbitrary
        // filesystem paths from an attacker-controlled `TZ`.
        if crate::secure::is_secure_execution() {
            const ZI: &[u8] = b"/usr/share/zoneinfo/";
            if rest.starts_with(ZI) {
                out[..rest.len()].copy_from_slice(rest);
                return Some(out);
            }
            // Relative `Area/City` after `:` — fall through to the zoneinfo mapper.
            if !rest.starts_with(b"/")
                && rest.contains(&b'/')
                && rest.iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.')
                })
            {
                return zoneinfo_path_for_tz(rest, tzdir);
            }
            return None;
        }
        out[..rest.len()].copy_from_slice(rest);
        return Some(out);
    }
    // `Area/City` style names map under zoneinfo (or snapshotted `$TZDIR`).
    if path_has_dotdot(tz) {
        return None;
    }
    if tz.contains(&b'/')
        && tz
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
    {
        let prefix: &[u8] = if crate::secure::is_secure_execution() {
            b"/usr/share/zoneinfo/"
        } else {
            match tzdir {
                Some(d) if !d.is_empty() && d.len() < 400 => d,
                _ => b"/usr/share/zoneinfo",
            }
        };
        let need_slash = !prefix.ends_with(b"/");
        let total = prefix.len() + usize::from(need_slash) + tz.len();
        if total >= 511 {
            return None;
        }
        out[..prefix.len()].copy_from_slice(prefix);
        let mut n = prefix.len();
        if need_slash {
            out[n] = b'/';
            n += 1;
        }
        out[n..n + tz.len()].copy_from_slice(tz);
        return Some(out);
    }
    None
}

fn snapshot_env_to(buf: &mut [u8], key: &CStr) -> Option<usize> {
    // SAFETY: `key` is a static NUL-terminated env name.
    let p = unsafe { crate::stdlib::getenv(key.as_ptr()) };
    // SAFETY: null or NUL-terminated under `ENV_LOCK` inside `getenv`.
    let bytes = unsafe { cstr(p) }?;
    if bytes.is_empty() || bytes.len() >= buf.len() {
        return None;
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    Some(bytes.len())
}

fn publish_tz_globals(st: &TzState, west: c_long, is_dst_rules: c_int) {
    // SAFETY: process-global POSIX timezone objects; abbr buffers are SyncCell statics.
    unsafe {
        timezone = west;
        daylight = is_dst_rules;
        let std = &mut *TZNAME_STD_BUF.as_ptr();
        let dst = &mut *TZNAME_DST_BUF.as_ptr();
        *std = [0; 16];
        *dst = [0; 16];
        let sl = st.std_abbr_len.min(15);
        let dl = st.dst_abbr_len.min(15);
        std[..sl].copy_from_slice(&st.std_abbr[..sl]);
        dst[..dl].copy_from_slice(&st.dst_abbr[..dl]);
        // Keep `tzname` pointers fixed on the stable buffers.
        tzname[0] = std.as_mut_ptr().cast();
        tzname[1] = dst.as_mut_ptr().cast();
    }
}

/// Updates timezone variables from `TZ`, `/etc/localtime`, or zoneinfo files.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tzset() {
    // Ultra-fast path: if the TZ environment generation counter has not changed
    // since our last initialization, the env vars TZ and TZDIR are guaranteed
    // unchanged.  We can return without acquiring any locks or calling getenv.
    // This avoids all syscall and lock overhead for the common case of repeated
    // calls with an unchanging timezone.
    let cur_gen = TZ_ENV_GEN.load(Ordering::Acquire);
    {
        // Speculatively read under lock so we see the most recent tz_gen.
        let st = TZ_STATE.lock();
        if st.tz_gen == cur_gen && st.tz_initialized {
            return;
        }
    }

    // TZ env may have changed: snapshot the current values *before* acquiring
    // TZ_STATE to avoid nesting TZ_STATE → ENV_LOCK (fork acquires ENV_LOCK
    // before TZ_STATE).
    let mut tz_snap = [0u8; 512];
    let mut tzdir_snap = [0u8; 400];
    let (tz_bytes, tzdir_bytes) = if crate::secure::is_secure_execution() {
        (None, None)
    } else {
        let tz = snapshot_env_to(&mut tz_snap, c"TZ").map(|n| &tz_snap[..n]);
        let tzdir = snapshot_env_to(&mut tzdir_snap, c"TZDIR").map(|n| &tzdir_snap[..n]);
        (tz, tzdir)
    };

    // TZ has changed: re-initialize.
    // We represent "TZ not set" as the empty slice `b""` for comparison.
    let cur_tz = tz_bytes.unwrap_or(b"");
    let cur_tzdir = tzdir_bytes.unwrap_or(b"");

    let mut st = TZ_STATE.lock();
    // Double-check under the lock: if another thread already updated to the
    // current generation, the state is already fresh.
    if st.tz_gen == cur_gen && st.tz_initialized {
        return;
    }

    clear_tz_file(&mut st);

    // Update the cache key before reinitializing so that recursive calls (if
    // any) do not loop.
    {
        let tz_len = cur_tz.len().min(511);
        st.tz_cache[..tz_len].copy_from_slice(&cur_tz[..tz_len]);
        st.tz_cache_len = tz_len;
        let tzdir_len = cur_tzdir.len().min(399);
        st.tzdir_cache[..tzdir_len].copy_from_slice(&cur_tzdir[..tzdir_len]);
        st.tzdir_cache_len = tzdir_len;
        st.tz_initialized = true;
        st.tz_gen = cur_gen;
    }

    let mut path_buf = [0u8; 512];
    let mut path_len = 0usize;
    let try_file = match tz_bytes {
        None | Some(b"") => {
            let p = b"/etc/localtime";
            path_buf[..p.len()].copy_from_slice(p);
            path_len = p.len();
            true
        }
        Some(b"UTC" | b"GMT" | b"UTC0" | b"GMT0") => false,
        Some(tz) => {
            if let Some(p) = zoneinfo_path_for_tz(tz, tzdir_bytes) {
                let len = p.iter().position(|&b| b == 0).unwrap_or(p.len());
                path_buf[..len].copy_from_slice(&p[..len]);
                path_len = len;
                true
            } else if let Some(posix) = parse_posix_tz(tz) {
                st.mode = if posix.has_dst { 2 } else { 0 };
                st.fixed_east = posix.std_east;
                st.dst_east = posix.dst_east;
                st.posix_start_month = posix.start_month;
                st.posix_start_week = posix.start_week;
                st.posix_start_dow = posix.start_dow;
                st.posix_start_tod = posix.start_tod;
                st.posix_end_month = posix.end_month;
                st.posix_end_week = posix.end_week;
                st.posix_end_dow = posix.end_dow;
                st.posix_end_tod = posix.end_tod;
                let std_b = posix.std_abbr.strip_suffix(&[0]).unwrap_or(posix.std_abbr);
                let dst_b = posix.dst_abbr.strip_suffix(&[0]).unwrap_or(posix.dst_abbr);
                set_abbr_pair(&mut st, std_b, dst_b);
                publish_tz_globals(
                    &st,
                    -c_long::from(posix.std_east),
                    c_int::from(posix.has_dst),
                );
                return;
            } else {
                let (west, name) = parse_tz_spec(tz);
                st.mode = 0;
                st.fixed_east = (-west) as i32;
                st.dst_east = st.fixed_east;
                let name_bytes = name.strip_suffix(&[0]).unwrap_or(name);
                set_abbr_pair(&mut st, name_bytes, name_bytes);
                publish_tz_globals(&st, west, 0);
                return;
            }
        }
    };

    if try_file && let Some((buf, len)) = read_tz_file(&path_buf[..path_len]) {
        let now = {
            let mut ts = timespec::default();
            // SAFETY: stack timespec.
            let _ = unsafe {
                syscall2(
                    nr::CLOCK_GETTIME,
                    CLOCK_REALTIME as usize,
                    (&raw mut ts) as usize,
                )
            };
            ts.tv_sec
        };
        // SAFETY: `buf` holds `len` readable bytes from the zoneinfo file.
        let slice = unsafe { core::slice::from_raw_parts(buf, len) };
        if let Some(loc) = tzif_local_time(slice, now) {
            st.file = buf;
            st.file_len = len;
            st.mode = 1;
            let abbr = &loc.abbr[..loc.abbr_len];
            set_abbr_pair(&mut st, abbr, abbr);
            let west = -c_long::from(loc.gmt_offset);
            publish_tz_globals(&st, west, c_int::from(loc.is_dst));
            return;
        }
        // SAFETY: probe failed; free the buffer.
        unsafe { free(buf.cast()) };
    }

    // Fall back to UTC.
    st.mode = 0;
    st.fixed_east = 0;
    set_abbr_pair(&mut st, b"UTC", b"UTC");
    publish_tz_globals(&st, 0, 0);
}

fn resolve_local_fields(t: time_t) -> (i64, bool, bool) {
    let st = TZ_STATE.lock();
    if st.mode == 1 && !st.file.is_null() {
        // SAFETY: `file`/`file_len` describe a live allocation held under the lock.
        let slice = unsafe { core::slice::from_raw_parts(st.file, st.file_len) };
        if let Some(loc) = tzif_local_time(slice, t) {
            return (i64::from(loc.gmt_offset), loc.is_dst, true);
        }
    }
    if st.mode == 2 {
        let std = i64::from(st.fixed_east);
        let dst = i64::from(st.dst_east);
        // Evaluate the wall-clock under STD, then refine once with the chosen offset.
        let mut east = std;
        for _ in 0..2 {
            let local = t.saturating_add(east);
            let (year, yday, tod) = civil_yday_tod(local);
            let start = posix_m_rule_secs(
                year,
                st.posix_start_month,
                st.posix_start_week,
                st.posix_start_dow,
                st.posix_start_tod,
            );
            let end = posix_m_rule_secs(
                year,
                st.posix_end_month,
                st.posix_end_week,
                st.posix_end_dow,
                st.posix_end_tod,
            );
            let cur = i64::from(yday) * 86400 + i64::from(tod);
            let in_dst = if start <= end {
                cur >= start && cur < end
            } else {
                cur >= start || cur < end
            };
            east = if in_dst { dst } else { std };
            if !in_dst {
                return (std, false, true);
            }
        }
        return (dst, true, true);
    }
    (i64::from(st.fixed_east), false, true)
}

fn zone_cstr(is_dst: bool) -> *const c_char {
    // Abbreviations live in process-static `TZNAME_*_BUF`, not in `TZ_STATE`
    // (those buffers are rewritten under the lock but the published pointers stay valid).
    if is_dst {
        TZNAME_DST_BUF.as_ptr().cast()
    } else {
        TZNAME_STD_BUF.as_ptr().cast()
    }
}

struct PosixTzParsed {
    std_east: i32,
    dst_east: i32,
    std_abbr: &'static [u8],
    dst_abbr: &'static [u8],
    has_dst: bool,
    start_month: u8,
    start_week: u8,
    start_dow: u8,
    start_tod: i32,
    end_month: u8,
    end_week: u8,
    end_dow: u8,
    end_tod: i32,
}

fn parse_tz_offset_at(bytes: &[u8], mut i: usize) -> Option<(i64, usize)> {
    if i >= bytes.len() {
        return None;
    }
    let sign = match bytes[i] {
        b'-' => {
            i += 1;
            -1i64
        }
        b'+' => {
            i += 1;
            1i64
        }
        b'0'..=b'9' => 1i64,
        _ => return None,
    };
    let (hours, ni) = parse_tz_number(bytes, i, 2)?;
    i = ni;
    let mut mins = 0i64;
    let mut secs = 0i64;
    if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let (m, ni) = parse_tz_number(bytes, i, 2)?;
        mins = m;
        i = ni;
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
            let (s, ni) = parse_tz_number(bytes, i, 2)?;
            secs = s;
            i = ni;
        }
    }
    Some((sign * (hours * 3600 + mins * 60 + secs), i))
}

fn parse_tz_name_at(bytes: &[u8], mut i: usize) -> Option<(&[u8], usize)> {
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'<' {
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i] != b'>' {
            i += 1;
        }
        if i >= bytes.len() || i == start {
            return None;
        }
        let name = &bytes[start..i];
        i += 1;
        return Some((name, i));
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    if i == start {
        return None;
    }
    Some((&bytes[start..i], i))
}

fn parse_m_rule(bytes: &[u8], mut i: usize) -> Option<(u8, u8, u8, i32, usize)> {
    if i >= bytes.len() || bytes[i] != b'M' {
        return None;
    }
    i += 1;
    let (month, ni) = parse_tz_number(bytes, i, 2)?;
    i = ni;
    if i >= bytes.len() || bytes[i] != b'.' {
        return None;
    }
    i += 1;
    let (week, ni) = parse_tz_number(bytes, i, 1)?;
    i = ni;
    if i >= bytes.len() || bytes[i] != b'.' {
        return None;
    }
    i += 1;
    let (dow, ni) = parse_tz_number(bytes, i, 1)?;
    i = ni;
    if !(1..=12).contains(&month) || !(1..=5).contains(&week) || dow > 6 {
        return None;
    }
    let mut tod = 2 * 3600i32;
    if i < bytes.len() && bytes[i] == b'/' {
        i += 1;
        let (off, ni) = parse_tz_offset_at(bytes, i)?;
        // `/time` is always positive wall time (hours may omit sign).
        tod = off.unsigned_abs().min(86400) as i32;
        i = ni;
    }
    Some((month as u8, week as u8, dow as u8, tod, i))
}

/// Parses POSIX `stdoffset[dst[offset][,start[/time],end[/time]]]` with `M` rules.
fn parse_posix_tz(bytes: &[u8]) -> Option<PosixTzParsed> {
    if bytes.is_empty()
        || eq_ignore_ascii_case(bytes, b"UTC")
        || eq_ignore_ascii_case(bytes, b"GMT")
        || bytes == b"UTC0"
        || bytes == b"GMT0"
    {
        return None;
    }
    let (std_name, mut i) = parse_tz_name_at(bytes, 0)?;
    let (std_west, ni) = parse_tz_offset_at(bytes, i)?;
    i = ni;
    let std_east = (-std_west) as i32;
    let std_abbr = tz_abbr_intern(std_name);
    if i >= bytes.len() {
        return Some(PosixTzParsed {
            std_east,
            dst_east: std_east,
            std_abbr,
            dst_abbr: std_abbr,
            has_dst: false,
            start_month: 3,
            start_week: 2,
            start_dow: 0,
            start_tod: 2 * 3600,
            end_month: 11,
            end_week: 1,
            end_dow: 0,
            end_tod: 2 * 3600,
        });
    }
    // Optional DST name/offset and M-rules.
    let (dst_name, ni) = parse_tz_name_at(bytes, i)?;
    i = ni;
    let mut dst_west = std_west - 3600;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-' || bytes[i].is_ascii_digit()) {
        let (w, ni) = parse_tz_offset_at(bytes, i)?;
        dst_west = w;
        i = ni;
    }
    let dst_east = (-dst_west) as i32;
    let dst_abbr = tz_abbr_intern(dst_name);
    if i >= bytes.len() {
        // Name+offset only — treat as fixed STD (no transition rules).
        return Some(PosixTzParsed {
            std_east,
            dst_east: std_east,
            std_abbr,
            dst_abbr: std_abbr,
            has_dst: false,
            start_month: 3,
            start_week: 2,
            start_dow: 0,
            start_tod: 2 * 3600,
            end_month: 11,
            end_week: 1,
            end_dow: 0,
            end_tod: 2 * 3600,
        });
    }
    if bytes[i] != b',' {
        return None;
    }
    i += 1;
    let (sm, sw, sd, stod, ni) = parse_m_rule(bytes, i)?;
    i = ni;
    if i >= bytes.len() || bytes[i] != b',' {
        return None;
    }
    i += 1;
    let (em, ew, ed, etod, _) = parse_m_rule(bytes, i)?;
    Some(PosixTzParsed {
        std_east,
        dst_east,
        std_abbr,
        dst_abbr,
        has_dst: true,
        start_month: sm,
        start_week: sw,
        start_dow: sd,
        start_tod: stod,
        end_month: em,
        end_week: ew,
        end_dow: ed,
        end_tod: etod,
    })
}

fn is_leap_year(y: i32) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// Days since 1970-01-01 for the proleptic Gregorian date `y-m-d`.
///
/// Closed form (Howard Hinnant's `days_from_civil`): O(1) for any year, so
/// extreme `time_t` values never trigger a year-by-year walk.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = (m + 9) % 12; // March = 0
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian `(year, month, day)` for days since 1970-01-01
/// (Howard Hinnant's `civil_from_days`). O(1) for any input.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Splits local epoch seconds into `(year, day-of-year, time-of-day)`.
///
/// `year` saturates to the `int` range; the day-of-year and time-of-day stay exact.
fn civil_yday_tod(local_epoch: i64) -> (i32, i32, i32) {
    // Days since 1970-01-01; TOD in seconds.
    let days = local_epoch.div_euclid(86400);
    let tod = local_epoch.rem_euclid(86400) as i32;
    let (y, _, _) = civil_from_days(days);
    let yday = (days - days_from_civil(y, 1, 1)) as i32;
    let year = i32::try_from(y).unwrap_or(if y < 0 { i32::MIN } else { i32::MAX });
    (year, yday, tod)
}

fn posix_m_rule_secs(year: i32, month: u8, week: u8, dow: u8, tod: i32) -> i64 {
    // Day-of-week for 1970-01-01 is Thursday (4).
    let mut yday = 0i32;
    let mdays = [
        31,
        if is_leap_year(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    for m in 1..month {
        yday += mdays[(m - 1) as usize];
    }
    // Day-of-week of Jan 1 of `year`: 1970-01-01 was a Thursday (4).
    // Closed form via days_from_civil; no per-year walk.
    let jan1_days = days_from_civil(i64::from(year), 1, 1);
    let jan1_dow = (4 + jan1_days).rem_euclid(7) as i32;
    let first_dow = (jan1_dow + yday).rem_euclid(7);
    let mut day = (i32::from(dow) - first_dow).rem_euclid(7);
    let month_len = mdays[(month - 1) as usize];
    if week == 5 {
        // Last `dow` in the month.
        while day + 7 < month_len {
            day += 7;
        }
    } else {
        day += i32::from(week - 1) * 7;
        if day >= month_len {
            day -= 7;
        }
    }
    i64::from(yday + day) * 86400 + i64::from(tod)
}

fn parse_tz_spec(bytes: &[u8]) -> (c_long, &'static [u8]) {
    if bytes.is_empty()
        || eq_ignore_ascii_case(bytes, b"UTC")
        || eq_ignore_ascii_case(bytes, b"GMT")
        || bytes == b"UTC0"
        || bytes == b"GMT0"
    {
        return (0, b"UTC\0");
    }
    // POSIX form: stdoffset — we accept leading optional letters then ±hh[:mm[:ss]].
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    let name_end = i;
    if i >= bytes.len() {
        return (0, b"UTC\0");
    }
    let sign = match bytes[i] {
        b'-' => {
            i += 1;
            -1i64
        }
        b'+' => {
            i += 1;
            1i64
        }
        b'0'..=b'9' => 1i64,
        _ => return (0, b"UTC\0"),
    };
    let Some((hours, ni)) = parse_tz_number(bytes, i, 2) else {
        return (0, b"UTC\0");
    };
    i = ni;
    let mut mins = 0i64;
    let mut secs = 0i64;
    if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        let Some((m, ni)) = parse_tz_number(bytes, i, 2) else {
            return (0, b"UTC\0");
        };
        mins = m;
        i = ni;
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
            let Some((s, _)) = parse_tz_number(bytes, i, 2) else {
                return (0, b"UTC\0");
            };
            secs = s;
        }
    }
    let west = sign * (hours * 3600 + mins * 60 + secs);
    let abbr = if name_end > 0 && name_end <= 16 {
        tz_abbr_intern(&bytes[..name_end])
    } else {
        b"UTC\0"
    };
    (west as c_long, abbr)
}

/// Interns a short TZ abbreviation into a fixed process-wide table.
fn tz_abbr_intern(name: &[u8]) -> &'static [u8] {
    const SLOTS: usize = 8;
    const SLOT_LEN: usize = 17;
    static TABLE: [crate::ffi::SyncCell<[u8; SLOT_LEN]>; SLOTS] = [
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
        crate::ffi::SyncCell::new([0; SLOT_LEN]),
    ];
    static USED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    // Serialized by `TZ_STATE` at call sites; atomics keep the table sound if reused.
    let used = USED.load(core::sync::atomic::Ordering::Acquire);
    for slot_cell in TABLE.iter().take(used) {
        // SAFETY: exclusive via `TZ_STATE` / init-once writes.
        let slot = unsafe { &*slot_cell.as_ptr() };
        let slen = slot.iter().position(|&b| b == 0).unwrap_or(0);
        if slen == name.len() && &slot[..slen] == name {
            // SAFETY: slot storage is `'static`.
            return unsafe { core::slice::from_raw_parts(slot.as_ptr(), slen + 1) };
        }
    }
    if used < SLOTS {
        // SAFETY: claiming a fresh slot under `TZ_STATE`.
        let slot = unsafe { &mut *TABLE[used].as_ptr() };
        slot[..name.len()].copy_from_slice(name);
        slot[name.len()] = 0;
        USED.store(used + 1, core::sync::atomic::Ordering::Release);
        // SAFETY: slot storage is `'static`.
        return unsafe { core::slice::from_raw_parts(slot.as_ptr(), name.len() + 1) };
    }
    b"UTC\0"
}

fn parse_tz_number(bytes: &[u8], start: usize, max_digits: usize) -> Option<(i64, usize)> {
    if start >= bytes.len() || !bytes[start].is_ascii_digit() {
        return None;
    }
    let mut v = 0i64;
    let mut i = start;
    let end = (start + max_digits).min(bytes.len());
    while i < end && bytes[i].is_ascii_digit() {
        v = v * 10 + i64::from(bytes[i] - b'0');
        i += 1;
    }
    Some((v, i))
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Returns an approximation of processor time used by the calling process (`clock(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn clock() -> clock_t {
    let mut ts = timespec::default();
    // SAFETY: `ts` is a live writable stack `timespec`.
    let raw = unsafe {
        syscall2(
            nr::CLOCK_GETTIME,
            CLOCK_PROCESS_CPUTIME_ID as usize,
            (&raw mut ts) as usize,
        )
    };
    if pure_syscall::decode(raw).is_err() {
        return -1;
    }
    ts.tv_sec
        .saturating_mul(CLOCKS_PER_SEC)
        .saturating_add(ts.tv_nsec / 1_000)
}

/// Obtains the CPU-time clock ID of process `pid` (`clock_getcpuclockid(3)`).
///
/// # Safety
///
/// `clock_id` must be valid for writing one `clockid_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clock_getcpuclockid(pid: pid_t, clock_id: *mut clockid_t) -> c_int {
    if clock_id.is_null() {
        return EINVAL;
    }
    let id = (!pid).wrapping_shl(3) | 2;
    let mut ts = timespec::default();
    // SAFETY: `ts` is a live stack `timespec`.
    let raw = unsafe { syscall2(nr::CLOCK_GETRES, id as usize, (&raw mut ts) as usize) };
    match pure_syscall::decode(raw) {
        Ok(_) => {
            // SAFETY: `clock_id` is non-null and writable per caller contract.
            unsafe { *clock_id = id };
            0
        }
        // The kernel reports EINVAL for the clock of a process that does not exist;
        // POSIX (and glibc) report ESRCH for that case.
        Err(e) if e.0 == EINVAL => ESRCH,
        Err(e) => e.0,
    }
}

/// Sets the time of clock `clk_id` (`clock_settime(2)`).
///
/// # Safety
///
/// `tp` must point to a readable `struct timespec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clock_settime(clk_id: clockid_t, tp: *const timespec) -> c_int {
    if tp.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `tp` is non-null and readable per caller contract.
    let raw = unsafe { syscall2(nr::CLOCK_SETTIME, clk_id as usize, tp as usize) };
    crate::ret_c_int(raw)
}

/// Sets the system clock to `*when` seconds since the Epoch (`stime(2)`,
/// obsolete; use `clock_settime`).
///
/// # Safety
///
/// `when` must point to a readable `time_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn stime(when: *const time_t) -> c_int {
    if when.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: non-null `when` is readable per `stime(2)` / caller contract.
    let tv_sec = unsafe { *when };
    let ts = timespec { tv_sec, tv_nsec: 0 };
    // SAFETY: `ts` is a readable `struct timespec`.
    unsafe { clock_settime(CLOCK_REALTIME, &raw const ts) }
}

/// Reads the clock `clk_id` into `tp`.
///
/// # Safety
///
/// `tp` must be valid for writes of one `struct timespec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clock_gettime(clk_id: clockid_t, tp: *mut timespec) -> c_int {
    if tp.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `tp` is non-null and writable per caller's contract.
    let raw = unsafe { syscall2(nr::CLOCK_GETTIME, clk_id as usize, tp as usize) };
    crate::ret_c_int(raw)
}

/// glibc 64-bit-time entry point; `time_t` is 64-bit on LP64, so this is `clock_gettime`.
///
/// # Safety
///
/// See [`clock_gettime`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __clock_gettime64(clk_id: clockid_t, tp: *mut timespec) -> c_int {
    // SAFETY: forwarded unchanged; same contract as `clock_gettime`.
    unsafe { clock_gettime(clk_id, tp) }
}

/// glibc 64-bit-time entry point; `time_t` is 64-bit on LP64, so this is `clock_settime`.
///
/// # Safety
///
/// See [`clock_settime`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __clock_settime64(clk_id: clockid_t, tp: *const timespec) -> c_int {
    // SAFETY: forwarded unchanged; same contract as `clock_settime`.
    unsafe { clock_settime(clk_id, tp) }
}

/// Queries the resolution of clock `clk_id` into `res`.
///
/// # Safety
///
/// `res`, if non-null, must be valid for writes of one `struct timespec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clock_getres(clk_id: clockid_t, res: *mut timespec) -> c_int {
    // SAFETY: kernel validates `clk_id` and accepts null `res`.
    let raw = unsafe { syscall2(nr::CLOCK_GETRES, clk_id as usize, res as usize) };
    crate::ret_c_int(raw)
}

/// Suspends the calling thread on `clk_id` (`clock_nanosleep(2)`).
///
/// Unlike most syscalls, POSIX specifies `clock_nanosleep` returns the positive error
/// number directly without modifying `errno`.
///
/// # Safety
///
/// `req` must be readable; `rem` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clock_nanosleep(
    clk_id: clockid_t,
    flags: c_int,
    req: *const timespec,
    rem: *mut timespec,
) -> c_int {
    if req.is_null() {
        return EINVAL;
    }
    // SAFETY: `req` is non-null and readable; `rem` is null or writable.
    let raw = unsafe {
        crate::pthread::syscall_cp(
            nr::CLOCK_NANOSLEEP,
            clk_id as usize,
            flags as usize,
            req as usize,
            rem as usize,
            0,
            0,
        )
    };
    match pure_syscall::decode(raw) {
        Ok(_) => 0,
        Err(err) => err.0,
    }
}

/// Suspends the calling thread for the interval in `req`.
///
/// # Safety
///
/// `req` must be readable; `rem` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn nanosleep(req: *const timespec, rem: *mut timespec) -> c_int {
    if req.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `req` is non-null and readable; `rem` is null or writable.
    let raw = unsafe {
        crate::pthread::syscall_cp(nr::NANOSLEEP, req as usize, rem as usize, 0, 0, 0, 0)
    };
    crate::ret_c_int(raw)
}

/// Returns the current wall-clock time in seconds since the Unix epoch, also storing
/// it into `tloc` if non-null.
///
/// # Safety
///
/// `tloc`, if non-null, must point to a writable `time_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn time(tloc: *mut time_t) -> time_t {
    let mut ts = timespec::default();
    // SAFETY: `ts` is a valid stack `timespec`.
    if unsafe { clock_gettime(CLOCK_REALTIME, &mut ts) } < 0 {
        return -1;
    }
    // SAFETY: `tloc` is null or writable per caller's contract.
    unsafe { write_out(tloc, ts.tv_sec) };
    ts.tv_sec
}

/// Interval timer selector: wall-clock time (`ITIMER_REAL`, glibc `sys/time.h`).
pub const ITIMER_REAL: c_int = 0;
/// Interval timer selector: user-mode CPU time (`ITIMER_VIRTUAL`).
pub const ITIMER_VIRTUAL: c_int = 1;
/// Interval timer selector: user plus system CPU time (`ITIMER_PROF`).
pub const ITIMER_PROF: c_int = 2;

/// Reads the current value of interval timer `which` (`getitimer(2)`).
///
/// # Safety
///
/// `curr` must be null or point to a writable `struct itimerval`; the kernel
/// rejects a bad pointer with `EFAULT`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getitimer(which: c_int, curr: *mut itimerval) -> c_int {
    // SAFETY: the kernel validates `curr` and reports `EFAULT` on a bad pointer.
    let raw = unsafe { syscall2(nr::GETITIMER, which as usize, curr as usize) };
    crate::ret_c_int(raw)
}

/// Arms interval timer `which` and optionally returns its previous value (`setitimer(2)`).
///
/// # Safety
///
/// `new` must be null or point to a readable `struct itimerval`; `old` must be
/// null or point to a writable one. The kernel rejects bad pointers with `EFAULT`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setitimer(
    which: c_int,
    new: *const itimerval,
    old: *mut itimerval,
) -> c_int {
    // SAFETY: the kernel validates both pointers and reports `EFAULT` on a bad one.
    let raw = unsafe { syscall3(nr::SETITIMER, which as usize, new as usize, old as usize) };
    crate::ret_c_int(raw)
}

/// Raises `SIGALRM` after `value` microseconds and then every `interval`
/// microseconds; returns the microseconds that were left on the previous
/// timer, or `(useconds_t)-1` on error.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn ualarm(value: c_uint, interval: c_uint) -> c_uint {
    let new = itimerval {
        it_interval: timeval {
            tv_sec: 0,
            tv_usec: interval.into(),
        },
        it_value: timeval {
            tv_sec: 0,
            tv_usec: value.into(),
        },
    };
    let mut old = itimerval::default();
    // SAFETY: both structs are locals.
    if unsafe { setitimer(ITIMER_REAL, &new, &mut old) } < 0 {
        return c_uint::MAX;
    }
    (old.it_value.tv_sec * 1_000_000 + old.it_value.tv_usec) as c_uint
}

/// Number of days in `year` (obsolete BSD `dysize`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn dysize(year: c_int) -> c_int {
    if purelibc_core::time::is_leap(year.into()) {
        366
    } else {
        365
    }
}

/// Reads wall-clock time with microsecond resolution (`gettimeofday(2)`).
///
/// # Safety
///
/// `tv` and `tz` must each be null or valid pointers.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gettimeofday(tv: *mut timeval, tz: *mut c_void) -> c_int {
    // SAFETY: kernel checks `tv` and `tz` and accepts null for either.
    let raw = unsafe { syscall2(nr::GETTIMEOFDAY, tv as usize, tz as usize) };
    crate::ret_c_int(raw)
}

/// Sets the system wall clock and timezone (`settimeofday(2)`).
///
/// Requires `CAP_SYS_TIME`; the kernel rejects other callers with `EPERM`.
///
/// # Safety
///
/// `tv` and `tz` must each be null or point to a valid `timeval` / `timezone`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn settimeofday(tv: *const timeval, tz: *const c_void) -> c_int {
    // SAFETY: the kernel validates both pointers and accepts null for either.
    let raw = unsafe { syscall2(nr::SETTIMEOFDAY, tv as usize, tz as usize) };
    crate::ret_c_int(raw)
}

/// Obsolete wall-clock query with millisecond resolution (`ftime(3)`).
///
/// `timezone` is reported in minutes west of Greenwich, and `dstflag` is taken from the
/// current `daylight` setting, as glibc does.
///
/// # Safety
///
/// `tp` must be a valid, writable `timeb`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ftime(tp: *mut timeb) -> c_int {
    if tp.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    let mut tv = timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    // SAFETY: `tv` is a valid buffer; a null timezone pointer is accepted.
    if unsafe { gettimeofday(&mut tv, null_mut()) } < 0 {
        return -1;
    }
    tzset();
    // SAFETY: `timezone` and `daylight` are written only by `tzset`, which has just run.
    let (zone_secs, dst) = unsafe { (timezone, daylight) };
    let zone_mins = zone_secs / 60;
    // SAFETY: `tp` is non-null and writable per the caller contract.
    unsafe {
        (*tp).time = tv.tv_sec;
        (*tp).millitm = (tv.tv_usec / 1000) as u16;
        (*tp).timezone = zone_mins as i16;
        (*tp).dstflag = dst as i16;
    }
    0
}

/// Sets file access and modification times with microsecond precision (`utimes(2)`).
///
/// # Safety
///
/// `filename` must be NUL-terminated; `times`, if non-null, must point to two `timeval` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn utimes(filename: *const c_char, times: *const timeval) -> c_int {
    if filename.is_null() {
        set_errno(EFAULT);
        return -1;
    }
    // SAFETY: forwarded under this function's contract.
    unsafe { utimes_at(AT_FDCWD, filename, times, 0) }
}

/// Sets the timestamps of open descriptor `fd` with microsecond precision.
///
/// # Safety
///
/// `times`, if non-null, must point to two `timeval` entries.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn futimes(fd: c_int, times: *const timeval) -> c_int {
    // SAFETY: a null path makes `utimensat` act on `fd` itself.
    unsafe { utimes_at(fd, core::ptr::null(), times, 0) }
}

/// Like [`utimes`], but changes a symbolic link itself rather than its target.
///
/// # Safety
///
/// As for [`utimes`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn lutimes(filename: *const c_char, times: *const timeval) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe { utimes_at(AT_FDCWD, filename, times, crate::fcntl::AT_SYMLINK_NOFOLLOW) }
}

/// Like [`utimes`] with `filename` relative to directory `fd` (or `fd` itself
/// when `filename` is null).
///
/// # Safety
///
/// `filename` must be null or NUL-terminated; `times` as for [`utimes`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn futimesat(
    fd: c_int,
    filename: *const c_char,
    times: *const timeval,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    unsafe { utimes_at(fd, filename, times, 0) }
}

/// `utimensat` with `timeval` timestamps, as glibc's `utimes` family does.
///
/// # Safety
///
/// `filename` must be null or NUL-terminated; `times`, if non-null, must
/// point to two `timeval` entries.
unsafe fn utimes_at(
    dirfd: c_int,
    filename: *const c_char,
    times: *const timeval,
    flags: c_int,
) -> c_int {
    let ts_pair_storage;
    let ts_ptr = if times.is_null() {
        0
    } else {
        // SAFETY: `times` is readable for 2 `timeval`s per caller contract.
        let pair = unsafe { core::slice::from_raw_parts(times, 2) };
        for tv in pair {
            if tv.tv_usec < 0 || tv.tv_usec >= 1_000_000 {
                set_errno(EINVAL);
                return -1;
            }
        }
        ts_pair_storage = [
            timespec {
                tv_sec: pair[0].tv_sec,
                tv_nsec: pair[0].tv_usec * 1_000,
            },
            timespec {
                tv_sec: pair[1].tv_sec,
                tv_nsec: pair[1].tv_usec * 1_000,
            },
        ];
        (&raw const ts_pair_storage) as usize
    };
    // SAFETY: `filename` is null or NUL-terminated and `ts_ptr` is 0 or two
    // valid `timespec`s; the kernel validates `dirfd` and `flags`.
    let raw = unsafe {
        syscall4(
            nr::UTIMENSAT,
            dirfd as usize,
            filename as usize,
            ts_ptr,
            flags as usize,
        )
    };
    crate::ret_c_int(raw)
}

// ---------------------------------------------------------------------------
// POSIX per-process timers (`timer_create`, `timer_settime`, ...)
// ---------------------------------------------------------------------------

/// `SIGEV_THREAD` timers signal the helper thread with the cancellation signal,
/// which it keeps blocked and waits for, as glibc's `SIGTIMER`.
const SIGTIMER: c_int = purelibc_core::signal::SIGCANCEL;
const SIGEV_THREAD_ID: c_int = 4;

#[repr(C)]
struct TimerThreadObj {
    ktid: AtomicI32,
    helper_tid: AtomicI32,
    deleted: AtomicBool,
    func: unsafe extern "C" fn(sigval),
    val: sigval,
}

fn futex_wait_i32(addr: &AtomicI32, expected: i32) {
    // SAFETY: `addr` is a 4-byte aligned `AtomicI32` inside a live `TimerThreadObj`.
    let _ = unsafe {
        pure_syscall::syscall6(
            nr::FUTEX,
            addr.as_ptr() as usize,
            (FUTEX_WAIT | FUTEX_PRIVATE_FLAG) as usize,
            expected as u32 as usize,
            0,
            0,
            0,
        )
    };
}

fn futex_wake_i32(addr: &AtomicI32) {
    // SAFETY: `addr` is a 4-byte aligned `AtomicI32`.
    let _ = unsafe {
        syscall4(
            nr::FUTEX,
            addr.as_ptr() as usize,
            (FUTEX_WAKE | FUTEX_PRIVATE_FLAG) as usize,
            1,
            0,
        )
    };
}

unsafe extern "C" fn timer_helper_entry(raw: *mut c_void) -> *mut c_void {
    let obj_ptr = raw.cast::<TimerThreadObj>();
    // SAFETY: `obj_ptr` remains valid until this thread sees `deleted == true` and frees it.
    let obj = unsafe { &*obj_ptr };

    // Block internal `SIGTIMER` on this helper thread before publishing `helper_tid`.
    let sigtimer_mask: u64 = 1u64 << ((SIGTIMER - 1) as u32);
    // SAFETY: 8-byte stack kernel sigset mask.
    let _ = unsafe {
        syscall4(
            nr::RT_SIGPROCMASK,
            SIG_BLOCK as usize,
            (&raw const sigtimer_mask) as usize,
            0,
            8,
        )
    };

    let tid = gettid();
    obj.helper_tid.store(tid, Ordering::Release);
    futex_wake_i32(&obj.helper_tid);

    while obj.ktid.load(Ordering::Acquire) < 0 && !obj.deleted.load(Ordering::Acquire) {
        futex_wait_i32(&obj.ktid, -1);
    }

    let mut si = siginfo_t::default();
    while !obj.deleted.load(Ordering::Acquire) {
        // SAFETY: `sigtimer_mask` is 8-byte kernel sigset; `si` is writable `siginfo_t`.
        let r = unsafe {
            syscall4(
                nr::RT_SIGTIMEDWAIT,
                (&raw const sigtimer_mask) as usize,
                (&raw mut si) as usize,
                0,
                8,
            )
        };
        if obj.deleted.load(Ordering::Acquire) {
            break;
        }
        if r == SIGTIMER as isize && si.si_code == purelibc_core::signal::SI_TIMER {
            // SAFETY: user-supplied `sigev_notify_function` and `sigev_value`.
            unsafe { (obj.func)(obj.val) };
        }
    }

    // SAFETY: `obj_ptr` was allocated via `malloc` and `deleted == true`.
    unsafe { free(obj_ptr.cast()) };
    null_mut()
}

fn decode_timer_ktid(timerid: timer_t) -> Option<(i32, Option<*mut TimerThreadObj>)> {
    let addr = timerid.addr();
    if addr == 0 {
        return None;
    }
    if (addr & 1) == 1 {
        Some(((addr >> 1) as u32 as i32, None))
    } else {
        let obj = timerid.cast::<TimerThreadObj>();
        // SAFETY: non-null even `timer_t` points to live `TimerThreadObj`.
        let ktid = unsafe { (*obj).ktid.load(Ordering::Acquire) };
        Some((ktid, Some(obj)))
    }
}

/// Creates a per-process interval timer (`timer_create(2)`).
///
/// # Safety
///
/// `sevp`, if non-null, must point to a readable `struct sigevent`; `timerid` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timer_create(
    clockid: clockid_t,
    sevp: *mut sigevent,
    timerid: *mut timer_t,
) -> c_int {
    if timerid.is_null() {
        set_errno(EINVAL);
        return -1;
    }

    let mut default_sev = sigevent {
        sigev_value: sigval {
            sival_ptr: null_mut(),
        },
        sigev_signo: SIGALRM,
        sigev_notify: SIGEV_SIGNAL,
        _sigev_un: Default::default(),
    };
    let sev = if sevp.is_null() {
        &raw mut default_sev
    } else {
        sevp
    };
    // SAFETY: `sev` points to a readable `sigevent`.
    let notify = unsafe { (*sev).sigev_notify };

    if notify == SIGEV_THREAD {
        // SAFETY: accessing `_sigev_thread` union variant when `sigev_notify == SIGEV_THREAD`.
        let (func_opt, attr_ptr, val) = unsafe {
            (
                (*sev)._sigev_un._sigev_thread._function,
                (*sev)._sigev_un._sigev_thread._attribute,
                (*sev).sigev_value,
            )
        };
        let Some(func) = func_opt else {
            set_errno(EINVAL);
            return -1;
        };
        let obj = malloc(core::mem::size_of::<TimerThreadObj>()).cast::<TimerThreadObj>();
        if obj.is_null() {
            return -1;
        }
        // SAFETY: `obj` is valid and writable.
        unsafe {
            obj.write(TimerThreadObj {
                ktid: AtomicI32::new(-1),
                helper_tid: AtomicI32::new(0),
                deleted: AtomicBool::new(false),
                func,
                val,
            });
        }

        let mut local_attr = pthread_attr_t::default();
        // SAFETY: `attr_ptr`, if non-null, points to an initialized `pthread_attr_t`.
        unsafe {
            if attr_ptr.is_null() {
                let _ = crate::pthread::pthread_attr_init(&raw mut local_attr);
            } else {
                local_attr = *attr_ptr;
            }
            let _ = crate::pthread::pthread_attr_setdetachstate(
                &raw mut local_attr,
                PTHREAD_CREATE_DETACHED,
            );
        }
        let mut th: pthread_t = 0;
        // SAFETY: `timer_helper_entry` accepts `*mut TimerThreadObj`.
        let perr = unsafe {
            pthread_create(
                &raw mut th,
                &raw const local_attr,
                Some(timer_helper_entry),
                obj.cast(),
            )
        };
        if perr != 0 {
            // SAFETY: helper thread was never spawned.
            unsafe { free(obj.cast()) };
            set_errno(perr);
            return -1;
        }

        // SAFETY: `obj` stays live until helper sees `deleted == true`.
        let obj_ref = unsafe { &*obj };
        while obj_ref.helper_tid.load(Ordering::Acquire) == 0 {
            futex_wait_i32(&obj_ref.helper_tid, 0);
        }
        let helper_tid = obj_ref.helper_tid.load(Ordering::Acquire);

        let mut ksev = sigevent {
            sigev_value: val,
            sigev_signo: SIGTIMER,
            sigev_notify: SIGEV_THREAD_ID,
            _sigev_un: Default::default(),
        };
        // SAFETY: `_pad` is a plain integer array field of the `sigevent` union.
        unsafe { ksev._sigev_un._pad[0] = helper_tid };

        let mut ktid: i32 = 0;
        // SAFETY: `ksev` and `ktid` are valid stack structs.
        let raw = unsafe {
            syscall3(
                nr::TIMER_CREATE,
                clockid as usize,
                (&raw mut ksev) as usize,
                (&raw mut ktid) as usize,
            )
        };
        if let Err(e) = pure_syscall::decode(raw) {
            obj_ref.deleted.store(true, Ordering::Release);
            futex_wake_i32(&obj_ref.ktid);
            // SAFETY: wake helper thread so it observes `deleted == true` and exits.
            let _ = unsafe {
                syscall3(
                    nr::TGKILL,
                    getpid() as usize,
                    helper_tid as usize,
                    SIGTIMER as usize,
                )
            };
            set_errno(e.0);
            return -1;
        }
        obj_ref.ktid.store(ktid, Ordering::Release);
        futex_wake_i32(&obj_ref.ktid);
        // SAFETY: `timerid` is non-null and writable.
        unsafe { *timerid = obj.cast() };
        return 0;
    }

    if notify != SIGEV_SIGNAL && notify != SIGEV_NONE {
        set_errno(EINVAL);
        return -1;
    }

    let mut ktid: i32 = 0;
    // SAFETY: `sev` and `ktid` are valid pointers.
    let raw = unsafe {
        syscall3(
            nr::TIMER_CREATE,
            clockid as usize,
            sev as usize,
            (&raw mut ktid) as usize,
        )
    };
    match pure_syscall::decode(raw) {
        Ok(_) => {
            let encoded = ((ktid as u32 as usize) << 1) | 1;
            // SAFETY: `timerid` is non-null and writable.
            unsafe { *timerid = core::ptr::without_provenance_mut(encoded) };
            0
        }
        Err(e) => {
            set_errno(e.0);
            -1
        }
    }
}

/// Deletes interval timer `timerid` (`timer_delete(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn timer_delete(timerid: timer_t) -> c_int {
    let Some((ktid, obj_opt)) = decode_timer_ktid(timerid) else {
        set_errno(EINVAL);
        return -1;
    };
    // SAFETY: `ktid` is a kernel timer id.
    let raw = unsafe { syscall1(nr::TIMER_DELETE, ktid as usize) };
    if let Some(obj_ptr) = obj_opt {
        // SAFETY: `obj_ptr` points to live `TimerThreadObj` until helper frees it.
        let obj = unsafe { &*obj_ptr };
        obj.deleted.store(true, Ordering::Release);
        let tid = obj.helper_tid.load(Ordering::Acquire);
        // SAFETY: wake helper thread blocked in `rt_sigtimedwait`.
        let _ = unsafe {
            syscall3(
                nr::TGKILL,
                getpid() as usize,
                tid as usize,
                SIGTIMER as usize,
            )
        };
    }
    crate::ret_c_int(raw)
}

/// Arms or disarms interval timer `timerid` (`timer_settime(2)`).
///
/// # Safety
///
/// `new_value` must be readable; `old_value` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timer_settime(
    timerid: timer_t,
    flags: c_int,
    new_value: *const itimerspec,
    old_value: *mut itimerspec,
) -> c_int {
    let Some((ktid, _)) = decode_timer_ktid(timerid) else {
        set_errno(EINVAL);
        return -1;
    };
    if new_value.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `new_value` and `old_value` satisfy kernel contract.
    let raw = unsafe {
        syscall4(
            nr::TIMER_SETTIME,
            ktid as usize,
            flags as usize,
            new_value as usize,
            old_value as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Queries remaining time and interval of `timerid` (`timer_gettime(2)`).
///
/// # Safety
///
/// `curr_value` must be writable for one `struct itimerspec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timer_gettime(timerid: timer_t, curr_value: *mut itimerspec) -> c_int {
    let Some((ktid, _)) = decode_timer_ktid(timerid) else {
        set_errno(EINVAL);
        return -1;
    };
    if curr_value.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `curr_value` is non-null and writable.
    let raw = unsafe { syscall2(nr::TIMER_GETTIME, ktid as usize, curr_value as usize) };
    crate::ret_c_int(raw)
}

/// Queries overrun count of `timerid` (`timer_getoverrun(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn timer_getoverrun(timerid: timer_t) -> c_int {
    let Some((ktid, _)) = decode_timer_ktid(timerid) else {
        set_errno(EINVAL);
        return -1;
    };
    // SAFETY: `ktid` is a kernel timer id.
    let raw = unsafe { syscall1(nr::TIMER_GETOVERRUN, ktid as usize) };
    crate::ret_c_int(raw)
}

/// Returns `time1 - time0` in seconds.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn difftime(time1: time_t, time0: time_t) -> f64 {
    (time1 as f64) - (time0 as f64)
}

/// Breaks epoch seconds into UTC `struct tm` stored at `result`.
///
/// # Safety
///
/// `timep` must be readable and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gmtime_r(timep: *const time_t, result: *mut tm) -> *mut tm {
    if timep.is_null() || result.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `timep` is non-null and readable.
    let t = unsafe { *timep };
    let Some(parsed) = gmtime_from_epoch(t) else {
        set_errno(EOVERFLOW);
        return null_mut();
    };
    // SAFETY: `result` is non-null and writable.
    unsafe { *result = parsed };
    result
}

/// Non-reentrant `gmtime`.
///
/// # Safety
///
/// `timep` must point to a readable `time_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gmtime(timep: *const time_t) -> *mut tm {
    // SAFETY: uses static buffer per non-reentrant C API; caller upholds `timep`.
    unsafe { gmtime_r(timep, STATIC_TM.as_ptr()) }
}

/// Converts epoch seconds to local time.
///
/// # Safety
///
/// `timep` must be readable and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn localtime_r(timep: *const time_t, result: *mut tm) -> *mut tm {
    if timep.is_null() || result.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    tzset();
    // SAFETY: `timep` readable per caller.
    let t = unsafe { *timep };
    let (east, is_dst, _) = resolve_local_fields(t);
    let Some(mut local) = gmtime_from_epoch(t.saturating_add(east)) else {
        set_errno(EOVERFLOW);
        return null_mut();
    };
    local.tm_gmtoff = east as c_long;
    local.tm_isdst = c_int::from(is_dst);
    // Abbreviations live in process-static `TZ_STATE` buffers published by `tzset`.
    local.tm_zone = zone_cstr(is_dst);
    // SAFETY: `result` writable per caller.
    unsafe { *result = local };
    result
}

/// Non-reentrant `localtime`.
///
/// # Safety
///
/// `timep` must point to a readable `time_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn localtime(timep: *const time_t) -> *mut tm {
    // SAFETY: uses static buffer per non-reentrant C API.
    unsafe { localtime_r(timep, STATIC_TM.as_ptr()) }
}

/// Converts broken-down UTC `tm` to `time_t` and normalizes its fields.
///
/// # Safety
///
/// `tm_ptr` must point to a valid writable `struct tm`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timegm(tm_ptr: *mut tm) -> time_t {
    if tm_ptr.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `tm_ptr` is non-null and valid for reads and writes.
    tm_to_epoch_i64(unsafe { &mut *tm_ptr })
}

/// Converts broken-down local `tm` to `time_t` and normalizes its fields.
///
/// # Safety
///
/// `tm_ptr` must point to a valid writable `struct tm`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mktime(tm_ptr: *mut tm) -> time_t {
    if tm_ptr.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    tzset();
    // SAFETY: `tm_ptr` is valid.
    let mut tmp = unsafe { *tm_ptr };
    let requested_isdst = tmp.tm_isdst;
    // Treat the broken-down fields as a local wall clock, then subtract offset.
    let local_as_utc = tm_to_epoch_i64(&mut tmp);
    let mut east = {
        let st = TZ_STATE.lock();
        i64::from(st.fixed_east)
    };
    let mut epoch = local_as_utc - east;
    let mut is_dst = false;
    for _ in 0..3 {
        let (e2, d2, _) = resolve_local_fields(epoch);
        east = e2;
        is_dst = d2;
        epoch = local_as_utc - east;
    }
    // Honor explicit `tm_isdst` at DST folds/gaps when possible (POSIX).
    if requested_isdst == 0 || requested_isdst == 1 {
        let want_dst = requested_isdst != 0;
        if want_dst != is_dst {
            for delta in [-3600i64, 3600] {
                let cand = epoch.saturating_add(delta);
                let (e2, d2, _) = resolve_local_fields(cand);
                if d2 != want_dst {
                    continue;
                }
                if let Some(n) = gmtime_from_epoch(cand.saturating_add(e2))
                    && n.tm_year == tmp.tm_year
                    && n.tm_mon == tmp.tm_mon
                    && n.tm_mday == tmp.tm_mday
                    && n.tm_hour == tmp.tm_hour
                    && n.tm_min == tmp.tm_min
                    && n.tm_sec == tmp.tm_sec
                {
                    epoch = cand;
                    east = e2;
                    is_dst = d2;
                    break;
                }
            }
        }
    }
    match gmtime_from_epoch(epoch.saturating_add(east)) {
        Some(mut normalized) => {
            normalized.tm_gmtoff = east as c_long;
            normalized.tm_isdst = c_int::from(is_dst);
            normalized.tm_zone = zone_cstr(is_dst);
            // SAFETY: write normalized local fields back.
            unsafe { *tm_ptr = normalized };
            epoch
        }
        None => {
            // The computed epoch converts to a year that doesn't fit in `int`.
            set_errno(EOVERFLOW);
            -1
        }
    }
}

/// BSD / glibc local-time alias for `mktime` (`timelocal(3)`).
///
/// Identical to [`mktime`]; provided for source compatibility.
///
/// # Safety
///
/// See [`mktime`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timelocal(tm_ptr: *mut tm) -> time_t {
    // SAFETY: forwarded to `mktime`.
    unsafe { mktime(tm_ptr) }
}

/// Returns the current calendar time as a `timespec` for the given `base` (`timespec_get`, C11).
///
/// Supports the C23 bases `TIME_UTC`, `TIME_MONOTONIC`, `TIME_ACTIVE` and
/// `TIME_THREAD_ACTIVE`.  Returns `base` on success, `0` if `ts` is null or `base`
/// is unsupported.
///
/// # Safety
///
/// `ts` must be null or point to a writable `struct timespec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timespec_get(ts: *mut timespec, base: c_int) -> c_int {
    let Some(clock) = timebase_clock(base) else {
        return 0;
    };
    if ts.is_null() {
        return 0;
    }
    // SAFETY: `ts` is non-null and writable.
    if unsafe { clock_gettime(clock, ts) } != 0 {
        return 0;
    }
    base
}

/// Returns the resolution of the timebase `base` (`timespec_getres`, C23).
///
/// Supports the same C23 bases as [`timespec_get`].  Returns `base` on success, `0`
/// if `base` is unsupported or the clock query fails.
///
/// # Safety
///
/// `res` must be null or point to a writable `struct timespec`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn timespec_getres(res: *mut timespec, base: c_int) -> c_int {
    let Some(clock) = timebase_clock(base) else {
        return 0;
    };
    if res.is_null() {
        // null `res` is valid (caller only wants the return value).
        return base;
    }
    // SAFETY: `res` is non-null and writable.
    if unsafe { clock_getres(clock, res) } != 0 {
        return 0;
    }
    base
}

/// Formats `tm` as `"Www Mmm dd hh:mm:ss yyyy\n"`.
///
/// The result must fit in the historical 26-byte `asctime` buffer (including the
/// trailing newline and NUL). Years outside 0..9999 make that impossible, so this
/// returns null and sets `EOVERFLOW` without writing past 26 bytes (glibc).
///
/// # Safety
///
/// `tm_ptr` must be readable and `buf` must have room for at least 26 bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn asctime_r(tm_ptr: *const tm, buf: *mut c_char) -> *mut c_char {
    if tm_ptr.is_null() || buf.is_null() {
        set_errno(EINVAL);
        return null_mut();
    }
    // SAFETY: `tm_ptr` is a readable `struct tm`.
    let year = unsafe { (*tm_ptr).tm_year } as i64 + 1900;
    if !(0..=9999).contains(&year) {
        set_errno(EOVERFLOW);
        return null_mut();
    }
    // SAFETY: `tm_ptr` is valid; format string is exact POSIX `%a %b %e %H:%M:%S %Y\n`.
    // Cap at 26 so we never touch `buf[26]` (see glibc `bug-asctime_r`).
    let n = unsafe { strftime(buf, 26, c"%a %b %e %H:%M:%S %Y\n".as_ptr(), tm_ptr) };
    if n == 0 {
        set_errno(EOVERFLOW);
        return null_mut();
    }
    buf
}

/// Non-reentrant `asctime`.
///
/// # Safety
///
/// `tm_ptr` must point to a readable `struct tm`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn asctime(tm_ptr: *const tm) -> *mut c_char {
    // SAFETY: static 32-byte buffer per C standard.
    unsafe { asctime_r(tm_ptr, STATIC_ASCTIME.as_ptr().cast()) }
}

/// Formats `timep` as `"Www Mmm dd hh:mm:ss yyyy\n"` into `buf`.
///
/// # Safety
///
/// `timep` must be readable and `buf` must have room for at least 26 bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ctime_r(timep: *const time_t, buf: *mut c_char) -> *mut c_char {
    let mut local = tm::default();
    // SAFETY: `timep` is readable; `local` is on the stack.
    if unsafe { localtime_r(timep, &mut local) }.is_null() {
        return null_mut();
    }
    // SAFETY: `local` is initialized; `buf` is valid per caller's contract.
    unsafe { asctime_r(&local, buf) }
}

/// Non-reentrant `ctime`.
///
/// # Safety
///
/// `timep` must point to a readable `time_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ctime(timep: *const time_t) -> *mut c_char {
    // SAFETY: static 32-byte buffer per C standard.
    unsafe { ctime_r(timep, STATIC_ASCTIME.as_ptr().cast()) }
}

/// Formats broken-down time `tm_ptr` into `s` (of capacity `max`) according to `format`.
///
/// # Safety
///
/// `s` must be writable for `max` bytes; `format` must be a NUL-terminated C string;
/// `tm_ptr` must be a readable `struct tm`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strftime(
    s: *mut c_char,
    max: size_t,
    format: *const c_char,
    tm_ptr: *const tm,
) -> size_t {
    if max == 0 || tm_ptr.is_null() {
        return 0;
    }
    // SAFETY: `s` spans `max` writable bytes; `format` is NUL-terminated per caller contract.
    let (Some(dst), Some(fmt)) = (unsafe { slice_mut(s.cast::<u8>(), max) }, unsafe {
        cstr(format)
    }) else {
        return 0;
    };
    // SAFETY: `tm_ptr` is non-null and readable.
    let t = unsafe { *tm_ptr };
    // Resolve `%Z` here: core cannot dereference `tm_zone` under `forbid(unsafe_code)`.
    let mut zone_tmp = [0u8; 64];
    let zone = if format_uses_zone(fmt) {
        resolve_strftime_zone(&t, &mut zone_tmp)
    } else {
        None
    };
    let obj = crate::locale::active();
    strftime_narrow(dst, fmt, &t, zone, &obj.time_locale(), &obj.case_map(false))
}

/// Returns `true` when `fmt` contains a `%Z` conversion (after any flags, width and
/// `E`/`O` modifiers). `%%` is skipped so a literal `Z` after it does not count.
pub(crate) fn format_uses_zone(fmt: &[u8]) -> bool {
    purelibc_core::timefmt::format_uses_zone(Str::Narrow(fmt))
}

/// Resolves the `%Z` abbreviation for `strftime`, matching glibc's `tm_zone` /
/// `tzname` / `"?"` fallback rules.
pub(crate) fn resolve_strftime_zone<'a>(t: &tm, tmp: &'a mut [u8; 64]) -> Option<&'a [u8]> {
    if !t.tm_zone.is_null() {
        // SAFETY: `tm_zone` is a NUL-terminated abbreviation when non-null.
        if let Some(z) = unsafe { cstr(t.tm_zone) } {
            let n = z.len().min(tmp.len());
            tmp[..n].copy_from_slice(&z[..n]);
            return Some(&tmp[..n]);
        }
    }
    if t.tm_isdst > 1 {
        tmp[0] = b'?';
        return Some(&tmp[..1]);
    }
    if t.tm_isdst < 0 {
        return Some(b"");
    }
    // Fall back to `tzname[tm_isdst]` (0 or 1), as glibc does when `tm_zone` is null.
    let idx = if t.tm_isdst == 0 { 0 } else { 1 };
    // SAFETY: `tzname` entries are process-lifetime C strings published by `tzset`.
    let p = unsafe { tzname[idx] };
    if p.is_null() {
        return Some(b"");
    }
    // SAFETY: non-null `tzname` slot is NUL-terminated.
    if let Some(z) = unsafe { cstr(p) } {
        let n = z.len().min(tmp.len());
        tmp[..n].copy_from_slice(&z[..n]);
        Some(&tmp[..n])
    } else {
        Some(b"")
    }
}

/// Formats broken-down time `tm_ptr` using explicit locale `locale` (`strftime_l(3)`).
///
/// # Safety
///
/// `s` must be writable for `max` bytes; `format` must be NUL-terminated; `tm_ptr` must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strftime_l(
    s: *mut c_char,
    max: size_t,
    format: *const c_char,
    tm_ptr: *const tm,
    locale: locale_t,
) -> size_t {
    if max == 0 || tm_ptr.is_null() {
        return 0;
    }
    // SAFETY: same pointer contracts as `strftime`.
    let (Some(dst), Some(fmt)) = (unsafe { slice_mut(s.cast::<u8>(), max) }, unsafe {
        cstr(format)
    }) else {
        return 0;
    };
    // SAFETY: `tm_ptr` is non-null (checked above) and points to a `tm` per the
    // `strftime` contract.
    let t = unsafe { *tm_ptr };
    let mut zone_tmp = [0u8; 64];
    // Like `strftime`: `tm_zone` is read only when the format contains `%Z`.
    let zone = if format_uses_zone(fmt) {
        resolve_strftime_zone(&t, &mut zone_tmp)
    } else {
        None
    };
    // SAFETY: `locale` is null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
    let obj = unsafe { crate::locale::object_of(locale) };
    strftime_narrow(dst, fmt, &t, zone, &obj.time_locale(), &obj.case_map(false))
}

/// Parses a time string into `tm_ptr` according to `format`.
///
/// # Safety
///
/// `s` and `format` must be NUL-terminated C strings; `tm_ptr` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strptime(
    s: *const c_char,
    format: *const c_char,
    tm_ptr: *mut tm,
) -> *mut c_char {
    if tm_ptr.is_null() {
        return null_mut();
    }
    // SAFETY: `s` and `format` are NUL-terminated per caller's contract.
    let (Some(input), Some(fmt)) = (unsafe { cstr(s) }, unsafe { cstr(format) }) else {
        return null_mut();
    };
    // SAFETY: `tm_ptr` is non-null and writable.
    let t = unsafe { &mut *tm_ptr };
    let Some(consumed) = strptime_in(crate::locale::active(), input, fmt, t) else {
        return null_mut();
    };
    // SAFETY: `consumed <= input.len()`, so offset stays inside the C string `s`.
    unsafe { s.add(consumed) }.cast_mut()
}

/// Parses a time string with the `LC_TIME` data of `locale` (`strptime_l(3)`).
///
/// # Safety
///
/// `s` and `format` must be NUL-terminated C strings; `tm_ptr` must be writable;
/// `locale` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strptime_l(
    s: *const c_char,
    format: *const c_char,
    tm_ptr: *mut tm,
    locale: locale_t,
) -> *mut c_char {
    if tm_ptr.is_null() {
        return null_mut();
    }
    // SAFETY: `s` and `format` are NUL-terminated per caller's contract.
    let (Some(input), Some(fmt)) = (unsafe { cstr(s) }, unsafe { cstr(format) }) else {
        return null_mut();
    };
    // SAFETY: `tm_ptr` is non-null and writable.
    let t = unsafe { &mut *tm_ptr };
    // SAFETY: `locale` is valid per the caller's contract.
    let obj = unsafe { crate::locale::object_of(locale) };
    let Some(consumed) = strptime_in(obj, input, fmt, t) else {
        return null_mut();
    };
    // SAFETY: `consumed <= input.len()`, so offset stays inside the C string `s`.
    unsafe { s.add(consumed) }.cast_mut()
}

/// Runs the `strptime` port against the `LC_TIME` and `LC_CTYPE` data of `obj`.
fn strptime_in(
    obj: &crate::locale::LocaleObject,
    input: &[u8],
    fmt: &[u8],
    t: &mut tm,
) -> Option<usize> {
    let localtime = |secs: i64| -> Option<tm> {
        let mut out = tm::default();
        // SAFETY: both pointers refer to live locals.
        let r = unsafe { localtime_r(&secs, &mut out) };
        (!r.is_null()).then_some(out)
    };
    let time_locale = obj.time_locale();
    let case = obj.case_map(false);
    let env = StrptimeEnv {
        loc: &time_locale,
        case: &case,
        localtime: &localtime,
    };
    purelibc_core::timefmt::strptime(input, fmt, t, &env)
}

/// Parses date/time `string` using templates from the file named by `DATEMSK` (`getdate(3)`).
///
/// # Safety
///
/// `string` must be null or point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getdate(string: *const c_char) -> *mut tm {
    // Refuse attacker-controlled template paths under secure execution.
    if crate::secure::is_secure_execution() {
        // SAFETY: static `getdate_err` per POSIX.
        unsafe { getdate_err = 1 };
        return null_mut();
    }
    // SAFETY: `c"DATEMSK"` is a valid static NUL-terminated env key.
    let datemsk = unsafe { crate::stdlib::getenv(c"DATEMSK".as_ptr()) };
    // SAFETY: `datemsk` is null or NUL-terminated.
    let Some(path) = (unsafe { cstr(datemsk) }) else {
        // SAFETY: static `getdate_err` per POSIX `getdate(3)` contract.
        unsafe { getdate_err = 1 };
        return null_mut();
    };
    if path.is_empty() {
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = 1 };
        return null_mut();
    }
    // SAFETY: `datemsk` is non-null NUL-terminated.
    let fd = unsafe { openat_raw(AT_FDCWD, datemsk, O_RDONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = 2 };
        return null_mut();
    }
    let mut st = stat::default();
    // SAFETY: `st` is writable.
    if unsafe { fstat(fd, &raw mut st) } < 0 {
        // SAFETY: `fd` is open.
        let _ = unsafe { close(fd) };
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = 3 };
        return null_mut();
    }
    if (st.st_mode & S_IFMT) != S_IFREG {
        // SAFETY: `fd` is open.
        let _ = unsafe { close(fd) };
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = 4 };
        return null_mut();
    }
    let max_len = 64 * 1024usize;
    let buf = malloc(max_len);
    if buf.is_null() {
        // SAFETY: `fd` is open.
        let _ = unsafe { close(fd) };
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = 6 };
        return null_mut();
    }
    let mut total = 0usize;
    let mut read_err = false;
    while total < max_len {
        // SAFETY: `buf + total` is writable for `max_len - total` bytes.
        let n = unsafe { read(fd, buf.cast::<u8>().add(total).cast(), max_len - total) };
        if n < 0 {
            if get_errno() == crate::errno::EINTR {
                continue;
            }
            read_err = true;
            break;
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    // SAFETY: `fd` is open.
    let _ = unsafe { close(fd) };
    if read_err {
        // SAFETY: `buf` came from `malloc`.
        unsafe { free(buf) };
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = 5 };
        return null_mut();
    }

    // SAFETY: `string` is null or NUL-terminated per caller contract.
    let Some(mut input) = (unsafe { cstr(string) }) else {
        // SAFETY: `buf` came from `malloc`.
        unsafe { free(buf) };
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = 7 };
        return null_mut();
    };
    while input.first().is_some_and(|b| b.is_ascii_whitespace()) {
        input = &input[1..];
    }
    while input.last().is_some_and(|b| b.is_ascii_whitespace()) {
        input = &input[..input.len() - 1];
    }

    // SAFETY: `buf` holds `total` initialized bytes.
    let content = unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), total) };
    let mut now: time_t = 0;
    // SAFETY: `now` is stack `time_t`.
    let _ = unsafe { time(&raw mut now) };
    let mut today = tm::default();
    // SAFETY: `now` and `today` are stack values.
    let _ = unsafe { localtime_r(&raw const now, &raw mut today) };

    let mut matched = false;
    let mut invalid_spec = false;
    let mut parsed_out = tm::default();

    for mut line in content.split(|&b| b == b'\n') {
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            continue;
        }
        let mut cand = tm {
            tm_sec: -1,
            tm_min: -1,
            tm_hour: -1,
            tm_mday: -1,
            tm_mon: -1,
            tm_year: -1,
            tm_wday: -1,
            tm_yday: -1,
            tm_isdst: -1,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        };
        if let Some(consumed) = strptime_in(crate::locale::active(), input, line, &mut cand)
            && consumed == input.len()
        {
            let has_date = cand.tm_year != -1
                || cand.tm_mon != -1
                || cand.tm_mday != -1
                || cand.tm_wday != -1
                || cand.tm_yday != -1;
            if cand.tm_hour == -1 {
                cand.tm_hour = if has_date { 0 } else { today.tm_hour };
            }
            if cand.tm_min == -1 {
                cand.tm_min = if has_date { 0 } else { today.tm_min };
            }
            if cand.tm_sec == -1 {
                cand.tm_sec = if has_date { 0 } else { today.tm_sec };
            }
            if cand.tm_year == -1 {
                cand.tm_year = today.tm_year;
            }
            if cand.tm_mon == -1 {
                cand.tm_mon = today.tm_mon;
            }
            if cand.tm_mday == -1 {
                if cand.tm_wday != -1 {
                    let delta = (cand.tm_wday - today.tm_wday).rem_euclid(7);
                    cand.tm_mday = today.tm_mday + delta;
                } else {
                    cand.tm_mday = today.tm_mday;
                }
            }
            let raw_mon = cand.tm_mon;
            let raw_mday = cand.tm_mday;
            let raw_year = cand.tm_year;
            let mut norm = cand;
            let _ = tm_to_epoch_i64(&mut norm);
            if (cand.tm_mday != norm.tm_mday
                || cand.tm_mon != norm.tm_mon
                || cand.tm_year != norm.tm_year)
                && raw_mon != -1
                && raw_mday != -1
                && raw_year != -1
            {
                invalid_spec = true;
                continue;
            }
            parsed_out = norm;
            matched = true;
            break;
        }
    }

    // SAFETY: `buf` came from `malloc`.
    unsafe { free(buf) };

    if matched {
        // SAFETY: `GETDATE_TM` is the POSIX static return buffer for `getdate`.
        unsafe {
            *GETDATE_TM.as_ptr() = parsed_out;
        }
        GETDATE_TM.as_ptr()
    } else {
        // SAFETY: static `getdate_err`.
        unsafe { getdate_err = if invalid_spec { 8 } else { 7 } };
        null_mut()
    }
}

c_function_alias! {
    "__gettimeofday" => gettimeofday,
    "__gmtime_r" => gmtime_r,
    "__nanosleep" => nanosleep,
    "__strftime_l" => strftime_l,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn realtime_clock_agrees_with_the_standard_library() {
        let mut now = timespec::default();
        // SAFETY: `now` is a live, writable `timespec`.
        let rc = unsafe { clock_gettime(CLOCK_REALTIME, &mut now) };
        assert_eq!(rc, 0);
        let std_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch");
        let diff = std_now.as_secs().abs_diff(now.tv_sec as u64);
        assert!(diff <= 5, "clock disagrees by {diff} s");
    }

    #[test]
    fn clock_gettime_rejects_a_null_pointer() {
        let _serial = crate::errno_test_guard();
        // SAFETY: a null pointer is rejected before any memory is touched.
        let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, core::ptr::null_mut()) };
        assert_eq!(rc, -1);
    }

    #[test]
    fn nanosleep_sleeps_for_the_requested_time() {
        let req = timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        let start = std::time::Instant::now();
        // SAFETY: `req` is a live `timespec`; `rem` may be null.
        let rc = unsafe { nanosleep(&req, core::ptr::null_mut()) };
        assert_eq!(rc, 0);
        assert!(start.elapsed() >= std::time::Duration::from_millis(1));
    }

    #[test]
    fn gmtime_and_timegm_round_trip() {
        let epoch: time_t = 1_451_827_425;
        let mut out = tm::default();
        // SAFETY: `epoch` and `out` are valid stack values.
        assert!(!unsafe { gmtime_r(&epoch, &mut out) }.is_null());
        assert_eq!(out.tm_year, 2016 - 1900);
        assert_eq!(out.tm_mon, 0);
        assert_eq!(out.tm_mday, 3);
        assert_eq!(out.tm_hour, 13);
        assert_eq!(out.tm_min, 23);
        assert_eq!(out.tm_sec, 45);
        // SAFETY: `out` is valid.
        assert_eq!(unsafe { timegm(&mut out) }, epoch);
    }

    #[test]
    fn strftime_handles_edge_years_and_iso_weeks() {
        let tm1 = tm {
            tm_sec: 45,
            tm_min: 23,
            tm_hour: 13,
            tm_mday: 3,
            tm_mon: 0,
            tm_year: 2016 - 1900,
            tm_wday: 0,
            tm_yday: 2,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        };
        let mut buf = [0 as c_char; 64];
        // SAFETY: `buf` is writable, literal is NUL-terminated, `tm1` is valid.
        let n = unsafe { strftime(buf.as_mut_ptr(), buf.len(), c"%F %V %G %s".as_ptr(), &tm1) };
        assert!(n > 0);
        // SAFETY: `strftime` NUL-terminates on non-zero return.
        let text = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_str()
            .expect("utf8");
        assert_eq!(text, "2016-01-03 53 2015 1451827425");
    }

    #[test]
    fn civil_conversions_are_closed_form_and_exact() {
        // Known anchors: epoch, a leap day, a century non-leap year.
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        assert_eq!(days_from_civil(1900, 3, 1), -25_508);
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(-25_508), (1900, 3, 1));
        // Round trip across a wide range, including far-future years.
        for d in (-3_000_000_000_000i64..3_000_000_000_000).step_by(7_919_123) {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        // Extreme epoch values finish immediately (previously a year-by-year walk).
        let (year, yday, tod) = civil_yday_tod(i64::MAX);
        assert!(year > 0 && (0..366).contains(&yday) && (0..86_400).contains(&tod));
        let _ = posix_m_rule_secs(i32::MAX, 3, 2, 0, 7200);
    }
}
