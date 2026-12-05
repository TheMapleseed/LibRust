//! Time functions (`<time.h>` and `<sys/time.h>`), delegating pure calendar,
//! formatting, and parsing logic to [`purelibc_core::time`].

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use pure_syscall::{nr, syscall1, syscall2, syscall3, syscall4};
use purelibc_core::pthread::{FUTEX_PRIVATE_FLAG, FUTEX_WAIT, FUTEX_WAKE};
pub use purelibc_core::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
    CLOCKS_PER_SEC, TIMER_ABSTIME,
};
use purelibc_core::time::{gmtime_from_epoch, strftime_slice, strptime_slice, tm_to_epoch_i64};
use purelibc_core::zoneinfo::tzif_local_time;

use crate::errno::{EFAULT, EINVAL, EOVERFLOW, get_errno, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::ffi::{SyncCell, cstr, slice_mut, write_out};
use crate::locale::locale_t;
use crate::malloc::{free, malloc};
use crate::pthread::{PTHREAD_CREATE_DETACHED, pthread_attr_t, pthread_create, pthread_t};
use crate::signal::{SIG_BLOCK, SIGALRM, SIGEV_NONE, SIGEV_SIGNAL, SIGEV_THREAD, sigevent};
use crate::sync::SpinLock;
use crate::sys::stat::{S_IFMT, S_IFREG, fstat, stat};
use crate::types::{
    clock_t, clockid_t, itimerspec, pid_t, siginfo_t, sigval, size_t, time_t, timer_t, timespec,
    timeval, tm,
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

/// Current timezone names (`tzname[0]`, `tzname[1]`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut tzname: [*mut c_char; 2] = [c"UTC".as_ptr().cast_mut(), c"UTC".as_ptr().cast_mut()];

/// Seconds west of UTC (`timezone`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut timezone: c_long = 0;

/// Nonzero if daylight saving time is active (`daylight`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut daylight: c_int = 0;

/// Error code set by `getdate(3)` (`getdate_err`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut getdate_err: c_int = 0;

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
    /// Mode: 0 = UTC/POSIX fixed, 1 = TZif file.
    mode: u8,
    std_abbr: [u8; 16],
    std_abbr_len: usize,
    dst_abbr: [u8; 16],
    dst_abbr_len: usize,
    /// Fixed offset east of UTC when `mode == 0`.
    fixed_east: i32,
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

fn read_tz_file(path: &[u8]) -> Option<(*mut u8, usize)> {
    if path.is_empty() || path.contains(&0) || path.len() >= 512 {
        return None;
    }
    let mut cpath = [0u8; 512];
    cpath[..path.len()].copy_from_slice(path);
    // SAFETY: `cpath` is NUL-terminated.
    let fd = unsafe { openat_raw(AT_FDCWD, cpath.as_ptr().cast(), O_RDONLY | O_CLOEXEC, 0) };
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

fn zoneinfo_path_for_tz(tz: &[u8]) -> Option<[u8; 512]> {
    let mut out = [0u8; 512];
    if tz.first() == Some(&b':') {
        let rest = &tz[1..];
        if rest.is_empty() || rest.len() >= 511 {
            return None;
        }
        out[..rest.len()].copy_from_slice(rest);
        return Some(out);
    }
    // `Area/City` style names map under zoneinfo (or `$TZDIR` when not secure).
    if tz.contains(&b'/')
        && tz
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+' | b'.'))
    {
        let prefix: &[u8] = if crate::secure::is_secure_execution() {
            b"/usr/share/zoneinfo/"
        } else {
            // SAFETY: static key.
            let p = unsafe { crate::stdlib::getenv(c"TZDIR".as_ptr()) };
            // SAFETY: null or NUL-terminated.
            match unsafe { cstr(p) } {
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

fn publish_tz_globals(st: &TzState, west: c_long, is_dst_rules: c_int) {
    // SAFETY: process-global POSIX timezone objects.
    unsafe {
        timezone = west;
        daylight = is_dst_rules;
        tzname[0] = st.std_abbr.as_ptr().cast_mut();
        tzname[1] = st.dst_abbr.as_ptr().cast_mut();
    }
}

/// Updates timezone variables from `TZ`, `/etc/localtime`, or zoneinfo files.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tzset() {
    let mut st = TZ_STATE.lock();
    clear_tz_file(&mut st);

    // Under secure execution ignore attacker `TZ` / `TZDIR`.
    let tz_ptr = if crate::secure::is_secure_execution() {
        core::ptr::null()
    } else {
        // SAFETY: static `"TZ"` key.
        unsafe { crate::stdlib::getenv(c"TZ".as_ptr()) }
    };
    // SAFETY: `tz_ptr` is null or NUL-terminated.
    let bytes = unsafe { crate::ffi::cstr(tz_ptr) };

    let mut path_buf = [0u8; 512];
    let mut path_len = 0usize;
    let try_file = match bytes {
        None | Some(b"") => {
            let p = b"/etc/localtime";
            path_buf[..p.len()].copy_from_slice(p);
            path_len = p.len();
            true
        }
        Some(b"UTC" | b"GMT" | b"UTC0" | b"GMT0") => false,
        Some(tz) => {
            if let Some(p) = zoneinfo_path_for_tz(tz) {
                let len = p.iter().position(|&b| b == 0).unwrap_or(p.len());
                path_buf[..len].copy_from_slice(&p[..len]);
                path_len = len;
                true
            } else {
                let (west, name) = parse_tz_spec(tz);
                st.mode = 0;
                st.fixed_east = (-west) as i32;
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
    (i64::from(st.fixed_east), false, true)
}

fn zone_cstr(is_dst: bool) -> *const c_char {
    let st = TZ_STATE.lock();
    if is_dst {
        st.dst_abbr.as_ptr().cast()
    } else {
        st.std_abbr.as_ptr().cast()
    }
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
    (west as c_long, b"UTC\0")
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
    // SAFETY: `filename` is NUL-terminated and `ts_ptr` is 0 or 2 valid `timespec`s.
    let raw = unsafe {
        syscall4(
            nr::UTIMENSAT,
            AT_FDCWD as usize,
            filename as usize,
            ts_ptr,
            0,
        )
    };
    crate::ret_c_int(raw)
}

// ---------------------------------------------------------------------------
// POSIX per-process timers (`timer_create`, `timer_settime`, ...)
// ---------------------------------------------------------------------------

const SIGTIMER: c_int = 34;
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

    // Block internal `SIGTIMER` (`34`) on this helper thread before publishing `helper_tid`.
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
        if r == SIGTIMER as isize {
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
    if let Some(mut normalized) = gmtime_from_epoch(epoch.saturating_add(east)) {
        normalized.tm_gmtoff = east as c_long;
        normalized.tm_isdst = c_int::from(is_dst);
        normalized.tm_zone = zone_cstr(is_dst);
        // SAFETY: write normalized local fields back.
        unsafe { *tm_ptr = normalized };
    }
    epoch
}

/// Formats `tm` as `"Www Mmm dd hh:mm:ss yyyy\n"`.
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
    // SAFETY: `tm_ptr` is valid; format string is exact POSIX `%a %b %e %H:%M:%S %Y\n`.
    let n = unsafe { strftime(buf, 32, c"%a %b %e %H:%M:%S %Y\n".as_ptr(), tm_ptr) };
    if n == 0 {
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
    strftime_slice(dst, fmt, &t)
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
    _locale: locale_t,
) -> size_t {
    // SAFETY: POSIX "C"/"C.UTF-8" shares identical `%a`/`%b`/date formats.
    unsafe { strftime(s, max, format, tm_ptr) }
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
    let Some(consumed) = strptime_slice(input, fmt, t) else {
        return null_mut();
    };
    // SAFETY: `consumed <= input.len()`, so offset stays inside the C string `s`.
    unsafe { s.add(consumed) }.cast_mut()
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
        if let Some(consumed) = strptime_slice(input, line, &mut cand)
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
}
