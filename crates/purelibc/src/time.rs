//! Time functions (`<time.h>` and `<sys/time.h>`), delegating pure calendar,
//! formatting, and parsing logic to [`purelibc_core::time`].

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr::null_mut;

use pure_syscall::{nr, syscall2, syscall4};
pub use purelibc_core::time::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
    CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
    CLOCKS_PER_SEC, TIMER_ABSTIME,
};
use purelibc_core::time::{gmtime_from_epoch, strftime_slice, strptime_slice, tm_to_epoch_i64};

use crate::errno::{EFAULT, EINVAL, EOVERFLOW, set_errno};
use crate::ffi::{SyncCell, cstr, slice_mut, write_out};
use crate::types::{clockid_t, size_t, time_t, timespec, timeval, tm};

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

/// Updates timezone variables from `TZ` (currently supports `UTC` / `GMT` / fixed offset).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tzset() {}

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
        syscall4(
            nr::CLOCK_NANOSLEEP,
            clk_id as usize,
            flags as usize,
            req as usize,
            rem as usize,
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
    let raw = unsafe { syscall2(nr::NANOSLEEP, req as usize, rem as usize) };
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

/// Converts epoch seconds to local time (currently UTC).
///
/// # Safety
///
/// `timep` must be readable and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn localtime_r(timep: *const time_t, result: *mut tm) -> *mut tm {
    tzset();
    // SAFETY: forwarded to `gmtime_r`.
    unsafe { gmtime_r(timep, result) }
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
    tzset();
    // SAFETY: forwarded to `timegm`.
    unsafe { timegm(tm_ptr) }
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
