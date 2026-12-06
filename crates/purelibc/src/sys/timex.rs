//! Kernel clock adjustment (`<sys/timex.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall1, syscall2};

use crate::errno::{set_errno, EINVAL};
use crate::types::{clockid_t, timeval};

/// Kernel `struct timex` (Linux LP64 layout used by `adjtimex(2)`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct timex {
    /// Mode selector bits.
    pub modes: u32,
    /// Time offset (usec).
    pub offset: i64,
    /// Frequency offset.
    pub freq: i64,
    /// Maximum error (usec).
    pub maxerror: i64,
    /// Estimated error (usec).
    pub esterror: i64,
    /// Clock status bits.
    pub status: c_int,
    /// PLL time constant.
    pub constant: i64,
    /// Clock precision (usec, read-only).
    pub precision: i64,
    /// Clock frequency tolerance (read-only).
    pub tolerance: i64,
    /// Current time.
    pub time: timeval,
    /// Microseconds between clock ticks.
    pub tick: i64,
    /// PPS frequency.
    pub ppsfreq: i64,
    /// PPS jitter (usec).
    pub jitter: i64,
    /// Interval duration for PPS.
    pub shift: c_int,
    /// PPS stability.
    pub stabil: i64,
    /// Jitter limit exceeded count.
    pub jitcnt: i64,
    /// Calibration intervals.
    pub calcnt: i64,
    /// Calibration errors.
    pub errcnt: i64,
    /// Stability limit exceeded count.
    pub stbcnt: i64,
    /// TAI offset.
    pub tai: c_int,
    /// Kernel ABI padding.
    pub __padding: [c_int; 11],
}

/// Adjusts the system clock (`adjtimex(2)`).
///
/// # Safety
///
/// `buf` must point to a valid readable/writable `struct timex`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn adjtimex(buf: *mut timex) -> c_int {
    // SAFETY: caller provides a valid `timex` buffer.
    crate::ret_c_int(unsafe { syscall1(nr::ADJTIMEX, buf as usize) })
}

/// Adjusts a specific clock (`clock_adjtime(2)`).
///
/// # Safety
///
/// `buf` must point to a valid readable/writable `struct timex`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn clock_adjtime(clk_id: clockid_t, buf: *mut timex) -> c_int {
    // SAFETY: caller provides a valid `timex` buffer.
    crate::ret_c_int(unsafe { syscall2(nr::CLOCK_ADJTIME, clk_id as usize, buf as usize) })
}

/// `ADJ_OFFSET_SINGLESHOT` mode: apply a microsecond offset via `adjtimex(2)`.
const ADJ_OFFSET_SINGLESHOT: u32 = 0x8001;

/// Gradually adjusts the system clock by `delta` and optionally returns the remaining
/// adjustment from a previous call in `*olddelta` (`adjtime(3)`).
///
/// Uses the kernel `adjtimex(2)` offset-slew mechanism. Requires `CAP_SYS_TIME`
/// for the `delta` argument; reading `olddelta` only works without privilege.
///
/// # Safety
///
/// `delta`, if non-null, must point to a valid readable `struct timeval`.
/// `olddelta`, if non-null, must point to a valid writable `struct timeval`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn adjtime(delta: *const timeval, olddelta: *mut timeval) -> c_int {
    if delta.is_null() && olddelta.is_null() {
        return 0;
    }

    if !delta.is_null() {
        // SAFETY: `delta` is non-null and readable per caller contract.
        let tv = unsafe { &*delta };
        // Validate: tv_usec must be in [0, 999999].
        if tv.tv_usec < 0 || tv.tv_usec >= 1_000_000 {
            set_errno(EINVAL);
            return -1;
        }
        let offset_us: i64 = tv.tv_sec * 1_000_000 + tv.tv_usec;
        let mut txc = timex {
            modes: ADJ_OFFSET_SINGLESHOT,
            offset: offset_us,
            // SAFETY: `timex` is a plain-old-data struct; zero-initialising it is valid.
            ..unsafe { core::mem::zeroed() }
        };
        // SAFETY: `txc` is a valid zeroed `struct timex` with modes and offset set.
        if unsafe { adjtimex(&raw mut txc) } < 0 {
            return -1;
        }
        if !olddelta.is_null() {
            // After applying a new delta, `txc.offset` holds the remaining old adjustment.
            let rem = txc.offset;
            // SAFETY: `olddelta` is non-null and writable per caller contract.
            unsafe {
                (*olddelta).tv_sec = (rem / 1_000_000) as crate::types::time_t;
                (*olddelta).tv_usec = (rem % 1_000_000) as core::ffi::c_long;
            }
        }
    } else {
        // `delta` is null; just query the current remaining adjustment.
        let mut txc = timex {
            modes: 0,
            // SAFETY: `timex` is a plain-old-data struct; zero-initialising it is valid.
            ..unsafe { core::mem::zeroed() }
        };
        // SAFETY: `txc` is a valid zeroed `struct timex`.
        if unsafe { adjtimex(&raw mut txc) } < 0 {
            return -1;
        }
        if !olddelta.is_null() {
            let rem = txc.offset;
            // SAFETY: `olddelta` is non-null and writable.
            unsafe {
                (*olddelta).tv_sec = (rem / 1_000_000) as crate::types::time_t;
                (*olddelta).tv_usec = (rem % 1_000_000) as core::ffi::c_long;
            }
        }
    }
    0
}
