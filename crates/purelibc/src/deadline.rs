//! Absolute deadline helpers used by resolver / inet timeouts (`__deadline_*`).

use core::ffi::c_int;

use crate::time::{CLOCK_MONOTONIC, CLOCK_REALTIME, clock_gettime};
use crate::types::{c_long, time_t, timespec, timeval};

/// Cached current time (`struct deadline_current_time`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DeadlineCurrentTime {
    /// Monotonic (or realtime fallback) timestamp.
    pub current: timespec,
}

/// Absolute deadline (`struct deadline`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Deadline {
    /// Absolute expiration; `tv_nsec < 0` means infinite.
    pub absolute: timespec,
}

impl Deadline {
    const fn infinite() -> Self {
        Self {
            absolute: timespec {
                tv_sec: -1,
                tv_nsec: -1,
            },
        }
    }

    const fn is_infinite(self) -> bool {
        self.absolute.tv_nsec < 0
    }
}

/// Read the current time for deadline math (`__deadline_current_time`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __deadline_current_time() -> DeadlineCurrentTime {
    let mut ts = timespec::default();
    // SAFETY: `ts` is a live stack timespec.
    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        // SAFETY: realtime fallback into the same stack slot.
        let _ = unsafe { clock_gettime(CLOCK_REALTIME, &mut ts) };
    }
    DeadlineCurrentTime { current: ts }
}

/// Build an absolute deadline from a relative timeval (`__deadline_from_timeval`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __deadline_from_timeval(current: DeadlineCurrentTime, tv: timeval) -> Deadline {
    let mut sec = current.current.tv_sec as u128;
    sec = sec.wrapping_add(tv.tv_sec as u128);
    if sec < tv.tv_sec as u128 {
        return Deadline::infinite();
    }

    let mut nsec = current.current.tv_nsec as i128 + (tv.tv_usec as i128) * 1000;
    if nsec >= 1_000_000_000 {
        nsec -= 1_000_000_000;
        let next = sec.wrapping_add(1);
        if next < sec {
            return Deadline::infinite();
        }
        sec = next;
    }
    if sec > time_t::MAX as u128 {
        return Deadline::infinite();
    }
    Deadline {
        absolute: timespec {
            tv_sec: sec as time_t,
            tv_nsec: nsec as c_long,
        },
    }
}

/// Milliseconds until `deadline` for `poll` (`__deadline_to_ms`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __deadline_to_ms(current: DeadlineCurrentTime, deadline: Deadline) -> c_int {
    if deadline.is_infinite() {
        return c_int::MAX;
    }
    if current.current.tv_sec > deadline.absolute.tv_sec
        || (current.current.tv_sec == deadline.absolute.tv_sec
            && current.current.tv_nsec >= deadline.absolute.tv_nsec)
    {
        return 0;
    }
    let mut sec = deadline.absolute.tv_sec - current.current.tv_sec;
    if sec >= c_int::MAX as time_t {
        return c_int::MAX;
    }
    let mut nsec = deadline.absolute.tv_nsec - current.current.tv_nsec;
    if nsec < 0 {
        sec -= 1;
        nsec += 1_000_000_000;
    }
    nsec += 999_999;
    if nsec > 1_000_000_000 {
        sec += 1;
        nsec -= 1_000_000_000;
    }
    let mut msec = (nsec / 1_000_000) as u128;
    if sec > (c_int::MAX as time_t) / 1000 {
        return c_int::MAX;
    }
    msec += (sec as u128) * 1000;
    if msec > c_int::MAX as u128 {
        c_int::MAX
    } else {
        msec as c_int
    }
}
