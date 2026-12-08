//! ISO C11 threads (`<threads.h>`, C11 §7.26).
//!
//! As in glibc, every object is the corresponding POSIX object (`mtx_t` is a
//! `pthread_mutex_t`, `cnd_t` a `pthread_cond_t`, `tss_t` a `pthread_key_t`,
//! `once_flag` a `pthread_once_t`) and POSIX error numbers are folded into the
//! five `thrd_*` results the same way glibc's `thrd_err_map` does.

use core::ffi::{c_int, c_uint, c_ulong, c_void};
use core::mem::size_of;
use core::ptr::null_mut;

use purelibc_core::pthread::{
    PTHREAD_MUTEX_NORMAL, PTHREAD_MUTEX_RECURSIVE, pthread_cond_t, pthread_mutex_t,
    pthread_mutexattr_t, pthread_once_t,
};

use crate::errno::{EBUSY, EINTR, ENOMEM, ETIMEDOUT};
use crate::malloc::{free, malloc};
use crate::pthread::{
    pthread_cond_broadcast, pthread_cond_destroy, pthread_cond_init, pthread_cond_signal,
    pthread_cond_timedwait, pthread_cond_wait, pthread_create, pthread_detach, pthread_equal,
    pthread_exit, pthread_getspecific, pthread_join, pthread_key_create, pthread_key_delete,
    pthread_mutex_destroy, pthread_mutex_init, pthread_mutex_lock, pthread_mutex_timedlock,
    pthread_mutex_trylock, pthread_mutex_unlock, pthread_mutexattr_destroy, pthread_mutexattr_init,
    pthread_mutexattr_settype, pthread_once, pthread_self, pthread_setspecific,
};
use crate::sched::sched_yield;
use crate::time::{CLOCK_REALTIME, clock_nanosleep};
use crate::types::timespec;

/// C11 `thrd_t`.
#[allow(non_camel_case_types)]
pub type thrd_t = c_ulong;
/// C11 `tss_t`.
#[allow(non_camel_case_types)]
pub type tss_t = c_uint;
/// C11 `thrd_start_t`.
#[allow(non_camel_case_types)]
pub type thrd_start_t = Option<unsafe extern "C" fn(*mut c_void) -> c_int>;
/// C11 `tss_dtor_t`.
#[allow(non_camel_case_types)]
pub type tss_dtor_t = Option<unsafe extern "C" fn(*mut c_void)>;
/// C11 `mtx_t` (layout-identical to `pthread_mutex_t`).
#[allow(non_camel_case_types)]
pub type mtx_t = pthread_mutex_t;
/// C11 `cnd_t` (layout-identical to `pthread_cond_t`).
#[allow(non_camel_case_types)]
pub type cnd_t = pthread_cond_t;

/// C11 `once_flag`: glibc's `struct { int __data; }`.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct once_flag {
    __data: c_int,
}

const _: () = assert!(size_of::<once_flag>() == size_of::<pthread_once_t>());

/// The operation succeeded.
#[allow(non_upper_case_globals)]
pub const thrd_success: c_int = 0;
/// The resource was busy.
#[allow(non_upper_case_globals)]
pub const thrd_busy: c_int = 1;
/// The operation failed.
#[allow(non_upper_case_globals)]
pub const thrd_error: c_int = 2;
/// Memory could not be allocated.
#[allow(non_upper_case_globals)]
pub const thrd_nomem: c_int = 3;
/// The time limit passed.
#[allow(non_upper_case_globals)]
pub const thrd_timedout: c_int = 4;

/// A mutex without recursion or timeout support.
#[allow(non_upper_case_globals)]
pub const mtx_plain: c_int = 0;
/// A mutex the owner may lock again.
#[allow(non_upper_case_globals)]
pub const mtx_recursive: c_int = 1;
/// A mutex usable with `mtx_timedlock`.
#[allow(non_upper_case_globals)]
pub const mtx_timed: c_int = 2;

/// glibc's `thrd_err_map`.
const fn thrd_err_map(err: c_int) -> c_int {
    match err {
        0 => thrd_success,
        ENOMEM => thrd_nomem,
        ETIMEDOUT => thrd_timedout,
        EBUSY => thrd_busy,
        _ => thrd_error,
    }
}

/// Start routine and argument handed to [`c11_thread_start`].
#[repr(C)]
struct C11Start {
    func: unsafe extern "C" fn(*mut c_void) -> c_int,
    arg: *mut c_void,
}

/// Runs a C11 start routine and widens its `int` result to the pointer that
/// `pthread_join` reports, exactly as `thrd_exit` does.
unsafe extern "C" fn c11_thread_start(start: *mut c_void) -> *mut c_void {
    // SAFETY: `thrd_create` passes a live, exclusively owned `C11Start`
    // obtained from `malloc`; it is read once and released here.
    let C11Start { func, arg } = unsafe { start.cast::<C11Start>().read() };
    // SAFETY: the block came from `malloc` and is not used again.
    unsafe { free(start) };
    // SAFETY: `func` is the caller-supplied `thrd_start_t`.
    let result = unsafe { func(arg) };
    result as isize as *mut c_void
}

/// Creates a thread running `func(arg)`.
///
/// # Safety
///
/// `thr` must be writable and `func` must be safe to call with `arg` on
/// another thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn thrd_create(
    thr: *mut thrd_t,
    func: thrd_start_t,
    arg: *mut c_void,
) -> c_int {
    let Some(func) = func else {
        return thrd_error;
    };
    if thr.is_null() {
        return thrd_error;
    }
    let start = malloc(size_of::<C11Start>()).cast::<C11Start>();
    if start.is_null() {
        return thrd_nomem;
    }
    // SAFETY: `start` is a fresh allocation of the right size and alignment.
    unsafe { start.write(C11Start { func, arg }) };
    // SAFETY: `thr` was checked; on success the new thread owns `start`.
    let err =
        unsafe { pthread_create(thr, core::ptr::null(), Some(c11_thread_start), start.cast()) };
    if err != 0 {
        // SAFETY: the thread was not created, so `start` is still ours.
        unsafe { free(start.cast()) };
    }
    thrd_err_map(err)
}

/// Returns nonzero when `lhs` and `rhs` name the same thread.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn thrd_equal(lhs: thrd_t, rhs: thrd_t) -> c_int {
    pthread_equal(lhs, rhs)
}

/// Returns the calling thread's identifier.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn thrd_current() -> thrd_t {
    pthread_self()
}

/// Sleeps for the relative `time_point`; 0 on completion, -1 when a signal
/// interrupted the sleep (with the remainder in `remaining`), -2 on error.
///
/// # Safety
///
/// `time_point` must be readable and `remaining` null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn thrd_sleep(
    time_point: *const timespec,
    remaining: *mut timespec,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    match unsafe { clock_nanosleep(CLOCK_REALTIME, 0, time_point, remaining) } {
        0 => 0,
        EINTR => -1,
        _ => -2,
    }
}

/// Ends the calling thread with result `res`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn thrd_exit(res: c_int) -> ! {
    pthread_exit(res as isize as *mut c_void)
}

/// Detaches `thr`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn thrd_detach(thr: thrd_t) -> c_int {
    thrd_err_map(pthread_detach(thr))
}

/// Waits for `thr` and stores its `int` result in `res` when non-null.
///
/// # Safety
///
/// `res` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn thrd_join(thr: thrd_t, res: *mut c_int) -> c_int {
    let mut value: *mut c_void = null_mut();
    // SAFETY: `value` is a local out-parameter.
    let err = unsafe { pthread_join(thr, &raw mut value) };
    if err == 0 && !res.is_null() {
        // SAFETY: the caller guarantees `res` is writable.
        unsafe { res.write(value as isize as c_int) };
    }
    thrd_err_map(err)
}

/// Yields the processor.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn thrd_yield() {
    sched_yield();
}

/// Initialises `mutex` as a plain or recursive mutex (`mtx_timed` is always
/// supported).
///
/// # Safety
///
/// `mutex` must be writable storage for an `mtx_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mtx_init(mutex: *mut mtx_t, kind: c_int) -> c_int {
    let mut attr = core::mem::MaybeUninit::<pthread_mutexattr_t>::zeroed();
    let attr = attr.as_mut_ptr();
    let kind = if kind & mtx_recursive != 0 {
        PTHREAD_MUTEX_RECURSIVE
    } else {
        PTHREAD_MUTEX_NORMAL
    };
    // SAFETY: `attr` is local storage; `mutex` is valid per the contract.
    unsafe {
        pthread_mutexattr_init(attr);
        pthread_mutexattr_settype(attr, kind);
        let err = pthread_mutex_init(mutex, attr);
        pthread_mutexattr_destroy(attr);
        thrd_err_map(err)
    }
}

/// Locks `mutex`.
///
/// # Safety
///
/// `mutex` must be an initialised `mtx_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mtx_lock(mutex: *mut mtx_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_mutex_lock(mutex) })
}

/// Locks `mutex`, giving up at the absolute `CLOCK_REALTIME` time `time_point`.
///
/// # Safety
///
/// `mutex` must be an initialised `mtx_t` and `time_point` readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mtx_timedlock(mutex: *mut mtx_t, time_point: *const timespec) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_mutex_timedlock(mutex, time_point) })
}

/// Locks `mutex` if it is free.
///
/// # Safety
///
/// `mutex` must be an initialised `mtx_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mtx_trylock(mutex: *mut mtx_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_mutex_trylock(mutex) })
}

/// Unlocks `mutex`.
///
/// # Safety
///
/// `mutex` must be an initialised `mtx_t` held by the caller.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mtx_unlock(mutex: *mut mtx_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_mutex_unlock(mutex) })
}

/// Destroys `mutex`.
///
/// # Safety
///
/// `mutex` must be an initialised, unlocked `mtx_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mtx_destroy(mutex: *mut mtx_t) {
    // SAFETY: forwarded under this function's contract.
    unsafe { pthread_mutex_destroy(mutex) };
}

/// Runs `func` exactly once for `flag`.
///
/// # Safety
///
/// `flag` must be a `once_flag` initialised with `ONCE_FLAG_INIT`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn call_once(flag: *mut once_flag, func: Option<unsafe extern "C" fn()>) {
    // SAFETY: `once_flag` has the layout of `pthread_once_t` (checked above).
    unsafe { pthread_once(flag.cast::<pthread_once_t>(), func) };
}

/// Initialises `cond`.
///
/// # Safety
///
/// `cond` must be writable storage for a `cnd_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cnd_init(cond: *mut cnd_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_cond_init(cond, core::ptr::null()) })
}

/// Wakes one waiter on `cond`.
///
/// # Safety
///
/// `cond` must be an initialised `cnd_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cnd_signal(cond: *mut cnd_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_cond_signal(cond) })
}

/// Wakes every waiter on `cond`.
///
/// # Safety
///
/// `cond` must be an initialised `cnd_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cnd_broadcast(cond: *mut cnd_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_cond_broadcast(cond) })
}

/// Waits on `cond`, releasing `mutex` while blocked.
///
/// # Safety
///
/// `cond` and `mutex` must be initialised and `mutex` held by the caller.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cnd_wait(cond: *mut cnd_t, mutex: *mut mtx_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_cond_wait(cond, mutex) })
}

/// Waits on `cond` until the absolute `CLOCK_REALTIME` time `time_point`.
///
/// # Safety
///
/// As for [`cnd_wait`]; `time_point` must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cnd_timedwait(
    cond: *mut cnd_t,
    mutex: *mut mtx_t,
    time_point: *const timespec,
) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_cond_timedwait(cond, mutex, time_point) })
}

/// Destroys `cond`.
///
/// # Safety
///
/// `cond` must be an initialised `cnd_t` with no waiters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn cnd_destroy(cond: *mut cnd_t) {
    // SAFETY: forwarded under this function's contract.
    unsafe { pthread_cond_destroy(cond) };
}

/// Creates a thread-specific storage key with optional destructor.
///
/// # Safety
///
/// `key` must be writable; `destructor` must be safe to call at thread exit.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn tss_create(key: *mut tss_t, destructor: tss_dtor_t) -> c_int {
    // SAFETY: forwarded under this function's contract.
    thrd_err_map(unsafe { pthread_key_create(key, destructor) })
}

/// Returns the calling thread's value for `key`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tss_get(key: tss_t) -> *mut c_void {
    pthread_getspecific(key)
}

/// Sets the calling thread's value for `key`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tss_set(key: tss_t, value: *mut c_void) -> c_int {
    thrd_err_map(pthread_setspecific(key, value))
}

/// Deletes `key`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn tss_delete(key: tss_t) {
    pthread_key_delete(key);
}
