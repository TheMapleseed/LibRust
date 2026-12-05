//! POSIX message queues (`<mqueue.h>`).

use core::ffi::{CStr, c_char, c_int, c_long, c_uint, c_void};
use core::ptr::{null, null_mut};

use pure_syscall::{nr, syscall1, syscall3, syscall4};

use crate::errno::{EINVAL, set_errno};
use crate::fcntl::O_CREAT;
use crate::pthread::syscall_cp;
use crate::types::{mode_t, sigevent, size_t, ssize_t, timespec};
use crate::unistd::close;

/// POSIX message queue descriptor.
#[allow(non_camel_case_types)]
pub type mqd_t = c_int;

/// Message queue attributes (`struct mq_attr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct mq_attr {
    /// Message queue flags (`0` or `O_NONBLOCK`).
    pub mq_flags: c_long,
    /// Maximum number of messages.
    pub mq_maxmsg: c_long,
    /// Maximum message size in bytes.
    pub mq_msgsize: c_long,
    /// Current number of messages queued.
    pub mq_curmsgs: c_long,
    /// Reserved padding.
    pub __pad: [c_long; 4],
}

fn strip_leading_slash(name: *const c_char) -> Result<*const c_char, c_int> {
    if name.is_null() {
        return Err(EINVAL);
    }
    // SAFETY: `name` is NUL-terminated per C caller contract.
    let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    if let Some(rest) = bytes.strip_prefix(b"/") {
        if rest.is_empty() {
            return Err(EINVAL);
        }
        // SAFETY: `name` has at least one non-NUL byte before NUL.
        Ok(unsafe { name.add(1) })
    } else {
        Ok(name)
    }
}

/// Opens or creates a POSIX message queue (`mq_open(2)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string; if `O_CREAT` is in `oflag`, `mode` and `attr` must be supplied.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_open(name: *const c_char, oflag: c_int, mut ap: ...) -> mqd_t {
    let kname = match strip_leading_slash(name) {
        Ok(p) => p,
        Err(e) => {
            set_errno(e);
            return -1;
        }
    };
    let (mode, attr): (mode_t, *const mq_attr) = if oflag & O_CREAT != 0 {
        // SAFETY: `O_CREAT` requires `mode_t` and `const mq_attr *` arguments.
        let m = unsafe { ap.next_arg::<mode_t>() };
        // SAFETY: see above.
        let a = unsafe { ap.next_arg::<*const mq_attr>() };
        (m, a)
    } else {
        (0, null())
    };
    // SAFETY: kernel validates `kname`, `oflag`, `mode`, and `attr`.
    let raw = unsafe {
        syscall4(
            nr::MQ_OPEN,
            kname as usize,
            oflag as isize as usize,
            mode as usize,
            attr as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Closes a POSIX message queue descriptor (`mq_close(3)`).
///
/// # Safety
///
/// `mqdes` must not be concurrently owned or closed by another caller.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_close(mqdes: mqd_t) -> c_int {
    // SAFETY: forwarded to `unistd::close` under caller contract.
    unsafe { close(mqdes) }
}

/// Removes a named POSIX message queue (`mq_unlink(2)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_unlink(name: *const c_char) -> c_int {
    let kname = match strip_leading_slash(name) {
        Ok(p) => p,
        Err(e) => {
            set_errno(e);
            return -1;
        }
    };
    // SAFETY: kernel validates `kname`.
    let raw = unsafe { syscall1(nr::MQ_UNLINK, kname as usize) };
    crate::ret_c_int(raw)
}

/// Retrieves message queue attributes (`mq_getattr(3)`).
///
/// # Safety
///
/// `mqstat` must be valid for writes of one `mq_attr`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_getattr(mqdes: mqd_t, mqstat: *mut mq_attr) -> c_int {
    // SAFETY: passing null `newattr` queries current attributes into `mqstat`.
    unsafe { mq_setattr(mqdes, null(), mqstat) }
}

/// Sets message queue attributes (`mq_setattr(2)`).
///
/// # Safety
///
/// `mqstat` must be null or readable; `omqstat` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_setattr(
    mqdes: mqd_t,
    mqstat: *const mq_attr,
    omqstat: *mut mq_attr,
) -> c_int {
    // SAFETY: kernel validates `mqstat` and `omqstat`.
    let raw = unsafe {
        syscall3(
            nr::MQ_GETSETATTR,
            mqdes as isize as usize,
            mqstat as usize,
            omqstat as usize,
        )
    };
    crate::ret_c_int(raw)
}

/// Registers or clears asynchronous notification on a message queue (`mq_notify(2)`).
///
/// # Safety
///
/// `notification` must be null or valid for reads of one `sigevent`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_notify(mqdes: mqd_t, notification: *const sigevent) -> c_int {
    // SAFETY: kernel validates `notification`.
    let raw = unsafe { syscall2_notify(mqdes, notification) };
    crate::ret_c_int(raw)
}

#[inline]
unsafe fn syscall2_notify(mqdes: mqd_t, notification: *const sigevent) -> isize {
    // SAFETY: caller ensures `notification` validity.
    unsafe {
        pure_syscall::syscall2(
            nr::MQ_NOTIFY,
            mqdes as isize as usize,
            notification as usize,
        )
    }
}

/// Sends a message with an absolute timeout (`mq_timedsend(2)`).
///
/// # Safety
///
/// `msg_ptr` must be readable for `msg_len` bytes; `abs_timeout` must be null or readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_timedsend(
    mqdes: mqd_t,
    msg_ptr: *const c_char,
    msg_len: size_t,
    msg_prio: c_uint,
    abs_timeout: *const timespec,
) -> c_int {
    // SAFETY: kernel validates buffers and timeout; syscall is a cancellation point.
    let raw = unsafe {
        syscall_cp(
            nr::MQ_TIMEDSEND,
            mqdes as isize as usize,
            msg_ptr as usize,
            msg_len,
            msg_prio as usize,
            abs_timeout as usize,
            0,
        )
    };
    crate::ret_c_int(raw)
}

/// Sends a message (`mq_send(3)`).
///
/// # Safety
///
/// `msg_ptr` must be readable for `msg_len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_send(
    mqdes: mqd_t,
    msg_ptr: *const c_char,
    msg_len: size_t,
    msg_prio: c_uint,
) -> c_int {
    // SAFETY: forwarded to `mq_timedsend` with null timeout.
    unsafe { mq_timedsend(mqdes, msg_ptr, msg_len, msg_prio, null()) }
}

/// Receives a message with an absolute timeout (`mq_timedreceive(2)`).
///
/// # Safety
///
/// `msg_ptr` must be writable for `msg_len` bytes; `msg_prio` and `abs_timeout` must be null or valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_timedreceive(
    mqdes: mqd_t,
    msg_ptr: *mut c_char,
    msg_len: size_t,
    msg_prio: *mut c_uint,
    abs_timeout: *const timespec,
) -> ssize_t {
    // SAFETY: kernel validates pointers; syscall is a cancellation point.
    let raw = unsafe {
        syscall_cp(
            nr::MQ_TIMEDRECEIVE,
            mqdes as isize as usize,
            msg_ptr as usize,
            msg_len,
            msg_prio as usize,
            abs_timeout as usize,
            0,
        )
    };
    crate::ret_ssize(raw)
}

/// Receives a message (`mq_receive(3)`).
///
/// # Safety
///
/// `msg_ptr` must be writable for `msg_len` bytes; `msg_prio` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mq_receive(
    mqdes: mqd_t,
    msg_ptr: *mut c_char,
    msg_len: size_t,
    msg_prio: *mut c_uint,
) -> ssize_t {
    // SAFETY: forwarded to `mq_timedreceive` with null timeout.
    unsafe { mq_timedreceive(mqdes, msg_ptr, msg_len, msg_prio, null()) }
}

const _: () = {
    let _ = null_mut::<c_void>;
};
