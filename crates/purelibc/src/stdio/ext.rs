//! `<stdio_ext.h>`: glibc introspection and purge helpers for `FILE` streams.
//!
//! Every query reads state the stream already records (`flags`, `last_op`,
//! `buf_mode`, buffer positions), so the answers match the stream model
//! exactly rather than being fixed constants.

use core::ffi::c_int;

use purelibc_core::fcntl::{F_READ, F_WRITE};

use super::{_IOLBF, _IONBF, FILE, fflush};

/// Locking mode queried or requested through `__fsetlocking` (glibc `FSETLOCKING_QUERY`).
pub const FSETLOCKING_QUERY: c_int = 0;
/// Stream takes its own locks (glibc `FSETLOCKING_INTERNAL`).
pub const FSETLOCKING_INTERNAL: c_int = 1;
/// Caller takes the locks (glibc `FSETLOCKING_BYCALLER`).
pub const FSETLOCKING_BYCALLER: c_int = 2;

/// Last operation recorded on a stream: a read.
const LAST_OP_READ: u8 = 1;
/// Last operation recorded on a stream: a write.
const LAST_OP_WRITE: u8 = 2;

/// Sets or queries the locking mode of `fp` (`__fsetlocking`).
///
/// Every stream in this implementation takes its own lock on each operation, so
/// the mode is always `FSETLOCKING_INTERNAL`. A request for `FSETLOCKING_BYCALLER`
/// is not honoured because internal locking is strictly stronger and remains
/// correct for callers that already hold the stream lock.
///
/// # Safety
///
/// `fp` must be null or a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fsetlocking(_fp: *mut FILE, _ty: c_int) -> c_int {
    FSETLOCKING_INTERNAL
}

/// Returns the size of the buffer used by `fp` (`__fbufsize`).
///
/// Unbuffered streams report 1, matching glibc's one-byte buffer.
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fbufsize(fp: *mut FILE) -> usize {
    if fp.is_null() {
        return 0;
    }
    // SAFETY: `fp` is a valid stream per caller contract.
    unsafe {
        if (*fp).buf_mode == _IONBF {
            1
        } else {
            (*fp).buf_cap
        }
    }
}

/// Returns the number of bytes written to `fp` but not yet flushed (`__fpending`).
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fpending(fp: *mut FILE) -> usize {
    if fp.is_null() {
        return 0;
    }
    // SAFETY: `fp` is a valid stream; the lock takes back bytes written by
    // inline `putc_unlocked` before `wpos` is read.
    unsafe {
        (*fp).lock();
        let n = if (*fp).last_op == LAST_OP_WRITE {
            (*fp).wpos
        } else {
            0
        };
        (*fp).unlock();
        n
    }
}

/// Returns non-zero when `fp` is line buffered (`__flbf`).
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __flbf(fp: *mut FILE) -> c_int {
    if fp.is_null() {
        return 0;
    }
    // SAFETY: `fp` is a valid stream per caller contract.
    c_int::from(unsafe { (*fp).buf_mode } == _IOLBF)
}

/// Returns non-zero when `fp` is readable (opened for reading) (`__freadable`).
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __freadable(fp: *mut FILE) -> c_int {
    if fp.is_null() {
        return 0;
    }
    // SAFETY: `fp` is a valid stream per caller contract.
    c_int::from(unsafe { (*fp).flags } & F_READ != 0)
}

/// Returns non-zero when `fp` is writable (opened for writing) (`__fwritable`).
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fwritable(fp: *mut FILE) -> c_int {
    if fp.is_null() {
        return 0;
    }
    // SAFETY: `fp` is a valid stream per caller contract.
    c_int::from(unsafe { (*fp).flags } & F_WRITE != 0)
}

/// Returns non-zero when `fp` is in reading mode (`__freading`).
///
/// A read-only stream is always in reading mode; a read-write stream is in reading
/// mode when its most recent operation was a read.
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __freading(fp: *mut FILE) -> c_int {
    if fp.is_null() {
        return 0;
    }
    // SAFETY: `fp` is a valid stream per caller contract.
    unsafe {
        let readable = (*fp).flags & F_READ != 0;
        let writable = (*fp).flags & F_WRITE != 0;
        c_int::from(readable && (!writable || (*fp).last_op == LAST_OP_READ))
    }
}

/// Returns non-zero when `fp` is in writing mode (`__fwriting`).
///
/// A write-only stream is always in writing mode; a read-write stream is in writing
/// mode when its most recent operation was a write.
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fwriting(fp: *mut FILE) -> c_int {
    if fp.is_null() {
        return 0;
    }
    // SAFETY: `fp` is a valid stream per caller contract.
    unsafe {
        let readable = (*fp).flags & F_READ != 0;
        let writable = (*fp).flags & F_WRITE != 0;
        c_int::from(writable && (!readable || (*fp).last_op == LAST_OP_WRITE))
    }
}

/// Discards buffered data on `fp` without writing or reading it (`__fpurge`).
///
/// Pending output is dropped and buffered input (including pushed-back characters)
/// is forgotten. The file offset is not moved back.
///
/// # Safety
///
/// `fp` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fpurge(fp: *mut FILE) {
    if fp.is_null() {
        return;
    }
    // SAFETY: `fp` is a valid stream; the lock serialises against other stdio calls.
    unsafe {
        (*fp).lock();
        (*fp).rpos = 0;
        (*fp).rlen = 0;
        (*fp).unget_len = 0;
        (*fp).wpos = 0;
        (*fp).unlock();
    }
}

/// Flushes every line-buffered output stream (`_flushlbf`).
///
/// This flushes all registered output streams. Fully buffered streams therefore
/// also reach the descriptor earlier than strictly required; no data is lost or
/// reordered by that.
///
/// # Safety
///
/// Must be called with no caller-held stream locks that the flush would need.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn _flushlbf() {
    // SAFETY: `fflush(NULL)` flushes every registered output stream, taking each
    // stream's lock itself, so no stream locks are held here.
    let _ = unsafe { fflush(core::ptr::null_mut()) };
}
