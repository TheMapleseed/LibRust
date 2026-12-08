//! Checked `printf` family (`__*printf_chk`, glibc's `debug/*printf_chk.c`).
//!
//! `flag > 0` (`_FORTIFY_SOURCE >= 2`) selects `PRINTF_FORTIFY`: `%n` only
//! from read-only formats and no unused arguments in positional formats. The
//! string variants also verify the destination object size and abort through
//! [`super::chk_fail`] instead of overflowing it.

use core::ffi::{VaList, c_char, c_int};

use purelibc_core::printf::PrintSink;

use super::chk_fail;
use crate::stdio::printf::{
    run_printf, vasprintf_mode, vdprintf_mode, vfprintf_mode, vsnprintf_mode,
};
use crate::stdio::{FILE, stdout};
use crate::types::{size_t, wchar_t};
use crate::wchar::{vfwprintf_mode, vswprintf_mode};

/// Whether the `flag` argument of a `__*printf_chk` call requests `PRINTF_FORTIFY`.
const fn fortify(flag: c_int) -> bool {
    flag > 0
}

/// Destination of `__sprintf_chk`/`__vsprintf_chk`: the caller's object of
/// `cap` bytes; any write past it is a detected overflow.
struct ChkBufSink {
    dst: *mut u8,
    cap: usize,
    total: usize,
}

impl PrintSink for ChkBufSink {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() > self.cap - self.total {
            chk_fail();
        }
        // SAFETY: `total + bytes.len() <= cap`, inside the caller's object.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.dst.add(self.total), bytes.len());
        }
        self.total += bytes.len();
    }

    fn written(&self) -> usize {
        self.total
    }
}

/// Checked `vsprintf` (`__vsprintf_chk`): `s` is an object of `slen` bytes
/// (`usize::MAX` when unknown).
///
/// # Safety
///
/// `s` must be writable for `slen` bytes (or for the whole output when `slen`
/// is unknown); `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vsprintf_chk(
    s: *mut c_char,
    flag: c_int,
    slen: size_t,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if slen == 0 {
        chk_fail();
    }
    // SAFETY: `s` has at least one writable byte.
    unsafe { *s = 0 };
    let mut sink = ChkBufSink {
        dst: s.cast::<u8>(),
        // An unknown size (-1) saturates at the end of the address space.
        cap: slen.min(usize::MAX - s.addr()),
        total: 0,
    };
    // SAFETY: forwarded caller contract; the sink never writes past `cap`.
    let rc = unsafe { run_printf(&mut sink, format, ap, fortify(flag)) };
    if sink.total >= sink.cap {
        chk_fail();
    }
    // SAFETY: `total < cap`.
    unsafe { *s.add(sink.total) = 0 };
    rc
}

/// Checked `sprintf` (`__sprintf_chk`).
///
/// # Safety
///
/// See [`__vsprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sprintf_chk(
    s: *mut c_char,
    flag: c_int,
    slen: size_t,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { __vsprintf_chk(s, flag, slen, format, ap) }
}

/// Checked `vsnprintf` (`__vsnprintf_chk`): `maxlen` may not exceed the
/// object size `slen`.
///
/// # Safety
///
/// `s` must be writable for `maxlen` bytes; `format` must be NUL-terminated
/// and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vsnprintf_chk(
    s: *mut c_char,
    maxlen: size_t,
    flag: c_int,
    slen: size_t,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    if slen < maxlen {
        chk_fail();
    }
    // SAFETY: forwarded caller contract.
    unsafe { vsnprintf_mode(s, maxlen, format, ap, fortify(flag)) }
}

/// Checked `snprintf` (`__snprintf_chk`).
///
/// # Safety
///
/// See [`__vsnprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __snprintf_chk(
    s: *mut c_char,
    maxlen: size_t,
    flag: c_int,
    slen: size_t,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { __vsnprintf_chk(s, maxlen, flag, slen, format, ap) }
}

/// Checked `vfprintf` (`__vfprintf_chk`).
///
/// # Safety
///
/// `stream` must be an open `FILE`; `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vfprintf_chk(
    stream: *mut FILE,
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vfprintf_mode(stream, format, ap, fortify(flag)) }
}

/// Checked `fprintf` (`__fprintf_chk`).
///
/// # Safety
///
/// See [`__vfprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fprintf_chk(
    stream: *mut FILE,
    flag: c_int,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vfprintf_mode(stream, format, ap, fortify(flag)) }
}

/// Checked `vprintf` (`__vprintf_chk`).
///
/// # Safety
///
/// `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vprintf_chk(
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: `stdout` is the live standard output stream.
    unsafe { vfprintf_mode(stdout, format, ap, fortify(flag)) }
}

/// Checked `printf` (`__printf_chk`).
///
/// # Safety
///
/// See [`__vprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __printf_chk(flag: c_int, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: `stdout` is the live standard output stream.
    unsafe { vfprintf_mode(stdout, format, ap, fortify(flag)) }
}

/// Checked `vdprintf` (`__vdprintf_chk`).
///
/// # Safety
///
/// `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vdprintf_chk(
    fd: c_int,
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vdprintf_mode(fd, format, ap, fortify(flag)) }
}

/// Checked `dprintf` (`__dprintf_chk`).
///
/// # Safety
///
/// See [`__vdprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __dprintf_chk(
    fd: c_int,
    flag: c_int,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vdprintf_mode(fd, format, ap, fortify(flag)) }
}

/// Checked `vasprintf` (`__vasprintf_chk`).
///
/// # Safety
///
/// `strp` must be writable; `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vasprintf_chk(
    strp: *mut *mut c_char,
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vasprintf_mode(strp, format, ap, fortify(flag)) }
}

/// Checked `asprintf` (`__asprintf_chk`).
///
/// # Safety
///
/// See [`__vasprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __asprintf_chk(
    strp: *mut *mut c_char,
    flag: c_int,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vasprintf_mode(strp, format, ap, fortify(flag)) }
}

/// Checked `obstack_vprintf` (`__obstack_vprintf_chk`).
///
/// # Safety
///
/// `obstack` must be initialized; `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __obstack_vprintf_chk(
    obstack: *mut crate::obstack::obstack,
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { crate::obstack::vprintf_mode(obstack, format, ap, fortify(flag)) }
}

/// Checked `obstack_printf` (`__obstack_printf_chk`).
///
/// # Safety
///
/// See [`__obstack_vprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __obstack_printf_chk(
    obstack: *mut crate::obstack::obstack,
    flag: c_int,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { crate::obstack::vprintf_mode(obstack, format, ap, fortify(flag)) }
}

/// Checked `vsyslog` (`__vsyslog_chk`).
///
/// # Safety
///
/// `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vsyslog_chk(
    priority: c_int,
    flag: c_int,
    format: *const c_char,
    ap: VaList<'_>,
) {
    // SAFETY: forwarded caller contract.
    unsafe { crate::syslog::vsyslog_mode(priority, format, ap, fortify(flag)) }
}

/// Checked `syslog` (`__syslog_chk`).
///
/// # Safety
///
/// See [`__vsyslog_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __syslog_chk(
    priority: c_int,
    flag: c_int,
    format: *const c_char,
    ap: ...
) {
    // SAFETY: forwarded caller contract.
    unsafe { crate::syslog::vsyslog_mode(priority, format, ap, fortify(flag)) }
}

/// Checked `vswprintf` (`__vswprintf_chk`): `maxlen` wide characters may not
/// exceed the object size `slen` (in wide characters).
///
/// # Safety
///
/// `s` must be writable for `maxlen` wide characters; `format` must be
/// NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vswprintf_chk(
    s: *mut wchar_t,
    maxlen: size_t,
    flag: c_int,
    slen: size_t,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    if slen < maxlen {
        chk_fail();
    }
    // SAFETY: forwarded caller contract.
    unsafe { vswprintf_mode(s, maxlen, format, ap, fortify(flag)) }
}

/// Checked `swprintf` (`__swprintf_chk`).
///
/// # Safety
///
/// See [`__vswprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __swprintf_chk(
    s: *mut wchar_t,
    maxlen: size_t,
    flag: c_int,
    slen: size_t,
    format: *const wchar_t,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { __vswprintf_chk(s, maxlen, flag, slen, format, ap) }
}

/// Checked `vfwprintf` (`__vfwprintf_chk`).
///
/// # Safety
///
/// `stream` must be an open `FILE`; `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vfwprintf_chk(
    stream: *mut FILE,
    flag: c_int,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vfwprintf_mode(stream, format, ap, fortify(flag)) }
}

/// Checked `fwprintf` (`__fwprintf_chk`).
///
/// # Safety
///
/// See [`__vfwprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fwprintf_chk(
    stream: *mut FILE,
    flag: c_int,
    format: *const wchar_t,
    ap: ...
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vfwprintf_mode(stream, format, ap, fortify(flag)) }
}

/// Checked `vwprintf` (`__vwprintf_chk`).
///
/// # Safety
///
/// `format` must be NUL-terminated and match `ap`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __vwprintf_chk(
    flag: c_int,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: `stdout` is the live standard output stream.
    unsafe { vfwprintf_mode(stdout, format, ap, fortify(flag)) }
}

/// Checked `wprintf` (`__wprintf_chk`).
///
/// # Safety
///
/// See [`__vwprintf_chk`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wprintf_chk(flag: c_int, format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: `stdout` is the live standard output stream.
    unsafe { vfwprintf_mode(stdout, format, ap, fortify(flag)) }
}
