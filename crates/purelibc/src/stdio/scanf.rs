//! Formatted input (`scanf`, `fscanf`, `sscanf`, and `v*` counterparts), delegating
//! core parsing to [`purelibc_core::scanf`].

use core::ffi::{VaList, c_char, c_int, c_long, c_longlong, c_short};

use purelibc_arch::ldbl::store_long_double;
use purelibc_core::ldbl::LongDouble;
use purelibc_core::math::RoundMode;
use purelibc_core::scanf::{
    LocaleDigits, ScanLen, ScanOut, ScanSource, scanf_core_c23, scanf_core_limited,
};

use crate::errno::{EPERM, set_errno};
use crate::ffi::cstr;
use crate::stdio::printf::format_has_percent_n;
use crate::stdio::{EOF, FILE, fgetc_unlocked_inner, stdin};

pub(crate) struct StrScan<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
    /// Input is wide text transcoded to UTF-8 (`swscanf`).
    pub(crate) wide: bool,
}

impl ScanSource for StrScan<'_> {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn locale_digits(&self) -> LocaleDigits {
        crate::locale::active().scan_digits(self.wide)
    }

    fn round_mode(&self) -> RoundMode {
        purelibc_arch::fenv::current_round_mode()
    }

    fn peek(&mut self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn push_back(&mut self, _b: u8) {
        if self.pos > 0 {
            self.pos -= 1;
        }
    }

    fn consumed(&self) -> usize {
        self.pos
    }
}

pub(crate) struct FileScan<'a> {
    pub(crate) file: &'a mut FILE,
    pub(crate) count: usize,
    /// Push-back queue (index 0 = next byte to read); sized for float/`inf`/`nan` rewind.
    pub(crate) look_buf: [u8; 64],
    pub(crate) look_len: usize,
    /// The stream is wide-oriented and read as UTF-8 (`fwscanf`).
    pub(crate) wide: bool,
}

impl ScanSource for FileScan<'_> {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn locale_digits(&self) -> LocaleDigits {
        crate::locale::active().scan_digits(self.wide)
    }

    fn round_mode(&self) -> RoundMode {
        purelibc_arch::fenv::current_round_mode()
    }

    fn peek(&mut self) -> Option<u8> {
        if self.look_len > 0 {
            return Some(self.look_buf[0]);
        }
        // SAFETY: `self.file` is locked by caller.
        let c = unsafe { fgetc_unlocked_inner(self.file) };
        if c == EOF {
            None
        } else {
            self.look_buf[0] = c as u8;
            self.look_len = 1;
            Some(self.look_buf[0])
        }
    }

    fn next(&mut self) -> Option<u8> {
        let b = if self.look_len > 0 {
            let b = self.look_buf[0];
            self.look_len -= 1;
            if self.look_len > 0 {
                self.look_buf.copy_within(1..self.look_len + 1, 0);
            }
            b
        } else {
            // SAFETY: `self.file` is locked by caller.
            let c = unsafe { fgetc_unlocked_inner(self.file) };
            if c == EOF {
                return None;
            }
            c as u8
        };
        self.count += 1;
        Some(b)
    }

    fn push_back(&mut self, b: u8) {
        // Multi-byte unget: insert at front (next to read).
        if self.look_len < self.look_buf.len() {
            if self.look_len > 0 {
                self.look_buf.copy_within(0..self.look_len, 1);
            }
            self.look_buf[0] = b;
            self.look_len += 1;
            self.count = self.count.saturating_sub(1);
        }
    }

    fn consumed(&self) -> usize {
        self.count
    }
}

pub(crate) struct VaScanOut<'v> {
    pub(crate) ap: VaList<'v>,
    pub(crate) cur_buf: *mut u8,
    /// Non-zero if a format error (EINVAL) was signaled during scanning.
    pub(crate) einval_code: c_int,
}

impl ScanOut for VaScanOut<'_> {
    fn assign_int(&mut self, len: ScanLen, val: u64) {
        // SAFETY: caller supplies pointer matching length modifier.
        unsafe {
            match len {
                ScanLen::Hh => {
                    let p = self.ap.next_arg::<*mut u8>();
                    if !p.is_null() {
                        *p = val as u8;
                    }
                }
                ScanLen::H => {
                    let p = self.ap.next_arg::<*mut c_short>();
                    if !p.is_null() {
                        *p = val as c_short;
                    }
                }
                ScanLen::None => {
                    let p = self.ap.next_arg::<*mut c_int>();
                    if !p.is_null() {
                        *p = val as c_int;
                    }
                }
                ScanLen::L => {
                    let p = self.ap.next_arg::<*mut c_long>();
                    if !p.is_null() {
                        *p = val as c_long;
                    }
                }
                ScanLen::Ll | ScanLen::J => {
                    let p = self.ap.next_arg::<*mut c_longlong>();
                    if !p.is_null() {
                        *p = val as c_longlong;
                    }
                }
                ScanLen::Z | ScanLen::T => {
                    let p = self.ap.next_arg::<*mut usize>();
                    if !p.is_null() {
                        *p = val as usize;
                    }
                }
                ScanLen::CapL => {}
            }
        }
    }

    fn assign_ptr(&mut self, val: usize) {
        // SAFETY: `%p` writes `*mut usize`.
        let p = unsafe { self.ap.next_arg::<*mut usize>() };
        if !p.is_null() {
            // SAFETY: valid pointer per caller's contract.
            unsafe { *p = val };
        }
    }

    fn assign_float(&mut self, len: ScanLen, val: f64) {
        // SAFETY: caller supplies `*mut f64` (`%lf`) or `*mut f32` (`%f`).
        unsafe {
            match len {
                ScanLen::L | ScanLen::Ll => {
                    let p = self.ap.next_arg::<*mut f64>();
                    if !p.is_null() {
                        *p = val;
                    }
                }
                _ => {
                    let p = self.ap.next_arg::<*mut f32>();
                    if !p.is_null() {
                        *p = val as f32;
                    }
                }
            }
        }
    }

    fn assign_ldbl(&mut self, val: LongDouble) {
        // SAFETY: next variadic arg is `*mut long double` for `%Lf`.
        let p = unsafe { self.ap.next_arg::<*mut u8>() };
        if !p.is_null() {
            // SAFETY: destination is a writable ABI `long double` slot.
            unsafe { store_long_double(p.cast(), val) };
        }
    }

    fn begin_bytes(&mut self, suppress: bool) {
        self.cur_buf = if suppress {
            core::ptr::null_mut()
        } else {
            // SAFETY: caller supplies `*mut c_char`.
            unsafe { self.ap.next_arg::<*mut u8>() }
        };
    }

    fn write_byte(&mut self, idx: usize, b: u8) {
        if !self.cur_buf.is_null() {
            // SAFETY: caller buffer fits scanned characters (and trailing NUL if applicable).
            unsafe { *self.cur_buf.add(idx) = b };
        }
    }

    fn finish_bytes(&mut self, nul_at: Option<usize>) {
        if let Some(pos) = nul_at
            && !self.cur_buf.is_null()
        {
            // SAFETY: caller buffer fits scanned string + trailing NUL.
            unsafe { *self.cur_buf.add(pos) = 0 };
        }
        self.cur_buf = core::ptr::null_mut();
    }

    fn signal_format_error(&mut self, errno: c_int) {
        self.einval_code = errno;
    }

    fn format_errno(&self) -> c_int {
        self.einval_code
    }
}

unsafe fn run_scanf(
    src: &mut dyn ScanSource,
    format: *const c_char,
    ap: VaList<'_>,
    c23: bool,
) -> c_int {
    // SAFETY: `format` is null or NUL-terminated per caller's contract.
    let Some(fmt) = (unsafe { cstr(format) }) else {
        return EOF;
    };
    let mut out = VaScanOut {
        ap,
        cur_buf: core::ptr::null_mut(),
        einval_code: 0,
    };
    let rc = scanf_core_c23(src, fmt, &mut out, usize::MAX, c23).unwrap_or(EOF);
    if out.einval_code != 0 {
        set_errno(out.einval_code);
    }
    rc
}

unsafe fn run_scanf_limited(
    src: &mut dyn ScanSource,
    format: *const c_char,
    ap: VaList<'_>,
    default_str_width: usize,
) -> c_int {
    // SAFETY: `format` is null or NUL-terminated per caller's contract.
    let Some(fmt) = (unsafe { cstr(format) }) else {
        return EOF;
    };
    let mut out = VaScanOut {
        ap,
        cur_buf: core::ptr::null_mut(),
        einval_code: 0,
    };
    let rc = scanf_core_limited(src, fmt, &mut out, default_str_width).unwrap_or(EOF);
    if out.einval_code != 0 {
        set_errno(out.einval_code);
    }
    rc
}

/// Fortify default: cap unbounded `%s`/`%[` at 4095 bytes (+NUL room).
const FORTIFY_SCANF_STR_MAX: usize = 4095;

/// Reads formatted input from string `s` (`vsscanf`).
///
/// # Safety
///
/// `s` and `format` must be NUL-terminated; variadic pointer arguments in `ap` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vsscanf(s: *const c_char, format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: forwarded with pre-C23 mode.
    unsafe { vsscanf_mode(s, format, ap, false) }
}

/// `vsscanf` with explicit C23 mode (`c23` enables `0b` in `%i`).
///
/// # Safety
///
/// Same as [`vsscanf`].
unsafe fn vsscanf_mode(
    s: *const c_char,
    format: *const c_char,
    ap: VaList<'_>,
    c23: bool,
) -> c_int {
    // SAFETY: `s` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(s) }) else {
        return EOF;
    };
    let mut src = StrScan {
        bytes,
        pos: 0,
        wide: false,
    };
    // SAFETY: `format` is NUL-terminated.
    unsafe { run_scanf(&mut src, format, ap, c23) }
}

/// Reads formatted input from string `s` (`sscanf`).
///
/// # Safety
///
/// See [`vsscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sscanf(s: *const c_char, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `vsscanf`.
    unsafe { vsscanf(s, format, ap) }
}

/// Reads formatted input from `stream` (`vfscanf`).
///
/// # Safety
///
/// `stream` must be an open `FILE`; `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vfscanf(
    stream: *mut FILE,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded with pre-C23 mode.
    unsafe { vfscanf_mode(stream, format, ap, false) }
}

/// `vfscanf` with explicit C23 mode.
///
/// # Safety
///
/// Same as [`vfscanf`].
unsafe fn vfscanf_mode(
    stream: *mut FILE,
    format: *const c_char,
    ap: VaList<'_>,
    c23: bool,
) -> c_int {
    if stream.is_null() || format.is_null() {
        return EOF;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        (*stream).ensure_byte_orient();
        let mut src = FileScan {
            file: &mut *stream,
            count: 0,
            look_buf: [0; 64],
            look_len: 0,
            wide: false,
        };
        let rc = run_scanf(&mut src, format, ap, c23);
        // Push remaining lookahead back so subsequent I/O sees the same bytes.
        let f = &mut *stream;
        for i in (0..src.look_len).rev() {
            f.push_unget_byte(src.look_buf[i]);
        }
        (*stream).unlock();
        rc
    }
}

/// Reads formatted input from `stream` (`fscanf`).
///
/// # Safety
///
/// See [`vfscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fscanf(stream: *mut FILE, format: *const c_char, ap: ...) -> c_int {
    // SAFETY: forwarded to `vfscanf`.
    unsafe { vfscanf(stream, format, ap) }
}

/// Reads formatted input from `stdin` (`vscanf`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vscanf(format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: `stdin` is static live stream.
    unsafe { vfscanf_mode(stdin, format, ap, false) }
}

/// Reads formatted input from `stdin` (`scanf`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn scanf(format: *const c_char, ap: ...) -> c_int {
    // SAFETY: `stdin` is static live stream.
    unsafe { vfscanf(stdin, format, ap) }
}

/// Fortify-aware `sscanf` (`__sscanf_chk`).
///
/// Purelibc convention (wired from `include/stdio.h`): the second argument is
/// the object size of `s` (`__builtin_object_size(s, 0)`), not a fortify flag
/// (unlike `__scanf_chk` / `__fscanf_chk`). `slen == usize::MAX` means unknown
/// size (treat like plain `sscanf` for the source bound, still reject `%n`).
///
/// # Safety
///
/// `s` must be readable for `slen` bytes when `slen != usize::MAX` (or
/// NUL-terminated within that); `format` NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sscanf_chk(
    s: *const c_char,
    slen: crate::types::size_t,
    format: *const c_char,
    ap: ...
) -> c_int {
    if s.is_null() || format.is_null() {
        return EOF;
    }
    // Empty known object: nothing to scan.
    if slen == 0 {
        return EOF;
    }
    // Fortify `_chk` entry points reject `%n` (matches `__printf_chk` policy).
    if format_has_percent_n(format) {
        set_errno(EPERM);
        return -1;
    }
    let unknown = slen == usize::MAX;
    // SAFETY: read at most `slen` bytes from `s` (or until NUL when unknown).
    let bytes = unsafe {
        let mut n = 0usize;
        let max = if unknown { usize::MAX } else { slen };
        while n < max && *s.add(n) != 0 {
            n += 1;
            if unknown && n >= 1 << 30 {
                break;
            }
        }
        core::slice::from_raw_parts(s.cast::<u8>(), n)
    };
    let mut src = StrScan {
        bytes,
        pos: 0,
        wide: false,
    };
    let width = if unknown {
        FORTIFY_SCANF_STR_MAX
    } else {
        FORTIFY_SCANF_STR_MAX.min(slen.saturating_sub(1).max(1))
    };
    // SAFETY: `format` NUL-terminated; `ap` destinations must be writable.
    unsafe { run_scanf_limited(&mut src, format, ap, width) }
}

/// Fortify-aware `scanf` (`__scanf_chk`).
///
/// # Safety
///
/// Same as [`scanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __scanf_chk(flag: c_int, format: *const c_char, ap: ...) -> c_int {
    if format.is_null() {
        return EOF;
    }
    if flag >= 1 && format_has_percent_n(format) {
        set_errno(EPERM);
        return -1;
    }
    let width = if flag >= 1 {
        FORTIFY_SCANF_STR_MAX
    } else {
        usize::MAX
    };
    // SAFETY: `stdin` is the live standard input stream.
    let stdin_ptr = unsafe { stdin };
    if stdin_ptr.is_null() {
        return EOF;
    }
    // SAFETY: `stdin_ptr` is non-null; `format`/`ap` contracts match `scanf`.
    unsafe {
        (*stdin_ptr).lock();
        (*stdin_ptr).ensure_byte_orient();
        let mut src = FileScan {
            file: &mut *stdin_ptr,
            count: 0,
            look_buf: [0; 64],
            look_len: 0,
            wide: false,
        };
        let rc = run_scanf_limited(&mut src, format, ap, width);
        let f = &mut *stdin_ptr;
        for i in (0..src.look_len).rev() {
            f.push_unget_byte(src.look_buf[i]);
        }
        (*stdin_ptr).unlock();
        rc
    }
}

/// Fortify-aware `fscanf` (`__fscanf_chk`).
///
/// # Safety
///
/// Same as [`fscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __fscanf_chk(
    stream: *mut FILE,
    flag: c_int,
    format: *const c_char,
    ap: ...
) -> c_int {
    if stream.is_null() || format.is_null() {
        return EOF;
    }
    if flag >= 1 && format_has_percent_n(format) {
        set_errno(EPERM);
        return -1;
    }
    let width = if flag >= 1 {
        FORTIFY_SCANF_STR_MAX
    } else {
        usize::MAX
    };
    // SAFETY: `stream` is a valid open `FILE`.
    unsafe {
        (*stream).lock();
        (*stream).ensure_byte_orient();
        let mut src = FileScan {
            file: &mut *stream,
            count: 0,
            look_buf: [0; 64],
            look_len: 0,
            wide: false,
        };
        let rc = run_scanf_limited(&mut src, format, ap, width);
        let f = &mut *stream;
        for i in (0..src.look_len).rev() {
            f.push_unget_byte(src.look_buf[i]);
        }
        (*stream).unlock();
        rc
    }
}

/// glibc C99 scanf redirect (`__isoc99_scanf`) — same semantics as [`scanf`].
///
/// # Safety
///
/// Same as [`scanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_scanf(format: *const c_char, ap: ...) -> c_int {
    // Forward `...` once into the `VaList` entry (not through another `...` shim).
    // SAFETY: same contract as `vscanf`.
    unsafe { vscanf(format, ap) }
}

/// glibc C99 `sscanf` redirect.
///
/// # Safety
///
/// Same as [`sscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_sscanf(
    s: *const c_char,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `vsscanf`.
    unsafe { vsscanf(s, format, ap) }
}

/// glibc C99 `fscanf` redirect.
///
/// # Safety
///
/// Same as [`fscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_fscanf(
    stream: *mut FILE,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `vfscanf`.
    unsafe { vfscanf(stream, format, ap) }
}

/// glibc C99 `vscanf` redirect.
///
/// # Safety
///
/// Same as [`vscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_vscanf(format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: forwarded to `vscanf`.
    unsafe { vscanf(format, ap) }
}

/// glibc C99 `vsscanf` redirect.
///
/// # Safety
///
/// Same as [`vsscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_vsscanf(
    s: *const c_char,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded to `vsscanf`.
    unsafe { vsscanf(s, format, ap) }
}

/// glibc C99 `vfscanf` redirect.
///
/// # Safety
///
/// Same as [`vfscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_vfscanf(
    stream: *mut FILE,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded to `vfscanf`.
    unsafe { vfscanf(stream, format, ap) }
}

/// glibc C23 `scanf` (`__isoc23_scanf`): `%i` also accepts the `0b` binary prefix.
///
/// # Safety
///
/// Same as [`scanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_scanf(format: *const c_char, ap: ...) -> c_int {
    // SAFETY: `stdin` is the live standard input stream; C23 mode.
    unsafe { vfscanf_mode(stdin, format, ap, true) }
}

/// glibc C23 `sscanf` (`__isoc23_sscanf`).
///
/// # Safety
///
/// Same as [`sscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_sscanf(
    s: *const c_char,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `vsscanf`; C23 mode.
    unsafe { vsscanf_mode(s, format, ap, true) }
}

/// glibc C23 `fscanf` (`__isoc23_fscanf`).
///
/// # Safety
///
/// Same as [`fscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_fscanf(
    stream: *mut FILE,
    format: *const c_char,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `vfscanf`; C23 mode.
    unsafe { vfscanf_mode(stream, format, ap, true) }
}

/// glibc C23 `vscanf` (`__isoc23_vscanf`).
///
/// # Safety
///
/// Same as [`vscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_vscanf(format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: `stdin` is static live stream; C23 mode.
    unsafe { vfscanf_mode(stdin, format, ap, true) }
}

/// glibc C23 `vsscanf` (`__isoc23_vsscanf`).
///
/// # Safety
///
/// Same as [`vsscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_vsscanf(
    s: *const c_char,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: same contract as `vsscanf`; C23 mode.
    unsafe { vsscanf_mode(s, format, ap, true) }
}

/// glibc C23 `vfscanf` (`__isoc23_vfscanf`).
///
/// # Safety
///
/// Same as [`vfscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_vfscanf(
    stream: *mut FILE,
    format: *const c_char,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: same contract as `vfscanf`; C23 mode.
    unsafe { vfscanf_mode(stream, format, ap, true) }
}

c_function_alias! {
    "__vfscanf" => vfscanf,
    "__vsscanf" => vsscanf,
    "_IO_sscanf" => sscanf,
    "_IO_vfscanf" => vfscanf,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn sscanf_handles_scansets_width_and_eof_rules() {
        let mut a = [0 as c_char; 32];
        let mut b = [0 as c_char; 32];
        let mut n: c_int = -1;
        // SAFETY: valid buffers and NUL-terminated strings.
        unsafe {
            assert_eq!(
                sscanf(
                    c"hello, world\n".as_ptr(),
                    c"%[hel]%s".as_ptr(),
                    a.as_mut_ptr(),
                    b.as_mut_ptr()
                ),
                2
            );
            assert_eq!(CStr::from_ptr(a.as_ptr()).to_str().unwrap(), "hell");
            assert_eq!(CStr::from_ptr(b.as_ptr()).to_str().unwrap(), "o,");

            assert_eq!(sscanf(c"".as_ptr(), c"a".as_ptr()), EOF);

            assert_eq!(
                sscanf(c"aa".as_ptr(), c"%s%n".as_ptr(), a.as_mut_ptr(), &raw mut n),
                1
            );
            assert_eq!(n, 2);

            let mut f = 1.0f32;
            let mut ch = b'x' as c_char;
            assert_eq!(
                sscanf(c"0".as_ptr(), c"%f%c".as_ptr(), &raw mut f, &raw mut ch),
                1
            );
            assert_eq!(f, 0.0);
            assert_eq!(ch, b'x' as c_char);
        }
    }
}
