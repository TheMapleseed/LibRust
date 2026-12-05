//! Formatted input (`scanf`, `fscanf`, `sscanf`, and `v*` counterparts), delegating
//! core parsing to [`purelibc_core::scanf`].

use core::ffi::{VaList, c_char, c_int, c_long, c_longlong, c_short};

use purelibc_core::scanf::{ScanLen, ScanOut, ScanSource, scanf_core, scanf_core_limited};

use crate::ffi::cstr;
use crate::stdio::{EOF, FILE, fgetc_unlocked_inner, stdin};

pub(crate) struct StrScan<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}

impl ScanSource for StrScan<'_> {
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
    pub(crate) lookahead: Option<u8>,
}

impl ScanSource for FileScan<'_> {
    fn peek(&mut self) -> Option<u8> {
        if let Some(b) = self.lookahead {
            return Some(b);
        }
        // SAFETY: `self.file` is locked by caller.
        let c = unsafe { fgetc_unlocked_inner(self.file) };
        if c == EOF {
            None
        } else {
            self.lookahead = Some(c as u8);
            self.lookahead
        }
    }

    fn next(&mut self) -> Option<u8> {
        let b = if let Some(b) = self.lookahead.take() {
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
        if self.lookahead.is_none() {
            self.lookahead = Some(b);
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
                ScanLen::L | ScanLen::Ll | ScanLen::CapL => {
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
}

unsafe fn run_scanf(src: &mut dyn ScanSource, format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: `format` is null or NUL-terminated per caller's contract.
    let Some(fmt) = (unsafe { cstr(format) }) else {
        return EOF;
    };
    let mut out = VaScanOut {
        ap,
        cur_buf: core::ptr::null_mut(),
    };
    scanf_core(src, fmt, &mut out).unwrap_or(EOF)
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
    };
    scanf_core_limited(src, fmt, &mut out, default_str_width).unwrap_or(EOF)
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
    // SAFETY: `s` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(s) }) else {
        return EOF;
    };
    let mut src = StrScan { bytes, pos: 0 };
    // SAFETY: `format` is NUL-terminated.
    unsafe { run_scanf(&mut src, format, ap) }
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
            lookahead: None,
        };
        let rc = run_scanf(&mut src, format, ap);
        if let Some(b) = src.lookahead {
            let f = &mut *stream;
            if usize::from(f.unget_len) < 8 {
                f.unget[usize::from(f.unget_len)] = b;
                f.unget_len += 1;
                f.last_op = 1;
            }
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
    unsafe { vfscanf(stdin, format, ap) }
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

/// Fortify-aware `sscanf` (`__sscanf_chk`): bounds the source to `slen` and caps
/// unbounded `%s`/`%[` conversions (glibc FORTIFY-style).
///
/// # Safety
///
/// `s` must be readable for `slen` bytes (or NUL-terminated within that); `format` NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __sscanf_chk(
    s: *const c_char,
    slen: crate::types::size_t,
    format: *const c_char,
    ap: ...
) -> c_int {
    if s.is_null() || format.is_null() || slen == 0 {
        return EOF;
    }
    // SAFETY: read at most `slen` bytes from `s`.
    let bytes = unsafe {
        let mut n = 0usize;
        while n < slen && *s.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(s.cast::<u8>(), n)
    };
    let mut src = StrScan { bytes, pos: 0 };
    let width = FORTIFY_SCANF_STR_MAX.min(slen.saturating_sub(1).max(1));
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
    let width = if flag >= 1 {
        FORTIFY_SCANF_STR_MAX
    } else {
        usize::MAX
    };
    // SAFETY: `stdin` is the live standard input stream.
    let stdin_ptr = unsafe { stdin };
    if stdin_ptr.is_null() || format.is_null() {
        return EOF;
    }
    // SAFETY: `stdin_ptr` is non-null; `format`/`ap` contracts match `scanf`.
    unsafe {
        (*stdin_ptr).lock();
        (*stdin_ptr).ensure_byte_orient();
        let mut src = FileScan {
            file: &mut *stdin_ptr,
            count: 0,
            lookahead: None,
        };
        let rc = run_scanf_limited(&mut src, format, ap, width);
        if let Some(b) = src.lookahead {
            let f = &mut *stdin_ptr;
            if usize::from(f.unget_len) < 8 {
                f.unget[usize::from(f.unget_len)] = b;
                f.unget_len += 1;
                f.last_op = 1;
            }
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
    let width = if flag >= 1 {
        FORTIFY_SCANF_STR_MAX
    } else {
        usize::MAX
    };
    if stream.is_null() || format.is_null() {
        return EOF;
    }
    // SAFETY: `stream` is a valid open `FILE`.
    unsafe {
        (*stream).lock();
        (*stream).ensure_byte_orient();
        let mut src = FileScan {
            file: &mut *stream,
            count: 0,
            lookahead: None,
        };
        let rc = run_scanf_limited(&mut src, format, ap, width);
        if let Some(b) = src.lookahead {
            let f = &mut *stream;
            if usize::from(f.unget_len) < 8 {
                f.unget[usize::from(f.unget_len)] = b;
                f.unget_len += 1;
                f.last_op = 1;
            }
        }
        (*stream).unlock();
        rc
    }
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
