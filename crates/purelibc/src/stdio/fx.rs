//! Narrow text to a stream of either orientation, as glibc's `__fxprintf` /
//! `__vfxprintf` write diagnostics (`error`, `err`, `perror`, `psignal`).
//!
//! On a wide-oriented stream the multibyte text is converted with the current
//! locale's `mbrtowc` and written as wide characters, as glibc converts the
//! format to wide and prints with `vfwprintf`; otherwise it is written as
//! bytes. Neither path changes the stream's orientation.

use core::ffi::{VaList, c_char, c_int};

use crate::malloc::free;
use crate::stdio::printf::{vasprintf, vfprintf};
use crate::stdio::{FILE, fwrite};
use crate::types::{mbstate_t, wchar_t};
use crate::wchar::{fputwc, fwide, mbrtowc};

const WEOF: u32 = u32::MAX;

/// Writes the multibyte text `bytes` to the wide-oriented `stream`.
///
/// # Safety
///
/// `stream` must be an open `FILE`.
unsafe fn put_wide(stream: *mut FILE, bytes: &[u8]) -> c_int {
    let mut state = mbstate_t::default();
    let mut rest = bytes;
    while !rest.is_empty() {
        let mut wc: wchar_t = 0;
        // SAFETY: `rest` is readable for `rest.len()` bytes.
        let n = unsafe {
            mbrtowc(
                &raw mut wc,
                rest.as_ptr().cast::<c_char>(),
                rest.len(),
                &raw mut state,
            )
        };
        // `(size_t) -1` (invalid) and `(size_t) -2` (incomplete) end the text.
        let used = match n {
            0 => 1,
            n if n >= usize::MAX - 1 => return -1,
            n => n.min(rest.len()),
        };
        // SAFETY: caller guarantees `stream`.
        if unsafe { fputwc(wc, stream) } == WEOF {
            return -1;
        }
        rest = &rest[used..];
    }
    0
}

/// Writes `text` (no NUL) to `stream` (`__fxprintf (stream, "%s", text)`).
///
/// # Safety
///
/// `stream` must be an open `FILE`.
pub(crate) unsafe fn fx_puts(stream: *mut FILE, text: &[u8]) -> c_int {
    // SAFETY: caller guarantees `stream`.
    if unsafe { fwide(stream, 0) } > 0 {
        // SAFETY: forwarded.
        return unsafe { put_wide(stream, text) };
    }
    if text.is_empty() {
        return 0;
    }
    // SAFETY: `text` is readable; caller guarantees `stream`.
    let n = unsafe { fwrite(text.as_ptr().cast(), 1, text.len(), stream) };
    if n == text.len() { 0 } else { -1 }
}

/// `vfprintf (stream, format, ap)` for a stream of either orientation
/// (`__vfxprintf`).
///
/// # Safety
///
/// `stream` must be an open `FILE`; `format`/`ap` must form a valid `printf`
/// call.
pub(crate) unsafe fn vfx_printf(stream: *mut FILE, format: *const c_char, ap: VaList<'_>) -> c_int {
    // SAFETY: caller guarantees `stream`.
    if unsafe { fwide(stream, 0) } <= 0 {
        // SAFETY: caller contract.
        return unsafe { vfprintf(stream, format, ap) };
    }
    let mut text: *mut c_char = core::ptr::null_mut();
    // SAFETY: caller contract; `text` receives a heap string.
    let n = unsafe { vasprintf(&raw mut text, format, ap) };
    if n < 0 || text.is_null() {
        return -1;
    }
    // SAFETY: `vasprintf` produced `n` bytes at `text`.
    let bytes = unsafe { core::slice::from_raw_parts(text.cast::<u8>(), n as usize) };
    // SAFETY: caller guarantees `stream`.
    let rc = unsafe { put_wide(stream, bytes) };
    // SAFETY: `text` came from `vasprintf`.
    unsafe { free(text.cast()) };
    if rc < 0 { rc } else { n }
}
