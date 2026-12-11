//! Wide and multibyte character handling (`<wchar.h>`).

use core::ffi::{
    VaList, c_char, c_double, c_float, c_int, c_long, c_longlong, c_ulong, c_ulonglong,
};
use core::ptr::{null, null_mut};

use purelibc_alloc::{free, malloc, realloc};
use purelibc_arch::fenv::{current_round_mode, raise_conversion_flags};
#[cfg(target_arch = "x86_64")]
pub use purelibc_arch::ldbl::purelibc_wcstold_bytes;
#[cfg(target_arch = "aarch64")]
pub use purelibc_arch::ldbl::wcstold;
use purelibc_core::printf::{PrintSink, printf_core};
use purelibc_core::scanf::scanf_core_c23;
use purelibc_core::strtod::{NumFormat, parse_f32_with, parse_f64_with};
use purelibc_core::wchar::{
    MbDecode, mbrtowc_slice_codeset, mbrtowc_slice_locale, parse_wide_int, parse_wide_int_ex,
    towlower_cp, wcrtomb_flush_len, wcrtomb_slice_locale, wcrtomb_state, wcwidth_cp,
};

use crate::errno::{EILSEQ, EINVAL, ENOMEM, EOVERFLOW, ERANGE, get_errno, set_errno};
use crate::ffi::{SyncCell, cstr, write_out};
use crate::locale::{is_utf8_locale, locale_t};
use crate::stdio::printf::{Fortify, VaPrintArgs};
use crate::stdio::scanf::{FileScan, StrScan, VaScanOut};
use crate::stdio::{
    EOF, FILE, fgetc_unlocked_inner, fgetwc_wmem_unlocked, fputc_unlocked_inner,
    fputwc_wmem_unlocked, open_wmemstream_file, stdin, stdout, unget_wide_bytes_file,
};
use crate::types::{intmax_t, mbstate_t, size_t, tm, uintmax_t, wchar_t, wint_t};

pub use purelibc_core::types::WEOF;

static DEFAULT_MBRTOWC_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_MBRLEN_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_WCRTOMB_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_MBSRTOWCS_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static DEFAULT_WCSRTOMBS_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static MBTOWC_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});
static MBLEN_STATE: SyncCell<mbstate_t> = SyncCell::new(mbstate_t {
    __count: 0,
    __value: 0,
});

/// Returns non-zero if `ps` is null or represents the initial shift state (`mbsinit(3)`).
///
/// # Safety
///
/// `ps` must be null or point to a readable `mbstate_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbsinit(ps: *const mbstate_t) -> c_int {
    if ps.is_null() {
        return 1;
    }
    // SAFETY: `ps` is non-null and readable per caller contract.
    i32::from(unsafe { (*ps).__count } == 0)
}

/// Converts single-byte character `c` to wide character, or returns `WEOF` (`btowc(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn btowc(c: c_int) -> wint_t {
    if c == EOF || !(0..=0xff).contains(&c) {
        return WEOF;
    }
    let b = c as u8;
    if b < 0x80 {
        return wint_t::from(b);
    }
    // glibc: the byte must form one complete character on its own.
    let mut st = mbstate_t::default();
    match mbrtowc_slice_codeset(&mut st, &[b], crate::locale::get_locale_codeset()) {
        MbDecode::Char(1, wc) => wc,
        _ => WEOF,
    }
}

/// Converts wide character `c` to single-byte character, or returns `EOF` (`wctob(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn wctob(c: wint_t) -> c_int {
    if c < 0x80 {
        return c as c_int;
    }
    // glibc: `c` must convert, from the initial state, to exactly one byte.
    let mut st = mbstate_t::default();
    let mut out = [0u8; 8];
    match wcrtomb_state(&mut st, c, crate::locale::get_locale_codeset(), &mut out) {
        Some(1) => c_int::from(out[0]),
        _ => EOF,
    }
}

/// Decodes one multibyte sequence up to `n` bytes (`mbrtowc(3)`).
///
/// # Safety
///
/// Non-null `pwc`, `s`, and `ps` must be valid for reads/writes as required.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtowc(
    pwc: *mut wchar_t,
    s: *const c_char,
    n: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_MBRTOWC_STATE.as_ptr()
    } else {
        ps
    };
    // glibc: a null `s` converts `""` (with `n == 1`) into an internal buffer,
    // which delivers a pending character or rejects a partial one.
    let (pwc, s, n) = if s.is_null() {
        (null_mut(), c"".as_ptr(), 1)
    } else {
        (pwc, s, n)
    };
    if n == 0 {
        return usize::MAX - 1;
    }
    // SAFETY: `state_ptr` points to a valid `mbstate_t`; `s` is readable for `n`
    // bytes or up to its NUL terminator per caller contract.
    let decoded = unsafe { mbrtowc_step(&mut *state_ptr, s, n) };
    match decoded {
        MbDecode::Nul => {
            // SAFETY: `pwc` is null or writable.
            unsafe { write_out(pwc, 0) };
            0
        }
        MbDecode::Char(consumed, cp) => {
            // SAFETY: `pwc` is null or writable.
            unsafe { write_out(pwc, cp as wchar_t) };
            consumed
        }
        MbDecode::Incomplete => {
            // POSIX: incomplete sequence within `n` bytes returns `(size_t)-2`.
            usize::MAX - 1
        }
        MbDecode::Invalid => {
            set_errno(EILSEQ);
            usize::MAX
        }
    }
}

/// Decodes the next character of `s` in the active locale's charset.
///
/// Reads at most the longest sequence of the charset, never more than `n` bytes,
/// and stops after a NUL byte.
///
/// # Safety
///
/// `s` must be readable for `n` bytes or up to and including a NUL byte.
unsafe fn mbrtowc_step(st: &mut mbstate_t, s: *const c_char, n: size_t) -> MbDecode {
    let codeset = crate::locale::get_locale_codeset();
    let max_scan = n.min(codeset.mb_cur_max());
    let mut tmp = [0u8; 4];
    let mut len = 0usize;
    while len < max_scan {
        #[allow(
            clippy::unnecessary_cast,
            reason = "c_char is i8 on x86_64 and u8 on aarch64"
        )]
        // SAFETY: within `n` bytes and not past the first NUL, per caller contract.
        let b = unsafe { *s.add(len) } as u8;
        tmp[len] = b;
        len += 1;
        if b == 0 {
            break;
        }
    }
    mbrtowc_slice_codeset(st, &tmp[..len], codeset)
}

/// Returns length in bytes of the next multibyte character (`mbrlen(3)`).
///
/// # Safety
///
/// Non-null `s` and `ps` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbrlen(s: *const c_char, n: size_t, ps: *mut mbstate_t) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_MBRLEN_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: forwarded with valid state pointer.
    unsafe { mbrtowc(null_mut(), s, n, state_ptr) }
}

/// Encodes wide character `wc` in the locale's charset at `s` (`wcrtomb(3)`).
///
/// A null `s` converts `L'\0'` into an internal buffer, returning the state to
/// the initial shift state. Converting `L'\0'` emits the bytes that end a
/// pending shift sequence followed by the NUL byte.
///
/// # Safety
///
/// Non-null `s` must have room for the converted bytes (`MB_CUR_MAX`, plus a
/// flushed pending character in stateful charsets, as in glibc); non-null `ps`
/// must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcrtomb(s: *mut c_char, wc: wchar_t, ps: *mut mbstate_t) -> size_t {
    let state_ptr = if ps.is_null() {
        DEFAULT_WCRTOMB_STATE.as_ptr()
    } else {
        ps
    };
    #[allow(
        clippy::unnecessary_cast,
        reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
    )]
    let wc = if s.is_null() { 0 } else { wc as u32 };
    let mut out = [0u8; 8];
    let codeset = crate::locale::get_locale_codeset();
    // SAFETY: `state_ptr` points to a valid `mbstate_t`.
    let Some(n) = wcrtomb_state(unsafe { &mut *state_ptr }, wc, codeset, &mut out) else {
        set_errno(EILSEQ);
        return usize::MAX;
    };
    if !s.is_null() {
        // SAFETY: `s` has room for the converted bytes per caller contract.
        unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), s.cast::<u8>(), n) };
    }
    n
}

/// Converts at most `nmc` multibyte bytes into at most `len` wide characters (`mbsnrtowcs(3)`).
///
/// # Safety
///
/// `src` must point to a non-null pointer to a NUL-terminated string; non-null `dst` must be
/// writable for `len` `wchar_t`s; non-null `ps` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbsnrtowcs(
    dst: *mut wchar_t,
    src: *mut *const c_char,
    nmc: size_t,
    len: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    if src.is_null() {
        set_errno(EINVAL);
        return usize::MAX;
    }
    let state_ptr = if ps.is_null() {
        DEFAULT_MBSRTOWCS_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: `src` is non-null and readable.
    let mut cur = unsafe { *src };
    if cur.is_null() || nmc == 0 {
        return 0;
    }
    // Counting only (`dst == NULL`) works on a copy of the state, as in glibc.
    // SAFETY: `state_ptr` points to a valid `mbstate_t`.
    let mut counting_state = unsafe { *state_ptr };
    let st: &mut mbstate_t = if dst.is_null() {
        &mut counting_state
    } else {
        // SAFETY: as above; no other reference to `*state_ptr` is live.
        unsafe { &mut *state_ptr }
    };
    let mut rem_bytes = nmc;
    let mut count = 0usize;
    loop {
        if !dst.is_null() && count >= len {
            break;
        }
        if rem_bytes == 0 {
            break;
        }
        // SAFETY: `cur` is readable for `rem_bytes` bytes or up to its NUL.
        match unsafe { mbrtowc_step(st, cur, rem_bytes) } {
            MbDecode::Invalid => {
                if !dst.is_null() {
                    // SAFETY: reporting the offending sequence to the caller.
                    unsafe { *src = cur };
                }
                set_errno(EILSEQ);
                return usize::MAX;
            }
            MbDecode::Incomplete => {
                // The partial character is kept in the state and its bytes consumed.
                // SAFETY: the `rem_bytes` bytes were readable.
                cur = unsafe { cur.add(rem_bytes) };
                break;
            }
            MbDecode::Nul => {
                if !dst.is_null() {
                    // SAFETY: `count < len` checked above.
                    unsafe { *dst.add(count) = 0 };
                    // SAFETY: terminating NUL sets `*src = NULL` per POSIX.
                    unsafe { *src = null() };
                }
                return count;
            }
            MbDecode::Char(used, wc) => {
                if !dst.is_null() {
                    // SAFETY: `count < len` checked above.
                    unsafe { *dst.add(count) = wc as wchar_t };
                }
                count += 1;
                // SAFETY: advancing past the `used` decoded bytes (0 for a pending
                // second character).
                cur = unsafe { cur.add(used) };
                rem_bytes -= used;
            }
        }
    }
    if !dst.is_null() {
        // SAFETY: updating caller's source pointer.
        unsafe { *src = cur };
    }
    count
}

/// Converts multibyte string to wide string (`mbsrtowcs(3)`).
///
/// # Safety
///
/// See [`mbsnrtowcs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbsrtowcs(
    dst: *mut wchar_t,
    src: *mut *const c_char,
    len: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    // SAFETY: `nmc = usize::MAX` scans until NUL or `len` wide characters.
    unsafe { mbsnrtowcs(dst, src, usize::MAX, len, ps) }
}

/// Converts at most `nwc` wide characters into at most `len` UTF-8 bytes (`wcsnrtombs(3)`).
///
/// # Safety
///
/// `src` must point to a non-null pointer to a NUL-terminated wide string; non-null `dst`
/// must be writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsnrtombs(
    dst: *mut c_char,
    src: *mut *const wchar_t,
    nwc: size_t,
    len: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    if src.is_null() {
        set_errno(EINVAL);
        return usize::MAX;
    }
    let state_ptr = if ps.is_null() {
        DEFAULT_WCSRTOMBS_STATE.as_ptr()
    } else {
        ps
    };
    // SAFETY: `src` is non-null and readable.
    let mut cur = unsafe { *src };
    if cur.is_null() || nwc == 0 {
        return 0;
    }
    // Counting only (`dst == NULL`) works on a copy of the state, as in glibc.
    // SAFETY: `state_ptr` points to a valid `mbstate_t`.
    let mut counting_state = unsafe { *state_ptr };
    let st: &mut mbstate_t = if dst.is_null() {
        &mut counting_state
    } else {
        // SAFETY: as above; no other reference to `*state_ptr` is live.
        unsafe { &mut *state_ptr }
    };
    let codeset = crate::locale::get_locale_codeset();
    let mut rem_wc = nwc;
    let mut total_bytes = 0usize;
    let mut buf = [0u8; 8];
    while rem_wc > 0 {
        #[allow(
            clippy::unnecessary_cast,
            reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
        )]
        // SAFETY: reading the current wide character, at most up to its NUL.
        let wc = unsafe { *cur } as u32;
        let before = *st;
        let Some(n) = wcrtomb_state(st, wc, codeset, &mut buf) else {
            if !dst.is_null() {
                // SAFETY: reporting offending pointer.
                unsafe { *src = cur };
            }
            set_errno(EILSEQ);
            return usize::MAX;
        };
        if !dst.is_null() && total_bytes + n > len {
            // Like glibc, a flushed pending character is still written when
            // only the character after it does not fit.
            *st = before;
            let flush = wcrtomb_flush_len(st, wc, codeset);
            if flush > 0 && total_bytes + flush <= len {
                let _ = wcrtomb_state(st, 0, codeset, &mut buf);
                // SAFETY: `total_bytes + flush <= len`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buf.as_ptr(),
                        dst.add(total_bytes).cast::<u8>(),
                        flush,
                    );
                }
                total_bytes += flush;
            }
            break;
        }
        if !dst.is_null() {
            // SAFETY: `total_bytes + n <= len`.
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.add(total_bytes).cast::<u8>(), n);
            }
        }
        if wc == 0 {
            if !dst.is_null() {
                // SAFETY: NUL reached -> `*src = NULL` per POSIX.
                unsafe { *src = null() };
            }
            return total_bytes + n - 1;
        }
        total_bytes += n;
        // SAFETY: advancing one wide character.
        cur = unsafe { cur.add(1) };
        rem_wc -= 1;
    }
    if !dst.is_null() {
        // SAFETY: updating caller's source pointer.
        unsafe { *src = cur };
    }
    total_bytes
}

/// Converts wide string to multibyte UTF-8 string (`wcsrtombs(3)`).
///
/// # Safety
///
/// See [`wcsnrtombs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsrtombs(
    dst: *mut c_char,
    src: *mut *const wchar_t,
    len: size_t,
    ps: *mut mbstate_t,
) -> size_t {
    // SAFETY: `nwc = usize::MAX` scans until wide NUL or `len` bytes.
    unsafe { wcsnrtombs(dst, src, usize::MAX, len, ps) }
}

/// Legacy `<stdlib.h>` multibyte character length (`mblen(3)`).
///
/// # Safety
///
/// `s` must be null or readable for up to `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mblen(s: *const c_char, n: size_t) -> c_int {
    if s.is_null() {
        // SAFETY: resetting static state.
        unsafe { *MBLEN_STATE.as_ptr() = mbstate_t::default() };
        return 0;
    }
    // SAFETY: forwarding with static `mbstate_t`.
    let r = unsafe { mbrtowc(null_mut(), s, n, MBLEN_STATE.as_ptr()) };
    if r == usize::MAX || r == usize::MAX - 1 {
        -1
    } else {
        r as c_int
    }
}

/// Legacy `<stdlib.h>` multibyte character conversion (`mbtowc(3)`).
///
/// # Safety
///
/// Non-null `pwc` must be writable; `s` must be null or readable for up to `n` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbtowc(pwc: *mut wchar_t, s: *const c_char, n: size_t) -> c_int {
    if s.is_null() {
        // SAFETY: resetting static state.
        unsafe { *MBTOWC_STATE.as_ptr() = mbstate_t::default() };
        return 0;
    }
    // SAFETY: forwarding with static `mbstate_t`.
    let r = unsafe { mbrtowc(pwc, s, n, MBTOWC_STATE.as_ptr()) };
    if r == usize::MAX || r == usize::MAX - 1 {
        -1
    } else {
        r as c_int
    }
}

/// Legacy `<stdlib.h>` wide character encoding (`wctomb(3)`).
///
/// # Safety
///
/// Non-null `s` must be writable for at least 4 bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wctomb(s: *mut c_char, wc: wchar_t) -> c_int {
    if s.is_null() {
        return 0;
    }
    // SAFETY: forwarding to `wcrtomb`.
    let r = unsafe { wcrtomb(s, wc, null_mut()) };
    if r == usize::MAX { -1 } else { r as c_int }
}

/// Legacy `<stdlib.h>` multibyte-to-wide string conversion (`mbstowcs(3)`).
///
/// # Safety
///
/// `pwcs` must be writable for `n` `wchar_t`s (when non-null); `s` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn mbstowcs(pwcs: *mut wchar_t, s: *const c_char, n: size_t) -> size_t {
    let mut cur = s;
    let mut st = mbstate_t::default();
    // SAFETY: local `cur` and `st` are valid on stack.
    unsafe { mbsrtowcs(pwcs, &mut cur, n, &mut st) }
}

/// Legacy `<stdlib.h>` wide-to-multibyte string conversion (`wcstombs(3)`).
///
/// # Safety
///
/// `s` must be writable for `n` bytes (when non-null); `pwcs` must be wide NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstombs(s: *mut c_char, pwcs: *const wchar_t, n: size_t) -> size_t {
    let mut cur = pwcs;
    let mut st = mbstate_t::default();
    // SAFETY: local `cur` and `st` are valid on stack.
    unsafe { wcsrtombs(s, &mut cur, n, &mut st) }
}

// ---------------------------------------------------------------------------
// Wide string and wide memory functions
// ---------------------------------------------------------------------------

/// Length of wide string `s` (`wcslen(3)`).
///
/// # Safety
///
/// `s` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcslen(s: *const wchar_t) -> size_t {
    let mut i = 0usize;
    // SAFETY: caller guarantees wide NUL terminator within readable object.
    while unsafe { *s.add(i) } != 0 {
        i += 1;
    }
    i
}

/// Copies `src` into `dst`, null-terminating; returns `wcslen(src)` (`wcslcpy(3)`).
///
/// At most `size - 1` wide characters are written and `dst` is always NUL-terminated
/// when `size > 0`.  Returns the length of `src` (not `dst`), so the caller can detect
/// truncation by comparing the return value against `size`.
///
/// # Safety
///
/// `dst` must be writable for `size` wide characters; `src` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcslcpy(dst: *mut wchar_t, src: *const wchar_t, size: size_t) -> size_t {
    // SAFETY: `src` is NUL-terminated per caller contract.
    let src_len = unsafe { wcslen(src) };
    if size == 0 {
        return src_len;
    }
    let copy = src_len.min(size - 1);
    // SAFETY: `dst` has `size` wide chars, `src` has `src_len` wide chars; ranges may not overlap
    // but the caller is responsible for providing non-overlapping buffers.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, copy);
        *dst.add(copy) = 0;
    }
    src_len
}

/// Fortify `wcslcpy` (`__wcslcpy_chk`): aborts if `size > destlen`.
///
/// # Safety
///
/// Same as [`wcslcpy`], plus `dst` must be writable for `destlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcslcpy_chk(
    dst: *mut wchar_t,
    src: *const wchar_t,
    size: size_t,
    destlen: size_t,
) -> size_t {
    if size > destlen {
        crate::string::fortify_chk_fail();
    }
    // SAFETY: size check passed; caller contracts match `wcslcpy`.
    unsafe { wcslcpy(dst, src, size) }
}

/// Fortify `wcslcat` (`__wcslcat_chk`): aborts if `dstsize > destlen`.
///
/// # Safety
///
/// Same as [`wcslcat`], plus `dst` must be writable for `destlen` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcslcat_chk(
    dst: *mut wchar_t,
    src: *const wchar_t,
    dstsize: size_t,
    destlen: size_t,
) -> size_t {
    if dstsize > destlen {
        crate::string::fortify_chk_fail();
    }
    // SAFETY: size check passed; caller contracts match `wcslcat`.
    unsafe { wcslcat(dst, src, dstsize) }
}

/// Appends `src` to `dst` (up to `dstsize` total); returns `wcslen(dst) + wcslen(src)` (`wcslcat(3)`).
///
/// Guarantees NUL-termination when `dstsize > 0`.  The return value indicates the
/// buffer size needed to hold the full result without truncation.
///
/// # Safety
///
/// `dst` must be writable for `dstsize` wide characters and already NUL-terminated;
/// `src` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcslcat(
    dst: *mut wchar_t,
    src: *const wchar_t,
    dstsize: size_t,
) -> size_t {
    // SAFETY: `dst` is a NUL-terminated wide string of at least `dstsize` wide chars per contract.
    let dst_len = unsafe { wcsnlen(dst, dstsize) };
    // SAFETY: `src` is a NUL-terminated wide string per caller contract.
    let src_len = unsafe { wcslen(src) };
    let total = dst_len + src_len;
    if dstsize == 0 || dst_len >= dstsize {
        return total;
    }
    let avail = dstsize - dst_len - 1; // leave room for NUL
    let copy = src_len.min(avail);
    // SAFETY: `dst.add(dst_len)` is within `dst[0..dstsize]`.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst.add(dst_len), copy);
        *dst.add(dst_len + copy) = 0;
    }
    total
}

/// Bounded length of wide string `s` (`wcsnlen(3)`).
///
/// # Safety
///
/// `s` must be readable up to `maxlen` wide characters or NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsnlen(s: *const wchar_t, maxlen: size_t) -> size_t {
    let mut i = 0usize;
    while i < maxlen {
        // SAFETY: `i < maxlen` within readable wide string.
        if unsafe { *s.add(i) } == 0 {
            break;
        }
        i += 1;
    }
    i
}

/// Copies wide string `src` to `dest`, returning a pointer to the NUL terminator (`wcpcpy(3)`).
///
/// # Safety
///
/// `dest` must have sufficient capacity and not overlap `src`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcpcpy(dest: *mut wchar_t, src: *const wchar_t) -> *mut wchar_t {
    let mut i = 0usize;
    loop {
        // SAFETY: reading `src` up to and including NUL; writing non-overlapping `dest`.
        let wc = unsafe { core::ptr::read_volatile(src.add(i)) };
        // SAFETY: non-overlapping writable `dest`.
        unsafe { core::ptr::write_volatile(dest.add(i), wc) };
        if wc == 0 {
            // SAFETY: `dest.add(i)` points to the written wide NUL.
            return unsafe { dest.add(i) };
        }
        i += 1;
    }
}

/// Copies at most `n` wide characters from `src` to `dest`, returning a pointer to the NUL
/// terminator (or `dest + n` if not reached) (`wcpncpy(3)`).
///
/// # Safety
///
/// `dest` must be writable for `n` wide characters and not overlap `src`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcpncpy(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
) -> *mut wchar_t {
    let mut i = 0usize;
    let mut nul_pos = n;
    while i < n {
        // SAFETY: reading `src` up to NUL.
        let wc = unsafe { *src.add(i) };
        // SAFETY: writing `dest` within `n`.
        unsafe { *dest.add(i) = wc };
        if wc == 0 {
            nul_pos = i;
            i += 1;
            break;
        }
        i += 1;
    }
    while i < n {
        // SAFETY: padding remainder with wide NUL.
        unsafe { *dest.add(i) = 0 };
        i += 1;
    }
    // SAFETY: `nul_pos <= n` is within or one-past-end of `dest`.
    unsafe { dest.add(nul_pos) }
}

/// Copies wide string `src` to `dest` (`wcscpy(3)`).
///
/// # Safety
///
/// `dest` must have sufficient capacity and not overlap `src`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscpy(dest: *mut wchar_t, src: *const wchar_t) -> *mut wchar_t {
    let mut i = 0usize;
    loop {
        // SAFETY: reading `src` up to and including NUL; writing `dest` with volatile ops so LLVM does not fold to recursive `wcscpy`.
        let wc = unsafe { core::ptr::read_volatile(src.add(i)) };
        // SAFETY: non-overlapping writable `dest`.
        unsafe { core::ptr::write_volatile(dest.add(i), wc) };
        if wc == 0 {
            break;
        }
        i += 1;
    }
    dest
}

/// Copies at most `n` wide characters from `src` to `dest`, zero-padding remainder (`wcsncpy(3)`).
///
/// # Safety
///
/// `dest` must be writable for `n` wide characters and not overlap `src`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncpy(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
) -> *mut wchar_t {
    let mut i = 0usize;
    while i < n {
        // SAFETY: reading `src` up to NUL.
        let wc = unsafe { *src.add(i) };
        // SAFETY: writing `dest` within `n`.
        unsafe { *dest.add(i) = wc };
        i += 1;
        if wc == 0 {
            break;
        }
    }
    while i < n {
        // SAFETY: padding remainder with wide NUL.
        unsafe { *dest.add(i) = 0 };
        i += 1;
    }
    dest
}

/// Appends wide string `src` to `dest` (`wcscat(3)`).
///
/// # Safety
///
/// `dest` must have space for both strings plus NUL, non-overlapping.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscat(dest: *mut wchar_t, src: *const wchar_t) -> *mut wchar_t {
    // SAFETY: `dest` is NUL-terminated.
    let base = unsafe { wcslen(dest) };
    // SAFETY: `dest.add(base)` has capacity for `src`.
    unsafe { wcscpy(dest.add(base), src) };
    dest
}

/// Appends at most `n` wide characters from `src` to `dest` plus NUL (`wcsncat(3)`).
///
/// # Safety
///
/// `dest` must hold `wcslen(dest) + min(wcslen(src), n) + 1` wide characters.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncat(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
) -> *mut wchar_t {
    // SAFETY: `dest` is NUL-terminated.
    let base = unsafe { wcslen(dest) };
    let mut i = 0usize;
    while i < n {
        // SAFETY: reading `src` up to `n` or NUL.
        let wc = unsafe { *src.add(i) };
        if wc == 0 {
            break;
        }
        // SAFETY: writing within `dest`.
        unsafe { *dest.add(base + i) = wc };
        i += 1;
    }
    // SAFETY: NUL-terminating `dest`.
    unsafe { *dest.add(base + i) = 0 };
    dest
}

/// Compares two NUL-terminated wide strings (`wcscmp(3)`).
///
/// # Safety
///
/// `s1` and `s2` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscmp(s1: *const wchar_t, s2: *const wchar_t) -> c_int {
    let mut i = 0usize;
    loop {
        // SAFETY: reading up to first mismatch or NUL.
        let (a, b) = unsafe { (*s1.add(i), *s2.add(i)) };
        if a != b || a == 0 {
            return if a < b {
                -1
            } else if a > b {
                1
            } else {
                0
            };
        }
        i += 1;
    }
}

/// Compares up to `n` wide characters (`wcsncmp(3)`).
///
/// # Safety
///
/// `s1` and `s2` must be readable up to `n` wide chars or NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncmp(s1: *const wchar_t, s2: *const wchar_t, n: size_t) -> c_int {
    let mut i = 0usize;
    while i < n {
        // SAFETY: `i < n`.
        let (a, b) = unsafe { (*s1.add(i), *s2.add(i)) };
        if a != b || a == 0 {
            return if a < b {
                -1
            } else if a > b {
                1
            } else {
                0
            };
        }
        i += 1;
    }
    0
}

/// Wide primary collation weight; mirrors [`crate::string::collate_weight`] for
/// ASCII-range digraphs used by the glibc `bug-strcoll2` locales.
fn wcollate_weight(chars: &[wchar_t], i: usize, locale: &[u8]) -> Option<(u32, usize)> {
    let c = *chars.get(i)?;
    if c <= 0x7f {
        let b = c as u8;
        let next = chars
            .get(i + 1)
            .copied()
            .filter(|&n| n <= 0x7f)
            .map(|n| n as u8);
        let lower = |x: u8| x.to_ascii_lowercase();
        if locale.starts_with(b"cs_CZ")
            && lower(b) == b'c'
            && next.is_some_and(|n| lower(n) == b'h')
        {
            return Some((u32::from(b'h') + 1, 2));
        }
        if locale.starts_with(b"da_DK")
            && lower(b) == b'a'
            && next.is_some_and(|n| lower(n) == b'a')
        {
            return Some((u32::from(b'z') + 1, 2));
        }
        return Some((u32::from(lower(b)), 1));
    }
    // Non-ASCII: stable code-unit order (same fallback as narrow non-digraph bytes).
    // `wchar_t` is `i32` on x86_64 and `u32` on aarch64 — cast to a uniform key.
    #[allow(clippy::unnecessary_cast)]
    {
        Some((c as u32, 1))
    }
}

fn wcscoll_chars(a: &[wchar_t], b: &[wchar_t], locale: &[u8]) -> c_int {
    let mut ia = 0usize;
    let mut ib = 0usize;
    loop {
        let wa = wcollate_weight(a, ia, locale);
        let wb = wcollate_weight(b, ib, locale);
        match (wa, wb) {
            (None, None) => return 0,
            (None, Some(_)) => return -1,
            (Some(_), None) => return 1,
            (Some((va, na)), Some((vb, nb))) => {
                if va != vb {
                    return if va < vb { -1 } else { 1 };
                }
                ia += na;
                ib += nb;
            }
        }
    }
}

/// # Safety
///
/// `s` must be a NUL-terminated wide string that outlives the returned slice.
unsafe fn wide_slice<'a>(s: *const wchar_t) -> &'a [wchar_t] {
    // SAFETY: caller guarantees a NUL-terminated wide string.
    let len = unsafe { wcslen(s) };
    if len == 0 {
        &[]
    } else {
        // SAFETY: `s` is readable for `len` wide characters.
        unsafe { core::slice::from_raw_parts(s, len) }
    }
}

/// Compares wide strings according to `LC_COLLATE` (`wcscoll(3)`).
///
/// # Safety
///
/// `s1` and `s2` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscoll(s1: *const wchar_t, s2: *const wchar_t) -> c_int {
    let loc = crate::locale::active()
        .category_name(crate::locale::LC_COLLATE)
        .to_bytes();
    if loc == b"C" || loc == b"POSIX" || loc.starts_with(b"C.") {
        // SAFETY: C locale is code-unit order.
        return unsafe { wcscmp(s1, s2) };
    }
    // SAFETY: both arguments are NUL-terminated wide strings.
    wcscoll_chars(unsafe { wide_slice(s1) }, unsafe { wide_slice(s2) }, loc)
}

/// Locale-parameterized `wcscoll_l`.
///
/// # Safety
///
/// See [`wcscoll`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscoll_l(s1: *const wchar_t, s2: *const wchar_t, loc: locale_t) -> c_int {
    // SAFETY: `loc` is null, `LC_GLOBAL_LOCALE`, or a live `locale_t`.
    let name = unsafe { crate::locale::object_of(loc) }
        .category_name(crate::locale::LC_COLLATE)
        .to_bytes();
    if name == b"C" || name == b"POSIX" || name.starts_with(b"C.") {
        // SAFETY: C locale is code-unit order.
        return unsafe { wcscmp(s1, s2) };
    }
    // SAFETY: both arguments are NUL-terminated wide strings.
    wcscoll_chars(unsafe { wide_slice(s1) }, unsafe { wide_slice(s2) }, name)
}

/// Transforms wide string for locale collation (`wcsxfrm(3)`).
///
/// # Safety
///
/// `src` must be NUL-terminated; `dest` must hold `n` wide chars when `n > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsxfrm(dest: *mut wchar_t, src: *const wchar_t, n: size_t) -> size_t {
    // SAFETY: `src` is NUL-terminated.
    let len = unsafe { wcslen(src) };
    if n > len && !dest.is_null() {
        // SAFETY: `dest` holds `len + 1` wide characters.
        unsafe { wcscpy(dest, src) };
    }
    len
}

/// Locale-parameterized `wcsxfrm_l`.
///
/// # Safety
///
/// See [`wcsxfrm`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsxfrm_l(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
    _loc: locale_t,
) -> size_t {
    // SAFETY: forwarded to `wcsxfrm`.
    unsafe { wcsxfrm(dest, src, n) }
}

/// Case-insensitive wide string comparison (`wcscasecmp(3)`).
///
/// # Safety
///
/// `s1` and `s2` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscasecmp(s1: *const wchar_t, s2: *const wchar_t) -> c_int {
    let mut i = 0usize;
    loop {
        // SAFETY: reading until mismatch or NUL.
        let (a, b) = unsafe { (*s1.add(i), *s2.add(i)) };
        let la = towlower_cp(a as wint_t);
        let lb = towlower_cp(b as wint_t);
        if la != lb || a == 0 {
            return if la < lb {
                -1
            } else if la > lb {
                1
            } else {
                0
            };
        }
        i += 1;
    }
}

/// Locale-parameterized `wcscasecmp_l`.
///
/// # Safety
///
/// See [`wcscasecmp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscasecmp_l(
    s1: *const wchar_t,
    s2: *const wchar_t,
    _loc: locale_t,
) -> c_int {
    // SAFETY: forwarded to `wcscasecmp`.
    unsafe { wcscasecmp(s1, s2) }
}

/// Bounded case-insensitive wide string comparison (`wcsncasecmp(3)`).
///
/// # Safety
///
/// `s1` and `s2` must be readable up to `n` wide chars or NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncasecmp(s1: *const wchar_t, s2: *const wchar_t, n: size_t) -> c_int {
    let mut i = 0usize;
    while i < n {
        // SAFETY: `i < n`.
        let (a, b) = unsafe { (*s1.add(i), *s2.add(i)) };
        let la = towlower_cp(a as wint_t);
        let lb = towlower_cp(b as wint_t);
        if la != lb || a == 0 {
            return if la < lb {
                -1
            } else if la > lb {
                1
            } else {
                0
            };
        }
        i += 1;
    }
    0
}

/// Locale-parameterized `wcsncasecmp_l`.
///
/// # Safety
///
/// See [`wcsncasecmp`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncasecmp_l(
    s1: *const wchar_t,
    s2: *const wchar_t,
    n: size_t,
    _loc: locale_t,
) -> c_int {
    // SAFETY: forwarded to `wcsncasecmp`.
    unsafe { wcsncasecmp(s1, s2, n) }
}

/// Returns display column width of wide character `c` (`wcwidth(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn wcwidth(c: wchar_t) -> c_int {
    #[allow(
        clippy::unnecessary_cast,
        reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
    )]
    wcwidth_cp(c as u32)
}

/// Returns total display column width of up to `n` wide characters in `s` (`wcswidth(3)`).
///
/// # Safety
///
/// `s` must be readable up to `n` wide characters or NUL.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcswidth(s: *const wchar_t, n: size_t) -> c_int {
    if s.is_null() {
        return 0;
    }
    let mut total = 0i32;
    let mut i = 0usize;
    while i < n {
        // SAFETY: `i < n`, within caller's wide string bounds.
        let wc = unsafe { *s.add(i) };
        if wc == 0 {
            break;
        }
        let w = wcwidth(wc);
        if w < 0 {
            return -1;
        }
        total = total.saturating_add(w);
        i += 1;
    }
    total
}

/// Formats broken-down time `timeptr` into wide string `wcs` (`wcsftime(3)`).
///
/// # Safety
///
/// `wcs` must be writable for `maxsize` wide characters; `format` must be NUL-terminated;
/// `timeptr` must be a readable `struct tm`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsftime(
    wcs: *mut wchar_t,
    maxsize: size_t,
    format: *const wchar_t,
    timeptr: *const tm,
) -> size_t {
    // SAFETY: forwarded with the caller's pointer contracts.
    unsafe { wcsftime_in(wcs, maxsize, format, timeptr, crate::locale::active()) }
}

/// Formats broken-down time into a wide string using an explicit locale (`wcsftime_l`).
///
/// # Safety
///
/// Same as [`wcsftime`]; `locale` must be null, `LC_GLOBAL_LOCALE`, or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsftime_l(
    wcs: *mut wchar_t,
    maxsize: size_t,
    format: *const wchar_t,
    timeptr: *const tm,
    locale: locale_t,
) -> size_t {
    // SAFETY: `locale` is null, `LC_GLOBAL_LOCALE`, or a valid `locale_t` per caller contract.
    let obj = unsafe { crate::locale::object_of(locale) };
    // SAFETY: forwarded with the caller's pointer contracts.
    unsafe { wcsftime_in(wcs, maxsize, format, timeptr, obj) }
}

/// Shared body of [`wcsftime`] and [`wcsftime_l`]: formats with the `LC_TIME` data and
/// case folding of `obj`.
///
/// # Safety
///
/// Same pointer contracts as [`wcsftime`].
unsafe fn wcsftime_in(
    wcs: *mut wchar_t,
    maxsize: size_t,
    format: *const wchar_t,
    timeptr: *const tm,
    obj: &crate::locale::LocaleObject,
) -> size_t {
    if wcs.is_null() || maxsize == 0 || format.is_null() || timeptr.is_null() {
        return 0;
    }
    // SAFETY: `format` is NUL-terminated per caller contract; `wchar_t` and `i32`
    // have the same size and every bit pattern is a valid `i32`.
    let fmt = unsafe {
        let len = wcslen(format);
        core::slice::from_raw_parts(format.cast::<i32>(), len)
    };
    // SAFETY: `wcs` is writable for `maxsize` wide characters per caller contract.
    let dst = unsafe { core::slice::from_raw_parts_mut(wcs.cast::<i32>(), maxsize) };
    // SAFETY: `timeptr` is non-null and readable per caller contract.
    let t = unsafe { *timeptr };
    // `%Z` is a multibyte string in the locale's charset; widen it for the formatter.
    let mut zone_bytes = [0u8; 64];
    let mut zone_wide = [0i32; 64];
    let zone: Option<&[i32]> =
        if purelibc_core::timefmt::format_uses_zone(purelibc_core::timefmt::Str::Units(fmt)) {
            crate::time::resolve_strftime_zone(&t, &mut zone_bytes).map(|z| {
                let n = widen_zone(z, obj.is_utf8(), &mut zone_wide);
                &zone_wide[..n]
            })
        } else {
            None
        };
    purelibc_core::timefmt::strftime_wide(
        dst,
        fmt,
        &t,
        zone,
        &obj.time_locale(),
        &obj.case_map(true),
    )
}

/// Decodes the multibyte zone name `z` into `out`; returns the number of characters.
fn widen_zone(z: &[u8], utf8: bool, out: &mut [i32; 64]) -> usize {
    let mut st = mbstate_t::default();
    let mut pos = 0usize;
    let mut n = 0usize;
    while pos < z.len() && n < out.len() {
        let rem = if utf8 { (z.len() - pos).min(4) } else { 1 };
        match mbrtowc_slice_locale(&mut st, &z[pos..pos + rem], utf8) {
            MbDecode::Char(used, cp) => {
                out[n] = cp as i32;
                n += 1;
                pos += used;
            }
            MbDecode::Nul => break,
            MbDecode::Incomplete | MbDecode::Invalid => {
                out[n] = i32::from(z[pos]);
                n += 1;
                pos += 1;
                st = mbstate_t::default();
            }
        }
    }
    n
}

/// Duplicates wide string `s` on the heap (`wcsdup(3)`).
///
/// # Safety
///
/// `s` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsdup(s: *const wchar_t) -> *mut wchar_t {
    if s.is_null() {
        return null_mut();
    }
    // SAFETY: `s` is NUL-terminated.
    let len = unsafe { wcslen(s) };
    let Some(count) = len.checked_add(1) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    let Some(bytes) = count.checked_mul(core::mem::size_of::<wchar_t>()) else {
        set_errno(ENOMEM);
        return null_mut();
    };
    let dst = malloc(bytes).cast::<wchar_t>();
    if !dst.is_null() {
        // SAFETY: `dst` has `len + 1` wide characters.
        unsafe { wmemcpy(dst, s, len + 1) };
    }
    dst
}

/// Locates first occurrence of wide character `c` in `wcs` (`wcschr(3)`).
///
/// # Safety
///
/// `wcs` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcschr(wcs: *const wchar_t, wc: wchar_t) -> *mut wchar_t {
    let mut i = 0usize;
    loop {
        // SAFETY: `wcs` is NUL-terminated.
        let ch = unsafe { *wcs.add(i) };
        if ch == wc {
            // SAFETY: within `wcs`.
            return unsafe { wcs.add(i) }.cast_mut();
        }
        if ch == 0 {
            return null_mut();
        }
        i += 1;
    }
}

/// Locates first occurrence of wide character `wc` in `wcs`, or the terminating NUL (`wcschrnul`).
///
/// # Safety
///
/// `wcs` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcschrnul(wcs: *const wchar_t, wc: wchar_t) -> *mut wchar_t {
    let mut i = 0usize;
    loop {
        // SAFETY: `wcs` is NUL-terminated, so the scan stops at the terminator.
        let ch = unsafe { *wcs.add(i) };
        if ch == wc || ch == 0 {
            // SAFETY: `i` indexes a wide character inside `wcs`.
            return unsafe { wcs.add(i) }.cast_mut();
        }
        i += 1;
    }
}

/// Locates last occurrence of wide character `c` in `wcs` (`wcsrchr(3)`).
///
/// # Safety
///
/// `wcs` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsrchr(wcs: *const wchar_t, wc: wchar_t) -> *mut wchar_t {
    let mut found: *mut wchar_t = null_mut();
    let mut i = 0usize;
    loop {
        // SAFETY: `wcs` is NUL-terminated.
        let ch = unsafe { *wcs.add(i) };
        if ch == wc {
            // SAFETY: within `wcs`.
            found = unsafe { wcs.add(i) }.cast_mut();
        }
        if ch == 0 {
            return found;
        }
        i += 1;
    }
}

/// Locates substring `needle` in `haystack` (`wcsstr(3)`).
///
/// # Safety
///
/// `haystack` and `needle` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsstr(haystack: *const wchar_t, needle: *const wchar_t) -> *mut wchar_t {
    // SAFETY: `needle` is NUL-terminated.
    let nlen = unsafe { wcslen(needle) };
    if nlen == 0 {
        return haystack.cast_mut();
    }
    // SAFETY: `haystack` is NUL-terminated.
    let hlen = unsafe { wcslen(haystack) };
    // SAFETY: `haystack[..hlen]` and `needle[..nlen]` are readable wide strings
    // whose lengths were just measured.
    let (hay, ndl) = unsafe {
        (
            core::slice::from_raw_parts(haystack, hlen),
            core::slice::from_raw_parts(needle, nlen),
        )
    };
    // Two-Way keeps this linear even for periodic needles (glibc pr23865).
    match purelibc_core::two_way::find(hay, ndl) {
        // SAFETY: `idx + nlen <= hlen`, so the result lies within `haystack`.
        Some(idx) => unsafe { haystack.add(idx) }.cast_mut(),
        None => null_mut(),
    }
}

/// Computes length of initial segment of `wcs` consisting only of chars in `accept` (`wcsspn(3)`).
///
/// # Safety
///
/// `wcs` and `accept` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcsspn(wcs: *const wchar_t, accept: *const wchar_t) -> size_t {
    let mut i = 0usize;
    loop {
        // SAFETY: `wcs` is NUL-terminated.
        let ch = unsafe { *wcs.add(i) };
        // SAFETY: `accept` is NUL-terminated.
        if ch == 0 || unsafe { wcschr(accept, ch) }.is_null() {
            return i;
        }
        i += 1;
    }
}

/// Computes length of initial segment of `wcs` containing no chars from `reject` (`wcscspn(3)`).
///
/// # Safety
///
/// `wcs` and `reject` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcscspn(wcs: *const wchar_t, reject: *const wchar_t) -> size_t {
    let mut i = 0usize;
    loop {
        // SAFETY: `wcs` is NUL-terminated.
        let ch = unsafe { *wcs.add(i) };
        // SAFETY: `reject` is NUL-terminated.
        if ch == 0 || !unsafe { wcschr(reject, ch) }.is_null() {
            return i;
        }
        i += 1;
    }
}

/// Locates first character in `wcs` from `accept` (`wcspbrk(3)`).
///
/// # Safety
///
/// `wcs` and `accept` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcspbrk(wcs: *const wchar_t, accept: *const wchar_t) -> *mut wchar_t {
    // SAFETY: `wcs` and `accept` are NUL-terminated.
    let skip = unsafe { wcscspn(wcs, accept) };
    // SAFETY: `skip <= wcslen(wcs)`.
    let ch = unsafe { *wcs.add(skip) };
    if ch == 0 {
        null_mut()
    } else {
        // SAFETY: within `wcs`.
        unsafe { wcs.add(skip) }.cast_mut()
    }
}

/// Reentrant wide string tokenizer (`wcstok(3)`).
///
/// # Safety
///
/// `wcs` (if non-null) and `delim` must be NUL-terminated; `ptr` must be valid for read/write.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstok(
    wcs: *mut wchar_t,
    delim: *const wchar_t,
    ptr: *mut *mut wchar_t,
) -> *mut wchar_t {
    if ptr.is_null() {
        return null_mut();
    }
    let mut cur = if !wcs.is_null() {
        wcs
    } else {
        // SAFETY: `ptr` is non-null.
        unsafe { *ptr }
    };
    if cur.is_null() {
        return null_mut();
    }
    // SAFETY: `cur` and `delim` are NUL-terminated.
    let lead = unsafe { wcsspn(cur, delim) };
    // SAFETY: `lead` stays within `cur`.
    cur = unsafe { cur.add(lead) };
    // SAFETY: reading current character.
    if unsafe { *cur } == 0 {
        // SAFETY: updating `*ptr` to null.
        unsafe { *ptr = null_mut() };
        return null_mut();
    }
    // SAFETY: scanning token length.
    let tok_len = unsafe { wcscspn(cur, delim) };
    // SAFETY: `end` points to delimiter or NUL.
    let end = unsafe { cur.add(tok_len) };
    // SAFETY: reading `*end`.
    if unsafe { *end } == 0 {
        // SAFETY: end of string reached.
        unsafe { *ptr = null_mut() };
    } else {
        // SAFETY: terminating current token and advancing saved cursor.
        unsafe {
            *end = 0;
            *ptr = end.add(1);
        }
    }
    cur
}

/// Copies `n` non-overlapping wide characters (`wmemcpy(3)`).
///
/// # Safety
///
/// `dest` and `src` must not overlap and span `n` `wchar_t`s.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wmemcpy(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
) -> *mut wchar_t {
    if n > 0 {
        // SAFETY: caller guarantees `n` non-overlapping wide chars.
        unsafe { core::ptr::copy_nonoverlapping(src, dest, n) };
    }
    dest
}

/// Copies `n` potentially overlapping wide characters (`wmemmove(3)`).
///
/// # Safety
///
/// `dest` and `src` must span `n` `wchar_t`s.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wmemmove(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
) -> *mut wchar_t {
    if n > 0 {
        // SAFETY: caller guarantees `n` wide chars.
        unsafe { core::ptr::copy(src, dest, n) };
    }
    dest
}

/// Fills `n` wide characters with `c` (`wmemset(3)`).
///
/// # Safety
///
/// `wcs` must be writable for `n` `wchar_t`s.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wmemset(wcs: *mut wchar_t, wc: wchar_t, n: size_t) -> *mut wchar_t {
    for i in 0..n {
        // SAFETY: `i < n` within writable wide array.
        unsafe { *wcs.add(i) = wc };
    }
    wcs
}

/// Copies `n` non-overlapping wide characters and returns a pointer to `dest[n]` (`wmempcpy`).
///
/// Like `wmemcpy` but returns `dest + n` rather than `dest`.
///
/// # Safety
///
/// `dest` and `src` must not overlap and must span `n` `wchar_t`s each.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wmempcpy(
    dest: *mut wchar_t,
    src: *const wchar_t,
    n: size_t,
) -> *mut wchar_t {
    if n > 0 {
        // SAFETY: caller guarantees `n` non-overlapping wide chars.
        unsafe { core::ptr::copy_nonoverlapping(src, dest, n) };
    }
    // SAFETY: `dest + n` is within or one-past the array.
    unsafe { dest.add(n) }
}

/// Compares `n` wide characters (`wmemcmp(3)`).
///
/// # Safety
///
/// `s1` and `s2` must be readable for `n` `wchar_t`s.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wmemcmp(s1: *const wchar_t, s2: *const wchar_t, n: size_t) -> c_int {
    for i in 0..n {
        // SAFETY: `i < n`.
        let (a, b) = unsafe { (*s1.add(i), *s2.add(i)) };
        if a != b {
            return if a < b { -1 } else { 1 };
        }
    }
    0
}

/// Searches `n` wide characters for `c` (`wmemchr(3)`).
///
/// # Safety
///
/// `s` must be readable for `n` `wchar_t`s.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wmemchr(s: *const wchar_t, wc: wchar_t, n: size_t) -> *mut wchar_t {
    for i in 0..n {
        // SAFETY: `i < n`.
        if unsafe { *s.add(i) } == wc {
            // SAFETY: within `s`.
            return unsafe { s.add(i) }.cast_mut();
        }
    }
    null_mut()
}

// ---------------------------------------------------------------------------
// Wide numeric conversions
// ---------------------------------------------------------------------------

unsafe fn wide_cstr_slice<'a>(nptr: *const wchar_t) -> &'a [wchar_t] {
    if nptr.is_null() {
        return &[];
    }
    // SAFETY: `nptr` is NUL-terminated per caller contract.
    let len = unsafe { wcslen(nptr) };
    // SAFETY: `nptr` spans `len` wide characters.
    unsafe { core::slice::from_raw_parts(nptr, len) }
}

/// Parses wide string as `long` (`wcstol(3)`).
///
/// # Safety
///
/// `nptr` must be NUL-terminated; `endptr` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstol(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_long {
    // SAFETY: `nptr` is NUL-terminated.
    let (v, bad_base, ov, consumed) = parse_wide_int(unsafe { wide_cstr_slice(nptr) }, base, true);
    if !endptr.is_null() && !nptr.is_null() {
        // SAFETY: `consumed <= wcslen(nptr)`.
        unsafe { *endptr = nptr.add(if bad_base { 0 } else { consumed }).cast_mut() };
    }
    if bad_base {
        set_errno(EINVAL);
    } else if ov {
        set_errno(ERANGE);
    }
    v as i64 as c_long
}

/// Parses wide string as `long long` (`wcstoll(3)`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoll(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_longlong {
    // SAFETY: `nptr` is NUL-terminated.
    let (v, bad_base, ov, consumed) = parse_wide_int(unsafe { wide_cstr_slice(nptr) }, base, true);
    if !endptr.is_null() && !nptr.is_null() {
        // SAFETY: `consumed <= wcslen(nptr)`.
        unsafe { *endptr = nptr.add(if bad_base { 0 } else { consumed }).cast_mut() };
    }
    if bad_base {
        set_errno(EINVAL);
    } else if ov {
        set_errno(ERANGE);
    }
    v as i64 as c_longlong
}

/// BSD / glibc `long long` wide-string parse (`wcstoq(3)`) — alias of [`wcstoll`].
///
/// # Safety
///
/// See [`wcstoll`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoq(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_longlong {
    // SAFETY: forwarded to `wcstoll`.
    unsafe { wcstoll(nptr, endptr, base) }
}

/// Parses wide string as `unsigned long` (`wcstoul(3)`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoul(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_ulong {
    // SAFETY: `nptr` is NUL-terminated.
    let (v, bad_base, ov, consumed) = parse_wide_int(unsafe { wide_cstr_slice(nptr) }, base, false);
    if !endptr.is_null() && !nptr.is_null() {
        // SAFETY: `consumed <= wcslen(nptr)`.
        unsafe { *endptr = nptr.add(if bad_base { 0 } else { consumed }).cast_mut() };
    }
    if bad_base {
        set_errno(EINVAL);
    } else if ov {
        set_errno(ERANGE);
    }
    v as c_ulong
}

/// Parses wide string as `unsigned long long` (`wcstoull(3)`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoull(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_ulonglong {
    // SAFETY: `nptr` is NUL-terminated.
    let (v, bad_base, ov, consumed) = parse_wide_int(unsafe { wide_cstr_slice(nptr) }, base, false);
    if !endptr.is_null() && !nptr.is_null() {
        // SAFETY: `consumed <= wcslen(nptr)`.
        unsafe { *endptr = nptr.add(if bad_base { 0 } else { consumed }).cast_mut() };
    }
    if bad_base {
        set_errno(EINVAL);
    } else if ov {
        set_errno(ERANGE);
    }
    v as c_ulonglong
}

/// BSD / glibc `unsigned long long` wide-string parse (`wcstouq(3)`) — alias of [`wcstoull`].
///
/// # Safety
///
/// See [`wcstoull`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstouq(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_ulonglong {
    // SAFETY: forwarded to `wcstoull`.
    unsafe { wcstoull(nptr, endptr, base) }
}

/// Parses wide string as `intmax_t` (`wcstoimax(3)`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoimax(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> intmax_t {
    // SAFETY: `intmax_t` matches `c_longlong` on 64-bit Linux.
    unsafe { wcstoll(nptr, endptr, base) }
}

/// Parses wide string as `uintmax_t` (`wcstoumax(3)`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoumax(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> uintmax_t {
    // SAFETY: `uintmax_t` matches `c_ulonglong` on 64-bit Linux.
    unsafe { wcstoull(nptr, endptr, base) }
}

unsafe fn wcsto_core(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    signed: bool,
    allow_binary: bool,
) -> u64 {
    // SAFETY: `nptr` is null or NUL-terminated per the caller contract (documented on public
    // wrappers).  `wide_cstr_slice` requires the same invariant.
    let (v, bad_base, ov, consumed) =
        parse_wide_int_ex(unsafe { wide_cstr_slice(nptr) }, base, signed, allow_binary);
    if !endptr.is_null() && !nptr.is_null() {
        // SAFETY: `consumed <= wcslen(nptr)` guarantees the pointer stays within the string.
        unsafe { *endptr = nptr.add(if bad_base { 0 } else { consumed }).cast_mut() };
    }
    if bad_base {
        set_errno(EINVAL);
    } else if ov {
        set_errno(ERANGE);
    }
    v
}

/// C23 `wcstol` accepting `0b`/`0B` (`__isoc23_wcstol`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstol(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_long {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same contract as wcstol.
    unsafe { wcsto_core(nptr, endptr, base, true, true) as i64 as c_long }
}

/// C23 `wcstoul` (`__isoc23_wcstoul`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoul(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_ulong {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same contract as wcstoul.
    unsafe { wcsto_core(nptr, endptr, base, false, true) as c_ulong }
}

/// C23 `wcstoll` (`__isoc23_wcstoll`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoll(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_longlong {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same contract as wcstoll.
    unsafe { wcsto_core(nptr, endptr, base, true, true) as i64 as c_longlong }
}

/// C23 `wcstoull` (`__isoc23_wcstoull`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoull(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> c_ulonglong {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same contract as wcstoull.
    unsafe { wcsto_core(nptr, endptr, base, false, true) as c_ulonglong }
}

/// C23 `wcstoimax` (`__isoc23_wcstoimax`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoimax(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> intmax_t {
    // SAFETY: `nptr` and `endptr` honour the wcstol contract.
    unsafe { __isoc23_wcstoll(nptr, endptr, base) }
}

/// C23 `wcstoumax` (`__isoc23_wcstoumax`).
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoumax(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
) -> uintmax_t {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same contract.
    unsafe { __isoc23_wcstoull(nptr, endptr, base) }
}

/// Maps one wide unit to a byte for the number parsers: ASCII stays as-is,
/// the locale's wide radix becomes `.`, and its wide thousands separator (when
/// grouping is on) becomes `,`. Anything else ends the prefix.
fn map_wide_unit(cp: u32, radix_wc: u32, thou_wc: u32, group: bool) -> Option<u8> {
    if cp > 0 && cp < 0x80 {
        Some(cp as u8)
    } else if cp == radix_wc {
        Some(b'.')
    } else if group && thou_wc != 0 && cp == thou_wc {
        Some(b',')
    } else {
        None
    }
}

/// Length of the number-syntax prefix of wide string `nptr`: units that the
/// byte parsers understand under `nf` / `group`.
///
/// # Safety
///
/// `nptr` must be null or NUL-terminated.
unsafe fn wide_numeric_prefix_len(
    nptr: *const wchar_t,
    radix_wc: u32,
    thou_wc: u32,
    group: bool,
) -> usize {
    if nptr.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        // SAFETY: the caller guarantees a NUL terminator, which stops the scan.
        let raw_cp = unsafe { *nptr.add(len) };
        #[allow(
            clippy::unnecessary_cast,
            reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
        )]
        let cp = raw_cp as u32;
        if cp == 0 || map_wide_unit(cp, radix_wc, thou_wc, group).is_none() {
            return len;
        }
        len += 1;
    }
}

/// Copies `dst.len()` number-syntax units of wide string `nptr` into `dst`.
///
/// # Safety
///
/// `nptr` must have at least `dst.len()` readable units that
/// [`map_wide_unit`] accepts.
unsafe fn copy_wide_numeric(
    nptr: *const wchar_t,
    dst: &mut [u8],
    radix_wc: u32,
    thou_wc: u32,
    group: bool,
) {
    for (i, slot) in dst.iter_mut().enumerate() {
        #[allow(
            clippy::unnecessary_cast,
            reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
        )]
        // SAFETY: the caller guarantees `dst.len()` readable, mappable units.
        let cp = unsafe { *nptr.add(i) } as u32;
        *slot = map_wide_unit(cp, radix_wc, thou_wc, group).unwrap_or(b'?');
    }
}

/// Runs `parse` on the number-syntax prefix of wide string `nptr`.
///
/// Short prefixes use a stack buffer; longer ones are copied to a heap buffer so
/// that no digit is dropped, which would change both the value and `endptr`.
/// Returns `None` when that heap buffer cannot be allocated.
///
/// # Safety
///
/// `nptr` must be null or NUL-terminated.
unsafe fn with_wide_numeric_prefix<R>(
    nptr: *const wchar_t,
    radix_wc: u32,
    thou_wc: u32,
    group: bool,
    parse: impl FnOnce(&[u8]) -> R,
) -> Option<R> {
    // SAFETY: forwarded to the caller's contract.
    let len = unsafe { wide_numeric_prefix_len(nptr, radix_wc, thou_wc, group) };
    let mut stack = [0u8; 512];
    if len <= stack.len() {
        // SAFETY: the prefix has `len` readable, mappable units.
        unsafe { copy_wide_numeric(nptr, &mut stack[..len], radix_wc, thou_wc, group) };
        return Some(parse(&stack[..len]));
    }
    let heap = malloc(len).cast::<u8>();
    if heap.is_null() {
        return None;
    }
    // SAFETY: `heap` is a live allocation of `len` bytes that we own exclusively.
    let buf = unsafe { core::slice::from_raw_parts_mut(heap, len) };
    // SAFETY: the prefix has `len` readable, mappable units.
    unsafe { copy_wide_numeric(nptr, buf, radix_wc, thou_wc, group) };
    let out = parse(buf);
    // SAFETY: `heap` came from `malloc` above and is not used after this point.
    unsafe { free(heap.cast()) };
    Some(out)
}

/// The C locale's number syntax, used when a wide radix maps to `.` and a
/// wide thousands separator maps to `,`.
const WIDE_MAPPED_NF: NumFormat<'static> = NumFormat {
    radix: b".",
    thousands: b",",
    grouping: b"",
};

/// Runs `parse` on the mapped prefix of `nptr` under `loc`'s number syntax.
///
/// # Safety
///
/// `nptr` must be null or NUL-terminated.
unsafe fn with_wide_locale_prefix<R>(
    nptr: *const wchar_t,
    loc: &crate::locale::LocaleObject,
    group: bool,
    parse: impl FnOnce(&[u8], &NumFormat<'_>) -> R,
) -> Option<R> {
    let mut nf = loc.numeric_format();
    let (radix_wc, thou_wc) = loc.numeric_wide();
    // Grouping is only active when the locale defines a thousands separator.
    let group = group && !nf.thousands.is_empty();
    // SAFETY: forwarded with the caller's contract.
    unsafe {
        with_wide_numeric_prefix(nptr, radix_wc, thou_wc, group, |b| {
            // After mapping, the byte parsers see `.` and `,`.
            if radix_wc >= 0x80 || (group && thou_wc >= 0x80) {
                let mut mapped = WIDE_MAPPED_NF;
                mapped.grouping = nf.grouping;
                parse(b, &mapped)
            } else {
                // Keep the locale's byte separators when they already are ASCII.
                if !group {
                    nf.thousands = b"";
                }
                parse(b, &nf)
            }
        })
    }
}

/// Shared tail for `wcstod`/`wcstof`: sets `endptr` and `errno` from a parse result.
///
/// # Safety
///
/// `endptr` must be null or writable; `nptr` must be the string the prefix came from.
unsafe fn finish_wide_parse(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    consumed: usize,
    errno: Option<c_int>,
) {
    if !endptr.is_null() && !nptr.is_null() {
        // SAFETY: `consumed` units lie inside the NUL-terminated input, and `endptr` is writable.
        unsafe { *endptr = nptr.add(consumed).cast_mut() };
    }
    if let Some(err) = errno {
        set_errno(err);
    }
}

/// Parses wide string as `double` (`wcstod(3)`).
///
/// # Safety
///
/// `nptr` must be NUL-terminated; `endptr` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstod(nptr: *const wchar_t, endptr: *mut *mut wchar_t) -> c_double {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe { wcstod_in(nptr, endptr, crate::locale::active(), false) }
}

/// Shared body of `wcstod` / `wcstod_l` / `__wcstod_internal`.
///
/// # Safety
///
/// `nptr` must be NUL-terminated; `endptr` must be null or writable.
unsafe fn wcstod_in(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    loc: &crate::locale::LocaleObject,
    group: bool,
) -> c_double {
    // SAFETY: `nptr` is NUL-terminated per the caller's contract.
    let Some(parsed) = (unsafe {
        with_wide_locale_prefix(nptr, loc, group, |b, nf| {
            parse_f64_with(b, current_round_mode(), nf, group)
        })
    }) else {
        // SAFETY: `endptr` is null or writable; `nptr` is the input string.
        unsafe { finish_wide_parse(nptr, endptr, 0, Some(ENOMEM)) };
        return 0.0;
    };
    raise_conversion_flags(parsed.status);
    // SAFETY: `parsed.consumed` is within the prefix, which lies inside `nptr`.
    unsafe { finish_wide_parse(nptr, endptr, parsed.consumed, parsed.errno) };
    parsed.value
}

/// Parses wide string as `float` (`wcstof(3)`).
///
/// # Safety
///
/// See [`wcstod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof(nptr: *const wchar_t, endptr: *mut *mut wchar_t) -> c_float {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe { wcstof_in(nptr, endptr, crate::locale::active(), false) }
}

/// Shared body of `wcstof` / `wcstof_l` / `__wcstof_internal`.
///
/// # Safety
///
/// See [`wcstod_in`].
unsafe fn wcstof_in(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    loc: &crate::locale::LocaleObject,
    group: bool,
) -> c_float {
    // SAFETY: `nptr` is NUL-terminated per the caller's contract.
    let Some(parsed) = (unsafe {
        with_wide_locale_prefix(nptr, loc, group, |b, nf| {
            parse_f32_with(b, current_round_mode(), nf, group)
        })
    }) else {
        // SAFETY: `endptr` is null or writable; `nptr` is the input string.
        unsafe { finish_wide_parse(nptr, endptr, 0, Some(ENOMEM)) };
        return 0.0;
    };
    raise_conversion_flags(parsed.status);
    // SAFETY: `parsed.consumed` is within the prefix, which lies inside `nptr`.
    unsafe { finish_wide_parse(nptr, endptr, parsed.consumed, parsed.errno) };
    parsed.value
}

/// `wcstof32` (C23 / TS 18661-3): same as [`wcstof`] for binary32.
///
/// # Safety
///
/// See [`wcstod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof32(nptr: *const wchar_t, endptr: *mut *mut wchar_t) -> c_float {
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcstof(nptr, endptr) }
}

/// `wcstof64` / `wcstof32x` (C23 / TS 18661-3): same as [`wcstod`] for binary64.
///
/// # Safety
///
/// See [`wcstod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof64(nptr: *const wchar_t, endptr: *mut *mut wchar_t) -> c_double {
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcstod(nptr, endptr) }
}

/// `wcstof32x` (C23 / TS 18661-3): same as [`wcstod`].
///
/// # Safety
///
/// See [`wcstod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof32x(nptr: *const wchar_t, endptr: *mut *mut wchar_t) -> c_double {
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcstod(nptr, endptr) }
}

/// `wcstod_l` (glibc): `wcstod` with the `LC_NUMERIC` syntax of `loc`.
///
/// # Safety
///
/// See [`wcstod`]; `loc` must be `LC_GLOBAL_LOCALE` or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstod_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    loc: locale_t,
) -> c_double {
    // SAFETY: `loc` is valid per the caller's contract.
    let obj = unsafe { crate::locale::object_of(loc) };
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcstod_in(nptr, endptr, obj, false) }
}

/// `wcstof_l` (glibc): `wcstof` with the `LC_NUMERIC` syntax of `loc`.
///
/// # Safety
///
/// See [`wcstod_l`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    loc: locale_t,
) -> c_float {
    // SAFETY: `loc` is valid per the caller's contract.
    let obj = unsafe { crate::locale::object_of(loc) };
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcstof_in(nptr, endptr, obj, false) }
}

/// glibc-internal `__wcstod_internal`: `wcstod` with a locale-grouping flag.
///
/// # Safety
///
/// See [`wcstod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstod_internal(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    group: c_int,
) -> c_double {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe { wcstod_in(nptr, endptr, crate::locale::active(), group != 0) }
}

/// glibc-internal `__wcstof_internal`: `wcstof` with a locale-grouping flag.
///
/// # Safety
///
/// See [`wcstod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstof_internal(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    group: c_int,
) -> c_float {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe { wcstof_in(nptr, endptr, crate::locale::active(), group != 0) }
}

c_function_alias! {
    "__wcstod_l" => wcstod_l,
    "__wcstof_l" => wcstof_l,
    "wcstof32_l" => wcstof_l,
    "wcstof64_l" => wcstod_l,
    "wcstof32x_l" => wcstod_l,
}

/// `wcstold_l` on `aarch64`: `wcstold` under the `LC_NUMERIC` syntax of `loc`.
///
/// # Safety
///
/// See [`wcstod_l`].
#[cfg(target_arch = "aarch64")]
#[allow(improper_ctypes_definitions)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstold_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    loc: locale_t,
) -> core::arch::aarch64::uint64x2_t {
    // SAFETY: temporarily installs `loc` for this thread's numeric syntax.
    let old = unsafe { crate::locale::uselocale(loc) };
    // SAFETY: forwarded under this function's contract.
    let value = unsafe { purelibc_arch::ldbl::wcstold(nptr, endptr) };
    // SAFETY: restore the prior thread locale.
    let _ = unsafe { crate::locale::uselocale(old) };
    value
}

#[cfg(target_arch = "aarch64")]
c_function_alias! {
    "__wcstold_l" => wcstold_l,
    "wcstof64x_l" => wcstold_l,
    "wcstof128_l" => wcstold_l,
}

// ---------------------------------------------------------------------------
// Wide integer parsing under an explicit locale (glibc `wcstol_l` family).
// ---------------------------------------------------------------------------

/// Parses a wide integer under `loc`, optionally with thousands grouping.
///
/// # Safety
///
/// `nptr` must be NUL-terminated; `endptr` must be null or writable.
unsafe fn wcsto_int_in(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    loc: &crate::locale::LocaleObject,
    group: bool,
    signed: bool,
) -> u64 {
    // SAFETY: `nptr` is NUL-terminated per the caller's contract.
    let Some(parsed) = (unsafe {
        with_wide_locale_prefix(nptr, loc, group, |b, nf| {
            purelibc_core::strtol::parse_u64_grouped(b, base, signed, false, nf)
        })
    }) else {
        // SAFETY: `endptr` is null or writable; `nptr` is the input string.
        unsafe { finish_wide_parse(nptr, endptr, 0, Some(ENOMEM)) };
        return 0;
    };
    // SAFETY: `parsed.consumed` is within the prefix, which lies inside `nptr`.
    unsafe { finish_wide_parse(nptr, endptr, parsed.consumed, parsed.errno) };
    parsed.value
}

/// `wcstol_l` (glibc): `wcstol` under an explicit locale.
///
/// # Safety
///
/// See [`wcstol`]; `loc` must be `LC_GLOBAL_LOCALE` or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstol_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    loc: locale_t,
) -> c_long {
    // SAFETY: `loc` is valid per the caller's contract.
    let obj = unsafe { crate::locale::object_of(loc) };
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcsto_int_in(nptr, endptr, base, obj, false, true) as c_long }
}

/// `wcstoul_l` (glibc): `wcstoul` under an explicit locale.
///
/// # Safety
///
/// See [`wcstol_l`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoul_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    loc: locale_t,
) -> c_ulong {
    // SAFETY: `loc` is valid per the caller's contract.
    let obj = unsafe { crate::locale::object_of(loc) };
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcsto_int_in(nptr, endptr, base, obj, false, false) as c_ulong }
}

/// `wcstoll_l` (glibc): `wcstoll` under an explicit locale.
///
/// # Safety
///
/// See [`wcstol_l`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoll_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    loc: locale_t,
) -> c_longlong {
    // SAFETY: `loc` is valid per the caller's contract.
    let obj = unsafe { crate::locale::object_of(loc) };
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcsto_int_in(nptr, endptr, base, obj, false, true) as c_longlong }
}

/// `wcstoull_l` (glibc): `wcstoull` under an explicit locale.
///
/// # Safety
///
/// See [`wcstol_l`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoull_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    loc: locale_t,
) -> c_ulonglong {
    // SAFETY: `loc` is valid per the caller's contract.
    let obj = unsafe { crate::locale::object_of(loc) };
    // SAFETY: forwarded with the caller's contract.
    unsafe { wcsto_int_in(nptr, endptr, base, obj, false, false) as c_ulonglong }
}

/// glibc-internal `__wcstol_internal`: `wcstol` with a locale-grouping flag.
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstol_internal(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    group: c_int,
) -> c_long {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe {
        wcsto_int_in(
            nptr,
            endptr,
            base,
            crate::locale::active(),
            group != 0,
            true,
        ) as c_long
    }
}

/// glibc-internal `__wcstoul_internal`: `wcstoul` with a locale-grouping flag.
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoul_internal(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    group: c_int,
) -> c_ulong {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe {
        wcsto_int_in(
            nptr,
            endptr,
            base,
            crate::locale::active(),
            group != 0,
            false,
        ) as c_ulong
    }
}

/// glibc-internal `__wcstoll_internal`: `wcstoll` with a locale-grouping flag.
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoll_internal(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    group: c_int,
) -> c_longlong {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe {
        wcsto_int_in(
            nptr,
            endptr,
            base,
            crate::locale::active(),
            group != 0,
            true,
        ) as c_longlong
    }
}

/// glibc-internal `__wcstoull_internal`: `wcstoull` with a locale-grouping flag.
///
/// # Safety
///
/// See [`wcstol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoull_internal(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    group: c_int,
) -> c_ulonglong {
    // SAFETY: forwarded with the caller's contract and the active locale.
    unsafe {
        wcsto_int_in(
            nptr,
            endptr,
            base,
            crate::locale::active(),
            group != 0,
            false,
        ) as c_ulonglong
    }
}

c_function_alias! {
    "__wcstol_l" => wcstol_l,
    "__wcstoul_l" => wcstoul_l,
    "__wcstoll_l" => wcstoll_l,
    "__wcstoull_l" => wcstoull_l,
}

/// C23 `wcstol_l` (`__isoc23_wcstol_l`): binary-prefix aware, locale ignored.
///
/// # Safety
///
/// See [`__isoc23_wcstol`]; `loc` is unused.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstol_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    _loc: locale_t,
) -> c_long {
    // SAFETY: forwarded with the caller's contract.
    unsafe { __isoc23_wcstol(nptr, endptr, base) }
}

/// C23 `wcstoul_l` (`__isoc23_wcstoul_l`).
///
/// # Safety
///
/// See [`__isoc23_wcstoul`]; `loc` is unused.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoul_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    _loc: locale_t,
) -> c_ulong {
    // SAFETY: forwarded with the caller's contract.
    unsafe { __isoc23_wcstoul(nptr, endptr, base) }
}

/// C23 `wcstoll_l` (`__isoc23_wcstoll_l`).
///
/// # Safety
///
/// See [`__isoc23_wcstoll`]; `loc` is unused.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoll_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    _loc: locale_t,
) -> c_longlong {
    // SAFETY: forwarded with the caller's contract.
    unsafe { __isoc23_wcstoll(nptr, endptr, base) }
}

/// C23 `wcstoull_l` (`__isoc23_wcstoull_l`).
///
/// # Safety
///
/// See [`__isoc23_wcstoull`]; `loc` is unused.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wcstoull_l(
    nptr: *const wchar_t,
    endptr: *mut *mut wchar_t,
    base: c_int,
    _loc: locale_t,
) -> c_ulonglong {
    // SAFETY: forwarded with the caller's contract.
    unsafe { __isoc23_wcstoull(nptr, endptr, base) }
}

// ---------------------------------------------------------------------------
// Wide stdio (vswprintf / swprintf / fwprintf / wprintf / fgetwc / fputwc)
// ---------------------------------------------------------------------------

struct Utf8GrowSink {
    stack: [u8; 512],
    heap: *mut u8,
    cap: usize,
    len: usize,
    chars: usize,
    failed: bool,
}

impl Utf8GrowSink {
    fn new() -> Self {
        Self {
            stack: [0; 512],
            heap: null_mut(),
            cap: 512,
            len: 0,
            chars: 0,
            failed: false,
        }
    }

    fn as_slice(&self) -> &[u8] {
        if self.heap.is_null() {
            &self.stack[..self.len]
        } else {
            // SAFETY: `self.heap` holds `self.len` initialized bytes.
            unsafe { core::slice::from_raw_parts(self.heap, self.len) }
        }
    }
}

impl Drop for Utf8GrowSink {
    fn drop(&mut self) {
        if !self.heap.is_null() {
            // SAFETY: `self.heap` came from `malloc`/`realloc`.
            unsafe { free(self.heap.cast()) };
        }
    }
}

impl PrintSink for Utf8GrowSink {
    fn numeric(&self) -> purelibc_core::strtod::NumFormat<'static> {
        purelibc_arch::numfmt::current_numeric_format()
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        if self.failed {
            return;
        }
        let Some(needed) = self.len.checked_add(bytes.len()) else {
            self.failed = true;
            return;
        };
        if needed > self.cap {
            let mut new_cap = self.cap;
            while new_cap < needed {
                new_cap = new_cap.saturating_mul(2);
            }
            let next_heap = if self.heap.is_null() {
                let p = malloc(new_cap).cast::<u8>();
                if !p.is_null() {
                    // SAFETY: copying existing stack prefix to new heap allocation.
                    unsafe { core::ptr::copy_nonoverlapping(self.stack.as_ptr(), p, self.len) };
                }
                p
            } else {
                // SAFETY: `self.heap` came from `malloc`/`realloc`.
                unsafe { realloc(self.heap.cast(), new_cap) }.cast::<u8>()
            };
            if next_heap.is_null() {
                self.failed = true;
                return;
            }
            self.heap = next_heap;
            self.cap = new_cap;
        }
        if self.heap.is_null() {
            self.stack[self.len..needed].copy_from_slice(bytes);
        } else {
            // SAFETY: `needed <= self.cap` in heap buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.heap.add(self.len), bytes.len())
            };
        }
        for &b in bytes {
            if (b & 0xc0) != 0x80 {
                self.chars += 1;
            }
        }
        self.len = needed;
    }

    fn written(&self) -> usize {
        self.chars
    }

    fn failed(&self) -> bool {
        self.failed
    }
}

fn encode_wide_cstr_to_utf8(fmt: *const wchar_t, sink: &mut Utf8GrowSink) -> bool {
    if fmt.is_null() {
        return false;
    }
    let utf8 = is_utf8_locale();
    let mut i = 0usize;
    let mut buf = [0u8; 4];
    loop {
        // SAFETY: `fmt` is NUL-terminated per caller contract.
        let raw_wc = unsafe { *fmt.add(i) };
        #[allow(
            clippy::unnecessary_cast,
            reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
        )]
        let wc = raw_wc as u32;
        if wc == 0 {
            break;
        }
        let Some(n) = wcrtomb_slice_locale(wc, utf8, &mut buf) else {
            set_errno(EILSEQ);
            return false;
        };
        sink.write_bytes(&buf[..n]);
        if sink.failed {
            return false;
        }
        i += 1;
    }
    true
}

/// Formats wide output into wide buffer `wcs` up to `maxlen` (`vswprintf(3)`).
///
/// # Safety
///
/// `wcs` must be writable for `maxlen` `wchar_t`s; `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vswprintf(
    wcs: *mut wchar_t,
    maxlen: size_t,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vswprintf_mode(wcs, maxlen, format, ap, false) }
}

/// glibc's `PRINTF_FORTIFY` state for the wide format `format` when `fortify`
/// is set: the `%n` check covers the caller's wide string, terminator included.
///
/// # Safety
///
/// `format` must be a NUL-terminated wide string.
unsafe fn wide_fortify(format: *const wchar_t, fortify: bool) -> Option<Fortify> {
    if !fortify {
        return None;
    }
    // SAFETY: `format` is NUL-terminated per the caller contract.
    let units = unsafe { wcslen(format) } + 1;
    Fortify::new(
        true,
        format.cast::<u8>(),
        units.saturating_mul(core::mem::size_of::<wchar_t>()),
    )
}

/// [`vswprintf`] with glibc's `PRINTF_FORTIFY` checks when `fortify` is set.
///
/// # Safety
///
/// See [`vswprintf`].
pub(crate) unsafe fn vswprintf_mode(
    wcs: *mut wchar_t,
    maxlen: size_t,
    format: *const wchar_t,
    ap: VaList<'_>,
    fortify: bool,
) -> c_int {
    if maxlen == 0 || wcs.is_null() || format.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let mut fmt_utf8 = Utf8GrowSink::new();
    if !encode_wide_cstr_to_utf8(format, &mut fmt_utf8) {
        return -1;
    }
    let mut out_utf8 = Utf8GrowSink::new();
    let mut args = VaPrintArgs {
        orig: ap.clone(),
        ap,
        wide_target: true,
        // SAFETY: `format` is a non-null NUL-terminated wide string.
        fortify: unsafe { wide_fortify(format, fortify) },
    };
    if let Err(err_opt) = printf_core(&mut out_utf8, fmt_utf8.as_slice(), &mut args, &mut |emit| {
        let err = get_errno();
        // SAFETY: `strerror` returns a static NUL-terminated buffer.
        let s = unsafe { cstr(crate::string::strerror(err)) }.unwrap_or(b"");
        emit(s);
    }) {
        if let Some(err) = err_opt {
            set_errno(err);
        }
        return -1;
    }

    let utf8 = is_utf8_locale();
    let bytes = out_utf8.as_slice();
    let mut pos = 0usize;
    let mut wcount = 0usize;
    let mut st = mbstate_t::default();
    while pos < bytes.len() {
        let rem = if utf8 { (bytes.len() - pos).min(4) } else { 1 };
        match mbrtowc_slice_locale(&mut st, &bytes[pos..pos + rem], utf8) {
            MbDecode::Char(used, cp) => {
                if wcount + 1 >= maxlen {
                    // SAFETY: `maxlen >= 1` checked above.
                    unsafe { *wcs.add(maxlen - 1) = 0 };
                    set_errno(EOVERFLOW);
                    return -1;
                }
                // SAFETY: `wcount + 1 < maxlen`.
                unsafe { *wcs.add(wcount) = cp as wchar_t };
                wcount += 1;
                pos += used;
            }
            MbDecode::Nul => {
                if wcount + 1 >= maxlen {
                    // SAFETY: `maxlen >= 1`.
                    unsafe { *wcs.add(maxlen - 1) = 0 };
                    set_errno(EOVERFLOW);
                    return -1;
                }
                // SAFETY: `wcount + 1 < maxlen`.
                unsafe { *wcs.add(wcount) = 0 };
                wcount += 1;
                pos += 1;
            }
            MbDecode::Incomplete | MbDecode::Invalid => {
                set_errno(EILSEQ);
                return -1;
            }
        }
    }
    // SAFETY: `wcount < maxlen`.
    unsafe { *wcs.add(wcount) = 0 };
    wcount as c_int
}

/// Variadic formatted wide string write (`swprintf(3)`).
///
/// # Safety
///
/// See [`vswprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn swprintf(
    wcs: *mut wchar_t,
    maxlen: size_t,
    format: *const wchar_t,
    ap: ...
) -> c_int {
    // SAFETY: forwarding variadic arguments to `vswprintf`.
    unsafe { vswprintf(wcs, maxlen, format, ap) }
}

/// Opens a dynamically growing wide-character memory stream (`open_wmemstream(3)`).
///
/// # Safety
///
/// `ptr` and `sizeloc` must remain valid until `fclose` is called on the returned stream.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn open_wmemstream(
    ptr: *mut *mut wchar_t,
    sizeloc: *mut size_t,
) -> *mut FILE {
    // SAFETY: `ptr` and `sizeloc` validity guaranteed by caller.
    unsafe { open_wmemstream_file(ptr.cast(), sizeloc) }
}

/// Gets or sets the orientation of `stream` (`fwide(3)`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fwide(stream: *mut FILE, mode: c_int) -> c_int {
    if stream.is_null() {
        return 0;
    }
    // SAFETY: `stream` is valid per caller contract.
    unsafe {
        (*stream).lock();
        let res = (*stream).set_orient(mode);
        (*stream).unlock();
        res
    }
}

/// Writes wide character `wc` to `stream` (`fputwc(3)`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
/// Writes `wc` to the locked (or exclusively owned) stream `f`.
///
/// # Safety
///
/// The caller holds the stream lock or owns `f` exclusively.
unsafe fn fputwc_inner(wc: wchar_t, f: &mut FILE) -> wint_t {
    #[allow(
        clippy::unnecessary_cast,
        reason = "wchar_t is i32 on x86_64 and u32 on aarch64"
    )]
    let wcu = wc as u32;
    f.ensure_wide_orient();
    if f.is_wmem() {
        // SAFETY: forwarded caller contract.
        let ok = unsafe { fputwc_wmem_unlocked(f, wcu) };
        return if ok { wcu } else { WEOF };
    }
    let mut buf = [0u8; 4];
    let Some(n) = wcrtomb_slice_locale(wcu, is_utf8_locale(), &mut buf) else {
        set_errno(EILSEQ);
        return WEOF;
    };
    for &b in &buf[..n] {
        // SAFETY: forwarded caller contract.
        if unsafe { fputc_unlocked_inner(f, c_int::from(b)) } == EOF {
            return WEOF;
        }
    }
    wcu
}

/// Wide overflow helper (`__woverflow`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __woverflow(stream: *mut FILE, wc: wint_t) -> wint_t {
    // SAFETY: forwarded to unlocked `fputwc`.
    unsafe { fputwc_unlocked(wc as wchar_t, stream) }
}

/// Wide uflow helper (`__wuflow`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wuflow(stream: *mut FILE) -> wint_t {
    // SAFETY: forwarded to unlocked `fgetwc`.
    unsafe { fgetwc_unlocked(stream) }
}

/// Wide underflow helper (`__wunderflow`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __wunderflow(stream: *mut FILE) -> wint_t {
    // SAFETY: same contract as `__wuflow`.
    unsafe { __wuflow(stream) }
}

/// Writes wide character `wc` to `stream` (`fputwc(3)`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputwc(wc: wchar_t, stream: *mut FILE) -> wint_t {
    if stream.is_null() {
        set_errno(EINVAL);
        return WEOF;
    }
    // SAFETY: `stream` is valid per caller contract.
    unsafe {
        (*stream).lock();
        let r = fputwc_inner(wc, &mut *stream);
        (*stream).unlock();
        r
    }
}

/// [`fputwc`] without taking the stream lock (`fputwc_unlocked(3)`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE` the caller has locked or owns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputwc_unlocked(wc: wchar_t, stream: *mut FILE) -> wint_t {
    if stream.is_null() {
        set_errno(EINVAL);
        return WEOF;
    }
    // SAFETY: the caller has exclusive access to `stream`.
    unsafe {
        (*stream).enter();
        let r = fputwc_inner(wc, &mut *stream);
        (*stream).leave();
        r
    }
}

/// Alias for [`fputwc`] (`putwc(3)`).
///
/// # Safety
///
/// See [`fputwc`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putwc(wc: wchar_t, stream: *mut FILE) -> wint_t {
    // SAFETY: identical contract to `fputwc`.
    unsafe { fputwc(wc, stream) }
}

/// Alias for [`fputwc_unlocked`] (`putwc_unlocked(3)`).
///
/// # Safety
///
/// See [`fputwc_unlocked`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putwc_unlocked(wc: wchar_t, stream: *mut FILE) -> wint_t {
    // SAFETY: identical contract to `fputwc_unlocked`.
    unsafe { fputwc_unlocked(wc, stream) }
}

/// Writes wide character `wc` to `stdout` (`putwchar(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn putwchar(wc: wchar_t) -> wint_t {
    // SAFETY: `stdout` is always a valid global `FILE` pointer.
    unsafe { fputwc(wc, stdout) }
}

/// [`putwchar`] without taking the stream lock (`putwchar_unlocked(3)`).
///
/// # Safety
///
/// The caller must have locked `stdout` or own it exclusively.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn putwchar_unlocked(wc: wchar_t) -> wint_t {
    // SAFETY: `stdout` is always a valid global `FILE` pointer.
    unsafe { fputwc_unlocked(wc, stdout) }
}

/// Reads the next wide character from the locked (or exclusively owned) stream `f`.
///
/// # Safety
///
/// The caller holds the stream lock or owns `f` exclusively.
pub(crate) unsafe fn fgetwc_inner(f: &mut FILE) -> wint_t {
    f.ensure_wide_orient();
    if f.is_wmem() {
        // SAFETY: forwarded caller contract.
        return unsafe { fgetwc_wmem_unlocked(f) }.unwrap_or(WEOF);
    }
    let utf8 = is_utf8_locale();
    let mut st = mbstate_t::default();
    let limit = if utf8 { 4 } else { 1 };
    for _ in 0..limit {
        // SAFETY: forwarded caller contract.
        let ch = unsafe { fgetc_unlocked_inner(f) };
        if ch == EOF {
            if st.__count != 0 {
                set_errno(EILSEQ);
            }
            return WEOF;
        }
        let b = [ch as u8];
        match mbrtowc_slice_locale(&mut st, &b, utf8) {
            MbDecode::Nul => return 0,
            MbDecode::Char(_, cp) => return cp,
            MbDecode::Incomplete => continue,
            MbDecode::Invalid => {
                set_errno(EILSEQ);
                return WEOF;
            }
        }
    }
    set_errno(EILSEQ);
    WEOF
}

/// Reads next wide character from `stream` (`fgetwc(3)`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetwc(stream: *mut FILE) -> wint_t {
    if stream.is_null() {
        set_errno(EINVAL);
        return WEOF;
    }
    // SAFETY: `stream` is valid per caller contract.
    unsafe {
        (*stream).lock();
        let r = fgetwc_inner(&mut *stream);
        (*stream).unlock();
        r
    }
}

/// [`fgetwc`] without taking the stream lock (`fgetwc_unlocked(3)`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE` the caller has locked or owns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetwc_unlocked(stream: *mut FILE) -> wint_t {
    if stream.is_null() {
        set_errno(EINVAL);
        return WEOF;
    }
    // SAFETY: the caller has exclusive access to `stream`.
    unsafe {
        (*stream).enter();
        let r = fgetwc_inner(&mut *stream);
        (*stream).leave();
        r
    }
}

/// Alias for [`fgetwc`] (`getwc(3)`).
///
/// # Safety
///
/// See [`fgetwc`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getwc(stream: *mut FILE) -> wint_t {
    // SAFETY: identical contract to `fgetwc`.
    unsafe { fgetwc(stream) }
}

/// Alias for [`fgetwc_unlocked`] (`getwc_unlocked(3)`).
///
/// # Safety
///
/// See [`fgetwc_unlocked`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getwc_unlocked(stream: *mut FILE) -> wint_t {
    // SAFETY: identical contract to `fgetwc_unlocked`.
    unsafe { fgetwc_unlocked(stream) }
}

/// Reads next wide character from `stdin` (`getwchar(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getwchar() -> wint_t {
    // SAFETY: `stdin` is always a valid global `FILE` pointer.
    unsafe { fgetwc(crate::stdio::stdin) }
}

/// [`getwchar`] without taking the stream lock (`getwchar_unlocked(3)`).
///
/// # Safety
///
/// The caller must have locked `stdin` or own it exclusively.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getwchar_unlocked() -> wint_t {
    // SAFETY: `stdin` is always a valid global `FILE` pointer.
    unsafe { fgetwc_unlocked(crate::stdio::stdin) }
}

/// Pushes wide character back onto `stream` (`ungetwc(3)`).
///
/// # Safety
///
/// `stream` must point to a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ungetwc(wc: wint_t, stream: *mut FILE) -> wint_t {
    if wc == WEOF || stream.is_null() {
        return WEOF;
    }
    let mut buf = [0u8; 4];
    let Some(n) = wcrtomb_slice_locale(wc, is_utf8_locale(), &mut buf) else {
        return WEOF;
    };
    // SAFETY: `stream` is valid per caller contract.
    if unsafe { unget_wide_bytes_file(stream, &buf[..n]) } {
        wc
    } else {
        WEOF
    }
}

/// Writes wide string `ws` to `stream` (`fputws(3)`).
///
/// # Safety
///
/// `ws` must be NUL-terminated; `stream` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
/// Writes the NUL-terminated `ws` to the locked (or exclusively owned) stream `f`.
///
/// # Safety
///
/// `ws` is NUL-terminated; the caller holds the stream lock or owns `f`.
unsafe fn fputws_inner(ws: *const wchar_t, f: &mut FILE) -> c_int {
    let mut i = 0usize;
    loop {
        // SAFETY: `ws` is NUL-terminated.
        let wc = unsafe { *ws.add(i) };
        if wc == 0 {
            return 0;
        }
        // SAFETY: forwarded caller contract.
        if unsafe { fputwc_inner(wc, f) } == WEOF {
            return EOF;
        }
        i += 1;
    }
}

/// Writes wide string `ws` to `stream` (`fputws(3)`).
///
/// # Safety
///
/// `ws` must be NUL-terminated; `stream` must be a valid `FILE`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputws(ws: *const wchar_t, stream: *mut FILE) -> c_int {
    if ws.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return EOF;
    }
    // SAFETY: `stream` is valid; `ws` is NUL-terminated.
    unsafe {
        (*stream).lock();
        let r = fputws_inner(ws, &mut *stream);
        (*stream).unlock();
        r
    }
}

/// [`fputws`] without taking the stream lock (`fputws_unlocked(3)`).
///
/// # Safety
///
/// `ws` must be NUL-terminated; `stream` must be a valid `FILE` the caller has
/// locked or owns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fputws_unlocked(ws: *const wchar_t, stream: *mut FILE) -> c_int {
    if ws.is_null() || stream.is_null() {
        set_errno(EINVAL);
        return EOF;
    }
    // SAFETY: the caller has exclusive access to `stream`; `ws` is NUL-terminated.
    unsafe {
        (*stream).enter();
        let r = fputws_inner(ws, &mut *stream);
        (*stream).leave();
        r
    }
}

/// glibc's `_IO_getwline(f, ws, max, L'\n', 1)`: reads up to `max` wide
/// characters into `ws`, stopping after a newline (which is stored). Returns
/// the number stored; no terminator is written.
///
/// # Safety
///
/// `ws` is writable for `max` wide characters; the caller holds the stream lock
/// or owns `f`.
pub(crate) unsafe fn getwline(f: &mut FILE, ws: *mut wchar_t, max: usize) -> usize {
    let mut count = 0usize;
    while count < max {
        // SAFETY: forwarded caller contract.
        let w = unsafe { fgetwc_inner(f) };
        if w == WEOF {
            break;
        }
        // SAFETY: `count < max`.
        unsafe { *ws.add(count) = w as wchar_t };
        count += 1;
        if w == u32::from(b'\n') {
            break;
        }
    }
    count
}

/// Reads at most `n - 1` wide characters, up to and including a newline, from
/// the locked (or exclusively owned) stream `f`.
///
/// # Safety
///
/// `ws` is writable for `n` wide characters (`n > 0`); the caller holds the
/// stream lock or owns `f`.
unsafe fn fgetws_inner(ws: *mut wchar_t, n: c_int, f: &mut FILE) -> *mut wchar_t {
    // SAFETY: `n > 0` and `ws` holds `n` wide characters.
    let count = unsafe { getwline(f, ws, (n - 1) as usize) };
    if count == 0 && n > 1 {
        return null_mut();
    }
    // SAFETY: `count <= n - 1`.
    unsafe { *ws.add(count) = 0 };
    ws
}

/// Reads up to `n - 1` wide characters or newline from `stream` (`fgetws(3)`).
///
/// # Safety
///
/// `ws` must be writable for `n` `wchar_t`s; `stream` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetws(ws: *mut wchar_t, n: c_int, stream: *mut FILE) -> *mut wchar_t {
    if ws.is_null() || n <= 0 || stream.is_null() {
        return null_mut();
    }
    // SAFETY: `stream` is valid; `ws` holds `n` wide characters.
    unsafe {
        (*stream).lock();
        let r = fgetws_inner(ws, n, &mut *stream);
        (*stream).unlock();
        r
    }
}

/// [`fgetws`] without taking the stream lock (`fgetws_unlocked(3)`).
///
/// # Safety
///
/// `ws` must be writable for `n` `wchar_t`s; `stream` must be a valid `FILE`
/// the caller has locked or owns.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fgetws_unlocked(
    ws: *mut wchar_t,
    n: c_int,
    stream: *mut FILE,
) -> *mut wchar_t {
    if ws.is_null() || n <= 0 || stream.is_null() {
        return null_mut();
    }
    // SAFETY: the caller has exclusive access to `stream`; `ws` holds `n` wide characters.
    unsafe {
        (*stream).enter();
        let r = fgetws_inner(ws, n, &mut *stream);
        (*stream).leave();
        r
    }
}

/// Formatted wide output to `stream` (`vfwprintf(3)`).
///
/// # Safety
///
/// `stream` must be a valid `FILE`; `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vfwprintf(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded caller contract.
    unsafe { vfwprintf_mode(stream, format, ap, false) }
}

/// [`vfwprintf`] with glibc's `PRINTF_FORTIFY` checks when `fortify` is set.
///
/// # Safety
///
/// See [`vfwprintf`].
pub(crate) unsafe fn vfwprintf_mode(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: VaList<'_>,
    fortify: bool,
) -> c_int {
    if stream.is_null() || format.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let mut fmt_utf8 = Utf8GrowSink::new();
    if !encode_wide_cstr_to_utf8(format, &mut fmt_utf8) {
        return -1;
    }
    let mut out_utf8 = Utf8GrowSink::new();
    let mut args = VaPrintArgs {
        orig: ap.clone(),
        ap,
        wide_target: true,
        // SAFETY: `format` is a non-null NUL-terminated wide string.
        fortify: unsafe { wide_fortify(format, fortify) },
    };
    if let Err(err_opt) = printf_core(&mut out_utf8, fmt_utf8.as_slice(), &mut args, &mut |emit| {
        let err = get_errno();
        // SAFETY: `strerror` returns a static NUL-terminated buffer.
        let s = unsafe { cstr(crate::string::strerror(err)) }.unwrap_or(b"");
        emit(s);
    }) {
        if let Some(err) = err_opt {
            set_errno(err);
        }
        return -1;
    }
    // SAFETY: `stream` is valid per caller contract.
    unsafe {
        (*stream).lock();
        let f = &mut *stream;
        f.ensure_wide_orient();
        if f.is_wmem() {
            let utf8 = is_utf8_locale();
            let bytes = out_utf8.as_slice();
            let mut pos = 0usize;
            let mut st = mbstate_t::default();
            while pos < bytes.len() {
                let rem = if utf8 { (bytes.len() - pos).min(4) } else { 1 };
                match mbrtowc_slice_locale(&mut st, &bytes[pos..pos + rem], utf8) {
                    MbDecode::Char(used, cp) => {
                        if !fputwc_wmem_unlocked(f, cp) {
                            f.unlock();
                            return -1;
                        }
                        pos += used;
                    }
                    MbDecode::Nul => {
                        if !fputwc_wmem_unlocked(f, 0) {
                            f.unlock();
                            return -1;
                        }
                        pos += 1;
                    }
                    MbDecode::Incomplete | MbDecode::Invalid => {
                        f.unlock();
                        set_errno(EILSEQ);
                        return -1;
                    }
                }
            }
        } else {
            for &b in out_utf8.as_slice() {
                if fputc_unlocked_inner(f, c_int::from(b)) == EOF {
                    f.unlock();
                    return -1;
                }
            }
        }
        f.unlock();
    }
    out_utf8.chars as c_int
}

/// Variadic formatted wide output to `stream` (`fwprintf(3)`).
///
/// # Safety
///
/// See [`vfwprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fwprintf(stream: *mut FILE, format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: forwarding variadic args to `vfwprintf`.
    unsafe { vfwprintf(stream, format, ap) }
}

/// Formatted wide output to `stdout` (`vwprintf(3)`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vwprintf(format: *const wchar_t, ap: VaList<'_>) -> c_int {
    // SAFETY: `stdout` is always a valid `FILE`.
    unsafe { vfwprintf(stdout, format, ap) }
}

/// Variadic formatted wide output to `stdout` (`wprintf(3)`).
///
/// # Safety
///
/// See [`vwprintf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wprintf(format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: forwarding variadic args to `vwprintf`.
    unsafe { vwprintf(format, ap) }
}

/// Formatted wide input from `stream` (`vfwscanf(3)`).
///
/// # Safety
///
/// `stream` must be an open `FILE`; `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vfwscanf(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded with pre-C23 mode.
    unsafe { vfwscanf_mode(stream, format, ap, false) }
}

/// `vfwscanf` with explicit C23 mode (`c23` enables `0b` in `%i`).
///
/// # Safety
///
/// Same as [`vfwscanf`].
unsafe fn vfwscanf_mode(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: VaList<'_>,
    c23: bool,
) -> c_int {
    if stream.is_null() || format.is_null() {
        set_errno(EINVAL);
        return EOF;
    }
    let mut fmt_utf8 = Utf8GrowSink::new();
    if !encode_wide_cstr_to_utf8(format, &mut fmt_utf8) {
        return EOF;
    }
    // SAFETY: `stream` is valid per caller's contract.
    unsafe {
        (*stream).lock();
        (*stream).ensure_wide_orient();
        let mut src = FileScan {
            file: &mut *stream,
            count: 0,
            look_buf: [0; 64],
            look_len: 0,
            wide: true,
        };
        let mut out = VaScanOut {
            ap,
            cur_buf: null_mut(),
            einval_code: 0,
        };
        let rc =
            scanf_core_c23(&mut src, fmt_utf8.as_slice(), &mut out, usize::MAX, c23).unwrap_or(EOF);
        if out.einval_code != 0 {
            set_errno(out.einval_code);
        }
        for i in (0..src.look_len).rev() {
            (*stream).push_unget_byte(src.look_buf[i]);
        }
        (*stream).unlock();
        rc
    }
}

/// Variadic formatted wide input from `stream` (`fwscanf(3)`).
///
/// # Safety
///
/// See [`vfwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fwscanf(stream: *mut FILE, format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: forwarding variadic args to `vfwscanf`.
    unsafe { vfwscanf(stream, format, ap) }
}

/// Formatted wide input from `stdin` (`vwscanf(3)`).
///
/// # Safety
///
/// `format` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vwscanf(format: *const wchar_t, ap: VaList<'_>) -> c_int {
    // SAFETY: `stdin` is always a valid global `FILE`.
    unsafe { vfwscanf(stdin, format, ap) }
}

/// Variadic formatted wide input from `stdin` (`wscanf(3)`).
///
/// # Safety
///
/// See [`vwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn wscanf(format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: forwarding variadic args to `vwscanf`.
    unsafe { vwscanf(format, ap) }
}

/// Formatted wide input from wide string `ws` (`vswscanf(3)`).
///
/// # Safety
///
/// `ws` and `format` must be NUL-terminated; variadic pointer arguments must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn vswscanf(
    ws: *const wchar_t,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: forwarded with pre-C23 mode.
    unsafe { vswscanf_mode(ws, format, ap, false) }
}

/// `vswscanf` with explicit C23 mode (`c23` enables `0b` in `%i`).
///
/// # Safety
///
/// Same as [`vswscanf`].
unsafe fn vswscanf_mode(
    ws: *const wchar_t,
    format: *const wchar_t,
    ap: VaList<'_>,
    c23: bool,
) -> c_int {
    if ws.is_null() || format.is_null() {
        set_errno(EINVAL);
        return EOF;
    }
    let mut in_utf8 = Utf8GrowSink::new();
    if !encode_wide_cstr_to_utf8(ws, &mut in_utf8) {
        return EOF;
    }
    let mut fmt_utf8 = Utf8GrowSink::new();
    if !encode_wide_cstr_to_utf8(format, &mut fmt_utf8) {
        return EOF;
    }
    let mut src = StrScan {
        bytes: in_utf8.as_slice(),
        pos: 0,
        wide: true,
    };
    let mut out = VaScanOut {
        ap,
        cur_buf: null_mut(),
        einval_code: 0,
    };
    let rc =
        scanf_core_c23(&mut src, fmt_utf8.as_slice(), &mut out, usize::MAX, c23).unwrap_or(EOF);
    if out.einval_code != 0 {
        set_errno(out.einval_code);
    }
    rc
}

/// Variadic formatted wide input from wide string `ws` (`swscanf(3)`).
///
/// # Safety
///
/// See [`vswscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn swscanf(ws: *const wchar_t, format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: forwarding variadic args to `vswscanf`.
    unsafe { vswscanf(ws, format, ap) }
}

/// glibc C99 `vfwscanf` (`__isoc99_vfwscanf`): `%i` does not accept `0b`.
///
/// # Safety
///
/// Same as [`vfwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_vfwscanf(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: same contract as `vfwscanf` (pre-C23 mode).
    unsafe { vfwscanf(stream, format, ap) }
}

/// glibc C99 `fwscanf` (`__isoc99_fwscanf`).
///
/// # Safety
///
/// Same as [`fwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_fwscanf(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `fwscanf` (pre-C23 mode).
    unsafe { vfwscanf(stream, format, ap) }
}

/// glibc C99 `vwscanf` (`__isoc99_vwscanf`).
///
/// # Safety
///
/// Same as [`vwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_vwscanf(format: *const wchar_t, ap: VaList<'_>) -> c_int {
    // SAFETY: same contract as `vwscanf` (pre-C23 mode).
    unsafe { vwscanf(format, ap) }
}

/// glibc C99 `wscanf` (`__isoc99_wscanf`).
///
/// # Safety
///
/// Same as [`wscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_wscanf(format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: same contract as `wscanf` (pre-C23 mode).
    unsafe { vwscanf(format, ap) }
}

/// glibc C99 `vswscanf` (`__isoc99_vswscanf`).
///
/// # Safety
///
/// Same as [`vswscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_vswscanf(
    ws: *const wchar_t,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: same contract as `vswscanf` (pre-C23 mode).
    unsafe { vswscanf(ws, format, ap) }
}

/// glibc C99 `swscanf` (`__isoc99_swscanf`).
///
/// # Safety
///
/// Same as [`swscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc99_swscanf(
    ws: *const wchar_t,
    format: *const wchar_t,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `swscanf` (pre-C23 mode).
    unsafe { vswscanf(ws, format, ap) }
}

/// glibc C23 `vfwscanf` (`__isoc23_vfwscanf`): `%i` accepts `0b`.
///
/// # Safety
///
/// Same as [`vfwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_vfwscanf(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: same contract as `vfwscanf`; C23 mode.
    unsafe { vfwscanf_mode(stream, format, ap, true) }
}

/// glibc C23 `fwscanf` (`__isoc23_fwscanf`).
///
/// # Safety
///
/// Same as [`fwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_fwscanf(
    stream: *mut FILE,
    format: *const wchar_t,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `fwscanf`; C23 mode.
    unsafe { vfwscanf_mode(stream, format, ap, true) }
}

/// glibc C23 `vwscanf` (`__isoc23_vwscanf`).
///
/// # Safety
///
/// Same as [`vwscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_vwscanf(format: *const wchar_t, ap: VaList<'_>) -> c_int {
    // SAFETY: `stdin` is always a valid global `FILE`; C23 mode.
    unsafe { vfwscanf_mode(stdin, format, ap, true) }
}

/// glibc C23 `wscanf` (`__isoc23_wscanf`).
///
/// # Safety
///
/// Same as [`wscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_wscanf(format: *const wchar_t, ap: ...) -> c_int {
    // SAFETY: `stdin` is always a valid global `FILE`; C23 mode.
    unsafe { vfwscanf_mode(stdin, format, ap, true) }
}

/// glibc C23 `vswscanf` (`__isoc23_vswscanf`).
///
/// # Safety
///
/// Same as [`vswscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_vswscanf(
    ws: *const wchar_t,
    format: *const wchar_t,
    ap: VaList<'_>,
) -> c_int {
    // SAFETY: same contract as `vswscanf`; C23 mode.
    unsafe { vswscanf_mode(ws, format, ap, true) }
}

/// glibc C23 `swscanf` (`__isoc23_swscanf`).
///
/// # Safety
///
/// Same as [`swscanf`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_swscanf(
    ws: *const wchar_t,
    format: *const wchar_t,
    ap: ...
) -> c_int {
    // SAFETY: same contract as `swscanf`; C23 mode.
    unsafe { vswscanf_mode(ws, format, ap, true) }
}

c_function_alias! {
    "__mbrlen" => mbrlen,
    "__mbrtowc" => mbrtowc,
    "__wcscasecmp_l" => wcscasecmp_l,
    "__wcscoll_l" => wcscoll_l,
    "__wcsftime_l" => wcsftime_l,
    "__wcsncasecmp_l" => wcsncasecmp_l,
    "__wcsxfrm_l" => wcsxfrm_l,
    "wcswcs" => wcsstr,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mb_wide_conversion_and_swprintf_work() {
        let _serial = crate::errno_test_guard();
        // SAFETY: passing static NUL-terminated locale literal.
        unsafe {
            let _ = crate::locale::setlocale(crate::locale::LC_CTYPE, c"C.UTF-8".as_ptr());
        }
        let mut wbuf = [0 as wchar_t; 16];
        // SAFETY: `wbuf` has capacity 16 and literal is NUL-terminated.
        let n = unsafe { mbstowcs(wbuf.as_mut_ptr(), c"hi-\u{00e9}".as_ptr(), wbuf.len()) };
        assert_eq!(n, 4);
        assert_eq!(wbuf[0], b'h' as wchar_t);
        assert_eq!(wbuf[3], 0x00e9 as wchar_t);

        let mut mb = [0 as c_char; 16];
        // SAFETY: `mb` has capacity 16 and `wbuf` is wide NUL-terminated.
        let m = unsafe { wcstombs(mb.as_mut_ptr(), wbuf.as_ptr(), mb.len()) };
        assert_eq!(m, 5);
        let expected_utf8 = "hi-\u{00e9}".as_bytes();
        for (idx, &b) in expected_utf8.iter().enumerate() {
            assert_eq!(mb[idx], b as c_char);
        }

        let fmt = [
            b'v' as wchar_t,
            b'=' as wchar_t,
            b'%' as wchar_t,
            b'd' as wchar_t,
            b' ' as wchar_t,
            b'%' as wchar_t,
            b'l' as wchar_t,
            b's' as wchar_t,
            0,
        ];
        let mut out = [0 as wchar_t; 32];
        // SAFETY: `out` has capacity 32; `fmt` and `wbuf` are wide NUL-terminated.
        let wn = unsafe {
            swprintf(
                out.as_mut_ptr(),
                out.len(),
                fmt.as_ptr(),
                42 as c_int,
                wbuf.as_ptr(),
            )
        };
        assert_eq!(wn, 9);
        assert_eq!(out[0], b'v' as wchar_t);
        assert_eq!(out[8], 0x00e9 as wchar_t);
        assert_eq!(out[9], 0);
        // SAFETY: restoring default `"C"` locale after test.
        unsafe {
            let _ = crate::locale::setlocale(crate::locale::LC_CTYPE, c"C".as_ptr());
        }
    }
}
