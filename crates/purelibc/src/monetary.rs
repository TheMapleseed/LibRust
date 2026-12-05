//! Monetary value formatting (`<monetary.h>`).

use core::ffi::{VaList, c_char, c_double, c_int};

use crate::errno::{E2BIG, EINVAL, set_errno};
use crate::locale::{locale_t, localeconv};
use crate::types::{size_t, ssize_t};

unsafe fn fmt_strfmon(
    s: *mut c_char,
    maxsize: size_t,
    _locale: locale_t,
    format: *const c_char,
    mut ap: VaList<'_>,
) -> ssize_t {
    if s.is_null() || format.is_null() || maxsize == 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `s` is writable for `maxsize` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(s.cast::<u8>(), maxsize) };
    let mut pos = 0usize;

    let mut f = format.cast::<u8>();
    loop {
        // SAFETY: `f` points inside NUL-terminated `format`.
        let b = unsafe { *f };
        if b == 0 {
            break;
        }
        // SAFETY: advancing inside `format`.
        f = unsafe { f.add(1) };
        if b != b'%' {
            if pos + 1 >= maxsize {
                set_errno(E2BIG);
                return -1;
            }
            out[pos] = b;
            pos += 1;
            continue;
        }
        // SAFETY: `f` points inside `format`.
        if unsafe { *f } == b'%' {
            // SAFETY: consuming second '%'.
            f = unsafe { f.add(1) };
            if pos + 1 >= maxsize {
                set_errno(E2BIG);
                return -1;
            }
            out[pos] = b'%';
            pos += 1;
            continue;
        }

        // Parse optional flags: =f, ^, +, (, !, -
        let mut fill = b' ';
        let mut use_grouping = true;
        let mut paren_neg = false;
        let mut plus_sign = false;
        let mut no_currency = false;
        let mut left_align = false;
        loop {
            // SAFETY: `f` inside `format`.
            let c = unsafe { *f };
            match c {
                b'=' => {
                    // SAFETY: advance past '='.
                    f = unsafe { f.add(1) };
                    // SAFETY: read fill char.
                    let fc = unsafe { *f };
                    if fc == 0 {
                        set_errno(EINVAL);
                        return -1;
                    }
                    fill = fc;
                    // SAFETY: advance past fill char.
                    f = unsafe { f.add(1) };
                }
                b'^' => {
                    use_grouping = false;
                    // SAFETY: advance.
                    f = unsafe { f.add(1) };
                }
                b'+' => {
                    plus_sign = true;
                    // SAFETY: advance.
                    f = unsafe { f.add(1) };
                }
                b'(' => {
                    paren_neg = true;
                    // SAFETY: advance.
                    f = unsafe { f.add(1) };
                }
                b'!' => {
                    no_currency = true;
                    // SAFETY: advance.
                    f = unsafe { f.add(1) };
                }
                b'-' => {
                    left_align = true;
                    // SAFETY: advance.
                    f = unsafe { f.add(1) };
                }
                _ => break,
            }
        }
        let _ = (use_grouping, plus_sign);

        // Parse optional minimum field width.
        let mut width: usize = 0;
        // SAFETY: `f` stays inside NUL-terminated `format`.
        while unsafe { *f }.is_ascii_digit() {
            // SAFETY: inside `format`.
            width = width
                .saturating_mul(10)
                .saturating_add(usize::from(unsafe { *f } - b'0'));
            // SAFETY: advance.
            f = unsafe { f.add(1) };
        }

        // Optional #left_prec.
        let mut left_prec: Option<usize> = None;
        // SAFETY: `f` stays inside NUL-terminated `format`.
        if unsafe { *f } == b'#' {
            // SAFETY: advance.
            f = unsafe { f.add(1) };
            let mut lp = 0usize;
            // SAFETY: `f` stays inside NUL-terminated `format`.
            while unsafe { *f }.is_ascii_digit() {
                // SAFETY: inside `format`.
                lp = lp
                    .saturating_mul(10)
                    .saturating_add(usize::from(unsafe { *f } - b'0'));
                // SAFETY: advance.
                f = unsafe { f.add(1) };
            }
            left_prec = Some(lp);
        }

        // Optional .right_prec.
        let mut right_prec: Option<usize> = None;
        // SAFETY: `f` stays inside NUL-terminated `format`.
        if unsafe { *f } == b'.' {
            // SAFETY: advance.
            f = unsafe { f.add(1) };
            let mut rp = 0usize;
            // SAFETY: `f` stays inside NUL-terminated `format`.
            while unsafe { *f }.is_ascii_digit() {
                // SAFETY: inside `format`.
                rp = rp
                    .saturating_mul(10)
                    .saturating_add(usize::from(unsafe { *f } - b'0'));
                // SAFETY: advance.
                f = unsafe { f.add(1) };
            }
            right_prec = Some(rp);
        }

        // Conversion specifier: 'i' or 'n'.
        // SAFETY: inside `format`.
        let conv = unsafe { *f };
        if conv != b'i' && conv != b'n' {
            set_errno(EINVAL);
            return -1;
        }
        // SAFETY: advance past conversion specifier.
        f = unsafe { f.add(1) };

        // SAFETY: POSIX `strfmon` `%i` / `%n` consumes one `double`.
        let val = unsafe { ap.next_arg::<c_double>() };
        let lcv = localeconv();
        let rp = right_prec.unwrap_or_else(|| {
            // SAFETY: `lcv` is non-null static `lconv`.
            let d = unsafe {
                if conv == b'i' {
                    (*lcv).int_frac_digits
                } else {
                    (*lcv).frac_digits
                }
            };
            if c_int::from(d) < 0 || d == c_char::MAX {
                2
            } else {
                usize::try_from(c_int::from(d)).unwrap_or(2)
            }
        });

        let neg = val.is_sign_negative() && val != 0.0;
        let abs_v = val.abs();

        let mut num_buf = [0u8; 128];
        let num_len = if abs_v.is_finite() {
            let mut n =
                purelibc_core::printf::format_to_slice(&mut num_buf, format_args!("{abs_v:.rp$}"));
            if let Some(lp) = left_prec {
                let int_len = num_buf[..n].iter().position(|&c| c == b'.').unwrap_or(n);
                if lp > int_len && n + (lp - int_len) < num_buf.len() {
                    let pad = lp - int_len;
                    num_buf.copy_within(0..n, pad);
                    for slot in &mut num_buf[..pad] {
                        *slot = fill;
                    }
                    n += pad;
                }
            }
            n
        } else {
            let tag = if abs_v.is_nan() {
                b"nan".as_slice()
            } else {
                b"inf".as_slice()
            };
            num_buf[..tag.len()].copy_from_slice(tag);
            tag.len()
        };

        let mut field_buf = [0u8; 160];
        let mut flen = 0usize;
        if neg {
            field_buf[flen] = if paren_neg { b'(' } else { b'-' };
            flen += 1;
        }
        if !no_currency {
            // SAFETY: `lcv` is valid static `lconv`.
            let cur_ptr = unsafe {
                if conv == b'i' {
                    (*lcv).int_curr_symbol
                } else {
                    (*lcv).currency_symbol
                }
            };
            if !cur_ptr.is_null() {
                // SAFETY: `cur_ptr` is NUL-terminated.
                let cur = unsafe { core::ffi::CStr::from_ptr(cur_ptr) }.to_bytes();
                let copy_len = cur.len().min(field_buf.len() - flen);
                field_buf[flen..flen + copy_len].copy_from_slice(&cur[..copy_len]);
                flen += copy_len;
            }
        }
        let ncopy = num_len.min(field_buf.len() - flen);
        field_buf[flen..flen + ncopy].copy_from_slice(&num_buf[..ncopy]);
        flen += ncopy;
        if neg && paren_neg && flen < field_buf.len() {
            field_buf[flen] = b')';
            flen += 1;
        }

        let pad_len = width.saturating_sub(flen);
        if pos + flen + pad_len >= maxsize {
            set_errno(E2BIG);
            return -1;
        }
        if !left_align {
            for _ in 0..pad_len {
                out[pos] = b' ';
                pos += 1;
            }
        }
        out[pos..pos + flen].copy_from_slice(&field_buf[..flen]);
        pos += flen;
        if left_align {
            for _ in 0..pad_len {
                out[pos] = b' ';
                pos += 1;
            }
        }
    }

    if pos >= maxsize {
        set_errno(E2BIG);
        return -1;
    }
    out[pos] = 0;
    pos as ssize_t
}

/// Formats monetary values into `s` using the current locale (`strfmon(3)`).
///
/// # Safety
///
/// `s` must be writable for `maxsize` bytes; `format` must be NUL-terminated; variadic args must match.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfmon(
    s: *mut c_char,
    maxsize: size_t,
    format: *const c_char,
    ap: ...
) -> ssize_t {
    // SAFETY: `s`, `format`, and `ap` satisfy caller contract.
    unsafe { fmt_strfmon(s, maxsize, core::ptr::null_mut(), format, ap) }
}

/// Formats monetary values into `s` using explicit `locale` (`strfmon_l(3)`).
///
/// # Safety
///
/// `s` must be writable for `maxsize` bytes; `format` must be NUL-terminated; variadic args must match.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strfmon_l(
    s: *mut c_char,
    maxsize: size_t,
    locale: locale_t,
    format: *const c_char,
    ap: ...
) -> ssize_t {
    // SAFETY: `s`, `format`, and `ap` satisfy caller contract.
    unsafe { fmt_strfmon(s, maxsize, locale, format, ap) }
}

const _: () = {
    let _ = 0 as c_int;
};
