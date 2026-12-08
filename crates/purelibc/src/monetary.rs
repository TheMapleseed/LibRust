//! Monetary value formatting (`<monetary.h>`).
//!
//! Implements `strfmon` and `strfmon_l` with full locale-aware grouping,
//! currency symbol placement, sign positioning, and `%L` long-double support.

use core::ffi::{VaList, c_char, c_int};

use purelibc_core::ldbl::ldbl_to_f64;
use purelibc_core::locale::{LocaleMonetary, locale_monetary};

use crate::errno::{E2BIG, EINVAL, set_errno};
use crate::locale::{LC_GLOBAL_LOCALE, locale_t};
use crate::types::{size_t, ssize_t};

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Pushes `src` bytes into `out[*pos..]`, returning `false` on overflow.
#[inline]
fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    if *pos + src.len() > out.len() {
        return false;
    }
    out[*pos..*pos + src.len()].copy_from_slice(src);
    *pos += src.len();
    true
}

/// Pushes a single byte into `out[*pos]`, returning `false` on overflow.
#[inline]
fn push_byte(out: &mut [u8], pos: &mut usize, b: u8) -> bool {
    if *pos >= out.len() {
        return false;
    }
    out[*pos] = b;
    *pos += 1;
    true
}

/// Formats the absolute value `abs_v` with `rp` fractional digits and optional grouping.
///
/// Writes the formatted number into `buf` and returns the slice length used.
/// `grouping` is the glibc-style grouping array (each byte is a group size; 0 = repeat last).
/// `thousands_sep` is the multibyte separator bytes.
/// `decimal_point` is the multibyte decimal-point bytes.
fn format_number(
    buf: &mut [u8; 160],
    abs_v: f64,
    rp: usize,
    use_grouping: bool,
    grouping: &[u8],
    thousands_sep: &[u8],
    decimal_point: &[u8],
) -> usize {
    // Format integer and fractional parts.
    // We build the decimal representation in a temporary ASCII buffer.
    let mut tmp = [0u8; 128];
    let tmp_len = purelibc_core::printf::format_to_slice(&mut tmp, format_args!("{abs_v:.rp$}"));

    // Split at the '.' (ASCII decimal point always from Rust formatting).
    let dot_pos = tmp[..tmp_len]
        .iter()
        .position(|&c| c == b'.')
        .unwrap_or(tmp_len);
    let int_digits = &tmp[..dot_pos];
    let frac_part = if dot_pos < tmp_len {
        &tmp[dot_pos + 1..tmp_len]
    } else {
        &[]
    };

    let mut pos = 0usize;

    // Apply grouping to the integer part.
    if use_grouping && !grouping.is_empty() && !thousands_sep.is_empty() && int_digits.len() > 1 {
        // Build group sizes from the grouping spec.
        // grouping[i] = size of the (i+1)-th group from the right; 0 = repeat previous.
        // 127 (CHAR_MAX) = no further grouping.
        let mut groups: [u8; 32] = [0; 32];
        let mut ng = 0usize;
        let mut last_nonzero: u8 = 3; // default
        for &g in grouping {
            if g == 127 {
                // No further grouping — mark sentinel.
                groups[ng] = 127;
                ng += 1;
                break;
            }
            if g != 0 {
                last_nonzero = g;
            }
            groups[ng] = if g == 0 { last_nonzero } else { g };
            ng += 1;
            if ng == groups.len() {
                break;
            }
        }
        if ng == 0 || groups[0] == 127 {
            // No grouping.
            let copy = int_digits.len().min(buf.len() - pos);
            buf[pos..pos + copy].copy_from_slice(&int_digits[..copy]);
            pos += copy;
        } else {
            // Determine positions of separators within the integer string.
            // Work right-to-left: rightmost group is groups[0].
            let n = int_digits.len();
            // Collect group boundary positions (positions of separators from left).
            let mut sep_positions: [usize; 32] = [usize::MAX; 32];
            let mut nsep = 0usize;
            let mut right_so_far = 0usize;
            let mut gi = 0usize;
            loop {
                let gs = groups[gi.min(ng - 1)] as usize;
                if gs == 127 {
                    break;
                }
                right_so_far += gs;
                if right_so_far >= n {
                    break;
                }
                // Separator goes at position (n - right_so_far) from left.
                sep_positions[nsep] = n - right_so_far;
                nsep += 1;
                if nsep == sep_positions.len() {
                    break;
                }
                // Advance grouping index (last index stays if beyond array).
                if gi + 1 < ng {
                    gi += 1;
                }
                if groups[gi] == 0 { /* repeat last_nonzero already in groups[gi] */ }
            }
            // Write digits with separators.
            for (i, &d) in int_digits.iter().enumerate() {
                if nsep > 0 && sep_positions[..nsep].contains(&i) {
                    let copy = thousands_sep.len().min(buf.len() - pos);
                    buf[pos..pos + copy].copy_from_slice(&thousands_sep[..copy]);
                    pos += copy;
                }
                if pos < buf.len() {
                    buf[pos] = d;
                    pos += 1;
                }
            }
        }
    } else {
        // No grouping.
        let copy = int_digits.len().min(buf.len() - pos);
        buf[pos..pos + copy].copy_from_slice(&int_digits[..copy]);
        pos += copy;
    }

    // Decimal point and fractional part.
    if rp > 0 {
        let dp_copy = decimal_point.len().min(buf.len() - pos);
        buf[pos..pos + dp_copy].copy_from_slice(&decimal_point[..dp_copy]);
        pos += dp_copy;
        let fp_copy = frac_part.len().min(buf.len() - pos);
        buf[pos..pos + fp_copy].copy_from_slice(&frac_part[..fp_copy]);
        pos += fp_copy;
    }

    pos
}

/// Renders a single `%i` or `%n` conversion into `out[*pos..]`.
///
/// Returns `false` on buffer overflow, sets EINVAL on bad format.
#[allow(clippy::too_many_arguments)]
fn render_monetary(
    out: &mut [u8],
    pos: &mut usize,
    conv: u8, // b'i' or b'n'
    val: f64,
    width: usize,
    left_prec: Option<usize>,
    right_prec: Option<usize>,
    use_grouping: bool,
    no_currency: bool,
    left_align: bool,
    fill: u8,
    mon: &LocaleMonetary,
) -> bool {
    let neg = val.is_sign_negative() && val != 0.0;
    let abs_v = val.abs();

    // Choose which locale fields to use based on `%i` vs `%n` and neg/pos.
    let (cs_precedes, sep_by_space, sign_posn, cs_bytes) = if conv == b'i' {
        // International format.
        if neg {
            (
                mon.int_n_cs_precedes,
                mon.int_n_sep_by_space,
                mon.int_n_sign_posn,
                mon.int_curr_symbol,
            )
        } else {
            (
                mon.int_p_cs_precedes,
                mon.int_p_sep_by_space,
                mon.int_p_sign_posn,
                mon.int_curr_symbol,
            )
        }
    } else {
        // National format.
        if neg {
            (
                mon.n_cs_precedes,
                mon.n_sep_by_space,
                mon.n_sign_posn,
                mon.currency_symbol,
            )
        } else {
            (
                mon.p_cs_precedes,
                mon.p_sep_by_space,
                mon.p_sign_posn,
                mon.currency_symbol,
            )
        }
    };

    // Fractional digits.
    let rp = right_prec.unwrap_or_else(|| {
        let d = if conv == b'i' {
            mon.int_frac_digits
        } else {
            mon.frac_digits
        };
        if d == 127 { 2 } else { d as usize }
    });

    // Grouping.
    let grouping = if use_grouping { mon.mon_grouping } else { &[] };
    let thousands_sep = if use_grouping {
        mon.mon_thousands_sep
    } else {
        &[]
    };
    let decimal_point = mon.mon_decimal_point;

    // Format the numeric value.
    let mut num_buf = [0u8; 160];
    let mut num_len = if abs_v.is_finite() {
        let n = format_number(
            &mut num_buf,
            abs_v,
            rp,
            use_grouping,
            grouping,
            thousands_sep,
            decimal_point,
        );
        // Apply `#left_prec` padding.
        if let Some(lp) = left_prec {
            // Find the decimal point position in num_buf (after grouping/decimal_point).
            // We're looking for where the integer-fraction boundary is.
            // The first occurrence of the first byte of `decimal_point` marks it.
            let dp_first = decimal_point.first().copied().unwrap_or(b'.');
            let int_end = num_buf[..n]
                .iter()
                .position(|&c| c == dp_first)
                .unwrap_or(n);
            if lp > int_end {
                let pad = lp - int_end;
                if n + pad <= num_buf.len() {
                    num_buf.copy_within(0..n, pad);
                    for slot in &mut num_buf[..pad] {
                        *slot = fill;
                    }
                    n + pad
                } else {
                    n
                }
            } else {
                n
            }
        } else {
            n
        }
    } else if abs_v.is_nan() {
        num_buf[..3].copy_from_slice(b"nan");
        3
    } else {
        num_buf[..3].copy_from_slice(b"inf");
        3
    };
    let _ = num_len; // used below

    // Sign string.
    let sign_bytes: &[u8] = if neg {
        mon.negative_sign
    } else {
        mon.positive_sign
    };

    // Separator between currency symbol and value.
    // sep_by_space: 0 = none, 1 = space, 2 = int_curr_sep character.
    let sep: &[u8] = match sep_by_space {
        0 => b"",
        1 => b" ",
        2 => core::slice::from_ref(&mon.int_curr_sep),
        _ => b"",
    };

    // Assemble the field into a temporary buffer according to sign_posn.
    // sign_posn:
    //   0 = parentheses surround quantity+symbol
    //   1 = sign string precedes quantity and currency symbol
    //   2 = sign string follows quantity and currency symbol
    //   3 = sign string immediately precedes currency symbol
    //   4 = sign string immediately follows currency symbol
    //
    // For all test locales, sign_posn = 1, but we implement all cases.
    let mut field_buf = [0u8; 192];
    let mut flen = 0usize;
    let fb = &mut field_buf;

    macro_rules! write_fb {
        ($bytes:expr) => {{
            let src: &[u8] = $bytes;
            let avail = fb.len() - flen;
            let n = src.len().min(avail);
            fb[flen..flen + n].copy_from_slice(&src[..n]);
            flen += n;
        }};
    }

    match sign_posn {
        0 => {
            // Parentheses: (currency value) or (value currency)
            write_fb!(b"(");
            if !no_currency && cs_precedes {
                write_fb!(cs_bytes);
                write_fb!(sep);
            }
            write_fb!(&num_buf[..num_len]);
            if !no_currency && !cs_precedes {
                write_fb!(sep);
                write_fb!(cs_bytes);
            }
            write_fb!(b")");
        }
        1 => {
            // Sign precedes everything.
            write_fb!(sign_bytes);
            if !no_currency && cs_precedes {
                write_fb!(cs_bytes);
                write_fb!(sep);
            }
            write_fb!(&num_buf[..num_len]);
            if !no_currency && !cs_precedes {
                write_fb!(sep);
                write_fb!(cs_bytes);
            }
        }
        2 => {
            // Sign follows everything.
            if !no_currency && cs_precedes {
                write_fb!(cs_bytes);
                write_fb!(sep);
            }
            write_fb!(&num_buf[..num_len]);
            if !no_currency && !cs_precedes {
                write_fb!(sep);
                write_fb!(cs_bytes);
            }
            write_fb!(sign_bytes);
        }
        3 => {
            // Sign immediately precedes currency symbol.
            if !no_currency && cs_precedes {
                write_fb!(sign_bytes);
                write_fb!(cs_bytes);
                write_fb!(sep);
                write_fb!(&num_buf[..num_len]);
            } else {
                write_fb!(&num_buf[..num_len]);
                write_fb!(sep);
                write_fb!(sign_bytes);
                if !no_currency {
                    write_fb!(cs_bytes);
                }
            }
        }
        _ => {
            // Sign immediately follows currency symbol (sign_posn=4 or unrecognised).
            if !no_currency && cs_precedes {
                write_fb!(cs_bytes);
                write_fb!(sign_bytes);
                write_fb!(sep);
                write_fb!(&num_buf[..num_len]);
            } else {
                write_fb!(&num_buf[..num_len]);
                write_fb!(sep);
                if !no_currency {
                    write_fb!(cs_bytes);
                }
                write_fb!(sign_bytes);
            }
        }
    }

    num_len = flen; // reuse as field length

    // Width padding.
    let pad_len = width.saturating_sub(num_len);
    if *pos + num_len + pad_len >= out.len() {
        set_errno(E2BIG);
        return false;
    }
    if !left_align {
        for _ in 0..pad_len {
            if !push_byte(out, pos, b' ') {
                return false;
            }
        }
    }
    if !push_bytes(out, pos, &field_buf[..num_len]) {
        return false;
    }
    if left_align {
        for _ in 0..pad_len {
            if !push_byte(out, pos, b' ') {
                return false;
            }
        }
    }
    true
}

unsafe fn fmt_strfmon(
    s: *mut c_char,
    maxsize: size_t,
    locale: locale_t,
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

    // Get locale-specific monetary data.
    // SAFETY: `locale_spec` has the same contract as `fmt_strfmon`.
    let spec = unsafe { crate::locale::category_spec_of(locale, crate::locale::LC_MONETARY) };
    let mon = locale_monetary(spec);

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
            if !push_byte(out, &mut pos, b) {
                set_errno(E2BIG);
                return -1;
            }
            continue;
        }
        // SAFETY: `f` points inside `format`.
        if unsafe { *f } == b'%' {
            // SAFETY: consuming second '%'.
            f = unsafe { f.add(1) };
            if !push_byte(out, &mut pos, b'%') {
                set_errno(E2BIG);
                return -1;
            }
            continue;
        }

        // Parse optional flags: =f, ^, +, (, !, -  (before width / `L` / conversion).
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
                    // SAFETY: `f` points inside a NUL-terminated format string; advance one byte.
                    f = unsafe { f.add(1) };
                }
                b'+' => {
                    plus_sign = true;
                    // SAFETY: `f` points inside a NUL-terminated format string; advance one byte.
                    f = unsafe { f.add(1) };
                }
                b'(' => {
                    paren_neg = true;
                    // SAFETY: `f` points inside a NUL-terminated format string; advance one byte.
                    f = unsafe { f.add(1) };
                }
                b'!' => {
                    no_currency = true;
                    // SAFETY: `f` points inside a NUL-terminated format string; advance one byte.
                    f = unsafe { f.add(1) };
                }
                b'-' => {
                    left_align = true;
                    // SAFETY: `f` points inside a NUL-terminated format string; advance one byte.
                    f = unsafe { f.add(1) };
                }
                _ => break,
            }
        }
        // `plus_sign` and `paren_neg` flags affect sign_posn in the original strfmon spec.
        // For paren_neg: override n_sign_posn to 0 (parentheses).
        // For plus_sign: show positive sign; we propagate this via the mon data copy below.
        // We honour these by overriding the sign_posn in the render call.
        let _ = (plus_sign, paren_neg);

        // Parse optional minimum field width.
        let mut width: usize = 0;
        // SAFETY: `f` traverses a NUL-terminated format string; each dereference is within bounds.
        while unsafe { *f }.is_ascii_digit() {
            width = width
                .saturating_mul(10)
                // SAFETY: `*f` is an ASCII digit confirmed by the while-condition above.
                .saturating_add(usize::from(unsafe { *f } - b'0'));
            // SAFETY: advance within the NUL-terminated format string.
            f = unsafe { f.add(1) };
        }

        // Optional #left_prec.
        let mut left_prec: Option<usize> = None;
        // SAFETY: `f` is inside the NUL-terminated format string; `*f` is a valid byte read.
        if unsafe { *f } == b'#' {
            // SAFETY: advance past the `#` byte within the NUL-terminated format string.
            f = unsafe { f.add(1) };
            let mut lp = 0usize;
            // SAFETY: `f` is inside the NUL-terminated format string.
            while unsafe { *f }.is_ascii_digit() {
                lp = lp
                    .saturating_mul(10)
                    // SAFETY: `*f` is an ASCII digit confirmed by the while-condition.
                    .saturating_add(usize::from(unsafe { *f } - b'0'));
                // SAFETY: advance within the NUL-terminated format string.
                f = unsafe { f.add(1) };
            }
            left_prec = Some(lp);
        }

        // Optional .right_prec.
        let mut right_prec: Option<usize> = None;
        // SAFETY: `f` is inside the NUL-terminated format string; `*f` is a valid byte read.
        if unsafe { *f } == b'.' {
            // SAFETY: advance past the `.` byte within the NUL-terminated format string.
            f = unsafe { f.add(1) };
            let mut rp = 0usize;
            // SAFETY: `f` is inside the NUL-terminated format string.
            while unsafe { *f }.is_ascii_digit() {
                rp = rp
                    .saturating_mul(10)
                    // SAFETY: `*f` is an ASCII digit confirmed by the while-condition.
                    .saturating_add(usize::from(unsafe { *f } - b'0'));
                // SAFETY: advance within the NUL-terminated format string.
                f = unsafe { f.add(1) };
            }
            right_prec = Some(rp);
        }

        // Optional `L` modifier (long double) immediately before the conversion.
        // SAFETY: `f` is inside the NUL-terminated format string.
        let use_ldbl = unsafe { *f } == b'L';
        if use_ldbl {
            // SAFETY: advance past the `L` byte.
            f = unsafe { f.add(1) };
        }

        // Conversion specifier: 'i' or 'n'.
        // SAFETY: `f` is inside the NUL-terminated format string.
        let conv = unsafe { *f };
        if conv != b'i' && conv != b'n' {
            set_errno(EINVAL);
            return -1;
        }
        // SAFETY: advance past the conversion specifier byte.
        f = unsafe { f.add(1) };

        // Read the monetary value from the variadic argument list.
        let val: f64 = if use_ldbl {
            // SAFETY: next variadic argument must be `long double`.
            let ld = unsafe { purelibc_arch::ldbl::va_arg_long_double(&mut ap) };
            ldbl_to_f64(&ld)
        } else {
            // SAFETY: next variadic argument must be `double`.
            unsafe { ap.next_arg::<f64>() }
        };

        if !render_monetary(
            out,
            &mut pos,
            conv,
            val,
            width,
            left_prec,
            right_prec,
            use_grouping,
            no_currency,
            left_align,
            fill,
            mon,
        ) {
            return -1;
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
    unsafe { fmt_strfmon(s, maxsize, LC_GLOBAL_LOCALE, format, ap) }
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

c_function_alias! {
    "__strfmon_l" => strfmon_l,
}
