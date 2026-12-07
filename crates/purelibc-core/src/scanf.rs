//! Pure `#![forbid(unsafe_code)]` C11 `scanf` engine.

use core::ffi::c_int;

use crate::errno::EINVAL;
use crate::ldbl::LongDouble;
use crate::strtod::{NumFormat, parse_f64_slice, parse_ldbl_slice};
use crate::strtol::parse_u64_slice_ex;

#[inline]
const fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Abstract input stream for [`scanf_core`].
pub trait ScanSource {
    /// Looks at next byte without advancing.
    fn peek(&mut self) -> Option<u8>;
    /// Consumes and returns next byte.
    fn next(&mut self) -> Option<u8>;
    /// Pushes one unconsumed byte back.
    fn push_back(&mut self, b: u8);
    /// Total bytes consumed so far (for `%n`).
    fn consumed(&self) -> usize;
    /// Number syntax of the active locale (radix character) for floating-point input.
    fn numeric(&self) -> NumFormat<'static> {
        NumFormat::C
    }
}

/// Length modifier parsed from `scanf` format specifier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScanLen {
    /// None.
    None,
    /// `hh`.
    Hh,
    /// `h`.
    H,
    /// `l`.
    L,
    /// `ll`.
    Ll,
    /// `j`.
    J,
    /// `z`.
    Z,
    /// `t`.
    T,
    /// `L`.
    CapL,
}

/// Abstract argument writer for [`scanf_core`].
pub trait ScanOut {
    /// Stores an integer converted value into the next argument matching `len`.
    fn assign_int(&mut self, len: ScanLen, val: u64);
    /// Stores a `%p` address into the next `*mut usize` argument.
    fn assign_ptr(&mut self, val: usize);
    /// Stores an `f32` or `f64` into the next argument matching `len` (not `L`).
    fn assign_float(&mut self, len: ScanLen, val: f64);
    /// Stores ABI `long double` for `%Lf` / `ScanLen::CapL`.
    fn assign_ldbl(&mut self, val: LongDouble);
    /// Consumes the next string/character destination pointer when `!suppress`.
    fn begin_bytes(&mut self, suppress: bool);
    /// Writes byte `b` at index `idx` of the active byte buffer (no-op if suppressed/null).
    fn write_byte(&mut self, idx: usize, b: u8);
    /// Optionally writes trailing NUL at `nul_idx` and clears active buffer.
    fn finish_bytes(&mut self, nul_at: Option<usize>);
    /// Called when a format-string error (e.g. invalid `%wN` width) is detected.
    /// The scan stops at this point; `errno` is the error code (EINVAL).
    /// Default no-op; overriders should record it and check with `format_errno`.
    fn signal_format_error(&mut self, _errno: c_int) {}
    /// Returns the errno code from a previous `signal_format_error` call, or 0.
    fn format_errno(&self) -> c_int {
        0
    }
}

/// Pure safe C11 `scanf` core. Returns `None` for `EOF`, `Some(assigned)` otherwise.
///
/// `default_str_width` caps unbounded `%s` / `%[` conversions (fortify / `__scanf_chk`).
/// Pass `usize::MAX` for unrestricted POSIX behavior.
pub fn scanf_core(src: &mut dyn ScanSource, fmt: &[u8], out: &mut dyn ScanOut) -> Option<c_int> {
    scanf_core_limited(src, fmt, out, usize::MAX)
}

/// Like [`scanf_core`], with an explicit default max width for unbounded string conversions.
pub fn scanf_core_limited(
    src: &mut dyn ScanSource,
    fmt: &[u8],
    out: &mut dyn ScanOut,
    default_str_width: usize,
) -> Option<c_int> {
    scanf_core_c23(src, fmt, out, default_str_width, false)
}

/// Core scanf with C23 mode control.
///
/// When `c23` is `true` (the `__isoc23_*` entry points, i.e. `_ISOC23_SOURCE`),
/// `%i` / `%x`-style integer conversions accept the `0b` / `0B` binary prefix.
/// `%b` / `%B` always accept it. When `c23` is `false`, `0b` is not a prefix and
/// scanning stops after the leading `0`, matching pre-C23 glibc behavior.
pub fn scanf_core_c23(
    src: &mut dyn ScanSource,
    fmt: &[u8],
    out: &mut dyn ScanOut,
    default_str_width: usize,
    c23: bool,
) -> Option<c_int> {
    let mut fi = 0usize;
    let mut assigned: c_int = 0;

    let eof_or = |a: c_int| if a == 0 { None } else { Some(a) };

    while fi < fmt.len() {
        if is_c_space(fmt[fi]) {
            while fi < fmt.len() && is_c_space(fmt[fi]) {
                fi += 1;
            }
            while let Some(b) = src.peek() {
                if !is_c_space(b) {
                    break;
                }
                let _ = src.next();
            }
            continue;
        }

        if fmt[fi] != b'%' {
            let Some(b) = src.peek() else {
                return eof_or(assigned);
            };
            if b != fmt[fi] {
                return Some(assigned);
            }
            let _ = src.next();
            fi += 1;
            continue;
        }

        fi += 1;
        if fi >= fmt.len() {
            break;
        }
        if fmt[fi] == b'%' {
            let Some(b) = src.peek() else {
                return eof_or(assigned);
            };
            if b != b'%' {
                return Some(assigned);
            }
            let _ = src.next();
            fi += 1;
            continue;
        }

        let mut suppress = false;
        if fmt[fi] == b'*' {
            suppress = true;
            fi += 1;
        }

        let mut width: Option<usize> = None;
        let mut wval = 0usize;
        let mut has_w = false;
        while fi < fmt.len() && fmt[fi].is_ascii_digit() {
            has_w = true;
            wval = wval
                .saturating_mul(10)
                .saturating_add(usize::from(fmt[fi] - b'0'));
            fi += 1;
        }
        if has_w {
            // Skip POSIX positional-argument selector `N$` (we don't reorder
            // args, but still need to validate the rest of the specifier).
            if fi < fmt.len() && fmt[fi] == b'$' {
                fi += 1;
                // Discard the positional index; treat as if no width was given.
            } else {
                width = Some(wval);
            }
        }

        let len_mod = if fi < fmt.len() {
            match fmt[fi] {
                b'h' => {
                    fi += 1;
                    if fi < fmt.len() && fmt[fi] == b'h' {
                        fi += 1;
                        ScanLen::Hh
                    } else {
                        ScanLen::H
                    }
                }
                b'l' => {
                    fi += 1;
                    if fi < fmt.len() && fmt[fi] == b'l' {
                        fi += 1;
                        ScanLen::Ll
                    } else {
                        ScanLen::L
                    }
                }
                b'j' => {
                    fi += 1;
                    ScanLen::J
                }
                b'z' => {
                    fi += 1;
                    ScanLen::Z
                }
                b't' => {
                    fi += 1;
                    ScanLen::T
                }
                b'L' => {
                    fi += 1;
                    ScanLen::CapL
                }
                // C23 width-exact (`%w8`, `%w16`, `%w32`, `%w64`) and
                // fast-width (`%wf8`, `%wf16`, `%wf32`, `%wf64`) length modifiers.
                // On LP64 (aarch64/x86_64 Linux):
                //   exact widths map to standard length modifiers;
                //   fast widths ≥ 16 are `long` (64 bit) per glibc LP64 definition.
                b'w' => {
                    fi += 1;
                    let fast = fi < fmt.len() && fmt[fi] == b'f';
                    if fast {
                        fi += 1;
                    }
                    let mut n_bits = 0u32;
                    while fi < fmt.len() && fmt[fi].is_ascii_digit() {
                        n_bits = n_bits
                            .saturating_mul(10)
                            .saturating_add(u32::from(fmt[fi] - b'0'));
                        fi += 1;
                    }
                    match (fast, n_bits) {
                        (false, 8) | (true, 8) => ScanLen::Hh,
                        (false, 16) => ScanLen::H,
                        (false, 32) => ScanLen::None,
                        (false, 64) | (true, 64) => ScanLen::Ll,
                        (true, 16) | (true, 32) => ScanLen::Ll, // int_fast16/32_t = long (LP64)
                        _ => {
                            // Invalid %wN or %wfN width — C23 requires EINVAL.
                            out.signal_format_error(EINVAL);
                            return Some(assigned);
                        }
                    }
                }
                _ => ScanLen::None,
            }
        } else {
            ScanLen::None
        };

        if fi >= fmt.len() {
            break;
        }
        let spec = fmt[fi];
        fi += 1;

        if spec == b'n' {
            if !suppress {
                out.assign_int(len_mod, src.consumed() as u64);
            }
            continue;
        }

        if spec == b'c' {
            let count = width.unwrap_or(1);
            if count == 0 {
                return Some(assigned);
            }
            if src.peek().is_none() {
                return eof_or(assigned);
            }
            out.begin_bytes(suppress);
            let mut got = 0usize;
            while got < count {
                let Some(b) = src.next() else {
                    out.finish_bytes(None);
                    return if assigned == 0 && got == 0 {
                        None
                    } else {
                        Some(assigned)
                    };
                };
                out.write_byte(got, b);
                got += 1;
            }
            out.finish_bytes(None);
            if !suppress {
                assigned += 1;
            }
            continue;
        }

        if spec == b'[' {
            let mut invert = false;
            if fi < fmt.len() && fmt[fi] == b'^' {
                invert = true;
                fi += 1;
            }
            let mut in_set = [false; 256];
            if fi < fmt.len() && fmt[fi] == b']' {
                in_set[usize::from(b']')] = true;
                fi += 1;
            }
            let mut prev: Option<u8> = None;
            while fi < fmt.len() && fmt[fi] != b']' {
                let c = fmt[fi];
                if c == b'-'
                    && let Some(p) = prev
                    && fi + 1 < fmt.len()
                    && fmt[fi + 1] != b']'
                {
                    let end = fmt[fi + 1];
                    if p <= end {
                        for k in p..=end {
                            in_set[usize::from(k)] = true;
                        }
                    } else {
                        in_set[usize::from(b'-')] = true;
                        in_set[usize::from(end)] = true;
                    }
                    prev = None;
                    fi += 2;
                    continue;
                }
                in_set[usize::from(c)] = true;
                prev = Some(c);
                fi += 1;
            }
            if fi < fmt.len() && fmt[fi] == b']' {
                fi += 1;
            }
            if src.peek().is_none() {
                return eof_or(assigned);
            }
            let max_w = width.unwrap_or(default_str_width);
            out.begin_bytes(suppress);
            let mut got = 0usize;
            while got < max_w {
                let Some(b) = src.peek() else {
                    break;
                };
                let matches = in_set[usize::from(b)] ^ invert;
                if !matches {
                    break;
                }
                let _ = src.next();
                out.write_byte(got, b);
                got += 1;
            }
            if got == 0 {
                out.finish_bytes(None);
                return Some(assigned);
            }
            out.finish_bytes(Some(got));
            if !suppress {
                assigned += 1;
            }
            continue;
        }

        while let Some(b) = src.peek() {
            if !is_c_space(b) {
                break;
            }
            let _ = src.next();
        }
        if src.peek().is_none() {
            return eof_or(assigned);
        }

        match spec {
            b's' => {
                let max_w = width.unwrap_or(default_str_width);
                out.begin_bytes(suppress);
                let mut got = 0usize;
                while got < max_w {
                    let Some(b) = src.peek() else {
                        break;
                    };
                    if is_c_space(b) {
                        break;
                    }
                    let _ = src.next();
                    out.write_byte(got, b);
                    got += 1;
                }
                if got == 0 {
                    out.finish_bytes(None);
                    return Some(assigned);
                }
                out.finish_bytes(Some(got));
                if !suppress {
                    assigned += 1;
                }
            }
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' | b'b' | b'B' => {
                let base: c_int = match spec {
                    b'd' | b'u' => 10,
                    b'o' => 8,
                    b'x' | b'X' | b'p' => 16,
                    b'b' | b'B' => 2,
                    _ => 0,
                };
                let signed = matches!(spec, b'd' | b'i');
                let max_w = width.unwrap_or(128).min(255);
                let mut buf = [0u8; 256];
                let mut len = 0usize;

                if let Some(b) = src.peek()
                    && (b == b'+' || b == b'-')
                    && len < max_w
                {
                    buf[len] = src.next().unwrap();
                    len += 1;
                }
                let mut cur_base = if base == 0 { 10 } else { base };
                let mut saw_digit = false;
                if (base == 0 || base == 16 || base == 2) && len < max_w && src.peek() == Some(b'0')
                {
                    let z = src.next().unwrap();
                    buf[len] = z;
                    len += 1;
                    saw_digit = true;
                    if len < max_w
                        && let Some(x) = src.peek()
                        && (x == b'x' || x == b'X')
                        && (base == 0 || base == 16)
                    {
                        let xch = src.next().unwrap();
                        buf[len] = xch;
                        len += 1;
                        cur_base = 16;
                        // `"0x"` requires at least one following hex digit within `max_w`.
                        saw_digit = false;
                    } else if len < max_w
                        && let Some(x) = src.peek()
                        && (x == b'b' || x == b'B')
                        && ((base == 0 && c23) || base == 2)
                    {
                        // C23: `0b`/`0B` prefix for binary (C23 `%i`, or `%b`).
                        let bch = src.next().unwrap();
                        buf[len] = bch;
                        len += 1;
                        cur_base = 2;
                        saw_digit = false;
                    } else if base == 0 {
                        cur_base = 8;
                    }
                }
                while len < max_w {
                    let Some(b) = src.peek() else {
                        break;
                    };
                    let ok = match cur_base {
                        2 => b == b'0' || b == b'1',
                        8 => (b'0'..=b'7').contains(&b),
                        10 => b.is_ascii_digit(),
                        16 => b.is_ascii_hexdigit(),
                        _ => false,
                    };
                    if !ok {
                        break;
                    }
                    buf[len] = src.next().unwrap();
                    len += 1;
                    saw_digit = true;
                }
                if !saw_digit {
                    return Some(assigned);
                }
                // Allow the `0b`/`0B` prefix only when we consumed it above.
                let parsed = parse_u64_slice_ex(&buf[..len], base, signed, cur_base == 2);
                if parsed.consumed != len {
                    return Some(assigned);
                }
                if !suppress {
                    if spec == b'p' {
                        out.assign_ptr(parsed.value as usize);
                    } else {
                        out.assign_int(len_mod, parsed.value);
                    }
                    assigned += 1;
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                let max_w = width.unwrap_or(511).min(511);
                // A single-byte locale radix is read as `.` (multi-byte radices are
                // not representable in the byte-wise scan buffer).
                let nf = src.numeric();
                let radix_b = match nf.radix {
                    [b] => *b,
                    _ => b'.',
                };
                let mut buf = [0u8; 512];
                let mut len = 0usize;
                if let Some(b) = src.peek()
                    && (b == b'+' || b == b'-')
                    && len < max_w
                {
                    buf[len] = src.next().unwrap();
                    len += 1;
                }
                if let Some(b) = src.peek()
                    && (b == b'i' || b == b'I' || b == b'n' || b == b'N')
                {
                    while len < max_w {
                        let Some(c) = src.peek() else {
                            break;
                        };
                        if !c.is_ascii_alphanumeric() && c != b'_' && c != b'(' && c != b')' {
                            break;
                        }
                        buf[len] = src.next().unwrap();
                        len += 1;
                    }
                } else {
                    let mut is_hex = false;
                    let mut saw_mant_digit = false;
                    let mut saw_dot = false;
                    if len + 1 < max_w && src.peek() == Some(b'0') {
                        buf[len] = src.next().unwrap();
                        len += 1;
                        saw_mant_digit = true;
                        if len < max_w
                            && let Some(x) = src.peek()
                            && (x == b'x' || x == b'X')
                        {
                            buf[len] = src.next().unwrap();
                            len += 1;
                            is_hex = true;
                            saw_mant_digit = false;
                        }
                    }
                    while len < max_w {
                        let Some(c) = src.peek() else {
                            break;
                        };
                        if c == radix_b && !saw_dot {
                            saw_dot = true;
                            let _ = src.next();
                            buf[len] = b'.';
                            len += 1;
                            continue;
                        }
                        let is_dig = if is_hex {
                            c.is_ascii_hexdigit()
                        } else {
                            c.is_ascii_digit()
                        };
                        if is_dig {
                            saw_mant_digit = true;
                            buf[len] = src.next().unwrap();
                            len += 1;
                            continue;
                        }
                        break;
                    }
                    if !saw_mant_digit {
                        return Some(assigned);
                    }
                    let exp_mark = if is_hex {
                        |c: u8| c == b'p' || c == b'P'
                    } else {
                        |c: u8| c == b'e' || c == b'E'
                    };
                    if len < max_w && src.peek().is_some_and(exp_mark) {
                        buf[len] = src.next().unwrap();
                        len += 1;
                        if len < max_w && matches!(src.peek(), Some(b'+' | b'-')) {
                            buf[len] = src.next().unwrap();
                            len += 1;
                        }
                        let mut saw_exp_digit = false;
                        while len < max_w && src.peek().is_some_and(|c| c.is_ascii_digit()) {
                            buf[len] = src.next().unwrap();
                            len += 1;
                            saw_exp_digit = true;
                        }
                        if !saw_exp_digit {
                            return Some(assigned);
                        }
                    } else if is_hex {
                        // C99 hex floats require a `p`/`P` exponent; Wait: C allows `0x1` in strtod/scanf?
                        // Actually C99 §6.4.4.2 requires binary-exponent in hex-floating-constant,
                        // whereas POSIX `strtod` accepts `0x1` without `p`. Both `parse_f64_slice` handle it!
                    }
                }
                if len_mod == ScanLen::CapL {
                    let parsed = parse_ldbl_slice(&buf[..len]);
                    let used = parsed.consumed;
                    if used != len || used == 0 {
                        if used > 0 && used < len {
                            let mut j = len;
                            while j > used {
                                j -= 1;
                                src.push_back(buf[j]);
                            }
                        } else {
                            return Some(assigned);
                        }
                    }
                    if !suppress {
                        out.assign_ldbl(parsed.value);
                        assigned += 1;
                    }
                } else {
                    let parsed = parse_f64_slice(&buf[..len]);
                    let used = parsed.consumed;
                    if used != len || used == 0 {
                        if used > 0 && used < len {
                            let mut j = len;
                            while j > used {
                                j -= 1;
                                src.push_back(buf[j]);
                            }
                        } else {
                            return Some(assigned);
                        }
                    }
                    if !suppress {
                        out.assign_float(len_mod, parsed.value);
                        assigned += 1;
                    }
                }
            }
            _ => return Some(assigned),
        }
    }

    Some(assigned)
}
