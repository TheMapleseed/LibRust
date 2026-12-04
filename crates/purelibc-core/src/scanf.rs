//! Pure `#![forbid(unsafe_code)]` C11 `scanf` engine.

use core::ffi::c_int;

use crate::strtod::parse_f64_slice;
use crate::strtol::parse_u64_slice;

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
    /// Stores an `f32` or `f64` into the next argument matching `len`.
    fn assign_float(&mut self, len: ScanLen, val: f64);
    /// Consumes the next string/character destination pointer when `!suppress`.
    fn begin_bytes(&mut self, suppress: bool);
    /// Writes byte `b` at index `idx` of the active byte buffer (no-op if suppressed/null).
    fn write_byte(&mut self, idx: usize, b: u8);
    /// Optionally writes trailing NUL at `nul_idx` and clears active buffer.
    fn finish_bytes(&mut self, nul_at: Option<usize>);
}

/// Pure safe C11 `scanf` core. Returns `None` for `EOF`, `Some(assigned)` otherwise.
pub fn scanf_core(src: &mut dyn ScanSource, fmt: &[u8], out: &mut dyn ScanOut) -> Option<c_int> {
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
            width = Some(wval);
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
            let max_w = width.unwrap_or(usize::MAX);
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
                let max_w = width.unwrap_or(usize::MAX);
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
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' => {
                let base: c_int = match spec {
                    b'd' | b'u' => 10,
                    b'o' => 8,
                    b'x' | b'X' | b'p' => 16,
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
                if (base == 0 || base == 16) && len < max_w && src.peek() == Some(b'0') {
                    let z = src.next().unwrap();
                    buf[len] = z;
                    len += 1;
                    if len < max_w
                        && let Some(x) = src.peek()
                        && (x == b'x' || x == b'X')
                    {
                        let xch = src.next().unwrap();
                        if len < max_w && src.peek().is_some_and(|d| d.is_ascii_hexdigit()) {
                            buf[len] = xch;
                            len += 1;
                            cur_base = 16;
                        } else {
                            src.push_back(xch);
                            if base == 0 {
                                cur_base = 8;
                            }
                        }
                    } else if base == 0 {
                        cur_base = 8;
                    }
                }
                while len < max_w {
                    let Some(b) = src.peek() else {
                        break;
                    };
                    let ok = match cur_base {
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
                }
                let parsed = parse_u64_slice(&buf[..len], base, signed);
                if parsed.consumed == 0 {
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
                let mut buf = [0u8; 512];
                let mut len = 0usize;
                while len < max_w {
                    let Some(b) = src.peek() else {
                        break;
                    };
                    if is_c_space(b) {
                        break;
                    }
                    if matches!(
                        b,
                        b'0'..=b'9'
                            | b'a'..=b'f'
                            | b'A'..=b'F'
                            | b'x'
                            | b'X'
                            | b'p'
                            | b'P'
                            | b'i'
                            | b'I'
                            | b'n'
                            | b'N'
                            | b't'
                            | b'T'
                            | b'y'
                            | b'Y'
                            | b'.'
                            | b'+'
                            | b'-'
                            | b'('
                            | b')'
                            | b'_'
                    ) {
                        buf[len] = src.next().unwrap();
                        len += 1;
                    } else {
                        break;
                    }
                }
                let parsed = parse_f64_slice(&buf[..len]);
                let used = parsed.consumed;
                if used < len && used > 0 {
                    let mut j = len;
                    while j > used {
                        j -= 1;
                        src.push_back(buf[j]);
                    }
                }
                if used == 0 {
                    return Some(assigned);
                }
                if !suppress {
                    out.assign_float(len_mod, parsed.value);
                    assigned += 1;
                }
            }
            _ => return Some(assigned),
        }
    }

    Some(assigned)
}
