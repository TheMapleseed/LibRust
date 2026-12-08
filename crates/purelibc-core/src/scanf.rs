//! Pure `#![forbid(unsafe_code)]` C11 `scanf` engine.

use core::ffi::c_int;

use crate::errno::EINVAL;
use crate::ldbl::LongDouble;
use crate::math::RoundMode;
use crate::strtod::{
    NumFormat, grouped_prefix_len, parse_f32_with, parse_f64_with, parse_ldbl_with,
};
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
    /// Rounding mode for floating-point conversions (the caller's `fegetround`).
    fn round_mode(&self) -> RoundMode {
        RoundMode::ToNearest
    }
    /// Digit representations of the active locale for the `I` flag.
    fn locale_digits(&self) -> LocaleDigits {
        LocaleDigits::ascii()
    }
}

/// Most digit representation levels (`indigits` plus the `to_inpunct` map) kept per locale.
pub const MAX_DIGIT_LEVELS: usize = 8;
/// Longest encoded digit representation (`MB_LEN_MAX`).
pub const MAX_DIGIT_BYTES: usize = 16;

#[derive(Clone, Copy)]
struct DigitRepr {
    bytes: [u8; MAX_DIGIT_BYTES],
    len: u8,
}

impl DigitRepr {
    const EMPTY: Self = Self {
        bytes: [0; MAX_DIGIT_BYTES],
        len: 0,
    };

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// The encoded representations of the digits 0-9 a locale accepts under the
/// `I` flag, one set per level, in the order glibc tries them.
#[derive(Clone, Copy)]
pub struct LocaleDigits {
    sets: [[DigitRepr; 10]; MAX_DIGIT_LEVELS],
    levels: usize,
}

impl LocaleDigits {
    /// No digit levels at all.
    pub const fn empty() -> Self {
        Self {
            sets: [[DigitRepr::EMPTY; 10]; MAX_DIGIT_LEVELS],
            levels: 0,
        }
    }

    /// The C locale: ASCII `0`-`9` only.
    pub fn ascii() -> Self {
        let mut d = Self::empty();
        let ascii: [&[u8]; 10] = [b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9"];
        let _ = d.push_level(&ascii);
        d
    }

    /// Appends one level of digit representations.
    ///
    /// Returns `false` (leaving `self` unchanged) when every level is in use or a
    /// representation is empty or longer than [`MAX_DIGIT_BYTES`].
    pub fn push_level(&mut self, digits: &[&[u8]; 10]) -> bool {
        if self.levels >= MAX_DIGIT_LEVELS
            || digits
                .iter()
                .any(|d| d.is_empty() || d.len() > MAX_DIGIT_BYTES)
        {
            return false;
        }
        for (slot, d) in self.sets[self.levels].iter_mut().zip(digits) {
            slot.bytes[..d.len()].copy_from_slice(d);
            slot.len = d.len() as u8;
        }
        self.levels += 1;
        true
    }

    /// Number of levels.
    pub fn levels(&self) -> usize {
        self.levels
    }

    fn repr(&self, level: usize, digit: usize) -> &[u8] {
        self.sets[level][digit].as_slice()
    }
}

/// Reconciles the bytes read for a floating-point field with the `used` bytes the
/// conversion accepted. Returns `false` when nothing was accepted.
///
/// Without grouping an unused tail is pushed back; with grouping a misgrouped
/// tail stays consumed, as in glibc.
fn settle_float(src: &mut dyn ScanSource, read: &[u8], used: usize, group: bool) -> bool {
    if used == 0 {
        return false;
    }
    if !group {
        for &b in read[used.min(read.len())..].iter().rev() {
            src.push_back(b);
        }
    }
    true
}

/// Conversion flags between `%` and the field width.
#[derive(Clone, Copy, Default)]
struct ConvFlags {
    /// `*`: match but do not assign.
    suppress: bool,
    /// `'`: accept the locale's thousands separator (decimal conversions).
    group: bool,
    /// `I`: accept the locale's digit representations (decimal integers).
    i18n: bool,
}

fn parse_flags(fmt: &[u8], fi: &mut usize, flags: &mut ConvFlags) {
    while let Some(&b) = fmt.get(*fi) {
        match b {
            b'*' => flags.suppress = true,
            b'\'' => flags.group = true,
            b'I' => flags.i18n = true,
            _ => return,
        }
        *fi += 1;
    }
}

fn parse_number(fmt: &[u8], fi: &mut usize) -> Option<usize> {
    let mut seen = false;
    let mut v = 0usize;
    while let Some(&b) = fmt.get(*fi) {
        if !b.is_ascii_digit() {
            break;
        }
        seen = true;
        v = v.saturating_mul(10).saturating_add(usize::from(b - b'0'));
        *fi += 1;
    }
    seen.then_some(v)
}

/// Tries to consume `repr` from `src` within `avail` bytes. On a mismatch every byte
/// read is pushed back and `false` is returned.
fn match_repr(src: &mut dyn ScanSource, repr: &[u8], avail: usize) -> bool {
    if repr.len() > avail {
        return false;
    }
    let mut got = 0usize;
    while got < repr.len() {
        if src.peek() != Some(repr[got]) {
            break;
        }
        let _ = src.next();
        got += 1;
    }
    if got == repr.len() {
        return true;
    }
    while got > 0 {
        got -= 1;
        src.push_back(repr[got]);
    }
    false
}

/// glibc's `I`-flag decimal digit reader: the first digit fixes which level of
/// representations the remaining digits must come from; each digit is stored as
/// its ASCII form.
fn scan_locale_digits(
    src: &mut dyn ScanSource,
    digits: &LocaleDigits,
    thousands: &[u8],
    buf: &mut [u8],
    len: &mut usize,
    mut avail: usize,
) -> bool {
    let mut saw_digit = false;
    let mut from_level = 0usize;
    let mut to_level = digits.levels().saturating_sub(1);
    while *len < buf.len() && avail > 0 && digits.levels() > 0 {
        let mut found = None;
        'levels: for level in from_level..=to_level {
            for n in 0..10 {
                let repr = digits.repr(level, n);
                if match_repr(src, repr, avail) {
                    avail -= repr.len();
                    found = Some((level, n));
                    break 'levels;
                }
            }
        }
        match found {
            Some((level, n)) => {
                from_level = level;
                to_level = level;
                buf[*len] = b'0' + n as u8;
                *len += 1;
                saw_digit = true;
            }
            None => {
                if !push_separator(src, thousands, buf, len, &mut avail) {
                    break;
                }
            }
        }
    }
    saw_digit
}

/// Consumes the thousands separator `thousands` (if non-empty and next in `src`)
/// into `buf`. Returns whether it did.
fn push_separator(
    src: &mut dyn ScanSource,
    thousands: &[u8],
    buf: &mut [u8],
    len: &mut usize,
    avail: &mut usize,
) -> bool {
    if thousands.is_empty()
        || buf.len().saturating_sub(*len) < thousands.len()
        || !match_repr(src, thousands, *avail)
    {
        return false;
    }
    buf[*len..*len + thousands.len()].copy_from_slice(thousands);
    *len += thousands.len();
    *avail -= thousands.len();
    true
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

        let mut flags = ConvFlags::default();
        parse_flags(fmt, &mut fi, &mut flags);
        let mut width = parse_number(fmt, &mut fi);
        if width.is_some() && fi < fmt.len() && fmt[fi] == b'$' {
            // POSIX positional selector `N$`: arguments are consumed in order, so
            // only the rest of the specifier (flags, width) is significant.
            fi += 1;
            parse_flags(fmt, &mut fi, &mut flags);
            width = parse_number(fmt, &mut fi);
        }
        let suppress = flags.suppress;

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
                let nf = src.numeric();
                let thousands: &[u8] = if flags.group && cur_base == 10 {
                    nf.thousands
                } else {
                    b""
                };
                let digits_start = len;
                let avail = width.map_or(usize::MAX, |w| w.saturating_sub(len));
                if flags.i18n && cur_base == 10 {
                    let digits = src.locale_digits();
                    saw_digit |= scan_locale_digits(
                        src,
                        &digits,
                        thousands,
                        &mut buf[..max_w],
                        &mut len,
                        avail,
                    );
                } else {
                    let mut avail = avail;
                    while len < max_w && avail > 0 {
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
                        if ok {
                            buf[len] = src.next().unwrap();
                            len += 1;
                            avail -= 1;
                            saw_digit = true;
                        } else if !push_separator(
                            src,
                            thousands,
                            &mut buf[..max_w],
                            &mut len,
                            &mut avail,
                        ) {
                            break;
                        }
                    }
                }
                if !saw_digit {
                    return Some(assigned);
                }
                // A grouped number ends at its correctly grouped prefix; whatever
                // follows was consumed but does not contribute (glibc `strtol` with
                // grouping).
                let end = if thousands.is_empty() {
                    len
                } else {
                    digits_start + grouped_prefix_len(&buf[digits_start..len], &nf)
                };
                let mut digits = [0u8; 256];
                let mut dlen = 0usize;
                let mut k = 0usize;
                while k < end {
                    if !thousands.is_empty() && buf[k..end].starts_with(thousands) {
                        k += thousands.len();
                        continue;
                    }
                    digits[dlen] = buf[k];
                    dlen += 1;
                    k += 1;
                }
                // Allow the `0b`/`0B` prefix only when we consumed it above.
                let parsed = parse_u64_slice_ex(&digits[..dlen], base, signed, cur_base == 2);
                if parsed.consumed == 0 || (thousands.is_empty() && parsed.consumed != dlen) {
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
                let thousands: &[u8] = if flags.group { nf.thousands } else { b"" };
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
                            buf[len] = radix_b;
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
                        let mut avail = max_w - len;
                        if !saw_dot
                            && !is_hex
                            && saw_mant_digit
                            && push_separator(
                                src,
                                thousands,
                                &mut buf[..max_w],
                                &mut len,
                                &mut avail,
                            )
                        {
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
                    }
                    // A hex mantissa without a `p` exponent is accepted, as by `strtod`.
                }
                let pnf = NumFormat {
                    radix: if nf.radix.len() == 1 { nf.radix } else { b"." },
                    thousands: nf.thousands,
                    grouping: nf.grouping,
                };
                let group = !thousands.is_empty();
                if len_mod == ScanLen::CapL {
                    let parsed = parse_ldbl_with(&buf[..len], src.round_mode(), &pnf, group);
                    if !settle_float(src, &buf[..len], parsed.consumed, group) {
                        return Some(assigned);
                    }
                    if !suppress {
                        out.assign_ldbl(parsed.value);
                        assigned += 1;
                    }
                } else {
                    // A `float` target is converted once, as by `strtof`; widening the
                    // exact `f32` result to `f64` for `assign_float` is lossless.
                    let (value, consumed) = if len_mod == ScanLen::None {
                        let p = parse_f32_with(&buf[..len], src.round_mode(), &pnf, group);
                        (f64::from(p.value), p.consumed)
                    } else {
                        let p = parse_f64_with(&buf[..len], src.round_mode(), &pnf, group);
                        (p.value, p.consumed)
                    };
                    if !settle_float(src, &buf[..len], consumed, group) {
                        return Some(assigned);
                    }
                    if !suppress {
                        out.assign_float(len_mod, value);
                        assigned += 1;
                    }
                }
            }
            _ => return Some(assigned),
        }
    }

    Some(assigned)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Src<'a> {
        bytes: &'a [u8],
        pos: usize,
        digits: LocaleDigits,
        nf: NumFormat<'static>,
    }

    impl ScanSource for Src<'_> {
        fn peek(&mut self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }
        fn next(&mut self) -> Option<u8> {
            let b = self.peek()?;
            self.pos += 1;
            Some(b)
        }
        fn push_back(&mut self, _b: u8) {
            self.pos -= 1;
        }
        fn consumed(&self) -> usize {
            self.pos
        }
        fn numeric(&self) -> NumFormat<'static> {
            self.nf
        }
        fn locale_digits(&self) -> LocaleDigits {
            self.digits
        }
    }

    #[derive(Default)]
    struct Out {
        ints: std::vec::Vec<u64>,
        floats: std::vec::Vec<f64>,
    }

    impl ScanOut for Out {
        fn assign_int(&mut self, _len: ScanLen, val: u64) {
            self.ints.push(val);
        }
        fn assign_ptr(&mut self, val: usize) {
            self.ints.push(val as u64);
        }
        fn assign_float(&mut self, _len: ScanLen, val: f64) {
            self.floats.push(val);
        }
        fn assign_ldbl(&mut self, _val: LongDouble) {}
        fn begin_bytes(&mut self, _suppress: bool) {}
        fn write_byte(&mut self, _idx: usize, _b: u8) {}
        fn finish_bytes(&mut self, _nul_at: Option<usize>) {}
    }

    /// ASCII digits plus the Extended Arabic-Indic digits U+06F0..U+06F9 in UTF-8.
    fn persian() -> LocaleDigits {
        let mut d = LocaleDigits::ascii();
        let reprs: [[u8; 2]; 10] = core::array::from_fn(|n| [0xdb, 0xb0 + n as u8]);
        let level: [&[u8]; 10] = core::array::from_fn(|n| &reprs[n][..]);
        assert!(d.push_level(&level));
        d
    }

    fn scan(
        input: &[u8],
        fmt: &[u8],
        digits: LocaleDigits,
        nf: NumFormat<'static>,
    ) -> (Option<c_int>, Out, usize) {
        let mut src = Src {
            bytes: input,
            pos: 0,
            digits,
            nf,
        };
        let mut out = Out::default();
        let rc = scanf_core(&mut src, fmt, &mut out);
        (rc, out, src.pos)
    }

    #[test]
    fn i_flag_reads_locale_digits() {
        let (rc, out, _) = scan("۱۰۰".as_bytes(), b"%Id", persian(), NumFormat::C);
        assert_eq!(rc, Some(1));
        assert_eq!(out.ints, [100]);
        let (rc, out, _) = scan(b"42", b"%Id", persian(), NumFormat::C);
        assert_eq!((rc, out.ints.as_slice()), (Some(1), &[42][..]));
    }

    #[test]
    fn i_flag_locks_the_first_digit_level() {
        // After a Persian digit an ASCII digit ends the number.
        let (rc, out, pos) = scan("۱2".as_bytes(), b"%Id", persian(), NumFormat::C);
        assert_eq!((rc, out.ints.as_slice(), pos), (Some(1), &[1][..], 2));
    }

    #[test]
    fn without_i_flag_locale_digits_do_not_match() {
        let (rc, out, _) = scan("۱".as_bytes(), b"%d", persian(), NumFormat::C);
        assert_eq!(rc, Some(0));
        assert!(out.ints.is_empty());
    }

    #[test]
    fn i_flag_respects_width() {
        let (rc, out, pos) = scan("۱۲۳".as_bytes(), b"%I4d", persian(), NumFormat::C);
        assert_eq!((rc, out.ints.as_slice(), pos), (Some(1), &[12][..], 4));
    }

    #[test]
    fn group_flag_accepts_correct_grouping() {
        let nf = NumFormat {
            radix: b".",
            thousands: b",",
            grouping: &[3, 3],
        };
        let (rc, out, _) = scan(b"1,234,567", b"%'d", LocaleDigits::ascii(), nf);
        assert_eq!((rc, out.ints.as_slice()), (Some(1), &[1_234_567][..]));
        // Without `'` the separator ends the number.
        let (_, out, pos) = scan(b"1,234", b"%d", LocaleDigits::ascii(), nf);
        assert_eq!((out.ints.as_slice(), pos), (&[1][..], 1));
        // A misgrouped tail is consumed but does not contribute.
        let (_, out, pos) = scan(b"12,34", b"%'d", LocaleDigits::ascii(), nf);
        assert_eq!((out.ints.as_slice(), pos), (&[12][..], 5));
        let (_, out, _) = scan(b"1,234.5", b"%'lf", LocaleDigits::ascii(), nf);
        assert_eq!(out.floats, [1234.5]);
    }

    #[test]
    fn positional_selector_keeps_width() {
        let (rc, out, pos) = scan(b"12345", b"%1$3d", LocaleDigits::ascii(), NumFormat::C);
        assert_eq!((rc, out.ints.as_slice(), pos), (Some(1), &[123][..], 3));
    }

    #[test]
    fn float_target_is_rounded_once() {
        // Halfway between two floats after f64 rounding would round differently.
        let (_, out, _) = scan(
            b"1.00000005960464477539062500001",
            b"%f",
            LocaleDigits::ascii(),
            NumFormat::C,
        );
        assert_eq!(out.floats, [f64::from(1.000_000_1_f32)]);
    }
}
