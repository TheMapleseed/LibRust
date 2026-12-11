//! Pure-Rust `#![forbid(unsafe_code)]` support types and expression evaluators for `<wordexp.h>`.

use core::ffi::{c_char, c_int};

/// Reserve `p->we_offs` initial NULL slots in `p->we_wordv`.
///
/// Flag bits must match `include/wordexp.h` / POSIX (`WRDE_NOCMD = 1<<2`).
/// A shifted `WRDE_NOCMD` would treat the header value as `REUSE` and still run
/// `/bin/sh` command substitution — fail-closed alignment is a security fix.
pub const WRDE_DOOFFS: c_int = 1 << 0;
/// Append newly expanded words to an existing `wordexp_t`.
pub const WRDE_APPEND: c_int = 1 << 1;
/// Fail with `WRDE_CMDSUB` if command substitution is requested.
pub const WRDE_NOCMD: c_int = 1 << 2;
/// Reuse a previously allocated `wordexp_t` (freeing existing entries first).
pub const WRDE_REUSE: c_int = 1 << 3;
/// Permit printing shell/expansion diagnostics to `stderr`.
pub const WRDE_SHOWERR: c_int = 1 << 4;
/// Fail with `WRDE_BADVAL` when an unset parameter is expanded without default.
pub const WRDE_UNDEF: c_int = 1 << 5;

/// Operation unsupported (returned if unsupported).
pub const WRDE_NOSYS: c_int = -1;
/// Memory allocation failure.
pub const WRDE_NOSPACE: c_int = 1;
/// Unquoted shell metacharacter encountered.
pub const WRDE_BADCHAR: c_int = 2;
/// Undefined shell parameter expanded under `WRDE_UNDEF`.
pub const WRDE_BADVAL: c_int = 3;
/// Command substitution encountered under `WRDE_NOCMD`.
pub const WRDE_CMDSUB: c_int = 4;
/// Shell syntax error.
pub const WRDE_SYNTAX: c_int = 5;

/// Result structure populated by `wordexp` and released by `wordfree`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct wordexp_t {
    /// Number of expanded words (excluding `we_offs` leading NULLs).
    pub we_wordc: usize,
    /// NULL-terminated array of NUL-terminated word strings.
    pub we_wordv: *mut *mut c_char,
    /// Number of leading NULL slots when `WRDE_DOOFFS` is set.
    pub we_offs: usize,
}

/// Evaluates a POSIX shell arithmetic expression `expr` (already expanded to ASCII/UTF-8 bytes).
/// `resolve` resolves identifier names to `i64` (returning `Err(WRDE_*)` on `WRDE_UNDEF` failure).
pub fn eval_arith<F>(expr: &[u8], resolve: &mut F) -> Result<i64, c_int>
where
    F: FnMut(&[u8]) -> Result<i64, c_int>,
{
    let mut p = ArithParser {
        src: expr,
        pos: 0,
        resolve,
    };
    p.skip_ws();
    if p.pos >= p.src.len() {
        return Ok(0);
    }
    let val = p.parse_ternary(0)?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err(WRDE_SYNTAX);
    }
    Ok(val)
}

const MAX_ARITH_DEPTH: usize = 1024;

struct ArithParser<'a, F> {
    src: &'a [u8],
    pos: usize,
    resolve: &'a mut F,
}

impl<'a, F> ArithParser<'a, F>
where
    F: FnMut(&[u8]) -> Result<i64, c_int>,
{
    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn eat1(&mut self, a: u8) -> bool {
        self.skip_ws();
        if self.pos < self.src.len() && self.src[self.pos] == a {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn peek_binop(&mut self) -> Option<(u8, u8, usize)> {
        self.skip_ws();
        let b0 = *self.src.get(self.pos)?;
        let b1 = self.src.get(self.pos + 1).copied();
        // Returns (precedence 1..=10, op_id, len).
        Some(match (b0, b1) {
            (b'|', Some(b'|')) => (1, 1, 2),
            (b'&', Some(b'&')) => (2, 2, 2),
            (b'|', _) => (3, 3, 1),
            (b'^', _) => (4, 4, 1),
            (b'&', _) => (5, 5, 1),
            (b'=', Some(b'=')) => (6, 6, 2),
            (b'!', Some(b'=')) => (6, 7, 2),
            (b'<', Some(b'=')) => (7, 8, 2),
            (b'>', Some(b'=')) => (7, 9, 2),
            (b'<', Some(b'<')) => (8, 12, 2),
            (b'>', Some(b'>')) => (8, 13, 2),
            (b'<', _) => (7, 10, 1),
            (b'>', _) => (7, 11, 1),
            (b'+', _) => (9, 14, 1),
            (b'-', _) => (9, 15, 1),
            (b'*', _) => (10, 16, 1),
            (b'/', _) => (10, 17, 1),
            (b'%', _) => (10, 18, 1),
            _ => return None,
        })
    }

    fn parse_ternary(&mut self, depth: usize) -> Result<i64, c_int> {
        if depth > MAX_ARITH_DEPTH {
            return Err(WRDE_SYNTAX);
        }
        let cond = self.parse_binop(1, depth)?;
        if self.eat1(b'?') {
            let t = self.parse_ternary(depth + 1)?;
            if !self.eat1(b':') {
                return Err(WRDE_SYNTAX);
            }
            let f = self.parse_ternary(depth + 1)?;
            Ok(if cond != 0 { t } else { f })
        } else {
            Ok(cond)
        }
    }

    fn parse_binop(&mut self, min_prec: u8, depth: usize) -> Result<i64, c_int> {
        let mut lhs = self.parse_unary(depth)?;
        while let Some((prec, op, len)) = self.peek_binop() {
            if prec < min_prec {
                break;
            }
            self.pos += len;
            let rhs = self.parse_binop(prec + 1, depth)?;
            lhs = match op {
                1 => i64::from(lhs != 0 || rhs != 0),
                2 => i64::from(lhs != 0 && rhs != 0),
                3 => lhs | rhs,
                4 => lhs ^ rhs,
                5 => lhs & rhs,
                6 => i64::from(lhs == rhs),
                7 => i64::from(lhs != rhs),
                8 => i64::from(lhs <= rhs),
                9 => i64::from(lhs >= rhs),
                10 => i64::from(lhs < rhs),
                11 => i64::from(lhs > rhs),
                12 => lhs.wrapping_shl(rhs as u32),
                13 => lhs.wrapping_shr(rhs as u32),
                14 => lhs.wrapping_add(rhs),
                15 => lhs.wrapping_sub(rhs),
                16 => lhs.wrapping_mul(rhs),
                17 => {
                    if rhs == 0 {
                        return Err(WRDE_SYNTAX);
                    }
                    lhs.wrapping_div(rhs)
                }
                18 => {
                    if rhs == 0 {
                        return Err(WRDE_SYNTAX);
                    }
                    lhs.wrapping_rem(rhs)
                }
                _ => return Err(WRDE_SYNTAX),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<i64, c_int> {
        if self.eat1(b'+') {
            self.parse_unary(depth)
        } else if self.eat1(b'-') {
            Ok(self.parse_unary(depth)?.wrapping_neg())
        } else if self.eat1(b'~') {
            Ok(!self.parse_unary(depth)?)
        } else if self.eat1(b'!') {
            Ok(i64::from(self.parse_unary(depth)? == 0))
        } else {
            self.parse_primary(depth)
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Result<i64, c_int> {
        if self.eat1(b'(') {
            let val = self.parse_ternary(depth + 1)?;
            if !self.eat1(b')') {
                return Err(WRDE_SYNTAX);
            }
            return Ok(val);
        }
        match self.peek() {
            Some(b'0'..=b'9') => {
                let start = self.pos;
                while self.pos < self.src.len()
                    && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
                {
                    self.pos += 1;
                }
                parse_int_literal(&self.src[start..self.pos])
            }
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => {
                let start = self.pos;
                while self.pos < self.src.len()
                    && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
                {
                    self.pos += 1;
                }
                (self.resolve)(&self.src[start..self.pos])
            }
            _ => Err(WRDE_SYNTAX),
        }
    }
}

fn parse_int_literal(s: &[u8]) -> Result<i64, c_int> {
    if s.len() >= 2 && s[0] == b'0' && (s[1] == b'x' || s[1] == b'X') {
        let mut acc = 0i64;
        if s.len() == 2 {
            return Err(WRDE_SYNTAX);
        }
        for &b in &s[2..] {
            let d = match b {
                b'0'..=b'9' => i64::from(b - b'0'),
                b'a'..=b'f' => i64::from(b - b'a' + 10),
                b'A'..=b'F' => i64::from(b - b'A' + 10),
                _ => return Err(WRDE_SYNTAX),
            };
            acc = acc.wrapping_mul(16).wrapping_add(d);
        }
        Ok(acc)
    } else if s.len() >= 2 && s[0] == b'0' {
        let mut acc = 0i64;
        for &b in &s[1..] {
            if !(b'0'..=b'7').contains(&b) {
                return Err(WRDE_SYNTAX);
            }
            acc = acc.wrapping_mul(8).wrapping_add(i64::from(b - b'0'));
        }
        Ok(acc)
    } else {
        let mut acc = 0i64;
        for &b in s {
            if !b.is_ascii_digit() {
                return Err(WRDE_SYNTAX);
            }
            acc = acc.wrapping_mul(10).wrapping_add(i64::from(b - b'0'));
        }
        Ok(acc)
    }
}

/// Checks whether `name` is a valid POSIX shell identifier (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub fn is_valid_ident(name: &[u8]) -> bool {
    !name.is_empty()
        && (name[0].is_ascii_alphabetic() || name[0] == b'_')
        && name[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Strips shortest (`longest == false`) or longest (`longest == true`) prefix matching glob `pat` from `val`.
#[must_use]
pub fn strip_prefix_glob<'a>(val: &'a [u8], pat: &[u8], longest: bool) -> &'a [u8] {
    if longest {
        for split in (0..=val.len()).rev() {
            if crate::pattern::fnmatch_slice(pat, &val[..split], 0) {
                return &val[split..];
            }
        }
    } else {
        for split in 0..=val.len() {
            if crate::pattern::fnmatch_slice(pat, &val[..split], 0) {
                return &val[split..];
            }
        }
    }
    val
}

/// Strips shortest (`longest == false`) or longest (`longest == true`) suffix matching glob `pat` from `val`.
#[must_use]
pub fn strip_suffix_glob<'a>(val: &'a [u8], pat: &[u8], longest: bool) -> &'a [u8] {
    if longest {
        for split in 0..=val.len() {
            if crate::pattern::fnmatch_slice(pat, &val[split..], 0) {
                return &val[..split];
            }
        }
    } else {
        for split in (0..=val.len()).rev() {
            if crate::pattern::fnmatch_slice(pat, &val[split..], 0) {
                return &val[..split];
            }
        }
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arith_eval_ops() {
        let mut r = |name: &[u8]| match name {
            b"X" => Ok(2),
            b"UNSET" => Ok(0),
            _ => Err(WRDE_BADVAL),
        };
        assert_eq!(eval_arith(b"3*4", &mut r), Ok(12));
        assert_eq!(eval_arith(b"1+2*3", &mut r), Ok(7));
        assert_eq!(eval_arith(b"(1+2)*3", &mut r), Ok(9));
        assert_eq!(eval_arith(b"-5+3", &mut r), Ok(-2));
        assert_eq!(eval_arith(b"X+1", &mut r), Ok(3));
        assert_eq!(eval_arith(b"\"1\"", &mut r), Err(WRDE_SYNTAX));
    }
}
