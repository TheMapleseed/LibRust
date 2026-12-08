//! Pure-Rust `#![forbid(unsafe_code)]` GNU gettext plural rule evaluator (`__pleval`).

const MAX_DEPTH: usize = 100;

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    n: u64,
    depth: usize,
}

impl<'a> Parser<'a> {
    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    #[inline]
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn eval(&mut self) -> Option<u64> {
        let v = self.eval_ternary(true)?;
        self.skip_ws();
        if self.pos < self.src.len() && self.src[self.pos] != b';' {
            return None;
        }
        Some(v)
    }

    fn enter(&mut self) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        Some(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn eval_ternary(&mut self, active: bool) -> Option<u64> {
        self.enter()?;
        let cond = self.eval_or(active)?;
        let res = if self.peek() == Some(b'?') {
            self.pos += 1;
            let t = self.eval_ternary(active && cond != 0)?;
            if self.peek() != Some(b':') {
                self.leave();
                return None;
            }
            self.pos += 1;
            let f = self.eval_ternary(active && cond == 0)?;
            if cond != 0 { t } else { f }
        } else {
            cond
        };
        self.leave();
        Some(res)
    }

    fn eval_or(&mut self, active: bool) -> Option<u64> {
        let mut lhs = self.eval_and(active)?;
        loop {
            self.skip_ws();
            if self.src.get(self.pos..self.pos + 2) == Some(b"||") {
                self.pos += 2;
                let rhs = self.eval_and(active && lhs == 0)?;
                lhs = u64::from(lhs != 0 || rhs != 0);
            } else {
                return Some(lhs);
            }
        }
    }

    fn eval_and(&mut self, active: bool) -> Option<u64> {
        let mut lhs = self.eval_eq(active)?;
        loop {
            self.skip_ws();
            if self.src.get(self.pos..self.pos + 2) == Some(b"&&") {
                self.pos += 2;
                let rhs = self.eval_eq(active && lhs != 0)?;
                lhs = u64::from(lhs != 0 && rhs != 0);
            } else {
                return Some(lhs);
            }
        }
    }

    fn eval_eq(&mut self, active: bool) -> Option<u64> {
        let mut lhs = self.eval_rel(active)?;
        loop {
            self.skip_ws();
            if self.src.get(self.pos..self.pos + 2) == Some(b"==") {
                self.pos += 2;
                let rhs = self.eval_rel(active)?;
                lhs = u64::from(lhs == rhs);
            } else if self.src.get(self.pos..self.pos + 2) == Some(b"!=") {
                self.pos += 2;
                let rhs = self.eval_rel(active)?;
                lhs = u64::from(lhs != rhs);
            } else {
                return Some(lhs);
            }
        }
    }

    fn eval_rel(&mut self, active: bool) -> Option<u64> {
        let mut lhs = self.eval_add(active)?;
        loop {
            self.skip_ws();
            if self.src.get(self.pos..self.pos + 2) == Some(b"<=") {
                self.pos += 2;
                let rhs = self.eval_add(active)?;
                lhs = u64::from(lhs <= rhs);
            } else if self.src.get(self.pos..self.pos + 2) == Some(b">=") {
                self.pos += 2;
                let rhs = self.eval_add(active)?;
                lhs = u64::from(lhs >= rhs);
            } else if self.src.get(self.pos) == Some(&b'<') {
                self.pos += 1;
                let rhs = self.eval_add(active)?;
                lhs = u64::from(lhs < rhs);
            } else if self.src.get(self.pos) == Some(&b'>') {
                self.pos += 1;
                let rhs = self.eval_add(active)?;
                lhs = u64::from(lhs > rhs);
            } else {
                return Some(lhs);
            }
        }
    }

    fn eval_add(&mut self, active: bool) -> Option<u64> {
        let mut lhs = self.eval_mul(active)?;
        loop {
            self.skip_ws();
            match self.src.get(self.pos).copied() {
                Some(b'+') => {
                    self.pos += 1;
                    lhs = lhs.wrapping_add(self.eval_mul(active)?);
                }
                Some(b'-') => {
                    self.pos += 1;
                    lhs = lhs.wrapping_sub(self.eval_mul(active)?);
                }
                _ => return Some(lhs),
            }
        }
    }

    fn eval_mul(&mut self, active: bool) -> Option<u64> {
        let mut lhs = self.eval_unary(active)?;
        loop {
            self.skip_ws();
            match self.src.get(self.pos).copied() {
                Some(b'*') => {
                    self.pos += 1;
                    lhs = lhs.wrapping_mul(self.eval_unary(active)?);
                }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.eval_unary(active)?;
                    if rhs == 0 {
                        if active {
                            return None;
                        }
                        lhs = 0;
                    } else {
                        lhs = lhs.wrapping_div(rhs);
                    }
                }
                Some(b'%') => {
                    self.pos += 1;
                    let rhs = self.eval_unary(active)?;
                    if rhs == 0 {
                        if active {
                            return None;
                        }
                        lhs = 0;
                    } else {
                        lhs = lhs.wrapping_rem(rhs);
                    }
                }
                _ => return Some(lhs),
            }
        }
    }

    fn eval_unary(&mut self, active: bool) -> Option<u64> {
        self.enter()?;
        self.skip_ws();
        let res = match self.src.get(self.pos).copied() {
            Some(b'!') => {
                self.pos += 1;
                Some(u64::from(self.eval_unary(active)? == 0))
            }
            Some(b'(') => {
                self.pos += 1;
                let v = self.eval_ternary(active)?;
                if self.peek() != Some(b')') {
                    self.leave();
                    return None;
                }
                self.pos += 1;
                Some(v)
            }
            Some(b'n') => {
                self.pos += 1;
                Some(self.n)
            }
            Some(b) if b.is_ascii_digit() => {
                let mut val = 0u64;
                while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                    val = val
                        .wrapping_mul(10)
                        .wrapping_add(u64::from(self.src[self.pos] - b'0'));
                    self.pos += 1;
                }
                Some(val)
            }
            _ => None,
        };
        self.leave();
        res
    }
}

/// Evaluates a gettext C-like plural expression `expr` for count `n`.
/// Returns `u64::MAX` (`(unsigned long)-1`) on parse error, division by zero, or excessive nesting.
#[must_use]
pub fn eval_plural(expr: &[u8], n: u64) -> u64 {
    let mut p = Parser {
        src: expr,
        pos: 0,
        n,
        depth: 0,
    };
    p.eval().unwrap_or(u64::MAX)
}

/// `true` if `expr` is a syntactically valid plural expression ending at `;` or at
/// the end of `expr`. Nothing is evaluated, so no `n` can make it fail.
#[must_use]
pub fn is_valid_plural(expr: &[u8]) -> bool {
    let mut p = Parser {
        src: expr,
        pos: 0,
        n: 0,
        depth: 0,
    };
    if p.eval_ternary(false).is_none() {
        return false;
    }
    p.skip_ws();
    p.pos >= p.src.len() || p.src[p.pos] == b';'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pleval_handles_precedence_and_errors() {
        assert_eq!(eval_plural(b"n % 4;", 7), 3);
        assert_eq!(eval_plural(b"!n n;", 1), u64::MAX);
        assert_eq!(eval_plural(b"32n;", 1), u64::MAX);
        assert_eq!(eval_plural(b"n/n;", 0), u64::MAX);
        assert_eq!(eval_plural(b"n*3-;", 1), u64::MAX);
        assert_eq!(eval_plural(b"n?1:;", 13), u64::MAX);
        let mut deep = [b'!'; 202];
        deep[200] = b'n';
        deep[201] = b';';
        assert_eq!(eval_plural(&deep, 7), u64::MAX);
        let mut ok51 = [b'!'; 53];
        ok51[51] = b'n';
        ok51[52] = b';';
        assert_eq!(eval_plural(&ok51, 3), 0);
        assert_eq!(eval_plural(&ok51, 0), 1);
    }

    #[test]
    fn is_valid_plural_checks_syntax_only() {
        assert!(is_valid_plural(b"(n != 1);\n"));
        assert!(is_valid_plural(b"n/(n-1);"));
        assert!(is_valid_plural(
            b"n%10==1 && n%100!=11 ? 0 : n != 0 ? 1 : 2"
        ));
        assert!(!is_valid_plural(b"!n n;"));
        assert!(!is_valid_plural(b"(n != 1"));
        assert!(!is_valid_plural(b""));
    }
}
