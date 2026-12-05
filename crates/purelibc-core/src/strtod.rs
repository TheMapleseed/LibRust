//! Safe byte-slice floating-point parsing (`strtod`, `strtof`, `strtold`).

use core::ffi::c_int;
use core::str::FromStr;

use crate::errno::ERANGE;
use crate::ldbl::{LongDouble, dec_to_f32, dec_to_ldbl, pack_f32, pack_ldbl};

#[inline]
const fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn pack_f64(neg: bool, mut sig: u64, mut exp2: i64, sticky: bool) -> (f64, bool) {
    let sign_bit = u64::from(neg) << 63;
    if sig == 0 {
        return (f64::from_bits(sign_bit), false);
    }

    let lz = sig.leading_zeros() as i64;
    if lz > 1 {
        sig <<= (lz - 1) as u32;
        exp2 -= lz - 1;
    } else if lz == 0 {
        let lost = (sig & 1) != 0;
        sig >>= 1;
        exp2 += 1;
        return pack_f64_aligned(sign_bit, sig, exp2, sticky || lost);
    }
    pack_f64_aligned(sign_bit, sig, exp2, sticky)
}

fn pack_f64_aligned(sign_bit: u64, sig: u64, exp2: i64, mut sticky: bool) -> (f64, bool) {
    let mut unbiased = exp2 + 62;
    let mut shift = 10i64;

    if unbiased < -1022 {
        let extra = -1022 - unbiased;
        if extra > 55 {
            return (f64::from_bits(sign_bit), true);
        }
        shift += extra;
        unbiased = -1023;
    }

    let round_bit_pos = (shift - 1) as u32;
    let round_mask = 1u64 << round_bit_pos;
    let sticky_mask = round_mask - 1;
    if (sig & sticky_mask) != 0 {
        sticky = true;
    }
    let round = (sig & round_mask) != 0;
    let mut mant = sig >> (shift as u32);

    if round && (sticky || (mant & 1) != 0) {
        mant += 1;
        if unbiased == -1023 && mant == (1u64 << 52) {
            unbiased = -1022;
        } else if mant == (1u64 << 53) {
            mant >>= 1;
            unbiased += 1;
        }
    }

    if unbiased > 1023 {
        return (f64::from_bits(sign_bit | (0x7ffu64 << 52)), true);
    }

    if unbiased == -1023 {
        let underflow = mant == 0;
        return (f64::from_bits(sign_bit | mant), underflow);
    }

    let biased = (unbiased + 1023) as u64;
    let bits = sign_bit | (biased << 52) | (mant & ((1u64 << 52) - 1));
    (f64::from_bits(bits), false)
}

fn parse_hex_float(s: &[u8], neg: bool) -> Option<(f64, usize, bool)> {
    let mut i = 0usize;
    let mut saw_digit = false;
    let mut saw_dot = false;
    let mut sig: u64 = 0;
    let mut sticky = false;
    let mut exp2: i64 = 0;

    while i < s.len() {
        let b = s[i];
        if b == b'.' && !saw_dot {
            saw_dot = true;
            i += 1;
            continue;
        }
        if let Some(d) = hex_val(b) {
            saw_digit = true;
            if sig == 0 && d == 0 {
                if saw_dot {
                    exp2 = exp2.saturating_sub(4);
                }
            } else if sig < (1u64 << 59) {
                sig = (sig << 4) | u64::from(d);
                if saw_dot {
                    exp2 = exp2.saturating_sub(4);
                }
            } else {
                if d != 0 {
                    sticky = true;
                }
                if !saw_dot {
                    exp2 = exp2.saturating_add(4);
                }
            }
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return None;
    }

    if i < s.len() && (s[i] == b'p' || s[i] == b'P') {
        let save = i;
        i += 1;
        let mut eneg = false;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            eneg = s[i] == b'-';
            i += 1;
        }
        let exp_start = i;
        let mut pexp: i64 = 0;
        while i < s.len() && s[i].is_ascii_digit() {
            pexp = pexp
                .saturating_mul(10)
                .saturating_add(i64::from(s[i] - b'0'));
            i += 1;
        }
        if i == exp_start {
            i = save;
        } else if eneg {
            exp2 = exp2.saturating_sub(pexp);
        } else {
            exp2 = exp2.saturating_add(pexp);
        }
    }

    let (val, range_err) = pack_f64(neg, sig, exp2, sticky);
    Some((val, i, range_err))
}

fn parse_dec_float(s: &[u8], neg: bool) -> Option<(f64, usize, bool)> {
    let mut i = 0usize;
    let mut saw_digit = false;
    let mut saw_dot = false;
    let mut nonzero = false;

    while i < s.len() {
        let b = s[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            if b != b'0' {
                nonzero = true;
            }
            i += 1;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return None;
    }

    let mant_end = i;
    if i < s.len() && (s[i] == b'e' || s[i] == b'E') {
        let save = i;
        i += 1;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            i = save;
        }
    }

    let mut slice_buf = [0u8; 1024];
    let parsed: f64 = if i < slice_buf.len() {
        slice_buf[0] = if neg { b'-' } else { b'+' };
        slice_buf[1..1 + i].copy_from_slice(&s[..i]);
        core::str::from_utf8(&slice_buf[..1 + i])
            .ok()
            .and_then(|t| f64::from_str(t).ok())
            .unwrap_or(if neg { -0.0 } else { 0.0 })
    } else {
        let mut norm = [0u8; 900];
        let mut pos = 0usize;
        norm[pos] = if neg { b'-' } else { b'+' };
        pos += 1;
        let mut sig_digits = 0usize;
        let mut seen_nz = false;
        let mut seen_dot = false;
        let mut extra_exp: i64 = 0;
        let mut sticky_nonzero = false;

        for &b in &s[..mant_end] {
            if b == b'.' {
                seen_dot = true;
                if pos < 820 {
                    norm[pos] = b'.';
                    pos += 1;
                }
                continue;
            }
            if !seen_nz && b == b'0' {
                if seen_dot {
                    extra_exp -= 1;
                }
                continue;
            }
            seen_nz = true;
            if sig_digits < 780 {
                norm[pos] = b;
                pos += 1;
                sig_digits += 1;
            } else {
                if b != b'0' {
                    sticky_nonzero = true;
                }
                if !seen_dot {
                    extra_exp += 1;
                }
            }
        }
        if sig_digits == 0 {
            let z = if neg { -0.0 } else { 0.0 };
            return Some((z, i, false));
        }
        if sticky_nonzero {
            norm[pos] = b'1';
            pos += 1;
            if !seen_dot {
                extra_exp -= 1;
            }
        }
        let mut orig_exp: i64 = 0;
        if mant_end < i {
            let mut ei = mant_end + 1;
            let mut eneg = false;
            if ei < i && (s[ei] == b'+' || s[ei] == b'-') {
                eneg = s[ei] == b'-';
                ei += 1;
            }
            while ei < i {
                orig_exp = orig_exp
                    .saturating_mul(10)
                    .saturating_add(i64::from(s[ei] - b'0'));
                ei += 1;
            }
            if eneg {
                orig_exp = -orig_exp;
            }
        }
        let total_exp = orig_exp + extra_exp;
        norm[pos] = b'e';
        pos += 1;
        if total_exp < 0 {
            norm[pos] = b'-';
            pos += 1;
        }
        let mut mag = total_exp.unsigned_abs();
        let mut edig = [0u8; 24];
        let mut en = 0usize;
        loop {
            edig[en] = b'0' + (mag % 10) as u8;
            en += 1;
            mag /= 10;
            if mag == 0 {
                break;
            }
        }
        while en > 0 {
            en -= 1;
            norm[pos] = edig[en];
            pos += 1;
        }
        core::str::from_utf8(&norm[..pos])
            .ok()
            .and_then(|t| f64::from_str(t).ok())
            .unwrap_or(if neg { -0.0 } else { 0.0 })
    };

    let range_err = parsed.is_infinite() || (nonzero && parsed == 0.0);
    Some((parsed, i, range_err))
}

/// Parsed `f64` result from a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ParsedF64 {
    /// Parsed `f64` value (`0.0` if no valid subject sequence).
    pub value: f64,
    /// Bytes consumed (`0` if no valid subject sequence).
    pub consumed: usize,
    /// Optional `errno` (`ERANGE` on overflow/underflow).
    pub errno: Option<c_int>,
}

/// Parses an IEEE-754 `double` from a byte slice according to C11 `strtod`.
pub fn parse_f64_slice(bytes: &[u8]) -> ParsedF64 {
    let mut i = 0usize;
    while i < bytes.len() && is_c_space(bytes[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }

    let rest = &bytes[i..];

    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"inf") {
        let adv = if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"infinity") {
            8
        } else {
            3
        };
        return ParsedF64 {
            value: if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            },
            consumed: i + adv,
            errno: None,
        };
    }

    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"nan") {
        let mut adv = 3usize;
        if rest.get(3) == Some(&b'(') {
            let mut j = 4usize;
            while j < rest.len() && (rest[j].is_ascii_alphanumeric() || rest[j] == b'_') {
                j += 1;
            }
            if j < rest.len() && rest[j] == b')' {
                adv = j + 1;
            }
        }
        return ParsedF64 {
            value: if neg { -f64::NAN } else { f64::NAN },
            consumed: i + adv,
            errno: None,
        };
    }

    if rest.len() >= 2
        && rest[0] == b'0'
        && (rest[1] == b'x' || rest[1] == b'X')
        && let Some((val, consumed, range_err)) = parse_hex_float(&rest[2..], neg)
    {
        return ParsedF64 {
            value: val,
            consumed: i + 2 + consumed,
            errno: range_err.then_some(ERANGE),
        };
    }

    if let Some((val, consumed, range_err)) = parse_dec_float(rest, neg) {
        return ParsedF64 {
            value: val,
            consumed: i + consumed,
            errno: range_err.then_some(ERANGE),
        };
    }

    ParsedF64 {
        value: 0.0,
        consumed: 0,
        errno: None,
    }
}

/// Parsed `f32` result from a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ParsedF32 {
    /// Parsed `f32` value (`0.0` if no valid subject sequence).
    pub value: f32,
    /// Bytes consumed (`0` if no valid subject sequence).
    pub consumed: usize,
    /// Optional `errno` (`ERANGE` on overflow/underflow).
    pub errno: Option<c_int>,
}

fn parse_hex_f32(s: &[u8], neg: bool) -> Option<(f32, usize, bool)> {
    let mut i = 0usize;
    let mut saw_digit = false;
    let mut saw_dot = false;
    let mut sig: u64 = 0;
    let mut sticky = false;
    let mut exp2: i32 = 0;

    while i < s.len() {
        let b = s[i];
        if b == b'.' && !saw_dot {
            saw_dot = true;
            i += 1;
            continue;
        }
        if let Some(d) = hex_val(b) {
            saw_digit = true;
            if sig == 0 && d == 0 {
                if saw_dot {
                    exp2 = exp2.saturating_sub(4);
                }
            } else if sig < (1u64 << 59) {
                sig = (sig << 4) | u64::from(d);
                if saw_dot {
                    exp2 = exp2.saturating_sub(4);
                }
            } else {
                if d != 0 {
                    sticky = true;
                }
                if !saw_dot {
                    exp2 = exp2.saturating_add(4);
                }
            }
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return None;
    }

    if i < s.len() && (s[i] == b'p' || s[i] == b'P') {
        let save = i;
        i += 1;
        let mut eneg = false;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            eneg = s[i] == b'-';
            i += 1;
        }
        let exp_start = i;
        let mut pexp: i64 = 0;
        while i < s.len() && s[i].is_ascii_digit() {
            pexp = pexp
                .saturating_mul(10)
                .saturating_add(i64::from(s[i] - b'0'));
            i += 1;
        }
        if i == exp_start {
            i = save;
        } else {
            let delta = pexp.min(50_000) as i32;
            exp2 = if eneg {
                exp2.saturating_sub(delta)
            } else {
                exp2.saturating_add(delta)
            };
        }
    }

    if sig == 0 {
        return Some((if neg { -0.0 } else { 0.0 }, i, false));
    }
    if exp2 > 5000 {
        return Some((
            if neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            },
            i,
            true,
        ));
    }
    if exp2 < -5000 {
        return Some((if neg { -0.0 } else { 0.0 }, i, true));
    }
    let (val, range_err) = pack_f32(neg, sig, exp2, sticky);
    Some((val, i, range_err))
}

fn parse_dec_f32(s: &[u8], neg: bool) -> Option<(f32, usize, bool)> {
    let mut i = 0usize;
    let mut saw_digit = false;
    let mut saw_dot = false;
    let mut seen_nz = false;
    let mut digits = [0u8; 804];
    let mut ndig = 0usize;
    let mut sticky_tail = false;
    let mut frac_digits: i64 = 0;

    while i < s.len() {
        let b = s[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            if !seen_nz && b == b'0' {
                if saw_dot {
                    frac_digits = frac_digits.saturating_add(1);
                }
            } else {
                seen_nz = true;
                if ndig < 800 {
                    digits[ndig] = b;
                    ndig += 1;
                    if saw_dot {
                        frac_digits = frac_digits.saturating_add(1);
                    }
                } else {
                    if b != b'0' {
                        sticky_tail = true;
                    }
                    if !saw_dot {
                        frac_digits = frac_digits.saturating_sub(1);
                    }
                }
            }
            i += 1;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return None;
    }

    let mut orig_exp: i64 = 0;
    if i < s.len() && (s[i] == b'e' || s[i] == b'E') {
        let save = i;
        i += 1;
        let mut eneg = false;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            eneg = s[i] == b'-';
            i += 1;
        }
        let exp_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            orig_exp = orig_exp
                .saturating_mul(10)
                .saturating_add(i64::from(s[i] - b'0'));
            i += 1;
        }
        if i == exp_start {
            i = save;
            orig_exp = 0;
        } else if eneg {
            orig_exp = -orig_exp;
        }
    }

    if ndig == 0 {
        return Some((if neg { -0.0 } else { 0.0 }, i, false));
    }
    let mut p10 = orig_exp.saturating_sub(frac_digits);
    if sticky_tail {
        digits[ndig] = b'1';
        ndig += 1;
        p10 = p10.saturating_sub(1);
    }
    if p10 > 5000 {
        return Some((
            if neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            },
            i,
            true,
        ));
    }
    if p10 < -5000 {
        return Some((if neg { -0.0 } else { 0.0 }, i, true));
    }
    let (val, range_err) = dec_to_f32(&digits[..ndig], p10 as i32, neg);
    Some((val, i, range_err))
}

/// Parses an IEEE-754 `float` from a byte slice with exact single-rounding (`strtof`).
pub fn parse_f32_slice(bytes: &[u8]) -> ParsedF32 {
    let mut i = 0usize;
    while i < bytes.len() && is_c_space(bytes[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }

    let rest = &bytes[i..];

    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"inf") {
        let adv = if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"infinity") {
            8
        } else {
            3
        };
        return ParsedF32 {
            value: if neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            },
            consumed: i + adv,
            errno: None,
        };
    }

    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"nan") {
        let mut adv = 3usize;
        if rest.get(3) == Some(&b'(') {
            let mut j = 4usize;
            while j < rest.len() && (rest[j].is_ascii_alphanumeric() || rest[j] == b'_') {
                j += 1;
            }
            if j < rest.len() && rest[j] == b')' {
                adv = j + 1;
            }
        }
        return ParsedF32 {
            value: if neg { -f32::NAN } else { f32::NAN },
            consumed: i + adv,
            errno: None,
        };
    }

    if rest.len() >= 2
        && rest[0] == b'0'
        && (rest[1] == b'x' || rest[1] == b'X')
        && let Some((val, consumed, range_err)) = parse_hex_f32(&rest[2..], neg)
    {
        return ParsedF32 {
            value: val,
            consumed: i + 2 + consumed,
            errno: range_err.then_some(ERANGE),
        };
    }

    if let Some((val, consumed, range_err)) = parse_dec_f32(rest, neg) {
        return ParsedF32 {
            value: val,
            consumed: i + consumed,
            errno: range_err.then_some(ERANGE),
        };
    }

    ParsedF32 {
        value: 0.0,
        consumed: 0,
        errno: None,
    }
}

fn parse_hex_ldbl(s: &[u8], neg: bool) -> Option<(LongDouble, usize, bool)> {
    let mut i = 0usize;
    let mut saw_digit = false;
    let mut saw_dot = false;
    let mut sig: u128 = 0;
    let mut sticky = false;
    let mut exp2: i64 = 0;

    while i < s.len() {
        let b = s[i];
        if b == b'.' && !saw_dot {
            saw_dot = true;
            i += 1;
            continue;
        }
        if let Some(d) = hex_val(b) {
            saw_digit = true;
            if sig == 0 && d == 0 {
                if saw_dot {
                    exp2 = exp2.saturating_sub(4);
                }
            } else if sig < (1u128 << 123) {
                sig = (sig << 4) | u128::from(d);
                if saw_dot {
                    exp2 = exp2.saturating_sub(4);
                }
            } else {
                if d != 0 {
                    sticky = true;
                }
                if !saw_dot {
                    exp2 = exp2.saturating_add(4);
                }
            }
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return None;
    }
    if i < s.len() && (s[i] == b'p' || s[i] == b'P') {
        let save = i;
        i += 1;
        let mut eneg = false;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            eneg = s[i] == b'-';
            i += 1;
        }
        let exp_start = i;
        let mut pexp: i64 = 0;
        while i < s.len() && s[i].is_ascii_digit() {
            pexp = pexp
                .saturating_mul(10)
                .saturating_add(i64::from(s[i] - b'0'));
            i += 1;
        }
        if i == exp_start {
            i = save;
        } else if eneg {
            exp2 = exp2.saturating_sub(pexp);
        } else {
            exp2 = exp2.saturating_add(pexp);
        }
    }
    if sig == 0 {
        return Some((LongDouble::zero(neg), i, false));
    }
    if exp2 > 20_000 {
        return Some((LongDouble::infinity(neg), i, true));
    }
    if exp2 < -20_000 {
        return Some((LongDouble::zero(neg), i, true));
    }
    let (val, range_err) = pack_ldbl(neg, sig, exp2 as i32, sticky);
    Some((val, i, range_err))
}

fn parse_dec_ldbl(s: &[u8], neg: bool) -> Option<(LongDouble, usize, bool)> {
    let mut i = 0usize;
    let mut saw_digit = false;
    let mut saw_dot = false;
    let mut seen_nz = false;
    let mut digits = [0u8; 804];
    let mut ndig = 0usize;
    let mut sticky_tail = false;
    let mut frac_digits: i64 = 0;

    while i < s.len() {
        let b = s[i];
        if b.is_ascii_digit() {
            saw_digit = true;
            if !seen_nz && b == b'0' {
                if saw_dot {
                    frac_digits = frac_digits.saturating_add(1);
                }
            } else {
                seen_nz = true;
                if ndig < 800 {
                    digits[ndig] = b;
                    ndig += 1;
                    if saw_dot {
                        frac_digits = frac_digits.saturating_add(1);
                    }
                } else {
                    if b != b'0' {
                        sticky_tail = true;
                    }
                    if !saw_dot {
                        frac_digits = frac_digits.saturating_sub(1);
                    }
                }
            }
            i += 1;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
            i += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return None;
    }

    let mut orig_exp: i64 = 0;
    if i < s.len() && (s[i] == b'e' || s[i] == b'E') {
        let save = i;
        i += 1;
        let mut eneg = false;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            eneg = s[i] == b'-';
            i += 1;
        }
        let exp_start = i;
        while i < s.len() && s[i].is_ascii_digit() {
            orig_exp = orig_exp
                .saturating_mul(10)
                .saturating_add(i64::from(s[i] - b'0'));
            i += 1;
        }
        if i == exp_start {
            i = save;
            orig_exp = 0;
        } else if eneg {
            orig_exp = -orig_exp;
        }
    }

    if ndig == 0 {
        return Some((LongDouble::zero(neg), i, false));
    }
    let mut p10 = orig_exp.saturating_sub(frac_digits);
    if sticky_tail {
        digits[ndig] = b'1';
        ndig += 1;
        p10 = p10.saturating_sub(1);
    }
    if p10 > 10_000 {
        return Some((LongDouble::infinity(neg), i, true));
    }
    if p10 < -10_000 {
        return Some((LongDouble::zero(neg), i, true));
    }
    let (val, range_err) = dec_to_ldbl(&digits[..ndig], p10 as i32, neg);
    Some((val, i, range_err))
}

/// Parsed `LongDouble` result from a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ParsedLdbl {
    /// Parsed `LongDouble` value.
    pub value: LongDouble,
    /// Bytes consumed (`0` if no valid subject sequence).
    pub consumed: usize,
    /// Optional `errno` (`ERANGE` on overflow/underflow).
    pub errno: Option<c_int>,
}

/// Parses a `long double` from a byte slice according to C11 `strtold`.
pub fn parse_ldbl_slice(bytes: &[u8]) -> ParsedLdbl {
    let mut i = 0usize;
    while i < bytes.len() && is_c_space(bytes[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }

    let rest = &bytes[i..];
    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"inf") {
        let adv = if rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"infinity") {
            8
        } else {
            3
        };
        return ParsedLdbl {
            value: LongDouble::infinity(neg),
            consumed: i + adv,
            errno: None,
        };
    }

    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"nan") {
        let mut adv = 3usize;
        if rest.get(3) == Some(&b'(') {
            let mut j = 4usize;
            while j < rest.len() && (rest[j].is_ascii_alphanumeric() || rest[j] == b'_') {
                j += 1;
            }
            if j < rest.len() && rest[j] == b')' {
                adv = j + 1;
            }
        }
        return ParsedLdbl {
            value: LongDouble::nan(neg),
            consumed: i + adv,
            errno: None,
        };
    }

    if rest.len() >= 2
        && rest[0] == b'0'
        && (rest[1] == b'x' || rest[1] == b'X')
        && let Some((val, consumed, range_err)) = parse_hex_ldbl(&rest[2..], neg)
    {
        return ParsedLdbl {
            value: val,
            consumed: i + 2 + consumed,
            errno: range_err.then_some(ERANGE),
        };
    }

    if let Some((val, consumed, range_err)) = parse_dec_ldbl(rest, neg) {
        return ParsedLdbl {
            value: val,
            consumed: i + consumed,
            errno: range_err.then_some(ERANGE),
        };
    }

    ParsedLdbl {
        value: LongDouble::zero(false),
        consumed: 0,
        errno: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtod_handles_forty_thousand_digits_and_hex() {
        assert!((parse_f64_slice(b"0x1.8p+2").value - 6.0).abs() < 1e-12);
        let mut big = std::vec![b'0'; 40_000];
        big[0] = b'1';
        let r = parse_f64_slice(&big);
        assert!(r.value.is_infinite());
        assert_eq!(r.errno, Some(ERANGE));
    }
}
