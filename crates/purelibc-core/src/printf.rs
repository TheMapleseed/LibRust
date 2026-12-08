//! Pure `#![forbid(unsafe_code)]` C11 `printf` formatting engine.

use core::ffi::c_int;

use crate::errno::{EINVAL, EOVERFLOW};
use crate::ldbl::LongDouble;
use crate::strtod::NumFormat;

/// Sink receiving formatted byte chunks from [`printf_core`].
pub trait PrintSink {
    /// Appends `bytes` to the destination.
    fn write_bytes(&mut self, bytes: &[u8]);
    /// Total bytes emitted so far.
    fn written(&self) -> usize;
    /// Whether an I/O or allocation error occurred.
    fn failed(&self) -> bool {
        false
    }
    /// Number syntax (radix character) used for floating-point conversions.
    fn numeric(&self) -> NumFormat<'static> {
        NumFormat::C
    }
}

/// Argument length modifier (`hh`, `h`, `l`, `ll`, `j`, `z`, `t`, `L`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LenMod {
    /// No length modifier.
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

/// Abstract C variadic argument reader invoked by [`printf_core`].
pub trait PrintArgs {
    /// Reads the next `c_int` (used for `*` width / precision and `%c`).
    fn next_cint(&mut self) -> c_int;
    /// Reads a signed integer according to `len`.
    fn next_i64(&mut self, len: LenMod) -> i64;
    /// Reads an unsigned integer according to `len`.
    fn next_u64(&mut self, len: LenMod) -> u64;
    /// Reads a `%p` pointer address (`0` for null).
    fn next_ptr_addr(&mut self) -> usize;
    /// Reads a `double` (`f64`).
    fn next_f64(&mut self) -> f64;
    /// Reads a `long double`.
    fn next_ldbl(&mut self) -> LongDouble;
    /// Whether unsuffixed floating conversions (`%f`, `%g`, ...) read through
    /// [`PrintArgs::next_ldbl`] instead of [`PrintArgs::next_f64`]. `strfroml` formats
    /// a `long double` with no `L` modifier, so it returns `true`. Default: `double`.
    fn float_is_ldbl(&self) -> bool {
        false
    }
    /// Supplies the `%s` slice (respecting optional `max_len` precision) to `f`.
    fn with_next_cstr(&mut self, max_len: Option<usize>, f: &mut dyn FnMut(&[u8]));
    /// Reads the next `wint_t` (`%lc`).
    fn next_wint(&mut self) -> u32 {
        self.next_cint() as u32
    }
    /// Supplies the UTF-8-encoded `%ls` wide string (respecting optional `max_bytes` precision) to `f`.
    fn with_next_wstr_utf8(&mut self, max_bytes: Option<usize>, f: &mut dyn FnMut(&[u8])) {
        self.with_next_cstr(max_bytes, f);
    }
    /// Whether this formatter writes into a wide-character stream (`swprintf`/`fwprintf`),
    /// so `%s` precision counts wide characters rather than raw UTF-8 bytes and width
    /// counts wide characters.
    fn wide_target(&self) -> bool {
        false
    }
    /// Writes byte `count` through the `%n` pointer argument matching `len`.
    fn write_count(&mut self, len: LenMod, count: usize);
    /// Positions the reader at variadic argument `index` (1-based) for a POSIX
    /// positional (`N$`) conversion. `kinds[k]` is the kind of argument `k + 1`,
    /// recorded by the first pass, so implementations that cannot seek backwards
    /// may copy their original state and skip earlier arguments. Returns `false`
    /// if the argument cannot be located. Sequential readers keep the default.
    fn select_arg(&mut self, _index: usize, _kinds: &[ArgKind]) -> bool {
        true
    }
    /// Receives, once per positional (`N$`) format and before any argument is
    /// read, the kind of every argument up to the highest index referenced;
    /// [`ArgKind::None`] marks an index no conversion uses.
    fn positional_kinds(&mut self, _kinds: &[ArgKind]) {}
}

fn emit_pad(sink: &mut dyn PrintSink, ch: u8, count: usize) {
    let chunk = [ch; 64];
    let mut rem = count;
    while rem > 0 {
        let n = rem.min(chunk.len());
        sink.write_bytes(&chunk[..n]);
        rem -= n;
    }
}

/// Counts the `.` bytes of a formatted float (only the radix character is one).
struct DotCounter {
    dots: usize,
}

impl PrintSink for DotCounter {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.dots += bytes.iter().filter(|&&b| b == b'.').count();
    }
    fn written(&self) -> usize {
        0
    }
}

/// Forwards to `inner`, replacing every `.` by the locale's radix character.
struct RadixSink<'a> {
    inner: &'a mut dyn PrintSink,
    radix: &'a [u8],
}

impl PrintSink for RadixSink<'_> {
    fn write_bytes(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while let Some(i) = rest.iter().position(|&b| b == b'.') {
            self.inner.write_bytes(&rest[..i]);
            self.inner.write_bytes(self.radix);
            rest = &rest[i + 1..];
        }
        self.inner.write_bytes(rest);
    }
    fn written(&self) -> usize {
        self.inner.written()
    }
    fn failed(&self) -> bool {
        self.inner.failed()
    }
}

/// Runs the float formatter `f` so its radix character follows the locale.
///
/// Padding is computed for the radix's real width, so the field width stays exact.
fn with_locale_radix(
    sink: &mut dyn PrintSink,
    width: usize,
    f: impl Fn(&mut dyn PrintSink, usize),
) {
    let nf = sink.numeric();
    let radix: &[u8] = if nf.radix.is_empty() { b"." } else { nf.radix };
    if radix == b"." {
        f(sink, width);
        return;
    }
    let mut counter = DotCounter { dots: 0 };
    f(&mut counter, width);
    let width = width.saturating_sub(counter.dots * (radix.len() - 1));
    let mut localized = RadixSink { inner: sink, radix };
    f(&mut localized, width);
}

const FLAG_LEFT: u8 = 1 << 0;
const FLAG_PLUS: u8 = 1 << 1;
const FLAG_SPACE: u8 = 1 << 2;
const FLAG_ALT: u8 = 1 << 3;
const FLAG_ZERO: u8 = 1 << 4;

fn emit_padded_field(
    sink: &mut dyn PrintSink,
    flags: u8,
    width: usize,
    prefix: &[u8],
    zeros: usize,
    body: &[u8],
) {
    emit_padded_field_impl(sink, flags, width, prefix, zeros, body, false);
}

fn emit_padded_field_chars(
    sink: &mut dyn PrintSink,
    flags: u8,
    width: usize,
    prefix: &[u8],
    zeros: usize,
    body: &[u8],
    count_utf8_chars: bool,
) {
    emit_padded_field_impl(sink, flags, width, prefix, zeros, body, count_utf8_chars);
}

fn emit_padded_field_impl(
    sink: &mut dyn PrintSink,
    flags: u8,
    width: usize,
    prefix: &[u8],
    zeros: usize,
    body: &[u8],
    count_utf8_chars: bool,
) {
    let body_units = if count_utf8_chars {
        body.iter().filter(|&&b| (b & 0xc0) != 0x80).count()
    } else {
        body.len()
    };
    let content_len = prefix.len() + zeros + body_units;
    let pad = width.saturating_sub(content_len);
    if (flags & FLAG_LEFT) != 0 {
        sink.write_bytes(prefix);
        emit_pad(sink, b'0', zeros);
        sink.write_bytes(body);
        emit_pad(sink, b' ', pad);
    } else if (flags & FLAG_ZERO) != 0 {
        sink.write_bytes(prefix);
        emit_pad(sink, b'0', pad + zeros);
        sink.write_bytes(body);
    } else {
        emit_pad(sink, b' ', pad);
        sink.write_bytes(prefix);
        emit_pad(sink, b'0', zeros);
        sink.write_bytes(body);
    }
}

struct FloatSpec {
    neg: bool,
    is_zero: bool,
    is_inf: bool,
    is_nan: bool,
    sig: u128,
    e2: i32,
    hex_nibs: usize,
}

fn format_float(
    sink: &mut dyn PrintSink,
    val: f64,
    spec: u8,
    flags: u8,
    width: usize,
    prec_opt: Option<usize>,
) {
    let bits = val.to_bits();
    let neg = (bits >> 63) != 0;
    let exp_bits = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let fs = if exp_bits == 0x7ff {
        FloatSpec {
            neg,
            is_zero: false,
            is_inf: frac == 0,
            is_nan: frac != 0,
            sig: 0,
            e2: 0,
            hex_nibs: 13,
        }
    } else if exp_bits == 0 && frac == 0 {
        FloatSpec {
            neg,
            is_zero: true,
            is_inf: false,
            is_nan: false,
            sig: 0,
            e2: 0,
            hex_nibs: 13,
        }
    } else if exp_bits == 0 {
        FloatSpec {
            neg,
            is_zero: false,
            is_inf: false,
            is_nan: false,
            sig: u128::from(frac),
            e2: 1 - 1023 - 52,
            hex_nibs: 13,
        }
    } else {
        FloatSpec {
            neg,
            is_zero: false,
            is_inf: false,
            is_nan: false,
            sig: u128::from((1u64 << 52) | frac),
            e2: exp_bits - 1023 - 52,
            hex_nibs: 13,
        }
    };
    let mut big = [0u32; 176];
    format_float_common(sink, &fs, &mut big, 42, spec, flags, width, prec_opt);
}

fn format_long_double(
    sink: &mut dyn PrintSink,
    val: LongDouble,
    spec: u8,
    flags: u8,
    width: usize,
    prec_opt: Option<usize>,
) {
    let (hex_nibs, sig, e2) = if cfg!(target_arch = "x86_64") {
        (16, val.sig << 1, val.exp2 - 1)
    } else {
        (28, val.sig, val.exp2)
    };
    let fs = FloatSpec {
        neg: val.neg,
        is_zero: val.is_zero,
        is_inf: val.is_inf,
        is_nan: val.is_nan,
        sig,
        e2,
        hex_nibs,
    };
    let mut big = [0u32; 1280];
    format_float_common(sink, &fs, &mut big, 560, spec, flags, width, prec_opt);
}

#[allow(clippy::too_many_arguments)]
fn format_float_common(
    sink: &mut dyn PrintSink,
    fs: &FloatSpec,
    big: &mut [u32],
    r_idx: usize,
    spec: u8,
    mut flags: u8,
    width: usize,
    prec_opt: Option<usize>,
) {
    let upper = spec.is_ascii_uppercase();
    let kind = spec.to_ascii_lowercase();

    let sign_prefix: &[u8] = if fs.neg {
        b"-"
    } else if (flags & FLAG_PLUS) != 0 {
        b"+"
    } else if (flags & FLAG_SPACE) != 0 {
        b" "
    } else {
        b""
    };

    if fs.is_inf || fs.is_nan {
        let word: &[u8] = if fs.is_nan {
            if upper { b"NAN" } else { b"nan" }
        } else if upper {
            b"INF"
        } else {
            b"inf"
        };
        let sp = if fs.is_nan && !fs.neg {
            b"".as_slice()
        } else {
            sign_prefix
        };
        emit_padded_field(sink, flags & !FLAG_ZERO, width, sp, 0, word);
        return;
    }

    if kind == b'a' {
        let mut p_buf = [0u8; 64];
        let mut body = [0u8; 64];
        let mut blen = 0usize;
        let hex_digits = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };

        let frac_bits = (fs.hex_nibs * 4) as u32;
        let (mut lead_nib, mut mant, mut e2): (u8, u128, i32) = if fs.is_zero {
            (0, 0, 0)
        } else {
            (
                (fs.sig >> frac_bits) as u8,
                fs.sig & ((1u128 << frac_bits) - 1),
                fs.e2 + frac_bits as i32,
            )
        };

        if let Some(p) = prec_opt
            && p < fs.hex_nibs
        {
            let shift = ((fs.hex_nibs - p) * 4) as u32;
            let round_bit = 1u128 << (shift - 1);
            let sticky_mask = round_bit - 1;
            let r = (mant & round_bit) != 0;
            let st = (mant & sticky_mask) != 0;
            if p == 0 {
                if r && (st || (lead_nib & 1) != 0) {
                    lead_nib += 1;
                    if fs.hex_nibs == 15 && lead_nib == 16 {
                        lead_nib = 8;
                        e2 += 1;
                    } else if fs.hex_nibs != 15 && lead_nib == 2 {
                        lead_nib = 1;
                        e2 += 1;
                    }
                }
                mant = 0;
            } else {
                let mut m = mant >> shift;
                if r && (st || (m & 1) != 0) {
                    m += 1;
                    if m >= (1u128 << (p * 4)) {
                        m = 0;
                        lead_nib += 1;
                        if fs.hex_nibs == 15 && lead_nib == 16 {
                            lead_nib = 8;
                            e2 += 1;
                        } else if fs.hex_nibs != 15 && lead_nib == 2 {
                            lead_nib = 1;
                            e2 += 1;
                        }
                    }
                }
                mant = m << shift;
            }
        }

        let mut hex_frac = [b'0'; 28];
        let mut last_nz = 0usize;
        for (idx, slot) in hex_frac.iter_mut().take(fs.hex_nibs).enumerate() {
            let nib = ((mant >> ((fs.hex_nibs - 1 - idx) * 4)) & 0xf) as usize;
            *slot = hex_digits[nib];
            if nib != 0 {
                last_nz = idx + 1;
            }
        }

        let frac_count = match prec_opt {
            Some(p) => p,
            None => last_nz,
        };
        let shown_frac = frac_count.min(fs.hex_nibs);
        let extra_zeros = frac_count.saturating_sub(fs.hex_nibs);

        body[blen] = hex_digits[usize::from(lead_nib)];
        blen += 1;
        if frac_count > 0 || (flags & FLAG_ALT) != 0 {
            body[blen] = b'.';
            blen += 1;
            body[blen..blen + shown_frac].copy_from_slice(&hex_frac[..shown_frac]);
            blen += shown_frac;
        }
        let mut p_len = 0usize;
        p_buf[p_len] = if upper { b'P' } else { b'p' };
        p_len += 1;
        p_buf[p_len] = if e2 < 0 { b'-' } else { b'+' };
        p_len += 1;
        let mut mag = e2.unsigned_abs();
        let mut edig = [0u8; 16];
        let mut pn = 0usize;
        loop {
            edig[pn] = b'0' + (mag % 10) as u8;
            pn += 1;
            mag /= 10;
            if mag == 0 {
                break;
            }
        }
        while pn > 0 {
            pn -= 1;
            p_buf[p_len] = edig[pn];
            p_len += 1;
        }

        let mut pref = [0u8; 4];
        let mut plen = 0usize;
        for &b in sign_prefix {
            pref[plen] = b;
            plen += 1;
        }
        pref[plen] = b'0';
        pref[plen + 1] = if upper { b'X' } else { b'x' };
        plen += 2;
        if extra_zeros == 0 {
            body[blen..blen + p_len].copy_from_slice(&p_buf[..p_len]);
            blen += p_len;
            emit_padded_field(sink, flags, width, &pref[..plen], 0, &body[..blen]);
        } else {
            let content = plen + blen + extra_zeros + p_len;
            let pad = width.saturating_sub(content);
            if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) == 0 {
                emit_pad(sink, b' ', pad);
            }
            sink.write_bytes(&pref[..plen]);
            if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) != 0 {
                emit_pad(sink, b'0', pad);
            }
            sink.write_bytes(&body[..blen]);
            emit_pad(sink, b'0', extra_zeros);
            sink.write_bytes(&p_buf[..p_len]);
            if (flags & FLAG_LEFT) != 0 {
                emit_pad(sink, b' ', pad);
            }
        }
        return;
    }

    let mut prec = prec_opt.unwrap_or(6);
    if kind == b'g' && prec == 0 {
        prec = 1;
    }

    if fs.is_zero || fs.sig == 0 {
        let mut buf = [0u8; 16];
        let mut len = 0usize;
        if kind == b'f' {
            buf[len] = b'0';
            len += 1;
            if prec > 0 || (flags & FLAG_ALT) != 0 {
                buf[len] = b'.';
                len += 1;
            }
            let content = sign_prefix.len() + len + prec;
            let pad = width.saturating_sub(content);
            if (flags & FLAG_LEFT) != 0 {
                sink.write_bytes(sign_prefix);
                sink.write_bytes(&buf[..len]);
                emit_pad(sink, b'0', prec);
                emit_pad(sink, b' ', pad);
            } else if (flags & FLAG_ZERO) != 0 {
                sink.write_bytes(sign_prefix);
                emit_pad(sink, b'0', pad);
                sink.write_bytes(&buf[..len]);
                emit_pad(sink, b'0', prec);
            } else {
                emit_pad(sink, b' ', pad);
                sink.write_bytes(sign_prefix);
                sink.write_bytes(&buf[..len]);
                emit_pad(sink, b'0', prec);
            }
            return;
        } else if kind == b'g' {
            buf[len] = b'0';
            len += 1;
            if (flags & FLAG_ALT) != 0 {
                buf[len] = b'.';
                len += 1;
                let extra = prec.saturating_sub(1);
                let content = sign_prefix.len() + len + extra;
                let pad = width.saturating_sub(content);
                if (flags & FLAG_LEFT) != 0 {
                    sink.write_bytes(sign_prefix);
                    sink.write_bytes(&buf[..len]);
                    emit_pad(sink, b'0', extra);
                    emit_pad(sink, b' ', pad);
                } else if (flags & FLAG_ZERO) != 0 {
                    sink.write_bytes(sign_prefix);
                    emit_pad(sink, b'0', pad);
                    sink.write_bytes(&buf[..len]);
                    emit_pad(sink, b'0', extra);
                } else {
                    emit_pad(sink, b' ', pad);
                    sink.write_bytes(sign_prefix);
                    sink.write_bytes(&buf[..len]);
                    emit_pad(sink, b'0', extra);
                }
                return;
            }
            emit_padded_field(sink, flags, width, sign_prefix, 0, &buf[..len]);
            return;
        } else {
            let tail: &[u8] = if upper { b"E+00" } else { b"e+00" };
            let dot = usize::from(prec > 0 || (flags & FLAG_ALT) != 0);
            let content = sign_prefix.len() + 1 + dot + prec + tail.len();
            let pad = width.saturating_sub(content);
            if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) == 0 {
                emit_pad(sink, b' ', pad);
            }
            sink.write_bytes(sign_prefix);
            if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) != 0 {
                emit_pad(sink, b'0', pad);
            }
            sink.write_bytes(b"0");
            if dot != 0 {
                sink.write_bytes(b".");
            }
            emit_pad(sink, b'0', prec);
            sink.write_bytes(tail);
            if (flags & FLAG_LEFT) != 0 {
                emit_pad(sink, b' ', pad);
            }
            return;
        }
    }

    let mut m = fs.sig;
    let mut e2 = fs.e2;
    let mut idx = r_idx;
    big[idx] = (m % 1_000_000_000) as u32;
    m /= 1_000_000_000;
    let mut a = idx;
    let mut z = r_idx + 1;
    while m > 0 {
        idx -= 1;
        a = idx;
        big[idx] = (m % 1_000_000_000) as u32;
        m /= 1_000_000_000;
    }

    while e2 > 0 {
        let sh = e2.min(29) as u32;
        let mut carry: u64 = 0;
        let mut i = z;
        while i > a {
            i -= 1;
            let v = (u64::from(big[i]) << sh) + carry;
            big[i] = (v % 1_000_000_000) as u32;
            carry = v / 1_000_000_000;
        }
        if carry > 0 {
            a -= 1;
            big[a] = carry as u32;
        }
        while z > a + 1 && big[z - 1] == 0 {
            z -= 1;
        }
        e2 -= sh as i32;
    }

    let mut extra_sticky = false;
    while e2 < 0 {
        let sh = (-e2).min(9) as u32;
        let div = 1u64 << sh;
        let mut rem: u64 = 0;
        let mut i = a;
        while i < z {
            let v = rem * 1_000_000_000 + u64::from(big[i]);
            big[i] = (v / div) as u32;
            rem = v % div;
            i += 1;
        }
        if rem != 0 {
            if z < big.len() {
                let v = rem * 1_000_000_000;
                big[z] = (v / div) as u32;
                z += 1;
            } else {
                extra_sticky = true;
            }
        }
        while a < z - 1 && big[a] == 0 {
            a += 1;
        }
        while z > a + 1 && big[z - 1] == 0 {
            z -= 1;
        }
        e2 += sh as i32;
    }

    const POW10: [u32; 9] = [
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
    ];
    let digit_at = |big: &[u32], pos: i32| -> u8 {
        let offset = if pos >= 0 { -(pos / 9) } else { (-pos + 8) / 9 };
        let idx = (r_idx as i32) + offset;
        if idx < 0 || (idx as usize) >= big.len() {
            return 0;
        }
        let d_in_limb = pos.rem_euclid(9) as usize;
        ((big[idx as usize] / POW10[d_in_limb]) % 10) as u8
    };

    while a < z && big[a] == 0 {
        a += 1;
    }
    let mut exp10: i32 = ((r_idx as i32) - (a as i32)) * 9;
    if big[a] > 0 {
        let mut v = big[a];
        let mut d = 0i32;
        while v >= 10 {
            v /= 10;
            d += 1;
        }
        exp10 += d;
    }

    let mut is_e = kind == b'e';
    let mut eff_prec = prec;
    let round_pos: i32 = if kind == b'f' {
        -(prec as i32)
    } else if kind == b'e' {
        exp10 - (prec as i32)
    } else {
        exp10 - (prec as i32) + 1
    };

    let round_digit = digit_at(big, round_pos - 1);
    let mut round_up = false;
    if round_digit > 5 {
        round_up = true;
    } else if round_digit == 5 {
        let mut any_nz = extra_sticky;
        let check_limb_pos = round_pos - 2;
        let start_limb = (r_idx as i32)
            + if check_limb_pos >= 0 {
                -(check_limb_pos / 9)
            } else {
                (-check_limb_pos + 8) / 9
            };
        let d_in_limb = check_limb_pos.rem_euclid(9) as usize;
        if start_limb >= 0 && (start_limb as usize) < z {
            let rem_mod = big[start_limb as usize] % (POW10[d_in_limb] * 10);
            if rem_mod != 0 {
                any_nz = true;
            } else {
                for &limb in big.iter().take(z).skip((start_limb as usize) + 1) {
                    if limb != 0 {
                        any_nz = true;
                        break;
                    }
                }
            }
        }
        if any_nz || (digit_at(big, round_pos) & 1) != 0 {
            round_up = true;
        }
    }

    if round_up {
        let mut limb_idx = ((r_idx as i32)
            + if round_pos >= 0 {
                -(round_pos / 9)
            } else {
                (-round_pos + 8) / 9
            }) as usize;
        let d_in_limb = round_pos.rem_euclid(9) as usize;
        if limb_idx < big.len() {
            if limb_idx >= z {
                z = limb_idx + 1;
            }
            if limb_idx < a {
                a = limb_idx;
            }
            big[limb_idx] += POW10[d_in_limb];
            while big[limb_idx] >= 1_000_000_000 {
                big[limb_idx] -= 1_000_000_000;
                if limb_idx == 0 {
                    break;
                }
                limb_idx -= 1;
                if limb_idx < a {
                    a = limb_idx;
                }
                big[limb_idx] += 1;
            }
        }
    }

    while a < z && big[a] == 0 {
        a += 1;
    }
    if a < z && big[a] > 0 {
        let mut new_exp10 = ((r_idx as i32) - (a as i32)) * 9;
        let mut v = big[a];
        while v >= 10 {
            v /= 10;
            new_exp10 += 1;
        }
        exp10 = new_exp10;
    }

    if kind == b'g' {
        if exp10 < -4 || exp10 >= (prec as i32) {
            is_e = true;
            eff_prec = prec.saturating_sub(1);
        } else {
            is_e = false;
            eff_prec = ((prec as i32) - 1 - exp10).max(0) as usize;
        }
    }

    if !is_e {
        let int_digits = if exp10 >= 0 { (exp10 + 1) as usize } else { 1 };
        let lowest_pos = -(eff_prec as i32);
        let mut shown_frac = eff_prec;
        if kind == b'g' && (flags & FLAG_ALT) == 0 {
            while shown_frac > 0 && digit_at(big, -(shown_frac as i32)) == 0 {
                shown_frac -= 1;
            }
        }
        let dot = usize::from(shown_frac > 0 || (flags & FLAG_ALT) != 0);
        let content = sign_prefix.len() + int_digits + dot + shown_frac;
        let pad = width.saturating_sub(content);

        if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) == 0 {
            emit_pad(sink, b' ', pad);
        }
        sink.write_bytes(sign_prefix);
        if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) != 0 {
            emit_pad(sink, b'0', pad);
        }
        let mut pos = (int_digits as i32) - 1;
        while pos >= 0 {
            sink.write_bytes(&[b'0' + digit_at(big, pos)]);
            pos -= 1;
        }
        if dot != 0 {
            sink.write_bytes(b".");
        }
        let mut fp = 0usize;
        while fp < shown_frac {
            let dpos = -1 - (fp as i32);
            let ch = if dpos >= lowest_pos {
                digit_at(big, dpos)
            } else {
                0
            };
            sink.write_bytes(&[b'0' + ch]);
            fp += 1;
        }
        if (flags & FLAG_LEFT) != 0 {
            emit_pad(sink, b' ', pad);
        }
    } else {
        let mut shown_frac = eff_prec;
        if kind == b'g' && (flags & FLAG_ALT) == 0 {
            while shown_frac > 0 && digit_at(big, exp10 - (shown_frac as i32)) == 0 {
                shown_frac -= 1;
            }
        }
        let dot = usize::from(shown_frac > 0 || (flags & FLAG_ALT) != 0);
        let mut exp_buf = [0u8; 8];
        let mut elen = 0usize;
        exp_buf[elen] = if upper { b'E' } else { b'e' };
        elen += 1;
        exp_buf[elen] = if exp10 < 0 { b'-' } else { b'+' };
        elen += 1;
        let emag = exp10.unsigned_abs();
        let mut edig = [0u8; 6];
        let mut en = 0usize;
        let mut v = emag;
        loop {
            edig[en] = b'0' + (v % 10) as u8;
            en += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        if en < 2 {
            exp_buf[elen] = b'0';
            elen += 1;
        }
        while en > 0 {
            en -= 1;
            exp_buf[elen] = edig[en];
            elen += 1;
        }

        let content = sign_prefix.len() + 1 + dot + shown_frac + elen;
        let pad = width.saturating_sub(content);
        if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) == 0 {
            emit_pad(sink, b' ', pad);
        }
        sink.write_bytes(sign_prefix);
        if (flags & FLAG_LEFT) == 0 && (flags & FLAG_ZERO) != 0 {
            emit_pad(sink, b'0', pad);
        }
        sink.write_bytes(&[b'0' + digit_at(big, exp10)]);
        if dot != 0 {
            sink.write_bytes(b".");
        }
        for k in 1..=shown_frac {
            sink.write_bytes(&[b'0' + digit_at(big, exp10 - (k as i32))]);
        }
        sink.write_bytes(&exp_buf[..elen]);
        if (flags & FLAG_LEFT) != 0 {
            emit_pad(sink, b' ', pad);
        }
    }
    let _ = &mut flags;
}

struct UintFmt<'a> {
    base: u64,
    upper: bool,
    prefix: &'a [u8],
    flags: u8,
    width: usize,
    prec: Option<usize>,
}

fn format_uint(sink: &mut dyn PrintSink, mut val: u64, mut fmt: UintFmt<'_>) {
    let digits_tbl = if fmt.upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    // Largest possible representation is binary 64-bit = 64 digits.
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    if !(val == 0 && fmt.prec == Some(0)) {
        loop {
            buf[63 - len] = digits_tbl[(val % fmt.base) as usize];
            len += 1;
            val /= fmt.base;
            if val == 0 {
                break;
            }
        }
    }
    let body = &buf[64 - len..];
    let zeros = if let Some(p) = fmt.prec {
        fmt.flags &= !FLAG_ZERO;
        p.saturating_sub(body.len())
    } else {
        0
    };
    emit_padded_field(sink, fmt.flags, fmt.width, fmt.prefix, zeros, body);
}

/// Callback invoked for `%m` to pass the current `errno` description bytes into a writer closure.
pub type ErrnoMsgVisitor<'a> = &'a mut dyn FnMut(&mut dyn FnMut(&[u8]));

/// Maximum argument index accepted by POSIX `N$` positional specifiers.
pub const MAX_POSITIONAL_ARGS: usize = 128;

/// Formats one value through the printf engine into `dst`, writing at most `dst.len()`
/// bytes, and returns the number of bytes the full conversion produces (the count that
/// C23 `strfromX` reports). `fmt` is a printf format; `args` supplies the value.
pub fn format_fp_into(dst: &mut [u8], fmt: &[u8], args: &mut dyn PrintArgs) -> usize {
    format_fp_into_with(dst, fmt, args, NumFormat::C)
}

/// Like [`format_fp_into`], with the radix character of number syntax `nf`.
pub fn format_fp_into_with(
    dst: &mut [u8],
    fmt: &[u8],
    args: &mut dyn PrintArgs,
    nf: NumFormat<'static>,
) -> usize {
    struct SliceSink<'a> {
        dst: &'a mut [u8],
        pos: usize,
        total: usize,
        nf: NumFormat<'static>,
    }
    impl PrintSink for SliceSink<'_> {
        fn write_bytes(&mut self, bytes: &[u8]) {
            let room = self.dst.len().saturating_sub(self.pos);
            let take = bytes.len().min(room);
            self.dst[self.pos..self.pos + take].copy_from_slice(&bytes[..take]);
            self.pos += take;
            self.total += bytes.len();
        }
        fn written(&self) -> usize {
            self.total
        }
        fn numeric(&self) -> NumFormat<'static> {
            self.nf
        }
    }
    let mut sink = SliceSink {
        dst,
        pos: 0,
        total: 0,
        nf,
    };
    // `%m` is not defined for strfromX; supply a no-op visitor.
    let noop: ErrnoMsgVisitor<'_> = &mut |_| {};
    let _ = printf_core(&mut sink, fmt, args, noop);
    sink.total
}

/// Kind of a variadic argument as consumed by a conversion. Positional (`N$`)
/// formats record one kind per argument index so each argument can be located
/// without relying on the order the conversions appear in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    /// Not referenced by any conversion.
    None,
    /// `int` (`%c`, and `*` width/precision).
    CInt,
    /// Integer with a length modifier; `signed` selects `next_i64` over `next_u64`.
    Int {
        /// Length modifier selecting the storage width.
        len: LenMod,
        /// Whether the value is read as signed.
        signed: bool,
    },
    /// Pointer-sized value (`%p`, `%s`, `%n`).
    Ptr,
    /// `double` (`%f`, `%e`, `%g`, `%a`).
    F64,
    /// `long double` (`%Lf`, `%Le`, ...).
    Ldbl,
    /// `wint_t` (`%lc`).
    WInt,
}

/// Parses a POSIX `N$` argument selector at `*i`. On success consumes it and
/// returns `Some(N)`; otherwise leaves `*i` unchanged and returns `None`.
fn take_pos_suffix(fmt: &[u8], i: &mut usize) -> Result<Option<usize>, Option<c_int>> {
    let mut j = *i;
    let mut n = 0usize;
    while j < fmt.len() && fmt[j].is_ascii_digit() {
        n = n
            .saturating_mul(10)
            .saturating_add(usize::from(fmt[j] - b'0'));
        j += 1;
    }
    if j > *i && j < fmt.len() && fmt[j] == b'$' {
        if n == 0 || n > MAX_POSITIONAL_ARGS {
            return Err(Some(EINVAL));
        }
        *i = j + 1;
        return Ok(Some(n));
    }
    Ok(None)
}

/// Selects argument `index` (1-based) for a positional format. Sequential formats
/// (`positional == None`) read arguments in order and need no selection.
fn select_positional(
    args: &mut dyn PrintArgs,
    index: usize,
    positional: Option<&[ArgKind]>,
) -> Result<(), Option<c_int>> {
    match positional {
        None => Ok(()),
        Some(kinds) => {
            if args.select_arg(index, kinds) {
                Ok(())
            } else {
                Err(Some(EINVAL))
            }
        }
    }
}

/// First pass over a positional format: records the kind used by each argument index.
struct KindRecorder {
    /// Recorded kind per argument index (slot `k` is argument `k + 1`).
    kinds: [ArgKind; MAX_POSITIONAL_ARGS],
    /// Index of the argument the current conversion reads (1-based; 0 = none).
    cur: usize,
}

impl KindRecorder {
    fn note(&mut self, kind: ArgKind) {
        if self.cur >= 1 && self.cur <= MAX_POSITIONAL_ARGS {
            let slot = &mut self.kinds[self.cur - 1];
            if *slot == ArgKind::None {
                *slot = kind;
            }
        }
    }
}

impl PrintArgs for KindRecorder {
    fn select_arg(&mut self, index: usize, _kinds: &[ArgKind]) -> bool {
        if index == 0 || index > MAX_POSITIONAL_ARGS {
            return false;
        }
        self.cur = index;
        true
    }
    fn next_cint(&mut self) -> c_int {
        self.note(ArgKind::CInt);
        0
    }
    fn next_i64(&mut self, len: LenMod) -> i64 {
        self.note(ArgKind::Int { len, signed: true });
        0
    }
    fn next_u64(&mut self, len: LenMod) -> u64 {
        self.note(ArgKind::Int { len, signed: false });
        0
    }
    fn next_ptr_addr(&mut self) -> usize {
        self.note(ArgKind::Ptr);
        0
    }
    fn next_f64(&mut self) -> f64 {
        self.note(ArgKind::F64);
        0.0
    }
    fn next_ldbl(&mut self) -> LongDouble {
        self.note(ArgKind::Ldbl);
        LongDouble::zero(false)
    }
    fn with_next_cstr(&mut self, _max_len: Option<usize>, f: &mut dyn FnMut(&[u8])) {
        self.note(ArgKind::Ptr);
        f(b"");
    }
    fn next_wint(&mut self) -> u32 {
        self.note(ArgKind::WInt);
        0
    }
    fn write_count(&mut self, _len: LenMod, _count: usize) {
        self.note(ArgKind::Ptr);
    }
}

/// Sink that discards output and only counts it (used by the recording pass).
struct NullSink {
    /// Bytes that would have been written.
    written: usize,
}

impl PrintSink for NullSink {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.written = self.written.saturating_add(bytes.len());
    }
    fn written(&self) -> usize {
        self.written
    }
}

/// Core C11 `printf` formatter operating purely on safe slices and traits.
///
/// Supports both sequential conversions and POSIX positional (`N$`) conversions,
/// including positional `*N$` width/precision. A positional format is run twice:
/// once to record each argument's kind, then for real with arguments selected by index.
///
/// Returns `Ok(byte_count)` or `Err(Some(errno))` (`EOVERFLOW`, `EINVAL`) / `Err(None)` on sink failure.
pub fn printf_core(
    sink: &mut dyn PrintSink,
    fmt: &[u8],
    args: &mut dyn PrintArgs,
    with_errno_msg: ErrnoMsgVisitor<'_>,
) -> Result<c_int, Option<c_int>> {
    if !fmt.contains(&b'$') {
        return printf_run(sink, fmt, args, with_errno_msg, None);
    }
    // Pass 1: discover the kind of every positional argument (output discarded).
    let mut recorder = KindRecorder {
        kinds: [ArgKind::None; MAX_POSITIONAL_ARGS],
        cur: 0,
    };
    let mut discard = NullSink { written: 0 };
    let mut nop_errmsg = |_: &mut dyn FnMut(&[u8])| {};
    let empty: &[ArgKind] = &[];
    printf_run(
        &mut discard,
        fmt,
        &mut recorder,
        &mut nop_errmsg,
        Some(empty),
    )?;
    let used = recorder
        .kinds
        .iter()
        .rposition(|k| *k != ArgKind::None)
        .map_or(0, |i| i + 1);
    args.positional_kinds(&recorder.kinds[..used]);
    // Pass 2: format for real, selecting each argument by its index.
    printf_run(sink, fmt, args, with_errno_msg, Some(&recorder.kinds))
}

/// Single formatting pass. `positional` is `None` for sequential formats; for
/// positional formats it carries the per-index argument kinds.
fn printf_run(
    sink: &mut dyn PrintSink,
    fmt: &[u8],
    args: &mut dyn PrintArgs,
    with_errno_msg: ErrnoMsgVisitor<'_>,
    positional: Option<&[ArgKind]>,
) -> Result<c_int, Option<c_int>> {
    let mut i = 0usize;
    // Next sequentially numbered argument (1-based) for conversions without `N$`.
    let mut seq: usize = 1;

    while i < fmt.len() {
        let lit_start = i;
        while i < fmt.len() && fmt[i] != b'%' {
            i += 1;
        }
        if i > lit_start {
            sink.write_bytes(&fmt[lit_start..i]);
        }
        if i >= fmt.len() {
            break;
        }
        i += 1;
        if i >= fmt.len() {
            break;
        }
        if fmt[i] == b'%' {
            sink.write_bytes(b"%");
            i += 1;
            continue;
        }

        // POSIX `N$` selector comes first: `%N$[flags][width][.prec]conv`.
        let value_pos = take_pos_suffix(fmt, &mut i)?;

        let mut flags = 0u8;
        while i < fmt.len() {
            match fmt[i] {
                b'-' => flags |= FLAG_LEFT,
                b'+' => flags |= FLAG_PLUS,
                b' ' => flags |= FLAG_SPACE,
                b'#' => flags |= FLAG_ALT,
                b'0' => flags |= FLAG_ZERO,
                _ => break,
            }
            i += 1;
        }
        if (flags & FLAG_LEFT) != 0 {
            flags &= !FLAG_ZERO;
        }
        if (flags & FLAG_PLUS) != 0 {
            flags &= !FLAG_SPACE;
        }

        let mut width: usize = 0;
        if i < fmt.len() && fmt[i] == b'*' {
            i += 1;
            // `*N$` selects the width argument; plain `*` takes the next sequential one.
            let w_idx = match take_pos_suffix(fmt, &mut i)? {
                Some(n) => n,
                None => {
                    let v = seq;
                    seq += 1;
                    v
                }
            };
            select_positional(args, w_idx, positional)?;
            let w = args.next_cint();
            if w < 0 {
                flags |= FLAG_LEFT;
                flags &= !FLAG_ZERO;
                width = w.unsigned_abs() as usize;
            } else {
                width = w as usize;
            }
        } else {
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                width = width
                    .saturating_mul(10)
                    .saturating_add(usize::from(fmt[i] - b'0'));
                i += 1;
            }
        }

        let mut prec: Option<usize> = None;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                i += 1;
                // `*N$` selects the precision argument; plain `*` takes the next sequential one.
                let p_idx = match take_pos_suffix(fmt, &mut i)? {
                    Some(n) => n,
                    None => {
                        let v = seq;
                        seq += 1;
                        v
                    }
                };
                select_positional(args, p_idx, positional)?;
                let p = args.next_cint();
                if p >= 0 {
                    prec = Some(p as usize);
                }
            } else {
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p
                        .saturating_mul(10)
                        .saturating_add(usize::from(fmt[i] - b'0'));
                    i += 1;
                }
                prec = Some(p);
            }
        }

        let len_mod = if i < fmt.len() {
            match fmt[i] {
                b'h' => {
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'h' {
                        i += 1;
                        LenMod::Hh
                    } else {
                        LenMod::H
                    }
                }
                b'l' => {
                    i += 1;
                    if i < fmt.len() && fmt[i] == b'l' {
                        i += 1;
                        LenMod::Ll
                    } else {
                        LenMod::L
                    }
                }
                b'j' => {
                    i += 1;
                    LenMod::J
                }
                b'z' => {
                    i += 1;
                    LenMod::Z
                }
                b't' => {
                    i += 1;
                    LenMod::T
                }
                b'L' => {
                    i += 1;
                    LenMod::CapL
                }
                // C23 width-exact (`%w8`, `%w16`, `%w32`, `%w64`) and
                // fast-width (`%wf8`, `%wf16`, `%wf32`, `%wf64`) length modifiers.
                // On LP64 (aarch64/x86_64 Linux):
                //   exact widths map straight to the matching standard length modifier;
                //   fast widths ≥16 are `long` = 64 bits (LP64 glibc definition).
                b'w' => {
                    i += 1;
                    let fast = i < fmt.len() && fmt[i] == b'f';
                    if fast {
                        i += 1;
                    }
                    // Collect digits after 'w' (or 'wf').
                    let mut n_bits = 0u32;
                    while i < fmt.len() && fmt[i].is_ascii_digit() {
                        n_bits = n_bits
                            .saturating_mul(10)
                            .saturating_add(u32::from(fmt[i] - b'0'));
                        i += 1;
                    }
                    // Map to an existing LenMod (LP64 ABI for 64-bit Linux targets).
                    // Invalid widths (not 8/16/32/64) must return EINVAL per C23 §7.23.6.1.
                    match (fast, n_bits) {
                        (false, 8) | (true, 8) => LenMod::Hh,   // int8_t / int_fast8_t
                        (false, 16) => LenMod::H,               // int16_t (promoted to int)
                        (false, 32) => LenMod::None,            // int32_t = int
                        (false, 64) | (true, 64) => LenMod::Ll, // int64_t / int_fast64_t
                        (true, 16) | (true, 32) => LenMod::Ll, // int_fast16/32_t = long (64 bit) on LP64
                        _ => {
                            // Invalid %wN or %wfN width — C23 requires EINVAL.
                            return Err(Some(EINVAL));
                        }
                    }
                }
                _ => LenMod::None,
            }
        } else {
            LenMod::None
        };

        if i >= fmt.len() {
            break;
        }
        let spec = fmt[i];
        i += 1;

        // Argument for the value conversion: explicit `N$`, else the next sequential one.
        // `%m` consumes no argument.
        let value_idx = match value_pos {
            Some(n) => n,
            None if spec != b'm' => {
                let v = seq;
                seq += 1;
                v
            }
            None => 0,
        };
        if value_idx != 0 {
            select_positional(args, value_idx, positional)?;
        }

        match spec {
            b'd' | b'i' => {
                let val = args.next_i64(len_mod);
                let prefix: &[u8] = if val < 0 {
                    b"-"
                } else if (flags & FLAG_PLUS) != 0 {
                    b"+"
                } else if (flags & FLAG_SPACE) != 0 {
                    b" "
                } else {
                    b""
                };
                format_uint(
                    sink,
                    val.unsigned_abs(),
                    UintFmt {
                        base: 10,
                        upper: false,
                        prefix,
                        flags,
                        width,
                        prec,
                    },
                );
            }
            b'u' | b'o' | b'x' | b'X' | b'b' | b'B' => {
                let val = args.next_u64(len_mod);
                let (base, upper) = match spec {
                    b'o' => (8u64, false),
                    b'x' => (16, false),
                    b'X' => (16, true),
                    b'b' => (2, false),
                    b'B' => (2, true),
                    _ => (10, false),
                };
                let prefix: &[u8] = if (flags & FLAG_ALT) != 0 && val != 0 {
                    match spec {
                        b'o' => b"0",
                        b'x' => b"0x",
                        b'X' => b"0X",
                        b'b' => b"0b",
                        b'B' => b"0B",
                        _ => b"",
                    }
                } else {
                    b""
                };
                if spec == b'o' && (flags & FLAG_ALT) != 0 && val == 0 && prec == Some(0) {
                    emit_padded_field(sink, flags & !FLAG_ZERO, width, b"", 0, b"0");
                } else {
                    format_uint(
                        sink,
                        val,
                        UintFmt {
                            base,
                            upper,
                            prefix,
                            flags,
                            width,
                            prec,
                        },
                    );
                }
            }
            b'p' => {
                let ptr_val = args.next_ptr_addr();
                if ptr_val == 0 {
                    emit_padded_field(sink, flags & !FLAG_ZERO, width, b"", 0, b"(nil)");
                } else {
                    format_uint(
                        sink,
                        ptr_val as u64,
                        UintFmt {
                            base: 16,
                            upper: false,
                            prefix: b"0x",
                            flags,
                            width,
                            prec,
                        },
                    );
                }
            }
            // `%C` is a glibc/POSIX alias for `%lc` (wide character).
            b'C' => {
                let wc = args.next_wint();
                let mut utf8 = [0u8; 4];
                let n = crate::wchar::wcrtomb_slice(wc, &mut utf8).unwrap_or(0);
                emit_padded_field_chars(
                    sink,
                    flags & !FLAG_ZERO,
                    width,
                    b"",
                    0,
                    &utf8[..n],
                    args.wide_target(),
                );
            }
            b'c' => {
                let wide = args.wide_target();
                if len_mod == LenMod::L {
                    let wc = args.next_wint();
                    let mut utf8 = [0u8; 4];
                    let n = crate::wchar::wcrtomb_slice(wc, &mut utf8).unwrap_or(0);
                    emit_padded_field_chars(
                        sink,
                        flags & !FLAG_ZERO,
                        width,
                        b"",
                        0,
                        &utf8[..n],
                        wide,
                    );
                } else {
                    let ch = args.next_cint() as u8;
                    let buf = [ch];
                    emit_padded_field_chars(sink, flags & !FLAG_ZERO, width, b"", 0, &buf, wide);
                }
            }
            // `%S` is a glibc/POSIX alias for `%ls` (wide string).
            b'S' => {
                let wide = args.wide_target();
                args.with_next_wstr_utf8(prec, &mut |slice| {
                    emit_padded_field_chars(sink, flags & !FLAG_ZERO, width, b"", 0, slice, wide);
                });
            }
            b's' => {
                let wide = args.wide_target();
                if len_mod == LenMod::L {
                    args.with_next_wstr_utf8(prec, &mut |slice| {
                        emit_padded_field_chars(
                            sink,
                            flags & !FLAG_ZERO,
                            width,
                            b"",
                            0,
                            slice,
                            wide,
                        );
                    });
                } else {
                    args.with_next_cstr(prec, &mut |slice| {
                        emit_padded_field_chars(
                            sink,
                            flags & !FLAG_ZERO,
                            width,
                            b"",
                            0,
                            slice,
                            wide,
                        );
                    });
                }
            }
            b'm' => {
                with_errno_msg(&mut |slice| {
                    emit_padded_field(sink, flags & !FLAG_ZERO, width, b"", 0, slice);
                });
            }
            b'n' => {
                args.write_count(len_mod, sink.written());
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                if len_mod == LenMod::CapL || args.float_is_ldbl() {
                    let val = args.next_ldbl();
                    with_locale_radix(sink, width, |s, w| {
                        format_long_double(s, val, spec, flags, w, prec);
                    });
                } else {
                    let val = args.next_f64();
                    with_locale_radix(sink, width, |s, w| {
                        format_float(s, val, spec, flags, w, prec);
                    });
                }
            }
            other => {
                let literal = [b'%', other];
                sink.write_bytes(&literal);
            }
        }
    }

    if sink.failed() {
        return Err(None);
    }
    let total = sink.written();
    if total > c_int::MAX as usize {
        return Err(Some(EOVERFLOW));
    }
    Ok(total as c_int)
}

/// Formats Rust `core::fmt::Arguments` into a bounded byte slice, returning bytes written.
pub fn format_to_slice(buf: &mut [u8], args: core::fmt::Arguments<'_>) -> usize {
    struct SliceWriter<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }
    impl core::fmt::Write for SliceWriter<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let avail = self.buf.len().saturating_sub(self.pos);
            let n = bytes.len().min(avail);
            self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
            self.pos += n;
            Ok(())
        }
    }
    let mut writer = SliceWriter { buf, pos: 0 };
    if core::fmt::write(&mut writer, args).is_err() {
        return 0;
    }
    writer.pos
}
