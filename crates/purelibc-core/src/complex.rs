//! Pure-Rust C99 `<complex.h>` arithmetic in `f64` and 127-bit `Fp128`.
//!
//! All algorithms are written in safe `#![forbid(unsafe_code)]` Rust and follow
//! C99 Annex G branch cuts, signed zeros, infinities, and overflow-safe scaling.

use crate::math::{
    self, RoundMode, f64_abs, f64_copysign, f64_rint_mode, fp_divbyzero_f64, fp_invalid_f64,
    fp_underflow_f64, scalbn,
};
use crate::mathl::{self, Fp128, Kind};

const P2_500: f64 = f64::from_bits((1023u64 + 500) << 52);
const P2_M500: f64 = f64::from_bits((1023u64 - 500) << 52);

/// Binary128 min-normal unbiased MSB exponent (`2^-16382`).
const F128_MIN_NORMAL_EXP: i32 = -16_382;

/// Raise `FE_UNDERFLOW`/`ERANGE` when a computed complex part is a binary128
/// subnormal (glibc libm-test expects this even for some exact tinies).
#[inline]
fn signal_f128_underflow_if_subnormal(x: Fp128) {
    if x.kind == Kind::Normal && x.exp < F128_MIN_NORMAL_EXP {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = fp_underflow_f64(x.neg);
    }
}

#[inline]
fn c128_signal_underflow(z: C128) -> C128 {
    signal_f128_underflow_if_subnormal(z.re);
    signal_f128_underflow_if_subnormal(z.im);
    z
}

/// Portable `double _Complex` pair `(re, im)`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct C64 {
    /// Real part.
    pub re: f64,
    /// Imaginary part.
    pub im: f64,
}

impl C64 {
    /// Constructs `re + i * im`.
    #[inline]
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }
}

/// Portable `long double _Complex` pair `(re, im)` in 127-bit internal precision.
#[derive(Clone, Copy, Debug)]
pub struct C128 {
    /// Real part.
    pub re: Fp128,
    /// Imaginary part.
    pub im: Fp128,
}

impl C128 {
    /// Constructs `re + i * im`.
    #[inline]
    pub const fn new(re: Fp128, im: Fp128) -> Self {
        Self { re, im }
    }
}

#[inline]
fn f64_is_neg(x: f64) -> bool {
    (x.to_bits() >> 63) != 0
}

#[inline]
fn c64_mul(z: C64, w: C64) -> C64 {
    let mut a = z.re;
    let mut b = z.im;
    let mut c = w.re;
    let mut d = w.im;
    let ac = a * c;
    let bd = b * d;
    let ad = a * d;
    let bc = b * c;
    let mut x = ac - bd;
    let mut y = ad + bc;
    if x.is_nan() && y.is_nan() {
        let mut recalc = false;
        if a.is_infinite() || b.is_infinite() {
            a = f64_copysign(if a.is_infinite() { 1.0 } else { 0.0 }, a);
            b = f64_copysign(if b.is_infinite() { 1.0 } else { 0.0 }, b);
            if c.is_nan() {
                c = f64_copysign(0.0, c);
            }
            if d.is_nan() {
                d = f64_copysign(0.0, d);
            }
            recalc = true;
        }
        if c.is_infinite() || d.is_infinite() {
            c = f64_copysign(if c.is_infinite() { 1.0 } else { 0.0 }, c);
            d = f64_copysign(if d.is_infinite() { 1.0 } else { 0.0 }, d);
            if a.is_nan() {
                a = f64_copysign(0.0, a);
            }
            if b.is_nan() {
                b = f64_copysign(0.0, b);
            }
            recalc = true;
        }
        if !recalc && (ac.is_infinite() || bd.is_infinite() || ad.is_infinite() || bc.is_infinite())
        {
            if a.is_nan() {
                a = f64_copysign(0.0, a);
            }
            if b.is_nan() {
                b = f64_copysign(0.0, b);
            }
            if c.is_nan() {
                c = f64_copysign(0.0, c);
            }
            if d.is_nan() {
                d = f64_copysign(0.0, d);
            }
            recalc = true;
        }
        if recalc {
            x = f64::INFINITY * (a * c - b * d);
            y = f64::INFINITY * (a * d + b * c);
        }
    }
    C64::new(x, y)
}

/// Complex absolute value (`cabs`).
#[inline]
pub fn c64_abs(z: C64) -> f64 {
    math::hypot(z.re, z.im)
}

/// Complex argument (`carg`).
#[inline]
pub fn c64_arg(z: C64) -> f64 {
    math::atan2(z.im, z.re)
}

/// Complex conjugate (`conj`).
#[inline]
pub fn c64_conj(z: C64) -> C64 {
    C64::new(z.re, -z.im)
}

/// Complex projection onto the Riemann sphere (`cproj`).
#[inline]
pub fn c64_proj(z: C64) -> C64 {
    if z.re.is_infinite() || z.im.is_infinite() {
        C64::new(f64::INFINITY, f64_copysign(0.0, z.im))
    } else {
        z
    }
}

/// Complex exponential (`cexp`).
pub fn c64_exp(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if y == 0.0 {
        return C64::new(math::exp(x), y);
    }
    if x.is_infinite() {
        if !f64_is_neg(x) {
            // `+∞ + ∞·i` is invalid; `+∞ + qNaN·i` is quiet.
            if y.is_infinite() {
                let _ = fp_invalid_f64(y);
                return C64::new(f64::INFINITY, f64::NAN);
            }
            if y.is_nan() {
                return C64::new(f64::INFINITY, f64::NAN);
            }
            let (s, c) = (math::sin(y), math::cos(y));
            return C64::new(
                if c == 0.0 {
                    0.0
                } else {
                    f64_copysign(f64::INFINITY, c)
                },
                if s == 0.0 {
                    0.0
                } else {
                    f64_copysign(f64::INFINITY, s)
                },
            );
        }
        if !y.is_finite() {
            return C64::new(0.0, 0.0);
        }
        let (s, c) = (math::sin(y), math::cos(y));
        return C64::new(f64_copysign(0.0, c), f64_copysign(0.0, s));
    }
    if x.is_nan() {
        return C64::new(f64::NAN, f64::NAN);
    }
    if y.is_infinite() {
        let _ = fp_invalid_f64(y);
        return C64::new(f64::NAN, f64::NAN);
    }
    if y.is_nan() {
        return C64::new(f64::NAN, f64::NAN);
    }
    // Tiny imag: avoid `sin(y)` so a subnormal `y` cannot spuriously set
    // `FE_UNDERFLOW` when `exp(x)·y` stays normal (glibc `cexp(80 + tiny·i)`).
    let ay = f64_abs(y);
    let (s, c) = if ay < f64::from_bits((1023u64 - 27) << 52) {
        (y, 1.0)
    } else {
        (math::sin(y), math::cos(y))
    };
    // `exp` may saturate to `±MAX` under directed rounding; `MAX·cos` then
    // under-shoots a true overflow. Overflow each non-zero part when
    // `x + log|trig|` exceeds `log(DBL_MAX)`. Otherwise scale via
    // `exp(x + log|trig|)` so `Inf·tiny` / `MAX·tiny` cannot collapse.
    const EXP_OVF: f64 = 709.782_712_893_384;
    let part_overflows = |trig: f64| -> bool {
        if trig == 0.0 {
            return false;
        }
        let atr = f64_abs(trig);
        let lim = if atr == 1.0 {
            EXP_OVF
        } else {
            EXP_OVF - math::log(atr)
        };
        x > lim
    };
    // `exp(x)·trig` via binary128 so a huge `exp(x)` cannot wipe a tiny factor
    // and `e·ln2` does not accumulate binary64 reduction error.
    let scaled_exp_mul = |trig: f64| -> f64 {
        if trig == 0.0 {
            return 0.0;
        }
        if part_overflows(trig) {
            return math::fp_overflow_f64(trig < 0.0);
        }
        let r = mathl::exp(mathl::add(
            Fp128::from_f64(x),
            mathl::log(Fp128::from_f64(f64_abs(trig))),
        ));
        f64_copysign(r.to_f64(), trig)
    };
    // Scaled path only when a factor would overflow (keeps mid-range ULPs).
    if part_overflows(c) || part_overflows(s) {
        let out = C64::new(scaled_exp_mul(c), scaled_exp_mul(s));
        if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
            let _ = fp_underflow_f64(out.re.is_sign_negative());
        } else if out.im != 0.0 && out.im.is_finite() && !out.im.is_normal() {
            let _ = fp_underflow_f64(out.im.is_sign_negative());
        }
        return out;
    }
    let out = if x > 709.0 && x < 1420.0 {
        let h = math::exp(0.5 * x);
        C64::new((h * c) * h, (h * s) * h)
    } else {
        let r = math::exp(x);
        C64::new(r * c, r * s)
    };
    // Force UF when a part underflows (skipped `sin` would not have flagged it).
    if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
        let _ = fp_underflow_f64(out.re.is_sign_negative());
    } else if out.im != 0.0 && out.im.is_finite() && !out.im.is_normal() {
        let _ = fp_underflow_f64(out.im.is_sign_negative());
    }
    out
}

/// Accurate `a² + b² − 1` for `|z|≈1` via binary128 (glibc `__x2y2m1`).
#[inline]
fn f64_x2y2m1(a: f64, b: f64) -> f64 {
    mathl::sum_of_squares_m1(Fp128::from_f64(a), Fp128::from_f64(b)).to_f64()
}

/// Force `FE_UNDERFLOW`/`ERANGE` when a non-zero finite result is subnormal
/// (glibc `math_check_force_underflow_nonneg`).
#[inline]
fn force_underflow_nonneg_f64(x: f64) {
    if x != 0.0 && x.is_finite() && !x.is_normal() {
        let _ = fp_underflow_f64(x.is_sign_negative());
    }
}

/// `y*y` only when `|y|` is large enough that the square cannot underflow.
///
/// Kept `#[inline(never)]` so LLVM cannot hoist a tiny `y*y` out of the
/// `absy ≥ ε` guard (that hoist spuriously sets `FE_UNDERFLOW` for glibc
/// `clog` inputs with `|x|≳1` and `|y|≈2^-1000`).
#[inline(never)]
fn f64_square_if_ge_eps(absy: f64) -> f64 {
    if absy >= f64::EPSILON {
        let y = core::hint::black_box(absy);
        y * y
    } else {
        0.0
    }
}

/// `y²` without spurious `FE_UNDERFLOW` for subnormals (scale, or flush to 0
/// when the square is far below `DBL_MIN` and negligible beside `O(1)` terms).
#[inline(never)]
fn f64_square_no_spurious_uf(absy: f64) -> f64 {
    if absy == 0.0 {
        return 0.0;
    }
    // Below ~2^-530 a squared value underflows past zero even after a 512-bit
    // scale; treat as a hard 0 with no exception (glibc `cacosh`/`cacos`).
    if absy < f64::from_bits((1023u64 - 530) << 52) {
        return 0.0;
    }
    if absy >= f64::from_bits((1023u64 - 511) << 52) {
        let y = core::hint::black_box(absy);
        return y * y;
    }
    let ys = scalbn(absy, 512);
    scalbn(ys * ys, -1024)
}

/// `½·log1p(y²)` for the `|z|` larger-part-equals-1 case (glibc `clog`).
///
/// A tiny `y*y` that underflows is intentional here (result underflows too);
/// `force_underflow_nonneg` covers the case where `log1p` returns a subnormal
/// without the hardware multiply having flagged it.
#[inline(never)]
fn f64_clog_unit_real(absy: f64) -> f64 {
    if absy == 0.0 {
        return 0.0;
    }
    let y = core::hint::black_box(absy);
    let r = 0.5 * math::log1p(y * y);
    force_underflow_nonneg_f64(r);
    r
}

/// Complex natural logarithm (`clog`).
///
/// Near-unit real-part paths follow glibc `s_clog_template.c`: `log1p` when the
/// larger part is `1`, `(x−1)(x+1)+y²` when `1<|z|<√2`-ish, and `__x2y2m1` when
/// both parts are in `[½,1)` with `|z|²≥½`. Spurious `y*y` underflow is skipped
/// when `|y| < ε`.
pub fn c64_log(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if x.is_nan() || y.is_nan() {
        if x.is_infinite() || y.is_infinite() {
            return C64::new(f64::INFINITY, f64::NAN);
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    if x.is_infinite() || y.is_infinite() {
        return C64::new(f64::INFINITY, math::atan2(y, x));
    }
    if x == 0.0 && y == 0.0 {
        let _ = fp_divbyzero_f64(true);
        return C64::new(f64::NEG_INFINITY, math::atan2(y, x));
    }

    let mut absx = f64_abs(x);
    let mut absy = f64_abs(y);
    if absx < absy {
        core::mem::swap(&mut absx, &mut absy);
    }

    let mut scale = 0_i32;
    if absx > f64::MAX / 2.0 {
        scale = -1;
        absx = scalbn(absx, scale);
        // Compare without forming `MIN*2` in a way that could soft-flag UF.
        absy = if absy >= f64::from_bits((1023u64 - 1021) << 52) {
            scalbn(absy, scale)
        } else {
            0.0
        };
    } else if absx < f64::MIN_POSITIVE && absy < f64::MIN_POSITIVE {
        scale = 53;
        absx = scalbn(absx, scale);
        absy = scalbn(absy, scale);
    }

    let re = if absx == 1.0 && scale == 0 {
        f64_clog_unit_real(absy)
    } else if absx > 1.0 && absx < 2.0 && absy < 1.0 && scale == 0 {
        // Avoid spurious UF from a negligible `y²` (glibc: only add if `|y|≥ε`).
        let d2m1 = (absx - 1.0) * (absx + 1.0) + f64_square_if_ge_eps(absy);
        0.5 * math::log1p(d2m1)
    } else if absx < 1.0 && absx >= 0.5 && absy < f64::EPSILON / 2.0 && scale == 0 {
        0.5 * math::log1p((absx - 1.0) * (absx + 1.0))
    } else if absx < 1.0 && absx >= 0.5 && scale == 0 && absx * absx + absy * absy >= 0.5 {
        // Threshold uses `x²+y²`; both parts are ≥0.5 in magnitude context so the
        // squares stay normal (no spurious UF).
        0.5 * math::log1p(f64_x2y2m1(absx, absy))
    } else {
        let d = math::hypot(absx, absy);
        math::log(d) - f64::from(scale) * core::f64::consts::LN_2
    };
    C64::new(re, math::atan2(y, x))
}

/// Complex square root (`csqrt`).
pub fn c64_sqrt(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if y.is_infinite() {
        return C64::new(f64::INFINITY, y);
    }
    if x.is_infinite() {
        if !f64_is_neg(x) {
            return C64::new(
                f64::INFINITY,
                if y.is_nan() {
                    f64::NAN
                } else {
                    f64_copysign(0.0, y)
                },
            );
        }
        return C64::new(
            if y.is_nan() { f64::NAN } else { 0.0 },
            f64_copysign(f64::INFINITY, y),
        );
    }
    if x.is_nan() || y.is_nan() {
        return C64::new(f64::NAN, f64::NAN);
    }
    if x == 0.0 && y == 0.0 {
        return C64::new(0.0, y);
    }
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    // Extreme imbalance: uniform −512 scale flushes the small part and can
    // raise spurious `FE_UNDERFLOW`. Use the `|z|`-dominant closed form.
    let rel_tiny = f64::from_bits((1023u64 - 52) << 52);
    if ax > P2_500 && ay < ax * rel_tiny {
        let s = math::f64_sqrt(ax);
        let out = if x >= 0.0 {
            C64::new(s, y / (2.0 * s))
        } else {
            C64::new(ay / (2.0 * s), f64_copysign(s, y))
        };
        if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
            let _ = fp_underflow_f64(out.re.is_sign_negative());
        } else if out.im != 0.0 && out.im.is_finite() && !out.im.is_normal() {
            let _ = fp_underflow_f64(out.im.is_sign_negative());
        }
        return out;
    }
    if ay > P2_500 && ax < ay * rel_tiny {
        // `|y|≫|x|`: correction `x/(2√(|y|/2))` is <½ulp of `s` and would
        // spuriously underflow — omit it (glibc expects no UF).
        let s = math::f64_sqrt(0.5 * ay);
        return C64::new(s, f64_copysign(s, y));
    }
    let m = if ax >= ay { ax } else { ay };
    let (shift, sx, sy) = if m > P2_500 {
        (256, scalbn(x, -512), scalbn(y, -512))
    } else if m < P2_M500 {
        (-256, scalbn(x, 512), scalbn(y, 512))
    } else {
        (0, x, y)
    };
    let sax = f64_abs(sx);
    let t = math::f64_sqrt(0.5 * (sax + math::hypot(sx, sy)));
    let (u, v) = if sx >= 0.0 {
        (t, sy / (2.0 * t))
    } else {
        (f64_abs(sy) / (2.0 * t), f64_copysign(t, y))
    };
    let out = if shift != 0 {
        C64::new(scalbn(u, shift), scalbn(v, shift))
    } else {
        C64::new(u, v)
    };
    if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
        let _ = fp_underflow_f64(out.re.is_sign_negative());
    } else if out.im != 0.0 && out.im.is_finite() && !out.im.is_normal() {
        let _ = fp_underflow_f64(out.im.is_sign_negative());
    }
    out
}

/// Complex power `x^y` (`cpow`).
#[inline]
pub fn c64_pow(x: C64, y: C64) -> C64 {
    c64_exp(c64_mul(y, c64_log(x)))
}

/// glibc `s_csinh`/`s_ccosh`: `t = (int)((DBL_MAX_EXP - 1) * ln2)`.
const CSINH_T: f64 = 709.0;

/// `log(DBL_MAX)` — `½·e^ax·trig` overflows when `ax + log|trig| − ln2` exceeds this.
const LOG_DBL_MAX: f64 = 709.782_712_893_384;

/// `sin`/`cos` of a real, skipping subnormal trig (avoids spurious `FE_UNDERFLOW`).
#[inline]
fn c64_sincos_imag(y: f64) -> (f64, f64) {
    if f64_abs(y) > f64::MIN_POSITIVE {
        (math::sin(y), math::cos(y))
    } else {
        (y, 1.0)
    }
}

/// `½ · exp(ax) · trig` with binary128 intermediates (no spurious `FE_OVERFLOW`).
///
/// Mode-aware overflow via [`math::fp_overflow_f64`] when the product exceeds
/// the binary64 range (glibc `|x| > t` csinh/ccosh/csin/ccos scaling).
#[inline]
fn c64_half_exp_mul(ax: f64, trig: f64) -> f64 {
    if trig == 0.0 || trig.is_nan() {
        return trig;
    }
    let atr = f64_abs(trig);
    let log_mag = if atr == 1.0 {
        ax - core::f64::consts::LN_2
    } else {
        ax + math::log(atr) - core::f64::consts::LN_2
    };
    if log_mag > LOG_DBL_MAX {
        return math::fp_overflow_f64(trig.is_sign_negative());
    }
    let r = mathl::mul(
        mathl::mul(mathl::exp(Fp128::from_f64(ax)), Fp128::from_f64(0.5)),
        Fp128::from_f64(atr),
    );
    let out = r.to_f64();
    if !out.is_finite() {
        return math::fp_overflow_f64(trig.is_sign_negative());
    }
    f64_copysign(out, trig)
}

/// glibc `math_check_force_underflow_complex`.
///
/// Only raise when a part is a non-zero **subnormal** (not merely non-normal:
/// zeros/inf/NaN are already excluded, but keep the subnormal check explicit so
/// a future change to `is_normal` semantics cannot spuriously signal).
#[inline]
fn force_underflow_complex_f64(z: C64) -> C64 {
    if z.re.is_subnormal() {
        let _ = fp_underflow_f64(z.re.is_sign_negative());
    }
    if z.im.is_subnormal() {
        let _ = fp_underflow_f64(z.im.is_sign_negative());
    }
    z
}

/// Complex hyperbolic sine (`csinh`).
pub fn c64_sinh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if x.is_infinite() {
        if y == 0.0 {
            return z;
        }
        if y.is_infinite() {
            let _ = fp_invalid_f64(y);
            return C64::new(x, f64::NAN);
        }
        if y.is_nan() {
            return C64::new(x, f64::NAN);
        }
        let (s, c) = c64_sincos_imag(y);
        return C64::new(
            f64_copysign(f64::INFINITY, x) * f64_copysign(1.0, c),
            f64_copysign(f64::INFINITY, s),
        );
    }
    if x.is_nan() {
        if y == 0.0 {
            return C64::new(f64::NAN, y);
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    if y.is_infinite() {
        let _ = fp_invalid_f64(y);
        return C64::new(if x == 0.0 { x } else { f64::NAN }, f64::NAN);
    }
    if y.is_nan() {
        return C64::new(if x == 0.0 { x } else { f64::NAN }, f64::NAN);
    }
    // Avoid Inf·0 invalid when a trig factor is ±0.
    if y == 0.0 {
        return C64::new(math::sinh(x), y);
    }
    if x == 0.0 {
        return C64::new(x, math::sin(y));
    }
    let ax = f64_abs(x);
    let (s, mut c) = c64_sincos_imag(y);
    // Sign of real(csinh) follows sign(x)·cos(y).
    if x.is_sign_negative() {
        c = -c;
    }
    let out = if ax > CSINH_T {
        C64::new(c64_half_exp_mul(ax, c), c64_half_exp_mul(ax, s))
    } else {
        C64::new(math::sinh(ax) * c, math::cosh(ax) * s)
    };
    force_underflow_complex_f64(out)
}

/// Complex hyperbolic cosine (`ccosh`).
pub fn c64_cosh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if x.is_infinite() {
        if y == 0.0 {
            // ISO/glibc: imag = y * copysign(1, x) (not `x*y`, which is NaN).
            return C64::new(f64::INFINITY, y * f64_copysign(1.0, x));
        }
        if y.is_infinite() {
            let _ = fp_invalid_f64(y);
            return C64::new(f64::INFINITY, f64::NAN);
        }
        if y.is_nan() {
            return C64::new(f64::INFINITY, f64::NAN);
        }
        let (s, c) = c64_sincos_imag(y);
        return C64::new(
            f64_copysign(f64::INFINITY, c),
            f64_copysign(f64::INFINITY, s) * f64_copysign(1.0, x),
        );
    }
    if x.is_nan() {
        if y == 0.0 {
            return C64::new(f64::NAN, y);
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    if y.is_infinite() {
        let _ = fp_invalid_f64(y);
        return C64::new(
            f64::NAN,
            if x == 0.0 {
                f64_copysign(0.0, x)
            } else {
                f64::NAN
            },
        );
    }
    if y.is_nan() {
        return C64::new(
            f64::NAN,
            if x == 0.0 {
                f64_copysign(0.0, x)
            } else {
                f64::NAN
            },
        );
    }
    if y == 0.0 {
        // imag = sinh(x)·sin(0) → signed zero with sign(x)⊕sign(y).
        return C64::new(math::cosh(x), y * f64_copysign(1.0, x));
    }
    if x == 0.0 {
        // imag = sinh(±0)·sin(y) keeps sign(x) on a zero magnitude.
        return C64::new(math::cos(y), x * math::sin(y));
    }
    let ax = f64_abs(x);
    let (mut s, c) = c64_sincos_imag(y);
    // Sign of imag(ccosh) follows sign(x)·sin(y).
    if x.is_sign_negative() {
        s = -s;
    }
    let out = if ax > CSINH_T {
        C64::new(c64_half_exp_mul(ax, c), c64_half_exp_mul(ax, s))
    } else {
        C64::new(math::cosh(ax) * c, math::sinh(ax) * s)
    };
    force_underflow_complex_f64(out)
}

/// glibc `s_ctanh`/`s_ctan`: `t = (int)((DBL_MAX_EXP - 1) * ln2 / 2)`.
const CTANH_T: f64 = 354.0;

/// `sinh`/`cosh` for ctan/ctanh without spurious tiny-path `FE_UNDERFLOW`.
///
/// For `|x| ≤ 2^-28`, `sinh(x)≈x` and `cosh(x)≈1` to <0.5 ULP; skip `math::sinh`
/// which raises underflow for normals via `tiny_step`.
#[inline]
fn c64_sinh_cosh_for_ctan(x: f64) -> (f64, f64) {
    let ax = f64_abs(x);
    if ax <= f64::from_bits((1023u64 - 28) << 52) {
        (x, 1.0)
    } else {
        (math::sinh(x), math::cosh(x))
    }
}

/// Denominator `sinh² + cos²` without speculative `sinh²` (LLVM `select` would
/// still evaluate `sh*sh` and raise `FE_UNDERFLOW` for tiny `sh`).
#[inline(never)]
fn c64_ctan_den(sh: f64, c: f64) -> f64 {
    let c2 = c * c;
    if f64_abs(sh) > f64_abs(c) * f64::EPSILON {
        // `inline(never)` keeps this mul behind a real call/branch.
        let sh2 = core::hint::black_box(sh) * core::hint::black_box(sh);
        sh2 + c2
    } else {
        c2
    }
}

/// Complex hyperbolic tangent (`ctanh`) — glibc `s_ctanh`.
pub fn c64_tanh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if !x.is_finite() || !y.is_finite() {
        if x.is_infinite() {
            let im = if y.is_finite() && f64_abs(y) > 1.0 {
                let (s, c) = c64_sincos_imag(y);
                f64_copysign(0.0, s * c)
            } else {
                f64_copysign(0.0, y)
            };
            return C64::new(f64_copysign(1.0, x), im);
        }
        if y == 0.0 {
            // NaN + i0 → (NaN, ±0)
            return C64::new(x, y);
        }
        // Finite/NaN real with Inf/NaN imag (or NaN real with nonzero imag).
        if y.is_infinite() {
            let _ = fp_invalid_f64(y);
        }
        return C64::new(if x == 0.0 { x } else { f64::NAN }, f64::NAN);
    }
    let (s, c) = c64_sincos_imag(y);
    let ax = f64_abs(x);
    let out = if ax > CTANH_T {
        // re = ±1, im = 4·sin·cos / exp(2|x|) without intermediate overflow.
        let exp_2t = math::exp(2.0 * CTANH_T);
        let mut im = 4.0 * s * c;
        let rx = ax - CTANH_T;
        im /= exp_2t;
        if rx > CTANH_T {
            im /= exp_2t;
        } else {
            im /= math::exp(2.0 * rx);
        }
        C64::new(f64_copysign(1.0, x), im)
    } else {
        // Avoid `sinh`/`cosh` tiny paths that raise spurious `FE_UNDERFLOW`
        // for normals well above `DBL_MIN` (glibc substitutes only below `MIN`).
        let (sh, ch) = c64_sinh_cosh_for_ctan(x);
        let den = c64_ctan_den(sh, c);
        C64::new((sh * ch) / den, (s * c) / den)
    };
    force_underflow_complex_f64(out)
}

/// Complex sine (`csin`) — direct glibc `s_csin` (avoids negating directed overflows).
pub fn c64_sin(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if y.is_infinite() {
        if x == 0.0 {
            return C64::new(x, y);
        }
        if x.is_infinite() {
            // glibc: `x - x` raises `FE_INVALID`; imag stays ±∞.
            let _ = fp_invalid_f64(x);
            return C64::new(f64::NAN, f64::INFINITY);
        }
        if x.is_nan() {
            return C64::new(f64::NAN, f64::INFINITY);
        }
        let (s, c) = c64_sincos_imag(x);
        return C64::new(
            f64_copysign(f64::INFINITY, s),
            f64_copysign(f64::INFINITY, c) * f64_copysign(1.0, y),
        );
    }
    if y.is_nan() {
        if x == 0.0 {
            return C64::new(x, f64::NAN);
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    if x.is_infinite() {
        let _ = fp_invalid_f64(x);
        return C64::new(f64::NAN, if y == 0.0 { y } else { f64::NAN });
    }
    if x.is_nan() {
        return C64::new(f64::NAN, if y == 0.0 { y } else { f64::NAN });
    }
    if x == 0.0 {
        // csin(±0 + iy) = ±0 + i·sinh(y)
        return C64::new(x, math::sinh(y));
    }
    if y == 0.0 {
        return C64::new(math::sin(x), y);
    }
    let ax = f64_abs(x);
    let (mut s, mut c) = c64_sincos_imag(ax);
    if x.is_sign_negative() {
        s = -s;
    }
    let ay = f64_abs(y);
    let out = if ay > CSINH_T {
        if y.is_sign_negative() {
            c = -c;
        }
        C64::new(c64_half_exp_mul(ay, s), c64_half_exp_mul(ay, c))
    } else {
        C64::new(math::cosh(y) * s, math::sinh(y) * c)
    };
    force_underflow_complex_f64(out)
}

/// Complex cosine (`ccos`).
#[inline]
pub fn c64_cos(z: C64) -> C64 {
    // ccos(z) = ccosh(i·z); no result negation, so directed overflow stays correct.
    c64_cosh(C64::new(-z.im, z.re))
}

/// Complex tangent (`ctan`) — glibc `s_ctan` (direct; no identity negation).
pub fn c64_tan(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if !x.is_finite() || !y.is_finite() {
        if y.is_infinite() {
            let re = if x.is_finite() && f64_abs(x) > 1.0 {
                let (s, c) = c64_sincos_imag(x);
                f64_copysign(0.0, s * c)
            } else {
                f64_copysign(0.0, x)
            };
            return C64::new(re, f64_copysign(1.0, y));
        }
        if x == 0.0 {
            return C64::new(x, y);
        }
        if x.is_infinite() {
            let _ = fp_invalid_f64(x);
        }
        return C64::new(f64::NAN, if y == 0.0 { y } else { f64::NAN });
    }
    let (s, c) = c64_sincos_imag(x);
    let ay = f64_abs(y);
    let out = if ay > CTANH_T {
        let exp_2t = math::exp(2.0 * CTANH_T);
        let mut re = 4.0 * s * c;
        let iy = ay - CTANH_T;
        re /= exp_2t;
        if iy > CTANH_T {
            re /= exp_2t;
        } else {
            re /= math::exp(2.0 * iy);
        }
        C64::new(re, f64_copysign(1.0, y))
    } else {
        let (sh, ch) = c64_sinh_cosh_for_ctan(y);
        let den = c64_ctan_den(sh, c);
        C64::new((s * c) / den, (sh * ch) / den)
    };
    force_underflow_complex_f64(out)
}

#[inline]
fn hull_acosh_mag(ax: f64, ay: f64, r: f64, s: f64, a: f64) -> f64 {
    if a <= 1.5 {
        // Hull: `A−1 = ½·(y²/(R+x+1) + (S+(x−1)))` for `x≥1`. Using `S−(x−1)`
        // cancels to 0 when `y=0`, so `acosh(1+ε)` collapses to 0 (breaks `cacos`).
        let y2 = f64_square_no_spurious_uf(ay);
        if ax < 1.0 && y2 == 0.0 && ay != 0.0 {
            // `y²` flushed: `Re(acosh(x+iy)) ≈ |y|/√(1−x²)` for `|x|<1` (so
            // `cacos` imag is that scale). Pure-imag `asinh(y)` is only the `x=0`
            // limit and under-scales near `|x|→1`.
            let scale = math::f64_sqrt((1.0 - ax) * (1.0 + ax));
            if scale == 0.0 {
                return math::f64_sqrt(ay);
            }
            let r = ay / scale;
            if r != 0.0 && r.is_finite() && !r.is_normal() {
                let _ = fp_underflow_f64(false);
            }
            return r;
        }
        if ax == 1.0 && y2 == 0.0 && ay != 0.0 {
            // `am1 = |y|/2` underflows for deep subnormals; `Re ≈ √|y|` stays normal
            // (`cacos(−1 + 0x1p-1074·i)` expects `≈0x1p-537` with no spurious UF).
            return math::f64_sqrt(ay);
        }
        let am1 = if ax < 1.0 {
            0.5 * (y2 / (r + (1.0 + ax)) + y2 / (s + (1.0 - ax)))
        } else {
            0.5 * (y2 / (r + (ax + 1.0)) + (s + (ax - 1.0)))
        };
        math::log1p(am1 + math::f64_sqrt(am1 * (a + 1.0)))
    } else if a > P2_500 {
        let ax_s = scalbn(ax, -512);
        let ay_s = scalbn(ay, -512);
        math::log(math::hypot(ax_s, ay_s)) + 513.0 * core::f64::consts::LN_2
    } else {
        math::log(a + math::f64_sqrt((a - 1.0) * (a + 1.0)))
    }
}

#[inline]
fn hull_asin_mag(ax: f64, ay: f64, r: f64, s: f64) -> f64 {
    let denom = r + s;
    // Subnormal `ay`: `2·ay/denom` can underflow to 0. Near the origin `b≈ay`,
    // but for `|x| ≳ 1` Hull needs `b ≈ ay/√(1+x²)` — never replace with bare `ay`.
    let b = if ay == 0.0 {
        0.0
    } else {
        let t = scalbn(ay, 1) / denom;
        if t != 0.0 {
            t
        } else if ax < f64::MIN_POSITIVE && denom >= 1.0 {
            ay
        } else {
            // Recover `ay/(denom/2)` when the doubled quotient flushed.
            ay / (0.5 * denom)
        }
    };
    if b <= 0.6417 {
        math::asin(b)
    } else {
        let x2 = f64_square_no_spurious_uf(ax);
        let one_minus_b = if ay >= 1.0 {
            if x2 == 0.0 {
                0.0
            } else {
                0.5 * x2 * ((r - s) + 2.0) / ((s + (ay - 1.0)) * (r + (ay + 1.0)))
            }
        } else {
            ((1.0 - ay) + s + x2 / (r + (1.0 + ay))) / denom
        };
        math::atan2(b, math::f64_sqrt(one_minus_b * (1.0 + b)))
    }
}

/// Complex inverse hyperbolic sine (`casinh`).
pub fn c64_asinh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if y.is_infinite() {
        // glibc: `±∞ + i·∞ → ±∞ + i·copysign(π/4, y)`; finite real → `π/2`.
        let im = if x.is_nan() {
            f64::NAN
        } else if x.is_infinite() {
            f64_copysign(core::f64::consts::FRAC_PI_4, y)
        } else {
            f64_copysign(core::f64::consts::FRAC_PI_2, y)
        };
        return C64::new(f64_copysign(f64::INFINITY, x), im);
    }
    if x.is_infinite() {
        return C64::new(
            x,
            if y.is_nan() {
                f64::NAN
            } else {
                f64_copysign(0.0, y)
            },
        );
    }
    if x.is_nan() || y.is_nan() {
        if x.is_nan() && y == 0.0 {
            return z;
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    if x == 0.0 && y == 0.0 {
        return z;
    }
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    let m = if ax >= ay { ax } else { ay };
    // Hull `asin` loses `r−s` cancellation once `|z|` is large; imag → `atan2(y,|x|)`.
    // Match `cacosh`'s `2^40` cutoff (also covers `0xf.8p+124` float-vector cases).
    const ASINH_HUGE: f64 = f64::from_bits((1023u64 + 40) << 52);
    if m >= ASINH_HUGE {
        let re = if m > P2_500 {
            math::log(math::hypot(scalbn(ax, -512), scalbn(ay, -512)))
                + 513.0 * core::f64::consts::LN_2
        } else {
            // `asinh(z) ≈ log(2|z|)` for large `|z|`.
            math::log(math::hypot(ax, ay)) + core::f64::consts::LN_2
        };
        return C64::new(f64_copysign(re, x), math::atan2(y, ax));
    }
    let r = math::hypot(ax, ay + 1.0);
    let s = math::hypot(ax, ay - 1.0);
    let a = 0.5 * (r + s);
    let re = hull_acosh_mag(ay, ax, r, s, a);
    let im = hull_asin_mag(ax, ay, r, s);
    let out = C64::new(f64_copysign(re, x), f64_copysign(im, y));
    // Tiny inputs: force UF when a part underflows (Hull may skip flagged ops).
    if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
        let _ = fp_underflow_f64(out.re.is_sign_negative());
    } else if out.im != 0.0 && out.im.is_finite() && !out.im.is_normal() {
        let _ = fp_underflow_f64(out.im.is_sign_negative());
    }
    out
}

/// Complex inverse hyperbolic cosine (`cacosh`).
pub fn c64_acosh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if y.is_infinite() {
        let im = if x.is_nan() {
            f64::NAN
        } else if x.is_infinite() {
            f64_copysign(
                if f64_is_neg(x) {
                    3.0 * core::f64::consts::FRAC_PI_4
                } else {
                    core::f64::consts::FRAC_PI_4
                },
                y,
            )
        } else {
            f64_copysign(core::f64::consts::FRAC_PI_2, y)
        };
        return C64::new(f64::INFINITY, im);
    }
    if x.is_infinite() {
        return C64::new(
            f64::INFINITY,
            if y.is_nan() {
                f64::NAN
            } else if f64_is_neg(x) {
                f64_copysign(core::f64::consts::PI, y)
            } else {
                f64_copysign(0.0, y)
            },
        );
    }
    if x.is_nan() || y.is_nan() {
        // glibc: `cacosh(±0 + NaN·i) → NaN + i·copysign(π/2, y)`; else NaN+i·NaN.
        if !x.is_nan() && x == 0.0 {
            return C64::new(f64::NAN, f64_copysign(core::f64::consts::FRAC_PI_2, y));
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    let m = if ax >= ay { ax } else { ay };
    // Scaled path from ~2^120: Hull/`hypot(ax±1,·)` loses the angle for
    // mid-huge args (glibc `cacos(0xf.fffffp+124 + i)` expects `≈1/x`).
    const ACOSH_HUGE: f64 = f64::from_bits((1023u64 + 40) << 52);
    if m >= ACOSH_HUGE {
        let re = math::log(math::hypot(scalbn(ax, -512), scalbn(ay, -512)))
            + 513.0 * core::f64::consts::LN_2;
        // Small-angle `y/x` only when `|y|≪|x|` (equal magnitudes need `π/4`).
        let small_angle = ay < ax * f64::from_bits((1023u64 - 10) << 52);
        let theta = if ax > 0.0 && small_angle {
            if x > 0.0 {
                y / x
            } else {
                // Do not form `y/x` when it would underflow (spurious UF).
                f64_copysign(core::f64::consts::PI, y)
            }
        } else {
            math::atan2(y, x)
        };
        return C64::new(re, theta);
    }
    let r = math::hypot(ax + 1.0, ay);
    let s = math::hypot(ax - 1.0, ay);
    let a = 0.5 * (r + s);
    let re = hull_acosh_mag(ax, ay, r, s, a);
    // `2·ax/(r+s)` underflows when `ax` is subnormal and `r+s=O(1)`.
    let denom = r + s;
    let ab = if ax == 0.0 || (ax < f64::MIN_POSITIVE && denom >= 0.5) {
        0.0
    } else {
        scalbn(ax, 1) / denom
    };
    let y2 = f64_square_no_spurious_uf(ay);
    // Clamp: rounding can push `2·ax/(r+s)` slightly above 1 when `y=0`.
    let ab = if ab > 1.0 { 1.0 } else { ab };
    // When `y²` flushes and `ax>1`, `cos_part ≈ |y|/√(x²−1)` (first order) so
    // `cacos` real is a subnormal rather than exact 0 for `x>1` (glibc).
    let cos_part = if ax >= 1.0 && y2 == 0.0 && ay != 0.0 && ab > 0.6417 {
        // Left of −1: θ≈±π; skip a subnormal `ay/√(x²−1)` (spurious UF).
        // At `x=1`: θ≈√|y| (= `cacos` real); for `x>1`: θ≈|y|/√(x²−1)`.
        if x < 0.0 {
            0.0
        } else if ax == 1.0 {
            math::f64_sqrt(ay)
        } else {
            let sp = math::f64_sqrt((ax - 1.0) * (ax + 1.0));
            if sp == 0.0 {
                0.0
            } else {
                ay / sp
            }
        }
    } else if ab <= 0.6417 {
        let u = (1.0 - ab) * (1.0 + ab);
        math::f64_sqrt(if u <= 0.0 { 0.0 } else { u })
    } else {
        let one_minus_ab = if ax >= 1.0 {
            if y2 == 0.0 {
                0.0
            } else {
                0.5 * y2 * ((r - s) + 2.0) / ((s + (ax - 1.0)) * (r + (ax + 1.0)))
            }
        } else {
            ((1.0 - ax) + s + y2 / (r + (1.0 + ax))) / denom
        };
        math::f64_sqrt(one_minus_ab * (1.0 + ab))
    };
    let theta = math::atan2(cos_part, f64_copysign(ab, x));
    // `cacosh(±1 + 0i)` real is `+0` even under FE_DOWNWARD (not `-0`).
    let re = if re == 0.0 { 0.0 } else { re };
    let out = C64::new(re, f64_copysign(theta, y));
    // Raise UF only when a result part underflows (not on intermediate `ay/sp`).
    if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
        let _ = fp_underflow_f64(out.re.is_sign_negative());
    } else if out.im != 0.0 && out.im.is_finite() && !out.im.is_normal() {
        let _ = fp_underflow_f64(out.im.is_sign_negative());
    }
    out
}

/// Complex inverse hyperbolic tangent (`catanh`).
pub fn c64_atanh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if x.is_infinite() {
        return C64::new(
            f64_copysign(0.0, x),
            if y.is_nan() {
                f64::NAN
            } else {
                f64_copysign(core::f64::consts::FRAC_PI_2, y)
            },
        );
    }
    if y.is_infinite() {
        return C64::new(
            f64_copysign(0.0, x),
            f64_copysign(core::f64::consts::FRAC_PI_2, y),
        );
    }
    // Pure-imaginary: `atanh(iy)=i·atan(y)` (also `±0+NaN·i → ±0+NaN·i`).
    if x == 0.0 {
        return C64::new(x, math::atan(y));
    }
    if x.is_nan() || y.is_nan() {
        // `NaN±0·i`: imag is also NaN (glibc `catanh`).
        if y == 0.0 {
            return C64::new(x, f64::NAN);
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    if ax == 1.0 && ay == 0.0 {
        let _ = fp_divbyzero_f64(f64_is_neg(x));
        return C64::new(f64_copysign(f64::INFINITY, x), y);
    }
    // Pure real `|x|>1`: continue onto the cut without a spurious `FE_DIVBYZERO`.
    if ay == 0.0 && ax > 1.0 {
        let re = if ax > P2_500 {
            1.0 / ax
        } else {
            0.5 * math::log1p(2.0 / (ax - 1.0))
        };
        return C64::new(
            f64_copysign(re, x),
            f64_copysign(core::f64::consts::FRAC_PI_2, y),
        );
    }
    if ax > P2_500 || ay > P2_500 {
        // `x/(x²+y²)`: divide by the large part first so LLVM cannot reassociate
        // into `(1+t²)·ax` (that product overflows and sets FE_OVERFLOW).
        let re = if ax >= ay {
            let t = ay / ax;
            let inv = core::hint::black_box(1.0) / core::hint::black_box(ax);
            f64_copysign(inv * (1.0 / (1.0 + t * t)), x)
        } else {
            let t = ax / ay;
            let inv = core::hint::black_box(1.0) / core::hint::black_box(ay);
            f64_copysign(inv * (t / (1.0 + t * t)), x)
        };
        let out = C64::new(re, f64_copysign(core::f64::consts::FRAC_PI_2, y));
        // Huge-|z| `1/|z|` subnormals must raise FE_UNDERFLOW (glibc).
        if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
            let _ = fp_underflow_f64(out.re.is_sign_negative());
        }
        return out;
    }
    // `d = (1−|x|)² + y²`; near the branch cuts `|x|≈1` this is tiny and
    // `4|x|/d` overflows — use log-space (never form the overflowing ratio).
    // When `y²` flushes at `|x|=1`, `Re = ¼log4 − ½log|y|`.
    let y2 = f64_square_no_spurious_uf(ay);
    let d = (1.0 - ax) * (1.0 - ax) + y2;
    // Tiny real, O(1) imag: evaluate `Re≈ax/d` in binary128 and build imag
    // without squaring `ax` in binary64 (glibc wants no FE_UNDERFLOW for
    // `catanh(±0x1p-1020 ± i)`).
    if ax > 0.0 && ax < f64::from_bits((1023u64 - 700) << 52) && d >= 0.5 {
        let re = mathl::div(Fp128::from_f64(ax), Fp128::from_f64(d)).to_f64();
        let one_m_x2_m_y2 = (1.0 - ay) * (1.0 + ay); // `ax²` negligible, skip it
        let im = 0.5 * math::atan2(2.0 * y, one_m_x2_m_y2);
        let out = C64::new(f64_copysign(re, x), im);
        // Tiny input real: result is subnormal or flushed 0 — raise UF except
        // when the binary64 result stays normal (`±0x1p-1020 ± i`).
        if !out.re.is_normal() {
            let _ = fp_underflow_f64(x.is_sign_negative());
        }
        return out;
    }
    let re = if ax == 1.0 && ay != 0.0 && (d == 0.0 || y2 == 0.0) {
        0.25 * math::log(4.0) - 0.5 * math::log(ay)
    } else if d == 0.0 {
        f64::INFINITY
    } else if ax > 0.0 && d <= (4.0 * ax) * f64::from_bits((1023u64 - 500) << 52) {
        // Would-be ratio ≥ 2^500: skip the overflowing division.
        0.25 * (math::log(4.0 * ax) - math::log(d))
    } else {
        0.25 * math::log1p((4.0 * ax) / d)
    };
    // `1−x²−y²`: square the smaller part with the no-UF helper so a tiny
    // `x²` cannot spuriously set FE_UNDERFLOW.
    let one_m_x2_m_y2 = if ax <= ay {
        (1.0 - ay) * (1.0 + ay) - f64_square_no_spurious_uf(ax)
    } else {
        (1.0 - ax) * (1.0 + ax) - y2
    };
    let im = 0.5 * math::atan2(2.0 * y, one_m_x2_m_y2);
    let out = C64::new(f64_copysign(re, x), im);
    if out.re != 0.0 && out.re.is_finite() && !out.re.is_normal() {
        let _ = fp_underflow_f64(out.re.is_sign_negative());
    }
    out
}

/// Complex arc sine (`casin`).
#[inline]
pub fn c64_asin(z: C64) -> C64 {
    let w = c64_asinh(C64::new(-z.im, z.re));
    C64::new(w.im, -w.re)
}

/// Complex arc cosine (`cacos`).
pub fn c64_acos(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if y.is_infinite() {
        let re = if x.is_nan() {
            f64::NAN
        } else if x.is_infinite() {
            if f64_is_neg(x) {
                3.0 * core::f64::consts::FRAC_PI_4
            } else {
                core::f64::consts::FRAC_PI_4
            }
        } else {
            core::f64::consts::FRAC_PI_2
        };
        return C64::new(re, -y);
    }
    if x.is_infinite() {
        if y.is_nan() {
            return C64::new(f64::NAN, f64::INFINITY);
        }
        return C64::new(
            if f64_is_neg(x) {
                core::f64::consts::PI
            } else {
                0.0
            },
            f64_copysign(f64::INFINITY, -y),
        );
    }
    if x.is_nan() || y.is_nan() {
        // Via `cacosh`: `cacos(±0 + NaN·i) → π/2 + i·NaN`.
        if !x.is_nan() && x == 0.0 {
            return C64::new(core::f64::consts::FRAC_PI_2, f64::NAN);
        }
        if y == 0.0 && x.is_nan() {
            return C64::new(f64::NAN, f64::NAN);
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    let w = c64_acosh(z);
    C64::new(f64_abs(w.im), f64_copysign(w.re, -y))
}

/// Complex arc tangent (`catan`).
#[inline]
pub fn c64_atan(z: C64) -> C64 {
    // `atan(x+±0i)=atan(x)±0i` (incl. NaN real); avoids atanh identity losing ±0.
    if z.im == 0.0 {
        return C64::new(math::atan(z.re), z.im);
    }
    let w = c64_atanh(C64::new(-z.im, z.re));
    C64::new(w.im, -w.re)
}

// ============================================================================
// 127-bit Fp128 complex math (long double _Complex on x86_64 and aarch64)
// ============================================================================

#[inline]
fn f128_is_zero(x: Fp128) -> bool {
    x.kind == Kind::Zero
}

#[inline]
fn f128_is_inf(x: Fp128) -> bool {
    x.kind == Kind::Inf
}

#[inline]
fn f128_is_nan(x: Fp128) -> bool {
    x.kind == Kind::Nan
}

#[inline]
fn f128_copysign(mag: Fp128, sgn: Fp128) -> Fp128 {
    Fp128 {
        neg: sgn.neg,
        ..mag
    }
}

fn c128_mul(z: C128, w: C128) -> C128 {
    let mut a = z.re;
    let mut b = z.im;
    let mut c = w.re;
    let mut d = w.im;
    let ac = mathl::mul(a, c);
    let bd = mathl::mul(b, d);
    let ad = mathl::mul(a, d);
    let bc = mathl::mul(b, c);
    let mut x = mathl::sub(ac, bd);
    let mut y = mathl::add(ad, bc);
    if f128_is_nan(x) && f128_is_nan(y) {
        let mut recalc = false;
        let one = Fp128::from_i64(1);
        let zero = Fp128::zero(false);
        if f128_is_inf(a) || f128_is_inf(b) {
            a = f128_copysign(if f128_is_inf(a) { one } else { zero }, a);
            b = f128_copysign(if f128_is_inf(b) { one } else { zero }, b);
            if f128_is_nan(c) {
                c = f128_copysign(zero, c);
            }
            if f128_is_nan(d) {
                d = f128_copysign(zero, d);
            }
            recalc = true;
        }
        if f128_is_inf(c) || f128_is_inf(d) {
            c = f128_copysign(if f128_is_inf(c) { one } else { zero }, c);
            d = f128_copysign(if f128_is_inf(d) { one } else { zero }, d);
            if f128_is_nan(a) {
                a = f128_copysign(zero, a);
            }
            if f128_is_nan(b) {
                b = f128_copysign(zero, b);
            }
            recalc = true;
        }
        if !recalc && (f128_is_inf(ac) || f128_is_inf(bd) || f128_is_inf(ad) || f128_is_inf(bc)) {
            if f128_is_nan(a) {
                a = f128_copysign(zero, a);
            }
            if f128_is_nan(b) {
                b = f128_copysign(zero, b);
            }
            if f128_is_nan(c) {
                c = f128_copysign(zero, c);
            }
            if f128_is_nan(d) {
                d = f128_copysign(zero, d);
            }
            recalc = true;
        }
        if recalc {
            let inf = Fp128::inf(false);
            x = mathl::mul(inf, mathl::sub(mathl::mul(a, c), mathl::mul(b, d)));
            y = mathl::mul(inf, mathl::add(mathl::mul(a, d), mathl::mul(b, c)));
        }
    }
    C128::new(x, y)
}

/// Complex absolute value (`cabsl`).
#[inline]
pub fn c128_abs(z: C128) -> Fp128 {
    mathl::hypot(z.re, z.im)
}

/// Complex argument (`cargl`).
#[inline]
pub fn c128_arg(z: C128) -> Fp128 {
    mathl::atan2(z.im, z.re)
}

/// Complex conjugate (`conjl`).
#[inline]
pub fn c128_conj(z: C128) -> C128 {
    C128::new(z.re, z.im.neg())
}

/// Complex projection onto the Riemann sphere (`cprojl`).
#[inline]
pub fn c128_proj(z: C128) -> C128 {
    if f128_is_inf(z.re) || f128_is_inf(z.im) {
        C128::new(Fp128::inf(false), Fp128::zero(z.im.neg))
    } else {
        z
    }
}

/// Complex exponential (`cexpl`).
pub fn c128_exp(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    if f128_is_zero(y) {
        return C128::new(mathl::exp(x), y);
    }
    if f128_is_inf(x) {
        if !x.neg {
            // `+∞ + ∞·i` is invalid; `+∞ + qNaN·i` is quiet (sNaN already raised on decode).
            if y.kind == Kind::Inf {
                let _ = fp_invalid_f64(1.0);
                return C128::new(Fp128::inf(false), Fp128::nan(false));
            }
            if y.kind == Kind::Nan {
                return C128::new(Fp128::inf(false), Fp128::nan(false));
            }
            let (s, c) = mathl::sincos(y);
            return C128::new(
                if f128_is_zero(c) {
                    Fp128::zero(false)
                } else {
                    Fp128::inf(c.neg)
                },
                if f128_is_zero(s) {
                    Fp128::zero(false)
                } else {
                    Fp128::inf(s.neg)
                },
            );
        }
        if !y.is_finite() {
            return C128::new(Fp128::zero(false), Fp128::zero(false));
        }
        let (s, c) = mathl::sincos(y);
        return C128::new(Fp128::zero(c.neg), Fp128::zero(s.neg));
    }
    if f128_is_nan(x) {
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    // Finite real + non-finite imag: ∞·i is invalid; qNaN·i is quiet.
    if y.kind == Kind::Inf {
        let _ = fp_invalid_f64(1.0);
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    if y.kind == Kind::Nan {
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let (s, c) = mathl::sincos(y);
    let out = if !x.neg && x.exp >= 13 {
        let h = mathl::exp(mathl::scalbn(x, -1));
        C128::new(
            mathl::mul(mathl::mul(h, c), h),
            mathl::mul(mathl::mul(h, s), h),
        )
    } else {
        let r = mathl::exp(x);
        C128::new(mathl::mul(r, c), mathl::mul(r, s))
    };
    c128_signal_underflow(out)
}

/// Complex natural logarithm (`clogl`).
pub fn c128_log(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    if f128_is_inf(x) || f128_is_inf(y) {
        return C128::new(Fp128::inf(false), mathl::atan2(y, x));
    }
    if f128_is_nan(x) || f128_is_nan(y) {
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    if f128_is_zero(x) && f128_is_zero(y) {
        let _ = fp_divbyzero_f64(true);
        return C128::new(Fp128::inf(true), mathl::atan2(y, x));
    }
    // Deep-subnormal inputs: scale so `hypot` does not raise spurious
    // `FE_UNDERFLOW`/`ERANGE` (glibc leaves errno unchanged; `log|z|` itself is
    // a large normal). `log|z| = log|z·2^ℓ| − ℓ·ln2`.
    let src_deep = (x.kind == Kind::Zero || (x.kind == Kind::Normal && x.exp < F128_MIN_NORMAL_EXP))
        && (y.kind == Kind::Zero || (y.kind == Kind::Normal && y.exp < F128_MIN_NORMAL_EXP));
    let (xs, ys, lift) = if src_deep {
        let xe = if x.kind == Kind::Zero {
            F128_MIN_NORMAL_EXP
        } else {
            x.exp
        };
        let ye = if y.kind == Kind::Zero {
            F128_MIN_NORMAL_EXP
        } else {
            y.exp
        };
        let peak = if xe > ye { xe } else { ye };
        let mut lift = (F128_MIN_NORMAL_EXP + 128) - peak;
        if lift < 0 {
            lift = 0;
        }
        (mathl::scalbn(x, lift), mathl::scalbn(y, lift), lift)
    } else {
        (x, y, 0)
    };
    // `log(hypot)` loses digits when `|z| ≈ 1`. Prefer `½·log1p(r²−1)` with a
    // double-length residual so `(a−1)(a+1)+b²` single-width bias cannot leave
    // a multi-ULP floor near the unit circle (glibc float64x-clog).
    let ax = xs.abs();
    let ay = ys.abs();
    let (a, b) = if mathl::cmp(ax, ay) != Some(core::cmp::Ordering::Less) {
        (ax, ay)
    } else {
        (ay, ax)
    };
    let r2m1 = mathl::sum_of_squares_m1(a, b);
    let mut re = if mathl::cmp(r2m1.abs(), Fp128::from_f64(0.5))
        != Some(core::cmp::Ordering::Greater)
    {
        mathl::scalbn(mathl::log1p(r2m1), -1)
    } else {
        mathl::log(mathl::hypot(xs, ys))
    };
    if lift != 0 {
        re = mathl::sub(re, mathl::mul(Fp128::from_i64(i64::from(lift)), mathl::log(Fp128::from_i64(2))));
    }
    C128::new(re, mathl::atan2(y, x))
}

/// Complex square root (`csqrtl`).
pub fn c128_sqrt(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    if f128_is_inf(y) {
        return C128::new(Fp128::inf(false), y);
    }
    if f128_is_inf(x) {
        if !x.neg {
            return C128::new(
                Fp128::inf(false),
                if f128_is_nan(y) {
                    Fp128::nan(false)
                } else {
                    Fp128::zero(y.neg)
                },
            );
        }
        return C128::new(
            if f128_is_nan(y) {
                Fp128::nan(false)
            } else {
                Fp128::zero(false)
            },
            Fp128::inf(y.neg),
        );
    }
    if f128_is_nan(x) || f128_is_nan(y) {
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    if f128_is_zero(x) && f128_is_zero(y) {
        return C128::new(Fp128::zero(false), y);
    }
    // Deep-subnormal inputs: scale up so `hypot` does not raise `FE_UNDERFLOW`
    // (glibc leaves errno unchanged for these), then scale the root back down.
    let src_deep = (x.kind == Kind::Zero || (x.kind == Kind::Normal && x.exp < F128_MIN_NORMAL_EXP))
        && (y.kind == Kind::Zero || (y.kind == Kind::Normal && y.exp < F128_MIN_NORMAL_EXP));
    let (xs, ys, down) = if src_deep {
        let xe = if x.kind == Kind::Zero {
            F128_MIN_NORMAL_EXP
        } else {
            x.exp
        };
        let ye = if y.kind == Kind::Zero {
            F128_MIN_NORMAL_EXP
        } else {
            y.exp
        };
        let peak = if xe > ye { xe } else { ye };
        // Even lift so the result scale is an integer power of two.
        let mut lift = (F128_MIN_NORMAL_EXP + 128) - peak;
        if lift < 0 {
            lift = 0;
        }
        if (lift & 1) != 0 {
            lift += 1;
        }
        (
            mathl::scalbn(x, lift),
            mathl::scalbn(y, lift),
            lift / 2,
        )
    } else {
        (x, y, 0)
    };
    let ax = xs.abs();
    let t = mathl::sqrt(mathl::scalbn(mathl::add(ax, mathl::hypot(xs, ys)), -1));
    let two_t = mathl::scalbn(t, 1);
    let out = if !xs.neg {
        C128::new(t, mathl::div(ys, two_t))
    } else {
        C128::new(mathl::div(ys.abs(), two_t), f128_copysign(t, ys))
    };
    let out = if down != 0 {
        C128::new(mathl::scalbn(out.re, -down), mathl::scalbn(out.im, -down))
    } else {
        out
    };
    if src_deep {
        out
    } else {
        c128_signal_underflow(out)
    }
}

/// Complex power `x^y` (`cpowl`).
#[inline]
pub fn c128_pow(x: C128, y: C128) -> C128 {
    c128_exp(c128_mul(y, c128_log(x)))
}

/// Complex hyperbolic sine (`csinhl`).
pub fn c128_sinh(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    if f128_is_inf(x) {
        if f128_is_zero(y) {
            return z;
        }
        if y.kind == Kind::Inf {
            let _ = fp_invalid_f64(1.0);
            return C128::new(x, Fp128::nan(false));
        }
        if y.kind == Kind::Nan {
            return C128::new(x, Fp128::nan(false));
        }
        let (s, c) = mathl::sincos(y);
        return C128::new(Fp128::inf(x.neg ^ c.neg), Fp128::inf(s.neg));
    }
    if f128_is_nan(x) {
        if f128_is_zero(y) {
            return C128::new(Fp128::nan(false), y);
        }
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    if y.kind == Kind::Inf {
        let _ = fp_invalid_f64(1.0);
        return C128::new(
            if f128_is_zero(x) {
                x
            } else {
                Fp128::nan(false)
            },
            Fp128::nan(false),
        );
    }
    if y.kind == Kind::Nan {
        return C128::new(
            if f128_is_zero(x) {
                x
            } else {
                Fp128::nan(false)
            },
            Fp128::nan(false),
        );
    }
    let (s, c) = mathl::sincos(y);
    c128_signal_underflow(C128::new(
        mathl::mul(mathl::sinh(x), c),
        mathl::mul(mathl::cosh(x), s),
    ))
}

/// Complex hyperbolic cosine (`ccoshl`).
pub fn c128_cosh(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    if f128_is_inf(x) {
        if f128_is_zero(y) {
            return C128::new(Fp128::inf(false), Fp128::zero(x.neg ^ y.neg));
        }
        if y.kind == Kind::Inf {
            let _ = fp_invalid_f64(1.0);
            return C128::new(Fp128::inf(false), Fp128::nan(false));
        }
        if y.kind == Kind::Nan {
            return C128::new(Fp128::inf(false), Fp128::nan(false));
        }
        let (s, c) = mathl::sincos(y);
        return C128::new(Fp128::inf(c.neg), Fp128::inf(x.neg ^ s.neg));
    }
    if f128_is_nan(x) {
        if f128_is_zero(y) {
            return C128::new(Fp128::nan(false), y);
        }
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    if y.kind == Kind::Inf {
        let _ = fp_invalid_f64(1.0);
        return C128::new(
            Fp128::nan(false),
            if f128_is_zero(x) {
                Fp128::zero(x.neg)
            } else {
                Fp128::nan(false)
            },
        );
    }
    if y.kind == Kind::Nan {
        return C128::new(
            Fp128::nan(false),
            if f128_is_zero(x) {
                Fp128::zero(x.neg)
            } else {
                Fp128::nan(false)
            },
        );
    }
    let (s, c) = mathl::sincos(y);
    c128_signal_underflow(C128::new(
        mathl::mul(mathl::cosh(x), c),
        mathl::mul(mathl::sinh(x), s),
    ))
}

/// Complex hyperbolic tangent (`ctanhl`).
pub fn c128_tanh(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    if f128_is_inf(x) {
        let im = if y.is_finite() {
            let s2 = mathl::sincos(mathl::scalbn(y, 1)).0;
            Fp128::zero(s2.neg)
        } else {
            Fp128::zero(y.neg)
        };
        return C128::new(f128_copysign(Fp128::from_i64(1), x), im);
    }
    if f128_is_nan(x) {
        if f128_is_zero(y) {
            return C128::new(Fp128::nan(false), y);
        }
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    if y.kind == Kind::Inf {
        // `ctanh(±0 + ∞i)` is invalid; real stays ±0 (also feeds `ctan(±∞ + ±0i)`).
        let _ = fp_invalid_f64(1.0);
        return C128::new(
            if f128_is_zero(x) {
                x
            } else {
                Fp128::nan(false)
            },
            Fp128::nan(false),
        );
    }
    if y.kind == Kind::Nan {
        return C128::new(
            if f128_is_zero(x) {
                x
            } else {
                Fp128::nan(false)
            },
            Fp128::nan(false),
        );
    }
    let ax = x.abs();
    if ax.kind == Kind::Normal && ax.exp >= 6 {
        let (s, c) = mathl::sincos(y);
        let e2 = mathl::exp(mathl::scalbn(ax, 1).neg());
        let im = mathl::mul(mathl::scalbn(e2, 2), mathl::mul(s, c));
        return c128_signal_underflow(C128::new(f128_copysign(Fp128::from_i64(1), x), im));
    }
    let sh = mathl::sinh(x);
    let ch = mathl::cosh(x);
    let (s, c) = mathl::sincos(y);
    let denom = mathl::add(mathl::mul(sh, sh), mathl::mul(c, c));
    c128_signal_underflow(C128::new(
        mathl::div(mathl::mul(sh, ch), denom),
        mathl::div(mathl::mul(s, c), denom),
    ))
}

/// Complex sine (`csinl`).
#[inline]
pub fn c128_sin(z: C128) -> C128 {
    let w = c128_sinh(C128::new(z.im.neg(), z.re));
    c128_signal_underflow(C128::new(w.im, w.re.neg()))
}

/// Complex cosine (`ccosl`).
#[inline]
pub fn c128_cos(z: C128) -> C128 {
    c128_signal_underflow(c128_cosh(C128::new(z.im.neg(), z.re)))
}

/// Complex tangent (`ctanl`).
#[inline]
pub fn c128_tan(z: C128) -> C128 {
    let w = c128_tanh(C128::new(z.im.neg(), z.re));
    c128_signal_underflow(C128::new(w.im, w.re.neg()))
}

fn hull128_acosh_mag(ax: Fp128, ay: Fp128, r: Fp128, s: Fp128, a: Fp128) -> Fp128 {
    let one = Fp128::from_i64(1);
    let half_three = Fp128::from_f64(1.5);
    if mathl::cmp(a, half_three) != Some(core::cmp::Ordering::Greater) {
        let ay2 = mathl::mul(ay, ay);
        // Hull stable `a−1`: never drop the `ay²` limbs. For `ax≥1`,
        // `a−1 = (ax−1) + ½(ay²/(r+ax+1) + ay²/(s+ax−1))` recovers the pure
        // real cut when `ay=0` and the complex perturbation otherwise
        // (critical for `cacos` just left of `−1` with tiny imag).
        let am1 = if mathl::cmp(ax, one) == Some(core::cmp::Ordering::Less) {
            let t1 = mathl::div(ay2, mathl::add(r, mathl::add(one, ax)));
            let t2 = mathl::div(ay2, mathl::add(s, mathl::sub(one, ax)));
            mathl::scalbn(mathl::add(t1, t2), -1)
        } else {
            let t1 = mathl::div(ay2, mathl::add(r, mathl::add(ax, one)));
            // Rationalize `s−(ax−1) = ay²/(s+ax−1)` so the difference never
            // cancels when `s ≈ ax−1`.
            let t2 = if f128_is_zero(ay) {
                Fp128::zero(false)
            } else {
                mathl::div(ay2, mathl::add(s, mathl::sub(ax, one)))
            };
            mathl::add(mathl::sub(ax, one), mathl::scalbn(mathl::add(t1, t2), -1))
        };
        let root = mathl::sqrt(mathl::mul(am1, mathl::add(a, one)));
        mathl::log1p(mathl::add(am1, root))
    } else {
        mathl::log(mathl::add(
            a,
            mathl::sqrt(mathl::mul(mathl::sub(a, one), mathl::add(a, one))),
        ))
    }
}

fn hull128_asin_mag(ax: Fp128, ay: Fp128, r: Fp128, s: Fp128) -> Fp128 {
    let one = Fp128::from_i64(1);
    let two = Fp128::from_i64(2);
    let rps = mathl::add(r, s);
    let b = mathl::div(mathl::scalbn(ay, 1), rps);
    if mathl::cmp(b, Fp128::from_f64(0.6417)) != Some(core::cmp::Ordering::Greater) {
        mathl::asin(b)
    } else {
        let one_minus_b = if mathl::cmp(ay, one) != Some(core::cmp::Ordering::Less) {
            if f128_is_zero(ax) {
                Fp128::zero(false)
            } else {
                let num = mathl::mul(mathl::mul(ax, ax), mathl::add(mathl::sub(r, s), two));
                let den = mathl::mul(
                    mathl::add(s, mathl::sub(ay, one)),
                    mathl::add(r, mathl::add(ay, one)),
                );
                mathl::scalbn(mathl::div(num, den), -1)
            }
        } else {
            let num = mathl::add(
                mathl::add(mathl::sub(one, ay), s),
                mathl::div(mathl::mul(ax, ax), mathl::add(r, mathl::add(one, ay))),
            );
            mathl::div(num, rps)
        };
        mathl::atan2(b, mathl::sqrt(mathl::mul(one_minus_b, mathl::add(one, b))))
    }
}

/// Complex inverse hyperbolic sine (`casinhl`).
pub fn c128_asinh(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    let pi_2 = mathl::atan2(Fp128::from_i64(1), Fp128::zero(false));
    if f128_is_inf(y) {
        // `asinh(NaN + ∞i) = ∞ + i·NaN`; `asinh(±∞ + ∞i)` imag is ±π/4.
        if f128_is_nan(x) {
            return C128::new(Fp128::inf(false), Fp128::nan(false));
        }
        let im = if f128_is_inf(x) {
            f128_copysign(mathl::scalbn(pi_2, -1), y)
        } else {
            f128_copysign(pi_2, y)
        };
        return C128::new(Fp128::inf(x.neg), im);
    }
    if f128_is_inf(x) {
        return C128::new(
            x,
            if f128_is_nan(y) {
                Fp128::nan(false)
            } else {
                Fp128::zero(y.neg)
            },
        );
    }
    if f128_is_nan(x) || f128_is_nan(y) {
        if f128_is_nan(x) && f128_is_zero(y) {
            return z;
        }
        if f128_is_zero(x) && f128_is_nan(y) {
            return C128::new(x, Fp128::nan(false));
        }
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let ax = x.abs();
    let ay = y.abs();
    // `|z| ≫ 1`: `asinh(z) ≈ Log(2z)`. Hull's `hypot(ax, ay±1)` loses the
    // `±1` (and may overflow) once both parts exceed ~2^60 — imag must stay
    // `atan2(ay, ax)` (π/4 when `|x|≈|y|`, float64x casinh mid/huge).
    let max_exp = if ax.exp > ay.exp { ax.exp } else { ay.exp };
    if max_exp >= 60 {
        let (mx, mn) = if mathl::cmp(ax, ay) != Some(core::cmp::Ordering::Less) {
            (ax, ay)
        } else {
            (ay, ax)
        };
        let ratio = mathl::div(mn, mx);
        let re = mathl::add(
            mathl::add(mathl::log(Fp128::from_i64(2)), mathl::log(mx)),
            mathl::scalbn(mathl::log1p(mathl::mul(ratio, ratio)), -1),
        );
        let im = mathl::atan2(ay, ax);
        return C128::new(f128_copysign(re, x), f128_copysign(im, y));
    }
    let one = Fp128::from_i64(1);
    let r = mathl::hypot(ax, mathl::add(ay, one));
    let s = mathl::hypot(ax, mathl::sub(ay, one));
    let a = mathl::scalbn(mathl::add(r, s), -1);
    let re = hull128_acosh_mag(ay, ax, r, s, a);
    let im = hull128_asin_mag(ax, ay, r, s);
    c128_signal_underflow(C128::new(f128_copysign(re, x), f128_copysign(im, y)))
}

/// Complex inverse hyperbolic cosine (`cacoshl`).
pub fn c128_acosh(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    let pi = mathl::atan2(Fp128::zero(false), Fp128::from_i64(-1));
    let pi_2 = mathl::scalbn(pi, -1);
    let pi_4 = mathl::scalbn(pi, -2);
    if f128_is_inf(y) {
        let im = if f128_is_nan(x) {
            Fp128::nan(false)
        } else if f128_is_inf(x) {
            f128_copysign(
                if x.neg {
                    mathl::mul(Fp128::from_i64(3), pi_4)
                } else {
                    pi_4
                },
                y,
            )
        } else {
            f128_copysign(pi_2, y)
        };
        return C128::new(Fp128::inf(false), im);
    }
    if f128_is_inf(x) {
        return C128::new(
            Fp128::inf(false),
            if f128_is_nan(y) {
                Fp128::nan(false)
            } else if x.neg {
                f128_copysign(pi, y)
            } else {
                Fp128::zero(y.neg)
            },
        );
    }
    if f128_is_nan(x) || f128_is_nan(y) {
        // `cacosh(±0 + NaN i)` keeps imag = ±π/2 (glibc / C99 Annex G).
        if f128_is_zero(x) && f128_is_nan(y) {
            return C128::new(Fp128::nan(false), f128_copysign(pi_2, y));
        }
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let ax = x.abs();
    let ay = y.abs();
    let one = Fp128::from_i64(1);
    let two = Fp128::from_i64(2);
    let r = mathl::hypot(mathl::add(ax, one), ay);
    let s = mathl::hypot(mathl::sub(ax, one), ay);
    let rps = mathl::add(r, s);
    let a = mathl::scalbn(rps, -1);
    let re = hull128_acosh_mag(ax, ay, r, s, a);
    let ab = mathl::div(mathl::scalbn(ax, 1), rps);
    // When `ax` eats `±1`, `r≈s≈hypot(ax,ay)` and Hull cannot recover; `arg` is
    // the right leading asymptotic. Below that, never form `r−s` in floating
    // point — use `r−s = 4·ax/(r+s)` (from `r²−s² = 4·ax`) so `cacos(2^50±i)`
    // stays inside 9 ulp.
    let ax_eats_one = mathl::cmp(mathl::add(ax, one), ax) == Some(core::cmp::Ordering::Equal);
    let theta = if ax_eats_one {
        mathl::atan2(ay, f128_copysign(ax, x)).abs()
    } else {
        let cos_part =
            if mathl::cmp(ab, Fp128::from_f64(0.6417)) != Some(core::cmp::Ordering::Greater) {
                mathl::sqrt(mathl::mul(mathl::sub(one, ab), mathl::add(one, ab)))
            } else {
                let one_minus_ab = if mathl::cmp(ax, one) != Some(core::cmp::Ordering::Less) {
                    if f128_is_zero(ay) {
                        Fp128::zero(false)
                    } else {
                        let r_minus_s = mathl::div(mathl::scalbn(ax, 2), rps);
                        let num = mathl::mul(mathl::mul(ay, ay), mathl::add(r_minus_s, two));
                        let den = mathl::mul(
                            mathl::add(s, mathl::sub(ax, one)),
                            mathl::add(r, mathl::add(ax, one)),
                        );
                        mathl::scalbn(mathl::div(num, den), -1)
                    }
                } else {
                    let num = mathl::add(
                        mathl::add(mathl::sub(one, ax), s),
                        mathl::div(mathl::mul(ay, ay), mathl::add(r, mathl::add(one, ax))),
                    );
                    mathl::div(num, rps)
                };
                mathl::sqrt(mathl::mul(one_minus_ab, mathl::add(one, ab)))
            };
        mathl::atan2(cos_part, f128_copysign(ab, x))
    };
    c128_signal_underflow(C128::new(re, f128_copysign(theta, y)))
}

/// Complex inverse hyperbolic tangent (`catanhl`).
pub fn c128_atanh(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    let pi_2 = mathl::atan2(Fp128::from_i64(1), Fp128::zero(false));
    if f128_is_inf(x) {
        return C128::new(
            Fp128::zero(x.neg),
            if f128_is_nan(y) {
                Fp128::nan(false)
            } else {
                f128_copysign(pi_2, y)
            },
        );
    }
    if f128_is_inf(y) {
        return C128::new(Fp128::zero(x.neg), f128_copysign(pi_2, y));
    }
    if f128_is_nan(x) || f128_is_nan(y) {
        // `catanh(±0 + NaN i)` keeps real ±0; `catanh(NaN + ±0 i)` is NaN+NaN
        // (so `catan(±0 + NaN i)` does not leak a spurious zero real).
        if f128_is_zero(x) && f128_is_nan(y) {
            return C128::new(x, Fp128::nan(false));
        }
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let ax = x.abs();
    let ay = y.abs();
    let one = Fp128::from_i64(1);
    if mathl::cmp(ax, one) == Some(core::cmp::Ordering::Equal) && f128_is_zero(ay) {
        let _ = fp_divbyzero_f64(x.neg);
        return C128::new(Fp128::inf(x.neg), y);
    }
    let omax = mathl::sub(one, ax);
    let d = mathl::add(mathl::mul(omax, omax), mathl::mul(ay, ay));
    let re = mathl::scalbn(mathl::log1p(mathl::div(mathl::scalbn(ax, 2), d)), -2);
    let im = mathl::scalbn(
        mathl::atan2(
            mathl::scalbn(y, 1),
            mathl::sub(mathl::mul(omax, mathl::add(one, ax)), mathl::mul(ay, ay)),
        ),
        -1,
    );
    C128::new(f128_copysign(re, x), im)
}

/// Complex arc sine (`casinl`).
#[inline]
pub fn c128_asin(z: C128) -> C128 {
    // `casin(±∞ + NaN i) = NaN + i·(±∞)` (sign of imag follows the infinite real).
    if f128_is_inf(z.re) && f128_is_nan(z.im) {
        return C128::new(Fp128::nan(false), Fp128::inf(z.re.neg));
    }
    let w = c128_asinh(C128::new(z.im.neg(), z.re));
    C128::new(w.im, w.re.neg())
}

/// Complex arc cosine (`cacosl`).
pub fn c128_acos(z: C128) -> C128 {
    let x = z.re;
    let y = z.im;
    let pi = mathl::atan2(Fp128::zero(false), Fp128::from_i64(-1));
    let pi_2 = mathl::scalbn(pi, -1);
    let pi_4 = mathl::scalbn(pi, -2);
    if f128_is_inf(y) {
        let re = if f128_is_nan(x) {
            Fp128::nan(false)
        } else if f128_is_inf(x) {
            if x.neg {
                mathl::mul(Fp128::from_i64(3), pi_4)
            } else {
                pi_4
            }
        } else {
            pi_2
        };
        return C128::new(re, y.neg());
    }
    if f128_is_inf(x) {
        if f128_is_nan(y) {
            return C128::new(Fp128::nan(false), Fp128::inf(false));
        }
        return C128::new(
            if x.neg { pi } else { Fp128::zero(false) },
            Fp128::inf(!y.neg),
        );
    }
    // C99/glibc: `cacos(±0 + i·qNaN)` keeps a finite real part `π/2`.
    if f128_is_nan(y) && f128_is_zero(x) {
        return C128::new(pi_2, Fp128::nan(false));
    }
    if f128_is_nan(x) || f128_is_nan(y) {
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let w = c128_acosh(z);
    // Tiny imag inputs can yield a subnormal real part; glibc libm-test expects
    // `FE_UNDERFLOW` even when Hull skipped a flagged multiply.
    c128_signal_underflow(C128::new(w.im.abs(), f128_copysign(w.re, y.neg())))
}

/// Complex arc tangent (`catanl`).
#[inline]
pub fn c128_atan(z: C128) -> C128 {
    let w = c128_atanh(C128::new(z.im.neg(), z.re));
    C128::new(w.im, w.re.neg())
}

/// Packs `(re, im)` into `f64` bits for `x86_64` SysV `float _Complex` ABI.
#[inline]
pub fn c32_to_x86_f64_bits(re: f32, im: f32) -> f64 {
    let bits = u64::from(re.to_bits()) | (u64::from(im.to_bits()) << 32);
    f64::from_bits(bits)
}

/// Unpacks `f64` bits from `x86_64` SysV `float _Complex` ABI into `(re, im)`.
#[inline]
pub fn c32_from_x86_f64_bits(packed: f64) -> (f32, f32) {
    let bits = packed.to_bits();
    (
        f32::from_bits(bits as u32),
        f32::from_bits((bits >> 32) as u32),
    )
}

/// Helper rounding mode passthrough for compiler-unused-check silence if needed.
#[inline]
pub const fn round_dummy_nearest(x: f64) -> f64 {
    f64_rint_mode(x, RoundMode::ToNearest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complex_identities_hold() {
        let z = C64::new(3.0, 4.0);
        assert!((c64_abs(z) - 5.0).abs() < 1e-15);
        let s = c64_sqrt(C64::new(0.0, 2.0));
        assert!((s.re - 1.0).abs() < 1e-15 && (s.im - 1.0).abs() < 1e-15);
        let e = c64_exp(C64::new(0.0, core::f64::consts::PI));
        assert!((e.re + 1.0).abs() < 1e-15 && e.im.abs() < 1e-15);
        let l = c64_log(e);
        assert!(l.re.abs() < 1e-15 && (l.im - core::f64::consts::PI).abs() < 1e-15);
        let p = c64_pow(C64::new(0.0, 1.0), C64::new(2.0, 0.0));
        assert!((p.re + 1.0).abs() < 1e-15 && p.im.abs() < 1e-14);
    }

    #[test]
    fn complex_branch_cuts_and_infinities() {
        let pr = c64_proj(C64::new(2.0, f64::NEG_INFINITY));
        assert!(pr.re == f64::INFINITY && pr.im == 0.0 && pr.im.is_sign_negative());
        let ac = c64_acos(C64::new(-1.0, 0.0));
        assert!(
            (ac.re - core::f64::consts::PI).abs() < 1e-15
                && ac.im == 0.0
                && ac.im.is_sign_negative()
        );
        let ash = c64_asinh(C64::new(0.0, 1.0));
        assert!(ash.re.abs() < 1e-15 && (ash.im - core::f64::consts::FRAC_PI_2).abs() < 1e-15);
    }

    #[test]
    fn c128_qnan_specials_stay_nan_without_domain_error() {
        let qnan = Fp128::nan(false);
        let z = C128::new(qnan, Fp128::zero(false));
        let s = c128_sin(z);
        assert_eq!(s.re.kind, Kind::Nan);
        let e = c128_exp(C128::new(Fp128::inf(false), qnan));
        assert_eq!(e.re.kind, Kind::Inf);
        assert!(!e.re.neg);
        assert_eq!(e.im.kind, Kind::Nan);
        let sh = c128_sinh(C128::new(Fp128::zero(false), qnan));
        assert_eq!(sh.re.kind, Kind::Zero);
        assert_eq!(sh.im.kind, Kind::Nan);
    }

    #[test]
    fn c128_log_near_minus_one_is_accurate() {
        // x = -1 - 2^-40, y = 2^-40 → |z|²-1 computed without catastrophic cancel.
        let eps = Fp128::from_parts(false, -40, 1u128 << 126);
        let x = mathl::sub(Fp128::from_i64(-1), eps);
        let z = C128::new(x, eps);
        let lg = c128_log(z);
        assert_eq!(lg.re.kind, Kind::Normal);
        // log|z| should be small (near 0), not O(1).
        assert!(lg.re.exp < 0, "clog real part exp={}", lg.re.exp);
    }

    #[test]
    fn c128_acos_left_of_minus_one_picks_up_tiny_imag() {
        // z = -(1 + 2^-112) + i·2^-113: imag(cacos) must exceed the pure-real
        // acosh(|x|) once the Hull `ay²` limbs are kept (glibc float64x-cacos).
        let ax = mathl::add(
            Fp128::from_i64(1),
            Fp128::from_parts(false, -112, 1u128 << 126),
        );
        let ay = Fp128::from_parts(false, -113, 1u128 << 126);
        let z = C128::new(ax.neg(), ay);
        let w = c128_acos(z);
        let pure = mathl::acosh(ax);
        assert_eq!(w.im.kind, Kind::Normal);
        assert!(
            mathl::cmp(w.im.abs(), pure) == Some(core::cmp::Ordering::Greater),
            "imag {:?} should exceed pure-real acosh {:?}",
            w.im.abs(),
            pure
        );
    }
}
