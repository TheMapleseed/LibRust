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
    let s = math::sin(y);
    let c = math::cos(y);
    if x > 709.0 && x < 1420.0 {
        let h = math::exp(0.5 * x);
        C64::new((h * c) * h, (h * s) * h)
    } else {
        let r = math::exp(x);
        C64::new(r * c, r * s)
    }
}

/// Complex natural logarithm (`clog`).
pub fn c64_log(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if x.is_infinite() || y.is_infinite() {
        return C64::new(f64::INFINITY, math::atan2(y, x));
    }
    if x.is_nan() || y.is_nan() {
        return C64::new(f64::NAN, f64::NAN);
    }
    if x == 0.0 && y == 0.0 {
        let _ = fp_divbyzero_f64(true);
        return C64::new(f64::NEG_INFINITY, math::atan2(y, x));
    }
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    let m = if ax >= ay { ax } else { ay };
    // Near `|z|≈1`, prefer `½·log1p(x²+y²−1)` to keep digits (matches `c128_log`).
    let re = if (0.5..=1.5).contains(&ax) && ay <= 0.5 {
        let r2m1 = (x - 1.0) * (x + 1.0) + y * y;
        0.5 * math::log1p(r2m1)
    } else if m > P2_500 {
        math::log(math::hypot(scalbn(x, -512), scalbn(y, -512))) + 512.0 * core::f64::consts::LN_2
    } else if m < P2_M500 {
        math::log(math::hypot(scalbn(x, 512), scalbn(y, 512))) - 512.0 * core::f64::consts::LN_2
    } else {
        math::log(math::hypot(x, y))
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
    if shift != 0 {
        C64::new(scalbn(u, shift), scalbn(v, shift))
    } else {
        C64::new(u, v)
    }
}

/// Complex power `x^y` (`cpow`).
#[inline]
pub fn c64_pow(x: C64, y: C64) -> C64 {
    c64_exp(c64_mul(y, c64_log(x)))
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
        let s = math::sin(y);
        let c = math::cos(y);
        return C64::new(
            f64_copysign(f64::INFINITY, x * c),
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
    let ax = f64_abs(x);
    if ax > 709.0 && ax < 1420.0 {
        let h = 0.5 * math::exp(0.5 * ax);
        let s = math::sin(y);
        let c = math::cos(y);
        let sh = f64_copysign(h, x);
        C64::new((sh * c) * (2.0 * h), (h * s) * (2.0 * h))
    } else {
        C64::new(math::sinh(x) * math::cos(y), math::cosh(x) * math::sin(y))
    }
}

/// Complex hyperbolic cosine (`ccosh`).
pub fn c64_cosh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if x.is_infinite() {
        if y == 0.0 {
            return C64::new(f64::INFINITY, f64_copysign(0.0, x * y));
        }
        if y.is_infinite() {
            let _ = fp_invalid_f64(y);
            return C64::new(f64::INFINITY, f64::NAN);
        }
        if y.is_nan() {
            return C64::new(f64::INFINITY, f64::NAN);
        }
        let s = math::sin(y);
        let c = math::cos(y);
        return C64::new(
            f64_copysign(f64::INFINITY, c),
            f64_copysign(f64::INFINITY, x * s),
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
    let ax = f64_abs(x);
    if ax > 709.0 && ax < 1420.0 {
        let h = 0.5 * math::exp(0.5 * ax);
        let s = math::sin(y);
        let c = math::cos(y);
        let sh = f64_copysign(h, x);
        C64::new((h * c) * (2.0 * h), (sh * s) * (2.0 * h))
    } else {
        C64::new(math::cosh(x) * math::cos(y), math::sinh(x) * math::sin(y))
    }
}

/// Complex hyperbolic tangent (`ctanh`).
pub fn c64_tanh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if x.is_infinite() {
        let im = if y.is_finite() {
            f64_copysign(0.0, math::sin(2.0 * y))
        } else {
            f64_copysign(0.0, y)
        };
        return C64::new(f64_copysign(1.0, x), im);
    }
    if x.is_nan() {
        if y == 0.0 {
            return C64::new(f64::NAN, y);
        }
        return C64::new(f64::NAN, f64::NAN);
    }
    if y.is_infinite() {
        let _ = fp_invalid_f64(y);
        return C64::new(f64::NAN, f64::NAN);
    }
    if y.is_nan() {
        return C64::new(f64::NAN, f64::NAN);
    }
    let ax = f64_abs(x);
    if ax > 22.0 {
        let s = math::sin(y);
        let c = math::cos(y);
        let exp2 = math::exp(-2.0 * ax);
        return C64::new(f64_copysign(1.0, x), 4.0 * exp2 * s * c);
    }
    let sh = math::sinh(x);
    let ch = math::cosh(x);
    let s = math::sin(y);
    let c = math::cos(y);
    let denom = sh * sh + c * c;
    C64::new((sh * ch) / denom, (s * c) / denom)
}

/// Complex sine (`csin`).
#[inline]
pub fn c64_sin(z: C64) -> C64 {
    let w = c64_sinh(C64::new(-z.im, z.re));
    C64::new(w.im, -w.re)
}

/// Complex cosine (`ccos`).
#[inline]
pub fn c64_cos(z: C64) -> C64 {
    c64_cosh(C64::new(-z.im, z.re))
}

/// Complex tangent (`ctan`).
#[inline]
pub fn c64_tan(z: C64) -> C64 {
    let w = c64_tanh(C64::new(-z.im, z.re));
    C64::new(w.im, -w.re)
}

#[inline]
fn hull_acosh_mag(ax: f64, ay: f64, r: f64, s: f64, a: f64) -> f64 {
    if a <= 1.5 {
        let am1 = if ax < 1.0 {
            0.5 * (ay * ay / (r + (1.0 + ax)) + ay * ay / (s + (1.0 - ax)))
        } else {
            0.5 * (ay * ay / (r + (ax + 1.0)) + (s - (ax - 1.0)))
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
    let b = (2.0 * ay) / (r + s);
    if b <= 0.6417 {
        math::asin(b)
    } else {
        let one_minus_b = if ay >= 1.0 {
            if ax == 0.0 {
                0.0
            } else {
                0.5 * ax * ax * ((r - s) + 2.0) / ((s + (ay - 1.0)) * (r + (ay + 1.0)))
            }
        } else {
            ((1.0 - ay) + s + (ax * ax) / (r + (1.0 + ay))) / (r + s)
        };
        math::atan2(b, math::f64_sqrt(one_minus_b * (1.0 + b)))
    }
}

/// Complex inverse hyperbolic sine (`casinh`).
pub fn c64_asinh(z: C64) -> C64 {
    let x = z.re;
    let y = z.im;
    if y.is_infinite() {
        return C64::new(
            if x.is_nan() {
                f64::NAN
            } else {
                f64_copysign(f64::INFINITY, x)
            },
            f64_copysign(core::f64::consts::FRAC_PI_2, y),
        );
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
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    let m = if ax >= ay { ax } else { ay };
    if m > P2_500 {
        let re = math::log(math::hypot(scalbn(ax, -512), scalbn(ay, -512)))
            + 513.0 * core::f64::consts::LN_2;
        return C64::new(f64_copysign(re, x), math::atan2(y, ax));
    }
    let r = math::hypot(ax, ay + 1.0);
    let s = math::hypot(ax, ay - 1.0);
    let a = 0.5 * (r + s);
    let re = hull_acosh_mag(ay, ax, r, s, a);
    let im = hull_asin_mag(ax, ay, r, s);
    C64::new(f64_copysign(re, x), f64_copysign(im, y))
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
        return C64::new(f64::NAN, f64::NAN);
    }
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    let m = if ax >= ay { ax } else { ay };
    if m > P2_500 {
        let re = math::log(math::hypot(scalbn(ax, -512), scalbn(ay, -512)))
            + 513.0 * core::f64::consts::LN_2;
        return C64::new(re, math::atan2(y, x));
    }
    let r = math::hypot(ax + 1.0, ay);
    let s = math::hypot(ax - 1.0, ay);
    let a = 0.5 * (r + s);
    let re = hull_acosh_mag(ax, ay, r, s, a);
    let ab = (2.0 * ax) / (r + s);
    let cos_part = if ab <= 0.6417 {
        math::f64_sqrt((1.0 - ab) * (1.0 + ab))
    } else {
        let one_minus_ab = if ax >= 1.0 {
            if ay == 0.0 {
                0.0
            } else {
                0.5 * ay * ay * ((r - s) + 2.0) / ((s + (ax - 1.0)) * (r + (ax + 1.0)))
            }
        } else {
            ((1.0 - ax) + s + (ay * ay) / (r + (1.0 + ax))) / (r + s)
        };
        math::f64_sqrt(one_minus_ab * (1.0 + ab))
    };
    let theta = math::atan2(cos_part, f64_copysign(ab, x));
    C64::new(re, f64_copysign(theta, y))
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
    if x.is_nan() || y.is_nan() {
        return C64::new(f64::NAN, f64::NAN);
    }
    let ax = f64_abs(x);
    let ay = f64_abs(y);
    if ax == 1.0 && ay == 0.0 {
        let _ = fp_divbyzero_f64(f64_is_neg(x));
        return C64::new(f64_copysign(f64::INFINITY, x), y);
    }
    if ax > P2_500 || ay > P2_500 {
        let sx = scalbn(x, -512);
        let sy = scalbn(y, -512);
        let d = sx * sx + sy * sy;
        return C64::new(
            scalbn(sx / d, -512),
            f64_copysign(core::f64::consts::FRAC_PI_2, y),
        );
    }
    let d = (1.0 - ax) * (1.0 - ax) + ay * ay;
    let re = 0.25 * math::log1p((4.0 * ax) / d);
    let im = 0.5 * math::atan2(2.0 * y, (1.0 - ax) * (1.0 + ax) - ay * ay);
    C64::new(f64_copysign(re, x), im)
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
    // `log(hypot)` loses digits when `|z| ≈ 1` (e.g. `x ≈ -1` with tiny `y`).
    // Prefer `½·log1p(x²+y²−1)` with an exact `(x−1)(x+1)+y²` residual.
    let ax = x.abs();
    let ay = y.abs();
    let one = Fp128::from_i64(1);
    let re = if mathl::cmp(ax, Fp128::from_f64(0.5)) == Some(core::cmp::Ordering::Greater)
        && mathl::cmp(ax, Fp128::from_f64(1.5)) != Some(core::cmp::Ordering::Greater)
        && mathl::cmp(ay, Fp128::from_f64(0.5)) != Some(core::cmp::Ordering::Greater)
    {
        let r2m1 = mathl::add(mathl::mul(mathl::sub(x, one), mathl::add(x, one)), mathl::mul(y, y));
        mathl::scalbn(mathl::log1p(r2m1), -1)
    } else {
        mathl::log(mathl::hypot(x, y))
    };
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
    let ax = x.abs();
    let t = mathl::sqrt(mathl::scalbn(mathl::add(ax, mathl::hypot(x, y)), -1));
    let two_t = mathl::scalbn(t, 1);
    let out = if !x.neg {
        C128::new(t, mathl::div(y, two_t))
    } else {
        C128::new(mathl::div(y.abs(), two_t), f128_copysign(t, y))
    };
    c128_signal_underflow(out)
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
        let _ = fp_invalid_f64(1.0);
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    if y.kind == Kind::Nan {
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let ax = x.abs();
    if ax.kind == Kind::Normal && ax.exp >= 6 {
        let (s, c) = mathl::sincos(y);
        let e2 = mathl::exp(mathl::scalbn(ax, 1).neg());
        let im = mathl::mul(mathl::scalbn(e2, 2), mathl::mul(s, c));
        return C128::new(f128_copysign(Fp128::from_i64(1), x), im);
    }
    let sh = mathl::sinh(x);
    let ch = mathl::cosh(x);
    let (s, c) = mathl::sincos(y);
    let denom = mathl::add(mathl::mul(sh, sh), mathl::mul(c, c));
    C128::new(
        mathl::div(mathl::mul(sh, ch), denom),
        mathl::div(mathl::mul(s, c), denom),
    )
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
        let am1 = if mathl::cmp(ax, one) == Some(core::cmp::Ordering::Less) {
            let t1 = mathl::div(ay2, mathl::add(r, mathl::add(one, ax)));
            let t2 = mathl::div(ay2, mathl::add(s, mathl::sub(one, ax)));
            mathl::scalbn(mathl::add(t1, t2), -1)
        } else {
            let t1 = mathl::div(ay2, mathl::add(r, mathl::add(ax, one)));
            let t2 = mathl::sub(s, mathl::sub(ax, one));
            mathl::scalbn(mathl::add(t1, t2), -1)
        };
        mathl::log1p(mathl::add(
            am1,
            mathl::sqrt(mathl::mul(am1, mathl::add(a, one))),
        ))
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
        return C128::new(
            if f128_is_nan(x) {
                Fp128::nan(false)
            } else {
                Fp128::inf(x.neg)
            },
            f128_copysign(pi_2, y),
        );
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
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let ax = x.abs();
    let ay = y.abs();
    let one = Fp128::from_i64(1);
    let r = mathl::hypot(ax, mathl::add(ay, one));
    let s = mathl::hypot(ax, mathl::sub(ay, one));
    let a = mathl::scalbn(mathl::add(r, s), -1);
    let re = hull128_acosh_mag(ay, ax, r, s, a);
    let im = hull128_asin_mag(ax, ay, r, s);
    C128::new(f128_copysign(re, x), f128_copysign(im, y))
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
    let cos_part = if mathl::cmp(ab, Fp128::from_f64(0.6417)) != Some(core::cmp::Ordering::Greater)
    {
        mathl::sqrt(mathl::mul(mathl::sub(one, ab), mathl::add(one, ab)))
    } else {
        let one_minus_ab = if mathl::cmp(ax, one) != Some(core::cmp::Ordering::Less) {
            if f128_is_zero(ay) {
                Fp128::zero(false)
            } else {
                let num = mathl::mul(mathl::mul(ay, ay), mathl::add(mathl::sub(r, s), two));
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
    let theta = mathl::atan2(cos_part, f128_copysign(ab, x));
    C128::new(re, f128_copysign(theta, y))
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
    if f128_is_nan(x) || f128_is_nan(y) {
        return C128::new(Fp128::nan(false), Fp128::nan(false));
    }
    let w = c128_acosh(z);
    C128::new(w.im.abs(), f128_copysign(w.re, y.neg()))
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
}
