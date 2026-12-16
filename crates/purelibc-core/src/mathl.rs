//! Pure-Rust (`#![forbid(unsafe_code)]`) 127-bit quad/extended-precision math engine
//! backing `long double` (`<math.h>`) and high-accuracy special functions (`<math.h>`).

use core::ffi::c_int;

use crate::ldbl::{LongDouble, pack_ldbl_mode};
use crate::math::{
    RoundMode, fp_divbyzero_f64, fp_invalid_f64, fp_overflow_f64, fp_underflow_f64,
    raise_inexact_f64,
};

/// Domain error: quiet NaN, `FE_INVALID`, and `errno = EDOM`.
///
/// glibc's contract for `acos`/`asin`/`atanh` outside `[-1, 1]`, `acosh` below 1,
/// logarithms of a negative, `sqrt` of a negative, `pow` of a finite negative to a
/// non-integer, `sin`/`cos`/`tan` of infinity, invalid `fmod`/`remainder`/`remquo`,
/// `ilogb` of zero, infinity, or NaN, and `tgamma` at a non-positive integer or −∞.
///
/// A signaling NaN is not a domain error. [`Fp128::signal_snan_f128`] raises
/// `FE_INVALID` and leaves `errno` unchanged.
#[cold]
#[inline(never)]
pub fn domain_error() -> Fp128 {
    // Store `errno` before raising: an unmasked trap must observe `EDOM`.
    crate::errno::set_errno(crate::errno::EDOM);
    let _ = fp_invalid_f64(1.0);
    Fp128::nan(false)
}

/// Pole: signed infinity, `FE_DIVBYZERO`, and `errno = ERANGE`.
///
/// Covers `log(±0)`, `log1p(-1)`, `atanh(±1)`, `pow(±0, negative)`, `lgamma` poles,
/// `tgamma(±0)`, `logb(±0)`, and `tanpi` at half-integers.
#[cold]
#[inline(never)]
pub fn pole_error(neg: bool) -> Fp128 {
    crate::errno::set_errno(crate::errno::ERANGE);
    let _ = fp_divbyzero_f64(neg);
    Fp128::inf(neg)
}

/// Overflow: `FE_OVERFLOW` | `FE_INEXACT` and `errno = ERANGE`.
#[cold]
#[inline(never)]
pub fn overflow_error(neg: bool) {
    crate::errno::set_errno(crate::errno::ERANGE);
    let _ = fp_overflow_f64(neg);
}

/// Serializes tests that read process-global `errno`, and pins
/// [`crate::errno::bind_errno_tid`] to the main slot for the critical section.
#[cfg(test)]
pub(crate) fn lock_errno() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    crate::errno::bind_errno_tid(0);
    crate::errno::set_errno_for(0, 0);
    guard
}

/// Classification of an [`Fp128`] number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Positive or negative zero.
    Zero,
    /// Finite normalized number (`mant` has MSB at bit 126).
    Normal,
    /// Positive or negative infinity.
    Inf,
    /// Quiet/signaling NaN.
    Nan,
}

/// Internal normalized 127-bit significand floating-point number (`14` guard bits over IEEE binary128).
///
/// For `Kind::Normal`, value is `(-1)^neg * mant * 2^(exp - 126)` with `2^126 <= mant < 2^127`.
#[derive(Clone, Copy, Debug)]
pub struct Fp128 {
    /// Sign bit (`true` if negative).
    pub neg: bool,
    /// Value category.
    pub kind: Kind,
    /// Binary exponent (`floor(log2(|x|))`).
    pub exp: i32,
    /// Normalized 127-bit significand with MSB at bit 126.
    pub mant: u128,
}

impl Fp128 {
    /// Signed zero.
    #[inline]
    pub const fn zero(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Zero,
            exp: 0,
            mant: 0,
        }
    }

    /// Signed infinity.
    #[inline]
    pub const fn inf(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Inf,
            exp: 0,
            mant: 0,
        }
    }

    /// Quiet NaN.
    #[inline]
    pub const fn nan(neg: bool) -> Self {
        Self {
            neg,
            kind: Kind::Nan,
            exp: 0,
            mant: 0,
        }
    }

    /// Constructs normalized finite value from `(neg, exp, mant)` with MSB at bit 126.
    #[inline]
    pub const fn from_parts(neg: bool, exp: i32, mant: u128) -> Self {
        Self {
            neg,
            kind: Kind::Normal,
            exp,
            mant,
        }
    }

    /// Constructs `Fp128` from a signed 64-bit integer.
    pub const fn from_i64(n: i64) -> Self {
        if n == 0 {
            return Self::zero(false);
        }
        let neg = n < 0;
        let mag = n.unsigned_abs() as u128;
        let lz = mag.leading_zeros() as i32;
        let sh = lz - 1;
        Self::from_parts(neg, 126 - sh, mag << (sh as u32))
    }

    /// Negates sign bit (including zero/inf/nan).
    #[inline]
    pub const fn neg(mut self) -> Self {
        self.neg = !self.neg;
        self
    }

    /// Absolute value.
    #[inline]
    pub const fn abs(mut self) -> Self {
        self.neg = false;
        self
    }

    /// Returns `true` for finite numbers (`Zero` or `Normal`).
    #[inline]
    pub const fn is_finite(self) -> bool {
        matches!(self.kind, Kind::Zero | Kind::Normal)
    }

    /// Converts `f64` to exact `Fp128`.
    pub fn from_f64(x: f64) -> Self {
        let bits = x.to_bits();
        let neg = (bits >> 63) != 0;
        let eb = ((bits >> 52) & 0x7ff) as i32;
        let frac = bits & ((1u64 << 52) - 1);
        if eb == 0x7ff {
            return if frac == 0 {
                Self::inf(neg)
            } else {
                // Keep the binary64 quiet bit at Fp128 mant bit 125 so
                // `is_signaling_nan` can tell qNaN from sNaN after the lift.
                Self {
                    neg,
                    kind: Kind::Nan,
                    exp: 0,
                    mant: u128::from(frac) << 74,
                }
            };
        }
        if eb == 0 {
            if frac == 0 {
                return Self::zero(neg);
            }
            let lz = (frac.leading_zeros() as i32) - 11;
            let mant = u128::from(frac) << (74 + lz as u32);
            return Self::from_parts(neg, 1 - 1023 - lz, mant);
        }
        let sig = u128::from((1u64 << 52) | frac);
        Self::from_parts(neg, eb - 1023, sig << 74)
    }

    /// Lossless lift of an IEEE binary32 value into [`Fp128`].
    pub fn from_f32(x: f32) -> Self {
        let bits = x.to_bits();
        let neg = (bits >> 31) != 0;
        let eb = ((bits >> 23) & 0xff) as i32;
        let frac = bits & ((1u32 << 23) - 1);
        if eb == 0xff {
            return if frac == 0 {
                Self::inf(neg)
            } else {
                // Quiet bit is binary32 bit 22 → Fp128 mant bit 125 (`<< 103`).
                Self {
                    neg,
                    kind: Kind::Nan,
                    exp: 0,
                    mant: u128::from(frac) << 103,
                }
            };
        }
        if eb == 0 {
            if frac == 0 {
                return Self::zero(neg);
            }
            let lz = (frac.leading_zeros() as i32) - 8;
            let mant = u128::from(frac) << (103 + lz as u32);
            return Self::from_parts(neg, 1 - 127 - lz, mant);
        }
        let sig = u128::from((1u32 << 23) | frac);
        Self::from_parts(neg, eb - 127, sig << 103)
    }

    /// Rounds `Fp128` to `f64` (round-to-nearest-ties-to-even).
    pub fn to_f64(self) -> f64 {
        match self.kind {
            Kind::Nan => f64::NAN,
            Kind::Inf => {
                if self.neg {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            }
            Kind::Zero => {
                if self.neg {
                    -0.0
                } else {
                    0.0
                }
            }
            Kind::Normal => {
                let sbit = if self.neg { 1u64 << 63 } else { 0 };
                let mut exp = self.exp;
                let mut m = self.mant;
                if exp < -1022 {
                    let shift = (-1022 - exp) as u32;
                    if shift >= 127 {
                        return f64::from_bits(sbit);
                    }
                    let sticky = (m & ((1u128 << shift) - 1)) != 0;
                    m >>= shift;
                    if sticky {
                        m |= 1;
                    }
                    exp = -1023;
                }
                let rem = m & ((1u128 << 74) - 1);
                let half = 1u128 << 73;
                let mut mant = (m >> 74) as u64;
                if rem > half || (rem == half && (mant & 1) != 0) {
                    mant += 1;
                    if exp == -1023 {
                        if mant >= (1u64 << 52) {
                            exp = -1022;
                        }
                    } else if mant >= (1u64 << 53) {
                        mant >>= 1;
                        exp += 1;
                    }
                }
                if exp >= 1024 {
                    return f64::from_bits(sbit | (0x7ffu64 << 52));
                }
                if exp == -1023 {
                    return f64::from_bits(sbit | (mant & ((1u64 << 52) - 1)));
                }
                f64::from_bits(sbit | (((exp + 1023) as u64) << 52) | (mant & ((1u64 << 52) - 1)))
            }
        }
    }

    /// Converts portable [`LongDouble`] to exact `Fp128`.
    pub fn from_ldbl(v: LongDouble) -> Self {
        if v.is_nan {
            // Preserve the binary128 payload so [`is_signaling_nan`] still works
            // after `from_raw_u128` → `from_ldbl` (aarch64 `*l` / `*f128` path).
            return Self {
                neg: v.neg,
                kind: Kind::Nan,
                exp: 0,
                mant: v.sig << 14,
            };
        }
        if v.is_inf {
            return Self::inf(v.neg);
        }
        if v.is_zero || v.sig == 0 {
            return Self::zero(v.neg);
        }
        let lz = v.sig.leading_zeros() as i32;
        if lz == 0 {
            Self::from_parts(v.neg, v.exp2 + 127, v.sig >> 1)
        } else {
            let sh = lz - 1;
            Self::from_parts(v.neg, v.exp2 + 126 - sh, v.sig << (sh as u32))
        }
    }

    /// Packs `Fp128` into [`LongDouble`] with target precision and raises hardware FP exceptions if needed.
    pub fn to_ldbl(self) -> LongDouble {
        self.to_ldbl_mode(RoundMode::ToNearest, false)
    }

    /// Packs `Fp128` into [`LongDouble`] under `mode`, raising `FE_OVERFLOW`/`FE_UNDERFLOW` and
    /// optionally `FE_INEXACT`.
    pub fn to_ldbl_mode(self, mode: RoundMode, signal_inexact: bool) -> LongDouble {
        match self.kind {
            Kind::Nan => LongDouble::nan(self.neg),
            // Keep ±∞ as ±∞: poles (`y0(0)`, `yn(n,0)`) must not become ±max
            // under directed rounding. Finite overflow saturates in the
            // `Normal` pack path below (and in `pack_binary128_mode`).
            Kind::Inf => LongDouble::infinity(self.neg),
            Kind::Zero => LongDouble::zero(self.neg),
            Kind::Normal => {
                let (val, range_err, inexact) =
                    pack_ldbl_mode(self.neg, self.mant, self.exp - 126, false, mode);
                if range_err {
                    if self.exp > 0 {
                        // Directed overflow that saturates to ±max raises
                        // `FE_OVERFLOW` but leaves `errno` alone (glibc
                        // `tgamma_towardzero(0x1p-16384)`). True ±∞ still
                        // sets `ERANGE` via `overflow_error`.
                        if val.is_inf {
                            overflow_error(self.neg);
                        } else {
                            // Directed ±max: OF without errno.
                            crate::math::raise_overflow_inexact_f64_no_errno(self.neg);
                        }
                    } else {
                        crate::errno::set_errno(crate::errno::ERANGE);
                        let _ = fp_underflow_f64(self.neg);
                    }
                } else if signal_inexact && inexact {
                    raise_inexact_f64();
                }
                val
            }
        }
    }

    /// Raises `FE_INVALID` when `bits` is an IEEE binary128 signaling NaN.
    pub fn signal_snan_f128(bits: u128) {
        if crate::classify::issignaling_f128(bits) != 0 {
            let _ = fp_invalid_f64(1.0);
        }
    }

    /// Decodes binary128 `bits` for a math entry, after [`Self::signal_snan_f128`].
    ///
    /// A signaling NaN raises `FE_INVALID` and is returned quiet. `errno` is not
    /// written. [`crate::ldbl::from_raw_u128`] alone quiets the payload and does
    /// not raise, which is what formatting and argument extraction need.
    #[inline]
    pub fn load_ldbl_f128(bits: u128) -> LongDouble {
        Self::signal_snan_f128(bits);
        crate::ldbl::from_raw_u128(bits)
    }

    /// Decodes an IEEE binary128 encoding. The `113`-bit significand is exact in `Fp128`.
    pub const fn from_binary128(bits: u128) -> Self {
        let neg = (bits >> 127) != 0;
        let exp_field = ((bits >> 112) & 0x7fff) as i32;
        let frac = bits & ((1u128 << 112) - 1);
        if exp_field == 0x7fff {
            return if frac == 0 {
                Self::inf(neg)
            } else {
                Self {
                    neg,
                    kind: Kind::Nan,
                    exp: 0,
                    mant: frac << 14,
                }
            };
        }
        if exp_field == 0 {
            if frac == 0 {
                return Self::zero(neg);
            }
            // Bit `k` of a binary128 subnormal has weight `2^(-16494 + k)`.
            let lz = frac.leading_zeros() as i32;
            let mant = frac << (lz - 1) as u32;
            return Self::from_parts(neg, -16_367 - lz, mant);
        }
        let sig = (1u128 << 112) | frac;
        Self::from_parts(neg, exp_field - 16_383, sig << 14)
    }

    /// Rounds to IEEE binary128 under `mode`, raising overflow or underflow on a range error.
    ///
    /// Does not raise `FE_INEXACT` (payload / bit-exact helpers). Arithmetic
    /// entry points that must signal inexact use [`Self::to_binary128_mode`].
    pub fn to_binary128(self, mode: RoundMode) -> u128 {
        self.to_binary128_mode(mode, false)
    }

    /// Rounds to IEEE binary128 under `mode`.
    ///
    /// When `signal_inexact` is set, raises `FE_INEXACT` if the packed result
    /// is not exact. Overflow / underflow still raise regardless.
    pub fn to_binary128_mode(self, mode: RoundMode, signal_inexact: bool) -> u128 {
        let sign = u128::from(self.neg) << 127;
        match self.kind {
            Kind::Nan => {
                // Bit 111 is the binary128 quiet bit. A signaling payload must not
                // survive packing: every NaN this engine returns is quiet.
                let frac = (self.mant >> 14) & ((1u128 << 112) - 1);
                sign | (0x7fffu128 << 112) | frac | (1u128 << 111)
            }
            Kind::Inf => sign | (0x7fffu128 << 112),
            Kind::Zero => sign,
            Kind::Normal => emit_binary128(
                self.exp,
                self.neg,
                self.mant,
                self.exp - 126,
                false,
                mode,
                signal_inexact,
            ),
        }
    }
}

/// Packs a `127`-bit significand into IEEE binary128 and raises range flags the way
/// [`Fp128::to_ldbl_mode`] does. `msb_exp` is the exponent of the leading bit, used only
/// to choose overflow versus underflow when the packed result is out of range.
fn emit_binary128(
    msb_exp: i32,
    neg: bool,
    sig: u128,
    exp2: i32,
    sticky: bool,
    mode: RoundMode,
    signal_inexact: bool,
) -> u128 {
    let (bits, range_err, inexact) = crate::ldbl::pack_binary128_mode(neg, sig, exp2, sticky, mode);
    if range_err {
        if msb_exp > 0 {
            // True ±∞: `ERANGE`. Directed saturation to ±max: raise `FE_OVERFLOW`
            // but leave errno alone (glibc `tgamma_towardzero(0x1p-16384)`).
            let exp_bits = (bits >> 112) & 0x7fff;
            if exp_bits == 0x7fff && (bits & ((1u128 << 112) - 1)) == 0 {
                overflow_error(neg);
            } else {
                // Directed ±max: OF without errno (do not call `fp_overflow_f64`,
                // which always writes `ERANGE`).
                crate::math::raise_overflow_inexact_f64_no_errno(neg);
            }
        } else {
            // Match overflow: FE_UNDERFLOW plus `errno = ERANGE` (glibc libm).
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = fp_underflow_f64(neg);
        }
    } else if signal_inexact && inexact {
        raise_inexact_f64();
    }
    bits
}

#[path = "lgamma_neg.rs"]
mod lgamma_neg;

#[path = "f128_elem.rs"]
mod f128_elem;
pub use f128_elem::{
    FromFpRound, acospi, add_binary128, asinpi, atan2pi, atanpi, canonicalize_bits,
    compat_fromfp_bits, compat_fromfp_f64, compat_ufromfp_bits, compat_ufromfp_f64,
    compoundn_bits, compoundn_bits_mode, cospi,
    add_to_ldbl, div_binary128, div_to_ldbl, exp2m1, exp10m1, fdim, fma_binary128,
    fma_narrow_f32, fma_narrow_f64, fma_to_ldbl, mul_to_ldbl, sub_to_ldbl,
    fmax_bits, fmaximum_bits,
    fmaximum_mag_bits, fmaximum_mag_num_bits, fmaximum_num_bits, fmaxmag_bits, fmin_bits,
    fminimum_bits, fminimum_mag_bits, fminimum_mag_num_bits, fminimum_num_bits, fminmag_bits,
    fp_to_i64, frexp, fromfp_bits, getpayload_bits, log2p1, log10p1, logb, modf, mul_binary128,
    pown, powr, remainder, rint, rootn, rsqrt, rsqrt_binary128, setpayload_bits,
    setpayloadsig_bits, sinpi, sqrt_binary128, sub_binary128, tanpi, totalorder_bits,
    totalordermag_bits, ufromfp_bits,
};

#[inline]
pub(crate) fn nudge_toward_zero(v: Fp128) -> Fp128 {
    if v.kind != Kind::Normal {
        return v;
    }
    if v.mant == (1u128 << 126) {
        Fp128::from_parts(v.neg, v.exp - 1, (1u128 << 127) - 1)
    } else {
        Fp128::from_parts(v.neg, v.exp, v.mant - 1)
    }
}

#[inline]
fn nudge_away(v: Fp128) -> Fp128 {
    if v.kind != Kind::Normal {
        return v;
    }
    let m = v.mant + 1;
    if (m >> 127) != 0 {
        Fp128::from_parts(v.neg, v.exp + 1, m >> 1)
    } else {
        Fp128::from_parts(v.neg, v.exp, m)
    }
}

const ZERO: Fp128 = Fp128::zero(false);
const ONE: Fp128 = Fp128::from_parts(false, 0, 1u128 << 126);
const TWO: Fp128 = Fp128::from_parts(false, 1, 1u128 << 126);
const HALF: Fp128 = Fp128::from_parts(false, -1, 1u128 << 126);

/// 127-bit `pi`.
const C_PI: Fp128 = Fp128::from_parts(false, 1, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e69);
/// 127-bit `pi / 2`.
const C_PI_2: Fp128 = Fp128::from_parts(false, 0, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e69);
/// Split of `pi / 2` into three 127-bit limbs (`HI + MED + LO`) for `rem_pio2`.
///
/// Digits from a 160-decimal greedy expansion so `|x|` up to about `2^120`
/// still reduces inside float128's 9-ULP budget.
const C_PI_2_HI: Fp128 = Fp128::from_parts(false, 0, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e68);
const C_PI_2_MED: Fp128 = Fp128::from_parts(false, -127, 0x4a40_9382_2299_f31d_0082_efa9_8ec4_e6c8);
const C_PI_2_LO: Fp128 = Fp128::from_parts(false, -254, 0x4a29_410f_31c6_809b_bdf2_a336_79a7_4863);
/// 127-bit `pi / 4`.
const C_PI_4: Fp128 = Fp128::from_parts(false, -1, 0x6487_ed51_10b4_611a_6263_3145_c06e_0e69);
/// 127-bit `pi / 6`.
const C_PI_6: Fp128 = Fp128::from_parts(false, -1, 0x4305_48e0_b5cd_9611_96ec_cb83_d59e_b446);
/// 127-bit `2 / pi`.
const C_2_PI: Fp128 = Fp128::from_parts(false, -1, 0x517c_c1b7_2722_0a94_fe13_abe8_fa9a_6ee0);
/// 127-bit `ln(2)`.
const C_LN2: Fp128 = Fp128::from_parts(false, -1, 0x58b9_0bfb_e8e7_bcd5_e4f1_d9cc_01f9_7b58);
/// High and low split of `ln(2)` (`~220` bits).
const C_LN2_HI: Fp128 = Fp128::from_parts(false, -1, 0x58b9_0bfb_e8e7_bcd5_e4f1_d9cc_0000_0000);
const C_LN2_LO: Fp128 = Fp128::from_parts(false, -103, 0x7e5e_d5ea_81e6_864c_e531_6c5b_141a_2eb7);
/// 127-bit `log2(e)`.
const C_LOG2E: Fp128 = Fp128::from_parts(false, 0, 0x5c55_1d94_ae0b_f85d_df43_ff68_348e_9f44);
/// 127-bit `log10(e)`.
pub const C_LOG10E: Fp128 = Fp128::from_parts(false, -2, 0x6f2d_ec54_9b94_38ca_9aad_d557_d699_ee19);
/// 127-bit `ln(10)`.
const C_LN10: Fp128 = Fp128::from_parts(false, 1, 0x49ae_c6ee_d554_560b_752b_6b15_c169_8515);
/// 127-bit `sqrt(2)`.
const C_SQRT2: Fp128 = Fp128::from_parts(false, 0, 0x5a82_7999_fcef_3242_2cbe_c4d9_baa5_5f4e);
/// 127-bit `sqrt(3)`.
const C_SQRT3: Fp128 = Fp128::from_parts(false, 0, 0x6ed9_eba1_6132_a9ce_c95d_0b5c_1e2e_0ee3);
/// 127-bit `tan(pi/12) = 2 - sqrt(3)`.
const C_TAN_PI12: Fp128 = Fp128::from_parts(false, -2, 0x4498_517a_7b35_58c4_da8b_d28f_8747_c474);
/// 127-bit `2 / sqrt(pi)`.
const C_2_SQRT_PI: Fp128 = Fp128::from_parts(false, 0, 0x4837_5d41_0a6d_b446_b8ea_453f_b5ff_61a3);
/// 127-bit `1 / sqrt(pi)`.
const C_INV_SQRT_PI: Fp128 =
    Fp128::from_parts(false, -1, 0x4837_5d41_0a6d_b446_b8ea_453f_b5ff_61a3);
/// 127-bit `ln(sqrt(2*pi))`.
const C_LN_SQRT_2PI: Fp128 =
    Fp128::from_parts(false, -1, 0x759f_c721_92fa_d29a_4a5e_4800_a20c_9012);

#[inline]
fn mul_u128(a: u128, b: u128) -> (u128, u128) {
    let a0 = a & 0xffff_ffff_ffff_ffff;
    let a1 = a >> 64;
    let b0 = b & 0xffff_ffff_ffff_ffff;
    let b1 = b >> 64;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let mid = (p00 >> 64) + (p01 & 0xffff_ffff_ffff_ffff) + (p10 & 0xffff_ffff_ffff_ffff);
    let lo = (p00 & 0xffff_ffff_ffff_ffff) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (hi, lo)
}

/// Accurate `a² + b² − 1` via double-length products (for `clog` near `|z|≈1`).
///
/// Near the unit circle the single-width form `(a−1)(a+1)+b²` leaves a ~2^-135
/// bias after cancellation; fold the `mul_dd` low limbs and, when `|a−1|≤½`,
/// build the `a²−1` head as `(a−1)(a+1)` so we never subtract two values ≈1.
pub(crate) fn sum_of_squares_m1(a: Fp128, b: Fp128) -> Fp128 {
    let (ah, al) = mul_dd(a, a);
    let (bh, bl) = mul_dd(b, b);
    let am1 = sub(a, ONE);
    let near = cmp(am1.abs(), Fp128::from_f64(0.5)) != Some(core::cmp::Ordering::Greater);
    let (head, a_corr) = if near {
        // `head ≈ a²−1` without canceling `ah` against `1`.
        let head = mul(am1, add(a, ONE));
        // `ah + al − 1 − head` puts back bits `head` rounded away.
        let a_corr = add(sub(sub(ah, ONE), head), al);
        (head, a_corr)
    } else {
        (sub(ah, ONE), al)
    };
    // Compensated `(head + bh)`: recover the rounding error of the big add so
    // a near-cancel `head ≈ −bh` keeps the residual that `log1p` needs.
    let s = add(head, bh);
    let head_round = sub(s, bh);
    let bh_round = sub(s, head_round);
    let err = add(sub(head, head_round), sub(bh, bh_round));
    add(add(add(s, err), a_corr), bl)
}

/// Double-length product `a·b ≈ hi + lo` keeping the bits a rounded [`mul`] drops.
///
/// The 256-bit integer `mant(a)·mant(b)` is split into two 127-bit windows.
pub(crate) fn mul_dd(a: Fp128, b: Fp128) -> (Fp128, Fp128) {
    if a.kind != Kind::Normal || b.kind != Kind::Normal {
        return (mul(a, b), ZERO);
    }
    let neg = a.neg ^ b.neg;
    let (ph, pl) = mul_u128(a.mant, b.mant);
    let bit = |i: i32| -> u128 {
        if !(0..256).contains(&i) {
            return 0;
        }
        if i >= 128 {
            (ph >> (i as u32 - 128)) & 1
        } else {
            (pl >> (i as u32)) & 1
        }
    };
    let msb = if ph != 0 {
        255 - ph.leading_zeros() as i32
    } else if pl != 0 {
        127 - pl.leading_zeros() as i32
    } else {
        return (Fp128::zero(neg), ZERO);
    };
    let mut hi_mant = 0u128;
    for i in 0..127 {
        hi_mant |= bit(msb - i) << (126 - i);
    }
    let mut lo_mant = 0u128;
    for i in 0..127 {
        lo_mant |= bit(msb - 127 - i) << (126 - i);
    }
    // `P·2^(ea+eb-252)` with `P` the 256-bit product; top 127 bits → `hi`.
    let exp_hi = a.exp + b.exp - 252 + msb;
    let hi = Fp128::from_parts(neg, exp_hi, hi_mant);
    if lo_mant == 0 {
        return (hi, ZERO);
    }
    let lz = lo_mant.leading_zeros() as i32;
    // Normal mant has bit 126 set → leading_zeros == 1.
    let sh = lz - 1;
    let lo = Fp128::from_parts(neg, exp_hi - 127 - sh, lo_mant << (sh as u32));
    (hi, lo)
}

#[inline]
/// Compare absolute values of two finite `Fp128` numbers.
pub fn cmp_abs(a: Fp128, b: Fp128) -> core::cmp::Ordering {
    match (a.kind, b.kind) {
        (Kind::Zero, Kind::Zero) => core::cmp::Ordering::Equal,
        (Kind::Zero, Kind::Normal) => core::cmp::Ordering::Less,
        (Kind::Normal, Kind::Zero) => core::cmp::Ordering::Greater,
        (Kind::Normal, Kind::Normal) => a.exp.cmp(&b.exp).then_with(|| a.mant.cmp(&b.mant)),
        (Kind::Inf, Kind::Inf) => core::cmp::Ordering::Equal,
        (Kind::Inf, _) => core::cmp::Ordering::Greater,
        (_, Kind::Inf) => core::cmp::Ordering::Less,
        _ => core::cmp::Ordering::Equal,
    }
}

/// Compares two finite/infinite `Fp128` numbers (returns `None` if either is NaN).
pub fn cmp(a: Fp128, b: Fp128) -> Option<core::cmp::Ordering> {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return None;
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        return Some(core::cmp::Ordering::Equal);
    }
    if a.neg != b.neg {
        return Some(if a.neg {
            core::cmp::Ordering::Less
        } else {
            core::cmp::Ordering::Greater
        });
    }
    let o = cmp_abs(a, b);
    Some(if a.neg { o.reverse() } else { o })
}

/// Adds two `Fp128` values (`a + b`) with 127-bit round-to-nearest-even via 256-bit intermediate.
pub fn add(a: Fp128, b: Fp128) -> Fp128 {
    if a.kind == Kind::Nan {
        return a;
    }
    if b.kind == Kind::Nan {
        return b;
    }
    if a.kind == Kind::Inf && b.kind == Kind::Inf {
        return if a.neg == b.neg {
            a
        } else {
            domain_error()
        };
    }
    if a.kind == Kind::Inf {
        return a;
    }
    if b.kind == Kind::Inf {
        return b;
    }
    if a.kind == Kind::Zero && b.kind == Kind::Zero {
        // Sign of zero for opposite zeros is resolved by `add_mode` / callers
        // that know the rounding direction; default path yields +0.
        return Fp128::zero(a.neg && b.neg);
    }
    if a.kind == Kind::Zero {
        return b;
    }
    if b.kind == Kind::Zero {
        return a;
    }

    let (hi, lo) = if cmp_abs(a, b) != core::cmp::Ordering::Less {
        (a, b)
    } else {
        (b, a)
    };
    let diff = hi.exp - lo.exp;
    if diff > 132 {
        // `lo` cannot change a 127-bit head, but the sum is still inexact.
        // Same-sign: set a sticky low bit so a later pack to x87/binary64 sees
        // the lost addend (halfway cases like `1+2^-64` + tiny must round up).
        raise_inexact_f64();
        if hi.neg == lo.neg {
            return Fp128::from_parts(hi.neg, hi.exp, hi.mant | 1);
        }
        return hi;
    }

    let d = diff as u32;
    let hi_hi = hi.mant;
    let (lo_hi, lo_lo, extra_sticky) = if d == 0 {
        (lo.mant, 0u128, false)
    } else if d < 128 {
        (lo.mant >> d, lo.mant << (128 - d), false)
    } else {
        let s = d - 128;
        let stk = s > 0 && (lo.mant & ((1u128 << s) - 1)) != 0;
        (0u128, lo.mant >> s, stk)
    };

    let (res_neg, mut r_hi, mut r_lo, mut sticky) = if hi.neg == lo.neg {
        (hi.neg, hi_hi + lo_hi, lo_lo, extra_sticky)
    } else {
        if d == 0 && hi_hi == lo_hi {
            return Fp128::zero(false);
        }
        let (dl, b1) = 0u128.overflowing_sub(lo_lo);
        let (dl2, b2) = dl.overflowing_sub(u128::from(extra_sticky));
        let dh = hi_hi - lo_hi - u128::from(b1 || b2);
        (hi.neg, dh, dl2, extra_sticky)
    };

    let mut exp = hi.exp;
    if r_hi == 0 && r_lo == 0 {
        return Fp128::zero(false);
    }
    if r_hi == 0 {
        r_hi = r_lo;
        r_lo = 0;
        exp -= 128;
    }
    let lz = r_hi.leading_zeros() as i32;
    if lz == 0 {
        sticky |= (r_lo & 1) != 0;
        let round_bit = (r_hi & 1) != 0;
        let tail = r_lo != 0 || sticky;
        r_hi >>= 1;
        exp += 1;
        if round_bit && (tail || (r_hi & 1) != 0) {
            r_hi += 1;
            if (r_hi >> 127) != 0 {
                r_hi >>= 1;
                exp += 1;
            }
        }
        if tail {
            raise_inexact_f64();
        }
        return Fp128::from_parts(res_neg, exp, r_hi);
    }
    if lz > 1 {
        let sh = (lz - 1) as u32;
        r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
        r_lo <<= sh;
        exp -= sh as i32;
    }
    let half = 1u128 << 127;
    let inexact = r_lo != 0 || sticky;
    if r_lo > half || (r_lo == half && (sticky || (r_hi & 1) != 0)) {
        r_hi += 1;
        if (r_hi >> 127) != 0 {
            r_hi >>= 1;
            exp += 1;
        }
    }
    if inexact {
        raise_inexact_f64();
    }
    Fp128::from_parts(res_neg, exp, r_hi)
}

/// Subtracts `b` from `a` (`a - b`).
#[inline]
pub fn sub(a: Fp128, b: Fp128) -> Fp128 {
    add(a, b.neg())
}

/// Multiplies two `Fp128` values (`a * b`) with 127-bit round-to-nearest-even.
#[inline]
pub fn mul(a: Fp128, b: Fp128) -> Fp128 {
    mul_mode(a, b, RoundMode::ToNearest)
}

/// Multiplies two `Fp128` values under `mode`.
pub fn mul_mode(a: Fp128, b: Fp128, mode: RoundMode) -> Fp128 {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Inf && b.kind == Kind::Zero)
        || (b.kind == Kind::Inf && a.kind == Kind::Zero)
    {
        return domain_error();
    }
    if a.kind == Kind::Inf || b.kind == Kind::Inf {
        return Fp128::inf(neg);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Zero {
        return Fp128::zero(neg);
    }

    let (hi, lo) = mul_u128(a.mant, b.mant);
    let mut exp = a.exp + b.exp;
    let (mut mant, g, sticky) = if (hi >> 125) != 0 {
        exp += 1;
        let m = (hi << 1) | (lo >> 127);
        let g = ((lo >> 126) & 1) != 0;
        let s = (lo & ((1u128 << 126) - 1)) != 0;
        (m, g, s)
    } else {
        let m = (hi << 2) | (lo >> 126);
        let g = ((lo >> 125) & 1) != 0;
        let s = (lo & ((1u128 << 125) - 1)) != 0;
        (m, g, s)
    };
    let inexact = g || sticky;
    let round_up = match mode {
        RoundMode::ToNearest => g && (sticky || (mant & 1) != 0),
        RoundMode::TowardZero => false,
        RoundMode::Downward => neg && inexact,
        RoundMode::Upward => !neg && inexact,
    };
    if round_up {
        mant += 1;
        if (mant >> 127) != 0 {
            mant >>= 1;
            exp += 1;
        }
    }
    if inexact {
        raise_inexact_f64();
    }
    Fp128::from_parts(neg, exp, mant)
}

/// Divides `a` by `b` (`a / b`) using exact restoring division to 127 bits.
pub fn div(a: Fp128, b: Fp128) -> Fp128 {
    if a.kind == Kind::Nan || b.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    let neg = a.neg ^ b.neg;
    if (a.kind == Kind::Zero && b.kind == Kind::Zero)
        || (a.kind == Kind::Inf && b.kind == Kind::Inf)
    {
        return domain_error();
    }
    if a.kind == Kind::Inf || b.kind == Kind::Zero {
        return Fp128::inf(neg);
    }
    if a.kind == Kind::Zero || b.kind == Kind::Inf {
        return Fp128::zero(neg);
    }

    let mut rem = a.mant;
    let d = b.mant;
    let mut exp = a.exp - b.exp;
    if rem < d {
        rem <<= 1;
        exp -= 1;
    }

    let mut q: u128 = 0;
    for _ in 0..127 {
        q <<= 1;
        if rem >= d {
            rem -= d;
            q |= 1;
        }
        rem <<= 1;
    }
    if rem > d || (rem == d && (q & 1) != 0) {
        q += 1;
        if (q >> 127) != 0 {
            q >>= 1;
            exp += 1;
        }
    }
    Fp128::from_parts(neg, exp, q)
}

fn sqrt_raw(a: Fp128) -> (u128, i32, bool) {
    let mut exp = a.exp;
    let mut m = a.mant;
    if (exp & 1) != 0 {
        m <<= 1;
        exp -= 1;
    }
    // Bit-by-bit restoring sqrt of `(m << 128)` -> 128-bit integer root `q`.
    let hi = m;
    let lo = 0u128;
    let mut rem_hi = 0u128;
    let mut q = 0u128;
    for step in 0..128 {
        let next_pair = if step < 64 {
            (hi >> (126 - step * 2)) & 3
        } else {
            (lo >> (126 - (step - 64) * 2)) & 3
        };
        rem_hi = (rem_hi << 2) | next_pair;
        let cand = (q << 2) | 1;
        q <<= 1;
        if rem_hi >= cand {
            rem_hi -= cand;
            q |= 1;
        }
    }
    (q, exp >> 1, rem_hi != 0)
}

/// Exact 127-bit square root (`sqrt(a)`).
pub fn sqrt(a: Fp128) -> Fp128 {
    match a.kind {
        Kind::Nan => a,
        Kind::Zero => a,
        Kind::Inf => {
            if a.neg {
                domain_error()
            } else {
                a
            }
        }
        Kind::Normal => {
            if a.neg {
                return domain_error();
            }
            let (q, mut out_exp, rem_nz) = sqrt_raw(a);
            // `q` has bit 127 set (`[2^127, 2^128)`); round to bit 126.
            let round_up = (q & 1) != 0 && (rem_nz || ((q >> 1) & 1) != 0);
            let mut res = q >> 1;
            if round_up {
                res += 1;
                if (res >> 127) != 0 {
                    res >>= 1;
                    out_exp += 1;
                }
            }
            Fp128::from_parts(false, out_exp, res)
        }
    }
}

/// Truncates `x` toward zero (`trunc`).
pub fn trunc(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < 0 {
        return Fp128::zero(x.neg);
    }
    let frac_bits = (126 - x.exp) as u32;
    let mask = !((1u128 << frac_bits) - 1);
    Fp128::from_parts(x.neg, x.exp, x.mant & mask)
}

/// Truncates toward `-infinity` (`floor`).
pub fn floor(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < 0 {
        return if x.neg { ONE.neg() } else { ZERO };
    }
    let frac_bits = (126 - x.exp) as u32;
    let mask = (1u128 << frac_bits) - 1;
    if (x.mant & mask) == 0 {
        return x;
    }
    let mut m = x.mant & !mask;
    let mut e = x.exp;
    if x.neg {
        m += 1u128 << frac_bits;
        if (m >> 127) != 0 {
            m >>= 1;
            e += 1;
        }
    }
    Fp128::from_parts(x.neg, e, m)
}

/// Truncates toward `+infinity` (`ceil`).
pub fn ceil(x: Fp128) -> Fp128 {
    floor(x.neg()).neg()
}

/// Rounds to nearest integer, ties to even (`roundeven`).
pub fn round_even(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < -1 {
        return Fp128::zero(x.neg);
    }
    if x.exp == -1 {
        let frac = x.mant & ((1u128 << 126) - 1);
        return if frac == 0 {
            Fp128::zero(x.neg)
        } else {
            Fp128::from_parts(x.neg, 0, 1u128 << 126)
        };
    }
    let frac_bits = (126 - x.exp) as u32;
    let half = 1u128 << (frac_bits - 1);
    let int_lsb = 1u128 << frac_bits;
    let rem = x.mant & (int_lsb - 1);
    let mut m = x.mant & !(int_lsb - 1);
    let mut e = x.exp;
    if rem > half || (rem == half && (m & int_lsb) != 0) {
        m += int_lsb;
        if (m >> 127) != 0 {
            m >>= 1;
            e += 1;
        }
    }
    Fp128::from_parts(x.neg, e, m)
}

/// Rounds to nearest integer, ties away from zero (`round`).
pub fn round_away(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.exp >= 126 {
        return x;
    }
    if x.exp < -1 {
        return Fp128::zero(x.neg);
    }
    if x.exp == -1 {
        return Fp128::from_parts(x.neg, 0, 1u128 << 126);
    }
    let frac_bits = (126 - x.exp) as u32;
    let half = 1u128 << (frac_bits - 1);
    let int_lsb = 1u128 << frac_bits;
    let rem = x.mant & (int_lsb - 1);
    let mut m = x.mant & !(int_lsb - 1);
    let mut e = x.exp;
    if rem >= half {
        m += int_lsb;
        if (m >> 127) != 0 {
            m >>= 1;
            e += 1;
        }
    }
    Fp128::from_parts(x.neg, e, m)
}

/// Rounds `LongDouble` directly to target [`RoundMode`].
pub fn ldbl_rint_mode(v: LongDouble, mode: RoundMode, raise_inexact: bool) -> LongDouble {
    if v.is_nan || v.is_inf || v.is_zero {
        return v;
    }
    let f = Fp128::from_ldbl(v);
    let r = match mode {
        RoundMode::ToNearest => round_even(f),
        RoundMode::Downward => floor(f),
        RoundMode::Upward => ceil(f),
        RoundMode::TowardZero => trunc(f),
    };
    if raise_inexact && cmp(f, r) != Some(core::cmp::Ordering::Equal) {
        raise_inexact_f64();
    }
    r.to_ldbl()
}

/// Converts `LongDouble` to signed 64-bit integer with `FE_INVALID` when out of range.
pub fn ldbl_to_i64(v: LongDouble, mode: Option<RoundMode>) -> i64 {
    if v.is_nan || v.is_inf {
        let _ = fp_invalid_f64(1.0);
        return 0;
    }
    if v.is_zero || v.sig == 0 {
        return 0;
    }
    let f = Fp128::from_ldbl(v);
    let r = match mode {
        Some(m) => match m {
            RoundMode::ToNearest => round_even(f),
            RoundMode::Downward => floor(f),
            RoundMode::Upward => ceil(f),
            RoundMode::TowardZero => trunc(f),
        },
        None => round_away(f),
    };
    if r.kind == Kind::Zero {
        if mode.is_some() && f.kind != Kind::Zero {
            raise_inexact_f64();
        }
        return 0;
    }
    if r.exp > 63 || (r.exp == 63 && (!r.neg || r.mant != (1u128 << 126))) {
        let _ = fp_invalid_f64(1.0);
        return 0;
    }
    if mode.is_some() && cmp(f, r) != Some(core::cmp::Ordering::Equal) {
        raise_inexact_f64();
    }
    let mag = (r.mant >> (126 - r.exp as u32)) as u64;
    if r.neg {
        if r.exp == 63 { i64::MIN } else { -(mag as i64) }
    } else {
        mag as i64
    }
}

/// Scales `Fp128` by `2^n`.
#[inline]
pub fn scalbn(mut x: Fp128, n: i32) -> Fp128 {
    if x.kind == Kind::Normal {
        x.exp = x.exp.saturating_add(n);
    }
    x
}

/// `fmod` in `Fp128`.
pub fn fmod(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    if x.kind == Kind::Inf || y.kind == Kind::Zero {
        return domain_error();
    }
    if x.kind == Kind::Zero || y.kind == Kind::Inf {
        return x;
    }
    if cmp_abs(x, y) == core::cmp::Ordering::Less {
        return x;
    }
    // Keep `rem < d < 2^127` at the end of every iteration so `rem <<= 1`
    // never shifts a bit out of `u128` (that bug made `sin`/`fmod` of large
    // arguments return garbage).
    let mut rem = x.mant;
    let d = y.mant;
    let mut exp = y.exp;
    let mut n = x.exp - y.exp;
    while n > 0 {
        rem <<= 1;
        while rem >= d {
            rem -= d;
        }
        if rem == 0 {
            return Fp128::zero(x.neg);
        }
        n -= 1;
    }
    while rem >= d {
        rem -= d;
    }
    if rem == 0 {
        return Fp128::zero(x.neg);
    }
    let lz = rem.leading_zeros() as i32;
    let sh = lz - 1;
    rem <<= sh as u32;
    exp -= sh;
    Fp128::from_parts(x.neg, exp, rem)
}

/// `remquo` in `Fp128`.
pub fn remquo(x: Fp128, y: Fp128) -> (Fp128, c_int) {
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return (Fp128::nan(false), 0);
    }
    if x.kind == Kind::Inf || y.kind == Kind::Zero {
        return (domain_error(), 0);
    }
    if y.kind == Kind::Inf {
        return (x, 0);
    }
    let ax = x.abs();
    let ay = y.abs();
    let period = scalbn(ay, 3);
    let mut cur = fmod(ax, period);
    let mut q: u32 = 0;
    let four_y = scalbn(ay, 2);
    if cmp(cur, four_y) != Some(core::cmp::Ordering::Less) {
        cur = sub(cur, four_y);
        q |= 4;
    }
    let two_y = scalbn(ay, 1);
    if cmp(cur, two_y) != Some(core::cmp::Ordering::Less) {
        cur = sub(cur, two_y);
        q |= 2;
    }
    if cmp(cur, ay) != Some(core::cmp::Ordering::Less) {
        cur = sub(cur, ay);
        q |= 1;
    }
    let half_y = scalbn(ay, -1);
    let ord = cmp(cur, half_y);
    if ord == Some(core::cmp::Ordering::Greater)
        || (ord == Some(core::cmp::Ordering::Equal) && (q & 1) != 0)
    {
        cur = sub(cur, ay);
        q = q.wrapping_add(1);
    }
    let quo = ((q & 0x7f) as i32) * if x.neg ^ y.neg { -1 } else { 1 };
    let res = if x.neg { cur.neg() } else { cur };
    (res, quo)
}

/// Exact square root of `LongDouble` under rounding direction `mode` (`sqrtl`).
pub fn ldbl_sqrt_mode(x: LongDouble, mode: RoundMode) -> LongDouble {
    if x.is_nan {
        return x;
    }
    if x.is_zero {
        return x;
    }
    if x.neg {
        let _ = domain_error();
        return LongDouble::nan(false);
    }
    if x.is_inf {
        return x;
    }
    let (q, out_exp, rem_nz) = sqrt_raw(Fp128::from_ldbl(x));
    let (val, range_err, inexact) = pack_ldbl_mode(false, q, out_exp - 127, rem_nz, mode);
    if range_err {
        if val.is_inf || out_exp > 0 {
            overflow_error(false);
        } else {
            let _ = fp_underflow_f64(false);
        }
    } else if inexact {
        raise_inexact_f64();
    }
    val
}

/// Exact fused multiply-add `(a * b + c)` in `LongDouble` precision (`fmal`).
pub fn ldbl_fma(a: LongDouble, b: LongDouble, c: LongDouble) -> LongDouble {
    ldbl_fma_mode(a, b, c, RoundMode::ToNearest)
}

/// Exact fused multiply-add `(a * b + c)` in `LongDouble` precision under `mode`.
pub fn ldbl_fma_mode(a: LongDouble, b: LongDouble, c: LongDouble, mode: RoundMode) -> LongDouble {
    if a.is_nan || b.is_nan || c.is_nan {
        if (a.is_inf && b.is_zero) || (b.is_inf && a.is_zero) {
            let _ = fp_invalid_f64(1.0);
        }
        return LongDouble::nan(false);
    }
    if a.is_inf || b.is_inf {
        if (a.is_inf && b.is_zero) || (b.is_inf && a.is_zero) {
            let _ = fp_invalid_f64(1.0);
            return LongDouble::nan(false);
        }
        let sp = a.neg ^ b.neg;
        if c.is_inf && c.neg != sp {
            let _ = fp_invalid_f64(1.0);
            return LongDouble::nan(false);
        }
        return LongDouble::infinity(sp);
    }
    if c.is_inf {
        return c;
    }
    if a.is_zero || b.is_zero {
        let sp = a.neg ^ b.neg;
        if c.is_zero {
            let zneg = if sp == c.neg {
                sp
            } else {
                mode == RoundMode::Downward
            };
            return LongDouble::zero(zneg);
        }
        return c;
    }

    let fa = Fp128::from_ldbl(a);
    let fb = Fp128::from_ldbl(b);
    let (mut p_hi, mut p_lo) = mul_u128(fa.mant, fb.mant);
    let mut p_exp = fa.exp + fb.exp;
    let p_neg = fa.neg ^ fb.neg;
    // Normalize `(p_hi, p_lo)` so bit 126 of `p_hi` is MSB (representing value * 2^(p_exp - 252)).
    if (p_hi >> 125) != 0 {
        p_exp += 1;
        p_hi = (p_hi << 1) | (p_lo >> 127);
        p_lo <<= 1;
    } else {
        p_hi = (p_hi << 2) | (p_lo >> 126);
        p_lo <<= 2;
    }

    let finish = |neg: bool, hi: u128, exp2: i32, sticky: bool| -> LongDouble {
        let (val, range_err, inexact) = pack_ldbl_mode(neg, hi, exp2, sticky, mode);
        if range_err {
            if val.is_inf || (!val.is_zero && exp2 > 0) {
                overflow_error(neg);
            } else {
                let _ = fp_underflow_f64(neg);
            }
        } else if inexact {
            raise_inexact_f64();
        }
        val
    };

    if c.is_zero {
        return finish(p_neg, p_hi, p_exp - 126, p_lo != 0);
    }

    let fc = Fp128::from_ldbl(c);
    // Align both into a 256-bit window. A completely shifted-out limb is
    // sticky-only — never a 1-ULP borrow (that spuriously underflows min-normals).
    let top_exp = if p_exp >= fc.exp { p_exp } else { fc.exp };
    let sh_p = (top_exp - p_exp) as u32;
    let sh_c = (top_exp - fc.exp) as u32;

    // Sticky-only tiny addend: never borrow 1 ULP from the 256-bit window.
    if sh_p >= 256 || sh_c >= 256 {
        let (hi_neg, hi_exp, hi_mant, hi_sticky, tiny_neg) = if sh_p >= 256 {
            (fc.neg, fc.exp, fc.mant, false, p_neg)
        } else {
            (p_neg, p_exp, p_hi, p_lo != 0, fc.neg)
        };
        if hi_neg == tiny_neg || hi_sticky {
            return finish(hi_neg, hi_mant, hi_exp - 126, true);
        }
        let toward_zero = matches!(mode, RoundMode::TowardZero)
            || (mode == RoundMode::Downward && !hi_neg)
            || (mode == RoundMode::Upward && hi_neg);
        let hi = Fp128::from_parts(hi_neg, hi_exp, hi_mant);
        if toward_zero {
            let r = nudge_toward_zero(hi);
            // Sticky under TowardZero does not round-up; raises IX and UF if
            // the delivered x87/binary value is subnormal.
            return finish(r.neg, r.mant, r.exp - 126, true);
        }
        let away = matches!(mode, RoundMode::Upward | RoundMode::Downward);
        if away {
            raise_inexact_f64();
            if hi_exp < -16_382 {
                crate::errno::set_errno(crate::errno::ERANGE);
                let _ = fp_underflow_f64(hi_neg);
            }
            return finish(hi_neg, hi_mant, hi_exp - 126, false);
        }
        // ToNearest: sticky on exact `hi` keeps the value, raises IX/UF.
        return finish(hi_neg, hi_mant, hi_exp - 126, true);
    }

    let shr_256 = |hi: u128, lo: u128, sh: u32| -> (u128, u128, bool) {
        if sh == 0 {
            (hi, lo, false)
        } else if sh < 128 {
            let stk = (lo & ((1u128 << sh) - 1)) != 0;
            (hi >> sh, (lo >> sh) | (hi << (128 - sh)), stk)
        } else if sh < 256 {
            let s = sh - 128;
            let stk = lo != 0 || (s > 0 && (hi & ((1u128 << s) - 1)) != 0);
            (0, hi >> s, stk)
        } else {
            (0, 0, hi != 0 || lo != 0)
        }
    };

    let (ap_hi, ap_lo, ap_stk) = shr_256(p_hi, p_lo, sh_p);
    let (ac_hi, ac_lo, ac_stk) = shr_256(fc.mant, 0, sh_c);

    let cmp_256 = |h1: u128, l1: u128, s1: bool, h2: u128, l2: u128, s2: bool| {
        h1.cmp(&h2)
            .then_with(|| l1.cmp(&l2))
            .then_with(|| s1.cmp(&s2))
    };

    let (r_neg, mut r_hi, mut r_lo, mut r_stk) = if p_neg == fc.neg {
        let (sl, carry) = ap_lo.overflowing_add(ac_lo);
        let sh = ap_hi + ac_hi + u128::from(carry);
        (p_neg, sh, sl, ap_stk || ac_stk)
    } else {
        match cmp_256(ap_hi, ap_lo, ap_stk, ac_hi, ac_lo, ac_stk) {
            core::cmp::Ordering::Equal => {
                return LongDouble::zero(mode == RoundMode::Downward);
            }
            core::cmp::Ordering::Greater => {
                let (dl, b1) = ap_lo.overflowing_sub(ac_lo);
                let (dl2, b2) = dl.overflowing_sub(u128::from(ac_stk && !ap_stk));
                let dh = ap_hi - ac_hi - u128::from(b1 || b2);
                (p_neg, dh, dl2, ap_stk || ac_stk)
            }
            core::cmp::Ordering::Less => {
                let (dl, b1) = ac_lo.overflowing_sub(ap_lo);
                let (dl2, b2) = dl.overflowing_sub(u128::from(ap_stk && !ac_stk));
                let dh = ac_hi - ap_hi - u128::from(b1 || b2);
                (fc.neg, dh, dl2, ap_stk || ac_stk)
            }
        }
    };

    let mut r_exp = top_exp;
    if r_hi == 0 && r_lo == 0 {
        if r_stk {
            // Cancelled down below bit 0 of `r_lo`: infinitesimal non-zero tail.
            return finish(r_neg, 1u128 << 126, r_exp - 384, true);
        }
        return LongDouble::zero(mode == RoundMode::Downward);
    }
    if r_hi == 0 {
        r_hi = r_lo;
        r_lo = 0;
        r_exp -= 128;
    }
    let lz = r_hi.leading_zeros() as i32;
    if lz == 0 {
        if (r_lo & 1) != 0 {
            r_stk = true;
        }
        r_lo = (r_lo >> 1) | (r_hi << 127);
        r_hi >>= 1;
        r_exp += 1;
    } else if lz > 1 {
        let sh = (lz - 1) as u32;
        r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
        r_lo <<= sh;
        r_exp -= sh as i32;
    }
    let sticky = r_stk || r_lo != 0;
    finish(r_neg, r_hi, r_exp - 126, sticky)
}

/// Evaluates `exp(x)` on `Fp128`.
pub fn exp(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => ONE,
        Kind::Inf => {
            if x.neg {
                ZERO
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp >= 15 {
                return Fp128::from_parts(
                    false,
                    if x.neg { -1_000_000 } else { 1_000_000 },
                    1u128 << 126,
                );
            }
            if x.exp <= -128 {
                return if x.neg {
                    nudge_toward_zero(ONE)
                } else {
                    nudge_away(ONE)
                };
            }
            let kf = round_even(mul(x, C_LOG2E));
            let k = if kf.kind == Kind::Zero {
                0
            } else {
                let mag = (kf.mant >> (126 - kf.exp as u32)) as i32;
                if kf.neg { -mag } else { mag }
            };
            let kfp = Fp128::from_i64(i64::from(k));
            let hi = sub(x, mul(kfp, C_LN2_HI));
            let lo = mul(kfp, C_LN2_LO);
            let r = sub(hi, lo);

            let mut term = ONE;
            let mut sum = ONE;
            for n in 1..=36i64 {
                term = div(mul(term, r), Fp128::from_i64(n));
                sum = add(sum, term);
                if term.kind == Kind::Zero || term.exp < -132 {
                    break;
                }
            }
            scalbn(sum, k)
        }
    }
}

/// Evaluates `exp(x) - 1` cleanly without small-`x` cancellation (`expm1`).
pub fn expm1(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => {
            if x.neg {
                ONE.neg()
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp <= -2 {
                if x.exp <= -132 {
                    return if x.neg {
                        nudge_toward_zero(x)
                    } else {
                        nudge_away(x)
                    };
                }
                let mut term = x;
                let mut sum = x;
                for n in 2..=36i64 {
                    term = div(mul(term, x), Fp128::from_i64(n));
                    sum = add(sum, term);
                    if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
                        break;
                    }
                }
                sum
            } else {
                sub(exp(x), ONE)
            }
        }
    }
}

/// Evaluates `2^x` on `Fp128`.
pub fn exp2(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => ONE,
        Kind::Inf => {
            if x.neg {
                ZERO
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp >= 15 {
                return Fp128::from_parts(
                    false,
                    if x.neg { -1_000_000 } else { 1_000_000 },
                    1u128 << 126,
                );
            }
            let kf = round_even(x);
            let k = if kf.kind == Kind::Zero {
                0
            } else {
                let mag = (kf.mant >> (126 - kf.exp as u32)) as i32;
                if kf.neg { -mag } else { mag }
            };
            let rem = sub(x, kf);
            let r = mul(rem, C_LN2);
            scalbn(exp(r), k)
        }
    }
}

/// Evaluates `10^x` on `Fp128`.
pub fn exp10(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => ONE,
        Kind::Inf => {
            if x.neg {
                ZERO
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.exp >= 14 {
                return Fp128::from_parts(
                    false,
                    if x.neg { -1_000_000 } else { 1_000_000 },
                    1u128 << 126,
                );
            }
            if x.exp >= 0 && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) {
                let n = (x.mant >> (126 - x.exp as u32)) as i32;
                if !x.neg && n <= 35 {
                    let mut p = ONE;
                    let ten = Fp128::from_i64(10);
                    for _ in 0..n {
                        p = mul(p, ten);
                    }
                    return p;
                }
            }
            exp(mul(x, C_LN10))
        }
    }
}

/// Evaluates `ln(x)` on `Fp128`.
pub fn log(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => pole_error(true),
        Kind::Inf => {
            if x.neg {
                domain_error()
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.neg {
                return domain_error();
            }
            let mut k = x.exp;
            let mut f = Fp128::from_parts(false, 0, x.mant);
            if cmp(f, C_SQRT2) == Some(core::cmp::Ordering::Greater) {
                f = scalbn(f, -1);
                k += 1;
            }
            if k == 0 && cmp(f, ONE) == Some(core::cmp::Ordering::Equal) {
                return ZERO;
            }
            let xm1 = sub(f, ONE);
            let xp1 = add(f, ONE);
            let s = div(xm1, xp1);
            let z = mul(s, s);
            let mut term = s;
            let mut sum = s;
            for n in 1..=30i64 {
                term = mul(term, z);
                let addend = div(term, Fp128::from_i64(2 * n + 1));
                sum = add(sum, addend);
                if addend.kind == Kind::Zero || addend.exp < sum.exp - 130 {
                    break;
                }
            }
            let log_f = scalbn(sum, 1);
            let kf = Fp128::from_i64(i64::from(k));
            add(add(mul(kf, C_LN2_HI), mul(kf, C_LN2_LO)), log_f)
        }
    }
}

/// Evaluates `log1p(x)` on `Fp128`.
pub fn log1p(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => {
            if x.neg {
                domain_error()
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.neg {
                let c = cmp(x, ONE.neg());
                if c == Some(core::cmp::Ordering::Less) {
                    return domain_error();
                }
                if c == Some(core::cmp::Ordering::Equal) {
                    return pole_error(true);
                }
            }
            if x.exp <= -2 {
                if x.exp <= -132 {
                    return if x.neg {
                        nudge_away(x)
                    } else {
                        nudge_toward_zero(x)
                    };
                }
                let s = div(x, add(TWO, x));
                let z = mul(s, s);
                let mut term = s;
                let mut sum = s;
                for n in 1..=80i64 {
                    term = mul(term, z);
                    let addend = div(term, Fp128::from_i64(2 * n + 1));
                    sum = add(sum, addend);
                    if addend.kind == Kind::Zero || addend.exp < sum.exp - 130 {
                        break;
                    }
                }
                scalbn(sum, 1)
            } else {
                log(add(ONE, x))
            }
        }
    }
}

/// Evaluates `log2(x)` on `Fp128`.
///
/// Uses the same `\sqrt{2}` significand reduction as [`log`]: without it,
/// arguments just below a power of two compute `k + log2(m)` with
/// `log2(m) ≈ 1` and cancel ~113 bits (glibc `test-float128-log2` near 1).
pub fn log2(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Zero => pole_error(true),
        Kind::Inf => {
            if x.neg {
                domain_error()
            } else {
                x
            }
        }
        Kind::Normal => {
            if x.neg {
                return domain_error();
            }
            let mut k = x.exp;
            let mut f = Fp128::from_parts(false, 0, x.mant);
            if cmp(f, C_SQRT2) == Some(core::cmp::Ordering::Greater) {
                f = scalbn(f, -1);
                k += 1;
            }
            if k == 0 && cmp(f, ONE) == Some(core::cmp::Ordering::Equal) {
                return ZERO;
            }
            let xm1 = sub(f, ONE);
            let xp1 = add(f, ONE);
            let s = div(xm1, xp1);
            let z = mul(s, s);
            let mut term = s;
            let mut sum = s;
            for n in 1..=30i64 {
                term = mul(term, z);
                let addend = div(term, Fp128::from_i64(2 * n + 1));
                sum = add(sum, addend);
                if addend.kind == Kind::Zero || addend.exp < sum.exp - 130 {
                    break;
                }
            }
            let log_f = scalbn(sum, 1);
            add(Fp128::from_i64(i64::from(k)), mul(log_f, C_LOG2E))
        }
    }
}

/// Evaluates `log10(x)` on `Fp128`.
pub fn log10(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero || x.neg {
        return log(x);
    }
    mul(log(x), C_LOG10E)
}

/// Payne–Hanek reduction for `|x|` with large exponents.
///
/// 256-bit fixed-point window, binary point at bit 252 (`w3 >> 60` is the
/// quadrant). A 127-bit mantissa needs that extra limb; the f64 path's 192-bit
/// window drops bits that binary128 still uses. The 528-word `2/π` table
/// supplies `E+113` bits through the binary128 extreme.
fn rem_pio2_large(x: Fp128) -> (i64, Fp128, Fp128) {
    let exp = x.exp;
    let mant = x.mant;
    let mut w = [0u64; 4];
    for (i, &word) in crate::math::TWO_OVER_PI_U32.iter().enumerate() {
        let shift_i = exp - 126 - 32 * ((i as i32) + 1);
        let pos = shift_i + 252;
        if pos >= 254 || pos <= -160 {
            continue;
        }
        let (ph, pl) = mul_u128(mant, u128::from(word));
        let bits64_at = |start: i32| -> u64 {
            if start >= 256 || start <= -64 {
                return 0;
            }
            let v = if start >= 128 {
                ph >> (start as u32 - 128)
            } else if start >= 0 {
                let s = start as u32;
                if s == 0 {
                    pl
                } else {
                    (pl >> s) | (ph << (128 - s))
                }
            } else {
                let s = (-start) as u32;
                if s >= 128 { 0 } else { pl << s }
            };
            v as u64
        };
        let adds = [
            bits64_at(0 - pos),
            bits64_at(64 - pos),
            bits64_at(128 - pos),
            bits64_at(192 - pos),
        ];
        let mut carry = 0u128;
        for k in 0..4 {
            let s = u128::from(w[k]) + u128::from(adds[k]) + carry;
            w[k] = s as u64;
            carry = s >> 64;
        }
    }

    let mut n = ((w[3] >> 60) & 3) as i64;
    let mut f = [w[0], w[1], w[2], w[3] & ((1u64 << 60) - 1)];
    let mut neg = false;
    if f[3] >= (1u64 << 59) {
        n = (n + 1) & 3;
        neg = true;
        let mut c = 1u64;
        for slot in &mut f {
            let (v, c0) = (!*slot).overflowing_add(c);
            *slot = v;
            c = u64::from(c0);
        }
        f[3] &= (1u64 << 60) - 1;
    }

    let mut shift = 0i32;
    while f[3] == 0 {
        f[3] = f[2];
        f[2] = f[1];
        f[1] = f[0];
        f[0] = 0;
        shift += 64;
        if shift >= 256 {
            let nn = if x.neg { -n } else { n };
            return (nn, ZERO, ZERO);
        }
    }
    let lz = f[3].leading_zeros() as i32;
    if lz > 0 {
        let lzu = lz as u32;
        f[3] = (f[3] << lzu) | (f[2] >> (64 - lzu));
        f[2] = (f[2] << lzu) | (f[1] >> (64 - lzu));
        f[1] = (f[1] << lzu) | (f[0] >> (64 - lzu));
        f[0] <<= lzu;
        shift += lz;
    }

    // Reconstruct with ~192 bits of π/2 (HI+MED+LO).
    //
    // After masking, the fraction lives in bits 251:0 of the 256-bit window
    // (binary point at 252). Left-shifting by `shift` parks the leading 1 at
    // bit 255 of that window (= bit 127 of `raw_hi`). The floating value is
    // `raw_hi / 2^(124+shift)` (= `mant·2^(exp-126)` with MSB at bit 126 and
    // `exp = 3 - shift`). Using `exp = -1 - shift` with an unshifted 128-bit
    // mant left the residual ~8× too small and wrecked huge-arg Bessel phase.
    let raw_hi = (u128::from(f[3]) << 64) | u128::from(f[2]);
    let raw_lo = (u128::from(f[1]) << 64) | u128::from(f[0]);
    let exp_hi = 3 - shift;
    let f_hi = Fp128::from_parts(false, exp_hi, raw_hi >> 1);
    let f_lo = {
        let mut lo = raw_lo >> 1;
        if (raw_hi & 1) != 0 {
            lo |= 1u128 << 126;
        }
        if lo == 0 {
            ZERO
        } else {
            let lz = lo.leading_zeros() as i32;
            let sh = lz - 1;
            Fp128::from_parts(false, exp_hi - 128 - sh, lo << (sh as u32))
        }
    };
    let (h0, l0) = mul_dd(f_hi, C_PI_2_HI);
    let (h1, l1) = mul_dd(f_hi, C_PI_2_MED);
    let (h2, l2) = mul_dd(f_hi, C_PI_2_LO);
    let (h3, l3) = mul_dd(f_lo, C_PI_2_HI);
    let (h4, _) = mul_dd(f_lo, C_PI_2_MED);
    let (h5, _) = mul_dd(f_lo, C_PI_2_LO);
    let y0 = add(add(add(h0, h1), h2), h3);
    let y1 = add(add(add(add(add(l0, l1), l2), l3), h4), h5);
    let res_neg = neg ^ x.neg;
    if x.neg {
        n = -n;
    }
    let y0 = if res_neg { y0.neg() } else { y0 };
    let y1 = if res_neg { y1.neg() } else { y1 };
    (n, y0, y1)
}

/// Medium-range reduction: `x - n·(π/2)` with double-length limb products.
fn rem_pio2_medium(x: Fp128) -> (i64, Fp128, Fp128) {
    // `mul_dd` keeps ~254 bits so `round(x·2/π)` stays correct for `|x| ≲ 2^240`.
    let (th, tl) = mul_dd(x, C_2_PI);
    let fn_ = round_even(add(th, tl));
    let n = if fn_.kind == Kind::Zero || fn_.exp < 0 {
        0i64
    } else if fn_.exp > 62 {
        // Only quadrant bits are required by callers; keep sign.
        let shift = 126u32.saturating_sub(fn_.exp as u32);
        let iv = if shift < 128 { fn_.mant >> shift } else { 0 };
        let m = (iv & 3) as i64;
        if fn_.neg { -m } else { m }
    } else {
        let m = (fn_.mant >> (126 - fn_.exp as u32)) as i64;
        if fn_.neg { -m } else { m }
    };
    let (p0h, p0l) = mul_dd(fn_, C_PI_2_HI);
    let (p1h, p1l) = mul_dd(fn_, C_PI_2_MED);
    let (p2h, p2l) = mul_dd(fn_, C_PI_2_LO);
    // Compensated cascade so `y1` captures bits successive `sub` rounds away.
    let r0 = sub(x, p0h);
    let t0 = sub(x, r0);
    let e0 = sub(t0, p0h);
    let r1 = sub(r0, p1h);
    let t1 = sub(r0, r1);
    let e1 = sub(t1, p1h);
    let r2 = sub(r1, p2h);
    let t2 = sub(r1, r2);
    let e2 = sub(t2, p2h);
    let r3 = sub(r2, p0l);
    let t3 = sub(r2, r3);
    let e3 = sub(t3, p0l);
    let r4 = sub(r3, p1l);
    let t4 = sub(r3, r4);
    let e4 = sub(t4, p1l);
    let y0 = sub(r4, p2l);
    let t5 = sub(r4, y0);
    let e5 = sub(t5, p2l);
    let y1 = add(add(add(add(add(e0, e1), e2), e3), e4), e5);
    (n, y0, y1)
}

/// Reduces `x` modulo `pi / 2`, returning `(quadrant_mod_4, r_hi, r_lo)`.
fn rem_pio2(x: Fp128) -> (i64, Fp128, Fp128) {
    if cmp_abs(x, C_PI_4) != core::cmp::Ordering::Greater {
        return (0, x, ZERO);
    }
    // Never short-circuit through the f64 Payne–Hanek core: float64x/binary128
    // callers (Bessel, sinl) need a full-width residual even when `x` happens
    // to be an exact `f64` bit pattern (glibc's huge-arg j0/y0 vectors).
    if x.exp >= 100 {
        return rem_pio2_large(x);
    }
    rem_pio2_medium(x)
}

fn kernel_sin(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Normal && x.exp <= -70 && y.kind == Kind::Zero {
        return nudge_toward_zero(x);
    }
    let x2 = mul(x, x);
    let mut term = x;
    let mut sum = x;
    for k in 1..=20i64 {
        let denom = Fp128::from_i64((2 * k) * (2 * k + 1));
        term = div(mul(term, x2), denom).neg();
        sum = add(sum, term);
        if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
            break;
        }
    }
    if y.kind == Kind::Zero {
        sum
    } else {
        // `sin(x + y) ≈ sin(x) + y * cos(x)`
        add(sum, mul(y, sub(ONE, scalbn(x2, -1))))
    }
}

fn kernel_cos(x: Fp128, y: Fp128) -> Fp128 {
    if x.kind == Kind::Normal && x.exp <= -70 && y.kind == Kind::Zero {
        return nudge_toward_zero(ONE);
    }
    let x2 = mul(x, x);
    let mut term = ONE;
    let mut sum = ONE;
    for k in 1..=20i64 {
        let denom = Fp128::from_i64((2 * k - 1) * (2 * k));
        term = div(mul(term, x2), denom).neg();
        sum = add(sum, term);
        if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
            break;
        }
    }
    if y.kind == Kind::Zero {
        sum
    } else {
        sub(sum, mul(y, x))
    }
}

/// Evaluates `(sin(x), cos(x))` on `Fp128`.
pub fn sincos(x: Fp128) -> (Fp128, Fp128) {
    if x.kind == Kind::Nan {
        return (x, x);
    }
    if x.kind == Kind::Inf {
        let nan = domain_error();
        return (nan, nan);
    }
    if x.kind == Kind::Zero {
        return (x, ONE);
    }
    let (n, y0, y1) = rem_pio2(x);
    let s = kernel_sin(y0, y1);
    let c = kernel_cos(y0, y1);
    match n.rem_euclid(4) {
        0 => (s, c),
        1 => (c, s.neg()),
        2 => (s.neg(), c.neg()),
        _ => (c.neg(), s),
    }
}

/// Evaluates `sin(x)` on `Fp128`.
#[inline]
pub fn sin(x: Fp128) -> Fp128 {
    sincos(x).0
}

/// Evaluates `cos(x)` on `Fp128`.
#[inline]
pub fn cos(x: Fp128) -> Fp128 {
    sincos(x).1
}

/// Evaluates `tan(x)` on `Fp128`.
pub fn tan(x: Fp128) -> Fp128 {
    if x.kind == Kind::Normal && x.exp <= -70 {
        return nudge_away(x);
    }
    let (s, c) = sincos(x);
    if s.kind == Kind::Nan {
        return s;
    }
    div(s, c)
}

/// Evaluates `atan(x)` on `Fp128`.
pub fn atan(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan | Kind::Zero => x,
        Kind::Inf => {
            let mut r = C_PI_2;
            r.neg = x.neg;
            r
        }
        Kind::Normal => {
            if x.exp <= -70 {
                return nudge_toward_zero(x);
            }
            let ax = x.abs();
            let recip = cmp(ax, ONE) == Some(core::cmp::Ordering::Greater);
            let mut u = if recip { div(ONE, ax) } else { ax };
            let shifted = cmp(u, C_TAN_PI12) == Some(core::cmp::Ordering::Greater);
            if shifted {
                u = div(sub(mul(u, C_SQRT3), ONE), add(C_SQRT3, u));
            }
            let u2 = mul(u, u);
            let mut term = u;
            let mut sum = u;
            for k in 1..=36i64 {
                term = mul(term, u2).neg();
                let addend = div(term, Fp128::from_i64(2 * k + 1));
                sum = add(sum, addend);
                if addend.kind == Kind::Zero || addend.exp < sum.exp - 130 {
                    break;
                }
            }
            let mut res = if shifted { add(C_PI_6, sum) } else { sum };
            if recip {
                res = sub(C_PI_2, res);
            }
            res.neg = x.neg;
            res
        }
    }
}

/// Evaluates `atan2(y, x)` on `Fp128`.
pub fn atan2(y: Fp128, x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    if x.kind == Kind::Zero && y.kind == Kind::Zero {
        return if x.neg {
            Fp128 { neg: y.neg, ..C_PI }
        } else {
            y
        };
    }
    if x.kind == Kind::Inf && y.kind == Kind::Inf {
        let mut ang = if x.neg {
            mul(Fp128::from_i64(3), C_PI_4)
        } else {
            C_PI_4
        };
        ang.neg = y.neg;
        return ang;
    }
    if x.kind == Kind::Zero {
        let mut r = C_PI_2;
        r.neg = y.neg;
        return r;
    }
    if y.kind == Kind::Zero {
        return if x.neg {
            Fp128 { neg: y.neg, ..C_PI }
        } else {
            y
        };
    }
    if x.kind == Kind::Inf {
        return if x.neg {
            Fp128 { neg: y.neg, ..C_PI }
        } else {
            Fp128::zero(y.neg)
        };
    }
    if y.kind == Kind::Inf {
        let mut r = C_PI_2;
        r.neg = y.neg;
        return r;
    }

    let ediff = y.exp - x.exp;
    if ediff > 140 {
        let mut r = C_PI_2;
        r.neg = y.neg;
        return r;
    }
    if ediff < -140 {
        return if !x.neg {
            nudge_toward_zero(div(y, x))
        } else {
            Fp128 { neg: y.neg, ..C_PI }
        };
    }
    let z = atan(div(y.abs(), x.abs()));
    let mut res = if x.neg { sub(C_PI, z) } else { z };
    res.neg = y.neg;
    res
}

/// Evaluates `asin(x)` on `Fp128`.
pub fn asin(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    match cmp(ax, ONE) {
        Some(core::cmp::Ordering::Greater) | None => domain_error(),
        Some(core::cmp::Ordering::Equal) => Fp128 {
            neg: x.neg,
            ..C_PI_2
        },
        Some(core::cmp::Ordering::Less) => {
            if ax.exp <= -70 {
                return nudge_away(x);
            }
            let root = sqrt(mul(sub(ONE, ax), add(ONE, ax)));
            atan2(x, root)
        }
    }
}

/// Evaluates `acos(x)` on `Fp128`.
pub fn acos(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    let ax = x.abs();
    match cmp(ax, ONE) {
        Some(core::cmp::Ordering::Greater) | None => domain_error(),
        Some(core::cmp::Ordering::Equal) => {
            if x.neg {
                C_PI
            } else {
                ZERO
            }
        }
        Some(core::cmp::Ordering::Less) => {
            let root = sqrt(mul(sub(ONE, ax), add(ONE, ax)));
            atan2(root, x)
        }
    }
}

/// Evaluates `sinh(x)` on `Fp128`.
///
/// Keep the exact `(e^x - e^{-x})/2` form until `|x| ≥ 64`: dropping
/// `e^{-x}/2` at `|x| ≈ 37` leaves ~`2^{-108}` relative error (~30 ULP of
/// binary128), which fails glibc `test-float128-sinh`.
pub fn sinh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero || x.kind == Kind::Inf {
        return x;
    }
    let ax = x.abs();
    if ax.exp <= -70 {
        return nudge_away(x);
    }
    let res = if ax.exp <= 5 {
        let t = expm1(ax);
        if ax.exp < 0 {
            scalbn(sub(scalbn(t, 1), div(mul(t, t), add(t, ONE))), -1)
        } else {
            scalbn(add(t, div(t, add(t, ONE))), -1)
        }
    } else {
        exp(sub(ax, C_LN2))
    };
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `cosh(x)` on `Fp128`.
///
/// Same large-`|x|` threshold as [`sinh`]: omit `e^{-x}/2` only once it is
/// below half an ULP of binary128 (`|x| ≥ 64`).
pub fn cosh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Zero {
        return ONE;
    }
    if x.kind == Kind::Inf {
        return Fp128::inf(false);
    }
    let ax = x.abs();
    if ax.exp <= 5 {
        let t = exp(ax);
        scalbn(add(t, div(ONE, t)), -1)
    } else {
        exp(sub(ax, C_LN2))
    }
}

/// Evaluates `tanh(x)` on `Fp128`.
pub fn tanh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    if x.kind == Kind::Inf {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let ax = x.abs();
    if ax.exp <= -70 {
        return nudge_toward_zero(x);
    }
    if ax.exp >= 7 {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let t = expm1(scalbn(ax, 1));
    let res = div(t, add(t, TWO));
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `asinh(x)` on `Fp128`.
pub fn asinh(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    if ax.exp <= -70 {
        return nudge_toward_zero(x);
    }
    let res = if ax.exp > 60 {
        add(log(ax), C_LN2)
    } else if ax.exp > 0 {
        log(add(
            scalbn(ax, 1),
            div(ONE, add(sqrt(add(mul(ax, ax), ONE)), ax)),
        ))
    } else {
        let t = mul(ax, ax);
        log1p(add(ax, div(t, add(ONE, sqrt(add(ONE, t))))))
    };
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `acosh(x)` on `Fp128`.
pub fn acosh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    match cmp(x, ONE) {
        Some(core::cmp::Ordering::Less) | None => domain_error(),
        Some(core::cmp::Ordering::Equal) => ZERO,
        Some(core::cmp::Ordering::Greater) => {
            if x.kind == Kind::Inf {
                return x;
            }
            if x.exp > 60 {
                add(log(x), C_LN2)
            } else if x.exp > 0 {
                log(sub(
                    scalbn(x, 1),
                    div(ONE, add(x, sqrt(sub(mul(x, x), ONE)))),
                ))
            } else {
                let t = sub(x, ONE);
                log1p(add(t, sqrt(add(scalbn(t, 1), mul(t, t)))))
            }
        }
    }
}

/// Evaluates `atanh(x)` on `Fp128`.
pub fn atanh(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    match cmp(ax, ONE) {
        Some(core::cmp::Ordering::Greater) | None => domain_error(),
        Some(core::cmp::Ordering::Equal) => pole_error(x.neg),
        Some(core::cmp::Ordering::Less) => {
            if ax.exp <= -70 {
                return nudge_away(x);
            }
            let two_ax = scalbn(ax, 1);
            let res = if ax.exp < -1 {
                scalbn(log1p(add(two_ax, div(mul(two_ax, ax), sub(ONE, ax)))), -1)
            } else {
                scalbn(log1p(div(two_ax, sub(ONE, ax))), -1)
            };
            Fp128 { neg: x.neg, ..res }
        }
    }
}

/// True when `x` is a NaN whose binary128 quiet bit is still clear in `mant`.
///
/// `from_binary128` / payload-preserving `from_ldbl` leave bit 125 clear for a
/// signaling NaN so Annex F specials (`hypot(Inf, sNaN)`, `pow(sNaN, 0)`) can
/// still detect it after decode.
#[inline]
fn is_signaling_nan(x: Fp128) -> bool {
    x.kind == Kind::Nan && (x.mant & (1u128 << 125)) == 0
}

/// Evaluates `pow(x, y)` on `Fp128`.
pub fn pow(x: Fp128, y: Fp128) -> Fp128 {
    // Annex F: `pow(sNaN, 0)` and `pow(1, sNaN)` are invalid + qNaN, not `1`.
    if is_signaling_nan(x) || is_signaling_nan(y) {
        let _ = crate::math::fp_invalid_f64(1.0);
        return Fp128::nan(false);
    }
    if y.kind == Kind::Zero
        || (x.kind == Kind::Normal && !x.neg && cmp(x, ONE) == Some(core::cmp::Ordering::Equal))
    {
        return ONE;
    }
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    if cmp(x, ONE.neg()) == Some(core::cmp::Ordering::Equal) && y.kind == Kind::Inf {
        return ONE;
    }
    if cmp(y, ONE) == Some(core::cmp::Ordering::Equal) {
        return x;
    }
    let y_is_int = y.is_finite() && cmp(y, trunc(y)) == Some(core::cmp::Ordering::Equal);
    let y_is_odd = y_is_int && y.kind == Kind::Normal && y.exp >= 0 && y.exp < 126 && {
        let lsb_bit = (y.mant >> (126 - y.exp as u32)) & 1;
        lsb_bit != 0
    };
    if y.kind == Kind::Inf {
        let ax = x.abs();
        let gt1 = cmp(ax, ONE) == Some(core::cmp::Ordering::Greater);
        return if gt1 == !y.neg {
            Fp128::inf(false)
        } else {
            ZERO
        };
    }
    if x.kind == Kind::Zero {
        if y.neg {
            return pole_error(x.neg && y_is_odd);
        }
        return Fp128::zero(x.neg && y_is_odd);
    }
    if x.kind == Kind::Inf {
        let neg_res = x.neg && y_is_odd;
        return if y.neg {
            Fp128::zero(neg_res)
        } else {
            Fp128::inf(neg_res)
        };
    }
    if x.neg {
        if !y_is_int {
            return domain_error();
        }
        let mag = exp2(mul(y, log2(x.abs())));
        return if y_is_odd { mag.neg() } else { mag };
    }
    exp2(mul(y, log2(x)))
}

/// Evaluates `hypot(x, y)` on `Fp128`.
pub fn hypot(x: Fp128, y: Fp128) -> Fp128 {
    // Annex F: `hypot(±Inf, sNaN)` is qNaN (not Inf). Quiet NaN with Inf stays Inf.
    if is_signaling_nan(x) || is_signaling_nan(y) {
        let _ = crate::math::fp_invalid_f64(1.0);
        return Fp128::nan(false);
    }
    if x.kind == Kind::Inf || y.kind == Kind::Inf {
        return Fp128::inf(false);
    }
    if x.kind == Kind::Nan || y.kind == Kind::Nan {
        return Fp128::nan(false);
    }
    let mut a = x.abs();
    let mut b = y.abs();
    if cmp_abs(a, b) == core::cmp::Ordering::Less {
        core::mem::swap(&mut a, &mut b);
    }
    if a.kind == Kind::Zero {
        return ZERO;
    }
    if b.kind == Kind::Zero {
        return a;
    }
    // When `|b|` is far below `|a|`, `hypot` rounds to `|a|` in to-nearest but is
    // still strictly larger: keep a sticky low bit so packing under upward
    // rounding yields `nextUp(|a|)`, and raise underflow for a subnormal `|a|`.
    // Threshold mirrors the f64 path (`d > 60`); above ~63, `1 + (b/a)²` is
    // exact `1` in `Fp128` and the main path would lose the sticky excess.
    if a.exp - b.exp > 56 {
        if a.exp < -16_382 {
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = fp_underflow_f64(false);
        }
        return Fp128::from_parts(false, a.exp, a.mant | 1);
    }
    let r = div(b, a);
    let out = mul(a, sqrt(add(ONE, mul(r, r))));
    // Tiny inexact hypot must raise `FE_UNDERFLOW` even when the soft result
    // already matches a binary128 subnormal bit pattern (packing sees no loss).
    if out.kind == Kind::Normal && out.exp < -16_382 {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = fp_underflow_f64(false);
    }
    out
}

/// Evaluates cube root `cbrt(x)` on `Fp128`.
pub fn cbrt(x: Fp128) -> Fp128 {
    if !x.is_finite() || x.kind == Kind::Zero {
        return x;
    }
    let ax = x.abs();
    let rem = ax.exp.rem_euclid(3);
    let q = (ax.exp - rem) / 3;
    let norm = Fp128::from_parts(false, rem, ax.mant);
    let mut r = Fp128::from_f64(crate::math::f64_cbrt(norm.to_f64()));
    for _ in 0..3 {
        let r3 = mul(mul(r, r), r);
        let num = add(r3, scalbn(norm, 1));
        let den = add(scalbn(r3, 1), norm);
        r = mul(r, div(num, den));
    }
    Fp128 {
        neg: x.neg,
        ..scalbn(r, q)
    }
}

fn erf_pos_series(x: Fp128) -> Fp128 {
    let x2 = mul(x, x);
    let two_x2 = scalbn(x2, 1);
    let mut term = ONE;
    let mut sum = ONE;
    for k in 1..=90i64 {
        term = div(mul(term, two_x2), Fp128::from_i64(2 * k + 1));
        sum = add(sum, term);
        if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
            break;
        }
    }
    mul(mul(C_2_SQRT_PI, exp(x2.neg())), mul(x, sum))
}

fn erfc_pos_cf(x: Fp128) -> Fp128 {
    // More terms near the series/CF handoff (`erfc(3)` needs ≤9 ULP).
    let steps = if x.exp >= 4 {
        64
    } else if x.exp >= 2 {
        160
    } else {
        192
    };
    let mut f = ZERO;
    let mut n = steps;
    while n >= 1 {
        let half_n = scalbn(Fp128::from_i64(n), -1);
        f = div(half_n, add(x, f));
        n -= 1;
    }
    let x2 = mul(x, x);
    div(mul(exp(x2.neg()), C_INV_SQRT_PI), add(x, f))
}

/// Evaluates `erf(x)` on `Fp128`.
pub fn erf(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan || x.kind == Kind::Zero {
        return x;
    }
    if x.kind == Kind::Inf {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let ax = x.abs();
    if ax.exp >= 3 && cmp(ax, Fp128::from_i64(12)) == Some(core::cmp::Ordering::Greater) {
        return Fp128 { neg: x.neg, ..ONE };
    }
    let three = Fp128::from_i64(3);
    let res = if cmp(ax, three) == Some(core::cmp::Ordering::Less) {
        erf_pos_series(ax)
    } else {
        sub(ONE, erfc_pos_cf(ax))
    };
    Fp128 { neg: x.neg, ..res }
}

/// Evaluates `erfc(x)` on `Fp128`.
pub fn erfc(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Inf {
        return if x.neg { TWO } else { ZERO };
    }
    if x.neg {
        if x.exp >= 4 {
            return TWO;
        }
        return sub(TWO, erfc(x.abs()));
    }
    // Beyond ~108, `erfc` underflows to +0 in binary128 (glibc raises
    // `FE_UNDERFLOW` + `ERANGE` for the tiny positive result).
    if cmp(x, Fp128::from_i64(108)) == Some(core::cmp::Ordering::Greater) {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = fp_underflow_f64(false);
        return ZERO;
    }
    // Prefer CF once `|x|` is large enough that `1 - erf(x)` cancels.
    // Handoff just above 2: series is strong at 2, CF (with many terms) from there.
    let handoff = Fp128::from_parts(false, 1, 0x5000_0000_0000_0000_0000_0000_0000_0000); // 2.5
    if cmp(x, handoff) == Some(core::cmp::Ordering::Less) {
        sub(ONE, erf_pos_series(x))
    } else {
        let r = erfc_pos_cf(x);
        // Continued-fraction path can still land in the subnormal range.
        if r.kind == Kind::Normal && r.exp < -16382 {
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = fp_underflow_f64(false);
        } else if r.kind == Kind::Zero {
            crate::errno::set_errno(crate::errno::ERANGE);
            let _ = fp_underflow_f64(false);
        }
        r
    }
}

/// Exact even Bernoulli ratios `B_{2k} / (2k * (2k - 1))` for Stirling series `k = 1..=14`.
const STIRLING_COEFFS: [(i128, i128); 14] = [
    (1, 12),
    (-1, 360),
    (1, 1260),
    (-1, 1680),
    (1, 1188),
    (-691, 360_360),
    (1, 156),
    (-3617, 122_400),
    (43_867, 244_188),
    (-174_611, 125_400),
    (77_683, 5_796),
    (-236_364_091, 1_506_960),
    (657_931, 300),
    (-3_392_780_147, 93_960),
];

fn fp128_from_ratio(num: i128, den: i128) -> Fp128 {
    let neg = (num < 0) ^ (den < 0);
    let an = num.unsigned_abs();
    let ad = den.unsigned_abs();
    let lz_n = an.leading_zeros() as i32;
    let lz_d = ad.leading_zeros() as i32;
    let fn_ = Fp128::from_parts(neg, 126 - (lz_n - 1), an << ((lz_n - 1) as u32));
    let fd = Fp128::from_parts(false, 126 - (lz_d - 1), ad << ((lz_d - 1) as u32));
    div(fn_, fd)
}

/// Exact sum `a + b = s + e` (Knuth two-sum).
#[inline]
fn two_sum(a: Fp128, b: Fp128) -> (Fp128, Fp128) {
    let s = add(a, b);
    let bv = sub(s, a);
    let av = sub(s, bv);
    (s, add(sub(a, av), sub(b, bv)))
}

/// Fast sum assuming `|a| ≥ |b|`.
#[inline]
fn quick_two_sum(a: Fp128, b: Fp128) -> (Fp128, Fp128) {
    let s = add(a, b);
    (s, sub(b, sub(s, a)))
}

/// Double-double add `(ah+al) + (bh+bl)`.
#[inline]
fn add_dd(ah: Fp128, al: Fp128, bh: Fp128, bl: Fp128) -> (Fp128, Fp128) {
    let (sh, sl) = two_sum(ah, bh);
    let (th, tl) = two_sum(al, bl);
    let c = add(sl, th);
    let (rh, rl) = quick_two_sum(sh, c);
    (rh, add(rl, tl))
}

/// Double-double subtract `(ah+al) − (bh+bl)`.
#[inline]
fn sub_dd(ah: Fp128, al: Fp128, bh: Fp128, bl: Fp128) -> (Fp128, Fp128) {
    add_dd(ah, al, bh.neg(), if bl.kind == Kind::Zero { bl } else { bl.neg() })
}

/// `num/den ≈ qh + ql` with a residual correction (den exact / single-limb).
fn div_dd_by(num_h: Fp128, num_l: Fp128, den: Fp128) -> (Fp128, Fp128) {
    let q = div(num_h, den);
    let (ph, pl) = mul_dd(q, den);
    let (rh, rl) = sub_dd(num_h, num_l, ph, pl);
    let corr = div(add(rh, rl), den);
    two_sum(q, corr)
}

/// `log(x) ≈ hi + lo` (~250 bits) via DD `atanh` series + split `ln2`.
fn log_dd(x: Fp128) -> (Fp128, Fp128) {
    if x.kind != Kind::Normal || x.neg {
        return (log(x), ZERO);
    }
    let mut k = x.exp;
    let mut f = Fp128::from_parts(false, 0, x.mant);
    if cmp(f, C_SQRT2) == Some(core::cmp::Ordering::Greater) {
        f = scalbn(f, -1);
        k += 1;
    }
    if k == 0 && cmp(f, ONE) == Some(core::cmp::Ordering::Equal) {
        return (ZERO, ZERO);
    }
    // s = (f−1)/(f+1) in DD, then log(f) = 2·(s + s³/3 + s⁵/5 + …).
    let xm1 = sub(f, ONE);
    let xp1 = add(f, ONE);
    let (s_h, s_l) = div_dd_by(xm1, ZERO, xp1);
    let (z_h, z_l0) = mul_dd(s_h, s_h);
    let z_l = add(z_l0, add(mul(scalbn(s_h, 1), s_l), mul(s_l, s_l)));
    let mut zp_h = ONE;
    let mut zp_l = ZERO;
    let mut sum_h = s_h;
    let mut sum_l = s_l;
    for n in 1..=48i64 {
        let (a_h, a_l0) = mul_dd(zp_h, z_h);
        let a_l = add(a_l0, add(mul(zp_h, z_l), mul(zp_l, z_h)));
        zp_h = a_h;
        zp_l = a_l;
        let (b_h, b_l0) = mul_dd(s_h, zp_h);
        let b_l = add(b_l0, add(mul(s_h, zp_l), mul(s_l, zp_h)));
        let (t_h, t_l) = div_dd_by(b_h, b_l, Fp128::from_i64(2 * n + 1));
        let (nh, nl) = add_dd(sum_h, sum_l, t_h, t_l);
        sum_h = nh;
        sum_l = nl;
        if t_h.kind == Kind::Zero || t_h.exp < sum_h.exp - 140 {
            break;
        }
        let _ = t_l;
    }
    // 2·sum
    let logf_h = scalbn(sum_h, 1);
    let logf_l = scalbn(sum_l, 1);
    if k == 0 {
        return (logf_h, logf_l);
    }
    let kf = Fp128::from_i64(i64::from(k));
    let (k_h, k_l0) = mul_dd(kf, C_LN2_HI);
    let k_l = add(k_l0, mul(kf, C_LN2_LO));
    add_dd(k_h, k_l, logf_h, logf_l)
}

/// Stirling series at `z` (caller ensures `z` is large enough), DD result.
fn lgamma_stirling_dd(z: Fp128) -> (Fp128, Fp128) {
    let (lh, ll) = log_dd(z);
    let zmh = sub(z, HALF);
    let (p_h, p_l) = mul_dd(zmh, lh);
    let p_l = add(p_l, mul(zmh, ll));
    let (s0_h, s0_l) = two_sum(p_h, z.neg());
    let s0_l = add(s0_l, p_l);
    let (s1_h, s1_l) = two_sum(s0_h, C_LN_SQRT_2PI);
    let s1_l = add(s1_l, s0_l);
    let inv_z = div(ONE, z);
    let inv_z2 = mul(inv_z, inv_z);
    let mut p = inv_z;
    let mut series = ZERO;
    for &(num, den) in &STIRLING_COEFFS {
        series = add(series, mul(fp128_from_ratio(num, den), p));
        p = mul(p, inv_z2);
    }
    let (rh, rl) = two_sum(s1_h, series);
    (rh, add(rl, s1_l))
}

/// DD `lgamma` for `z0 ≥ ½`: climb to the Stirling handoff, summing `log` in DD.
fn lgamma_positive_dd(z0: Fp128) -> (Fp128, Fp128) {
    let mut z = z0;
    let mut log_h = ZERO;
    let mut log_l = ZERO;
    let thresh = Fp128::from_i64(48);
    while cmp(z, thresh) == Some(core::cmp::Ordering::Less) {
        let (lh, ll) = log_dd(z);
        let (nh, nl) = add_dd(log_h, log_l, lh, ll);
        log_h = nh;
        log_l = nl;
        z = add(z, ONE);
    }
    let (sg_h, sg_l) = lgamma_stirling_dd(z);
    sub_dd(sg_h, sg_l, log_h, log_l)
}

/// Reflection `log(π) − log|sin(πx)| − lgamma(1−x)` for large negative `x`.
fn lgamma_reflection(x: Fp128) -> (Fp128, c_int) {
    let s = sinpi(x);
    if s.kind == Kind::Zero || (s.kind == Kind::Normal && s.exp < -100) {
        return (pole_error(false), 1);
    }
    let sign: c_int = if s.neg { -1 } else { 1 };
    let y = sub(ONE, x);
    let (lg_h, lg_l) = lgamma_positive_dd(y);
    let (a_h, a_l) = log_dd(C_PI);
    let (b_h, b_l) = log_dd(s.abs());
    let (t_h, t_l) = sub_dd(a_h, a_l, b_h, b_l);
    let (r_h, r_l) = sub_dd(t_h, t_l, lg_h, lg_l);
    (add(r_h, r_l), sign)
}

/// Evaluates `lgamma_r(x)` on `Fp128`.
pub fn lgamma_r(x: Fp128) -> (Fp128, c_int) {
    if x.kind == Kind::Nan {
        return (x, 1);
    }
    if x.kind == Kind::Inf {
        return (Fp128::inf(false), 1);
    }
    if x.kind == Kind::Zero {
        return (pole_error(false), if x.neg { -1 } else { 1 });
    }
    if x.neg && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) {
        return (pole_error(false), 1);
    }
    if cmp(x, ONE) == Some(core::cmp::Ordering::Equal)
        || cmp(x, TWO) == Some(core::cmp::Ordering::Equal)
    {
        return (ZERO, 1);
    }
    // Huge negatives: reflection (climbing 2^N steps is impossible; zeros sit
    // so close to integers that cancellation is not an issue at this scale).
    if x.neg && x.exp >= 6 {
        return lgamma_reflection(x);
    }
    // −50 < x < −2: expand around precomputed lgamma zeros (glibc `lgamma_negl`).
    // Plain reflection / climb cancels catastrophically near `|Γ|=1`.
    if x.neg
        && cmp(x, Fp128::from_i64(-2)) == Some(core::cmp::Ordering::Less)
        && cmp(x, Fp128::from_i64(-50)) == Some(core::cmp::Ordering::Greater)
    {
        return lgamma_neg::lgamma_neg(x);
    }
    // Remaining negatives / (0, ½): DD climb + Stirling.
    let mut z = x;
    let mut log_h = ZERO;
    let mut log_l = ZERO;
    let mut sign: c_int = 1;
    while cmp(z, HALF) == Some(core::cmp::Ordering::Less) {
        if z.neg && cmp(z, trunc(z)) == Some(core::cmp::Ordering::Equal) {
            return (pole_error(false), 1);
        }
        if z.neg {
            sign = -sign;
        }
        let (lh, ll) = log_dd(z.abs());
        let (nh, nl) = add_dd(log_h, log_l, lh, ll);
        log_h = nh;
        log_l = nl;
        z = add(z, ONE);
    }
    if cmp(z, ONE) == Some(core::cmp::Ordering::Equal)
        || cmp(z, TWO) == Some(core::cmp::Ordering::Equal)
    {
        return (add(log_h, log_l).neg(), sign);
    }
    let (lg_h, lg_l) = lgamma_positive_dd(z);
    let (r_h, r_l) = sub_dd(lg_h, lg_l, log_h, log_l);
    (add(r_h, r_l), sign)
}

/// Evaluates `tgamma(x)` on `Fp128`.
pub fn tgamma(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Zero {
        return pole_error(x.neg);
    }
    if x.kind == Kind::Inf {
        return if x.neg { domain_error() } else { x };
    }
    if x.neg && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) {
        return domain_error();
    }
    if cmp(x, Fp128::from_i64(1800)) == Some(core::cmp::Ordering::Greater) {
        // Huge finite — keep a `Normal` so directed packing can saturate to
        // ±max (`tgamma_downward` of mid/huge args).
        return Fp128::from_parts(false, 1_000_000, 1u128 << 126);
    }
    if !x.neg && cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) && x.exp <= 5 {
        let n = (x.mant >> (126 - x.exp as u32)) as i64;
        if (1..=34).contains(&n) {
            let mut acc = ONE;
            for k in 2..n {
                acc = mul(acc, Fp128::from_i64(k));
            }
            return acc;
        }
    }
    // Large negative non-integers: `|Γ(x)|` underflows long before a
    // 10⁵-step product is viable (glibc `tgamma(-0x1.86a08p+16)` = −100000.5).
    if x.neg && x.exp >= 14 {
        if cmp(x, trunc(x)) == Some(core::cmp::Ordering::Equal) {
            return domain_error();
        }
        // On (−n−1, −n) with `n = ⌊−x⌋ ≥ 0`, `sign(Γ) = (−1)^{n+1}`:
        // even `n` → negative (incl. −0 underflows).
        let n = trunc(x.neg()); // ⌊−x⌋ for `x < 0` non-integer (`trunc` toward 0 of positive).
        let n_even = n.kind == Kind::Zero || {
            let mag = (n.mant >> (126 - n.exp as u32)) as i64;
            (mag & 1) == 0
        };
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = fp_underflow_f64(n_even);
        return Fp128::zero(n_even);
    }
    // Tiny |x|: `Γ(x) = 1/x − γ + O(x)`. The recurrence `Γ(1+x)/x` loses
    // `−γ` when `lgamma(1+x)` underflows the linear term in binary128.
    if x.exp < -60 {
        return sub(div(ONE, x), C_EULER_GAMMA);
    }
    // Same upward recurrence as `lgamma_r` (avoid reflection cancellation).
    let mut z = x;
    let mut shift = ONE;
    while cmp(z, HALF) == Some(core::cmp::Ordering::Less) {
        if z.neg && cmp(z, trunc(z)) == Some(core::cmp::Ordering::Equal) {
            return domain_error();
        }
        shift = mul(shift, z);
        z = add(z, ONE);
    }
    let (lg_h, lg_l) = lgamma_positive_dd(z);
    let (sh, sl) = log_dd(shift.abs());
    let (rh, rl) = sub_dd(lg_h, lg_l, sh, sl);
    let mut g = exp(add(rh, rl));
    if shift.neg {
        g = g.neg();
    }
    // Tiny negative-argument results underflow (glibc `tgamma(-100000)`); huge
    // positive climb can overflow — pack path raises the matching flags.
    if g.kind == Kind::Normal && g.exp < -16_382 {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = fp_underflow_f64(g.neg);
    }
    g
}

/// Raise `FE_UNDERFLOW`/`ERANGE` when a Bessel result is a binary128 subnormal.
#[inline]
fn signal_bessel_underflow(r: Fp128) -> Fp128 {
    if r.kind == Kind::Normal && r.exp < -16_382 {
        crate::errno::set_errno(crate::errno::ERANGE);
        let _ = crate::math::fp_underflow_f64(r.neg);
    }
    r
}

/// Evaluates Bessel `J0` on [`Fp128`] (binary128 / `long double` path).
pub fn j0(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Inf => ZERO,
        Kind::Zero => ONE,
        Kind::Normal => signal_bessel_underflow(bessel_jn_fp(0, x.abs())),
    }
}

/// Evaluates Bessel `J1` on [`Fp128`].
pub fn j1(x: Fp128) -> Fp128 {
    match x.kind {
        Kind::Nan => x,
        Kind::Inf => ZERO,
        Kind::Zero => x,
        Kind::Normal => {
            let r = bessel_jn_fp(1, x.abs());
            signal_bessel_underflow(if x.neg { r.neg() } else { r })
        }
    }
}

/// Evaluates Bessel `Jn` on [`Fp128`].
pub fn jn(n: c_int, x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Inf {
        return ZERO;
    }
    let abs_n = n.unsigned_abs();
    if abs_n == 0 {
        return j0(x);
    }
    if abs_n == 1 {
        return j1(if n < 0 { x.neg() } else { x });
    }
    let odd_neg = (n < 0) ^ x.neg;
    if x.kind == Kind::Zero {
        return if (abs_n & 1) != 0 && odd_neg {
            Fp128::zero(true)
        } else {
            ZERO
        };
    }
    let mut res = bessel_jn_fp(abs_n, x.abs());
    if odd_neg && (abs_n & 1) != 0 {
        res = res.neg();
    }
    signal_bessel_underflow(res)
}

/// Evaluates Bessel `Y0` on [`Fp128`] (`EDOM`/`ERANGE` via domain/pole helpers).
pub fn y0(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    // Signed zero is a pole (`−∞`, `FE_DIVBYZERO`/`ERANGE`), not a domain error.
    // Check `Zero` before `neg` so `y0(-0)` does not take the `x < 0` path.
    if x.kind == Kind::Zero {
        return pole_error(true);
    }
    if x.neg {
        return domain_error();
    }
    if x.kind == Kind::Inf {
        return ZERO;
    }
    bessel_y0_fp(x)
}

/// Evaluates Bessel `Y1` on [`Fp128`].
pub fn y1(x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    if x.kind == Kind::Zero {
        return pole_error(true);
    }
    if x.neg {
        return domain_error();
    }
    if x.kind == Kind::Inf {
        return ZERO;
    }
    bessel_y1_fp(x)
}

/// Evaluates Bessel `Yn` on [`Fp128`].
pub fn yn(n: c_int, x: Fp128) -> Fp128 {
    if x.kind == Kind::Nan {
        return x;
    }
    let abs_n = n.unsigned_abs();
    if x.kind == Kind::Zero {
        let neg = !(n < 0 && (abs_n & 1) != 0);
        return pole_error(neg);
    }
    if x.neg {
        return domain_error();
    }
    if x.kind == Kind::Inf {
        return ZERO;
    }
    if abs_n == 0 {
        return y0(x);
    }
    let mut cur = if abs_n == 1 {
        bessel_y1_fp(x)
    } else if abs_n > BESSEL_ORDER_ITER_CAP {
        // Forward recurrence would be O(|n|); for `n ≫ 1` and finite `x`,
        // `|Y_n|` overflows within far fewer than `BESSEL_ORDER_ITER_CAP`
        // steps. Keep a finite (possibly out-of-range) `Normal` so the
        // arch pack can honor downward / toward-zero → ±max.
        let mut y_prev = bessel_y0_fp(x);
        let mut y_cur = bessel_y1_fp(x);
        let two_over_x = div(TWO, x);
        for k in 1..BESSEL_ORDER_ITER_CAP {
            let next = sub(
                mul(mul(Fp128::from_i64(i64::from(k)), two_over_x), y_cur),
                y_prev,
            );
            y_prev = y_cur;
            y_cur = next;
            if y_cur.kind == Kind::Inf || (y_cur.kind == Kind::Normal && y_cur.exp > 20_000) {
                break;
            }
        }
        if y_cur.kind == Kind::Normal && y_cur.exp <= 20_000 {
            // Did not overflow in the capped climb: still past any finite
            // binary128 value for `n ≫ x`.
            y_cur = Fp128::from_parts(y_cur.neg, 20_000, 1u128 << 126);
        }
        y_cur
    } else {
        let mut y_prev = bessel_y0_fp(x);
        let mut y_cur = bessel_y1_fp(x);
        let two_over_x = div(TWO, x);
        for k in 1..abs_n {
            let next = sub(
                mul(mul(Fp128::from_i64(i64::from(k)), two_over_x), y_cur),
                y_prev,
            );
            y_prev = y_cur;
            y_cur = next;
            if y_cur.kind == Kind::Inf || (y_cur.kind == Kind::Normal && y_cur.exp > 20_000) {
                break;
            }
        }
        y_cur
    };
    if n < 0 && (abs_n & 1) != 0 {
        cur = cur.neg();
    }
    cur
}

/// Evaluates Bessel function `J0(x)`.
pub fn bessel_j0(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return 0.0;
    }
    if x == 0.0 {
        return 1.0;
    }
    if crate::math::f64_abs(x) < f64::from_bits(0x3c30_0000_0000_0000) {
        return 1.0 - core::hint::black_box(f64::from_bits(0x3c30_0000_0000_0000));
    }
    crate::math::fp128_to_f64_checked(bessel_jn_fp(0, Fp128::from_f64(x.abs())))
}

/// Evaluates Bessel function `Y0(x)`.
///
/// Does not set `errno`: C wrappers (`y0` / `y0f`) set `EDOM`/`ERANGE` via
/// thread-local `__errno_location`.
pub fn bessel_y0(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    if x == 0.0 {
        return fp_divbyzero_f64(true);
    }
    if x.is_infinite() {
        return 0.0;
    }
    crate::math::fp128_to_f64_checked(bessel_y0_fp(Fp128::from_f64(x)))
}

/// Evaluates Bessel function `J1(x)`.
pub fn bessel_j1(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return 0.0;
    }
    if x == 0.0 {
        return x;
    }
    if crate::math::f64_abs(x) < f64::from_bits(0x39b0_0000_0000_0000) {
        let half_x = 0.5 * x;
        return if half_x == 0.0 {
            fp_underflow_f64(x < 0.0)
        } else {
            crate::math::tiny_step(half_x, x > 0.0)
        };
    }
    let r = bessel_jn_fp(1, Fp128::from_f64(x.abs()));
    crate::math::fp128_to_f64_checked(if x.is_sign_negative() { r.neg() } else { r })
}

/// Evaluates Bessel function `Y1(x)`.
///
/// Does not touch process-global bound-tid errno; C wrappers set `EDOM`/`ERANGE`.
pub fn bessel_y1(x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    if x == 0.0 {
        return fp_divbyzero_f64(true);
    }
    if x.is_infinite() {
        return 0.0;
    }
    crate::math::fp128_to_f64_checked(bessel_y1_fp(Fp128::from_f64(x)))
}

/// Evaluates Bessel functions `(J0(x), Y0(x))` in 127-bit intermediate precision.
pub fn bessel_j0_y0(x: f64) -> (f64, f64) {
    (bessel_j0(x), bessel_y0(x))
}

/// Evaluates Bessel `J1(x)` and `Y1(x)`.
pub fn bessel_j1_y1(x: f64) -> (f64, f64) {
    (bessel_j1(x), bessel_y1(x))
}

/// Evaluates Bessel `jn(n, x)`.
pub fn bessel_jn(n: c_int, x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x.is_infinite() {
        return 0.0;
    }
    let abs_n = n.unsigned_abs();
    if abs_n == 0 {
        return bessel_j0(x);
    }
    if abs_n == 1 {
        return bessel_j1(if n < 0 { -x } else { x });
    }
    let odd_neg = (n < 0) ^ x.is_sign_negative();
    if x == 0.0 {
        return if (abs_n & 1) != 0 && odd_neg {
            -0.0
        } else {
            0.0
        };
    }
    let mut res = bessel_jn_fp(abs_n, Fp128::from_f64(x.abs()));
    if res.kind == Kind::Zero {
        return fp_underflow_f64(odd_neg && (abs_n & 1) != 0);
    }
    if odd_neg && (abs_n & 1) != 0 {
        res = res.neg();
    }
    crate::math::fp128_to_f64_checked(res)
}

/// Evaluates Bessel `yn(n, x)`.
///
/// Does not touch process-global bound-tid errno; C wrappers set `EDOM`/`ERANGE`.
/// Order iteration is capped via [`yn`] / `BESSEL_ORDER_ITER_CAP`.
pub fn bessel_yn(n: c_int, x: f64) -> f64 {
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 {
        return fp_invalid_f64(x);
    }
    let abs_n = n.unsigned_abs();
    if x == 0.0 {
        let neg = !(n < 0 && (abs_n & 1) != 0);
        return fp_divbyzero_f64(neg);
    }
    if x.is_infinite() {
        return 0.0;
    }
    if abs_n == 0 {
        return bessel_y0(x);
    }
    // Share the capped Fp128 recurrence (including huge-|n| availability path).
    crate::math::fp128_to_f64_checked(yn(n, Fp128::from_f64(x)))
}

fn bessel_sincos_chi(nu: u32, x_fp: Fp128) -> (Fp128, Fp128) {
    // χ = x − (2ν+1)π/4. Never form χ by subtracting the phase from a huge
    // `x` — `π/4` vanishes once `ulp(x) > phase`. Reduce `x`, then rotate by
    // `−ν·π/2` (quadrant from `ν mod 4`) and `−π/4`.
    let (s, c) = sincos(x_fp);
    let (s1, c1) = match nu % 4 {
        0 => (s, c),
        1 => (c.neg(), s),       // −π/2: sin' = −cos, cos' = sin
        2 => (s.neg(), c.neg()), // −π
        _ => (c, s.neg()),       // −3π/2: sin' = cos, cos' = −sin
    };
    // Fdlibm: sinχ = (s1−c1)/√2, cosχ = (s1+c1)/√2, but recover the cancelled
    // sum/diff via `−cos(2θ)/(s1∓c1)` so mid-range Y0 near J1 zeros stays
    // inside 9 ulp (float64x `0x2.67d558p+4`).
    let mut ss = sub(s1, c1);
    let mut cc = add(s1, c1);
    if x_fp.kind == Kind::Normal && x_fp.exp < 16_000 {
        // θ after the ν·π/2 rotate is still a translate of `x` by k·π/2, so
        // `cos(2θ) = ±cos(2x)` / `±sin(2x)`. For ν≡0 (mod 4), θ=x and
        // `−cos(2x)` is exact for the identity.
        // After ν·π/2 rotate, θ ≡ x + k·π/2. Then −cos(2θ) recovers
        // sinθ±cosθ: for k even, −cos(2θ)=−cos(2x); for k odd, =cos(2x).
        let two_x = scalbn(x_fp, 1);
        let z = if nu % 2 == 0 {
            cos(two_x).neg()
        } else {
            cos(two_x)
        };
        let sc = mul(s1, c1);
        if matches!(cmp(sc, ZERO), Some(core::cmp::Ordering::Less)) {
            cc = div(z, ss);
        } else {
            ss = div(z, cc);
        }
    }
    let h = scalbn(C_SQRT2, -1); // √2/2
    (mul(ss, h), mul(cc, h))
}

/// Moshier/Cephes `P0` numerator for `1/x ≤ 1/16` (glibc `e_j0l.c` `P16_IN`).
const BESSEL_J0Y0_P16_N: [Fp128; 10] = [
    Fp128::from_parts(true, -53, 0x6d9ffd321c034142ecffe6975763a439),
    Fp128::from_parts(true, -43, 0x65429e844a39c779f850ebf3a9b52a98),
    Fp128::from_parts(true, -34, 0x47447eb6e0d8422050a9f729c593b342),
    Fp128::from_parts(true, -27, 0x62d71862c727ff0dded8267a95b75f6b),
    Fp128::from_parts(true, -20, 0x490ab70fefd684d7d14cecd0fb28939e),
    Fp128::from_parts(true, -15, 0x746f0e3225f8dcddaa523e775e0229a3),
    Fp128::from_parts(true, -10, 0x60d0c3196d3c68b77f3383c052470e70),
    Fp128::from_parts(true, -6, 0x4d1f6814cafff88be0ab61cc95c3f116),
    Fp128::from_parts(true, -4, 0x6284d483ff97891cc4997187baa2346a),
    Fp128::from_parts(true, -3, 0x4119647cd09c9d4aae136317ba55fbf4),
];
/// Moshier/Cephes `P0` denominator for `1/x ≤ 1/16` (`P16_ID`; leading 1 omitted).
const BESSEL_J0Y0_P16_D: [Fp128; 10] = [
    Fp128::from_parts(false, -49, 0x6171c49e51ca011f0b8e224deb45451d),
    Fp128::from_parts(false, -39, 0x5a292f76f7aa7947eba20298ab545c07),
    Fp128::from_parts(false, -31, 0x7f41b1b85063ff2f8b3465f6a8f2952d),
    Fp128::from_parts(false, -23, 0x58a3c9205b8655724a8610bd2def569d),
    Fp128::from_parts(false, -16, 0x41fffd09791c0fe31d1057697f75d5b3),
    Fp128::from_parts(false, -11, 0x6a9ecaedb08ab0f1a888ea80bf496c44),
    Fp128::from_parts(false, -6, 0x5ae69ea8bbdb7d514e3711c0f889d54a),
    Fp128::from_parts(false, -2, 0x4c3601716c9b49a98638b8ef873e6de6),
    Fp128::from_parts(false, 0, 0x6db0774c63da83a0a98668c6b3c89336),
    Fp128::from_parts(false, 1, 0x6768e0597e5022cd3ec21ccc0520474e),
];
/// Moshier/Cephes `Q0` numerator for `1/x ≤ 1/16` (`Q16_IN`).
const BESSEL_J0Y0_Q16_N: [Fp128; 11] = [
    Fp128::from_parts(false, -59, 0x56770fd54f151531da22edf42fb9e646),
    Fp128::from_parts(false, -49, 0x601fc135714c77efa57d347af4585fed),
    Fp128::from_parts(false, -40, 0x52ec70108ce84a1a7917864bc0f27d29),
    Fp128::from_parts(false, -32, 0x481308f13dc6553b9c75961fd8ba3714),
    Fp128::from_parts(false, -25, 0x44a7301badce4415d58afe4d8696c995),
    Fp128::from_parts(false, -19, 0x492178c1f969bfc5b0f3e7dc52b89f90),
    Fp128::from_parts(false, -14, 0x555a894b56b1a844c18d7afa714cadbb),
    Fp128::from_parts(false, -10, 0x667de6789e1b9255b47b3f0437c0f31e),
    Fp128::from_parts(false, -7, 0x6f04063b304f492c751effd752a072ee),
    Fp128::from_parts(false, -5, 0x507256ae0830ebb243233db68fa8e22e),
    Fp128::from_parts(false, -7, 0x5ac22db6029d76ef04dcc1aa9876baed),
];
/// Moshier/Cephes `Q0` denominator for `1/x ≤ 1/16` (`Q16_ID`; leading 1 omitted).
const BESSEL_J0Y0_Q16_D: [Fp128; 10] = [
    Fp128::from_parts(false, -55, 0x49c8960b5b607f50164d97dacecb60cf),
    Fp128::from_parts(false, -45, 0x523fd063627a8edf82b798ea0a0d28c3),
    Fp128::from_parts(false, -36, 0x47419a29b7803785eb867105024138c6),
    Fp128::from_parts(false, -29, 0x7cb42e6445e9587fb2e55694e153f139),
    Fp128::from_parts(false, -22, 0x7816e6b62eb90d3dde01d88b6c98c04b),
    Fp128::from_parts(false, -15, 0x41252fca0dc65c8238d5abded1e8a2ee),
    Fp128::from_parts(false, -10, 0x4e871e6f2b4f998e41910397221fe6b0),
    Fp128::from_parts(false, -6, 0x64309952b3226ed53363a9fd5ab4b2c8),
    Fp128::from_parts(false, -3, 0x7b0bb04ce6faebf0c0be9613e4f6a925),
    Fp128::from_parts(false, -1, 0x797c218c9acced52ac57992953f32898),
];

/// Horner `P[n] x^n + … + P[0]` (glibc `neval`).
fn poly_neval(x: Fp128, p: &[Fp128]) -> Fp128 {
    let mut i = p.len() - 1;
    let mut y = p[i];
    while i > 0 {
        i -= 1;
        y = add(mul(y, x), p[i]);
    }
    y
}

/// Horner `x^(n+1) + P[n] x^n + … + P[0]` (glibc `deval`; monic leading 1).
fn poly_deval(x: Fp128, p: &[Fp128]) -> Fp128 {
    let mut i = p.len() - 1;
    let mut y = add(x, p[i]);
    while i > 0 {
        i -= 1;
        y = add(mul(y, x), p[i]);
    }
    y
}

/// Fdlibm-refined `sin x − cos x` and `sin x + cos x` for the `X = x − π/4` form.
fn bessel_ss_cc_pio4(x: Fp128) -> (Fp128, Fp128) {
    let (s, c) = sincos(x);
    let mut ss = sub(s, c);
    let mut cc = add(s, c);
    if x.kind == Kind::Normal && x.exp < 16_000 {
        let z = cos(scalbn(x, 1)).neg();
        if matches!(cmp(mul(s, c), ZERO), Some(core::cmp::Ordering::Less)) {
            cc = div(z, ss);
        } else {
            ss = div(z, cc);
        }
    }
    (ss, cc)
}

/// Moshier `P0(x)`, `Q0(x)` for `x ≥ 16` (`1/x ≤ 1/16`).
///
/// `P0 = 1 + z R_p(z)`, `Q0 = z/x R_q(z) − 1/(8x)` with `z = 1/x²`.
fn moshier_p0q0_xge16(x: Fp128) -> (Fp128, Fp128) {
    let xinv = div(ONE, x);
    let z = mul(xinv, xinv);
    let rp = div(
        poly_neval(z, &BESSEL_J0Y0_P16_N),
        poly_deval(z, &BESSEL_J0Y0_P16_D),
    );
    let rq = div(
        poly_neval(z, &BESSEL_J0Y0_Q16_N),
        poly_deval(z, &BESSEL_J0Y0_Q16_D),
    );
    let p = add(ONE, mul(z, rp));
    let q = sub(mul(mul(z, xinv), rq), mul(Fp128::from_f64(0.125), xinv));
    (p, q)
}

/// Asymptotic `J0`/`Y0` via Moshier P0/Q0 + fdlibm `ss`/`cc` (glibc `e_j0l.c`).
fn bessel_j0_asym_moshier(x: Fp128) -> Fp128 {
    // `x > 2^256`: P0→1, Q0→0 ⇒ `J0 ≈ 1/√(πx) · (sin+cos)`.
    if x.exp > 256 {
        let (_ss, cc) = bessel_ss_cc_pio4(x);
        return mul(div(C_INV_SQRT_PI, sqrt(x)), cc);
    }
    let (p, q) = moshier_p0q0_xge16(x);
    let (ss, cc) = bessel_ss_cc_pio4(x);
    mul(div(C_INV_SQRT_PI, sqrt(x)), sub(mul(p, cc), mul(q, ss)))
}

fn bessel_y0_asym_moshier(x: Fp128) -> Fp128 {
    if x.exp > 256 {
        let (ss, _cc) = bessel_ss_cc_pio4(x);
        return mul(div(C_INV_SQRT_PI, sqrt(x)), ss);
    }
    let (p, q) = moshier_p0q0_xge16(x);
    let (ss, cc) = bessel_ss_cc_pio4(x);
    mul(div(C_INV_SQRT_PI, sqrt(x)), add(mul(p, ss), mul(q, cc)))
}

fn hankel_pq(nu: u32, x: Fp128) -> (Fp128, Fp128) {
    // Asymptotic expansion: P_nu(x), Q_nu(x) for large x >= 28
    let mu = 4.0 * f64::from(nu) * f64::from(nu);
    let fmu = Fp128::from_f64(mu);
    let eight_x = scalbn(x, 3);
    let inv_64x2 = div(ONE, mul(eight_x, eight_x));

    let mut term = ONE;
    let mut p = ONE;
    let mut q = ZERO;
    let mut k = 1i64;
    // Start Q with first term (mu - 1) / (8x)
    let first_q = div(sub(fmu, ONE), eight_x);
    q = add(q, first_q);
    let mut q_term = first_q;
    let mut p_term = ONE;
    // Asymptotic series: take terms while they shrink, then stop (further terms
    // diverge). Cap at 80 so mid-range `x≈30…200` can still reach a 9-ulp bar.
    let mut prev_pexp = i32::MAX;
    while k <= 80 {
        let odd1 = Fp128::from_i64(4 * k - 3);
        let odd2 = Fp128::from_i64(4 * k - 1);
        let f1 = sub(fmu, mul(odd1, odd1));
        let f2 = sub(fmu, mul(odd2, odd2));
        let denom_p = Fp128::from_i64((2 * k - 1) * (2 * k));
        let next_p = div(mul(mul(p_term, mul(f1, f2)), inv_64x2), denom_p).neg();
        // Optimal truncation: stop before the term magnitude grows.
        if next_p.kind != Kind::Zero && next_p.exp > prev_pexp {
            break;
        }
        p_term = next_p;
        p = add(p, p_term);

        let odd3 = Fp128::from_i64(4 * k + 1);
        let f3 = sub(fmu, mul(odd3, odd3));
        let denom_q = Fp128::from_i64((2 * k) * (2 * k + 1));
        q_term = div(mul(mul(q_term, mul(f2, f3)), inv_64x2), denom_q).neg();
        q = add(q, q_term);
        let _ = term;
        term = p_term;
        if p_term.kind == Kind::Zero || p_term.exp < -130 {
            break;
        }
        prev_pexp = p_term.exp;
        k += 1;
    }
    (p, q)
}

/// Max Bessel order for O(|n|) recurrence/series budgets. Beyond this, `J_n(x)`
/// either underflows (`n ≫ x`) or is taken via the large-`x` Hankel path so a
/// caller-controlled `n ≈ 2³¹` cannot hang the process.
const BESSEL_ORDER_ITER_CAP: u32 = 1_000_000;

fn bessel_jn_fp(n: u32, x: Fp128) -> Fp128 {
    if x.kind == Kind::Inf {
        return ZERO;
    }
    if x.kind == Kind::Zero {
        return if n == 0 { ONE } else { ZERO };
    }
    // Availability: huge order with `n > |x|` ⇒ `|J_n|` underflows to zero.
    if n > BESSEL_ORDER_ITER_CAP {
        let xf = x.to_f64().abs();
        if f64::from(n) > xf {
            return ZERO;
        }
        // `n ≤ |x|` and both enormous ⇒ Hankel mid/large-`x` regime (`|x| ≥ n > cap`).
        let (p, q) = hankel_pq(n, x);
        let (s, c) = bessel_sincos_chi(n, x);
        let scale = sqrt(div(TWO, mul(C_PI, x)));
        return mul(scale, sub(mul(p, c), mul(q, s)));
    }
    // Power series cancels once `|x|` is large (e.g. `j0(65)`); Hankel at the
    // series edge (`x = 8`) is still too rough for a 9-ulp bar. Keep the
    // classical fdlibm-style handoff at 28: series below, Hankel/Miller above.
    let series_lim = Fp128::from_i64(28);
    if cmp(x, series_lim) == Some(core::cmp::Ordering::Less) {
        let xh = scalbn(x, -1);
        let xh2 = mul(xh, xh);
        let mut init = ONE;
        for j in 1..=n {
            init = div(mul(init, xh), Fp128::from_i64(i64::from(j)));
            if init.kind == Kind::Zero {
                return ZERO;
            }
        }
        let mut term = init;
        let mut sum = init;
        for k in 1..=200u32 {
            let denom = mul(
                Fp128::from_i64(i64::from(k)),
                Fp128::from_i64(i64::from(n + k)),
            );
            term = div(mul(term, xh2), denom).neg();
            sum = add(sum, term);
            if term.kind == Kind::Zero || term.exp < sum.exp - 130 {
                break;
            }
        }
        return sum;
    }
    // Hankel for `n ≤ 1` once past the series window (Miller's even-sum
    // normalization is weaker than a long P/Q expansion for `J0`/`J1` mid-range),
    // and whenever `|x|` dominates `n` (avoids O(|x|) Miller for e.g. `jn(2, 1e20)`).
    let xf = x.to_f64().abs();
    if n <= 1 || xf > f64::from(n) * 2.0 + 100.0 {
        if n == 0 {
            return bessel_j0_asym_moshier(x);
        }
        let (p, q) = hankel_pq(n, x);
        let (s, c) = bessel_sincos_chi(n, x);
        let scale = sqrt(div(TWO, mul(C_PI, x)));
        return mul(scale, sub(mul(p, c), mul(q, s)));
    }
    // Miller backward recurrence when n is comparable to x (both moderate).
    // Cap `m_top` so a huge `x.to_f64() as u32` (saturates at u32::MAX) cannot
    // schedule ~2³² iterations.
    let x_steps = if xf.is_finite() && xf > 0.0 {
        (xf as u32).min(BESSEL_ORDER_ITER_CAP)
    } else {
        0
    };
    let m_top = n
        .max(x_steps)
        .saturating_add(80)
        .min(BESSEL_ORDER_ITER_CAP.saturating_add(80));
    let two_over_x = div(TWO, x);
    let mut b_next = ZERO;
    let mut b_cur = ONE;
    let mut jn_unnorm = ZERO;
    let mut sum_even = ZERO;
    for k in (1..=m_top).rev() {
        let b_prev = sub(
            mul(mul(Fp128::from_i64(i64::from(k)), two_over_x), b_cur),
            b_next,
        );
        b_next = b_cur;
        b_cur = b_prev;
        if k - 1 == n {
            jn_unnorm = b_cur;
        }
        if ((k - 1) & 1) == 0 && (k - 1) > 0 {
            sum_even = add(sum_even, b_cur);
        }
        if b_cur.exp > 5000 {
            b_cur = scalbn(b_cur, -4000);
            b_next = scalbn(b_next, -4000);
            jn_unnorm = scalbn(jn_unnorm, -4000);
            sum_even = scalbn(sum_even, -4000);
        }
    }
    let norm = add(b_cur, scalbn(sum_even, 1));
    div(jn_unnorm, norm)
}

const C_EULER_GAMMA: Fp128 =
    Fp128::from_parts(false, -1, 0x49e2_33f1_bed8_63d2_68df_1fc0_80a9_65ab);

fn bessel_y0_fp(x: Fp128) -> Fp128 {
    if x.kind == Kind::Inf {
        return ZERO;
    }
    // Match `J0`: Neumann series below 28; Moshier P0/Q0 above (truncated
    // Hankel alone is ~142 ulp near the first J1 zero on float64x).
    if cmp(x, Fp128::from_i64(28)) != Some(core::cmp::Ordering::Less) {
        return bessel_y0_asym_moshier(x);
    }
    // Y0(x) = (2/pi) * (ln(x/2) + gamma) * J0(x) - (2/pi) * sum_{k>=1} (-1)^k H_k (x/2)^(2k)/(k!)^2
    let xh = scalbn(x, -1);
    let xh2 = mul(xh, xh);
    let mut j_term = ONE;
    let mut j0 = ONE;
    let mut h_k = ZERO;
    let mut s_sum = ZERO;
    for k in 1..=200i64 {
        let fk = Fp128::from_i64(k);
        h_k = add(h_k, div(ONE, fk));
        j_term = div(mul(j_term, xh2), mul(fk, fk)).neg();
        j0 = add(j0, j_term);
        s_sum = add(s_sum, mul(j_term, h_k));
        if j_term.kind == Kind::Zero || j_term.exp < -130 {
            break;
        }
    }
    let first = mul(add(log(xh), C_EULER_GAMMA), j0);
    mul(C_2_PI, sub(first, s_sum))
}

fn bessel_y1_fp(x: Fp128) -> Fp128 {
    if x.kind == Kind::Inf {
        return ZERO;
    }
    if cmp(x, Fp128::from_i64(28)) != Some(core::cmp::Ordering::Less) {
        let (p, q) = hankel_pq(1, x);
        let (s, c) = bessel_sincos_chi(1, x);
        let scale = sqrt(div(TWO, mul(C_PI, x)));
        let (ps_h, ps_l) = mul_dd(p, s);
        let (qc_h, qc_l) = mul_dd(q, c);
        let comb = add(add(ps_h, qc_h), add(ps_l, qc_l));
        return mul(scale, comb);
    }
    // Standard Neumann series for Y1 (avoids Wronskian division near J0 zeros).
    let xh = scalbn(x, -1);
    let xh2 = mul(xh, xh);
    let j1 = bessel_jn_fp(1, x);
    let mut term = xh;
    let mut sum = mul(term, ONE);
    let mut h_k = ZERO;
    for k in 1..=200i64 {
        let fk = Fp128::from_i64(k);
        let fk1 = Fp128::from_i64(k + 1);
        h_k = add(h_k, div(ONE, fk));
        let h_k1 = add(h_k, div(ONE, fk1));
        term = div(mul(term, xh2), mul(fk, fk1)).neg();
        sum = add(sum, mul(term, add(h_k, h_k1)));
        if term.kind == Kind::Zero || term.exp < -130 {
            break;
        }
    }
    let main = sub(mul(add(log(xh), C_EULER_GAMMA), j1), scalbn(sum, -1));
    let lead = div(ONE, x);
    mul(C_2_PI, sub(main, lead))
}

/// Evaluates `fdiml(x, y)` using round-to-nearest-even.
pub fn ldbl_fdim(x: LongDouble, y: LongDouble) -> LongDouble {
    ldbl_fdim_mode(x, y, RoundMode::ToNearest)
}

/// Evaluates `fdiml(x, y)` under rounding direction `mode`.
pub fn ldbl_fdim_mode(x: LongDouble, y: LongDouble, mode: RoundMode) -> LongDouble {
    if x.is_nan || y.is_nan {
        return if x.is_nan { x } else { y };
    }
    let fx = Fp128::from_ldbl(x);
    let fy = Fp128::from_ldbl(y);
    if cmp(fx, fy) != Some(core::cmp::Ordering::Greater) {
        return LongDouble::zero(false);
    }
    if fx.kind == Kind::Inf || fy.kind == Kind::Inf {
        return LongDouble::infinity(false);
    }
    if fx.kind == Kind::Zero {
        return LongDouble { neg: false, ..y };
    }
    if fy.kind == Kind::Zero {
        return x;
    }

    let b = fy.neg();
    let (hi, lo) = if cmp_abs(fx, b) != core::cmp::Ordering::Less {
        (fx, b)
    } else {
        (b, fx)
    };
    let diff = hi.exp - lo.exp;
    let (sig, exp2, sticky) = if diff > 132 {
        if hi.neg == lo.neg {
            (hi.mant, hi.exp - 126, true)
        } else if hi.mant == (1u128 << 126) {
            ((1u128 << 127) - 1, hi.exp - 1 - 126, true)
        } else {
            (hi.mant - 1, hi.exp - 126, true)
        }
    } else {
        let d = diff as u32;
        let hi_hi = hi.mant;
        let (lo_hi, lo_lo, extra_sticky) = if d == 0 {
            (lo.mant, 0u128, false)
        } else if d < 128 {
            (lo.mant >> d, lo.mant << (128 - d), false)
        } else {
            let s = d - 128;
            let stk = s > 0 && (lo.mant & ((1u128 << s) - 1)) != 0;
            (0u128, lo.mant >> s, stk)
        };
        let (mut r_hi, mut r_lo, extra) = if hi.neg == lo.neg {
            (hi_hi + lo_hi, lo_lo, extra_sticky)
        } else {
            let (dl, b1) = 0u128.overflowing_sub(lo_lo);
            let (dl2, b2) = dl.overflowing_sub(u128::from(extra_sticky));
            let dh = hi_hi - lo_hi - u128::from(b1 || b2);
            (dh, dl2, extra_sticky)
        };
        if r_hi == 0 && r_lo == 0 {
            return LongDouble::zero(false);
        }
        let mut exp = hi.exp;
        if r_hi == 0 {
            r_hi = r_lo;
            r_lo = 0;
            exp -= 128;
        }
        let lz = r_hi.leading_zeros() as i32;
        if lz > 1 {
            let sh = (lz - 1) as u32;
            r_hi = (r_hi << sh) | (r_lo >> (128 - sh));
            r_lo <<= sh;
            exp -= sh as i32;
        }
        (r_hi, exp - 126, r_lo != 0 || extra)
    };

    let (val, range_err, inexact) = pack_ldbl_mode(false, sig, exp2, sticky, mode);
    if range_err {
        if val.is_inf || exp2 > 0 {
            overflow_error(false);
        } else {
            let _ = fp_underflow_f64(false);
        }
    } else if inexact {
        raise_inexact_f64();
    }
    val
}

/// Evaluates `fmaxl(x, y)`.
///
/// Signaling NaN → `FE_INVALID` + quiet NaN (TS 18661-1 / glibc). Quiet NaN is
/// discarded when the other operand is numeric.
pub fn ldbl_fmax(x: LongDouble, y: LongDouble) -> LongDouble {
    let a = Fp128::from_ldbl(x);
    let b = Fp128::from_ldbl(y);
    if is_signaling_nan(a) || is_signaling_nan(b) {
        let _ = crate::math::fp_invalid_f64(1.0);
        return LongDouble::nan(false);
    }
    if x.is_nan {
        return y;
    }
    if y.is_nan {
        return x;
    }
    if x.is_zero && y.is_zero {
        return if !x.neg { x } else { y };
    }
    if cmp(a, b) != Some(core::cmp::Ordering::Less) {
        x
    } else {
        y
    }
}

/// Evaluates `fminl(x, y)`.
///
/// Signaling-NaN rules match [`ldbl_fmax`].
pub fn ldbl_fmin(x: LongDouble, y: LongDouble) -> LongDouble {
    let a = Fp128::from_ldbl(x);
    let b = Fp128::from_ldbl(y);
    if is_signaling_nan(a) || is_signaling_nan(b) {
        let _ = crate::math::fp_invalid_f64(1.0);
        return LongDouble::nan(false);
    }
    if x.is_nan {
        return y;
    }
    if y.is_nan {
        return x;
    }
    if x.is_zero && y.is_zero {
        return if x.neg { x } else { y };
    }
    if cmp(a, b) != Some(core::cmp::Ordering::Greater) {
        x
    } else {
        y
    }
}

/// Evaluates `frexpl(x)` returning `(mantissa in [0.5, 1), exp)`.
pub fn ldbl_frexp(x: LongDouble) -> (LongDouble, c_int) {
    if x.is_nan || x.is_inf || x.is_zero || x.sig == 0 {
        return (x, 0);
    }
    let f = Fp128::from_ldbl(x);
    let e = f.exp + 1;
    let m = Fp128::from_parts(f.neg, -1, f.mant).to_ldbl();
    (m, e)
}

/// Evaluates `modfl(x)` returning `(frac, int_part)`.
pub fn ldbl_modf(x: LongDouble) -> (LongDouble, LongDouble) {
    if x.is_nan || x.is_inf {
        return (if x.is_nan { x } else { LongDouble::zero(x.neg) }, x);
    }
    let f = Fp128::from_ldbl(x);
    let i = trunc(f);
    let frac = if cmp(f, i) == Some(core::cmp::Ordering::Equal) {
        Fp128::zero(x.neg)
    } else {
        sub(f, i)
    };
    (frac.to_ldbl(), i.to_ldbl())
}

/// Evaluates `ilogbl(x)`.
pub fn ldbl_ilogb(x: LongDouble) -> c_int {
    // Same `FP_ILOGB*` policy as [`crate::math::ilogb`].
    #[cfg(target_arch = "aarch64")]
    const FP_ILOGB0: c_int = -i32::MAX;
    #[cfg(target_arch = "aarch64")]
    const FP_ILOGBNAN: c_int = i32::MAX;
    #[cfg(target_arch = "x86_64")]
    const FP_ILOGB0: c_int = i32::MIN;
    #[cfg(target_arch = "x86_64")]
    const FP_ILOGBNAN: c_int = i32::MIN;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    const FP_ILOGB0: c_int = -i32::MAX;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    const FP_ILOGBNAN: c_int = i32::MAX;

    if x.is_nan {
        let _ = domain_error();
        return FP_ILOGBNAN;
    }
    if x.is_inf {
        let _ = domain_error();
        return i32::MAX;
    }
    if x.is_zero || x.sig == 0 {
        let _ = domain_error();
        return FP_ILOGB0;
    }
    Fp128::from_ldbl(x).exp
}

/// Evaluates `logbl(x)`.
pub fn ldbl_logb(x: LongDouble) -> LongDouble {
    if x.is_nan {
        return x;
    }
    if x.is_inf {
        return LongDouble::infinity(false);
    }
    if x.is_zero || x.sig == 0 {
        let _ = pole_error(true);
        return LongDouble::infinity(true);
    }
    Fp128::from_i64(i64::from(Fp128::from_ldbl(x).exp)).to_ldbl()
}

/// Parses quiet NaN `nanl(tagp)`.
pub fn ldbl_nan_from_bytes(tag: Option<&[u8]>) -> LongDouble {
    let payload = match tag {
        Some(b) if !b.is_empty() => {
            let p = crate::strtol::parse_u64_slice(b, 0, false);
            if p.consumed == b.len() {
                u128::from(p.value)
            } else {
                0
            }
        }
        _ => 0,
    };
    LongDouble {
        neg: false,
        is_zero: false,
        is_inf: false,
        is_nan: true,
        // Quiet bit at 111; payload in the lower bits (matches `strtold`).
        sig: (1u128 << 111) | (payload & ((1u128 << 111) - 1)),
        exp2: 0,
    }
}

/// Evaluates `nextafterl(x, y)` / `nexttowardl(x, y)` on an already-decoded value.
///
/// Decoding quiets a signaling NaN. Call [`ldbl_nextafter_signaled`] with the
/// signaling bits taken from the raw encoding, or, for IEEE binary128, apply
/// [`crate::classify::nextafter_f128`] to those bits before decoding.
pub fn ldbl_nextafter(x: LongDouble, y: LongDouble) -> LongDouble {
    ldbl_nextafter_signaled(x, y, false, false)
}

/// [`ldbl_nextafter`] plus signaling-NaN flags from the raw operand encoding.
///
/// `x_snan` and `y_snan` are the results of the architecture signaling test
/// on the bits before `from_raw_u128` / `from_x87_bytes`. A signaling operand
/// raises `FE_INVALID`. The returned NaN is quiet.
pub fn ldbl_nextafter_signaled(
    x: LongDouble,
    y: LongDouble,
    x_snan: bool,
    y_snan: bool,
) -> LongDouble {
    if x_snan || y_snan {
        let _ = fp_invalid_f64(1.0);
    }
    if x.is_nan || y.is_nan {
        return if x.is_nan { x } else { y };
    }
    let fx = Fp128::from_ldbl(x);
    let fy = Fp128::from_ldbl(y);
    let Some(ord) = cmp(fx, fy) else {
        return LongDouble::nan(false);
    };
    if ord == core::cmp::Ordering::Equal {
        return y;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // Same step as `nextafterf128`. Signaling NaNs never reach here:
        // `to_raw_u128` only emits a quiet NaN, and those returned above.
        let step = crate::classify::nextafter_f128(
            crate::ldbl::to_raw_u128(x),
            crate::ldbl::to_raw_u128(y),
        );
        if step.invalid {
            let _ = fp_invalid_f64(1.0);
        }
        let neg = (step.bits >> 127) != 0;
        if step.overflow {
            overflow_error(neg);
        } else if step.underflow {
            let _ = fp_underflow_f64(neg);
        }
        crate::ldbl::from_raw_u128(step.bits)
    }

    #[cfg(target_arch = "x86_64")]
    {
        if !x.is_inf && (x.is_zero || x.sig == 0) {
            let _ = fp_underflow_f64(y.neg);
            return LongDouble {
                neg: y.neg,
                is_zero: false,
                is_inf: false,
                is_nan: false,
                sig: 1,
                exp2: 1 - 16383 - 63,
            };
        }
        let bytes = crate::ldbl::to_x87_bytes(x);
        let mut sig = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let hi = u16::from_le_bytes([bytes[8], bytes[9]]);
        let sign = hi & 0x8000;
        let mut exp = hi & 0x7fff;
        let away = (fx.neg && ord == core::cmp::Ordering::Greater)
            || (!fx.neg && ord == core::cmp::Ordering::Less);
        if away {
            if sig == u64::MAX {
                exp += 1;
                sig = 1u64 << 63;
            } else {
                sig += 1;
                if exp == 0 && (sig & (1u64 << 63)) != 0 {
                    exp = 1;
                }
            }
        } else if exp == 0 {
            sig -= 1;
        } else if sig == (1u64 << 63) {
            if exp == 1 {
                exp = 0;
                sig = (1u64 << 63) - 1;
            } else {
                exp -= 1;
                sig = u64::MAX;
            }
        } else {
            sig -= 1;
        }
        if exp >= 0x7fff {
            overflow_error(x.neg);
        } else if exp == 0 {
            let _ = fp_underflow_f64(x.neg);
        }
        let mut out = [0u8; 10];
        out[..8].copy_from_slice(&sig.to_le_bytes());
        out[8..10].copy_from_slice(&(sign | exp).to_le_bytes());
        crate::ldbl::from_x87_bytes(out)
    }
}

/// Evaluates `nexttoward(double x, long double y)`.
pub fn f64_nexttoward(x: f64, y: LongDouble) -> f64 {
    if x.is_nan() || y.is_nan {
        return if x.is_nan() {
            x + x
        } else {
            Fp128::from_ldbl(y).to_f64()
        };
    }
    let fx = Fp128::from_f64(x);
    let fy = Fp128::from_ldbl(y);
    match cmp(fx, fy) {
        None => f64::NAN,
        Some(core::cmp::Ordering::Equal) => {
            if x == 0.0 {
                if y.neg { -0.0 } else { 0.0 }
            } else {
                x
            }
        }
        Some(core::cmp::Ordering::Less) => crate::math::nextafter(x, f64::INFINITY),
        Some(core::cmp::Ordering::Greater) => crate::math::nextafter(x, f64::NEG_INFINITY),
    }
}

/// Evaluates `nexttowardf(float x, long double y)`.
pub fn f32_nexttoward(x: f32, y: LongDouble) -> f32 {
    if x.is_nan() || y.is_nan {
        return if x.is_nan() { x + x } else { f32::NAN };
    }
    let fx = Fp128::from_f64(f64::from(x));
    let fy = Fp128::from_ldbl(y);
    match cmp(fx, fy) {
        None => f32::NAN,
        Some(core::cmp::Ordering::Equal) => {
            if x == 0.0 {
                if y.neg { -0.0 } else { 0.0 }
            } else {
                x
            }
        }
        Some(core::cmp::Ordering::Less) => crate::math::nextafterf(x, f32::INFINITY),
        Some(core::cmp::Ordering::Greater) => crate::math::nextafterf(x, f32::NEG_INFINITY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_near_128(a: Fp128, b: Fp128, tol_exp: i32) {
        let diff = sub(a, b);
        assert!(
            diff.kind == Kind::Zero || diff.exp < tol_exp,
            "expected difference exp < {tol_exp}, got {:?} ({:?} vs {:?})",
            diff,
            a,
            b
        );
    }

    #[test]
    fn fp128_constants_and_basic_ops_match_high_precision() {
        let two_sqrt = sqrt(TWO);
        assert_near_128(two_sqrt, C_SQRT2, -123);
        let three_sqrt = sqrt(Fp128::from_i64(3));
        assert_near_128(three_sqrt, C_SQRT3, -123);
        let ln2_calc = log(TWO);
        assert_near_128(ln2_calc, C_LN2, -123);
        let ln10_calc = log(Fp128::from_i64(10));
        assert_near_128(ln10_calc, C_LN10, -123);
        let tan_pi12 = sub(TWO, three_sqrt);
        assert_near_128(tan_pi12, C_TAN_PI12, -123);

        // Verify `exp`, `log`, `sin`, `cos`, `tgamma` at 120+ bits.
        let s = sincos(C_PI_6);
        assert_near_128(s.0, HALF, -122);
        assert_near_128(s.1, scalbn(three_sqrt, -1), -122);
        assert_near_128(log(exp(ONE)), ONE, -122);
        assert_near_128(tgamma(Fp128::from_i64(6)), Fp128::from_i64(120), -125);
        // Verify non-integer Stirling evaluation: Gamma(2.5) = 0.75 * sqrt(pi)
        let gamma_2_5 = tgamma(add(TWO, HALF));
        let expected_2_5 = mul(
            div(Fp128::from_i64(3), Fp128::from_i64(4)),
            div(TWO, C_2_SQRT_PI),
        );
        assert_near_128(gamma_2_5, expected_2_5, -116);

        let (j0, y0) = bessel_j0_y0(2.0);
        assert!((j0 - 0.223_890_779_141_235_67).abs() < 1e-14);
        assert!((y0 - 0.510_375_672_649_745_1).abs() < 1e-14);
        let (j1, y1) = bessel_j1_y1(2.0);
        assert!((j1 - 0.576_724_807_756_873_4).abs() < 1e-14);
        assert!((y1 + 0.107_032_431_540_937_56).abs() < 1e-14);
    }

    #[test]
    fn fmod_large_argument_stays_below_modulus() {
        let two_pi = scalbn(C_PI, 1);
        let huge = Fp128::from_parts(false, 64, 1u128 << 126); // 2^64
        let r = fmod(huge, two_pi);
        assert_eq!(r.kind, Kind::Normal);
        assert_eq!(cmp_abs(r, two_pi), core::cmp::Ordering::Less);
        let s = sin(huge);
        assert_eq!(s.kind, Kind::Normal);
        assert_eq!(cmp_abs(s, ONE), core::cmp::Ordering::Less);
    }

    #[test]
    fn mul_dd_matches_mul_to_working_precision() {
        let a = Fp128::from_i64(1_000_003);
        let b = C_PI_2_HI;
        let (hi, lo) = mul_dd(a, b);
        let single = mul(a, b);
        let recon = add(hi, lo);
        assert_near_128(recon, single, -120);
        // `hi` alone should already be within 1 ULP of the rounded product.
        assert_near_128(hi, single, single.exp - 125);
        let _ = lo;
    }

    #[test]
    fn sin_large_and_medium_args_stay_bounded() {
        // Medium (~2^16) and large (~2^64, ~2^1020) must reduce into [-1, 1].
        // 0x6.e23688p+16 → normalized mant @ exp 18; 0x3.3dep+1020 → exp 1021.
        let cases: [(Fp128, &str); 5] = [
            (
                Fp128::from_parts(true, 18, 0x6e23_6880_0000_0000_0000_0000_0000_0000),
                "2^16-ish",
            ),
            (Fp128::from_parts(true, 64, 1u128 << 126), "2^64"),
            (
                Fp128::from_parts(true, 1021, 0x67bc_641e_d7d0_fc00_0000_0000_0000_0000),
                "2^1020-ish",
            ),
            (
                Fp128::from_f64(f64::from_bits(0xc7ef_ffff_e000_0000)),
                "0xf.fffffp+124",
            ),
            (
                Fp128::from_f64(f64::from_bits(0x47f0_0000_0000_0000)),
                "0x1p+128",
            ),
        ];
        for (x, label) in cases {
            let (_n, y0, _y1) = rem_pio2(x);
            assert!(
                cmp_abs(y0, C_PI_4) != core::cmp::Ordering::Greater,
                "{label}: rem_pio2 residual too large: {y0:?}"
            );
            let s = sin(x);
            assert_eq!(s.kind, Kind::Normal, "{label}: sin({x:?})");
            assert!(
                cmp_abs(s, ONE) != core::cmp::Ordering::Greater,
                "{label}: |sin| > 1: {s:?}"
            );
        }
    }

    #[test]
    fn sin_of_pi_is_tiny() {
        let s = sin(C_PI);
        assert_eq!(s.kind, Kind::Normal);
        // Residual after argument reduction must be far below 2^-100.
        assert!(s.exp < -100, "sin(π) exp {}", s.exp);
    }

    #[test]
    fn rem_pio2_large_keeps_huge_doubles_in_range() {
        // Full-width binary128 Payne–Hanek (not the f64 core): `n` is only the
        // quadrant, so the contract is a residual in `[-π/4, π/4]` and a
        // bounded `sin` — including exact-`f64` bit patterns used by float64x.
        let samples: [f64; 3] = [
            -2.0f64.powi(300),
            -3.241_885_492_123e307, // ~0x3.3dep+1020
            f64::from_bits(0xc7ef_ffff_e000_0000), // -0xf.fffffp+124
        ];
        for &xf in &samples {
            if !xf.is_finite() {
                continue;
            }
            let x = Fp128::from_f64(xf);
            assert!(
                x.exp >= 100,
                "sample {xf} exp={} should hit rem_pio2_large",
                x.exp
            );
            let (n, y0, _y1) = rem_pio2(x);
            assert!(
                (0..4).contains(&n.rem_euclid(4)),
                "quadrant {n} for {xf}"
            );
            assert!(
                cmp_abs(y0, C_PI_4) != core::cmp::Ordering::Greater,
                "residual out of range for {xf}: {y0:?}"
            );
            let s = sin(x);
            assert_eq!(s.kind, Kind::Normal, "sin({xf})");
            assert!(
                cmp_abs(s, ONE) != core::cmp::Ordering::Greater,
                "|sin| > 1 for {xf}: {s:?}"
            );
        }
    }

    #[test]
    fn ldbl_edge_cases_preserve_invariants() {
        assert_eq!(ldbl_ilogb(LongDouble::infinity(false)), i32::MAX);
        assert_eq!(ldbl_ilogb(LongDouble::infinity(true)), i32::MAX);
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(ldbl_ilogb(LongDouble::nan(false)), i32::MAX);
            assert_eq!(ldbl_ilogb(LongDouble::zero(false)), -i32::MAX);
        }
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(ldbl_ilogb(LongDouble::nan(false)), i32::MIN);
            assert_eq!(ldbl_ilogb(LongDouble::zero(false)), i32::MIN);
        }

        let pred = ldbl_nextafter(LongDouble::infinity(false), LongDouble::infinity(true));
        assert!(!pred.is_inf && !pred.is_zero && !pred.neg);

        let (sn, cn) = sincos(Fp128::nan(false));
        assert_eq!(sn.kind, Kind::Nan);
        assert_eq!(cn.kind, Kind::Nan);

        let over = exp(Fp128::from_i64(50_000));
        assert_eq!(over.kind, Kind::Normal);
        assert!(over.exp > 16_384);

        let under = exp(Fp128::from_i64(-50_000));
        assert_eq!(under.kind, Kind::Normal);
        assert!(under.exp < -16_500);

        let tiny = Fp128::from_parts(false, -16_384, 1u128 << 126);
        let at_tiny = atanh(tiny);
        assert_eq!(cmp(at_tiny, tiny), Some(core::cmp::Ordering::Greater));
    }

    fn is_quiet_nan(bits: u128) -> bool {
        let exp = (bits >> 112) & 0x7fff;
        let frac = bits & ((1u128 << 112) - 1);
        exp == 0x7fff && (frac & (1u128 << 111)) != 0
    }

    /// Same entry sequence as `load_f128` in the binary128 libm wrappers.
    fn eval_unary(bits: u128, f: fn(Fp128) -> Fp128) -> u128 {
        Fp128::signal_snan_f128(bits);
        f(Fp128::from_binary128(bits)).to_binary128(RoundMode::ToNearest)
    }

    #[test]
    fn domain_errors_set_edom_and_signaling_nan_does_not() {
        use crate::errno::{EDOM, ERANGE, get_errno, set_errno};

        let _errno = super::lock_errno();
        let mode = RoundMode::ToNearest;
        let snan = (0x7fffu128 << 112) | 1;
        let nsnan = (1u128 << 127) | snan;
        let qnan = snan | (1u128 << 111);
        let pinf = 0x7fffu128 << 112;
        let ninf = (1u128 << 127) | pinf;
        let one_125 = Fp128::from_f64(1.125).to_binary128(mode);

        set_errno(0);
        let y = eval_unary(snan, acos);
        assert!(is_quiet_nan(y), "{y:#x}");
        assert_eq!(crate::classify::issignaling_f128(y), 0);
        assert_eq!(get_errno(), 0);

        set_errno(0);
        let y = eval_unary(nsnan, sin);
        assert!(is_quiet_nan(y), "{y:#x}");
        assert_eq!(get_errno(), 0);

        set_errno(0);
        let y = eval_unary(qnan, acos);
        assert!(is_quiet_nan(y), "{y:#x}");
        assert_eq!(get_errno(), 0);

        type Unary = fn(Fp128) -> Fp128;
        let cases: [(u128, Unary); 6] = [
            (pinf, acos),
            (one_125, acos),
            (pinf, sin),
            (ninf, sin),
            (ninf, cos),
            (pinf, tan),
        ];
        for (bits, f) in cases {
            set_errno(0);
            let y = eval_unary(bits, f);
            assert!(is_quiet_nan(y), "{bits:#x} -> {y:#x}");
            assert_eq!(get_errno(), EDOM, "{bits:#x}");
        }

        set_errno(0);
        assert_eq!(log(Fp128::from_f64(-1.0)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(log(Fp128::zero(false)).kind, Kind::Inf);
        assert_eq!(get_errno(), ERANGE);
        set_errno(0);
        assert_eq!(sqrt(Fp128::from_i64(-4)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(pow(Fp128::from_i64(-2), HALF).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(acosh(ZERO).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(asin(Fp128::from_f64(1.125)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(atanh(Fp128::from_f64(1.5)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(atanh(ONE).kind, Kind::Inf);
        assert_eq!(get_errno(), ERANGE);
        set_errno(0);
        assert_eq!(tgamma(Fp128::from_i64(-1)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(tgamma(Fp128::inf(true)).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(tgamma(ZERO).kind, Kind::Inf);
        assert_eq!(get_errno(), ERANGE);
        set_errno(0);
        assert_eq!(fmod(Fp128::inf(false), ONE).kind, Kind::Nan);
        assert_eq!(get_errno(), EDOM);
        set_errno(0);
        assert_eq!(logb(ZERO).kind, Kind::Inf);
        assert_eq!(get_errno(), ERANGE);
        set_errno(0);
        assert_eq!(sin(ZERO).kind, Kind::Zero);
        assert_eq!(get_errno(), 0);
    }

    #[test]
    fn load_ldbl_f128_signals_snan_without_touching_errno() {
        use crate::errno::{get_errno, set_errno};

        let _errno = super::lock_errno();
        let snan = (0x7fffu128 << 112) | 1;
        let nsnan = (1u128 << 127) | snan;
        let qnan = snan | (1u128 << 111);
        let one = Fp128::from_i64(1).to_binary128(RoundMode::ToNearest);

        set_errno(17);
        let y = Fp128::load_ldbl_f128(snan);
        assert!(y.is_nan && !y.neg);
        assert!(is_quiet_nan(crate::ldbl::to_raw_u128(y)));
        assert_eq!(get_errno(), 17);
        let computed = sin(Fp128::from_ldbl(y));
        assert_eq!(computed.kind, Kind::Nan);
        assert_eq!(
            crate::classify::issignaling_f128(computed.to_binary128(RoundMode::ToNearest)),
            0
        );
        assert_eq!(get_errno(), 17);

        set_errno(17);
        let y = Fp128::load_ldbl_f128(nsnan);
        assert!(y.is_nan && y.neg);
        assert!(is_quiet_nan(crate::ldbl::to_raw_u128(y)));
        assert_eq!(get_errno(), 17);

        set_errno(17);
        let y = Fp128::load_ldbl_f128(qnan);
        assert!(y.is_nan);
        assert!(is_quiet_nan(crate::ldbl::to_raw_u128(y)));
        assert_eq!(get_errno(), 17);

        set_errno(17);
        let y = Fp128::load_ldbl_f128(one);
        assert!(!y.is_nan && !y.is_inf && !y.is_zero && !y.neg);
        assert_eq!(get_errno(), 17);

        set_errno(9);
        let y = ldbl_logb(Fp128::load_ldbl_f128(snan));
        assert!(y.is_nan);
        assert_eq!(get_errno(), 9);
    }

    #[test]
    fn lgamma_reflection_near_negative_integers_stays_finite() {
        // Just below −1: reflection must use `sinpi`, not `sin(πx)`.
        let x = sub(Fp128::from_i64(-1), Fp128::from_parts(false, -112, 1u128 << 126));
        let (lg, sign) = lgamma_r(x);
        assert_eq!(lg.kind, Kind::Normal, "lgamma near -1 must be finite");
        assert!(lg.exp > -20 && lg.exp < 200, "unexpected magnitude exp={}", lg.exp);
        assert!(sign == 1 || sign == -1);

        let g = tgamma(x);
        assert_eq!(g.kind, Kind::Normal, "tgamma near -1 must be finite");
    }

    #[test]
    fn bessel_j0_large_stays_bounded() {
        // Beyond f64 range the old phase path Inf'd; rem_pio2 must keep |J0|<1.
        let x = Fp128::from_parts(false, 40, 1u128 << 126); // 2^40
        let y = j0(x);
        assert_eq!(y.kind, Kind::Normal);
        assert!(y.exp < 0, "J0(2^40) should be O(x^-1/2), exp={}", y.exp);

        // float64x vector scale: 2^16380 — must not Inf the reduction.
        let huge = Fp128::from_parts(false, 16_380, 1u128 << 126);
        let yh = j0(huge);
        assert_eq!(yh.kind, Kind::Normal, "J0(2^16380) kind");
        assert!(yh.exp < -8000, "J0(2^16380) should be tiny, exp={}", yh.exp);
    }

    #[test]
    fn bessel_j0_known_values() {
        // References from Decimal series (80 digits), not hankel.
        let j5 = j0(Fp128::from_f64(5.0)).to_f64();
        assert!((j5 + 0.177_596_771_314_338_3).abs() < 1e-14, "J0(5)={j5}");

        let j30 = j0(Fp128::from_f64(30.0)).to_f64();
        assert!((j30 + 0.086_367_983_581_040_21).abs() < 1e-14, "J0(30)={j30}");

        // Near a zero of J0: glibc float64x vector `0x4.130e7p+4` (= 65.19102478…).
        // Exact: 0x4130e7 × 2^(4−20) = 0x4130e7 × 2^-16 (not `from_f64(65.19140625)`).
        let x_hex = scalbn(Fp128::from_i64(0x0041_30e7), -16);
        let j65 = j0(x_hex).to_f64();
        assert!((j65 + 0.000_104_749_065_941_518_68).abs() < 1e-12, "J0(0x4.130e7p+4)={j65}");
    }

    #[test]
    fn bessel_huge_order_returns_without_hanging() {
        // Availability: `|n| ≈ 2³¹` must not run O(|n|) loops when `n ≫ x`.
        let huge_n = c_int::MAX;
        let j = bessel_jn(huge_n, 1.0);
        assert!(j == 0.0 || j.is_subnormal() || j.abs() < 1e-300, "J_n(1) for huge n → 0, got {j}");
        let y = bessel_yn(huge_n, 1.0);
        assert!(y.is_infinite() || y.abs() > 1e300, "Y_n(1) for huge n overflows, got {y}");
        // Huge `|x|` with small `n` must use Hankel, not O(|x|) Miller.
        let j2 = bessel_jn(2, 1e20);
        assert!(j2.is_finite(), "J2(1e20) finite, got {j2}");
        assert!(j2.abs() < 1e-9, "J2(1e20) should be O(x^-1/2), got {j2}");
    }

    #[test]
    fn lgamma_near_minus_one_matches_log_scale() {
        // x = -1 - 2^-40 → |sin(πx)| ≈ π·2^-40, lgamma ≈ -log(2^-40) = 40 ln 2.
        let eps = Fp128::from_parts(false, -40, 1u128 << 126);
        let x = sub(Fp128::from_i64(-1), eps);
        let (lg, _) = lgamma_r(x);
        let expect = mul(Fp128::from_i64(40), C_LN2);
        let err = sub(lg, expect).abs();
        // Allow a few ulps of slack on the digamma correction to lgamma(2+ε).
        assert!(
            cmp(err, Fp128::from_f64(1e-6)) != Some(core::cmp::Ordering::Greater),
            "lgamma near -1 off by too much"
        );
    }
}
