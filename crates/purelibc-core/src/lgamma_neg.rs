//! `lgamma` for moderate negative arguments via glibc's zero-expansion method.
//!
//! Plain reflection `log(π)−log|sinπx|−lgamma(1−x)` cancels ~20 digits near the
//! zeros of `lgamma` (where `|Γ|=1`). glibc expands around precomputed zeros;
//! tables and algorithm follow `sysdeps/ieee754/ldbl-128/lgamma_negl.c`.

use super::{
    C_PI, Fp128, HALF, Kind, ONE, ZERO, add, cmp, cos, div, floor, log, log1p, mul, mul_dd, sin,
    sub,
};
use core::ffi::c_int;

include!("lgamma_neg_tables.rs");

/// `sin(π·x)` for `x ∈ [−0.25, 0.5]`.
fn lg_sinpi(x: Fp128) -> Fp128 {
    let quarter = Fp128::from_parts(false, -2, 1u128 << 126);
    if cmp(x, quarter) != Some(core::cmp::Ordering::Greater) {
        sin(mul(C_PI, x))
    } else {
        cos(mul(C_PI, sub(HALF, x)))
    }
}

/// `cos(π·x)` for `x ∈ [−0.25, 0.5]`.
fn lg_cospi(x: Fp128) -> Fp128 {
    let quarter = Fp128::from_parts(false, -2, 1u128 << 126);
    if cmp(x, quarter) != Some(core::cmp::Ordering::Greater) {
        cos(mul(C_PI, x))
    } else {
        sin(mul(C_PI, sub(HALF, x)))
    }
}

fn lg_cotpi(x: Fp128) -> Fp128 {
    div(lg_cospi(x), lg_sinpi(x))
}

/// Product `(1+t/(x+ε))…(1+t/(x+ε+n−1)) − 1` (glibc `__lgamma_productl`).
fn lgamma_product(t: Fp128, x: Fp128, x_eps: Fp128, n: i32) -> Fp128 {
    let mut ret = ZERO;
    let mut ret_eps = ZERO;
    let mut i = 0i32;
    while i < n {
        let xi = add(x, Fp128::from_i64(i64::from(i)));
        let quot = div(t, xi);
        let (mhi, mlo) = mul_dd(quot, xi);
        let quot_lo = sub(
            div(sub(sub(t, mhi), mlo), xi),
            div(mul(t, x_eps), mul(xi, xi)),
        );
        let (rhi, rlo) = mul_dd(ret, quot);
        let rpq = add(ret, quot);
        let rpq_eps = add(sub(ret, rpq), quot);
        let nret = add(rpq, rhi);
        let nret_eps = add(sub(rpq, nret), rhi);
        ret_eps = add(
            ret_eps,
            add(
                add(add(rpq_eps, nret_eps), rlo),
                add(
                    mul(ret_eps, quot),
                    add(quot_lo, mul(quot_lo, add(ret, ret_eps))),
                ),
            ),
        );
        ret = nret;
        i += 1;
    }
    add(ret, ret_eps)
}

#[inline]
fn floor_to_i32(x: Fp128) -> i32 {
    let f = floor(x);
    if f.kind != Kind::Normal {
        return 0;
    }
    // Caller only feeds `|x| ≲ 100`; reject absurd exponents fail-closed.
    if f.exp < 0 || f.exp > 30 {
        return if f.neg { i32::MIN / 2 } else { i32::MAX / 2 };
    }
    let mag = (f.mant >> (126 - f.exp as u32)) as i32;
    if f.neg { -mag } else { mag }
}

/// `lgamma` for `−50 < x < −2` (non-integer), with `signgam`.
pub fn lgamma_neg(x: Fp128) -> (Fp128, c_int) {
    // Half-integer region index (glibc `floor(-2x)`).
    let two_x = mul(x, Fp128::from_i64(2)).neg();
    let i = floor_to_i32(two_x);
    let i_f = floor(two_x);
    // Exact integer → pole (`i` even and `i == -2x`).
    if (i & 1) == 0 && cmp(i_f, two_x) == Some(core::cmp::Ordering::Equal) {
        return (super::pole_error(false), 1);
    }
    let xn = if (i & 1) == 0 {
        Fp128::from_i64(i64::from(-(i / 2)))
    } else {
        Fp128::from_i64(i64::from((-i - 1) / 2))
    };
    let idx = i - 4;
    let sign: c_int = if (idx & 2) == 0 { -1 } else { 1 };
    if !(0..LGAMMA_ZEROS.len() as i32).contains(&idx) {
        return (super::pole_error(false), 1);
    }
    let ui = idx as usize;
    let x0_hi = LGAMMA_ZEROS[ui][0];
    let x0_lo = LGAMMA_ZEROS[ui][1];
    let xdiff = sub(sub(x, x0_hi), x0_lo);

    // Polynomial path for (−3, −2).
    if idx < 2 {
        let j_raw = floor_to_i32(mul(x, Fp128::from_i64(8)).neg());
        let j = (j_raw - 16) as usize;
        if j >= POLY_DEG.len() {
            return (super::pole_error(false), sign);
        }
        // xm = (-33 - 2*j) * 0.0625 with j = j_raw - 16.
        let xm = mul(
            Fp128::from_i64(i64::from(-33 - 2 * (j_raw - 16))),
            Fp128::from_parts(false, -4, 1u128 << 126),
        );
        let x_adj = sub(x, xm);
        let deg = POLY_DEG[j];
        let end = POLY_END[j];
        let mut g = LGAMMA_NEG_POLY_COEFF[end];
        let mut k = 1usize;
        while k <= deg {
            g = add(mul(g, x_adj), LGAMMA_NEG_POLY_COEFF[end - k]);
            k += 1;
        }
        return (log1p(div(mul(g, xdiff), sub(x, xn))), sign);
    }

    let x_idiff = sub(xn, x).abs();
    let x0_idiff = sub(sub(xn, x0_hi), x0_lo).abs();
    let log_sinpi_ratio = if cmp(x0_idiff, mul(x_idiff, HALF))
        == Some(core::cmp::Ordering::Less)
    {
        log(div(lg_sinpi(x0_idiff), lg_sinpi(x_idiff)))
    } else {
        let x0diff2 = mul(
            if (idx & 1) == 0 { xdiff } else { xdiff.neg() },
            HALF,
        );
        let sx0d2 = lg_sinpi(x0diff2);
        let cx0d2 = lg_cospi(x0diff2);
        log1p(mul(
            mul(sx0d2, Fp128::from_i64(2)),
            add(sx0d2.neg(), mul(cx0d2, lg_cotpi(x_idiff))),
        ))
    };

    // y0 = 1 - x0_hi; y0_eps = -x0_hi + (1 - y0) - x0_lo
    let mut y0 = sub(ONE, x0_hi);
    let mut y0_eps = sub(add(x0_hi.neg(), sub(ONE, y0)), x0_lo);
    let mut y = sub(ONE, x);
    let mut y_eps = add(x.neg(), sub(ONE, y));

    let mut log_gamma_adj = ZERO;
    if idx < 20 {
        let n_up = (21 - idx) / 2;
        let n_up_f = Fp128::from_i64(i64::from(n_up));
        let ny0 = add(y0, n_up_f);
        y0_eps = add(sub(y0, sub(ny0, n_up_f)), y0_eps);
        y0 = ny0;
        let ny = add(y, n_up_f);
        y_eps = add(sub(y, sub(ny, n_up_f)), y_eps);
        y = ny;
        let prodm1 = lgamma_product(xdiff, sub(y, n_up_f), y_eps, n_up);
        log_gamma_adj = log1p(prodm1).neg();
    }

    let log_gamma_high = add(
        add(
            mul(
                xdiff,
                log1p(div(add(sub(sub(y0, E_HI), E_LO), y0_eps), E_HI)),
            ),
            mul(add(sub(y, HALF), y_eps), log1p(div(xdiff, y))),
        ),
        log_gamma_adj,
    );

    let y0r = div(ONE, y0);
    let yr = div(ONE, y);
    let y0r2 = mul(y0r, y0r);
    let yr2 = mul(yr, yr);
    let rdiff = div(xdiff.neg(), mul(y, y0));
    let ncoeff = LGAMMA_STIRLING_RATIO_COEFF.len();
    let mut bterm = [ZERO; 32];
    debug_assert!(ncoeff <= 32);
    let mut dlast = rdiff;
    let mut elast = mul(mul(rdiff, yr), add(yr, y0r));
    bterm[0] = mul(dlast, LGAMMA_STIRLING_RATIO_COEFF[0]);
    let mut j = 1usize;
    while j < ncoeff {
        let dnext = add(mul(dlast, y0r2), elast);
        let enext = mul(elast, yr2);
        bterm[j] = mul(dnext, LGAMMA_STIRLING_RATIO_COEFF[j]);
        dlast = dnext;
        elast = enext;
        j += 1;
    }
    let mut log_gamma_low = ZERO;
    j = 0;
    while j < ncoeff {
        log_gamma_low = add(log_gamma_low, bterm[ncoeff - 1 - j]);
        j += 1;
    }
    (add(log_sinpi_ratio, add(log_gamma_high, log_gamma_low)), sign)
}
