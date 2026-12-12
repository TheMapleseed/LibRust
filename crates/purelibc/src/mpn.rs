//! Low-level multiprecision limb helpers (`__mpn_*`), matching glibc's GMP subset.
//!
//! Used by `strtod` internals and the math accuracy tests (`atest-exp*`).

// Dense limb-pointer arithmetic; contracts live on the exported `# Safety` docs.
#![allow(clippy::undocumented_unsafe_blocks)]

use core::ptr;

/// One machine word of multiprecision magnitude (`mp_limb_t`).
pub type MpLimb = usize;

/// Signed limb count (`mp_size_t`).
pub type MpSize = isize;

/// Add equal-length limb vectors (`__mpn_add_n`).
///
/// # Safety
///
/// `res`, `s1`, and `s2` must each be readable/writable for `size` limbs;
/// `size` must be positive.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_add_n(
    res: *mut MpLimb,
    s1: *const MpLimb,
    s2: *const MpLimb,
    size: MpSize,
) -> MpLimb {
    if size <= 0 {
        return 0;
    }
    let n = size as usize;
    let mut cy: MpLimb = 0;
    for i in 0..n {
        // SAFETY: caller guarantees `size` in-bounds limbs.
        let x = unsafe { *s1.add(i) };
        let y0 = unsafe { *s2.add(i) };
        let (y, c1) = y0.overflowing_add(cy);
        let (sum, c2) = x.overflowing_add(y);
        cy = MpLimb::from(c1) + MpLimb::from(c2);
        unsafe { *res.add(i) = sum };
    }
    cy
}

/// Subtract equal-length limb vectors (`__mpn_sub_n`).
///
/// # Safety
///
/// `res`, `s1`, and `s2` must each cover `size` limbs; `size` must be positive.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_sub_n(
    res: *mut MpLimb,
    s1: *const MpLimb,
    s2: *const MpLimb,
    size: MpSize,
) -> MpLimb {
    if size <= 0 {
        return 0;
    }
    let n = size as usize;
    let mut cy: MpLimb = 0;
    for i in 0..n {
        // SAFETY: caller guarantees `size` in-bounds limbs.
        let x = unsafe { *s1.add(i) };
        let y0 = unsafe { *s2.add(i) };
        let (y, c1) = y0.overflowing_add(cy);
        let (diff, c2) = x.overflowing_sub(y);
        cy = MpLimb::from(c1) + MpLimb::from(c2);
        unsafe { *res.add(i) = diff };
    }
    cy
}

/// Compare equal-length limb vectors (`__mpn_cmp`).
///
/// # Safety
///
/// `op1` and `op2` must each cover `size` limbs.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_cmp(op1: *const MpLimb, op2: *const MpLimb, size: MpSize) -> i32 {
    if size <= 0 {
        return 0;
    }
    let n = size as usize;
    for i in (0..n).rev() {
        // SAFETY: caller guarantees `size` in-bounds limbs.
        let a = unsafe { *op1.add(i) };
        let b = unsafe { *op2.add(i) };
        if a != b {
            return if a > b { 1 } else { -1 };
        }
    }
    0
}

/// Multiply a limb vector by a single limb (`__mpn_mul_1`).
///
/// # Safety
///
/// `res` and `s1` must cover `s1_size` limbs; `s1_size` must be positive.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_mul_1(
    res: *mut MpLimb,
    s1: *const MpLimb,
    s1_size: MpSize,
    s2: MpLimb,
) -> MpLimb {
    if s1_size <= 0 {
        return 0;
    }
    let n = s1_size as usize;
    let mut cy: MpLimb = 0;
    for i in 0..n {
        // SAFETY: caller guarantees `s1_size` in-bounds limbs.
        let limb = unsafe { *s1.add(i) };
        let wide = (limb as u128) * (s2 as u128) + (cy as u128);
        unsafe { *res.add(i) = wide as MpLimb };
        cy = (wide >> MpLimb::BITS) as MpLimb;
    }
    cy
}

/// Multiply-add a limb vector by a single limb (`__mpn_addmul_1`).
///
/// # Safety
///
/// `res` and `s1` must cover `s1_size` limbs; `s1_size` must be positive.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_addmul_1(
    res: *mut MpLimb,
    s1: *const MpLimb,
    s1_size: MpSize,
    s2: MpLimb,
) -> MpLimb {
    if s1_size <= 0 {
        return 0;
    }
    let n = s1_size as usize;
    let mut cy: MpLimb = 0;
    for i in 0..n {
        // SAFETY: caller guarantees `s1_size` in-bounds limbs.
        let limb = unsafe { *s1.add(i) };
        let wide = (limb as u128) * (s2 as u128) + (cy as u128);
        let prod_low = wide as MpLimb;
        let prod_high = (wide >> MpLimb::BITS) as MpLimb;
        let x = unsafe { *res.add(i) };
        let (sum, c) = x.overflowing_add(prod_low);
        unsafe { *res.add(i) = sum };
        cy = prod_high + MpLimb::from(c);
    }
    cy
}

/// Left-shift a limb vector (`__mpn_lshift`).
///
/// # Safety
///
/// `wp` and `up` must cover `usize` limbs; `cnt` in `1..BITS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_lshift(
    wp: *mut MpLimb,
    up: *const MpLimb,
    usize_: MpSize,
    cnt: u32,
) -> MpLimb {
    if usize_ <= 0 {
        return 0;
    }
    let n = usize_ as usize;
    let sh1 = cnt as usize;
    let sh2 = MpLimb::BITS as usize - sh1;
    // SAFETY: highest limb is in-bounds for positive `usize_`.
    let mut high = unsafe { *up.add(n - 1) };
    let retval = high >> sh2;
    for i in (1..n).rev() {
        let low = unsafe { *up.add(i - 1) };
        unsafe { *wp.add(i) = (high << sh1) | (low >> sh2) };
        high = low;
    }
    unsafe { *wp = high << sh1 };
    retval
}

/// Right-shift a limb vector (`__mpn_rshift`).
///
/// # Safety
///
/// `wp` and `up` must cover `usize` limbs; `cnt` in `1..BITS`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_rshift(
    wp: *mut MpLimb,
    up: *const MpLimb,
    usize_: MpSize,
    cnt: u32,
) -> MpLimb {
    if usize_ <= 0 {
        return 0;
    }
    let n = usize_ as usize;
    let sh1 = cnt as usize;
    let sh2 = MpLimb::BITS as usize - sh1;
    // SAFETY: first limb is in-bounds for positive `usize_`.
    let mut low = unsafe { *up };
    let retval = low << sh2;
    for i in 1..n {
        let high = unsafe { *up.add(i) };
        unsafe { *wp.add(i - 1) = (low >> sh1) | (high << sh2) };
        low = high;
    }
    unsafe { *wp.add(n - 1) = low >> sh1 };
    retval
}

/// Divide by a single limb (`__mpn_divmod_1`).
///
/// # Safety
///
/// `quot` and `dividend` must cover `dividend_size` limbs when size > 0;
/// `divisor` must be non-zero.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_divmod_1(
    quot: *mut MpLimb,
    dividend: *const MpLimb,
    dividend_size: MpSize,
    divisor: MpLimb,
) -> MpLimb {
    if dividend_size <= 0 {
        return 0;
    }
    let n = dividend_size as usize;
    let mut r: u128 = 0;
    for i in (0..n).rev() {
        // SAFETY: caller guarantees `dividend_size` in-bounds limbs.
        let limb = unsafe { *dividend.add(i) } as u128;
        let cur = (r << MpLimb::BITS) | limb;
        let q = (cur / divisor as u128) as MpLimb;
        r = cur % divisor as u128;
        unsafe { *quot.add(i) = q };
    }
    r as MpLimb
}

/// `mpn_divrem_1` with zero quotient padding — same as `__mpn_divmod_1`.
///
/// # Safety
///
/// Same as [`__mpn_divmod_1`]; `qsize` must be zero (glibc macro path).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_divrem_1(
    quot: *mut MpLimb,
    qsize: MpSize,
    dividend: *const MpLimb,
    dividend_size: MpSize,
    divisor: MpLimb,
) -> MpLimb {
    if qsize < 0 {
        return 0;
    }
    if qsize != 0 {
        // Zero the high quotient limbs the rare callers request.
        let qs = qsize as usize;
        // SAFETY: caller owns `qsize` limbs above the dividend quotient.
        unsafe { ptr::write_bytes(quot.add(dividend_size as usize), 0, qs) };
    }
    // SAFETY: forwarded to `__mpn_divmod_1` under the same pointer contract.
    unsafe { __mpn_divmod_1(quot, dividend, dividend_size, divisor) }
}

fn mul_n_basecase(prodp: *mut MpLimb, up: *const MpLimb, vp: *const MpLimb, size: usize) {
    // SAFETY: `size > 0`; first multiplicand limb is readable.
    let v0 = unsafe { *vp };
    let cy = if v0 <= 1 {
        if v0 == 1 {
            // SAFETY: copy `size` limbs.
            unsafe { ptr::copy_nonoverlapping(up, prodp, size) };
        } else {
            unsafe { ptr::write_bytes(prodp, 0, size) };
        }
        0
    } else {
        // SAFETY: `prodp`/`up` cover `size` limbs.
        unsafe { __mpn_mul_1(prodp, up, size as MpSize, v0) }
    };
    unsafe { *prodp.add(size) = cy };

    for i in 1..size {
        let v = unsafe { *vp.add(i) };
        let dest = unsafe { prodp.add(i) };
        let cy = if v <= 1 {
            if v == 1 {
                unsafe { __mpn_add_n(dest, dest, up, size as MpSize) }
            } else {
                0
            }
        } else {
            unsafe { __mpn_addmul_1(dest, up, size as MpSize, v) }
        };
        unsafe { *dest.add(size) = cy };
    }
}

/// Square/multiply equal-length limb vectors (`__mpn_mul_n`).
///
/// # Safety
///
/// `prodp` must have room for `2 * size` limbs; `up`/`vp` cover `size` limbs;
/// `size` must be positive.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __mpn_mul_n(
    prodp: *mut MpLimb,
    up: *const MpLimb,
    vp: *const MpLimb,
    size: MpSize,
) {
    if size <= 0 {
        return;
    }
    let n = size as usize;
    // Basecase is correct for all sizes; Karatsuba is an optimization only.
    // SAFETY: caller owns the product and operand buffers.
    mul_n_basecase(prodp, up, vp, n);
}
