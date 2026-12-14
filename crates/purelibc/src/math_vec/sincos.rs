//! x86_64 libmvec `sincos` / `sincosf` (`vvv`) entry points.
//!
//! LP64 glibc passes one input vector and two vectors of pointers (sine, then
//! cosine). Lane `i` is scalar `sincos` of input lane `i`, stored through that
//! lane's own pointers. A zero address is a null lane and is left untouched.
//! Each lane is a single store through its own address.
//!
//! When the pointer vector is wider than the ISA argument register, glibc
//! splits it across the next registers (the last piece of `_ZGVcN8vvv_sincosf`
//! is a 16-byte stack argument). Lane 0 is the low element of each register.
//! This is the LP64 (8-byte pointer) shape from glibc's `VECTOR_WRAPPER_fFF_*`
//! tests and the `svml_*sincos*` wrappers.

#![allow(
    improper_ctypes_definitions,
    non_snake_case,
    reason = "x86_64 libmvec symbol names and SIMD C ABI types"
)]

use core::arch::x86_64::{__m128, __m128d, __m128i};
use core::ptr::with_exposed_provenance_mut;

/// Writes one lane result.
///
/// # Safety
///
/// `addr == 0` writes nothing. A non-zero `addr` must be writable for one `T`
/// for the rest of this call. The address is used only as that one destination.
#[inline]
unsafe fn store_lane<T>(addr: u64, value: T) {
    if addr == 0 {
        return;
    }
    let ptr: *mut T = with_exposed_provenance_mut(addr as usize);
    // SAFETY: caller guarantees a non-zero address is writable for one `T`.
    // Unaligned: libmvec stores with `movq` / `movl`, which do not require
    // natural alignment.
    unsafe { ptr.write_unaligned(value) };
}

/// Scalar `sincos` per lane, then one store per output pointer.
///
/// # Safety
///
/// For each lane, the sine and cosine addresses are `0` or writable for one `f64`.
#[inline]
unsafe fn apply_f64<const N: usize>(x: [f64; N], sin_ptr: [u64; N], cos_ptr: [u64; N]) {
    for ((arg, sin_addr), cos_addr) in x.into_iter().zip(sin_ptr).zip(cos_ptr) {
        let mut sine = 0.0;
        let mut cosine = 0.0;
        // SAFETY: locals are aligned and writable for one `f64`.
        unsafe { crate::math::sincos(arg, &mut sine, &mut cosine) };
        // SAFETY: addresses follow this function's contract.
        unsafe {
            store_lane(sin_addr, sine);
            store_lane(cos_addr, cosine);
        }
    }
}

/// Scalar `sincosf` per lane, then one store per output pointer.
///
/// # Safety
///
/// For each lane, the sine and cosine addresses are `0` or writable for one `f32`.
#[inline]
unsafe fn apply_f32<const N: usize>(x: [f32; N], sin_ptr: [u64; N], cos_ptr: [u64; N]) {
    for ((arg, sin_addr), cos_addr) in x.into_iter().zip(sin_ptr).zip(cos_ptr) {
        let mut sine = 0.0;
        let mut cosine = 0.0;
        // SAFETY: locals are aligned and writable for one `f32`.
        unsafe { crate::math::sincosf(arg, &mut sine, &mut cosine) };
        // SAFETY: addresses follow this function's contract.
        unsafe {
            store_lane(sin_addr, sine);
            store_lane(cos_addr, cosine);
        }
    }
}

#[inline]
fn m128i_addrs(v: __m128i) -> [u64; 2] {
    // SAFETY: `__m128i` is two little-endian u64 lanes; lane 0 is element 0.
    unsafe { core::mem::transmute::<__m128i, [u64; 2]>(v) }
}

#[inline]
fn m128d_lanes(v: __m128d) -> [f64; 2] {
    // SAFETY: `__m128d` is two little-endian f64 lanes.
    unsafe { core::mem::transmute::<__m128d, [f64; 2]>(v) }
}

#[inline]
fn m128_lanes(v: __m128) -> [f32; 4] {
    // SAFETY: `__m128` is four little-endian f32 lanes.
    unsafe { core::mem::transmute::<__m128, [f32; 4]>(v) }
}

#[inline]
#[target_feature(enable = "avx")]
fn m256d_lanes(v: core::arch::x86_64::__m256d) -> [f64; 4] {
    // SAFETY: `__m256d` is four little-endian f64 lanes.
    unsafe { core::mem::transmute::<core::arch::x86_64::__m256d, [f64; 4]>(v) }
}

#[inline]
#[target_feature(enable = "avx")]
fn m256_lanes(v: core::arch::x86_64::__m256) -> [f32; 8] {
    // SAFETY: `__m256` is eight little-endian f32 lanes.
    unsafe { core::mem::transmute::<core::arch::x86_64::__m256, [f32; 8]>(v) }
}

#[inline]
#[target_feature(enable = "avx")]
fn m256i_addrs(v: core::arch::x86_64::__m256i) -> [u64; 4] {
    // SAFETY: `__m256i` is four little-endian u64 lanes.
    unsafe { core::mem::transmute::<core::arch::x86_64::__m256i, [u64; 4]>(v) }
}

#[inline]
#[target_feature(enable = "avx512f")]
fn m512d_lanes(v: core::arch::x86_64::__m512d) -> [f64; 8] {
    // SAFETY: `__m512d` is eight little-endian f64 lanes.
    unsafe { core::mem::transmute::<core::arch::x86_64::__m512d, [f64; 8]>(v) }
}

#[inline]
#[target_feature(enable = "avx512f")]
fn m512_lanes(v: core::arch::x86_64::__m512) -> [f32; 16] {
    // SAFETY: `__m512` is sixteen little-endian f32 lanes.
    unsafe { core::mem::transmute::<core::arch::x86_64::__m512, [f32; 16]>(v) }
}

#[inline]
#[target_feature(enable = "avx512f")]
fn m512i_addrs(v: core::arch::x86_64::__m512i) -> [u64; 8] {
    // SAFETY: `__m512i` is eight little-endian u64 lanes.
    unsafe { core::mem::transmute::<core::arch::x86_64::__m512i, [u64; 8]>(v) }
}

#[inline]
fn cat4(a: [u64; 2], b: [u64; 2]) -> [u64; 4] {
    [a[0], a[1], b[0], b[1]]
}

#[inline]
fn cat8(a: [u64; 2], b: [u64; 2], c: [u64; 2], d: [u64; 2]) -> [u64; 8] {
    [a[0], a[1], b[0], b[1], c[0], c[1], d[0], d[1]]
}

#[inline]
fn join4(a: [u64; 4], b: [u64; 4]) -> [u64; 8] {
    [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
}

#[inline]
fn join8(a: [u64; 8], b: [u64; 8]) -> [u64; 16] {
    [
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        b[7],
    ]
}

/// SSE `sincos`, 2×f64: `xmm0` inputs, `xmm1` sine pointers, `xmm2` cosine pointers.
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f64`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub(crate) unsafe extern "C" fn _ZGVbN2vvv_sincos(x: __m128d, sinp: __m128i, cosp: __m128i) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe { apply_f64(m128d_lanes(x), m128i_addrs(sinp), m128i_addrs(cosp)) }
}

/// SSE `sincosf`, 4×f32. Pointer pairs are `xmm1`/`xmm2` (sine) and `xmm3`/`xmm4` (cosine).
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f32`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub(crate) unsafe extern "C" fn _ZGVbN4vvv_sincosf(
    x: __m128,
    sin01: __m128i,
    sin23: __m128i,
    cos01: __m128i,
    cos23: __m128i,
) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe {
        apply_f32(
            m128_lanes(x),
            cat4(m128i_addrs(sin01), m128i_addrs(sin23)),
            cat4(m128i_addrs(cos01), m128i_addrs(cos23)),
        )
    }
}

/// AVX `sincos`, 4×f64. Pointer pairs are `xmm1`/`xmm2` (sine) and `xmm3`/`xmm4` (cosine).
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f64`. Requires AVX.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[target_feature(enable = "avx")]
pub(crate) unsafe extern "C" fn _ZGVcN4vvv_sincos(
    x: core::arch::x86_64::__m256d,
    sin01: __m128i,
    sin23: __m128i,
    cos01: __m128i,
    cos23: __m128i,
) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe {
        apply_f64(
            m256d_lanes(x),
            cat4(m128i_addrs(sin01), m128i_addrs(sin23)),
            cat4(m128i_addrs(cos01), m128i_addrs(cos23)),
        )
    }
}

/// AVX `sincosf`, 8×f32. Sine pairs are `xmm1`–`xmm4`, cosine pairs `xmm5`–`xmm7`
/// plus one `__m128i` on the stack (`8(%rsp)` at entry).
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f32`. Requires AVX.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[target_feature(enable = "avx")]
#[allow(
    clippy::too_many_arguments,
    reason = "libmvec passes eight pointer pairs"
)]
pub(crate) unsafe extern "C" fn _ZGVcN8vvv_sincosf(
    x: core::arch::x86_64::__m256,
    sin01: __m128i,
    sin23: __m128i,
    sin45: __m128i,
    sin67: __m128i,
    cos01: __m128i,
    cos23: __m128i,
    cos45: __m128i,
    cos67: __m128i,
) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe {
        apply_f32(
            m256_lanes(x),
            cat8(
                m128i_addrs(sin01),
                m128i_addrs(sin23),
                m128i_addrs(sin45),
                m128i_addrs(sin67),
            ),
            cat8(
                m128i_addrs(cos01),
                m128i_addrs(cos23),
                m128i_addrs(cos45),
                m128i_addrs(cos67),
            ),
        )
    }
}

/// AVX2 `sincos`, 4×f64: `ymm0` inputs, `ymm1` sine pointers, `ymm2` cosine pointers.
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f64`. Requires AVX2.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[target_feature(enable = "avx,avx2")]
pub(crate) unsafe extern "C" fn _ZGVdN4vvv_sincos(
    x: core::arch::x86_64::__m256d,
    sinp: core::arch::x86_64::__m256i,
    cosp: core::arch::x86_64::__m256i,
) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe { apply_f64(m256d_lanes(x), m256i_addrs(sinp), m256i_addrs(cosp)) }
}

/// AVX2 `sincosf`, 8×f32. `ymm1`/`ymm2` are sine pointers, `ymm3`/`ymm4` cosine pointers.
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f32`. Requires AVX2.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[target_feature(enable = "avx,avx2")]
pub(crate) unsafe extern "C" fn _ZGVdN8vvv_sincosf(
    x: core::arch::x86_64::__m256,
    sin0123: core::arch::x86_64::__m256i,
    sin4567: core::arch::x86_64::__m256i,
    cos0123: core::arch::x86_64::__m256i,
    cos4567: core::arch::x86_64::__m256i,
) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe {
        apply_f32(
            m256_lanes(x),
            join4(m256i_addrs(sin0123), m256i_addrs(sin4567)),
            join4(m256i_addrs(cos0123), m256i_addrs(cos4567)),
        )
    }
}

/// AVX-512 `sincos`, 8×f64: `zmm0` inputs, `zmm1` sine pointers, `zmm2` cosine pointers.
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f64`. Requires AVX-512F.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[target_feature(enable = "avx512f")]
pub(crate) unsafe extern "C" fn _ZGVeN8vvv_sincos(
    x: core::arch::x86_64::__m512d,
    sinp: core::arch::x86_64::__m512i,
    cosp: core::arch::x86_64::__m512i,
) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe { apply_f64(m512d_lanes(x), m512i_addrs(sinp), m512i_addrs(cosp)) }
}

/// AVX-512 `sincosf`, 16×f32. `zmm1`/`zmm2` are sine pointers, `zmm3`/`zmm4` cosine pointers.
///
/// # Safety
///
/// Each pointer lane is null or writable for one `f32`. Requires AVX-512F.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
#[target_feature(enable = "avx512f")]
pub(crate) unsafe extern "C" fn _ZGVeN16vvv_sincosf(
    x: core::arch::x86_64::__m512,
    sin_lo: core::arch::x86_64::__m512i,
    sin_hi: core::arch::x86_64::__m512i,
    cos_lo: core::arch::x86_64::__m512i,
    cos_hi: core::arch::x86_64::__m512i,
) {
    // SAFETY: pointer lanes are the caller's per-lane outputs.
    unsafe {
        apply_f32(
            m512_lanes(x),
            join8(m512i_addrs(sin_lo), m512i_addrs(sin_hi)),
            join8(m512i_addrs(cos_lo), m512i_addrs(cos_hi)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{_ZGVbN2vvv_sincos, _ZGVbN4vvv_sincosf};
    use core::arch::x86_64::{__m128, __m128d, __m128i};
    use core::mem::transmute;

    fn bits_f64(x: f64) -> u64 {
        x.to_bits()
    }

    fn bits_f32(x: f32) -> u32 {
        x.to_bits()
    }

    #[test]
    fn sse_double_respects_each_pointer_and_null() {
        let xs = [0.3_f64, -1.25];
        let mut sin_out = [55.0_f64, 66.0];
        let mut cos_out = [77.0_f64, 88.0];
        let sin_base = sin_out.as_mut_ptr();
        let cos_base = cos_out.as_mut_ptr();
        // Lane 0 sine is null. Remaining stores are deliberately not in lane order.
        let sin_addrs = [0_u64, sin_base as u64];
        let cos_addrs = [
            // SAFETY: index 1 is in range for the two-element `cos_out`.
            unsafe { cos_base.add(1) as u64 },
            cos_base as u64,
        ];
        // SAFETY: `[f64; 2]` / `[u64; 2]` match the SSE register layout, lane 0 low.
        let x: __m128d = unsafe { transmute::<[f64; 2], __m128d>(xs) };
        // SAFETY: two u64 addresses match one `__m128i`, lane 0 in the low element.
        let sinp: __m128i = unsafe { transmute::<[u64; 2], __m128i>(sin_addrs) };
        // SAFETY: two u64 addresses match one `__m128i`, lane 0 in the low element.
        let cosp: __m128i = unsafe { transmute::<[u64; 2], __m128i>(cos_addrs) };
        // SAFETY: non-zero addresses point at `sin_out` / `cos_out`.
        unsafe { _ZGVbN2vvv_sincos(x, sinp, cosp) };
        assert_eq!(bits_f64(sin_out[1]), bits_f64(66.0));
        assert_eq!(bits_f64(sin_out[0]), bits_f64(crate::math::sin(xs[1])));
        assert_eq!(bits_f64(cos_out[1]), bits_f64(crate::math::cos(xs[0])));
        assert_eq!(bits_f64(cos_out[0]), bits_f64(crate::math::cos(xs[1])));
    }

    #[test]
    fn sse_float_split_pointer_registers() {
        let xs = [0.25_f32, -0.5, 1.0, 0.0];
        let mut sin_out = [1.0_f32, 2.0, 3.0, 4.0];
        let mut cos_out = [5.0_f32, 6.0, 7.0, 8.0];
        let sin_base = sin_out.as_mut_ptr();
        let cos_base = cos_out.as_mut_ptr();
        // Destination index per lane, including a null sine lane.
        let sin_idx = [2_usize, 0, 3, 1];
        let cos_idx = [1_usize, 3, 0, 2];
        let mut sin_addrs = [0_u64; 4];
        let mut cos_addrs = [0_u64; 4];
        for lane in 0..4 {
            if lane == 2 {
                sin_addrs[lane] = 0;
            } else {
                // SAFETY: `sin_idx` values are in `0..4`.
                sin_addrs[lane] = unsafe { sin_base.add(sin_idx[lane]) as u64 };
            }
            // SAFETY: `cos_idx` values are in `0..4`.
            cos_addrs[lane] = unsafe { cos_base.add(cos_idx[lane]) as u64 };
        }
        let sin01 = [sin_addrs[0], sin_addrs[1]];
        let sin23 = [sin_addrs[2], sin_addrs[3]];
        let cos01 = [cos_addrs[0], cos_addrs[1]];
        let cos23 = [cos_addrs[2], cos_addrs[3]];
        // SAFETY: four f32 lanes match `__m128`, lane 0 in the low element.
        let x: __m128 = unsafe { transmute::<[f32; 4], __m128>(xs) };
        // SAFETY: each pair of addresses matches one `__m128i`, lane 0 in the low element.
        let s01: __m128i = unsafe { transmute::<[u64; 2], __m128i>(sin01) };
        // SAFETY: each pair of addresses matches one `__m128i`, lane 0 in the low element.
        let s23: __m128i = unsafe { transmute::<[u64; 2], __m128i>(sin23) };
        // SAFETY: each pair of addresses matches one `__m128i`, lane 0 in the low element.
        let c01: __m128i = unsafe { transmute::<[u64; 2], __m128i>(cos01) };
        // SAFETY: each pair of addresses matches one `__m128i`, lane 0 in the low element.
        let c23: __m128i = unsafe { transmute::<[u64; 2], __m128i>(cos23) };
        // SAFETY: non-zero addresses point into `sin_out` / `cos_out`.
        unsafe { _ZGVbN4vvv_sincosf(x, s01, s23, c01, c23) };
        assert_eq!(bits_f32(sin_out[3]), bits_f32(4.0));
        for lane in 0..4 {
            if lane != 2 {
                assert_eq!(
                    bits_f32(sin_out[sin_idx[lane]]),
                    bits_f32(crate::math::sinf(xs[lane]))
                );
            }
            assert_eq!(
                bits_f32(cos_out[cos_idx[lane]]),
                bits_f32(crate::math::cosf(xs[lane]))
            );
        }
    }
}
