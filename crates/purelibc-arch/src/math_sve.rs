//! AArch64 SVE libmvec entry points (`_ZGVsMxv_*` / `_ZGVsMxvv_*`).
//!
//! glibc's `test-*-sve-*` drivers call the masked scalable ABI: one or two
//! SVE vectors plus a predicate. `SVE_VECTOR_WRAPPER` broadcasts the scalar
//! input with `svdup`, calls the symbol with `svptrue`, and reads the last
//! active lane with `svlastb`. These stubs apply purelibc's scalar libm to
//! every active lane and leave inactive lanes unchanged.
//!
//! `core::arch::aarch64` SVE types (`svfloat64_t`, `svbool_t`, …) are still
//! unstable (`stdarch_aarch64_sve`), so the entry points are naked AAPCS64
//! routines. Arguments arrive in `z0` / `z1` and `p0`, and `.arch_extension sve`
//! emits those instructions on stable Rust. glibc runs the tests only on
//! SVE-capable hardware or QEMU.

#![cfg(target_arch = "aarch64")]

use core::arch::naked_asm;
use core::ffi::c_double;

/// Architectural maximum SVE vector length, in bytes (2048 bits).
const SVE_VL_MAX: i32 = 256;

/// Guard-page probe step. Matches the usual AArch64 page size.
const SVE_PROBE_PAGE: i32 = 4096;

/// Bytes kept above the worst-case aligned predicate.
const SVE_PRED_SLACK: i32 = 64;

/// Alignment of a predicate spill. `pred_bytes` is `VL/8` (even, 2..=32).
const fn sve_pred_align(pred_bytes: i32) -> i32 {
    let mut n = pred_bytes;
    let mut ctz = 0i32;
    while n % 2 == 0 {
        n /= 2;
        ctz += 1;
    }
    if ctz >= 4 {
        pred_bytes
    } else {
        pred_bytes << (4 - ctz) as u32
    }
}

/// Exclusive end offset of the predicate when `sp` is 16-byte aligned and the
/// slot is rounded up to [`sve_pred_align`].
const fn sve_pred_slot_end(vl: i32) -> i32 {
    let pred = vl / 8;
    let align = sve_pred_align(pred);
    let base = 18 * vl;
    let pad = if align <= 16 { 0 } else { align - 16 };
    base + pad + pred
}

const fn sve_max_pred_slot_end() -> i32 {
    let mut vl = 16;
    let mut max = 0;
    while vl <= SVE_VL_MAX {
        let end = sve_pred_slot_end(vl);
        if end > max {
            max = end;
        }
        vl += 16;
    }
    max
}

const fn sve_pred_align_covers_legal_vls() -> bool {
    let mut vl = 16;
    while vl <= SVE_VL_MAX {
        let pred = vl / 8;
        let align = sve_pred_align(pred);
        let min = if pred > 16 { pred } else { 16 };
        if align % pred != 0 || align % 16 != 0 || align % min != 0 {
            return false;
        }
        vl += 16;
    }
    true
}

/// Spill of `z8`–`z23`, two data vectors, and the predicate, plus slack.
///
/// At `sp` after the frame is allocated (`VL` = hardware length in bytes):
/// - `[0, 16*VL)` — callee-saved `z8`..`z23`
/// - `[16*VL, 17*VL)` — first vector (input and result)
/// - `[17*VL, 18*VL)` — second vector (binary input)
/// - predicate — `VL/8` bytes at the first address at or above `18*VL` whose
///   alignment is `lcm(VL/8, 16)`
///
/// `str p` faults unless the address is a multiple of `VL/8`. `sp` is only
/// guaranteed 16-byte aligned, so `sp + 18*VL` is not enough for every legal
/// VL. `lcm(VL/8, 16)` is a multiple of both `VL/8` and `max(VL/8, 16)`.
/// The `rbit`/`clz` sequence in the SVE prologue computes that alignment.
const SVE_SPILL_BYTES: i32 = (sve_max_pred_slot_end() + SVE_PRED_SLACK + 15) & !15;

const _: () = assert!(SVE_SPILL_BYTES % 16 == 0);
const _: () = assert!(SVE_SPILL_BYTES >= sve_max_pred_slot_end());
const _: () = assert!(SVE_SPILL_BYTES <= SVE_PROBE_PAGE * 2);
const _: () = assert!(sve_pred_align_covers_legal_vls());

unsafe extern "C" {
    fn sin(x: c_double) -> c_double;
    fn cos(x: c_double) -> c_double;
    fn tan(x: c_double) -> c_double;
    fn asin(x: c_double) -> c_double;
    fn acos(x: c_double) -> c_double;
    fn atan(x: c_double) -> c_double;
    fn atan2(y: c_double, x: c_double) -> c_double;
    fn sinh(x: c_double) -> c_double;
    fn cosh(x: c_double) -> c_double;
    fn tanh(x: c_double) -> c_double;
    fn asinh(x: c_double) -> c_double;
    fn acosh(x: c_double) -> c_double;
    fn atanh(x: c_double) -> c_double;
    fn exp(x: c_double) -> c_double;
    fn exp2(x: c_double) -> c_double;
    fn exp10(x: c_double) -> c_double;
    fn expm1(x: c_double) -> c_double;
    fn log(x: c_double) -> c_double;
    fn log2(x: c_double) -> c_double;
    fn log10(x: c_double) -> c_double;
    fn log1p(x: c_double) -> c_double;
    fn cbrt(x: c_double) -> c_double;
    fn hypot(x: c_double, y: c_double) -> c_double;
    fn pow(x: c_double, y: c_double) -> c_double;
    fn powr(x: c_double, y: c_double) -> c_double;
    fn erf(x: c_double) -> c_double;
    fn erfc(x: c_double) -> c_double;
    fn sinpi(x: c_double) -> c_double;
    fn cospi(x: c_double) -> c_double;
    fn tanpi(x: c_double) -> c_double;
    fn asinpi(x: c_double) -> c_double;
    fn acospi(x: c_double) -> c_double;
    fn atanpi(x: c_double) -> c_double;
    fn atan2pi(y: c_double, x: c_double) -> c_double;
    fn exp2m1(x: c_double) -> c_double;
    fn exp10m1(x: c_double) -> c_double;
    fn log2p1(x: c_double) -> c_double;
    fn log10p1(x: c_double) -> c_double;
    fn logp1(x: c_double) -> c_double;
    fn rsqrt(x: c_double) -> c_double;
    fn sinf(x: f32) -> f32;
    fn cosf(x: f32) -> f32;
    fn tanf(x: f32) -> f32;
    fn asinf(x: f32) -> f32;
    fn acosf(x: f32) -> f32;
    fn atanf(x: f32) -> f32;
    fn atan2f(y: f32, x: f32) -> f32;
    fn sinhf(x: f32) -> f32;
    fn coshf(x: f32) -> f32;
    fn tanhf(x: f32) -> f32;
    fn asinhf(x: f32) -> f32;
    fn acoshf(x: f32) -> f32;
    fn atanhf(x: f32) -> f32;
    fn expf(x: f32) -> f32;
    fn exp2f(x: f32) -> f32;
    fn exp10f(x: f32) -> f32;
    fn expm1f(x: f32) -> f32;
    fn logf(x: f32) -> f32;
    fn log2f(x: f32) -> f32;
    fn log10f(x: f32) -> f32;
    fn log1pf(x: f32) -> f32;
    fn cbrtf(x: f32) -> f32;
    fn hypotf(x: f32, y: f32) -> f32;
    fn powf(x: f32, y: f32) -> f32;
    fn powrf(x: f32, y: f32) -> f32;
    fn erff(x: f32) -> f32;
    fn erfcf(x: f32) -> f32;
    fn sinpif(x: f32) -> f32;
    fn cospif(x: f32) -> f32;
    fn tanpif(x: f32) -> f32;
    fn asinpif(x: f32) -> f32;
    fn acospif(x: f32) -> f32;
    fn atanpif(x: f32) -> f32;
    fn atan2pif(y: f32, x: f32) -> f32;
    fn exp2m1f(x: f32) -> f32;
    fn exp10m1f(x: f32) -> f32;
    fn log2p1f(x: f32) -> f32;
    fn log10p1f(x: f32) -> f32;
    fn logp1f(x: f32) -> f32;
    fn rsqrtf(x: f32) -> f32;
}

macro_rules! lane_unary {
    ($lane:ident, $scalar:ident, $ty:ty) => {
        #[inline(never)]
        extern "C" fn $lane(x: $ty) -> $ty {
            // SAFETY: scalar routine is the purelibc C ABI math function for this lane.
            unsafe { $scalar(x) }
        }
    };
}

macro_rules! lane_binary {
    ($lane:ident, $scalar:ident, $ty:ty) => {
        #[inline(never)]
        extern "C" fn $lane(x: $ty, y: $ty) -> $ty {
            // SAFETY: scalar routine is the purelibc C ABI math function for this lane.
            unsafe { $scalar(x, y) }
        }
    };
}

/// Shared SVE prologue, per-lane loop, and epilogue.
///
/// `$lanes` sets the lane count (`VL/8` or `VL/4`). `$active` tests the
/// governing predicate bit, calls the C lane function, and stores the result.
///
/// Register contract on entry: `x0` = lane function, `z0` = first vector,
/// `z1` = second vector, `p0` = predicate. On return `z0` is the result.
/// `z8`–`z23` and `z1` are preserved. Scalar callees follow the base AAPCS64
/// and do not write predicate registers, so `p4`–`p15` stay untouched.
///
/// # Safety
///
/// `x0` must be an `extern "C"` unary or binary float function. The caller is
/// in non-streaming SVE and the hardware vector length is at most 2048 bits.
macro_rules! sve_map {
    ($name:ident, $lanes:literal, $($active:literal),+ $(,)?) => {
        #[doc = concat!("SVE lane map `", stringify!($name), "`.")]
        #[doc = ""]
        #[doc = "# Safety"]
        #[doc = ""]
        #[doc = "`x0` is an `extern \"C\"` lane function. `z0` and `z1` are the"]
        #[doc = "SVE inputs and `p0` is the predicate. The caller is in"]
        #[doc = "non-streaming SVE with vector length at most 2048 bits."]
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            naked_asm!(
                ".arch_extension sve",
                "bti c",
                "stp x29, x30, [sp, #-16]!",
                "mov x29, sp",
                "stp x19, x20, [sp, #-16]!",
                "stp x21, x22, [sp, #-16]!",
                "stp x23, x24, [sp, #-16]!",
                "stp x25, x26, [sp, #-16]!",
                "mov x19, x0",
                "cntb x20",
                "cmp x20, #{vl_max}",
                "b.ls 8f",
                "brk #1",
                "8:",
                "mov x26, #{frame}",
                // Step the stack down by a page at a time so a guard page
                // cannot be skipped by the spill.
                "mov x9, x26",
                "3:",
                "cmp x9, #{page}",
                "b.ls 4f",
                "sub sp, sp, #{page}",
                "str xzr, [sp]",
                "sub x9, x9, #{page}",
                "b 3b",
                "4:",
                "sub sp, sp, x9",
                "str xzr, [sp]",
                "mov x9, sp",
                "str z8, [x9, #0, mul vl]",
                "str z9, [x9, #1, mul vl]",
                "str z10, [x9, #2, mul vl]",
                "str z11, [x9, #3, mul vl]",
                "str z12, [x9, #4, mul vl]",
                "str z13, [x9, #5, mul vl]",
                "str z14, [x9, #6, mul vl]",
                "str z15, [x9, #7, mul vl]",
                "str z16, [x9, #8, mul vl]",
                "str z17, [x9, #9, mul vl]",
                "str z18, [x9, #10, mul vl]",
                "str z19, [x9, #11, mul vl]",
                "str z20, [x9, #12, mul vl]",
                "str z21, [x9, #13, mul vl]",
                "str z22, [x9, #14, mul vl]",
                "str z23, [x9, #15, mul vl]",
                "str z0, [x9, #16, mul vl]",
                "str z1, [x9, #17, mul vl]",
                "add x22, sp, x20, lsl #4",
                "add x23, x22, x20",
                "add x21, x23, x20",
                // x20 = VL in bytes. x21 = sp+18*VL, 16-byte aligned.
                // Round x21 up to lcm(VL/8, 16) so `str p` meets VL/8
                // and max(VL/8, 16). ctz via rbit/clz; n is even and nonzero.
                "lsr x10, x20, #3",
                "rbit x11, x10",
                "clz x11, x11",
                "cmp x11, #4",
                "b.hs 5f",
                "mov x12, #4",
                "sub x12, x12, x11",
                "lsl x10, x10, x12",
                "5:",
                "udiv x11, x21, x10",
                "msub x12, x11, x10, x21",
                "cbz x12, 6f",
                "sub x12, x10, x12",
                "add x21, x21, x12",
                "6:",
                "str p0, [x21]",
                $lanes,
                "mov x25, #0",
                "1:",
                "cmp x25, x24",
                "b.hs 9f",
                $($active,)+
                "add x25, x25, #1",
                "b 1b",
                "9:",
                "mov x9, sp",
                "ldr z0, [x9, #16, mul vl]",
                "ldr z1, [x9, #17, mul vl]",
                "ldr z8, [x9, #0, mul vl]",
                "ldr z9, [x9, #1, mul vl]",
                "ldr z10, [x9, #2, mul vl]",
                "ldr z11, [x9, #3, mul vl]",
                "ldr z12, [x9, #4, mul vl]",
                "ldr z13, [x9, #5, mul vl]",
                "ldr z14, [x9, #6, mul vl]",
                "ldr z15, [x9, #7, mul vl]",
                "ldr z16, [x9, #8, mul vl]",
                "ldr z17, [x9, #9, mul vl]",
                "ldr z18, [x9, #10, mul vl]",
                "ldr z19, [x9, #11, mul vl]",
                "ldr z20, [x9, #12, mul vl]",
                "ldr z21, [x9, #13, mul vl]",
                "ldr z22, [x9, #14, mul vl]",
                "ldr z23, [x9, #15, mul vl]",
                "add sp, sp, x26",
                "ldp x25, x26, [sp], #16",
                "ldp x23, x24, [sp], #16",
                "ldp x21, x22, [sp], #16",
                "ldp x19, x20, [sp], #16",
                "ldp x29, x30, [sp], #16",
                "ret",
                vl_max = const SVE_VL_MAX,
                frame = const SVE_SPILL_BYTES,
                page = const SVE_PROBE_PAGE,
            );
        }
    };
}

// f64 governing bit is bit 0 of predicate byte `lane` (`svptrue_b64`).
sve_map!(
    sve_map_f64_unary,
    "lsr x24, x20, #3",
    "ldrb w9, [x21, x25]",
    "tbz w9, #0, 2f",
    "ldr d0, [x22, x25, lsl #3]",
    "blr x19",
    "str d0, [x22, x25, lsl #3]",
    "2:",
);
sve_map!(
    sve_map_f64_binary,
    "lsr x24, x20, #3",
    "ldrb w9, [x21, x25]",
    "tbz w9, #0, 2f",
    "ldr d0, [x22, x25, lsl #3]",
    "ldr d1, [x23, x25, lsl #3]",
    "blr x19",
    "str d0, [x22, x25, lsl #3]",
    "2:",
);
// f32 governing bit is predicate bit `lane * 4` (`svptrue_b32`).
sve_map!(
    sve_map_f32_unary,
    "lsr x24, x20, #2",
    "lsl x9, x25, #2",
    "lsr x10, x9, #3",
    "and x11, x9, #7",
    "ldrb w9, [x21, x10]",
    "lsr w9, w9, w11",
    "tbz w9, #0, 2f",
    "ldr s0, [x22, x25, lsl #2]",
    "blr x19",
    "str s0, [x22, x25, lsl #2]",
    "2:",
);
sve_map!(
    sve_map_f32_binary,
    "lsr x24, x20, #2",
    "lsl x9, x25, #2",
    "lsr x10, x9, #3",
    "and x11, x9, #7",
    "ldrb w9, [x21, x10]",
    "lsr w9, w9, w11",
    "tbz w9, #0, 2f",
    "ldr s0, [x22, x25, lsl #2]",
    "ldr s1, [x23, x25, lsl #2]",
    "blr x19",
    "str s0, [x22, x25, lsl #2]",
    "2:",
);

macro_rules! sve_export {
    ($abi:ident, $lane:ident, $map:ident) => {
        #[doc = concat!("SVE masked libmvec entry `", stringify!($abi), "`.")]
        #[doc = ""]
        #[doc = "Applies the matching purelibc scalar routine to each lane whose"]
        #[doc = "predicate bit is set. Inactive lanes keep the first input vector."]
        #[doc = ""]
        #[doc = "# Safety"]
        #[doc = ""]
        #[doc = "The caller is in non-streaming SVE. Unary arguments are `z0` and"]
        #[doc = "`p0`; binary arguments are `z0`, `z1`, and `p0`. The hardware"]
        #[doc = "vector length is at most 2048 bits."]
        #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
        #[unsafe(naked)]
        #[allow(non_snake_case, reason = "AArch64 SVE libmvec ABI name")]
        pub unsafe extern "C" fn $abi() {
            naked_asm!(
                "bti c",
                "adrp x0, {lane}",
                "add x0, x0, :lo12:{lane}",
                "b {map}",
                lane = sym $lane,
                map = sym $map,
            );
        }
    };
}

macro_rules! sve_unary {
    (f64, $lane:ident, $abi:ident, $scalar:ident) => {
        lane_unary!($lane, $scalar, c_double);
        sve_export!($abi, $lane, sve_map_f64_unary);
    };
    (f32, $lane:ident, $abi:ident, $scalar:ident) => {
        lane_unary!($lane, $scalar, f32);
        sve_export!($abi, $lane, sve_map_f32_unary);
    };
}

macro_rules! sve_binary {
    (f64, $lane:ident, $abi:ident, $scalar:ident) => {
        lane_binary!($lane, $scalar, c_double);
        sve_export!($abi, $lane, sve_map_f64_binary);
    };
    (f32, $lane:ident, $abi:ident, $scalar:ident) => {
        lane_binary!($lane, $scalar, f32);
        sve_export!($abi, $lane, sve_map_f32_binary);
    };
}

sve_unary!(f64, sve_lane_acos, _ZGVsMxv_acos, acos);
sve_unary!(f64, sve_lane_acosh, _ZGVsMxv_acosh, acosh);
sve_unary!(f64, sve_lane_acospi, _ZGVsMxv_acospi, acospi);
sve_unary!(f64, sve_lane_asin, _ZGVsMxv_asin, asin);
sve_unary!(f64, sve_lane_asinh, _ZGVsMxv_asinh, asinh);
sve_unary!(f64, sve_lane_asinpi, _ZGVsMxv_asinpi, asinpi);
sve_unary!(f64, sve_lane_atan, _ZGVsMxv_atan, atan);
sve_unary!(f64, sve_lane_atanh, _ZGVsMxv_atanh, atanh);
sve_unary!(f64, sve_lane_atanpi, _ZGVsMxv_atanpi, atanpi);
sve_unary!(f64, sve_lane_cbrt, _ZGVsMxv_cbrt, cbrt);
sve_unary!(f64, sve_lane_cos, _ZGVsMxv_cos, cos);
sve_unary!(f64, sve_lane_cosh, _ZGVsMxv_cosh, cosh);
sve_unary!(f64, sve_lane_cospi, _ZGVsMxv_cospi, cospi);
sve_unary!(f64, sve_lane_erf, _ZGVsMxv_erf, erf);
sve_unary!(f64, sve_lane_erfc, _ZGVsMxv_erfc, erfc);
sve_unary!(f64, sve_lane_exp, _ZGVsMxv_exp, exp);
sve_unary!(f64, sve_lane_exp10, _ZGVsMxv_exp10, exp10);
sve_unary!(f64, sve_lane_exp2, _ZGVsMxv_exp2, exp2);
sve_unary!(f64, sve_lane_expm1, _ZGVsMxv_expm1, expm1);
sve_unary!(f64, sve_lane_exp2m1, _ZGVsMxv_exp2m1, exp2m1);
sve_unary!(f64, sve_lane_exp10m1, _ZGVsMxv_exp10m1, exp10m1);
sve_unary!(f64, sve_lane_log, _ZGVsMxv_log, log);
sve_unary!(f64, sve_lane_log10, _ZGVsMxv_log10, log10);
sve_unary!(f64, sve_lane_log10p1, _ZGVsMxv_log10p1, log10p1);
sve_unary!(f64, sve_lane_log1p, _ZGVsMxv_log1p, log1p);
sve_unary!(f64, sve_lane_log2, _ZGVsMxv_log2, log2);
sve_unary!(f64, sve_lane_log2p1, _ZGVsMxv_log2p1, log2p1);
sve_unary!(f64, sve_lane_logp1, _ZGVsMxv_logp1, logp1);
sve_unary!(f64, sve_lane_rsqrt, _ZGVsMxv_rsqrt, rsqrt);
sve_unary!(f64, sve_lane_sin, _ZGVsMxv_sin, sin);
sve_unary!(f64, sve_lane_sinh, _ZGVsMxv_sinh, sinh);
sve_unary!(f64, sve_lane_sinpi, _ZGVsMxv_sinpi, sinpi);
sve_unary!(f64, sve_lane_tan, _ZGVsMxv_tan, tan);
sve_unary!(f64, sve_lane_tanh, _ZGVsMxv_tanh, tanh);
sve_unary!(f64, sve_lane_tanpi, _ZGVsMxv_tanpi, tanpi);

sve_binary!(f64, sve_lane_atan2, _ZGVsMxvv_atan2, atan2);
sve_binary!(f64, sve_lane_atan2pi, _ZGVsMxvv_atan2pi, atan2pi);
sve_binary!(f64, sve_lane_hypot, _ZGVsMxvv_hypot, hypot);
sve_binary!(f64, sve_lane_pow, _ZGVsMxvv_pow, pow);
sve_binary!(f64, sve_lane_powr, _ZGVsMxvv_powr, powr);

sve_unary!(f32, sve_lane_acosf, _ZGVsMxv_acosf, acosf);
sve_unary!(f32, sve_lane_acoshf, _ZGVsMxv_acoshf, acoshf);
sve_unary!(f32, sve_lane_acospif, _ZGVsMxv_acospif, acospif);
sve_unary!(f32, sve_lane_asinf, _ZGVsMxv_asinf, asinf);
sve_unary!(f32, sve_lane_asinhf, _ZGVsMxv_asinhf, asinhf);
sve_unary!(f32, sve_lane_asinpif, _ZGVsMxv_asinpif, asinpif);
sve_unary!(f32, sve_lane_atanf, _ZGVsMxv_atanf, atanf);
sve_unary!(f32, sve_lane_atanhf, _ZGVsMxv_atanhf, atanhf);
sve_unary!(f32, sve_lane_atanpif, _ZGVsMxv_atanpif, atanpif);
sve_unary!(f32, sve_lane_cbrtf, _ZGVsMxv_cbrtf, cbrtf);
sve_unary!(f32, sve_lane_cosf, _ZGVsMxv_cosf, cosf);
sve_unary!(f32, sve_lane_coshf, _ZGVsMxv_coshf, coshf);
sve_unary!(f32, sve_lane_cospif, _ZGVsMxv_cospif, cospif);
sve_unary!(f32, sve_lane_erff, _ZGVsMxv_erff, erff);
sve_unary!(f32, sve_lane_erfcf, _ZGVsMxv_erfcf, erfcf);
sve_unary!(f32, sve_lane_expf, _ZGVsMxv_expf, expf);
sve_unary!(f32, sve_lane_exp10f, _ZGVsMxv_exp10f, exp10f);
sve_unary!(f32, sve_lane_exp2f, _ZGVsMxv_exp2f, exp2f);
sve_unary!(f32, sve_lane_expm1f, _ZGVsMxv_expm1f, expm1f);
sve_unary!(f32, sve_lane_exp2m1f, _ZGVsMxv_exp2m1f, exp2m1f);
sve_unary!(f32, sve_lane_exp10m1f, _ZGVsMxv_exp10m1f, exp10m1f);
sve_unary!(f32, sve_lane_logf, _ZGVsMxv_logf, logf);
sve_unary!(f32, sve_lane_log10f, _ZGVsMxv_log10f, log10f);
sve_unary!(f32, sve_lane_log10p1f, _ZGVsMxv_log10p1f, log10p1f);
sve_unary!(f32, sve_lane_log1pf, _ZGVsMxv_log1pf, log1pf);
sve_unary!(f32, sve_lane_log2f, _ZGVsMxv_log2f, log2f);
sve_unary!(f32, sve_lane_log2p1f, _ZGVsMxv_log2p1f, log2p1f);
sve_unary!(f32, sve_lane_logp1f, _ZGVsMxv_logp1f, logp1f);
sve_unary!(f32, sve_lane_rsqrtf, _ZGVsMxv_rsqrtf, rsqrtf);
sve_unary!(f32, sve_lane_sinf, _ZGVsMxv_sinf, sinf);
sve_unary!(f32, sve_lane_sinhf, _ZGVsMxv_sinhf, sinhf);
sve_unary!(f32, sve_lane_sinpif, _ZGVsMxv_sinpif, sinpif);
sve_unary!(f32, sve_lane_tanf, _ZGVsMxv_tanf, tanf);
sve_unary!(f32, sve_lane_tanhf, _ZGVsMxv_tanhf, tanhf);
sve_unary!(f32, sve_lane_tanpif, _ZGVsMxv_tanpif, tanpif);

sve_binary!(f32, sve_lane_atan2f, _ZGVsMxvv_atan2f, atan2f);
sve_binary!(f32, sve_lane_atan2pif, _ZGVsMxvv_atan2pif, atan2pif);
sve_binary!(f32, sve_lane_hypotf, _ZGVsMxvv_hypotf, hypotf);
sve_binary!(f32, sve_lane_powf, _ZGVsMxvv_powf, powf);
sve_binary!(f32, sve_lane_powrf, _ZGVsMxvv_powrf, powrf);
