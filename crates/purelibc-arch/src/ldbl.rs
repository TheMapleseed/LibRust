//! Architecture-specific `long double` ABI shims (`va_list`, `strtold`, `copysignl`,
//! `fabsl`, `scalbnl`) for `x86_64` (80-bit x87) and `aarch64` (128-bit IEEE binary128).

use core::ffi::{CStr, VaList, c_char};

use purelibc_core::errno::set_errno;
use purelibc_core::ldbl::LongDouble;
use purelibc_core::strtod::parse_ldbl_slice;

/// Parses `long double` from C string `nptr`, storing end pointer and `errno` on range error.
///
/// # Safety
///
/// `nptr` must be null or point to a valid NUL-terminated C string; `endptr` must be
/// null or writable.
unsafe fn parse_ldbl_cstr(nptr: *const c_char, endptr: *mut *mut c_char) -> LongDouble {
    if nptr.is_null() {
        return LongDouble::zero(false);
    }
    // SAFETY: `nptr` is NUL-terminated per caller contract.
    let bytes = unsafe { CStr::from_ptr(nptr) }.to_bytes();
    let parsed = parse_ldbl_slice(bytes);
    if !endptr.is_null() {
        // SAFETY: `endptr` is non-null and writable; `parsed.consumed <= bytes.len()`.
        unsafe { *endptr = nptr.add(parsed.consumed).cast_mut() };
    }
    if let Some(err) = parsed.errno {
        set_errno(err);
    }
    parsed.value
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;
    use core::arch::aarch64::uint64x2_t;
    use core::ffi::c_int;
    use purelibc_core::ldbl::{from_raw_u128, to_raw_u128};
    use purelibc_core::math::{copysignl_f128_bits, fabsl_f128_bits, scalbnl_f128_bits};

    #[inline]
    fn to_u128(v: uint64x2_t) -> u128 {
        // SAFETY: `uint64x2_t` and `[u64; 2]` have identical 16-byte layout on aarch64.
        let lanes: [u64; 2] = unsafe { core::mem::transmute(v) };
        u128::from(lanes[0]) | (u128::from(lanes[1]) << 64)
    }

    #[inline]
    fn from_u128(bits: u128) -> uint64x2_t {
        let lanes = [bits as u64, (bits >> 64) as u64];
        // SAFETY: `[u64; 2]` and `uint64x2_t` have identical 16-byte layout on aarch64.
        unsafe { core::mem::transmute(lanes) }
    }

    #[repr(C)]
    struct VaListAarch64 {
        stack: *mut u8,
        gr_top: *mut u8,
        vr_top: *mut u8,
        gr_offs: i32,
        vr_offs: i32,
    }

    /// Extracts next `long double` argument from `VaList` on `aarch64` AAPCS64.
    ///
    /// # Safety
    ///
    /// Next variadic argument in `ap` must be a `long double`.
    pub unsafe fn va_arg_long_double(ap: &mut VaList<'_>) -> LongDouble {
        // SAFETY: `VaList` on `aarch64` Linux has layout `VaListAarch64` (32 bytes).
        let raw = unsafe { &mut *(&raw mut *ap).cast::<VaListAarch64>() };
        let addr = if raw.vr_offs < 0 && raw.vr_offs + 16 <= 0 {
            // SAFETY: `__vr_top + vr_offs` points within saved FP/SIMD register save area.
            let p = unsafe { raw.vr_top.offset(raw.vr_offs as isize) };
            raw.vr_offs += 16;
            p
        } else {
            raw.vr_offs = 0;
            let p = ((raw.stack as usize + 15) & !15) as *mut u8;
            // SAFETY: advancing `__stack` past 16-byte aligned argument slot.
            raw.stack = unsafe { p.add(16) };
            p
        };
        // SAFETY: `addr` points to 16 readable bytes holding IEEE binary128 `long double`.
        let bits = unsafe { addr.cast::<u128>().read_unaligned() };
        from_raw_u128(bits)
    }

    /// Converts string `nptr` to IEEE binary128 `long double` (`strtold(3)`) on `aarch64`.
    ///
    /// # Safety
    ///
    /// `nptr` must point to a NUL-terminated string; `endptr` must be null or writable.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn strtold(nptr: *const c_char, endptr: *mut *mut c_char) -> uint64x2_t {
        // SAFETY: `parse_ldbl_cstr` honors `nptr`/`endptr` contracts.
        let val = unsafe { parse_ldbl_cstr(nptr, endptr) };
        from_u128(to_raw_u128(val))
    }

    /// `long double` sign transfer (`copysignl`) on `aarch64` (IEEE binary128 in `q0`/`q1`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn copysignl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        from_u128(copysignl_f128_bits(to_u128(x), to_u128(y)))
    }

    /// `long double` absolute value (`fabsl`) on `aarch64`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fabsl(x: uint64x2_t) -> uint64x2_t {
        from_u128(fabsl_f128_bits(to_u128(x)))
    }

    /// `long double` binary scaling (`scalbnl`) on `aarch64`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn scalbnl(x: uint64x2_t, n: c_int) -> uint64x2_t {
        from_u128(scalbnl_f128_bits(to_u128(x), n))
    }
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;
    use core::arch::global_asm;
    use purelibc_core::ldbl::{from_x87_bytes, to_x87_bytes};

    #[repr(C)]
    struct VaListX86_64 {
        gp_offset: u32,
        fp_offset: u32,
        overflow_arg_area: *mut u8,
        reg_save_area: *mut u8,
    }

    /// Extracts next `long double` argument from `VaList` on SysV `x86_64`.
    ///
    /// # Safety
    ///
    /// Next variadic argument in `ap` must be a `long double`.
    pub unsafe fn va_arg_long_double(ap: &mut VaList<'_>) -> LongDouble {
        // SAFETY: `VaList` on `x86_64` SysV ABI has layout `VaListX86_64` (24 bytes).
        let raw = unsafe { &mut *(&raw mut *ap).cast::<VaListX86_64>() };
        let addr = ((raw.overflow_arg_area as usize + 15) & !15) as *mut u8;
        // SAFETY: `overflow_arg_area` advances by 16 bytes for `long double` (CLASS_MEMORY).
        raw.overflow_arg_area = unsafe { addr.add(16) };
        // SAFETY: `addr` points to 10 readable bytes of x87 80-bit `long double`.
        let bytes = unsafe { addr.cast::<[u8; 10]>().read() };
        from_x87_bytes(bytes)
    }

    /// Helper writing 80-bit x87 `long double` bytes for `strtold` on `x86_64`.
    ///
    /// # Safety
    ///
    /// `nptr` must point to a NUL-terminated string; `endptr` must be null or writable;
    /// `out` must be writable for 10 bytes.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_strtold_bytes(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `parse_ldbl_cstr` honors `nptr`/`endptr` contracts and `out` is writable.
        let val = unsafe { parse_ldbl_cstr(nptr, endptr) };
        // SAFETY: `out` points to 10 writable stack bytes.
        unsafe { *out = to_x87_bytes(val) };
    }

    #[cfg(feature = "export-symbols")]
    global_asm!(
        ".text",
        ".globl strtold",
        ".type strtold,@function",
        "strtold:",
        "sub rsp, 24",
        "lea rdx, [rsp]",
        "call {strtold_bytes}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        strtold_bytes = sym purelibc_strtold_bytes,
    );

    // SysV x86_64 passes `long double` parameters on the stack (`[rsp+8]`, `[rsp+24]`)
    // and returns `long double` on the x87 stack `st(0)`.
    global_asm!(
        ".text",
        ".globl purelibc_copysignl",
        ".type purelibc_copysignl,@function",
        "purelibc_copysignl:",
        "mov ax, word ptr [rsp + 16]",
        "mov dx, word ptr [rsp + 32]",
        "and ax, 0x7fff",
        "and dx, 0x8000",
        "or ax, dx",
        "sub rsp, 16",
        "mov rcx, qword ptr [rsp + 24]",
        "mov qword ptr [rsp], rcx",
        "mov word ptr [rsp + 8], ax",
        "fld tbyte ptr [rsp]",
        "add rsp, 16",
        "ret",
        ".globl purelibc_fabsl",
        ".type purelibc_fabsl,@function",
        "purelibc_fabsl:",
        "fld tbyte ptr [rsp + 8]",
        "fabs",
        "ret",
        ".globl purelibc_scalbnl",
        ".type purelibc_scalbnl,@function",
        "purelibc_scalbnl:",
        "sub rsp, 16",
        "cvtsi2sd xmm0, edi",
        "movsd qword ptr [rsp], xmm0",
        "fld qword ptr [rsp]",
        "fld tbyte ptr [rsp + 24]",
        "fscale",
        "fstp st(1)",
        "add rsp, 16",
        "ret",
    );

    #[cfg(feature = "export-symbols")]
    global_asm!(
        ".globl copysignl",
        ".globl fabsl",
        ".globl scalbnl",
        ".set copysignl, purelibc_copysignl",
        ".set fabsl, purelibc_fabsl",
        ".set scalbnl, purelibc_scalbnl",
    );

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" {
        fn purelibc_copysignl();
        fn purelibc_fabsl();
        fn purelibc_scalbnl();
        fn strtold();
    }

    #[cfg(feature = "export-symbols")]
    #[used]
    static KEEP_X87_LDBL: [crate::KeepSym; 4] = [
        crate::KeepSym(purelibc_copysignl as *const ()),
        crate::KeepSym(purelibc_fabsl as *const ()),
        crate::KeepSym(purelibc_scalbnl as *const ()),
        crate::KeepSym(strtold as *const ()),
    ];
}

pub use arch::*;

#[cfg(test)]
mod tests {
    use super::*;
    use purelibc_core::errno::{ERANGE, get_errno, set_errno};

    #[test]
    fn strtold_parses_boundary_cases() {
        set_errno(0);
        // SAFETY: all test inputs are NUL-terminated static strings.
        unsafe {
            let inf = parse_ldbl_cstr(c"1e+1000000".as_ptr(), core::ptr::null_mut());
            assert!(inf.is_inf && !inf.neg);
            assert_eq!(get_errno(), ERANGE);
            let zero = parse_ldbl_cstr(c"1e-1000000".as_ptr(), core::ptr::null_mut());
            assert!(zero.is_zero && !zero.neg);

            #[cfg(target_arch = "x86_64")]
            {
                let mut out = [0u8; 10];
                purelibc_strtold_bytes(
                    c".1822599765941237301264202966809709908199525407846781671860490243514185844316698e-4950".as_ptr(),
                    core::ptr::null_mut(),
                    &raw mut out,
                );
                assert_eq!(out, [0u8; 10]);
                purelibc_strtold_bytes(
                    c".1822599765941237301264202966809709908199525407846781671860490243514185844316699e-4950".as_ptr(),
                    core::ptr::null_mut(),
                    &raw mut out,
                );
                assert_eq!(out, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                purelibc_strtold_bytes(
                    c"118973149535723176505351158982948.86679662540046955672e4900".as_ptr(),
                    core::ptr::null_mut(),
                    &raw mut out,
                );
                assert_eq!(
                    out,
                    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x7f]
                );
                purelibc_strtold_bytes(
                    c"118973149535723176505351158982948.86679662540046955673e4900".as_ptr(),
                    core::ptr::null_mut(),
                    &raw mut out,
                );
                assert_eq!(out, [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x7f]);
            }

            #[cfg(target_arch = "aarch64")]
            {
                let v1 = parse_ldbl_cstr(
                    c"0x1.111111111111111111111111111281".as_ptr(),
                    core::ptr::null_mut(),
                );
                assert_eq!(
                    purelibc_core::ldbl::to_raw_u128(v1),
                    0x3fff_1111_1111_1111_1111_1111_1111_1113
                );
                let v2 = parse_ldbl_cstr(
                    c"0x1.11111111111111111111111111111".as_ptr(),
                    core::ptr::null_mut(),
                );
                assert_eq!(
                    purelibc_core::ldbl::to_raw_u128(v2),
                    0x3fff_1111_1111_1111_1111_1111_1111_1111
                );
            }
        }
    }
}
