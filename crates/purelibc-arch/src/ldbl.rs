//! Architecture-specific `long double` and `long double _Complex` ABI shims
//! for `x86_64` (80-bit x87) and `aarch64` (128-bit IEEE binary128).

use core::ffi::{CStr, VaList, c_char, c_int};
#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use core::ffi::{c_double, c_float, c_long, c_longlong};

#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use purelibc_core::complex::{
    C128, c128_abs, c128_acos, c128_acosh, c128_arg, c128_asin, c128_asinh, c128_atan, c128_atanh,
    c128_conj, c128_cos, c128_cosh, c128_exp, c128_log, c128_pow, c128_proj, c128_sin, c128_sinh,
    c128_sqrt, c128_tan, c128_tanh,
};
use purelibc_core::errno::set_errno;
use purelibc_core::ldbl::LongDouble;
#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use purelibc_core::math::RoundMode;
#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use purelibc_core::mathl::{self, Fp128};
use purelibc_core::strtod::{ParsedLdbl, parse_ldbl_with};

use crate::numfmt::current_numeric_format;

use crate::fenv::{current_round_mode, raise_conversion_flags};

/// Legacy global sign of `lgamma(x)` / `lgammal(x)` (`signgam` / `__signgam`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut signgam: c_int = 0;

#[cfg(all(feature = "export-symbols", target_arch = "x86_64"))]
core::arch::global_asm!(".globl __signgam", ".set __signgam, signgam");

#[cfg(all(feature = "export-symbols", target_arch = "aarch64"))]
core::arch::global_asm!(".globl __signgam", ".set __signgam, signgam");

/// Platform C `wchar_t` type (`i32` on `x86_64`, `u32` on `aarch64`).
#[cfg(target_arch = "x86_64")]
pub type ArchWchar = i32;
/// Platform C `wchar_t` type (`i32` on `x86_64`, `u32` on `aarch64`).
#[cfg(target_arch = "aarch64")]
pub type ArchWchar = u32;

#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
#[inline]
fn arch_round_mode() -> RoundMode {
    current_round_mode()
}

/// Parses `long double` from C string `nptr`, storing end pointer and `errno` on range error.
///
/// # Safety
///
/// `nptr` must be null or point to a valid NUL-terminated C string; `endptr` must be
/// null or writable.
unsafe fn parse_ldbl_cstr(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    group: bool,
) -> LongDouble {
    if nptr.is_null() {
        return LongDouble::zero(false);
    }
    // SAFETY: `nptr` is NUL-terminated per caller contract.
    let bytes = unsafe { CStr::from_ptr(nptr) }.to_bytes();
    let parsed = parse_ldbl_current(bytes, group);
    if !endptr.is_null() {
        // SAFETY: `endptr` is non-null and writable; `parsed.consumed <= bytes.len()`.
        unsafe { *endptr = nptr.add(parsed.consumed).cast_mut() };
    }
    finish_ldbl_parse(&parsed)
}

/// Parses under the current rounding mode and numeric locale.
fn parse_ldbl_current(bytes: &[u8], group: bool) -> ParsedLdbl {
    parse_ldbl_with(
        bytes,
        current_round_mode(),
        &current_numeric_format(),
        group,
    )
}

/// Raises the IEEE flags and `errno` the conversion reported; returns the value.
fn finish_ldbl_parse(parsed: &ParsedLdbl) -> LongDouble {
    raise_conversion_flags(parsed.status);
    if let Some(err) = parsed.errno {
        set_errno(err);
    }
    parsed.value
}

/// Parses `long double` from wide string `nptr` (`wcstold(3)`).
///
/// # Safety
///
/// `nptr` must be null or NUL-terminated; `endptr` must be null or writable.
unsafe fn parse_ldbl_wcstr(
    nptr: *const ArchWchar,
    endptr: *mut *mut ArchWchar,
    group: bool,
) -> LongDouble {
    if nptr.is_null() {
        return LongDouble::zero(false);
    }
    // The ASCII prefix is parsed whole: dropping digits would change both the
    // value and `endptr`.
    let mut len = 0usize;
    loop {
        // SAFETY: the caller guarantees `nptr` is NUL-terminated.
        let raw_cp = unsafe { *nptr.add(len) };
        if !(raw_cp > 0 && raw_cp < 0x80) {
            break;
        }
        len += 1;
    }
    let mut stack = [0u8; 512];
    let mut heap: *mut u8 = core::ptr::null_mut();
    let buf: &mut [u8] = if len <= stack.len() {
        &mut stack[..len]
    } else {
        heap = purelibc_alloc::heap::purelibc_malloc(len).cast();
        if heap.is_null() {
            set_errno(purelibc_core::errno::ENOMEM);
            if !endptr.is_null() {
                // SAFETY: `endptr` is writable.
                unsafe { *endptr = nptr.cast_mut() };
            }
            return LongDouble::zero(false);
        }
        // SAFETY: `heap` is a live allocation of `len` bytes owned by this call.
        unsafe { core::slice::from_raw_parts_mut(heap, len) }
    };
    for (i, slot) in buf.iter_mut().enumerate() {
        // SAFETY: `i < len` units were just scanned as readable ASCII.
        *slot = unsafe { *nptr.add(i) } as u8;
    }
    let parsed = parse_ldbl_current(buf, group);
    if !heap.is_null() {
        // SAFETY: `heap` came from `purelibc_malloc` and `buf` is not used afterwards.
        unsafe { purelibc_alloc::heap::purelibc_free(heap.cast()) };
    }
    if !endptr.is_null() {
        // SAFETY: `endptr` is writable and `parsed.consumed <= len`.
        unsafe { *endptr = nptr.add(parsed.consumed).cast_mut() };
    }
    finish_ldbl_parse(&parsed)
}

#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
#[inline]
fn ldbl_unary(x: LongDouble, f: fn(Fp128) -> Fp128) -> LongDouble {
    f(Fp128::from_ldbl(x)).to_ldbl_mode(arch_round_mode(), false)
}

#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
#[inline]
fn ldbl_binary(x: LongDouble, y: LongDouble, f: fn(Fp128, Fp128) -> Fp128) -> LongDouble {
    f(Fp128::from_ldbl(x), Fp128::from_ldbl(y)).to_ldbl_mode(arch_round_mode(), false)
}

#[cfg(all(target_arch = "x86_64", feature = "export-symbols"))]
#[inline]
fn ldbl_complex_unary(
    z: (LongDouble, LongDouble),
    f: fn(C128) -> C128,
) -> (LongDouble, LongDouble) {
    let r = f(C128::new(Fp128::from_ldbl(z.0), Fp128::from_ldbl(z.1)));
    (r.re.to_ldbl(), r.im.to_ldbl())
}

/// Shared `strfroml` glue for `x86_64` and `aarch64`: formats a `long double` the way
/// C23 `strfromX` does. The format has no `L` modifier, so every floating conversion
/// reads the `long double` value.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
mod strfrom_ld {
    use super::*;
    use purelibc_core::printf::{LenMod, PrintArgs, format_fp_into_with};

    /// Single `long double` value as a printf argument source.
    struct LdValue(LongDouble);

    impl PrintArgs for LdValue {
        fn next_cint(&mut self) -> c_int {
            0
        }
        fn next_i64(&mut self, _: LenMod) -> i64 {
            0
        }
        fn next_u64(&mut self, _: LenMod) -> u64 {
            0
        }
        fn next_ptr_addr(&mut self) -> usize {
            0
        }
        fn next_f64(&mut self) -> f64 {
            0.0
        }
        fn next_ldbl(&mut self) -> LongDouble {
            self.0
        }
        fn float_is_ldbl(&self) -> bool {
            true
        }
        fn with_next_cstr(&mut self, _: Option<usize>, f: &mut dyn FnMut(&[u8])) {
            f(b"");
        }
        fn write_count(&mut self, _: LenMod, _: usize) {}
    }

    /// Formats `value` into `s` (`n` bytes) with printf `format`; returns the full length.
    ///
    /// # Safety
    ///
    /// When `s` is non-null it must be writable for `n` bytes; `format` must be null or a
    /// NUL-terminated string.
    pub(super) unsafe fn strfrom_ld(
        s: *mut c_char,
        n: usize,
        format: *const c_char,
        value: LongDouble,
    ) -> c_int {
        let fmt: &[u8] = if format.is_null() {
            b"%g"
        } else {
            // SAFETY: caller guarantees `format` is NUL-terminated.
            unsafe { CStr::from_ptr(format) }.to_bytes()
        };
        // Reserve one byte for the NUL terminator.
        let cap = n.saturating_sub(1);
        let dst: &mut [u8] = if s.is_null() || cap == 0 {
            &mut []
        } else {
            // SAFETY: `s` is writable for `n` bytes per caller contract; `cap < n`.
            unsafe { core::slice::from_raw_parts_mut(s.cast::<u8>(), cap) }
        };
        let total = format_fp_into_with(
            dst,
            fmt,
            &mut LdValue(value),
            crate::numfmt::current_numeric_format(),
        );
        if !s.is_null() && n > 0 {
            // SAFETY: the NUL index is at most `cap < n`, inside the caller's buffer.
            unsafe { *s.add(total.min(cap)).cast::<u8>() = 0 };
        }
        total as c_int
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::*;
    use core::arch::aarch64::uint64x2_t;
    use purelibc_core::ldbl::{from_raw_u128, to_raw_u128};
    use purelibc_core::math::{copysignl_f128_bits, fabsl_f128_bits, scalbnl_f128_bits};

    /// `long double _Complex` AAPCS64 HFA wrapper (`[uint64x2_t; 2]` passed in `q0`/`q1`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct LongDoubleComplex {
        /// Real part.
        pub re: uint64x2_t,
        /// Imaginary part.
        pub im: uint64x2_t,
    }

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

    #[inline]
    fn to_ld(v: uint64x2_t) -> LongDouble {
        from_raw_u128(to_u128(v))
    }

    #[inline]
    fn from_ld(v: LongDouble) -> uint64x2_t {
        from_u128(to_raw_u128(v))
    }

    #[inline]
    fn to_c128(z: LongDoubleComplex) -> C128 {
        C128::new(Fp128::from_ldbl(to_ld(z.re)), Fp128::from_ldbl(to_ld(z.im)))
    }

    #[inline]
    fn from_c128(c: C128) -> LongDoubleComplex {
        LongDoubleComplex {
            re: from_ld(c.re.to_ldbl()),
            im: from_ld(c.im.to_ldbl()),
        }
    }

    #[repr(C)]
    struct VaListAarch64 {
        stack: *mut u8,
        gr_top: *mut u8,
        vr_top: *mut u8,
        gr_offs: i32,
        vr_offs: i32,
    }

    /// Stores ABI `long double` (IEEE binary128) at `dst`.
    ///
    /// # Safety
    ///
    /// `dst` must be writable for 16 bytes with suitable alignment for `long double`.
    pub unsafe fn store_long_double(dst: *mut u8, val: LongDouble) {
        let bits = to_raw_u128(val);
        // SAFETY: caller guarantees a writable 16-byte `long double` slot.
        unsafe { dst.cast::<u128>().write_unaligned(bits) };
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
        from_ld(unsafe { parse_ldbl_cstr(nptr, endptr, false) })
    }

    /// glibc-internal `__strtold_internal`: `strtold` with a locale-grouping flag, on
    /// `aarch64`.
    ///
    /// # Safety
    ///
    /// See [`strtold`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn __strtold_internal(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        group: c_int,
    ) -> uint64x2_t {
        // SAFETY: `parse_ldbl_cstr` honors `nptr`/`endptr` contracts.
        from_ld(unsafe { parse_ldbl_cstr(nptr, endptr, group != 0) })
    }

    /// Converts wide string `nptr` to IEEE binary128 `long double` (`wcstold(3)`) on `aarch64`.
    ///
    /// # Safety
    ///
    /// `nptr` must point to a NUL-terminated wide string; `endptr` must be null or writable.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn wcstold(
        nptr: *const ArchWchar,
        endptr: *mut *mut ArchWchar,
    ) -> uint64x2_t {
        // SAFETY: `parse_ldbl_wcstr` honors `nptr`/`endptr` contracts.
        from_ld(unsafe { parse_ldbl_wcstr(nptr, endptr, false) })
    }

    /// glibc-internal `__wcstold_internal`: `wcstold` with a locale-grouping flag, on
    /// `aarch64`.
    ///
    /// # Safety
    ///
    /// See [`wcstold`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn __wcstold_internal(
        nptr: *const ArchWchar,
        endptr: *mut *mut ArchWchar,
        group: c_int,
    ) -> uint64x2_t {
        // SAFETY: `parse_ldbl_wcstr` honors `nptr`/`endptr` contracts.
        from_ld(unsafe { parse_ldbl_wcstr(nptr, endptr, group != 0) })
    }

    // On aarch64, `_Float64x` / `_Float128` / `long double` share the IEEE binary128 ABI.
    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".globl strtof64x",
        ".set strtof64x, strtold",
        ".globl strtof128",
        ".set strtof128, strtold",
        ".globl __strtof128_internal",
        ".set __strtof128_internal, __strtold_internal",
        ".globl wcstof64x",
        ".set wcstof64x, wcstold",
        ".globl wcstof128",
        ".set wcstof128, wcstold",
        ".globl __wcstof128_internal",
        ".set __wcstof128_internal, __wcstold_internal",
        ".globl strfromf64x",
        ".set strfromf64x, strfroml",
        ".globl strfromf128",
        ".set strfromf128, strfroml",
    );

    /// `long double` sign transfer (`copysignl`) on `aarch64`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn copysignl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        from_u128(copysignl_f128_bits(to_u128(x), to_u128(y)))
    }

    /// TS 18661 `_Float64x` `copysign` (`copysignf64x`): `long double` on `aarch64`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn copysignf64x(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        copysignl(x, y)
    }

    /// `strfroml` on `aarch64`: the `long double` (binary128) argument arrives in `v0`.
    ///
    /// # Safety
    ///
    /// `s` must be null with `n == 0`, or writable for `n` bytes; `format` must be
    /// a valid NUL-terminated `strfrom` format.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn strfroml(
        s: *mut c_char,
        n: usize,
        format: *const c_char,
        fp: uint64x2_t,
    ) -> c_int {
        // SAFETY: forwarded; `s`/`format` meet the `strfroml` contract.
        unsafe { super::strfrom_ld::strfrom_ld(s, n, format, to_ld(fp)) }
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

    /// `long double` binary scaling (`ldexpl`) on `aarch64`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn ldexpl(x: uint64x2_t, exp: c_int) -> uint64x2_t {
        scalbnl(x, exp)
    }

    /// `long double` binary scaling (`scalblnl`) on `aarch64`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn scalblnl(x: uint64x2_t, n: c_long) -> uint64x2_t {
        let clamped = n.clamp(i64::from(c_int::MIN), i64::from(c_int::MAX)) as c_int;
        scalbnl(x, clamped)
    }

    /// `long double` square root (`sqrtl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn sqrtl(x: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_sqrt_mode(to_ld(x), arch_round_mode()))
    }

    /// `long double` rounding according to active rounding mode (`rintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn rintl(x: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_rint_mode(to_ld(x), arch_round_mode(), true))
    }

    /// `long double` silent rounding (`nearbyintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nearbyintl(x: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_rint_mode(to_ld(x), arch_round_mode(), false))
    }

    /// Rounds `long double` to `long` using active rounding mode (`lrintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn lrintl(x: uint64x2_t) -> c_long {
        mathl::ldbl_to_i64(to_ld(x), Some(arch_round_mode())) as c_long
    }

    /// Rounds `long double` to `long long` using active rounding mode (`llrintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn llrintl(x: uint64x2_t) -> c_longlong {
        mathl::ldbl_to_i64(to_ld(x), Some(arch_round_mode())) as c_longlong
    }

    /// Rounds `long double` to `long`, ties away from zero (`lroundl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn lroundl(x: uint64x2_t) -> c_long {
        mathl::ldbl_to_i64(to_ld(x), None) as c_long
    }

    /// Rounds `long double` to `long long`, ties away from zero (`llroundl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn llroundl(x: uint64x2_t) -> c_longlong {
        mathl::ldbl_to_i64(to_ld(x), None) as c_longlong
    }

    /// `long double` fused multiply-add (`fmal`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fmal(x: uint64x2_t, y: uint64x2_t, z: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_fma_mode(
            to_ld(x),
            to_ld(y),
            to_ld(z),
            arch_round_mode(),
        ))
    }

    /// Binary exponent as `c_int` (`ilogbl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn ilogbl(x: uint64x2_t) -> c_int {
        mathl::ldbl_ilogb(to_ld(x))
    }

    /// `__isinfl`: 1 for +inf, -1 for -inf, else 0.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __isinfl(x: uint64x2_t) -> c_int {
        purelibc_core::classify::isinf_f128(to_u128(x))
    }

    /// `isinfl`: see [`__isinfl`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn isinfl(x: uint64x2_t) -> c_int {
        __isinfl(x)
    }

    /// `__isnanl`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __isnanl(x: uint64x2_t) -> c_int {
        purelibc_core::classify::isnan_f128(to_u128(x))
    }

    /// `isnanl`: see [`__isnanl`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn isnanl(x: uint64x2_t) -> c_int {
        __isnanl(x)
    }

    /// `__finitel`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __finitel(x: uint64x2_t) -> c_int {
        purelibc_core::classify::finite_f128(to_u128(x))
    }

    /// `finitel`: see [`__finitel`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn finitel(x: uint64x2_t) -> c_int {
        __finitel(x)
    }

    /// `__signbitl`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __signbitl(x: uint64x2_t) -> c_int {
        purelibc_core::classify::signbit_f128(to_u128(x))
    }

    /// Unbiased exponent as `long double` (`logbl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn logbl(x: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_logb(to_ld(x)))
    }

    /// Positive difference (`fdiml`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fdiml(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_fdim_mode(to_ld(x), to_ld(y), arch_round_mode()))
    }

    /// IEEE `fmaxl`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fmaxl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_fmax(to_ld(x), to_ld(y)))
    }

    /// IEEE `fminl`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fminl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_fmin(to_ld(x), to_ld(y)))
    }

    /// IEEE remainder (`remainderl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn remainderl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        let (r, _) = mathl::remquo(Fp128::from_ldbl(to_ld(x)), Fp128::from_ldbl(to_ld(y)));
        from_ld(r.to_ldbl())
    }

    /// Remainder and quotient bits (`remquol`).
    ///
    /// # Safety
    ///
    /// `quo` must be null or writable for `c_int`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn remquol(x: uint64x2_t, y: uint64x2_t, quo: *mut c_int) -> uint64x2_t {
        let (r, q) = mathl::remquo(Fp128::from_ldbl(to_ld(x)), Fp128::from_ldbl(to_ld(y)));
        if !quo.is_null() {
            // SAFETY: `quo` is non-null and writable per caller contract.
            unsafe { *quo = q };
        }
        from_ld(r.to_ldbl())
    }

    /// Splits `long double` into `[0.5, 1)` and power-of-2 exponent (`frexpl`).
    ///
    /// # Safety
    ///
    /// `exp` must be null or writable for `c_int`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn frexpl(x: uint64x2_t, exp: *mut c_int) -> uint64x2_t {
        let (m, e) = mathl::ldbl_frexp(to_ld(x));
        if !exp.is_null() {
            // SAFETY: `exp` is non-null and writable per caller contract.
            unsafe { *exp = e };
        }
        from_ld(m)
    }

    /// Splits `long double` into integer (`*iptr`) and fractional part (`modfl`).
    ///
    /// # Safety
    ///
    /// `iptr` must be null or writable for `long double`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn modfl(x: uint64x2_t, iptr: *mut uint64x2_t) -> uint64x2_t {
        let (frac, int_part) = mathl::ldbl_modf(to_ld(x));
        if !iptr.is_null() {
            // SAFETY: `iptr` is non-null and writable per caller contract.
            unsafe { *iptr = from_ld(int_part) };
        }
        from_ld(frac)
    }

    /// Next representable `long double` after `x` toward `y` (`nextafterl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nextafterl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        from_ld(mathl::ldbl_nextafter(to_ld(x), to_ld(y)))
    }

    /// Next representable `long double` after `x` toward `y` (`nexttowardl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nexttowardl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        nextafterl(x, y)
    }

    /// Next representable `double` after `x` toward `long double y` (`nexttoward`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nexttoward(x: c_double, y: uint64x2_t) -> c_double {
        mathl::f64_nexttoward(x, to_ld(y))
    }

    /// Next representable `float` after `x` toward `long double y` (`nexttowardf`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nexttowardf(x: c_float, y: uint64x2_t) -> c_float {
        mathl::f32_nexttoward(x, to_ld(y))
    }

    /// Quiet NaN (`nanl`).
    ///
    /// # Safety
    ///
    /// `tagp` must be null or point to a NUL-terminated tag string.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn nanl(tagp: *const c_char) -> uint64x2_t {
        let tag = if tagp.is_null() {
            None
        } else {
            // SAFETY: caller guarantees `tagp` is NUL-terminated when non-null.
            Some(unsafe { CStr::from_ptr(tagp) }.to_bytes())
        };
        from_ld(mathl::ldbl_nan_from_bytes(tag))
    }

    /// Simultaneous sine and cosine (`sincosl`).
    ///
    /// # Safety
    ///
    /// `sinp` and `cosp` must be null or writable for `long double`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn sincosl(x: uint64x2_t, sinp: *mut uint64x2_t, cosp: *mut uint64x2_t) {
        let mode = arch_round_mode();
        let (s, c) = mathl::sincos(Fp128::from_ldbl(to_ld(x)));
        if !sinp.is_null() {
            // SAFETY: `sinp` is non-null and writable per caller contract.
            unsafe { *sinp = from_ld(s.to_ldbl_mode(mode, false)) };
        }
        if !cosp.is_null() {
            // SAFETY: `cosp` is non-null and writable per caller contract.
            unsafe { *cosp = from_ld(c.to_ldbl_mode(mode, false)) };
        }
    }

    /// Reentrant natural log of `|Gamma(x)|` (`lgammal_r`).
    ///
    /// # Safety
    ///
    /// `signp` must be null or writable for `c_int`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn lgammal_r(x: uint64x2_t, signp: *mut c_int) -> uint64x2_t {
        let (v, s) = mathl::lgamma_r(Fp128::from_ldbl(to_ld(x)));
        if !signp.is_null() {
            // SAFETY: `signp` is non-null and writable per caller contract.
            unsafe { *signp = s };
        }
        from_ld(v.to_ldbl())
    }

    /// Natural log of `|Gamma(x)|` storing sign in `signgam` (`lgammal`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn lgammal(x: uint64x2_t) -> uint64x2_t {
        let (v, s) = mathl::lgamma_r(Fp128::from_ldbl(to_ld(x)));
        // SAFETY: `signgam` is the POSIX global integer updated by `lgammal`.
        unsafe { signgam = s };
        from_ld(v.to_ldbl())
    }

    macro_rules! aarch64_ldbl_unary {
        ($($c_name:ident => $fn_name:path),* $(,)?) => {
            $(
                /// `long double` mathematical operation on `aarch64`.
                #[allow(improper_ctypes_definitions)]
                #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
                pub extern "C" fn $c_name(x: uint64x2_t) -> uint64x2_t {
                    from_ld(ldbl_unary(to_ld(x), $fn_name))
                }
            )*
        };
    }

    macro_rules! aarch64_ldbl_binary {
        ($($c_name:ident => $fn_name:path),* $(,)?) => {
            $(
                /// Binary `long double` mathematical operation on `aarch64`.
                #[allow(improper_ctypes_definitions)]
                #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
                pub extern "C" fn $c_name(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
                    from_ld(ldbl_binary(to_ld(x), to_ld(y), $fn_name))
                }
            )*
        };
    }

    aarch64_ldbl_unary!(
        cbrtl => mathl::cbrt,
        floorl => mathl::floor,
        ceill => mathl::ceil,
        truncl => mathl::trunc,
        roundl => mathl::round_away,
        sinl => mathl::sin,
        cosl => mathl::cos,
        tanl => mathl::tan,
        atanl => mathl::atan,
        asinl => mathl::asin,
        acosl => mathl::acos,
        expl => mathl::exp,
        exp2l => mathl::exp2,
        exp10l => mathl::exp10,
        pow10l => mathl::exp10,
        expm1l => mathl::expm1,
        logl => mathl::log,
        log2l => mathl::log2,
        log10l => mathl::log10,
        log1pl => mathl::log1p,
        sinhl => mathl::sinh,
        coshl => mathl::cosh,
        tanhl => mathl::tanh,
        asinhl => mathl::asinh,
        acoshl => mathl::acosh,
        atanhl => mathl::atanh,
        erfl => mathl::erf,
        erfcl => mathl::erfc,
        tgammal => mathl::tgamma,
    );

    aarch64_ldbl_binary!(
        fmodl => mathl::fmod,
        atan2l => mathl::atan2,
        powl => mathl::pow,
        hypotl => mathl::hypot,
    );

    /// Complex `long double` absolute value (`cabsl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn cabsl(z: LongDoubleComplex) -> uint64x2_t {
        from_ld(c128_abs(to_c128(z)).to_ldbl())
    }

    /// Complex `long double` phase angle (`cargl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn cargl(z: LongDoubleComplex) -> uint64x2_t {
        from_ld(c128_arg(to_c128(z)).to_ldbl())
    }

    /// Complex `long double` real part (`creall`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn creall(z: LongDoubleComplex) -> uint64x2_t {
        z.re
    }

    /// Complex `long double` imaginary part (`cimagl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn cimagl(z: LongDoubleComplex) -> uint64x2_t {
        z.im
    }

    /// Complex `long double` power (`cpowl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn cpowl(x: LongDoubleComplex, y: LongDoubleComplex) -> LongDoubleComplex {
        from_c128(c128_pow(to_c128(x), to_c128(y)))
    }

    macro_rules! aarch64_complex_unary {
        ($($c_name:ident => $fn_name:path),* $(,)?) => {
            $(
                /// Complex `long double` unary function (`aarch64`).
                #[allow(improper_ctypes_definitions)]
                #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
                pub extern "C" fn $c_name(z: LongDoubleComplex) -> LongDoubleComplex {
                    from_c128($fn_name(to_c128(z)))
                }
            )*
        };
    }

    aarch64_complex_unary!(
        conjl => c128_conj,
        cprojl => c128_proj,
        cexpl => c128_exp,
        clogl => c128_log,
        csqrtl => c128_sqrt,
        csinl => c128_sin,
        ccosl => c128_cos,
        ctanl => c128_tan,
        casinl => c128_asin,
        cacosl => c128_acos,
        catanl => c128_atan,
        csinhl => c128_sinh,
        ccoshl => c128_cosh,
        ctanhl => c128_tanh,
        casinhl => c128_asinh,
        cacoshl => c128_acosh,
        catanhl => c128_atanh,
    );
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::*;
    use core::arch::global_asm;
    use purelibc_core::ldbl::{from_x87_bytes, to_x87_bytes};

    /// Contiguous stack layout for `long double _Complex` on SysV `x86_64` (`[u8; 32]`:
    /// bytes `0..10` = real, `16..26` = imaginary).
    #[repr(C)]
    pub struct X87ComplexSlot {
        /// Real part (80-bit x87 extended).
        pub re: [u8; 10],
        _pad_re: [u8; 6],
        /// Imaginary part (80-bit x87 extended).
        pub im: [u8; 10],
        _pad_im: [u8; 6],
    }

    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn read_x87(p: *const [u8; 10]) -> LongDouble {
        // SAFETY: caller ensures `p` points to 10 readable x87 bytes.
        from_x87_bytes(unsafe { *p })
    }

    #[inline]
    unsafe fn write_x87(p: *mut [u8; 10], v: LongDouble) {
        // SAFETY: caller ensures `p` points to 10 writable x87 bytes.
        unsafe { *p = to_x87_bytes(v) };
    }

    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn read_c128_slot(p: *const X87ComplexSlot) -> (LongDouble, LongDouble) {
        // SAFETY: caller ensures `p` points to valid `X87ComplexSlot`.
        unsafe { (read_x87(&raw const (*p).re), read_x87(&raw const (*p).im)) }
    }

    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn write_c128_slot(p: *mut X87ComplexSlot, re: LongDouble, im: LongDouble) {
        // SAFETY: caller ensures `p` points to writable `X87ComplexSlot`.
        unsafe {
            write_x87(&raw mut (*p).re, re);
            write_x87(&raw mut (*p).im, im);
        }
    }

    #[repr(C)]
    struct VaListX86_64 {
        gp_offset: u32,
        fp_offset: u32,
        overflow_arg_area: *mut u8,
        reg_save_area: *mut u8,
    }

    /// Stores ABI `long double` (80-bit x87 in a 16-byte slot) at `dst`.
    ///
    /// # Safety
    ///
    /// `dst` must be writable for at least 10 bytes (typically a 16-byte `long double`).
    pub unsafe fn store_long_double(dst: *mut u8, val: LongDouble) {
        // SAFETY: caller guarantees a writable x87 `long double` destination.
        unsafe { write_x87(dst.cast::<[u8; 10]>(), val) };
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
        let val = unsafe { parse_ldbl_cstr(nptr, endptr, false) };
        // SAFETY: `out` points to 10 writable stack bytes.
        unsafe { write_x87(out, val) };
    }

    /// `__strtold_internal` helper for `x86_64`: like [`purelibc_strtold_bytes`] with the
    /// locale-grouping flag `group`.
    ///
    /// # Safety
    ///
    /// `nptr` must be NUL-terminated; `endptr` null or writable; `out` writable for 10 bytes.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_strtold_group_bytes(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        group: c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `parse_ldbl_cstr` honors `nptr`/`endptr` contracts and `out` is writable.
        let val = unsafe { parse_ldbl_cstr(nptr, endptr, group != 0) };
        // SAFETY: `out` points to 10 writable stack bytes.
        unsafe { write_x87(out, val) };
    }

    /// Helper writing 80-bit x87 `long double` bytes for `wcstold` on `x86_64`.
    ///
    /// # Safety
    ///
    /// `nptr` must be null or NUL-terminated; `endptr` null or writable; `out` writable.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_wcstold_bytes(
        nptr: *const ArchWchar,
        endptr: *mut *mut ArchWchar,
        out: *mut [u8; 10],
    ) {
        // SAFETY: caller upholds `nptr`, `endptr`, and `out` pointer validity.
        let val = unsafe { parse_ldbl_wcstr(nptr, endptr, false) };
        // SAFETY: `out` points to 10 writable stack bytes.
        unsafe { write_x87(out, val) };
    }

    /// `__wcstold_internal` helper for `x86_64`: like [`purelibc_wcstold_bytes`] with grouping.
    ///
    /// # Safety
    ///
    /// See [`purelibc_wcstold_bytes`].
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_wcstold_group_bytes(
        nptr: *const ArchWchar,
        endptr: *mut *mut ArchWchar,
        group: c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: caller upholds `nptr`, `endptr`, and `out` pointer validity.
        let val = unsafe { parse_ldbl_wcstr(nptr, endptr, group != 0) };
        // SAFETY: `out` points to 10 writable stack bytes.
        unsafe { write_x87(out, val) };
    }

    /// `_Float128` / `strtof128` helper: writes IEEE binary128 little-endian bytes.
    ///
    /// # Safety
    ///
    /// `nptr` must be NUL-terminated; `endptr` null or writable; `out` writable for 16 bytes.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_strtof128_bytes(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        out: *mut [u8; 16],
    ) {
        // SAFETY: same contract as `strtold` helpers.
        let val = unsafe { parse_ldbl_cstr(nptr, endptr, false) };
        let bits = purelibc_core::ldbl::to_raw_u128(val).to_le_bytes();
        // SAFETY: `out` is writable for 16 bytes.
        unsafe { (*out) = bits };
    }

    /// `__strtof128_internal` helper for `x86_64`.
    ///
    /// # Safety
    ///
    /// See [`purelibc_strtof128_bytes`].
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_strtof128_group_bytes(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        group: c_int,
        out: *mut [u8; 16],
    ) {
        // SAFETY: same contract as `strtold` helpers.
        let val = unsafe { parse_ldbl_cstr(nptr, endptr, group != 0) };
        let bits = purelibc_core::ldbl::to_raw_u128(val).to_le_bytes();
        // SAFETY: `out` is writable for 16 bytes.
        unsafe { (*out) = bits };
    }

    /// Wide `_Float128` helper (`wcstof128`).
    ///
    /// # Safety
    ///
    /// See [`purelibc_wcstold_bytes`]; `out` must be writable for 16 bytes.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_wcstof128_bytes(
        nptr: *const ArchWchar,
        endptr: *mut *mut ArchWchar,
        out: *mut [u8; 16],
    ) {
        // SAFETY: same contract as the `wcstold` helper.
        let val = unsafe { parse_ldbl_wcstr(nptr, endptr, false) };
        let bits = purelibc_core::ldbl::to_raw_u128(val).to_le_bytes();
        // SAFETY: `out` is writable for 16 bytes.
        unsafe { (*out) = bits };
    }

    /// `__wcstof128_internal` helper for `x86_64`.
    ///
    /// # Safety
    ///
    /// See [`purelibc_wcstof128_bytes`].
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn purelibc_wcstof128_group_bytes(
        nptr: *const ArchWchar,
        endptr: *mut *mut ArchWchar,
        group: c_int,
        out: *mut [u8; 16],
    ) {
        // SAFETY: same contract as the `wcstold` helper.
        let val = unsafe { parse_ldbl_wcstr(nptr, endptr, group != 0) };
        let bits = purelibc_core::ldbl::to_raw_u128(val).to_le_bytes();
        // SAFETY: `out` is writable for 16 bytes.
        unsafe { (*out) = bits };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nanl_bytes(tagp: *const c_char, out: *mut [u8; 10]) {
        let tag = if tagp.is_null() {
            None
        } else {
            // SAFETY: `tagp` is non-null and NUL-terminated per caller contract.
            Some(unsafe { CStr::from_ptr(tagp) }.to_bytes())
        };
        // SAFETY: `out` is writable for 10 bytes.
        unsafe { write_x87(out, mathl::ldbl_nan_from_bytes(tag)) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_sqrtl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 stack buffers.
        let v = mathl::ldbl_sqrt_mode(unsafe { read_x87(x) }, arch_round_mode());
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_rintl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 stack buffers.
        let v = mathl::ldbl_rint_mode(unsafe { read_x87(x) }, arch_round_mode(), true);
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nearbyintl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 stack buffers.
        let v = mathl::ldbl_rint_mode(unsafe { read_x87(x) }, arch_round_mode(), false);
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_logbl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 stack buffers.
        let v = mathl::ldbl_logb(unsafe { read_x87(x) });
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lgammal_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` is readable and `signgam` is the POSIX global integer.
        let (v, s) = mathl::lgamma_r(Fp128::from_ldbl(unsafe { read_x87(x) }));
        // SAFETY: `signgam` is updated by `lgammal` per POSIX.
        unsafe { signgam = s };
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v.to_ldbl()) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lrintl_val(x: *const [u8; 10]) -> c_long {
        // SAFETY: `x` points to 10 readable bytes.
        mathl::ldbl_to_i64(unsafe { read_x87(x) }, Some(arch_round_mode())) as c_long
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_llrintl_val(x: *const [u8; 10]) -> c_longlong {
        // SAFETY: `x` points to 10 readable bytes.
        mathl::ldbl_to_i64(unsafe { read_x87(x) }, Some(arch_round_mode())) as c_longlong
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lroundl_val(x: *const [u8; 10]) -> c_long {
        // SAFETY: `x` points to 10 readable bytes.
        mathl::ldbl_to_i64(unsafe { read_x87(x) }, None) as c_long
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_llroundl_val(x: *const [u8; 10]) -> c_longlong {
        // SAFETY: `x` points to 10 readable bytes.
        mathl::ldbl_to_i64(unsafe { read_x87(x) }, None) as c_longlong
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_ilogbl_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: `x` points to 10 readable bytes.
        mathl::ldbl_ilogb(unsafe { read_x87(x) })
    }

    /// The glibc words of the x87 image at `x`.
    ///
    /// # Safety
    ///
    /// `x` must point to 10 readable bytes.
    #[cfg(feature = "export-symbols")]
    unsafe fn x87_words(x: *const [u8; 10]) -> purelibc_core::classify::X87Words {
        // SAFETY: per the caller.
        purelibc_core::classify::X87Words::from_bytes(unsafe { x.read_unaligned() })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_isinfl_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: `x` points to the caller's `long double` argument.
        purelibc_core::classify::isinf_x87(unsafe { x87_words(x) })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_isnanl_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: `x` points to the caller's `long double` argument.
        purelibc_core::classify::isnan_x87(unsafe { x87_words(x) })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_finitel_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: `x` points to the caller's `long double` argument.
        purelibc_core::classify::finite_x87(unsafe { x87_words(x) })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_signbitl_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: `x` points to the caller's `long double` argument.
        purelibc_core::classify::signbit_x87(unsafe { x87_words(x) })
    }

    /// `__isnanf128`: `_Float128` is binary128 in `xmm0` on this ABI.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __isnanf128(x: core::arch::x86_64::__m128i) -> c_int {
        // SAFETY: `__m128i` and `u128` are both 16 bytes of plain data.
        let bits = unsafe { core::mem::transmute::<core::arch::x86_64::__m128i, u128>(x) };
        purelibc_core::classify::isnan_f128(bits)
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fmal_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        z: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `z`, and `out` point to 10-byte x87 stack buffers.
        let v = mathl::ldbl_fma_mode(
            unsafe { read_x87(x) },
            unsafe { read_x87(y) },
            unsafe { read_x87(z) },
            arch_round_mode(),
        );
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fdiml_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        let v = mathl::ldbl_fdim_mode(
            unsafe { read_x87(x) },
            unsafe { read_x87(y) },
            arch_round_mode(),
        );
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fmaxl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        let v = mathl::ldbl_fmax(unsafe { read_x87(x) }, unsafe { read_x87(y) });
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fminl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        let v = mathl::ldbl_fmin(unsafe { read_x87(x) }, unsafe { read_x87(y) });
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_remainderl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        let (r, _) = mathl::remquo(
            Fp128::from_ldbl(unsafe { read_x87(x) }),
            Fp128::from_ldbl(unsafe { read_x87(y) }),
        );
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, r.to_ldbl()) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nextafterl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        let v = mathl::ldbl_nextafter(unsafe { read_x87(x) }, unsafe { read_x87(y) });
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nexttoward_val(y: *const [u8; 10], x: c_double) -> c_double {
        // SAFETY: `y` points to 10 readable x87 bytes.
        mathl::f64_nexttoward(x, unsafe { read_x87(y) })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nexttowardf_val(y: *const [u8; 10], x: c_float) -> c_float {
        // SAFETY: `y` points to 10 readable x87 bytes.
        mathl::f32_nexttoward(x, unsafe { read_x87(y) })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_scalblnl_bytes(
        x: *const [u8; 10],
        n: c_long,
        out: *mut [u8; 10],
    ) {
        let clamped = n.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        // SAFETY: `x` is readable and `out` is writable.
        let v = mathl::scalbn(Fp128::from_ldbl(unsafe { read_x87(x) }), clamped)
            .to_ldbl_mode(arch_round_mode(), false);
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_frexpl_bytes(
        x: *const [u8; 10],
        exp: *mut c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable, `exp` is null or writable.
        let (m, e) = mathl::ldbl_frexp(unsafe { read_x87(x) });
        if !exp.is_null() {
            // SAFETY: `exp` is non-null and writable.
            unsafe { *exp = e };
        }
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, m) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_modfl_bytes(
        x: *const [u8; 10],
        iptr: *mut [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable.
        let (frac, int_part) = mathl::ldbl_modf(unsafe { read_x87(x) });
        if !iptr.is_null() {
            // SAFETY: `iptr` is non-null and writable for 10 bytes.
            unsafe { write_x87(iptr, int_part) };
        }
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, frac) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lgammal_r_bytes(
        x: *const [u8; 10],
        signp: *mut c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable.
        let (v, s) = mathl::lgamma_r(Fp128::from_ldbl(unsafe { read_x87(x) }));
        if !signp.is_null() {
            // SAFETY: `signp` is non-null and writable.
            unsafe { *signp = s };
        }
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v.to_ldbl()) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_remquol_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        quo: *mut c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        let (r, q) = mathl::remquo(
            Fp128::from_ldbl(unsafe { read_x87(x) }),
            Fp128::from_ldbl(unsafe { read_x87(y) }),
        );
        if !quo.is_null() {
            // SAFETY: `quo` is non-null and writable.
            unsafe { *quo = q };
        }
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, r.to_ldbl()) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_sincosl_bytes(
        x: *const [u8; 10],
        sinp: *mut [u8; 10],
        cosp: *mut [u8; 10],
    ) {
        let mode = arch_round_mode();
        // SAFETY: `x` is readable.
        let (s, c) = mathl::sincos(Fp128::from_ldbl(unsafe { read_x87(x) }));
        if !sinp.is_null() {
            // SAFETY: `sinp` is non-null and writable.
            unsafe { write_x87(sinp, s.to_ldbl_mode(mode, false)) };
        }
        if !cosp.is_null() {
            // SAFETY: `cosp` is non-null and writable.
            unsafe { write_x87(cosp, c.to_ldbl_mode(mode, false)) };
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cabsl_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // SAFETY: `z` is valid `X87ComplexSlot` and `out` is writable.
        let (re, im) = unsafe { read_c128_slot(z) };
        let v = c128_abs(C128::new(Fp128::from_ldbl(re), Fp128::from_ldbl(im))).to_ldbl();
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cargl_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // SAFETY: `z` is valid `X87ComplexSlot` and `out` is writable.
        let (re, im) = unsafe { read_c128_slot(z) };
        let v = c128_arg(C128::new(Fp128::from_ldbl(re), Fp128::from_ldbl(im))).to_ldbl();
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, v) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_creall_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // SAFETY: `z` is valid `X87ComplexSlot` and `out` is writable.
        let (re, _) = unsafe { read_c128_slot(z) };
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, re) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cimagl_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // SAFETY: `z` is valid `X87ComplexSlot` and `out` is writable.
        let (_, im) = unsafe { read_c128_slot(z) };
        // SAFETY: `out` is writable.
        unsafe { write_x87(out, im) };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cpowl_bytes(
        x: *const X87ComplexSlot,
        y: *const X87ComplexSlot,
        out: *mut X87ComplexSlot,
    ) {
        // SAFETY: `x`, `y` are readable slots, `out` is writable slot.
        let (xr, xi) = unsafe { read_c128_slot(x) };
        // SAFETY: `y` is readable slot.
        let (yr, yi) = unsafe { read_c128_slot(y) };
        let res = c128_pow(
            C128::new(Fp128::from_ldbl(xr), Fp128::from_ldbl(xi)),
            C128::new(Fp128::from_ldbl(yr), Fp128::from_ldbl(yi)),
        );
        // SAFETY: `out` is writable slot.
        unsafe { write_c128_slot(out, res.re.to_ldbl(), res.im.to_ldbl()) };
    }

    macro_rules! x86_ldbl_unary_rust {
        ($($c_name:ident => $helper_name:ident => $math_fn:path),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                unsafe extern "C" fn $helper_name(x: *const [u8; 10], out: *mut [u8; 10]) {
                    // SAFETY: `x` and `out` point to 10-byte x87 buffers.
                    let v = ldbl_unary(unsafe { read_x87(x) }, $math_fn);
                    // SAFETY: `out` is writable.
                    unsafe { write_x87(out, v) };
                }

                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "sub rsp, 24\n",
                        "lea rdi, [rsp + 32]\n",
                        "lea rsi, [rsp]\n",
                        "call {helper}\n",
                        "fld tbyte ptr [rsp]\n",
                        "add rsp, 24\n",
                        "ret\n",
                    ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    macro_rules! x86_ldbl_unary_custom {
        ($($c_name:ident => $helper_name:ident),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "sub rsp, 24\n",
                        "lea rdi, [rsp + 32]\n",
                        "lea rsi, [rsp]\n",
                        "call {helper}\n",
                        "fld tbyte ptr [rsp]\n",
                        "add rsp, 24\n",
                        "ret\n",
                    ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    macro_rules! x86_ldbl_binary_rust {
        ($($c_name:ident => $helper_name:ident => $math_fn:path),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                unsafe extern "C" fn $helper_name(
                    x: *const [u8; 10],
                    y: *const [u8; 10],
                    out: *mut [u8; 10],
                ) {
                    // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
                    let v = ldbl_binary(unsafe { read_x87(x) }, unsafe { read_x87(y) }, $math_fn);
                    // SAFETY: `out` is writable.
                    unsafe { write_x87(out, v) };
                }

                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "sub rsp, 24\n",
                        "lea rdi, [rsp + 32]\n",
                        "lea rsi, [rsp + 48]\n",
                        "lea rdx, [rsp]\n",
                        "call {helper}\n",
                        "fld tbyte ptr [rsp]\n",
                        "add rsp, 24\n",
                        "ret\n",
                    ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    macro_rules! x86_ldbl_binary_custom {
        ($($c_name:ident => $helper_name:ident),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "sub rsp, 24\n",
                        "lea rdi, [rsp + 32]\n",
                        "lea rsi, [rsp + 48]\n",
                        "lea rdx, [rsp]\n",
                        "call {helper}\n",
                        "fld tbyte ptr [rsp]\n",
                        "add rsp, 24\n",
                        "ret\n",
                    ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    macro_rules! x86_ldbl_to_int {
        ($($c_name:ident => $helper_name:ident),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "lea rdi, [rsp + 8]\n",
                        "jmp {helper}\n",
                    ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    macro_rules! x86_ldbl_ptr_out {
        ($($c_name:ident => $helper_name:ident),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "sub rsp, 24\n",
                        "mov rsi, rdi\n",
                        "lea rdi, [rsp + 32]\n",
                        "lea rdx, [rsp]\n",
                        "call {helper}\n",
                        "fld tbyte ptr [rsp]\n",
                        "add rsp, 24\n",
                        "ret\n",
                    ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    macro_rules! x86_complex_unary {
        ($($c_name:ident => $helper_name:ident => $math_fn:path),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                unsafe extern "C" fn $helper_name(
                    z: *const X87ComplexSlot,
                    out: *mut X87ComplexSlot,
                ) {
                    // SAFETY: `z` is readable, `out` is writable.
                    let (re, im) = ldbl_complex_unary(unsafe { read_c128_slot(z) }, $math_fn);
                    // SAFETY: `out` is writable.
                    unsafe { write_c128_slot(out, re, im) };
                }

                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "sub rsp, 40\n",
                        "lea rdi, [rsp + 48]\n",
                        "lea rsi, [rsp]\n",
                        "call {helper}\n",
                        "fld tbyte ptr [rsp + 16]\n",
                        "fld tbyte ptr [rsp]\n",
                        "add rsp, 40\n",
                        "ret\n",
                    ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    x86_ldbl_unary_rust!(
        cbrtl => purelibc_cbrtl_bytes => mathl::cbrt,
        floorl => purelibc_floorl_bytes => mathl::floor,
        ceill => purelibc_ceill_bytes => mathl::ceil,
        truncl => purelibc_truncl_bytes => mathl::trunc,
        roundl => purelibc_roundl_bytes => mathl::round_away,
        sinl => purelibc_sinl_bytes => mathl::sin,
        cosl => purelibc_cosl_bytes => mathl::cos,
        tanl => purelibc_tanl_bytes => mathl::tan,
        atanl => purelibc_atanl_bytes => mathl::atan,
        asinl => purelibc_asinl_bytes => mathl::asin,
        acosl => purelibc_acosl_bytes => mathl::acos,
        expl => purelibc_expl_bytes => mathl::exp,
        exp2l => purelibc_exp2l_bytes => mathl::exp2,
        exp10l => purelibc_exp10l_bytes => mathl::exp10,
        pow10l => purelibc_pow10l_bytes => mathl::exp10,
        expm1l => purelibc_expm1l_bytes => mathl::expm1,
        logl => purelibc_logl_bytes => mathl::log,
        log2l => purelibc_log2l_bytes => mathl::log2,
        log10l => purelibc_log10l_bytes => mathl::log10,
        log1pl => purelibc_log1pl_bytes => mathl::log1p,
        sinhl => purelibc_sinhl_bytes => mathl::sinh,
        coshl => purelibc_coshl_bytes => mathl::cosh,
        tanhl => purelibc_tanhl_bytes => mathl::tanh,
        asinhl => purelibc_asinhl_bytes => mathl::asinh,
        acoshl => purelibc_acoshl_bytes => mathl::acosh,
        atanhl => purelibc_atanhl_bytes => mathl::atanh,
        erfl => purelibc_erfl_bytes => mathl::erf,
        erfcl => purelibc_erfcl_bytes => mathl::erfc,
        tgammal => purelibc_tgammal_bytes => mathl::tgamma,
    );

    x86_ldbl_unary_custom!(
        sqrtl => purelibc_sqrtl_bytes,
        rintl => purelibc_rintl_bytes,
        nearbyintl => purelibc_nearbyintl_bytes,
        logbl => purelibc_logbl_bytes,
        lgammal => purelibc_lgammal_bytes,
        cabsl => purelibc_cabsl_bytes,
        cargl => purelibc_cargl_bytes,
        creall => purelibc_creall_bytes,
        cimagl => purelibc_cimagl_bytes,
    );

    x86_ldbl_binary_rust!(
        fmodl => purelibc_fmodl_bytes => mathl::fmod,
        atan2l => purelibc_atan2l_bytes => mathl::atan2,
        powl => purelibc_powl_bytes => mathl::pow,
        hypotl => purelibc_hypotl_bytes => mathl::hypot,
    );

    x86_ldbl_binary_custom!(
        fdiml => purelibc_fdiml_bytes,
        fmaxl => purelibc_fmaxl_bytes,
        fminl => purelibc_fminl_bytes,
        remainderl => purelibc_remainderl_bytes,
        nextafterl => purelibc_nextafterl_bytes,
        nexttowardl => purelibc_nextafterl_bytes,
    );

    x86_ldbl_to_int!(
        lrintl => purelibc_lrintl_val,
        llrintl => purelibc_llrintl_val,
        lroundl => purelibc_lroundl_val,
        llroundl => purelibc_llroundl_val,
        ilogbl => purelibc_ilogbl_val,
        isinfl => purelibc_isinfl_val,
        __isinfl => purelibc_isinfl_val,
        isnanl => purelibc_isnanl_val,
        __isnanl => purelibc_isnanl_val,
        finitel => purelibc_finitel_val,
        __finitel => purelibc_finitel_val,
        __signbitl => purelibc_signbitl_val,
    );

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" {
        fn isinfl();
        fn __isinfl();
        fn isnanl();
        fn __isnanl();
        fn finitel();
        fn __finitel();
        fn __signbitl();
    }

    #[cfg(feature = "export-symbols")]
    #[used]
    static KEEP_X87_CLASSIFY: [crate::KeepSym; 7] = [
        crate::KeepSym(isinfl as *const ()),
        crate::KeepSym(__isinfl as *const ()),
        crate::KeepSym(isnanl as *const ()),
        crate::KeepSym(__isnanl as *const ()),
        crate::KeepSym(finitel as *const ()),
        crate::KeepSym(__finitel as *const ()),
        crate::KeepSym(__signbitl as *const ()),
    ];

    x86_ldbl_ptr_out!(
        scalblnl => purelibc_scalblnl_bytes,
        frexpl => purelibc_frexpl_bytes,
        modfl => purelibc_modfl_bytes,
        lgammal_r => purelibc_lgammal_r_bytes,
    );

    x86_complex_unary!(
        conjl => purelibc_conjl_bytes => c128_conj,
        cprojl => purelibc_cprojl_bytes => c128_proj,
        cexpl => purelibc_cexpl_bytes => c128_exp,
        clogl => purelibc_clogl_bytes => c128_log,
        csqrtl => purelibc_csqrtl_bytes => c128_sqrt,
        csinl => purelibc_csinl_bytes => c128_sin,
        ccosl => purelibc_ccosl_bytes => c128_cos,
        ctanl => purelibc_ctanl_bytes => c128_tan,
        casinl => purelibc_casinl_bytes => c128_asin,
        cacosl => purelibc_cacosl_bytes => c128_acos,
        catanl => purelibc_catanl_bytes => c128_atan,
        csinhl => purelibc_csinhl_bytes => c128_sinh,
        ccoshl => purelibc_ccoshl_bytes => c128_cosh,
        ctanhl => purelibc_ctanhl_bytes => c128_tanh,
        casinhl => purelibc_casinhl_bytes => c128_asinh,
        cacoshl => purelibc_cacoshl_bytes => c128_acosh,
        catanhl => purelibc_catanhl_bytes => c128_atanh,
    );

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
        // glibc-internal `__strtold_internal(nptr, endptr, group)`: rdi, rsi and
        // the group flag in edx pass through; rcx receives the result buffer.
        ".globl __strtold_internal",
        ".type __strtold_internal,@function",
        "__strtold_internal:",
        "sub rsp, 24",
        "lea rcx, [rsp]",
        "call {strtold_group_bytes}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl wcstold",
        ".type wcstold,@function",
        "wcstold:",
        "sub rsp, 24",
        "lea rdx, [rsp]",
        "call {wcstold_bytes}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl __wcstold_internal",
        ".type __wcstold_internal,@function",
        "__wcstold_internal:",
        "sub rsp, 24",
        "lea rcx, [rsp]",
        "call {wcstold_group_bytes}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        // `_Float64x` is the 80-bit x87 format on this ABI.
        ".globl strtof64x",
        ".set strtof64x, strtold",
        ".globl wcstof64x",
        ".set wcstof64x, wcstold",
        // `_Float128` returns in xmm0/xmm1 (System V).
        ".globl strtof128",
        ".type strtof128,@function",
        "strtof128:",
        "sub rsp, 24",
        "lea rdx, [rsp]",
        "call {strtof128_bytes}",
        "movsd xmm0, qword ptr [rsp]",
        "movsd xmm1, qword ptr [rsp + 8]",
        "add rsp, 24",
        "ret",
        ".globl __strtof128_internal",
        ".type __strtof128_internal,@function",
        "__strtof128_internal:",
        "sub rsp, 24",
        "lea rcx, [rsp]",
        "call {strtof128_group_bytes}",
        "movsd xmm0, qword ptr [rsp]",
        "movsd xmm1, qword ptr [rsp + 8]",
        "add rsp, 24",
        "ret",
        ".globl wcstof128",
        ".type wcstof128,@function",
        "wcstof128:",
        "sub rsp, 24",
        "lea rdx, [rsp]",
        "call {wcstof128_bytes}",
        "movsd xmm0, qword ptr [rsp]",
        "movsd xmm1, qword ptr [rsp + 8]",
        "add rsp, 24",
        "ret",
        ".globl __wcstof128_internal",
        ".type __wcstof128_internal,@function",
        "__wcstof128_internal:",
        "sub rsp, 24",
        "lea rcx, [rsp]",
        "call {wcstof128_group_bytes}",
        "movsd xmm0, qword ptr [rsp]",
        "movsd xmm1, qword ptr [rsp + 8]",
        "add rsp, 24",
        "ret",
        ".globl nanl",
        ".type nanl,@function",
        "nanl:",
        "sub rsp, 24",
        "lea rsi, [rsp]",
        "call {nanl_bytes}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl fmal",
        ".type fmal,@function",
        "fmal:",
        "sub rsp, 24",
        "lea rdi, [rsp + 32]",
        "lea rsi, [rsp + 48]",
        "lea rdx, [rsp + 64]",
        "lea rcx, [rsp]",
        "call {fmal_bytes}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl remquol",
        ".type remquol,@function",
        "remquol:",
        "sub rsp, 24",
        "mov rdx, rdi",
        "lea rdi, [rsp + 32]",
        "lea rsi, [rsp + 48]",
        "lea rcx, [rsp]",
        "call {remquol_bytes}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl sincosl",
        ".type sincosl,@function",
        "sincosl:",
        "mov rdx, rsi",
        "mov rsi, rdi",
        "lea rdi, [rsp + 8]",
        "jmp {sincosl_bytes}",
        ".globl nexttoward",
        ".type nexttoward,@function",
        "nexttoward:",
        "lea rdi, [rsp + 8]",
        "jmp {nexttoward_val}",
        ".globl nexttowardf",
        ".type nexttowardf,@function",
        "nexttowardf:",
        "lea rdi, [rsp + 8]",
        "jmp {nexttowardf_val}",
        ".globl cpowl",
        ".type cpowl,@function",
        "cpowl:",
        "sub rsp, 40",
        "lea rdi, [rsp + 48]",
        "lea rsi, [rsp + 80]",
        "lea rdx, [rsp]",
        "call {cpowl_bytes}",
        "fld tbyte ptr [rsp + 16]",
        "fld tbyte ptr [rsp]",
        "add rsp, 40",
        "ret",
        strtold_bytes = sym purelibc_strtold_bytes,
        strtold_group_bytes = sym purelibc_strtold_group_bytes,
        wcstold_bytes = sym purelibc_wcstold_bytes,
        wcstold_group_bytes = sym purelibc_wcstold_group_bytes,
        strtof128_bytes = sym purelibc_strtof128_bytes,
        strtof128_group_bytes = sym purelibc_strtof128_group_bytes,
        wcstof128_bytes = sym purelibc_wcstof128_bytes,
        wcstof128_group_bytes = sym purelibc_wcstof128_group_bytes,
        nanl_bytes = sym purelibc_nanl_bytes,
        fmal_bytes = sym purelibc_fmal_bytes,
        remquol_bytes = sym purelibc_remquol_bytes,
        sincosl_bytes = sym purelibc_sincosl_bytes,
        nexttoward_val = sym purelibc_nexttoward_val,
        nexttowardf_val = sym purelibc_nexttowardf_val,
        cpowl_bytes = sym purelibc_cpowl_bytes,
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

    /// `strfroml` body on `x86_64`. `fp` is the address of the caller's 16-byte
    /// `long double` argument slot (its first 10 bytes are the x87 image).
    ///
    /// # Safety
    ///
    /// Same as `strfroml`; `fp` must point at a readable `long double` slot.
    unsafe extern "C" fn strfroml_body(
        s: *mut c_char,
        n: usize,
        format: *const c_char,
        fp: *const u8,
    ) -> c_int {
        // SAFETY: `fp` addresses the caller's `long double` argument (see the stub).
        let bytes = unsafe { fp.cast::<[u8; 10]>().read() };
        // SAFETY: forwarded; `s`/`format` meet the `strfroml` contract.
        unsafe { super::strfrom_ld::strfrom_ld(s, n, format, from_x87_bytes(bytes)) }
    }

    // `strfroml(char *s, size_t n, const char *format, long double fp)`: on entry the
    // 16-byte `long double` is in memory at `[rsp + 8]`. Pass its address as the fourth
    // argument (`rcx`) and tail-jump, so the stack is unchanged for the callee.
    global_asm!(
        ".text",
        ".globl purelibc_strfroml",
        ".type purelibc_strfroml,@function",
        "purelibc_strfroml:",
        "lea rcx, [rsp + 8]",
        "jmp {body}",
        body = sym strfroml_body,
    );

    #[cfg(feature = "export-symbols")]
    global_asm!(
        ".globl copysignl",
        ".globl copysignf64x",
        ".globl strfroml",
        ".globl strfromf64x",
        ".globl strfromf128",
        ".globl fabsl",
        ".globl scalbnl",
        ".globl ldexpl",
        ".set copysignl, purelibc_copysignl",
        // TS 18661 `_Float64x` is `long double` on this ABI.
        ".set copysignf64x, purelibc_copysignl",
        ".set strfroml, purelibc_strfroml",
        // `_Float64x` / `_Float128` strfrom share the long-double formatter here.
        ".set strfromf64x, purelibc_strfroml",
        ".set strfromf128, purelibc_strfroml",
        ".set fabsl, purelibc_fabsl",
        ".set scalbnl, purelibc_scalbnl",
        ".set ldexpl, purelibc_scalbnl",
    );

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" {
        fn purelibc_strfroml();
        fn purelibc_copysignl();
        fn purelibc_fabsl();
        fn purelibc_scalbnl();
        fn ldexpl();
        fn scalblnl();
        fn strtold();
        fn __strtold_internal();
        fn wcstold();
        fn nanl();
        fn sqrtl();
        fn cbrtl();
        fn fmodl();
        fn floorl();
        fn ceill();
        fn truncl();
        fn roundl();
        fn rintl();
        fn nearbyintl();
        fn lrintl();
        fn llrintl();
        fn lroundl();
        fn llroundl();
        fn fdiml();
        fn fmaxl();
        fn fminl();
        fn fmal();
        fn remainderl();
        fn remquol();
        fn frexpl();
        fn modfl();
        fn ilogbl();
        fn logbl();
        fn nextafterl();
        fn nexttoward();
        fn nexttowardf();
        fn nexttowardl();
        fn sinl();
        fn cosl();
        fn tanl();
        fn atanl();
        fn atan2l();
        fn asinl();
        fn acosl();
        fn expl();
        fn exp2l();
        fn exp10l();
        fn pow10l();
        fn expm1l();
        fn logl();
        fn log2l();
        fn log10l();
        fn log1pl();
        fn powl();
        fn sinhl();
        fn coshl();
        fn tanhl();
        fn asinhl();
        fn acoshl();
        fn atanhl();
        fn hypotl();
        fn erfl();
        fn erfcl();
        fn lgammal();
        fn lgammal_r();
        fn tgammal();
        fn sincosl();
        fn cabsl();
        fn cargl();
        fn cimagl();
        fn creall();
        fn conjl();
        fn cprojl();
        fn cexpl();
        fn clogl();
        fn cpowl();
        fn csqrtl();
        fn csinl();
        fn ccosl();
        fn ctanl();
        fn casinl();
        fn cacosl();
        fn catanl();
        fn csinhl();
        fn ccoshl();
        fn ctanhl();
        fn casinhl();
        fn cacoshl();
        fn catanhl();
    }

    #[cfg(feature = "export-symbols")]
    #[used]
    static KEEP_X87_LDBL: [crate::KeepSym; 89] = [
        crate::KeepSym(purelibc_strfroml as *const ()),
        crate::KeepSym(purelibc_copysignl as *const ()),
        crate::KeepSym(purelibc_fabsl as *const ()),
        crate::KeepSym(purelibc_scalbnl as *const ()),
        crate::KeepSym(ldexpl as *const ()),
        crate::KeepSym(scalblnl as *const ()),
        crate::KeepSym(strtold as *const ()),
        crate::KeepSym(__strtold_internal as *const ()),
        crate::KeepSym(wcstold as *const ()),
        crate::KeepSym(nanl as *const ()),
        crate::KeepSym(sqrtl as *const ()),
        crate::KeepSym(cbrtl as *const ()),
        crate::KeepSym(fmodl as *const ()),
        crate::KeepSym(floorl as *const ()),
        crate::KeepSym(ceill as *const ()),
        crate::KeepSym(truncl as *const ()),
        crate::KeepSym(roundl as *const ()),
        crate::KeepSym(rintl as *const ()),
        crate::KeepSym(nearbyintl as *const ()),
        crate::KeepSym(lrintl as *const ()),
        crate::KeepSym(llrintl as *const ()),
        crate::KeepSym(lroundl as *const ()),
        crate::KeepSym(llroundl as *const ()),
        crate::KeepSym(fdiml as *const ()),
        crate::KeepSym(fmaxl as *const ()),
        crate::KeepSym(fminl as *const ()),
        crate::KeepSym(fmal as *const ()),
        crate::KeepSym(remainderl as *const ()),
        crate::KeepSym(remquol as *const ()),
        crate::KeepSym(frexpl as *const ()),
        crate::KeepSym(modfl as *const ()),
        crate::KeepSym(ilogbl as *const ()),
        crate::KeepSym(logbl as *const ()),
        crate::KeepSym(nextafterl as *const ()),
        crate::KeepSym(nexttoward as *const ()),
        crate::KeepSym(nexttowardf as *const ()),
        crate::KeepSym(nexttowardl as *const ()),
        crate::KeepSym(sinl as *const ()),
        crate::KeepSym(cosl as *const ()),
        crate::KeepSym(tanl as *const ()),
        crate::KeepSym(atanl as *const ()),
        crate::KeepSym(atan2l as *const ()),
        crate::KeepSym(asinl as *const ()),
        crate::KeepSym(acosl as *const ()),
        crate::KeepSym(expl as *const ()),
        crate::KeepSym(exp2l as *const ()),
        crate::KeepSym(exp10l as *const ()),
        crate::KeepSym(pow10l as *const ()),
        crate::KeepSym(expm1l as *const ()),
        crate::KeepSym(logl as *const ()),
        crate::KeepSym(log2l as *const ()),
        crate::KeepSym(log10l as *const ()),
        crate::KeepSym(log1pl as *const ()),
        crate::KeepSym(powl as *const ()),
        crate::KeepSym(sinhl as *const ()),
        crate::KeepSym(coshl as *const ()),
        crate::KeepSym(tanhl as *const ()),
        crate::KeepSym(asinhl as *const ()),
        crate::KeepSym(acoshl as *const ()),
        crate::KeepSym(atanhl as *const ()),
        crate::KeepSym(hypotl as *const ()),
        crate::KeepSym(erfl as *const ()),
        crate::KeepSym(erfcl as *const ()),
        crate::KeepSym(lgammal as *const ()),
        crate::KeepSym(lgammal_r as *const ()),
        crate::KeepSym(tgammal as *const ()),
        crate::KeepSym(sincosl as *const ()),
        crate::KeepSym(cabsl as *const ()),
        crate::KeepSym(cargl as *const ()),
        crate::KeepSym(cimagl as *const ()),
        crate::KeepSym(creall as *const ()),
        crate::KeepSym(conjl as *const ()),
        crate::KeepSym(cprojl as *const ()),
        crate::KeepSym(cexpl as *const ()),
        crate::KeepSym(clogl as *const ()),
        crate::KeepSym(cpowl as *const ()),
        crate::KeepSym(csqrtl as *const ()),
        crate::KeepSym(csinl as *const ()),
        crate::KeepSym(ccosl as *const ()),
        crate::KeepSym(ctanl as *const ()),
        crate::KeepSym(casinl as *const ()),
        crate::KeepSym(cacosl as *const ()),
        crate::KeepSym(catanl as *const ()),
        crate::KeepSym(csinhl as *const ()),
        crate::KeepSym(ccoshl as *const ()),
        crate::KeepSym(ctanhl as *const ()),
        crate::KeepSym(casinhl as *const ()),
        crate::KeepSym(cacoshl as *const ()),
        crate::KeepSym(catanhl as *const ()),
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
            let inf = parse_ldbl_cstr(c"1e+1000000".as_ptr(), core::ptr::null_mut(), false);
            assert!(inf.is_inf && !inf.neg);
            assert_eq!(get_errno(), ERANGE);
            let zero = parse_ldbl_cstr(c"1e-1000000".as_ptr(), core::ptr::null_mut(), false);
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
                    false,
                );
                assert_eq!(
                    purelibc_core::ldbl::to_raw_u128(v1),
                    0x3fff_1111_1111_1111_1111_1111_1111_1113
                );
                let v2 = parse_ldbl_cstr(
                    c"0x1.11111111111111111111111111111".as_ptr(),
                    core::ptr::null_mut(),
                    false,
                );
                assert_eq!(
                    purelibc_core::ldbl::to_raw_u128(v2),
                    0x3fff_1111_1111_1111_1111_1111_1111_1111
                );
            }
        }
    }
}
