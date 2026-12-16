//! Architecture-specific `long double` and `long double _Complex` ABI shims
//! for `x86_64` (80-bit x87) and `aarch64` (128-bit IEEE binary128).

use core::ffi::{CStr, VaList, c_char, c_int};
#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use core::ffi::{c_double, c_float, c_long, c_longlong};
#[cfg(all(target_arch = "x86_64", feature = "export-symbols"))]
use core::ffi::c_uint;

#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use purelibc_core::complex::{
    C128, c128_abs, c128_acos, c128_acosh, c128_arg, c128_asin, c128_asinh, c128_atan, c128_atanh,
    c128_cos, c128_cosh, c128_exp, c128_log, c128_pow, c128_proj, c128_sin, c128_sinh, c128_sqrt,
    c128_tan, c128_tanh,
};
use purelibc_core::errno::set_errno;
use purelibc_core::ldbl::LongDouble;
#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use purelibc_core::math::RoundMode;
#[cfg(any(target_arch = "aarch64", feature = "export-symbols"))]
use purelibc_core::mathl::{self, Fp128};
#[cfg(target_arch = "aarch64")]
use purelibc_core::mathl::Kind;
use purelibc_core::strtod::{ParsedLdbl, parse_ldbl_with};

use crate::numfmt::current_numeric_format;

use crate::fenv::{current_round_mode, raise_conversion_flags};

/// POSIX/SVID global sign of `lgamma` — canonical storage is `__signgam`.
///
/// `signgam` is a weak alias so ISO C tests that interpose a differently typed
/// `signgam` (e.g. `unsigned char`) do not observe writes from `lgamma`.
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut __signgam: c_int = 0;

// Weak alias `signgam` → `__signgam` (glibc layout). Do not `.globl` here:
// a strong interposed `signgam` from ISO C tests must win at link time.
#[cfg(feature = "export-symbols")]
core::arch::global_asm!(".weak signgam", ".set signgam, __signgam");

/// Portable name used by purelibc wrappers; same object as [`__signgam`].
#[allow(non_upper_case_globals)]
pub use self::__signgam as signgam;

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
        // The caller's slot, not [`purelibc_core::errno::set_errno`]'s bound tid.
        // A math entry may be holding that tid for another thread.
        set_calling_errno(err);
    }
    parsed.value
}

/// Stores `value` for the calling thread without changing the math-errno tid.
#[inline]
pub(crate) fn set_calling_errno(value: c_int) {
    // SAFETY: `gettid` takes no pointers and cannot fail.
    let tid = unsafe { pure_syscall::syscall0(pure_syscall::nr::GETTID) } as i32;
    purelibc_core::errno::set_errno_for(tid, value);
}

/// Reads `errno` for the calling thread without changing the math-errno tid.
#[cfg(test)]
#[inline]
fn get_calling_errno() -> c_int {
    // SAFETY: `gettid` takes no pointers and cannot fail.
    let tid = unsafe { pure_syscall::syscall0(pure_syscall::nr::GETTID) } as i32;
    purelibc_core::errno::get_errno_for(tid)
}

/// glibc `__iseqsig`: `1` when equal, `0` otherwise. A NaN is unordered, so it
/// sets `errno` to `EDOM` and then raises `FE_INVALID` (ordered `<=` / `>=`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn finish_iseqsig(kind: purelibc_core::classify::SigEq) -> c_int {
    match kind {
        purelibc_core::classify::SigEq::Equal => 1,
        purelibc_core::classify::SigEq::Unequal => 0,
        purelibc_core::classify::SigEq::Unordered => {
            // Store `errno` before the raise so an unmasked trap observes `EDOM`.
            set_errno(purelibc_core::errno::EDOM);
            let _ = crate::fenv::feraiseexcept(crate::fenv::FE_INVALID);
            0
        }
    }
}

/// Binds this thread's `errno` slot and holds the math-errno spinlock until
/// `body` returns.
///
/// `load_ld`, `load_x87`, and `load_f128` run their decode and the rest of the
/// entry inside this helper. Entries that skip that decode and still store
/// `errno` (`nextafterl`, `__iseqsigl`, `llogbf128`, and the x87 `llogbl` path)
/// call it directly. The guard stays alive through the value those entries
/// return, so `mathl` domain, pole, and overflow helpers still see this tid.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[inline]
pub(crate) fn with_math_errno<R>(body: impl FnOnce() -> R) -> R {
    // SAFETY: `gettid` takes no pointers and cannot fail.
    let tid = unsafe { pure_syscall::syscall0(pure_syscall::nr::GETTID) } as i32;
    let _guard = purelibc_core::errno::lock_math_errno();
    purelibc_core::errno::bind_errno_tid(tid);
    body()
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
            set_calling_errno(purelibc_core::errno::ENOMEM);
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
    let mode = arch_round_mode();
    (
        r.re.to_ldbl_mode(mode, false),
        r.im.to_ldbl_mode(mode, false),
    )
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
    use purelibc_core::math::{copysignl_f128_bits, fabsl_f128_bits};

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

    /// Math-entry decode without the errno lock. Callers that may reach `mathl`
    /// domain, pole, or overflow run this from [`with_math_errno`].
    ///
    /// A signaling NaN raises `FE_INVALID` and comes back quiet. `errno` is
    /// unchanged. Formatting and `conj` / `cproj` stay on [`to_ld`].
    #[inline]
    fn decode_ld(v: uint64x2_t) -> LongDouble {
        Fp128::load_ldbl_f128(to_u128(v))
    }

    /// Decodes one operand and runs `body` under [`with_math_errno`].
    ///
    /// The lock is held until `body` returns, not only while the operand is loaded.
    #[inline]
    fn load_ld<R>(v: uint64x2_t, body: impl FnOnce(LongDouble) -> R) -> R {
        with_math_errno(|| body(decode_ld(v)))
    }

    #[inline]
    fn from_ld(v: LongDouble) -> uint64x2_t {
        from_u128(to_raw_u128(v))
    }

    #[inline]
    fn to_c128(z: LongDoubleComplex) -> C128 {
        C128::new(Fp128::from_ldbl(to_ld(z.re)), Fp128::from_ldbl(to_ld(z.im)))
    }

    /// Complex decode without the errno lock. Both parts signal signaling NaNs.
    #[inline]
    fn decode_c128(z: LongDoubleComplex) -> C128 {
        C128::new(
            Fp128::from_ldbl(decode_ld(z.re)),
            Fp128::from_ldbl(decode_ld(z.im)),
        )
    }

    /// Decodes both parts and runs `body` under one [`with_math_errno`] hold.
    #[inline]
    fn load_c128<R>(z: LongDoubleComplex, body: impl FnOnce(C128) -> R) -> R {
        with_math_errno(|| body(decode_c128(z)))
    }

    #[inline]
    fn from_c128(c: C128) -> LongDoubleComplex {
        // Honor the active rounding direction so directed overflow saturates
        // to ±max (glibc `cexpl`/`csinhl`/… under FE_DOWNWARD / FE_TOWARDZERO).
        let mode = arch_round_mode();
        LongDoubleComplex {
            re: from_ld(c.re.to_ldbl_mode(mode, false)),
            im: from_ld(c.im.to_ldbl_mode(mode, false)),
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
    ///
    /// Routes through the `Fp128` packer so overflow / underflow raise the Annex F
    /// exceptions and set `errno = ERANGE` (glibc `scalbn` tests).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn scalbnl(x: uint64x2_t, n: c_int) -> uint64x2_t {
        with_math_errno(|| {
            let bits = to_u128(x);
            Fp128::signal_snan_f128(bits);
            let r = mathl::scalbn(Fp128::from_binary128(bits), n);
            from_u128(r.to_binary128(arch_round_mode()))
        })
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
        // Clamp into `i32` the way glibc does for the binary128 `scalbn` path.
        let clamped = n.clamp(i64::from(c_int::MIN), i64::from(c_int::MAX)) as c_int;
        scalbnl(x, clamped)
    }

    /// Fractional significand in `[1, 2)` (`significandl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn significandl(x: uint64x2_t) -> uint64x2_t {
        with_math_errno(|| {
            let bits = to_u128(x);
            Fp128::signal_snan_f128(bits);
            let xf = Fp128::from_binary128(bits);
            if xf.kind != Kind::Normal {
                return from_u128(xf.to_binary128(arch_round_mode()));
            }
            // `significand(x) = scalbn(x, -ilogb(x))` → mantissa in `[1, 2)`.
            // For normalized `Fp128`, `ilogb` equals the MSB exponent.
            from_u128(mathl::scalbn(xf, -xf.exp).to_binary128(arch_round_mode()))
        })
    }

    /// Obsolete POSIX `scalbl(x, n)` (`long double` × `long double` exponent).
    ///
    /// Integer-valued `n` scales via [`scalbnl`]; non-integral `n` is a domain
    /// error (matches glibc `scalb`). Huge finite exponents overflow/underflow
    /// without `FE_INVALID` (same thresholds as binary64 `scalb`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn scalbl(x: uint64x2_t, n: uint64x2_t) -> uint64x2_t {
        with_math_errno(|| {
            let xb = to_u128(x);
            let nb = to_u128(n);
            Fp128::signal_snan_f128(xb);
            Fp128::signal_snan_f128(nb);
            let xf = Fp128::from_binary128(xb);
            let nf = Fp128::from_binary128(nb);
            // Preserve qNaN payload; quiet sNaN with FE_INVALID.
            if xf.kind == Kind::Nan {
                Fp128::signal_snan_f128(xb);
                return from_u128(Fp128::from_binary128(xb).to_binary128(arch_round_mode()));
            }
            if nf.kind == Kind::Nan {
                Fp128::signal_snan_f128(nb);
                return from_u128(Fp128::from_binary128(nb).to_binary128(arch_round_mode()));
            }
            if nf.kind == Kind::Inf {
                let r = if !nf.neg {
                    if xf.kind == Kind::Zero {
                        mathl::domain_error()
                    } else {
                        Fp128::inf(xf.neg)
                    }
                } else if xf.kind == Kind::Inf {
                    mathl::domain_error()
                } else {
                    Fp128::zero(xf.neg)
                };
                return from_u128(r.to_binary128(arch_round_mode()));
            }
            // Huge finite exponents: OF/UF without `FE_INVALID` (glibc `scalb`).
            // Check magnitude before the integer test — `LDBL_MAX` is integral in
            // binary128 but `to_f64` would be Inf, and a fragile trunc/cmp path
            // must not raise Invalid first.
            if nf.kind == Kind::Normal && nf.exp >= 16 {
                // |n| >= 2^16 > 65000
                let rm = arch_round_mode();
                let r = if !nf.neg {
                    if xf.kind == Kind::Zero || xf.kind == Kind::Inf {
                        xf
                    } else {
                        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                        let _ = purelibc_core::math::fp_overflow_f64(xf.neg);
                        // Directed modes saturate away from infinity (glibc).
                        let to_inf = match rm {
                            RoundMode::ToNearest => true,
                            RoundMode::Upward => !xf.neg,
                            RoundMode::Downward => xf.neg,
                            RoundMode::TowardZero => false,
                        };
                        if to_inf {
                            Fp128::inf(xf.neg)
                        } else {
                            // binary128 max finite: exp 16383, full 113-bit mant.
                            Fp128::from_binary128(
                                (u128::from(xf.neg) << 127)
                                    | (0x7ffeu128 << 112)
                                    | ((1u128 << 112) - 1),
                            )
                        }
                    }
                } else if xf.kind == Kind::Zero || xf.kind == Kind::Inf {
                    xf
                } else {
                    purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    let _ = purelibc_core::math::fp_underflow_f64(xf.neg);
                    // Directed underflow: tiny away from zero may be min subnormal.
                    let to_zero = match rm {
                        RoundMode::ToNearest => true,
                        RoundMode::Upward => xf.neg,
                        RoundMode::Downward => !xf.neg,
                        RoundMode::TowardZero => true,
                    };
                    if to_zero {
                        Fp128::zero(xf.neg)
                    } else {
                        Fp128::from_binary128((u128::from(xf.neg) << 127) | 1)
                    }
                };
                return from_u128(r.to_binary128(rm));
            }
            let ni = mathl::trunc(nf);
            if mathl::cmp(ni, nf) != Some(core::cmp::Ordering::Equal) {
                let _ = mathl::domain_error();
                return from_u128(Fp128::nan(false).to_binary128(arch_round_mode()));
            }
            let n_i32 = ni.to_f64() as i32;
            from_u128(mathl::scalbn(xf, n_i32).to_binary128(arch_round_mode()))
        })
    }

    /// `long double` square root (`sqrtl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn sqrtl(x: uint64x2_t) -> uint64x2_t {
        load_ld(x, |x| from_ld(mathl::ldbl_sqrt_mode(x, arch_round_mode())))
    }

    /// `long double` rounding according to active rounding mode (`rintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn rintl(x: uint64x2_t) -> uint64x2_t {
        load_ld(x, |x| {
            from_ld(mathl::ldbl_rint_mode(x, arch_round_mode(), true))
        })
    }

    /// `long double` silent rounding (`nearbyintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nearbyintl(x: uint64x2_t) -> uint64x2_t {
        load_ld(x, |x| {
            from_ld(mathl::ldbl_rint_mode(x, arch_round_mode(), false))
        })
    }

    /// Rounds `long double` to `long` using active rounding mode (`lrintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn lrintl(x: uint64x2_t) -> c_long {
        load_ld(x, |x| {
            mathl::ldbl_to_i64(x, Some(arch_round_mode())) as c_long
        })
    }

    /// Rounds `long double` to `long long` using active rounding mode (`llrintl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn llrintl(x: uint64x2_t) -> c_longlong {
        load_ld(x, |x| {
            mathl::ldbl_to_i64(x, Some(arch_round_mode())) as c_longlong
        })
    }

    /// Rounds `long double` to `long`, ties away from zero (`lroundl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn lroundl(x: uint64x2_t) -> c_long {
        load_ld(x, |x| mathl::ldbl_to_i64(x, None) as c_long)
    }

    /// Rounds `long double` to `long long`, ties away from zero (`llroundl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn llroundl(x: uint64x2_t) -> c_longlong {
        load_ld(x, |x| mathl::ldbl_to_i64(x, None) as c_longlong)
    }

    /// `long double` fused multiply-add (`fmal`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fmal(x: uint64x2_t, y: uint64x2_t, z: uint64x2_t) -> uint64x2_t {
        with_math_errno(|| {
            from_ld(mathl::ldbl_fma_mode(
                decode_ld(x),
                decode_ld(y),
                decode_ld(z),
                arch_round_mode(),
            ))
        })
    }

    /// Binary exponent as `c_int` (`ilogbl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn ilogbl(x: uint64x2_t) -> c_int {
        load_ld(x, mathl::ldbl_ilogb)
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

    /// `__fpclassifyl` for IEEE binary128 `long double`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __fpclassifyl(x: uint64x2_t) -> c_int {
        purelibc_core::classify::fpclassify_f128(to_u128(x))
    }

    /// `__issignalingl` for IEEE binary128 `long double`. Does not raise.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __issignalingl(x: uint64x2_t) -> c_int {
        purelibc_core::classify::issignaling_f128(to_u128(x))
    }

    /// `__iseqsigl` for IEEE binary128 `long double`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __iseqsigl(x: uint64x2_t, y: uint64x2_t) -> c_int {
        with_math_errno(|| {
            finish_iseqsig(purelibc_core::classify::iseqsig_f128(
                to_u128(x),
                to_u128(y),
            ))
        })
    }

    // `_Float128` / `_Float64x` share the IEEE binary128 register ABI with
    // `long double` on aarch64 (TS 18661 / GCC).
    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".globl __fpclassifyf128",
        ".set __fpclassifyf128, __fpclassifyl",
        ".globl __fpclassifyf64x",
        ".set __fpclassifyf64x, __fpclassifyl",
        ".globl __issignalingf128",
        ".set __issignalingf128, __issignalingl",
        ".globl __issignalingf64x",
        ".set __issignalingf64x, __issignalingl",
        ".globl __iseqsigf128",
        ".set __iseqsigf128, __iseqsigl",
        ".globl __iseqsigf64x",
        ".set __iseqsigf64x, __iseqsigl",
        ".globl __isinff128",
        ".set __isinff128, __isinfl",
        ".globl __isinff64x",
        ".set __isinff64x, __isinfl",
        ".globl __finitef128",
        ".set __finitef128, __finitel",
        ".globl __finitef64x",
        ".set __finitef64x, __finitel",
        ".globl __signbitf128",
        ".set __signbitf128, __signbitl",
        ".globl __signbitf64x",
        ".set __signbitf64x, __signbitl",
        ".globl ldexpf128",
        ".set ldexpf128, ldexpl",
        ".globl ldexpf64x",
        ".set ldexpf64x, ldexpl",
        ".globl scalbnf128",
        ".set scalbnf128, scalbnl",
        ".globl scalbnf64x",
        ".set scalbnf64x, scalbnl",
        ".globl ilogbf128",
        ".set ilogbf128, ilogbl",
        ".globl ilogbf64x",
        ".set ilogbf64x, ilogbl",
        ".globl nextafterf128",
        ".set nextafterf128, nextafterl",
        ".globl nextafterf64x",
        ".set nextafterf64x, nextafterl",
        ".globl fabsf128",
        ".set fabsf128, fabsl",
        ".globl fabsf64x",
        ".set fabsf64x, fabsl",
    );

    // `_Float128` and `long double` share this register ABI, so each `*f128`
    // whose `*l` body is already binary128 is the same function.
    macro_rules! f128_alias {
        ($($new:literal => $old:literal),* $(,)?) => {
            #[cfg(feature = "export-symbols")]
            core::arch::global_asm!(
                $(
                    concat!(".globl ", $new),
                    concat!(".set ", $new, ", ", $old),
                )*
            );
        };
    }
    f128_alias! {
        "acosf128" => "acosl",
        "acoshf128" => "acoshl",
        "asinf128" => "asinl",
        "asinhf128" => "asinhl",
        "atanf128" => "atanl",
        "atan2f128" => "atan2l",
        "atanhf128" => "atanhl",
        "cosf128" => "cosl",
        "coshf128" => "coshl",
        "sinf128" => "sinl",
        "sinhf128" => "sinhl",
        "tanf128" => "tanl",
        "tanhf128" => "tanhl",
        "expf128" => "expl",
        "exp2f128" => "exp2l",
        "exp10f128" => "exp10l",
        "expm1f128" => "expm1l",
        "logf128" => "logl",
        "log2f128" => "log2l",
        "log10f128" => "log10l",
        "log1pf128" => "log1pl",
        "logbf128" => "logbl",
        "sqrtf128" => "sqrtl",
        "cbrtf128" => "cbrtl",
        "hypotf128" => "hypotl",
        "powf128" => "powl",
        "erff128" => "erfl",
        "erfcf128" => "erfcl",
        "lgammaf128" => "lgammal",
        "lgammaf128_r" => "lgammal_r",
        "tgammaf128" => "tgammal",
        "ceilf128" => "ceill",
        "floorf128" => "floorl",
        "truncf128" => "truncl",
        "roundf128" => "roundl",
        "rintf128" => "rintl",
        "nearbyintf128" => "nearbyintl",
        "lrintf128" => "lrintl",
        "llrintf128" => "llrintl",
        "lroundf128" => "lroundl",
        "llroundf128" => "llroundl",
        "fmodf128" => "fmodl",
        "remainderf128" => "remainderl",
        "dreml" => "remainderl",
        "dremf128" => "remainderl",
        "remquof128" => "remquol",
        "fmaf128" => "fmal",
        "fdimf128" => "fdiml",
        "fmaxf128" => "fmaxl",
        "fminf128" => "fminl",
        "canonicalizef128" => "canonicalizel",
        "canonicalizef64x" => "canonicalizel",
        "copysignf128" => "copysignl",
        "frexpf128" => "frexpl",
        "modff128" => "modfl",
        "scalblnf128" => "scalblnl",
        "sincosf128" => "sincosl",
        "nanf128" => "nanl",
        // `_Float64x` ≡ `long double` on this ABI (same bodies as `*f128` above).
        "acosf64x" => "acosl",
        "acoshf64x" => "acoshl",
        "asinf64x" => "asinl",
        "asinhf64x" => "asinhl",
        "atanf64x" => "atanl",
        "atan2f64x" => "atan2l",
        "atanhf64x" => "atanhl",
        "cosf64x" => "cosl",
        "coshf64x" => "coshl",
        "sinf64x" => "sinl",
        "sinhf64x" => "sinhl",
        "tanf64x" => "tanl",
        "tanhf64x" => "tanhl",
        "expf64x" => "expl",
        "exp2f64x" => "exp2l",
        "exp10f64x" => "exp10l",
        "expm1f64x" => "expm1l",
        "logf64x" => "logl",
        "log2f64x" => "log2l",
        "log10f64x" => "log10l",
        "log1pf64x" => "log1pl",
        "logbf64x" => "logbl",
        "sqrtf64x" => "sqrtl",
        "cbrtf64x" => "cbrtl",
        "hypotf64x" => "hypotl",
        "powf64x" => "powl",
        "erff64x" => "erfl",
        "erfcf64x" => "erfcl",
        "lgammaf64x" => "lgammal",
        "tgammaf64x" => "tgammal",
        "j0f64x" => "j0l",
        "j1f64x" => "j1l",
        "jnf64x" => "jnl",
        "y0f64x" => "y0l",
        "y1f64x" => "y1l",
        "ynf64x" => "ynl",
        "j0f128" => "j0l",
        "j1f128" => "j1l",
        "jnf128" => "jnl",
        "y0f128" => "y0l",
        "y1f128" => "y1l",
        "ynf128" => "ynl",
        "__j0f128_finite" => "j0l",
        "__j1f128_finite" => "j1l",
        "__jnf128_finite" => "jnl",
        "__y0f128_finite" => "y0l",
        "__y1f128_finite" => "y1l",
        "__ynf128_finite" => "ynl",
        "__j0l_finite" => "j0l",
        "__j1l_finite" => "j1l",
        "__jnl_finite" => "jnl",
        "__y0l_finite" => "y0l",
        "__y1l_finite" => "y1l",
        "__ynl_finite" => "ynl",
        "__acoshl_finite" => "acoshl",
        "__acosl_finite" => "acosl",
        "__asinl_finite" => "asinl",
        "__atan2l_finite" => "atan2l",
        "__atanhl_finite" => "atanhl",
        "__coshl_finite" => "coshl",
        "__exp10l_finite" => "exp10l",
        "__exp2l_finite" => "exp2l",
        "__expl_finite" => "expl",
        "__fmodl_finite" => "fmodl",
        "__hypotl_finite" => "hypotl",
        "__log10l_finite" => "log10l",
        "__log2l_finite" => "log2l",
        "__logl_finite" => "logl",
        "__powl_finite" => "powl",
        "__remainderl_finite" => "remainderl",
        // `__scalbl_finite` / `scalbl`: obsolete `scalb` with `long double` args —
        // provided by a real binary128 body below (`purelibc_scalbl`), not a
        // binary64 trampoline.
        "__scalbl_finite" => "scalbl",
        "__sinhl_finite" => "sinhl",
        "__sqrtl_finite" => "sqrtl",
        "ceilf64x" => "ceill",
        "floorf64x" => "floorl",
        "truncf64x" => "truncl",
        "roundf64x" => "roundl",
        "rintf64x" => "rintl",
        "nearbyintf64x" => "nearbyintl",
        "lrintf64x" => "lrintl",
        "llrintf64x" => "llrintl",
        "lroundf64x" => "lroundl",
        "llroundf64x" => "llroundl",
        "fmodf64x" => "fmodl",
        "remainderf64x" => "remainderl",
        "dremf64x" => "remainderl",
        "fmaf64x" => "fmal",
        "fdimf64x" => "fdiml",
        "fmaxf64x" => "fmaxl",
        "fminf64x" => "fminl",
        "fmaximumf128" => "fmaximuml",
        "fminimumf128" => "fminimuml",
        "fmaximum_numf128" => "fmaximum_numl",
        "fminimum_numf128" => "fminimum_numl",
        "fmaximum_magf128" => "fmaximum_magl",
        "fminimum_magf128" => "fminimum_magl",
        "fmaximum_mag_numf128" => "fmaximum_mag_numl",
        "fminimum_mag_numf128" => "fminimum_mag_numl",
        "fmaximumf64x" => "fmaximuml",
        "fminimumf64x" => "fminimuml",
        "fmaximum_numf64x" => "fmaximum_numl",
        "fminimum_numf64x" => "fminimum_numl",
        "fmaximum_magf64x" => "fmaximum_magl",
        "fminimum_magf64x" => "fminimum_magl",
        "fmaximum_mag_numf64x" => "fmaximum_mag_numl",
        "fminimum_mag_numf64x" => "fminimum_mag_numl",
        "frexpf64x" => "frexpl",
        "modff64x" => "modfl",
        "remquof64x" => "remquol",
        "scalblnf64x" => "scalblnl",
        "sincosf64x" => "sincosl",
        "nanf64x" => "nanl",
        "lgammaf64x_r" => "lgammal_r",
        "cospif64x" => "cospil",
        "sinpif64x" => "sinpil",
        "tanpif64x" => "tanpil",
        "acospif64x" => "acospil",
        "asinpif64x" => "asinpil",
        "atanpif64x" => "atanpil",
        "atan2pif64x" => "atan2pil",
        "nextupf64x" => "nextupl",
        "nextdownf64x" => "nextdownl",
        "exp2m1f64x" => "exp2m1l",
        "exp10m1f64x" => "exp10m1l",
        "logp1f64x" => "logp1l",
        "log2p1f64x" => "log2p1l",
        "log10p1f64x" => "log10p1l",
        "rsqrtf64x" => "rsqrtl",
        "pownf64x" => "pownl",
        "powrf64x" => "powrl",
        "rootnf64x" => "rootnl",
        "compoundnf64x" => "compoundnl",
        "roundevenf64x" => "roundevenl",
        "fromfpf64x" => "fromfpl",
        "fromfpxf64x" => "fromfpxl",
        "ufromfpf64x" => "ufromfpl",
        "ufromfpxf64x" => "ufromfpxl",
        "compat_fromfpf64x" => "compat_fromfpl",
        "compat_fromfpxf64x" => "compat_fromfpxl",
        "compat_ufromfpf64x" => "compat_ufromfpl",
        "compat_ufromfpxf64x" => "compat_ufromfpxl",
        "llogbf64x" => "llogbl",
        "cabsf64x" => "cabsl",
        "cargf64x" => "cargl",
        "crealf64x" => "creall",
        "cimagf64x" => "cimagl",
        "conjf64x" => "conjl",
        "cprojf64x" => "cprojl",
        "cexpf64x" => "cexpl",
        "clogf64x" => "clogl",
        "clog10f64x" => "clog10l",
        "clog10f128" => "clog10l",
        "__clog10l" => "clog10l",
        "__clog10f64x" => "clog10l",
        "__clog10f128" => "clog10l",
        "csqrtf64x" => "csqrtl",
        "csinf64x" => "csinl",
        "ccosf64x" => "ccosl",
        "ctanf64x" => "ctanl",
        "casinf64x" => "casinl",
        "cacosf64x" => "cacosl",
        "catanf64x" => "catanl",
        "csinhf64x" => "csinhl",
        "ccoshf64x" => "ccoshl",
        "ctanhf64x" => "ctanhl",
        "casinhf64x" => "casinhl",
        "cacoshf64x" => "cacoshl",
        "catanhf64x" => "catanhl",
        "cpowf64x" => "cpowl",
        "getpayloadf64x" => "getpayloadl",
        "getpayloadf128" => "getpayloadl",
        "setpayloadf64x" => "setpayloadl",
        "setpayloadf128" => "setpayloadl",
        "setpayloadsigf64x" => "setpayloadsigl",
        "setpayloadsigf128" => "setpayloadsigl",
        // `fmaxmag` / `fminmag` discard quiet NaN (TS 18661-1), unlike `fmaximum_mag`.
        "fmaxmagf64x" => "fmaxmagl",
        "fmaxmagf128" => "fmaxmagl",
        "fminmagf64x" => "fminmagl",
        "fminmagf128" => "fminmagl",
        "totalorderf64x" => "totalorderl",
        "totalorderf128" => "totalorderl",
        "totalordermagf64x" => "totalordermagl",
        "totalordermagf128" => "totalordermagl",
        "compat_totalorderf64x" => "compat_totalorderl",
        "compat_totalordermagf64x" => "compat_totalordermagl",
        "__acosf128_finite" => "acosl",
        "__acoshf128_finite" => "acoshl",
        "__asinf128_finite" => "asinl",
        "__atan2f128_finite" => "atan2l",
        "__atanhf128_finite" => "atanhl",
        "__coshf128_finite" => "coshl",
        "__exp10f128_finite" => "exp10l",
        "__exp2f128_finite" => "exp2l",
        "__expf128_finite" => "expl",
        "__fmodf128_finite" => "fmodl",
        "__hypotf128_finite" => "hypotl",
        "__log10f128_finite" => "log10l",
        "__log2f128_finite" => "log2l",
        "__logf128_finite" => "logl",
        "__powf128_finite" => "powl",
        "__remainderf128_finite" => "remainderl",
        "__sinhf128_finite" => "sinhl",
        "__sqrtf128_finite" => "sqrtl",
        "__lgammaf128_r_finite" => "lgammal_r",
        "__gammaf128_r_finite" => "lgammal_r",
        "__lgammal_r_finite" => "lgammal_r",
        "__gammal_r_finite" => "lgammal_r",
        "cabsf128" => "cabsl",
        "cargf128" => "cargl",
        "crealf128" => "creall",
        "cimagf128" => "cimagl",
        "conjf128" => "conjl",
        "cprojf128" => "cprojl",
        "cexpf128" => "cexpl",
        "clogf128" => "clogl",
        "csqrtf128" => "csqrtl",
        "csinf128" => "csinl",
        "ccosf128" => "ccosl",
        "ctanf128" => "ctanl",
        "casinf128" => "casinl",
        "cacosf128" => "cacosl",
        "catanf128" => "catanl",
        "csinhf128" => "csinhl",
        "ccoshf128" => "ccoshl",
        "ctanhf128" => "ctanhl",
        "casinhf128" => "casinhl",
        "cacoshf128" => "cacoshl",
        "catanhf128" => "catanhl",
        "cpowf128" => "cpowl",
    }

    // `*f128` lives in another codegen unit, so `.set name, namef128` does not
    // define `name`. These are the same binary128 ABI: a BTI landing pad and a
    // direct branch. `gammal` aliases `lgammal` in this object.
    macro_rules! ldbl_branch_f128 {
        ($($new:literal => $old:literal),* $(,)?) => {
            #[cfg(feature = "export-symbols")]
            core::arch::global_asm!(
                $(
                    concat!(".pushsection .text.", $new, ",\"ax\",%progbits"),
                    concat!(".globl ", $new),
                    concat!(".type ", $new, ",%function"),
                    ".p2align 2",
                    concat!($new, ":"),
                    "hint #34",
                    concat!("b ", $old),
                    concat!(".size ", $new, ",.-", $new),
                    ".popsection",
                )*
            );
        };
    }
    ldbl_branch_f128! {
        "sinpil" => "sinpif128",
        "cospil" => "cospif128",
        "tanpil" => "tanpif128",
        "asinpil" => "asinpif128",
        "acospil" => "acospif128",
        "atanpil" => "atanpif128",
        "atan2pil" => "atan2pif128",
        "powrl" => "powrf128",
        "nextupl" => "nextupf128",
        "nextdownl" => "nextdownf128",
        "rsqrtl" => "rsqrtf128",
        "pownl" => "pownf128",
        "rootnl" => "rootnf128",
        "compoundnl" => "compoundnf128",
        "fromfpl" => "fromfpf128",
        "fromfpxl" => "fromfpxf128",
        "ufromfpl" => "ufromfpf128",
        "ufromfpxl" => "ufromfpxf128",
        "compat_fromfpl" => "compat_fromfpf128",
        "compat_fromfpxl" => "compat_fromfpxf128",
        "compat_ufromfpl" => "compat_ufromfpf128",
        "compat_ufromfpxl" => "compat_ufromfpxf128",
        "compat_totalorderl" => "compat_totalorderf128",
        "compat_totalordermagl" => "compat_totalordermagf128",
        "roundevenl" => "roundevenf128",
        "llogbl" => "llogbf128",
        "exp2m1l" => "exp2m1f128",
        "exp10m1l" => "exp10m1f128",
        "logp1l" => "logp1f128",
        "log2p1l" => "log2p1f128",
        "log10p1l" => "log10p1f128",
    }
    f128_alias! {
        "gammal" => "lgammal",
    }

    /// Unbiased exponent as `long double` (`logbl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn logbl(x: uint64x2_t) -> uint64x2_t {
        load_ld(x, |x| from_ld(mathl::ldbl_logb(x)))
    }

    /// Positive difference (`fdiml`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fdiml(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        with_math_errno(|| {
            from_ld(mathl::ldbl_fdim_mode(
                decode_ld(x),
                decode_ld(y),
                arch_round_mode(),
            ))
        })
    }

    /// IEEE `fmaxl`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fmaxl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        // Raw bits: `fmax_bits` must see sNaN before any quieting decode.
        with_math_errno(|| from_u128(mathl::fmax_bits(to_u128(x), to_u128(y))))
    }

    /// IEEE `fminl`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fminl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        with_math_errno(|| from_u128(mathl::fmin_bits(to_u128(x), to_u128(y))))
    }

    /// Canonicalize a binary128 `long double` (`canonicalizel`).
    ///
    /// # Safety
    ///
    /// `cx` and `x` must each be null or point to a readable/writable 16-byte
    /// `long double`. Null returns `1`; every IEEE encoding otherwise succeeds.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn canonicalizel(cx: *mut u128, x: *const u128) -> c_int {
        if cx.is_null() || x.is_null() {
            return 1;
        }
        // SAFETY: both pointers are non-null and 16-byte aligned per the ABI for
        // `long double` on aarch64; the caller contract covers lifetime.
        let bits = unsafe { x.read_unaligned() };
        let mut out = 0u128;
        let status = with_math_errno(|| mathl::canonicalize_bits(&mut out, bits));
        // SAFETY: `cx` is writable for 16 bytes.
        unsafe { cx.write_unaligned(out) };
        status
    }

    /// NaN payload of a binary128 value (`getpayloadl`).
    ///
    /// # Safety
    ///
    /// `x` must be null or point to a readable 16-byte `long double`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn getpayloadl(x: *const u128) -> uint64x2_t {
        if x.is_null() {
            return from_u128(mathl::getpayload_bits(0));
        }
        // SAFETY: non-null; caller covers the 16-byte image.
        let bits = unsafe { x.read_unaligned() };
        from_u128(mathl::getpayload_bits(bits))
    }

    /// Total order of two binary128 values (`totalorderl`).
    ///
    /// # Safety
    ///
    /// `x` and `y` must each be null or point to a readable 16-byte value.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn totalorderl(x: *const u128, y: *const u128) -> c_int {
        if x.is_null() || y.is_null() {
            return 0;
        }
        // SAFETY: both non-null; caller covers the images.
        let (a, b) = unsafe { (x.read_unaligned(), y.read_unaligned()) };
        i32::from(mathl::totalorder_bits(a, b))
    }

    /// Magnitude total order (`totalordermagl`).
    ///
    /// # Safety
    ///
    /// `x` and `y` must each be null or point to a readable 16-byte value.
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn totalordermagl(x: *const u128, y: *const u128) -> c_int {
        if x.is_null() || y.is_null() {
            return 0;
        }
        // SAFETY: both non-null; caller covers the images.
        let (a, b) = unsafe { (x.read_unaligned(), y.read_unaligned()) };
        i32::from(mathl::totalordermag_bits(a, b))
    }

    /// Install a quiet-NaN payload (`setpayloadl`).
    ///
    /// # Safety
    ///
    /// `x` must be null or writable for 16 bytes; `payload` is a binary128 value.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn setpayloadl(x: *mut u128, payload: uint64x2_t) -> c_int {
        if x.is_null() {
            return 1;
        }
        let mut out = 0u128;
        let status = mathl::setpayload_bits(&mut out, to_u128(payload));
        // Success writes the NaN; failure writes `+0` (already in `out`).
        // SAFETY: `x` is writable for 16 bytes.
        unsafe { x.write_unaligned(out) };
        status
    }

    /// Install a signaling-NaN payload (`setpayloadsigl`).
    ///
    /// # Safety
    ///
    /// `x` must be null or writable for 16 bytes; `payload` is a binary128 value.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn setpayloadsigl(x: *mut u128, payload: uint64x2_t) -> c_int {
        if x.is_null() {
            return 1;
        }
        let mut out = 0u128;
        let status = mathl::setpayloadsig_bits(&mut out, to_u128(payload));
        // Success writes the sNaN; failure writes `+0` (already in `out`).
        // SAFETY: `x` is writable for 16 bytes.
        unsafe { x.write_unaligned(out) };
        status
    }

    /// IEEE 754-2019 binary128 `fmaximuml` / `fminimuml` family (and `*_num` /
    /// `*_mag` variants). Signaling NaN raises `FE_INVALID`.
    macro_rules! export_f128_ieee_maxmin {
        ($($name:ident => $bits_fn:path),* $(,)?) => {$(
            #[doc = concat!("IEEE binary128 `", stringify!($name), "`.")]
            #[allow(improper_ctypes_definitions)]
            #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
            pub extern "C" fn $name(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
                with_math_errno(|| from_u128($bits_fn(to_u128(x), to_u128(y))))
            }
        )*};
    }
    export_f128_ieee_maxmin! {
        fmaximuml => mathl::fmaximum_bits,
        fminimuml => mathl::fminimum_bits,
        fmaximum_numl => mathl::fmaximum_num_bits,
        fminimum_numl => mathl::fminimum_num_bits,
        fmaximum_magl => mathl::fmaximum_mag_bits,
        fminimum_magl => mathl::fminimum_mag_bits,
        fmaximum_mag_numl => mathl::fmaximum_mag_num_bits,
        fminimum_mag_numl => mathl::fminimum_mag_num_bits,
        fmaxmagl => mathl::fmaxmag_bits,
        fminmagl => mathl::fminmag_bits,
    }

    /// IEEE remainder (`remainderl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn remainderl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        with_math_errno(|| {
            let (r, _) = mathl::remquo(
                Fp128::from_ldbl(decode_ld(x)),
                Fp128::from_ldbl(decode_ld(y)),
            );
            from_ld(r.to_ldbl())
        })
    }

    /// Remainder and quotient bits (`remquol`).
    ///
    /// # Safety
    ///
    /// `quo` must be null or writable for `c_int`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn remquol(x: uint64x2_t, y: uint64x2_t, quo: *mut c_int) -> uint64x2_t {
        with_math_errno(|| {
            let (r, q) = mathl::remquo(
                Fp128::from_ldbl(decode_ld(x)),
                Fp128::from_ldbl(decode_ld(y)),
            );
            if !quo.is_null() {
                // SAFETY: `quo` is non-null and writable per caller contract.
                unsafe { *quo = q };
            }
            from_ld(r.to_ldbl())
        })
    }

    /// Splits `long double` into `[0.5, 1)` and power-of-2 exponent (`frexpl`).
    ///
    /// # Safety
    ///
    /// `exp` must be null or writable for `c_int`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn frexpl(x: uint64x2_t, exp: *mut c_int) -> uint64x2_t {
        load_ld(x, |x| {
            let (m, e) = mathl::ldbl_frexp(x);
            if !exp.is_null() {
                // SAFETY: `exp` is non-null and writable per caller contract.
                unsafe { *exp = e };
            }
            from_ld(m)
        })
    }

    /// Splits `long double` into integer (`*iptr`) and fractional part (`modfl`).
    ///
    /// # Safety
    ///
    /// `iptr` must be null or writable for `long double`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn modfl(x: uint64x2_t, iptr: *mut uint64x2_t) -> uint64x2_t {
        load_ld(x, |x| {
            let (frac, int_part) = mathl::ldbl_modf(x);
            if !iptr.is_null() {
                // SAFETY: `iptr` is non-null and writable per caller contract.
                unsafe { *iptr = from_ld(int_part) };
            }
            from_ld(frac)
        })
    }

    /// Next representable `long double` after `x` toward `y` (`nextafterl`).
    ///
    /// Operates on the IEEE binary128 bits, same as x86 `nextafterf128`.
    /// `nextafterf128` is an alias of this symbol. A signaling NaN raises
    /// `FE_INVALID` and is returned quiet; decoding through `LongDouble`
    /// would clear the signaling bit first.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nextafterl(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        // Bit step, not [`load_ld`]: decoding would quiet a signaling NaN first.
        // Overflow still stores `errno`, so the lock covers the whole return.
        with_math_errno(|| {
            let step = purelibc_core::classify::nextafter_f128(to_u128(x), to_u128(y));
            if step.invalid {
                let _ = purelibc_core::math::fp_invalid_f64(1.0);
            }
            let neg = (step.bits >> 127) != 0;
            if step.overflow {
                purelibc_core::mathl::overflow_error(neg);
            } else if step.underflow {
                let _ = purelibc_core::math::fp_underflow_f64(neg);
                let mag = step.bits & ((1u128 << 127) - 1);
                if mag == 0 {
                    purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                }
            }
            from_u128(step.bits)
        })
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
        load_ld(y, |y| mathl::f64_nexttoward(x, y))
    }

    /// Next representable `float` after `x` toward `long double y` (`nexttowardf`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nexttowardf(x: c_float, y: uint64x2_t) -> c_float {
        load_ld(y, |y| mathl::f32_nexttoward(x, y))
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
        load_ld(x, |x| {
            let mode = arch_round_mode();
            let (s, c) = mathl::sincos(Fp128::from_ldbl(x));
            if !sinp.is_null() {
                // SAFETY: `sinp` is non-null and writable per caller contract.
                unsafe { *sinp = from_ld(s.to_ldbl_mode(mode, false)) };
            }
            if !cosp.is_null() {
                // SAFETY: `cosp` is non-null and writable per caller contract.
                unsafe { *cosp = from_ld(c.to_ldbl_mode(mode, false)) };
            }
        });
    }

    /// Reentrant natural log of `|Gamma(x)|` (`lgammal_r`).
    ///
    /// # Safety
    ///
    /// `signp` must be null or writable for `c_int`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn lgammal_r(x: uint64x2_t, signp: *mut c_int) -> uint64x2_t {
        load_ld(x, |x| {
            let (v, s) = mathl::lgamma_r(Fp128::from_ldbl(x));
            if !signp.is_null() {
                // SAFETY: `signp` is non-null and writable per caller contract.
                unsafe { *signp = s };
            }
            from_ld(v.to_ldbl_mode(arch_round_mode(), false))
        })
    }

    /// Natural log of `|Gamma(x)|` storing sign in `signgam` (`lgammal`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn lgammal(x: uint64x2_t) -> uint64x2_t {
        load_ld(x, |x| {
            let (v, s) = mathl::lgamma_r(Fp128::from_ldbl(x));
            // SAFETY: `signgam` is the POSIX global integer updated by `lgammal`.
            unsafe { signgam = s };
            from_ld(v.to_ldbl_mode(arch_round_mode(), false))
        })
    }

    macro_rules! aarch64_ldbl_unary {
        ($($c_name:ident => $fn_name:path),* $(,)?) => {
            $(
                /// `long double` mathematical operation on `aarch64`.
                #[allow(improper_ctypes_definitions)]
                #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
                pub extern "C" fn $c_name(x: uint64x2_t) -> uint64x2_t {
                    load_ld(x, |x| from_ld(ldbl_unary(x, $fn_name)))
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
                    with_math_errno(|| from_ld(ldbl_binary(decode_ld(x), decode_ld(y), $fn_name)))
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
        j0l => mathl::j0,
        j1l => mathl::j1,
        y0l => mathl::y0,
        y1l => mathl::y1,
    );

    /// Bessel `Jn` of the first kind (`jnl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn jnl(n: c_int, x: uint64x2_t) -> uint64x2_t {
        // Mode-aware pack: downward / toward-zero overflow must yield ±max,
        // not ±∞ (glibc float64x-yn directed-rounding vectors).
        load_ld(x, |x| {
            from_ld(
                mathl::jn(n, Fp128::from_ldbl(x)).to_ldbl_mode(arch_round_mode(), false),
            )
        })
    }

    /// Bessel `Yn` of the second kind (`ynl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn ynl(n: c_int, x: uint64x2_t) -> uint64x2_t {
        load_ld(x, |x| {
            from_ld(
                mathl::yn(n, Fp128::from_ldbl(x)).to_ldbl_mode(arch_round_mode(), false),
            )
        })
    }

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
        load_c128(z, |z| from_ld(c128_abs(z).to_ldbl()))
    }

    /// Complex `long double` phase angle (`cargl`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn cargl(z: LongDoubleComplex) -> uint64x2_t {
        load_c128(z, |z| from_ld(c128_arg(z).to_ldbl()))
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
        with_math_errno(|| from_c128(c128_pow(decode_c128(x), decode_c128(y))))
    }

    macro_rules! aarch64_complex_unary {
        ($($c_name:ident => $fn_name:path),* $(,)?) => {
            $(
                /// Complex `long double` unary function (`aarch64`).
                #[allow(improper_ctypes_definitions)]
                #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
                pub extern "C" fn $c_name(z: LongDoubleComplex) -> LongDoubleComplex {
                    load_c128(z, |z| from_c128($fn_name(z)))
                }
            )*
        };
    }

    /// Complex conjugate (`conjl`). Flipping the imaginary sign does not signal.
    ///
    /// Operates on the raw encodings so a signaling NaN stays signaling (glibc
    /// `conjl` / `conjf128`); [`to_c128`] would quiet through `Fp128`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn conjl(z: LongDoubleComplex) -> LongDoubleComplex {
        LongDoubleComplex {
            re: z.re,
            im: from_u128(to_u128(z.im) ^ (1u128 << 127)),
        }
    }

    /// Projection onto the Riemann sphere (`cprojl`).
    ///
    /// A signaling NaN does not raise `FE_INVALID`. Only an infinite part is rewritten.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn cprojl(z: LongDoubleComplex) -> LongDoubleComplex {
        from_c128(c128_proj(to_c128(z)))
    }

    /// Complex log base 10 (`clog10l`).
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn clog10l(z: LongDoubleComplex) -> LongDoubleComplex {
        load_c128(z, |z| {
            let ln = c128_log(z);
            from_c128(C128::new(
                mathl::mul(ln.re, mathl::C_LOG10E),
                mathl::mul(ln.im, mathl::C_LOG10E),
            ))
        })
    }

    aarch64_complex_unary!(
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

    #[cfg(test)]
    mod snan_entry {
        use super::{
            LongDoubleComplex, conjl, csinl, fabsl, from_u128, get_calling_errno, nearbyintl, powl,
            set_calling_errno, sinl, to_u128,
        };
        use crate::fenv::{FE_INEXACT, FE_INVALID, feclearexcept, fetestexcept};
        use purelibc_core::classify::{isnan_f128, issignaling_f128};

        fn snan_bits() -> u128 {
            (0x7fffu128 << 112) | 1
        }

        fn quiet(bits: u128) -> bool {
            issignaling_f128(bits) == 0 && isnan_f128(bits) != 0
        }

        #[test]
        fn sinl_snan_raises_invalid_and_leaves_errno() {
            let snan = snan_bits();
            let qnan = snan | (1u128 << 111);
            set_calling_errno(23);
            assert_eq!(feclearexcept(FE_INVALID | FE_INEXACT), 0);
            let y = to_u128(sinl(from_u128(snan)));
            assert_ne!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
            assert_eq!(fetestexcept(FE_INEXACT) & FE_INEXACT, 0);
            assert_eq!(get_calling_errno(), 23);
            assert!(quiet(y), "{y:#x}");

            set_calling_errno(23);
            assert_eq!(feclearexcept(FE_INVALID), 0);
            let y = to_u128(sinl(from_u128(qnan)));
            assert_eq!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
            assert_eq!(get_calling_errno(), 23);
            assert!(quiet(y), "{y:#x}");
        }

        #[test]
        fn nearbyintl_snan_raises_invalid_not_inexact() {
            set_calling_errno(4);
            assert_eq!(feclearexcept(FE_INVALID | FE_INEXACT), 0);
            let y = to_u128(nearbyintl(from_u128(snan_bits())));
            assert_ne!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
            assert_eq!(fetestexcept(FE_INEXACT) & FE_INEXACT, 0);
            assert_eq!(get_calling_errno(), 4);
            assert!(quiet(y), "{y:#x}");
        }

        #[test]
        fn powl_snan_to_zero_raises_and_returns_qnan() {
            // Annex F / glibc: `pow(sNaN, 0)` is invalid + qNaN (not `1`).
            set_calling_errno(8);
            assert_eq!(feclearexcept(FE_INVALID), 0);
            let y = to_u128(powl(from_u128(snan_bits()), from_u128(0)));
            assert_ne!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
            assert!(quiet(y), "{y:#x}");
            assert_eq!(get_calling_errno(), 8);
        }

        #[test]
        fn fabs_and_conj_do_not_raise_invalid() {
            let bits = snan_bits();
            set_calling_errno(5);
            assert_eq!(feclearexcept(FE_INVALID), 0);
            let y = to_u128(fabsl(from_u128(bits)));
            assert_eq!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
            assert_eq!(y, bits);
            assert_eq!(get_calling_errno(), 5);

            let one = 0x3fffu128 << 112;
            assert_eq!(feclearexcept(FE_INVALID), 0);
            let _ = conjl(LongDoubleComplex {
                re: from_u128(bits),
                im: from_u128(one),
            });
            assert_eq!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
            assert_eq!(get_calling_errno(), 5);
        }

        #[test]
        fn csinl_snan_raises_invalid_and_leaves_errno() {
            let one = 0x3fffu128 << 112;
            set_calling_errno(6);
            assert_eq!(feclearexcept(FE_INVALID), 0);
            let _ = csinl(LongDoubleComplex {
                re: from_u128(snan_bits()),
                im: from_u128(one),
            });
            assert_ne!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
            assert_eq!(get_calling_errno(), 6);
        }
    }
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

    /// Math-entry decode: raise `FE_INVALID` on a signaling x87 image, then quiet.
    ///
    /// Matches aarch64 `decode_ld` / [`Fp128::load_ldbl_f128`]. Formatting and
    /// `creall` / `cimagl` / `conjl` / `cprojl` stay on [`read_x87`].
    ///
    /// # Safety
    ///
    /// `p` must point to 10 readable x87 bytes.
    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn decode_x87(p: *const [u8; 10]) -> LongDouble {
        // SAFETY: caller ensures a live 10-byte x87 image.
        if unsafe { x87_is_snan(p) } {
            let _ = purelibc_core::math::fp_invalid_f64(1.0);
        }
        // SAFETY: same live image as the signaling probe.
        unsafe { read_x87(p) }
    }

    /// Math-entry decode of both parts of a complex slot (signals each sNaN).
    ///
    /// # Safety
    ///
    /// `p` must point to a readable `X87ComplexSlot`.
    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn decode_c128_slot(p: *const X87ComplexSlot) -> (LongDouble, LongDouble) {
        // SAFETY: caller ensures a valid `X87ComplexSlot`.
        unsafe {
            (
                decode_x87(&raw const (*p).re),
                decode_x87(&raw const (*p).im),
            )
        }
    }

    /// Decodes one x87 operand and runs `body` under [`with_math_errno`].
    ///
    /// The lock is held until `body` returns, so `mathl` domain, pole, and
    /// overflow helpers still name this thread. `creall`, `cimagl`, `conjl`,
    /// and `cprojl` keep [`read_x87`] / [`read_c128_slot`].
    ///
    /// # Safety
    ///
    /// `p` must point to 10 readable x87 bytes.
    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn load_x87<R>(p: *const [u8; 10], body: impl FnOnce(LongDouble) -> R) -> R {
        with_math_errno(|| {
            // SAFETY: caller ensures `p` points to 10 readable x87 bytes.
            let v = unsafe { decode_x87(p) };
            body(v)
        })
    }

    /// Decodes two x87 operands and runs `body` under [`with_math_errno`].
    ///
    /// # Safety
    ///
    /// `x` and `y` must each point to 10 readable x87 bytes.
    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn load_x87_2<R>(
        x: *const [u8; 10],
        y: *const [u8; 10],
        body: impl FnOnce(LongDouble, LongDouble) -> R,
    ) -> R {
        with_math_errno(|| {
            // SAFETY: caller ensures `x` and `y` point to 10 readable x87 bytes.
            let (xv, yv) = unsafe { (decode_x87(x), decode_x87(y)) };
            body(xv, yv)
        })
    }

    /// Decodes three x87 operands and runs `body` under [`with_math_errno`].
    ///
    /// # Safety
    ///
    /// `x`, `y`, and `z` must each point to 10 readable x87 bytes.
    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn load_x87_3<R>(
        x: *const [u8; 10],
        y: *const [u8; 10],
        z: *const [u8; 10],
        body: impl FnOnce(LongDouble, LongDouble, LongDouble) -> R,
    ) -> R {
        with_math_errno(|| {
            // SAFETY: caller ensures `x`, `y`, and `z` point to 10 readable x87 bytes.
            let (xv, yv, zv) = unsafe { (decode_x87(x), decode_x87(y), decode_x87(z)) };
            body(xv, yv, zv)
        })
    }

    /// Decodes both parts of a complex slot and runs `body` under one
    /// [`with_math_errno`] hold.
    ///
    /// # Safety
    ///
    /// `p` must point to a readable `X87ComplexSlot`.
    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn load_c128_slot<R>(
        p: *const X87ComplexSlot,
        body: impl FnOnce(LongDouble, LongDouble) -> R,
    ) -> R {
        with_math_errno(|| {
            // SAFETY: caller ensures `p` points to a valid `X87ComplexSlot`.
            let (re, im) = unsafe { decode_c128_slot(p) };
            body(re, im)
        })
    }

    /// Decodes two complex slots and runs `body` under one [`with_math_errno`] hold.
    ///
    /// # Safety
    ///
    /// `x` and `y` must each point to a readable `X87ComplexSlot`.
    #[cfg(feature = "export-symbols")]
    #[inline]
    unsafe fn load_c128_slot_2<R>(
        x: *const X87ComplexSlot,
        y: *const X87ComplexSlot,
        body: impl FnOnce(LongDouble, LongDouble, LongDouble, LongDouble) -> R,
    ) -> R {
        with_math_errno(|| {
            // SAFETY: caller ensures `x` and `y` are valid `X87ComplexSlot`s.
            let ((xr, xi), (yr, yi)) = unsafe { (decode_c128_slot(x), decode_c128_slot(y)) };
            body(xr, xi, yr, yi)
        })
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
        unsafe {
            load_x87(x, |v| {
                let y = mathl::ldbl_sqrt_mode(v, arch_round_mode());
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_rintl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 stack buffers.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::ldbl_rint_mode(v, arch_round_mode(), true);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nearbyintl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 stack buffers.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::ldbl_rint_mode(v, arch_round_mode(), false);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_logbl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 stack buffers.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::ldbl_logb(v);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lgammal_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` is readable and `signgam` is the POSIX global integer.
        unsafe {
            load_x87(x, |v| {
                let (y, s) = mathl::lgamma_r(Fp128::from_ldbl(v));
                // POSIX `lgammal` stores the sign in the global `signgam`.
                signgam = s;
                // Directed overflow must saturate to ±max (not always Inf).
                write_x87(out, y.to_ldbl_mode(arch_round_mode(), false));
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lrintl_val(x: *const [u8; 10]) -> c_long {
        // SAFETY: `x` points to 10 readable bytes.
        unsafe {
            load_x87(x, |v| {
                mathl::ldbl_to_i64(v, Some(arch_round_mode())) as c_long
            })
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_llrintl_val(x: *const [u8; 10]) -> c_longlong {
        // SAFETY: `x` points to 10 readable bytes.
        unsafe {
            load_x87(x, |v| {
                mathl::ldbl_to_i64(v, Some(arch_round_mode())) as c_longlong
            })
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lroundl_val(x: *const [u8; 10]) -> c_long {
        // SAFETY: `x` points to 10 readable bytes.
        unsafe { load_x87(x, |v| mathl::ldbl_to_i64(v, None) as c_long) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_llroundl_val(x: *const [u8; 10]) -> c_longlong {
        // SAFETY: `x` points to 10 readable bytes.
        unsafe { load_x87(x, |v| mathl::ldbl_to_i64(v, None) as c_longlong) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_ilogbl_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: `x` points to 10 readable bytes.
        unsafe { load_x87(x, mathl::ldbl_ilogb) }
    }

    #[cfg(feature = "export-symbols")]
    fn llogb_edom() {
        // Store `errno` before the raise so an unmasked trap observes `EDOM`.
        set_errno(purelibc_core::errno::EDOM);
        let _ = purelibc_core::math::fp_invalid_f64(1.0);
    }

    /// `llogbl`: `FE_INVALID` and `EDOM` for zero, infinity, and NaN.
    ///
    /// # Safety
    ///
    /// `x` must point to 10 readable bytes.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_llogbl_val(x: *const [u8; 10]) -> c_long {
        // SAFETY: `x` points to 10 readable bytes. The lock covers `llogb_edom`.
        unsafe {
            load_x87(x, |v| {
                if v.is_nan {
                    llogb_edom();
                    c_long::MIN
                } else if v.is_inf {
                    llogb_edom();
                    c_long::MAX
                } else if v.is_zero || v.sig == 0 {
                    llogb_edom();
                    c_long::MIN
                } else {
                    c_long::from(Fp128::from_ldbl(v).exp)
                }
            })
        }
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

    /// Intel ldbl-96 `__iscanonicall` (integer-bit ↔ exponent rule).
    ///
    /// # Safety
    ///
    /// `x` must point to 10 readable x87 bytes.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_iscanonicall_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: `x` points to the caller's `long double` argument.
        purelibc_core::classify::iscanonical_x87(unsafe { x87_words(x) })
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

    /// `__fpclassifyl` body. `x` addresses the 10-byte x87 image in the 16-byte slot.
    ///
    /// # Safety
    ///
    /// `x` must point to 10 readable bytes.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fpclassifyl_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: the asm stub passes the caller's `long double` slot.
        purelibc_core::classify::fpclassify_x87(unsafe { x87_words(x) })
    }

    /// `__issignalingl` body. Inspects bits and does not raise.
    ///
    /// # Safety
    ///
    /// `x` must point to 10 readable bytes.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_issignalingl_val(x: *const [u8; 10]) -> c_int {
        // SAFETY: the asm stub passes the caller's `long double` slot.
        purelibc_core::classify::issignaling_x87(unsafe { x87_words(x) })
    }

    /// `__iseqsigl` body. Both pointers address 10-byte x87 images.
    ///
    /// # Safety
    ///
    /// `x` and `y` must each point to 10 readable bytes.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_iseqsigl_val(x: *const [u8; 10], y: *const [u8; 10]) -> c_int {
        with_math_errno(|| {
            // SAFETY: the asm stub passes both `long double` argument slots.
            let a = unsafe { x87_words(x) };
            // SAFETY: the asm stub passes both `long double` argument slots.
            let b = unsafe { x87_words(y) };
            super::finish_iseqsig(purelibc_core::classify::iseqsig_x87(a, b))
        })
    }

    /// `_Float128` lives in one XMM register (`__m128i` has that ABI).
    #[inline]
    fn f128_bits(x: core::arch::x86_64::__m128i) -> u128 {
        // SAFETY: `__m128i` and `u128` are both 16 bytes of plain data, little-endian.
        unsafe { core::mem::transmute::<core::arch::x86_64::__m128i, u128>(x) }
    }

    /// Packs IEEE binary128 bits back into the XMM return register.
    #[inline]
    fn f128_from_bits(bits: u128) -> core::arch::x86_64::__m128i {
        // SAFETY: `u128` and `__m128i` are both 16 bytes of plain data.
        unsafe { core::mem::transmute::<u128, core::arch::x86_64::__m128i>(bits) }
    }

    /// `__isnanf128`: `_Float128` is binary128 in `xmm0` on this ABI.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __isnanf128(x: core::arch::x86_64::__m128i) -> c_int {
        purelibc_core::classify::isnan_f128(f128_bits(x))
    }

    /// `__fpclassifyf128`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __fpclassifyf128(x: core::arch::x86_64::__m128i) -> c_int {
        purelibc_core::classify::fpclassify_f128(f128_bits(x))
    }

    /// `__issignalingf128`. Does not raise.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __issignalingf128(x: core::arch::x86_64::__m128i) -> c_int {
        purelibc_core::classify::issignaling_f128(f128_bits(x))
    }

    /// `__iseqsigf128`. A NaN raises `FE_INVALID` and sets `EDOM`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __iseqsigf128(
        x: core::arch::x86_64::__m128i,
        y: core::arch::x86_64::__m128i,
    ) -> c_int {
        with_math_errno(|| {
            super::finish_iseqsig(purelibc_core::classify::iseqsig_f128(
                f128_bits(x),
                f128_bits(y),
            ))
        })
    }

    /// `__isinff128`: 1 for +inf, -1 for -inf, else 0.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __isinff128(x: core::arch::x86_64::__m128i) -> c_int {
        purelibc_core::classify::isinf_f128(f128_bits(x))
    }

    /// `__finitef128`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __finitef128(x: core::arch::x86_64::__m128i) -> c_int {
        purelibc_core::classify::finite_f128(f128_bits(x))
    }

    /// `__signbitf128`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn __signbitf128(x: core::arch::x86_64::__m128i) -> c_int {
        purelibc_core::classify::signbit_f128(f128_bits(x))
    }

    /// `fabsf128`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn fabsf128(x: core::arch::x86_64::__m128i) -> core::arch::x86_64::__m128i {
        f128_from_bits(purelibc_core::math::fabsl_f128_bits(f128_bits(x)))
    }

    /// `ldexpf128` / `scalbnf128`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn scalbnf128(
        x: core::arch::x86_64::__m128i,
        n: c_int,
    ) -> core::arch::x86_64::__m128i {
        with_math_errno(|| {
            let bits = f128_bits(x);
            Fp128::signal_snan_f128(bits);
            let r = mathl::scalbn(Fp128::from_binary128(bits), n);
            f128_from_bits(r.to_binary128(arch_round_mode()))
        })
    }

    /// `ldexpf128`: same as [`scalbnf128`].
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn ldexpf128(
        x: core::arch::x86_64::__m128i,
        exp: c_int,
    ) -> core::arch::x86_64::__m128i {
        scalbnf128(x, exp)
    }

    /// `ilogbf128`. Zero, infinite, and NaN raise `FE_INVALID` and set `EDOM`.
    ///
    /// On x86, `FP_ILOGB0` and `FP_ILOGBNAN` are both `INT_MIN`; infinity returns `INT_MAX`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn ilogbf128(x: core::arch::x86_64::__m128i) -> c_int {
        with_math_errno(|| match purelibc_core::classify::ilogb_f128(f128_bits(x)) {
            purelibc_core::classify::IlogbClass::Exponent(exp) => exp,
            purelibc_core::classify::IlogbClass::Zero => {
                let _ = purelibc_core::mathl::domain_error();
                i32::MIN
            }
            purelibc_core::classify::IlogbClass::Infinite => {
                let _ = purelibc_core::mathl::domain_error();
                i32::MAX
            }
            purelibc_core::classify::IlogbClass::Nan => {
                let _ = purelibc_core::mathl::domain_error();
                i32::MIN
            }
        })
    }

    /// `nextafterf128`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub extern "C" fn nextafterf128(
        x: core::arch::x86_64::__m128i,
        y: core::arch::x86_64::__m128i,
    ) -> core::arch::x86_64::__m128i {
        with_math_errno(|| {
            let step = purelibc_core::classify::nextafter_f128(f128_bits(x), f128_bits(y));
            if step.invalid {
                let _ = purelibc_core::math::fp_invalid_f64(1.0);
            }
            let neg = (step.bits >> 127) != 0;
            if step.overflow {
                purelibc_core::mathl::overflow_error(neg);
            } else if step.underflow {
                let _ = purelibc_core::math::fp_underflow_f64(neg);
            }
            f128_from_bits(step.bits)
        })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fmal_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        z: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `z`, and `out` point to 10-byte x87 stack buffers.
        unsafe {
            load_x87_3(x, y, z, |xv, yv, zv| {
                let v = mathl::ldbl_fma_mode(xv, yv, zv, arch_round_mode());
                // `out` is writable for 10 bytes.
                write_x87(out, v);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fdiml_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        unsafe {
            load_x87_2(x, y, |xv, yv| {
                let v = mathl::ldbl_fdim_mode(xv, yv, arch_round_mode());
                // `out` is writable for 10 bytes.
                write_x87(out, v);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fmaxl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // Sample sNaN before `read_x87` quiets the image (TS 18661-1 / glibc).
        with_math_errno(|| {
            // SAFETY: `x` is a live 10-byte x87 image for this entry.
            let x_snan = unsafe { x87_is_snan(x) };
            // SAFETY: `y` is a live 10-byte x87 image for this entry.
            let y_snan = unsafe { x87_is_snan(y) };
            if x_snan || y_snan {
                let _ = purelibc_core::math::fp_invalid_f64(1.0);
                // SAFETY: `out` is writable for 10 bytes.
                unsafe { write_x87(out, LongDouble::nan(false)) };
                return;
            }
            // SAFETY: `x` is still a live 10-byte x87 image after the probe.
            let xv = unsafe { read_x87(x) };
            // SAFETY: `y` is still a live 10-byte x87 image after the probe.
            let yv = unsafe { read_x87(y) };
            // SAFETY: `out` is writable for 10 bytes.
            unsafe { write_x87(out, mathl::ldbl_fmax(xv, yv)) };
        });
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fminl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // Sample sNaN before `read_x87` quiets the image.
        with_math_errno(|| {
            // SAFETY: `x` is a live 10-byte x87 image for this entry.
            let x_snan = unsafe { x87_is_snan(x) };
            // SAFETY: `y` is a live 10-byte x87 image for this entry.
            let y_snan = unsafe { x87_is_snan(y) };
            if x_snan || y_snan {
                let _ = purelibc_core::math::fp_invalid_f64(1.0);
                // SAFETY: `out` is writable for 10 bytes.
                unsafe { write_x87(out, LongDouble::nan(false)) };
                return;
            }
            // SAFETY: `x` is still a live 10-byte x87 image after the probe.
            let xv = unsafe { read_x87(x) };
            // SAFETY: `y` is still a live 10-byte x87 image after the probe.
            let yv = unsafe { read_x87(y) };
            // SAFETY: `out` is writable for 10 bytes.
            unsafe { write_x87(out, mathl::ldbl_fmin(xv, yv)) };
        });
    }

    /// x87 binary max/min family via binary128 bit kernels (payload-preserving).
    ///
    /// `from_x87_bytes` / `to_binary128` collapse NaNs to a quiet zero-payload
    /// image, so sample x87 sNaN first and inject a canonical binary128 sNaN
    /// (nonzero payload, quiet bit clear) for `$bits_fn`.
    #[cfg(feature = "export-symbols")]
    macro_rules! purelibc_x87_bits_binary {
        ($(($helper:ident, $bits_fn:path)),* $(,)?) => {$(
            unsafe extern "C" fn $helper(
                x: *const [u8; 10],
                y: *const [u8; 10],
                out: *mut [u8; 10],
            ) {
                with_math_errno(|| {
                    // SAFETY: `x`/`y` are live 10-byte x87 images for this entry.
                    let x_snan = unsafe { x87_is_snan(x) };
                    let y_snan = unsafe { x87_is_snan(y) };
                    let xv = unsafe { read_x87(x) };
                    let yv = unsafe { read_x87(y) };
                    let mut xb = Fp128::from_ldbl(xv).to_binary128(arch_round_mode());
                    let mut yb = Fp128::from_ldbl(yv).to_binary128(arch_round_mode());
                    // Quiet-bit clear on a zero-payload qNaN yields Inf — inject
                    // a real sNaN instead.
                    if x_snan {
                        xb = (u128::from(xv.neg) << 127) | (0x7fffu128 << 112) | 1;
                    }
                    if y_snan {
                        yb = (u128::from(yv.neg) << 127) | (0x7fffu128 << 112) | 1;
                    }
                    let rb = $bits_fn(xb, yb);
                    // SAFETY: `out` is writable for 10 bytes.
                    unsafe { write_x87(out, Fp128::from_binary128(rb).to_ldbl()) };
                });
            }
        )*};
    }
    #[cfg(feature = "export-symbols")]
    purelibc_x87_bits_binary! {
        (purelibc_fmaxmagl_bytes, mathl::fmaxmag_bits),
        (purelibc_fminmagl_bytes, mathl::fminmag_bits),
        (purelibc_fmaximuml_bytes, mathl::fmaximum_bits),
        (purelibc_fminimuml_bytes, mathl::fminimum_bits),
        (purelibc_fmaximum_numl_bytes, mathl::fmaximum_num_bits),
        (purelibc_fminimum_numl_bytes, mathl::fminimum_num_bits),
        (purelibc_fmaximum_magl_bytes, mathl::fmaximum_mag_bits),
        (purelibc_fminimum_magl_bytes, mathl::fminimum_mag_bits),
        (purelibc_fmaximum_mag_numl_bytes, mathl::fmaximum_mag_num_bits),
        (purelibc_fminimum_mag_numl_bytes, mathl::fminimum_mag_num_bits),
    }

    /// x87 `canonicalizel` (`sysdeps/ieee754/ldbl-96` / `s_canonicalize_template.c`).
    ///
    /// Non-canonical encodings (Intel integer-bit rule) are not rewritten:
    /// return `1` and leave `*cx` untouched. Canonical values are copied;
    /// a signaling NaN is quieted and raises `FE_INVALID`.
    ///
    /// # Safety
    ///
    /// `cx` and `x` must each be null or point to a readable/writable 10-byte
    /// `long double` image (in the usual 16-byte ABI slot).
    #[cfg(feature = "export-symbols")]
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn canonicalizel(cx: *mut [u8; 10], x: *const [u8; 10]) -> c_int {
        if cx.is_null() || x.is_null() {
            return 1;
        }
        with_math_errno(|| {
            // SAFETY: both pointers are non-null; caller covers the 10-byte image.
            let mut bytes = unsafe { x.read_unaligned() };
            let words = purelibc_core::classify::X87Words::from_bytes(bytes);
            // Match glibc: invalid / non-canonical representations fail closed.
            if purelibc_core::classify::iscanonical_x87(words) == 0 {
                return 1;
            }
            if purelibc_core::classify::issignaling_x87(words) != 0 {
                let _ = purelibc_core::math::fp_invalid_f64(1.0);
                // Quiet bit = significand bit 62 (byte 7, bit 6) on little-endian x87.
                bytes[7] |= 0x40;
            }
            // SAFETY: `cx` is writable for 10 bytes.
            unsafe { cx.write_unaligned(bytes) };
            0
        })
    }

    /// x87 `getpayloadl` body: write the integer NaN payload (or −1) to `out`.
    ///
    /// # Safety
    ///
    /// `x` may be null; when non-null it must point to a readable 10-byte x87
    /// image. `out` must be writable for 10 bytes.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_getpayloadl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        let result = if x.is_null() {
            mathl::Fp128::from_f64(-1.0).to_ldbl()
        } else {
            // SAFETY: non-null; caller covers the 10-byte image.
            let w = purelibc_core::classify::X87Words::from_bytes(unsafe { x.read_unaligned() });
            let se = w.se & 0x7fff;
            let sig = (u64::from(w.hx) << 32) | u64::from(w.lx);
            // NaN: all-ones exponent and a non-zero fraction below the integer bit.
            let frac = sig & 0x7fff_ffff_ffff_ffff;
            if se != 0x7fff || frac == 0 {
                mathl::Fp128::from_f64(-1.0).to_ldbl()
            } else {
                // Payload = bits below the quiet bit (bit 62).
                let payload = sig & ((1u64 << 62) - 1);
                if payload == 0 {
                    mathl::Fp128::from_f64(0.0).to_ldbl()
                } else {
                    // Payload fits in 62 bits → exact as `i64`.
                    mathl::Fp128::from_i64(payload as i64).to_ldbl()
                }
            }
        };
        // SAFETY: `out` is writable for 10 bytes.
        unsafe { write_x87(out, result) };
    }

    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".text",
        ".globl getpayloadl",
        ".type getpayloadl,@function",
        "getpayloadl:",
        // `rdi` = `const long double *`; return value in `st(0)`.
        "sub rsp, 24",
        "lea rsi, [rsp]",
        "call {helper}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        helper = sym purelibc_getpayloadl_bytes,
    );

    /// Lift an x87 image to binary128 bits for kernels that share the f128 path.
    #[cfg(feature = "export-symbols")]
    fn x87_to_f128_bits(v: LongDouble) -> u128 {
        Fp128::from_ldbl(v).to_binary128(arch_round_mode())
    }

    /// Pack [`X87Words`] into the little-endian 10-byte image.
    #[cfg(feature = "export-symbols")]
    #[inline]
    fn x87_words_to_bytes(w: purelibc_core::classify::X87Words) -> [u8; 10] {
        let mut b = [0u8; 10];
        b[0..4].copy_from_slice(&w.lx.to_le_bytes());
        b[4..8].copy_from_slice(&w.hx.to_le_bytes());
        b[8..10].copy_from_slice(&w.se.to_le_bytes());
        b
    }

    /// IEEE 754 totalOrder on native ldbl-96 words (glibc `s_totalorderl.c`).
    ///
    /// Must not lift through binary128: the 62-bit NaN payload space and the
    /// explicit integer bit would reorder encodings relative to Intel x87.
    #[cfg(feature = "export-symbols")]
    fn totalorder_x87(
        a: purelibc_core::classify::X87Words,
        b: purelibc_core::classify::X87Words,
    ) -> bool {
        let mut expx = a.se as i16;
        let mut expy = b.se as i16;
        let mut hx = a.hx;
        let mut hy = b.hx;
        let mut lx = a.lx;
        let mut ly = b.lx;
        // Arithmetic `>> 15` on a negative `i16` yields `-1` → `0xffff_ffff`.
        let x_sign = (expx >> 15) as u32;
        let y_sign = (expy >> 15) as u32;
        expx ^= (x_sign >> 17) as i16;
        hx ^= x_sign;
        lx ^= x_sign;
        expy ^= (y_sign >> 17) as i16;
        hy ^= y_sign;
        ly ^= y_sign;
        expx < expy || (expx == expy && (hx < hy || (hx == hy && lx <= ly)))
    }

    /// Magnitude totalOrder on ldbl-96 (glibc `s_totalordermagl.c`).
    #[cfg(feature = "export-symbols")]
    fn totalordermag_x87(
        a: purelibc_core::classify::X87Words,
        b: purelibc_core::classify::X87Words,
    ) -> bool {
        let expx = a.se & 0x7fff;
        let expy = b.se & 0x7fff;
        let hx = a.hx;
        let hy = b.hx;
        let lx = a.lx;
        let ly = b.lx;
        expx < expy || (expx == expy && (hx < hy || (hx == hy && lx <= ly)))
    }

    /// x87 `totalorderl` / `totalordermagl` (pointer ABI).
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_totalorderl_val(
        x: *const [u8; 10],
        y: *const [u8; 10],
    ) -> c_int {
        if x.is_null() || y.is_null() {
            return 0;
        }
        // SAFETY: both non-null 10-byte x87 images.
        let (a, b) = unsafe { (x87_words(x), x87_words(y)) };
        i32::from(totalorder_x87(a, b))
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_totalordermagl_val(
        x: *const [u8; 10],
        y: *const [u8; 10],
    ) -> c_int {
        if x.is_null() || y.is_null() {
            return 0;
        }
        // SAFETY: both non-null 10-byte x87 images.
        let (a, b) = unsafe { (x87_words(x), x87_words(y)) };
        i32::from(totalordermag_x87(a, b))
    }

    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".text",
        ".globl totalorderl",
        ".type totalorderl,@function",
        "totalorderl:",
        "jmp {helper}",
        ".globl totalordermagl",
        ".type totalordermagl,@function",
        "totalordermagl:",
        "jmp {helper_mag}",
        helper = sym purelibc_totalorderl_val,
        helper_mag = sym purelibc_totalordermagl_val,
    );

    /// x87 `setpayloadl` / `setpayloadsigl` (glibc ldbl-96, 62-bit payload).
    ///
    /// `HIGH_ORDER_BIT_IS_SET_FOR_SNAN` is 0 on Intel: quiet NaNs set bit 62 of
    /// the significand; signaling NaNs leave it clear. Payload range is
    /// `[0, 2^62)` for quiet and `(0, 2^62)` for signaling.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_setpayloadl_bytes(
        x: *mut [u8; 10],
        payload: *const [u8; 10],
        signaling: bool,
    ) -> c_int {
        if x.is_null() || payload.is_null() {
            return 1;
        }
        const BIAS: u16 = 0x3fff;
        const PAYLOAD_DIG: u16 = 62;
        const EXPLICIT_MANT_DIG: u16 = 63;
        // SAFETY: non-null 10-byte payload image.
        let w = unsafe { x87_words(payload) };
        let exponent = w.se & 0x7fff;
        let mut hx = w.hx;
        let mut lx = w.lx;
        // Quiet: high-order payload bit set; signaling: clear (`!SIG`).
        let set_high_bit = !signaling;
        let too_large = exponent >= BIAS + PAYLOAD_DIG;
        let too_small = exponent < BIAS
            && !(set_high_bit && exponent == 0 && hx == 0 && lx == 0);
        let neg = (w.se & 0x8000) != 0;
        if neg || too_large || too_small {
            // SAFETY: `x` is writable for 10 bytes.
            unsafe {
                x.write(x87_words_to_bytes(purelibc_core::classify::X87Words {
                    se: 0,
                    hx: 0,
                    lx: 0,
                }));
            }
            return 1;
        }
        // `exponent == 0` is only reachable for quiet `+0` (already validated).
        // Skip the fractional-bit probe: `BIAS+63-0` would overflow a `u32` shift
        // (glibc relies on `hx|lx == 0` making the masked result zero anyway).
        if exponent != 0 {
            let shift = (BIAS + EXPLICIT_MANT_DIG - exponent) as i32;
            let not_integer = if shift < 32 {
                (lx & ((1u32 << shift) - 1)) != 0
            } else {
                lx != 0 || (hx & ((1u32 << (shift - 32)) - 1)) != 0
            };
            if not_integer {
                // SAFETY: `x` is writable for 10 bytes.
                unsafe {
                    x.write(x87_words_to_bytes(purelibc_core::classify::X87Words {
                        se: 0,
                        hx: 0,
                        lx: 0,
                    }));
                }
                return 1;
            }
            if shift >= 32 {
                lx = hx >> (shift - 32);
                hx = 0;
            } else if shift != 0 {
                lx = (lx >> shift) | (hx << (32 - shift));
                hx >>= shift;
            }
        }
        hx |= 0x8000_0000 | if set_high_bit { 0x4000_0000 } else { 0 };
        // SAFETY: `x` is writable for 10 bytes.
        unsafe {
            x.write(x87_words_to_bytes(purelibc_core::classify::X87Words {
                se: 0x7fff,
                hx,
                lx,
            }));
        }
        0
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_setpayloadl_val(
        x: *mut [u8; 10],
        payload: *const [u8; 10],
    ) -> c_int {
        // SAFETY: forwarded to the shared helper.
        unsafe { purelibc_setpayloadl_bytes(x, payload, false) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_setpayloadsigl_val(
        x: *mut [u8; 10],
        payload: *const [u8; 10],
    ) -> c_int {
        // SAFETY: forwarded to the shared helper.
        unsafe { purelibc_setpayloadl_bytes(x, payload, true) }
    }

    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".text",
        ".globl setpayloadl",
        ".type setpayloadl,@function",
        "setpayloadl:",
        // `rdi` = `long double *x`; payload on the stack.
        "lea rsi, [rsp + 8]",
        "jmp {helper}",
        ".globl setpayloadsigl",
        ".type setpayloadsigl,@function",
        "setpayloadsigl:",
        "lea rsi, [rsp + 8]",
        "jmp {helper_sig}",
        helper = sym purelibc_setpayloadl_val,
        helper_sig = sym purelibc_setpayloadsigl_val,
    );

    /// x87 `fromfpl` / `fromfpxl` / `ufromfpl` / `ufromfpxl`.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fromfpl_bytes(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
        raise_inexact: bool,
        unsigned: bool,
        out: *mut [u8; 10],
    ) {
        with_math_errno(|| {
            // SAFETY: `x` is a live 10-byte image; `out` is writable.
            let xv = unsafe { read_x87(x) };
            let bits = x87_to_f128_bits(xv);
            let round = mathl::FromFpRound::from_c_int(round);
            let rb = if unsigned {
                mathl::ufromfp_bits(bits, round, width, raise_inexact)
            } else {
                mathl::fromfp_bits(bits, round, width, raise_inexact)
            };
            unsafe { write_x87(out, Fp128::from_binary128(rb).to_ldbl()) };
        });
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fromfpl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
        out: *mut [u8; 10],
    ) {
        // SAFETY: forwarded.
        unsafe { purelibc_fromfpl_bytes(x, round, width, false, false, out) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_fromfpxl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
        out: *mut [u8; 10],
    ) {
        // SAFETY: forwarded.
        unsafe { purelibc_fromfpl_bytes(x, round, width, true, false, out) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_ufromfpl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
        out: *mut [u8; 10],
    ) {
        // SAFETY: forwarded.
        unsafe { purelibc_fromfpl_bytes(x, round, width, false, true, out) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_ufromfpxl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
        out: *mut [u8; 10],
    ) {
        // SAFETY: forwarded.
        unsafe { purelibc_fromfpl_bytes(x, round, width, true, true, out) }
    }

    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".text",
        // `fromfpl(x, round, width)`: `x` on stack; `round` in edi, `width` in esi.
        ".globl fromfpl",
        ".type fromfpl,@function",
        "fromfpl:",
        "mov edx, esi",
        "mov esi, edi",
        "sub rsp, 24",
        "lea rdi, [rsp + 32]",
        "lea rcx, [rsp]",
        "call {fromfpl_h}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl fromfpxl",
        ".type fromfpxl,@function",
        "fromfpxl:",
        "mov edx, esi",
        "mov esi, edi",
        "sub rsp, 24",
        "lea rdi, [rsp + 32]",
        "lea rcx, [rsp]",
        "call {fromfpxl_h}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl ufromfpl",
        ".type ufromfpl,@function",
        "ufromfpl:",
        "mov edx, esi",
        "mov esi, edi",
        "sub rsp, 24",
        "lea rdi, [rsp + 32]",
        "lea rcx, [rsp]",
        "call {ufromfpl_h}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl ufromfpxl",
        ".type ufromfpxl,@function",
        "ufromfpxl:",
        "mov edx, esi",
        "mov esi, edi",
        "sub rsp, 24",
        "lea rdi, [rsp + 32]",
        "lea rcx, [rsp]",
        "call {ufromfpxl_h}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        fromfpl_h = sym purelibc_fromfpl_entry,
        fromfpxl_h = sym purelibc_fromfpxl_entry,
        ufromfpl_h = sym purelibc_ufromfpl_entry,
        ufromfpxl_h = sym purelibc_ufromfpxl_entry,
    );

    /// Pre-C23 `compat_fromfpl` → `intmax_t`.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compat_fromfpl_val(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
        raise_inexact: bool,
        unsigned: bool,
    ) -> i64 {
        with_math_errno(|| {
            // SAFETY: `x` is a live 10-byte image.
            let xv = unsafe { read_x87(x) };
            let bits = x87_to_f128_bits(xv);
            let round = mathl::FromFpRound::from_c_int(round);
            if unsigned {
                mathl::compat_ufromfp_bits(bits, round, width, raise_inexact) as i64
            } else {
                mathl::compat_fromfp_bits(bits, round, width, raise_inexact)
            }
        })
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compat_fromfpl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
    ) -> i64 {
        // SAFETY: forwarded.
        unsafe { purelibc_compat_fromfpl_val(x, round, width, false, false) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compat_fromfpxl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
    ) -> i64 {
        // SAFETY: forwarded.
        unsafe { purelibc_compat_fromfpl_val(x, round, width, true, false) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compat_ufromfpl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
    ) -> u64 {
        // SAFETY: forwarded.
        unsafe { purelibc_compat_fromfpl_val(x, round, width, false, true) as u64 }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compat_ufromfpxl_entry(
        x: *const [u8; 10],
        round: c_int,
        width: c_uint,
    ) -> u64 {
        // SAFETY: forwarded.
        unsafe { purelibc_compat_fromfpl_val(x, round, width, true, true) as u64 }
    }

    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".text",
        ".globl compat_fromfpl",
        ".type compat_fromfpl,@function",
        "compat_fromfpl:",
        "mov edx, esi",
        "mov esi, edi",
        "lea rdi, [rsp + 8]",
        "jmp {cf}",
        ".globl compat_fromfpxl",
        ".type compat_fromfpxl,@function",
        "compat_fromfpxl:",
        "mov edx, esi",
        "mov esi, edi",
        "lea rdi, [rsp + 8]",
        "jmp {cfx}",
        ".globl compat_ufromfpl",
        ".type compat_ufromfpl,@function",
        "compat_ufromfpl:",
        "mov edx, esi",
        "mov esi, edi",
        "lea rdi, [rsp + 8]",
        "jmp {cuf}",
        ".globl compat_ufromfpxl",
        ".type compat_ufromfpxl,@function",
        "compat_ufromfpxl:",
        "mov edx, esi",
        "mov esi, edi",
        "lea rdi, [rsp + 8]",
        "jmp {cufx}",
        cf = sym purelibc_compat_fromfpl_entry,
        cfx = sym purelibc_compat_fromfpxl_entry,
        cuf = sym purelibc_compat_ufromfpl_entry,
        cufx = sym purelibc_compat_ufromfpxl_entry,
    );

    /// By-value pre-GLIBC_2_31 `compat_totalorderl`.
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compat_totalorderl_val(
        x: *const [u8; 10],
        y: *const [u8; 10],
    ) -> c_int {
        // SAFETY: stack images from the asm trampoline.
        unsafe { purelibc_totalorderl_val(x, y) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compat_totalordermagl_val(
        x: *const [u8; 10],
        y: *const [u8; 10],
    ) -> c_int {
        // SAFETY: stack images from the asm trampoline.
        unsafe { purelibc_totalordermagl_val(x, y) }
    }

    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(
        ".text",
        ".globl compat_totalorderl",
        ".type compat_totalorderl,@function",
        "compat_totalorderl:",
        "lea rdi, [rsp + 8]",
        "lea rsi, [rsp + 24]",
        "jmp {helper}",
        ".globl compat_totalordermagl",
        ".type compat_totalordermagl,@function",
        "compat_totalordermagl:",
        "lea rdi, [rsp + 8]",
        "lea rsi, [rsp + 24]",
        "jmp {helper_mag}",
        helper = sym purelibc_compat_totalorderl_val,
        helper_mag = sym purelibc_compat_totalordermagl_val,
    );

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_compoundnl_bytes(
        x: *const [u8; 10],
        n: i64,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` / `out` are 10-byte x87 buffers. Signaling must be
        // sampled before `decode_x87` quiets the image: `compoundn(sNaN, 0)`
        // returns a quiet NaN (raises `FE_INVALID`), not `1`.
        unsafe {
            if x87_is_snan(x) {
                let _ = purelibc_core::math::fp_invalid_f64(1.0);
                let w = x87_words(x);
                out.write(x87_words_to_bytes(purelibc_core::classify::X87Words {
                    se: w.se,
                    // Quiet bit (Intel: high-order bit set for qNaN).
                    hx: w.hx | 0x4000_0000,
                    lx: w.lx,
                }));
                return;
            }
            load_x87(x, |v| {
                let y = mathl::Fp128::from_binary128(mathl::compoundn_bits_mode(
                    x87_to_f128_bits(v),
                    n,
                    arch_round_mode(),
                ))
                .to_ldbl_mode(arch_round_mode(), false);
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_remainderl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers.
        unsafe {
            load_x87_2(x, y, |xv, yv| {
                let (r, _) = mathl::remquo(Fp128::from_ldbl(xv), Fp128::from_ldbl(yv));
                // `out` is writable for 10 bytes.
                write_x87(out, r.to_ldbl());
            });
        }
    }

    /// Signaling-NaN test on a raw x87 image, before `read_x87` quiets it.
    ///
    /// # Safety
    ///
    /// `p` must point to 10 readable bytes.
    #[cfg(feature = "export-symbols")]
    unsafe fn x87_is_snan(p: *const [u8; 10]) -> bool {
        // SAFETY: caller guarantees a readable 10-byte x87 image.
        purelibc_core::classify::issignaling_x87(unsafe { x87_words(p) }) != 0
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nextafterl_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` and `y` point to 10-byte x87 buffers. Signaling is
        // sampled before `read_x87` quiets the image. Overflow stores `errno`
        // before the helper returns. `out` is writable.
        with_math_errno(|| {
            // SAFETY: `x` and `y` are live 10-byte x87 images for this entry.
            let x_snan = unsafe { x87_is_snan(x) };
            // SAFETY: as above for `y`.
            let y_snan = unsafe { x87_is_snan(y) };
            // SAFETY: `x` is still a live 10-byte x87 image.
            let xv = unsafe { read_x87(x) };
            // SAFETY: `y` is still a live 10-byte x87 image.
            let yv = unsafe { read_x87(y) };
            let v = mathl::ldbl_nextafter_signaled(xv, yv, x_snan, y_snan);
            // SAFETY: `out` is writable for 10 bytes.
            unsafe { write_x87(out, v) };
        });
    }

    /// x87 `nextUp` / `nextDown` without FE_UNDERFLOW / FE_OVERFLOW / errno
    /// (TS 18661-1 recommended ops; unlike `nextafter` toward ±∞).
    #[cfg(feature = "export-symbols")]
    fn x87_next_toward_inf(bytes: [u8; 10], toward_pos_inf: bool) -> [u8; 10] {
        let sig0 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let hi = u16::from_le_bytes([bytes[8], bytes[9]]);
        let sign = hi & 0x8000;
        let exp0 = hi & 0x7fff;
        // NaN / Inf: quiet sNaN with INVALID; otherwise return unchanged.
        if exp0 == 0x7fff {
            if sig0 != (1u64 << 63) {
                // NaN
                if (sig0 & (1u64 << 62)) == 0 && (sig0 & ((1u64 << 62) - 1)) != 0 {
                    let _ = purelibc_core::math::fp_invalid_f64(1.0);
                }
                let quiet = sig0 | (1u64 << 63) | (1u64 << 62);
                let mut out = [0u8; 10];
                out[..8].copy_from_slice(&quiet.to_le_bytes());
                out[8..10].copy_from_slice(&hi.to_le_bytes());
                return out;
            }
            // ±Inf: nextup(+Inf)=+Inf, nextdown(-Inf)=-Inf; else step to max finite.
            let is_pos = sign == 0;
            if toward_pos_inf == is_pos {
                return bytes;
            }
            let mut out = [0u8; 10];
            out[..8].copy_from_slice(&u64::MAX.to_le_bytes());
            out[8..10].copy_from_slice(&(sign | 0x7ffe).to_le_bytes());
            return out;
        }
        if exp0 == 0 && sig0 == 0 {
            // ±0 → min_subnormal toward the chosen infinity.
            let mut out = [0u8; 10];
            out[0] = 1;
            let s: u16 = if toward_pos_inf { 0 } else { 0x8000 };
            out[8..10].copy_from_slice(&s.to_le_bytes());
            return out;
        }
        let away = (sign != 0 && !toward_pos_inf) || (sign == 0 && toward_pos_inf);
        let mut sig = sig0;
        let mut exp = exp0;
        if away {
            if sig == u64::MAX {
                exp = exp.wrapping_add(1);
                sig = 1u64 << 63;
            } else {
                sig = sig.wrapping_add(1);
                if exp == 0 && (sig & (1u64 << 63)) != 0 {
                    exp = 1;
                }
            }
        } else if exp == 0 {
            sig = sig.wrapping_sub(1);
        } else if sig == (1u64 << 63) {
            if exp == 1 {
                exp = 0;
                sig = (1u64 << 63) - 1;
            } else {
                exp = exp.wrapping_sub(1);
                sig = u64::MAX;
            }
        } else {
            sig = sig.wrapping_sub(1);
        }
        if exp >= 0x7fff {
            // Overflow to ±Inf — still no FE_OVERFLOW for nextup/nextdown.
            let mut out = [0u8; 10];
            out[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
            out[8..10].copy_from_slice(&(sign | 0x7fff).to_le_bytes());
            return out;
        }
        let mut out = [0u8; 10];
        out[..8].copy_from_slice(&sig.to_le_bytes());
        out[8..10].copy_from_slice(&(sign | exp).to_le_bytes());
        out
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nextupl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        with_math_errno(|| {
            // SAFETY: `x` is a live 10-byte x87 image; `out` is writable.
            let bytes = unsafe { *x };
            unsafe { *out = x87_next_toward_inf(bytes, true) };
        });
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nextdownl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        with_math_errno(|| {
            // SAFETY: `x` is a live 10-byte x87 image; `out` is writable.
            let bytes = unsafe { *x };
            unsafe { *out = x87_next_toward_inf(bytes, false) };
        });
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_pownl_bytes(x: *const [u8; 10], n: i64, out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 buffers.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::pown(Fp128::from_ldbl(v), n).to_ldbl_mode(arch_round_mode(), false);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_rootnl_bytes(x: *const [u8; 10], n: i64, out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 buffers.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::rootn(Fp128::from_ldbl(v), n).to_ldbl_mode(arch_round_mode(), false);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_jnl_bytes(x: *const [u8; 10], n: c_int, out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 buffers.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::jn(n, Fp128::from_ldbl(v)).to_ldbl_mode(arch_round_mode(), false);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_ynl_bytes(x: *const [u8; 10], n: c_int, out: *mut [u8; 10]) {
        // SAFETY: `x` and `out` point to 10-byte x87 buffers.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::yn(n, Fp128::from_ldbl(v)).to_ldbl_mode(arch_round_mode(), false);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nexttoward_val(y: *const [u8; 10], x: c_double) -> c_double {
        // SAFETY: `y` points to 10 readable x87 bytes.
        unsafe { load_x87(y, |y| mathl::f64_nexttoward(x, y)) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_nexttowardf_val(y: *const [u8; 10], x: c_float) -> c_float {
        // SAFETY: `y` points to 10 readable x87 bytes.
        unsafe { load_x87(y, |y| mathl::f32_nexttoward(x, y)) }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_scalbnl_bytes(
        x: *const [u8; 10],
        n: c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable and `out` is writable.
        unsafe {
            load_x87(x, |v| {
                let y = mathl::scalbn(Fp128::from_ldbl(v), n)
                    .to_ldbl_mode(arch_round_mode(), false);
                // `out` is writable for 10 bytes.
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_scalblnl_bytes(
        x: *const [u8; 10],
        n: c_long,
        out: *mut [u8; 10],
    ) {
        let clamped = n.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        // SAFETY: `x` is readable and `out` is writable.
        unsafe {
            purelibc_scalbnl_bytes(x, clamped, out);
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_significandl_bytes(x: *const [u8; 10], out: *mut [u8; 10]) {
        // SAFETY: `x` is readable and `out` is writable.
        unsafe {
            load_x87(x, |v| {
                if v.is_nan {
                    write_x87(out, v);
                    return;
                }
                if v.is_zero || v.is_inf {
                    write_x87(out, v);
                    return;
                }
                let e = mathl::ldbl_ilogb(v);
                let y = mathl::scalbn(Fp128::from_ldbl(v), -e)
                    .to_ldbl_mode(arch_round_mode(), false);
                write_x87(out, y);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_scalbl_bytes(
        x: *const [u8; 10],
        n: *const [u8; 10],
        out: *mut [u8; 10],
    ) {
        with_math_errno(|| {
            // SAFETY: `x`/`n` readable, `out` writable for this entry.
            let xb = unsafe { *x };
            let nb = unsafe { *n };
            let x_hi = u16::from_le_bytes([xb[8], xb[9]]) & 0x7fff;
            let n_hi = u16::from_le_bytes([nb[8], nb[9]]) & 0x7fff;
            let x_sig = u64::from_le_bytes([
                xb[0], xb[1], xb[2], xb[3], xb[4], xb[5], xb[6], xb[7],
            ]);
            let n_sig = u64::from_le_bytes([
                nb[0], nb[1], nb[2], nb[3], nb[4], nb[5], nb[6], nb[7],
            ]);
            let x_nan = x_hi == 0x7fff && x_sig != (1u64 << 63);
            let n_nan = n_hi == 0x7fff && n_sig != (1u64 << 63);
            let x_snan = x_nan && (x_sig & (1u64 << 62)) == 0;
            let n_snan = n_nan && (n_sig & (1u64 << 62)) == 0;
            if x_nan || n_nan {
                if x_snan || n_snan {
                    let _ = purelibc_core::math::fp_invalid_f64(1.0);
                }
                // Prefer `x`'s NaN image when present; quiet any sNaN payload.
                let (mut outb, sig) = if x_nan {
                    (xb, x_sig)
                } else {
                    (nb, n_sig)
                };
                if (sig & (1u64 << 62)) == 0 {
                    let quiet = sig | (1u64 << 63) | (1u64 << 62);
                    outb[..8].copy_from_slice(&quiet.to_le_bytes());
                }
                // SAFETY: `out` is writable.
                unsafe { *out = outb };
                return;
            }
            // SAFETY: non-NaN images; decode without a nested errno lock.
            let xv = unsafe { read_x87(x) };
            let nv = unsafe { read_x87(n) };
            let mode = arch_round_mode();
            let xf = Fp128::from_ldbl(xv);
            let nf = Fp128::from_ldbl(nv);
            if nf.kind == mathl::Kind::Inf {
                let r = if !nf.neg {
                    if xf.kind == mathl::Kind::Zero {
                        mathl::domain_error()
                    } else {
                        Fp128::inf(xf.neg)
                    }
                } else if xf.kind == mathl::Kind::Inf {
                    mathl::domain_error()
                } else {
                    Fp128::zero(xf.neg)
                };
                // SAFETY: `out` is writable.
                unsafe { write_x87(out, r.to_ldbl_mode(mode, false)) };
                return;
            }
            // Huge finite |n|: OF/UF without FE_INVALID (glibc `scalb`).
            if nf.kind == mathl::Kind::Normal && nf.exp >= 16 {
                let r = if !nf.neg {
                    if xf.kind == mathl::Kind::Zero || xf.kind == mathl::Kind::Inf {
                        xf
                    } else {
                        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                        let _ = purelibc_core::math::fp_overflow_f64(xf.neg);
                        let to_inf = match mode {
                            RoundMode::ToNearest => true,
                            RoundMode::Upward => !xf.neg,
                            RoundMode::Downward => xf.neg,
                            RoundMode::TowardZero => false,
                        };
                        if to_inf {
                            Fp128::inf(xf.neg)
                        } else {
                            Fp128::from_ldbl(LongDouble {
                                neg: xf.neg,
                                is_zero: false,
                                is_inf: false,
                                is_nan: false,
                                sig: u128::MAX,
                                exp2: 16383 - 63,
                            })
                        }
                    }
                } else if xf.kind == mathl::Kind::Zero || xf.kind == mathl::Kind::Inf {
                    xf
                } else {
                    purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    let _ = purelibc_core::math::fp_underflow_f64(xf.neg);
                    let to_zero = match mode {
                        RoundMode::ToNearest => true,
                        RoundMode::Upward => xf.neg,
                        RoundMode::Downward => !xf.neg,
                        RoundMode::TowardZero => true,
                    };
                    if to_zero {
                        Fp128::zero(xf.neg)
                    } else {
                        Fp128::from_parts(xf.neg, 1 - 16383 - 63, 1u128 << 126)
                    }
                };
                // SAFETY: `out` is writable.
                unsafe { write_x87(out, r.to_ldbl_mode(mode, false)) };
                return;
            }
            let ni = mathl::trunc(nf);
            if mathl::cmp(ni, nf) != Some(core::cmp::Ordering::Equal) {
                let _ = mathl::domain_error();
                // SAFETY: `out` is writable.
                unsafe { write_x87(out, Fp128::nan(false).to_ldbl_mode(mode, false)) };
                return;
            }
            let n_i32 = ni.to_f64() as i32;
            // SAFETY: `out` is writable.
            unsafe {
                write_x87(out, mathl::scalbn(xf, n_i32).to_ldbl_mode(mode, false));
            }
        });
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_frexpl_bytes(
        x: *const [u8; 10],
        exp: *mut c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable, `exp` is null or writable.
        unsafe {
            load_x87(x, |v| {
                let (m, e) = mathl::ldbl_frexp(v);
                if !exp.is_null() {
                    // `exp` is non-null and writable.
                    *exp = e;
                }
                // `out` is writable for 10 bytes.
                write_x87(out, m);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_modfl_bytes(
        x: *const [u8; 10],
        iptr: *mut [u8; 10],
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable.
        unsafe {
            load_x87(x, |v| {
                let (frac, int_part) = mathl::ldbl_modf(v);
                if !iptr.is_null() {
                    // `iptr` is non-null and writable for 10 bytes.
                    write_x87(iptr, int_part);
                }
                // `out` is writable for 10 bytes.
                write_x87(out, frac);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_lgammal_r_bytes(
        x: *const [u8; 10],
        signp: *mut c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable.
        unsafe {
            load_x87(x, |v| {
                let (y, s) = mathl::lgamma_r(Fp128::from_ldbl(v));
                if !signp.is_null() {
                    // `signp` is non-null and writable.
                    *signp = s;
                }
                // Directed overflow must saturate to ±max (not always Inf).
                write_x87(out, y.to_ldbl_mode(arch_round_mode(), false));
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_remquol_bytes(
        x: *const [u8; 10],
        y: *const [u8; 10],
        quo: *mut c_int,
        out: *mut [u8; 10],
    ) {
        // SAFETY: `x`, `y`, `out` point to 10-byte x87 buffers; `quo` is null or writable.
        unsafe {
            load_x87_2(x, y, |xv, yv| {
                let (r, q) = mathl::remquo(Fp128::from_ldbl(xv), Fp128::from_ldbl(yv));
                if !quo.is_null() {
                    // `quo` is non-null and writable for this entry.
                    *quo = q;
                }
                // `out` is writable for 10 bytes.
                write_x87(out, r.to_ldbl());
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_sincosl_bytes(
        x: *const [u8; 10],
        sinp: *mut [u8; 10],
        cosp: *mut [u8; 10],
    ) {
        // SAFETY: `x` is readable. `sinp` and `cosp` are null or writable.
        unsafe {
            load_x87(x, |v| {
                let mode = arch_round_mode();
                let (s, c) = mathl::sincos(Fp128::from_ldbl(v));
                if !sinp.is_null() {
                    // `sinp` is non-null and writable for 10 bytes.
                    write_x87(sinp, s.to_ldbl_mode(mode, false));
                }
                if !cosp.is_null() {
                    // `cosp` is non-null and writable for 10 bytes.
                    write_x87(cosp, c.to_ldbl_mode(mode, false));
                }
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cabsl_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // SAFETY: `z` is valid `X87ComplexSlot` and `out` is writable.
        unsafe {
            load_c128_slot(z, |re, im| {
                let v = c128_abs(C128::new(Fp128::from_ldbl(re), Fp128::from_ldbl(im))).to_ldbl();
                // `out` is writable for 10 bytes.
                write_x87(out, v);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cargl_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // SAFETY: `z` is valid `X87ComplexSlot` and `out` is writable.
        unsafe {
            load_c128_slot(z, |re, im| {
                let v = c128_arg(C128::new(Fp128::from_ldbl(re), Fp128::from_ldbl(im))).to_ldbl();
                // `out` is writable for 10 bytes.
                write_x87(out, v);
            });
        }
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_creall_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // Bit-level extract: preserve sNaN payload (decode/re-encode would quiet).
        // SAFETY: `z` / `out` are live slots from the asm stub.
        unsafe { *out = (*z).re };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cimagl_bytes(z: *const X87ComplexSlot, out: *mut [u8; 10]) {
        // Bit-level extract: preserve sNaN payload (decode/re-encode would quiet).
        // SAFETY: `z` / `out` are live slots from the asm stub.
        unsafe { *out = (*z).im };
    }

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_cpowl_bytes(
        x: *const X87ComplexSlot,
        y: *const X87ComplexSlot,
        out: *mut X87ComplexSlot,
    ) {
        // SAFETY: `x`, `y` are readable slots, `out` is writable slot.
        unsafe {
            load_c128_slot_2(x, y, |xr, xi, yr, yi| {
                let res = c128_pow(
                    C128::new(Fp128::from_ldbl(xr), Fp128::from_ldbl(xi)),
                    C128::new(Fp128::from_ldbl(yr), Fp128::from_ldbl(yi)),
                );
                let mode = arch_round_mode();
                // `out` is a writable `X87ComplexSlot`.
                write_c128_slot(
                    out,
                    res.re.to_ldbl_mode(mode, false),
                    res.im.to_ldbl_mode(mode, false),
                );
            });
        }
    }

    macro_rules! x86_ldbl_unary_rust {
        ($($c_name:ident => $helper_name:ident => $math_fn:path),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                unsafe extern "C" fn $helper_name(x: *const [u8; 10], out: *mut [u8; 10]) {
                    // SAFETY: `x` and `out` point to 10-byte x87 buffers.
                    unsafe {
                        load_x87(x, |v| {
                            let y = ldbl_unary(v, $math_fn);
                            // `out` is writable for 10 bytes.
                            write_x87(out, y);
                        });
                    }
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
                    unsafe {
                        load_x87_2(x, y, |xv, yv| {
                            let v = ldbl_binary(xv, yv, $math_fn);
                            // `out` is writable for 10 bytes.
                            write_x87(out, v);
                        });
                    }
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
                    ".size ", stringify!($c_name), ", .-", stringify!($c_name), "\n",
                ),
                    helper = sym $helper_name,
                );
            )*
        };
    }

    /// `long double` plus a C `long long` (`pownl`, `rootnl`). The integer arrives in `rdi`.
    macro_rules! x86_ldbl_ld_int {
        ($($c_name:ident => $helper_name:ident),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                global_asm!(
                    concat!(
                        ".text\n",
                        ".globl ", stringify!($c_name), "\n",
                        ".type ", stringify!($c_name), ",@function\n",
                        stringify!($c_name), ":\n",
                        "mov rsi, rdi\n",
                        "sub rsp, 24\n",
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
        ($lock:tt; $($c_name:ident => $helper_name:ident => $math_fn:path),* $(,)?) => {
            $(
                #[cfg(feature = "export-symbols")]
                unsafe extern "C" fn $helper_name(
                    z: *const X87ComplexSlot,
                    out: *mut X87ComplexSlot,
                ) {
                    let compute = || {
                        // Locked math entries (`true`) must signal sNaN like
                        // aarch64 `decode_c128`; `conjl` / `cprojl` (`false`)
                        // keep the quiet-only read.
                        let (re, im) = if $lock {
                            // SAFETY: `z` is a live complex slot for this math entry.
                            unsafe { decode_c128_slot(z) }
                        } else {
                            // SAFETY: `z` is a live complex slot; quiet-only for conj/cproj.
                            unsafe { read_c128_slot(z) }
                        };
                        let (re, im) = ldbl_complex_unary((re, im), $math_fn);
                        // SAFETY: `out` is a writable complex slot for this entry.
                        unsafe { write_c128_slot(out, re, im) };
                    };
                    // `true` holds the math-errno lock across the whole helper.
                    // `conjl` / `cprojl` pass `false`: they do not store `errno`.
                    if $lock {
                        with_math_errno(compute);
                    } else {
                        compute();
                    }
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
        roundevenl => purelibc_roundevenl_bytes => mathl::round_even,
        f64xsqrt => purelibc_f64xsqrt_bytes => mathl::sqrt,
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
        j0l => purelibc_j0l_bytes => mathl::j0,
        j1l => purelibc_j1l_bytes => mathl::j1,
        y0l => purelibc_y0l_bytes => mathl::y0,
        y1l => purelibc_y1l_bytes => mathl::y1,
        sinpil => purelibc_sinpil_bytes => mathl::sinpi,
        cospil => purelibc_cospil_bytes => mathl::cospi,
        tanpil => purelibc_tanpil_bytes => mathl::tanpi,
        asinpil => purelibc_asinpil_bytes => mathl::asinpi,
        acospil => purelibc_acospil_bytes => mathl::acospi,
        atanpil => purelibc_atanpil_bytes => mathl::atanpi,
        rsqrtl => purelibc_rsqrtl_bytes => mathl::rsqrt,
        exp2m1l => purelibc_exp2m1l_bytes => mathl::exp2m1,
        exp10m1l => purelibc_exp10m1l_bytes => mathl::exp10m1,
        logp1l => purelibc_logp1l_bytes => mathl::log1p,
        log2p1l => purelibc_log2p1l_bytes => mathl::log2p1,
        log10p1l => purelibc_log10p1l_bytes => mathl::log10p1,
    );

    x86_ldbl_unary_custom!(
        sqrtl => purelibc_sqrtl_bytes,
        rintl => purelibc_rintl_bytes,
        nearbyintl => purelibc_nearbyintl_bytes,
        logbl => purelibc_logbl_bytes,
        lgammal => purelibc_lgammal_bytes,
        nextupl => purelibc_nextupl_bytes,
        nextdownl => purelibc_nextdownl_bytes,
        cabsl => purelibc_cabsl_bytes,
        cargl => purelibc_cargl_bytes,
        creall => purelibc_creall_bytes,
        cimagl => purelibc_cimagl_bytes,
        significandl => purelibc_significandl_bytes,
    );

    x86_ldbl_binary_rust!(
        fmodl => purelibc_fmodl_bytes => mathl::fmod,
        atan2l => purelibc_atan2l_bytes => mathl::atan2,
        powl => purelibc_powl_bytes => mathl::pow,
        hypotl => purelibc_hypotl_bytes => mathl::hypot,
        atan2pil => purelibc_atan2pil_bytes => mathl::atan2pi,
        powrl => purelibc_powrl_bytes => mathl::powr,
        f64xadd => purelibc_f64xadd_bytes => mathl::add,
        f64xsub => purelibc_f64xsub_bytes => mathl::sub,
        f64xmul => purelibc_f64xmul_bytes => mathl::mul,
        f64xdiv => purelibc_f64xdiv_bytes => mathl::div,
    );

    x86_ldbl_binary_custom!(
        scalbl => purelibc_scalbl_bytes,
        fdiml => purelibc_fdiml_bytes,
        fmaxl => purelibc_fmaxl_bytes,
        fminl => purelibc_fminl_bytes,
        fmaxmagl => purelibc_fmaxmagl_bytes,
        fminmagl => purelibc_fminmagl_bytes,
        fmaximuml => purelibc_fmaximuml_bytes,
        fminimuml => purelibc_fminimuml_bytes,
        fmaximum_numl => purelibc_fmaximum_numl_bytes,
        fminimum_numl => purelibc_fminimum_numl_bytes,
        fmaximum_magl => purelibc_fmaximum_magl_bytes,
        fminimum_magl => purelibc_fminimum_magl_bytes,
        fmaximum_mag_numl => purelibc_fmaximum_mag_numl_bytes,
        fminimum_mag_numl => purelibc_fminimum_mag_numl_bytes,
        remainderl => purelibc_remainderl_bytes,
        nextafterl => purelibc_nextafterl_bytes,
        nexttowardl => purelibc_nextafterl_bytes,
    );

    // Legacy BSD name for `remainderl` (must not alias the binary64 `drem`).
    #[cfg(feature = "export-symbols")]
    core::arch::global_asm!(".globl dreml", ".set dreml, remainderl");

    /// IEC 60559 narrowing from 80-bit `long double` to `double` / `float`.
    #[cfg(feature = "export-symbols")]
    mod narrow_ld {
        use core::ffi::{c_double, c_float};

        use purelibc_core::math::{
            RoundMode, fp128_narrow_f32_mode, fp128_narrow_f64_mode,
        };
        use purelibc_core::mathl::{self, Fp128, Kind};

        use super::{arch_round_mode, decode_x87, with_math_errno};

        fn raise_if_invalid_nan(a: Fp128, b: Fp128, r: Fp128) {
            if r.kind != Kind::Nan {
                return;
            }
            if a.kind == Kind::Nan || b.kind == Kind::Nan {
                return;
            }
            purelibc_core::errno::set_errno(purelibc_core::errno::EDOM);
            let _ = purelibc_core::math::fp_invalid_f64(1.0);
        }

        fn narrow_addsub_f64(a: Fp128, b: Fp128, is_sub: bool) -> c_double {
            let (ea, eb) = if is_sub { (a, b.neg()) } else { (a, b) };
            if ea.kind == Kind::Zero && eb.kind == Kind::Zero {
                let rm = arch_round_mode();
                let neg = if ea.neg == eb.neg {
                    ea.neg
                } else {
                    matches!(rm, RoundMode::Downward)
                };
                return if neg { -0.0 } else { 0.0 };
            }
            let r = mathl::add(ea, eb);
            raise_if_invalid_nan(ea, eb, r);
            if r.kind == Kind::Zero && ea.neg != eb.neg {
                return if matches!(arch_round_mode(), RoundMode::Downward) {
                    -0.0
                } else {
                    0.0
                };
            }
            let sticky = ea.kind == Kind::Normal
                && eb.kind == Kind::Normal
                && (ea.exp - eb.exp).unsigned_abs() > 132;
            let opposite = sticky && ea.neg != eb.neg;
            if opposite {
                let rm = arch_round_mode();
                let toward_zero = matches!(rm, RoundMode::TowardZero)
                    || (matches!(rm, RoundMode::Downward) && !r.neg)
                    || (matches!(rm, RoundMode::Upward) && r.neg);
                let out = if toward_zero {
                    let truncated = fp128_narrow_f64_mode(r, false, rm);
                    let back = Fp128::from_f64(truncated);
                    let exact_f64 = r.kind == Kind::Normal
                        && back.kind == Kind::Normal
                        && back.neg == r.neg
                        && back.exp == r.exp
                        && back.mant == r.mant;
                    if exact_f64 {
                        purelibc_core::math::nextafter(truncated, 0.0)
                    } else {
                        truncated
                    }
                } else {
                    fp128_narrow_f64_mode(r, false, rm)
                };
                // After-rounding: UF for subnormal/zero. Before-rounding
                // (AArch64): also UF when opposite sticky kept min_normal.
                if out == 0.0 || out.is_subnormal() {
                    let _ = purelibc_core::math::fp_underflow_f64(out.is_sign_negative());
                    if out == 0.0 {
                        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    }
                } else if !cfg!(target_arch = "x86_64") && out.abs() == f64::MIN_POSITIVE {
                    purelibc_core::math::raise_underflow_inexact_f64_no_errno(
                        out.is_sign_negative(),
                    );
                }
                return out;
            }
            fp128_narrow_f64_mode(r, sticky && ea.neg == eb.neg, arch_round_mode())
        }

        fn narrow_addsub_f32(a: Fp128, b: Fp128, is_sub: bool) -> c_float {
            let (ea, eb) = if is_sub { (a, b.neg()) } else { (a, b) };
            if ea.kind == Kind::Zero && eb.kind == Kind::Zero {
                let rm = arch_round_mode();
                let neg = if ea.neg == eb.neg {
                    ea.neg
                } else {
                    matches!(rm, RoundMode::Downward)
                };
                return if neg { -0.0 } else { 0.0 };
            }
            let r = mathl::add(ea, eb);
            raise_if_invalid_nan(ea, eb, r);
            if r.kind == Kind::Zero && ea.neg != eb.neg {
                return if matches!(arch_round_mode(), RoundMode::Downward) {
                    -0.0
                } else {
                    0.0
                };
            }
            let sticky = ea.kind == Kind::Normal
                && eb.kind == Kind::Normal
                && (ea.exp - eb.exp).unsigned_abs() > 132;
            let opposite = sticky && ea.neg != eb.neg;
            if opposite {
                let rm = arch_round_mode();
                let toward_zero = matches!(rm, RoundMode::TowardZero)
                    || (matches!(rm, RoundMode::Downward) && !r.neg)
                    || (matches!(rm, RoundMode::Upward) && r.neg);
                let out = if toward_zero {
                    let truncated = fp128_narrow_f32_mode(r, false, rm);
                    let back = Fp128::from_f32(truncated);
                    let exact_f32 = r.kind == Kind::Normal
                        && back.kind == Kind::Normal
                        && back.neg == r.neg
                        && back.exp == r.exp
                        && back.mant == r.mant;
                    if exact_f32 {
                        purelibc_core::math::nextafterf(truncated, 0.0)
                    } else {
                        truncated
                    }
                } else {
                    fp128_narrow_f32_mode(r, false, rm)
                };
                if out == 0.0 || out.is_subnormal() {
                    let _ = purelibc_core::math::fp_underflow_f32(out.is_sign_negative());
                    if out == 0.0 {
                        purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    }
                } else if !cfg!(target_arch = "x86_64") && out.abs() == f32::MIN_POSITIVE {
                    purelibc_core::math::raise_underflow_inexact_f32_no_errno(
                        out.is_sign_negative(),
                    );
                }
                return out;
            }
            fp128_narrow_f32_mode(r, sticky && ea.neg == eb.neg, arch_round_mode())
        }

        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn narrow2_f64(
            x: *const [u8; 10],
            y: *const [u8; 10],
            op: fn(Fp128, Fp128) -> Fp128,
        ) -> c_double {
            with_math_errno(|| {
                // SAFETY: asm stubs pass live x87 argument slots.
                let a = Fp128::from_ldbl(unsafe { decode_x87(x) });
                // SAFETY: asm stubs pass live x87 argument slots.
                let b = Fp128::from_ldbl(unsafe { decode_x87(y) });
                let is_sub = core::ptr::fn_addr_eq(op, mathl::sub as fn(_, _) -> _);
                let is_add = core::ptr::fn_addr_eq(op, mathl::add as fn(_, _) -> _);
                if is_add || is_sub {
                    return narrow_addsub_f64(a, b, is_sub);
                }
                let is_div = core::ptr::fn_addr_eq(op, mathl::div as fn(_, _) -> _);
                let is_mul = core::ptr::fn_addr_eq(op, mathl::mul as fn(_, _) -> _);
                if is_div && b.kind == Kind::Zero && a.kind == Kind::Normal {
                    purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    let neg = a.neg ^ b.neg;
                    let _ = purelibc_core::math::fp_divbyzero_f64(neg);
                    return if neg {
                        f64::NEG_INFINITY
                    } else {
                        f64::INFINITY
                    };
                }
                let r = if is_mul {
                    mathl::mul_mode(a, b, arch_round_mode())
                } else {
                    op(a, b)
                };
                raise_if_invalid_nan(a, b, r);
                fp128_narrow_f64_mode(r, false, arch_round_mode())
            })
        }

        #[allow(improper_ctypes_definitions)]
        unsafe extern "C" fn narrow2_f32(
            x: *const [u8; 10],
            y: *const [u8; 10],
            op: fn(Fp128, Fp128) -> Fp128,
        ) -> c_float {
            with_math_errno(|| {
                // SAFETY: asm stubs pass live x87 argument slots.
                let a = Fp128::from_ldbl(unsafe { decode_x87(x) });
                // SAFETY: asm stubs pass live x87 argument slots.
                let b = Fp128::from_ldbl(unsafe { decode_x87(y) });
                let is_sub = core::ptr::fn_addr_eq(op, mathl::sub as fn(_, _) -> _);
                let is_add = core::ptr::fn_addr_eq(op, mathl::add as fn(_, _) -> _);
                if is_add || is_sub {
                    return narrow_addsub_f32(a, b, is_sub);
                }
                let is_div = core::ptr::fn_addr_eq(op, mathl::div as fn(_, _) -> _);
                let is_mul = core::ptr::fn_addr_eq(op, mathl::mul as fn(_, _) -> _);
                if is_div && b.kind == Kind::Zero && a.kind == Kind::Normal {
                    purelibc_core::errno::set_errno(purelibc_core::errno::ERANGE);
                    let neg = a.neg ^ b.neg;
                    let _ = purelibc_core::math::fp_divbyzero_f32(neg);
                    return if neg {
                        f32::NEG_INFINITY
                    } else {
                        f32::INFINITY
                    };
                }
                let r = if is_mul {
                    mathl::mul_mode(a, b, arch_round_mode())
                } else {
                    op(a, b)
                };
                raise_if_invalid_nan(a, b, r);
                fp128_narrow_f32_mode(r, false, arch_round_mode())
            })
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_daddl(
            x: *const [u8; 10],
            y: *const [u8; 10],
        ) -> c_double {
            // SAFETY: forwarded from the `daddl` stub.
            unsafe { narrow2_f64(x, y, mathl::add) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_dsubl(
            x: *const [u8; 10],
            y: *const [u8; 10],
        ) -> c_double {
            // SAFETY: forwarded from the `dsubl` stub.
            unsafe { narrow2_f64(x, y, mathl::sub) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_dmull(
            x: *const [u8; 10],
            y: *const [u8; 10],
        ) -> c_double {
            // SAFETY: forwarded from the `dmull` stub.
            unsafe { narrow2_f64(x, y, mathl::mul) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_ddivl(
            x: *const [u8; 10],
            y: *const [u8; 10],
        ) -> c_double {
            // SAFETY: forwarded from the `ddivl` stub.
            unsafe { narrow2_f64(x, y, mathl::div) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_dsqrtl(x: *const [u8; 10]) -> c_double {
            with_math_errno(|| {
                // SAFETY: asm stubs pass live x87 argument slots.
                let a = Fp128::from_ldbl(unsafe { decode_x87(x) });
                fp128_narrow_f64_mode(mathl::sqrt(a), false, arch_round_mode())
            })
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_dfmal(
            x: *const [u8; 10],
            y: *const [u8; 10],
            z: *const [u8; 10],
        ) -> c_double {
            with_math_errno(|| {
                // SAFETY: asm stubs pass live x87 argument slots.
                let a = Fp128::from_ldbl(unsafe { decode_x87(x) });
                // SAFETY: asm stubs pass live x87 argument slots.
                let b = Fp128::from_ldbl(unsafe { decode_x87(y) });
                // SAFETY: asm stubs pass live x87 argument slots.
                let c = Fp128::from_ldbl(unsafe { decode_x87(z) });
                mathl::fma_narrow_f64(a, b, c, arch_round_mode())
            })
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_faddl(x: *const [u8; 10], y: *const [u8; 10]) -> c_float {
            // SAFETY: forwarded from the `faddl` stub.
            unsafe { narrow2_f32(x, y, mathl::add) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_fsubl(x: *const [u8; 10], y: *const [u8; 10]) -> c_float {
            // SAFETY: forwarded from the `fsubl` stub.
            unsafe { narrow2_f32(x, y, mathl::sub) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_fmull(x: *const [u8; 10], y: *const [u8; 10]) -> c_float {
            // SAFETY: forwarded from the `fmull` stub.
            unsafe { narrow2_f32(x, y, mathl::mul) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_fdivl(x: *const [u8; 10], y: *const [u8; 10]) -> c_float {
            // SAFETY: forwarded from the `fdivl` stub.
            unsafe { narrow2_f32(x, y, mathl::div) }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_fsqrtl(x: *const [u8; 10]) -> c_float {
            with_math_errno(|| {
                // SAFETY: asm stubs pass live x87 argument slots.
                let a = Fp128::from_ldbl(unsafe { decode_x87(x) });
                fp128_narrow_f32_mode(mathl::sqrt(a), false, arch_round_mode())
            })
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn purelibc_ffmal(
            x: *const [u8; 10],
            y: *const [u8; 10],
            z: *const [u8; 10],
        ) -> c_float {
            with_math_errno(|| {
                // SAFETY: asm stubs pass live x87 argument slots.
                let a = Fp128::from_ldbl(unsafe { decode_x87(x) });
                // SAFETY: asm stubs pass live x87 argument slots.
                let b = Fp128::from_ldbl(unsafe { decode_x87(y) });
                // SAFETY: asm stubs pass live x87 argument slots.
                let c = Fp128::from_ldbl(unsafe { decode_x87(z) });
                mathl::fma_narrow_f32(a, b, c, arch_round_mode())
            })
        }

        // SysV: `long double` args are 16-byte stack slots; result in `xmm0`/`xmm0`.
        core::arch::global_asm!(
            ".text",
            ".globl daddl",
            ".type daddl,@function",
            "daddl:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {daddl}",
            ".globl dsubl",
            ".type dsubl,@function",
            "dsubl:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {dsubl}",
            ".globl dmull",
            ".type dmull,@function",
            "dmull:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {dmull}",
            ".globl ddivl",
            ".type ddivl,@function",
            "ddivl:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {ddivl}",
            ".globl dsqrtl",
            ".type dsqrtl,@function",
            "dsqrtl:",
            "lea rdi, [rsp + 8]",
            "jmp {dsqrtl}",
            ".globl dfmal",
            ".type dfmal,@function",
            "dfmal:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "lea rdx, [rsp + 40]",
            "jmp {dfmal}",
            ".globl faddl",
            ".type faddl,@function",
            "faddl:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {faddl}",
            ".globl fsubl",
            ".type fsubl,@function",
            "fsubl:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {fsubl}",
            ".globl fmull",
            ".type fmull,@function",
            "fmull:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {fmull}",
            ".globl fdivl",
            ".type fdivl,@function",
            "fdivl:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "jmp {fdivl}",
            ".globl fsqrtl",
            ".type fsqrtl,@function",
            "fsqrtl:",
            "lea rdi, [rsp + 8]",
            "jmp {fsqrtl}",
            ".globl ffmal",
            ".type ffmal,@function",
            "ffmal:",
            "lea rdi, [rsp + 8]",
            "lea rsi, [rsp + 24]",
            "lea rdx, [rsp + 40]",
            "jmp {ffmal}",
            daddl = sym purelibc_daddl,
            dsubl = sym purelibc_dsubl,
            dmull = sym purelibc_dmull,
            ddivl = sym purelibc_ddivl,
            dsqrtl = sym purelibc_dsqrtl,
            dfmal = sym purelibc_dfmal,
            faddl = sym purelibc_faddl,
            fsubl = sym purelibc_fsubl,
            fmull = sym purelibc_fmull,
            fdivl = sym purelibc_fdivl,
            fsqrtl = sym purelibc_fsqrtl,
            ffmal = sym purelibc_ffmal,
        );

        // `_Float64x` ≡ 80-bit `long double` on x86_64: narrowing from f64x
        // reuses the `*l` IEC 60559 helpers.
        #[cfg(feature = "export-symbols")]
        core::arch::global_asm!(
            ".globl f64addf64x",
            ".set f64addf64x, daddl",
            ".globl f64subf64x",
            ".set f64subf64x, dsubl",
            ".globl f64mulf64x",
            ".set f64mulf64x, dmull",
            ".globl f64divf64x",
            ".set f64divf64x, ddivl",
            ".globl f64fmaf64x",
            ".set f64fmaf64x, dfmal",
            ".globl f64sqrtf64x",
            ".set f64sqrtf64x, dsqrtl",
            ".globl f32addf64x",
            ".set f32addf64x, faddl",
            ".globl f32subf64x",
            ".set f32subf64x, fsubl",
            ".globl f32mulf64x",
            ".set f32mulf64x, fmull",
            ".globl f32divf64x",
            ".set f32divf64x, fdivl",
            ".globl f32fmaf64x",
            ".set f32fmaf64x, ffmal",
            ".globl f32sqrtf64x",
            ".set f32sqrtf64x, fsqrtl",
            ".globl f32xaddf64x",
            ".set f32xaddf64x, daddl",
            ".globl f32xsubf64x",
            ".set f32xsubf64x, dsubl",
            ".globl f32xmulf64x",
            ".set f32xmulf64x, dmull",
            ".globl f32xdivf64x",
            ".set f32xdivf64x, ddivl",
            ".globl f32xfmaf64x",
            ".set f32xfmaf64x, dfmal",
            ".globl f32xsqrtf64x",
            ".set f32xsqrtf64x, dsqrtl",
            ".globl f64xfma",
            ".set f64xfma, fmal",
        );
    }

    x86_ldbl_to_int!(
        lrintl => purelibc_lrintl_val,
        llrintl => purelibc_llrintl_val,
        lroundl => purelibc_lroundl_val,
        llroundl => purelibc_llroundl_val,
        ilogbl => purelibc_ilogbl_val,
        llogbl => purelibc_llogbl_val,
        isinfl => purelibc_isinfl_val,
        __isinfl => purelibc_isinfl_val,
        isnanl => purelibc_isnanl_val,
        __isnanl => purelibc_isnanl_val,
        finitel => purelibc_finitel_val,
        __finitel => purelibc_finitel_val,
        __signbitl => purelibc_signbitl_val,
        __fpclassifyl => purelibc_fpclassifyl_val,
        __issignalingl => purelibc_issignalingl_val,
        __iscanonicall => purelibc_iscanonicall_val,
        iscanonicall => purelibc_iscanonicall_val,
    );

    x86_ldbl_ld_int!(
        pownl => purelibc_pownl_bytes,
        rootnl => purelibc_rootnl_bytes,
        compoundnl => purelibc_compoundnl_bytes,
        // `jnl`/`ynl` take `int` then `long double`; the integer still arrives in
        // `rdi`/`edi` with the x87 image on the stack, same trampoline as `pownl`.
        jnl => purelibc_jnl_bytes,
        ynl => purelibc_ynl_bytes,
    );

    #[cfg(feature = "export-symbols")]
    global_asm!(
        ".text",
        ".globl __iseqsigl",
        ".type __iseqsigl,@function",
        "__iseqsigl:",
        "lea rdi, [rsp + 8]",
        "lea rsi, [rsp + 24]",
        "jmp {helper}",
        ".size __iseqsigl, .-__iseqsigl",
        helper = sym purelibc_iseqsigl_val,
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
        fn __fpclassifyl();
        fn __issignalingl();
        fn __iseqsigl();
        fn __iscanonicall();
        fn iscanonicall();
    }

    #[cfg(feature = "export-symbols")]
    #[used]
    static KEEP_X87_CLASSIFY: [crate::KeepSym; 23] = [
        crate::KeepSym(isinfl as *const ()),
        crate::KeepSym(__isinfl as *const ()),
        crate::KeepSym(isnanl as *const ()),
        crate::KeepSym(__isnanl as *const ()),
        crate::KeepSym(finitel as *const ()),
        crate::KeepSym(__finitel as *const ()),
        crate::KeepSym(__signbitl as *const ()),
        crate::KeepSym(__fpclassifyl as *const ()),
        crate::KeepSym(__issignalingl as *const ()),
        crate::KeepSym(__iseqsigl as *const ()),
        crate::KeepSym(__iscanonicall as *const ()),
        crate::KeepSym(iscanonicall as *const ()),
        crate::KeepSym(__fpclassifyf128 as *const ()),
        crate::KeepSym(__issignalingf128 as *const ()),
        crate::KeepSym(__iseqsigf128 as *const ()),
        crate::KeepSym(__isinff128 as *const ()),
        crate::KeepSym(__finitef128 as *const ()),
        crate::KeepSym(__signbitf128 as *const ()),
        crate::KeepSym(fabsf128 as *const ()),
        crate::KeepSym(ldexpf128 as *const ()),
        crate::KeepSym(scalbnf128 as *const ()),
        crate::KeepSym(ilogbf128 as *const ()),
        crate::KeepSym(nextafterf128 as *const ()),
    ];

    x86_ldbl_ptr_out!(
        scalblnl => purelibc_scalblnl_bytes,
        frexpl => purelibc_frexpl_bytes,
        modfl => purelibc_modfl_bytes,
        lgammal_r => purelibc_lgammal_r_bytes,
    );

    /// Bit-level `conjl`: flip only the imaginary sign byte (preserve sNaN).
    #[cfg(feature = "export-symbols")]
    unsafe extern "C" fn purelibc_conjl_bytes(z: *const X87ComplexSlot, out: *mut X87ComplexSlot) {
        // SAFETY: `z` / `out` are live complex slots from the asm stub.
        unsafe {
            let src = &*z;
            let dst = &mut *out;
            dst.re = src.re;
            dst.im = src.im;
            dst.im[9] ^= 0x80;
        }
    }

    #[cfg(feature = "export-symbols")]
    global_asm!(
        ".text",
        ".globl conjl",
        ".type conjl,@function",
        "conjl:",
        "sub rsp, 40",
        "lea rdi, [rsp + 48]",
        "lea rsi, [rsp]",
        "call {helper}",
        "fld tbyte ptr [rsp + 16]",
        "fld tbyte ptr [rsp]",
        "add rsp, 40",
        "ret",
        helper = sym purelibc_conjl_bytes,
    );

    x86_complex_unary!(false;
        cprojl => purelibc_cprojl_bytes => c128_proj,
    );
    /// Complex log base 10 for the x87 complex ABI.
    fn c128_log10(z: C128) -> C128 {
        let ln = c128_log(z);
        C128::new(
            mathl::mul(ln.re, mathl::C_LOG10E),
            mathl::mul(ln.im, mathl::C_LOG10E),
        )
    }

    x86_complex_unary!(true;
        cexpl => purelibc_cexpl_bytes => c128_exp,
        clogl => purelibc_clogl_bytes => c128_log,
        clog10l => purelibc_clog10l_bytes => c128_log10,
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
        // `_Float128` returns in XMM0 as a full 128-bit IEEE value (SysV).
        ".globl strtof128",
        ".type strtof128,@function",
        "strtof128:",
        "sub rsp, 24",
        "lea rdx, [rsp]",
        "call {strtof128_bytes}",
        "movdqu xmm0, xmmword ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl __strtof128_internal",
        ".type __strtof128_internal,@function",
        "__strtof128_internal:",
        "sub rsp, 24",
        "lea rcx, [rsp]",
        "call {strtof128_group_bytes}",
        "movdqu xmm0, xmmword ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl wcstof128",
        ".type wcstof128,@function",
        "wcstof128:",
        "sub rsp, 24",
        "lea rdx, [rsp]",
        "call {wcstof128_bytes}",
        "movdqu xmm0, xmmword ptr [rsp]",
        "add rsp, 24",
        "ret",
        ".globl __wcstof128_internal",
        ".type __wcstof128_internal,@function",
        "__wcstof128_internal:",
        "sub rsp, 24",
        "lea rcx, [rsp]",
        "call {wcstof128_group_bytes}",
        "movdqu xmm0, xmmword ptr [rsp]",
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
        // Software `scalbnl`/`ldexpl`: hardware `fscale` omits ERANGE on OF/UF.
        ".globl purelibc_scalbnl",
        ".type purelibc_scalbnl,@function",
        "purelibc_scalbnl:",
        "sub rsp, 24",
        "mov esi, edi",
        "lea rdi, [rsp + 32]",
        "lea rdx, [rsp]",
        "call {scalbn_helper}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        scalbn_helper = sym purelibc_scalbnl_bytes,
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

    /// `_Float128` `strfromf128` on `x86_64`: the value arrives in `xmm0`, not on
    /// the x87 stack. Aliasing `strfroml` here made every libm-test print `nan`.
    ///
    /// The formatter is the x87 `long double` path, so the value is rounded to
    /// 64-bit significand precision for display (enough for libm-test diagnostics).
    ///
    /// # Safety
    ///
    /// Same contract as `strfroml` for `s` / `n` / `format`.
    #[allow(improper_ctypes_definitions)]
    #[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
    pub unsafe extern "C" fn strfromf128(
        s: *mut c_char,
        n: usize,
        format: *const c_char,
        fp: core::arch::x86_64::__m128i,
    ) -> c_int {
        // SAFETY: `__m128i` and `u128` are both 16 bytes of plain data (LE).
        let bits = unsafe { core::mem::transmute::<core::arch::x86_64::__m128i, u128>(fp) };
        // Pack through `Fp128` so the x87 formatter sees a normalized 64-bit
        // significand (raw binary128 bits are not a valid x87 `LongDouble` layout).
        let value = purelibc_core::mathl::Fp128::from_binary128(bits).to_ldbl();
        // SAFETY: forwarded; `s`/`format` meet the `strfrom` contract.
        unsafe { super::strfrom_ld::strfrom_ld(s, n, format, value) }
    }

    #[cfg(feature = "export-symbols")]
    global_asm!(
        ".globl copysignl",
        ".globl copysignf64x",
        ".globl strfroml",
        ".globl strfromf64x",
        ".globl fabsl",
        ".globl scalbnl",
        ".globl ldexpl",
        ".set copysignl, purelibc_copysignl",
        // TS 18661 `_Float64x` is `long double` on this ABI.
        ".set copysignf64x, purelibc_copysignl",
        ".set strfroml, purelibc_strfroml",
        // `_Float64x` matches `long double` (x87); `_Float128` is [`strfromf128`].
        ".set strfromf64x, purelibc_strfroml",
        ".globl canonicalizef64x",
        ".set canonicalizef64x, canonicalizel",
        ".set fabsl, purelibc_fabsl",
        ".set scalbnl, purelibc_scalbnl",
        ".set ldexpl, purelibc_scalbnl",
        ".globl gammal",
        ".set gammal, lgammal",
        // `_Float64x` is `long double` (x87) on this ABI — never binary64.
        ".globl nextafterf64x",
        ".set nextafterf64x, nextafterl",
        ".globl fabsf64x",
        ".set fabsf64x, purelibc_fabsl",
        ".globl ldexpf64x",
        ".set ldexpf64x, purelibc_scalbnl",
        ".globl scalbnf64x",
        ".set scalbnf64x, purelibc_scalbnl",
        ".globl fmaxf64x",
        ".set fmaxf64x, fmaxl",
        ".globl fminf64x",
        ".set fminf64x, fminl",
        ".globl sqrtf64x",
        ".set sqrtf64x, sqrtl",
        ".globl sinf64x",
        ".set sinf64x, sinl",
        ".globl cosf64x",
        ".set cosf64x, cosl",
        ".globl tanf64x",
        ".set tanf64x, tanl",
        ".globl expf64x",
        ".set expf64x, expl",
        ".globl logf64x",
        ".set logf64x, logl",
        ".globl powf64x",
        ".set powf64x, powl",
        ".globl floorf64x",
        ".set floorf64x, floorl",
        ".globl ceilf64x",
        ".set ceilf64x, ceill",
        ".globl truncf64x",
        ".set truncf64x, truncl",
        ".globl roundf64x",
        ".set roundf64x, roundl",
        ".globl roundevenf64x",
        ".set roundevenf64x, roundevenl",
        ".globl rintf64x",
        ".set rintf64x, rintl",
        ".globl nearbyintf64x",
        ".set nearbyintf64x, nearbyintl",
        ".globl fmaf64x",
        ".set fmaf64x, fmal",
        ".globl getpayloadf64x",
        ".set getpayloadf64x, getpayloadl",
        ".globl nanf64x",
        ".set nanf64x, nanl",
        ".globl ilogbf64x",
        ".set ilogbf64x, ilogbl",
        ".globl fmaxmagf64x",
        ".set fmaxmagf64x, fmaxmagl",
        ".globl fminmagf64x",
        ".set fminmagf64x, fminmagl",
        ".globl fmaximumf64x",
        ".set fmaximumf64x, fmaximuml",
        ".globl fminimumf64x",
        ".set fminimumf64x, fminimuml",
        ".globl fmaximum_numf64x",
        ".set fmaximum_numf64x, fmaximum_numl",
        ".globl fminimum_numf64x",
        ".set fminimum_numf64x, fminimum_numl",
        ".globl fmaximum_magf64x",
        ".set fmaximum_magf64x, fmaximum_magl",
        ".globl fminimum_magf64x",
        ".set fminimum_magf64x, fminimum_magl",
        ".globl fmaximum_mag_numf64x",
        ".set fmaximum_mag_numf64x, fmaximum_mag_numl",
        ".globl fminimum_mag_numf64x",
        ".set fminimum_mag_numf64x, fminimum_mag_numl",
        ".globl fmodf64x",
        ".set fmodf64x, fmodl",
        ".globl hypotf64x",
        ".set hypotf64x, hypotl",
        ".globl atan2f64x",
        ".set atan2f64x, atan2l",
        ".globl acosf64x",
        ".set acosf64x, acosl",
        ".globl asinf64x",
        ".set asinf64x, asinl",
        ".globl atanf64x",
        ".set atanf64x, atanl",
        ".globl acoshf64x",
        ".set acoshf64x, acoshl",
        ".globl asinhf64x",
        ".set asinhf64x, asinhl",
        ".globl atanhf64x",
        ".set atanhf64x, atanhl",
        ".globl coshf64x",
        ".set coshf64x, coshl",
        ".globl sinhf64x",
        ".set sinhf64x, sinhl",
        ".globl tanhf64x",
        ".set tanhf64x, tanhl",
        ".globl exp2f64x",
        ".set exp2f64x, exp2l",
        ".globl exp10f64x",
        ".set exp10f64x, exp10l",
        ".globl expm1f64x",
        ".set expm1f64x, expm1l",
        ".globl exp2m1f64x",
        ".set exp2m1f64x, exp2m1l",
        ".globl exp10m1f64x",
        ".set exp10m1f64x, exp10m1l",
        ".globl log2f64x",
        ".set log2f64x, log2l",
        ".globl log10f64x",
        ".set log10f64x, log10l",
        ".globl log1pf64x",
        ".set log1pf64x, log1pl",
        ".globl logp1f64x",
        ".set logp1f64x, logp1l",
        ".globl log2p1f64x",
        ".set log2p1f64x, log2p1l",
        ".globl log10p1f64x",
        ".set log10p1f64x, log10p1l",
        ".globl logbf64x",
        ".set logbf64x, logbl",
        ".globl compoundnf64x",
        ".set compoundnf64x, compoundnl",
        ".globl fromfpf64x",
        ".set fromfpf64x, fromfpl",
        ".globl fromfpxf64x",
        ".set fromfpxf64x, fromfpxl",
        ".globl ufromfpf64x",
        ".set ufromfpf64x, ufromfpl",
        ".globl ufromfpxf64x",
        ".set ufromfpxf64x, ufromfpxl",
        ".globl compat_fromfpf64x",
        ".set compat_fromfpf64x, compat_fromfpl",
        ".globl compat_fromfpxf64x",
        ".set compat_fromfpxf64x, compat_fromfpxl",
        ".globl compat_ufromfpf64x",
        ".set compat_ufromfpf64x, compat_ufromfpl",
        ".globl compat_ufromfpxf64x",
        ".set compat_ufromfpxf64x, compat_ufromfpxl",
        ".globl totalorderf64x",
        ".set totalorderf64x, totalorderl",
        ".globl totalordermagf64x",
        ".set totalordermagf64x, totalordermagl",
        ".globl compat_totalorderf64x",
        ".set compat_totalorderf64x, compat_totalorderl",
        ".globl compat_totalordermagf64x",
        ".set compat_totalordermagf64x, compat_totalordermagl",
        ".globl setpayloadf64x",
        ".set setpayloadf64x, setpayloadl",
        ".globl setpayloadsigf64x",
        ".set setpayloadsigf64x, setpayloadsigl",
        ".globl clog10f64x",
        ".set clog10f64x, clog10l",
        ".globl cbrtf64x",
        ".set cbrtf64x, cbrtl",
        ".globl erff64x",
        ".set erff64x, erfl",
        ".globl erfcf64x",
        ".set erfcf64x, erfcl",
        ".globl lgammaf64x",
        ".set lgammaf64x, lgammal",
        ".globl tgammaf64x",
        ".set tgammaf64x, tgammal",
        ".globl fdimf64x",
        ".set fdimf64x, fdiml",
        ".globl frexpf64x",
        ".set frexpf64x, frexpl",
        ".globl modff64x",
        ".set modff64x, modfl",
        ".globl remquof64x",
        ".set remquof64x, remquol",
        ".globl remainderf64x",
        ".set remainderf64x, remainderl",
        ".globl scalblnf64x",
        ".set scalblnf64x, scalblnl",
        ".globl sincosf64x",
        ".set sincosf64x, sincosl",
        ".globl lrintf64x",
        ".set lrintf64x, lrintl",
        ".globl llrintf64x",
        ".set llrintf64x, llrintl",
        ".globl lroundf64x",
        ".set lroundf64x, lroundl",
        ".globl llroundf64x",
        ".set llroundf64x, llroundl",
        ".globl llogbf64x",
        ".set llogbf64x, llogbl",
        ".globl nextdownf64x",
        ".set nextdownf64x, nextdownl",
        ".globl nextupf64x",
        ".set nextupf64x, nextupl",
        ".globl pownf64x",
        ".set pownf64x, pownl",
        ".globl powrf64x",
        ".set powrf64x, powrl",
        ".globl rootnf64x",
        ".set rootnf64x, rootnl",
        ".globl rsqrtf64x",
        ".set rsqrtf64x, rsqrtl",
        ".globl sinpif64x",
        ".set sinpif64x, sinpil",
        ".globl cospif64x",
        ".set cospif64x, cospil",
        ".globl tanpif64x",
        ".set tanpif64x, tanpil",
        ".globl asinpif64x",
        ".set asinpif64x, asinpil",
        ".globl acospif64x",
        ".set acospif64x, acospil",
        ".globl atanpif64x",
        ".set atanpif64x, atanpil",
        ".globl atan2pif64x",
        ".set atan2pif64x, atan2pil",
        ".globl cabsf64x",
        ".set cabsf64x, cabsl",
        ".globl cargf64x",
        ".set cargf64x, cargl",
        ".globl cimagf64x",
        ".set cimagf64x, cimagl",
        ".globl crealf64x",
        ".set crealf64x, creall",
        ".globl conjf64x",
        ".set conjf64x, conjl",
        ".globl cprojf64x",
        ".set cprojf64x, cprojl",
        ".globl cexpf64x",
        ".set cexpf64x, cexpl",
        ".globl clogf64x",
        ".set clogf64x, clogl",
        ".globl cpowf64x",
        ".set cpowf64x, cpowl",
        ".globl csqrtf64x",
        ".set csqrtf64x, csqrtl",
        ".globl csinf64x",
        ".set csinf64x, csinl",
        ".globl ccosf64x",
        ".set ccosf64x, ccosl",
        ".globl ctanf64x",
        ".set ctanf64x, ctanl",
        ".globl csinhf64x",
        ".set csinhf64x, csinhl",
        ".globl ccoshf64x",
        ".set ccoshf64x, ccoshl",
        ".globl ctanhf64x",
        ".set ctanhf64x, ctanhl",
        ".globl casinf64x",
        ".set casinf64x, casinl",
        ".globl cacosf64x",
        ".set cacosf64x, cacosl",
        ".globl catanf64x",
        ".set catanf64x, catanl",
        ".globl casinhf64x",
        ".set casinhf64x, casinhl",
        ".globl cacoshf64x",
        ".set cacoshf64x, cacoshl",
        ".globl catanhf64x",
        ".set catanhf64x, catanhl",
        ".globl __fpclassifyf64x",
        ".set __fpclassifyf64x, __fpclassifyl",
        ".globl __issignalingf64x",
        ".set __issignalingf64x, __issignalingl",
        ".globl j0f64x",
        ".set j0f64x, j0l",
        ".globl j1f64x",
        ".set j1f64x, j1l",
        ".globl jnf64x",
        ".set jnf64x, jnl",
        ".globl y0f64x",
        ".set y0f64x, y0l",
        ".globl y1f64x",
        ".set y1f64x, y1l",
        ".globl ynf64x",
        ".set ynf64x, ynl",
        ".globl __j0l_finite",
        ".set __j0l_finite, j0l",
        ".globl __j1l_finite",
        ".set __j1l_finite, j1l",
        ".globl __jnl_finite",
        ".set __jnl_finite, jnl",
        ".globl __y0l_finite",
        ".set __y0l_finite, y0l",
        ".globl __y1l_finite",
        ".set __y1l_finite, y1l",
        ".globl __ynl_finite",
        ".set __ynl_finite, ynl",
    );

    #[cfg(feature = "export-symbols")]
    unsafe extern "C" {
        fn purelibc_strfroml();
        fn purelibc_copysignl();
        fn purelibc_fabsl();
        fn purelibc_scalbnl();
        fn ldexpl();
        fn scalblnl();
        fn scalbl();
        fn significandl();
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
        fn roundevenl();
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
        fn j0l();
        fn j1l();
        fn jnl();
        fn y0l();
        fn y1l();
        fn ynl();
        fn sincosl();
        fn cabsl();
        fn cargl();
        fn cimagl();
        fn creall();
        fn conjl();
        fn cprojl();
        fn cexpl();
        fn clogl();
        fn clog10l();
        fn cpowl();
        fn csqrtl();
        fn compoundnl();
        fn fromfpl();
        fn fromfpxl();
        fn ufromfpl();
        fn ufromfpxl();
        fn compat_fromfpl();
        fn compat_fromfpxl();
        fn compat_ufromfpl();
        fn compat_ufromfpxl();
        fn totalorderl();
        fn totalordermagl();
        fn compat_totalorderl();
        fn compat_totalordermagl();
        fn setpayloadl();
        fn setpayloadsigl();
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
        fn sinpil();
        fn cospil();
        fn tanpil();
        fn asinpil();
        fn acospil();
        fn atanpil();
        fn atan2pil();
        fn powrl();
        fn nextupl();
        fn nextdownl();
        fn rsqrtl();
        fn pownl();
        fn rootnl();
        fn llogbl();
        fn exp2m1l();
        fn exp10m1l();
        fn logp1l();
        fn log2p1l();
        fn log10p1l();
        fn gammal();
    }

    #[cfg(feature = "export-symbols")]
    #[used]
    static KEEP_X87_LDBL: [crate::KeepSym; 135] = [
        crate::KeepSym(purelibc_strfroml as *const ()),
        crate::KeepSym(strfromf128 as *const ()),
        crate::KeepSym(purelibc_copysignl as *const ()),
        crate::KeepSym(purelibc_fabsl as *const ()),
        crate::KeepSym(purelibc_scalbnl as *const ()),
        crate::KeepSym(ldexpl as *const ()),
        crate::KeepSym(scalblnl as *const ()),
        crate::KeepSym(scalbl as *const ()),
        crate::KeepSym(significandl as *const ()),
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
        crate::KeepSym(roundevenl as *const ()),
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
        crate::KeepSym(j0l as *const ()),
        crate::KeepSym(j1l as *const ()),
        crate::KeepSym(jnl as *const ()),
        crate::KeepSym(y0l as *const ()),
        crate::KeepSym(y1l as *const ()),
        crate::KeepSym(ynl as *const ()),
        crate::KeepSym(sincosl as *const ()),
        crate::KeepSym(cabsl as *const ()),
        crate::KeepSym(cargl as *const ()),
        crate::KeepSym(cimagl as *const ()),
        crate::KeepSym(creall as *const ()),
        crate::KeepSym(conjl as *const ()),
        crate::KeepSym(cprojl as *const ()),
        crate::KeepSym(cexpl as *const ()),
        crate::KeepSym(clogl as *const ()),
        crate::KeepSym(clog10l as *const ()),
        crate::KeepSym(cpowl as *const ()),
        crate::KeepSym(csqrtl as *const ()),
        crate::KeepSym(compoundnl as *const ()),
        crate::KeepSym(fromfpl as *const ()),
        crate::KeepSym(fromfpxl as *const ()),
        crate::KeepSym(ufromfpl as *const ()),
        crate::KeepSym(ufromfpxl as *const ()),
        crate::KeepSym(compat_fromfpl as *const ()),
        crate::KeepSym(compat_fromfpxl as *const ()),
        crate::KeepSym(compat_ufromfpl as *const ()),
        crate::KeepSym(compat_ufromfpxl as *const ()),
        crate::KeepSym(totalorderl as *const ()),
        crate::KeepSym(totalordermagl as *const ()),
        crate::KeepSym(compat_totalorderl as *const ()),
        crate::KeepSym(compat_totalordermagl as *const ()),
        crate::KeepSym(setpayloadl as *const ()),
        crate::KeepSym(setpayloadsigl as *const ()),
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
        crate::KeepSym(sinpil as *const ()),
        crate::KeepSym(cospil as *const ()),
        crate::KeepSym(tanpil as *const ()),
        crate::KeepSym(asinpil as *const ()),
        crate::KeepSym(acospil as *const ()),
        crate::KeepSym(atanpil as *const ()),
        crate::KeepSym(atan2pil as *const ()),
        crate::KeepSym(powrl as *const ()),
        crate::KeepSym(nextupl as *const ()),
        crate::KeepSym(nextdownl as *const ()),
        crate::KeepSym(rsqrtl as *const ()),
        crate::KeepSym(pownl as *const ()),
        crate::KeepSym(rootnl as *const ()),
        crate::KeepSym(llogbl as *const ()),
        crate::KeepSym(exp2m1l as *const ()),
        crate::KeepSym(exp10m1l as *const ()),
        crate::KeepSym(logp1l as *const ()),
        crate::KeepSym(log2p1l as *const ()),
        crate::KeepSym(log10p1l as *const ()),
        crate::KeepSym(gammal as *const ()),
    ];
}

pub use arch::*;

#[cfg(test)]
mod tests {
    use super::*;
    use purelibc_core::errno::ERANGE;

    #[test]
    fn strtold_parses_boundary_cases() {
        set_calling_errno(0);
        // SAFETY: all test inputs are NUL-terminated static strings.
        unsafe {
            let inf = parse_ldbl_cstr(c"1e+1000000".as_ptr(), core::ptr::null_mut(), false);
            assert!(inf.is_inf && !inf.neg);
            assert_eq!(get_calling_errno(), ERANGE);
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
