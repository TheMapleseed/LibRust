//! String-to-floating-point parsing (`strtod`, `strtof`, `strtold`, `atof`), delegating
//! core parsing to [`purelibc_core::strtod`] and `long double` ABI shims to
//! [`purelibc_arch::ldbl`].

use core::ffi::{c_char, c_int};

use purelibc_arch::fenv::{current_round_mode, raise_conversion_flags};
#[cfg(target_arch = "x86_64")]
pub use purelibc_arch::ldbl::purelibc_strtold_bytes;
#[cfg(target_arch = "aarch64")]
pub use purelibc_arch::ldbl::strtold;
use purelibc_arch::numfmt::current_numeric_format;
use purelibc_core::strtod::{NumFormat, parse_f32_with, parse_f64_with};

use crate::errno::set_errno;
use crate::ffi::{cstr, write_out};

unsafe fn parse_f64_core(nptr: *const c_char, endptr: *mut *mut c_char, group: bool) -> f64 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_f64_in(nptr, endptr, group, &current_numeric_format()) }
}

unsafe fn parse_f32_core(nptr: *const c_char, endptr: *mut *mut c_char, group: bool) -> f32 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_f32_in(nptr, endptr, group, &current_numeric_format()) }
}

/// Parses a `double` with the number syntax `nf`.
///
/// # Safety
///
/// `nptr` must be null or NUL-terminated; `endptr` must be null or writable.
unsafe fn parse_f64_in(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    group: bool,
    nf: &NumFormat<'_>,
) -> f64 {
    // SAFETY: `nptr` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(nptr) }) else {
        return 0.0;
    };
    let parsed = parse_f64_with(bytes, current_round_mode(), nf, group);
    // SAFETY: `parsed.consumed <= bytes.len()` and `endptr` is null or writable.
    unsafe { write_out(endptr, nptr.add(parsed.consumed).cast_mut()) };
    raise_conversion_flags(parsed.status);
    if let Some(err) = parsed.errno {
        set_errno(err);
    }
    parsed.value
}

/// Parses a `float` with the number syntax `nf`.
///
/// # Safety
///
/// `nptr` must be null or NUL-terminated; `endptr` must be null or writable.
unsafe fn parse_f32_in(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    group: bool,
    nf: &NumFormat<'_>,
) -> f32 {
    // SAFETY: `nptr` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(nptr) }) else {
        return 0.0;
    };
    let parsed = parse_f32_with(bytes, current_round_mode(), nf, group);
    // SAFETY: `parsed.consumed <= bytes.len()` and `endptr` is null or writable.
    unsafe { write_out(endptr, nptr.add(parsed.consumed).cast_mut()) };
    raise_conversion_flags(parsed.status);
    if let Some(err) = parsed.errno {
        set_errno(err);
    }
    parsed.value
}

/// Converts string `nptr` to `double` (`strtod(3)`).
///
/// # Safety
///
/// `nptr` must point to a NUL-terminated string; `endptr` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtod(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    // SAFETY: forwarded with caller's invariants.
    unsafe { parse_f64_core(nptr, endptr, false) }
}

/// `strtof32` (TS 18661-3 / C23): same as [`strtof`] for binary32.
///
/// # Safety
///
/// See [`strtod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtof32(nptr: *const c_char, endptr: *mut *mut c_char) -> f32 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { strtof(nptr, endptr) }
}

/// `strtof64` / `strtof32x` (TS 18661-3 / C23): same as [`strtod`] for binary64.
///
/// # Safety
///
/// See [`strtod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtof64(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { strtod(nptr, endptr) }
}

/// `strtof32x` (TS 18661-3 / C23): same as [`strtod`].
///
/// # Safety
///
/// See [`strtod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtof32x(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { strtod(nptr, endptr) }
}

/// glibc-internal `__strtof_internal`: `strtof` with a locale-grouping flag.
///
/// A non-zero flag enables thousands-separator grouping where the locale defines it.
///
/// # Safety
///
/// See [`strtod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strtof_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    group: c_int,
) -> f32 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_f32_core(nptr, endptr, group != 0) }
}

/// glibc-internal `__strtod_internal`: `strtod` with a locale-grouping flag (see
/// [`__strtof_internal`]).
///
/// # Safety
///
/// See [`strtod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strtod_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    group: c_int,
) -> f64 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_f64_core(nptr, endptr, group != 0) }
}

/// Converts string `nptr` to `float` (`strtof(3)`).
///
/// # Safety
///
/// See [`strtod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtof(nptr: *const c_char, endptr: *mut *mut c_char) -> f32 {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_f32_core(nptr, endptr, false) }
}

/// Converts string `nptr` to `double` (`atof(3)`).
///
/// # Safety
///
/// `nptr` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn atof(nptr: *const c_char) -> f64 {
    // SAFETY: forwarded to `strtod`.
    unsafe { strtod(nptr, core::ptr::null_mut()) }
}

/// `strtod_l` (glibc): `strtod` with the `LC_NUMERIC` syntax of `loc`.
///
/// # Safety
///
/// See [`strtod`]; `loc` must be `LC_GLOBAL_LOCALE` or a valid `locale_t`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtod_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: crate::locale::locale_t,
) -> f64 {
    // SAFETY: `loc` is valid per the caller's contract.
    let nf = unsafe { crate::locale::object_of(loc) }.numeric_format();
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_f64_in(nptr, endptr, false, &nf) }
}

/// `strtof_l` (glibc): `strtof` with the `LC_NUMERIC` syntax of `loc`.
///
/// # Safety
///
/// See [`strtod_l`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtof_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: crate::locale::locale_t,
) -> f32 {
    // SAFETY: `loc` is valid per the caller's contract.
    let nf = unsafe { crate::locale::object_of(loc) }.numeric_format();
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_f32_in(nptr, endptr, false, &nf) }
}

/// `strtold_l` on `aarch64`: `strtold` under the `LC_NUMERIC` syntax of `loc`.
///
/// # Safety
///
/// See [`strtod_l`].
#[cfg(target_arch = "aarch64")]
#[allow(improper_ctypes_definitions)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtold_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: crate::locale::locale_t,
) -> core::arch::aarch64::uint64x2_t {
    // SAFETY: temporarily installs `loc` for this thread's numeric syntax.
    let old = unsafe { crate::locale::uselocale(loc) };
    // SAFETY: forwarded under this function's contract.
    let value = unsafe { purelibc_arch::ldbl::strtold(nptr, endptr) };
    // SAFETY: restore the prior thread locale.
    let _ = unsafe { crate::locale::uselocale(old) };
    value
}

/// x86_64 helper for asm `strtold_l`: writes 10 x87 bytes using `loc`'s numeric syntax.
///
/// # Safety
///
/// `nptr` must be NUL-terminated; `endptr` null or writable; `out` writable for 10 bytes;
/// `loc` must be a valid `locale_t`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_strtold_l_bytes(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    out: *mut [u8; 10],
    loc: crate::locale::locale_t,
) {
    // SAFETY: temporarily installs `loc` for this thread's numeric syntax.
    let old = unsafe { crate::locale::uselocale(loc) };
    // SAFETY: forwarded under this function's contract.
    unsafe { purelibc_arch::ldbl::purelibc_strtold_bytes(nptr, endptr, out) };
    // SAFETY: restore the prior thread locale.
    let _ = unsafe { crate::locale::uselocale(old) };
}

/// x86_64 helper for asm `wcstold_l`.
///
/// # Safety
///
/// See [`purelibc_strtold_l_bytes`]; `nptr` is a wide string.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_wcstold_l_bytes(
    nptr: *const purelibc_arch::ldbl::ArchWchar,
    endptr: *mut *mut purelibc_arch::ldbl::ArchWchar,
    out: *mut [u8; 10],
    loc: crate::locale::locale_t,
) {
    // SAFETY: temporarily installs `loc` for this thread's numeric syntax.
    let old = unsafe { crate::locale::uselocale(loc) };
    // SAFETY: forwarded under this function's contract.
    unsafe { purelibc_arch::ldbl::purelibc_wcstold_bytes(nptr, endptr, out) };
    // SAFETY: restore the prior thread locale.
    let _ = unsafe { crate::locale::uselocale(old) };
}

/// x86_64 helper for asm `strtof128_l`.
///
/// # Safety
///
/// `out` must be writable for 16 bytes; see [`purelibc_strtold_l_bytes`].
#[cfg(target_arch = "x86_64")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_strtof128_l_bytes(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    out: *mut [u8; 16],
    loc: crate::locale::locale_t,
) {
    // SAFETY: temporarily installs `loc` for this thread's numeric syntax.
    let old = unsafe { crate::locale::uselocale(loc) };
    // SAFETY: forwarded under this function's contract.
    unsafe { purelibc_arch::ldbl::purelibc_strtof128_bytes(nptr, endptr, out) };
    // SAFETY: restore the prior thread locale.
    let _ = unsafe { crate::locale::uselocale(old) };
}

/// x86_64 helper for asm `wcstof128_l`.
///
/// # Safety
///
/// See [`purelibc_strtof128_l_bytes`].
#[cfg(target_arch = "x86_64")]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn purelibc_wcstof128_l_bytes(
    nptr: *const purelibc_arch::ldbl::ArchWchar,
    endptr: *mut *mut purelibc_arch::ldbl::ArchWchar,
    out: *mut [u8; 16],
    loc: crate::locale::locale_t,
) {
    // SAFETY: temporarily installs `loc` for this thread's numeric syntax.
    let old = unsafe { crate::locale::uselocale(loc) };
    // SAFETY: forwarded under this function's contract.
    unsafe { purelibc_arch::ldbl::purelibc_wcstof128_bytes(nptr, endptr, out) };
    // SAFETY: restore the prior thread locale.
    let _ = unsafe { crate::locale::uselocale(old) };
}

#[cfg(all(target_arch = "x86_64", feature = "export-symbols"))]
core::arch::global_asm!(
    ".text",
    ".globl strtold_l",
    ".type strtold_l,@function",
    "strtold_l:",
    "sub rsp, 24",
    "mov rcx, rdx",
    "lea rdx, [rsp]",
    "call purelibc_strtold_l_bytes",
    "fld tbyte ptr [rsp]",
    "add rsp, 24",
    "ret",
    ".globl wcstold_l",
    ".type wcstold_l,@function",
    "wcstold_l:",
    "sub rsp, 24",
    "mov rcx, rdx",
    "lea rdx, [rsp]",
    "call purelibc_wcstold_l_bytes",
    "fld tbyte ptr [rsp]",
    "add rsp, 24",
    "ret",
    ".globl strtof128_l",
    ".type strtof128_l,@function",
    "strtof128_l:",
    "sub rsp, 24",
    "mov rcx, rdx",
    "lea rdx, [rsp]",
    "call purelibc_strtof128_l_bytes",
    "movsd xmm0, qword ptr [rsp]",
    "movsd xmm1, qword ptr [rsp + 8]",
    "add rsp, 24",
    "ret",
    ".globl wcstof128_l",
    ".type wcstof128_l,@function",
    "wcstof128_l:",
    "sub rsp, 24",
    "mov rcx, rdx",
    "lea rdx, [rsp]",
    "call purelibc_wcstof128_l_bytes",
    "movsd xmm0, qword ptr [rsp]",
    "movsd xmm1, qword ptr [rsp + 8]",
    "add rsp, 24",
    "ret",
    ".globl strtof64x_l",
    ".set strtof64x_l, strtold_l",
    ".globl wcstof64x_l",
    ".set wcstof64x_l, wcstold_l",
    ".globl __strtold_l",
    ".set __strtold_l, strtold_l",
    ".globl __wcstold_l",
    ".set __wcstold_l, wcstold_l",
);

c_function_alias! {
    "__strtod_l" => strtod_l,
    "__strtof_l" => strtof_l,
    "strtof32_l" => strtof_l,
    "strtof64_l" => strtod_l,
    "strtof32x_l" => strtod_l,
}

#[cfg(target_arch = "aarch64")]
c_function_alias! {
    "__strtold_l" => strtold_l,
    "strtof64x_l" => strtold_l,
    "strtof128_l" => strtold_l,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtod_handles_decimal_hex_and_extremes() {
        let _serial = crate::errno_test_guard();
        // SAFETY: NUL-terminated literals.
        unsafe {
            assert_eq!(
                strtod(c"0x1.111111111111281".as_ptr(), core::ptr::null_mut()),
                f64::from_bits(0x3ff1_1111_1111_1113)
            );
            assert_eq!(
                strtod(c"0x1.11111111111111".as_ptr(), core::ptr::null_mut()),
                f64::from_bits(0x3ff1_1111_1111_1111)
            );
            assert_eq!(
                strtod(c"1e+1000000".as_ptr(), core::ptr::null_mut()),
                f64::INFINITY
            );
            assert_eq!(crate::errno::get_errno(), crate::errno::ERANGE);
        }
    }

    #[test]
    fn strtod_l_uses_the_given_locale_radix() {
        let mut end = core::ptr::null_mut();
        let src = c"1,5x";
        // SAFETY: the C locale is always valid; `src` is NUL-terminated.
        unsafe {
            let c = crate::locale::newlocale(
                crate::locale::LC_ALL_MASK,
                c"C".as_ptr(),
                core::ptr::null_mut(),
            );
            assert!(!c.is_null());
            assert_eq!(strtod_l(src.as_ptr(), &mut end, c), 1.0);
            assert_eq!(end.offset_from(src.as_ptr()), 1);
            assert_eq!(strtof_l(c"2.5".as_ptr(), core::ptr::null_mut(), c), 2.5);
            crate::locale::freelocale(c);
        }
    }

    #[test]
    fn strtod_handles_forty_thousand_digits() {
        let mut buf = [b'1'; 40_000];
        buf[0] = b'.';
        buf[39_999] = 0;
        // SAFETY: `buf` is NUL-terminated.
        let got = unsafe { strtod(buf.as_ptr().cast(), core::ptr::null_mut()) };
        assert_eq!(got, 0.111_111_111_111_111_1_f64);
    }
}
