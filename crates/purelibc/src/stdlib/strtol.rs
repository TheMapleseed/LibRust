//! String-to-integer parsing (`strtol`, `strtoul`, `strtoll`, `strtoull`, `atoi`, ...),
//! delegating parsing logic to [`purelibc_core::strtol`].

use core::ffi::{c_char, c_int, c_long, c_longlong, c_ulong, c_ulonglong};

use purelibc_core::strtol::parse_u64_slice_ex;

use crate::errno::{EINVAL, set_errno};
use crate::ffi::{cstr, write_out};
use crate::types::{intmax_t, uintmax_t};

unsafe fn parse_u64_core(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    signed: bool,
    allow_binary: bool,
) -> u64 {
    // SAFETY: `nptr` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(nptr) }) else {
        set_errno(EINVAL);
        return 0;
    };
    let parsed = parse_u64_slice_ex(bytes, base, signed, allow_binary);
    // SAFETY: `parsed.consumed <= bytes.len()` and `endptr` is null or writable.
    unsafe { write_out(endptr, nptr.add(parsed.consumed).cast_mut()) };
    if let Some(err) = parsed.errno {
        set_errno(err);
    }
    parsed.value
}

/// Converts string `nptr` to `long` (`strtol(3)`).
///
/// # Safety
///
/// `nptr` must point to a NUL-terminated string; `endptr` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtol(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_long {
    // SAFETY: forwarded with caller's invariants.
    unsafe { parse_u64_core(nptr, endptr, base, true, false) as c_long }
}

/// `strtol_l` (glibc): `strtol` under an explicit locale.
///
/// Integer syntax is locale independent here (ASCII digits, C whitespace, no
/// grouping), so the locale argument does not change the result.
///
/// # Safety
///
/// See [`strtol`]; `loc` is unused and may be any value.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtol_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_long {
    // SAFETY: forwarded with caller's invariants.
    unsafe { strtol(nptr, endptr, base) }
}

/// `strtoul_l` (glibc): `strtoul` under an explicit locale (see [`strtol_l`]).
///
/// # Safety
///
/// See [`strtoul`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoul_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_ulong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { strtoul(nptr, endptr, base) }
}

/// `strtoll_l` (glibc): `strtoll` under an explicit locale (see [`strtol_l`]).
///
/// # Safety
///
/// See [`strtoll`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoll_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_longlong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { strtoll(nptr, endptr, base) }
}

/// `strtoull_l` (glibc): `strtoull` under an explicit locale (see [`strtol_l`]).
///
/// # Safety
///
/// See [`strtoull`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoull_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_ulonglong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { strtoull(nptr, endptr, base) }
}

/// C23 `strtol_l` (`__isoc23_strtol_l`): binary-prefix aware, locale ignored.
///
/// # Safety
///
/// See [`__isoc23_strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtol_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_long {
    // SAFETY: forwarded with caller's invariants.
    unsafe { __isoc23_strtol(nptr, endptr, base) }
}

/// C23 `strtoul_l` (`__isoc23_strtoul_l`).
///
/// # Safety
///
/// See [`__isoc23_strtoul`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoul_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_ulong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { __isoc23_strtoul(nptr, endptr, base) }
}

/// C23 `strtoll_l` (`__isoc23_strtoll_l`).
///
/// # Safety
///
/// See [`__isoc23_strtoll`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoll_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_longlong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { __isoc23_strtoll(nptr, endptr, base) }
}

/// C23 `strtoull_l` (`__isoc23_strtoull_l`).
///
/// # Safety
///
/// See [`__isoc23_strtoull`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoull_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    _loc: crate::locale::locale_t,
) -> c_ulonglong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { __isoc23_strtoull(nptr, endptr, base) }
}

/// Converts string `nptr` to `unsigned long` (`strtoul(3)`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoul(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_ulong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { parse_u64_core(nptr, endptr, base, false, false) as c_ulong }
}

/// Converts string `nptr` to `long long` (`strtoll(3)`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoll(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_longlong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { parse_u64_core(nptr, endptr, base, true, false) as c_longlong }
}

/// Converts string `nptr` to `unsigned long long` (`strtoull(3)`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoull(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_ulonglong {
    // SAFETY: forwarded with caller's invariants.
    unsafe { parse_u64_core(nptr, endptr, base, false, false) as c_ulonglong }
}

/// Converts string `nptr` to `intmax_t` (`strtoimax(3)`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoimax(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> intmax_t {
    // SAFETY: forwarded with caller's invariants.
    unsafe { parse_u64_core(nptr, endptr, base, true, false) as intmax_t }
}

/// Converts string `nptr` to `uintmax_t` (`strtoumax(3)`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtoumax(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> uintmax_t {
    // SAFETY: forwarded with caller's invariants.
    unsafe { parse_u64_core(nptr, endptr, base, false, false) as uintmax_t }
}

/// C23 `strtol` accepting `0b`/`0B` binary prefixes (`__isoc23_strtol`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtol(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_long {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same as strtol.
    unsafe { parse_u64_core(nptr, endptr, base, true, true) as c_long }
}

/// C23 `strtoul` (`__isoc23_strtoul`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoul(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_ulong {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same as strtoul.
    unsafe { parse_u64_core(nptr, endptr, base, false, true) as c_ulong }
}

/// C23 `strtoll` (`__isoc23_strtoll`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoll(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_longlong {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same as strtoll.
    unsafe { parse_u64_core(nptr, endptr, base, true, true) as c_longlong }
}

/// C23 `strtoull` (`__isoc23_strtoull`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoull(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_ulonglong {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same as strtoull.
    unsafe { parse_u64_core(nptr, endptr, base, false, true) as c_ulonglong }
}

/// C23 `strtoimax` (`__isoc23_strtoimax`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoimax(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> intmax_t {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same as strtol.
    unsafe { parse_u64_core(nptr, endptr, base, true, true) as intmax_t }
}

/// C23 `strtoumax` (`__isoc23_strtoumax`).
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __isoc23_strtoumax(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> uintmax_t {
    // SAFETY: `nptr` is NUL-terminated, `endptr` is null or writable — same as strtol.
    unsafe { parse_u64_core(nptr, endptr, base, false, true) as uintmax_t }
}

/// Parses decimal string `nptr` as `int` (`atoi(3)`).
///
/// # Safety
///
/// `nptr` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn atoi(nptr: *const c_char) -> c_int {
    // SAFETY: forwarded to `strtol`.
    unsafe { strtol(nptr, core::ptr::null_mut(), 10) as c_int }
}

/// Parses decimal string `nptr` as `long` (`atol(3)`).
///
/// # Safety
///
/// `nptr` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn atol(nptr: *const c_char) -> c_long {
    // SAFETY: forwarded to `strtol`.
    unsafe { strtol(nptr, core::ptr::null_mut(), 10) }
}

/// Parses decimal string `nptr` as `long long` (`atoll(3)`).
///
/// # Safety
///
/// `nptr` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn atoll(nptr: *const c_char) -> c_longlong {
    // SAFETY: forwarded to `strtoll`.
    unsafe { strtoll(nptr, core::ptr::null_mut(), 10) }
}

/// Parses with glibc's `group` flag: thousands grouping of the current
/// `LC_NUMERIC` in base 10 when `group` is non-zero.
///
/// # Safety
///
/// `nptr` must be null or NUL-terminated; `endptr` must be null or writable.
unsafe fn parse_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    group: c_int,
    signed: bool,
) -> u64 {
    if group == 0 {
        // SAFETY: forwarded with the caller's contract.
        return unsafe { parse_u64_core(nptr, endptr, base, signed, false) };
    }
    // SAFETY: `nptr` is null or NUL-terminated per the caller's contract.
    let Some(bytes) = (unsafe { cstr(nptr) }) else {
        set_errno(EINVAL);
        return 0;
    };
    let nf = purelibc_arch::numfmt::current_numeric_format();
    let parsed = purelibc_core::strtol::parse_u64_grouped(bytes, base, signed, false, &nf);
    // SAFETY: `parsed.consumed <= bytes.len()` and `endptr` is null or writable.
    unsafe { write_out(endptr, nptr.add(parsed.consumed).cast_mut()) };
    if let Some(err) = parsed.errno {
        set_errno(err);
    }
    parsed.value
}

/// glibc-internal `__strtol_internal`: `strtol` with a locale-grouping flag.
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strtol_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    group: c_int,
) -> c_long {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_internal(nptr, endptr, base, group, true) as c_long }
}

/// glibc-internal `__strtoul_internal`: `strtoul` with a locale-grouping flag.
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strtoul_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    group: c_int,
) -> c_ulong {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_internal(nptr, endptr, base, group, false) as c_ulong }
}

/// glibc-internal `__strtoll_internal`: `strtoll` with a locale-grouping flag.
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strtoll_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    group: c_int,
) -> c_longlong {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_internal(nptr, endptr, base, group, true) as c_longlong }
}

/// glibc-internal `__strtoull_internal`: `strtoull` with a locale-grouping flag.
///
/// # Safety
///
/// See [`strtol`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __strtoull_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    group: c_int,
) -> c_ulonglong {
    // SAFETY: forwarded with the caller's contract.
    unsafe { parse_internal(nptr, endptr, base, group, false) as c_ulonglong }
}

c_function_alias! {
    "__strtol_l" => strtol_l,
    "__strtoul_l" => strtoul_l,
    "__strtoll_l" => strtoll_l,
    "__strtoull_l" => strtoull_l,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::ERANGE;

    #[test]
    fn strtol_and_strtoul_match_posix_overflow_and_endptr_rules() {
        let _serial = crate::errno_test_guard();
        let mut end = core::ptr::null_mut();
        // SAFETY: valid literals and local `end`.
        unsafe {
            assert_eq!(strtol(c"  -0x1fzz".as_ptr(), &mut end, 0), -31);
            assert_eq!(*end, b'z' as c_char);

            set_errno(0);
            assert_eq!(
                strtol(c"9223372036854775808".as_ptr(), &mut end, 0),
                i64::MAX
            );
            assert_eq!(crate::errno::get_errno(), ERANGE);

            set_errno(0);
            assert_eq!(strtoul(c"-1".as_ptr(), &mut end, 0), u64::MAX);
            assert_eq!(crate::errno::get_errno(), 0);

            set_errno(0);
            assert_eq!(
                strtoul(c"-18446744073709551616".as_ptr(), &mut end, 0),
                u64::MAX
            );
            assert_eq!(crate::errno::get_errno(), ERANGE);
        }
    }
}
