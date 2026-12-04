//! String-to-integer parsing (`strtol`, `strtoul`, `strtoll`, `strtoull`, `atoi`, ...),
//! delegating parsing logic to [`purelibc_core::strtol`].

use core::ffi::{c_char, c_int, c_long, c_longlong, c_ulong, c_ulonglong};

use purelibc_core::strtol::parse_u64_slice;

use crate::errno::{EINVAL, set_errno};
use crate::ffi::{cstr, write_out};
use crate::types::{intmax_t, uintmax_t};

unsafe fn parse_u64_core(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
    signed: bool,
) -> u64 {
    // SAFETY: `nptr` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(nptr) }) else {
        set_errno(EINVAL);
        return 0;
    };
    let parsed = parse_u64_slice(bytes, base, signed);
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
    unsafe { parse_u64_core(nptr, endptr, base, true) as c_long }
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
    unsafe { parse_u64_core(nptr, endptr, base, false) as c_ulong }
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
    unsafe { parse_u64_core(nptr, endptr, base, true) as c_longlong }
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
    unsafe { parse_u64_core(nptr, endptr, base, false) as c_ulonglong }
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
    unsafe { parse_u64_core(nptr, endptr, base, true) as intmax_t }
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
    unsafe { parse_u64_core(nptr, endptr, base, false) as uintmax_t }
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
