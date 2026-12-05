//! String-to-floating-point parsing (`strtod`, `strtof`, `strtold`, `atof`), delegating
//! core parsing to [`purelibc_core::strtod`] and `long double` ABI shims to
//! [`purelibc_arch::ldbl`].

use core::ffi::c_char;

#[cfg(target_arch = "x86_64")]
pub use purelibc_arch::ldbl::purelibc_strtold_bytes;
#[cfg(target_arch = "aarch64")]
pub use purelibc_arch::ldbl::strtold;
use purelibc_core::strtod::{parse_f32_slice, parse_f64_slice};

use crate::errno::set_errno;
use crate::ffi::{cstr, write_out};

unsafe fn parse_f64_core(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    // SAFETY: `nptr` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(nptr) }) else {
        return 0.0;
    };
    let parsed = parse_f64_slice(bytes);
    // SAFETY: `parsed.consumed <= bytes.len()` and `endptr` is null or writable.
    unsafe { write_out(endptr, nptr.add(parsed.consumed).cast_mut()) };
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
    unsafe { parse_f64_core(nptr, endptr) }
}

/// Converts string `nptr` to `float` (`strtof(3)`).
///
/// # Safety
///
/// See [`strtod`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn strtof(nptr: *const c_char, endptr: *mut *mut c_char) -> f32 {
    // SAFETY: `nptr` is null or NUL-terminated per caller's contract.
    let Some(bytes) = (unsafe { cstr(nptr) }) else {
        return 0.0;
    };
    let parsed = parse_f32_slice(bytes);
    // SAFETY: `parsed.consumed <= bytes.len()` and `endptr` is null or writable.
    unsafe { write_out(endptr, nptr.add(parsed.consumed).cast_mut()) };
    if let Some(err) = parsed.errno {
        set_errno(err);
    }
    parsed.value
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
    fn strtod_handles_forty_thousand_digits() {
        let mut buf = [b'1'; 40_000];
        buf[0] = b'.';
        buf[39_999] = 0;
        // SAFETY: `buf` is NUL-terminated.
        let got = unsafe { strtod(buf.as_ptr().cast(), core::ptr::null_mut()) };
        assert_eq!(got, 0.111_111_111_111_111_1_f64);
    }
}
