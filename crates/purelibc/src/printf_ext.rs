//! GNU custom-printf registration and helpers (`<printf.h>`).

use core::ffi::{c_char, c_int, c_void};

use crate::errno::{ENOSYS, set_errno};
use crate::ffi::cstr;
use crate::stdio::FILE;
use crate::types::{size_t, wchar_t};

/// Format descriptor for custom printf handlers (`struct printf_info`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct printf_info {
    /// Precision.
    pub prec: c_int,
    /// Width.
    pub width: c_int,
    /// Conversion specifier.
    pub spec: wchar_t,
    /// Bit-packed flags (matches glibc layout).
    pub flags: u16,
    /// User modifier bits.
    pub user: u16,
    /// Padding character.
    pub pad: wchar_t,
}

/// Handler type for a custom conversion.
#[allow(non_camel_case_types)]
pub type printf_function =
    Option<unsafe extern "C" fn(*mut FILE, *const printf_info, *const *const c_void) -> c_int>;
/// Arginfo callback with size.
#[allow(non_camel_case_types)]
pub type printf_arginfo_size_function =
    Option<unsafe extern "C" fn(*const printf_info, size_t, *mut c_int, *mut c_int) -> c_int>;
/// Legacy arginfo callback.
#[allow(non_camel_case_types)]
pub type printf_arginfo_function =
    Option<unsafe extern "C" fn(*const printf_info, size_t, *mut c_int) -> c_int>;
/// Custom `va_arg` fetcher (`va_list *` as opaque pointer).
#[allow(non_camel_case_types)]
pub type printf_va_arg_function = Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>;

/// Codes returned by `parse_printf_format`.
pub const PA_INT: c_int = 0;
/// `char` promoted to `int`.
pub const PA_CHAR: c_int = 1;
/// Wide character.
pub const PA_WCHAR: c_int = 2;
/// `const char *`.
pub const PA_STRING: c_int = 3;
/// `const wchar_t *`.
pub const PA_WSTRING: c_int = 4;
/// `void *`.
pub const PA_POINTER: c_int = 5;
/// `float`.
pub const PA_FLOAT: c_int = 6;
/// `double`.
pub const PA_DOUBLE: c_int = 7;
/// First user type slot.
pub const PA_LAST: c_int = 8;
/// Long-long / long-double flag bit.
pub const PA_FLAG_LONG_LONG: c_int = 1 << 8;
/// Long flag bit.
pub const PA_FLAG_LONG: c_int = 1 << 9;
/// Short flag bit.
pub const PA_FLAG_SHORT: c_int = 1 << 10;
/// Pointer flag bit.
pub const PA_FLAG_PTR: c_int = 1 << 11;

/// Registers a custom printf specifier (`register_printf_specifier(3)`).
///
/// # Safety
///
/// Callbacks must remain valid for the process lifetime.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_specifier(
    _spec: c_int,
    _func: printf_function,
    _arginfo: printf_arginfo_size_function,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Obsolete custom specifier registration (`register_printf_function(3)`).
///
/// # Safety
///
/// See [`register_printf_specifier`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_function(
    _spec: c_int,
    _func: printf_function,
    _arginfo: printf_arginfo_function,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Registers a custom modifier sequence (`register_printf_modifier(3)`).
///
/// # Safety
///
/// `str` must be a NUL-terminated wide string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_modifier(_str: *const wchar_t) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Registers a custom `va_arg` type (`register_printf_type(3)`).
///
/// # Safety
///
/// `fct` must remain valid for the process lifetime.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_type(_fct: printf_va_arg_function) -> c_int {
    set_errno(ENOSYS);
    -1
}

fn push_type(argtypes: &mut [c_int], n: usize, count: &mut usize, ty: c_int) {
    if *count < n {
        argtypes[*count] = ty;
    }
    *count += 1;
}

/// Parses a printf format into argument types (`parse_printf_format(3)`).
///
/// # Safety
///
/// `fmt` NUL-terminated; `argtypes` writable for `n` ints when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn parse_printf_format(
    fmt: *const c_char,
    n: size_t,
    argtypes: *mut c_int,
) -> size_t {
    // SAFETY: null or NUL-terminated.
    let Some(bytes) = (unsafe { cstr(fmt) }) else {
        return 0;
    };
    let slice = if argtypes.is_null() || n == 0 {
        &mut [][..]
    } else {
        // SAFETY: `argtypes` writable for `n` ints.
        unsafe { core::slice::from_raw_parts_mut(argtypes, n) }
    };
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i < bytes.len() && bytes[i] == b'%' {
            i += 1;
            continue;
        }
        let mut longish = 0u8;
        let mut shortish = 0u8;
        while i < bytes.len() {
            match bytes[i] {
                b'-' | b'+' | b' ' | b'#' | b'0' | b'\'' | b'I' => i += 1,
                b'*' => {
                    push_type(slice, n, &mut count, PA_INT);
                    i += 1;
                }
                b'.' => {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'*' {
                        push_type(slice, n, &mut count, PA_INT);
                        i += 1;
                    }
                }
                b'0'..=b'9' => i += 1,
                b'h' => {
                    shortish = shortish.saturating_add(1);
                    i += 1;
                }
                b'l' => {
                    longish = longish.saturating_add(1);
                    i += 1;
                }
                b'L' | b'q' | b'j' | b'z' | b't' => {
                    longish = 2;
                    i += 1;
                }
                _ => break,
            }
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;
        let mut ty = match spec {
            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' | b'c' => {
                if spec == b'c' && longish > 0 {
                    PA_WCHAR
                } else if shortish > 0 {
                    PA_CHAR
                } else {
                    PA_INT
                }
            }
            b's' => {
                if longish > 0 {
                    PA_WSTRING
                } else {
                    PA_STRING
                }
            }
            b'p' => PA_POINTER,
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                if longish > 0 {
                    PA_DOUBLE | PA_FLAG_LONG_LONG
                } else {
                    PA_DOUBLE
                }
            }
            b'n' => PA_INT | PA_FLAG_PTR,
            _ => PA_INT,
        };
        if longish >= 2 && matches!(spec, b'd' | b'i' | b'o' | b'u' | b'x' | b'X') {
            ty |= PA_FLAG_LONG_LONG;
        } else if longish == 1 && matches!(spec, b'd' | b'i' | b'o' | b'u' | b'x' | b'X') {
            ty |= PA_FLAG_LONG;
        }
        push_type(slice, n, &mut count, ty);
    }
    count
}

/// Abbreviated floating printf handler (`printf_size(3)`).
///
/// # Safety
///
/// Pointers follow the GNU printf-handler contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn printf_size(
    _fp: *mut FILE,
    _info: *const printf_info,
    _args: *const *const c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Arginfo for [`printf_size`] (`printf_size_info(3)`).
///
/// # Safety
///
/// `argtypes` writable for at least one `int` when `n > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn printf_size_info(
    _info: *const printf_info,
    n: size_t,
    argtypes: *mut c_int,
) -> c_int {
    if n == 0 || argtypes.is_null() {
        return -1;
    }
    // SAFETY: writable.
    unsafe { *argtypes = PA_DOUBLE };
    1
}

/// Internal floating-point formatter (`__printf_fp`).
///
/// # Safety
///
/// glibc-internal calling convention; unused fields ignored.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __printf_fp(
    _fp: *mut FILE,
    _info: *const printf_info,
    _args: *const *const c_void,
) -> c_int {
    set_errno(ENOSYS);
    -1
}
