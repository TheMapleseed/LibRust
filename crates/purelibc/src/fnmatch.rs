//! Shell wildcard filename pattern matching (`<fnmatch.h>`).

use core::ffi::{c_char, c_int};

pub use purelibc_core::pattern::{
    FNM_CASEFOLD, FNM_NOESCAPE, FNM_NOMATCH, FNM_PATHNAME, FNM_PERIOD, fnmatch_slice,
};

use crate::ffi::cstr;

/// Matches `string` against shell wildcard `pattern` (`fnmatch(3)`).
///
/// Returns `0` on match, `FNM_NOMATCH` otherwise.
///
/// # Safety
///
/// `pattern` and `string` must be NUL-terminated C strings.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn fnmatch(
    pattern: *const c_char,
    string: *const c_char,
    flags: c_int,
) -> c_int {
    // SAFETY: `pattern` and `string` are null or NUL-terminated per caller contract.
    let (Some(pat), Some(txt)) = (unsafe { cstr(pattern) }, unsafe { cstr(string) }) else {
        return FNM_NOMATCH;
    };
    if fnmatch_slice(pat, txt, flags) {
        0
    } else {
        FNM_NOMATCH
    }
}
