//! Process profiling stubs (`profil(3)`, `monstartup`, gprof hooks).

use core::ffi::{c_int, c_uint, c_ushort, c_void};

use crate::types::size_t;

/// Enables PC sampling into `sample_buffer` (`profil(3)`).
///
/// Purelibc accepts the call and reports success without sampling.
///
/// # Safety
///
/// `sample_buffer` must be writable for `size` bytes when non-null and `size > 0`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn profil(
    _sample_buffer: *mut c_ushort,
    _size: size_t,
    _offset: size_t,
    _scale: c_uint,
) -> c_int {
    0
}

/// Multi-section profiling stub (`sprofil(3)`); always succeeds.
///
/// # Safety
///
/// Pointer arguments follow the Solaris/glibc `sprofil` contract when used.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn sprofil(
    _profp: *mut c_void,
    _profcnt: c_int,
    _tvp: *mut c_void,
    _flags: c_uint,
) -> c_int {
    0
}

/// Starts gprof-style profiling (`monstartup(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn monstartup(_lowpc: usize, _highpc: usize) {}

/// Controls gprof profiling (`moncontrol(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn moncontrol(_mode: c_int) {}

/// Ends gprof profiling (`_mcleanup`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn _mcleanup() {}

/// gprof mcount hook (`mcount` / `_mcount`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn mcount() {}

/// Instrumentation function-enter hook (`__cyg_profile_func_enter`).
///
/// # Safety
///
/// Pointers are caller-provided call-site addresses.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cyg_profile_func_enter(_this_fn: *mut c_void, _call_site: *mut c_void) {}

/// Instrumentation function-exit hook (`__cyg_profile_func_exit`).
///
/// # Safety
///
/// Pointers are caller-provided call-site addresses.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __cyg_profile_func_exit(_this_fn: *mut c_void, _call_site: *mut c_void) {}

/// `-pg` function-entry hook (`__fentry__`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __fentry__() {}

/// Returns a nominal profiling timer frequency (`__profile_frequency`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __profile_frequency() -> c_int {
    100
}

c_function_alias! {
    "__monstartup" => monstartup,
    "_mcount" => mcount,
}
