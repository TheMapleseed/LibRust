//! Loadable kernel module management (`init_module(2)`, `delete_module(2)`).

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};

use pure_syscall::{nr, syscall2, syscall3};

/// Loads the ELF module image `module_image` of `len` bytes (`init_module(2)`).
///
/// # Safety
///
/// `module_image` must point to `len` readable bytes and `param_values` to a
/// NUL-terminated parameter string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn init_module(
    module_image: *mut c_void,
    len: c_ulong,
    param_values: *const c_char,
) -> c_int {
    // SAFETY: kernel validates the image buffer and parameter string.
    crate::ret_c_int(unsafe {
        syscall3(
            nr::INIT_MODULE,
            module_image as usize,
            len as usize,
            param_values as usize,
        )
    })
}

/// Unloads the kernel module `name` (`delete_module(2)`).
///
/// # Safety
///
/// `name` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn delete_module(name: *const c_char, flags: c_uint) -> c_int {
    // SAFETY: kernel validates the module name.
    crate::ret_c_int(unsafe { syscall2(nr::DELETE_MODULE, name as usize, flags as usize) })
}
