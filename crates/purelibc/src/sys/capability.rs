//! Kernel capability get/set (`<sys/capability.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall2};

/// Kernel user-space capability header (`cap_user_header_t`).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct __user_cap_header_struct {
    /// Capability ABI version.
    pub version: u32,
    /// Target process id (`0` = calling process).
    pub pid: c_int,
}

/// Kernel user-space capability data (`cap_user_data_t`).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct __user_cap_data_struct {
    /// Effective capability set.
    pub effective: u32,
    /// Permitted capability set.
    pub permitted: u32,
    /// Inheritable capability set.
    pub inheritable: u32,
}

/// Pointer to a capability header.
#[allow(non_camel_case_types)]
pub type cap_user_header_t = *mut __user_cap_header_struct;
/// Pointer to capability data words.
#[allow(non_camel_case_types)]
pub type cap_user_data_t = *mut __user_cap_data_struct;

/// Linux capability ABI version 3.
pub const _LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
/// Number of `u32` words in version-3 capability sets.
pub const _LINUX_CAPABILITY_U32S_3: usize = 2;

/// Reads process capabilities (`capget(2)`).
///
/// # Safety
///
/// `hdrp` must be valid; `datap` null or writable for the versioned data array.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn capget(hdrp: cap_user_header_t, datap: cap_user_data_t) -> c_int {
    // SAFETY: kernel validates header/data pointers against the version field.
    crate::ret_c_int(unsafe { syscall2(nr::CAPGET, hdrp as usize, datap as usize) })
}

/// Sets process capabilities (`capset(2)`).
///
/// # Safety
///
/// `hdrp` must be valid; `datap` must be readable for the versioned data array.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn capset(hdrp: cap_user_header_t, datap: cap_user_data_t) -> c_int {
    // SAFETY: kernel validates header/data pointers against the version field.
    crate::ret_c_int(unsafe { syscall2(nr::CAPSET, hdrp as usize, datap as usize) })
}
