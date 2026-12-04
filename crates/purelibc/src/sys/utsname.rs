//! System identification (`<sys/utsname.h>`).

#![allow(non_camel_case_types)]

use core::ffi::c_int;

use pure_syscall::{nr, syscall1};
pub use purelibc_core::types::utsname;

use crate::errno::EFAULT;

/// Populates `buf` with kernel system information (`uname(2)`).
///
/// # Safety
///
/// `buf` must be valid for writes of one `struct utsname`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn uname(buf: *mut utsname) -> c_int {
    if buf.is_null() {
        crate::errno::set_errno(EFAULT);
        return -1;
    }
    // SAFETY: `buf` is non-null and caller guarantees it is writable for `size_of::<utsname>()`.
    let raw = unsafe { syscall1(nr::UNAME, buf as usize) };
    crate::ret_c_int(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uname_reports_linux() {
        // SAFETY: all-zero `utsname` is valid.
        let mut info: utsname = unsafe { core::mem::zeroed() };
        // SAFETY: `info` is live and writable.
        assert_eq!(unsafe { uname(&mut info) }, 0);
        // SAFETY: `uname(2)` guarantees NUL termination in each 65-byte field.
        let sysname = unsafe { core::ffi::CStr::from_ptr(info.sysname.as_ptr()) };
        assert_eq!(sysname.to_bytes(), b"Linux");
    }
}
