//! Interfaces the GNU C Library provides on Linux only as stubs, listed as
//! `__stub_<name>` in `<gnu/stubs.h>`. Linux has no system call behind them,
//! so each validates its arguments the way glibc does and then fails with
//! `ENOSYS`.

use core::ffi::{c_char, c_int, c_ulong, c_void};

use crate::errno::{EINVAL, ENOSYS, set_errno};

fn fail(errno: c_int) -> c_int {
    set_errno(errno);
    -1
}

/// Sets BSD file flags on `file` (`chflags`); not supported on Linux.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn chflags(file: *const c_char, _flags: c_ulong) -> c_int {
    fail(if file.is_null() { EINVAL } else { ENOSYS })
}

/// Sets BSD file flags on descriptor `fd` (`fchflags`); not supported on Linux.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn fchflags(fd: c_int, _flags: c_ulong) -> c_int {
    fail(if fd < 0 { EINVAL } else { ENOSYS })
}

/// Reads Version 7 terminal parameters (`gtty`); not supported on Linux.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gtty(_fd: c_int, params: *mut c_void) -> c_int {
    fail(if params.is_null() { EINVAL } else { ENOSYS })
}

/// Sets Version 7 terminal parameters (`stty`); not supported on Linux.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn stty(_fd: c_int, params: *const c_void) -> c_int {
    fail(if params.is_null() { EINVAL } else { ENOSYS })
}

/// Revokes access to a terminal (`revoke`); not supported on Linux.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn revoke(_file: *const c_char) -> c_int {
    fail(ENOSYS)
}

/// Sets the session login name (`setlogin`); not supported on Linux.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setlogin(_name: *const c_char) -> c_int {
    fail(ENOSYS)
}

/// Returns from a BSD signal handler (`sigreturn`); not supported on Linux,
/// where the kernel's signal trampoline performs the return.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sigreturn(_context: *mut c_void) -> c_int {
    fail(ENOSYS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::get_errno;

    #[test]
    fn stubs_report_einval_then_enosys_like_glibc() {
        let _guard = crate::errno_test_guard();
        let mut params = 0u64;
        let p: *mut c_void = (&raw mut params).cast();
        let check = |ret: c_int, errno: c_int| {
            assert_eq!(ret, -1);
            assert_eq!(get_errno(), errno);
        };
        check(chflags(core::ptr::null(), 0), EINVAL);
        check(chflags(c"/".as_ptr(), 0), ENOSYS);
        check(fchflags(-1, 0), EINVAL);
        check(fchflags(0, 0), ENOSYS);
        check(gtty(0, core::ptr::null_mut()), EINVAL);
        check(gtty(0, p), ENOSYS);
        check(stty(0, core::ptr::null()), EINVAL);
        check(stty(0, p), ENOSYS);
        check(revoke(c"/dev/tty".as_ptr()), ENOSYS);
        check(setlogin(c"root".as_ptr()), ENOSYS);
        check(sigreturn(core::ptr::null_mut()), ENOSYS);
    }
}
