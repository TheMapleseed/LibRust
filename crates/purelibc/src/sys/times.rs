//! Process times (`<sys/times.h>`).

use pure_syscall::{decode, nr, syscall1};

use crate::errno::set_errno;
use crate::types::c_long;

/// Process and waited-child CPU time accounting (`struct tms`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct tms {
    /// User CPU time.
    pub tms_utime: c_long,
    /// System CPU time.
    pub tms_stime: c_long,
    /// User CPU time of waited-for children.
    pub tms_cutime: c_long,
    /// System CPU time of waited-for children.
    pub tms_cstime: c_long,
}

/// Stores process and child CPU times in `buf` (`times(2)`).
///
/// # Safety
///
/// `buf` must be null or valid for writes of one `tms`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn times(buf: *mut tms) -> c_long {
    // SAFETY: kernel validates `buf` and returns `EFAULT` on invalid pointers.
    let raw = unsafe { syscall1(nr::TIMES, buf as usize) };
    match decode(raw) {
        Ok(v) => v as c_long,
        Err(err) => {
            set_errno(err.0);
            -1
        }
    }
}
