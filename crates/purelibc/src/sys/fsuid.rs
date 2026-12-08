//! File system user and group IDs (`<sys/fsuid.h>`).

use core::ffi::c_int;

use pure_syscall::{nr, syscall1};

use crate::types::{gid_t, uid_t};

/// Sets the user ID used for file system checks and returns the previous one
/// (`setfsuid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setfsuid(uid: uid_t) -> c_int {
    // SAFETY: `setfsuid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SETFSUID, uid as usize) })
}

/// Sets the group ID used for file system checks and returns the previous one
/// (`setfsgid(2)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setfsgid(gid: gid_t) -> c_int {
    // SAFETY: `setfsgid` takes no pointer arguments.
    crate::ret_c_int(unsafe { syscall1(nr::SETFSGID, gid as usize) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn querying_with_invalid_id_reports_current() {
        let current = crate::unistd::geteuid();
        assert_eq!(setfsuid(uid_t::MAX) as uid_t, current);
        assert_eq!(setfsgid(gid_t::MAX) as gid_t, crate::unistd::getegid());
    }
}
