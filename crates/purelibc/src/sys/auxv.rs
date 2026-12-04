//! Auxiliary vector (`<sys/auxv.h>`).
//!
//! The kernel passes the auxiliary vector on the initial stack, after the environment.
//! It is a list of `(type, value)` word pairs ended by an `AT_NULL` entry. The C
//! runtime records where it is, and `getauxval` looks entries up.

use core::ffi::c_ulong;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::errno::{ENOENT, set_errno};

/// End of the auxiliary vector.
pub const AT_NULL: c_ulong = 0;
/// System page size.
pub const AT_PAGESZ: c_ulong = 6;
/// Architecture-dependent hardware capabilities (`AT_HWCAP`).
pub const AT_HWCAP: c_ulong = 16;
/// Second word of hardware capabilities (`AT_HWCAP2`).
pub const AT_HWCAP2: c_ulong = 26;

/// Upper bound on entries read, so a malformed vector cannot make `getauxval` run away.
/// The Linux kernel provides well under this many entries.
const MAX_ENTRIES: usize = 256;

/// Start of the auxiliary vector, or null before the C runtime has installed it.
static AUXV: AtomicPtr<c_ulong> = AtomicPtr::new(core::ptr::null_mut());

/// Records where the auxiliary vector lives. Called once by the C runtime, before `main`.
///
/// # Safety
///
/// `auxv` must point to the kernel's auxiliary vector, which stays valid for the life
/// of the process.
#[cfg(feature = "crt")]
pub(crate) unsafe fn install(auxv: *const c_ulong) {
    AUXV.store(auxv.cast_mut(), Ordering::Release);
}

/// Returns the value of the auxiliary-vector entry with type `kind`. Returns `0` and
/// sets `errno` to `ENOENT` if there is no such entry.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getauxval(kind: c_ulong) -> c_ulong {
    let base = AUXV.load(Ordering::Acquire);
    if base.is_null() {
        set_errno(ENOENT);
        return 0;
    }
    for index in 0..MAX_ENTRIES {
        // SAFETY: `install` recorded a kernel-provided vector, so both words of each
        // entry up to `AT_NULL` are readable. `MAX_ENTRIES` bounds the scan.
        let (entry_type, value) =
            unsafe { (base.add(2 * index).read(), base.add(2 * index + 1).read()) };
        if entry_type == AT_NULL {
            break;
        }
        if entry_type == kind {
            return value;
        }
    }
    set_errno(ENOENT);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getauxval_reports_absence_when_no_vector_is_installed() {
        let _serial = crate::errno_test_guard();
        crate::errno::set_errno(0);
        assert_eq!(getauxval(AT_PAGESZ), 0);
        // SAFETY: reading the errno cell this thread just wrote.
        let errno_now = unsafe { *crate::errno::__errno_location() };
        assert_eq!(errno_now, ENOENT);
    }
}
