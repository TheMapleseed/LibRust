//! Netgroup database ABI (`setnetgrent` / `getnetgrent` / `innetgr`).
//!
//! Enumeration is empty until a full NIS/netgroup backend lands; lookups report
//! "not a member" rather than failing the link.

use core::ffi::c_char;
use core::ptr::null_mut;

use crate::errno::{EINVAL, set_errno};
use crate::ffi::SyncCell;
use crate::sync::SpinLock;
use crate::types::size_t;

static NG_LOCK: SpinLock<()> = SpinLock::new(());
static NG_OPEN: SyncCell<bool> = SyncCell::new(false);

/// Starts enumeration of `netgroup` (`setnetgrent(3)`).
///
/// # Safety
///
/// `netgroup` must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setnetgrent(netgroup: *const c_char) -> core::ffi::c_int {
    if netgroup.is_null() {
        set_errno(EINVAL);
        return 0;
    }
    let _g = NG_LOCK.lock();
    // SAFETY: guarded.
    unsafe { *NG_OPEN.as_ptr() = true };
    1
}

/// Ends netgroup enumeration (`endnetgrent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endnetgrent() {
    let _g = NG_LOCK.lock();
    // SAFETY: guarded.
    unsafe { *NG_OPEN.as_ptr() = false };
}

/// Next netgroup triple (`getnetgrent(3)`); always exhausted.
///
/// # Safety
///
/// Output pointers must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getnetgrent(
    hostp: *mut *mut c_char,
    userp: *mut *mut c_char,
    domainp: *mut *mut c_char,
) -> core::ffi::c_int {
    if !hostp.is_null() {
        // SAFETY: writable.
        unsafe { *hostp = null_mut() };
    }
    if !userp.is_null() {
        // SAFETY: writable.
        unsafe { *userp = null_mut() };
    }
    if !domainp.is_null() {
        // SAFETY: writable.
        unsafe { *domainp = null_mut() };
    }
    0
}

/// Reentrant next netgroup triple (`getnetgrent_r(3)`); always exhausted.
///
/// # Safety
///
/// Output pointers and `buffer` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getnetgrent_r(
    hostp: *mut *mut c_char,
    userp: *mut *mut c_char,
    domainp: *mut *mut c_char,
    _buffer: *mut c_char,
    _buflen: size_t,
) -> core::ffi::c_int {
    // SAFETY: same contract as `getnetgrent`.
    unsafe { getnetgrent(hostp, userp, domainp) }
}

/// Membership test (`innetgr(3)`); always false without a backend.
///
/// # Safety
///
/// Pointers, when non-null, must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn innetgr(
    _netgroup: *const c_char,
    _host: *const c_char,
    _user: *const c_char,
    _domain: *const c_char,
) -> core::ffi::c_int {
    0
}
