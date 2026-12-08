//! Multicast source-filter helpers (`get/set(ipv4)sourcefilter`).

use core::ffi::c_int;

use crate::errno::{ENOSYS, set_errno};
use crate::netinet::in_::in_addr;
use crate::sys::socket::sockaddr_storage;
use crate::types::socklen_t;

/// Reads IPv4 multicast source filter (`getipv4sourcefilter(3)`).
///
/// # Safety
///
/// Output pointers must be writable when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getipv4sourcefilter(
    _s: c_int,
    _interface_addr: in_addr,
    _group: in_addr,
    _fmode: *mut u32,
    _numsrc: *mut u32,
    _slist: *mut in_addr,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Sets IPv4 multicast source filter (`setipv4sourcefilter(3)`).
///
/// # Safety
///
/// `slist` readable for `numsrc` addresses when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setipv4sourcefilter(
    _s: c_int,
    _interface_addr: in_addr,
    _group: in_addr,
    _fmode: u32,
    _numsrc: u32,
    _slist: *const in_addr,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Reads a protocol-independent source filter (`getsourcefilter(3)`).
///
/// # Safety
///
/// Pointer arguments follow the glibc contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getsourcefilter(
    _s: c_int,
    _interface_addr: u32,
    _group: *const sockaddr_storage,
    _grouplen: socklen_t,
    _fmode: *mut u32,
    _numsrc: *mut u32,
    _slist: *mut sockaddr_storage,
) -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Sets a protocol-independent source filter (`setsourcefilter(3)`).
///
/// # Safety
///
/// Pointer arguments follow the glibc contract.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn setsourcefilter(
    _s: c_int,
    _interface_addr: u32,
    _group: *const sockaddr_storage,
    _grouplen: socklen_t,
    _fmode: u32,
    _numsrc: u32,
    _slist: *const sockaddr_storage,
) -> c_int {
    set_errno(ENOSYS);
    -1
}
