//! IPv6 hop-by-hop / routing header helpers (`inet6_opt_*`, `inet6_rth_*`).

use core::ffi::{c_int, c_uint, c_void};
use core::ptr::null_mut;

use crate::errno::{EINVAL, ENOSYS, set_errno};
use crate::types::socklen_t;

fn fail() -> c_int {
    set_errno(ENOSYS);
    -1
}

/// Initializes an IPv6 options buffer (`inet6_opt_init`).
///
/// # Safety
///
/// `extbuf` must be null or writable for `extlen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_init(extbuf: *mut c_void, extlen: socklen_t) -> c_int {
    if extbuf.is_null() {
        return 2; // minimum header length query
    }
    if extlen < 2 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: write a minimal empty options header.
    unsafe {
        *extbuf.cast::<u8>() = 0;
        *extbuf.cast::<u8>().add(1) = 0;
    }
    2
}

/// Appends an option (`inet6_opt_append`); stubbed.
///
/// # Safety
///
/// Buffer/offset pointers follow RFC 3542.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_append(
    _extbuf: *mut c_void,
    _extlen: socklen_t,
    _offset: c_int,
    _type_: u8,
    _len: socklen_t,
    _align: c_uint,
    _databufp: *mut *mut c_void,
) -> c_int {
    fail()
}

/// Finishes an options buffer (`inet6_opt_finish`); stubbed.
///
/// # Safety
///
/// `extbuf` must match a prior `inet6_opt_init` buffer when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_finish(
    _extbuf: *mut c_void,
    _extlen: socklen_t,
    _offset: c_int,
) -> c_int {
    fail()
}

/// Sets option bytes (`inet6_opt_set_val`); stubbed.
///
/// # Safety
///
/// `databuf`/`val` follow RFC 3542.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_set_val(
    _databuf: *mut c_void,
    _offset: c_int,
    _val: *mut c_void,
    _vallen: socklen_t,
) -> c_int {
    fail()
}

/// Next option (`inet6_opt_next`); stubbed.
///
/// # Safety
///
/// Pointers follow RFC 3542.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_next(
    _extbuf: *const c_void,
    _extlen: socklen_t,
    _offset: c_int,
    _typep: *mut u8,
    _lenp: *mut socklen_t,
    _databufp: *mut *mut c_void,
) -> c_int {
    -1
}

/// Finds an option (`inet6_opt_find`); stubbed.
///
/// # Safety
///
/// Pointers follow RFC 3542.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_find(
    _extbuf: *const c_void,
    _extlen: socklen_t,
    _offset: c_int,
    _type_: u8,
    _lenp: *mut socklen_t,
    _databufp: *mut *mut c_void,
) -> c_int {
    -1
}

/// Reads option bytes (`inet6_opt_get_val`); stubbed.
///
/// # Safety
///
/// Pointers follow RFC 3542.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_get_val(
    _databuf: *const c_void,
    _offset: c_int,
    _val: *mut c_void,
    _vallen: socklen_t,
) -> c_int {
    fail()
}

/// Legacy option space (`inet6_option_space`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inet6_option_space(_nbytes: c_int) -> c_int {
    fail()
}

/// Legacy option init (`inet6_option_init`); stubbed.
///
/// # Safety
///
/// Pointers follow the deprecated RFC 2292 API.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_init(
    _bp: *mut c_void,
    _pktp: *mut *mut c_void,
    _type_: c_int,
) -> c_int {
    fail()
}

/// Legacy option append (`inet6_option_append`); stubbed.
///
/// # Safety
///
/// Pointers follow the deprecated RFC 2292 API.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_append(
    _bp: *mut c_void,
    _typep: *const u8,
    _len: c_int,
    _align: c_int,
) -> c_int {
    fail()
}

/// Legacy option alloc (`inet6_option_alloc`); stubbed.
///
/// # Safety
///
/// Pointers follow the deprecated RFC 2292 API.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_alloc(
    _bp: *mut c_void,
    _len: c_int,
    _align: c_int,
    _pad: c_int,
) -> *mut u8 {
    set_errno(ENOSYS);
    null_mut()
}

/// Legacy option next (`inet6_option_next`); stubbed.
///
/// # Safety
///
/// Pointers follow the deprecated RFC 2292 API.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_next(_bp: *const c_void, _tptrp: *mut *mut u8) -> c_int {
    -1
}

/// Legacy option find (`inet6_option_find`); stubbed.
///
/// # Safety
///
/// Pointers follow the deprecated RFC 2292 API.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_find(
    _bp: *const c_void,
    _tptrp: *mut *mut u8,
    _type_: c_int,
) -> c_int {
    -1
}

/// Routing header space (`inet6_rth_space`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inet6_rth_space(_type_: c_int, _segments: c_int) -> socklen_t {
    0
}

/// Routing header init (`inet6_rth_init`); stubbed.
///
/// # Safety
///
/// `bp` must be writable for `bp_len` when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_init(
    _bp: *mut c_void,
    _bp_len: socklen_t,
    _type_: c_int,
    _segments: c_int,
) -> *mut c_void {
    set_errno(ENOSYS);
    null_mut()
}

/// Routing header add (`inet6_rth_add`); stubbed.
///
/// # Safety
///
/// Pointers follow RFC 3542.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_add(_bp: *mut c_void, _addr: *const c_void) -> c_int {
    fail()
}

/// Routing header reverse (`inet6_rth_reverse`); stubbed.
///
/// # Safety
///
/// Pointers follow RFC 3542.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_reverse(_in: *const c_void, _out: *mut c_void) -> c_int {
    fail()
}

/// Routing header segment count (`inet6_rth_segments`).
///
/// # Safety
///
/// `bp` must be a readable routing header when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_segments(_bp: *const c_void) -> c_int {
    -1
}

/// Routing header address at index (`inet6_rth_getaddr`).
///
/// # Safety
///
/// `bp` must be a readable routing header when non-null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_getaddr(_bp: *const c_void, _index: c_int) -> *mut c_void {
    null_mut()
}
