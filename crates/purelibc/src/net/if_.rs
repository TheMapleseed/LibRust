//! Network interface name/index conversion (`<net/if.h>`).

use core::ffi::{c_char, c_int, c_uint, c_ulong};
use core::ptr::null_mut;

pub use purelibc_core::net::IF_NAMESIZE;

use crate::errno::{EFAULT, ENODEV, ENXIO, set_errno};
use crate::ffi::cstr;
use crate::sys::ioctl::ioctl;
use crate::sys::socket::{AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, socket};
use crate::unistd::close;

const SIOCGIFNAME: c_ulong = 0x8910;
const SIOCGIFINDEX: c_ulong = 0x8933;

#[repr(C)]
#[derive(Clone, Copy)]
union Ifru {
    ivalue: c_int,
    raw: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ifreq {
    ifr_name: [u8; IF_NAMESIZE],
    ifr_ifru: Ifru,
}

impl Default for Ifreq {
    fn default() -> Self {
        Self {
            ifr_name: [0; IF_NAMESIZE],
            ifr_ifru: Ifru { raw: [0; 24] },
        }
    }
}

const _: () = assert!(core::mem::size_of::<Ifreq>() == 40);

/// Maps network interface name `ifname` to its interface index (`if_nametoindex(3)`).
///
/// # Safety
///
/// `ifname` must point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn if_nametoindex(ifname: *const c_char) -> c_uint {
    // SAFETY: `ifname` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(ifname) }) else {
        set_errno(ENODEV);
        return 0;
    };
    if bytes.is_empty() || bytes.len() >= IF_NAMESIZE {
        set_errno(ENODEV);
        return 0;
    }
    let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return 0;
    }
    let mut req = Ifreq::default();
    req.ifr_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: `req` is valid `struct ifreq` on stack.
    let rc = unsafe { ioctl(fd, SIOCGIFINDEX, &raw mut req) };
    let saved = crate::errno::get_errno();
    // SAFETY: `fd` was opened above.
    let _ = unsafe { close(fd) };
    if rc < 0 {
        set_errno(if saved == ENODEV { ENODEV } else { saved });
        return 0;
    }
    // SAFETY: `SIOCGIFINDEX` writes `ifr_ifindex: c_int` into `ifr_ifru.ivalue`.
    unsafe { req.ifr_ifru.ivalue as c_uint }
}

/// Maps network interface index `ifindex` to its name inside `ifname` (`if_indextoname(3)`).
///
/// # Safety
///
/// `ifname` must be writable for at least `IF_NAMESIZE` (16) bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char {
    if ifname.is_null() {
        set_errno(EFAULT);
        return null_mut();
    }
    if ifindex == 0 {
        set_errno(ENXIO);
        return null_mut();
    }
    let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return null_mut();
    }
    let mut req = Ifreq {
        ifr_ifru: Ifru {
            ivalue: ifindex as c_int,
        },
        ..Ifreq::default()
    };
    // SAFETY: `req` is valid `struct ifreq` on stack.
    let rc = unsafe { ioctl(fd, SIOCGIFNAME, &raw mut req) };
    let saved = crate::errno::get_errno();
    // SAFETY: `fd` was opened above.
    let _ = unsafe { close(fd) };
    if rc < 0 {
        set_errno(if saved == ENODEV { ENXIO } else { saved });
        return null_mut();
    }
    // SAFETY: `ifname` is writable for `IF_NAMESIZE` bytes and `req.ifr_name` is NUL-terminated.
    unsafe {
        core::ptr::copy_nonoverlapping(req.ifr_name.as_ptr().cast::<c_char>(), ifname, IF_NAMESIZE);
    }
    ifname
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn loopback_interface_index_and_name_round_trip() {
        // SAFETY: literal is NUL-terminated.
        let idx = unsafe { if_nametoindex(c"lo".as_ptr()) };
        assert!(idx > 0);
        let mut buf = [0 as c_char; IF_NAMESIZE];
        // SAFETY: `buf` has `IF_NAMESIZE` writable bytes.
        let p = unsafe { if_indextoname(idx, buf.as_mut_ptr()) };
        assert!(!p.is_null());
        // SAFETY: `p` is NUL-terminated.
        assert_eq!(unsafe { CStr::from_ptr(p) }.to_str().expect("utf8"), "lo");
    }
}
