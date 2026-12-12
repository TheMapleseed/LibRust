//! Network interface address enumeration (`<ifaddrs.h>`).

use core::ffi::{c_char, c_int, c_uchar, c_uint, c_ulong, c_ushort, c_void};
use core::mem::size_of;
use core::ptr::{self, null_mut};

use purelibc_core::net::{AF_INET, IF_NAMESIZE, sockaddr, sockaddr_in};

use crate::errno::{EINVAL, ENOMEM, set_errno};
use crate::malloc::{free, malloc};
use crate::net::if_::{Ifreq, if_nametoindex};
use crate::sys::ioctl::ioctl;
use crate::sys::socket::{SOCK_CLOEXEC, SOCK_DGRAM, socket};
use crate::types::size_t;
use crate::unistd::close;

const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCGIFADDR: c_ulong = 0x8915;
const SIOCGIFDSTADDR: c_ulong = 0x8917;
const SIOCGIFBRDADDR: c_ulong = 0x8919;
const SIOCGIFNETMASK: c_ulong = 0x891b;

const IFF_BROADCAST: c_uint = 1 << 1;
const IFF_POINTOPOINT: c_uint = 1 << 4;

/// One network interface address (`struct ifaddrs`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ifaddrs {
    /// Next entry, or null.
    pub ifa_next: *mut ifaddrs,
    /// Interface name.
    pub ifa_name: *mut c_char,
    /// Interface flags (`SIOCGIFFLAGS`).
    pub ifa_flags: c_uint,
    /// Interface address.
    pub ifa_addr: *mut sockaddr,
    /// Interface netmask.
    pub ifa_netmask: *mut sockaddr,
    /// Broadcast or destination address.
    pub ifa_ifu: IfaIfu,
    /// Address-specific data (unused).
    pub ifa_data: *mut c_void,
}

/// Broadcast / point-to-point destination union of [`ifaddrs`].
#[repr(C)]
#[derive(Clone, Copy)]
pub union IfaIfu {
    /// Broadcast address when `IFF_BROADCAST` is set.
    pub ifu_broadaddr: *mut sockaddr,
    /// Destination address when `IFF_POINTOPOINT` is set.
    pub ifu_dstaddr: *mut sockaddr,
}

#[repr(C)]
struct IfAddrsNode {
    link: ifaddrs,
    name: [c_char; IF_NAMESIZE],
    addr: sockaddr_in,
    netmask: sockaddr_in,
    broad_or_dst: sockaddr_in,
}

fn ioctl_sockaddr(fd: c_int, req: c_ulong, name: &[u8]) -> Option<sockaddr_in> {
    let mut ifr = Ifreq::default();
    let n = name.len().min(IF_NAMESIZE - 1);
    ifr.ifr_name[..n].copy_from_slice(&name[..n]);
    // SAFETY: `ifr` is a valid `struct ifreq` on the stack.
    if unsafe { ioctl(fd, req, &raw mut ifr) } < 0 {
        return None;
    }
    // SAFETY: these ioctls write a `sockaddr_in`-shaped `ifr_addr` into `ifr_ifru`.
    let sa = unsafe { ptr::read_unaligned(ifr.ifr_ifru.raw.as_ptr().cast::<sockaddr_in>()) };
    if sa.sin_family as c_int != AF_INET {
        return None;
    }
    Some(sa)
}

fn ioctl_flags(fd: c_int, name: &[u8]) -> Option<c_uint> {
    let mut ifr = Ifreq::default();
    let n = name.len().min(IF_NAMESIZE - 1);
    ifr.ifr_name[..n].copy_from_slice(&name[..n]);
    // SAFETY: `ifr` is a valid `struct ifreq` on the stack.
    if unsafe { ioctl(fd, SIOCGIFFLAGS, &raw mut ifr) } < 0 {
        return None;
    }
    // SAFETY: `SIOCGIFFLAGS` stores flags in the first `c_short`/`c_int` of `ifr_ifru`.
    Some(unsafe { ifr.ifr_ifru.ivalue as c_uint })
}

/// Builds a linked list of local interface addresses (`getifaddrs(3)`).
///
/// # Safety
///
/// `ifap` must be writable for one `*mut ifaddrs`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getifaddrs(ifap: *mut *mut ifaddrs) -> c_int {
    if ifap.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: clear the out-parameter first, as glibc does.
    unsafe { *ifap = null_mut() };

    let file =
        match crate::owned::OwnedBytes::read_path(c"/proc/net/dev", 8 * 1024, 4 * 1024 * 1024) {
            Ok(f) => f,
            Err(err) => {
                set_errno(err);
                return -1;
            }
        };
    let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return -1;
    }

    let mut head: *mut ifaddrs = null_mut();
    let mut tail: *mut ifaddrs = null_mut();
    let mut ok = true;

    for (line_idx, line) in file.as_slice().split(|&b| b == b'\n').enumerate() {
        if line_idx < 2 {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let mut trimmed = &line[..colon];
        while let Some((&first, rest)) = trimmed.split_first() {
            if first == b' ' || first == b'\t' {
                trimmed = rest;
            } else {
                break;
            }
        }
        if trimmed.is_empty() || trimmed.len() >= IF_NAMESIZE {
            continue;
        }
        let mut name_buf = [0u8; IF_NAMESIZE];
        name_buf[..trimmed.len()].copy_from_slice(trimmed);
        // SAFETY: `name_buf` is NUL-terminated.
        if unsafe { if_nametoindex(name_buf.as_ptr().cast()) } == 0 {
            continue;
        }
        let Some(flags) = ioctl_flags(fd, trimmed) else {
            continue;
        };
        let addr = ioctl_sockaddr(fd, SIOCGIFADDR, trimmed);
        let netmask = ioctl_sockaddr(fd, SIOCGIFNETMASK, trimmed);
        let broad = if (flags & IFF_BROADCAST) != 0 {
            ioctl_sockaddr(fd, SIOCGIFBRDADDR, trimmed)
        } else {
            None
        };
        let dst = if (flags & IFF_POINTOPOINT) != 0 {
            ioctl_sockaddr(fd, SIOCGIFDSTADDR, trimmed)
        } else {
            None
        };

        let node = malloc(size_of::<IfAddrsNode>()).cast::<IfAddrsNode>();
        if node.is_null() {
            ok = false;
            set_errno(ENOMEM);
            break;
        }
        // SAFETY: freshly allocated node storage.
        unsafe {
            ptr::write_bytes(node.cast::<u8>(), 0, size_of::<IfAddrsNode>());
            (*node).link.ifa_next = null_mut();
            (*node).link.ifa_flags = flags;
            (*node).link.ifa_data = null_mut();
            ptr::copy_nonoverlapping(
                name_buf.as_ptr().cast::<c_char>(),
                (*node).name.as_mut_ptr(),
                IF_NAMESIZE,
            );
            (*node).link.ifa_name = (*node).name.as_mut_ptr();
            if let Some(a) = addr {
                (*node).addr = a;
                (*node).link.ifa_addr = (&raw mut (*node).addr).cast::<sockaddr>();
            }
            if let Some(m) = netmask {
                (*node).netmask = m;
                (*node).link.ifa_netmask = (&raw mut (*node).netmask).cast::<sockaddr>();
            }
            if let Some(b) = broad {
                (*node).broad_or_dst = b;
                (*node).link.ifa_ifu.ifu_broadaddr =
                    (&raw mut (*node).broad_or_dst).cast::<sockaddr>();
            } else if let Some(d) = dst {
                (*node).broad_or_dst = d;
                (*node).link.ifa_ifu.ifu_dstaddr =
                    (&raw mut (*node).broad_or_dst).cast::<sockaddr>();
            }
            let link = (&raw mut (*node).link).cast::<ifaddrs>();
            if head.is_null() {
                head = link;
            } else {
                (*tail).ifa_next = link;
            }
            tail = link;
        }
    }

    // SAFETY: `fd` was opened above.
    let _ = unsafe { close(fd) };
    if !ok {
        // SAFETY: free the partial list.
        unsafe { freeifaddrs(head) };
        return -1;
    }
    // SAFETY: `ifap` is writable.
    unsafe { *ifap = head };
    0
}

/// Frees a list returned by [`getifaddrs`] (`freeifaddrs(3)`).
///
/// # Safety
///
/// `ifa` must be null or a list produced by [`getifaddrs`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn freeifaddrs(mut ifa: *mut ifaddrs) {
    while !ifa.is_null() {
        // SAFETY: each node was allocated as an `IfAddrsNode` whose first field is `ifaddrs`.
        let next = unsafe { (*ifa).ifa_next };
        // SAFETY: `ifa` points at the start of an `IfAddrsNode` from `getifaddrs`.
        unsafe { free(ifa.cast()) };
        ifa = next;
    }
}

/// RFC 3484 address-policy cache entry (`struct in6addrinfo`).
#[repr(C)]
pub struct In6AddrInfo {
    /// Flag bits (`in6ai_deprecated` / `in6ai_homeaddress`).
    pub flags: c_uchar,
    /// Prefix length.
    pub prefixlen: c_uchar,
    /// Padding.
    pub _pad: c_ushort,
    /// Interface index.
    pub index: c_uint,
    /// IPv6 address words.
    pub addr: [c_uint; 4],
}

/// Fail-closed IPv4/IPv6 presence probe (`__check_pf`).
///
/// # Safety
///
/// Output pointers must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __check_pf(
    seen_ipv4: *mut bool,
    seen_ipv6: *mut bool,
    in6ai: *mut *mut In6AddrInfo,
    in6ailen: *mut size_t,
) {
    // SAFETY: optional writable outputs per caller contract.
    unsafe {
        if !seen_ipv4.is_null() {
            *seen_ipv4 = false;
        }
        if !seen_ipv6.is_null() {
            *seen_ipv6 = false;
        }
        if !in6ai.is_null() {
            *in6ai = null_mut();
        }
        if !in6ailen.is_null() {
            *in6ailen = 0;
        }
    }
}

/// Free a list from [`__check_pf`] (`__free_in6ai`).
///
/// # Safety
///
/// `in6ai` must be null or a heap block from `__check_pf`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __free_in6ai(in6ai: *mut In6AddrInfo) {
    if !in6ai.is_null() {
        // SAFETY: allocated with `malloc` by a prior `__check_pf` or test stub.
        unsafe { free(in6ai.cast()) };
    }
}

/// Fail-closed native-address probe (`__check_native`).
///
/// # Safety
///
/// `a1_native` / `a2_native` must be null or writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __check_native(
    _a1_index: c_uint,
    a1_native: *mut c_int,
    _a2_index: c_uint,
    a2_native: *mut c_int,
) {
    // SAFETY: optional writable ints.
    unsafe {
        if !a1_native.is_null() {
            *a1_native = 0;
        }
        if !a2_native.is_null() {
            *a2_native = 0;
        }
    }
}
