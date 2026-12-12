//! Internet address manipulation (`<arpa/inet.h>`).

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr::null_mut;

use purelibc_core::net::{
    AF_INET, AF_INET6, INADDR_NONE, format_ipv4, format_ipv6, htonl_u32, htons_u16, ntohl_u32,
    ntohs_u16, parse_ipv4, parse_ipv4_aton, parse_ipv6,
};

use crate::errno::{EAFNOSUPPORT, EINVAL, ENOSPC, set_errno};
use crate::ffi::{SyncCell, cstr};
use crate::netinet::in_::{in_addr, in_addr_t, in6_addr};
use crate::types::{size_t, socklen_t};

#[inline]
fn in6_is_addr_linklocal(a: &in6_addr) -> bool {
    a.s6_addr[0] == 0xfe && (a.s6_addr[1] & 0xc0) == 0x80
}

#[inline]
fn in6_is_addr_mc_nodelocal(a: &in6_addr) -> bool {
    a.s6_addr[0] == 0xff && (a.s6_addr[1] & 0x0f) == 0x01
}

#[inline]
fn in6_is_addr_mc_linklocal(a: &in6_addr) -> bool {
    a.s6_addr[0] == 0xff && (a.s6_addr[1] & 0x0f) == 0x02
}

/// Parses `scope` as an IPv6 scope id for `address` (`__inet6_scopeid_pton`).
///
/// For link-/node-local addresses, `scope` may be an interface name; otherwise
/// (and as a fallback) it must be a decimal interface index.
///
/// # Safety
///
/// `address` and `result` must be valid; `scope` must be a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __inet6_scopeid_pton(
    address: *const in6_addr,
    scope: *const c_char,
    result: *mut u32,
) -> c_int {
    if address.is_null() || scope.is_null() || result.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `address`/`scope`/`result` validated above.
    unsafe {
        let addr = &*address;
        if in6_is_addr_linklocal(addr)
            || in6_is_addr_mc_nodelocal(addr)
            || in6_is_addr_mc_linklocal(addr)
        {
            let number = crate::net::if_::if_nametoindex(scope);
            if number != 0 {
                *result = number;
                return 0;
            }
        }
        let Some(bytes) = cstr(scope) else {
            set_errno(EINVAL);
            return -1;
        };
        if bytes.first().is_some_and(|b| b.is_ascii_digit()) {
            let mut val: u64 = 0;
            let mut i = 0;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                val = val
                    .saturating_mul(10)
                    .saturating_add(u64::from(bytes[i] - b'0'));
                i += 1;
            }
            if i == bytes.len() && val <= u64::from(u32::MAX) {
                *result = val as u32;
                return 0;
            }
        }
    }
    set_errno(EINVAL);
    -1
}

/// Converts 32-bit `hostlong` from host to network byte order (`htonl`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub const extern "C" fn htonl(hostlong: u32) -> u32 {
    htonl_u32(hostlong)
}

/// Converts 16-bit `hostshort` from host to network byte order (`htons`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub const extern "C" fn htons(hostshort: u16) -> u16 {
    htons_u16(hostshort)
}

/// Converts 32-bit `netlong` from network to host byte order (`ntohl`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub const extern "C" fn ntohl(netlong: u32) -> u32 {
    ntohl_u32(netlong)
}

/// Converts 16-bit `netshort` from network to host byte order (`ntohs`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub const extern "C" fn ntohs(netshort: u16) -> u16 {
    ntohs_u16(netshort)
}

/// Parses an IPv4 or IPv6 presentation address string into network byte order (`inet_pton(3)`).
///
/// # Safety
///
/// `src` must point to a NUL-terminated string; `dst` must be writable for `struct in_addr`
/// (`AF_INET`) or `struct in6_addr` (`AF_INET6`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_pton(af: c_int, src: *const c_char, dst: *mut c_void) -> c_int {
    if af != AF_INET && af != AF_INET6 {
        set_errno(EAFNOSUPPORT);
        return -1;
    }
    // SAFETY: `src` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(src) }) else {
        return 0;
    };
    if dst.is_null() {
        return 0;
    }
    match af {
        AF_INET => {
            let Some(octets) = parse_ipv4(bytes) else {
                return 0;
            };
            // SAFETY: `dst` has 4 writable bytes for `in_addr`.
            unsafe { core::ptr::copy_nonoverlapping(octets.as_ptr(), dst.cast::<u8>(), 4) };
            1
        }
        AF_INET6 => {
            let Some(octets) = parse_ipv6(bytes) else {
                return 0;
            };
            // SAFETY: `dst` has 16 writable bytes for `in6_addr`.
            unsafe { core::ptr::copy_nonoverlapping(octets.as_ptr(), dst.cast::<u8>(), 16) };
            1
        }
        _ => unreachable!(),
    }
}

/// Formats a binary IPv4 or IPv6 address into presentation string `dst` (`inet_ntop(3)`).
///
/// # Safety
///
/// `src` must point to a valid `in_addr`/`in6_addr`; `dst` must be writable for `size` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_ntop(
    af: c_int,
    src: *const c_void,
    dst: *mut c_char,
    size: socklen_t,
) -> *const c_char {
    if src.is_null() || dst.is_null() {
        set_errno(ENOSPC);
        return core::ptr::null();
    }
    let cap = size as usize;
    // SAFETY: `dst` is writable for `cap` bytes.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(dst.cast::<u8>(), cap) };
    match af {
        AF_INET => {
            let mut octets = [0u8; 4];
            // SAFETY: `src` holds 4 readable bytes for `in_addr`.
            unsafe { core::ptr::copy_nonoverlapping(src.cast::<u8>(), octets.as_mut_ptr(), 4) };
            if format_ipv4(octets, out_slice).is_none() {
                set_errno(ENOSPC);
                return core::ptr::null();
            }
            dst
        }
        AF_INET6 => {
            let mut octets = [0u8; 16];
            // SAFETY: `src` holds 16 readable bytes for `in6_addr`.
            unsafe { core::ptr::copy_nonoverlapping(src.cast::<u8>(), octets.as_mut_ptr(), 16) };
            if format_ipv6(&octets, out_slice).is_none() {
                set_errno(ENOSPC);
                return core::ptr::null();
            }
            dst
        }
        _ => {
            set_errno(EAFNOSUPPORT);
            core::ptr::null()
        }
    }
}

/// Parses permissive IPv4 notation into `*inp` (`inet_aton(3)`).
///
/// # Safety
///
/// `cp` must point to a NUL-terminated string; `inp` may be null or writable for `in_addr`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_aton(cp: *const c_char, inp: *mut in_addr) -> c_int {
    // SAFETY: `cp` is null or NUL-terminated per caller contract.
    let Some(bytes) = (unsafe { cstr(cp) }) else {
        return 0;
    };
    let Some(octets) = parse_ipv4_aton(bytes) else {
        return 0;
    };
    if !inp.is_null() {
        // SAFETY: `inp` is writable for `in_addr`.
        unsafe { (*inp).s_addr = u32::from_ne_bytes(octets) };
    }
    1
}

/// `inet_aton` that requires the entire string to be consumed (`__inet_aton_exact`).
///
/// Same permissive syntax as [`inet_aton`] (hex/octal/shorthand); unlike a
/// partial parse, any trailing junk fails.
///
/// # Safety
///
/// `cp` must be NUL-terminated; `inp` may be null or writable for `in_addr`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_aton_exact(cp: *const c_char, inp: *mut in_addr) -> c_int {
    // SAFETY: same contract as `inet_aton`; `parse_ipv4_aton` consumes all bytes.
    unsafe { inet_aton(cp, inp) }
}

/// Length-bounded `inet_pton` (`__inet_pton_length`).
///
/// # Safety
///
/// `src` must be readable for `srclen` bytes; `dst` writable for the address size.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_pton_length(
    af: c_int,
    src: *const c_char,
    srclen: size_t,
    dst: *mut c_void,
) -> c_int {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    if af != AF_INET && af != AF_INET6 {
        set_errno(EAFNOSUPPORT);
        return -1;
    }
    // SAFETY: `src` is readable for `srclen` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(src.cast::<u8>(), srclen) };
    match af {
        AF_INET => {
            let Some(octets) = parse_ipv4(bytes) else {
                return 0;
            };
            // SAFETY: `dst` has 4 writable bytes for `in_addr`.
            unsafe { core::ptr::copy_nonoverlapping(octets.as_ptr(), dst.cast::<u8>(), 4) };
            1
        }
        AF_INET6 => {
            let Some(octets) = parse_ipv6(bytes) else {
                return 0;
            };
            // SAFETY: `dst` has 16 writable bytes for `in6_addr`.
            unsafe { core::ptr::copy_nonoverlapping(octets.as_ptr(), dst.cast::<u8>(), 16) };
            1
        }
        _ => unreachable!(),
    }
}

/// Parses permissive IPv4 notation returning network-order address or `INADDR_NONE` (`inet_addr(3)`).
///
/// # Safety
///
/// `cp` must point to a NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_addr(cp: *const c_char) -> in_addr_t {
    let mut out = in_addr { s_addr: 0 };
    // SAFETY: `cp` contract matches `inet_aton`; `out` is valid on stack.
    if unsafe { inet_aton(cp, &mut out) } == 0 {
        INADDR_NONE
    } else {
        out.s_addr
    }
}

/// Formats an IPv4 address into a static NUL-terminated buffer (`inet_ntoa(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inet_ntoa(addr: in_addr) -> *mut c_char {
    static NTOA_BUF: SyncCell<[u8; 32]> = SyncCell::new([0; 32]);
    // SAFETY: `NTOA_BUF` is a 32-byte static buffer matching POSIX `inet_ntoa` semantics.
    let buf = unsafe { &mut *NTOA_BUF.as_ptr() };
    if format_ipv4(addr.s_addr.to_ne_bytes(), buf).is_none() {
        return null_mut();
    }
    buf.as_mut_ptr().cast()
}

/// Returns the host (local) part of a classful IPv4 address (`inet_lnaof(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inet_lnaof(addr: in_addr) -> in_addr_t {
    let host = ntohl(addr.s_addr);
    let net = match host >> 24 {
        0..=127 => host & 0x00ff_ffff,
        128..=191 => host & 0x0000_ffff,
        _ => host & 0x0000_00ff,
    };
    htonl(net)
}

/// Returns the network part of a classful IPv4 address (`inet_netof(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inet_netof(addr: in_addr) -> in_addr_t {
    let host = ntohl(addr.s_addr);
    match host >> 24 {
        0..=127 => host >> 24,
        128..=191 => host >> 16,
        _ => host >> 8,
    }
}

/// Combines classful network and host parts (`inet_makeaddr(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn inet_makeaddr(net: in_addr_t, host: in_addr_t) -> in_addr {
    let addr = if net < 256 {
        (net << 24) | (host & 0x00ff_ffff)
    } else if net < 65536 {
        (net << 16) | (host & 0x0000_ffff)
    } else if net < 16_777_216 {
        (net << 8) | (host & 0x0000_00ff)
    } else {
        net | host
    };
    in_addr {
        s_addr: htonl(addr),
    }
}

/// Parses a classful IPv4 network number (`inet_network(3)`).
///
/// # Safety
///
/// `cp` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_network(cp: *const c_char) -> in_addr_t {
    // SAFETY: same presentation-string contract as `inet_addr`.
    let addr = unsafe { inet_addr(cp) };
    if addr == INADDR_NONE {
        INADDR_NONE
    } else {
        ntohl(addr)
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses an NSAP address hex string (`inet_nsap_addr(3)`).
///
/// # Safety
///
/// `cp` NUL-terminated; `buf` writable for `len` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_nsap_addr(cp: *const c_char, buf: *mut u8, len: c_int) -> c_uint {
    if cp.is_null() || buf.is_null() || len <= 0 {
        return 0;
    }
    // SAFETY: `cp` NUL-terminated.
    let Some(bytes) = (unsafe { cstr(cp) }) else {
        return 0;
    };
    let cap = len as usize;
    // SAFETY: `buf` writable for `cap` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    let mut n = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if matches!(b, b'.' | b'+') {
            continue;
        }
        let Some(hi) = hex_nibble(b) else {
            break;
        };
        while i < bytes.len() && matches!(bytes[i], b'.' | b'+') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let Some(lo) = hex_nibble(bytes[i]) else {
            break;
        };
        i += 1;
        if n >= out.len() {
            break;
        }
        out[n] = (hi << 4) | lo;
        n += 1;
    }
    n as c_uint
}

/// Formats an NSAP address as hex (`inet_nsap_ntoa(3)`).
///
/// # Safety
///
/// `cp` readable for `len` bytes; `buf` writable (or null for static buffer).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn inet_nsap_ntoa(
    len: c_int,
    cp: *const u8,
    buf: *mut c_char,
) -> *mut c_char {
    static OUT: SyncCell<[u8; 512]> = SyncCell::new([0; 512]);
    if cp.is_null() || len < 0 {
        return null_mut();
    }
    let nbytes = len as usize;
    // SAFETY: `cp` readable for `nbytes`.
    let bytes = unsafe { core::slice::from_raw_parts(cp, nbytes) };
    let dest = if buf.is_null() {
        // Process-wide static used like glibc's static buffer.
        OUT.as_ptr().cast::<c_char>()
    } else {
        buf
    };
    let max = if buf.is_null() { 512 } else { nbytes * 3 + 1 };
    // SAFETY: `dest` writable for `max` bytes (caller-sized when non-null).
    let out = unsafe { core::slice::from_raw_parts_mut(dest.cast::<u8>(), max) };
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut o = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if o + 2 >= out.len() {
            break;
        }
        if i > 0 {
            if o + 1 >= out.len() {
                break;
            }
            out[o] = b'.';
            o += 1;
        }
        out[o] = HEX[(b >> 4) as usize];
        out[o + 1] = HEX[(b & 0xf) as usize];
        o += 2;
    }
    if o < out.len() {
        out[o] = 0;
    } else if !out.is_empty() {
        out[out.len() - 1] = 0;
    }
    dest
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;

    #[test]
    fn pton_ntop_and_byte_order_round_trip() {
        assert_eq!(ntohl(htonl(0x1234_5678)), 0x1234_5678);
        assert_eq!(ntohs(htons(0x1234)), 0x1234);

        let mut addr4 = in_addr::default();
        // SAFETY: `addr4` is writable and string is NUL-terminated.
        let pton4 = unsafe { inet_pton(AF_INET, c"10.20.30.40".as_ptr(), (&raw mut addr4).cast()) };
        assert_eq!(pton4, 1);
        let mut out4 = [0 as c_char; 32];
        // SAFETY: `out4` has 32 writable bytes.
        let p4 = unsafe { inet_ntop(AF_INET, (&raw const addr4).cast(), out4.as_mut_ptr(), 32) };
        assert!(!p4.is_null());
        // SAFETY: `p4` is NUL-terminated.
        let s4 = unsafe { CStr::from_ptr(p4) }.to_str().expect("utf8");
        assert_eq!(s4, "10.20.30.40");

        let mut addr6 = crate::netinet::in_::in6_addr::default();
        // SAFETY: `addr6` is writable.
        let pton6 =
            unsafe { inet_pton(AF_INET6, c"2001:db8::1".as_ptr(), (&raw mut addr6).cast()) };
        assert_eq!(pton6, 1);
        let mut out6 = [0 as c_char; 64];
        // SAFETY: `out6` has 64 writable bytes.
        let p6 = unsafe { inet_ntop(AF_INET6, (&raw const addr6).cast(), out6.as_mut_ptr(), 64) };
        assert!(!p6.is_null());
        // SAFETY: `p6` is NUL-terminated.
        let s6 = unsafe { CStr::from_ptr(p6) }.to_str().expect("utf8");
        assert_eq!(s6, "2001:db8::1");
    }
}
