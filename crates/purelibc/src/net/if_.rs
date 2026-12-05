//! Network interface name/index conversion (`<net/if.h>`).

use core::ffi::{c_char, c_int, c_uint, c_ulong};
use core::ptr::null_mut;

pub use purelibc_core::net::{IF_NAMESIZE, if_nameindex as c_if_nameindex};

use crate::errno::{EFAULT, ENODEV, ENOMEM, ENXIO, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::ffi::cstr;
use crate::malloc::{free, malloc};
use crate::sys::ioctl::ioctl;
use crate::sys::socket::{AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, socket};
use crate::unistd::{close, read};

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

/// Returns an array of all local network interface index/name entries (`if_nameindex(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn if_nameindex() -> *mut c_if_nameindex {
    const MAX_IFACES: usize = 64;
    let mut items: [(c_uint, [u8; IF_NAMESIZE], usize); MAX_IFACES] =
        [(0, [0; IF_NAMESIZE], 0); MAX_IFACES];
    let mut count = 0usize;

    // SAFETY: static NUL-terminated path literal.
    let fd = unsafe { openat_raw(AT_FDCWD, c"/proc/net/dev".as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
    if fd >= 0 {
        let mut raw = [0u8; 8192];
        let mut total = 0usize;
        while total < raw.len() {
            // SAFETY: `raw[total..]` is writable.
            let n = unsafe { read(fd, raw.as_mut_ptr().add(total).cast(), raw.len() - total) };
            if n <= 0 {
                break;
            }
            total += n as usize;
        }
        // SAFETY: `fd` was opened above.
        let _ = unsafe { close(fd) };

        for (line_idx, line) in raw[..total].split(|&b| b == b'\n').enumerate() {
            if line_idx < 2 || count >= MAX_IFACES {
                continue;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                continue;
            };
            let trimmed = {
                let mut s = &line[..colon];
                while let Some((&first, rest)) = s.split_first() {
                    if first == b' ' || first == b'\t' {
                        s = rest;
                    } else {
                        break;
                    }
                }
                s
            };
            if trimmed.is_empty() || trimmed.len() >= IF_NAMESIZE {
                continue;
            }
            let mut name_buf = [0u8; IF_NAMESIZE];
            name_buf[..trimmed.len()].copy_from_slice(trimmed);
            // SAFETY: `name_buf` is NUL-terminated.
            let idx = unsafe { if_nametoindex(name_buf.as_ptr().cast()) };
            if idx != 0 {
                items[count] = (idx, name_buf, trimmed.len());
                count += 1;
            }
        }
    } else {
        for idx in 1..=(MAX_IFACES as c_uint) {
            let mut name_buf = [0 as c_char; IF_NAMESIZE];
            // SAFETY: `name_buf` has `IF_NAMESIZE` writable bytes.
            if unsafe { if_indextoname(idx, name_buf.as_mut_ptr()) }.is_null() {
                continue;
            }
            let mut bytes = [0u8; IF_NAMESIZE];
            let mut len = 0usize;
            while len < IF_NAMESIZE - 1 && name_buf[len] != 0 {
                bytes[len] = name_buf[len].to_ne_bytes()[0];
                len += 1;
            }
            items[count] = (idx, bytes, len);
            count += 1;
        }
    }

    let hdr_bytes = (count + 1) * core::mem::size_of::<c_if_nameindex>();
    let str_bytes: usize = items[..count].iter().map(|it| it.2 + 1).sum();
    let total_bytes = hdr_bytes + str_bytes;
    let mem = malloc(total_bytes).cast::<u8>();
    if mem.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }

    let arr = mem.cast::<c_if_nameindex>();
    // SAFETY: `hdr_bytes < total_bytes` within `malloc` block.
    let mut str_cursor = unsafe { mem.add(hdr_bytes) };
    for (i, &(idx, ref name_bytes, len)) in items[..count].iter().enumerate() {
        // SAFETY: `str_cursor` has `len + 1` writable bytes inside `mem`.
        unsafe {
            core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), str_cursor, len + 1);
            *arr.add(i) = c_if_nameindex {
                if_index: idx,
                if_name: str_cursor.cast(),
            };
            str_cursor = str_cursor.add(len + 1);
        }
    }
    // SAFETY: sentinel `{0, NULL}` at `arr[count]`.
    unsafe {
        *arr.add(count) = c_if_nameindex {
            if_index: 0,
            if_name: null_mut(),
        };
    }
    arr
}

/// Frees an array returned by [`if_nameindex`] (`if_freenameindex(3)`).
///
/// # Safety
///
/// `ptr` must be null or a pointer returned by [`if_nameindex`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn if_freenameindex(ptr: *mut c_if_nameindex) {
    if !ptr.is_null() {
        // SAFETY: `ptr` came from `malloc` inside `if_nameindex`.
        unsafe { free(ptr.cast()) };
    }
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
