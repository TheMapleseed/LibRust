//! Network interface name/index conversion (`<net/if.h>`).

use core::ffi::{c_char, c_int, c_uint, c_ulong};
use core::ptr::null_mut;

pub use purelibc_core::net::{IF_NAMESIZE, if_nameindex as c_if_nameindex};

use crate::errno::{EFAULT, ENODEV, ENOMEM, ENXIO, set_errno};
use crate::ffi::cstr;
use crate::malloc::{free, malloc, realloc};
use crate::sys::ioctl::ioctl;
use crate::sys::socket::{AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, socket};
use crate::unistd::close;

const SIOCGIFNAME: c_ulong = 0x8910;
const SIOCGIFINDEX: c_ulong = 0x8933;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(crate) union Ifru {
    pub(crate) ivalue: c_int,
    pub(crate) raw: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Ifreq {
    pub(crate) ifr_name: [u8; IF_NAMESIZE],
    pub(crate) ifr_ifru: Ifru,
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

struct IfNameItem {
    idx: c_uint,
    name: [u8; IF_NAMESIZE],
    len: usize,
}

struct IfNameList {
    ptr: *mut IfNameItem,
    len: usize,
    cap: usize,
}

impl IfNameList {
    const fn empty() -> Self {
        Self {
            ptr: null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn push(&mut self, item: IfNameItem) -> Result<(), ()> {
        if self.len == self.cap {
            let new_cap = if self.cap == 0 {
                16
            } else {
                self.cap.saturating_mul(2)
            };
            let bytes = new_cap * core::mem::size_of::<IfNameItem>();
            let grown = if self.ptr.is_null() {
                malloc(bytes)
            } else {
                // SAFETY: `self.ptr` came from malloc/realloc for `self.cap` items.
                unsafe { realloc(self.ptr.cast(), bytes) }
            }
            .cast::<IfNameItem>();
            if grown.is_null() {
                return Err(());
            }
            self.ptr = grown;
            self.cap = new_cap;
        }
        // SAFETY: room for one more item after grow.
        unsafe { *self.ptr.add(self.len) = item };
        self.len += 1;
        Ok(())
    }

    fn as_slice(&self) -> &[IfNameItem] {
        if self.ptr.is_null() || self.len == 0 {
            return &[];
        }
        // SAFETY: `ptr` holds `len` initialized items.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for IfNameList {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: allocated in `push`.
            unsafe { free(self.ptr.cast()) };
        }
    }
}

fn collect_from_proc(list: &mut IfNameList) -> Result<(), c_int> {
    let file = crate::owned::OwnedBytes::read_path(c"/proc/net/dev", 8 * 1024, 4 * 1024 * 1024)?;
    let raw = file.as_slice();
    for (line_idx, line) in raw.split(|&b| b == b'\n').enumerate() {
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
        let idx = unsafe { if_nametoindex(name_buf.as_ptr().cast()) };
        if idx != 0
            && list
                .push(IfNameItem {
                    idx,
                    name: name_buf,
                    len: trimmed.len(),
                })
                .is_err()
        {
            return Err(ENOMEM);
        }
    }
    Ok(())
}

fn collect_from_ioctl(list: &mut IfNameList) -> Result<(), c_int> {
    let mut consecutive_miss = 0usize;
    let mut idx = 1u32;
    while idx < 65536 && consecutive_miss < 64 {
        let mut name_buf = [0 as c_char; IF_NAMESIZE];
        // SAFETY: `name_buf` has `IF_NAMESIZE` writable bytes.
        if unsafe { if_indextoname(idx, name_buf.as_mut_ptr()) }.is_null() {
            consecutive_miss += 1;
            idx += 1;
            continue;
        }
        consecutive_miss = 0;
        let mut bytes = [0u8; IF_NAMESIZE];
        let mut len = 0usize;
        while len < IF_NAMESIZE - 1 && name_buf[len] != 0 {
            // Cast is needed on x86_64 where c_char = i8; on AArch64 c_char = u8 (identity cast).
            #[allow(clippy::unnecessary_cast)]
            {
                bytes[len] = name_buf[len] as u8;
            }
            len += 1;
        }
        if list
            .push(IfNameItem {
                idx,
                name: bytes,
                len,
            })
            .is_err()
        {
            return Err(ENOMEM);
        }
        idx += 1;
    }
    Ok(())
}

/// Returns an array of all local network interface index/name entries (`if_nameindex(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn if_nameindex() -> *mut c_if_nameindex {
    let mut list = IfNameList::empty();
    match collect_from_proc(&mut list) {
        Ok(()) => {}
        Err(_) => {
            list = IfNameList::empty();
            if let Err(err) = collect_from_ioctl(&mut list) {
                set_errno(err);
                return null_mut();
            }
        }
    }

    let count = list.len;
    let items = list.as_slice();
    let hdr_bytes = (count + 1) * core::mem::size_of::<c_if_nameindex>();
    let str_bytes: usize = items.iter().map(|it| it.len + 1).sum();
    let total_bytes = hdr_bytes + str_bytes;
    let mem = malloc(total_bytes).cast::<u8>();
    if mem.is_null() {
        set_errno(ENOMEM);
        return null_mut();
    }

    let arr = mem.cast::<c_if_nameindex>();
    // SAFETY: `hdr_bytes < total_bytes` within `malloc` block.
    let mut str_cursor = unsafe { mem.add(hdr_bytes) };
    for (i, it) in items.iter().enumerate() {
        // SAFETY: `str_cursor` has `len + 1` writable bytes inside `mem`.
        unsafe {
            core::ptr::copy_nonoverlapping(it.name.as_ptr(), str_cursor, it.len + 1);
            *arr.add(i) = c_if_nameindex {
                if_index: it.idx,
                if_name: str_cursor.cast(),
            };
            str_cursor = str_cursor.add(it.len + 1);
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

    #[test]
    fn if_nameindex_includes_loopback() {
        let list = if_nameindex();
        assert!(!list.is_null());
        let mut found = false;
        let mut i = 0isize;
        loop {
            // SAFETY: list from if_nameindex, terminated by null name.
            let ent = unsafe { &*list.offset(i) };
            if ent.if_name.is_null() {
                break;
            }
            // SAFETY: NUL-terminated interface name.
            if unsafe { CStr::from_ptr(ent.if_name) }.to_bytes() == b"lo" {
                found = true;
            }
            i += 1;
        }
        assert!(found);
        // SAFETY: list from if_nameindex.
        unsafe { if_freenameindex(list) };
    }
}
