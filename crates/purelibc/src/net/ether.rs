//! Ethernet address helpers (`<netinet/ether.h>`).

use core::ffi::{c_char, c_int};
use core::ptr::null_mut;

use crate::errno::{ENOENT, set_errno};
use crate::ffi::{SyncCell, cstr};

/// 48-bit Ethernet address (`struct ether_addr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ether_addr {
    /// Address octets.
    pub ether_addr_octet: [u8; 6],
}

fn parse_ether(bytes: &[u8]) -> Option<ether_addr> {
    let mut out = ether_addr::default();
    let mut i = 0usize;
    let mut o = 0usize;
    while o < 6 {
        if i + 1 >= bytes.len() {
            return None;
        }
        let hi = from_hex(bytes[i])?;
        let lo = from_hex(bytes[i + 1])?;
        out.ether_addr_octet[o] = (hi << 4) | lo;
        o += 1;
        i += 2;
        if o < 6 {
            if i >= bytes.len() || (bytes[i] != b':' && bytes[i] != b'-') {
                return None;
            }
            i += 1;
        }
    }
    if i != bytes.len() {
        return None;
    }
    Some(out)
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_ether(addr: &ether_addr, buf: &mut [u8]) -> Option<()> {
    // glibc's `ether_ntoa` uses `"%x:%x:%x:%x:%x:%x"` (no leading zeros).
    // Worst case `ff:ff:ff:ff:ff:ff\0` is 18 bytes.
    if buf.len() < 18 {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0usize;
    for (n, &octet) in addr.ether_addr_octet.iter().enumerate() {
        let hi = octet >> 4;
        if hi != 0 {
            buf[i] = HEX[hi as usize];
            i += 1;
        }
        buf[i] = HEX[(octet & 0xf) as usize];
        i += 1;
        if n + 1 < 6 {
            buf[i] = b':';
            i += 1;
        }
    }
    buf[i] = 0;
    Some(())
}

/// Parses an Ethernet address into a static buffer (`ether_aton(3)`).
///
/// # Safety
///
/// `asc` must be null or NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ether_aton(asc: *const c_char) -> *mut ether_addr {
    static ADDR: SyncCell<ether_addr> = SyncCell::new(ether_addr {
        ether_addr_octet: [0; 6],
    });
    // SAFETY: reentrant static buffer matching glibc `ether_aton`.
    let slot = unsafe { &mut *ADDR.as_ptr() };
    // SAFETY: `asc` contract; write into `slot`.
    if unsafe { ether_aton_r(asc, slot) }.is_null() {
        null_mut()
    } else {
        slot
    }
}

/// Parses an Ethernet address into caller storage (`ether_aton_r(3)`).
///
/// # Safety
///
/// `asc` must be null or NUL-terminated; `addr` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ether_aton_r(
    asc: *const c_char,
    addr: *mut ether_addr,
) -> *mut ether_addr {
    if addr.is_null() {
        return null_mut();
    }
    // SAFETY: `asc` is null or NUL-terminated.
    let Some(bytes) = (unsafe { cstr(asc) }) else {
        return null_mut();
    };
    let Some(parsed) = parse_ether(bytes) else {
        return null_mut();
    };
    // SAFETY: `addr` is writable for one `ether_addr`.
    unsafe {
        *addr = parsed;
    }
    addr
}

/// Formats an Ethernet address into a static buffer (`ether_ntoa(3)`).
///
/// # Safety
///
/// `addr` must point to a readable `ether_addr`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ether_ntoa(addr: *const ether_addr) -> *mut c_char {
    static BUF: SyncCell<[u8; 18]> = SyncCell::new([0; 18]);
    // SAFETY: static presentation buffer.
    let buf = unsafe { &mut *BUF.as_ptr() };
    // SAFETY: forwarded to the reentrant form.
    unsafe { ether_ntoa_r(addr, buf.as_mut_ptr().cast()) }
}

/// Formats an Ethernet address into caller storage (`ether_ntoa_r(3)`).
///
/// # Safety
///
/// `addr` must be readable; `buf` must be writable for at least 18 bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ether_ntoa_r(addr: *const ether_addr, buf: *mut c_char) -> *mut c_char {
    if addr.is_null() || buf.is_null() {
        return null_mut();
    }
    // SAFETY: `addr` is readable; `buf` has ≥18 writable bytes.
    unsafe {
        let mut tmp = [0u8; 18];
        if format_ether(&*addr, &mut tmp).is_none() {
            return null_mut();
        }
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf.cast::<u8>(), 18);
    }
    buf
}

/// Maps hostname to Ethernet address via `/etc/ethers` (`ether_hostton(3)`).
///
/// # Safety
///
/// `hostname` must be NUL-terminated; `addr` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ether_hostton(hostname: *const c_char, addr: *mut ether_addr) -> c_int {
    if hostname.is_null() || addr.is_null() {
        set_errno(ENOENT);
        return -1;
    }
    // SAFETY: `hostname` is NUL-terminated.
    let Some(want) = (unsafe { cstr(hostname) }) else {
        set_errno(ENOENT);
        return -1;
    };
    match_ethers(|host, ea| {
        if host.to_bytes() == want {
            // SAFETY: `addr` is writable.
            unsafe {
                *addr = ea;
            }
            true
        } else {
            false
        }
    })
}

/// Maps Ethernet address to hostname via `/etc/ethers` (`ether_ntohost(3)`).
///
/// # Safety
///
/// `hostname` must be writable for a hostname; `addr` must be readable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ether_ntohost(hostname: *mut c_char, addr: *const ether_addr) -> c_int {
    if hostname.is_null() || addr.is_null() {
        set_errno(ENOENT);
        return -1;
    }
    // SAFETY: `addr` is readable.
    let want = unsafe { *addr };
    match_ethers(|host, ea| {
        if ea.ether_addr_octet == want.ether_addr_octet {
            let bytes = host.to_bytes_with_nul();
            // SAFETY: caller buffer is large enough for ethers hostnames.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), hostname.cast::<u8>(), bytes.len());
            }
            true
        } else {
            false
        }
    })
}

/// Parses an `/etc/ethers` line (`ether_line(3)`).
///
/// # Safety
///
/// `line` must be NUL-terminated; `addr`/`hostname` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn ether_line(
    line: *const c_char,
    addr: *mut ether_addr,
    hostname: *mut c_char,
) -> c_int {
    if line.is_null() || addr.is_null() || hostname.is_null() {
        return -1;
    }
    // SAFETY: `line` is NUL-terminated.
    let Some(bytes) = (unsafe { cstr(line) }) else {
        return -1;
    };
    let bytes = trim_ethers_comment(bytes);
    let mut parts = bytes
        .split(|b| b.is_ascii_whitespace())
        .filter(|p| !p.is_empty());
    let Some(addr_part) = parts.next() else {
        return -1;
    };
    let Some(host_part) = parts.next() else {
        return -1;
    };
    let Some(parsed) = parse_ether(addr_part) else {
        return -1;
    };
    // SAFETY: outputs are writable per caller contract.
    unsafe {
        *addr = parsed;
        core::ptr::copy_nonoverlapping(host_part.as_ptr(), hostname.cast::<u8>(), host_part.len());
        *hostname.add(host_part.len()) = 0;
    }
    0
}

fn trim_ethers_comment(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == b'#') {
        Some(i) => &bytes[..i],
        None => bytes,
    }
}

fn match_ethers(mut pred: impl FnMut(&core::ffi::CStr, ether_addr) -> bool) -> c_int {
    use crate::fcntl::{O_CLOEXEC, O_RDONLY, open};
    use crate::unistd::{close, read};

    // SAFETY: path is a static C string.
    let fd = unsafe { open(c"/etc/ethers".as_ptr(), O_RDONLY | O_CLOEXEC) };
    if fd < 0 {
        set_errno(ENOENT);
        return -1;
    }
    let mut file = [0u8; 4096];
    let mut filled = 0usize;
    loop {
        // SAFETY: read into the remainder of `file`.
        let n = unsafe { read(fd, file[filled..].as_mut_ptr().cast(), file.len() - filled) };
        if n < 0 {
            // SAFETY: `fd` was opened above.
            let _ = unsafe { close(fd) };
            set_errno(ENOENT);
            return -1;
        }
        if n == 0 {
            break;
        }
        filled += n as usize;
        if filled == file.len() {
            break;
        }
    }
    // SAFETY: `fd` was opened above.
    let _ = unsafe { close(fd) };

    for raw in file[..filled].split(|&b| b == b'\n') {
        let line = trim_ethers_comment(raw);
        let mut parts = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|p| !p.is_empty());
        let Some(addr_part) = parts.next() else {
            continue;
        };
        let Some(host_part) = parts.next() else {
            continue;
        };
        let Some(ea) = parse_ether(addr_part) else {
            continue;
        };
        let mut host_buf = [0u8; 256];
        if host_part.len() + 1 > host_buf.len() {
            continue;
        }
        host_buf[..host_part.len()].copy_from_slice(host_part);
        // SAFETY: `host_buf` is NUL-terminated.
        let Ok(host) = core::ffi::CStr::from_bytes_with_nul(&host_buf[..=host_part.len()]) else {
            continue;
        };
        if pred(host, ea) {
            return 0;
        }
    }
    set_errno(ENOENT);
    -1
}
