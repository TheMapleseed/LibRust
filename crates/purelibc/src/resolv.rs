//! DNS resolver and domain-name wire compression (`<resolv.h>`).

use core::ffi::{CStr, c_char, c_int, c_uchar, c_uint, c_ulong, c_ushort, c_void};
use core::ptr::null_mut;

use purelibc_core::resolv::{
    dn_comp_simple, dn_expand as core_dn_expand, dn_skipname as core_dn_skipname,
};

use crate::arpa::inet::htons;
use crate::errno::{EINVAL, EMSGSIZE, set_errno};
use crate::fcntl::{O_RDONLY, open};
use crate::netinet::in_::{in_addr, sockaddr_in};
use crate::poll::{POLLIN, poll, pollfd};
use crate::sys::random::getrandom;
use crate::sys::socket::{AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, bind, connect, recv, send, socket};
use crate::types::{size_t, socklen_t};
use crate::unistd::{close, read};

/// Maximum packet buffer size.
pub const PACKETSZ: c_int = 512;
/// Maximum presentation domain name length.
pub const MAXDNAME: c_int = 1025;
/// Maximum compressed domain name length.
pub const MAXCDNAME: c_int = 255;
/// Maximum DNS label length.
pub const MAXLABEL: c_int = 63;

/// Max nameservers stored in `__res_state`.
pub const MAXNS: usize = 3;
/// Max DNS search list items.
pub const MAXDNSRCH: usize = 6;
/// Max resolver sort list items.
pub const MAXRESOLVSORT: usize = 10;

/// Default resolver options (`RES_RECURSE | RES_DEFNAMES | RES_DNSRCH`).
pub const RES_DEFAULT: c_ulong = 0x0000_0040 | 0x0000_0080 | 0x0000_0200;
/// Resolver initialized flag.
pub const RES_INIT: c_ulong = 0x0000_0001;

/// Query opcode.
pub const QUERY: c_int = 0;

/// Sort list entry inside `__res_state`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct res_sort_entry {
    /// Network address.
    pub addr: in_addr,
    /// Network mask.
    pub mask: u32,
}

/// Global resolver state (`struct __res_state`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct __res_state {
    /// Retransmission interval in seconds.
    pub retrans: c_int,
    /// Number of retransmissions.
    pub retry: c_int,
    /// Option flags.
    pub options: c_ulong,
    /// Active nameserver count.
    pub nscount: c_int,
    /// Nameserver IPv4 addresses.
    pub nsaddr_list: [sockaddr_in; MAXNS],
    /// Current query ID.
    pub id: c_ushort,
    /// Search domain list.
    pub dnsrch: [*mut c_char; MAXDNSRCH + 1],
    /// Default domain name.
    pub defdname: [c_char; 256],
    /// Policy flags.
    pub pfcode: c_ulong,
    /// Packed `ndots:4 | nsort:4` bitfield.
    pub ndots_nsort: u8,
    /// Padding.
    pub unused: [c_char; 3],
    /// Sort list.
    pub sort_list: [res_sort_entry; MAXRESOLVSORT],
    /// Query hook.
    pub qhook: *mut c_void,
    /// Response hook.
    pub rhook: *mut c_void,
    /// Resolver `h_errno`.
    pub res_h_errno: c_int,
    /// Virtual circuit socket.
    pub _vcsock: c_int,
    /// Internal flags.
    pub _flags: c_uint,
    /// ABI padding.
    pub _pad: [c_char; 52],
}

/// Pointer alias `res_state`.
#[allow(non_camel_case_types)]
pub type res_state = *mut __res_state;

impl __res_state {
    const fn empty() -> Self {
        Self {
            retrans: 5,
            retry: 4,
            options: RES_DEFAULT,
            nscount: 0,
            nsaddr_list: [sockaddr_in {
                sin_family: 0,
                sin_port: 0,
                sin_addr: in_addr { s_addr: 0 },
                sin_zero: [0; 8],
            }; MAXNS],
            id: 1,
            dnsrch: [null_mut(); MAXDNSRCH + 1],
            defdname: [0; 256],
            pfcode: 0,
            ndots_nsort: 1,
            unused: [0; 3],
            sort_list: [res_sort_entry {
                addr: in_addr { s_addr: 0 },
                mask: 0,
            }; MAXRESOLVSORT],
            qhook: null_mut(),
            rhook: null_mut(),
            res_h_errno: 0,
            _vcsock: -1,
            _flags: 0,
            _pad: [0; 52],
        }
    }
}

/// Global resolver state symbol (`_res`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static mut _res: __res_state = __res_state::empty();

/// Returns pointer to current thread's resolver state (`__res_state(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __res_state() -> *mut __res_state {
    core::ptr::addr_of_mut!(_res)
}

fn parse_ipv4(s: &[u8]) -> Option<u32> {
    let mut parts = [0u8; 4];
    let mut idx = 0usize;
    let mut val = 0u32;
    let mut has_digit = false;
    for &b in s {
        if b == b'.' {
            if !has_digit || idx >= 3 || val > 255 {
                return None;
            }
            parts[idx] = val as u8;
            idx += 1;
            val = 0;
            has_digit = false;
        } else if b.is_ascii_digit() {
            val = val * 10 + u32::from(b - b'0');
            has_digit = true;
            if val > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if !has_digit || idx != 3 || val > 255 {
        return None;
    }
    parts[3] = val as u8;
    Some(u32::from_ne_bytes(parts))
}

/// Initializes resolver configuration from `/etc/resolv.conf` (`res_init(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn res_init() -> c_int {
    let st = core::ptr::addr_of_mut!(_res);
    // SAFETY: `_res` is initialized on startup/call.
    unsafe {
        (*st).retrans = 5;
        (*st).retry = 2;
        (*st).options = RES_DEFAULT | RES_INIT;
        (*st).nscount = 0;
    }
    // SAFETY: static C string.
    let fd = unsafe { open(c"/etc/resolv.conf".as_ptr(), O_RDONLY, 0) };
    if fd >= 0 {
        let mut buf = [0u8; 2048];
        // SAFETY: `buf` is stack-allocated.
        let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        // SAFETY: `fd` was just opened.
        unsafe { close(fd) };
        if n > 0 {
            let text = &buf[..n as usize];
            for line in text.split(|&b| b == b'\n') {
                let mut s = line;
                while let Some(rest) = s.strip_prefix(b" ").or_else(|| s.strip_prefix(b"\t")) {
                    s = rest;
                }
                if let Some(rest) = s.strip_prefix(b"nameserver")
                    && rest.first().is_some_and(|c| matches!(c, b' ' | b'\t'))
                {
                    let mut ip = rest;
                    while let Some(r) = ip.strip_prefix(b" ").or_else(|| ip.strip_prefix(b"\t")) {
                        ip = r;
                    }
                    let end = ip
                        .iter()
                        .position(|c| matches!(c, b' ' | b'\t' | b'\r' | b'#'))
                        .unwrap_or(ip.len());
                    if let Some(addr) = parse_ipv4(&ip[..end]) {
                        // SAFETY: `_res` access.
                        unsafe {
                            let idx = (*st).nscount as usize;
                            if idx < MAXNS {
                                (*st).nsaddr_list[idx] = sockaddr_in {
                                    sin_family: AF_INET as u16,
                                    sin_port: 53u16.to_be(),
                                    sin_addr: in_addr { s_addr: addr },
                                    sin_zero: [0; 8],
                                };
                                (*st).nscount += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    // SAFETY: fallback to loopback 127.0.0.1:53 if none configured.
    unsafe {
        if (*st).nscount == 0 {
            (*st).nsaddr_list[0] = sockaddr_in {
                sin_family: AF_INET as u16,
                sin_port: 53u16.to_be(),
                sin_addr: in_addr {
                    s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                },
                sin_zero: [0; 8],
            };
            (*st).nscount = 1;
        }
    }
    0
}

/// Skips a compressed DNS domain name in wire format (`dn_skipname(3)`).
///
/// # Safety
///
/// `ptr` and `eom` must bound a readable DNS packet buffer with `ptr <= eom`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dn_skipname(ptr: *const c_uchar, eom: *const c_uchar) -> c_int {
    if ptr.is_null() || eom.is_null() || ptr > eom {
        return -1;
    }
    // SAFETY: caller guarantees `ptr..eom` is valid readable memory.
    let len = unsafe { eom.offset_from(ptr) } as usize;
    // SAFETY: slice covers `ptr..eom`.
    let buf = unsafe { core::slice::from_raw_parts(ptr, len) };
    core_dn_skipname(buf).map_or(-1, |n| n as c_int)
}

/// Expands a compressed DNS domain name from wire format (`dn_expand(3)`).
///
/// # Safety
///
/// `msg..eomorig` and `comp_dn` must lie inside a valid DNS packet; `exp_dn` must be writable for `length` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dn_expand(
    msg: *const c_uchar,
    eomorig: *const c_uchar,
    comp_dn: *const c_uchar,
    exp_dn: *mut c_char,
    length: c_int,
) -> c_int {
    if msg.is_null()
        || eomorig.is_null()
        || comp_dn.is_null()
        || exp_dn.is_null()
        || length <= 0
        || comp_dn < msg
        || comp_dn >= eomorig
    {
        return -1;
    }
    // SAFETY: caller guarantees `msg..eomorig` is readable.
    let msg_len = unsafe { eomorig.offset_from(msg) } as usize;
    // SAFETY: `comp_dn >= msg`.
    let off = unsafe { comp_dn.offset_from(msg) } as usize;
    // SAFETY: valid slice covering DNS message.
    let msg_slice = unsafe { core::slice::from_raw_parts(msg, msg_len) };
    // SAFETY: `exp_dn` is writable for `length` bytes.
    let out_slice =
        unsafe { core::slice::from_raw_parts_mut(exp_dn.cast::<u8>(), length as usize) };
    core_dn_expand(msg_slice, off, out_slice).map_or(-1, |(consumed, _)| consumed as c_int)
}

/// Compresses a presentation domain name into DNS wire format (`dn_comp(3)`).
///
/// # Safety
///
/// `exp_dn` must be NUL-terminated; `comp_dn` must be writable for `length` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn dn_comp(
    exp_dn: *const c_char,
    comp_dn: *mut c_uchar,
    length: c_int,
    _dnptrs: *mut *mut c_uchar,
    _lastdnptr: *mut *mut c_uchar,
) -> c_int {
    if exp_dn.is_null() || comp_dn.is_null() || length <= 0 {
        return -1;
    }
    // SAFETY: `exp_dn` is NUL-terminated.
    let src = unsafe { CStr::from_ptr(exp_dn) }.to_bytes();
    // SAFETY: `comp_dn` is writable for `length` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(comp_dn, length as usize) };
    dn_comp_simple(src, out).map_or(-1, |n| n as c_int)
}

fn random_txid() -> u16 {
    let mut b = [0u8; 2];
    // SAFETY: stack buffer for `getrandom`.
    let n = unsafe { getrandom(b.as_mut_ptr().cast(), b.len() as size_t, 0) };
    if n as usize >= 2 {
        u16::from_ne_bytes(b)
    } else {
        // Extremely degraded fallback: still advance `_res.id` so consecutive
        // queries differ when entropy is unavailable.
        // SAFETY: single-threaded-ish best-effort update of global resolver state.
        unsafe {
            _res.id = _res.id.wrapping_add(0x9E37);
            _res.id
        }
    }
}

fn ephemeral_sport() -> u16 {
    let mut b = [0u8; 2];
    // SAFETY: stack buffer for `getrandom`.
    let n = unsafe { getrandom(b.as_mut_ptr().cast(), b.len() as size_t, 0) };
    let v = if n as usize >= 2 {
        u16::from_ne_bytes(b)
    } else {
        0
    };
    // Ephemeral range 49152–65535 (Kaminsky: port + txid entropy).
    49152 + (v % (65535 - 49152 + 1))
}

/// Constructs a DNS query message in `buf` (`res_mkquery(3)`).
///
/// # Safety
///
/// `dname` must be NUL-terminated; `buf` must be writable for `buflen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_mkquery(
    op: c_int,
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    _data: *const c_uchar,
    _datalen: c_int,
    _newrr: *const c_uchar,
    buf: *mut c_uchar,
    buflen: c_int,
) -> c_int {
    if dname.is_null() || buf.is_null() || buflen < 17 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: `_res` read.
    let recurse = unsafe {
        if (_res.options & RES_INIT) == 0 {
            res_init();
        }
        (_res.options & 0x40) != 0
    };
    let id = random_txid();
    // SAFETY: publish last id for ABI observers of `_res.id`.
    unsafe {
        _res.id = id;
    }
    // SAFETY: `buf` is writable for `buflen` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, buflen as usize) };
    out[..12].fill(0);
    out[0..2].copy_from_slice(&id.to_be_bytes());
    let flags: u16 = (((op as u16) & 0xf) << 11) | if recurse { 0x0100 } else { 0 };
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes());

    // SAFETY: `dname` is NUL-terminated.
    let dbytes = unsafe { CStr::from_ptr(dname) }.to_bytes();
    let Some(qlen) = dn_comp_simple(dbytes, &mut out[12..]) else {
        set_errno(EMSGSIZE);
        return -1;
    };
    if 12 + qlen + 4 > out.len() {
        set_errno(EMSGSIZE);
        return -1;
    }
    let pos = 12 + qlen;
    out[pos..pos + 2].copy_from_slice(&(type_val as u16).to_be_bytes());
    out[pos + 2..pos + 4].copy_from_slice(&(class_val as u16).to_be_bytes());
    (pos + 4) as c_int
}

/// Sends a pre-formatted DNS query and receives the answer (`res_send(3)`).
///
/// # Safety
///
/// `msg` must be readable for `msglen` bytes; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_send(
    msg: *const c_uchar,
    msglen: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    if msg.is_null() || answer.is_null() || msglen < 12 || anslen <= 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: check/init `_res`.
    unsafe {
        if (_res.options & RES_INIT) == 0 {
            res_init();
        }
    }
    // SAFETY: reading `_res`.
    let (nscount, retrans) = unsafe { (_res.nscount as usize, _res.retrans.max(1) * 1000) };
    let ns_len = nscount.min(MAXNS);
    let mut ns_copy = [sockaddr_in {
        sin_family: 0,
        sin_port: 0,
        sin_addr: in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    }; MAXNS];
    // SAFETY: reading `ns_len <= MAXNS` entries of `_res.nsaddr_list` via raw pointer.
    unsafe {
        let ptr = (&raw const _res.nsaddr_list).cast::<sockaddr_in>();
        core::ptr::copy_nonoverlapping(ptr, ns_copy.as_mut_ptr(), ns_len);
    }
    for &ns in &ns_copy[..ns_len] {
        let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if fd < 0 {
            continue;
        }
        // Explicit ephemeral source port (Kaminsky: port + txid entropy).
        let bind_sa = sockaddr_in {
            sin_family: AF_INET as _,
            sin_port: htons(ephemeral_sport()),
            sin_addr: in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        // SAFETY: `bind_sa` is a valid IPv4 sockaddr for this datagram socket.
        let _ = unsafe {
            bind(
                fd,
                (&raw const bind_sa).cast(),
                core::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        // SAFETY: `ns` is stack-allocated `sockaddr_in`.
        let conn = unsafe {
            connect(
                fd,
                (&ns as *const sockaddr_in).cast(),
                core::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        if conn < 0 {
            // SAFETY: `fd` was just opened.
            unsafe { close(fd) };
            continue;
        }
        // SAFETY: `msg` is readable for `msglen` bytes.
        let s = unsafe { send(fd, msg.cast(), msglen as usize, 0) };
        if s != msglen as isize {
            // SAFETY: `fd` was just opened.
            unsafe { close(fd) };
            continue;
        }
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is stack-allocated.
        let pr = unsafe { poll(&mut pfd, 1, retrans) };
        if pr > 0 && (pfd.revents & POLLIN) != 0 {
            // SAFETY: `answer` is writable for `anslen` bytes.
            let r = unsafe { recv(fd, answer.cast(), anslen as usize, 0) };
            // SAFETY: `fd` was opened above.
            unsafe { close(fd) };
            if r >= 0 {
                return r as c_int;
            }
        } else {
            // SAFETY: `fd` was opened above.
            unsafe { close(fd) };
        }
    }
    set_errno(crate::errno::EAGAIN);
    -1
}

/// Formats and sends a DNS query for `dname` (`res_query(3)`).
///
/// # Safety
///
/// `dname` must be NUL-terminated; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_query(
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    let mut qbuf = [0u8; 280];
    // SAFETY: `dname` is NUL-terminated; `qbuf` is writable.
    let qlen = unsafe {
        res_mkquery(
            QUERY,
            dname,
            class_val,
            type_val,
            core::ptr::null(),
            0,
            core::ptr::null(),
            qbuf.as_mut_ptr(),
            qbuf.len() as c_int,
        )
    };
    if qlen < 0 {
        return -1;
    }
    // SAFETY: `qbuf` has `qlen` bytes; `answer` is writable for `anslen` bytes.
    unsafe { res_send(qbuf.as_ptr(), qlen, answer, anslen) }
}

/// Queries DNS with search-domain resolution (`res_search(3)`).
///
/// # Safety
///
/// `dname` must be NUL-terminated; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_search(
    dname: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    // SAFETY: forwarded to `res_query`.
    unsafe { res_query(dname, class_val, type_val, answer, anslen) }
}

/// Queries DNS for `name` concatenated with optional `domain` (`res_querydomain(3)`).
///
/// # Safety
///
/// `name` and optional `domain` must be NUL-terminated; `answer` must be writable for `anslen` bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn res_querydomain(
    name: *const c_char,
    domain: *const c_char,
    class_val: c_int,
    type_val: c_int,
    answer: *mut c_uchar,
    anslen: c_int,
) -> c_int {
    if name.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    if domain.is_null() {
        // SAFETY: `name` and `answer` satisfy contract.
        return unsafe { res_query(name, class_val, type_val, answer, anslen) };
    }
    // SAFETY: `name` and `domain` are NUL-terminated.
    let nb = unsafe { CStr::from_ptr(name) }.to_bytes();
    // SAFETY: see above.
    let db = unsafe { CStr::from_ptr(domain) }.to_bytes();
    let mut joined = [0u8; 512];
    if nb.len() + db.len() + 2 > joined.len() {
        set_errno(EMSGSIZE);
        return -1;
    }
    joined[..nb.len()].copy_from_slice(nb);
    joined[nb.len()] = b'.';
    joined[nb.len() + 1..nb.len() + 1 + db.len()].copy_from_slice(db);
    joined[nb.len() + 1 + db.len()] = 0;
    // SAFETY: `joined` is NUL-terminated.
    unsafe { res_query(joined.as_ptr().cast(), class_val, type_val, answer, anslen) }
}
