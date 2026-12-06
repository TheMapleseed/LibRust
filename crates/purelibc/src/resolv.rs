//! DNS resolver and domain-name wire compression (`<resolv.h>`).

use core::ffi::{CStr, c_char, c_int, c_uchar, c_uint, c_ulong, c_ushort, c_void};
use core::ptr::null_mut;

use purelibc_core::resolv::{
    dn_comp_simple, dn_expand as core_dn_expand, dn_skipname as core_dn_skipname,
};

use crate::arpa::inet::htons;
use crate::errno::{EADDRINUSE, EINVAL, EMSGSIZE, get_errno, set_errno};
use crate::netinet::in_::{in_addr, sockaddr_in};
use crate::poll::{POLLIN, poll, pollfd};
use crate::sys::random::getrandom;
use crate::sys::socket::{AF_INET, SOCK_CLOEXEC, SOCK_DGRAM, bind, connect, recv, send, socket};
use crate::types::{size_t, socklen_t};
use crate::unistd::close;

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

/// Backing storage for `_res.dnsrch` / `defdname` search strings.
static mut SEARCH_BUFS: [[u8; 256]; MAXDNSRCH] = [[0; 256]; MAXDNSRCH];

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
        (*st).dnsrch = [null_mut(); MAXDNSRCH + 1];
        (*st).defdname = [0; 256];
        (*st).ndots_nsort = 1;
        // SAFETY: unique writer during `res_init`.
        core::ptr::write_bytes((&raw mut SEARCH_BUFS).cast::<u8>(), 0, MAXDNSRCH * 256);
    }
    if let Ok(file) = crate::owned::OwnedBytes::read_path(c"/etc/resolv.conf", 4096, 1024 * 1024) {
        let text = file.as_slice();
        if !text.is_empty() {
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
                } else if let Some(rest) = s
                    .strip_prefix(b"search")
                    .or_else(|| s.strip_prefix(b"domain"))
                    && rest.first().is_some_and(|c| matches!(c, b' ' | b'\t'))
                {
                    let mut rest = rest;
                    while let Some(r) = rest.strip_prefix(b" ").or_else(|| rest.strip_prefix(b"\t"))
                    {
                        rest = r;
                    }
                    let is_domain = s.starts_with(b"domain");
                    let mut search_i = 0usize;
                    // SAFETY: counting existing search entries.
                    unsafe {
                        while search_i < MAXDNSRCH && !(*st).dnsrch[search_i].is_null() {
                            search_i += 1;
                        }
                    }
                    for tok in rest.split(|&b| matches!(b, b' ' | b'\t' | b'\r')) {
                        if tok.is_empty() || tok.starts_with(b"#") {
                            break;
                        }
                        if search_i >= MAXDNSRCH || tok.len() >= 255 {
                            continue;
                        }
                        // SAFETY: unique write during `res_init`.
                        unsafe {
                            let buf = &raw mut SEARCH_BUFS[search_i];
                            core::ptr::copy_nonoverlapping(
                                tok.as_ptr(),
                                (*buf).as_mut_ptr(),
                                tok.len(),
                            );
                            (*buf)[tok.len()] = 0;
                            (*st).dnsrch[search_i] = (*buf).as_mut_ptr().cast();
                            if is_domain && search_i == 0 {
                                let n = tok.len().min(255);
                                core::ptr::copy_nonoverlapping(
                                    tok.as_ptr().cast::<c_char>(),
                                    (*st).defdname.as_mut_ptr(),
                                    n,
                                );
                                (*st).defdname[n] = 0;
                            }
                        }
                        search_i += 1;
                        if is_domain {
                            break;
                        }
                    }
                } else if let Some(rest) = s.strip_prefix(b"options")
                    && rest.first().is_some_and(|c| matches!(c, b' ' | b'\t'))
                {
                    for tok in rest.split(|&b| matches!(b, b' ' | b'\t' | b'\r')) {
                        if let Some(n) = tok.strip_prefix(b"ndots:")
                            && let Some(v) = core::str::from_utf8(n)
                                .ok()
                                .and_then(|s| s.parse::<u8>().ok())
                        {
                            // SAFETY: `_res` write during init.
                            unsafe {
                                (*st).ndots_nsort = ((*st).ndots_nsort & 0xf0) | (v.min(15));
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

fn random_txid() -> Option<u16> {
    let mut b = [0u8; 2];
    // SAFETY: stack buffer for `getrandom`.
    let n = unsafe { getrandom(b.as_mut_ptr().cast(), b.len() as size_t, 0) };
    // Signed: `-1` from `getrandom` must fail closed (not cast to `usize::MAX`).
    if n >= 2 {
        Some(u16::from_ne_bytes(b))
    } else {
        // Fail closed: predictable TXIDs enable Kaminsky spoofing.
        None
    }
}

/// True when the answer echoes the query's question section (QNAME/type/class).
fn dns_question_matches(
    query: *const c_uchar,
    qlen: usize,
    answer: *const c_uchar,
    alen: usize,
) -> bool {
    if qlen < 12 || alen < 12 {
        return false;
    }
    // SAFETY: caller bounds `qlen` to a readable query buffer.
    let q = unsafe { core::slice::from_raw_parts(query, qlen) };
    // SAFETY: caller bounds `alen` to a readable answer buffer.
    let a = unsafe { core::slice::from_raw_parts(answer, alen) };
    let qqd = u16::from_be_bytes([q[4], q[5]]) as usize;
    let aqd = u16::from_be_bytes([a[4], a[5]]) as usize;
    if qqd == 0 || qqd != aqd {
        return false;
    }
    let mut qpos = 12usize;
    let mut apos = 12usize;
    for _ in 0..qqd {
        let mut qname = [0u8; 256];
        let mut aname = [0u8; 256];
        let Some((qcons, qnlen)) = core_dn_expand(q, qpos, &mut qname) else {
            return false;
        };
        let Some((acons, anlen)) = core_dn_expand(a, apos, &mut aname) else {
            return false;
        };
        if qnlen != anlen || !qname[..qnlen].eq_ignore_ascii_case(&aname[..anlen]) {
            return false;
        }
        let qnext = qpos + qcons;
        let anext = apos + acons;
        if qnext + 4 > q.len() || anext + 4 > a.len() {
            return false;
        }
        if q[qnext..qnext + 4] != a[anext..anext + 4] {
            return false;
        }
        qpos = qnext + 4;
        apos = anext + 4;
    }
    true
}

fn ephemeral_sport() -> Option<u16> {
    let mut b = [0u8; 2];
    // SAFETY: stack buffer for `getrandom`.
    let n = unsafe { getrandom(b.as_mut_ptr().cast(), b.len() as size_t, 0) };
    // Signed: `-1` must fail closed.
    if n < 2 {
        return None;
    }
    let v = u16::from_ne_bytes(b);
    // Ephemeral range 49152–65535 (Kaminsky: port + txid entropy).
    Some(49152 + (v % (65535 - 49152 + 1)))
}

/// Bind an ephemeral IPv4 source port with collision retries; fall back to port 0.
fn bind_ephemeral_v4(fd: c_int) -> bool {
    for _ in 0..16 {
        let Some(sport) = ephemeral_sport() else {
            return false;
        };
        let bind_sa = sockaddr_in {
            sin_family: AF_INET as _,
            sin_port: htons(sport),
            sin_addr: in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        // SAFETY: `bind_sa` is a valid IPv4 sockaddr for this datagram socket.
        let rc = unsafe {
            bind(
                fd,
                (&raw const bind_sa).cast(),
                core::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        if rc == 0 {
            return true;
        }
        if get_errno() != EADDRINUSE {
            break;
        }
    }
    let bind_sa = sockaddr_in {
        sin_family: AF_INET as _,
        sin_port: 0,
        sin_addr: in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    };
    // SAFETY: kernel-chosen ephemeral port fallback.
    unsafe {
        bind(
            fd,
            (&raw const bind_sa).cast(),
            core::mem::size_of::<sockaddr_in>() as socklen_t,
        ) == 0
    }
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
    let Some(id) = random_txid() else {
        set_errno(crate::errno::EAGAIN);
        return -1;
    };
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
    // SAFETY: `msglen >= 12` checked above.
    let expected_id = u16::from_be_bytes(unsafe { [*msg, *msg.add(1)] });
    for &ns in &ns_copy[..ns_len] {
        let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if fd < 0 {
            continue;
        }
        // Explicit ephemeral source port (Kaminsky: port + txid entropy).
        if !bind_ephemeral_v4(fd) {
            // SAFETY: `fd` was just opened.
            unsafe { close(fd) };
            set_errno(crate::errno::EAGAIN);
            return -1;
        }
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
        // Poll within the retransmit window; discard spoofed / mismatched TXIDs.
        // `discard_budget` bounds short-packet floods that would otherwise spin
        // forever because `poll` returns immediately when tiny datagrams queue.
        let mut remaining = retrans;
        let mut discard_budget = (retrans as u32).saturating_mul(8).max(32);
        while remaining > 0 && discard_budget > 0 {
            let mut pfd = pollfd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is stack-allocated.
            let pr = unsafe { poll(&mut pfd, 1, remaining) };
            if pr <= 0 || (pfd.revents & POLLIN) == 0 {
                break;
            }
            // SAFETY: `answer` is writable for `anslen` bytes.
            let r = unsafe { recv(fd, answer.cast(), anslen as usize, 0) };
            if r < 12 {
                // Truncated or error: consume budget so floods cannot hang.
                if r < 0 {
                    break;
                }
                discard_budget -= 1;
                remaining = remaining.saturating_sub(1);
                continue;
            }
            // SAFETY: `r >= 12` bytes were written into `answer`.
            let got_id = u16::from_be_bytes(unsafe { [*answer, *answer.add(1)] });
            // SAFETY: header bytes 2..4 are within the received datagram.
            let flags = u16::from_be_bytes(unsafe { [*answer.add(2), *answer.add(3)] });
            // Require matching TXID, QR=1, and echoed question (QNAME/type/class).
            if got_id == expected_id
                && (flags & 0x8000) != 0
                && dns_question_matches(msg, msglen as usize, answer.cast_const(), r as usize)
            {
                // SAFETY: `fd` was opened above.
                unsafe { close(fd) };
                return r as c_int;
            }
            // Mismatched spoof: continue polling for the real answer.
            discard_budget -= 1;
            remaining = remaining.saturating_sub(1);
        }
        // SAFETY: `fd` was opened above.
        unsafe { close(fd) };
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
    if dname.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: ensure `_res` is initialized (search list / ndots).
    unsafe {
        if (_res.options & RES_INIT) == 0 {
            res_init();
        }
    }
    // SAFETY: `dname` is NUL-terminated.
    let name = unsafe { CStr::from_ptr(dname) }.to_bytes();
    let dots = name.iter().filter(|&&b| b == b'.').count();
    // SAFETY: reading `_res` after `res_init` (single-threaded resolver use).
    let ndots = unsafe { (_res.ndots_nsort & 0x0f) as usize };
    let trailing_dot = name.last() == Some(&b'.');
    let try_as_is = trailing_dot || dots >= ndots;
    if try_as_is {
        // SAFETY: same contract as `res_query`.
        let rc = unsafe { res_query(dname, class_val, type_val, answer, anslen) };
        if rc >= 0 {
            return rc;
        }
        if trailing_dot {
            return rc;
        }
    }
    // Search list: append each `dnsrch` domain.
    let mut last_err = -1;
    // SAFETY: `_res.dnsrch` entries are null or NUL-terminated from `res_init`.
    let search = unsafe { _res.dnsrch };
    for &dom in search.iter() {
        if dom.is_null() {
            break;
        }
        // SAFETY: domain entry is NUL-terminated when set by `res_init`.
        let rc = unsafe { res_querydomain(dname, dom, class_val, type_val, answer, anslen) };
        if rc >= 0 {
            return rc;
        }
        last_err = rc;
    }
    if !try_as_is {
        // SAFETY: final absolute attempt.
        return unsafe { res_query(dname, class_val, type_val, answer, anslen) };
    }
    last_err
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
