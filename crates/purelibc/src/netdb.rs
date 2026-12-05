//! Network host/service database and DNS resolver (`<netdb.h>`).

use core::ffi::{CStr, c_char, c_int, c_uint};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc};
use purelibc_core::net::{
    AF_INET, AF_INET6, AF_UNSPEC, DNS_TYPE_A, DNS_TYPE_AAAA, DnsStatus, IPPROTO_TCP, IPPROTO_UDP,
    ResolvedAddr, SOCK_DGRAM, SOCK_STREAM, decode_dns_response_ex, encode_dns_query, format_ipv4,
    format_ipv6, gai_error_str, htons_u16, lookup_hosts, lookup_hosts_canon, lookup_services,
    ntohs_u16, parse_ipv4, parse_ipv6, parse_port, parse_resolv_conf, reverse_hosts,
    reverse_services, split_ipv6_scope,
};
pub use purelibc_core::net::{
    AI_ADDRCONFIG, AI_ALL, AI_CANONNAME, AI_NUMERICHOST, AI_NUMERICSERV, AI_PASSIVE, AI_V4MAPPED,
    EAI_ADDRFAMILY, EAI_AGAIN, EAI_BADFLAGS, EAI_FAIL, EAI_FAMILY, EAI_MEMORY, EAI_NODATA,
    EAI_NONAME, EAI_OVERFLOW, EAI_SERVICE, EAI_SOCKTYPE, EAI_SYSTEM, IPPORT_RESERVED, NI_DGRAM,
    NI_MAXHOST, NI_MAXSERV, NI_NAMEREQD, NI_NOFQDN, NI_NUMERICHOST, NI_NUMERICSCOPE,
    NI_NUMERICSERV, addrinfo, hostent, netent, protoent, servent,
};

use crate::errno::{EINVAL, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::ffi::{SyncCell, cstr};
use crate::net::if_::{IF_NAMESIZE, if_indextoname, if_nametoindex};
use crate::netinet::in_::{in_addr, in6_addr, sockaddr_in, sockaddr_in6};
use crate::poll::{POLLIN, poll, pollfd};
use crate::sync::SpinLock;
use crate::sys::random::getrandom;
use crate::sys::socket::{SOCK_CLOEXEC, bind, connect, recv, sa_family_t, send, sockaddr, socket};
use crate::types::{size_t, socklen_t};
use crate::unistd::{close, read};

const MAX_CANDIDATES: usize = 32;
const MAX_DNS_NAMESERVERS: usize = 3;

struct MallocSlice {
    ptr: *mut u8,
    len: usize,
}

impl MallocSlice {
    fn read_file(path: &CStr, max_bytes: usize) -> Option<Self> {
        // SAFETY: `path` is NUL-terminated.
        let fd = unsafe { openat_raw(AT_FDCWD, path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
        if fd < 0 {
            return None;
        }
        let buf = malloc(max_bytes).cast::<u8>();
        if buf.is_null() {
            // SAFETY: `fd` opened above.
            let _ = unsafe { close(fd) };
            return None;
        }
        let mut total = 0usize;
        while total < max_bytes {
            // SAFETY: `buf.add(total)` has `max_bytes - total` writable bytes.
            let n = unsafe { read(fd, buf.add(total).cast(), max_bytes - total) };
            if n <= 0 {
                break;
            }
            total += n as usize;
        }
        // SAFETY: `fd` opened above.
        let _ = unsafe { close(fd) };
        Some(Self {
            ptr: buf,
            len: total,
        })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` has `len` initialized bytes while `self` is alive.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for MallocSlice {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` came from `malloc`.
            unsafe { free(self.ptr.cast()) };
        }
    }
}

/// Returns human-readable error message for an `EAI_*` status (`gai_strerror(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gai_strerror(errcode: c_int) -> *const c_char {
    gai_error_str(errcode).as_ptr().cast()
}

/// Frees a linked list of `addrinfo` structures returned by [`getaddrinfo`] (`freeaddrinfo(3)`).
///
/// # Safety
///
/// `res` must be null or a valid head pointer allocated by [`getaddrinfo`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn freeaddrinfo(res: *mut addrinfo) {
    let mut cur = res;
    while !cur.is_null() {
        // SAFETY: each node in the list was allocated by `getaddrinfo` via `malloc`.
        let next = unsafe { (*cur).ai_next };
        // SAFETY: `ai_addr` was allocated via `malloc` or is null.
        let addr_ptr = unsafe { (*cur).ai_addr };
        if !addr_ptr.is_null() {
            // SAFETY: `addr_ptr` came from `malloc`.
            unsafe { free(addr_ptr.cast()) };
        }
        // SAFETY: `ai_canonname` was allocated via `malloc` or is null.
        let cname_ptr = unsafe { (*cur).ai_canonname };
        if !cname_ptr.is_null() {
            // SAFETY: `cname_ptr` came from `malloc`.
            unsafe { free(cname_ptr.cast()) };
        }
        // SAFETY: `cur` came from `malloc`.
        unsafe { free(cur.cast()) };
        cur = next;
    }
}

fn push_unique(out: &mut [ResolvedAddr; MAX_CANDIDATES], count: &mut usize, item: ResolvedAddr) {
    if matches!(item, ResolvedAddr::None) || *count >= MAX_CANDIDATES {
        return;
    }
    if out[..*count].contains(&item) {
        return;
    }
    out[*count] = item;
    *count += 1;
}

fn parse_scope_id(scope: &[u8]) -> Option<u32> {
    if scope.is_empty() {
        return None;
    }
    if scope.iter().all(|b| b.is_ascii_digit()) {
        let mut val: u32 = 0;
        for &b in scope {
            val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        }
        return Some(val);
    }
    if scope.len() >= IF_NAMESIZE {
        return None;
    }
    let mut buf = [0u8; IF_NAMESIZE];
    buf[..scope.len()].copy_from_slice(scope);
    // SAFETY: `buf` is NUL-terminated.
    let idx = unsafe { if_nametoindex(buf.as_ptr().cast()) };
    if idx == 0 { None } else { Some(idx) }
}

fn is_localhost_ascii(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"localhost") || name.eq_ignore_ascii_case(b"localhost.")
}

#[allow(clippy::undocumented_unsafe_blocks)]
fn ephemeral_port() -> u16 {
    let mut b = [0u8; 2];
    // SAFETY: stack buffer.
    let n = unsafe { getrandom(b.as_mut_ptr().cast(), b.len() as size_t, 0) };
    let v = if n as usize >= 2 {
        u16::from_ne_bytes(b)
    } else {
        0
    };
    // Ephemeral range 49152–65535.
    49152 + (v % (65535 - 49152 + 1))
}

#[allow(clippy::undocumented_unsafe_blocks)]
fn dns_sockaddr(ns: ResolvedAddr) -> Option<([u8; 28], socklen_t, c_int)> {
    match ns {
        ResolvedAddr::V4(ip) => {
            let dst_sa = sockaddr_in {
                sin_family: AF_INET as sa_family_t,
                sin_port: htons_u16(53),
                sin_addr: in_addr {
                    s_addr: u32::from_ne_bytes(ip),
                },
                sin_zero: [0; 8],
            };
            let mut raw = [0u8; 28];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&raw const dst_sa).cast::<u8>(),
                    raw.as_mut_ptr(),
                    core::mem::size_of::<sockaddr_in>(),
                );
            }
            Some((
                raw,
                core::mem::size_of::<sockaddr_in>() as socklen_t,
                AF_INET,
            ))
        }
        ResolvedAddr::V6(ip, scope_id) => {
            let dst_sa = sockaddr_in6 {
                sin6_family: AF_INET6 as sa_family_t,
                sin6_port: htons_u16(53),
                sin6_flowinfo: 0,
                sin6_addr: in6_addr { s6_addr: ip },
                sin6_scope_id: scope_id,
            };
            let mut raw = [0u8; 28];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&raw const dst_sa).cast::<u8>(),
                    raw.as_mut_ptr(),
                    core::mem::size_of::<sockaddr_in6>(),
                );
            }
            Some((
                raw,
                core::mem::size_of::<sockaddr_in6>() as socklen_t,
                AF_INET6,
            ))
        }
        ResolvedAddr::None => None,
    }
}

fn apply_dns_records(
    recs: &[ResolvedAddr],
    cnt: usize,
    out: &mut [ResolvedAddr; MAX_CANDIDATES],
    out_len: &mut usize,
) -> bool {
    for &rec in recs.iter().take(cnt) {
        push_unique(out, out_len, rec);
    }
    cnt > 0
}

fn take_dns_canon(src: &[u8], src_len: usize, dest: &mut [u8], dest_len: &mut usize) {
    if src_len == 0 || src_len >= dest.len() {
        return;
    }
    dest[..src_len].copy_from_slice(&src[..src_len]);
    *dest_len = src_len;
}

#[allow(clippy::undocumented_unsafe_blocks, clippy::too_many_arguments)]
fn send_dns_tcp(
    ns: ResolvedAddr,
    pkt: &[u8],
    txid: u16,
    qtype: u16,
    out: &mut [ResolvedAddr; MAX_CANDIDATES],
    out_len: &mut usize,
    canon_out: &mut [u8],
    canon_len: &mut usize,
) -> Result<bool, c_int> {
    let Some((dst_buf, dst_len, family)) = dns_sockaddr(ns) else {
        return Ok(false);
    };
    let fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if fd < 0 {
        return Ok(false);
    }
    // SAFETY: `dst_buf` holds a sockaddr of `dst_len` bytes.
    if unsafe { connect(fd, dst_buf.as_ptr().cast(), dst_len) } != 0 {
        let _ = unsafe { close(fd) };
        return Ok(false);
    }
    let mut framed = [0u8; 514];
    if pkt.len() > 512 {
        let _ = unsafe { close(fd) };
        return Ok(false);
    }
    framed[0..2].copy_from_slice(&(pkt.len() as u16).to_be_bytes());
    framed[2..2 + pkt.len()].copy_from_slice(pkt);
    // SAFETY: connected stream; framed query is readable.
    let sent = unsafe { send(fd, framed.as_ptr().cast(), 2 + pkt.len(), 0) };
    if sent < 0 {
        let _ = unsafe { close(fd) };
        return Ok(false);
    }
    let mut pfd = pollfd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` writable.
    if unsafe { poll(&mut pfd, 1, 3000) } <= 0 {
        let _ = unsafe { close(fd) };
        return Ok(false);
    }
    let mut hdr = [0u8; 2];
    // SAFETY: `hdr` writable.
    if unsafe { recv(fd, hdr.as_mut_ptr().cast(), 2, 0) } != 2 {
        let _ = unsafe { close(fd) };
        return Ok(false);
    }
    let resp_len = u16::from_be_bytes(hdr) as usize;
    if resp_len == 0 || resp_len > 4096 {
        let _ = unsafe { close(fd) };
        return Ok(false);
    }
    let mut resp = [0u8; 4096];
    let mut got = 0usize;
    while got < resp_len {
        let mut pfd2 = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        if unsafe { poll(&mut pfd2, 1, 3000) } <= 0 {
            break;
        }
        let n = unsafe { recv(fd, resp.as_mut_ptr().add(got).cast(), resp_len - got, 0) };
        if n <= 0 {
            break;
        }
        got += n as usize;
    }
    let _ = unsafe { close(fd) };
    if got < resp_len {
        return Ok(false);
    }
    let mut recs = [ResolvedAddr::None; 16];
    let mut cbuf = [0u8; 256];
    let mut clen = 0usize;
    match decode_dns_response_ex(
        &resp[..resp_len],
        txid,
        qtype,
        &mut recs,
        &mut cbuf,
        &mut clen,
    ) {
        DnsStatus::Ok(cnt) => {
            take_dns_canon(&cbuf, clen, canon_out, canon_len);
            Ok(apply_dns_records(&recs, cnt, out, out_len))
        }
        DnsStatus::NxDomain => Err(EAI_NONAME),
        DnsStatus::TryAgain | DnsStatus::Truncated | DnsStatus::Fail => Ok(false),
    }
}

#[allow(
    clippy::undocumented_unsafe_blocks,
    clippy::field_reassign_with_default,
    clippy::too_many_arguments
)]
fn send_dns_udp(
    ns: ResolvedAddr,
    qname: &[u8],
    qtype: u16,
    txid: u16,
    out: &mut [ResolvedAddr; MAX_CANDIDATES],
    out_len: &mut usize,
    canon_out: &mut [u8],
    canon_len: &mut usize,
) -> Result<bool, c_int> {
    let mut pkt = [0u8; 512];
    let Some(pkt_len) = encode_dns_query(txid, qname, qtype, &mut pkt) else {
        return Ok(false);
    };

    let Some((dst_buf, dst_len, family)) = dns_sockaddr(ns) else {
        return Ok(false);
    };
    let fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return Err(EAI_SYSTEM);
    }

    // Explicit ephemeral source port (Kaminsky: port + txid entropy).
    let sport = ephemeral_port();
    let bind_rc = if family == AF_INET {
        let bind_sa = sockaddr_in {
            sin_family: AF_INET as sa_family_t,
            sin_port: htons_u16(sport),
            sin_addr: in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        unsafe {
            bind(
                fd,
                (&raw const bind_sa).cast(),
                core::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        }
    } else {
        let bind_sa = sockaddr_in6 {
            sin6_family: AF_INET6 as sa_family_t,
            sin6_port: htons_u16(sport),
            sin6_flowinfo: 0,
            sin6_addr: in6_addr { s6_addr: [0; 16] },
            sin6_scope_id: 0,
        };
        // SAFETY: `bind_sa` is a valid IPv6 sockaddr for this socket.
        unsafe {
            bind(
                fd,
                (&raw const bind_sa).cast(),
                core::mem::size_of::<sockaddr_in6>() as socklen_t,
            )
        }
    };
    if bind_rc != 0 {
        // Fall back to kernel-chosen port.
        let _ = bind_rc;
    }

    // Connect so the kernel drops replies from anyone other than this nameserver.
    // SAFETY: `dst_buf` holds a sockaddr of `dst_len` bytes for `ns`.
    if unsafe { connect(fd, dst_buf.as_ptr().cast(), dst_len) } != 0 {
        let _ = unsafe { close(fd) };
        return Ok(false);
    }

    for attempt in 0..2 {
        // SAFETY: connected datagram socket; `pkt` is readable for `pkt_len`.
        let sent = unsafe { send(fd, pkt.as_ptr().cast(), pkt_len, 0) };
        if sent < 0 {
            continue;
        }
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is writable.
        let prc = unsafe { poll(&mut pfd, 1, 800 + attempt * 400) };
        if prc <= 0 {
            continue;
        }
        let mut resp = [0u8; 1024];
        // SAFETY: `resp` is writable; connected socket filters peer.
        let n = unsafe { recv(fd, resp.as_mut_ptr().cast(), resp.len(), 0) };
        if n <= 0 {
            continue;
        }
        let mut recs = [ResolvedAddr::None; 16];
        let mut cbuf = [0u8; 256];
        let mut clen = 0usize;
        match decode_dns_response_ex(
            &resp[..n as usize],
            txid,
            qtype,
            &mut recs,
            &mut cbuf,
            &mut clen,
        ) {
            DnsStatus::Ok(cnt) => {
                let _ = unsafe { close(fd) };
                take_dns_canon(&cbuf, clen, canon_out, canon_len);
                return Ok(apply_dns_records(&recs, cnt, out, out_len));
            }
            DnsStatus::NxDomain => {
                let _ = unsafe { close(fd) };
                return Err(EAI_NONAME);
            }
            DnsStatus::Truncated => {
                let _ = unsafe { close(fd) };
                return send_dns_tcp(
                    ns,
                    &pkt[..pkt_len],
                    txid,
                    qtype,
                    out,
                    out_len,
                    canon_out,
                    canon_len,
                );
            }
            DnsStatus::TryAgain | DnsStatus::Fail => continue,
        }
    }
    let _ = unsafe { close(fd) };
    Ok(false)
}

fn query_dns_nameservers(
    host: &[u8],
    want_v4: bool,
    want_v6: bool,
    out: &mut [ResolvedAddr; MAX_CANDIDATES],
    out_len: &mut usize,
    canon_out: &mut [u8],
    canon_len: &mut usize,
) -> c_int {
    let mut ns_list = [ResolvedAddr::None; MAX_DNS_NAMESERVERS];
    let mut ns_cnt = 0usize;
    if let Some(resolv) = MallocSlice::read_file(c"/etc/resolv.conf", 8192) {
        ns_cnt = parse_resolv_conf(resolv.as_slice(), &mut ns_list);
    }
    if ns_cnt == 0 {
        ns_list[0] = ResolvedAddr::V4([127, 0, 0, 1]);
        ns_cnt = 1;
    }

    // Independent random transaction IDs (not clock/pid-derived). Fail closed
    // if the kernel cannot provide entropy — never fall back to txid 0.
    let mut id_bytes = [0u8; 2];
    // SAFETY: `id_bytes` is a writable stack buffer.
    let n = unsafe { getrandom(id_bytes.as_mut_ptr().cast(), id_bytes.len() as size_t, 0) };
    if (n as usize) < id_bytes.len() {
        return EAI_AGAIN;
    }
    let base_id = {
        let v = u16::from_ne_bytes(id_bytes);
        if v == 0 { 0xA5A5 } else { v }
    };

    let mut any_nxdomain = false;
    let mut any_fail = false;
    // Cap nameserver fan-out so a hostile resolv.conf cannot stall forever
    // (each NS does ≤2 UDP attempts at ≤1.2s plus optional TCP).
    for (idx, &ns) in ns_list.iter().take(ns_cnt.min(2)).enumerate() {
        let mut answered = false;
        if want_v4 {
            match send_dns_udp(
                ns,
                host,
                DNS_TYPE_A,
                base_id.wrapping_add((idx as u16).wrapping_mul(2)),
                out,
                out_len,
                canon_out,
                canon_len,
            ) {
                Ok(found) => answered |= found,
                Err(EAI_NONAME) => any_nxdomain = true,
                Err(_) => any_fail = true,
            }
        }
        if want_v6 {
            match send_dns_udp(
                ns,
                host,
                DNS_TYPE_AAAA,
                base_id.wrapping_add((idx as u16).wrapping_mul(2).wrapping_add(1)),
                out,
                out_len,
                canon_out,
                canon_len,
            ) {
                Ok(found) => answered |= found,
                Err(EAI_NONAME) => any_nxdomain = true,
                Err(_) => any_fail = true,
            }
        }
        if answered || *out_len > 0 {
            return 0;
        }
    }

    if any_nxdomain {
        EAI_NONAME
    } else if any_fail {
        EAI_FAIL
    } else {
        EAI_AGAIN
    }
}

fn alloc_c_string(bytes: &[u8]) -> *mut c_char {
    let ptr = malloc(bytes.len() + 1).cast::<u8>();
    if ptr.is_null() {
        return null_mut();
    }
    // SAFETY: `bytes` is readable for `bytes.len()`, `ptr` has `bytes.len() + 1`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        *ptr.add(bytes.len()) = 0;
    }
    ptr.cast()
}

fn build_addrinfo_node(
    addr: ResolvedAddr,
    port: u16,
    socktype: c_int,
    protocol: c_int,
    canon: Option<&[u8]>,
) -> *mut addrinfo {
    let node = malloc(core::mem::size_of::<addrinfo>()).cast::<addrinfo>();
    if node.is_null() {
        return null_mut();
    }
    let (family, addrlen, sa_ptr): (c_int, socklen_t, *mut sockaddr) = match addr {
        ResolvedAddr::V4(ip) => {
            let sz = core::mem::size_of::<sockaddr_in>();
            let p = malloc(sz).cast::<sockaddr_in>();
            if p.is_null() {
                // SAFETY: `node` came from `malloc`.
                unsafe { free(node.cast()) };
                return null_mut();
            }
            let sa = sockaddr_in {
                sin_family: AF_INET as sa_family_t,
                sin_port: htons_u16(port),
                sin_addr: in_addr {
                    s_addr: u32::from_ne_bytes(ip),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `p` is aligned and writable for `sockaddr_in`.
            unsafe { *p = sa };
            (AF_INET, sz as socklen_t, p.cast())
        }
        ResolvedAddr::V6(ip, scope_id) => {
            let sz = core::mem::size_of::<sockaddr_in6>();
            let p = malloc(sz).cast::<sockaddr_in6>();
            if p.is_null() {
                // SAFETY: `node` came from `malloc`.
                unsafe { free(node.cast()) };
                return null_mut();
            }
            let sa = sockaddr_in6 {
                sin6_family: AF_INET6 as sa_family_t,
                sin6_port: htons_u16(port),
                sin6_flowinfo: 0,
                sin6_addr: in6_addr { s6_addr: ip },
                sin6_scope_id: scope_id,
            };
            // SAFETY: `p` is aligned and writable for `sockaddr_in6`.
            unsafe { *p = sa };
            (AF_INET6, sz as socklen_t, p.cast())
        }
        ResolvedAddr::None => {
            // SAFETY: `node` came from `malloc`.
            unsafe { free(node.cast()) };
            return null_mut();
        }
    };
    let canon_ptr = match canon {
        Some(c) => {
            let p = alloc_c_string(c);
            if p.is_null() {
                // SAFETY: `sa_ptr` and `node` were allocated above.
                unsafe {
                    free(sa_ptr.cast());
                    free(node.cast());
                }
                return null_mut();
            }
            p
        }
        None => null_mut(),
    };

    // SAFETY: `node` is aligned and writable for `addrinfo`.
    unsafe {
        *node = addrinfo {
            ai_flags: 0,
            ai_family: family,
            ai_socktype: socktype,
            ai_protocol: protocol,
            ai_addrlen: addrlen,
            ai_addr: sa_ptr,
            ai_canonname: canon_ptr,
            ai_next: null_mut(),
        };
    }
    node
}

/// Resolves host and service names to a linked list of socket address structures (`getaddrinfo(3)`).
///
/// # Safety
///
/// `res` must be non-null and writable; non-null `node`, `service`, and `hints` must be valid.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const addrinfo,
    res: *mut *mut addrinfo,
) -> c_int {
    if res.is_null() {
        set_errno(EINVAL);
        return EAI_SYSTEM;
    }
    // SAFETY: `res` is writable.
    unsafe { *res = null_mut() };

    let hint = if hints.is_null() {
        addrinfo::default()
    } else {
        // SAFETY: `hints` is readable per caller contract.
        unsafe { *hints }
    };
    if hint.ai_family != AF_UNSPEC && hint.ai_family != AF_INET && hint.ai_family != AF_INET6 {
        return EAI_FAMILY;
    }
    if hint.ai_socktype != 0 && hint.ai_socktype != SOCK_STREAM && hint.ai_socktype != SOCK_DGRAM {
        return EAI_SOCKTYPE;
    }

    // SAFETY: `node` and `service` are null or NUL-terminated per caller contract.
    let node_bytes = unsafe { cstr(node) };
    // SAFETY: `service` is null or NUL-terminated.
    let svc_bytes = unsafe { cstr(service) };
    if node_bytes.is_none() && svc_bytes.is_none() {
        return EAI_NONAME;
    }
    if node_bytes.is_some_and(|b| b.is_empty()) && svc_bytes.is_none() {
        return EAI_NONAME;
    }

    let mut forced_socktype = hint.ai_socktype;
    let mut forced_proto = hint.ai_protocol;
    let port: u16 = match svc_bytes {
        None | Some(b"") => 0,
        Some(sb) => {
            if let Some(p) = parse_port(sb) {
                p
            } else if (hint.ai_flags & AI_NUMERICSERV) != 0 {
                return EAI_NONAME;
            } else if let Some(services) = MallocSlice::read_file(c"/etc/services", 512 * 1024) {
                if let Some((p, st, pr)) =
                    lookup_services(services.as_slice(), sb, hint.ai_socktype, hint.ai_protocol)
                {
                    if forced_socktype == 0 {
                        forced_socktype = st;
                    }
                    if forced_proto == 0 {
                        forced_proto = pr;
                    }
                    p
                } else {
                    return EAI_SERVICE;
                }
            } else {
                return EAI_SERVICE;
            }
        }
    };

    let want_v4 = hint.ai_family == AF_UNSPEC || hint.ai_family == AF_INET;
    let want_v6 = hint.ai_family == AF_UNSPEC || hint.ai_family == AF_INET6;

    let mut addrs = [ResolvedAddr::None; MAX_CANDIDATES];
    let mut addr_cnt = 0usize;
    let mut canon_buf = [0u8; 256];
    let mut canon_len = 0usize;

    match node_bytes {
        None => {
            if (hint.ai_flags & AI_PASSIVE) != 0 {
                if want_v4 {
                    push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V4([0, 0, 0, 0]));
                }
                if want_v6 {
                    push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V6([0; 16], 0));
                }
            } else {
                if want_v4 {
                    push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V4([127, 0, 0, 1]));
                }
                if want_v6 {
                    let mut lo6 = [0u8; 16];
                    lo6[15] = 1;
                    push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V6(lo6, 0));
                }
            }
        }
        Some(host) => {
            if let Some(ip4) = parse_ipv4(host) {
                if hint.ai_family == AF_INET6 && (hint.ai_flags & AI_V4MAPPED) != 0 {
                    let mut mapped = [0u8; 16];
                    mapped[10] = 0xff;
                    mapped[11] = 0xff;
                    mapped[12..16].copy_from_slice(&ip4);
                    push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V6(mapped, 0));
                } else if want_v4 {
                    push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V4(ip4));
                } else {
                    return EAI_NONAME;
                }
            } else {
                let (ip6_part, scope_part) = split_ipv6_scope(host);
                if let Some(ip6) = parse_ipv6(ip6_part) {
                    if !want_v6 {
                        return EAI_NONAME;
                    }
                    let scope_id = match scope_part {
                        None => 0,
                        Some(s) => match parse_scope_id(s) {
                            Some(id) => id,
                            None => return EAI_NONAME,
                        },
                    };
                    push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V6(ip6, scope_id));
                } else if (hint.ai_flags & AI_NUMERICHOST) != 0 {
                    return EAI_NONAME;
                } else {
                    if let Some(hosts_file) = MallocSlice::read_file(c"/etc/hosts", 64 * 1024) {
                        let mut raw_hosts = [ResolvedAddr::None; 16];
                        let hcnt = lookup_hosts(
                            hosts_file.as_slice(),
                            host,
                            hint.ai_family,
                            &mut raw_hosts,
                        );
                        for &rec in raw_hosts.iter().take(hcnt) {
                            push_unique(&mut addrs, &mut addr_cnt, rec);
                        }
                        if (hint.ai_flags & AI_CANONNAME) != 0
                            && let Some(n) =
                                lookup_hosts_canon(hosts_file.as_slice(), host, &mut canon_buf)
                        {
                            canon_len = n;
                        }
                    }
                    if addr_cnt == 0 && is_localhost_ascii(host) {
                        if want_v4 {
                            push_unique(
                                &mut addrs,
                                &mut addr_cnt,
                                ResolvedAddr::V4([127, 0, 0, 1]),
                            );
                        }
                        if want_v6 {
                            let mut lo6 = [0u8; 16];
                            lo6[15] = 1;
                            push_unique(&mut addrs, &mut addr_cnt, ResolvedAddr::V6(lo6, 0));
                        }
                    }
                    if addr_cnt == 0 {
                        let rc = query_dns_nameservers(
                            host,
                            want_v4,
                            want_v6,
                            &mut addrs,
                            &mut addr_cnt,
                            &mut canon_buf,
                            &mut canon_len,
                        );
                        if rc != 0 && addr_cnt == 0 {
                            return rc;
                        }
                    }
                }
            }
            // Fall back to the query name when no CNAME / hosts canon was found.
            if (hint.ai_flags & AI_CANONNAME) != 0 && canon_len == 0 && host.len() < canon_buf.len()
            {
                canon_buf[..host.len()].copy_from_slice(host);
                canon_len = host.len();
            }
        }
    }

    if addr_cnt == 0 {
        return EAI_NONAME;
    }

    let pairs: [(c_int, c_int); 2] = if forced_socktype != 0 {
        let p = if forced_proto != 0 {
            forced_proto
        } else if forced_socktype == SOCK_DGRAM {
            IPPROTO_UDP
        } else {
            IPPROTO_TCP
        };
        [(forced_socktype, p), (0, 0)]
    } else if forced_proto == IPPROTO_UDP {
        [(SOCK_DGRAM, IPPROTO_UDP), (0, 0)]
    } else if forced_proto == IPPROTO_TCP {
        [(SOCK_STREAM, IPPROTO_TCP), (0, 0)]
    } else {
        [(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)]
    };

    let mut head: *mut addrinfo = null_mut();
    let mut tail: *mut addrinfo = null_mut();
    for &item in addrs.iter().take(addr_cnt) {
        if matches!(item, ResolvedAddr::None) {
            continue;
        }
        for &(st, pr) in &pairs {
            if st == 0 {
                break;
            }
            let cname = if head.is_null() && canon_len > 0 {
                Some(&canon_buf[..canon_len])
            } else {
                None
            };
            let node_ptr = build_addrinfo_node(item, port, st, pr, cname);
            if node_ptr.is_null() {
                // SAFETY: `head` holds partially constructed nodes.
                unsafe { freeaddrinfo(head) };
                return EAI_MEMORY;
            }
            if head.is_null() {
                head = node_ptr;
            } else {
                // SAFETY: `tail` is valid and owned by us.
                unsafe { (*tail).ai_next = node_ptr };
            }
            tail = node_ptr;
        }
    }

    // SAFETY: `res` is writable.
    unsafe { *res = head };
    0
}

fn copy_c_slice_checked(src: &[u8], dst: *mut c_char, dstlen: socklen_t) -> Result<(), c_int> {
    if dst.is_null() || dstlen == 0 {
        return Ok(());
    }
    if src.len() + 1 > dstlen as usize {
        return Err(EAI_OVERFLOW);
    }
    // SAFETY: `dst` has at least `src.len() + 1` writable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst.cast::<u8>(), src.len());
        *dst.add(src.len()) = 0;
    }
    Ok(())
}

/// Translates a socket address into host and service name strings (`getnameinfo(3)`).
///
/// # Safety
///
/// `addr` must be readable for `addrlen` bytes; non-null `host`/`serv` buffers must be writable
/// for `hostlen`/`servlen` bytes respectively.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getnameinfo(
    addr: *const sockaddr,
    addrlen: socklen_t,
    host: *mut c_char,
    hostlen: socklen_t,
    serv: *mut c_char,
    servlen: socklen_t,
    flags: c_int,
) -> c_int {
    if addr.is_null() || (addrlen as usize) < core::mem::size_of::<sa_family_t>() {
        return EAI_FAMILY;
    }
    // SAFETY: `addr` has at least `size_of::<sa_family_t>()` readable bytes.
    let family = unsafe { (*addr).sa_family } as c_int;
    let (host_addr, port, scope): (ResolvedAddr, u16, u32) = match family {
        AF_INET => {
            if (addrlen as usize) < core::mem::size_of::<sockaddr_in>() {
                return EAI_FAMILY;
            }
            let mut sa = sockaddr_in::default();
            // SAFETY: `addr` has `size_of::<sockaddr_in>()` readable bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    addr.cast::<u8>(),
                    (&raw mut sa).cast::<u8>(),
                    core::mem::size_of::<sockaddr_in>(),
                );
            }
            (
                ResolvedAddr::V4(sa.sin_addr.s_addr.to_ne_bytes()),
                ntohs_u16(sa.sin_port),
                0,
            )
        }
        AF_INET6 => {
            if (addrlen as usize) < core::mem::size_of::<sockaddr_in6>() {
                return EAI_FAMILY;
            }
            let mut sa = sockaddr_in6::default();
            // SAFETY: `addr` has `size_of::<sockaddr_in6>()` readable bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    addr.cast::<u8>(),
                    (&raw mut sa).cast::<u8>(),
                    core::mem::size_of::<sockaddr_in6>(),
                );
            }
            (
                ResolvedAddr::V6(sa.sin6_addr.s6_addr, sa.sin6_scope_id),
                ntohs_u16(sa.sin6_port),
                sa.sin6_scope_id,
            )
        }
        _ => return EAI_FAMILY,
    };

    if !host.is_null() && hostlen > 0 {
        let mut resolved = false;
        let mut host_buf = [0u8; 256];
        if (flags & NI_NUMERICHOST) == 0
            && let Some(hosts_file) = MallocSlice::read_file(c"/etc/hosts", 64 * 1024)
            && let Some(n) = reverse_hosts(hosts_file.as_slice(), host_addr, &mut host_buf)
        {
            let slice = if (flags & NI_NOFQDN) != 0
                && let Some(dot) = host_buf[..n].iter().position(|&b| b == b'.')
            {
                &host_buf[..dot]
            } else {
                &host_buf[..n]
            };
            if let Err(e) = copy_c_slice_checked(slice, host, hostlen) {
                return e;
            }
            resolved = true;
        }
        if !resolved {
            if (flags & NI_NAMEREQD) != 0 {
                return EAI_NONAME;
            }
            let mut num_buf = [0u8; 80];
            let Some(mut n) = (match host_addr {
                ResolvedAddr::V4(ip) => format_ipv4(ip, &mut num_buf),
                ResolvedAddr::V6(ip, _) => format_ipv6(&ip, &mut num_buf),
                ResolvedAddr::None => return EAI_FAIL,
            }) else {
                return EAI_FAIL;
            };
            if scope != 0 {
                if n + 1 >= num_buf.len() {
                    return EAI_OVERFLOW;
                }
                num_buf[n] = b'%';
                n += 1;
                let mut ifbuf = [0 as c_char; IF_NAMESIZE];
                // SAFETY: `ifbuf` has `IF_NAMESIZE` writable bytes.
                if !unsafe { if_indextoname(scope as c_uint, ifbuf.as_mut_ptr()) }.is_null() {
                    // SAFETY: `ifbuf` is NUL-terminated on success.
                    let ifname = unsafe { CStr::from_ptr(ifbuf.as_ptr()) }.to_bytes();
                    if n + ifname.len() >= num_buf.len() {
                        return EAI_OVERFLOW;
                    }
                    num_buf[n..n + ifname.len()].copy_from_slice(ifname);
                    n += ifname.len();
                } else {
                    let mut tmp = [0u8; 16];
                    let mut pos = tmp.len();
                    let mut v = scope;
                    while v > 0 {
                        pos -= 1;
                        tmp[pos] = b'0' + (v % 10) as u8;
                        v /= 10;
                    }
                    let d = &tmp[pos..];
                    if n + d.len() >= num_buf.len() {
                        return EAI_OVERFLOW;
                    }
                    num_buf[n..n + d.len()].copy_from_slice(d);
                    n += d.len();
                }
            }
            if let Err(e) = copy_c_slice_checked(&num_buf[..n], host, hostlen) {
                return e;
            }
        }
    }

    if !serv.is_null() && servlen > 0 {
        let mut resolved = false;
        let mut svc_buf = [0u8; 64];
        let is_udp = (flags & NI_DGRAM) != 0;
        if (flags & NI_NUMERICSERV) == 0
            && let Some(services) = MallocSlice::read_file(c"/etc/services", 512 * 1024)
            && let Some(n) = reverse_services(services.as_slice(), port, is_udp, &mut svc_buf)
        {
            if let Err(e) = copy_c_slice_checked(&svc_buf[..n], serv, servlen) {
                return e;
            }
            resolved = true;
        }
        if !resolved {
            let mut tmp = [0u8; 8];
            let mut pos = tmp.len();
            let mut v = port;
            if v == 0 {
                pos -= 1;
                tmp[pos] = b'0';
            } else {
                while v > 0 {
                    pos -= 1;
                    tmp[pos] = b'0' + (v % 10) as u8;
                    v /= 10;
                }
            }
            if let Err(e) = copy_c_slice_checked(&tmp[pos..], serv, servlen) {
                return e;
            }
        }
    }

    0
}

// ---------------------------------------------------------------------------
// Legacy NSS enumerators: hosts / networks / protocols / services
// ---------------------------------------------------------------------------

struct EtcCursor {
    buf: *mut u8,
    len: usize,
    pos: usize,
    stayopen: bool,
}

// SAFETY: accessed exclusively under a `SpinLock`.
unsafe impl Send for EtcCursor {}

impl EtcCursor {
    const fn new() -> Self {
        Self {
            buf: null_mut(),
            len: 0,
            pos: 0,
            stayopen: false,
        }
    }

    fn open(&mut self, path: &CStr, max_bytes: usize, stayopen: bool) {
        self.stayopen = stayopen;
        self.pos = 0;
        if self.buf.is_null()
            && let Some(data) = MallocSlice::read_file(path, max_bytes)
        {
            self.buf = data.ptr;
            self.len = data.len;
            core::mem::forget(data);
        }
    }

    fn close(&mut self) {
        if !self.buf.is_null() {
            // SAFETY: `self.buf` came from `MallocSlice::read_file`.
            unsafe { free(self.buf.cast()) };
            self.buf = null_mut();
        }
        self.len = 0;
        self.pos = 0;
        self.stayopen = false;
    }

    fn next_line(&mut self, path: &CStr, max_bytes: usize) -> Option<&[u8]> {
        if self.buf.is_null() {
            let data = MallocSlice::read_file(path, max_bytes)?;
            self.buf = data.ptr;
            self.len = data.len;
            core::mem::forget(data);
            self.pos = 0;
        }
        while self.pos < self.len {
            // SAFETY: `self.pos < self.len` inside owned `self.buf`.
            let slice = unsafe { core::slice::from_raw_parts(self.buf, self.len) };
            let rest = &slice[self.pos..];
            let nl = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
            let mut line = &rest[..nl];
            self.pos = (self.pos + nl + 1).min(self.len);
            if let Some(hash) = line.iter().position(|&b| b == b'#') {
                line = &line[..hash];
            }
            while line.first().is_some_and(|b| b.is_ascii_whitespace()) {
                line = &line[1..];
            }
            while line.last().is_some_and(|b| b.is_ascii_whitespace()) {
                line = &line[..line.len() - 1];
            }
            if !line.is_empty() {
                return Some(line);
            }
        }
        None
    }
}

fn split_fields<'a>(mut line: &'a [u8], out: &mut [&'a [u8]; 16]) -> usize {
    let mut n = 0usize;
    while !line.is_empty() && n < out.len() {
        while line.first().is_some_and(|b| b.is_ascii_whitespace()) {
            line = &line[1..];
        }
        if line.is_empty() {
            break;
        }
        let end = line
            .iter()
            .position(|b| b.is_ascii_whitespace())
            .unwrap_or(line.len());
        out[n] = &line[..end];
        n += 1;
        line = &line[end..];
    }
    n
}

fn copy_cstr_buf(dst: &mut [u8], src: &[u8]) -> *mut c_char {
    let n = src.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
    dst.as_mut_ptr().cast()
}

fn parse_u32_ascii(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_net_addr(s: &[u8]) -> Option<u32> {
    let mut parts = [0u32; 4];
    let mut cnt = 0usize;
    for seg in s.split(|&b| b == b'.') {
        if cnt >= 4 {
            return None;
        }
        let val = parse_u32_ascii(seg)?;
        if val > 255 {
            return None;
        }
        parts[cnt] = val;
        cnt += 1;
    }
    match cnt {
        1 => Some(parts[0]),
        2 => Some((parts[0] << 8) | parts[1]),
        3 => Some((parts[0] << 16) | (parts[1] << 8) | parts[2]),
        4 => Some((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]),
        _ => None,
    }
}

struct HostDbBuf {
    name: [u8; 256],
    aliases_buf: [[u8; 128]; 8],
    aliases_ptrs: [*mut c_char; 9],
    addr_bytes: [u8; 16],
    addr_list: [*mut c_char; 2],
    ent: hostent,
}

// SAFETY: accessed only under `HOST_CUR` lock or caller static `hostent` buffer.
unsafe impl Sync for HostDbBuf {}

static HOST_CUR: SpinLock<EtcCursor> = SpinLock::new(EtcCursor::new());
static HOST_BUF: SyncCell<HostDbBuf> = SyncCell::new(HostDbBuf {
    name: [0; 256],
    aliases_buf: [[0; 128]; 8],
    aliases_ptrs: [null_mut(); 9],
    addr_bytes: [0; 16],
    addr_list: [null_mut(); 2],
    ent: hostent {
        h_name: null_mut(),
        h_aliases: null_mut(),
        h_addrtype: 0,
        h_length: 0,
        h_addr_list: null_mut(),
    },
});

/// Opens/rewinds host database (`/etc/hosts`) (`sethostent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn sethostent(stayopen: c_int) {
    HOST_CUR
        .lock()
        .open(c"/etc/hosts", 64 * 1024, stayopen != 0);
}

/// Closes host database (`/etc/hosts`) (`endhostent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endhostent() {
    HOST_CUR.lock().close();
}

/// Reads next entry from `/etc/hosts` (`gethostent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gethostent() -> *mut hostent {
    let mut cur = HOST_CUR.lock();
    while let Some(line) = cur.next_line(c"/etc/hosts", 64 * 1024) {
        let mut fields: [&[u8]; 16] = [&[]; 16];
        let nf = split_fields(line, &mut fields);
        if nf < 2 {
            continue;
        }
        let (atype, alen, raw_addr): (c_int, c_int, [u8; 16]) =
            if let Some(ip4) = parse_ipv4(fields[0]) {
                let mut a = [0u8; 16];
                a[..4].copy_from_slice(&ip4);
                (AF_INET, 4, a)
            } else if let Some(ip6) = parse_ipv6(fields[0]) {
                (AF_INET6, 16, ip6)
            } else {
                continue;
            };
        // SAFETY: `HOST_BUF` is a static buffer per POSIX non-reentrant `gethostent` contract.
        let hb = unsafe { &mut *HOST_BUF.as_ptr() };
        hb.addr_bytes = raw_addr;
        hb.addr_list[0] = hb.addr_bytes.as_mut_ptr().cast();
        hb.addr_list[1] = null_mut();
        hb.ent.h_name = copy_cstr_buf(&mut hb.name, fields[1]);
        let acnt = (nf - 2).min(8);
        for i in 0..acnt {
            hb.aliases_ptrs[i] = copy_cstr_buf(&mut hb.aliases_buf[i], fields[2 + i]);
        }
        hb.aliases_ptrs[acnt] = null_mut();
        hb.ent.h_aliases = hb.aliases_ptrs.as_mut_ptr();
        hb.ent.h_addrtype = atype;
        hb.ent.h_length = alen;
        hb.ent.h_addr_list = hb.addr_list.as_mut_ptr();
        return &raw mut hb.ent;
    }
    null_mut()
}

struct NetDbBuf {
    name: [u8; 256],
    aliases_buf: [[u8; 128]; 8],
    aliases_ptrs: [*mut c_char; 9],
    ent: netent,
}

// SAFETY: accessed only for POSIX non-reentrant static `netent` return buffer.
unsafe impl Sync for NetDbBuf {}

static NET_CUR: SpinLock<EtcCursor> = SpinLock::new(EtcCursor::new());
static NET_BUF: SyncCell<NetDbBuf> = SyncCell::new(NetDbBuf {
    name: [0; 256],
    aliases_buf: [[0; 128]; 8],
    aliases_ptrs: [null_mut(); 9],
    ent: netent {
        n_name: null_mut(),
        n_aliases: null_mut(),
        n_addrtype: 0,
        n_net: 0,
    },
});

/// Opens/rewinds network database (`/etc/networks`) (`setnetent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setnetent(stayopen: c_int) {
    NET_CUR
        .lock()
        .open(c"/etc/networks", 64 * 1024, stayopen != 0);
}

/// Closes network database (`/etc/networks`) (`endnetent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endnetent() {
    NET_CUR.lock().close();
}

/// Reads next entry from `/etc/networks` (`getnetent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getnetent() -> *mut netent {
    let mut cur = NET_CUR.lock();
    while let Some(line) = cur.next_line(c"/etc/networks", 64 * 1024) {
        let mut fields: [&[u8]; 16] = [&[]; 16];
        let nf = split_fields(line, &mut fields);
        if nf < 2 {
            continue;
        }
        let Some(net_num) = parse_net_addr(fields[1]) else {
            continue;
        };
        // SAFETY: `NET_BUF` is static POSIX return buffer.
        let nb = unsafe { &mut *NET_BUF.as_ptr() };
        nb.ent.n_name = copy_cstr_buf(&mut nb.name, fields[0]);
        let acnt = (nf - 2).min(8);
        for i in 0..acnt {
            nb.aliases_ptrs[i] = copy_cstr_buf(&mut nb.aliases_buf[i], fields[2 + i]);
        }
        nb.aliases_ptrs[acnt] = null_mut();
        nb.ent.n_aliases = nb.aliases_ptrs.as_mut_ptr();
        nb.ent.n_addrtype = AF_INET;
        nb.ent.n_net = net_num;
        return &raw mut nb.ent;
    }
    null_mut()
}

/// Finds network entry by address (`getnetbyaddr(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getnetbyaddr(net: u32, type_: c_int) -> *mut netent {
    let stay = NET_CUR.lock().stayopen;
    setnetent(1);
    let mut found = null_mut();
    loop {
        let ent = getnetent();
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` points to static `NET_BUF.ent`.
        let e = unsafe { &*ent };
        if e.n_net == net && (type_ == 0 || e.n_addrtype == type_) {
            found = ent;
            break;
        }
    }
    if !stay {
        endnetent();
    }
    found
}

/// Finds network entry by name (`getnetbyname(3)`).
///
/// # Safety
///
/// `name` must point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getnetbyname(name: *const c_char) -> *mut netent {
    // SAFETY: `name` is null or NUL-terminated per caller contract.
    let Some(target) = (unsafe { cstr(name) }) else {
        return null_mut();
    };
    let stay = NET_CUR.lock().stayopen;
    setnetent(1);
    let mut found = null_mut();
    loop {
        let ent = getnetent();
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` points to static `NET_BUF.ent`.
        let e = unsafe { &*ent };
        // SAFETY: `e.n_name` and aliases are NUL-terminated.
        if unsafe { CStr::from_ptr(e.n_name) }.to_bytes() == target {
            found = ent;
            break;
        }
        let mut idx = 0isize;
        let mut matched = false;
        loop {
            // SAFETY: `e.n_aliases` is NULL-terminated.
            let al = unsafe { *e.n_aliases.offset(idx) };
            if al.is_null() {
                break;
            }
            // SAFETY: `al` is NUL-terminated.
            if unsafe { CStr::from_ptr(al) }.to_bytes() == target {
                matched = true;
                break;
            }
            idx += 1;
        }
        if matched {
            found = ent;
            break;
        }
    }
    if !stay {
        endnetent();
    }
    found
}

struct ProtoDbBuf {
    name: [u8; 64],
    aliases_buf: [[u8; 64]; 8],
    aliases_ptrs: [*mut c_char; 9],
    ent: protoent,
    builtin_idx: usize,
}

// SAFETY: static POSIX non-reentrant `protoent` return buffer.
unsafe impl Sync for ProtoDbBuf {}

static PROTO_CUR: SpinLock<EtcCursor> = SpinLock::new(EtcCursor::new());

/// Acquires netdb cursor locks for `fork` lock bundling.
pub(crate) fn lock_for_fork() {
    HOST_CUR.lock_raw();
    NET_CUR.lock_raw();
    PROTO_CUR.lock_raw();
    SERV_CUR.lock_raw();
}

/// Releases netdb locks acquired by [`lock_for_fork`].
///
/// # Safety
///
/// Caller must hold the locks via [`lock_for_fork`].
pub(crate) unsafe fn unlock_for_fork() {
    // SAFETY: reverse of `lock_for_fork`.
    unsafe {
        SERV_CUR.unlock_raw();
        PROTO_CUR.unlock_raw();
        NET_CUR.unlock_raw();
        HOST_CUR.unlock_raw();
    }
}

static PROTO_BUF: SyncCell<ProtoDbBuf> = SyncCell::new(ProtoDbBuf {
    name: [0; 64],
    aliases_buf: [[0; 64]; 8],
    aliases_ptrs: [null_mut(); 9],
    ent: protoent {
        p_name: null_mut(),
        p_aliases: null_mut(),
        p_proto: 0,
    },
    builtin_idx: 0,
});

const BUILTIN_PROTOS: &[(&[u8], &[u8], c_int)] = &[
    (b"ip", b"IP", 0),
    (b"icmp", b"ICMP", 1),
    (b"tcp", b"TCP", 6),
    (b"udp", b"UDP", 17),
    (b"ipv6", b"IPv6", 41),
    (b"ipv6-icmp", b"IPv6-ICMP", 58),
];

/// Opens/rewinds protocol database (`/etc/protocols`) (`setprotoent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setprotoent(stayopen: c_int) {
    let mut cur = PROTO_CUR.lock();
    cur.open(c"/etc/protocols", 64 * 1024, stayopen != 0);
    // SAFETY: `PROTO_BUF` is process-static; written only under `PROTO_CUR`.
    unsafe { (*PROTO_BUF.as_ptr()).builtin_idx = 0 };
}

/// Closes protocol database (`/etc/protocols`) (`endprotoent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endprotoent() {
    let mut cur = PROTO_CUR.lock();
    cur.close();
    // SAFETY: `PROTO_BUF` is process-static; written only under `PROTO_CUR`.
    unsafe { (*PROTO_BUF.as_ptr()).builtin_idx = 0 };
}

/// Reads next entry from `/etc/protocols` (or built-in fallback table) (`getprotoent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getprotoent() -> *mut protoent {
    let mut cur = PROTO_CUR.lock();
    while let Some(line) = cur.next_line(c"/etc/protocols", 64 * 1024) {
        let mut fields: [&[u8]; 16] = [&[]; 16];
        let nf = split_fields(line, &mut fields);
        if nf < 2 {
            continue;
        }
        let Some(num) = parse_u32_ascii(fields[1]) else {
            continue;
        };
        // SAFETY: static `PROTO_BUF`.
        let pb = unsafe { &mut *PROTO_BUF.as_ptr() };
        pb.ent.p_name = copy_cstr_buf(&mut pb.name, fields[0]);
        let acnt = (nf - 2).min(8);
        for i in 0..acnt {
            pb.aliases_ptrs[i] = copy_cstr_buf(&mut pb.aliases_buf[i], fields[2 + i]);
        }
        pb.aliases_ptrs[acnt] = null_mut();
        pb.ent.p_aliases = pb.aliases_ptrs.as_mut_ptr();
        pb.ent.p_proto = num as c_int;
        return &raw mut pb.ent;
    }
    if cur.buf.is_null() {
        // SAFETY: static `PROTO_BUF`.
        let pb = unsafe { &mut *PROTO_BUF.as_ptr() };
        if pb.builtin_idx < BUILTIN_PROTOS.len() {
            let (name, alias, num) = BUILTIN_PROTOS[pb.builtin_idx];
            pb.builtin_idx += 1;
            pb.ent.p_name = copy_cstr_buf(&mut pb.name, name);
            pb.aliases_ptrs[0] = copy_cstr_buf(&mut pb.aliases_buf[0], alias);
            pb.aliases_ptrs[1] = null_mut();
            pb.ent.p_aliases = pb.aliases_ptrs.as_mut_ptr();
            pb.ent.p_proto = num;
            return &raw mut pb.ent;
        }
    }
    null_mut()
}

/// Finds protocol entry by name (`getprotobyname(3)`).
///
/// # Safety
///
/// `name` must point to a NUL-terminated C string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getprotobyname(name: *const c_char) -> *mut protoent {
    // SAFETY: `name` is null or NUL-terminated per caller contract.
    let Some(target) = (unsafe { cstr(name) }) else {
        return null_mut();
    };
    let stay = PROTO_CUR.lock().stayopen;
    setprotoent(1);
    let mut found = null_mut();
    loop {
        let ent = getprotoent();
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` points to static `PROTO_BUF.ent`.
        let e = unsafe { &*ent };
        // SAFETY: NUL-terminated string.
        if unsafe { CStr::from_ptr(e.p_name) }
            .to_bytes()
            .eq_ignore_ascii_case(target)
        {
            found = ent;
            break;
        }
        let mut idx = 0isize;
        let mut matched = false;
        loop {
            // SAFETY: `e.p_aliases` is NULL-terminated.
            let al = unsafe { *e.p_aliases.offset(idx) };
            if al.is_null() {
                break;
            }
            // SAFETY: NUL-terminated alias.
            if unsafe { CStr::from_ptr(al) }
                .to_bytes()
                .eq_ignore_ascii_case(target)
            {
                matched = true;
                break;
            }
            idx += 1;
        }
        if matched {
            found = ent;
            break;
        }
    }
    if !stay {
        endprotoent();
    }
    found
}

/// Finds protocol entry by protocol number (`getprotobynumber(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getprotobynumber(proto: c_int) -> *mut protoent {
    let stay = PROTO_CUR.lock().stayopen;
    setprotoent(1);
    let mut found = null_mut();
    loop {
        let ent = getprotoent();
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` points to static `PROTO_BUF.ent`.
        if unsafe { (*ent).p_proto } == proto {
            found = ent;
            break;
        }
    }
    if !stay {
        endprotoent();
    }
    found
}

struct ServDbBuf {
    name: [u8; 64],
    proto: [u8; 32],
    aliases_buf: [[u8; 64]; 8],
    aliases_ptrs: [*mut c_char; 9],
    ent: servent,
}

// SAFETY: static POSIX non-reentrant `servent` return buffer.
unsafe impl Sync for ServDbBuf {}

static SERV_CUR: SpinLock<EtcCursor> = SpinLock::new(EtcCursor::new());
static SERV_BUF: SyncCell<ServDbBuf> = SyncCell::new(ServDbBuf {
    name: [0; 64],
    proto: [0; 32],
    aliases_buf: [[0; 64]; 8],
    aliases_ptrs: [null_mut(); 9],
    ent: servent {
        s_name: null_mut(),
        s_aliases: null_mut(),
        s_port: 0,
        s_proto: null_mut(),
    },
});

/// Opens/rewinds service database (`/etc/services`) (`setservent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn setservent(stayopen: c_int) {
    SERV_CUR
        .lock()
        .open(c"/etc/services", 512 * 1024, stayopen != 0);
}

/// Closes service database (`/etc/services`) (`endservent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endservent() {
    SERV_CUR.lock().close();
}

/// Reads next entry from `/etc/services` (`getservent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn getservent() -> *mut servent {
    let mut cur = SERV_CUR.lock();
    while let Some(line) = cur.next_line(c"/etc/services", 512 * 1024) {
        let mut fields: [&[u8]; 16] = [&[]; 16];
        let nf = split_fields(line, &mut fields);
        if nf < 2 {
            continue;
        }
        let Some(slash) = fields[1].iter().position(|&b| b == b'/') else {
            continue;
        };
        let Some(port) = parse_u32_ascii(&fields[1][..slash]).filter(|&p| p <= 65535) else {
            continue;
        };
        let proto = &fields[1][slash + 1..];
        if proto.is_empty() {
            continue;
        }
        // SAFETY: static `SERV_BUF`.
        let sb = unsafe { &mut *SERV_BUF.as_ptr() };
        sb.ent.s_name = copy_cstr_buf(&mut sb.name, fields[0]);
        sb.ent.s_proto = copy_cstr_buf(&mut sb.proto, proto);
        sb.ent.s_port = c_int::from(htons_u16(port as u16));
        let acnt = (nf - 2).min(8);
        for i in 0..acnt {
            sb.aliases_ptrs[i] = copy_cstr_buf(&mut sb.aliases_buf[i], fields[2 + i]);
        }
        sb.aliases_ptrs[acnt] = null_mut();
        sb.ent.s_aliases = sb.aliases_ptrs.as_mut_ptr();
        return &raw mut sb.ent;
    }
    null_mut()
}

/// Finds service entry by name and optional protocol (`getservbyname(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `proto`, if non-null, must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getservbyname(name: *const c_char, proto: *const c_char) -> *mut servent {
    // SAFETY: `name` and `proto` are null or NUL-terminated per caller contract.
    let Some(target) = (unsafe { cstr(name) }) else {
        return null_mut();
    };
    // SAFETY: `proto` is null or NUL-terminated.
    let proto_bytes = unsafe { cstr(proto) };
    let stay = SERV_CUR.lock().stayopen;
    setservent(1);
    let mut found = null_mut();
    loop {
        let ent = getservent();
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` points to static `SERV_BUF.ent`.
        let e = unsafe { &*ent };
        if let Some(pb) = proto_bytes
            // SAFETY: `e.s_proto` is NUL-terminated.
            && unsafe { CStr::from_ptr(e.s_proto) }.to_bytes() != pb
        {
            continue;
        }
        // SAFETY: `e.s_name` is NUL-terminated.
        if unsafe { CStr::from_ptr(e.s_name) }.to_bytes() == target {
            found = ent;
            break;
        }
        let mut idx = 0isize;
        let mut matched = false;
        loop {
            // SAFETY: `e.s_aliases` is NULL-terminated.
            let al = unsafe { *e.s_aliases.offset(idx) };
            if al.is_null() {
                break;
            }
            // SAFETY: `al` is NUL-terminated.
            if unsafe { CStr::from_ptr(al) }.to_bytes() == target {
                matched = true;
                break;
            }
            idx += 1;
        }
        if matched {
            found = ent;
            break;
        }
    }
    if !stay {
        endservent();
    }
    found
}

/// Finds service entry by network-order port and optional protocol (`getservbyport(3)`).
///
/// # Safety
///
/// `proto`, if non-null, must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getservbyport(port: c_int, proto: *const c_char) -> *mut servent {
    // SAFETY: `proto` is null or NUL-terminated per caller contract.
    let proto_bytes = unsafe { cstr(proto) };
    let stay = SERV_CUR.lock().stayopen;
    setservent(1);
    let mut found = null_mut();
    loop {
        let ent = getservent();
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` points to static `SERV_BUF.ent`.
        let e = unsafe { &*ent };
        if e.s_port != port {
            continue;
        }
        if let Some(pb) = proto_bytes
            // SAFETY: `e.s_proto` is NUL-terminated.
            && unsafe { CStr::from_ptr(e.s_proto) }.to_bytes() != pb
        {
            continue;
        }
        found = ent;
        break;
    }
    if !stay {
        endservent();
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getaddrinfo_and_getnameinfo_work_for_numeric_and_localhost() {
        let hints = addrinfo {
            ai_flags: AI_CANONNAME,
            ai_family: AF_INET,
            ai_socktype: SOCK_STREAM,
            ..addrinfo::default()
        };
        let mut res: *mut addrinfo = null_mut();
        // SAFETY: arguments are valid C strings and stack variables.
        let rc = unsafe { getaddrinfo(c"127.0.0.1".as_ptr(), c"8080".as_ptr(), &hints, &mut res) };
        assert_eq!(rc, 0);
        assert!(!res.is_null());

        let mut host = [0 as c_char; 64];
        let mut serv = [0 as c_char; 32];
        // SAFETY: `(*res).ai_addr` has length `(*res).ai_addrlen`.
        let nrc = unsafe {
            getnameinfo(
                (*res).ai_addr,
                (*res).ai_addrlen,
                host.as_mut_ptr(),
                host.len() as socklen_t,
                serv.as_mut_ptr(),
                serv.len() as socklen_t,
                NI_NUMERICHOST | NI_NUMERICSERV,
            )
        };
        assert_eq!(nrc, 0);
        // SAFETY: `host` is NUL-terminated.
        let host_s = unsafe { CStr::from_ptr(host.as_ptr()) }
            .to_str()
            .expect("utf8");
        assert_eq!(host_s, "127.0.0.1");
        // SAFETY: `serv` is NUL-terminated.
        let serv_s = unsafe { CStr::from_ptr(serv.as_ptr()) }
            .to_str()
            .expect("utf8");
        assert_eq!(serv_s, "8080");
        // SAFETY: `res` was returned by `getaddrinfo`.
        unsafe { freeaddrinfo(res) };

        let mut lo_res: *mut addrinfo = null_mut();
        // SAFETY: `localhost` resolves via `/etc/hosts` or built-in loopback fallback.
        let lrc = unsafe { getaddrinfo(c"localhost".as_ptr(), null_mut(), &hints, &mut lo_res) };
        assert_eq!(lrc, 0);
        assert!(!lo_res.is_null());
        // SAFETY: `lo_res` was returned by `getaddrinfo`.
        unsafe { freeaddrinfo(lo_res) };
    }
}
