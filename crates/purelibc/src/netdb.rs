//! Network host/service database and DNS resolver (`<netdb.h>`).

use core::ffi::{CStr, c_char, c_int, c_uint};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc};
use purelibc_core::net::{
    AF_INET, AF_INET6, AF_UNSPEC, DNS_TYPE_A, DNS_TYPE_AAAA, DnsStatus, IPPROTO_TCP, IPPROTO_UDP,
    ResolvedAddr, SOCK_DGRAM, SOCK_STREAM, decode_dns_response, encode_dns_query, format_ipv4,
    format_ipv6, gai_error_str, htons_u16, lookup_hosts, lookup_services, ntohs_u16, parse_ipv4,
    parse_ipv6, parse_port, parse_resolv_conf, reverse_hosts, reverse_services, split_ipv6_scope,
};
pub use purelibc_core::net::{
    AI_ADDRCONFIG, AI_ALL, AI_CANONNAME, AI_NUMERICHOST, AI_NUMERICSERV, AI_PASSIVE, AI_V4MAPPED,
    EAI_ADDRFAMILY, EAI_AGAIN, EAI_BADFLAGS, EAI_FAIL, EAI_FAMILY, EAI_MEMORY, EAI_NODATA,
    EAI_NONAME, EAI_OVERFLOW, EAI_SERVICE, EAI_SOCKTYPE, EAI_SYSTEM, NI_DGRAM, NI_MAXHOST,
    NI_MAXSERV, NI_NAMEREQD, NI_NOFQDN, NI_NUMERICHOST, NI_NUMERICSERV, addrinfo,
};

use crate::errno::{EINVAL, set_errno};
use crate::fcntl::{AT_FDCWD, O_CLOEXEC, O_RDONLY, openat_raw};
use crate::ffi::cstr;
use crate::net::if_::{IF_NAMESIZE, if_indextoname, if_nametoindex};
use crate::netinet::in_::{in_addr, in6_addr, sockaddr_in, sockaddr_in6};
use crate::poll::{POLLIN, poll, pollfd};
use crate::sys::socket::{SOCK_CLOEXEC, bind, recvfrom, sa_family_t, sendto, sockaddr, socket};
use crate::time::{CLOCK_MONOTONIC, clock_gettime};
use crate::types::{socklen_t, timespec};
use crate::unistd::{close, getpid, read};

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

fn send_dns_udp(
    ns: ResolvedAddr,
    qname: &[u8],
    qtype: u16,
    txid: u16,
    out: &mut [ResolvedAddr; MAX_CANDIDATES],
    out_len: &mut usize,
) -> Result<bool, c_int> {
    let mut pkt = [0u8; 512];
    let Some(pkt_len) = encode_dns_query(txid, qname, qtype, &mut pkt) else {
        return Ok(false);
    };

    let (fd, dst_buf, dst_len): (c_int, [u8; 28], socklen_t) = match ns {
        ResolvedAddr::V4(ip) => {
            let fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(EAI_SYSTEM);
            }
            let bind_sa = sockaddr_in {
                sin_family: AF_INET as sa_family_t,
                sin_port: 0,
                sin_addr: in_addr { s_addr: 0 },
                sin_zero: [0; 8],
            };
            // SAFETY: `bind_sa` is a valid `sockaddr_in`.
            let _ = unsafe {
                bind(
                    fd,
                    (&raw const bind_sa).cast(),
                    core::mem::size_of::<sockaddr_in>() as socklen_t,
                )
            };
            let dst_sa = sockaddr_in {
                sin_family: AF_INET as sa_family_t,
                sin_port: htons_u16(53),
                sin_addr: in_addr {
                    s_addr: u32::from_ne_bytes(ip),
                },
                sin_zero: [0; 8],
            };
            let mut raw = [0u8; 28];
            // SAFETY: `sockaddr_in` is 16 bytes (< 28).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&raw const dst_sa).cast::<u8>(),
                    raw.as_mut_ptr(),
                    core::mem::size_of::<sockaddr_in>(),
                );
            }
            (fd, raw, core::mem::size_of::<sockaddr_in>() as socklen_t)
        }
        ResolvedAddr::V6(ip, scope_id) => {
            let fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(EAI_SYSTEM);
            }
            let bind_sa = sockaddr_in6::default();
            // SAFETY: `bind_sa` is a valid `sockaddr_in6`.
            let _ = unsafe {
                bind(
                    fd,
                    (&raw const bind_sa).cast(),
                    core::mem::size_of::<sockaddr_in6>() as socklen_t,
                )
            };
            let dst_sa = sockaddr_in6 {
                sin6_family: AF_INET6 as sa_family_t,
                sin6_port: htons_u16(53),
                sin6_flowinfo: 0,
                sin6_addr: in6_addr { s6_addr: ip },
                sin6_scope_id: scope_id,
            };
            let mut raw = [0u8; 28];
            // SAFETY: `sockaddr_in6` is 28 bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&raw const dst_sa).cast::<u8>(),
                    raw.as_mut_ptr(),
                    core::mem::size_of::<sockaddr_in6>(),
                );
            }
            (fd, raw, core::mem::size_of::<sockaddr_in6>() as socklen_t)
        }
        ResolvedAddr::None => return Ok(false),
    };

    for attempt in 0..2 {
        // SAFETY: `pkt` and `dst_buf` are valid.
        let sent = unsafe {
            sendto(
                fd,
                pkt.as_ptr().cast(),
                pkt_len,
                0,
                dst_buf.as_ptr().cast(),
                dst_len,
            )
        };
        if sent < 0 {
            continue;
        }
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is writable.
        let prc = unsafe { poll(&mut pfd, 1, 1200 + attempt * 500) };
        if prc <= 0 {
            continue;
        }
        let mut resp = [0u8; 1024];
        // SAFETY: `resp` is writable.
        let n = unsafe {
            recvfrom(
                fd,
                resp.as_mut_ptr().cast(),
                resp.len(),
                0,
                null_mut(),
                null_mut(),
            )
        };
        if n <= 0 {
            continue;
        }
        let mut recs = [ResolvedAddr::None; 16];
        match decode_dns_response(&resp[..n as usize], txid, qtype, &mut recs) {
            DnsStatus::Ok(cnt) => {
                // SAFETY: `fd` opened above.
                let _ = unsafe { close(fd) };
                for &rec in recs.iter().take(cnt) {
                    push_unique(out, out_len, rec);
                }
                return Ok(cnt > 0);
            }
            DnsStatus::NxDomain => {
                // SAFETY: `fd` opened above.
                let _ = unsafe { close(fd) };
                return Err(EAI_NONAME);
            }
            DnsStatus::TryAgain => continue,
            DnsStatus::Fail => {
                // SAFETY: `fd` opened above.
                let _ = unsafe { close(fd) };
                return Err(EAI_FAIL);
            }
        }
    }
    // SAFETY: `fd` opened above.
    let _ = unsafe { close(fd) };
    Ok(false)
}

fn query_dns_nameservers(
    host: &[u8],
    want_v4: bool,
    want_v6: bool,
    out: &mut [ResolvedAddr; MAX_CANDIDATES],
    out_len: &mut usize,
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

    let mut ts = timespec::default();
    // SAFETY: `ts` is writable.
    let _ = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    let base_id = ((ts.tv_nsec as u32) ^ ((getpid() as u32) << 8)) as u16;

    let mut any_nxdomain = false;
    let mut any_fail = false;
    for (idx, &ns) in ns_list.iter().take(ns_cnt).enumerate() {
        let mut answered = false;
        if want_v4 {
            match send_dns_udp(
                ns,
                host,
                DNS_TYPE_A,
                base_id.wrapping_add((idx as u16) * 2),
                out,
                out_len,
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
                base_id.wrapping_add((idx as u16) * 2 + 1),
                out,
                out_len,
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
                        );
                        if rc != 0 && addr_cnt == 0 {
                            return rc;
                        }
                    }
                }
            }
            if (hint.ai_flags & AI_CANONNAME) != 0 && host.len() < canon_buf.len() {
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
