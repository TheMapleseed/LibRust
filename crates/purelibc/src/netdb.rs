//! Network host/service database and DNS resolver (`<netdb.h>`).

use core::ffi::{CStr, c_char, c_int, c_uint};
use core::ptr::null_mut;

use purelibc_alloc::{free, malloc};
use purelibc_core::net::{
    AF_INET, AF_INET6, AF_UNSPEC, DNS_TYPE_A, DNS_TYPE_AAAA, DnsStatus, IPPROTO_TCP, IPPROTO_UDP,
    ResolvedAddr, SOCK_DGRAM, SOCK_STREAM, decode_dns_response_ex, encode_dns_query, format_ipv4,
    format_ipv6, gai_error_str, htons_u16, lookup_hosts_canon, lookup_hosts_ex, lookup_services,
    ntohs_u16, parse_ipv4, parse_ipv6, parse_port, parse_resolv_conf_ex, reverse_hosts,
    reverse_services, split_ipv6_scope,
};
pub use purelibc_core::net::{
    AI_ADDRCONFIG, AI_ALL, AI_CANONNAME, AI_NUMERICHOST, AI_NUMERICSERV, AI_PASSIVE, AI_V4MAPPED,
    EAI_ADDRFAMILY, EAI_AGAIN, EAI_BADFLAGS, EAI_FAIL, EAI_FAMILY, EAI_MEMORY, EAI_NODATA,
    EAI_NONAME, EAI_OVERFLOW, EAI_SERVICE, EAI_SOCKTYPE, EAI_SYSTEM, IPPORT_RESERVED, NI_DGRAM,
    NI_MAXHOST, NI_MAXSERV, NI_NAMEREQD, NI_NOFQDN, NI_NUMERICHOST, NI_NUMERICSCOPE,
    NI_NUMERICSERV, addrinfo, hostent, netent, protoent, servent,
};

use crate::errno::{EADDRINUSE, EINVAL, ENOENT, ERANGE, get_errno, set_errno};
use crate::ffi::{SyncCell, cstr};
use crate::net::if_::{IF_NAMESIZE, if_indextoname, if_nametoindex};
use crate::netinet::in_::{in_addr, in6_addr, sockaddr_in, sockaddr_in6};
use crate::poll::{POLLIN, poll, pollfd};
use crate::sync::SpinLock;
use crate::sys::socket::{SOCK_CLOEXEC, bind, connect, recv, sa_family_t, send, sockaddr, socket};
use crate::types::{size_t, socklen_t};
use crate::unistd::close;

const MAX_CANDIDATES: usize = 32;
const MAX_DNS_NAMESERVERS: usize = 3;

/// True when the local system has the address family available (`AI_ADDRCONFIG`).
///
/// Uses bind-to-unspecified rather than a TEST-NET/`2001:db8::` route probe, so
/// loopback-only and no-default-route hosts still count as configured (POSIX).
fn family_configured(family: c_int) -> bool {
    let fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return false;
    }
    let ok = match family {
        AF_INET => {
            let sa = sockaddr_in {
                sin_family: AF_INET as sa_family_t,
                sin_port: 0,
                sin_addr: in_addr { s_addr: 0 },
                sin_zero: [0; 8],
            };
            // SAFETY: `sa` is a valid `sockaddr_in` for INADDR_ANY.
            unsafe {
                bind(
                    fd,
                    (&raw const sa).cast::<sockaddr>(),
                    core::mem::size_of::<sockaddr_in>() as socklen_t,
                ) == 0
            }
        }
        AF_INET6 => {
            let sa = sockaddr_in6 {
                sin6_family: AF_INET6 as sa_family_t,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: in6_addr { s6_addr: [0; 16] },
                sin6_scope_id: 0,
            };
            // SAFETY: `sa` is a valid `sockaddr_in6` for in6addr_any.
            unsafe {
                bind(
                    fd,
                    (&raw const sa).cast::<sockaddr>(),
                    core::mem::size_of::<sockaddr_in6>() as socklen_t,
                ) == 0
            }
        }
        _ => false,
    };
    // SAFETY: `fd` is an open socket from `socket` above.
    let _ = unsafe { close(fd) };
    ok
}

/// Converts A results to IPv4-mapped IPv6 when `AI_V4MAPPED` is in effect.
fn apply_v4mapped(addrs: &mut [ResolvedAddr; MAX_CANDIDATES], addr_cnt: &mut usize, ai_all: bool) {
    let has_native_v6 = addrs[..*addr_cnt]
        .iter()
        .any(|a| matches!(a, ResolvedAddr::V6(_, _)));
    if has_native_v6 && !ai_all {
        // Prefer native AAAA; drop A records.
        let mut write = 0usize;
        for i in 0..*addr_cnt {
            if matches!(addrs[i], ResolvedAddr::V4(_)) {
                continue;
            }
            if write != i {
                addrs[write] = addrs[i];
            }
            write += 1;
        }
        for slot in addrs.iter_mut().take(*addr_cnt).skip(write) {
            *slot = ResolvedAddr::None;
        }
        *addr_cnt = write;
        return;
    }
    for slot in addrs.iter_mut().take(*addr_cnt) {
        if let ResolvedAddr::V4(ip) = *slot {
            let mut mapped = [0u8; 16];
            mapped[10] = 0xff;
            mapped[11] = 0xff;
            mapped[12..16].copy_from_slice(&ip);
            *slot = ResolvedAddr::V6(mapped, 0);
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

/// RFC 6762 link-local multicast DNS name (`.local` / `.local.`).
fn is_mdns_local_name(name: &[u8]) -> bool {
    let n = name.strip_suffix(b".").unwrap_or(name);
    (n.len() >= 6 && n[n.len() - 6..].eq_ignore_ascii_case(b".local"))
        || n.eq_ignore_ascii_case(b"local")
}

#[allow(clippy::undocumented_unsafe_blocks)]
fn ephemeral_port() -> Option<u16> {
    let mut b = [0u8; 2];
    if !crate::sys::random::fill_exact(&mut b) {
        // Fail closed: a fixed fallback port weakens Kaminsky mitigation.
        return None;
    }
    let v = u16::from_ne_bytes(b);
    // Ephemeral range 49152–65535.
    Some(49152 + (v % (65535 - 49152 + 1)))
}

/// Bind an explicit ephemeral source port with collision retries.
///
/// Never falls back to kernel port `0`: that drops the random source-port
/// entropy used as Kaminsky mitigation. Extra retries keep bind success rate
/// without weakening the client port.
#[allow(clippy::undocumented_unsafe_blocks)]
fn bind_ephemeral(fd: c_int, family: c_int) -> bool {
    for _ in 0..64 {
        let Some(sport) = ephemeral_port() else {
            return false;
        };
        let rc = if family == AF_INET {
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
            unsafe {
                bind(
                    fd,
                    (&raw const bind_sa).cast(),
                    core::mem::size_of::<sockaddr_in6>() as socklen_t,
                )
            }
        };
        if rc == 0 {
            return true;
        }
        if get_errno() != EADDRINUSE {
            return false;
        }
    }
    false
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
    qname: &[u8],
    txid: u16,
    qtype: u16,
    out: &mut [ResolvedAddr; MAX_CANDIDATES],
    out_len: &mut usize,
    canon_out: &mut [u8],
    canon_len: &mut usize,
) -> Result<bool, c_int> {
    let Some((dst_buf, dst_len, family)) = dns_sockaddr(ns) else {
        // Bad NS address is not authoritative NODATA.
        return Err(EAI_FAIL);
    };
    let fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if fd < 0 {
        return Err(EAI_AGAIN);
    }
    // SAFETY: `dst_buf` holds a sockaddr of `dst_len` bytes.
    if unsafe { connect(fd, dst_buf.as_ptr().cast(), dst_len) } != 0 {
        let _ = unsafe { close(fd) };
        return Err(EAI_AGAIN);
    }
    let mut framed = [0u8; 514];
    if pkt.len() > 512 {
        let _ = unsafe { close(fd) };
        return Err(EAI_FAIL);
    }
    framed[0..2].copy_from_slice(&(pkt.len() as u16).to_be_bytes());
    framed[2..2 + pkt.len()].copy_from_slice(pkt);
    let total = 2 + pkt.len();
    let mut sent_total = 0usize;
    while sent_total < total {
        // SAFETY: connected stream; remaining framed query is readable.
        let n = unsafe {
            send(
                fd,
                framed.as_ptr().add(sent_total).cast(),
                total - sent_total,
                0,
            )
        };
        if n < 0 {
            if get_errno() == crate::errno::EINTR {
                continue;
            }
            let _ = unsafe { close(fd) };
            return Err(EAI_AGAIN);
        }
        if n == 0 {
            let _ = unsafe { close(fd) };
            return Err(EAI_AGAIN);
        }
        sent_total += n as usize;
    }
    let mut pfd = pollfd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` writable.
    if unsafe { poll(&mut pfd, 1, 3000) } <= 0 {
        let _ = unsafe { close(fd) };
        return Err(EAI_AGAIN);
    }
    let mut hdr = [0u8; 2];
    let mut hdr_got = 0usize;
    while hdr_got < 2 {
        let mut pfd_h = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd_h` writable.
        if unsafe { poll(&mut pfd_h, 1, 3000) } <= 0 {
            let _ = unsafe { close(fd) };
            return Err(EAI_AGAIN);
        }
        // SAFETY: remainder of `hdr` is writable.
        let n = unsafe { recv(fd, hdr.as_mut_ptr().add(hdr_got).cast(), 2 - hdr_got, 0) };
        if n <= 0 {
            let _ = unsafe { close(fd) };
            return Err(EAI_AGAIN);
        }
        hdr_got += n as usize;
    }
    let resp_len = u16::from_be_bytes(hdr) as usize;
    // RFC 1035 TCP framing: length is a u16, so up to 65535 octets.
    if resp_len == 0 {
        let _ = unsafe { close(fd) };
        return Err(EAI_AGAIN);
    }
    let resp_buf = malloc(resp_len).cast::<u8>();
    if resp_buf.is_null() {
        let _ = unsafe { close(fd) };
        return Err(EAI_MEMORY);
    }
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
        let n = unsafe { recv(fd, resp_buf.add(got).cast(), resp_len - got, 0) };
        if n <= 0 {
            break;
        }
        got += n as usize;
    }
    let _ = unsafe { close(fd) };
    if got < resp_len {
        unsafe { free(resp_buf.cast()) };
        return Err(EAI_AGAIN);
    }
    // SAFETY: `resp_buf` holds `resp_len` bytes just received.
    let resp = unsafe { core::slice::from_raw_parts(resp_buf, resp_len) };
    let mut recs = [ResolvedAddr::None; 16];
    let mut cbuf = [0u8; 256];
    let mut clen = 0usize;
    let decoded = match decode_dns_response_ex(
        resp,
        txid,
        qtype,
        Some(qname),
        &mut recs,
        &mut cbuf,
        &mut clen,
    ) {
        DnsStatus::Ok(cnt) => {
            take_dns_canon(&cbuf, clen, canon_out, canon_len);
            // `Ok(false)` is authoritative NODATA only.
            Ok(apply_dns_records(&recs, cnt, out, out_len))
        }
        DnsStatus::NxDomain => Err(EAI_NONAME),
        DnsStatus::TryAgain | DnsStatus::Truncated | DnsStatus::Fail => Err(EAI_AGAIN),
    };
    // SAFETY: `resp_buf` was allocated above for this response.
    unsafe { free(resp_buf.cast()) };
    decoded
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
        return Err(EAI_FAIL);
    };

    let Some((dst_buf, dst_len, family)) = dns_sockaddr(ns) else {
        return Err(EAI_FAIL);
    };
    let fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if fd < 0 {
        return Err(EAI_AGAIN);
    }

    // Explicit ephemeral source port (Kaminsky: port + txid entropy).
    if !bind_ephemeral(fd, family) {
        let _ = unsafe { close(fd) };
        return Err(EAI_AGAIN);
    }

    // Connect so the kernel drops replies from anyone other than this nameserver.
    // SAFETY: `dst_buf` holds a sockaddr of `dst_len` bytes for `ns`.
    if unsafe { connect(fd, dst_buf.as_ptr().cast(), dst_len) } != 0 {
        let _ = unsafe { close(fd) };
        return Err(EAI_AGAIN);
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
            Some(qname),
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
                    qname,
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
    // Exhausted UDP retries without a decodable answer — transport, not NODATA.
    Err(EAI_AGAIN)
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
    if let Some(resolv) = crate::owned::OwnedBytes::read_path_opt(c"/etc/resolv.conf", 8192) {
        ns_cnt = parse_resolv_conf_ex(resolv.as_slice(), &mut ns_list, parse_scope_id);
    }
    if ns_cnt == 0 {
        ns_list[0] = ResolvedAddr::V4([127, 0, 0, 1]);
        ns_cnt = 1;
    }

    // Independent random transaction IDs per query (A and AAAA are uncorrelated).
    // Fail closed if the kernel cannot provide entropy; redraw zeros instead of
    // substituting fixed constants.
    let mut a_id = 0u16;
    let mut aaaa_id = 0u16;
    for _ in 0..8 {
        let mut id_bytes = [0u8; 4];
        if !crate::sys::random::fill_exact(&mut id_bytes) {
            return EAI_AGAIN;
        }
        a_id = u16::from_ne_bytes([id_bytes[0], id_bytes[1]]);
        aaaa_id = u16::from_ne_bytes([id_bytes[2], id_bytes[3]]);
        if a_id != 0 && aaaa_id != 0 && a_id != aaaa_id {
            break;
        }
    }
    if a_id == 0 || aaaa_id == 0 {
        return EAI_AGAIN;
    }
    if aaaa_id == a_id {
        aaaa_id = aaaa_id.wrapping_add(0x9E37);
        if aaaa_id == 0 {
            aaaa_id = 1;
        }
    }

    let mut any_nxdomain = false;
    let mut any_fail = false;
    let mut any_again = false;
    // Fan out across the configured nameserver list (capped at
    // `MAX_DNS_NAMESERVERS`); each NS does ≤2 UDP attempts at ≤1.2s plus
    // optional TCP.
    for (idx, &ns) in ns_list.iter().take(ns_cnt).enumerate() {
        let mut answered = false;
        let mut got_nodata = false;
        let mut got_transport_fail = false;
        // Mix nameserver index without correlating A and AAAA.
        let q_a = a_id.wrapping_add((idx as u16).wrapping_mul(0x9E37));
        let q_aaaa = aaaa_id.wrapping_add((idx as u16).wrapping_mul(0x85EB));
        if want_v4 {
            match send_dns_udp(
                ns, host, DNS_TYPE_A, q_a, out, out_len, canon_out, canon_len,
            ) {
                Ok(found) => {
                    // `Ok(false)` is decode-success NODATA only; transport is `Err`.
                    answered |= found;
                    if !found {
                        got_nodata = true;
                    }
                }
                Err(EAI_NONAME) => {
                    any_nxdomain = true;
                }
                Err(e) => {
                    any_fail = true;
                    got_transport_fail = true;
                    if e == EAI_AGAIN {
                        any_again = true;
                    }
                }
            }
        }
        if want_v6 {
            match send_dns_udp(
                ns,
                host,
                DNS_TYPE_AAAA,
                q_aaaa,
                out,
                out_len,
                canon_out,
                canon_len,
            ) {
                Ok(found) => {
                    answered |= found;
                    if !found {
                        got_nodata = true;
                    }
                }
                Err(EAI_NONAME) => {
                    any_nxdomain = true;
                }
                Err(e) => {
                    any_fail = true;
                    got_transport_fail = true;
                    if e == EAI_AGAIN {
                        any_again = true;
                    }
                }
            }
        }
        // Authoritative NXDOMAIN with no addresses → name does not exist,
        // unless this NS or an earlier one only failed in transport (keep
        // walking so a timeout is not negative-cached as NXDOMAIN).
        if any_nxdomain && *out_len == 0 && !got_transport_fail && !any_again && !any_fail {
            *canon_len = 0;
            return EAI_NONAME;
        }
        if answered || *out_len > 0 {
            return 0;
        }
        // Pure NODATA (every requested type got an empty answer, no transport
        // loss) also stops. Mixed NODATA + transport failure keeps walking so a
        // later NS can still answer the failed QTYPE.
        if got_nodata && !got_transport_fail {
            return EAI_NONAME;
        }
    }

    // Transport failure beats a sticky sibling NXDOMAIN so callers (and
    // `[TRYAGAIN=return]`) see temporary errors instead of a forged not-found.
    if any_again {
        EAI_AGAIN
    } else if any_fail {
        EAI_FAIL
    } else if any_nxdomain {
        EAI_NONAME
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
    // Match glibc's accepted `ai_flags` mask (IDN bits are accepted and ignored).
    const AI_VALID_MASK: c_int = AI_PASSIVE
        | AI_CANONNAME
        | AI_NUMERICHOST
        | AI_V4MAPPED
        | AI_ALL
        | AI_ADDRCONFIG
        | AI_NUMERICSERV
        | 0x0040 // AI_IDN
        | 0x0080 // AI_CANONIDN
        | 0x0100 // DEPRECATED_AI_IDN_ALLOW_UNASSIGNED
        | 0x0200; // DEPRECATED_AI_IDN_USE_STD3_ASCII_RULES
    if (hint.ai_flags & !AI_VALID_MASK) != 0 {
        return EAI_BADFLAGS;
    }
    if (hint.ai_flags & AI_CANONNAME) != 0 && node.is_null() {
        return EAI_BADFLAGS;
    }
    if hint.ai_socktype != 0 && hint.ai_socktype != SOCK_STREAM && hint.ai_socktype != SOCK_DGRAM {
        return EAI_SOCKTYPE;
    }
    // Inconsistent socktype/protocol pairs are EAI_SOCKTYPE; an unsupported
    // protocol with no socktype is EAI_SERVICE (glibc get_servtuples).
    match (hint.ai_socktype, hint.ai_protocol) {
        (SOCK_STREAM, p) if p != 0 && p != IPPROTO_TCP => return EAI_SOCKTYPE,
        (SOCK_DGRAM, p) if p != 0 && p != IPPROTO_UDP => return EAI_SOCKTYPE,
        (0, p) if p != 0 && p != IPPROTO_TCP && p != IPPROTO_UDP => return EAI_SERVICE,
        _ => {}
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
            } else if let Some(services) =
                crate::owned::OwnedBytes::read_path_opt(c"/etc/services", 512 * 1024)
            {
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

    let mut want_v4 = hint.ai_family == AF_UNSPEC || hint.ai_family == AF_INET;
    let mut want_v6 = hint.ai_family == AF_UNSPEC || hint.ai_family == AF_INET6;
    let v4mapped = hint.ai_family == AF_INET6 && (hint.ai_flags & AI_V4MAPPED) != 0;
    let ai_all = (hint.ai_flags & AI_ALL) != 0;
    let addrconfig = (hint.ai_flags & AI_ADDRCONFIG) != 0;
    let v4_configured = family_configured(AF_INET);
    if addrconfig {
        if !v4_configured {
            want_v4 = false;
        }
        if !family_configured(AF_INET6) {
            want_v6 = false;
        }
    }
    // `AI_V4MAPPED` may still need A-record queries when only AF_INET6 is
    // requested, but not when `AI_ADDRCONFIG` reports IPv4 unavailable.
    let allow_v4mapped_a = v4mapped && (!addrconfig || v4_configured);
    let dns_want_v4 = want_v4 || allow_v4mapped_a;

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
                if allow_v4mapped_a {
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
                    let mut sources = [purelibc_core::nsswitch::NssEntry {
                        source: purelibc_core::nsswitch::NssSource::Files,
                        stop_on_unavail: false,
                        stop_on_notfound: false,
                        stop_on_tryagain: false,
                        continue_on_success: false,
                    };
                        purelibc_core::nsswitch::MAX_NSS_SOURCES];
                    let nsrc = crate::nss::hosts_sources(&mut sources);
                    // Empty / aborted nsswitch hosts line is UNAVAIL, not NXDOMAIN.
                    if nsrc == 0 {
                        return EAI_AGAIN;
                    }
                    let mut last_dns_rc = 0;
                    let mut soft_nss_unavail = false;
                    let mut continue_on_success = false;
                    for nss_ent in sources.iter().take(nsrc) {
                        if addr_cnt != 0 && !continue_on_success {
                            break;
                        }
                        continue_on_success = false;
                        match nss_ent.source {
                            purelibc_core::nsswitch::NssSource::Files
                            | purelibc_core::nsswitch::NssSource::Compat => {
                                if let Some(hosts_file) = crate::owned::OwnedBytes::read_path_opt(
                                    c"/etc/hosts",
                                    // Large enough for real-world hosts files so
                                    // pinned names are not soft-continued to DNS.
                                    8 * 1024 * 1024,
                                ) {
                                    soft_nss_unavail = false;
                                    let mut raw_hosts = [ResolvedAddr::None; 16];
                                    // `AI_V4MAPPED` still needs A lines from hosts
                                    // when IPv4 is usable; `apply_v4mapped` converts.
                                    let hosts_family = if allow_v4mapped_a {
                                        AF_UNSPEC
                                    } else {
                                        hint.ai_family
                                    };
                                    let hcnt = lookup_hosts_ex(
                                        hosts_file.as_slice(),
                                        host,
                                        hosts_family,
                                        &mut raw_hosts,
                                        parse_scope_id,
                                    );
                                    for &rec in raw_hosts.iter().take(hcnt) {
                                        // Honor `AI_ADDRCONFIG` / family wants:
                                        // do not let a hosts A satisfy the lookup
                                        // when IPv4 is not configured.
                                        let keep = match rec {
                                            ResolvedAddr::V4(_) => want_v4 || allow_v4mapped_a,
                                            ResolvedAddr::V6(_, _) => want_v6,
                                            ResolvedAddr::None => false,
                                        };
                                        if keep {
                                            push_unique(&mut addrs, &mut addr_cnt, rec);
                                        }
                                    }
                                    if (hint.ai_flags & AI_CANONNAME) != 0
                                        && let Some(n) = lookup_hosts_canon(
                                            hosts_file.as_slice(),
                                            host,
                                            &mut canon_buf,
                                        )
                                    {
                                        canon_len = n;
                                    }
                                    if addr_cnt == 0 && nss_ent.stop_on_notfound {
                                        break;
                                    }
                                } else {
                                    // Hosts file unreadable/oversized is UNAVAIL.
                                    // Honor nsswitch: `[UNAVAIL=return]` stops here;
                                    // default `continue` still reaches DNS.
                                    // Do not treat UNAVAIL as NOTFOUND.
                                    if nss_ent.stop_on_unavail {
                                        return EAI_AGAIN;
                                    }
                                    soft_nss_unavail = true;
                                }
                                if addr_cnt != 0 {
                                    continue_on_success = nss_ent.continue_on_success;
                                }
                            }
                            purelibc_core::nsswitch::NssSource::Dns => {
                                let rc = query_dns_nameservers(
                                    host,
                                    dns_want_v4,
                                    want_v6,
                                    &mut addrs,
                                    &mut addr_cnt,
                                    &mut canon_buf,
                                    &mut canon_len,
                                );
                                last_dns_rc = rc;
                                if addr_cnt == 0 {
                                    // Temporary / hard resolver failures are not
                                    // NOTFOUND; `[NOTFOUND=return]` must not skip
                                    // later sources on `EAI_AGAIN` / `EAI_FAIL`.
                                    if rc == EAI_AGAIN {
                                        if nss_ent.stop_on_tryagain || nss_ent.stop_on_unavail
                                        {
                                            return rc;
                                        }
                                        soft_nss_unavail = true;
                                    } else if rc == EAI_FAIL || rc == EAI_SYSTEM {
                                        if nss_ent.stop_on_unavail {
                                            return rc;
                                        }
                                        soft_nss_unavail = true;
                                    } else if nss_ent.stop_on_notfound {
                                        break;
                                    } else if rc != 0 && nss_ent.stop_on_unavail {
                                        return rc;
                                    }
                                } else {
                                    soft_nss_unavail = false;
                                    continue_on_success = nss_ent.continue_on_success;
                                }
                            }
                            purelibc_core::nsswitch::NssSource::Unsupported => {
                                if nss_ent.stop_on_unavail {
                                    // Unavailable module must not look like a
                                    // definitive NXDOMAIN / empty answer.
                                    if addr_cnt == 0 {
                                        return EAI_AGAIN;
                                    }
                                    break;
                                }
                                // `mdns*_minimal [NOTFOUND=return]`: without the
                                // plugin, still must not forward `*.local` to
                                // unicast DNS (RFC 6762).
                                if nss_ent.stop_on_notfound && is_mdns_local_name(host) {
                                    break;
                                }
                                soft_nss_unavail = true;
                            }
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
                    if addr_cnt == 0 && last_dns_rc != 0 {
                        return last_dns_rc;
                    }
                    if addr_cnt == 0 && soft_nss_unavail {
                        return EAI_AGAIN;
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

    if allow_v4mapped_a {
        apply_v4mapped(&mut addrs, &mut addr_cnt, ai_all);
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
            && let Some(hosts_file) =
                crate::owned::OwnedBytes::read_path_opt(c"/etc/hosts", 8 * 1024 * 1024)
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
            && let Some(services) =
                crate::owned::OwnedBytes::read_path_opt(c"/etc/services", 512 * 1024)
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
            && let Some(data) = crate::owned::OwnedBytes::read_path_opt(path, max_bytes)
        {
            let (ptr, len) = data.into_raw();
            self.buf = ptr;
            self.len = len;
        }
    }

    fn close(&mut self) {
        if !self.buf.is_null() {
            // SAFETY: `self.buf` came from `OwnedBytes::into_raw`.
            drop(unsafe { crate::owned::OwnedBytes::from_raw(self.buf, self.len) });
            self.buf = null_mut();
        }
        self.len = 0;
        self.pos = 0;
        self.stayopen = false;
    }

    fn next_line(&mut self, path: &CStr, max_bytes: usize) -> Option<&[u8]> {
        if self.buf.is_null() {
            let data = crate::owned::OwnedBytes::read_path_opt(path, max_bytes)?;
            let (ptr, len) = data.into_raw();
            self.buf = ptr;
            self.len = len;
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
        .open(c"/etc/hosts", 8 * 1024 * 1024, stayopen != 0);
}

/// Closes host database (`/etc/hosts`) (`endhostent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn endhostent() {
    HOST_CUR.lock().close();
}

/// Host lookup error: host not found (`HOST_NOT_FOUND`).
pub const HOST_NOT_FOUND: c_int = 1;
/// Host lookup error: try again (`TRY_AGAIN`).
pub const TRY_AGAIN: c_int = 2;
/// Host lookup error: non-recoverable (`NO_RECOVERY`).
pub const NO_RECOVERY: c_int = 3;
/// Host lookup error: no address (`NO_DATA` / `NO_ADDRESS`).
pub const NO_DATA: c_int = 4;
/// Alias for [`NO_DATA`].
pub const NO_ADDRESS: c_int = NO_DATA;

static H_ERRNO: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

c_data_object! {
    /// Historical host-error count (`h_nerr`).
    #[allow(non_upper_case_globals)]
    pub static mut h_nerr: c_int = data(5) [".long 5"];
    strong = "h_nerr";
    weak = [];
}

c_data_object! {
    /// Historical host-error string table (`h_errlist`); entries left null.
    #[allow(non_upper_case_globals)]
    pub static mut h_errlist: [*const c_char; 5] = zeroed([core::ptr::null(); 5]);
    strong = "h_errlist";
    weak = [];
}

/// Returns a pointer to the process-global `h_errno` (`__h_errno_location`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn __h_errno_location() -> *mut c_int {
    H_ERRNO.as_ptr()
}

fn set_h_errno(v: c_int) {
    H_ERRNO.store(v, core::sync::atomic::Ordering::Relaxed);
}

/// Resolves `name` for address family `af` (`gethostbyname2(3)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostbyname2(name: *const c_char, af: c_int) -> *mut hostent {
    if name.is_null() || (af != AF_INET && af != AF_INET6) {
        set_h_errno(HOST_NOT_FOUND);
        return null_mut();
    }
    let hints = addrinfo {
        ai_flags: AI_ADDRCONFIG,
        ai_family: af,
        ai_socktype: SOCK_STREAM,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_addr: null_mut(),
        ai_canonname: null_mut(),
        ai_next: null_mut(),
    };
    let mut res: *mut addrinfo = null_mut();
    // SAFETY: `name` is NUL-terminated; `res` out-param.
    let rc = unsafe { getaddrinfo(name, null_mut(), &hints, &mut res) };
    if rc != 0 || res.is_null() {
        set_h_errno(match rc {
            EAI_AGAIN => TRY_AGAIN,
            EAI_FAIL => NO_RECOVERY,
            EAI_NODATA | EAI_ADDRFAMILY => NO_DATA,
            _ => HOST_NOT_FOUND,
        });
        return null_mut();
    }
    // SAFETY: `res` from getaddrinfo.
    let mut ai = res;
    let mut chosen: *mut addrinfo = null_mut();
    while !ai.is_null() {
        // SAFETY: linked list from getaddrinfo.
        let fam = unsafe { (*ai).ai_family };
        if fam == af {
            chosen = ai;
            break;
        }
        // SAFETY: linked list from getaddrinfo.
        ai = unsafe { (*ai).ai_next };
    }
    if chosen.is_null() {
        // SAFETY: free list.
        unsafe { freeaddrinfo(res) };
        set_h_errno(NO_DATA);
        return null_mut();
    }
    // SAFETY: static POSIX hostent buffer.
    let hb = unsafe { &mut *HOST_BUF.as_ptr() };
    // SAFETY: chosen entry valid until freeaddrinfo.
    let (raw_addr, cname, alen) = unsafe {
        let addr = (*chosen).ai_addr;
        let mut raw = [0u8; 16];
        let alen = if af == AF_INET {
            let sin = addr.cast::<sockaddr_in>();
            raw[..4].copy_from_slice(&(*sin).sin_addr.s_addr.to_ne_bytes());
            4
        } else {
            let sin6 = addr.cast::<sockaddr_in6>();
            raw.copy_from_slice(&(*sin6).sin6_addr.s6_addr);
            16
        };
        let cname = if !(*chosen).ai_canonname.is_null() {
            (*chosen).ai_canonname
        } else {
            name
        };
        (raw, cname, alen)
    };
    // SAFETY: copy C string into static buffer.
    let cname_bytes = unsafe { CStr::from_ptr(cname) }.to_bytes();
    hb.addr_bytes = raw_addr;
    hb.addr_list[0] = hb.addr_bytes.as_mut_ptr().cast();
    hb.addr_list[1] = null_mut();
    hb.ent.h_name = copy_cstr_buf(&mut hb.name, cname_bytes);
    hb.aliases_ptrs[0] = null_mut();
    hb.ent.h_aliases = hb.aliases_ptrs.as_mut_ptr();
    hb.ent.h_addrtype = af;
    hb.ent.h_length = alen;
    hb.ent.h_addr_list = hb.addr_list.as_mut_ptr();
    // SAFETY: free temporary list after copying into static buffer.
    unsafe { freeaddrinfo(res) };
    set_h_errno(0);
    &raw mut hb.ent
}

/// Resolves `name` via `getaddrinfo` into a static `hostent` (`gethostbyname(3)`).
///
/// # Safety
///
/// `name` must be a valid NUL-terminated string.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostbyname(name: *const c_char) -> *mut hostent {
    // POSIX/glibc `gethostbyname` is IPv4-only.
    // SAFETY: forwarded to `gethostbyname2`.
    unsafe { gethostbyname2(name, AF_INET) }
}

/// Resolves address `addr` of length `len` / type `type_` (`gethostbyaddr(3)`).
///
/// # Safety
///
/// `addr` must point to `len` readable address bytes.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostbyaddr(
    addr: *const core::ffi::c_void,
    len: socklen_t,
    type_: c_int,
) -> *mut hostent {
    if addr.is_null() || len == 0 {
        set_h_errno(HOST_NOT_FOUND);
        return null_mut();
    }
    let mut host_buf = [0u8; NI_MAXHOST];
    let mut sa_storage = [0u8; 128];
    let (sa_ptr, sa_len) = if type_ == AF_INET && len >= 4 {
        // SAFETY: write sockaddr_in into storage.
        let sin = sa_storage.as_mut_ptr().cast::<sockaddr_in>();
        // SAFETY: write sockaddr_in into local storage from caller address bytes.
        unsafe {
            core::ptr::write_bytes(sin.cast::<u8>(), 0, core::mem::size_of::<sockaddr_in>());
            (*sin).sin_family = AF_INET as sa_family_t;
            let mut a = [0u8; 4];
            core::ptr::copy_nonoverlapping(addr.cast::<u8>(), a.as_mut_ptr(), 4);
            (*sin).sin_addr.s_addr = u32::from_ne_bytes(a);
        }
        (
            sa_storage.as_ptr().cast::<sockaddr>(),
            core::mem::size_of::<sockaddr_in>() as socklen_t,
        )
    } else if type_ == AF_INET6 && len >= 16 {
        let sin6 = sa_storage.as_mut_ptr().cast::<sockaddr_in6>();
        // SAFETY: write sockaddr_in6 into local storage from caller address bytes.
        unsafe {
            core::ptr::write_bytes(sin6.cast::<u8>(), 0, core::mem::size_of::<sockaddr_in6>());
            (*sin6).sin6_family = AF_INET6 as sa_family_t;
            core::ptr::copy_nonoverlapping(
                addr.cast::<u8>(),
                (*sin6).sin6_addr.s6_addr.as_mut_ptr(),
                16,
            );
        }
        (
            sa_storage.as_ptr().cast::<sockaddr>(),
            core::mem::size_of::<sockaddr_in6>() as socklen_t,
        )
    } else {
        set_h_errno(HOST_NOT_FOUND);
        return null_mut();
    };
    // SAFETY: sockaddr built above; host_buf writable. `NI_NAMEREQD` rejects
    // numeric-only fallback so reverse lookup cannot forge success without a
    // real name (or PTR).
    let rc = unsafe {
        getnameinfo(
            sa_ptr,
            sa_len,
            host_buf.as_mut_ptr().cast(),
            host_buf.len() as socklen_t,
            null_mut(),
            0,
            NI_NAMEREQD,
        )
    };
    if rc != 0 {
        set_h_errno(HOST_NOT_FOUND);
        return null_mut();
    }
    // SAFETY: host_buf NUL-terminated by getnameinfo.
    unsafe { gethostbyname(host_buf.as_ptr().cast()) }
}

fn pack_hostent_addr(
    ret: &mut hostent,
    buf: &mut [u8],
    name_bytes: &[u8],
    addr: &[u8],
    af: c_int,
) -> Result<(), c_int> {
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let base_addr = buf.as_ptr() as usize;
    let align = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    // Layout: [align][aliases:1null][addr_list:2ptrs][addr][name]
    let need_ptrs = align + ptr_size + 2 * ptr_size;
    let need_total = need_ptrs + addr.len() + name_bytes.len() + 1;
    if need_total > buf.len() {
        return Err(ERANGE);
    }
    let base = buf.as_mut_ptr();
    // SAFETY: `align` keeps pointer arrays aligned inside `buf`.
    let aliases = unsafe { base.add(align).cast::<*mut c_char>() };
    // SAFETY: second pointer array immediately after aliases (1 slot).
    let addr_list = unsafe { base.add(align + ptr_size).cast::<*mut c_char>() };
    let addr_off = align + ptr_size + 2 * ptr_size;
    let name_off = addr_off + addr.len();
    // SAFETY: offsets computed to fit in `buf`.
    unsafe {
        *aliases = null_mut();
        core::ptr::copy_nonoverlapping(addr.as_ptr(), base.add(addr_off), addr.len());
        *addr_list = base.add(addr_off).cast();
        *addr_list.add(1) = null_mut();
        core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), base.add(name_off), name_bytes.len());
        *base.add(name_off + name_bytes.len()) = 0;
        ret.h_name = base.add(name_off).cast();
        ret.h_aliases = aliases;
        ret.h_addrtype = af;
        ret.h_length = addr.len() as c_int;
        ret.h_addr_list = addr_list;
    }
    Ok(())
}

/// Reentrant host lookup for address family `af` (`gethostbyname2_r(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `ret`, `buf` (`buflen` bytes), `result`, and `h_errnop`
/// must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostbyname2_r(
    name: *const c_char,
    af: c_int,
    ret: *mut hostent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut hostent,
    h_errnop: *mut c_int,
) -> c_int {
    if ret.is_null() || buf.is_null() || result.is_null() || h_errnop.is_null() {
        return EINVAL;
    }
    if af != AF_INET && af != AF_INET6 {
        // SAFETY: writable out-params.
        unsafe {
            *result = null_mut();
            *h_errnop = HOST_NOT_FOUND;
        }
        return 0;
    }
    // SAFETY: out-params are writable.
    unsafe {
        *result = null_mut();
        *h_errnop = HOST_NOT_FOUND;
    }
    if name.is_null() {
        return 0;
    }
    let hints = addrinfo {
        ai_flags: AI_ADDRCONFIG,
        ai_family: af,
        ai_socktype: SOCK_STREAM,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_addr: null_mut(),
        ai_canonname: null_mut(),
        ai_next: null_mut(),
    };
    let mut res: *mut addrinfo = null_mut();
    // SAFETY: `name` NUL-terminated; `res` out-param.
    let rc = unsafe { getaddrinfo(name, null_mut(), &hints, &mut res) };
    if rc != 0 || res.is_null() {
        // SAFETY: `h_errnop` writable.
        unsafe {
            *h_errnop = match rc {
                EAI_AGAIN => TRY_AGAIN,
                EAI_FAIL => NO_RECOVERY,
                EAI_NODATA | EAI_ADDRFAMILY => NO_DATA,
                _ => HOST_NOT_FOUND,
            };
        }
        return 0;
    }
    let mut ai = res;
    let mut chosen: *mut addrinfo = null_mut();
    while !ai.is_null() {
        // SAFETY: linked list from getaddrinfo.
        if unsafe { (*ai).ai_family } == af {
            chosen = ai;
            break;
        }
        // SAFETY: walk list.
        ai = unsafe { (*ai).ai_next };
    }
    if chosen.is_null() {
        // SAFETY: free temporary list.
        unsafe { freeaddrinfo(res) };
        // SAFETY: writable.
        unsafe { *h_errnop = NO_DATA };
        return 0;
    }
    // SAFETY: chosen entry valid until freeaddrinfo.
    let (addr_bytes, cname_bytes, alen) = unsafe {
        let cname = if !(*chosen).ai_canonname.is_null() {
            CStr::from_ptr((*chosen).ai_canonname).to_bytes()
        } else {
            CStr::from_ptr(name).to_bytes()
        };
        let mut raw = [0u8; 16];
        let alen = if af == AF_INET {
            let sin = (*chosen).ai_addr.cast::<sockaddr_in>();
            raw[..4].copy_from_slice(&(*sin).sin_addr.s_addr.to_ne_bytes());
            4
        } else {
            let sin6 = (*chosen).ai_addr.cast::<sockaddr_in6>();
            raw.copy_from_slice(&(*sin6).sin6_addr.s6_addr);
            16
        };
        (raw, cname, alen)
    };
    // SAFETY: `buf` writable for `buflen`.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: `ret` writable.
    let ret_ref = unsafe { &mut *ret };
    if let Err(err) = pack_hostent_addr(ret_ref, slice, cname_bytes, &addr_bytes[..alen], af) {
        // SAFETY: free temporary list.
        unsafe { freeaddrinfo(res) };
        // SAFETY: writable.
        unsafe { *h_errnop = NO_RECOVERY };
        return err;
    }
    // SAFETY: free temporary list after packing.
    unsafe { freeaddrinfo(res) };
    // SAFETY: out-params writable.
    unsafe {
        *h_errnop = 0;
        *result = ret;
    }
    0
}

/// Reentrant IPv4 host lookup (`gethostbyname_r(3)`).
///
/// # Safety
///
/// See [`gethostbyname2_r`].
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostbyname_r(
    name: *const c_char,
    ret: *mut hostent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut hostent,
    h_errnop: *mut c_int,
) -> c_int {
    // SAFETY: IPv4-only wrapper around `gethostbyname2_r`.
    unsafe { gethostbyname2_r(name, AF_INET, ret, buf, buflen, result, h_errnop) }
}

/// Reentrant reverse host lookup (`gethostbyaddr_r(3)`).
///
/// # Safety
///
/// `addr` must point to `len` readable address bytes; `ret`, `buf`, `result`, and `h_errnop`
/// must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostbyaddr_r(
    addr: *const core::ffi::c_void,
    len: socklen_t,
    type_: c_int,
    ret: *mut hostent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut hostent,
    h_errnop: *mut c_int,
) -> c_int {
    if ret.is_null() || buf.is_null() || result.is_null() || h_errnop.is_null() {
        return EINVAL;
    }
    // SAFETY: out-params writable.
    unsafe {
        *result = null_mut();
        *h_errnop = HOST_NOT_FOUND;
    }
    if addr.is_null() || len == 0 {
        return 0;
    }
    let mut host_buf = [0u8; NI_MAXHOST];
    let mut sa_storage = [0u8; 128];
    let (sa_ptr, sa_len) = if type_ == AF_INET && len >= 4 {
        let sin = sa_storage.as_mut_ptr().cast::<sockaddr_in>();
        // SAFETY: local sockaddr_in written from caller bytes.
        unsafe {
            core::ptr::write_bytes(sin.cast::<u8>(), 0, core::mem::size_of::<sockaddr_in>());
            (*sin).sin_family = AF_INET as sa_family_t;
            let mut a = [0u8; 4];
            core::ptr::copy_nonoverlapping(addr.cast::<u8>(), a.as_mut_ptr(), 4);
            (*sin).sin_addr.s_addr = u32::from_ne_bytes(a);
        }
        (
            sa_storage.as_ptr().cast::<sockaddr>(),
            core::mem::size_of::<sockaddr_in>() as socklen_t,
        )
    } else if type_ == AF_INET6 && len >= 16 {
        let sin6 = sa_storage.as_mut_ptr().cast::<sockaddr_in6>();
        // SAFETY: local sockaddr_in6 written from caller bytes.
        unsafe {
            core::ptr::write_bytes(sin6.cast::<u8>(), 0, core::mem::size_of::<sockaddr_in6>());
            (*sin6).sin6_family = AF_INET6 as sa_family_t;
            core::ptr::copy_nonoverlapping(
                addr.cast::<u8>(),
                (*sin6).sin6_addr.s6_addr.as_mut_ptr(),
                16,
            );
        }
        (
            sa_storage.as_ptr().cast::<sockaddr>(),
            core::mem::size_of::<sockaddr_in6>() as socklen_t,
        )
    } else {
        return 0;
    };
    // SAFETY: sockaddr built above; host_buf writable.
    let rc = unsafe {
        getnameinfo(
            sa_ptr,
            sa_len,
            host_buf.as_mut_ptr().cast(),
            host_buf.len() as socklen_t,
            null_mut(),
            0,
            0,
        )
    };
    if rc != 0 {
        return 0;
    }
    // SAFETY: host_buf NUL-terminated; forward to reentrant forward lookup.
    unsafe { gethostbyname_r(host_buf.as_ptr().cast(), ret, buf, buflen, result, h_errnop) }
}

/// Returns a static string for `h_errno` values (`hstrerror(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn hstrerror(err: c_int) -> *const c_char {
    match err {
        0 => c"Success".as_ptr(),
        HOST_NOT_FOUND => c"Unknown host".as_ptr(),
        TRY_AGAIN => c"Host name lookup failure".as_ptr(),
        NO_RECOVERY => c"Unknown server error".as_ptr(),
        NO_DATA => c"No address associated with name".as_ptr(),
        _ => c"Unknown resolver error".as_ptr(),
    }
}

/// Prints `h_errno` message to stderr (`herror(3)`).
///
/// # Safety
///
/// `s`, if non-null, must be NUL-terminated.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn herror(s: *const c_char) {
    let err = H_ERRNO.load(core::sync::atomic::Ordering::Relaxed);
    let msg = hstrerror(err);
    if !s.is_null() {
        // SAFETY: `s` is NUL-terminated per caller contract; stderr fd 2.
        let _ = unsafe { crate::unistd::write(2, s.cast(), crate::string::strlen(s)) };
        // SAFETY: static 2-byte `": "` literal.
        let _ = unsafe { crate::unistd::write(2, c": ".as_ptr().cast(), 2) };
    }
    // SAFETY: `msg` is a static C string from `hstrerror`.
    let _ = unsafe { crate::unistd::write(2, msg.cast(), crate::string::strlen(msg)) };
    // SAFETY: static newline literal.
    let _ = unsafe { crate::unistd::write(2, c"\n".as_ptr().cast(), 1) };
}

/// Reads next entry from `/etc/hosts` (`gethostent(3)`).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub extern "C" fn gethostent() -> *mut hostent {
    let mut cur = HOST_CUR.lock();
    while let Some(line) = cur.next_line(c"/etc/hosts", 8 * 1024 * 1024) {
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

fn pack_protoent(
    ret: &mut protoent,
    buf: &mut [u8],
    name: &[u8],
    proto: c_int,
    aliases: &[&[u8]],
) -> Result<(), c_int> {
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let base_addr = buf.as_ptr() as usize;
    let align = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    let alias_bytes = (aliases.len() + 1) * ptr_size;
    if align + alias_bytes > buf.len() {
        return Err(ERANGE);
    }
    let mut off = align + alias_bytes;
    let name_off = {
        let start = off;
        if start + name.len() + 1 > buf.len() {
            return Err(ERANGE);
        }
        buf[start..start + name.len()].copy_from_slice(name);
        buf[start + name.len()] = 0;
        off = start + name.len() + 1;
        start
    };
    let mut alias_offs = [0usize; 8];
    if aliases.len() > alias_offs.len() {
        return Err(ERANGE);
    }
    for (i, al) in aliases.iter().enumerate() {
        let start = off;
        if start + al.len() + 1 > buf.len() {
            return Err(ERANGE);
        }
        buf[start..start + al.len()].copy_from_slice(al);
        buf[start + al.len()] = 0;
        off = start + al.len() + 1;
        alias_offs[i] = start;
    }
    let base = buf.as_mut_ptr();
    // SAFETY: `align` keeps the alias pointer array aligned inside `buf`.
    let alias_ptrs = unsafe { base.add(align).cast::<*mut c_char>() };
    for (i, &aoff) in alias_offs.iter().enumerate().take(aliases.len()) {
        // SAFETY: offsets inside `buf`.
        unsafe { *alias_ptrs.add(i) = base.add(aoff).cast() };
    }
    // SAFETY: terminating NULL.
    unsafe { *alias_ptrs.add(aliases.len()) = null_mut() };
    // SAFETY: name offset inside `buf`.
    unsafe {
        ret.p_name = base.add(name_off).cast();
        ret.p_aliases = alias_ptrs;
        ret.p_proto = proto;
    }
    Ok(())
}

fn protocols_lookup(
    pred: impl Fn(&[u8], c_int, &[&[u8]]) -> bool,
    ret: *mut protoent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut protoent,
) -> c_int {
    if ret.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    // SAFETY: caller buffer writable.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: `ret` writable.
    let ret_ref = unsafe { &mut *ret };

    let mut try_pack = |name: &[u8], num: c_int, aliases: &[&[u8]]| -> c_int {
        match pack_protoent(ret_ref, slice, name, num, aliases) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = ret };
                0
            }
            Err(err) => err,
        }
    };

    match crate::owned::OwnedBytes::read_path(c"/etc/protocols", 4096, 1024 * 1024) {
        Ok(file) => {
            for line in file.as_slice().split(|&b| b == b'\n') {
                let mut fields: [&[u8]; 16] = [&[]; 16];
                let nf = split_fields(line, &mut fields);
                if nf < 2 {
                    continue;
                }
                let Some(num) = parse_u32_ascii(fields[1]) else {
                    continue;
                };
                let acnt = (nf - 2).min(8);
                let mut aliases = [b"".as_slice(); 8];
                aliases[..acnt].copy_from_slice(&fields[2..2 + acnt]);
                let alias_slice = &aliases[..acnt];
                if pred(fields[0], num as c_int, alias_slice) {
                    return try_pack(fields[0], num as c_int, alias_slice);
                }
            }
        }
        Err(ENOENT) => {}
        Err(err) => return err,
    }

    for &(name, alias, num) in BUILTIN_PROTOS {
        let aliases = [alias];
        if pred(name, num, &aliases) {
            return try_pack(name, num, &aliases);
        }
    }
    0
}

/// Reentrant next protocol entry (`getprotoent_r(3)`).
///
/// # Safety
///
/// `result_buf`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getprotoent_r(
    result_buf: *mut protoent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut protoent,
) -> c_int {
    if result_buf.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    let ent = getprotoent();
    if ent.is_null() {
        return 0;
    }
    // SAFETY: `ent` points at static `PROTO_BUF.ent`.
    let e = unsafe { &*ent };
    // SAFETY: `p_name` is NUL-terminated inside `PROTO_BUF`.
    let name = unsafe { CStr::from_ptr(e.p_name) }.to_bytes();
    let mut aliases = [b"".as_slice(); 8];
    let mut acnt = 0usize;
    let mut idx = 0isize;
    loop {
        // SAFETY: `p_aliases` is NULL-terminated.
        let al = unsafe { *e.p_aliases.offset(idx) };
        if al.is_null() || acnt >= aliases.len() {
            break;
        }
        // SAFETY: alias is NUL-terminated.
        aliases[acnt] = unsafe { CStr::from_ptr(al) }.to_bytes();
        acnt += 1;
        idx += 1;
    }
    // SAFETY: caller buffer writable.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: `result_buf` writable.
    let ret_ref = unsafe { &mut *result_buf };
    match pack_protoent(ret_ref, slice, name, e.p_proto, &aliases[..acnt]) {
        Ok(()) => {
            // SAFETY: `result` writable.
            unsafe { *result = result_buf };
            0
        }
        Err(err) => err,
    }
}

/// Reentrant protocol lookup by name (`getprotobyname_r(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `result_buf`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getprotobyname_r(
    name: *const c_char,
    result_buf: *mut protoent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut protoent,
) -> c_int {
    // SAFETY: null or NUL-terminated.
    let Some(target) = (unsafe { cstr(name) }) else {
        if !result.is_null() {
            // SAFETY: writable.
            unsafe { *result = null_mut() };
        }
        return EINVAL;
    };
    protocols_lookup(
        |p_name, _num, aliases| {
            if p_name.eq_ignore_ascii_case(target) {
                return true;
            }
            aliases.iter().any(|a| a.eq_ignore_ascii_case(target))
        },
        result_buf,
        buf,
        buflen,
        result,
    )
}

/// Reentrant protocol lookup by number (`getprotobynumber_r(3)`).
///
/// # Safety
///
/// `result_buf`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getprotobynumber_r(
    proto: c_int,
    result_buf: *mut protoent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut protoent,
) -> c_int {
    protocols_lookup(
        |_name, num, _aliases| num == proto,
        result_buf,
        buf,
        buflen,
        result,
    )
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

fn pack_servent(
    ret: &mut servent,
    buf: &mut [u8],
    name: &[u8],
    proto: &[u8],
    port: c_int,
    aliases: &[&[u8]],
) -> Result<(), c_int> {
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let base_addr = buf.as_ptr() as usize;
    let align = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    let alias_slots = aliases.len() + 1;
    let need_ptrs = align + alias_slots * ptr_size;
    if need_ptrs > buf.len() {
        return Err(ERANGE);
    }
    let mut off = need_ptrs;
    let name_off = {
        let start = off;
        if start + name.len() + 1 > buf.len() {
            return Err(ERANGE);
        }
        buf[start..start + name.len()].copy_from_slice(name);
        buf[start + name.len()] = 0;
        off = start + name.len() + 1;
        start
    };
    let proto_off = {
        let start = off;
        if start + proto.len() + 1 > buf.len() {
            return Err(ERANGE);
        }
        buf[start..start + proto.len()].copy_from_slice(proto);
        buf[start + proto.len()] = 0;
        off = start + proto.len() + 1;
        start
    };
    let mut alias_offs = [0usize; 8];
    if aliases.len() > alias_offs.len() {
        return Err(ERANGE);
    }
    for (i, al) in aliases.iter().enumerate() {
        let start = off;
        if start + al.len() + 1 > buf.len() {
            return Err(ERANGE);
        }
        buf[start..start + al.len()].copy_from_slice(al);
        buf[start + al.len()] = 0;
        off = start + al.len() + 1;
        alias_offs[i] = start;
    }
    let base = buf.as_mut_ptr();
    // SAFETY: `align` keeps the alias pointer array aligned inside `buf`.
    let alias_ptrs = unsafe { base.add(align).cast::<*mut c_char>() };
    for (i, &aoff) in alias_offs.iter().enumerate().take(aliases.len()) {
        // SAFETY: offsets inside `buf`.
        unsafe { *alias_ptrs.add(i) = base.add(aoff).cast() };
    }
    // SAFETY: terminating NULL.
    unsafe { *alias_ptrs.add(aliases.len()) = null_mut() };
    // SAFETY: name/proto offsets inside `buf`.
    unsafe {
        ret.s_name = base.add(name_off).cast();
        ret.s_proto = base.add(proto_off).cast();
        ret.s_port = port;
        ret.s_aliases = alias_ptrs;
    }
    Ok(())
}

fn services_file_lookup(
    pred: impl Fn(&[u8], &[u8], c_int, &[&[u8]]) -> bool,
    ret: *mut servent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut servent,
) -> c_int {
    if ret.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: `result` writable.
    unsafe { *result = null_mut() };
    let file =
        match crate::owned::OwnedBytes::read_path(c"/etc/services", 64 * 1024, 8 * 1024 * 1024) {
            Ok(f) => f,
            Err(crate::errno::ENOENT) => return 0,
            Err(err) => return err,
        };
    let text = file.as_slice();
    let mut rc = 0;
    for line in text.split(|&b| b == b'\n') {
        let mut fields: [&[u8]; 16] = [&[]; 16];
        let nf = split_fields(line, &mut fields);
        if nf < 2 {
            continue;
        }
        let Some(slash) = fields[1].iter().position(|&b| b == b'/') else {
            continue;
        };
        let Some(port_num) = parse_u32_ascii(&fields[1][..slash]).filter(|&p| p <= 65535) else {
            continue;
        };
        let proto = &fields[1][slash + 1..];
        if proto.is_empty() {
            continue;
        }
        let port = c_int::from(htons_u16(port_num as u16));
        let alias_count = (nf - 2).min(8);
        let mut aliases = [b"".as_slice(); 8];
        aliases[..alias_count].copy_from_slice(&fields[2..2 + alias_count]);
        let alias_slice = &aliases[..alias_count];
        if !pred(fields[0], proto, port, alias_slice) {
            continue;
        }
        // SAFETY: caller buffer writable.
        let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
        // SAFETY: `ret` writable.
        let ret_ref = unsafe { &mut *ret };
        match pack_servent(ret_ref, slice, fields[0], proto, port, alias_slice) {
            Ok(()) => {
                // SAFETY: `result` writable.
                unsafe { *result = ret };
                rc = 0;
            }
            Err(err) => rc = err,
        }
        break;
    }
    rc
}

/// Reentrant service lookup by name (`getservbyname_r(3)`).
///
/// # Safety
///
/// `name` must be NUL-terminated; `proto` may be null; `ret`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getservbyname_r(
    name: *const c_char,
    proto: *const c_char,
    ret: *mut servent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut servent,
) -> c_int {
    // SAFETY: null or NUL-terminated per contract.
    let Some(target) = (unsafe { cstr(name) }) else {
        if !result.is_null() {
            // SAFETY: writable.
            unsafe { *result = null_mut() };
        }
        return EINVAL;
    };
    // SAFETY: null or NUL-terminated.
    let proto_bytes = unsafe { cstr(proto) };
    services_file_lookup(
        |s_name, s_proto, _port, aliases| {
            if let Some(pb) = proto_bytes
                && s_proto != pb
            {
                return false;
            }
            if s_name == target {
                return true;
            }
            aliases.contains(&target)
        },
        ret,
        buf,
        buflen,
        result,
    )
}

/// Reentrant service lookup by port (`getservbyport_r(3)`).
///
/// # Safety
///
/// `proto` may be null; `ret`, `buf`, and `result` must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getservbyport_r(
    port: c_int,
    proto: *const c_char,
    ret: *mut servent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut servent,
) -> c_int {
    // SAFETY: null or NUL-terminated.
    let proto_bytes = unsafe { cstr(proto) };
    services_file_lookup(
        |_name, s_proto, s_port, _aliases| {
            if s_port != port {
                return false;
            }
            if let Some(pb) = proto_bytes {
                s_proto == pb
            } else {
                true
            }
        },
        ret,
        buf,
        buflen,
        result,
    )
}

/// Reentrant next hosts entry (`gethostent_r(3)`).
///
/// # Safety
///
/// Buffers must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gethostent_r(
    result_buf: *mut hostent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut hostent,
    h_errnop: *mut c_int,
) -> c_int {
    if result_buf.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    let ent = gethostent();
    if ent.is_null() {
        if !h_errnop.is_null() {
            // SAFETY: writable.
            unsafe { *h_errnop = HOST_NOT_FOUND };
        }
        return ENOENT;
    }
    // SAFETY: static `HOST_BUF.ent`.
    let e = unsafe { &*ent };
    // SAFETY: NUL-terminated name.
    let name = unsafe { CStr::from_ptr(e.h_name) }.to_bytes();
    let addr_bytes = if e.h_length > 0 && !e.h_addr_list.is_null() {
        // SAFETY: first address pointer for a valid entry.
        let p = unsafe { *e.h_addr_list };
        if p.is_null() {
            &[][..]
        } else {
            // SAFETY: `h_length` bytes of address data.
            unsafe { core::slice::from_raw_parts(p.cast::<u8>(), e.h_length as usize) }
        }
    } else {
        &[][..]
    };
    // SAFETY: caller buffer.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: writable.
    let ret = unsafe { &mut *result_buf };
    match pack_hostent_addr(ret, slice, name, addr_bytes, e.h_addrtype) {
        Ok(()) => {
            // SAFETY: writable.
            unsafe { *result = result_buf };
            0
        }
        Err(err) => {
            if !h_errnop.is_null() {
                // SAFETY: writable.
                unsafe { *h_errnop = NO_RECOVERY };
            }
            err
        }
    }
}

fn pack_netent(
    ret: &mut netent,
    buf: &mut [u8],
    name: &[u8],
    aliases: &[&[u8]],
    addrtype: c_int,
    net: u32,
) -> Result<(), c_int> {
    let ptr_size = core::mem::size_of::<*mut c_char>();
    let base_addr = buf.as_ptr() as usize;
    let align = (ptr_size - (base_addr % ptr_size)) % ptr_size;
    let alias_bytes = (aliases.len() + 1) * ptr_size;
    if align + alias_bytes > buf.len() {
        return Err(ERANGE);
    }
    let mut off = align + alias_bytes;
    let name_off = {
        let start = off;
        if start + name.len() + 1 > buf.len() {
            return Err(ERANGE);
        }
        buf[start..start + name.len()].copy_from_slice(name);
        buf[start + name.len()] = 0;
        off = start + name.len() + 1;
        start
    };
    let mut alias_offs = [0usize; 8];
    if aliases.len() > alias_offs.len() {
        return Err(ERANGE);
    }
    for (i, al) in aliases.iter().enumerate() {
        let start = off;
        if start + al.len() + 1 > buf.len() {
            return Err(ERANGE);
        }
        buf[start..start + al.len()].copy_from_slice(al);
        buf[start + al.len()] = 0;
        off = start + al.len() + 1;
        alias_offs[i] = start;
    }
    let base = buf.as_mut_ptr();
    // SAFETY: aligned alias table.
    let alias_ptrs = unsafe { base.add(align).cast::<*mut c_char>() };
    for (i, &aoff) in alias_offs.iter().enumerate().take(aliases.len()) {
        // SAFETY: offsets inside `buf`.
        unsafe { *alias_ptrs.add(i) = base.add(aoff).cast() };
    }
    // SAFETY: terminating NULL.
    unsafe { *alias_ptrs.add(aliases.len()) = null_mut() };
    // SAFETY: name offset inside `buf`.
    unsafe {
        ret.n_name = base.add(name_off).cast();
        ret.n_aliases = alias_ptrs;
        ret.n_addrtype = addrtype;
        ret.n_net = net;
    }
    Ok(())
}

fn copy_netent_to_buf(
    e: &netent,
    result_buf: *mut netent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut netent,
) -> c_int {
    if result_buf.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    // SAFETY: NUL-terminated.
    let name = unsafe { CStr::from_ptr(e.n_name) }.to_bytes();
    let mut aliases = [b"".as_slice(); 8];
    let mut acnt = 0usize;
    let mut idx = 0isize;
    loop {
        // SAFETY: NULL-terminated.
        let al = unsafe { *e.n_aliases.offset(idx) };
        if al.is_null() || acnt >= aliases.len() {
            break;
        }
        // SAFETY: NUL-terminated.
        aliases[acnt] = unsafe { CStr::from_ptr(al) }.to_bytes();
        acnt += 1;
        idx += 1;
    }
    // SAFETY: caller buffer.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: writable.
    let ret = unsafe { &mut *result_buf };
    match pack_netent(ret, slice, name, &aliases[..acnt], e.n_addrtype, e.n_net) {
        Ok(()) => {
            // SAFETY: writable.
            unsafe { *result = result_buf };
            0
        }
        Err(err) => err,
    }
}

/// Reentrant next networks entry (`getnetent_r(3)`).
///
/// # Safety
///
/// Buffers must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getnetent_r(
    result_buf: *mut netent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut netent,
) -> c_int {
    let ent = getnetent();
    if ent.is_null() {
        if !result.is_null() {
            // SAFETY: writable.
            unsafe { *result = null_mut() };
        }
        return 0;
    }
    // SAFETY: static netent.
    let e = unsafe { &*ent };
    copy_netent_to_buf(e, result_buf, buf, buflen, result)
}

/// Reentrant network lookup by address (`getnetbyaddr_r(3)`).
///
/// # Safety
///
/// Buffers must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getnetbyaddr_r(
    net: u32,
    type_: c_int,
    result_buf: *mut netent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut netent,
) -> c_int {
    let ent = getnetbyaddr(net, type_);
    if ent.is_null() {
        if !result.is_null() {
            // SAFETY: writable.
            unsafe { *result = null_mut() };
        }
        return 0;
    }
    // SAFETY: static netent.
    let e = unsafe { &*ent };
    copy_netent_to_buf(e, result_buf, buf, buflen, result)
}

/// Reentrant network lookup by name (`getnetbyname_r(3)`).
///
/// # Safety
///
/// `name` NUL-terminated; buffers writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getnetbyname_r(
    name: *const c_char,
    result_buf: *mut netent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut netent,
) -> c_int {
    // SAFETY: `name` per caller.
    let ent = unsafe { getnetbyname(name) };
    if ent.is_null() {
        if !result.is_null() {
            // SAFETY: writable.
            unsafe { *result = null_mut() };
        }
        return 0;
    }
    // SAFETY: static netent.
    let e = unsafe { &*ent };
    copy_netent_to_buf(e, result_buf, buf, buflen, result)
}

/// Reentrant next services entry (`getservent_r(3)`).
///
/// # Safety
///
/// Buffers must be writable.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getservent_r(
    result_buf: *mut servent,
    buf: *mut c_char,
    buflen: size_t,
    result: *mut *mut servent,
) -> c_int {
    if result_buf.is_null() || buf.is_null() || result.is_null() {
        return EINVAL;
    }
    // SAFETY: writable.
    unsafe { *result = null_mut() };
    let ent = getservent();
    if ent.is_null() {
        return 0;
    }
    // SAFETY: static servent.
    let e = unsafe { &*ent };
    // SAFETY: NUL-terminated.
    let name = unsafe { CStr::from_ptr(e.s_name) }.to_bytes();
    // SAFETY: NUL-terminated.
    let proto = unsafe { CStr::from_ptr(e.s_proto) }.to_bytes();
    let mut aliases = [b"".as_slice(); 8];
    let mut acnt = 0usize;
    let mut idx = 0isize;
    loop {
        // SAFETY: NULL-terminated.
        let al = unsafe { *e.s_aliases.offset(idx) };
        if al.is_null() || acnt >= aliases.len() {
            break;
        }
        // SAFETY: NUL-terminated.
        aliases[acnt] = unsafe { CStr::from_ptr(al) }.to_bytes();
        acnt += 1;
        idx += 1;
    }
    // SAFETY: caller buffer.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) };
    // SAFETY: writable.
    let ret = unsafe { &mut *result_buf };
    match pack_servent(ret, slice, name, proto, e.s_port, &aliases[..acnt]) {
        Ok(()) => {
            // SAFETY: writable.
            unsafe { *result = result_buf };
            0
        }
        Err(err) => err,
    }
}

/// Asynchronous getaddrinfo control block (`struct gaicb`).
#[repr(C)]
pub struct gaicb {
    /// Name to look up.
    pub ar_name: *const c_char,
    /// Service name.
    pub ar_service: *const c_char,
    /// Request hints.
    pub ar_request: *const addrinfo,
    /// Result list.
    pub ar_result: *mut addrinfo,
    /// Internal return code.
    pub __return: c_int,
    /// Reserved.
    pub __glibc_reserved: [c_int; 5],
}

/// Wait for all requests (`GAI_WAIT`).
pub const GAI_WAIT: c_int = 0;
/// Return after queueing (`GAI_NOWAIT`).
pub const GAI_NOWAIT: c_int = 1;
/// Request still in progress.
pub const EAI_INPROGRESS: c_int = -100;
/// Request canceled.
pub const EAI_CANCELED: c_int = -101;
/// Not canceled.
pub const EAI_NOTCANCELED: c_int = -102;
/// All requests done.
pub const EAI_ALLDONE: c_int = -103;

fn run_gaicb(req: *mut gaicb) {
    if req.is_null() {
        return;
    }
    // SAFETY: `req` writable control block.
    let cb = unsafe { &mut *req };
    if !cb.ar_result.is_null() {
        // SAFETY: previous result from `getaddrinfo`.
        unsafe { freeaddrinfo(cb.ar_result) };
        cb.ar_result = null_mut();
    }
    // SAFETY: name/service/request pointers per caller; result slot writable.
    cb.__return =
        unsafe { getaddrinfo(cb.ar_name, cb.ar_service, cb.ar_request, &mut cb.ar_result) };
}

/// Queues asynchronous `getaddrinfo` requests (`getaddrinfo_a(3)`).
///
/// # Safety
///
/// `list` holds `ent` writable `gaicb` pointers; `sig` may be null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn getaddrinfo_a(
    mode: c_int,
    list: *mut *mut gaicb,
    ent: c_int,
    sig: *mut crate::types::sigevent,
) -> c_int {
    if list.is_null() || ent < 0 {
        return EAI_SYSTEM;
    }
    for i in 0..ent as isize {
        // SAFETY: `list` has `ent` entries.
        let req = unsafe { *list.offset(i) };
        run_gaicb(req);
    }
    if mode == GAI_NOWAIT && !sig.is_null() {
        // SAFETY: `sig` readable sigevent.
        let sev = unsafe { &*sig };
        crate::aio::deliver_sigevent(sev);
    }
    0
}

/// Waits for asynchronous lookups (`gai_suspend(3)`).
///
/// # Safety
///
/// `list` readable for `ent` entries; `timeout` may be null.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gai_suspend(
    list: *const *const gaicb,
    ent: c_int,
    _timeout: *const crate::types::timespec,
) -> c_int {
    if list.is_null() || ent <= 0 {
        return EAI_ALLDONE;
    }
    for i in 0..ent as isize {
        // SAFETY: `list` has `ent` entries.
        let req = unsafe { *list.offset(i) };
        if req.is_null() {
            continue;
        }
        // SAFETY: readable control block.
        if unsafe { (*req).__return } == EAI_INPROGRESS {
            return 0;
        }
    }
    EAI_ALLDONE
}

/// Returns the status of an async request (`gai_error(3)`).
///
/// # Safety
///
/// `req` must be a valid `gaicb`.
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gai_error(req: *mut gaicb) -> c_int {
    if req.is_null() {
        return EAI_SYSTEM;
    }
    // SAFETY: readable.
    unsafe { (*req).__return }
}

/// Cancels an async request (`gai_cancel(3)`).
///
/// # Safety
///
/// `gaicbp` may be null (cancel all — treated as success here).
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub unsafe extern "C" fn gai_cancel(gaicbp: *mut gaicb) -> c_int {
    if gaicbp.is_null() {
        return 0;
    }
    // SAFETY: writable.
    unsafe { (*gaicbp).__return = EAI_CANCELED };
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
