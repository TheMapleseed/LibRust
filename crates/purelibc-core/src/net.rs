//! Safe (`#![forbid(unsafe_code)]`) networking types, byte-order conversions, IPv4/IPv6
//! codecs, `/etc/{hosts,resolv.conf,services}` parsers, and bounded RFC 1035 DNS wire
//! codec for `purelibc`.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_ushort, c_void};

use crate::types::{gid_t, pid_t, size_t, socklen_t, uid_t};

// ---------------------------------------------------------------------------
// Socket / address family / protocol types & constants
// ---------------------------------------------------------------------------

/// Address family type (`sa_family_t`).
pub type sa_family_t = c_ushort;
/// Internet port in network byte order (`in_port_t`).
pub type in_port_t = u16;
/// IPv4 address in network byte order (`in_addr_t`).
pub type in_addr_t = u32;

/// Unspecified address family (`AF_UNSPEC`).
pub const AF_UNSPEC: c_int = 0;
/// Unix domain sockets (`AF_UNIX`).
pub const AF_UNIX: c_int = 1;
/// Local communication alias (`AF_LOCAL`).
pub const AF_LOCAL: c_int = 1;
/// IPv4 Internet protocols (`AF_INET`).
pub const AF_INET: c_int = 2;
/// IPv6 Internet protocols (`AF_INET6`).
pub const AF_INET6: c_int = 10;
/// Kernel user-interface netlink device (`AF_NETLINK`).
pub const AF_NETLINK: c_int = 16;
/// Low-level packet interface (`AF_PACKET`).
pub const AF_PACKET: c_int = 17;

/// Protocol family aliases (`PF_*`).
pub const PF_UNSPEC: c_int = AF_UNSPEC;
/// Protocol family Unix (`PF_UNIX`).
pub const PF_UNIX: c_int = AF_UNIX;
/// Protocol family Local (`PF_LOCAL`).
pub const PF_LOCAL: c_int = AF_LOCAL;
/// Protocol family IPv4 (`PF_INET`).
pub const PF_INET: c_int = AF_INET;
/// Protocol family IPv6 (`PF_INET6`).
pub const PF_INET6: c_int = AF_INET6;
/// Protocol family Netlink (`PF_NETLINK`).
pub const PF_NETLINK: c_int = AF_NETLINK;
/// Protocol family Packet (`PF_PACKET`).
pub const PF_PACKET: c_int = AF_PACKET;

/// Sequenced, reliable, two-way byte stream (`SOCK_STREAM`).
pub const SOCK_STREAM: c_int = 1;
/// Connectionless, unreliable datagrams (`SOCK_DGRAM`).
pub const SOCK_DGRAM: c_int = 2;
/// Raw network protocol access (`SOCK_RAW`).
pub const SOCK_RAW: c_int = 3;
/// Reliably-delivered messages (`SOCK_RDM`).
pub const SOCK_RDM: c_int = 4;
/// Sequenced packet stream (`SOCK_SEQPACKET`).
pub const SOCK_SEQPACKET: c_int = 5;
/// Non-blocking socket flag (`SOCK_NONBLOCK`).
pub const SOCK_NONBLOCK: c_int = 0x800;
/// Close-on-exec socket flag (`SOCK_CLOEXEC`).
pub const SOCK_CLOEXEC: c_int = 0x80000;

/// Socket-level options (`SOL_SOCKET`).
pub const SOL_SOCKET: c_int = 1;
/// Toggle debugging info (`SO_DEBUG`).
pub const SO_DEBUG: c_int = 1;
/// Allow reuse of local addresses (`SO_REUSEADDR`).
pub const SO_REUSEADDR: c_int = 2;
/// Query socket type (`SO_TYPE`).
pub const SO_TYPE: c_int = 3;
/// Query and clear pending error (`SO_ERROR`).
pub const SO_ERROR: c_int = 4;
/// Bypass routing tables (`SO_DONTROUTE`).
pub const SO_DONTROUTE: c_int = 5;
/// Permit sending broadcast datagrams (`SO_BROADCAST`).
pub const SO_BROADCAST: c_int = 6;
/// Send buffer size (`SO_SNDBUF`).
pub const SO_SNDBUF: c_int = 7;
/// Receive buffer size (`SO_RCVBUF`).
pub const SO_RCVBUF: c_int = 8;
/// Periodic keep-alive probes (`SO_KEEPALIVE`).
pub const SO_KEEPALIVE: c_int = 9;
/// Place out-of-band data inline (`SO_OOBINLINE`).
pub const SO_OOBINLINE: c_int = 10;
/// Linger on close (`SO_LINGER`).
pub const SO_LINGER: c_int = 13;
/// Allow multiple sockets on same port (`SO_REUSEPORT`).
pub const SO_REUSEPORT: c_int = 15;
/// Peer credentials (`SO_PEERCRED`).
pub const SO_PEERCRED: c_int = 17;
/// Receive low-water mark (`SO_RCVLOWAT`).
pub const SO_RCVLOWAT: c_int = 18;
/// Send low-water mark (`SO_SNDLOWAT`).
pub const SO_SNDLOWAT: c_int = 19;
/// Receive timeout (`SO_RCVTIMEO`).
pub const SO_RCVTIMEO: c_int = 20;
/// Send timeout (`SO_SNDTIMEO`).
pub const SO_SNDTIMEO: c_int = 21;
/// Socket has had `listen()` called (`SO_ACCEPTCONN`).
pub const SO_ACCEPTCONN: c_int = 30;
/// Maximum `listen()` backlog queue length (`SOMAXCONN`).
pub const SOMAXCONN: c_int = 4096;
/// `ioctl` request: test whether socket is at out-of-band mark (`SIOCATMARK`).
pub const SIOCATMARK: c_ulong = 0x8905;

/// Process out-of-band data (`MSG_OOB`).
pub const MSG_OOB: c_int = 0x0001;
/// Peek at incoming message (`MSG_PEEK`).
pub const MSG_PEEK: c_int = 0x0002;
/// Send without routing (`MSG_DONTROUTE`).
pub const MSG_DONTROUTE: c_int = 0x0004;
/// Control data lost before delivery (`MSG_CTRUNC`).
pub const MSG_CTRUNC: c_int = 0x0008;
/// Normal data truncated (`MSG_TRUNC`).
pub const MSG_TRUNC: c_int = 0x0020;
/// Non-blocking operation (`MSG_DONTWAIT`).
pub const MSG_DONTWAIT: c_int = 0x0040;
/// End of record (`MSG_EOR`).
pub const MSG_EOR: c_int = 0x0080;
/// Wait for full request (`MSG_WAITALL`).
pub const MSG_WAITALL: c_int = 0x0100;
/// Suppress `SIGPIPE` (`MSG_NOSIGNAL`).
pub const MSG_NOSIGNAL: c_int = 0x4000;
/// Set `FD_CLOEXEC` on received fds (`MSG_CMSG_CLOEXEC`).
pub const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;

/// Shut down reading (`SHUT_RD`).
pub const SHUT_RD: c_int = 0;
/// Shut down writing (`SHUT_WR`).
pub const SHUT_WR: c_int = 1;
/// Shut down reading and writing (`SHUT_RDWR`).
pub const SHUT_RDWR: c_int = 2;

/// Transfer file descriptors over Unix socket (`SCM_RIGHTS`).
pub const SCM_RIGHTS: c_int = 1;
/// Transfer process credentials over Unix socket (`SCM_CREDENTIALS`).
pub const SCM_CREDENTIALS: c_int = 2;

/// Dummy protocol for IP (`IPPROTO_IP`).
pub const IPPROTO_IP: c_int = 0;
/// Internet Control Message Protocol (`IPPROTO_ICMP`).
pub const IPPROTO_ICMP: c_int = 1;
/// Transmission Control Protocol (`IPPROTO_TCP`).
pub const IPPROTO_TCP: c_int = 6;
/// User Datagram Protocol (`IPPROTO_UDP`).
pub const IPPROTO_UDP: c_int = 17;
/// IPv6 encapsulation (`IPPROTO_IPV6`).
pub const IPPROTO_IPV6: c_int = 41;
/// Raw IP packets (`IPPROTO_RAW`).
pub const IPPROTO_RAW: c_int = 255;

/// IPv4 time-to-live (`IP_TTL`).
pub const IP_TTL: c_int = 2;
/// IPv4 multicast TTL (`IP_MULTICAST_TTL`).
pub const IP_MULTICAST_TTL: c_int = 33;
/// Join IPv4 multicast group (`IP_ADD_MEMBERSHIP`).
pub const IP_ADD_MEMBERSHIP: c_int = 35;
/// Leave IPv4 multicast group (`IP_DROP_MEMBERSHIP`).
pub const IP_DROP_MEMBERSHIP: c_int = 36;

/// IPv6 unicast hop limit (`IPV6_UNICAST_HOPS`).
pub const IPV6_UNICAST_HOPS: c_int = 16;
/// IPv6 multicast interface (`IPV6_MULTICAST_IF`).
pub const IPV6_MULTICAST_IF: c_int = 17;
/// IPv6 multicast hop limit (`IPV6_MULTICAST_HOPS`).
pub const IPV6_MULTICAST_HOPS: c_int = 18;
/// IPv6 multicast loopback (`IPV6_MULTICAST_LOOP`).
pub const IPV6_MULTICAST_LOOP: c_int = 19;
/// Join IPv6 multicast group (`IPV6_ADD_MEMBERSHIP`).
pub const IPV6_ADD_MEMBERSHIP: c_int = 20;
/// Leave IPv6 multicast group (`IPV6_DROP_MEMBERSHIP`).
pub const IPV6_DROP_MEMBERSHIP: c_int = 21;
/// POSIX alias for `IPV6_ADD_MEMBERSHIP` (`IPV6_JOIN_GROUP`).
pub const IPV6_JOIN_GROUP: c_int = IPV6_ADD_MEMBERSHIP;
/// POSIX alias for `IPV6_DROP_MEMBERSHIP` (`IPV6_LEAVE_GROUP`).
pub const IPV6_LEAVE_GROUP: c_int = IPV6_DROP_MEMBERSHIP;
/// Restrict IPv6 socket to IPv6 only (`IPV6_V6ONLY`).
pub const IPV6_V6ONLY: c_int = 26;

/// Disable Nagle algorithm (`TCP_NODELAY`).
pub const TCP_NODELAY: c_int = 1;
/// Set maximum segment size (`TCP_MAXSEG`).
pub const TCP_MAXSEG: c_int = 2;
/// Control framing (`TCP_CORK`).
pub const TCP_CORK: c_int = 3;
/// Idle time before keepalive probes (`TCP_KEEPIDLE`).
pub const TCP_KEEPIDLE: c_int = 4;
/// Interval between keepalive probes (`TCP_KEEPINTVL`).
pub const TCP_KEEPINTVL: c_int = 5;
/// Number of unacknowledged probes (`TCP_KEEPCNT`).
pub const TCP_KEEPCNT: c_int = 6;
/// Wait for data before waking listener (`TCP_DEFER_ACCEPT`).
pub const TCP_DEFER_ACCEPT: c_int = 9;

/// Any local IPv4 address (`INADDR_ANY`).
pub const INADDR_ANY: in_addr_t = 0x0000_0000;
/// IPv4 loopback `127.0.0.1` in host order (`INADDR_LOOPBACK`).
pub const INADDR_LOOPBACK: in_addr_t = 0x7f00_0001;
/// IPv4 broadcast address (`INADDR_BROADCAST`).
pub const INADDR_BROADCAST: in_addr_t = 0xffff_ffff;
/// Invalid IPv4 address sentinel (`INADDR_NONE`).
pub const INADDR_NONE: in_addr_t = 0xffff_ffff;

/// Maximum formatted IPv4 string length including NUL (`INET_ADDRSTRLEN`).
pub const INET_ADDRSTRLEN: usize = 16;
/// Maximum formatted IPv6 string length including NUL (`INET6_ADDRSTRLEN`).
pub const INET6_ADDRSTRLEN: usize = 46;

/// Generic socket address (`struct sockaddr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct sockaddr {
    /// Address family (`AF_*`).
    pub sa_family: sa_family_t,
    /// Protocol-specific address bytes.
    pub sa_data: [c_char; 14],
}

/// Large aligned container for any socket address (`struct sockaddr_storage`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct sockaddr_storage {
    /// Address family (`AF_*`).
    pub ss_family: sa_family_t,
    /// Padding bytes.
    pub __ss_padding: [c_char; 118],
    /// Forces 8-byte alignment to reach 128 bytes total.
    pub __ss_align: c_ulong,
}

impl Default for sockaddr_storage {
    fn default() -> Self {
        Self {
            ss_family: 0,
            __ss_padding: [0; 118],
            __ss_align: 0,
        }
    }
}

/// Unix domain socket address (`struct sockaddr_un`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct sockaddr_un {
    /// Address family (`AF_UNIX`).
    pub sun_family: sa_family_t,
    /// Socket filesystem path or abstract name.
    pub sun_path: [c_char; 108],
}

impl Default for sockaddr_un {
    fn default() -> Self {
        Self {
            sun_family: AF_UNIX as sa_family_t,
            sun_path: [0; 108],
        }
    }
}

/// IPv4 address (`struct in_addr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct in_addr {
    /// 32-bit IPv4 address in network byte order.
    pub s_addr: in_addr_t,
}

/// IPv6 address (`struct in6_addr`, aligned as its `uint32_t` view).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct in6_addr {
    /// 16 address bytes in network byte order.
    pub s6_addr: [u8; 16],
}

/// IPv6 wildcard `::` (`in6addr_any`).
pub const IN6ADDR_ANY_INIT: in6_addr = in6_addr { s6_addr: [0; 16] };
/// IPv6 loopback `::1` (`in6addr_loopback`).
pub const IN6ADDR_LOOPBACK_INIT: in6_addr = in6_addr {
    s6_addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
};

/// IPv4 socket address (`struct sockaddr_in`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct sockaddr_in {
    /// Address family (`AF_INET`).
    pub sin_family: sa_family_t,
    /// Port number in network byte order.
    pub sin_port: in_port_t,
    /// IPv4 address.
    pub sin_addr: in_addr,
    /// Zero padding to 16 bytes.
    pub sin_zero: [u8; 8],
}

/// IPv6 socket address (`struct sockaddr_in6`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct sockaddr_in6 {
    /// Address family (`AF_INET6`).
    pub sin6_family: sa_family_t,
    /// Port number in network byte order.
    pub sin6_port: in_port_t,
    /// IPv6 flow label.
    pub sin6_flowinfo: u32,
    /// IPv6 address.
    pub sin6_addr: in6_addr,
    /// Scope / interface index.
    pub sin6_scope_id: u32,
}

/// IPv4 multicast request (`struct ip_mreq`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ip_mreq {
    /// IPv4 multicast group address.
    pub imr_multiaddr: in_addr,
    /// Local interface address.
    pub imr_interface: in_addr,
}

/// IPv6 multicast request (`struct ipv6_mreq`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ipv6_mreq {
    /// IPv6 multicast group address.
    pub ipv6mr_multiaddr: in6_addr,
    /// Interface index.
    pub ipv6mr_interface: c_uint,
}

/// `SO_LINGER` payload (`struct linger`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct linger {
    /// Non-zero to linger on close.
    pub l_onoff: c_int,
    /// Linger duration in seconds.
    pub l_linger: c_int,
}

/// Unix socket peer credentials (`struct ucred`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ucred {
    /// Peer process ID.
    pub pid: pid_t,
    /// Peer effective user ID.
    pub uid: uid_t,
    /// Peer effective group ID.
    pub gid: gid_t,
}

/// Message header for `sendmsg`/`recvmsg` (`struct msghdr`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct msghdr {
    /// Optional peer address.
    pub msg_name: *mut c_void,
    /// Peer address length.
    pub msg_namelen: socklen_t,
    /// LP64 padding before `msg_iov`.
    pub __pad1: c_int,
    /// Scatter/gather I/O vectors.
    pub msg_iov: *mut crate::types::iovec,
    /// Number of elements in `msg_iov`.
    pub msg_iovlen: c_int,
    /// LP64 padding after `msg_iovlen`.
    pub __pad2: c_int,
    /// Ancillary control data buffer.
    pub msg_control: *mut c_void,
    /// Ancillary buffer byte length.
    pub msg_controllen: socklen_t,
    /// LP64 padding after `msg_controllen`.
    pub __pad3: c_int,
    /// Received message flags.
    pub msg_flags: c_int,
}

/// Linux kernel ABI message header (`struct user_msghdr`) for `sendmsg`/`recvmsg` syscalls.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelMsghdr {
    /// Optional peer address.
    pub msg_name: *mut c_void,
    /// Peer address length.
    pub msg_namelen: socklen_t,
    /// Scatter/gather I/O vectors.
    pub msg_iov: *mut crate::types::iovec,
    /// Number of elements in `msg_iov`.
    pub msg_iovlen: size_t,
    /// Ancillary control data buffer.
    pub msg_control: *mut c_void,
    /// Ancillary buffer byte length.
    pub msg_controllen: size_t,
    /// Received message flags.
    pub msg_flags: c_int,
}

/// Batched message header for `sendmmsg`/`recvmmsg` (`struct mmsghdr`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct mmsghdr {
    /// Nested `sendmsg`/`recvmsg` header.
    pub msg_hdr: msghdr,
    /// Bytes transferred for this entry.
    pub msg_len: c_uint,
}

/// Linux kernel ABI batched message header for `sendmmsg`/`recvmmsg` syscalls.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelMmsghdr {
    /// Nested kernel message header.
    pub msg_hdr: KernelMsghdr,
    /// Bytes transferred for this entry.
    pub msg_len: c_uint,
}

/// Ancillary data header (`struct cmsghdr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct cmsghdr {
    /// Length of this ancillary object including header.
    pub cmsg_len: usize,
    /// Originating protocol (`SOL_SOCKET`, ...).
    pub cmsg_level: c_int,
    /// Protocol-specific message type (`SCM_RIGHTS`, ...).
    pub cmsg_type: c_int,
}

// ---------------------------------------------------------------------------
// <netdb.h> & <net/if.h>
// ---------------------------------------------------------------------------

/// Return socket addresses suitable for `bind` (`AI_PASSIVE`).
pub const AI_PASSIVE: c_int = 0x0001;
/// Resolve canonical hostname (`AI_CANONNAME`).
pub const AI_CANONNAME: c_int = 0x0002;
/// Prevent hostname resolution (`AI_NUMERICHOST`).
pub const AI_NUMERICHOST: c_int = 0x0004;
/// Return IPv4-mapped IPv6 addresses if no IPv6 addresses exist (`AI_V4MAPPED`).
pub const AI_V4MAPPED: c_int = 0x0008;
/// Return both IPv4-mapped and IPv6 addresses (`AI_ALL`).
pub const AI_ALL: c_int = 0x0010;
/// Filter address families to configured local interfaces (`AI_ADDRCONFIG`).
pub const AI_ADDRCONFIG: c_int = 0x0020;
/// Prevent service name lookup (`AI_NUMERICSERV`).
pub const AI_NUMERICSERV: c_int = 0x0400;

/// Return numeric host string (`NI_NUMERICHOST`).
pub const NI_NUMERICHOST: c_int = 0x01;
/// Return numeric port string (`NI_NUMERICSERV`).
pub const NI_NUMERICSERV: c_int = 0x02;
/// Omit domain part for local hosts (`NI_NOFQDN`).
pub const NI_NOFQDN: c_int = 0x04;
/// Require hostname resolution (`NI_NAMEREQD`).
pub const NI_NAMEREQD: c_int = 0x08;
/// Look up datagram service (`NI_DGRAM`).
pub const NI_DGRAM: c_int = 0x10;
/// Return numeric IPv6 scope ID (`NI_NUMERICSCOPE`).
pub const NI_NUMERICSCOPE: c_int = 0x20;
/// Lowest unreserved privileged port boundary (`IPPORT_RESERVED`).
pub const IPPORT_RESERVED: u16 = 1024;

/// Maximum host buffer size for `getnameinfo` (`NI_MAXHOST`).
pub const NI_MAXHOST: usize = 1025;
/// Maximum service buffer size for `getnameinfo` (`NI_MAXSERV`).
pub const NI_MAXSERV: usize = 32;

/// Invalid `ai_flags` (`EAI_BADFLAGS`).
pub const EAI_BADFLAGS: c_int = -1;
/// Name or service not known (`EAI_NONAME`).
pub const EAI_NONAME: c_int = -2;
/// Temporary failure in name resolution (`EAI_AGAIN`).
pub const EAI_AGAIN: c_int = -3;
/// Non-recoverable failure in name resolution (`EAI_FAIL`).
pub const EAI_FAIL: c_int = -4;
/// No address associated with host (`EAI_NODATA`).
pub const EAI_NODATA: c_int = -5;
/// `ai_family` not supported (`EAI_FAMILY`).
pub const EAI_FAMILY: c_int = -6;
/// `ai_socktype` not supported (`EAI_SOCKTYPE`).
pub const EAI_SOCKTYPE: c_int = -7;
/// Service not supported for `ai_socktype` (`EAI_SERVICE`).
pub const EAI_SERVICE: c_int = -8;
/// Address family for hostname not supported (`EAI_ADDRFAMILY`).
pub const EAI_ADDRFAMILY: c_int = -9;
/// Memory allocation failure (`EAI_MEMORY`).
pub const EAI_MEMORY: c_int = -10;
/// System error in `errno` (`EAI_SYSTEM`).
pub const EAI_SYSTEM: c_int = -11;
/// Argument buffer overflow (`EAI_OVERFLOW`).
pub const EAI_OVERFLOW: c_int = -12;

/// Resolved address list node (`struct addrinfo`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct addrinfo {
    /// Input/output flags.
    pub ai_flags: c_int,
    /// Address family (`AF_INET`, `AF_INET6`).
    pub ai_family: c_int,
    /// Socket type (`SOCK_STREAM`, `SOCK_DGRAM`).
    pub ai_socktype: c_int,
    /// Protocol (`IPPROTO_TCP`, `IPPROTO_UDP`).
    pub ai_protocol: c_int,
    /// Length of `*ai_addr`.
    pub ai_addrlen: socklen_t,
    /// Socket address payload.
    pub ai_addr: *mut sockaddr,
    /// Optional canonical hostname.
    pub ai_canonname: *mut c_char,
    /// Next entry in linked list.
    pub ai_next: *mut addrinfo,
}

impl Default for addrinfo {
    fn default() -> Self {
        Self {
            ai_flags: 0,
            ai_family: 0,
            ai_socktype: 0,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_addr: core::ptr::null_mut(),
            ai_canonname: core::ptr::null_mut(),
            ai_next: core::ptr::null_mut(),
        }
    }
}

/// Interface name buffer length (`IF_NAMESIZE` / `IFNAMSIZ`).
pub const IF_NAMESIZE: usize = 16;

/// Network interface index/name pair (`struct if_nameindex`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct if_nameindex {
    /// Interface index (`1..`), or `0` for sentinel terminator.
    pub if_index: c_uint,
    /// Interface name C string, or null for sentinel terminator.
    pub if_name: *mut c_char,
}

/// Host entry (`struct hostent`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct hostent {
    /// Official name of host.
    pub h_name: *mut c_char,
    /// Null-terminated alias list.
    pub h_aliases: *mut *mut c_char,
    /// Host address type (`AF_INET`).
    pub h_addrtype: c_int,
    /// Length of address in bytes.
    pub h_length: c_int,
    /// Null-terminated list of network addresses.
    pub h_addr_list: *mut *mut c_char,
}

/// Network database entry (`struct netent`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct netent {
    /// Official name of network.
    pub n_name: *mut c_char,
    /// Null-terminated alias list.
    pub n_aliases: *mut *mut c_char,
    /// Network address type (`AF_INET`).
    pub n_addrtype: c_int,
    /// Network number in host byte order.
    pub n_net: u32,
}

/// Protocol database entry (`struct protoent`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct protoent {
    /// Official protocol name.
    pub p_name: *mut c_char,
    /// Null-terminated alias list.
    pub p_aliases: *mut *mut c_char,
    /// Protocol number.
    pub p_proto: c_int,
}

/// Service database entry (`struct servent`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct servent {
    /// Official service name.
    pub s_name: *mut c_char,
    /// Null-terminated alias list.
    pub s_aliases: *mut *mut c_char,
    /// Port number in network byte order.
    pub s_port: c_int,
    /// Protocol name (e.g. `"tcp"`, `"udp"`).
    pub s_proto: *mut c_char,
}

/// Maps an `EAI_*` error code to a static human-readable message.
#[must_use]
pub const fn gai_error_str(errcode: c_int) -> &'static [u8] {
    match errcode {
        0 => b"Success\0",
        EAI_BADFLAGS => b"Bad value for ai_flags\0",
        EAI_NONAME => b"Name or service not known\0",
        EAI_AGAIN => b"Temporary failure in name resolution\0",
        EAI_FAIL => b"Non-recoverable failure in name resolution\0",
        EAI_NODATA => b"No address associated with hostname\0",
        EAI_FAMILY => b"ai_family not supported\0",
        EAI_SOCKTYPE => b"ai_socktype not supported\0",
        EAI_SERVICE => b"Servname not supported for ai_socktype\0",
        EAI_ADDRFAMILY => b"Address family for hostname not supported\0",
        EAI_MEMORY => b"Memory allocation failure\0",
        EAI_SYSTEM => b"System error\0",
        EAI_OVERFLOW => b"Argument buffer overflow\0",
        _ => b"Unknown error\0",
    }
}

// ---------------------------------------------------------------------------
// Byte-order conversions
// ---------------------------------------------------------------------------

/// Converts 32-bit unsigned integer from host to network byte order.
#[inline]
#[must_use]
pub const fn htonl_u32(hostlong: u32) -> u32 {
    hostlong.to_be()
}

/// Converts 16-bit unsigned integer from host to network byte order.
#[inline]
#[must_use]
pub const fn htons_u16(hostshort: u16) -> u16 {
    hostshort.to_be()
}

/// Converts 32-bit unsigned integer from network to host byte order.
#[inline]
#[must_use]
pub const fn ntohl_u32(netlong: u32) -> u32 {
    u32::from_be(netlong)
}

/// Converts 16-bit unsigned integer from network to host byte order.
#[inline]
#[must_use]
pub const fn ntohs_u16(netshort: u16) -> u16 {
    u16::from_be(netshort)
}

/// Aligns ancillary data length `len` up to `size_of::<usize>()` (`CMSG_ALIGN`).
#[inline]
#[must_use]
pub const fn cmsg_align(len: usize) -> usize {
    let a = core::mem::size_of::<usize>();
    (len + a - 1) & !(a - 1)
}

/// Returns total aligned space for a control message header + `len` payload (`CMSG_SPACE`).
#[inline]
#[must_use]
pub const fn cmsg_space(len: usize) -> usize {
    cmsg_align(len) + cmsg_align(core::mem::size_of::<cmsghdr>())
}

/// Returns `cmsg_len` value for `len` payload bytes (`CMSG_LEN`).
#[inline]
#[must_use]
pub const fn cmsg_len(len: usize) -> usize {
    cmsg_align(core::mem::size_of::<cmsghdr>()) + len
}

// ---------------------------------------------------------------------------
// Safe IPv4 / IPv6 parsing and formatting
// ---------------------------------------------------------------------------

/// Parses a strict `inet_pton(AF_INET)` dotted-decimal IPv4 address.
#[must_use]
pub fn parse_ipv4(bytes: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut part_idx = 0usize;
    let mut cur = 0u32;
    let mut digits = 0usize;
    let mut has_leading_zero = false;

    for &b in bytes {
        if b == b'.' {
            if digits == 0 || part_idx >= 3 {
                return None;
            }
            out[part_idx] = u8::try_from(cur).ok()?;
            part_idx += 1;
            cur = 0;
            digits = 0;
            has_leading_zero = false;
        } else if b.is_ascii_digit() {
            if digits == 0 && b == b'0' {
                has_leading_zero = true;
            } else if has_leading_zero {
                // Strict `inet_pton` forbids leading zeros on IPv4 octets.
                return None;
            }
            cur = cur * 10 + u32::from(b - b'0');
            if cur > 255 {
                return None;
            }
            digits += 1;
        } else {
            return None;
        }
    }
    if digits == 0 || part_idx != 3 {
        return None;
    }
    out[3] = u8::try_from(cur).ok()?;
    Some(out)
}

fn parse_c_number(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    if let Some(rest) = bytes
        .strip_prefix(b"0x")
        .or_else(|| bytes.strip_prefix(b"0X"))
    {
        if rest.is_empty() {
            return None;
        }
        let mut v = 0u64;
        for &b in rest {
            let d = match b {
                b'0'..=b'9' => u64::from(b - b'0'),
                b'a'..=b'f' => u64::from(b - b'a' + 10),
                b'A'..=b'F' => u64::from(b - b'A' + 10),
                _ => return None,
            };
            v = v.checked_mul(16)?.checked_add(d)?;
            if v > u64::from(u32::MAX) {
                return None;
            }
        }
        return u32::try_from(v).ok();
    }
    if bytes.starts_with(b"0") && bytes.len() > 1 {
        let mut v = 0u64;
        for &b in &bytes[1..] {
            if !matches!(b, b'0'..=b'7') {
                return None;
            }
            v = v.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
            if v > u64::from(u32::MAX) {
                return None;
            }
        }
        return u32::try_from(v).ok();
    }
    let mut v = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        if v > u64::from(u32::MAX) {
            return None;
        }
    }
    u32::try_from(v).ok()
}

/// Parses permissive BSD/POSIX `inet_aton` / `inet_addr` formats (`a`, `a.b`, `a.b.c`, `a.b.c.d`).
#[must_use]
pub fn parse_ipv4_aton(bytes: &[u8]) -> Option<[u8; 4]> {
    if bytes.is_empty() {
        return None;
    }
    let mut parts = [0u32; 4];
    let mut count = 0usize;
    for seg in bytes.split(|&b| b == b'.') {
        if count >= 4 {
            return None;
        }
        parts[count] = parse_c_number(seg)?;
        count += 1;
    }
    let addr = match count {
        1 => parts[0],
        2 => {
            if parts[0] > 0xff || parts[1] > 0x00ff_ffff {
                return None;
            }
            (parts[0] << 24) | parts[1]
        }
        3 => {
            if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xffff {
                return None;
            }
            (parts[0] << 24) | (parts[1] << 16) | parts[2]
        }
        4 => {
            if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xff || parts[3] > 0xff {
                return None;
            }
            (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        }
        _ => return None,
    };
    Some(addr.to_be_bytes())
}

/// Formats `octets` as dotted-decimal ASCII into `out`, returning bytes written (excluding NUL).
#[must_use]
pub fn format_ipv4(octets: [u8; 4], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    for (idx, &oct) in octets.iter().enumerate() {
        if idx > 0 {
            if pos >= out.len() {
                return None;
            }
            out[pos] = b'.';
            pos += 1;
        }
        let mut digits = [0u8; 3];
        let mut dc = 0usize;
        let mut v = oct;
        loop {
            digits[dc] = b'0' + (v % 10);
            dc += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        if pos + dc > out.len() {
            return None;
        }
        while dc > 0 {
            dc -= 1;
            out[pos] = digits[dc];
            pos += 1;
        }
    }
    if pos >= out.len() {
        return None;
    }
    out[pos] = 0;
    Some(pos)
}

fn parse_hex_group(seg: &[u8]) -> Option<u16> {
    if seg.is_empty() || seg.len() > 4 {
        return None;
    }
    let mut v = 0u16;
    for &b in seg {
        let d = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        v = (v << 4) | d;
    }
    Some(v)
}

fn parse_ipv6_half(slice: &[u8], out: &mut [u16; 8], max_groups: usize) -> Option<usize> {
    if slice.is_empty() {
        return Some(0);
    }
    let mut count = 0usize;
    let segments: &[u8] = slice;
    let mut start = 0usize;
    let bytes = segments;

    while start <= bytes.len() {
        let next_colon = bytes[start..].iter().position(|&b| b == b':');
        let seg = match next_colon {
            Some(rel) => &bytes[start..start + rel],
            None => &bytes[start..],
        };
        if seg.is_empty() {
            return None;
        }
        if next_colon.is_none() && seg.contains(&b'.') {
            let v4 = parse_ipv4(seg)?;
            if count + 2 > max_groups {
                return None;
            }
            out[count] = u16::from_be_bytes([v4[0], v4[1]]);
            out[count + 1] = u16::from_be_bytes([v4[2], v4[3]]);
            return Some(count + 2);
        }
        if count >= max_groups {
            return None;
        }
        out[count] = parse_hex_group(seg)?;
        count += 1;
        match next_colon {
            Some(rel) => start += rel + 1,
            None => break,
        }
    }
    Some(count)
}

/// Parses an RFC 4291 IPv6 address (supporting `::` and trailing embedded IPv4).
#[must_use]
pub fn parse_ipv6(bytes: &[u8]) -> Option<[u8; 16]> {
    if bytes.len() < 2 {
        return None;
    }
    // Split at first `"::"` if any.
    let mut dc_pos = None;
    for i in 0..bytes.len() - 1 {
        if bytes[i] == b':' && bytes[i + 1] == b':' {
            dc_pos = Some(i);
            break;
        }
    }

    let mut groups = [0u16; 8];
    if let Some(pos) = dc_pos {
        let left = &bytes[..pos];
        let right = &bytes[pos + 2..];
        // Reject a second `::` anywhere in `right`.
        if right.windows(2).any(|w| w == b"::") || right.starts_with(b":") || left.ends_with(b":") {
            return None;
        }
        let mut left_g = [0u16; 8];
        let mut right_g = [0u16; 8];
        let lcnt = parse_ipv6_half(left, &mut left_g, 7)?;
        let rcnt = parse_ipv6_half(right, &mut right_g, 7 - lcnt)?;
        if lcnt + rcnt >= 8 {
            return None;
        }
        groups[..lcnt].copy_from_slice(&left_g[..lcnt]);
        let rstart = 8 - rcnt;
        groups[rstart..].copy_from_slice(&right_g[..rcnt]);
    } else {
        let cnt = parse_ipv6_half(bytes, &mut groups, 8)?;
        if cnt != 8 {
            return None;
        }
    }

    let mut out = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        let be = g.to_be_bytes();
        out[i * 2] = be[0];
        out[i * 2 + 1] = be[1];
    }
    Some(out)
}

/// Splits optional `%scope` suffix from an IPv6 string literal.
#[must_use]
pub fn split_ipv6_scope(bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    if let Some(pos) = bytes.iter().position(|&b| b == b'%') {
        (&bytes[..pos], Some(&bytes[pos + 1..]))
    } else {
        (bytes, None)
    }
}

/// Parses a numeric `%scope` token into a scope id, or `None` if non-numeric.
#[must_use]
pub fn parse_scope_numeric(scope: &[u8]) -> Option<u32> {
    if scope.is_empty() || !scope.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val: u32 = 0;
    for &b in scope {
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Formats `bytes` in RFC 5952 canonical compressed lowercase IPv6 notation
/// (including `::ffff:a.b.c.d` IPv4-mapped notation per POSIX `inet_ntop`).
#[must_use]
pub fn format_ipv6(bytes: &[u8; 16], out: &mut [u8]) -> Option<usize> {
    // Check IPv4-mapped IPv6 address `::ffff:a.b.c.d` or deprecated IPv4-compatible `::a.b.c.d` (> ::1).
    let is_v4_mapped = bytes[..10] == [0u8; 10] && bytes[10] == 0xff && bytes[11] == 0xff;
    let is_v4_compat = bytes[..12] == [0u8; 12]
        && (bytes[12] != 0 || bytes[13] != 0 || bytes[14] != 0 || bytes[15] > 1);
    if is_v4_mapped || is_v4_compat {
        let prefix: &[u8] = if is_v4_mapped { b"::ffff:" } else { b"::" };
        if out.len() <= prefix.len() {
            return None;
        }
        out[..prefix.len()].copy_from_slice(prefix);
        let v4_len = format_ipv4(
            [bytes[12], bytes[13], bytes[14], bytes[15]],
            &mut out[prefix.len()..],
        )?;
        return Some(prefix.len() + v4_len);
    }

    let mut groups = [0u16; 8];
    for i in 0..8 {
        groups[i] = u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    }

    // Find longest run of >= 2 consecutive zero groups.
    let mut best_start = usize::MAX;
    let mut best_len = 0usize;
    let mut i = 0usize;
    while i < 8 {
        if groups[i] == 0 {
            let start = i;
            while i < 8 && groups[i] == 0 {
                i += 1;
            }
            let len = i - start;
            if len >= 2 && len > best_len {
                best_start = start;
                best_len = len;
            }
        } else {
            i += 1;
        }
    }

    let mut pos = 0usize;
    let mut idx = 0usize;
    while idx < 8 {
        if idx == best_start {
            if pos + 2 > out.len() {
                return None;
            }
            out[pos] = b':';
            out[pos + 1] = b':';
            pos += 2;
            idx += best_len;
            continue;
        }
        if idx > 0 && !(best_start != usize::MAX && idx == best_start + best_len) {
            if pos >= out.len() {
                return None;
            }
            out[pos] = b':';
            pos += 1;
        }
        let g = groups[idx];
        let mut nibs = [0u8; 4];
        let mut nc = 0usize;
        let mut v = g;
        loop {
            let d = (v & 0xf) as u8;
            nibs[nc] = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
            nc += 1;
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        if pos + nc > out.len() {
            return None;
        }
        while nc > 0 {
            nc -= 1;
            out[pos] = nibs[nc];
            pos += 1;
        }
        idx += 1;
    }
    if pos >= out.len() {
        return None;
    }
    out[pos] = 0;
    Some(pos)
}

// ---------------------------------------------------------------------------
// Safe resolution helpers (/etc/hosts, /etc/resolv.conf, /etc/services, DNS)
// ---------------------------------------------------------------------------

/// Resolved IP address (either IPv4 or IPv6 + optional scope).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResolvedAddr {
    /// No address.
    #[default]
    None,
    /// IPv4 address.
    V4([u8; 4]),
    /// IPv6 address + scope ID.
    V6([u8; 16], u32),
}

/// DNS wire decode outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsStatus {
    /// One or more records decoded cleanly (`count` written to output).
    Ok(usize),
    /// Domain does not exist (`NXDOMAIN`).
    NxDomain,
    /// Transient server failure (`SERVFAIL`).
    TryAgain,
    /// Response was truncated (`TC`); caller should retry over TCP.
    Truncated,
    /// Malformed or non-recoverable response.
    Fail,
}

fn eq_ascii_icase(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| x.eq_ignore_ascii_case(&y))
}

fn trim_comment_and_ws(line: &[u8]) -> &[u8] {
    let without_comment = match line.iter().position(|&b| b == b'#') {
        Some(pos) => &line[..pos],
        None => line,
    };
    let start = without_comment
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(without_comment.len());
    let end = without_comment
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .map_or(start, |p| p + 1);
    &without_comment[start..end]
}

fn split_ws_tokens<'a>(line: &'a [u8], out: &mut [&'a [u8]]) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < line.len() && count < out.len() {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        let start = i;
        while i < line.len() && !line[i].is_ascii_whitespace() {
            i += 1;
        }
        out[count] = &line[start..i];
        count += 1;
    }
    count
}

/// First whitespace-delimited token and the remainder of `line`.
fn split_first_ws_token(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut i = 0usize;
    while i < line.len() && line[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= line.len() {
        return None;
    }
    let start = i;
    while i < line.len() && !line[i].is_ascii_whitespace() {
        i += 1;
    }
    Some((&line[start..i], &line[i..]))
}

/// True when any whitespace token in `aliases` matches `name` (ASCII case-insensitive).
fn hosts_aliases_match(aliases: &[u8], name: &[u8]) -> bool {
    let mut i = 0usize;
    while i < aliases.len() {
        while i < aliases.len() && aliases[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= aliases.len() {
            break;
        }
        let start = i;
        while i < aliases.len() && !aliases[i].is_ascii_whitespace() {
            i += 1;
        }
        if eq_ascii_icase(&aliases[start..i], name) {
            return true;
        }
    }
    false
}

/// Looks up the canonical hostname for `name` in an `/etc/hosts` buffer.
///
/// Returns the first hostname token on a matching line (POSIX AI_CANONNAME).
pub fn lookup_hosts_canon(hosts_data: &[u8], name: &[u8], out: &mut [u8]) -> Option<usize> {
    for raw_line in hosts_data.split(|&b| b == b'\n') {
        let line = trim_comment_and_ws(raw_line);
        if line.is_empty() {
            continue;
        }
        let Some((_addr, rest)) = split_first_ws_token(line) else {
            continue;
        };
        if !hosts_aliases_match(rest, name) {
            continue;
        }
        // Canonical name is the first hostname token on the line.
        let Some((canon, _)) = split_first_ws_token(rest) else {
            continue;
        };
        if canon.is_empty() || canon.len() >= out.len() {
            return None;
        }
        out[..canon.len()].copy_from_slice(canon);
        return Some(canon.len());
    }
    None
}

/// Searches an `/etc/hosts`-formatted buffer for `name` matching `family`.
///
/// `resolve_scope` maps a `%scope` token (interface name or digits) to a scope
/// id; return `None` when the scope cannot be resolved (entry is skipped).
pub fn lookup_hosts(
    hosts_data: &[u8],
    name: &[u8],
    family: c_int,
    out: &mut [ResolvedAddr],
) -> usize {
    lookup_hosts_ex(hosts_data, name, family, out, parse_scope_numeric)
}

/// Like [`lookup_hosts`], with a caller-supplied scope resolver (for `%iface`).
pub fn lookup_hosts_ex(
    hosts_data: &[u8],
    name: &[u8],
    family: c_int,
    out: &mut [ResolvedAddr],
    mut resolve_scope: impl FnMut(&[u8]) -> Option<u32>,
) -> usize {
    let mut found = 0usize;
    for raw_line in hosts_data.split(|&b| b == b'\n') {
        let line = trim_comment_and_ws(raw_line);
        if line.is_empty() {
            continue;
        }
        // Stream tokens so long alias lists are not truncated by a fixed array.
        let Some((addr, rest)) = split_first_ws_token(line) else {
            continue;
        };
        if !hosts_aliases_match(rest, name) {
            continue;
        }
        if (family == AF_UNSPEC || family == AF_INET)
            && let Some(v4) = parse_ipv4(addr)
        {
            if found < out.len() {
                out[found] = ResolvedAddr::V4(v4);
                found += 1;
            }
            continue;
        }
        if family == AF_UNSPEC || family == AF_INET6 {
            let (ip_part, scope_part) = split_ipv6_scope(addr);
            if let Some(v6) = parse_ipv6(ip_part)
                && found < out.len()
            {
                let scope = match scope_part {
                    None => 0,
                    Some(s) => match resolve_scope(s) {
                        Some(id) => id,
                        None => continue,
                    },
                };
                out[found] = ResolvedAddr::V6(v6, scope);
                found += 1;
            }
        }
    }
    found
}

/// Reverse-resolves `target` against an `/etc/hosts` buffer, returning canonical hostname length.
pub fn reverse_hosts(hosts_data: &[u8], target: ResolvedAddr, out: &mut [u8]) -> Option<usize> {
    for raw_line in hosts_data.split(|&b| b == b'\n') {
        let line = trim_comment_and_ws(raw_line);
        if line.is_empty() {
            continue;
        }
        let mut tokens = [b"".as_slice(); 4];
        let n = split_ws_tokens(line, &mut tokens);
        if n < 2 {
            continue;
        }
        let matches = match target {
            ResolvedAddr::V4(v4) => parse_ipv4(tokens[0]) == Some(v4),
            ResolvedAddr::V6(v6, _) => parse_ipv6(split_ipv6_scope(tokens[0]).0) == Some(v6),
            ResolvedAddr::None => false,
        };
        if matches {
            let host = tokens[1];
            if host.len() >= out.len() {
                return None;
            }
            out[..host.len()].copy_from_slice(host);
            out[host.len()] = 0;
            return Some(host.len());
        }
    }
    None
}

/// Parses `nameserver` entries from `/etc/resolv.conf` into address slots.
pub fn parse_resolv_conf(data: &[u8], out: &mut [ResolvedAddr]) -> usize {
    parse_resolv_conf_ex(data, out, parse_scope_numeric)
}

/// Like [`parse_resolv_conf`], with a caller-supplied scope resolver.
///
/// `resolve_scope` returns `None` for an unresolvable `%scope` (that nameserver
/// line is skipped).
pub fn parse_resolv_conf_ex(
    data: &[u8],
    out: &mut [ResolvedAddr],
    mut resolve_scope: impl FnMut(&[u8]) -> Option<u32>,
) -> usize {
    let mut count = 0usize;
    for raw_line in data.split(|&b| b == b'\n') {
        if count >= out.len() {
            break;
        }
        let line = trim_comment_and_ws(raw_line);
        if line.is_empty() {
            continue;
        }
        let mut tokens = [b"".as_slice(); 4];
        let n = split_ws_tokens(line, &mut tokens);
        if n >= 2 && tokens[0] == b"nameserver" {
            if let Some(v4) = parse_ipv4(tokens[1]) {
                out[count] = ResolvedAddr::V4(v4);
                count += 1;
            } else {
                let (ip_part, scope_part) = split_ipv6_scope(tokens[1]);
                if let Some(v6) = parse_ipv6(ip_part) {
                    let scope = match scope_part {
                        None => 0,
                        Some(s) => match resolve_scope(s) {
                            Some(id) => id,
                            None => continue,
                        },
                    };
                    out[count] = ResolvedAddr::V6(v6, scope);
                    count += 1;
                }
            }
        }
    }
    count
}

/// Parses a port number (`"1"`..`"65535"` or `"0"`).
#[must_use]
pub fn parse_port(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
        if val > u32::from(u16::MAX) {
            return None;
        }
    }
    u16::try_from(val).ok()
}

/// Looks up a service name in `/etc/services`, returning `(port_host_order, socktype, protocol)`.
#[must_use]
pub fn lookup_services(
    services_data: &[u8],
    service: &[u8],
    req_socktype: c_int,
    req_protocol: c_int,
) -> Option<(u16, c_int, c_int)> {
    for raw_line in services_data.split(|&b| b == b'\n') {
        let line = trim_comment_and_ws(raw_line);
        if line.is_empty() {
            continue;
        }
        let mut tokens = [b"".as_slice(); 8];
        let n = split_ws_tokens(line, &mut tokens);
        if n < 2 {
            continue;
        }
        let Some(slash) = tokens[1].iter().position(|&b| b == b'/') else {
            continue;
        };
        let port = match parse_port(&tokens[1][..slash]) {
            Some(p) => p,
            None => continue,
        };
        let proto_str = &tokens[1][slash + 1..];
        let (socktype, proto) = if eq_ascii_icase(proto_str, b"tcp") {
            (SOCK_STREAM, IPPROTO_TCP)
        } else if eq_ascii_icase(proto_str, b"udp") {
            (SOCK_DGRAM, IPPROTO_UDP)
        } else {
            continue;
        };
        if req_socktype != 0 && req_socktype != socktype {
            continue;
        }
        if req_protocol != 0 && req_protocol != proto {
            continue;
        }
        if eq_ascii_icase(tokens[0], service)
            || tokens[2..n].iter().any(|&a| eq_ascii_icase(a, service))
        {
            return Some((port, socktype, proto));
        }
    }
    None
}

/// Reverse-resolves port + transport against `/etc/services`.
pub fn reverse_services(
    services_data: &[u8],
    port: u16,
    is_udp: bool,
    out: &mut [u8],
) -> Option<usize> {
    let want_proto = if is_udp { b"udp".as_slice() } else { b"tcp" };
    for raw_line in services_data.split(|&b| b == b'\n') {
        let line = trim_comment_and_ws(raw_line);
        if line.is_empty() {
            continue;
        }
        let mut tokens = [b"".as_slice(); 3];
        let n = split_ws_tokens(line, &mut tokens);
        if n < 2 {
            continue;
        }
        let Some(slash) = tokens[1].iter().position(|&b| b == b'/') else {
            continue;
        };
        if parse_port(&tokens[1][..slash]) == Some(port)
            && eq_ascii_icase(&tokens[1][slash + 1..], want_proto)
        {
            let name = tokens[0];
            if name.len() >= out.len() {
                return None;
            }
            out[..name.len()].copy_from_slice(name);
            out[name.len()] = 0;
            return Some(name.len());
        }
    }
    None
}

/// DNS `A` record type.
pub const DNS_TYPE_A: u16 = 1;
/// DNS `CNAME` record type.
pub const DNS_TYPE_CNAME: u16 = 5;
/// DNS `AAAA` record type.
pub const DNS_TYPE_AAAA: u16 = 28;
/// DNS `IN` class.
pub const DNS_CLASS_IN: u16 = 1;

/// Encodes an RFC 1035 standard recursive query packet into `buf`.
#[must_use]
pub fn encode_dns_query(txid: u16, qname: &[u8], qtype: u16, buf: &mut [u8; 512]) -> Option<usize> {
    let name = qname.strip_suffix(b".").unwrap_or(qname);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    // Header: 12 bytes
    buf[0..2].copy_from_slice(&txid.to_be_bytes());
    buf[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf[6..12].fill(0);

    let mut pos = 12usize;
    for label in name.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 || pos + 1 + label.len() >= 507 {
            return None;
        }
        buf[pos] = label.len() as u8;
        pos += 1;
        buf[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
    }
    if pos + 5 > buf.len() {
        return None;
    }
    buf[pos] = 0;
    pos += 1;
    buf[pos..pos + 2].copy_from_slice(&qtype.to_be_bytes());
    buf[pos + 2..pos + 4].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(pos + 4)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    let mut end_offset = None;
    loop {
        // Cap compression chases tightly to bound work on hostile packets.
        if offset >= pkt.len() || jumps > 8 {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            let final_off = end_offset.unwrap_or(offset + 1);
            return Some(final_off);
        }
        if (len & 0xc0) == 0xc0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            let ptr = ((usize::from(len & 0x3f)) << 8) | usize::from(pkt[offset + 1]);
            if ptr >= pkt.len() {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(offset + 2);
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let step = 1usize + usize::from(len);
        if offset + step > pkt.len() {
            return None;
        }
        offset += step;
    }
}

/// Expands a DNS name at `offset` into dotted ASCII in `out` (no trailing NUL).
///
/// Returns `(bytes_written, next_offset_after_name_field)` or `None` on error.
pub fn decode_dns_name(pkt: &[u8], offset: usize, out: &mut [u8]) -> Option<(usize, usize)> {
    let mut pos = offset;
    let mut jumps = 0usize;
    let mut written = 0usize;
    let mut advanced = false;
    let mut next_field = offset;
    loop {
        if pos >= pkt.len() || jumps > 8 {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            if !advanced {
                next_field = pos + 1;
            }
            return Some((written, next_field));
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if !advanced {
                next_field = pos + 2;
                advanced = true;
            }
            let ptr = ((usize::from(len & 0x3f)) << 8) | usize::from(pkt[pos + 1]);
            if ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let lab = usize::from(len);
        if pos + 1 + lab > pkt.len() {
            return None;
        }
        if written > 0 {
            if written >= out.len() {
                return None;
            }
            out[written] = b'.';
            written += 1;
        }
        if written + lab > out.len() {
            return None;
        }
        out[written..written + lab].copy_from_slice(&pkt[pos + 1..pos + 1 + lab]);
        written += lab;
        pos += 1 + lab;
    }
}

/// Case-insensitive QNAME compare; trailing dots are ignored.
fn dns_qname_eq(decoded: &[u8], expected: &[u8]) -> bool {
    let a = decoded.strip_suffix(b".").unwrap_or(decoded);
    let b = expected.strip_suffix(b".").unwrap_or(expected);
    a.len() == b.len() && a.eq_ignore_ascii_case(b)
}

/// Decodes a bounded RFC 1035 DNS response packet for `expected_txid` and `expected_qtype`.
///
/// When `canon_out` is non-empty, the final `CNAME` target in the answer section (if any)
/// is written as a dotted name without a trailing NUL; `*canon_len` receives its length.
pub fn decode_dns_response(
    pkt: &[u8],
    expected_txid: u16,
    expected_qtype: u16,
    out: &mut [ResolvedAddr],
) -> DnsStatus {
    let mut canon_len = 0usize;
    decode_dns_response_ex(
        pkt,
        expected_txid,
        expected_qtype,
        None,
        out,
        &mut [],
        &mut canon_len,
    )
}

/// Like [`decode_dns_response`], optionally capturing the CNAME chain's final target.
///
/// When `expected_qname` is `Some`, the first question's name/type/class must match
/// (case-insensitive name) or the packet is rejected as a Kaminsky/cache-poison miss.
pub fn decode_dns_response_ex(
    pkt: &[u8],
    expected_txid: u16,
    expected_qtype: u16,
    expected_qname: Option<&[u8]>,
    out: &mut [ResolvedAddr],
    canon_out: &mut [u8],
    canon_len: &mut usize,
) -> DnsStatus {
    *canon_len = 0;
    if pkt.len() < 12 {
        return DnsStatus::Fail;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return DnsStatus::Fail;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return DnsStatus::Fail;
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    // Bound work from hostile ancount fields.
    let ancount = ancount.min(64);

    // Validate the echoed question BEFORE trusting RCODE / TC. A spoofed
    // NXDOMAIN/SERVFAIL with a matching TXID but wrong/missing QNAME must not
    // become a definitive `EAI_NONAME` / failure.
    if expected_qname.is_some() && qdcount == 0 {
        return DnsStatus::Fail;
    }

    let mut pos = 12usize;
    let mut first_q = true;
    for _ in 0..qdcount {
        if first_q && let Some(expected) = expected_qname {
            let mut namebuf = [0u8; 256];
            let Some((nlen, next)) = decode_dns_name(pkt, pos, &mut namebuf) else {
                return DnsStatus::Fail;
            };
            if next + 4 > pkt.len() {
                return DnsStatus::Fail;
            }
            let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
            if !dns_qname_eq(&namebuf[..nlen], expected)
                || qtype != expected_qtype
                || qclass != DNS_CLASS_IN
            {
                return DnsStatus::Fail;
            }
            pos = next + 4;
            first_q = false;
            continue;
        }
        let Some(next) = skip_dns_name(pkt, pos) else {
            return DnsStatus::Fail;
        };
        if next + 4 > pkt.len() {
            return DnsStatus::Fail;
        }
        pos = next + 4;
        first_q = false;
    }

    if (flags & 0x0200) != 0 {
        return DnsStatus::Truncated;
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        return DnsStatus::NxDomain;
    }
    if rcode == 2 {
        return DnsStatus::TryAgain;
    }
    if rcode != 0 {
        return DnsStatus::Fail;
    }

    // Owner of each answer RR must match the question (or the current CNAME
    // target). Skipping this lets a matching TXID/question carry an address
    // for a different name.
    let mut active_owner = [0u8; 256];
    let mut active_len = 0usize;
    if let Some(q) = expected_qname {
        let n = q.len().min(active_owner.len());
        active_owner[..n].copy_from_slice(&q[..n]);
        active_len = n;
    }
    let mut found = 0usize;
    for _ in 0..ancount {
        let mut owner = [0u8; 256];
        let Some((owner_len, next)) = decode_dns_name(pkt, pos, &mut owner) else {
            return DnsStatus::Fail;
        };
        if next + 10 > pkt.len() {
            return DnsStatus::Fail;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            return DnsStatus::Fail;
        };
        if rdata_end > pkt.len() {
            return DnsStatus::Fail;
        }
        if rclass == DNS_CLASS_IN {
            let owner_ok =
                active_len == 0 || dns_qname_eq(&owner[..owner_len], &active_owner[..active_len]);
            if rtype == DNS_TYPE_CNAME && !canon_out.is_empty() {
                if owner_ok {
                    // Follow in-packet CNAME chain: last target becomes the
                    // active owner for subsequent A/AAAA records.
                    if let Some((n, _)) = decode_dns_name(pkt, rdata_start, canon_out) {
                        // A root/empty CNAME target would clear `active_len` and
                        // disable owner matching for subsequent A/AAAA RRs.
                        if n == 0 {
                            return DnsStatus::Fail;
                        }
                        *canon_len = n;
                        let copy = n.min(active_owner.len());
                        active_owner[..copy].copy_from_slice(&canon_out[..copy]);
                        active_len = copy;
                    } else {
                        return DnsStatus::Fail;
                    }
                }
            } else if rtype == expected_qtype && owner_ok {
                if rtype == DNS_TYPE_A && rdlen == 4 && found < out.len() {
                    out[found] = ResolvedAddr::V4([
                        pkt[rdata_start],
                        pkt[rdata_start + 1],
                        pkt[rdata_start + 2],
                        pkt[rdata_start + 3],
                    ]);
                    found += 1;
                } else if rtype == DNS_TYPE_AAAA && rdlen == 16 && found < out.len() {
                    let mut v6 = [0u8; 16];
                    v6.copy_from_slice(&pkt[rdata_start..rdata_end]);
                    out[found] = ResolvedAddr::V6(v6, 0);
                    found += 1;
                }
            }
        }
        pos = rdata_end;
    }
    DnsStatus::Ok(found)
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<sockaddr>() == 16);
    assert!(size_of::<sockaddr_storage>() == 128);
    assert!(size_of::<sockaddr_un>() == 110);
    assert!(offset_of!(sockaddr_un, sun_path) == 2);
    assert!(size_of::<sockaddr_in>() == 16);
    assert!(size_of::<sockaddr_in6>() == 28);
    assert!(size_of::<in_addr>() == 4);
    assert!(size_of::<in6_addr>() == 16);
    assert!(size_of::<msghdr>() == 56);
    assert!(offset_of!(msghdr, msg_iov) == 16);
    assert!(offset_of!(msghdr, msg_control) == 32);
    assert!(size_of::<cmsghdr>() == 16);
    assert!(offset_of!(cmsghdr, cmsg_type) == 12);
    assert!(size_of::<linger>() == 8);
    assert!(size_of::<ucred>() == 12);
    assert!(size_of::<addrinfo>() == 48);
    assert!(offset_of!(addrinfo, ai_addr) == 24);
    assert!(offset_of!(addrinfo, ai_canonname) == 32);
    assert!(offset_of!(addrinfo, ai_next) == 40);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_ipv6_codecs_round_trip() {
        assert_eq!(parse_ipv4(b"127.0.0.1"), Some([127, 0, 0, 1]));
        assert_eq!(parse_ipv4(b"127.01.0.1"), None);
        assert_eq!(parse_ipv4_aton(b"0x7f000001"), Some([127, 0, 0, 1]));

        let mut buf = [0u8; 64];
        let n = format_ipv4([192, 168, 1, 42], &mut buf).expect("v4 format");
        assert_eq!(&buf[..n], b"192.168.1.42");

        let v6 = parse_ipv6(b"2001:db8::1").expect("v6 parse");
        assert_eq!(v6[0], 0x20);
        assert_eq!(v6[15], 1);
        let n6 = format_ipv6(&v6, &mut buf).expect("v6 format");
        assert_eq!(&buf[..n6], b"2001:db8::1");
        assert_eq!(
            parse_ipv6(b"::ffff:192.0.2.128").expect("mapped")[12..],
            [192, 0, 2, 128]
        );
    }

    #[test]
    fn hosts_services_and_dns_wire_codec_work() {
        let hosts = b"127.0.0.1 localhost localhost.localdomain\n::1 localhost ip6-localhost\n";
        let mut addrs = [ResolvedAddr::None; 4];
        let cnt = lookup_hosts(hosts, b"localhost", AF_UNSPEC, &mut addrs);
        assert_eq!(cnt, 2);
        assert_eq!(addrs[0], ResolvedAddr::V4([127, 0, 0, 1]));
        assert_eq!(
            addrs[1],
            ResolvedAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 0)
        );

        let svcs = b"http 80/tcp www\ndomain 53/udp\n";
        assert_eq!(
            lookup_services(svcs, b"www", 0, 0),
            Some((80, SOCK_STREAM, IPPROTO_TCP))
        );

        let mut q = [0u8; 512];
        let qlen = encode_dns_query(0x1234, b"example.com", DNS_TYPE_A, &mut q).expect("query");
        // Build a synthetic answer pointing back to offset 12 (compression pointer) with 93.184.216.34.
        q[2] = 0x81;
        q[3] = 0x80; // QR=1, NOERROR
        q[7] = 1; // ANCOUNT=1
        let ans_off = qlen;
        q[ans_off..ans_off + 2].copy_from_slice(&0xc00cu16.to_be_bytes());
        q[ans_off + 2..ans_off + 4].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
        q[ans_off + 4..ans_off + 6].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
        q[ans_off + 6..ans_off + 10].copy_from_slice(&60u32.to_be_bytes());
        q[ans_off + 10..ans_off + 12].copy_from_slice(&4u16.to_be_bytes());
        q[ans_off + 12..ans_off + 16].copy_from_slice(&[93, 184, 216, 34]);
        let mut out = [ResolvedAddr::None; 2];
        assert_eq!(
            decode_dns_response(&q[..ans_off + 16], 0x1234, DNS_TYPE_A, &mut out),
            DnsStatus::Ok(1)
        );
        assert_eq!(out[0], ResolvedAddr::V4([93, 184, 216, 34]));

        // Compression pointer loop must fail safely rather than infinite-looping.
        q[ans_off..ans_off + 2].copy_from_slice(&(0xc000u16 | ans_off as u16).to_be_bytes());
        assert_eq!(
            decode_dns_response(&q[..ans_off + 16], 0x1234, DNS_TYPE_A, &mut out),
            DnsStatus::Fail
        );

        // CNAME then A: canon should be the CNAME target.
        let mut q2 = [0u8; 512];
        let q2len = encode_dns_query(0x2222, b"www.example.com", DNS_TYPE_A, &mut q2).expect("q2");
        q2[2] = 0x81;
        q2[3] = 0x80;
        q2[7] = 2; // ANCOUNT=2
        let mut off = q2len;
        // CNAME RR name -> compression to QNAME at 12
        q2[off..off + 2].copy_from_slice(&0xc00cu16.to_be_bytes());
        q2[off + 2..off + 4].copy_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        q2[off + 4..off + 6].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
        q2[off + 6..off + 10].copy_from_slice(&60u32.to_be_bytes());
        // rdata: "cdn.example.com"
        let cname = b"\x03cdn\x07example\x03com\x00";
        q2[off + 10..off + 12].copy_from_slice(&(cname.len() as u16).to_be_bytes());
        q2[off + 12..off + 12 + cname.len()].copy_from_slice(cname);
        off += 12 + cname.len();
        // A RR for cdn.example.com (pointer into rdata name at q2len+12)
        let cname_name_off = q2len + 12;
        q2[off..off + 2].copy_from_slice(&((0xc000u16 | cname_name_off as u16).to_be_bytes()));
        q2[off + 2..off + 4].copy_from_slice(&DNS_TYPE_A.to_be_bytes());
        q2[off + 4..off + 6].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
        q2[off + 6..off + 10].copy_from_slice(&60u32.to_be_bytes());
        q2[off + 10..off + 12].copy_from_slice(&4u16.to_be_bytes());
        q2[off + 12..off + 16].copy_from_slice(&[1, 2, 3, 4]);
        let mut out2 = [ResolvedAddr::None; 2];
        let mut canon = [0u8; 64];
        let mut clen = 0usize;
        assert_eq!(
            decode_dns_response_ex(
                &q2[..off + 16],
                0x2222,
                DNS_TYPE_A,
                Some(b"www.example.com"),
                &mut out2,
                &mut canon,
                &mut clen
            ),
            DnsStatus::Ok(1)
        );
        assert_eq!(out2[0], ResolvedAddr::V4([1, 2, 3, 4]));
        assert_eq!(&canon[..clen], b"cdn.example.com");
        // QNAME mismatch must fail closed.
        assert_eq!(
            decode_dns_response_ex(
                &q2[..off + 16],
                0x2222,
                DNS_TYPE_A,
                Some(b"evil.example.com"),
                &mut out2,
                &mut canon,
                &mut clen
            ),
            DnsStatus::Fail
        );
        assert_eq!(
            lookup_hosts_canon(
                b"10.0.0.1 foo.example bar.example\n",
                b"bar.example",
                &mut canon
            ),
            Some(11)
        );
        assert_eq!(&canon[..11], b"foo.example");
    }
}
