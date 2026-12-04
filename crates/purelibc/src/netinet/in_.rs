//! Internet protocol family (`<netinet/in.h>`).

pub use purelibc_core::net::{
    IN6ADDR_ANY_INIT, IN6ADDR_LOOPBACK_INIT, INADDR_ANY, INADDR_BROADCAST, INADDR_LOOPBACK,
    INADDR_NONE, INET_ADDRSTRLEN, INET6_ADDRSTRLEN, IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP,
    IP_MULTICAST_TTL, IP_TTL, IPPROTO_ICMP, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_RAW, IPPROTO_TCP,
    IPPROTO_UDP, IPV6_ADD_MEMBERSHIP, IPV6_DROP_MEMBERSHIP, IPV6_V6ONLY, in_addr, in_addr_t,
    in_port_t, in6_addr, ip_mreq, ipv6_mreq, sockaddr_in, sockaddr_in6,
};

/// IPv6 wildcard address constant (`in6addr_any`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static in6addr_any: in6_addr = IN6ADDR_ANY_INIT;

/// IPv6 loopback address constant (`in6addr_loopback`).
#[allow(non_upper_case_globals)]
#[cfg_attr(feature = "export-symbols", unsafe(no_mangle))]
pub static in6addr_loopback: in6_addr = IN6ADDR_LOOPBACK_INIT;
