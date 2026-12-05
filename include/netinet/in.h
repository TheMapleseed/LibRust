/* Purelibc declarative C ABI header: <netinet/in.h> */
#ifndef _NETINET_IN_H
#define _NETINET_IN_H

#include <stdint.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint16_t in_port_t;
typedef uint32_t in_addr_t;

#define IPPROTO_IP 0
#define IPPROTO_ICMP 1
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_IPV6 41
#define IPPROTO_RAW 255

#define IP_TTL 2
#define IP_MULTICAST_TTL 33
#define IP_ADD_MEMBERSHIP 35
#define IP_DROP_MEMBERSHIP 36

#define IPV6_UNICAST_HOPS 16
#define IPV6_MULTICAST_IF 17
#define IPV6_MULTICAST_HOPS 18
#define IPV6_MULTICAST_LOOP 19
#define IPV6_ADD_MEMBERSHIP 20
#define IPV6_DROP_MEMBERSHIP 21
#define IPV6_JOIN_GROUP IPV6_ADD_MEMBERSHIP
#define IPV6_LEAVE_GROUP IPV6_DROP_MEMBERSHIP
#define IPV6_V6ONLY 26

#define INADDR_ANY ((in_addr_t)0x00000000U)
#define INADDR_LOOPBACK ((in_addr_t)0x7f000001U)
#define INADDR_BROADCAST ((in_addr_t)0xffffffffU)
#define INADDR_NONE ((in_addr_t)0xffffffffU)

#define INET_ADDRSTRLEN 16
#define INET6_ADDRSTRLEN 46

struct in_addr {
    in_addr_t s_addr;
};

struct in6_addr {
    uint8_t s6_addr[16];
};

#define IN6ADDR_ANY_INIT { { 0 } }
#define IN6ADDR_LOOPBACK_INIT { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }

extern const struct in6_addr in6addr_any;
extern const struct in6_addr in6addr_loopback;

static inline int __purelibc_in6_zero12(const struct in6_addr *__a) {
    return (__a->s6_addr[0] | __a->s6_addr[1] | __a->s6_addr[2] | __a->s6_addr[3] |
            __a->s6_addr[4] | __a->s6_addr[5] | __a->s6_addr[6] | __a->s6_addr[7] |
            __a->s6_addr[8] | __a->s6_addr[9] | __a->s6_addr[10] | __a->s6_addr[11]) == 0;
}

static inline int __purelibc_in6_is_unspec(const struct in6_addr *__a) {
    return __purelibc_in6_zero12(__a) &&
           (__a->s6_addr[12] | __a->s6_addr[13] | __a->s6_addr[14] | __a->s6_addr[15]) == 0;
}

static inline int __purelibc_in6_is_loopback(const struct in6_addr *__a) {
    return __purelibc_in6_zero12(__a) &&
           __a->s6_addr[12] == 0 && __a->s6_addr[13] == 0 &&
           __a->s6_addr[14] == 0 && __a->s6_addr[15] == 1;
}

static inline int __purelibc_in6_is_v4mapped(const struct in6_addr *__a) {
    return (__a->s6_addr[0] | __a->s6_addr[1] | __a->s6_addr[2] | __a->s6_addr[3] |
            __a->s6_addr[4] | __a->s6_addr[5] | __a->s6_addr[6] | __a->s6_addr[7] |
            __a->s6_addr[8] | __a->s6_addr[9]) == 0 &&
           __a->s6_addr[10] == 0xff && __a->s6_addr[11] == 0xff;
}

static inline int __purelibc_in6_is_v4compat(const struct in6_addr *__a) {
    return __purelibc_in6_zero12(__a) &&
           !((__a->s6_addr[12] | __a->s6_addr[13] | __a->s6_addr[14]) == 0 &&
             __a->s6_addr[15] <= 1);
}

#define IN6_IS_ADDR_UNSPECIFIED(a) __purelibc_in6_is_unspec((a))
#define IN6_IS_ADDR_LOOPBACK(a) __purelibc_in6_is_loopback((a))
#define IN6_IS_ADDR_MULTICAST(a) ((a)->s6_addr[0] == 0xff)
#define IN6_IS_ADDR_LINKLOCAL(a) (((a)->s6_addr[0] == 0xfe) && (((a)->s6_addr[1] & 0xc0) == 0x80))
#define IN6_IS_ADDR_SITELOCAL(a) (((a)->s6_addr[0] == 0xfe) && (((a)->s6_addr[1] & 0xc0) == 0xc0))
#define IN6_IS_ADDR_V4MAPPED(a) __purelibc_in6_is_v4mapped((a))
#define IN6_IS_ADDR_V4COMPAT(a) __purelibc_in6_is_v4compat((a))
#define IN6_IS_ADDR_MC_NODELOCAL(a) \
    (IN6_IS_ADDR_MULTICAST(a) && (((a)->s6_addr[1] & 0x0f) == 0x01))
#define IN6_IS_ADDR_MC_LINKLOCAL(a) \
    (IN6_IS_ADDR_MULTICAST(a) && (((a)->s6_addr[1] & 0x0f) == 0x02))
#define IN6_IS_ADDR_MC_SITELOCAL(a) \
    (IN6_IS_ADDR_MULTICAST(a) && (((a)->s6_addr[1] & 0x0f) == 0x05))
#define IN6_IS_ADDR_MC_ORGLOCAL(a) \
    (IN6_IS_ADDR_MULTICAST(a) && (((a)->s6_addr[1] & 0x0f) == 0x08))
#define IN6_IS_ADDR_MC_GLOBAL(a) \
    (IN6_IS_ADDR_MULTICAST(a) && (((a)->s6_addr[1] & 0x0f) == 0x0e))

struct sockaddr_in {
    sa_family_t sin_family;
    in_port_t sin_port;
    struct in_addr sin_addr;
    uint8_t sin_zero[8];
};

struct sockaddr_in6 {
    sa_family_t sin6_family;
    in_port_t sin6_port;
    uint32_t sin6_flowinfo;
    struct in6_addr sin6_addr;
    uint32_t sin6_scope_id;
};

struct ip_mreq {
    struct in_addr imr_multiaddr;
    struct in_addr imr_interface;
};

struct ipv6_mreq {
    struct in6_addr ipv6mr_multiaddr;
    unsigned int ipv6mr_interface;
};

uint32_t htonl(uint32_t hostlong);
uint16_t htons(uint16_t hostshort);
uint32_t ntohl(uint32_t netlong);
uint16_t ntohs(uint16_t netshort);

#ifdef __cplusplus
}
#endif

#endif /* _NETINET_IN_H */
