/* Purelibc declarative C ABI header: <netinet/ip.h> */
#ifndef _NETINET_IP_H
#define _NETINET_IP_H

#include <stdint.h>
#include <endian.h>
#include <netinet/in.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IPVERSION 4
#define IP_MAXPACKET 65535

#define IPTOS_LOWDELAY 0x10
#define IPTOS_THROUGHPUT 0x08
#define IPTOS_RELIABILITY 0x04
#define IPTOS_LOWCOST 0x02

#define IPOPT_COPY 0x80
#define IPOPT_CLASS_MASK 0x60
#define IPOPT_NUMBER_MASK 0x1f
#define IPOPT_CONTROL 0x00
#define IPOPT_RESERVED1 0x20
#define IPOPT_MEASUREMENT 0x40
#define IPOPT_RESERVED2 0x60

#define IPOPT_EOL 0
#define IPOPT_NOP 1
#define IPOPT_RR 7
#define IPOPT_TS 68
#define IPOPT_SECURITY 130
#define IPOPT_LSRR 131
#define IPOPT_SATID 136
#define IPOPT_SSRR 137
#define IPOPT_RA 148

struct ip {
#if __BYTE_ORDER == __LITTLE_ENDIAN
    unsigned int ip_hl : 4;
    unsigned int ip_v : 4;
#else
    unsigned int ip_v : 4;
    unsigned int ip_hl : 4;
#endif
    uint8_t ip_tos;
    uint16_t ip_len;
    uint16_t ip_id;
    uint16_t ip_off;
    uint8_t ip_ttl;
    uint8_t ip_p;
    uint16_t ip_sum;
    struct in_addr ip_src, ip_dst;
};

#define IP_RF 0x8000
#define IP_DF 0x4000
#define IP_MF 0x2000
#define IP_OFFMASK 0x1fff

#ifdef __cplusplus
}
#endif

#endif /* _NETINET_IP_H */
