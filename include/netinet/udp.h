/* Purelibc declarative C ABI header: <netinet/udp.h> */
#ifndef _NETINET_UDP_H
#define _NETINET_UDP_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct udphdr {
    uint16_t uh_sport;
    uint16_t uh_dport;
    uint16_t uh_ulen;
    uint16_t uh_sum;
};

#define UH_SPORT uh_sport
#define UH_DPORT uh_dport
#define UH_ULEN uh_ulen
#define UH_SUM uh_sum

#ifdef __cplusplus
}
#endif

#endif /* _NETINET_UDP_H */
