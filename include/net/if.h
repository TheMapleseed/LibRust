/* Purelibc declarative C ABI header: <net/if.h> */
#ifndef _NET_IF_H
#define _NET_IF_H

#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IF_NAMESIZE 16
#define IFNAMSIZ IF_NAMESIZE

struct if_nameindex {
    unsigned int if_index;
    char *if_name;
};

struct ifreq {
    char ifr_name[IF_NAMESIZE];
    union {
        struct sockaddr ifr_addr;
        struct sockaddr ifr_dstaddr;
        struct sockaddr ifr_broadaddr;
        struct sockaddr ifr_netmask;
        struct sockaddr ifr_hwaddr;
        short ifr_flags;
        int ifr_ifindex;
        int ifr_ivalue;
        int ifr_mtu;
        char ifr_slave[IF_NAMESIZE];
        char ifr_newname[IF_NAMESIZE];
        void *ifr_data;
    } ifr_ifru;
};

#define ifr_addr ifr_ifru.ifr_addr
#define ifr_dstaddr ifr_ifru.ifr_dstaddr
#define ifr_broadaddr ifr_ifru.ifr_broadaddr
#define ifr_netmask ifr_ifru.ifr_netmask
#define ifr_hwaddr ifr_ifru.ifr_hwaddr
#define ifr_flags ifr_ifru.ifr_flags
#define ifr_ifindex ifr_ifru.ifr_ifindex
#define ifr_mtu ifr_ifru.ifr_mtu
#define ifr_data ifr_ifru.ifr_data

unsigned int if_nametoindex(const char *ifname);
char *if_indextoname(unsigned int ifindex, char *ifname);
struct if_nameindex *if_nameindex(void);
void if_freenameindex(struct if_nameindex *ptr);

#ifdef __cplusplus
}
#endif

#endif /* _NET_IF_H */
