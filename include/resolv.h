/* Purelibc declarative C ABI header: <resolv.h> */
#ifndef _RESOLV_H
#define _RESOLV_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PACKETSZ 512
#define MAXDNAME 1025
#define MAXCDNAME 255
#define MAXLABEL 63
#define HFIXEDSZ 12
#define QFIXEDSZ 4
#define RRFIXEDSZ 10
#define INT32SZ 4
#define INT16SZ 2
#define INADDRSZ 4
#define IN6ADDRSZ 16

#define MAXNS 3
#define MAXDFLSRCH 3
#define MAXDNSRCH 6
#define LOCALDOMAINPARTS 2
#define RES_TIMEOUT 5
#define MAXRESOLVSORT 10
#define RES_MAXNDOTS 15
#define RES_MAXRETRANS 30
#define RES_MAXRETRY 5
#define RES_DFLRETRY 2

#define RES_INIT 0x00000001
#define RES_DEBUG 0x00000002
#define RES_AAONLY 0x00000004
#define RES_USEVC 0x00000008
#define RES_PRIMARY 0x00000010
#define RES_IGNTC 0x00000020
#define RES_RECURSE 0x00000040
#define RES_DEFNAMES 0x00000080
#define RES_STAYOPEN 0x00000100
#define RES_DNSRCH 0x00000200
#define RES_NOALIASES 0x00001000
#define RES_USE_EDNS0 0x00100000

#define RES_DEFAULT (RES_RECURSE | RES_DEFNAMES | RES_DNSRCH)

#define QUERY 0
#define IQUERY 1
#define STATUS 2

struct __res_state {
    int retrans;
    int retry;
    unsigned long options;
    int nscount;
    struct sockaddr_in nsaddr_list[MAXNS];
    unsigned short id;
    char *dnsrch[MAXDNSRCH + 1];
    char defdname[256];
    unsigned long pfcode;
    unsigned ndots : 4;
    unsigned nsort : 4;
    char unused[3];
    struct {
        struct in_addr addr;
        uint32_t mask;
    } sort_list[MAXRESOLVSORT];
    void *qhook;
    void *rhook;
    int res_h_errno;
    int _vcsock;
    unsigned int _flags;
    char _pad[52];
};

typedef struct __res_state *res_state;

extern struct __res_state _res;
struct __res_state *__res_state(void);

int res_init(void);
int res_mkquery(int op, const char *dname, int class_val, int type_val, const unsigned char *data, int datalen, const unsigned char *newrr, unsigned char *buf, int buflen);
int res_send(const unsigned char *msg, int msglen, unsigned char *answer, int anslen);
int res_query(const char *dname, int class_val, int type_val, unsigned char *answer, int anslen);
int res_search(const char *dname, int class_val, int type_val, unsigned char *answer, int anslen);
int res_querydomain(const char *name, const char *domain, int class_val, int type_val, unsigned char *answer, int anslen);
int dn_comp(const char *exp_dn, unsigned char *comp_dn, int length, unsigned char **dnptrs, unsigned char **lastdnptr);
int dn_expand(const unsigned char *msg, const unsigned char *eomorig, const unsigned char *comp_dn, char *exp_dn, int length);
int dn_skipname(const unsigned char *ptr, const unsigned char *eom);

#ifdef __cplusplus
}
#endif

#endif /* _RESOLV_H */
