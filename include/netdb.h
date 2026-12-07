/* Purelibc declarative C ABI header: <netdb.h> */
#ifndef _NETDB_H
#define _NETDB_H

#include <bits/types.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IPPORT_RESERVED 1024

#define AI_PASSIVE 0x0001
#define AI_CANONNAME 0x0002
#define AI_NUMERICHOST 0x0004
#define AI_V4MAPPED 0x0008
#define AI_ALL 0x0010
#define AI_ADDRCONFIG 0x0020
#define AI_NUMERICSERV 0x0400
#define AI_IDN 0x0040
#define AI_CANONIDN 0x0080
#define NETDB_INTERNAL (-1)
#define NETDB_SUCCESS 0

#define NI_NUMERICHOST 0x01
#define NI_NUMERICSERV 0x02
#define NI_NOFQDN 0x04
#define NI_NAMEREQD 0x08
#define NI_DGRAM 0x10
#define NI_NUMERICSCOPE 0x20

#define NI_MAXHOST 1025
#define NI_MAXSERV 32

#define EAI_BADFLAGS (-1)
#define EAI_NONAME (-2)
#define EAI_AGAIN (-3)
#define EAI_FAIL (-4)
#define EAI_NODATA (-5)
#define EAI_FAMILY (-6)
#define EAI_SOCKTYPE (-7)
#define EAI_SERVICE (-8)
#define EAI_ADDRFAMILY (-9)
#define EAI_MEMORY (-10)
#define EAI_SYSTEM (-11)
#define EAI_OVERFLOW (-12)

struct hostent {
    char *h_name;
    char **h_aliases;
    int h_addrtype;
    int h_length;
    char **h_addr_list;
};
#define h_addr h_addr_list[0]

struct netent {
    char *n_name;
    char **n_aliases;
    int n_addrtype;
    uint32_t n_net;
};

struct protoent {
    char *p_name;
    char **p_aliases;
    int p_proto;
};

struct servent {
    char *s_name;
    char **s_aliases;
    int s_port;
    char *s_proto;
};

struct addrinfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    socklen_t ai_addrlen;
    struct sockaddr *ai_addr;
    char *ai_canonname;
    struct addrinfo *ai_next;
};

int getaddrinfo(
    const char *node,
    const char *service,
    const struct addrinfo *hints,
    struct addrinfo **res
);
void freeaddrinfo(struct addrinfo *res);
const char *gai_strerror(int errcode);
int getnameinfo(
    const struct sockaddr *addr,
    socklen_t addrlen,
    char *host,
    socklen_t hostlen,
    char *serv,
    socklen_t servlen,
    int flags
);

#define HOST_NOT_FOUND 1
#define TRY_AGAIN 2
#define NO_RECOVERY 3
#define NO_DATA 4
#define NO_ADDRESS NO_DATA

extern int *__h_errno_location(void);
#define h_errno (*__h_errno_location())

void sethostent(int stayopen);
void endhostent(void);
struct hostent *gethostent(void);
struct hostent *gethostbyname(const char *name);
struct hostent *gethostbyaddr(const void *addr, socklen_t len, int type);
int gethostbyname_r(
    const char *name,
    struct hostent *ret,
    char *buf,
    size_t buflen,
    struct hostent **result,
    int *h_errnop
);
int gethostbyaddr_r(
    const void *addr,
    socklen_t len,
    int type,
    struct hostent *ret,
    char *buf,
    size_t buflen,
    struct hostent **result,
    int *h_errnop
);
const char *hstrerror(int err);
void herror(const char *s);
void setnetent(int stayopen);
void endnetent(void);
struct netent *getnetent(void);
struct netent *getnetbyaddr(uint32_t net, int type);
struct netent *getnetbyname(const char *name);
void setprotoent(int stayopen);
void endprotoent(void);
struct protoent *getprotoent(void);
struct protoent *getprotobyname(const char *name);
struct protoent *getprotobynumber(int proto);
int getprotoent_r(
    struct protoent *result_buf,
    char *buf,
    size_t buflen,
    struct protoent **result
);
int getprotobyname_r(
    const char *name,
    struct protoent *result_buf,
    char *buf,
    size_t buflen,
    struct protoent **result
);
int getprotobynumber_r(
    int proto,
    struct protoent *result_buf,
    char *buf,
    size_t buflen,
    struct protoent **result
);
void setservent(int stayopen);
void endservent(void);
struct servent *getservent(void);
struct servent *getservbyname(const char *name, const char *proto);
struct servent *getservbyport(int port, const char *proto);
int getservbyname_r(
    const char *name,
    const char *proto,
    struct servent *ret,
    char *buf,
    size_t buflen,
    struct servent **result
);
int getservbyport_r(
    int port,
    const char *proto,
    struct servent *ret,
    char *buf,
    size_t buflen,
    struct servent **result
);

#ifdef __cplusplus
}
#endif

#endif /* _NETDB_H */
