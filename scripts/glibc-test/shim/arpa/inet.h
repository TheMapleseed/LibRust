/* Internal decls for glibc resolv/inet tests that include <arpa/inet.h>
 * under !_ISOMAC and expect `__inet_aton_exact`. */
#ifndef _PURELIBC_SHIM_ARPA_INET_H
#define _PURELIBC_SHIM_ARPA_INET_H 1

#include_next <arpa/inet.h>

#ifndef _ISOMAC
#ifdef __cplusplus
extern "C" {
#endif
extern int __inet_aton_exact (const char *__cp, struct in_addr *__inp);
#ifdef __cplusplus
}
#endif
#endif

#endif /* _PURELIBC_SHIM_ARPA_INET_H */
