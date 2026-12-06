/* Purelibc declarative C ABI header: <arpa/nameser.h> */
#ifndef _ARPA_NAMESER_H
#define _ARPA_NAMESER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NS_PACKETSZ 512
#define NS_MAXDNAME 1025
#define NS_MAXCDNAME 255
#define NS_MAXLABEL 63
#define NS_HFIXEDSZ 12
#define NS_QFIXEDSZ 4
#define NS_RRFIXEDSZ 10
#define NS_INT32SZ 4
#define NS_INT16SZ 2
#define NS_INT8SZ 1
#define NS_INADDRSZ 4
#define NS_IN6ADDRSZ 16
#define NS_CMPRSFLGS 0xc0
#define NS_DEFAULTPORT 53

#define ns_t_a 1
#define ns_t_ns 2
#define ns_t_cname 5
#define ns_t_soa 6
#define ns_t_ptr 12
#define ns_t_mx 15
#define ns_t_txt 16
#define ns_t_aaaa 28
#define ns_t_srv 33
#define ns_t_any 255

#define ns_c_in 1
#define ns_c_chaos 3
#define ns_c_hs 4
#define ns_c_none 254
#define ns_c_any 255

#define ns_r_noerror 0
#define ns_r_formerr 1
#define ns_r_servfail 2
#define ns_r_nxdomain 3
#define ns_r_notimp 4
#define ns_r_refused 5

#ifdef __cplusplus
}
#endif

#endif /* _ARPA_NAMESER_H */
