/* glibc tests for RFC 3484 sorting need the loader-private `in6addrinfo`
   layout from glibc's internal <ifaddrs.h>. Expose it after the public API,
   with fail-closed stubs for the helpers getaddrinfo.c calls. */
#ifndef _PURELIBC_SHIM_IFADDRS_H
#define _PURELIBC_SHIM_IFADDRS_H 1

#include_next <ifaddrs.h>

#ifndef _ISOMAC

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

struct in6addrinfo
{
  enum
  {
    in6ai_deprecated = 1,
    in6ai_homeaddress = 2
  } flags:8;
  uint8_t prefixlen;
  uint16_t :16;
  uint32_t index;
  uint32_t addr[4];
};

/* Declarations only — tests such as nss/tst-rfc3484*.c supply their own
   definitions, and purelibc exports fail-closed defaults for everyone else. */
void __check_pf (bool *seen_ipv4, bool *seen_ipv6,
		 struct in6addrinfo **in6ai, size_t *in6ailen);
void __free_in6ai (struct in6addrinfo *in6ai);
void __check_native (uint32_t a1_index, int *a1_native,
		     uint32_t a2_index, int *a2_native);

#endif /* !_ISOMAC */

#endif /* _PURELIBC_SHIM_IFADDRS_H */
