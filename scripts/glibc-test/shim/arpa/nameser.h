/* glibc-internal DNS packet helpers used by resolv/nss tests.
   Extends the public <arpa/nameser.h> with `ns_rr_cursor` / `ns_rr_wire`
   and hidden parser entry points that purelibc exports. */
#ifndef _PURELIBC_SHIM_ARPA_NAMESER_H
#define _PURELIBC_SHIM_ARPA_NAMESER_H 1

#include_next <arpa/nameser.h>

#ifndef _ISOMAC

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifndef __ns_name_unpack
# define __ns_name_unpack ns_name_unpack
#endif
#ifndef __ns_name_skip
# define __ns_name_skip ns_name_skip
#endif

/* Verify that P points to an uncompressed domain name in wire format. */
int __ns_name_length_uncompressed (const unsigned char *p,
				   const unsigned char *eom);

/* Iterator over the resource records in a DNS packet. */
struct ns_rr_cursor
{
  const unsigned char *begin;
  const unsigned char *end;
  const unsigned char *first_rr;
  const unsigned char *current;
};

static inline int
ns_rr_cursor_rcode (const struct ns_rr_cursor *c)
{
  return c->begin[3] & 0x0f;
}

static inline int
ns_rr_cursor_ancount (const struct ns_rr_cursor *c)
{
  return c->begin[6] * 256 + c->begin[7];
}

static inline int
ns_rr_cursor_nscount (const struct ns_rr_cursor *c)
{
  return c->begin[8] * 256 + c->begin[9];
}

static inline int
ns_rr_cursor_adcount (const struct ns_rr_cursor *c)
{
  return c->begin[10] * 256 + c->begin[11];
}

static inline const unsigned char *
ns_rr_cursor_qname (const struct ns_rr_cursor *c)
{
  return c->begin + 12;
}

static inline int
ns_rr_cursor_qtype (const struct ns_rr_cursor *c)
{
  return c->first_rr[-4] * 256 + c->first_rr[-3];
}

static inline int
ns_rr_cursor_qclass (const struct ns_rr_cursor *c)
{
  return c->first_rr[-2] * 256 + c->first_rr[-1];
}

_Bool __ns_rr_cursor_init (struct ns_rr_cursor *c,
			   const unsigned char *buf, size_t len);

struct ns_rr_wire
{
  unsigned char rname[NS_MAXCDNAME];
  uint16_t rtype;
  uint16_t rclass;
  uint32_t ttl;
  const unsigned char *rdata;
  uint16_t rdlength;
};

_Bool __ns_rr_cursor_next (struct ns_rr_cursor *c, struct ns_rr_wire *rr);

int __ns_samebinaryname (const unsigned char *a, const unsigned char *b);

#endif /* !_ISOMAC */

#endif /* _PURELIBC_SHIM_ARPA_NAMESER_H */
