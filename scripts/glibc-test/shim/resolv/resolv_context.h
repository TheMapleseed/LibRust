/* Harness view of glibc's <resolv/resolv_context.h>.
 *
 * Pulls the public resolver API (`_res`, `RES_*`, `_PATH_RESCONF`) that the
 * resolv tests need, and declares the temporary-context helpers that purelibc
 * exports. Full extended-conf fields are present so test dumps compile. */
#ifndef _RESOLV_CONTEXT_H
#define _RESOLV_CONTEXT_H 1

#include <resolv.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>

struct resolv_sortlist_entry
{
  struct in_addr addr;
  uint32_t mask;
};

struct resolv_conf
{
  size_t __refcount;
  const struct sockaddr **nameserver_list;
  size_t nameserver_list_size;
  const char *const *search_list;
  size_t search_list_size;
  const struct resolv_sortlist_entry *sort_list;
  size_t sort_list_size;
  unsigned int options;
  unsigned int retrans;
  unsigned int retry;
  unsigned int ndots;
};

struct resolv_context
{
  struct __res_state *resp;
  struct resolv_conf *conf;
  size_t __refcount;
  bool __from_res;
  struct resolv_context *__next;
};

struct resolv_context *__resolv_context_get (void);
void __resolv_context_put (struct resolv_context *ctx);
struct resolv_context *__resolv_context_get_override (struct __res_state *);
struct resolv_context *__resolv_context_get_preinit (void);

static inline const char *
__resolv_context_search_list (const struct resolv_context *ctx, size_t i)
{
  if (ctx == NULL)
    return NULL;
  if (ctx->conf != NULL)
    {
      if (i >= ctx->conf->search_list_size)
        return NULL;
      return ctx->conf->search_list[i];
    }
  if (i >= (sizeof (ctx->resp->dnsrch) / sizeof (ctx->resp->dnsrch[0])))
    return NULL;
  return ctx->resp->dnsrch[i];
}

static inline const struct sockaddr *
__resolv_context_nameserver (const struct resolv_context *ctx, size_t i)
{
  if (ctx == NULL)
    return NULL;
  if (ctx->conf != NULL)
    {
      if (i >= ctx->conf->nameserver_list_size)
        return NULL;
      return ctx->conf->nameserver_list[i];
    }
  if (i >= (size_t) ctx->resp->nscount)
    return NULL;
  return (const struct sockaddr *) (const void *) &ctx->resp->nsaddr_list[i];
}

#endif /* _RESOLV_CONTEXT_H */
