/* Purelibc declarative C ABI header: <nl_types.h> */
#ifndef _NL_TYPES_H
#define _NL_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _NL_ITEM_DEFINED
#define _NL_ITEM_DEFINED
typedef int nl_item;
#endif

typedef void *nl_catd;

#define NL_SETD 1
#define NL_CAT_LOCALE 1

nl_catd catopen(const char *name, int flag);
char *catgets(nl_catd catalog, int set_id, int msg_id, const char *s);
int catclose(nl_catd catalog);

#ifdef __cplusplus
}
#endif

#endif /* _NL_TYPES_H */
