/* Purelibc declarative C ABI header: <libgen.h> */
#ifndef _LIBGEN_H
#define _LIBGEN_H

#ifdef __cplusplus
extern "C" {
#endif

/* POSIX/XPG basename(): glibc-compatible name `__xpg_basename` (see <string.h>). */
char *__xpg_basename(char *path);
#define basename __xpg_basename
char *dirname(char *path);

#ifdef __cplusplus
}
#endif

#endif /* _LIBGEN_H */
