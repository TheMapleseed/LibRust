/* Purelibc declarative C ABI header: <wordexp.h> */
#ifndef _WORDEXP_H
#define _WORDEXP_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WRDE_DOOFFS 0x0001
#define WRDE_APPEND 0x0002
#define WRDE_REUSE 0x0004
#define WRDE_SHOWERR 0x0008
#define WRDE_UNDEF 0x0010
#define WRDE_NOCMD 0x0020

/*
 * Without WRDE_NOCMD, command substitution ($() / ``) runs /bin/sh -c.
 * Pass WRDE_NOCMD for untrusted input. Under AT_SECURE/setuid, purelibc forces
 * WRDE_NOCMD automatically.
 */

#define WRDE_NOSYS (-1)
#define WRDE_NOSPACE 1
#define WRDE_BADCHAR 2
#define WRDE_BADVAL 3
#define WRDE_CMDSUB 4
#define WRDE_SYNTAX 5

typedef struct {
    size_t we_wordc;
    char **we_wordv;
    size_t we_offs;
} wordexp_t;

int wordexp(const char *restrict s, wordexp_t *restrict p, int flags);
void wordfree(wordexp_t *p);

#ifdef __cplusplus
}
#endif

#endif /* _WORDEXP_H */
