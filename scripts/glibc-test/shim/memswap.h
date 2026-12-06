/* Purelibc shim: __memswap used by glibc qsort tests. */
#ifndef _PURELIBC_MEMSWAP_H
#define _PURELIBC_MEMSWAP_H

#include <string.h>

static inline void
__memswap(void *__restrict p1, void *__restrict p2, size_t n)
{
    unsigned char *a = (unsigned char *)p1;
    unsigned char *b = (unsigned char *)p2;
    while (n-- > 0) {
        unsigned char t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

#endif
