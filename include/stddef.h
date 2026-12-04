/* Purelibc declarative C ABI header: <stddef.h> */
#ifndef _STDDEF_H
#define _STDDEF_H

#include <bits/types.h>

#ifndef NULL
#ifdef __cplusplus
#define NULL 0L
#else
#define NULL ((void *)0)
#endif
#endif

#ifndef offsetof
#define offsetof(type, member) __builtin_offsetof(type, member)
#endif

typedef struct {
    long long __ll;
    long double __ld;
} max_align_t;

#endif /* _STDDEF_H */
