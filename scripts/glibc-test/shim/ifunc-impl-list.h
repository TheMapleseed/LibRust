/* Purelibc shim: no IFUNC implementations beyond the public symbol. */
#ifndef _IFUNC_IMPL_LIST_H
#define _IFUNC_IMPL_LIST_H 1

#include <stddef.h>

struct libc_ifunc_impl {
    const char *name;
    void (*fn)(void);
    int usable;
};

static inline size_t
__libc_ifunc_impl_list(const char *name, struct libc_ifunc_impl *buf, size_t max)
{
    (void)name;
    (void)buf;
    (void)max;
    return 0;
}

#endif
