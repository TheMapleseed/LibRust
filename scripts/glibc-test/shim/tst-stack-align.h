/* Purelibc shim: stack-alignment helper for glibc stdlib tests. */
#ifndef _PURELIBC_TST_STACK_ALIGN_H
#define _PURELIBC_TST_STACK_ALIGN_H

#include <stdio.h>
#include <stdint.h>

#ifndef __attribute_optimization_barrier__
#define __attribute_optimization_barrier__ __attribute__((__noinline__))
#endif

static int __attribute_optimization_barrier__
is_aligned(void *p, int align)
{
    return (((uintptr_t)p) & (align - 1)) != 0;
}

#ifndef TEST_STACK_ALIGN_INIT
#define TEST_STACK_ALIGN_INIT() 0
#endif

#define TEST_STACK_ALIGN()                                                      \
    ({                                                                          \
        double _d = 12.0;                                                       \
        long double _ld = 15.0;                                                 \
        int _ret = TEST_STACK_ALIGN_INIT();                                     \
        printf("double:  %g %p %zu\n", _d, &_d, __alignof__(double));          \
        _ret += is_aligned(&_d, __alignof__(double));                           \
        printf("ldouble: %Lg %p %zu\n", _ld, &_ld, __alignof__(long double));  \
        _ret += is_aligned(&_ld, __alignof__(long double));                     \
        _ret;                                                                   \
    })

#endif
