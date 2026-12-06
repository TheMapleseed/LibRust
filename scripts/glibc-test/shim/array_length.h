/* Purelibc shim: glibc testsuite <array_length.h>. */
#ifndef _ARRAY_LENGTH_H
#define _ARRAY_LENGTH_H

#define array_length(var) (sizeof(var) / sizeof((var)[0]))
#define array_end(var) (&(var)[array_length(var)])

#define array_foreach(ptr, array) \
    for (__typeof__((array)[0]) *ptr = (array); ptr < array_end(array); ++ptr)

#define array_foreach_const(ptr, array) \
    for (const __typeof__((array)[0]) *ptr = (array); ptr < array_end(array); ++ptr)

#endif
