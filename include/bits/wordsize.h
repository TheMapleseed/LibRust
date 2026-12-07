/* Purelibc declarative C ABI header: <bits/wordsize.h>
   Word size of the target (LP64 only; purelibc targets 64-bit Linux). */
#ifndef _BITS_WORDSIZE_H
#define _BITS_WORDSIZE_H 1

#if defined __SIZEOF_POINTER__ && __SIZEOF_POINTER__ == 8 && defined __LP64__
# define __WORDSIZE 64
#else
# error "purelibc supports only LP64 targets"
#endif

#define __WORDSIZE_TIME64_COMPAT32 0
#define __WORDSIZE32_SIZE_ULONG 0
#define __WORDSIZE32_PTRDIFF_LONG 0

#endif /* _BITS_WORDSIZE_H */
