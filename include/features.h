/* Purelibc declarative C ABI header: <features.h> */
#ifndef _FEATURES_H
#define _FEATURES_H

/* Feature-test macro plumbing for C programs (Linux libc feature-test names). */

#if defined(_GNU_SOURCE) || defined(_BSD_SOURCE) || defined(_DEFAULT_SOURCE)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#if !defined(_POSIX_SOURCE) && !defined(_POSIX_C_SOURCE) \
    && !defined(_XOPEN_SOURCE) && !defined(_GNU_SOURCE) \
    && !defined(_BSD_SOURCE) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

#if defined(_DEFAULT_SOURCE) && !defined(_BSD_SOURCE)
#define _BSD_SOURCE 1
#endif

#if defined(_DEFAULT_SOURCE) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#if defined(_GNU_SOURCE)
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _LARGEFILE64_SOURCE
#define _LARGEFILE64_SOURCE 1
#endif
/* glibc: _GNU_SOURCE turns on every feature set, including ISO C23. */
#ifndef _ISOC23_SOURCE
#define _ISOC23_SOURCE 1
#endif
#endif

#define __PURELIBC__ 1

/* GNU-compatible compiler version test; also defined in <sys/cdefs.h>. */
#ifndef __GNUC_PREREQ
# if defined(__GNUC__) && defined(__GNUC_MINOR__)
#  define __GNUC_PREREQ(maj, min) \
     ((__GNUC__ << 16) + __GNUC_MINOR__ >= ((maj) << 16) + (min))
# else
#  define __GNUC_PREREQ(maj, min) 0
# endif
#endif

/* C23 `strtol`/`wcstol` binary (`0b`) prefix — mirrors glibc `__GLIBC_USE (C23_STRTOL)`. */
#if defined(_ISOC23_SOURCE) || (defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L)
#define __PURELIBC_USE_C23_STRTOL 1
#else
#define __PURELIBC_USE_C23_STRTOL 0
#endif
/* glibc name for the same switch; tests may override it before including stdlib.h. */
#define __GLIBC_USE_C23_STRTOL __PURELIBC_USE_C23_STRTOL

/* glibc-compatible __has_builtin wrapper.
   Returns 1 if the compiler supports the named built-in, 0 otherwise. */
#ifndef __glibc_has_builtin
# if defined(__has_builtin)
#  define __glibc_has_builtin(x) __has_builtin(x)
# else
#  define __glibc_has_builtin(x) 0
# endif
#endif

#endif /* _FEATURES_H */
