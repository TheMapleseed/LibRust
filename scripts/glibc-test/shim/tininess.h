/* Purelibc shim: architecture tininess policy for float tests. */
#ifndef _TININESS_H
#define _TININESS_H 1

/* x86 detects tininess after rounding; AArch64 (and most other targets) before. */
#if defined __x86_64__ || defined __i386__
# define TININESS_AFTER_ROUNDING 1
#else
# define TININESS_AFTER_ROUNDING 0
#endif

#endif
