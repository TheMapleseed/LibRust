/* Purelibc declarative C ABI header: <sys/types.h> */
#ifndef _SYS_TYPES_H
#define _SYS_TYPES_H

#include <bits/types.h>
#include <stddef.h>
#include <stdint.h>

#if defined _GNU_SOURCE || defined _LARGEFILE64_SOURCE
typedef __loff_t loff_t;
#endif

#endif /* _SYS_TYPES_H */
