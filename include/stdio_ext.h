/* Purelibc declarative C ABI header: <stdio_ext.h>
 * glibc stream introspection and purge helpers (non-standard). */
#ifndef _STDIO_EXT_H
#define _STDIO_EXT_H

#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Locking modes for __fsetlocking (glibc enum __fsetlocking). */
#define FSETLOCKING_QUERY 0
#define FSETLOCKING_INTERNAL 1
#define FSETLOCKING_BYCALLER 2

int __fsetlocking(FILE *fp, int type);
size_t __fbufsize(FILE *fp);
size_t __fpending(FILE *fp);
int __flbf(FILE *fp);
int __freadable(FILE *fp);
int __fwritable(FILE *fp);
int __freading(FILE *fp);
int __fwriting(FILE *fp);
void __fpurge(FILE *fp);
void _flushlbf(void);

#ifdef __cplusplus
}
#endif

#endif /* _STDIO_EXT_H */
