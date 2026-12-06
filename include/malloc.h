/* Purelibc declarative C ABI header: <malloc.h> (glibc extension surface). */
#ifndef _MALLOC_H
#define _MALLOC_H

#include <stddef.h>
#include <sys/cdefs.h>

__BEGIN_DECLS

/* mallopt option names used by glibc's test driver. */
#ifndef M_MXFAST
#define M_MXFAST 1
#endif
#ifndef M_TRIM_THRESHOLD
#define M_TRIM_THRESHOLD -1
#endif
#ifndef M_TOP_PAD
#define M_TOP_PAD -2
#endif
#ifndef M_MMAP_THRESHOLD
#define M_MMAP_THRESHOLD -3
#endif
#ifndef M_MMAP_MAX
#define M_MMAP_MAX -4
#endif
#ifndef M_CHECK_ACTION
#define M_CHECK_ACTION -5
#endif
#ifndef M_PERTURB
#define M_PERTURB -6
#endif
#ifndef M_ARENA_TEST
#define M_ARENA_TEST -7
#endif
#ifndef M_ARENA_MAX
#define M_ARENA_MAX -8
#endif

int mallopt(int param, int value);
size_t malloc_usable_size(void *ptr);
void *memalign(size_t alignment, size_t size);
void *valloc(size_t size);
void *pvalloc(size_t size);

__END_DECLS

#endif /* _MALLOC_H */
