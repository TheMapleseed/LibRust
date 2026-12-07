/* mcheck.h - heap consistency and allocation tracing (glibc-compatible declarations). */
#ifndef _MCHECK_H
#define _MCHECK_H 1

#include <features.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Begin recording allocations to the file named by MALLOC_TRACE. */
extern void mtrace(void);
/* Stop recording allocations. */
extern void muntrace(void);

#ifdef __cplusplus
}
#endif

#endif /* _MCHECK_H */
