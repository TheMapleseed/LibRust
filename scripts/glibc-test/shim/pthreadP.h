/* Purelibc test-shim stand-in for glibc's internal <pthreadP.h>.
 *
 * glibc's stdlib/qsort.c includes it for the cancellation-cleanup helpers
 * (`pthread_cleanup_combined_push/pop`) and the internal thread descriptor.
 * Tests that build qsort.c directly (stdlib/tst-qsort4.c) supply their own
 * cleanup macros; everything else the implementation needs is public
 * <pthread.h> API. */
#ifndef PURELIBC_TEST_PTHREADP_H
#define PURELIBC_TEST_PTHREADP_H 1

#include <stdint.h>
#include <pthread.h>

#endif /* PURELIBC_TEST_PTHREADP_H */
