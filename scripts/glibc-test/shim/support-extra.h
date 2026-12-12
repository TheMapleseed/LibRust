/* Extra types/decls needed to compile glibc's support/ under purelibc.
 *
 * Forced in only for support/ translation units (see step.sh). Keep this off
 * the global force-include so C23 tests can `#undef _GNU_SOURCE` cleanly. */
#ifndef PURELIBC_SUPPORT_EXTRA_H
#define PURELIBC_SUPPORT_EXTRA_H 1

#include <stdint.h>

#ifndef __time64_t
typedef int64_t __time64_t;
#endif

/* `struct __timespec64` comes from purelibc-internal.h (force-included). */

/* Used by support/resolv_test.c; purelibc's resolver closes via __res_nclose. */
struct __res_state;
void __res_iclose (struct __res_state *__statp, int __free_addr);

#endif /* PURELIBC_SUPPORT_EXTRA_H */
