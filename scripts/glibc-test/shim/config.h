/* Purelibc test-shim replacement for glibc's generated config.h.
 *
 * Upstream sources include <config.h> only when _LIBC is not defined (for
 * example string/strstr.c compiled as a reference implementation by
 * string/test-strstr.c). Those builds need no configure-time definitions, so
 * this file intentionally defines nothing. */
#ifndef PURELIBC_TEST_CONFIG_H
#define PURELIBC_TEST_CONFIG_H 1
#endif
