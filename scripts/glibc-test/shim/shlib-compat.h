/* Purelibc test-shim replacement for glibc's shlib-compat.h.
 *
 * Upstream shlib-compat.h builds symbol-version references from the generated
 * abi-versions.h. purelibc is a static archive with no symbol versions, so a
 * compat reference has nothing to bind to beyond the unversioned symbol that
 * the test itself declares. The reference is therefore an intentional no-op
 * here; the symbol it names is still resolved and called by the test. */
#ifndef _SHLIB_COMPAT_H
#define _SHLIB_COMPAT_H 1

#define compat_symbol_reference(lib, local, symbol, version)
#define compat_symbol(lib, local, symbol, version)
#define versioned_symbol(lib, local, symbol, version)
#ifndef weak_alias
# define weak_alias(name, aliasname) \
  extern __typeof (name) aliasname __attribute__ ((weak, alias (#name)));
#endif

/* glibc's version: true when `introduced` ≤ current < `obsoleted`.
   purelibc has a single unversioned ABI, so every introduced symbol is
   still live and nothing is obsolete — treat as always compatible. */
#ifndef SHLIB_COMPAT
# define SHLIB_COMPAT(lib, introduced, obsoleted) 1
#endif
#ifndef TEST_COMPAT
# define TEST_COMPAT(lib, introduced, obsoleted) 1
#endif

#endif /* _SHLIB_COMPAT_H */
