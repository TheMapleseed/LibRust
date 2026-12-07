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

#endif /* _SHLIB_COMPAT_H */
