/* Purelibc test-shim replacement for glibc's shlib-compat.h.
 *
 * Upstream shlib-compat.h builds symbol-version references from the generated
 * abi-versions.h. purelibc is a static archive with no symbol versions, so a
 * versioned bind is impossible. Referencing a pre-2.27 SVID compat symbol
 * still opts the binary into the SVID `matherr` path (glibc `test-matherr` /
 * `test-matherr-2`); modern binaries that omit the reference must not see
 * callbacks (`test-matherr-3`). */
#ifndef _SHLIB_COMPAT_H
#define _SHLIB_COMPAT_H 1

#ifdef __cplusplus
extern "C" void purelibc_enable_svid_matherr(void);
#else
void purelibc_enable_svid_matherr(void);
#endif

/* Opt the linked binary into SVID `matherr`. Name the ctor with `__LINE__`
 * only — `version`/`symbol` may expand to macros that are not paste-safe.
 * Enabling for every compat reference is harmless: default `_LIB_VERSION`
 * is `_POSIX_`, so `matherr` stays dormant unless a test switches to `_SVID_`. */
#define purelibc_compat_paste2(a, b) a##b
#define purelibc_compat_paste(a, b) purelibc_compat_paste2(a, b)
#define compat_symbol_reference(lib, local, symbol, version) \
  static void __attribute__((constructor(101), used)) \
  purelibc_compat_paste(purelibc_compat_ref_, __LINE__)(void) \
  { \
    purelibc_enable_svid_matherr(); \
  }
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
