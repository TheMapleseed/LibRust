/* Purelibc test-shim stand-in for glibc's internal <wcsmbs/wcsmbsload.h>.
 *
 * `struct gconv_fcts` as purelibc lays it out (crates/purelibc/src/gconv.rs),
 * identical to glibc's: the steps between the locale charset and UCS-4. */
#ifndef PURELIBC_TEST_WCSMBSLOAD_H
#define PURELIBC_TEST_WCSMBSLOAD_H 1

#include <locale.h>
#include <stddef.h>
#include <wchar.h>
#include <locale/localeinfo.h>
#include <iconv/gconv_int.h>

struct gconv_fcts
{
  struct __gconv_step *towc;
  size_t towc_nsteps;
  struct __gconv_step *tomb;
  size_t tomb_nsteps;
};

#endif /* PURELIBC_TEST_WCSMBSLOAD_H */
