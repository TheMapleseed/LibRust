/* Purelibc test-shim stand-in for glibc's internal <locale/localeinfo.h>.
 *
 * Describes purelibc's own locale records (crates/purelibc/src/locale.rs):
 * a locale object starts with the per-category data array, like glibc's
 * `__locale_struct::__locales`, and each record follows the field order of
 * glibc's `struct __locale_data` without the trailing item array. The
 * `LC_CTYPE` record's `private` points to the charset's `struct lc_ctype_data`
 * (crates/purelibc/src/gconv.rs). Only the members purelibc keeps are
 * declared. */
#ifndef PURELIBC_TEST_LOCALEINFO_H
#define PURELIBC_TEST_LOCALEINFO_H 1

#include <locale.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define __LC_LAST 13

struct gconv_fcts;

union locale_data_value
{
  const uint32_t *wstr;
  const char *string;
  unsigned int word;
};

struct __locale_data
{
  const char *name;
  const char *filedata;
  int64_t filesize;
  enum
  {
    ld_malloced,
    ld_mapped,
    ld_archive
  } alloc;
  void *private;
  unsigned int usage_count;
  int use_translit;
  unsigned int nstrings;
  /* Trailing items; as-const tests take offsetof/sizeof of this member. */
  union locale_data_value values[];
};

struct lc_ctype_data
{
  const struct gconv_fcts *fcts;
  bool outdigit_translation_needed;
  unsigned char outdigit_bytes[10];
  unsigned char outdigit_bytes_all_equal;
};

/* The leading member of the object behind `locale_t`. */
struct _PURELIBC_LOCALE
{
  struct __locale_data *__locales[__LC_LAST];
};

#endif /* PURELIBC_TEST_LOCALEINFO_H */
