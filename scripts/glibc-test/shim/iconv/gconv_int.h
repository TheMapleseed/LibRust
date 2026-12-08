/* Purelibc test-shim stand-in for glibc's internal <iconv/gconv_int.h>.
 *
 * Describes purelibc's conversion-step records (crates/purelibc/src/gconv.rs):
 * the leading members of glibc's `struct __gconv_step` and
 * `struct __gconv_loaded_object`, without the conversion function pointers,
 * which purelibc's compiled-in converters do not use. */
#ifndef PURELIBC_TEST_GCONV_INT_H
#define PURELIBC_TEST_GCONV_INT_H 1

struct __gconv_loaded_object
{
  const char *name;
  int counter;
};

struct __gconv_step
{
  struct __gconv_loaded_object *__shlib_handle;
  const char *__modname;
  int __counter;
  char *__from_name;
  char *__to_name;
  int __min_needed_from;
  int __max_needed_from;
  int __min_needed_to;
  int __max_needed_to;
  int __stateful;
};

#endif /* PURELIBC_TEST_GCONV_INT_H */
