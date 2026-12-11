/* Purelibc test-shim stand-in for glibc's internal <iconv/gconv_int.h>.
 *
 * iconvdata modules need the full public `__gconv_step` / `__gconv_step_data`
 * layout and `__GCONV_*` codes from <gconv.h>, plus the packed get/put
 * helpers glibc's converters use on unaligned machines. Keep this aligned
 * with include/gconv.h — do not redefine a truncated `__gconv_step`. */
#ifndef PURELIBC_TEST_GCONV_INT_H
#define PURELIBC_TEST_GCONV_INT_H 1

#include <gconv.h>
#include <stdint.h>

/* Support machines that cannot handle unaligned memory accesses.  */
#define get16(addr)                                                            \
  ({                                                                           \
    const struct {                                                             \
      uint16_t r;                                                              \
    } __attribute__((__packed__)) *__ptr = (__typeof(__ptr))(addr);            \
    __ptr->r;                                                                  \
  })
#define get32(addr)                                                            \
  ({                                                                           \
    const struct {                                                             \
      uint32_t r;                                                              \
    } __attribute__((__packed__)) *__ptr = (__typeof(__ptr))(addr);            \
    __ptr->r;                                                                  \
  })

#define put16(addr, val)                                                       \
  do {                                                                         \
    struct {                                                                   \
      uint16_t r;                                                              \
    } __attribute__((__packed__)) *__ptr = (__typeof(__ptr))(addr);            \
    __ptr->r = (val);                                                          \
  } while (0)
#define put32(addr, val)                                                       \
  do {                                                                         \
    struct {                                                                   \
      uint32_t r;                                                              \
    } __attribute__((__packed__)) *__ptr = (__typeof(__ptr))(addr);            \
    __ptr->r = (val);                                                          \
  } while (0)

/* Alias table entry (fromname → toname).  */
struct gconv_alias
{
  char *fromname;
  char *toname;
};

/* Extended loaded-object record (public gconv.h only forward-declares it).  */
struct __gconv_loaded_object
{
  const char *name;
  int counter;
  void *handle;
  __gconv_fct fct;
  __gconv_init_fct init_fct;
  __gconv_end_fct end_fct;
};

/* Internal flag overlapping `__gconv_open` flags in `__gconv_step_data.__flags`.  */
enum
{
  __GCONV_ENCOUNTERED_ILLEGAL_INPUT = 1U << 30
};

static inline int
__gconv_mark_illegal_input(struct __gconv_step_data *step_data)
{
  step_data->__flags |= __GCONV_ENCOUNTERED_ILLEGAL_INPUT;
  return __GCONV_ILLEGAL_INPUT;
}

#endif /* PURELIBC_TEST_GCONV_INT_H */
