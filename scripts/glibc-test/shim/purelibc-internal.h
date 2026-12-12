/* Visibility/ABI annotation macros from glibc's internal <libc-symbols.h>.
 *
 * glibc's in-tree headers that tests and the support library include by path
 * (<malloc/dynarray.h>, <locale/localeinfo.h>, ...) annotate declarations with
 * these macros. A purelibc program links the C library as an ordinary archive
 * with default symbol visibility, so every annotation expands to nothing.
 * Force-included into each test and support translation unit. */
#ifndef PURELIBC_TEST_INTERNAL_H
#define PURELIBC_TEST_INTERNAL_H 1

#ifndef attribute_hidden
# define attribute_hidden
#endif
#ifndef attribute_relro
# define attribute_relro
#endif
#ifndef internal_function
# define internal_function
#endif
/* Do not predefine libc_hidden_* / hidden_*: many string/wcsmbs tests
 * `#define` them empty before including glibc implementation sources, and
 * `-Werror` rejects the redefinition. Support objects get the real macros
 * from glibc's `-include libc-symbols.h`. */

/* Bare decls only — never #include <stdlib.h>/<string.h>/<stdbool.h> here.
   Force-including those pulls <features.h> before tests can set their own
   `_ISOC23_SOURCE` / `_XOPEN_SOURCE` / `_POSIX_C_SOURCE` and trips -Werror.
   C++ must not see the string/atoi prototypes: public headers declare them
   `noexcept`, and a prior non-noexcept decl is a hard error. */
#ifdef __cplusplus
extern "C" {
#endif
int __cxa_atexit (void (*__func) (void *), void *__arg, void *__dso_handle);
int __cxa_thread_atexit_impl (void (*__func) (void *), void *__obj,
			      void *__dso_handle);
extern void *__dso_handle __attribute__ ((__weak__));
#ifndef __cplusplus
int strcasecmp (const char *, const char *);
int strncasecmp (const char *, const char *, __SIZE_TYPE__);
int atoi (const char *);
#endif
#ifdef __cplusplus
}
#endif

#ifndef __cplusplus
# ifndef __bool_true_false_are_defined
typedef _Bool bool;
#  define true 1
#  define false 0
#  define __bool_true_false_are_defined 1
# endif
#endif

/* glibc-internal spelling of public string helpers used by iconvdata. */
#ifndef __strcasecmp
# define __strcasecmp strcasecmp
#endif
#ifndef __strncasecmp
# define __strncasecmp strncasecmp
#endif

/* glibc's internal errno setter (`errno` comes from the includer's <errno.h>). */
#ifndef __set_errno
# define __set_errno(val) (errno = (val))
#endif

/* Symbol aliasing used by glibc sources that tests compile directly. */
#ifndef weak_alias
# define weak_alias(name, aliasname) \
  extern __typeof (name) aliasname __attribute__ ((weak, alias (#name)));
#endif
#ifndef strong_alias
# define strong_alias(name, aliasname) \
  extern __typeof (name) aliasname __attribute__ ((alias (#name)));
#endif

/* Internal spelling of a public function (glibc: `__mempcpy` is the hidden
   alias of `mempcpy`). */
#ifndef __mempcpy
# define __mempcpy mempcpy
#endif

/* Most ABIs map the dynamic section writable; x86_64 PIE can make it RO.
   Tests that include <ldsodefs.h> consult this. */
#ifndef DL_RO_DYN_SECTION
# define DL_RO_DYN_SECTION 0
#endif

/* Processor-specific dynamic-tag count for glibc's internal <link.h>
   `l_info[]` sizing (`dl-dtprocnum.h`). Numeric literals match public
   <elf.h> (`DT_X86_64_NUM` / `DT_AARCH64_NUM`) so this works even when
   force-included before <elf.h>. */
#ifndef DT_THISPROCNUM
# if defined(__x86_64__)
#  define DT_THISPROCNUM 4
# elif defined(__aarch64__)
#  define DT_THISPROCNUM 6
# else
#  define DT_THISPROCNUM 0
# endif
#endif

/* glibc-internal Y2038 spelling. On 64-bit time_t ABIs this is just `stat64`;
   purelibc's public <sys/stat.h> does not define the alias, and isystem order
   prefers it over glibc's include/sys/stat.h. */
#ifndef __stat64_t64
# define __stat64_t64 stat64
#endif

/* Y2038 `struct __timespec64` — real type, never a `#define` to `timespec`
   (that turns `struct __timespec64 { … }` into a redefinition of timespec). */
#ifndef _PURELIBC_TIMESPEC64_DEFINED
# define _PURELIBC_TIMESPEC64_DEFINED 1
struct __timespec64
{
  long tv_sec;
  long tv_nsec;
};
#endif
#ifndef __stat64_time64
# define __stat64_time64 stat64
#endif
#ifndef __fstat64_time64
# define __fstat64_time64 fstat64
#endif
#ifndef __lstat64_time64
# define __lstat64_time64 lstat64
#endif
#ifndef __fstatat64_time64
# define __fstatat64_time64 fstatat64
#endif

/* Internal spellings of public libc calls used by glibc sources under test. */
#ifndef __read
# define __read read
#endif
#ifndef __write
# define __write write
#endif
#ifndef __connect
# define __connect connect
#endif
#ifndef __getline
# define __getline getline
#endif
#ifndef __strdup
# define __strdup strdup
#endif
#ifndef __libc_reallocarray
# define __libc_reallocarray reallocarray
#endif

/* libio.h under `_IO_MTSAFE_IO` requires `_IO_lock_t_defined` from
   <stdio-lock.h>. Provide the type when building glibc-sourced units
   (`_LIBC` from libc-symbols.h) without pulling NPTL lowlevellock. */
#if defined(_LIBC) && !defined(_IO_lock_t_defined)
typedef struct
{
  int lock;
  int cnt;
  void *owner;
} _IO_lock_t;
# define _IO_lock_t_defined 1
# define _IO_lock_initializer { 0, 0, ((void *)0) }
# define _IO_lock_init(_name) \
  ((void) ((_name) = (_IO_lock_t) _IO_lock_initializer))
# define _IO_lock_fini(_name) ((void) 0)
# define _IO_lock_lock(_name) ((void) 0)
# define _IO_lock_trylock(_name) (0)
# define _IO_lock_unlock(_name) ((void) 0)
#endif

#endif /* PURELIBC_TEST_INTERNAL_H */
