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

/* Thread-local destructor registration (Itanium C++ ABI / glibc). */
int __cxa_thread_atexit_impl (void (*__func) (void *), void *__obj,
			      void *__dso_handle);
extern void *__dso_handle __attribute__ ((__weak__));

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

#endif /* PURELIBC_TEST_INTERNAL_H */
