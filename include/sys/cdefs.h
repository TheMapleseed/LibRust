/* Purelibc declarative C ABI header: <sys/cdefs.h>
 * Enough GNU C Library attribute surface for compiling glibc's testsuite
 * and common Linux userspace headers against purelibc. */
#ifndef _SYS_CDEFS_H
#define _SYS_CDEFS_H

#include <features.h>

#ifdef __cplusplus
#define __BEGIN_DECLS extern "C" {
#define __END_DECLS }
#else
#define __BEGIN_DECLS
#define __END_DECLS
#endif

#ifndef __GNUC_PREREQ
#if defined(__GNUC__) && defined(__GNUC_MINOR__)
#define __GNUC_PREREQ(maj, min) \
    ((__GNUC__ << 16) + __GNUC_MINOR__ >= ((maj) << 16) + (min))
#else
#define __GNUC_PREREQ(maj, min) 0
#endif
#endif

#if defined(__has_attribute)
#define __glibc_has_attribute(attr) __has_attribute(attr)
#else
#define __glibc_has_attribute(attr) 0
#endif

#if defined(__GNUC__) || defined(__clang__)
#define __THROW __attribute__((__nothrow__))
#define __THROWNL __THROW
#define __NTH(fct) __attribute__((__nothrow__)) fct
#define __NTHNL(fct) __THROW fct
#else
#define __THROW
#define __THROWNL
#define __NTH(fct) fct
#define __NTHNL(fct) fct
#endif

#define __LEAF
#define __LEAF_ATTR
#define __COLD

#if __GNUC_PREREQ(2, 96) || __glibc_has_attribute(__malloc__)
#define __attribute_malloc__ __attribute__((__malloc__))
#else
#define __attribute_malloc__
#endif

#if __GNUC_PREREQ(4, 3) || __glibc_has_attribute(__alloc_size__)
#define __attribute_alloc_size__(params) __attribute__((__alloc_size__ params))
#else
#define __attribute_alloc_size__(params)
#endif

#if __GNUC_PREREQ(4, 9) || __glibc_has_attribute(__alloc_align__)
#define __attribute_alloc_align__(param) __attribute__((__alloc_align__ param))
#else
#define __attribute_alloc_align__(param)
#endif

#if __GNUC_PREREQ(2, 96) || __glibc_has_attribute(__pure__)
#define __attribute_pure__ __attribute__((__pure__))
#else
#define __attribute_pure__
#endif

#if __GNUC_PREREQ(2, 5) || __glibc_has_attribute(__const__)
#define __attribute_const__ __attribute__((__const__))
#else
#define __attribute_const__
#endif

#if __GNUC_PREREQ(2, 7) || __glibc_has_attribute(__unused__)
#define __attribute_unused__ __attribute__((__unused__))
#else
#define __attribute_unused__
#endif

#if __GNUC_PREREQ(3, 1) || __glibc_has_attribute(__used__)
#define __attribute_used__ __attribute__((__used__))
#else
#define __attribute_used__
#endif

#if __GNUC_PREREQ(3, 3) || __glibc_has_attribute(__nonnull__)
#define __nonnull(params) __attribute__((__nonnull__ params))
#define __attribute_nonnull__(params) __nonnull(params)
#else
#define __nonnull(params)
#define __attribute_nonnull__(params)
#endif

#if __GNUC_PREREQ(4, 9) || __glibc_has_attribute(__returns_nonnull__)
#define __returns_nonnull __attribute__((__returns_nonnull__))
#else
#define __returns_nonnull
#endif

#if __GNUC_PREREQ(3, 4) || __glibc_has_attribute(__warn_unused_result__)
#define __attribute_warn_unused_result__ __attribute__((__warn_unused_result__))
#define __wur __attribute_warn_unused_result__
#else
#define __attribute_warn_unused_result__
#define __wur
#endif

#if __GNUC_PREREQ(3, 2) || __glibc_has_attribute(__always_inline__)
#define __always_inline __inline __attribute__((__always_inline__))
#else
#define __always_inline __inline
#endif

#if defined(__GNUC__) && __glibc_has_attribute(__malloc__)
#define __attr_dealloc(fn, n) __attribute__((__malloc__(fn, n)))
#define __attr_dealloc_free __attr_dealloc(__builtin_free, 1)
#else
#define __attr_dealloc(fn, n)
#define __attr_dealloc_free
#endif

#ifndef __attribute_format_printf__
#if defined(__GNUC__)
#define __attribute_format_printf__(a, b) __attribute__((__format__(__printf__, a, b)))
#else
#define __attribute_format_printf__(a, b)
#endif
#endif

#ifndef __glibc_unlikely
#if defined(__GNUC__)
#define __glibc_unlikely(x) __builtin_expect(!!(x), 0)
#define __glibc_likely(x) __builtin_expect(!!(x), 1)
#else
#define __glibc_unlikely(x) (x)
#define __glibc_likely(x) (x)
#endif
#endif

#ifndef __CONCAT
#define __CONCAT(x, y) x##y
#endif
#ifndef __STRING
#define __STRING(x) #x
#endif
#ifndef __ASMNAME
#define __ASMNAME(name) __STRING(name)
#endif

#ifndef __warndecl
#define __warndecl(name, msg) extern void name(void)
#endif

#ifndef __REDIRECT
#define __REDIRECT(name, proto, alias) name proto __asm__(__STRING(alias))
#endif

#ifndef __flexarr
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
#define __flexarr []
#else
#define __flexarr [0]
#endif
#endif

#ifndef __attribute_maybe_unused__
# if __GNUC_PREREQ(2, 7) || __glibc_has_attribute(__unused__)
#  define __attribute_maybe_unused__ __attribute__((__unused__))
# else
#  define __attribute_maybe_unused__
# endif
#endif

#ifndef __attribute_optimization_barrier__
# if __GNUC_PREREQ(4, 0) || __glibc_has_attribute(__optimize__)
#  define __attribute_optimization_barrier__(...) \
     __asm__ __volatile__ ("" : : : "memory")
# else
#  define __attribute_optimization_barrier__(...)
# endif
#endif

/* C11 `_Generic` is available (glibc `__HAVE_GENERIC_SELECTION`). */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
# define __HAVE_GENERIC_SELECTION 1
#else
# define __HAVE_GENERIC_SELECTION 0
#endif

#if __HAVE_GENERIC_SELECTION
/* If PTR is a pointer to const, return CALL cast to type CTYPE, otherwise
   return CALL. Used by the C23 const-generic library functions (for example
   `wcschr`), which return `const` results only for `const` input. */
# define __glibc_const_generic(PTR, CTYPE, CALL)	\
  _Generic (0 ? (PTR) : (void *) 1,			\
	    const void *: (CTYPE) (CALL),		\
	    default: CALL)
#endif

/* Prevents a function from being considered for inlining and cloning
 * (glibc `misc/sys/cdefs.h`). */
#ifdef __clang__
# define __attribute_optimization_barrier__ __attribute__ ((optnone))
#else
# define __attribute_optimization_barrier__ __attribute__ ((noinline, noclone))
#endif

/* Deprecation markers (glibc `misc/sys/cdefs.h`). */
#if __GNUC_PREREQ (3, 2) || __glibc_has_attribute (__deprecated__)
# define __attribute_deprecated__ __attribute__ ((__deprecated__))
# define __attribute_deprecated_msg__(msg) __attribute__ ((__deprecated__ (msg)))
#else
# define __attribute_deprecated__
# define __attribute_deprecated_msg__(msg) __attribute_deprecated__
#endif

#endif /* _SYS_CDEFS_H */
