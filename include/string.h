/* Purelibc declarative C ABI header: <string.h> */
#ifndef _STRING_H
#define _STRING_H

#include <bits/locale_t.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void *memcpy(void *dest, const void *src, size_t n);
void *mempcpy(void *dest, const void *src, size_t n);
void *memccpy(void *dest, const void *src, int c, size_t n);
void *memmove(void *dest, const void *src, size_t n);
void *memset(void *s, int c, size_t n);
void explicit_bzero(void *s, size_t n);
int memcmp(const void *s1, const void *s2, size_t n);
void *memchr(const void *s, int c, size_t n);
void *memrchr(const void *s, int c, size_t n);
void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen);

size_t strlen(const char *s);
size_t strnlen(const char *s, size_t maxlen);
int strcmp(const char *s1, const char *s2);
int strncmp(const char *s1, const char *s2, size_t n);
int strcoll(const char *s1, const char *s2);
int strcoll_l(const char *s1, const char *s2, locale_t locale);
size_t strxfrm(char *dest, const char *src, size_t n);
size_t strxfrm_l(char *dest, const char *src, size_t n, locale_t locale);
int strcasecmp(const char *s1, const char *s2);
int strncasecmp(const char *s1, const char *s2, size_t n);
char *stpcpy(char *dest, const char *src);
char *strcpy(char *dest, const char *src);
char *stpncpy(char *dest, const char *src, size_t n);
char *strncpy(char *dest, const char *src, size_t n);
char *strcat(char *dest, const char *src);
char *strncat(char *dest, const char *src, size_t n);
size_t strlcpy(char *dest, const char *src, size_t size);
size_t strlcat(char *dest, const char *src, size_t size);
char *strdup(const char *s);
char *strndup(const char *s, size_t n);
char *strchr(const char *s, int c);
char *strchrnul(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strcasestr(const char *haystack, const char *needle);
size_t strspn(const char *s, const char *accept);
size_t strcspn(const char *s, const char *reject);
char *strpbrk(const char *s, const char *accept);
char *strtok(char *s, const char *delim);
char *strtok_r(char *s, const char *delim, char **saveptr);
char *strsep(char **stringp, const char *delim);
int strverscmp(const char *l, const char *r);
char *strerror(int errnum);
char *strerror_l(int errnum, locale_t locale);
int strerror_r(int errnum, char *buf, size_t buflen);
char *strsignal(int sig);

#if defined(_GNU_SOURCE)
void *rawmemchr(const void *s, int c);
void *memset_explicit(void *s, int c, size_t n);
/* glibc-internal equality-only memcmp, exported for the testsuite. */
int __memcmpeq(const void *a, const void *b, size_t n);
size_t __strlcpy_chk(char *dest, const char *src, size_t size, size_t destlen);
#endif

/* strdupa/strndupa — alloca-based duplicates (GNU extension, _GNU_SOURCE). */
#if defined(_GNU_SOURCE) || defined(_DEFAULT_SOURCE)
# ifndef strdupa
#  define strdupa(s) \
    (__extension__ ({ \
        const char *__s = (s); \
        size_t __len = __builtin_strlen(__s) + 1; \
        char *__d = (char *)__builtin_alloca(__len); \
        (char *)__builtin_memcpy(__d, __s, __len); \
    }))
# endif
# ifndef strndupa
#  define strndupa(s, n) \
    (__extension__ ({ \
        const char *__s = (s); \
        size_t __n = (n); \
        size_t __len = strnlen(__s, __n); \
        char *__d = (char *)__builtin_alloca(__len + 1); \
        __d[__len] = '\0'; \
        (char *)__builtin_memcpy(__d, __s, __len); \
    }))
# endif
char *strfry(char *s);
char *__xpg_basename(char *path);
#endif

/* Fortify drop-ins (also callable directly). */
void *__memcpy_chk(void *dest, const void *src, size_t n, size_t destlen);
void *__memmove_chk(void *dest, const void *src, size_t n, size_t destlen);
void *__memset_chk(void *s, int c, size_t n, size_t destlen);
char *__strcpy_chk(char *dest, const char *src, size_t destlen);
char *__stpcpy_chk(char *dest, const char *src, size_t destlen);
char *__strncpy_chk(char *dest, const char *src, size_t n, size_t destlen);
char *__strcat_chk(char *dest, const char *src, size_t destlen);
char *__strncat_chk(char *dest, const char *src, size_t n, size_t destlen);

#if defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0 \
    && (defined(__GNUC__) || defined(__clang__))
#  ifndef _PURELIBC_FORTIFY_STRING
#  define _PURELIBC_FORTIFY_STRING 1
/* `mem*` use whole-object size (type 0); `str*` use type 1 at level ≥2 so
 * sub-object overflows are caught (glibc `__bos` policy). */
#  define memcpy(dest, src, n) \
    __memcpy_chk(dest, src, n, __builtin_object_size(dest, 0))
#  define memmove(dest, src, n) \
    __memmove_chk(dest, src, n, __builtin_object_size(dest, 0))
#  define memset(s, c, n) \
    __memset_chk(s, c, n, __builtin_object_size(s, 0))
#  if _FORTIFY_SOURCE > 1
#    define _PURELIBC_STR_BOS(p) __builtin_object_size(p, 1)
#  else
#    define _PURELIBC_STR_BOS(p) __builtin_object_size(p, 0)
#  endif
#  define strcpy(dest, src) \
    __strcpy_chk(dest, src, _PURELIBC_STR_BOS(dest))
#  define stpcpy(dest, src) \
    __stpcpy_chk(dest, src, _PURELIBC_STR_BOS(dest))
#  define strncpy(dest, src, n) \
    __strncpy_chk(dest, src, n, _PURELIBC_STR_BOS(dest))
#  define strcat(dest, src) \
    __strcat_chk(dest, src, _PURELIBC_STR_BOS(dest))
#  define strncat(dest, src, n) \
    __strncat_chk(dest, src, n, _PURELIBC_STR_BOS(dest))
#  endif
#endif

#ifdef __cplusplus
}
#endif

#endif /* _STRING_H */
