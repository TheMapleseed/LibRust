/* Purelibc declarative C ABI header: <wchar.h> */
#ifndef _WCHAR_H
#define _WCHAR_H

#include <bits/locale_t.h>
#include <bits/types.h>
#include <features.h>
#include <sys/cdefs.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WEOF 0xffffffffU

struct tm;

int mbsinit(const mbstate_t *ps);
wint_t btowc(int c);
int wctob(wint_t c);
size_t mbrtowc(wchar_t *pwc, const char *s, size_t n, mbstate_t *ps);
size_t mbrlen(const char *s, size_t n, mbstate_t *ps);
size_t wcrtomb(char *s, wchar_t wc, mbstate_t *ps);
size_t mbsnrtowcs(wchar_t *dst, const char **src, size_t nmc, size_t len, mbstate_t *ps);
size_t mbsrtowcs(wchar_t *dst, const char **src, size_t len, mbstate_t *ps);
size_t wcsnrtombs(char *dst, const wchar_t **src, size_t nwc, size_t len, mbstate_t *ps);
size_t wcsrtombs(char *dst, const wchar_t **src, size_t len, mbstate_t *ps);

size_t wcslen(const wchar_t *s);
size_t wcsnlen(const wchar_t *s, size_t maxlen);
size_t wcslcpy(wchar_t *dst, const wchar_t *src, size_t size);
size_t wcslcat(wchar_t *dst, const wchar_t *src, size_t dstsize);
wchar_t *wcpcpy(wchar_t *dest, const wchar_t *src);
wchar_t *wcpncpy(wchar_t *dest, const wchar_t *src, size_t n);
wchar_t *wcscpy(wchar_t *dest, const wchar_t *src);
wchar_t *wcsncpy(wchar_t *dest, const wchar_t *src, size_t n);
wchar_t *wcscat(wchar_t *dest, const wchar_t *src);
wchar_t *wcsncat(wchar_t *dest, const wchar_t *src, size_t n);
int wcscmp(const wchar_t *s1, const wchar_t *s2);
int wcsncmp(const wchar_t *s1, const wchar_t *s2, size_t n);
int wcscoll(const wchar_t *s1, const wchar_t *s2);
int wcscoll_l(const wchar_t *s1, const wchar_t *s2, locale_t locale);
size_t wcsxfrm(wchar_t *dest, const wchar_t *src, size_t n);
size_t wcsxfrm_l(wchar_t *dest, const wchar_t *src, size_t n, locale_t locale);
int wcscasecmp(const wchar_t *s1, const wchar_t *s2);
int wcscasecmp_l(const wchar_t *s1, const wchar_t *s2, locale_t locale);
int wcsncasecmp(const wchar_t *s1, const wchar_t *s2, size_t n);
int wcsncasecmp_l(const wchar_t *s1, const wchar_t *s2, size_t n, locale_t locale);
wchar_t *wcsdup(const wchar_t *s);
wchar_t *wcschr(const wchar_t *wcs, wchar_t wc);
#if defined(_GNU_SOURCE)
wchar_t *wcschrnul(const wchar_t *wcs, wchar_t wc);
size_t wcsftime_l(wchar_t *wcs, size_t maxsize, const wchar_t *format, const struct tm *timeptr, locale_t locale);
#endif
wchar_t *wcsrchr(const wchar_t *wcs, wchar_t wc);
wchar_t *wcsstr(const wchar_t *haystack, const wchar_t *needle);
size_t wcsspn(const wchar_t *wcs, const wchar_t *accept);
size_t wcscspn(const wchar_t *wcs, const wchar_t *reject);
wchar_t *wcspbrk(const wchar_t *wcs, const wchar_t *accept);
wchar_t *wcstok(wchar_t *wcs, const wchar_t *delim, wchar_t **ptr);
int wcwidth(wchar_t c);
int wcswidth(const wchar_t *s, size_t n);
size_t wcsftime(wchar_t *wcs, size_t maxsize, const wchar_t *format, const struct tm *timeptr);

wchar_t *wmemcpy(wchar_t *dest, const wchar_t *src, size_t n);
wchar_t *wmemmove(wchar_t *dest, const wchar_t *src, size_t n);
wchar_t *wmemset(wchar_t *wcs, wchar_t wc, size_t n);
int wmemcmp(const wchar_t *s1, const wchar_t *s2, size_t n);
wchar_t *wmemchr(const wchar_t *s, wchar_t wc, size_t n);
/* glibc extension: like wmemcpy but returns pointer to end of dest. */
wchar_t *wmempcpy(wchar_t *dest, const wchar_t *src, size_t n);

/* Fortify helpers (glibc `bits/wchar2.h`): only with a fortify level. */
#if defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0
size_t __wcslcpy_chk(wchar_t *dst, const wchar_t *src, size_t size, size_t destlen);
size_t __wcslcat_chk(wchar_t *dst, const wchar_t *src, size_t dstsize, size_t destlen);
#endif

/* C23 const-generic wrappers (glibc `__GLIBC_USE (ISOC23)`): a `const` input
   yields a `const` result, a non-`const` input a non-`const` result. Each macro
   is defined after its prototype; the inner call is not re-expanded. */
#if __GLIBC_USE_ISOC23 && defined(__glibc_const_generic)
#define wcschr(WCS, WC) \
  __glibc_const_generic(WCS, const wchar_t *, wcschr(WCS, WC))
#define wcsrchr(WCS, WC) \
  __glibc_const_generic(WCS, const wchar_t *, wcsrchr(WCS, WC))
#define wcspbrk(WCS, ACCEPT) \
  __glibc_const_generic(WCS, const wchar_t *, wcspbrk(WCS, ACCEPT))
#define wcsstr(HAYSTACK, NEEDLE) \
  __glibc_const_generic(HAYSTACK, const wchar_t *, wcsstr(HAYSTACK, NEEDLE))
#define wmemchr(S, C, N) \
  __glibc_const_generic(S, const wchar_t *, wmemchr(S, C, N))
#endif

long wcstol(const wchar_t *nptr, wchar_t **endptr, int base);
long long wcstoll(const wchar_t *nptr, wchar_t **endptr, int base);
long long wcstoq(const wchar_t *nptr, wchar_t **endptr, int base);
unsigned long long wcstouq(const wchar_t *nptr, wchar_t **endptr, int base);
unsigned long wcstoul(const wchar_t *nptr, wchar_t **endptr, int base);
unsigned long long wcstoull(const wchar_t *nptr, wchar_t **endptr, int base);
long __isoc23_wcstol(const wchar_t *nptr, wchar_t **endptr, int base);
long long __isoc23_wcstoll(const wchar_t *nptr, wchar_t **endptr, int base);
unsigned long __isoc23_wcstoul(const wchar_t *nptr, wchar_t **endptr, int base);
unsigned long long __isoc23_wcstoull(const wchar_t *nptr, wchar_t **endptr, int base);
#if defined(_GNU_SOURCE)
long __isoc23_wcstol_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
unsigned long __isoc23_wcstoul_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
long long __isoc23_wcstoll_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
unsigned long long __isoc23_wcstoull_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
#endif
#if __GLIBC_USE_C23_STRTOL
#define wcstol __isoc23_wcstol
#define wcstoll __isoc23_wcstoll
#define wcstoul __isoc23_wcstoul
#define wcstoull __isoc23_wcstoull
/* BSD aliases of wcstoll/wcstoull follow the same C23 binary-prefix rules. */
#define wcstoq __isoc23_wcstoll
#define wcstouq __isoc23_wcstoull
#if defined(_GNU_SOURCE)
#define wcstol_l __isoc23_wcstol_l
#define wcstoul_l __isoc23_wcstoul_l
#define wcstoll_l __isoc23_wcstoll_l
#define wcstoull_l __isoc23_wcstoull_l
#endif
#endif
double wcstod(const wchar_t *nptr, wchar_t **endptr);
float wcstof(const wchar_t *nptr, wchar_t **endptr);
#if defined(_GNU_SOURCE)
float wcstof32(const wchar_t *nptr, wchar_t **endptr);
double wcstof64(const wchar_t *nptr, wchar_t **endptr);
double wcstof32x(const wchar_t *nptr, wchar_t **endptr);
long int wcstol_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
unsigned long int wcstoul_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
long long int wcstoll_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
unsigned long long int wcstoull_l(const wchar_t *nptr, wchar_t **endptr, int base, locale_t loc);
#endif
long double wcstold(const wchar_t *nptr, wchar_t **endptr);

int vswprintf(wchar_t *wcs, size_t maxlen, const wchar_t *format, va_list ap);
int swprintf(wchar_t *wcs, size_t maxlen, const wchar_t *format, ...);
int vfwprintf(FILE *stream, const wchar_t *format, va_list ap);
int fwprintf(FILE *stream, const wchar_t *format, ...);
int vwprintf(const wchar_t *format, va_list ap);
int wprintf(const wchar_t *format, ...);
/* Wide scanf family. glibc ABI: C99 and later use `__isoc99_*`; C23
 * (`_ISOC23_SOURCE`) uses `__isoc23_*`, where `%i` also accepts `0b`. Asm labels,
 * not macros, as in glibc (see <stdio.h>). */
#if __GLIBC_USE_C23_STRTOL
int vfwscanf(FILE *stream, const wchar_t *format, va_list ap) __asm__("__isoc23_vfwscanf");
int fwscanf(FILE *stream, const wchar_t *format, ...) __asm__("__isoc23_fwscanf");
int vwscanf(const wchar_t *format, va_list ap) __asm__("__isoc23_vwscanf");
int wscanf(const wchar_t *format, ...) __asm__("__isoc23_wscanf");
int vswscanf(const wchar_t *ws, const wchar_t *format, va_list ap) __asm__("__isoc23_vswscanf");
int swscanf(const wchar_t *ws, const wchar_t *format, ...) __asm__("__isoc23_swscanf");
#else
int vfwscanf(FILE *stream, const wchar_t *format, va_list ap) __asm__("__isoc99_vfwscanf");
int fwscanf(FILE *stream, const wchar_t *format, ...) __asm__("__isoc99_fwscanf");
int vwscanf(const wchar_t *format, va_list ap) __asm__("__isoc99_vwscanf");
int wscanf(const wchar_t *format, ...) __asm__("__isoc99_wscanf");
int vswscanf(const wchar_t *ws, const wchar_t *format, va_list ap) __asm__("__isoc99_vswscanf");
int swscanf(const wchar_t *ws, const wchar_t *format, ...) __asm__("__isoc99_swscanf");
#endif

/* The C99 and C23 wide scanf entry points (glibc ABI). */
int __isoc99_vfwscanf(FILE *stream, const wchar_t *format, va_list ap);
int __isoc99_fwscanf(FILE *stream, const wchar_t *format, ...);
int __isoc99_vwscanf(const wchar_t *format, va_list ap);
int __isoc99_wscanf(const wchar_t *format, ...);
int __isoc99_vswscanf(const wchar_t *ws, const wchar_t *format, va_list ap);
int __isoc99_swscanf(const wchar_t *ws, const wchar_t *format, ...);
int __isoc23_vfwscanf(FILE *stream, const wchar_t *format, va_list ap);
int __isoc23_fwscanf(FILE *stream, const wchar_t *format, ...);
int __isoc23_vwscanf(const wchar_t *format, va_list ap);
int __isoc23_wscanf(const wchar_t *format, ...);
int __isoc23_vswscanf(const wchar_t *ws, const wchar_t *format, va_list ap);
int __isoc23_swscanf(const wchar_t *ws, const wchar_t *format, ...);

FILE *open_wmemstream(wchar_t **ptr, size_t *sizeloc);
int fwide(FILE *stream, int mode);
wint_t fputwc(wchar_t wc, FILE *stream);
wint_t putwc(wchar_t wc, FILE *stream);
wint_t putwchar(wchar_t wc);
wint_t fgetwc(FILE *stream);
wint_t getwc(FILE *stream);
wint_t getwchar(void);
wint_t ungetwc(wint_t wc, FILE *stream);
int fputws(const wchar_t *ws, FILE *stream);
wchar_t *fgetws(wchar_t *ws, int n, FILE *stream);

#ifdef __cplusplus
}
#endif

#endif /* _WCHAR_H */
