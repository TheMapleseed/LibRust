/* Purelibc declarative C ABI header: <wchar.h> */
#ifndef _WCHAR_H
#define _WCHAR_H

#include <bits/locale_t.h>
#include <bits/types.h>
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

long wcstol(const wchar_t *nptr, wchar_t **endptr, int base);
long long wcstoll(const wchar_t *nptr, wchar_t **endptr, int base);
unsigned long wcstoul(const wchar_t *nptr, wchar_t **endptr, int base);
unsigned long long wcstoull(const wchar_t *nptr, wchar_t **endptr, int base);
double wcstod(const wchar_t *nptr, wchar_t **endptr);
float wcstof(const wchar_t *nptr, wchar_t **endptr);
long double wcstold(const wchar_t *nptr, wchar_t **endptr);

int vswprintf(wchar_t *wcs, size_t maxlen, const wchar_t *format, va_list ap);
int swprintf(wchar_t *wcs, size_t maxlen, const wchar_t *format, ...);
int vfwprintf(FILE *stream, const wchar_t *format, va_list ap);
int fwprintf(FILE *stream, const wchar_t *format, ...);
int vwprintf(const wchar_t *format, va_list ap);
int wprintf(const wchar_t *format, ...);
int vfwscanf(FILE *stream, const wchar_t *format, va_list ap);
int fwscanf(FILE *stream, const wchar_t *format, ...);
int vwscanf(const wchar_t *format, va_list ap);
int wscanf(const wchar_t *format, ...);
int vswscanf(const wchar_t *ws, const wchar_t *format, va_list ap);
int swscanf(const wchar_t *ws, const wchar_t *format, ...);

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
