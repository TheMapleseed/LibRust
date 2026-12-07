/* Purelibc declarative C ABI header: <uchar.h>
 * C11 §7.28 — Unicode utilities (char16_t / char32_t conversions). */
#ifndef _UCHAR_H
#define _UCHAR_H

#include <bits/types.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* char16_t and char32_t are built-in keywords in C++ (§3.9.1); in C they are
 * typedefs introduced here (C11 §7.28). */
#ifndef __cplusplus
typedef unsigned short char16_t;
typedef unsigned int   char32_t;
#endif

/* C23 §7.28: char8_t is the UTF-8 code unit type. Exposed in C23 mode and under
 * _GNU_SOURCE, as glibc does. */
#if !defined(__cplusplus) && ((defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L) || defined(_GNU_SOURCE))
typedef unsigned char char8_t;
#endif

/* ── Multibyte ↔ char16_t ──────────────────────────────────────────────── */

/**
 * Converts one multibyte character from the multibyte string pointed to by `s`
 * (of `n` bytes) to a `char16_t` stored at `*pc16`.
 * Returns the number of bytes consumed, (size_t)-1 on encoding error,
 * (size_t)-2 if the input is an incomplete sequence, or 0 if a null character
 * was produced.
 */
size_t mbrtoc16(char16_t *pc16, const char *s, size_t n, mbstate_t *ps);

/**
 * Converts the char16_t `c16` to its multibyte representation, writing at
 * most `MB_CUR_MAX` bytes to `s`.  Returns the number of bytes written,
 * (size_t)-1 on error.
 */
size_t c16rtomb(char *s, char16_t c16, mbstate_t *ps);

/* ── Multibyte ↔ char32_t ──────────────────────────────────────────────── */

/**
 * Like `mbrtoc16` but produces a `char32_t` (always a full Unicode code point).
 */
size_t mbrtoc32(char32_t *pc32, const char *s, size_t n, mbstate_t *ps);

/**
 * Like `c16rtomb` but encodes a `char32_t`.
 */
size_t c32rtomb(char *s, char32_t c32, mbstate_t *ps);

/* C23 §7.28.3: one UTF-8 code unit per call (char8_t, see above). */
#if !defined(__cplusplus) && ((defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L) || defined(_GNU_SOURCE))
size_t mbrtoc8(char8_t *pc8, const char *s, size_t n, mbstate_t *ps);
size_t c8rtomb(char *s, char8_t c8, mbstate_t *ps);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _UCHAR_H */
