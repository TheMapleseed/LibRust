/* Purelibc declarative C ABI header: <monetary.h> */
#ifndef _MONETARY_H
#define _MONETARY_H

#include <bits/locale_t.h>
#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

ssize_t strfmon(char *restrict s, size_t maxsize, const char *restrict format, ...);
ssize_t strfmon_l(char *restrict s, size_t maxsize, locale_t locale, const char *restrict format, ...);

#ifdef __cplusplus
}
#endif

#endif /* _MONETARY_H */
