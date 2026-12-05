/* Purelibc declarative C ABI header: <strings.h> */
#ifndef _STRINGS_H
#define _STRINGS_H

#include <bits/locale_t.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int bcmp(const void *s1, const void *s2, size_t n);
void bcopy(const void *src, void *dest, size_t n);
void bzero(void *s, size_t n);
int ffs(int i);
int ffsl(long i);
int ffsll(long long i);
char *index(const char *s, int c);
char *rindex(const char *s, int c);
int strcasecmp(const char *s1, const char *s2);
int strcasecmp_l(const char *s1, const char *s2, locale_t locale);
int strncasecmp(const char *s1, const char *s2, size_t n);
int strncasecmp_l(const char *s1, const char *s2, size_t n, locale_t locale);

#ifdef __cplusplus
}
#endif

#endif /* _STRINGS_H */
