/* Purelibc declarative C ABI header: shared locale_t definition. */
#ifndef _PURELIBC_BITS_LOCALE_T_H
#define _PURELIBC_BITS_LOCALE_T_H

#ifndef _LOCALE_T_DEFINED
#define _LOCALE_T_DEFINED
typedef struct _PURELIBC_LOCALE *locale_t;
#endif

#ifndef LC_GLOBAL_LOCALE
#define LC_GLOBAL_LOCALE ((locale_t)(-1L))
#endif

#endif /* _PURELIBC_BITS_LOCALE_T_H */
