/* Purelibc declarative C ABI header: <locale.h> */
#ifndef _LOCALE_H
#define _LOCALE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LC_CTYPE 0
#define LC_NUMERIC 1
#define LC_TIME 2
#define LC_COLLATE 3
#define LC_MONETARY 4
#define LC_MESSAGES 5
#define LC_ALL 6
#define LC_PAPER 7
#define LC_NAME 8
#define LC_ADDRESS 9
#define LC_TELEPHONE 10
#define LC_MEASUREMENT 11
#define LC_IDENTIFICATION 12

#define LC_CTYPE_MASK (1U << LC_CTYPE)
#define LC_NUMERIC_MASK (1U << LC_NUMERIC)
#define LC_TIME_MASK (1U << LC_TIME)
#define LC_COLLATE_MASK (1U << LC_COLLATE)
#define LC_MONETARY_MASK (1U << LC_MONETARY)
#define LC_MESSAGES_MASK (1U << LC_MESSAGES)
#define LC_ALL_MASK 0x1fbfU

typedef struct _PURELIBC_LOCALE *locale_t;
#define LC_GLOBAL_LOCALE ((locale_t)(-1L))

struct lconv {
    char *decimal_point;
    char *thousands_sep;
    char *grouping;
    char *int_curr_symbol;
    char *currency_symbol;
    char *mon_decimal_point;
    char *mon_thousands_sep;
    char *mon_grouping;
    char *positive_sign;
    char *negative_sign;
    char int_frac_digits;
    char frac_digits;
    char p_cs_precedes;
    char p_sep_by_space;
    char n_cs_precedes;
    char n_sep_by_space;
    char p_sign_posn;
    char n_sign_posn;
    char int_p_cs_precedes;
    char int_p_sep_by_space;
    char int_n_cs_precedes;
    char int_n_sep_by_space;
    char int_p_sign_posn;
    char int_n_sign_posn;
};

char *setlocale(int category, const char *locale);
struct lconv *localeconv(void);
locale_t newlocale(int category_mask, const char *locale, locale_t base);
locale_t duplocale(locale_t locobj);
locale_t uselocale(locale_t newloc);
void freelocale(locale_t locobj);

#ifdef __cplusplus
}
#endif

#endif /* _LOCALE_H */
