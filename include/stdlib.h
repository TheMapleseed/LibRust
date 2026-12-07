/* Purelibc declarative C ABI header: <stdlib.h> */
#ifndef _STDLIB_H
#define _STDLIB_H

#include <bits/locale_t.h>
#include <bits/waitstatus.h>
#include <features.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/cdefs.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EXIT_SUCCESS 0
#define EXIT_FAILURE 1
#define RAND_MAX 2147483647
size_t __ctype_get_mb_cur_max(void);
#define MB_CUR_MAX (__ctype_get_mb_cur_max())

typedef struct {
    int quot;
    int rem;
} div_t;

typedef struct {
    long quot;
    long rem;
} ldiv_t;

typedef struct {
    long long quot;
    long long rem;
} lldiv_t;

void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void *reallocarray(void *ptr, size_t nmemb, size_t size);
void free(void *ptr);
void *aligned_alloc(size_t alignment, size_t size);
int posix_memalign(void **memptr, size_t alignment, size_t size);
void *memalign(size_t alignment, size_t size);

int atexit(void (*function)(void));
int __cxa_atexit(void (*func)(void *), void *arg, void *dso_handle);
void __cxa_finalize(void *dso);
/* Run FUNC(OBJ) when the calling thread exits; DSO_HANDLE is the caller's __dso_handle. */
int __cxa_thread_atexit_impl(void (*func)(void *), void *obj, void *dso_handle);
int at_quick_exit(void (*function)(void));
int __cxa_at_quick_exit(void (*func)(void *), void *arg, void *dso_handle);
int on_exit(void (*function)(int, void *), void *arg);
#if defined(__GNUC__) || defined(__clang__)
void exit(int status) __attribute__((__noreturn__));
void _Exit(int status) __attribute__((__noreturn__));
void quick_exit(int status) __attribute__((__noreturn__));
void abort(void) __attribute__((__noreturn__));
#else
void exit(int status);
void _Exit(int status);
void quick_exit(int status);
void abort(void);
#endif

char *getenv(const char *name);
char *secure_getenv(const char *name);
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int putenv(char *string);
int clearenv(void);

int abs(int j);
long labs(long j);
long long llabs(long long j);
unsigned int uabs(int j);
unsigned long ulabs(long j);
unsigned long long ullabs(long long j);
uintmax_t umaxabs(intmax_t j);
intmax_t imaxabs(intmax_t j);
div_t div(int numer, int denom);
ldiv_t ldiv(long numer, long denom);
lldiv_t lldiv(long long numer, long long denom);
#ifndef __imaxdiv_t_defined
# define __imaxdiv_t_defined 1
typedef struct { intmax_t quot; intmax_t rem; } imaxdiv_t;
#endif
imaxdiv_t imaxdiv(intmax_t numer, intmax_t denom);

int atoi(const char *nptr);
long atol(const char *nptr);
long long atoll(const char *nptr);
double atof(const char *nptr);
long strtol(const char *nptr, char **endptr, int base);
unsigned long strtoul(const char *nptr, char **endptr, int base);
long long strtoll(const char *nptr, char **endptr, int base);
unsigned long long strtoull(const char *nptr, char **endptr, int base);
/* BSD/glibc aliases for strtoll/strtoull. */
long long strtoq(const char *nptr, char **endptr, int base);
unsigned long long strtouq(const char *nptr, char **endptr, int base);
long __isoc23_strtol(const char *nptr, char **endptr, int base);
unsigned long __isoc23_strtoul(const char *nptr, char **endptr, int base);
long long __isoc23_strtoll(const char *nptr, char **endptr, int base);
unsigned long long __isoc23_strtoull(const char *nptr, char **endptr, int base);
#if defined(_GNU_SOURCE)
long __isoc23_strtol_l(const char *nptr, char **endptr, int base, locale_t loc);
unsigned long __isoc23_strtoul_l(const char *nptr, char **endptr, int base, locale_t loc);
long long __isoc23_strtoll_l(const char *nptr, char **endptr, int base, locale_t loc);
unsigned long long __isoc23_strtoull_l(const char *nptr, char **endptr, int base, locale_t loc);
#endif
#if __GLIBC_USE_C23_STRTOL
#define strtol __isoc23_strtol
#define strtoul __isoc23_strtoul
#define strtoll __isoc23_strtoll
#define strtoull __isoc23_strtoull
/* BSD aliases of strtoll/strtoull follow the same C23 binary-prefix rules. */
#define strtoq __isoc23_strtoll
#define strtouq __isoc23_strtoull
#if defined(_GNU_SOURCE)
#define strtol_l __isoc23_strtol_l
#define strtoul_l __isoc23_strtoul_l
#define strtoll_l __isoc23_strtoll_l
#define strtoull_l __isoc23_strtoull_l
#endif
#endif
double strtod(const char *nptr, char **endptr);
float strtof(const char *nptr, char **endptr);
long double strtold(const char *nptr, char **endptr);
#if defined(_GNU_SOURCE)
float strtof32(const char *nptr, char **endptr);
double strtof64(const char *nptr, char **endptr);
double strtof32x(const char *nptr, char **endptr);
/* glibc-internal: strtof/strtod with a locale-grouping flag (see stdlib/strtod.rs). */
float __strtof_internal(const char *nptr, char **endptr, int group);
double __strtod_internal(const char *nptr, char **endptr, int group);
long double __strtold_internal(const char *nptr, char **endptr, int group);
/* Locale-explicit integer parsing (glibc strtol_l family; see stdlib/strtol.rs). */
long int strtol_l(const char *nptr, char **endptr, int base, locale_t loc);
unsigned long int strtoul_l(const char *nptr, char **endptr, int base, locale_t loc);
long long int strtoll_l(const char *nptr, char **endptr, int base, locale_t loc);
unsigned long long int strtoull_l(const char *nptr, char **endptr, int base, locale_t loc);
#endif
/* C23 §7.24.1 — strfromX: format a floating-point number to string. */
int strfromd(char *s, size_t n, const char *format, double fp);
#if defined(_GNU_SOURCE) || defined(__STDC_WANT_IEC_60559_BFP_EXT__) || defined(__STDC_WANT_IEC_60559_EXT__)
int strfromf32(char *s, size_t n, const char *format, float fp);
int strfromf64(char *s, size_t n, const char *format, double fp);
int strfromf32x(char *s, size_t n, const char *format, double fp);
#endif
int strfromf(char *s, size_t n, const char *format, float fp);
int strfroml(char *s, size_t n, const char *format, long double fp);

int rand(void);
void srand(unsigned int seed);
/* arc4random family (OpenBSD / glibc 2.36+). */
uint32_t arc4random(void);
void arc4random_buf(void *buf, size_t nbytes);
uint32_t arc4random_uniform(uint32_t upper_bound);
/* memalignment — size of alignment for returned allocations. */
size_t memalignment(const void *ptr);
int rand_r(unsigned int *seedp);
long random(void);
void srandom(unsigned int seed);
char *initstate(unsigned int seed, char *statebuf, size_t n);
char *setstate(char *state);
void srand48(long seedval);
unsigned short *seed48(unsigned short seed16v[3]);
void lcong48(unsigned short param[7]);
long lrand48(void);
long nrand48(unsigned short xsubi[3]);
long mrand48(void);
long jrand48(unsigned short xsubi[3]);
double drand48(void);
double erand48(unsigned short xsubi[3]);

/* Reentrant generators (glibc `__USE_MISC`). */
#if defined(_GNU_SOURCE) || defined(_DEFAULT_SOURCE)
struct random_data {
    int32_t *fptr;
    int32_t *rptr;
    int32_t *state;
    int rand_type;
    int rand_deg;
    int rand_sep;
    int32_t *end_ptr;
};

struct drand48_data {
    unsigned short int __x[3];
    unsigned short int __old_x[3];
    unsigned short int __c;
    unsigned short int __init;
    unsigned long long int __a;
};

int random_r(struct random_data *buf, int32_t *result);
int srandom_r(unsigned int seed, struct random_data *buf);
int initstate_r(unsigned int seed, char *statebuf, size_t statelen,
                struct random_data *buf);
int setstate_r(char *statebuf, struct random_data *buf);

int drand48_r(struct drand48_data *buffer, double *result);
int erand48_r(unsigned short int xsubi[3], struct drand48_data *buffer,
              double *result);
int lrand48_r(struct drand48_data *buffer, long int *result);
int nrand48_r(unsigned short int xsubi[3], struct drand48_data *buffer,
              long int *result);
int mrand48_r(struct drand48_data *buffer, long int *result);
int jrand48_r(unsigned short int xsubi[3], struct drand48_data *buffer,
              long int *result);
int srand48_r(long int seedval, struct drand48_data *buffer);
int seed48_r(unsigned short int seed16v[3], struct drand48_data *buffer);
int lcong48_r(unsigned short int param[7], struct drand48_data *buffer);
#endif

long a64l(const char *str64);
char *l64a(long value);
int getsubopt(char **optionp, char *const *tokens, char **valuep);
void setkey(const char *key);
int posix_openpt(int flags);
int grantpt(int fd);
int unlockpt(int fd);
char *ptsname(int fd);
int ptsname_r(int fd, char *buf, size_t buflen);
int getloadavg(double loadavg[], int nelem);

/* Comparison callback types (glibc stdlib.h). */
typedef int (*__compar_fn_t)(const void *, const void *);
#if defined(_GNU_SOURCE)
typedef __compar_fn_t comparison_fn_t;
typedef int (*__compar_d_fn_t)(const void *, const void *, void *);
#endif

void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
void qsort_r(
    void *base,
    size_t nmemb,
    size_t size,
    int (*compar)(const void *, const void *, void *),
    void *arg
);
void *bsearch(
    const void *key,
    const void *base,
    size_t nmemb,
    size_t size,
    int (*compar)(const void *, const void *)
);
/* C23: a `const` base yields a `const` result (upstream `stdlib.h`). */
#if __GLIBC_USE_ISOC23 && defined __glibc_const_generic
# define bsearch(KEY, BASE, NMEMB, SIZE, COMPAR) \
  __glibc_const_generic (BASE, const void *, \
                         bsearch (KEY, BASE, NMEMB, SIZE, COMPAR))
#endif

char *mktemp(char *template_str);
int mkstemp(char *template_str);
int mkstemp64(char *template_str);
int mkostemp(char *template_str, int flags);
int mkostemp64(char *template_str, int flags);
int mkstemps(char *template_str, int suffixlen);
int mkostemps(char *template_str, int suffixlen, int flags);
char *mkdtemp(char *template_str);
char *realpath(const char *path, char *resolved_path);
#if defined _GNU_SOURCE
char *canonicalize_file_name(const char *name);
#endif
int system(const char *command);

int mblen(const char *s, size_t n);
int mbtowc(wchar_t *pwc, const char *s, size_t n);
int wctomb(char *s, wchar_t wc);
size_t mbstowcs(wchar_t *pwcs, const char *s, size_t n);
size_t wcstombs(char *s, const wchar_t *pwcs, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* _STDLIB_H */
