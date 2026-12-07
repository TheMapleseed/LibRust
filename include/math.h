/* Purelibc declarative C ABI header: <math.h> */
#ifndef _MATH_H
#define _MATH_H

#ifdef __cplusplus
extern "C" {
#endif

typedef float float_t;
typedef double double_t;

#define M_E 2.7182818284590452354
#define M_LOG2E 1.4426950408889634074
#define M_LOG10E 0.43429448190325182765
#define M_LN2 0.69314718055994530942
#define M_LN10 2.30258509299404568402
#define M_PI 3.14159265358979323846
#define M_PI_2 1.57079632679489661923
#define M_PI_4 0.78539816339744830962
#define M_1_PI 0.31830988618379067154
#define M_2_PI 0.63661977236758134308
#define M_2_SQRTPI 1.12837916709551257390
#define M_SQRT2 1.41421356237309504880
#define M_SQRT1_2 0.70710678118654752440

#define MAXFLOAT 3.40282347e+38F
#define HUGE_VAL (__builtin_huge_val())
#define HUGE_VALF (__builtin_huge_valf())
#define HUGE_VALL (__builtin_huge_vall())
#define INFINITY (__builtin_inff())
#define NAN (__builtin_nanf(""))

#define FP_NAN 0
#define FP_INFINITE 1
#define FP_ZERO 2
#define FP_SUBNORMAL 3
#define FP_NORMAL 4

#define FP_ILOGB0 (-2147483647 - 1)
#define FP_ILOGBNAN (-2147483647 - 1)

#define MATH_ERRNO 1
#define MATH_ERREXCEPT 2
#define math_errhandling 2

#define fpclassify(x) __builtin_fpclassify(FP_NAN, FP_INFINITE, FP_NORMAL, FP_SUBNORMAL, FP_ZERO, x)
#define isfinite(x) __builtin_isfinite(x)
#define isinf(x) __builtin_isinf(x)
#define isnan(x) __builtin_isnan(x)
#define isnormal(x) (__builtin_fpclassify(FP_NAN, FP_INFINITE, FP_NORMAL, FP_SUBNORMAL, FP_ZERO, x) == FP_NORMAL)
#define signbit(x) __builtin_signbit(x)

#define isgreater(x, y) __builtin_isgreater((x), (y))
#define isgreaterequal(x, y) __builtin_isgreaterequal((x), (y))
#define isless(x, y) __builtin_isless((x), (y))
#define islessequal(x, y) __builtin_islessequal((x), (y))
#define islessgreater(x, y) __builtin_islessgreater((x), (y))
#define isunordered(x, y) __builtin_isunordered((x), (y))

extern int signgam;

double fabs(double x);
float fabsf(float x);
long double fabsl(long double x);
double copysign(double x, double y);
float copysignf(float x, float y);
long double copysignl(long double x, long double y);
#if defined(_GNU_SOURCE) || defined(__STDC_WANT_IEC_60559_TYPES_EXT__)
/* TS 18661-3 names. `_Float32`/`_Float64`/`_Float32x`/`_Float64x` have the same
   ABI as `float`/`double`/`double`/`long double` on these targets. */
float copysignf32(float x, float y);
double copysignf64(double x, double y);
double copysignf32x(double x, double y);
long double copysignf64x(long double x, long double y);
#endif
double sqrt(double x);
float sqrtf(float x);
long double sqrtl(long double x);
double cbrt(double x);
float cbrtf(float x);
long double cbrtl(long double x);
double fmod(double x, double y);
float fmodf(float x, float y);
long double fmodl(long double x, long double y);
double floor(double x);
float floorf(float x);
long double floorl(long double x);
double ceil(double x);
float ceilf(float x);
long double ceill(long double x);
double trunc(double x);
float truncf(float x);
long double truncl(long double x);
double round(double x);
float roundf(float x);
long double roundl(long double x);
double roundeven(double x);
float roundevenf(float x);
double rint(double x);
float rintf(float x);
long double rintl(long double x);
double nearbyint(double x);
float nearbyintf(float x);
long double nearbyintl(long double x);
long lrint(double x);
long lrintf(float x);
long lrintl(long double x);
long long llrint(double x);
long long llrintf(float x);
long long llrintl(long double x);
long lround(double x);
long lroundf(float x);
long lroundl(long double x);
long long llround(double x);
long long llroundf(float x);
long long llroundl(long double x);
double fdim(double x, double y);
float fdimf(float x, float y);
long double fdiml(long double x, long double y);
double fmax(double x, double y);
float fmaxf(float x, float y);
long double fmaxl(long double x, long double y);
double fmin(double x, double y);
float fminf(float x, float y);
long double fminl(long double x, long double y);
double fma(double x, double y, double z);
float fmaf(float x, float y, float z);
long double fmal(long double x, long double y, long double z);
double remainder(double x, double y);
float remainderf(float x, float y);
long double remainderl(long double x, long double y);
double remquo(double x, double y, int *quo);
float remquof(float x, float y, int *quo);
long double remquol(long double x, long double y, int *quo);
double scalbn(double x, int n);
float scalbnf(float x, int n);
long double scalbnl(long double x, int n);
double scalbln(double x, long n);
float scalblnf(float x, long n);
long double scalblnl(long double x, long n);
double ldexp(double x, int exp);
float ldexpf(float x, int exp);
long double ldexpl(long double x, int exp);
double frexp(double x, int *exp);
float frexpf(float x, int *exp);
long double frexpl(long double x, int *exp);
double modf(double x, double *iptr);
float modff(float x, float *iptr);
long double modfl(long double x, long double *iptr);
int ilogb(double x);
int ilogbf(float x);
int ilogbl(long double x);
double logb(double x);
float logbf(float x);
long double logbl(long double x);
double nextafter(double x, double y);
float nextafterf(float x, float y);
long double nextafterl(long double x, long double y);
double nexttoward(double x, long double y);
float nexttowardf(float x, long double y);
long double nexttowardl(long double x, long double y);
double nan(const char *tagp);
float nanf(const char *tagp);
long double nanl(const char *tagp);
double sin(double x);
float sinf(float x);
long double sinl(long double x);
double cos(double x);
float cosf(float x);
long double cosl(long double x);
double tan(double x);
float tanf(float x);
long double tanl(long double x);
double atan(double x);
float atanf(float x);
long double atanl(long double x);
double atan2(double y, double x);
float atan2f(float y, float x);
long double atan2l(long double y, long double x);
double asin(double x);
float asinf(float x);
long double asinl(long double x);
double acos(double x);
float acosf(float x);
long double acosl(long double x);
double exp(double x);
float expf(float x);
long double expl(long double x);
double exp2(double x);
float exp2f(float x);
long double exp2l(long double x);
double expm1(double x);
float expm1f(float x);
long double expm1l(long double x);
double log(double x);
float logf(float x);
long double logl(long double x);
double log2(double x);
float log2f(float x);
long double log2l(long double x);
double log10(double x);
float log10f(float x);
long double log10l(long double x);
double log1p(double x);
float log1pf(float x);
long double log1pl(long double x);
double pow(double x, double y);
float powf(float x, float y);
long double powl(long double x, long double y);
double sinh(double x);
float sinhf(float x);
long double sinhl(long double x);
double cosh(double x);
float coshf(float x);
long double coshl(long double x);
double tanh(double x);
float tanhf(float x);
long double tanhl(long double x);
double asinh(double x);
float asinhf(float x);
long double asinhl(long double x);
double acosh(double x);
float acoshf(float x);
long double acoshl(long double x);
double atanh(double x);
float atanhf(float x);
long double atanhl(long double x);
double hypot(double x, double y);
float hypotf(float x, float y);
long double hypotl(long double x, long double y);
double erf(double x);
float erff(float x);
long double erfl(long double x);
double erfc(double x);
float erfcf(float x);
long double erfcl(long double x);
double lgamma_r(double x, int *signp);
float lgammaf_r(float x, int *signp);
double lgamma(double x);
float lgammaf(float x);
long double lgammal(long double x);
double tgamma(double x);
float tgammaf(float x);
long double tgammal(long double x);

double j0(double x);
double j1(double x);
double jn(int n, double x);
double y0(double x);
double y1(double x);
double yn(int n, double x);
float j0f(float x);
float j1f(float x);
float jnf(int n, float x);
float y0f(float x);
float y1f(float x);
float ynf(int n, float x);
double scalb(double x, double exp);
float scalbf(float x, float exp);

/* C23 issignaling(x): true for a signaling NaN, false otherwise.
 *
 * GCC 12 has no __builtin_issignaling, so the quiet bit is tested directly.
 * The arguments are dispatched by type so no conversion quiets an sNaN.
 * Little-endian layouts only (x86-64 and AArch64 are both little-endian). */
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "issignaling: little-endian layouts only"
#endif
#include <float.h>
static __inline__ int __purelibc_issignaling_f(float x) {
    unsigned int u;
    __builtin_memcpy(&u, &x, sizeof u);
    return ((u & 0x7f800000u) == 0x7f800000u) && (u & 0x007fffffu) && !(u & 0x00400000u);
}
static __inline__ int __purelibc_issignaling_d(double x) {
    unsigned long long u;
    __builtin_memcpy(&u, &x, sizeof u);
    return ((u >> 52) & 0x7ffu) == 0x7ffu && (u & 0x000fffffffffffffull) && !(u & (1ull << 51));
}
static __inline__ int __purelibc_issignaling_ld(long double x) {
#if LDBL_MANT_DIG == 64
    /* x87 extended: 64-bit significand with explicit integer bit 63, quiet bit 62. */
    unsigned long long sig;
    unsigned short se;
    __builtin_memcpy(&sig, &x, sizeof sig);
    __builtin_memcpy(&se, (const char *)&x + 8, sizeof se);
    return ((se & 0x7fffu) == 0x7fffu) && (sig & (1ull << 63)) && !(sig & (1ull << 62))
        && (sig & ((1ull << 62) - 1));
#elif LDBL_MANT_DIG == 113
    /* IEEE binary128: 112-bit fraction, quiet bit 111 (bit 47 of the high word). */
    unsigned long long lo, hi;
    __builtin_memcpy(&lo, &x, sizeof lo);
    __builtin_memcpy(&hi, (const char *)&x + 8, sizeof hi);
    return (((hi >> 48) & 0x7fffu) == 0x7fffu) && ((hi & 0x0000ffffffffffffull) || lo)
        && !(hi & (1ull << 47));
#else
    double d = (double)x;
    return __purelibc_issignaling_d(d);
#endif
}
#define issignaling(x)                                   \
    _Generic((x),                                        \
        float: __purelibc_issignaling_f,                 \
        double: __purelibc_issignaling_d,                \
        default: __purelibc_issignaling_ld)(x)

#ifdef _GNU_SOURCE
double drem(double x, double y);
float dremf(float x, float y);
double exp10(double x);
float exp10f(float x);
long double exp10l(long double x);
double pow10(double x);
float pow10f(float x);
long double pow10l(long double x);
void sincos(double x, double *sinp, double *cosp);
void sincosf(float x, float *sinp, float *cosp);
void sincosl(long double x, long double *sinp, long double *cosp);
long double lgammal_r(long double x, int *signp);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _MATH_H */
