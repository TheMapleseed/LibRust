/* Purelibc declarative C ABI header: <tgmath.h> */
#ifndef _TGMATH_H
#define _TGMATH_H

#include <complex.h>
#include <math.h>

#define __TG_FLT(t) (__builtin_types_compatible_p(t, float))
#define __TG_DBL(t) (__builtin_types_compatible_p(t, double))
#define __TG_LDBL(t) (__builtin_types_compatible_p(t, long double))
#define __TG_CFLT(t) (__builtin_types_compatible_p(t, float _Complex))
#define __TG_CDBL(t) (__builtin_types_compatible_p(t, double _Complex))
#define __TG_CLDBL(t) (__builtin_types_compatible_p(t, long double _Complex))

#define __TG_PROM(x) \
    __typeof__( \
        __builtin_choose_expr(__TG_CLDBL(__typeof__(x)), (long double _Complex)0, \
        __builtin_choose_expr(__TG_CDBL(__typeof__(x)), (double _Complex)0, \
        __builtin_choose_expr(__TG_CFLT(__typeof__(x)), (float _Complex)0, \
        __builtin_choose_expr(__TG_LDBL(__typeof__(x)), (long double)0, \
        __builtin_choose_expr(__TG_FLT(__typeof__(x)), (float)0, (double)0))))))

#define __TG_PROM2(x, y) __typeof__((__TG_PROM(x))0 + (__TG_PROM(y))0)
#define __TG_PROM3(x, y, z) __typeof__((__TG_PROM(x))0 + (__TG_PROM(y))0 + (__TG_PROM(z))0)

#define __TG_REAL_FN1(fn, t) \
    __builtin_choose_expr(__TG_LDBL(t), fn##l, \
    __builtin_choose_expr(__TG_FLT(t), fn##f, fn))

#define __TG_RC_FN(rfn, cfn, t) \
    __builtin_choose_expr(__TG_CLDBL(t), cfn##l, \
    __builtin_choose_expr(__TG_CDBL(t), cfn, \
    __builtin_choose_expr(__TG_CFLT(t), cfn##f, \
    __builtin_choose_expr(__TG_LDBL(t), rfn##l, \
    __builtin_choose_expr(__TG_FLT(t), rfn##f, rfn)))))

#define __TG_C_FN(cfn, t) \
    __builtin_choose_expr(__TG_CLDBL(t) || __TG_LDBL(t), cfn##l, \
    __builtin_choose_expr(__TG_CFLT(t) || __TG_FLT(t), cfn##f, cfn))

#define acos(x) (__extension__ (__TG_RC_FN(acos, cacos, __TG_PROM(x)))(x))
#define asin(x) (__extension__ (__TG_RC_FN(asin, casin, __TG_PROM(x)))(x))
#define atan(x) (__extension__ (__TG_RC_FN(atan, catan, __TG_PROM(x)))(x))
#define acosh(x) (__extension__ (__TG_RC_FN(acosh, cacosh, __TG_PROM(x)))(x))
#define asinh(x) (__extension__ (__TG_RC_FN(asinh, casinh, __TG_PROM(x)))(x))
#define atanh(x) (__extension__ (__TG_RC_FN(atanh, catanh, __TG_PROM(x)))(x))
#define cos(x) (__extension__ (__TG_RC_FN(cos, ccos, __TG_PROM(x)))(x))
#define sin(x) (__extension__ (__TG_RC_FN(sin, csin, __TG_PROM(x)))(x))
#define tan(x) (__extension__ (__TG_RC_FN(tan, ctan, __TG_PROM(x)))(x))
#define cosh(x) (__extension__ (__TG_RC_FN(cosh, ccosh, __TG_PROM(x)))(x))
#define sinh(x) (__extension__ (__TG_RC_FN(sinh, csinh, __TG_PROM(x)))(x))
#define tanh(x) (__extension__ (__TG_RC_FN(tanh, ctanh, __TG_PROM(x)))(x))
#define exp(x) (__extension__ (__TG_RC_FN(exp, cexp, __TG_PROM(x)))(x))
#define log(x) (__extension__ (__TG_RC_FN(log, clog, __TG_PROM(x)))(x))
#define pow(x, y) (__extension__ (__TG_RC_FN(pow, cpow, __TG_PROM2(x, y)))((x), (y)))
#define sqrt(x) (__extension__ (__TG_RC_FN(sqrt, csqrt, __TG_PROM(x)))(x))
#define fabs(x) (__extension__ (__TG_RC_FN(fabs, cabs, __TG_PROM(x)))(x))

#define atan2(y, x) (__extension__ (__TG_REAL_FN1(atan2, __TG_PROM2(y, x)))((y), (x)))
#define cbrt(x) (__extension__ (__TG_REAL_FN1(cbrt, __TG_PROM(x)))(x))
#define ceil(x) (__extension__ (__TG_REAL_FN1(ceil, __TG_PROM(x)))(x))
#define copysign(x, y) (__extension__ (__TG_REAL_FN1(copysign, __TG_PROM2(x, y)))((x), (y)))
#define erf(x) (__extension__ (__TG_REAL_FN1(erf, __TG_PROM(x)))(x))
#define erfc(x) (__extension__ (__TG_REAL_FN1(erfc, __TG_PROM(x)))(x))
#define exp2(x) (__extension__ (__TG_REAL_FN1(exp2, __TG_PROM(x)))(x))
#define expm1(x) (__extension__ (__TG_REAL_FN1(expm1, __TG_PROM(x)))(x))
#define fdim(x, y) (__extension__ (__TG_REAL_FN1(fdim, __TG_PROM2(x, y)))((x), (y)))
#define floor(x) (__extension__ (__TG_REAL_FN1(floor, __TG_PROM(x)))(x))
#define fma(x, y, z) (__extension__ (__TG_REAL_FN1(fma, __TG_PROM3(x, y, z)))((x), (y), (z)))
#define fmax(x, y) (__extension__ (__TG_REAL_FN1(fmax, __TG_PROM2(x, y)))((x), (y)))
#define fmin(x, y) (__extension__ (__TG_REAL_FN1(fmin, __TG_PROM2(x, y)))((x), (y)))
#define fmod(x, y) (__extension__ (__TG_REAL_FN1(fmod, __TG_PROM2(x, y)))((x), (y)))
#define frexp(x, exp) (__extension__ (__TG_REAL_FN1(frexp, __TG_PROM(x)))((x), (exp)))
#define hypot(x, y) (__extension__ (__TG_REAL_FN1(hypot, __TG_PROM2(x, y)))((x), (y)))
#define ilogb(x) (__extension__ (__TG_REAL_FN1(ilogb, __TG_PROM(x)))(x))
#define ldexp(x, exp) (__extension__ (__TG_REAL_FN1(ldexp, __TG_PROM(x)))((x), (exp)))
#define lgamma(x) (__extension__ (__TG_REAL_FN1(lgamma, __TG_PROM(x)))(x))
#define llrint(x) (__extension__ (__TG_REAL_FN1(llrint, __TG_PROM(x)))(x))
#define llround(x) (__extension__ (__TG_REAL_FN1(llround, __TG_PROM(x)))(x))
#define log10(x) (__extension__ (__TG_REAL_FN1(log10, __TG_PROM(x)))(x))
#define log1p(x) (__extension__ (__TG_REAL_FN1(log1p, __TG_PROM(x)))(x))
#define log2(x) (__extension__ (__TG_REAL_FN1(log2, __TG_PROM(x)))(x))
#define logb(x) (__extension__ (__TG_REAL_FN1(logb, __TG_PROM(x)))(x))
#define lrint(x) (__extension__ (__TG_REAL_FN1(lrint, __TG_PROM(x)))(x))
#define lround(x) (__extension__ (__TG_REAL_FN1(lround, __TG_PROM(x)))(x))
#define nearbyint(x) (__extension__ (__TG_REAL_FN1(nearbyint, __TG_PROM(x)))(x))
#define nextafter(x, y) (__extension__ (__TG_REAL_FN1(nextafter, __TG_PROM2(x, y)))((x), (y)))
#define nexttoward(x, y) (__extension__ (__TG_REAL_FN1(nexttoward, __TG_PROM(x)))((x), (y)))
#define remainder(x, y) (__extension__ (__TG_REAL_FN1(remainder, __TG_PROM2(x, y)))((x), (y)))
#define remquo(x, y, quo) (__extension__ (__TG_REAL_FN1(remquo, __TG_PROM2(x, y)))((x), (y), (quo)))
#define rint(x) (__extension__ (__TG_REAL_FN1(rint, __TG_PROM(x)))(x))
#define round(x) (__extension__ (__TG_REAL_FN1(round, __TG_PROM(x)))(x))
#define scalbln(x, n) (__extension__ (__TG_REAL_FN1(scalbln, __TG_PROM(x)))((x), (n)))
#define scalbn(x, n) (__extension__ (__TG_REAL_FN1(scalbn, __TG_PROM(x)))((x), (n)))
#define tgamma(x) (__extension__ (__TG_REAL_FN1(tgamma, __TG_PROM(x)))(x))
#define trunc(x) (__extension__ (__TG_REAL_FN1(trunc, __TG_PROM(x)))(x))

#define carg(z) (__extension__ (__TG_C_FN(carg, __TG_PROM(z)))(z))
#define cimag(z) (__extension__ (__TG_C_FN(cimag, __TG_PROM(z)))(z))
#define conj(z) (__extension__ (__TG_C_FN(conj, __TG_PROM(z)))(z))
#define cproj(z) (__extension__ (__TG_C_FN(cproj, __TG_PROM(z)))(z))
#define creal(z) (__extension__ (__TG_C_FN(creal, __TG_PROM(z)))(z))

#endif /* _TGMATH_H */
