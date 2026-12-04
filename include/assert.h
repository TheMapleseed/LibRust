/* Purelibc declarative C ABI header: <assert.h> */
#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
void __assert_fail(
    const char *assertion,
    const char *file,
    unsigned int line,
    const char *function
) __attribute__((__noreturn__));
#else
void __assert_fail(
    const char *assertion,
    const char *file,
    unsigned int line,
    const char *function
);
#endif

#ifdef __cplusplus
}
#endif

#undef assert

#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
#define assert(expr) ((expr) ? (void)0 : __assert_fail(#expr, __FILE__, __LINE__, __func__))
#endif

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && \
    __STDC_VERSION__ < 202311L
#ifndef static_assert
#define static_assert _Static_assert
#endif
#endif
