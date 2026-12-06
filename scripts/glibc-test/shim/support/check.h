/* Minimal glibc-testsuite support/check.h compatible with purelibc. */
#ifndef SUPPORT_CHECK_H
#define SUPPORT_CHECK_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { EXIT_UNSUPPORTED = 77 };

int support_print_failure_impl(const char *file, int line, const char *fmt, ...);
void support_exit_failure_impl(int status, const char *file, int line, const char *fmt, ...);
void support_test_verify_impl(const char *file, int line, const char *expr);
void support_test_verify_exit_impl(int status, const char *file, int line, const char *expr);
int support_report_failure(const char *file, int line, const char *fmt, ...);
/* Marks the running test as failed; the driver exits non-zero at the end. */
void support_record_failure(void);

#define FAIL(...) support_print_failure_impl(__FILE__, __LINE__, __VA_ARGS__)
#define FAIL_RET(...) return support_print_failure_impl(__FILE__, __LINE__, __VA_ARGS__)
#define FAIL_EXIT(status, ...) \
    support_exit_failure_impl((status), __FILE__, __LINE__, __VA_ARGS__)
#define FAIL_EXIT1(...) support_exit_failure_impl(1, __FILE__, __LINE__, __VA_ARGS__)
#define FAIL_UNSUPPORTED(...) \
    support_exit_failure_impl(EXIT_UNSUPPORTED, __FILE__, __LINE__, __VA_ARGS__)

#define TEST_VERIFY(expr)                         \
    do {                                          \
        if (!(expr))                              \
            support_test_verify_impl(__FILE__, __LINE__, #expr); \
    } while (0)

#define TEST_VERIFY_EXIT(expr)                    \
    do {                                          \
        if (!(expr))                              \
            support_test_verify_exit_impl(1, __FILE__, __LINE__, #expr); \
    } while (0)

#define TEST_COMPARE(a, b)                                                  \
    do {                                                                    \
        __typeof__(a) _a = (a);                                             \
        __typeof__(b) _b = (b);                                             \
        if (_a != _b) {                                                     \
            printf("%s:%d: TEST_COMPARE failed: %s=%lld %s=%lld\n",         \
                   __FILE__, __LINE__, #a, (long long)_a, #b, (long long)_b); \
            support_report_failure(__FILE__, __LINE__, "TEST_COMPARE");    \
        }                                                                   \
    } while (0)

#define TEST_COMPARE_BLOB(left, left_len, right, right_len)                 \
    do {                                                                    \
        size_t _ll = (size_t)(left_len);                                    \
        size_t _rl = (size_t)(right_len);                                   \
        if (_ll != _rl || (_ll && memcmp((left), (right), _ll) != 0)) {      \
            printf("%s:%d: TEST_COMPARE_BLOB failed\n", __FILE__, __LINE__); \
            support_report_failure(__FILE__, __LINE__, "TEST_COMPARE_BLOB"); \
        }                                                                   \
    } while (0)

#define TEST_COMPARE_STRING(left, right)                                    \
    do {                                                                    \
        const char *_l = (left);                                            \
        const char *_r = (right);                                           \
        if ((_l == NULL) != (_r == NULL)                                    \
            || (_l && _r && strcmp(_l, _r) != 0)) {                          \
            printf("%s:%d: TEST_COMPARE_STRING failed: %s vs %s\n",         \
                   __FILE__, __LINE__,                                      \
                   _l ? _l : "(null)", _r ? _r : "(null)");                 \
            support_report_failure(__FILE__, __LINE__, "TEST_COMPARE_STRING"); \
        }                                                                   \
    } while (0)

#define TEST_COMPARE_STRING_WIDE(left, right)                               \
    do {                                                                    \
        const wchar_t *_l = (left);                                         \
        const wchar_t *_r = (right);                                        \
        if ((_l == NULL) != (_r == NULL)                                    \
            || (_l && _r && wcscmp(_l, _r) != 0)) {                          \
            printf("%s:%d: TEST_COMPARE_STRING_WIDE failed\n",              \
                   __FILE__, __LINE__);                                     \
            support_report_failure(__FILE__, __LINE__,                      \
                                   "TEST_COMPARE_STRING_WIDE");             \
        }                                                                   \
    } while (0)

#ifdef __cplusplus
}
#endif

#endif /* SUPPORT_CHECK_H */
