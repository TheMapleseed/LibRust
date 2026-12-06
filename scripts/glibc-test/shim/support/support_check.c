/* Failure reporting for glibc tests linked against purelibc. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "check.h"

static int failures;

int support_report_failure(const char *file, int line, const char *fmt, ...) {
    (void)fmt;
    failures++;
    printf("%s:%d: failure recorded\n", file, line);
    return 1;
}

int support_print_failure_impl(const char *file, int line, const char *fmt, ...) {
    va_list ap;
    printf("%s:%d: ", file, line);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    failures++;
    return 1;
}

void support_exit_failure_impl(int status, const char *file, int line, const char *fmt, ...) {
    va_list ap;
    printf("%s:%d: ", file, line);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    if (status != EXIT_SUCCESS && status != EXIT_UNSUPPORTED)
        failures++;
    exit(status);
}

void support_test_verify_impl(const char *file, int line, const char *expr) {
    printf("%s:%d: TEST_VERIFY failed: %s\n", file, line, expr);
    failures++;
}

void support_test_verify_exit_impl(int status, const char *file, int line, const char *expr) {
    printf("%s:%d: TEST_VERIFY_EXIT failed: %s\n", file, line, expr);
    exit(status);
}

int support_failure_count(void) {
    return failures;
}

void support_record_failure(void) {
    failures++;
}
