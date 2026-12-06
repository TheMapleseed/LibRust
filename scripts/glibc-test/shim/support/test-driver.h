/* Minimal glibc-testsuite support/test-driver.h compatible with purelibc. */
#ifndef SUPPORT_TEST_DRIVER_H
#define SUPPORT_TEST_DRIVER_H

#ifdef __cplusplus
extern "C" {
#endif

struct test_config {
    void (*prepare_function)(int argc, char **argv);
    int (*test_function)(void);
    int (*test_function_argv)(int argc, char **argv);
    void (*cleanup_function)(void);
    void (*cmdline_function)(int);
    const void *options;
    int timeout;
    int expected_status;
    int expected_signal;
    char no_mallopt;
    char no_setvbuf;
    char run_command_mode;
    const char *optstring;
    int test_in_thread;
    int (*test_in_thread_wrapper)(int, char **, const struct test_config *);
};

enum {
    DEFAULT_TIMEOUT = 20,
    OPT_DIRECT = 1000,
    OPT_TESTDIR,
    TEST_THREAD_MAIN = 1,
    TEST_THREAD_WORKER = 2
};

#ifndef EXIT_UNSUPPORTED
#define EXIT_UNSUPPORTED 77
#endif

#define TEST_DEFAULT_OPTIONS \
    { "verbose", no_argument, NULL, 'v' }, \
    { "direct", no_argument, NULL, OPT_DIRECT }, \
    { "test-dir", required_argument, NULL, OPT_TESTDIR },

extern const char *test_dir;
extern unsigned int test_verbose;

#define verbose_printf(...)       \
    do {                          \
        if (test_verbose > 0)     \
            printf(__VA_ARGS__);  \
    } while (0)

int support_test_main(int argc, char **argv, const struct test_config *);

#ifdef __cplusplus
}
#endif

#endif /* SUPPORT_TEST_DRIVER_H */
