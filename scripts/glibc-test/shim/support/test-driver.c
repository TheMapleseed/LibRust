/* Drop-in replacement for glibc <support/test-driver.c> for purelibc runs. */
#include <string.h>
#include "test-driver.h"

#ifdef TEST_HUGETLB
/* Unsupported under purelibc harness — mark unsupported. */
#include "check.h"
#endif

int main(int argc, char **argv) {
    struct test_config test_config;
    memset(&test_config, 0, sizeof(test_config));

#ifdef TEST_FUNCTION_ARGV
    test_config.test_function_argv = TEST_FUNCTION_ARGV;
#elif defined(TEST_FUNCTION)
    test_config.test_function = TEST_FUNCTION;
#else
    extern int do_test(void);
    test_config.test_function = do_test;
#endif

#ifdef PREPARE
    test_config.prepare_function = PREPARE;
#endif
#ifdef CLEANUP_HANDLER
    test_config.cleanup_function = CLEANUP_HANDLER;
#endif
#ifdef EXPECTED_SIGNAL
    test_config.expected_signal = EXPECTED_SIGNAL;
#endif
#ifdef EXPECTED_STATUS
    test_config.expected_status = EXPECTED_STATUS;
#endif
#ifdef TIMEOUT
    test_config.timeout = TIMEOUT;
#endif
#ifdef TEST_NO_MALLOPT
    test_config.no_mallopt = 1;
#endif

#ifdef TEST_HUGETLB
    FAIL_UNSUPPORTED("hugetlb variants not run under purelibc harness");
#endif

    return support_test_main(argc, argv, &test_config);
}
