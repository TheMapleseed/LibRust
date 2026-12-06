/* Legacy glibc test-skeleton adapter for purelibc runs. */
#include <support/test-driver.h>

#ifdef TEST_FUNCTION
static int legacy_test_function(void) {
    return TEST_FUNCTION;
}
#undef TEST_FUNCTION
#define TEST_FUNCTION legacy_test_function
#endif

#include <support/test-driver.c>
