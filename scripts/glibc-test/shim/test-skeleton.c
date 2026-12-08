/* Legacy glibc test-skeleton adapter for purelibc runs.
 *
 * Mirrors upstream glibc test-skeleton.c: TEST_FUNCTION is an expression
 * (for example `do_test ()`), and when it is absent the entry point is
 * `do_test (argc, argv)`. Tests that call this skeleton run through the
 * argv entry point; tests that include support/test-driver.c directly keep
 * the no-argument `do_test` fallback in test-driver.c.
 */
/* The same standard includes as upstream test-skeleton.c: many tests rely on
 * them without including these headers themselves. */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <paths.h>
#include <search.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/param.h>
#include <time.h>

#include <support/temp_file.h>
#include <support/test-driver.h>

#ifndef TEST_FUNCTION_ARGV
# ifdef TEST_FUNCTION
static int
legacy_test_function (int argc __attribute__ ((unused)),
                      char **argv __attribute__ ((unused)))
{
  return TEST_FUNCTION;
}
#  undef TEST_FUNCTION
# else
extern int do_test (int argc, char **argv);

static int
legacy_test_function (int argc, char **argv)
{
  return do_test (argc, argv);
}
# endif
# define TEST_FUNCTION_ARGV legacy_test_function
#endif

#include <support/test-driver.c>
