/* Legacy glibc test-skeleton adapter for purelibc runs.
 *
 * Mirrors upstream glibc test-skeleton.c: TEST_FUNCTION is an expression
 * (for example `do_test ()`), PREPARE/CLEANUP_HANDLER/CMDLINE_* are
 * rewritten into the names support/test-driver.c expects, and when
 * TEST_FUNCTION is absent the entry point is `do_test (argc, argv)`.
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

#include <support/support.h>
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

/* PREPARE is a function-like macro in legacy tests
   (`#define PREPARE(argc, argv) do_prepare ()`). Wrap it into a real
   function name for support/test-driver.c. */
#ifdef PREPARE
static void
legacy_prepare_function (int argc __attribute__ ((unused)),
			 char **argv __attribute__ ((unused)))
{
  PREPARE (argc, argv);
}
# undef PREPARE
# define PREPARE legacy_prepare_function
#endif

#ifdef CLEANUP_HANDLER
static void
legacy_cleanup_handler_function (void)
{
  CLEANUP_HANDLER;
}
# undef CLEANUP_HANDLER
# define CLEANUP_HANDLER legacy_cleanup_handler_function
#endif

#ifdef CMDLINE_PROCESS
static void
legacy_cmdline_process_function (int c)
{
  switch (c)
    {
      CMDLINE_PROCESS
    }
}
# undef CMDLINE_PROCESS
# define CMDLINE_PROCESS legacy_cmdline_process_function
#endif

#include <support/test-driver.c>
