/* Purelibc replacement for glibc string/wcsmbs test-string.h.
 * Exercises the public libc symbol once (no in-tree second IMPL). */
#ifndef _PURELIBC_TEST_STRING_H
#define _PURELIBC_TEST_STRING_H

#include <sys/cdefs.h>
#include <support/support.h>

typedef struct {
    const char *name;
    void (*fn)(void);
    long test;
} impl_t;

/* The impl section may be empty (single-implementation build): the bounds are
 * weak so an absent section yields a zero-length walk instead of a link error. */
extern impl_t __start_impls[] __attribute__((weak)), __stop_impls[] __attribute__((weak));

#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif

/* Each registration gets a unique object name so a test may register the same
 * public function more than once (glibc's generic and IFUNC variants map to it). */
#define IMPL_CONCAT2(a, b) a##b
#define IMPL_CONCAT(a, b) IMPL_CONCAT2(a, b)
#define IMPL(name, test)                                                      \
    impl_t IMPL_CONCAT(tst_##name##_, __COUNTER__)                            \
        __attribute__((section("impls"), aligned(sizeof(void *)), used)) =     \
        {__STRING(name), (void (*)(void))(name), (test)};

#ifdef TEST_MAIN

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#undef __USE_STRING_INLINES

#include <libc-misc.h>
#include <getopt.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include <error.h>
#include <errno.h>
#include <time.h>
#include <ifunc-impl-list.h>

#define GL(x) _##x
#define GLRO(x) _##x

#define TEST_FUNCTION test_main
#ifndef TIMEOUT
#define TIMEOUT (4 * 60)
#endif
#define OPT_ITERATIONS 10000
#define OPT_RANDOM 10001
#define OPT_SEED 10002

unsigned char *buf1, *buf2;
int ret, do_srandom;
unsigned int seed;
size_t page_size, buf1_size, buf2_size;

#ifndef ITERATIONS
size_t iterations = 100000;
#define ITERATIONS_OPTIONS \
    {"iterations", required_argument, NULL, OPT_ITERATIONS},
#define ITERATIONS_PROCESS          \
    case OPT_ITERATIONS:            \
        iterations = strtoul(optarg, NULL, 0); \
        break;
#define ITERATIONS iterations
#else
#define ITERATIONS_OPTIONS
#define ITERATIONS_PROCESS
#endif

#define CMDLINE_OPTIONS                                                     \
    ITERATIONS_OPTIONS{"random", no_argument, NULL, OPT_RANDOM},            \
        {"seed", required_argument, NULL, OPT_SEED},

static void __attribute__((used))
cmdline_process_function(int c)
{
    switch (c) {
        ITERATIONS_PROCESS
    case OPT_RANDOM: {
        int fdr = open("/dev/urandom", O_RDONLY);
        if (fdr < 0 || read(fdr, &seed, sizeof(seed)) != (ssize_t)sizeof(seed))
            seed = (unsigned int)time(NULL);
        if (fdr >= 0)
            close(fdr);
        do_srandom = 1;
        break;
    }
    case OPT_SEED:
        seed = (unsigned int)strtoul(optarg, NULL, 0);
        do_srandom = 1;
        break;
    }
}
#define CMDLINE_PROCESS cmdline_process_function

#define CALL(impl, ...) (*(proto_t)(impl)->fn)(__VA_ARGS__)

#define FOR_EACH_IMPL(impl, notall)                                           \
    for (impl_t *impl = __start_impls; impl < __stop_impls; ++impl)           \
        if (!(notall) || (impl)->test)

#ifndef BUF1PAGES
#define BUF1PAGES 1
#endif

#ifndef __attribute_maybe_unused__
#define __attribute_maybe_unused__ __attribute__((__unused__))
#endif

static __attribute_maybe_unused__ void
test_init(void)
{
    page_size = 2 * (size_t)getpagesize();
#ifdef MIN_PAGE_SIZE
    if (page_size < (size_t)MIN_PAGE_SIZE)
        page_size = (size_t)MIN_PAGE_SIZE;
#endif
    buf1 = mmap(0, (BUF1PAGES + 1) * page_size, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buf1 == MAP_FAILED)
        error(EXIT_FAILURE, errno, "mmap failed");
    if (mprotect(buf1 + BUF1PAGES * page_size, page_size, PROT_NONE))
        error(EXIT_FAILURE, errno, "mprotect failed");
    buf2 = mmap(0, 2 * page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON,
                -1, 0);
    if (buf2 == MAP_FAILED)
        error(EXIT_FAILURE, errno, "mmap failed");
    if (mprotect(buf2 + page_size, page_size, PROT_NONE))
        error(EXIT_FAILURE, errno, "mprotect failed");
    if (do_srandom) {
        printf("Setting seed to 0x%x\n", seed);
        srandom(seed);
    }
    memset(buf1, 0xa5, BUF1PAGES * page_size);
    memset(buf2, 0x5a, page_size);
    buf1_size = BUF1PAGES * page_size;
    buf2_size = page_size;
}

#endif /* TEST_MAIN */
#endif /* _PURELIBC_TEST_STRING_H */
