/* Purelibc shim: minimal <support/xtime.h>. */
#ifndef SUPPORT_XTIME_H
#define SUPPORT_XTIME_H

#include <time.h>
#include <support/check.h>

static inline void xclock_gettime(clockid_t clock, struct timespec *ts) {
    if (clock_gettime(clock, ts) != 0)
        FAIL_EXIT1("clock_gettime failed");
}

static inline void xclock_settime(clockid_t clock, const struct timespec *ts) {
    if (clock_settime(clock, ts) != 0)
        FAIL_EXIT1("clock_settime failed");
}

#endif
