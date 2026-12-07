/* Purelibc declarative C ABI header: <sys/time.h> */
#ifndef _SYS_TIME_H
#define _SYS_TIME_H

#include <bits/fd_set.h>
#include <bits/types.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

struct timezone {
    int tz_minuteswest;
    int tz_dsttime;
};

struct itimerval {
    struct timeval it_interval;
    struct timeval it_value;
};

#define ITIMER_REAL 0
#define ITIMER_VIRTUAL 1
#define ITIMER_PROF 2

int getitimer(int which, struct itimerval *curr_value);
int setitimer(int which, const struct itimerval *restrict new_value,
              struct itimerval *restrict old_value);

int gettimeofday(struct timeval *tv, void *tz);
int settimeofday(const struct timeval *tv, const struct timezone *tz);
int utimes(const char *filename, const struct timeval times[2]);
int adjtime(const struct timeval *delta, struct timeval *olddelta);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_TIME_H */
