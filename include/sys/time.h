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

int gettimeofday(struct timeval *tv, void *tz);
int utimes(const char *filename, const struct timeval times[2]);
int adjtime(const struct timeval *delta, struct timeval *olddelta);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_TIME_H */
