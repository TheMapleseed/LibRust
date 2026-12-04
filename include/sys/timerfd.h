/* Purelibc declarative C ABI header: <sys/timerfd.h> */
#ifndef _SYS_TIMERFD_H
#define _SYS_TIMERFD_H

#include <bits/types.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TFD_CLOEXEC 0x80000
#define TFD_NONBLOCK 0x800
#define TFD_TIMER_ABSTIME 1
#define TFD_TIMER_CANCEL_ON_SET 2

int timerfd_create(clockid_t clockid, int flags);
int timerfd_settime(
    int fd,
    int flags,
    const struct itimerspec *new_value,
    struct itimerspec *old_value
);
int timerfd_gettime(int fd, struct itimerspec *curr_value);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_TIMERFD_H */
