/* Purelibc declarative C ABI header: <time.h> */
#ifndef _TIME_H
#define _TIME_H

#include <bits/locale_t.h>
#include <bits/sigevent.h>
#include <bits/types.h>
#include <features.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CLOCKS_PER_SEC 1000000L

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3
#define CLOCK_MONOTONIC_RAW 4
#define CLOCK_REALTIME_COARSE 5
#define CLOCK_MONOTONIC_COARSE 6
#define CLOCK_BOOTTIME 7
#define TIMER_ABSTIME 1

/* C11 §7.27.1 — timebase constants for timespec_get/timespec_getres. */
#define TIME_UTC       1
/* C23 §7.27.1 — additional timebase constants (glibc `__GLIBC_USE (ISOC23)`).
   Values are one more than the matching CLOCK_* id. */
#if __GLIBC_USE_ISOC23
# define TIME_MONOTONIC     2
# define TIME_ACTIVE        3
# define TIME_THREAD_ACTIVE 4
#endif

struct tm {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
    long tm_gmtoff;
    const char *tm_zone;
};

extern char *tzname[2];
extern long timezone;
extern int daylight;
extern int getdate_err;

void tzset(void);
clock_t clock(void);
int clock_getcpuclockid(pid_t pid, clockid_t *clock_id);
int clock_gettime(clockid_t clk_id, struct timespec *tp);
int clock_settime(clockid_t clk_id, const struct timespec *tp);
int clock_getres(clockid_t clk_id, struct timespec *res);
int clock_nanosleep(
    clockid_t clock_id,
    int flags,
    const struct timespec *request,
    struct timespec *remain
);
int nanosleep(const struct timespec *req, struct timespec *rem);
int timer_create(clockid_t clockid, struct sigevent *sevp, timer_t *timerid);
int timer_delete(timer_t timerid);
int timer_settime(
    timer_t timerid,
    int flags,
    const struct itimerspec *new_value,
    struct itimerspec *old_value
);
int timer_gettime(timer_t timerid, struct itimerspec *curr_value);
int timer_getoverrun(timer_t timerid);
time_t time(time_t *tloc);
double difftime(time_t time1, time_t time0);
struct tm *gmtime_r(const time_t *timep, struct tm *result);
struct tm *gmtime(const time_t *timep);
struct tm *localtime_r(const time_t *timep, struct tm *result);
struct tm *localtime(const time_t *timep);
time_t timegm(struct tm *tm);
time_t mktime(struct tm *tm);
time_t timelocal(struct tm *tm);
int timespec_get(struct timespec *ts, int base);
int timespec_getres(struct timespec *res, int base);
char *asctime_r(const struct tm *tm, char *buf);
char *asctime(const struct tm *tm);
char *ctime_r(const time_t *timep, char *buf);
char *ctime(const time_t *timep);
size_t strftime(char *s, size_t max, const char *format, const struct tm *tm);
size_t strftime_l(char *s, size_t max, const char *format, const struct tm *tm, locale_t locale);
char *strptime(const char *s, const char *format, struct tm *tm);
char *strptime_l(const char *s, const char *format, struct tm *tm, locale_t locale);

#ifdef _GNU_SOURCE
/* 64-bit time entry points (glibc names). On LP64, `time_t` is already 64-bit,
   so these have the same behaviour as clock_gettime/clock_settime. */
int __clock_gettime64(clockid_t clk_id, struct __timespec64 *tp);
int __clock_settime64(clockid_t clk_id, const struct __timespec64 *tp);
#endif
struct tm *getdate(const char *string);
#ifdef _GNU_SOURCE
int getdate_r(const char *string, struct tm *resbufp);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _TIME_H */
