/* sys/timeb.h - obsolete `ftime(3)` interface (glibc-compatible layout). */
#ifndef _SYS_TIMEB_H
#define _SYS_TIMEB_H 1

#include <features.h>
#include <sys/cdefs.h>
#include <sys/types.h>

__BEGIN_DECLS

struct timeb {
    time_t time;
    unsigned short millitm;
    short timezone;
    short dstflag;
};

/* Fill in `timebuf` with the current time (`ftime(3)`). */
extern int ftime(struct timeb *timebuf)
    __nonnull((1))
    __attribute_deprecated_msg__("Use gettimeofday or clock_gettime instead");

__END_DECLS

#endif /* _SYS_TIMEB_H */
