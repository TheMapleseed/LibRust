/* Purelibc declarative C ABI header: <sys/select.h> */
#ifndef _SYS_SELECT_H
#define _SYS_SELECT_H

#include <bits/fd_set.h>
#include <bits/types.h>
#include <sys/time.h>

#ifdef __cplusplus
extern "C" {
#endif

int pselect(
    int nfds,
    fd_set *readfds,
    fd_set *writefds,
    fd_set *exceptfds,
    const struct timespec *timeout,
    const sigset_t *sigmask
);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_SELECT_H */
