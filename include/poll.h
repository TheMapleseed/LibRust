/* Purelibc declarative C ABI header: <poll.h> */
#ifndef _POLL_H
#define _POLL_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned long nfds_t;

#define POLLIN 0x001
#define POLLPRI 0x002
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLNVAL 0x020
#define POLLRDNORM 0x040
#define POLLRDBAND 0x080
#define POLLWRNORM 0x100
#define POLLWRBAND 0x200
#define POLLMSG 0x400
#define POLLRDHUP 0x2000

struct pollfd {
    int fd;
    short events;
    short revents;
};

int poll(struct pollfd *fds, nfds_t nfds, int timeout);
int ppoll(
    struct pollfd *fds,
    nfds_t nfds,
    const struct timespec *tmo_p,
    const sigset_t *sigmask
);

#ifdef __cplusplus
}
#endif

#endif /* _POLL_H */
