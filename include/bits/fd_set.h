/* Purelibc declarative C ABI header: shared fd_set and select declarations. */
#ifndef _PURELIBC_BITS_FD_SET_H
#define _PURELIBC_BITS_FD_SET_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef FD_SETSIZE
#define FD_SETSIZE 1024
#endif

#ifndef _FD_SET_DEFINED
#define _FD_SET_DEFINED
typedef struct {
    unsigned long fds_bits[FD_SETSIZE / (8 * sizeof(unsigned long))];
} fd_set;

void FD_ZERO(fd_set *set);
void FD_SET(int fd, fd_set *set);
void FD_CLR(int fd, fd_set *set);
int FD_ISSET(int fd, fd_set *set);

int select(
    int nfds,
    fd_set *readfds,
    fd_set *writefds,
    fd_set *exceptfds,
    struct timeval *timeout
);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _PURELIBC_BITS_FD_SET_H */
