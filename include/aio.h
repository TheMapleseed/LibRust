/* Purelibc declarative C ABI header: <aio.h> */
#ifndef _AIO_H
#define _AIO_H

#include <bits/sigevent.h>
#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AIO_CANCELED 0
#define AIO_NOTCANCELED 1
#define AIO_ALLDONE 2

#define LIO_WAIT 0
#define LIO_NOWAIT 1

#define LIO_READ 0
#define LIO_WRITE 1
#define LIO_NOP 2

struct aiocb {
    int aio_fildes;
    int aio_lio_opcode;
    int aio_reqprio;
    volatile void *aio_buf;
    size_t aio_nbytes;
    struct sigevent aio_sigevent;
    struct aiocb *__next_prio;
    int __abs_prio;
    int __policy;
    int __error_code;
    ssize_t __return_value;
    off_t aio_offset;
    char __pad[sizeof(long) == 8 ? 24 : 32];
};

int aio_read(struct aiocb *aiocbp);
int aio_write(struct aiocb *aiocbp);
int aio_fsync(int op, struct aiocb *aiocbp);
int aio_error(const struct aiocb *aiocbp);
ssize_t aio_return(struct aiocb *aiocbp);
int aio_cancel(int fd, struct aiocb *aiocbp);
int aio_suspend(const struct aiocb *const list[], int nent, const struct timespec *timeout);
int lio_listio(int mode, struct aiocb *const restrict list[restrict], int nent, struct sigevent *restrict sig);

#ifdef __cplusplus
}
#endif

#endif /* _AIO_H */
