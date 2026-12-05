/* Purelibc declarative C ABI header: <semaphore.h> */
#ifndef _SEMAPHORE_H
#define _SEMAPHORE_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    volatile int __val[8];
} sem_t;

#define SEM_FAILED ((sem_t *)0)

int sem_init(sem_t *sem, int pshared, unsigned value);
int sem_destroy(sem_t *sem);
sem_t *sem_open(const char *name, int oflag, ...);
int sem_close(sem_t *sem);
int sem_unlink(const char *name);
int sem_wait(sem_t *sem);
int sem_trywait(sem_t *sem);
int sem_timedwait(sem_t *restrict sem, const struct timespec *restrict abs_timeout);
int sem_post(sem_t *sem);
int sem_getvalue(sem_t *restrict sem, int *restrict sval);

#ifdef __cplusplus
}
#endif

#endif /* _SEMAPHORE_H */
