/* Purelibc shim: <support/xthread.h> — matches support_extra.c.
 * Signatures must match the glibc support/ library exactly. */
#ifndef SUPPORT_XTHREAD_H
#define SUPPORT_XTHREAD_H

#include <pthread.h>
#include <support/support.h>

/* Thread lifecycle helpers — same signatures as glibc support/xthread.h. */
void  xpthread_attr_init(pthread_attr_t *attr);
void  xpthread_attr_destroy(pthread_attr_t *attr);
void  xpthread_attr_setdetachstate(pthread_attr_t *attr, int detachstate);
pthread_t xpthread_create(const pthread_attr_t *attr,
                          void *(*start)(void *), void *arg);
void *xpthread_join(pthread_t thread);
void  xpthread_barrier_init(pthread_barrier_t *barrier,
                             const pthread_barrierattr_t *attr, unsigned count);
void  xpthread_barrier_destroy(pthread_barrier_t *barrier);
int   xpthread_barrier_wait(pthread_barrier_t *barrier);
void  xpthread_mutex_init(pthread_mutex_t *mutex,
                          const pthread_mutexattr_t *attr);
void  xpthread_mutex_lock(pthread_mutex_t *mutex);
void  xpthread_mutex_unlock(pthread_mutex_t *mutex);
void  xpthread_mutex_destroy(pthread_mutex_t *mutex);

/* Upstream support/xthread.c and support/support_set_small_thread_stack_size.c. */
void xpthread_attr_setstacksize(pthread_attr_t *attr, size_t stacksize);
size_t support_small_thread_stack_size(bool use_stack_min);
void support_set_small_thread_stack_size(pthread_attr_t *attr, bool use_stack_min);

#endif
