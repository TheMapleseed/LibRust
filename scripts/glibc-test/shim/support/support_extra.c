/* Extra glibc support helpers used by the purelibc-linked testsuite. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "support.h"
#include "check.h"

sighandler_t xsignal(int sig, sighandler_t handler) {
    sighandler_t prev = signal(sig, handler);
    if (prev == SIG_ERR)
        FAIL_EXIT1("signal (%d) failed: %s", sig, strerror(errno));
    return prev;
}

static void xpthread_fail(const char *what, int err) {
    FAIL_EXIT1("%s failed: %s", what, strerror(err));
}

void xpthread_attr_init(pthread_attr_t *attr) {
    int err = pthread_attr_init(attr);
    if (err != 0)
        xpthread_fail("pthread_attr_init", err);
}

void xpthread_attr_destroy(pthread_attr_t *attr) {
    int err = pthread_attr_destroy(attr);
    if (err != 0)
        xpthread_fail("pthread_attr_destroy", err);
}

void xpthread_attr_setdetachstate(pthread_attr_t *attr, int detachstate) {
    int err = pthread_attr_setdetachstate(attr, detachstate);
    if (err != 0)
        xpthread_fail("pthread_attr_setdetachstate", err);
}

/* glibc xpthread_create: returns pthread_t (not void), no thread* out-param. */
pthread_t xpthread_create(const pthread_attr_t *attr,
                          void *(*start)(void *), void *arg) {
    pthread_t thr;
    int err = pthread_create(&thr, attr, start, arg);
    if (err != 0)
        xpthread_fail("pthread_create", err);
    return thr;
}

/* glibc xpthread_join: returns void* retval (not void). */
void *xpthread_join(pthread_t thread) {
    void *retval;
    int err = pthread_join(thread, &retval);
    if (err != 0)
        xpthread_fail("pthread_join", err);
    return retval;
}

void xpthread_barrier_init(pthread_barrier_t *barrier,
                           const pthread_barrierattr_t *attr, unsigned count) {
    int err = pthread_barrier_init(barrier, attr, count);
    if (err != 0)
        xpthread_fail("pthread_barrier_init", err);
}

void xpthread_barrier_destroy(pthread_barrier_t *barrier) {
    int err = pthread_barrier_destroy(barrier);
    if (err != 0)
        xpthread_fail("pthread_barrier_destroy", err);
}

int xpthread_barrier_wait(pthread_barrier_t *barrier) {
    int err = pthread_barrier_wait(barrier);
    if (err != 0 && err != PTHREAD_BARRIER_SERIAL_THREAD)
        xpthread_fail("pthread_barrier_wait", err);
    return err;
}

void xpthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr) {
    int err = pthread_mutex_init(mutex, attr);
    if (err != 0)
        xpthread_fail("pthread_mutex_init", err);
}

void xpthread_mutex_lock(pthread_mutex_t *mutex) {
    int err = pthread_mutex_lock(mutex);
    if (err != 0)
        xpthread_fail("pthread_mutex_lock", err);
}

void xpthread_mutex_unlock(pthread_mutex_t *mutex) {
    int err = pthread_mutex_unlock(mutex);
    if (err != 0)
        xpthread_fail("pthread_mutex_unlock", err);
}

void xpthread_mutex_destroy(pthread_mutex_t *mutex) {
    int err = pthread_mutex_destroy(mutex);
    if (err != 0)
        xpthread_fail("pthread_mutex_destroy", err);
}

struct support_next_to_fault support_next_to_fault_allocate(size_t size) {
    long page_long = sysconf(_SC_PAGESIZE);
    size_t page = page_long > 0 ? (size_t)page_long : 4096;
    size_t n_pages = (size == 0) ? 1 : ((size + page - 1) / page);
    size_t alloc = (n_pages + 1) * page;
    void *region = mmap(NULL, alloc, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED)
        FAIL_EXIT1("mmap for next_to_fault failed: %s", strerror(errno));
    char *after = (char *)region + n_pages * page;
    if (mprotect(after, page, PROT_NONE) != 0)
        FAIL_EXIT1("mprotect for next_to_fault failed: %s", strerror(errno));
    struct support_next_to_fault out = {
        .buffer = (char *)region + n_pages * page - size,
        .length = size,
        .before_page = region,
        .before_size = n_pages * page,
        .after_page = after,
        .after_size = page,
    };
    if (size)
        memset(out.buffer, 0, size);
    return out;
}

void support_next_to_fault_free(struct support_next_to_fault *ntf) {
    if (!ntf || !ntf->before_page)
        return;
    size_t total = ntf->before_size + ntf->after_size;
    munmap(ntf->before_page, total);
    memset(ntf, 0, sizeof(*ntf));
}
