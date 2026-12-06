/* Minimal subset of glibc <support/support.h> for purelibc-linked tests. */
#ifndef SUPPORT_H
#define SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <signal.h>
#include <sys/cdefs.h>
#include <sys/types.h>
#include <pthread.h>
#include <locale.h>

__BEGIN_DECLS

void write_message(const char *message);
void ignore_stderr(void);
void oom_error(const char *function, size_t size);

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t m);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xasprintf(const char *fmt, ...);

/* Upstream support/xsetlocale.c and support/xnewlocale.c. */
char *xsetlocale(int category, const char *locale);
locale_t xnewlocale(int category_mask, const char *locale, locale_t base);

sighandler_t xsignal(int sig, sighandler_t handler);

void xpthread_attr_init(pthread_attr_t *attr);
void xpthread_attr_destroy(pthread_attr_t *attr);
void xpthread_attr_setdetachstate(pthread_attr_t *attr, int detachstate);
pthread_t xpthread_create(const pthread_attr_t *attr,
                          void *(*start)(void *), void *arg);
void *xpthread_join(pthread_t thread);
void xpthread_barrier_init(pthread_barrier_t *barrier,
                           const pthread_barrierattr_t *attr, unsigned count);
void xpthread_barrier_destroy(pthread_barrier_t *barrier);
int xpthread_barrier_wait(pthread_barrier_t *barrier);
void xpthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr);
void xpthread_mutex_lock(pthread_mutex_t *mutex);
void xpthread_mutex_unlock(pthread_mutex_t *mutex);
void xpthread_mutex_destroy(pthread_mutex_t *mutex);

struct support_next_to_fault {
    char *buffer;
    size_t length;
    void *before_page;
    size_t before_size;
    void *after_page;
    size_t after_size;
};

struct support_next_to_fault support_next_to_fault_allocate(size_t size);
void support_next_to_fault_free(struct support_next_to_fault *ntf);

extern const char support_srcdir_root[];
extern const char support_objdir_root[];

__END_DECLS

#endif
