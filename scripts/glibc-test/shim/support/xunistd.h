/* Purelibc shim: minimal <support/xunistd.h> without loff_t / glibcisms. */
#ifndef SUPPORT_XUNISTD_H
#define SUPPORT_XUNISTD_H

#include <sys/types.h>
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <support/check.h>

static inline void xclose(int fd) {
    if (close(fd) != 0)
        FAIL_EXIT1("close (%d) failed", fd);
}

static inline int xopen(const char *path, int flags, mode_t mode) {
    int fd = open(path, flags, mode);
    if (fd < 0)
        FAIL_EXIT1("open (%s) failed", path);
    return fd;
}

/* Implemented by upstream support/xmmap.c (linked into the shim objects). */
void *xmmap(void *addr, size_t length, int prot, int flags, int fd);

/* Implemented by upstream support/xwaitpid.c and support/xwrite.c. */
pid_t xwaitpid(pid_t pid, int *status, int flags);
void xwrite(int fd, const void *buffer, size_t length);

static inline void xmunmap(void *addr, size_t length) {
    if (munmap(addr, length) != 0)
        FAIL_EXIT1("munmap failed");
}

static inline pid_t xfork(void) {
    pid_t p = fork();
    if (p < 0)
        FAIL_EXIT1("fork failed");
    return p;
}

static inline void xpipe(int fds[2]) {
    if (pipe(fds) != 0)
        FAIL_EXIT1("pipe failed");
}

static inline void *xmalloc_wrap(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p)
        FAIL_EXIT1("malloc failed");
    return p;
}

#endif
