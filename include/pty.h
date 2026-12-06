/* Purelibc declarative C ABI header: <pty.h> */
#ifndef _PTY_H
#define _PTY_H

#include <termios.h>
#include <sys/ioctl.h>

#ifdef __cplusplus
extern "C" {
#endif

/* If non-null, `name` must provide at least TTY_NAME_MAX (32) bytes. */
int openpty(int *amaster, int *aslave, char *name, const struct termios *termp,
            const struct winsize *winp);
pid_t forkpty(int *amaster, char *name, const struct termios *termp,
              const struct winsize *winp);
int login_tty(int fd);

#ifdef __cplusplus
}
#endif

#endif /* _PTY_H */
