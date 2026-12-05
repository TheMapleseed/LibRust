/* Purelibc declarative C ABI header: shared POSIX wait-status macros. */
#ifndef _PURELIBC_BITS_WAITSTATUS_H
#define _PURELIBC_BITS_WAITSTATUS_H

#ifndef WNOHANG
#define WNOHANG 1
#endif
#ifndef WUNTRACED
#define WUNTRACED 2
#endif

#ifndef WEXITSTATUS
#define WEXITSTATUS(status) (((status) & 0xff00) >> 8)
#define WTERMSIG(status) ((status) & 0x7f)
#define WSTOPSIG(status) WEXITSTATUS(status)
/* Ternary keeps these usable as integer constant expressions under Clang
 * `-Wswitch-bool` (libc-test `api` headers compile with `-Werror`). */
#define WIFEXITED(status) (WTERMSIG(status) ? 0 : 1)
#define WIFSIGNALED(status) ((((signed char)(((status) & 0x7f) + 1) >> 1) > 0) ? 1 : 0)
#define WIFSTOPPED(status) ((((status) & 0xff) == 0x7f) ? 1 : 0)
#endif

#endif /* _PURELIBC_BITS_WAITSTATUS_H */
