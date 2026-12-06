/* Purelibc declarative C ABI header: <ucontext.h>
 * User-level context switching (POSIX.1-2001, later withdrawn but widely used). */
#ifndef _UCONTEXT_H
#define _UCONTEXT_H

#include <signal.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Re-use the mcontext_t / ucontext_t definitions that <signal.h> already
 * provides (they are defined there for SA_SIGINFO handler access).  Those
 * definitions match the kernel ABI exactly on both x86-64 and aarch64. */

/* The types mcontext_t, stack_t, and ucontext_t are already declared via
 * <signal.h> → <bits/types.h> / purelibc signal headers.  We need only
 * expose the four context-switching entry points. */

int  getcontext(ucontext_t *ucp);
int  setcontext(const ucontext_t *ucp);
void makecontext(ucontext_t *ucp, void (*func)(void), int argc, ...);
int  swapcontext(ucontext_t *oucp, const ucontext_t *ucp);

#ifdef __cplusplus
}
#endif

#endif /* _UCONTEXT_H */
