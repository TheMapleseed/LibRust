/* Purelibc shim: <support/xsignal.h>. */
#ifndef SUPPORT_XSIGNAL_H
#define SUPPORT_XSIGNAL_H

#include <signal.h>
#include <support/support.h>

__BEGIN_DECLS
/* Implemented by upstream support/xraise.c. */
void xraise(int sig);
__END_DECLS

#endif
