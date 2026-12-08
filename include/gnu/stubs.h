/* Purelibc declarative C ABI header: <gnu/stubs.h>
 *
 * Defines `__stub_FUNCTION' for each function that is a stub: it exists so
 * programs link, but always fails, setting errno to ENOSYS (EINVAL for a
 * rejected argument).  The set matches the GNU C Library on Linux; the
 * `__compat_*' entries name glibc compatibility-only symbols that have no
 * declaration and cannot be linked against.  */
#ifndef _GNU_STUBS_H
#define _GNU_STUBS_H 1

#define __stub___compat_bdflush
#define __stub___compat_create_module
#define __stub___compat_get_kernel_syms
#define __stub___compat_query_module
#define __stub___compat_uselib
#define __stub_chflags
#define __stub_fchflags
#define __stub_gtty
#define __stub_revoke
#define __stub_setlogin
#define __stub_sigreturn
#define __stub_stty

#endif /* gnu/stubs.h */
