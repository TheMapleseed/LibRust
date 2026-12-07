/* Purelibc test shim for glibc's internal sysdeps/<arch>/stackinfo.h.
   Both purelibc targets (x86_64 and aarch64) grow the stack downwards, and
   glibc's own include/stackinfo.h expects both macros to be defined. */
#ifndef PURELIBC_SHIM_STACKINFO_H
#define PURELIBC_SHIM_STACKINFO_H 1

#define _STACK_GROWS_DOWN 1
#define _STACK_GROWS_UP 0

/* Default protection of a thread stack (glibc: DEFAULT_STACK_PERMS = PF_R|PF_W,
   i.e. readable and writable, not executable, on both targets). */
#define DEFAULT_STACK_PERMS 0x6
#define DEFAULT_STACK_PROT_PERMS (0x1 | 0x2) /* PROT_READ | PROT_WRITE */

#endif
