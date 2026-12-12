/* Minimal stdio stream lock types for glibc sources built against purelibc.
 *
 * glibc's <libio/libio.h> requires `_IO_lock_t_defined` from <stdio-lock.h>
 * before it will declare `FILE`. Tests that compile glibc libio/stdio sources
 * pick this shim via `-I scripts/glibc-test/shim` instead of NPTL's version
 * (which needs THREAD_SELF / lowlevellock). Lock operations are no-ops here:
 * purelibc's public flockfile path serializes through its own FILE locks. */
#ifndef _STDIO_LOCK_H
#define _STDIO_LOCK_H 1

typedef struct
{
  int lock;
  int cnt;
  void *owner;
} _IO_lock_t;

#define _IO_lock_t_defined 1

#define _IO_lock_initializer { 0, 0, ((void *)0) }

#define _IO_lock_init(_name) \
  ((void) ((_name) = (_IO_lock_t) _IO_lock_initializer))
#define _IO_lock_fini(_name) ((void) 0)
#define _IO_lock_lock(_name) ((void) 0)
#define _IO_lock_trylock(_name) (0)
#define _IO_lock_unlock(_name) ((void) 0)

#define _IO_cleanup_region_start(_fct, _fp) \
  do {                                      \
  } while (0)
#define _IO_cleanup_region_end(_doit) \
  do {                                \
  } while (0)
#define _IO_acquire_lock(_fp) \
  do {                        \
  } while (0)
#define _IO_release_lock(_fp) \
  do {                        \
  } while (0)

#endif /* _STDIO_LOCK_H */
