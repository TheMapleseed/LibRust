/* Purelibc test-shim version of glibc's internal <allocate_once.h>.
 *
 * glibc's header builds on its internal <atomic.h> macro layer (which needs
 * per-architecture <atomic-machine.h>). The semantics are identical: the inline
 * fast path is an acquire load, and the slow path is the C library's exported
 * __libc_allocate_once_slow. */
#ifndef _ALLOCATE_ONCE_H
#define _ALLOCATE_ONCE_H

/* glibc's header gets malloc/free from <atomic.h> -> <stdlib.h>. */
#include <stdlib.h>

/* Slow path for allocate_once; see below.  */
void *__libc_allocate_once_slow (void **__place,
                                 void *(*__allocate) (void *__closure),
                                 void (*__deallocate) (void *__closure,
                                                       void *__ptr),
                                 void *__closure);

/* Return a pointer to an allocated and initialized data structure, creating
   it with __ALLOCATE (__CLOSURE) on first use and publishing it in *__PLACE
   (which must start out NULL).  If a concurrent caller published first, the
   new object is released with __DEALLOCATE (or free when that is NULL).  */
static inline void *
allocate_once (void **__place, void *(*__allocate) (void *__closure),
               void (*__deallocate) (void *__closure, void *__ptr),
               void *__closure)
{
  void *__result = __atomic_load_n (__place, __ATOMIC_ACQUIRE);
  if (__result != 0)
    return __result;
  return __libc_allocate_once_slow (__place, __allocate, __deallocate,
                                    __closure);
}

#endif /* _ALLOCATE_ONCE_H */
