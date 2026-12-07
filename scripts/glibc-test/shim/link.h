/* glibc's own tests read the loader-private part of `struct link_map`
   (`l_type`) and the `lt_*` constants from glibc's internal <link.h>.
   Expose purelibc's matching private layout, then the public header. */
#ifndef _PURELIBC_SHIM_LINK_H
#define _PURELIBC_SHIM_LINK_H 1

#define _PURELIBC_LINK_MAP_INTERNAL 1
#include_next <link.h>

enum { lt_executable, lt_library, lt_loaded };

#endif /* _PURELIBC_SHIM_LINK_H */
