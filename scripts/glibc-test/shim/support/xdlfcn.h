/* Purelibc shim: minimal <support/xdlfcn.h> without Lmid_t. */
#ifndef SUPPORT_XDLFCN_H
#define SUPPORT_XDLFCN_H

#include <dlfcn.h>
#include <support/check.h>

static inline void *xdlopen(const char *filename, int flags) {
    void *h = dlopen(filename, flags);
    if (!h)
        FAIL_EXIT1("dlopen (%s) failed: %s", filename ? filename : "(null)",
                   dlerror());
    return h;
}

static inline void *xdlsym(void *handle, const char *symbol) {
    void *s = dlsym(handle, symbol);
    if (!s)
        FAIL_EXIT1("dlsym (%s) failed: %s", symbol, dlerror());
    return s;
}

static inline void xdlclose(void *handle) {
    if (dlclose(handle) != 0)
        FAIL_EXIT1("dlclose failed: %s", dlerror());
}

#endif
