/* Purelibc declarative C ABI header: <dlfcn.h> */
#ifndef _DLFCN_H
#define _DLFCN_H

#ifdef __cplusplus
extern "C" {
#endif

#define RTLD_LAZY 0x00001
#define RTLD_NOW 0x00002
#define RTLD_LOCAL 0x00000
#define RTLD_BINDING_MASK 0x3
#define RTLD_NOLOAD 0x00004
#define RTLD_DEEPBIND 0x00008
#define RTLD_GLOBAL 0x00100
#define RTLD_NODELETE 0x01000
#define RTLD_NEXT ((void *)(-1L))
#define RTLD_DEFAULT ((void *)0)

typedef struct {
    const char *dli_fname;
    void *dli_fbase;
    const char *dli_sname;
    void *dli_saddr;
} Dl_info;

#ifdef _GNU_SOURCE
/* Link-map namespace identifier (glibc dlmopen / dlinfo). */
typedef long int Lmid_t;
#define LM_ID_BASE 0
#define LM_ID_NEWLM -1
#endif

void *dlopen(const char *filename, int flags);
int dlclose(void *handle);
void *dlsym(void *handle, const char *symbol);
char *dlerror(void);
int dladdr(const void *addr, Dl_info *info);

#ifdef _GNU_SOURCE
/* Look up SYMBOL defined under version VERSION. */
void *dlvsym(void *handle, const char *symbol, const char *version);
/* Open FILENAME in link-map namespace NSID (LM_ID_NEWLM creates a new one). */
void *dlmopen(Lmid_t nsid, const char *filename, int flags);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _DLFCN_H */
