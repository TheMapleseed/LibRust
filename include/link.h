/* Purelibc declarative C ABI header: <link.h> */
#ifndef _LINK_H
#define _LINK_H

#include <bits/types.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

struct dl_phdr_info {
    uintptr_t dlpi_addr;
    const char *dlpi_name;
    const Elf64_Phdr *dlpi_phdr;
    uint16_t dlpi_phnum;
    unsigned long long dlpi_adds;
    unsigned long long dlpi_subs;
    size_t dlpi_tls_modid;
    void *dlpi_tls_data;
};

int dl_iterate_phdr(
    int (*callback)(struct dl_phdr_info *info, size_t size, void *data),
    void *data
);

typedef uint64_t Elf64_Addr;

typedef struct {
    int64_t d_tag;
    union {
        uint64_t d_val;
        uint64_t d_ptr;
    } d_un;
} Elf64_Dyn;

/* ElfW(Phdr) -> Elf64_Phdr, as in glibc. */
#define _ElfW(e, w, t) _ElfW_1(e, w, _##t)
#define _ElfW_1(e, w, t) e##w##t
#define ElfW(type) _ElfW(Elf, 64, type)

/* One loaded object in the chain headed by _r_debug.r_map. */
struct link_map {
    Elf64_Addr l_addr;          /* Difference between ELF addresses and memory. */
    char *l_name;               /* Path the object was loaded from. */
    Elf64_Dyn *l_ld;            /* Dynamic section of the object. */
    struct link_map *l_next;    /* Chain of loaded objects. */
    struct link_map *l_prev;
#ifdef _PURELIBC_LINK_MAP_INTERNAL
    int l_type;                 /* Loader-private entry kind (lt_*). */
#endif
};

/* State of the link-map chain. */
struct r_debug {
    int r_version;
    struct link_map *r_map;     /* Head of the chain (the main program). */
    Elf64_Addr r_brk;
    enum { RT_CONSISTENT, RT_ADD, RT_DELETE } r_state;
    Elf64_Addr r_ldbase;
};

extern struct r_debug _r_debug;

#ifdef __cplusplus
}
#endif

#endif /* _LINK_H */
