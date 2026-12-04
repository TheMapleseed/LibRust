/* Purelibc declarative C ABI header: <sys/auxv.h> */
#ifndef _SYS_AUXV_H
#define _SYS_AUXV_H

#ifdef __cplusplus
extern "C" {
#endif

#define AT_NULL 0UL
#define AT_PHDR 3UL
#define AT_PHENT 4UL
#define AT_PHNUM 5UL
#define AT_PAGESZ 6UL
#define AT_BASE 7UL
#define AT_FLAGS 8UL
#define AT_ENTRY 9UL
#define AT_UID 11UL
#define AT_EUID 12UL
#define AT_GID 13UL
#define AT_EGID 14UL
#define AT_HWCAP 16UL
#define AT_CLKTCK 17UL
#define AT_SECURE 23UL
#define AT_RANDOM 25UL
#define AT_HWCAP2 26UL
#define AT_EXECFN 31UL

unsigned long getauxval(unsigned long type);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_AUXV_H */
