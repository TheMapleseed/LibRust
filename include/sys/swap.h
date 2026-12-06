/* Purelibc declarative C ABI header: <sys/swap.h> */
#ifndef _SYS_SWAP_H
#define _SYS_SWAP_H

#ifdef __cplusplus
extern "C" {
#endif

#define SWAP_FLAG_PREFER 0x8000
#define SWAP_FLAG_PRIO_MASK 0x7fff
#define SWAP_FLAG_PRIO_SHIFT 0
#define SWAP_FLAG_DISCARD 0x10000

int swapon(const char *path, int swapflags);
int swapoff(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_SWAP_H */
