/* Purelibc declarative C ABI header: <sys/ipc.h> */
#ifndef _SYS_IPC_H
#define _SYS_IPC_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IPC_CREAT 01000
#define IPC_EXCL 02000
#define IPC_NOWAIT 04000

#define IPC_RMID 0
#define IPC_SET 1
#define IPC_STAT 2
#define IPC_INFO 3

#define IPC_PRIVATE ((key_t)0)

struct ipc_perm {
    key_t __key;
    uid_t uid;
    gid_t gid;
    uid_t cuid;
    gid_t cgid;
    mode_t mode;
    unsigned short __seq;
    unsigned short __pad2;
    unsigned long __unused1;
    unsigned long __unused2;
};

key_t ftok(const char *path, int id);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_IPC_H */
