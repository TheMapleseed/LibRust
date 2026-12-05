/* Purelibc declarative C ABI header: <sys/statvfs.h> */
#ifndef _SYS_STATVFS_H
#define _SYS_STATVFS_H

#include <bits/types.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ST_RDONLY 1UL
#define ST_NOSUID 2UL
#define ST_NODEV 4UL
#define ST_NOEXEC 8UL
#define ST_SYNCHRONOUS 16UL
#define ST_MANDLOCK 64UL
#define ST_NOATIME 1024UL
#define ST_NODIRATIME 2048UL
#define ST_RELATIME 4096UL

struct statvfs {
    unsigned long f_bsize;
    unsigned long f_frsize;
    fsblkcnt_t f_blocks;
    fsblkcnt_t f_bfree;
    fsblkcnt_t f_bavail;
    fsfilcnt_t f_files;
    fsfilcnt_t f_ffree;
    fsfilcnt_t f_favail;
    unsigned long f_fsid;
    unsigned long f_flag;
    unsigned long f_namemax;
    int __f_spare[6];
};

int statvfs(const char *path, struct statvfs *buf);
int statvfs64(const char *path, struct statvfs *buf);
int fstatvfs(int fd, struct statvfs *buf);
int fstatvfs64(int fd, struct statvfs *buf);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_STATVFS_H */
