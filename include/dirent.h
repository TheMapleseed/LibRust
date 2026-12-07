/* Purelibc declarative C ABI header: <dirent.h> */
#ifndef _DIRENT_H
#define _DIRENT_H

#include <sys/cdefs.h>
#include <bits/types.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DT_UNKNOWN 0
#define DT_FIFO 1
#define DT_CHR 2
#define DT_DIR 4
#define DT_BLK 6
#define DT_REG 8
#define DT_LNK 10
#define DT_SOCK 12

struct dirent {
    ino_t d_ino;
    off_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[256];
};

/* LP64: 64-bit offsets and inode numbers are already the native ones, so
   `struct dirent64` has the same layout and ABI as `struct dirent`. */
#if defined _LARGEFILE64_SOURCE || defined _GNU_SOURCE
struct dirent64 {
    ino64_t d_ino;
    off64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[256];
};
#endif

typedef struct _PURELIBC_DIR DIR;

DIR *fdopendir(int fd);
DIR *opendir(const char *name);
struct dirent *readdir(DIR *dirp);
int readdir_r(DIR *dirp, struct dirent *entry, struct dirent **result);
#if defined _LARGEFILE64_SOURCE || defined _GNU_SOURCE
struct dirent64 *readdir64(DIR *dirp);
int readdir64_r(DIR *dirp, struct dirent64 *entry, struct dirent64 **result);
#endif
void rewinddir(DIR *dirp);
long telldir(DIR *dirp);
void seekdir(DIR *dirp, long loc);
int alphasort(const struct dirent **a, const struct dirent **b);
int versionsort(const struct dirent **a, const struct dirent **b);
int scandir(
    const char *dirp,
    struct dirent ***namelist,
    int (*filter)(const struct dirent *),
    int (*compar)(const struct dirent **, const struct dirent **)
);
int dirfd(DIR *dirp);
int closedir(DIR *dirp);

#ifdef __cplusplus
}
#endif

#endif /* _DIRENT_H */
