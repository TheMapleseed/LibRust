/* File-change detection helpers used by glibc's nss/locale caches and tests. */
#ifndef _PURELIBC_SHIM_FILE_CHANGE_DETECTION_H
#define _PURELIBC_SHIM_FILE_CHANGE_DETECTION_H 1

#include <stdbool.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Match glibc's Y2038 spelling when the force-include has not run yet. */
#ifndef _PURELIBC_TIMESPEC64_DEFINED
# define _PURELIBC_TIMESPEC64_DEFINED 1
struct __timespec64
{
  __time_t tv_sec;
  long tv_nsec;
};
#endif

struct file_change_detection
{
  /* 0: missing/empty; -1: force mismatch; else regular-file size. */
  __off64_t size;
  __ino64_t ino;
  struct __timespec64 mtime;
  struct __timespec64 ctime;
};

#ifdef __cplusplus
extern "C" {
#endif

bool __file_is_unchanged (const struct file_change_detection *__left,
			  const struct file_change_detection *__right);
void __file_change_detection_for_stat (struct file_change_detection *__file,
				       const struct stat *__st);
bool __file_change_detection_for_path (struct file_change_detection *__file,
				       const char *__path);
bool __file_change_detection_for_fp (struct file_change_detection *__file,
				     FILE *__fp);

#ifdef __cplusplus
}
#endif

#endif /* _PURELIBC_SHIM_FILE_CHANGE_DETECTION_H */
