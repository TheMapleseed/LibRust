/* Purelibc declarative C ABI header: internal shared primitive types (zero C code). */
#ifndef _PURELIBC_BITS_TYPES_H
#define _PURELIBC_BITS_TYPES_H

#ifndef _SIZE_T_DEFINED
#define _SIZE_T_DEFINED
typedef __SIZE_TYPE__ size_t;
#endif

#ifndef _PTRDIFF_T_DEFINED
#define _PTRDIFF_T_DEFINED
typedef __PTRDIFF_TYPE__ ptrdiff_t;
#endif

#ifndef _WCHAR_T_DEFINED
#define _WCHAR_T_DEFINED
#ifndef __cplusplus
typedef __WCHAR_TYPE__ wchar_t;
#endif
#endif

#ifndef _WINT_T_DEFINED
#define _WINT_T_DEFINED
typedef unsigned int wint_t;
#endif

#ifndef _SSIZE_T_DEFINED
#define _SSIZE_T_DEFINED
typedef long ssize_t;
#endif

#ifndef _OFF_T_DEFINED
#define _OFF_T_DEFINED
typedef long off_t;
typedef long off64_t;
#endif

/* glibc internal "__*_t" spellings used by its public headers and by
 * <support/...> (LP64 Linux representations). */
#ifndef _PURELIBC_INTERNAL_TYPES_DEFINED
#define _PURELIBC_INTERNAL_TYPES_DEFINED
typedef long __time_t;
typedef long __time64_t;
typedef long __suseconds_t;
typedef long __off_t;
typedef long __off64_t;
typedef __off64_t __loff_t;
typedef long __syscall_slong_t;
typedef unsigned long __syscall_ulong_t;
#endif

#ifndef _PID_T_DEFINED
#define _PID_T_DEFINED
typedef int pid_t;
#endif

#ifndef _ID_T_DEFINED
#define _ID_T_DEFINED
typedef unsigned int id_t;
#endif

#ifndef _KEY_T_DEFINED
#define _KEY_T_DEFINED
typedef int key_t;
#endif

#ifndef _TIMER_T_DEFINED
#define _TIMER_T_DEFINED
typedef void *timer_t;
#endif

#ifndef _FSBLKCNT_T_DEFINED
#define _FSBLKCNT_T_DEFINED
typedef unsigned long fsblkcnt_t;
typedef unsigned long fsfilcnt_t;
#endif

#ifndef _IPC_TYPES_DEFINED
#define _IPC_TYPES_DEFINED
typedef unsigned long msgqnum_t;
typedef unsigned long msglen_t;
typedef unsigned long shmatt_t;
#endif

#ifndef _INTPTR_T_DEFINED
#define _INTPTR_T_DEFINED
typedef long intptr_t;
typedef unsigned long uintptr_t;
#endif

#ifndef _UID_T_DEFINED
#define _UID_T_DEFINED
typedef unsigned int uid_t;
#endif

#ifndef _GID_T_DEFINED
#define _GID_T_DEFINED
typedef unsigned int gid_t;
#endif

#ifndef _MODE_T_DEFINED
#define _MODE_T_DEFINED
typedef unsigned int mode_t;
#endif

#ifndef _DEV_T_DEFINED
#define _DEV_T_DEFINED
typedef unsigned long dev_t;
#endif

#ifndef _INO_T_DEFINED
#define _INO_T_DEFINED
typedef unsigned long ino_t;
typedef unsigned long ino64_t;
typedef unsigned long __ino_t;
typedef unsigned long __ino64_t;
#endif

#ifndef _NLINK_T_DEFINED
#define _NLINK_T_DEFINED
#if defined(__aarch64__)
typedef unsigned int nlink_t;
#else
typedef unsigned long nlink_t;
#endif
#endif

#ifndef _BLKSIZE_T_DEFINED
#define _BLKSIZE_T_DEFINED
#if defined(__aarch64__)
typedef int blksize_t;
#else
typedef long blksize_t;
#endif
#endif

#ifndef _BLKCNT_T_DEFINED
#define _BLKCNT_T_DEFINED
typedef long blkcnt_t;
#endif

#ifndef _TIME_T_DEFINED
#define _TIME_T_DEFINED
typedef long time_t;
#endif

#ifndef _SUSECONDS_T_DEFINED
#define _SUSECONDS_T_DEFINED
typedef long suseconds_t;
#endif

#ifndef _CLOCKID_T_DEFINED
#define _CLOCKID_T_DEFINED
typedef int clockid_t;
#endif

#ifndef _CLOCK_T_DEFINED
#define _CLOCK_T_DEFINED
typedef long clock_t;
#endif

#ifndef _RLIM_T_DEFINED
#define _RLIM_T_DEFINED
typedef unsigned long rlim_t;
#endif

#ifndef _SOCKLEN_T_DEFINED
#define _SOCKLEN_T_DEFINED
typedef unsigned int socklen_t;
#endif

#ifndef _SIG_ATOMIC_T_DEFINED
#define _SIG_ATOMIC_T_DEFINED
typedef int sig_atomic_t;
#endif

#ifndef _STRUCT_TIMESPEC_DEFINED
#define _STRUCT_TIMESPEC_DEFINED
struct timespec {
    time_t tv_sec;
    long tv_nsec;
};
/* glibc's 64-bit time ABI name: on LP64 `time_t` is already 64-bit, so
   `struct __timespec64` is `struct timespec` (see glibc struct___timespec64.h). */
#define __timespec64 timespec
#endif

#ifndef _STRUCT_TIMEVAL_DEFINED
#define _STRUCT_TIMEVAL_DEFINED
struct timeval {
    time_t tv_sec;
    suseconds_t tv_usec;
};
#endif

#ifndef _STRUCT_ITIMERSPEC_DEFINED
#define _STRUCT_ITIMERSPEC_DEFINED
struct itimerspec {
    struct timespec it_interval;
    struct timespec it_value;
};
#endif

#ifndef _SIGSET_T_DEFINED
#define _SIGSET_T_DEFINED
typedef struct {
    unsigned long __val[16];
} sigset_t;
#endif

#ifndef _MBSTATE_T_DEFINED
#define _MBSTATE_T_DEFINED
typedef struct {
    int __count;
    unsigned int __value;
} mbstate_t;
#endif

#ifndef _PTHREAD_TYPES_DEFINED
#define _PTHREAD_TYPES_DEFINED
typedef unsigned long pthread_t;
typedef unsigned int pthread_key_t;
typedef int pthread_once_t;
typedef int pthread_spinlock_t;

typedef union {
#if defined(__aarch64__)
    unsigned long __size[8];
#else
    unsigned long __size[7];
#endif
    long __align;
} pthread_attr_t;

typedef union {
#if defined(__aarch64__)
    unsigned long __size[6];
#else
    unsigned long __size[5];
#endif
    long __align;
} pthread_mutex_t;

typedef union {
#if defined(__aarch64__)
    unsigned long __size[1];
#else
    unsigned int __size[1];
#endif
    int __align;
} pthread_mutexattr_t;

typedef union {
    unsigned long __size[6];
    long __align;
} pthread_cond_t;

typedef union {
#if defined(__aarch64__)
    unsigned long __size[1];
#else
    unsigned int __size[1];
#endif
    int __align;
} pthread_condattr_t;

typedef union {
    unsigned long __size[7];
    long __align;
} pthread_rwlock_t;

typedef union {
    unsigned long __size[1];
    long __align;
} pthread_rwlockattr_t;

typedef union {
    unsigned long __size[4];
    long __align;
} pthread_barrier_t;

typedef union {
#if defined(__aarch64__)
    unsigned long __size[1];
#else
    unsigned int __size[1];
#endif
    int __align;
} pthread_barrierattr_t;
#endif

#endif /* _PURELIBC_BITS_TYPES_H */
