/* Purelibc declarative C ABI header: <sched.h> */
#ifndef _SCHED_H
#define _SCHED_H

#include <bits/types.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SCHED_OTHER 0
#define SCHED_FIFO 1
#define SCHED_RR 2
#define SCHED_BATCH 3
#define SCHED_IDLE 5

struct sched_param {
    int sched_priority;
};

#define CPU_SETSIZE 1024
typedef struct {
    unsigned long __bits[16];
} cpu_set_t;

int sched_yield(void);
int sched_get_priority_min(int policy);
int sched_get_priority_max(int policy);
int sched_getscheduler(pid_t pid);
int sched_setscheduler(pid_t pid, int policy, const struct sched_param *param);
int sched_getparam(pid_t pid, struct sched_param *param);
int sched_setparam(pid_t pid, const struct sched_param *param);
int sched_rr_get_interval(pid_t pid, struct timespec *interval);
int sched_getaffinity(pid_t pid, size_t cpusetsize, cpu_set_t *mask);
int sched_setaffinity(pid_t pid, size_t cpusetsize, const cpu_set_t *mask);
int sched_getcpu(void);

#ifdef _GNU_SOURCE
/* Flags for clone() and unshare() (<bits/sched.h> in glibc). */
#define CSIGNAL 0x000000ff
#define CLONE_NEWTIME 0x00000080
#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_PIDFD 0x00001000
#define CLONE_PTRACE 0x00002000
#define CLONE_VFORK 0x00004000
#define CLONE_PARENT 0x00008000
#define CLONE_THREAD 0x00010000
#define CLONE_NEWNS 0x00020000
#define CLONE_SYSVSEM 0x00040000
#define CLONE_SETTLS 0x00080000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_DETACHED 0x00400000
#define CLONE_UNTRACED 0x00800000
#define CLONE_CHILD_SETTID 0x01000000
#define CLONE_NEWCGROUP 0x02000000
#define CLONE_NEWUTS 0x04000000
#define CLONE_NEWIPC 0x08000000
#define CLONE_NEWUSER 0x10000000
#define CLONE_NEWPID 0x20000000
#define CLONE_NEWNET 0x40000000
#define CLONE_IO 0x80000000

/* CPU set manipulation (<bits/cpu-set.h> in glibc). The `_S` forms take the
   size in bytes of the set, so dynamically sized sets (CPU_ALLOC) work. */
typedef unsigned long int __cpu_mask;
#define __NCPUBITS (8 * sizeof(__cpu_mask))
#define __CPUELT(cpu) ((cpu) / __NCPUBITS)
#define __CPUMASK(cpu) ((__cpu_mask)1 << ((cpu) % __NCPUBITS))

int __sched_cpucount(size_t __setsize, const cpu_set_t *__setp);
cpu_set_t *__sched_cpualloc(size_t __count);
void __sched_cpufree(cpu_set_t *__set);

#define CPU_ZERO_S(setsize, cpusetp) \
    do { __builtin_memset((cpusetp), '\0', (setsize)); } while (0)
#define CPU_SET_S(cpu, setsize, cpusetp) \
    (__extension__({ size_t __cpu = (cpu); \
        __cpu / 8 < (setsize) \
            ? (((__cpu_mask *)((cpusetp)->__bits))[__CPUELT(__cpu)] |= __CPUMASK(__cpu)) \
            : 0; }))
#define CPU_CLR_S(cpu, setsize, cpusetp) \
    (__extension__({ size_t __cpu = (cpu); \
        __cpu / 8 < (setsize) \
            ? (((__cpu_mask *)((cpusetp)->__bits))[__CPUELT(__cpu)] &= ~__CPUMASK(__cpu)) \
            : 0; }))
#define CPU_ISSET_S(cpu, setsize, cpusetp) \
    (__extension__({ size_t __cpu = (cpu); \
        __cpu / 8 < (setsize) \
            ? ((((const __cpu_mask *)((cpusetp)->__bits))[__CPUELT(__cpu)] \
                & __CPUMASK(__cpu)) != 0) \
            : 0; }))
#define CPU_COUNT_S(setsize, cpusetp) __sched_cpucount((setsize), (cpusetp))
#define CPU_EQUAL_S(setsize, cpusetp1, cpusetp2) \
    (__builtin_memcmp((cpusetp1), (cpusetp2), (setsize)) == 0)
#define __CPU_OP_S(setsize, destset, srcset1, srcset2, op) \
    (__extension__({ cpu_set_t *__dest = (destset); \
        const __cpu_mask *__arr1 = (srcset1)->__bits; \
        const __cpu_mask *__arr2 = (srcset2)->__bits; \
        size_t __imax = (setsize) / sizeof(__cpu_mask); \
        size_t __i; \
        for (__i = 0; __i < __imax; ++__i) \
            ((__cpu_mask *)__dest->__bits)[__i] = __arr1[__i] op __arr2[__i]; \
        __dest; }))
#define CPU_AND_S(setsize, destset, srcset1, srcset2) \
    __CPU_OP_S(setsize, destset, srcset1, srcset2, &)
#define CPU_OR_S(setsize, destset, srcset1, srcset2) \
    __CPU_OP_S(setsize, destset, srcset1, srcset2, |)
#define CPU_XOR_S(setsize, destset, srcset1, srcset2) \
    __CPU_OP_S(setsize, destset, srcset1, srcset2, ^)
#define CPU_ALLOC_SIZE(count) \
    ((((count) + __NCPUBITS - 1) / __NCPUBITS) * sizeof(__cpu_mask))
#define CPU_ALLOC(count) __sched_cpualloc(count)
#define CPU_FREE(cpuset) __sched_cpufree(cpuset)

#define CPU_ZERO(cpusetp) CPU_ZERO_S(sizeof(cpu_set_t), cpusetp)
#define CPU_SET(cpu, cpusetp) CPU_SET_S(cpu, sizeof(cpu_set_t), cpusetp)
#define CPU_CLR(cpu, cpusetp) CPU_CLR_S(cpu, sizeof(cpu_set_t), cpusetp)
#define CPU_ISSET(cpu, cpusetp) CPU_ISSET_S(cpu, sizeof(cpu_set_t), cpusetp)
#define CPU_COUNT(cpusetp) CPU_COUNT_S(sizeof(cpu_set_t), cpusetp)
#define CPU_EQUAL(cpusetp1, cpusetp2) CPU_EQUAL_S(sizeof(cpu_set_t), cpusetp1, cpusetp2)
#define CPU_AND(destset, srcset1, srcset2) \
    CPU_AND_S(sizeof(cpu_set_t), destset, srcset1, srcset2)
#define CPU_OR(destset, srcset1, srcset2) \
    CPU_OR_S(sizeof(cpu_set_t), destset, srcset1, srcset2)
#define CPU_XOR(destset, srcset1, srcset2) \
    CPU_XOR_S(sizeof(cpu_set_t), destset, srcset1, srcset2)

/* Create a child that runs FN(ARG) on CHILD_STACK (the stack's high end on
   the supported, downward-growing architectures). Optional trailing
   arguments: pid_t *ptid, void *tls, pid_t *ctid. */
int clone(int (*fn)(void *), void *child_stack, int flags, void *arg, ...);
int unshare(int flags);
int setns(int fd, int nstype);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _SCHED_H */
