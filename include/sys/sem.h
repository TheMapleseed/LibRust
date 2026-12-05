/* Purelibc declarative C ABI header: <sys/sem.h> */
#ifndef _SYS_SEM_H
#define _SYS_SEM_H

#include <sys/ipc.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SEM_UNDO 0x1000

#define GETPID 11
#define GETVAL 12
#define GETALL 13
#define GETNCNT 14
#define GETZCNT 15
#define SETVAL 16
#define SETALL 17

struct sembuf {
    unsigned short sem_num;
    short sem_op;
    short sem_flg;
};

struct semid_ds {
    struct ipc_perm sem_perm;
    time_t sem_otime;
#if defined(__x86_64__)
    unsigned long __sem_otime_high;
#endif
    time_t sem_ctime;
#if defined(__x86_64__)
    unsigned long __sem_ctime_high;
#endif
    unsigned short sem_nsems;
    unsigned short __pad1;
    unsigned int __pad2;
    unsigned long __unused3;
    unsigned long __unused4;
};

int semget(key_t key, int nsems, int semflg);
int semop(int semid, struct sembuf *sops, size_t nsops);
int semtimedop(int semid, struct sembuf *sops, size_t nsops, const struct timespec *timeout);
int semctl(int semid, int semnum, int cmd, ...);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_SEM_H */
