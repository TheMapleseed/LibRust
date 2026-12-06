/* Purelibc declarative C ABI header: <utmpx.h> */
#ifndef _UTMPX_H
#define _UTMPX_H

#include <bits/types.h>
#include <endian.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EMPTY 0
#define RUN_LVL 1
#define BOOT_TIME 2
#define NEW_TIME 3
#define OLD_TIME 4
#define INIT_PROCESS 5
#define LOGIN_PROCESS 6
#define USER_PROCESS 7
#define DEAD_PROCESS 8

#define __UT_LINESIZE 32
#define __UT_NAMESIZE 32
#define __UT_HOSTSIZE 256

struct utmpx {
    short ut_type;
    short __ut_pad1;
    pid_t ut_pid;
    char ut_line[__UT_LINESIZE];
    char ut_id[4];
    char ut_user[__UT_NAMESIZE];
    char ut_host[__UT_HOSTSIZE];
    struct {
        short __e_termination;
        short __e_exit;
    } ut_exit;
#if __BYTE_ORDER == __LITTLE_ENDIAN
    int ut_session;
    int __ut_pad2;
#else
    int __ut_pad2;
    int ut_session;
#endif
    struct timeval ut_tv;
    unsigned ut_addr_v6[4];
    char __unused[20];
};

void setutxent(void);
void endutxent(void);
struct utmpx *getutxent(void);
struct utmpx *getutxid(const struct utmpx *id);
struct utmpx *getutxline(const struct utmpx *line);
struct utmpx *pututxline(const struct utmpx *utmpx);
int utmpxname(const char *file);

#ifdef __cplusplus
}
#endif

#endif /* _UTMPX_H */
