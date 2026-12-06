/* Purelibc declarative C ABI header: <utmp.h> */
#ifndef _UTMP_H
#define _UTMP_H

#include <features.h>
#include <endian.h>
#include <paths.h>
#include <utmpx.h>

#ifdef __cplusplus
extern "C" {
#endif

/* On Linux the on-disk / in-memory user-accounting record is the same layout
 * as `struct utmpx` (400 bytes). Expose it under the historical name. */
#define UT_LINESIZE __UT_LINESIZE
#define UT_NAMESIZE __UT_NAMESIZE
#define UT_HOSTSIZE __UT_HOSTSIZE

#define ACCOUNTING 9
#define UT_UNKNOWN EMPTY

#define _HAVE_UT_TYPE 1
#define _HAVE_UT_PID 1
#define _HAVE_UT_ID 1
#define _HAVE_UT_TV 1
#define _HAVE_UT_HOST 1

#define UTMP_FILE _PATH_UTMP
#define UTMP_FILENAME _PATH_UTMP
#define WTMP_FILE _PATH_WTMP
#define WTMP_FILENAME _PATH_WTMP

struct lastlog {
    time_t ll_time;
    char ll_line[UT_LINESIZE];
    char ll_host[UT_HOSTSIZE];
};

struct exit_status {
    short e_termination;
    short e_exit;
};

struct utmp {
    short ut_type;
    short __ut_pad1;
    pid_t ut_pid;
    char ut_line[UT_LINESIZE];
    char ut_id[4];
    char ut_user[UT_NAMESIZE];
    char ut_host[UT_HOSTSIZE];
    struct exit_status ut_exit;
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

#define ut_name ut_user
#ifndef _NO_UT_TIME
#define ut_time ut_tv.tv_sec
#endif
#define ut_xtime ut_tv.tv_sec
#define ut_addr ut_addr_v6[0]

int login_tty(int fd);
void login(const struct utmp *entry);
int logout(const char *ut_line);
void logwtmp(const char *ut_line, const char *ut_name, const char *ut_host);
void updwtmp(const char *wtmp_file, const struct utmp *ut);
int utmpname(const char *file);
struct utmp *getutent(void);
void setutent(void);
void endutent(void);
struct utmp *getutid(const struct utmp *id);
struct utmp *getutline(const struct utmp *line);
struct utmp *pututline(const struct utmp *ut);

int getutent_r(struct utmp *buffer, struct utmp **result);
int getutid_r(const struct utmp *id, struct utmp *buffer, struct utmp **result);
int getutline_r(const struct utmp *line, struct utmp *buffer, struct utmp **result);

#ifdef __cplusplus
}
#endif

#endif /* _UTMP_H */
