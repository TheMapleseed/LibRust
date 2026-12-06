/* Purelibc declarative C ABI header: <pwd.h> */
#ifndef _PWD_H
#define _PWD_H

#include <bits/types.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

struct passwd {
    char *pw_name;
    char *pw_passwd;
    uid_t pw_uid;
    gid_t pw_gid;
    char *pw_gecos;
    char *pw_dir;
    char *pw_shell;
};

struct passwd *getpwnam(const char *name);
struct passwd *getpwuid(uid_t uid);
int getpwnam_r(
    const char *name,
    struct passwd *pwd,
    char *buf,
    size_t buflen,
    struct passwd **result
);
int getpwuid_r(
    uid_t uid,
    struct passwd *pwd,
    char *buf,
    size_t buflen,
    struct passwd **result
);
struct passwd *getpwent(void);
void setpwent(void);
void endpwent(void);
int getpwent_r(struct passwd *pwd, char *buf, size_t buflen, struct passwd **result);
struct passwd *fgetpwent(FILE *stream);
int fgetpwent_r(
    FILE *stream,
    struct passwd *pwd,
    char *buf,
    size_t buflen,
    struct passwd **result
);
int putpwent(const struct passwd *p, FILE *stream);

#ifdef __cplusplus
}
#endif

#endif /* _PWD_H */
