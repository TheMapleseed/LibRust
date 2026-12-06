/* Purelibc declarative C ABI header: <grp.h> */
#ifndef _GRP_H
#define _GRP_H

#include <bits/types.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

struct group {
    char *gr_name;
    char *gr_passwd;
    gid_t gr_gid;
    char **gr_mem;
};

struct group *getgrnam(const char *name);
struct group *getgrgid(gid_t gid);
int getgrnam_r(
    const char *name,
    struct group *grp,
    char *buf,
    size_t buflen,
    struct group **result
);
int getgrgid_r(
    gid_t gid,
    struct group *grp,
    char *buf,
    size_t buflen,
    struct group **result
);
struct group *getgrent(void);
void setgrent(void);
void endgrent(void);
int getgrent_r(struct group *grp, char *buf, size_t buflen, struct group **result);
struct group *fgetgrent(FILE *stream);
int fgetgrent_r(
    FILE *stream,
    struct group *grp,
    char *buf,
    size_t buflen,
    struct group **result
);
int putgrent(const struct group *p, FILE *stream);
int getgrouplist(const char *user, gid_t group, gid_t *groups, int *ngroups);
int initgroups(const char *user, gid_t group);

#ifdef __cplusplus
}
#endif

#endif /* _GRP_H */
