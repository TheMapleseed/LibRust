/* Purelibc declarative C ABI header: <sys/param.h> */
#ifndef _SYS_PARAM_H
#define _SYS_PARAM_H

#include <limits.h>
#include <endian.h>

#define MAXPATHLEN PATH_MAX
#define MAXSYMLINKS 20
#define NOFILE 256
#ifndef ARG_MAX
#define ARG_MAX 131072
#endif
#define NCARGS ARG_MAX

#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#define howmany(x, y) (((x) + ((y)-1)) / (y))
#define roundup(x, y) ((((x) + ((y)-1)) / (y)) * (y))
#define powerof2(x) ((((x)-1) & (x)) == 0)

#endif /* _SYS_PARAM_H */
