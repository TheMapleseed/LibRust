/* Purelibc declarative C ABI header: <sys/sysmacros.h> */
#ifndef _SYS_SYSMACROS_H
#define _SYS_SYSMACROS_H

#define major(dev) ((unsigned)(((dev) >> 8) & 0xfff))
#define minor(dev) ((unsigned)(((dev)&0xff) | (((dev) >> 12) & 0xfff00)))
#define makedev(ma, mi) \
    ((((unsigned long long)(ma)&0xfff) << 8) | ((unsigned long long)(mi)&0xff) | \
     (((unsigned long long)(mi)&0xfff00) << 12))

#endif /* _SYS_SYSMACROS_H */
