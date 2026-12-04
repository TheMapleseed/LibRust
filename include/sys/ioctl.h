/* Purelibc declarative C ABI header: <sys/ioctl.h> */
#ifndef _SYS_IOCTL_H
#define _SYS_IOCTL_H

#ifdef __cplusplus
extern "C" {
#endif

#define TCGETS 0x5401UL
#define TCSETS 0x5402UL
#define TCSETSW 0x5403UL
#define TCSETSF 0x5404UL
#define TCSBRK 0x5409UL
#define TCXONC 0x540aUL
#define TCFLSH 0x540bUL
#define TIOCGPGRP 0x540fUL
#define TIOCSPGRP 0x5410UL
#define TIOCGWINSZ 0x5413UL
#define TIOCSWINSZ 0x5414UL
#define FIONREAD 0x541bUL
#define FIONBIO 0x5421UL
#define TIOCGSID 0x5429UL

struct winsize {
    unsigned short ws_row;
    unsigned short ws_col;
    unsigned short ws_xpixel;
    unsigned short ws_ypixel;
};

int ioctl(int fd, unsigned long request, ...);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_IOCTL_H */
