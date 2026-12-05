/* Purelibc declarative C ABI header: <termios.h> */
#ifndef _TERMIOS_H
#define _TERMIOS_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned int tcflag_t;
typedef unsigned char cc_t;
typedef unsigned int speed_t;

#define NCCS 32

struct termios {
    tcflag_t c_iflag;
    tcflag_t c_oflag;
    tcflag_t c_cflag;
    tcflag_t c_lflag;
    cc_t c_line;
    cc_t c_cc[NCCS];
    speed_t c_ispeed;
    speed_t c_ospeed;
};

#define TCSANOW 0
#define TCSADRAIN 1
#define TCSAFLUSH 2

#define TCIFLUSH 0
#define TCOFLUSH 1
#define TCIOFLUSH 2

#define TCOOFF 0
#define TCOON 1
#define TCIOFF 2
#define TCION 3

#define VINTR 0
#define VQUIT 1
#define VERASE 2
#define VKILL 3
#define VEOF 4
#define VTIME 5
#define VMIN 6
#define VSWTC 7
#define VSTART 8
#define VSTOP 9
#define VSUSP 10
#define VEOL 11
#define VREPRINT 12
#define VDISCARD 13
#define VWERASE 14
#define VLNEXT 15
#define VEOL2 16

#define IGNBRK 0x0001U
#define BRKINT 0x0002U
#define IGNPAR 0x0004U
#define PARMRK 0x0008U
#define INPCK 0x0010U
#define ISTRIP 0x0020U
#define INLCR 0x0040U
#define IGNCR 0x0080U
#define ICRNL 0x0100U
#define IUCLC 0x0200U
#define IXON 0x0400U
#define IXANY 0x0800U
#define IXOFF 0x1000U
#define IMAXBEL 0x2000U
#define IUTF8 0x4000U

#define OPOST 0x0001U
#define OLCUC 0x0002U
#define ONLCR 0x0004U
#define OCRNL 0x0008U
#define ONOCR 0x0010U
#define ONLRET 0x0020U
#define OFILL 0x0040U
#define OFDEL 0x0080U
#define NLDLY 0x0100U
#define NL0 0x0000U
#define NL1 0x0100U
#define CRDLY 0x0600U
#define CR0 0x0000U
#define CR1 0x0200U
#define CR2 0x0400U
#define CR3 0x0600U
#define TABDLY 0x1800U
#define TAB0 0x0000U
#define TAB1 0x0800U
#define TAB2 0x1000U
#define TAB3 0x1800U
#define BSDLY 0x2000U
#define BS0 0x0000U
#define BS1 0x2000U
#define FFDLY 0x8000U
#define FF0 0x0000U
#define FF1 0x8000U
#define VTDLY 0x4000U
#define VT0 0x0000U
#define VT1 0x4000U

#define CBAUD 0x100fU
#define CBAUDEX 0x1000U
#define CSIZE 0x0030U
#define CS5 0x0000U
#define CS6 0x0010U
#define CS7 0x0020U
#define CS8 0x0030U
#define CSTOPB 0x0040U
#define CREAD 0x0080U
#define PARENB 0x0100U
#define PARODD 0x0200U
#define HUPCL 0x0400U
#define CLOCAL 0x0800U
#define CRTSCTS 0x80000000U

#define ISIG 0x0001U
#define ICANON 0x0002U
#define XCASE 0x0004U
#define ECHO 0x0008U
#define ECHOE 0x0010U
#define ECHOK 0x0020U
#define ECHONL 0x0040U
#define NOFLSH 0x0080U
#define TOSTOP 0x0100U
#define ECHOCTL 0x0200U
#define ECHOPRT 0x0400U
#define ECHOKE 0x0800U
#define FLUSHO 0x1000U
#define PENDIN 0x4000U
#define IEXTEN 0x8000U

#define B0 0x0000U
#define B50 0x0001U
#define B75 0x0002U
#define B110 0x0003U
#define B134 0x0004U
#define B150 0x0005U
#define B200 0x0006U
#define B300 0x0007U
#define B600 0x0008U
#define B1200 0x0009U
#define B1800 0x000aU
#define B2400 0x000bU
#define B4800 0x000cU
#define B9600 0x000dU
#define B19200 0x000eU
#define B38400 0x000fU
#define B57600 0x1001U
#define B115200 0x1002U
#define B230400 0x1003U
#define B460800 0x1004U
#define B500000 0x1005U
#define B576000 0x1006U
#define B921600 0x1007U
#define B1000000 0x1008U
#define B1152000 0x1009U
#define B1500000 0x100aU
#define B2000000 0x100bU
#define B2500000 0x100cU
#define B3000000 0x100dU
#define B3500000 0x100eU
#define B4000000 0x100fU

int tcgetattr(int fd, struct termios *termios_p);
int tcsetattr(int fd, int optional_actions, const struct termios *termios_p);
int tcsendbreak(int fd, int duration);
int tcdrain(int fd);
int tcflush(int fd, int queue_selector);
int tcflow(int fd, int action);
pid_t tcgetsid(int fd);
speed_t cfgetospeed(const struct termios *termios_p);
speed_t cfgetispeed(const struct termios *termios_p);
int cfsetospeed(struct termios *termios_p, speed_t speed);
int cfsetispeed(struct termios *termios_p, speed_t speed);
void cfmakeraw(struct termios *termios_p);

#ifdef __cplusplus
}
#endif

#endif /* _TERMIOS_H */
