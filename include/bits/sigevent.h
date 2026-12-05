/* Purelibc declarative C ABI header: shared union sigval and struct sigevent. */
#ifndef _PURELIBC_BITS_SIGEVENT_H
#define _PURELIBC_BITS_SIGEVENT_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _SIGEV_DEFINED
#define _SIGEV_DEFINED

#define SIGEV_SIGNAL 0
#define SIGEV_NONE 1
#define SIGEV_THREAD 2

union sigval {
    int sival_int;
    void *sival_ptr;
};

struct sigevent {
    union sigval sigev_value;
    int sigev_signo;
    int sigev_notify;
    union {
        int _pad[12];
        struct {
            void (*_function)(union sigval);
            pthread_attr_t *_attribute;
        } _sigev_thread;
    } _sigev_un;
};

#define sigev_notify_function _sigev_un._sigev_thread._function
#define sigev_notify_attributes _sigev_un._sigev_thread._attribute

#endif /* _SIGEV_DEFINED */

#ifdef __cplusplus
}
#endif

#endif /* _PURELIBC_BITS_SIGEVENT_H */
