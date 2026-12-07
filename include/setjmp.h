/* Purelibc declarative C ABI header: <setjmp.h> */
#ifndef _SETJMP_H
#define _SETJMP_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Same type structure and field names as glibc: `jmp_buf` is an array of one
   `struct __jmp_buf_tag`, whose register area is `__jmpbuf`. */
struct __jmp_buf_tag {
#if defined(__aarch64__)
    long long __jmpbuf[22];
#else
    long __jmpbuf[8];
#endif
    int __mask_was_saved;
    sigset_t __saved_mask;
};

typedef struct __jmp_buf_tag jmp_buf[1];

typedef jmp_buf sigjmp_buf;

#if defined(__GNUC__) || defined(__clang__)
int setjmp(jmp_buf env) __attribute__((__returns_twice__));
int _setjmp(jmp_buf env) __attribute__((__returns_twice__));
void longjmp(jmp_buf env, int val) __attribute__((__noreturn__));
void _longjmp(jmp_buf env, int val) __attribute__((__noreturn__));
int sigsetjmp(sigjmp_buf env, int savesigs) __attribute__((__returns_twice__));
void siglongjmp(sigjmp_buf env, int val) __attribute__((__noreturn__));
#else
int setjmp(jmp_buf env);
int _setjmp(jmp_buf env);
void longjmp(jmp_buf env, int val);
void _longjmp(jmp_buf env, int val);
int sigsetjmp(sigjmp_buf env, int savesigs);
void siglongjmp(sigjmp_buf env, int val);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _SETJMP_H */
