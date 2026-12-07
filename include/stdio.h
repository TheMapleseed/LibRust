/* Purelibc declarative C ABI header: <stdio.h> */
#ifndef _STDIO_H
#define _STDIO_H

#include <bits/types.h>
#include <stdarg.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef NULL
#define NULL ((void *)0)
#endif

typedef struct _PURELIBC_FILE FILE;
typedef off_t fpos_t;

#define EOF (-1)
#define BUFSIZ 4096
#define _IOFBF 0
#define _IOLBF 1
#define _IONBF 2
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#define FILENAME_MAX 4096
#define FOPEN_MAX 256
#define TMP_MAX 238328
#define L_ctermid 20
#define L_tmpnam 20

extern FILE *stdin;
extern FILE *stdout;
extern FILE *stderr;

char *ctermid(char *s);
/* Deprecated TOCTOU-prone APIs — prefer mkstemp(3) / mkdtemp(3). */
char *tmpnam(char *s);
char *tempnam(const char *dir, const char *pfx);
FILE *fopen(const char *pathname, const char *mode);
FILE *fopen64(const char *pathname, const char *mode);
FILE *fdopen(int fd, const char *mode);
FILE *freopen(const char *pathname, const char *mode, FILE *stream);
FILE *freopen64(const char *pathname, const char *mode, FILE *stream);
FILE *tmpfile(void);
FILE *tmpfile64(void);
FILE *fmemopen(void *buf, size_t size, const char *mode);
FILE *open_memstream(char **ptr, size_t *sizeloc);
/* Spawns /bin/sh — refused under AT_SECURE/setuid. Prefer fork+exec without a shell. */
FILE *popen(const char *command, const char *type);
int pclose(FILE *stream);

int fclose(FILE *stream);
int fflush(FILE *stream);
int fflush_unlocked(FILE *stream);
int setvbuf(FILE *stream, char *buf, int mode, size_t size);
void setbuf(FILE *stream, char *buf);
void setlinebuf(FILE *stream);

void flockfile(FILE *stream);
int ftrylockfile(FILE *stream);
void funlockfile(FILE *stream);

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fread_unlocked(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite_unlocked(const void *ptr, size_t size, size_t nmemb, FILE *stream);
int fgetc(FILE *stream);
int fgetc_unlocked(FILE *stream);
int getc(FILE *stream);
int getc_unlocked(FILE *stream);
int getchar(void);
int getchar_unlocked(void);
int fputc(int c, FILE *stream);
int fputc_unlocked(int c, FILE *stream);
int putc(int c, FILE *stream);
int putc_unlocked(int c, FILE *stream);
int putchar(int c);
int putchar_unlocked(int c);
int ungetc(int c, FILE *stream);
char *fgets(char *s, int size, FILE *stream);
char *fgets_unlocked(char *s, int size, FILE *stream);
/* Deprecated unbounded gets(3) — prefer fgets(3). */
char *gets(char *s);
int fputs(const char *s, FILE *stream);
int fputs_unlocked(const char *s, FILE *stream);
int puts(const char *s);
ssize_t getdelim(char **lineptr, size_t *n, int delim, FILE *stream);
ssize_t getline(char **lineptr, size_t *n, FILE *stream);

int fseek(FILE *stream, long offset, int whence);
long ftell(FILE *stream);
int fseeko(FILE *stream, off_t offset, int whence);
off_t ftello(FILE *stream);
int fseeko64(FILE *stream, off_t offset, int whence);
off_t ftello64(FILE *stream);
void rewind(FILE *stream);
int fgetpos(FILE *stream, fpos_t *pos);
int fgetpos64(FILE *stream, fpos_t *pos);
int fsetpos(FILE *stream, const fpos_t *pos);
int fsetpos64(FILE *stream, const fpos_t *pos);

int feof(FILE *stream);
int feof_unlocked(FILE *stream);
int ferror(FILE *stream);
int ferror_unlocked(FILE *stream);
void clearerr(FILE *stream);
void clearerr_unlocked(FILE *stream);
int fileno(FILE *stream);
void perror(const char *s);
int remove(const char *pathname);
int rename(const char *oldpath, const char *newpath);
int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath);
int renameat2(
    int olddirfd,
    const char *oldpath,
    int newdirfd,
    const char *newpath,
    unsigned int flags
);

int printf(const char *format, ...);
int fprintf(FILE *stream, const char *format, ...);
int dprintf(int fd, const char *format, ...);
int sprintf(char *str, const char *format, ...);
int snprintf(char *str, size_t size, const char *format, ...);
int asprintf(char **strp, const char *format, ...);
int vprintf(const char *format, va_list ap);
int vfprintf(FILE *stream, const char *format, va_list ap);
int vdprintf(int fd, const char *format, va_list ap);
int vsprintf(char *str, const char *format, va_list ap);
int vsnprintf(char *str, size_t size, const char *format, va_list ap);
int vasprintf(char **strp, const char *format, va_list ap);

/* scanf family. glibc ABI: C99 and later use the `__isoc99_*` entry points; C23
 * (`_ISOC23_SOURCE`) uses `__isoc23_*`, where `%i` also accepts the `0b` prefix.
 * The redirect is an asm label, not a macro, as in glibc: a macro would also
 * rewrite `scanf` when it is passed as an argument to another macro. */
#if __GLIBC_USE_C23_STRTOL
int scanf(const char *format, ...) __asm__("__isoc23_scanf");
int fscanf(FILE *stream, const char *format, ...) __asm__("__isoc23_fscanf");
int sscanf(const char *str, const char *format, ...) __asm__("__isoc23_sscanf");
int vscanf(const char *format, va_list ap) __asm__("__isoc23_vscanf");
int vfscanf(FILE *stream, const char *format, va_list ap) __asm__("__isoc23_vfscanf");
int vsscanf(const char *str, const char *format, va_list ap) __asm__("__isoc23_vsscanf");
#else
int scanf(const char *format, ...) __asm__("__isoc99_scanf");
int fscanf(FILE *stream, const char *format, ...) __asm__("__isoc99_fscanf");
int sscanf(const char *str, const char *format, ...) __asm__("__isoc99_sscanf");
int vscanf(const char *format, va_list ap) __asm__("__isoc99_vscanf");
int vfscanf(FILE *stream, const char *format, va_list ap) __asm__("__isoc99_vfscanf");
int vsscanf(const char *str, const char *format, va_list ap) __asm__("__isoc99_vsscanf");
#endif

/* C99 scanf redirects (glibc ABI). */
int __isoc99_scanf(const char *format, ...);
int __isoc99_fscanf(FILE *stream, const char *format, ...);
int __isoc99_sscanf(const char *str, const char *format, ...);
int __isoc99_vscanf(const char *format, va_list ap);
int __isoc99_vfscanf(FILE *stream, const char *format, va_list ap);
int __isoc99_vsscanf(const char *str, const char *format, va_list ap);

/* C23 scanf redirects (glibc ABI): `%i` also accepts the `0b` binary prefix. */
int __isoc23_scanf(const char *format, ...);
int __isoc23_fscanf(FILE *stream, const char *format, ...);
int __isoc23_sscanf(const char *str, const char *format, ...);
int __isoc23_vscanf(const char *format, va_list ap);
int __isoc23_vfscanf(FILE *stream, const char *format, va_list ap);
int __isoc23_vsscanf(const char *str, const char *format, va_list ap);

/* Fortify drop-ins (also callable directly). */
int __printf_chk(int flag, const char *format, ...);
int __vprintf_chk(int flag, const char *format, va_list ap);
int __fprintf_chk(FILE *stream, int flag, const char *format, ...);
int __vfprintf_chk(FILE *stream, int flag, const char *format, va_list ap);
int __sprintf_chk(char *s, int flag, size_t slen, const char *format, ...);
int __vsprintf_chk(char *s, int flag, size_t slen, const char *format, va_list ap);
int __snprintf_chk(char *s, size_t n, int flag, size_t maxlen, const char *format, ...);
int __vsnprintf_chk(char *s, size_t n, int flag, size_t maxlen, const char *format, va_list ap);
int __scanf_chk(int flag, const char *format, ...);
int __fscanf_chk(FILE *stream, int flag, const char *format, ...);
/* Second arg is `__builtin_object_size(s, 0)` (object size), not a fortify flag. */
int __sscanf_chk(const char *s, size_t slen, const char *format, ...);

#if defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0 \
    && (defined(__GNUC__) || defined(__clang__))
#  ifndef _PURELIBC_FORTIFY_STDIO
#  define _PURELIBC_FORTIFY_STDIO 1
#  define _PURELIBC_FORTIFY_FLAG 1
#  define sprintf(s, ...) \
    __sprintf_chk(s, _PURELIBC_FORTIFY_FLAG, __builtin_object_size(s, 0), __VA_ARGS__)
#  define vsprintf(s, fmt, ap) \
    __vsprintf_chk(s, _PURELIBC_FORTIFY_FLAG, __builtin_object_size(s, 0), fmt, ap)
#  define snprintf(s, n, ...) \
    __snprintf_chk(s, n, _PURELIBC_FORTIFY_FLAG, __builtin_object_size(s, 0), __VA_ARGS__)
#  define vsnprintf(s, n, fmt, ap) \
    __vsnprintf_chk(s, n, _PURELIBC_FORTIFY_FLAG, __builtin_object_size(s, 0), fmt, ap)
#  define printf(...) \
    __printf_chk(_PURELIBC_FORTIFY_FLAG, __VA_ARGS__)
#  define vprintf(fmt, ap) \
    __vprintf_chk(_PURELIBC_FORTIFY_FLAG, fmt, ap)
#  define fprintf(fp, ...) \
    __fprintf_chk(fp, _PURELIBC_FORTIFY_FLAG, __VA_ARGS__)
#  define vfprintf(fp, fmt, ap) \
    __vfprintf_chk(fp, _PURELIBC_FORTIFY_FLAG, fmt, ap)
#  define scanf(...) \
    __scanf_chk(_PURELIBC_FORTIFY_FLAG, __VA_ARGS__)
#  define fscanf(fp, ...) \
    __fscanf_chk(fp, _PURELIBC_FORTIFY_FLAG, __VA_ARGS__)
#  define sscanf(s, ...) \
    __sscanf_chk(s, __builtin_object_size(s, 0), __VA_ARGS__)
#  endif
#endif

#ifdef __cplusplus
}
#endif

#endif /* _STDIO_H */
