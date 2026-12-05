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

int scanf(const char *format, ...);
int fscanf(FILE *stream, const char *format, ...);
int sscanf(const char *str, const char *format, ...);
int vscanf(const char *format, va_list ap);
int vfscanf(FILE *stream, const char *format, va_list ap);
int vsscanf(const char *str, const char *format, va_list ap);

#ifdef __cplusplus
}
#endif

#endif /* _STDIO_H */
