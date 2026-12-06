/* Purelibc declarative C ABI header: <iconv.h> */
#ifndef _ICONV_H
#define _ICONV_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Supported encodings (case-insensitive; '-'/'_'/space ignored):
 *   UTF-8, ASCII/US-ASCII, ISO-8859-{1,2,4,5,9,10,13,14,15,16},
 *   CP1252/WINDOWS-1252, UTF-16/UTF-16BE/UTF-16LE, UTF-32/UTF-32BE/UTF-32LE
 *   (plus UCS-2/UCS-4 aliases where noted in the implementation).
 * Suffixes //IGNORE and //TRANSLIT are accepted.
 *
 * East-Asian charsets (GBK, Big5, EUC-JP, Shift_JIS, …) are intentionally
 * unsupported until real mapping tables are present; iconv_open returns
 * (iconv_t)-1 with errno=EINVAL for those names.
 */

typedef void *iconv_t;

iconv_t iconv_open(const char *tocode, const char *fromcode);
size_t iconv(iconv_t cd, char **restrict inbuf, size_t *restrict inbytesleft, char **restrict outbuf, size_t *restrict outbytesleft);
int iconv_close(iconv_t cd);

#ifdef __cplusplus
}
#endif

#endif /* _ICONV_H */
