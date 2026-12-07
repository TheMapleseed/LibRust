/* Purelibc declarative C ABI header: <gnu/lib-names.h>
   Sonames of the shared objects glibc ships. Purelibc links all of them into
   the program image; dlopen() of any of these bare names returns a handle for
   that image. */
#ifndef _GNU_LIB_NAMES_H
#define _GNU_LIB_NAMES_H 1

#if defined(__aarch64__)
# define LD_SO "ld-linux-aarch64.so.1"
#else
# define LD_SO "ld-linux-x86-64.so.2"
#endif

#define LIBANL_SO "libanl.so.1"
#define LIBBROKENLOCALE_SO "libBrokenLocale.so.1"
#define LIBC_SO "libc.so.6"
#define LIBCRYPT_SO "libcrypt.so.1"
#define LIBDL_SO "libdl.so.2"
#define LIBGCC_S_SO "libgcc_s.so.1"
#define LIBM_SO "libm.so.6"
#define LIBMVEC_SO "libmvec.so.1"
#define LIBNSL_SO "libnsl.so.1"
#define LIBNSS_COMPAT_SO "libnss_compat.so.2"
#define LIBNSS_DNS_SO "libnss_dns.so.2"
#define LIBNSS_FILES_SO "libnss_files.so.2"
#define LIBNSS_HESIOD_SO "libnss_hesiod.so.2"
#define LIBPTHREAD_SO "libpthread.so.0"
#define LIBRESOLV_SO "libresolv.so.2"
#define LIBRT_SO "librt.so.1"
#define LIBTHREAD_DB_SO "libthread_db.so.1"
#define LIBUTIL_SO "libutil.so.1"

#endif /* gnu/lib-names.h */
