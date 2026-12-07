/* Purelibc test shim: upstream's time/Makefile passes
   -DTZDEFRULES='"$(posixrules-file)"' to time/tst-tzname.c, naming the POSIX
   default-rules zone file. The container provides the system posixrules file,
   so the harness force-includes this header for that one test. */
#ifndef PURELIBC_SHIM_TZDEFRULES_H
#define PURELIBC_SHIM_TZDEFRULES_H 1

#define TZDEFRULES "/usr/share/zoneinfo/posixrules"

#endif
