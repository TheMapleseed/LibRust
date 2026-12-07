/* Purelibc declarative C ABI header: <fmtmsg.h>
 * Message display functions (X/Open, Single UNIX Specification). */
#ifndef _FMTMSG_H
#define _FMTMSG_H

#ifdef __cplusplus
extern "C" {
#endif

/* ── Classification components ── */

/* Source of the condition */
#define MM_HARD     0x001L  /* Hardware      */
#define MM_SOFT     0x002L  /* Software      */
#define MM_FIRM     0x004L  /* Firmware      */

/* Source class */
#define MM_APPL     0x008L  /* Application   */
#define MM_UTIL     0x010L  /* Utility        */
#define MM_OPSYS    0x020L  /* Operating system */

/* Display device */
#define MM_PRINT    0x100L  /* Write to stderr */
#define MM_CONSOLE  0x200L  /* Write to /dev/console */

/* Status */
#define MM_RECOVER  0x040L  /* Recoverable condition  */
#define MM_NRECOV   0x080L  /* Non-recoverable condition */

/* ── Severity values ── */
#define MM_NOSEV    0       /* No severity level       */
#define MM_HALT     1       /* Application will halt   */
#define MM_ERROR    2       /* Application error       */
#define MM_WARNING  3       /* Unusual condition        */
#define MM_INFO     4       /* Informational message   */

/* ── Return values ── */
#define MM_OK       0       /* Success                 */
#define MM_NOTOK    (-1)    /* Total failure           */
#define MM_NOMSG    1       /* No message to stderr    */
#define MM_NOCON    4       /* No message to console   */

/* ── Null field markers ── */
#define MM_NULLLBL  ((char *)0)
#define MM_NULLSEV  0
#define MM_NULLMC   0L
#define MM_NULLTXT  ((char *)0)
#define MM_NULLACT  ((char *)0)
#define MM_NULLTAG  ((char *)0)

int fmtmsg(long classification, const char *label, int severity,
           const char *text, const char *action, const char *tag);

/* Adds, changes or removes a severity level used by fmtmsg (glibc extension). */
int addseverity(int severity, const char *string);

#ifdef __cplusplus
}
#endif

#endif /* _FMTMSG_H */
