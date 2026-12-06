/* Purelibc shim: architecture tininess policy for float tests. */
#ifndef _TININESS_H
#define _TININESS_H 1

/* Matches the hardware/compiler behavior that stdlib/tst-tininess measures:
 * underflow is detected before rounding on the test targets. */
#define TININESS_AFTER_ROUNDING 0

#endif
