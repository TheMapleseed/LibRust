/* Purelibc shim: glibc-internal <scratch_buffer.h> for the test harness.
 *
 * Same contract as glibc's growable scratch buffer: storage starts inline,
 * moves to the heap on the first growth, and is returned by scratch_buffer_free. */
#ifndef PURELIBC_SHIM_SCRATCH_BUFFER_H
#define PURELIBC_SHIM_SCRATCH_BUFFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
/* Do not include <string.h>: fortified memcpy triggers -Wmaybe-uninitialized
   under -Werror when this header is inlined into the glibc test. */

struct scratch_buffer {
    void *data;
    size_t length;
    /* Match glibc: tests compare `buf.data != buf.__space.__c`. */
    union {
	max_align_t __align;
	char __c[1024];
    } __space;
};

static inline void scratch_buffer_init(struct scratch_buffer *buf) {
    buf->data = buf->__space.__c;
    buf->length = sizeof buf->__space;
}

static inline void scratch_buffer_free(struct scratch_buffer *buf) {
    if (buf->data != buf->__space.__c)
        free(buf->data);
    scratch_buffer_init(buf);
}

/* Grows the buffer to at least `newlen` bytes (doubling). The old contents are
 * kept only when `preserve` is true. On failure the old buffer stays valid. */
static inline bool scratch_buffer__grow_to(struct scratch_buffer *buf, size_t newlen,
                                           bool preserve) {
    if (newlen <= buf->length)
        return true;
    size_t doubled = buf->length * 2;
    if (doubled <= buf->length)
        doubled = newlen; /* length*2 overflowed; try exact newlen */
    size_t want = doubled > newlen ? doubled : newlen;
    if (want < newlen)
        return false; /* newlen itself overflowed past size_t */
    void *fresh;
    if (buf->data == buf->__space.__c) {
        fresh = malloc(want);
        if (fresh == NULL)
            return false;
        if (preserve) {
            /* Copy via locals so -Wmaybe-uninitialized (false positive under
               inlining + -Werror in glibc's tst-scratch_buffer) stays quiet. */
            void *src = buf->data;
            size_t n = buf->length;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
            __builtin_memcpy(fresh, src, n);
#pragma GCC diagnostic pop
        }
    } else {
        fresh = realloc(buf->data, want);
        if (fresh == NULL)
            return false;
    }
    buf->data = fresh;
    buf->length = want;
    return true;
}

static inline bool scratch_buffer_grow(struct scratch_buffer *buf) {
    size_t doubled = buf->length * 2;
    if (doubled <= buf->length)
        return false; /* size_t overflow: refuse, like glibc */
    return scratch_buffer__grow_to(buf, doubled, false);
}

static inline bool scratch_buffer_grow_preserve(struct scratch_buffer *buf) {
    size_t doubled = buf->length * 2;
    if (doubled <= buf->length)
        return false;
    return scratch_buffer__grow_to(buf, doubled, true);
}

static inline bool scratch_buffer_set_array_size(struct scratch_buffer *buf, size_t nelem,
                                                 size_t size) {
    if (size != 0 && nelem > (size_t)-1 / size)
        return false;
    return scratch_buffer__grow_to(buf, nelem * size, true);
}

#endif /* PURELIBC_SHIM_SCRATCH_BUFFER_H */
