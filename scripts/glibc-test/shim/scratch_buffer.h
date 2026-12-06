/* Purelibc shim: glibc-internal <scratch_buffer.h> for the test harness.
 *
 * Same contract as glibc's growable scratch buffer: storage starts inline,
 * moves to the heap on the first growth, and is returned by scratch_buffer_free. */
#ifndef PURELIBC_SHIM_SCRATCH_BUFFER_H
#define PURELIBC_SHIM_SCRATCH_BUFFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

struct scratch_buffer {
    void *data;
    size_t length;
    char __space[1024] __attribute__((aligned(16)));
};

static inline void scratch_buffer_init(struct scratch_buffer *buf) {
    buf->data = buf->__space;
    buf->length = sizeof buf->__space;
}

static inline void scratch_buffer_free(struct scratch_buffer *buf) {
    if (buf->data != buf->__space)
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
    size_t want = doubled > newlen ? doubled : newlen;
    void *fresh;
    if (buf->data == buf->__space) {
        fresh = malloc(want);
        if (fresh == NULL)
            return false;
        if (preserve)
            memcpy(fresh, buf->data, buf->length);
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
    return scratch_buffer__grow_to(buf, buf->length * 2, false);
}

static inline bool scratch_buffer_grow_preserve(struct scratch_buffer *buf) {
    return scratch_buffer__grow_to(buf, buf->length * 2, true);
}

static inline bool scratch_buffer_set_array_size(struct scratch_buffer *buf, size_t nelem,
                                                 size_t size) {
    if (size != 0 && nelem > (size_t)-1 / size)
        return false;
    return scratch_buffer__grow_to(buf, nelem * size, true);
}

#endif /* PURELIBC_SHIM_SCRATCH_BUFFER_H */
