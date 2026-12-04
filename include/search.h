/* Purelibc declarative C ABI header: <search.h> */
#ifndef _SEARCH_H
#define _SEARCH_H

#include <bits/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct entry {
    char *key;
    void *data;
} ENTRY;

typedef enum {
    FIND = 0,
    ENTER = 1
} ACTION;

typedef enum {
    preorder = 0,
    postorder = 1,
    endorder = 2,
    leaf = 3
} VISIT;

struct hsearch_data {
    void *table;
    unsigned int size;
    unsigned int filled;
};

void insque(void *elem, void *prev);
void remque(void *elem);
void *lfind(
    const void *key,
    const void *base,
    size_t *nelp,
    size_t width,
    int (*compar)(const void *, const void *)
);
void *lsearch(
    const void *key,
    void *base,
    size_t *nelp,
    size_t width,
    int (*compar)(const void *, const void *)
);

int hcreate(size_t nel);
void hdestroy(void);
ENTRY *hsearch(ENTRY item, ACTION action);
int hcreate_r(size_t nel, struct hsearch_data *htab);
void hdestroy_r(struct hsearch_data *htab);
int hsearch_r(ENTRY item, ACTION action, ENTRY **retval, struct hsearch_data *htab);

void *tsearch(
    const void *key,
    void **rootp,
    int (*compar)(const void *, const void *)
);
void *tfind(
    const void *key,
    void *const *rootp,
    int (*compar)(const void *, const void *)
);
void *tdelete(
    const void *key,
    void **rootp,
    int (*compar)(const void *, const void *)
);
void twalk(const void *root, void (*action)(const void *nodep, VISIT which, int depth));
void tdestroy(void *root, void (*free_node)(void *nodep));

#ifdef __cplusplus
}
#endif

#endif /* _SEARCH_H */
