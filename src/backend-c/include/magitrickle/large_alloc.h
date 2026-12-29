#ifndef MAGITRICKLE_LARGE_ALLOC_H
#define MAGITRICKLE_LARGE_ALLOC_H

#include <stddef.h>

/* For independently replaceable buffers. Always release with the original
 * size, including after a partially completed load. */
void *mt_large_alloc(size_t bytes);
void mt_large_free(void *memory, size_t bytes);

/* Static share for a persistent data structure. When staging a new model
 * leave at least half the currently available RAM for the matcher and OS. */
size_t mt_large_budget(void);
size_t mt_staging_budget(void);

#endif
