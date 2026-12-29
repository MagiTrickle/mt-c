#ifndef MAGITRICKLE_LARGE_ALLOC_H
#define MAGITRICKLE_LARGE_ALLOC_H

#include <stddef.h>

/* For independently replaceable buffers. Always release with the original
 * size, including after a partially completed load. */
void *mt_large_alloc(size_t bytes);
void mt_large_free(void *memory, size_t bytes);

#endif
