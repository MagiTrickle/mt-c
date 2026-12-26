/* Per-operation random ID batches; no shared PRNG or persistent descriptor. */
#ifndef MAGITRICKLE_ID_POOL_H
#define MAGITRICKLE_ID_POOL_H

#include "magitrickle/id.h"

typedef struct mt_id_pool {
    mt_id_set_t used;
    mt_id_t ids[256];
    size_t next, available;
} mt_id_pool_t;

/* Exclude IDs from an optional, read-only baseline as well as previous draws. */
mt_err_t mt_id_pool_unique(mt_id_pool_t *pool, const mt_id_set_t *baseline, mt_id_t *out);

#endif
