#ifndef MAGITRICKLE_SOURCE_INDEX_H
#define MAGITRICKLE_SOURCE_INDEX_H

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/domain_hash.h"
#include "magitrickle/err.h"
#include "magitrickle/hosts.h"

/* One key shape per download. Routing uses text, Hosts uses a name/IP pair. */
typedef struct mt_source_key {
    const char *rule, *address;
} mt_source_key_t;

static inline mt_source_key_t mt_hosts_key(const void *array, size_t i)
{
    mt_hosts_record_t *const *rows = array;
    if (!rows || !rows[i]) { return (mt_source_key_t){0}; }
    return (mt_source_key_t){rows[i]->rule, rows[i]->address};
}

/* Rule strings outlive the index. Keep one-based row numbers in the low
 * bits and reject most collisions with the spare hash bits. The caller
 * supplies the current array on every operation since its storage can move. */
typedef struct mt_source_index {
    mt_source_key_t (*key_at)(const void *, size_t);
    size_t *rows;
    size_t cap;
} mt_source_index_t;

/* Return the first matching row or zero. On a miss optionally add a row. */
static inline size_t mt_source_index_row(mt_source_index_t *index, const void *rows,
                                         mt_source_key_t key, size_t add)
{
    size_t mask = index->cap - 1, hash = mt_domain_hash(key.rule);
    if (key.address) { hash = hash * 16777619u ^ mt_domain_hash(key.address); }
    size_t slot = hash & mask;
    while (index->rows[slot]) {
        size_t entry = index->rows[slot], row = entry & mask;
        if ((entry & ~mask) == (hash & ~mask)) {
            mt_source_key_t other = index->key_at(rows, row - 1);
            if (other.rule && !strcmp(other.rule, key.rule) &&
                (!key.address || (other.address && !strcmp(other.address, key.address)))) {
                return row;
            }
        }
        slot = (slot + 1) & mask;
    }
    if (add) { index->rows[slot] = (hash & ~mask) | add; }
    return 0;
}

static inline mt_err_t mt_source_index_build(mt_source_index_t *index, const void *array,
                                             size_t n, size_t reserve)
{
    size_t cap = 32;
    while (cap / 2 < reserve) {
        if (cap > SIZE_MAX / 2 / sizeof(*index->rows)) { return MT_ERR_NOMEM; }
        cap *= 2;
    }
    size_t *rows = calloc(cap, sizeof(*rows));
    if (!rows) { return MT_ERR_NOMEM; }
    free(index->rows);
    index->rows = rows;
    index->cap = cap;
    for (size_t i = 0; i < n; i++) {
        mt_source_key_t key = index->key_at(array, i);
        if (key.rule && *key.rule) { mt_source_index_row(index, array, key, i + 1); }
    }
    return MT_OK;
}

/* Only unique records count towards the limit. */
static inline mt_err_t mt_source_index_append(mt_source_index_t *index, const void *array,
                                              mt_source_key_t key, size_t n, size_t limit,
                                              bool *inserted)
{
    *inserted = false;
    if (n == limit) { return mt_source_index_row(index, array, key, 0) ? MT_OK : MT_ERR_LIMIT; }
    if (n == index->cap / 2) {
        if (n && mt_source_index_row(index, array, key, 0)) { return MT_OK; }
        mt_err_t err = mt_source_index_build(index, array, n, n + 1);
        if (err != MT_OK) { return err; }
    }
    *inserted = !mt_source_index_row(index, array, key, n + 1);
    return MT_OK;
}

#endif
