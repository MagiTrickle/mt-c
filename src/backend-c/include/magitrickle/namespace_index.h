/* Immutable MTNSIDX1 or MTNSIDX2 namespace set. A successful load returns one owned
 * reference to a fully checked, resident copy. No file access during lookup. */
#ifndef MAGITRICKLE_NAMESPACE_INDEX_H
#define MAGITRICKLE_NAMESPACE_INDEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "magitrickle/err.h"

typedef struct mt_namespace_index mt_namespace_index_t;

/* Only regular files. On failure *out is NULL. The CRC detects accidental
 * corruption only. The caller chooses a trusted source for this policy. */
mt_err_t mt_namespace_index_load(const char *path, mt_namespace_index_t **out);
/* Re-read the complete file. An identical decoded index can share previous.
 * The caller keeps previous alive and receives an independent reference. */
mt_err_t mt_namespace_index_reload(const char *path, mt_namespace_index_t *previous,
                                  mt_namespace_index_t **out);

/* Hold a live reference throughout a lookup or retain. References may be
 * shared between threads. Retain returns NULL on NULL or counter overflow. */
mt_namespace_index_t *mt_namespace_index_retain(mt_namespace_index_t *index);
void mt_namespace_index_release(mt_namespace_index_t *index);
size_t mt_namespace_index_count(const mt_namespace_index_t *index);

/* Exclude unrelated ranges before searching several lists. Pass the first
 * bytes of the byte-reversed, lowercase query. A positive result still
 * requires the full dot-boundary lookup. */
enum { MT_NAMESPACE_PREFIX_BYTES = 8 };
bool mt_namespace_index_in_range(const mt_namespace_index_t *index,
                                const uint8_t prefix[MT_NAMESPACE_PREFIX_BYTES]);

/* ASCII case-insensitive exact name or dot-boundary suffix. */
bool mt_namespace_index_match(const mt_namespace_index_t *index, const char *name);

#endif /* MAGITRICKLE_NAMESPACE_INDEX_H */
