/* Immutable MTNSIDX1/2 namespace or MTDNIDX2 exact set. A successful load returns one owned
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

/* Exact lists preserve case and include every distinct input name. */
bool mt_namespace_index_exact(const mt_namespace_index_t *index);

/* Exclude unrelated ranges before searching several lists. Pass the first
 * bytes of the byte-reversed query, folding ASCII for namespace lists
 * only. A positive result still requires a full lookup. */
enum { MT_NAMESPACE_PREFIX_BYTES = 8 };
bool mt_namespace_index_in_range(const mt_namespace_index_t *index,
                                const uint8_t prefix[MT_NAMESPACE_PREFIX_BYTES]);

/* A domain list requires a byte-exact match. A namespace list accepts
 * ASCII case-insensitive exact names and dot-boundary suffixes. */
bool mt_namespace_index_match(const mt_namespace_index_t *index, const char *name);

/* Treat each stored exact key as a case-sensitive "*.key" pattern.
 * len is the byte length of the presentation name, without its NUL. */
bool mt_namespace_index_match_wildcard(const mt_namespace_index_t *index, const char *name, size_t len);

#endif /* MAGITRICKLE_NAMESPACE_INDEX_H */
