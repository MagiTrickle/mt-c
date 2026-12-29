#ifndef MT_CONFIG_RULE_STORE_H
#define MT_CONFIG_RULE_STORE_H

#include <stdio.h>
#include <zlib.h>

#include "magitrickle/models.h"

/* The first byte cannot start a UTF-8 or BOM-prefixed YAML document.
 * The outer version is independent of the settings schema version. */
#define MT_STORE_MAGIC "\211MTCFG1\n"
#define MT_STORE_META_LIMIT ((size_t)8 * 1024 * 1024)

/* Parse the settings and create empty panels with the IDs from the header.
 * The caller owns all panels, including on a later error. */
typedef mt_err_t (*mt_store_header_fn)(void *ctx, const char *yaml, size_t length,
                                        mt_config_t **panels);
mt_err_t mt_store_read(FILE *file, mt_store_header_fn parse, void *ctx,
                       const mt_config_t *active, bool *require_snapshot_reuse);
mt_err_t mt_store_write(gzFile out, const mt_config_t *cfg, const void *yaml, size_t length);
/* Borrow the stream just after a verified MT_STORE_MAGIC. */
bool mt_store_matches(FILE *body, const mt_config_t *cfg, const void *yaml, size_t length);

#endif
