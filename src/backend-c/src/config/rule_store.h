#ifndef MT_CONFIG_RULE_STORE_H
#define MT_CONFIG_RULE_STORE_H

#include <stdio.h>
#include <zlib.h>

#include "magitrickle/bytebuf.h"
#include "magitrickle/models.h"

/* The first byte cannot start a UTF-8 or BOM-prefixed YAML document.
 * The outer version is independent of the settings schema version. */
#define MT_STORE_MAGIC "\211MTCFG1\n"
#define MT_STORE_META_LIMIT ((size_t)8 * 1024 * 1024)

/* The exact package conffile marker selects one regular sibling. path
 * is a writable copy of the original name and is shortened in place.
 * On success, the caller owns the data fd, positioned at byte zero. */
mt_err_t mt_store_open_sibling(int marker, char *path, int *data);

/* Parse the settings and create empty panels with the IDs from the header.
 * The caller owns all panels, including on a later error. */
typedef mt_err_t (*mt_store_header_fn)(void *ctx, const char *yaml, size_t length,
                                        mt_config_t **panels);
mt_err_t mt_store_read(FILE *file, mt_store_header_fn parse, void *ctx,
                       const mt_config_t *active, bool *require_snapshot_reuse);
typedef struct {
    mt_bytebuf_t data; /* settings header, only for compact saves */
    mt_err_t err;
    void (*progress)(void *);
    void *ud;
    size_t pending;
} mt_store_save_t;

/* Approximate interval in uncompressed bytes. libyaml flushes at 16 KiB.
 * A single filesystem operation, including fsync, can still block. */
enum { MT_SAVE_BATCH = 16 * 1024 };
static inline void mt_store_advance(mt_store_save_t *s, size_t bytes)
{
    if (s->progress && (s->pending += bytes) >= MT_SAVE_BATCH) {
        s->pending = 0;
        s->progress(s->ud);
    }
}

mt_err_t mt_store_write(gzFile out, const mt_config_t *cfg, mt_store_save_t *save);
/* Borrow the stream just after a verified MT_STORE_MAGIC. */
bool mt_store_matches(FILE *body, const mt_config_t *cfg, mt_store_save_t *save);

#endif
