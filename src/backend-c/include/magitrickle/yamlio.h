/* YAML config load/save with go-yaml-v2 parity (compatibility-contract §1).
 *
 * Load: overlay-present-fields-onto-defaults semantics, yaml.v2 scalar
 * typing rules (quoted numerics are strings, `yes`/`On` are bools, bare
 * ints into durations are nanoseconds, legacy <1ms/<1s normalization),
 * `configVersion` must start with "0.", duplicate group/rule IDs fail,
 * group colors normalized. Unknown keys ignored.
 *
 * Save: byte-identical to Go SaveConfig for the same state (key order,
 * scalar styles, duration strings, flow [] for empty lists) — guarded by
 * the differential suite. Atomic write: tmp file + fsync + rename +
 * directory fsync, mode 0600.
 */
#ifndef MAGITRICKLE_YAMLIO_H
#define MAGITRICKLE_YAMLIO_H

#include <stddef.h>
#include <cjson/cJSON.h>

#include "magitrickle/err.h"
#include "magitrickle/models.h"

/* Parse YAML text into cfg (which must already hold defaults via
 * mt_config_init_defaults). On error the config may be partially
 * modified — mirroring Go's LoadConfig, callers treat it as poisoned. */
mt_err_t mt_config_load_buffer(mt_config_t *cfg, const char *buf, size_t len);

/* The limit applies symmetrically to the decoded gzip stream (text or compact).
 * New files and plain YAML retain their original format. */
#define MT_CONFIG_GZIP_LIMIT ((size_t)64 * 1024 * 1024)

/* MT_ERR_NOENT is reserved for an absent top-level file. A config.yaml
 * marker with a missing or invalid config.mtc must never trigger defaults. */
mt_err_t mt_config_load_file(mt_config_t *cfg, const char *path);
/* Offline checks and conversion must consume exactly one document and
 * reject ambiguous collections and unsupported platform settings. */
mt_err_t mt_config_load_offline(mt_config_t *cfg, const char *path);
/* Load into a distinct candidate. Verified, unchanged local lists and
 * immutable compact rows can be retained from the active configuration. */
mt_err_t mt_config_load_replacement(mt_config_t *cfg, const char *path, const mt_config_t *active);
/* The app can also stage a candidate above the ordinary staging budget
 * when it can keep the current matcher. If the flag is set, the caller
 * must reject any apply that would build a second snapshot. */
mt_err_t mt_config_load_for_reload(mt_config_t *cfg, const char *path,
                                   const mt_config_t *active, bool *require_snapshot_reuse);
mt_err_t mt_config_load_buffer_replacement(mt_config_t *cfg, const char *buf, size_t len,
                                         const mt_config_t *active);

/* Serialize the full tree exactly like Go SaveConfig (configVersion is
 * passed in — Go writes constant.Version). Returns a malloc'd buffer. */
mt_err_t mt_config_save_buffer(const mt_config_t *cfg, const char *version,
                               char **out, size_t *out_len);

/* Same field traversal as YAML, directly into a caller-owned JSON tree. */
mt_err_t mt_config_save_json(const mt_config_t *cfg, const char *version, cJSON **out);

/* Keep the canonical key order when a client supplies its own encoding of
 * nonempty rule or override arrays. Exactly one owner is non-NULL. */
typedef bool (*mt_config_json_rows_fn)(void *ud, cJSON *parent, const mt_group_t *group,
                                        const mt_subscription_t *sub, bool overrides);
mt_err_t mt_config_save_json_rows(const mt_config_t *cfg, const char *version, cJSON **out,
                                  mt_config_json_rows_fn rows, void *ud);

typedef enum {
    MT_CONFIG_YAML, MT_CONFIG_GZIP, MT_CONFIG_COMPACT
} mt_config_format_t;

/* Offline conversion writes a new 0600 file. Never replace an existing
 * destination, even when it names the input or appears during conversion. */
mt_err_t mt_config_export_file(const mt_config_t *cfg, const char *version,
                               const char *path, mt_config_format_t format);
mt_err_t mt_config_convert_file(const char *input, const char *version,
                                const char *output, mt_config_format_t format);

/* Atomic write to path (0600), preserving the existing on-disk format. */
mt_err_t mt_config_save_file(const mt_config_t *cfg, const char *version,
                             const char *path);
/* As above, with progress on the calling thread between chunks and
 * during file sync, before replacement. The callback must leave the
 * model, path, and save transaction untouched. */
mt_err_t mt_config_save_with_progress(const mt_config_t *cfg, const char *version,
                                     const char *path, void (*progress)(void *), void *ud);

#endif /* MAGITRICKLE_YAMLIO_H */
