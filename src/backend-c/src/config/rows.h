#ifndef MT_CONFIG_ROWS_H
#define MT_CONFIG_ROWS_H

#include "magitrickle/hosts_json.h"
#include "magitrickle/id_pool.h"
#include "magitrickle/lookup.h"
#include "magitrickle/models.h"

/* MTCFG1 type codes are append-only. Code zero carries the literal type.
 * Known type strings can be shared for the lifetime of an immutable row. */
enum { MT_ROW_TYPES = 9 };
extern char *const mt_row_types[MT_ROW_TYPES];
unsigned char mt_row_type_code(const char *type);
mt_sub_rule_t *mt_cached_rule_new(const char *type, const char *text);

/* Models grown one row at a time always start with an empty vector. */
mt_err_t mt_config_grow_array(void ***array, size_t count);

/* The caller reserves a slot in the destination vector for each row. */
mt_err_t mt_hosts_read_rule(const cJSON *item, mt_hosts_group_t *group,
                            mt_id_pool_t *ids, mt_lookup_t *pairs);
mt_err_t mt_hosts_read_record(const cJSON *item, mt_hosts_subscription_t *sub,
                              mt_id_pool_t *ids, mt_lookup_t *pairs);
mt_err_t mt_hosts_read_override(const cJSON *item, mt_hosts_subscription_t *sub);

/* Attach headers to streamed rows, or read ordinary JSON into an empty model. */
mt_err_t mt_hosts_read_config(const cJSON *json, mt_hosts_config_t *out, bool persisted,
                              mt_id_pool_t *group_ids, mt_id_pool_t *sub_ids);

#endif
