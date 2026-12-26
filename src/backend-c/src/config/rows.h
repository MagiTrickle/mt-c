#ifndef MT_CONFIG_ROWS_H
#define MT_CONFIG_ROWS_H

#include "magitrickle/hosts_json.h"
#include "magitrickle/id_pool.h"
#include "magitrickle/lookup.h"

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
