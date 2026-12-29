#ifndef MAGITRICKLE_RULES_OUTPUT_H
#define MAGITRICKLE_RULES_OUTPUT_H

#include "magitrickle/httpd.h"
#include "magitrickle/rules_json.h"

/* Start with a NULL output per response. Builders borrow small fields only
 * until send, and retain rule arrays in insertion order. Always send
 * (even after a builder fails) to dispose of the object and all snapshots. */
typedef struct mt_rows_output mt_rows_output_t;
cJSON *mt_group_output(const mt_group_t *g, bool with_rules, mt_rows_output_t **out);
cJSON *mt_group_rules_output(const mt_group_t *g, mt_rows_output_t **out);
cJSON *mt_subscription_output(const mt_subscription_t *s, mt_rows_output_t **out);
cJSON *mt_subscription_sync_output(const mt_subscription_t *s, mt_rows_output_t **out);
cJSON *mt_sub_preview_output(mt_sub_rule_t *const *rules, size_t n, bool summary,
                             mt_rows_output_t **out);
void mt_rows_send(mt_http_res_t *res, mt_http_deferred_t *pending, int status,
                  cJSON *body, mt_rows_output_t *out);

/* The encoder retains an immutable vector or takes individual references. */
bool mt_rows_add(mt_rows_output_t **out, cJSON *obj, const mt_group_t *group,
                 mt_sub_rule_t *const *sub, size_t n);
bool mt_rows_add_overrides(mt_rows_output_t **out, cJSON *obj, const mt_subscription_t *s);
/* Read the canonical payload without consuming this snapshot. On
 * MT_ERR_AGAIN, resume with the same arguments or release the snapshot. */
typedef void (*mt_rows_visit_fn)(void *ud, const char *data, size_t size);
mt_err_t mt_rows_visit_step(mt_rows_output_t *out, const cJSON *body, mt_rows_visit_fn visit, void *ud);
bool mt_rows_prepare(mt_rows_output_t *out, const cJSON *body, size_t *length);
size_t mt_rows_next(void *ud, uint8_t *dst, size_t capacity);
void mt_rows_release(void *ud);

#endif
