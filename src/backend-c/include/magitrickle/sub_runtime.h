#ifndef MAGITRICKLE_SUB_RUNTIME_H
#define MAGITRICKLE_SUB_RUNTIME_H

#include "magitrickle/models.h"

/* Shared projection for netfilter groups and independent DNS snapshots.
 * The name is owned by the caller, including the fallback for unnamed lists. */
bool mt_sub_runtime_enabled(const mt_subscription_t *sub);
char *mt_sub_runtime_name(const mt_subscription_t *sub);

/* The group owns its route and retains effective subscription rows until
 * rebind or rollback. Its ordinary config vector remains empty. */
mt_group_t *mt_sub_runtime_group(const mt_subscription_t *sub);

/* Borrow a source payload. Only converted wildcards need caller-owned storage. */
const char *mt_sub_pattern_view(const mt_sub_rule_t *r, char **owned);

#endif /* MAGITRICKLE_SUB_RUNTIME_H */
