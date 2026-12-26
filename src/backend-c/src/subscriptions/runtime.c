#include "magitrickle/sub_runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/id.h"
#include "magitrickle/subparse.h"

bool mt_sub_runtime_enabled(const mt_subscription_t *sub)
{
    return sub->enable && sub->iface && sub->iface[0] != '\0';
}

char *mt_sub_runtime_name(const mt_subscription_t *sub)
{
    const char *name = sub->name;
    char fallback[16 + MT_ID_STR_LEN];
    if (!name || name[0] == '\0') {
        char id_buf[MT_ID_STR_LEN];
        mt_id_format(sub->id, id_buf);
        snprintf(fallback, sizeof(fallback), "subscription:%s", id_buf);
        name = fallback;
    }
    return strdup(name);
}

mt_group_t *mt_sub_runtime_group(const mt_subscription_t *sub) {
    mt_group_t *g = mt_group_new();
    if (!g) { return NULL; }

    g->id = sub->id;
    g->priority = sub->priority;
    g->from_subscription = true;

    g->name = mt_sub_runtime_name(sub);
    if (!g->name || mt_strset(&g->iface, sub->iface) != MT_OK ||
        mt_strset(&g->profile, sub->profile) != MT_OK) {
        mt_group_free(g);
        return NULL;
    }
    g->enable = mt_sub_runtime_enabled(sub);

    g->subscription = mt_subscription_new();
    if (!g->subscription || mt_subscription_share_rules(g->subscription, sub) != MT_OK) {
        mt_group_free(g);
        return NULL;
    }
    return g;
}

const char *mt_sub_pattern_view(const mt_sub_rule_t *r, char **owned)
{
    *owned = NULL;
    const char *pattern = mt_sub_rule_pattern(r->rule);
    if (pattern != r->rule && strcmp(r->type, MT_RULE_WILDCARD) == 0) {
        *owned = mt_sub_rule_runtime_pattern(r->rule, r->type);
        return *owned;
    }
    return pattern;
}
