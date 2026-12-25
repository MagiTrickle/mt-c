/* Common fields of routing group and subscription requests. */
#ifndef MT_API_RULE_REQUEST_H
#define MT_API_RULE_REQUEST_H

#include "magitrickle/app.h"
#include "magitrickle/lookup.h"
#include "magitrickle/rules_json.h"

static inline mt_err_t request_id(const cJSON *obj, mt_id_t *id, bool *present)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, "id");
    *present = item && !cJSON_IsNull(item);
    if (!*present) { return MT_OK; }
    return cJSON_IsString(item) ? mt_id_parse(item->valuestring, id) : MT_ERR_INVAL;
}

static inline const char *request_string(const cJSON *obj, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsString(item) ? item->valuestring : "";
}

static inline bool request_enabled(const cJSON *obj, bool fallback)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, "enable");
    return cJSON_IsBool(item) ? cJSON_IsTrue(item) : fallback;
}

static inline mt_id_t route_id_at(const mt_app_t *app, bool subscriptions, size_t pos)
{
    return subscriptions ? mt_app_subscription_at(app, pos)->id
                         : mt_ruleset_group(mt_app_user_group_at(app, pos))->id;
}

/* Most PUTs keep the same order. Build a temporary index only on a mismatch. */
static inline mt_err_t request_position(const mt_app_t *app, bool subscriptions, mt_lookup_t *index,
                                        const cJSON *req, size_t pos, size_t *out)
{
    size_t count = subscriptions ? mt_app_subscription_count(app) : mt_app_user_group_count(app);
    *out = count;
    mt_id_t id; bool present;
    if (!count || request_id(req, &id, &present) != MT_OK || !present) { return MT_OK; }
    if (pos < count && mt_id_equal(route_id_at(app, subscriptions, pos), id)) {
        *out = pos;
        return MT_OK;
    }
    if (!index->len) {
        mt_err_t err = mt_lookup_reserve(index, count);
        for (size_t i = 0; i < count && err == MT_OK; i++) {
            mt_id_t key = route_id_at(app, subscriptions, i);
            err = mt_lookup_put(index, key.b, sizeof(key.b), i, NULL);
        }
        if (err != MT_OK) { return err; }
    }
    mt_lookup_get(index, id.b, sizeof(id.b), out);
    return MT_OK;
}

#endif
