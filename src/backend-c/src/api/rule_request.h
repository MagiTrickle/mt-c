/* Common fields of routing group and subscription requests. */
#ifndef MT_API_RULE_REQUEST_H
#define MT_API_RULE_REQUEST_H

#include <stdlib.h>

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

/* Match only requested IDs and keep row positions in request order.
 * The common single edit needs neither an allocation nor hashing. */
typedef struct {
    mt_lookup_t ids;
    size_t remaining, *rows, single;
    mt_id_t single_id;
} rule_edits_t;

static inline mt_err_t index_edits(rule_edits_t *edits, const cJSON *changes)
{
    if (!changes->child) { return MT_OK; }
    if (changes->child->next) {
        size_t count = (size_t)cJSON_GetArraySize(changes);
        mt_err_t err = mt_lookup_reserve(&edits->ids, count);
        if (err != MT_OK) { return err; }
        edits->rows = calloc(count, sizeof(*edits->rows));
        if (!edits->rows) { return MT_ERR_NOMEM; }
    } else {
        edits->rows = &edits->single;
    }
    const cJSON *change;
    cJSON_ArrayForEach(change, changes) {
        mt_id_t id; bool present;
        if (request_id(change, &id, &present) != MT_OK || !present) { return MT_ERR_INVAL; }
        if (edits->rows == &edits->single) {
            edits->single_id = id;
        } else {
            bool added;
            mt_err_t err = mt_lookup_put(&edits->ids, id.b, sizeof(id.b), edits->remaining, &added);
            if (err != MT_OK) { return err; }
            if (!added) { return MT_ERR_INVAL; }
        }
        edits->rows[edits->remaining++] = SIZE_MAX;
    }
    return MT_OK;
}

static inline void match_edit(rule_edits_t *edits, mt_id_t id, size_t row)
{
    size_t slot = 0;
    if (edits->rows == &edits->single) {
        if (!mt_id_equal(id, edits->single_id)) { return; }
    } else if (!mt_lookup_get(&edits->ids, id.b, sizeof(id.b), &slot)) {
        return;
    }
    if (edits->rows[slot] == SIZE_MAX) {
        edits->rows[slot] = row;
        edits->remaining--;
    }
}

static inline void clear_edits(rule_edits_t *edits)
{
    if (edits->rows != &edits->single) { free(edits->rows); }
    mt_lookup_clear(&edits->ids);
}

#endif
