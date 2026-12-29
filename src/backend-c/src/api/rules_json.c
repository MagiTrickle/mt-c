/* JSON for routing groups and subscription lists. Attach each child as soon
 * as it exists so a failure at any field can unwind from the root. */
#include "rules_output.h"
#include "magitrickle/bytebuf.h"

#include <limits.h>

static bool add_id(cJSON *obj, mt_id_t id)
{
    char text[MT_ID_STR_LEN];
    mt_id_format(id, text);
    return mt_json_add_static(obj, "id", cJSON_CreateString(text));
}

/* Keys are literals. Large rule arrays need no second copy of their text. */
static bool add_text(cJSON *obj, const char *key, const char *value)
{
    return mt_json_add_static(obj, key, cJSON_CreateStringReference(value ? value : ""));
}

cJSON *mt_rule_json(const mt_rule_t *r)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_id(obj, r->id) || !add_text(obj, "name", r->name) ||
        !add_text(obj, "type", r->type) || !add_text(obj, "rule", r->rule) ||
        !mt_json_add_static(obj, "enable", cJSON_CreateBool(r->enable))) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

static cJSON *sub_rule_json(const mt_sub_rule_t *r)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_id(obj, r->id) || !add_text(obj, "rule", r->rule) ||
        !add_text(obj, "type", r->type) ||
        !mt_json_add_static(obj, "enable", cJSON_CreateBool(r->enable))) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

/* cJSON normally holds 5-6 nodes per row while building the final string.
 * Keep just one row for large responses. Only cJSON output and array
 * punctuation can reach the raw value, never unescaped rule text. */
static bool add_rows(cJSON *obj, const mt_group_t *group, mt_sub_rule_t *const *sub, size_t n,
                     mt_rows_output_t **out)
{
    /* Even short arrays can add up across groups in one HTTP response. */
    if (n && out) { return mt_rows_add(out, obj, group, sub, n); }
    if (n < 256) {
        cJSON *arr = cJSON_AddArrayToObject(obj, "rules");
        if (!arr) { return false; }
        for (size_t i = 0; i < n; i++) {
            cJSON *row = group ? mt_rule_json(group->rules[i]) : sub_rule_json(sub[i]);
            if (!mt_json_append(arr, row)) { return false; }
        }
        return true;
    }
    mt_bytebuf_t b;
    mt_bytebuf_init_bounded(&b, INT_MAX); /* same size limit as cJSON */
    bool ok = false;
    for (size_t i = 0; i < n; i++) {
        if (mt_bytebuf_append_byte(&b, i ? ',' : '[') != MT_OK) { goto done; }
        cJSON *row = group ? mt_rule_json(group->rules[i]) : sub_rule_json(sub[i]);
        if (!row) { goto done; }
        char local[384];
        char *data = cJSON_PrintPreallocated(row, local, (int)sizeof(local), false)
            ? local : cJSON_PrintUnformatted(row);
        cJSON_Delete(row);
        if (!data) { goto done; }
        mt_err_t err = mt_bytebuf_append_str(&b, data);
        if (data != local) { cJSON_free(data); }
        if (err != MT_OK) { goto done; }
    }
    if (mt_bytebuf_append(&b, "]", 2) != MT_OK) { goto done; }
    ok = mt_json_add_static(obj, "rules", cJSON_CreateRaw((const char *)b.data));
done:
    mt_bytebuf_free(&b);
    return ok;
}

cJSON *mt_group_rules_json(const mt_group_t *g)
{
    return mt_group_rules_output(g, NULL);
}

cJSON *mt_group_rules_output(const mt_group_t *g, mt_rows_output_t **rows)
{
    cJSON *out = cJSON_CreateObject();
    if (!out || !add_rows(out, g, NULL, g->n_rules, rows)) { cJSON_Delete(out); return NULL; }
    return out;
}

cJSON *mt_group_json(const mt_group_t *g, bool with_rules)
{
    return mt_group_output(g, with_rules, NULL);
}

cJSON *mt_group_output(const mt_group_t *g, bool with_rules, mt_rows_output_t **rows)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_id(obj, g->id) || !add_text(obj, "name", g->name) ||
        !add_text(obj, "color", g->color) || !add_text(obj, "interface", g->iface) ||
        (g->profile && *g->profile && !add_text(obj, "profile", g->profile)) ||
        !cJSON_AddBoolToObject(obj, "enable", g->enable) ||
        !cJSON_AddNumberToObject(obj, "priority", g->priority) ||
        (with_rules && !add_rows(obj, g, NULL, g->n_rules, rows))) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

static bool add_overrides(cJSON *obj, const mt_subscription_t *s, mt_rows_output_t **rows)
{
    if (!s->n_overrides) { return true; }
    if (rows) { return mt_rows_add_overrides(rows, obj, s); }
    cJSON *arr = cJSON_AddArrayToObject(obj, "overrides");
    if (!arr) { return false; }
    for (size_t i = 0; i < s->n_overrides; i++) {
        const mt_sub_override_t *o = s->overrides[i];
        cJSON *row = cJSON_CreateObject();
        if (!mt_json_append(arr, row) || !add_text(row, "rule", o->rule) ||
            (o->type && !add_text(row, "type", o->type)) ||
            (o->enable >= 0 && !mt_json_add_static(row, "enable", cJSON_CreateBool(o->enable != 0)))) {
            return false;
        }
    }
    return true;
}

cJSON *mt_subscription_json(const mt_subscription_t *s)
{
    return mt_subscription_output(s, NULL);
}

cJSON *mt_subscription_output(const mt_subscription_t *s, mt_rows_output_t **rows)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_id(obj, s->id) || !add_text(obj, "name", s->name) ||
        !add_text(obj, "interface", s->iface) ||
        (s->profile && *s->profile && !add_text(obj, "profile", s->profile)) ||
        (s->fetch_iface && *s->fetch_iface && !add_text(obj, "fetchInterface", s->fetch_iface)) ||
        !cJSON_AddBoolToObject(obj, "enable", s->enable) ||
        !cJSON_AddNumberToObject(obj, "priority", s->priority) ||
        !add_text(obj, "url", s->url) || !cJSON_AddNumberToObject(obj, "interval", s->interval) ||
        !cJSON_AddNumberToObject(obj, "lastUpdate", s->last_update) ||
        !add_rows(obj, NULL, s->rules, s->n_rules, rows) || !add_overrides(obj, s, rows)) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

cJSON *mt_subscription_sync_json(const mt_subscription_t *s)
{
    return mt_subscription_sync_output(s, NULL);
}

cJSON *mt_subscription_sync_output(const mt_subscription_t *s, mt_rows_output_t **rows)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj || !add_rows(obj, NULL, s->rules, s->n_rules, rows) ||
        !cJSON_AddNumberToObject(obj, "lastUpdate", s->last_update) ||
        !add_text(obj, "url", s->url)) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

cJSON *mt_sub_preview_json(mt_sub_rule_t *const *rules, size_t n, bool summary)
{
    return mt_sub_preview_output(rules, n, summary, NULL);
}

cJSON *mt_sub_preview_output(mt_sub_rule_t *const *rules, size_t n, bool summary,
                             mt_rows_output_t **rows)
{
    cJSON *out = cJSON_CreateObject();
    if (!out) { return NULL; }
    if (!summary) {
        if (!add_rows(out, NULL, rules, n, rows)) { goto fail; }
        return out;
    }
    if (!cJSON_AddNumberToObject(out, "count", (double)n)) { goto fail; }
    cJSON *types = cJSON_AddObjectToObject(out, "types");
    if (!types) { goto fail; }
    for (size_t i = 0; i < n; i++) {
        const char *type = rules[i]->type ? rules[i]->type : "";
        cJSON *count = cJSON_GetObjectItemCaseSensitive(types, type);
        if (count) { cJSON_SetNumberValue(count, count->valuedouble + 1); }
        else if (!cJSON_AddNumberToObject(types, type, 1)) { goto fail; }
    }
    return out;
fail:
    cJSON_Delete(out);
    return NULL;
}
