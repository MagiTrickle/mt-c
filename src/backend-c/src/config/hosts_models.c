#include "magitrickle/hosts_json.h"
#include "magitrickle/models.h"
#include "magitrickle/source_index.h"
#include "rows.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mt_hosts_rule_free(mt_hosts_rule_t *r) {
    if (!r) { return; }
    free(r->address); free(r->type); free(r->rule); free(r);
}
void mt_hosts_group_free(mt_hosts_group_t *g) {
    if (!g) { return; }
    free(g->name); free(g->color);
    for (size_t i = 0; i < g->n_rules; i++) { mt_hosts_rule_free(g->rules[i]); }
    free(g->rules); free(g);
}
void mt_hosts_record_free(mt_hosts_record_t *r) {
    if (!r) { return; }
    free(r->rule); free(r->address); free(r);
}
void mt_hosts_records_free(mt_hosts_record_t **r, size_t count) {
    for (size_t i = 0; i < count; i++) { mt_hosts_record_free(r[i]); }
    free(r);
}
void mt_hosts_subscription_free(mt_hosts_subscription_t *s) {
    if (!s) { return; }
    free(s->name); free(s->url); free(s->fetch_iface); mt_hosts_records_free(s->rules, s->n_rules);
    for (size_t i = 0; i < s->n_overrides; i++) {
        free(s->overrides[i]->rule); free(s->overrides[i]->address); free(s->overrides[i]);
    }
    free(s->overrides); free(s);
}
void mt_hosts_config_clear(mt_hosts_config_t *c) {
    if (!c) { return; }
    if (c->groups) {
        for (size_t i = 0; i < c->n_groups; i++) { mt_hosts_group_free(c->groups[i]); }
    }
    if (c->subscriptions) {
        for (size_t i = 0; i < c->n_subscriptions; i++) { mt_hosts_subscription_free(c->subscriptions[i]); }
    }
    free(c->groups); free(c->subscriptions); memset(c, 0, sizeof(*c));
}

static const cJSON *field(const cJSON *j, const char *name) {
    return cJSON_GetObjectItemCaseSensitive(j, name);
}
static mt_err_t string_value(const cJSON *j, const char *key, char **out,
                             const char *fallback, size_t limit, bool nonempty) {
    const cJSON *v = field(j, key);
    if (v && !cJSON_IsString(v)) { return MT_ERR_INVAL; }
    const char *s = v ? v->valuestring : fallback;
    if (!s || strlen(s) > limit) { return MT_ERR_INVAL; }
    if (nonempty) {
        const char *p = s;
        while (*p && isspace((unsigned char)*p)) { p++; }
        if (!*p) { return MT_ERR_INVAL; }
    }
    return mt_strset(out, s);
}
static mt_err_t boolean_value(const cJSON *j, const char *key, bool *out, bool fallback) {
    const cJSON *v = field(j, key);
    if (v && !cJSON_IsBool(v)) { return MT_ERR_INVAL; }
    *out = v ? cJSON_IsTrue(v) : fallback;
    return MT_OK;
}
static mt_err_t number_value(const cJSON *j, const char *key, uint32_t *out,
                             uint32_t fallback, uint32_t min, uint32_t max) {
    const cJSON *v = field(j, key);
    if (!v) { *out = fallback; return MT_OK; }
    if (!cJSON_IsNumber(v) || !isfinite(v->valuedouble) || v->valuedouble < min ||
        v->valuedouble > max || floor(v->valuedouble) != v->valuedouble) { return MT_ERR_INVAL; }
    *out = (uint32_t)v->valuedouble;
    return MT_OK;
}
static mt_err_t id_value(const cJSON *j, mt_id_t *id, mt_id_pool_t *pool) {
    const cJSON *v = field(j, "id");
    if (!v) { return mt_id_pool_unique(pool, NULL, id); }
    if (!cJSON_IsString(v) || mt_id_parse(v->valuestring, id) != MT_OK) { return MT_ERR_INVAL; }
    return mt_id_set_add(&pool->used, *id);
}
static bool object_valid(const cJSON *j) {
    if (!cJSON_IsObject(j)) { return false; }
    /* Duplicate JSON/YAML keys must not silently shadow a configured value. */
    for (const cJSON *a = j->child; a; a = a->next) {
        for (const cJSON *b = a->next; b; b = b->next) {
            if (a->string && b->string && !strcmp(a->string, b->string)) { return false; }
        }
    }
    return true;
}
typedef struct pair_key {
    unsigned char bytes[320];
    size_t len;
} pair_key_t;

static mt_err_t pair_key(const char *domain, const char *address, pair_key_t *key) {
    if (!domain || !address) { return MT_ERR_INVAL; }
    size_t dn = strlen(domain) + 1, an = strlen(address);
    if (dn >= sizeof(key->bytes) || an >= sizeof(key->bytes) - dn) { return MT_ERR_LIMIT; }
    if (!key) { return MT_OK; } /* Keep the same limit when indexing without a copy. */
    memcpy(key->bytes, domain, dn);
    memcpy(key->bytes + dn, address, an);
    key->len = dn + an;
    return MT_OK;
}
static mt_err_t array_size(const cJSON *j, size_t *n) {
    if (!j) { *n = 0; return MT_OK; }
    if (!cJSON_IsArray(j)) { return MT_ERR_INVAL; }
    *n = (size_t)cJSON_GetArraySize(j);
    return *n > MT_HOSTS_MAX_RECORDS ? MT_ERR_LIMIT : MT_OK;
}

static mt_err_t append_manual_rule(mt_hosts_group_t *group, mt_hosts_rule_t *rule,
                                    mt_lookup_t *pairs) {
    /* Embedded separators cannot collide with a regex containing punctuation. */
    char key[MT_HOSTS_MAX_PATTERN_BYTES + sizeof(MT_RULE_NAMESPACE) + INET6_ADDRSTRLEN + 2];
    size_t type_len = strlen(rule->type) + 1, rule_len = strlen(rule->rule) + 1;
    size_t address_len = strlen(rule->address);
    memcpy(key, rule->type, type_len);
    memcpy(key + type_len, rule->rule, rule_len);
    memcpy(key + type_len + rule_len, rule->address, address_len);
    bool inserted = false;
    mt_err_t err = mt_lookup_put(pairs, key, type_len + rule_len + address_len, 0, &inserted);
    if (err == MT_OK && !inserted) { err = MT_ERR_EXIST; }
    if (err == MT_OK) { group->rules[group->n_rules++] = rule; }
    else { mt_hosts_rule_free(rule); }
    return err;
}

mt_err_t mt_hosts_read_rule(const cJSON *item, mt_hosts_group_t *g,
                            mt_id_pool_t *ids, mt_lookup_t *pairs) {
    if (!object_valid(item)) { return MT_ERR_INVAL; }
    mt_hosts_rule_t *r = calloc(1, sizeof(*r));
    if (!r) { return MT_ERR_NOMEM; }
    mt_err_t err = id_value(item, &r->id, ids);
    if (err == MT_OK) { err = string_value(item, "type", &r->type, MT_RULE_DOMAIN, 9, true); }
    if (err == MT_OK) { err = string_value(item, "rule", &r->rule, NULL, MT_HOSTS_MAX_PATTERN_BYTES, true); }
    if (err == MT_OK) { err = mt_hosts_normalize_rule(r->type, &r->rule); }
    if (err == MT_OK) { err = boolean_value(item, "enable", &r->enable, false); }
    if (err == MT_OK) { err = string_value(item, "address", &r->address, NULL, 64, true); }
    if (err == MT_OK) { err = mt_hosts_normalize_address(&r->address, AF_UNSPEC, false); }
    if (err != MT_OK) { mt_hosts_rule_free(r); return err; }
    return append_manual_rule(g, r, pairs);
}

static mt_err_t parse_group(const cJSON *j, mt_hosts_group_t *g, mt_id_pool_t *ids) {
    if (!object_valid(j)) { return MT_ERR_INVAL; }
    uint32_t priority = 0;
    mt_err_t err = id_value(j, &g->id, ids);
    if (err == MT_OK) { err = string_value(j, "name", &g->name, NULL, 255, true); }
    if (err == MT_OK) { err = string_value(j, "color", &g->color, "#ffffff", 7, false); }
    if (err == MT_OK) {
        mt_group_t color = {.color = g->color};
        err = mt_group_normalize_color(&color); g->color = color.color;
    }
    if (err == MT_OK) { err = boolean_value(j, "enable", &g->enable, false); }
    if (err == MT_OK) { err = number_value(j, "priority", &priority, MT_GROUP_DEFAULT_PRIORITY, MT_PRIORITY_MIN, MT_PRIORITY_MAX); }
    g->priority = (uint16_t)priority;
    const cJSON *rules = field(j, "rules"), *item;
    size_t count = 0;
    if (err == MT_OK) { err = array_size(rules, &count); }
    if (err == MT_OK && count && g->rules) { return MT_ERR_INVAL; }
    if (err == MT_OK && count && !(g->rules = calloc(count, sizeof(*g->rules)))) { err = MT_ERR_NOMEM; }
    mt_lookup_t pairs = {0};
    cJSON_ArrayForEach(item, rules) {
        if (err != MT_OK) { break; }
        err = mt_hosts_read_rule(item, g, ids, &pairs);
    }
    mt_lookup_clear(&pairs);
    return err;
}

mt_err_t mt_hosts_read_record(const cJSON *j, mt_hosts_subscription_t *s,
                              mt_id_pool_t *ids, mt_lookup_t *pairs) {
    if (!object_valid(j)) { return MT_ERR_INVAL; }
    mt_hosts_record_t *r = calloc(1, sizeof(*r));
    if (!r) { return MT_ERR_NOMEM; }
    mt_err_t err = id_value(j, &r->id, ids);
    if (err == MT_OK) { err = string_value(j, "rule", &r->rule, NULL, 255, true); }
    if (err == MT_OK) { err = string_value(j, "address", &r->address, NULL, 64, true); }
    if (err == MT_OK) { err = mt_hosts_normalize_domain(&r->rule); }
    if (err == MT_OK) { err = mt_hosts_normalize_address(&r->address, AF_UNSPEC, false); }
    if (err == MT_OK) { err = boolean_value(j, "enable", &r->enable, true); }
    pair_key_t key; bool inserted = false;
    if (err == MT_OK) { err = pair_key(r->rule, r->address, &key); }
    if (err == MT_OK) { err = mt_lookup_put(pairs, key.bytes, key.len, 0, &inserted); }
    if (err == MT_OK && !inserted) { err = MT_ERR_EXIST; }
    if (err != MT_OK) { mt_hosts_record_free(r); return err; }
    s->rules[s->n_rules++] = r;
    return MT_OK;
}

mt_err_t mt_hosts_read_override(const cJSON *item, mt_hosts_subscription_t *s) {
    if (!object_valid(item)) { return MT_ERR_INVAL; }
    mt_hosts_override_t *o = calloc(1, sizeof(*o));
    if (!o) { return MT_ERR_NOMEM; }
    s->overrides[s->n_overrides++] = o;
    mt_err_t err = string_value(item, "rule", &o->rule, NULL, 255, true);
    if (err == MT_OK) { err = string_value(item, "address", &o->address, NULL, 64, true); }
    if (err == MT_OK) { err = mt_hosts_normalize_domain(&o->rule); }
    if (err == MT_OK) { err = mt_hosts_normalize_address(&o->address, AF_UNSPEC, false); }
    if (err == MT_OK) { err = boolean_value(item, "enable", &o->enable, false); }
    return err;
}

static mt_err_t parse_subscription(const cJSON *j, mt_hosts_subscription_t *s, mt_id_pool_t *ids, bool persisted) {
    if (!object_valid(j)) { return MT_ERR_INVAL; }
    mt_err_t err = id_value(j, &s->id, ids);
    uint32_t priority = 0;
    if (err == MT_OK) { err = string_value(j, "name", &s->name, NULL, 255, true); }
    if (err == MT_OK) { err = string_value(j, "url", &s->url, NULL, 4096, true); }
    if (err == MT_OK && strncmp(s->url, "https://", 8) != 0 && strncmp(s->url, "http://", 7) != 0) { err = MT_ERR_INVAL; }
    const cJSON *iface = field(j, persisted ? "fetch_interface" : "fetchInterface");
    if (err == MT_OK && iface && !cJSON_IsNull(iface)) {
        if (!cJSON_IsString(iface) || !mt_subscription_fetch_interface_valid(iface->valuestring)) {
            err = MT_ERR_INVAL;
        } else if (*iface->valuestring) { err = mt_strset(&s->fetch_iface, iface->valuestring); }
    }
    if (err == MT_OK) { err = boolean_value(j, "enable", &s->enable, false); }
    if (err == MT_OK) { err = number_value(j, "priority", &priority, MT_SUBSCRIPTION_DEFAULT_PRIORITY, MT_PRIORITY_MIN, MT_PRIORITY_MAX); }
    s->priority = (uint16_t)priority;
    if (err == MT_OK) { err = number_value(j, "interval", &s->interval, 86400, 0, UINT32_MAX); }
    if (err == MT_OK) { err = number_value(j, field(j, "last_update") ? "last_update" : "lastUpdate", &s->last_update, 0, 0, UINT32_MAX); }
    const cJSON *rules = field(j, "rules"), *item;
    size_t count = 0;
    if (err == MT_OK) { err = array_size(rules, &count); }
    if (err == MT_OK && count && s->rules) { return MT_ERR_INVAL; }
    if (err == MT_OK && count && !(s->rules = calloc(count, sizeof(*s->rules)))) { err = MT_ERR_NOMEM; }
    mt_lookup_t pairs = {0};
    cJSON_ArrayForEach(item, rules) {
        if (err != MT_OK) { break; }
        err = mt_hosts_read_record(item, s, ids, &pairs);
    }
    mt_lookup_clear(&pairs);
    const cJSON *overrides = field(j, "overrides");
    s->overrides_present = overrides != NULL;
    if (err == MT_OK) { err = array_size(overrides, &count); }
    if (err == MT_OK && count && s->overrides) { return MT_ERR_INVAL; }
    if (err == MT_OK && count && !(s->overrides = calloc(count, sizeof(*s->overrides)))) { err = MT_ERR_NOMEM; }
    cJSON_ArrayForEach(item, overrides) {
        if (err != MT_OK) { break; }
        err = mt_hosts_read_override(item, s);
    }
    if (err == MT_OK && persisted) { err = mt_hosts_sub_merge_overrides(s, NULL); }
    return err;
}

mt_err_t mt_hosts_read_config(const cJSON *j, mt_hosts_config_t *out, bool persisted,
                              mt_id_pool_t *group_ids, mt_id_pool_t *sub_ids) {
    mt_err_t err = object_valid(j) ? MT_OK : MT_ERR_INVAL;
    const cJSON *groups = field(j, "groups"), *subs = field(j, "subscriptions"), *item;
    size_t ng = 0, ns = 0;
    if (err == MT_OK) { err = array_size(groups, &ng); }
    if (err == MT_OK) { err = array_size(subs, &ns); }
    if (err != MT_OK) { return err; }
    if ((out->groups && ng != out->n_groups) || (out->subscriptions && ns != out->n_subscriptions)) {
        return MT_ERR_INVAL;
    }
    if (ng && !out->groups && !(out->groups = calloc(ng, sizeof(*out->groups)))) { return MT_ERR_NOMEM; }
    if (ns && !out->subscriptions && !(out->subscriptions = calloc(ns, sizeof(*out->subscriptions)))) { return MT_ERR_NOMEM; }
    out->n_groups = ng;
    out->n_subscriptions = ns;
    size_t records = 0, i = 0;
    cJSON_ArrayForEach(item, groups) {
        if (i >= ng) { return MT_ERR_INVAL; }
        mt_hosts_group_t **slot = &out->groups[i++];
        if (!*slot && !(*slot = calloc(1, sizeof(**slot)))) { return MT_ERR_NOMEM; }
        err = parse_group(item, *slot, group_ids);
        if (err != MT_OK) { return err; }
        records += (*slot)->n_rules;
        if (records > MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    }
    mt_id_set_clear(&group_ids->used); /* IDs are global within each collection. */
    i = 0;
    cJSON_ArrayForEach(item, subs) {
        if (i >= ns) { return MT_ERR_INVAL; }
        mt_hosts_subscription_t **slot = &out->subscriptions[i++];
        if (!*slot && !(*slot = calloc(1, sizeof(**slot)))) { return MT_ERR_NOMEM; }
        err = parse_subscription(item, *slot, sub_ids, persisted);
        if (err != MT_OK) { return err; }
        records += (*slot)->n_rules;
        if (records > MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    }
    out->present = true;
    return MT_OK;
}

mt_err_t mt_hosts_config_parse_json(const cJSON *j, mt_hosts_config_t *out,
                                   bool persisted, char *message, size_t size) {
    memset(out, 0, sizeof(*out));
    mt_id_pool_t ids = {0};
    mt_err_t err = mt_hosts_read_config(j, out, persisted, &ids, &ids);
    mt_id_set_clear(&ids.used);
    if (err != MT_OK) {
        if (message && size) { snprintf(message, size, "Invalid domain addresses: check IDs, names, rule types/patterns, IPv4/IPv6 addresses, download interfaces and duplicate records"); }
        mt_hosts_config_clear(out); return err;
    }
    return MT_OK;
}

mt_err_t mt_hosts_config_clone(mt_hosts_config_t *out, const mt_hosts_config_t *source) {
    /* Config cloning is off the DNS hot path and intentionally uses the same
     * canonical serializer/validator as snapshot export, preventing drift. */
    cJSON *j = mt_hosts_config_json(source, true);
    if (!j) { return MT_ERR_NOMEM; }
    mt_err_t err = mt_hosts_config_parse_json(j, out, true, NULL, 0); cJSON_Delete(j);
    if (err != MT_OK) { return err; }
    if (out->n_subscriptions != source->n_subscriptions) {
        mt_hosts_config_clear(out); return MT_ERR_STATE;
    }
    out->present = source->present;
    for (size_t i = 0; i < out->n_subscriptions; i++) {
        mt_hosts_subscription_t *dst = out->subscriptions[i];
        const mt_hosts_subscription_t *src = source->subscriptions[i];
        if (!dst || !src || !mt_id_equal(dst->id, src->id)) {
            mt_hosts_config_clear(out); return MT_ERR_STATE;
        }
        dst->revision = src->revision;
        dst->last_check = src->last_check;
        dst->sync_pending = src->sync_pending;
    }
    return MT_OK;
}

static mt_err_t override_set(mt_hosts_subscription_t *s, mt_lookup_t *index, size_t *capacity,
                              const char *domain, const char *address, bool enable) {
    if (enable && !index->len) { return MT_OK; }
    pair_key_t key; mt_err_t err = pair_key(domain, address, &key);
    size_t found;
    if (err != MT_OK) { return err; }
    if (mt_lookup_get(index, key.bytes, key.len, &found)) { s->overrides[found]->enable = enable; return MT_OK; }
    if (enable) { return MT_OK; } /* enabled is the source default, not an exception */
    if (s->n_overrides >= MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    mt_hosts_override_t *o = calloc(1, sizeof(*o));
    if (!o) { return MT_ERR_NOMEM; }
    err = mt_strset(&o->rule, domain);
    if (err == MT_OK) { err = mt_strset(&o->address, address); }
    if (err == MT_OK && s->n_overrides == *capacity) {
        size_t cap = *capacity ? *capacity * 2 : 8;
        if (cap > MT_HOSTS_MAX_RECORDS) { cap = MT_HOSTS_MAX_RECORDS; }
        mt_hosts_override_t **items = realloc(s->overrides, cap * sizeof(*items));
        if (!items) { err = MT_ERR_NOMEM; }
        else { s->overrides = items; *capacity = cap; }
    }
    if (err != MT_OK) { free(o->rule); free(o->address); free(o); return err; }
    o->enable = enable;
    err = mt_lookup_put(index, key.bytes, key.len, s->n_overrides, NULL);
    if (err != MT_OK) { free(o->rule); free(o->address); free(o); return err; }
    s->overrides[s->n_overrides++] = o; return MT_OK;
}
mt_err_t mt_hosts_sub_merge_overrides(mt_hosts_subscription_t *next, const mt_hosts_subscription_t *old) {
    mt_lookup_t index = {0}; mt_err_t err = MT_OK;
    size_t capacity = next->n_overrides;
    pair_key_t key;
    for (size_t i = 0; err == MT_OK && i < next->n_overrides; i++) {
        err = pair_key(next->overrides[i]->rule, next->overrides[i]->address, &key);
        bool inserted = false;
        if (err == MT_OK) { err = mt_lookup_put(&index, key.bytes, key.len, i, &inserted); }
        if (err == MT_OK && !inserted) { err = MT_ERR_EXIST; }
    }
    for (size_t i = 0; err == MT_OK && !next->overrides_present && old && i < old->n_overrides; i++) {
        const mt_hosts_override_t *o = old->overrides[i];
        err = override_set(next, &index, &capacity, o->rule, o->address, o->enable);
    }
    /* Enabled is the source default. Re-enabling removes a prior exception;
     * disabled pairs remain known while temporarily absent from the source. */
    for (size_t i = 0; err == MT_OK && i < next->n_rules; i++) {
        const mt_hosts_record_t *r = next->rules[i];
        err = override_set(next, &index, &capacity, r->rule, r->address, r->enable);
    }
    mt_lookup_clear(&index);
    if (err == MT_OK) {
        size_t kept = 0;
        for (size_t i = 0; i < next->n_overrides; i++) {
            mt_hosts_override_t *o = next->overrides[i];
            if (!o->enable) { next->overrides[kept++] = o; }
            else { free(o->rule); free(o->address); free(o); }
        }
        next->n_overrides = kept;
    }
    return err;
}
mt_err_t mt_hosts_sub_reconcile(const mt_hosts_subscription_t *s, mt_hosts_record_t **rules,
                                size_t count, const mt_hosts_config_t *existing) {
    mt_source_index_t previous = {.key_at = mt_hosts_key};
    mt_lookup_t overrides = {0};
    pair_key_t key;
    mt_id_pool_t pool = {0};
    mt_err_t err = mt_id_set_reserve(&pool.used, s->n_rules);
    for (size_t i = 0; err == MT_OK && i < existing->n_subscriptions; i++) {
        const mt_hosts_subscription_t *source = existing->subscriptions[i];
        err = mt_id_set_add(&pool.used, source->id);
        for (size_t k = 0; err == MT_OK && k < source->n_rules; k++) {
            if (!source->rules[k]) { continue; }
            err = mt_id_set_add(&pool.used, source->rules[k]->id);
        }
    }
    if (err == MT_OK && s->n_rules) { err = mt_source_index_build(&previous, NULL, 0, s->n_rules); }
    if (err == MT_OK) { err = mt_lookup_reserve(&overrides, s->n_overrides); }
    for (size_t i = 0; err == MT_OK && i < s->n_rules; i++) {
        if (!s->rules[i]) { continue; }
        mt_source_key_t pair = mt_hosts_key(s->rules, i);
        err = pair_key(pair.rule, pair.address, NULL);
        if (err == MT_OK) { mt_source_index_row(&previous, s->rules, pair, i + 1); }
    }
    for (size_t i = 0; err == MT_OK && i < s->n_overrides; i++) {
        err = pair_key(s->overrides[i]->rule, s->overrides[i]->address, &key);
        if (err == MT_OK) { err = mt_lookup_put(&overrides, key.bytes, key.len, i, NULL); }
    }
    for (size_t i = 0; err == MT_OK && i < count; i++) {
        size_t found;
        if (!rules[i]) { err = MT_ERR_INVAL; break; }
        mt_source_key_t pair = mt_hosts_key(rules, i);
        err = pair_key(pair.rule, pair.address, s->n_overrides ? &key : NULL);
        if (err != MT_OK) { break; }
        size_t row = previous.cap ? mt_source_index_row(&previous, s->rules, pair, 0) : 0;
        if (row) {
            rules[i]->id = s->rules[row - 1]->id;
            rules[i]->enable = s->rules[row - 1]->enable;
        } else {
            /* Every previous row and source ID is already reserved, including
             * survivors that appear later in the new list. */
            err = mt_id_set_add(&pool.used, rules[i]->id);
            if (err == MT_ERR_EXIST) { err = mt_id_pool_unique(&pool, NULL, &rules[i]->id); }
        }
        if (s->n_overrides && mt_lookup_get(&overrides, key.bytes, key.len, &found)) {
            rules[i]->enable = s->overrides[found]->enable;
        }
    }
    free(previous.rows); mt_lookup_clear(&overrides); mt_id_set_clear(&pool.used);
    return err;
}

mt_err_t mt_hosts_sub_refresh_reserved(mt_hosts_subscription_t *s, mt_hosts_record_t **rules,
                                       size_t count, const mt_hosts_config_t *existing) {
    mt_hosts_config_t one = {.subscriptions = &s, .n_subscriptions = 1};
    mt_err_t err = mt_hosts_sub_reconcile(s, rules, count, existing ? existing : &one);
    if (err != MT_OK) { return err; }
    mt_hosts_records_free(s->rules, s->n_rules); s->rules = rules; s->n_rules = count;
    return MT_OK;
}

mt_err_t mt_hosts_sub_refresh(mt_hosts_subscription_t *s, mt_hosts_record_t **rules, size_t count) {
    return mt_hosts_sub_refresh_reserved(s, rules, count, NULL);
}

mt_err_t mt_hosts_config_check_limits(const mt_hosts_config_t *c) {
    if (!c || (c->n_groups && !c->groups) || (c->n_subscriptions && !c->subscriptions)) {
        return MT_ERR_INVAL;
    }
    mt_err_t err = MT_OK; size_t count = 0;
    for (size_t kind = 0; kind < 2 && err == MT_OK; kind++) {
        mt_id_set_t ids = {0};
        size_t n = kind ? c->n_subscriptions : c->n_groups;
        if (n > MT_HOSTS_MAX_RECORDS) { err = MT_ERR_LIMIT; break; }
        for (size_t i = 0; i < n; i++) {
            const mt_hosts_subscription_t *sub = kind ? c->subscriptions[i] : NULL;
            const mt_hosts_group_t *group = kind ? NULL : c->groups[i];
            if ((kind && (!sub || (sub->n_rules && !sub->rules))) ||
                (!kind && (!group || (group->n_rules && !group->rules)))) {
                err = MT_ERR_INVAL; break;
            }
            if (sub && !mt_subscription_fetch_interface_valid(sub->fetch_iface)) {
                err = MT_ERR_INVAL; break;
            }
            const mt_id_t *id = kind ? &sub->id : &group->id;
            size_t rules = kind ? sub->n_rules : group->n_rules;
            if (rules > MT_HOSTS_MAX_RECORDS - count) { err = MT_ERR_LIMIT; break; }
            count += rules;
            err = mt_id_set_add(&ids, *id);
            for (size_t r = 0; err == MT_OK && r < rules; r++) {
                if ((kind && !sub->rules[r]) || (!kind && !group->rules[r])) {
                    err = MT_ERR_INVAL; break;
                }
                mt_id_t row = kind ? sub->rules[r]->id : group->rules[r]->id;
                err = mt_id_set_add(&ids, row);
            }
            if (err != MT_OK) { break; }
        }
        mt_id_set_clear(&ids);
    }
    return err;
}
