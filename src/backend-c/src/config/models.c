#include "magitrickle/models.h"
#include "magitrickle/namespace_index.h"
#include "magitrickle/paths.h"
#include "magitrickle/log.h"
#include "magitrickle/lookup.h"
#include "magitrickle/subparse.h"
#include "rows.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>

bool mt_subscription_fetch_interface_valid(const char *name)
{
    if (!name || !*name) { return true; }
    if (strlen(name) >= IF_NAMESIZE || strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0 || strcmp(name, "blackhole") == 0) { return false; }
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' || *p == '.')) {
            return false;
        }
    }
    return true;
}

mt_err_t mt_strset(char **dst, const char *src)
{
    char *copy = NULL;
    if (src != NULL) {
        copy = strdup(src);
        if (copy == NULL) {
            return MT_ERR_NOMEM;
        }
    }
    free(*dst);
    *dst = copy;
    return MT_OK;
}

/* ---- rule ---- */

mt_rule_t *mt_rule_new(void)
{
    return calloc(1, sizeof(mt_rule_t));
}

char *const mt_row_types[MT_ROW_TYPES] = {
    NULL, MT_RULE_DOMAIN, MT_RULE_NAMESPACE, MT_RULE_WILDCARD, MT_RULE_REGEX,
    MT_RULE_SUBNET, MT_RULE_SUBNET6, MT_RULE_DOMAIN_LIST, MT_RULE_NAMESPACE_LIST
};

unsigned char mt_row_type_code(const char *type)
{
    for (size_t i = 1; i < MT_ROW_TYPES; i++) {
        if (type == mt_row_types[i] || !strcmp(type, mt_row_types[i])) { return (unsigned char)i; }
    }
    return 0;
}

typedef struct {
    char *name, *type, *text;
} row_fields_t;

/* Allocate the model and its private strings together. Most rows have
 * no name and use one of the built-in types. Only their source text
 * needs storage. An empty name can use the final NUL of the source. */
static void *new_row(size_t base, const char *name, const char *type, const char *text,
                     row_fields_t *fields)
{
    char *known = mt_row_types[mt_row_type_code(type)];
    size_t texts = strlen(text) + 1;
    size_t names = *name ? strlen(name) + 1 : 0;
    size_t types = known ? 0 : strlen(type) + 1;
    if (texts > SIZE_MAX - base || names > SIZE_MAX - base - texts ||
        types > SIZE_MAX - base - texts - names) { return NULL; }
    char *row = malloc(base + texts + names + types);
    if (!row) { return NULL; }
    fields->text = row + base;
    memcpy(fields->text, text, texts);
    fields->name = fields->text + texts - (names ? 0 : 1);
    if (names) { memcpy(fields->name, name, names); }
    fields->type = known ? known : fields->text + texts + names;
    if (types) { memcpy(fields->type, type, types); }
    return row;
}

mt_rule_t *mt_rule_new_fields(const char *name, const char *type, const char *text)
{
    row_fields_t f;
    mt_rule_t *r = new_row(sizeof(*r), name, type, text, &f);
    if (r) {
        *r = (mt_rule_t){.inline_fields = true, .name = f.name, .type = f.type, .rule = f.text};
    }
    return r;
}

bool mt_rule_is_local_list(const char *type)
{
    return type && (!strcmp(type, MT_RULE_NAMESPACE_LIST) || !strcmp(type, MT_RULE_DOMAIN_LIST) ||
                    !strcmp(type, MT_RULE_WILDCARD_LIST));
}

mt_err_t mt_rule_prepare_namespace_list(mt_rule_t *r, const mt_rule_t *previous)
{
    if (!mt_rule_is_local_list(r->type)) { return MT_OK; }
    /* Both exact hosts and plain "*.host" masks need the original case. */
    bool exact = strcmp(r->type, MT_RULE_NAMESPACE_LIST) != 0;
    const char *kind = !exact ? "namespace" : !strcmp(r->type, MT_RULE_DOMAIN_LIST) ? "domain" : "wildcard";
    /* Treat the rule as a short local identifier. No paths, extensions,
     * URLs or downloader-provided names are interpreted here. */
    const char *name = r->rule;
    if (!name || !*name || strlen(name) > 64 || r->namespace_index) { return MT_ERR_INVAL; }
    for (const char *p = name; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '-' || *p == '_')) { return MT_ERR_INVAL; }
    }
    if (!r->enable) { return MT_OK; }
    char path[sizeof(MT_APP_STATE_DIR "/lists/.mtn") + 64];
    (void)snprintf(path, sizeof(path), MT_APP_STATE_DIR "/lists/%s.mtn", name);
    mt_namespace_index_t *prior = previous && previous->namespace_index &&
        previous->rule && !strcmp(previous->rule, name) ? previous->namespace_index : NULL;
    mt_err_t err = mt_namespace_index_reload(path, prior, &r->namespace_index);
    if (err == MT_OK && mt_namespace_index_exact(r->namespace_index) != exact) {
        /* A namespace file may have dropped children. Substituting either
         * format for the other can silently change which names are routed. */
        mt_namespace_index_release(r->namespace_index);
        r->namespace_index = NULL;
        err = MT_ERR_PROTO;
    }
    if (err != MT_OK) {
        MT_ERROR("cannot load %s list %s: %s", kind, name, mt_err_str(err));
        /* MT_ERR_NOENT is reserved for an absent top-level configuration
         * at startup. Never discard the rest of the config on a missing list. */
        return err == MT_ERR_NOENT ? MT_ERR_INVAL : err;
    }
    MT_INFO("loaded %s list %s: %zu domains%s", kind, name,
            mt_namespace_index_count(r->namespace_index),
            prior == r->namespace_index ? " (unchanged)" : "");
    return MT_OK;
}

void mt_rule_free(mt_rule_t *r)
{
    if (r == NULL) {
        return;
    }
    if (r->extra_refs) { r->extra_refs--; return; }
    mt_namespace_index_release(r->namespace_index);
    if (!r->inline_fields) {
        free(r->name);
        free(r->type);
        free(r->rule);
    }
    free(r);
}

/* ---- group ---- */

struct mt_group_vector {
    mt_rule_t **rows;
    size_t count, refs;
    mt_group_json_size_t json;
};

mt_group_json_size_t *mt_group_vector_json_size(mt_group_vector_t *v)
{
    return &v->json;
}

/* Pin a whole immutable vector in constant time on a read. A local list
 * can retain a much larger index than its JSON representation, so leave
 * those groups on the per-row path. Failure is only a missed optimization. */
void mt_group_publish_rules(mt_group_t *g)
{
    if (g->vector || g->subscription || g->n_rules < 256) { return; }
    for (size_t i = 0; i < g->n_rules; i++) {
        const mt_rule_t *r = g->rules[i];
        if (!r || !r->inline_fields || r->namespace_index) { return; }
    }
    mt_group_vector_t *v = malloc(sizeof(*v));
    if (v) {
        *v = (mt_group_vector_t){.rows = g->rules, .count = g->n_rules, .refs = 1};
        g->vector = v;
    }
}

mt_group_vector_t *mt_group_retain_vector(const mt_group_t *g)
{
    mt_group_vector_t *v = g->vector;
    if (!v || v->refs == SIZE_MAX) { return NULL; }
    v->refs++;
    return v;
}

static void free_rows(mt_rule_t **rows, size_t count)
{
    for (size_t i = 0; i < count; i++) { mt_rule_free(rows[i]); }
    free(rows);
}

void mt_group_release_vector(mt_group_vector_t *v)
{
    if (--v->refs) { return; }
    free_rows(v->rows, v->count);
    free(v);
}

mt_group_t *mt_group_new(void)
{
    mt_group_t *g = calloc(1, sizeof(*g));
    if (g != NULL) {
        g->priority = MT_GROUP_DEFAULT_PRIORITY;
    }
    return g;
}

void mt_group_clear_rules(mt_group_t *g)
{
    mt_subscription_free(g->subscription);
    g->subscription = NULL;
    if (g->vector) { mt_group_release_vector(g->vector); }
    else { free_rows(g->rules, g->n_rules); }
    g->vector = NULL;
    g->rules = NULL;
    g->n_rules = 0;
}

void mt_group_free(mt_group_t *g)
{
    if (!g) { return; }
    mt_group_clear_rules(g);
    free(g->name);
    free(g->color);
    free(g->iface);
    free(g->profile);
    free(g);
}

#define INITIAL_ARRAY_CAP 8u

mt_err_t mt_config_grow_array(void ***arr, size_t n)
{
    if (n < INITIAL_ARRAY_CAP) {
        if (!*arr) { *arr = calloc(INITIAL_ARRAY_CAP, sizeof(void *)); }
        return *arr ? MT_OK : MT_ERR_NOMEM;
    }
    if (n & (n - 1)) { return MT_OK; }
    if (n > SIZE_MAX / 2 / sizeof(void *)) { return MT_ERR_LIMIT; }
    void **next = realloc(*arr, n * 2 * sizeof(void *));
    if (!next) { return MT_ERR_NOMEM; }
    *arr = next;
    return MT_OK;
}

mt_err_t mt_group_add_rule(mt_group_t *g, mt_rule_t *r)
{
    if (g->subscription) { return MT_ERR_STATE; }
    if (g->vector) {
        if (g->vector->refs > 1) { return MT_ERR_STATE; }
        free(g->vector);
        g->vector = NULL;
    }
    mt_err_t err = mt_config_grow_array((void ***)&g->rules, g->n_rules);
    if (err != MT_OK) {
        return err;
    }
    g->rules[g->n_rules++] = r;
    return MT_OK;
}

static void *rule_vector(size_t n, size_t element_size)
{
    /* Match the geometric capacity so a later append can reuse this vector. */
    size_t cap = INITIAL_ARRAY_CAP;
    while (cap < n) {
        if (cap > SIZE_MAX / 2 / element_size) { return NULL; }
        cap *= 2;
    }
    return malloc(cap * element_size);
}

mt_err_t mt_group_share_rules(mt_group_t *dst, const mt_group_t *source)
{
    if (dst->subscription || source->subscription || dst->rules || dst->n_rules) { return MT_ERR_STATE; }
    if (!source->n_rules) { return MT_OK; }
    dst->rules = rule_vector(source->n_rules, sizeof(*dst->rules));
    if (!dst->rules) { return MT_ERR_NOMEM; }
    for (size_t i = 0; i < source->n_rules; i++) {
        mt_rule_t *r = source->rules[i];
        if (r->extra_refs == UINT16_MAX) { mt_group_clear_rules(dst); return MT_ERR_LIMIT; }
        r->extra_refs++;
        dst->rules[dst->n_rules++] = r;
    }
    return MT_OK;
}

mt_err_t mt_group_collect_rule_ids(const mt_group_t *group, mt_id_set_t *ids, bool unique)
{
    mt_err_t err = mt_id_set_reserve(ids, group->n_rules);
    for (size_t i = 0; err == MT_OK && i < group->n_rules; i++) {
        err = mt_id_set_add(ids, group->rules[i]->id);
        if (err == MT_ERR_EXIST && !unique) { err = MT_OK; }
    }
    return err;
}

static uint16_t id_half(const uint8_t *p)
{
    uint16_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

/* Validation needs no persistent lookup table. Partition four-byte IDs
 * by the first two bytes and store just their other halves. The per-bucket
 * stamp handles zero like any other value and avoids clearing a 64K table
 * between buckets. Equality of both halves is independent of byte order. */
static mt_err_t check_large_group_ids(const mt_group_t *group)
{
    enum { BUCKETS = 65536 };
    size_t n = group->n_rules;
#if SIZE_MAX > UINT32_MAX
    if (n > UINT32_MAX) { return MT_ERR_NOMEM; }
#endif
    if (n > SIZE_MAX / sizeof(uint16_t)) { return MT_ERR_NOMEM; }
    uint32_t *offsets = calloc(BUCKETS, sizeof(*offsets));
    uint32_t *seen = calloc(BUCKETS, sizeof(*seen));
    uint16_t *halves = malloc(n * sizeof(*halves));
    mt_err_t err = MT_ERR_NOMEM;
    if (!offsets || !seen || !halves) { goto done; }
    for (size_t i = 0; i < n; i++) {
        offsets[id_half(group->rules[i]->id.b)]++;
    }
    for (size_t i = 1; i < BUCKETS; i++) { offsets[i] += offsets[i - 1]; }
    for (size_t i = 0; i < n; i++) {
        const uint8_t *p = group->rules[i]->id.b;
        halves[--offsets[id_half(p)]] = id_half(p + 2);
    }
    err = MT_ERR_EXIST;
    for (uint32_t i = 0; i < BUCKETS; i++) {
        size_t end = i + 1 < BUCKETS ? offsets[i + 1] : n;
        for (size_t j = offsets[i]; j < end; j++) {
            if (seen[halves[j]] == i + 1) { goto done; }
            seen[halves[j]] = i + 1;
        }
    }
    err = MT_OK;
done:
    free(halves);
    free(seen);
    free(offsets);
    return err;
}

mt_err_t mt_group_check_rule_ids(const mt_group_t *group)
{
    if (group->n_rules > 65536) { return check_large_group_ids(group); }
    mt_id_set_t ids = {0};
    mt_err_t err = mt_group_collect_rule_ids(group, &ids, true);
    mt_id_set_clear(&ids);
    return err;
}

/* ---- subscription ---- */

mt_sub_rule_t *mt_sub_rule_new(void)
{
    return calloc(1, sizeof(mt_sub_rule_t));
}

mt_sub_rule_t *mt_cached_rule_new(const char *type, const char *text)
{
    row_fields_t f;
    mt_sub_rule_t *r = new_row(sizeof(*r), "", type, text, &f);
    if (r) {
        *r = (mt_sub_rule_t){.inline_fields = true, .type = f.type, .rule = f.text};
    }
    return r;
}

void mt_sub_rule_free(mt_sub_rule_t *r)
{
    if (r == NULL) {
        return;
    }
    if (r->extra_refs) { r->extra_refs--; return; }
    if (!r->inline_fields) {
        free(r->rule);
        free(r->type);
    }
    free(r);
}

mt_err_t mt_sub_rule_detach(mt_sub_rule_t **slot)
{
    mt_sub_rule_t *old = *slot;
    if (!old->extra_refs && !old->inline_fields) { return MT_OK; }
    mt_sub_rule_t *copy = malloc(sizeof(*copy));
    if (!copy) { return MT_ERR_NOMEM; }
    *copy = (mt_sub_rule_t){.id = old->id, .enable = old->enable};
    mt_err_t err = mt_strset(&copy->rule, old->rule);
    if (err == MT_OK) { err = mt_strset(&copy->type, old->type); }
    if (err != MT_OK) { mt_sub_rule_free(copy); return err; }
    *slot = copy;
    mt_sub_rule_free(old);
    return MT_OK;
}

mt_err_t mt_subscription_share_rules(mt_subscription_t *dst, const mt_subscription_t *source)
{
    if (dst->rules || dst->n_rules) { return MT_ERR_STATE; }
    if (!source->n_rules) { return MT_OK; }
    dst->rules = rule_vector(source->n_rules, sizeof(*dst->rules));
    if (!dst->rules) { return MT_ERR_NOMEM; }
    for (size_t i = 0; i < source->n_rules; i++) {
        mt_sub_rule_t *r = source->rules[i];
        if (r->extra_refs == UINT16_MAX) {
            while (dst->n_rules) { mt_sub_rule_free(dst->rules[--dst->n_rules]); }
            free(dst->rules); dst->rules = NULL;
            return MT_ERR_LIMIT;
        }
        r->extra_refs++;
        dst->rules[dst->n_rules++] = r;
    }
    return MT_OK;
}

mt_subscription_t *mt_subscription_new(void)
{
    mt_subscription_t *s = calloc(1, sizeof(*s));
    if (s != NULL) {
        s->priority = MT_SUBSCRIPTION_DEFAULT_PRIORITY;
    }
    return s;
}

void mt_subscription_free(mt_subscription_t *s)
{
    if (s == NULL) {
        return;
    }
    for (size_t i = 0; i < s->n_rules; i++) {
        mt_sub_rule_free(s->rules[i]);
    }
    free(s->rules);
    for (size_t i = 0; i < s->n_overrides; i++) {
        free(s->overrides[i]->rule);
        free(s->overrides[i]->type);
        free(s->overrides[i]);
    }
    free(s->overrides);
    mt_lookup_clear(&s->override_index);
    free(s->name);
    free(s->iface);
    free(s->profile);
    free(s->fetch_iface);
    free(s->url);
    free(s);
}

mt_err_t mt_subscription_add_rule(mt_subscription_t *s, mt_sub_rule_t *r)
{
    mt_err_t err = mt_config_grow_array((void ***)&s->rules, s->n_rules);
    if (err != MT_OK) {
        return err;
    }
    s->rules[s->n_rules++] = r;
    return MT_OK;
}

static mt_err_t build_override_index(const mt_subscription_t *s, mt_lookup_t *index)
{
    mt_err_t err = mt_lookup_reserve(index, s->n_overrides);
    if (err != MT_OK) { return err; }
    for (size_t i = 0; i < s->n_overrides; i++) {
        const mt_sub_override_t *entry = s->overrides[i];
        if (!entry || !entry->rule || !*entry->rule) { return MT_ERR_INVAL; }
        bool inserted = false;
        err = mt_lookup_put(index, entry->rule, strlen(entry->rule), i, &inserted);
        if (err != MT_OK) { return err; }
        if (!inserted) { return MT_ERR_EXIST; }
    }
    return MT_OK;
}

const mt_sub_override_t *mt_subscription_override_find(const mt_subscription_t *s,
                                                      const char *rule)
{
    size_t index;
    if (!s || !rule || !mt_lookup_get(&s->override_index, rule, strlen(rule), &index) ||
        index >= s->n_overrides) { return NULL; }
    return s->overrides[index];
}

mt_err_t mt_subscription_override_set(mt_subscription_t *s, const char *rule,
                                      const char *type, int enable)
{
    if (!s || !rule || !*rule || strlen(rule) > MT_SUB_MAX_LINE_BYTES ||
        enable < -1 || enable > 1 || (!type && enable == -1)) { return MT_ERR_INVAL; }
    /* Rebuild once for models constructed directly by embeddings/tests. Normal
     * setters keep the array and index synchronized, including failed inserts. */
    if (s->override_index.len != s->n_overrides) {
        mt_lookup_t index = {0};
        mt_err_t err = build_override_index(s, &index);
        if (err != MT_OK) { mt_lookup_clear(&index); return err; }
        mt_lookup_clear(&s->override_index);
        s->override_index = index;
    }
    size_t index;
    if (mt_lookup_get(&s->override_index, rule, strlen(rule), &index)) {
        mt_sub_override_t *entry = s->overrides[index];
        mt_err_t err = mt_strset(&entry->type, type);
        if (err == MT_OK) { entry->enable = enable; s->overrides_present = true; }
        return err;
    }
    if (s->n_overrides >= MT_SUB_MAX_RULES) { return MT_ERR_LIMIT; }
    mt_sub_override_t *entry = calloc(1, sizeof(*entry));
    if (!entry) { return MT_ERR_NOMEM; }
    mt_err_t err = mt_strset(&entry->rule, rule);
    if (err == MT_OK) { err = mt_strset(&entry->type, type); }
    if (err == MT_OK) { err = mt_config_grow_array((void ***)&s->overrides, s->n_overrides); }
    if (err == MT_OK) {
        err = mt_lookup_put(&s->override_index, rule, strlen(rule), s->n_overrides, NULL);
    }
    if (err != MT_OK) { free(entry->rule); free(entry->type); free(entry); return err; }
    entry->enable = enable;
    s->overrides[s->n_overrides++] = entry;
    s->overrides_present = true;
    return MT_OK;
}

static mt_err_t capture_legacy_overrides(mt_subscription_t *dst, const mt_subscription_t *src)
{
    mt_lookup_t seen = {0};
    mt_err_t err = MT_OK;
    for (size_t i = 0; err == MT_OK && i < src->n_rules; i++) {
        const mt_sub_rule_t *rule = src->rules[i];
        /* Empty legacy cache records have no stable source identity. */
        if (!rule || !rule->rule || !*rule->rule) { continue; }
        bool first = false;
        err = mt_lookup_put(&seen, rule->rule, strlen(rule->rule), i, &first);
        if (err != MT_OK || !first) { continue; }
        /* Legacy reconciliation used the first cached occurrence of a pattern. */
        const char *type = rule->type ? rule->type : "";
        const char *changed_type = strcmp(type, mt_sub_detect_type(rule->rule)) == 0 ? NULL : type;
        int changed_enable = rule->enable ? -1 : 0;
        if (!changed_type && changed_enable == -1) { continue; }
        err = mt_subscription_override_set(dst, rule->rule, changed_type, changed_enable);
    }
    mt_lookup_clear(&seen);
    if (err == MT_OK) { dst->overrides_present = true; }
    return err;
}

mt_err_t mt_subscription_migrate_overrides(mt_subscription_t *s)
{
    if (!s) { return MT_ERR_INVAL; }
    if (s->overrides_present || s->n_overrides) { s->overrides_present = true; return MT_OK; }
    /* An allocation failure must not mark a partially migrated live model as
     * authoritative; publish the detached result only once capture succeeds. */
    mt_subscription_t *captured = mt_subscription_new();
    if (!captured) { return MT_ERR_NOMEM; }
    mt_err_t err = capture_legacy_overrides(captured, s);
    if (err == MT_OK) {
        free(s->overrides);
        mt_lookup_clear(&s->override_index);
        s->overrides = captured->overrides; s->n_overrides = captured->n_overrides;
        s->override_index = captured->override_index;
        s->overrides_present = true;
        captured->overrides = NULL; captured->n_overrides = 0;
        memset(&captured->override_index, 0, sizeof(captured->override_index));
    }
    mt_subscription_free(captured);
    return err;
}

mt_err_t mt_subscription_overrides_copy(mt_subscription_t *dst, const mt_subscription_t *src)
{
    if (!dst || !src) { return MT_ERR_INVAL; }
    if (!src->overrides_present && !src->n_overrides) { return capture_legacy_overrides(dst, src); }
    for (size_t i = 0; i < src->n_overrides; i++) {
        const mt_sub_override_t *o = src->overrides[i];
        mt_err_t err = mt_subscription_override_set(dst, o->rule, o->type, o->enable);
        if (err != MT_OK) { return err; }
    }
    dst->overrides_present = true;
    return MT_OK;
}

/* During cache restore, resolve defaults and overrides before writing anything
 * to a row. Restoring and then overriding in separate passes would duplicate
 * every shared row with a non-default setting, even on an unchanged reload. */
static mt_err_t apply_overrides(const mt_subscription_t *sub, mt_sub_rule_t **rules,
                                size_t count, bool restore)
{
    if (!sub || (count && !rules)) { return MT_ERR_INVAL; }
    if (!restore && !sub->n_overrides) { return MT_OK; }
    mt_lookup_t temporary = {0};
    const mt_lookup_t *index = &sub->override_index;
    mt_err_t err = MT_OK;
    if (index->len != sub->n_overrides) {
        err = build_override_index(sub, &temporary);
        index = &temporary;
    }
    for (size_t i = 0; err == MT_OK && i < count; i++) {
        mt_sub_rule_t *rule = rules[i];
        size_t j;
        if (!rule || !rule->rule) { continue; }
        const mt_sub_override_t *override = sub->n_overrides &&
            mt_lookup_get(index, rule->rule, strlen(rule->rule), &j) ? sub->overrides[j] : NULL;
        bool defaults = restore && *rule->rule;
        if (!defaults && !override) { continue; }
        const char *type = override ? override->type : NULL;
        if (!type && defaults) { type = mt_sub_detect_type(rule->rule); }
        bool enable = override && override->enable >= 0 ? override->enable != 0
                                                       : defaults || rule->enable;
        bool change_type = type && (!rule->type || strcmp(rule->type, type) != 0);
        if (!change_type && enable == rule->enable) { continue; }
        /* Keep fetched rows packed for comparison with the live cache.
         * A replacement owns its strings before the old reference drops. */
        if (!restore && rule->inline_fields) {
            if (!rule->extra_refs && !change_type) {
                rule->enable = enable;
                continue;
            }
            mt_sub_rule_t *copy = mt_cached_rule_new(change_type ? type : rule->type, rule->rule);
            if (!copy) { err = MT_ERR_NOMEM; break; }
            copy->id = rule->id;
            copy->enable = enable;
            rules[i] = copy;
            mt_sub_rule_free(rule);
            continue;
        }
        err = mt_sub_rule_detach(&rules[i]);
        if (err != MT_OK) { break; }
        rule = rules[i];
        if (change_type) { err = mt_strset(&rule->type, type); }
        if (err == MT_OK) { rule->enable = enable; }
    }
    mt_lookup_clear(&temporary);
    return err;
}

mt_err_t mt_subscription_apply_overrides(const mt_subscription_t *sub,
                                        mt_sub_rule_t **rules, size_t count)
{
    return apply_overrides(sub, rules, count, false);
}

mt_err_t mt_subscription_restore_cached_rules(mt_subscription_t *sub)
{
    if (!sub) { return MT_ERR_INVAL; }
    return apply_overrides(sub, sub->rules, sub->n_rules, true);
}

/* ---- app config ---- */

mt_err_t mt_app_config_init_defaults(mt_app_config_t *c)
{
    memset(c, 0, sizeof(*c));
    /* constant.DefaultAppConfig */
    c->http_web.enabled = true;
    c->http_web.auth.enabled = false;
    c->http_web.host.port = 8080;
    c->dns_proxy.mode = MT_DNS_MODE_PROXY;
    c->dns_proxy.nfqueue.queue_num = MT_DNS_NFQUEUE_DEFAULT_QUEUE;
    c->dns_proxy.host.port = 3553;
    c->dns_proxy.upstream.port = 53;
    c->dns_proxy.disable_remap53 = false;
    c->dns_proxy.disable_fake_ptr = false;
    c->dns_proxy.disable_drop_aaaa = false;
    c->dns_proxy.max_idle_conns = 10;
    c->dns_proxy.max_concurrent = 100;
    c->dns_proxy.timeout = 5000 * MT_DURATION_MS;
    c->netfilter.ipset.additional_ttl = 3600 * MT_DURATION_SEC;
    c->netfilter.disable_ipv4 = false;
    c->netfilter.disable_ipv6 = false;
    c->netfilter.start_mark_table_index = UINT32_C(0x4D616769); /* "Magi" */
    c->show_all_interfaces = false;

    mt_err_t err;
    if ((err = mt_strset(&c->http_web.host.address, "[::]")) != MT_OK ||
        (err = mt_strset(&c->http_web.skin, "default")) != MT_OK ||
        (err = mt_strset(&c->dns_proxy.host.address, "[::]")) != MT_OK ||
        (err = mt_strset(&c->dns_proxy.upstream.address, "127.0.0.1")) !=
            MT_OK ||
        (err = mt_strset(&c->netfilter.iptables.chain_prefix, "MT_")) !=
            MT_OK ||
        (err = mt_strset(&c->netfilter.ipset.table_prefix, "mt_")) != MT_OK ||
        (err = mt_strset(&c->log_level, "info")) != MT_OK) {
        mt_app_config_clear(c);
        return err;
    }

    c->link = calloc(1, sizeof(char *));
    if (c->link == NULL) {
        mt_app_config_clear(c);
        return MT_ERR_NOMEM;
    }
    c->link[0] = strdup("br0");
    if (c->link[0] == NULL) {
        mt_app_config_clear(c);
        return MT_ERR_NOMEM;
    }
    c->n_link = 1;
    return MT_OK;
}

void mt_app_config_clear(mt_app_config_t *c)
{
    free(c->http_web.host.address);
    free(c->http_web.skin);
    free(c->dns_proxy.host.address);
    free(c->dns_proxy.upstream.address);
    for (size_t i = 0; i < c->dns_proxy.n_intercept_exclude; i++) {
        free(c->dns_proxy.intercept_exclude[i]);
    }
    free(c->dns_proxy.intercept_exclude);
    free(c->netfilter.iptables.chain_prefix);
    free(c->netfilter.ipset.table_prefix);
    for (size_t i = 0; i < c->n_link; i++) {
        free(c->link[i]);
    }
    free(c->link);
    free(c->log_level);
    memset(c, 0, sizeof(*c));
}

mt_err_t mt_app_config_clone(mt_app_config_t *dst, const mt_app_config_t *src)
{
    *dst = *src;
    dst->http_web.host.address = NULL;
    dst->http_web.skin = NULL;
    dst->dns_proxy.host.address = NULL;
    dst->dns_proxy.upstream.address = NULL;
    dst->dns_proxy.intercept_exclude = NULL;
    dst->dns_proxy.n_intercept_exclude = 0;
    dst->netfilter.iptables.chain_prefix = NULL;
    dst->netfilter.ipset.table_prefix = NULL;
    dst->log_level = NULL;
    dst->link = NULL;
    dst->n_link = 0;
    mt_err_t err;
    if ((err = mt_strset(&dst->http_web.host.address, src->http_web.host.address)) != MT_OK ||
        (err = mt_strset(&dst->http_web.skin, src->http_web.skin)) != MT_OK ||
        (err = mt_strset(&dst->dns_proxy.host.address, src->dns_proxy.host.address)) != MT_OK ||
        (err = mt_strset(&dst->dns_proxy.upstream.address, src->dns_proxy.upstream.address)) != MT_OK ||
        (err = mt_strset(&dst->netfilter.iptables.chain_prefix, src->netfilter.iptables.chain_prefix)) != MT_OK ||
        (err = mt_strset(&dst->netfilter.ipset.table_prefix, src->netfilter.ipset.table_prefix)) != MT_OK ||
        (err = mt_strset(&dst->log_level, src->log_level)) != MT_OK) {
        mt_app_config_clear(dst);
        return err;
    }
    if (src->dns_proxy.n_intercept_exclude > 0) {
        size_t count = src->dns_proxy.n_intercept_exclude;
        if (count > MT_DNS_INTERCEPT_EXCLUDE_MAX || !src->dns_proxy.intercept_exclude) {
            mt_app_config_clear(dst); return MT_ERR_INVAL;
        }
        dst->dns_proxy.intercept_exclude = calloc(count, sizeof(*dst->dns_proxy.intercept_exclude));
        if (!dst->dns_proxy.intercept_exclude) { mt_app_config_clear(dst); return MT_ERR_NOMEM; }
        for (size_t i = 0; i < count; i++) {
            err = mt_strset(&dst->dns_proxy.intercept_exclude[i], src->dns_proxy.intercept_exclude[i]);
            if (err != MT_OK) { mt_app_config_clear(dst); return err; }
            dst->dns_proxy.n_intercept_exclude++;
        }
    }
    if (src->n_link > 0) {
        dst->link = calloc(src->n_link, sizeof(*dst->link));
        if (!dst->link) { mt_app_config_clear(dst); return MT_ERR_NOMEM; }
        for (size_t i = 0; i < src->n_link; i++) {
            err = mt_strset(&dst->link[i], src->link[i]);
            if (err != MT_OK) { mt_app_config_clear(dst); return err; }
            dst->n_link++;
        }
    }
    return MT_OK;
}

mt_err_t mt_dns_intercept_source_normalize(const char *source,
                                           char out[MT_DNS_INTERCEPT_SOURCE_MAX + 1u])
{
    if (!source || !out) { return MT_ERR_INVAL; }
    size_t len = strnlen(source, MT_DNS_INTERCEPT_SOURCE_MAX + 1u);
    if (!len || len > MT_DNS_INTERCEPT_SOURCE_MAX) { return MT_ERR_INVAL; }
    char address[MT_DNS_INTERCEPT_SOURCE_MAX + 1u];
    memcpy(address, source, len + 1u);
    char *slash = strchr(address, '/');
    unsigned prefix = 0;
    if (slash) {
        *slash++ = '\0';
        if (!*slash || (slash[0] == '0' && slash[1])) { return MT_ERR_INVAL; }
        for (const char *p = slash; *p; p++) {
            if (*p < '0' || *p > '9' || prefix > 128u) { return MT_ERR_INVAL; }
            prefix = prefix * 10u + (unsigned)(*p - '0');
        }
    }
    uint8_t bytes[16];
    int family = AF_INET;
    size_t size = 4u;
    if (inet_pton(AF_INET, address, bytes) != 1) {
        if (inet_pton(AF_INET6, address, bytes) != 1) { return MT_ERR_INVAL; }
        family = AF_INET6; size = 16u;
    }
    unsigned bits = (unsigned)size * 8u;
    if (slash && prefix > bits) { return MT_ERR_INVAL; }
    if (!slash) { prefix = bits; }
    for (size_t i = 0; i < size; i++) {
        unsigned offset = (unsigned)i * 8u;
        if (offset >= prefix) { bytes[i] = 0; }
        else if (prefix - offset < 8u) {
            bytes[i] &= (uint8_t)(0xffu << (8u - (prefix - offset)));
        }
    }
    /* inet_ntop may spell IPv4-compatible IPv6 with a dotted suffix. Use
     * hexadecimal there, matching Go/netip and the settings UI; IPv4-mapped
     * IPv6 retains its conventional ::ffff:192.0.2.1 spelling. */
    static const uint8_t compatible_prefix[12] = {0};
    if (family == AF_INET6 && !memcmp(bytes, compatible_prefix, sizeof(compatible_prefix))) {
        unsigned high = ((unsigned)bytes[12] << 8u) | bytes[13];
        unsigned low = ((unsigned)bytes[14] << 8u) | bytes[15];
        if (high) { (void)snprintf(out, MT_DNS_INTERCEPT_SOURCE_MAX + 1u, "::%x:%x", high, low); }
        else if (low) { (void)snprintf(out, MT_DNS_INTERCEPT_SOURCE_MAX + 1u, "::%x", low); }
        else { memcpy(out, "::", sizeof("::")); }
    } else if (!inet_ntop(family, bytes, out, MT_DNS_INTERCEPT_SOURCE_MAX + 1u)) { return MT_ERR_INVAL; }
    if (prefix < bits) {
        size_t used = strlen(out);
        (void)snprintf(out + used, MT_DNS_INTERCEPT_SOURCE_MAX + 1u - used, "/%u", prefix);
    }
    return MT_OK;
}

static int compare_dns_sources(const void *a, const void *b)
{
    const char *const *left = a, *const *right = b;
    return strcmp(*left, *right);
}

mt_err_t mt_dns_intercept_config_normalize(mt_app_config_t *app, const char **field)
{
    if (field) { *field = NULL; }
    if (!app) { return MT_ERR_INVAL; }
    if (app->dns_proxy.intercept_all && app->dns_proxy.mode == MT_DNS_MODE_PROXY &&
        !app->dns_proxy.disable_remap53) {
        const char *listen = app->dns_proxy.host.address;
        bool wildcard = listen && (!strcmp(listen, "[::]") || !strcmp(listen, "::") ||
            (!strcmp(listen, "0.0.0.0") && app->netfilter.disable_ipv6));
        if (!wildcard) {
            if (field) { *field = "dnsProxy.host.address"; }
            return MT_ERR_INVAL;
        }
        if (field) { *field = "link"; }
        if (!app->n_link || !app->link) { return MT_ERR_INVAL; }
        for (size_t i = 0; i < app->n_link; i++) {
            const char *name = app->link[i];
            if (!name || !*name || strlen(name) >= IF_NAMESIZE) { return MT_ERR_INVAL; }
            for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
                if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                      (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' ||
                      *p == '.' || *p == ':')) { return MT_ERR_INVAL; }
            }
        }
    }
    if (field) { *field = "dnsProxy.interceptExclude"; }
    size_t count = app->dns_proxy.n_intercept_exclude;
    if (count > MT_DNS_INTERCEPT_EXCLUDE_MAX || (count && !app->dns_proxy.intercept_exclude)) {
        return MT_ERR_INVAL;
    }
    if (!count) { if (field) { *field = NULL; } return MT_OK; }
    char **sources = calloc(count, sizeof(*sources));
    if (!sources) { return MT_ERR_NOMEM; }
    mt_err_t err = MT_OK;
    for (size_t i = 0; i < count; i++) {
        char value[MT_DNS_INTERCEPT_SOURCE_MAX + 1u];
        err = mt_dns_intercept_source_normalize(app->dns_proxy.intercept_exclude[i], value);
        if (err != MT_OK) { break; }
        sources[i] = strdup(value);
        if (!sources[i]) { err = MT_ERR_NOMEM; break; }
    }
    if (err != MT_OK) {
        for (size_t i = 0; i < count; i++) { free(sources[i]); }
        free(sources); return err;
    }
    qsort(sources, count, sizeof(*sources), compare_dns_sources);
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        if (used && !strcmp(sources[used - 1u], sources[i])) { free(sources[i]); }
        else { sources[used++] = sources[i]; }
    }
    for (size_t i = 0; i < count; i++) { free(app->dns_proxy.intercept_exclude[i]); }
    free(app->dns_proxy.intercept_exclude);
    app->dns_proxy.intercept_exclude = sources;
    app->dns_proxy.n_intercept_exclude = used;
    if (field) { *field = NULL; }
    return MT_OK;
}

/* ---- config ---- */

mt_err_t mt_config_init_defaults(mt_config_t *c)
{
    memset(c, 0, sizeof(*c));
    return mt_app_config_init_defaults(&c->app);
}

void mt_config_clear(mt_config_t *c)
{
    mt_app_config_clear(&c->app);
    mt_hosts_config_clear(&c->hosts);
    mt_config_clear_profiles(c);
    for (size_t i = 0; i < c->n_groups; i++) {
        mt_group_free(c->groups[i]);
    }
    free(c->groups);
    for (size_t i = 0; i < c->n_subscriptions; i++) {
        mt_subscription_free(c->subscriptions[i]);
    }
    free(c->subscriptions);
    memset(c, 0, sizeof(*c));
}

/* Netfilter chain and ipset names are derived from the 4-byte ID without
 * encoding the resource kind. Reject cross-source duplicates before enabling
 * routes, rather than letting two ordered jumps alias the same rule.
 * Index groups once so bulk loads stay linear in the number of resources. */
mt_err_t mt_config_check_route_id_collisions(const mt_config_t *c)
{
    if (c->n_groups == 0 || c->n_subscriptions == 0) { return MT_OK; }
    mt_id_set_t ids = {0};
    mt_err_t err = mt_id_set_reserve(&ids, c->n_groups);
    for (size_t i = 0; err == MT_OK && i < c->n_groups; i++) {
        err = mt_id_set_add(&ids, c->groups[i]->id);
        if (err == MT_ERR_EXIST) { err = MT_OK; }
    }
    if (err == MT_OK) { err = mt_config_check_subscription_ids(c, &ids); }
    mt_id_set_clear(&ids);
    return err;
}

mt_err_t mt_config_check_subscription_ids(const mt_config_t *c, const mt_id_set_t *group_ids)
{
    for (size_t i = 0; i < c->n_subscriptions; i++) {
        if (mt_id_set_has(group_ids, c->subscriptions[i]->id)) { return MT_ERR_EXIST; }
    }
    return MT_OK;
}

mt_err_t mt_config_add_group(mt_config_t *c, mt_group_t *g)
{
    mt_err_t err = mt_config_grow_array((void ***)&c->groups, c->n_groups);
    if (err != MT_OK) {
        return err;
    }
    mt_group_publish_rules(g);
    c->groups[c->n_groups++] = g;
    return MT_OK;
}

void mt_config_remove_group_by_index(mt_config_t *c, size_t idx)
{
    mt_group_free(c->groups[idx]);
    for (size_t i = idx; i + 1 < c->n_groups; i++) {
        c->groups[i] = c->groups[i + 1];
    }
    c->n_groups--;
}

void mt_config_clear_groups(mt_config_t *c)
{
    for (size_t i = 0; i < c->n_groups; i++) {
        mt_group_free(c->groups[i]);
    }
    free(c->groups);
    c->groups = NULL;
    c->n_groups = 0;
}

mt_err_t mt_config_add_subscription(mt_config_t *c, mt_subscription_t *s)
{
    mt_err_t err = mt_config_grow_array((void ***)&c->subscriptions, c->n_subscriptions);
    if (err != MT_OK) {
        return err;
    }
    c->subscriptions[c->n_subscriptions++] = s;
    return MT_OK;
}

mt_subscription_t *mt_config_detach_subscription(mt_config_t *c, size_t idx)
{
    mt_subscription_t *removed = c->subscriptions[idx];
    c->n_subscriptions--;
    if (idx < c->n_subscriptions) {
        memmove(c->subscriptions + idx, c->subscriptions + idx + 1,
                (c->n_subscriptions - idx) * sizeof(*c->subscriptions));
    }
    return removed;
}

void mt_config_clear_subscriptions(mt_config_t *c)
{
    for (size_t i = 0; i < c->n_subscriptions; i++) {
        mt_subscription_free(c->subscriptions[i]);
    }
    free(c->subscriptions);
    c->subscriptions = NULL;
    c->n_subscriptions = 0;
}

/* ---- color normalization (Go: regexp2 `^#[0-9a-f]{6}$` IgnoreCase) ---- */

static bool is_hex_lower_or_upper(char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
           (ch >= 'A' && ch <= 'F');
}

mt_err_t mt_group_normalize_color(mt_group_t *g)
{
    const char *c = g->color;
    bool valid = c != NULL && strlen(c) == 7 && c[0] == '#';
    if (valid) {
        for (int i = 1; i < 7; i++) {
            if (!is_hex_lower_or_upper(c[i])) {
                valid = false;
                break;
            }
        }
    }
    if (!valid) {
        return mt_strset(&g->color, "#ffffff");
    }
    for (int i = 1; i < 7; i++) {
        if (g->color[i] >= 'A' && g->color[i] <= 'F') {
            g->color[i] = (char)(g->color[i] - 'A' + 'a');
        }
    }
    return MT_OK;
}

/* ---- routing profiles ---- */

mt_profile_t *mt_profile_new(void)
{
    return calloc(1, sizeof(mt_profile_t));
}

void mt_profile_free(mt_profile_t *p)
{
    if (!p) { return; }
    free(p->id);
    free(p->name);
    for (size_t i = 0; i < p->n_interfaces; i++) { free(p->interfaces[i]); }
    free(p->interfaces);
    free(p);
}

mt_err_t mt_profile_add_interface(mt_profile_t *p, const char *name)
{
    if (!p || !name) { return MT_ERR_INVAL; }
    if (p->n_interfaces >= SIZE_MAX / (2 * sizeof(char *))) { return MT_ERR_LIMIT; }
    char *copy = strdup(name);
    if (!copy) { return MT_ERR_NOMEM; }
    mt_err_t err = mt_config_grow_array((void ***)&p->interfaces, p->n_interfaces);
    if (err != MT_OK) { free(copy); return err; }
    p->interfaces[p->n_interfaces++] = copy;
    return MT_OK;
}

mt_err_t mt_config_add_profile(mt_config_t *c, mt_profile_t *p)
{
    if (!c || !p) { return MT_ERR_INVAL; }
    if (c->n_profiles >= SIZE_MAX / (2 * sizeof(void *))) { return MT_ERR_LIMIT; }
    mt_err_t err = mt_config_grow_array((void ***)&c->profiles, c->n_profiles);
    if (err != MT_OK) { return err; }
    c->profiles[c->n_profiles++] = p;
    return MT_OK;
}

void mt_config_clear_profiles(mt_config_t *c)
{
    for (size_t i = 0; i < c->n_profiles; i++) { mt_profile_free(c->profiles[i]); }
    free(c->profiles);
    c->profiles = NULL;
    c->n_profiles = 0;
}

mt_err_t mt_config_clone_profiles(mt_config_t *dst, const mt_config_t *src)
{
    if (!dst || !src || dst->profiles || dst->n_profiles) { return MT_ERR_INVAL; }
    mt_err_t err = MT_OK;
    for (size_t i = 0; i < src->n_profiles; i++) {
        const mt_profile_t *s = src->profiles[i];
        mt_profile_t *p = mt_profile_new();
        if (!p) { err = MT_ERR_NOMEM; break; }
        err = mt_strset(&p->id, s->id);
        if (err == MT_OK) { err = mt_strset(&p->name, s->name); }
        for (size_t j = 0; err == MT_OK && j < s->n_interfaces; j++) {
            err = mt_profile_add_interface(p, s->interfaces[j]);
        }
        if (err == MT_OK) { err = mt_config_add_profile(dst, p); }
        if (err != MT_OK) { mt_profile_free(p); break; }
    }
    if (err != MT_OK) { mt_config_clear_profiles(dst); }
    return err;
}
