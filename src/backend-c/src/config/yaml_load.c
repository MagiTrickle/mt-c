#include "magitrickle/profiles.h"
#include "magitrickle/hosts_json.h"
/* Config loader: libyaml events + yaml.v2 typing semantics +
 * Go LoadConfig overlay behaviour (config.go). */
#include <errno.h>
#include <sys/stat.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <yaml.h>

#include "magitrickle/file_input.h"
#include "magitrickle/log.h"
#include "magitrickle/yamlio.h"
#include "yaml_scalar.h"
#include "rows.h"
#include "rule_store.h"

typedef yaml_node_t node_t;

static node_t *doc_root(yaml_document_t *doc)
{
    return yaml_document_get_root_node(doc);
}

static node_t *node_of(yaml_document_t *doc, yaml_node_item_t idx)
{
    return yaml_document_get_node(doc, idx);
}

static const char *scalar_text(const node_t *n)
{
    return (const char *)n->data.scalar.value;
}

static bool scalar_is_plain(const node_t *n)
{
    return n->data.scalar.style == YAML_PLAIN_SCALAR_STYLE;
}

/* A scalar node counts as "null" (absent) when it is plain and resolves
 * to null — mirrors yaml.v2 pointer-field behaviour. */
static bool node_is_null(const node_t *n)
{
    return n->type == YAML_SCALAR_NODE && scalar_is_plain(n) &&
           mt_yaml_plain_is_null(scalar_text(n));
}

/* map lookup by key (scalar keys only) */
static node_t *map_get(yaml_document_t *doc, node_t *map, const char *key)
{
    if (map->type != YAML_MAPPING_NODE) {
        return NULL;
    }
    for (yaml_node_pair_t *p = map->data.mapping.pairs.start;
         p < map->data.mapping.pairs.top; p++) {
        node_t *k = node_of(doc, p->key);
        if (k != NULL && k->type == YAML_SCALAR_NODE &&
            strcmp(scalar_text(k), key) == 0) {
            return node_of(doc, p->value);
        }
    }
    return NULL;
}

/* New transport fields are strict: duplicate keys, explicit null and lossy
 * scalar coercions must not silently choose another packet-processing mode. */
static bool map_get_unique(yaml_document_t *doc, node_t *map, const char *key,
                            node_t **found)
{
    *found = NULL;
    for (yaml_node_pair_t *p = map->data.mapping.pairs.start;
         p < map->data.mapping.pairs.top; p++) {
        node_t *k = node_of(doc, p->key);
        if (k && k->type == YAML_SCALAR_NODE && !strcmp(scalar_text(k), key)) {
            if (*found) { return false; }
            *found = node_of(doc, p->value);
        }
    }
    return true;
}

static mt_err_t load_dns_transport(yaml_document_t *doc, node_t *dns,
                                    mt_dns_mode_t *mode, uint16_t *queue_num)
{
    if (!dns || node_is_null(dns)) { return MT_OK; }
    if (dns->type != YAML_MAPPING_NODE) { return MT_ERR_INVAL; }
    node_t *selected, *nfqueue;
    if (!map_get_unique(doc, dns, "mode", &selected) ||
        !map_get_unique(doc, dns, "nfqueue", &nfqueue)) { return MT_ERR_INVAL; }
    mt_dns_mode_t next_mode = *mode;
    uint16_t next_queue = *queue_num;
    if (selected) {
        if (selected->type != YAML_SCALAR_NODE) { return MT_ERR_INVAL; }
        if (!strcmp(scalar_text(selected), "proxy")) { next_mode = MT_DNS_MODE_PROXY; }
        else if (!strcmp(scalar_text(selected), "nfqueue")) { next_mode = MT_DNS_MODE_NFQUEUE; }
        else { return MT_ERR_INVAL; }
    }
    if (nfqueue) {
        if (nfqueue->type != YAML_MAPPING_NODE) { return MT_ERR_INVAL; }
        node_t *queue;
        if (!map_get_unique(doc, nfqueue, "queueNum", &queue)) { return MT_ERR_INVAL; }
        if (queue) {
            if (queue->type != YAML_SCALAR_NODE || !scalar_is_plain(queue)) { return MT_ERR_INVAL; }
            mt_scalar_value_t value = mt_yaml_resolve_plain(scalar_text(queue));
            if (value.kind != MT_SCALAR_INT || (!value.is_uint && value.i < 0)) { return MT_ERR_INVAL; }
            uint64_t number = value.is_uint ? value.u : (uint64_t)value.i;
            if (number > UINT16_MAX) { return MT_ERR_INVAL; }
            next_queue = (uint16_t)number;
        }
    }
    *mode = next_mode;
    *queue_num = next_queue;
    return MT_OK;
}

/* New interception fields are strictly typed and bounded even while dormant. */
static mt_err_t load_dns_interception(yaml_document_t *doc, node_t *dns,
                                      mt_app_config_t *app)
{
    if (!dns || node_is_null(dns)) { return MT_OK; }
    if (dns->type != YAML_MAPPING_NODE) { return MT_ERR_INVAL; }
    node_t *enabled, *excluded;
    if (!map_get_unique(doc, dns, "interceptAll", &enabled) ||
        !map_get_unique(doc, dns, "interceptExclude", &excluded)) { return MT_ERR_INVAL; }
    if (enabled) {
        if (enabled->type != YAML_SCALAR_NODE || !scalar_is_plain(enabled) ||
            strlen(scalar_text(enabled)) != enabled->data.scalar.length) { return MT_ERR_INVAL; }
        mt_scalar_value_t value = mt_yaml_resolve_plain(scalar_text(enabled));
        if (value.kind != MT_SCALAR_BOOL) { return MT_ERR_INVAL; }
        app->dns_proxy.intercept_all = value.b;
    }
    if (!excluded) { return MT_OK; }
    if (excluded->type != YAML_SEQUENCE_NODE) { return MT_ERR_INVAL; }
    size_t count = (size_t)(excluded->data.sequence.items.top - excluded->data.sequence.items.start);
    if (count > MT_DNS_INTERCEPT_EXCLUDE_MAX) { return MT_ERR_INVAL; }
    char **sources = count ? calloc(count, sizeof(*sources)) : NULL;
    if (count && !sources) { return MT_ERR_NOMEM; }
    mt_err_t err = MT_OK;
    for (size_t i = 0; i < count; i++) {
        node_t *source = node_of(doc, excluded->data.sequence.items.start[i]);
        if (!source || source->type != YAML_SCALAR_NODE ||
            source->data.scalar.length > MT_DNS_INTERCEPT_SOURCE_MAX ||
            strlen(scalar_text(source)) != source->data.scalar.length ||
            (scalar_is_plain(source) && mt_yaml_resolve_plain(scalar_text(source)).kind != MT_SCALAR_STR)) {
            err = MT_ERR_INVAL; break;
        }
        char normalized[MT_DNS_INTERCEPT_SOURCE_MAX + 1u];
        err = mt_dns_intercept_source_normalize(scalar_text(source), normalized);
        if (err != MT_OK) { break; }
        sources[i] = strdup(normalized);
        if (!sources[i]) { err = MT_ERR_NOMEM; break; }
    }
    if (err != MT_OK) {
        for (size_t i = 0; i < count; i++) { free(sources[i]); }
        free(sources); return err;
    }
    for (size_t i = 0; i < app->dns_proxy.n_intercept_exclude; i++) {
        free(app->dns_proxy.intercept_exclude[i]);
    }
    free(app->dns_proxy.intercept_exclude);
    app->dns_proxy.intercept_exclude = sources;
    app->dns_proxy.n_intercept_exclude = count;
    return MT_OK;
}

/* Priority is a new strictly typed field, without legacy null/coercion
 * semantics. Missing alone retains the allocator's group/subscription default. */
static mt_err_t load_priority(yaml_document_t *doc, node_t *map, uint16_t *dst)
{
    if (map->type != YAML_MAPPING_NODE) {
        return MT_ERR_INVAL;
    }
    node_t *priority = NULL;
    for (yaml_node_pair_t *p = map->data.mapping.pairs.start;
         p < map->data.mapping.pairs.top; p++) {
        node_t *key = node_of(doc, p->key);
        if (key == NULL || key->type != YAML_SCALAR_NODE ||
            strcmp(scalar_text(key), "priority") != 0) {
            continue;
        }
        if (priority != NULL) {
            return MT_ERR_INVAL;
        }
        priority = node_of(doc, p->value);
    }
    if (priority == NULL) {
        return MT_OK;
    }
    if (priority->type != YAML_SCALAR_NODE || !scalar_is_plain(priority)) {
        return MT_ERR_INVAL;
    }
    mt_scalar_value_t value = mt_yaml_resolve_plain(scalar_text(priority));
    if (value.kind != MT_SCALAR_INT) {
        return MT_ERR_INVAL;
    }
    uint64_t parsed;
    if (value.is_uint) {
        parsed = value.u;
    } else {
        if (value.i < MT_PRIORITY_MIN) {
            return MT_ERR_INVAL;
        }
        parsed = (uint64_t)value.i;
    }
    if (parsed < MT_PRIORITY_MIN || parsed > MT_PRIORITY_MAX) {
        return MT_ERR_INVAL;
    }
    *dst = (uint16_t)parsed;
    return MT_OK;
}

/* Validate all explicit priorities before the existing overlay loader changes
 * app settings or frees a collection. Invalid later entries must not partially
 * replace a caller's current config. */
static mt_err_t validate_priorities(yaml_document_t *doc, node_t *root)
{
    const char *collections[] = {"groups", "subscriptions"};
    for (size_t i = 0; i < sizeof(collections) / sizeof(collections[0]); i++) {
        node_t *items = map_get(doc, root, collections[i]);
        if (items == NULL || node_is_null(items)) {
            continue;
        }
        if (items->type != YAML_SEQUENCE_NODE) {
            /* Preserve the existing loader's error/overlay timing for
             * malformed legacy collections unrelated to priority. */
            continue;
        }
        for (yaml_node_item_t *it = items->data.sequence.items.start;
             it < items->data.sequence.items.top; it++) {
            node_t *item = node_of(doc, *it);
            if (item == NULL || item->type != YAML_MAPPING_NODE) {
                continue;
            }
            uint16_t priority = 0;
            if (load_priority(doc, item, &priority) != MT_OK) {
                return MT_ERR_INVAL;
            }
        }
    }
    return MT_OK;
}

/* ---- typed getters; every getter: node may be NULL/null -> "absent",
 * type mismatch -> MT_ERR_INVAL (like yaml.v2 unmarshal errors) ---- */

typedef enum getter_res {
    GET_ABSENT = 0,
    GET_OK,
    GET_ERR,
} getter_res_t;

static getter_res_t get_text(node_t *n, const char **dst, mt_err_t *err)
{
    if (n == NULL || node_is_null(n)) {
        return GET_ABSENT;
    }
    if (n->type != YAML_SCALAR_NODE) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    /* Any scalar coerces to its literal text. Borrow until the next row. */
    *dst = scalar_text(n);
    return GET_OK;
}

static getter_res_t get_string(node_t *n, char **dst, mt_err_t *err)
{
    const char *text;
    getter_res_t got = get_text(n, &text, err);
    if (got != GET_OK) { return got; }
    if (mt_strset(dst, text) != MT_OK) {
        *err = MT_ERR_NOMEM;
        return GET_ERR;
    }
    return GET_OK;
}

static getter_res_t get_bool(node_t *n, bool *dst, mt_err_t *err)
{
    if (n == NULL || node_is_null(n)) {
        return GET_ABSENT;
    }
    if (n->type != YAML_SCALAR_NODE || !scalar_is_plain(n)) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    mt_scalar_value_t v = mt_yaml_resolve_plain(scalar_text(n));
    if (v.kind != MT_SCALAR_BOOL) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    *dst = v.b;
    return GET_OK;
}

static getter_res_t get_uint64(node_t *n, uint64_t max, uint64_t *dst,
                               mt_err_t *err)
{
    if (n == NULL || node_is_null(n)) {
        return GET_ABSENT;
    }
    if (n->type != YAML_SCALAR_NODE || !scalar_is_plain(n)) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    mt_scalar_value_t v = mt_yaml_resolve_plain(scalar_text(n));
    uint64_t value;
    if (v.kind == MT_SCALAR_INT) {
        if (v.is_uint) {
            value = v.u;
        } else if (v.i < 0) {
            *err = MT_ERR_INVAL;
            return GET_ERR;
        } else {
            value = (uint64_t)v.i;
        }
    } else if (v.kind == MT_SCALAR_FLOAT && v.f >= 0 && v.f < 18446744073709551616.0 &&
               v.f == (double)(uint64_t)v.f) {
        /* yaml.v2 accepts integral floats into uints (u3: 1.0) */
        value = (uint64_t)v.f;
    } else {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    if (value > max) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    *dst = value;
    return GET_OK;
}

static getter_res_t get_duration(node_t *n, mt_duration_t *dst, mt_err_t *err)
{
    if (n == NULL || node_is_null(n)) {
        return GET_ABSENT;
    }
    if (n->type != YAML_SCALAR_NODE) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    if (scalar_is_plain(n)) {
        mt_scalar_value_t v = mt_yaml_resolve_plain(scalar_text(n));
        if (v.kind == MT_SCALAR_INT) {
            if (v.is_uint && v.u > INT64_MAX) { *err = MT_ERR_INVAL; return GET_ERR; }
            *dst = v.is_uint ? (mt_duration_t)v.u : (mt_duration_t)v.i;
            return GET_OK;
        }
        if (v.kind != MT_SCALAR_STR) {
            *err = MT_ERR_INVAL;
            return GET_ERR;
        }
    }
    /* string (plain or quoted): time.ParseDuration */
    if (mt_duration_parse(scalar_text(n), dst) != MT_OK) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    return GET_OK;
}

static getter_res_t get_id(node_t *n, mt_id_t *dst, mt_err_t *err)
{
    if (n == NULL || node_is_null(n)) {
        return GET_ABSENT;
    }
    if (n->type != YAML_SCALAR_NODE) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    if (mt_id_parse(scalar_text(n), dst) != MT_OK) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    return GET_OK;
}

static getter_res_t get_string_list(yaml_document_t *doc, node_t *n,
                                    char ***dst, size_t *dst_n,
                                    mt_err_t *err)
{
    if (n == NULL || node_is_null(n)) {
        return GET_ABSENT;
    }
    if (n->type != YAML_SEQUENCE_NODE) {
        *err = MT_ERR_INVAL;
        return GET_ERR;
    }
    size_t count = (size_t)(n->data.sequence.items.top -
                            n->data.sequence.items.start);
    char **list = calloc(count > 0 ? count : 1, sizeof(char *));
    if (list == NULL) {
        *err = MT_ERR_NOMEM;
        return GET_ERR;
    }
    size_t idx = 0;
    for (yaml_node_item_t *it = n->data.sequence.items.start;
         it < n->data.sequence.items.top; it++) {
        node_t *item = node_of(doc, *it);
        if (item == NULL || item->type != YAML_SCALAR_NODE) {
            for (size_t i = 0; i < idx; i++) {
                free(list[i]);
            }
            free(list);
            *err = MT_ERR_INVAL;
            return GET_ERR;
        }
        list[idx] = strdup(scalar_text(item));
        if (list[idx] == NULL) {
            for (size_t i = 0; i < idx; i++) {
                free(list[i]);
            }
            free(list);
            *err = MT_ERR_NOMEM;
            return GET_ERR;
        }
        idx++;
    }
    for (size_t i = 0; i < *dst_n; i++) {
        free((*dst)[i]);
    }
    free(*dst);
    *dst = list;
    *dst_n = idx;
    return GET_OK;
}

/* ---- section loaders ---- */

#define GET_OR_FAIL(expr)          \
    do {                           \
        if ((expr) == GET_ERR) {   \
            return err;            \
        }                          \
    } while (0)

static mt_err_t load_addr_port(yaml_document_t *doc, node_t *n, char **addr,
                               uint16_t *port)
{
    mt_err_t err = MT_OK;
    if (n == NULL || node_is_null(n)) {
        return MT_OK;
    }
    if (n->type != YAML_MAPPING_NODE) {
        return MT_ERR_INVAL;
    }
    GET_OR_FAIL(get_string(map_get(doc, n, "address"), addr, &err));
    uint64_t p;
    getter_res_t r = get_uint64(map_get(doc, n, "port"), UINT16_MAX, &p, &err);
    if (r == GET_ERR) {
        return err;
    }
    if (r == GET_OK) {
        *port = (uint16_t)p;
    }
    return MT_OK;
}

static mt_err_t load_app_fields(yaml_document_t *doc, node_t *app,
                         mt_app_config_t *c)
{
    mt_err_t err = MT_OK;
    if (app->type != YAML_MAPPING_NODE) {
        return MT_ERR_INVAL;
    }
    node_t *dp = map_get(doc, app, "dnsProxy");
    /* Reject invalid new fields before mutating any existing app setting. */
    err = load_dns_transport(doc, dp, &c->dns_proxy.mode, &c->dns_proxy.nfqueue.queue_num);
    if (err == MT_OK) { err = load_dns_interception(doc, dp, c); }
    if (err != MT_OK) { return err; }

#ifdef MT_ENTWARE_KN
    node_t *kp = map_get(doc, app, "keeneticPolicy");
    if (kp && !node_is_null(kp)) {
        if (kp->type != YAML_MAPPING_NODE) { return MT_ERR_INVAL; }
        GET_OR_FAIL(get_bool(map_get(doc, kp, "enabled"), &c->keenetic_policy.enabled, &err));
        char *id = NULL, *mode = NULL;
        get_string(map_get(doc, kp, "policyId"), &id, &err);
        if (err == MT_OK) { get_string(map_get(doc, kp, "mode"), &mode, &err); }
        if (err == MT_OK && id) {
            size_t len = strlen(id);
            if (len >= sizeof(c->keenetic_policy.policy_id)) { err = MT_ERR_INVAL; }
            else { memcpy(c->keenetic_policy.policy_id, id, len + 1); }
        }
        if (err == MT_OK && mode) {
            if (strcmp(mode, "include") == 0) { c->keenetic_policy.mode = MT_KN_POLICY_INCLUDE; }
            else if (strcmp(mode, "exclude") == 0) { c->keenetic_policy.mode = MT_KN_POLICY_EXCLUDE; }
            else { err = MT_ERR_INVAL; }
        }
        free(id); free(mode);
        if (err != MT_OK || !mt_kn_policy_config_valid(&c->keenetic_policy)) { return MT_ERR_INVAL; }
    }
#endif
    node_t *hw = map_get(doc, app, "httpWeb");
    if (hw != NULL && !node_is_null(hw)) {
        if (hw->type != YAML_MAPPING_NODE) {
            return MT_ERR_INVAL;
        }
        GET_OR_FAIL(get_bool(map_get(doc, hw, "enabled"),
                             &c->http_web.enabled, &err));
        GET_OR_FAIL(get_string(map_get(doc, hw, "skin"), &c->http_web.skin,
                               &err));
        err = load_addr_port(doc, map_get(doc, hw, "host"),
                             &c->http_web.host.address,
                             &c->http_web.host.port);
        if (err != MT_OK) {
            return err;
        }
        node_t *auth = map_get(doc, hw, "auth");
        if (auth != NULL && !node_is_null(auth)) {
            if (auth->type != YAML_MAPPING_NODE) {
                return MT_ERR_INVAL;
            }
            GET_OR_FAIL(get_bool(map_get(doc, auth, "enabled"),
                                 &c->http_web.auth.enabled, &err));
        }
    }

    if (dp != NULL && !node_is_null(dp)) {
        if (dp->type != YAML_MAPPING_NODE) {
            return MT_ERR_INVAL;
        }
        err = load_addr_port(doc, map_get(doc, dp, "upstream"),
                             &c->dns_proxy.upstream.address,
                             &c->dns_proxy.upstream.port);
        if (err != MT_OK) {
            return err;
        }
        err = load_addr_port(doc, map_get(doc, dp, "host"),
                             &c->dns_proxy.host.address,
                             &c->dns_proxy.host.port);
        if (err != MT_OK) {
            return err;
        }
        GET_OR_FAIL(get_bool(map_get(doc, dp, "disableRemap53"),
                             &c->dns_proxy.disable_remap53, &err));
        GET_OR_FAIL(get_bool(map_get(doc, dp, "disableFakePTR"),
                             &c->dns_proxy.disable_fake_ptr, &err));
        GET_OR_FAIL(get_bool(map_get(doc, dp, "disableDropAAAA"),
                             &c->dns_proxy.disable_drop_aaaa, &err));
        GET_OR_FAIL(get_uint64(map_get(doc, dp, "maxIdleConns"), UINT64_MAX,
                               &c->dns_proxy.max_idle_conns, &err));
        GET_OR_FAIL(get_uint64(map_get(doc, dp, "maxConcurrent"), UINT64_MAX,
                               &c->dns_proxy.max_concurrent, &err));
        mt_duration_t t;
        getter_res_t r = get_duration(map_get(doc, dp, "timeout"), &t, &err);
        if (r == GET_ERR) {
            return err;
        }
        if (r == GET_OK) {
            /* legacy: value below 1ms is interpreted as milliseconds
             * (config.go TODO before 1.0.0) */
            if (t < MT_DURATION_MS) {
                if (t < INT64_MIN / MT_DURATION_MS) { return MT_ERR_INVAL; }
                t *= MT_DURATION_MS;
            }
            c->dns_proxy.timeout = t;
        }
    }

    node_t *nf = map_get(doc, app, "netfilter");
    if (nf != NULL && !node_is_null(nf)) {
        if (nf->type != YAML_MAPPING_NODE) {
            return MT_ERR_INVAL;
        }
        node_t *ipt = map_get(doc, nf, "iptables");
        if (ipt != NULL && !node_is_null(ipt)) {
            if (ipt->type != YAML_MAPPING_NODE) {
                return MT_ERR_INVAL;
            }
            GET_OR_FAIL(get_string(map_get(doc, ipt, "chainPrefix"),
                                   &c->netfilter.iptables.chain_prefix,
                                   &err));
        }
        node_t *ips = map_get(doc, nf, "ipset");
        if (ips != NULL && !node_is_null(ips)) {
            if (ips->type != YAML_MAPPING_NODE) {
                return MT_ERR_INVAL;
            }
            GET_OR_FAIL(get_string(map_get(doc, ips, "tablePrefix"),
                                   &c->netfilter.ipset.table_prefix, &err));
            mt_duration_t ttl;
            getter_res_t r =
                get_duration(map_get(doc, ips, "additionalTTL"), &ttl, &err);
            if (r == GET_ERR) {
                return err;
            }
            if (r == GET_OK) {
                /* legacy: below 1s means seconds */
                if (ttl < MT_DURATION_SEC) {
                    if (ttl < INT64_MIN / MT_DURATION_SEC) { return MT_ERR_INVAL; }
                    ttl *= MT_DURATION_SEC;
                }
                c->netfilter.ipset.additional_ttl = ttl;
            }
        }
        GET_OR_FAIL(get_bool(map_get(doc, nf, "disableIPv4"),
                             &c->netfilter.disable_ipv4, &err));
        GET_OR_FAIL(get_bool(map_get(doc, nf, "disableIPv6"),
                             &c->netfilter.disable_ipv6, &err));
        uint64_t idx;
        getter_res_t r = get_uint64(map_get(doc, nf, "startMarkTableIndex"),
                                    UINT32_MAX, &idx, &err);
        if (r == GET_ERR) {
            return err;
        }
        if (r == GET_OK) {
            c->netfilter.start_mark_table_index = (uint32_t)idx;
        }
    }

    GET_OR_FAIL(get_string_list(doc, map_get(doc, app, "link"), &c->link,
                                &c->n_link, &err));
    GET_OR_FAIL(get_bool(map_get(doc, app, "showAllInterfaces"),
                         &c->show_all_interfaces, &err));
    GET_OR_FAIL(get_string(map_get(doc, app, "logLevel"), &c->log_level,
                           &err));
    return MT_OK;
}

/* Cross-field interception validation must see the complete overlay before
 * replacing any app setting, including a previously working DNS configuration. */
static mt_err_t load_app(yaml_document_t *doc, node_t *app, mt_app_config_t *config)
{
    mt_app_config_t candidate;
    mt_err_t err = mt_app_config_clone(&candidate, config);
    if (err != MT_OK) { return err; }
    err = load_app_fields(doc, app, &candidate);
    if (err == MT_OK) {
        const char *field = NULL;
        err = mt_dns_intercept_config_normalize(&candidate, &field);
        if (err != MT_OK) { MT_ERROR("invalid DNS interception setting: %s", field ? field : "dnsProxy"); }
    }
    if (err != MT_OK) { mt_app_config_clear(&candidate); return err; }
    mt_app_config_clear(config);
    *config = candidate;
    return MT_OK;
}

static mt_err_t add_rule(yaml_document_t *doc, node_t *item, mt_group_t *g)
{
    if (item->type != YAML_MAPPING_NODE) { return MT_ERR_INVAL; }
    mt_err_t err = MT_OK;
    mt_id_t id = {0};
    bool enable = false;
    GET_OR_FAIL(get_id(map_get(doc, item, "id"), &id, &err));
    const char *name = "", *type = "", *text = "";
    GET_OR_FAIL(get_text(map_get(doc, item, "name"), &name, &err));
    GET_OR_FAIL(get_text(map_get(doc, item, "type"), &type, &err));
    GET_OR_FAIL(get_text(map_get(doc, item, "rule"), &text, &err));
    GET_OR_FAIL(get_bool(map_get(doc, item, "enable"), &enable, &err));
    mt_rule_t *rule = mt_rule_new_fields(name, type, text);
    if (!rule) { return MT_ERR_NOMEM; }
    rule->id = id;
    rule->enable = enable;
    err = mt_group_add_rule(g, rule);
    if (err != MT_OK) { mt_rule_free(rule); }
    return err;
}

static mt_err_t load_group(yaml_document_t *doc, node_t *n, mt_group_t *g)
{
    mt_err_t err = MT_OK;
    if (n->type != YAML_MAPPING_NODE) {
        return MT_ERR_INVAL;
    }
    GET_OR_FAIL(get_id(map_get(doc, n, "id"), &g->id, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "name"), &g->name, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "color"), &g->color, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "interface"), &g->iface, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "profile"), &g->profile, &err));
    GET_OR_FAIL(get_bool(map_get(doc, n, "enable"), &g->enable, &err));
    err = load_priority(doc, n, &g->priority);
    if (err != MT_OK) {
        return err;
    }
    if (g->name == NULL && (err = mt_strset(&g->name, "")) != MT_OK) {
        return err;
    }
    if (g->iface == NULL && (err = mt_strset(&g->iface, "")) != MT_OK) {
        return err;
    }

    node_t *rules = map_get(doc, n, "rules");
    if (rules != NULL && !node_is_null(rules)) {
        if (rules->type != YAML_SEQUENCE_NODE) {
            return MT_ERR_INVAL;
        }
        for (yaml_node_item_t *it = rules->data.sequence.items.start;
             it < rules->data.sequence.items.top; it++) {
            err = add_rule(doc, node_of(doc, *it), g);
            if (err != MT_OK) { return err; }
        }
    }
    return MT_OK;
}

static mt_err_t load_sub_rule(yaml_document_t *doc, node_t *n,
                              mt_sub_rule_t *r)
{
    mt_err_t err = MT_OK;
    if (n->type != YAML_MAPPING_NODE) {
        return MT_ERR_INVAL;
    }
    GET_OR_FAIL(get_id(map_get(doc, n, "id"), &r->id, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "rule"), &r->rule, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "type"), &r->type, &err));
    GET_OR_FAIL(get_bool(map_get(doc, n, "enable"), &r->enable, &err));
    if (r->rule == NULL && (err = mt_strset(&r->rule, "")) != MT_OK) {
        return err;
    }
    if (r->type == NULL && (err = mt_strset(&r->type, "")) != MT_OK) {
        return err;
    }
    return MT_OK;
}

static mt_err_t add_sub_rule(yaml_document_t *doc, node_t *item, mt_subscription_t *s)
{
    mt_sub_rule_t *rule = mt_sub_rule_new();
    if (!rule) { return MT_ERR_NOMEM; }
    mt_err_t err = load_sub_rule(doc, item, rule);
    if (err == MT_OK) { err = mt_subscription_add_rule(s, rule); }
    if (err != MT_OK) { mt_sub_rule_free(rule); }
    return err;
}

static mt_err_t add_override(yaml_document_t *doc, node_t *item, mt_subscription_t *s)
{
    if (!item || item->type != YAML_MAPPING_NODE) { return MT_ERR_INVAL; }
    node_t *pattern = map_get(doc, item, "rule");
    node_t *type = map_get(doc, item, "type");
    if (!pattern || pattern->type != YAML_SCALAR_NODE || node_is_null(pattern) ||
        (type && type->type != YAML_SCALAR_NODE)) { return MT_ERR_INVAL; }
    bool flag = false;
    mt_err_t err = MT_OK;
    getter_res_t rv = get_bool(map_get(doc, item, "enable"), &flag, &err);
    if (rv == GET_ERR) { return err; }
    if (mt_subscription_override_find(s, scalar_text(pattern))) { return MT_ERR_EXIST; }
    return mt_subscription_override_set(s, scalar_text(pattern),
                                        type && !node_is_null(type) ? scalar_text(type) : NULL,
                                        rv == GET_OK ? (int)flag : -1);
}

static mt_err_t load_subscription(yaml_document_t *doc, node_t *n,
                                  mt_subscription_t *s)
{
    mt_err_t err = MT_OK;
    if (n->type != YAML_MAPPING_NODE) {
        return MT_ERR_INVAL;
    }
    GET_OR_FAIL(get_id(map_get(doc, n, "id"), &s->id, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "name"), &s->name, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "interface"), &s->iface, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "profile"), &s->profile, &err));
    node_t *fetch_iface = map_get(doc, n, "fetch_interface");
    GET_OR_FAIL(get_string(fetch_iface, &s->fetch_iface, &err));
    /* A decoded NUL must not turn an explicit device into an empty default. */
    if (fetch_iface && fetch_iface->type == YAML_SCALAR_NODE &&
        strlen(scalar_text(fetch_iface)) != fetch_iface->data.scalar.length) { return MT_ERR_INVAL; }
    if (!mt_subscription_fetch_interface_valid(s->fetch_iface)) { return MT_ERR_INVAL; }
    GET_OR_FAIL(get_bool(map_get(doc, n, "enable"), &s->enable, &err));
    err = load_priority(doc, n, &s->priority);
    if (err != MT_OK) {
        return err;
    }
    GET_OR_FAIL(get_string(map_get(doc, n, "url"), &s->url, &err));
    uint64_t v;
    getter_res_t r = get_uint64(map_get(doc, n, "interval"), UINT32_MAX, &v,
                                &err);
    if (r == GET_ERR) {
        return err;
    }
    if (r == GET_OK) {
        s->interval = (uint32_t)v;
    }
    r = get_uint64(map_get(doc, n, "last_update"), UINT32_MAX, &v, &err);
    if (r == GET_ERR) {
        return err;
    }
    if (r == GET_OK) {
        s->last_update = (uint32_t)v;
    }
    if (s->name == NULL && (err = mt_strset(&s->name, "")) != MT_OK) {
        return err;
    }
    if (s->iface == NULL && (err = mt_strset(&s->iface, "")) != MT_OK) {
        return err;
    }
    if (s->url == NULL && (err = mt_strset(&s->url, "")) != MT_OK) {
        return err;
    }

    node_t *rules = map_get(doc, n, "rules");
    if (rules != NULL && !node_is_null(rules)) {
        if (rules->type != YAML_SEQUENCE_NODE) {
            return MT_ERR_INVAL;
        }
        for (yaml_node_item_t *it = rules->data.sequence.items.start;
             it < rules->data.sequence.items.top; it++) {
            err = add_sub_rule(doc, node_of(doc, *it), s);
            if (err != MT_OK) { return err; }
        }
    }
    node_t *overrides = map_get(doc, n, "overrides");
    if (overrides && !node_is_null(overrides)) {
        if (overrides->type != YAML_SEQUENCE_NODE) { return MT_ERR_INVAL; }
        s->overrides_present = true;
        for (yaml_node_item_t *it = overrides->data.sequence.items.start;
             it < overrides->data.sequence.items.top; it++) {
            err = add_override(doc, node_of(doc, *it), s);
            if (err != MT_OK) { return err; }
        }
        return mt_subscription_restore_cached_rules(s);
    }
    return mt_subscription_migrate_overrides(s);
}

static mt_err_t load_profile(yaml_document_t *doc, node_t *n, mt_profile_t *p)
{
    mt_err_t err = MT_OK;
    if (!n || n->type != YAML_MAPPING_NODE) { return MT_ERR_INVAL; }
    GET_OR_FAIL(get_string(map_get(doc, n, "id"), &p->id, &err));
    GET_OR_FAIL(get_string(map_get(doc, n, "name"), &p->name, &err));
    /* get_string_list allocates an exact-size array. Copy through the model
     * append helper to retain its geometric-capacity ownership contract. */
    char **interfaces = NULL;
    size_t count = 0;
    getter_res_t r = get_string_list(doc, map_get(doc, n, "interfaces"), &interfaces, &count, &err);
    if (r == GET_ERR) { return err; }
    for (size_t i = 0; i < count; i++) {
        if (err == MT_OK) { err = mt_profile_add_interface(p, interfaces[i]); }
        free(interfaces[i]);
    }
    free(interfaces);
    if (err != MT_OK) { return err; }
    char *terminal = NULL;
    r = get_string(map_get(doc, n, "on_unavailable"), &terminal, &err);
    if (r == GET_OK && strcmp(terminal, MT_PROFILE_TERMINAL) != 0) { err = MT_ERR_INVAL; }
    free(terminal);
    return err;
}

/* Convert only the new Hosts section, keeping identity/domain/IP scalars as
 * text like the existing typed YAML getters. Bounded recursion rejects aliases
 * which cycle rather than recursing indefinitely. */
static cJSON *hosts_yaml_json(yaml_document_t *doc, node_t *node, const char *key,
                              unsigned depth, size_t *budget)
{
    if (!node || depth > 12 || !*budget) { return NULL; }
    (*budget)--;
    if (node->type == YAML_SCALAR_NODE) {
        const char *text = scalar_text(node);
        if (strlen(text) != node->data.scalar.length) { return NULL; }
        if (key && !strcmp(key, "fetch_interface") && node_is_null(node)) {
            return cJSON_CreateNull();
        }
        if (key && (!strcmp(key, "enable"))) {
            mt_scalar_value_t v = mt_yaml_resolve_plain(text);
            return scalar_is_plain(node) && v.kind == MT_SCALAR_BOOL ? cJSON_CreateBool(v.b) : NULL;
        }
        if (key && (!strcmp(key, "priority") || !strcmp(key, "interval") ||
                    !strcmp(key, "last_update") || !strcmp(key, "lastUpdate"))) {
            mt_scalar_value_t v = mt_yaml_resolve_plain(text);
            if (!scalar_is_plain(node) || v.kind != MT_SCALAR_INT) { return NULL; }
            return cJSON_CreateNumber(v.is_uint ? (double)v.u : (double)v.i);
        }
        /* The row/document outlives this temporary JSON view. */
        return cJSON_CreateStringReference(text);
    }
    cJSON *out = node->type == YAML_MAPPING_NODE ? cJSON_CreateObject() :
                 node->type == YAML_SEQUENCE_NODE ? cJSON_CreateArray() : NULL;
    if (!out) { return NULL; }
    if (node->type == YAML_MAPPING_NODE) {
        for (yaml_node_pair_t *p = node->data.mapping.pairs.start; p < node->data.mapping.pairs.top; p++) {
            node_t *name = node_of(doc, p->key);
            if (!name || name->type != YAML_SCALAR_NODE) { goto fail; }
            cJSON *value = hosts_yaml_json(doc, node_of(doc, p->value), scalar_text(name), depth + 1, budget);
            if (!value || !cJSON_AddItemToObjectCS(out, scalar_text(name), value)) { cJSON_Delete(value); goto fail; }
        }
    } else {
        for (yaml_node_item_t *p = node->data.sequence.items.start; p < node->data.sequence.items.top; p++) {
            cJSON *value = hosts_yaml_json(doc, node_of(doc, *p), NULL, depth + 1, budget);
            if (!value || !cJSON_AddItemToArray(out, value)) { cJSON_Delete(value); goto fail; }
        }
    }
    return out;
fail:
    cJSON_Delete(out); return NULL;
}

#include "yaml_stream.inc"

/* Resolve lists after parsing, including for streamed rows and alias fallback.
 * Matching positions are a cheap hint for the usual SIGHUP with unchanged
 * YAML. Reordered or new entries can always use the normal loader. */
static mt_err_t prepare_lists(mt_group_t *group, const mt_config_t *active, size_t pos)
{
    const mt_group_t *old = active && pos < active->n_groups ? active->groups[pos] : NULL;
    for (size_t i = 0; i < group->n_rules; i++) {
        const mt_rule_t *previous = old && i < old->n_rules ? old->rules[i] : NULL;
        mt_err_t err = mt_rule_prepare_namespace_list(group->rules[i], previous);
        if (err != MT_OK) { return err; }
    }
    return MT_OK;
}

typedef struct {
    yaml_document_t *doc;
    rows_t *rows;
    bool parsed;
} store_header_t;

static mt_err_t read_panel_ids(yaml_document_t *doc, mt_config_t *cfg, bool groups)
{
    node_t *seq = NULL;
    size_t count = groups ? cfg->n_groups : cfg->n_subscriptions;
    if (!map_get_unique(doc, doc_root(doc), groups ? "groups" : "subscriptions", &seq) ||
        !seq || seq->type != YAML_SEQUENCE_NODE ||
        (size_t)(seq->data.sequence.items.top - seq->data.sequence.items.start) != count) {
        return MT_ERR_PROTO;
    }
    for (size_t i = 0; i < count; i++) {
        node_t *item = node_of(doc, seq->data.sequence.items.start[i]);
        node_t *id = NULL, *rules = NULL;
        mt_id_t *dst = groups ? &cfg->groups[i]->id : &cfg->subscriptions[i]->id;
        mt_err_t err = MT_OK;
        if (!item || item->type != YAML_MAPPING_NODE ||
            !map_get_unique(doc, item, "id", &id) || get_id(id, dst, &err) != GET_OK ||
            !map_get_unique(doc, item, "rules", &rules) || !rules ||
            rules->type != YAML_SEQUENCE_NODE ||
            rules->data.sequence.items.top != rules->data.sequence.items.start) {
            return MT_ERR_PROTO;
        }
    }
    return MT_OK;
}

static mt_err_t parse_store_header(void *opaque, const char *yaml, size_t len, mt_config_t **panels)
{
    store_header_t *header = opaque;
    mt_err_t err = parse_yaml(header->doc, header->rows, NULL, yaml, len, PARSE_STORE_HEADER);
    if (err != MT_OK) { return err; }
    header->parsed = true;
    node_t *root = doc_root(header->doc);
    if (!root || root->type != YAML_MAPPING_NODE) { return MT_ERR_PROTO; }
    *panels = &header->rows->data;
    err = read_panel_ids(header->doc, *panels, true);
    if (err == MT_OK) { err = read_panel_ids(header->doc, *panels, false); }
    return err;
}

/* Decode into the same staged rows as the streaming YAML reader. Validate
 * every panel and the gzip trailer before overlaying any active fields.
 * API buffers always retain the text grammar. */
static mt_err_t read_config(yaml_document_t *doc, rows_t *rows, FILE *file,
                            const char *buf, size_t len, bool *native_only,
                            const mt_config_t *active, bool *require_snapshot_reuse)
{
    if (file) {
        int first = fgetc(file);
        if (first == EOF && ferror(file)) { return MT_ERR_IO; }
        if (first != EOF && ungetc(first, file) == EOF) { return MT_ERR_IO; }
        if (first == (unsigned char)MT_STORE_MAGIC[0]) {
            *native_only = true;
            store_header_t header = {.doc = doc, .rows = rows};
            mt_err_t err = mt_store_read(file, parse_store_header, &header,
                                         active, require_snapshot_reuse);
            if (err != MT_OK && header.parsed) {
                yaml_document_delete(doc);
                clear_rows(rows);
            }
            return err;
        }
    }
    return parse_yaml(doc, rows, file, buf, len, *native_only ? PARSE_OFFLINE : PARSE_RUNTIME);
}

/* Legacy YAML runtime loads ignore unknown fields. An offline conversion
 * or a compact reload must not discard a different platform's settings. */
static bool supported_keys(yaml_document_t *doc, node_t *map, const char *const *keys)
{
    if (!map || node_is_null(map)) { return true; }
    if (map->type != YAML_MAPPING_NODE) { return false; }
    size_t found = 0;
    for (; *keys; keys++) {
        node_t *value;
        if (!map_get_unique(doc, map, *keys, &value)) { return false; }
        if (value) { found++; }
    }
    return found == (size_t)(map->data.mapping.pairs.top - map->data.mapping.pairs.start);
}

static mt_err_t load_yaml(mt_config_t *cfg, FILE *file, const char *buf, size_t len,
                          const mt_config_t *active, bool native_only, bool *require_snapshot_reuse)
{
    yaml_document_t doc = {0};
    rows_t rows = {0};
    mt_err_t err = read_config(&doc, &rows, file, buf, len, &native_only,
                               active, require_snapshot_reuse);
    if (err != MT_OK) { return err; }
    mt_hosts_config_t *hosts = &rows.data.hosts;
    mt_id_set_t group_ids = {0};
    bool have_hosts = false;
    node_t *root = doc_root(&doc);

    /* empty document -> zero config -> version check fails, like Go */
    const char *version = "";
    char *version_owned = NULL;
    node_t *version_node = NULL;
    if (root != NULL) {
        if (root->type != YAML_MAPPING_NODE) {
            err = MT_ERR_INVAL;
            goto out;
        }
        version_node = map_get(&doc, root, "configVersion");
    }
    if (version_node != NULL) {
        getter_res_t r = get_string(version_node, &version_owned, &err);
        if (r == GET_ERR) {
            goto out;
        }
        if (r == GET_OK) {
            version = version_owned;
        }
    }
    if (root == NULL || strncmp(version, "0.", 2) != 0) {
        err = MT_ERR_STATE; /* ErrConfigUnsupportedVersion */
        goto out;
    }

    err = validate_priorities(&doc, root);
    if (err != MT_OK) {
        goto out;
    }

    node_t *hosts_node = NULL;
    if (!map_get_unique(&doc, root, "hosts", &hosts_node)) { err = MT_ERR_INVAL; goto out; }
    if (hosts_node) {
        if (rows.hosts_error) { err = rows.hosts_error; goto out; }
        cJSON *json = hosts_yaml_json(&doc, hosts_node, NULL, 0, &rows.hosts_budget);
        err = json ? mt_hosts_read_config(json, hosts, true, &rows.group_ids, &rows.sub_ids) : MT_ERR_INVAL;
        cJSON_Delete(json);
        if (err != MT_OK) { goto out; }
        have_hosts = true;
    }

    node_t *app = root != NULL ? map_get(&doc, root, "app") : NULL;
    if (native_only) {
        static const char *const root_keys[] = {
            "configVersion", "app", "groups", "subscriptions", "profiles", "hosts", NULL
        };
        static const char *const app_keys[] = {
            "httpWeb", "dnsProxy", "netfilter", "link", "showAllInterfaces", "logLevel",
#ifdef MT_ENTWARE_KN
            "keeneticPolicy",
#endif
            NULL
        };
        if (!supported_keys(&doc, root, root_keys) || !supported_keys(&doc, app, app_keys)) {
            MT_ERROR("Unknown or duplicate configuration section. Use the build for this router");
            err = MT_ERR_INVAL;
            goto out;
        }
    }
    if (mt_hosts_config_active(have_hosts ? hosts : &cfg->hosts)) {
        mt_dns_mode_t mode = cfg->app.dns_proxy.mode;
        uint16_t queue = cfg->app.dns_proxy.nfqueue.queue_num;
        node_t *dns = app && app->type == YAML_MAPPING_NODE ? map_get(&doc, app, "dnsProxy") : NULL;
        err = load_dns_transport(&doc, dns, &mode, &queue);
        if (err == MT_OK && mode == MT_DNS_MODE_NFQUEUE) {
            MT_ERROR("Domain addresses require DNS proxy mode; NFQUEUE is passive"); err = MT_ERR_INVAL;
        }
        if (err != MT_OK) { goto out; }
    }
    if (app != NULL && !node_is_null(app)) {
        err = load_app(&doc, app, &cfg->app);
        if (err != MT_OK) {
            goto out;
        }
    }

    node_t *profiles = root != NULL ? map_get(&doc, root, "profiles") : NULL;
    if (profiles) {
        cfg->profiles_present = true;
        mt_config_clear_profiles(cfg);
        if (!node_is_null(profiles)) {
            if (profiles->type != YAML_SEQUENCE_NODE) { err = MT_ERR_INVAL; goto out; }
            for (yaml_node_item_t *it = profiles->data.sequence.items.start;
                 it < profiles->data.sequence.items.top; it++) {
                mt_profile_t *p = mt_profile_new();
                if (!p) { err = MT_ERR_NOMEM; goto out; }
                err = load_profile(&doc, node_of(&doc, *it), p);
                if (err == MT_OK) { err = mt_config_add_profile(cfg, p); }
                if (err != MT_OK) { mt_profile_free(p); goto out; }
            }
        }
    }

    node_t *groups = root != NULL ? map_get(&doc, root, "groups") : NULL;
    if (groups != NULL && !node_is_null(groups)) {
        if (groups->type != YAML_SEQUENCE_NODE) {
            err = MT_ERR_INVAL;
            goto out;
        }
        mt_config_clear_groups(cfg);
        cfg->groups_present = true;
        for (yaml_node_item_t *it = groups->data.sequence.items.start;
             it < groups->data.sequence.items.top; it++) {
            node_t *item = node_of(&doc, *it);
            if (item == NULL) {
                err = MT_ERR_INVAL;
                goto out;
            }
            size_t pos = (size_t)(it - groups->data.sequence.items.start);
            if (rows.groups.error && rows.groups.panel == pos) { err = rows.groups.error; goto out; }
            mt_group_t *g = rows.data.n_groups ? rows.data.groups[pos] : mt_group_new();
            if (rows.data.n_groups) { rows.data.groups[pos] = NULL; }
            if (g == NULL) {
                err = MT_ERR_NOMEM;
                goto out;
            }
            err = load_group(&doc, item, g);
            if (err == MT_OK) {
                err = mt_group_normalize_color(g);
            }
            if (err == MT_OK) { err = mt_id_set_add(&group_ids, g->id); }
            if (err == MT_OK) { err = mt_group_check_rule_ids(g); }
            if (err == MT_OK) { err = prepare_lists(g, active, pos); }
            if (err == MT_OK) {
                err = mt_config_add_group(cfg, g);
            }
            if (err != MT_OK) {
                mt_group_free(g);
                goto out;
            }
        }
    }

    node_t *subs = root != NULL ? map_get(&doc, root, "subscriptions") : NULL;
    /* Go: present -> replace, absent -> clear (asymmetry with groups,
     * documented in compatibility-contract §1 / phase-0-report) */
    mt_config_clear_subscriptions(cfg);
    if (subs != NULL && !node_is_null(subs)) {
        if (subs->type != YAML_SEQUENCE_NODE) {
            err = MT_ERR_INVAL;
            goto out;
        }
        cfg->subscriptions_present = true;
        for (yaml_node_item_t *it = subs->data.sequence.items.start;
             it < subs->data.sequence.items.top; it++) {
            node_t *item = node_of(&doc, *it);
            if (item == NULL) {
                err = MT_ERR_INVAL;
                goto out;
            }
            size_t pos = (size_t)(it - subs->data.sequence.items.start);
            if (rows.subs.error && rows.subs.panel == pos) { err = rows.subs.error; goto out; }
            mt_subscription_t *s = rows.data.n_subscriptions ? rows.data.subscriptions[pos] : mt_subscription_new();
            if (rows.data.n_subscriptions) { rows.data.subscriptions[pos] = NULL; }
            if (s == NULL) {
                err = MT_ERR_NOMEM;
                goto out;
            }
            err = load_subscription(&doc, item, s);
            if (err == MT_OK) {
                err = mt_config_add_subscription(cfg, s);
            }
            if (err != MT_OK) {
                mt_subscription_free(s);
                goto out;
            }
        }
    }

    err = groups && !node_is_null(groups)
        ? mt_config_check_subscription_ids(cfg, &group_ids)
        : mt_config_check_route_id_collisions(cfg);
    if (err == MT_OK) { err = mt_profiles_normalize(cfg); }
    if (err == MT_OK && cfg->app.dns_proxy.mode == MT_DNS_MODE_NFQUEUE &&
        mt_hosts_config_active(have_hosts ? hosts : &cfg->hosts)) {
        MT_ERROR("Domain addresses require DNS proxy mode; NFQUEUE is passive");
        err = MT_ERR_INVAL;
    }
    if (err == MT_OK && have_hosts) {
        mt_hosts_config_clear(&cfg->hosts); cfg->hosts = *hosts; memset(hosts, 0, sizeof(*hosts));
    }
out:
    mt_id_set_clear(&group_ids);
    clear_rows(&rows);
    free(version_owned);
    yaml_document_delete(&doc);
    return err;
}

mt_err_t mt_config_load_buffer(mt_config_t *cfg, const char *buf, size_t len)
{
    return mt_config_load_buffer_replacement(cfg, buf, len, NULL);
}

mt_err_t mt_config_load_buffer_replacement(mt_config_t *cfg, const char *buf, size_t len,
                                         const mt_config_t *active)
{
    if (cfg == active) { return MT_ERR_INVAL; }
    return load_yaml(cfg, NULL, buf, len, active, false, NULL);
}

mt_err_t mt_config_load_file(mt_config_t *cfg, const char *path)
{
    return mt_config_load_replacement(cfg, path, NULL);
}

static mt_err_t load_file(mt_config_t *cfg, const char *path, const mt_config_t *active,
                           bool offline, bool *require_snapshot_reuse)
{
    if (require_snapshot_reuse) { *require_snapshot_reuse = false; }
    if (cfg == active) { return MT_ERR_INVAL; }
    FILE *file = fopen(path, "rb");
    if (!file) {
        /* A dangling link at the configured path must not start a fresh
         * installation with defaults. Only a genuinely absent file may. */
        struct stat st;
        if (errno == ENOENT && lstat(path, &st) != 0 && errno == ENOENT) { return MT_ERR_NOENT; }
        return MT_ERR_IO;
    }
    int first = fgetc(file);
    if (first == '@') {
        char *target = strdup(path);
        int fd = -1;
        mt_err_t err = target ? mt_store_open_sibling(fileno(file), target, &fd) : MT_ERR_NOMEM;
        free(target);
        fclose(file);
        if (err != MT_OK) { return err; }
        file = fdopen(fd, "rb");
        if (!file) { close(fd); return MT_ERR_IO; }
    } else if (ferror(file) || (first != EOF && ungetc(first, file) == EOF)) {
        fclose(file);
        return MT_ERR_IO;
    }
    mt_err_t err = load_yaml(cfg, file, NULL, 0, active, offline, require_snapshot_reuse);
    fclose(file);
    /* Startup uses NOENT to keep defaults on a fresh installation. Once
     * the file was opened, NOENT describes an unresolved reference (for
     * example a missing routing profile) in a partially loaded config. */
    if (err == MT_ERR_NOENT) {
        MT_ERROR("configuration references a missing object, check routing profiles and lists");
        return MT_ERR_INVAL;
    }
    return err;
}

mt_err_t mt_config_load_offline(mt_config_t *cfg, const char *path)
{
    return load_file(cfg, path, NULL, true, NULL);
}

mt_err_t mt_config_load_replacement(mt_config_t *cfg, const char *path, const mt_config_t *active)
{
    return load_file(cfg, path, active, false, NULL);
}

mt_err_t mt_config_load_for_reload(mt_config_t *cfg, const char *path,
                                   const mt_config_t *active, bool *require_snapshot_reuse)
{
    return load_file(cfg, path, active, false, require_snapshot_reuse);
}

mt_err_t mt_config_convert_file(const char *input, const char *version,
                                const char *output, mt_config_format_t format)
{
    mt_config_t cfg;
    mt_err_t err = mt_config_init_defaults(&cfg);
    if (err != MT_OK) { return err; }
    err = mt_config_load_offline(&cfg, input);
    if (err == MT_OK) { err = mt_config_export_file(&cfg, version, output, format); }
    mt_config_clear(&cfg);
    return err;
}
