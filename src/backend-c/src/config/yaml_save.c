#include "magitrickle/profiles.h"
#include "magitrickle/hosts_json.h"
/* Config serializer: byte-identical to Go SaveConfig (yaml.v2 emitter).
 * Key order = Go struct order; scalar styles per encode.go stringv
 * (plain / double-quoted for would-be-non-strings / literal for \n) with
 * libyaml handling structurally-unsafe plain scalars via single quotes;
 * empty sequences in flow style ([]); durations as Go strings. */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libgen.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <yaml.h>
#include <zlib.h>

#include "magitrickle/yamlio.h"
#include "yaml_scalar.h"
#include "rule_store.h"
#include "magitrickle/bytebuf.h"
#include "magitrickle/queue.h"

typedef struct emit_buf {
    char *data;
    size_t len;
    size_t cap;
} emit_buf_t;

static int emit_buf_write(void *ext, unsigned char *buffer, size_t size)
{
    emit_buf_t *b = ext;
    if (b->len + size + 1 > b->cap) {
        size_t cap = b->cap == 0 ? 4096 : b->cap;
        while (b->len + size + 1 > cap) {
            cap *= 2;
        }
        char *grown = realloc(b->data, cap);
        if (grown == NULL) {
            return 0;
        }
        b->data = grown;
        b->cap = cap;
    }
    memcpy(b->data + b->len, buffer, size);
    b->len += size;
    b->data[b->len] = '\0';
    return 1;
}

typedef struct emitter_ctx {
    yaml_emitter_t emitter;
    bool failed;
    bool json;
    bool header;
    mt_config_json_rows_fn rows;
    void *rows_ud;
    cJSON *root;
    struct { cJSON *node; const char *key; } stack[8];
    size_t depth;
} emitter_ctx_t;

/* Both formats walk the same schema below. JSON is built directly, never
 * serialized to YAML and reparsed. The bounded stack reflects schema depth. */
static void json_value(emitter_ctx_t *ctx, cJSON *value)
{
    if (!value || ctx->failed) { cJSON_Delete(value); ctx->failed = true; return; }
    if (!ctx->depth) {
        if (ctx->root) { cJSON_Delete(value); ctx->failed = true; }
        else { ctx->root = value; }
        return;
    }
    size_t i = ctx->depth - 1;
    cJSON *parent = ctx->stack[i].node;
    bool ok = false;
    if (cJSON_IsArray(parent)) { ok = cJSON_AddItemToArray(parent, value); }
    else if (ctx->stack[i].key) {
        ok = cJSON_AddItemToObjectCS(parent, ctx->stack[i].key, value);
        ctx->stack[i].key = NULL;
    }
    if (!ok) { cJSON_Delete(value); ctx->failed = true; }
}

static cJSON *json_finish(emitter_ctx_t *ctx)
{
    if (ctx->failed || ctx->depth) { cJSON_Delete(ctx->root); return NULL; }
    return ctx->root;
}

static void json_start(emitter_ctx_t *ctx, bool array)
{
    if (ctx->failed) { return; }
    if (ctx->depth == sizeof(ctx->stack) / sizeof(ctx->stack[0])) { ctx->failed = true; return; }
    cJSON *node = array ? cJSON_CreateArray() : cJSON_CreateObject();
    json_value(ctx, node);
    if (!ctx->failed) { ctx->stack[ctx->depth++].node = node; }
}

static void json_end(emitter_ctx_t *ctx)
{
    if (ctx->failed) { return; }
    if (!ctx->depth || ctx->stack[ctx->depth - 1].key) { ctx->failed = true; return; }
    ctx->depth--;
    ctx->stack[ctx->depth].node = NULL;
}

static void emit_event(emitter_ctx_t *ctx, yaml_event_t *ev)
{
    if (ctx->failed) {
        yaml_event_delete(ev);
        return;
    }
    if (!yaml_emitter_emit(&ctx->emitter, ev)) {
        ctx->failed = true;
    }
}

static void emit_scalar_styled(emitter_ctx_t *ctx, const char *value,
                               yaml_scalar_style_t style)
{
    if (ctx->failed) { return; }
    yaml_event_t ev;
    if (!yaml_scalar_event_initialize(&ev, NULL, NULL,
                                      (yaml_char_t *)value,
                                      (int)strlen(value), 1, 1, style)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

/* String value with yaml.v2 stringv style selection. */
static void emit_string(emitter_ctx_t *ctx, const char *value)
{
    if (!value || ctx->failed) { ctx->failed = true; return; }
    if (ctx->json) { json_value(ctx, cJSON_CreateString(value)); return; }
    yaml_scalar_style_t style = YAML_PLAIN_SCALAR_STYLE;
    if (strchr(value, '\n') != NULL) {
        style = YAML_LITERAL_SCALAR_STYLE;
    } else if (mt_yaml_string_needs_quote(value)) {
        style = YAML_DOUBLE_QUOTED_SCALAR_STYLE;
    }
    emit_scalar_styled(ctx, value, style);
}

/* Schema keys are literals. JSON objects can borrow them for their lifetime. */
static void emit_key(emitter_ctx_t *ctx, const char *key)
{
    if (ctx->failed) { return; }
    if (!ctx->json) { emit_scalar_styled(ctx, key, YAML_PLAIN_SCALAR_STYLE); return; }
    if (!ctx->depth || ctx->stack[ctx->depth - 1].key ||
        !cJSON_IsObject(ctx->stack[ctx->depth - 1].node)) {
        ctx->failed = true;
        return;
    }
    ctx->stack[ctx->depth - 1].key = key;
}

static void emit_bool(emitter_ctx_t *ctx, bool v)
{
    if (ctx->json) { json_value(ctx, cJSON_CreateBool(v)); return; }
    emit_scalar_styled(ctx, v ? "true" : "false", YAML_PLAIN_SCALAR_STYLE);
}

static void emit_u64(emitter_ctx_t *ctx, uint64_t v)
{
    if (ctx->json && v < UINT64_C(1000000000000000)) {
        json_value(ctx, cJSON_CreateNumber((double)v));
        return;
    }
    char buf[24];
    snprintf(buf, sizeof(buf), "%" PRIu64, v);
    /* Preserve all 16+ digit integers as strings in JSON. */
    if (ctx->json) { json_value(ctx, cJSON_CreateString(buf)); }
    else { emit_scalar_styled(ctx, buf, YAML_PLAIN_SCALAR_STYLE); }
}

static void emit_duration(emitter_ctx_t *ctx, mt_duration_t d)
{
    char buf[40];
    mt_duration_format(d, buf, sizeof(buf));
    /* Go duration strings never resolve as numbers/bools -> plain */
    if (ctx->json) { json_value(ctx, cJSON_CreateString(buf)); }
    else { emit_scalar_styled(ctx, buf, YAML_PLAIN_SCALAR_STYLE); }
}

static void emit_id(emitter_ctx_t *ctx, mt_id_t id)
{
    char buf[MT_ID_STR_LEN];
    mt_id_format(id, buf);
    emit_string(ctx, buf); /* "12345678"/"666e0000" must be quoted */
}

static void map_start(emitter_ctx_t *ctx)
{
    if (ctx->json) { json_start(ctx, false); return; }
    yaml_event_t ev;
    if (!yaml_mapping_start_event_initialize(&ev, NULL, NULL, 1,
                                             YAML_BLOCK_MAPPING_STYLE)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static void map_end(emitter_ctx_t *ctx)
{
    if (ctx->json) { json_end(ctx); return; }
    yaml_event_t ev;
    if (!yaml_mapping_end_event_initialize(&ev)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static void seq_start(emitter_ctx_t *ctx, bool empty)
{
    if (ctx->json) { json_start(ctx, true); return; }
    yaml_event_t ev;
    if (!yaml_sequence_start_event_initialize(
            &ev, NULL, NULL, 1,
            empty ? YAML_FLOW_SEQUENCE_STYLE : YAML_BLOCK_SEQUENCE_STYLE)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static void seq_end(emitter_ctx_t *ctx)
{
    if (ctx->json) { json_end(ctx); return; }
    yaml_event_t ev;
    if (!yaml_sequence_end_event_initialize(&ev)) {
        ctx->failed = true;
        return;
    }
    emit_event(ctx, &ev);
}

static bool custom_rows(emitter_ctx_t *ctx, const mt_group_t *g, const mt_subscription_t *s,
                        bool overrides)
{
    if (!ctx->rows) { return false; }
    if (!ctx->failed && (!ctx->depth || !ctx->rows(ctx->rows_ud, ctx->stack[ctx->depth - 1].node,
                                                  g, s, overrides))) {
        ctx->failed = true;
    }
    return true;
}

static void emit_rule(emitter_ctx_t *ctx, const mt_rule_t *r)
{
    map_start(ctx);
    emit_key(ctx, "id");
    emit_id(ctx, r->id);
    emit_key(ctx, "name");
    emit_string(ctx, r->name != NULL ? r->name : "");
    emit_key(ctx, "type");
    emit_string(ctx, r->type != NULL ? r->type : "");
    emit_key(ctx, "rule");
    emit_string(ctx, r->rule != NULL ? r->rule : "");
    emit_key(ctx, "enable");
    emit_bool(ctx, r->enable);
    map_end(ctx);
}

static void emit_group(emitter_ctx_t *ctx, const mt_config_t *cfg, const mt_group_t *g)
{
    map_start(ctx);
    emit_key(ctx, "id");
    emit_id(ctx, g->id);
    emit_key(ctx, "name");
    emit_string(ctx, g->name != NULL ? g->name : "");
    emit_key(ctx, "color");
    emit_string(ctx, g->color != NULL ? g->color : "");
    emit_key(ctx, "interface");
    const char *primary = g->iface ? g->iface : "";
    (void)mt_route_primary(cfg, g->profile, g->iface, &primary); /* validated before emitting */
    emit_string(ctx, primary);
    if (g->profile && *g->profile) {
        emit_key(ctx, "profile");
        emit_string(ctx, g->profile);
    }
    emit_key(ctx, "enable");
    emit_bool(ctx, g->enable);
    emit_key(ctx, "priority");
    emit_u64(ctx, g->priority);
    size_t rows = ctx->header ? 0 : g->n_rules;
    if (rows && custom_rows(ctx, g, NULL, false)) { map_end(ctx); return; }
    emit_key(ctx, "rules");
    seq_start(ctx, !rows);
    for (size_t i = 0; i < rows && !ctx->failed; i++) {
        emit_rule(ctx, g->rules[i]);
    }
    seq_end(ctx);
    map_end(ctx);
}

static void emit_sub_rule(emitter_ctx_t *ctx, const mt_sub_rule_t *r)
{
    map_start(ctx);
    emit_key(ctx, "id");
    emit_id(ctx, r->id);
    emit_key(ctx, "rule");
    emit_string(ctx, r->rule != NULL ? r->rule : "");
    emit_key(ctx, "type");
    emit_string(ctx, r->type != NULL ? r->type : "");
    emit_key(ctx, "enable");
    emit_bool(ctx, r->enable);
    map_end(ctx);
}

static void emit_subscription(emitter_ctx_t *ctx, const mt_config_t *cfg, const mt_subscription_t *s)
{
    map_start(ctx);
    emit_key(ctx, "id");
    emit_id(ctx, s->id);
    emit_key(ctx, "name");
    emit_string(ctx, s->name != NULL ? s->name : "");
    emit_key(ctx, "interface");
    const char *primary = s->iface ? s->iface : "";
    (void)mt_route_primary(cfg, s->profile, s->iface, &primary);
    emit_string(ctx, primary);
    if (s->profile && *s->profile) {
        emit_key(ctx, "profile");
        emit_string(ctx, s->profile);
    }
    if (s->fetch_iface && *s->fetch_iface) {
        emit_key(ctx, "fetch_interface");
        emit_string(ctx, s->fetch_iface);
    }
    emit_key(ctx, "enable");
    emit_bool(ctx, s->enable);
    emit_key(ctx, "priority");
    emit_u64(ctx, s->priority);
    emit_key(ctx, "url");
    emit_string(ctx, s->url != NULL ? s->url : "");
    emit_key(ctx, "interval");
    emit_u64(ctx, s->interval);
    emit_key(ctx, "last_update");
    emit_u64(ctx, s->last_update);
    if ((s->overrides_present || s->n_overrides > 0) &&
        !(s->n_overrides && custom_rows(ctx, NULL, s, true))) {
        emit_key(ctx, "overrides");
        seq_start(ctx, s->n_overrides == 0);
        for (size_t i = 0; i < s->n_overrides && !ctx->failed; i++) {
            const mt_sub_override_t *o = s->overrides[i];
            map_start(ctx);
            emit_key(ctx, "rule"); emit_string(ctx, o->rule);
            if (o->type) { emit_key(ctx, "type"); emit_string(ctx, o->type); }
            if (o->enable >= 0) { emit_key(ctx, "enable"); emit_bool(ctx, o->enable != 0); }
            map_end(ctx);
        }
        seq_end(ctx);
    }
    size_t rows = ctx->header ? 0 : s->n_rules;
    if (rows && custom_rows(ctx, NULL, s, false)) { map_end(ctx); return; }
    emit_key(ctx, "rules");
    seq_start(ctx, !rows);
    for (size_t i = 0; i < rows && !ctx->failed; i++) {
        emit_sub_rule(ctx, s->rules[i]);
    }
    seq_end(ctx);
    map_end(ctx);
}

static void emit_hosts_groups(emitter_ctx_t *ctx, const mt_hosts_config_t *hosts)
{
    seq_start(ctx, !hosts->n_groups);
    for (size_t i = 0; i < hosts->n_groups && !ctx->failed; i++) {
        const mt_hosts_group_t *g = hosts->groups[i];
        map_start(ctx);
        emit_key(ctx, "rules");
        seq_start(ctx, !g->n_rules);
        for (size_t j = 0; j < g->n_rules && !ctx->failed; j++) {
            const mt_hosts_rule_t *r = g->rules[j];
            map_start(ctx);
            emit_key(ctx, "id"); emit_id(ctx, r->id);
            emit_key(ctx, "address"); emit_string(ctx, r->address);
            emit_key(ctx, "type"); emit_string(ctx, r->type ? r->type : MT_RULE_DOMAIN);
            emit_key(ctx, "rule"); emit_string(ctx, r->rule);
            emit_key(ctx, "enable"); emit_bool(ctx, r->enable);
            map_end(ctx);
        }
        seq_end(ctx);
        emit_key(ctx, "id"); emit_id(ctx, g->id);
        emit_key(ctx, "name"); emit_string(ctx, g->name);
        emit_key(ctx, "color"); emit_string(ctx, g->color);
        emit_key(ctx, "enable"); emit_bool(ctx, g->enable);
        emit_key(ctx, "priority"); emit_u64(ctx, g->priority);
        map_end(ctx);
    }
    seq_end(ctx);
}

static void emit_hosts_records(emitter_ctx_t *ctx, mt_hosts_record_t *const *records, size_t count)
{
    seq_start(ctx, !count);
    for (size_t i = 0; i < count && !ctx->failed; i++) {
        const mt_hosts_record_t *r = records[i];
        map_start(ctx);
        emit_key(ctx, "id"); emit_id(ctx, r->id);
        emit_key(ctx, "rule"); emit_string(ctx, r->rule);
        emit_key(ctx, "address"); emit_string(ctx, r->address);
        emit_key(ctx, "enable"); emit_bool(ctx, r->enable);
        map_end(ctx);
    }
    seq_end(ctx);
}

static void emit_hosts_subscription(emitter_ctx_t *ctx, const mt_hosts_subscription_t *s,
                                    bool persisted)
{
    map_start(ctx);
    emit_key(ctx, "rules"); emit_hosts_records(ctx, s->rules, s->n_rules);
    emit_key(ctx, "id"); emit_id(ctx, s->id);
    emit_key(ctx, "name"); emit_string(ctx, s->name);
    emit_key(ctx, "url"); emit_string(ctx, s->url);
    emit_key(ctx, "enable"); emit_bool(ctx, s->enable);
    emit_key(ctx, "priority"); emit_u64(ctx, s->priority);
    emit_key(ctx, "interval"); emit_u64(ctx, s->interval);
    emit_key(ctx, persisted ? "last_update" : "lastUpdate"); emit_u64(ctx, s->last_update);
    if (s->fetch_iface && *s->fetch_iface) {
        emit_key(ctx, persisted ? "fetch_interface" : "fetchInterface");
        emit_string(ctx, s->fetch_iface);
    }
    emit_key(ctx, "overrides");
    seq_start(ctx, !s->n_overrides);
    for (size_t i = 0; i < s->n_overrides && !ctx->failed; i++) {
        const mt_hosts_override_t *o = s->overrides[i];
        map_start(ctx);
        emit_key(ctx, "rule"); emit_string(ctx, o->rule);
        emit_key(ctx, "address"); emit_string(ctx, o->address);
        emit_key(ctx, "enable"); emit_bool(ctx, o->enable);
        map_end(ctx);
    }
    seq_end(ctx);
    map_end(ctx);
}

static void emit_hosts_subscriptions(emitter_ctx_t *ctx, const mt_hosts_config_t *hosts,
                                     bool persisted)
{
    seq_start(ctx, !hosts->n_subscriptions);
    for (size_t i = 0; i < hosts->n_subscriptions && !ctx->failed; i++) {
        emit_hosts_subscription(ctx, hosts->subscriptions[i], persisted);
    }
    seq_end(ctx);
}

static void emit_hosts_config(emitter_ctx_t *ctx, const mt_hosts_config_t *hosts, bool persisted)
{
    map_start(ctx);
    emit_key(ctx, "groups"); emit_hosts_groups(ctx, hosts);
    emit_key(ctx, "subscriptions"); emit_hosts_subscriptions(ctx, hosts, persisted);
    map_end(ctx);
}

cJSON *mt_hosts_records_json(mt_hosts_record_t *const *records, size_t count)
{
    emitter_ctx_t ctx = {.json = true};
    emit_hosts_records(&ctx, records, count);
    return json_finish(&ctx);
}

cJSON *mt_hosts_subscription_json(const mt_hosts_subscription_t *sub, bool persisted)
{
    emitter_ctx_t ctx = {.json = true};
    emit_hosts_subscription(&ctx, sub, persisted);
    return json_finish(&ctx);
}

cJSON *mt_hosts_groups_json(const mt_hosts_config_t *hosts)
{
    emitter_ctx_t ctx = {.json = true};
    emit_hosts_groups(&ctx, hosts);
    return json_finish(&ctx);
}

cJSON *mt_hosts_subscriptions_json(const mt_hosts_config_t *hosts, bool persisted)
{
    emitter_ctx_t ctx = {.json = true};
    emit_hosts_subscriptions(&ctx, hosts, persisted);
    return json_finish(&ctx);
}

cJSON *mt_hosts_config_json(const mt_hosts_config_t *hosts, bool persisted)
{
    emitter_ctx_t ctx = {.json = true};
    emit_hosts_config(&ctx, hosts, persisted);
    return json_finish(&ctx);
}

static void emit_config(emitter_ctx_t *ctx, const mt_config_t *cfg, const char *version)
{
    const mt_app_config_t *a = &cfg->app;

    map_start(ctx);
    emit_key(ctx, "configVersion");
    emit_string(ctx, version);

    emit_key(ctx, "app");
    map_start(ctx);

    emit_key(ctx, "httpWeb");
    map_start(ctx);
    emit_key(ctx, "enabled");
    emit_bool(ctx, a->http_web.enabled);
    emit_key(ctx, "auth");
    map_start(ctx);
    emit_key(ctx, "enabled");
    emit_bool(ctx, a->http_web.auth.enabled);
    map_end(ctx);
    emit_key(ctx, "host");
    map_start(ctx);
    emit_key(ctx, "address");
    emit_string(ctx, a->http_web.host.address);
    emit_key(ctx, "port");
    emit_u64(ctx, a->http_web.host.port);
    map_end(ctx);
    emit_key(ctx, "skin");
    emit_string(ctx, a->http_web.skin);
    map_end(ctx);

    emit_key(ctx, "dnsProxy");
    map_start(ctx);
    /* Preserve legacy canonical YAML for the default proxy configuration. */
    if (a->dns_proxy.mode != MT_DNS_MODE_PROXY) {
        emit_key(ctx, "mode");
        emit_string(ctx, "nfqueue");
    }
    if (a->dns_proxy.mode == MT_DNS_MODE_NFQUEUE ||
        a->dns_proxy.nfqueue.queue_num != MT_DNS_NFQUEUE_DEFAULT_QUEUE) {
        emit_key(ctx, "nfqueue");
        map_start(ctx);
        emit_key(ctx, "queueNum");
        emit_u64(ctx, a->dns_proxy.nfqueue.queue_num);
        map_end(ctx);
    }
    emit_key(ctx, "host");
    map_start(ctx);
    emit_key(ctx, "address");
    emit_string(ctx, a->dns_proxy.host.address);
    emit_key(ctx, "port");
    emit_u64(ctx, a->dns_proxy.host.port);
    map_end(ctx);
    emit_key(ctx, "upstream");
    map_start(ctx);
    emit_key(ctx, "address");
    emit_string(ctx, a->dns_proxy.upstream.address);
    emit_key(ctx, "port");
    emit_u64(ctx, a->dns_proxy.upstream.port);
    map_end(ctx);
    emit_key(ctx, "disableRemap53");
    emit_bool(ctx, a->dns_proxy.disable_remap53);
    /* Omit new default values to preserve legacy canonical snapshots. */
    if (a->dns_proxy.intercept_all) {
        emit_key(ctx, "interceptAll");
        emit_bool(ctx, true);
    }
    if (a->dns_proxy.n_intercept_exclude) {
        emit_key(ctx, "interceptExclude");
        seq_start(ctx, false);
        for (size_t i = 0; i < a->dns_proxy.n_intercept_exclude && !ctx->failed; i++) {
            emit_string(ctx, a->dns_proxy.intercept_exclude[i]);
        }
        seq_end(ctx);
    }
    emit_key(ctx, "disableFakePTR");
    emit_bool(ctx, a->dns_proxy.disable_fake_ptr);
    emit_key(ctx, "disableDropAAAA");
    emit_bool(ctx, a->dns_proxy.disable_drop_aaaa);
    emit_key(ctx, "maxIdleConns");
    emit_u64(ctx, a->dns_proxy.max_idle_conns);
    emit_key(ctx, "maxConcurrent");
    emit_u64(ctx, a->dns_proxy.max_concurrent);
    emit_key(ctx, "timeout");
    emit_duration(ctx, a->dns_proxy.timeout);
    map_end(ctx);

    emit_key(ctx, "netfilter");
    map_start(ctx);
    emit_key(ctx, "iptables");
    map_start(ctx);
    emit_key(ctx, "chainPrefix");
    emit_string(ctx, a->netfilter.iptables.chain_prefix);
    map_end(ctx);
    emit_key(ctx, "ipset");
    map_start(ctx);
    emit_key(ctx, "tablePrefix");
    emit_string(ctx, a->netfilter.ipset.table_prefix);
    emit_key(ctx, "additionalTTL");
    emit_duration(ctx, a->netfilter.ipset.additional_ttl);
    map_end(ctx);
    emit_key(ctx, "disableIPv4");
    emit_bool(ctx, a->netfilter.disable_ipv4);
    emit_key(ctx, "disableIPv6");
    emit_bool(ctx, a->netfilter.disable_ipv6);
    emit_key(ctx, "startMarkTableIndex");
    emit_u64(ctx, a->netfilter.start_mark_table_index);
    map_end(ctx);

#ifdef MT_ENTWARE_KN
    emit_key(ctx, "keeneticPolicy");
    map_start(ctx);
    emit_key(ctx, "enabled"); emit_bool(ctx, a->keenetic_policy.enabled);
    emit_key(ctx, "policyId"); emit_string(ctx, a->keenetic_policy.policy_id);
    emit_key(ctx, "mode");
    emit_string(ctx, a->keenetic_policy.mode == MT_KN_POLICY_EXCLUDE ? "exclude" : "include");
    map_end(ctx);
#endif
    emit_key(ctx, "link");
    seq_start(ctx, a->n_link == 0);
    for (size_t i = 0; i < a->n_link && !ctx->failed; i++) {
        emit_string(ctx, a->link[i]);
    }
    seq_end(ctx);
    emit_key(ctx, "showAllInterfaces");
    emit_bool(ctx, a->show_all_interfaces);
    emit_key(ctx, "logLevel");
    emit_string(ctx, a->log_level);
    map_end(ctx); /* app */

    if (cfg->n_profiles) {
        emit_key(ctx, "profiles");
        seq_start(ctx, false);
        for (size_t i = 0; i < cfg->n_profiles && !ctx->failed; i++) {
            const mt_profile_t *p = cfg->profiles[i];
            map_start(ctx);
            emit_key(ctx, "id"); emit_string(ctx, p->id);
            emit_key(ctx, "name"); emit_string(ctx, p->name);
            emit_key(ctx, "interfaces"); seq_start(ctx, false);
            for (size_t j = 0; j < p->n_interfaces && !ctx->failed; j++) { emit_string(ctx, p->interfaces[j]); }
            seq_end(ctx);
            emit_key(ctx, "on_unavailable"); emit_string(ctx, MT_PROFILE_TERMINAL);
            map_end(ctx);
        }
        seq_end(ctx);
    }

    emit_key(ctx, "groups");
    seq_start(ctx, cfg->n_groups == 0);
    for (size_t i = 0; i < cfg->n_groups && !ctx->failed; i++) {
        emit_group(ctx, cfg, cfg->groups[i]);
    }
    seq_end(ctx);

    emit_key(ctx, "subscriptions");
    seq_start(ctx, cfg->n_subscriptions == 0);
    for (size_t i = 0; i < cfg->n_subscriptions && !ctx->failed; i++) {
        emit_subscription(ctx, cfg, cfg->subscriptions[i]);
    }
    seq_end(ctx);

    if (cfg->hosts.present || cfg->hosts.n_groups || cfg->hosts.n_subscriptions) {
        emit_key(ctx, "hosts");
        emit_hosts_config(ctx, &cfg->hosts, true);
    }

    map_end(ctx);

}

mt_err_t mt_config_save_json(const mt_config_t *cfg, const char *version, cJSON **out)
{
    return mt_config_save_json_rows(cfg, version, out, NULL, NULL);
}

mt_err_t mt_config_save_json_rows(const mt_config_t *cfg, const char *version, cJSON **out,
                                  mt_config_json_rows_fn rows, void *ud)
{
    if (!cfg || !version || !out) { return MT_ERR_INVAL; }
    *out = NULL;
    mt_err_t err = mt_profiles_validate(cfg, NULL, 0);
    if (err != MT_OK) { return err; }
    emitter_ctx_t ctx = {.json = true, .rows = rows, .rows_ud = ud};
    emit_config(&ctx, cfg, version);
    *out = json_finish(&ctx);
    return *out ? MT_OK : MT_ERR_NOMEM;
}

static mt_err_t emit_yaml(const mt_config_t *cfg, const char *version,
                          yaml_write_handler_t *write_fn, void *output, bool header)
{
    emitter_ctx_t ctx = {.header = header};
    if (!yaml_emitter_initialize(&ctx.emitter)) {
        return MT_ERR_NOMEM;
    }
    yaml_emitter_set_output(&ctx.emitter, write_fn, output);
    yaml_emitter_set_indent(&ctx.emitter, 2);
    yaml_emitter_set_width(&ctx.emitter, -1);
    yaml_emitter_set_unicode(&ctx.emitter, 1);

    yaml_event_t ev;
    if (!yaml_stream_start_event_initialize(&ev, YAML_UTF8_ENCODING)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }
    if (!yaml_document_start_event_initialize(&ev, NULL, NULL, NULL, 1)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }

    emit_config(&ctx, cfg, version);

    if (!yaml_document_end_event_initialize(&ev, 1)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }
    if (!yaml_stream_end_event_initialize(&ev)) {
        ctx.failed = true;
    } else {
        emit_event(&ctx, &ev);
    }
    yaml_emitter_delete(&ctx.emitter);
    return ctx.failed ? MT_ERR_SYS : MT_OK;
}

mt_err_t mt_config_save_buffer(const mt_config_t *cfg, const char *version,
                               char **out, size_t *out_len)
{
    mt_err_t err = mt_profiles_validate(cfg, NULL, 0);
    if (err != MT_OK) { return err; }
    emit_buf_t buf = {0};
    err = emit_yaml(cfg, version, emit_buf_write, &buf, false);
    if (err != MT_OK) {
        free(buf.data);
        return err;
    }
    *out = buf.data != NULL ? buf.data : calloc(1, 1);
    *out_len = buf.len;
    return *out != NULL ? MT_OK : MT_ERR_NOMEM;
}

typedef struct {
    int fd;
    mt_err_t err;
    gzFile gzip;
    size_t written;
    mt_store_save_t *save;
} file_output_t;

/* Storage is an on-disk choice. A save through any API, including a
 * complete settings replacement, must retain it. Never open a FIFO here. */
static mt_err_t config_format(char *path, mt_config_format_t *format, int *body)
{
    *format = MT_CONFIG_YAML;
    struct stat st;
    if (lstat(path, &st) < 0) { return errno == ENOENT ? MT_OK : mt_err_from_errno(errno); }
    if (!S_ISREG(st.st_mode)) { return MT_ERR_INVAL; }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) { return mt_err_from_errno(errno); }
    unsigned char magic[sizeof(MT_STORE_MAGIC) - 1];
    ssize_t n;
    do { n = read(fd, magic, sizeof(magic)); } while (n < 0 && errno == EINTR);
    mt_err_t err = n < 0 ? mt_err_from_errno(errno) : MT_OK;
    if (n > 0 && magic[0] == '@') {
        int target = -1;
        err = mt_store_open_sibling(fd, path, &target);
        close(fd);
        if (err != MT_OK) { return err; }
        if (lseek(target, (off_t)sizeof(magic), SEEK_SET) < 0) { close(target); return MT_ERR_IO; }
        *body = target;
        *format = MT_CONFIG_COMPACT;
        return MT_OK;
    } else if (n > 0 && magic[0] == (unsigned char)MT_STORE_MAGIC[0]) {
        if ((size_t)n != sizeof(magic) || memcmp(magic, MT_STORE_MAGIC, sizeof(magic)) != 0) {
            err = MT_ERR_PROTO;
        } else {
            *format = MT_CONFIG_COMPACT;
            *body = fd; /* positioned at the start of the gzip member */
            return MT_OK;
        }
    } else if (n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b) {
        *format = MT_CONFIG_GZIP;
    }
    close(fd);
    return err;
}

static int emit_file_write(void *output, unsigned char *data, size_t len)
{
    file_output_t *file = output;
    mt_store_advance(file->save, len);
    if (file->gzip) {
        if (len > MT_CONFIG_GZIP_LIMIT - file->written || len > INT_MAX) {
            file->err = MT_ERR_LIMIT;
            return 0;
        }
        if (gzwrite(file->gzip, data, (unsigned)len) != (int)len) {
            file->err = MT_ERR_IO;
            return 0;
        }
        file->written += len;
        return 1;
    }
    while (len) {
        ssize_t n = write(file->fd, data, len);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) {
            file->err = n == 0 ? MT_ERR_IO : mt_err_from_errno(errno);
            return 0;
        }
        data += (size_t)n;
        len -= (size_t)n;
    }
    return 1;
}

static int write_metadata(void *output, unsigned char *data, size_t length)
{
    mt_store_save_t *meta = output;
    mt_store_advance(meta, length);
    meta->err = mt_bytebuf_append(&meta->data, data, length);
    return meta->err == MT_OK;
}

static mt_err_t sync_data(int fd)
{
    int rc;
    do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
    return rc == 0 ? MT_OK : mt_err_from_errno(errno);
}

typedef struct {
    int fd;
    mt_queue_t *done;
    mt_err_t err;
} file_sync_t;

static void *sync_worker(void *ud)
{
    file_sync_t *job = ud;
    job->err = sync_data(job->fd);
    mt_queue_close(job->done);
    return NULL;
}

/* Flash writeback may take seconds. Only the caller can service DNS,
 * access the model, or commit the file. Join before closing the fd.
 * The empty queue provides a monotonic timed wait until close. */
static mt_err_t sync_contents(int fd, mt_store_save_t *save)
{
    if (!save->progress) { return sync_data(fd); }
    file_sync_t job = {.fd = fd, .done = mt_queue_create(1, MT_QUEUE_REJECT)};
    if (!job.done) { return sync_data(fd); }
    pthread_t worker;
    if (pthread_create(&worker, NULL, sync_worker, &job) != 0) {
        mt_queue_destroy(job.done);
        return sync_data(fd);
    }
    void *unused = NULL;
    while (mt_queue_pop(job.done, &unused, 5) == MT_ERR_TIMEOUT) {
        save->progress(save->ud);
    }
    pthread_join(worker, NULL);
    mt_queue_destroy(job.done);
    return job.err;
}

/* Replacing an existing file also restores private permissions and
 * breaks hard links. Only skip the replacement for a stable private file. */
static bool unchanged_store(const char *path, int fd, const mt_config_t *cfg,
                            mt_store_save_t *save)
{
    FILE *stream = fdopen(fd, "rb");
    if (!stream) { close(fd); return false; }
    struct stat before, after;
    bool same = fstat(fd, &before) == 0 && S_ISREG(before.st_mode) &&
                (before.st_mode & 07777) == 0600 && before.st_uid == geteuid() &&
                before.st_nlink == 1 && mt_store_matches(stream, cfg, save) &&
                lstat(path, &after) == 0 && before.st_dev == after.st_dev &&
                before.st_ino == after.st_ino && before.st_size == after.st_size &&
                before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
                before.st_ctim.tv_nsec == after.st_ctim.tv_nsec &&
                before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
                before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
                sync_contents(fd, save) == MT_OK;
    return fclose(stream) == 0 && same;
}

static mt_err_t write_atomic(const mt_config_t *cfg, const char *version, const char *path,
                             mt_config_format_t format, bool create_only, mt_store_save_t *save)
{
    mt_err_t err = MT_OK;
    /* atomic write: tmp in same dir + fsync + rename + dir fsync */
    char tmp_path[4096];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        return MT_ERR_INVAL;
    }

    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        return mt_err_from_errno(errno);
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        err = mt_err_from_errno(errno);
        close(fd); unlink(tmp_path); return err;
    }
    file_output_t file = {.fd = fd, .save = save};
    if (format == MT_CONFIG_COMPACT) {
        unsigned char magic[] = MT_STORE_MAGIC;
        if (!emit_file_write(&file, magic, sizeof(magic) - 1)) { err = file.err; }
    }
    if (format != MT_CONFIG_YAML && err == MT_OK) {
        /* gzclose owns the duplicate. Keep fd for fsync after the trailer. */
        int copy = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if (copy < 0) { err = mt_err_from_errno(errno); }
        else if (!(file.gzip = gzdopen(copy, "wb1"))) { close(copy); err = MT_ERR_NOMEM; }
    }
    if (err == MT_OK) {
        err = format == MT_CONFIG_COMPACT ? mt_store_write(file.gzip, cfg, save)
                                          : emit_yaml(cfg, version, emit_file_write, &file, false);
    }
    if (file.err != MT_OK) { err = file.err; }
    if (file.gzip && gzclose(file.gzip) != Z_OK && err == MT_OK) { err = MT_ERR_IO; }
    if (err == MT_OK) { err = sync_contents(fd, save); }
    if (close(fd) != 0 && err == MT_OK) { err = mt_err_from_errno(errno); }
    if (err != MT_OK) {
        unlink(tmp_path);
        return err;
    }

    if (create_only) {
        if (link(tmp_path, path) != 0) { err = mt_err_from_errno(errno); }
        unlink(tmp_path);
        if (err != MT_OK) { return err; }
    } else if (rename(tmp_path, path) != 0) {
        err = mt_err_from_errno(errno);
        unlink(tmp_path);
        return err;
    }

    return MT_OK;
}

static mt_err_t save_file(const mt_config_t *cfg, const char *version, const char *path,
                          mt_config_format_t format, bool create_only,
                          void (*progress)(void *), void *ud)
{
    if (!path) { return MT_ERR_INVAL; }
    mt_err_t err = mt_profiles_validate(cfg, NULL, 0);
    if (err != MT_OK) { return err; }
    char dir_buf[4096];
    size_t length = strlen(path);
    if (length >= sizeof(dir_buf)) { return MT_ERR_INVAL; }
    memcpy(dir_buf, path, length + 1);
    int body = -1;
    if (!create_only) {
        err = config_format(dir_buf, &format, &body);
        if (err != MT_OK) { return err; }
        path = dir_buf;
    } else {
        if (format != MT_CONFIG_YAML && format != MT_CONFIG_GZIP && format != MT_CONFIG_COMPACT) {
            return MT_ERR_INVAL;
        }
        /* Do not write a complete temporary file for an occupied name.
         * link() still enforces exclusive creation after a concurrent change. */
        struct stat st;
        if (lstat(path, &st) == 0) { return MT_ERR_EXIST; }
        if (errno != ENOENT) { return mt_err_from_errno(errno); }
    }
    mt_store_save_t meta = {.progress = progress, .ud = ud};
    bool same = false;
    if (format == MT_CONFIG_COMPACT) {
        mt_bytebuf_init_bounded(&meta.data, MT_STORE_META_LIMIT);
        err = emit_yaml(cfg, version, write_metadata, &meta, true);
        if (meta.err != MT_OK) { err = meta.err; }
        if (body >= 0) {
            if (err == MT_OK) { same = unchanged_store(path, body, cfg, &meta); }
            else { close(body); }
        }
    }
    if (err == MT_OK && !same) { err = write_atomic(cfg, version, path, format, create_only, &meta); }
    mt_bytebuf_free(&meta.data);
    if (err != MT_OK) { return err; }

    /* fsync the directory so the rename is durable */
    const char *dir = dirname(dir_buf);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return MT_OK;
}

mt_err_t mt_config_save_file(const mt_config_t *cfg, const char *version, const char *path)
{
    return save_file(cfg, version, path, MT_CONFIG_YAML, false, NULL, NULL);
}

mt_err_t mt_config_save_with_progress(const mt_config_t *cfg, const char *version,
                                     const char *path, void (*progress)(void *), void *ud)
{
    return save_file(cfg, version, path, MT_CONFIG_YAML, false, progress, ud);
}

mt_err_t mt_config_export_file(const mt_config_t *cfg, const char *version,
                               const char *path, mt_config_format_t format)
{
    return save_file(cfg, version, path, format, true, NULL, NULL);
}
