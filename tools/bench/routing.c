/* Host-only routing measurements. See run_routing.py for the build and cases.
 * Both trees use this harness, their own implementation and their own headers.
 * Netfilter is simulated. The event loop uses real epoll and timerfds. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/epoll.h>
#include <unistd.h>

#include "magitrickle/loop.h"
#include "bench_allocations.h"
#include "fake_ipset_nl.h"
#ifdef LEGACY_RULES_JSON
#include "api/subscriptions_api.c"
#define mt_subscription_json subscription_to_json
#else
#include "magitrickle/rules_json.h"
#include "api/groups.c"
#endif
#include "magitrickle/dnspipeline.h"
#include "api/app.c" /* deliver completed worker downloads without network I/O */
#include "netfilter/ruleset.c" /* construct an enabled ruleset without kernel I/O */

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed at line %d: %s\n", \
                                          __LINE__, #x); exit(1); } } while (0)

static uint64_t measured_allocations, measured_bytes, start, elapsed;

static uint64_t cpu_ns(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

static void begin(void)
{
    allocation_calls = requested_bytes = 0;
    start = cpu_ns();
}

static void end(void)
{
    elapsed = cpu_ns() - start;
    measured_allocations = allocation_calls;
    measured_bytes = requested_bytes;
}

static long peak_kib(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    CHECK(f);
    char line[256];
    long value = 0;
    while (fgets(line, sizeof(line), f) && sscanf(line, "VmHWM: %ld", &value) != 1) {}
    fclose(f);
    CHECK(value > 0);
    return value;
}

/* Rotate the oldest of N fd/deadline pairs, as when a response arrives
 * and a new query takes its place. Exclude pipe creation and callbacks. */
static void watches(size_t iterations, size_t active)
{
    int pipes[100][2], ids[100];
    mt_loop_t *loop = NULL;
    CHECK(active && active <= 100 && mt_loop_create(&loop) == MT_OK);
    for (size_t i = 0; i < active; i++) {
        CHECK(pipe(pipes[i]) == 0);
        CHECK(mt_loop_add_fd(loop, pipes[i][0], EPOLLIN, NULL, NULL) == MT_OK);
        CHECK(mt_loop_add_reusable_timer(loop, 60000, 0, NULL, NULL, &ids[i]) == MT_OK);
    }
    begin();
    for (size_t i = 0; i < iterations; i++) {
        size_t at = i % active;
        CHECK(mt_loop_del_timer(loop, ids[at]) == MT_OK);
        CHECK(mt_loop_del_fd(loop, pipes[at][0]) == MT_OK);
        CHECK(mt_loop_add_fd(loop, pipes[at][0], EPOLLIN, NULL, NULL) == MT_OK);
        CHECK(mt_loop_add_reusable_timer(loop, 60000, 0, NULL, NULL, &ids[at]) == MT_OK);
    }
    end();
    mt_loop_destroy(loop);
    for (size_t i = 0; i < active; i++) {
        close(pipes[i][0]);
        close(pipes[i][1]);
    }
}

/* Decode both directions of a one-question exchange. Include releases,
 * exclude the transport, cache and rule matching. */
static void wire_pair(size_t iterations)
{
    static const uint8_t query[] = {0x12,0x34,1,0, 0,1, 0,0, 0,0, 0,0,
        6,'t','a','r','g','e','t',4,'t','e','s','t',0, 0,1, 0,1};
    static const uint8_t record[] = {0xc0,12, 0,1, 0,1, 0,0,0,60, 0,4, 192,0,2,1};
    uint8_t reply[sizeof(query) + sizeof(record)];
    memcpy(reply, query, sizeof(query));
    memcpy(reply + sizeof(query), record, sizeof(record));
    reply[2] = 0x81; reply[3] = 0x80; reply[7] = 1;
    begin();
    for (size_t i = 0; i < iterations; i++) {
        mt_dns_msg_t *msg;
        CHECK(mt_dns_msg_parse(query, sizeof(query), &msg) == MT_OK);
        CHECK(msg->n_questions == 1 && msg->questions[0].qtype == MT_DNS_TYPE_A);
        mt_dns_msg_free(msg);
        CHECK(mt_dns_msg_parse(reply, sizeof(reply), &msg) == MT_OK);
        CHECK(msg->n_answers == 1 && msg->answers[0].rdata_len == 4 && msg->answers[0].rdata[3] == 1);
        mt_dns_msg_free(msg);
    }
    end();
}

static void present_name(size_t iterations, bool binary)
{
    static const uint8_t host[] = "\007d000000\005bench\007example\003com";
    uint8_t escaped[MT_DNS_MAX_NAME];
    memset(escaped, 255, sizeof(escaped));
    escaped[0] = escaped[64] = escaped[128] = 63;
    escaped[192] = 61;
    escaped[254] = 0;
    const uint8_t *name = binary ? escaped : host;
    size_t n = binary ? sizeof(escaped) : sizeof(host);
    char out[MT_DNS_MAX_NAME * 4 + 2];
    begin();
    for (size_t i = 0; i < iterations; i++) {
        CHECK(mt_dns_name_to_string(name, n, out, sizeof(out)) == MT_OK);
    }
    end();
    if (binary) {
        size_t len = strlen(out);
        CHECK(len == 250 * 4 + 4 && !strcmp(out + len - 5, "\\255."));
    } else {
        CHECK(!strcmp(out, "d000000.bench.example.com."));
    }
}

typedef struct actions {
    const char *expected;
    size_t calls, attempts;
    uint64_t sum;
} actions_t;

static void collect(const mt_match_action_t *a, void *ud)
{
    actions_t *s = ud;
    CHECK(a->addr_len == 4 && a->ttl_seconds == 60 && !strcmp(a->matched_name, s->expected));
    s->calls++;
    s->attempts += a->attempts;
    s->sum += a->addr[3];
}

/* The 1,024th pattern matches. Keep compilation outside the timed loop. */
static mt_matcher_t *address_patterns(bool regex)
{
    mt_matcher_t *m = mt_matcher_new();
    CHECK(m);
    const char *type = regex ? MT_RULE_REGEX : MT_RULE_WILDCARD;
    for (int i = 0; i < 1023; i++) {
        char rule[80];
        snprintf(rule, sizeof(rule), regex ? "^target([0-9]+)[.]rule%d[.]test$"
                                          : "@mtc:target*.rule%d.test", i);
        CHECK(mt_matcher_add(m, type, rule) == MT_OK);
    }
    CHECK(mt_matcher_add(m, type, regex ? "^target[.]test$" : "@mtc:tar*.test") == MT_OK);
    return m;
}

/* Rotate through 16,384 two-hop CNAME chains. Include the fixed-width
 * label changes in both versions. Only the initial owner matches. */
static void rotating_chains(mt_dns_pipeline_t *p, mt_dns_msg_t *msg,
                            actions_t *actions, size_t iterations)
{
    mt_dns_rr_t *rr = msg->answers;
    for (size_t k = 0; k < msg->n_answers; k++) {
        memmove(rr[k].name + 6, rr[k].name, rr[k].name_len);
        rr[k].name_len += 6;
        rr[k].name[0] = 5;
    }
    for (size_t k = 0; k < 2; k++) {
        rr[k].rdata = rr[k + 1].name;
        rr[k].rdata_len = rr[k + 1].name_len;
    }
    char owner[] = "d0000.alias.test";
    const char hex[] = "0123456789abcdef";
    for (unsigned pass = 0; pass < 2; pass++) {
        *actions = (actions_t){.expected = owner};
        size_t n = pass ? iterations : 16384;
        if (pass) { begin(); }
        for (size_t i = 0; i < n; i++) {
            size_t id = pass ? i * 4051 % 16384 : i;
            for (unsigned j = 0; j < 4; j++) { owner[4 - j] = hex[(id >> (4 * j)) & 15]; }
            for (size_t k = 0; k < msg->n_answers; k++) { memcpy(rr[k].name + 1, owner, 5); }
            mt_dns_pipeline_handle_message(p, msg, 1000);
        }
        if (pass) { end(); }
        CHECK(actions->calls == 4 * n);
    }
    actions->expected = NULL;
}

/* One group. A warm two-hop CNAME and four A records must coalesce to
 * four writes representing twelve attempts. Fan-in matches the last alias. */
static void pipeline(const char *mode, size_t iterations)
{
    bool rotate = !strcmp(mode, "rotate"), chain = rotate || !strcmp(mode, "chain");
    bool fan = !strcmp(mode, "fanin"), miss = !strcmp(mode, "miss");
    bool glob = !strcmp(mode, "multiglob"), regex = !strcmp(mode, "multiregex");
    bool multiple = chain || glob || regex || !strcmp(mode, "multi");
    bool many = !strcmp(mode, "groups");
    CHECK(multiple || fan || miss || many || !strcmp(mode, "a"));
    char *pattern = chain ? "alias.test" : fan ? "alias-511.test" : miss ? "absent.test" : "target.test";
    mt_rule_t rule = {.enable = true, .type = rotate ? MT_RULE_NAMESPACE : MT_RULE_DOMAIN, .rule = pattern};
    mt_rule_t *rules[] = {&rule};
    mt_group_t group = {.enable = true, .rules = rules, .n_rules = 1};
    mt_group_t *groups[16] = {&group};
    mt_rule_t no = {.enable = true, .type = MT_RULE_DOMAIN, .rule = "absent.test"};
    mt_rule_t *other[] = {&no};
    mt_group_t rest[15] = {0};
    if (many) {
        for (size_t i = 0; i < 15; i++) {
            rest[i] = (mt_group_t){.enable = true, .rules = other, .n_rules = 1};
            rest[i].id.b[0] = (uint8_t)(i + 1);
            groups[i + 1] = &rest[i];
        }
    }
    mt_config_t cfg = {.groups = groups, .n_groups = many ? 16 : 1};
    mt_cache_t *cache = mt_cache_create(0);
    actions_t actions = {.expected = pattern};
    mt_dns_pipeline_t *p = mt_dns_pipeline_create(cache, 0, collect, &actions);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    CHECK(cache && p && snap && snap->n_groups == cfg.n_groups);
    if (glob || regex) {
        mt_matcher_free(snap->groups[0]->matcher);
        snap->groups[0]->matcher = address_patterns(regex);
    }
    mt_dns_pipeline_set_snapshot(p, snap);
    if (fan) {
        for (int i = 0; i < 512; i++) {
            char name[64];
            snprintf(name, sizeof(name), "alias-%d.test", i);
            mt_cache_add_alias(cache, name, "target.test", 60, 1000);
        }
    }
    uint8_t middle[] = "\006middle\004test", target[] = "\006target\004test";
    uint8_t ips[4][4];
    mt_dns_rr_t rr[6] = {
        {.name = "\005alias\004test", .name_len = sizeof("\005alias\004test"),
         .rtype = MT_DNS_TYPE_CNAME, .ttl = 60, .rdata = middle, .rdata_len = sizeof(middle)},
        {.name = "\006middle\004test", .name_len = sizeof(middle),
         .rtype = MT_DNS_TYPE_CNAME, .ttl = 60, .rdata = target, .rdata_len = sizeof(target)},
    };
    for (int i = 0; i < 4; i++) {
        memcpy(ips[i], (uint8_t[]){192, 0, 2, (uint8_t)(i + 1)}, 4);
        rr[i + 2] = (mt_dns_rr_t){.name = "\006target\004test", .name_len = sizeof(target),
            .rtype = MT_DNS_TYPE_A, .ttl = 60, .rdata = ips[i], .rdata_len = 4};
    }
    mt_dns_msg_t msg = {.answers = chain ? rr : rr + 2, .n_answers = chain ? 6 : multiple ? 4 : 1};
    if (rotate) {
        rotating_chains(p, &msg, &actions, iterations);
        CHECK(mt_cache_domain_count(cache) == 3 * 16384);
    } else {
        mt_dns_pipeline_handle_message(p, &msg, 1000);
        actions = (actions_t){.expected = pattern};
        begin();
        for (size_t i = 0; i < iterations; i++) { mt_dns_pipeline_handle_message(p, &msg, 1000); }
        end();
    }
    CHECK(!mt_cache_dropped(cache));
    CHECK(actions.calls == iterations * (miss ? 0 : multiple ? 4 : 1));
    CHECK(actions.attempts == actions.calls * (chain ? 3 : 1));
    CHECK(actions.sum == iterations * (miss ? 0 : multiple ? 10 : 1));
    mt_dns_pipeline_destroy(p);
    mt_cache_destroy(cache);
}

static void fill_cache(mt_cache_t *cache, size_t n, bool aliases)
{
    for (size_t i = 0; i < n; i++) {
        char name[80];
        snprintf(name, sizeof(name), "host%zu.rule%zu.test", i, i % 10000);
        uint8_t addr[] = {10, (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i};
        mt_cache_add_address(cache, name, addr, 4, 60, 1000);
        if (aliases) {
            char source[80];
            snprintf(source, sizeof(source), "alias%zu.test", i);
            mt_cache_add_alias(cache, source, name, 60, 1000);
        }
    }
    CHECK(mt_cache_domain_count(cache) == n * (aliases ? 2 : 1) && !mt_cache_dropped(cache));
}

static void cache_cycle(size_t iterations, bool aliases)
{
    mt_cache_t *cache = mt_cache_create(0);
    CHECK(cache);
    begin();
    for (size_t i = 0; i < iterations; i++) {
        fill_cache(cache, aliases ? 30000 : 60000, aliases);
        mt_cache_cleanup(cache, 1060);
        CHECK(!mt_cache_domain_count(cache));
    }
    end();
    mt_cache_destroy(cache);
}

#ifndef LEGACY_RULES_JSON
/* Stage a full group body or one compact edit of its last rule. The JSON
 * tree is already parsed. No HTTP, persistence or kernel work here. */
static void group_body(size_t iterations, bool compact)
{
    mt_config_t cfg = {0};
    mt_app_t app = {.cfg = &cfg};
    mt_group_t *g = mt_group_new();
    CHECK(g && mt_strset(&g->iface, "blackhole") == MT_OK);
    g->id.b[0] = 1;
    for (uint32_t i = 1; i <= 100000; i++) {
        char text[64];
        snprintf(text, sizeof(text), "item%u.example.org", i);
        mt_rule_t *r = mt_rule_new();
        CHECK(r && mt_strset(&r->rule, text) == MT_OK && mt_strset(&r->name, "") == MT_OK);
        CHECK(mt_strset(&r->type, MT_RULE_DOMAIN) == MT_OK && mt_group_add_rule(g, r) == MT_OK);
        memcpy(r->id.b, &i, sizeof(i));
        r->enable = true;
    }
    size_t last = g->n_rules - 1;
    cJSON *body = mt_group_json(g, !compact);
    CHECK(body);
    if (compact) {
        cJSON *changes = cJSON_AddArrayToObject(body, "ruleChanges");
        cJSON *change = mt_rule_json(g->rules[last]);
        CHECK(changes && change && cJSON_AddItemToArray(changes, change));
        CHECK(cJSON_AddItemToObject(change, "previous", mt_rule_json(g->rules[last])));
        CHECK(cJSON_ReplaceItemInObject(change, "enable", cJSON_CreateFalse()));
    } else {
        /* Large response arrays can be pre-encoded. Feed the handler a
         * parsed request tree on both revisions, outside the timer. */
        char *wire = mt_json_dump(body);
        CHECK(wire);
        cJSON_Delete(body);
        body = cJSON_Parse(wire);
        free(wire);
        CHECK(body);
    }
    begin();
    for (size_t i = 0; i < iterations; i++) {
        const char *message = NULL;
        mt_group_t *next = NULL;
        CHECK(group_from_req(&app, body, g, &next, &message) == MT_OK);
        CHECK(next && next->n_rules == g->n_rules && validate_group_rule_ids(next) == MT_OK);
        CHECK(next->rules[last]->enable == !compact && g->rules[last]->enable);
        CHECK(mt_id_equal(next->rules[last]->id, g->rules[last]->id));
        mt_group_free(next);
    }
    end();
    cJSON_Delete(body);
    mt_group_free(g);
}
#endif

#ifdef HAVE_JOURNAL_MATCH
/* Priorities permuted independently of config order. Alternate a name that
 * matches every group with a name that matches none. */
static void journal(size_t iterations)
{
    mt_rule_t rule = {.id = {{42}}, .enable = true, .type = MT_RULE_DOMAIN,
                      .rule = "shared.api.edge.example.org"};
    mt_rule_t *rules[] = {&rule};
    mt_group_t storage[16], *groups[16];
    for (size_t i = 0; i < 16; i++) {
        storage[i] = (mt_group_t){.enable = true, .rules = rules, .n_rules = 1,
                                   .priority = (uint16_t)(1 + (i * 5 + 3) % 16)};
        storage[i].id.b[0] = (uint8_t)(i + 1);
        groups[i] = &storage[i];
    }
    mt_config_t cfg = {.groups = groups, .n_groups = 16};
    mt_dns_pipeline_t *p = mt_dns_pipeline_create(NULL, 0, NULL, NULL);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    CHECK(p && snap && snap->n_groups == 16);
    mt_dns_pipeline_set_snapshot(p, snap);
    begin();
    for (size_t i = 0; i < iterations; i++) {
        mt_id_t group, id;
        const char *name = i % 2 ? "absent.api.edge.example.org" : rule.rule;
        bool found = mt_dns_pipeline_match_name(p, name, &group, &id);
        CHECK(found == (i % 2 == 0));
        if (found) { CHECK(group.b[0] == 13 && id.b[0] == 42); }
    }
    end();
    mt_dns_pipeline_destroy(p);
}
#endif

static void subscription(size_t iterations, const char *mode)
{
    bool json = !strcmp(mode, "json"), domains = !strcmp(mode, "domains");
    mt_subscription_t *sub = mt_subscription_new();
    CHECK(sub && mt_strset(&sub->iface, "tun0") == MT_OK);
    sub->enable = true;
    mt_config_t cfg = {.subscriptions = &sub, .n_subscriptions = 1};
    for (size_t i = 0; i < 50000; i++) {
        char pattern[80];
        snprintf(pattern, sizeof(pattern), "%s,rule%zu.test", domains ? "DOMAIN" : "DOMAIN-SUFFIX", i);
        mt_sub_rule_t *r = mt_sub_rule_new();
        CHECK(r && mt_strset(&r->type, domains ? MT_RULE_DOMAIN : MT_RULE_NAMESPACE) == MT_OK);
        CHECK(mt_strset(&r->rule, pattern) == MT_OK);
        r->enable = true;
        CHECK(mt_subscription_add_rule(sub, r) == MT_OK);
    }
    begin();
    for (size_t i = 0; i < iterations; i++) {
        if (json) {
            cJSON *obj = mt_subscription_json(sub);
            CHECK(obj);
            char *text = mt_json_dump(obj);
            CHECK(text && strstr(text, "DOMAIN-SUFFIX,rule49999.test"));
            free(text);
            cJSON_Delete(obj);
            continue;
        }
        mt_ruleset_snapshot_t *s = mt_ruleset_snapshot_build(&cfg);
        CHECK(s && s->n_groups == 1);
        CHECK(mt_matcher_match(s->groups[0]->matcher, domains ? "rule49999.test" : "x.rule49999.test"));
        CHECK(!mt_matcher_match(s->groups[0]->matcher, "x.rule50000.test"));
        mt_ruleset_snapshot_free(s);
    }
    end();
    mt_subscription_free(sub);
}

/* Time the loop-owned part of a refresh after the worker parsed 100k rows.
 * Both paths restore IDs and apply one explicit exception per 100 rules. */
static mt_subscription_t *subscription_fixture(size_t n, mt_sub_rule_t **fresh, bool reverse)
{
    mt_subscription_t *sub = mt_subscription_new();
    CHECK(sub);
    for (size_t i = 0; i < n; i++) {
        char text[64];
        snprintf(text, sizeof(text), "host%zu.example.org", i);
        mt_sub_rule_t *old = mt_sub_rule_new();
        CHECK(old && mt_subscription_add_rule(sub, old) == MT_OK);
        CHECK(mt_strset(&old->rule, text) == MT_OK && mt_strset(&old->type, MT_RULE_NAMESPACE) == MT_OK);
        uint32_t id = (uint32_t)i + 1;
        memcpy(old->id.b, &id, sizeof(id));
        old->enable = i % 100 != 0;
        if (!old->enable) { CHECK(mt_subscription_override_set(sub, text, NULL, 0) == MT_OK); }
        if (fresh) {
            mt_sub_rule_t *row = mt_sub_rule_new();
            CHECK(row && mt_strset(&row->rule, text) == MT_OK && mt_strset(&row->type, MT_RULE_NAMESPACE) == MT_OK);
            fresh[reverse ? n - 1 - i : i] = row;
            id += (uint32_t)n;
            memcpy(row->id.b, &id, sizeof(id));
            row->enable = true;
        }
    }
    return sub;
}

#ifndef LEGACY_RULES_JSON
mt_err_t bench_subscription_request(mt_app_t *, const cJSON *, const mt_subscription_t *, mt_subscription_t **);

static void subscription_edit(size_t iterations)
{
    mt_config_t cfg = {0};
    mt_app_t app = {.cfg = &cfg};
    mt_subscription_t *sub = subscription_fixture(100000, NULL, false);
    const size_t last = sub->n_rules - 1;
    char id[MT_ID_STR_LEN], text[512];
    mt_id_format(sub->rules[last]->id, id);
    snprintf(text, sizeof(text), "{\"interface\":\"blackhole\",\"url\":\"https://example.org/list\","
        "\"ruleChanges\":[{\"id\":\"%s\",\"rule\":\"%s\",\"type\":\"namespace\",\"enable\":false,"
        "\"previousType\":\"namespace\",\"previousEnable\":true}]}", id, sub->rules[last]->rule);
    cJSON *body = cJSON_Parse(text);
    CHECK(body);
    begin();
    for (size_t i = 0; i < iterations; i++) {
        mt_subscription_t *next = NULL;
        CHECK(bench_subscription_request(&app, body, sub, &next) == MT_OK);
        CHECK(next && next->n_rules == sub->n_rules && next->n_overrides == 1001);
        CHECK(!next->rules[last]->enable && sub->rules[last]->enable && sub->n_overrides == 1000);
        CHECK(mt_id_equal(next->rules[last]->id, sub->rules[last]->id));
        mt_subscription_free(next);
    }
    end();
    cJSON_Delete(body);
    mt_subscription_free(sub);
}
#endif

/* Measure the worker's parse separately from reconciliation and network I/O. */
static void parse_subscription(size_t iterations)
{
    const size_t n = 100000, cap = n * 32;
    char *text = malloc(cap);
    CHECK(text);
    size_t off = 0;
    for (size_t i = 0; i < n; i++) {
        int len = snprintf(text + off, cap - off, "host%zu.example.org\r\n", i);
        CHECK(len > 0 && (size_t)len < cap - off);
        off += (size_t)len;
    }
    begin();
    for (size_t i = 0; i < iterations; i++) {
        mt_sub_rule_t **rules;
        size_t count;
        CHECK(mt_sub_parse_rules(text, &rules, &count) == MT_OK && count == n);
        CHECK(!strcmp(rules[0]->rule, "host0.example.org"));
        CHECK(!strcmp(rules[n - 1]->rule, "host99999.example.org"));
        CHECK(!strcmp(rules[n - 1]->type, MT_RULE_NAMESPACE));
        mt_sub_rules_free(rules, count);
    }
    end();
    free(text);
}

static void refresh(size_t iterations, bool reverse)
{
    const size_t n = 100000;
    mt_sub_rule_t **fresh = calloc(n, sizeof(*fresh));
    CHECK(fresh);
    mt_subscription_t *sub = subscription_fixture(n, fresh, reverse);
    begin();
    for (size_t k = 0; k < iterations; k++) {
        bool changed;
#ifdef LEGACY_SUB_REFRESH
        CHECK(mt_subscription_migrate_overrides(sub) == MT_OK);
        CHECK(mt_sub_reconcile_rule_ids(fresh, n, sub->rules, n) == MT_OK);
        CHECK(mt_subscription_apply_overrides(sub, fresh, n) == MT_OK);
        changed = !mt_sub_same_rules(sub->rules, n, fresh, n);
#else
        CHECK(mt_sub_prepare_refresh(sub, fresh, n, &changed) == MT_OK);
#endif
        CHECK(!changed);
    }
    end();
    for (size_t i = 0; i < n; i++) {
        const mt_sub_rule_t *r = fresh[reverse ? n - 1 - i : i];
        CHECK(mt_id_equal(r->id, sub->rules[i]->id) && r->enable == sub->rules[i]->enable);
    }
    mt_sub_rules_free(fresh, n);
    mt_subscription_free(sub);
}

/* A refresh keeps the previous route group alive for rollback. */
static void route_refresh(size_t iterations, const char *mode)
{
    mt_subscription_t *sub = subscription_fixture(100000, NULL, false);
    if (strcmp(mode, "routes")) {
        for (size_t i = 1; i < sub->n_rules; i += 2) {
            char text[64];
            bool keyword = i % 10 == 1;
            snprintf(text, sizeof(text), "%s,host%zu.example.org",
                     keyword ? "DOMAIN-KEYWORD" : "DOMAIN-SUFFIX", i);
            CHECK(mt_strset(&sub->rules[i]->rule, text) == MT_OK);
            if (keyword) { CHECK(mt_strset(&sub->rules[i]->type, MT_RULE_WILDCARD) == MT_OK); }
        }
    }
    mt_group_t *live = mt_sub_runtime_group(sub);
    CHECK(live);
    bool empty = !strcmp(mode, "routesempty");
    mt_cache_t *cache = mt_cache_create(0);
    CHECK(cache);
    begin();
    for (size_t k = 0; k < iterations; k++) {
        if (empty) {
            mt_ruleset_t rs = {.group = live};
            new4_list_t v4 = {0};
            new6_list_t v6 = {0};
            mt_err_t err;
            sync_build_new_lists(&rs, cache, 1000, &v4, &v6, &err);
            CHECK(err == MT_OK && !v4.n && !v6.n);
            continue;
        }
        mt_group_t *next = mt_sub_runtime_group(sub);
        CHECK(next && same_group(live, next));
        mt_group_free(next);
    }
    end();
    mt_cache_destroy(cache);
    mt_group_free(live);
    mt_subscription_free(sub);
}

static void hosts_done(void *ud, mt_id_t id, mt_err_t err, bool changed)
{
    (void)id;
    CHECK(err == MT_OK && changed);
    (*(size_t *)ud)++;
}

/* Build just the snapshot, or parse a file and deliver the worker result
 * to the real callback. Alternate IPv4 and IPv6, one host per row. */
static void hosts(size_t iterations, const char *mode)
{
    bool build = !strcmp(mode, "hostsbuild"), edit = !strcmp(mode, "hostsedit");
    const size_t n = 100000, cap = n * 48;
    char *text = malloc(cap);
    mt_hosts_subscription_t *sub = calloc(1, sizeof(*sub));
    CHECK(text && sub);
    sub->enable = true;
    sub->priority = 100;
    CHECK(mt_strset(&sub->name, "Hosts") == MT_OK);
    CHECK(mt_strset(&sub->url, "https://example.test/hosts") == MT_OK);
    mt_config_t cfg = {.hosts = {.subscriptions = &sub, .n_subscriptions = 1}};
    mt_app_t app = {.cfg = &cfg};
    size_t completed = 0;
    size_t off = 0;
    for (size_t i = 0; i < n; i++) {
        int len = snprintf(text + off, cap - off, "%s host%zu.example.org\n",
                           i % 2 ? "192.0.2.1" : "2001:db8::1", i);
        CHECK(len > 0 && (size_t)len < cap - off);
        off += (size_t)len;
    }
    CHECK(mt_hosts_parse(text, &sub->rules, &sub->n_rules, NULL) == MT_OK && sub->n_rules == n);
    mt_id_t last = sub->rules[n - 1]->id;
    if (!build) { CHECK(mt_hosts_snapshot_build(&cfg.hosts, &app.hosts_snapshot) == MT_OK); }
    begin();
    for (size_t i = 0; i < iterations; i++) {
        if (build) {
            mt_hosts_snapshot_t *snapshot = NULL;
            CHECK(mt_hosts_snapshot_build(&cfg.hosts, &snapshot) == MT_OK && snapshot);
            mt_hosts_snapshot_free(snapshot);
        } else {
            mt_hosts_record_t **rules;
            size_t count;
            CHECK(mt_hosts_parse(text, &rules, &count, NULL) == MT_OK && count == n);
            if (edit && i % 2 == 0) { rules[0]->address[0] = '3'; }
            hosts_sync_job_t *job = calloc(1, sizeof(*job));
            CHECK(job);
            *job = (hosts_sync_job_t){.app = &app, .id = sub->id, .revision = sub->revision,
                                      .now = 1 + (int64_t)i, .done = hosts_done, .ud = &completed};
            hosts_sync_finished(job, MT_OK, rules, count);
            CHECK(completed == i + 1 && sub->last_update == completed && sub->n_rules == n);
            CHECK(mt_id_equal(last, sub->rules[n - 1]->id));
            CHECK(sub->rules[0]->address[0] == (edit && i % 2 == 0 ? '3' : '2'));
        }
    }
    end();
    mt_hosts_snapshot_free(app.hosts_snapshot);
    mt_hosts_subscription_free(sub);
    free(text);
}

static void scan(size_t iterations, const char *mode)
{
    bool regex = !strcmp(mode, "regex");
    bool manual = !strcmp(mode, "manual");
    const char *format = regex ? "^host([0-9]+)[.]rule%d[.]test$" :
                         manual ? "host*.rule%d.test" :
                         !strcmp(mode, "keyword") ? "@mtc:*rule%d.*" : "@mtc:host*.rule%d.test";
    mt_matcher_t *m = mt_matcher_new();
    CHECK(m);
    for (int i = 0; i < 1024; i++) {
        char pattern[80];
        snprintf(pattern, sizeof(pattern), format, i);
        CHECK(mt_matcher_add(m, regex ? MT_RULE_REGEX : MT_RULE_WILDCARD, pattern) == MT_OK);
    }
    CHECK(mt_matcher_match(m, "HOST42.RULE1023.test") == !manual);
    begin();
    for (size_t i = 0; i < iterations; i++) {
        CHECK(mt_matcher_match(m, i % 2 ? "host42.rule1023.test" : "host42.rule9999.test") == (i % 2));
    }
    end();
    mt_matcher_free(m);
}

/* Supply a matching live LIST to exercise normalization, comparisons and
 * allocation lifetimes in mt_ipset_replace. Any unexpected staging fails. */
static size_t expected, lists;
static bool permanent;
static mt_err_t live_list(mt_ipset_nl_t *nl, const char *name, mt_ipset_entry4_t **out, size_t *n)
{
    (void)nl; (void)name;
    *out = calloc(expected, sizeof(**out));
    CHECK(*out);
    *n = expected;
    for (size_t i = 0; i < *n; i++) {
        (*out)[i] = (mt_ipset_entry4_t){
            .subnet = {.addr = {10, (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i}, .cidr = 32},
            .has_timeout = true, .timeout = permanent ? 0 : 120};
    }
    lists++;
    return MT_OK;
}

static mt_err_t unexpected_change(mt_ipset_nl_t *nl, const char *name, mt_ipset_params_t *params)
{
    (void)nl; (void)name; (void)params;
    return MT_ERR_STATE;
}

static void reconcile(size_t iterations, const char *mode)
{
    bool fixed = !strcmp(mode, "static");
    bool exact = !strcmp(mode, "exact");
    const char *type = fixed ? MT_RULE_SUBNET : exact ? MT_RULE_DOMAIN : MT_RULE_NAMESPACE;
    mt_cache_t *cache = mt_cache_create(0);
    mt_group_t *g = mt_group_new();
    mt_fake_ipset_nl_t *fake = mt_fake_ipset_nl_new();
    CHECK(cache && g && fake);
    mt_ipset_nl_t *nl = mt_fake_ipset_nl_as_transport(fake);
    mt_ipset_nl_ops_t ops = *nl->ops;
    ops.list4 = live_list;
    ops.describe = unexpected_change;
    nl->ops = &ops;
    mt_ipset_t *ipset = mt_ipset_new(nl, "mt_bench");
    CHECK(ipset && mt_ipset_enable(ipset) == MT_OK);
    g->enable = true;
    for (int i = 0; i < 10000; i++) {
        char pattern[80];
        if (fixed) { snprintf(pattern, sizeof(pattern), "10.0.%d.%d/32", i >> 8, i & 255); }
        else if (exact) { snprintf(pattern, sizeof(pattern), "host%d.rule%d.test", i, i); }
        else { snprintf(pattern, sizeof(pattern), "rule%d.test", i); }
        mt_rule_t *r = mt_rule_new();
        CHECK(r && mt_strset(&r->type, type) == MT_OK);
        CHECK(mt_strset(&r->rule, pattern) == MT_OK);
        r->enable = true;
        CHECK(mt_group_add_rule(g, r) == MT_OK);
    }
    fill_cache(cache, 50000, false);
    mt_ruleset_t rs = {.enabled = true, .group = g, .ipset = ipset};
    permanent = fixed;
    expected = fixed || exact ? 10000 : 50000;
    begin();
    for (size_t i = 0; i < iterations; i++) { CHECK(mt_ruleset_sync(&rs, cache, 1000) == MT_OK); }
    end();
    CHECK(lists == iterations);
    mt_ipset_free(ipset);
    mt_group_free(g);
    mt_cache_destroy(cache);
}

int main(int argc, char **argv)
{
    CHECK(argc == 3);
    mt_log_set_level(MT_LOG_DISABLED);
    const char *mode = argv[1];
    size_t iterations = strtoul(argv[2], NULL, 10);
    CHECK(iterations > 0 && iterations <= 10000000);
    if (!strncmp(mode, "watch", 5)) {
        watches(iterations, strtoul(mode + 5, NULL, 10));
    } else if (!strcmp(mode, "routes") || !strcmp(mode, "routesmixed") || !strcmp(mode, "routesempty")) {
        route_refresh(iterations, mode);
    } else if (!strcmp(mode, "wire")) {
        wire_pair(iterations);
    } else if (!strcmp(mode, "name") || !strcmp(mode, "escaped")) {
        present_name(iterations, !strcmp(mode, "escaped"));
    } else if (!strcmp(mode, "cache") || !strcmp(mode, "aliases")) {
        cache_cycle(iterations, !strcmp(mode, "aliases"));
    } else if (!strcmp(mode, "subparse")) {
        parse_subscription(iterations);
    } else if (!strcmp(mode, "refresh") || !strcmp(mode, "reordered")) {
        refresh(iterations, !strcmp(mode, "reordered"));
    } else if (!strcmp(mode, "hosts") || !strcmp(mode, "hostsedit") || !strcmp(mode, "hostsbuild")) {
        hosts(iterations, mode);
#ifndef LEGACY_RULES_JSON
    } else if (!strcmp(mode, "subedit")) {
        subscription_edit(iterations);
    } else if (!strcmp(mode, "groupedit") || !strcmp(mode, "groupfull")) {
        group_body(iterations, !strcmp(mode, "groupedit"));
#endif
#ifdef HAVE_JOURNAL_MATCH
    } else if (!strcmp(mode, "journal")) {
        journal(iterations);
#endif
    } else if (!strcmp(mode, "snapshot") || !strcmp(mode, "domains") || !strcmp(mode, "json")) {
        subscription(iterations, mode);
    } else if (!strcmp(mode, "regex") || !strcmp(mode, "wildcard") ||
               !strcmp(mode, "keyword") || !strcmp(mode, "manual")) {
        scan(iterations, mode);
    } else if (!strcmp(mode, "sync") || !strcmp(mode, "static") || !strcmp(mode, "exact")) {
        reconcile(iterations, mode);
    } else {
        pipeline(mode, iterations);
    }
    printf("{\"cpu_ns\":%" PRIu64 ",\"allocations\":%" PRIu64
           ",\"requested_bytes\":%" PRIu64 ",\"peak_kib\":%ld}\n",
           elapsed, measured_allocations, measured_bytes, peak_kib());
    return 0;
}
