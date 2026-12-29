/* Run each operation in a fresh Linux process so loading a large YAML tree
 * does not set the high-water mark for the subsequent save. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <zlib.h>

#include "magitrickle/hosts_json.h"
#include "magitrickle/yamlio.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
enum { ROWS = 100000 };
enum dataset { GROUP, SUBSCRIPTION, HOST_GROUP, HOSTS };

static uint64_t cpu_ns(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

static void populate(mt_config_t *cfg, enum dataset kind)
{
    static const char *const fixtures[] = {
        [GROUP] = "configVersion: 0.8\ngroups: [{id: aaaaaaaa, name: Group, interface: blackhole, enable: true}]\n",
        [SUBSCRIPTION] = "configVersion: 0.8\nsubscriptions: [{id: aaaaaaaa, name: Routes, interface: blackhole, "
                         "url: 'https://example.test/routes', interval: 86400, rules: [], overrides: []}]\n",
        [HOST_GROUP] = "configVersion: 0.8\nhosts: {groups: [{id: aaaaaaaa, name: Manual, rules: []}]}\n",
        [HOSTS] = "configVersion: 0.8\nhosts: {groups: [], subscriptions: [{id: aaaaaaaa, name: Hosts, "
                  "url: 'https://example.test/hosts', fetch_interface: lo, enable: true, interval: 86400, "
                  "last_update: 100, rules: [], overrides: []}]}\n"
    };
    const char *yaml = fixtures[kind];
    CHECK(mt_config_load_buffer(cfg, yaml, strlen(yaml)) == MT_OK);
    mt_hosts_subscription_t *s = kind == HOSTS ? cfg->hosts.subscriptions[0] : NULL;
    mt_hosts_group_t *g = kind == HOST_GROUP ? cfg->hosts.groups[0] : NULL;
    if (s) {
        s->rules = calloc(ROWS, sizeof(*s->rules));
        CHECK(s->rules);
    }
    if (g) {
        g->rules = calloc(ROWS, sizeof(*g->rules));
        CHECK(g->rules);
    }
    bool scatter = getenv("SCATTER") != NULL;
    for (unsigned i = 1; i <= ROWS; i++) {
        uint32_t value = scatter ? i * UINT32_C(2654435761) : i;
        mt_id_t id = {{(uint8_t)(value >> 24), (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value}};
        char name[64];
        if (scatter) {
            snprintf(name, sizeof(name), "%016" PRIx64 ".zone%05u.test",
                     i * UINT64_C(6364136223846793005), i % 65521);
        } else {
            snprintf(name, sizeof(name), "item%u.example.test", i);
        }
        const char *address = i % 2 ? "192.0.2.1" : "2001:db8::1";
        if (s) {
            mt_hosts_record_t *r = calloc(1, sizeof(*r));
            CHECK(r && mt_strset(&r->rule, name) == MT_OK);
            CHECK(mt_strset(&r->address, address) == MT_OK);
            r->id = id;
            r->enable = true;
            s->rules[s->n_rules++] = r;
        } else if (g) {
            mt_hosts_rule_t *r = calloc(1, sizeof(*r));
            CHECK(r && mt_strset(&r->rule, name) == MT_OK && mt_strset(&r->type, MT_RULE_DOMAIN) == MT_OK);
            CHECK(mt_strset(&r->address, address) == MT_OK);
            r->id = id;
            r->enable = true;
            g->rules[g->n_rules++] = r;
        } else if (kind == SUBSCRIPTION) {
            mt_sub_rule_t *r = mt_sub_rule_new();
            CHECK(r && mt_strset(&r->rule, name) == MT_OK && mt_strset(&r->type, MT_RULE_DOMAIN) == MT_OK);
            r->id = id;
            r->enable = true;
            CHECK(mt_subscription_add_rule(cfg->subscriptions[0], r) == MT_OK);
        } else {
            mt_rule_t *r = mt_rule_new();
            CHECK(r && mt_strset(&r->rule, name) == MT_OK && mt_strset(&r->type, MT_RULE_DOMAIN) == MT_OK);
            CHECK(mt_strset(&r->name, "legacy") == MT_OK && mt_group_add_rule(cfg->groups[0], r) == MT_OK);
            r->id = id;
            r->enable = true;
        }
    }
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s group|subscription|host-group|hosts write|gzip|read|json|api FILE\n", argv[0]);
        return 2;
    }
    enum dataset kind;
    if (!strcmp(argv[1], "group")) { kind = GROUP; }
    else if (!strcmp(argv[1], "subscription")) { kind = SUBSCRIPTION; }
    else if (!strcmp(argv[1], "host-group")) { kind = HOST_GROUP; }
    else if (!strcmp(argv[1], "hosts")) { kind = HOSTS; }
    else { return 2; }
    bool read_file = !strcmp(argv[2], "read");
    bool gzip = !strcmp(argv[2], "gzip");
    bool write_file = gzip || !strcmp(argv[2], "write"), api = !strcmp(argv[2], "api");
    CHECK(read_file || write_file || !strcmp(argv[2], "json") || (kind == HOSTS && api));
    mt_config_t cfg;
    CHECK(mt_config_init_defaults(&cfg) == MT_OK);
    if (!read_file) { populate(&cfg, kind); }
    const char *path = argv[3];
    FILE *out = read_file ? NULL : fopen(path, "wx");
    CHECK(read_file || out);
    if (write_file) {
        CHECK(fclose(out) == 0);
        out = NULL;
        if (gzip) {
            gzFile seed = gzopen(path, "wb");
            CHECK(seed && gzputs(seed, "configVersion: 0.8.8\n") > 0 && gzclose(seed) == Z_OK);
        }
    }
    cJSON *json = NULL;
    char *wire = NULL;
    uint64_t start = cpu_ns();
    if (read_file) {
        CHECK(mt_config_load_file(&cfg, path) == MT_OK);
    } else if (write_file) {
        CHECK(mt_config_save_file(&cfg, "0.8.8", path) == MT_OK);
    } else {
        if (api) {
            json = mt_hosts_subscription_json(cfg.hosts.subscriptions[0], false);
        } else {
            CHECK(mt_config_save_json(&cfg, "0.8.8", &json) == MT_OK);
        }
        CHECK(json && (wire = cJSON_PrintUnformatted(json)));
    }
    uint64_t ns = cpu_ns() - start;
    switch (kind) {
    case GROUP: CHECK(cfg.n_groups == 1 && cfg.groups[0]->n_rules == ROWS); break;
    case SUBSCRIPTION: CHECK(cfg.n_subscriptions == 1 && cfg.subscriptions[0]->n_rules == ROWS); break;
    case HOST_GROUP: CHECK(cfg.hosts.n_groups == 1 && cfg.hosts.groups[0]->n_rules == ROWS); break;
    case HOSTS: CHECK(cfg.hosts.n_subscriptions == 1 && cfg.hosts.subscriptions[0]->n_rules == ROWS); break;
    }
    FILE *proc = fopen("/proc/self/status", "r");
    CHECK(proc);
    char line[128];
    long peak = 0;
    while (fgets(line, sizeof(line), proc) && sscanf(line, "VmHWM: %ld", &peak) != 1) {}
    CHECK(peak > 0 && fclose(proc) == 0);
    if (wire) { CHECK(fputs(wire, out) >= 0); }
    if (out) { CHECK(fclose(out) == 0); }
    printf("{\"cpu_ns\":%" PRIu64 ",\"peak_kib\":%ld}\n", ns, peak);
    free(wire);
    cJSON_Delete(json);
    mt_config_clear(&cfg);
    return 0;
}
