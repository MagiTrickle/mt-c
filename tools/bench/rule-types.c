/* Load a real configuration, build the production DNS snapshot and check
 * the IDs in rule_types.py's cases. Static routes are checked in the guest. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <zlib.h>

#include "magitrickle/app.h"
#include "magitrickle/rulesnap.h"
#include "magitrickle/rules_json.h"
#include "magitrickle/yamlio.h"
#include "../../src/backend-c/src/api/rules_output.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

/* With BENCH_IO=sync the remote driver starts its clock and acknowledges
 * the line before work begins. SSH can otherwise batch both markers. */
static void begin_phase(const char *name, bool wait_for_ack)
{
    fprintf(stderr, "begin %s\n", name);
    if (wait_for_ack) {
        CHECK(fflush(stderr) == 0 && getchar() == '\n');
    }
}

static uint64_t cpu_ns(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

static long peak_kib(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    CHECK(f);
    char line[128];
    long peak = 0;
    while (fgets(line, sizeof(line), f) && sscanf(line, "VmHWM: %ld", &peak) != 1) {}
    CHECK(peak > 0 && fclose(f) == 0);
    return peak;
}

/* Generate the same rows as rule_types.py without storing a full YAML
 * file on the guest. The seed contains the first 100 rows in order.
 * This only measures the resident model and production matcher. */
static unsigned fixture_kind(const mt_rule_t *r)
{
    if (!strcmp(r->type, MT_RULE_DOMAIN)) { return 1; }
    if (!strcmp(r->type, MT_RULE_NAMESPACE)) { return 2; }
    if (!strcmp(r->type, MT_RULE_WILDCARD)) {
        if (!strncmp(r->rule, "*.", 2)) { return 3; }
        if (!strncmp(r->rule, "*kw-", 4)) { return 4; }
        if (!strncmp(r->rule, "sv?-*.", 6)) { return 8; }
    }
    if (!strcmp(r->type, MT_RULE_REGEX)) { return 5; }
    if (!strcmp(r->type, MT_RULE_SUBNET)) { return 6; }
    if (!strcmp(r->type, MT_RULE_SUBNET6)) { return 7; }
    return 0;
}

static void expand_group(mt_config_t *cfg, const char *target)
{
    char *end;
    unsigned long count = strtoul(target, &end, 10);
    CHECK(!*end && count >= 100 && count <= 2000000 && count % 100 == 0);
    CHECK(cfg->n_groups == 1 && !cfg->n_subscriptions);
    mt_group_t *g = cfg->groups[0];
    CHECK(g->n_rules == 100);
    unsigned kinds[100], next[9] = {0};
    for (size_t j = 0; j < 100; j++) {
        kinds[j] = fixture_kind(g->rules[j]);
        CHECK(kinds[j]);
        next[kinds[j]]++;
    }
    while (g->n_rules < count) {
        size_t pos = g->n_rules % 100;
        unsigned k = kinds[pos], i = next[k]++;
        uint32_t token = i * UINT32_C(2654435761);
        uint32_t id = (i * 8u + k) * UINT32_C(2654435761);
        char value[96], label[MT_ID_STR_LEN];
        unsigned zone = i % 65521u;
        int n;
        if (k == 6) {
            uint32_t ip = UINT32_C(0x0afffff8) - i * 8u;
            n = snprintf(value, sizeof(value), "10.%u.%u.%u/29", (ip >> 16) & 255u,
                         (ip >> 8) & 255u, ip & 255u);
        } else if (k == 7) {
            /* The first block already contains the zero address. */
            n = (i & 65535u)
                ? snprintf(value, sizeof(value), "2001:db8:%x:%x::/64", i >> 16, i & 65535u)
                : snprintf(value, sizeof(value), "2001:db8:%x::/64", i >> 16);
        } else if (k == 5) {
            n = snprintf(value, sizeof(value), "^svc[0-9]+[.]r%08" PRIx32 "[.]zone%05u[.]test$", token, zone);
        } else if (k == 4) {
            n = snprintf(value, sizeof(value), "*kw-%08" PRIx32 "-x*", token);
        } else {
            const char *prefix = k == 1 ? "d" : k == 2 ? "n" : k == 3 ? "*.w" : "sv?-*.g";
            n = snprintf(value, sizeof(value), "%s%08" PRIx32 ".zone%05u.test", prefix, token, zone);
        }
        CHECK(n > 0 && (size_t)n < sizeof(value));
        mt_rule_t *row = mt_rule_new_fields("", g->rules[pos]->type, value);
        if (!row || mt_group_add_rule(g, row) != MT_OK) {
            fprintf(stderr, "cannot allocate group row %zu\n", g->n_rules + 1);
            mt_rule_free(row);
            mt_config_clear(cfg);
            exit(3);
        }
        row->enable = true;
        snprintf(label, sizeof(label), "%08" PRIx32, id);
        CHECK(mt_id_parse(label, &row->id) == MT_OK);
    }
}

/* Transfer the same live snapshot to the production reload path. This
 * exercises configuration and DNS without installing any kernel routes. */
static void check_reload(mt_config_t *cfg, mt_ruleset_snapshot_t *snap, const char *config,
                         const char *cases_path, size_t rows, unsigned hits, unsigned misses)
{
    mt_cache_t *cache = mt_cache_create(0);
    CHECK(cache);
    mt_dns_pipeline_t *pipeline = mt_dns_pipeline_create(cache, 0, NULL, NULL);
    CHECK(pipeline);
    mt_dns_pipeline_set_snapshot(pipeline, snap);
    mt_app_deps_t deps = {.cfg = cfg, .cache = cache, .pipeline = pipeline, .pipeline_prepared = true};
    mt_app_t *app = mt_app_create(&deps);
    CHECK(app);
    long before = peak_kib();
    uint64_t start = cpu_ns();
    mt_err_t err = mt_app_reload_config(app, config);
    uint64_t elapsed = cpu_ns() - start;
    if (err != MT_OK) { fprintf(stderr, "reload: %s\n", mt_err_str(err)); }
    CHECK(err == MT_OK);
    CHECK(cfg->n_groups + cfg->n_subscriptions == 1);
    CHECK((cfg->n_groups ? cfg->groups[0]->n_rules : cfg->subscriptions[0]->n_rules) == rows);
    FILE *f = fopen(cases_path, "r");
    CHECK(f);
    unsigned seen = 0, absent = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "4 ", 2) || !strncmp(line, "6 ", 2)) { continue; }
        char expected[MT_ID_STR_LEN], name[254], extra;
        CHECK(sscanf(line, "%8s %253s %c", expected, name, &extra) == 2);
        char actual[MT_ID_STR_LEN] = "-";
        mt_id_t owner, id;
        if (mt_dns_pipeline_match_name(pipeline, name, &owner, &id)) {
            CHECK(mt_id_equal(owner, cfg->n_groups ? cfg->groups[0]->id : cfg->subscriptions[0]->id));
            mt_id_format(id, actual);
            seen++;
        } else { absent++; }
        CHECK(!strcmp(actual, expected));
    }
    CHECK(feof(f) && fclose(f) == 0 && seen == hits && absent == misses);
    printf("{\"rows\":%zu,\"hits\":%u,\"misses\":%u,\"before_peak_kib\":%ld,"
           "\"reload_peak_kib\":%ld,\"reload_ns\":%" PRIu64 "}\n",
           rows, hits, misses, before, peak_kib(), elapsed);
    mt_app_destroy(app);
    mt_dns_pipeline_destroy(pipeline);
    mt_cache_destroy(cache);
}

int main(int argc, char **argv)
{
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "usage: %s CONFIG CASES [SAVE_PATH]\n", argv[0]);
        return 2;
    }
    unsigned repetitions = 1;
    const char *repeat = getenv("QUERY_REPEATS");
    if (repeat) {
        char *end;
        unsigned long value = strtoul(repeat, &end, 10);
        CHECK(!*end && value > 0 && value <= 1000000);
        repetitions = (unsigned)value;
    }
    mt_config_t cfg;
    CHECK(mt_config_init_defaults(&cfg) == MT_OK);
    const char *format = getenv("BENCH_EXPORT");
    const char *markers = getenv("BENCH_IO");
    bool sync_markers = markers && !strcmp(markers, "sync");
    if (markers) { begin_phase("load", sync_markers); }
    uint64_t t = cpu_ns();
    mt_err_t err = mt_config_load_file(&cfg, argv[1]);
    if (err != MT_OK) {
        fprintf(stderr, "load: %s\n", mt_err_str(err));
        mt_config_clear(&cfg);
        return 1;
    }
    const char *generate = getenv("BENCH_GROUP_ROWS");
    if (generate) {
        expand_group(&cfg, generate);
        mt_group_publish_rules(cfg.groups[0]);
    }
    uint64_t load = cpu_ns() - t;
    if (markers) { fputs("end load\n", stderr); }
    CHECK(cfg.n_groups + cfg.n_subscriptions == 1);
    size_t rows = cfg.n_groups ? cfg.groups[0]->n_rules : cfg.subscriptions[0]->n_rules;
    long loaded = peak_kib();
    t = cpu_ns();
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    uint64_t build = cpu_ns() - t;
    if (generate && !snap) {
        fprintf(stderr, "cannot build snapshot for %zu rows, loaded_peak_kib=%ld\n", rows, loaded);
        mt_config_clear(&cfg);
        return 4;
    }
    CHECK(snap && snap->n_groups == 1);
    mt_matcher_t *matcher = snap->groups[0]->matcher;
    FILE *cases = fopen(argv[2], "r");
    CHECK(cases);
    unsigned hits = 0, misses = 0;
    uint64_t hit_ns = 0, miss_ns = 0;
    char line[512];
    if (repeat) { begin_phase("queries", sync_markers); }
    while (fgets(line, sizeof(line), cases)) {
        char expected[MT_ID_STR_LEN], name[254], extra;
        if (!strncmp(line, "4 ", 2) || !strncmp(line, "6 ", 2)) { continue; }
        CHECK(sscanf(line, "%8s %253s %c", expected, name, &extra) == 2);
        const mt_id_t *id = NULL;
        t = cpu_ns();
        for (unsigned i = 0; i < repetitions; i++) {
            id = mt_matcher_find_rule(matcher, name);
        }
        uint64_t elapsed = cpu_ns() - t;
        char actual[MT_ID_STR_LEN] = "-";
        if (id) {
            mt_id_format(*id, actual);
            hits++;
            hit_ns += elapsed;
        } else {
            misses++;
            miss_ns += elapsed;
        }
        if (strcmp(actual, expected)) {
            fprintf(stderr, "query %s returned %s, expected %s\n", name, actual, expected);
            return 1;
        }
    }
    if (repeat) { fprintf(stderr, "end queries\n"); }
    CHECK(feof(cases) && fclose(cases) == 0 && misses);
    if (getenv("BENCH_RELOAD")) {
        CHECK(argc == 3 && !generate);
        check_reload(&cfg, snap, argv[1], argv[2], rows, hits, misses);
        mt_config_clear(&cfg);
        return 0;
    }
    long peak = peak_kib();
    size_t bytes = 0;
    unsigned long checksum = 0;
    uint64_t encode = 0, prepare = 0;
    long response_peak = 0;
    /* Keep the live matcher while encoding. Compare the buffered cJSON
     * reference and the HTTP generator without the cost of transport. */
    const char *response = getenv("BENCH_RESPONSE");
    if (response) {
        mt_rows_output_t *stream = NULL;
        mt_rows_output_t **target = !strcmp(response, "stream") ? &stream : NULL;
        t = cpu_ns();
        cJSON *out;
        if (!cfg.n_groups) { out = mt_subscription_sync_output(cfg.subscriptions[0], target); }
        else if (getenv("BENCH_RULES_ONLY")) { out = mt_group_rules_output(cfg.groups[0], target); }
        else { out = mt_group_output(cfg.groups[0], true, target); }
        CHECK(out);
        if (stream) {
            CHECK(mt_rows_prepare(stream, out, &bytes));
            cJSON_Delete(out);
            prepare = cpu_ns() - t;
            encode = prepare;
            uint8_t buffer[32768];
            size_t delivered = 0;
            while (delivered < bytes) {
                t = cpu_ns();
                size_t n = mt_rows_next(stream, buffer, sizeof(buffer));
                encode += cpu_ns() - t;
                CHECK(n && n <= sizeof(buffer) && n <= bytes - delivered);
                checksum = crc32(checksum, buffer, (uInt)n);
                delivered += n;
            }
            CHECK(!mt_rows_next(stream, buffer, sizeof(buffer)));
            mt_rows_release(stream);
        } else {
            char *payload = mt_json_dump(out);
            CHECK(payload);
            cJSON_Delete(out);
            encode = prepare = cpu_ns() - t;
            bytes = strlen(payload);
            CHECK(bytes <= UINT32_MAX);
            checksum = crc32(0, (const Bytef *)payload, (uInt)bytes);
            cJSON_free(payload);
        }
        response_peak = peak_kib();
    }
    mt_ruleset_snapshot_free(snap);
    uint64_t save = 0;
    if (argc == 4) {
        mt_config_format_t mode = MT_CONFIG_YAML;
        if (format) {
            if (!strcmp(format, "compact")) { mode = MT_CONFIG_COMPACT; }
            else if (!strcmp(format, "gzip")) { mode = MT_CONFIG_GZIP; }
            else { CHECK(!strcmp(format, "yaml")); }
        }
        if (markers) { begin_phase("save", sync_markers); }
        t = cpu_ns();
        err = format ? mt_config_export_file(&cfg, "0.8.8", argv[3], mode)
                     : mt_config_save_file(&cfg, "0.8.8", argv[3]);
        save = cpu_ns() - t;
        if (markers) { fputs("end save\n", stderr); }
        if (err != MT_OK) { fprintf(stderr, "save: %s\n", mt_err_str(err)); }
        CHECK(err == MT_OK);
    }
    printf("{\"repetitions\":%u,\"rows\":%zu,\"load_ns\":%" PRIu64 ",\"build_ns\":%" PRIu64
           ",\"load_peak_kib\":%ld,\"peak_kib\":%ld,\"hits\":%u,\"misses\":%u,"
           "\"hit_ns\":%" PRIu64 ",\"miss_ns\":%" PRIu64 ","
           "\"response_bytes\":%zu,\"response_crc32\":%lu,\"response_ns\":%" PRIu64
           ",\"response_prepare_ns\":%" PRIu64 ",\"response_peak_kib\":%ld,\"save_ns\":%" PRIu64 "}\n",
           repetitions, rows, load, build, loaded, peak, hits, misses, hit_ns, miss_ns,
           bytes, checksum, encode, prepare, response_peak, save);
    mt_config_clear(&cfg);
    return 0;
}
