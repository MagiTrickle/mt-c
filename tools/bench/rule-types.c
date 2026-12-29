/* Load a real configuration, build the production DNS snapshot and check
 * the IDs in rule_types.py's cases. Static routes are checked in the guest. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "magitrickle/rulesnap.h"
#include "magitrickle/yamlio.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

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

int main(int argc, char **argv)
{
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "usage: %s CONFIG CASES [SAVE_PATH]\n", argv[0]);
        return 2;
    }
    mt_config_t cfg;
    CHECK(mt_config_init_defaults(&cfg) == MT_OK);
    uint64_t t = cpu_ns();
    mt_err_t err = mt_config_load_file(&cfg, argv[1]);
    if (err != MT_OK) { fprintf(stderr, "load: %s\n", mt_err_str(err)); return 1; }
    uint64_t load = cpu_ns() - t;
    CHECK(cfg.n_groups + cfg.n_subscriptions == 1);
    size_t rows = cfg.n_groups ? cfg.groups[0]->n_rules : cfg.subscriptions[0]->n_rules;
    long loaded = peak_kib();
    t = cpu_ns();
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    uint64_t build = cpu_ns() - t;
    CHECK(snap && snap->n_groups == 1);
    mt_matcher_t *matcher = snap->groups[0]->matcher;
    FILE *cases = fopen(argv[2], "r");
    CHECK(cases);
    unsigned hits = 0, misses = 0;
    uint64_t hit_ns = 0, miss_ns = 0;
    char line[512];
    while (fgets(line, sizeof(line), cases)) {
        char expected[MT_ID_STR_LEN], name[254], extra;
        if (!strncmp(line, "4 ", 2) || !strncmp(line, "6 ", 2)) { continue; }
        CHECK(sscanf(line, "%8s %253s %c", expected, name, &extra) == 2);
        t = cpu_ns();
        const mt_id_t *id = mt_matcher_find_rule(matcher, name);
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
    CHECK(feof(cases) && fclose(cases) == 0 && misses);
    long peak = peak_kib();
    mt_ruleset_snapshot_free(snap);
    if (argc == 4) { CHECK(mt_config_save_file(&cfg, "0.8.8", argv[3]) == MT_OK); }
    printf("{\"rows\":%zu,\"load_ns\":%" PRIu64 ",\"build_ns\":%" PRIu64
           ",\"load_peak_kib\":%ld,\"peak_kib\":%ld,\"hits\":%u,\"misses\":%u,"
           "\"hit_ns\":%" PRIu64 ",\"miss_ns\":%" PRIu64 "}\n",
           rows, load, build, loaded, peak, hits, misses, hit_ns, miss_ns);
    mt_config_clear(&cfg);
    return 0;
}
