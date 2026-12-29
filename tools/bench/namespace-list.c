/* Compile with make bench_namespace_list. Feed "generate" output to
 * tools/compile_namespace.py, then run "check FILE" on the target.
 * Optional starting offset 1 exercises a one-rule change on reload.
 * DIVERSE=1 selects 65,521 distinct suffixes in both modes. */
#include "magitrickle/rulesnap.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "failed at line %d: %s\n", __LINE__, #expr); exit(1); \
} } while (0)

enum { COUNT = 2000000 };

static double seconds(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static bool diverse;

static int name_for(char *name, size_t capacity, unsigned i)
{
    if (diverse) {
        return snprintf(name, capacity, "www.h%07u.zone%05u.test", i, i % 65521u);
    }
    return snprintf(name, capacity, "www.h%07u.bench.test", i);
}

static void generate(unsigned first)
{
    for (unsigned i = first; i < first + COUNT; i++) {
        char name[64];
        int n = name_for(name, sizeof(name), i);
        CHECK(n > 4 && (size_t)n < sizeof(name));
        CHECK(puts(name + 4) >= 0);
    }
    CHECK(fflush(stdout) == 0);
}

static void check_file(const char *path, unsigned first)
{
    mt_rule_t rule = {.type = MT_RULE_NAMESPACE_LIST, .rule = "large", .enable = true,
                      .id = {{0x11, 0x22, 0x33, 0x44}}};
    mt_rule_t *rules[] = {&rule};
    mt_group_t group = {.name = "benchmark", .enable = true, .rules = rules, .n_rules = 1};
    mt_group_t *groups[] = {&group};
    mt_config_t config = {.groups = groups, .n_groups = 1};
    double start = seconds();
    CHECK(mt_namespace_index_load(path, &rule.namespace_index) == MT_OK);
    CHECK(mt_namespace_index_count(rule.namespace_index) == COUNT);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&config);
    CHECK(snap && snap->n_groups == 1);
    /* Release the model before querying the production snapshot. */
    mt_namespace_index_release(rule.namespace_index);
    rule.namespace_index = NULL;
    mt_matcher_t *matcher = snap->groups[0]->matcher;
    double loaded = seconds();
    printf("validated and published %d keys in %.3f s\n", COUNT, loaded - start);
    fflush(stdout);
    for (unsigned i = first; i < first + COUNT; i++) {
        char name[64];
        int n = name_for(name, sizeof(name), i);
        CHECK(n > 4 && (size_t)n < sizeof(name));
        const mt_id_t *id = mt_matcher_find_rule(matcher, name + 4);
        CHECK(id && mt_id_equal(*id, rule.id));
        if ((i - first) % 100 == 0) { CHECK(mt_matcher_match(matcher, name)); }
        name[4] = 'x';
        CHECK(!mt_matcher_match(matcher, name + 4));
    }
    double done = seconds();
    struct rusage usage;
    CHECK(getrusage(RUSAGE_SELF, &usage) == 0);
    printf("PASS first=%u hits=%d subdomains=%d misses=%d lookup_s=%.3f peak_kib=%ld\n",
           first, COUNT, COUNT / 100, COUNT, done - loaded, usage.ru_maxrss);
    mt_ruleset_snapshot_free(snap);
}

int main(int argc, char **argv)
{
    const char *shape = getenv("DIVERSE");
    diverse = shape && !strcmp(shape, "1");
    if (argc < 2) { return 2; }
    bool generate_mode = !strcmp(argv[1], "generate");
    if (!generate_mode && strcmp(argv[1], "check")) { return 2; }
    int base = generate_mode ? 2 : 3;
    if (argc != base && (argc != base + 1 || strcmp(argv[base], "1"))) { return 2; }
    unsigned first = argc == base ? 0u : 1u;
    if (generate_mode) { generate(first); }
    else { check_file(argv[2], first); }
    return 0;
}
