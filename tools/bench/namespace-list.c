/* Compile with make bench_namespace_list. Feed "generate" output to
 * tools/compile_namespace.py, then run "check FILE" on the target.
 * Optional starting offset 1 exercises a one-rule change on reload.
 * DIVERSE=1 selects 65,521 distinct suffixes in both modes.
 * SCATTER=1 uses the same suffixes with 16 hex digits per host.
 * An explicit COUNT uses eight digits. "sorted" streams the single-zone
 * fixture in compiler order so large tests need no plaintext staging. */
#include "magitrickle/rulesnap.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "failed at line %d: %s\n", __LINE__, #expr); exit(1); \
} } while (0)

static unsigned count = 2000000;
static int width = 7;

static double seconds(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static bool diverse, scatter;

static int name_for(char *name, size_t capacity, unsigned i)
{
    if (scatter) {
        return snprintf(name, capacity, "www.%016" PRIx64 ".zone%05u.test",
                        i * UINT64_C(6364136223846793005), i % 65521u);
    }
    if (diverse) {
        return snprintf(name, capacity, "www.h%0*u.zone%05u.test", width, i, i % 65521u);
    }
    return snprintf(name, capacity, "www.h%0*u.bench.test", width, i);
}

static void emit_sorted(unsigned first, unsigned value, unsigned place)
{
    if (place == 100000000u) {
        /* 100000000 starts with eight zeros after byte reversal. */
        if (!value && first + count > place) { CHECK(puts("h100000000.bench.test") >= 0); }
        if (value >= first) { CHECK(printf("h%08u.bench.test\n", value) > 0); }
        return;
    }
    for (unsigned d = 0; d < 10 && value < first + count; d++, value += place) {
        emit_sorted(first, value, place * 10u);
    }
}

static void generate(unsigned first)
{
    for (unsigned i = first; i < first + count; i++) {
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
    CHECK(mt_namespace_index_count(rule.namespace_index) == count);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&config);
    CHECK(snap && snap->n_groups == 1);
    /* Release the model before querying the production snapshot. */
    mt_namespace_index_release(rule.namespace_index);
    rule.namespace_index = NULL;
    mt_matcher_t *matcher = snap->groups[0]->matcher;
    double loaded = seconds();
    printf("validated and published %u keys in %.3f s\n", count, loaded - start);
    fflush(stdout);
    unsigned next_report = 5000000;
    for (unsigned i = first; i < first + count; i++) {
        char name[64];
        int n = name_for(name, sizeof(name), i);
        CHECK(n > 4 && (size_t)n < sizeof(name));
        const mt_id_t *id = mt_matcher_find_rule(matcher, name + 4);
        CHECK(id && mt_id_equal(*id, rule.id));
        if ((i - first) % 100 == 0) { CHECK(mt_matcher_match(matcher, name)); }
        name[4] = 'x';
        CHECK(!mt_matcher_match(matcher, name + 4));
        if (i - first + 1 == next_report && next_report < count) {
            fprintf(stderr, "checked %u of %u keys\n", next_report, count);
            next_report += 5000000;
        }
    }
    double done = seconds();
    struct rusage usage;
    CHECK(getrusage(RUSAGE_SELF, &usage) == 0);
    printf("PASS first=%u hits=%u subdomains=%u misses=%u lookup_s=%.3f peak_kib=%ld\n",
           first, count, (count + 99) / 100, count, done - loaded, usage.ru_maxrss);
    mt_ruleset_snapshot_free(snap);
}

/* Compare the two real loaders on a plain corpus. Prefixing x might
 * itself produce another real domain, so use the flat index as oracle. */
static void compare_files(const char *flat, const char *packed)
{
    mt_namespace_index_t *a, *b;
    CHECK(mt_namespace_index_load(flat, &a) == MT_OK);
    CHECK(mt_namespace_index_load(packed, &b) == MT_OK);
    char name[320];
    unsigned names = 0, near_hits = 0;
    while (fgets(name + 4, 256, stdin)) {
        size_t n = strcspn(name + 4, "\r\n");
        CHECK(n && n <= 253);
        name[4 + n] = '\0';
        memcpy(name, "www.", 4);
        CHECK(mt_namespace_index_match(a, name + 4) && mt_namespace_index_match(b, name + 4));
        CHECK(mt_namespace_index_match(a, name) && mt_namespace_index_match(b, name));
        name[3] = 'x';
        bool hit = mt_namespace_index_match(a, name + 3);
        CHECK(hit == mt_namespace_index_match(b, name + 3));
        if (hit) { near_hits++; }
        memcpy(name + 4 + n, ".invalid", 9);
        CHECK(mt_namespace_index_match(a, name + 4) == mt_namespace_index_match(b, name + 4));
        names++;
    }
    CHECK(feof(stdin) && !ferror(stdin) && names);
    printf("PASS names=%u near_hits=%u flat=%zu compact=%zu\n",
           names, near_hits, mt_namespace_index_count(a), mt_namespace_index_count(b));
    mt_namespace_index_release(a);
    mt_namespace_index_release(b);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "compare")) {
        compare_files(argv[2], argv[3]);
        return 0;
    }
    const char *shape = getenv("DIVERSE"), *hex = getenv("SCATTER");
    scatter = hex && !strcmp(hex, "1");
    diverse = scatter || (shape && !strcmp(shape, "1"));
    const char *limit = getenv("COUNT");
    if (limit) {
        char *end;
        unsigned long parsed = strtoul(limit, &end, 10);
        if (!parsed || *end || parsed > 100000000ul) { return 2; }
        count = (unsigned)parsed;
        width = 8;
    }
    if (argc < 2) { return 2; }
    bool sorted = !strcmp(argv[1], "sorted");
    if (sorted && (diverse || !limit)) { return 2; }
    bool generate_mode = sorted || !strcmp(argv[1], "generate");
    if (!generate_mode && strcmp(argv[1], "check")) { return 2; }
    int base = generate_mode ? 2 : 3;
    if (argc != base && (argc != base + 1 || strcmp(argv[base], "1"))) { return 2; }
    unsigned first = argc == base ? 0u : 1u;
    if (sorted) {
        emit_sorted(first, 0, 1);
        CHECK(fflush(stdout) == 0);
    } else if (generate_mode) { generate(first); }
    else { check_file(argv[2], first); }
    return 0;
}
