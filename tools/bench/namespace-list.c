/* Compile with make bench_namespace_list. Feed "generate" output to
 * tools/compile_namespace.py, then run "check FILE" on the target.
 * Starting offsets 1 and 2 move the window by one and two names.
 * For multiple files, run "check-parts OFFSET FILE...".
 * "check-range FILE FIRST LENGTH" probes part of a full COUNT-key file.
 * DIVERSE=1 selects 65,521 distinct suffixes in both modes.
 * SCATTER=1 uses the same suffixes with 16 hex digits per host.
 * EXACT=1 selects the mixed_domain_list.py exact names and checks
 * that changes of case and extra labels both miss.
 * EXACT=uniform uses the single-zone names and tests exact matches too.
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

static double cpu_seconds(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static bool diverse, scatter, exact, uniform;

static int name_for(char *name, size_t capacity, unsigned i)
{
    if (exact && !uniform) {
        return snprintf(name, capacity, "www.d%08" PRIx32 ".zone%05u.test",
                        (uint32_t)i * UINT32_C(2654435761), i % 65521u);
    }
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

static void check_files(char **paths, size_t files, unsigned first, unsigned length)
{
    mt_rule_t items[32] = {0};
    mt_rule_t *rules[32];
    CHECK(files && files <= sizeof(items) / sizeof(items[0]));
    mt_group_t group = {.name = "benchmark", .enable = true, .rules = rules, .n_rules = files};
    mt_group_t *groups[] = {&group};
    mt_config_t config = {.groups = groups, .n_groups = 1};
    double start = seconds();
    size_t total = 0;
    for (size_t j = 0; j < files; j++) {
        rules[j] = &items[j];
        items[j] = (mt_rule_t){.type = exact ? MT_RULE_DOMAIN_LIST : MT_RULE_NAMESPACE_LIST,
                               .rule = "large", .enable = true,
                               .id = {{0x11, 0x22, 0x33, (uint8_t)(0x44 + j)}}};
        CHECK(mt_namespace_index_load(paths[j], &items[j].namespace_index) == MT_OK);
        CHECK(mt_namespace_index_exact(items[j].namespace_index) == exact);
        total += mt_namespace_index_count(items[j].namespace_index);
    }
    CHECK(total == count);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&config);
    CHECK(snap && snap->n_groups == 1);
    /* Release the model before querying the production snapshot. */
    for (size_t j = 0; j < files; j++) {
        mt_namespace_index_release(items[j].namespace_index);
        items[j].namespace_index = NULL;
    }
    mt_matcher_t *matcher = snap->groups[0]->matcher;
    double loaded = seconds();
    printf("validated and published %u keys in %.3f s\n", count, loaded - start);
    fflush(stdout);
    double cpu_start = cpu_seconds();
    unsigned next_report = 5000000;
    for (unsigned i = first; i < first + length; i++) {
        char name[64];
        int n = name_for(name, sizeof(name), i);
        CHECK(n > 4 && (size_t)n < sizeof(name));
        const mt_id_t *id = mt_matcher_find_rule(matcher, name + 4);
        CHECK(id);
        size_t which = (size_t)id->b[3] - 0x44;
        CHECK(which < files && mt_id_equal(*id, items[which].id));
        if ((i - first) % 100 == 0) { CHECK(mt_matcher_match(matcher, name) == !exact); }
        name[4] = uniform ? 'H' : exact ? 'D' : 'x';
        CHECK(!mt_matcher_match(matcher, name + 4));
        if (i - first + 1 == next_report && next_report < length) {
            fprintf(stderr, "checked %u of %u keys\n", next_report, length);
            next_report += 5000000;
        }
    }
    double cpu = cpu_seconds() - cpu_start, done = seconds();
    struct rusage usage;
    CHECK(getrusage(RUSAGE_SELF, &usage) == 0);
    printf("PASS first=%u hits=%u subdomains=%u misses=%u lookup_s=%.3f peak_kib=%ld cpu_s=%.3f\n",
           first, length, (length + 99) / 100, length, done - loaded, usage.ru_maxrss, cpu);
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
    const char *strict = getenv("EXACT");
    uniform = strict && !strcmp(strict, "uniform");
    exact = uniform || (strict && !strcmp(strict, "1"));
    scatter = hex && !strcmp(hex, "1");
    diverse = scatter || (shape && !strcmp(shape, "1"));
    if (exact && diverse) { return 2; }
    const char *limit = getenv("COUNT");
    if (limit) {
        char *end;
        unsigned long parsed = strtoul(limit, &end, 10);
        if (!parsed || *end || parsed > 100000000ul) { return 2; }
        count = (unsigned)parsed;
        width = 8;
    }
    if (argc < 2) { return 2; }
    if (!strcmp(argv[1], "check-range")) {
        if (argc != 5 || !*argv[3]) { return 2; }
        char *end;
        unsigned long first = strtoul(argv[3], &end, 10);
        if (*end || first > count + 1ul) { return 2; }
        unsigned long length = strtoul(argv[4], &end, 10);
        if (*end || !length || length > count || first + length > count + 2ul) { return 2; }
        check_files(argv + 2, 1, (unsigned)first, (unsigned)length);
        return 0;
    }
    if (!strcmp(argv[1], "check-parts")) {
        if (argc < 4 || (strcmp(argv[2], "0") && strcmp(argv[2], "1") && strcmp(argv[2], "2"))) {
            return 2;
        }
        check_files(argv + 3, (size_t)argc - 3, (unsigned)(argv[2][0] - '0'), count);
        return 0;
    }
    bool sorted = !strcmp(argv[1], "sorted");
    if (sorted && ((exact && !uniform) || diverse || !limit)) { return 2; }
    bool generate_mode = sorted || !strcmp(argv[1], "generate");
    if (!generate_mode && strcmp(argv[1], "check")) { return 2; }
    int base = generate_mode ? 2 : 3;
    unsigned first = 0;
    if (argc == base + 1) {
        if (!strcmp(argv[base], "1")) { first = 1; }
        else if (!sorted && !strcmp(argv[base], "2")) { first = 2; }
        else { return 2; }
    } else if (argc != base) { return 2; }
    if (sorted) {
        emit_sorted(first, 0, 1);
        CHECK(fflush(stdout) == 0);
    } else if (generate_mode) { generate(first); }
    else { check_files(argv + 2, 1, first, count); }
    return 0;
}
