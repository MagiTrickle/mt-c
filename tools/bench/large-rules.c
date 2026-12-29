/* Deterministic local CPU benchmark; no public list or router required.
 * Build from src/backend-c: make bench_large_rules
 * Run: src/backend-c/build/host/bench-large-rules 50000 [mixed]
 * Or:  src/backend-c/build/host/bench-large-rules fetch plain|packed OLD_FEED NEW_FEED */
#include "magitrickle/subparse.h"
#include "magitrickle/lookup.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static uint64_t cpu_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t)) { exit(2); }
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static long peak_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) { exit(2); }
    char line[128];
    long peak = 0;
    while (fgets(line, sizeof(line), f) && sscanf(line, "VmHWM: %ld", &peak) != 1) {}
    if (fclose(f) || peak <= 0) { exit(2); }
    return peak;
}

static uint64_t parse_file(const char *path, bool packed, mt_sub_rule_t ***rules, size_t *count) {
    FILE *f = fopen(path, "rb");
    if (!f || fseek(f, 0, SEEK_END)) { exit(2); }
    long n = ftell(f);
    if (n < 1 || n > 8 * 1024 * 1024 || fseek(f, 0, SEEK_SET)) { exit(2); }
    char *body = malloc((size_t)n + 1);
    if (!body || fread(body, 1, (size_t)n, f) != (size_t)n || fclose(f) || memchr(body, 0, (size_t)n)) {
        exit(2);
    }
    body[n] = '\0';
    uint64_t start = cpu_ns();
    mt_err_t err = packed ? mt_sub_parse_fetched_rules(body, rules, count, NULL)
                          : mt_sub_parse_rules(body, rules, count);
    uint64_t elapsed = cpu_ns() - start;
    free(body);
    if (err != MT_OK) { exit(1); }
    return elapsed;
}

/* Parse real subscription syntax twice. Record the peak with both arrays
 * alive before building an independent index to check every surviving ID. */
static int fetch_pair(const char *mode, const char *first, const char *second) {
    bool packed = !strcmp(mode, "packed");
    if (!packed && strcmp(mode, "plain")) { return 2; }
    mt_subscription_t *sub = mt_subscription_new();
    if (!sub) { return 2; }
    uint64_t initial = parse_file(first, packed, &sub->rules, &sub->n_rules);
    long first_peak = peak_kib();
    mt_sub_rule_t **next = NULL;
    size_t count = 0, kept = 0, shared = 0;
    uint64_t refresh = parse_file(second, packed, &next, &count);
    bool changed;
    uint64_t start = cpu_ns();
    if (mt_sub_prepare_refresh(sub, next, count, &changed) != MT_OK) { return 1; }
    uint64_t reconcile = cpu_ns() - start;
    long peak = peak_kib();
    mt_lookup_t index = {0};
    for (size_t i = 0; i < sub->n_rules; i++) {
        const char *key = sub->rules[i]->rule;
        if (mt_lookup_put(&index, key, strlen(key), i, NULL) != MT_OK) { return 1; }
    }
    for (size_t i = 0; i < count; i++) {
        const char *key = next[i]->rule;
        size_t row;
        if (!mt_lookup_get(&index, key, strlen(key), &row)) { continue; }
        const mt_sub_rule_t *old = sub->rules[row];
        if (!mt_id_equal(next[i]->id, old->id) || next[i]->enable != old->enable ||
            strcmp(next[i]->type, old->type)) { return 1; }
        kept++;
        if (old == next[i]) { shared++; }
    }
    printf("{\"old\":%zu,\"rows\":%zu,\"changed\":%d,\"kept\":%zu,\"shared\":%zu,"
           "\"first_peak_kib\":%ld,\"peak_kib\":%ld,\"initial_ns\":%" PRIu64
           ",\"refresh_ns\":%" PRIu64 ",\"reconcile_ns\":%" PRIu64 "}\n",
           sub->n_rules, count, changed, kept, shared, first_peak, peak, initial, refresh, reconcile);
    mt_lookup_clear(&index);
    mt_subscription_free(sub);
    mt_sub_rules_free(next, count);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && !strcmp(argv[1], "fetch")) { return fetch_pair(argv[2], argv[3], argv[4]); }
    unsigned long count = 50000;
    if (argc > 1) {
        char *end; errno = 0; count = strtoul(argv[1], &end, 10);
        if (errno || *end || !count || count > 100000) { fprintf(stderr, "count must be 1..100000\n"); return 2; }
    }
    bool mixed = argc > 2 && !strcmp(argv[2], "mixed");
    if (argc > 3 || (argc > 2 && !mixed)) {
        fprintf(stderr, "usage: %s [count [mixed]]\n", argv[0]);
        return 2;
    }
    size_t n = (size_t)count, cap = n * 32 + 1, off = 0;
    char *text = malloc(cap); if (!text) { return 2; }
    for (size_t i = 0; i < n; i++) {
        /* One explicit record for every four bare domains. */
        int wrote = mixed ?
            snprintf(text + off, cap - off, "%sd%zu.example\n", i % 5 == 0 ? "DOMAIN," : "", i) :
            snprintf(text + off, cap - off, "10.%zu.%zu.0/24\n", i / 256, i % 256);
        if (wrote < 0 || (size_t)wrote >= cap - off) { free(text); return 2; }
        off += (size_t)wrote;
    }
    mt_sub_rule_t **rules = NULL, **fresh = NULL; size_t parsed = 0, refreshed = 0;
    double start = now(); mt_err_t err = mt_sub_parse_rules(text, &rules, &parsed);
    double parse_time = now() - start;
    start = now();
    if (err == MT_OK) { err = mt_sub_refresh_rules(text, rules, parsed, &fresh, &refreshed); }
    double refresh_time = now() - start;
    start = now(); bool same = err == MT_OK && mt_sub_same_rules(rules, parsed, fresh, refreshed);
    printf("rules=%zu parsed=%zu error=%d parse_s=%.6f refresh_s=%.6f compare_s=%.6f same=%s\n",
           n, parsed, (int)err, parse_time, refresh_time, now() - start, same ? "yes" : "no");
    mt_sub_rules_free(rules, parsed); mt_sub_rules_free(fresh, refreshed); free(text);
    return err == MT_OK && same && parsed == n ? 0 : 1;
}
