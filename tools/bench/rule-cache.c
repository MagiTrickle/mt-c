/* Replay rule_types.py DNS cases into an isolated cache. Project addresses
 * with and without the live DNS index. The production ipset layer is never
 * called. Setup, comparison and teardown are outside the CPU timers. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "magitrickle/yamlio.h"
#include "../../src/backend-c/src/netfilter/ruleset.c"

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #expr); exit(1); } } while (0)

static uint64_t cpu_ns(void)
{
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static size_t seed(mt_cache_t *cache, mt_matcher_t *matcher, const char *path)
{
    FILE *file = fopen(path, "r");
    CHECK(file);
    size_t count = 0, matches = 0;
    char line[512];
    while (fgets(line, sizeof(line), file)) {
        if (!strncmp(line, "4 ", 2) || !strncmp(line, "6 ", 2)) { continue; }
        char expected[MT_ID_STR_LEN], name[254], extra, actual[MT_ID_STR_LEN] = "-";
        CHECK(sscanf(line, "%8s %253s %c", expected, name, &extra) == 2);
        const mt_id_t *id = mt_matcher_find_rule(matcher, name);
        if (id) { mt_id_format(*id, actual); matches++; }
        CHECK(!strcmp(expected, actual) && count < 65536);
        uint8_t addr[4] = {198, 18, (uint8_t)(count >> 8), (uint8_t)count};
        mt_cache_add_address(cache, name, addr, 4, 3600, 1000);
        count++;
    }
    CHECK(!ferror(file) && fclose(file) == 0 && matches && count == mt_cache_domain_count(cache));
    return matches;
}

static size_t find_slot(const mt_lookup_t *index, const uint8_t *addr, size_t width, uint8_t bits)
{
    uint8_t key[17];
    size_t slot;
    memcpy(key, addr, width);
    key[width] = bits;
    CHECK(mt_lookup_get(index, key, width + 1, &slot));
    return slot;
}

int main(int argc, char **argv)
{
    CHECK(argc == 4 && (!strcmp(argv[3], "ordered") || !strcmp(argv[3], "indexed")));
    mt_config_t cfg;
    CHECK(mt_config_init_defaults(&cfg) == MT_OK && mt_config_load_file(&cfg, argv[1]) == MT_OK);
    CHECK(cfg.n_groups + cfg.n_subscriptions == 1);
    mt_ruleset_snapshot_t *view = mt_ruleset_snapshot_build(&cfg);
    CHECK(view && view->n_groups == 1);
    const mt_group_snapshot_t *entry = view->groups[0];
    mt_group_t *sub = cfg.n_subscriptions ? mt_sub_runtime_group(cfg.subscriptions[0]) : NULL;
    CHECK(sub || cfg.n_groups);
    mt_ruleset_t set = {.group = sub ? sub : cfg.groups[0]};
    mt_cache_t *cache = mt_cache_create(65536);
    CHECK(cache && mt_matcher_can_sync_cache(entry->matcher));
    size_t hits = seed(cache, entry->matcher, argv[2]);
    size_t rows = sub ? sub->subscription->n_rules : set.group->n_rules;
    CHECK(rows >= SYNC_MATCH_RULES && rows >= mt_cache_domain_count(cache));
    new4_list_t a[2] = {0};
    new6_list_t b[2] = {0};
    uint64_t elapsed[2];
    for (size_t j = 0; j < 2; j++) {
        size_t i = !strcmp(argv[3], "ordered") ? j : 1 - j;
        uint64_t start = cpu_ns();
        mt_err_t err = sync_project(&set, cache, 1001, i ? entry : NULL, &a[i], &b[i]);
        elapsed[i] = cpu_ns() - start;
        CHECK(err == MT_OK);
    }
    CHECK(a[0].n == a[1].n && b[0].n == b[1].n);
    size_t dynamic = 0;
    for (size_t i = 0; i < a[0].n; i++) {
        const mt_ipset_entry4_t *x = &a[0].items[i];
        size_t j = find_slot(&a[1].index, x->subnet.addr, 4, x->subnet.cidr);
        CHECK(j < a[1].n && x->has_timeout == a[1].items[j].has_timeout &&
              x->timeout == a[1].items[j].timeout);
        if (x->has_timeout) { CHECK(x->timeout == 3599); dynamic++; }
    }
    CHECK(dynamic == hits);
    for (size_t i = 0; i < b[0].n; i++) {
        const mt_ipset_entry6_t *x = &b[0].items[i];
        size_t j = find_slot(&b[1].index, x->subnet.addr, 16, x->subnet.cidr);
        CHECK(j < b[1].n && x->has_timeout == b[1].items[j].has_timeout &&
              x->timeout == b[1].items[j].timeout);
    }
    printf("{\"rows\":%zu,\"names\":%zu,\"dynamic\":%zu,\"static4\":%zu,\"static6\":%zu,"
           "\"ordered_ns\":%" PRIu64 ",\"indexed_ns\":%" PRIu64 "}\n",
           rows, mt_cache_domain_count(cache), hits, a[0].n - hits, b[0].n, elapsed[0], elapsed[1]);
    for (size_t i = 0; i < 2; i++) {
        mt_lookup_clear(&a[i].index);
        mt_lookup_clear(&b[i].index);
        free(a[i].items);
        free(b[i].items);
    }
    mt_cache_destroy(cache);
    mt_group_free(sub);
    mt_ruleset_snapshot_free(view);
    mt_config_clear(&cfg);
    return 0;
}
