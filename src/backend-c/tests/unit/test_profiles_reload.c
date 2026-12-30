#include "greatest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "magitrickle/app.h"
#include "magitrickle/ipset.h"
#include "magitrickle/profiles.h"
#include "../../src/api/rules_output.h"

/* Deterministic allocation failure before any privileged side effects. */
mt_ipset_nl_t *__wrap_mt_ipset_nl_real_new(void);
mt_ipset_nl_t *__wrap_mt_ipset_nl_real_new(void) { return NULL; }

static size_t staging_budget = SIZE_MAX;
size_t __wrap_mt_staging_budget(void);
size_t __wrap_mt_staging_budget(void) { return staging_budget; }

static const char *original =
    "configVersion: 0.8\nprofiles: [{id: old, name: Old, interfaces: [tun0, tun1]}]\n"
    "groups: [{id: aabbccdd, name: Group, profile: old, enable: false, priority: 731}]\n"
    "subscriptions: [{id: 11223344, name: Sub, profile: old, enable: false, priority: 219}]\n";

static mt_err_t reload(mt_app_t *app, const char *text) {
    char path[] = "/tmp/mt-profile-reload-XXXXXX";
    int fd = mkstemp(path); if (fd < 0) { return MT_ERR_IO; }
    size_t size = strlen(text);
    if (write(fd, text, size) != (ssize_t)size) { close(fd); unlink(path); return MT_ERR_IO; }
    close(fd); mt_err_t err = mt_app_reload_config(app, path); unlink(path); return err;
}

TEST failed_apply_restores_definitions_and_all_consumers(void) {
    mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, original, strlen(original)));
    mt_app_deps_t deps = {.cfg = &cfg}; mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_group_t *old_group = cfg.groups[0]; mt_subscription_t *old_sub = cfg.subscriptions[0];
    mt_app_set_running(app, true);
    const char *next = "configVersion: 0.8\nprofiles: [{id: new, name: New, interfaces: [tun2]}]\n"
        "groups: [{id: aabbccdd, profile: new, enable: true}]\nsubscriptions: []\n";
    ASSERT_EQ(MT_ERR_NOMEM, reload(app, next));
    ASSERT(cfg.groups[0] == old_group); ASSERT(cfg.subscriptions[0] == old_sub);
    ASSERT_EQ(MT_OK, mt_profiles_validate(&cfg, NULL, 0));
    ASSERT_STR_EQ("old", cfg.profiles[0]->id); ASSERT_STR_EQ("tun0", cfg.groups[0]->iface);
    ASSERT_STR_EQ("old", mt_ruleset_group(mt_app_subscription_ruleset_at(app, 0))->profile);
    ASSERT_EQ(731, cfg.groups[0]->priority); ASSERT_EQ(219, cfg.subscriptions[0]->priority);
    ASSERT_EQ(219, mt_ruleset_group(mt_app_subscription_ruleset_at(app, 0))->priority);
    char *out = NULL; size_t n;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.8", &out, &n)); free(out);
    mt_app_destroy(app); mt_config_clear(&cfg); PASS();
}

TEST reload_overlay_normalizes_preserved_groups_and_clears_absent_subscriptions(void) {
    mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, original, strlen(original)));
    mt_app_deps_t deps = {.cfg = &cfg}; mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    ASSERT_EQ(MT_OK, reload(app, "configVersion: 0.8\nprofiles: [{id: old, name: Renamed, interfaces: [tun1, tun0]}]\n"));
    ASSERT_EQ((size_t)1, cfg.n_groups); ASSERT_EQ((size_t)0, cfg.n_subscriptions);
    ASSERT_STR_EQ("tun1", cfg.groups[0]->iface); ASSERT_STR_EQ("old", cfg.groups[0]->profile);
    ASSERT_EQ(731, cfg.groups[0]->priority);
    ASSERT_EQ(731, mt_ruleset_group(mt_app_user_group_at(app, 0))->priority);
    ASSERT_STR_EQ("Renamed", cfg.profiles[0]->name);
    ASSERT_EQ(MT_ERR_NOENT, reload(app, "configVersion: 0.8\nprofiles: []\n"));
    ASSERT_EQ((size_t)1, cfg.n_profiles); ASSERT_STR_EQ("tun1", cfg.groups[0]->iface);
    ASSERT_EQ(731, cfg.groups[0]->priority);
    ASSERT_EQ(MT_OK, reload(app, "configVersion: 0.8\napp: {logLevel: debug}\n"));
    ASSERT_EQ((size_t)1, cfg.n_profiles); ASSERT_EQ((size_t)1, cfg.n_groups);
    ASSERT_EQ(731, cfg.groups[0]->priority);
    ASSERT_EQ(731, mt_ruleset_group(mt_app_user_group_at(app, 0))->priority);
    char *saved = NULL; size_t saved_size = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.8", &saved, &saved_size));
    mt_config_t loaded; ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&loaded, saved, saved_size));
    ASSERT_EQ(731, loaded.groups[0]->priority);
    ASSERT_STR_EQ("old", loaded.groups[0]->profile);
    ASSERT_STR_EQ("tun1", loaded.groups[0]->iface);
    free(saved); mt_config_clear(&loaded);
    mt_app_destroy(app); mt_config_clear(&cfg); PASS();
}

/* Exercise the zero/nonzero boundaries independently for both old registries.
 * Disabled definitions still have runtime enable flags, so these tests cover
 * snapshot/rollback without requiring iptables, ipset or root privileges. */
static mt_err_t cardinality_config(char *text, size_t capacity, size_t ng,
                                    size_t ns, int fail_family) {
    int written = snprintf(text, capacity,
        "configVersion: 0.8\nprofiles: [{id: test, name: Test, interfaces: [lo]}]\n");
    if (written < 0 || (size_t)written >= capacity) { return MT_ERR_LIMIT; }
    size_t used = (size_t)written;
    for (int family = 0; family < 2; family++) {
        size_t count = family ? ns : ng;
        written = snprintf(text + used, capacity - used, "%s:%s\n",
                           family ? "subscriptions" : "groups", count ? "" : " []");
        if (written < 0 || (size_t)written >= capacity - used) { return MT_ERR_LIMIT; }
        used += (size_t)written;
        for (size_t i = 0; i < count; i++) {
            written = snprintf(text + used, capacity - used,
                "  - {id: %u%07zu, name: Item%zu, profile: test, enable: %s, priority: %zu}\n",
                family ? 2u : 1u, i + 1, i,
                family == fail_family && i + 1 == count ? "true" : "false", 700 + i);
            if (written < 0 || (size_t)written >= capacity - used) { return MT_ERR_LIMIT; }
            used += (size_t)written;
        }
    }
    return MT_OK;
}

TEST reload_cardinality_matrix_keeps_config_and_runtime_consistent(void) {
    for (size_t old_ng = 0; old_ng < 3; old_ng++) {
        for (size_t old_ns = 0; old_ns < 3; old_ns++) {
            for (size_t new_ng = 0; new_ng < 3; new_ng++) {
                for (size_t new_ns = 0; new_ns < 3; new_ns++) {
                    char text[1024];
                    ASSERT_EQ(MT_OK, cardinality_config(text, sizeof(text), old_ng, old_ns, -1));
                    mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
                    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
                    mt_app_deps_t deps = {.cfg = &cfg};
                    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
                    mt_app_set_running(app, true);
                    ASSERT_EQ(MT_OK, cardinality_config(text, sizeof(text), new_ng, new_ns, -1));
                    ASSERT_EQ(MT_OK, reload(app, text));
                    ASSERT_EQ(new_ng, cfg.n_groups); ASSERT_EQ(new_ns, cfg.n_subscriptions);
                    for (size_t i = 0; i < new_ng; i++) {
                        mt_ruleset_t *rs = mt_app_user_group_at(app, i); ASSERT(rs);
                        ASSERT(mt_ruleset_group(rs) == cfg.groups[i]);
                        ASSERT(mt_ruleset_runtime_enabled(rs));
                        ASSERT_EQ((int)(700 + i), mt_ruleset_group(rs)->priority);
                    }
                    for (size_t i = 0; i < new_ns; i++) {
                        mt_ruleset_t *rs = mt_app_subscription_ruleset_at(app, i); ASSERT(rs);
                        ASSERT(mt_ruleset_runtime_enabled(rs));
                        ASSERT_EQ((int)(700 + i), mt_ruleset_group(rs)->priority);
                        ASSERT_STR_EQ(cfg.subscriptions[i]->profile, mt_ruleset_group(rs)->profile);
                    }
                    ASSERT(mt_app_user_group_at(app, new_ng) == NULL);
                    ASSERT(mt_app_subscription_ruleset_at(app, new_ns) == NULL);
                    ASSERT_EQ(MT_OK, mt_profiles_validate(&cfg, NULL, 0));
                    mt_app_destroy(app); mt_config_clear(&cfg);
                }
            }
        }
    }
    PASS();
}

TEST reload_failure_matrix_restores_exact_old_runtime_flags(void) {
    for (size_t ng = 0; ng < 3; ng++) {
        for (size_t ns = 0; ns < 3; ns++) {
            for (int fail_family = 0; fail_family < 2; fail_family++) {
                char text[1024];
                ASSERT_EQ(MT_OK, cardinality_config(text, sizeof(text), ng, ns, -1));
                mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
                ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
                mt_app_deps_t deps = {.cfg = &cfg};
                mt_app_t *app = mt_app_create(&deps); ASSERT(app);
                mt_ruleset_t *old_groups[2] = {0}, *old_subs[2] = {0};
                for (size_t i = 0; i < ng; i++) {
                    old_groups[i] = mt_app_user_group_at(app, i); ASSERT(old_groups[i]);
                    if (i == 0) { ASSERT_EQ(MT_OK, mt_ruleset_enable(old_groups[i])); }
                }
                for (size_t i = 0; i < ns; i++) {
                    old_subs[i] = mt_app_subscription_ruleset_at(app, i); ASSERT(old_subs[i]);
                    if (i == 0) { ASSERT_EQ(MT_OK, mt_ruleset_enable(old_subs[i])); }
                }
                mt_group_t **old_definitions = cfg.groups;
                mt_subscription_t **old_subscriptions = cfg.subscriptions;
                mt_profile_t **old_profiles = cfg.profiles;
                mt_app_set_running(app, true);
                /* Fail after at least one staged ruleset was enabled. */
                ASSERT_EQ(MT_OK, cardinality_config(text, sizeof(text), 2, 2, fail_family));
                ASSERT_EQ(MT_ERR_NOMEM, reload(app, text));
                ASSERT_EQ(ng, cfg.n_groups); ASSERT_EQ(ns, cfg.n_subscriptions);
                ASSERT(cfg.groups == old_definitions);
                ASSERT(cfg.subscriptions == old_subscriptions);
                ASSERT(cfg.profiles == old_profiles);
                for (size_t i = 0; i < ng; i++) {
                    ASSERT(mt_app_user_group_at(app, i) == old_groups[i]);
                    ASSERT_EQ(i == 0, mt_ruleset_runtime_enabled(old_groups[i]));
                    ASSERT(mt_ruleset_group(old_groups[i]) == cfg.groups[i]);
                }
                for (size_t i = 0; i < ns; i++) {
                    ASSERT(mt_app_subscription_ruleset_at(app, i) == old_subs[i]);
                    ASSERT_EQ(i == 0, mt_ruleset_runtime_enabled(old_subs[i]));
                    ASSERT_EQ((int)(700 + i), mt_ruleset_group(old_subs[i])->priority);
                }
                ASSERT(mt_app_user_group_at(app, ng) == NULL);
                ASSERT(mt_app_subscription_ruleset_at(app, ns) == NULL);
                ASSERT_EQ(MT_OK, mt_profiles_validate(&cfg, NULL, 0));
                /* A failed reload must not poison the next reload. */
                ASSERT_EQ(MT_OK, cardinality_config(text, sizeof(text), 0, 0, -1));
                ASSERT_EQ(MT_OK, reload(app, text));
                ASSERT_EQ((size_t)0, cfg.n_groups); ASSERT_EQ((size_t)0, cfg.n_subscriptions);
                mt_app_destroy(app); mt_config_clear(&cfg);
            }
        }
    }
    PASS();
}

TEST invalid_direct_routes_cannot_be_saved_or_applied(void) {
    mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, original, strlen(original)));
    mt_app_deps_t deps = {.cfg = &cfg};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_ruleset_t *group = mt_app_user_group_at(app, 0);
    mt_ruleset_t *sub = mt_app_subscription_ruleset_at(app, 0);
    for (int i = 0; i < 2; i++) {
        mt_config_t next = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&next));
        ASSERT_EQ(MT_OK, mt_config_load_buffer(&next, original, strlen(original)));
        /* A programmatic candidate can reach both operations without parsing YAML. */
        if (i == 0) {
            ASSERT_EQ(MT_OK, mt_strset(&next.groups[0]->profile, ""));
            ASSERT_EQ(MT_OK, mt_strset(&next.groups[0]->iface, "eth+"));
        } else {
            ASSERT_EQ(MT_OK, mt_strset(&next.subscriptions[0]->profile, ""));
            ASSERT_EQ(MT_OK, mt_strset(&next.subscriptions[0]->iface, "bad name"));
        }
        char *out = NULL; size_t len = 0;
        ASSERT_EQ(MT_ERR_INVAL, mt_config_save_buffer(&next, "0.8", &out, &len));
        ASSERT(out == NULL);
        ASSERT_EQ(MT_ERR_INVAL, mt_app_apply_config(app, &next, NULL, NULL));
        ASSERT(mt_app_user_group_at(app, 0) == group);
        ASSERT(mt_app_subscription_ruleset_at(app, 0) == sub);
        ASSERT_STR_EQ("tun0", cfg.groups[0]->iface);
        ASSERT_STR_EQ("tun0", cfg.subscriptions[0]->iface);
    }
    mt_app_destroy(app); mt_config_clear(&cfg);
    PASS();
}

TEST prepared_apply_keeps_original_objects_until_persistence_succeeds(void) {
    mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, original, strlen(original)));
    mt_app_deps_t deps = {.cfg = &cfg};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_group_t **old_groups = cfg.groups;
    mt_subscription_t **old_subs = cfg.subscriptions;
    mt_profile_t **old_profiles = cfg.profiles;
    mt_ruleset_t *old_group_set = mt_app_user_group_at(app, 0);
    mt_ruleset_t *old_sub_set = mt_app_subscription_ruleset_at(app, 0);
    const char *replacement = "configVersion: 0.8\napp: {logLevel: debug}\n"
        "profiles: []\ngroups: []\nsubscriptions: []\n";
    mt_config_t next = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&next));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&next, replacement, strlen(replacement)));
    /* A non-directory path fails before any persistent change. */
    ASSERT(mt_app_apply_config(app, &next, "/dev/null/config", "0.8.6") != MT_OK);
    ASSERT(!next.groups && !next.subscriptions && !next.profiles && !next.app.log_level);
    ASSERT(cfg.groups == old_groups); ASSERT(cfg.subscriptions == old_subs); ASSERT(cfg.profiles == old_profiles);
    ASSERT(mt_app_user_group_at(app, 0) == old_group_set);
    ASSERT(mt_app_subscription_ruleset_at(app, 0) == old_sub_set);
    ASSERT_STR_EQ("Old", cfg.profiles[0]->name);
    ASSERT(strcmp(cfg.app.log_level, "debug") != 0);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&next));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&next, replacement, strlen(replacement)));
    ASSERT_EQ(MT_OK, mt_app_apply_config(app, &next, NULL, NULL));
    ASSERT_EQ(0u, cfg.n_groups); ASSERT_EQ(0u, cfg.n_subscriptions); ASSERT_EQ(0u, cfg.n_profiles);
    ASSERT_STR_EQ("debug", cfg.app.log_level);
    ASSERT(!next.app.log_level);
    mt_app_destroy(app); mt_config_clear(&cfg); mt_config_clear(&next);
    PASS();
}

#ifdef MT_ENTWARE_KN
TEST guarded_reload_preserves_bindings_and_rolls_back_both_registries(void) {
    mt_config_t cfg = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, original, strlen(original)));
    ASSERT_EQ(0, setenv("MT_KN_EGRESS_GUARD", "1", 1));
    mt_app_deps_t deps = {.cfg = &cfg};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_app_set_running(app, true);
    mt_ruleset_t *group = mt_app_user_group_at(app, 0);
    mt_ruleset_t *sub = mt_app_subscription_ruleset_at(app, 0);
    ASSERT_EQ(MT_OK, mt_ruleset_enable(group));
    ASSERT_EQ(MT_OK, mt_ruleset_enable(sub));
    const mt_group_t *original_group = mt_ruleset_group(group);
    const mt_group_t *original_sub = mt_ruleset_group(sub);
    mt_config_t next = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&next));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&next, original, strlen(original)));
    ASSERT(mt_app_apply_config(app, &next, "/dev/null/config", "0.8") != MT_OK);
    ASSERT(mt_ruleset_group(group) == original_group);
    ASSERT(mt_ruleset_group(sub) == original_sub);
    ASSERT_EQ(MT_OK, reload(app, original));
    ASSERT(group == mt_app_user_group_at(app, 0));
    ASSERT(sub == mt_app_subscription_ruleset_at(app, 0));
    ASSERT(mt_ruleset_group(group) == cfg.groups[0]);
    ASSERT_STR_EQ("old", mt_ruleset_group(sub)->profile);
    const char *changed = "configVersion: 0.8\nprofiles: [{id: old, name: Old, interfaces: [tun0, tun2]}]\n"
        "subscriptions: [{id: 11223344, name: Sub, profile: old, enable: false, priority: 219}]\n";
    ASSERT_EQ(MT_OK, reload(app, changed));
    ASSERT(group != mt_app_user_group_at(app, 0));
    ASSERT(sub != mt_app_subscription_ruleset_at(app, 0));
    ASSERT_EQ(0, unsetenv("MT_KN_EGRESS_GUARD"));
    mt_app_destroy(app); mt_config_clear(&cfg);
    PASS();
}
#endif

TEST reused_snapshot_does_not_pin_a_second_set_of_domain_rows(void) {
    const char *text = "configVersion: 0.8\ngroups:\n"
        "- {id: aabbccdd, name: G, enable: true, interface: blackhole, priority: 300, rules: []}\n";
    char dir[] = "/tmp/mt-domain-reuse-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
    char label[1025];
    memset(label, 'x', sizeof(label) - 1);
    label[sizeof(label) - 1] = 0;
    for (unsigned i = 0; i < 2048; i++) {
        char name[64];
        snprintf(name, sizeof(name), "d%u.test", i);
        mt_rule_t *row = mt_rule_new_fields(i ? "" : label, MT_RULE_DOMAIN, name);
        ASSERT(row);
        row->enable = true;
        row->id = (mt_id_t){{(uint8_t)i, (uint8_t)(i >> 8), 1, 2}};
        ASSERT_EQ(MT_OK, mt_group_add_rule(cfg.groups[0], row));
    }
    mt_group_publish_rules(cfg.groups[0]);
    mt_group_vector_t *reader = mt_group_retain_vector(cfg.groups[0]);
    ASSERT(reader);
    mt_rows_output_t *rows = NULL;
    cJSON *tree = mt_group_rules_output(cfg.groups[0], &rows);
    size_t length;
    ASSERT(tree && rows && mt_rows_prepare(rows, tree, &length));
    mt_rows_release(rows);
    cJSON_Delete(tree);
    size_t bytes = mt_group_vector_json_size(reader)->bytes;
    ASSERT(bytes > 0 && mt_group_vector_json_size(reader)->longest > sizeof(label));
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_dns_pipeline_t *p = mt_dns_pipeline_create(cache, 0, NULL, NULL); ASSERT(p);
    mt_app_deps_t deps = {.cfg = &cfg, .cache = cache, .pipeline = p};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    uint64_t generation = mt_dns_pipeline_snapshot_generation(p);
    mt_rule_t *first = cfg.groups[0]->rules[0];
    ASSERT_EQ(1u, first->extra_refs);
    mt_id_t expected = first->id;
    mt_config_format_t formats[] = {MT_CONFIG_YAML, MT_CONFIG_GZIP, MT_CONFIG_COMPACT};
    for (size_t i = 0; i < sizeof(formats) / sizeof(*formats); i++) {
        ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, "0.8", path, formats[i]));
        ASSERT_EQ(MT_OK, mt_app_reload_config(app, path));
        ASSERT_EQ(generation, mt_dns_pipeline_snapshot_generation(p));
        ASSERT(first == cfg.groups[0]->rules[0]);
        ASSERT(reader == cfg.groups[0]->vector);
        ASSERT_EQ(bytes, mt_group_vector_json_size(reader)->bytes);
        ASSERT_EQ(1u, first->extra_refs);
        /* Reject both an identical proposal and one needing a new matcher
         * at persistence time. Neither may retire live rows on rollback. */
        mt_config_t candidate;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
        ASSERT_EQ(MT_OK, mt_config_load_file(&candidate, path));
        if (i != 0) { candidate.groups[0]->priority++; }
        ASSERT(mt_app_apply_config(app, &candidate, "/dev/null/config", "0.8") != MT_OK);
        ASSERT_EQ(generation, mt_dns_pipeline_snapshot_generation(p));
        ASSERT(reader == cfg.groups[0]->vector && bytes == mt_group_vector_json_size(reader)->bytes);
        ASSERT(first == cfg.groups[0]->rules[0]);
        ASSERT_EQ(1u, first->extra_refs);
        mt_id_t group, rule;
        ASSERT(mt_dns_pipeline_match_name(p, "d0.test", &group, &rule));
        ASSERT(mt_id_equal(expected, rule));
        mt_config_clear(&candidate);
        ASSERT_EQ(0, unlink(path));
    }
    /* A cached measurement still has to fit the current request's
     * budget, including scratch space for the longest escaped row. */
    staging_budget = cfg.groups[0]->n_rules * sizeof(mt_rule_t *) + 512;
    rows = NULL;
    tree = mt_group_rules_output(cfg.groups[0], &rows);
    staging_budget = SIZE_MAX;
    ASSERT(tree && rows && !mt_rows_prepare(rows, tree, &length));
    mt_rows_release(rows);
    cJSON_Delete(tree);
    mt_app_destroy(app); mt_config_clear(&cfg);
    ASSERT_EQ(1u, first->extra_refs);
    mt_group_release_vector(reader);
    mt_id_t group, rule;
    ASSERT(mt_dns_pipeline_match_name(p, "d0.test", &group, &rule));
    ASSERT(mt_id_equal(expected, rule));
    mt_dns_pipeline_destroy(p); mt_cache_destroy(cache);
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST compact_reload_under_pressure_requires_the_same_published_snapshot(void) {
    const char *text = "configVersion: 0.8\ngroups:\n"
        "- {id: aabbccdd, name: G, enable: true, interface: blackhole, priority: 300, rules: ["
        "{id: '12345678', type: domain, rule: a.test, enable: true}]}\n";
    char dir[] = "/tmp/mt-reuse-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, "0.8", path, MT_CONFIG_COMPACT));
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_dns_pipeline_t *p = mt_dns_pipeline_create(cache, 0, NULL, NULL); ASSERT(p);
    mt_app_deps_t deps = {.cfg = &cfg, .cache = cache, .pipeline = p};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_rule_t *first = cfg.groups[0]->rules[0];
    uint64_t original_generation = mt_dns_pipeline_snapshot_generation(p);
    staging_budget = sizeof(first) - 1;
    ASSERT_EQ(MT_ERR_LIMIT, mt_app_reload_config(app, path));
    staging_budget = sizeof(first);
    ASSERT_EQ(MT_OK, mt_app_reload_config(app, path));
    ASSERT(first == cfg.groups[0]->rules[0]);
    ASSERT_EQ(0u, first->extra_refs);
    ASSERT_EQ(original_generation, mt_dns_pipeline_snapshot_generation(p));

    /* Every row is identical, but changing priority changes the DNS result
     * order. Preserve the entire active registry when a second matcher
     * cannot be admitted. */
    mt_config_t edit;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&edit));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&edit, text, strlen(text)));
    edit.groups[0]->priority = 500;
    ASSERT_EQ(MT_OK, mt_config_save_file(&edit, "0.8", path));
    ASSERT_EQ(MT_ERR_LIMIT, mt_app_reload_config(app, path));
    ASSERT_EQ(300, cfg.groups[0]->priority);
    ASSERT_EQ(0u, first->extra_refs);
    ASSERT_EQ(original_generation, mt_dns_pipeline_snapshot_generation(p));
    mt_id_t gid, rid;
    ASSERT(mt_dns_pipeline_match_name(p, "a.test", &gid, &rid));
    ASSERT(mt_id_equal(rid, first->id));
    staging_budget = SIZE_MAX;
    ASSERT_EQ(MT_OK, mt_app_reload_config(app, path));
    ASSERT_EQ(500, cfg.groups[0]->priority);
    ASSERT(first == cfg.groups[0]->rules[0]);
    ASSERT(mt_dns_pipeline_snapshot_generation(p) != original_generation);
    edit.groups[0]->rules[0]->enable = false;
    ASSERT_EQ(MT_OK, mt_config_save_file(&edit, "0.8", path));
    staging_budget = sizeof(first);
    ASSERT_EQ(MT_ERR_LIMIT, mt_app_reload_config(app, path));
    ASSERT(mt_dns_pipeline_match_name(p, "a.test", &gid, &rid));
    staging_budget = SIZE_MAX;
    ASSERT_EQ(MT_OK, mt_app_reload_config(app, path));
    ASSERT(!mt_dns_pipeline_match_name(p, "a.test", &gid, &rid));
    mt_config_clear(&edit); mt_app_destroy(app); mt_config_clear(&cfg);
    mt_dns_pipeline_destroy(p); mt_cache_destroy(cache);
    ASSERT_EQ(0, unlink(path)); ASSERT_EQ(0, rmdir(dir)); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(compact_reload_under_pressure_requires_the_same_published_snapshot);
    RUN_TEST(reused_snapshot_does_not_pin_a_second_set_of_domain_rows);
    RUN_TEST(invalid_direct_routes_cannot_be_saved_or_applied);
    RUN_TEST(prepared_apply_keeps_original_objects_until_persistence_succeeds);
#ifdef MT_ENTWARE_KN
    RUN_TEST(guarded_reload_preserves_bindings_and_rolls_back_both_registries);
#endif
    RUN_TEST(failed_apply_restores_definitions_and_all_consumers);
    RUN_TEST(reload_overlay_normalizes_preserved_groups_and_clears_absent_subscriptions);
    RUN_TEST(reload_cardinality_matrix_keeps_config_and_runtime_consistent);
    RUN_TEST(reload_failure_matrix_restores_exact_old_runtime_flags);
    GREATEST_MAIN_END();
}
