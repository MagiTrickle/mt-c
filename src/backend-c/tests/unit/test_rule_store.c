#include "greatest.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "magitrickle/app.h"
#include "magitrickle/version.h"
#include "magitrickle/yamlio.h"

static const char magic[] = "\211MTCFG1\n";

static bool is_compact(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char buf[sizeof(magic) - 1];
    if (!fp) { return false; }
    bool valid = fread(buf, 1, sizeof(buf), fp) == sizeof(buf) && !memcmp(buf, magic, sizeof(buf));
    return fclose(fp) == 0 && valid;
}

TEST compact_retains_profiles_hosts_and_platform_settings(void)
{
    static const char text[] =
        "configVersion: 0.8\n"
#ifdef MT_ENTWARE_KN
        "app: {keeneticPolicy: {enabled: true, policyId: Policy0, mode: exclude}}\n"
#endif
        "profiles: [{id: vpn, name: VPN, interfaces: [tun0, tun1]}]\n"
        "groups: [{id: abcd0001, profile: vpn, rules: []}]\n"
        "subscriptions: [{id: abcd0002, profile: vpn, url: 'https://example.test/list'}]\n"
        "hosts:\n"
        "  groups:\n"
        "  - id: abcd0003\n    name: Hosts\n"
        "    rules: [{id: abcd0004, type: domain, rule: foo.test, address: 192.0.2.1}]\n"
        "  subscriptions:\n"
        "  - id: abcd0005\n    name: Sub\n    url: 'https://example.test/hosts'\n"
        "    rules: [{id: abcd0006, rule: foo.test, address: '2001:db8::1'}]\n"
        "    overrides: [{rule: hidden.test, address: '192.0.2.1', enable: false}]\n";
    char dir[] = "/tmp/mt-store-XXXXXX", path[128], linkpath[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    snprintf(linkpath, sizeof(linkpath), "%s/link", dir);
    mt_config_t cfg, reloaded;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_COMPACT));
    ASSERT_EQ(0, symlink(path, linkpath));
    ASSERT_EQ(MT_ERR_INVAL, mt_config_save_file(&cfg, MT_CONFIG_VERSION, linkpath));
    struct stat st;
    ASSERT_EQ(0, lstat(linkpath, &st));
    ASSERT(S_ISLNK(st.st_mode));
    ASSERT(is_compact(path));
    ASSERT_EQ(0, unlink(linkpath));
    ASSERT_EQ(0, mkfifo(linkpath, 0600));
    ASSERT_EQ(MT_ERR_INVAL, mt_config_save_file(&cfg, MT_CONFIG_VERSION, linkpath));
    ASSERT_EQ(0, lstat(linkpath, &st));
    ASSERT(S_ISFIFO(st.st_mode));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&reloaded));
    ASSERT_EQ(MT_OK, mt_config_load_file(&reloaded, path));
    ASSERT_EQ(1u, reloaded.n_profiles);
    ASSERT_STR_EQ("tun0", reloaded.groups[0]->iface);
    ASSERT_STR_EQ("vpn", reloaded.subscriptions[0]->profile);
#ifdef MT_ENTWARE_KN
    ASSERT(reloaded.app.keenetic_policy.enabled);
    ASSERT_STR_EQ("Policy0", reloaded.app.keenetic_policy.policy_id);
    ASSERT_EQ(MT_KN_POLICY_EXCLUDE, reloaded.app.keenetic_policy.mode);
#endif
    char *a, *b;
    size_t na, nb;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, MT_CONFIG_VERSION, &a, &na));
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&reloaded, MT_CONFIG_VERSION, &b, &nb));
    ASSERT(strstr(b, "hidden.test"));
    ASSERT_EQ(na, nb);
    ASSERT_EQ(0, memcmp(a, b, na));
    free(a);
    free(b);
    mt_config_clear(&reloaded);
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(linkpath));
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST compact_roundtrip_preserves_order_ids_flags_and_override_semantics(void)
{
    static const char text[] =
        "configVersion: 0.8\n"
        "groups:\n"
        "- id: aabbccdd\n  name: Group\n  enable: true\n  rules:\n"
        "  - {id: 'ff00aa00', type: domain, rule: 'MiXeD.Example', enable: true}\n"
        "  - {id: '01020304', type: regex, name: 'Ряд 🐈', rule: 'a\\.?b$'}\n"
        "  - {id: '01020305', type: 'extended', rule: \"a\\nb\", enable: false}\n"
        "  - {id: '01020306', type: '', rule: ''}\n"
        "- {id: '99665544', name: Empty, rules: []}\n"
        "subscriptions:\n"
        "- id: '10101010'\n  overrides: [{rule: sub.test, enable: false}]\n"
        "  rules: [{id: '12345678', type: domain, rule: sub.test, enable: true}]\n"
        "- id: '20202020'\n  overrides: []\n"
        "  rules: [{id: '00000000', type: regex, rule: second.test, enable: false}]\n"
        "- id: '30303030'\n"
        "  rules: [{id: '12345678', type: regex, rule: one.test, enable: false},"
        " {id: '11111111', type: domain, rule: one.test, enable: true}]\n";
    char dir[] = "/tmp/mt-store-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg, loaded;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_COMPACT));
    ASSERT(is_compact(path));
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0600, st.st_mode & 0777);
    ASSERT_EQ(MT_ERR_EXIST, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_YAML));
    ASSERT(is_compact(path));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    ASSERT_EQ(MT_OK, mt_config_load_replacement(&loaded, path, &cfg));
    ASSERT_EQ(2u, loaded.n_groups);
    ASSERT_EQ(3u, loaded.n_subscriptions);
    ASSERT_EQ(4u, loaded.groups[0]->n_rules);
    ASSERT_EQ(0u, loaded.groups[1]->n_rules);
    ASSERT(!loaded.subscriptions[0]->rules[0]->enable);
    ASSERT(loaded.subscriptions[1]->rules[0]->enable);
    ASSERT_STR_EQ("namespace", loaded.subscriptions[1]->rules[0]->type);
    ASSERT_EQ(2u, loaded.subscriptions[2]->n_rules);
    ASSERT(!loaded.subscriptions[2]->rules[0]->enable);
    ASSERT(!loaded.subscriptions[2]->rules[1]->enable);
    ASSERT_STR_EQ("regex", loaded.subscriptions[2]->rules[1]->type);
    ASSERT_EQ(0x11, loaded.subscriptions[2]->rules[1]->id.b[0]);
    ASSERT_STR_EQ("Ряд 🐈", loaded.groups[0]->rules[1]->name);
    ASSERT_STR_EQ("a\nb", loaded.groups[0]->rules[2]->rule);
    ASSERT_STR_EQ("extended", loaded.groups[0]->rules[2]->type);
    char *a, *b;
    size_t na, nb;
    /* A legacy cache without overrides materializes first-occurrence
     * overrides on its first save. Compare the two reloaded states. */
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, MT_CONFIG_VERSION, &a, &na));
    mt_config_clear(&cfg);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, a, na));
    free(a);
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, MT_CONFIG_VERSION, &a, &na));
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&loaded, MT_CONFIG_VERSION, &b, &nb));
    ASSERT_EQ(na, nb);
    ASSERT_EQ(0, memcmp(a, b, na));
    free(a);
    free(b);
    loaded.groups[0]->enable = false;
    ASSERT_EQ(MT_OK, mt_config_save_file(&loaded, MT_CONFIG_VERSION, path));
    ASSERT(is_compact(path));
    mt_config_clear(&loaded);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    ASSERT_EQ(MT_OK, mt_config_load_file(&loaded, path));
    ASSERT(!loaded.groups[0]->enable);
    mt_config_clear(&loaded);
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST compact_cache_detaches_only_changed_rows(void)
{
    static const char text[] =
        "configVersion: 0.8\n"
        "subscriptions:\n"
        "- id: '98765432'\n  overrides: []\n  rules:\n"
        "  - {id: '12345678', type: domain, rule: 'DOMAIN,one.test', enable: true}\n"
        "  - {id: '11223344', type: domain, rule: 'DOMAIN,two.test', enable: true}\n";
    char dir[] = "/tmp/mt-store-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_COMPACT));
    mt_config_clear(&cfg);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_file(&cfg, path));
    mt_subscription_t *src = cfg.subscriptions[0], *copy = mt_subscription_new();
    ASSERT(copy);
    ASSERT(src->rules[0]->inline_fields && src->rules[1]->inline_fields);
    ASSERT(src->rules[0]->type == src->rules[1]->type);
    ASSERT_EQ(MT_OK, mt_subscription_share_rules(copy, src));
    ASSERT_EQ(MT_OK, mt_subscription_override_set(copy, "DOMAIN,one.test", "namespace", 0));
    ASSERT_EQ(MT_OK, mt_subscription_restore_cached_rules(copy));
    ASSERT(src->rules[0] != copy->rules[0]);
    ASSERT(src->rules[1] == copy->rules[1]);
    ASSERT_STR_EQ("domain", src->rules[0]->type);
    ASSERT(src->rules[0]->enable);
    ASSERT(!copy->rules[0]->inline_fields && !copy->rules[0]->enable);
    ASSERT_STR_EQ("namespace", copy->rules[0]->type);
    mt_subscription_t *again = mt_subscription_new();
    ASSERT(again);
    ASSERT_EQ(MT_OK, mt_subscription_share_rules(again, copy));
    ASSERT_EQ(MT_OK, mt_subscription_overrides_copy(again, copy));
    ASSERT_EQ(MT_OK, mt_subscription_restore_cached_rules(again));
    ASSERT(again->rules[0] == copy->rules[0]);
    ASSERT_EQ(MT_OK, mt_subscription_override_set(again, "DOMAIN,one.test", NULL, 1));
    ASSERT_EQ(MT_OK, mt_subscription_restore_cached_rules(again));
    ASSERT(again->rules[0] != copy->rules[0]);
    ASSERT_STR_EQ("domain", again->rules[0]->type);
    ASSERT(again->rules[0]->enable && !copy->rules[0]->enable);
    ASSERT_STR_EQ("namespace", copy->rules[0]->type);
    mt_subscription_free(again);
    mt_config_clear(&cfg);
    ASSERT_EQ(MT_OK, mt_sub_rule_detach(&copy->rules[1]));
    ASSERT(!copy->rules[1]->inline_fields);
    ASSERT_EQ(MT_OK, mt_strset(&copy->rules[1]->type, "wildcard"));
    ASSERT_STR_EQ("DOMAIN,two.test", copy->rules[1]->rule);
    mt_subscription_free(copy);
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST compact_reload_only_retains_identical_records_in_the_same_panel(void)
{
    const char *text =
        "configVersion: 0.8\n"
        "groups:\n"
        "- id: '11111111'\n  rules:\n"
        "  - {id: '01010101', type: domain, rule: a.test, enable: true}\n"
        "  - {id: '02020202', type: domain, rule: b.test, enable: true}\n"
        "  - {id: '03030303', type: domain, rule: c.test, enable: true}\n"
        "  - {id: '04040404', type: domain, rule: d.test, enable: true}\n"
        "- id: '22222222'\n  rules: [{id: '05050505', type: domain, rule: e.test, enable: true}]\n"
        "subscriptions:\n"
        "- id: '33333333'\n  overrides: [{rule: 'DOMAIN,x.test', enable: false}]\n  rules:\n"
        "  - {id: '06060606', type: domain, rule: 'DOMAIN,x.test', enable: false}\n"
        "  - {id: '07070707', type: domain, rule: 'DOMAIN,y.test', enable: true}\n";
    char dir[] = "/tmp/mt-share-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t edit, active, next;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&edit));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&edit, text, strlen(text)));
    ASSERT_EQ(MT_OK, mt_config_export_file(&edit, "0.8", path, MT_CONFIG_COMPACT));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&active));
    ASSERT_EQ(MT_OK, mt_config_load_file(&active, path));
    mt_rule_t **old = active.groups[0]->rules;
    mt_sub_rule_t **cache = active.subscriptions[0]->rules;
    const char *types[] = { "domain", "domain", "namespace", "domain" };
    const char *names[] = { "", "changed", "", "" };
    const char *rules[] = { "a.test", "b.test", "c.test", "D.test" };
    for (size_t i = 1; i < 4; i++) {
        mt_rule_t *entry = mt_rule_new_fields(names[i], types[i], rules[i]);
        ASSERT(entry);
        entry->id = old[i]->id; entry->enable = true;
        mt_rule_free(edit.groups[0]->rules[i]);
        edit.groups[0]->rules[i] = entry;
    }
    edit.groups[1]->id.b[0]++;
    edit.subscriptions[0]->rules[1]->id.b[0]++;
    ASSERT_EQ(MT_OK, mt_config_save_file(&edit, "0.8", path));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&next));
    ASSERT_EQ(MT_OK, mt_config_load_replacement(&next, path, &active));
    ASSERT(old[0] == next.groups[0]->rules[0]);
    ASSERT_EQ(1u, old[0]->extra_refs);
    for (size_t i = 1; i < 4; i++) { ASSERT(old[i] != next.groups[0]->rules[i]); }
    ASSERT(active.groups[1]->rules[0] != next.groups[1]->rules[0]);
    ASSERT(cache[0] == next.subscriptions[0]->rules[0]);
    ASSERT(!cache[0]->enable);
    ASSERT(cache[1] != next.subscriptions[0]->rules[1]);
    mt_config_clear(&next);
    ASSERT_EQ(0u, old[0]->extra_refs);
    ASSERT_EQ(0u, cache[0]->extra_refs);
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0, truncate(path, st.st_size - 1));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&next));
    ASSERT_EQ(MT_ERR_PROTO, mt_config_load_replacement(&next, path, &active));
    mt_config_clear(&next);
    ASSERT_EQ(0u, old[0]->extra_refs);
    ASSERT_EQ(0u, cache[0]->extra_refs);
    ASSERT_EQ(MT_OK, mt_config_save_file(&edit, "0.8", path));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&next));
    ASSERT_EQ(MT_OK, mt_config_load_replacement(&next, path, &active));
    mt_config_clear(&active);
    ASSERT_STR_EQ("a.test", next.groups[0]->rules[0]->rule);
    ASSERT_STR_EQ("DOMAIN,x.test", next.subscriptions[0]->rules[0]->rule);
    mt_config_clear(&next);
    mt_config_clear(&edit);
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST compact_large_fields_truncation_and_failed_save_preserve_original(void)
{
    char dir[] = "/tmp/mt-store-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg, readback;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    mt_group_t *g = mt_group_new();
    ASSERT(g);
    ASSERT_EQ(MT_OK, mt_config_add_group(&cfg, g));
    g->enable = true;
    size_t len = 65536;
    char *str = malloc(len + 1);
    ASSERT(str);
    memset(str, 'a', len);
    str[len] = '\0';
    mt_rule_t *r = mt_rule_new_fields(str, str, str);
    ASSERT(r);
    ASSERT_EQ(MT_OK, mt_group_add_rule(g, r));
    cfg.app.http_web.host.port = 54321;
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_COMPACT));
    pid_t child = fork();
    ASSERT(child >= 0);
    if (!child) {
        struct rlimit limit = {16, 16};
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) { _exit(2); }
        cfg.app.http_web.host.port = 55555;
        _exit(mt_config_save_file(&cfg, MT_CONFIG_VERSION, path) == MT_OK ? 1 : 0);
    }
    int status;
    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&readback));
    ASSERT_EQ(MT_OK, mt_config_load_file(&readback, path));
    ASSERT_EQ(54321, readback.app.http_web.host.port);
    mt_rule_t *row = readback.groups[0]->rules[0];
    ASSERT_STR_EQ(str, row->name);
    ASSERT_STR_EQ(str, row->type);
    ASSERT_STR_EQ(str, row->rule);
    mt_config_clear(&readback);
    free(str);
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0, truncate(path, st.st_size - 3));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&readback));
    ASSERT_EQ(MT_ERR_PROTO, mt_config_load_replacement(&readback, path, &cfg));
    ASSERT_EQ(8080, readback.app.http_web.host.port);
    ASSERT_EQ(0u, readback.n_groups);
    ASSERT_EQ(54321, cfg.app.http_web.host.port);
    mt_config_clear(&readback);
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

typedef struct {
    const char *path;
    ino_t inode;
    unsigned calls;
    bool replaced;
} progress_t;

static void check_progress(void *ud)
{
    progress_t *p = ud;
    struct stat st;
    if (stat(p->path, &st) || st.st_ino != p->inode) { p->replaced = true; }
    p->calls++;
}

TEST checkpoint_services_io_without_exposing_a_partial_file(void)
{
    char dir[] = "/tmp/mt-checkpoint-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    mt_group_t *g = mt_group_new();
    ASSERT(g);
    ASSERT_EQ(MT_OK, mt_config_add_group(&cfg, g));
    char *name = malloc(131073);
    ASSERT(name);
    memset(name, 'q', 131072);
    name[131072] = 0;
    mt_rule_t *r = mt_rule_new_fields(name, "domain", "saved.example");
    free(name);
    ASSERT(r);
    r->id = (mt_id_t){{1, 2, 3, 4}};
    ASSERT_EQ(MT_OK, mt_group_add_rule(g, r));
    mt_cache_t *cache = mt_cache_create(0);
    ASSERT(cache);
    mt_app_deps_t deps = {.cfg = &cfg, .cache = cache};
    mt_app_t *app = mt_app_create(&deps);
    ASSERT(app);
    mt_config_format_t formats[] = {MT_CONFIG_YAML, MT_CONFIG_GZIP, MT_CONFIG_COMPACT};
    for (size_t i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {
        ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, formats[i]));
        for (int change = 0; change < 2; change++) {
            struct stat st;
            ASSERT_EQ(0, stat(path, &st));
            progress_t p = {.path = path, .inode = st.st_ino};
            if (change) { r->enable = !r->enable; }
            mt_app_set_save_progress(app, check_progress, &p);
            ASSERT_EQ(MT_OK, mt_app_save_config(app, path, MT_CONFIG_VERSION));
            ASSERT(p.calls >= 4 && !p.replaced);
            ASSERT_EQ(0, stat(path, &st));
            ASSERT((st.st_ino == p.inode) == (!change && formats[i] == MT_CONFIG_COMPACT));
            mt_config_t saved;
            ASSERT_EQ(MT_OK, mt_config_init_defaults(&saved));
            ASSERT_EQ(MT_OK, mt_config_load_file(&saved, path));
            ASSERT(saved.n_groups == 1 && saved.groups[0]->n_rules == 1);
            ASSERT_STR_EQ(r->name, saved.groups[0]->rules[0]->name);
            ASSERT_EQ(r->enable, saved.groups[0]->rules[0]->enable);
            mt_config_clear(&saved);
            p.calls = 0;
            ASSERT_EQ(MT_OK, mt_app_save_tentative_config(app, path, MT_CONFIG_VERSION));
            ASSERT_EQ(0u, p.calls);
            mt_app_set_save_progress(app, NULL, NULL);
        }
        ASSERT_EQ(0, unlink(path));
    }
    mt_app_destroy(app);
    mt_cache_destroy(cache);
    mt_config_clear(&cfg);
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST compact_save_compares_the_entire_decoded_stream_before_writing(void)
{
    char dir[] = "/tmp/mt-unchanged-XXXXXX", path[128], other[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    snprintf(other, sizeof(other), "%s/other", dir);
    const char *text = "configVersion: 0.8\ngroups: [{id: aabbccdd, name: g, rules: []}]\n"
        "subscriptions: [{id: abcdefab, overrides: [], rules: ["
        "{id: '12121212', type: domain, rule: old.test, enable: true}]}]\n";
    mt_config_t cfg, loaded;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&cfg, text, strlen(text)));
    char large[18001];
    memset(large, 'x', sizeof(large) - 1);
    large[sizeof(large) - 1] = '\0';
    mt_rule_t *rule = mt_rule_new_fields("crosses blocks", MT_RULE_DOMAIN, large);
    ASSERT(rule);
    ASSERT_EQ(MT_OK, mt_group_add_rule(cfg.groups[0], rule));
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_COMPACT));
    struct stat saved, after;
    ASSERT_EQ(0, stat(path, &saved));
    ASSERT_EQ(MT_OK, mt_config_save_file(&cfg, MT_CONFIG_VERSION, path));
    ASSERT_EQ(0, stat(path, &after));
    ASSERT_EQ(saved.st_ino, after.st_ino);
    /* A late difference after a long common prefix must be saved. */
    ASSERT_EQ(MT_OK, mt_sub_rule_detach(&cfg.subscriptions[0]->rules[0]));
    cfg.subscriptions[0]->rules[0]->id.b[2] = 0xa7;
    ASSERT_EQ(MT_OK, mt_config_save_file(&cfg, MT_CONFIG_VERSION, path));
    ASSERT_EQ(0, stat(path, &after));
    ASSERT(saved.st_ino != after.st_ino);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    ASSERT_EQ(MT_OK, mt_config_load_file(&loaded, path));
    ASSERT_EQ(0xa7, loaded.subscriptions[0]->rules[0]->id.b[2]);
    mt_config_clear(&loaded);

    /* An intact payload with a broken trailer, trailing bytes or a second
     * name must not be treated as an unchanged private file. */
    for (unsigned i = 0; i < 4; i++) {
        ASSERT_EQ(0, stat(path, &saved));
        if (i == 0) { ASSERT_EQ(0, truncate(path, saved.st_size - 1)); }
        if (i == 1) {
            FILE *fp = fopen(path, "ab"); ASSERT(fp);
            ASSERT_EQ('x', fputc('x', fp));
            ASSERT_EQ(0, fclose(fp));
        }
        if (i == 2) { ASSERT_EQ(0, link(path, other)); }
        if (i == 3) { ASSERT_EQ(0, chmod(path, 0644)); }
        ASSERT_EQ(MT_OK, mt_config_save_file(&cfg, MT_CONFIG_VERSION, path));
        ASSERT_EQ(0, stat(path, &after));
        ASSERT(saved.st_ino != after.st_ino);
        ASSERT_EQ(0600, after.st_mode & 0777);
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
        ASSERT_EQ(MT_OK, mt_config_load_file(&loaded, path));
        mt_config_clear(&loaded);
    }
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(other));
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST compact_noop_and_existing_export_do_not_need_free_space(void)
{
    char dir[] = "/tmp/mt-noop-XXXXXX", path[128], link_path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    snprintf(link_path, sizeof(link_path), "%s/link", dir);
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_COMPACT));
    ASSERT_EQ(0, symlink("missing", link_path));
    pid_t child = fork();
    ASSERT(child >= 0);
    if (!child) {
        struct rlimit limit = {0, 0};
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) { _exit(2); }
        if (mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_YAML) != MT_ERR_EXIST) { _exit(3); }
        if (mt_config_export_file(&cfg, MT_CONFIG_VERSION, link_path, MT_CONFIG_COMPACT) != MT_ERR_EXIST) { _exit(4); }
        if (mt_config_save_file(&cfg, MT_CONFIG_VERSION, path) != MT_OK) { _exit(5); }
        cfg.app.http_web.host.port++;
        _exit(mt_config_save_file(&cfg, MT_CONFIG_VERSION, path) == MT_OK ? 6 : 0);
    }
    int status;
    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT(WIFEXITED(status));
    ASSERT_EQ(0, WEXITSTATUS(status));
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(link_path));
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST large_id_check_covers_zero_repeated_halves_and_bucket_boundaries(void)
{
    const size_t n = 131073;
    mt_rule_t *rows = calloc(n, sizeof(*rows));
    mt_rule_t **pointers = calloc(n, sizeof(*pointers));
    ASSERT(rows && pointers);
    mt_group_t g = {.rules = pointers, .n_rules = n};
    for (size_t i = 0; i < n; i++) {
        uint32_t key = (uint32_t)i;
        memcpy(rows[i].id.b, &key, sizeof(key));
        pointers[i] = &rows[i];
    }
    ASSERT_EQ(MT_OK, mt_group_check_rule_ids(&g));
    rows[n - 1].id = rows[0].id;
    ASSERT_EQ(MT_ERR_EXIST, mt_group_check_rule_ids(&g));
    for (size_t i = 0; i < n; i++) {
        uint32_t key = UINT32_MAX - (uint32_t)i * UINT32_C(2654435761);
        memcpy(rows[i].id.b, &key, sizeof(key));
    }
    ASSERT_EQ(MT_OK, mt_group_check_rule_ids(&g));
    rows[65536].id = rows[0].id;
    g.n_rules = 65536;
    ASSERT_EQ(MT_OK, mt_group_check_rule_ids(&g));
    g.n_rules++;
    ASSERT_EQ(MT_ERR_EXIST, mt_group_check_rule_ids(&g));
    g.n_rules = n;
    rows[65536].id = rows[n - 1].id;
    ASSERT_EQ(MT_ERR_EXIST, mt_group_check_rule_ids(&g));
    free(pointers);
    free(rows);
    PASS();
}

static bool put_text(const char *path, const char *text)
{
    FILE *out = fopen(path, "wb");
    if (!out) { return false; }
    bool ok = fputs(text, out) >= 0;
    return fclose(out) == 0 && ok;
}

TEST missing_profile_is_not_a_missing_configuration_file(void)
{
    char dir[] = "/tmp/mt-store-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    const char *inputs[] = {
        "configVersion: 0.8\ngroups: [{id: abcd0001, profile: missing}]\n",
        "configVersion: 0.8\nsubscriptions: [{id: abcd0002, profile: missing}]\n"
    };
    for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
        mt_config_t cfg;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        ASSERT_EQ(MT_ERR_NOENT, mt_config_load_file(&cfg, path));
        ASSERT(put_text(path, inputs[i]));
        ASSERT_EQ(MT_ERR_INVAL, mt_config_load_file(&cfg, path));
        mt_config_clear(&cfg);
        ASSERT_EQ(0, unlink(path));
    }
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST separate_compact_file_preserves_the_package_conffile(void)
{
    char dir[] = "/tmp/mt-store-XXXXXX", marker[128], data[128], copy[128];
    ASSERT(mkdtemp(dir));
    snprintf(marker, sizeof(marker), "%s/config.yaml", dir);
    snprintf(data, sizeof(data), "%s/config.mtc", dir);
    snprintf(copy, sizeof(copy), "%s/export.yaml", dir);
    const char *ref = "@config.mtc\n";
    mt_config_t cfg, loaded;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    cfg.app.http_web.host.port = 12345;
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, data, MT_CONFIG_COMPACT));
    ASSERT(put_text(marker, ref));
    struct stat original, before, after;
    ASSERT_EQ(0, stat(marker, &original));
    ASSERT_EQ(0, stat(data, &before));
    ASSERT_EQ(MT_OK, mt_config_load_file(&loaded, marker));
    ASSERT_EQ(12345, loaded.app.http_web.host.port);
    ASSERT_EQ(MT_OK, mt_config_save_file(&cfg, MT_CONFIG_VERSION, marker));
    ASSERT_EQ(0, stat(data, &after));
    ASSERT_EQ(before.st_ino, after.st_ino);
    cfg.app.http_web.host.port = 54321;
    ASSERT_EQ(MT_OK, mt_config_save_file(&cfg, MT_CONFIG_VERSION, marker));
    ASSERT_EQ(0, stat(data, &after));
    ASSERT(before.st_ino != after.st_ino);
    ASSERT(is_compact(data));
    ASSERT_EQ(MT_OK, mt_config_load_for_reload(&loaded, marker, &cfg, NULL));
    ASSERT_EQ(54321, loaded.app.http_web.host.port);
    ASSERT_EQ(MT_ERR_EXIST, mt_config_export_file(&cfg, MT_CONFIG_VERSION, marker, MT_CONFIG_YAML));
    ASSERT_EQ(MT_OK, mt_config_convert_file(marker, MT_CONFIG_VERSION, copy, MT_CONFIG_YAML));
    ASSERT_EQ(MT_OK, mt_config_load_file(&loaded, copy));
    ASSERT_EQ(54321, loaded.app.http_web.host.port);
    ASSERT_EQ(0, stat(marker, &after));
    ASSERT_EQ(original.st_ino, after.st_ino);
    ASSERT_EQ((off_t)strlen(ref), after.st_size);
    ASSERT_EQ(0, unlink(copy));
    ASSERT_EQ(0, unlink(data));
    ASSERT_EQ(0, unlink(marker));
    ASSERT_EQ(0, rmdir(dir));
    mt_config_clear(&loaded);
    mt_config_clear(&cfg);
    PASS();
}

TEST separate_compact_file_has_one_fixed_regular_target(void)
{
    char dir[] = "/tmp/mt-store-XXXXXX", marker[128], data[128], other[128];
    ASSERT(mkdtemp(dir));
    snprintf(marker, sizeof(marker), "%s/config.yaml", dir);
    snprintf(data, sizeof(data), "%s/config.mtc", dir);
    snprintf(other, sizeof(other), "%s/other", dir);
    const char *ref = "@config.mtc\n";
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    cfg.app.http_web.host.port = 45678;
    ASSERT(put_text(marker, ref));
    ASSERT(mt_config_load_buffer(&cfg, ref, strlen(ref)) != MT_OK);
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, other, MT_CONFIG_COMPACT));
    for (int i = 0; i < 5; i++) {
        if (i == 1) { ASSERT(put_text(data, "groups: []\n")); }
        if (i == 2) { ASSERT(put_text(data, ref)); }
        if (i == 3) { ASSERT_EQ(0, symlink(other, data)); }
        if (i == 4) { ASSERT_EQ(0, mkfifo(data, 0600)); }
        mt_err_t err = mt_config_load_file(&cfg, marker);
        ASSERT(err != MT_OK && err != MT_ERR_NOENT);
        ASSERT(mt_config_save_file(&cfg, MT_CONFIG_VERSION, marker) != MT_OK);
        ASSERT_EQ(45678, cfg.app.http_web.host.port);
        if (i) { ASSERT_EQ(0, unlink(data)); }
    }
    ASSERT_EQ(0, rename(other, data));
    const char *invalid[] = {"@other\n", "@../config.mtc\n", "@config.mtc", "@config.mtc\nextra"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        ASSERT(put_text(marker, invalid[i]));
        ASSERT(mt_config_load_file(&cfg, marker) != MT_OK);
        ASSERT(mt_config_save_file(&cfg, MT_CONFIG_VERSION, marker) != MT_OK);
    }
    ASSERT(put_text(other, ref));
    ASSERT(mt_config_load_file(&cfg, other) != MT_OK);
    ASSERT_EQ(0, unlink(marker));
    ASSERT_EQ(0, symlink(other, marker));
    ASSERT(mt_config_load_file(&cfg, marker) != MT_OK);
    ASSERT_EQ(0, unlink(marker));
    ASSERT_EQ(0, unlink(other));
    ASSERT_EQ(0, unlink(data));
    ASSERT_EQ(0, rmdir(dir));
    mt_config_clear(&cfg);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(compact_retains_profiles_hosts_and_platform_settings);
    RUN_TEST(compact_cache_detaches_only_changed_rows);
    RUN_TEST(compact_reload_only_retains_identical_records_in_the_same_panel);
    RUN_TEST(large_id_check_covers_zero_repeated_halves_and_bucket_boundaries);
    RUN_TEST(compact_roundtrip_preserves_order_ids_flags_and_override_semantics);
    RUN_TEST(compact_large_fields_truncation_and_failed_save_preserve_original);
    RUN_TEST(compact_save_compares_the_entire_decoded_stream_before_writing);
    RUN_TEST(checkpoint_services_io_without_exposing_a_partial_file);
    RUN_TEST(compact_noop_and_existing_export_do_not_need_free_space);
    RUN_TEST(missing_profile_is_not_a_missing_configuration_file);
    RUN_TEST(separate_compact_file_preserves_the_package_conffile);
    RUN_TEST(separate_compact_file_has_one_fixed_regular_target);
    GREATEST_MAIN_END();
}
