#include "greatest.h"
#include "fake_iptables.h"
#include "magitrickle/app.h"
#include "magitrickle/dns_queue_rules.h"

#include <stdlib.h>
#include <string.h>

static mt_ipt_t *engine(mt_ipt_proto_t proto, mt_fake_ipt_t **fake) {
    *fake = mt_fake_ipt_new(proto);
    if (!*fake) { return NULL; }
    (void)mt_fake_ipt_set_initial_rules(*fake, "mangle", "POSTROUTING", NULL, NULL, 0);
    return mt_ipt_new(mt_fake_ipt_as_executable(*fake));
}

static bool rule_is(const mt_ipt_rule_t *r, const char *const *parts, size_t count) {
    if (!r || r->n_parts != count) { return false; }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(r->parts[i], parts[i])) { return false; }
    }
    return true;
}

TEST installs_udp_tcp_reply_observer_for_both_families(void) {
    mt_fake_ipt_t *f4, *f6;
    mt_ipt_t *i4 = engine(MT_IPT_PROTO_IPV4, &f4);
    mt_ipt_t *i6 = engine(MT_IPT_PROTO_IPV6, &f6);
    ASSERT(i4 && i6);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("TEST_", 0, i4, i6);
    ASSERT(q);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    mt_fake_ipt_t *fakes[] = {f4, f6};
    const char *loopback[] = {"-o", "lo", "-j", "RETURN"};
    const char *udp[] = {"-p", "udp", "--sport", "53", "-j", "NFQUEUE",
                        "--queue-num", "0", "--queue-bypass"};
    const char *tcp[] = {"-p", "tcp", "--sport", "53", "-j", "NFQUEUE",
                        "--queue-num", "0", "--queue-bypass"};
    const char *udp_original[] = {"-p", "udp", "-m", "conntrack", "--ctdir", "REPLY",
                                 "--ctorigdstport", "53", "-j", "NFQUEUE",
                                 "--queue-num", "0", "--queue-bypass"};
    const char *tcp_original[] = {"-p", "tcp", "-m", "conntrack", "--ctdir", "REPLY",
                                 "--ctorigdstport", "53", "-j", "NFQUEUE",
                                 "--queue-num", "0", "--queue-bypass"};
    const char *jump[] = {"-j", "TEST_DNSQ"};
    for (size_t i = 0; i < 2; i++) {
        mt_ipt_rule_t *const *rules; size_t n;
        ASSERT(mt_fake_ipt_get_rules(fakes[i], "mangle", "TEST_DNSQ", &rules, &n));
        ASSERT_EQ(5, n);
        ASSERT(rule_is(rules[0], loopback, 4));
        ASSERT(rule_is(rules[1], udp, 9));
        ASSERT(rule_is(rules[2], tcp, 9));
        ASSERT(rule_is(rules[3], udp_original, 13));
        ASSERT(rule_is(rules[4], tcp_original, 13));
        ASSERT(mt_fake_ipt_get_rules(fakes[i], "mangle", "POSTROUTING", &rules, &n));
        ASSERT_EQ(1, n);
        ASSERT(rule_is(rules[0], jump, 2));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(fakes[i], "nat", "TEST_DNSOR"));
    }
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f4, "mangle", "TEST_DNSQ"));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f6, "mangle", "TEST_DNSQ"));
    mt_dns_queue_rules_free(q); mt_ipt_free(i4); mt_ipt_free(i6);
    PASS();
}

/* Preserve the production save/compile/restore path while simulating only
 * a target's optional match support and explicit subprocess failures. */
struct rejecting_executable {
    mt_ipt_executable_t base;
    mt_ipt_executable_t *inner;
    bool reject_conntrack;
    bool last_unavailable;
    mt_err_t save_error;
    mt_err_t install_error;
    mt_err_t fallback_error;
    unsigned original_attempts;
    unsigned source_attempts;
};
static mt_err_t rejecting_save(mt_ipt_executable_t *self, uint8_t **out, size_t *len) {
    struct rejecting_executable *e = (struct rejecting_executable *)self;
    if (e->save_error != MT_OK) { return e->save_error; }
    return e->inner->ops->save(e->inner, out, len);
}
static mt_err_t rejecting_restore(mt_ipt_executable_t *self, const uint8_t *data, size_t len) {
    struct rejecting_executable *e = (struct rejecting_executable *)self;
    char *transcript = strndup((const char *)data, len);
    if (!transcript) { return MT_ERR_NOMEM; }
    bool original = strstr(transcript, "--ctorigdstport 53") != NULL;
    bool source = strstr(transcript, "--sport 53") != NULL;
    free(transcript);
    e->last_unavailable = false;
    if (original) {
        e->original_attempts++;
        if (e->install_error != MT_OK) { return e->install_error; }
        if (e->reject_conntrack) { e->last_unavailable = true; return MT_ERR_AGAIN; }
    } else if (source) {
        e->source_attempts++;
        if (e->fallback_error != MT_OK) { return e->fallback_error; }
    }
    return e->inner->ops->restore(e->inner, data, len);
}
static mt_ipt_proto_t rejecting_proto(mt_ipt_executable_t *self) {
    struct rejecting_executable *e = (struct rejecting_executable *)self;
    return e->inner->ops->proto(e->inner);
}
static void rejecting_destroy(mt_ipt_executable_t *self) {
    struct rejecting_executable *e = (struct rejecting_executable *)self;
    mt_ipt_executable_free(e->inner); free(e);
}
static bool rejecting_unavailable(mt_ipt_executable_t *self) {
    return ((struct rejecting_executable *)self)->last_unavailable;
}
static const mt_ipt_executable_ops_t rejecting_ops = {
    .save = rejecting_save, .restore = rejecting_restore, .proto = rejecting_proto,
    .destroy = rejecting_destroy, .conntrack_unavailable = rejecting_unavailable,
};
static mt_ipt_t *rejecting_engine(mt_ipt_proto_t proto, mt_fake_ipt_t **fake,
                                 struct rejecting_executable **executable) {
    *fake = mt_fake_ipt_new(proto);
    if (!*fake) { return NULL; }
    (void)mt_fake_ipt_set_initial_rules(*fake, "mangle", "POSTROUTING", NULL, NULL, 0);
    *executable = calloc(1, sizeof(**executable));
    if (!*executable) { mt_ipt_executable_free(mt_fake_ipt_as_executable(*fake)); return NULL; }
    (*executable)->base.ops = &rejecting_ops;
    (*executable)->inner = mt_fake_ipt_as_executable(*fake);
    return mt_ipt_new(&(*executable)->base);
}

TEST missing_conntrack_falls_back_per_family_and_survives_rebuild(void) {
    for (unsigned mask = 1; mask < 4; mask++) {
        mt_fake_ipt_t *fake[2];
        struct rejecting_executable *exe[2];
        mt_ipt_t *ipt[2] = {
            rejecting_engine(MT_IPT_PROTO_IPV4, &fake[0], &exe[0]),
            rejecting_engine(MT_IPT_PROTO_IPV6, &fake[1], &exe[1]),
        };
        ASSERT(ipt[0] && ipt[1]);
        exe[0]->reject_conntrack = (mask & 1u) != 0;
        exe[1]->reject_conntrack = (mask & 2u) != 0;
        mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, ipt[0], ipt[1]); ASSERT(q);
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
        for (unsigned i = 0; i < 2; i++) {
            ASSERT_EQ(1u, exe[i]->original_attempts);
            ASSERT_EQ(exe[i]->reject_conntrack ? 1u : 0u, exe[i]->source_attempts);
            ASSERT_FALSE(mt_ipt_conntrack_unavailable(ipt[i]));
        }
        for (unsigned pass = 0; pass < 3; pass++) {
            for (unsigned i = 0; i < 2; i++) {
                mt_ipt_rule_t *const *rules; size_t n;
                ASSERT(mt_fake_ipt_get_rules(fake[i], "mangle", "MT_DNSQ", &rules, &n));
                ASSERT_EQ(exe[i]->reject_conntrack ? 3u : 5u, n);
                ASSERT_STR_EQ("udp", rules[1]->parts[1]);
                ASSERT_STR_EQ("tcp", rules[2]->parts[1]);
                ASSERT_STR_EQ("--sport", rules[1]->parts[2]);
                ASSERT_STR_EQ("--sport", rules[2]->parts[2]);
                mt_ipt_reset_staged(ipt[i]);
                mt_fake_ipt_reset(fake[i]);
                ASSERT_EQ(MT_OK, mt_fake_ipt_set_initial_rules(fake[i], "mangle", "POSTROUTING", NULL, NULL, 0));
            }
            ASSERT_EQ(MT_OK, mt_dns_queue_rules_prepare_iptables(q));
            ASSERT_EQ(MT_OK, mt_ipt_commit_reconcile(ipt[0], "MT_"));
            ASSERT_EQ(MT_OK, mt_ipt_commit_reconcile(ipt[1], "MT_"));
        }
        for (unsigned i = 0; i < 2; i++) {
            ASSERT_EQ(exe[i]->reject_conntrack ? 1u : 4u, exe[i]->original_attempts);
            exe[i]->reject_conntrack = false;
        }
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(fake[0], "mangle", "MT_DNSQ"));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(fake[1], "mangle", "MT_DNSQ"));
        /* A fresh enable probes again; an installed module can add coverage. */
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
        for (unsigned i = 0; i < 2; i++) {
            mt_ipt_rule_t *const *rules; size_t n;
            ASSERT(mt_fake_ipt_get_rules(fake[i], "mangle", "MT_DNSQ", &rules, &n));
            ASSERT_EQ(5u, n);
        }
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
        mt_dns_queue_rules_free(q); mt_ipt_free(ipt[0]); mt_ipt_free(ipt[1]);
    }
    PASS();
}

TEST unrelated_restore_failure_never_downgrades_and_cleans_first_family(void) {
    const mt_err_t errors[] = {MT_ERR_IO, MT_ERR_AGAIN, MT_ERR_CANCELED};
    for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        mt_fake_ipt_t *f4, *f6;
        struct rejecting_executable *e6;
        mt_ipt_t *i4 = engine(MT_IPT_PROTO_IPV4, &f4);
        mt_ipt_t *i6 = rejecting_engine(MT_IPT_PROTO_IPV6, &f6, &e6);
        ASSERT(i4 && i6); e6->install_error = errors[i];
        mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, i4, i6); ASSERT(q);
        ASSERT_EQ(errors[i], mt_dns_queue_rules_enable(q));
        ASSERT_EQ(1u, e6->original_attempts); ASSERT_EQ(0u, e6->source_attempts);
        ASSERT_FALSE(mt_fake_ipt_chain_exists(f4, "mangle", "MT_DNSQ"));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(f6, "mangle", "MT_DNSQ"));
        e6->install_error = MT_OK;
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
        mt_dns_queue_rules_free(q); mt_ipt_free(i4); mt_ipt_free(i6);
    }
    PASS();
}

TEST failed_fallback_is_surfaced_and_cleans_first_family(void) {
    mt_fake_ipt_t *f4, *f6;
    struct rejecting_executable *e6;
    mt_ipt_t *i4 = engine(MT_IPT_PROTO_IPV4, &f4);
    mt_ipt_t *i6 = rejecting_engine(MT_IPT_PROTO_IPV6, &f6, &e6);
    ASSERT(i4 && i6); e6->reject_conntrack = true; e6->fallback_error = MT_ERR_IO;
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, i4, i6); ASSERT(q);
    ASSERT_EQ(MT_ERR_IO, mt_dns_queue_rules_enable(q));
    ASSERT_EQ(1u, e6->original_attempts); ASSERT_EQ(1u, e6->source_attempts);
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f4, "mangle", "MT_DNSQ"));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f6, "mangle", "MT_DNSQ"));
    mt_dns_queue_rules_free(q); mt_ipt_free(i4); mt_ipt_free(i6); PASS();
}

TEST early_commit_failure_clears_previous_optional_match_diagnostic(void) {
    mt_fake_ipt_t *fake;
    struct rejecting_executable *exe;
    mt_ipt_t *ipt = rejecting_engine(MT_IPT_PROTO_IPV4, &fake, &exe); ASSERT(ipt);
    const char *rule[] = {"-p", "udp", "-m", "conntrack", "--ctorigdstport", "53", "-j", "RETURN"};
    ASSERT_EQ(MT_OK, mt_ipt_register_chain_override(ipt, "mangle", "TEST"));
    ASSERT_EQ(MT_OK, mt_ipt_append(ipt, "mangle", "TEST", rule, 8));
    exe->reject_conntrack = true;
    ASSERT_EQ(MT_ERR_AGAIN, mt_ipt_commit(ipt)); ASSERT(mt_ipt_conntrack_unavailable(ipt));
    exe->save_error = MT_ERR_IO;
    ASSERT_EQ(MT_ERR_IO, mt_ipt_commit(ipt)); ASSERT_FALSE(mt_ipt_conntrack_unavailable(ipt));
    exe->save_error = MT_OK;
    ASSERT_EQ(MT_ERR_AGAIN, mt_ipt_commit(ipt)); ASSERT(mt_ipt_conntrack_unavailable(ipt));
    mt_ipt_reset_staged(ipt);
    ASSERT_EQ(MT_OK, mt_ipt_commit(ipt)); ASSERT_FALSE(mt_ipt_conntrack_unavailable(ipt));
    mt_ipt_free(ipt); PASS();
}

TEST observer_moves_after_foreign_rules_and_deduplicates(void) {
    mt_fake_ipt_t *fake;
    mt_ipt_t *ipt = engine(MT_IPT_PROTO_IPV4, &fake);
    ASSERT(ipt);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 65535, ipt, NULL);
    ASSERT(q);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    const char *a[] = {"-j", "MARK", "--set-mark", "17"};
    const char *b[] = {"-m", "mark", "--mark", "17", "-j", "RETURN"};
    const char *jump[] = {"-j", "MT_DNSQ"};
    const char *const *changed[] = {jump, a, jump, b};
    size_t lengths[] = {2, 4, 2, 6};
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_initial_rules(fake, "mangle", "POSTROUTING", changed, lengths, 4));
    for (size_t pass = 0; pass < 3; pass++) {
        ASSERT_EQ(MT_OK, mt_dns_queue_rules_prepare_iptables(q));
        ASSERT_EQ(MT_OK, mt_ipt_commit(ipt));
        mt_ipt_rule_t *const *rules; size_t n;
        ASSERT(mt_fake_ipt_get_rules(fake, "mangle", "POSTROUTING", &rules, &n));
        ASSERT_EQ(3, n);
        ASSERT(rule_is(rules[0], a, 4)); ASSERT(rule_is(rules[1], b, 6));
        ASSERT(rule_is(rules[2], jump, 2));
    }
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    mt_ipt_rule_t *const *remaining; size_t n;
    ASSERT(mt_fake_ipt_get_rules(fake, "mangle", "POSTROUTING", &remaining, &n));
    ASSERT_EQ(2, n); ASSERT(rule_is(remaining[0], a, 4)); ASSERT(rule_is(remaining[1], b, 6));
    mt_dns_queue_rules_free(q); mt_ipt_free(ipt);
    PASS();
}

TEST drop_policy_refuses_enable_and_reverts_first_family(void) {
    mt_fake_ipt_t *f4, *f6;
    mt_ipt_t *i4 = engine(MT_IPT_PROTO_IPV4, &f4);
    mt_ipt_t *i6 = engine(MT_IPT_PROTO_IPV6, &f6);
    ASSERT(i4 && i6);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(f6, "mangle", "POSTROUTING", false));
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, i4, i6);
    ASSERT(q);
    ASSERT_EQ(MT_ERR_STATE, mt_dns_queue_rules_enable(q));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f4, "mangle", "MT_DNSQ"));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(f6, "mangle", "MT_DNSQ"));
    mt_ipt_rules_snapshot_t *snapshot;
    ASSERT_EQ(MT_OK, mt_ipt_get_current_rules(i6, &snapshot));
    const mt_ipt_table_rules_t *table = mt_ipt_rules_snapshot_find_table(snapshot, "mangle");
    ASSERT(table);
    ASSERT_FALSE(mt_ipt_table_rules_find_chain(table, "POSTROUTING")->accepts_by_default);
    mt_ipt_rules_snapshot_free(snapshot);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(f6, "mangle", "POSTROUTING", true));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(f6, "mangle", "POSTROUTING", false));
    ASSERT_EQ(MT_ERR_STATE, mt_ipt_commit(i6));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    mt_dns_queue_rules_free(q); mt_ipt_free(i4); mt_ipt_free(i6);
    PASS();
}

TEST firmware_reconciliation_restores_enabled_queue(void) {
    mt_fake_ipt_t *fake;
    mt_ipt_t *ipt = engine(MT_IPT_PROTO_IPV4, &fake);
    ASSERT(ipt);
    mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    mt_cache_t *cache = mt_cache_create(0); ASSERT(cache);
    mt_app_deps_t deps = {.cfg = &cfg, .cache = cache, .ipt4 = ipt};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, ipt, NULL); ASSERT(q);
    mt_app_set_dns_queue_rules(app, q);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q));
    mt_fake_ipt_reset(fake);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_initial_rules(fake, "mangle", "POSTROUTING", NULL, NULL, 0));
    ASSERT_EQ(MT_OK, mt_app_rebuild_netfilter(app, NULL));
    ASSERT(mt_fake_ipt_chain_exists(fake, "mangle", "MT_DNSQ"));
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_EQ(MT_OK, mt_app_rebuild_netfilter(app, NULL));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(fake, "mangle", "MT_DNSQ"));
    mt_app_destroy(app); mt_dns_queue_rules_free(q); mt_ipt_free(ipt);
    mt_cache_destroy(cache); mt_config_clear(&cfg);
    PASS();
}

struct policy_notice {
    unsigned calls;
    mt_err_t error;
    mt_fake_ipt_t *fake;
    bool observer_present;
};
static void policy_notice(mt_err_t error, void *ud) {
    struct policy_notice *notice = ud;
    notice->calls++; notice->error = error;
    notice->observer_present = mt_fake_ipt_chain_exists(notice->fake, "mangle", "MT_DNSQ");
}

TEST changed_policy_notifies_without_recursive_engine_mutation(void) {
    mt_fake_ipt_t *fake;
    mt_ipt_t *ipt = engine(MT_IPT_PROTO_IPV4, &fake); ASSERT(ipt);
    mt_dns_queue_rules_t *q = mt_dns_queue_rules_new("MT_", 3553, ipt, NULL); ASSERT(q);
    struct policy_notice notice = {.fake = fake};
    mt_dns_queue_rules_set_error_callback(q, policy_notice, &notice);
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_enable(q)); ASSERT_EQ(0U, notice.calls);
    ASSERT_EQ(MT_OK, mt_fake_ipt_set_default_policy(fake, "mangle", "POSTROUTING", false));
    ASSERT_EQ(MT_ERR_STATE, mt_ipt_commit(ipt));
    ASSERT_EQ(1U, notice.calls); ASSERT_EQ(MT_ERR_STATE, notice.error); ASSERT(notice.observer_present);
    /* The daemon responds to that notification outside the commit by removing
     * rules before closing the listener. Cleanup must work with DROP policy. */
    ASSERT_EQ(MT_OK, mt_dns_queue_rules_disable(q));
    ASSERT_FALSE(mt_fake_ipt_chain_exists(fake, "mangle", "MT_DNSQ"));
    ASSERT_EQ(1U, notice.calls);
    mt_dns_queue_rules_free(q); mt_ipt_free(ipt); PASS();
}

SUITE(dns_queue_rules) {
    RUN_TEST(installs_udp_tcp_reply_observer_for_both_families);
    RUN_TEST(missing_conntrack_falls_back_per_family_and_survives_rebuild);
    RUN_TEST(unrelated_restore_failure_never_downgrades_and_cleans_first_family);
    RUN_TEST(failed_fallback_is_surfaced_and_cleans_first_family);
    RUN_TEST(early_commit_failure_clears_previous_optional_match_diagnostic);
    RUN_TEST(observer_moves_after_foreign_rules_and_deduplicates);
    RUN_TEST(drop_policy_refuses_enable_and_reverts_first_family);
    RUN_TEST(firmware_reconciliation_restores_enabled_queue);
    RUN_TEST(changed_policy_notifies_without_recursive_engine_mutation);
}
GREATEST_MAIN_DEFS();
int main(int argc, char **argv) { GREATEST_MAIN_BEGIN(); RUN_SUITE(dns_queue_rules); GREATEST_MAIN_END(); }
