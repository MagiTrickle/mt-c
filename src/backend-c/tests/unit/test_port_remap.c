#include "greatest.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <stdlib.h>
#include <string.h>

#include "fake_iptables.h"
#include "magitrickle/app.h"
#include "magitrickle/cancel.h"
#include "magitrickle/netfilter_cleaner.h"
#include "magitrickle/port_remap.h"

/* Only the address-enumeration boundary is replaced. Tests exercise the
 * production policy gate without depending on this host's netlink access. */
int __wrap_getifaddrs(struct ifaddrs **out);
void __wrap_freeifaddrs(struct ifaddrs *addresses);
int __wrap_getifaddrs(struct ifaddrs **out) {
    static struct sockaddr_in local4;
    static struct sockaddr_in6 local6;
    static struct sockaddr_in mask4;
    static struct sockaddr_in6 mask6;
    static struct ifaddrs addresses[2];
    local4.sin_family = AF_INET; local6.sin6_family = AF_INET6;
    if (inet_pton(AF_INET, "192.0.2.1", &local4.sin_addr) != 1 ||
        inet_pton(AF_INET6, "2001:db8::1", &local6.sin6_addr) != 1) { return -1; }
    mask4.sin_family = AF_INET; mask6.sin6_family = AF_INET6;
    memset(&mask4.sin_addr, 0xff, 3);
    memset(&mask6.sin6_addr, 0xff, 8);
    addresses[0].ifa_name = "br0"; addresses[1].ifa_name = "br0";
    addresses[0].ifa_netmask = (struct sockaddr *)&mask4;
    addresses[1].ifa_netmask = (struct sockaddr *)&mask6;
    addresses[0].ifa_addr = (struct sockaddr *)&local4;
    addresses[0].ifa_next = &addresses[1];
    addresses[1].ifa_addr = (struct sockaddr *)&local6;
    *out = addresses;
    return 0;
}
void __wrap_freeifaddrs(struct ifaddrs *addresses) { (void)addresses; }

typedef struct fixture {
    mt_fake_ipt_t *fake[2];
    mt_ipt_t *ipt[2];
    mt_port_remap_t *remap;
} fixture_t;

static bool fixture_start(fixture_t *f) {
    memset(f, 0, sizeof(*f));
    for (size_t i = 0; i < 2; i++) {
        f->fake[i] = mt_fake_ipt_new(i ? MT_IPT_PROTO_IPV6 : MT_IPT_PROTO_IPV4);
        f->ipt[i] = mt_ipt_new(mt_fake_ipt_as_executable(f->fake[i]));
        if (!f->ipt[i]) { return false; }
    }
    if (mt_netfilter_register_base_chains(f->ipt[0], f->ipt[1]) != MT_OK) { return false; }
    mt_remap_addr_t local[2] = {{.iplen = 4, .family = AF_INET}, {.iplen = 16, .family = AF_INET6}};
    if (inet_pton(AF_INET, "192.0.2.1", local[0].ip) != 1 ||
        inet_pton(AF_INET6, "2001:db8::1", local[1].ip) != 1) { return false; }
    f->remap = mt_port_remap_new("MT_", 53, 3553, local, 2, f->ipt[0], f->ipt[1]);
    return f->remap != NULL;
}

static void fixture_stop(fixture_t *f) {
    mt_port_remap_free(f->remap);
    for (size_t i = 0; i < 2; i++) { mt_ipt_free(f->ipt[i]); }
}

static const char *part(const mt_ipt_rule_t *rule, const char *key) {
    for (size_t i = 0; i + 1 < rule->n_parts; i++) {
        if (!strcmp(rule->parts[i], key)) { return rule->parts[i + 1]; }
    }
    return NULL;
}

static size_t rules_with(mt_fake_ipt_t *fake, const char *table, const char *chain,
                         const char *key, const char *value) {
    mt_ipt_rule_t *const *rules = NULL;
    size_t n = 0, found = 0;
    if (!mt_fake_ipt_get_rules(fake, table, chain, &rules, &n)) { return 0; }
    for (size_t i = 0; i < n; i++) {
        const char *actual = part(rules[i], key);
        if (actual && !strcmp(actual, value)) { found++; }
    }
    return found;
}

TEST default_remains_address_based_without_routing_gate(void) {
    fixture_t f; ASSERT(fixture_start(&f));
    ASSERT(mt_port_remap_routing_chain(f.remap) == NULL);
    ASSERT_EQ(MT_OK, mt_port_remap_enable(f.remap));
    for (size_t i = 0; i < 2; i++) {
        ASSERT_EQ(2u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-j", "DNAT"));
        ASSERT_EQ(2u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-d", i ? "2001:db8::1" : "192.0.2.1"));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "mangle", "MT_DNSRT"));
    }
    ASSERT_EQ(MT_OK, mt_port_remap_disable(f.remap));
    fixture_stop(&f); PASS();
}

TEST intercept_scopes_interfaces_and_excludes_sources_before_redirects(void) {
    fixture_t f; ASSERT(fixture_start(&f));
    char lan[] = "br0", dns[] = "192.0.2.25", subnet[] = "2001:db8:2::17/64";
    const char *links[] = {lan, "br1", "lo"};
    const char *exclude[] = {dns, subnet};
    mt_remap_addr_t upstream = {.iplen = 4, .family = AF_INET};
    ASSERT_EQ(1, inet_pton(AF_INET, "192.0.2.53", upstream.ip));
    ASSERT_EQ(MT_OK, mt_port_remap_intercept_all(f.remap, links, 3, exclude, 2, &upstream));
    lan[0] = 'X'; dns[0] = '9'; subnet[0] = '9'; /* all inputs are copied */
    ASSERT_EQ(MT_OK, mt_port_remap_enable(f.remap));
    ASSERT_STR_EQ("MT_DNSRT", mt_port_remap_routing_chain(f.remap));
    for (size_t i = 0; i < 2; i++) {
        ASSERT_EQ(0u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-j", "DNAT"));
        ASSERT_EQ(4u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-j", "REDIRECT"));
        ASSERT_EQ(2u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-i", "br0"));
        ASSERT_EQ(2u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-i", "br1"));
        ASSERT_EQ(1u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-i", "lo"));
        ASSERT_EQ(1u, rules_with(f.fake[i], "mangle", "PREROUTING", "-j", "MT_DNSG"));
        mt_ipt_rule_t *const *rules; size_t count;
        ASSERT(mt_fake_ipt_get_rules(f.fake[i], "nat", "MT_DNSOR", &rules, &count));
        bool redirected = false;
        for (size_t r = 0; r < count; r++) {
            if (part(rules[r], "-s")) { ASSERT_FALSE(redirected); }
            const char *jump = part(rules[r], "-j");
            if (jump && !strcmp(jump, "REDIRECT")) { redirected = true; }
        }
    }
    ASSERT_EQ(1u, rules_with(f.fake[0], "nat", "MT_DNSOR", "-s", "192.0.2.25"));
    ASSERT_EQ(1u, rules_with(f.fake[0], "nat", "MT_DNSOR", "-s", "192.0.2.53"));
    ASSERT_EQ(1u, rules_with(f.fake[1], "nat", "MT_DNSOR", "-s", "2001:db8:2::/64"));
    /* A source exclusion goes to ordinary routing, not out of PREROUTING. */
    ASSERT_EQ(2u, rules_with(f.fake[0], "mangle", "MT_DNSG", "-g", "MT_DNSRT"));
    ASSERT_EQ(1u, rules_with(f.fake[1], "mangle", "MT_DNSG", "-g", "MT_DNSRT"));
    ASSERT_EQ(MT_ERR_INVAL, mt_port_remap_intercept_all(f.remap, links, 3, exclude, 2, &upstream));
    ASSERT_EQ(MT_OK, mt_port_remap_disable(f.remap));
    for (size_t i = 0; i < 2; i++) {
        ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "nat", "MT_DNSOR"));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "mangle", "MT_DNSRT"));
        ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "mangle", "MT_DNSG"));
    }
    fixture_stop(&f); PASS();
}

TEST invalid_configuration_can_be_retried_without_partial_state(void) {
    fixture_t f; ASSERT(fixture_start(&f));
    const char *bad_link[] = {"br+"}, *links[] = {"br0"}, *bad_source[] = {"dns.example"};
    ASSERT_EQ(MT_ERR_INVAL, mt_port_remap_intercept_all(f.remap, bad_link, 1, NULL, 0, NULL));
    ASSERT_EQ(MT_ERR_INVAL, mt_port_remap_intercept_all(f.remap, links, 1, bad_source, 1, NULL));
    ASSERT_EQ(MT_ERR_INVAL, mt_port_remap_intercept_all(f.remap, links, 0, NULL, 0, NULL));
    ASSERT(mt_port_remap_routing_chain(f.remap) == NULL);
    ASSERT_EQ(MT_OK, mt_port_remap_intercept_all(f.remap, links, 1, NULL, 0, NULL));
    ASSERT_EQ(MT_OK, mt_port_remap_enable(f.remap));
    ASSERT_EQ(MT_OK, mt_port_remap_disable(f.remap));
    fixture_stop(&f); PASS();
}

TEST full_rebuild_restores_interception_without_duplicate_or_foreign_changes(void) {
    fixture_t f; ASSERT(fixture_start(&f));
    const char *links[] = {"br0"}, *exclude[] = {"192.0.2.53"};
    ASSERT_EQ(MT_OK, mt_port_remap_intercept_all(f.remap, links, 1, exclude, 1, NULL));
    mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    mt_app_deps_t deps = {.cfg = &cfg, .ipt4 = f.ipt[0], .ipt6 = f.ipt[1], .port_remap = f.remap};
    mt_app_t *app = mt_app_create(&deps); ASSERT(app);
    mt_app_set_port_remap(app, f.remap);
    ASSERT_EQ(MT_OK, mt_port_remap_enable(f.remap));
    for (size_t pass = 0; pass < 3; pass++) {
        for (size_t i = 0; i < 2; i++) {
            mt_fake_ipt_reset(f.fake[i]);
            const char *foreign[] = {"-p", "tcp", "-j", "MARK", "--set-mark", "42"};
            const char *const *seed[] = {foreign}; size_t lengths[] = {6};
            ASSERT_EQ(MT_OK, mt_fake_ipt_set_initial_rules(f.fake[i], "mangle", "PREROUTING", seed, lengths, 1));
        }
        ASSERT_EQ(MT_OK, mt_app_rebuild_netfilter(app, NULL));
        ASSERT_EQ(MT_OK, mt_app_rebuild_netfilter(app, NULL));
        for (size_t i = 0; i < 2; i++) {
            ASSERT_EQ(1u, rules_with(f.fake[i], "mangle", "PREROUTING", "--set-mark", "42"));
            ASSERT_EQ(1u, rules_with(f.fake[i], "mangle", "PREROUTING", "-j", "MT_DNSG"));
            ASSERT_EQ(1u, rules_with(f.fake[i], "nat", "PREROUTING", "-j", "MT_DNSOR"));
            ASSERT_EQ(2u, rules_with(f.fake[i], "nat", "MT_DNSOR", "-j", "REDIRECT"));
        }
    }
    mt_app_destroy(app); /* remap teardown must not retain the policy owner */
    ASSERT_EQ(MT_OK, mt_port_remap_disable(f.remap));
    for (size_t i = 0; i < 2; i++) {
        ASSERT_EQ(1u, rules_with(f.fake[i], "mangle", "PREROUTING", "--set-mark", "42"));
        ASSERT_EQ(0u, rules_with(f.fake[i], "mangle", "PREROUTING", "-j", "MT_DNSG"));
    }
    mt_config_clear(&cfg); fixture_stop(&f); PASS();
}

#ifdef MT_ENTWARE_KN
TEST guarded_dns_checks_the_original_listener_and_respects_exclusions(void) {
    for (unsigned all = 0; all < 2; all++) {
        fixture_t f; ASSERT(fixture_start(&f));
        mt_kn_policy_scope_t scope = {.egress = "MT_EGRESS", .deny = "MT_DENY"};
        if (all) {
            const char *links[] = {"lo", "br0"};
            const char *exclude[] = {"192.0.2.101", "2001:db8::10"};
            ASSERT_EQ(MT_OK, mt_port_remap_intercept_all(f.remap, links, 2, exclude, 2, NULL));
        }
        for (size_t i = 0; i < 2; i++) { ASSERT_EQ(MT_OK, mt_kn_policy_prepare(&scope, f.ipt[i])); }
        mt_port_remap_set_policy(f.remap, &scope);
        ASSERT_EQ(MT_OK, mt_port_remap_enable(f.remap));
        for (size_t i = 0; i < 2; i++) {
            const char *local = i ? "2001:db8::1" : "192.0.2.1";
            mt_fake_ipt_t *fake = f.fake[i];
            ASSERT_EQ(1u, rules_with(fake, "raw_out", scope.deny, "--ctorigsrc", local));
            ASSERT_EQ(2u, rules_with(fake, "raw_out", "POSTROUTING", "-j", "MT_DNSOR"));
            ASSERT_EQ(2u, rules_with(fake, "raw_out", "MT_DNSOR", "--ctreplsrcport", "3553"));
            ASSERT_EQ(2u + all, rules_with(fake, "raw_out", "MT_DNSOR", "--ctorigdstport", "53"));
            ASSERT_EQ(2u + all, rules_with(fake, "raw_out", "MT_DNSOR", "-j", "DROP"));
            if (all) {
                ASSERT_EQ(1u, rules_with(fake, "raw_out", "MT_DNSOR", "--ctorigsrc",
                                        i ? "2001:db8::/64" : "192.0.2.0/24"));
                ASSERT_EQ(2u, rules_with(fake, "raw_out", "MT_DNSOR", "-o", "br0"));
                ASSERT_EQ(0u, rules_with(fake, "raw_out", "MT_DNSOR", "-o", "lo"));
                ASSERT_EQ(1u, rules_with(fake, "raw_out", "MT_DNSOR", "--ctorigsrc",
                                        i ? "2001:db8::10" : "192.0.2.101"));
            } else {
                ASSERT_EQ(2u, rules_with(fake, "raw_out", "MT_DNSOR", "--ctorigdst", local));
            }
        }
        ASSERT_EQ(MT_OK, mt_port_remap_disable(f.remap));
        for (size_t i = 0; i < 2; i++) {
            ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "raw_out", "MT_DNSOR"));
            ASSERT_EQ(0u, rules_with(f.fake[i], "raw_out", "POSTROUTING", "-j", "MT_DNSOR"));
        }
        fixture_stop(&f);
    }
    PASS();
}

TEST canceled_policy_parent_rebuild_can_be_disabled_without_stale_references(void) {
    for (unsigned scenario = 0; scenario < 4; scenario++) {
        bool enabled = (scenario & 1u) != 0;
        size_t committed = scenario / 2u;
        fixture_t f; ASSERT(fixture_start(&f));
        const char *links[] = {"br0"};
        ASSERT_EQ(MT_OK, mt_port_remap_intercept_all(f.remap, links, 1, NULL, 0, NULL));
        mt_kn_policy_config_t config = {.enabled = enabled != 0, .mode = MT_KN_POLICY_EXCLUDE};
        memcpy(config.policy_id, "policy", sizeof("policy"));
        mt_kn_policy_scope_t scope;
        ASSERT_EQ(MT_OK, mt_kn_policy_scope_init(&scope, &config, "MT_"));
        scope.resolution = MT_KN_POLICY_ABSENT;
        for (size_t i = 0; i < 2; i++) {
            ASSERT_EQ(MT_OK, mt_kn_policy_prepare(&scope, f.ipt[i]));
            const char *foreign[] = {"-p", "tcp", "-j", "MARK", "--set-mark", "42"};
            ASSERT_EQ(MT_OK, mt_ipt_append(f.ipt[i], "mangle", "PREROUTING", foreign, 6));
        }
        mt_port_remap_set_policy(f.remap, &scope);
        ASSERT_EQ(MT_OK, mt_port_remap_enable(f.remap));

        /* Model cancellation after staging the opposite policy parent, both
         * before any commit and between IPv4/IPv6. Teardown uses the live graph,
         * not assume that the last prepared parent reached the kernel. */
        for (size_t i = 0; i < 2; i++) { mt_ipt_reset_staged(f.ipt[i]); }
        ASSERT_EQ(MT_OK, mt_netfilter_register_base_chains(f.ipt[0], f.ipt[1]));
        scope.config.enabled = enabled == 0;
        for (size_t i = 0; i < 2; i++) { ASSERT_EQ(MT_OK, mt_kn_policy_prepare(&scope, f.ipt[i])); }
        ASSERT_EQ(MT_OK, mt_port_remap_prepare_iptables(f.remap));
        mt_cancel_t *cancel = mt_cancel_new(); ASSERT(cancel);
        mt_cancel_raise(cancel);
        for (size_t i = 0; i < 2; i++) {
            if (i < committed) { ASSERT_EQ(MT_OK, mt_ipt_commit_reconcile(f.ipt[i], "MT_")); }
            else {
                mt_ipt_set_cancel(f.ipt[i], cancel);
                ASSERT_EQ(MT_ERR_CANCELED, mt_ipt_commit_reconcile(f.ipt[i], "MT_"));
                mt_ipt_set_cancel(f.ipt[i], NULL);
            }
            bool live_enabled = i < committed ? !enabled : enabled;
            ASSERT_EQ(1u, rules_with(f.fake[i], "mangle", live_enabled ? "MT_POLICY_RULES" : "PREROUTING", "-j", "MT_DNSG"));
        }
        mt_cancel_free(cancel);
        if (enabled && committed) {
            /* IPv4 already removed the policy parent. With no staged parent,
             * the cleanup fallback must not recreate that absent chain. */
            ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[0], "mangle", "MT_POLICY_RULES"));
            for (size_t i = 0; i < 2; i++) { mt_ipt_reset_staged(f.ipt[i]); }
            ASSERT_EQ(MT_OK, mt_netfilter_register_base_chains(f.ipt[0], f.ipt[1]));
        }
        ASSERT_EQ(MT_OK, mt_port_remap_disable(f.remap));
        if (enabled && committed) {
            ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[0], "mangle", "MT_POLICY_RULES"));
        }
        for (size_t i = 0; i < 2; i++) {
            ASSERT_EQ(0u, rules_with(f.fake[i], "mangle", "PREROUTING", "-j", "MT_DNSG"));
            ASSERT_EQ(0u, rules_with(f.fake[i], "mangle", "MT_POLICY_RULES", "-j", "MT_DNSG"));
            ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "mangle", "MT_DNSG"));
            ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "mangle", "MT_DNSRT"));
            ASSERT_FALSE(mt_fake_ipt_chain_exists(f.fake[i], "nat", "MT_DNSOR"));
            ASSERT_EQ(1u, rules_with(f.fake[i], "mangle", "PREROUTING", "--set-mark", "42"));
        }
        fixture_stop(&f);
    }
    PASS();
}

TEST policy_guard_precedes_interception_and_routes_through_scoped_dispatch(void) {
    for (unsigned state = 0; state < 3; state++) {
        fixture_t f; ASSERT(fixture_start(&f));
        const char *links[] = {"br0"};
        ASSERT_EQ(MT_OK, mt_port_remap_intercept_all(f.remap, links, 1, NULL, 0, NULL));
        mt_kn_policy_config_t config = {.enabled = true, .mode = state == 1 ? MT_KN_POLICY_EXCLUDE : MT_KN_POLICY_INCLUDE};
        memcpy(config.policy_id, "policy", sizeof("policy"));
        mt_kn_policy_scope_t scope;
        ASSERT_EQ(MT_OK, mt_kn_policy_scope_init(&scope, &config, "MT_"));
        if (state < 2) { scope.resolution = MT_KN_POLICY_RESOLVED; scope.mark = 0x123; }
        for (size_t i = 0; i < 2; i++) { ASSERT_EQ(MT_OK, mt_kn_policy_prepare(&scope, f.ipt[i])); }
        mt_port_remap_set_policy(f.remap, &scope);
        ASSERT_EQ(MT_OK, mt_port_remap_enable(f.remap));
        for (size_t i = 0; i < 2; i++) {
            ASSERT_EQ(0u, rules_with(f.fake[i], "mangle", "PREROUTING", "-j", "MT_DNSG"));
            ASSERT_EQ(1u, rules_with(f.fake[i], "mangle", "MT_POLICY_RULES", "-j", "MT_DNSG"));
            mt_ipt_rule_t *const *rules; size_t n;
            ASSERT(mt_fake_ipt_get_rules(f.fake[i], "nat", "MT_DNSOR", &rules, &n)); ASSERT(n > 0);
            ASSERT_STR_EQ("RETURN", part(rules[0], "-j"));
            if (state < 2) { ASSERT_STR_EQ("0x123/0x0fffffff", part(rules[0], "--mark")); }
            else { ASSERT_EQ(2u, rules[0]->n_parts); }
        }
        ASSERT_EQ(MT_OK, mt_port_remap_disable(f.remap)); fixture_stop(&f);
    }
    PASS();
}
#endif

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(default_remains_address_based_without_routing_gate);
    RUN_TEST(intercept_scopes_interfaces_and_excludes_sources_before_redirects);
    RUN_TEST(invalid_configuration_can_be_retried_without_partial_state);
    RUN_TEST(full_rebuild_restores_interception_without_duplicate_or_foreign_changes);
#ifdef MT_ENTWARE_KN
    RUN_TEST(guarded_dns_checks_the_original_listener_and_respects_exclusions);
    RUN_TEST(canceled_policy_parent_rebuild_can_be_disabled_without_stale_references);
    RUN_TEST(policy_guard_precedes_interception_and_routes_through_scoped_dispatch);
#endif
    GREATEST_MAIN_END();
}
