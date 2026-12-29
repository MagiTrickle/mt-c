#include "greatest.h"

#include "magitrickle/rulesnap.h"
#include "magitrickle/sub_runtime.h"

static mt_config_t make_cfg(void)
{
    mt_config_t cfg;
    mt_config_init_defaults(&cfg);
    return cfg;
}

static mt_group_t *make_group(mt_id_t id, const char *name, bool enable)
{
    mt_group_t *g = mt_group_new();
    g->id = id;
    mt_strset(&g->name, name);
    g->enable = enable;
    return g;
}

static mt_rule_t *make_rule(mt_id_t id, const char *type, const char *rule,
                            bool enable)
{
    mt_rule_t *r = mt_rule_new();
    r->id = id;
    mt_strset(&r->type, type);
    mt_strset(&r->rule, rule);
    r->enable = enable;
    return r;
}

TEST disabled_group_excluded(void)
{
    mt_config_t cfg = make_cfg();
    mt_group_t *g1 = make_group((mt_id_t){{1, 0, 0, 0}}, "on", true);
    mt_group_add_rule(g1, make_rule((mt_id_t){{1, 1, 0, 0}}, "domain",
                                    "a.example.com", true));
    mt_group_t *g2 = make_group((mt_id_t){{2, 0, 0, 0}}, "off", false);
    mt_group_add_rule(g2, make_rule((mt_id_t){{2, 1, 0, 0}}, "domain",
                                    "b.example.com", true));
    mt_config_add_group(&cfg, g1);
    mt_config_add_group(&cfg, g2);

    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(1u, (unsigned)snap->n_groups);
    ASSERT_STR_EQ("on", snap->groups[0]->name);

    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

TEST disabled_rule_excluded_from_matcher(void)
{
    mt_config_t cfg = make_cfg();
    mt_group_t *g = make_group((mt_id_t){{1, 0, 0, 0}}, "g", true);
    mt_group_add_rule(g, make_rule((mt_id_t){{1, 1, 0, 0}}, "domain",
                                   "enabled.example.com", true));
    mt_group_add_rule(g, make_rule((mt_id_t){{1, 2, 0, 0}}, "domain",
                                   "disabled.example.com", false));
    mt_config_add_group(&cfg, g);

    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(1u, (unsigned)snap->n_groups);
    ASSERT(mt_matcher_match(snap->groups[0]->matcher, "enabled.example.com"));
    ASSERT_FALSE(
        mt_matcher_match(snap->groups[0]->matcher, "disabled.example.com"));

    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

TEST multiple_groups_independently_match(void)
{
    /* an IP resolving into a name can route into more than one group,
     * mirroring Go's "no break at the group level" (decisions.md D-18) */
    mt_config_t cfg = make_cfg();
    mt_group_t *g1 = make_group((mt_id_t){{1, 0, 0, 0}}, "g1", true);
    mt_group_add_rule(
        g1, make_rule((mt_id_t){{1, 1, 0, 0}}, "namespace", "example.com",
                      true));
    mt_group_t *g2 = make_group((mt_id_t){{2, 0, 0, 0}}, "g2", true);
    mt_group_add_rule(
        g2, make_rule((mt_id_t){{2, 1, 0, 0}}, "wildcard", "*.example.com",
                      true));
    mt_config_add_group(&cfg, g1);
    mt_config_add_group(&cfg, g2);

    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(2u, (unsigned)snap->n_groups);
    int matched = 0;
    for (size_t i = 0; i < snap->n_groups; i++) {
        if (mt_matcher_match(snap->groups[i]->matcher, "sub.example.com")) {
            matched++;
        }
    }
    ASSERT_EQ(2, matched);

    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

static mt_subscription_t *make_sub(mt_id_t id, const char *name,
                                   const char *iface, bool enable)
{
    mt_subscription_t *s = mt_subscription_new();
    s->id = id;
    mt_strset(&s->name, name);
    mt_strset(&s->iface, iface);
    s->enable = enable;
    return s;
}

static mt_sub_rule_t *make_sub_rule(mt_id_t id, const char *type,
                                    const char *rule, bool enable)
{
    mt_sub_rule_t *r = mt_sub_rule_new();
    r->id = id;
    mt_strset(&r->type, type);
    mt_strset(&r->rule, rule);
    r->enable = enable;
    return r;
}

TEST subscription_included_when_enabled_with_interface(void)
{
    mt_config_t cfg = make_cfg();
    mt_subscription_t *s = make_sub((mt_id_t){{9, 0, 0, 0}}, "sub1", "eth0", true);
    mt_subscription_add_rule(
        s, make_sub_rule((mt_id_t){{9, 1, 0, 0}}, "domain", "sub.example.com", true));
    mt_config_add_subscription(&cfg, s);

    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(1u, (unsigned)snap->n_groups);
    ASSERT_STR_EQ("sub1", snap->groups[0]->name);
    ASSERT(mt_matcher_match(snap->groups[0]->matcher, "sub.example.com"));

    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

TEST subscription_snapshot_owns_the_same_patterns_as_runtime(void)
{
    mt_config_t cfg = make_cfg();
    mt_subscription_t *sub = make_sub((mt_id_t){{0xde, 0xad, 0xbe, 0xef}}, "", "eth0", true);
    const struct {
        const char *type, *source, *match, *miss;
    } cases[] = {
        {MT_RULE_DOMAIN, "DOMAIN,host.test", "host.test", "sub.host.test"},
        {MT_RULE_NAMESPACE, "DOMAIN-SUFFIX,zone.test", "a.zone.test", "badzone.test"},
        {MT_RULE_WILDCARD, "DOMAIN-KEYWORD,Ad*id", "preAD*id.test", "preADxid.test"},
        {MT_RULE_WILDCARD, "DOMAIN-WILDCARD,foo?.test", "FOO2.test", "foo12.test"},
        {MT_RULE_WILDCARD, "old?.test", "oldA.test", "OLDA.test"},
        {MT_RULE_REGEX, "DOMAIN-REGEX,^r[0-9]+[.]test$", "R7.test", "rx.test"},
        /* A user override changes the type, keeping the source payload. */
        {MT_RULE_DOMAIN, "DOMAIN-KEYWORD,plain", "plain", "xplain"},
    };
    size_t n = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < n; i++) {
        mt_id_t id = {{(uint8_t)(i + 1)}};
        ASSERT_EQ(MT_OK, mt_subscription_add_rule(sub,
            make_sub_rule(id, cases[i].type, cases[i].source, true)));
    }
    ASSERT_EQ(MT_OK, mt_subscription_add_rule(sub,
        make_sub_rule((mt_id_t){{99}}, MT_RULE_WILDCARD, "*", false)));
    ASSERT_EQ(MT_OK, mt_config_add_subscription(&cfg, sub));
    mt_group_t *runtime = mt_sub_runtime_group(sub);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    mt_config_clear(&cfg);
    ASSERT(runtime && snap);
    ASSERT_EQ(1u, snap->n_groups);
    ASSERT_STR_EQ("subscription:deadbeef", snap->groups[0]->name);
    ASSERT_STR_EQ(runtime->name, snap->groups[0]->name);
    ASSERT(mt_id_equal(runtime->id, snap->groups[0]->id));
    for (size_t i = 0; i < n; i++) {
        mt_sub_rule_t *r = runtime->subscription->rules[i];
        char *converted;
        const char *pattern = mt_sub_pattern_view(r, &converted);
        ASSERT(pattern);
        mt_rule_matcher_t *single = mt_rule_matcher_new(r->type, pattern);
        free(converted);
        ASSERT(single);
        ASSERT(mt_rule_matcher_match(single, cases[i].match));
        ASSERT_FALSE(mt_rule_matcher_match(single, cases[i].miss));
        mt_rule_matcher_free(single);
        ASSERT(mt_matcher_match(snap->groups[0]->matcher, cases[i].match));
        ASSERT_FALSE(mt_matcher_match(snap->groups[0]->matcher, cases[i].miss));
    }
    mt_group_free(runtime);
    mt_ruleset_snapshot_free(snap);
    PASS();
}

TEST subscription_excluded_without_interface(void)
{
    /* enable=true but no interface -- matches Go's
     * subscriptionAsRuntimeRuleSet: `if sub.Interface == "" { enable =
     * false }`. */
    mt_config_t cfg = make_cfg();
    mt_subscription_t *s = make_sub((mt_id_t){{9, 0, 0, 0}}, "sub1", "", true);
    mt_subscription_add_rule(
        s, make_sub_rule((mt_id_t){{9, 1, 0, 0}}, "domain", "sub.example.com", true));
    mt_config_add_subscription(&cfg, s);

    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(0u, (unsigned)snap->n_groups);

    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

TEST subscription_excluded_when_disabled(void)
{
    mt_config_t cfg = make_cfg();
    mt_subscription_t *s = make_sub((mt_id_t){{9, 0, 0, 0}}, "sub1", "eth0", false);
    mt_subscription_add_rule(
        s, make_sub_rule((mt_id_t){{9, 1, 0, 0}}, "domain", "sub.example.com", true));
    mt_config_add_subscription(&cfg, s);

    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(0u, (unsigned)snap->n_groups);

    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

TEST groups_and_subscriptions_both_participate(void)
{
    mt_config_t cfg = make_cfg();
    mt_group_t *g = make_group((mt_id_t){{1, 0, 0, 0}}, "g", true);
    mt_group_add_rule(
        g, make_rule((mt_id_t){{1, 1, 0, 0}}, "domain", "group.example.com", true));
    mt_config_add_group(&cfg, g);

    mt_subscription_t *s = make_sub((mt_id_t){{9, 0, 0, 0}}, "sub1", "eth0", true);
    mt_subscription_add_rule(
        s, make_sub_rule((mt_id_t){{9, 1, 0, 0}}, "domain", "sub.example.com", true));
    mt_config_add_subscription(&cfg, s);

    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT_EQ(2u, (unsigned)snap->n_groups);
    bool found_group = false, found_sub = false;
    for (size_t i = 0; i < snap->n_groups; i++) {
        if (mt_matcher_match(snap->groups[i]->matcher, "group.example.com")) { found_group = true; }
        if (mt_matcher_match(snap->groups[i]->matcher, "sub.example.com")) { found_sub = true; }
    }
    ASSERT(found_group);
    ASSERT(found_sub);

    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

TEST retained_domains_own_the_first_enabled_exact_row(void)
{
    mt_config_t cfg = make_cfg();
    mt_group_t *g = make_group((mt_id_t){{7}}, "domains", true);
    ASSERT_EQ(MT_OK, mt_config_add_group(&cfg, g));
    for (unsigned i = 0; i < 2048; i++) {
        char name[64];
        snprintf(name, sizeof(name), "d%u.test", i);
        mt_rule_t *r = mt_rule_new_fields("", MT_RULE_DOMAIN, i < 3 ? "First.test" : name);
        ASSERT(r);
        r->id = (mt_id_t){{(uint8_t)i, (uint8_t)(i >> 8), 0, 1}};
        r->enable = i != 0;
        ASSERT_EQ(MT_OK, mt_group_add_rule(g, r));
    }
    mt_rule_t *first = g->rules[1];
    mt_id_t first_id = first->id, last_id = g->rules[2047]->id;
    mt_rule_t *bad = make_rule((mt_id_t){{8}}, MT_RULE_DOMAIN_LIST, "missing.mtn", true);
    ASSERT_EQ(MT_OK, mt_group_add_rule(g, bad));
    ASSERT(!mt_ruleset_snapshot_build(&cfg));
    ASSERT_EQ(0u, first->extra_refs);
    bad->enable = false;

    /* A saturated reference count must fall back to a private copy. */
    first->extra_refs = UINT16_MAX;
    mt_ruleset_snapshot_t *copy = mt_ruleset_snapshot_build(&cfg);
    ASSERT(copy);
    ASSERT_EQ(UINT16_MAX, first->extra_refs);
    first->extra_refs = 0;
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT(snap);
    ASSERT_EQ(1u, first->extra_refs);
    ASSERT_EQ(0u, g->rules[0]->extra_refs);
    ASSERT_EQ(0u, g->rules[2]->extra_refs);
    mt_config_clear(&cfg);

    /* Both snapshots must still return the same independently owned ID. */
    mt_matcher_t *matcher = snap->groups[0]->matcher;
    const mt_id_t *found = mt_matcher_find_rule(matcher, "First.test");
    ASSERT(found && mt_id_equal(*found, first_id));
    found = mt_matcher_find_rule(matcher, "d2047.test");
    ASSERT(found && mt_id_equal(*found, last_id));
    ASSERT(!mt_matcher_find_rule(matcher, "first.test"));
    ASSERT(!mt_matcher_find_rule(matcher, "www.First.test"));
    mt_ruleset_snapshot_free(snap);
    found = mt_matcher_find_rule(copy->groups[0]->matcher, "First.test");
    ASSERT(found && mt_id_equal(*found, first_id));
    mt_ruleset_snapshot_free(copy);
    PASS();
}

TEST repeated_domains_retain_one_row_and_copy_mutable_input(void)
{
    mt_config_t cfg = make_cfg();
    mt_group_t *g = make_group((mt_id_t){{11}}, "repeated", true);
    ASSERT_EQ(MT_OK, mt_config_add_group(&cfg, g));
    for (unsigned i = 0; i < 4096; i++) {
        mt_rule_t *row = mt_rule_new_fields("", MT_RULE_DOMAIN, "shared.test");
        ASSERT(row);
        row->enable = true;
        row->id = (mt_id_t){{(uint8_t)i, (uint8_t)(i >> 8), 0, 3}};
        ASSERT_EQ(MT_OK, mt_group_add_rule(g, row));
    }
    mt_ruleset_snapshot_t *first = mt_ruleset_snapshot_build(&cfg);
    ASSERT(first);
    ASSERT_EQ(1u, g->rules[0]->extra_refs);
    for (size_t i = 1; i < g->n_rules; i++) { ASSERT_EQ(0u, g->rules[i]->extra_refs); }
    mt_id_t winner = g->rules[0]->id, other = {{1, 2, 3, 4}};
    mt_rule_t *mutable = make_rule(other, MT_RULE_DOMAIN, "old.test", true);
    ASSERT_EQ(MT_OK, mt_group_add_rule(g, mutable));
    mt_ruleset_snapshot_t *copy = mt_ruleset_snapshot_build(&cfg);
    ASSERT(copy);
    ASSERT_EQ(0u, mutable->extra_refs);
    mt_strset(&mutable->rule, "new.test");
    mutable->id = winner;
    mt_config_clear(&cfg);
    const mt_id_t *found = mt_matcher_find_rule(first->groups[0]->matcher, "shared.test");
    ASSERT(found && mt_id_equal(*found, winner));
    ASSERT(!mt_matcher_find_rule(first->groups[0]->matcher, "old.test"));
    mt_ruleset_snapshot_free(first);
    found = mt_matcher_find_rule(copy->groups[0]->matcher, "old.test");
    ASSERT(found && mt_id_equal(*found, other));
    ASSERT(!mt_matcher_find_rule(copy->groups[0]->matcher, "new.test"));
    mt_ruleset_snapshot_free(copy);
    PASS();
}

TEST empty_config_yields_empty_snapshot(void)
{
    mt_config_t cfg = make_cfg();
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&cfg);
    ASSERT(snap != NULL);
    ASSERT_EQ(0u, (unsigned)snap->n_groups);
    mt_ruleset_snapshot_free(snap);
    mt_config_clear(&cfg);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(disabled_group_excluded);
    RUN_TEST(disabled_rule_excluded_from_matcher);
    RUN_TEST(retained_domains_own_the_first_enabled_exact_row);
    RUN_TEST(repeated_domains_retain_one_row_and_copy_mutable_input);
    RUN_TEST(multiple_groups_independently_match);
    RUN_TEST(subscription_included_when_enabled_with_interface);
    RUN_TEST(subscription_snapshot_owns_the_same_patterns_as_runtime);
    RUN_TEST(subscription_excluded_without_interface);
    RUN_TEST(subscription_excluded_when_disabled);
    RUN_TEST(groups_and_subscriptions_both_participate);
    RUN_TEST(empty_config_yields_empty_snapshot);
    GREATEST_MAIN_END();
}
