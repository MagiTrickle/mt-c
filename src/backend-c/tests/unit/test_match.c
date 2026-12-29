/* Historical rule corpus plus regressions for intentional wildcard fixes.
 * The frozen compatibility corpus runs in tests/differential. */
#include "greatest.h"

#include "magitrickle/match.h"

#include <string.h>

static bool m1(const char *type, const char *rule, const char *domain)
{
    mt_rule_matcher_t *m = mt_rule_matcher_new(type, rule);
    if (m == NULL) {
        return false;
    }
    bool ok = mt_rule_matcher_match(m, domain);
    mt_rule_matcher_free(m);
    return ok;
}

TEST domain_exact(void)
{
    ASSERT(m1("domain", "example.com", "example.com"));
    ASSERT_FALSE(m1("domain", "example.com", "noexample.com"));
    ASSERT_FALSE(m1("domain", "example.com", "sub.example.com"));
    ASSERT_FALSE(m1("domain", "example.com", "example.com.ru"));
    ASSERT_FALSE(m1("domain", "example.com", ""));
    PASS();
}

TEST namespace_suffix(void)
{
    ASSERT(m1("namespace", "example.com", "example.com"));
    ASSERT(m1("namespace", "example.com", "sub.example.com"));
    ASSERT(m1("namespace", "example.com", "deep.sub.example.com"));
    ASSERT_FALSE(m1("namespace", "example.com", "noexample.com"));
    ASSERT_FALSE(m1("namespace", "example.com", "notexample.com"));
    ASSERT_FALSE(m1("namespace", "example.com", "example.com.ru"));
    ASSERT_FALSE(m1("namespace", "example.com", "fakeexample.com"));
    ASSERT_FALSE(m1("namespace", "example.com", ""));
    ASSERT_FALSE(m1("namespace", "example.com", "com"));
    ASSERT(m1("namespace", "example.com", ".example.com"));
    /* short namespace */
    ASSERT(m1("namespace", "ru", "ru"));
    ASSERT(m1("namespace", "ru", "example.ru"));
    ASSERT(m1("namespace", "ru", "sub.example.ru"));
    ASSERT_FALSE(m1("namespace", "ru", "ru.com"));
    ASSERT_FALSE(m1("namespace", "ru", ""));
    ASSERT_FALSE(m1("namespace", "ru", "r"));
    PASS();
}

TEST wildcard_go_corpus(void)
{
    ASSERT(m1("wildcard", "ex*le.com", "example.com"));
    ASSERT(m1("wildcard", "ex*le.com", "exle.com"));
    ASSERT_FALSE(m1("wildcard", "ex*le.com", "noexample.com"));
    ASSERT(m1("wildcard", "*.example.com", "sub.example.com"));
    ASSERT_FALSE(m1("wildcard", "*.example.com", "example.com"));
    ASSERT(m1("wildcard", "*example*", "example.com"));
    ASSERT(m1("wildcard", "*example*", "myexamplesite.ru"));
    ASSERT(m1("wildcard", "test*.com", "test123.com"));
    ASSERT(m1("wildcard", "test??.com", "test12.com"));
    ASSERT_FALSE(m1("wildcard", "test??.com", "test123.com"));
    ASSERT_FALSE(m1("wildcard", "test.com", "test12.com"));
    PASS();
}

TEST wildcard_literal_dots_and_exact_questions(void)
{
    static const struct { const char *pattern, *name; bool expected; } cases[] = {
        {"*.google.com", "maps.google.com", true},
        {"*.google.com", "a.b.google.com", true},
        {"*.google.com", ".google.com", true}, /* '*' can be empty */
        {"*.google.com", "google.com", false},
        {"*.google.com", "evilgoogle.com", false},
        {"*.google.com", "xgooglexcom", false},
        {"api.example.com", "apixexample-com", false},
        {"test.com", "testXcom", false},
        {"a.b", "a.b", true},
        {"a.b", "aXb", false},
        {"a.b", "ab", false},
        {"?", "", false},
        {"?", "a", true},
        {"?", ".", true},
        {"?", "ab", false},
        {"??", "a", false},
        {"??", "ab", true},
        {"a?", "a", false},
        {"a?", "ab", true},
        {"a?b", "ab", false},
        {"a?b", "axb", true},
        {"api?.x.com", "api.x.com", false},
        {"api?.x.com", "api1.x.com", true},
        {"api?.x.com", "api12.x.com", false},
        {"foo*bar?baz", "foobarbaz", false},
        {"foo*bar?baz", "fooXXbarYbaz", true},
        {"foo*bar?baz", "foobarbarXbaz", true},
        {"a*b*c", "abc", true},
        {"a*b*c", "aXbYbZc", true},
        {"a*b*c", "aXbYcZ", false},
        {"a**b", "ab", true},
        {"a**b", "axxb", true},
        {"a**b", "ac", false},
        {"*?*", "", false},
        {"*?*", "a", true},
        {"?*?", "a", false},
        {"?*?", "ab", true},
        {"*a?", "a", false},
        {"*a?", "aaab", true},
        {"", "", true},
        {"", "a", false},
        {"*", "", true},
        {"**", "", true},
        {"*", "anything.at.all", true},
        {"[ab]", "a", false}, /* no regex or bracket syntax */
        {"[ab]", "[ab]", true},
        {"a\\.b", "a.b", false}, /* backslash is literal, not an escape */
        {"a\\.b", "a\\.b", true},
        {"\\*", "*", false},
        {"\\*", "\\anything", true},
        {"*EXAMPLE*", "example.com", false},
        {"*EXAMPLE*", "api.EXAMPLE.com", true},
        {"?", "\xc3\xa9", false}, /* match bytes, not Unicode code points */
        {"??", "\xc3\xa9", true},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ASSERT_EQ(cases[i].expected, mt_wildcard_match(cases[i].pattern, cases[i].name));
        ASSERT_EQ(cases[i].expected, m1("wildcard", cases[i].pattern, cases[i].name));
        mt_matcher_t *index = mt_matcher_new();
        ASSERT(index != NULL);
        ASSERT_EQ(MT_OK, mt_matcher_add(index, "wildcard", cases[i].pattern));
        bool found = mt_matcher_match(index, cases[i].name);
        mt_matcher_free(index);
        ASSERT_EQ(cases[i].expected, found);
    }
    PASS();
}

/* Independent prefix-DP oracle for all short strings, not another copy of
 * production's greedy retry logic. It catches interactions of repeated '*',
 * mandatory '?', literal dots, and suffix backtracking. */
static bool wildcard_reference(const char *pattern, const char *name)
{
    bool matched[5][5] = {{true}};
    size_t np = strlen(pattern), nn = strlen(name);
    for (size_t p = 1; p <= np; p++) {
        for (size_t n = 0; n <= nn; n++) {
            if (pattern[p - 1] == '*') {
                matched[p][n] = matched[p - 1][n] || (n > 0 && matched[p][n - 1]);
            } else {
                matched[p][n] = n > 0 && matched[p - 1][n - 1] &&
                    (pattern[p - 1] == '?' || pattern[p - 1] == name[n - 1]);
            }
        }
    }
    return matched[np][nn];
}

static void short_word(size_t code, const char *alphabet, char word[5])
{
    size_t n = 0, base = strlen(alphabet);
    while (code > 0) {
        word[n++] = alphabet[(code - 1) % base];
        code = (code - 1) / base;
    }
    word[n] = '\0';
}

TEST wildcard_exhaustive_short_patterns(void)
{
    /* Lengths 0..4: (1+5+25+125+625) patterns × (1+3+9+27+81) names. */
    for (size_t p = 0; p < 781; p++) {
        char pattern[5];
        short_word(p, "ab.*?", pattern);
        mt_rule_matcher_t *compiled = mt_rule_matcher_new(MT_RULE_WILDCARD, pattern);
        ASSERT(compiled);
        char imported[10] = "@mtc:";
        memcpy(imported + 5, pattern, strlen(pattern) + 1);
        mt_matcher_t *index = mt_matcher_new();
        ASSERT(index);
        ASSERT_EQ(MT_OK, mt_matcher_add(index, MT_RULE_WILDCARD, imported));
        for (size_t n = 0; n < 121; n++) {
            char name[5], upper[5];
            short_word(n, "ab.", name);
            short_word(n, "AB.", upper);
            bool expected = wildcard_reference(pattern, name);
            ASSERT_EQ(expected, mt_wildcard_match(pattern, name));
            ASSERT_EQ(expected, mt_rule_matcher_match(compiled, name));
            /* The empty imported pattern is invalid, even on an empty name. */
            ASSERT_EQ(p != 0 && expected, mt_matcher_match(index, upper));
        }
        mt_rule_matcher_free(compiled);
        mt_matcher_free(index);
    }
    PASS();
}

TEST wildcard_imported_literals(void)
{
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:AB*.ExAmPle", "ab.EXAMPLE"));
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:AB*.ExAmPle", "Ab.c.d.example"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:AB*.ExAmPle", "abXexample"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:ab*bc", "abc"));
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:AB\\*cd", "ab*CD"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:AB\\*cd", "abXYZcd"));
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:*a\\*b*", "xA*B.test"));
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:*a\\?b*", "xA?B.test"));
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:*a\\\\b*", "xA\\B.test"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:*a\\*b*", "xA\\.B.test"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:*a\\?b*", "xA\\.B.test"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:*a\\\\b*", "xA\\\\B.test"));
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:*trailing\\", "TRAILING\\"));
    ASSERT(m1(MT_RULE_WILDCARD, "AB\\*cd", "AB\\xyzcd"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "AB\\*cd", "ab\\xyzcd"));
    PASS();
}

TEST keyword_boundaries_and_case_are_local_to_one_lookup(void)
{
    mt_matcher_t *m = mt_matcher_new();
    ASSERT(m != NULL);
    ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "@mtc:*missing*"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "*Manual*"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "@mtc:*AaB.*"));
    ASSERT(mt_matcher_match(m, "aaab.Example"));
    ASSERT_FALSE(mt_matcher_match(m, "AAABXexample"));
    ASSERT(mt_matcher_match(m, "prefix.Manual.test"));
    ASSERT_FALSE(mt_matcher_match(m, "prefix.manual.test"));
    ASSERT(mt_matcher_match(m, "AAB."));
    ASSERT_FALSE(mt_matcher_match(m, "aab"));
    ASSERT_FALSE(mt_matcher_match(m, ""));

    /* Escaping can expand the presentation form beyond a wire name.
     * Exercise both paths with a match at the very end of the name. */
    char name[1025];
    const size_t lengths[] = {255, 256, 257, 1024};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        size_t n = lengths[i];
        memset(name, 'z', n);
        memcpy(name + n - 4, "aAB.", 5);
        ASSERT(mt_matcher_match(m, name));
        ASSERT(m1(MT_RULE_WILDCARD, "@mtc:*AaB.*", name));
        name[n - 1] = 'X';
        ASSERT_FALSE(mt_matcher_match(m, name));
    }
    mt_matcher_free(m);

    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:*a\\*B*", "X.A*b.y"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:*a\\*B*", "X.AZZb.y"));
    ASSERT(m1(MT_RULE_WILDCARD, "@mtc:*a?b*", "xa.b"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "@mtc:*a?b*", "xab"));
    ASSERT(m1(MT_RULE_WILDCARD, "*a\\b*", "aa\\bc"));
    ASSERT_FALSE(m1(MT_RULE_WILDCARD, "*a\\b*", "AA\\BC"));
    PASS();
}

TEST regex_pcre2(void)
{
    ASSERT(m1("regex", "^ex[apm]{3}le.com$", "example.com"));
    ASSERT(m1("regex", "^ex[apm]{3}le.com$", "exapple.com"));
    ASSERT_FALSE(m1("regex", "^ex[apm]{3}le.com$", "noexample.com"));
    ASSERT(m1("regex", "example", "example.com"));       /* substring */
    ASSERT_FALSE(m1("regex", "^example$", "example.com"));
    ASSERT(m1("regex", "(?i)EXAMPLE", "example.com"));
    ASSERT(m1("regex", "\\d+\\.example", "123.example"));
    /* case-insensitive by default (IgnoreCase) */
    ASSERT(m1("regex", "EXAMPLE", "example.com"));
    /* Minimum subject length is only a lower bound. Keep zero-width,
     * disabled start optimizations and multibyte matches intact. */
    ASSERT(m1("regex", "^$", ""));
    ASSERT(m1("regex", "^(?:a|far-longer)$", "a"));
    ASSERT(m1("regex", "(?<=x)y", "xy"));
    ASSERT(m1("regex", "(*NO_START_OPT)^abc$", "ABC"));
    ASSERT(m1("regex", "^.{2}$", "\xC3\xA9z"));
    ASSERT_FALSE(m1("regex", "^.{2}$", "\xC3\xA9"));
    PASS();
}

TEST invalid_regex_never_matches(void)
{
    mt_rule_matcher_t *m = mt_rule_matcher_new("regex", "[invalid(regex");
    ASSERT(m != NULL);
    ASSERT_FALSE(mt_rule_matcher_ok(m));
    ASSERT_FALSE(mt_rule_matcher_match(m, "anything"));
    mt_rule_matcher_free(m);
    PASS();
}

TEST subnet_types_never_match(void)
{
    ASSERT_FALSE(m1("subnet", "10.0.0.0/8", "example.com"));
    ASSERT_FALSE(m1("subnet6", "fd00::/8", "example.com"));
    ASSERT_FALSE(m1("unknown", "example.com", "example.com"));
    PASS();
}

TEST group_index_matches_like_rules(void)
{
    mt_matcher_t *m = mt_matcher_new();
    ASSERT(m != NULL);
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "domain", "exact.example.com"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "namespace", "ns.example.org"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "wildcard", "*.wild.net"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "regex", "^r[0-9]+\\.example\\.io$"));
    ASSERT_EQ(MT_OK, mt_matcher_add(m, "subnet", "10.0.0.0/8"));

    ASSERT(mt_matcher_match(m, "exact.example.com"));
    ASSERT_FALSE(mt_matcher_match(m, "sub.exact.example.com"));
    ASSERT(mt_matcher_match(m, "ns.example.org"));
    ASSERT(mt_matcher_match(m, "a.b.ns.example.org"));
    ASSERT(mt_matcher_match(m, ".ns.example.org"));
    ASSERT_FALSE(mt_matcher_match(m, "xns.example.org"));
    ASSERT(mt_matcher_match(m, "a.wild.net"));
    ASSERT_FALSE(mt_matcher_match(m, "wild.net"));
    ASSERT(mt_matcher_match(m, "r42.example.io"));
    ASSERT_FALSE(mt_matcher_match(m, "rx.example.io"));
    ASSERT_FALSE(mt_matcher_match(m, "10.0.0.1"));

    mt_matcher_free(m);
    PASS();
}

TEST regex_workspace_preserves_captures_between_different_rules(void)
{
    mt_matcher_t *m = mt_matcher_new();
    ASSERT(m);
    const char *patterns[] = {
        "^first$", "^([a-z]+)\\.\\1$", "[", "^(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\\10$",
        "^(?<part>foo|bar)-\\k<part>\\.test$", "^(?=([a-z]+)\\.)\\1\\.end$",
    };
    for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
        ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_REGEX, patterns[i]));
    }
    for (int i = 0; i < 4; i++) {
        ASSERT(mt_matcher_match(m, "first"));
        ASSERT(mt_matcher_match(m, "dns.DNS"));
        ASSERT(mt_matcher_match(m, "abcdefghijj"));
        ASSERT_FALSE(mt_matcher_match(m, "abcdefghiji"));
        ASSERT(mt_matcher_match(m, "foo-FOO.test"));
        ASSERT_FALSE(mt_matcher_match(m, "foo-bar.test"));
        ASSERT(mt_matcher_match(m, "dns.end"));
        ASSERT_FALSE(mt_matcher_match(m, "dns.example"));
    }
    mt_matcher_free(m);
    PASS();
}

TEST indexed_rule_ids_follow_the_lookup_that_matched(void)
{
    mt_matcher_t *m = mt_matcher_new();
    ASSERT(m);
    const mt_id_t exact = {{1}}, suffix = {{2}}, glob = {{3}}, regex = {{4}}, other = {{5}};
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "namespace", "example.org", suffix));
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "domain", "api.example.org", exact));
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "domain", "api.example.org", other));
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "namespace", "example.org", other));
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "wildcard", "@mtc:*news*", glob));
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "regex", "^cdn[0-9]+\\.", regex));
    /* Exercise growth of both indexes before reading their stored IDs. */
    for (unsigned i = 0; i < 64; i++) {
        char name[32];
        snprintf(name, sizeof(name), "test%u.net", i);
        ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "domain", name, other));
        ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, "namespace", name, other));
    }
    const mt_id_t *id = mt_matcher_find_rule(m, "api.example.org");
    ASSERT(id && mt_id_equal(*id, exact));
    id = mt_matcher_find_rule(m, "news.example.org");
    ASSERT(id && mt_id_equal(*id, suffix));
    id = mt_matcher_find_rule(m, "NEWS.example.net");
    ASSERT(id && mt_id_equal(*id, glob));
    id = mt_matcher_find_rule(m, "cdn42.example.net");
    ASSERT(id && mt_id_equal(*id, regex));
    ASSERT(!mt_matcher_find_rule(m, "none.example.net"));
    mt_matcher_free(m);
    PASS();
}

TEST wildcard_index_preserves_scan_order(void)
{
    /* Exercise the linear and indexed paths in both source dialects.
     * Earlier matches win even across unrelated table hits and PCRE2. */
    const char *types[] = {"wildcard", "regex", "wildcard", "wildcard", "wildcard", "wildcard",
                           "wildcard", "wildcard", "wildcard", "wildcard", "regex", "wildcard"};
    const char *rules[] = {"*.Case", "^first", "@mtc:*abc*", "*de*", "*.case", "@mtc:*.CASE",
                           "*x.case", "*a?c*", "@mtc:*a\\*b*", "*one*two", "^late", "*de*"};
    const char *names[] = {"", "first.Case", "first.case", "x.case", "aDE.Case", "BdeABC", "WWW.CASE",
                            "x.Case", "case", ".case", "xcase", "x.CaSe", "XXABC", "ABc", "a*b",
                            "aBc", "a?c.X", "AA*B", ".a*c", "one...two", "x.one.twox", "late.case",
                            "late", "late-abc", "absent", "de", "de.case", "abcde", "deabc.case"};
    for (size_t shift = 0; shift < sizeof(rules) / sizeof(*rules); shift++) {
        mt_matcher_t *m = mt_matcher_new();
        ASSERT(m);
        for (unsigned j = 0; j < 32; j++) {
            ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "unrelated*.invalid"));
        }
        size_t count = sizeof(rules) / sizeof(*rules);
        for (size_t j = 0; j < count; j++) {
            size_t pos = (j + shift) % count;
            ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, types[pos], rules[pos], (mt_id_t){{(uint8_t)(pos + 1)}}));
        }
        for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
            unsigned expected = 0;
            for (size_t j = 0; j < count; j++) {
                size_t pos = (j + shift) % count;
                if (m1(types[pos], rules[pos], names[i])) { expected = (unsigned)pos + 1; break; }
            }
            const mt_id_t *id = mt_matcher_find_rule(m, names[i]);
            ASSERT_EQ(expected, id ? id->b[0] : 0);
        }
        mt_matcher_free(m);
    }
    PASS();
}

TEST wildcard_tails_preserve_scan_order(void)
{
    /* The same name can hit short and long buckets, a generic mask, an
     * escaped imported mask, an indexed literal and PCRE2. Compare the
     * winner to checking every rule individually in insertion order. */
    const char *types[] = {"wildcard", "wildcard", "wildcard", "regex", "wildcard",
                           "wildcard", "wildcard", "wildcard", "wildcard", "wildcard"};
    const char *rules[] = {"sv?-*.example.com", "@mtc:SV?-*le.Com", "s*om", "^svc-",
                           "*.example.com", "*EXAM*", "@mtc:svc-\\*.example.com",
                           "a?c-*.EXAMPLE.COM", "s?c-*.x.com", "@mtc:sv?-*example.com"};
    const char *names[] = {"", "x", "svc-.example.com", "svc-*.example.com", "svc-x.COM",
                           "sv1-.example.com", "svC-abc.example.COM", "svc-.EXAMPLE.COM",
                           "SVX-*.EXAMPLE.COM", "abc-.EXAMPLE.COM", "svx-.EXAMple.CoM",
                           "sxc-.x.com", "sxc-a.x.com", "sv12-abc.example.com", "absent.net"};
    size_t count = sizeof(rules) / sizeof(*rules);
    for (size_t shift = 0; shift < count; shift++) {
        mt_matcher_t *m = mt_matcher_new();
        ASSERT(m);
        for (size_t i = 0; i < 32; i++) {
            ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "unused*.invalid"));
        }
        for (size_t j = 0; j < count; j++) {
            size_t pos = (j + shift) % count;
            if (j == count / 2) {
                for (unsigned i = 0; i < 1100; i++) {
                    ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "unused?*.example.com"));
                }
            }
            ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, types[pos], rules[pos], (mt_id_t){{(uint8_t)(pos + 1)}}));
        }
        for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
            unsigned expected = 0;
            for (size_t j = 0; j < count; j++) {
                size_t pos = (j + shift) % count;
                if (m1(types[pos], rules[pos], names[i])) { expected = (unsigned)pos + 1; break; }
            }
            const mt_id_t *id = mt_matcher_find_rule(m, names[i]);
            ASSERT_EQ(expected, id ? id->b[0] : 0);
        }
        mt_matcher_free(m);
    }
    PASS();
}

TEST regex_tails_preserve_scan_order(void)
{
    /* The first indexed regex can appear before the wildcard threshold.
     * Every later pattern must be linked, including the generic chain. */
    const char *types[] = {
        "regex", "wildcard", "regex", "regex", "regex", "regex",
        "regex", "regex", "regex", "regex", "regex", "regex", "regex",
        "wildcard", "regex", "wildcard", "regex",
    };
    const char *rules[] = {
        "^svc[0-9]+[.]example[.]com$", "is?*.different.test", "abc|other\\.host$",
        "(^|\\.)host\\.test$", "(?:^|\\.)sub\\.domain$", "^kettle$",
        "^\\d+x[.]test$", "^allow(*ACCEPT)blocked$", "(?m)^line\\.test$",
        "^quoted\\Q.foo+bar\\E$", "^opt(ional)?\\.test$", "^longvalue[.]test$",
        "(?i)^safe\\.test$", "*.example.com", "^is1abc\\.different\\.test$",
        "*literal*", "^abc.*literal$",
    };
    const char *names[] = {
        "", "svc1.example.com", "SVC42.EXAMPLE.COM", "svc2.example.com\n",
        "svc.example.com", "is1abc.different.test", "is1xyz.different.test",
        "abc", "other.host", "A.host.test", "SUB.domain", "X.sub.domain",
        "host.test", "kettle", "\xe2\x84\xaa" "ettle", "12x.test", "allow",
        "line.test\nmore", "quoted.foo+bar", "opt.test", "optional.test",
        "longvalue.test", "SAFE.test", "abcliteral", "xxliteral", "miss.net",
    };
    size_t count = sizeof(rules) / sizeof(*rules);
    ASSERT_EQ(count, sizeof(types) / sizeof(*types));
    mt_matcher_t *m = mt_matcher_new();
    ASSERT(m);
    for (unsigned i = 0; i < 512; i++) {
        ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "unused*.invalid"));
    }
    for (size_t i = 0; i < count; i++) {
        ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, types[i], rules[i], (mt_id_t){{(uint8_t)(i + 1)}}));
    }
    for (unsigned pass = 0; pass < 2; pass++) {
        if (pass) {
            for (unsigned i = 0; i < 1024; i++) {
                ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "unused?*.test"));
            }
        }
        for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
            unsigned expected = 0;
            for (size_t j = 0; j < count; j++) {
                if (m1(types[j], rules[j], names[i])) { expected = (unsigned)j + 1; break; }
            }
            const mt_id_t *id = mt_matcher_find_rule(m, names[i]);
            ASSERT_EQ(expected, id ? id->b[0] : 0);
        }
    }
    mt_matcher_free(m);
    PASS();
}

TEST wildcard_index_length_boundaries(void)
{
    mt_matcher_t *m = mt_matcher_new();
    ASSERT(m);
    for (unsigned j = 0; j < 32; j++) {
        ASSERT_EQ(MT_OK, mt_matcher_add(m, MT_RULE_WILDCARD, "filler*.test"));
    }
    for (size_t n = 1; n <= 65; n++) {
        char word[65 + 1], suffix[sizeof("@mtc:*") - 1 + sizeof(word)];
        memset(word, 'a', n);
        word[0] = 'z';
        word[n] = '\0';
        snprintf(suffix, sizeof(suffix), "@mtc:*%s", word);
        ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, MT_RULE_WILDCARD, suffix, (mt_id_t){{(uint8_t)n}}));
        char query[600];
        memset(query, 'Y', sizeof(query));
        memset(query + sizeof(query) - 1 - n, 'A', n);
        query[sizeof(query) - 1 - n] = 'Z';
        query[sizeof(query) - 1] = '\0';
        const mt_id_t *id = mt_matcher_find_rule(m, query);
        ASSERT(id && id->b[0] == n);
        query[sizeof(query) - 1 - n] = 'X';
        ASSERT(!mt_matcher_find_rule(m, query));
    }
    /* A short keyword shares the imported table with 64 different
     * suffix lengths. The suffixes only apply at the right boundary. */
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(m, MT_RULE_WILDCARD, "@mtc:*x*", (mt_id_t){{70}}));
    const mt_id_t *id = mt_matcher_find_rule(m, "X.Zaa");
    ASSERT(id && id->b[0] == 3);
    id = mt_matcher_find_rule(m, "ZaaX.");
    ASSERT(id && id->b[0] == 70);
    ASSERT(!mt_matcher_find_rule(m, "Zaa."));
    mt_matcher_free(m);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(domain_exact);
    RUN_TEST(namespace_suffix);
    RUN_TEST(wildcard_go_corpus);
    RUN_TEST(wildcard_literal_dots_and_exact_questions);
    RUN_TEST(wildcard_exhaustive_short_patterns);
    RUN_TEST(wildcard_imported_literals);
    RUN_TEST(keyword_boundaries_and_case_are_local_to_one_lookup);
    RUN_TEST(wildcard_index_preserves_scan_order);
    RUN_TEST(wildcard_tails_preserve_scan_order);
    RUN_TEST(regex_tails_preserve_scan_order);
    RUN_TEST(wildcard_index_length_boundaries);
    RUN_TEST(regex_pcre2);
    RUN_TEST(regex_workspace_preserves_captures_between_different_rules);
    RUN_TEST(invalid_regex_never_matches);
    RUN_TEST(subnet_types_never_match);
    RUN_TEST(group_index_matches_like_rules);
    RUN_TEST(indexed_rule_ids_follow_the_lookup_that_matched);
    GREATEST_MAIN_END();
}
