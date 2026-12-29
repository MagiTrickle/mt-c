/* Compare actual wire bytes with the independent cJSON builders. Split
 * headers, escapes and UTF-8 characters at arbitrary buffer boundaries. */
#include "greatest.h"

#include <stdlib.h>
#include <string.h>

#include "../../src/api/rules_output.h"

enum { ROWS = 257 };

typedef struct {
    const char *expected;
    size_t pos, length;
    bool mismatch;
} visit_probe_t;

static void check_piece(void *ud, const char *bytes, size_t n)
{
    visit_probe_t *p = ud;
    if (p->mismatch || n > p->length - p->pos ||
        memcmp(p->expected + p->pos, bytes, n)) {
        p->mismatch = true;
        return;
    }
    p->pos += n;
}

static cJSON *response(mt_group_t *g, mt_subscription_t *s, mt_rows_output_t **rows)
{
    cJSON *root = cJSON_CreateObject();
    if (!root ||
        !mt_json_add_static(root, "group", mt_group_output(g, true, rows)) ||
        !mt_json_add_static(root, "sync", mt_subscription_sync_output(s, rows)) ||
        !mt_json_add_static(root, "list", mt_group_rules_output(g, rows)) ||
        !mt_json_add_static(root, "subscription", mt_subscription_output(s, rows)) ||
        !mt_json_add_static(root, "preview", mt_sub_preview_output(s->rules, s->n_rules, false, rows)) ||
        !mt_json_add_static(root, "summary", mt_sub_preview_output(s->rules, s->n_rules, true, rows)) ||
        !mt_json_add_static(root, "suffix", cJSON_CreateString("\036"))) {
        cJSON_Delete(root);
        return NULL;
    }
    return root;
}

TEST bytes_and_content_length_survive_concurrent_edits(void)
{
    /* All non-NUL control bytes, quotes, backslash, slash and raw UTF-8. */
    char text[96];
    for (int i = 1; i <= 31; i++) { text[i - 1] = (char)i; }
    strcpy(text + 31, "a\"/b\\ёж\\u001e");
    char *large = malloc(70001);
    ASSERT(large);
    memset(large, 'x', 70000);
    large[32767] = '\n';
    large[65535] = 30;
    large[70000] = 0;
    mt_rule_t *group[ROWS];
    mt_sub_rule_t *sub[ROWS];
    for (size_t i = 0; i < ROWS; i++) {
        group[i] = mt_rule_new_fields(i % 2 ? text : "", "domain", i ? "a.test" : large);
        sub[i] = mt_cached_rule_new(i % 3 ? "wildcard" : text, text);
        ASSERT(group[i] && sub[i]);
        group[i]->id = (mt_id_t){{1, 0, 255, (uint8_t)i}};
        sub[i]->id = (mt_id_t){{(uint8_t)i, 1, 2, 3}};
        group[i]->enable = (i & 1) == 0;
        sub[i]->enable = (i & 1) != 0;
    }
    free(large);
    mt_group_t g = {.name = text, .rules = group, .n_rules = ROWS, .priority = 365};
    mt_sub_override_t override = {.rule = text, .type = "namespace", .enable = 1};
    mt_sub_override_t *overrides[] = {&override};
    mt_subscription_t s = {.name = text, .rules = sub, .n_rules = ROWS, .url = text,
                           .overrides = overrides, .n_overrides = 1, .last_update = 123};
    cJSON *tree = response(&g, &s, NULL);
    ASSERT(tree);
    char *expected = mt_json_dump(tree);
    ASSERT(expected);
    cJSON_Delete(tree);
    mt_rows_output_t *rows = NULL;
    tree = response(&g, &s, &rows);
    ASSERT(tree && rows);
    visit_probe_t visit = {.expected = expected, .length = strlen(expected)};
    ASSERT_EQ(MT_ERR_AGAIN, mt_rows_visit_step(rows, tree, check_piece, &visit));
    ASSERT_EQ(0u, visit.pos); /* still measuring */
    /* Replace both live vectors between slices of the length pass. */
    for (size_t i = 0; i < ROWS; i++) {
        ASSERT_EQ(2, group[i]->extra_refs);
        ASSERT_EQ(3, sub[i]->extra_refs);
        mt_rule_free(group[i]);
        ASSERT_EQ(MT_OK, mt_sub_rule_detach(&sub[i]));
        sub[i]->enable = !sub[i]->enable;
        mt_sub_rule_free(sub[i]);
        group[i] = NULL;
        sub[i] = NULL;
    }
    mt_err_t err;
    size_t slices = 0;
    do {
        size_t start = visit.pos;
        err = mt_rows_visit_step(rows, tree, check_piece, &visit);
        ASSERT(!visit.mismatch);
        if (visit.pos != start) { slices++; }
    } while (err == MT_ERR_AGAIN);
    ASSERT_EQ(MT_OK, err);
    ASSERT(slices > 2);
    ASSERT_EQ(visit.length, visit.pos);

    /* As for config snapshots, add an envelope after computing the
     * revision. Reuse measured lengths with different metadata. */
    cJSON *envelope = cJSON_CreateObject();
    ASSERT(envelope && mt_json_add_static(envelope, "config", tree));
    cJSON *reference = cJSON_CreateObject();
    ASSERT(reference && mt_json_add_static(reference, "config", cJSON_CreateRaw(expected)));
    cJSON_free(expected);
    expected = mt_json_dump(reference);
    ASSERT(expected);
    cJSON_Delete(reference);
    size_t total = 0;
    ASSERT(mt_rows_prepare(rows, envelope, &total));
    ASSERT_EQ(strlen(expected), total);
    cJSON_Delete(envelope);
    memset(text, 0, sizeof(text));
    size_t used = 0, step = 0;
    uint8_t buffer[32768];
    const size_t chunks[] = {1, 3, 2, 4093, 7, 32768, 13};
    while (used < total) {
        size_t cap = chunks[step++ % (sizeof(chunks) / sizeof(chunks[0]))];
        size_t n = mt_rows_next(rows, buffer, cap);
        ASSERT(n && n <= cap && n <= total - used);
        ASSERT_EQ(0, memcmp(buffer, expected + used, n));
        used += n;
    }
    ASSERT_EQ(0u, mt_rows_next(rows, buffer, sizeof(buffer)));
    mt_rows_release(rows);
    cJSON_free(expected);
    PASS();
}

TEST abort_during_measurement_or_partial_override_visit(void)
{
    mt_rule_t rule = {.type = "domain", .rule = "foo.test"};
    mt_sub_rule_t cached = {.type = "domain", .rule = "bar.test"};
    mt_rule_t *group[ROWS];
    mt_sub_rule_t *sub[ROWS];
    for (size_t i = 0; i < ROWS; i++) { group[i] = &rule; sub[i] = &cached; }
    mt_group_t g = {.rules = group, .n_rules = ROWS};
    char *long_rule = malloc(90001);
    ASSERT(long_rule);
    memset(long_rule, '\n', 90000);
    long_rule[90000] = 0;
    mt_sub_override_t entry = {.rule = long_rule, .enable = -1};
    mt_sub_override_t *overrides[] = {&entry};
    mt_subscription_t s = {.rules = sub, .n_rules = ROWS, .overrides = overrides, .n_overrides = 1};
    cJSON *reference = response(&g, &s, NULL);
    ASSERT(reference);
    char *expected = mt_json_dump(reference);
    ASSERT(expected);
    cJSON_Delete(reference);
    for (int mode = 0; mode < 3; mode++) {
        mt_rows_output_t *out = NULL;
        cJSON *tree = response(&g, &s, &out);
        ASSERT(tree && out);
        visit_probe_t visit = {.expected = expected, .length = strlen(expected)};
        size_t steps = 0;
        mt_err_t err;
        do {
            size_t start = visit.pos;
            err = mt_rows_visit_step(out, tree, check_piece, &visit);
            ASSERT(!visit.mismatch && visit.pos - start <= 65536);
            ASSERT(++steps < 64);
            if (!mode || (mode == 1 && visit.pos >= 131072)) { break; }
        } while (err == MT_ERR_AGAIN);
        ASSERT_EQ(mode < 2 ? MT_ERR_AGAIN : MT_OK, err);
        if (mode == 0) { ASSERT_EQ(0u, visit.pos); }
        if (mode == 2) { ASSERT_EQ(visit.length, visit.pos); }
        cJSON_Delete(tree);
        ASSERT_EQ(2 * ROWS, rule.extra_refs);
        ASSERT_EQ(3 * ROWS, cached.extra_refs);
        mt_rows_release(out);
        ASSERT_EQ(0, rule.extra_refs);
        ASSERT_EQ(0, cached.extra_refs);
    }
    free(long_rule);
    cJSON_free(expected);
    PASS();
}

TEST shared_group_survives_edits_and_out_of_order_disconnects(void)
{
    mt_group_t live = {0};
    for (size_t i = 0; i < ROWS; i++) {
        mt_rule_t *row = mt_rule_new_fields("old", "domain", "before.test");
        ASSERT(row);
        row->id = (mt_id_t){{(uint8_t)i, (uint8_t)(i >> 8), 0, 0}};
        ASSERT_EQ(MT_OK, mt_group_add_rule(&live, row));
    }
    mt_group_publish_rules(&live);
    ASSERT(live.vector);
    cJSON *ref = mt_group_rules_json(&live);
    ASSERT(ref);
    char *expected = mt_json_dump(ref);
    ASSERT(expected);
    cJSON_Delete(ref);
    mt_rows_output_t *a = NULL, *b = NULL;
    cJSON *first = mt_group_rules_output(&live, &a);
    cJSON *second = mt_group_rules_output(&live, &b);
    ASSERT(first && second && a && b);
    /* Both readers keep a single reference to this vector. */
    for (size_t i = 0; i < ROWS; i++) { ASSERT_EQ(0, live.rules[i]->extra_refs); }
    mt_rule_t *replacement = mt_rule_new_fields("new", "domain", "after.test");
    ASSERT(replacement);
    ASSERT_EQ(MT_ERR_STATE, mt_group_add_rule(&live, replacement));
    mt_group_t changed = {0};
    ASSERT_EQ(MT_OK, mt_group_share_rules(&changed, &live));
    ASSERT(!changed.vector && changed.rules != live.rules);
    mt_rule_free(changed.rules[0]);
    changed.rules[0] = replacement;
    mt_group_publish_rules(&changed);
    ASSERT(changed.vector && changed.vector != live.vector);
    mt_group_clear_rules(&live);
    ASSERT(!live.vector && !live.rules && !live.n_rules);
    ASSERT_EQ(1, changed.rules[1]->extra_refs);
    cJSON_Delete(first);
    mt_rows_release(a);
    ASSERT_EQ(1, changed.rules[1]->extra_refs);
    size_t bytes;
    ASSERT(mt_rows_prepare(b, second, &bytes));
    cJSON_Delete(second);
    ASSERT_EQ(strlen(expected), bytes);
    uint8_t buf[513];
    size_t pos = 0;
    while (pos < bytes) {
        size_t n = mt_rows_next(b, buf, sizeof(buf));
        ASSERT(n && n <= bytes - pos);
        ASSERT_EQ(0, memcmp(expected + pos, buf, n));
        pos += n;
    }
    mt_rows_release(b);
    cJSON_free(expected);
    ASSERT_EQ(0, changed.rules[1]->extra_refs);
    ASSERT_STR_EQ("after.test", changed.rules[0]->rule);
    mt_rule_t *append = mt_rule_new_fields("", "keyword", "append");
    ASSERT(append);
    ASSERT_EQ(MT_OK, mt_group_add_rule(&changed, append));
    ASSERT(!changed.vector && changed.n_rules == ROWS + 1);
    mt_group_clear_rules(&changed);
    PASS();
}

TEST cached_lengths_follow_only_the_complete_immutable_vector(void)
{
    mt_group_t g = {.name = "shared"};
    for (size_t i = 0; i < 1025; i++) {
        mt_rule_t *r = mt_rule_new_fields("", "domain", i == 512 ? "escaped\"\n.test" : "x.test");
        ASSERT(r);
        r->enable = (i & 1) != 0;
        ASSERT_EQ(MT_OK, mt_group_add_rule(&g, r));
    }
    mt_group_publish_rules(&g);
    ASSERT(g.vector);
    cJSON *ref = mt_group_json(&g, true);
    ASSERT(ref);
    char *expected = mt_json_dump(ref);
    cJSON_Delete(ref);
    ASSERT(expected);
    mt_rows_output_t *first = NULL, *other = NULL;
    cJSON *tree = mt_group_output(&g, true, &first);
    ASSERT(tree && first);
    visit_probe_t p = {.expected = expected, .length = strlen(expected)};
    ASSERT_EQ(MT_ERR_AGAIN, mt_rows_visit_step(first, tree, check_piece, &p));
    ASSERT(!p.pos && !mt_group_vector_json_size(g.vector)->bytes);

    /* A concurrent reader finishes its measurement, then disconnects
     * before sending any bytes. Its envelope has different metadata. */
    cJSON *short_tree = mt_group_rules_output(&g, &other);
    size_t length;
    ASSERT(short_tree && other && mt_rows_prepare(other, short_tree, &length));
    ASSERT(length < p.length && mt_group_vector_json_size(g.vector)->bytes);
    mt_rows_release(other);
    cJSON_Delete(short_tree);
    for (int pass = 0; pass < 2; pass++) {
        if (pass) {
            first = NULL;
            tree = mt_group_output(&g, true, &first);
            ASSERT(first && tree);
            p.pos = 0;
            ASSERT_EQ(MT_ERR_AGAIN, mt_rows_visit_step(first, tree, check_piece, &p));
            ASSERT(p.pos > 0); /* the second request skipped the length pass */
        }
        mt_err_t err;
        do { err = mt_rows_visit_step(first, tree, check_piece, &p); } while (err == MT_ERR_AGAIN);
        ASSERT_EQ(MT_OK, err);
        ASSERT(!p.mismatch && p.pos == p.length);
        ASSERT(mt_rows_prepare(first, tree, &length));
        ASSERT_EQ(p.length, length);
        cJSON_Delete(tree);
        mt_rows_release(first);
    }
    mt_group_t edited = {0};
    ASSERT_EQ(MT_OK, mt_group_share_rules(&edited, &g));
    mt_rule_t *last = mt_rule_new_fields("", "domain", "longer-replacement.example");
    ASSERT(last);
    mt_rule_free(edited.rules[1024]);
    edited.rules[1024] = last;
    mt_group_publish_rules(&edited);
    ASSERT(edited.vector && !mt_group_vector_json_size(edited.vector)->bytes);
    cJSON_free(expected);

    /* Concatenate two warm arrays with uncached subscription rows,
     * mutable overrides and a new generation with a longer final row. */
    mt_sub_rule_t cached = {.type = "domain", .rule = "s.test"};
    mt_sub_rule_t *sub[ROWS];
    for (size_t i = 0; i < ROWS; i++) { sub[i] = &cached; }
    mt_sub_override_t override = {.rule = "s.test", .type = "wildcard", .enable = 1};
    mt_sub_override_t *overrides[] = {&override};
    mt_subscription_t s = {.rules = sub, .n_rules = ROWS, .overrides = overrides, .n_overrides = 1};
    ref = response(&g, &s, NULL);
    ASSERT(ref && mt_json_add_static(ref, "changed", mt_group_output(&edited, true, NULL)));
    expected = mt_json_dump(ref);
    ASSERT(expected);
    cJSON_Delete(ref);
    first = NULL;
    tree = response(&g, &s, &first);
    ASSERT(tree && first && mt_json_add_static(tree, "changed", mt_group_output(&edited, true, &first)));
    ASSERT(mt_rows_prepare(first, tree, &length));
    ASSERT_EQ(strlen(expected), length);
    ASSERT(mt_group_vector_json_size(edited.vector)->longest > mt_group_vector_json_size(g.vector)->longest);
    cJSON_Delete(tree);
    mt_group_clear_rules(&g);
    mt_group_clear_rules(&edited);
    uint8_t buf[71];
    for (size_t pos = 0; pos < length;) {
        size_t n = mt_rows_next(first, buf, sizeof(buf));
        ASSERT(n && n <= length - pos && memcmp(expected + pos, buf, n) == 0);
        pos += n;
    }
    ASSERT_EQ(0u, mt_rows_next(first, buf, sizeof(buf)));
    mt_rows_release(first);
    cJSON_free(expected);
    ASSERT_EQ(0u, cached.extra_refs);
    PASS();
}

TEST short_replies_and_aborted_sends(void)
{
    mt_rule_t rule = {.type = "domain", .rule = "foo.test"};
    mt_sub_rule_t cached = {.rule = "domain,foo.test"};
    mt_rule_t *group[ROWS];
    mt_sub_rule_t *sub[ROWS];
    for (size_t i = 0; i < ROWS; i++) { group[i] = &rule; sub[i] = &cached; }
    mt_group_t g = {.rules = group};
    mt_subscription_t s = {.rules = sub};
    mt_rows_output_t *out = NULL;
    cJSON *tree = response(&g, &s, &out);
    ASSERT(tree && !out);
    cJSON_Delete(tree);

    g.n_rules = s.n_rules = 256;
    tree = response(&g, &s, &out);
    ASSERT(tree && out);
    size_t len;
    ASSERT(mt_rows_prepare(out, tree, &len));
    cJSON_Delete(tree);
    uint8_t data[4096];
    ASSERT_EQ(sizeof(data), mt_rows_next(out, data, sizeof(data)));
    ASSERT(rule.extra_refs > 0 && rule.extra_refs < 512);
    ASSERT_EQ(768, cached.extra_refs);
    mt_rows_release(out);
    ASSERT_EQ(0, rule.extra_refs);
    ASSERT_EQ(0, cached.extra_refs);
    PASS();
}

TEST partial_arrays_and_missing_or_extra_markers_fail_closed(void)
{
    mt_rule_t r = {.type = "domain", .rule = "test"};
    mt_rule_t full = {.extra_refs = UINT16_MAX};
    mt_rule_t *group[ROWS];
    for (size_t i = 0; i < ROWS; i++) { group[i] = &r; }
    mt_group_t g = {.rules = group, .n_rules = ROWS};
    mt_rows_output_t *out = NULL;
    group[ROWS - 1] = &full;
    ASSERT(!mt_group_output(&g, true, &out));
    mt_rows_release(out);
    ASSERT_EQ(0, r.extra_refs);
    ASSERT_EQ(UINT16_MAX, full.extra_refs);
    group[ROWS - 1] = &r;
    for (int i = 0; i < 2; i++) {
        out = NULL;
        cJSON *tree = mt_group_output(&g, true, &out);
        ASSERT(tree && out);
        if (i) { ASSERT(mt_json_add_static(tree, "other", cJSON_CreateRaw("\036"))); }
        else { cJSON_DeleteItemFromObjectCaseSensitive(tree, "rules"); }
        size_t len;
        ASSERT(!mt_rows_prepare(out, tree, &len));
        cJSON_Delete(tree);
        mt_rows_release(out);
        ASSERT_EQ(0, r.extra_refs);
    }
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(bytes_and_content_length_survive_concurrent_edits);
    RUN_TEST(abort_during_measurement_or_partial_override_visit);
    RUN_TEST(shared_group_survives_edits_and_out_of_order_disconnects);
    RUN_TEST(cached_lengths_follow_only_the_complete_immutable_vector);
    RUN_TEST(short_replies_and_aborted_sends);
    RUN_TEST(partial_arrays_and_missing_or_extra_markers_fail_closed);
    GREATEST_MAIN_END();
}
