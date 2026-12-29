/* Compare actual wire bytes with the independent cJSON builders. Split
 * headers, escapes and UTF-8 characters at arbitrary buffer boundaries. */
#include "greatest.h"

#include <stdlib.h>
#include <string.h>

#include "../../src/api/rules_output.h"

enum { ROWS = 257 };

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
    size_t total = 0;
    ASSERT(mt_rows_prepare(rows, tree, &total));
    ASSERT_EQ(strlen(expected), total);
    cJSON_Delete(tree);
    /* Handlers have returned. Request fields and both live vectors can
     * change or disappear while a slow connection still has unsent rows. */
    memset(text, 0, sizeof(text));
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
    RUN_TEST(short_replies_and_aborted_sends);
    RUN_TEST(partial_arrays_and_missing_or_extra_markers_fail_closed);
    GREATEST_MAIN_END();
}
