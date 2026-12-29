/* Fail one cJSON allocation at a time. A response must either contain
 * the entire list or fail without retaining any unattached subtree. */
#include "greatest.h"

#include <stdlib.h>
#include <string.h>
#include "magitrickle/rules_json.h"

static size_t calls, fail_at, live;

static void *tracked_alloc(size_t bytes)
{
    if (++calls == fail_at) { return NULL; }
    void *ptr = malloc(bytes);
    if (ptr) { live++; }
    return ptr;
}

static void tracked_free(void *ptr)
{
    if (ptr) { live--; }
    free(ptr);
}

enum response { SINGLE, GROUP, GROUP_RULES, SUB, SYNC, PREVIEW, SUMMARY };

static cJSON *build(enum response mode)
{
    mt_rule_t rule = {.type = MT_RULE_DOMAIN, .rule = "x.test", .name = "name", .enable = true};
    mt_rule_t *rules[] = {&rule, &rule, &rule};
    mt_group_t group = {.rules = rules, .n_rules = 3, .profile = "p", .name = "group"};
    mt_sub_rule_t row = {.type = MT_RULE_NAMESPACE, .rule = "DOMAIN-SUFFIX,y.test"};
    mt_sub_rule_t *rows[] = {&row, &row, &row};
    mt_sub_override_t override = {.type = MT_RULE_DOMAIN, .rule = "DOMAIN-SUFFIX,y.test", .enable = 0};
    mt_sub_override_t *overrides[] = {&override};
    mt_subscription_t sub = {.rules = rows, .n_rules = 3, .name = "sub", .profile = "p",
        .fetch_iface = "wan", .overrides = overrides, .n_overrides = 1};
    /* All referenced strings above have static storage. The generated
     * identifier must own a copy independent of its formatting buffer. */
    switch (mode) {
    case SINGLE: return mt_rule_json(&rule);
    case GROUP: return mt_group_json(&group, true);
    case GROUP_RULES: return mt_group_rules_json(&group);
    case SUB: return mt_subscription_json(&sub);
    case SYNC: return mt_subscription_sync_json(&sub);
    case PREVIEW: return mt_sub_preview_json(rows, 3, false);
    case SUMMARY: return mt_sub_preview_json(rows, 3, true);
    }
    return NULL;
}

TEST all_response_builders_release_partial_trees(void)
{
    cJSON_Hooks hooks = {.malloc_fn = tracked_alloc, .free_fn = tracked_free};
    for (int mode = SINGLE; mode <= SUMMARY; mode++) {
        size_t count = 0;
        for (size_t i = 0; i == 0 || i <= count; i++) {
            calls = 0;
            fail_at = i;
            cJSON_InitHooks(&hooks);
            cJSON *out = build((enum response)mode);
            bool complete = out != NULL;
            if (!i) { count = calls; }
            cJSON_Delete(out);
            cJSON_InitHooks(NULL);
            ASSERT(count > 0);
            ASSERT_EQ(i == 0, complete);
            ASSERT_EQ((size_t)0, live);
        }
    }
    PASS();
}

TEST rejected_children_are_consumed(void)
{
    fail_at = 0;
    cJSON_Hooks hooks = {.malloc_fn = tracked_alloc, .free_fn = tracked_free};
    cJSON_InitHooks(&hooks);
    bool attached = mt_json_append(NULL, build(GROUP));
    bool added = mt_json_add_static(NULL, "subscription", build(SUB));
    cJSON_InitHooks(NULL);
    ASSERT_FALSE(attached);
    ASSERT_FALSE(added);
    ASSERT_EQ((size_t)0, live);
    PASS();
}

/* Compare the large-list encoder to the serializer for individual rows.
 * The last row exceeds the fixed scratch space. Include quotes, control
 * characters and array punctuation that must remain inside the string. */
TEST large_responses_match_serialized_rows(void)
{
    char long_text[1024];
    memset(long_text, '\\', sizeof(long_text));
    long_text[sizeof(long_text) - 1] = '\0';
    mt_rule_t r = {.type = MT_RULE_REGEX, .name = "a\t\nФильтр", .rule = "\"}],\n[{}\\", .enable = true};
    mt_rule_t last = {.name = "", .rule = long_text, .type = MT_RULE_DOMAIN};
    mt_sub_rule_t s = {.type = MT_RULE_WILDCARD, .rule = "DOMAIN-KEYWORD,\\\r\b\f\001"};
    mt_sub_rule_t end = {.rule = long_text, .enable = true};
    mt_rule_t *rules[257];
    mt_sub_rule_t *rows[257];
    for (size_t i = 0; i < 257; i++) {
        rules[i] = i == 255 ? &last : &r;
        rows[i] = i == 255 ? &end : &s;
    }
    for (size_t count = 255; count <= 257; count++) {
        mt_group_t group = {.rules = rules, .n_rules = count};
        for (size_t sub = 0; sub <= 1; sub++) {
            cJSON *expected = cJSON_CreateObject();
            ASSERT(expected);
            cJSON *arr = cJSON_AddArrayToObject(expected, "rules");
            ASSERT(arr);
            for (size_t i = 0; i < count; i++) {
                cJSON *one = NULL;
                if (sub) {
                    cJSON *tmp = mt_sub_preview_json(&rows[i], 1, false);
                    ASSERT(tmp);
                    one = cJSON_DetachItemFromArray(cJSON_GetObjectItem(tmp, "rules"), 0);
                    cJSON_Delete(tmp);
                } else {
                    one = mt_rule_json(rules[i]);
                }
                ASSERT(mt_json_append(arr, one));
            }
            cJSON *response = sub ? mt_sub_preview_json(rows, count, false) : mt_group_rules_json(&group);
            ASSERT(response);
            char *want = mt_json_dump(expected), *got = mt_json_dump(response);
            cJSON_Delete(expected);
            cJSON_Delete(response);
            ASSERT(want && got);
            ASSERT_STR_EQ(want, got);
            cJSON_free(want);
            cJSON_free(got);
        }
    }
    PASS();
}

TEST large_response_allocation_failures(void)
{
    mt_rule_t r = {.name = "", .type = MT_RULE_DOMAIN, .rule = "ok.test"};
    mt_rule_t *rows[256];
    for (size_t i = 0; i < 256; i++) { rows[i] = &r; }
    mt_group_t g = {.rules = rows, .n_rules = 256};
    cJSON_Hooks hooks = {.malloc_fn = tracked_alloc, .free_fn = tracked_free};
    size_t count = 0;
    for (size_t i = 0; i == 0 || i <= count; i++) {
        calls = 0;
        fail_at = i;
        cJSON_InitHooks(&hooks);
        cJSON *out = mt_group_rules_json(&g);
        bool complete = out != NULL;
        if (!i) { count = calls; }
        cJSON_Delete(out);
        cJSON_InitHooks(NULL);
        ASSERT_EQ(i == 0, complete);
        ASSERT_EQ((size_t)0, live);
    }
    ASSERT(count > 256);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(all_response_builders_release_partial_trees);
    RUN_TEST(rejected_children_are_consumed);
    RUN_TEST(large_responses_match_serialized_rows);
    RUN_TEST(large_response_allocation_failures);
    GREATEST_MAIN_END();
}
