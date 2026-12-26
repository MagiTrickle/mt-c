#include "greatest.h"
#include <string.h>
#include "magitrickle/lookup.h"
#include "magitrickle/id_pool.h"

TEST copied_keys_survive_growth_and_duplicate_insertion(void) {
    mt_lookup_t map = {0};
    size_t value = 99;
    ASSERT_FALSE(mt_lookup_get(&map, "missing", 7, &value));
    ASSERT_EQ((size_t)99, value);
    for (uint32_t key = 0; key < 50000; key++) {
        bool inserted = false;
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, &key, sizeof(key), key, &inserted));
        ASSERT(inserted);
    }
    ASSERT_EQ((size_t)50000, map.len);
    for (uint32_t key = 0; key < 50000; key++) {
        bool inserted = true;
        ASSERT(mt_lookup_get(&map, &key, sizeof(key), &value));
        ASSERT_EQ((size_t)key, value);
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, &key, sizeof(key), 99999, &inserted));
        ASSERT_FALSE(inserted);
        ASSERT(mt_lookup_get(&map, &key, sizeof(key), &value));
        ASSERT_EQ((size_t)key, value);
    }
    ASSERT_EQ((size_t)50000, map.len);
    mt_lookup_clear(&map);
    ASSERT(map.entries == NULL);
    ASSERT_EQ((size_t)0, map.cap);
    ASSERT_EQ((size_t)0, map.len);
    mt_lookup_clear(&map);
    PASS();
}

TEST binary_empty_keys_and_reuse(void) {
    mt_lookup_t map = {0};
    unsigned char key[] = {'a', 0, 'b'};
    const unsigned char original[] = {'a', 0, 'b'};
    size_t value;
    ASSERT_EQ(MT_OK, mt_lookup_put(&map, key, sizeof(key), 17, NULL));
    memset(key, 0xff, sizeof(key));
    ASSERT(mt_lookup_get(&map, original, sizeof(original), &value));
    ASSERT_EQ((size_t)17, value);
    ASSERT_FALSE(mt_lookup_get(&map, key, sizeof(key), NULL));
    ASSERT_EQ(MT_OK, mt_lookup_put(&map, NULL, 0, 42, NULL));
    ASSERT(mt_lookup_get(&map, NULL, 0, &value));
    ASSERT_EQ((size_t)42, value);
    mt_lookup_clear(&map);
    ASSERT_FALSE(mt_lookup_get(&map, NULL, 0, NULL));
    ASSERT_EQ(MT_OK, mt_lookup_put(&map, original, sizeof(original), 23, NULL));
    ASSERT(mt_lookup_get(&map, original, sizeof(original), &value));
    ASSERT_EQ((size_t)23, value);
    mt_lookup_clear(&map);
    PASS();
}

TEST mixed_key_lengths_survive_reserve_and_rehash(void) {
    mt_lookup_t map = {0};
    ASSERT_EQ(MT_OK, mt_lookup_reserve(&map, 0));
    ASSERT_EQ((size_t)0, map.cap);
    ASSERT_EQ(MT_OK, mt_lookup_reserve(&map, 200));
    size_t capacity = map.cap;
    unsigned char key[20];
    for (size_t i = 0; i < 2000; i++) {
        size_t len = 4 + i % 17;
        memset(key, 0x5a, sizeof(key));
        key[1] = (unsigned char)i;
        key[2] = (unsigned char)(i >> 8);
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, key, len, i, NULL));
        if (i < 200) { ASSERT_EQ(capacity, map.cap); }
    }
    ASSERT(map.cap > capacity);
    ASSERT_EQ(MT_OK, mt_lookup_reserve(&map, 10000));
    ASSERT_EQ(MT_ERR_NOMEM, mt_lookup_reserve(&map, SIZE_MAX));
    for (size_t i = 0; i < 2000; i++) {
        size_t len = 4 + i % 17, value;
        key[1] = (unsigned char)i;
        key[2] = (unsigned char)(i >> 8);
        ASSERT(mt_lookup_get(&map, key, len, &value));
        ASSERT_EQ(i, value);
        ASSERT_FALSE(mt_lookup_get(&map, key, len - 1, NULL));
    }
    mt_lookup_clear(&map);
    PASS();
}

TEST long_binary_keys_survive_caller_reuse_and_table_growth(void) {
    mt_lookup_t map = {0};
    unsigned char key[8193] = {0};
    for (size_t i = 0; i < 48; i++) {
        key[sizeof(key) - 1] = (unsigned char)i;
        ASSERT_EQ(MT_OK, mt_lookup_put(&map, key, sizeof(key), i, NULL));
    }
    ASSERT_EQ(MT_OK, mt_lookup_reserve(&map, 4096));
    for (size_t i = 0; i < 48; i++) {
        key[sizeof(key) - 1] = (unsigned char)i;
        bool inserted;
        size_t value = 99;
        ASSERT_EQ(MT_OK, mt_lookup_get_or_put(&map, key, sizeof(key), &value, &inserted));
        ASSERT_FALSE(inserted);
        ASSERT_EQ(i, value);
    }
    mt_lookup_clear(&map);
    size_t value = 42;
    ASSERT_EQ(MT_OK, mt_lookup_get_or_put(&map, key, sizeof(key), &value, NULL));
    ASSERT_EQ(42u, value);
    value = 0;
    ASSERT(mt_lookup_get(&map, key, sizeof(key), &value)); ASSERT_EQ(42u, value);
    mt_lookup_clear(&map);
    PASS();
}

TEST id_membership_survives_growth_zero_and_exhaustion(void) {
    mt_id_set_t ids = {0};
    for (uint32_t i = 0; i < 100000; i++) {
        mt_id_t id;
        memcpy(id.b, &i, sizeof(i));
        ASSERT_FALSE(mt_id_set_has(&ids, id));
        ASSERT_EQ(MT_OK, mt_id_set_add(&ids, id));
    }
    ASSERT_EQ(MT_ERR_NOMEM, mt_id_set_reserve(&ids, SIZE_MAX));
    for (uint32_t i = 0; i < 100000; i++) {
        mt_id_t id;
        memcpy(id.b, &i, sizeof(i));
        ASSERT(mt_id_set_has(&ids, id));
        ASSERT_EQ(MT_ERR_EXIST, mt_id_set_add(&ids, id));
    }
    mt_id_set_clear(&ids);
    ASSERT_FALSE(mt_id_set_has(&ids, (mt_id_t){0}));
    PASS();
}

TEST id_draw_skips_zero_existing_and_generated_ids(void) {
    mt_id_set_t previous = {0};
    mt_id_pool_t pool = {.ids = {{{0}}, {{1}}, {{2}}, {{2}}, {{3}}}, .available = 5};
    ASSERT_EQ(MT_OK, mt_id_set_add(&previous, (mt_id_t){{1}}));
    mt_id_t first, second;
    ASSERT_EQ(MT_OK, mt_id_pool_unique(&pool, &previous, &first));
    ASSERT_EQ(MT_OK, mt_id_pool_unique(&pool, &previous, &second));
    ASSERT_EQ(2, first.b[0]); ASSERT_EQ(3, second.b[0]);
    ASSERT_FALSE(mt_id_set_has(&previous, first));
    mt_id_set_clear(&pool.used);
    mt_id_set_clear(&previous);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(id_membership_survives_growth_zero_and_exhaustion);
    RUN_TEST(id_draw_skips_zero_existing_and_generated_ids);
    RUN_TEST(copied_keys_survive_growth_and_duplicate_insertion);
    RUN_TEST(binary_empty_keys_and_reuse);
    RUN_TEST(mixed_key_lengths_survive_reserve_and_rehash);
    RUN_TEST(long_binary_keys_survive_caller_reuse_and_table_growth);
    GREATEST_MAIN_END();
}
