#include "magitrickle/id.h"
#include "magitrickle/id_pool.h"

#include <stdlib.h>
#include <string.h>

#include "magitrickle/rand.h"

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

mt_err_t mt_id_parse(const char *s, mt_id_t *out)
{
    if (s == NULL || strlen(s) != 8) {
        return MT_ERR_INVAL;
    }
    mt_id_t id;
    for (int i = 0; i < 4; i++) {
        int hi = hex_val(s[(size_t)i * 2]);
        int lo = hex_val(s[(size_t)i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return MT_ERR_INVAL;
        }
        id.b[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = id;
    return MT_OK;
}

void mt_id_format(mt_id_t id, char *buf)
{
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 4; i++) {
        buf[(size_t)i * 2] = digits[id.b[i] >> 4];
        buf[(size_t)i * 2 + 1] = digits[id.b[i] & 0x0f];
    }
    buf[8] = '\0';
}

bool mt_id_is_zero(mt_id_t id)
{
    return id.b[0] == 0 && id.b[1] == 0 && id.b[2] == 0 && id.b[3] == 0;
}

bool mt_id_equal(mt_id_t a, mt_id_t b)
{
    return memcmp(a.b, b.b, 4) == 0;
}

mt_id_t mt_id_random(void)
{
    mt_id_t id = {{0, 0, 0, 0}};
    mt_random_bytes(id.b, sizeof(id.b));
    return id;
}

/* Only used in memory. Equality of all four bytes is endian-independent. */
static uint32_t id_word(mt_id_t id)
{
    uint32_t word;
    memcpy(&word, id.b, sizeof(word));
    return word;
}

static size_t id_slot(const mt_id_set_t *set, uint32_t key)
{
    uint32_t hash = key ^ (key >> 16);
    hash *= UINT32_C(0x7feb352d);
    hash ^= hash >> 15;
    size_t i = (size_t)hash & (set->cap - 1);
    while (set->slots[i] && set->slots[i] != key) { i = (i + 1) & (set->cap - 1); }
    return i;
}

mt_err_t mt_id_set_reserve(mt_id_set_t *set, size_t count)
{
    if (count <= set->cap / 2) { return MT_OK; }
    size_t cap = set->cap ? set->cap : 16;
    while (cap / 2 < count) {
        if (cap > SIZE_MAX / 2 / sizeof(*set->slots)) { return MT_ERR_NOMEM; }
        cap *= 2;
    }
    uint32_t *slots = calloc(cap, sizeof(*slots));
    if (!slots) { return MT_ERR_NOMEM; }
    mt_id_set_t old = *set;
    set->slots = slots;
    set->cap = cap;
    for (size_t i = 0; i < old.cap; i++) {
        uint32_t key = old.slots[i];
        if (key) { slots[id_slot(set, key)] = key; }
    }
    free(old.slots);
    return MT_OK;
}

bool mt_id_set_has(const mt_id_set_t *set, mt_id_t id)
{
    uint32_t key = id_word(id);
    if (!key) { return set->has_zero; }
    return set->cap && set->slots[id_slot(set, key)] != 0;
}

mt_err_t mt_id_set_add(mt_id_set_t *set, mt_id_t id)
{
    uint32_t key = id_word(id);
    if (!key) {
        if (set->has_zero) { return MT_ERR_EXIST; }
        set->has_zero = true;
        return MT_OK;
    }
    size_t slot = 0;
    if (set->cap) {
        slot = id_slot(set, key);
        if (set->slots[slot]) { return MT_ERR_EXIST; }
    }
    if (set->count >= set->cap / 2) {
        mt_err_t err = mt_id_set_reserve(set, set->count + 1);
        if (err != MT_OK) { return err; }
        slot = id_slot(set, key);
    }
    set->slots[slot] = key;
    set->count++;
    return MT_OK;
}

void mt_id_set_clear(mt_id_set_t *set)
{
    free(set->slots);
    *set = (mt_id_set_t){0};
}

mt_err_t mt_id_pool_unique(mt_id_pool_t *pool, const mt_id_set_t *baseline, mt_id_t *out)
{
    for (unsigned attempt = 0; attempt < 128; attempt++) {
        if (pool->next == pool->available) {
            mt_err_t err = mt_random_bytes((uint8_t *)pool->ids, sizeof(pool->ids));
            if (err != MT_OK) { return err; }
            pool->next = 0;
            pool->available = sizeof(pool->ids) / sizeof(pool->ids[0]);
        }
        mt_id_t id = pool->ids[pool->next++];
        if (mt_id_is_zero(id) || (baseline && mt_id_set_has(baseline, id))) { continue; }
        mt_err_t err = mt_id_set_add(&pool->used, id);
        if (err == MT_ERR_EXIST) { continue; }
        if (err == MT_OK) { *out = id; }
        return err;
    }
    return MT_ERR_SYS;
}
