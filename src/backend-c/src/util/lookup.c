#include "magitrickle/lookup.h"
#include <stdlib.h>
#include <string.h>

/* Long keys have the same lifetime. Pack them into stable blocks so a rehash
 * only moves slots and clearing an ID-only index never scans its capacity. */
struct mt_lookup_keys {
    struct mt_lookup_keys *next;
    size_t remaining;
    unsigned char data[];
};

static unsigned char *copy_key(mt_lookup_t *map, const void *key, size_t len) {
    struct mt_lookup_keys *block = map->keys;
    if (!block || block->remaining < len) {
        size_t bytes = map->len < 32 ? 256 : 4096;
        if (bytes < len) { bytes = len; }
        if (bytes > SIZE_MAX - sizeof(*block)) { return NULL; }
        block = malloc(sizeof(*block) + bytes);
        if (!block) { return NULL; }
        block->remaining = bytes;
        block->next = map->keys;
        map->keys = block;
    }
    block->remaining -= len;
    return memcpy(block->data + block->remaining, key, len);
}

static uint32_t hash_bytes(const void *key, size_t len) {
    const unsigned char *p = key;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= UINT64_C(1099511628211);
    }
    /* Mix high bits into the bucket mask (especially for four-byte IDs). */
    h ^= h >> 33;
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    return (uint32_t)h ? (uint32_t)h : 1;
}

static size_t find_slot(const mt_lookup_t *map, const void *key, size_t len, uint32_t hash) {
    size_t i = (size_t)hash & (map->cap - 1);
    while (map->entries[i].hash) {
        const mt_lookup_entry_t *e = &map->entries[i];
        if (e->hash == hash && e->key_len == len) {
            const unsigned char *bytes = len <= sizeof(e->small) ? e->small : e->key;
            if (!len || memcmp(bytes, key, len) == 0) { break; }
        }
        i = (i + 1) & (map->cap - 1);
    }
    return i;
}

bool mt_lookup_get(const mt_lookup_t *map, const void *key, size_t len, size_t *value) {
    if (!map->cap || len > UINT32_MAX) { return false; }
    const mt_lookup_entry_t *e = &map->entries[find_slot(map, key, len, hash_bytes(key, len))];
    if (!e->hash) { return false; }
    if (value) { *value = e->value; }
    return true;
}

mt_err_t mt_lookup_reserve(mt_lookup_t *map, size_t count) {
    if (count <= map->cap / 2) { return MT_OK; }
    size_t cap = map->cap ? map->cap : 32;
    while (cap / 2 < count) {
        if (cap > SIZE_MAX / 2 / sizeof(mt_lookup_entry_t)) { return MT_ERR_NOMEM; }
        cap *= 2;
    }
    mt_lookup_entry_t *entries = calloc(cap, sizeof(*entries));
    if (!entries) { return MT_ERR_NOMEM; }
    for (size_t i = 0; i < map->cap; i++) {
        const mt_lookup_entry_t *e = &map->entries[i];
        if (!e->hash) { continue; }
        size_t slot = (size_t)e->hash & (cap - 1);
        while (entries[slot].hash) { slot = (slot + 1) & (cap - 1); }
        entries[slot] = *e;
    }
    free(map->entries);
    map->entries = entries;
    map->cap = cap;
    return MT_OK;
}

mt_err_t mt_lookup_put(mt_lookup_t *map, const void *key, size_t len, size_t value,
                       bool *inserted) {
    return mt_lookup_get_or_put(map, key, len, &value, inserted);
}

mt_err_t mt_lookup_get_or_put(mt_lookup_t *map, const void *key, size_t len, size_t *value,
                              bool *inserted) {
    if (inserted) { *inserted = false; }
    if (len > UINT32_MAX) { return MT_ERR_NOMEM; }
    uint32_t hash = hash_bytes(key, len);
    size_t slot = 0;
    if (map->cap) {
        slot = find_slot(map, key, len, hash);
        if (map->entries[slot].hash) {
            *value = map->entries[slot].value;
            return MT_OK;
        }
    }
    if (map->len >= map->cap / 2) {
        mt_err_t err = mt_lookup_reserve(map, map->len + 1);
        if (err != MT_OK) { return err; }
        slot = find_slot(map, key, len, hash);
    }
    mt_lookup_entry_t *entry = &map->entries[slot];
    if (len > sizeof(entry->small)) {
        entry->key = copy_key(map, key, len);
        if (!entry->key) { return MT_ERR_NOMEM; }
    } else if (len) {
        memcpy(entry->small, key, len);
    }
    entry->key_len = (uint32_t)len;
    entry->value = *value;
    entry->hash = hash;
    map->len++;
    if (inserted) { *inserted = true; }
    return MT_OK;
}

void mt_lookup_clear(mt_lookup_t *map) {
    while (map->keys) {
        struct mt_lookup_keys *block = map->keys;
        map->keys = block->next;
        free(block);
    }
    free(map->entries);
    memset(map, 0, sizeof(*map));
}
