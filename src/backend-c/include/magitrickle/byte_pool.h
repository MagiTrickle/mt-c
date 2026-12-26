/* Stable storage for byte-aligned keys with a common lifetime. */
#ifndef MAGITRICKLE_BYTE_POOL_H
#define MAGITRICKLE_BYTE_POOL_H
#include <stdint.h>
#include <stdlib.h>

typedef struct mt_byte_block {
    struct mt_byte_block *next;
    size_t remaining;
    unsigned char data[];
} mt_byte_block_t;

static inline void *mt_byte_pool_alloc(mt_byte_block_t **head, size_t len, size_t count)
{
    mt_byte_block_t *block = *head;
    if (!block || block->remaining < len) {
        size_t bytes = !count ? 64 : count < 32 ? 256 : 4096;
        if (bytes < len) { bytes = len; }
        if (bytes > SIZE_MAX - sizeof(*block)) { return NULL; }
        block = malloc(sizeof(*block) + bytes);
        if (!block) { return NULL; }
        block->remaining = bytes;
        block->next = *head;
        *head = block;
    }
    block->remaining -= len;
    return block->data + block->remaining;
}

static inline void mt_byte_pool_clear(mt_byte_block_t *head)
{
    while (head) {
        mt_byte_block_t *next = head->next;
        free(head);
        head = next;
    }
}

#endif
