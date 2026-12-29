#ifndef MAGITRICKLE_DOMAIN_HASH_H
#define MAGITRICKLE_DOMAIN_HASH_H

#include <stddef.h>
#include <stdint.h>

/* The cache and exact matcher use the low bits of the same domain hash.
 * Preserve the original seed and bucket order. Truncating each step to
 * size_t leaves those bits unchanged on 32-bit routers. */
static inline size_t mt_domain_hash_byte(size_t h, unsigned char c)
{
    return (h ^ c) * (size_t)UINT64_C(1099511628211);
}

static inline size_t mt_domain_hash(const char *s)
{
    size_t h = (size_t)UINT64_C(1469598103934665603);
    for (const unsigned char *p = (const unsigned char *)s; *p != 0; p++) {
        h = mt_domain_hash_byte(h, *p);
    }
    return h;
}

#endif
