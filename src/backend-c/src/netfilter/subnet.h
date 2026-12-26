#ifndef MT_NETFILTER_SUBNET_H
#define MT_NETFILTER_SUBNET_H

#include <stdint.h>
#include <string.h>

/* Addresses are always in network byte order. */
static inline void mask_subnet(uint8_t *address, size_t width, uint8_t cidr)
{
    size_t whole = cidr / 8u;
    if (whole >= width) { return; }
    unsigned bits = cidr % 8u;
    if (bits) { address[whole++] &= (uint8_t)(0xffu << (8u - bits)); }
    memset(address + whole, 0, width - whole);
}

#endif
