/*
 * Run only inside a disposable router emulator or isolated test netns
 * with CAP_NET_ADMIN. Uses two fresh, random ipsets and real kernel ACKs.
 *
 * From src/backend-c, with the same compiler/SDK flags as the daemon:
 *   $CC $CFLAGS -std=c11 -D_POSIX_C_SOURCE=200809L -Iinclude \
 *     ../../tools/bench/ipset-refresh.c src/netfilter/ipset.c \
 *     src/netfilter/ipset_nl_real.c src/util/lookup.c src/util/err.c \
 *     src/util/rand.c src/logging/log.c $LDFLAGS -Wl,--wrap=mnl_socket_sendto \
 *     -lmnl -lpthread -o ipset-refresh
 *   ./ipset-refresh 4097 8
 *
 * First fill, then alternate one address per family. Include one expiring
 * entry in each family. Verify every address and timeout outside the timer.
 */
#include "magitrickle/ipset.h"
#include "magitrickle/rand.h"

#include <libmnl/libmnl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static unsigned requests;
ssize_t __real_mnl_socket_sendto(const struct mnl_socket *, const void *, size_t);
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *, const void *, size_t);
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t len) {
    requests++;
    return __real_mnl_socket_sendto(nl, buf, len);
}

static bool check(mt_ipset_t *set, const mt_ipset_entry4_t *a, const mt_ipset_entry6_t *b, size_t n) {
    mt_ipset_entry4_t *v4 = NULL;
    mt_ipset_entry6_t *v6 = NULL;
    size_t n4, n6;
    bool ok = mt_ipset_list4(set, &v4, &n4) == MT_OK && n4 == n &&
              mt_ipset_list6(set, &v6, &n6) == MT_OK && n6 == n;
    for (size_t i = 0; ok && i < n; i++) {
        const uint8_t *x = v4[i].subnet.addr, *y = v6[i].subnet.addr;
        size_t j = (size_t)x[2] * 256 + x[3], k = (size_t)y[14] * 256 + y[15];
        if (j == n) { j = 0; }
        if (k == n) { k = 0; }
        ok = j < n && k < n && v4[i].subnet.cidr == 32 && v6[i].subnet.cidr == 128 &&
             !memcmp(x, a[j].subnet.addr, 4) && !memcmp(y, b[k].subnet.addr, 16) &&
             v4[i].has_timeout == a[j].has_timeout && v4[i].timeout <= a[j].timeout &&
             v6[i].has_timeout == b[k].has_timeout && v6[i].timeout <= b[k].timeout;
    }
    free(v4);
    free(v6);
    return ok;
}

int main(int argc, char **argv) {
    size_t n = argc == 3 ? strtoul(argv[1], NULL, 10) : 0;
    size_t rounds = argc == 3 ? strtoul(argv[2], NULL, 10) : 0;
    if (n < 2 || n > 60000 || !rounds || rounds > 1000) {
        fprintf(stderr, "usage: ipset-refresh entries-per-family[2..60000] rounds[1..1000]\n");
        return 2;
    }
    uint8_t random[12];
    if (mt_random_bytes(random, sizeof random) != MT_OK) { return 1; }
    char name[32] = "bnch_";
    for (size_t i = 0; i < sizeof random; i++) {
        snprintf(name + 5 + i * 2, 3, "%02x", (unsigned)random[i]);
    }
    mt_ipset_entry4_t *a = calloc(n, sizeof(*a));
    mt_ipset_entry6_t *b = calloc(n, sizeof(*b));
    mt_ipset_t *set = mt_ipset_new(mt_ipset_nl_real_new(), name);
    int status = 1;
    if (!a || !b || !set || mt_ipset_enable(set) != MT_OK) { goto done; }
    for (size_t i = 0; i < n; i++) {
        a[i].subnet = (mt_ipv4_subnet_t){{198, 18, (uint8_t)(i >> 8), (uint8_t)i}, 32};
        b[i].subnet = (mt_ipv6_subnet_t){{0x20, 1, 0x0d, 0xb8, [14] = (uint8_t)(i >> 8), (uint8_t)i}, 128};
    }
    a[n-1].has_timeout = b[n-1].has_timeout = true;
    a[n-1].timeout = b[n-1].timeout = 120;
    puts("entries_per_family,round,netlink_send_calls,refresh_ms");
    for (size_t i = 0; i < rounds; i++) {
        size_t row = i % 2 ? n : 0;
        a[0].subnet.addr[2] = b[0].subnet.addr[14] = (uint8_t)(row >> 8);
        a[0].subnet.addr[3] = b[0].subnet.addr[15] = (uint8_t)row;
        requests = 0;
        struct timespec begin, end;
        if (clock_gettime(CLOCK_MONOTONIC, &begin)) { goto done; }
        mt_err_t err = mt_ipset_replace(set, a, n, b, n);
        if (clock_gettime(CLOCK_MONOTONIC, &end)) { goto done; }
        unsigned sends = requests;
        if (err != MT_OK || !check(set, a, b, n)) {
            fprintf(stderr, "round %zu failed after %u sends, replace=%s\n", i, sends, mt_err_str(err));
            goto done;
        }
        double ms = (double)(end.tv_sec - begin.tv_sec) * 1000 + (double)(end.tv_nsec - begin.tv_nsec) / 1e6;
        printf("%zu,%zu,%u,%.3f\n", n, i, sends, ms);
        fflush(stdout);
    }
    status = 0;
done:
    if (set && mt_ipset_disable(set) != MT_OK) { status = 1; }
    mt_ipset_free(set);
    free(a);
    free(b);
    if (status) { fprintf(stderr, "ipset benchmark failed (%s)\n", name); }
    return status;
}
