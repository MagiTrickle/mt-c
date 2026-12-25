/* Both raw netlink envelopes and arbitrary IP payloads reach the exact
 * production parser. The verdict boundary is the only substituted call. */
#include "../../src/platform/dnsqueue.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t len);

ssize_t __wrap_mnl_socket_sendto(const struct mnl_socket *nl, const void *buf, size_t len)
{
    (void)nl;
    const uint8_t *p = buf;
    if (len != 32 || be32(p + 24) != NF_ACCEPT) { abort(); }
    return (ssize_t)len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    mt_log_set_level(MT_LOG_DISABLED);
    mt_dnsqueue_t q = {.cfg = {.queue_num = 3553}, .fd = -1};
    (void)dispatch_datagram(&q, data, size, true, 0, NULL);
    (void)observe_packet(&q, data, size);
    tcp_clear(&q);
    /* Reach the stream parser with a known handshake and arbitrary DNS
     * framing, split prefixes/payloads and identical retransmissions. Raw
     * packet fuzzing above still exercises malformed TCP/IP headers. */
    if (size && size <= 65537) {
        uint8_t *segment = calloc(1, size + 20);
        if (segment) {
            const uint8_t server[4] = {192, 0, 2, 1}, client[4] = {192, 0, 2, 2};
            segment[1] = 53; segment[2] = 0x4e; segment[3] = 0x55;
            segment[12] = 0x50; segment[13] = 0x12;
            (void)observe_tcp(&q, segment, 20, AF_INET, server, client);
            size_t off = 0;
            for (unsigned part = 0; off < size; part++) {
                size_t n = part == 0 ? 1U : (part < 8 ? (size - off + 1) / 2 : size - off);
                uint32_t seq = (uint32_t)off + 1U;
                segment[4] = (uint8_t)(seq >> 24); segment[5] = (uint8_t)(seq >> 16);
                segment[6] = (uint8_t)(seq >> 8); segment[7] = (uint8_t)seq;
                segment[13] = 0x18;
                memcpy(segment + 20, data + off, n);
                (void)observe_tcp(&q, segment, n + 20, AF_INET, server, client);
                (void)observe_tcp(&q, segment, n + 20, AF_INET, server, client);
                off += n;
            }
            free(segment);
        }
    }
    tcp_clear(&q);
    return 0;
}
