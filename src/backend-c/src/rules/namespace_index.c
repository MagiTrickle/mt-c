#include "magitrickle/namespace_index.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    HEADER_SIZE = 20,
    MAX_KEYS = 2000000,
    MAX_PAYLOAD = 64 * 1024 * 1024,
    MAX_NAME = 253,
    RESTART = 16,
};

/* One allocation. Keep the file's front-coded keys as-is, adding only one
 * offset per independently decodable run. All fields except refs are
 * immutable after publication. */
struct mt_namespace_index {
    atomic_uint refs;
    uint32_t count;
    uint32_t runs;
    uint32_t min_length;
    size_t storage;
    const uint8_t *payload;
    uint32_t offsets[];
};

/* Bound all loads together, including partially read files and snapshots
 * still held by readers. Leave room for replacing one maximum-sized set. */
#define INDEX_BUDGET (2u * (sizeof(mt_namespace_index_t) + MAX_PAYLOAD + \
                           (MAX_KEYS / RESTART) * sizeof(uint32_t)))
static atomic_size_t live_bytes;

static size_t index_budget(void)
{
    /* The format allows two generations up to 64 MiB apiece. Even the
     * first could displace the OS on small routers. Reserve at least 5/8
     * of physical RAM for the kernel, other services and regular rules. */
#ifdef _SC_PHYS_PAGES
    long pages = sysconf(_SC_PHYS_PAGES);
    long bytes = sysconf(_SC_PAGESIZE);
    if (pages > 0 && bytes > 0 && (uint64_t)pages <= UINT64_MAX / (uint64_t)bytes) {
        uint64_t cap = (uint64_t)pages * (uint64_t)bytes / 8 * 3;
        if (cap < INDEX_BUDGET) { return (size_t)cap; }
    }
#endif
    return INDEX_BUDGET;
}

static bool reserve_storage(size_t size)
{
    size_t budget = index_budget();
    size_t used = atomic_load_explicit(&live_bytes, memory_order_relaxed);
    do {
        if (used > budget || size > budget - used) { return false; }
    } while (!atomic_compare_exchange_weak_explicit(&live_bytes, &used, used + size,
                                                    memory_order_relaxed, memory_order_relaxed));
    return true;
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* CRC-32/ISO-HDLC (zlib). A local table avoids shared initialization and
 * a bit-at-a-time loop over the entire list on slow CPUs. */
static uint32_t payload_crc32(const uint8_t *p, size_t len)
{
    uint32_t table[256];
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t v = i;
        for (unsigned j = 0; j < 8; j++) {
            v = (v >> 1) ^ ((v & 1u) ? UINT32_C(0xedb88320) : 0u);
        }
        table[i] = v;
    }
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < len; i++) {
        crc = (crc >> 8) ^ table[(crc ^ p[i]) & 255u];
    }
    return ~crc;
}

static int compare(const uint8_t *a, size_t na, const uint8_t *b, size_t nb)
{
    int cmp = memcmp(a, b, na < nb ? na : nb);
    return cmp ? cmp : (na > nb) - (na < nb);
}

/* Reversed names obey the same label grammar. Save the running label
 * length at each byte so even long common prefixes are validated once. */
static bool validate(mt_namespace_index_t *index, size_t size)
{
    uint8_t previous[MAX_NAME], labels[MAX_NAME + 1] = {0};
    size_t pos = 0, prev_len = 0;
    index->min_length = MAX_NAME;
    for (uint32_t i = 0; i < index->count; i++) {
        if (size - pos < 2) { return false; }
        const uint8_t *record = index->payload + pos;
        size_t prefix = record[0], tail = record[1];
        if (i % RESTART == 0) {
            if (prefix) { return false; }
            index->offsets[i / RESTART] = (uint32_t)pos;
        }
        pos += 2;
        if (!tail || tail > size - pos || prefix > prev_len || prefix + tail > MAX_NAME) {
            return false;
        }
        /* The prefix need not be maximal. Only compare the remaining
         * bytes, including when checking order across run boundaries. */
        const uint8_t *suffix = record + 2;
        if (i && compare(previous + prefix, prev_len - prefix, suffix, tail) >= 0) {
            return false;
        }
        uint8_t label = labels[prefix];
        for (size_t j = 0; j < tail; j++) {
            uint8_t c = suffix[j];
            if (c == '.') {
                if (!label) { return false; }
                label = 0;
            } else {
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_') || ++label > 63) { return false; }
            }
            previous[prefix + j] = c;
            labels[prefix + j + 1] = label;
        }
        if (!label) { return false; }
        prev_len = prefix + tail;
        if (prev_len < index->min_length) { index->min_length = (uint32_t)prev_len; }
        pos += tail;
    }
    return pos == size;
}

static mt_err_t read_exact(int fd, uint8_t *p, size_t len)
{
    while (len) {
        ssize_t n = read(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            return mt_err_from_errno(errno);
        }
        if (!n) { return MT_ERR_PROTO; }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return MT_OK;
}

static mt_err_t load_fd(int fd, mt_namespace_index_t **out)
{
    struct stat st;
    if (fstat(fd, &st) < 0) { return mt_err_from_errno(errno); }
    if (!S_ISREG(st.st_mode)) { return MT_ERR_INVAL; }
    if (st.st_size < HEADER_SIZE) { return MT_ERR_PROTO; }
    if (st.st_size > HEADER_SIZE + MAX_PAYLOAD) { return MT_ERR_LIMIT; }

    uint8_t header[HEADER_SIZE];
    mt_err_t err = read_exact(fd, header, sizeof(header));
    if (err != MT_OK) { return err; }
    if (memcmp(header, "MTNSIDX1", 8)) { return MT_ERR_PROTO; }
    uint32_t count = read_le32(header + 8);
    uint32_t size = read_le32(header + 12);
    uint32_t crc = read_le32(header + 16);
    if (count > MAX_KEYS || size > MAX_PAYLOAD) { return MT_ERR_LIMIT; }
    if (!count || size < 3u * count || size > (MAX_NAME + 2u) * count ||
        st.st_size != (off_t)(HEADER_SIZE + size)) { return MT_ERR_PROTO; }

    uint32_t runs = (count + RESTART - 1u) / RESTART;
    /* With the limits above the sum fits even on 32-bit targets. */
    size_t storage = sizeof(mt_namespace_index_t) + runs * sizeof(uint32_t) + size;
    if (!reserve_storage(storage)) { return MT_ERR_LIMIT; }
    mt_namespace_index_t *index = malloc(storage);
    if (!index) {
        atomic_fetch_sub_explicit(&live_bytes, storage, memory_order_relaxed);
        return MT_ERR_NOMEM;
    }
    index->storage = storage;
    atomic_init(&index->refs, 1);
    index->count = count;
    index->runs = runs;
    uint8_t *payload = (uint8_t *)(index->offsets + runs);
    index->payload = payload;
    err = read_exact(fd, payload, size);
    if (err == MT_OK) {
        uint8_t extra;
        ssize_t n;
        do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
        if (n < 0) { err = mt_err_from_errno(errno); }
        else if (n || payload_crc32(payload, size) != crc || !validate(index, size)) {
            err = MT_ERR_PROTO;
        }
    }
    if (err != MT_OK) { mt_namespace_index_release(index); return err; }
    *out = index;
    return MT_OK;
}

mt_err_t mt_namespace_index_load(const char *path, mt_namespace_index_t **out)
{
    if (!out) { return MT_ERR_INVAL; }
    *out = NULL;
    if (!path || !*path) { return MT_ERR_INVAL; }
    /* Don't wait for writers on an accidental FIFO before fstat. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) { return mt_err_from_errno(errno); }
    mt_err_t err = load_fd(fd, out);
    close(fd);
    return err;
}

mt_namespace_index_t *mt_namespace_index_retain(mt_namespace_index_t *index)
{
    if (!index) { return NULL; }
    unsigned refs = atomic_load_explicit(&index->refs, memory_order_relaxed);
    do {
        if (refs == UINT_MAX) { return NULL; }
    } while (!atomic_compare_exchange_weak_explicit(&index->refs, &refs, refs + 1,
                                                    memory_order_relaxed, memory_order_relaxed));
    return index;
}

void mt_namespace_index_release(mt_namespace_index_t *index)
{
    if (index && atomic_fetch_sub_explicit(&index->refs, 1, memory_order_acq_rel) == 1) {
        size_t storage = index->storage;
        free(index);
        atomic_fetch_sub_explicit(&live_bytes, storage, memory_order_relaxed);
    }
}

size_t mt_namespace_index_count(const mt_namespace_index_t *index)
{
    return index ? index->count : 0;
}

/* Find the last restart <= key. The validated payload cannot change during
 * a lookup. Within that run track the number of bytes matching key, so we
 * can skip tails retaining a known mismatch without rebuilding any names. */
static bool contains(const mt_namespace_index_t *index, const uint8_t *key, size_t len)
{
    uint32_t lo = 0, hi = index->runs;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        const uint8_t *p = index->payload + index->offsets[mid];
        int cmp = compare(p + 2, p[1], key, len);
        if (!cmp) { return true; }
        if (cmp < 0) { lo = mid + 1; }
        else { hi = mid; }
    }
    if (!lo) { return false; }
    uint32_t run = lo - 1;
    const uint8_t *p = index->payload + index->offsets[run];
    uint32_t count = index->count - run * RESTART;
    size_t matched = 0;
    for (uint32_t i = 0; i < RESTART && i < count; i++) {
        size_t prefix = p[0], tail = p[1];
        const uint8_t *suffix = p + 2;
        p = suffix + tail;
        if (prefix > matched) { continue; }
        size_t j = 0;
        while (j < tail && prefix + j < len && suffix[j] == key[prefix + j]) { j++; }
        matched = prefix + j;
        if (j == tail) {
            if (matched == len) { return true; }
        } else if (matched == len || suffix[j] > key[matched]) {
            return false;
        }
    }
    return false;
}

bool mt_namespace_index_match(const mt_namespace_index_t *index, const char *name)
{
    if (!index || !name) { return false; }
    uint8_t key[MAX_NAME];
    size_t len = strlen(name);
    /* Only suffixes stored in the index are length-limited. An extra
     * subdomain or a leading dot must not suppress an otherwise valid hit. */
    for (size_t i = 0; i < len && i < MAX_NAME; i++) {
        size_t pos = len - 1 - i;
        /* Compiled lists use lowercase DNS A-labels. A client or upstream
         * may change case while preserving the name (DNS 0x20 encoding). */
        uint8_t c = (uint8_t)name[pos];
        key[i] = c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
        if (i + 1 >= index->min_length && (!pos || name[pos - 1] == '.') &&
            contains(index, key, i + 1)) {
            return true;
        }
    }
    return false;
}
