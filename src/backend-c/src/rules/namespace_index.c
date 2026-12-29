#include "magitrickle/namespace_index.h"
#include "magitrickle/file_input.h"
#include "magitrickle/large_alloc.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

enum {
    HEADER_SIZE = 20,
    MAX_KEYS = 2000000,
    MAX_COMPACT_KEYS = 100000000,
    MAX_PAYLOAD = 64 * 1024 * 1024,
    MAX_NAME = 253,
    RESTART = 16,
    PAGE_KEYS = 512,
    PAGE_RUNS = PAGE_KEYS / RESTART,
    MAX_PAGES = (MAX_COMPACT_KEYS + PAGE_KEYS - 1) / PAGE_KEYS,
};

_Static_assert(MAX_PAGES >= MAX_KEYS / RESTART, "budget must cover either offset table");

/* One allocation. Keep the file's front-coded keys as-is, adding only one
 * offset per run (flat) or page (compact). All fields except refs are
 * immutable after publication. */
struct mt_namespace_index {
    atomic_uint refs;
    uint32_t count;
    uint32_t runs;
    uint32_t min_length;
    uint32_t crc;
    uint8_t lower[MT_NAMESPACE_PREFIX_BYTES], upper[MT_NAMESPACE_PREFIX_BYTES];
    bool compact, exact;
    size_t storage;
    const uint8_t *payload;
    uint32_t offsets[];
};

/* Bound all loads together, including partially read files and snapshots
 * still held by readers. Leave room for replacing one maximum-sized set. */
#define INDEX_BUDGET (2u * (sizeof(mt_namespace_index_t) + MAX_PAYLOAD + \
                           MAX_PAGES * sizeof(uint32_t)))
static atomic_size_t live_bytes;

static size_t index_budget(void)
{
    size_t cap = mt_large_budget();
    return cap < INDEX_BUDGET ? cap : INDEX_BUDGET;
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

static int compare(const uint8_t *a, size_t na, const uint8_t *b, size_t nb)
{
    int cmp = memcmp(a, b, na < nb ? na : nb);
    return cmp ? cmp : (na > nb) - (na < nb);
}

/* A compact page has a common stem, a 1-based reference (zero means
 * inline), and for inline pages, a LE32 offset per 16-key run followed
 * by front-coded tails. Only full pages may refer to other full pages.
 * References always point directly to previously validated inline data. */
static const uint8_t *page_at(const mt_namespace_index_t *index, uint32_t page)
{
    return index->payload + index->offsets[page];
}

static const uint8_t *page_table(const mt_namespace_index_t *index, const uint8_t *page)
{
    uint32_t link = read_le32(page + 1 + page[0]);
    if (link) { page = page_at(index, link - 1); }
    return page + 5 + page[0];
}

/* Compare a stem and the first tail in a run without joining the strings. */
static int compare_start(const uint8_t *page, const uint8_t *record,
                         const uint8_t *key, size_t len)
{
    size_t stem = page[0];
    int cmp = memcmp(page + 1, key, len < stem ? len : stem);
    if (cmp || len <= stem) { return cmp ? cmp : 1; }
    return compare(record + 2, record[1], key + stem, len - stem);
}

typedef struct {
    uint8_t key[MAX_NAME];
    uint8_t labels[MAX_NAME + 1];
    size_t length;
    bool exact;
} previous_t;

/* Record the running label length so a long common prefix only needs
 * validating once, including at the join between a stem and a tail. */
static bool extend(previous_t *prev, size_t prefix, const uint8_t *part, size_t n)
{
    if (prefix + n > MAX_NAME) { return false; }
    uint8_t label = prev->labels[prefix];
    for (size_t j = 0; j < n; j++) {
        uint8_t c = part[j];
        if (c == '.') {
            if (!label) { return false; }
            label = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  (prev->exact && c >= 'A' && c <= 'Z') ||
                  c == '-' || c == '_') || ++label > 63) { return false; }
        }
        prev->key[prefix + j] = c;
        prev->labels[prefix + j + 1] = label;
    }
    prev->length = prefix + n;
    return true;
}

/* Shared record grammar for the original index and the inline pages.
 * A compact page carries run offsets on disk, a flat index builds them. */
static bool check_records(mt_namespace_index_t *index, previous_t *prev, size_t stem,
                          uint32_t count, const uint8_t *table, const uint8_t **cursor,
                          const uint8_t *end)
{
    const uint8_t *start = *cursor, *p = start;
    for (uint32_t i = 0; i < count; i++) {
        if (end - p < 2) { return false; }
        if (i % RESTART == 0) {
            if (p[0]) { return false; }
            if (table) {
                uint32_t offset = read_le32(table + sizeof(uint32_t) * (i / RESTART));
                if (offset != (uint32_t)(p - start)) { return false; }
            } else {
                index->offsets[i / RESTART] = (uint32_t)(p - start);
            }
        }
        size_t prefix = stem + p[0], tail = p[1];
        p += 2;
        if (!tail || tail > (size_t)(end - p) || prefix > prev->length) { return false; }
        /* The first key of a compact page is compared before replacing
         * the previous stem. All other comparisons share prefix bytes. */
        if (i && compare(prev->key + prefix, prev->length - prefix, p, tail) >= 0) { return false; }
        if (!extend(prev, prefix, p, tail) || !prev->labels[prev->length]) { return false; }
        if (prev->length < index->min_length) {
            if (index->min_length > MAX_NAME) { memcpy(index->lower, prev->key, sizeof(index->lower)); }
            index->min_length = (uint32_t)prev->length;
        }
        p += tail;
    }
    *cursor = p;
    return true;
}

/* Reusing a page with the same stem length and final label length preserves
 * both DNS length constraints and the position of dots at the join. Restore
 * just its last run to check ordering across the next page boundary. */
static bool check_reference(previous_t *prev, const uint8_t *source, const uint8_t *table)
{
    size_t stem = source[0], label = 0;
    while (label < stem && source[stem - label] != '.') { label++; }
    if (prev->labels[stem] != label) { return false; }
    const uint8_t *data = table + sizeof(uint32_t) * PAGE_RUNS;
    const uint8_t *p = data + read_le32(data - sizeof(uint32_t));
    for (unsigned i = 0; i < RESTART; i++) {
        size_t prefix = stem + p[0], tail = p[1];
        memcpy(prev->key + prefix, p + 2, tail);
        prev->length = prefix + tail;
        p += 2 + tail;
    }
    return true;
}

static bool validate(mt_namespace_index_t *index, size_t size)
{
    previous_t prev = {.exact = index->exact};
    const uint8_t *p = index->payload, *end = p + size;
    index->min_length = MAX_NAME + 1;
    if (!index->compact) {
        if (!check_records(index, &prev, 0, index->count, NULL, &p, end)) { return false; }
        memcpy(index->upper, prev.key, sizeof(index->upper));
        return p == end;
    }
    for (uint32_t i = 0; i < index->runs; i++) {
        if (end - p < 5 || p[0] >= MAX_NAME || end - p < 5 + p[0]) { return false; }
        index->offsets[i] = (uint32_t)(p - index->payload);
        const uint8_t *page = p;
        size_t stem = *p;
        p += 1 + stem;
        uint32_t link = read_le32(p);
        p += 4;
        uint32_t count = index->count - i * PAGE_KEYS;
        if (count > PAGE_KEYS) { count = PAGE_KEYS; }
        size_t bytes = sizeof(uint32_t) * ((count + RESTART - 1u) / RESTART);
        const uint8_t *source = NULL;
        if (link) {
            if (link > i || count != PAGE_KEYS) { return false; }
            source = page_at(index, link - 1);
            if (source[0] != stem || read_le32(source + 1 + stem)) { return false; }
        } else if (bytes + 2 > (size_t)(end - p)) {
            return false;
        }
        const uint8_t *table = source ? source + 5 + stem : p;
        const uint8_t *first = table + bytes;
        if (first[1] > (size_t)(end - first - 2)) { return false; }
        if (i && compare_start(page, first, prev.key, prev.length) <= 0) { return false; }
        if (!extend(&prev, 0, page + 1, stem)) { return false; }
        if (source) {
            if (!check_reference(&prev, source, table)) { return false; }
        } else {
            p = first;
            if (!check_records(index, &prev, stem, count, table, &p, end)) { return false; }
        }
    }
    memcpy(index->upper, prev.key, sizeof(index->upper));
    return p == end;
}

static mt_err_t read_exact(mt_file_input_t *input, uint8_t *p, size_t len)
{
    size_t got;
    mt_err_t err = mt_file_input_read(input, p, len, &got);
    if (err != MT_OK) { return err; }
    return got == len ? MT_OK : MT_ERR_PROTO;
}

static mt_err_t check_end(mt_file_input_t *input)
{
    uint8_t extra;
    size_t got;
    mt_err_t err = mt_file_input_read(input, &extra, 1, &got);
    if (err != MT_OK) { return err; }
    return got ? MT_ERR_PROTO : MT_OK;
}

/* The checksum only shortlists a candidate. Compare every decoded byte
 * and check EOF (including the gzip trailer) before sharing the immutable
 * allocation. A different payload with the same CRC needs a fresh load. */
static mt_err_t compare_previous(mt_file_input_t *input, mt_namespace_index_t *previous,
                                 size_t size, mt_namespace_index_t **out)
{
    uint8_t buffer[8192];
    for (size_t pos = 0; pos < size;) {
        size_t n = size - pos;
        if (n > sizeof(buffer)) { n = sizeof(buffer); }
        mt_err_t err = read_exact(input, buffer, n);
        if (err != MT_OK) { return err; }
        if (memcmp(previous->payload + pos, buffer, n) != 0) { return MT_ERR_AGAIN; }
        pos += n;
    }
    mt_err_t err = check_end(input);
    if (err != MT_OK) { return err; }
    *out = mt_namespace_index_retain(previous);
    return *out ? MT_OK : MT_ERR_LIMIT;
}

static mt_err_t load_index(mt_file_input_t *input, off_t length, mt_namespace_index_t *previous,
                           mt_namespace_index_t **out)
{
    uint8_t header[HEADER_SIZE];
    mt_err_t err = read_exact(input, header, sizeof(header));
    if (err != MT_OK) { return err; }
    bool exact = memcmp(header, "MTDNIDX2", 8) == 0;
    bool compact = exact || memcmp(header, "MTNSIDX2", 8) == 0;
    if (!compact && memcmp(header, "MTNSIDX1", 8) != 0) { return MT_ERR_PROTO; }
    uint32_t count = read_le32(header + 8);
    uint32_t size = read_le32(header + 12);
    uint32_t crc = read_le32(header + 16);
    if (count > (compact ? MAX_COMPACT_KEYS : MAX_KEYS) || size > MAX_PAYLOAD) {
        return MT_ERR_LIMIT;
    }
    if (!count || (!input->gzip && length != HEADER_SIZE + (off_t)size)) { return MT_ERR_PROTO; }
    uint32_t step = compact ? PAGE_KEYS : RESTART;
    uint32_t runs = (count + step - 1u) / step;
    if (compact) {
        if (size < 5u * runs || size > (uint64_t)count * (MAX_NAME + 11u)) { return MT_ERR_PROTO; }
    } else if (size < 3u * count || size > (MAX_NAME + 2u) * count) {
        return MT_ERR_PROTO;
    }
    /* With the limits above the sum fits even on 32-bit targets. */
    size_t storage = sizeof(mt_namespace_index_t) + runs * sizeof(uint32_t) + size;
    if (previous && previous->storage == storage && previous->compact == compact &&
        previous->exact == exact && previous->count == count && previous->crc == crc) {
        return compare_previous(input, previous, size, out);
    }
    if (!reserve_storage(storage)) { return MT_ERR_LIMIT; }
    mt_namespace_index_t *index = mt_large_alloc(storage);
    if (!index) {
        atomic_fetch_sub_explicit(&live_bytes, storage, memory_order_relaxed);
        return MT_ERR_NOMEM;
    }
    index->storage = storage;
    atomic_init(&index->refs, 1);
    index->count = count;
    index->runs = runs;
    index->compact = compact;
    index->exact = exact;
    index->crc = crc;
    uint8_t *payload = (uint8_t *)(index->offsets + runs);
    index->payload = payload;
    err = read_exact(input, payload, size);
    if (err == MT_OK) { err = check_end(input); }
    if (err == MT_OK && (crc32(0, payload, size) != crc || !validate(index, size))) {
        err = MT_ERR_PROTO;
    }
    if (err != MT_OK) { mt_namespace_index_release(index); return err; }
    *out = index;
    return MT_OK;
}

static mt_err_t load_file(FILE *file, mt_namespace_index_t *previous, mt_namespace_index_t **out)
{
    struct stat st;
    if (fstat(fileno(file), &st) < 0) { return mt_err_from_errno(errno); }
    if (!S_ISREG(st.st_mode)) { return MT_ERR_INVAL; }
    if (st.st_size < HEADER_SIZE) { return MT_ERR_PROTO; }
    mt_file_input_t input;
    mt_err_t err = mt_file_input_begin(&input, file, HEADER_SIZE + MAX_PAYLOAD);
    if (err != MT_OK) { return err; }
    /* Leave room for DEFLATE framing on incompressible input. */
    off_t limit = HEADER_SIZE + MAX_PAYLOAD + (input.gzip ? MAX_PAYLOAD / 64 : 0);
    err = st.st_size > limit ? MT_ERR_LIMIT : load_index(&input, st.st_size, previous, out);
    (void)mt_file_input_finish(&input, false); /* load_index checks exact EOF. */
    return err;
}

mt_err_t mt_namespace_index_load(const char *path, mt_namespace_index_t **out)
{
    return mt_namespace_index_reload(path, NULL, out);
}

mt_err_t mt_namespace_index_reload(const char *path, mt_namespace_index_t *previous,
                                  mt_namespace_index_t **out)
{
    if (!out) { return MT_ERR_INVAL; }
    *out = NULL;
    if (!path || !*path) { return MT_ERR_INVAL; }
    /* Don't wait for writers on an accidental FIFO before fstat. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) { return mt_err_from_errno(errno); }
    FILE *file = fdopen(fd, "rb");
    if (!file) {
        mt_err_t err = mt_err_from_errno(errno);
        close(fd);
        return err;
    }
    mt_err_t err = load_file(file, previous, out);
    if (previous && err == MT_ERR_AGAIN) {
        err = fseek(file, 0, SEEK_SET) == 0 ? load_file(file, NULL, out) : MT_ERR_IO;
    }
    fclose(file);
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
        mt_large_free(index, storage);
        atomic_fetch_sub_explicit(&live_bytes, storage, memory_order_relaxed);
    }
}

size_t mt_namespace_index_count(const mt_namespace_index_t *index)
{
    return index ? index->count : 0;
}

/* Track matching bytes in the selected run to skip known mismatches
 * without rebuilding any names. */
static bool scan_run(const uint8_t *p, uint32_t count, const uint8_t *key, size_t len)
{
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

static uint32_t page_count(const mt_namespace_index_t *index, uint32_t page)
{
    uint32_t n = index->count - page * PAGE_KEYS;
    return n > PAGE_KEYS ? PAGE_KEYS : n;
}

/* Find the last page starting at or before key, then do the regular
 * restart search within its shared tail block. */
static bool contains_compact(const mt_namespace_index_t *index, const uint8_t *key, size_t len)
{
    uint32_t lo = 0, hi = index->runs;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        const uint8_t *page = page_at(index, mid);
        size_t stem = page[0];
        int cmp = memcmp(page + 1, key, len < stem ? len : stem);
        if (!cmp && len > stem) {
            uint32_t runs = (page_count(index, mid) + RESTART - 1u) / RESTART;
            const uint8_t *first = page_table(index, page) + sizeof(uint32_t) * runs;
            cmp = compare(first + 2, first[1], key + stem, len - stem);
            if (!cmp) { return true; }
        }
        if (cmp < 0) { lo = mid + 1; }
        else { hi = mid; }
    }
    if (!lo) { return false; }
    const uint8_t *page = page_at(index, lo - 1);
    size_t stem = page[0];
    if (len <= stem || memcmp(page + 1, key, stem) != 0) { return false; }
    key += stem;
    len -= stem;
    uint32_t count = page_count(index, lo - 1);
    uint32_t runs = (count + RESTART - 1u) / RESTART;
    const uint8_t *table = page_table(index, page);
    const uint8_t *data = table + sizeof(uint32_t) * runs;
    lo = 1; /* The first run starts below the requested key. */
    hi = runs;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        const uint8_t *p = data + read_le32(table + sizeof(uint32_t) * mid);
        int cmp = compare(p + 2, p[1], key, len);
        if (!cmp) { return true; }
        if (cmp < 0) { lo = mid + 1; }
        else { hi = mid; }
    }
    uint32_t run = lo - 1;
    const uint8_t *p = data + read_le32(table + sizeof(uint32_t) * run);
    return scan_run(p, count - run * RESTART, key, len);
}

static bool contains(const mt_namespace_index_t *index, const uint8_t *key, size_t len)
{
    if (index->compact) { return contains_compact(index, key, len); }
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
    return scan_run(p, count, key, len);
}

bool mt_namespace_index_exact(const mt_namespace_index_t *index)
{
    return index && index->exact;
}

bool mt_namespace_index_in_range(const mt_namespace_index_t *index,
                                const uint8_t prefix[MT_NAMESPACE_PREFIX_BYTES])
{
    /* Every candidate suffix starts with these bytes in reversed order.
     * A short entry may be followed by extra query labels, so use only
     * bytes common to the length of every key, including that entry. */
    size_t n = index->min_length;
    if (n > MT_NAMESPACE_PREFIX_BYTES) { n = MT_NAMESPACE_PREFIX_BYTES; }
    return memcmp(prefix, index->lower, n) >= 0 && memcmp(prefix, index->upper, n) <= 0;
}

/* Dots inside a wire label are escaped in DNS presentation names. An
 * even number of preceding backslashes still leaves a real separator. */
static bool label_start(const char *name, size_t pos)
{
    if (!pos) { return true; }
    if (name[pos - 1] != '.') { return false; }
    size_t start = pos - 1;
    while (start && name[start - 1] == '\\') { start--; }
    return (pos - 1 - start) % 2 == 0;
}

bool mt_namespace_index_match_wildcard(const mt_namespace_index_t *index, const char *name, size_t len)
{
    if (!index || !index->exact || !name || len <= index->min_length) { return false; }
    /* The '*' in an ordinary glob consumes any prefix, even an empty
     * one. Its following dot is literal, including after a backslash. */
    uint8_t key[MAX_NAME];
    for (size_t i = 0; i < len - 1 && i < MAX_NAME; i++) {
        size_t pos = len - 1 - i;
        key[i] = (uint8_t)name[pos];
        if (i + 1 == MT_NAMESPACE_PREFIX_BYTES && !mt_namespace_index_in_range(index, key)) {
            return false;
        }
        if (i + 1 >= index->min_length && name[pos - 1] == '.' && contains(index, key, i + 1)) {
            return true;
        }
    }
    return false;
}

bool mt_namespace_index_match(const mt_namespace_index_t *index, const char *name)
{
    if (!index || !name) { return false; }
    uint8_t key[MAX_NAME];
    size_t len = strlen(name);
    if (index->exact) {
        if (len < index->min_length || len > MAX_NAME) { return false; }
        for (size_t i = 0; i < len; i++) { key[i] = (uint8_t)name[len - 1 - i]; }
        return contains(index, key, len);
    }
    /* Only suffixes stored in the index are length-limited. An extra
     * subdomain or a leading dot must not suppress an otherwise valid hit. */
    for (size_t i = 0; i < len && i < MAX_NAME; i++) {
        size_t pos = len - 1 - i;
        /* Namespace lists use lowercase DNS A-labels. A client or upstream
         * may change case while preserving the name (DNS 0x20 encoding). */
        uint8_t c = (uint8_t)name[pos];
        key[i] = c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
        if (i + 1 >= index->min_length && label_start(name, pos) &&
            contains(index, key, i + 1)) {
            return true;
        }
    }
    return false;
}
