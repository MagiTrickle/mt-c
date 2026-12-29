#include "greatest.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#include "magitrickle/namespace_index.h"
#include "magitrickle/rulesnap.h"
#include "magitrickle/paths.h"
#include "magitrickle/version.h"
#include "magitrickle/yamlio.h"

/* example.com and foo.com, with an independently computed zlib checksum. */
static const uint8_t fixture[] =
    "MTNSIDX1" "\x02\0\0\0" "\x12\0\0\0" "\x7a\x15\xa7\x85"
    "\0\x0b" "moc.elpmaxe" "\x04\x03" "oof";

static mt_err_t reload_bytes(const uint8_t *bytes, size_t len, mt_namespace_index_t *previous,
                             mt_namespace_index_t **out)
{
    char path[] = "/tmp/mt-index-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) { return MT_ERR_IO; }
    bool ok = write(fd, bytes, len) == (ssize_t)len;
    close(fd);
    mt_err_t err = ok ? mt_namespace_index_reload(path, previous, out) : MT_ERR_IO;
    unlink(path); /* All lookups must work after the file disappears. */
    return err;
}

static mt_err_t load_bytes(const uint8_t *bytes, size_t len, mt_namespace_index_t **out)
{
    return reload_bytes(bytes, len, NULL, out);
}

static void put32(uint8_t *dest, uint32_t n)
{
    for (unsigned i = 0; i < 4; i++) { dest[i] = (uint8_t)(n >> (i * 8)); }
}

/* Recompute CRC even for malformed data to exercise the structural checks. */
static mt_err_t load_version(const uint8_t *records, size_t len, uint32_t count, bool compact,
                             mt_namespace_index_t **out)
{
    uint8_t bytes[4096] = "MTNSIDX1";
    if (compact) { bytes[7] = '2'; }
    if (len > sizeof(bytes) - 20) { return MT_ERR_IO; }
    put32(bytes + 8, count);
    put32(bytes + 12, (uint32_t)len);
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < len; i++) {
        crc ^= records[i];
        for (unsigned b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
        }
    }
    put32(bytes + 16, ~crc);
    memcpy(bytes + 20, records, len);
    return load_bytes(bytes, len + 20, out);
}

static mt_err_t load_records(const uint8_t *records, size_t len, uint32_t count,
                             mt_namespace_index_t **out)
{
    return load_version(records, len, count, false, out);
}

/* Route only the test's two logical names to disposable files. All I/O,
 * validation, reference counting and YAML staging are production code. */
static char left_file[64], right_file[64];

mt_err_t __real_mt_namespace_index_reload(const char *path, mt_namespace_index_t *previous,
                                         mt_namespace_index_t **out);
mt_err_t __wrap_mt_namespace_index_reload(const char *path, mt_namespace_index_t *previous,
                                         mt_namespace_index_t **out);
mt_err_t __wrap_mt_namespace_index_reload(const char *path, mt_namespace_index_t *previous,
                                         mt_namespace_index_t **out)
{
    if (path && !strcmp(path, MT_APP_STATE_DIR "/lists/left.mtn")) { path = left_file; }
    if (path && !strcmp(path, MT_APP_STATE_DIR "/lists/right.mtn")) { path = right_file; }
    return __real_mt_namespace_index_reload(path, previous, out);
}

static bool write_gzip(const char *path, const void *data, unsigned size)
{
    gzFile file = gzopen(path, "wb");
    if (!file) { return false; }
    bool written = gzwrite(file, data, size) == (int)size;
    return gzclose(file) == Z_OK && written;
}

TEST reload_unchanged_files_without_duplicate_storage(void)
{
    char dir[] = "/tmp/mt-reload-XXXXXX";
    ASSERT(mkdtemp(dir));
    char config[64];
    snprintf(config, sizeof(config), "%s/config.yaml", dir);
    snprintf(left_file, sizeof(left_file), "%s/left.mtn", dir);
    snprintf(right_file, sizeof(right_file), "%s/right.mtn", dir);
    const char yaml[] =
        "configVersion: 0.9.4\n"
        "groups:\n  - id: '12345678'\n    name: Sets\n    interface: blackhole\n"
        "    enable: true\n    rules:\n"
        "      - {id: '11223344', type: namespace-list, rule: left, enable: true}\n"
        "      - {id: '11223345', type: namespace-list, rule: right, enable: true}\n";
    ASSERT(write_gzip(config, yaml, sizeof(yaml) - 1));
    ASSERT(write_gzip(left_file, fixture, sizeof(fixture) - 1));
    ASSERT(write_gzip(right_file, fixture, sizeof(fixture) - 1));
    mt_config_t active = {0}, candidate = {0};
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&active));
    ASSERT_EQ(MT_OK, mt_config_load_file(&active, config));
    ASSERT_EQ(1u, active.n_groups);
    ASSERT_EQ(2u, active.groups[0]->n_rules);
    mt_rule_t **old = active.groups[0]->rules;
    ASSERT(old[0]->namespace_index && old[1]->namespace_index);
    ASSERT_EQ(MT_ERR_INVAL, mt_config_load_replacement(&active, config, &active));

    /* A failed second file must release the borrowed first index.
     * Leave the original header untouched to force an exact comparison. */
    uint8_t changed[sizeof(fixture) - 1];
    memcpy(changed, fixture, sizeof(changed));
    changed[sizeof(changed) - 1] = 'z';
    ASSERT(write_gzip(right_file, changed, sizeof(changed)));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
    ASSERT_EQ(MT_ERR_PROTO, mt_config_load_replacement(&candidate, config, &active));
    mt_config_clear(&candidate);
    ASSERT(mt_namespace_index_match(old[1]->namespace_index, "foo.com"));

    ASSERT(write_gzip(right_file, fixture, sizeof(fixture) - 1));
    struct stat st;
    ASSERT_EQ(0, stat(right_file, &st));
    ASSERT_EQ(0, truncate(right_file, st.st_size - 1));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
    ASSERT_EQ(MT_ERR_PROTO, mt_config_load_replacement(&candidate, config, &active));
    mt_config_clear(&candidate);
    ASSERT_EQ(0, unlink(right_file));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
    ASSERT_EQ(MT_ERR_INVAL, mt_config_load_replacement(&candidate, config, &active));
    mt_config_clear(&candidate);

    /* Repack the left list without gzip. Change only the second list,
     * keeping the number and length of its names identical. */
    FILE *left = fopen(left_file, "wb");
    ASSERT(left);
    ASSERT_EQ(sizeof(fixture) - 1, fwrite(fixture, 1, sizeof(fixture) - 1, left));
    ASSERT_EQ(0, fclose(left));
    put32(changed + 16, (uint32_t)crc32(0, changed + 20, sizeof(changed) - 20));
    ASSERT(write_gzip(right_file, changed, sizeof(changed)));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
    ASSERT_EQ(MT_OK, mt_config_load_replacement(&candidate, config, &active));
    mt_rule_t **next = candidate.groups[0]->rules;
    ASSERT(old[0]->namespace_index == next[0]->namespace_index);
    ASSERT(old[1]->namespace_index != next[1]->namespace_index);
    ASSERT(mt_namespace_index_match(old[1]->namespace_index, "foo.com"));
    ASSERT_FALSE(mt_namespace_index_match(old[1]->namespace_index, "zoo.com"));
    /* Compact records are immutable, but their list files can change even
     * when the owner, position and every field are still identical. */
    char compact[64];
    snprintf(compact, sizeof(compact), "%s/config.mtc", dir);
    ASSERT_EQ(MT_OK, mt_config_export_file(&active, "0.8", compact, MT_CONFIG_COMPACT));
    mt_config_t reread;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&reread));
    ASSERT_EQ(MT_OK, mt_config_load_replacement(&reread, compact, &active));
    mt_rule_t **stored = reread.groups[0]->rules;
    ASSERT(stored[0] != old[0] && stored[1] != old[1]);
    ASSERT(stored[0]->namespace_index == old[0]->namespace_index);
    ASSERT(stored[1]->namespace_index != old[1]->namespace_index);
    ASSERT(mt_namespace_index_match(stored[1]->namespace_index, "zoo.com"));
    ASSERT(mt_namespace_index_match(old[1]->namespace_index, "foo.com"));
    mt_config_clear(&reread);
    ASSERT_EQ(0, unlink(compact));
    mt_config_clear(&active);
    ASSERT(mt_namespace_index_match(next[0]->namespace_index, "foo.com"));
    ASSERT_FALSE(mt_namespace_index_match(next[1]->namespace_index, "foo.com"));
    ASSERT(mt_namespace_index_match(next[1]->namespace_index, "zoo.com"));

    /* A YAML anchor selects the full-document fallback. */
    const char prefix[] = "metadata: &tag value\n";
    char anchored[sizeof(prefix) + sizeof(yaml)];
    snprintf(anchored, sizeof(anchored), "%s%s", prefix, yaml);
    ASSERT(write_gzip(config, anchored, (unsigned)strlen(anchored)));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&active));
    ASSERT_EQ(MT_OK, mt_config_load_replacement(&active, config, &candidate));
    ASSERT(active.groups[0]->rules[0]->namespace_index == next[0]->namespace_index);
    ASSERT(active.groups[0]->rules[1]->namespace_index == next[1]->namespace_index);
    mt_config_clear(&active);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&active));
    ASSERT_EQ(MT_ERR_INVAL, mt_config_load_buffer_replacement(&active, yaml, strlen(yaml), &active));
    ASSERT_EQ(MT_OK, mt_config_load_buffer_replacement(&active, yaml, strlen(yaml), &candidate));
    ASSERT(active.groups[0]->rules[0]->namespace_index == next[0]->namespace_index);
    ASSERT(active.groups[0]->rules[1]->namespace_index == next[1]->namespace_index);
    mt_config_clear(&active);
    mt_config_clear(&candidate);
    ASSERT_EQ(0, unlink(left_file));
    ASSERT_EQ(0, unlink(right_file));
    ASSERT_EQ(0, unlink(config));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST large_namespace_generations_remain_independent(void)
{
    /* Exercise the separate, page-backed allocation path on both success
     * and failed validation while a previous generation is still live. */
    enum { KEYS = 32768, SIZE = KEYS * 7 };
    uint8_t *bytes = calloc(1, 20 + SIZE);
    ASSERT(bytes);
    memcpy(bytes, "MTNSIDX1", 8);
    put32(bytes + 8, KEYS);
    put32(bytes + 12, SIZE);
    for (unsigned i = 0; i < KEYS; i++) {
        uint8_t *record = bytes + 20 + 7 * i;
        record[1] = 5;
        unsigned value = i;
        for (unsigned j = 0; j < 5; j++) {
            record[6 - j] = (uint8_t)('0' + value % 10);
            value /= 10;
        }
    }
    put32(bytes + 16, (uint32_t)crc32(0, bytes + 20, SIZE));
    mt_namespace_index_t *first, *second;
    ASSERT_EQ(MT_OK, load_bytes(bytes, 20 + SIZE, &first));
    ASSERT_EQ(MT_OK, load_bytes(bytes, 20 + SIZE, &second));
    ASSERT(first != second);
    mt_namespace_index_release(first);
    /* Compare through many full buffers and the last byte. The original
     * header alone must never authorize reuse after an in-place change. */
    ASSERT_EQ(MT_OK, reload_bytes(bytes, 20 + SIZE, second, &first));
    ASSERT(first == second);
    mt_namespace_index_release(first);
    bytes[20 + SIZE - 1] ^= 1;
    ASSERT_EQ(MT_ERR_PROTO, reload_bytes(bytes, 20 + SIZE, second, &first));
    ASSERT(!first);
    bytes[20 + SIZE - 1] ^= 1;
    bytes[16] ^= 1;
    ASSERT_EQ(MT_ERR_PROTO, load_bytes(bytes, 20 + SIZE, &first));
    ASSERT(!first);
    free(bytes);
    ASSERT(mt_namespace_index_match(second, "00000"));
    ASSERT(mt_namespace_index_match(second, "sub.76723"));
    ASSERT_FALSE(mt_namespace_index_match(second, "86723"));
    mt_namespace_index_release(second);
    PASS();
}

TEST compact_pages_roundtrip_and_validation(void)
{
    /* 000.a ... 115.a (reversed three-digit suffixes 000 through 511),
     * then the exact same 512 tails at b. and c., with a short last page. */
    uint8_t rows[4096] = {2, 'a', '.'};
    size_t table = 7, pos = table + 32 * 4;
    for (unsigned i = 0; i < 512; i++) {
        if (i % 16 == 0) { put32(rows + table + 4 * (i / 16), i * 5); }
        rows[pos++] = 0;
        rows[pos++] = 3;
        rows[pos++] = (uint8_t)('0' + i / 100);
        rows[pos++] = (uint8_t)('0' + i / 10 % 10);
        rows[pos++] = (uint8_t)('0' + i % 10);
    }
    const size_t second = pos, third = pos + 7;
    memcpy(rows + second, "\2b.\1\0\0\0", 7);
    memcpy(rows + third, "\2c.\1\0\0\0", 7);
    pos += 14;
    const size_t last = pos;
    memcpy(rows + pos, "\2d.\0\0\0\0\0\0\0\0\0\1z", 14);
    pos += 14;
    mt_namespace_index_t *idx;
    ASSERT_EQ(MT_OK, load_version(rows, pos, 1537, true, &idx));
    ASSERT_EQ(1537u, mt_namespace_index_count(idx));
    for (unsigned i = 0; i < 1000; i++) {
        char name[32];
        for (char c = 'a'; c <= 'c'; c++) {
            snprintf(name, sizeof(name), "www.%u%u%u.%c", i % 10, i / 10 % 10, i / 100, c);
            ASSERT_EQ(i < 512, mt_namespace_index_match(idx, name + 4));
            ASSERT_EQ(i < 512, mt_namespace_index_match(idx, name));
            name[3] = 'x';
            ASSERT_FALSE(mt_namespace_index_match(idx, name));
        }
    }
    ASSERT(mt_namespace_index_match(idx, "WwW.Z.D"));
    ASSERT_FALSE(mt_namespace_index_match(idx, "d"));
    ASSERT_FALSE(mt_namespace_index_match(idx, "000.d"));
    mt_namespace_index_release(idx);
    /* With no last partial page the upper bound comes from a reference. */
    ASSERT_EQ(MT_OK, load_version(rows, last, 1536, true, &idx));
    ASSERT(mt_namespace_index_in_range(idx, (const uint8_t *)"c.511.ww"));
    ASSERT_FALSE(mt_namespace_index_in_range(idx, (const uint8_t *)"d.000.ww"));
    mt_namespace_index_release(idx);
    ASSERT_EQ(MT_ERR_LIMIT, load_version(rows, pos, 100000001u, true, &idx));
    ASSERT_EQ(MT_ERR_PROTO, load_version(rows, pos - 1, 1537, true, &idx));
    ASSERT_EQ(MT_ERR_PROTO, load_version(rows, pos, 1536, true, &idx));
    ASSERT_EQ(MT_ERR_PROTO, load_version(rows, last, 1535, true, &idx));
#define INVALID_BYTE(offset, value) do { \
    uint8_t old = rows[offset]; rows[offset] = (value); \
    ASSERT_EQ(MT_ERR_PROTO, load_version(rows, pos, 1537, true, &idx)); \
    ASSERT(!idx); rows[offset] = old; \
} while (0)
    INVALID_BYTE(0, 254);               /* stem exceeds DNS length */
    INVALID_BYTE(1, '.');               /* empty label */
    INVALID_BYTE(3, 1);                 /* self reference */
    INVALID_BYTE(table, 1);             /* first offset */
    INVALID_BYTE(table + 31 * 4, 9);    /* wrong last restart offset */
    INVALID_BYTE(table + 32 * 4, 1);    /* prefix on a restart */
    INVALID_BYTE(table + 32 * 4 + 2, '.'); /* consecutive dots across join */
    INVALID_BYTE(second + 1, 'a');      /* duplicate page */
    INVALID_BYTE(second + 1, 'z');      /* out of order before next page */
    INVALID_BYTE(second + 2, 'x');      /* incompatible label length */
    INVALID_BYTE(second + 3, 3);        /* forward reference */
    INVALID_BYTE(third + 3, 2);         /* chain of references */
    INVALID_BYTE(last + 3, 1);          /* partial page cannot refer */
    INVALID_BYTE(last + 12, 2);         /* truncated last record */
#undef INVALID_BYTE
    PASS();
}

TEST namespace_boundaries(void)
{
    mt_namespace_index_t *index = NULL;
    ASSERT_EQ(MT_OK, load_bytes(fixture, sizeof(fixture) - 1, &index));
    ASSERT_EQ(2u, mt_namespace_index_count(index));
    ASSERT_EQ(index, mt_namespace_index_retain(index));
    mt_namespace_index_release(index);
    ASSERT(mt_namespace_index_match(index, "example.com"));
    ASSERT(mt_namespace_index_match(index, ".example.com"));
    ASSERT(mt_namespace_index_match(index, "deep.sub.EXAMPLE.foo.com"));
    ASSERT(mt_namespace_index_match(index, "Example.com"));
    ASSERT(mt_namespace_index_match(index, "WwW.EXaMpLE.Com"));
    ASSERT_FALSE(mt_namespace_index_match(index, "fake\\.example.com"));
    ASSERT(mt_namespace_index_match(index, "fake\\\\.example.com"));
    ASSERT_FALSE(mt_namespace_index_match(index, "fake\\\\\\.EXAMPLE.com"));
    ASSERT(mt_namespace_index_match(index, "a\\.b.foo.com"));
    ASSERT_FALSE(mt_namespace_index_match(index, "xEXAMPLE.COM"));
    ASSERT_FALSE(mt_namespace_index_match(index, "xfoo.com"));
    ASSERT_FALSE(mt_namespace_index_match(index, "foo.com."));
    ASSERT_FALSE(mt_namespace_index_match(index, "foo.com.org"));
    ASSERT_FALSE(mt_namespace_index_match(index, "com"));
    ASSERT_FALSE(mt_namespace_index_match(index, ""));
    ASSERT_FALSE(mt_namespace_index_match(index, NULL));
    mt_namespace_index_release(index);
    mt_namespace_index_release(NULL);
    ASSERT_FALSE(mt_namespace_index_retain(NULL));
    ASSERT_FALSE(mt_namespace_index_match(NULL, "foo.com"));
    ASSERT_EQ(0u, mt_namespace_index_count(NULL));
    PASS();
}

TEST full_and_partial_runs(void)
{
    /* Sorted reversed keys tset.000 to tset.128, sometimes using a
     * deliberately shorter common prefix than necessary. */
    uint8_t records[1024];
    size_t used = 0, last = 0;
    for (unsigned i = 0; i < 129; i++) {
        char key[16];
        ASSERT_EQ(8, snprintf(key, sizeof(key), "tset.%03u", i));
        unsigned prefix = i % 16 == 0 ? 0 : i % 7 == 0 ? 1 : i % 100 == 0 ? 5 :
                          i % 10 == 0 ? 6 : 7;
        last = used;
        records[used++] = (uint8_t)prefix;
        records[used++] = (uint8_t)(8 - prefix);
        memcpy(records + used, key + prefix, 8 - prefix);
        used += 8 - prefix;
    }
    mt_namespace_index_t *index = NULL;
    ASSERT_EQ(MT_OK, load_records(records, used, 129, &index));
    for (unsigned i = 0; i < 1000; i++) {
        char name[32];
        int len = snprintf(name, sizeof(name), "www.%u%u%u.test", i % 10, i / 10 % 10, i / 100);
        ASSERT_EQ(12, len);
        ASSERT_EQ(i < 129, mt_namespace_index_match(index, name + 4));
        ASSERT_EQ(i < 129, mt_namespace_index_match(index, name));
        name[3] = 'x';
        ASSERT_FALSE(mt_namespace_index_match(index, name));
    }
    mt_namespace_index_release(index);
    /* Last run must restart, even though the prior name shares its prefix. */
    records[last] = 1;
    records[last + 1] = 7;
    memmove(records + last + 2, records + last + 3, 7);
    ASSERT_EQ(MT_ERR_PROTO, load_records(records, used - 1, 129, &index));
    ASSERT(!index);
    records[last] = 0;
    records[last + 1] = 8;
    memcpy(records + last + 2, "tset.127", 8);
    ASSERT_EQ(MT_ERR_PROTO, load_records(records, used, 129, &index));
    PASS();
}

TEST variable_prefixes(void)
{
    static const uint8_t records[] = "\0\1a\1\1b\2\1c\2\1d\1\1z\0\02zz";
    mt_namespace_index_t *index = NULL;
    ASSERT_EQ(MT_OK, load_records(records, sizeof(records) - 1, 6, &index));
    ASSERT(mt_namespace_index_match(index, "a"));
    ASSERT(mt_namespace_index_match(index, "ba"));
    ASSERT(mt_namespace_index_match(index, "cba"));
    ASSERT(mt_namespace_index_match(index, "dba"));
    ASSERT(mt_namespace_index_match(index, "za"));
    ASSERT(mt_namespace_index_match(index, "zz"));
    ASSERT_FALSE(mt_namespace_index_match(index, "zzza"));
    ASSERT_FALSE(mt_namespace_index_match(index, "zx"));
    mt_namespace_index_release(index);
    PASS();
}

TEST names_and_label_limits(void)
{
    uint8_t record[256] = {0, 253};
    memset(record + 2, 'a', 254);
    record[2 + 63] = record[2 + 127] = record[2 + 191] = '.';
    record[2 + 10] = '_';
    record[2 + 15] = '-';
    mt_namespace_index_t *index = NULL;
    ASSERT_EQ(MT_OK, load_records(record, 255, 1, &index));
    char name[256] = "x.";
    for (size_t i = 0; i < 253; i++) { name[i + 2] = (char)record[254 - i]; }
    ASSERT(mt_namespace_index_match(index, name + 2));
    ASSERT(mt_namespace_index_match(index, name));
    mt_namespace_index_release(index);
    record[1] = 254;
    ASSERT_EQ(MT_ERR_PROTO, load_records(record, 256, 1, &index));
    record[1] = 253;
    record[2 + 63] = 'x';
    ASSERT_EQ(MT_ERR_PROTO, load_records(record, 255, 1, &index));
    record[1] = 63;
    record[65] = 63;
    record[66] = 1;
    record[67] = 'b'; /* 64th byte in label spread over two records */
    ASSERT_EQ(MT_ERR_PROTO, load_records(record, 68, 2, &index));
    PASS();
}

TEST malformed_payload(void)
{
    mt_namespace_index_t *index = NULL;
#define BAD(n, bytes) \
    ASSERT_EQ(MT_ERR_PROTO, load_records((const uint8_t *)(bytes), sizeof(bytes) - 1, n, &index))
    BAD(0, "");
    BAD(1, "\1\1x");
    BAD(1, "\0\2a");
    BAD(1, "\0\1a!");
    BAD(1, "\0\2a.");
    BAD(1, "\0\2.b");
    BAD(1, "\0\4a..b");
    BAD(1, "\0\1A");
    BAD(1, "\0\1*");
    BAD(1, "\0\1\x80");
    BAD(1, "\0\2x\0");
    BAD(2, "\0\1a\2\1x");
    BAD(2, "\0\1a\0\1a");
    BAD(2, "\0\1b\0\1a");
    BAD(2, "\0\2xa\2\0");
    BAD(2, "\0\2xa\1\1a");
    BAD(2, "\0\2xb\1\1a");
    BAD(2, "\0\3a.-\2\2.b"); /* duplicate dot across prefix boundary */
    BAD(2, "\0\2xa\1\2b");
    BAD(2, "\0\4abcd");
    BAD(1, "\0\1x\0\1y");
#undef BAD
    ASSERT(!index);
    PASS();
}

TEST malformed_file(void)
{
    mt_namespace_index_t *index = NULL;
    ASSERT_EQ(MT_ERR_INVAL, mt_namespace_index_load(NULL, &index));
    ASSERT_EQ(MT_ERR_INVAL, mt_namespace_index_load("", &index));
    ASSERT_EQ(MT_ERR_INVAL, mt_namespace_index_load("any", NULL));
    for (size_t i = 0; i < sizeof(fixture) - 1; i++) {
        ASSERT_EQ(MT_ERR_PROTO, load_bytes(fixture, i, &index));
    }
    ASSERT_EQ(MT_ERR_PROTO, load_bytes(fixture, sizeof(fixture), &index));
    uint8_t data[sizeof(fixture) - 1];
    memcpy(data, fixture, sizeof(data));
    data[7] = '3';
    ASSERT_EQ(MT_ERR_PROTO, load_bytes(data, sizeof(data), &index));
    memcpy(data, fixture, sizeof(data));
    data[sizeof(data) - 1] = 'g'; /* well-formed, wrong checksum */
    ASSERT_EQ(MT_ERR_PROTO, load_bytes(data, sizeof(data), &index));
    put32(data + 8, 2000001);
    ASSERT_EQ(MT_ERR_LIMIT, load_bytes(data, sizeof(data), &index));
    put32(data + 8, 2);
    put32(data + 12, 64 * 1024 * 1024 + 1);
    ASSERT_EQ(MT_ERR_LIMIT, load_bytes(data, sizeof(data), &index));
    ASSERT(!index);
    PASS();
}

TEST regular_files_only(void)
{
    mt_namespace_index_t *index = NULL;
    char dir[] = "/tmp/mt-index-test-XXXXXX";
    ASSERT(mkdtemp(dir));
    ASSERT_EQ(MT_ERR_INVAL, mt_namespace_index_load(dir, &index));
    char path[128], linkpath[128];
    snprintf(path, sizeof(path), "%s/index", dir);
    snprintf(linkpath, sizeof(linkpath), "%s/symlink", dir);
    ASSERT_EQ(MT_ERR_NOENT, mt_namespace_index_load(path, &index));
    ASSERT_EQ(0, mkfifo(path, 0600));
    ASSERT_EQ(MT_ERR_INVAL, mt_namespace_index_load(path, &index));
    ASSERT_EQ(0, unlink(path));
    FILE *file = fopen(path, "wb");
    ASSERT(file);
    ASSERT_EQ(sizeof(fixture) - 1, fwrite(fixture, 1, sizeof(fixture) - 1, file));
    ASSERT_EQ(0, fclose(file));
    ASSERT_EQ(0, symlink(path, linkpath));
    ASSERT(mt_namespace_index_load(linkpath, &index) != MT_OK);
    ASSERT(!index);
    ASSERT_EQ(0, unlink(linkpath));
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

static void *reader(void *arg)
{
    for (unsigned i = 0; i < 10000; i++) {
        mt_namespace_index_t *index = mt_namespace_index_retain(arg);
        bool hit = mt_namespace_index_match(index, "a.foo.com");
        mt_namespace_index_release(index);
        if (!hit) { return arg; }
    }
    return NULL;
}

TEST concurrent_readers(void)
{
    mt_namespace_index_t *index = NULL;
    ASSERT_EQ(MT_OK, load_bytes(fixture, sizeof(fixture) - 1, &index));
    pthread_t threads[4];
    for (unsigned i = 0; i < 4; i++) {
        ASSERT_EQ(0, pthread_create(&threads[i], NULL, reader, index));
    }
    for (unsigned i = 0; i < 4; i++) {
        void *result = NULL;
        ASSERT_EQ(0, pthread_join(threads[i], &result));
        ASSERT(!result);
    }
    mt_namespace_index_release(index);
    PASS();
}

TEST namespace_snapshot_ownership_and_priority(void)
{
    mt_rule_t list = {.type = MT_RULE_NAMESPACE_LIST, .rule = "local",
                      .id = {{1}}, .enable = true};
    mt_rule_t plain = {.type = MT_RULE_NAMESPACE, .rule = "a.example.com",
                       .id = {{2}}, .enable = true};
    mt_rule_t scan = {.type = MT_RULE_WILDCARD, .rule = "www.*",
                      .id = {{3}}, .enable = true};
    mt_rule_t *rules[] = {&scan, &list, &plain};
    mt_group_t group = {.enable = true, .rules = rules, .n_rules = 3, .priority = 107};
    mt_group_t *groups[] = {&group};
    mt_config_t cfg = {.groups = groups, .n_groups = 1};

    /* An unresolved enabled list must never silently become an empty rule. */
    ASSERT(!mt_ruleset_snapshot_build(&cfg));
    ASSERT_EQ(MT_OK, load_bytes(fixture, sizeof(fixture) - 1, &list.namespace_index));
    mt_ruleset_snapshot_t *active = mt_ruleset_snapshot_build(&cfg);
    ASSERT(active && active->n_groups == 1);
    ASSERT_EQ(mt_group_routing_order(&group), active->groups[0]->routing_order);
    list.enable = false;
    mt_ruleset_snapshot_t *next = mt_ruleset_snapshot_build(&cfg);
    ASSERT(next && next->n_groups == 1);
    mt_namespace_index_release(list.namespace_index);
    list.namespace_index = NULL;

    mt_matcher_t *matcher = active->groups[0]->matcher;
    const mt_id_t *id = mt_matcher_find_rule(matcher, "www.a.example.com");
    ASSERT(id && mt_id_equal(plain.id, *id));
    id = mt_matcher_find_rule(matcher, "www.EXAMPLE.COM");
    ASSERT(id && mt_id_equal(list.id, *id));
    id = mt_matcher_find_rule(matcher, "www.unrelated.test");
    ASSERT(id && mt_id_equal(scan.id, *id));
    ASSERT(!mt_matcher_match(next->groups[0]->matcher, "example.com"));
    ASSERT(mt_matcher_match(matcher, "example.com"));
    mt_ruleset_snapshot_free(active);
    mt_ruleset_snapshot_free(next);
    PASS();
}

TEST namespace_list_range_and_priority(void)
{
    /* Two eight-byte names sharing a compact stem. The other list has
     * single-label names, including a one-byte upper bound. */
    const uint8_t rows[] = "\2aa\0\0\0\0\0\0\0\0" "\0\6" "000000" "\0\6" "999999";
    const uint8_t short_rows[] = "\0\1b\0\1z";
    mt_namespace_index_t *wide, *other;
    ASSERT_EQ(MT_OK, load_version(rows, sizeof(rows) - 1, 2, true, &wide));
    ASSERT_EQ(MT_OK, load_records(short_rows, sizeof(short_rows) - 1, 2, &other));
    ASSERT_FALSE(mt_namespace_index_in_range(wide, (const uint8_t *)"aa00000-"));
    ASSERT_FALSE(mt_namespace_index_in_range(wide, (const uint8_t *)"aa99999a"));
    const mt_id_t first = {{1}}, second = {{2}}, third = {{3}};
    mt_matcher_t *matcher = mt_matcher_new();
    ASSERT(matcher);
    ASSERT_EQ(MT_OK, mt_matcher_add_namespace_list(matcher, wide, first));
    ASSERT_EQ(MT_OK, mt_matcher_add_namespace_list(matcher, other, second));
    ASSERT_EQ(MT_OK, mt_matcher_add_namespace_list(matcher, wide, third));
    mt_namespace_index_release(wide);
    mt_namespace_index_release(other);
    const char *names[] = {"000000AA", "abc.999999aA", "B", "abc.def.Z"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        const mt_id_t *id = mt_matcher_find_rule(matcher, names[i]);
        ASSERT(id && mt_id_equal(i < 2 ? first : second, *id));
    }
    ASSERT_FALSE(mt_matcher_match(matcher, "555555aa"));
    ASSERT_FALSE(mt_matcher_match(matcher, "abc999999aa"));
    mt_matcher_free(matcher);
    PASS();
}

/* A page with parent, child and a mixed-case name. The first reversed
 * key is "tseT.zzzZ", so even the range check must preserve case. */
static const uint8_t exact_page[] = "\0" "\0\0\0\0" "\0\0\0\0"
                                    "\0\x09" "tseT.zzzZ"
                                    "\x03\x08" "t.tnerap"
                                    "\x0b\x06" ".dlihc";
enum { EXACT_SIZE = 20 + sizeof(exact_page) - 1 };

static void make_exact_file(uint8_t bytes[EXACT_SIZE])
{
    memcpy(bytes, "MTDNIDX2", 8);
    put32(bytes + 8, 3);
    put32(bytes + 12, sizeof(exact_page) - 1);
    put32(bytes + 16, (uint32_t)crc32(0, exact_page, sizeof(exact_page) - 1));
    memcpy(bytes + 20, exact_page, sizeof(exact_page) - 1);
}

TEST exact_domains_preserve_case_and_children(void)
{
    uint8_t bytes[EXACT_SIZE];
    make_exact_file(bytes);
    mt_namespace_index_t *exact = NULL, *regular = NULL;
    ASSERT_EQ(MT_OK, load_bytes(bytes, sizeof(bytes), &exact));
    ASSERT(mt_namespace_index_exact(exact));
    ASSERT_EQ(MT_OK, load_bytes(fixture, sizeof(fixture) - 1, &regular));
    ASSERT_FALSE(mt_namespace_index_exact(regular));
    const mt_id_t a = {{1}}, b = {{2}};
    mt_matcher_t *matcher = mt_matcher_new();
    ASSERT(matcher);
    ASSERT_EQ(MT_OK, mt_matcher_add_namespace_list(matcher, regular, a));
    ASSERT_EQ(MT_OK, mt_matcher_add_namespace_list(matcher, exact, b));
    mt_namespace_index_release(regular);
    const char *names[] = {"WWW.EXAMPLE.COM", "Zzzz.Test", "parent.test", "child.parent.test"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        const mt_id_t *id = mt_matcher_find_rule(matcher, names[i]);
        ASSERT(id && mt_id_equal(i ? b : a, *id));
    }
    ASSERT_FALSE(mt_matcher_match(matcher, "www.parent.test"));
    ASSERT_FALSE(mt_matcher_match(matcher, ".parent.test"));
    ASSERT_FALSE(mt_matcher_match(matcher, "zzzz.test"));
    ASSERT_FALSE(mt_matcher_match(matcher, "ZZZZ.TEST"));
    ASSERT_FALSE(mt_matcher_match(matcher, "CHILD.parent.test"));
    ASSERT_FALSE(mt_matcher_match(matcher, "x.child.parent.test"));
    mt_matcher_free(matcher);
    char dir[] = "/tmp/mt-exact-XXXXXX";
    ASSERT(mkdtemp(dir));
    snprintf(left_file, sizeof(left_file), "%s/left.mtn", dir);
    ASSERT(write_gzip(left_file, bytes, sizeof(bytes)));
    mt_rule_t r = {.type = MT_RULE_NAMESPACE_LIST, .rule = "left", .enable = true};
    ASSERT_EQ(MT_ERR_PROTO, mt_rule_prepare_namespace_list(&r, NULL));
    ASSERT(!r.namespace_index);
    r.type = MT_RULE_DOMAIN_LIST;
    ASSERT_EQ(MT_OK, mt_rule_prepare_namespace_list(&r, NULL));
    ASSERT(mt_namespace_index_match(r.namespace_index, "Zzzz.Test"));
    mt_namespace_index_release(r.namespace_index);
    r.namespace_index = NULL;
    ASSERT(write_gzip(left_file, fixture, sizeof(fixture) - 1));
    ASSERT_EQ(MT_ERR_PROTO, mt_rule_prepare_namespace_list(&r, NULL));
    ASSERT(!r.namespace_index);
    ASSERT_EQ(0, unlink(left_file));
    ASSERT_EQ(0, rmdir(dir));
    left_file[0] = '\0';
    /* Equal length, count and CRC with a different policy must not reuse
     * the old index. Namespace files still reject uppercase bytes. */
    memcpy(bytes, "MTNSIDX2", 8);
    regular = NULL;
    ASSERT_EQ(MT_ERR_PROTO, reload_bytes(bytes, sizeof(bytes), exact, &regular));
    ASSERT(!regular);
    ASSERT(mt_namespace_index_match(exact, "Zzzz.Test"));
    mt_namespace_index_release(exact);
    PASS();
}

TEST wildcard_list_equivalent_to_plain_globs(void)
{
    uint8_t bytes[EXACT_SIZE];
    make_exact_file(bytes);
    mt_rule_t list = {.type = MT_RULE_WILDCARD_LIST, .id = {{1}}, .enable = true};
    mt_matcher_t *matcher = mt_matcher_new();
    ASSERT(matcher);
    ASSERT_EQ(MT_ERR_INVAL, mt_matcher_add_local_list(matcher, &list));
    ASSERT_EQ(MT_OK, load_bytes(fixture, sizeof(fixture) - 1, &list.namespace_index));
    ASSERT_EQ(MT_ERR_INVAL, mt_matcher_add_local_list(matcher, &list));
    mt_namespace_index_release(list.namespace_index);
    ASSERT_EQ(MT_OK, load_bytes(bytes, sizeof(bytes), &list.namespace_index));
    ASSERT_EQ(MT_OK, mt_matcher_add_local_list(matcher, &list));
    mt_namespace_index_release(list.namespace_index);
    char long_name[360];
    memset(long_name, 'x', 340);
    strcpy(long_name + 340, ".parent.test");
    const char *names[] = {"", ".", "parent.test", "child.parent.test", ".parent.test",
                           "host.parent.test", "deep.a.parent.test", "host.child.parent.test",
                           "hostparent.test", "x.parent.test.", "x.PARENT.test", "x\\.parent.test",
                           "Zzzz.Test", "www.Zzzz.Test", "www.zzzz.test", long_name};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        const char *name = names[i];
        bool expected = mt_wildcard_match("*.parent.test", name) ||
                        mt_wildcard_match("*.child.parent.test", name) ||
                        mt_wildcard_match("*.Zzzz.Test", name);
        const mt_id_t *id = mt_matcher_find_rule(matcher, name);
        ASSERT_EQ(expected, id != NULL);
        if (id) { ASSERT(mt_id_equal(*id, list.id)); }
    }
    mt_matcher_free(matcher);
    PASS();
}

TEST wildcard_list_respects_regex_and_indexed_literal_order(void)
{
    uint8_t bytes[EXACT_SIZE];
    make_exact_file(bytes);
    mt_rule_t list = {.type = MT_RULE_WILDCARD_LIST, .id = {{1}}, .enable = true};
    ASSERT_EQ(MT_OK, load_bytes(bytes, sizeof(bytes), &list.namespace_index));
    const mt_id_t regex = {{2}}, first = {{3}}, last = {{4}};
    mt_matcher_t *matcher = mt_matcher_new();
    ASSERT(matcher);
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(matcher, MT_RULE_REGEX, "^rx[.]parent[.]test$", regex));
    for (size_t i = 0; i < 1026; i++) {
        ASSERT_EQ(MT_OK, mt_matcher_add(matcher, MT_RULE_WILDCARD, "skip?.unrelated.test"));
    }
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(matcher, MT_RULE_WILDCARD, "*.child.parent.test", first));
    ASSERT_EQ(MT_OK, mt_matcher_add_local_list(matcher, &list));
    mt_namespace_index_release(list.namespace_index);
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(matcher, MT_RULE_WILDCARD, "*.test", last));
    ASSERT_EQ(MT_OK, mt_matcher_add_rule(matcher, MT_RULE_REGEX, "^www[.]Zzzz[.]Test$", last));
    const char *names[] = {"rx.parent.test", "x.child.parent.test", "x.parent.test",
                           "parent.test", "www.Zzzz.Test"};
    const mt_id_t expected[] = {regex, first, list.id, last, list.id};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
        const mt_id_t *id = mt_matcher_find_rule(matcher, names[i]);
        ASSERT(id && mt_id_equal(expected[i], *id));
    }
    mt_matcher_free(matcher);
    PASS();
}

TEST wildcard_list_compact_and_failed_reload_keep_snapshot(void)
{
    char dir[] = "/tmp/mt-masks-XXXXXX", config[64];
    ASSERT(mkdtemp(dir));
    snprintf(left_file, sizeof(left_file), "%s/left.mtn", dir);
    snprintf(config, sizeof(config), "%s/config.yaml", dir);
    uint8_t bytes[EXACT_SIZE];
    make_exact_file(bytes);
    ASSERT(write_gzip(left_file, bytes, sizeof(bytes)));
    const char yaml[] =
        "configVersion: " MT_CONFIG_VERSION "\n"
        "groups:\n  - id: '12345678'\n    name: Masks\n    interface: blackhole\n"
        "    enable: true\n    rules:\n"
        "      - {id: '11223344', type: wildcard-list, rule: left, enable: true}\n";
    mt_config_t active, candidate;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&active));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&active, yaml, sizeof(yaml) - 1));
    ASSERT_EQ(MT_OK, mt_config_export_file(&active, MT_CONFIG_VERSION, config, MT_CONFIG_COMPACT));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
    ASSERT_EQ(MT_OK, mt_config_load_replacement(&candidate, config, &active));
    ASSERT_EQ(1u, candidate.n_groups);
    ASSERT_EQ(1u, candidate.groups[0]->n_rules);
    mt_rule_t *rule = candidate.groups[0]->rules[0];
    ASSERT_STR_EQ(MT_RULE_WILDCARD_LIST, rule->type);
    ASSERT(rule->namespace_index && rule->namespace_index == active.groups[0]->rules[0]->namespace_index);
    mt_ruleset_snapshot_t *snap = mt_ruleset_snapshot_build(&candidate);
    ASSERT(snap && snap->n_groups == 1);
    mt_config_clear(&candidate);
    ASSERT(write_gzip(left_file, fixture, sizeof(fixture) - 1));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
    ASSERT_EQ(MT_ERR_PROTO, mt_config_load_replacement(&candidate, config, &active));
    mt_config_clear(&candidate);
    ASSERT_EQ(0, unlink(left_file));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&candidate));
    ASSERT_EQ(MT_ERR_INVAL, mt_config_load_replacement(&candidate, config, &active));
    mt_config_clear(&candidate);
    mt_config_clear(&active);
    ASSERT(mt_matcher_match(snap->groups[0]->matcher, "sub.parent.test"));
    ASSERT_FALSE(mt_matcher_match(snap->groups[0]->matcher, "parent.test"));
    mt_ruleset_snapshot_free(snap);
    ASSERT_EQ(0, unlink(config));
    ASSERT_EQ(0, rmdir(dir));
    left_file[0] = '\0';
    PASS();
}

TEST namespace_list_identifiers(void)
{
    mt_rule_t rule = {.type = MT_RULE_NAMESPACE_LIST};
    char *bad[] = {NULL, "", ".", "..", "list.mtn", "../list", "/tmp/file", "a/b", "foo:bar",
                   "a b", "a\nb", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        rule.rule = bad[i];
        rule.type = MT_RULE_DOMAIN_LIST;
        ASSERT_EQ(MT_ERR_INVAL, mt_rule_prepare_namespace_list(&rule, NULL));
        rule.type = MT_RULE_WILDCARD_LIST;
        ASSERT_EQ(MT_ERR_INVAL, mt_rule_prepare_namespace_list(&rule, NULL));
        rule.type = MT_RULE_NAMESPACE_LIST;
        ASSERT_EQ(MT_ERR_INVAL, mt_rule_prepare_namespace_list(&rule, NULL));
    }
    rule.rule = "my-test_List01";
    ASSERT_EQ(MT_OK, mt_rule_prepare_namespace_list(&rule, NULL));
    ASSERT(!rule.namespace_index);
    rule.enable = true;
    rule.type = MT_RULE_NAMESPACE;
    rule.rule = "example.com";
    ASSERT_EQ(MT_OK, mt_rule_prepare_namespace_list(&rule, NULL));
    ASSERT(!rule.namespace_index);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(namespace_boundaries);
    RUN_TEST(compact_pages_roundtrip_and_validation);
    RUN_TEST(large_namespace_generations_remain_independent);
    RUN_TEST(reload_unchanged_files_without_duplicate_storage);
    RUN_TEST(namespace_snapshot_ownership_and_priority);
    RUN_TEST(namespace_list_range_and_priority);
    RUN_TEST(exact_domains_preserve_case_and_children);
    RUN_TEST(wildcard_list_equivalent_to_plain_globs);
    RUN_TEST(wildcard_list_respects_regex_and_indexed_literal_order);
    RUN_TEST(wildcard_list_compact_and_failed_reload_keep_snapshot);
    RUN_TEST(namespace_list_identifiers);
    RUN_TEST(full_and_partial_runs);
    RUN_TEST(variable_prefixes);
    RUN_TEST(names_and_label_limits);
    RUN_TEST(malformed_payload);
    RUN_TEST(malformed_file);
    RUN_TEST(regular_files_only);
    RUN_TEST(concurrent_readers);
    GREATEST_MAIN_END();
}
