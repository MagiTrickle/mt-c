#include "greatest.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "magitrickle/namespace_index.h"
#include "magitrickle/rulesnap.h"

/* example.com and foo.com, with an independently computed zlib checksum. */
static const uint8_t fixture[] =
    "MTNSIDX1" "\x02\0\0\0" "\x12\0\0\0" "\x7a\x15\xa7\x85"
    "\0\x0b" "moc.elpmaxe" "\x04\x03" "oof";

static mt_err_t load_bytes(const uint8_t *bytes, size_t len, mt_namespace_index_t **out)
{
    char path[] = "/tmp/mt-index-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) { return MT_ERR_IO; }
    bool ok = write(fd, bytes, len) == (ssize_t)len;
    close(fd);
    mt_err_t err = ok ? mt_namespace_index_load(path, out) : MT_ERR_IO;
    unlink(path); /* All lookups must work after the file disappears. */
    return err;
}

static void put32(uint8_t *dest, uint32_t n)
{
    for (unsigned i = 0; i < 4; i++) { dest[i] = (uint8_t)(n >> (i * 8)); }
}

/* Recompute CRC even for malformed data to exercise the structural checks. */
static mt_err_t load_records(const uint8_t *records, size_t len, uint32_t count,
                             mt_namespace_index_t **out)
{
    uint8_t bytes[4096] = "MTNSIDX1";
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
    data[7] = '2';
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

TEST namespace_list_identifiers(void)
{
    mt_rule_t rule = {.type = MT_RULE_NAMESPACE_LIST};
    char *bad[] = {NULL, "", ".", "..", "list.mtn", "../list", "/tmp/file", "a/b", "foo:bar",
                   "a b", "a\nb", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        rule.rule = bad[i];
        ASSERT_EQ(MT_ERR_INVAL, mt_rule_prepare_namespace_list(&rule));
    }
    rule.rule = "my-test_List01";
    ASSERT_EQ(MT_OK, mt_rule_prepare_namespace_list(&rule));
    ASSERT(!rule.namespace_index);
    rule.enable = true;
    rule.type = MT_RULE_NAMESPACE;
    rule.rule = "example.com";
    ASSERT_EQ(MT_OK, mt_rule_prepare_namespace_list(&rule));
    ASSERT(!rule.namespace_index);
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(namespace_boundaries);
    RUN_TEST(namespace_snapshot_ownership_and_priority);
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
