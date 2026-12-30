/* One settings header and ordered binary rule tables inside a single gzip
 * member. IDs are byte strings. Never write native struct layout or pointers. */
#include "rule_store.h"
#include "rows.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "magitrickle/bytebuf.h"
#include "magitrickle/file_input.h"
#include "magitrickle/large_alloc.h"
#include "magitrickle/log.h"
#include "magitrickle/yamlio.h"

enum {
    ENABLED = 0x80, HAS_NAME = 0x40, TYPE_MASK = 0x3f,
    MAX_ROWS = 2000000, MAX_FIELD = 1024 * 1024
};

_Static_assert(MT_ROW_TYPES <= TYPE_MASK + 1, "rule type code overflow");
_Static_assert(sizeof(((mt_id_t *)0)->b) == 4, "the storage format uses four-byte IDs");

static bool starts_with(int fd, const char *expected, size_t length)
{
    char buf[16];
    if (length > sizeof(buf)) { return false; }
    ssize_t n;
    do { n = pread(fd, buf, length, 0); } while (n < 0 && errno == EINTR);
    return n >= 0 && (size_t)n == length && memcmp(buf, expected, length) == 0;
}

/* opkg backs up every modified conffile during an upgrade. An explicit
 * @config.mtc line lets it copy just the marker. Neither network input
 * nor bytes in the marker can supply a path. Do not follow a second
 * marker or treat missing data as a fresh installation. */
mt_err_t mt_store_open_sibling(int marker, char *path, int *data)
{
    static const char ref[] = "@config.mtc\n";
    static const char name[] = "config.mtc";
    _Static_assert(sizeof(name) <= sizeof("config.yaml"), "replacement must fit");
    char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    struct stat st, opened;
    if (strcmp(base, "config.yaml") != 0 || lstat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        fstat(marker, &opened) != 0 || st.st_dev != opened.st_dev || st.st_ino != opened.st_ino ||
        opened.st_size != (off_t)(sizeof(ref) - 1) || !starts_with(marker, ref, sizeof(ref) - 1)) {
        return MT_ERR_PROTO;
    }
    memcpy(base, name, sizeof(name));
    if (lstat(path, &st) < 0 || !S_ISREG(st.st_mode)) { return MT_ERR_IO; }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) { return MT_ERR_IO; }
    if (fstat(fd, &opened) != 0 || st.st_dev != opened.st_dev || st.st_ino != opened.st_ino ||
        !starts_with(fd, MT_STORE_MAGIC, sizeof(MT_STORE_MAGIC) - 1)) {
        close(fd);
        return MT_ERR_PROTO;
    }
    *data = fd;
    return MT_OK;
}

static void store32(unsigned char *p, uint32_t n)
{
    for (unsigned i = 0; i < 4; i++) { p[i] = (unsigned char)(n >> (8 * i)); }
}

static uint32_t load32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* These NUL-terminated strings will also be used by JSON, libyaml and PCRE2.
 * Check each continuation before advancing past it, including at the terminator. */
static bool valid_utf8(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned c = *p++;
        if (c < 0x80) { continue; }
        if (c < 0xc2 || c > 0xf4) { return false; }
        if ((c == 0xe0 && *p < 0xa0) || (c == 0xed && *p >= 0xa0) ||
            (c == 0xf0 && *p < 0x90) || (c == 0xf4 && *p >= 0x90)) { return false; }
        unsigned n = c < 0xe0 ? 1u : c < 0xf0 ? 2u : 3u;
        for (unsigned i = 0; i < n; i++) {
            if ((*p & 0xc0) != 0x80) { return false; }
            p++;
        }
    }
    return true;
}

typedef struct {
    size_t remaining, rows;
} model_budget_t;

/* The decoded file cap alone cannot bound the live model. Even a table
 * of empty strings needs a row and pointer for every entry. Account for
 * these before allocating, then charge the actual strings as they arrive.
 * This is a lower bound, not an RSS prediction for PCRE2 or the kernel. */
static mt_err_t charge(model_budget_t *b, size_t bytes)
{
    if (bytes > b->remaining) {
        MT_ERROR("Compact rule tables exceed this router's available model budget");
        return MT_ERR_LIMIT;
    }
    b->remaining -= bytes;
    return MT_OK;
}

static mt_err_t charge_panel(model_budget_t *b, bool group, size_t count)
{
    if (count > MAX_ROWS - b->rows) { return MT_ERR_LIMIT; }
    b->rows += count;
    size_t size = group ? sizeof(mt_rule_t) + sizeof(mt_rule_t *)
                        : sizeof(mt_sub_rule_t) + sizeof(mt_sub_rule_t *);
    return charge(b, count * size);
}

typedef struct {
    gzFile out;
    struct store_reader *prior;
    mt_store_save_t *save;
    size_t remaining;
    model_budget_t model;
} writer_t;

static bool matches_bytes(struct store_reader *r, const unsigned char *data, size_t len);

static mt_err_t put_bytes(writer_t *w, const void *data, size_t len)
{
    if (len > w->remaining) { return MT_ERR_LIMIT; }
    w->remaining -= len;
    const unsigned char *p = data;
    while (len) {
        size_t n = len > MT_SAVE_BATCH && w->save->progress ? MT_SAVE_BATCH : len;
        if (w->prior) {
            if (!matches_bytes(w->prior, p, n)) { return MT_ERR_PROTO; }
        } else if (gzwrite(w->out, p, (unsigned)n) != (int)n) { return MT_ERR_IO; }
        mt_store_advance(w->save, n);
        p += n;
        len -= n;
    }
    return MT_OK;
}

static mt_err_t put_text(writer_t *w, const char *value)
{
    if (!value) { value = ""; }
    size_t len = strlen(value);
    if (len >= MAX_FIELD) { return MT_ERR_LIMIT; }
    if (!valid_utf8(value)) { return MT_ERR_INVAL; }
    return put_bytes(w, value, len + 1);
}

static mt_err_t put_panel(writer_t *w, unsigned char tag, mt_id_t id, size_t count)
{
    mt_err_t err = charge_panel(&w->model, tag == 'G', count);
    if (err != MT_OK) { return err; }
    unsigned char buf[9] = {tag};
    memcpy(buf + 1, id.b, 4);
    store32(buf + 5, (uint32_t)count);
    return put_bytes(w, buf, sizeof(buf));
}

static mt_err_t put_row(writer_t *w, mt_id_t id, bool enable, const char *name,
                        const char *type, const char *rule)
{
    unsigned char code = type ? mt_row_type_code(type) : 0;
    size_t bytes = (name && *name ? strlen(name) + 1 : 0) +
                   (code ? 0 : (type ? strlen(type) : 0) + 1) + (rule ? strlen(rule) : 0) + 1;
    mt_err_t err = charge(&w->model, bytes);
    if (err != MT_OK) { return err; }
    unsigned char buf[5];
    memcpy(buf, id.b, 4);
    buf[4] = (unsigned char)(code | (enable ? ENABLED : 0) | (name && *name ? HAS_NAME : 0));
    err = put_bytes(w, buf, sizeof(buf));
    if (err == MT_OK && (buf[4] & HAS_NAME)) { err = put_text(w, name); }
    if (err == MT_OK && !code) { err = put_text(w, type); }
    if (err == MT_OK) { err = put_text(w, rule); }
    return err;
}

/* A binary table is identified by its route ID, including for disabled
 * subscriptions. A legacy file can contain two subscriptions with the
 * same ID: refuse that conversion while the original is still intact. */
static mt_err_t check_owners(const mt_config_t *cfg)
{
    mt_id_set_t ids = {0};
    mt_err_t err = MT_OK;
    for (size_t i = 0; i < cfg->n_groups && err == MT_OK; i++) {
        err = mt_id_set_add(&ids, cfg->groups[i]->id);
    }
    for (size_t i = 0; i < cfg->n_subscriptions && err == MT_OK; i++) {
        err = mt_id_set_add(&ids, cfg->subscriptions[i]->id);
    }
    mt_id_set_clear(&ids);
    return err;
}

static mt_err_t emit_store(gzFile out, struct store_reader *prior,
                           const mt_config_t *cfg, mt_store_save_t *save)
{
    size_t length = save->data.len;
    if (!length || length > MT_STORE_META_LIMIT) { return MT_ERR_LIMIT; }
    mt_err_t err = check_owners(cfg);
    if (err != MT_OK) { return err; }
    writer_t w = {.out = out, .prior = prior, .save = save, .remaining = MT_CONFIG_GZIP_LIMIT,
                  .model = {.remaining = mt_large_budget()}};
    unsigned char buf[4];
    store32(buf, (uint32_t)length);
    err = put_bytes(&w, buf, sizeof(buf));
    if (err == MT_OK) { err = put_bytes(&w, save->data.data, length); }
    for (size_t i = 0; i < cfg->n_groups && err == MT_OK; i++) {
        const mt_group_t *g = cfg->groups[i];
        err = put_panel(&w, 'G', g->id, g->n_rules);
        for (size_t j = 0; j < g->n_rules && err == MT_OK; j++) {
            const mt_rule_t *r = g->rules[j];
            err = put_row(&w, r->id, r->enable, r->name ? r->name : "", r->type, r->rule);
        }
    }
    for (size_t i = 0; i < cfg->n_subscriptions && err == MT_OK; i++) {
        const mt_subscription_t *s = cfg->subscriptions[i];
        err = put_panel(&w, 'S', s->id, s->n_rules);
        for (size_t j = 0; j < s->n_rules && err == MT_OK; j++) {
            const mt_sub_rule_t *r = s->rules[j];
            err = put_row(&w, r->id, r->enable, NULL, r->type, r->rule);
        }
    }
    return err;
}

mt_err_t mt_store_write(gzFile out, const mt_config_t *cfg, mt_store_save_t *save)
{
    return emit_store(out, NULL, cfg, save);
}

typedef struct store_reader {
    mt_file_input_t input;
    size_t pos, end;
    model_budget_t model, staging;
    const mt_group_t *old_group;
    const mt_subscription_t *old_sub;
    unsigned char data[8192];
    mt_bytebuf_t name, type, rule;
} store_reader_t;

static mt_err_t refill(store_reader_t *r)
{
    if (r->pos < r->end) { return MT_OK; }
    r->pos = 0;
    return mt_file_input_read(&r->input, r->data, sizeof(r->data), &r->end);
}

static bool matches_bytes(store_reader_t *r, const unsigned char *data, size_t len)
{
    while (len) {
        if (refill(r) != MT_OK) { return false; }
        size_t n = r->end - r->pos;
        if (n > len) { n = len; }
        if (!n || memcmp(r->data + r->pos, data, n) != 0) { return false; }
        r->pos += n;
        data += n;
        len -= n;
    }
    return true;
}

bool mt_store_matches(FILE *body, const mt_config_t *cfg, mt_store_save_t *save)
{
    store_reader_t *r = calloc(1, sizeof(*r));
    if (!r) { return false; }
    /* Run the same encoder and budget checks as a normal save. Compare
     * uncompressed bytes, including IDs, order, names and opaque fields.
     * Stop at the first difference. Only exact EOF with a valid trailer
     * and no extra gzip members permits us to skip the write. */
    bool same = mt_file_input_begin(&r->input, body, MT_CONFIG_GZIP_LIMIT) == MT_OK &&
                r->input.gzip && emit_store(NULL, r, cfg, save) == MT_OK &&
                refill(r) == MT_OK && r->pos == r->end;
    if (mt_file_input_finish(&r->input, same) != MT_OK) { same = false; }
    free(r);
    return same;
}

static mt_err_t get_bytes(store_reader_t *r, void *data, size_t len)
{
    unsigned char *p = data;
    while (len) {
        mt_err_t err = refill(r);
        if (err != MT_OK) { return err; }
        size_t n = r->end - r->pos;
        if (!n) { return MT_ERR_PROTO; }
        if (n > len) { n = len; }
        memcpy(p, r->data + r->pos, n);
        r->pos += n;
        p += n;
        len -= n;
    }
    return MT_OK;
}

/* Reuse the three field buffers, even when a record spans input blocks. */
static mt_err_t get_text(store_reader_t *r, mt_bytebuf_t *b, const char **out)
{
    b->len = 0;
    for (;;) {
        mt_err_t err = refill(r);
        if (err != MT_OK) { return err; }
        size_t n = r->end - r->pos;
        if (!n) { return MT_ERR_PROTO; }
        const unsigned char *p = r->data + r->pos;
        const unsigned char *nul = memchr(p, 0, n);
        if (nul) { n = (size_t)(nul - p) + 1; }
        err = mt_bytebuf_append(b, p, n);
        if (err != MT_OK) { return err; }
        r->pos += n;
        if (nul) {
            *out = (const char *)b->data;
            return valid_utf8(*out) ? MT_OK : MT_ERR_PROTO;
        }
    }
}

/* Position is only a hint. Check every persisted field before taking a
 * reference. Local lists always get a fresh row so prepare_lists can verify
 * their files without changing a row still in use by the active config. */
static mt_rule_t *matching_rule(const mt_group_t *old, size_t i, const unsigned char *buf,
                                const char *name, const char *type, const char *rule)
{
    if (!old || i >= old->n_rules) { return NULL; }
    mt_rule_t *x = old->rules[i];
    if (!x || !x->inline_fields || x->extra_refs == UINT16_MAX ||
        x->enable != ((buf[4] & ENABLED) != 0) || memcmp(x->id.b, buf, 4) != 0 ||
        strcmp(x->type, type) != 0 || strcmp(x->rule, rule) != 0 ||
        strcmp(x->name, name) != 0 || mt_rule_is_local_list(type)) { return NULL; }
    return x;
}

static mt_sub_rule_t *matching_cache(const mt_subscription_t *old, size_t i,
                                     const unsigned char *buf, const char *type, const char *rule)
{
    if (!old || i >= old->n_rules) { return NULL; }
    mt_sub_rule_t *x = old->rules[i];
    if (!x || !x->inline_fields || x->extra_refs == UINT16_MAX ||
        x->enable != ((buf[4] & ENABLED) != 0) || memcmp(x->id.b, buf, 4) != 0 ||
        strcmp(x->type, type) != 0 || strcmp(x->rule, rule) != 0) { return NULL; }
    return x;
}

static mt_err_t get_row(store_reader_t *r, mt_group_t *g, mt_subscription_t *s)
{
    unsigned char buf[5];
    mt_err_t err = get_bytes(r, buf, sizeof(buf));
    if (err != MT_OK) { return err; }
    unsigned code = buf[4] & TYPE_MASK;
    if (code >= MT_ROW_TYPES || (s && (buf[4] & HAS_NAME))) { return MT_ERR_PROTO; }
    const char *name = "", *type = mt_row_types[code], *rule = NULL;
    if (buf[4] & HAS_NAME) { err = get_text(r, &r->name, &name); }
    if (err == MT_OK && !code) { err = get_text(r, &r->type, &type); }
    if (err == MT_OK) { err = get_text(r, &r->rule, &rule); }
    if (err != MT_OK) { return err; }
    size_t bytes = ((buf[4] & HAS_NAME) ? r->name.len : 0) +
                   (code ? 0 : r->type.len) + r->rule.len;
    err = charge(&r->model, bytes);
    if (err != MT_OK) { return err; }
    if (g) {
        mt_rule_t *row = matching_rule(r->old_group, g->n_rules, buf, name, type, rule);
        if (row) {
            row->extra_refs++;
        } else {
            err = charge(&r->staging, bytes + (r->old_group ? sizeof(*row) : 0));
            if (err != MT_OK) { return err; }
            row = mt_rule_new_fields(name, type, rule);
            if (!row) { return MT_ERR_NOMEM; }
            memcpy(row->id.b, buf, 4);
            row->enable = (buf[4] & ENABLED) != 0;
        }
        err = mt_group_add_rule(g, row);
        if (err != MT_OK) { mt_rule_free(row); }
    } else {
        /* Overrides applied after decoding may still detach a cache row.
         * Keep its full cost in both budgets even when sharing it now. */
        err = charge(&r->staging, bytes);
        if (err != MT_OK) { return err; }
        mt_sub_rule_t *row = matching_cache(r->old_sub, s->n_rules, buf, type, rule);
        if (row) {
            row->extra_refs++;
        } else {
            row = mt_cached_rule_new(type, rule);
            if (!row) { return MT_ERR_NOMEM; }
            memcpy(row->id.b, buf, 4);
            row->enable = (buf[4] & ENABLED) != 0;
        }
        err = mt_subscription_add_rule(s, row);
        if (err != MT_OK) { mt_sub_rule_free(row); }
    }
    return err;
}

static mt_err_t get_panel(store_reader_t *r, mt_group_t *g, mt_subscription_t *s)
{
    unsigned char buf[9];
    mt_err_t err = get_bytes(r, buf, sizeof(buf));
    if (err != MT_OK) { return err; }
    mt_id_t owner = g ? g->id : s->id;
    if (buf[0] != (g ? 'G' : 'S') || memcmp(buf + 1, owner.b, 4) != 0) { return MT_ERR_PROTO; }
    uint32_t count = load32(buf + 5);
    err = charge_panel(&r->model, g != NULL, count);
    if (err != MT_OK) { return err; }
    /* A candidate always needs its own vector. When an active group
     * matches, account for new objects individually as we read them. */
    if (g && r->old_group) {
        err = charge(&r->staging, count * sizeof(*g->rules));
    } else {
        err = charge_panel(&r->staging, g != NULL, count);
    }
    if (err != MT_OK) { return err; }
    /* Grow only on successfully read records. Counts are untrusted. */
    for (uint32_t i = 0; i < count; i++) {
        err = get_row(r, g, s);
        if (err != MT_OK) { break; }
    }
    return err;
}

static mt_err_t read_body(store_reader_t *r, mt_store_header_fn parse, void *ctx,
                          const mt_config_t *active)
{
    unsigned char buf[4];
    mt_err_t err = get_bytes(r, buf, sizeof(buf));
    if (err != MT_OK) { return err; }
    size_t length = load32(buf);
    if (length > MT_STORE_META_LIMIT) { return MT_ERR_LIMIT; }
    if (!length) { return MT_ERR_PROTO; }
    char *meta = malloc(length);
    if (!meta) { return MT_ERR_NOMEM; }
    mt_config_t *cfg = NULL;
    err = get_bytes(r, meta, length);
    if (err == MT_OK) { err = parse(ctx, meta, length, &cfg); }
    free(meta);
    if (err == MT_OK) { err = check_owners(cfg); }
    if (err != MT_OK) { return err; }
    for (size_t i = 0; i < cfg->n_groups; i++) {
        const mt_group_t *old = active && i < active->n_groups ? active->groups[i] : NULL;
        r->old_group = old && mt_id_equal(old->id, cfg->groups[i]->id) ? old : NULL;
        err = get_panel(r, cfg->groups[i], NULL);
        if (err != MT_OK) { return err; }
    }
    for (size_t i = 0; i < cfg->n_subscriptions; i++) {
        const mt_subscription_t *old = active && i < active->n_subscriptions ? active->subscriptions[i] : NULL;
        r->old_sub = old && mt_id_equal(old->id, cfg->subscriptions[i]->id) ? old : NULL;
        err = get_panel(r, NULL, cfg->subscriptions[i]);
        if (err != MT_OK) { return err; }
    }
    /* Check decoded EOF as well as the gzip trailer. */
    err = refill(r);
    if (err != MT_OK) { return err; }
    return r->pos == r->end ? MT_OK : MT_ERR_PROTO;
}

mt_err_t mt_store_read(FILE *file, mt_store_header_fn parse, void *ctx,
                       const mt_config_t *active, bool *require_snapshot_reuse)
{
    unsigned char magic[sizeof(MT_STORE_MAGIC) - 1];
    if (fread(magic, 1, sizeof(magic), file) != sizeof(magic) ||
        memcmp(magic, MT_STORE_MAGIC, sizeof(magic)) != 0) {
        return ferror(file) ? MT_ERR_IO : MT_ERR_PROTO;
    }
    store_reader_t *r = calloc(1, sizeof(*r));
    if (!r) { return MT_ERR_NOMEM; }
    size_t staging = mt_staging_budget();
    size_t full = require_snapshot_reuse && active ? mt_large_budget() : staging;
    r->model.remaining = full;
    r->staging.remaining = staging;
    mt_bytebuf_init_bounded(&r->name, MAX_FIELD);
    mt_bytebuf_init_bounded(&r->type, MAX_FIELD);
    mt_bytebuf_init_bounded(&r->rule, MAX_FIELD);
    mt_err_t err = mt_file_input_begin(&r->input, file, MT_CONFIG_GZIP_LIMIT);
    if (err == MT_OK && !r->input.gzip) { err = MT_ERR_PROTO; }
    if (err == MT_OK) { err = read_body(r, parse, ctx, active); }
    if (err == MT_OK && require_snapshot_reuse) {
        *require_snapshot_reuse = full - r->model.remaining > staging;
    }
    mt_err_t finish = mt_file_input_finish(&r->input, err == MT_OK);
    mt_bytebuf_free(&r->name);
    mt_bytebuf_free(&r->type);
    mt_bytebuf_free(&r->rule);
    free(r);
    return err == MT_OK ? finish : err;
}
