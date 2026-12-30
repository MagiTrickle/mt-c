/* Large API responses keep one pointer per rule and one encoded row.
 * Metadata is serialized before returning to the loop. The shared rows
 * follow the same lifetime as group edits and subscription refreshes. */
#include "rules_output.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/large_alloc.h"

/* A bare ASCII control byte cannot occur in a cJSON string. Each private
 * placeholder becomes the closing ']' of its array before any bytes go out. */
#define ARRAY_MARK "\036"

typedef union {
    mt_rule_t *group;
    mt_sub_rule_t *sub;
} row_ref_t;

typedef struct row_array {
    struct row_array *next;
    row_ref_t *refs;
    mt_group_vector_t *vector;
    mt_rule_t *const *shared;
    char *overrides;
    size_t bytes, count, index;
    bool group;
    const char *suffix;
    size_t suffix_len;
} row_array_t;

struct mt_rows_output {
    row_array_t *first, *last, *current;
    size_t budget, rows_length, longest, metadata_len;
    /* Separate from a->index, which only counts released references. */
    size_t cursor;
    mt_group_json_size_t measuring;
    int status;
    bool measured;
    char *metadata, *scratch;
    const char *piece;
    size_t left;
};

/* Budget retained vectors across all clients, including on old kernels
 * without MemAvailable. At most a quarter of the list budget (3/32 RAM)
 * can be used by these responses. The request's own staging limit may
 * be lower. Never reserve space for the entire uncompressed JSON body. */
static atomic_size_t pending_bytes;

enum storage { REFERENCES, VECTOR, OVERRIDES };

static row_array_t *new_array(mt_rows_output_t **slot, size_t bytes, enum storage storage)
{
    if (!*slot) {
        *slot = calloc(1, sizeof(**slot));
        if (!*slot) { return NULL; }
        (*slot)->budget = mt_staging_budget();
    }
    mt_rows_output_t *out = *slot;
    if (bytes > SIZE_MAX - sizeof(row_array_t)) { return NULL; }
    size_t charge = bytes + sizeof(row_array_t);
    if (charge > out->budget) { return NULL; }
    size_t limit = mt_large_budget() / 4;
    size_t used = atomic_load_explicit(&pending_bytes, memory_order_relaxed);
    do {
        if (used > limit || charge > limit - used) { return NULL; }
    } while (!atomic_compare_exchange_weak_explicit(&pending_bytes, &used, used + charge,
                                                    memory_order_relaxed, memory_order_relaxed));
    /* Charge the same logical bytes even if a reader can share the live
     * vector. Edits can retire that generation while it is still in use. */
    row_array_t *a = calloc(1, sizeof(*a));
    void *data = a && storage != VECTOR ? mt_large_alloc(bytes) : NULL;
    if (!a || (!data && storage != VECTOR)) {
        free(a);
        atomic_fetch_sub_explicit(&pending_bytes, charge, memory_order_relaxed);
        return NULL;
    }
    out->budget -= charge;
    a->bytes = bytes;
    if (storage == OVERRIDES) { a->overrides = data; }
    else { a->refs = data; }
    if (out->last) { out->last->next = a; }
    else { out->first = a; }
    out->last = a;
    return a;
}

typedef struct {
    char *dst;
    size_t len, capacity;
} encoder_t;

static void append(encoder_t *e, const char *p, size_t n)
{
    if (e->len > e->capacity || n > e->capacity - e->len) { e->len = SIZE_MAX; return; }
    if (e->dst) { memcpy(e->dst + e->len, p, n); }
    e->len += n;
}

#define LITERAL(e, s) append((e), (s), sizeof(s) - 1)

/* Match cJSON_PrintUnformatted, including short control escapes and
 * lower-case hex. Copy unescaped UTF-8 in runs, without temporary strings. */
static void string_contents(encoder_t *e, const char *p)
{
    if (!p) { return; }
    static const char hex[] = "0123456789abcdef";
    while (*p) {
        const char *start = p;
        while ((unsigned char)*p >= 32 && *p != '"' && *p != '\\') { p++; }
        append(e, start, (size_t)(p - start));
        if (!*p) { break; }
        unsigned char ch = (unsigned char)*p++;
        switch (ch) {
        case '"':  LITERAL(e, "\\\""); break;
        case '\\': LITERAL(e, "\\\\"); break;
        case '\b': LITERAL(e, "\\b"); break;
        case '\f': LITERAL(e, "\\f"); break;
        case '\n': LITERAL(e, "\\n"); break;
        case '\r': LITERAL(e, "\\r"); break;
        case '\t': LITERAL(e, "\\t"); break;
        default: {
            char escape[] = {'\\', 'u', '0', '0', hex[ch >> 4], hex[ch & 15]};
            append(e, escape, sizeof(escape));
            break;
        }
        }
    }
}

/* Count and generate with the same encoder. Include the opening bracket
 * or separating comma so no additional row state survives a short write. */
static size_t encode(const row_array_t *a, size_t i, char *dst, size_t capacity)
{
    const mt_rule_t *g = a->shared ? a->shared[i] : (a->group ? a->refs[i].group : NULL);
    const mt_sub_rule_t *s = a->group ? NULL : a->refs[i].sub;
    if (!g && !s) { return SIZE_MAX; }
    encoder_t row = {.dst = dst, .capacity = capacity};
    char id[MT_ID_STR_LEN];
    if (dst) { mt_id_format(g ? g->id : s->id, id); }
    append(&row, i ? "," : "[", 1);
    LITERAL(&row, "{\"id\":\"");
    append(&row, id, sizeof(id) - 1);
    if (g) {
        LITERAL(&row, "\",\"name\":\"");
        string_contents(&row, g->name);
        LITERAL(&row, "\",\"type\":\"");
        string_contents(&row, g->type);
        LITERAL(&row, "\",\"rule\":\"");
        string_contents(&row, g->rule);
    } else {
        LITERAL(&row, "\",\"rule\":\"");
        string_contents(&row, s->rule);
        LITERAL(&row, "\",\"type\":\"");
        string_contents(&row, s->type);
    }
    if (g ? g->enable : s->enable) { LITERAL(&row, "\",\"enable\":true}"); }
    else { LITERAL(&row, "\",\"enable\":false}"); }
    return row.len;
}

static void release_one(row_array_t *a)
{
    row_ref_t ref = a->refs[a->index++];
    if (a->group) { mt_rule_free(ref.group); }
    else { mt_sub_rule_free(ref.sub); }
}

static void drop_array(mt_rows_output_t *out)
{
    row_array_t *a = out->first;
    out->first = a->next;
    if (a->vector) { mt_group_release_vector(a->vector); }
    else if (a->overrides) { mt_large_free(a->overrides, a->bytes); }
    else {
        while (a->index < a->count) { release_one(a); }
        mt_large_free(a->refs, a->bytes);
    }
    atomic_fetch_sub_explicit(&pending_bytes, a->bytes + sizeof(*a), memory_order_relaxed);
    free(a);
}

void mt_rows_release(void *ud)
{
    mt_rows_output_t *out = ud;
    if (!out) { return; }
    while (out->first) { drop_array(out); }
    cJSON_free(out->metadata);
    free(out->scratch);
    free(out);
}

static bool retain(row_array_t *a, mt_rule_t *g, mt_sub_rule_t *s)
{
    if (g) {
        if (g->namespace_index) {
            /* A slow client must not pin the full local list on reload. */
            mt_rule_t *copy = mt_rule_new_fields(g->name ? g->name : "", g->type, g->rule);
            if (!copy) { return false; }
            copy->id = g->id;
            copy->enable = g->enable;
            g = copy;
        } else {
            if (g->extra_refs == UINT16_MAX) { return false; }
            g->extra_refs++;
        }
        a->refs[a->count++].group = g;
    } else {
        if (!s || s->extra_refs == UINT16_MAX) { return false; }
        s->extra_refs++;
        a->refs[a->count++].sub = s;
    }
    return true;
}

bool mt_rows_add(mt_rows_output_t **slot, cJSON *obj, const mt_group_t *group,
                 mt_sub_rule_t *const *sub, size_t n)
{
    if (!n || (group == NULL) == (sub == NULL) || n > SIZE_MAX / sizeof(row_ref_t)) { return false; }
    if (group && (!group->rules || n != group->n_rules)) { return false; }
    mt_group_vector_t *v = group ? mt_group_retain_vector(group) : NULL;
    row_array_t *a = new_array(slot, n * sizeof(row_ref_t), v ? VECTOR : REFERENCES);
    if (!a) {
        if (v) { mt_group_release_vector(v); }
        return false;
    }
    a->group = group != NULL;
    if (v) {
        a->vector = v;
        a->shared = group->rules;
        a->count = n;
    } else {
        for (size_t i = 0; i < n; i++) {
            if (!retain(a, group ? group->rules[i] : NULL, sub ? sub[i] : NULL)) { return false; }
        }
    }
    return mt_json_add_static(obj, "rules", cJSON_CreateRaw(ARRAY_MARK));
}

/* Overrides are mutable. Freeze their JSON instead of borrowing strings
 * or retaining a tree with several allocations per override. */
static size_t encode_overrides(const mt_subscription_t *s, char *dst, size_t cap)
{
    encoder_t e = {.dst = dst, .capacity = cap};
    for (size_t i = 0; i < s->n_overrides; i++) {
        const mt_sub_override_t *o = s->overrides[i];
        append(&e, i ? "," : "[", 1);
        LITERAL(&e, "{\"rule\":\"");
        string_contents(&e, o->rule);
        if (o->type) {
            LITERAL(&e, "\",\"type\":\"");
            string_contents(&e, o->type);
        }
        if (o->enable < 0) { LITERAL(&e, "\"}"); }
        else if (o->enable) { LITERAL(&e, "\",\"enable\":true}"); }
        else { LITERAL(&e, "\",\"enable\":false}"); }
    }
    return e.len;
}

bool mt_rows_add_overrides(mt_rows_output_t **slot, cJSON *obj, const mt_subscription_t *s)
{
    size_t bytes = encode_overrides(s, NULL, SIZE_MAX);
    if (!bytes || bytes == SIZE_MAX) { return false; }
    row_array_t *a = new_array(slot, bytes, OVERRIDES);
    if (!a || bytes >= SIZE_MAX - (*slot)->rows_length ||
        encode_overrides(s, a->overrides, bytes) != bytes) { return false; }
    (*slot)->rows_length += bytes;
    return mt_json_add_static(obj, "overrides", cJSON_CreateRaw(ARRAY_MARK));
}

/* Builders may have borrowed strings. Bind all placeholders and copy the
 * rest of the document before the first return to the event loop. */
static bool freeze_metadata(mt_rows_output_t *out, const cJSON *body)
{
    if (!body || !out->first || out->metadata) { return false; }
    out->metadata = mt_json_dump(body);
    if (!out->metadata) { return false; }
    char *mark = strchr(out->metadata, ARRAY_MARK[0]);
    if (!mark) { return false; }
    out->piece = out->metadata;
    out->left = (size_t)(mark - out->metadata);
    for (row_array_t *a = out->first; a; a = a->next) {
        if (!mark) { return false; }
        *mark = ']';
        a->suffix = mark;
        mark = strchr(mark + 1, ARRAY_MARK[0]);
        a->suffix_len = mark ? (size_t)(mark - a->suffix) : strlen(a->suffix);
    }
    out->metadata_len = strlen(out->metadata);
    if (mark || out->metadata_len > SIZE_MAX - out->rows_length) { return false; }
    out->current = out->first;
    out->cursor = 0;
    return true;
}

/* Give the resolver a turn while computing Content-Length and the
 * snapshot revision, even before the first HTTP header can be sent. */
enum { PREPARE_BYTES = 64 * 1024, PREPARE_ROWS = 512 };

static mt_err_t measure_step(mt_rows_output_t *out)
{
    if (out->measured) { return MT_OK; }
    size_t left = PREPARE_BYTES;
    for (size_t i = 0; out->current; i++) {
        if (i == PREPARE_ROWS || !left) { return MT_ERR_AGAIN; }
        row_array_t *a = out->current;
        /* Envelopes differ between endpoints. The encoded array and its
         * largest row only depend on the published vector. Never switch
         * to another reader's result midway through our own pass. */
        if (a->vector && !out->cursor) {
            out->measuring = *mt_group_vector_json_size(a->vector);
            if (out->measuring.bytes) { out->cursor = a->count; }
        }
        if (out->cursor < a->count) {
            size_t n = encode(a, out->cursor++, NULL, SIZE_MAX);
            if (n > out->budget || n >= SIZE_MAX - out->measuring.bytes) { return MT_ERR_NOMEM; }
            out->measuring.bytes += n;
            if (n > out->measuring.longest) { out->measuring.longest = n; }
            left = n < left ? left - n : 0;
            if (out->cursor < a->count) { continue; }
            if (a->vector) { *mt_group_vector_json_size(a->vector) = out->measuring; }
        }
        if (out->measuring.longest > out->budget ||
            out->measuring.bytes >= SIZE_MAX - out->rows_length) {
            return MT_ERR_NOMEM;
        }
        out->rows_length += out->measuring.bytes;
        if (out->measuring.longest > out->longest) { out->longest = out->measuring.longest; }
        out->measuring = (mt_group_json_size_t){0};
        out->current = a->next;
        out->cursor = 0;
    }
    if (out->metadata_len > SIZE_MAX - out->rows_length) { return MT_ERR_NOMEM; }
    if (out->longest) {
        out->scratch = malloc(out->longest);
        if (!out->scratch) { return MT_ERR_NOMEM; }
    }
    out->measured = true;
    out->current = out->first;
    return MT_OK;
}

bool mt_rows_prepare(mt_rows_output_t *out, const cJSON *body, size_t *length)
{
    if (!freeze_metadata(out, body)) { return false; }
    mt_err_t err;
    do { err = measure_step(out); } while (err == MT_ERR_AGAIN);
    if (err != MT_OK) { return false; }
    *length = out->metadata_len + out->rows_length;
    return true;
}

/* Both the revision and the wire body must see exactly the same bytes.
 * Only the wire pass releases rows as they are encoded. */
static bool next_piece(mt_rows_output_t *out, bool consume)
{
    row_array_t *a = out->current;
    if (a->overrides && !out->cursor) {
        out->piece = a->overrides;
        out->left = a->bytes;
        out->cursor = 1;
    } else if (out->cursor < a->count) {
        size_t n = encode(a, out->cursor++, out->scratch, out->longest);
        if (n == SIZE_MAX) { return false; }
        if (consume && !a->vector) { release_one(a); }
        out->piece = out->scratch;
        out->left = n;
    } else {
        out->piece = a->suffix;
        out->left = a->suffix_len;
        out->current = a->next;
        out->cursor = 0;
        if (consume) { drop_array(out); }
    }
    return true;
}

mt_err_t mt_rows_visit_step(mt_rows_output_t *out, const cJSON *body, mt_rows_visit_fn visit, void *ud)
{
    if (!out) {
        char *data = mt_json_dump(body);
        if (!data) { return MT_ERR_NOMEM; }
        visit(ud, data, strlen(data));
        cJSON_free(data);
        return MT_OK;
    }
    if (!out->metadata && !freeze_metadata(out, body)) { return MT_ERR_NOMEM; }
    mt_err_t err = measure_step(out);
    if (err != MT_OK) { return err; }
    size_t remaining = PREPARE_BYTES;
    while (out->left || out->current) {
        if (!remaining) { return MT_ERR_AGAIN; }
        if (!out->left && !next_piece(out, false)) { return MT_ERR_NOMEM; }
        size_t n = out->left < remaining ? out->left : remaining;
        visit(ud, out->piece, n);
        out->piece += n;
        out->left -= n;
        remaining -= n;
    }
    /* Retain the measured row lengths for the outer envelope. */
    cJSON_free(out->metadata);
    out->metadata = NULL;
    out->piece = NULL;
    return MT_OK;
}

size_t mt_rows_next(void *ud, uint8_t *dst, size_t capacity)
{
    mt_rows_output_t *out = ud;
    size_t used = 0;
    while (used < capacity) {
        if (out->left) {
            size_t n = capacity - used;
            if (n > out->left) { n = out->left; }
            memcpy(dst + used, out->piece, n);
            used += n;
            out->piece += n;
            out->left -= n;
            continue;
        }
        if (!out->current) { break; }
        if (!next_piece(out, true)) { return 0; }
    }
    return used;
}

static bool prepare_response(void *ud, mt_http_res_t *res)
{
    mt_rows_output_t *out = ud;
    mt_err_t err = measure_step(out);
    if (err == MT_ERR_AGAIN) { return false; }
    if (err != MT_OK) { mt_rows_release(out); }
    else if (mt_http_res_write_generated(res, out->status, "application/json; charset=utf-8",
                                         out->metadata_len + out->rows_length,
                                         mt_rows_next, mt_rows_release, out)) { return true; }
    mt_http_res_write_error(res, 500, "failed to encode response");
    return true;
}

void mt_rows_send(mt_http_res_t *res, mt_http_deferred_t *pending, int status,
                  cJSON *body, mt_rows_output_t *out)
{
    if (!out || !freeze_metadata(out, body)) {
        if (out) {
            mt_rows_release(out);
            cJSON_Delete(body);
            body = NULL;
        }
        if (pending) { mt_http_deferred_json(pending, status, body); }
        else { mt_http_res_write_json(res, status, body); }
        return;
    }
    cJSON_Delete(body);
    out->status = status;
    if (out->measured && !pending) { (void)prepare_response(out, res); }
    else { mt_http_res_prepare(res, pending, prepare_response, mt_rows_release, out); }
}
