#define PCRE2_CODE_UNIT_WIDTH 8

#include "magitrickle/match.h"
#include "magitrickle/domain_hash.h"
#include "magitrickle/byte_pool.h"

#include <pcre2.h>
#include <stdlib.h>
#include <string.h>

#include "magitrickle/log.h"

/* PCRE2 hardening limits (decisions.md D-07). */
#define MT_REGEX_MATCH_LIMIT 1000000
#define MT_REGEX_DEPTH_LIMIT 10000

typedef enum rule_kind {
    RK_DOMAIN,
    RK_NAMESPACE,
    RK_WILDCARD,
    RK_WILDCARD_LIST,
    RK_KEYWORD, /* literal between two boundary stars */
    RK_REGEX,
    RK_NEVER, /* subnet/subnet6/unknown: IsMatch == false */
} rule_kind_t;

typedef struct compiled_rule {
    mt_id_t id;
    uint32_t next; /* one-based scan link, zero terminates a chain */
    union {
        uint16_t after_star; /* offset after a single '*' between literals, else 0 */
        uint16_t regex_bucket; /* optional suffix filter, zero keeps the full scan */
    };
    /* The link fits in the original rule footprint on 32- and 64-bit targets. */
    uint8_t kind;
    bool compile_ok : 1;
    bool imported : 1;
    size_t rule_len;
    union {
        char *rule;
        mt_namespace_index_t *list; /* RK_WILDCARD_LIST only */
        pcre2_code *re; /* RK_REGEX only, NULL if compile failed */
    };
} compiled_rule_t;

/* One workspace per independent matcher. The event loop tests a group's
 * patterns serially. PCRE2 can keep backtracking frames in match_data
 * between calls, so retaining one per pattern wastes memory even on misses. */
typedef struct regex_workspace {
    pcre2_match_data *data;
    pcre2_match_context *context;
} regex_workspace_t;

struct mt_rule_matcher {
    compiled_rule_t compiled;
    regex_workspace_t regex;
};

static rule_kind_t kind_of(const char *type)
{
    if (strcmp(type, MT_RULE_DOMAIN) == 0) {
        return RK_DOMAIN;
    }
    if (strcmp(type, MT_RULE_NAMESPACE) == 0) {
        return RK_NAMESPACE;
    }
    if (strcmp(type, MT_RULE_WILDCARD) == 0) {
        return RK_WILDCARD;
    }
    if (strcmp(type, MT_RULE_REGEX) == 0) {
        return RK_REGEX;
    }
    return RK_NEVER;
}

/* DNS names are ASCII (IDNs use A-labels). Do not use locale-dependent
 * tolower(), allocate in the query path, or route literal keywords via PCRE2. */
static unsigned char fold_ascii(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool literal_matches(const char *pattern, const char *domain, size_t len, bool imported)
{
    if (!imported) { return memcmp(pattern, domain, len) == 0; }
    for (size_t i = 0; i < len; i++) {
        if ((unsigned char)pattern[i] != fold_ascii((unsigned char)domain[i])) { return false; }
    }
    return true;
}

/* Imported wildcard dialect: literal dots, ASCII case folding and '*'/'?'
 * operators; backslash escapes literal metacharacters in source keywords.
 * The internal @mtc: marker selects this path; ordinary wildcard rules remain
 * case-sensitive and treat backslashes literally. No new configured rule type. */
static bool domain_wildcard_match(const char *pattern, const char *domain)
{
    const char *star = NULL, *retry = NULL;
    while (*domain) {
        if (*pattern == '*') {
            star = pattern++;
            retry = domain;
        } else if (*pattern == '\\' && pattern[1] != '\0' &&
                   (unsigned char)pattern[1] == fold_ascii((unsigned char)*domain)) {
            pattern += 2;
            domain++;
        } else if (*pattern == '?' ||
                   ((*pattern != '\\' || pattern[1] == '\0') &&
                    (unsigned char)*pattern == fold_ascii((unsigned char)*domain))) {
            /* A nonterminal escape cannot match a backslash in the
             * presentation name and leave its '*' or '?' as an operator. */
            pattern++;
            domain++;
        } else if (star) {
            pattern = star + 1;
            domain = ++retry;
        } else {
            return false;
        }
    }
    while (*pattern == '*') { pattern++; }
    return *pattern == '\0';
}

static void regex_workspace_clear(regex_workspace_t *w)
{
    pcre2_match_data_free(w->data);
    pcre2_match_context_free(w->context);
}

static mt_err_t compile_rule(compiled_rule_t *m, rule_kind_t kind, const char *rule,
                             regex_workspace_t *w)
{
    *m = (compiled_rule_t){.kind = (uint8_t)kind, .compile_ok = true};
    if (kind == RK_REGEX) {
        int errcode = 0;
        PCRE2_SIZE erroff = 0;
        m->re = pcre2_compile((PCRE2_SPTR)rule, PCRE2_ZERO_TERMINATED,
                              PCRE2_CASELESS | PCRE2_UTF | PCRE2_UCP,
                              &errcode, &erroff, NULL);
        if (!m->re) {
            if (errcode == PCRE2_ERROR_HEAP_FAILED) { return MT_ERR_NOMEM; }
            PCRE2_UCHAR msg[128];
            pcre2_get_error_message(errcode, msg, sizeof(msg));
            MT_ERROR("regex compile failed: %s (pattern %s at %zu)",
                     (char *)msg, rule, (size_t)erroff);
            m->compile_ok = false;
        } else if (!w->data) {
            /* We only need a boolean. One pair holds the whole match;
             * PCRE2 still evaluates captures and backreferences internally. */
            w->data = pcre2_match_data_create(1, NULL);
            w->context = pcre2_match_context_create(NULL);
            if (!w->data || !w->context) {
                regex_workspace_clear(w);
                *w = (regex_workspace_t){0};
                pcre2_code_free(m->re);
                return MT_ERR_NOMEM;
            }
            pcre2_set_match_limit(w->context, MT_REGEX_MATCH_LIMIT);
            pcre2_set_depth_limit(w->context, MT_REGEX_DEPTH_LIMIT);
        }
        /* PCRE2 supplies a lower bound in characters, or zero when
         * unknown. A UTF-8 string has at most one character per byte. */
        uint32_t minimum;
        if (m->re && pcre2_pattern_info(m->re, PCRE2_INFO_MINLENGTH, &minimum) == 0) {
            m->rule_len = minimum;
        }
        return MT_OK;
    }
    if (kind == RK_NEVER) { return MT_OK; }
    if (kind == RK_WILDCARD && strncmp(rule, "@mtc:", 5) == 0) {
        m->imported = true;
        rule += 5;
    }
    m->rule_len = strlen(rule);
    if (kind == RK_WILDCARD && m->rule_len <= UINT16_MAX) {
        const char *star = strchr(rule, '*');
        if (star && !strchr(rule, '?') && (!m->imported || !strchr(rule, '\\'))) {
            const char *second = strchr(star + 1, '*');
            if (!second) {
                m->after_star = (uint16_t)(star + 1 - rule);
            } else if (star == rule && second[1] == '\0' && m->rule_len > 2) {
                /* DOMAIN-KEYWORD and plain *literal* rules need only
                 * the bytes between their two boundary stars. */
                m->kind = RK_KEYWORD;
                rule++;
                m->rule_len -= 2;
            }
        }
    }
    m->rule = malloc(m->rule_len + 1);
    if (!m->rule) { return MT_ERR_NOMEM; }
    if (m->imported) {
        m->compile_ok = m->rule_len > 0;
        for (size_t i = 0; i < m->rule_len; i++) {
            m->rule[i] = (char)fold_ascii((unsigned char)rule[i]);
        }
    } else {
        memcpy(m->rule, rule, m->rule_len);
    }
    m->rule[m->rule_len] = '\0';
    return MT_OK;
}

static void compiled_rule_clear(compiled_rule_t *m)
{
    if (m->kind == RK_REGEX) { pcre2_code_free(m->re); }
    else if (m->kind == RK_WILDCARD_LIST) { mt_namespace_index_release(m->list); }
    else { free(m->rule); }
}

mt_rule_matcher_t *mt_rule_matcher_new(const char *type, const char *rule)
{
    mt_rule_matcher_t *m = calloc(1, sizeof(*m));
    if (!m) { return NULL; }
    if (compile_rule(&m->compiled, kind_of(type), rule, &m->regex) != MT_OK) {
        free(m);
        return NULL;
    }
    return m;
}

void mt_rule_matcher_free(mt_rule_matcher_t *m)
{
    if (!m) { return; }
    regex_workspace_clear(&m->regex);
    compiled_rule_clear(&m->compiled);
    free(m);
}

bool mt_rule_matcher_ok(const mt_rule_matcher_t *m)
{
    return m->compiled.compile_ok;
}

static bool namespace_match(const char *rule, size_t rule_len,
                            const char *domain, size_t domain_len)
{
    /* Go: domainName == rule || (domainLen >= ruleLen+1 &&
     *     domainName[domainLen-ruleLen-1] == '.' && suffix == rule) */
    if (domain_len == rule_len && memcmp(domain, rule, rule_len) == 0) {
        return true;
    }
    if (domain_len < rule_len + 1) {
        return false;
    }
    return domain[domain_len - rule_len - 1] == '.' &&
           memcmp(domain + domain_len - rule_len, rule, rule_len) == 0;
}

/* Fold a normal presentation name only once per group lookup. Unusually
 * long escaped names use bounded comparisons without allocating a copy. */
#define KEYWORD_BUFFER 256u
static bool keyword_match(const compiled_rule_t *m, const char *domain,
                          size_t len, char *folded)
{
    if (len < m->rule_len) { return false; }
    if (!m->imported) { return strstr(domain, m->rule) != NULL; }
    if (len < KEYWORD_BUFFER) {
        /* A nonempty keyword cannot match the empty name, so the first
         * byte is a sufficient indication that we already folded it. */
        if (!folded[0]) {
            for (size_t i = 0; i < len; i++) {
                folded[i] = (char)fold_ascii((unsigned char)domain[i]);
            }
            folded[len] = '\0';
        }
        return strstr(folded, m->rule) != NULL;
    }
    for (size_t i = 0; i <= len - m->rule_len; i++) {
        if (literal_matches(m->rule, domain + i, m->rule_len, true)) { return true; }
    }
    return false;
}

static bool rule_matches(const compiled_rule_t *m, regex_workspace_t *w,
                         const char *domain, size_t domain_len, char *folded)
{
    switch ((rule_kind_t)m->kind) {
    case RK_DOMAIN:
        return domain_len == m->rule_len &&
               memcmp(domain, m->rule, domain_len) == 0;
    case RK_NAMESPACE:
        return namespace_match(m->rule, m->rule_len, domain, domain_len);
    case RK_KEYWORD:
        return keyword_match(m, domain, domain_len, folded);
    case RK_WILDCARD_LIST:
        return mt_namespace_index_match_wildcard(m->list, domain, domain_len);
    case RK_WILDCARD:
        /* The only possible split is fixed by the two literal lengths.
         * The star may span labels or be empty, but the ends cannot overlap. */
        if (m->after_star) {
            size_t suffix = m->rule_len - m->after_star;
            return domain_len >= m->rule_len - 1 &&
                   literal_matches(m->rule + m->after_star, domain + domain_len - suffix,
                                   suffix, m->imported) &&
                   literal_matches(m->rule, domain, m->after_star - 1u, m->imported);
        }
        if (m->imported) {
            return m->compile_ok && domain_wildcard_match(m->rule, domain);
        }
        return mt_wildcard_match(m->rule, domain);
    case RK_REGEX: {
        if (m->re == NULL || domain_len < m->rule_len) {
            return false;
        }
        int rc = pcre2_match(m->re, (PCRE2_SPTR)domain, domain_len, 0, 0,
                             w->data, w->context);
        return rc >= 0; /* zero is a match with omitted capture offsets */
    }
    case RK_NEVER:
        return false;
    }
    return false;
}

static const mt_id_t *scan_rules(const compiled_rule_t *rules, size_t count, regex_workspace_t *w,
                                 const char *domain, size_t len)
{
    char folded[KEYWORD_BUFFER];
    folded[0] = '\0';
    for (size_t i = 0; i < count; i++) {
        if (rule_matches(&rules[i], w, domain, len, folded)) { return &rules[i].id; }
    }
    return NULL;
}

bool mt_rule_matcher_match(mt_rule_matcher_t *m, const char *domain)
{
    return scan_rules(&m->compiled, 1, &m->regex, domain, strlen(domain)) != NULL;
}

/* ---------------- per-group index ---------------- */

/* exact-domain open-addressing hash set (FNV-1a) */
typedef struct exact_rule {
    mt_id_t id;
    char domain[];
} exact_rule_t;
_Static_assert(_Alignof(exact_rule_t) == 1, "exact keys must be byte-aligned");

typedef struct exact_set {
    exact_rule_t **slots;
    mt_byte_block_t *keys;
    size_t cap; /* power of two */
    size_t len;
} exact_set_t;

static mt_err_t exact_set_grow(exact_set_t *set)
{
    if (set->cap > SIZE_MAX / 2 / sizeof(*set->slots)) { return MT_ERR_NOMEM; }
    size_t new_cap = set->cap == 0 ? 16 : set->cap * 2;
    exact_rule_t **old_slots = set->slots;
    size_t old_cap = set->cap;

    set->slots = calloc(new_cap, sizeof(*set->slots));
    if (set->slots == NULL) {
        set->slots = old_slots;
        return MT_ERR_NOMEM;
    }
    set->cap = new_cap;
    for (size_t i = 0; i < old_cap; i++) {
        if (old_slots[i] != NULL) {
            /* re-insert existing pointer (no re-dup) */
            size_t idx = mt_domain_hash(old_slots[i]->domain) & (set->cap - 1);
            while (set->slots[idx] != NULL) {
                idx = (idx + 1) & (set->cap - 1);
            }
            set->slots[idx] = old_slots[i];
        }
    }
    free(old_slots);
    return MT_OK;
}

static size_t exact_slot(const exact_set_t *set, const char *s, size_t hash)
{
    size_t idx = hash & (set->cap - 1);
    while (set->slots[idx] && strcmp(set->slots[idx]->domain, s) != 0) {
        idx = (idx + 1) & (set->cap - 1);
    }
    return idx;
}

/* Only wildcard tables carry this trailer. The byte pool need not be
 * aligned, so access it with memcpy. "before" is the number of unindexed
 * patterns preceding this entry, "order" breaks ties across tables. */
typedef struct literal_rank { uint32_t before, order; } literal_rank_t;

static mt_err_t exact_set_insert(exact_set_t *set, const char *s, mt_id_t id,
                                 const literal_rank_t *rank)
{
    size_t hash = mt_domain_hash(s);
    size_t idx = 0;
    if (set->cap) {
        idx = exact_slot(set, s, hash);
        if (set->slots[idx]) { return MT_OK; }
    }
    if (set->len >= set->cap - set->cap / 4) {
        mt_err_t err = exact_set_grow(set);
        if (err != MT_OK) { return err; }
        idx = exact_slot(set, s, hash);
    }
    size_t len = strlen(s);
    size_t header = sizeof(exact_rule_t) + (rank ? sizeof(*rank) : 0);
    if (len >= SIZE_MAX - header) { return MT_ERR_NOMEM; }
    exact_rule_t *entry = mt_byte_pool_alloc(&set->keys, header + len + 1, set->len);
    if (!entry) { return MT_ERR_NOMEM; }
    entry->id = id;
    memcpy(entry->domain, s, len + 1);
    if (rank) { memcpy(entry->domain + len + 1, rank, sizeof(*rank)); }
    set->slots[idx] = entry;
    set->len++;
    return MT_OK;
}

static void exact_set_clear(exact_set_t *set)
{
    mt_byte_pool_clear(set->keys);
    free(set->slots);
    memset(set, 0, sizeof(*set));
}

/* A group with many simple globs need not test every pattern for every
 * name. Use the existing exact table for reversed *literal and *literal*
 * keys. Walk a suffix once, or start a new walk at each byte for keywords.
 * The two source dialects must keep their own case rules. */
enum { LITERAL_LIMIT = 64, LINEAR_LIMIT = 16 };
typedef struct literal_table {
    exact_set_t suffix, keyword;
    uint64_t suffix_lengths, keyword_lengths;
} literal_table_t;

typedef struct literal_index {
    literal_table_t plain, imported;
    uint32_t next;
} literal_index_t;

static void literal_clear(literal_table_t *t)
{
    exact_set_clear(&t->suffix);
    exact_set_clear(&t->keyword);
}

static mt_err_t add_literal(literal_index_t **index, size_t scans, const char *rule, mt_id_t id)
{
    bool imported = strncmp(rule, "@mtc:", 5) == 0;
    if (imported) { rule += 5; }
    if (*rule != '*' || scans > UINT32_MAX || (*index && (*index)->next == UINT32_MAX)) {
        return MT_ERR_AGAIN;
    }
    const char *lit = rule + 1;
    size_t len = strlen(lit);
    bool keyword = len && lit[len - 1] == '*';
    if (keyword) { len--; }
    if (!len || len > LITERAL_LIMIT) { return MT_ERR_AGAIN; }
    char key[LITERAL_LIMIT + 1];
    for (size_t j = 0; j < len; j++) {
        unsigned char c = (unsigned char)lit[len - j - 1];
        if (c == '*' || c == '?' || (imported && c == '\\')) { return MT_ERR_AGAIN; }
        key[j] = (char)(imported ? fold_ascii(c) : c);
    }
    key[len] = '\0';
    if (!*index) {
        *index = calloc(1, sizeof(**index));
        if (!*index) { return MT_ERR_NOMEM; }
    }
    literal_table_t *t = imported ? &(*index)->imported : &(*index)->plain;
    literal_rank_t rank = {.before = (uint32_t)scans, .order = (*index)->next};
    mt_err_t err = exact_set_insert(keyword ? &t->keyword : &t->suffix, key, id, &rank);
    if (err == MT_OK) {
        uint64_t *lengths = keyword ? &t->keyword_lengths : &t->suffix_lengths;
        *lengths |= UINT64_C(1) << (len - 1);
        (*index)->next++;
    }
    return err;
}

typedef struct literal_result {
    literal_rank_t rank;
    const mt_id_t *id;
} literal_result_t;

static void consider_literal(const exact_set_t *set, const char *key, size_t n,
                             size_t hash, literal_result_t *best)
{
    const exact_rule_t *entry = set->slots[exact_slot(set, key, hash)];
    if (!entry) { return; }
    literal_rank_t rank;
    memcpy(&rank, entry->domain + n + 1, sizeof(rank));
    if (!best->id || rank.order < best->rank.order) {
        *best = (literal_result_t){rank, &entry->id};
    }
}

static void find_literals(const literal_table_t *t, bool imported, const char *domain,
                          size_t len, literal_result_t *best)
{
    if (!(t->suffix_lengths | t->keyword_lengths)) { return; }
    char key[LITERAL_LIMIT + 1];
    for (size_t end = len; end; end--) {
        size_t hash = mt_domain_hash("");
        /* Suffixes matter only on the first walk. A long suffix should
         * never extend the search for a short keyword at every byte. */
        uint64_t mask = t->keyword_lengths | (end == len ? t->suffix_lengths : 0);
        for (size_t n = 1; mask && n <= end; n++, mask >>= 1) {
            unsigned char c = (unsigned char)domain[end - n];
            if (imported) { c = fold_ascii(c); }
            key[n - 1] = (char)c;
            hash = mt_domain_hash_byte(hash, c);
            if (!(mask & 1)) { continue; }
            key[n] = '\0';
            uint64_t bit = UINT64_C(1) << (n - 1);
            if (end == len && (t->suffix_lengths & bit)) { consider_literal(&t->suffix, key, n, hash, best); }
            if (t->keyword_lengths & bit) { consider_literal(&t->keyword, key, n, hash, best); }
        }
        if (!t->keyword.len) { break; }
    }
}

/* Reversed-label namespace trie. Node 0 is the implicit root. Edges are
 * indexed by (parent ID, label bytes) in one open-addressing table. IDs and
 * label offsets survive realloc; no pointer into these arrays escapes.
 *
 * Each label is owned once, with no per-node allocations or per-parent
 * hash tables. Slots contain IDs, never fingerprints: parent, length AND
 * every label byte are checked, including on hash collisions. */
typedef struct ns_node {
    uint32_t parent;
    uint32_t offset;
    uint32_t length;
    uint32_t first_child, next_sibling;
    uint8_t child_count; /* exact through 8; 9 means use the hash index */
    bool terminal;
    mt_id_t rule_id;
} ns_node_t;

typedef struct ns_trie {
    ns_node_t *nodes;
    char *labels;
    uint32_t *slots;
    size_t n_nodes, cap_nodes;
    size_t n_labels, cap_labels;
    size_t cap_slots;
    uint32_t first_child; /* implicit root */
    uint8_t child_count;
    bool has_empty_rule;
    mt_id_t empty_rule_id;
} ns_trie_t;

static uint32_t ns_hash(uint32_t parent, const char *label, size_t len)
{
    uint32_t hash = UINT32_C(2166136261) ^ parent;
    for (size_t i = 0; i < len; i++) {
        hash ^= (unsigned char)label[i];
        hash *= UINT32_C(16777619);
    }
    hash ^= hash >> 16;
    hash *= UINT32_C(0x7feb352d);
    hash ^= hash >> 15;
    return hash;
}

static size_t ns_slot(const ns_trie_t *t, uint32_t parent,
                       const char *label, size_t len, uint32_t hash)
{
    size_t slot = (size_t)hash & (t->cap_slots - 1);
    while (t->slots[slot] != 0) {
        const ns_node_t *node = &t->nodes[t->slots[slot] - 1];
        if (node->parent == parent && node->length == len &&
            (len == 0 || memcmp(t->labels + node->offset, label, len) == 0)) {
            break;
        }
        slot = (slot + 1) & (t->cap_slots - 1);
    }
    return slot;
}

/* Most suffix paths have only one child. Follow the packed sibling list
 * for small fanouts, avoiding a hash computation/probe for each DNS label.
 * Every edge is also indexed, so crossing the 8-child threshold is atomic
 * and needs no separate migration/allocation. */
static uint32_t ns_find(const ns_trie_t *t, uint32_t parent,
                        const char *label, size_t len, size_t *insertion_slot)
{
    uint8_t count = parent ? t->nodes[parent - 1].child_count : t->child_count;
    if (count <= 8) {
        uint32_t child = parent ? t->nodes[parent - 1].first_child : t->first_child;
        while (child != 0) {
            const ns_node_t *node = &t->nodes[child - 1];
            if (node->length == len &&
                (len == 0 || memcmp(t->labels + node->offset, label, len) == 0)) {
                return child;
            }
            child = node->next_sibling;
        }
        return 0;
    }
    size_t slot = ns_slot(t, parent, label, len, ns_hash(parent, label, len));
    if (insertion_slot) { *insertion_slot = slot; }
    return t->slots[slot];
}

static mt_err_t ns_grow_slots(ns_trie_t *t)
{
    if (t->cap_slots > SIZE_MAX / 2 / sizeof(*t->slots)) {
        return MT_ERR_NOMEM;
    }
    size_t cap = t->cap_slots ? t->cap_slots * 2 : 8;
    uint32_t *slots = calloc(cap, sizeof(*slots));
    if (slots == NULL) { return MT_ERR_NOMEM; }
    for (size_t i = 0; i < t->n_nodes; i++) {
        const ns_node_t *node = &t->nodes[i];
        const char *label = node->length ? t->labels + node->offset : "";
        size_t slot = (size_t)ns_hash(node->parent, label, node->length) & (cap - 1);
        while (slots[slot] != 0) { slot = (slot + 1) & (cap - 1); }
        slots[slot] = (uint32_t)i + 1;
    }
    free(t->slots);
    t->slots = slots;
    t->cap_slots = cap;
    return MT_OK;
}

/* Checked geometric growth, including on 32-bit router targets. */
static size_t checked_capacity(size_t current, size_t needed, size_t limit, size_t initial)
{
    if (needed > limit) { return 0; }
    size_t cap = current ? current : initial;
    if (cap > limit) { cap = limit; }
    while (cap < needed) { cap = cap > limit / 2 ? limit : cap * 2; }
    return cap;
}

static mt_err_t ns_child(ns_trie_t *t, uint32_t parent,
                         const char *label, size_t len, uint32_t *out)
{
    size_t slot = SIZE_MAX;
    uint32_t id = ns_find(t, parent, label, len, &slot);
    if (id != 0) { *out = id; return MT_OK; }
    /* Exhaustion is an error, never truncation, eviction, or a false success.
     * Limits describe the representation, not a small configured rule cap. */
    if (t->n_nodes >= UINT32_MAX || len > UINT32_MAX - t->n_labels) {
        return MT_ERR_NOMEM;
    }
    if (t->cap_slots == 0 || t->n_nodes >= t->cap_slots / 2) {
        mt_err_t err = ns_grow_slots(t);
        if (err != MT_OK) { return err; }
        slot = SIZE_MAX;
    }
    if (t->n_nodes == t->cap_nodes) {
        size_t limit = SIZE_MAX / sizeof(*t->nodes);
        if (limit > UINT32_MAX) { limit = UINT32_MAX; }
        size_t cap = checked_capacity(t->cap_nodes, t->n_nodes + 1, limit, 4);
        if (cap == 0) { return MT_ERR_NOMEM; }
        ns_node_t *nodes = realloc(t->nodes, cap * sizeof(*nodes));
        if (nodes == NULL) { return MT_ERR_NOMEM; }
        t->nodes = nodes;
        t->cap_nodes = cap;
    }
    size_t needed = t->n_labels + len;
    if (needed > t->cap_labels) {
        size_t cap = checked_capacity(t->cap_labels, needed, UINT32_MAX, 32);
        if (cap == 0) { return MT_ERR_NOMEM; }
        char *labels = realloc(t->labels, cap);
        if (labels == NULL) { return MT_ERR_NOMEM; }
        t->labels = labels;
        t->cap_labels = cap;
    }
    /* Publish an edge only after its storage is ready. A failed insertion
     * may leave nonterminal prefixes/capacity, but cannot create a match or
     * remove any previously accepted rule. Retrying the insertion is safe. */
    if (slot == SIZE_MAX) { slot = ns_slot(t, parent, label, len, ns_hash(parent, label, len)); }
    uint32_t *first = parent ? &t->nodes[parent - 1].first_child : &t->first_child;
    uint8_t *count = parent ? &t->nodes[parent - 1].child_count : &t->child_count;
    ns_node_t *node = &t->nodes[t->n_nodes];
    *node = (ns_node_t){.parent = parent, .offset = (uint32_t)t->n_labels,
                        .length = (uint32_t)len, .next_sibling = *first};
    if (len != 0) { memcpy(t->labels + t->n_labels, label, len); }
    t->n_labels = needed;
    t->n_nodes++;
    *out = (uint32_t)t->n_nodes;
    t->slots[slot] = *out;
    *first = *out;
    if (*count <= 8) { (*count)++; }
    return MT_OK;
}

static void ns_trie_clear(ns_trie_t *t)
{
    free(t->nodes);
    free(t->labels);
    free(t->slots);
    memset(t, 0, sizeof(*t));
}

static mt_err_t ns_trie_insert(ns_trie_t *t, const char *rule, mt_id_t id)
{
    size_t len = strlen(rule);
    if (len == 0) {
        if (!t->has_empty_rule) { t->empty_rule_id = id; }
        t->has_empty_rule = true;
        return MT_OK;
    }
    uint32_t node = 0;
    const char *end = rule + len;
    while (end > rule) {
        const char *start = end;
        while (start > rule && start[-1] != '.') { start--; }
        mt_err_t err = ns_child(t, node, start, (size_t)(end - start), &node);
        if (err != MT_OK) { return err; }
        end = start > rule ? start - 1 : rule;
    }
    ns_node_t *leaf = &t->nodes[node - 1];
    if (!leaf->terminal) { leaf->rule_id = id; }
    leaf->terminal = true;
    return MT_OK;
}

static const mt_id_t *ns_trie_find(const ns_trie_t *t, const char *domain, size_t len)
{
    if (t->has_empty_rule && (len == 0 || domain[len - 1] == '.')) { return &t->empty_rule_id; }
    if (t->cap_slots == 0) { return NULL; }
    uint32_t node = 0;
    const char *end = domain + len;
    while (end > domain) {
        const char *start = end;
        while (start > domain && start[-1] != '.') { start--; }
        size_t label_len = (size_t)(end - start);
        node = ns_find(t, node, start, label_len, NULL);
        if (node == 0) { return NULL; }
        if (t->nodes[node - 1].terminal) { return &t->nodes[node - 1].rule_id; }
        end = start > domain ? start - 1 : domain;
    }
    return NULL;
}

typedef struct namespace_list {
    mt_namespace_index_t *index;
    mt_id_t id;
} namespace_list_t;

/* A literal tail can rule out a glob or an end-anchored regex.
 * Short keys cover short host names, longer ones discriminate names
 * within a shared suffix. Hash only the widths used in this matcher.
 * The actual matcher checks collisions and case sensitivity.
 * Unclassified patterns share chain 0. Links are one-based positions
 * so that growing the vector never invalidates the chains. */
enum {
    SHORT_TAIL = 4, LONG_TAIL = 18, TAIL_BUCKETS = 16384, SMALL_TAIL_BUCKETS = 4096,
    TAIL_THRESHOLD = 1024, REGEX_THRESHOLD = 512, TAIL_GROW_AT = 32768
};
static const uint8_t tail_widths[] = {SHORT_TAIL, 6, 12, LONG_TAIL};
enum { N_WIDTHS = sizeof(tail_widths) / sizeof(tail_widths[0]) };
_Static_assert(TAIL_BUCKETS <= UINT16_MAX, "regex bucket must fit in uint16_t");
typedef struct scan_chain { uint32_t first, last; } scan_chain_t;

static size_t tail_bucket(const char *s, size_t n, size_t tail)
{
    size_t hash = mt_domain_hash("");
    for (size_t i = n - tail; i < n; i++) {
        unsigned char c = fold_ascii((unsigned char)s[i]);
        hash = mt_domain_hash_byte(hash, c);
    }
    return 1 + (hash & (TAIL_BUCKETS - 1));
}

static size_t index_tail(const char *s, size_t len, size_t literal, unsigned *widths)
{
    size_t i = N_WIDTHS - 1;
    while (i && literal < tail_widths[i]) { i--; }
    *widths |= 1u << i;
    return tail_bucket(s, len, tail_widths[i]);
}

static bool label_byte(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '_';
}

/* Only recognize a small grammar with a provably mandatory final
 * literal. Anything else, including general alternation, other modes,
 * quoting and control verbs, stays on the full PCRE2 scan. */
static uint16_t regex_tail_bucket(const char *p, unsigned *widths)
{
    /* The compile context already enables PCRE2_CASELESS. */
    if (!strncmp(p, "(?i)", 4)) { p += 4; }
    if (!strncmp(p, "(^|\\.)", 6)) { p += 6; }
    else if (!strncmp(p, "(?:^|\\.)", 8)) { p += 8; }
    char tail[LONG_TAIL];
    size_t n = 0;
    while (*p && *p != '$') {
        char c = *p++;
        if (c == '\\' && *p == '.') { c = *p++; }
        else if (c == '[' && *p == '.' && p[1] == ']') { c = '.'; p += 2; }
        else if (c == '[') {
            const char *start = p;
            while (label_byte((unsigned char)*p)) { p++; }
            if (start == p || *p != ']') { return 0; }
            p++;
            n = 0;
            continue;
        } else if (c == '\\' && *p && strchr("dDwWsS", *p)) {
            p++;
            n = 0;
            continue;
        } else if (strchr("^.*+?", c)) {
            n = 0;
            continue;
        } else if (!label_byte((unsigned char)c)) {
            return 0;
        }
        if (n == LONG_TAIL) {
            n--;
            memmove(tail, tail + 1, n);
        }
        tail[n++] = c;
    }
    if (*p != '$' || p[1] || n < SHORT_TAIL) { return 0; }
    return (uint16_t)index_tail(tail, n, n, widths);
}

static bool simple_subject(const char *domain, size_t len)
{
    /* A caseless Unicode match can change bytes. The dollar anchor
     * can also match before a final newline. Use PCRE2 directly there. */
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)domain[i];
        if (c < 32 || c >= 127) { return false; }
    }
    return true;
}

static size_t scan_bucket(const compiled_rule_t *r, unsigned *widths)
{
    if (r->kind == RK_REGEX) { return r->regex_bucket; }
    if (r->kind != RK_WILDCARD || r->rule_len < SHORT_TAIL ||
        (r->imported && strchr(r->rule, '\\'))) { return 0; }
    size_t n = 0;
    while (n < r->rule_len && n < LONG_TAIL) {
        char c = r->rule[r->rule_len - 1 - n];
        if (c == '*' || c == '?') { break; }
        n++;
    }
    if (n < SHORT_TAIL) { return 0; }
    return index_tail(r->rule, r->rule_len, n, widths);
}

struct mt_matcher {
    namespace_list_t *lists;
    size_t n_lists, cap_lists;
    exact_set_t exact;
    mt_rule_t **domains;
    size_t domain_cap;
    bool leading_dot_namespace;
    literal_index_t *literals;
    ns_trie_t ns;
    compiled_rule_t *scan; /* imported keyword/glob, ordinary wildcard, regex */
    size_t n_scan, cap_scan;
    scan_chain_t *chains;
    unsigned widths, bucket_mask;
    regex_workspace_t regex;
};

static size_t scan_slot(const mt_matcher_t *m, size_t bucket)
{
    return bucket ? 1 + ((bucket - 1) & m->bucket_mask) : 0;
}

static void link_rule(mt_matcher_t *m, size_t pos, size_t bucket)
{
    scan_chain_t *chain = &m->chains[scan_slot(m, bucket)];
    uint32_t link = (uint32_t)(pos + 1);
    m->scan[pos].next = 0;
    if (chain->last) { m->scan[chain->last - 1].next = link; }
    else { chain->first = link; }
    chain->last = link;
}

static bool build_chains(mt_matcher_t *m, unsigned buckets)
{
    scan_chain_t *chains = calloc(buckets + 1, sizeof(*chains));
    if (!chains) { return false; }
    free(m->chains);
    m->chains = chains;
    m->bucket_mask = buckets - 1;
    for (size_t i = 0; i < m->n_scan; i++) {
        link_rule(m, i, scan_bucket(&m->scan[i], &m->widths));
    }
    return true;
}

static const mt_id_t *find_scan(mt_matcher_t *m, size_t count, const char *domain, size_t len)
{
    const scan_chain_t *chains = m->chains;
    const compiled_rule_t *rules = m->scan;
    regex_workspace_t *w = &m->regex;
    if (!chains || (w->data && !simple_subject(domain, len))) {
        return scan_rules(rules, count, w, domain, len);
    }
    char folded[KEYWORD_BUFFER];
    folded[0] = '\0';
    /* Merge the active chains in input order. Two widths can hash to
     * the same bucket, so add each nonempty chain only once. */
    uint32_t next[N_WIDTHS + 1];
    size_t n = 0;
    if (chains[0].first) { next[n++] = chains[0].first; }
    for (size_t i = 0; i < N_WIDTHS && tail_widths[i] <= len; i++) {
        if (!(m->widths & (1u << i))) { continue; }
        size_t bucket = tail_bucket(domain, len, tail_widths[i]);
        uint32_t pos = chains[scan_slot(m, bucket)].first;
        if (!pos) { continue; }
        size_t j = 0;
        while (j < n && next[j] != pos) { j++; }
        if (j == n) { next[n++] = pos; }
    }
    while (n) {
        size_t first = 0;
        for (size_t i = 1; i < n; i++) {
            if (next[i] < next[first]) { first = i; }
        }
        if (next[first] > count) { break; }
        const compiled_rule_t *r = &rules[next[first] - 1];
        if (rule_matches(r, w, domain, len, folded)) { return &r->id; }
        if (r->next) { next[first] = r->next; }
        else { n--; next[first] = next[n]; }
    }
    return NULL;
}

mt_matcher_t *mt_matcher_new(void)
{
    return calloc(1, sizeof(mt_matcher_t));
}

void mt_matcher_free(mt_matcher_t *m)
{
    if (m == NULL) {
        return;
    }
    for (size_t i = 0; i < m->n_lists; i++) { mt_namespace_index_release(m->lists[i].index); }
    free(m->lists);
    for (size_t i = 0; i < m->domain_cap; i++) {
        if (m->domains[i]) { mt_rule_free(m->domains[i]); }
    }
    free(m->domains);
    exact_set_clear(&m->exact);
    if (m->literals) {
        literal_clear(&m->literals->plain);
        literal_clear(&m->literals->imported);
        free(m->literals);
    }
    ns_trie_clear(&m->ns);
    regex_workspace_clear(&m->regex);
    for (size_t i = 0; i < m->n_scan; i++) {
        compiled_rule_clear(&m->scan[i]);
    }
    free(m->chains);
    free(m->scan);
    free(m);
}

mt_err_t mt_matcher_add_namespace_list(mt_matcher_t *m, mt_namespace_index_t *index, mt_id_t id)
{
    if (!index) { return MT_ERR_INVAL; }
    if (m->n_lists == m->cap_lists) {
        size_t cap = checked_capacity(m->cap_lists, m->n_lists + 1,
                                      SIZE_MAX / sizeof(*m->lists), 1);
        if (!cap) { return MT_ERR_NOMEM; }
        namespace_list_t *grown = realloc(m->lists, cap * sizeof(*grown));
        if (!grown) { return MT_ERR_NOMEM; }
        m->lists = grown;
        m->cap_lists = cap;
    }
    if (!mt_namespace_index_retain(index)) { return MT_ERR_LIMIT; }
    m->lists[m->n_lists++] = (namespace_list_t){.index = index, .id = id};
    return MT_OK;
}

mt_err_t mt_matcher_add(mt_matcher_t *m, const char *type, const char *rule)
{
    return mt_matcher_add_rule(m, type, rule, (mt_id_t){0});
}

static mt_err_t append_scan(mt_matcher_t *m, rule_kind_t kind, const char *rule,
                            mt_namespace_index_t *list, mt_id_t id)
{
    if (m->n_scan == m->cap_scan) {
        size_t cap = checked_capacity(m->cap_scan, m->n_scan + 1,
                                      SIZE_MAX / sizeof(*m->scan), 4);
        if (!cap) { return MT_ERR_NOMEM; }
        compiled_rule_t *grown = realloc(m->scan, cap * sizeof(*grown));
        if (!grown) { return MT_ERR_NOMEM; }
        m->scan = grown;
        m->cap_scan = cap;
    }
    compiled_rule_t *r = &m->scan[m->n_scan];
    if (kind == RK_WILDCARD_LIST) {
        /* One scan position represents the entire list. A matching
         * earlier pattern must keep its original journal ID. */
        *r = (compiled_rule_t){.kind = RK_WILDCARD_LIST, .compile_ok = true,
                               .list = mt_namespace_index_retain(list)};
        if (!r->list) { return MT_ERR_LIMIT; }
    } else {
        mt_err_t err = compile_rule(r, kind, rule, &m->regex);
        if (err != MT_OK) { return err; }
    }
    r->id = id;
    if (kind == RK_REGEX && r->compile_ok) {
        r->regex_bucket = regex_tail_bucket(rule, &m->widths);
    }
    /* Build lazily only for a group with many scanned patterns and
     * at least one usable tail. A larger-than-32-bit scan stays linear. */
    if (m->n_scan >= UINT32_MAX) {
        free(m->chains);
        m->chains = NULL;
    } else if (m->chains || m->n_scan >= (kind == RK_REGEX ? REGEX_THRESHOLD : TAIL_THRESHOLD)) {
        size_t bucket = scan_bucket(r, &m->widths);
        if (!m->chains && bucket && !build_chains(m, SMALL_TAIL_BUCKETS)) {
            compiled_rule_clear(r);
            return MT_ERR_NOMEM;
        }
        /* Limit small groups to 32 KiB. Try the larger table once when
         * its incremental allocation is at most three bytes per rule.
         * If memory is tight the smaller table remains fully usable. */
        if (m->chains && m->n_scan == TAIL_GROW_AT) { (void)build_chains(m, TAIL_BUCKETS); }
        if (m->chains) { link_rule(m, m->n_scan, bucket); }
    }
    m->n_scan++;
    return MT_OK;
}

mt_err_t mt_matcher_add_rule(mt_matcher_t *m, const char *type, const char *rule, mt_id_t id)
{
    rule_kind_t kind = kind_of(type);
    if (kind == RK_DOMAIN) { return exact_set_insert(&m->exact, rule, id, NULL); }
    if (kind == RK_NAMESPACE) {
        if (rule[0] == '.') { m->leading_dot_namespace = true; }
        return ns_trie_insert(&m->ns, rule, id);
    }
    if (kind == RK_NEVER) { return MT_OK; } /* subnet rules bypass DNS */
    if (kind == RK_WILDCARD && m->n_scan >= LINEAR_LIMIT) {
        mt_err_t err = add_literal(&m->literals, m->n_scan, rule, id);
        if (err != MT_ERR_AGAIN) { return err; }
    }
    return append_scan(m, kind, rule, NULL, id);
}

mt_err_t mt_matcher_add_local_list(mt_matcher_t *m, const mt_rule_t *rule)
{
    if (!strcmp(rule->type, MT_RULE_WILDCARD_LIST)) {
        if (!mt_namespace_index_exact(rule->namespace_index)) { return MT_ERR_INVAL; }
        return append_scan(m, RK_WILDCARD_LIST, NULL, rule->namespace_index, rule->id);
    }
    return mt_matcher_add_namespace_list(m, rule->namespace_index, rule->id);
}

static size_t domain_slot(const mt_matcher_t *m, const char *domain, size_t hash)
{
    size_t mask = m->domain_cap - 1;
    size_t slot = hash & mask;
    while (m->domains[slot] && strcmp(m->domains[slot]->rule, domain)) {
        slot = (slot + 1) & mask;
    }
    return slot;
}

/* Keep small groups on the ordinary pooled matcher. One name may occur
 * under many IDs. Grow only for distinct names, in steps of four to limit
 * rehashing. Choose a starting size that reaches the same power of two
 * as doubling would for an all-unique group at 75% load. */
static size_t first_domain_capacity(const mt_matcher_t *m, const mt_group_t *g)
{
    enum { MIN_DOMAINS = 1024 };
    if (g->n_rules < MIN_DOMAINS || m->domain_cap || m->exact.len) { return 0; }
    size_t count = 0;
    for (size_t i = 0; i < g->n_rules; i++) {
        const mt_rule_t *r = g->rules[i];
        if (!r->enable || strcmp(r->type, MT_RULE_DOMAIN)) { continue; }
        if (!r->inline_fields || r->extra_refs == UINT16_MAX) { return 0; }
        count++;
    }
    if (count < MIN_DOMAINS) { return 0; }
    size_t cap = MIN_DOMAINS;
    while (count > cap - cap / 4) {
        if (cap > SIZE_MAX / 2 / sizeof(*m->domains)) { return 0; }
        cap *= 2;
    }
    while (cap > MIN_DOMAINS) { cap /= 4; }
    return cap;
}

static mt_err_t grow_domains(mt_matcher_t *m, size_t capacity)
{
    mt_rule_t **slots = calloc(capacity, sizeof(*slots));
    if (!slots) { return MT_ERR_NOMEM; }
    size_t mask = capacity - 1;
    for (size_t i = 0; i < m->domain_cap; i++) {
        mt_rule_t *row = m->domains[i];
        if (!row) { continue; }
        size_t slot = mt_domain_hash(row->rule) & mask;
        while (slots[slot]) { slot = (slot + 1) & mask; }
        slots[slot] = row;
    }
    free(m->domains);
    m->domains = slots;
    m->domain_cap = capacity;
    return MT_OK;
}

mt_err_t mt_matcher_add_group(mt_matcher_t *m, const mt_group_t *group)
{
    size_t first = first_domain_capacity(m, group), used = 0;
    if (first && grow_domains(m, first) != MT_OK) { return MT_ERR_NOMEM; }
    for (size_t i = 0; i < group->n_rules; i++) {
        mt_rule_t *r = group->rules[i];
        if (!r->enable) { continue; }
        if (first && !strcmp(r->type, MT_RULE_DOMAIN)) {
            size_t hash = mt_domain_hash(r->rule);
            size_t slot = domain_slot(m, r->rule, hash);
            if (m->domains[slot]) { continue; }
            if (used == m->domain_cap - m->domain_cap / 4) {
                if (m->domain_cap > SIZE_MAX / 4 / sizeof(*m->domains)) { return MT_ERR_NOMEM; }
                if (grow_domains(m, m->domain_cap * 4) != MT_OK) { return MT_ERR_NOMEM; }
                slot = domain_slot(m, r->rule, hash);
            }
            r->extra_refs++;
            m->domains[slot] = r;
            used++;
            continue;
        }
        mt_err_t err = mt_rule_is_local_list(r->type)
            ? mt_matcher_add_local_list(m, r)
            : mt_matcher_add_rule(m, r->type, r->rule, r->id);
        if (err != MT_OK) { return err; }
    }
    return MT_OK;
}

bool mt_matcher_can_sync_cache(const mt_matcher_t *m)
{
    return m && !m->leading_dot_namespace;
}

const mt_id_t *mt_matcher_find_query(mt_matcher_t *m, mt_match_query_t *query)
{
    const char *domain = query->domain;
    if (m->domain_cap) {
        if (!query->hash) { query->hash = mt_domain_hash(domain); }
        const mt_rule_t *r = m->domains[domain_slot(m, domain, query->hash)];
        if (r) { return &r->id; }
    }
    if (m->exact.cap) {
        if (!query->hash) { query->hash = mt_domain_hash(domain); }
        size_t i = exact_slot(&m->exact, domain, query->hash);
        if (m->exact.slots[i]) { return &m->exact.slots[i]->id; }
    }
    bool suffixes = m->ns.cap_slots || m->ns.has_empty_rule;
    if (!suffixes && !m->n_scan && !m->n_lists) { return NULL; }
    if (!query->length) { query->length = strlen(domain); }
    if (suffixes) {
        const mt_id_t *id = ns_trie_find(&m->ns, domain, query->length);
        if (id) { return id; }
    }
    uint8_t prefix[MT_NAMESPACE_PREFIX_BYTES], raw[MT_NAMESPACE_PREFIX_BYTES];
    bool multiple = m->n_lists > 1 && query->length >= sizeof(prefix);
    if (multiple) {
        for (size_t j = 0; j < sizeof(prefix); j++) {
            raw[j] = (uint8_t)domain[query->length - 1 - j];
            prefix[j] = fold_ascii(raw[j]);
        }
    }
    for (size_t i = 0; i < m->n_lists; i++) {
        const mt_namespace_index_t *index = m->lists[i].index;
        if (multiple && !mt_namespace_index_in_range(index, mt_namespace_index_exact(index) ? raw : prefix)) {
            continue;
        }
        if (mt_namespace_index_match(index, domain)) { return &m->lists[i].id; }
    }
    if (!m->n_scan) { return NULL; }
    literal_result_t best = {0};
    if (m->literals) {
        find_literals(&m->literals->plain, false, domain, query->length, &best);
        find_literals(&m->literals->imported, true, domain, query->length, &best);
    }
    size_t count = best.id ? best.rank.before : m->n_scan;
    const mt_id_t *earlier = find_scan(m, count, domain, query->length);
    return earlier ? earlier : best.id;
}

const mt_id_t *mt_matcher_find_rule(mt_matcher_t *m, const char *domain)
{
    mt_match_query_t query = {.domain = domain};
    return mt_matcher_find_query(m, &query);
}

bool mt_matcher_match(mt_matcher_t *m, const char *domain)
{
    return mt_matcher_find_rule(m, domain) != NULL;
}
