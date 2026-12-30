#define PCRE2_CODE_UNIT_WIDTH 8

#include "magitrickle/subparse.h"
#include "magitrickle/id_pool.h"
#include "magitrickle/lookup.h"
#include "magitrickle/source_index.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <pcre2.h>
#include <stdlib.h>
#include <string.h>

/* ---- validators (validate.go) ---- */

static bool all_chars_in(const char *s, const char *extra)
{
    for (const char *p = s; *p != '\0'; p++) {
        char c = *p;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '.') {
            continue;
        }
        if (extra != NULL && strchr(extra, c) != NULL) {
            continue;
        }
        return false;
    }
    return true;
}

static bool is_valid_domain(const char *p)
{
    size_t len = strlen(p);
    if (len == 0) {
        return false;
    }
    if (p[0] == '.' || p[len - 1] == '.') {
        return false;
    }
    if (strstr(p, "..") != NULL) {
        return false;
    }
    return all_chars_in(p, NULL);
}

static bool is_valid_wildcard(const char *p)
{
    size_t len = strlen(p);
    if (len == 0) {
        return false;
    }
    if (p[0] == '.' || p[len - 1] == '.') {
        return false;
    }
    if (strstr(p, "..") != NULL || strstr(p, "**") != NULL) {
        return false;
    }
    return all_chars_in(p, "*?");
}

static int parse_dec(const char *s, size_t len)
{
    if (len == 0) {
        return -1;
    }
    int n = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        if (n > (999999999 - (s[i] - '0')) / 10) {
            return -1;
        }
        n = n * 10 + (s[i] - '0');
    }
    return n;
}

/* subnetRe: ^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$
 * with octets 0..255 and prefix 0..32. */
static bool is_valid_subnet(const char *p)
{
    const char *s = p;
    for (int octet = 0; octet < 4; octet++) {
        const char *start = s;
        while (*s >= '0' && *s <= '9') {
            s++;
        }
        size_t dlen = (size_t)(s - start);
        if (dlen < 1 || dlen > 3) {
            return false;
        }
        int v = parse_dec(start, dlen);
        if (v < 0 || v > 255) {
            return false;
        }
        if (octet < 3) {
            if (*s != '.') {
                return false;
            }
            s++;
        }
    }
    if (*s == '/') {
        s++;
        const char *start = s;
        while (*s >= '0' && *s <= '9') {
            s++;
        }
        size_t dlen = (size_t)(s - start);
        if (dlen < 1 || dlen > 2) {
            return false;
        }
        int v = parse_dec(start, dlen);
        if (v < 0 || v > 32) {
            return false;
        }
    }
    return *s == '\0';
}

static bool is_valid_ipv6_chars(const char *ip)
{
    if (strchr(ip, ':') == NULL) {
        return false;
    }
    for (const char *p = ip; *p != '\0'; p++) {
        char c = *p;
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F') || c == ':') {
            continue;
        }
        return false;
    }
    return true;
}

static bool is_valid_subnet6(const char *p)
{
    const char *slash = strchr(p, '/');
    if (slash == NULL) {
        return is_valid_ipv6_chars(p);
    }
    if (strchr(slash + 1, '/') != NULL) {
        return false;
    }
    int prefix = parse_dec(slash + 1, strlen(slash + 1));
    if (prefix < 0 || prefix > 128) {
        return false;
    }
    char head[256];
    size_t head_len = (size_t)(slash - p);
    if (head_len >= sizeof(head)) {
        return false;
    }
    memcpy(head, p, head_len);
    head[head_len] = '\0';
    return is_valid_ipv6_chars(head);
}

/* isValidRegex: Go uses regexp2.Compile(pattern, 0). We use PCRE2 —
 * the 3 known divergence classes are documented in decisions.md D-07. */
static bool is_valid_regex(const char *p)
{
    int errcode = 0;
    PCRE2_SIZE erroff = 0;
    pcre2_code *code =
        pcre2_compile((PCRE2_SPTR)p, PCRE2_ZERO_TERMINATED,
                      PCRE2_UTF | PCRE2_UCP, &errcode, &erroff, NULL);
    if (code == NULL) {
        return false;
    }
    pcre2_code_free(code);
    return true;
}

/* Keep a canonical typed source record as the subscription identity. This
 * preserves distinct DOMAIN/DOMAIN-KEYWORD records with the same payload,
 * existing pattern-keyed overrides, and type restoration after a restart.
 * Only the runtime projection strips the prefix (mt_sub_rule_pattern). */
typedef struct typed_rule {
    const char *name;
    const char *canonical;
    const char *type;
} typed_rule_t;

static const typed_rule_t typed_rules[] = {
    {"DOMAIN", "DOMAIN", MT_RULE_DOMAIN},
    {"DOMAIN-SUFFIX", "DOMAIN-SUFFIX", MT_RULE_NAMESPACE},
    {"DOMAIN-KEYWORD", "DOMAIN-KEYWORD", MT_RULE_WILDCARD},
    {"DOMAIN-WILDCARD", "DOMAIN-WILDCARD", MT_RULE_WILDCARD},
    {"DOMAIN-REGEX", "DOMAIN-REGEX", MT_RULE_REGEX},
    {"IP-CIDR", "IP-CIDR", MT_RULE_SUBNET},
    {"IP-CIDR6", "IP-CIDR6", MT_RULE_SUBNET6},
    {"IP6-CIDR", "IP-CIDR6", MT_RULE_SUBNET6},
    {"HOST", "DOMAIN", MT_RULE_DOMAIN},
    {"HOST-SUFFIX", "DOMAIN-SUFFIX", MT_RULE_NAMESPACE},
    {"HOST-KEYWORD", "DOMAIN-KEYWORD", MT_RULE_WILDCARD},
};

static char ascii_lower(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c + ('a' - 'A')) : c;
}

static bool ascii_equal(const char *s, size_t len, const char *literal)
{
    if (len != strlen(literal)) { return false; }
    for (size_t i = 0; i < len; i++) {
        if (ascii_lower(s[i]) != ascii_lower(literal[i])) { return false; }
    }
    return true;
}

static const typed_rule_t *typed_rule(const char *name, size_t len)
{
    for (size_t i = 0; i < sizeof(typed_rules) / sizeof(typed_rules[0]); i++) {
        if (ascii_equal(name, len, typed_rules[i].name)) { return &typed_rules[i]; }
    }
    return NULL;
}

const char *mt_sub_rule_pattern(const char *rule)
{
    if (!rule) { return NULL; }
    const char *comma = strchr(rule, ',');
    if (comma && typed_rule(rule, (size_t)(comma - rule))) { return comma + 1; }
    return rule;
}

/* Project canonical typed records into an existing wildcard rule, without
 * changing legacy wildcard matching or persisting any additional type.
 * @mtc: is private to the runtime matcher; the saved source ID is untouched.
 * Overrides to another rule type use the raw payload instead. */
char *mt_sub_rule_runtime_pattern(const char *rule, const char *type)
{
    const char *pattern = mt_sub_rule_pattern(rule);
    if (!pattern) { return NULL; }
    if (!type || strcmp(type, MT_RULE_WILDCARD) != 0) { return strdup(pattern); }
    size_t len = strlen(pattern);
    if (strncmp(rule, "DOMAIN-WILDCARD,", 16) == 0) {
        char *out = malloc(len + 6);
        if (!out) { return NULL; }
        memcpy(out, "@mtc:", 5);
        memcpy(out + 5, pattern, len + 1);
        return out;
    }
    if (strncmp(rule, "DOMAIN-KEYWORD,", 15) == 0) {
        if (len > (SIZE_MAX - 8) / 2) { return NULL; }
        char *out = malloc(8 + len * 2);
        if (!out) { return NULL; }
        char *dst = out;
        memcpy(dst, "@mtc:*", 6);
        dst += 6;
        for (const char *src = pattern; *src; src++) {
            if (*src == '*' || *src == '?' || *src == '\\') { *dst++ = '\\'; }
            *dst++ = *src;
        }
        *dst++ = '*';
        *dst = '\0';
        return out;
    }
    return strdup(pattern);
}

const char *mt_sub_detect_type(const char *pattern)
{
    const char *comma = strchr(pattern, ',');
    const typed_rule_t *source = comma ? typed_rule(pattern, (size_t)(comma - pattern)) : NULL;
    if (source) { return comma[1] ? source->type : ""; }
    /* Go re-trims here (callers already trim, harmless to repeat). */
    if (is_valid_subnet6(pattern)) {
        return MT_RULE_SUBNET6;
    }
    if (is_valid_subnet(pattern)) {
        return MT_RULE_SUBNET;
    }
    if (is_valid_domain(pattern)) {
        /* namespace validator == domain validator, namespace checked
         * first in Go, so plain domains always become "namespace" */
        return MT_RULE_NAMESPACE;
    }
    if (is_valid_regex(pattern)) {
        return MT_RULE_REGEX;
    }
    if (is_valid_wildcard(pattern)) {
        return MT_RULE_WILDCARD;
    }
    return "";
}

/* ---- tokenizer + indexed dedup / ID allocation --------------------------- */

void mt_sub_rules_free(mt_sub_rule_t **rules, size_t n) {
    for (size_t i = 0; i < n; i++) { mt_sub_rule_free(rules[i]); }
    free(rules);
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) { s++; }
    size_t len = strlen(s);
    while (len && isspace((unsigned char)s[len - 1])) { s[--len] = '\0'; }
    return s;
}

static bool canceled(const atomic_bool *cancel) {
    return cancel && atomic_load(cancel);
}

/* Reserve explicit rule records, not comma-separated legacy host lists.
 * Unsupported records must never become e.g. a namespace named PROCESS-NAME.
 * Unambiguous bare rules can coexist with these whole-line records. */
static bool looks_typed(const char *s, size_t len)
{
    if (typed_rule(s, len)) { return true; }
    /* Complete remaining names from Mihomo rules/parser.go (2026-10-21).
     * Recognition prevents legacy tokenization; it does NOT implement these rules.
     * Keep the independent coverage table in test_mihomo_rule_types.c in sync. */
    static const char *const unsupported[] = {
        "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN",
        "IP-SUFFIX", "SRC-IP-CIDR", "SRC-IP-SUFFIX",
        "SRC-PORT", "DST-PORT", "IN-PORT", "IN-TYPE", "IN-USER", "IN-NAME",
        "REMATCH-NAME", "PROCESS-NAME", "PROCESS-PATH",
        "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
        "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD",
        "NETWORK", "UID", "DSCP", "RULE-SET", "SUB-RULE",
        "AND", "OR", "NOT", "MATCH",
        /* Other already-reserved text dialect names, not Mihomo aliases. */
        "FINAL", "INCLUDE",
    };
    for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
        if (ascii_equal(s, len, unsupported[i])) { return true; }
    }
    /* Uppercase hyphenated names (e.g. MY-SITE) are valid legacy entries.
     * Only explicit record names identify a typed source. Unknown names
     * are skipped whole if another record identifies that source. */
    return false;
}

static bool line_comment(const char *line)
{
    return *line == '#' || *line == ';' || (line[0] == '/' && line[1] == '/');
}

static bool typed_record(const char *line, const char *comma)
{
    if (!comma) { return false; }
    while (comma > line && isspace((unsigned char)comma[-1])) { comma--; }
    return looks_typed(line, (size_t)(comma - line));
}

/* This scan only guards ambiguous unknown TYPE,value lines. It must not
 * select a tokenizer for the entire source or inspect comment payloads. */
static bool has_typed_records(const char *list)
{
    const char *line = list;
    while (*line) {
        size_t len = strcspn(line, "\r\n");
        const char *end = line + len;
        while (line < end && isspace((unsigned char)*line)) { line++; }
        if (line < end && !line_comment(line)) {
            const char *comma = memchr(line, ',', (size_t)(end - line));
            if (typed_record(line, comma)) { return true; }
        }
        line = *end ? end + 1 : end;
    }
    return false;
}

static bool valid_literal_keyword(const char *value)
{
    if (!*value) { return false; }
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (*p < 0x21 || *p > 0x7e) { return false; }
    }
    return true;
}

static bool valid_typed_domain(const char *value)
{
    size_t len = strlen(value);
    return len && len <= 253 && value[0] != '.' && value[len - 1] != '.' &&
           !strstr(value, "..") && all_chars_in(value, "_");
}

static bool typed_ip_family(const char *value, bool *ipv6)
{
    const char *slash = strchr(value, '/');
    size_t len = slash ? (size_t)(slash - value) : strlen(value);
    char address[INET6_ADDRSTRLEN];
    if (!len || len >= sizeof(address)) { return false; }
    memcpy(address, value, len);
    address[len] = '\0';
    struct in6_addr storage;
    if (inet_pton(AF_INET, address, &storage) == 1) { *ipv6 = false; }
    else if (inet_pton(AF_INET6, address, &storage) == 1) { *ipv6 = true; }
    else { return false; }
    if (slash) {
        int prefix = parse_dec(slash + 1, strlen(slash + 1));
        if (prefix < 0 || prefix > (*ipv6 ? 128 : 32)) { return false; }
    }
    return true;
}

/* Input is one mutable physical line. Regex payloads are intentionally kept
 * whole, including commas (quantifiers, classes and literal commas): the
 * supported regex form is TYPE,expression, not an inline policy rule. */
static mt_err_t canonical_typed_record(char *line, size_t size, const char **type)
{
    char *comma = strchr(line, ',');
    if (!comma) { return MT_ERR_INVAL; }
    *comma = '\0';
    const char *name = trim(line);
    const typed_rule_t *spec = typed_rule(name, strlen(name));
    if (!spec) { return MT_ERR_INVAL; }
    char *value = trim(comma + 1);
    bool ip = strcmp(spec->type, MT_RULE_SUBNET) == 0 || strcmp(spec->type, MT_RULE_SUBNET6) == 0;
    bool regex = strcmp(spec->type, MT_RULE_REGEX) == 0;
    if (!regex) {
        /* Policy labels belong to the upstream client, not mt-c routing.
         * Accept at most one label and an optional IP-only no-resolve flag.
         * In particular, never import an IP rule carrying the `src` modifier. */
        char *extra = strchr(value, ',');
        if (extra) { *extra++ = '\0'; }
        value = trim(value);
        bool policy_seen = false, no_resolve_seen = false;
        while (extra) {
            char *next = strchr(extra, ',');
            if (next) { *next++ = '\0'; }
            char *field = trim(extra);
            size_t n = strlen(field);
            if (!n || ascii_equal(field, n, "src")) {
                return MT_ERR_INVAL;
            }
            if (ascii_equal(field, n, "no-resolve")) {
                if (!ip || no_resolve_seen || next) {
                    return MT_ERR_INVAL;
                }
                no_resolve_seen = true;
            } else if (policy_seen || no_resolve_seen) {
                return MT_ERR_INVAL;
            } else {
                policy_seen = true;
            }
            extra = next;
        }
    }
    if (!*value) { return MT_ERR_INVAL; }
    const char *canonical = spec->canonical;
    *type = spec->type;
    if (ip) {
        bool ipv6;
        if (!typed_ip_family(value, &ipv6)) { return MT_ERR_INVAL; }
        canonical = ipv6 ? "IP-CIDR6" : "IP-CIDR";
        *type = ipv6 ? MT_RULE_SUBNET6 : MT_RULE_SUBNET;
    } else if (strcmp(*type, MT_RULE_DOMAIN) == 0 || strcmp(*type, MT_RULE_NAMESPACE) == 0) {
        size_t n = strlen(value);
        if (value[n - 1] == '.') { value[n - 1] = '\0'; }
        if (!valid_typed_domain(value)) { return MT_ERR_INVAL; }
    } else if (strcmp(canonical, "DOMAIN-KEYWORD") == 0) {
        if (!valid_literal_keyword(value)) { return MT_ERR_INVAL; }
    } else if (strcmp(canonical, "DOMAIN-WILDCARD") == 0) {
        if (!all_chars_in(value, "_*?")) {
            return MT_ERR_INVAL;
        }
    } else if (!is_valid_regex(value)) {
        return MT_ERR_INVAL;
    }
    size_t name_len = strlen(canonical), value_len = strlen(value);
    if (name_len + 1 + value_len >= size) { return MT_ERR_LIMIT; }
    /* Expanding HOST to DOMAIN may move the payload to the right. */
    memmove(line + name_len + 1, value, value_len + 1);
    memcpy(line, canonical, name_len);
    line[name_len] = ',';
    if (!regex) {
        for (size_t i = name_len + 1; i < name_len + 1 + value_len; i++) {
            line[i] = ascii_lower(line[i]);
        }
    }
    return MT_OK;
}

static mt_source_key_t sub_key(const void *array, size_t i)
{
    mt_sub_rule_t *const *rows = array;
    return (mt_source_key_t){.rule = rows && rows[i] ? rows[i]->rule : NULL};
}

typedef struct parse_state {
    mt_sub_rule_t **rules;
    size_t n;
    mt_source_index_t seen;
    mt_id_pool_t pool;
    bool packed;
} parse_state_t;

static mt_err_t append_parsed_rule(parse_state_t *state, const char *text, const char *type)
{
    size_t old_cap = state->seen.cap;
    mt_source_key_t key = {.rule = text};
    bool inserted;
    mt_err_t err = mt_source_index_append(&state->seen, state->rules, key, state->n,
                                          MT_SUB_MAX_RULES, &inserted);
    if (err != MT_OK || !inserted) { return err; }
    if (old_cap != state->seen.cap) {
        mt_sub_rule_t **grown = realloc(state->rules, state->seen.cap / 2 * sizeof(*grown));
        if (!grown) { return MT_ERR_NOMEM; }
        state->rules = grown;
    }
    /* Legacy parse callers edit these strings directly with mt_strset.
     * The fetch path can use the same row layout as the persisted cache. */
    if (!type) { type = mt_sub_detect_type(text); }
    mt_sub_rule_t *rule = state->packed ? mt_cached_rule_new(type, text) : mt_sub_rule_new();
    if (!rule) { return MT_ERR_NOMEM; }
    rule->enable = true;
    err = mt_id_pool_unique(&state->pool, NULL, &rule->id);
    if (!state->packed && err == MT_OK) {
        err = mt_strset(&rule->rule, text);
        if (err == MT_OK) { err = mt_strset(&rule->type, type); }
    }
    if (err != MT_OK) { mt_sub_rule_free(rule); return err; }
    state->rules[state->n++] = rule;
    return MT_OK;
}

static bool unambiguous_plain_head(const char *text)
{
    /* A single-label name followed by a comma could be an unknown record
     * type. Preserve whole-record skipping in mixed sources; ordinary CSV
     * remains available when its first entry is a domain, wildcard or IP. */
    return (is_valid_domain(text) && strchr(text, '.')) ||
           (is_valid_wildcard(text) && strpbrk(text, "*?")) ||
           is_valid_subnet(text) || is_valid_subnet6(text);
}

static const char *mixed_plain_type(const char *text)
{
    /* Dotted names cannot be reserved record names or bare IPv6.
     * Recognize IPv4 first, since it is also a valid namespace. */
    if (strchr(text, '.')) {
        if (is_valid_subnet(text)) { return MT_RULE_SUBNET; }
        if (is_valid_domain(text)) { return MT_RULE_NAMESPACE; }
    } else if (looks_typed(text, strlen(text))) { return NULL; }
    /* PCRE2 also accepts metadata such as "rules:" and arbitrary prose.
     * Require a plain rule shape or explicit regex syntax in mixed sources.
     * Regex without such syntax, or with commas, can use DOMAIN-REGEX. */
    if (!is_valid_wildcard(text) && !is_valid_subnet(text) &&
        !is_valid_subnet6(text) && !strpbrk(text, "^$\\[](){}|+*?")) {
        return NULL;
    }
    const char *type = mt_sub_detect_type(text);
    return *type ? type : NULL;
}

/* Work on one bounded record at a time. Physical legacy CSV lines and
 * comments may be longer than a record, so split them before copying. */
static mt_err_t parse_line(parse_state_t *state, const char *line, const char *end,
                           bool mixed, const atomic_bool *cancel)
{
    while (line < end && isspace((unsigned char)*line)) { line++; }
    if (line >= end || line_comment(line)) { return MT_OK; }
    while (end > line && isspace((unsigned char)end[-1])) { end--; }
    size_t len = (size_t)(end - line);
    const char *comma = memchr(line, ',', len);
    char text[MT_SUB_MAX_LINE_BYTES + 1];
    if (typed_record(line, comma)) {
        if (len > MT_SUB_MAX_LINE_BYTES) { return MT_ERR_LIMIT; }
        memcpy(text, line, len);
        text[len] = '\0';
        const char *type = NULL;
        mt_err_t err = canonical_typed_record(text, sizeof(text), &type);
        /* Unsupported records never fall back to tokenization. */
        if (err == MT_ERR_INVAL) { return MT_OK; }
        return err == MT_OK ? append_parsed_rule(state, text, type) : err;
    }

    bool first = true;
    const char *start = line;
    while (start < end) {
        if (canceled(cancel)) { return MT_ERR_CANCELED; }
        const char *stop = start == line ? comma : memchr(start, ',', (size_t)(end - start));
        if (!stop) { stop = end; }
        const char *token = start;
        start = stop == end ? end : stop + 1;
        while (token < stop && isspace((unsigned char)*token)) { token++; }
        if (token == stop || *token == '#') { continue; }
        while (stop > token && isspace((unsigned char)stop[-1])) { stop--; }
        size_t n = (size_t)(stop - token);
        if (n > MT_SUB_MAX_LINE_BYTES) { return MT_ERR_LIMIT; }
        memcpy(text, token, n);
        text[n] = '\0';
        if (mixed && first && comma && !unambiguous_plain_head(text)) {
            /* Skip unknown record payloads as a whole, with the original limit. */
            return len > MT_SUB_MAX_LINE_BYTES ? MT_ERR_LIMIT : MT_OK;
        }
        first = false;
        const char *type = mixed ? mixed_plain_type(text) : NULL;
        if (mixed && !type) { continue; }
        mt_err_t err = append_parsed_rule(state, text, type);
        if (err != MT_OK) { return err; }
    }
    return MT_OK;
}

static mt_err_t parse_rules(const char *list, mt_sub_rule_t ***out_rules,
                            size_t *out_n, const atomic_bool *cancel, bool packed) {
    *out_rules = NULL; *out_n = 0;
    if (!list) { return MT_ERR_INVAL; }
    if (canceled(cancel)) { return MT_ERR_CANCELED; }
    if (strncmp(list, "\xef\xbb\xbf", 3) == 0) { list += 3; }
    bool mixed = strchr(list, ',') && has_typed_records(list);
    parse_state_t state = {.seen.key_at = sub_key, .packed = packed};
    mt_err_t err = MT_OK;
    for (const char *line = list; *line;) {
        if (canceled(cancel)) { err = MT_ERR_CANCELED; break; }
        const char *end = line + strcspn(line, "\r\n");
        err = parse_line(&state, line, end, mixed, cancel);
        if (err != MT_OK) { break; }
        if (*end == '\r' && end[1] == '\n') { end++; }
        line = *end ? end + 1 : end;
    }
    if (err == MT_OK && canceled(cancel)) { err = MT_ERR_CANCELED; }
    free(state.seen.rows); mt_id_set_clear(&state.pool.used);
    if (err != MT_OK) { mt_sub_rules_free(state.rules, state.n); return err; }
    *out_rules = state.rules; *out_n = state.n;
    return MT_OK;
}

mt_err_t mt_sub_parse_fetched_rules(const char *list, mt_sub_rule_t ***out_rules,
                                    size_t *out_n, const atomic_bool *cancel) {
    return parse_rules(list, out_rules, out_n, cancel, true);
}

mt_err_t mt_sub_parse_rules_cancel(const char *list, mt_sub_rule_t ***out_rules,
                                   size_t *out_n, const atomic_bool *cancel) {
    return parse_rules(list, out_rules, out_n, cancel, false);
}

mt_err_t mt_sub_parse_rules(const char *list, mt_sub_rule_t ***out_rules, size_t *out_n) {
    return mt_sub_parse_rules_cancel(list, out_rules, out_n, NULL);
}

/* Reserve surviving IDs first. A new row may already have drawn the ID of a
 * later survivor, and a repaired legacy ID must not displace a valid one. */
static mt_err_t fix_ids(mt_sub_rule_t **rules, size_t n, const bool *new_rows, bool *changed) {
    mt_id_pool_t pool = {0};
    mt_err_t err = mt_id_set_reserve(&pool.used, n);
    bool repair = false;
    for (size_t i = 0; i < n && err == MT_OK; i++) {
        if (!rules[i] || (new_rows && new_rows[i])) { continue; }
        mt_id_t *id = &rules[i]->id;
        if (!mt_id_is_zero(*id)) {
            err = mt_id_set_add(&pool.used, *id);
            if (err != MT_ERR_EXIST) { continue; }
        }
        err = mt_sub_rule_detach(&rules[i]);
        if (err != MT_OK) { break; }
        rules[i]->id = (mt_id_t){0};
        repair = true;
    }
    if (repair && changed) { *changed = true; }
    if (repair || new_rows) {
        for (size_t i = 0; i < n && err == MT_OK; i++) {
            if (!rules[i]) { continue; }
            mt_id_t *id = &rules[i]->id;
            if (!mt_id_is_zero(*id)) {
                if (!new_rows || !new_rows[i]) { continue; }
                err = mt_id_set_add(&pool.used, *id);
                if (err != MT_ERR_EXIST) { continue; }
            }
            if (rules[i]->extra_refs) {
                err = mt_sub_rule_detach(&rules[i]);
                if (err != MT_OK) { break; }
            }
            err = mt_id_pool_unique(&pool, NULL, &rules[i]->id);
        }
    }
    mt_id_set_clear(&pool.used);
    return err;
}

mt_err_t mt_sub_rules_fix_ids(mt_sub_rule_t **rules, size_t n) {
    return fix_ids(rules, n, NULL, NULL);
}

static const char *effective_type(const mt_sub_rule_t *rule) {
    if (rule->type && *rule->type) { return rule->type; }
    return mt_sub_detect_type(rule->rule ? rule->rule : "");
}

static bool same_sources(mt_sub_rule_t **parsed, mt_sub_rule_t **existing, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (!existing[i] || !existing[i]->rule ||
            strcmp(parsed[i]->rule, existing[i]->rule) != 0) { return false; }
    }
    return true;
}

/* A fresh parse contains unique source texts. At equal counts, finding every
 * text proves equality regardless of order, even with a legacy cache. Compare
 * the effective settings while restoring IDs, then account for ID repairs. */
static mt_err_t reconcile_rules(mt_sub_rule_t **parsed, size_t n,
                                mt_sub_rule_t **existing, size_t n_existing,
                                bool preserve_effective, bool *changed) {
    *changed = n != n_existing;
    bool ordered = !preserve_effective && !*changed && same_sources(parsed, existing, n);
    bool *new_rows = NULL;
    mt_source_index_t by_text = {.key_at = sub_key};
    mt_err_t err = MT_OK;
    if (n && !ordered && n_existing) {
        err = mt_source_index_build(&by_text, existing, n_existing, n_existing);
    }
    for (size_t i = 0; i < n && err == MT_OK; i++) {
        mt_sub_rule_t *r = parsed[i];
        size_t row = ordered ? i + 1 : 0;
        if (!ordered && by_text.cap && r && r->rule) {
            row = mt_source_index_row(&by_text, existing, (mt_source_key_t){.rule = r->rule}, 0);
        }
        if (!row) {
            *changed = true;
            if (!new_rows) {
                new_rows = calloc(n, sizeof(*new_rows));
                if (!new_rows) { err = MT_ERR_NOMEM; break; }
            }
            new_rows[i] = true;
            continue;
        }
        mt_sub_rule_t *old = existing[row - 1];
        /* A fetch has already resolved overrides. Reuse only identical
         * packed records, leaving legacy mutable results independent.
         * fix_ids detaches any survivor whose old ID needs repairing. */
        if (!preserve_effective && r->inline_fields && old->inline_fields &&
            old->extra_refs < UINT16_MAX && r->enable == old->enable &&
            strcmp(r->type, old->type) == 0) {
            old->extra_refs++;
            parsed[i] = old;
            mt_sub_rule_free(r);
            continue;
        }
        bool copy_type = preserve_effective && old->type && *old->type &&
                         (!r->type || strcmp(r->type, old->type) != 0);
        if (r->extra_refs || copy_type) {
            err = mt_sub_rule_detach(&parsed[i]);
            if (err != MT_OK) { break; }
            r = parsed[i];
        }
        r->id = old->id;
        if (preserve_effective) {
            r->enable = old->enable;
            if (copy_type) { err = mt_strset(&r->type, old->type); }
        } else if (!*changed && (r->enable != old->enable ||
                                 strcmp(effective_type(r), effective_type(old)) != 0)) {
            *changed = true;
        }
    }
    free(by_text.rows);
    if (err == MT_OK) { err = fix_ids(parsed, n, new_rows, changed); }
    free(new_rows);
    return err;
}

mt_err_t mt_sub_reconcile_rules(mt_sub_rule_t **parsed, size_t n,
                                 mt_sub_rule_t **existing, size_t n_existing) {
    bool ignored;
    return reconcile_rules(parsed, n, existing, n_existing, true, &ignored);
}

mt_err_t mt_sub_prepare_refresh(mt_subscription_t *sub, mt_sub_rule_t **parsed,
                                size_t n, bool *changed) {
    mt_err_t err = mt_subscription_migrate_overrides(sub);
    if (err == MT_OK) { err = mt_subscription_apply_overrides(sub, parsed, n); }
    if (err != MT_OK) { return err; }
    if (!sub->n_rules) {
        *changed = n != 0;
        return MT_OK; /* IDs are already unique from the parser. */
    }
    return reconcile_rules(parsed, n, sub->rules, sub->n_rules, false, changed);
}

mt_err_t mt_sub_refresh_rules(const char *list, mt_sub_rule_t **existing,
                              size_t n_existing, mt_sub_rule_t ***out_rules, size_t *out_n) {
    *out_rules = NULL; *out_n = 0;
    mt_sub_rule_t **parsed = NULL; size_t n = 0;
    mt_err_t err = mt_sub_parse_rules(list, &parsed, &n);
    if (err == MT_OK) { err = mt_sub_reconcile_rules(parsed, n, existing, n_existing); }
    if (err != MT_OK) { mt_sub_rules_free(parsed, n); return err; }
    *out_rules = parsed; *out_n = n;
    return MT_OK;
}

/* ---- order-insensitive multiset compare; preserve legacy duplicate rules --- */
typedef struct rule_state { mt_id_t id; bool enable; size_t count; } rule_state_t;

static char *same_rules_key(const mt_sub_rule_t *rule) {
    const char *text = rule->rule ? rule->rule : "";
    const char *type = effective_type(rule);
    size_t len = strlen(type) + 1 + strlen(text) + 1;
    char *key = malloc(len);
    if (key) { snprintf(key, len, "%s|%s", type, text); }
    return key;
}

bool mt_sub_same_rules(mt_sub_rule_t **left, size_t n_left,
                       mt_sub_rule_t **right, size_t n_right) {
    if (n_left != n_right) { return false; }
    if (!n_left) { return true; }
    rule_state_t *states = calloc(n_left, sizeof(*states));
    if (!states) { return false; }
    mt_lookup_t map = {0};
    size_t left_nil = 0, right_nil = 0;
    bool result = true;
    for (size_t i = 0; i < n_left && result; i++) {
        if (!left[i]) { left_nil++; continue; }
        char *key = same_rules_key(left[i]);
        if (!key) { result = false; break; }
        size_t j = i;
        if (!mt_lookup_get(&map, key, strlen(key), &j)) {
            if (mt_lookup_put(&map, key, strlen(key), i, NULL) != MT_OK) { result = false; }
        }
        free(key);
        rule_state_t *st = &states[j];
        if (st->count && (!mt_id_equal(st->id, left[i]->id) || st->enable != left[i]->enable)) {
            result = false; break;
        }
        st->id = left[i]->id; st->enable = left[i]->enable; st->count++;
    }
    for (size_t i = 0; i < n_right && result; i++) {
        if (!right[i]) { right_nil++; continue; }
        char *key = same_rules_key(right[i]); size_t j;
        if (!key) { result = false; break; }
        bool found = mt_lookup_get(&map, key, strlen(key), &j);
        free(key);
        if (!found || !states[j].count || !mt_id_equal(states[j].id, right[i]->id) ||
            states[j].enable != right[i]->enable) { result = false; break; }
        states[j].count--;
    }
    if (left_nil != right_nil) { result = false; }
    for (size_t i = 0; i < n_left && result; i++) { if (states[i].count) { result = false; } }
    mt_lookup_clear(&map); free(states);
    return result;
}

bool mt_sub_is_due(const mt_subscription_t *sub, int64_t now_unix)
{
    if (sub == NULL || !sub->enable || sub->url == NULL ||
        sub->url[0] == '\0' || sub->interval == 0) {
        return false;
    }
    uint32_t last_check = sub->last_check;
    if (last_check == 0) {
        last_check = sub->last_update;
    }
    if (last_check > 0 &&
        (uint64_t)now_unix < (uint64_t)last_check + (uint64_t)sub->interval) {
        return false;
    }
    return true;
}
