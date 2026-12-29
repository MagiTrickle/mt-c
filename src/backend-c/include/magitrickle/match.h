/* Rule matching follows the documented contract
 * (compatibility-contract.md §6):
 *   domain     exact, case-sensitive
 *   namespace  exact or dot-boundary suffix (".example.com" also matches)
 *   domain-list     preloaded exact-domain local set, group rules only
 *   namespace-list  preloaded ASCII case-insensitive local set, group rules only
 *   wildcard-list   exact keys used as ordinary "*.key" globs, group rules only
 *   wildcard   '*' any run (including empty), '?' exactly one byte;
 *              all other bytes are literal, case-sensitive, no escapes
 *   imported keyword/domain glob records use the existing wildcard type
 *              and an internal case-insensitive, literal-dot runtime mode;
 *              no new rule type and no PCRE2 on the imported path.
 *   regex      PCRE2, CASELESS|UTF|UCP, unanchored, match/depth limits;
 *              a pattern that fails to compile never matches (like Go's
 *              invalid-regex behaviour) and reports the error once
 *   subnet/subnet6  never match a domain name
 *
 * mt_matcher_t is the per-group index (decisions D-12 consumer arrives in
 * Phase 4): exact domains in a hash table, namespaces in a reversed-label
 * trie, then local lists and wildcard/regex rules. Large groups index
 * simple wildcard suffixes and keywords. Mandatory literal endings can
 * filter general globs and simple end-anchored regexes. Candidates retain
 * their original order and run through their full matchers. The journal
 * includes the first matching suffix encountered from the root of the trie.
 */
#ifndef MAGITRICKLE_MATCH_H
#define MAGITRICKLE_MATCH_H

#include <stdbool.h>

#include "magitrickle/err.h"
#include "magitrickle/models.h"
#include "magitrickle/namespace_index.h"

/* --- single-rule semantics (reference implementation) --- */

typedef struct mt_rule_matcher mt_rule_matcher_t;

/* Compiles one rule (regex is compiled eagerly here, unlike Go's lazy
 * sync.Once — observable behaviour is the same). Invalid regex or empty
 * imported runtime glob yields a matcher that never matches
 * (with compile_ok=false observable for diagnostics). Allocation can fail. */
mt_rule_matcher_t *mt_rule_matcher_new(const char *type, const char *rule);
void mt_rule_matcher_free(mt_rule_matcher_t *m);
bool mt_rule_matcher_ok(const mt_rule_matcher_t *m); /* valid pattern? */
bool mt_rule_matcher_match(mt_rule_matcher_t *m, const char *domain);

/* Standalone byte glob; '*' and '?' are the only metacharacters. */
bool mt_wildcard_match(const char *pattern, const char *s);

/* --- per-group index --- */

typedef struct mt_matcher mt_matcher_t;

mt_matcher_t *mt_matcher_new(void);
void mt_matcher_free(mt_matcher_t *m);

/* The matcher retains the validated bytes for the lifetime of the snapshot.
 * Lists are checked in rule order after ordinary namespaces, before scans. */
mt_err_t mt_matcher_add_namespace_list(mt_matcher_t *m, mt_namespace_index_t *index, mt_id_t id);

/* Add a validated local file in the matching phase of its rule type.
 * Wildcard lists preserve the input order of ordinary globs and regexes. */
mt_err_t mt_matcher_add_local_list(mt_matcher_t *m, const mt_rule_t *rule);

/* Adds an enabled rule to the index. Skips disabled rules at the caller. */
mt_err_t mt_matcher_add(mt_matcher_t *m, const char *type, const char *rule);

/* The DNS journal links to the rule found by the same lookup as forwarding.
 * The returned ID is borrowed until the next insertion or destruction. */
mt_err_t mt_matcher_add_rule(mt_matcher_t *m, const char *type, const char *rule, mt_id_t id);
const mt_id_t *mt_matcher_find_rule(mt_matcher_t *m, const char *domain);

/* Index enabled rows in group order. The matcher can retain immutable
 * domain rows independently of the group. Build and destroy on the loop. */
mt_err_t mt_matcher_add_group(mt_matcher_t *m, const mt_group_t *group);

/* Leading-dot namespace rules use the single-rule semantics during ipset
 * synchronization. Such groups cannot replay the aggregate DNS matcher. */
bool mt_matcher_can_sync_cache(const mt_matcher_t *m);

/* Share derived values across groups for one unmodified name. Zero means
 * compute lazily. A caller may supply mt_domain_hash(domain) from the cache. */
typedef struct mt_match_query {
    const char *domain;
    size_t hash, length;
} mt_match_query_t;
const mt_id_t *mt_matcher_find_query(mt_matcher_t *m, mt_match_query_t *query);

/* True when any indexed rule matches the domain. */
bool mt_matcher_match(mt_matcher_t *m, const char *domain);

#endif /* MAGITRICKLE_MATCH_H */
