/* Data models mirroring src/backend/models (Go).
 *
 * Ownership: every char* inside a model is owned by that model (strdup'd on
 * set, freed by the *_free function). Groups and subscriptions can share
 * immutable rules. Only the loop owner changes references.
 *
 * Contract notes (compatibility-contract.md §1):
 * - absent `enable` in YAML unmarshals to false (plain Go bool);
 * - rule types: domain | namespace | wildcard | regex | subnet | subnet6;
 *   imported keyword/glob entries map to existing wildcard. User groups
 *   can also attach a local compiled namespace-list or domain-list.
 * - group color is normalized at load: invalid -> "#ffffff", valid ->
 *   lowercased.
 */
#ifndef MAGITRICKLE_MODELS_H
#define MAGITRICKLE_MODELS_H

#include <stdbool.h>
#include <stdint.h>

#include "magitrickle/duration.h"
#include "magitrickle/err.h"
#include "magitrickle/id.h"
#include "magitrickle/lookup.h"
#include "magitrickle/hosts.h"
#ifdef MT_ENTWARE_KN
#include "magitrickle/keenetic_policy.h"
#endif

#define MT_RULE_DOMAIN    "domain"
#define MT_RULE_NAMESPACE "namespace"
#define MT_RULE_NAMESPACE_LIST "namespace-list"
#define MT_RULE_DOMAIN_LIST "domain-list"
#define MT_RULE_WILDCARD_LIST "wildcard-list"
#define MT_RULE_WILDCARD  "wildcard"
#define MT_RULE_REGEX     "regex"
#define MT_RULE_SUBNET    "subnet"
#define MT_RULE_SUBNET6   "subnet6"

/* Routing precedence shared by user groups and subscriptions. Larger values
 * win; an omitted field in a legacy config or create request uses its default. */
#define MT_PRIORITY_MIN 1
#define MT_PRIORITY_MAX 999
#define MT_GROUP_DEFAULT_PRIORITY 300
#define MT_SUBSCRIPTION_DEFAULT_PRIORITY 100

typedef struct mt_rule {
    mt_id_t id;
    bool enable;
    bool inline_fields; /* immutable fields stored inline or interned */
    uint16_t extra_refs; /* loop-owned, never serialized */
    char *name;
    char *type;
    char *rule;
    struct mt_namespace_index *namespace_index; /* optional immutable local list */
} mt_rule_t;

typedef struct mt_group_vector mt_group_vector_t;

typedef struct mt_group {
    mt_id_t id;
    char *name;
    char *color;
    char *iface; /* yaml key: interface; configured primary, never runtime active */
    char *profile; /* optional stable profile ID; authoritative when nonempty */
    bool enable;
    bool from_subscription; /* runtime only; user groups default to false */
    uint16_t priority;
    struct mt_subscription *subscription; /* retained rows for synthesized groups only */
    mt_rule_t **rules;
    size_t n_rules;
    mt_group_vector_t *vector; /* loop-owned, follows rules across swaps */
    uint64_t rules_revision; /* runtime only, zero until a compact client reads this list */
} mt_group_t;

/* Internal ordering key, never persisted in priority. The low bit gives a
 * user group precedence over a subscription only when their numbers match:
 * group(p) < subscription(p + 1). Equal keys retain the stable ID tie-break
 * in the iptables compiler. Both initial enable and rebuild use this key. */
_Static_assert(MT_PRIORITY_MAX <= (UINT16_MAX - 1u) / 2u,
               "routing priority key must fit in uint16_t");
static inline uint16_t mt_routing_order(uint16_t priority, bool from_subscription) {
    return (uint16_t)(2u * priority + (from_subscription ? 0u : 1u));
}
static inline uint16_t mt_group_routing_order(const mt_group_t *g) {
    return mt_routing_order(g->priority, g->from_subscription);
}

typedef struct mt_sub_rule {
    mt_id_t id;
    char *rule;
    char *type;
    bool enable;
    bool inline_fields; /* packed cache or fetch row, detach before editing strings */
    uint16_t extra_refs; /* loop-owned once published */
} mt_sub_rule_t;

/* User-authored rule exceptions are stored separately from downloaded rules. */
typedef struct mt_sub_override {
    char *rule;
    char *type; /* NULL means leave type detected by source */
    int enable; /* -1: keep source, 0: disabled, 1: enabled */
} mt_sub_override_t;

typedef struct mt_subscription {
    mt_id_t id;
    char *name;
    char *iface;
    char *profile;
    char *fetch_iface; /* optional literal download interface; independent from routing */
    bool enable;
    uint16_t priority;
    char *url;
    uint32_t interval;
    uint32_t last_update;
    uint32_t last_check; /* runtime only, never serialized */
    uint64_t revision;   /* runtime identity for stale fetch rejection */
    bool sync_pending;   /* at most one accepted fetch per incarnation */
    mt_sub_rule_t **rules;
    size_t n_rules;
    mt_sub_override_t **overrides;
    size_t n_overrides;
    bool overrides_present; /* absent legacy YAML differs from explicit overrides: [] */
    mt_lookup_t override_index; /* owning pattern -> overrides array index; runtime only */
} mt_subscription_t;

/* A reusable ordered failover chain. The final action is always blackhole.
 * No fixed count limit: profile/interface arrays grow as needed. */
typedef struct mt_profile {
    char *id;
    char *name;
    char **interfaces;
    size_t n_interfaces;
} mt_profile_t;

typedef enum mt_dns_mode {
    MT_DNS_MODE_PROXY = 0,
    MT_DNS_MODE_NFQUEUE = 1,
} mt_dns_mode_t;

#define MT_DNS_NFQUEUE_DEFAULT_QUEUE UINT16_C(3553)
#define MT_DNS_INTERCEPT_EXCLUDE_MAX 128u
#define MT_DNS_INTERCEPT_SOURCE_MAX 49u

/* AppConfig with the exact defaults from Go constant.DefaultAppConfig. */
typedef struct mt_app_config {
#ifdef MT_ENTWARE_KN
    mt_kn_policy_config_t keenetic_policy;
#endif
    struct {
        bool enabled;
        struct {
            bool enabled;
        } auth;
        struct {
            char *address;
            uint16_t port;
        } host;
        char *skin;
    } http_web;
    struct {
        mt_dns_mode_t mode;
        struct {
            uint16_t queue_num; /* zero is a valid queue, never a default sentinel */
        } nfqueue;
        struct {
            char *address;
            uint16_t port;
        } host, upstream;
        bool disable_remap53;
        bool intercept_all;
        char **intercept_exclude; /* canonical source IP/CIDRs; owned */
        size_t n_intercept_exclude;
        bool disable_fake_ptr;
        bool disable_drop_aaaa;
        uint64_t max_idle_conns;
        uint64_t max_concurrent;
        mt_duration_t timeout;
    } dns_proxy;
    struct {
        struct {
            char *chain_prefix;
        } iptables;
        struct {
            char *table_prefix;
            mt_duration_t additional_ttl;
        } ipset;
        bool disable_ipv4;
        bool disable_ipv6;
        uint32_t start_mark_table_index;
    } netfilter;
    char **link;
    size_t n_link;
    bool show_all_interfaces;
    char *log_level;
} mt_app_config_t;

/* Whole-application state produced by config load (defaults + overlay). */
typedef struct mt_config {
    mt_app_config_t app;
    mt_hosts_config_t hosts;
    mt_group_t **groups;
    size_t n_groups;
    bool groups_present; /* was the `groups` key present in YAML */
    mt_subscription_t **subscriptions;
    size_t n_subscriptions;
    bool subscriptions_present;
    mt_profile_t **profiles;
    size_t n_profiles;
    bool profiles_present;
} mt_config_t;

mt_rule_t *mt_rule_new(void);
/* Set the ID, enabled flag and any resolved list before publishing a row.
 * After publication both snapshots and groups can retain it. Replace the
 * whole row to edit it. Strings are inline or shared, never use mt_strset. */
mt_rule_t *mt_rule_new_fields(const char *name, const char *type, const char *text);
bool mt_rule_is_local_list(const char *type);
/* Resolve a local list on a fresh user rule. A borrowed previous rule
 * can supply a validated index for comparison on reload. */
mt_err_t mt_rule_prepare_namespace_list(mt_rule_t *r, const mt_rule_t *previous);
void mt_rule_free(mt_rule_t *r);

mt_group_t *mt_group_new(void);
void mt_group_free(mt_group_t *g);
void mt_group_clear_rules(mt_group_t *g);
/* Published ordinary groups can lend the immutable vector to a reader.
 * If retain returns NULL, take individual row references instead. Staged
 * edits always have their own vector. All calls run on the model thread. */
void mt_group_publish_rules(mt_group_t *g);
mt_group_vector_t *mt_group_retain_vector(const mt_group_t *g);
void mt_group_release_vector(mt_group_vector_t *vector);
/* Filled by the loop's JSON encoder only after a complete length pass.
 * Values are local to this immutable vector. No response bytes are kept. */
typedef struct { size_t bytes, longest; } mt_group_json_size_t;
mt_group_json_size_t *mt_group_vector_json_size(mt_group_vector_t *vector);
/* A staged group has its own pointer array. Shared rows are read-only:
 * replace a changed row before releasing the previous reference. */
mt_err_t mt_group_share_rules(mt_group_t *dst, const mt_group_t *source);
mt_err_t mt_group_add_rule(mt_group_t *g, mt_rule_t *r); /* takes ownership */
mt_err_t mt_group_collect_rule_ids(const mt_group_t *group, mt_id_set_t *ids, bool unique);
mt_err_t mt_group_check_rule_ids(const mt_group_t *group);

mt_sub_rule_t *mt_sub_rule_new(void);
/* Non-NULL type and text. The returned row owns immutable strings and
 * may be initialized with an ID and enable flag before publication. */
mt_sub_rule_t *mt_cached_rule_new(const char *type, const char *text);
void mt_sub_rule_free(mt_sub_rule_t *r);
/* A compact update shares unchanged rows. Detach a row before mutating it. */
mt_err_t mt_sub_rule_detach(mt_sub_rule_t **slot);
mt_err_t mt_subscription_share_rules(mt_subscription_t *dst, const mt_subscription_t *source);

mt_subscription_t *mt_subscription_new(void);
void mt_subscription_free(mt_subscription_t *s);
mt_err_t mt_subscription_add_rule(mt_subscription_t *s, mt_sub_rule_t *r);
/* A pattern is the stable identity across subscription refreshes. */
mt_err_t mt_subscription_override_set(mt_subscription_t *s, const char *rule,
                                      const char *type, int enable);
const mt_sub_override_t *mt_subscription_override_find(const mt_subscription_t *s,
                                                      const char *rule);
mt_err_t mt_subscription_overrides_copy(mt_subscription_t *dst, const mt_subscription_t *src);
/* Capture only legacy cached values that differ from deterministic source defaults. */
mt_err_t mt_subscription_migrate_overrides(mt_subscription_t *s);
mt_err_t mt_subscription_apply_overrides(const mt_subscription_t *sub,
                                        mt_sub_rule_t **rules, size_t count);
/* Persisted caches contain effective values; restore source defaults before an
 * authoritative override list is applied (including an explicit empty list). */
mt_err_t mt_subscription_restore_cached_rules(mt_subscription_t *sub);

mt_profile_t *mt_profile_new(void);
void mt_profile_free(mt_profile_t *p);
mt_err_t mt_profile_add_interface(mt_profile_t *p, const char *name);
mt_err_t mt_config_add_profile(mt_config_t *c, mt_profile_t *p); /* takes ownership on success */
void mt_config_clear_profiles(mt_config_t *c);
mt_err_t mt_config_clone_profiles(mt_config_t *dst, const mt_config_t *src);

/* Initialize with DefaultAppConfig values (allocates strings). */
mt_err_t mt_app_config_init_defaults(mt_app_config_t *c);
void mt_app_config_clear(mt_app_config_t *c);
/* Deep copy into an uninitialized destination. Cleans up on failure. */
mt_err_t mt_app_config_clone(mt_app_config_t *dst, const mt_app_config_t *src);

/* Strict numeric source IP/CIDR normalization; no zones or hostnames.
 * CIDRs are masked; /32 and /128 are emitted as plain host addresses. */
mt_err_t mt_dns_intercept_source_normalize(const char *source,
                                           char out[MT_DNS_INTERCEPT_SOURCE_MAX + 1u]);
/* Validate opt-in listener compatibility and atomically canonicalize, sort,
 * and deduplicate the exclusion list. field, when non-NULL, receives a static
 * settings field name on failure. Dormant options remain valid and retained. */
mt_err_t mt_dns_intercept_config_normalize(mt_app_config_t *app, const char **field);

mt_err_t mt_config_init_defaults(mt_config_t *c);
void mt_config_clear(mt_config_t *c);
/* A group and subscription must never share an ID: both otherwise use the
 * same chain/ipset names, so their ordered jumps collapse into one.
 * Checks cross-source IDs only; returns MT_ERR_EXIST on a collision. */
mt_err_t mt_config_check_route_id_collisions(const mt_config_t *c);
mt_err_t mt_config_check_subscription_ids(const mt_config_t *c, const mt_id_set_t *group_ids);
mt_err_t mt_config_add_group(mt_config_t *c, mt_group_t *g);
/* Frees c->groups[idx] and shifts the remaining pointers down (idx must
 * be < c->n_groups). */
void mt_config_remove_group_by_index(mt_config_t *c, size_t idx);
/* Frees every group and empties c->groups (does not touch subscriptions
 * or app config, unlike mt_config_clear). */
void mt_config_clear_groups(mt_config_t *c);
mt_err_t mt_config_add_subscription(mt_config_t *c, mt_subscription_t *s);
/* Transfers ownership to the caller (idx must be < c->n_subscriptions). */
mt_subscription_t *mt_config_detach_subscription(mt_config_t *c, size_t idx);
/* Frees every subscription and empties c->subscriptions (does not touch
 * groups or app config). */
void mt_config_clear_subscriptions(mt_config_t *c);

/* Group color normalization: valid #rrggbb (case-insensitive) is lowercased
 * in place; anything else becomes "#ffffff". Matches Go LoadConfig. */
mt_err_t mt_group_normalize_color(mt_group_t *g);

/* strdup that maps NULL input to NULL output and reports OOM. */
mt_err_t mt_strset(char **dst, const char *src);

/* Empty/NULL selects normal system routing. Validate syntax without requiring
 * the interface to exist while loading a configuration (VPNs may appear later). */
bool mt_subscription_fetch_interface_valid(const char *name);

#endif /* MAGITRICKLE_MODELS_H */
