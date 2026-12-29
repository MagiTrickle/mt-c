/* See groups.h. Port of api/v1/handlers.go's group+rule handlers and
 * api/v1/converters.go (compatibility-contract.md §2). */
#include "magitrickle/groups.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cjson/cJSON.h>

#include "magitrickle/id_pool.h"
#include "magitrickle/log.h"
#include "magitrickle/rand.h"

#include "rule_request.h"

/* ---- request body -> models (converters.go equivalents) -------------------- */

static mt_err_t build_rule(const cJSON *req, mt_id_t id, const mt_rule_t *previous,
                           mt_rule_t **out) {
    mt_rule_t *rule = mt_rule_new_fields(request_string(req, "name"), request_string(req, "type"),
                                         request_string(req, "rule"));
    if (!rule) { return MT_ERR_NOMEM; }
    rule->id = id;
    /* RuleReq.Enable is a plain bool in Go -- absent/wrong-type/null all
     * decode to its zero value, false. */
    rule->enable = request_enabled(req, false);
    mt_err_t err = mt_rule_prepare_namespace_list(rule, previous);
    if (err != MT_OK) { mt_rule_free(rule); return err; }
    *out = rule;
    return MT_OK;
}

/* Strict bulk rule PUT rejects unknown IDs. Nested group bodies and
 * single creates assign a new ID instead. Neither can reuse a fresh draw
 * as if it had been part of the original group. */
static mt_err_t rule_from_index(const cJSON *req, const mt_id_set_t *baseline,
                                 mt_id_pool_t *pool, bool strict, const mt_rule_t *previous,
                                 mt_rule_t **out) {
    *out = NULL;
    mt_id_t id; bool has_id;
    mt_err_t err = request_id(req, &id, &has_id);
    if (strict && err != MT_OK) { return err; }
    bool found = err == MT_OK && has_id && mt_id_set_has(baseline, id);
    if (strict && has_id && !found) { return MT_ERR_NOENT; }
    if (!found) {
        err = mt_id_pool_unique(pool, baseline, &id);
        if (err != MT_OK) { return err; }
    }
    return build_rule(req, id, previous, out);
}

static mt_err_t build_rules(const cJSON *array, const mt_group_t *existing, bool strict,
                            mt_group_t *out) {
    mt_id_set_t baseline = {0};
    mt_id_pool_t pool = {0};
    mt_err_t err = existing ? mt_group_collect_rule_ids(existing, &baseline, false) : MT_OK;
    const cJSON *item;
    cJSON_ArrayForEach(item, array) {
        if (err != MT_OK) { break; }
        mt_rule_t *rule = NULL;
        const mt_rule_t *previous = existing && out->n_rules < existing->n_rules
            ? existing->rules[out->n_rules] : NULL;
        err = rule_from_index(item, &baseline, &pool, strict, previous, &rule);
        if (err == MT_OK) { err = mt_group_add_rule(out, rule); }
        if (err != MT_OK) { mt_rule_free(rule); break; }
    }
    mt_id_set_clear(&baseline);
    mt_id_set_clear(&pool.used);
    return err;
}

static mt_err_t replace_rule_fields(mt_rule_t **slot, const cJSON *req) {
    mt_rule_t *rule;
    mt_err_t err = build_rule(req, (*slot)->id, *slot, &rule);
    if (err != MT_OK) { return err; }
    mt_rule_free(*slot);
    *slot = rule;
    return MT_OK;
}

static mt_err_t apply_rule_change(mt_rule_t **slot, const cJSON *change) {
    const mt_rule_t *rule = *slot;
    const cJSON *previous = cJSON_GetObjectItemCaseSensitive(change, "previous");
    const cJSON *enable = cJSON_GetObjectItemCaseSensitive(previous, "enable");
    const char *keys[] = {"name", "type", "rule"};
    const char *values[] = {rule->name, rule->type, rule->rule};
    for (size_t k = 0; k < 3; k++) {
        const cJSON *item = cJSON_GetObjectItemCaseSensitive(previous, keys[k]);
        const cJSON *next = cJSON_GetObjectItemCaseSensitive(change, keys[k]);
        if (!cJSON_IsString(item) || !cJSON_IsString(next) ||
            strcmp(item->valuestring, values[k] ? values[k] : "") != 0) { return MT_ERR_STATE; }
    }
    if (!cJSON_IsBool(enable) || cJSON_IsTrue(enable) != rule->enable ||
        !cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(change, "enable"))) { return MT_ERR_STATE; }
    return replace_rule_fields(slot, change);
}

static size_t rule_index(const mt_group_t *group, mt_id_t id) {
    for (size_t i = 0; i < group->n_rules; i++) {
        if (mt_id_equal(group->rules[i]->id, id)) { return i; }
    }
    return group->n_rules;
}

static mt_err_t apply_group_rule_changes(const cJSON *changes, mt_group_t *group) {
    if (!cJSON_IsArray(changes)) { return MT_ERR_INVAL; }
    rule_edits_t edits = {0};
    mt_err_t err = index_edits(&edits, changes);
    for (size_t i = 0; err == MT_OK && edits.remaining && i < group->n_rules; i++) {
        match_edit(&edits, group->rules[i]->id, i);
    }
    if (err == MT_ERR_INVAL || (err == MT_OK && edits.remaining)) { err = MT_ERR_STATE; }
    size_t pos = 0;
    const cJSON *change;
    cJSON_ArrayForEach(change, changes) {
        if (err != MT_OK) { break; }
        err = apply_rule_change(&group->rules[edits.rows[pos++]], change);
    }
    clear_edits(&edits);
    return err;
}

/* Build a detached candidate. Without a full replacement, unchanged rows
 * keep their identity and values until a compact edit replaces them. */
static mt_err_t group_from_req(mt_app_t *app, const cJSON *req, const mt_group_t *existing, mt_group_t **out,
                               const char **err_msg) {
    mt_id_t req_id;
    bool has_req_id;
    if (request_id(req, &req_id, &has_req_id) != MT_OK) {
        *err_msg = "invalid group id";
        return MT_ERR_INVAL;
    }
    if (existing && has_req_id && !mt_id_equal(existing->id, req_id)) {
        *err_msg = "group ID mismatch";
        return MT_ERR_INVAL;
    }

    uint16_t priority = existing ? existing->priority : MT_GROUP_DEFAULT_PRIORITY;
    if (mt_json_parse_priority(req, &priority) != MT_OK) {
        *err_msg = "priority must be an integer between 1 and 999";
        return MT_ERR_INVAL;
    }

    mt_group_t *group = mt_group_new();
    if (!group) { return MT_ERR_NOMEM; }
    group->id = existing ? existing->id : (has_req_id ? req_id : mt_id_random());
    group->priority = priority;

    mt_err_t err = mt_strset(&group->name, request_string(req, "name"));
    if (err == MT_OK) { err = mt_strset(&group->color, request_string(req, "color")); }
    if (err == MT_OK) { err = mt_strset(&group->iface, request_string(req, "interface")); }
    const cJSON *profile = cJSON_GetObjectItemCaseSensitive(req, "profile");
    if (profile && !cJSON_IsNull(profile) && !cJSON_IsString(profile)) { err = MT_ERR_INVAL; }
    if (err == MT_OK) { err = mt_strset(&group->profile, request_string(req, "profile")); }
    if (err == MT_OK) { err = mt_app_normalize_route(app, group->profile, &group->iface); }
    if (err != MT_OK) {
        *err_msg = group->profile && !*group->profile
            ? "invalid routing interface" : "invalid or missing routing profile";
    }
    if (err == MT_OK) { err = mt_group_normalize_color(group); }
    if (err != MT_OK) {
        mt_group_free(group);
        return err;
    }

    group->enable = request_enabled(req, true);

    cJSON *rules_j = cJSON_GetObjectItemCaseSensitive(req, "rules");
    if (rules_j && !cJSON_IsNull(rules_j)) {
        if (!cJSON_IsArray(rules_j)) {
            mt_group_free(group);
            *err_msg = "invalid rules";
            return MT_ERR_INVAL;
        }
        err = build_rules(rules_j, existing, false, group);
        if (err != MT_OK) { mt_group_free(group); return err; }
    } else if (existing) {
        err = mt_group_share_rules(group, existing);
        if (err != MT_OK) { mt_group_free(group); return err; }
    }
    const cJSON *changes = cJSON_GetObjectItemCaseSensitive(req, "ruleChanges");
    if (changes) {
        if (!existing || (rules_j && !cJSON_IsNull(rules_j))) {
            mt_group_free(group); *err_msg = "group changed; reload before saving";
            return MT_ERR_STATE;
        }
        err = apply_group_rule_changes(changes, group);
        if (err != MT_OK) {
            mt_group_free(group); *err_msg = "group changed; reload before saving"; return err;
        }
    }
    *out = group;
    return MT_OK;
}

/* Keep the live group address stable for its ruleset. */
static void group_move_into(mt_group_t *into, mt_group_t *from) {
    mt_group_t previous = *into;
    *into = *from;
    *from = previous;
    mt_group_free(from);
}

static void must_route(mt_httpd_t *h, const char *method, const char *pattern, mt_http_handler_fn fn,
                       void *ud) {
    if (mt_httpd_route(h, method, pattern, fn, ud) != MT_OK) {
        MT_ERROR("failed to register route %s %s", method, pattern);
    }
}

static mt_err_t save_if_requested(mt_groups_ctx_t *ctx, mt_http_req_t *req) {
    if (!mt_http_req_query_is_true(req, "save") || !ctx->config_path) { return MT_OK; }
    mt_err_t err = mt_app_save_config(ctx->app, ctx->config_path, ctx->config_version ? ctx->config_version : "");
    if (err != MT_OK) { MT_ERROR("failed to save config file: %s", mt_err_str(err)); }
    return err;
}

static void maybe_save(mt_groups_ctx_t *ctx, mt_http_req_t *req, mt_http_res_t *res) {
    if (save_if_requested(ctx, req) != MT_OK) {
        mt_http_res_write_error(res, 500, "failed to save config file; changes are not persisted");
    }
}

/* Called after every in-place group/rule edit in this file (the handlers
 * that go through mt_ruleset_group_mut rather than one of mt_app_t's own
 * mutation functions, which already republish internally) -- otherwise
 * an HTTP-created rule would update netfilter (via mt_app_sync_group)
 * but never actually become resolvable over DNS. Found as a real gap in
 * Phase 7 while wiring subscription rule sets into the same snapshot;
 * see decisions.md and app.h's mt_app_republish_dns_snapshot doc. */
static void republish_dns_snapshot(mt_groups_ctx_t *ctx) {
    mt_err_t err = mt_app_republish_dns_snapshot(ctx->app);
    if (err != MT_OK) { MT_ERROR("failed to republish DNS-matching snapshot: %s", mt_err_str(err)); }
}

static bool resolve_group(mt_groups_ctx_t *ctx, mt_http_req_t *req, mt_http_res_t *res, mt_ruleset_t **out) {
    const char *id_str = mt_http_req_param(req, "groupID");
    mt_id_t id;
    if (!id_str || mt_id_parse(id_str, &id) != MT_OK) {
        mt_http_res_write_error(res, 400, "invalid group id");
        return false;
    }
    mt_ruleset_t *rs = mt_app_find_group_by_id(ctx->app, id);
    if (!rs) {
        mt_http_res_write_error(res, 404, "group not exist");
        return false;
    }
    *out = rs;
    return true;
}

static bool resolve_rule(mt_ruleset_t *rs, mt_http_req_t *req, mt_http_res_t *res, size_t *out_idx) {
    const char *id_str = mt_http_req_param(req, "ruleID");
    mt_id_t id;
    if (!id_str || mt_id_parse(id_str, &id) != MT_OK) {
        mt_http_res_write_error(res, 400, "invalid rule id");
        return false;
    }
    const mt_group_t *g = mt_ruleset_group(rs);
    *out_idx = rule_index(g, id);
    if (*out_idx < g->n_rules) { return true; }
    mt_http_res_write_error(res, 404, "rule not exist");
    return false;
}

static cJSON *parse_body_json(mt_http_req_t *req, bool strict) {
    size_t body_len;
    const uint8_t *body = mt_http_req_body(req, &body_len);
    if (strict) { return mt_json_parse_document((const char *)body, body_len); }
    return body_len > 0 ? cJSON_ParseWithLength((const char *)body, body_len) : NULL;
}

/* ---- /api/v1/groups ---------------------------------------------------------- */

static bool compact_rules(const mt_http_req_t *req) {
    const char *prefer = mt_http_req_header(req, "Prefer");
    return prefer && !strcmp(prefer, "compact-rules");
}

static const char *revision_text(uint64_t revision, char text[17]) {
    snprintf(text, 17, "%016" PRIx64, revision);
    return text;
}

/* A fresh model starts without a revision. Reusing the exact live group
 * keeps its revision. Batch the initial random seed across one response. */
static cJSON *groups_json(mt_groups_ctx_t *ctx, bool with_rules, bool compact,
                          const uint64_t *bases) {
    cJSON *out = cJSON_CreateObject();
    cJSON *arr = out ? cJSON_AddArrayToObject(out, "groups") : NULL;
    if (!arr) { cJSON_Delete(out); return NULL; }
    size_t n = mt_app_user_group_count(ctx->app);
    uint64_t seed = 0;
    for (size_t i = 0; i < n; i++) {
        mt_group_t *g = mt_ruleset_group_mut(mt_app_user_group_at(ctx->app, i));
        if (compact && !g->rules_revision) {
            if (!seed && mt_random_bytes((uint8_t *)&seed, sizeof(seed)) != MT_OK) { seed = 0; }
            if (seed) { g->rules_revision = seed++; }
        }
        bool versioned = compact && g->rules_revision;
        bool omit = versioned && bases && bases[i];
        cJSON *group = mt_group_json(g, with_rules && !omit);
        char text[17];
        if (!mt_json_append(arr, group) ||
            (versioned && !cJSON_AddStringToObject(group, "rulesRevision", revision_text(g->rules_revision, text))) ||
            (omit && !cJSON_AddStringToObject(group, "rulesBase", revision_text(bases[i], text)))) {
            cJSON_Delete(out);
            return NULL;
        }
    }
    return out;
}

static void handle_get_groups(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    bool with_rules = mt_http_req_query_is_true(req, "with_rules");
    mt_http_res_write_json(res, 200, groups_json(ud, with_rules, with_rules && compact_rules(req), NULL));
}

static void handle_put_groups(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    bool compact = compact_rules(req);
    cJSON *json = parse_body_json(req, compact);
    if (!json) {
        mt_http_res_write_error(res, 400, "failed to parse request");
        return;
    }
    cJSON *groups_j = cJSON_GetObjectItemCaseSensitive(json, "groups");
    if (!groups_j || cJSON_IsNull(groups_j) || !cJSON_IsArray(groups_j)) {
        cJSON_Delete(json);
        mt_http_res_write_error(res, 400, "no groups in request");
        return;
    }

    int n_req = cJSON_GetArraySize(groups_j);
    mt_group_t **new_groups = n_req > 0 ? calloc((size_t)n_req, sizeof(*new_groups)) : NULL;
    if (n_req > 0 && !new_groups) {
        cJSON_Delete(json);
        mt_http_res_write_error(res, 500, "out of memory");
        return;
    }
    mt_lookup_t index = {0};
    uint64_t *bases = compact && n_req ? calloc((size_t)n_req, sizeof(*bases)) : NULL;
    int i = 0;
    for (const cJSON *item = groups_j->child; item && i < n_req; item = item->next) {
        size_t pos;
        mt_err_t err = request_position(ctx->app, false, &index, item, (size_t)i, &pos);
        const char *message = "invalid group";
        if (err == MT_OK) {
            mt_ruleset_t *rs = mt_app_user_group_at(ctx->app, pos);
            const mt_group_t *live = rs ? mt_ruleset_group(rs) : NULL;
            err = group_from_req(ctx->app, item, live, &new_groups[i], &message);
            /* Previous fields guard edited rows only. A different revision
             * may include other clients' changes, so return that list in full. */
            char text[17];
            if (bases && live && live->rules_revision && cJSON_GetObjectItemCaseSensitive(item, "ruleChanges") &&
                !strcmp(request_string(item, "rulesRevision"), revision_text(live->rules_revision, text))) {
                bases[i] = live->rules_revision;
            }
        }
        if (err != MT_OK) {
            mt_lookup_clear(&index);
            free(bases);
            cJSON_Delete(json);
            for (int j = 0; j < i; j++) { mt_group_free(new_groups[j]); }
            free(new_groups);
            mt_http_res_write_error(res, err == MT_ERR_STATE ? 409 : 400, message);
            return;
        }
        i++;
    }
    mt_lookup_clear(&index);
    cJSON_Delete(json);

    mt_err_t err = mt_app_replace_groups(ctx->app, new_groups, (size_t)n_req);
    if (err != MT_OK) {
        free(bases);
        mt_http_res_write_error(res, err == MT_ERR_EXIST ? 409 : 500, mt_err_str(err));
        return;
    }
    mt_err_t save = save_if_requested(ctx, req);
    cJSON *out = groups_json(ctx, true, compact && save == MT_OK, bases);
    free(bases);
    if (save != MT_OK) {
        /* Keep the canonical edit baseline, including new IDs, on disk failure. */
        if (!out || !cJSON_AddStringToObject(out, "error", "failed to save config file; changes are active only in memory") ||
            !cJSON_AddStringToObject(out, "code", "PERSISTENCE_FAILED") ||
            !cJSON_AddBoolToObject(out, "applied", true)) {
            cJSON_Delete(out);
            out = NULL;
        }
        mt_http_res_write_json(res, 500, out);
        return;
    }
    mt_http_res_write_json(res, 200, out);
}

static void handle_create_group(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    cJSON *json = parse_body_json(req, false);
    if (!json) {
        mt_http_res_write_error(res, 400, "failed to parse request");
        return;
    }
    mt_group_t *group = NULL;
    const char *err_msg = "invalid group";
    mt_err_t err = group_from_req(ctx->app, json, NULL, &group, &err_msg);
    cJSON_Delete(json);
    if (err != MT_OK) {
        mt_http_res_write_error(res, 400, err_msg);
        return;
    }

    err = mt_app_add_group(ctx->app, group); /* always takes ownership */
    if (err != MT_OK) {
        mt_http_res_write_error(res, err == MT_ERR_EXIST ? 409 : 500, mt_err_str(err));
        return;
    }
    mt_http_res_write_json(res, 200, mt_group_json(group, true)); /* still valid: no free on success */
    maybe_save(ctx, req, res);
}

static void handle_get_group(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }
    bool with_rules = mt_http_req_query_is_true(req, "with_rules");
    mt_http_res_write_json(res, 200, mt_group_json(mt_ruleset_group(rs), with_rules));
}

static void handle_put_group(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }

    cJSON *json = parse_body_json(req, false);
    if (!json) {
        mt_http_res_write_error(res, 400, "failed to parse request");
        return;
    }

    bool was_enabled = mt_ruleset_runtime_enabled(rs);

    mt_group_t *live = mt_ruleset_group_mut(rs);
    mt_group_t *built = NULL;
    const char *err_msg = "invalid group";
    mt_err_t err = group_from_req(ctx->app, json, live, &built, &err_msg);
    cJSON_Delete(json);
    if (err != MT_OK) {
        mt_http_res_write_error(res, err == MT_ERR_STATE ? 409 : 400, err_msg);
        return;
    }
    if (mt_ruleset_same_route(rs, built)) {
        err = mt_app_replace_group_contents(ctx->app, rs, built);
        if (err != MT_OK) { mt_http_res_write_error(res, 500, mt_err_str(err)); return; }
        mt_http_res_write_json(res, 200, mt_group_json(live, true));
        maybe_save(ctx, req, res);
        return;
    }
    if (was_enabled) {
        err = mt_app_disable_group_for_edit(ctx->app, rs);
        if (err != MT_OK) { mt_group_free(built); mt_http_res_write_error(res, 500, mt_err_str(err)); return; }
    }
    group_move_into(live, built);
    republish_dns_snapshot(ctx);

    if (was_enabled) {
        err = mt_ruleset_enable(rs);
        if (err == MT_OK) { err = mt_app_sync_group(ctx->app, rs); }
        if (err != MT_OK) {
            mt_http_res_write_error(res, 500, mt_err_str(err));
            return;
        }
    }

    mt_http_res_write_json(res, 200, mt_group_json(live, true));
    maybe_save(ctx, req, res);
}

static void handle_delete_group(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }
    if (mt_ruleset_runtime_enabled(rs)) {
        mt_err_t err = mt_app_disable_group_for_edit(ctx->app, rs);
        if (err != MT_OK) {
            mt_http_res_write_error(res, 500, mt_err_str(err));
            return;
        }
    }
    mt_id_t id = mt_ruleset_group(rs)->id;
    mt_app_remove_group_by_id(ctx->app, id);
    mt_http_res_write(res, 200, NULL, NULL, 0);
    maybe_save(ctx, req, res);
}

/* ---- /api/v1/groups/{groupID}/rules ------------------------------------------ */

static void handle_get_rules(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }
    const mt_group_t *g = mt_ruleset_group(rs);
    mt_http_res_write_json(res, 200, mt_group_rules_json(g));
}

static void handle_put_rules(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }

    cJSON *json = parse_body_json(req, false);
    if (!json) {
        mt_http_res_write_error(res, 400, "failed to parse request");
        return;
    }
    cJSON *rules_j = cJSON_GetObjectItemCaseSensitive(json, "rules");
    if (!rules_j || cJSON_IsNull(rules_j) || !cJSON_IsArray(rules_j)) {
        cJSON_Delete(json);
        mt_http_res_write_error(res, 400, "no rules in request");
        return;
    }

    mt_group_t *group = mt_ruleset_group_mut(rs);
    mt_group_t built = {0};
    mt_err_t err = build_rules(rules_j, group, true, &built);
    cJSON_Delete(json);
    if (err != MT_OK) {
        mt_group_clear_rules(&built);
        mt_http_res_write_error(res, err == MT_ERR_NOENT ? 404 : 400,
                                 err == MT_ERR_NOENT ? "rule not found" : "invalid rule");
        return;
    }
    err = mt_app_replace_group_rules(ctx->app, rs, built.rules, built.n_rules);
    if (err != MT_OK) { mt_http_res_write_error(res, 500, mt_err_str(err)); return; }

    mt_http_res_write_json(res, 200, mt_group_rules_json(group));
    maybe_save(ctx, req, res);
}

/* Single-rule edits resolve local lists before publishing the candidate.
 * A missing or malformed list is a bad request, not an allocation failure. */
static void single_rule_error(mt_http_res_t *res, const cJSON *req, mt_err_t err) {
    const char *type = request_string(req, "type");
    if (mt_rule_is_local_list(type) &&
        (err == MT_ERR_INVAL || err == MT_ERR_PROTO || err == MT_ERR_LIMIT)) {
        bool exact = !strcmp(type, MT_RULE_DOMAIN_LIST);
        const char *limit = exact ? "domain list limit exceeded" : "namespace list limit exceeded";
        const char *invalid = exact ? "invalid or missing domain list" : "invalid or missing namespace list";
        mt_http_res_write_error(res, 400, err == MT_ERR_LIMIT ? limit : invalid);
    } else {
        mt_http_res_write_error(res, 500, mt_err_str(err));
    }
}

static void handle_create_rule(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }

    cJSON *json = parse_body_json(req, false);
    if (!json) {
        mt_http_res_write_error(res, 400, "failed to parse request");
        return;
    }
    mt_group_t *group = mt_ruleset_group_mut(rs);
    mt_id_set_t baseline = {0};
    mt_id_pool_t pool = {0};
    mt_rule_t *rule = NULL;
    mt_err_t build_err = mt_group_collect_rule_ids(group, &baseline, false);
    if (build_err == MT_OK) { build_err = rule_from_index(json, &baseline, &pool, false, NULL, &rule); }
    mt_id_set_clear(&baseline);
    mt_id_set_clear(&pool.used);
    if (build_err != MT_OK) { single_rule_error(res, json, build_err); }
    cJSON_Delete(json);
    if (build_err != MT_OK) { return; }
    mt_group_t candidate = {0};
    mt_err_t err = mt_group_share_rules(&candidate, group);
    if (err == MT_OK) { err = mt_group_add_rule(&candidate, rule); }
    if (err != MT_OK) {
        mt_rule_free(rule); mt_group_clear_rules(&candidate);
        mt_http_res_write_error(res, 500, "out of memory"); return;
    }
    err = mt_app_replace_group_rules(ctx->app, rs, candidate.rules, candidate.n_rules);
    if (err != MT_OK) { mt_http_res_write_error(res, 500, mt_err_str(err)); return; }

    mt_http_res_write_json(res, 200, mt_rule_json(rule));
    maybe_save(ctx, req, res);
}

static void handle_get_rule(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }
    size_t idx;
    if (!resolve_rule(rs, req, res, &idx)) { return; }
    mt_http_res_write_json(res, 200, mt_rule_json(mt_ruleset_group(rs)->rules[idx]));
}

static void handle_put_rule(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }
    size_t idx;
    if (!resolve_rule(rs, req, res, &idx)) { return; }

    cJSON *json = parse_body_json(req, false);
    if (!json) {
        mt_http_res_write_error(res, 400, "failed to parse request");
        return;
    }
    /* The path-resolved ID remains unchanged; edits are prepared independently
     * so a staging failure cannot publish a new DNS matcher with old sets. */
    mt_group_t candidate = {0};
    mt_err_t err = mt_group_share_rules(&candidate, mt_ruleset_group(rs));
    if (err == MT_OK && (!candidate.rules || idx >= candidate.n_rules || !candidate.rules[idx])) {
        err = MT_ERR_STATE;
    }
    if (err == MT_OK) { err = replace_rule_fields(&candidate.rules[idx], json); }
    if (err != MT_OK) { single_rule_error(res, json, err); }
    cJSON_Delete(json);
    if (err != MT_OK) {
        mt_group_clear_rules(&candidate);
        return;
    }
    mt_rule_t *rule = candidate.rules[idx];
    err = mt_app_replace_group_rules(ctx->app, rs, candidate.rules, candidate.n_rules);
    if (err != MT_OK) { mt_http_res_write_error(res, 500, mt_err_str(err)); return; }

    mt_http_res_write_json(res, 200, mt_rule_json(rule));
    maybe_save(ctx, req, res);
}

static void handle_delete_rule(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_groups_ctx_t *ctx = ud;
    mt_ruleset_t *rs;
    if (!resolve_group(ctx, req, res, &rs)) { return; }
    size_t idx;
    if (!resolve_rule(rs, req, res, &idx)) { return; }

    mt_group_t candidate = {0};
    mt_err_t err = mt_group_share_rules(&candidate, mt_ruleset_group(rs));
    if (err != MT_OK) { mt_http_res_write_error(res, 500, "out of memory"); return; }
    if (!candidate.rules || idx >= candidate.n_rules || !candidate.rules[idx]) {
        mt_group_clear_rules(&candidate); mt_http_res_write_error(res, 500, mt_err_str(MT_ERR_STATE)); return;
    }
    mt_rule_free(candidate.rules[idx]);
    for (size_t i = idx; i + 1 < candidate.n_rules; i++) { candidate.rules[i] = candidate.rules[i + 1]; }
    candidate.n_rules--;
    err = mt_app_replace_group_rules(ctx->app, rs, candidate.rules, candidate.n_rules);
    if (err != MT_OK) { mt_http_res_write_error(res, 500, mt_err_str(err)); return; }

    mt_http_res_write(res, 200, NULL, NULL, 0);
    maybe_save(ctx, req, res);
}

/* ---- registration -------------------------------------------------------------- */

void mt_groups_register_routes(mt_httpd_t *h, mt_groups_ctx_t *ctx) {
    must_route(h, "GET", "/api/v1/groups", handle_get_groups, ctx);
    must_route(h, "PUT", "/api/v1/groups", handle_put_groups, ctx);
    must_route(h, "POST", "/api/v1/groups", handle_create_group, ctx);
    must_route(h, "GET", "/api/v1/groups/{groupID}", handle_get_group, ctx);
    must_route(h, "PUT", "/api/v1/groups/{groupID}", handle_put_group, ctx);
    must_route(h, "DELETE", "/api/v1/groups/{groupID}", handle_delete_group, ctx);
    must_route(h, "GET", "/api/v1/groups/{groupID}/rules", handle_get_rules, ctx);
    must_route(h, "PUT", "/api/v1/groups/{groupID}/rules", handle_put_rules, ctx);
    must_route(h, "POST", "/api/v1/groups/{groupID}/rules", handle_create_rule, ctx);
    must_route(h, "GET", "/api/v1/groups/{groupID}/rules/{ruleID}", handle_get_rule, ctx);
    must_route(h, "PUT", "/api/v1/groups/{groupID}/rules/{ruleID}", handle_put_rule, ctx);
    must_route(h, "DELETE", "/api/v1/groups/{groupID}/rules/{ruleID}", handle_delete_rule, ctx);
}
