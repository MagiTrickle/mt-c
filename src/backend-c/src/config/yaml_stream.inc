/* Keep the small header document for the existing overlay and priority checks.
 * Replace each rules/overrides sequence with [] and stage its typed rows. */
typedef enum {
    SCOPE_OTHER, SCOPE_ROOT, SCOPE_HOSTS, SCOPE_GROUPS, SCOPE_SUBS,
    SCOPE_HOST_GROUPS, SCOPE_HOST_SUBS, SCOPE_RULES, SCOPE_OVERRIDES
} scope_t;

typedef struct {
    mt_err_t error;
    size_t panel;
} row_error_t;

typedef struct {
    mt_config_t data;
    row_error_t groups, subs;
    mt_err_t hosts_error;
    size_t hosts_budget, records;
    mt_id_pool_t group_ids, sub_ids;
} rows_t;

typedef enum { PARSE_RUNTIME, PARSE_OFFLINE, PARSE_STORE_HEADER } parse_mode_t;

typedef struct {
    yaml_parser_t *parser;
    yaml_event_t event;
    rows_t *rows;
    int next_scalar;
    parse_mode_t mode;
} reader_t;

static void clear_rows(rows_t *rows)
{
    mt_config_clear(&rows->data);
    mt_id_set_clear(&rows->group_ids.used);
    mt_id_set_clear(&rows->sub_ids.used);
}

static mt_err_t next_event(reader_t *r)
{
    yaml_event_delete(&r->event);
    if (!yaml_parser_parse(r->parser, &r->event)) {
        return r->parser->error == YAML_MEMORY_ERROR ? MT_ERR_NOMEM : MT_ERR_PROTO;
    }
    yaml_event_t *e = &r->event;
    /* Keys and values become C strings in both parsing paths. */
    if (e->type == YAML_SCALAR_EVENT &&
        memchr(e->data.scalar.value, 0, e->data.scalar.length)) { return MT_ERR_INVAL; }
    /* An anchor can be referenced beyond the lifetime of its row. */
    if (e->type == YAML_ALIAS_EVENT ||
        (e->type == YAML_SCALAR_EVENT && e->data.scalar.anchor) ||
        (e->type == YAML_MAPPING_START_EVENT && e->data.mapping_start.anchor) ||
        (e->type == YAML_SEQUENCE_START_EVENT && e->data.sequence_start.anchor)) {
        return MT_ERR_AGAIN;
    }
    return MT_OK;
}

static scope_t child_scope(scope_t parent, const node_t *key)
{
    if (parent == SCOPE_OTHER || key->type != YAML_SCALAR_NODE) { return SCOPE_OTHER; }
    const char *name = scalar_text(key);
    if (parent == SCOPE_ROOT || parent == SCOPE_HOSTS) {
        if (!strcmp(name, "groups")) { return parent == SCOPE_ROOT ? SCOPE_GROUPS : SCOPE_HOST_GROUPS; }
        if (!strcmp(name, "subscriptions")) { return parent == SCOPE_ROOT ? SCOPE_SUBS : SCOPE_HOST_SUBS; }
        if (parent == SCOPE_ROOT && !strcmp(name, "hosts")) { return SCOPE_HOSTS; }
    } else {
        if (!strcmp(name, "rules")) { return SCOPE_RULES; }
        if ((parent == SCOPE_SUBS || parent == SCOPE_HOST_SUBS) && !strcmp(name, "overrides")) { return SCOPE_OVERRIDES; }
    }
    return SCOPE_OTHER;
}

static mt_err_t begin_panel(rows_t *rows, scope_t scope)
{
    mt_config_t *c = &rows->data;
    mt_hosts_config_t *h = &c->hosts;
    mt_err_t err;
    if (scope == SCOPE_GROUPS) {
        mt_group_t *g = mt_group_new();
        if (!g) { return MT_ERR_NOMEM; }
        err = mt_config_add_group(c, g);
        if (err != MT_OK) { mt_group_free(g); }
    } else if (scope == SCOPE_SUBS) {
        mt_subscription_t *s = mt_subscription_new();
        if (!s) { return MT_ERR_NOMEM; }
        err = mt_config_add_subscription(c, s);
        if (err != MT_OK) { mt_subscription_free(s); }
    } else if (scope == SCOPE_HOST_GROUPS) {
        if (h->n_groups == MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
        err = mt_config_grow_array((void ***)&h->groups, h->n_groups);
        if (err != MT_OK) { return err; }
        mt_hosts_group_t *g = calloc(1, sizeof(*g));
        if (!g) { return MT_ERR_NOMEM; }
        h->groups[h->n_groups++] = g;
    } else if (scope == SCOPE_HOST_SUBS) {
        if (h->n_subscriptions == MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
        err = mt_config_grow_array((void ***)&h->subscriptions, h->n_subscriptions);
        if (err != MT_OK) { return err; }
        mt_hosts_subscription_t *s = calloc(1, sizeof(*s));
        if (!s) { return MT_ERR_NOMEM; }
        h->subscriptions[h->n_subscriptions++] = s;
    } else { return MT_OK; }
    return err;
}

static mt_err_t add_host_row(rows_t *rows, scope_t scope, bool overrides,
                             const cJSON *item, mt_lookup_t *pairs)
{
    mt_hosts_config_t *h = &rows->data.hosts;
    if (!overrides && rows->records++ >= MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
    if (scope == SCOPE_HOST_GROUPS) {
        mt_hosts_group_t *g = h->groups[h->n_groups - 1];
        mt_err_t err = mt_config_grow_array((void ***)&g->rules, g->n_rules);
        return err == MT_OK ? mt_hosts_read_rule(item, g, &rows->group_ids, pairs) : err;
    }
    mt_hosts_subscription_t *s = h->subscriptions[h->n_subscriptions - 1];
    if (overrides) {
        if (s->n_overrides == MT_HOSTS_MAX_RECORDS) { return MT_ERR_LIMIT; }
        mt_err_t err = mt_config_grow_array((void ***)&s->overrides, s->n_overrides);
        return err == MT_OK ? mt_hosts_read_override(item, s) : err;
    }
    mt_err_t err = mt_config_grow_array((void ***)&s->rules, s->n_rules);
    return err == MT_OK ? mt_hosts_read_record(item, s, &rows->sub_ids, pairs) : err;
}

/* Report semantic errors at the same overlay step as the document loader.
 * A later syntax error must still reject the whole file before any overlay. */
static void stage_row(rows_t *rows, scope_t scope, bool overrides,
                      yaml_document_t *doc, mt_lookup_t *pairs)
{
    mt_config_t *c = &rows->data;
    node_t *item = doc_root(doc);
    if (scope == SCOPE_GROUPS) {
        if (rows->groups.error) { return; }
        rows->groups.panel = c->n_groups - 1;
        rows->groups.error = add_rule(doc, item, c->groups[rows->groups.panel]);
    } else if (scope == SCOPE_SUBS) {
        if (rows->subs.error) { return; }
        rows->subs.panel = c->n_subscriptions - 1;
        mt_subscription_t *s = c->subscriptions[rows->subs.panel];
        rows->subs.error = overrides ? add_override(doc, item, s) : add_sub_rule(doc, item, s);
    } else if (!rows->hosts_error) {
        cJSON *json = hosts_yaml_json(doc, item, NULL, 4, &rows->hosts_budget);
        rows->hosts_error = json ? add_host_row(rows, scope, overrides, json, pairs) : MT_ERR_INVAL;
        cJSON_Delete(json);
    }
}

static mt_err_t read_node(reader_t *r, yaml_document_t *doc, int *index, scope_t scope, unsigned depth);
static mt_err_t read_mapping(reader_t *r, yaml_document_t *doc, int map, scope_t scope, unsigned depth);

static mt_err_t read_rows(reader_t *r, scope_t scope, bool overrides)
{
    mt_lookup_t pairs = {0};
    yaml_document_t row = {0};
    mt_err_t err;
    while ((err = next_event(r)) == MT_OK && r->event.type != YAML_SEQUENCE_END_EVENT) {
        /* A compact header contains only empty routing-rule sequences.
         * Overrides and host records remain ordinary settings. */
        if (r->mode == PARSE_STORE_HEADER && !overrides && (scope == SCOPE_GROUPS || scope == SCOPE_SUBS)) {
            err = MT_ERR_PROTO;
            break;
        }
        bool mapping = r->event.type == YAML_MAPPING_START_EVENT;
        if (!r->next_scalar || !mapping) {
            yaml_document_delete(&row);
            if (!yaml_document_initialize(&row, NULL, NULL, NULL, 1, 1)) { err = MT_ERR_NOMEM; break; }
        }
        if (mapping) {
            node_t *map = doc_root(&row);
            if (map) { map->data.mapping.pairs.top = map->data.mapping.pairs.start; }
            else if (!yaml_document_add_mapping(&row, NULL, r->event.data.mapping_start.style)) {
                err = MT_ERR_NOMEM; break;
            }
            r->next_scalar = 2;
            err = read_mapping(r, &row, 1, SCOPE_OTHER, 1);
        } else {
            int index;
            r->next_scalar = 0;
            err = read_node(r, &row, &index, SCOPE_OTHER, 0);
        }
        if (err != MT_OK) { break; }
        stage_row(r->rows, scope, overrides, &row, &pairs);
    }
    r->next_scalar = 0;
    yaml_document_delete(&row);
    mt_lookup_clear(&pairs);
    return err;
}

static mt_err_t read_mapping(reader_t *r, yaml_document_t *doc, int map, scope_t scope, unsigned depth)
{
    unsigned seen = 0;
    mt_err_t err;
    while ((err = next_event(r)) == MT_OK && r->event.type != YAML_MAPPING_END_EVENT) {
        int key, value;
        err = read_node(r, doc, &key, SCOPE_OTHER, depth);
        if (err != MT_OK) { break; }
        scope_t field = child_scope(scope, node_of(doc, key));
        if (field != SCOPE_OTHER) {
            /* Only a runtime overlay retains legacy first-key semantics. */
            if (seen & (1u << field)) {
                return r->mode == PARSE_RUNTIME ? MT_ERR_AGAIN : MT_ERR_PROTO;
            }
            seen |= 1u << field;
        }
        err = next_event(r);
        if (err != MT_OK) { break; }
        bool rows = field == SCOPE_RULES || field == SCOPE_OVERRIDES;
        if (rows && r->event.type == YAML_SEQUENCE_START_EVENT) {
            value = yaml_document_add_sequence(doc, NULL, r->event.data.sequence_start.style);
            if (!value) { return MT_ERR_NOMEM; }
            err = read_rows(r, scope, field == SCOPE_OVERRIDES);
        } else {
            yaml_event_type_t expected = field == SCOPE_HOSTS ? YAML_MAPPING_START_EVENT : YAML_SEQUENCE_START_EVENT;
            if (rows || r->event.type != expected) { field = SCOPE_OTHER; }
            err = read_node(r, doc, &value, field, depth);
        }
        if (err != MT_OK) { break; }
        if (!yaml_document_append_mapping_pair(doc, map, key, value)) { return MT_ERR_NOMEM; }
    }
    return err;
}

static mt_err_t read_node(reader_t *r, yaml_document_t *doc, int *index, scope_t scope, unsigned depth)
{
    /* Let the iterative document loader handle deeply nested extensions. */
    if (depth > 24) { return MT_ERR_AGAIN; }
    yaml_event_t *e = &r->event;
    if (e->type == YAML_SCALAR_EVENT) {
        if (e->data.scalar.length > INT_MAX) { return MT_ERR_LIMIT; }
        /* Reuse a flat row's scalar slots. The event owns the old string
         * and frees it on the next parse. No text is copied on this path. */
        if (r->next_scalar) {
            *index = r->next_scalar++;
            if (*index <= doc->nodes.top - doc->nodes.start) {
                node_t *slot = node_of(doc, *index);
                yaml_char_t *old = slot->data.scalar.value;
                slot->data.scalar.value = e->data.scalar.value;
                slot->data.scalar.length = e->data.scalar.length;
                slot->data.scalar.style = e->data.scalar.style;
                e->data.scalar.value = old;
                return MT_OK;
            }
        }
        *index = yaml_document_add_scalar(doc, NULL, e->data.scalar.value,
                                          (int)e->data.scalar.length, e->data.scalar.style);
        return *index ? MT_OK : MT_ERR_NOMEM;
    }
    r->next_scalar = 0; /* Nested extension: discard the scratch document after this row. */
    if (e->type == YAML_MAPPING_START_EVENT) {
        *index = yaml_document_add_mapping(doc, NULL, e->data.mapping_start.style);
        return *index ? read_mapping(r, doc, *index, scope, depth + 1) : MT_ERR_NOMEM;
    }
    if (e->type != YAML_SEQUENCE_START_EVENT) { return MT_ERR_PROTO; }
    *index = yaml_document_add_sequence(doc, NULL, e->data.sequence_start.style);
    if (!*index) { return MT_ERR_NOMEM; }
    mt_err_t err;
    while ((err = next_event(r)) == MT_OK && e->type != YAML_SEQUENCE_END_EVENT) {
        int child;
        err = begin_panel(r->rows, scope);
        if (err != MT_OK) { break; }
        err = read_node(r, doc, &child, e->type == YAML_MAPPING_START_EVENT ? scope : SCOPE_OTHER, depth + 1);
        if (err != MT_OK) { break; }
        if (!yaml_document_append_sequence_item(doc, *index, child)) { return MT_ERR_NOMEM; }
    }
    return err;
}

static mt_err_t read_document(reader_t *r, yaml_document_t *doc)
{
    mt_err_t err = next_event(r);
    if (err != MT_OK) { return err; }
    if (r->event.type != YAML_STREAM_START_EVENT) { return MT_ERR_PROTO; }
    err = next_event(r);
    if (err != MT_OK || r->event.type == YAML_STREAM_END_EVENT) { return err; }
    if (r->event.type != YAML_DOCUMENT_START_EVENT) { return MT_ERR_PROTO; }
    err = next_event(r);
    if (err != MT_OK) { return err; }
    int root;
    err = read_node(r, doc, &root, r->event.type == YAML_MAPPING_START_EVENT ? SCOPE_ROOT : SCOPE_OTHER, 0);
    if (err == MT_OK) { err = next_event(r); }
    if (err == MT_OK && r->event.type != YAML_DOCUMENT_END_EVENT) { return MT_ERR_PROTO; }
    if (err == MT_OK && r->mode != PARSE_RUNTIME) {
        err = next_event(r);
        if (err == MT_OK && r->event.type != YAML_STREAM_END_EVENT) { return MT_ERR_PROTO; }
    }
    return err;
}

static int read_yaml_file(void *source, unsigned char *data, size_t len, size_t *got)
{
    return mt_file_input_read(source, data, len, got) == MT_OK;
}

static mt_err_t parse_yaml(yaml_document_t *doc, rows_t *rows, FILE *file,
                           const char *buf, size_t len, parse_mode_t mode)
{
    fpos_t start;
    bool stream = !file || fgetpos(file, &start) == 0;
    for (;;) {
        yaml_parser_t parser;
        if (!yaml_parser_initialize(&parser)) { return MT_ERR_NOMEM; }
        mt_file_input_t input;
        if (file) {
            mt_err_t opened = mt_file_input_begin(&input, file, MT_CONFIG_GZIP_LIMIT);
            if (opened != MT_OK) { yaml_parser_delete(&parser); return opened; }
            yaml_parser_set_input(&parser, read_yaml_file, &input);
        } else {
            yaml_parser_set_input_string(&parser, (const unsigned char *)buf, len);
        }
        rows->hosts_budget = 2000000;
        mt_err_t err;
        if (stream) {
            reader_t r = {.parser = &parser, .rows = rows, .mode = mode};
            err = yaml_document_initialize(doc, NULL, NULL, NULL, 1, 1)
                ? read_document(&r, doc) : MT_ERR_NOMEM;
            yaml_event_delete(&r.event);
            if (err != MT_OK) { yaml_document_delete(doc); }
        } else {
            err = yaml_parser_load(&parser, doc) ? MT_OK : MT_ERR_PROTO;
            if (err == MT_OK) {
                for (node_t *n = doc->nodes.start; n != doc->nodes.top; n++) {
                    if (n->type == YAML_SCALAR_NODE &&
                        memchr(n->data.scalar.value, 0, n->data.scalar.length)) {
                        err = MT_ERR_INVAL;
                        break;
                    }
                    /* Aliases bypass read_mapping. Check resolved collection
                     * keys before map_get can discard a second sequence. */
                    node_t *value;
                    if (mode == PARSE_OFFLINE && n->type == YAML_MAPPING_NODE &&
                        (!map_get_unique(doc, n, "rules", &value) ||
                         !map_get_unique(doc, n, "overrides", &value))) {
                        err = MT_ERR_PROTO;
                        break;
                    }
                }
                if (err == MT_OK && mode == PARSE_OFFLINE && doc_root(doc)) {
                    /* libyaml forbids mixing load and parse on one parser.
                     * A document without a root signals end of stream. */
                    yaml_document_t tail;
                    if (!yaml_parser_load(&parser, &tail)) { err = MT_ERR_PROTO; }
                    else {
                        if (doc_root(&tail)) { err = MT_ERR_PROTO; }
                        yaml_document_delete(&tail);
                    }
                }
                if (err != MT_OK) { yaml_document_delete(doc); }
            }
        }
        yaml_parser_delete(&parser);
        if (file) {
            mt_err_t input_err = mt_file_input_finish(&input, err == MT_OK);
            if (input_err != MT_OK) {
                if (err == MT_OK) { yaml_document_delete(doc); }
                err = input_err;
            }
        }
        if (err == MT_OK) { return MT_OK; }
        clear_rows(rows);
        if (file && ferror(file)) { return MT_ERR_IO; }
        if (err != MT_ERR_AGAIN) { return err; }
        if (mode == PARSE_STORE_HEADER) { return MT_ERR_PROTO; }
        if (file && fsetpos(file, &start)) { return MT_ERR_IO; }
        memset(rows, 0, sizeof(*rows));
        stream = false;
    }
}
