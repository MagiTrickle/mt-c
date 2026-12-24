/* See port_remap.h. Port of utils/netfilterTools/port-remap.go. */
#include "magitrickle/port_remap.h"
#include "magitrickle/models.h"

#include <arpa/inet.h>
#include <limits.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

struct mt_port_remap {
    char *chain_name;
    mt_remap_addr_t *addrs;
    size_t n_addrs;
    uint16_t from, to;
    mt_ipt_t *ipt4, *ipt6; /* borrowed, nullable */
    bool enabled;
    char **links, **exclude;
    size_t n_links, n_exclude;
    char *route_gate, *route_dispatch;
    /* Both PREROUTING and this copied policy parent may still reference the
     * gate after a canceled/partially committed policy change. The policy
     * owner may also stop before remap teardown. */
    char route_policy_parent[29];
#ifdef MT_ENTWARE_KN
    const mt_kn_policy_scope_t *policy;
#endif
};

mt_port_remap_t *mt_port_remap_new(const char *chain_prefix, uint16_t from, uint16_t to,
                                   const mt_remap_addr_t *addrs, size_t n_addrs, mt_ipt_t *ipt4,
                                   mt_ipt_t *ipt6) {
    if (!chain_prefix) { return NULL; }
    mt_port_remap_t *p = calloc(1, sizeof(*p));
    if (!p) { return NULL; }

    static const char suffix[] = "DNSOR";
    size_t prefix_len = strlen(chain_prefix);
    if (prefix_len > SIZE_MAX - sizeof(suffix)) {
        free(p);
        return NULL;
    }
    p->chain_name = malloc(prefix_len + sizeof(suffix));
    if (!p->chain_name) {
        free(p);
        return NULL;
    }
    memcpy(p->chain_name, chain_prefix, prefix_len + 1);
    memcpy(p->chain_name + prefix_len, suffix, sizeof(suffix));

    if (n_addrs > 0) {
        p->addrs = calloc(n_addrs, sizeof(*p->addrs));
        if (!p->addrs) {
            free(p->chain_name);
            free(p);
            return NULL;
        }
        memcpy(p->addrs, addrs, n_addrs * sizeof(*p->addrs));
    }
    p->n_addrs = n_addrs;
    p->from = from;
    p->to = to;
    p->ipt4 = ipt4;
    p->ipt6 = ipt6;
    return p;
}

void mt_port_remap_free(mt_port_remap_t *p) {
    if (!p) { return; }
    free(p->chain_name);
    free(p->addrs);
    for (size_t i = 0; i < p->n_links; i++) { free(p->links[i]); }
    for (size_t i = 0; i < p->n_exclude; i++) { free(p->exclude[i]); }
    free(p->links);
    free(p->exclude);
    free(p->route_gate);
    free(p->route_dispatch);
    free(p);
}

static void free_strings(char **strings, size_t count) {
    for (size_t i = 0; i < count; i++) { free(strings[i]); }
    free(strings);
}

mt_err_t mt_port_remap_intercept_all(mt_port_remap_t *p,
                                    const char *const *links, size_t n_links,
                                    const char *const *exclude, size_t n_exclude,
                                    const mt_remap_addr_t *upstream) {
    if (!p || p->enabled || p->route_gate || !n_links || !links ||
        n_exclude > MT_DNS_INTERCEPT_EXCLUDE_MAX || (n_exclude && !exclude) ||
        strlen(p->chain_name) > 28u) { return MT_ERR_INVAL; }
    char **new_links = calloc(n_links, sizeof(*new_links));
    char **new_exclude = calloc(n_exclude + 1u, sizeof(*new_exclude));
    char *gate = strdup(p->chain_name), *dispatch = strdup(p->chain_name);
    mt_err_t err = MT_ERR_NOMEM;
    size_t count = 0;
    if (!new_links || !new_exclude || !gate || !dispatch) { goto fail; }
    for (size_t i = 0; i < n_links; i++) {
        const char *name = links[i];
        if (!name || !*name || strlen(name) >= IF_NAMESIZE) { err = MT_ERR_INVAL; goto fail; }
        for (const char *c = name; *c; c++) {
            if (!( (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
                   (*c >= '0' && *c <= '9') || *c == '_' || *c == '-' || *c == '.' || *c == ':' )) {
                err = MT_ERR_INVAL; goto fail;
            }
        }
        new_links[i] = strdup(name);
        if (!new_links[i]) { goto fail; }
    }
    for (size_t i = 0; i < n_exclude; i++) {
        char canonical[MT_DNS_INTERCEPT_SOURCE_MAX + 1u];
        err = mt_dns_intercept_source_normalize(exclude[i], canonical);
        if (err != MT_OK) { goto fail; }
        new_exclude[count] = strdup(canonical);
        if (!new_exclude[count]) { err = MT_ERR_NOMEM; goto fail; }
        count++;
    }
    if (upstream && (upstream->iplen == 4 || upstream->iplen == 16)) {
        char source[INET6_ADDRSTRLEN];
        if (!inet_ntop(upstream->iplen == 4 ? AF_INET : AF_INET6, upstream->ip, source, sizeof(source))) {
            err = MT_ERR_INVAL; goto fail;
        }
        bool found = false;
        for (size_t i = 0; i < count; i++) { if (strcmp(source, new_exclude[i]) == 0) { found = true; break; } }
        if (!found) {
            new_exclude[count] = strdup(source);
            if (!new_exclude[count]) { err = MT_ERR_NOMEM; goto fail; }
            count++;
        }
    }
    size_t prefix = strlen(p->chain_name) - strlen("DNSOR");
    memcpy(gate + prefix, "DNSG", sizeof("DNSG"));
    memcpy(dispatch + prefix, "DNSRT", sizeof("DNSRT"));
    p->links = new_links; p->n_links = n_links;
    p->exclude = new_exclude; p->n_exclude = count;
    p->route_gate = gate; p->route_dispatch = dispatch;
    return MT_OK;
fail:
    free_strings(new_links, new_links ? n_links : 0);
    free_strings(new_exclude, count);
    free(gate); free(dispatch);
    return err;
}

const char *mt_port_remap_routing_chain(const mt_port_remap_t *p) {
    return p ? p->route_dispatch : NULL;
}

static bool source_family(const char *source, mt_ipt_proto_t proto) {
    return (strchr(source, ':') != NULL) == (proto == MT_IPT_PROTO_IPV6);
}

static mt_err_t build_intercept_rules(mt_port_remap_t *p, mt_ipt_t *ipt) {
    mt_err_t err = mt_ipt_register_chain_patch(ipt, "mangle", p->route_dispatch);
    if (err != MT_OK) { return err; }
    const char *terminal[] = {"-j", "RETURN"};
    err = mt_ipt_append_ordered(ipt, "mangle", p->route_dispatch, INT_MAX, terminal, 2);
    if (err != MT_OK) { return err; }
    err = mt_ipt_register_chain_override(ipt, "mangle", p->route_gate);
    if (err != MT_OK) { return err; }
    const char *loopback[] = {"-i", "lo", "-j", "RETURN"};
    err = mt_ipt_append(ipt, "nat", p->chain_name, loopback, 4);
    if (err != MT_OK) { return err; }
    for (size_t i = 0; i < p->n_exclude; i++) {
        if (!source_family(p->exclude[i], mt_ipt_proto(ipt))) { continue; }
        const char *nat[] = {"-s", p->exclude[i], "-j", "RETURN"};
        const char *route[] = {"-s", p->exclude[i], "-g", p->route_dispatch};
        err = mt_ipt_append(ipt, "nat", p->chain_name, nat, 4);
        if (err == MT_OK) { err = mt_ipt_append(ipt, "mangle", p->route_gate, route, 4); }
        if (err != MT_OK) { return err; }
    }
    char from[8], to[8];
    snprintf(from, sizeof(from), "%u", p->from);
    snprintf(to, sizeof(to), "%u", p->to);
    const char *protocols[] = {"udp", "tcp"};
    for (size_t i = 0; i < p->n_links; i++) {
        if (strcmp(p->links[i], "lo") == 0) { continue; }
        for (size_t j = 0; j < 2; j++) {
            const char *nat[] = {"-i", p->links[i], "-p", protocols[j], "--dport", from,
                                 "-j", "REDIRECT", "--to-ports", to};
            const char *route[] = {"-i", p->links[i], "-p", protocols[j], "--dport", from, "-j", "RETURN"};
            err = mt_ipt_append(ipt, "nat", p->chain_name, nat, 10);
            if (err == MT_OK) { err = mt_ipt_append(ipt, "mangle", p->route_gate, route, 8); }
            if (err != MT_OK) { return err; }
        }
    }
    const char *dispatch[] = {"-j", p->route_dispatch};
    err = mt_ipt_append(ipt, "mangle", p->route_gate, dispatch, 2);
    if (err != MT_OK) { return err; }
    const char *parent = "PREROUTING";
#ifdef MT_ENTWARE_KN
    if (p->policy && p->policy->config.enabled) { parent = p->policy->dispatch; }
#endif
    if (strlen(parent) >= sizeof(p->route_policy_parent)) { return MT_ERR_INVAL; }
    if (strcmp(parent, "PREROUTING")) {
        memcpy(p->route_policy_parent, parent, strlen(parent) + 1u);
    }
    const char *jump[] = {"-j", p->route_gate};
    return mt_ipt_append_ordered(ipt, "mangle", parent, 0, jump, 2);
}

#ifdef MT_ENTWARE_KN
void mt_port_remap_set_policy(mt_port_remap_t *self, const mt_kn_policy_scope_t *scope) {
    if (self) { self->policy = scope; }
}
#endif

/* Stages the remap chain without writing it -- see
 * mt_ipset_to_link_prepare_iptables for why the write is separate. */
static mt_err_t build_rules(mt_port_remap_t *p, mt_ipt_t *ipt) {
    if (!ipt) { return MT_OK; }
    mt_ipt_proto_t proto = mt_ipt_proto(ipt);

    mt_err_t err = mt_ipt_register_chain_override(ipt, "nat", p->chain_name);
    if (err != MT_OK) { return err; }

#ifdef MT_ENTWARE_KN
    err = mt_kn_policy_guard(p->policy, ipt, "nat", p->chain_name);
    if (err != MT_OK) { return err; }
#endif
    if (p->route_gate) {
        err = build_intercept_rules(p, ipt);
        if (err != MT_OK) { return err; }
        const char *jump[] = {"-j", p->chain_name};
        return mt_ipt_insert(ipt, "nat", "PREROUTING", 1, jump, 2);
    }
    char from_str[8];
    char to_dest[16];
    snprintf(from_str, sizeof(from_str), "%u", p->from);
    snprintf(to_dest, sizeof(to_dest), ":%u", p->to);

    for (size_t i = 0; i < p->n_addrs; i++) {
        bool matches = (proto == MT_IPT_PROTO_IPV4 && p->addrs[i].iplen == 4) ||
                       (proto == MT_IPT_PROTO_IPV6 && p->addrs[i].iplen == 16);
        if (!matches) { continue; }

        char ip_str[INET6_ADDRSTRLEN];
        inet_ntop(p->addrs[i].iplen == 4 ? AF_INET : AF_INET6, p->addrs[i].ip, ip_str,
                  sizeof(ip_str));

        const char *tcp_args[] = {"-p", "tcp", "-d", ip_str, "--dport", from_str,
                                  "-j", "DNAT", "--to-destination", to_dest};
        err = mt_ipt_append(ipt, "nat", p->chain_name, tcp_args, 10);
        if (err != MT_OK) { return err; }

        const char *udp_args[] = {"-p", "udp", "-d", ip_str, "--dport", from_str,
                                  "-j", "DNAT", "--to-destination", to_dest};
        err = mt_ipt_append(ipt, "nat", p->chain_name, udp_args, 10);
        if (err != MT_OK) { return err; }
    }

    const char *pre_args[] = {"-j", p->chain_name};
    err = mt_ipt_insert(ipt, "nat", "PREROUTING", 1, pre_args, 2);
    if (err != MT_OK) { return err; }

    return MT_OK;
}

static mt_err_t insert_rules(mt_port_remap_t *p, mt_ipt_t *ipt) {
    if (!ipt) { return MT_OK; }

    mt_err_t err = build_rules(p, ipt);
    if (err != MT_OK) { return err; }
    return mt_ipt_commit(ipt);
}

mt_err_t mt_port_remap_prepare_iptables(mt_port_remap_t *p) {
    if (!p || !p->enabled) { return MT_OK; }

    mt_err_t e4 = build_rules(p, p->ipt4);
    mt_err_t e6 = build_rules(p, p->ipt6);
    return e4 != MT_OK ? e4 : e6;
}

static mt_err_t delete_rules(mt_port_remap_t *p, mt_ipt_t *ipt) {
    if (!ipt) { return MT_OK; }
    mt_err_t first_err = mt_ipt_register_chain_delete(ipt, "nat", p->chain_name);

    const char *pre_args[] = {"-j", p->chain_name};
    mt_err_t err = mt_ipt_delete(ipt, "nat", "PREROUTING", pre_args, 2);
    if (err != MT_OK && first_err == MT_OK) { first_err = err; }

    if (p->route_gate) {
        const char *route_jump[] = {"-j", p->route_gate};
        const char *parents[] = {"PREROUTING", p->route_policy_parent};
        for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); i++) {
            if (!*parents[i]) { continue; }
            err = mt_ipt_delete(ipt, "mangle", parents[i], route_jump, 2);
            /* A reset staged graph may no longer register the old parent.
             * Patch only our exact jump; do not flush foreign rules or lose
             * operations already staged by another owner of this parent. */
            if (mt_ipt_err_is_chain_not_initialized(err)) {
                err = mt_ipt_register_chain_patch(ipt, "mangle", parents[i]);
                if (err == MT_OK) { err = mt_ipt_delete(ipt, "mangle", parents[i], route_jump, 2); }
            }
            if (err != MT_OK && first_err == MT_OK) { first_err = err; }
        }
        err = mt_ipt_register_chain_delete(ipt, "mangle", p->route_gate);
        if (err != MT_OK && first_err == MT_OK) { first_err = err; }
        err = mt_ipt_register_chain_delete(ipt, "mangle", p->route_dispatch);
        if (err != MT_OK && first_err == MT_OK) { first_err = err; }
    }

    err = mt_ipt_commit(ipt);
    if (err != MT_OK && first_err == MT_OK) { first_err = err; }
    return first_err;
}

mt_err_t mt_port_remap_enable(mt_port_remap_t *p) {
    if (p->enabled) { return MT_OK; }

    mt_err_t err = insert_rules(p, p->ipt4);
    if (err == MT_OK) { err = insert_rules(p, p->ipt6); }
    if (err != MT_OK) {
        delete_rules(p, p->ipt4);
        delete_rules(p, p->ipt6);
        return err;
    }
    p->enabled = true;
    return MT_OK;
}

mt_err_t mt_port_remap_disable(mt_port_remap_t *p) {
    if (!p->enabled) { return MT_OK; }
    p->enabled = false;

    mt_err_t e1 = delete_rules(p, p->ipt4);
    mt_err_t e2 = delete_rules(p, p->ipt6);
    return e1 != MT_OK ? e1 : e2;
}
