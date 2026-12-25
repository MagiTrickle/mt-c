/* Production proxy/remap/group routing fixture, only in a disposable network
 * namespace. dnsproxy.py owns the topology and independently probes packets. */
#include "magitrickle/dnsproxy.h"
#include "magitrickle/ipset_to_link.h"
#include "magitrickle/keenetic_policy.h"
#include "magitrickle/log.h"
#include "magitrickle/port_remap.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

#ifndef MT_ENTWARE_KN
#error "Build this fixture with ENTWARE_KN=1 to exercise policy isolation"
#endif

struct fixture {
    mt_loop_t *loop;
    mt_dnsproxy_t *proxy;
    mt_port_remap_t *remap;
    mt_ipset_t *destinations;
    mt_ipset_to_link_t *routing;
    mt_rtnl_t *rtnl;
    mt_ipt_t *ipt4, *ipt6;
    mt_kn_policy_scope_t policy;
    unsigned seen[65536];
    bool failed;
};

/* Fail exactly the first IPv6 restore of an enable operation, after IPv4 has
 * committed. All subsequent restores execute against the real kernel, so the
 * test checks actual cleanup of the partially installed interception graph. */
static bool fail_ipv6_restore;
static mt_ipt_executable_ops_t ipv6_ops;
static mt_err_t (*real_ipv6_restore)(mt_ipt_executable_t *, const uint8_t *, size_t);
static mt_err_t restore_ipv6(mt_ipt_executable_t *exe, const uint8_t *data, size_t len)
{
    if (fail_ipv6_restore) { fail_ipv6_restore = false; return MT_ERR_SYS; }
    return real_ipv6_restore(exe, data, len);
}

static void observed(const mt_dns_msg_t *msg, const char *client, const char *network, void *ud)
{
    (void)client; (void)network;
    struct fixture *f = ud;
    f->seen[msg->id]++;
}

static mt_err_t rebuild(struct fixture *f)
{
    mt_err_t err = mt_kn_policy_prepare(&f->policy, f->ipt4);
    if (err == MT_OK) { err = mt_kn_policy_prepare(&f->policy, f->ipt6); }
    if (err == MT_OK) { err = mt_port_remap_prepare_iptables(f->remap); }
    if (err == MT_OK) { err = mt_ipset_to_link_prepare_iptables(f->routing); }
    if (err == MT_OK) { err = mt_ipt_commit(f->ipt4); }
    if (err == MT_OK) { err = mt_ipt_commit(f->ipt6); }
    return err;
}

static mt_err_t start(struct fixture *f)
{
    mt_err_t err = mt_port_remap_enable(f->remap);
    if (err == MT_OK) { err = mt_ipset_to_link_enable(f->routing); }
    return err;
}

static mt_err_t stop(struct fixture *f)
{
    mt_err_t first = f->routing ? mt_ipset_to_link_disable(f->routing) : MT_OK;
    mt_err_t next = f->remap ? mt_port_remap_disable(f->remap) : MT_OK;
    return first != MT_OK ? first : next;
}

static void control(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)events;
    struct fixture *f = ud;
    char command[128];
    ssize_t count = read(fd, command, sizeof(command) - 1u);
    if (count <= 0) { mt_loop_stop(loop); return; }
    command[count] = 0; command[strcspn(command, "\r\n")] = 0;
    mt_err_t err = MT_OK;
    if (!strcmp(command, "rebuild")) { err = rebuild(f); }
    else if (!strcmp(command, "stop")) { err = stop(f); }
    else if (!strcmp(command, "start")) { err = start(f); }
    else if (!strcmp(command, "fail-start")) {
        fail_ipv6_restore = true;
        mt_err_t failure = mt_port_remap_enable(f->remap);
        if (failure == MT_OK || fail_ipv6_restore) { err = MT_ERR_STATE; }
    } else if (!strncmp(command, "policy ", 7)) {
        f->policy.config.mode = MT_KN_POLICY_INCLUDE;
        f->policy.resolution = MT_KN_POLICY_RESOLVED;
        f->policy.mark = 0x42;
        if (!strcmp(command + 7, "all")) {
            f->policy.config.mode = MT_KN_POLICY_EXCLUDE;
            f->policy.resolution = MT_KN_POLICY_ABSENT;
        } else if (!strcmp(command + 7, "exclude")) { f->policy.config.mode = MT_KN_POLICY_EXCLUDE; }
        else if (!strcmp(command + 7, "unknown")) { f->policy.resolution = MT_KN_POLICY_UNKNOWN; }
        else if (strcmp(command + 7, "include")) { err = MT_ERR_INVAL; }
        if (err == MT_OK) { err = rebuild(f); }
    } else if (!strncmp(command, "seen ", 5)) {
        unsigned long ident = strtoul(command + 5, NULL, 10);
        if (ident > 65535u) { err = MT_ERR_INVAL; }
        else { printf("seen %lu %u\n", ident, f->seen[ident]); fflush(stdout); return; }
    } else if (!strcmp(command, "quit")) { mt_loop_stop(loop); }
    else { err = MT_ERR_INVAL; }
    printf("%s %s\n", command, mt_err_str(err)); fflush(stdout);
    if (err != MT_OK) { f->failed = true; mt_loop_stop(loop); }
}

static mt_err_t prepare_engine(mt_ipt_t *ipt)
{
    const char *tables[] = {"filter", "mangle", "nat", "nat"};
    const char *chains[] = {"FORWARD", "PREROUTING", "PREROUTING", "POSTROUTING"};
    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        mt_err_t err = mt_ipt_register_chain_patch(ipt, tables[i], chains[i]);
        if (err != MT_OK) { return err; }
    }
    return MT_OK;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "4") && strcmp(argv[1], "6"))) { return 2; }
    bool upstream6 = !strcmp(argv[1], "6");
    const char *upstream = upstream6 ? "fd42:1::53" : "192.0.2.53";
    mt_log_set_fd(STDERR_FILENO);
    struct fixture *f = calloc(1, sizeof(*f));
    if (!f) { return 1; }
    mt_err_t err = mt_loop_create(&f->loop);
    mt_dnsproxy_config_t config = {
        .listen_addr = "[::]", .listen_port = 3553,
        .upstream_addr = upstream, .upstream_port = 5353,
        .timeout_ms = 2000, .max_concurrent = 32, .max_idle_conns = 4,
        .disable_fake_ptr = true, .disable_drop_aaaa = true,
    };
    if (err == MT_OK) { err = mt_dnsproxy_create(&config, f->loop, observed, f, &f->proxy); }
    if (err == MT_OK) { err = mt_dnsproxy_start(f->proxy); }
    if (err == MT_OK) {
        mt_ipt_executable_t *exe6 = mt_ipt_executable_real_new(MT_IPT_PROTO_IPV6);
        if (!exe6) { err = MT_ERR_NOMEM; }
        else {
            ipv6_ops = *exe6->ops; real_ipv6_restore = ipv6_ops.restore;
            ipv6_ops.restore = restore_ipv6; exe6->ops = &ipv6_ops;
            f->ipt6 = mt_ipt_new(exe6);
        }
        f->ipt4 = mt_ipt_new(mt_ipt_executable_real_new(MT_IPT_PROTO_IPV4));
        f->rtnl = mt_rtnl_open();
        f->destinations = mt_ipset_new(mt_ipset_nl_real_new(), "mt_dnsproxy_test");
        if (!f->ipt4 || !f->ipt6 || !f->rtnl || !f->destinations) { err = MT_ERR_NOMEM; }
    }
    if (err == MT_OK) { err = prepare_engine(f->ipt4); }
    if (err == MT_OK) { err = prepare_engine(f->ipt6); }
    mt_kn_policy_config_t policy = {.enabled = true, .mode = MT_KN_POLICY_EXCLUDE, .policy_id = "test-policy"};
    if (err == MT_OK) { err = mt_kn_policy_scope_init(&f->policy, &policy, "MT_"); }
    f->policy.resolution = MT_KN_POLICY_ABSENT; /* configured exclude of absent policy = all */
    if (err == MT_OK) { err = mt_kn_policy_prepare(&f->policy, f->ipt4); }
    if (err == MT_OK) { err = mt_kn_policy_prepare(&f->policy, f->ipt6); }
    if (err == MT_OK) { err = mt_ipset_enable(f->destinations); }
    if (err == MT_OK) {
        mt_ipv4_subnet_t address4 = {.cidr = 32};
        mt_ipv6_subnet_t address6 = {.cidr = 128};
        if (inet_pton(AF_INET, "198.51.100.53", address4.addr) != 1 ||
            inet_pton(AF_INET6, "fd42:2::53", address6.addr) != 1) { err = MT_ERR_INVAL; }
        if (err == MT_OK) { err = mt_ipset_add4(f->destinations, address4, NULL); }
        if (err == MT_OK) { err = mt_ipset_add6(f->destinations, address6, NULL); }
    }
    if (err == MT_OK) {
        mt_remap_addr_t addresses[2] = {{.family = AF_INET, .iplen = 4}, {.family = AF_INET6, .iplen = 16}};
        (void)inet_pton(AF_INET, "192.0.2.1", addresses[0].ip);
        (void)inet_pton(AF_INET6, "fd42:1::1", addresses[1].ip);
        f->remap = mt_port_remap_new("MT_", 53, 3553, addresses, 2, f->ipt4, f->ipt6);
        f->routing = mt_ipset_to_link_new("MT_proxyroute", "blackhole", f->destinations,
                                         f->ipt4, f->ipt6, f->rtnl, UINT32_C(0x4d616769));
        if (!f->remap || !f->routing) { err = MT_ERR_NOMEM; }
    }
    if (err == MT_OK) {
        const char *links[] = {"mt-p-lan", "lo"};
        const char *excluded[] = {"192.0.2.60", "192.0.2.128/25", "fd42:1::60", "fd42:1::100/120"};
        mt_remap_addr_t resolver = {.family = upstream6 ? AF_INET6 : AF_INET, .iplen = upstream6 ? 16 : 4};
        (void)inet_pton(resolver.family, upstream, resolver.ip);
        err = mt_port_remap_intercept_all(f->remap, links, 2, excluded, 4, &resolver);
        mt_port_remap_set_policy(f->remap, &f->policy);
        mt_ipset_to_link_set_policy(f->routing, &f->policy);
        mt_ipset_to_link_set_dns_remap(f->routing, f->remap);
    }
    if (err == MT_OK) { err = start(f); }
    if (err == MT_OK) { err = mt_loop_add_fd(f->loop, STDIN_FILENO, EPOLLIN, control, f); }
    if (err == MT_OK) {
        puts("ready"); fflush(stdout);
        err = mt_loop_run(f->loop);
    }
    if (err != MT_OK) { fprintf(stderr, "fixture failed: %s\n", mt_err_str(err)); }
    mt_err_t cleanup = stop(f);
    mt_ipset_to_link_free(f->routing); mt_port_remap_free(f->remap);
    mt_err_t sets = f->destinations ? mt_ipset_disable(f->destinations) : MT_OK;
    mt_ipset_free(f->destinations); mt_rtnl_close(f->rtnl);
    mt_ipt_free(f->ipt4); mt_ipt_free(f->ipt6);
    mt_dnsproxy_destroy(f->proxy); mt_loop_destroy(f->loop);
    bool bad = f->failed || err != MT_OK || cleanup != MT_OK || sets != MT_OK;
    free(f); return bad ? 1 : 0;
}
