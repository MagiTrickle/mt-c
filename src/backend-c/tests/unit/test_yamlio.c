#include "greatest.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "magitrickle/file_input.h"

#include "magitrickle/yamlio.h"
#include "magitrickle/version.h"

static mt_err_t load_str(mt_config_t *cfg, const char *doc)
{
    return mt_config_load_buffer(cfg, doc, strlen(doc));
}

TEST version_gate(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_STATE, load_str(&cfg, "configVersion: 1.0.0\n"));
    mt_config_clear(&cfg);

    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_STATE, load_str(&cfg, "app: {}\n"));
    mt_config_clear(&cfg);

    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\n"));
    mt_config_clear(&cfg);
    PASS();
}

TEST overlay_and_defaults(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "app:\n"
        "  dnsProxy:\n"
        "    host:\n"
        "      port: 5353\n"
        "  logLevel: debug\n";
    ASSERT_EQ(MT_OK, load_str(&cfg, doc));
    ASSERT_EQ(5353, cfg.app.dns_proxy.host.port);
    /* untouched defaults stay */
    ASSERT_STR_EQ("[::]", cfg.app.dns_proxy.host.address);
    ASSERT_STR_EQ("127.0.0.1", cfg.app.dns_proxy.upstream.address);
    ASSERT_EQ(53, cfg.app.dns_proxy.upstream.port);
    ASSERT_EQ(MT_DNS_MODE_PROXY, cfg.app.dns_proxy.mode);
    ASSERT_EQ(3553, cfg.app.dns_proxy.nfqueue.queue_num);
    ASSERT_STR_EQ("debug", cfg.app.log_level);
    ASSERT_EQ(5000 * MT_DURATION_MS, cfg.app.dns_proxy.timeout);
    mt_config_clear(&cfg);
    PASS();
}

TEST dns_transport_roundtrip_and_legacy_overlay(void)
{
    const uint16_t queues[] = {0, 3553, UINT16_MAX};
    for (size_t i = 0; i < sizeof(queues) / sizeof(queues[0]); i++) {
        mt_config_t cfg, restored;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        char doc[256];
        snprintf(doc, sizeof(doc), "configVersion: 0.7.0\napp:\n  dnsProxy:\n    mode: nfqueue\n    nfqueue: {queueNum: %u}\n", queues[i]);
        ASSERT_EQ(MT_OK, load_str(&cfg, doc));
        ASSERT_EQ(MT_DNS_MODE_NFQUEUE, cfg.app.dns_proxy.mode);
        ASSERT_EQ(queues[i], cfg.app.dns_proxy.nfqueue.queue_num);
        mt_app_config_t clone;
        ASSERT_EQ(MT_OK, mt_app_config_clone(&clone, &cfg.app));
        ASSERT_EQ(MT_DNS_MODE_NFQUEUE, clone.dns_proxy.mode);
        ASSERT_EQ(queues[i], clone.dns_proxy.nfqueue.queue_num);
        ASSERT(clone.dns_proxy.upstream.address != cfg.app.dns_proxy.upstream.address);
        mt_app_config_clear(&clone);
        /* SIGHUP's legacy overlay must not implicitly switch back to proxy. */
        ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {timeout: 2s}}\n"));
        ASSERT_EQ(MT_DNS_MODE_NFQUEUE, cfg.app.dns_proxy.mode);
        ASSERT_EQ(queues[i], cfg.app.dns_proxy.nfqueue.queue_num);
        char *saved = NULL; size_t length = 0;
        ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.99.0", &saved, &length));
        ASSERT(strstr(saved, "mode: nfqueue\n"));
        ASSERT(strstr(saved, "nfqueue:\n"));
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&restored));
        ASSERT_EQ(MT_OK, mt_config_load_buffer(&restored, saved, length));
        ASSERT_EQ(MT_DNS_MODE_NFQUEUE, restored.app.dns_proxy.mode);
        ASSERT_EQ(queues[i], restored.app.dns_proxy.nfqueue.queue_num);
        free(saved); mt_config_clear(&restored);
        ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {mode: proxy}}\n"));
        ASSERT_EQ(MT_DNS_MODE_PROXY, cfg.app.dns_proxy.mode);
        ASSERT_EQ(queues[i], cfg.app.dns_proxy.nfqueue.queue_num);
        ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.99.0", &saved, &length));
        ASSERT(strstr(saved, "    mode: proxy\n") == NULL);
        ASSERT(strstr(saved, "    mode: nfqueue\n") == NULL);
        ASSERT_EQ(queues[i] != 3553, strstr(saved, "queueNum:") != NULL);
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&restored));
        ASSERT_EQ(MT_OK, mt_config_load_buffer(&restored, saved, length));
        ASSERT_EQ(MT_DNS_MODE_PROXY, restored.app.dns_proxy.mode);
        ASSERT_EQ(queues[i], restored.app.dns_proxy.nfqueue.queue_num);
        free(saved); mt_config_clear(&restored); mt_config_clear(&cfg);
    }
    PASS();
}

TEST invalid_dns_transport_is_rejected_before_app_overlay(void)
{
    const char *invalid[] = {
        "    mode: auto\n", "    mode: NFQUEUE\n", "    mode: null\n",
        "    mode: ''\n", "    mode: true\n", "    mode: 0\n", "    mode: {}\n",
        "    mode: proxy\n    mode: nfqueue\n", "    nfqueue: null\n",
        "    nfqueue: []\n", "    nfqueue: 3553\n",
        "    nfqueue: {}\n    nfqueue: {queueNum: 1}\n",
        "    nfqueue: {queueNum: null}\n", "    nfqueue: {queueNum: '0'}\n",
        "    nfqueue: {queueNum: -1}\n", "    nfqueue: {queueNum: 65536}\n",
        "    nfqueue: {queueNum: 0.5}\n", "    nfqueue: {queueNum: 1.0}\n",
        "    nfqueue: {queueNum: true}\n", "    nfqueue: {queueNum: []}\n",
        "    nfqueue: {queueNum: 0, queueNum: 1}\n",
        "    mode: proxy\n    nfqueue: {queueNum: -1}\n",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        cfg.app.dns_proxy.mode = MT_DNS_MODE_NFQUEUE;
        cfg.app.dns_proxy.nfqueue.queue_num = 42;
        char doc[512];
        snprintf(doc, sizeof(doc), "configVersion: 0.7.0\napp:\n  httpWeb: {enabled: false}\n  dnsProxy:\n%s", invalid[i]);
        ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
        ASSERT(cfg.app.http_web.enabled);
        ASSERT_EQ(MT_DNS_MODE_NFQUEUE, cfg.app.dns_proxy.mode);
        ASSERT_EQ(42, cfg.app.dns_proxy.nfqueue.queue_num);
        mt_config_clear(&cfg);
    }
    PASS();
}

TEST dns_interception_roundtrip_canonicalization_and_legacy_overlay(void)
{
    mt_config_t cfg, loaded;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_FALSE(cfg.app.dns_proxy.intercept_all);
    ASSERT_EQ(0u, cfg.app.dns_proxy.n_intercept_exclude);
    const char *doc = "configVersion: 0.7.0\napp:\n  dnsProxy:\n"
        "    interceptAll: true\n"
        "    interceptExclude: [2001:0DB8::abcd/64, 192.0.2.129/24, 192.0.2.2/32, '2001:db8::/64', 192.0.2.2]\n";
    ASSERT_EQ(MT_OK, load_str(&cfg, doc));
    ASSERT(cfg.app.dns_proxy.intercept_all);
    ASSERT_EQ(3u, cfg.app.dns_proxy.n_intercept_exclude);
    ASSERT_STR_EQ("192.0.2.0/24", cfg.app.dns_proxy.intercept_exclude[0]);
    ASSERT_STR_EQ("192.0.2.2", cfg.app.dns_proxy.intercept_exclude[1]);
    ASSERT_STR_EQ("2001:db8::/64", cfg.app.dns_proxy.intercept_exclude[2]);
    mt_app_config_t copy;
    ASSERT_EQ(MT_OK, mt_app_config_clone(&copy, &cfg.app));
    ASSERT(copy.dns_proxy.intercept_exclude != cfg.app.dns_proxy.intercept_exclude);
    ASSERT(copy.dns_proxy.intercept_exclude[0] != cfg.app.dns_proxy.intercept_exclude[0]);
    mt_app_config_clear(&cfg.app);
    cfg.app = copy;
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {timeout: 2s}}\n"));
    ASSERT(cfg.app.dns_proxy.intercept_all);
    ASSERT_EQ(3u, cfg.app.dns_proxy.n_intercept_exclude);
    char *saved = NULL; size_t length = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.99.0", &saved, &length));
    ASSERT(strstr(saved, "interceptAll: true\n"));
    ASSERT(strstr(saved, "interceptExclude:\n"));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&loaded, saved, length));
    ASSERT(loaded.app.dns_proxy.intercept_all);
    ASSERT_EQ(3u, loaded.app.dns_proxy.n_intercept_exclude);
    ASSERT_STR_EQ("192.0.2.0/24", loaded.app.dns_proxy.intercept_exclude[0]);
    free(saved); mt_config_clear(&loaded);
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {interceptAll: false, interceptExclude: []}}\n"));
    ASSERT_FALSE(cfg.app.dns_proxy.intercept_all);
    ASSERT_EQ(0u, cfg.app.dns_proxy.n_intercept_exclude);
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.99.0", &saved, &length));
    ASSERT(!strstr(saved, "interceptAll:")); ASSERT(!strstr(saved, "interceptExclude:"));
    free(saved); mt_config_clear(&cfg); PASS();
}

TEST invalid_dns_interception_preserves_app_before_overlay(void)
{
    const char *invalid[] = {
        "interceptAll: null", "interceptAll: 1", "interceptAll: 'true'",
        "interceptAll: []", "interceptAll: true, interceptAll: false",
        "interceptExclude: null", "interceptExclude: 192.0.2.2", "interceptExclude: {}",
        "interceptExclude: [true]", "interceptExclude: [123]", "interceptExclude: ['']",
        "interceptExclude: [example.org]", "interceptExclude: [192.0.2.1/33]",
        "interceptExclude: ['2001:db8::/129']", "interceptExclude: ['fe80::1%br0']",
        "interceptExclude: ['[::1]']", "interceptExclude: [' 192.0.2.2']",
        "interceptExclude: [192.0.2.0/024]", "interceptExclude: ['192.0.2.1/+24']",
        "interceptExclude: ['192.0.2.1/24/1']", "interceptExclude: ['192.0.2.1/999999999999999999999999999999999999']",
        "interceptExclude: [\"192.0.2.1\\0garbage\"]",
        "interceptExclude: [], interceptExclude: []",
        "interceptAll: true, host: {address: 127.0.0.1}",
        "interceptAll: true, host: {address: 0.0.0.0}",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        char doc[1024];
        snprintf(doc, sizeof(doc), "configVersion: 0.7.0\napp: {logLevel: debug, dnsProxy: {%s}}\n", invalid[i]);
        ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
        ASSERT_STR_EQ("info", cfg.app.log_level);
        ASSERT_FALSE(cfg.app.dns_proxy.intercept_all);
        ASSERT_EQ(0u, cfg.app.dns_proxy.n_intercept_exclude);
        ASSERT_STR_EQ("[::]", cfg.app.dns_proxy.host.address);
        mt_config_clear(&cfg);
    }
    mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    char doc[4096]; size_t used = (size_t)snprintf(doc, sizeof(doc), "configVersion: 0.7.0\napp: {dnsProxy: {interceptExclude: [");
    for (size_t i = 0; i < MT_DNS_INTERCEPT_EXCLUDE_MAX + 1u; i++) {
        used += (size_t)snprintf(doc + used, sizeof(doc) - used, "%s192.0.2.1", i ? "," : "");
    }
    (void)snprintf(doc + used, sizeof(doc) - used, "]}}\n");
    ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
    ASSERT_EQ(0u, cfg.app.dns_proxy.n_intercept_exclude);
    mt_config_clear(&cfg); PASS();
}

TEST dns_interception_dormant_settings_and_listener_compatibility(void)
{
    mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {mode: nfqueue, interceptAll: true, host: {address: 127.0.0.1}}}\n"));
    ASSERT(cfg.app.dns_proxy.intercept_all);
    ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {mode: proxy}}\n"));
    ASSERT_EQ(MT_DNS_MODE_NFQUEUE, cfg.app.dns_proxy.mode);
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {mode: proxy, disableRemap53: true}}\n"));
    ASSERT(cfg.app.dns_proxy.intercept_all); ASSERT(cfg.app.dns_proxy.disable_remap53);
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {disableRemap53: false, host: {address: 0.0.0.0}}, netfilter: {disableIPv6: true}}\n"));
    ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, "configVersion: 0.7.0\napp: {netfilter: {disableIPv6: false}}\n"));
    ASSERT(cfg.app.netfilter.disable_ipv6);
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {dnsProxy: {host: {address: '::'}}, netfilter: {disableIPv6: false}}\n"));
    ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, "configVersion: 0.7.0\napp: {link: []}\n"));
    ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, "configVersion: 0.7.0\napp: {link: ['br+']}\n"));
    ASSERT_STR_EQ("br0", cfg.app.link[0]);
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.7.0\napp: {link: ['vlan0.10', 'br-guest'], dnsProxy: {interceptAll: true}}\n"));
    mt_config_clear(&cfg);
    char normalized[MT_DNS_INTERCEPT_SOURCE_MAX + 1u];
    const struct { const char *source, *expected; } sources[] = {
        {"192.0.2.129/0", "0.0.0.0/0"}, {"2001:DB8::AB/128", "2001:db8::ab"},
        {"2001:db8::1/0", "::/0"}, {"::FFFF:192.0.2.1/128", "::ffff:192.0.2.1"},
        {"192.0.2.129/25", "192.0.2.128/25"}, {"2001:db8:ffff::1/33", "2001:db8:8000::/33"},
        {"::192.0.2.1", "::c000:201"}, {"::c000:201", "::c000:201"},
        {"::192.0.2.129/121", "::c000:280/121"}, {"::0.0.0.2", "::2"},
    };
    for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++) {
        ASSERT_EQ(MT_OK, mt_dns_intercept_source_normalize(sources[i].source, normalized));
        ASSERT_STR_EQ(sources[i].expected, normalized);
    }
    PASS();
}

TEST legacy_duration_normalization(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "app:\n"
        "  dnsProxy:\n"
        "    timeout: 5000\n" /* bare int ns -> < 1ms -> treated as ms */
        "  netfilter:\n"
        "    ipset:\n"
        "      additionalTTL: 3600\n"; /* < 1s -> treated as s */
    ASSERT_EQ(MT_OK, load_str(&cfg, doc));
    ASSERT_EQ(5000 * MT_DURATION_MS, cfg.app.dns_proxy.timeout);
    ASSERT_EQ(3600 * MT_DURATION_SEC, cfg.app.netfilter.ipset.additional_ttl);
    mt_config_clear(&cfg);
    PASS();
}

TEST absent_enable_is_false_and_color_normalized(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: G\n"
        "    color: '#AABBCC'\n"
        "    rules:\n"
        "      - id: 6f34ee91\n"
        "        type: domain\n"
        "        rule: example.com\n";
    ASSERT_EQ(MT_OK, load_str(&cfg, doc));
    ASSERT_EQ(1u, (unsigned)cfg.n_groups);
    ASSERT_FALSE(cfg.groups[0]->enable);          /* absent -> false */
    ASSERT_STR_EQ("#aabbcc", cfg.groups[0]->color); /* lowercased */
    ASSERT_FALSE(cfg.groups[0]->rules[0]->enable);
    mt_config_clear(&cfg);

    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc2 =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    color: banana\n";
    ASSERT_EQ(MT_OK, load_str(&cfg, doc2));
    ASSERT_STR_EQ("#ffffff", cfg.groups[0]->color);
    mt_config_clear(&cfg);
    PASS();
}

TEST duplicate_ids_fail(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "  - id: d663876a\n";
    ASSERT_EQ(MT_ERR_EXIST, load_str(&cfg, doc));
    mt_config_clear(&cfg);
    PASS();
}

/* Cross-source IDs must be unique even if priorities differ or neither
 * route is enabled. Otherwise ipset and chain identities alias. */
TEST cross_source_ids_rejected_in_yaml(void)
{
    mt_config_t cfg;
    /* Regress the exact bug: identical source IDs and numeric priorities. */
    const char *collision =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: aabbccdd\n"
        "    priority: 300\n"
        "subscriptions:\n"
        "  - id: aabbccdd\n"
        "    priority: 300\n";
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_EXIST, load_str(&cfg, collision));
    mt_config_clear(&cfg);

    const char *distinct =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: aabbccdd\n"
        "    priority: 300\n"
        "subscriptions:\n"
        "  - id: 11223344\n"
        "    priority: 300\n";
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, load_str(&cfg, distinct));
    ASSERT_EQ(MT_OK, mt_config_check_route_id_collisions(&cfg));
    ASSERT_EQ(1u, cfg.n_groups);
    ASSERT_EQ(1u, cfg.n_subscriptions);
    mt_config_clear(&cfg);
    PASS();
}

TEST type_mismatch_fails(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.7.0\napp:\n  httpWeb:\n"
                             "    enabled: 1\n"));
    mt_config_clear(&cfg);

    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.7.0\napp:\n  httpWeb:\n"
                             "    host:\n      port: \"8080\"\n"));
    mt_config_clear(&cfg);

    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_INVAL,
              load_str(&cfg, "configVersion: 0.7.0\napp:\n  httpWeb:\n"
                             "    host:\n      port: 70000\n"));
    mt_config_clear(&cfg);
    PASS();
}

TEST corrupt_yaml_fails(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_PROTO, load_str(&cfg, "a: [unclosed\n  b: }{"));
    mt_config_clear(&cfg);
    PASS();
}

TEST save_shape_matches_committed_fixture(void)
{
    /* The Phase 1 Go fixture plus the intentionally added priority field. */
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: d663876a\n"
        "    name: Example\n"
        "    color: '#ffffff'\n"
        "    interface: nwg0\n"
        "    enable: false\n"
        "    rules:\n"
        "      - id: 6f34ee91\n"
        "        name: Wildcard Example\n"
        "        type: wildcard\n"
        "        rule: '*wildcard.example.com'\n"
        "        enable: true\n"
        "subscriptions: []\n";
    ASSERT_EQ(MT_OK, load_str(&cfg, doc));

    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.99.0", &out, &out_len));

    const char *want =
        "configVersion: 0.99.0\n"
        "app:\n"
        "  httpWeb:\n"
        "    enabled: true\n"
        "    auth:\n"
        "      enabled: false\n"
        "    host:\n"
        "      address: '[::]'\n"
        "      port: 8080\n"
        "    skin: default\n"
        "  dnsProxy:\n"
        "    host:\n"
        "      address: '[::]'\n"
        "      port: 3553\n"
        "    upstream:\n"
        "      address: 127.0.0.1\n"
        "      port: 53\n"
        "    disableRemap53: false\n"
        "    disableFakePTR: false\n"
        "    disableDropAAAA: false\n"
        "    maxIdleConns: 10\n"
        "    maxConcurrent: 100\n"
        "    timeout: 5s\n"
        "  netfilter:\n"
        "    iptables:\n"
        "      chainPrefix: MT_\n"
        "    ipset:\n"
        "      tablePrefix: mt_\n"
        "      additionalTTL: 1h0m0s\n"
        "    disableIPv4: false\n"
        "    disableIPv6: false\n"
        "    startMarkTableIndex: 1298229097\n"
#ifdef MT_ENTWARE_KN
        "  keeneticPolicy:\n"
        "    enabled: false\n"
        "    policyId: \"\"\n"
        "    mode: include\n"
#endif
        "  link:\n"
        "  - br0\n"
        "  showAllInterfaces: false\n"
        "  logLevel: info\n"
        "groups:\n"
        "- id: d663876a\n"
        "  name: Example\n"
        "  color: '#ffffff'\n"
        "  interface: nwg0\n"
        "  enable: false\n"
        "  priority: 300\n"
        "  rules:\n"
        "  - id: 6f34ee91\n"
        "    name: Wildcard Example\n"
        "    type: wildcard\n"
        "    rule: '*wildcard.example.com'\n"
        "    enable: true\n"
        "subscriptions: []\n";
    ASSERT_STR_EQ(want, out);
    free(out);

    /* The production YAML version is independent of the application version.
     * A supported old config must roundtrip with the canonical writer version. */
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, MT_CONFIG_VERSION, &out, &out_len));
    ASSERT(strstr(out, "configVersion: 0.8.8\n") == out);
    mt_config_t restored;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&restored));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&restored, out, out_len));
    ASSERT_EQ(1u, restored.n_groups);
    ASSERT_EQ(1u, restored.groups[0]->n_rules);
    char *again = NULL;
    size_t again_len = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&restored, MT_CONFIG_VERSION, &again, &again_len));
    ASSERT_EQ(out_len, again_len);
    ASSERT_STR_EQ(out, again);
    free(again);
    free(out);
    mt_config_clear(&restored);

    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "999.999.999", &out, &out_len));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&restored));
    ASSERT_EQ(MT_ERR_STATE, mt_config_load_buffer(&restored, out, out_len));
    free(out);
    mt_config_clear(&restored);
    mt_config_clear(&cfg);
    PASS();
}

TEST quoted_id_shapes(void)
{
    /* digit-only and digits+e IDs must stay strings on save */
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "  - id: \"12345678\"\n"
        "  - id: 666e0000\n";
    ASSERT_EQ(MT_OK, load_str(&cfg, doc));
    char *out = NULL;
    size_t out_len = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.99.0", &out, &out_len));
    ASSERT(strstr(out, "- id: \"12345678\"\n") != NULL);
    ASSERT(strstr(out, "- id: \"666e0000\"\n") != NULL);
    free(out);
    mt_config_clear(&cfg);
    PASS();
}

TEST streamed_scalars_keep_yaml_types_and_quoted_text(void)
{
    static const char *const values[] = {"~", "Null", "null", "NULL", "nUlL", "true", "no", "007", ".inf", "<<"};
    for (size_t i = 0; i < sizeof(values) / sizeof(*values); i++) {
        mt_config_t cfg;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        char doc[256];
        snprintf(doc, sizeof(doc), "configVersion: 0.8\ngroups:\n- rules:\n"
                 "  - {id: abcd0001, rule: %s, enable: OFF}\n"
                 "  - {id: abcd0002, rule: '%s', enable: Y}\n", values[i], values[i]);
        ASSERT_EQ(MT_OK, load_str(&cfg, doc));
        mt_rule_t **rules = cfg.groups[0]->rules;
        ASSERT_STR_EQ(i < 4 ? "" : values[i], rules[0]->rule);
        ASSERT_STR_EQ(values[i], rules[1]->rule);
        ASSERT(!rules[0]->enable && rules[1]->enable);
        mt_config_clear(&cfg);
    }
    PASS();
}

TEST group_rule_type_and_text_do_not_truncate(void)
{
    const char *rows[] = {
        "type: \"domain\\0-list\", rule: exact",
        "type: domain, rule: \"left\\0extra\"",
        "type: \"namespace-list\\0extra\", rule: right",
        "type: domain-list, rule: \"left\\0extra\"",
        "\"type\\0extra\": domain, rule: exact",
        "type: &kind domain, rule: \"left\\0extra\"",
        "type: &kind domain, \"rule\\0extra\": exact",
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(*rows); i++) {
        char doc[192];
        snprintf(doc, sizeof(doc), "configVersion: 0.8\ngroups:\n- rules:\n"
                 "  - {id: abcd0001, %s}\n", rows[i]);
        mt_config_t cfg;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
        mt_config_clear(&cfg);
    }
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, "configVersion: 0.8\ngroups:\n- rules:\n"
              "  - {id: \"abcd0001\\0extra\", type: domain, rule: exact}\n"));
    mt_config_clear(&cfg);
    PASS();
}

TEST group_row_strings_follow_the_last_owner(void)
{
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.8\ngroups:\n- rules:\n"
              "  - {id: abcd0001, name: 'Фильтр', type: domain, rule: first.test, enable: true}\n"
              "  - {id: abcd0002, name: null, type: 'null', rule: ~}\n"));
    mt_group_t shared = {0};
    ASSERT_EQ(MT_OK, mt_group_share_rules(&shared, cfg.groups[0]));
    mt_config_clear(&cfg);
    ASSERT_EQ((size_t)2, shared.n_rules);
    mt_rule_t *r = shared.rules[0];
    ASSERT(r->inline_fields && r->enable);
    ASSERT_STR_EQ("Фильтр", r->name);
    ASSERT_STR_EQ("domain", r->type);
    ASSERT_STR_EQ("first.test", r->rule);
    ASSERT_STR_EQ("", shared.rules[1]->name);
    ASSERT_STR_EQ("null", shared.rules[1]->type);
    ASSERT_STR_EQ("", shared.rules[1]->rule);
    ASSERT_FALSE(shared.rules[1]->enable);
    mt_group_clear_rules(&shared);

    const char *keys[] = {"name", "type", "rule"};
    for (size_t i = 0; i < 3; i++) {
        char doc[160];
        snprintf(doc, sizeof(doc), "configVersion: 0.8\ngroups:\n- rules:\n"
                 "  - {id: abcd0001, %s: [bad]}\n", keys[i]);
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
        mt_config_clear(&cfg);
    }
    PASS();
}

TEST priority_defaults_boundaries_and_save_reload(void)
{
    mt_group_t *g = mt_group_new();
    mt_subscription_t *s = mt_subscription_new();
    ASSERT(g != NULL);
    ASSERT(s != NULL);
    ASSERT_EQ(MT_GROUP_DEFAULT_PRIORITY, g->priority);
    ASSERT_EQ(MT_SUBSCRIPTION_DEFAULT_PRIORITY, s->priority);
    mt_group_free(g);
    mt_subscription_free(s);

    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    const char *doc =
        "configVersion: 0.7.0\n"
        "groups:\n"
        "- {id: aaaa0001, name: legacy}\n"
        "- {id: aaaa0002, priority: 1}\n"
        "- {id: aaaa0003, priority: 999}\n"
        "subscriptions:\n"
        "- {id: bbbb0001, name: legacy}\n"
        "- {id: bbbb0002, priority: 1}\n"
        "- {id: bbbb0003, priority: 999}\n";
    ASSERT_EQ(MT_OK, load_str(&cfg, doc));
    ASSERT_EQ(3, cfg.n_groups);
    ASSERT_EQ(3, cfg.n_subscriptions);
    ASSERT_EQ(300, cfg.groups[0]->priority);
    ASSERT_EQ(1, cfg.groups[1]->priority);
    ASSERT_EQ(999, cfg.groups[2]->priority);
    ASSERT_EQ(100, cfg.subscriptions[0]->priority);
    ASSERT_EQ(1, cfg.subscriptions[1]->priority);
    ASSERT_EQ(999, cfg.subscriptions[2]->priority);

    char *saved = NULL;
    size_t size = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.99.0", &saved, &size));
    ASSERT(strstr(saved, "priority: 300\n") != NULL);
    ASSERT(strstr(saved, "priority: 100\n") != NULL);
    mt_config_t loaded;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    ASSERT_EQ(MT_OK, mt_config_load_buffer(&loaded, saved, size));
    ASSERT_EQ(cfg.n_groups, loaded.n_groups);
    ASSERT_EQ(cfg.n_subscriptions, loaded.n_subscriptions);
    for (size_t i = 0; i < cfg.n_groups; i++) {
        ASSERT_EQ(cfg.groups[i]->priority, loaded.groups[i]->priority);
    }
    for (size_t i = 0; i < cfg.n_subscriptions; i++) {
        ASSERT_EQ(cfg.subscriptions[i]->priority, loaded.subscriptions[i]->priority);
    }
    free(saved);
    mt_config_clear(&loaded);
    mt_config_clear(&cfg);
    PASS();
}

TEST invalid_priorities_preserve_config_before_any_overlay(void)
{
    const char *invalid[] = {
        "0", "-1", "1000", "1001", "65536", "1.5", "300.0", ".nan", ".inf",
        "18446744073709551616", "null", "~", "true", "'300'", "[]", "{}"
    };
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, load_str(&cfg,
        "configVersion: 0.7.0\n"
        "groups: [{id: aaaa0001, name: original-group, priority: 777}]\n"
        "subscriptions: [{id: bbbb0001, name: original-sub, priority: 222}]\n"));
    mt_group_t *original_group = cfg.groups[0];
    mt_subscription_t *original_sub = cfg.subscriptions[0];
    const char *collections[] = {"groups", "subscriptions"};
    for (size_t collection = 0; collection < 2; collection++) {
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            char doc[512];
            snprintf(doc, sizeof(doc),
                "configVersion: 0.7.0\napp: {logLevel: debug}\n"
                "%s:\n- {id: cccc0001, priority: 1}\n"
                "- {id: cccc0002, priority: %s}\n", collections[collection], invalid[i]);
            ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
            ASSERT_STR_EQ("info", cfg.app.log_level);
            ASSERT_EQ(1, cfg.n_groups);
            ASSERT_EQ(1, cfg.n_subscriptions);
            ASSERT(cfg.groups[0] == original_group);
            ASSERT(cfg.subscriptions[0] == original_sub);
            ASSERT_EQ(777, cfg.groups[0]->priority);
            ASSERT_EQ(222, cfg.subscriptions[0]->priority);
            ASSERT_STR_EQ("original-group", cfg.groups[0]->name);
            ASSERT_STR_EQ("original-sub", cfg.subscriptions[0]->name);
        }
    }
    ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg,
        "configVersion: 0.7.0\ngroups:\n"
        "- {id: aaaa0001, priority: 100, priority: 300}\n"));
    ASSERT(cfg.groups[0] == original_group);
    ASSERT(cfg.subscriptions[0] == original_sub);
    mt_config_clear(&cfg);
    PASS();
}

TEST priority_prevalidation_preserves_legacy_malformed_overlay_timing(void)
{
    const char *malformed[] = {
        "groups: 1\n", "groups: [1]\n",
        "subscriptions: 1\n", "subscriptions: [1]\n"
    };
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        mt_config_t cfg;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        char doc[128];
        snprintf(doc, sizeof(doc), "configVersion: 0.7.0\napp: {logLevel: debug}\n%s", malformed[i]);
        ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
        /* Without an explicit priority error, the historical loader applies
         * the app overlay before reporting a malformed collection or item. */
        ASSERT_STR_EQ("debug", cfg.app.log_level);
        mt_config_clear(&cfg);
    }
    PASS();
}

TEST subscription_download_interface_roundtrip_and_validation(void)
{
    const char *valid[] = {"", "lo", "nwg0", "eth0.10", "veth-1", "mt_missing0", "abcdefghijklmno"};
    for (size_t i = 0; i < sizeof(valid) / sizeof(*valid); i++) {
        mt_config_t cfg, loaded;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
        char doc[256];
        snprintf(doc, sizeof(doc), "configVersion: 0.8\nsubscriptions: [{id: aabbccdd, "
            "interface: blackhole, fetch_interface: '%s'}]\n", valid[i]);
        ASSERT_EQ(MT_OK, load_str(&cfg, doc));
        ASSERT_STR_EQ(valid[i], cfg.subscriptions[0]->fetch_iface);
        char *saved = NULL; size_t len = 0;
        ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.8", &saved, &len));
        ASSERT_EQ(i != 0, strstr(saved, "fetch_interface:") != NULL);
        ASSERT_EQ(MT_OK, mt_config_load_buffer(&loaded, saved, len));
        if (i) { ASSERT_STR_EQ(valid[i], loaded.subscriptions[0]->fetch_iface); }
        else { ASSERT(loaded.subscriptions[0]->fetch_iface == NULL); }
        ASSERT_STR_EQ("blackhole", loaded.subscriptions[0]->iface);
        free(saved); mt_config_clear(&loaded); mt_config_clear(&cfg);
    }
    const char *invalid[] = {"blackhole", "host!lo", ".", "..", "lo:1", "lo eth0", "abcdefghijklmnop", "../lo"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++) {
        mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        char doc[256];
        snprintf(doc, sizeof(doc), "configVersion: 0.8\nsubscriptions: [{id: aabbccdd, fetch_interface: '%s'}]\n", invalid[i]);
        ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
        mt_config_clear(&cfg);
    }
    const char *nul[] = {"\\0lo", "lo\\0bad"};
    for (size_t i = 0; i < sizeof(nul) / sizeof(*nul); i++) {
        mt_config_t cfg; ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        char doc[256];
        snprintf(doc, sizeof(doc), "configVersion: 0.8\nsubscriptions: [{id: aabbccdd, fetch_interface: \"%s\"}]\n", nul[i]);
        ASSERT_EQ(MT_ERR_INVAL, load_str(&cfg, doc));
        mt_config_clear(&cfg);
    }
    PASS();
}

TEST file_roundtrip_and_short_write_preserve_original(void)
{
    char dir[] = "/tmp/mt-yaml-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg, loaded;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&loaded));
    ASSERT_EQ(MT_ERR_NOENT, mt_config_load_file(&loaded, path));
    ASSERT_EQ(MT_ERR_IO, mt_config_load_file(&loaded, dir));
    ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.8\ngroups: [{id: aaaa0001, name: Test}]\n"));
    for (size_t i = 0; i < 600; i++) {
        mt_rule_t *r = mt_rule_new();
        ASSERT(r);
        r->id.b[0] = (uint8_t)(i >> 8);
        r->id.b[1] = (uint8_t)i;
        r->id.b[2] = 1;
        ASSERT_EQ(MT_OK, mt_strset(&r->rule, "large.example.test"));
        ASSERT_EQ(MT_OK, mt_strset(&r->type, "domain"));
        ASSERT_EQ(MT_OK, mt_group_add_rule(cfg.groups[0], r));
    }
    char *expected = NULL;
    size_t len = 0;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, MT_CONFIG_VERSION, &expected, &len));
    ASSERT(len > 32768);
    ASSERT_EQ(MT_OK, mt_config_save_file(&cfg, MT_CONFIG_VERSION, path));
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0600, st.st_mode & 0777);

    /* Allow the first emitter chunk, then fail in the middle of the next. */
    pid_t child = fork();
    ASSERT(child >= 0);
    if (!child) {
        struct rlimit limit = {20000, 20000};
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) { _exit(2); }
        cfg.groups[0]->enable = !cfg.groups[0]->enable;
        _exit(mt_config_save_file(&cfg, MT_CONFIG_VERSION, path) == MT_OK ? 1 : 0);
    }
    int status;
    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    FILE *file = fopen(path, "rb");
    ASSERT(file);
    char *actual = malloc(len);
    ASSERT(actual);
    ASSERT_EQ(len, fread(actual, 1, len, file));
    ASSERT_EQ(EOF, fgetc(file));
    ASSERT_EQ(0, fclose(file));
    ASSERT_MEM_EQ(expected, actual, len);
    ASSERT_EQ(MT_OK, mt_config_load_file(&loaded, path));
    ASSERT_EQ(1u, loaded.n_groups);
    ASSERT_EQ(600u, loaded.groups[0]->n_rules);
    ASSERT_STR_EQ("large.example.test", loaded.groups[0]->rules[599]->rule);
    free(actual);
    free(expected);
    mt_config_clear(&loaded);
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

/* A late anchor also exercises rewinding a file after rows have been decoded. */
TEST streamed_collections_match_the_document_loader(void)
{
    static const char input[] =
        "groups:\n"
        "- rules:\n"
        "  - {id: '00000001', name: legacy, rule: 'null', type: domain, enable: On}\n"
        "  - {id: '00000002', rule: null}\n"
        "  - {id: '00000003', extra: {list: [a, b]}, type: domain, rule: third.test}\n"
        "  - {id: '00000004', enable: yes, rule: '00123', type: domain}\n"
        "  name: First\n  id: abcd0001\n  priority: 999\n"
        "- {rules: [], name: Empty, id: abcd0002}\n"
        "subscriptions:\n"
        "- overrides: [{rule: sub.test, enable: false}]\n"
        "  rules: [{id: '00000005', type: domain, rule: sub.test, enable: true}]\n"
        "  id: abcd0003\n"
        "hosts:\n"
        "  subscriptions:\n"
        "  - overrides: [{rule: hidden.test, address: '192.0.2.1', enable: false}]\n"
        "    rules: [{id: '00000006', rule: 'ONE.test.', address: '2001:0DB8::1'}]\n"
        "    url: 'https://example.test/list'\n    id: abcd0004\n    name: Sub\n"
        "  groups:\n"
        "  - rules: [{id: '00000007', type: domain, rule: TWO.test, address: 192.0.2.1}]\n"
        "    name: Hosts\n    id: abcd0005\n"
        "configVersion: 0.8\n";
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, load_str(&cfg, input));
    ASSERT_EQ(2, cfg.n_groups);
    ASSERT_EQ(4, cfg.groups[0]->n_rules);
    ASSERT_STR_EQ("null", cfg.groups[0]->rules[0]->rule);
    ASSERT_STR_EQ("", cfg.groups[0]->rules[1]->rule);
    ASSERT_STR_EQ("", cfg.groups[0]->rules[1]->name);
    ASSERT(!cfg.groups[0]->rules[1]->enable);
    ASSERT_STR_EQ("00123", cfg.groups[0]->rules[3]->rule);
    ASSERT(cfg.groups[0]->rules[3]->enable);
    ASSERT_EQ(0, cfg.groups[1]->n_rules);
    ASSERT_EQ(1, cfg.subscriptions[0]->n_overrides);
    ASSERT(!cfg.subscriptions[0]->rules[0]->enable);
    ASSERT_STR_EQ("two.test", cfg.hosts.groups[0]->rules[0]->rule);
    ASSERT_STR_EQ("2001:db8::1", cfg.hosts.subscriptions[0]->rules[0]->address);
    ASSERT_EQ(1, cfg.hosts.subscriptions[0]->n_overrides);
    char *expected, *actual;
    size_t a, b;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.8", &expected, &a));
    mt_config_clear(&cfg);

    char path[] = "/tmp/mt-yaml-rows-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0);
    ASSERT(dprintf(fd, "%sother: &x {nested: 1}\ncopy: *x\n", input) > 0);
    ASSERT_EQ(0, close(fd));
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_file(&cfg, path));
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, "0.8", &actual, &b));
    ASSERT_EQ(a, b);
    ASSERT_STR_EQ(expected, actual);
    free(expected);
    free(actual);
    mt_config_clear(&cfg);
    PASS();
}

TEST streamed_rows_preserve_error_order_and_legacy_keys(void)
{
    const char *bad[] = {
        "groups: [{rules: [{id: bad}]}]\nother: [",
        "groups: [{rules: [{id: bad}], priority: 0}]\n",
        "subscriptions: [{rules: [1]}]\nconfigVersion: 1.0\n",
        "groups: [{rules: [{rule: bad, enable: 'true'}]}]\n",
        "subscriptions: [{rules: [], overrides: [{rule: a, enable: false}, {rule: a, enable: true}]}]\n",
        "hosts: {groups: [{id: abcd0001, name: G, rules: [{id: abcd0001, rule: a.test, address: 192.0.2.1}]}]}\n",
        "hosts: {subscriptions: [{name: S, url: 'https://x', rules: [], rules: []}]}\n"
    };
    const mt_err_t errors[] = { MT_ERR_PROTO, MT_ERR_INVAL, MT_ERR_STATE, MT_ERR_INVAL,
                                MT_ERR_EXIST, MT_ERR_EXIST, MT_ERR_INVAL };
    mt_config_t cfg;
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        char doc[512];
        snprintf(doc, sizeof(doc), "%sapp: {logLevel: debug}\n%s", i == 2 ? "" : "configVersion: 0.8\n", bad[i]);
        ASSERT_EQ(errors[i], load_str(&cfg, doc));
        ASSERT_STR_EQ(i == 3 || i == 4 ? "debug" : "info", cfg.app.log_level);
        mt_config_clear(&cfg);
    }
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, load_str(&cfg,
        "configVersion: 0.8\ngroups:\n"
        "- id: abcd0001\n  rules: [ &row {rule: a.test} ]\n  rules: []\n"
        "- id: abcd0002\n  rules: [*row]\n"));
    ASSERT_EQ(2, cfg.n_groups);
    ASSERT_EQ(1, cfg.groups[0]->n_rules);
    ASSERT_STR_EQ("a.test", cfg.groups[1]->rules[0]->rule);
    mt_config_clear(&cfg);
    PASS();
}

TEST offline_validation_preserves_runtime_overlay_compatibility(void)
{
    static const char *const cases[] = {
        "groups: []\n---\ngroups: [{id: abcd0001}]\n",
        "groups: []\n...\n---\ngroups: [\n",
        "groups: [{id: abcd0001, rules: [], rules: [{rule: lost.test}]}]\n",
        "subscriptions: [{id: abcd0001, overrides: [], overrides: [{rule: lost.test, enable: false}]}]\n",
        "app: {logLevel: info, logLevel: debug}\n",
        "app: {unknownSetting: true}\n"
    };
    char path[] = "/tmp/mt-yaml-offline-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0);
    ASSERT_EQ(0, close(fd));
    /* An anchor forces the legacy document loader. Both loaders must
     * reject the same ambiguous inputs only during offline operations. */
    for (unsigned alias = 0; alias < 2; alias++) {
        const char *prefix = alias ? "configVersion: &v 0.8\n" : "configVersion: 0.8\n";
        for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
            FILE *file = fopen(path, "wb");
            ASSERT(file);
            ASSERT(fprintf(file, "%s%s", prefix, cases[i]) > 0);
            ASSERT_EQ(0, fclose(file));
            mt_config_t cfg;
            ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
            ASSERT_EQ(MT_OK, mt_config_load_file(&cfg, path));
            mt_config_clear(&cfg);
            ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
            ASSERT(mt_config_load_offline(&cfg, path) != MT_OK);
            mt_config_clear(&cfg);
        }
    }
    ASSERT_EQ(0, unlink(path));
    PASS();
}

TEST compressed_file_preserves_rows_and_atomic_writes(void)
{
    char path[] = "/tmp/mt-yaml-gzip-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0);
    gzFile gz = gzdopen(fd, "wb");
    ASSERT(gz);
    ASSERT(gzputs(gz, "configVersion: 0.8\ngroups:\n- id: abcd0001\n  name: First\n  rules:\n") > 0);
    for (unsigned i = 1; i <= 1024; i++) {
        ASSERT(gzprintf(gz, "  - {id: '%08x', rule: h%u.test, type: domain, enable: true}\n", i, i) > 0);
    }
    ASSERT(gzputs(gz, "subscriptions:\n- id: abcd0002\n  name: Sub\n"
                      "  rules: [{id: '10000001', type: domain, rule: sub.test, enable: true}]\n"
                      "  overrides: [{rule: sub.test, enable: false}]\n"
                      "other: &x {nested: 1}\ncopy: *x\n") > 0);
    ASSERT_EQ(Z_OK, gzclose(gz));
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_file(&cfg, path));
    ASSERT_EQ(1024u, cfg.groups[0]->n_rules);
    ASSERT_STR_EQ("h1024.test", cfg.groups[0]->rules[1023]->rule);
    ASSERT_EQ(1u, cfg.subscriptions[0]->n_overrides);
    ASSERT_FALSE(cfg.subscriptions[0]->rules[0]->enable);
    cfg.groups[0]->rules[0]->enable = false;
    char *expected = NULL, *actual = NULL;
    size_t len, other;
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, MT_CONFIG_VERSION, &expected, &len));
    ASSERT_EQ(MT_OK, mt_config_save_file(&cfg, MT_CONFIG_VERSION, path));
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0600, st.st_mode & 0777);
    ASSERT(st.st_size > 16 && (size_t)st.st_size < len);
    gz = gzopen(path, "rb");
    ASSERT(gz && !gzdirect(gz));
    actual = malloc(len + 1);
    ASSERT(actual);
    ASSERT_EQ((int)len, gzread(gz, actual, (unsigned)len + 1));
    ASSERT_MEM_EQ(expected, actual, len);
    ASSERT_EQ(Z_OK, gzclose(gz));
    free(actual);

    /* A short write during gzclose must fail before rename. */
    pid_t child = fork();
    ASSERT(child >= 0);
    if (!child) {
        struct rlimit limit = {16, 16};
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) { _exit(2); }
        cfg.groups[0]->rules[0]->enable = true;
        _exit(mt_config_save_file(&cfg, MT_CONFIG_VERSION, path) == MT_OK ? 1 : 0);
    }
    int status;
    ASSERT_EQ(child, waitpid(child, &status, 0));
    ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    mt_config_clear(&cfg);
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    ASSERT_EQ(MT_OK, mt_config_load_file(&cfg, path));
    ASSERT_EQ(MT_OK, mt_config_save_buffer(&cfg, MT_CONFIG_VERSION, &actual, &other));
    ASSERT_EQ(len, other);
    ASSERT_MEM_EQ(expected, actual, len);
    free(expected);
    free(actual);
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(path));
    PASS();
}

TEST compressed_file_rejects_bad_trailers_before_overlay(void)
{
    char path[] = "/tmp/mt-yaml-footer-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0);
    gzFile gz = gzdopen(fd, "wb");
    ASSERT(gz);
    ASSERT(gzputs(gz, "configVersion: 0.8\ngroups: []\n...\n#") > 0);
    /* A valid YAML document can finish many reads before the gzip footer. */
    for (unsigned i = 0; i < 8192; i++) { ASSERT(gzputs(gz, "abcdefgh") > 0); }
    ASSERT_EQ(Z_OK, gzclose(gz));
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    for (unsigned i = 0; i < 3; i++) {
        FILE *file = fopen(path, "r+b");
        ASSERT(file);
        if (!i) {
            ASSERT_EQ(0, fseek(file, 0L, SEEK_END));
            ASSERT_EQ(0, fputc(0, file));
        } else if (i == 1) {
            ASSERT_EQ(0, ftruncate(fileno(file), st.st_size));
            ASSERT_EQ(0, fseek(file, -8L, SEEK_END));
            int c = fgetc(file);
            ASSERT(c >= 0);
            ASSERT_EQ(0, fseek(file, -1L, SEEK_CUR));
            ASSERT_EQ(c ^ 1, fputc(c ^ 1, file));
        } else {
            ASSERT_EQ(0, ftruncate(fileno(file), st.st_size - 8));
        }
        ASSERT_EQ(0, fclose(file));
        mt_config_t cfg;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
        ASSERT_EQ(MT_OK, load_str(&cfg, "configVersion: 0.8\ngroups: [{id: aaaa0001, name: Keep}]\n"));
        ASSERT_EQ(MT_ERR_PROTO, mt_config_load_file(&cfg, path));
        ASSERT_EQ(1u, cfg.n_groups);
        ASSERT_STR_EQ("Keep", cfg.groups[0]->name);
        mt_config_clear(&cfg);
    }
    ASSERT_EQ(0, unlink(path));
    PASS();
}

TEST compressed_input_limit_is_inclusive(void)
{
    char path[] = "/tmp/mt-yaml-limit-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0);
    gzFile gz = gzdopen(fd, "wb");
    ASSERT(gz);
    ASSERT_EQ(8, gzputs(gz, "abcdefgh"));
    ASSERT_EQ(Z_OK, gzclose(gz));
    for (size_t limit = 7; limit <= 8; limit++) {
        FILE *file = fopen(path, "rb");
        ASSERT(file);
        mt_file_input_t input;
        ASSERT_EQ(MT_OK, mt_file_input_begin(&input, file, limit));
        unsigned char buf[4];
        size_t got;
        ASSERT_EQ(MT_OK, mt_file_input_read(&input, buf, sizeof(buf), &got));
        ASSERT_EQ(4u, got);
        ASSERT_MEM_EQ("abcd", buf, 4);
        ASSERT_EQ(limit == 8 ? MT_OK : MT_ERR_LIMIT, mt_file_input_finish(&input, true));
        ASSERT_EQ(0, fclose(file));
    }
    ASSERT_EQ(0, unlink(path));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(file_roundtrip_and_short_write_preserve_original);
    RUN_TEST(compressed_file_preserves_rows_and_atomic_writes);
    RUN_TEST(compressed_file_rejects_bad_trailers_before_overlay);
    RUN_TEST(compressed_input_limit_is_inclusive);
    RUN_TEST(subscription_download_interface_roundtrip_and_validation);
    RUN_TEST(version_gate);
    RUN_TEST(streamed_collections_match_the_document_loader);
    RUN_TEST(streamed_rows_preserve_error_order_and_legacy_keys);
    RUN_TEST(offline_validation_preserves_runtime_overlay_compatibility);
    RUN_TEST(overlay_and_defaults);
    RUN_TEST(dns_transport_roundtrip_and_legacy_overlay);
    RUN_TEST(dns_interception_roundtrip_canonicalization_and_legacy_overlay);
    RUN_TEST(invalid_dns_interception_preserves_app_before_overlay);
    RUN_TEST(dns_interception_dormant_settings_and_listener_compatibility);
    RUN_TEST(invalid_dns_transport_is_rejected_before_app_overlay);
    RUN_TEST(legacy_duration_normalization);
    RUN_TEST(absent_enable_is_false_and_color_normalized);
    RUN_TEST(duplicate_ids_fail);
    RUN_TEST(cross_source_ids_rejected_in_yaml);
    RUN_TEST(type_mismatch_fails);
    RUN_TEST(corrupt_yaml_fails);
    RUN_TEST(save_shape_matches_committed_fixture);
    RUN_TEST(quoted_id_shapes);
    RUN_TEST(streamed_scalars_keep_yaml_types_and_quoted_text);
    RUN_TEST(group_rule_type_and_text_do_not_truncate);
    RUN_TEST(group_row_strings_follow_the_last_owner);
    RUN_TEST(priority_defaults_boundaries_and_save_reload);
    RUN_TEST(invalid_priorities_preserve_config_before_any_overlay);
    RUN_TEST(priority_prevalidation_preserves_legacy_malformed_overlay_timing);
    GREATEST_MAIN_END();
}
