# MagiTrickle C backend — build system.
#
# Host build:        make            (-> build/host/magitrickled-c)
# Tests:             make test
# Sanitizers:        make sanitize   (ASan+UBSan build of tests, host only)
# Static analysis:   make static_analysis (clang-tidy + cppcheck if present)
# Cross build:       make CROSS_COMPILE=mipsel-linux-gnu- \
#                         SYSROOT=/path/to/sysroot BUILD=cross-mipsel
#   Per-target CFLAGS/LDFLAGS come from the toolchain descriptor
#   (docs/c-rewrite/toolchains.md); never use -march=native. SYSROOT must
#   provide the 6 feed deps (libyaml, cJSON, PCRE2, libmnl, libcurl, zlib) built
#   for that target/libc, or the link step fails -- this Makefile builds
#   the full daemon (not just the dependency-free core) for any
#   CROSS_COMPILE target given a sysroot with those 6 libs (Phase 8; see
#   decisions.md D-37/D-38 for which real targets have been validated this
#   way in this sandbox, and which remain unverified pending real
#   Entware/OpenWrt toolchain+feed provisioning).

CROSS_COMPILE ?=
CC       := $(CROSS_COMPILE)gcc
AR       := $(CROSS_COMPILE)ar
BUILD    ?= $(if $(CROSS_COMPILE),cross-$(patsubst %-,%,$(CROSS_COMPILE)),host)
BUILDDIR := build/$(BUILD)
MT_VERSION ?= unattached
MT_BUILD_TARGET ?=
MT_PACKAGE_REVISION ?= 1

# Set to 1 for Keenetic (Entware `_kn`) behavior, including policy scope.
# Root Makefile derives this solely from PLATFORM/TARGET. Keep separate
# BUILD directories for native test variants, just as target builds do.
ENTWARE_KN ?=

# Target platform (entware|openwrt), passed through by the root Makefile.
# Selects the compiled-in filesystem path defaults in paths.h (Entware
# under /opt, OpenWrt under /etc/magitrickle/state) -- the C equivalent of
# Go's entware/openwrt build tags. Empty (host builds, tests) keeps the
# default /var/... paths.
PLATFORM ?=

WARNINGS := -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wformat=2 \
            -Wundef -Wstrict-prototypes -Wmissing-prototypes
# NOTE: -Werror is enabled in CI only (see .github/workflows), not forced
# on local builds yet (spec §20).
CSTD     := -std=c11
OPT      ?= -O2
CFLAGS   ?=
# POSIX.1-2008 API surface project-wide; GNU extensions only inside
# src/platform/ (which defines _GNU_SOURCE itself).
CFLAGS   += $(CSTD) $(OPT) $(WARNINGS) -Iinclude -MMD -MP \
            -D_POSIX_C_SOURCE=200809L \
            -DMT_VERSION=\"$(MT_VERSION)\" -fno-common \
            -DMT_BUILD_TARGET=\"$(MT_BUILD_TARGET)\" -DMT_PACKAGE_REVISION=$(MT_PACKAGE_REVISION) \
            $(if $(filter 1,$(ENTWARE_KN)),-DMT_ENTWARE_KN) \
            $(if $(filter entware,$(PLATFORM)),-DMT_PLATFORM_ENTWARE) \
            $(if $(filter openwrt,$(PLATFORM)),-DMT_PLATFORM_OPENWRT)
# Keep the SDK's optimization level and ABI flags. Only the packaged C
# daemon drops unreachable sections. It has no asynchronous unwinder.
# A profiling build can restore unwind tables via CFLAGS_EXTRA.
ifneq ($(filter entware openwrt,$(PLATFORM)),)
CFLAGS += -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables
DAEMON_LDFLAGS := -Wl,--gc-sections
endif
# CI passes CFLAGS_EXTRA=-Werror; local builds stay warning-tolerant.
CFLAGS_EXTRA ?=
CFLAGS   += $(CFLAGS_EXTRA)
LDFLAGS  ?=
LDFLAGS_EXTRA ?=
LDFLAGS  += $(LDFLAGS_EXTRA)
# -latomic: src/dns/proxy.c uses 8-byte C11 atomics (counters/deadlines);
# 32-bit targets (mipsel, arm, ...) lack native 64-bit atomic instructions
# and lower __atomic_* calls to libatomic, which glibc/musl toolchains
# ship but the linker won't pull in implicitly.
LDLIBS   := -lpthread -latomic
ifneq ($(SYSROOT),)
CFLAGS  += --sysroot=$(SYSROOT)
LDFLAGS += --sysroot=$(SYSROOT)
endif

# Core: no external library dependencies (cross-buildable everywhere),
# includes the DNS wire codec, the epoll proxy transport, and the records
# cache (no deps of its own). The iptables save/restore engine is also
# dependency-free (POSIX: posix_spawn/poll/fcntl only), so it lives here
# too, not in CONFIG_SRCS.
CORE_SRCS := \
    src/util/err.c \
    src/util/lookup.c \
    src/util/queue.c \
    src/util/bytebuf.c \
    src/util/cancel.c \
    src/util/rand.c \
    src/core/lifecycle.c \
    src/logging/log.c \
    src/platform/loop.c \
    src/dns/wire.c \
    src/dns/query_log.c \
    src/dns/observe.c \
    src/interfaces/dns_clients.c \
    src/dns/proxy.c \
    src/dns_cache/cache.c \
    src/iptables/rule.c \
    src/iptables/chain_patch.c \
    src/iptables/chain_override.c \
    src/iptables/chain_delete.c \
    src/iptables/engine.c \
    src/iptables/executable_real.c \
    src/iptables/restore_diagnostic.c \
    src/crypto/md5.c \
    src/crypto/sha256.c \
    src/crypto/sha512.c \
    src/crypto/hmac.c \
    src/crypto/base64.c \
    src/crypto/crypt.c

# Config/rules/subscriptions: need libyaml + libpcre2-8 + zlib (host + feed
# sysroots; the cross skeleton target builds core only until Phase 8
# toolchain descriptors provide the dep sysroots).
CONFIG_SRCS := \
    src/config/duration.c \
    src/config/id.c \
    src/config/models.c src/config/profiles.c src/config/hosts_models.c \
    src/util/file_input.c src/platform/large_alloc.c \
    src/config/yaml_scalar.c src/config/rule_store.c \
    src/config/yaml_load.c \
    src/config/yaml_save.c \
    src/rules/wildcard.c \
    src/rules/namespace_index.c src/rules/match.c \
    src/rules/snapshot.c \
    src/subscriptions/subparse.c \
    src/subscriptions/runtime.c \
    src/dns/pipeline.c src/dns/hosts.c

# Netfilter: ipset via libmnl (NFNETLINK/NFNL_SUBSYS_IPSET). Needs libmnl
# (host + feed sysroots; same cross-build caveat as CONFIG_SRCS -- Phase 8
# provides the feed sysroots for the full cross daemon build).
NETFILTER_SRCS := \
    src/platform/dnsqueue.c \
    src/platform/dns_observer.c \
    src/platform/dns_resolvers.c \
    src/netfilter/dns_queue_rules.c \
    src/netfilter/ipset.c \
    src/netfilter/ipset_nl_real.c \
    src/netfilter/ipset_to_link.c src/netfilter/failover.c \
    src/netfilter/port_remap.c \
    src/netfilter/cleaner.c \
    src/netfilter/committer.c \
    src/netfilter/ruleset.c \
    src/netlink/rtnl.c \
    src/netlink/watcher.c

# API: HTTP/Unix JSON API (Phase 6). Needs cJSON (host + feed sysroots,
# same cross-build caveat as CONFIG_SRCS/NETFILTER_SRCS). jwt.c lives here
# (not in the dependency-free CORE_SRCS crypto/ group) because it needs
# cJSON for claims (de)serialization, even though it's a "crypto" file.
API_SRCS := \
    src/api/json.c \
    src/api/rules_json.c \
    src/api/rules_output.c \
    src/api/httpd.c \
    src/api/auth.c \
    src/api/app.c \
    src/api/groups.c \
    src/api/system.c src/api/profiles_api.c \
    src/api/settings.c \
    src/platform/dns_clients_service.c src/platform/dns_openwrt.c \
    src/update/release.c src/platform/update.c \
    src/api/staticfiles.c \
    src/api/subscriptions_api.c \
    src/api/hosts_api.c \
    src/crypto/jwt.c

# Subscriptions: fetch + runtime rule sets + sync orchestration
# (Phase 7). Needs libcurl (host + feed sysroots, same cross-build
# caveat as CONFIG_SRCS/NETFILTER_SRCS/API_SRCS).
SUBSCRIPTIONS_SRCS := \
    src/subscriptions/fetch.c \
    src/subscriptions/fetch_async.c

# Keenetic integrations are absent from generic/OpenWrt objects, not just
# dormant at runtime. libcurl/cJSON remain required by the shared backend.
KEENETIC_SRCS :=
ifeq ($(strip $(ENTWARE_KN)),1)
KEENETIC_SRCS := \
    src/interfaces/keenetic_rci.c \
    src/netfilter/keenetic_policy.c \
    src/interfaces/keenetic_policy_rci.c \
    src/interfaces/keenetic_dns_clients.c \
    src/platform/dns_keenetic_hook.c \
    src/api/keenetic_policy_api.c \
    src/interfaces/keenetic_ifstate.c \
    src/interfaces/keenetic_ifstate_rci.c \
    src/platform/keenetic_ifstate_service.c
endif

LIB_SRCS := $(CORE_SRCS) $(CONFIG_SRCS) $(NETFILTER_SRCS) $(API_SRCS) $(SUBSCRIPTIONS_SRCS) \
            $(KEENETIC_SRCS)

MAIN_SRC := src/main/main.c
CONFIGTOOL_SRC := src/tools/configtool.c
DNSTOOL_SRC := src/tools/dnstool.c
CACHETOOL_SRC := src/tools/cachetool.c

CORE_OBJS := $(CORE_SRCS:%.c=$(BUILDDIR)/%.o)
CONFIG_OBJS := $(CONFIG_SRCS:%.c=$(BUILDDIR)/%.o)
NETFILTER_OBJS := $(NETFILTER_SRCS:%.c=$(BUILDDIR)/%.o)
API_OBJS := $(API_SRCS:%.c=$(BUILDDIR)/%.o)
SUBSCRIPTIONS_OBJS := $(SUBSCRIPTIONS_SRCS:%.c=$(BUILDDIR)/%.o)
KEENETIC_OBJS := $(KEENETIC_SRCS:%.c=$(BUILDDIR)/%.o)
LIB_OBJS := $(CORE_OBJS) $(CONFIG_OBJS) $(NETFILTER_OBJS) $(API_OBJS) $(SUBSCRIPTIONS_OBJS) \
            $(KEENETIC_OBJS)
MAIN_OBJ := $(MAIN_SRC:%.c=$(BUILDDIR)/%.o)
CONFIGTOOL_OBJ := $(CONFIGTOOL_SRC:%.c=$(BUILDDIR)/%.o)
DNSTOOL_OBJ := $(DNSTOOL_SRC:%.c=$(BUILDDIR)/%.o)
CACHETOOL_OBJ := $(CACHETOOL_SRC:%.c=$(BUILDDIR)/%.o)

PCRE2_LIB ?= -lpcre2-8
CJSON_LIB ?= -lcjson
DEP_LIBS := -lyaml $(PCRE2_LIB) -lmnl $(CJSON_LIB) -lm -lcurl -lz
ifeq ($(PLATFORM),openwrt)
DEP_LIBS += -lubus -lubox
endif

# fake_iptables.c/fake_ipset_nl.c are test *support* (the former a port of
# executable-fake.go, gated behind Go's `testing` build tag there; the
# latter a mock ipset transport standing in for the untestable-here real
# libmnl backend) -- not test binaries of their own, linked into whichever
# test binaries need them (see TEST_SUPPORT_OBJS).
TEST_SUPPORT_SRCS := tests/unit/fake_iptables.c tests/unit/fake_ipset_nl.c
TEST_SUPPORT_OBJS := $(TEST_SUPPORT_SRCS:tests/unit/%.c=$(BUILDDIR)/tests/support/%.o)

TEST_SRCS := $(filter-out $(TEST_SUPPORT_SRCS), $(wildcard tests/unit/*.c))
ifneq ($(strip $(ENTWARE_KN)),1)
TEST_SRCS := $(filter-out tests/unit/test_keenetic_rci.c tests/unit/test_keenetic_policy_addresses.c tests/unit/test_keenetic_ifstate.c tests/unit/test_keenetic_ifstate_service.c tests/unit/test_keenetic_ifstate_rci.c,$(TEST_SRCS))
endif
TEST_BINS := $(TEST_SRCS:tests/unit/%.c=$(BUILDDIR)/tests/%)

FUZZ_SRCS := $(wildcard tests/fuzz/*.c)
ifneq ($(strip $(ENTWARE_KN)),1)
FUZZ_SRCS := $(filter-out tests/fuzz/fuzz_dns_clients.c,$(FUZZ_SRCS))
endif
FUZZ_BINS := $(FUZZ_SRCS:tests/fuzz/%.c=$(BUILDDIR)/fuzz/%)

.PHONY: all core clean test sanitize static_analysis fuzz

# The full daemon loads YAML config, so it links the config layer + deps
# (libyaml/cJSON/PCRE2/libmnl/libcurl/zlib) -- cross builds need those 6 libs
# present in SYSROOT (Phase 8; `core` below remains available for anyone
# who only wants the dependency-free subset, e.g. an early sysroot-less
# cross smoke build).
#
# A CROSS_COMPILE build with no SYSROOT normally has nowhere to find those
# 6 libs for the target arch, so it stays core-only, exactly as before
# Phase 8. Feed SDKs already configure the compiler sysroot and expose
# dependency headers/libs through their target flags; they opt into the
# full daemon with WITH_DEPS=1 instead of adding a second --sysroot.
# This keeps the existing CI cross_build job (mipsel-linux-gnu, no feed)
# core-only. Passing SYSROOT also opts a target into the full daemon (see
# root Makefile's BACKEND/C_CROSS_COMPILE/C_SYSROOT).
# mt-dnstool/mt-cachetool link against CORE_OBJS only (no DEP_LIBS), so
# they are real, fully-linked binaries a sysroot-less cross build can
# still produce -- CI's cross_build job checks one of these (not
# magitrickled-c, which core-only cannot produce) for real target-arch
# code, not just successful .o compilation.
ifneq ($(and $(CROSS_COMPILE),$(if $(or $(SYSROOT),$(WITH_DEPS)),,1)),)
all: core $(BUILDDIR)/mt-dnstool $(BUILDDIR)/mt-cachetool
else
all: $(BUILDDIR)/magitrickled-c $(BUILDDIR)/mt-configtool $(BUILDDIR)/mt-dnstool $(BUILDDIR)/mt-cachetool
endif

core: $(CORE_OBJS)

$(BUILDDIR)/magitrickled-c: $(LIB_OBJS) $(MAIN_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(DAEMON_LDFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS) $(DEP_LIBS)

$(BUILDDIR)/mt-configtool: $(LIB_OBJS) $(CONFIGTOOL_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS) $(DEP_LIBS)

$(BUILDDIR)/mt-dnstool: $(CORE_OBJS) $(DNSTOOL_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILDDIR)/mt-cachetool: $(CORE_OBJS) $(CACHETOOL_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILDDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

# ---- tests ------------------------------------------------------------

# Without this, make treats tests/support/%.o as an intermediate of the
# tests/% chain (built only to satisfy another pattern rule) and deletes
# it after each run, forcing a needless rebuild for every test binary.
.PRECIOUS: $(BUILDDIR)/tests/support/%.o

$(BUILDDIR)/tests/support/%.o: tests/unit/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Itests/unit -c -o $@ $<

# A test may include a production .c file to exercise private helpers.
# Archive lookup pulls in only the other translation units it references.
TEST_LIB := $(BUILDDIR)/tests/libtest.a

$(TEST_LIB): $(LIB_OBJS) $(TEST_SUPPORT_OBJS)
	@mkdir -p $(dir $@)
	$(RM) $@.tmp
	$(AR) rcs $@.tmp $^
	mv $@.tmp $@

$(BUILDDIR)/tests/%: tests/unit/%.c $(TEST_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Itests/vendor -Itests/unit $(LDFLAGS) \
	    $(foreach fn,$(TEST_WRAP),-Wl,--wrap=$(fn)) \
	    -o $@ $< $(TEST_LIB) $(LDLIBS) $(DEP_LIBS)

$(BUILDDIR)/tests/test_port_remap: private TEST_WRAP := getifaddrs freeifaddrs
$(BUILDDIR)/tests/test_namespace_index: private TEST_WRAP := mt_namespace_index_reload
$(BUILDDIR)/tests/test_save_sync: private TEST_WRAP := fsync pthread_create

# Exercise production dispatch/lifetime code without exposing test-only APIs.
$(BUILDDIR)/tests/test_dns_pipeline: private TEST_WRAP := \
    mt_matcher_match mt_matcher_find_query mt_app_find_group_by_id \
    mt_app_find_subscription_ruleset_by_id mt_ruleset_add_ipv4 mt_ruleset_add_ipv6
$(BUILDDIR)/tests/test_routing_logs: private TEST_WRAP := \
    mt_app_user_group_count mt_app_user_group_at mt_app_subscription_ruleset_count \
    mt_app_subscription_ruleset_at mt_app_find_group_by_id mt_app_find_subscription_ruleset_by_id \
    mt_ruleset_group mt_ruleset_runtime_enabled mt_ruleset_active_interface \
    mt_ruleset_contains_address mt_ruleset_add_ipv4 mt_ruleset_add_ipv6
$(BUILDDIR)/tests/test_dns_fastpath: private TEST_WRAP := \
    mt_dns_msg_pack mt_dns_msg_parse send malloc mt_loop_add_timer mt_loop_add_reusable_timer

# Interpose only calls from linked objects. Defining the PCRE2 symbols
# themselves would collide with a static build of the library.
$(BUILDDIR)/tests/test_native_no_regex: private TEST_WRAP := pcre2_compile_8 pcre2_match_8

# Exercise real queue dispatch/lifecycle with a local datagram transport and
# injected kernel ACK/errors; ordinary unit tests need no CAP_NET_ADMIN.
$(BUILDDIR)/tests/test_dnsqueue: private TEST_WRAP := \
    mnl_socket_open mnl_socket_bind mnl_socket_get_fd mnl_socket_get_portid mnl_socket_sendto \
    mnl_socket_close recvmsg uname
$(BUILDDIR)/tests/test_dns_cache: private TEST_WRAP := strdup realloc calloc malloc
$(BUILDDIR)/tests/test_dns_stream_bounds: private TEST_WRAP := mt_loop_add_timer
$(BUILDDIR)/tests/test_dns_stream: private TEST_WRAP := timerfd_create epoll_ctl
$(BUILDDIR)/tests/test_dns_query_alloc: private TEST_WRAP := malloc calloc memmove realloc
$(BUILDDIR)/tests/test_dns_observe: private TEST_WRAP := malloc calloc realloc
$(BUILDDIR)/tests/test_dns_observer_lifecycle: private TEST_WRAP := \
    mt_dns_observer_create mt_dns_observer_destroy

# Exercise SIGPIPE when a restore child exits between poll(POLLOUT) and write.
# The wrapper is linker-local to this test; the daemon uses the real write().
$(BUILDDIR)/tests/test_iptables_sigpipe: private TEST_WRAP := write

# Only the Keenetic test redirects libcurl. Generic builds must leave
# shared update and subscription requests alone.
ifeq ($(ENTWARE_KN),1)
$(BUILDDIR)/tests/test_dns_keenetic: private TEST_WRAP := curl_easy_init
endif

# Exercise private credential lifecycle against real HTTP without exposing
# test APIs or ever reading a machine's actual default token file.
$(BUILDDIR)/tests/test_keenetic_rci: private TEST_WRAP := curl_easy_init curl_easy_perform fstat open
$(BUILDDIR)/tests/test_keenetic_policy_api: private TEST_WRAP := \
    getifaddrs freeifaddrs mt_app_force_commit_iptables
$(BUILDDIR)/tests/test_keenetic_policy_addresses: private TEST_WRAP := getifaddrs freeifaddrs

# Inject entropy errors into the real parser without production test hooks.
$(BUILDDIR)/tests/test_large_subscriptions: private TEST_WRAP := mt_random_bytes
$(BUILDDIR)/tests/test_ipset_nl_commands: private TEST_WRAP := \
    mnl_socket_open mnl_socket_bind mnl_socket_close mnl_socket_sendto mnl_socket_recvfrom
$(BUILDDIR)/tests/test_profiles_reload: private TEST_WRAP := mt_ipset_nl_real_new mt_staging_budget
$(BUILDDIR)/tests/test_profile_routes: private TEST_WRAP := mnl_socket_sendto
$(BUILDDIR)/tests/test_rtnl_responses: private TEST_WRAP := mnl_socket_sendto mnl_socket_recvfrom
$(BUILDDIR)/tests/test_route_recovery: private TEST_WRAP := \
    mt_loop_add_timer mt_loop_del_timer mt_loop_add_fd mt_loop_del_fd mt_loop_stop \
    mt_app_reconcile_routes mt_app_reconcile_profiles mt_app_force_commit_iptables mnl_socket_open \
    mnl_socket_recvfrom

# Exercise production link staging with in-memory netfilter transports.
$(BUILDDIR)/tests/test_settings: private TEST_WRAP := \
    mt_rtnl_open mt_rtnl_close mt_rtnl_alloc_mark_table mt_rtnl_reserve_table mt_rtnl_release_table \
    mt_rtnl_get_default_route mt_nl_watcher_create_with_routes mt_httpd_listen_unix \
    mt_ipt_executable_real_new mt_ipset_nl_real_new mt_ruleset_snapshot_build getifaddrs \
    freeifaddrs mt_dnsproxy_resolve_upstream rename sendmsg mt_dnsqueue_create mt_dnsqueue_start \
    mt_dnsqueue_stop mt_dnsqueue_destroy mt_dnsqueue_set_query_log mt_dnsqueue_set_error_callback \
    mt_dnsqueue_stats

$(BUILDDIR)/dns-observer-peer: ../../tools/bench/dns-observer-host.c $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

test: $(TEST_BINS)
	@set -e; for t in $(TEST_BINS); do echo "== $$t"; $$t; done

sanitize:
	$(MAKE) BUILD=sanitize \
	    OPT="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" \
	    LDFLAGS="-fsanitize=address,undefined" test

# libFuzzer targets (host, clang). Use the same platform definitions, source
# closure and dependencies as the daemon, but not its main or normal objects.
# Separate instrumented objects keep coverage/ASan/UBSan in the actual code
# under test and avoid recompiling the whole backend for every harness.
FUZZ_CC ?= clang
FUZZ_RUNS ?= 100000
FUZZ_CFLAGS := $(CFLAGS) -g -O1 -fno-omit-frame-pointer
FUZZ_LIB_OBJS := $(LIB_SRCS:%.c=$(BUILDDIR)/fuzz/%.o)
.PRECIOUS: $(BUILDDIR)/fuzz/%.o

$(BUILDDIR)/fuzz/%.o: %.c $(BUILDDIR)/.update-build-info Makefile
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer-no-link,address,undefined -c -o $@ $<

$(BUILDDIR)/fuzz/%: tests/fuzz/%.c $(FUZZ_LIB_OBJS) $(BUILDDIR)/.update-build-info Makefile
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -MF $@.d -fsanitize=fuzzer,address,undefined \
	    $(LDFLAGS) -o $@ $< $(FUZZ_LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

$(BUILDDIR)/fuzz/fuzz_dnsqueue: tests/fuzz/fuzz_dnsqueue.c src/platform/dnsqueue.c $(FUZZ_LIB_OBJS) $(BUILDDIR)/.update-build-info Makefile
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -MF $@.d -fsanitize=fuzzer,address,undefined \
	    $(LDFLAGS) -Wl,--wrap=mnl_socket_sendto -o $@ $< \
	    $(filter-out $(BUILDDIR)/fuzz/src/platform/dnsqueue.o,$(FUZZ_LIB_OBJS)) $(LDLIBS) $(DEP_LIBS)

$(BUILDDIR)/dnsproxy-peer: tests/kernel/dnsproxy_peer.c $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

$(BUILDDIR)/dnsqueue-peer: tests/kernel/dnsqueue_peer.c $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--wrap=mnl_socket_sendto -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

# corpus/ is a working directory (gitignored); it is seeded from the small
# committed seeds/ set so a fresh checkout gets useful starting inputs.
# Each harness owns its corpus and log, so make's jobserver can run them
# concurrently without sharing mutable inputs between fuzz processes.
FUZZ_RUN_TARGETS := $(addprefix run-fuzz/,$(notdir $(FUZZ_BINS)))
.PHONY: $(FUZZ_RUN_TARGETS)
fuzz: $(FUZZ_RUN_TARGETS)
$(FUZZ_RUN_TARGETS): run-fuzz/%: $(BUILDDIR)/fuzz/%
	@set -e; \
	    echo "== $< ($(FUZZ_RUNS) runs)"; \
	    mkdir -p tests/fuzz/corpus/$*; \
	    [ -d tests/fuzz/seeds/$* ] && \
	        cp -n tests/fuzz/seeds/$*/* tests/fuzz/corpus/$*/ 2>/dev/null || true; \
	    if $< -runs=$(FUZZ_RUNS) -max_len=1600 \
	        tests/fuzz/corpus/$* >"$<.log" 2>&1; then \
	        tail -3 "$<.log"; \
	    else \
	        status=$$?; cat "$<.log"; exit $$status; \
	    fi

# Reproducible CPU benchmark, intentionally not a wall-clock CI pass/fail gate.
.PHONY: bench_large_rules
bench_large_rules: $(BUILDDIR)/bench-large-rules
$(BUILDDIR)/bench-large-rules: ../../tools/bench/large-rules.c $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

.PHONY: bench_rule_types
bench_rule_types: $(BUILDDIR)/bench-rule-types
$(BUILDDIR)/bench-rule-types: ../../tools/bench/rule-types.c $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

.PHONY: bench_rule_cache
bench_rule_cache: $(BUILDDIR)/bench-rule-cache
# Includes ruleset.c for its private projection helpers. Never touches kernel sets.
$(BUILDDIR)/bench-rule-cache: ../../tools/bench/rule-cache.c $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(filter-out $(BUILDDIR)/src/netfilter/ruleset.o,$(LIB_OBJS)) $(LDLIBS) $(DEP_LIBS)

.PHONY: bench_namespace_list
bench_namespace_list: $(BUILDDIR)/bench-namespace-list
$(BUILDDIR)/bench-namespace-list: ../../tools/bench/namespace-list.c $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

.PHONY: bench_subscription_overrides
bench_subscription_overrides: $(BUILDDIR)/bench-subscription-overrides
$(BUILDDIR)/bench-subscription-overrides: ../../tools/bench/subscription-overrides.c $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

.PHONY: bench_config_io
bench_config_io: $(BUILDDIR)/bench-config-io
$(BUILDDIR)/bench-config-io: ../../tools/bench/config-io.c $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LIB_OBJS) $(LDLIBS) $(DEP_LIBS)

# ---- analysis ---------------------------------------------------------

ANALYSIS_SRCS := $(LIB_SRCS) $(MAIN_SRC) $(CONFIGTOOL_SRC) $(DNSTOOL_SRC) $(CACHETOOL_SRC) $(TEST_SUPPORT_SRCS)
TIDY_CHECKS := $(addprefix tidy/,$(ANALYSIS_SRCS))
.PHONY: static_analysis_clang static_analysis_cppcheck $(TIDY_CHECKS)
static_analysis: static_analysis_clang static_analysis_cppcheck

# Each translation unit is independent; -j controls analysis as well as build.
ifneq ($(shell command -v clang-tidy 2>/dev/null),)
static_analysis_clang: $(TIDY_CHECKS)
$(TIDY_CHECKS): tidy/%: %
	clang-tidy --quiet $< -- $(CSTD) -Iinclude -Itests/unit \
	    -D_POSIX_C_SOURCE=200809L -DMT_VERSION=\"$(MT_VERSION)\" \
	    $(if $(filter 1,$(ENTWARE_KN)),-DMT_ENTWARE_KN)
else
static_analysis_clang:
	@echo "clang-tidy not found (skipped)"
endif

static_analysis_cppcheck:
	@if command -v cppcheck >/dev/null; then \
	    cppcheck --std=c11 --enable=warning,performance,portability \
	        --error-exitcode=1 --inline-suppr -Iinclude -Itests/unit \
	        -D_POSIX_C_SOURCE=200809L $(if $(filter 1,$(ENTWARE_KN)),-DMT_ENTWARE_KN) \
	        $(ANALYSIS_SRCS); \
	else echo "cppcheck not found (skipped)"; fi

clean:
	rm -rf build

# Do not retain stale installed-version or target metadata.
.PHONY: update-build-info-force
$(BUILDDIR)/.update-build-info: update-build-info-force
	@mkdir -p $(dir $@)
	@printf '%s\n' '$(MT_VERSION)|$(MT_BUILD_TARGET)|$(MT_PACKAGE_REVISION)|$(PLATFORM)|$(ENTWARE_KN)' > $@.tmp
	@cmp -s $@.tmp $@ && rm $@.tmp || mv $@.tmp $@

$(LIB_OBJS) $(MAIN_OBJ): $(BUILDDIR)/.update-build-info Makefile

-include $(LIB_OBJS:.o=.d) $(MAIN_OBJ:.o=.d)
-include $(TEST_SUPPORT_OBJS:.o=.d) $(addsuffix .d,$(TEST_BINS))

-include $(FUZZ_LIB_OBJS:.o=.d) $(addsuffix .d,$(FUZZ_BINS))
