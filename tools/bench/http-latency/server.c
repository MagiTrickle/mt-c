/* Host-only HTTP and DNS loop. No routing backend or mt_app_set_running().
 * The optional save route requires a separate, disposable config copy. */
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "magitrickle/dnspipeline.h"
#include "magitrickle/dnsproxy.h"
#include "magitrickle/groups.h"
#include "magitrickle/log.h"
#include "magitrickle/system.h"
#include "magitrickle/version.h"
#include "magitrickle/yamlio.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static uint64_t ns(clockid_t clock_id)
{
    struct timespec ts;
    CHECK(clock_gettime(clock_id, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

/* Keep timing I/O out of the measured interval. A batch runs from the
 * return of epoll_wait to its next invocation. Q/P mark the start of the
 * large request/probe. H marks the first successful large header write. */
typedef struct {
    char kind;
    uint64_t begin, end, cpu;
} event_t;

static event_t events[250000];
static size_t count, answers, matches;
static bool awaiting_header, save_mode;

static void record(char kind, uint64_t begin, uint64_t end, uint64_t cpu)
{
    if (count == sizeof(events) / sizeof(*events)) {
        fprintf(stderr, "trace full, reduce --trials or increase --interval-ms\n");
        exit(1);
    }
    events[count++] = (event_t){kind, begin, end, cpu};
}

int __real_epoll_wait(int, struct epoll_event *, int, int);
int __wrap_epoll_wait(int fd, struct epoll_event *ev, int n, int timeout);
int __wrap_epoll_wait(int fd, struct epoll_event *ev, int n, int timeout)
{
    /* A child poll during save is not a new batch on the HTTP loop. */
    if (save_mode) { return __real_epoll_wait(fd, ev, n, timeout); }
    static uint64_t start, cpu;
    if (start) {
        record('B', start, ns(CLOCK_MONOTONIC), ns(CLOCK_THREAD_CPUTIME_ID) - cpu);
    }
    int result = __real_epoll_wait(fd, ev, n, timeout);
    int saved = errno;
    cpu = ns(CLOCK_THREAD_CPUTIME_ID);
    start = ns(CLOCK_MONOTONIC);
    errno = saved;
    return result;
}

ssize_t __real_sendmsg(int, const struct msghdr *, int);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    /* Only the large requests use Connection: close. httpd sends the
     * complete header as the first iovec, followed by the first body chunk. */
    static const char trailer[] = "Connection: close\r\n\r\n";
    if (awaiting_header && msg->msg_iovlen) {
        const struct iovec *head = msg->msg_iov;
        size_t len = sizeof(trailer) - 1;
        if (head->iov_len >= len &&
            !memcmp((const char *)head->iov_base + head->iov_len - len, trailer, len)) {
            uint64_t start = ns(CLOCK_MONOTONIC), cpu = ns(CLOCK_THREAD_CPUTIME_ID);
            ssize_t result = __real_sendmsg(fd, msg, flags);
            if (result > 0) {
                record('H', start, ns(CLOCK_MONOTONIC), cpu);
                awaiting_header = false;
            }
            return result;
        }
    }
    return __real_sendmsg(fd, msg, flags);
}

static bool allow_request(mt_http_req_t *req, mt_http_res_t *res, void *ud)
{
    const char *path = mt_http_req_path(req);
    const char *method = mt_http_req_method(req);
    bool get = !strcmp(method, "GET");
    bool groups = get && !strcmp(path, "/api/v1/groups");
    bool probe = groups && !mt_http_req_query_is_true(req, "with_rules");
    bool download = !save_mode && get && (groups || !strcmp(path, "/api/v1/groups/12345678/rules") ||
                                         !strcmp(path, "/api/v1/system/config/snapshot"));
    bool save = save_mode && !strcmp(method, "POST") && !strcmp(path, "/api/v1/system/config/save");
    if (!probe && !download && !save) {
        mt_http_res_write_error(res, 403, "unexpected benchmark request");
        return false;
    }
    if (save && ud) {
        /* Change only a persisted display preference before each timed POST. */
        mt_app_config_t *settings = ud;
        settings->show_all_interfaces = !settings->show_all_interfaces;
    }
    if (!probe) { awaiting_header = true; }
    uint64_t t = ns(CLOCK_MONOTONIC);
    record(probe ? 'P' : 'Q', t, t, ns(CLOCK_THREAD_CPUTIME_ID));
    return true;
}

static void sink(const mt_match_action_t *action, void *ud)
{
    (void)ud;
    if (action->addr_len == 4) { matches++; }
}

static void response(const mt_dns_msg_t *msg, const char *client, const char *network, void *ud)
{
    (void)client;
    (void)network;
    mt_dns_pipeline_handle_message(ud, msg, (int64_t)time(NULL));
    answers++;
}

static void stop(mt_loop_t *loop, int signo, void *ud)
{
    (void)signo;
    (void)ud;
    mt_loop_stop(loop);
}

int main(int argc, char **argv)
{
    if (argc != 3 && (argc < 5 || argc > 7 || strcmp(argv[3], "--save"))) {
        fprintf(stderr, "usage: %s CONFIG STUB_PORT [--save COPY [--cooperative] [--changed]]\n", argv[0]);
        return 2;
    }
    save_mode = argc >= 5;
    bool cooperative = false, changed = false;
    for (int i = 5; i < argc; i++) {
        if (!strcmp(argv[i], "--cooperative") && !cooperative) { cooperative = true; }
        else if (!strcmp(argv[i], "--changed") && !changed) { changed = true; }
        else { fprintf(stderr, "unexpected option: %s\n", argv[i]); return 2; }
    }
    const char *copy = save_mode ? argv[4] : NULL;
    if (copy) {
        struct stat source, dest;
        CHECK(!stat(argv[1], &source) && !lstat(copy, &dest));
        CHECK(S_ISREG(dest.st_mode) && (dest.st_mode & 07777) == 0600 &&
              dest.st_uid == geteuid() && dest.st_nlink == 1 &&
              (source.st_dev != dest.st_dev || source.st_ino != dest.st_ino));
    }
    char *end;
    long port = strtol(argv[2], &end, 10);
    CHECK(!*end && port >= 1024 && port <= 65535);
    mt_log_set_fd(fileno(stderr));
    mt_log_set_level(MT_LOG_ERROR);
    mt_config_t cfg;
    CHECK(mt_config_init_defaults(&cfg) == MT_OK);
    const char *path = copy ? copy : argv[1];
    mt_err_t err = mt_config_load_file(&cfg, path);
    if (err != MT_OK) {
        fprintf(stderr, "load %s: %s\n", path, mt_err_str(err));
        return 1;
    }
    CHECK(cfg.n_groups == 1 && cfg.n_subscriptions == 0 && cfg.groups[0]->n_rules);
    char id[MT_ID_STR_LEN];
    mt_id_format(cfg.groups[0]->id, id);
    CHECK(!strcmp(id, "12345678"));
    mt_cache_t *cache = mt_cache_create(0);
    CHECK(cache);
    mt_dns_pipeline_t *pipeline = mt_dns_pipeline_create(cache, 0, sink, NULL);
    CHECK(pipeline);
    mt_ruleset_snapshot_t *snapshot = mt_ruleset_snapshot_build(&cfg);
    CHECK(snapshot);
    mt_dns_pipeline_set_snapshot(pipeline, snapshot);
    mt_app_deps_t deps = {.cfg = &cfg, .cache = cache, .pipeline = pipeline, .pipeline_prepared = true};
    mt_app_t *app = mt_app_create(&deps);
    CHECK(app);
    mt_loop_t *loop = NULL;
    CHECK(mt_loop_create(&loop) == MT_OK);
    mt_loop_t *child = NULL;
    if (cooperative) {
        CHECK(mt_loop_create_child(loop, &child) == MT_OK);
        mt_app_set_save_progress(app, mt_loop_poll_child, child);
    }
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGTERM);
    CHECK(mt_loop_add_signals(loop, &signals, stop, NULL) == MT_OK);

    mt_httpd_t *http = NULL;
    CHECK(mt_httpd_create(loop, &http) == MT_OK);
    mt_groups_ctx_t groups = {.app = app, .config_version = MT_CONFIG_VERSION};
    mt_system_ctx_t system = {.app = app, .config_path = copy, .config_version = MT_CONFIG_VERSION};
    mt_groups_register_routes(http, &groups);
    mt_system_register_routes(http, &system);
    mt_httpd_set_middleware(http, allow_request, changed ? &cfg.app : NULL);
    CHECK(mt_httpd_listen_tcp(http, "127.0.0.1", 0) == MT_OK);
    mt_dnsproxy_config_t options = {
        .listen_addr = "127.0.0.1", .upstream_addr = "127.0.0.1", .upstream_port = (uint16_t)port,
        .timeout_ms = 20000, .max_concurrent = 32, .max_idle_conns = 2,
    };
    mt_dnsproxy_t *proxy = NULL;
    CHECK(mt_dnsproxy_create(&options, child ? child : loop, response, pipeline, &proxy) == MT_OK);
    CHECK(mt_dnsproxy_start(proxy) == MT_OK);
    printf("READY %u %u %zu", mt_httpd_tcp_port(http), mt_dnsproxy_listen_port(proxy),
           cfg.groups[0]->n_rules);
    if (copy) {
        printf(" %s %s %s", cooperative ? "cooperative" : "baseline",
               changed ? "changed" : "unchanged", MT_CONFIG_VERSION);
    }
    putchar('\n');
    CHECK(!fflush(stdout));
    CHECK(mt_loop_run(loop) == MT_OK);
    for (size_t i = 0; i < count; i++) {
        event_t *e = &events[i];
        printf("%c %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", e->kind, e->begin, e->end, e->cpu);
    }
    struct rusage usage;
    CHECK(!getrusage(RUSAGE_SELF, &usage));
    printf("END %zu %zu %ld\n", answers, matches, usage.ru_maxrss);
    mt_dnsproxy_destroy(proxy);
    if (child) {
        mt_app_set_save_progress(app, NULL, NULL);
        mt_loop_destroy(child);
    }
    mt_httpd_destroy(http);
    mt_loop_destroy(loop);
    mt_app_destroy(app);
    mt_dns_pipeline_destroy(pipeline);
    mt_cache_destroy(cache);
    mt_config_clear(&cfg);
    return 0;
}
