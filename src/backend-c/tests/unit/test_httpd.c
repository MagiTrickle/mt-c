/* Run the real epoll loop on a background thread for blocking HTTP clients,
 * or on the test thread for precise control over cancellation and teardown. */
#include "greatest.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "magitrickle/httpd.h"
#include "magitrickle/loop.h"

static void h_hello(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)ud;
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddStringToObject(obj, "method", mt_http_req_method(req));
    cJSON_AddStringToObject(obj, "path", mt_http_req_path(req));
    if (mt_http_req_query_is_true(req, "with_rules")) {
        cJSON_AddBoolToObject(obj, "withRules", true);
    }
    mt_http_res_write_json(res, 200, obj);
}

static void *fail_json_alloc(size_t bytes) {
    (void)bytes;
    return NULL;
}

static void h_no_memory(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)req; (void)ud;
    cJSON *obj = cJSON_CreateObject();
    cJSON_Hooks fail = {.malloc_fn = fail_json_alloc, .free_fn = free};
    cJSON_InitHooks(&fail);
    mt_http_res_write_json(res, 200, obj);
    cJSON_InitHooks(NULL);
}

static void h_param(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)ud;
    const char *id = mt_http_req_param(req, "groupID");
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddStringToObject(obj, "id", id ? id : "");
    mt_http_res_write_json(res, 200, obj);
}

static void h_echo_body(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)ud;
    size_t len;
    const uint8_t *body = mt_http_req_body(req, &len);
    mt_http_res_write(res, 200, "application/json; charset=utf-8", body, len);
}

#define OWNED_LEN (2u * 1024u * 1024u)
static void h_owned(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)ud;
    bool empty = mt_http_req_query_is_true(req, "empty");
    size_t len = empty ? 1 : OWNED_LEN;
    uint8_t *bytes = malloc(len);
    if (!bytes) { mt_http_res_write_error(res, 500, "out of memory"); return; }
    for (size_t i = 0; i < len; i++) { bytes[i] = (uint8_t)i; }
    if (empty) {
        mt_http_res_set_header(res, "Transfer-Encoding", "chunked");
        mt_http_res_set_header(res, "Content-Length", "1");
    } else {
        /* Several valid fields can exceed the old 2 KiB header buffer. */
        char value[501];
        memset(value, 'x', sizeof(value) - 1);
        value[sizeof(value) - 1] = '\0';
        for (int i = 0; i < 5; i++) { mt_http_res_set_header(res, "X-Pad", value); }
    }
    mt_http_res_write_owned(res, empty ? 204 : 200, NULL, bytes, len);
}

#define GENERATED_LEN (2u * 1024u * 1024u + 17u)
static size_t generate_binary(void *ud, uint8_t *dst, size_t capacity) {
    size_t *offset = ud;
    if (capacity > GENERATED_LEN - *offset || capacity > 64u * 1024u) { return 0; }
    /* Short fills and a non-power-of-two pattern expose repeated offsets. */
    size_t n = capacity < 16381 ? capacity : 16381;
    for (size_t i = 0; i < n; ++i) { dst[i] = (uint8_t)((*offset + i) % 251); }
    *offset += n;
    return n;
}

static void h_generated(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)req; (void)ud;
    size_t *offset = calloc(1, sizeof(*offset));
    mt_http_res_set_header(res, "Transfer-Encoding", "chunked");
    mt_http_res_set_header(res, "Content-Length", "1");
    if (!offset || !mt_http_res_write_generated(res, 200, "application/octet-stream",
                                                 GENERATED_LEN, generate_binary, free, offset)) {
        mt_http_res_write_error(res, 500, "out of memory");
    }
}

static void h_not_found(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)ud;
    (void)req;
    mt_http_res_write(res, 404, "text/html", (const uint8_t *)"<h1>nope</h1>", 13);
}

static bool mw_reject_blocked(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)ud;
    if (strcmp(mt_http_req_path(req), "/blocked") == 0) {
        mt_http_res_write_error(res, 401, "Unauthorized");
        return false;
    }
    return true;
}

typedef struct harness {
    mt_loop_t *loop;
    mt_httpd_t *tcp;
    mt_httpd_t *unix_srv;
    pthread_t thread;
} harness_t;

static void *loop_thread(void *ud) {
    harness_t *h = ud;
    mt_loop_run(h->loop);
    return NULL;
}

static uint16_t test_port;
static char unix_path[80];

static harness_t *harness_create(void) {
    harness_t *h = calloc(1, sizeof(*h));
    if (mt_loop_create(&h->loop) != MT_OK) { return NULL; }

    if (mt_httpd_create(h->loop, &h->tcp) != MT_OK) { return NULL; }
    mt_httpd_route(h->tcp, "GET", "/hello", h_hello, NULL);
    mt_httpd_route(h->tcp, "GET", "/oom", h_no_memory, NULL);
    mt_httpd_route(h->tcp, "GET", "/groups/{groupID}", h_param, NULL);
    mt_httpd_route(h->tcp, "POST", "/echo", h_echo_body, NULL);
    mt_httpd_route(h->tcp, "PUT", "/api/v1/groups", h_hello, NULL);
    mt_httpd_route(h->tcp, "GET", "/blocked", h_hello, NULL);
    mt_httpd_set_not_found(h->tcp, h_not_found, NULL);
    mt_httpd_set_middleware(h->tcp, mw_reject_blocked, NULL);
    if (mt_httpd_listen_tcp(h->tcp, "127.0.0.1", 0) != MT_OK) { return NULL; }
    test_port = mt_httpd_tcp_port(h->tcp);

    if (mt_httpd_create(h->loop, &h->unix_srv) != MT_OK) { return NULL; }
    mt_httpd_route(h->unix_srv, "GET", "/hello", h_hello, NULL);
    mt_httpd_route(h->unix_srv, "GET", "/owned", h_owned, NULL);
    mt_httpd_route(h->unix_srv, "GET", "/generated", h_generated, NULL);
    if (mt_httpd_listen_unix(h->unix_srv, unix_path) != MT_OK) { return NULL; }
    return h;
}

static harness_t *harness_start(void) {
    harness_t *h = harness_create();
    if (h) { pthread_create(&h->thread, NULL, loop_thread, h); }
    return h;
}

static void harness_destroy(harness_t *h) {
    mt_httpd_destroy(h->tcp);
    mt_httpd_destroy(h->unix_srv);
    mt_loop_destroy(h->loop);
    free(h);
}

static void harness_stop(harness_t *h) {
    mt_loop_stop(h->loop);
    pthread_join(h->thread, NULL);
    harness_destroy(h);
}

/* ---- tiny blocking client helpers ---------------------------------------- */

static int connect_tcp(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    for (int i = 0; i < 50; i++) {
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) { return fd; }
        struct timespec ts = {0, 10000000}; nanosleep(&ts, NULL);
    }
    close(fd);
    return -1;
}

static int connect_unix(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa = {0};
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
    for (int i = 0; i < 50; i++) {
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) { return fd; }
        struct timespec ts = {0, 10000000}; nanosleep(&ts, NULL);
    }
    close(fd);
    return -1;
}

/* Reads until the declared Content-Length is fully consumed (or a 2s
 * timeout), returning total bytes read. Good enough for these small,
 * single-response test exchanges. */
static ssize_t recv_response(int fd, char *buf, size_t cap) {
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t total = 0;
    char *body_start = NULL;
    long content_length = -1;
    for (;;) {
        if (total >= cap - 1) { break; }
        ssize_t n = recv(fd, buf + total, cap - 1 - total, 0);
        if (n <= 0) { break; }
        total += (size_t)n;
        buf[total] = '\0';
        if (!body_start) {
            char *marker = strstr(buf, "\r\n\r\n");
            if (marker) {
                body_start = marker + 4;
                char *cl = strstr(buf, "Content-Length:");
                if (cl && cl < marker) { content_length = strtol(cl + 15, NULL, 10); }
            }
        }
        if (body_start && content_length >= 0) {
            size_t body_have = (size_t)(buf + total - body_start);
            if ((long)body_have >= content_length) { break; }
        }
    }
    return (ssize_t)total;
}

static int status_code_of(const char *resp) {
    int code = 0;
    sscanf(resp, "HTTP/1.1 %d", &code);
    return code;
}

static const char *body_of(const char *resp) {
    const char *marker = strstr(resp, "\r\n\r\n");
    return marker ? marker + 4 : "";
}

TEST get_with_query_param(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = connect_tcp(test_port);
    ASSERT(fd >= 0);

    const char *req = "GET /hello?with_rules=true HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send(fd, req, strlen(req), 0) > 0);
    char resp[4096];
    ssize_t n = recv_response(fd, resp, sizeof(resp));
    ASSERT(n > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT(strstr(body_of(resp), "\"method\":\"GET\"") != NULL);
    ASSERT(strstr(body_of(resp), "\"withRules\":true") != NULL);
    close(fd);
    harness_stop(h);
    PASS();
}

TEST encoding_failure_returns_a_complete_500(void) {
    harness_t *h = harness_start();
    ASSERT(h);
    int fd = connect_tcp(test_port);
    ASSERT(fd >= 0);
    const char *req = "GET /oom HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send(fd, req, strlen(req), 0) > 0);
    char resp[4096];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    close(fd);
    harness_stop(h);
    ASSERT_EQ(500, status_code_of(resp));
    ASSERT_STR_EQ("{\"error\":\"failed to encode response\"}", body_of(resp));
    PASS();
}

TEST path_param_extraction(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = connect_tcp(test_port);
    ASSERT(fd >= 0);
    const char *req = "GET /groups/aabbccdd HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send(fd, req, strlen(req), 0) > 0);
    char resp[4096];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT(strstr(body_of(resp), "\"id\":\"aabbccdd\"") != NULL);
    close(fd);
    harness_stop(h);
    PASS();
}

TEST post_body_roundtrip(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = connect_tcp(test_port);
    ASSERT(fd >= 0);
    const char *body = "{\"name\":\"test\"}";
    char req[512];
    snprintf(req, sizeof(req),
            "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
            "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
            strlen(body), body);
    ASSERT(send(fd, req, strlen(req), 0) > 0);
    char resp[4096];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT_STR_EQ(body, body_of(resp));
    close(fd);
    harness_stop(h);
    PASS();
}

TEST not_found_fallback(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = connect_tcp(test_port);
    ASSERT(fd >= 0);
    const char *req = "GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send(fd, req, strlen(req), 0) > 0);
    char resp[4096];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    ASSERT_EQ(404, status_code_of(resp));
    ASSERT_STR_EQ("<h1>nope</h1>", body_of(resp));
    close(fd);
    harness_stop(h);
    PASS();
}

TEST middleware_can_short_circuit(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = connect_tcp(test_port);
    ASSERT(fd >= 0);
    const char *req = "GET /blocked HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send(fd, req, strlen(req), 0) > 0);
    char resp[4096];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    ASSERT_EQ(401, status_code_of(resp));
    ASSERT(strstr(body_of(resp), "Unauthorized") != NULL);
    close(fd);
    harness_stop(h);
    PASS();
}

TEST keep_alive_multiple_requests_one_connection(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = connect_tcp(test_port);
    ASSERT(fd >= 0);

    const char *req1 = "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n";
    ASSERT(send(fd, req1, strlen(req1), 0) > 0);
    char resp[4096];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));

    const char *req2 = "GET /groups/deadbeef HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send(fd, req2, strlen(req2), 0) > 0);
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    ASSERT(strstr(body_of(resp), "\"id\":\"deadbeef\"") != NULL);

    close(fd);
    harness_stop(h);
    PASS();
}

TEST unix_socket_serves_same_routes(void) {
    harness_t *h = harness_start();
    ASSERT(h != NULL);
    int fd = connect_unix(unix_path);
    ASSERT(fd >= 0);
    const char *req = "GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send(fd, req, strlen(req), 0) > 0);
    char resp[4096];
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0);
    ASSERT_EQ(200, status_code_of(resp));
    close(fd);
    harness_stop(h);
    PASS();
}


static bool send_all(int fd, const char *body, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, body + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) { return false; } sent += (size_t)n;
    }
    return true;
}

enum prepare_mode { PREP_NORMAL, PREP_RESET, PREP_STOP, PREP_LATE };
typedef struct prepare_probe {
    mt_loop_t *loop;
    mt_http_deferred_t *pending;
    enum prepare_mode mode;
    int client, steps, turns, cancellations, releases, sent, failed;
    bool deferred;
} prepare_probe_t;

static void prepare_cancel(void *ud) {
    prepare_probe_t *p = ud;
    p->cancellations++;
    if (p->mode == PREP_RESET) { mt_loop_stop(p->loop); }
}

static void prepare_sent(void *ud, bool sent) {
    prepare_probe_t *p = ud;
    if (sent) { p->sent++; } else { p->failed++; }
}

static void prepare_turn(mt_loop_t *loop, void *ud) {
    (void)loop;
    prepare_probe_t *p = ud;
    /* A timer added by step one cannot run in the same epoll batch. */
    if (p->steps % 8 != 0) { p->turns++; }
}

static size_t prepare_fill(void *ud, uint8_t *dst, size_t capacity) {
    (void)ud;
    memset(dst, 'x', capacity);
    return capacity;
}

static void prepare_release(void *ud) {
    prepare_probe_t *p = ud;
    p->releases++;
}

static bool prepare_step(void *ud, mt_http_res_t *res) {
    prepare_probe_t *p = ud;
    p->steps++;
    if (p->mode == PREP_RESET) {
        if (p->steps == 1) { close(p->client); p->client = -1; }
        return false;
    }
    if (p->mode == PREP_STOP) { mt_loop_stop(p->loop); return false; }
    if (p->steps % 8 == 1) { mt_loop_add_timer(p->loop, 0, 0, prepare_turn, p, NULL); }
    if (p->steps % 8 != 0) { return false; }
    if (p->deferred) {
        mt_http_res_write_error(res, 500, "preparation failed");
    } else if (!mt_http_res_write_generated(res, 200, "text/plain", 3,
                                             prepare_fill, prepare_release, p)) {
        mt_http_res_write_error(res, 500, "out of memory");
    }
    return true;
}

static void prepare_deferred(mt_loop_t *loop, void *ud) {
    (void)loop;
    prepare_probe_t *p = ud;
    mt_http_res_prepare(NULL, p->pending, prepare_step, prepare_cancel, p);
    p->pending = NULL;
}

static void h_prepare(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    prepare_probe_t *p = ud;
    mt_http_res_on_sent(res, prepare_sent, p);
    p->deferred = mt_http_req_query_is_true(req, "defer");
    if (p->deferred || p->mode == PREP_LATE) {
        p->pending = mt_http_res_defer_fetch(req, res);
        if (p->mode == PREP_LATE) { mt_loop_stop(p->loop); }
        else { mt_loop_post(p->loop, prepare_deferred, p); }
    } else {
        mt_http_res_prepare(res, NULL, prepare_step, prepare_cancel, p);
        if (mt_http_req_query_is_true(req, "replace")) {
            mt_http_res_write_error(res, 409, "replaced");
        }
        mt_http_res_set_header(res, "X-Prepared", "yes");
    }
}

static const char prepare_post[] = "POST /prepare HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";

static void prepare_watchdog(mt_loop_t *loop, void *ud) {
    (void)ud;
    mt_loop_stop(loop);
}

TEST preparation_yields_then_serves_generated_and_deferred_replies(void) {
    harness_t *h = harness_create(); ASSERT(h);
    prepare_probe_t p = {.loop = h->loop};
    ASSERT_EQ(MT_OK, mt_httpd_route(h->tcp, "POST", "/prepare", h_prepare, &p));
    ASSERT_EQ(0, pthread_create(&h->thread, NULL, loop_thread, h));
    int fd = connect_tcp(test_port); ASSERT(fd >= 0);
    ASSERT(send_all(fd, prepare_post, sizeof(prepare_post) - 1));
    char reply[1024];
    ASSERT(recv_response(fd, reply, sizeof(reply)) > 0);
    ASSERT_EQ(200, status_code_of(reply));
    ASSERT(strstr(reply, "X-Prepared: yes\r\n"));
    ASSERT_STR_EQ("xxx", body_of(reply));
    const char next[] = "POST /prepare?defer=true HTTP/1.1\r\nConnection: close\r\n\r\n";
    ASSERT(send_all(fd, next, sizeof(next) - 1));
    ASSERT_EQ(0, shutdown(fd, SHUT_WR));
    ASSERT(recv_response(fd, reply, sizeof(reply)) > 0);
    close(fd);
    harness_stop(h);
    ASSERT_EQ(500, status_code_of(reply));
    ASSERT_STR_EQ("{\"error\":\"preparation failed\"}", body_of(reply));
    ASSERT_EQ(16, p.steps);
    ASSERT_EQ(2, p.turns);
    ASSERT_EQ(1, p.releases);
    ASSERT_EQ(2, p.sent);
    ASSERT(!p.failed && !p.cancellations && !p.pending);
    PASS();
}

TEST reset_teardown_and_late_deferral_cancel_preparation_once(void) {
    for (enum prepare_mode mode = PREP_RESET; mode <= PREP_LATE; mode++) {
        harness_t *h = harness_create(); ASSERT(h);
        prepare_probe_t p = {.loop = h->loop, .mode = mode, .client = connect_tcp(test_port)};
        ASSERT(p.client >= 0);
        ASSERT_EQ(MT_OK, mt_httpd_route(h->tcp, "POST", "/prepare", h_prepare, &p));
        struct linger reset = {.l_onoff = 1, .l_linger = 0};
        ASSERT_EQ(0, setsockopt(p.client, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)));
        ASSERT(send_all(p.client, prepare_post, sizeof(prepare_post) - 1));
        ASSERT_EQ(MT_OK, mt_loop_add_timer(h->loop, 2000, 0, prepare_watchdog, NULL, NULL));
        ASSERT_EQ(MT_OK, mt_loop_run(h->loop));
        ASSERT_EQ(mode == PREP_RESET, p.cancellations);
        ASSERT_EQ(mode == PREP_LATE, p.pending != NULL);
        harness_destroy(h);
        if (p.client >= 0) { close(p.client); }
        if (p.pending) { prepare_deferred(NULL, &p); }
        ASSERT_EQ(1, p.cancellations);
        ASSERT_EQ(1, p.failed);
        ASSERT(!p.sent && !p.releases);
        ASSERT_EQ(mode != PREP_LATE, p.steps > 0);
    }
    PASS();
}

TEST replacing_preparation_cancels_before_first_step(void) {
    harness_t *h = harness_create(); ASSERT(h);
    prepare_probe_t p = {.loop = h->loop};
    ASSERT_EQ(MT_OK, mt_httpd_route(h->tcp, "POST", "/prepare", h_prepare, &p));
    ASSERT_EQ(0, pthread_create(&h->thread, NULL, loop_thread, h));
    int fd = connect_tcp(test_port); ASSERT(fd >= 0);
    const char req[] = "POST /prepare?replace=true HTTP/1.1\r\nConnection: close\r\n\r\n";
    ASSERT(send_all(fd, req, sizeof(req) - 1));
    char reply[1024];
    ASSERT(recv_response(fd, reply, sizeof(reply)) > 0);
    close(fd);
    harness_stop(h);
    ASSERT_EQ(409, status_code_of(reply));
    ASSERT_EQ(1, p.sent);
    ASSERT_EQ(1, p.cancellations);
    ASSERT(!p.failed && !p.steps && !p.releases);
    PASS();
}

TEST generated_binary_body_then_ordinary_keepalive_response(void) {
    harness_t *h = harness_start(); ASSERT(h);
    int fd = connect_unix(unix_path); ASSERT(fd >= 0);
    const char *get = "GET /generated HTTP/1.1\r\nHost: x\r\n\r\n";
    ASSERT(send_all(fd, get, strlen(get)));
    size_t cap = GENERATED_LEN + 4096;
    char *response = malloc(cap); ASSERT(response);
    ssize_t n = recv_response(fd, response, cap);
    ASSERT(n > 0);
    ASSERT_EQ(200, status_code_of(response));
    ASSERT(strstr(response, "Content-Type: application/octet-stream\r\n"));
    ASSERT(!strstr(response, "Transfer-Encoding:"));
    const char *length = strstr(response, "Content-Length:"); ASSERT(length);
    ASSERT_EQ(GENERATED_LEN, strtoul(length + 15, NULL, 10));
    ASSERT(!strstr(length + 1, "Content-Length:"));
    const char *body = strstr(response, "\r\n\r\n"); ASSERT(body);
    body += 4;
    ASSERT_EQ(GENERATED_LEN, (size_t)(response + n - body));
    for (size_t i = 0; i < GENERATED_LEN; ++i) {
        if ((uint8_t)body[i] != (uint8_t)(i % 251)) { FAILm("corrupt generated body"); }
    }
    get = "GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send_all(fd, get, strlen(get)));
    ASSERT(recv_response(fd, response, cap) > 0);
    ASSERT_EQ(200, status_code_of(response));
    ASSERT(strstr(body_of(response), "\"path\":\"/hello\""));
    free(response);
    close(fd);
    harness_stop(h);
    PASS();
}

TEST owned_binary_body_survives_short_writes_and_keepalive(void) {
    harness_t *h = harness_start(); ASSERT(h);
    int fd = connect_unix(unix_path); ASSERT(fd >= 0);
    const char *get = "GET /owned HTTP/1.1\r\nHost: x\r\n\r\n";
    ASSERT(send_all(fd, get, strlen(get)));
    /* A binary reply much larger than the Unix socket buffer must resume
     * on EPOLLOUT at the exact body offset following the HTTP header. */
    size_t cap = OWNED_LEN + 4096;
    char *response = malloc(cap); ASSERT(response);
    ssize_t n = recv_response(fd, response, cap);
    ASSERT(n > 0);
    ASSERT_EQ(200, status_code_of(response));
    const char *body = strstr(response, "\r\n\r\n"); ASSERT(body);
    body += 4;
    ASSERT(body - response > 2048);
    ASSERT_EQ(OWNED_LEN, (size_t)(response + n - body));
    for (size_t i = 0; i < OWNED_LEN; i++) {
        if ((uint8_t)body[i] != (uint8_t)i) { FAILm("corrupt binary response"); }
    }
    /* The next response deliberately supplies a body and length headers.
     * A 204 must discard them and release the owned allocation. */
    const char *empty = "GET /owned?empty=true HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    ASSERT(send_all(fd, empty, strlen(empty)));
    n = recv_response(fd, response, cap);
    ASSERT(n > 0);
    ASSERT_EQ(204, status_code_of(response));
    ASSERT(!strstr(response, "Transfer-Encoding:") && !strstr(response, "Content-Length:"));
    ASSERT(body_of(response) == response + n);
    close(fd);

    fd = connect_unix(unix_path); ASSERT(fd >= 0);
    ASSERT(send_all(fd, get, strlen(get)));
    ASSERT(recv_response(fd, response, 2) == 1);
    close(fd); /* disconnect while the connection still owns the body */
    harness_stop(h);
    free(response);
    PASS();
}

static int send_declared(const char *path, size_t len) {
    int fd = connect_tcp(test_port);
    if (fd < 0) { return -1; }
    char header[512]; int n = snprintf(header, sizeof(header),
        "PUT %s HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n\r\n", path, len);
    if (n < 0 || (size_t)n >= sizeof(header) || !send_all(fd, header, (size_t)n)) { close(fd); return -1; }
    return fd;
}

TEST large_rule_body_caps_budget_and_disconnect_cleanup(void) {
    harness_t *h = harness_start(); ASSERT(h); char resp[4096];
    int fd = send_declared("/echo", MT_HTTPD_MAX_BODY_BYTES + 1); ASSERT(fd >= 0);
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0); ASSERT_EQ(413, status_code_of(resp)); close(fd);
    fd = send_declared("/api/v1/groups", MT_HTTPD_MAX_RULE_BODY_BYTES + 1); ASSERT(fd >= 0);
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0); ASSERT_EQ(413, status_code_of(resp)); close(fd);
    int first = send_declared("/api/v1/groups", MT_HTTPD_MAX_RULE_BODY_BYTES); ASSERT(first >= 0);
    int second = send_declared("/api/v1/groups", MT_HTTPD_MAX_RULE_BODY_BYTES); ASSERT(second >= 0);
    struct timespec settle = {0, 50000000}; nanosleep(&settle, NULL);
    fd = send_declared("/api/v1/groups", 1); ASSERT(fd >= 0);
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0); ASSERT_EQ(503, status_code_of(resp)); close(fd);
    close(first); nanosleep(&settle, NULL);
    fd = send_declared("/api/v1/groups", 1); ASSERT(fd >= 0);
    ASSERT(send_all(fd, "x", 1));
    ASSERT(recv_response(fd, resp, sizeof(resp)) > 0); ASSERT_EQ(200, status_code_of(resp));
    close(fd); close(second); harness_stop(h); PASS();
}

TEST large_bodies_are_released_on_keepalive_not_retained_per_connection(void) {
    harness_t *h = harness_start(); ASSERT(h);
    size_t len = 2u * 1024u * 1024u; char *body = malloc(len); ASSERT(body); memset(body, 'x', len);
    int fd = connect_tcp(test_port); ASSERT(fd >= 0);
    char header[512]; int n = snprintf(header, sizeof(header),
        "PUT /api/v1/groups HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n\r\n", len);
    char resp[4096];
    for (int i = 0; i < 20; i++) {
        ASSERT(send_all(fd, header, (size_t)n)); ASSERT(send_all(fd, body, len));
        ASSERT(recv_response(fd, resp, sizeof(resp)) > 0); ASSERT_EQ(200, status_code_of(resp));
    }
    close(fd); free(body); harness_stop(h); PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    char dir[] = "/tmp/mt_httpd_XXXXXX";
    if (!mkdtemp(dir)) { return 1; }
    snprintf(unix_path, sizeof(unix_path), "%s/http.sock", dir);
    GREATEST_MAIN_BEGIN();
    RUN_TEST(large_rule_body_caps_budget_and_disconnect_cleanup);
    RUN_TEST(large_bodies_are_released_on_keepalive_not_retained_per_connection);
    RUN_TEST(owned_binary_body_survives_short_writes_and_keepalive);
    RUN_TEST(generated_binary_body_then_ordinary_keepalive_response);
    RUN_TEST(preparation_yields_then_serves_generated_and_deferred_replies);
    RUN_TEST(reset_teardown_and_late_deferral_cancel_preparation_once);
    RUN_TEST(replacing_preparation_cancels_before_first_step);
    RUN_TEST(get_with_query_param);
    RUN_TEST(encoding_failure_returns_a_complete_500);
    RUN_TEST(path_param_extraction);
    RUN_TEST(post_body_roundtrip);
    RUN_TEST(not_found_fallback);
    RUN_TEST(middleware_can_short_circuit);
    RUN_TEST(keep_alive_multiple_requests_one_connection);
    RUN_TEST(unix_socket_serves_same_routes);
    rmdir(dir);
    GREATEST_MAIN_END();
}
