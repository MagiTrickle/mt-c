/* Exercise the finite-response timer with a real, deliberately full socket
 * buffer. Inspect timer identities to avoid wall-clock sleeps and races. */
#include "greatest.h"
#include "magitrickle/loop.h"

#include <stdbool.h>
#include <stdlib.h>

static bool fail_next_malloc;
static void *test_malloc(size_t bytes)
{
    if (fail_next_malloc) { fail_next_malloc = false; return NULL; }
    return malloc(bytes);
}

static uint64_t last_timeout;
static mt_err_t record_timer(mt_loop_t *loop, uint64_t initial_ms, uint64_t interval_ms,
                             mt_timer_cb cb, void *ud, int *out_id)
{
    last_timeout = initial_ms;
    return mt_loop_add_timer(loop, initial_ms, interval_ms, cb, ud, out_id);
}

#define mt_loop_add_timer record_timer
#define malloc test_malloc
#include "../../src/api/httpd.c"
#undef malloc
#undef mt_loop_add_timer

static void wait_for_feed(mt_http_req_t *req, mt_http_res_t *res, void *ud)
{
    mt_http_deferred_t **p = ud;
    *p = mt_http_res_defer_fetch(req, res);
}

static const char post[] = "POST /feed HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";

static mt_http_conn_t *open_connection(mt_httpd_t *server, int pair[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair)) { return NULL; }
    mt_http_conn_t *c = conn_new(server, pair[0]);
    if (!c || mt_loop_add_fd(server->loop, pair[0], EPOLLIN, on_conn_readable, c) != MT_OK) {
        free(c);
        close(pair[0]);
        close(pair[1]);
        return NULL;
    }
    server->conns = c;
    server->n_conns = 1;
    return c;
}

TEST deferred_write_timeout_tracks_progress(void)
{
    mt_loop_t *loop;
    mt_httpd_t *server;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
    int pair[2], size = 8192;
    mt_http_conn_t *c = open_connection(server, pair);
    ASSERT(c);
    ASSERT_EQ(0, setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    reset_idle_timer(c);
    int prior = c->idle_timer_id;
    ASSERT(prior);
    char buf[8192] = {0};
    while (send(pair[0], buf, sizeof(buf), MSG_NOSIGNAL) > 0) {}
    ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);

    mt_http_deferred_t *pending = NULL;
    ASSERT_EQ(MT_OK, mt_httpd_route(server, "POST", "/feed", wait_for_feed, &pending));
    ASSERT_EQ((ssize_t)(sizeof(post) - 1), send(pair[1], post, sizeof(post) - 1, MSG_NOSIGNAL));
    on_conn_readable(loop, pair[0], EPOLLIN, c);
    ASSERT(pending && c->pending == pending);
    ASSERT(!c->rbuf && !c->req.body && !server->reserved_body_bytes);
    ASSERT(c->idle_timer_id && c->idle_timer_id != prior);
    ASSERT_EQ(MT_HTTPD_FETCH_WAIT_MS, last_timeout);
    ASSERT(last_timeout > MT_HTTPD_IDLE_TIMEOUT_MS);
    prior = c->idle_timer_id;
    cJSON *body = cJSON_CreateArray();
    ASSERT(body);
    memset(buf, 'x', sizeof(buf) - 1);
    for (size_t i = 0; i < 128; i++) {
        ASSERT(mt_json_append(body, cJSON_CreateStringReference(buf)));
    }
    mt_http_deferred_json(pending, 200, body);
    ASSERT(server->conns == c && !c->pending);
    ASSERT_EQ(MT_HTTPD_IDLE_TIMEOUT_MS, last_timeout);
    ASSERT_EQ((size_t)0, c->wbuf_sent);
    ASSERT(c->idle_timer_id && c->idle_timer_id != prior);
    for (size_t i = 0; i < 3; i++) {
        size_t sent = c->wbuf_sent;
        prior = c->idle_timer_id;
        /* Spurious writable events must not extend a stalled connection. */
        on_conn_writable(loop, pair[0], EPOLLOUT, c);
        ASSERT(server->conns == c);
        ASSERT_EQ(sent, c->wbuf_sent);
        ASSERT_EQ(prior, c->idle_timer_id);

        while (recv(pair[1], buf, sizeof(buf), 0) > 0) {}
        ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);
        on_conn_writable(loop, pair[0], EPOLLOUT, c);
        ASSERT(server->conns == c);
        ASSERT(c->wbuf_sent > sent && c->wbuf_sent < c->wbody_len);
        ASSERT(c->idle_timer_id && c->idle_timer_id != prior);
    }
    /* A real stall after those partial writes still closes the connection. */
    ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, c->idle_timer_id));
    on_idle_timeout(loop, c);
    ASSERT(!server->conns && !server->n_conns);
    close(pair[1]);
    mt_httpd_destroy(server);
    mt_loop_destroy(loop);
    PASS();
}

static char *no_events(void *ud, size_t *len)
{
    (void)ud;
    *len = 0;
    return NULL;
}

TEST delayed_maintenance_probes_an_idle_event_stream_before_timing_out(void)
{
    mt_loop_t *loop;
    mt_httpd_t *server;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
    for (int pending = 0; pending < 2; pending++) {
        int pair[2];
        mt_http_conn_t *c = open_connection(server, pair);
        ASSERT(c);
        mt_http_req_t req = {.conn = c};
        mt_http_res_t res = {0};
        mt_http_stream_t *s = mt_http_stream_open(&req, &res, no_events, NULL, NULL);
        ASSERT(s);
        stream_start(c);
        if (!pending) {
            /* No frame to write during a long synchronous config save. */
            char buf[512];
            on_stream_io(loop, pair[0], EPOLLOUT, c);
            ASSERT(!s->writable);
            ASSERT(recv(pair[1], buf, sizeof(buf), 0) > 0);
            s->last_progress_ms -= MT_HTTPD_IDLE_TIMEOUT_MS;
            /* After a synchronous save even the next maintenance tick
             * can get dispatched before the requested writable event. */
            stream_maintenance(loop, s);
            stream_maintenance(loop, s);
            ASSERT(server->conns == c);
            ssize_t n = recv(pair[1], buf, sizeof(buf) - 1, 0);
            ASSERT(n > 0);
            buf[n] = '\0';
            ASSERT(strstr(buf, ": heartbeat\n\n"));
            ASSERT(!s->heartbeat_due && !s->writable);
            /* The next heartbeat is due, but the peer never becomes writable. */
            s->last_progress_ms -= MT_HTTP_STREAM_HEARTBEAT_MS;
            stream_maintenance(loop, s);
            ASSERT(server->conns == c && s->heartbeat_due);
            /* A scheduled heartbeat was still writable when the loop
             * got stuck in another handler. Give it a real send attempt. */
            s->last_progress_ms -= MT_HTTPD_IDLE_TIMEOUT_MS;
            stream_maintenance(loop, s);
            ASSERT(server->conns == c && !s->heartbeat_due);
            ASSERT(recv(pair[1], buf, sizeof(buf), 0) > 0);
            s->last_progress_ms -= MT_HTTP_STREAM_HEARTBEAT_MS;
            stream_maintenance(loop, s);
            ASSERT(server->conns == c && s->heartbeat_due);
        }
        /* An unsent header or overdue heartbeat still closes the socket. */
        char pad[4096] = {0};
        while (send(pair[0], pad, sizeof(pad), MSG_NOSIGNAL) > 0) {}
        ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);
        s->last_progress_ms -= MT_HTTPD_IDLE_TIMEOUT_MS;
        stream_maintenance(loop, s);
        ASSERT(!server->conns && !server->n_streams);
        close(pair[1]);
    }
    mt_httpd_destroy(server);
    mt_loop_destroy(loop);
    PASS();
}

TEST late_fetch_completion_after_deadline_is_safe(void)
{
    mt_loop_t *loop;
    mt_httpd_t *server;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
    int pair[2];
    mt_http_conn_t *c = open_connection(server, pair);
    ASSERT(c);
    mt_http_deferred_t *pending = NULL;
    ASSERT_EQ(MT_OK, mt_httpd_route(server, "POST", "/feed", wait_for_feed, &pending));
    ASSERT_EQ((ssize_t)(sizeof(post) - 1), send(pair[1], post, sizeof(post) - 1, MSG_NOSIGNAL));
    on_conn_readable(loop, pair[0], EPOLLIN, c);
    ASSERT(pending && c->pending == pending && c->idle_timer_id);
    ASSERT_EQ(MT_HTTPD_FETCH_WAIT_MS, last_timeout);
    ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, c->idle_timer_id));
    on_idle_timeout(loop, c);
    ASSERT(!pending->conn && !server->conns && !server->reserved_body_bytes);
    mt_http_deferred_error(pending, 502, "late result");
    close(pair[1]);
    mt_httpd_destroy(server);
    mt_loop_destroy(loop);
    PASS();
}

enum generate_result { COMPLETE, TOO_SHORT, TOO_LONG };
typedef struct generator_probe {
    enum generate_result result;
    int fills, releases, completions, steps;
    bool sent;
} generator_probe_t;

static size_t fill_body(void *ud, uint8_t *dst, size_t capacity)
{
    generator_probe_t *p = ud;
    if (++p->fills == 2) {
        if (p->result == TOO_SHORT) { return 0; }
        if (p->result == TOO_LONG) { return capacity + 1; }
    }
    memset(dst, 'x', capacity);
    return capacity;
}

static void release_body(void *ud)
{
    generator_probe_t *p = ud;
    p->releases++;
}

static void note_completion(void *ud, bool sent)
{
    generator_probe_t *p = ud;
    p->completions++;
    p->sent = sent;
}

static void generated_feed(mt_http_req_t *req, mt_http_res_t *res, void *ud)
{
    size_t length;
    const uint8_t *body = mt_http_req_body(req, &length);
    if (!body || length != 2 || memcmp(body, "{}", 2) || req->conn->reserved_body_bytes != length) {
        return;
    }
    mt_http_res_write_generated(res, 200, NULL, MT_HTTPD_GENERATE_BYTES + 1,
                                fill_body, release_body, ud);
}

TEST generated_reply_releases_input_before_first_write(void)
{
    mt_loop_t *loop;
    mt_httpd_t *server;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
    int pair[2], size = 8192;
    mt_http_conn_t *c = open_connection(server, pair);
    ASSERT(c);
    ASSERT_EQ(0, setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    char buf[8192] = {0};
    while (send(pair[0], buf, sizeof(buf), MSG_NOSIGNAL) > 0) {}
    ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);
    generator_probe_t p = {0};
    ASSERT_EQ(MT_OK, mt_httpd_route(server, "POST", "/feed", generated_feed, &p));
    ASSERT_EQ((ssize_t)(sizeof(post) - 1), send(pair[1], post, sizeof(post) - 1, MSG_NOSIGNAL));
    on_conn_readable(loop, pair[0], EPOLLIN, c);
    ASSERT(server->conns == c && !c->wbuf_sent && c->generator.remaining);
    ASSERT_EQ(1, p.fills);
    ASSERT_EQ(0, p.releases);
    ASSERT(!c->rbuf && !c->req.body && !c->reserved_body_bytes && !server->reserved_body_bytes);
    close(pair[1]);
    on_conn_writable(loop, pair[0], EPOLLHUP, c);
    ASSERT(!server->conns && !server->reserved_body_bytes);
    ASSERT_EQ(1, p.releases);
    mt_httpd_destroy(server);
    mt_loop_destroy(loop);
    PASS();
}

TEST generated_response_yields_and_rejects_length_mismatches(void)
{
    for (enum generate_result result = COMPLETE; result <= TOO_LONG; ++result) {
        mt_loop_t *loop;
        mt_httpd_t *server;
        int pair[2], size = 128 * 1024;
        ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
        mt_http_conn_t *c = open_connection(server, pair);
        ASSERT(c);
        ASSERT_EQ(0, setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
        generator_probe_t p = {.result = result};
        mt_http_res_t res = {0};
        mt_http_res_on_sent(&res, note_completion, &p);
        ASSERT(mt_http_res_write_generated(&res, 200, NULL, MT_HTTPD_GENERATE_BYTES + 3,
                                            fill_body, release_body, &p));
        ASSERT_EQ(0, p.fills);
        send_response(c, &res);
        /* Even when the socket can take everything, the first turn must
         * yield to DNS. The final three bytes are a separate fill. */
        ASSERT(server->conns == c && c->idle_timer_id);
        ASSERT_EQ(1, p.fills);
        ASSERT(!p.releases && !p.completions);
        char buf[MT_HTTPD_GENERATE_BYTES + 256];
        ssize_t n = recv(pair[1], buf, sizeof(buf), 0);
        ASSERT(n > (ssize_t)MT_HTTPD_GENERATE_BYTES);
        if (result == COMPLETE) {
            /* A blocked event loop may deliver a timer before EPOLLOUT. */
            ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, c->idle_timer_id));
            on_idle_timeout(loop, c);
        } else { on_conn_writable(loop, pair[0], EPOLLOUT, c); }
        ASSERT_EQ(2, p.fills);
        ASSERT_EQ(1, p.releases);
        ASSERT_EQ(1, p.completions);
        ASSERT_EQ(result == COMPLETE, p.sent);
        if (p.sent) {
            ASSERT(server->conns == c && !c->wbody);
            ASSERT_EQ(3, recv(pair[1], buf, sizeof(buf), 0));
        } else {
            ASSERT(!server->conns);
            ASSERT_EQ(0, recv(pair[1], buf, sizeof(buf), 0));
        }
        close(pair[1]);
        mt_httpd_destroy(server);
        mt_loop_destroy(loop);
        ASSERT_EQ(1, p.releases);
        ASSERT_EQ(1, p.completions);
    }
    PASS();
}

TEST generated_short_write_timeout_disconnect_and_teardown(void)
{
    enum { TIMEOUT, DISCONNECT, TEARDOWN };
    for (int stop = TIMEOUT; stop <= TEARDOWN; ++stop) {
        mt_loop_t *loop;
        mt_httpd_t *server;
        int pair[2], size = 4096;
        ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
        mt_http_conn_t *c = open_connection(server, pair);
        ASSERT(c);
        ASSERT_EQ(0, setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
        generator_probe_t p = {0};
        mt_http_res_t res = {0};
        mt_http_res_on_sent(&res, note_completion, &p);
        ASSERT(mt_http_res_write_generated(&res, 200, NULL, SIZE_MAX, fill_body, release_body, &p));
        send_response(c, &res);
        ASSERT(server->conns == c && c->idle_timer_id);
        size_t sent = c->wbuf_sent;
        int timer = c->idle_timer_id;
        ASSERT(sent && sent < MT_HTTPD_GENERATE_BYTES);
        on_conn_writable(loop, pair[0], EPOLLOUT, c);
        ASSERT_EQ(timer, c->idle_timer_id);
        ASSERT_EQ(sent, c->wbuf_sent);
        char buf[8192];
        while (recv(pair[1], buf, sizeof(buf), 0) > 0) {}
        on_conn_writable(loop, pair[0], EPOLLOUT, c);
        ASSERT(c->idle_timer_id && c->idle_timer_id != timer);
        ASSERT(c->wbuf_sent > sent);
        ASSERT_EQ(1, p.fills);
        ASSERT(!p.releases && !p.completions);
        close(pair[1]);
        if (stop == TIMEOUT) {
            ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, c->idle_timer_id));
            on_idle_timeout(loop, c);
        } else if (stop == DISCONNECT) {
            on_conn_writable(loop, pair[0], EPOLLHUP, c);
        }
        if (stop != TEARDOWN) { ASSERT(!server->conns); }
        mt_httpd_destroy(server);
        mt_loop_destroy(loop);
        ASSERT_EQ(1, p.releases);
        ASSERT_EQ(1, p.completions);
        ASSERT(!p.sent);
    }
    PASS();
}

TEST generated_setup_error_and_replacement_release_once(void)
{
    mt_http_res_t res = {0};
    generator_probe_t initial = {0}, rejected = {0};
    ASSERT(mt_http_res_write_generated(&res, 200, NULL, 10, fill_body, release_body, &initial));
    ASSERT(!mt_http_res_write_generated(&res, 202, NULL, 10, NULL, release_body, &rejected));
    ASSERT_EQ(1, rejected.releases);
    ASSERT_EQ(200, res.status);
    ASSERT_EQ(0, initial.releases);
    mt_http_res_write(&res, 204, NULL, NULL, 0);
    ASSERT_EQ(1, initial.releases);
    ASSERT_EQ(0, initial.fills);
    PASS();
}

TEST incomplete_generator_state_closes_without_sending_headers(void)
{
    mt_loop_t *loop;
    mt_httpd_t *server;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
    for (int i = 0; i < 2; i++) {
        int pair[2];
        mt_http_conn_t *c = open_connection(server, pair);
        ASSERT(c);
        generator_probe_t p = {0};
        mt_http_res_t res = {0};
        mt_http_res_on_sent(&res, note_completion, &p);
        ASSERT(mt_http_res_write_generated(&res, 200, NULL, 10, fill_body, release_body, &p));
        /* Inject a broken internal handoff after successful setup. */
        if (i) { res.generator.next = NULL; }
        else { free(res.body); res.body = NULL; }
        send_response(c, &res);
        ASSERT(!server->conns && !p.fills && !p.sent);
        ASSERT_EQ(1, p.releases);
        ASSERT_EQ(1, p.completions);
        char byte;
        ASSERT_EQ(0, recv(pair[1], &byte, 1, 0));
        close(pair[1]);
    }
    mt_httpd_destroy(server);
    mt_loop_destroy(loop);
    PASS();
}

TEST empty_generated_bodies_release_without_filling(void)
{
    mt_loop_t *loop;
    mt_httpd_t *server;
    int pair[2];
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
    mt_http_conn_t *c = open_connection(server, pair);
    ASSERT(c);
    for (int i = 0; i < 2; ++i) {
        generator_probe_t p = {0};
        mt_http_res_t res = {0};
        mt_http_res_on_sent(&res, note_completion, &p);
        c->close_after_write = i == 1;
        ASSERT(mt_http_res_write_generated(&res, i ? 204 : 200, NULL, i ? 10 : 0,
                                            fill_body, release_body, &p));
        send_response(c, &res);
        ASSERT_EQ(0, p.fills);
        ASSERT_EQ(1, p.releases);
        ASSERT_EQ(1, p.completions);
        ASSERT(p.sent);
        char buf[256] = {0};
        ssize_t n = recv(pair[1], buf, sizeof(buf) - 1, 0);
        ASSERT(n > 4 && strstr(buf, "\r\n\r\n") == buf + n - 4);
        if (i) { ASSERT(!strstr(buf, "Content-Length:")); }
        else { ASSERT(strstr(buf, "Content-Length: 0\r\n")); }
    }
    ASSERT(!server->conns);
    close(pair[1]);
    mt_httpd_destroy(server);
    mt_loop_destroy(loop);
    PASS();
}

static bool prepare_generator(void *ud, mt_http_res_t *res)
{
    generator_probe_t *p = ud;
    if (!p->steps++) { return false; }
    if (!mt_http_res_write_generated(res, 202, "text/plain", 3, fill_body, release_body, p)) {
        mt_http_res_write_error(res, 500, "failed to encode response");
    }
    return true;
}

TEST deferred_generator_after_fetch(void)
{
    enum { READY, NO_STATE, NO_BUFFER, EXPIRED, PEER_GONE, SERVER_GONE };
    for (int mode = READY; mode <= SERVER_GONE; ++mode) {
        mt_loop_t *loop;
        mt_httpd_t *server;
        int pair[2];
        ASSERT_EQ(MT_OK, mt_loop_create(&loop));
        ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
        mt_http_conn_t *c = open_connection(server, pair);
        ASSERT(c);
        mt_http_deferred_t *pending = NULL;
        ASSERT_EQ(MT_OK, mt_httpd_route(server, "POST", "/feed", wait_for_feed, &pending));
        ASSERT_EQ((ssize_t)(sizeof(post) - 1), send(pair[1], post, sizeof(post) - 1, MSG_NOSIGNAL));
        on_conn_readable(loop, pair[0], EPOLLIN, c);
        ASSERT(pending && pending->conn == c && !c->rbuf);
        if (mode == PEER_GONE) {
            close(pair[1]);
            on_conn_readable(loop, pair[0], EPOLLHUP, c);
            ASSERT(!pending->conn);
        } else if (mode == SERVER_GONE) {
            mt_httpd_destroy(server);
            server = NULL;
            ASSERT(!pending->conn);
        }
        generator_probe_t p = {0};
        fail_next_malloc = mode == NO_STATE;
        mt_http_res_prepare(NULL, pending, prepare_generator, release_body, &p);
        ASSERT(!fail_next_malloc);
        ASSERT_EQ(0, p.steps);
        if (mode == READY || mode == NO_BUFFER || mode == EXPIRED) {
            ASSERT(server->conns == c && !c->pending && c->preparing);
            int prior = c->idle_timer_id;
            ASSERT(prior);
            if (mode == READY) {
                ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, prior));
                on_idle_timeout(loop, c);
            } else { on_conn_readable(loop, pair[0], EPOLLOUT, c); }
            ASSERT_EQ(1, p.steps);
            ASSERT_EQ(0, p.releases);
            ASSERT(c->idle_timer_id && c->idle_timer_id != prior);
            ASSERT_EQ(MT_HTTPD_IDLE_TIMEOUT_MS, last_timeout);
            if (mode == EXPIRED) {
                char pad[4096] = {0};
                while (send(pair[0], pad, sizeof(pad), MSG_NOSIGNAL) > 0) {}
                ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);
                ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, c->idle_timer_id));
                on_idle_timeout(loop, c);
                ASSERT(!server->conns);
            } else {
                fail_next_malloc = mode == NO_BUFFER;
                on_conn_readable(loop, pair[0], EPOLLOUT, c);
                ASSERT_EQ(2, p.steps);
            }
        }
        ASSERT(!fail_next_malloc);
        ASSERT_EQ(mode == READY, p.fills);
        ASSERT_EQ(1, p.releases);
        if (mode == READY || mode == NO_BUFFER || mode == NO_STATE) {
            ASSERT(server->conns == c && !c->pending);
            char buf[512] = {0};
            ASSERT(recv(pair[1], buf, sizeof(buf) - 1, 0) > 0);
            if (mode == READY) {
                ASSERT(strstr(buf, "202 Accepted\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n"));
                ASSERT(strstr(buf, "\r\n\r\nxxx"));
            } else {
                ASSERT(strstr(buf, "500 Internal Server Error"));
                ASSERT(strstr(buf, mode == NO_STATE ? "{\"error\":\"out of memory\"}" :
                                                       "{\"error\":\"failed to encode response\"}"));
            }
        }
        if (mode != PEER_GONE) { close(pair[1]); }
        mt_httpd_destroy(server);
        mt_loop_destroy(loop);
        ASSERT_EQ(1, p.releases);
    }
    PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(deferred_write_timeout_tracks_progress);
    RUN_TEST(delayed_maintenance_probes_an_idle_event_stream_before_timing_out);
    RUN_TEST(late_fetch_completion_after_deadline_is_safe);
    RUN_TEST(generated_reply_releases_input_before_first_write);
    RUN_TEST(generated_response_yields_and_rejects_length_mismatches);
    RUN_TEST(generated_short_write_timeout_disconnect_and_teardown);
    RUN_TEST(generated_setup_error_and_replacement_release_once);
    RUN_TEST(incomplete_generator_state_closes_without_sending_headers);
    RUN_TEST(empty_generated_bodies_release_without_filling);
    RUN_TEST(deferred_generator_after_fetch);
    GREATEST_MAIN_END();
}
