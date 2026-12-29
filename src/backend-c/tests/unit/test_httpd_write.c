/* Exercise the finite-response timer with a real, deliberately full socket
 * buffer. Inspect timer identities to avoid wall-clock sleeps and races. */
#include "greatest.h"
#include "../../src/api/httpd.c"

TEST deferred_write_timeout_tracks_progress(void)
{
    mt_loop_t *loop;
    mt_httpd_t *server;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    ASSERT_EQ(MT_OK, mt_httpd_create(loop, &server));
    int pair[2], size = 8192;
    ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
    ASSERT_EQ(0, setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
    mt_http_conn_t *c = conn_new(server, pair[0]);
    ASSERT(c);
    server->conns = c;
    server->n_conns = 1;
    ASSERT_EQ(MT_OK, mt_loop_add_fd(loop, c->fd, EPOLLIN, on_conn_readable, c));
    reset_idle_timer(c);
    int prior = c->idle_timer_id;
    ASSERT(prior);
    char buf[8192] = {0};
    while (send(pair[0], buf, sizeof(buf), MSG_NOSIGNAL) > 0) {}
    ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);

    c->req.conn = c;
    mt_http_res_t res = {0};
    mt_http_deferred_t *pending = mt_http_res_defer(&c->req, &res);
    ASSERT(pending);
    cJSON *body = cJSON_CreateArray();
    ASSERT(body);
    memset(buf, 'x', sizeof(buf) - 1);
    for (size_t i = 0; i < 128; i++) {
        ASSERT(mt_json_append(body, cJSON_CreateStringReference(buf)));
    }
    mt_http_deferred_json(pending, 200, body);
    ASSERT(server->conns == c && !c->pending);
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

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(deferred_write_timeout_tracks_progress);
    GREATEST_MAIN_END();
}
