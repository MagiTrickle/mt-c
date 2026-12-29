#include "greatest.h"

#include <pthread.h>
#include <stdbool.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "magitrickle/loop.h"

/* one-shot timer stops the loop */
static void stop_timer_cb(mt_loop_t *loop, void *ud)
{
    int *fired = ud;
    (*fired)++;
    mt_loop_stop(loop);
}

TEST oneshot_timer_fires_and_stops(void)
{
    mt_loop_t *loop = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    int fired = 0;
    ASSERT_EQ(MT_OK,
              mt_loop_add_timer(loop, 10, 0, stop_timer_cb, &fired, NULL));
    ASSERT_EQ(MT_OK, mt_loop_run(loop));
    ASSERT_EQ(1, fired);
    mt_loop_destroy(loop);
    PASS();
}

struct periodic_ctx {
    int fires;
};

static void periodic_cb(mt_loop_t *loop, void *ud)
{
    struct periodic_ctx *ctx = ud;
    ctx->fires++;
    if (ctx->fires >= 3) {
        mt_loop_stop(loop);
    }
}

TEST periodic_timer_fires_repeatedly(void)
{
    mt_loop_t *loop = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    struct periodic_ctx ctx = {0};
    ASSERT_EQ(MT_OK,
              mt_loop_add_timer(loop, 5, 5, periodic_cb, &ctx, NULL));
    ASSERT_EQ(MT_OK, mt_loop_run(loop));
    ASSERT_EQ(3, ctx.fires);
    mt_loop_destroy(loop);
    PASS();
}

struct pipe_ctx {
    char buf[16];
    ssize_t n;
};

static void pipe_cb(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    struct pipe_ctx *ctx = ud;
    (void)events;
    ctx->n = read(fd, ctx->buf, sizeof(ctx->buf));
    mt_loop_stop(loop);
}

TEST fd_readable_event_delivers_data(void)
{
    mt_loop_t *loop = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));

    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    struct pipe_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ASSERT_EQ(MT_OK, mt_loop_add_fd(loop, fds[0], EPOLLIN, pipe_cb, &ctx));

    ASSERT_EQ(5, write(fds[1], "hello", 5));
    ASSERT_EQ(MT_OK, mt_loop_run(loop));
    ASSERT_EQ(5, ctx.n);
    ASSERT_EQ(0, memcmp(ctx.buf, "hello", 5));

    ASSERT_EQ(MT_OK, mt_loop_del_fd(loop, fds[0]));
    close(fds[0]);
    close(fds[1]);
    mt_loop_destroy(loop);
    PASS();
}

static void post_cb(mt_loop_t *loop, void *ud)
{
    int *hit = ud;
    (*hit)++;
    mt_loop_stop(loop);
}

static void *poster_thread(void *arg)
{
    mt_loop_t *loop = arg;
    /* give the loop a moment to start */
    struct timespec delay = {0, 10000000L};
    nanosleep(&delay, NULL);
    static int hit = 0;
    mt_loop_post(loop, post_cb, &hit);
    return &hit;
}

TEST cross_thread_post_executes_on_loop(void)
{
    mt_loop_t *loop = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));

    pthread_t th;
    ASSERT_EQ(0, pthread_create(&th, NULL, poster_thread, loop));
    ASSERT_EQ(MT_OK, mt_loop_run(loop));

    void *ret = NULL;
    pthread_join(th, &ret);
    ASSERT_EQ(1, *(int *)ret);
    mt_loop_destroy(loop);
    PASS();
}

TEST del_timer_prevents_firing(void)
{
    mt_loop_t *loop = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    int fired = 0;
    int cancel_id = 0;
    ASSERT_EQ(MT_OK, mt_loop_add_timer(loop, 50, 0, stop_timer_cb, &fired,
                                       &cancel_id));
    ASSERT_EQ(MT_OK, mt_loop_del_timer(loop, cancel_id));
    /* a second timer stops the loop; the cancelled one must not fire */
    int stop_fired = 0;
    ASSERT_EQ(MT_OK,
              mt_loop_add_timer(loop, 80, 0, stop_timer_cb, &stop_fired,
                                NULL));
    ASSERT_EQ(MT_OK, mt_loop_run(loop));
    ASSERT_EQ(0, fired);
    ASSERT_EQ(1, stop_fired);
    mt_loop_destroy(loop);
    PASS();
}

struct fairness_ctx {
    int write_fd;
    unsigned timer_calls;
    bool adding, recursive, fd_seen;
    mt_err_t error;
};

static void immediate_again(mt_loop_t *loop, void *ud)
{
    struct fairness_ctx *ctx = ud;
    ctx->recursive = ctx->recursive || ctx->adding;
    ctx->timer_calls++;
    if (ctx->timer_calls == 1) {
        if (write(ctx->write_fd, "x", 1) != 1) {
            ctx->error = MT_ERR_IO;
            mt_loop_stop(loop);
            return;
        }
    }
    if (ctx->timer_calls >= 64) {
        mt_loop_stop(loop);
        return;
    }
    ctx->adding = true;
    ctx->error = mt_loop_add_timer(loop, 0, 0, immediate_again, ctx, NULL);
    ctx->adding = false;
    if (ctx->error != MT_OK) { mt_loop_stop(loop); }
}

static void fairness_fd(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)events;
    struct fairness_ctx *ctx = ud;
    char byte;
    ctx->fd_seen = read(fd, &byte, 1) == 1;
    mt_loop_stop(loop);
}

TEST immediate_timer_chain_does_not_recurse_or_starve_a_ready_fd(void)
{
    mt_loop_t *loop = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&loop));
    int fds[2];
    ASSERT_EQ(0, pipe(fds));
    struct fairness_ctx ctx = {.write_fd = fds[1]};
    ASSERT_EQ(MT_OK, mt_loop_add_fd(loop, fds[0], EPOLLIN, fairness_fd, &ctx));
    ASSERT_EQ(MT_OK, mt_loop_add_timer(loop, 0, 0, immediate_again, &ctx, NULL));
    ASSERT_EQ(MT_OK, mt_loop_run(loop));
    ASSERT_EQ(MT_OK, ctx.error);
    ASSERT(!ctx.recursive);
    ASSERT(ctx.fd_seen);
    ASSERT(ctx.timer_calls > 0 && ctx.timer_calls < 64);
    ASSERT_EQ(MT_OK, mt_loop_del_fd(loop, fds[0]));
    close(fds[0]); close(fds[1]);
    mt_loop_destroy(loop);
    PASS();
}

struct child_ctx {
    mt_loop_t *parent;
    mt_err_t nested_run;
    int reads;
};

static void child_read(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)events;
    struct child_ctx *ctx = ud;
    char byte;
    if (read(fd, &byte, 1) == 1 && ++ctx->reads == 1) {
        /* The pipe remains readable and the parent has a post pending. */
        mt_loop_poll_child(loop);
        mt_loop_poll_child(ctx->parent);
        ctx->nested_run = mt_loop_run(ctx->parent);
    }
}

TEST child_poll_is_one_isolated_nonrecursive_batch(void)
{
    struct child_ctx ctx = {0};
    mt_loop_t *child = NULL, *nested = NULL;
    ASSERT_EQ(MT_OK, mt_loop_create(&ctx.parent));
    ASSERT_EQ(MT_OK, mt_loop_create_child(ctx.parent, &child));
    ASSERT_EQ(MT_ERR_STATE, mt_loop_create_child(child, &nested));
    ASSERT_EQ(MT_ERR_STATE, mt_loop_run(child));
    int fds[2], posts = 0;
    ASSERT_EQ(0, pipe(fds));
    ASSERT_EQ(MT_OK, mt_loop_add_fd(child, fds[0], EPOLLIN, child_read, &ctx));
    ASSERT_EQ(MT_OK, mt_loop_post(ctx.parent, post_cb, &posts));
    mt_loop_poll_child(child); /* empty, must not block */
    ASSERT_EQ(2, write(fds[1], "ab", 2));
    mt_loop_poll_child(child);
    ASSERT_EQ(1, ctx.reads);
    ASSERT_EQ(MT_ERR_STATE, ctx.nested_run);
    mt_loop_poll_child(child);
    ASSERT_EQ(2, ctx.reads);
    ASSERT_EQ(0, posts);
    ASSERT_EQ(MT_OK, mt_loop_run(ctx.parent));
    ASSERT_EQ(1, posts);
    ASSERT_EQ(1, write(fds[1], "c", 1));
    mt_loop_poll_child(child); /* stopped with a byte ready */
    ASSERT_EQ(2, ctx.reads);
    ASSERT_EQ(MT_OK, mt_loop_del_fd(child, fds[0]));
    close(fds[0]); close(fds[1]);
    mt_loop_destroy(child);
    mt_loop_destroy(ctx.parent);
    PASS();
}

TEST parent_dispatches_child_timer_and_shares_stop(void)
{
    mt_loop_t *parent = NULL, *child = NULL;
    int fired = 0, timeout = 0, id = 0;
    ASSERT_EQ(MT_OK, mt_loop_create(&parent));
    ASSERT_EQ(MT_OK, mt_loop_create_child(parent, &child));
    ASSERT_EQ(MT_OK, mt_loop_add_timer(parent, 500, 0, stop_timer_cb,
                                       &timeout, NULL));
    ASSERT_EQ(MT_OK, mt_loop_add_reusable_timer(child, 1, 0, stop_timer_cb,
                                                &fired, &id));
    ASSERT_EQ(MT_OK, mt_loop_run(parent));
    ASSERT_EQ(1, fired);
    ASSERT_EQ(0, timeout);
    ASSERT_EQ(MT_ERR_NOENT, mt_loop_del_timer(child, id));
    mt_loop_destroy(child);
    mt_loop_destroy(parent);
    PASS();
}

static void child_post(mt_loop_t *loop, void *ud)
{
    (void)loop;
    (*(int *)ud)++;
}

static void poll_and_destroy_child(mt_loop_t *loop, void *ud)
{
    (void)loop;
    /* The parent may already hold a ready event for this child's epfd. */
    mt_loop_poll_child(ud);
    mt_loop_destroy(ud);
}

TEST parent_can_retire_a_ready_child_in_its_own_batch(void)
{
    mt_loop_t *parent = NULL, *child = NULL;
    int posts = 0, fired = 0;
    ASSERT_EQ(MT_OK, mt_loop_create(&parent));
    ASSERT_EQ(MT_OK, mt_loop_create_child(parent, &child));
    ASSERT_EQ(MT_OK, mt_loop_post(parent, poll_and_destroy_child, child));
    ASSERT_EQ(MT_OK, mt_loop_post(child, child_post, &posts));
    ASSERT_EQ(MT_OK, mt_loop_add_timer(parent, 5, 0, stop_timer_cb,
                                       &fired, NULL));
    ASSERT_EQ(MT_OK, mt_loop_run(parent));
    ASSERT_EQ(1, posts);
    ASSERT_EQ(1, fired);
    mt_loop_destroy(parent);
    PASS();
}

TEST child_descriptor_exhaustion_leaves_parent_usable(void)
{
    pid_t pid = fork();
    ASSERT(pid >= 0);
    if (pid == 0) {
        struct rlimit saved;
        mt_loop_t *parent = NULL, *child = NULL;
        if (mt_loop_create(&parent) != MT_OK || getrlimit(RLIMIT_NOFILE, &saved)) { _exit(1); }
        struct rlimit limit = saved;
        limit.rlim_cur = 0;
        if (setrlimit(RLIMIT_NOFILE, &limit)) { _exit(2); }
        mt_err_t err = mt_loop_create_child(parent, &child);
        if (setrlimit(RLIMIT_NOFILE, &saved)) { _exit(3); }
        if (err != MT_ERR_SYS || child) { _exit(4); }
        if (mt_loop_create_child(parent, &child) != MT_OK) { _exit(5); }
        mt_loop_destroy(child);
        mt_loop_destroy(parent);
        _exit(0);
    }
    int status;
    ASSERT_EQ(pid, waitpid(pid, &status, 0));
    ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(oneshot_timer_fires_and_stops);
    RUN_TEST(periodic_timer_fires_repeatedly);
    RUN_TEST(fd_readable_event_delivers_data);
    RUN_TEST(cross_thread_post_executes_on_loop);
    RUN_TEST(del_timer_prevents_firing);
    RUN_TEST(immediate_timer_chain_does_not_recurse_or_starve_a_ready_fd);
    RUN_TEST(child_poll_is_one_isolated_nonrecursive_batch);
    RUN_TEST(parent_dispatches_child_timer_and_shares_stop);
    RUN_TEST(parent_can_retire_a_ready_child_in_its_own_batch);
    RUN_TEST(child_descriptor_exhaustion_leaves_parent_usable);
    GREATEST_MAIN_END();
}
