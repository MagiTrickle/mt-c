#include "greatest.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "magitrickle/version.h"
#include "magitrickle/yamlio.h"

int __real_fsync(int fd);
int __wrap_fsync(int fd);
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);

typedef struct {
    pthread_t owner;
    atomic_bool waiting, released;
    bool fail_io, reject_thread, timed_out, wrong_thread;
    unsigned direct, attempts;
} probe_t;

static probe_t *active;

int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                          void *(*fn)(void *), void *ud)
{
    if (active) {
        active->attempts++;
        if (active->reject_thread) { return EAGAIN; }
    }
    return __real_pthread_create(thread, attr, fn, ud);
}

int __wrap_fsync(int fd)
{
    struct stat st;
    probe_t *p = active;
    if (!p || fstat(fd, &st) || !S_ISREG(st.st_mode)) { return __real_fsync(fd); }

    if (pthread_equal(pthread_self(), p->owner)) {
        p->direct++;
    } else {
        /* Only a progress callback on the event loop can unblock us.
         * Bound the wait so a regression fails instead of hanging CI. */
        atomic_store(&p->waiting, true);
        const struct timespec delay = {.tv_nsec = 1000000};
        for (int i = 0; i < 3000 && !atomic_load(&p->released); i++) {
            nanosleep(&delay, NULL);
        }
        p->timed_out = !atomic_load(&p->released);
    }
    if (p->fail_io) { errno = EIO; return -1; }
    return __real_fsync(fd);
}

static void progress(void *ud)
{
    probe_t *p = ud;
    if (!pthread_equal(pthread_self(), p->owner)) { p->wrong_thread = true; }
    if (atomic_load(&p->waiting)) { atomic_store(&p->released, true); }
}

TEST slow_file_sync_preserves_loop_ownership_and_atomicity(void)
{
    char dir[] = "/tmp/mt-sync-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    cfg.app.http_web.host.port = 44001;
    ASSERT_EQ(MT_OK, mt_config_export_file(&cfg, MT_CONFIG_VERSION, path, MT_CONFIG_COMPACT));
    struct stat first, after;
    ASSERT_EQ(0, stat(path, &first));

    for (int step = 0; step < 3; step++) {
        /* Compare the existing file, fail the new data sync, then succeed. */
        if (step) { cfg.app.http_web.host.port = 44002; }
        probe_t p = {.owner = pthread_self(), .fail_io = step == 1};
        active = &p;
        mt_err_t err = mt_config_save_with_progress(&cfg, MT_CONFIG_VERSION, path, progress, &p);
        active = NULL;
        ASSERT_EQ(step == 1 ? MT_ERR_IO : MT_OK, err);
        ASSERT_EQ(0u, p.direct);
        ASSERT(atomic_load(&p.released) && !p.timed_out && !p.wrong_thread);
        ASSERT_EQ(0, stat(path, &after));
        ASSERT((step == 2) == (after.st_ino != first.st_ino));
        mt_config_t readback;
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&readback));
        ASSERT_EQ(MT_OK, mt_config_load_file(&readback, path));
        ASSERT_EQ(step == 2 ? 44002 : 44001, readback.app.http_web.host.port);
        mt_config_clear(&readback);
    }

    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

TEST sync_falls_back_without_skipping_the_write_barrier(void)
{
    char dir[] = "/tmp/mt-sync-XXXXXX", path[128];
    ASSERT(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    mt_config_t cfg;
    ASSERT_EQ(MT_OK, mt_config_init_defaults(&cfg));
    for (int step = 0; step < 3; step++) {
        probe_t p = {.owner = pthread_self(), .reject_thread = true, .fail_io = step == 1};
        active = &p;
        mt_err_t err = mt_config_save_with_progress(&cfg, MT_CONFIG_VERSION, path, step ? progress : NULL, &p);
        active = NULL;
        ASSERT_EQ(step == 1 ? MT_ERR_IO : MT_OK, err);
        ASSERT_EQ(1u, p.direct);
        ASSERT((p.attempts != 0) == (step != 0));
    }
    mt_config_clear(&cfg);
    ASSERT_EQ(0, unlink(path));
    ASSERT_EQ(0, rmdir(dir));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(slow_file_sync_preserves_loop_ownership_and_atomicity);
    RUN_TEST(sync_falls_back_without_skipping_the_write_barrier);
    GREATEST_MAIN_END();
}
