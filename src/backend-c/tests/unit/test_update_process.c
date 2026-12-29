/* Exercise the real system-package handoff, never a real package manager. */
#define _GNU_SOURCE
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

/* The shell receives the unique result directory as $6. Scope pidof
 * to this handoff, even across simultaneous runs of the same suite. */
#define MT_UPDATE_PROCESS_NAME "mt-up-${6##*-}"
#define MT_UPDATE_DAEMON_PATH "$6/installed"
static char test_release_verify_tool[PATH_MAX];
static char test_release_keys_dir[PATH_MAX];
static char test_release_public_key[PATH_MAX];
#define RELEASE_VERIFY_TOOL test_release_verify_tool
#define RELEASE_KEYS_DIR test_release_keys_dir
#define RELEASE_PUBLIC_KEY test_release_public_key

#if defined(MT_TEST_ENTWARE_SHELL)
/* Keep the production Entware path selection, but execute a real host shell.
 * A regression to the firmware /bin/sh must fail rather than silently pass
 * because the CI host happens to have a fully functional POSIX /bin/sh. */
static bool fixture_shell_available = true;
static bool fixture_shell_checked;
static int fixture_access(const char *path, int mode) {
    if (strcmp(path, "/opt/bin/sh") == 0) {
        fixture_shell_checked = true;
        if (fixture_shell_available) { return 0; }
        errno = ENOENT;
        return -1;
    }
    if (strcmp(path, "/opt/bin/opkg") == 0) { return 0; }
    return access(path, mode);
}
static uid_t fixture_geteuid(void) { return 0; }
static int fixture_execve(const char *path, char *const args[], char *const env[]) {
    if (strcmp(path, RELEASE_VERIFY_TOOL) == 0) { return execve(path, args, env); }
    if (strcmp(path, "/opt/bin/sh") == 0) {
        if (!fixture_shell_available) { errno = ENOENT; return -1; }
        return execve("/bin/sh", args, env);
    }
    errno = ENOEXEC;
    return -1;
}
#define access fixture_access
#define geteuid fixture_geteuid
#define execve fixture_execve
#endif

static int fixture_fstat(int fd, struct stat *st) {
#if defined(SYS_fstat) && defined(__LP64__)
    /* The install shell deliberately drops fakeroot's preload/environment.
     * Its file changes can leave stale inode modes in the parent fakeroot.
     * Use the real stat on hosts with the matching 64-bit kernel ABI. */
    int result = (int)syscall(SYS_fstat, fd, st);
#else
    int result = fstat(fd, st);
#endif
    if (result == 0) { st->st_uid = 0; }
    return result;
}
#define fstat fixture_fstat
#include "../../src/platform/update.c"
#undef fstat
#if defined(MT_TEST_ENTWARE_SHELL)
#undef access
#undef geteuid
#undef execve
#endif

static void script(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    assert(fd >= 0 && write_all(fd, text, strlen(text)) && close(fd) == 0);
}

static void wait_file(const char *path) {
    for (unsigned i = 0; i < 500; i++) {
        if (access(path, F_OK) == 0) { return; }
        usleep(10000);
    }
    assert(!"timed out waiting for fixture");
}

static void download_write_failure(void) {
    /* Removing the guessed preflight must not hide an actual ENOSPC. */
    int fd = open("/dev/full", O_WRONLY | O_CLOEXEC);
    assert(fd >= 0);
    char chunk[] = "package bytes";
    transfer_t transfer = {.fd = fd, .limit = sizeof(chunk) - 1};
    mt_sha256_init(&transfer.hash);
    errno = 0;
    assert(receive(chunk, 1, sizeof(chunk) - 1, &transfer) == 0);
    assert(errno == ENOSPC);
    assert(transfer.len == 0);
    assert(close(fd) == 0);
}

static void saved_result_validation(void) {
    char root[] = "/tmp/mt-package-result-XXXXXX";
    assert(mkdtemp(root));
    int dir = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);
    update_job_t job = {.job_id = "0123456789abcdef0123456789abcdef", .tag = "0.8.7.6", .release_id = 100};
    assert(save_attempt(dir, &job));
    int fd = openat(dir, "result", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(fd >= 0 && write_all(fd, "install 7\n", 10) && close(fd) == 0);
    /* UTF-8 may be cut at either end of tail output. Embedded NUL/control
     * bytes must not truncate the rest of the package-manager diagnostic. */
    const char output[] = "\x80\xff\0\x1b" "\xd0\x9e\xd1\x88\xd0\xb8\xd0\xb1\xd0\xba\xd0\xb0\n" "\xe2\x82";
    const char expected[] = "??  " "\xd0\x9e\xd1\x88\xd0\xb8\xd0\xb1\xd0\xba\xd0\xb0\n??";
    fd = openat(dir, "output", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(fd >= 0 && write_all(fd, output, sizeof(output) - 1) && close(fd) == 0);
    install_result_t result = {0};
    assert(read_install_result(dir, &result) == 1);
    assert(!strcmp(result.output, expected) && result.exit_code == 7);
    assert(!strcmp(result.stage, "failed"));
    /* Deterministically exercise the installer's clean environment boundary:
     * fakeroot remembers 0644 while the real child restores private mode. */
    fd = openat(dir, "output", O_WRONLY | O_CLOEXEC);
    assert(fd >= 0 && fchmod(fd, 0644) == 0 && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1); /* real unsafe mode is rejected */
    char output_path[512];
    snprintf(output_path, sizeof(output_path), "%s/output", root);
    pid_t mode_child = fork();
    assert(mode_child >= 0);
    if (mode_child == 0) {
        char *const args[] = {"chmod", "600", output_path, NULL};
        char *const env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
        execve("/bin/chmod", args, env);
        _exit(127);
    }
    int mode_status;
    assert(waitpid(mode_child, &mode_status, 0) == mode_child && mode_status == 0);
    assert(read_install_result(dir, &result) == 1);
    assert(!strcmp(result.output, expected) && result.exit_code == 7);
    fd = openat(dir, "output", O_WRONLY | O_TRUNC | O_CLOEXEC);
    assert(fd >= 0 && ftruncate(fd, UPDATE_OUTPUT_LIMIT + 1) == 0 && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1);
    assert(unlinkat(dir, "output", 0) == 0);
    assert(symlinkat("/dev/null", dir, "output") == 0);
    assert(read_install_result(dir, &result) == -1);
    assert(unlinkat(dir, "output", 0) == 0);
    fd = openat(dir, "result", O_WRONLY | O_TRUNC | O_CLOEXEC);
    assert(fd >= 0 && write_all(fd, "restart 999\n", 12) && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1);
    fd = openat(dir, "result", O_WRONLY | O_TRUNC | O_CLOEXEC);
    const char overflow[] = "install 4294967296\n";
    assert(fd >= 0 && write_all(fd, overflow, sizeof(overflow) - 1) && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1);
    snprintf(job.job_id, sizeof(job.job_id), "fedcba9876543210fedcba9876543210");
    assert(save_attempt(dir, &job));
    memset(&result, 0, sizeof(result));
    assert(read_install_result(dir, &result) == 1);
    assert(!strcmp(result.stage, "interrupted") && result.exit_code == -1);
    assert(!strcmp(result.job.job_id, job.job_id) && !result.output[0]);
    assert(unlinkat(dir, "attempt", 0) == 0);
    assert(read_install_result(dir, &result) == 0);
    close(dir);
    assert(rmdir(root) == 0);
}

static pid_t healthy_daemon(const char *root) {
    char name[16];
    snprintf(name, sizeof(name), "mt-up-%s", strrchr(root, '-') + 1);
    int ready[2];
    assert(pipe2(ready, O_CLOEXEC) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(ready[0]);
        execl("/bin/sleep", name, "60", (char *)NULL);
        (void)write_all(ready[1], "x", 1);
        _exit(127);
    }
    close(ready[1]);
    char error;
    assert(read(ready[0], &error, 1) == 0); /* exec completed before pidof */
    close(ready[0]);
    return pid;
}

enum daemon_fixture { ABSENT, UNCHANGED, REPLACED, WRONG_EXECUTABLE };

static void handoff(bool apk, int manager_status, int init_status, unsigned closed_stdio, bool noisy,
                    enum daemon_fixture service) {
    char root[] = "/tmp/mt-package-handoff-XXXXXX";
    assert(mkdtemp(root));
    int dir = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);
    char temp[512], package[512], manager[512], init[512], ready[512], gate[512], restarted[512], started[512];
    snprintf(temp, sizeof(temp), "%s/payload", root);
    snprintf(package, sizeof(package), "%s/payload/package.%s", root, apk ? "apk" : "ipk");
    snprintf(manager, sizeof(manager), "%s/manager", root);
    snprintf(init, sizeof(init), "%s/init", root);
    snprintf(ready, sizeof(ready), "%s/ready", root);
    snprintf(gate, sizeof(gate), "%s/gate", root);
    snprintf(restarted, sizeof(restarted), "%s/restarted", root);
    snprintf(started, sizeof(started), "%s/started", root);
    assert(mkdir(temp, 0700) == 0);
    script(package, "verified package fixture\n");
    update_job_t job = {.job_id = "0123456789abcdef0123456789abcdef", .tag = "0.8.7.6", .release_id = 100};
    assert(save_attempt(dir, &job));
    install_result_t pending = {0};
    assert(read_install_result(dir, &pending) == 1 && !strcmp(pending.stage, "interrupted"));
    char text[4096];
    /* Exact argument counts also reject flags that bypass package trust. */
    snprintf(text, sizeof(text),
        "#!/bin/sh\nset -eu\n[ ! -e /proc/self/fd/3 ]\n[ ! -e /proc/self/fd/19 ]\n"
        "[ \"$#\" -eq %d ]\n%s[ -f \"$%d\" ]\n"
        "%secho package-manager-progress\necho package-manager-diagnostics >&2\ntouch '%s'\n"
        "while [ ! -f '%s' ]; do sleep 0.01; done\nexit %d\n",
        apk ? 4 : 2,
        apk ? "[ \"$1\" = '--keys-dir' ]\n[ -d \"$2\" ]\n[ \"$3\" = 'add' ]\n" :
              "[ \"$1\" = 'install' ]\n",
        apk ? 4 : 2, noisy ? "head -c 20000 /dev/zero | tr '\\000' x\n" : "", ready, gate, manager_status);
    script(manager, text);
    snprintf(text, sizeof(text), "#!/bin/sh\nset -eu\n[ \"$#\" -eq 1 ]\n"
        "[ ! -e /proc/self/fd/3 ]\n[ ! -e /proc/self/fd/19 ]\ncase \"$1\" in\n"
        "  start) touch '%s'; echo service-start-diagnostics >&2;;\n"
        "  restart) touch '%s'; echo service-restart-diagnostics >&2;;\n"
        "  *) exit 99;;\nesac\nexit %d\n", started, restarted, init_status);
    script(init, text);
    assert(symlinkat(service == WRONG_EXECUTABLE ? manager : "/bin/sleep", dir, "installed") == 0);
    pid_t healthy = service != ABSENT ? healthy_daemon(root) : 0;
    int notice[2];
    assert(pipe2(notice, O_CLOEXEC) == 0);
    pid_t daemon = fork();
    assert(daemon >= 0);
    if (daemon == 0) {
        close(notice[0]);
        assert(setsid() >= 0);
        int lock = open_lock(dir);
        assert(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0);
        int inherited = open("/dev/null", O_RDONLY);
        assert(inherited >= 0 && dup2(inherited, 19) == 19);
        assert(fcntl(19, F_SETFD, 0) == 0); /* Intentionally non-CLOEXEC. */
        /* Simulate service managers that close some or all stdio fds. */
        for (int stream = 0; stream < 3; stream++) {
            if (closed_stdio & (1U << stream)) { close(stream); }
        }
        assert(launch_install(lock, manager, package, init, temp, apk, "/dev/null", root, temp));
        close(lock);
        assert(write_all(notice[1], "x", 1));
        close(notice[1]);
        for (;;) { pause(); }
    }
    close(notice[1]);
    char byte;
    assert(read(notice[0], &byte, 1) == 1);
    close(notice[0]);
    wait_file(ready);
    /* The launching daemon and its process group die mid-transaction. */
    assert(kill(-daemon, SIGTERM) == 0);
    int status;
    assert(waitpid(daemon, &status, 0) == daemon && WIFSIGNALED(status));
    int lock = open_lock(dir);
    assert(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == -1);
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    if (service == REPLACED || service == WRONG_EXECUTABLE) {
        /* Simulate a successful postinst which already restarted the service. */
        assert(kill(healthy, SIGTERM) == 0);
        assert(waitpid(healthy, &status, 0) == healthy && WIFSIGNALED(status));
        healthy = healthy_daemon(root);
    }
    script(gate, "continue\n");
    bool unlocked = false;
    for (unsigned i = 0; i < 500; i++) {
        if (flock(lock, LOCK_EX | LOCK_NB) == 0) { unlocked = true; break; }
        usleep(10000);
    }
    assert(unlocked);
    bool check_only = false;
#if defined(MT_PLATFORM_ENTWARE) && defined(MT_ENTWARE_KN)
    check_only = service == REPLACED && !manager_status;
#endif
    bool recovery_start = manager_status != 0 && service == ABSENT;
    assert(access(restarted, F_OK) == (manager_status || check_only ? -1 : 0));
    assert(access(started, F_OK) == (recovery_start || check_only ? 0 : -1));
    install_result_t saved = {0};
    assert(read_install_result(dir, &saved) == 1);
    assert(!strcmp(saved.job.job_id, job.job_id) && !strcmp(saved.job.tag, job.tag));
    assert(saved.job.release_id == 100 && !strcmp(saved.job.target_version, "0.8.7.6"));
    assert(saved.job.target_revision == 1);
    assert(saved.exit_code == (manager_status ? manager_status : init_status));
    assert(!strcmp(saved.stage, saved.exit_code ? "failed" : "succeeded"));
    assert(strstr(saved.output, "package-manager-progress") && strstr(saved.output, "package-manager-diagnostics"));
    if (recovery_start || check_only) { assert(strstr(saved.output, "service-start-diagnostics")); }
    if (!manager_status && !check_only) { assert(strstr(saved.output, "service-restart-diagnostics")); }
    assert(strlen(saved.output) <= UPDATE_OUTPUT_LIMIT);
    if (noisy) { assert(strlen(saved.output) == UPDATE_OUTPUT_LIMIT); }
    if (manager_status) { assert(!strcmp(saved.error, "Package installation failed")); }
    else if (init_status) { assert(!strcmp(saved.error, "Service restart failed")); }
    assert(access(package, F_OK) == -1 && access(temp, F_OK) == -1);
    assert(faccessat(dir, "install.log", F_OK, 0) == -1);
    assert(faccessat(dir, "status.json", F_OK, 0) == -1);
    assert(faccessat(dir, "request.json", F_OK, 0) == -1);
    if (healthy > 0) {
        assert(kill(healthy, 0) == 0); /* no start/restart disturbed the live service */
        assert(kill(healthy, SIGTERM) == 0);
        assert(waitpid(healthy, &status, 0) == healthy && WIFSIGNALED(status));
    }
    close(lock);
    unlink(manager); unlink(init); unlink(ready); unlink(gate); unlink(restarted); unlink(started);
    assert(unlinkat(dir, "installed", 0) == 0);
    assert(unlinkat(dir, "attempt", 0) == 0);
    assert(unlinkat(dir, "result", 0) == 0);
    assert(unlinkat(dir, "output", 0) == 0);
    assert(unlinkat(dir, "lock", 0) == 0);
    close(dir);
    assert(rmdir(root) == 0);
}

static void repeated_failure_cleanup(bool apk, int manager_status) {
    char root[] = "/tmp/mt-package-retry-XXXXXX";
    assert(mkdtemp(root));
    int dir = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);
    char temp[512], package[512], manager[512], init[512];
    snprintf(temp, sizeof(temp), "%s/payload", root);
    snprintf(package, sizeof(package), "%s/payload/package.%s", root, apk ? "apk" : "ipk");
    snprintf(manager, sizeof(manager), "%s/manager", root);
    snprintf(init, sizeof(init), "%s/init", root);
    script(init, "#!/bin/sh\nexit 23\n");
    update_job_t job = {.tag = "0.8.7.6", .release_id = 100};
    for (unsigned attempt = 1; attempt <= 3; attempt++) {
        /* Reuse the real last-result directory without clearing it between
         * rejected installs/restarts, just as repeated Update presses do. */
        assert(mkdir(temp, 0700) == 0);
        script(package, "verified package fixture\n");
        snprintf(job.job_id, sizeof(job.job_id), "%032u", attempt);
        assert(save_attempt(dir, &job));
        char text[128], expected[32];
        snprintf(expected, sizeof(expected), "retry %u\n", attempt);
        snprintf(text, sizeof(text), "#!/bin/sh\necho 'retry %u' >&2\nexit %d\n", attempt, manager_status);
        script(manager, text);
        int lock = open_lock(dir);
        assert(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0);
        assert(launch_install(lock, manager, package, init, temp, apk, "/dev/null", root, temp));
        close(lock);
        lock = open_lock(dir);
        assert(lock >= 0);
        bool unlocked = false;
        for (unsigned i = 0; i < 500; i++) {
            if (flock(lock, LOCK_EX | LOCK_NB) == 0) { unlocked = true; break; }
            usleep(10000);
        }
        assert(unlocked);
        install_result_t saved = {0};
        assert(read_install_result(dir, &saved) == 1);
        assert(!strcmp(saved.job.job_id, job.job_id) && !strcmp(saved.stage, "failed"));
        assert(saved.exit_code == (manager_status ? manager_status : 23));
        assert(!strcmp(saved.output, expected)); /* only this attempt is kept */
        assert(access(package, F_OK) == -1 && errno == ENOENT);
        assert(access(temp, F_OK) == -1 && errno == ENOENT);
        assert(faccessat(dir, "attempt.tmp", F_OK, 0) == -1 && errno == ENOENT);
        assert(faccessat(dir, "result.tmp", F_OK, 0) == -1 && errno == ENOENT);
        assert(faccessat(dir, "output.tmp", F_OK, 0) == -1 && errno == ENOENT);
        close(lock);
    }
    unlink(manager); unlink(init);
    assert(unlinkat(dir, "attempt", 0) == 0);
    assert(unlinkat(dir, "result", 0) == 0);
    assert(unlinkat(dir, "output", 0) == 0);
    assert(unlinkat(dir, "lock", 0) == 0);
    close(dir);
    assert(rmdir(root) == 0); /* no package/history files accumulated */
}

int main(void) {
    /* Detached installers would otherwise accumulate under PID 1 on CI
     * hosts without an init process to reap them. */
    assert(prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0);
    download_write_failure();
    saved_result_validation();
#if defined(MT_TEST_ENTWARE_SHELL)
    char suffix[192];
    char release_root[] = "/tmp/mt-release-verifier-XXXXXX";
    assert(mkdtemp(release_root));
    char manifest[sizeof(release_root) + sizeof("/package.manifest")];
    char signature[sizeof(release_root) + sizeof("/package.manifest.sig")];
    char marker[sizeof(release_root) + sizeof("/verifier-ran")];
    char verifier_text[sizeof(RELEASE_PUBLIC_KEY) + sizeof(manifest) +
                       sizeof(signature) + sizeof(marker) + 256];
    snprintf(test_release_keys_dir, sizeof(test_release_keys_dir), "%s", release_root);
    snprintf(test_release_verify_tool, sizeof(test_release_verify_tool), "%s/openssl", release_root);
    snprintf(test_release_public_key, sizeof(test_release_public_key), "%s/magitrickle.pem", release_root);
    snprintf(manifest, sizeof(manifest), "%s/package.manifest", release_root);
    snprintf(signature, sizeof(signature), "%s/package.manifest.sig", release_root);
    snprintf(marker, sizeof(marker), "%s/verifier-ran", release_root);
    script(RELEASE_PUBLIC_KEY, "test release public key\n");
    script(manifest, "authenticated manifest\n");
    script(signature, "signature bytes\n");
    mt_update_asset_t verified = {0};
    snprintf(verified.manifest, sizeof(verified.manifest), "authenticated manifest\n");
    verified.manifest_length = strlen(verified.manifest);
    snprintf(verifier_text, sizeof(verifier_text),
        "#!/bin/sh\nset -eu\nprintf rejected > '%s'\nexit 9\n", marker);
    script(RELEASE_VERIFY_TOOL, verifier_text);
    assert(!verify_release_manifest(manifest, signature, &verified));
    assert(access(marker, F_OK) == 0 && unlink(marker) == 0);
    snprintf(verifier_text, sizeof(verifier_text),
        "#!/bin/sh\nset -eu\n[ \"$#\" -eq 7 ]\n[ \"$1\" = dgst ]\n[ \"$2\" = -sha256 ]\n"
        "[ \"$3\" = -verify ]\n[ \"$4\" = '%s' ]\n[ \"$5\" = -signature ]\n"
        "[ \"$6\" = '%s' ]\n[ \"$7\" = '%s' ]\nprintf accepted > '%s'\n",
        RELEASE_PUBLIC_KEY, signature, manifest, marker);
    script(RELEASE_VERIFY_TOOL, verifier_text);
    assert(verify_release_manifest(manifest, signature, &verified));
    assert(access(marker, F_OK) == 0);
    assert(strcmp(INSTALL_SHELL, "/opt/bin/sh") == 0);
    assert(capability(suffix, sizeof(suffix)) == NULL);
    assert(fixture_shell_checked);
    assert(strcmp(suffix, "entware_mipsel-3.4_kn.ipk") == 0);
    fixture_shell_available = false;
    assert(strcmp(capability(suffix, sizeof(suffix)), "Installer unavailable") == 0);
    /* Also handle removal between capability preflight and exec: do not
     * fall back to /bin/sh, and never start a package transaction. */
    int unavailable_lock = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(unavailable_lock >= 0);
    assert(!launch_install(unavailable_lock, "/nonexistent-manager", "/missing-package",
                           "/missing-init", "/missing-temp", false, "/dev/null", "/missing-result",
                           "/missing-keys"));
    close(unavailable_lock);
    fixture_shell_available = true;
#elif !defined(MT_PLATFORM_ENTWARE)
    assert(strcmp(INSTALL_SHELL, "/bin/sh") == 0);
#endif
    for (unsigned mask = 0; mask < 8; mask++) {
        handoff(false, 0, 0, mask, false, ABSENT);
        handoff(true, 0, 0, mask, false, ABSENT);
    }
    /* A missing service gets start after manager failure. Neither successful
     * nor failed recovery may hide the original manager exit/error. */
    handoff(false, 7, 0, 0, true, ABSENT);
    handoff(true, 7, 0, 1, false, ABSENT);
    handoff(false, 7, 23, 0, false, ABSENT);
    handoff(true, 7, 23, 0, false, ABSENT);
    /* A still-running service is left alone on early package rejection. */
    handoff(false, 7, 23, 0, false, UNCHANGED);
    handoff(true, 7, 23, 0, false, UNCHANGED);
    handoff(false, 0, 23, 0, false, ABSENT);
    handoff(true, 0, 23, 0, false, ABSENT);
    handoff(false, 0, 0, 0, false, UNCHANGED);
    handoff(false, 0, 0, 0, false, WRONG_EXECUTABLE);
    handoff(false, 0, 0, 0, false, REPLACED);
    handoff(false, 0, 23, 0, false, REPLACED);
    repeated_failure_cleanup(false, 7);
    repeated_failure_cleanup(true, 7);
    repeated_failure_cleanup(false, 0);
    repeated_failure_cleanup(true, 0);
    int lock = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(lock >= 0);
    assert(!launch_install(lock, "/nonexistent-manager", "/missing-package", "/missing-init",
                           "/missing-temp", false, "/nonexistent-console", "/missing-result",
                           "/missing-keys"));
    close(lock);
    atomic_store(&stopping, true);
    assert(cancel_transfer(NULL, 0, 0, 0, 0) == 1);
    mt_update_shutdown();
    while (waitpid(-1, NULL, 0) > 0 || errno == EINTR) {}
    assert(errno == ECHILD);
#if defined(MT_TEST_ENTWARE_SHELL)
    assert(unlink(marker) == 0);
    assert(unlink(manifest) == 0);
    assert(unlink(signature) == 0);
    assert(unlink(RELEASE_PUBLIC_KEY) == 0);
    assert(unlink(RELEASE_VERIFY_TOOL) == 0);
    assert(rmdir(release_root) == 0);
#endif
    puts("system package handoff, parent death, descriptor isolation, failure and cleanup: passed");
    return 0;
}
