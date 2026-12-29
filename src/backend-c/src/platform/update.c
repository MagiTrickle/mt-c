/* Preparation runs in a daemon thread; a detached system shell owns installation.
 * Keep only the last attempt and 8 KiB of its output across service restarts.
 * There is no separate updater binary, package backup, or transaction journal. */
#define _GNU_SOURCE
#include "magitrickle/update.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <cjson/cJSON.h>
#include <curl/curl.h>

#include "magitrickle/hash.h"
#include "magitrickle/httpd.h"
#include "magitrickle/log.h"
#include "magitrickle/paths.h"
#include "magitrickle/rand.h"
#include "magitrickle/system.h"
#include "magitrickle/version.h"

/* Retain the lock path to serialize with older installers too. */
#define UPDATE_DIR MT_APP_STATE_DIR "/update"
#define UPDATE_OUTPUT_LIMIT 8192
#ifndef MT_UPDATE_PROCESS_NAME
#define MT_UPDATE_PROCESS_NAME "magitrickled"
#endif
#if defined(MT_PLATFORM_ENTWARE)
/* Keenetic's /bin/sh may be a firmware wrapper which drops sh -c arguments.
 * Use Entware's own shell, with no fallback to the incompatible wrapper. */
#define INSTALL_SHELL "/opt/bin/sh"
#define INIT_SCRIPT "/opt/etc/init.d/S99magitrickle"
#ifndef MT_UPDATE_DAEMON_PATH
#define MT_UPDATE_DAEMON_PATH "/opt/bin/magitrickled"
#endif
#ifndef RELEASE_VERIFY_TOOL
#define RELEASE_VERIFY_TOOL "/opt/bin/openssl"
#endif
#ifndef RELEASE_KEYS_DIR
#define RELEASE_KEYS_DIR "/opt/usr/share/magitrickle/keys"
#endif
#else
#define INSTALL_SHELL "/bin/sh"
#define INIT_SCRIPT "/etc/init.d/magitrickle"
#ifndef RELEASE_VERIFY_TOOL
#define RELEASE_VERIFY_TOOL "/usr/bin/openssl"
#endif
#ifndef RELEASE_KEYS_DIR
#define RELEASE_KEYS_DIR "/usr/share/magitrickle/keys"
#endif
#ifndef RELEASE_PUBLIC_KEY
#define RELEASE_PUBLIC_KEY "/usr/share/magitrickle/keys/magitrickle.pem"
#endif
#endif
#ifndef RELEASE_PUBLIC_KEY
#define RELEASE_PUBLIC_KEY RELEASE_KEYS_DIR "/magitrickle.pem"
#endif

static const char *str(const cJSON *obj, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsString(v) ? v->valuestring : "";
}

static bool write_all(int fd, const void *data, size_t len) {
    const unsigned char *p = data;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) { return false; }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool trusted_public_key_available(void) {
    int fd = open(RELEASE_PUBLIC_KEY, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    bool ok = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_uid == 0 && !(st.st_mode & 0022) && st.st_size > 0 && st.st_size <= 4096;
    if (fd >= 0) { close(fd); }
    return ok;
}

static int open_dir(bool create) {
    if (create && mkdir(UPDATE_DIR, 0700) && errno != EEXIST) { return -1; }
    int fd = open(UPDATE_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0) { return -1; }
    if (fstat(fd, &st)) { close(fd); return -1; }
    if (st.st_uid != 0 || (st.st_mode & 0077)) { close(fd); errno = EACCES; return -1; }
    return fd;
}

static int open_lock(int dir) {
    int fd = openat(dir, "lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat st;
    if (fd < 0) { return -1; }
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0077)) { close(fd); return -1; }
    return fd;
}

/* Do not source /etc/openwrt_release as a shell program or guess from uname.
 * Unknown/rolling snapshot firmware is deliberately not self-updatable. */
static bool identity(char *suffix, size_t cap, const char **manager) {
    if (!MT_BUILD_TARGET[0]) { return false; }
    for (const char *p = MT_BUILD_TARGET; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' || *p == '.')) { return false; }
    }
#if defined(MT_PLATFORM_ENTWARE)
    *manager = "/opt/bin/opkg";
    int n = snprintf(suffix, cap, "entware_%s.ipk", MT_BUILD_TARGET);
    return n > 0 && (size_t)n < cap;
#elif defined(MT_PLATFORM_OPENWRT)
    FILE *f = fopen("/etc/openwrt_release", "r");
    if (!f) { return false; }
    char line[256], release[64] = "";
    while (fgets(line, sizeof(line), f)) {
        const char *prefix = "DISTRIB_RELEASE=";
        if (strncmp(line, prefix, strlen(prefix))) { continue; }
        const char *p = line + strlen(prefix);
        char quote = (*p == '\'' || *p == '"') ? *p++ : '\0';
        size_t n = 0;
        while ((*p >= '0' && *p <= '9') || *p == '.') {
            if (n + 1 == sizeof(release)) { n = 0; break; }
            release[n++] = *p++;
        }
        release[n] = '\0';
        if ((quote && *p++ != quote) || (*p && *p != '\n' && *p != '\r')) { release[0] = '\0'; }
        break;
    }
    fclose(f);
    mt_update_version_t os;
    if (!mt_update_version_parse(release, 1, &os) || os.development) { return false; }
    /* Match the exact firmware version, not just CPU or libc. */
    bool apk = os.parts[0] >= 25;
    *manager = apk ? "/sbin/apk" : "/bin/opkg";
    if (access(*manager, X_OK)) { *manager = apk ? "/usr/bin/apk" : "/usr/bin/opkg"; }
    int n = snprintf(suffix, cap, "openwrt-%s_%s.%s", release, MT_BUILD_TARGET, apk ? "apk" : "ipk");
    return n > 0 && (size_t)n < cap;
#else
    (void)suffix; (void)cap; (void)manager;
    return false;
#endif
}

static const char *capability(char *suffix, size_t cap) {
    const char *manager = NULL;
    mt_update_version_t version;
    if (!identity(suffix, cap, &manager)) { return "Unsupported build target"; }
    if (!mt_update_version_parse(MT_VERSION, MT_PACKAGE_REVISION, &version)) { return "Unknown installed version"; }
    if (geteuid() != 0 || access(INSTALL_SHELL, X_OK) || access(manager, X_OK) ||
        access(RELEASE_VERIFY_TOOL, X_OK) || !trusted_public_key_available()) {
        return "Installer unavailable";
    }
    return NULL;
}

static void handle_info(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)req; (void)ud;
    char suffix[192] = "";
    const char *reason = capability(suffix, sizeof(suffix));
    cJSON *obj = cJSON_CreateObject();
    if (!obj) { mt_http_res_write_error(res, 500, "Out of memory"); return; }
    cJSON_AddStringToObject(obj, "installed_version", MT_VERSION);
    cJSON_AddNumberToObject(obj, "installed_revision", MT_PACKAGE_REVISION);
    cJSON_AddStringToObject(obj, "asset_suffix", suffix);
    cJSON_AddBoolToObject(obj, "can_install", reason == NULL);
    cJSON_AddStringToObject(obj, "reason", reason ? reason : "");
    mt_http_res_set_header(res, "Cache-Control", "no-store");
    mt_http_res_write_json(res, 200, obj);
}

typedef struct update_job {
    char job_id[33];
    char tag[80];
    char suffix[192];
    char target_version[64];
    uint32_t target_revision;
    uint64_t release_id;
    bool preview;
    bool retry;
    int lock;
    const char *manager;
} update_job_t;

typedef struct update_state {
    char job_id[33];
    char tag[80];
    char target_version[64];
    uint32_t target_revision;
    const char *stage;
    const char *error;
} update_state_t;

static pthread_mutex_t state_mutex = PTHREAD_MUTEX_INITIALIZER;
static update_state_t state = {.stage = "idle", .error = ""};
static pthread_t prepare_thread;
/* Creation/join are loop-thread-only; the download thread never owns app/HTTP. */
static bool prepare_joinable;
static atomic_bool stopping;

/* All files are in the existing root-only directory. Read bounded regular files,
 * never follow a link or block on a special file supplied in their place. */
static ssize_t read_result_file(int dir, const char *name, char *buffer, size_t size) {
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) { return -1; }
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0077) || st.st_size < 0 || (uint64_t)st.st_size >= size) {
        close(fd); errno = EINVAL; return -1;
    }
    size_t used = 0;
    while (used + 1 < size) {
        ssize_t n = read(fd, buffer + used, size - used - 1);
        if (n < 0 && errno == EINTR) { continue; }
        if (n < 0) { close(fd); return -1; }
        if (n == 0) { break; }
        used += (size_t)n;
    }
    close(fd);
    buffer[used] = '\0';
    return (ssize_t)used;
}

static bool save_attempt(int dir, const update_job_t *job) {
    cJSON *meta = cJSON_CreateObject();
    bool ok = meta && cJSON_AddStringToObject(meta, "job_id", job->job_id) &&
        cJSON_AddStringToObject(meta, "tag", job->tag) &&
        cJSON_AddNumberToObject(meta, "release_id", (double)job->release_id);
    char *json = ok ? cJSON_PrintUnformatted(meta) : NULL;
    cJSON_Delete(meta);
    if (!json) { return false; }
    const char *files[] = {"attempt.tmp", "result", "result.tmp", "output", "output.tmp"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        if (unlinkat(dir, files[i], 0) && errno != ENOENT) { free(json); return false; }
    }
    int fd = openat(dir, "attempt.tmp", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    ok = fd >= 0 && write_all(fd, json, strlen(json)) && fsync(fd) == 0;
    if (fd >= 0 && close(fd)) { ok = false; }
    free(json);
    return ok && renameat(dir, "attempt.tmp", dir, "attempt") == 0;
}

/* A byte-limited tail can begin inside a UTF-8 character. Preserve valid text,
 * replacing malformed bytes and terminal controls before putting it in JSON. */
static void clean_output(char *text, size_t len) {
    for (size_t i = 0; i < len;) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x80) {
            if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f) { text[i] = ' '; }
            i++; continue;
        }
        size_t n = c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
        bool valid = n && n <= len - i;
        for (size_t j = 1; valid && j < n; j++) { valid = ((unsigned char)text[i + j] & 0xc0) == 0x80; }
        if (valid) {
            unsigned char second = (unsigned char)text[i + 1];
            valid = !(c == 0xe0 && second < 0xa0) && !(c == 0xed && second >= 0xa0) &&
                    !(c == 0xf0 && second < 0x90) && !(c == 0xf4 && second >= 0x90);
        }
        if (valid) { i += n; } else { text[i++] = '?'; }
    }
}

typedef struct install_result {
    update_job_t job;
    const char *stage;
    const char *error;
    int exit_code;
    char output[UPDATE_OUTPUT_LIMIT + 1];
} install_result_t;

/* 0: no attempt, 1: a saved attempt, -1: unreadable/corrupt state. */
static int read_install_result(int dir, install_result_t *result) {
    char metadata[512], completion[32];
    result->exit_code = -1;
    result->output[0] = '\0';
    ssize_t len = read_result_file(dir, "attempt", metadata, sizeof(metadata));
    if (len < 0) { return errno == ENOENT ? 0 : -1; }
    cJSON *meta = cJSON_ParseWithLength(metadata, (size_t)len);
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(meta, "release_id");
    const char *job_id = str(meta, "job_id"), *tag = str(meta, "tag");
    mt_update_version_t version;
    bool valid = strlen(job_id) == 32 && strspn(job_id, "0123456789abcdef") == 32 &&
        strlen(tag) < sizeof(result->job.tag) && mt_update_version_parse(tag, 1, &version) && !version.development &&
        cJSON_IsNumber(id) && id->valuedouble >= 1 && id->valuedouble <= 9007199254740991.0 &&
        (double)(uint64_t)id->valuedouble == id->valuedouble;
    if (valid) {
        snprintf(result->job.job_id, sizeof(result->job.job_id), "%s", job_id);
        snprintf(result->job.tag, sizeof(result->job.tag), "%s", tag);
        snprintf(result->job.target_version, sizeof(result->job.target_version), "%s", version.base);
        result->job.target_revision = version.revision;
        result->job.release_id = (uint64_t)id->valuedouble;
    }
    cJSON_Delete(meta);
    if (!valid) { return -1; }
    result->stage = "interrupted";
    result->error = "Package installation was interrupted";
    len = read_result_file(dir, "result", completion, sizeof(completion));
    if (len < 0 && errno != ENOENT) { return -1; }
    if (len >= 0) {
        char phase[8], extra;
        unsigned code;
        if (sscanf(completion, "%7s %3u %c", phase, &code, &extra) != 2 || code > 255 ||
            (strcmp(phase, "install") && strcmp(phase, "restart"))) { return -1; }
        result->exit_code = (int)code;
        result->stage = result->exit_code ? "failed" : "succeeded";
        result->error = result->exit_code ? (strcmp(phase, "install") == 0 ?
            "Package installation failed" : "Service restart failed") : "";
    }
    len = read_result_file(dir, "output", result->output, sizeof(result->output));
    if (len < 0 && errno != ENOENT) { return -1; }
    if (len >= 0) { clean_output(result->output, (size_t)len); }
    return 1;
}

static bool retry_failed_release(const char *tag, uint64_t release_id, bool recovery) {
    int dir = open_dir(false);
    if (dir < 0) { return false; }
    install_result_t last = {0};
    bool retry = read_install_result(dir, &last) == 1 &&
        (!strcmp(last.stage, "failed") || (recovery && !strcmp(last.stage, "succeeded"))) &&
        strcmp(last.job.tag, tag) == 0 && last.job.release_id == release_id;
    close(dir);
    return retry;
}

static void set_stage(const char *value, const char *error) {
    pthread_mutex_lock(&state_mutex);
    state.stage = value;
    state.error = error ? error : "";
    pthread_mutex_unlock(&state_mutex);
}

/* 1 = a job owns the lock, 0 = free, -1 = unsafe/unreadable lock. */
static int installation_busy(void) {
    int dir = open_dir(false);
    if (dir < 0) { return errno == ENOENT ? 0 : -1; }
    int lock = open_lock(dir);
    close(dir);
    if (lock < 0) { return -1; }
    int result = 0;
    if (flock(lock, LOCK_EX | LOCK_NB)) {
        result = errno == EAGAIN || errno == EWOULDBLOCK ? 1 : -1;
    }
    close(lock);
    return result;
}

bool mt_update_busy(void) {
    pthread_mutex_lock(&state_mutex);
    bool busy = !strcmp(state.stage, "queued") || !strcmp(state.stage, "checking") ||
                !strcmp(state.stage, "downloading") || !strcmp(state.stage, "verifying");
    pthread_mutex_unlock(&state_mutex);
    return busy || installation_busy() == 1;
}

void mt_update_resume(void) {
    if (!prepare_joinable) { atomic_store(&stopping, false); }
}

static void handle_status(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)req;
    mt_system_ctx_t *ctx = ud;
    pthread_mutex_lock(&state_mutex);
    update_state_t snapshot = state;
    pthread_mutex_unlock(&state_mutex);
    int busy = installation_busy();
    if (busy < 0) { mt_http_res_write_error(res, 500, "Cannot read update status"); return; }
    bool external = busy && !snapshot.job_id[0];
    install_result_t saved = {0};
    bool completed = false;
    if (busy) {
        if (external) { snapshot.stage = "installing"; }
    } else if (!snapshot.job_id[0] || strcmp(snapshot.stage, "installing") == 0) {
        int dir = open_dir(false);
        int found = dir >= 0 ? read_install_result(dir, &saved) : 0;
        if (dir >= 0) { close(dir); }
        if (found < 0) { mt_http_res_write_error(res, 500, "Cannot read update result"); return; }
        if (found == 1 && (!snapshot.job_id[0] || !strcmp(snapshot.job_id, saved.job.job_id))) {
            snprintf(snapshot.job_id, sizeof(snapshot.job_id), "%s", saved.job.job_id);
            snprintf(snapshot.tag, sizeof(snapshot.tag), "%s", saved.job.tag);
            snprintf(snapshot.target_version, sizeof(snapshot.target_version), "%s", saved.job.target_version);
            snapshot.target_revision = saved.job.target_revision;
            snapshot.stage = saved.stage;
            snapshot.error = saved.error;
            completed = true;
        } else {
            /* An older installer has no result record; a released lock alone
             * does not prove success. The browser can still verify its version. */
            snapshot.stage = "idle";
        }
    }
    /* A legacy installer leaves no result file. Its newly started daemon must
     * still report recovery, rather than let matching versions imply success. */
    if (!busy && !ctx->app && (!strcmp(snapshot.stage, "idle") || !strcmp(snapshot.stage, "succeeded"))) {
        snapshot.stage = "failed";
        snapshot.error = "Service is running in recovery mode";
    }
    cJSON *obj = cJSON_CreateObject();
    if (!obj) { mt_http_res_write_error(res, 500, "Out of memory"); return; }
    cJSON_AddStringToObject(obj, "stage", snapshot.stage);
    if (external) { cJSON_AddBoolToObject(obj, "external", true); }
    if (snapshot.job_id[0]) {
        cJSON_AddStringToObject(obj, "job_id", snapshot.job_id);
        cJSON_AddStringToObject(obj, "tag", snapshot.tag);
        cJSON_AddStringToObject(obj, "target_version", snapshot.target_version);
        cJSON_AddNumberToObject(obj, "target_revision", snapshot.target_revision);
    }
    if (snapshot.error[0]) { cJSON_AddStringToObject(obj, "error", snapshot.error); }
    if (completed && saved.exit_code >= 0) { cJSON_AddNumberToObject(obj, "exit_code", saved.exit_code); }
    if (completed && saved.output[0]) { cJSON_AddStringToObject(obj, "output", saved.output); }
    mt_http_res_set_header(res, "Cache-Control", "no-store");
    mt_http_res_write_json(res, 200, obj);
}

/* Fixed shell text; every path/argument is passed separately. The shell holds
 * fd 3 until the bounded output and result are published, even across restart.
 * The pipeline drains all output while keeping only its last 8 KiB. */
static const char install_command[] =
    "trap 'rm -f -- \"$2\"; rmdir -- \"$4\"' EXIT\n"
    "read -r ready && [ \"$ready\" = go ] || exit 1\n"
    "exec </dev/null\n"
    "umask 077\n"
    "command -v tail >/dev/null || exit 127\n"
    ": >\"$6/output.tmp\" || exit 1\n"
    "{\n"
#if defined(MT_PLATFORM_ENTWARE) && defined(MT_ENTWARE_KN)
    "  before=$(pidof \"" MT_UPDATE_PROCESS_NAME "\" 2>/dev/null) || before=\n"
#endif
    "  if [ \"$5\" = apk ]; then\n"
    "    \"$1\" --keys-dir \"$7\" add \"$2\"\n"
    "  else\n"
    "    \"$1\" install \"$2\"\n"
    "  fi\n"
    "  result=$?; phase=install\n"
    "  if [ \"$result\" -eq 0 ]; then\n"
    "    phase=restart; action=restart\n"
#if defined(MT_PLATFORM_ENTWARE) && defined(MT_ENTWARE_KN)
    /* Entware postinst may already have completed the restart. Keenetic
     * start checks routing readiness even when a daemon is running. Only
     * reuse a single new process executing the installed file. */
    "    after=$(pidof \"" MT_UPDATE_PROCESS_NAME "\" 2>/dev/null) || after=\n"
    "    case \"$before:$after\" in\n"
    "      :*|*:|*[!0-9:]*) ;;\n"
    "      *) if [ \"$before\" != \"$after\" ] && [ \"/proc/$after/exe\" -ef \"" MT_UPDATE_DAEMON_PATH "\" ]; then\n"
    "           action=start\n"
    "         fi ;;\n"
    "    esac\n"
#endif
    "    \"$3\" \"$action\"; result=$?\n"
    "  elif ! pidof \"" MT_UPDATE_PROCESS_NAME "\" >/dev/null 2>&1; then\n"
    /* A failing maintainer hook may already have stopped the service. Try its
     * normal start once without replacing the original package-manager result. */
    "    \"$3\" start\n"
    "  fi\n"
    "  printf '%s %s\\n' \"$phase\" \"$result\" >\"$6/result.tmp\"\n"
    "} 3>&- 2>&1 | tail -c 8192 >\"$6/output.tmp\" 3>&-\n"
    "captured=$?\n"
    "mv -f -- \"$6/output.tmp\" \"$6/output\" || exit 1\n"
    "if [ \"$captured\" -ne 0 ]; then exit \"$captured\"; fi\n"
    "mv -f -- \"$6/result.tmp\" \"$6/result\" || exit 1\n"
    "cat \"$6/output\"\n"
    "read -r phase result <\"$6/result\"\n"
    "exit \"$result\"\n";

static bool launch_install(int lock, const char *manager, const char *package,
                           const char *init_script, const char *temp, bool apk,
                           const char *console, const char *result_dir,
                           const char *keys_dir) {
    int ack[2], gate[2];
    if (pipe2(ack, O_CLOEXEC)) { return false; }
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, gate)) {
        close(ack[0]); close(ack[1]); return false;
    }
    /* Normalize sources above stdio/the lock before dup2, even if the service
     * started with closed stdin/stdout. The gate prevents an exec-timeout from
     * ever killing a package manager: the shell cannot start it before "go". */
    int writer = fcntl(ack[1], F_DUPFD_CLOEXEC, 5);
    int input = fcntl(gate[1], F_DUPFD_CLOEXEC, 5);
    int inherited_lock = fcntl(lock, F_DUPFD_CLOEXEC, 5);
    close(ack[1]); close(gate[1]);
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (writer < 0 || input < 0 || inherited_lock < 0 || max_fd < 0 || max_fd > INT_MAX) {
        if (writer >= 0) { close(writer); }
        if (input >= 0) { close(input); }
        if (inherited_lock >= 0) { close(inherited_lock); }
        close(ack[0]); close(gate[0]); return false;
    }
    char *const args[] = {"sh", "-c", (char *)install_command, "mt-c-install",
        (char *)manager, (char *)package, (char *)init_script, (char *)temp,
        apk ? "apk" : "ipk", (char *)result_dir, (char *)keys_dir, NULL};
    char *const env[] = {"PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root", NULL};
    pid_t child = fork();
    if (child < 0) {
        close(ack[0]); close(writer); close(gate[0]); close(input); close(inherited_lock);
        return false;
    }
    if (child == 0) {
        /* Only async-signal-safe calls before exec in this threaded process. */
        close(ack[0]); close(gate[0]);
        if (setsid() < 0) { goto failed; }
        pid_t grandchild = fork();
        if (grandchild < 0) { goto failed; }
        if (grandchild > 0) { close(writer); _exit(0); }
        if (dup2(inherited_lock, 3) < 0 || fcntl(3, F_SETFD, 0) < 0) { goto failed; }
        /* With closed stdin/stdout/stderr, open() could return 0/1/2.
         * Reserve a high descriptor before dup2(input,0) so a console
         * stream cannot be replaced by the short-lived gate socket. */
        int raw_output = open(console, O_WRONLY | O_NOCTTY | O_CLOEXEC);
        int output = raw_output >= 0 ? fcntl(raw_output, F_DUPFD_CLOEXEC, 5) : -1;
        if (raw_output >= 0) { close(raw_output); }
        if (output < 0 || dup2(input, 0) < 0 || dup2(output, 1) < 0 || dup2(output, 2) < 0) {
            goto failed;
        }
        for (int fd = 4; fd < max_fd; fd++) {
            if (fd != writer) { close(fd); }
        }
        sigset_t empty;
        sigemptyset(&empty);
        if (sigprocmask(SIG_SETMASK, &empty, NULL)) { goto failed; }
        execve(INSTALL_SHELL, args, env);
failed: {
            int err = errno;
            ssize_t sent;
            do { sent = write(writer, &err, sizeof(err)); } while (sent < 0 && errno == EINTR);
            _exit(127);
        }
    }
    close(writer); close(input); close(inherited_lock);
    /* This wait is on the preparation thread, never the DNS/HTTP loop. */
    struct pollfd pfd = {.fd = ack[0], .events = POLLIN | POLLHUP};
    int ready;
    do { ready = poll(&pfd, 1, 3000); } while (ready < 0 && errno == EINTR);
    int err = 0;
    ssize_t n = -1;
    if (ready > 0) {
        do { n = read(ack[0], &err, sizeof(err)); } while (n < 0 && errno == EINTR);
    }
    close(ack[0]);
    bool ok = ready > 0 && n == 0;
    if (!ok) { (void)kill(-child, SIGKILL); (void)kill(child, SIGKILL); }
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    ok = ok && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    /* After this send succeeds, nothing in the daemon kills/waits for the
     * transaction. MSG_NOSIGNAL handles a shell that exited before the gate. */
    if (ok) { ok = send(gate[0], "go\n", 3, MSG_NOSIGNAL) == 3; }
    close(gate[0]);
    return ok;
}

static bool verify_release_signature(const char *document, const char *signature) {
    if (!trusted_public_key_available()) { return false; }
    int output = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (output < 0) { return false; }
    pid_t child = fork();
    if (child < 0) { close(output); return false; }
    if (child == 0) {
        if (dup2(output, STDOUT_FILENO) < 0 || dup2(output, STDERR_FILENO) < 0) { _exit(127); }
        close(output);
        char *const args[] = {(char *)RELEASE_VERIFY_TOOL, "dgst", "-sha256", "-verify",
            (char *)RELEASE_PUBLIC_KEY, "-signature", (char *)signature, (char *)document, NULL};
        char *const env[] = {"PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL};
        execve(RELEASE_VERIFY_TOOL, args, env);
        _exit(127);
    }
    close(output);
    int status;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool manifest_matches(const char *path, const mt_update_asset_t *asset) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    bool ok = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_uid == 0 && !(st.st_mode & 0022) && st.st_size >= 0 &&
        (size_t)st.st_size == asset->manifest_length;
    char contents[MT_UPDATE_MANIFEST_LIMIT + 1];
    size_t used = 0;
    while (ok && used < asset->manifest_length) {
        ssize_t n = read(fd, contents + used, asset->manifest_length - used);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) { ok = false; break; }
        used += (size_t)n;
    }
    if (fd >= 0) { close(fd); }
    return ok && used == asset->manifest_length &&
        memcmp(contents, asset->manifest, asset->manifest_length) == 0;
}

static bool verify_release_manifest(const char *manifest, const char *signature,
                                    const mt_update_asset_t *asset) {
    return verify_release_signature(manifest, signature) && manifest_matches(manifest, asset);
}

static int cancel_transfer(void *ud, curl_off_t dt, curl_off_t dn, curl_off_t ut, curl_off_t un) {
    (void)ud; (void)dt; (void)dn; (void)ut; (void)un;
    return atomic_load(&stopping) ? 1 : 0;
}

typedef struct transfer {
    mt_update_feed_t *feed;
    size_t len;
    size_t limit;
    int fd;
    mt_sha256_ctx_t hash;
} transfer_t;

static size_t receive(void *data, size_t size, size_t count, void *ud) {
    transfer_t *t = ud;
    if (size && count > SIZE_MAX / size) { return 0; }
    size_t len = size * count;
    if (t->feed) { return mt_update_feed_write(t->feed, data, len) ? len : 0; }
    if (len > t->limit - t->len || !write_all(t->fd, data, len)) { return 0; }
    mt_sha256_update(&t->hash, data, len);
    t->len += len;
    return len;
}

static CURL *http_client(transfer_t *t, const char *url) {
    CURL *curl = curl_easy_init();
    if (!curl) { return NULL; }
#define SET(option, value) do { if (curl_easy_setopt(curl, option, value) != CURLE_OK) { curl_easy_cleanup(curl); return NULL; } } while (0)
    SET(CURLOPT_URL, url);
    SET(CURLOPT_USERAGENT, "magitrickled-update/1");
    SET(CURLOPT_CONNECTTIMEOUT, 15L);
    SET(CURLOPT_TIMEOUT, 180L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_NOPROGRESS, 0L);
    SET(CURLOPT_XFERINFOFUNCTION, cancel_transfer);
    SET(CURLOPT_SSL_VERIFYPEER, 1L);
    SET(CURLOPT_SSL_VERIFYHOST, 2L);
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_WRITEFUNCTION, receive);
    SET(CURLOPT_WRITEDATA, t);
#if LIBCURL_VERSION_NUM >= 0x075500
    SET(CURLOPT_PROTOCOLS_STR, "https");
#else
    SET(CURLOPT_PROTOCOLS, (long)CURLPROTO_HTTPS);
#endif
#undef SET
    return curl;
}

static const char *fetch_metadata(const update_job_t *job, mt_update_asset_t *asset) {
    /* Recheck the requested channel independently. Reuse the connection and
     * the original 180-second metadata deadline across all required pages. */
    const char *error = "Cannot contact GitHub; try again later";
    transfer_t t = {.fd = -1, .feed = mt_update_feed_new(job->preview)};
    if (!t.feed) { return error; }
    CURL *curl = http_client(&t, MT_UPDATE_API);
    struct curl_slist *headers = curl_slist_append(NULL, "Accept: application/vnd.github+json");
    struct timespec start, now;
    if (!curl || !headers || curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "") != CURLE_OK ||
        clock_gettime(CLOCK_MONOTONIC, &start)) { goto done; }
    unsigned page, limit;
    while ((limit = mt_update_feed_next_page(t.feed, &page)) != 0) {
        char url[sizeof(MT_UPDATE_API) + 48];
        if (page == 1) {
            snprintf(url, sizeof(url), MT_UPDATE_API "?per_page=%u", limit);
        } else {
            snprintf(url, sizeof(url), MT_UPDATE_API "?per_page=%u&page=%u", limit, page);
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now)) { goto done; }
        long remaining = 180L - (long)(now.tv_sec - start.tv_sec);
        if (remaining <= 0 || curl_easy_setopt(curl, CURLOPT_TIMEOUT, remaining) != CURLE_OK ||
            curl_easy_setopt(curl, CURLOPT_URL, url) != CURLE_OK) { goto done; }
        CURLcode code = curl_easy_perform(curl);
        long status = 0;
        if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK || status != 200) {
            goto done;
        }
        if (code == CURLE_WRITE_ERROR) { error = "Invalid release metadata"; }
        if (code != CURLE_OK) { goto done; }
    }
    error = mt_update_resolve(t.feed, job->tag, job->release_id, job->suffix,
                              MT_VERSION, MT_PACKAGE_REVISION, job->retry, asset);
done:
    if (curl) { curl_easy_cleanup(curl); }
    curl_slist_free_all(headers);
    mt_update_feed_free(t.feed);
    return error;
}

static bool download(const char *source, transfer_t *t) {
    char url[4096];
    snprintf(url, sizeof(url), "%s", source);
    for (unsigned i = 0; i < 4; i++) {
        if (!mt_update_download_host_allowed(url) || ftruncate(t->fd, 0) || lseek(t->fd, 0, SEEK_SET) < 0) { return false; }
        t->len = 0;
        mt_sha256_init(&t->hash);
        CURL *curl = http_client(t, url);
        if (!curl) { return false; }
        CURLcode code = curl_easy_perform(curl);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        if (code == CURLE_OK && status == 200) { curl_easy_cleanup(curl); return true; }
        char *redirect = NULL;
        curl_easy_getinfo(curl, CURLINFO_REDIRECT_URL, &redirect);
        bool next = code == CURLE_OK && status >= 300 && status < 400 && redirect && strlen(redirect) < sizeof(url) && mt_update_download_host_allowed(redirect);
        if (next) { snprintf(url, sizeof(url), "%s", redirect); }
        curl_easy_cleanup(curl);
        if (!next) { return false; }
    }
    return false;
}

static void *prepare_install(void *ud) {
    update_job_t *job = ud;
    const char *error = "Cannot contact GitHub; try again later";
    char temp[] = "/tmp/mt-c-update-XXXXXX";
    char package[512] = "", manifest[512] = "", signature[512] = "";
    bool handed_off = false, temp_ready = false;
    int fd = -1;
    mt_update_asset_t asset;
    set_stage("checking", NULL);
    if (atomic_load(&stopping)) { goto done; }
    error = fetch_metadata(job, &asset);
    if (error) { goto done; }
    /* Let the package manager check installation space. Download storage errors
     * are handled by write_all()/fsync(), not a guessed free-space threshold. */
    error = "Cannot prepare package download";
    if (!mkdtemp(temp)) { goto done; }
    temp_ready = true;
    bool apk = strlen(job->suffix) >= 4 && strcmp(job->suffix + strlen(job->suffix) - 4, ".apk") == 0;
    set_stage("downloading", NULL);

    snprintf(manifest, sizeof(manifest), "%s/package.manifest", temp);
    fd = open(manifest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { error = "Cannot prepare package manifest"; goto done; }
    transfer_t manifest_data = {.fd = fd, .limit = asset.manifest_size};
    error = "Package manifest download failed";
    if (!download(asset.manifest_url, &manifest_data) || fsync(fd)) { goto done; }
    close(fd); fd = -1;
    uint8_t digest[32]; char hex[65];
    error = "Package manifest checksum mismatch";
    mt_sha256_final(&manifest_data.hash, digest);
    for (size_t i = 0; i < sizeof(digest); i++) { snprintf(hex + i * 2, 3, "%02x", digest[i]); }
    if (manifest_data.len != asset.manifest_size || strcmp(hex, asset.manifest_sha256)) { goto done; }

    snprintf(signature, sizeof(signature), "%s/package.manifest.sig", temp);
    fd = open(signature, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { error = "Cannot prepare package manifest signature"; goto done; }
    transfer_t signature_data = {.fd = fd, .limit = asset.manifest_signature_size};
    error = "Package manifest signature download failed";
    if (!download(asset.manifest_signature_url, &signature_data) || fsync(fd)) { goto done; }
    close(fd); fd = -1;
    set_stage("verifying", NULL);
    error = "Package manifest signature checksum mismatch";
    mt_sha256_final(&signature_data.hash, digest);
    for (size_t i = 0; i < sizeof(digest); i++) { snprintf(hex + i * 2, 3, "%02x", digest[i]); }
    if (signature_data.len != asset.manifest_signature_size ||
        strcmp(hex, asset.manifest_signature_sha256)) { goto done; }
    error = "Package manifest invalid";
    if (!verify_release_manifest(manifest, signature, &asset)) { goto done; }
    if (unlink(signature)) { error = "Cannot remove package manifest signature"; goto done; }
    signature[0] = '\0';
    if (unlink(manifest)) { error = "Cannot remove package manifest"; goto done; }
    manifest[0] = '\0';

    snprintf(package, sizeof(package), "%s/package.%s", temp, apk ? "apk" : "ipk");
    fd = open(package, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { error = "Cannot prepare package download"; goto done; }
    set_stage("downloading", NULL);
    transfer_t data = {.fd = fd, .limit = asset.size};
    error = "Package download failed";
    if (!download(asset.url, &data) || fsync(fd)) { goto done; }
    close(fd); fd = -1;
    set_stage("verifying", NULL);
    error = "Package checksum mismatch";
    mt_sha256_final(&data.hash, digest);
    for (size_t i = 0; i < sizeof(digest); i++) { snprintf(hex + i * 2, 3, "%02x", digest[i]); }
    if (data.len != asset.size || strcmp(hex, asset.sha256)) { goto done; }
    error = "Cannot start package manager";
    if (atomic_load(&stopping)) { goto done; }
    int dir = open_dir(false);
    bool recorded = dir >= 0 && save_attempt(dir, job);
    if (dir >= 0) { close(dir); }
    if (!recorded) { error = "Cannot save update result"; goto done; }
    set_stage("installing", NULL);
    /* No daemon PID or descriptors are needed after this handoff. The system
     * shell and manager survive rc.func/procd stopping magitrickled. */
    handed_off = launch_install(job->lock, job->manager, package, INIT_SCRIPT, temp, apk,
                                "/dev/console", UPDATE_DIR, RELEASE_KEYS_DIR);
    if (handed_off) { error = NULL; }
done:
    if (fd >= 0) { close(fd); }
    if (!handed_off) {
        if (signature[0]) { unlink(signature); }
        if (manifest[0]) { unlink(manifest); }
        if (package[0]) { unlink(package); }
        if (temp_ready) { rmdir(temp); }
        set_stage("failed", atomic_load(&stopping) ? "Update preparation stopped" : error);
    }
    close(job->lock);
    free(job);
    return NULL;
}

void mt_update_shutdown(void) {
    atomic_store(&stopping, true);
    if (prepare_joinable) {
        pthread_join(prepare_thread, NULL);
        prepare_joinable = false;
    }
    /* Never wait for or kill a live package-manager transaction. */
}

static void handle_install(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_system_ctx_t *ctx = ud;
    if (mt_settings_busy(ctx->settings)) {
        mt_http_res_write_error(res, 409, "Settings are being applied"); return;
    }
    char suffix[192] = "";
    const char *error = capability(suffix, sizeof(suffix));
    if (error) { mt_http_res_write_error(res, 403, error); return; }
    const char *site = mt_http_req_header(req, "Sec-Fetch-Site");
    const char *type = mt_http_req_header(req, "Content-Type");
    if ((site && strcmp(site, "cross-site") == 0) || !type || strncmp(type, "application/json", 16)) {
        mt_http_res_write_error(res, 400, "Expected same-origin JSON request"); return;
    }
    size_t len = 0;
    const uint8_t *body = mt_http_req_body(req, &len);
    cJSON *request = len && len <= 1024 ? cJSON_ParseWithLength((const char *)body, len) : NULL;
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(request, "release_id");
    const cJSON *preview = cJSON_GetObjectItemCaseSensitive(request, "preview");
    mt_update_version_t target, current;
    bool valid = cJSON_IsObject(request) && cJSON_GetArraySize(request) == 3 && cJSON_IsBool(preview) &&
        cJSON_IsNumber(id) && id->valuedouble >= 1 && id->valuedouble <= 9007199254740991.0 &&
        (double)(uint64_t)id->valuedouble == id->valuedouble &&
        mt_update_version_parse(str(request, "tag"), 1, &target) && !target.development &&
        mt_update_version_parse(MT_VERSION, MT_PACKAGE_REVISION, &current);
    bool retry = valid && mt_update_version_compare(&target, &current) == 0 &&
        retry_failed_release(str(request, "tag"), (uint64_t)id->valuedouble, !ctx->app);
    valid = valid && (mt_update_version_compare(&target, &current) > 0 || retry);
    if (!valid) { cJSON_Delete(request); mt_http_res_write_error(res, 400, "Invalid or non-newer release"); return; }
    int dir = open_dir(true);
    int lock = dir >= 0 ? open_lock(dir) : -1;
    if (dir >= 0) { close(dir); }
    int code = 500;
    error = "Cannot prepare update";
    update_job_t *job = NULL;
    cJSON *accepted = NULL;
    if (lock < 0) { goto done; }
    if (flock(lock, LOCK_EX | LOCK_NB)) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) { code = 409; error = "An update is already running"; }
        goto done;
    }
    if (prepare_joinable) { pthread_join(prepare_thread, NULL); prepare_joinable = false; }
    if (atomic_load(&stopping)) { goto done; }
    /* Recovery has no application graph or unsaved model edits. Its config is
     * already on disk; calling the model save function with NULL would crash. */
    if (!ctx->config_path || (ctx->app && mt_app_save_config(ctx->app, ctx->config_path, ctx->config_version) != MT_OK)) {
        error = "Cannot save configuration before update"; goto done;
    }
    job = calloc(1, sizeof(*job));
    accepted = cJSON_CreateObject();
    if (!job || !accepted) { goto done; }
    uint8_t random[16];
    if (mt_random_bytes(random, sizeof(random)) != MT_OK) { goto done; }
    for (size_t i = 0; i < sizeof(random); i++) { snprintf(job->job_id + i * 2, 3, "%02x", random[i]); }
    snprintf(job->tag, sizeof(job->tag), "%s", str(request, "tag"));
    snprintf(job->suffix, sizeof(job->suffix), "%s", suffix);
    snprintf(job->target_version, sizeof(job->target_version), "%s", target.base);
    job->target_revision = target.revision;
    job->release_id = (uint64_t)id->valuedouble;
    job->preview = cJSON_IsTrue(preview);
    job->retry = retry;
    job->lock = lock;
    if (!identity(suffix, sizeof(suffix), &job->manager) ||
        !cJSON_AddStringToObject(accepted, "job_id", job->job_id) ||
        !cJSON_AddStringToObject(accepted, "stage", "queued")) { goto done; }
    pthread_mutex_lock(&state_mutex);
    snprintf(state.job_id, sizeof(state.job_id), "%s", job->job_id);
    snprintf(state.tag, sizeof(state.tag), "%s", job->tag);
    snprintf(state.target_version, sizeof(state.target_version), "%s", target.base);
    state.target_revision = target.revision;
    state.stage = "queued";
    state.error = "";
    pthread_mutex_unlock(&state_mutex);
    if (pthread_create(&prepare_thread, NULL, prepare_install, job)) {
        set_stage("failed", "Cannot start update preparation"); goto done;
    }
    prepare_joinable = true;
    job = NULL; lock = -1; /* owned by the preparation thread, then system shell */
    mt_http_res_write_json(res, 202, accepted);
    accepted = NULL;
    error = NULL;
done:
    if (lock >= 0) { close(lock); }
    free(job);
    cJSON_Delete(accepted);
    cJSON_Delete(request);
    if (error) { mt_http_res_write_error(res, code, error); }
}

void mt_update_register_routes(mt_httpd_t *http, mt_system_ctx_t *ctx) {
    if (mt_httpd_route(http, "GET", "/api/v1/system/update", handle_info, ctx) != MT_OK ||
        mt_httpd_route(http, "GET", "/api/v1/system/update/status", handle_status, ctx) != MT_OK ||
        mt_httpd_route(http, "POST", "/api/v1/system/update/install", handle_install, ctx) != MT_OK) {
        MT_ERROR("cannot register update routes");
    }
}
