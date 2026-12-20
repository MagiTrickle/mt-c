/* Real HTTP tests; every credential is an invented fixture, never a router
 * secret. Credential/header assertions deliberately print only booleans. */
#include "greatest.h"
#include <limits.h>
static char fixture_default_path[PATH_MAX];
#define MT_KN_RCI_TOKEN_PATH fixture_default_path
#include "../../src/interfaces/keenetic_rci.c"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define FIXTURE_REQUESTS 16u
#define FIXTURE_REQUEST_SIZE 8192u
static const char fixture_token_a[] = "synthetic-fixture-a_NotAnActualRouterCredential";
static const char fixture_token_b[] = "synthetic-fixture-b_NotAnActualRouterCredential";
static char fixture_directory[PATH_MAX], fixture_token_path[PATH_MAX];
static bool fixture_ready;
static struct curl_slist *fixture_route;
static atomic_size_t fixture_performs;
static atomic_bool fixture_wrong_owner;
static atomic_bool fixture_open_emfile;

/* Preserve production URLs, redirecting only TCP connections. The second
 * mapping also contains a broken redirect implementation inside the fixture. */
CURL *__real_curl_easy_init(void);
CURL *__wrap_curl_easy_init(void);
CURLcode __real_curl_easy_perform(CURL *curl);
CURLcode __wrap_curl_easy_perform(CURL *curl);
int __real_fstat(int fd, struct stat *st);
int __wrap_fstat(int fd, struct stat *st);
int __real_open(const char *path, int flags, ...);
int __wrap_open(const char *path, int flags, ...);
int __wrap_open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap);
    }
    if (strcmp(path, fixture_default_path) == 0 && atomic_exchange(&fixture_open_emfile, false)) {
        errno = EMFILE; return -1;
    }
    return flags & O_CREAT ? __real_open(path, flags, mode) : __real_open(path, flags);
}
int __wrap_fstat(int fd, struct stat *st)
{
    int result = __real_fstat(fd, st);
    if (result == 0 && atomic_load(&fixture_wrong_owner)) {
        st->st_uid = st->st_uid == 0 ? 1 : 0;
    }
    return result;
}
CURL *__wrap_curl_easy_init(void)
{
    CURL *curl = __real_curl_easy_init();
    if (curl && curl_easy_setopt(curl, CURLOPT_CONNECT_TO, fixture_route) != CURLE_OK) {
        curl_easy_cleanup(curl); return NULL;
    }
    return curl;
}
CURLcode __wrap_curl_easy_perform(CURL *curl)
{
    atomic_fetch_add(&fixture_performs, 1u);
    char *url = NULL;
    if (!fixture_route || curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &url) != CURLE_OK || !url ||
        strncmp(url, MT_KN_RCI_BASE_URL "/", sizeof(MT_KN_RCI_BASE_URL "/") - 1) != 0) {
        /* A missing origin check fails the call-count assertion without ever
         * contacting an arbitrary address from a negative test. */
        return CURLE_COULDNT_CONNECT;
    }
    return __real_curl_easy_perform(curl);
}
typedef struct {
    unsigned status;
    const char *body;
    bool stall;
    atomic_bool *cancel;
} reply_t;
typedef struct {
    int listener, wake[2];
    pthread_t thread;
    const reply_t *replies;
    size_t reply_count, handled;
    bool failed;
    char requests[FIXTURE_REQUESTS][FIXTURE_REQUEST_SIZE];
} server_t;
static bool send_all(int fd, const char *data, size_t length)
{
    while (length) {
        ssize_t n = send(fd, data, length, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) { return false; }
        data += (size_t)n; length -= (size_t)n;
    }
    return true;
}
static bool read_request(int fd, char *request, size_t capacity)
{
    size_t used = 0, needed = 0;
    while (used < capacity - 1) {
        struct pollfd readable = {.fd = fd, .events = POLLIN};
        if (poll(&readable, 1, 3000) <= 0) { return false; }
        ssize_t n = read(fd, request + used, capacity - used - 1);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) { return false; }
        used += (size_t)n; request[used] = '\0';
        const char *end = strstr(request, "\r\n\r\n");
        if (end && !needed) {
            needed = (size_t)(end + 4 - request);
            const char *length = strstr(request, "\r\nContent-Length:");
            if (length && length < end) {
                unsigned long payload = strtoul(length + strlen("\r\nContent-Length:"), NULL, 10);
                if (payload > capacity - needed - 1) { return false; }
                needed += (size_t)payload;
            }
        }
        if (needed && used >= needed) { return true; }
    }
    return false;
}
static void *serve(void *ud)
{
    server_t *server = ud;
    for (;;) {
        struct pollfd pending[2] = {{.fd = server->listener, .events = POLLIN},
                                   {.fd = server->wake[0], .events = POLLIN}};
        int ready = poll(pending, 2, 4000);
        if (ready < 0 && errno == EINTR) { continue; }
        if (ready <= 0 || pending[1].revents) { break; }
        int fd = accept(server->listener, NULL, NULL);
        if (fd < 0) { server->failed = true; break; }
        if (server->handled >= FIXTURE_REQUESTS) {
            server->failed = true; close(fd); break;
        }
        size_t index = server->handled;
        if (!read_request(fd, server->requests[index], sizeof(server->requests[index]))) {
            server->failed = true; close(fd); break;
        }
        server->handled++;
        const reply_t *reply = &server->replies[index < server->reply_count ? index : server->reply_count - 1];
        if (reply->cancel) { atomic_store(reply->cancel, true); }
        if (reply->stall) {
            struct pollfd wake = {.fd = server->wake[0], .events = POLLIN};
            (void)poll(&wake, 1, 4000);
        } else {
            const char *body = reply->body ? reply->body : "";
            char header[256];
            int n = snprintf(header, sizeof(header),
                "HTTP/1.1 %u Fixture\r\nContent-Length: %zu\r\n%sConnection: close\r\n\r\n",
                reply->status, strlen(body), reply->status == 302 ?
                "Location: http://redirect.invalid/never\r\n" : "");
            if (n <= 0 || (size_t)n >= sizeof(header)) { server->failed = true; }
            else if (send_all(fd, header, (size_t)n)) { (void)send_all(fd, body, strlen(body)); }
        }
        close(fd);
    }
    return NULL;
}
static bool start_server_with(server_t *server, void *(*worker)(void *))
{
    server->listener = socket(AF_INET, SOCK_STREAM, 0);
    if (server->listener < 0) { return false; }
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(address);
    if (bind(server->listener, (void *)&address, sizeof(address)) || listen(server->listener, 16) ||
        getsockname(server->listener, (void *)&address, &size) || pipe(server->wake)) {
        close(server->listener); return false;
    }
    char route[96];
    (void)snprintf(route, sizeof(route), "127.0.0.1:79:127.0.0.1:%u", (unsigned)ntohs(address.sin_port));
    fixture_route = curl_slist_append(NULL, route);
    (void)snprintf(route, sizeof(route), "redirect.invalid:80:127.0.0.1:%u", (unsigned)ntohs(address.sin_port));
    struct curl_slist *routes = fixture_route ? curl_slist_append(fixture_route, route) : NULL;
    if (routes) { fixture_route = routes; }
    if (!routes || pthread_create(&server->thread, NULL, worker, server)) {
        curl_slist_free_all(fixture_route); fixture_route = NULL;
        close(server->wake[0]); close(server->wake[1]); close(server->listener); return false;
    }
    return true;
}
static bool start_server(server_t *server)
{
    return start_server_with(server, serve);
}
static void stop_server(server_t *server)
{
    char wake = 0;
    (void)write(server->wake[1], &wake, 1);
    pthread_join(server->thread, NULL);
    close(server->wake[0]); close(server->wake[1]); close(server->listener);
    curl_slist_free_all(fixture_route); fixture_route = NULL;
}
static bool token_header_matches(const char *request, const char *token)
{
    const char *prefix = "\r\nX-NDMA-TKN: ";
    const char *value = strstr(request, prefix);
    if (!token) { return value == NULL; }
    if (!value || strstr(value + strlen(prefix), prefix)) { return false; }
    value += strlen(prefix);
    size_t length = strlen(token);
    return strncmp(value, token, length) == 0 && value[length] == '\r' && value[length + 1] == '\n';
}
static bool write_file(const char *path, const void *data, size_t length, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { return false; }
    const char *p = data;
    bool ok = fchmod(fd, mode) == 0;
    while (ok && length) {
        ssize_t n = write(fd, p, length);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) { ok = false; break; }
        p += (size_t)n; length -= (size_t)n;
    }
    if (close(fd)) { ok = false; }
    return ok;
}
static bool configure_token(const char *value)
{
    return write_file(fixture_token_path, value, strlen(value), 0600) &&
        setenv("MT_KN_RCI_TOKEN_FILE", fixture_token_path, 1) == 0;
}
static void reset_auth_state(void)
{
    atomic_store(&rci_auth_required, false);
    memset(rci_rejections, 0, sizeof(rci_rejections));
    rci_rejection_next = 0;
}
static void fixture_setup(void *ud)
{
    (void)ud;
    reset_auth_state();
    atomic_store(&fixture_performs, 0u);
    atomic_store(&fixture_wrong_owner, false);
    atomic_store(&fixture_open_emfile, false);
    strcpy(fixture_directory, "/tmp/mt-rci-transport-XXXXXX");
    fixture_ready = mkdtemp(fixture_directory) != NULL;
    if (fixture_ready) {
        int a = snprintf(fixture_token_path, sizeof(fixture_token_path), "%s/explicit.token", fixture_directory);
        int b = snprintf(fixture_default_path, sizeof(fixture_default_path), "%s/default.token", fixture_directory);
        fixture_ready = a > 0 && (size_t)a < sizeof(fixture_token_path) &&
                        b > 0 && (size_t)b < sizeof(fixture_default_path);
    }
    if (unsetenv("MT_KN_RCI_TOKEN_FILE")) { fixture_ready = false; }
}
static void fixture_teardown(void *ud)
{
    (void)ud;
    (void)unsetenv("MT_KN_RCI_TOKEN_FILE");
    (void)unsetenv("http_proxy"); (void)unsetenv("no_proxy"); (void)unsetenv("NO_PROXY");
    (void)unlink(fixture_token_path); (void)rmdir(fixture_token_path);
    (void)unlink(fixture_default_path); (void)rmdir(fixture_default_path);
    (void)rmdir(fixture_directory);
}

TEST system_name_request_is_one_positional_batch(void)
{
    mt_kn_ifinfo_t items[2] = {{.id = "Wireguard0"}, {.id = "Wireguard1"}};
    char *body = mt_kn_build_system_name_request(items, 2); ASSERT(body);
    ASSERT_STR_EQ("[{\"show\":{\"interface\":{\"name\":\"Wireguard0\",\"details\":\"yes\",\"system-name\":\"yes\"}}},"
                  "{\"show\":{\"interface\":{\"name\":\"Wireguard1\",\"details\":\"yes\",\"system-name\":\"yes\"}}}]", body);
    free(body); PASS();
}
TEST absent_default_preserves_legacy_get_and_post(void)
{
    ASSERT(fixture_ready);
    const reply_t reply = {.status = 200, .body = "{}"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    mt_err_t errors[2]; char *bodies[2] = {NULL, NULL}; size_t lengths[2] = {0, 0};
    errors[0] = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024, NULL, &bodies[0], &lengths[0]);
    errors[1] = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", "[]", 1024, NULL, &bodies[1], &lengths[1]);
    stop_server(&server);
    for (size_t i = 0; i < 2; i++) {
        free(bodies[i]); ASSERT_EQ(MT_OK, errors[i]); ASSERT_EQ(2u, lengths[i]);
        ASSERT(token_header_matches(server.requests[i], NULL));
    }
    ASSERT_EQ(2u, server.handled); ASSERT(!server.failed);
    ASSERT(strstr(server.requests[0], "GET /rci/show/interface HTTP/"));
    ASSERT(strstr(server.requests[1], "POST /rci/ HTTP/")); PASS();
}
TEST token_covers_all_get_consumers_and_ignores_proxy(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    ASSERT_EQ(0, setenv("http_proxy", "http://127.0.0.1:1", 1));
    ASSERT_EQ(0, setenv("no_proxy", "", 1)); ASSERT_EQ(0, setenv("NO_PROXY", "", 1));
    const char *urls[] = {MT_KN_RCI_BASE_URL "/rci/show/interface", MT_KN_RCI_BASE_URL "/rci/show/ip/policy",
        MT_KN_RCI_BASE_URL "/rci/show/ip/hotspot", MT_KN_RCI_BASE_URL "/rci/show/ip/neighbour"};
    const reply_t reply = {.status = 200, .body = "{}"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    bool ok = true;
    for (size_t i = 0; i < sizeof(urls) / sizeof(*urls); i++) {
        char *body = NULL; size_t length = 0;
        mt_err_t err = mt_kn_rci_request(urls[i], NULL, 1024, NULL, &body, &length);
        ok = ok && err == MT_OK && length == 2; free(body);
    }
    stop_server(&server);
    ASSERT(ok); ASSERT(!server.failed); ASSERT_EQ(4u, server.handled);
    for (size_t i = 0; i < server.handled; i++) { ASSERT(token_header_matches(server.requests[i], fixture_token_a)); }
    PASS();
}
TEST authenticated_post_keeps_json_body_and_content_type(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const char *post = "[{\"show\":{\"interface\":{\"name\":\"Wireguard0\",\"system-name\":\"yes\"}}}]";
    const reply_t reply = {.status = 200, .body = "[]"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    char *body = NULL; size_t length = 0;
    mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", post, 1024, NULL, &body, &length);
    stop_server(&server); free(body);
    ASSERT_EQ(MT_OK, err); ASSERT_EQ(1u, server.handled); ASSERT(!server.failed);
    ASSERT(token_header_matches(server.requests[0], fixture_token_a));
    ASSERT(strstr(server.requests[0], "POST /rci/ HTTP/"));
    ASSERT(strstr(server.requests[0], "\r\nContent-Type: application/json\r\n"));
    const char *sent_body = strstr(server.requests[0], "\r\n\r\n"); ASSERT(sent_body);
    ASSERT(strcmp(sent_body + 4, post) == 0); PASS();
}
TEST token_line_endings_and_owner_read_only_file_are_supported(void)
{
    ASSERT(fixture_ready);
    const char *endings[] = {"", "\n", "\r\n"};
    const reply_t reply = {.status = 200, .body = "{}"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    bool ok = true;
    for (size_t i = 0; i < 3; i++) {
        char value[128]; int n = snprintf(value, sizeof(value), "%s%s", fixture_token_a, endings[i]);
        ok = ok && n > 0 && (size_t)n < sizeof(value) &&
            write_file(fixture_default_path, value, (size_t)n, i == 2 ? 0400 : 0600);
        char *body = NULL; size_t length = 0;
        mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
        ok = ok && err == MT_OK; free(body);
    }
    stop_server(&server);
    ASSERT(ok); ASSERT_EQ(3u, server.handled); ASSERT(!server.failed);
    for (size_t i = 0; i < server.handled; i++) { ASSERT(token_header_matches(server.requests[i], fixture_token_a)); }
    PASS();
}
TEST atomic_file_rotation_is_read_on_the_next_request(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t reply = {.status = 200, .body = "{}"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    char *body = NULL; size_t length = 0;
    mt_err_t first = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length); free(body);
    bool rotated = write_file(fixture_default_path, fixture_token_b, strlen(fixture_token_b), 0600) &&
        rename(fixture_default_path, fixture_token_path) == 0;
    mt_err_t second = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length); free(body);
    stop_server(&server);
    ASSERT(rotated); ASSERT_EQ(MT_OK, first); ASSERT_EQ(MT_OK, second); ASSERT_EQ(2u, server.handled);
    ASSERT(token_header_matches(server.requests[0], fixture_token_a));
    ASSERT(token_header_matches(server.requests[1], fixture_token_b)); PASS();
}
TEST malformed_credentials_fail_before_any_http_request(void)
{
    ASSERT(fixture_ready); ASSERT_EQ(0, setenv("MT_KN_RCI_TOKEN_FILE", fixture_token_path, 1));
    struct { const char *value; size_t length; } cases[] = {
        {"", 0}, {"\n", 1}, {"\r\n", 2}, {" fixture", 8}, {"fixture ", 8},
        {"fix\ture", 7}, {"fix\nure", 7}, {"fix\rure", 7}, {"fixture\n\n", 9},
        {"fix\0ure", 7}, {"fixture\r", 8}, {"fix\177ure", 7}, {"fix\200ure", 7}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        ASSERT(write_file(fixture_token_path, cases[i].value, cases[i].length, 0600));
        char *body = (char *)1; size_t length = 123;
        mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
        ASSERT(err != MT_OK); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    }
    ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST token_size_limit_accepts_boundary_and_rejects_overflow(void)
{
    ASSERT(fixture_ready);
    char value[4098]; memset(value, 'T', sizeof(value)); value[4096] = '\0';
    ASSERT(configure_token(value));
    const reply_t reply = {.status = 200, .body = "{}"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    char *body = NULL; size_t length = 0;
    mt_err_t first = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length); free(body);
    stop_server(&server);
    ASSERT_EQ(MT_OK, first); ASSERT_EQ(1u, server.handled);
    ASSERT(token_header_matches(server.requests[0], value));
    value[4096] = 'T';
    ASSERT(write_file(fixture_token_path, value, 4097, 0600));
    body = (char *)1; length = 123;
    mt_err_t second = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
    ASSERT(second != MT_OK); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    ASSERT_EQ(1u, atomic_load(&fixture_performs)); PASS();
}
TEST explicit_missing_or_empty_path_never_uses_legacy_or_default(void)
{
    ASSERT(fixture_ready);
    ASSERT(write_file(fixture_default_path, fixture_token_a, strlen(fixture_token_a), 0600));
    const char *paths[] = {fixture_token_path, ""};
    for (size_t i = 0; i < 2; i++) {
        ASSERT_EQ(0, setenv("MT_KN_RCI_TOKEN_FILE", paths[i], 1));
        char *body = (char *)1; size_t length = 123;
        mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
        ASSERT(err != MT_OK); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    }
    ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST unsafe_permissions_fail_closed_even_when_process_is_root(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const mode_t modes[] = {0644, 0660, 0700, 0200, 0000};
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); i++) {
        ASSERT_EQ(0, chmod(fixture_token_path, modes[i]));
        char *body = (char *)1; size_t length = 123;
        mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
        ASSERT(err != MT_OK); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    }
    ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST symlink_directory_and_fifo_are_never_read_as_credentials(void)
{
    ASSERT(fixture_ready); ASSERT_EQ(0, setenv("MT_KN_RCI_TOKEN_FILE", fixture_token_path, 1));
    ASSERT(write_file(fixture_default_path, fixture_token_a, strlen(fixture_token_a), 0600));
    for (size_t i = 0; i < 3; i++) {
        ASSERT_EQ(0, i == 0 ? symlink(fixture_default_path, fixture_token_path) :
            i == 1 ? mkdir(fixture_token_path, 0700) : mkfifo(fixture_token_path, 0600));
        char *body = (char *)1; size_t length = 123;
        mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
        ASSERT_EQ(0, i == 1 ? rmdir(fixture_token_path) : unlink(fixture_token_path));
        ASSERT(err != MT_OK); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    }
    ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST credential_owned_by_another_uid_is_rejected(void)
{
    ASSERT(fixture_ready);
    ASSERT(configure_token(fixture_token_a));
    /* Fault-inject the ownership boundary so this remains testable without
     * root and never needs to read some other user's file. */
    atomic_store(&fixture_wrong_owner, true);
    char *body = (char *)1; size_t length = 123;
    mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
    atomic_store(&fixture_wrong_owner, false);
    ASSERT(err != MT_OK); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST credentials_never_leave_the_canonical_rci_origin(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const char *urls[] = {"http://example.invalid/rci/", "https://127.0.0.1:79/rci/",
        "http://127.0.0.1:790/rci/", "http://127.0.0.1:79.evil.invalid/rci/",
        "http://127.0.0.1:79@evil.invalid/rci/", "http://admin@127.0.0.1:79/rci/",
        "http://localhost:79/rci/", "http://127.0.0.1:79", "file:///tmp/not-rci"};
    for (size_t i = 0; i < sizeof(urls) / sizeof(*urls); i++) {
        char *body = (char *)1; size_t length = 123;
        mt_err_t err = mt_kn_rci_request(urls[i], NULL, 1024, NULL, &body, &length);
        ASSERT(err != MT_OK); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    }
    ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST authenticated_redirect_is_not_followed(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t replies[] = {{.status = 302, .body = ""}, {.status = 200, .body = "{}"}};
    server_t server = {.replies = replies, .reply_count = 2}; ASSERT(start_server(&server));
    char *body = (char *)1; size_t length = 123;
    mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", "[]", 1024, NULL, &body, &length);
    stop_server(&server);
    ASSERT_EQ(MT_ERR_UPSTREAM, err); ASSERT_EQ(1u, server.handled); ASSERT(!server.failed);
    ASSERT(token_header_matches(server.requests[0], fixture_token_a));
    ASSERT(body == NULL); ASSERT_EQ(0u, length); PASS();
}
TEST auth_errors_are_not_retried_or_replayed_without_token(void)
{
    ASSERT(fixture_ready);
    const unsigned statuses[] = {401, 403};
    const char *tokens[] = {fixture_token_a, fixture_token_b};
    for (size_t i = 0; i < 2; i++) {
        ASSERT(configure_token(tokens[i]));
        const reply_t reply = {.status = statuses[i], .body = "denied"};
        server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
        char *body = (char *)1; size_t length = 123;
        mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", i ? "[]" : NULL, 1024, NULL, &body, &length);
        stop_server(&server);
        ASSERT_EQ(MT_ERR_UPSTREAM, err); ASSERT_EQ(1u, server.handled); ASSERT(!server.failed);
        ASSERT(token_header_matches(server.requests[0], tokens[i]));
        ASSERT(body == NULL); ASSERT_EQ(0u, length);
    }
    ASSERT_EQ(2u, atomic_load(&fixture_performs)); PASS();
}
TEST body_limit_and_empty_response_contracts_still_apply(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t replies[] = {{.status = 200, .body = "abc"}, {.status = 200, .body = "ab"}, {.status = 200, .body = ""}};
    server_t server = {.replies = replies, .reply_count = 3}; ASSERT(start_server(&server));
    mt_err_t errors[3]; size_t lengths[3]; bool cleared[3];
    for (size_t i = 0; i < 3; i++) {
        char *body = (char *)1; lengths[i] = 123;
        errors[i] = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 2, NULL, &body, &lengths[i]);
        cleared[i] = body == NULL; free(body);
    }
    stop_server(&server);
    ASSERT_EQ(MT_ERR_LIMIT, errors[0]); ASSERT_EQ(MT_OK, errors[1]); ASSERT_EQ(MT_ERR_PROTO, errors[2]);
    ASSERT_EQ(0u, lengths[0]); ASSERT_EQ(2u, lengths[1]); ASSERT_EQ(0u, lengths[2]);
    ASSERT(cleared[0] && !cleared[1] && cleared[2]); ASSERT_EQ(3u, server.handled); PASS();
}
TEST cancellation_precedes_credentials_and_cancels_inflight_io(void)
{
    ASSERT(fixture_ready); ASSERT_EQ(0, setenv("MT_KN_RCI_TOKEN_FILE", fixture_token_path, 1));
    atomic_bool stop = ATOMIC_VAR_INIT(true);
    char *body = (char *)1; size_t length = 123;
    ASSERT_EQ(MT_ERR_CANCELED, mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, &stop, &body, &length));
    ASSERT(body == NULL); ASSERT_EQ(0u, length); ASSERT_EQ(0u, atomic_load(&fixture_performs));
    ASSERT(configure_token(fixture_token_a)); atomic_store(&stop, false);
    const reply_t reply = {.status = 200, .body = "{}", .cancel = &stop};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, &stop, &body, &length);
    stop_server(&server);
    ASSERT_EQ(MT_ERR_CANCELED, err); ASSERT(body == NULL); ASSERT_EQ(0u, length);
    ASSERT_EQ(1u, server.handled); PASS();
}
TEST authenticated_request_keeps_total_timeout(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t reply = {.status = 200, .stall = true};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    char *body = (char *)1; size_t length = 123;
    mt_err_t err = mt_kn_rci_request(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024, NULL, &body, &length);
    stop_server(&server);
    ASSERT_EQ(MT_ERR_TIMEOUT, err); ASSERT_EQ(1u, server.handled);
    ASSERT(body == NULL); ASSERT_EQ(0u, length); PASS();
}

typedef struct { mt_err_t error; size_t length; bool empty; } result_t;
static result_t call_rci(const char *url, const char *post, size_t limit)
{
    char *body = (char *)1; size_t length = 123;
    mt_err_t error = mt_kn_rci_request(url, post, limit, NULL, &body, &length);
    result_t result = {.error = error, .length = length, .empty = body == NULL};
    free(body); return result;
}
TEST rejected_credential_is_shared_across_paths_and_rotation_recovers(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t replies[] = {{.status = 401, .body = "denied"}, {.status = 200, .body = "{}"}};
    server_t server = {.replies = replies, .reply_count = 2}; ASSERT(start_server(&server));
    result_t first = call_rci(MT_KN_RCI_BASE_URL "/rci/show/ip/policy", NULL, 1024);
    result_t blocked_get = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024);
    result_t blocked_post = call_rci(MT_KN_RCI_BASE_URL "/rci/", "[]", 1024);
    bool rewritten = configure_token(fixture_token_a);
    result_t same_value = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    bool rotated = configure_token(fixture_token_b);
    result_t recovered = call_rci(MT_KN_RCI_BASE_URL "/rci/show/ip/policy", NULL, 1024);
    bool restored = configure_token(fixture_token_a);
    result_t rejected_again = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    stop_server(&server);
    ASSERT(rewritten && rotated && restored);
    ASSERT_EQ(MT_ERR_UPSTREAM, first.error); ASSERT(first.empty && first.length == 0);
    ASSERT_EQ(MT_ERR_UPSTREAM, blocked_get.error); ASSERT(blocked_get.empty && blocked_get.length == 0);
    ASSERT_EQ(MT_ERR_UPSTREAM, blocked_post.error); ASSERT(blocked_post.empty && blocked_post.length == 0);
    ASSERT_EQ(MT_ERR_UPSTREAM, same_value.error); ASSERT_EQ(MT_ERR_UPSTREAM, rejected_again.error);
    ASSERT_EQ(MT_OK, recovered.error); ASSERT_EQ(2u, recovered.length);
    ASSERT_EQ(2u, server.handled); ASSERT_EQ(2u, atomic_load(&fixture_performs));
    ASSERT(token_header_matches(server.requests[0], fixture_token_a));
    ASSERT(token_header_matches(server.requests[1], fixture_token_b)); PASS();
}
TEST forbidden_endpoint_does_not_block_other_paths_or_methods(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t replies[] = {{.status = 403, .body = "denied"}, {.status = 200, .body = "{}"}};
    server_t server = {.replies = replies, .reply_count = 2}; ASSERT(start_server(&server));
    result_t first = call_rci(MT_KN_RCI_BASE_URL "/rci/show/ip/policy", NULL, 1024);
    result_t repeated = call_rci(MT_KN_RCI_BASE_URL "/rci/show/ip/policy", NULL, 1024);
    result_t other_path = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024);
    result_t other_method = call_rci(MT_KN_RCI_BASE_URL "/rci/show/ip/policy", "[]", 1024);
    result_t still_blocked = call_rci(MT_KN_RCI_BASE_URL "/rci/show/ip/policy", NULL, 1024);
    stop_server(&server);
    ASSERT_EQ(MT_ERR_UPSTREAM, first.error); ASSERT_EQ(MT_ERR_UPSTREAM, repeated.error);
    ASSERT_EQ(MT_ERR_UPSTREAM, still_blocked.error);
    ASSERT_EQ(MT_OK, other_path.error); ASSERT_EQ(MT_OK, other_method.error);
    ASSERT_EQ(3u, server.handled); ASSERT_EQ(3u, atomic_load(&fixture_performs)); PASS();
}
TEST removed_default_file_cannot_downgrade_an_authenticated_process(void)
{
    ASSERT(fixture_ready);
    ASSERT(write_file(fixture_default_path, fixture_token_a, strlen(fixture_token_a), 0600));
    const reply_t reply = {.status = 200, .body = "{}"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    result_t first = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    bool removed = unlink(fixture_default_path) == 0;
    result_t next = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024);
    stop_server(&server);
    ASSERT(removed); ASSERT_EQ(MT_OK, first.error); ASSERT_EQ(MT_ERR_IO, next.error);
    ASSERT(next.empty && next.length == 0);
    ASSERT_EQ(1u, server.handled); ASSERT_EQ(1u, atomic_load(&fixture_performs));
    ASSERT(token_header_matches(server.requests[0], fixture_token_a)); PASS();
}
TEST invalid_default_then_deletion_does_not_enable_anonymous_access(void)
{
    ASSERT(fixture_ready); ASSERT(write_file(fixture_default_path, "\n", 1, 0600));
    result_t invalid = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    ASSERT_EQ(0, unlink(fixture_default_path));
    result_t missing = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    ASSERT(invalid.error != MT_OK); ASSERT_EQ(MT_ERR_IO, missing.error);
    ASSERT(invalid.empty && missing.empty); ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST legacy_unauthorized_response_suppresses_further_anonymous_polls(void)
{
    ASSERT(fixture_ready);
    const reply_t replies[] = {{.status = 401, .body = "denied"}, {.status = 200, .body = "{}"}};
    server_t server = {.replies = replies, .reply_count = 2}; ASSERT(start_server(&server));
    result_t first = call_rci(MT_KN_RCI_BASE_URL "/rci/show/ip/policy", NULL, 1024);
    result_t blocked = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024);
    bool provisioned = write_file(fixture_default_path, fixture_token_a, strlen(fixture_token_a), 0600);
    result_t recovered = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    stop_server(&server);
    ASSERT(provisioned); ASSERT_EQ(MT_ERR_UPSTREAM, first.error); ASSERT(blocked.error != MT_OK);
    ASSERT(first.empty && blocked.empty); ASSERT_EQ(MT_OK, recovered.error);
    ASSERT_EQ(2u, server.handled); ASSERT_EQ(2u, atomic_load(&fixture_performs));
    ASSERT(token_header_matches(server.requests[0], NULL));
    ASSERT(token_header_matches(server.requests[1], fixture_token_a)); PASS();
}
TEST oversized_unauthorized_body_still_suppresses_repeated_credentials(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t reply = {.status = 401, .body = "denied-too-large-for-request-limit"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    result_t first = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 2);
    result_t second = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024);
    stop_server(&server);
    ASSERT_EQ(MT_ERR_LIMIT, first.error); ASSERT_EQ(MT_ERR_UPSTREAM, second.error);
    ASSERT(first.empty && second.empty); ASSERT_EQ(1u, server.handled);
    ASSERT_EQ(1u, atomic_load(&fixture_performs)); PASS();
}
TEST temporary_upstream_error_is_not_cached_as_authentication_failure(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t replies[] = {{.status = 503, .body = ""}, {.status = 200, .body = "{}"}};
    server_t server = {.replies = replies, .reply_count = 2}; ASSERT(start_server(&server));
    result_t first = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    result_t second = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    stop_server(&server);
    ASSERT_EQ(MT_ERR_UPSTREAM, first.error); ASSERT_EQ(MT_OK, second.error);
    ASSERT_EQ(2u, server.handled); PASS();
}
static void *poll_rejected(void *ud)
{
    result_t *result = ud;
    *result = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024);
    return NULL;
}
typedef struct {
    server_t server; /* Initial member: start_server_with passes this address. */
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    bool old_ready, old_received, release_old;
} delayed_rejection_t;

static int accept_race_request(server_t *server)
{
    struct pollfd pending[2] = {{.fd = server->listener, .events = POLLIN},
                               {.fd = server->wake[0], .events = POLLIN}};
    int n;
    do { n = poll(pending, 2, 4000); } while (n < 0 && errno == EINTR);
    if (n <= 0 || !(pending[0].revents & POLLIN) || pending[1].revents) {
        server->failed = true; return -1;
    }
    int fd = accept(server->listener, NULL, NULL);
    if (fd < 0) { server->failed = true; return -1; }
    if (!read_request(fd, server->requests[server->handled], FIXTURE_REQUEST_SIZE)) {
        server->failed = true; close(fd); return -1;
    }
    server->handled++;
    return fd;
}

static void *serve_delayed_rejection(void *ud)
{
    delayed_rejection_t *fixture = ud;
    server_t *server = &fixture->server;
    static const char success[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    static const char refused[] = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied";
    int old = accept_race_request(server);
    pthread_mutex_lock(&fixture->mutex);
    fixture->old_received = old >= 0;
    fixture->old_ready = true;
    pthread_cond_signal(&fixture->ready);
    pthread_mutex_unlock(&fixture->mutex);
    if (old < 0) { return NULL; }

    int fresh = accept_race_request(server);
    if (fresh < 0) { close(old); return NULL; }
    if (!send_all(fresh, success, sizeof(success) - 1)) { server->failed = true; }
    close(fresh);

    /* The test releases A only after the B request has returned MT_OK.
     * Request order is synchronized; no sleep schedules the race. */
    pthread_mutex_lock(&fixture->mutex);
    while (!fixture->release_old) { pthread_cond_wait(&fixture->ready, &fixture->mutex); }
    pthread_mutex_unlock(&fixture->mutex);
    if (!send_all(old, refused, sizeof(refused) - 1)) { server->failed = true; }
    close(old);

    fresh = accept_race_request(server);
    if (fresh >= 0) {
        if (!send_all(fresh, success, sizeof(success) - 1)) { server->failed = true; }
        close(fresh);
    }
    return NULL;
}

TEST late_old_token_rejection_cannot_block_a_successful_replacement(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    delayed_rejection_t fixture = {.mutex = PTHREAD_MUTEX_INITIALIZER, .ready = PTHREAD_COND_INITIALIZER};
    ASSERT(start_server_with(&fixture.server, serve_delayed_rejection));
    pthread_t old_thread;
    result_t old = {.error = MT_ERR_STATE}, first_new = {.error = MT_ERR_STATE}, next_new = {.error = MT_ERR_STATE};
    bool started = pthread_create(&old_thread, NULL, poll_rejected, &old) == 0;
    bool received = false, rotated = false;
    if (started) {
        pthread_mutex_lock(&fixture.mutex);
        while (!fixture.old_ready) { pthread_cond_wait(&fixture.ready, &fixture.mutex); }
        received = fixture.old_received;
        pthread_mutex_unlock(&fixture.mutex);
        if (received) {
            rotated = write_file(fixture_default_path, fixture_token_b, strlen(fixture_token_b), 0600) &&
                rename(fixture_default_path, fixture_token_path) == 0;
            if (rotated) { first_new = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024); }
        }
        pthread_mutex_lock(&fixture.mutex);
        fixture.release_old = true;
        pthread_cond_signal(&fixture.ready);
        pthread_mutex_unlock(&fixture.mutex);
        pthread_join(old_thread, NULL);
        if (rotated) { next_new = call_rci(MT_KN_RCI_BASE_URL "/rci/show/interface", NULL, 1024); }
    }
    stop_server(&fixture.server);
    pthread_cond_destroy(&fixture.ready); pthread_mutex_destroy(&fixture.mutex);
    ASSERT(started && received && rotated); ASSERT(!fixture.server.failed);
    ASSERT_EQ(MT_OK, first_new.error); ASSERT_EQ(MT_OK, next_new.error);
    ASSERT_EQ(MT_ERR_UPSTREAM, old.error); ASSERT(old.empty && old.length == 0);
    ASSERT_EQ(3u, fixture.server.handled); ASSERT_EQ(3u, atomic_load(&fixture_performs));
    ASSERT(token_header_matches(fixture.server.requests[0], fixture_token_a));
    ASSERT(token_header_matches(fixture.server.requests[1], fixture_token_b));
    ASSERT(token_header_matches(fixture.server.requests[2], fixture_token_b)); PASS();
}
TEST concurrent_workers_share_completed_authentication_rejection(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    const reply_t reply = {.status = 401, .body = "denied"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    result_t first = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    pthread_t threads[8]; result_t results[8];
    size_t started = 0;
    for (; started < 8; started++) {
        if (pthread_create(&threads[started], NULL, poll_rejected, &results[started])) { break; }
    }
    for (size_t i = 0; i < started; i++) { pthread_join(threads[i], NULL); }
    stop_server(&server);
    ASSERT_EQ(8u, started); ASSERT_EQ(MT_ERR_UPSTREAM, first.error);
    for (size_t i = 0; i < started; i++) {
        ASSERT_EQ(MT_ERR_UPSTREAM, results[i].error); ASSERT(results[i].empty && results[i].length == 0);
    }
    ASSERT_EQ(1u, server.handled); ASSERT_EQ(1u, atomic_load(&fixture_performs)); PASS();
}
TEST authentication_diagnostics_do_not_disclose_headers_or_response_body(void)
{
    ASSERT(fixture_ready); ASSERT(configure_token(fixture_token_a));
    FILE *capture = tmpfile(); ASSERT(capture);
    const reply_t reply = {.status = 401, .body = fixture_token_a};
    server_t server = {.replies = &reply, .reply_count = 1};
    if (!start_server(&server)) { fclose(capture); FAILm("fixture listener"); }
    mt_log_set_fd(fileno(capture)); mt_log_set_level(MT_LOG_TRACE);
    result_t result = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    stop_server(&server);
    mt_log_set_fd(STDOUT_FILENO); mt_log_set_level(MT_LOG_INFO);
    rewind(capture);
    char output[2048]; size_t n = fread(output, 1, sizeof(output) - 1, capture);
    bool complete = feof(capture) && !ferror(capture); output[n] = '\0'; fclose(capture);
    ASSERT_EQ(MT_ERR_UPSTREAM, result.error); ASSERT(result.empty && result.length == 0);
    ASSERT(complete); ASSERT(strstr(output, "HTTP 401") != NULL);
    ASSERT(strstr(output, fixture_token_a) == NULL); ASSERT(strstr(output, "X-NDMA-TKN") == NULL);
    ASSERT(strstr(output, fixture_token_path) == NULL); PASS();
}

TEST transient_open_failure_without_token_does_not_permanently_disable_legacy(void)
{
    ASSERT(fixture_ready); atomic_store(&fixture_open_emfile, true);
    result_t transient = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    ASSERT_EQ(MT_ERR_IO, transient.error); ASSERT(transient.empty && transient.length == 0);
    ASSERT_EQ(0u, atomic_load(&fixture_performs));
    const reply_t reply = {.status = 200, .body = "{}"};
    server_t server = {.replies = &reply, .reply_count = 1}; ASSERT(start_server(&server));
    result_t recovered = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    stop_server(&server);
    ASSERT_EQ(MT_OK, recovered.error); ASSERT_EQ(1u, server.handled);
    ASSERT(token_header_matches(server.requests[0], NULL)); PASS();
}
TEST transient_open_failure_with_existing_token_still_prevents_downgrade(void)
{
    ASSERT(fixture_ready);
    ASSERT(write_file(fixture_default_path, fixture_token_a, strlen(fixture_token_a), 0600));
    atomic_store(&fixture_open_emfile, true);
    result_t transient = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    ASSERT_EQ(0, unlink(fixture_default_path));
    result_t missing = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    ASSERT_EQ(MT_ERR_IO, transient.error); ASSERT_EQ(MT_ERR_IO, missing.error);
    ASSERT(transient.empty && missing.empty); ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}
TEST rejected_default_symlink_then_removal_cannot_enable_anonymous_access(void)
{
    ASSERT(fixture_ready);
    ASSERT(write_file(fixture_token_path, fixture_token_a, strlen(fixture_token_a), 0600));
    ASSERT_EQ(0, symlink(fixture_token_path, fixture_default_path));
    result_t rejected = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    ASSERT_EQ(0, unlink(fixture_default_path));
    result_t missing = call_rci(MT_KN_RCI_BASE_URL "/rci/", NULL, 1024);
    ASSERT_EQ(MT_ERR_IO, rejected.error); ASSERT_EQ(MT_ERR_IO, missing.error);
    ASSERT(rejected.empty && missing.empty); ASSERT_EQ(0u, atomic_load(&fixture_performs)); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) { return EXIT_FAILURE; }
    SET_SETUP(fixture_setup, NULL); SET_TEARDOWN(fixture_teardown, NULL);
    RUN_TEST(system_name_request_is_one_positional_batch);
    RUN_TEST(absent_default_preserves_legacy_get_and_post);
    RUN_TEST(token_covers_all_get_consumers_and_ignores_proxy);
    RUN_TEST(authenticated_post_keeps_json_body_and_content_type);
    RUN_TEST(token_line_endings_and_owner_read_only_file_are_supported);
    RUN_TEST(atomic_file_rotation_is_read_on_the_next_request);
    RUN_TEST(malformed_credentials_fail_before_any_http_request);
    RUN_TEST(token_size_limit_accepts_boundary_and_rejects_overflow);
    RUN_TEST(explicit_missing_or_empty_path_never_uses_legacy_or_default);
    RUN_TEST(unsafe_permissions_fail_closed_even_when_process_is_root);
    RUN_TEST(symlink_directory_and_fifo_are_never_read_as_credentials);
    RUN_TEST(credential_owned_by_another_uid_is_rejected);
    RUN_TEST(credentials_never_leave_the_canonical_rci_origin);
    RUN_TEST(authenticated_redirect_is_not_followed);
    RUN_TEST(auth_errors_are_not_retried_or_replayed_without_token);
    RUN_TEST(body_limit_and_empty_response_contracts_still_apply);
    RUN_TEST(cancellation_precedes_credentials_and_cancels_inflight_io);
    RUN_TEST(authenticated_request_keeps_total_timeout);
    RUN_TEST(rejected_credential_is_shared_across_paths_and_rotation_recovers);
    RUN_TEST(forbidden_endpoint_does_not_block_other_paths_or_methods);
    RUN_TEST(removed_default_file_cannot_downgrade_an_authenticated_process);
    RUN_TEST(invalid_default_then_deletion_does_not_enable_anonymous_access);
    RUN_TEST(legacy_unauthorized_response_suppresses_further_anonymous_polls);
    RUN_TEST(oversized_unauthorized_body_still_suppresses_repeated_credentials);
    RUN_TEST(temporary_upstream_error_is_not_cached_as_authentication_failure);
    RUN_TEST(late_old_token_rejection_cannot_block_a_successful_replacement);
    RUN_TEST(concurrent_workers_share_completed_authentication_rejection);
    RUN_TEST(authentication_diagnostics_do_not_disclose_headers_or_response_body);
    RUN_TEST(transient_open_failure_without_token_does_not_permanently_disable_legacy);
    RUN_TEST(transient_open_failure_with_existing_token_still_prevents_downgrade);
    RUN_TEST(rejected_default_symlink_then_removal_cannot_enable_anonymous_access);
    curl_global_cleanup();
    GREATEST_MAIN_END();
}
