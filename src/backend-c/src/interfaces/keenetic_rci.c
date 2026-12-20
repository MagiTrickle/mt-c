/* Shared local RCI transport and read-only system-name batch. */
#include "magitrickle/keenetic_rci.h"
#include "magitrickle/hash.h"
#include "magitrickle/log.h"
#include "magitrickle/paths.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cjson/cJSON.h>
#include <curl/curl.h>

char *mt_kn_build_system_name_request(const mt_kn_ifinfo_t *metas, size_t n) {
    if (n && !metas) { return NULL; }
    cJSON *arr = cJSON_CreateArray();
    if (!arr) { return NULL; }

    for (size_t i = 0; i < n; i++) {
        cJSON *iface = cJSON_CreateObject();
        cJSON *show = cJSON_CreateObject();
        cJSON *item = cJSON_CreateObject();
        if (!iface || !show || !item) {
            cJSON_Delete(iface);
            cJSON_Delete(show);
            cJSON_Delete(item);
            cJSON_Delete(arr);
            return NULL;
        }

        /* Field order matches Go's struct definition so the two produce
         * byte-identical bodies. */
        if (!cJSON_AddStringToObject(iface, "name", metas[i].id) ||
            !cJSON_AddStringToObject(iface, "details", "yes") ||
            !cJSON_AddStringToObject(iface, "system-name", "yes")) {
            cJSON_Delete(iface);
            cJSON_Delete(show);
            cJSON_Delete(item);
            cJSON_Delete(arr);
            return NULL;
        }
        if (!cJSON_AddItemToObject(show, "interface", iface)) {
            cJSON_Delete(iface); cJSON_Delete(show); cJSON_Delete(item); cJSON_Delete(arr);
            return NULL;
        }
        if (!cJSON_AddItemToObject(item, "show", show)) {
            cJSON_Delete(show); cJSON_Delete(item); cJSON_Delete(arr);
            return NULL;
        }
        if (!cJSON_AddItemToArray(arr, item)) {
            cJSON_Delete(item); cJSON_Delete(arr);
            return NULL;
        }
    }

    char *body = cJSON_PrintUnformatted(arr);
    cJSON_Delete(arr);
    return body;
}

/* ---- RCI transport ------------------------------------------------------------ */

#ifndef MT_KN_RCI_TOKEN_PATH
#define MT_KN_RCI_TOKEN_PATH MT_APP_STATE_DIR "/keenetic-rci.token"
#endif
#define RCI_TOKEN_MAX 4096u
#define RCI_REJECT_LIMIT 8u
#define RCI_TOKEN_HEADER "X-NDMA-TKN: "

/* The environment contains a filename, never the credential. No token is
 * generated here: provisioning uses Keenetic's documented Access Tokens UI
 * or `authentication token generate <name>` in its administrator CLI. */
typedef struct {
    char header[sizeof(RCI_TOKEN_HEADER) - 1 + RCI_TOKEN_MAX + 3];
    bool present;
    unsigned char digest[MT_SHA256_DIGEST_LEN];
} rci_credential_t;

typedef struct {
    bool occupied, token_present, all_paths, post;
    unsigned char credential[MT_SHA256_DIGEST_LEN];
    unsigned char endpoint[MT_SHA256_DIGEST_LEN];
} rci_rejection_t;

/* Only the short cache operations are serialized, never file or HTTP I/O.
 * Retain fingerprints, not tokens. Already in-flight requests can finish;
 * later worker polls cannot repeatedly submit the same refused credential.
 * 403 is path-specific, since it need not mean that the token is invalid. */
static pthread_mutex_t rci_auth_mutex = PTHREAD_MUTEX_INITIALIZER;
static rci_rejection_t rci_rejections[RCI_REJECT_LIMIT];
static size_t rci_rejection_next;
static atomic_bool rci_auth_required = ATOMIC_VAR_INIT(false);

static void rci_forget(void *data, size_t length)
{
    volatile unsigned char *p = data;
    while (length--) { *p++ = 0; }
}

static mt_err_t rci_load_credential(rci_credential_t *credential)
{
    const char *configured = getenv("MT_KN_RCI_TOKEN_FILE");
    const char *path = configured ? configured : MT_KN_RCI_TOKEN_PATH;
    if (configured) { atomic_store(&rci_auth_required, true); }
    if (!*path) { return MT_ERR_INVAL; }

    /* O_NONBLOCK prevents a misconfigured FIFO from hanging a worker before
     * fstat can reject it. Do not follow a symlink or check/reopen the file. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int saved = errno;
        if (saved == ENOENT && !configured && !atomic_load(&rci_auth_required)) {
            return MT_OK; /* Pre-token firmware, optional default absent. */
        }
        /* An unavailable/unsafe file must not downgrade later, but a transient
         * open failure (e.g. EMFILE) is not evidence that a token ever existed. */
        struct stat observed;
        if (lstat(path, &observed) == 0) { atomic_store(&rci_auth_required, true); }
        return MT_ERR_IO;
    }
    atomic_store(&rci_auth_required, true);
    struct stat st;
    mt_err_t error = MT_OK;
    if (fstat(fd, &st) != 0) { error = MT_ERR_IO; }
    else if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
             ((st.st_mode & 07777) != 0600 && (st.st_mode & 07777) != 0400)) {
        error = MT_ERR_INVAL;
    }

    char *token = credential->header + sizeof(RCI_TOKEN_HEADER) - 1;
    size_t used = 0;
    while (error == MT_OK && used < RCI_TOKEN_MAX + 3) {
        ssize_t n = read(fd, token + used, RCI_TOKEN_MAX + 3 - used);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            error = MT_ERR_IO;
        } else if (!n) { break; }
        else { used += (size_t)n; }
    }
    if (close(fd) != 0 && error == MT_OK) { error = MT_ERR_IO; }
    if (error != MT_OK) { return error; }
    if (used == RCI_TOKEN_MAX + 3) { return MT_ERR_LIMIT; }

    /* Accept a single text-file line ending, not arbitrary whitespace.
     * An opaque token has no assumed fixed length or base64/hex alphabet. */
    if (used && token[used - 1] == '\n') {
        used--;
        if (used && token[used - 1] == '\r') { used--; }
    }
    if (!used) { return MT_ERR_INVAL; }
    if (used > RCI_TOKEN_MAX) { return MT_ERR_LIMIT; }
    for (size_t i = 0; i < used; i++) {
        unsigned char c = (unsigned char)token[i];
        if (c < 0x21 || c > 0x7e) { return MT_ERR_INVAL; }
    }
    token[used] = '\0';
    mt_sha256_ctx_t hash;
    mt_sha256_init(&hash);
    mt_sha256_update(&hash, (const uint8_t *)token, used);
    mt_sha256_final(&hash, credential->digest);
    rci_forget(&hash, sizeof(hash));
    memcpy(credential->header, RCI_TOKEN_HEADER, sizeof(RCI_TOKEN_HEADER) - 1);
    credential->present = true;
    return MT_OK;
}

static bool rci_same_credential(const rci_rejection_t *a, const rci_rejection_t *b)
{
    return a->token_present == b->token_present &&
           memcmp(a->credential, b->credential, sizeof(a->credential)) == 0;
}

static bool rci_is_rejected(const rci_rejection_t *key)
{
    bool rejected = false;
    pthread_mutex_lock(&rci_auth_mutex);
    for (size_t i = 0; i < RCI_REJECT_LIMIT; i++) {
        const rci_rejection_t *entry = &rci_rejections[i];
        if (entry->occupied && rci_same_credential(entry, key) &&
            (entry->all_paths || (entry->post == key->post &&
             memcmp(entry->endpoint, key->endpoint, sizeof(entry->endpoint)) == 0))) {
            rejected = true;
            break;
        }
    }
    pthread_mutex_unlock(&rci_auth_mutex);
    return rejected;
}

static void rci_record_rejection(rci_rejection_t *key, long status)
{
    key->all_paths = status == 401;
    if (key->all_paths) { atomic_store(&rci_auth_required, true); }
    bool added = true;
    pthread_mutex_lock(&rci_auth_mutex);
    for (size_t i = 0; i < RCI_REJECT_LIMIT; i++) {
        const rci_rejection_t *entry = &rci_rejections[i];
        if (entry->occupied && rci_same_credential(entry, key) &&
            (entry->all_paths || (!key->all_paths && entry->post == key->post &&
             memcmp(entry->endpoint, key->endpoint, sizeof(entry->endpoint)) == 0))) {
            added = false;
            break;
        }
    }
    if (added) {
        key->occupied = true;
        rci_rejections[rci_rejection_next] = *key;
        rci_rejection_next = (rci_rejection_next + 1) % RCI_REJECT_LIMIT;
    }
    pthread_mutex_unlock(&rci_auth_mutex);
    if (added) {
        MT_WARN("Keenetic RCI access refused (HTTP %ld); repeated %s suppressed; "
                "check access and replace the token file or restart after repair",
                status, status == 401 ? "credential requests" : "requests to this endpoint");
    }
}

static void rci_free_headers(struct curl_slist *headers)
{
    for (struct curl_slist *item = headers; item; item = item->next) {
        rci_forget(item->data, strlen(item->data));
    }
    curl_slist_free_all(headers);
}

typedef struct rci_buf {
    char *data;
    size_t length, capacity, limit;
    mt_err_t error;
} rci_buf_t;

static size_t receive_rci(char *data, size_t size, size_t count, void *ud) {
    rci_buf_t *b = ud;
    if (count && size > SIZE_MAX / count) { b->error = MT_ERR_LIMIT; return 0; }
    size_t n = size * count;
    if (n > b->limit - b->length) { b->error = MT_ERR_LIMIT; return 0; }
    size_t needed = b->length + n + 1;
    if (needed > b->capacity) {
        size_t capacity = b->capacity ? b->capacity : 4096;
        while (capacity < needed) {
            if (capacity > b->limit / 2) { capacity = b->limit + 1; break; }
            capacity *= 2;
        }
        if (capacity > b->limit + 1) { capacity = b->limit + 1; }
        char *p = realloc(b->data, capacity);
        if (!p) { b->error = MT_ERR_NOMEM; return 0; }
        b->data = p; b->capacity = capacity;
    }
    memcpy(b->data + b->length, data, n);
    b->length += n; b->data[b->length] = '\0';
    return n;
}
static int rci_progress(void *ud, curl_off_t total, curl_off_t now,
                         curl_off_t up_total, curl_off_t up_now) {
    (void)total; (void)now; (void)up_total; (void)up_now;
    const atomic_bool *stop = ud;
    return stop && atomic_load(stop) ? 1 : 0;
}
mt_err_t mt_kn_rci_request(const char *url, const char *post, size_t limit,
                            const atomic_bool *stop, char **body, size_t *length) {
    if (!body || !length) { return MT_ERR_INVAL; }
    *body = NULL; *length = 0;
    if (!url || !limit || limit == SIZE_MAX || (post && strlen(post) > LONG_MAX)) {
        return MT_ERR_INVAL;
    }
    if (stop && atomic_load(stop)) { return MT_ERR_CANCELED; }

    rci_credential_t credential = {0};
    mt_err_t auth_error = rci_load_credential(&credential);
    /* Production callers use this literal origin. Never forward a router
     * credential to an arbitrary HTTP host, alias, port or userinfo URL. */
    const char origin[] = MT_KN_RCI_BASE_URL "/";
    bool local_rci = strncmp(url, origin, sizeof(origin) - 1) == 0;
    if (auth_error == MT_OK && credential.present && !local_rci) { auth_error = MT_ERR_INVAL; }
    if (auth_error == MT_OK && !credential.present && atomic_load(&rci_auth_required)) {
        auth_error = MT_ERR_UPSTREAM;
    }
    rci_rejection_t key = {.token_present = credential.present, .post = post != NULL};
    memcpy(key.credential, credential.digest, sizeof(key.credential));
    mt_sha256((const uint8_t *)url, strlen(url), key.endpoint);
    if (auth_error == MT_OK && local_rci && rci_is_rejected(&key)) { auth_error = MT_ERR_UPSTREAM; }
    if (auth_error != MT_OK) {
        rci_forget(&credential, sizeof(credential));
        return auth_error;
    }
    CURL *curl = curl_easy_init();
    if (!curl) { rci_forget(&credential, sizeof(credential)); return MT_ERR_NOMEM; }
    struct curl_slist *headers = NULL;
    if (post) {
        headers = curl_slist_append(NULL, "Content-Type: application/json");
        if (!headers) {
            rci_forget(&credential, sizeof(credential));
            curl_easy_cleanup(curl); return MT_ERR_NOMEM;
        }
    }
    if (credential.present) {
        struct curl_slist *next = curl_slist_append(headers, credential.header);
        if (!next) {
            rci_forget(&credential, sizeof(credential));
            curl_easy_cleanup(curl); rci_free_headers(headers); return MT_ERR_NOMEM;
        }
        headers = next;
    }
    rci_forget(&credential, sizeof(credential));
    rci_buf_t response = {.limit = limit};
    CURLcode setup = CURLE_OK;
#define SET(option, value) do { if (setup == CURLE_OK) { setup = curl_easy_setopt(curl, option, value); } } while (0)
    SET(CURLOPT_URL, url);
    SET(CURLOPT_PROXY, "");
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    SET(CURLOPT_CONNECTTIMEOUT_MS, 500L);
    SET(CURLOPT_TIMEOUT_MS, 2000L);
    SET(CURLOPT_NOSIGNAL, 1L);
    SET(CURLOPT_WRITEFUNCTION, receive_rci);
    SET(CURLOPT_WRITEDATA, &response);
    SET(CURLOPT_XFERINFOFUNCTION, rci_progress);
    SET(CURLOPT_XFERINFODATA, stop);
    SET(CURLOPT_NOPROGRESS, 0L);
#if LIBCURL_VERSION_NUM >= 0x075500
    SET(CURLOPT_PROTOCOLS_STR, "http");
#else
    SET(CURLOPT_PROTOCOLS, (long)CURLPROTO_HTTP);
#endif
    if (headers) { SET(CURLOPT_HTTPHEADER, headers); }
    if (post) {
        SET(CURLOPT_POSTFIELDS, post);
        SET(CURLOPT_POSTFIELDSIZE, (long)strlen(post));
    }
#undef SET
    CURLcode result = setup == CURLE_OK ? curl_easy_perform(curl) : setup;
    long status = 0;
    /* A rejected response can also exceed the body cap or be canceled. Its
     * known HTTP status must still suppress later authentication attempts. */
    CURLcode info = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    if (result == CURLE_OK) { result = info; }
    curl_easy_cleanup(curl);
    rci_free_headers(headers);
    if (local_rci && (status == 401 || status == 403)) { rci_record_rejection(&key, status); }
    mt_err_t error = response.error;
    if (stop && atomic_load(stop)) { error = MT_ERR_CANCELED; }
    else if (error == MT_OK && result != CURLE_OK) {
        error = result == CURLE_OPERATION_TIMEDOUT ? MT_ERR_TIMEOUT :
                result == CURLE_ABORTED_BY_CALLBACK ? MT_ERR_CANCELED : MT_ERR_UPSTREAM;
    }
    if (error == MT_OK && status != 200) { error = MT_ERR_UPSTREAM; }
    if (error == MT_OK && !response.length) { error = MT_ERR_PROTO; }
    if (error != MT_OK) {
        rci_forget(response.data, response.length);
        free(response.data); return error;
    }
    *body = response.data; *length = response.length;
    return MT_OK;
}
