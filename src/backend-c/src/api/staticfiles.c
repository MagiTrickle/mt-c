/* See staticfiles.h. Port of http.go's wildcard GET-fallback route. */
#include "magitrickle/staticfiles.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define MT_STATIC_PATH_CAPACITY 1024

static const char NO_SKIN_PLACEHOLDER[] =
    "<!DOCTYPE html><html><head><title>MagiTrickle</title></head><body><h1>MagiTrickle</h1>"
    "<p>Please install MagiTrickle skin before using WebUI!</p></body></html>";

static const char *content_type_for_ext(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) { return "text/plain"; }
    if (strcasecmp(dot, ".html") == 0) { return "text/html"; }
    if (strcasecmp(dot, ".css") == 0) { return "text/css"; }
    if (strcasecmp(dot, ".js") == 0) { return "application/javascript"; }
    if (strcasecmp(dot, ".ico") == 0) { return "image/x-icon"; }
    if (strcasecmp(dot, ".png") == 0) { return "image/png"; }
    if (strcasecmp(dot, ".svg") == 0) { return "image/svg+xml"; }
    return "text/plain";
}

static bool skin_component_valid(const char *skin) {
    if (!skin || !skin[0] || strcmp(skin, ".") == 0 || strcmp(skin, "..") == 0) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)skin; *p; p++) {
        if (*p == '/' || *p == '\\' || *p < 0x20 || *p == 0x7f) { return false; }
    }
    return true;
}

static bool static_path_too_long(const mt_static_ctx_t *ctx, const char *skin,
                                 const char *path) {
    size_t remaining = MT_STATIC_PATH_CAPACITY;
    size_t length = strlen(ctx->skins_dir);
    if (length >= remaining) { return true; }
    remaining -= length;
    if (remaining <= 1) { return true; }
    remaining--; /* slash between skins_dir and skin */
    length = strlen(skin);
    if (length >= remaining) { return true; }
    remaining -= length;
    return strlen(path) >= remaining;
}

static bool missing_path_error(int error) {
    return error == ENOENT || error == ENOTDIR || error == ELOOP || error == EINVAL;
}

static void write_missing(mt_http_res_t *res, const char *original) {
    if (strcmp(original, "/") == 0) {
        mt_http_res_write(res, 404, "text/html", (const uint8_t *)NO_SKIN_PLACEHOLDER,
                          sizeof(NO_SKIN_PLACEHOLDER) - 1);
    } else {
        mt_http_res_write_error(res, 404, "file not found");
    }
}

/* Open a normalized request path beneath root_fd. Every directory component
 * and the final target are opened without following symlinks, so no rename or
 * link swap can redirect the eventual read outside the selected skin. */
static int open_beneath(int root_fd, const char *relative_path) {
    if (!relative_path[0]) {
        return openat(root_fd, ".",
                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    }

    char path[MT_STATIC_PATH_CAPACITY];
    size_t length = strlen(relative_path);
    if (length >= sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(path, relative_path, length + 1);

    int owned_parent = -1;
    int parent = root_fd;
    char *component = path;
    for (;;) {
        char *slash = strchr(component, '/');
        if (slash) { *slash = '\0'; }
        if (!component[0] || strcmp(component, ".") == 0 || strcmp(component, "..") == 0) {
            int saved = EINVAL;
            if (owned_parent >= 0) { close(owned_parent); }
            errno = saved;
            return -1;
        }

        int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
        if (slash) { flags |= O_DIRECTORY; }
        int next = openat(parent, component, flags);
        if (next < 0) {
            int saved = errno;
            if (owned_parent >= 0) { close(owned_parent); }
            errno = saved;
            return -1;
        }
        if (owned_parent >= 0) { close(owned_parent); }
        owned_parent = next;
        if (!slash) { return owned_parent; }
        parent = owned_parent;
        component = slash + 1;
    }
}

void mt_static_handler(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    mt_static_ctx_t *ctx = ud;
    if (strcmp(mt_http_req_method(req), "GET") != 0) {
        mt_http_res_write_error(res, 404, "not found");
        return;
    }

    const char *original = mt_http_req_path(req);
    const char *skin = ctx->skin_name(ctx->ud);

    if (!original || original[0] != '/') {
        mt_http_res_write_error(res, 500, "invalid request path");
        return;
    }
    if (!skin_component_valid(skin)) {
        write_missing(res, original);
        return;
    }
    if (static_path_too_long(ctx, skin, original)) {
        mt_http_res_write_error(res, 500, "path too long");
        return;
    }

    int skins_fd = open(ctx->skins_dir,
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (skins_fd < 0) {
        int saved = errno;
        if (missing_path_error(saved)) { write_missing(res, original); }
        else { mt_http_res_write_error(res, 500, "failed to stat file"); }
        return;
    }
    int skin_fd = openat(skins_fd, skin,
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    int skin_error = errno;
    close(skins_fd);
    if (skin_fd < 0) {
        if (missing_path_error(skin_error)) { write_missing(res, original); }
        else { mt_http_res_write_error(res, 500, "failed to stat file"); }
        return;
    }

    char relative_path[MT_STATIC_PATH_CAPACITY];
    memcpy(relative_path, original + 1, strlen(original));

    /* Up to 2 open attempts, matching Go's `for i := 0; i < 2; i++`: a
     * directory gets "/index.html" appended and is retried once; if that
     * retry is *also* a directory (pathological), Go still falls through
     * to a doomed os.ReadFile with a second "/index.html" appended -- the
     * final open below reproduces the same "file not found"-shaped failure
     * for that edge case. */
    int file_fd = -1;
    struct stat fst;
    for (int i = 0; i < 2; i++) {
        file_fd = open_beneath(skin_fd, relative_path);
        if (file_fd < 0) {
            int saved = errno;
            close(skin_fd);
            if (missing_path_error(saved)) { write_missing(res, original); }
            else { mt_http_res_write_error(res, 500, "failed to stat file"); }
            return;
        }
        if (fstat(file_fd, &fst) != 0) {
            close(file_fd);
            close(skin_fd);
            mt_http_res_write_error(res, 500, "failed to stat file");
            return;
        }
        if (S_ISDIR(fst.st_mode)) {
            close(file_fd);
            file_fd = -1;
            size_t len = strlen(relative_path);
            if (snprintf(relative_path + len, sizeof(relative_path) - len, "/index.html") >=
                (int)(sizeof(relative_path) - len)) {
                close(skin_fd);
                mt_http_res_write_error(res, 500, "path too long");
                return;
            }
            continue;
        }
        break;
    }

    if (file_fd < 0) {
        file_fd = open_beneath(skin_fd, relative_path);
        if (file_fd < 0 || fstat(file_fd, &fst) != 0) {
            if (file_fd >= 0) { close(file_fd); }
            close(skin_fd);
            mt_http_res_write_error(res, 500, "failed to read file");
            return;
        }
    }
    close(skin_fd);

    if (!S_ISREG(fst.st_mode) || fst.st_size < 0 ||
        (uintmax_t)fst.st_size > (uintmax_t)SIZE_MAX) {
        close(file_fd);
        mt_http_res_write_error(res, 500, "failed to read file");
        return;
    }

    FILE *f = fdopen(file_fd, "rb");
    if (!f) {
        close(file_fd);
        mt_http_res_write_error(res, 500, "failed to read file");
        return;
    }
    size_t size = (size_t)fst.st_size;
    uint8_t *data = malloc(size > 0 ? size : 1);
    if (!data) {
        fclose(f);
        mt_http_res_write_error(res, 500, "out of memory");
        return;
    }
    size_t n = fread(data, 1, size, f);
    fclose(f);
    if (n != size) {
        free(data);
        mt_http_res_write_error(res, 500, "failed to read file");
        return;
    }
    mt_http_res_write_owned(res, 200, content_type_for_ext(relative_path), data, size);
}
