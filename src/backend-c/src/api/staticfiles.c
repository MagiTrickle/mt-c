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

/* Consume parent even when openat fails. Keep the open error for the HTTP
 * response, and never follow a link between validation and reading. */
static int open_child(int parent, const char *name, int flags) {
    int fd = openat(parent, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK |
                                  O_NOCTTY | flags);
    int saved = errno;
    close(parent);
    errno = saved;
    return fd;
}

/* The HTTP server already normalizes the path. Check each component again
 * before passing it to openat, which would otherwise accept ".." or an
 * absolute path. An empty relative path denotes the skin directory itself. */
static int open_skin_path(const char *skins_dir, const char *skin, char *relative) {
    int fd = open(skins_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { return -1; }
    fd = open_child(fd, skin, O_DIRECTORY);
    while (fd >= 0 && *relative) {
        char *slash = strchr(relative, '/');
        if (slash) { *slash = '\0'; }
        if (!*relative || strcmp(relative, ".") == 0 || strcmp(relative, "..") == 0) {
            close(fd);
            errno = EINVAL;
            return -1;
        }
        fd = open_child(fd, relative, slash ? O_DIRECTORY : 0);
        if (!slash) { break; }
        relative = slash + 1;
    }
    return fd;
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
    /* Retain the original full-path limit, including directory index retries. */
    char relative[MT_STATIC_PATH_CAPACITY];
    int length = snprintf(NULL, 0, "%s/%s%s", ctx->skins_dir, skin, original);
    if (length < 0 || (size_t)length >= sizeof(relative)) {
        mt_http_res_write_error(res, 500, "path too long");
        return;
    }
    memcpy(relative, original + 1, strlen(original)); /* includes the NUL */
    int file_fd = open_skin_path(ctx->skins_dir, skin, relative);
    const char *filename = original;
    struct stat fst;
    /* Keep Go's two directory checks. Open index.html on the directory
     * already in hand, including when the request was for the skin root. */
    for (int retry = 0; ; retry++) {
        if (file_fd < 0) {
            if (retry == 2) { mt_http_res_write_error(res, 500, "failed to read file"); }
            else if (missing_path_error(errno)) { write_missing(res, original); }
            else { mt_http_res_write_error(res, 500, "failed to stat file"); }
            return;
        }
        if (fstat(file_fd, &fst) != 0) {
            close(file_fd);
            mt_http_res_write_error(res, 500, "failed to stat file");
            return;
        }
        if (!S_ISDIR(fst.st_mode) || retry == 2) { break; }
        length += (int)sizeof("/index.html") - 1;
        if ((size_t)length >= sizeof(relative)) {
            close(file_fd);
            mt_http_res_write_error(res, 500, "path too long");
            return;
        }
        filename = "index.html";
        file_fd = open_child(file_fd, filename, 0);
    }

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
    mt_http_res_write_owned(res, 200, content_type_for_ext(filename), data, size);
}
