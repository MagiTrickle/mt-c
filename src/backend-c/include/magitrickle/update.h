/* Browser-discovered GitHub releases; the independent installer revalidates
 * everything. No release polling or network I/O runs in the daemon loop. */
#ifndef MAGITRICKLE_UPDATE_H
#define MAGITRICKLE_UPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MT_UPDATE_REPO "MagiTrickle/mt-c"
#define MT_UPDATE_API "https://api.github.com/repos/" MT_UPDATE_REPO "/releases"
#define MT_UPDATE_WEB "https://github.com/" MT_UPDATE_REPO "/releases"
#define MT_UPDATE_RELEASE_COUNT 100U
#define MT_UPDATE_RELEASE_LIMIT (4U * 1024U * 1024U) /* one release, including its assets */
#define MT_UPDATE_PACKAGE_LIMIT (64U * 1024U * 1024U)
#define MT_UPDATE_MANIFEST_LIMIT 2048U
#define MT_UPDATE_SIGNATURE_LIMIT 1024U
#ifndef MT_BUILD_TARGET
#define MT_BUILD_TARGET ""
#endif
#ifndef MT_PACKAGE_REVISION
#define MT_PACKAGE_REVISION 1
#endif

typedef struct mt_update_version {
    uint32_t parts[4];
    uint32_t revision;
    bool development;
    char base[64];
} mt_update_version_t;

typedef struct mt_update_asset {
    char tag[80];
    char version[64];
    uint32_t revision;
    char name[256];
    char url[1024];
    char sha256[65];
    size_t size;
    char manifest[MT_UPDATE_MANIFEST_LIMIT + 1];
    size_t manifest_length;
    char manifest_url[1024];
    char manifest_sha256[65];
    size_t manifest_size;
    char manifest_signature_url[1024];
    char manifest_signature_sha256[65];
    size_t manifest_signature_size;
} mt_update_asset_t;

bool mt_update_version_parse(const char *text, uint32_t revision, mt_update_version_t *out);
int mt_update_version_compare(const mt_update_version_t *a, const mt_update_version_t *b);
bool mt_update_download_host_allowed(const char *url);
/* Stream GitHub's outer array. A partial or malformed list is never usable.
 * The feed owns its buffers and selected release until mt_update_feed_free. */
typedef struct mt_update_feed mt_update_feed_t;
mt_update_feed_t *mt_update_feed_new(bool preview);
/* Start a paginated search, then call after each successful HTTP response.
 * Returns the per_page value and writes the 1-based page, or returns zero
 * when no further page can be read. Resolve still requires a complete feed. */
unsigned mt_update_feed_next_page(mt_update_feed_t *feed, unsigned *page);
bool mt_update_feed_write(mt_update_feed_t *feed, const char *data, size_t len);
void mt_update_feed_free(mt_update_feed_t *feed);

/* suffix is compiled target + validated local OS identity, never browser input.
 * retry permits only an equal version, never a downgrade. The caller must
 * verify it against the saved failed attempt before enabling it.
 * Returns a stable error key, or NULL on success. */
const char *mt_update_resolve(const mt_update_feed_t *feed,
                             const char *tag, uint64_t release_id, const char *suffix,
                             const char *installed, uint32_t installed_revision,
                             bool retry, mt_update_asset_t *out);

struct mt_httpd;
struct mt_system_ctx;
void mt_update_register_routes(struct mt_httpd *http, struct mt_system_ctx *ctx);
/* Loop-thread shutdown: cancel/join preparation, never kill a package transaction. */
void mt_update_shutdown(void);
/* Settings reconstruction must neither cancel nor overlap an update job. */
bool mt_update_busy(void);
void mt_update_resume(void);
#endif
