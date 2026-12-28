#include "magitrickle/update.h"
#include "magitrickle/bytebuf.h"
#include "magitrickle/json.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cjson/cJSON.h>

static bool number(const char **text, uint32_t *out) {
    const char *p = *text;
    uint32_t n = 0;
    size_t digits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 9) { return false; }
        n = n * 10U + (uint32_t)(*p++ - '0');
    }
    if (!digits) { return false; }
    *text = p;
    *out = n;
    return true;
}

bool mt_update_version_parse(const char *text, uint32_t revision, mt_update_version_t *out) {
    if (!text || !out || !revision || strlen(text) >= 128) { return false; }
    memset(out, 0, sizeof(*out));
    const char *p = text;
    if (*p == 'v') { p++; }
    const char *base = p;
    unsigned count = 0;
    do {
        if (count == 4 || !number(&p, &out->parts[count++])) { return false; }
        if (*p != '.') { break; }
        p++;
    } while (true);
    if (count < 2 || (size_t)(p - base) >= sizeof(out->base)) { return false; }
    memcpy(out->base, base, (size_t)(p - base));
    out->revision = revision;
    if (!*p) { return true; }
    if (strncmp(p, "-rev", 4) == 0) {
        p += 4;
        return number(&p, &out->revision) && out->revision > 0 && !*p;
    }
    /* Build-system snapshots sort before the release with the same core.
     * Unknown formats fail closed rather than accidentally downgrading. */
    /* OpenWrt's APK SDK puts the package-safe _pre timestamp in MT_VERSION.
     * Accept that installed identity too, but never as an update target. */
    bool apk_snapshot = strncmp(p, "_pre", 4) == 0;
    if (!apk_snapshot && strncmp(p, "~git", 4) != 0) { return false; }
    p += 4;
    for (unsigned i = 0; i < 14; i++) {
        if (*p < '0' || *p > '9') { return false; }
        p++;
    }
    if (apk_snapshot) {
        if (*p) { return false; }
        out->development = true;
        return true;
    }
    if (*p++ != '.') { return false; }
    unsigned digits = 0;
    while (isxdigit((unsigned char)*p)) { p++; digits++; }
    if (*p || digits < 7 || digits > 40) { return false; }
    out->development = true;
    return true;
}

int mt_update_version_compare(const mt_update_version_t *a, const mt_update_version_t *b) {
    for (size_t i = 0; i < 4; i++) {
        if (a->parts[i] != b->parts[i]) { return a->parts[i] > b->parts[i] ? 1 : -1; }
    }
    if (a->development != b->development) { return a->development ? -1 : 1; }
    return (a->revision > b->revision) - (a->revision < b->revision);
}

bool mt_update_download_host_allowed(const char *url) {
    static const char *const prefixes[] = {
        "https://github.com/", "https://release-assets.githubusercontent.com/",
        "https://objects.githubusercontent.com/"
    };
    if (!url || strchr(url, '\r') || strchr(url, '\n') || strchr(url, '#')) { return false; }
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(url, prefixes[i], strlen(prefixes[i])) == 0) { return true; }
    }
    return false;
}

static const char *string(const cJSON *object, const char *name) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(object, name);
    return cJSON_IsString(v) ? v->valuestring : "";
}

static bool published(const cJSON *release) {
    const cJSON *draft = cJSON_GetObjectItemCaseSensitive(release, "draft");
    const cJSON *pre = cJSON_GetObjectItemCaseSensitive(release, "prerelease");
    return cJSON_IsObject(release) && cJSON_IsFalse(draft) && cJSON_IsBool(pre) &&
           strlen(string(release, "published_at")) == 20;
}

/* Frame the outer array only. cJSON validates each complete object, including
 * nested arrays and objects. Chunks may end anywhere, even inside an escape.
 * Keep one candidate, never the entire release history. */
struct mt_update_feed {
    mt_bytebuf_t object;
    cJSON *latest;
    size_t total;
    unsigned count, depth, page_end;
    bool preview, quoted, escaped, found_channel;
    enum { FEED_START, FEED_FIRST, FEED_NEXT, FEED_OBJECT, FEED_AFTER, FEED_END, FEED_FAILED } state;
};

mt_update_feed_t *mt_update_feed_new(bool preview) {
    mt_update_feed_t *feed = calloc(1, sizeof(*feed));
    if (feed) {
        feed->preview = preview;
        feed->page_end = MT_UPDATE_RELEASE_COUNT;
        mt_bytebuf_init_bounded(&feed->object, MT_UPDATE_RELEASE_LIMIT);
    }
    return feed;
}

void mt_update_feed_free(mt_update_feed_t *feed) {
    if (!feed) { return; }
    mt_bytebuf_free(&feed->object);
    cJSON_Delete(feed->latest);
    free(feed);
}

static bool needs_page(const mt_update_feed_t *feed) {
    return !feed->found_channel && feed->count == feed->page_end &&
           feed->count < MT_UPDATE_RELEASE_COUNT;
}

unsigned mt_update_feed_next_page(mt_update_feed_t *feed, unsigned *page) {
    if (!feed || !page) { return 0; }
    if (feed->state == FEED_END && needs_page(feed)) {
        feed->state = FEED_START;
    } else if (feed->state != FEED_START || feed->page_end != MT_UPDATE_RELEASE_COUNT || feed->total) {
        return 0;
    }
    /* Match WebUI: start with two, then grow aligned pages without
     * re-reading earlier entries. Offsets: 0, 2, 4, 8, 16, 32, 64, 96. */
    unsigned limit = feed->count ? feed->count : 2U;
    if (limit > 32U) { limit = 32U; }
    if (limit > MT_UPDATE_RELEASE_COUNT - feed->count) {
        limit = MT_UPDATE_RELEASE_COUNT - feed->count;
    }
    *page = 1U + feed->count / limit;
    feed->page_end = feed->count + limit;
    return limit;
}

static bool consider_release(mt_update_feed_t *feed) {
    cJSON *item = mt_json_parse_document((const char *)feed->object.data, feed->object.len);
    feed->object.len = 0;
    if (!item) { return false; }
    if (published(item)) {
        bool pre = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(item, "prerelease"));
        /* Searching for dev stops at a page containing a prerelease, but a
         * more recently published stable release remains eligible on dev. */
        if (pre == feed->preview) { feed->found_channel = true; }
        if ((!pre || feed->preview) &&
            (!feed->latest || strcmp(string(item, "published_at"), string(feed->latest, "published_at")) > 0)) {
            cJSON_Delete(feed->latest);
            feed->latest = item;
            return true;
        }
    }
    cJSON_Delete(item);
    return true;
}

bool mt_update_feed_write(mt_update_feed_t *feed, const char *data, size_t len) {
    /* Also bound whitespace outside the release objects. */
    if (!feed || feed->state == FEED_FAILED) { return false; }
    const size_t max_bytes = feed->page_end * MT_UPDATE_RELEASE_LIMIT + 1024U;
    if (!data || len > max_bytes - feed->total) { goto invalid; }
    feed->total += len;
    size_t start = 0;
    for (size_t i = 0; i < len; i++) {
        char ch = data[i];
        if (feed->state != FEED_OBJECT) {
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') { continue; }
            if (feed->state == FEED_START && ch == '[') { feed->state = FEED_FIRST; }
            else if ((feed->state == FEED_FIRST || feed->state == FEED_AFTER) && ch == ']') { feed->state = FEED_END; }
            else if (feed->state == FEED_AFTER && ch == ',') { feed->state = FEED_NEXT; }
            else if ((feed->state == FEED_FIRST || feed->state == FEED_NEXT) && ch == '{') {
                if (++feed->count > feed->page_end) { goto invalid; }
                feed->state = FEED_OBJECT;
                start = i;
            } else { goto invalid; }
            if (feed->state != FEED_OBJECT) { continue; }
        }
        if (feed->escaped) { feed->escaped = false; }
        else if (feed->quoted && ch == '\\') { feed->escaped = true; }
        else if (ch == '"') { feed->quoted = !feed->quoted; }
        else if (!feed->quoted && ch == '{') { feed->depth++; }
        else if (!feed->quoted && ch == '}' && --feed->depth == 0) {
            if (mt_bytebuf_append(&feed->object, data + start, i + 1 - start) != MT_OK ||
                !consider_release(feed)) { goto invalid; }
            feed->state = FEED_AFTER;
        }
    }
    if (feed->state == FEED_OBJECT &&
        mt_bytebuf_append(&feed->object, data + start, len - start) != MT_OK) { goto invalid; }
    return true;
invalid:
    feed->state = FEED_FAILED;
    return false;
}

static bool asset_metadata(const cJSON *asset, size_t limit, char sha256[65], size_t *size) {
    const char *digest = string(asset, "digest");
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(asset, "size");
    if (strcmp(string(asset, "state"), "uploaded") || strlen(digest) != 71 ||
        strncmp(digest, "sha256:", 7) || !cJSON_IsNumber(value) ||
        value->valuedouble < 1 || value->valuedouble > (double)limit) {
        return false;
    }
    for (size_t i = 7; i < 71; i++) {
        if (!(digest[i] >= '0' && digest[i] <= '9') &&
            !(digest[i] >= 'a' && digest[i] <= 'f')) {
            return false;
        }
    }
    *size = (size_t)value->valuedouble;
    if ((double)*size != value->valuedouble) { return false; }
    snprintf(sha256, 65, "%s", digest + 7);
    return true;
}

static bool copy_part(char *out, size_t cap, const char *start, size_t len) {
    if (!len || len >= cap) { return false; }
    for (size_t i = 0; i < len; i++) {
        char c = start[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    memcpy(out, start, len);
    out[len] = '\0';
    return true;
}

/* This byte-for-byte format is shared with tools/ci/sign_release.py. Keeping
 * identity and content metadata in the signed record prevents a valid older
 * package from being relabelled for another release, target, or channel. */
static bool release_manifest(mt_update_asset_t *out, const char *suffix, bool preview) {
    char platform[16], firmware[64], target[128], architecture[128], format[4];
    const char *extension = strrchr(suffix, '.');
    if (!extension || (strcmp(extension, ".ipk") && strcmp(extension, ".apk")) ||
        !copy_part(format, sizeof(format), extension + 1, 3)) {
        return false;
    }
    if (strncmp(suffix, "entware_", 8) == 0 && strcmp(extension, ".ipk") == 0) {
        snprintf(platform, sizeof(platform), "entware");
        snprintf(firmware, sizeof(firmware), "entware");
        if (!copy_part(target, sizeof(target), suffix + 8, (size_t)(extension - suffix - 8))) {
            return false;
        }
        size_t architecture_len = strlen(target);
        if (architecture_len > 3 && strcmp(target + architecture_len - 3, "_kn") == 0) {
            architecture_len -= 3;
        }
        if (!copy_part(architecture, sizeof(architecture), target, architecture_len)) { return false; }
    } else if (strncmp(suffix, "openwrt-", 8) == 0) {
        const char *separator = strchr(suffix + 8, '_');
        if (!separator || separator >= extension ||
            !copy_part(firmware, sizeof(firmware), suffix, (size_t)(separator - suffix)) ||
            !copy_part(target, sizeof(target), separator + 1, (size_t)(extension - separator - 1))) {
            return false;
        }
        snprintf(platform, sizeof(platform), "openwrt");
        snprintf(architecture, sizeof(architecture), "%s", target);
    } else {
        return false;
    }
    int n = snprintf(out->manifest, sizeof(out->manifest),
        "schema=mt-c-release-manifest-v1\n"
        "project=" MT_UPDATE_REPO "\n"
        "channel=%s\n"
        "version=%s\n"
        "revision=%u\n"
        "platform=%s\n"
        "firmware=%s\n"
        "target=%s\n"
        "architecture=%s\n"
        "format=%s\n"
        "asset=%s\n"
        "size=%zu\n"
        "sha256=%s\n",
        preview ? "preview" : "stable", out->version, out->revision,
        platform, firmware, target, architecture, format, out->name, out->size, out->sha256);
    if (n < 0 || (size_t)n >= sizeof(out->manifest)) { return false; }
    out->manifest_length = (size_t)n;
    return true;
}

const char *mt_update_resolve(const mt_update_feed_t *feed,
                             const char *tag, uint64_t release_id, const char *suffix,
                             const char *installed, uint32_t installed_revision,
                             bool retry, mt_update_asset_t *out) {
    mt_update_version_t current, target;
    if (!out || !tag || !suffix || !mt_update_version_parse(installed, installed_revision, &current)) {
        return "Unknown installed version";
    }
    if (!mt_update_version_parse(tag, 1, &target) || target.development) { return "Invalid release tag"; }
    int comparison = mt_update_version_compare(&target, &current);
    if (comparison < 0 || (comparison == 0 && !retry)) { return "No newer version"; }
    if (!feed || feed->state != FEED_END || needs_page(feed)) { return "Invalid release metadata"; }
    const cJSON *release = feed->latest;
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(release, "id");
    if (!release || strcmp(string(release, "tag_name"), tag) || !cJSON_IsNumber(id) ||
        release_id == 0 || release_id > UINT64_C(9007199254740991) || id->valuedouble != (double)release_id) { return "Release changed; check again"; }
    memset(out, 0, sizeof(*out));
    snprintf(out->tag, sizeof(out->tag), "%s", tag);
    snprintf(out->version, sizeof(out->version), "%s", target.base);
    out->revision = target.revision;
    char expected[256], alternate[256];
    int n = snprintf(expected, sizeof(expected), "mt-c_%s-%u_%s", target.base, target.revision, suffix);
    if (n < 0 || (size_t)n >= sizeof(expected)) { return "Unsupported build target"; }
    snprintf(alternate, sizeof(alternate), "mt-c_%s-r%u_%s", target.base, target.revision, suffix);
    const cJSON *assets = cJSON_GetObjectItemCaseSensitive(release, "assets");
    const cJSON *asset, *selected = NULL;
    if (!cJSON_IsArray(assets)) { return "No compatible package"; }
    cJSON_ArrayForEach(asset, assets) {
        const char *name = string(asset, "name");
        bool apk = strlen(suffix) > 4 && strcmp(suffix + strlen(suffix) - 4, ".apk") == 0;
        if (strcmp(name, expected) && (!apk || strcmp(name, alternate))) { continue; }
        if (selected) { return "Ambiguous package assets"; }
        selected = asset;
    }
    if (!selected) { return "No compatible package"; }
    if (!asset_metadata(selected, MT_UPDATE_PACKAGE_LIMIT, out->sha256, &out->size)) { return "Package verification metadata missing"; }
    snprintf(out->name, sizeof(out->name), "%s", string(selected, "name"));
    snprintf(out->url, sizeof(out->url), MT_UPDATE_WEB "/download/%s/%s", tag, out->name);
    if (strcmp(out->url, string(selected, "browser_download_url"))) { return "Invalid package URL"; }

    const cJSON *prerelease = cJSON_GetObjectItemCaseSensitive(release, "prerelease");
    if (!release_manifest(out, suffix, cJSON_IsTrue(prerelease))) {
        return "Unsupported build target";
    }
    char manifest_name[sizeof(out->name) + 10];
    char signature_name[sizeof(out->name) + 14];
    n = snprintf(manifest_name, sizeof(manifest_name), "%s.manifest", out->name);
    if (n < 0 || (size_t)n >= sizeof(manifest_name)) { return "Unsupported build target"; }
    n = snprintf(signature_name, sizeof(signature_name), "%s.sig", manifest_name);
    if (n < 0 || (size_t)n >= sizeof(signature_name)) { return "Unsupported build target"; }
    const cJSON *manifest = NULL, *signature = NULL;
    cJSON_ArrayForEach(asset, assets) {
        const char *name = string(asset, "name");
        if (!strcmp(name, manifest_name)) {
            if (manifest) { return "Ambiguous package manifests"; }
            manifest = asset;
        } else if (!strcmp(name, signature_name)) {
            if (signature) { return "Ambiguous package manifest signatures"; }
            signature = asset;
        }
    }
    if (!manifest) { return "Package manifest missing"; }
    if (!asset_metadata(manifest, MT_UPDATE_MANIFEST_LIMIT,
                        out->manifest_sha256, &out->manifest_size) ||
        out->manifest_size != out->manifest_length) { return "Package manifest metadata missing"; }
    snprintf(out->manifest_url, sizeof(out->manifest_url),
             MT_UPDATE_WEB "/download/%s/%s", tag, manifest_name);
    if (strcmp(out->manifest_url, string(manifest, "browser_download_url"))) { return "Invalid package manifest URL"; }
    if (!signature) { return "Package manifest signature missing"; }
    if (!asset_metadata(signature, MT_UPDATE_SIGNATURE_LIMIT,
                        out->manifest_signature_sha256,
                        &out->manifest_signature_size)) { return "Package manifest signature metadata missing"; }
    snprintf(out->manifest_signature_url, sizeof(out->manifest_signature_url),
             MT_UPDATE_WEB "/download/%s/%s", tag, signature_name);
    if (strcmp(out->manifest_signature_url, string(signature, "browser_download_url"))) { return "Invalid package manifest signature URL"; }
    return NULL;
}
