#include "magitrickle/update.h"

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

const char *mt_update_resolve(const char *json, size_t len, bool preview,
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
    if (!json || !len || len > MT_UPDATE_JSON_LIMIT || memchr(json, '\0', len)) { return "Invalid release metadata"; }
    cJSON *root = cJSON_ParseWithLength(json, len);
    if (!root) { return "Invalid release metadata"; }
    const char *error = "Release changed; check again";
    const cJSON *release = NULL;
    /* Same bounded list and published_at policy as the browser, for BOTH
     * channels. /latest's designation is not necessarily this selection. */
    if (cJSON_IsArray(root)) {
        const cJSON *item;
        cJSON_ArrayForEach(item, root) {
            if (published(item) && (preview || cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(item, "prerelease"))) &&
                (!release || strcmp(string(item, "published_at"), string(release, "published_at")) > 0)) {
                release = item;
            }
        }
    }
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(release, "id");
    if (!release || strcmp(string(release, "tag_name"), tag) || !cJSON_IsNumber(id) ||
        release_id == 0 || release_id > UINT64_C(9007199254740991) || id->valuedouble != (double)release_id) { goto done; }
    memset(out, 0, sizeof(*out));
    snprintf(out->tag, sizeof(out->tag), "%s", tag);
    snprintf(out->version, sizeof(out->version), "%s", target.base);
    out->revision = target.revision;
    char expected[256], alternate[256];
    int n = snprintf(expected, sizeof(expected), "mt-c_%s-%u_%s", target.base, target.revision, suffix);
    if (n < 0 || (size_t)n >= sizeof(expected)) { error = "Unsupported build target"; goto done; }
    snprintf(alternate, sizeof(alternate), "mt-c_%s-r%u_%s", target.base, target.revision, suffix);
    const cJSON *assets = cJSON_GetObjectItemCaseSensitive(release, "assets");
    const cJSON *asset, *selected = NULL;
    error = "No compatible package";
    if (!cJSON_IsArray(assets)) { goto done; }
    cJSON_ArrayForEach(asset, assets) {
        const char *name = string(asset, "name");
        bool apk = strlen(suffix) > 4 && strcmp(suffix + strlen(suffix) - 4, ".apk") == 0;
        if (strcmp(name, expected) && (!apk || strcmp(name, alternate))) { continue; }
        if (selected) { error = "Ambiguous package assets"; goto done; }
        selected = asset;
    }
    if (!selected) { goto done; }
    error = "Package verification metadata missing";
    if (!asset_metadata(selected, MT_UPDATE_PACKAGE_LIMIT, out->sha256, &out->size)) { goto done; }
    snprintf(out->name, sizeof(out->name), "%s", string(selected, "name"));
    snprintf(out->url, sizeof(out->url), MT_UPDATE_WEB "/download/%s/%s", tag, out->name);
    error = "Invalid package URL";
    if (strcmp(out->url, string(selected, "browser_download_url"))) { goto done; }

    const cJSON *prerelease = cJSON_GetObjectItemCaseSensitive(release, "prerelease");
    if (!release_manifest(out, suffix, cJSON_IsTrue(prerelease))) {
        error = "Unsupported build target"; goto done;
    }
    char manifest_name[sizeof(out->name) + 10];
    char signature_name[sizeof(out->name) + 14];
    n = snprintf(manifest_name, sizeof(manifest_name), "%s.manifest", out->name);
    if (n < 0 || (size_t)n >= sizeof(manifest_name)) { error = "Unsupported build target"; goto done; }
    n = snprintf(signature_name, sizeof(signature_name), "%s.sig", manifest_name);
    if (n < 0 || (size_t)n >= sizeof(signature_name)) { error = "Unsupported build target"; goto done; }
    const cJSON *manifest = NULL, *signature = NULL;
    cJSON_ArrayForEach(asset, assets) {
        const char *name = string(asset, "name");
        if (!strcmp(name, manifest_name)) {
            if (manifest) { error = "Ambiguous package manifests"; goto done; }
            manifest = asset;
        } else if (!strcmp(name, signature_name)) {
            if (signature) { error = "Ambiguous package manifest signatures"; goto done; }
            signature = asset;
        }
    }
    error = "Package manifest missing";
    if (!manifest) { goto done; }
    error = "Package manifest metadata missing";
    if (!asset_metadata(manifest, MT_UPDATE_MANIFEST_LIMIT,
                        out->manifest_sha256, &out->manifest_size) ||
        out->manifest_size != out->manifest_length) { goto done; }
    snprintf(out->manifest_url, sizeof(out->manifest_url),
             MT_UPDATE_WEB "/download/%s/%s", tag, manifest_name);
    error = "Invalid package manifest URL";
    if (strcmp(out->manifest_url, string(manifest, "browser_download_url"))) { goto done; }
    error = "Package manifest signature missing";
    if (!signature) { goto done; }
    error = "Package manifest signature metadata missing";
    if (!asset_metadata(signature, MT_UPDATE_SIGNATURE_LIMIT,
                        out->manifest_signature_sha256,
                        &out->manifest_signature_size)) { goto done; }
    snprintf(out->manifest_signature_url, sizeof(out->manifest_signature_url),
             MT_UPDATE_WEB "/download/%s/%s", tag, signature_name);
    error = "Invalid package manifest signature URL";
    if (strcmp(out->manifest_signature_url, string(signature, "browser_download_url"))) { goto done; }
    error = NULL;
done:
    cJSON_Delete(root);
    return error;
}
