#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cjson/cJSON.h>
#include "magitrickle/update.h"

static unsigned checks;
#define CHECK(x) do { checks++; assert(x); } while (0)

static cJSON *asset(const char *name, const char *url, size_t size, char digest) {
    cJSON *item = cJSON_CreateObject();
    char sha256[72] = "sha256:";
    memset(sha256 + 7, digest, 64);
    sha256[71] = '\0';
    cJSON_AddStringToObject(item, "name", name);
    cJSON_AddStringToObject(item, "browser_download_url", url);
    cJSON_AddStringToObject(item, "state", "uploaded");
    cJSON_AddNumberToObject(item, "size", (double)size);
    cJSON_AddStringToObject(item, "digest", sha256);
    return item;
}

static size_t manifest_size(const char *name, const char *tag, const char *suffix, bool pre) {
    char platform[16], firmware[64], target[128], architecture[128];
    const char *extension = strrchr(suffix, '.');
    if (!strncmp(suffix, "entware_", 8)) {
        snprintf(platform, sizeof(platform), "entware");
        snprintf(firmware, sizeof(firmware), "entware");
        snprintf(target, sizeof(target), "%.*s", (int)(extension - suffix - 8), suffix + 8);
        snprintf(architecture, sizeof(architecture), "%s", target);
        size_t len = strlen(architecture);
        if (len > 3 && !strcmp(architecture + len - 3, "_kn")) { architecture[len - 3] = '\0'; }
    } else {
        const char *separator = strchr(suffix + 8, '_');
        snprintf(platform, sizeof(platform), "openwrt");
        snprintf(firmware, sizeof(firmware), "%.*s", (int)(separator - suffix), suffix);
        snprintf(target, sizeof(target), "%.*s", (int)(extension - separator - 1), separator + 1);
        snprintf(architecture, sizeof(architecture), "%s", target);
    }
    char manifest[MT_UPDATE_MANIFEST_LIMIT + 1];
    int n = snprintf(manifest, sizeof(manifest),
        "schema=mt-c-release-manifest-v1\nproject=MagiTrickle/mt-c\nchannel=%s\n"
        "version=%s\nrevision=1\nplatform=%s\nfirmware=%s\ntarget=%s\n"
        "architecture=%s\nformat=%s\nasset=%s\nsize=123\n"
        "sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        pre ? "preview" : "stable", tag, platform, firmware, target, architecture,
        extension + 1, name);
    assert(n > 0 && (size_t)n < sizeof(manifest));
    return (size_t)n;
}

static cJSON *fixture(const char *tag, const char *suffix, const char *date, bool pre) {
    cJSON *release = cJSON_CreateObject();
    cJSON_AddNumberToObject(release, "id", 100);
    cJSON_AddStringToObject(release, "tag_name", tag);
    cJSON_AddBoolToObject(release, "draft", false);
    cJSON_AddBoolToObject(release, "prerelease", pre);
    cJSON_AddStringToObject(release, "published_at", date);
    cJSON *assets = cJSON_CreateArray();
    cJSON_AddItemToObject(release, "assets", assets);
    char name[256], url[1024];
    snprintf(name, sizeof(name), "mt-c_%s-1_%s", tag, suffix);
    snprintf(url, sizeof(url), "https://github.com/MagiTrickle/mt-c/releases/download/%s/%s", tag, name);
    cJSON_AddItemToArray(assets, asset(name, url, 123, 'a'));
    size_t expected_manifest_size = manifest_size(name, tag, suffix, pre);
    strncat(name, ".manifest", sizeof(name) - strlen(name) - 1);
    strncat(url, ".manifest", sizeof(url) - strlen(url) - 1);
    cJSON_AddItemToArray(assets, asset(name, url, expected_manifest_size, 'b'));
    strncat(name, ".sig", sizeof(name) - strlen(name) - 1);
    strncat(url, ".sig", sizeof(url) - strlen(url) - 1);
    cJSON_AddItemToArray(assets, asset(name, url, 72, 'c'));
    return release;
}

static const char *resolve_json(const char *json, size_t len, bool preview,
                                const char *tag, uint64_t id, const char *suffix,
                                const char *installed, uint32_t revision,
                                bool retry, mt_update_asset_t *out) {
    mt_update_feed_t *feed = mt_update_feed_new(preview);
    assert(feed);
    mt_update_feed_write(feed, json, len);
    const char *error = mt_update_resolve(feed, tag, id, suffix, installed, revision, retry, out);
    mt_update_feed_free(feed);
    return error;
}

static const char *resolve(cJSON *root, bool preview, const char *tag, const char *suffix, mt_update_asset_t *out) {
    /* Both channels now consume the same release-list response. */
    cJSON *list = cJSON_IsArray(root) ? NULL : cJSON_CreateArray();
    if (!cJSON_IsArray(root)) { assert(list && cJSON_AddItemReferenceToArray(list, root)); }
    char *json = cJSON_PrintUnformatted(list ? list : root);
    cJSON_Delete(list);
    assert(json);
    const char *error = resolve_json(json, strlen(json), preview, tag, 100, suffix, "0.8.2.2", 1, false, out);
    free(json);
    return error;
}

static const char *finish(const mt_update_feed_t *feed, const char *suffix) {
    mt_update_asset_t out;
    return mt_update_resolve(feed, "0.8.3", 100, suffix, "0.8.2.2", 1, false, &out);
}

static void page_checks(const char *suffix) {
    unsigned page;
    cJSON *stable = fixture("0.8.3", suffix, "2026-10-09T00:00:00Z", false);
    cJSON *beta = fixture("0.8.4", suffix, "2026-10-08T00:00:00Z", true);
    char *release = cJSON_PrintUnformatted(stable);
    char *pre = cJSON_PrintUnformatted(beta);
    cJSON_Delete(stable);
    cJSON_Delete(beta);
    assert(release && pre);

    /* Stable does not need to search older pages for dev. */
    mt_update_feed_t *feed = mt_update_feed_new(false);
    CHECK(mt_update_feed_next_page(feed, &page) == 2 && page == 1);
    CHECK(mt_update_feed_write(feed, "[", 1));
    CHECK(mt_update_feed_write(feed, release, strlen(release)));
    CHECK(mt_update_feed_write(feed, ",{}]", 4));
    CHECK(mt_update_feed_next_page(feed, &page) == 0);
    CHECK(finish(feed, suffix) == NULL);
    mt_update_feed_free(feed);

    /* Dev waits for an explicit prerelease or exhaustion. Only a complete
     * continuation may authorize the newer stable release on page one. */
    for (unsigned scenario = 0; scenario < 4; scenario++) {
        feed = mt_update_feed_new(true);
        CHECK(mt_update_feed_next_page(feed, &page) == 2 && page == 1);
        CHECK(mt_update_feed_write(feed, "[", 1));
        CHECK(mt_update_feed_write(feed, release, strlen(release)));
        CHECK(mt_update_feed_write(feed, ",{}]", 4));
        CHECK(finish(feed, suffix) != NULL);
        CHECK(mt_update_feed_next_page(feed, &page) == 2 && page == 2);
        CHECK(mt_update_feed_write(feed, "[", 1));
        if (scenario) { CHECK(mt_update_feed_write(feed, pre, strlen(pre))); }
        if (scenario == 0) { CHECK(mt_update_feed_write(feed, "]", 1)); }
        if (scenario == 1) { CHECK(mt_update_feed_write(feed, ",{}]", 4)); }
        if (scenario == 3) { CHECK(!mt_update_feed_write(feed, ",{},{}]", 7)); }
        CHECK(mt_update_feed_next_page(feed, &page) == 0);
        CHECK((finish(feed, suffix) == NULL) == (scenario < 2));
        mt_update_feed_free(feed);
    }

    /* No gaps or overlaps when the only stable release is number 100. */
    feed = mt_update_feed_new(false);
    unsigned seen = 0;
    const unsigned sizes[] = {2, 2, 4, 8, 16, 32, 32, 4};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        unsigned size = mt_update_feed_next_page(feed, &page);
        CHECK(size == sizes[i] && (page - 1) * size == seen);
        CHECK(mt_update_feed_write(feed, "[", 1));
        for (unsigned j = 0; j < size; j++) {
            if (j) { CHECK(mt_update_feed_write(feed, ",", 1)); }
            const char *item = ++seen == 100 ? release : pre;
            CHECK(mt_update_feed_write(feed, item, strlen(item)));
        }
        CHECK(mt_update_feed_write(feed, "]", 1));
    }
    CHECK(mt_update_feed_next_page(feed, &page) == 0 && seen == 100);
    CHECK(finish(feed, suffix) == NULL);
    mt_update_feed_free(feed);

    feed = mt_update_feed_new(false);
    CHECK(mt_update_feed_next_page(feed, &page) == 2);
    CHECK(mt_update_feed_next_page(feed, &page) == 0); /* Empty HTTP body. */
    CHECK(finish(feed, suffix) != NULL);
    mt_update_feed_free(feed);
    free(release);
    free(pre);
}

static void stream_checks(const char *suffix) {
    cJSON *entry = fixture("0.8.3", suffix, "2026-10-09T00:00:00Z", false);
    cJSON_AddStringToObject(entry, "body", "Обновление 😀 },{ ] [{ \" \\\\ \\\" }");
    char *candidate = cJSON_PrintUnformatted(entry);
    cJSON_Delete(entry);
    assert(candidate);

    /* A list over 4 MiB with the newest publication last. Never accept a
     * candidate from a prefix, even when its complete object has arrived. */
    mt_update_feed_t *feed = mt_update_feed_new(false);
    CHECK(mt_update_feed_write(feed, " \n[", 3));
    char *padding = malloc(48 * 1024 + 1);
    assert(padding);
    memset(padding, 'x', 48 * 1024);
    padding[48 * 1024] = 0;
    entry = fixture("2.0.0", suffix, "2026-10-01T00:00:00Z", false);
    cJSON_AddStringToObject(entry, "body", padding);
    free(padding);
    char *older = cJSON_PrintUnformatted(entry);
    cJSON_Delete(entry);
    assert(older && 99 * strlen(older) > 4U * 1024U * 1024U);
    for (unsigned i = 0; i < 99; i++) {
        CHECK(mt_update_feed_write(feed, older, strlen(older)));
        CHECK(mt_update_feed_write(feed, ",\r\n", 3));
    }
    free(older);
    for (const char *ch = candidate; *ch; ch++) { assert(mt_update_feed_write(feed, ch, 1)); }
    CHECK(finish(feed, suffix) != NULL);
    CHECK(mt_update_feed_write(feed, "]\t", 2));
    CHECK(finish(feed, suffix) == NULL);
    CHECK(!mt_update_feed_write(feed, "[]", 2));
    CHECK(finish(feed, suffix) != NULL);
    mt_update_feed_free(feed);

    const char *tails[] = {",]", ",null]", ",{bad}]", "{}]", ",{\"body\":\"\\u0000\"}]",
                           ",{\"body\":\"unfinished}", "] extra", "]\n["};
    for (size_t i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
        feed = mt_update_feed_new(false);
        CHECK(mt_update_feed_write(feed, "[", 1));
        CHECK(mt_update_feed_write(feed, candidate, strlen(candidate)));
        mt_update_feed_write(feed, tails[i], strlen(tails[i]));
        CHECK(finish(feed, suffix) != NULL);
        mt_update_feed_free(feed);
    }
    feed = mt_update_feed_new(false);
    CHECK(mt_update_feed_write(feed, "[", 1));
    for (unsigned i = 0; i < 100; i++) { assert(mt_update_feed_write(feed, "{},", 3)); }
    CHECK(!mt_update_feed_write(feed, candidate, strlen(candidate)));
    CHECK(!mt_update_feed_write(feed, "]", 1));
    CHECK(finish(feed, suffix) != NULL);
    mt_update_feed_free(feed);

    /* Count the braces too. An oversized item must fail even if it is a draft. */
    const char prefix[] = "{\"draft\":true,\"body\":\"";
    size_t length = MT_UPDATE_RELEASE_LIMIT - (sizeof(prefix) - 1) - 2;
    padding = malloc(length + 1);
    assert(padding);
    memset(padding, 'z', length + 1);
    for (size_t extra = 0; extra <= 1; extra++) {
        feed = mt_update_feed_new(false);
        CHECK(mt_update_feed_write(feed, "[", 1));
        CHECK(mt_update_feed_write(feed, candidate, strlen(candidate)));
        CHECK(mt_update_feed_write(feed, ",", 1));
        CHECK(mt_update_feed_write(feed, prefix, sizeof(prefix) - 1));
        CHECK(mt_update_feed_write(feed, padding, length + extra));
        CHECK(mt_update_feed_write(feed, "\"}]", 3) == (extra == 0));
        CHECK((finish(feed, suffix) == NULL) == (extra == 0));
        mt_update_feed_free(feed);
    }
    free(padding);
    free(candidate);
}

int main(void) {
    mt_update_version_t a, b;
    CHECK(mt_update_version_parse("0.8.10", 1, &a));
    CHECK(mt_update_version_parse("0.8.9", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) > 0);
    CHECK(mt_update_version_parse("0.8.3", 1, &a));
    CHECK(mt_update_version_parse("0.8.2.2", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) > 0);
    CHECK(mt_update_version_parse("0.8.3~git20261010000000.abcdef0", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) > 0);
    CHECK(mt_update_version_parse("0.8.4~git20261010000000.abcdef0", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) < 0);
    CHECK(mt_update_version_parse("v0.8.3-rev2", 1, &a));
    CHECK(strcmp(a.base, "0.8.3") == 0);
    CHECK(mt_update_version_parse("0.8.3", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) > 0);
    CHECK(mt_update_version_parse("0.8.3", 2, &b));
    CHECK(mt_update_version_compare(&a, &b) == 0);
    CHECK(mt_update_version_parse("0.8.4_pre20261010140000", 1, &a));
    CHECK(a.development && strcmp(a.base, "0.8.4") == 0);
    CHECK(mt_update_version_parse("0.8.4", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) < 0);
    CHECK(mt_update_version_parse("0.8.3", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) > 0);
    CHECK(mt_update_version_parse("0.8.4~git20261010140000.abcdef0", 1, &b));
    CHECK(mt_update_version_compare(&a, &b) == 0);
    const char *bad_apk[] = {"0.8.4_pre2026101014000", "0.8.4_pre202610101400000",
                            "0.8.4_pre20261010140000.abcdef0", "0.8.4_pre20261010140000-rev1"};
    for (size_t i = 0; i < sizeof(bad_apk) / sizeof(bad_apk[0]); i++) {
        CHECK(!mt_update_version_parse(bad_apk[i], 1, &a));
    }
    const char *bad[] = {"", "unattached", "1", "1.2.3.4.5", "1.2.", "1.2-rev0", "1.2-rc1", "1.2;reboot", "1.2/../../x", "9999999999.1", "1.2~git123.abcdef0"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) { CHECK(!mt_update_version_parse(bad[i], 1, &a)); }
    CHECK(mt_update_download_host_allowed("https://github.com/MagiTrickle/mt-c/releases/download/0.8.3/test.ipk"));
    CHECK(mt_update_download_host_allowed("https://release-assets.githubusercontent.com/asset?signature=1"));
    CHECK(!mt_update_download_host_allowed("http://github.com/asset"));
    CHECK(!mt_update_download_host_allowed("file:///etc/passwd"));
    CHECK(!mt_update_download_host_allowed("https://github.com.attacker.test/asset"));
    CHECK(!mt_update_download_host_allowed("https://github.com@127.0.0.1/asset"));
    CHECK(!mt_update_download_host_allowed("https://127.0.0.1/asset"));
    CHECK(!mt_update_download_host_allowed("https://github.com/asset\r\nX: y"));

    const char *suffix = "entware_aarch64-3.10_kn.ipk";
    mt_update_asset_t out;
    cJSON *release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", false);
    CHECK(resolve(release, false, "0.8.3", suffix, &out) == NULL);
    CHECK(out.size == 123 && out.revision == 1 && strcmp(out.version, "0.8.3") == 0);
    CHECK(strstr(out.manifest, "project=MagiTrickle/mt-c\nchannel=stable\nversion=0.8.3\n") != NULL);
    CHECK(strstr(out.manifest, "target=aarch64-3.10_kn\narchitecture=aarch64-3.10\n") != NULL);
    CHECK(strstr(out.manifest, "asset=mt-c_0.8.3-1_entware_aarch64-3.10_kn.ipk\n") != NULL);
    CHECK(resolve(release, false, "0.8.3", "entware_aarch64-3.10.ipk", &out) != NULL);
    CHECK(resolve(release, false, "0.8.4", suffix, &out) != NULL);
    cJSON *asset = cJSON_GetObjectItemCaseSensitive(release, "assets")->child;
    cJSON_DeleteItemFromObjectCaseSensitive(asset, "digest");
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_AddStringToObject(asset, "digest", "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    cJSON_DeleteItemFromObjectCaseSensitive(asset, "browser_download_url");
    cJSON_AddStringToObject(asset, "browser_download_url", "https://example.org/package.ipk");
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_Delete(release);

    release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", false);
    cJSON *assets = cJSON_GetObjectItemCaseSensitive(release, "assets");
    cJSON_DeleteItemFromArray(assets, 1);
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_Delete(release);

    release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", false);
    assets = cJSON_GetObjectItemCaseSensitive(release, "assets");
    cJSON_DeleteItemFromArray(assets, 2);
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_Delete(release);

    release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", false);
    assets = cJSON_GetObjectItemCaseSensitive(release, "assets");
    cJSON_AddItemReferenceToArray(assets, cJSON_GetArrayItem(assets, 1));
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_Delete(release);

    release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", false);
    cJSON *manifest = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(release, "assets"), 1);
    cJSON_ReplaceItemInObjectCaseSensitive(manifest, "browser_download_url",
        cJSON_CreateString("https://example.org/package.ipk.manifest"));
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_Delete(release);

    release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", false);
    assets = cJSON_GetObjectItemCaseSensitive(release, "assets");
    cJSON_AddItemReferenceToArray(assets, cJSON_GetArrayItem(assets, 2));
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_Delete(release);

    release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", false);
    cJSON *signature = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(release, "assets"), 2);
    cJSON_ReplaceItemInObjectCaseSensitive(signature, "browser_download_url",
        cJSON_CreateString("https://example.org/package.ipk.manifest.sig"));
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON_Delete(release);

    release = fixture("0.8.3", suffix, "2026-10-09T18:26:19Z", true);
    CHECK(resolve(release, false, "0.8.3", suffix, &out) != NULL);
    cJSON *list = cJSON_CreateArray();
    cJSON_AddItemToArray(list, release);
    cJSON_AddItemToArray(list, fixture("0.8.2.2", suffix, "2026-10-01T18:26:19Z", false));
    CHECK(resolve(list, true, "0.8.3", suffix, &out) == NULL);
    cJSON_AddItemToArray(list, fixture("0.8.4", suffix, "2026-10-10T18:26:19Z", false));
    CHECK(resolve(list, true, "0.8.3", suffix, &out) != NULL);
    CHECK(resolve(list, true, "0.8.4", suffix, &out) == NULL);
    cJSON_Delete(list);

    release = fixture("0.8.3", "openwrt-24.10.4_aarch64_cortex-a53.ipk", "2026-10-09T18:26:19Z", false);
    CHECK(resolve(release, false, "0.8.3", "openwrt-24.10.4_aarch64_cortex-a53.ipk", &out) == NULL);
    CHECK(resolve(release, false, "0.8.3", "openwrt-25.12.5_aarch64_cortex-a53.apk", &out) != NULL);
    cJSON_Delete(release);
    CHECK(resolve_json("{", 1, false, "0.8.3", 100, suffix, "0.8.2.2", 1, false, &out) != NULL);
    CHECK(resolve_json("{}", 2, false, "0.8.3", 100, suffix, "0.8.4", 1, false, &out) != NULL);
    CHECK(resolve_json("{}", 2, false, "0.8.3", 100, suffix, "unattached", 1, false, &out) != NULL);
    /* Later publication, not highest SemVer or GitHub's /latest designation. */
    list = cJSON_CreateArray();
    cJSON_AddItemToArray(list, fixture("2.0.0", suffix, "2026-10-01T00:00:00Z", false));
    cJSON_AddItemToArray(list, fixture("1.1.0", suffix, "2026-10-03T00:00:00Z", false));
    cJSON_AddItemToArray(list, fixture("3.0.0", suffix, "2026-10-04T00:00:00Z", true));
    CHECK(resolve(list, false, "1.1.0", suffix, &out) == NULL);
    CHECK(resolve(list, false, "2.0.0", suffix, &out) != NULL);
    CHECK(resolve(list, false, "3.0.0", suffix, &out) != NULL);
    CHECK(resolve(list, true, "3.0.0", suffix, &out) == NULL);
    cJSON_Delete(list);

    /* A later-published release can occur beyond the old 20-item window. */
    list = cJSON_CreateArray();
    for (unsigned i = 0; i < 30; i++) {
        cJSON_AddItemToArray(list, fixture("0.8.2.2", suffix, "2026-10-01T00:00:00Z", true));
    }
    cJSON_AddItemToArray(list, fixture("0.8.3", suffix, "2026-10-09T00:00:00Z", false));
    CHECK(resolve(list, false, "0.8.3", suffix, &out) == NULL);
    CHECK(resolve(list, true, "0.8.3", suffix, &out) == NULL);
    char *json = cJSON_PrintUnformatted(list);
    CHECK(json != NULL);
    CHECK(resolve_json(json, strlen(json), false, "0.8.3", 100, suffix,
                            "0.8.3_pre20261008140000", 1, false, &out) == NULL);
    CHECK(resolve_json(json, strlen(json), false, "0.8.3_pre20261009140000", 100, suffix,
                            "0.8.2.2", 1, false, &out) != NULL);
    CHECK(resolve_json(json, strlen(json), false, "0.8.3", 100, suffix,
                            "0.8.3", 1, false, &out) != NULL);
    CHECK(resolve_json(json, strlen(json), false, "0.8.3", 100, suffix,
                            "0.8.3", 1, true, &out) == NULL);
    CHECK(resolve_json(json, strlen(json), false, "0.8.3", 100, suffix,
                            "0.8.4", 1, true, &out) != NULL);
    CHECK(resolve_json(json, strlen(json), false, "0.8.3", 100, suffix,
                            "0.8.3", 2, true, &out) != NULL);
    CHECK(resolve_json(json, strlen(json), false, "0.8.3", 101, suffix,
                            "0.8.3", 1, true, &out) != NULL);
    free(json);
    cJSON_Delete(list);
    stream_checks(suffix);
    page_checks(suffix);
    printf("%u update release checks passed\n", checks);
    return 0;
}
