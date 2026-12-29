/* See json.h. */
#include "magitrickle/json.h"

#include <math.h>
#include <string.h>

#include "magitrickle/models.h"

bool mt_json_unsafe_string_encoding(const char *text, size_t length) {
    if (!text || memchr(text, 0, length)) { return true; }
    /* cJSON also decodes invalid hex as zero in some versions. Skip
     * escaped backslashes so a literal "\\u0000" is accepted. */
    const char *end = text + length;
    while ((text = memchr(text, '\\', (size_t)(end - text))) != NULL) {
        if (++text == end) { return true; }
        if (*text++ != 'u') { continue; }
        if (end - text < 4 || memcmp(text, "0000", 4) == 0) { return true; }
        for (size_t i = 0; i < 4; i++) {
            if (!strchr("0123456789abcdefABCDEF", *text++)) { return true; }
        }
    }
    return false;
}

cJSON *mt_json_parse_document(const char *text, size_t length) {
    if (!text || !length || mt_json_unsafe_string_encoding(text, length)) { return NULL; }
    const char *end = NULL;
    cJSON *root = cJSON_ParseWithLengthOpts(text, length, &end, false);
    while (end && end < text + length &&
           (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')) { end++; }
    if (!root || end != text + length) { cJSON_Delete(root); return NULL; }
    return root;
}

cJSON *mt_json_error(const char *msg) {
    cJSON *obj = cJSON_CreateObject();
    if (!obj) { return NULL; }
    if (!cJSON_AddStringToObject(obj, "error", msg)) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

bool mt_json_add_static(cJSON *object, const char *key, cJSON *item) {
    if (object && item && cJSON_AddItemToObjectCS(object, key, item)) { return true; }
    cJSON_Delete(item);
    return false;
}

bool mt_json_append(cJSON *array, cJSON *item) {
    if (array && item && cJSON_AddItemToArray(array, item)) { return true; }
    cJSON_Delete(item);
    return false;
}

char *mt_json_dump(const cJSON *obj) {
    return cJSON_PrintUnformatted(obj);
}

mt_err_t mt_json_parse_priority(const cJSON *obj, uint16_t *priority) {
    const cJSON *value = NULL;
    const cJSON *item;
    cJSON_ArrayForEach(item, obj) {
        if (!item->string || strcmp(item->string, "priority") != 0) { continue; }
        if (value) { return MT_ERR_INVAL; }
        value = item;
    }
    if (!value) { return MT_OK; }
    if (!cJSON_IsNumber(value) || !isfinite(value->valuedouble) ||
        value->valuedouble < MT_PRIORITY_MIN || value->valuedouble > MT_PRIORITY_MAX) {
        return MT_ERR_INVAL;
    }
    /* Cast only after the range check, avoiding undefined conversion of an
     * overflowing double. JSON integral numbers (including 3e2) are valid. */
    uint16_t parsed = (uint16_t)value->valuedouble;
    if ((double)parsed != value->valuedouble) { return MT_ERR_INVAL; }
    *priority = parsed;
    return MT_OK;
}
