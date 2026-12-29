#include "magitrickle/file_input.h"

#include <limits.h>
#include <stdlib.h>
#include <zlib.h>

struct mt_gzip_reader {
    z_stream stream;
    size_t remaining;
    bool ended;
    unsigned char buffer[8192];
};

mt_err_t mt_file_input_begin(mt_file_input_t *input, FILE *file, size_t gzip_limit)
{
    *input = (mt_file_input_t){.file = file};
    int c = fgetc(file);
    if (c == EOF) { return ferror(file) ? MT_ERR_IO : MT_OK; }
    if (ungetc(c, file) == EOF) { return MT_ERR_IO; }
    if (c != 0x1f) { return MT_OK; }

    struct mt_gzip_reader *gz = calloc(1, sizeof(*gz));
    if (!gz) { return MT_ERR_NOMEM; }
    int z = inflateInit2(&gz->stream, MAX_WBITS + 16);
    if (z != Z_OK) {
        free(gz);
        return z == Z_MEM_ERROR ? MT_ERR_NOMEM : MT_ERR_SYS;
    }
    gz->remaining = gzip_limit;
    input->gzip = gz;
    return MT_OK;
}

static mt_err_t read_member(struct mt_gzip_reader *gz, FILE *file, unsigned char *data,
                            size_t len, size_t *got)
{
    if (gz->ended || !len) { return MT_OK; }
    z_stream *s = &gz->stream;
    if (len > UINT_MAX) { len = UINT_MAX; }
    s->next_out = data;
    s->avail_out = (uInt)len;
    while (s->avail_out) {
        if (!s->avail_in) {
            s->next_in = gz->buffer;
            s->avail_in = (uInt)fread(gz->buffer, 1, sizeof(gz->buffer), file);
            if (ferror(file)) { return MT_ERR_IO; }
            if (!s->avail_in) { return MT_ERR_PROTO; }
        }
        int z = inflate(s, Z_NO_FLUSH);
        if (z == Z_STREAM_END) {
            if (s->avail_in || fgetc(file) != EOF) { return MT_ERR_PROTO; }
            if (ferror(file)) { return MT_ERR_IO; }
            gz->ended = true;
            break;
        }
        if (z != Z_OK) { return z == Z_MEM_ERROR ? MT_ERR_NOMEM : MT_ERR_PROTO; }
    }
    size_t n = len - s->avail_out;
    if (n > gz->remaining) { return MT_ERR_LIMIT; }
    gz->remaining -= n;
    *got = n;
    return MT_OK;
}

mt_err_t mt_file_input_read(mt_file_input_t *input, unsigned char *data, size_t len, size_t *got)
{
    *got = 0;
    if (input->error != MT_OK) { return input->error; }
    if (input->gzip) {
        input->error = read_member(input->gzip, input->file, data, len, got);
    } else {
        *got = fread(data, 1, len, input->file);
        if (ferror(input->file)) { input->error = MT_ERR_IO; }
    }
    return input->error;
}

mt_err_t mt_file_input_finish(mt_file_input_t *input, bool verify)
{
    if (input->gzip) {
        /* A YAML parser can stop at an explicit document end before it
         * has reached the gzip checksum. */
        while (verify && input->error == MT_OK && !input->gzip->ended) {
            unsigned char discard[4096];
            size_t got;
            (void)mt_file_input_read(input, discard, sizeof(discard), &got);
        }
        inflateEnd(&input->gzip->stream);
        free(input->gzip);
        input->gzip = NULL;
    }
    return input->error;
}
