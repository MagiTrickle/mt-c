#ifndef MAGITRICKLE_FILE_INPUT_H
#define MAGITRICKLE_FILE_INPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include "magitrickle/err.h"

/* Borrow a stream until finish. Plain files keep their normal semantics.
 * For a single gzip member, bound the decoded bytes and check the trailer
 * before accepting any staged state. */
typedef struct mt_file_input {
    FILE *file;
    struct mt_gzip_reader *gzip;
    mt_err_t error;
} mt_file_input_t;

mt_err_t mt_file_input_begin(mt_file_input_t *input, FILE *file, size_t gzip_limit);
mt_err_t mt_file_input_read(mt_file_input_t *input, unsigned char *data, size_t len, size_t *got);
mt_err_t mt_file_input_finish(mt_file_input_t *input, bool verify);

#endif
