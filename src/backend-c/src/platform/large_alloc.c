#define _GNU_SOURCE
#include "magitrickle/large_alloc.h"

#include <stdlib.h>
#include <sys/mman.h>

/* glibc can raise its dynamic mmap threshold as large lists are reloaded.
 * Keep those generations off the shared heap so the last release returns
 * the pages to the OS even when unrelated small allocations are live. */
enum { MAPPING_THRESHOLD = 128 * 1024 };

void *mt_large_alloc(size_t bytes)
{
    if (bytes < MAPPING_THRESHOLD) { return malloc(bytes); }
    void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

void mt_large_free(void *memory, size_t bytes)
{
    if (bytes < MAPPING_THRESHOLD) { free(memory); }
    else { (void)munmap(memory, bytes); }
}
