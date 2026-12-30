#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) for MAP_ANONYMOUS */
#include "magitrickle/large_alloc.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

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

size_t mt_large_budget(void)
{
    /* Reserve at least 5/8 for the kernel, other services and the rest of
     * the daemon. The format's own hard limits still apply on large hosts. */
#ifdef _SC_PHYS_PAGES
    long pages = sysconf(_SC_PHYS_PAGES);
    long bytes = sysconf(_SC_PAGESIZE);
    if (pages > 0 && bytes > 0 && (uint64_t)pages <= UINT64_MAX / (uint64_t)bytes) {
        uint64_t cap = (uint64_t)pages * (uint64_t)bytes / 8 * 3;
        if (cap < SIZE_MAX) { return (size_t)cap; }
    }
#endif
    return SIZE_MAX;
}

size_t mt_staging_budget(void)
{
    size_t limit = mt_large_budget();
    /* Older kernels may not report MemAvailable. Do not substitute MemFree,
     * which excludes reclaimable file cache and fluctuates with every read. */
    FILE *file = fopen("/proc/meminfo", "r");
    if (!file) { return limit; }
    char line[128];
    while (fgets(line, sizeof(line), file)) {
        uint64_t kb;
        if (sscanf(line, "MemAvailable: %" SCNu64, &kb) == 1) {
            if (kb <= SIZE_MAX / 512 && kb * 512 < limit) { limit = (size_t)kb * 512; }
            break;
        }
    }
    fclose(file);
    return limit;
}
