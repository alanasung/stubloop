/* Layout of the file-backed coverage map shared with the Python driver.
 * A file-backed MAP_SHARED mapping survives SIGKILL and ASan aborts, so no
 * exit handler is needed to get coverage out of a crashing target. */
#ifndef COVRT_H
#define COVRT_H
#include <stdint.h>

#define COV_MAP_SIZE (1u << 16)
#define COV_MAGIC 0x53544c50u

struct cov_header {
    uint32_t magic;
    uint32_t guards;
    int32_t bug_site; /* id of the planted bug being executed, 0 if none */
    uint32_t reserved;
};
#define COV_HITS_OFFSET sizeof(struct cov_header)
#define COV_MAX_GUARDS (COV_MAP_SIZE - COV_HITS_OFFSET)
#endif
