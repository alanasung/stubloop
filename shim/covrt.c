/* Runtime linked into every corpus target: edge coverage, comparison logging
 * for sentinel-derived operands, and ground-truth planted-bug markers. */
#include "covrt.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define MAX_CMP_EVENTS 512

static struct cov_header fallback_header;
static struct cov_header *header = &fallback_header;
static uint8_t *hits;
static int trace_fd = -1;
static int cmp_events;
static uint32_t guard_count;

static void map_init(void) {
    static int done;
    if (done)
        return;
    done = 1;
    const char *cov_path = getenv("STUBLOOP_COV");
    if (cov_path) {
        int fd = open(cov_path, O_RDWR);
        if (fd >= 0) {
            void *mem = mmap(NULL, COV_MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            close(fd);
            if (mem != MAP_FAILED) {
                header = mem;
                hits = (uint8_t *)mem + COV_HITS_OFFSET;
                header->magic = COV_MAGIC;
            }
        }
    }
    const char *trace_path = getenv("STUBLOOP_TRACE");
    if (trace_path)
        trace_fd = open(trace_path, O_WRONLY | O_APPEND | O_CREAT, 0644);
}

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    map_init();
    if (start == stop || *start)
        return;
    for (uint32_t *g = start; g < stop; g++)
        *g = ++guard_count;
    header->guards = guard_count;
}

void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    uint32_t id = *guard;
    if (hits && id && id <= COV_MAX_GUARDS)
        hits[id - 1] = 1;
}

void fw_bug_enter(int id) { header->bug_site = id; }
void fw_bug_exit(void) { header->bug_site = 0; }

/* Sentinel bytes are 0x80 | offset, so a multi-byte operand built from them
 * shows consecutive byte values in either byte order. */
static int looks_sentinel(uint64_t value, int width) {
    int ascending = 1, descending = 1;
    for (int i = 0; i < width; i++) {
        uint8_t byte = (uint8_t)(value >> (8 * i));
        if (byte < 0x80)
            return 0;
        if (i) {
            uint8_t prev = (uint8_t)(value >> (8 * (i - 1)));
            ascending &= byte == (uint8_t)(prev + 1);
            descending &= byte == (uint8_t)(prev - 1);
        }
    }
    return ascending || descending;
}

static void log_cmp(int width, char kind, uint64_t expected, uint64_t observed) {
    if (trace_fd < 0 || cmp_events >= MAX_CMP_EVENTS)
        return;
    cmp_events++;
    char line[80];
    int n = snprintf(line, sizeof line, "cmp\t%d\t%c\t%llx\t%llx\n", width, kind,
                     (unsigned long long)expected, (unsigned long long)observed);
    if (write(trace_fd, line, (size_t)n) < 0)
        trace_fd = -1;
}

/* Range checks are often compiled to arithmetic first: `n == 0 || n > 16` can
 * become `n - 17 > -17`. An operand a bounded distance from a sentinel is logged
 * too, and the driver recovers the distance and the field width. Single bytes are excluded because
 * nearly every byte value is that close to some sentinel byte, and so are
 * operands whose top byte is below 0x80, which are small numbers. */
#define MAX_SENTINEL_DELTA 64

/* Unoptimised code compares a promoted operand: a 16-bit field is zero- or
 * sign-extended to 32 bits first. Dropping the extension bytes recovers the
 * field's own width. */
static int narrow(uint64_t *value, int width) {
    while (width > 1) {
        uint8_t top = (uint8_t)(*value >> (8 * (width - 1)));
        uint8_t below = (uint8_t)(*value >> (8 * (width - 2)));
        /* Sign extension is not undone down to one byte: -1 would look like one. */
        if (top != 0 && !(top == 0xff && below >= 0x80 && width > 2))
            break;
        width--;
        *value &= (1ull << (8 * width)) - 1;
    }
    return width;
}

/* Sentinels ending in 0xff sit next to small negative numbers such as -1, so
 * they only count as exact matches. */
static int near_candidate(uint64_t value, int width) {
    for (int i = 0; i < width; i++)
        if ((uint8_t)(value >> (8 * i)) == 0xff)
            return 0;
    return looks_sentinel(value, width);
}

static int near_sentinel(uint64_t value, int width) {
    if (looks_sentinel(value, width))
        return 1;
    width = narrow(&value, width);
    if (looks_sentinel(value, width))
        return 1;
    if (width < 2 || (uint8_t)(value >> (8 * (width - 1))) < 0x80)
        return 0;
    uint64_t mask = width == 8 ? ~0ull : (1ull << (8 * width)) - 1;
    for (uint64_t d = 1; d <= MAX_SENTINEL_DELTA; d++)
        if (near_candidate((value - d) & mask, width) || near_candidate((value + d) & mask, width))
            return 1;
    return 0;
}

static void const_cmp(int width, uint64_t constant, uint64_t value) {
    if (near_sentinel(value, width))
        log_cmp(width, 'c', constant, value);
}

/* Variable-to-variable comparisons reveal computed values such as checksums.
 * Single bytes are skipped: too many unrelated values match at that width. */
static void var_cmp(int width, uint64_t a, uint64_t b) {
    if (width < 2)
        return;
    if (looks_sentinel(a, width))
        log_cmp(width, 'v', b, a);
    else if (looks_sentinel(b, width))
        log_cmp(width, 'v', a, b);
}

void __sanitizer_cov_trace_const_cmp1(uint8_t c, uint8_t v) { const_cmp(1, c, v); }
void __sanitizer_cov_trace_const_cmp2(uint16_t c, uint16_t v) { const_cmp(2, c, v); }
void __sanitizer_cov_trace_const_cmp4(uint32_t c, uint32_t v) { const_cmp(4, c, v); }
void __sanitizer_cov_trace_const_cmp8(uint64_t c, uint64_t v) { const_cmp(8, c, v); }
void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { var_cmp(1, a, b); }
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { var_cmp(2, a, b); }
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { var_cmp(4, a, b); }
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { var_cmp(8, a, b); }

void __sanitizer_cov_trace_switch(uint64_t value, uint64_t *cases) {
    if (cases[0])
        const_cmp((int)(cases[1] / 8), cases[2], value);
}

#ifndef __APPLE__
/* String comparisons for ASan targets on Linux. The statically linked ASan
 * runtime compares strings itself and only calls these optional callbacks, so
 * they must be defined in the executable; a weak reference to them is not
 * resolved against a preloaded library. Events match the shim's scmp lines. */
static int starts_sentinel(const char *s) { return s[0] == 'S' && s[1] == 'L' && s[2] == '?'; }

static void escape_field(char *out, size_t *len, size_t cap, const char *s, size_t limit) {
    static const char hex[] = "0123456789abcdef";
    out[(*len)++] = '\t';
    for (size_t i = 0; i < limit && s[i] && *len + 4 < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f || c == '%') {
            out[(*len)++] = '%';
            out[(*len)++] = hex[c >> 4];
            out[(*len)++] = hex[c & 15];
        } else {
            out[(*len)++] = (char)c;
        }
    }
}

static void log_strcmp(const char *a, const char *b, size_t limit) {
    map_init();
    if (trace_fd < 0 || !a || !b || starts_sentinel(a) == starts_sentinel(b))
        return;
    char line[1100] = "scmp";
    size_t len = 4;
    escape_field(line, &len, sizeof line, starts_sentinel(a) ? a : b, 256);
    escape_field(line, &len, sizeof line, starts_sentinel(a) ? b : a, limit < 256 ? limit : 256);
    line[len++] = '\n';
    if (write(trace_fd, line, len) < 0)
        trace_fd = -1;
}

void __sanitizer_weak_hook_strcmp(void *pc, const char *a, const char *b, int result) {
    (void)pc, (void)result;
    log_strcmp(a, b, 256);
}

void __sanitizer_weak_hook_strncmp(void *pc, const char *a, const char *b, size_t n, int result) {
    (void)pc, (void)result;
    log_strcmp(a, b, n);
}
#endif
