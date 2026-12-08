/* Interposer that makes hardware-dependent operations observable and
 * satisfiable. Paths under the virtual prefixes never reach the host: they
 * resolve inside $STUBLOOP_ROOT or fail with ENOENT, and every miss is traced.
 *
 * macOS uses the __interpose section; Linux uses symbol preemption plus
 * dlsym(RTLD_NEXT). Helpers avoid libc string functions because on Linux those
 * calls would bind to the hooks defined here. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fw.h"

#ifdef __APPLE__
#define HOOK(ret, name, ...) static ret hook_##name(__VA_ARGS__)
#define REAL(name) name
#define INTERPOSE(name)                                                         \
    __attribute__((used, section("__DATA,__interpose"))) static struct {        \
        const void *replacement, *original;                                     \
    } interpose_##name = {(const void *)hook_##name, (const void *)name}
#else
#include <dlfcn.h>
#define HOOK(ret, name, ...) ret name(__VA_ARGS__)
#define REAL(name) REAL_AS(name, #name)
#define REAL_AS(name, symbol)                                                   \
    ({                                                                          \
        static __typeof__(&name) real_fn;                                       \
        if (!real_fn)                                                           \
            real_fn = (__typeof__(&name))dlsym(RTLD_NEXT, symbol);              \
        real_fn;                                                                \
    })
#define INTERPOSE(name)
#endif

/* musl on 32-bit targets renames stat to its 64-bit-time variant in the headers,
 * so a hook defined as stat is exported under that name and must forward to it. */
#if defined(_REDIR_TIME64) && _REDIR_TIME64
#define REAL_STAT REAL_AS(stat, "__stat_time64")
#else
#define REAL_STAT REAL(stat)
#endif

/* glibc and macOS declare the request as unsigned long, musl as int. */
#if defined(__GLIBC__) || defined(__APPLE__)
typedef unsigned long ioctl_request;
#else
typedef int ioctl_request;
#endif

#define MAX_NVRAM 64
#define MAX_TEMPLATES 48
#define MAX_DEVICES 16
#define MAX_FDS 256
#define TEMPLATE_BYTES 256
#define MAX_SERVE_EVENTS 64
#define MAX_TRACE_BYTES (1 << 20)

enum fill_kind { FILL_SENTINEL, FILL_WORD_ONE, FILL_ZERO, FILL_ONES, FILL_WORD_64K };

struct nvram_entry {
    char key[64];
    char value[192];
};

struct byte_template {
    char path[96];
    unsigned long request; /* 0 for a read template */
    int result;
    uint32_t size;
    int fill;
    uint8_t bytes[TEMPLATE_BYTES];
    uint8_t is_set[TEMPLATE_BYTES];
};

struct device {
    char path[96];
    int serves;
};

static struct nvram_entry nvram_entries[MAX_NVRAM];
static int nvram_count;
static struct byte_template templates[MAX_TEMPLATES];
static int template_count;
static struct device devices[MAX_DEVICES];
static int device_count;
static struct device *fd_devices[MAX_FDS];

static const char *root_dir;
static int trace_fd = -1;
static long trace_bytes;
static const char *fuzz_device;
static int desock_enabled, desock_used;
static uint8_t input_buf[4096];
static size_t input_len, input_pos;
static int have_input;
static const char *input_path;
static int forkserver_ctl = -1, forkserver_status = -1;

#define MAX_PREFIXES 16
static const char *const default_prefixes[] = {"/dev/", "/proc/", "/sys/", "/etc/fw/", "/var/fw/"};
static char prefix_store[MAX_PREFIXES][64];
static const char *prefixes[MAX_PREFIXES];
static int prefix_count;

static size_t sl_len(const char *s) {
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

static int sl_eq(const char *a, const char *b) {
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static int sl_starts(const char *s, const char *prefix) {
    while (*prefix)
        if (*s++ != *prefix++)
            return 0;
    return 1;
}

static void sl_copy(char *dst, size_t cap, const char *src) {
    size_t i = 0;
    for (; src[i] && i + 1 < cap; i++)
        dst[i] = src[i];
    dst[i] = 0;
}

/* --- Trace output: one tab-separated, percent-escaped event per line. --- */

struct line {
    char buf[1024];
    size_t len;
};

static void line_raw(struct line *l, const char *s) {
    while (*s && l->len + 1 < sizeof l->buf)
        l->buf[l->len++] = *s++;
}

static void line_field(struct line *l, const char *s, size_t limit) {
    static const char hex[] = "0123456789abcdef";
    if (l->len + 1 < sizeof l->buf)
        l->buf[l->len++] = '\t';
    for (size_t i = 0; i < limit && s[i] && l->len + 4 < sizeof l->buf; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f || c == '%') {
            l->buf[l->len++] = '%';
            l->buf[l->len++] = hex[c >> 4];
            l->buf[l->len++] = hex[c & 15];
        } else {
            l->buf[l->len++] = (char)c;
        }
    }
}

static void line_num(struct line *l, unsigned long value) {
    char digits[24];
    snprintf(digits, sizeof digits, "%lx", value);
    line_field(l, digits, sizeof digits);
}

static void line_emit(struct line *l) {
    if (trace_fd < 0 || trace_bytes > MAX_TRACE_BYTES)
        return;
    l->buf[l->len++] = '\n';
    trace_bytes += (long)l->len;
    if (REAL(write)(trace_fd, l->buf, l->len) < 0)
        trace_fd = -1;
}

static void trace2(const char *kind, const char *a, const char *b) {
    struct line l = {.len = 0};
    line_raw(&l, kind);
    line_field(&l, a, 256);
    if (b)
        line_field(&l, b, 256);
    line_emit(&l);
}

/* --- Plan loading. --- */

static int hex_digit(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static void unescape(char *s) {
    char *out = s;
    for (char *in = s; *in; in++) {
        if (*in == '%' && hex_digit(in[1]) >= 0 && hex_digit(in[2]) >= 0) {
            *out++ = (char)(hex_digit(in[1]) << 4 | hex_digit(in[2]));
            in += 2;
        } else {
            *out++ = *in;
        }
    }
    *out = 0;
}

static unsigned long parse_hex(const char *s) {
    unsigned long v = 0;
    for (; hex_digit(*s) >= 0; s++)
        v = v << 4 | (unsigned long)hex_digit(*s);
    return v;
}

/* Parses "offset=byte,offset=byte" (hex) or "-" for an empty template. */
static void parse_bytes(struct byte_template *t, const char *s) {
    while (*s && *s != '-') {
        unsigned long offset = parse_hex(s);
        while (*s && *s != '=')
            s++;
        if (!*s)
            return;
        unsigned long value = parse_hex(++s);
        while (*s && *s != ',')
            s++;
        if (*s == ',')
            s++;
        if (offset < TEMPLATE_BYTES) {
            t->bytes[offset] = (uint8_t)value;
            t->is_set[offset] = 1;
        }
    }
}

static int split_fields(char *line, char **fields, int max) {
    int n = 0;
    fields[n++] = line;
    for (char *p = line; *p && n < max; p++) {
        if (*p == '\t') {
            *p = 0;
            fields[n++] = p + 1;
        }
    }
    return n;
}

static void plan_line(char *line) {
    char *f[8];
    int n = split_fields(line, f, 8);
    if (sl_eq(f[0], "nvram") && n >= 3 && nvram_count < MAX_NVRAM) {
        struct nvram_entry *e = &nvram_entries[nvram_count++];
        unescape(f[2]);
        sl_copy(e->key, sizeof e->key, f[1]);
        sl_copy(e->value, sizeof e->value, f[2]);
    } else if (sl_eq(f[0], "dev") && n >= 2 && device_count < MAX_DEVICES) {
        sl_copy(devices[device_count++].path, sizeof devices[0].path, f[1]);
    } else if (sl_eq(f[0], "ioctl") && n >= 7 && template_count < MAX_TEMPLATES) {
        struct byte_template *t = &templates[template_count++];
        sl_copy(t->path, sizeof t->path, f[1]);
        t->request = parse_hex(f[2]);
        t->result = (int)parse_hex(f[3]);
        t->size = (uint32_t)parse_hex(f[4]);
        t->fill = (int)parse_hex(f[5]);
        parse_bytes(t, f[6]);
    } else if (sl_eq(f[0], "read") && n >= 4 && template_count < MAX_TEMPLATES) {
        struct byte_template *t = &templates[template_count++];
        sl_copy(t->path, sizeof t->path, f[1]);
        t->fill = (int)parse_hex(f[2]);
        parse_bytes(t, f[3]);
    }
}

static void load_plan(const char *path) {
    static char text[1 << 16];
    int fd = REAL(open)(path, O_RDONLY);
    if (fd < 0)
        return;
    ssize_t n = REAL(read)(fd, text, sizeof text - 1);
    REAL(close)(fd);
    if (n <= 0)
        return;
    text[n] = 0;
    char *start = text;
    for (char *p = text; *p; p++) {
        if (*p == '\n') {
            *p = 0;
            plan_line(start);
            start = p + 1;
        }
    }
}

static void load_input(const char *path) {
    int fd = REAL(open)(path, O_RDONLY);
    if (fd < 0)
        return;
    ssize_t n = REAL(read)(fd, input_buf, sizeof input_buf);
    REAL(close)(fd);
    input_len = n > 0 ? (size_t)n : 0;
    have_input = 1;
}

/* Virtual path prefixes: the defaults, or a colon-separated list. A firmware root
 * filesystem also needs its runtime-created trees (/tmp, /var) kept per run. */
static void load_prefixes(const char *list) {
    if (!list) {
        for (size_t i = 0; i < sizeof default_prefixes / sizeof *default_prefixes; i++)
            prefixes[prefix_count++] = default_prefixes[i];
        return;
    }
    while (*list && prefix_count < MAX_PREFIXES) {
        size_t n = 0;
        while (list[n] && list[n] != ':')
            n++;
        if (n && n < sizeof prefix_store[0]) {
            char *slot = prefix_store[prefix_count];
            for (size_t i = 0; i < n; i++)
                slot[i] = list[i];
            slot[n] = 0;
            prefixes[prefix_count++] = slot;
        }
        list += n + (list[n] == ':');
    }
}

/* Hooks can run before constructors (ASan opens files during its own start-up),
 * so every hook initialises on demand. */
static void shim_init(void) {
    static int state;
    if (state)
        return;
    state = 1;
    root_dir = getenv("STUBLOOP_ROOT");
    const char *trace_path = getenv("STUBLOOP_TRACE");
    if (trace_path)
        trace_fd = REAL(open)(trace_path, O_WRONLY | O_APPEND | O_CREAT, 0644);
    const char *plan_path = getenv("STUBLOOP_PLAN");
    if (plan_path)
        load_plan(plan_path);
    input_path = getenv("STUBLOOP_INPUT");
    if (input_path)
        load_input(input_path);
    const char *ctl = getenv("STUBLOOP_FORKSRV_CTL"), *status = getenv("STUBLOOP_FORKSRV_STATUS");
    if (ctl && status) {
        forkserver_ctl = atoi(ctl);
        forkserver_status = atoi(status);
    }
    load_prefixes(getenv("STUBLOOP_PREFIXES"));
    fuzz_device = getenv("STUBLOOP_FUZZ_DEVICE");
    desock_enabled = have_input && !fuzz_device;
}

/* Called where the service first consumes input. Hardware bring-up has finished
 * by then, so each execution forks from an already-initialised process. Returns
 * only in a child, which picks up the current input file. */
static void forkserver_enter(void) {
    static int entered;
    if (entered || forkserver_ctl < 0)
        return;
    entered = 1;
    if (REAL(write)(forkserver_status, "HELO", 4) != 4)
        _exit(111);
    for (;;) {
        uint32_t command;
        if (REAL(read)(forkserver_ctl, &command, sizeof command) != sizeof command)
            _exit(0);
        pid_t child = fork();
        if (child < 0)
            _exit(111);
        if (child == 0) {
            REAL(close)(forkserver_ctl);
            REAL(close)(forkserver_status);
            load_input(input_path);
            return;
        }
        int32_t pid_value = (int32_t)child, wait_status = 0;
        if (REAL(write)(forkserver_status, &pid_value, sizeof pid_value) != sizeof pid_value)
            _exit(111);
        if (waitpid(child, &wait_status, 0) < 0)
            _exit(111);
        if (REAL(write)(forkserver_status, &wait_status, sizeof wait_status) != sizeof wait_status)
            _exit(111);
    }
}

/* --- Path virtualisation. --- */

static int is_virtual(const char *path) {
    static const char *const host_devices[] = {"/dev/null", "/dev/zero", "/dev/urandom",
                                               "/dev/random", "/dev/tty"};
    if (!root_dir || !path)
        return 0;
    for (size_t i = 0; i < sizeof host_devices / sizeof *host_devices; i++)
        if (sl_eq(path, host_devices[i]))
            return 0;
    for (int i = 0; i < prefix_count; i++)
        if (sl_starts(path, prefixes[i]))
            return 1;
    return 0;
}

static const char *sandbox_path(const char *path, char *buf, size_t cap) {
    size_t root_len = sl_len(root_dir), path_len = sl_len(path);
    if (root_len + path_len + 1 > cap)
        return NULL;
    memcpy(buf, root_dir, root_len);
    memcpy(buf + root_len, path, path_len + 1);
    return buf;
}

static struct device *find_device(const char *path) {
    for (int i = 0; i < device_count; i++)
        if (sl_eq(devices[i].path, path))
            return &devices[i];
    return NULL;
}

static struct byte_template *find_template(const char *path, unsigned long request) {
    for (int i = 0; i < template_count; i++)
        if (templates[i].request == request && sl_eq(templates[i].path, path))
            return &templates[i];
    return NULL;
}

static void trace_fs(const char *op, const char *path, int ok, int flags) {
    struct line l = {.len = 0};
    line_raw(&l, ok ? "fs_hit" : "fs_miss");
    line_field(&l, op, 16);
    line_field(&l, path, 256);
    line_num(&l, (unsigned long)flags);
    line_emit(&l);
}

/* --- Filesystem hooks. --- */

HOOK(int, open, const char *path, int flags, ...) {
    shim_init();
    va_list ap;
    va_start(ap, flags);
    int mode = (flags & O_CREAT) ? va_arg(ap, int) : 0;
    va_end(ap);
    if (!is_virtual(path))
        return REAL(open)(path, flags, mode);
    char buf[512];
    const char *real_path = sandbox_path(path, buf, sizeof buf);
    int fd = real_path ? REAL(open)(real_path, flags, mode) : -1;
    int saved = errno;
    trace_fs("open", path, fd >= 0, (flags & O_CREAT) ? 1 : 0);
    if (fd >= 0 && fd < MAX_FDS)
        fd_devices[fd] = find_device(path);
    errno = saved;
    return fd;
}
INTERPOSE(open);

HOOK(FILE *, fopen, const char *restrict path, const char *restrict mode) {
    shim_init();
    if (!is_virtual(path))
        return REAL(fopen)(path, mode);
    char buf[512];
    const char *real_path = sandbox_path(path, buf, sizeof buf);
    FILE *f = real_path ? REAL(fopen)(real_path, mode) : NULL;
    int saved = errno;
    trace_fs("fopen", path, f != NULL, mode[0] != 'r');
    errno = saved;
    return f;
}
INTERPOSE(fopen);

HOOK(int, stat, const char *restrict path, struct stat *restrict st) {
    shim_init();
    if (!is_virtual(path))
        return REAL_STAT(path, st);
    char buf[512];
    const char *real_path = sandbox_path(path, buf, sizeof buf);
    int rc = real_path ? REAL_STAT(real_path, st) : -1;
    int saved = errno;
    trace_fs("stat", path, rc == 0, 0);
    errno = saved;
    return rc;
}
INTERPOSE(stat);

HOOK(int, access, const char *path, int mode) {
    shim_init();
    if (!is_virtual(path))
        return REAL(access)(path, mode);
    char buf[512];
    const char *real_path = sandbox_path(path, buf, sizeof buf);
    int rc = real_path ? REAL(access)(real_path, mode) : -1;
    int saved = errno;
    trace_fs("access", path, rc == 0, 0);
    errno = saved;
    return rc;
}
INTERPOSE(access);

HOOK(int, close, int fd) {
    shim_init();
    if (fd >= 0 && fd < MAX_FDS)
        fd_devices[fd] = NULL;
    return REAL(close)(fd);
}
INTERPOSE(close);

/* --- Device model. --- */

static uint8_t fill_byte(int fill, size_t offset) {
    switch (fill) {
    case FILL_WORD_ONE:
        return offset % 4 == 0 ? 1 : 0;
    case FILL_ZERO:
        return 0;
    case FILL_ONES:
        return 0xff;
    case FILL_WORD_64K:
        return offset % 4 == 2 ? 1 : 0;
    default:
        return (uint8_t)(0x80 | (offset & 0x7f));
    }
}

/* The serve event precedes any comparison on the data, which is how the driver
 * attributes a later cmp event to this template. */
static void serve_template(struct device *dev, const struct byte_template *t, const char *source,
                           uint8_t *out, size_t size) {
    int fill = t ? t->fill : FILL_SENTINEL;
    for (size_t i = 0; i < size; i++) {
        if (t && i < TEMPLATE_BYTES && t->is_set[i])
            out[i] = t->bytes[i];
        else
            out[i] = fill_byte(fill, i);
    }
    if (dev->serves < MAX_SERVE_EVENTS) {
        dev->serves++;
        trace2("serve", source, NULL);
    }
}

HOOK(ssize_t, read, int fd, void *buf, size_t count) {
    shim_init();
    struct device *dev = (fd >= 0 && fd < MAX_FDS) ? fd_devices[fd] : NULL;
    if (!dev)
        return REAL(read)(fd, buf, count);
    if (fuzz_device && sl_eq(fuzz_device, dev->path)) {
        forkserver_enter();
        if (input_pos >= input_len)
            _exit(0);
        size_t n = input_len - input_pos < count ? input_len - input_pos : count;
        memcpy(buf, input_buf + input_pos, n);
        input_pos += n;
        return (ssize_t)n;
    }
    char source[128];
    snprintf(source, sizeof source, "read:%s", dev->path);
    serve_template(dev, find_template(dev->path, 0), source, buf, count);
    return (ssize_t)count;
}
INTERPOSE(read);

HOOK(int, ioctl, int fd, ioctl_request request, ...) {
    shim_init();
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    struct device *dev = (fd >= 0 && fd < MAX_FDS) ? fd_devices[fd] : NULL;
    if (!dev)
        return REAL(ioctl)(fd, request, arg);
    char source[128];
    snprintf(source, sizeof source, "ioctl:%s:%lx", dev->path, (unsigned long)(unsigned)request);
    const struct byte_template *t = find_template(dev->path, (unsigned long)(unsigned)request);
    if (!t) {
        trace2("ioctl_miss", source, NULL);
        errno = ENOTTY;
        return -1;
    }
    trace2("ioctl_hit", source, NULL);
    if (t->size && arg)
        serve_template(dev, t, source, arg, t->size);
    return t->result;
}
INTERPOSE(ioctl);

/* --- NVRAM: the plan answers first, then the vendor library. --- */

HOOK(const char *, nvram_get, const char *key) {
    shim_init();
    for (int i = 0; i < nvram_count; i++) {
        if (sl_eq(nvram_entries[i].key, key)) {
            trace2("nvram_hit", key, NULL);
            return nvram_entries[i].value;
        }
    }
    trace2("nvram_miss", key, NULL);
#ifdef __APPLE__
    return nvram_get(key);
#else
    const char *(*next)(const char *) = dlsym(RTLD_NEXT, "nvram_get");
    return next ? next(key) : NULL;
#endif
}
INTERPOSE(nvram_get);

/* --- String comparisons against sentinels reveal expected values. --- */

static void note_strcmp(const char *a, const char *b, size_t limit) {
    if (trace_fd < 0 || !a || !b)
        return;
    int a_sentinel = sl_starts(a, "SL?"), b_sentinel = sl_starts(b, "SL?");
    if (a_sentinel == b_sentinel)
        return;
    struct line l = {.len = 0};
    line_raw(&l, "scmp");
    line_field(&l, a_sentinel ? a : b, 256);
    line_field(&l, a_sentinel ? b : a, limit < 256 ? limit : 256);
    line_emit(&l);
}

HOOK(int, strcmp, const char *a, const char *b) {
    shim_init();
    note_strcmp(a, b, 256);
    return REAL(strcmp)(a, b);
}
INTERPOSE(strcmp);

HOOK(int, strncmp, const char *a, const char *b, size_t n) {
    shim_init();
    note_strcmp(a, b, n);
    return REAL(strncmp)(a, b, n);
}
INTERPOSE(strncmp);

/* On Linux the ASan runtime is linked into the executable, and its strcmp
 * interceptor compares inline without calling the next definition, so the hooks
 * above never run for an ASan target. shim/covrt.c reports those comparisons
 * through ASan's callbacks instead. */

/* --- Line parsers: a sentinel line handed to sscanf reveals the expected format. --- */

static void note_scanf(const char *input, const char *format) {
    if (trace_fd < 0 || !input || !format || !sl_starts(input, "SL?"))
        return;
    trace2("scanf", input, format);
}

#ifdef __APPLE__
HOOK(int, sscanf, const char *restrict input, const char *restrict format, ...) {
    shim_init();
    note_scanf(input, format);
    va_list ap;
    va_start(ap, format);
    int rc = vsscanf(input, format, ap);
    va_end(ap);
    return rc;
}
INTERPOSE(sscanf);
#else
/* glibc headers redirect sscanf to versioned names, and ASan's sscanf
 * interceptor forwards to the next vsscanf definition, so the v-forms are
 * hooked under every name a target may have been compiled against. */
typedef int (*vsscanf_fn)(const char *, const char *, va_list);

static int forward_vsscanf(const char *symbol, vsscanf_fn *cache, const char *input,
                           const char *format, va_list ap) {
    shim_init();
    if (!*cache)
        *cache = (vsscanf_fn)dlsym(RTLD_NEXT, symbol);
    note_scanf(input, format);
    return *cache ? (*cache)(input, format, ap) : -1;
}

#define VSSCANF_HOOK(cname, symbol)                                                     \
    int cname(const char *input, const char *format, va_list ap) __asm__(symbol);        \
    int cname(const char *input, const char *format, va_list ap) {                       \
        static vsscanf_fn real_fn;                                                      \
        return forward_vsscanf(symbol, &real_fn, input, format, ap);                     \
    }
VSSCANF_HOOK(sl_vsscanf, "vsscanf")
VSSCANF_HOOK(sl_isoc99_vsscanf, "__isoc99_vsscanf")
VSSCANF_HOOK(sl_isoc23_vsscanf, "__isoc23_vsscanf")

/* Without ASan nothing forwards sscanf to a hooked v-form: libc calls its own
 * vsscanf internally. The variadic entry points are hooked as well and forward
 * to the matching v-form, so each call is noted once. */
#define SSCANF_HOOK(cname, symbol, vsymbol)                                             \
    int cname(const char *input, const char *format, ...) __asm__(symbol);               \
    int cname(const char *input, const char *format, ...) {                              \
        static vsscanf_fn real_fn;                                                      \
        va_list ap;                                                                     \
        va_start(ap, format);                                                           \
        int rc = forward_vsscanf(vsymbol, &real_fn, input, format, ap);                  \
        va_end(ap);                                                                     \
        return rc;                                                                      \
    }
SSCANF_HOOK(sl_sscanf, "sscanf", "vsscanf")
SSCANF_HOOK(sl_isoc99_sscanf, "__isoc99_sscanf", "__isoc99_vsscanf")
SSCANF_HOOK(sl_isoc23_sscanf, "__isoc23_sscanf", "__isoc23_vsscanf")
#endif

/* --- Network: binds are forced to an ephemeral loopback port. --- */

static int requested_port;

HOOK(int, bind, int fd, const struct sockaddr *addr, socklen_t len) {
    shim_init();
    if (addr->sa_family == AF_INET6) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if (addr->sa_family != AF_INET)
        return REAL(bind)(fd, addr, len);
    struct sockaddr_in local;
    memcpy(&local, addr, sizeof local);
    requested_port = ntohs(local.sin_port);
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = 0;
    return REAL(bind)(fd, (struct sockaddr *)&local, sizeof local);
}
INTERPOSE(bind);

HOOK(int, listen, int fd, int backlog) {
    shim_init();
    int rc = REAL(listen)(fd, backlog);
    struct sockaddr_in local;
    socklen_t len = sizeof local;
    if (rc == 0 && getsockname(fd, (struct sockaddr *)&local, &len) == 0) {
        struct line l = {.len = 0};
        line_raw(&l, "listen");
        line_num(&l, (unsigned long)requested_port);
        line_num(&l, (unsigned long)ntohs(local.sin_port));
        line_emit(&l);
    }
    return rc;
}
INTERPOSE(listen);

/* With a fuzz input, the first accept yields a socketpair preloaded with the
 * input and the second ends the process: one connection per execution. */
HOOK(int, accept, int fd, struct sockaddr *restrict addr, socklen_t *restrict len) {
    shim_init();
    if (!desock_enabled)
        return REAL(accept)(fd, addr, len);
    forkserver_enter();
    if (desock_used)
        _exit(0);
    desock_used = 1;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        _exit(111);
    int buffer = 1 << 16;
    setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &buffer, sizeof buffer);
    setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &buffer, sizeof buffer);
    if (input_len && REAL(write)(pair[1], input_buf, input_len) < 0)
        _exit(111);
    shutdown(pair[1], SHUT_WR);
    if (len)
        *len = 0;
    return pair[0];
}
INTERPOSE(accept);

HOOK(int, usleep, useconds_t usec) {
    shim_init();
    return have_input ? 0 : REAL(usleep)(usec);
}
INTERPOSE(usleep);
