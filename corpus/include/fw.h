/* Shared declarations for the synthetic firmware corpus. */
#ifndef FW_H
#define FW_H
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

/* Linux _IOC bit layout, fixed here so request numbers decode the same on any host. */
#define FW_IOC(dir, type, nr, size)                                                  \
    (((unsigned long)(dir) << 30) | ((unsigned long)(size) << 16) |                  \
     ((unsigned long)(type) << 8) | (unsigned long)(nr))
#define FW_IO(type, nr) FW_IOC(0, type, nr, 0)
#define FW_IOW(type, nr, T) FW_IOC(1, type, nr, sizeof(T))
#define FW_IOR(type, nr, T) FW_IOC(2, type, nr, sizeof(T))
#define FW_IOWR(type, nr, T) FW_IOC(3, type, nr, sizeof(T))

/* Vendor-style configuration lookup, provided by libfwnvram. */
const char *nvram_get(const char *key);

/* Ground truth for the evaluation: marks the statement holding a planted bug,
 * so a crash can be attributed without a symbolizer. The fuzzer never reads it
 * as feedback. */
void fw_bug_enter(int id);
void fw_bug_exit(void);
#define PLANTED(id, stmt)                                                            \
    do {                                                                             \
        fw_bug_enter(id);                                                            \
        stmt;                                                                        \
        fw_bug_exit();                                                               \
    } while (0)

void fw_fatal(const char *message) __attribute__((noreturn));
int fw_tcp_listen(int port);
ssize_t fw_recv_request(int fd, char *buf, size_t cap);
void fw_send(int fd, const char *text);
/* Opaque sink that keeps the optimizer from deleting writes to local buffers. */
void fw_consume(const void *data, size_t len);
#endif
