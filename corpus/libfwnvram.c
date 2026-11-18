/* Stand-in for a vendor NVRAM library: "key=value\n" records read from /dev/nvram. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "fw.h"

const char *nvram_get(const char *key) {
    static char store[2048];
    static char value[192];
    int fd = open("/dev/nvram", O_RDONLY);
    if (fd < 0)
        return NULL;
    ssize_t n = read(fd, store, sizeof store - 1);
    close(fd);
    if (n <= 0)
        return NULL;
    store[n] = 0;
    size_t key_len = strlen(key);
    for (char *line = store; line && *line;) {
        char *next = strchr(line, '\n');
        if (strncmp(line, key, key_len) == 0 && line[key_len] == '=') {
            size_t len = next ? (size_t)(next - line) - key_len - 1 : strlen(line + key_len + 1);
            if (len >= sizeof value)
                len = sizeof value - 1;
            memcpy(value, line + key_len + 1, len);
            value[len] = 0;
            return value;
        }
        line = next ? next + 1 : NULL;
    }
    return NULL;
}
