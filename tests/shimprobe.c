/* Exercises one shim feature per subcommand; the pytest suite asserts on its output. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fw.h"

#define PROBE_IOCTL FW_IOR('P', 1, uint32_t[2])

static int cmd_open(const char *path) {
    int fd = open(path, O_RDONLY);
    printf("fd_ok=%d\n", fd >= 0);
    return 0;
}

static int cmd_ioctl(void) {
    int fd = open("/dev/probe", O_RDWR);
    uint32_t out[2] = {0, 0};
    int rc = ioctl(fd, PROBE_IOCTL, out);
    printf("rc=%d out=%08x,%08x\n", rc, out[0], out[1]);
    if (out[0] == 0x11223344)
        puts("magic=match");
    return 0;
}

static int cmd_read(void) {
    int fd = open("/dev/probe", O_RDWR);
    uint8_t buf[4];
    ssize_t n = read(fd, buf, sizeof buf);
    printf("n=%zd bytes=%02x%02x%02x%02x\n", n, buf[0], buf[1], buf[2], buf[3]);
    return 0;
}

static int cmd_nvram(const char *key) {
    const char *value = nvram_get(key);
    printf("value=%s\n", value ? value : "(null)");
    if (value && strcmp(value, "expected-value") == 0)
        puts("nvram=match");
    return 0;
}

/* A line-oriented table parsed with sscanf, in the style of /proc/mtd. */
static int cmd_table(void) {
    FILE *f = fopen("/etc/fw/probe.tab", "r");
    if (!f)
        return 1;
    char line[128], name[16];
    unsigned size;
    while (fgets(line, sizeof line, f)) {
        int fields = sscanf(line, "part%%0: %x \"%15[^\"]\"", &size, name);
        printf("fields=%d\n", fields);
        if (fields == 2 && strcmp(name, "boot") == 0)
            printf("table=match size=%x\n", size);
    }
    fclose(f);
    return 0;
}

static int cmd_echo_socket(void) {
    int server = fw_tcp_listen(80);
    int client = accept(server, NULL, NULL);
    char buf[64];
    ssize_t n = fw_recv_request(client, buf, sizeof buf);
    printf("received=%zd:%s\n", n, buf);
    fflush(stdout);
    accept(server, NULL, NULL);
    puts("unreachable");
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2)
        return 2;
    if (strcmp(argv[1], "open") == 0 && argc == 3)
        return cmd_open(argv[2]);
    if (strcmp(argv[1], "ioctl") == 0)
        return cmd_ioctl();
    if (strcmp(argv[1], "read") == 0)
        return cmd_read();
    if (strcmp(argv[1], "nvram") == 0 && argc == 3)
        return cmd_nvram(argv[2]);
    if (strcmp(argv[1], "table") == 0)
        return cmd_table();
    if (strcmp(argv[1], "socket") == 0)
        return cmd_echo_socket();
    return 2;
}
