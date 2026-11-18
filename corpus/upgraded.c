/* Firmware-upgrade receiver: validates an image header and section table. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "fw.h"

#define FLASH_SHADOW_MAX 4096u

struct mtd_info {
    uint32_t type, flags, size, erasesize, writesize, oobsize;
};
#define MEMGETINFO FW_IOR('M', 1, struct mtd_info)

struct image_header {
    char magic[4];
    uint16_t version, section_count;
    uint32_t total;
};
struct section {
    uint32_t offset, length;
    uint8_t digest[24];
};

static uint8_t *g_flash;
static uint32_t g_flash_size;
static int g_partition_known;

static void probe_flash(void) {
    int fd = open("/dev/mtd0", O_RDWR);
    if (fd < 0)
        fw_fatal("flash device missing");
    struct mtd_info info;
    if (ioctl(fd, MEMGETINFO, &info) != 0)
        fw_fatal("MEMGETINFO failed");
    if (info.size == 0 || info.erasesize == 0 || (info.erasesize & (info.erasesize - 1)) != 0 ||
        info.erasesize > info.size)
        fw_fatal("implausible flash geometry");
    g_flash_size = info.size < FLASH_SHADOW_MAX ? info.size : FLASH_SHADOW_MAX;
    g_flash = calloc(1, g_flash_size);
}

/* The partition table is optional: without it the daemon only validates images. */
static void load_partitions(void) {
    FILE *f = fopen("/proc/mtd", "r");
    if (!f)
        return;
    char line[128], name[32];
    unsigned size, erase;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "mtd0: %x %x \"%31[^\"]\"", &size, &erase, name) == 3 &&
            strcmp(name, "firmware") == 0)
            g_partition_known = 1;
    fclose(f);
}

static void write_section(const struct section *s, const uint8_t *data, size_t available) {
    /* The planted defect: the offset is validated without adding the length. */
    if (s->offset > g_flash_size || s->length > available)
        return;
    PLANTED(402, memcpy(g_flash + s->offset, data, s->length));
}

static void handle_image(int fd, const uint8_t *buf, size_t len) {
    struct image_header h;
    if (len < sizeof h) {
        fw_send(fd, "ERR short\n");
        return;
    }
    memcpy(&h, buf, sizeof h);
    if (memcmp(h.magic, "FWUP", 4) != 0) {
        fw_send(fd, "ERR magic\n");
        return;
    }
    uint16_t table_size = (uint16_t)(h.section_count * sizeof(struct section));
    struct section *table = malloc(table_size ? table_size : 1);
    const uint8_t *cursor = buf + sizeof h;
    size_t remaining = len - sizeof h;
    unsigned loaded = 0;
    while (loaded < h.section_count && remaining >= sizeof(struct section)) {
        struct section entry;
        memcpy(&entry, cursor, sizeof entry);
        PLANTED(401, table[loaded] = entry);
        cursor += sizeof(struct section);
        remaining -= sizeof(struct section);
        loaded++;
    }
    if (g_partition_known)
        for (unsigned i = 0; i < loaded; i++)
            write_section(&table[i], cursor, remaining);
    free(table);
    fw_send(fd, "OK\n");
}

int main(void) {
    probe_flash();
    load_partitions();
    int server = fw_tcp_listen(7004);
    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        char request[4096];
        ssize_t n = fw_recv_request(client, request, sizeof request);
        if (n > 0)
            handle_image(client, (const uint8_t *)request, (size_t)n);
        close(client);
    }
}
