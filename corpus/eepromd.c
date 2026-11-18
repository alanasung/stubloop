/* Board-identity service backed by a checksummed I2C EEPROM image. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "fw.h"

#define I2C_SLAVE FW_IO('I', 3)
#define REGISTER_COUNT 8

struct eeprom_image {
    uint16_t magic;
    uint8_t version, register_count;
    uint32_t crc;
    uint8_t mac[6];
    char serial[16];
    uint8_t reserved[2];
    uint32_t registers[REGISTER_COUNT];
};

static struct eeprom_image g_image;
static uint32_t g_registers[REGISTER_COUNT];

static uint32_t crc32_bytes(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
    }
    return ~crc;
}

static void load_eeprom(void) {
    int fd = open("/dev/i2c-0", O_RDWR);
    if (fd < 0)
        fw_fatal("i2c bus missing");
    if (ioctl(fd, I2C_SLAVE, 0x50) != 0)
        fw_fatal("i2c address rejected");
    if (read(fd, &g_image, sizeof g_image) != (ssize_t)sizeof g_image)
        fw_fatal("short eeprom read");
    if (g_image.magic != 0x4545)
        fw_fatal("bad eeprom magic");
    const uint8_t *covered = (const uint8_t *)&g_image + 8;
    if (crc32_bytes(covered, sizeof g_image - 8) != g_image.crc)
        fw_fatal("eeprom checksum mismatch");
    memcpy(g_registers, g_image.registers, sizeof g_registers);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static void cmd_write(int fd, const char *hex) {
    uint8_t decoded[16];
    size_t count = 0;
    while (hex_nibble(hex[0]) >= 0 && hex_nibble(hex[1]) >= 0) {
        PLANTED(501, decoded[count] = (uint8_t)(hex_nibble(hex[0]) * 16 + hex_nibble(hex[1])));
        count++;
        hex += 2;
    }
    fw_consume(decoded, count < sizeof decoded ? count : sizeof decoded);
    char reply[32];
    snprintf(reply, sizeof reply, "WROTE %zu\n", count);
    fw_send(fd, reply);
}

static void cmd_reg(int fd, const char *arg) {
    long index = strtol(arg, NULL, 10);
    if (index < 0 || index >= g_image.register_count) {
        fw_send(fd, "ERR range\n");
        return;
    }
    uint32_t value;
    PLANTED(502, value = g_registers[index]);
    char reply[32];
    snprintf(reply, sizeof reply, "REG %08x\n", value);
    fw_send(fd, reply);
}

static void handle_line(int fd, char *line) {
    if (strcmp(line, "VERSION") == 0) {
        char reply[32];
        snprintf(reply, sizeof reply, "EEPROM v%u\n", g_image.version);
        fw_send(fd, reply);
    } else if (strncmp(line, "REG ", 4) == 0) {
        cmd_reg(fd, line + 4);
    } else if (strncmp(line, "WRITE ", 6) == 0) {
        cmd_write(fd, line + 6);
    } else {
        fw_send(fd, "ERR command\n");
    }
}

int main(void) {
    load_eeprom();
    int server = fw_tcp_listen(7005);
    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        char request[2048];
        if (fw_recv_request(client, request, sizeof request) > 0) {
            char *save = NULL;
            for (char *line = strtok_r(request, "\r\n", &save); line;
                 line = strtok_r(NULL, "\r\n", &save))
                handle_line(client, line);
        }
        close(client);
    }
}
