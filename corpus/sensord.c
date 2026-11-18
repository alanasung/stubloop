/* Device-polling daemon: reads fixed-size frames from a sensor hub. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "fw.h"

#define MAX_CHANNELS 8

struct sensor_info {
    uint32_t magic, fw_version, channels;
};
struct frame {
    uint16_t sync;
    uint8_t type, channel;
    uint16_t length;
    uint8_t payload[58];
};
#define SENSOR_GET_INFO FW_IOR('S', 1, struct sensor_info)
#define SENSOR_START FW_IO('S', 2)

static struct sensor_info g_info;
static uint8_t g_calibration[MAX_CHANNELS][16];
static uint32_t g_histogram[64];

static int open_hub(void) {
    int fd = open("/dev/sensor0", O_RDWR);
    if (fd < 0)
        fw_fatal("sensor hub missing");
    if (ioctl(fd, SENSOR_GET_INFO, &g_info) != 0)
        fw_fatal("sensor info failed");
    if (g_info.magic != 0x53454e53)
        fw_fatal("bad sensor magic");
    if (g_info.channels == 0 || g_info.channels > MAX_CHANNELS)
        fw_fatal("bad channel count");
    if (ioctl(fd, SENSOR_START, 0) != 0)
        fw_fatal("sensor start failed");
    return fd;
}

static void write_status(unsigned frames) {
    int fd = open("/var/fw/sensord.status", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        fw_fatal("status file not writable");
    char text[64];
    int n = snprintf(text, sizeof text, "state=ok frames=%u\n", frames);
    if (write(fd, text, (size_t)n) < 0)
        fw_fatal("status write failed");
    close(fd);
}

static void set_name(const struct frame *f) {
    char name[16];
    size_t i = 0;
    PLANTED(303, while (i < sizeof f->payload && f->payload[i]) { name[i] = (char)f->payload[i]; i++; });
    fw_consume(name, i < sizeof name ? i : sizeof name);
}

static void handle_frame(const struct frame *f) {
    unsigned channel = f->channel % g_info.channels;
    switch (f->type) {
    case 1:
        PLANTED(301, memcpy(g_calibration[channel], f->payload, f->length));
        break;
    case 2:
        PLANTED(302, g_histogram[f->payload[0]]++);
        break;
    case 3:
        if (g_info.fw_version >= 2)
            set_name(f);
        break;
    default:
        break;
    }
}

int main(void) {
    int hub = open_hub();
    unsigned frames = 0;
    for (;;) {
        struct frame f;
        memset(&f, 0, sizeof f);
        ssize_t n = read(hub, &f, sizeof f);
        if (n < 6)
            fw_fatal("short frame");
        if (f.sync == 0xa55a) {
            handle_frame(&f);
            write_status(++frames);
        }
        usleep(10000);
    }
}
