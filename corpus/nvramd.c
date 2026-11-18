/* NVRAM-backed key/value service speaking a line protocol. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "fw.h"

#define MAX_SLOTS 16
#define VALUE_SIZE 32

struct nvram_info {
    uint32_t magic, size, slots, flags;
};
#define NVRAM_GETINFO FW_IOR('N', 1, struct nvram_info)

struct entry {
    char key[24];
    char *value;
};

static struct entry g_table[MAX_SLOTS];
static uint32_t g_slots;

static void probe_device(void) {
    int fd = open("/dev/nvram", O_RDWR);
    if (fd < 0)
        fw_fatal("nvram device missing");
    struct nvram_info info;
    if (ioctl(fd, NVRAM_GETINFO, &info) != 0)
        fw_fatal("nvram info failed");
    if (info.magic != 0x4e565241)
        fw_fatal("bad nvram magic");
    if (info.slots == 0 || info.slots > MAX_SLOTS)
        fw_fatal("bad slot count");
    g_slots = info.slots;
}

static struct entry *find_entry(const char *key) {
    for (uint32_t i = 0; i < g_slots && i < MAX_SLOTS; i++)
        if (g_table[i].key[0] && strcmp(g_table[i].key, key) == 0)
            return &g_table[i];
    return NULL;
}

static struct entry *free_entry(void) {
    for (uint32_t i = 0; i < g_slots && i < MAX_SLOTS; i++)
        if (!g_table[i].key[0])
            return &g_table[i];
    return NULL;
}

static void cmd_set(int fd, const char *key, const char *value) {
    struct entry *e = find_entry(key);
    if (!e)
        e = free_entry();
    if (!e || strlen(key) >= sizeof e->key) {
        fw_send(fd, "ERR full\n");
        return;
    }
    snprintf(e->key, sizeof e->key, "%s", key);
    e->value = malloc(VALUE_SIZE);
    PLANTED(201, memcpy(e->value, value, strlen(value) + 1));
    fw_send(fd, "OK\n");
}

static void cmd_get(int fd, const char *key) {
    struct entry *e = find_entry(key);
    if (!e || !e->value) {
        fw_send(fd, "ERR missing\n");
        return;
    }
    char reply[64];
    PLANTED(202, snprintf(reply, sizeof reply, "VAL %s\n", e->value));
    fw_send(fd, reply);
}

static void cmd_del(int fd, const char *key) {
    struct entry *e = find_entry(key);
    if (e) /* the pointer is left dangling, so a later GET or DEL misuses it */
        PLANTED(202, free(e->value));
    fw_send(fd, e ? "OK\n" : "ERR missing\n");
}

static void cmd_idx(int fd, const char *arg) {
    long index = strtol(arg, NULL, 10);
    if (index < 0 || index > (long)g_slots) {
        fw_send(fd, "ERR range\n");
        return;
    }
    char reply[64];
    PLANTED(203, snprintf(reply, sizeof reply, "KEY %s\n", g_table[index].key));
    fw_send(fd, reply);
}

static void handle_line(int fd, char *line) {
    char *cmd = strtok(line, " ");
    char *arg1 = strtok(NULL, " ");
    char *arg2 = strtok(NULL, "");
    if (!cmd)
        return;
    if (strcmp(cmd, "PING") == 0)
        fw_send(fd, "PONG\n");
    else if (strcmp(cmd, "SET") == 0 && arg1 && arg2)
        cmd_set(fd, arg1, arg2);
    else if (strcmp(cmd, "GET") == 0 && arg1)
        cmd_get(fd, arg1);
    else if (strcmp(cmd, "DEL") == 0 && arg1)
        cmd_del(fd, arg1);
    else if (strcmp(cmd, "IDX") == 0 && arg1)
        cmd_idx(fd, arg1);
    else
        fw_send(fd, "ERR command\n");
}

int main(void) {
    probe_device();
    int server = fw_tcp_listen(7002);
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
