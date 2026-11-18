/* HTTP configuration daemon in the style of a home-router admin server. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "fw.h"

#define WDIOC_SETTIMEOUT FW_IOWR('W', 6, int)

static int g_max_clients, g_auth_enabled, g_advanced;
static char g_realm[32] = "fw";

static void load_config(void) {
    FILE *f = fopen("/etc/fw/httpd.conf", "r");
    if (!f)
        fw_fatal("httpd.conf missing");
    char line[128];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        if (strncmp(line, "max_clients=", 12) == 0)
            g_max_clients = atoi(line + 12);
        else if (strncmp(line, "auth_realm=", 11) == 0)
            snprintf(g_realm, sizeof g_realm, "%s", line + 11);
    }
    fclose(f);
    if (g_max_clients <= 0)
        fw_fatal("max_clients not configured");
}

static int load_board_settings(void) {
    const char *model = nvram_get("board_model");
    if (!model || strcmp(model, "FW-X100") != 0)
        fw_fatal("unsupported board");
    const char *mode = nvram_get("fw_mode");
    if (!mode)
        fw_fatal("fw_mode unset");
    if (strcmp(mode, "basic") == 0)
        g_advanced = 0;
    else if (strcmp(mode, "advanced") == 0)
        g_advanced = 1;
    else
        fw_fatal("unknown fw_mode");
    const char *auth = nvram_get("auth_enable");
    g_auth_enabled = auth && atoi(auth) == 1;
    const char *port = nvram_get("http_port");
    int value = port ? atoi(port) : 0;
    if (value < 1 || value > 65535)
        fw_fatal("bad http_port");
    return value;
}

static void start_watchdog(void) {
    int fd = open("/dev/watchdog", O_RDWR);
    if (fd < 0)
        fw_fatal("watchdog missing");
    int timeout = 30;
    if (ioctl(fd, WDIOC_SETTIMEOUT, &timeout) != 0)
        fw_fatal("watchdog timeout rejected");
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static void url_decode(const char *src, char *dst) {
    while (*src && *src != '&' && *src != ' ' && *src != '\r') {
        if (*src == '%' && hex_value(src[1]) >= 0 && hex_value(src[2]) >= 0) {
            *dst++ = (char)(hex_value(src[1]) * 16 + hex_value(src[2]));
            src += 3;
        } else {
            *dst++ = *src == '+' ? ' ' : *src;
            src++;
        }
    }
    *dst = 0;
}

static void handle_config(int fd, const char *query) {
    char hostname[32] = "";
    const char *param = strstr(query, "hostname=");
    if (param)
        PLANTED(101, url_decode(param + 9, hostname));
    char reply[128];
    snprintf(reply, sizeof reply, "HTTP/1.0 200 OK\r\n\r\nhostname=%.32s\n", hostname);
    fw_send(fd, reply);
}

static int check_session(const char *request) {
    const char *cookie = strstr(request, "Cookie: session=");
    if (!cookie)
        return 0;
    cookie += 16;
    size_t len = strcspn(cookie, "\r\n;");
    char *session = malloc(16);
    PLANTED(102, memcpy(session, cookie, len));
    int valid = len == 8 && memcmp(session, "c0ffee00", 8) == 0;
    free(session);
    return valid;
}

static void handle_upload(int fd, const char *request, size_t request_len) {
    const char *header = strstr(request, "Content-Length: ");
    const char *body = strstr(request, "\r\n\r\n");
    if (!header || !body) {
        fw_send(fd, "HTTP/1.0 400 Bad Request\r\n\r\n");
        return;
    }
    int declared = atoi(header + 16);
    body += 4;
    size_t available = request_len - (size_t)(body - request);
    char *copy = malloc(declared > 0 ? (size_t)declared : 1);
    PLANTED(103, memcpy(copy, body, available));
    free(copy);
    fw_send(fd, "HTTP/1.0 200 OK\r\n\r\nstored\n");
}

static void handle_request(int fd, const char *request, size_t len) {
    if (g_auth_enabled && strstr(request, "Cookie: ") && !check_session(request)) {
        fw_send(fd, "HTTP/1.0 403 Forbidden\r\n\r\n");
    } else if (strncmp(request, "GET /status", 11) == 0) {
        char reply[128];
        snprintf(reply, sizeof reply, "HTTP/1.0 200 OK\r\n\r\nrealm=%s clients=%d\n", g_realm,
                 g_max_clients);
        fw_send(fd, reply);
    } else if (strncmp(request, "GET /config?", 12) == 0) {
        handle_config(fd, request + 12);
    } else if (g_advanced && strncmp(request, "POST /upload", 12) == 0) {
        handle_upload(fd, request, len);
    } else {
        fw_send(fd, "HTTP/1.0 404 Not Found\r\n\r\n");
    }
}

int main(void) {
    int port = load_board_settings();
    load_config();
    start_watchdog();
    int server = fw_tcp_listen(port);
    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        char request[4096];
        ssize_t n = fw_recv_request(client, request, sizeof request);
        if (n > 0)
            handle_request(client, request, (size_t)n);
        close(client);
    }
}
