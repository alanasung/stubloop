#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "fw.h"

void fw_fatal(const char *message) {
    fprintf(stderr, "fatal: %s\n", message);
    exit(1);
}

int fw_tcp_listen(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        fw_fatal("socket");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(fd, 8) != 0)
        fw_fatal("bind/listen");
    return fd;
}

ssize_t fw_recv_request(int fd, char *buf, size_t cap) {
    ssize_t n = recv(fd, buf, cap - 1, 0);
    buf[n > 0 ? n : 0] = 0;
    return n;
}

volatile unsigned char fw_consume_sink;

void fw_consume(const void *data, size_t len) {
    const unsigned char *bytes = data;
    for (size_t i = 0; i < len; i++)
        fw_consume_sink = bytes[i];
}

void fw_send(int fd, const char *text) {
    if (send(fd, text, strlen(text), 0) < 0)
        perror("send");
}
