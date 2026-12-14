#define _GNU_SOURCE

#include "pqc_net.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

static int set_nodelay(int fd)
{
    int one = 1;

    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0) {
        return PQC_ERR_CHANNEL;
    }
    return PQC_OK;
}

static int remaining_ms(const struct timespec *deadline)
{
    struct timespec now;
    long long ms;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    ms = (long long)(deadline->tv_sec - now.tv_sec) * 1000LL;
    ms += (long long)(deadline->tv_nsec - now.tv_nsec) / 1000000LL;
    if (ms < 0) {
        return 0;
    }
    if (ms > 60000LL) {
        return 60000;
    }
    return (int)ms;
}

static void deadline_from_now(struct timespec *deadline, int timeout_ms)
{
    clock_gettime(CLOCK_MONOTONIC, deadline);
    deadline->tv_sec += timeout_ms / 1000;
    deadline->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec += 1;
        deadline->tv_nsec -= 1000000000L;
    }
}

int pqc_net_write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;

    if (fd < 0 || (len > 0 && buf == NULL)) {
        return PQC_ERR_ARG;
    }
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return PQC_ERR_CHANNEL;
        }
        if (n == 0) {
            return PQC_ERR_CHANNEL;
        }
        off += (size_t)n;
    }
    return PQC_OK;
}

int pqc_net_listen(int *fd, int *port)
{
    int sock;
    struct sockaddr_in addr;
    socklen_t slen = sizeof(addr);

    if (fd == NULL || port == NULL) {
        return PQC_ERR_ARG;
    }
    sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        return PQC_ERR_CHANNEL;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(sock, 1) != 0 ||
        getsockname(sock, (struct sockaddr *)&addr, &slen) != 0) {
        close(sock);
        return PQC_ERR_CHANNEL;
    }
    if (set_nodelay(sock) != PQC_OK) {
        close(sock);
        return PQC_ERR_CHANNEL;
    }
    *fd = sock;
    *port = (int)ntohs(addr.sin_port);
    return PQC_OK;
}

int pqc_net_accept(int listen_fd, int timeout_ms, int *conn)
{
    struct timespec deadline;
    struct sockaddr_in addr;
    socklen_t slen = sizeof(addr);

    if (listen_fd < 0 || conn == NULL || timeout_ms < 0) {
        return PQC_ERR_ARG;
    }
    deadline_from_now(&deadline, timeout_ms);
    for (;;) {
        struct pollfd pfd;
        int wait_ms = remaining_ms(&deadline);
        int pr;
        int sock;

        if (wait_ms == 0) {
            return PQC_ERR_TIMEOUT;
        }
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return PQC_ERR_CHANNEL;
        }
        if (pr == 0) {
            return PQC_ERR_TIMEOUT;
        }
        sock = accept4(listen_fd, (struct sockaddr *)&addr, &slen, SOCK_CLOEXEC);
        if (sock < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return PQC_ERR_CHANNEL;
        }
        if (set_nodelay(sock) != PQC_OK) {
            close(sock);
            return PQC_ERR_CHANNEL;
        }
        *conn = sock;
        return PQC_OK;
    }
}

int pqc_net_connect(int port, int *fd)
{
    int attempt;

    if (fd == NULL || port < 1 || port > 65535) {
        return PQC_ERR_ARG;
    }
    for (attempt = 0; attempt < 50; attempt++) {
        int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in addr;
        struct timespec pause;

        if (sock < 0) {
            return PQC_ERR_CHANNEL;
        }
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((uint16_t)port);
        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            if (set_nodelay(sock) != PQC_OK) {
                close(sock);
                return PQC_ERR_CHANNEL;
            }
            *fd = sock;
            return PQC_OK;
        }
        close(sock);
        pause.tv_sec = 0;
        pause.tv_nsec = 20000000L;
        nanosleep(&pause, NULL);
    }
    return PQC_ERR_CHANNEL;
}
