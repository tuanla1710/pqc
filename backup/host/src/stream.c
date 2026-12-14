#define _POSIX_C_SOURCE 200809L

#include "pqc_stream.h"
#include "pqc_net.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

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

static int read_byte(int fd, const struct timespec *deadline, uint8_t *out)
{
    for (;;) {
        struct pollfd pfd;
        int wait_ms = remaining_ms(deadline);
        int pr;
        ssize_t n;

        if (wait_ms == 0) {
            return PQC_ERR_TIMEOUT;
        }
        pfd.fd = fd;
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
        n = read(fd, out, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return PQC_ERR_CHANNEL;
        }
        if (n == 0) {
            return PQC_ERR_CHANNEL;
        }
        return PQC_OK;
    }
}

int pqc_stream_send(int fd, const pqc_pipe *pipe)
{
    uint8_t frame[1u + PQC_CHANNEL_CAP];

    if (fd < 0 || pipe == NULL) {
        return PQC_ERR_ARG;
    }
    if (pipe->len < PQC_FRAME_HDR_LEN || pipe->len > PQC_CHANNEL_CAP) {
        return PQC_ERR_SIZE;
    }
    frame[0] = PQC_STREAM_MARK;
    memcpy(frame + 1, pipe->buf, pipe->len);
    return pqc_net_write_all(fd, frame, 1u + pipe->len);
}

int pqc_stream_recv(int fd, pqc_pipe *pipe, int timeout_ms)
{
    struct timespec deadline;
    uint8_t header[PQC_FRAME_HDR_LEN];
    size_t payload_len;
    size_t got;
    int rc;

    if (fd < 0 || pipe == NULL || timeout_ms < 0) {
        return PQC_ERR_ARG;
    }
    pipe->len = 0;
    deadline_from_now(&deadline, timeout_ms);

    for (;;) {
        uint8_t mark = 0;

        rc = read_byte(fd, &deadline, &mark);
        if (rc != PQC_OK) {
            return rc;
        }
        if (mark != PQC_STREAM_MARK) {
            continue;
        }
        for (got = 0; got < PQC_FRAME_HDR_LEN; got++) {
            rc = read_byte(fd, &deadline, &header[got]);
            if (rc != PQC_OK) {
                return rc;
            }
        }
        payload_len = ((size_t)header[1] << 8) | (size_t)header[2];
        if (payload_len > PQC_OFFER_LEN ||
            PQC_FRAME_HDR_LEN + payload_len > PQC_CHANNEL_CAP) {
            continue;
        }
        memcpy(pipe->buf, header, PQC_FRAME_HDR_LEN);
        for (got = 0; got < payload_len; got++) {
            rc = read_byte(fd, &deadline, &pipe->buf[PQC_FRAME_HDR_LEN + got]);
            if (rc != PQC_OK) {
                pipe->len = 0;
                return rc;
            }
        }
        pipe->len = PQC_FRAME_HDR_LEN + payload_len;
        return PQC_OK;
    }
}
