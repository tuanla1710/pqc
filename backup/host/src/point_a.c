#define _POSIX_C_SOURCE 200809L

#include "pqc_endpoint.h"
#include "pqc_example.h"
#include "pqc_net.h"
#include "pqc_stream.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int flush_pipe(int fd, pqc_pipe *pipe)
{
    int rc;

    if (pipe->len == 0) {
        return PQC_OK;
    }
    rc = pqc_stream_send(fd, pipe);
    pqc_pipe_consume(pipe);
    return rc;
}

static int run_session(int fd, const uint8_t *peer_pub, size_t peer_len, int send_hex)
{
    pqc_point_a point;
    pqc_pipe rx;
    pqc_pipe tx;
    pqc_work work;
    uint8_t plain[PQC_AES_HEX_LEN];
    size_t plain_len = 0;
    const uint8_t *msg;
    size_t msg_len;
    int rc;

    memset(&rx, 0, sizeof(rx));
    memset(&tx, 0, sizeof(tx));
    memset(&point, 0, sizeof(point));
    rc = pqc_point_a_init(&point, peer_pub, peer_len);
    if (rc != PQC_OK) {
        return rc;
    }

    rc = pqc_point_a_send_hello(&point, &tx);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = flush_pipe(fd, &tx);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = pqc_stream_recv(fd, &rx, PQC_IO_TIMEOUT_MS);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = pqc_point_a_on_offer(&point, &rx, &tx, &work);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = flush_pipe(fd, &tx);
    if (rc != PQC_OK) {
        goto out;
    }

    if (send_hex) {
        msg = (const uint8_t *)pqc_example_aes_hex;
        msg_len = PQC_AES_HEX_LEN;
    } else {
        msg = (const uint8_t *)"temp=23.5C";
        msg_len = 10u;
    }
    rc = pqc_point_a_send_data(&point, &tx, &work, msg, msg_len);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = flush_pipe(fd, &tx);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = pqc_stream_recv(fd, &rx, PQC_IO_TIMEOUT_MS);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = pqc_point_a_recv_data(&point, &rx, plain, sizeof(plain), &plain_len);
    if (rc != PQC_OK) {
        goto out;
    }
    if (plain_len != 3u || memcmp(plain, "ack", 3) != 0) {
        rc = PQC_ERR_PROTO;
    }

out:
    pqc_point_a_reset(&point);
    pqc_cleanse(&work, sizeof(work));
    pqc_cleanse(plain, sizeof(plain));
    return rc;
}

static int read_pub(const char *path, uint8_t *pub, size_t len)
{
    FILE *fp;
    size_t n;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        return PQC_ERR_CHANNEL;
    }
    n = fread(pub, 1, len, fp);
    fclose(fp);
    if (n != len) {
        return PQC_ERR_SIZE;
    }
    return PQC_OK;
}

static int arg_port(const char *text, int *port)
{
    char *end = NULL;
    long value;

    value = strtol(text, &end, 10);
    if (end == text || *end != '\0' || value < 1L || value > 65535L) {
        return PQC_ERR_ARG;
    }
    *port = (int)value;
    return PQC_OK;
}

int main(int argc, char **argv)
{
    const char *pub_path = NULL;
    const char *send_name = NULL;
    uint8_t peer_pub[PQC_DSA_PUB_LEN];
    int port = 0;
    int fd = -1;
    int send_hex = 0;
    int i;
    int rc;

    signal(SIGPIPE, SIG_IGN);
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            if (arg_port(argv[++i], &port) != PQC_OK) {
                return PQC_ERR_ARG;
            }
        } else if (strcmp(argv[i], "--peer-pub") == 0 && i + 1 < argc) {
            pub_path = argv[++i];
        } else if (strcmp(argv[i], "--send") == 0 && i + 1 < argc) {
            send_name = argv[++i];
        } else {
            fprintf(stderr, "point_a: unknown argument\n");
            return PQC_ERR_ARG;
        }
    }
    if (port == 0 || pub_path == NULL || send_name == NULL) {
        fprintf(stderr, "point_a: need --port, --peer-pub, and --send\n");
        return PQC_ERR_ARG;
    }
    if (strcmp(send_name, "hex") == 0) {
        send_hex = 1;
    } else if (strcmp(send_name, "temp") != 0) {
        fprintf(stderr, "point_a: --send is temp or hex\n");
        return PQC_ERR_ARG;
    }

    rc = read_pub(pub_path, peer_pub, sizeof(peer_pub));
    if (rc != PQC_OK) {
        fprintf(stderr, "point_a: cannot read peer public key\n");
        return rc;
    }
    rc = pqc_net_connect(port, &fd);
    if (rc != PQC_OK) {
        fprintf(stderr, "point_a: connect failed\n");
        return rc;
    }
    rc = run_session(fd, peer_pub, sizeof(peer_pub), send_hex);
    close(fd);
    pqc_cleanse(peer_pub, sizeof(peer_pub));
    return rc;
}
