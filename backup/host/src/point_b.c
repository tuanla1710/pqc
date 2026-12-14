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

static int payload_ok(const uint8_t *plain, size_t plain_len)
{
    uint8_t key[PQC_AES_KEY_LEN];
    int rc;

    if (plain_len == 10u && memcmp(plain, "temp=23.5C", 10) == 0) {
        return PQC_OK;
    }
    if (plain_len != PQC_AES_HEX_LEN) {
        return PQC_ERR_PROTO;
    }
    if (memcmp(plain, pqc_example_aes_hex, PQC_AES_HEX_LEN) != 0) {
        return PQC_ERR_PROTO;
    }
    rc = pqc_hex_decode(plain, plain_len, key, sizeof(key));
    if (rc != PQC_OK) {
        return rc;
    }
    if (memcmp(key, pqc_example_aes_key, PQC_AES_KEY_LEN) != 0) {
        pqc_cleanse(key, sizeof(key));
        return PQC_ERR_PROTO;
    }
    pqc_cleanse(key, sizeof(key));
    return PQC_OK;
}

static int run_session(int fd, pqc_identity *identity, int replay, int reject_data,
                       int *decap_ok)
{
    pqc_point_b point;
    pqc_pipe rx;
    pqc_pipe tx;
    pqc_work work;
    uint8_t plain[PQC_MAX_PLAIN];
    size_t plain_len = 0;
    int rc;

    *decap_ok = 0;
    memset(&point, 0, sizeof(point));
    memset(&rx, 0, sizeof(rx));
    memset(&tx, 0, sizeof(tx));
    rc = pqc_point_b_init(&point, identity);
    if (rc != PQC_OK) {
        return rc;
    }

    rc = pqc_stream_recv(fd, &rx, PQC_IO_TIMEOUT_MS);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = pqc_point_b_on_hello(&point, &rx, &tx, &work);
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
    rc = pqc_point_b_on_accept(&point, &rx, &work);
    if (rc != PQC_OK) {
        goto out;
    }
    *decap_ok = 1;

    rc = pqc_stream_recv(fd, &rx, PQC_IO_TIMEOUT_MS);
    if (rc != PQC_OK) {
        goto out;
    }
    rc = pqc_point_b_recv_data(&point, &rx, plain, sizeof(plain), &plain_len);
    if (rc != PQC_OK) {
        goto out;
    }
    if (!reject_data) {
        rc = payload_ok(plain, plain_len);
        if (rc != PQC_OK) {
            goto out;
        }
        rc = pqc_point_b_send_data(&point, &tx, &work, (const uint8_t *)"ack", 3u);
        if (rc != PQC_OK) {
            goto out;
        }
        rc = flush_pipe(fd, &tx);
        if (rc != PQC_OK) {
            goto out;
        }
    }

    if (replay) {
        plain_len = 0;
        rc = pqc_stream_recv(fd, &rx, PQC_IO_TIMEOUT_MS);
        if (rc != PQC_OK) {
            goto out;
        }
        rc = pqc_point_b_recv_data(&point, &rx, plain, sizeof(plain), &plain_len);
    }

out:
    pqc_point_b_reset(&point);
    pqc_cleanse(&work, sizeof(work));
    pqc_cleanse(plain, sizeof(plain));
    return rc;
}

static int write_pub(const char *path, const uint8_t *pub, size_t len)
{
    FILE *fp;
    size_t n;

    fp = fopen(path, "wb");
    if (fp == NULL) {
        return PQC_ERR_CHANNEL;
    }
    n = fwrite(pub, 1, len, fp);
    if (fclose(fp) != 0 || n != len) {
        return PQC_ERR_CHANNEL;
    }
    return PQC_OK;
}

static int write_result(const char *path, int decap_ok)
{
    FILE *fp;

    if (path == NULL) {
        return PQC_OK;
    }
    fp = fopen(path, "w");
    if (fp == NULL) {
        return PQC_ERR_CHANNEL;
    }
    fprintf(fp, "decap=%s\n", decap_ok ? "ok" : "no");
    if (fclose(fp) != 0) {
        return PQC_ERR_CHANNEL;
    }
    return PQC_OK;
}

int main(int argc, char **argv)
{
    const char *pub_path = NULL;
    const char *result_path = NULL;
    const char *mode = "ack";
    pqc_identity *identity = NULL;
    uint8_t pub[PQC_DSA_PUB_LEN];
    size_t pub_len = sizeof(pub);
    int listen_fd = -1;
    int conn = -1;
    int port = 0;
    int replay = 0;
    int reject_data = 0;
    int decap_ok = 0;
    int i;
    int rc;

    signal(SIGPIPE, SIG_IGN);
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pub-out") == 0 && i + 1 < argc) {
            pub_path = argv[++i];
        } else if (strcmp(argv[i], "--result") == 0 && i + 1 < argc) {
            result_path = argv[++i];
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else {
            fprintf(stderr, "point_b: unknown argument\n");
            return PQC_ERR_ARG;
        }
    }
    if (pub_path == NULL) {
        fprintf(stderr, "point_b: need --pub-out\n");
        return PQC_ERR_ARG;
    }
    if (strcmp(mode, "ack") == 0) {
        replay = 0;
    } else if (strcmp(mode, "replay") == 0) {
        replay = 1;
    } else if (strcmp(mode, "reject-data") == 0) {
        reject_data = 1;
    } else {
        fprintf(stderr, "point_b: --mode is ack, replay, or reject-data\n");
        return PQC_ERR_ARG;
    }

    rc = pqc_identity_generate(&identity);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_identity_export_pub(identity, pub, &pub_len);
    if (rc != PQC_OK) {
        pqc_identity_free(identity);
        return rc;
    }
    rc = write_pub(pub_path, pub, pub_len);
    pqc_cleanse(pub, sizeof(pub));
    if (rc != PQC_OK) {
        pqc_identity_free(identity);
        fprintf(stderr, "point_b: cannot write public key\n");
        return rc;
    }
    rc = pqc_net_listen(&listen_fd, &port);
    if (rc != PQC_OK) {
        pqc_identity_free(identity);
        return rc;
    }
    printf("PORT %d\n", port);
    fflush(stdout);

    rc = pqc_net_accept(listen_fd, 5000, &conn);
    close(listen_fd);
    if (rc != PQC_OK) {
        pqc_identity_free(identity);
        write_result(result_path, 0);
        fprintf(stderr, "point_b: accept failed\n");
        return rc;
    }
    rc = run_session(conn, identity, replay, reject_data, &decap_ok);
    close(conn);
    pqc_identity_free(identity);
    if (write_result(result_path, decap_ok) != PQC_OK && rc == PQC_OK) {
        rc = PQC_ERR_CHANNEL;
    }
    return rc;
}
