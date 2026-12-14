#define _POSIX_C_SOURCE 200809L

#include "pqc_crypto.h"
#include "pqc_example.h"
#include "pqc_net.h"
#include "pqc_stream.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/wait.h>

enum action {
    ACT_PASS = 0,
    ACT_FLIP_LAST,
    ACT_FLIP_AT,
    ACT_TRUNCATE,
    ACT_DUPLICATE,
    ACT_WIRETAP
};

struct policy {
    int from_a;
    unsigned nth;
    enum action act;
    size_t index;
};

struct scenario {
    const char *name;
    const char *send_name;
    const char *mode;
    int wrong_pub;
    struct policy policy;
    int want_a;
    int want_b;
    int want_decap;
};

struct side {
    int fd;
    uint8_t buf[2u * (1u + PQC_CHANNEL_CAP)];
    size_t len;
    unsigned frames;
    int eof;
};

static long long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;
}

static int exe_dir(char *dir, size_t cap)
{
    char path[4096];
    ssize_t n;
    char *slash;

    n = readlink("/proc/self/exe", path, sizeof(path) - 1u);
    if (n < 0) {
        return -1;
    }
    path[n] = '\0';
    slash = strrchr(path, '/');
    if (slash == NULL || (size_t)(slash - path) + 1u > cap) {
        return -1;
    }
    memcpy(dir, path, (size_t)(slash - path));
    dir[slash - path] = '\0';
    return 0;
}

static int span_contains(const uint8_t *hay, size_t hay_len,
                         const uint8_t *needle, size_t needle_len)
{
    size_t i;

    if (hay == NULL || needle == NULL || needle_len == 0 || hay_len < needle_len) {
        return 0;
    }
    for (i = 0; i <= hay_len - needle_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int check_named(const char *name, int got, int want)
{
    if (got == want) {
        printf("  PASS  %s\n", name);
        return 0;
    }
    printf("  FAIL  %s (got %d, wanted %d)\n", name, got, want);
    return 1;
}

static void wiretap_frame(uint8_t *frame, size_t frame_len, int *failures)
{
    size_t payload_len;
    size_t n;
    const uint8_t *payload;
    const uint8_t *ct;
    const uint8_t *tag;
    uint8_t aad[5];
    uint8_t key[PQC_AEAD_KEY_LEN];
    uint8_t iv[PQC_AEAD_IV_LEN];
    uint8_t plain[PQC_AES_HEX_LEN];
    int rc;

    if (frame_len < 8u || frame[0] != PQC_STREAM_MARK) {
        printf("  FAIL  wire frame is too short\n");
        *failures += 1;
        return;
    }
    payload_len = ((size_t)frame[2] << 8) | (size_t)frame[3];
    if (payload_len > frame_len - 4u) {
        printf("  FAIL  wire frame length\n");
        *failures += 1;
        return;
    }
    payload = frame + 4;
    n = ((size_t)payload[2] << 8) | (size_t)payload[3];
    if (n != PQC_AES_HEX_LEN || payload_len != 4u + n + PQC_AEAD_TAG_LEN) {
        printf("  FAIL  wire data length\n");
        *failures += 1;
        return;
    }
    if (span_contains(frame, frame_len, (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN)) {
        printf("  FAIL  hex key string is visible on the wire\n");
        *failures += 1;
    } else {
        printf("  PASS  hex key string is absent from the frame\n");
    }
    if (span_contains(frame, frame_len, pqc_example_aes_key, PQC_AES_KEY_LEN)) {
        printf("  FAIL  raw key bytes are visible on the wire\n");
        *failures += 1;
    } else {
        printf("  PASS  raw key bytes are absent from the frame\n");
    }

    ct = payload + PQC_DATA_HDR_LEN;
    tag = ct + n;
    aad[0] = PQC_MSG_DATA;
    aad[1] = payload[0];
    aad[2] = payload[1];
    aad[3] = payload[2];
    aad[4] = payload[3];
    memset(key, 0, sizeof(key));
    memset(iv, 0, sizeof(iv));
    memset(plain, 0, sizeof(plain));
    rc = pqc_aead_open(key, iv, aad, sizeof(aad), ct, n, tag, plain);
    *failures += check_named("all-zero key cannot open the record", rc, PQC_ERR_TAG);
    if (memcmp(plain, pqc_example_aes_hex, PQC_AES_HEX_LEN) == 0) {
        printf("  FAIL  guessed decrypt produced the key\n");
        *failures += 1;
    } else {
        printf("  PASS  guessed decrypt did not produce the key\n");
    }
    pqc_cleanse(plain, sizeof(plain));
    if (8u < frame_len) {
        frame[8] = (uint8_t)(frame[8] ^ 0x01u);
    }
}

static int take_frame(struct side *src, uint8_t *frame, size_t *frame_len)
{
    size_t payload;
    size_t total;

    while (src->len > 0 && src->buf[0] != PQC_STREAM_MARK) {
        memmove(src->buf, src->buf + 1, src->len - 1u);
        src->len -= 1u;
    }
    if (src->len < 4u) {
        return 0;
    }
    payload = ((size_t)src->buf[2] << 8) | (size_t)src->buf[3];
    if (payload > PQC_OFFER_LEN) {
        memmove(src->buf, src->buf + 1, src->len - 1u);
        src->len -= 1u;
        return take_frame(src, frame, frame_len);
    }
    total = 4u + payload;
    if (src->len < total) {
        return 0;
    }
    memcpy(frame, src->buf, total);
    memmove(src->buf, src->buf + total, src->len - total);
    src->len -= total;
    *frame_len = total;
    return 1;
}

static void apply_policy(struct side *src, int from_a, const struct policy *policy,
                         uint8_t *frame, size_t frame_len, int *wire_fail)
{
    src->frames += 1u;
    if (policy->from_a != from_a || policy->nth != src->frames) {
        return;
    }
    if (policy->act == ACT_FLIP_LAST && frame_len > 0) {
        frame[frame_len - 1u] = (uint8_t)(frame[frame_len - 1u] ^ 0x01u);
    } else if (policy->act == ACT_FLIP_AT && policy->index < frame_len) {
        frame[policy->index] = (uint8_t)(frame[policy->index] ^ 0x01u);
    } else if (policy->act == ACT_WIRETAP) {
        wiretap_frame(frame, frame_len, wire_fail);
    }
}

static int relay(int a_fd, int b_fd, const struct policy *policy, int *wire_fail)
{
    struct side a;
    struct side b;
    long long start = now_ms();
    uint8_t frame[1u + PQC_CHANNEL_CAP];

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.fd = a_fd;
    b.fd = b_fd;
    *wire_fail = 0;

    while (now_ms() - start < 5000LL) {
        struct pollfd pfds[2];
        int nfd = 0;
        int pr;

        if (a.eof && b.eof) {
            break;
        }
        if (!a.eof) {
            pfds[nfd].fd = a.fd;
            pfds[nfd].events = POLLIN;
            nfd++;
        }
        if (!b.eof) {
            pfds[nfd].fd = b.fd;
            pfds[nfd].events = POLLIN;
            nfd++;
        }
        if (nfd == 0) {
            break;
        }
        pr = poll(pfds, (nfds_t)nfd, 100);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return PQC_ERR_CHANNEL;
        }
        for (pr = 0; pr < nfd; pr++) {
            struct side *src = (pfds[pr].fd == a.fd) ? &a : &b;
            struct side *dst = (src == &a) ? &b : &a;
            int from_a = (src == &a);
            ssize_t n;

            if ((pfds[pr].revents & POLLIN) == 0) {
                if ((pfds[pr].revents & (POLLERR | POLLHUP)) != 0) {
                    src->eof = 1;
                }
                continue;
            }
            if (src->len >= sizeof(src->buf)) {
                return PQC_ERR_SIZE;
            }
            n = read(src->fd, src->buf + src->len, sizeof(src->buf) - src->len);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                src->eof = 1;
                continue;
            }
            if (n == 0) {
                src->eof = 1;
                continue;
            }
            src->len += (size_t)n;
            {
                size_t flen = 0;

                while (take_frame(src, frame, &flen)) {
                    size_t send_len = flen;

                    apply_policy(src, from_a, policy, frame, flen, wire_fail);
                    if (policy->from_a == from_a && policy->nth == src->frames &&
                        policy->act == ACT_TRUNCATE) {
                        send_len = flen / 2u;
                    }
                    if (send_len > 0 &&
                        pqc_net_write_all(dst->fd, frame, send_len) != PQC_OK) {
                        dst->eof = 1;
                    }
                    if (policy->from_a == from_a && policy->nth == src->frames &&
                        policy->act == ACT_DUPLICATE &&
                        pqc_net_write_all(dst->fd, frame, flen) != PQC_OK) {
                        dst->eof = 1;
                    }
                }
            }
        }
    }
    return PQC_OK;
}

static pid_t spawn_child(const char *bin, char *const args[], int stdout_fd)
{
    pid_t pid = fork();
    int fd;

    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        if (stdout_fd >= 0 && dup2(stdout_fd, STDOUT_FILENO) < 0) {
            _exit(127);
        }
        for (fd = 3; fd < 256; fd++) {
            close(fd);
        }
        execv(bin, args);
        _exit(127);
    }
    return pid;
}

static int read_port_line(int fd, int *port)
{
    char buf[64];
    size_t len = 0;
    long long start = now_ms();

    while (now_ms() - start < 3000LL && len + 1u < sizeof(buf)) {
        struct pollfd pfd;
        ssize_t n;
        char *nl;

        pfd.fd = fd;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 100) <= 0) {
            continue;
        }
        n = read(fd, buf + len, sizeof(buf) - 1u - len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        len += (size_t)n;
        buf[len] = '\0';
        nl = strchr(buf, '\n');
        if (nl != NULL) {
            int value = 0;

            if (sscanf(buf, "PORT %d", &value) == 1 && value > 0 && value <= 65535) {
                *port = value;
                return 0;
            }
            return -1;
        }
    }
    return -1;
}

static int wait_code(pid_t pid, int *code)
{
    long long start = now_ms();

    for (;;) {
        int status = 0;
        pid_t got = waitpid(pid, &status, WNOHANG);

        if (got == pid) {
            if (WIFEXITED(status)) {
                *code = WEXITSTATUS(status);
                return 0;
            }
            *code = -1;
            return -1;
        }
        if (now_ms() - start > 2000LL) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            *code = -1;
            return -1;
        }
        {
            struct timespec pause;

            pause.tv_sec = 0;
            pause.tv_nsec = 20000000L;
            nanosleep(&pause, NULL);
        }
    }
}

static int make_temp(char *pattern)
{
    int fd = mkstemp(pattern);

    if (fd < 0) {
        return -1;
    }
    close(fd);
    return 0;
}

static int write_other_pub(const char *path)
{
    pqc_identity *identity = NULL;
    uint8_t pub[PQC_DSA_PUB_LEN];
    size_t pub_len = sizeof(pub);
    FILE *fp;
    int rc;

    rc = pqc_identity_generate(&identity);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_identity_export_pub(identity, pub, &pub_len);
    pqc_identity_free(identity);
    if (rc != PQC_OK) {
        return rc;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return PQC_ERR_CHANNEL;
    }
    if (fwrite(pub, 1, pub_len, fp) != pub_len || fclose(fp) != 0) {
        return PQC_ERR_CHANNEL;
    }
    pqc_cleanse(pub, sizeof(pub));
    return PQC_OK;
}

static int result_decap(const char *path, int *decap_ok)
{
    FILE *fp;
    char buf[32];

    *decap_ok = 0;
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }
    if (fgets(buf, (int)sizeof(buf), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    if (strcmp(buf, "decap=ok\n") == 0) {
        *decap_ok = 1;
    }
    return 0;
}

static int run_scenario(const char *dir, const struct scenario *sc)
{
    char pub_b[] = "/tmp/pqc-b-XXXXXX";
    char pub_used[] = "/tmp/pqc-a-XXXXXX";
    char result[] = "/tmp/pqc-r-XXXXXX";
    char bin_a[4200];
    char bin_b[4200];
    char port_text[16];
    int pipefd[2] = {-1, -1};
    int listen_fd = -1;
    int relay_port = 0;
    int b_port = 0;
    int a_fd = -1;
    int b_fd = -1;
    int code_a = -1;
    int code_b = -1;
    int decap_ok = 0;
    int wire_fail = 0;
    int failures = 0;
    pid_t pid_a = -1;
    pid_t pid_b = -1;
    const char *peer_pub;
    char *args_b[9];
    char *args_a[9];

    printf("%s\n", sc->name);
    if (make_temp(pub_b) != 0 || make_temp(pub_used) != 0 || make_temp(result) != 0) {
        printf("  FAIL  temp file\n");
        return 1;
    }
    snprintf(bin_a, sizeof(bin_a), "%s/point_a", dir);
    snprintf(bin_b, sizeof(bin_b), "%s/point_b", dir);
    if (pipe(pipefd) != 0) {
        printf("  FAIL  pipe\n");
        failures = 1;
        goto done;
    }
    args_b[0] = bin_b;
    args_b[1] = "--pub-out";
    args_b[2] = pub_b;
    args_b[3] = "--result";
    args_b[4] = result;
    args_b[5] = "--mode";
    args_b[6] = (char *)sc->mode;
    args_b[7] = NULL;
    pid_b = spawn_child(bin_b, args_b, pipefd[1]);
    close(pipefd[1]);
    pipefd[1] = -1;
    if (pid_b < 0 || read_port_line(pipefd[0], &b_port) != 0) {
        printf("  FAIL  point_b did not listen\n");
        failures = 1;
        goto done;
    }
    close(pipefd[0]);
    pipefd[0] = -1;

    if (pqc_net_listen(&listen_fd, &relay_port) != PQC_OK ||
        pqc_net_connect(b_port, &b_fd) != PQC_OK) {
        printf("  FAIL  relay socket\n");
        failures = 1;
        goto done;
    }
    snprintf(port_text, sizeof(port_text), "%d", relay_port);
    peer_pub = pub_b;
    if (sc->wrong_pub) {
        if (write_other_pub(pub_used) != PQC_OK) {
            printf("  FAIL  second identity\n");
            failures = 1;
            goto done;
        }
        peer_pub = pub_used;
    }
    args_a[0] = bin_a;
    args_a[1] = "--port";
    args_a[2] = port_text;
    args_a[3] = "--peer-pub";
    args_a[4] = (char *)peer_pub;
    args_a[5] = "--send";
    args_a[6] = (char *)sc->send_name;
    args_a[7] = NULL;
    pid_a = spawn_child(bin_a, args_a, -1);
    if (pid_a < 0 || pqc_net_accept(listen_fd, 3000, &a_fd) != PQC_OK) {
        printf("  FAIL  point_a did not connect\n");
        failures = 1;
        goto done;
    }
    close(listen_fd);
    listen_fd = -1;
    if (relay(a_fd, b_fd, &sc->policy, &wire_fail) != PQC_OK) {
        printf("  FAIL  relay\n");
        failures += 1;
    }
    failures += wire_fail;

done:
    if (a_fd >= 0) {
        close(a_fd);
    }
    if (b_fd >= 0) {
        close(b_fd);
    }
    if (listen_fd >= 0) {
        close(listen_fd);
    }
    if (pipefd[0] >= 0) {
        close(pipefd[0]);
    }
    if (pipefd[1] >= 0) {
        close(pipefd[1]);
    }
    if (pid_a > 0) {
        if (wait_code(pid_a, &code_a) != 0) {
            printf("  FAIL  point_a hung\n");
            failures += 1;
        } else {
            failures += check_named("point A exit", code_a, sc->want_a);
        }
    }
    if (pid_b > 0) {
        if (wait_code(pid_b, &code_b) != 0) {
            printf("  FAIL  point_b hung\n");
            failures += 1;
        } else {
            failures += check_named("point B exit", code_b, sc->want_b);
        }
    }
    if (sc->want_decap == 1) {
        if (result_decap(result, &decap_ok) != 0 || decap_ok != 1) {
            printf("  FAIL  decapsulation did not finish\n");
            failures += 1;
        } else {
            printf("  PASS  decapsulation finished\n");
        }
    }
    unlink(pub_b);
    unlink(pub_used);
    unlink(result);
    return failures;
}

int main(void)
{
    static const struct scenario scenarios[] = {
        {"1. Honest session, both directions", "temp", "ack", 0,
         {0, 0, ACT_PASS, 0}, PQC_OK, PQC_OK, 1},
        {"2. One flipped bit in the ML-DSA signature", "temp", "ack", 0,
         {0, 1, ACT_FLIP_LAST, 0}, PQC_ERR_VERIFY, PQC_ERR_TIMEOUT, 0},
        {"3. One flipped bit in the AES-GCM ciphertext", "temp", "reject-data", 0,
         {1, 3, ACT_FLIP_AT, 8}, PQC_ERR_TIMEOUT, PQC_ERR_TAG, 1},
        {"4. Replay of a valid data frame", "temp", "replay", 0,
         {1, 3, ACT_DUPLICATE, 0}, PQC_OK, PQC_ERR_REPLAY, 1},
        {"5. Point A provisioned with a different identity public key", "temp", "ack", 1,
         {0, 0, ACT_PASS, 0}, PQC_ERR_VERIFY, PQC_ERR_TIMEOUT, 0},
        {"6. One flipped bit in the ML-KEM ciphertext", "temp", "reject-data", 0,
         {1, 2, ACT_FLIP_AT, 4}, PQC_ERR_TIMEOUT, PQC_ERR_TAG, 1},
        {"7. Send an AES-256 key as a 64-digit hex string", "hex", "ack", 0,
         {0, 0, ACT_PASS, 0}, PQC_OK, PQC_OK, 1},
        {"8. Wire tap of the AES-256 key", "hex", "reject-data", 0,
         {1, 3, ACT_WIRETAP, 0}, PQC_ERR_TIMEOUT, PQC_ERR_TAG, 1},
        {"9. Truncated offer times out and drops the KEM key", "temp", "ack", 0,
         {0, 1, ACT_TRUNCATE, 0}, PQC_ERR_TIMEOUT, PQC_ERR_TIMEOUT, 0}
    };
    char dir[4096];
    size_t i;
    int failures = 0;

    signal(SIGPIPE, SIG_IGN);
    if (exe_dir(dir, sizeof(dir)) != 0) {
        fprintf(stderr, "phase2: cannot find executable directory\n");
        return EXIT_FAILURE;
    }
    printf("Phase 2, two processes on a byte stream\n\n");
    for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
        failures += run_scenario(dir, &scenarios[i]);
    }
    printf("\n");
    if (failures == 0) {
        printf("All phase 2 scenarios passed.\n");
        return EXIT_SUCCESS;
    }
    printf("%d phase 2 check(s) failed.\n", failures);
    return EXIT_FAILURE;
}
