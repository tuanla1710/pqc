/* Operator shell for the QKMS listener. One line in, one reply out. */
#include "qln_internal.h"
#include "pqc_crypto.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int post_line(const uint8_t *sk, const uint8_t *pk, const qln_id *self, const char *line, char *resp, size_t cap)
{
    int fd;
    struct sockaddr_in addr;
    qln_tls *tls = NULL;
    qln_tls_cfg cfg;
    char hdr[512];
    char body[256];
    size_t off = 0;
    size_t blen;
    int n;

    n = snprintf(body, sizeof(body), "{\"line\":\"%s\"}", line);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        return 1;
    }
    blen = (size_t)n;
    resp[0] = '\0';
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(443);
    addr.sin_addr.s_addr = htonl(0x7f000001u);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 1;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.sk = sk;
    cfg.pk = pk;
    cfg.self_id = *self;
    if (qln_tls_connect(fd, &cfg, &tls) != QLN_OK) {
        close(fd);
        return 1;
    }
    n = snprintf(hdr, sizeof(hdr),
                 "POST /api/v1/cli HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                 "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                 blen);
    if (n < 0 || qln_tls_write(tls, (const uint8_t *)hdr, (size_t)n) != QLN_OK ||
        qln_tls_write(tls, (const uint8_t *)body, blen) != QLN_OK) {
        qln_tls_close(tls);
        return 1;
    }
    {
        size_t header = 0;
        size_t need = 0;

        while (off + 1u < cap) {
            size_t got = 0;
            size_t chunk = cap - 1u - off;
            char *mark;

            if (chunk > 512u) {
                chunk = 512u;
            }
            if (qln_tls_read(tls, (uint8_t *)resp + off, chunk, &got) != QLN_OK || got == 0u) {
                break;
            }
            off += got;
            resp[off] = '\0';
            if (header == 0u) {
                mark = strstr(resp, "\r\n\r\n");
                if (mark != NULL) {
                    const char *cl = strstr(resp, "Content-Length:");

                    header = (size_t)(mark - resp) + 4u;
                    if (cl != NULL && cl < mark) {
                        need = header + (size_t)atoi(cl + 15);
                    } else {
                        need = header;
                    }
                }
            }
            if (header != 0u && off >= need) {
                break;
            }
        }
    }
    qln_tls_close(tls);
    return off == 0u ? 1 : 0;
}

static void show_field(const char *resp, const char *key, int as_text)
{
    char pat[32];
    const char *p;
    int n;

    n = snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    if (n < 0) {
        return;
    }
    p = strstr(resp, pat);
    if (p == NULL) {
        return;
    }
    p += (size_t)n;
    while (*p != '\0' && *p != '"') {
        if (*p == '\\' && p[1] != '\0') {
            p++;
            fputc(*p == 'n' && as_text ? '\n' : *p, stdout);
            p++;
            continue;
        }
        fputc(*p, stdout);
        p++;
    }
}

static void copy_field(const char *resp, const char *key, char *dst, size_t cap)
{
    char pat[32];
    const char *p;
    size_t n = 0;
    int pn;

    dst[0] = '\0';
    pn = snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    if (pn < 0) {
        return;
    }
    p = strstr(resp, pat);
    if (p == NULL) {
        return;
    }
    p += (size_t)pn;
    while (*p != '\0' && *p != '"' && n + 1u < cap) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
            dst[n++] = *p == 'n' ? '\n' : *p;
            p++;
            continue;
        }
        dst[n++] = *p++;
    }
    dst[n] = '\0';
}

static int count_line(const char *text, const char *line, size_t len)
{
    int n = 0;
    const char *p = text;

    if (len == 0u) {
        return 0;
    }
    while (*p != '\0') {
        const char *end = strchr(p, '\n');
        size_t have = end == NULL ? strlen(p) : (size_t)(end - p);

        if (have == len && memcmp(p, line, len) == 0) {
            n++;
        }
        if (end == NULL) {
            break;
        }
        p = end + 1;
    }
    return n;
}

static void print_added(const char *prev, const char *cur)
{
    const char *p = cur;

    while (*p != '\0') {
        const char *end = strchr(p, '\n');
        size_t len = end == NULL ? strlen(p) : (size_t)(end - p);
        const char *q = cur;
        int before = 0;

        while (q < p) {
            const char *qe = strchr(q, '\n');
            size_t ql = qe == NULL ? strlen(q) : (size_t)(qe - q);

            if (ql == len && memcmp(q, p, len) == 0) {
                before++;
            }
            if (qe == NULL || qe >= p) {
                break;
            }
            q = qe + 1;
        }
        if (len > 0u && before >= count_line(prev, p, len)) {
            fwrite(p, 1, len, stdout);
            fputc('\n', stdout);
        }
        if (end == NULL) {
            break;
        }
        p = end + 1;
    }
}

static int ensure_priv(const uint8_t *sk, const uint8_t *pk, const qln_id *op)
{
    char resp[1024];
    int step;

    if (post_line(sk, pk, op, "", resp, sizeof(resp)) != 0) {
        return 1;
    }
    for (step = 0; step < 4; step++) {
        char prompt[64];

        copy_field(resp, "prompt", prompt, sizeof(prompt));
        if (strcmp(prompt, "qkms#") == 0) {
            return 0;
        }
        if (post_line(sk, pk, op, strcmp(prompt, "qkms>") == 0 ? "enable" : "end", resp, sizeof(resp)) != 0) {
            return 1;
        }
    }
    return 1;
}

static int follow_logs(const uint8_t *sk, const uint8_t *pk, const qln_id *op, const char *sae)
{
    char resp[24576];
    char prev[16384];
    char cur[16384];
    char cmd[160];

    prev[0] = '\0';
    if (sae != NULL && sae[0] != '\0') {
        if (snprintf(cmd, sizeof(cmd), "show logging %s", sae) >= (int)sizeof(cmd)) {
            return 1;
        }
    } else {
        snprintf(cmd, sizeof(cmd), "show logging");
    }
    if (ensure_priv(sk, pk, op) != 0) {
        fprintf(stderr, "%% session closed (%s)\n", qln_io_error());
        return 1;
    }
    if (post_line(sk, pk, op, "debug sae headers", resp, sizeof(resp)) != 0) {
        fprintf(stderr, "%% session closed (%s)\n", qln_io_error());
        return 1;
    }
    fputs("following SAE headers. Ctrl-C stops.\n", stdout);
    fflush(stdout);
    for (;;) {
        if (post_line(sk, pk, op, cmd, resp, sizeof(resp)) != 0) {
            fprintf(stderr, "%% session closed (%s)\n", qln_io_error());
            return 1;
        }
        copy_field(resp, "output", cur, sizeof(cur));
        print_added(prev, cur);
        fflush(stdout);
        snprintf(prev, sizeof(prev), "%s", cur);
        sleep(2);
    }
}

int main(int argc, char **argv)
{
    uint8_t sk[PQC_DSA_SK_LEN];
    uint8_t pk[PQC_DSA_PUB_LEN];
    size_t skl = sizeof(sk);
    size_t pkl = sizeof(pk);
    pqc_identity *ident = NULL;
    qln_id op;
    char line[160];
    char resp[24576];
    const char *oid = "o:0001.00000001.a60000000001";
    const char *sae = NULL;

    if (argc == 3 && argv[1] != NULL && strcmp(argv[1], "follow") == 0) {
        sae = argv[2];
    } else if (argc != 1 && !(argc == 2 && argv[1] != NULL && strcmp(argv[1], "follow") == 0)) {
        fprintf(stderr, "usage: qkms-cli [follow [sae-id]]\n");
        return 2;
    }

    if (qln_id_parse(&op, oid, strlen(oid)) != QLN_OK || pqc_identity_generate(&ident) != 0 ||
        pqc_identity_export_secret(ident, sk, &skl, pk, &pkl) != 0) {
        fprintf(stderr, "operator identity failed\n");
        return 1;
    }
    pqc_identity_free(ident);
    if (argc > 1) {
        return follow_logs(sk, pk, &op, sae);
    }
    if (post_line(sk, pk, &op, "", resp, sizeof(resp)) != 0) {
        fprintf(stderr, "%% session closed (%s)\n", qln_io_error());
        return 1;
    }
    show_field(resp, "prompt", 0);
    fputs(" ", stdout);
    fflush(stdout);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t n = strlen(line);

        while (n > 0u && (line[n - 1u] == '\n' || line[n - 1u] == '\r')) {
            line[--n] = '\0';
        }
        if (post_line(sk, pk, &op, line, resp, sizeof(resp)) != 0) {
            fprintf(stderr, "%% session closed (%s)\n", qln_io_error());
            return 1;
        }
        show_field(resp, "output", 1);
        fputc('\n', stdout);
        show_field(resp, "prompt", 0);
        fputs(" ", stdout);
        fflush(stdout);
    }
    fputc('\n', stdout);
    return 0;
}
