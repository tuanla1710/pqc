/* SPDX-License-Identifier: MIT */
/*
 * Listeners for node, kme, and qkms. Every accepted socket completes the
 * TLS profile in qln_tls.c before any HTTP byte is read. Key octets stay in
 * process memory and are not written to the SAE file or to status JSON.
 */
#define _POSIX_C_SOURCE 200809L
#include "qln_internal.h"

#include "pqc.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { ROLE_NODE = 1, ROLE_KME = 2, ROLE_QKMS = 3 };

static int g_role;
static qln_id g_self;
static qln_id g_qkms;
static qln_id g_kme;
static qln_id g_operator;
static int g_have_qkms;
static int g_have_kme;
static int g_have_op;
static char g_kme_host[64];
static int g_kme_port;
static int g_switch = (int)QLN_SWITCH_DEFAULT;
static int g_log_hdr;
static char g_log_line[128][4608];
static int g_log_pos;
static char g_host[64];
static int g_port;
static uint8_t g_sk[PQC_DSA_SK_LEN];
static char g_cert_id[8][QLN_ID_TEXT_MAX];
static char g_cert_b64[8][12000];
static int g_cert_used[8];
static uint8_t g_pk[PQC_DSA_PUB_LEN];

typedef struct qln_pin {
    int used;
    qln_id id;
    uint8_t pub[PQC_DSA_PUB_LEN];
} qln_pin;

typedef struct qln_sae_row {
    int used;
    qln_id sae;
    qln_id node;
    qln_id peer;
    qln_id peer_kme;
} qln_sae_row;

typedef struct qln_link_row {
    int used;
    qln_id sae;
    qln_id peer;
    uint8_t pk[PQC_DSA_PUB_LEN];
    uint8_t sk[PQC_DSA_SK_LEN];
    uint8_t peer_pk[PQC_DSA_PUB_LEN];
    int have_sk;
    int have_peer;
    char enc[8];
    char standby[8];
    char peer_host[64];
    int peer_port;
    int l2_port;
    int photon_port;
    int peer_l2;
    int peer_photon;
    int l2_fd;
    int ph_fd;
    int pool;
    uint8_t active_key[32];
    uint8_t active_kid[16];
    uint8_t hold_key[32];
    uint8_t hold_kid[16];
    uint8_t standby_key[32];
    uint8_t standby_kid[16];
    time_t heard;
    time_t switched;
    int have_active;
    int have_hold;
    int busy;
    int stop;
    int quiet;
    int switch_n;
} qln_link_row;

typedef struct qln_neighbor {
    int used;
    qln_id id;
    char host[64];
    int port;
} qln_neighbor;

typedef struct qln_inv_dev {
    int used;
    qln_id id;
    char host[64];
    int port;
} qln_inv_dev;

typedef struct qln_inv_node {
    int used;
    qln_id node;
    qln_id kme;
    qln_id device;
    int have_dev;
    char host[64];
    int port;
} qln_inv_node;

typedef struct qln_inv_kme {
    int used;
    qln_id id;
    char host[64];
    int port;
} qln_inv_kme;

typedef struct qln_inv_link {
    int used;
    char name[8];
    qln_id sae_a;
    qln_id sae_b;
    char host_a[64];
    char host_b[64];
    int port_a;
    int port_b;
    int l2a;
    int pha;
    int l2b;
    int phb;
    int ready;
} qln_inv_link;

typedef struct qln_block {
    int used;
    int ready;
    time_t ready_at;
    qln_id owner;
    qln_id peer;
    uint8_t key[32];
    uint8_t kid[16];
} qln_block;

static qln_pin g_pin[16];
static qln_id g_member[32];
static int g_nmember;
static qln_sae_row g_sae[QLN_MAX_SAE];
static qln_link_row g_link[16];
static qln_block g_block[64];
static qln_neighbor g_nb[8];
static qln_inv_dev g_dev[32];
static qln_inv_node g_node[32];
static qln_inv_kme g_ikme[32];
static qln_inv_link g_ilink[16];
static int g_ndev;
static int g_nnode;
static int g_nkme;
static int g_nlink;
static qln_id g_expect;
static int g_expect_set;

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_encode(const uint8_t *in, size_t n, char *out, size_t cap)
{
    size_t i = 0;
    size_t o = 0;

    while (i < n) {
        size_t left = n - i;
        unsigned v = (unsigned)in[i] << 16;

        if (left > 1u) {
            v |= (unsigned)in[i + 1u] << 8;
        }
        if (left > 2u) {
            v |= in[i + 2u];
        }
        if (o + 5u > cap) {
            return QLN_ERR_SIZE;
        }
        out[o++] = B64[(v >> 18) & 63u];
        out[o++] = B64[(v >> 12) & 63u];
        out[o++] = left == 1u ? '=' : B64[(v >> 6) & 63u];
        out[o++] = left <= 2u ? '=' : B64[v & 63u];
        i += left < 3u ? left : 3u;
    }
    out[o] = '\0';
    return QLN_OK;
}

static int b64_val(char c)
{
    const char *p = strchr(B64, c);

    return p == NULL ? -1 : (int)(p - B64);
}

static int b64_decode(const char *in, uint8_t *out, size_t cap, size_t *n)
{
    size_t len = strlen(in);
    size_t i = 0;
    size_t o = 0;

    if (len % 4u != 0u) {
        return QLN_ERR_SIZE;
    }
    while (i < len) {
        int a = b64_val(in[i]);
        int b = b64_val(in[i + 1u]);
        int c = in[i + 2u] == '=' ? 0 : b64_val(in[i + 2u]);
        int d = in[i + 3u] == '=' ? 0 : b64_val(in[i + 3u]);
        unsigned v;

        if (a < 0 || b < 0 || c < 0 || d < 0 || o >= cap) {
            return QLN_ERR_SIZE;
        }
        v = ((unsigned)a << 18) | ((unsigned)b << 12) | ((unsigned)c << 6) | (unsigned)d;
        out[o++] = (uint8_t)(v >> 16);
        if (in[i + 2u] != '=' && o < cap) {
            out[o++] = (uint8_t)((v >> 8) & 0xffu);
        }
        if (in[i + 3u] != '=' && o < cap) {
            out[o++] = (uint8_t)(v & 0xffu);
        }
        i += 4u;
    }
    *n = o;
    return QLN_OK;
}

static int hex_out(const uint8_t *in, size_t n, char *out, size_t cap)
{
    static const char *hexd = "0123456789abcdef";
    size_t i;

    if (cap < n * 2u + 1u) {
        return QLN_ERR_SIZE;
    }
    for (i = 0; i < n; i++) {
        out[i * 2u] = hexd[in[i] >> 4];
        out[i * 2u + 1u] = hexd[in[i] & 0x0fu];
    }
    out[n * 2u] = '\0';
    return QLN_OK;
}

static int hex_in(const char *text, uint8_t *out, size_t need)
{
    size_t i;

    if (strlen(text) != need * 2u) {
        return QLN_ERR_SIZE;
    }
    for (i = 0; i < need; i++) {
        unsigned hi;
        unsigned lo;
        char a = text[i * 2u];
        char b = text[i * 2u + 1u];

        hi = (unsigned)(a <= '9' ? a - '0' : (a & ~0x20) - 'A' + 10);
        lo = (unsigned)(b <= '9' ? b - '0' : (b & ~0x20) - 'A' + 10);
        if (hi > 15u || lo > 15u) {
            return QLN_ERR_ARG;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return QLN_OK;
}

static int jstr(const char *body, const char *key, char *dst, size_t cap)
{
    char pat[80];
    const char *p;
    size_t n = 0;

    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(body, pat);
    if (p == NULL) {
        return QLN_ERR_ARG;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == ':') {
        p++;
    }
    if (*p != '"') {
        return QLN_ERR_ARG;
    }
    p++;
    while (*p != '\0' && *p != '"' && n + 1u < cap) {
        dst[n++] = *p++;
    }
    dst[n] = '\0';
    return *p == '"' ? QLN_OK : QLN_ERR_SIZE;
}

static int jint(const char *body, const char *key, int *out)
{
    char pat[80];
    const char *p;

    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(body, pat);
    if (p == NULL) {
        return 0;
    }
    p = strchr(p, ':');
    if (p == NULL) {
        return 0;
    }
    *out = atoi(p + 1);
    return 1;
}

static int parse_id(const char *text, qln_id *id)
{
    return qln_id_parse(id, text, strlen(text));
}

static int allowed(const qln_id *id)
{
    int i;

    if (g_role == ROLE_KME) {
        if (g_have_qkms && qln_id_cmp(id, &g_qkms) == 0) {
            return 1;
        }
        for (i = 0; i < (int)QLN_MAX_SAE; i++) {
            if (g_sae[i].used && qln_id_cmp(&g_sae[i].sae, id) == 0) {
                return 1;
            }
        }
        for (i = 0; i < 8; i++) {
            if (g_nb[i].used && qln_id_cmp(&g_nb[i].id, id) == 0) {
                return 1;
            }
        }
        return 0;
    }
    if (g_role == ROLE_NODE) {
        if (g_have_qkms && qln_id_cmp(id, &g_qkms) == 0) {
            return 1;
        }
        for (i = 0; i < 16; i++) {
            if (g_link[i].used && qln_id_cmp(&g_link[i].peer, id) == 0) {
                return 1;
            }
        }
        return 0;
    }
    if (g_have_op && qln_id_cmp(id, &g_operator) == 0) {
        return 1;
    }
    return 0;
}

static int admit(const qln_id *id, const uint8_t pub[PQC_DSA_PUB_LEN], void *arg)
{
    int i;

    (void)arg;
    if (g_expect_set && qln_id_cmp(id, &g_expect) != 0) {
        return QLN_ERR_STATE;
    }
    /* --operator names an id and stores no public key. The subject is the check. */
    if (g_role == ROLE_QKMS && g_have_op && qln_id_cmp(id, &g_operator) == 0) {
        return QLN_OK;
    }
    for (i = 0; i < 16; i++) {
        if (g_pin[i].used && qln_id_cmp(&g_pin[i].id, id) == 0) {
            return memcmp(g_pin[i].pub, pub, PQC_DSA_PUB_LEN) == 0 ? QLN_OK : QLN_ERR_STATE;
        }
    }
    if (!allowed(id) && !g_expect_set) {
        return QLN_ERR_STATE;
    }
    for (i = 0; i < 16; i++) {
        if (g_link[i].used && g_link[i].have_peer && qln_id_cmp(&g_link[i].peer, id) == 0 &&
            memcmp(g_link[i].peer_pk, pub, PQC_DSA_PUB_LEN) != 0) {
            return QLN_ERR_STATE;
        }
    }
    for (i = 0; i < 16; i++) {
        if (!g_pin[i].used) {
            g_pin[i].used = 1;
            g_pin[i].id = *id;
            memcpy(g_pin[i].pub, pub, PQC_DSA_PUB_LEN);
            return QLN_OK;
        }
    }
    return QLN_ERR_STATE;
}

static int tcp_listen(const char *host, int port)
{
    int fd;
    int on = 1;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1 || addr.sin_addr.s_addr == INADDR_ANY) {
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int g_tcp_sec = 3;

static int tcp_connect(const char *host, int port)
{
    int fd;
    struct sockaddr_in addr;
    struct timeval tv;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    tv.tv_sec = g_tcp_sec;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int http_read(qln_tls *t, char *buf, size_t cap, size_t *out)
{
    size_t off = 0;
    size_t header = 0;
    size_t need = 0;

    while (off + 1u < cap) {
        size_t got = 0;
        size_t chunk = cap - 1u - off;
        char *mark;

        if (chunk > 200u) {
            chunk = 200u;
        }
        if (qln_tls_read(t, (uint8_t *)buf + off, chunk, &got) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        if (got == 0u) {
            break;
        }
        off += got;
        buf[off] = '\0';
        if (header == 0u) {
            mark = strstr(buf, "\r\n\r\n");
            if (mark != NULL) {
                const char *cl = strstr(buf, "Content-Length:");

                header = (size_t)(mark - buf) + 4u;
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
    *out = off;
    return off > 0u ? QLN_OK : QLN_ERR_STATE;
}

static int http_write(qln_tls *t, const char *text, size_t n)
{
    return qln_tls_write(t, (const uint8_t *)text, n);
}

static int reply_body(qln_tls *t, int code, const char *reason, const char *ctype, const char *body)
{
    char hdr[320];
    int n;
    size_t blen = body == NULL ? 0u : strlen(body);

    if (code == 401 || body == NULL) {
        n = snprintf(hdr, sizeof(hdr), "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, reason);
        blen = 0;
    } else {
        n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", code, reason,
                     ctype, blen);
    }
    if (n < 0 || http_write(t, hdr, (size_t)n) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (blen > 0u) {
        return http_write(t, body, blen);
    }
    return QLN_OK;
}

static int reply(qln_tls *t, int code, const char *reason, const char *body)
{
    const char *ctype = "application/json";

    if (code == 401) {
        return reply_body(t, 401, "Unauthorized", ctype, NULL);
    }
    return reply_body(t, code, reason, ctype, body);
}

static int ready_count(const qln_id *owner, const qln_id *peer)
{
    int i;
    int n = 0;

    for (i = 0; i < 64; i++) {
        if (g_block[i].used && g_block[i].ready && qln_id_cmp(&g_block[i].owner, owner) == 0 &&
            qln_id_cmp(&g_block[i].peer, peer) == 0) {
            n++;
        }
    }
    return n;
}

static qln_sae_row *find_sae(const qln_id *id)
{
    int i;

    for (i = 0; i < (int)QLN_MAX_SAE; i++) {
        if (g_sae[i].used && qln_id_cmp(&g_sae[i].sae, id) == 0) {
            return &g_sae[i];
        }
    }
    return NULL;
}

static int path_id(const char *path, const char *prefix, qln_id *id)
{
    size_t n = strlen(prefix);
    const char *p;
    char text[QLN_ID_TEXT_MAX];
    size_t i = 0;

    if (strncmp(path, prefix, n) != 0) {
        return QLN_ERR_ARG;
    }
    p = path + n;
    while (*p != '\0' && *p != '/' && i + 1u < sizeof(text)) {
        text[i++] = *p++;
    }
    text[i] = '\0';
    return parse_id(text, id);
}

static int https(const char *host, int port, const uint8_t *sk, const uint8_t *pk, const qln_id *self, const qln_id *peer,
                 const char *method, const char *path, const char *req, int *status, char *resp, size_t cap);
static void kme_confirm(qln_block *mine);
static int open_extra(qln_link_row *link);
static void node_pump(void);
static int commission_link(const char *req, char *err, size_t err_cap);
static qln_link_row *link_from_path(const char *path);
static int qkms_status(char *page, size_t cap);
static void qkms_save(void);

static int handle_kme_key(qln_tls *t, const char *method, const char *path, const char *body, const qln_id *caller)
{
    qln_id url;
    qln_sae_row *row;
    char msg[800];
    int number = 1;
    int size = 256;
    int i;

    if (path_id(path, "/api/v1/keys/", &url) != QLN_OK) {
        return reply(t, 400, "Bad Request", "{\"message\":\"path\"}");
    }
    if (g_have_qkms && qln_id_cmp(caller, &g_qkms) == 0) {
        return reply(t, 401, "Unauthorized", NULL);
    }
    row = find_sae(caller);
    if (row == NULL) {
        return reply(t, 401, "Unauthorized", NULL);
    }
    if (strstr(path, "/status") != NULL && strcmp(method, "GET") == 0) {
        int count = ready_count(caller, &url);
        char src[QLN_ID_TEXT_MAX];
        char dstk[QLN_ID_TEXT_MAX];
        char master[QLN_ID_TEXT_MAX];
        char slave[QLN_ID_TEXT_MAX];

        if (qln_id_format(&g_self, src, sizeof(src)) != QLN_OK || qln_id_format(caller, master, sizeof(master)) != QLN_OK ||
            qln_id_format(&url, slave, sizeof(slave)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        if (row == NULL || qln_id_format(&row->peer_kme, dstk, sizeof(dstk)) != QLN_OK) {
            snprintf(dstk, sizeof(dstk), "%s", src);
        }
        snprintf(msg, sizeof(msg),
                 "{\"source_KME_ID\":\"%s\",\"target_KME_ID\":\"%s\",\"master_SAE_ID\":\"%s\",\"slave_SAE_ID\":\"%s\","
                 "\"key_size\":256,\"stored_key_count\":%d,\"max_key_count\":4,\"max_key_per_request\":4,"
                 "\"max_key_size\":256,\"min_key_size\":256,\"max_SAE_ID_count\":0}",
                 src, dstk, master, slave, count);
        return reply(t, 200, "OK", msg);
    }
    if (strcmp(method, "POST") != 0) {
        return reply(t, 400, "Bad Request", "{\"message\":\"method\"}");
    }
    if (body == NULL || strstr(body, "application/json") == NULL) {
        return reply(t, 400, "Bad Request", "{\"message\":\"application/json\"}");
    }
    if (strstr(path, "/deposit") != NULL) {
        char kid_text[48];
        char key_text[80];
        uint8_t kid[16];
        uint8_t key[32];
        size_t key_len = 0;
        qln_block *mine = NULL;
        qln_block *other = NULL;

        if (jstr(body, "key_ID", kid_text, sizeof(kid_text)) != QLN_OK || qln_key_id_parse(kid, kid_text, strlen(kid_text)) != QLN_OK ||
            jstr(body, "key", key_text, sizeof(key_text)) != QLN_OK || b64_decode(key_text, key, sizeof(key), &key_len) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"size\"}");
        }
        if (key_len != 32u) {
            pqc_cleanse(key, sizeof(key));
            return reply(t, 400, "Bad Request", "{\"message\":\"size\"}");
        }
        for (i = 0; i < 64; i++) {
            if (g_block[i].used && qln_id_cmp(&g_block[i].owner, caller) == 0 && memcmp(g_block[i].kid, kid, 16) == 0) {
                pqc_cleanse(key, sizeof(key));
                return reply(t, 409, "Conflict", "{\"message\":\"duplicate\"}");
            }
        }
        if (ready_count(caller, &url) + 0 >= 4) {
            pqc_cleanse(key, sizeof(key));
            return reply(t, 409, "Conflict", "{\"message\":\"full\"}");
        }
        for (i = 0; i < 64; i++) {
            if (!g_block[i].used) {
                mine = &g_block[i];
                break;
            }
        }
        if (mine == NULL) {
            pqc_cleanse(key, sizeof(key));
            return reply(t, 409, "Conflict", "{\"message\":\"full\"}");
        }
        mine->used = 1;
        mine->ready = 0;
        mine->owner = *caller;
        mine->peer = url;
        memcpy(mine->key, key, 32);
        memcpy(mine->kid, kid, 16);
        for (i = 0; i < 64; i++) {
            if (g_block[i].used && qln_id_cmp(&g_block[i].owner, &url) == 0 && qln_id_cmp(&g_block[i].peer, caller) == 0 &&
                memcmp(g_block[i].kid, kid, 16) == 0) {
                other = &g_block[i];
            }
        }
        if (other != NULL) {
            if (memcmp(other->key, key, 32) == 0) {
                mine->ready = 1;
                other->ready = 1;
                mine->ready_at = time(NULL);
                other->ready_at = mine->ready_at;
            } else {
                pqc_cleanse(mine->key, 32);
                pqc_cleanse(other->key, 32);
                mine->used = 0;
                other->used = 0;
            }
        }
        pqc_cleanse(key, sizeof(key));
        (void)row;
        (void)mine;
        return reply(t, 200, "OK", "{\"stored\":true}");
    }
    if (strstr(path, "/enc_keys") != NULL || strstr(path, "/dec_keys") != NULL) {
        int is_enc = strstr(path, "/enc_keys") != NULL;

        if (strstr(body, "extension_mandatory") != NULL) {
            return reply(t, 400, "Bad Request", "{\"message\":\"not all extension_mandatory parameters are supported\"}");
        }
        if (is_enc) {
            if (!jint(body, "number", &number)) {
                number = 1;
            }
            if (!jint(body, "size", &size)) {
                size = 256;
            }
            if (number < 1 || number > 4) {
                return reply(t, 400, "Bad Request", "{\"message\":\"number\"}");
            }
            if (size % 8 != 0) {
                return reply(t, 400, "Bad Request", "{\"message\":\"size shall be a multiple of 8\"}");
            }
            if (size != 256) {
                return reply(t, 400, "Bad Request", "{\"message\":\"size\"}");
            }
            if (ready_count(caller, &url) < number) {
                return reply(t, 503, "Service Unavailable", "{\"message\":\"no key available for this slave SAE\"}");
            }
        } else if (strstr(body, "key_IDs") == NULL) {
            return reply(t, 400, "Bad Request", "{\"message\":\"one or more keys specified are not found on KME\"}");
        }
        for (i = 0; i < 64; i++) {
            if (!g_block[i].used || !g_block[i].ready || qln_id_cmp(&g_block[i].owner, caller) != 0 ||
                qln_id_cmp(&g_block[i].peer, &url) != 0) {
                continue;
            }
            if (!is_enc) {
                char want[48];
                uint8_t kid[16];
                char have[48];

                if (jstr(body, "key_ID", want, sizeof(want)) != QLN_OK || qln_key_id_parse(kid, want, strlen(want)) != QLN_OK ||
                    memcmp(g_block[i].kid, kid, 16) != 0) {
                    continue;
                }
                (void)have;
            }
            {
                char kid_text[48];
                char b64[80];

                if (qln_key_id_format(g_block[i].kid, kid_text, sizeof(kid_text)) != QLN_OK ||
                    b64_encode(g_block[i].key, 32, b64, sizeof(b64)) != QLN_OK) {
                    return reply(t, 400, "Bad Request", "{\"message\":\"size\"}");
                }
                snprintf(msg, sizeof(msg), "{\"keys\":[{\"key_ID\":\"%s\",\"key\":\"%s\"}]}", kid_text, b64);
                pqc_cleanse(g_block[i].key, 32);
                g_block[i].used = 0;
                return reply(t, 200, "OK", msg);
            }
        }
        return reply(t, is_enc ? 503 : 400, is_enc ? "Service Unavailable" : "Bad Request",
                     is_enc ? "{\"message\":\"no key available for this slave SAE\"}"
                            : "{\"message\":\"one or more keys specified are not found on KME\"}");
    }
    return reply(t, 400, "Bad Request", "{\"message\":\"path\"}");
}

static int handle_rest(qln_tls *t, const char *method, const char *path, const char *req)
{
    char msg[4200];
    qln_id id;
    int i;

    if (req != NULL && strstr(req, "key_ID") != NULL && strstr(path, "/api/v1/keys/") == NULL &&
        strcmp(path, "/api/v1/confirm") != 0) {
        return reply(t, 400, "Bad Request", "{\"message\":\"key\"}");
    }
    if (strncmp(path, "/restconf/data/qln:member=", 26) == 0 && strcmp(method, "PUT") == 0) {
        if (parse_id(path + 26, &id) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        for (i = 0; i < g_nmember; i++) {
            if (qln_id_cmp(&g_member[i], &id) == 0) {
                return reply(t, 200, "OK", "{\"ok\":true}");
            }
        }
        if (g_nmember >= 32) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        g_member[g_nmember++] = id;
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strncmp(path, "/restconf/data/qln:sae=", 23) == 0 && strcmp(method, "PUT") == 0) {
        char sae[QLN_ID_TEXT_MAX];
        char node[QLN_ID_TEXT_MAX];
        char peer[QLN_ID_TEXT_MAX];
        char pkme[QLN_ID_TEXT_MAX];
        qln_sae_row *slot = NULL;

        if (jstr(req, "sae_id", sae, sizeof(sae)) != QLN_OK || jstr(req, "node_id", node, sizeof(node)) != QLN_OK ||
            jstr(req, "peer_sae_id", peer, sizeof(peer)) != QLN_OK || jstr(req, "peer_kme_id", pkme, sizeof(pkme)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        for (i = 0; i < (int)QLN_MAX_SAE; i++) {
            if (!g_sae[i].used) {
                slot = &g_sae[i];
                break;
            }
        }
        if (slot == NULL) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        if (parse_id(sae, &slot->sae) != QLN_OK || parse_id(node, &slot->node) != QLN_OK ||
            parse_id(peer, &slot->peer) != QLN_OK || parse_id(pkme, &slot->peer_kme) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        slot->used = 1;
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strcmp(path, "/restconf/data/qln:status") == 0 && g_role == ROLE_KME) {
        snprintf(msg, sizeof(msg), "{\"kme\":\"up\",\"stored_key_count\":0,\"enc\":\"none\",\"standby\":\"empty\"}");
        return reply(t, 200, "OK", msg);
    }
    if (strncmp(path, "/restconf/data/qln:link=", 24) == 0 && strchr(path + 24, '/') == NULL && strcmp(method, "DELETE") == 0 &&
        g_role == ROLE_NODE) {
        qln_link_row *slot = link_from_path(path);

        if (slot != NULL && slot->used) {
            if (slot->ph_fd >= 0) {
                close(slot->ph_fd);
                slot->ph_fd = -1;
            }
            if (slot->l2_fd >= 0) {
                close(slot->l2_fd);
                slot->l2_fd = -1;
            }
            pqc_cleanse(slot->sk, sizeof(slot->sk));
            pqc_cleanse(slot->active_key, sizeof(slot->active_key));
            pqc_cleanse(slot->hold_key, sizeof(slot->hold_key));
            pqc_cleanse(slot->standby_key, sizeof(slot->standby_key));
            slot->used = 0;
            slot->stop = 1;
            slot->have_active = 0;
            slot->have_hold = 0;
            slot->have_sk = 0;
            snprintf(slot->enc, sizeof(slot->enc), "none");
            snprintf(slot->standby, sizeof(slot->standby), "empty");
        }
        return reply(t, 204, "No Content", NULL);
    }
    if (strncmp(path, "/restconf/data/qln:link=", 24) == 0 && strchr(path + 24, '/') == NULL && strcmp(method, "PUT") == 0 &&
        g_role == ROLE_NODE) {
        char sae[QLN_ID_TEXT_MAX];
        char peer[QLN_ID_TEXT_MAX];
        qln_link_row *slot = NULL;
        pqc_identity *ident = NULL;
        size_t skl = PQC_DSA_SK_LEN;
        size_t pkl = PQC_DSA_PUB_LEN;
        FILE *fp;

        if (jstr(req, "sae_id", sae, sizeof(sae)) != QLN_OK || jstr(req, "peer_sae_id", peer, sizeof(peer)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        for (i = 0; i < 16; i++) {
            if (!g_link[i].used) {
                slot = &g_link[i];
                break;
            }
        }
        if (slot == NULL) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        if (parse_id(sae, &slot->sae) != QLN_OK || parse_id(peer, &slot->peer) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        if (pqc_identity_generate(&ident) != PQC_OK ||
            pqc_identity_export_secret(ident, slot->sk, &skl, slot->pk, &pkl) != PQC_OK) {
            pqc_identity_free(ident);
            return reply(t, 400, "Bad Request", "{\"message\":\"identity\"}");
        }
        pqc_identity_free(ident);
        slot->used = 1;
        slot->have_sk = 1;
        slot->have_peer = 0;
        slot->l2_fd = -1;
        slot->ph_fd = -1;
        snprintf(slot->enc, sizeof(slot->enc), "none");
        snprintf(slot->standby, sizeof(slot->standby), "empty");
        jint(req, "l2_port", &slot->l2_port);
        jint(req, "photon_port", &slot->photon_port);
        jint(req, "peer_port", &slot->peer_port);
        jint(req, "peer_l2", &slot->peer_l2);
        jint(req, "peer_photon", &slot->peer_photon);
        jstr(req, "peer_address", slot->peer_host, sizeof(slot->peer_host));
        mlock(slot->sk, sizeof(slot->sk));
        mlock(slot->active_key, sizeof(slot->active_key));
        mlock(slot->hold_key, sizeof(slot->hold_key));
        mlock(slot->standby_key, sizeof(slot->standby_key));
        open_extra(slot);
        fp = fopen("qln-sae.json", "w");
        if (fp != NULL) {
            fprintf(fp, "{\"sae_id\":\"%s\",\"peer_sae_id\":\"%s\"}\n", sae, peer);
            fclose(fp);
        }
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strstr(path, "/public-key") != NULL && strcmp(method, "GET") == 0 && g_role == ROLE_NODE) {
        char hex[PQC_DSA_PUB_LEN * 2u + 1u];
        qln_link_row *slot = link_from_path(path);

        if (slot == NULL || hex_out(slot->pk, PQC_DSA_PUB_LEN, hex, sizeof(hex)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        snprintf(msg, sizeof(msg), "{\"public_key\":\"%s\"}", hex);
        return reply(t, 200, "OK", msg);
    }
    if (strcmp(path, "/restconf/data/qln:public-key") == 0 && strcmp(method, "GET") == 0) {
        char hex[PQC_DSA_PUB_LEN * 2u + 1u];

        if (hex_out(g_pk, PQC_DSA_PUB_LEN, hex, sizeof(hex)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        snprintf(msg, sizeof(msg), "{\"public_key\":\"%s\"}", hex);
        return reply(t, 200, "OK", msg);
    }
    if (strstr(path, "/peer-public-key") != NULL && strcmp(method, "PUT") == 0 && g_role == ROLE_NODE) {
        char hex[PQC_DSA_PUB_LEN * 2u + 8u];
        uint8_t pub[PQC_DSA_PUB_LEN];
        qln_link_row *slot = link_from_path(path);

        if (jstr(req, "public_key", hex, sizeof(hex)) != QLN_OK || hex_in(hex, pub, PQC_DSA_PUB_LEN) != QLN_OK || slot == NULL) {
            return reply(t, 400, "Bad Request", "{\"message\":\"length\"}");
        }
        memcpy(slot->peer_pk, pub, sizeof(pub));
        slot->have_peer = 1;
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strstr(path, "/status") != NULL && strcmp(method, "GET") == 0 && g_role == ROLE_NODE) {
        qln_link_row *slot = link_from_path(path);
        const char *enc = slot != NULL ? slot->enc : "none";
        const char *sb = slot != NULL ? slot->standby : "empty";
        const char *peer = slot != NULL && slot->have_peer ? "up" : "down";
        int pool = slot != NULL ? slot->pool : 0;

        {
            time_t now = time(NULL);
            int since_switch = -1;
            int next_switch = -1;
            int heard_age = -1;
            int quiet = 0;
            int l2 = 0;
            int photon_port = 0;
            int peer_l2 = 0;
            int peer_photon = 0;
            const char *qkd = "photon";
            const char *enc_upd = "idle";
            const char *photon_state = "down";
            const char *role = "slave";

            if (slot != NULL) {
                if (slot->switched != 0 && now >= slot->switched) {
                    time_t delta = now - slot->switched;

                    since_switch = delta > 86400 ? 86400 : (int)delta;
                    if (g_switch > 0 && since_switch >= g_switch) {
                        next_switch = 0;
                    } else if (g_switch > since_switch) {
                        next_switch = g_switch - since_switch;
                    }
                }
                if (slot->heard != 0 && now >= slot->heard) {
                    time_t delta = now - slot->heard;

                    heard_age = delta > 86400 ? 86400 : (int)delta;
                }
                quiet = slot->quiet ? 1 : 0;
                l2 = slot->l2_port;
                photon_port = slot->photon_port;
                peer_l2 = slot->peer_l2;
                peer_photon = slot->peer_photon;
                if (qln_id_cmp(&slot->sae, &slot->peer) < 0) {
                    role = "master";
                }
                if (strcmp(enc, "active") == 0) {
                    photon_state = "up";
                }
                if (slot->quiet || strcmp(enc, "expired") == 0) {
                    qkd = "stopped";
                    enc_upd = "expired";
                } else if (slot->have_hold && !slot->have_active) {
                    qkd = "hold";
                } else if (slot->have_active && strcmp(sb, "ready") == 0) {
                    qkd = "ready";
                    enc_upd = next_switch == 0 ? "due" : "armed";
                } else if (slot->have_active) {
                    qkd = "copy";
                    enc_upd = "armed";
                }
            }
            snprintf(msg, sizeof(msg),
                     "{\"node\":\"up\",\"link\":\"up\",\"peer\":\"%s\",\"kme\":\"%s\",\"stored_key_count\":%d,"
                     "\"enc\":\"%s\",\"standby\":\"%s\",\"switch_seconds\":%d,\"key_life\":%d,"
                     "\"since_switch\":%d,\"next_switch\":%d,\"heard_age\":%d,\"quiet\":%d,"
                     "\"photon_state\":\"%s\",\"role\":\"%s\",\"qkd\":\"%s\",\"enc_update\":\"%s\","
                     "\"l2_port\":%d,\"photon_port\":%d,\"peer_l2\":%d,\"peer_photon\":%d}",
                     peer, g_have_kme ? "up" : "down", pool, enc, sb, g_switch, (int)QLN_KEY_LIFE, since_switch,
                     next_switch, heard_age, quiet, photon_state, role, qkd, enc_upd, l2, photon_port, peer_l2,
                     peer_photon);
        }
        return reply(t, 200, "OK", msg);
    }
    if (strcmp(path, "/restconf/data/qln:logging") == 0 && g_role == ROLE_NODE) {
        if (strcmp(method, "PUT") == 0) {
            int on = 0;

            jint(req, "headers", &on);
            g_log_hdr = on ? 1 : 0;
            return reply(t, 200, "OK", "{\"ok\":true}");
        }
        if (strcmp(method, "GET") == 0) {
            static char page[16384];
            int kept = g_log_pos < 128 ? g_log_pos : 128;
            int show = kept > 24 ? 24 : kept;
            int begin = g_log_pos - show;
            int n;
            int row_i;

            n = snprintf(page, sizeof(page), "{\"headers\":%d,\"lines\":[", g_log_hdr);
            if (n < 0) {
                return reply(t, 503, "Service Unavailable", "{\"message\":\"log\"}");
            }
            while (show > 1) {
                size_t need = (size_t)n;
                int fit = 1;
                int k;

                for (k = 0; k < show; k++) {
                    size_t len = strlen(g_log_line[(begin + k) % 128]);

                    if (need + len + 4u >= sizeof(page)) {
                        fit = 0;
                        break;
                    }
                    need += len + 1u;
                }
                if (fit != 0) {
                    break;
                }
                begin++;
                show--;
            }
            for (row_i = 0; row_i < show; row_i++) {
                const char *row = g_log_line[(begin + row_i) % 128];

                n += snprintf(page + n, sizeof(page) - (size_t)n, "%s\"%s\"", row_i == 0 ? "" : ",", row);
            }
            if ((size_t)n + 3u < sizeof(page)) {
                snprintf(page + n, sizeof(page) - (size_t)n, "]}");
            }
            return reply(t, 200, "OK", page);
        }
    }
    if (strcmp(path, "/restconf/data/qln:key-switch") == 0 && strcmp(method, "PUT") == 0) {
        int sec = g_switch;

        jint(req, "switch_seconds", &sec);
        if (sec < (int)QLN_SWITCH_MIN || sec > (int)QLN_SWITCH_MAX) {
            return reply(t, 400, "Bad Request", "{\"message\":\"range\"}");
        }
        g_switch = sec;
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strcmp(path, "/api/v1/server") == 0) {
        char self[QLN_ID_TEXT_MAX];

        if (qln_id_format(&g_self, self, sizeof(self)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        snprintf(msg, sizeof(msg),
                 "{\"qkms_id\":\"%s\",\"version\":\"%s\",\"operators\":%d,\"devices\":%d,\"nodes\":%d,\"kmes\":%d,\"links\":%d}",
                 self, qln_version(), g_have_op ? 1 : 0, g_ndev, g_nnode, g_nkme, g_nlink);
        return reply(t, 200, "OK", msg);
    }
    if ((strcmp(path, "/") == 0 || strcmp(path, "/console") == 0 || strncmp(path, "/console/", 9) == 0) &&
        strcmp(method, "GET") == 0 && g_role == ROLE_QKMS) {
        return reply_body(t, 200, "OK", "text/html; charset=utf-8", qln_console_html());
    }
    if (strcmp(path, "/api/v1/inventory") == 0 && strcmp(method, "GET") == 0 && g_role == ROLE_QKMS) {
        char page[16384];

        if (qln_op_inventory(page, sizeof(page)) != 200) {
            return reply(t, 400, "Bad Request", "{\"message\":\"size\"}");
        }
        return reply(t, 200, "OK", page);
    }
    if (strcmp(path, "/api/v1/cli") == 0 && strcmp(method, "POST") == 0 && g_role == ROLE_QKMS) {
        char line[160];
        char shown[16384];
        char prompt[40];
        char page[24576];
        size_t o = 0;
        size_t nch;

        if (jstr(req, "line", line, sizeof(line)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        if (qln_op_cli(line, shown, sizeof(shown), prompt, sizeof(prompt)) != 200) {
            return reply(t, 400, "Bad Request", "{\"message\":\"cli\"}");
        }
        o += (size_t)snprintf(page + o, sizeof(page) - o, "{\"prompt\":\"%s\",\"output\":\"", prompt);
        for (nch = 0; shown[nch] != '\0' && o + 8u < sizeof(page); nch++) {
            char c = shown[nch];

            if (c == '\\' || c == '"') {
                page[o++] = '\\';
                page[o++] = c;
            } else if (c == '\n') {
                page[o++] = '\\';
                page[o++] = 'n';
            } else {
                page[o++] = c;
            }
        }
        if (o + 3u >= sizeof(page)) {
            return reply(t, 400, "Bad Request", "{\"message\":\"size\"}");
        }
        page[o++] = '"';
        page[o++] = '}';
        page[o] = '\0';
        return reply(t, 200, "OK", page);
    }
    if (strncmp(path, "/api/v1/links/", 14) == 0 && strcmp(method, "DELETE") == 0 && g_role == ROLE_QKMS) {
        int code = qln_op_drop("link", path + 14);

        if (code == 503) {
            return reply(t, 503, "Service Unavailable", "{\"message\":\"down\"}");
        }
        if (code != 200) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        return reply(t, 204, "No Content", NULL);
    }
    if (strcmp(path, "/api/v1/key-switch") == 0 && strcmp(method, "PUT") == 0 && g_role == ROLE_QKMS) {
        int sec = g_switch;

        jint(req, "switch_seconds", &sec);
        if (qln_op_switch(sec) != 200) {
            return reply(t, 400, "Bad Request", "{\"message\":\"range\"}");
        }
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strcmp(path, "/api/v1/devices") == 0 && strcmp(method, "POST") == 0 && g_role == ROLE_QKMS) {
        char idt[QLN_ID_TEXT_MAX];
        char host[64];
        int port = 443;
        int code;

        if (jstr(req, "device_id", idt, sizeof(idt)) != QLN_OK || jstr(req, "address", host, sizeof(host)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        jint(req, "port", &port);
        code = qln_op_device(idt, host, port);
        if (code == 409) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        if (code != 200) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        return reply(t, 200, "OK", "{\"ok\":true,\"public_key\":\"enrolled\"}");
    }
    if (strcmp(path, "/api/v1/nodes") == 0 && strcmp(method, "POST") == 0 && g_role == ROLE_QKMS) {
        char node[QLN_ID_TEXT_MAX];
        char kme[QLN_ID_TEXT_MAX];
        char dev[QLN_ID_TEXT_MAX];
        int code;

        if (jstr(req, "node_id", node, sizeof(node)) != QLN_OK || jstr(req, "kme_id", kme, sizeof(kme)) != QLN_OK ||
            jstr(req, "device_id", dev, sizeof(dev)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        code = qln_op_node(dev, node, kme);
        if (code == 409) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        if (code == 503) {
            return reply(t, 503, "Service Unavailable", "{\"message\":\"down\"}");
        }
        if (code != 200) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strcmp(path, "/api/v1/members") == 0 && strcmp(method, "POST") == 0 && g_role == ROLE_QKMS) {
        char kme[QLN_ID_TEXT_MAX];
        char node[QLN_ID_TEXT_MAX];
        char host[64];
        int port = 443;
        int code;

        if (jstr(req, "kme_id", kme, sizeof(kme)) != QLN_OK || jstr(req, "node_id", node, sizeof(node)) != QLN_OK ||
            jstr(req, "address", host, sizeof(host)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        jint(req, "port", &port);
        code = qln_op_member(kme, node, host, port);
        if (code == 409) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        if (code == 503) {
            return reply(t, 503, "Service Unavailable", "{\"message\":\"down\"}");
        }
        if (code != 200) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strcmp(path, "/api/v1/saes") == 0 && strcmp(method, "POST") == 0 && g_role == ROLE_QKMS) {
        char err[64];

        if (g_nlink >= 16) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        if (commission_link(req, err, sizeof(err)) != QLN_OK) {
            snprintf(msg, sizeof(msg), "{\"message\":\"%s\"}", err);
            if (strcmp(err, "cap") == 0) {
                return reply(t, 409, "Conflict", msg);
            }
            return reply(t, 503, "Service Unavailable", msg);
        }
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strcmp(path, "/restconf/data/qln:node") == 0 && strcmp(method, "PUT") == 0 && g_role == ROLE_NODE) {
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strncmp(path, "/restconf/data/qln:neighbor=", 28) == 0 && strcmp(method, "DELETE") == 0 && g_role == ROLE_KME) {
        int slot;

        for (slot = 0; slot < 8; slot++) {
            char have[QLN_ID_TEXT_MAX];

            if (g_nb[slot].used && qln_id_format(&g_nb[slot].id, have, sizeof(have)) == QLN_OK && strcmp(have, path + 28) == 0) {
                g_nb[slot].used = 0;
            }
        }
        return reply(t, 204, "No Content", NULL);
    }
    if (strncmp(path, "/restconf/data/qln:sae=", 23) == 0 && strcmp(method, "DELETE") == 0 && g_role == ROLE_KME) {
        qln_id sid;

        if (parse_id(path + 23, &sid) == QLN_OK) {
            int s;

            for (s = 0; s < (int)QLN_MAX_SAE; s++) {
                if (g_sae[s].used && qln_id_cmp(&g_sae[s].sae, &sid) == 0) {
                    g_sae[s].used = 0;
                }
            }
        }
        return reply(t, 204, "No Content", NULL);
    }
    if (strncmp(path, "/restconf/data/qln:certificate=", 31) == 0 && strcmp(method, "DELETE") == 0) {
        int slot;

        for (slot = 0; slot < 8; slot++) {
            if (g_cert_used[slot] && strcmp(g_cert_id[slot], path + 31) == 0) {
                g_cert_used[slot] = 0;
                g_cert_b64[slot][0] = '\0';
            }
        }
        return reply(t, 204, "No Content", NULL);
    }
    if (strcmp(path, "/restconf/data/qln:certificate") == 0 && strcmp(method, "GET") == 0) {
        uint8_t der[8192];
        char text[QLN_ID_TEXT_MAX];
        char b64[12000];
        static char page[13000];
        size_t n = 0;

        if (qln_id_format(&g_self, text, sizeof(text)) != QLN_OK ||
            qln_tls_local_cert(g_sk, sizeof(g_sk), g_pk, text, der, sizeof(der), &n) != QLN_OK ||
            b64_encode(der, n, b64, sizeof(b64)) != QLN_OK ||
            snprintf(page, sizeof(page), "{\"certificate\":\"%s\"}", b64) < 0) {
            return reply(t, 503, "Service Unavailable", "{\"message\":\"certificate\"}");
        }
        return reply(t, 200, "OK", page);
    }
    if ((strcmp(path, "/restconf/data/qln:certificate") == 0 || strncmp(path, "/restconf/data/qln:certificate=", 31) == 0) &&
        strcmp(method, "PUT") == 0) {
        static char cert[12000];
        const char *who = path[30] == '=' ? path + 31 : "local";
        int slot;
        int free_slot = -1;

        if (jstr(req, "certificate", cert, sizeof(cert)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"certificate\"}");
        }
        if (strlen(cert) <= 44u) {
            return reply(t, 400, "Bad Request", "{\"message\":\"key\"}");
        }
        for (slot = 0; slot < 8; slot++) {
            if (g_cert_used[slot] && strcmp(g_cert_id[slot], who) == 0) {
                free_slot = slot;
                break;
            }
            if (!g_cert_used[slot] && free_slot < 0) {
                free_slot = slot;
            }
        }
        if (free_slot < 0 || snprintf(g_cert_id[free_slot], sizeof(g_cert_id[free_slot]), "%s", who) < 0 ||
            snprintf(g_cert_b64[free_slot], sizeof(g_cert_b64[free_slot]), "%s", cert) < 0) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        g_cert_used[free_slot] = 1;
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strncmp(path, "/restconf/data/qln:neighbor=", 28) == 0 && strcmp(method, "PUT") == 0 && g_role == ROLE_KME) {
        char peer[QLN_ID_TEXT_MAX];
        char host[64];
        int slot;
        int port = 443;

        if (jstr(req, "peer_kme_id", peer, sizeof(peer)) != QLN_OK || jstr(req, "address", host, sizeof(host)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        jint(req, "port", &port);
        for (slot = 0; slot < 8; slot++) {
            char have[QLN_ID_TEXT_MAX];

            if (g_nb[slot].used && qln_id_format(&g_nb[slot].id, have, sizeof(have)) == QLN_OK && strcmp(have, peer) == 0) {
                snprintf(g_nb[slot].host, sizeof(g_nb[slot].host), "%s", host);
                g_nb[slot].port = port;
                return reply(t, 200, "OK", "{\"ok\":true}");
            }
        }
        for (slot = 0; slot < 8; slot++) {
            if (!g_nb[slot].used) {
                break;
            }
        }
        if (slot == 8) {
            return reply(t, 409, "Conflict", "{\"message\":\"cap\"}");
        }
        if (parse_id(peer, &g_nb[slot].id) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"id\"}");
        }
        snprintf(g_nb[slot].host, sizeof(g_nb[slot].host), "%s", host);
        g_nb[slot].port = port;
        g_nb[slot].used = 1;
        return reply(t, 200, "OK", "{\"ok\":true}");
    }
    if (strcmp(path, "/api/v1/status") == 0 && strcmp(method, "GET") == 0 && g_role == ROLE_QKMS) {
        char page[16384];

        if (qkms_status(page, sizeof(page)) != QLN_OK) {
            return reply(t, 200, "OK", "{\"links\":[],\"stored_key_count\":0,\"enc\":\"none\",\"standby\":\"empty\"}");
        }
        return reply(t, 200, "OK", page);
    }
    if (strcmp(path, "/api/v1/confirm") == 0 && strcmp(method, "POST") == 0 && g_role == ROLE_KME) {
        char kid_text[48];
        char hash[80];
        uint8_t kid[16];
        uint8_t dig[32];
        char have[80];
        int b;

        if (jstr(req, "key_ID", kid_text, sizeof(kid_text)) != QLN_OK || jstr(req, "key_hash", hash, sizeof(hash)) != QLN_OK ||
            qln_key_id_parse(kid, kid_text, strlen(kid_text)) != QLN_OK) {
            return reply(t, 400, "Bad Request", "{\"message\":\"missing\"}");
        }
        for (b = 0; b < 64; b++) {
            if (!g_block[b].used || memcmp(g_block[b].kid, kid, 16) != 0) {
                continue;
            }
            if (pqc_sha256(g_block[b].key, 32, dig) != PQC_OK || hex_out(dig, 32, have, sizeof(have)) != QLN_OK) {
                return reply(t, 400, "Bad Request", "{\"message\":\"hash\"}");
            }
            pqc_cleanse(dig, sizeof(dig));
            if (strcmp(have, hash) != 0) {
                pqc_cleanse(g_block[b].key, 32);
                g_block[b].used = 0;
                return reply(t, 200, "OK", "{\"status\":2}");
            }
            g_block[b].ready = 1;
            g_block[b].ready_at = time(NULL);
            return reply(t, 200, "OK", "{\"status\":0}");
        }
        return reply(t, 200, "OK", "{\"status\":1}");
    }
    if (strcmp(path, "/kmapi/versions") == 0) {
        return reply(t, 200, "OK", "{\"versions\":[\"v1\"]}");
    }
    if (strncmp(path, "/kmapi/v1/ext_keys", 18) == 0) {
        const char *targets;
        const char *end;
        char initiator[80];
        char key_id[48];
        char value[80];
        uint8_t key[32];
        size_t key_len = 0;
        int hops = 0;
        int slot;

        if (req != NULL && (strstr(req, "key_ID") != NULL || strstr(req, "\"key\"") != NULL)) {
            return reply(t, 400, "Bad Request", "{\"message\":\"problem_details\"}");
        }
        if (strcmp(path, "/kmapi/v1/ext_keys/ack") == 0) {
            char status_text[32];

            if (jstr(req, "ack_status", status_text, sizeof(status_text)) != QLN_OK ||
                (strcmp(status_text, "relayed") != 0 && strcmp(status_text, "voided") != 0 &&
                 strcmp(status_text, "failed") != 0 && strcmp(status_text, "failed to void") != 0 &&
                 strcmp(status_text, "key not present") != 0)) {
                return reply(t, 400, "Bad Request", "{\"message\":\"problem_details\"}");
            }
            return reply(t, 200, "OK", "{\"ok\":true}");
        }
        if (strcmp(path, "/kmapi/v1/ext_keys/void") == 0) {
            if (req != NULL && strstr(req, "key_ids") != NULL && strstr(req, "{") != NULL &&
                strstr(strstr(req, "key_ids"), "{") != NULL) {
                return reply(t, 400, "Bad Request", "{\"message\":\"problem_details\"}");
            }
            return reply(t, 200, "OK", "{\"ack_status\":\"voided\"}");
        }
        if (jstr(req, "initiator_sae_id", initiator, sizeof(initiator)) != QLN_OK || strlen(initiator) > 64u) {
            return reply(t, 400, "Bad Request", "{\"message\":\"problem_details\"}");
        }
        targets = strstr(req, "target_sae_ids");
        if (targets != NULL) {
            targets = strchr(targets, '[');
            end = targets == NULL ? NULL : strchr(targets, ']');
            if (targets != NULL && end != NULL && memchr(targets, ',', (size_t)(end - targets)) != NULL) {
                return reply(t, 503, "Service Unavailable", "{\"message\":\"problem_details\"}");
            }
        }
        jint(req, "hops", &hops);
        if (hops > (int)QLN_MAX_HOP) {
            return reply(t, 400, "Bad Request", "{\"message\":\"problem_details\"}");
        }
        if (jstr(req, "key_id", key_id, sizeof(key_id)) != QLN_OK || jstr(req, "value", value, sizeof(value)) != QLN_OK ||
            b64_decode(value, key, sizeof(key), &key_len) != QLN_OK || key_len != 32u) {
            pqc_cleanse(key, sizeof(key));
            return reply(t, 400, "Bad Request", "{\"message\":\"problem_details\"}");
        }
        slot = -1;
        for (i = 0; i < 64; i++) {
            if (!g_block[i].used) {
                slot = i;
                break;
            }
        }
        if (slot < 0) {
            pqc_cleanse(key, sizeof(key));
            return reply(t, 503, "Service Unavailable", "{\"ack_status\":\"failed\"}");
        }
        g_block[slot].used = 1;
        g_block[slot].ready = 1;
        g_block[slot].ready_at = time(NULL);
        memcpy(g_block[slot].key, key, 32);
        pqc_cleanse(key, sizeof(key));
        if (qln_key_id_parse(g_block[slot].kid, key_id, strlen(key_id)) != QLN_OK) {
            pqc_cleanse(g_block[slot].key, 32);
            g_block[slot].used = 0;
            return reply(t, 400, "Bad Request", "{\"message\":\"problem_details\"}");
        }
        (void)initiator;
        return reply(t, 202, "Accepted", "{\"ack_status\":\"relayed\"}");
    }
    return reply(t, 400, "Bad Request", "{\"message\":\"path\"}");
}

static int handle_one(qln_tls *t)
{
    char buf[16384];
    size_t n = 0;
    char method[8];
    char path[512];
    const char *body;
    const qln_id *caller;
    int i;

    if (http_read(t, buf, sizeof(buf), &n) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (sscanf(buf, "%7s %511s", method, path) != 2) {
        return reply(t, 400, "Bad Request", "{\"message\":\"request\"}");
    }
    body = strstr(buf, "\r\n\r\n");
    if (body != NULL) {
        body += 4;
    }
    caller = qln_tls_peer(t);
    if (caller == NULL) {
        return reply(t, 401, "Unauthorized", NULL);
    }
    if (strncmp(path, "/api/v1/keys/", 13) == 0 && g_role == ROLE_KME) {
        return handle_kme_key(t, method, path, buf, caller);
    }
    (void)i;
    return handle_rest(t, method, path, buf);
}

static qln_link_row *link_from_path(const char *path)
{
    const char *p = strstr(path, "qln:link=");
    char text[QLN_ID_TEXT_MAX];
    qln_id id;
    size_t n = 0;
    int i;

    if (p == NULL) {
        return g_link[0].used ? &g_link[0] : NULL;
    }
    p += 9;
    while (*p != '\0' && *p != '/' && n + 1u < sizeof(text)) {
        text[n++] = *p++;
    }
    text[n] = '\0';
    if (parse_id(text, &id) != QLN_OK) {
        return g_link[0].used ? &g_link[0] : NULL;
    }
    for (i = 0; i < 16; i++) {
        if (g_link[i].used && qln_id_cmp(&g_link[i].sae, &id) == 0) {
            return &g_link[i];
        }
    }
    return NULL;
}

static int open_extra(qln_link_row *link)
{
    if (link->photon_port > 1024 && link->ph_fd < 0) {
        link->ph_fd = tcp_listen(g_host, link->photon_port);
    }
    if (link->l2_port > 1024 && link->l2_fd < 0) {
        link->l2_fd = tcp_listen(g_host, link->l2_port);
    }
    return QLN_OK;
}

static int read_n(qln_tls *t, uint8_t *buf, size_t need)
{
    size_t off = 0;

    while (off < need) {
        size_t got = 0;

        if (qln_tls_read(t, buf + off, need - off, &got) != QLN_OK || got == 0u) {
            return QLN_ERR_STATE;
        }
        off += got;
    }
    return QLN_OK;
}

static void hdr_log_at(const qln_link_row *link, const char *dir, const char *whom, const char *what);

static void install_key(qln_link_row *link, const uint8_t key[32], const uint8_t kid[16])
{
    memcpy(link->active_key, key, 32);
    memcpy(link->active_kid, kid, 16);
    memcpy(link->standby_key, key, 32);
    memcpy(link->standby_kid, kid, 16);
    link->have_active = 1;
    link->have_hold = 0;
    link->quiet = 0;
    link->pool = 0;
    link->heard = time(NULL);
    link->switched = link->heard;
    snprintf(link->enc, sizeof(link->enc), "active");
    snprintf(link->standby, sizeof(link->standby), "ready");
    pqc_cleanse(link->hold_key, sizeof(link->hold_key));
    {
        char id[48];
        char what[80];

        if (qln_key_id_format(kid, id, sizeof(id)) != QLN_OK) {
            snprintf(id, sizeof(id), "-");
        }
        snprintf(what, sizeof(what), "install active id %s", id);
        hdr_log_at(link, "local", "enc", what);
    }
}

static void hdr_kme(const qln_link_row *link, const char *dir, const char *what);

static int deposit_local(qln_link_row *link, const uint8_t key[32], const uint8_t kid[16])
{
    char peer[QLN_ID_TEXT_MAX];
    char kid_text[48];
    char b64[80];
    char path[160];
    char body[256];
    char resp[512];
    int st = 0;

    if (qln_id_format(&link->peer, peer, sizeof(peer)) != QLN_OK || qln_key_id_format(kid, kid_text, sizeof(kid_text)) != QLN_OK ||
        b64_encode(key, 32, b64, sizeof(b64)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/api/v1/keys/%s/deposit", peer);
    snprintf(body, sizeof(body), "{\"key_ID\":\"%s\",\"key\":\"%s\"}", kid_text, b64);
    {
        char what[160];

        snprintf(what, sizeof(what), "POST deposit {id:%s,key:%s}", kid_text, b64);
        hdr_kme(link, "tx", what);
    }
    pqc_cleanse(b64, sizeof(b64));
    if (https(g_kme_host, g_kme_port, link->sk, link->pk, &link->sae, &g_kme, "POST", path, body, &st, resp, sizeof(resp)) !=
            QLN_OK ||
        st != 200) {
        pqc_cleanse(body, sizeof(body));
        hdr_kme(link, "rx", "deposit failed");
        return QLN_ERR_STATE;
    }
    pqc_cleanse(body, sizeof(body));
    hdr_kme(link, "rx", "deposit 200");
    return QLN_OK;
}

static void kme_confirm(qln_block *mine)
{
    qln_sae_row *row = find_sae(&mine->owner);
    uint8_t dig[32];
    char hash[80];
    char kid[48];
    char body[180];
    char resp[256];
    int st = 0;
    int i;

    if (row == NULL || qln_id_cmp(&row->peer_kme, &g_self) == 0) {
        return;
    }
    for (i = 0; i < 8; i++) {
        if (!g_nb[i].used || qln_id_cmp(&g_nb[i].id, &row->peer_kme) != 0) {
            continue;
        }
        if (pqc_sha256(mine->key, 32, dig) != PQC_OK || hex_out(dig, 32, hash, sizeof(hash)) != QLN_OK ||
            qln_key_id_format(mine->kid, kid, sizeof(kid)) != QLN_OK) {
            pqc_cleanse(dig, sizeof(dig));
            return;
        }
        pqc_cleanse(dig, sizeof(dig));
        snprintf(body, sizeof(body), "{\"key_ID\":\"%s\",\"key_hash\":\"%s\"}", kid, hash);
        if (https(g_nb[i].host, g_nb[i].port, g_sk, g_pk, &g_self, &row->peer_kme, "POST", "/api/v1/confirm", body, &st, resp,
                  sizeof(resp)) == QLN_OK &&
            st == 200 && strstr(resp, "\"status\":0") != NULL) {
            mine->ready = 1;
            mine->ready_at = time(NULL);
        } else if (st == 200 && strstr(resp, "\"status\":2") != NULL) {
            pqc_cleanse(mine->key, 32);
            mine->used = 0;
            mine->ready = 0;
        }
        return;
    }
}

static void sock_wait(int fd, int sec)
{
    struct timeval tv;

    tv.tv_sec = sec;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int fd_write(int fd, const uint8_t *p, size_t n)
{
    size_t off = 0;

    while (off < n) {
        ssize_t got = send(fd, p + off, n - off, MSG_NOSIGNAL);

        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return QLN_ERR_STATE;
        }
        if (got == 0) {
            return QLN_ERR_STATE;
        }
        off += (size_t)got;
    }
    return QLN_OK;
}

static int fd_read(int fd, uint8_t *p, size_t n)
{
    size_t off = 0;

    while (off < n) {
        ssize_t got = recv(fd, p + off, n - off, 0);

        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return QLN_ERR_STATE;
        }
        if (got == 0) {
            return QLN_ERR_STATE;
        }
        off += (size_t)got;
    }
    return QLN_OK;
}

static void put16(uint8_t *p, int v)
{
    p[0] = (uint8_t)((unsigned)v >> 8);
    p[1] = (uint8_t)v;
}

static void pkt_hex(char *dst, size_t cap, const uint8_t *raw, size_t n)
{
    size_t i;
    size_t o = 0;

    if (dst == NULL || cap == 0u) {
        return;
    }
    dst[0] = '\0';
    if (raw == NULL) {
        return;
    }
    for (i = 0; i < n; i++) {
        int wrote;

        if (o + 3u >= cap) {
            break;
        }
        wrote = snprintf(dst + o, cap - o, "%02x", (unsigned)raw[i]);
        if (wrote < 0) {
            break;
        }
        o += (size_t)wrote;
    }
}

static void hdr_log_at(const qln_link_row *link, const char *dir, const char *whom, const char *what)
{
    char id[QLN_ID_TEXT_MAX];
    int slot;

    if (!g_log_hdr || link == NULL || dir == NULL || whom == NULL || what == NULL) {
        return;
    }
    if (qln_id_format(&link->sae, id, sizeof(id)) != QLN_OK) {
        snprintf(id, sizeof(id), "-");
    }
    slot = g_log_pos % 128;
    snprintf(g_log_line[slot], sizeof(g_log_line[slot]), "%s %s %s %s", dir, id, whom, what);
    g_log_pos++;
}

static void hdr_log(const qln_link_row *link, const char *dir, const char *what)
{
    hdr_log_at(link, dir, "peer", what);
}

static void hdr_kme(const qln_link_row *link, const char *dir, const char *what)
{
    hdr_log_at(link, dir, "kme", what);
}

static int classical_master(qln_link_row *link)
{
    int fd;
    qln_tls_cfg cfg;
    qln_tls *tls = NULL;
    uint8_t msg[300];
    uint8_t bases[256];
    uint8_t sample[16];
    uint8_t seed[16];
    uint8_t pa[32];
    uint8_t kid[16];
    uint8_t sum[2];
    uint8_t key[32];
    int reason = 0;
    int pass = 0;
    int block = 0;
    int from = 0;
    int to = 0;
    int span;

    fd = tcp_connect(link->peer_host, link->peer_l2);
    if (fd < 0) {
        return QLN_ERR_STATE;
    }
    sock_wait(fd, 8);
    memset(&cfg, 0, sizeof(cfg));
    cfg.sk = link->sk;
    cfg.pk = link->pk;
    cfg.self_id = link->sae;
    cfg.admit = admit;
    g_expect = link->peer;
    g_expect_set = 1;
    if (qln_tls_connect(fd, &cfg, &tls) != QLN_OK) {
        g_expect_set = 0;
        close(fd);
        return QLN_ERR_STATE;
    }
    g_expect_set = 0;
    if (qln_party_bases(bases) != QLN_OK) {
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    msg[0] = 0x01;
    memcpy(msg + 1, bases, 256);
    {
        char hexb[520];
        char what[600];

        pkt_hex(hexb, sizeof(hexb), bases, sizeof(bases));
        snprintf(what, sizeof(what), "BASES type 0x01 len 257 bases %s", hexb);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, msg, 257) != QLN_OK || read_n(tls, msg, 257) != QLN_OK || msg[0] != 0x01u ||
        qln_party_peer_bases(msg + 1, &reason) != QLN_OK) {
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    {
        char hexb[520];
        char what[600];

        pkt_hex(hexb, sizeof(hexb), msg + 1, 256);
        snprintf(what, sizeof(what), "BASES type 0x01 len 257 bases %s", hexb);
        hdr_log(link, "rx", what);
    }
    if (reason != 0 || qln_party_sample(sample) != QLN_OK) {
        msg[0] = 0x05;
        msg[1] = (uint8_t)(reason == 0 ? 2 : reason);
        qln_tls_write(tls, msg, 2);
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    msg[0] = 0x02;
    memcpy(msg + 1, sample, 16);
    {
        char hexb[40];
        char what[80];

        pkt_hex(hexb, sizeof(hexb), sample, sizeof(sample));
        snprintf(what, sizeof(what), "SAMPLE type 0x02 len 17 bits %s", hexb);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, msg, 17) != QLN_OK || read_n(tls, msg, 17) != QLN_OK || msg[0] != 0x02u ||
        qln_party_peer_sample(msg + 1, &reason) != QLN_OK || reason != 0 || qln_party_seed_a(seed) != QLN_OK) {
        msg[0] = 0x05;
        msg[1] = (uint8_t)(reason == 0 ? 1 : reason);
        qln_tls_write(tls, msg, 2);
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    {
        char hexb[40];
        char what[80];

        pkt_hex(hexb, sizeof(hexb), msg + 1, 16);
        snprintf(what, sizeof(what), "SAMPLE type 0x02 len 17 bits %s", hexb);
        hdr_log(link, "rx", what);
    }
    msg[0] = 0x03;
    msg[1] = 0;
    memcpy(msg + 2, seed, 16);
    {
        char hexb[40];
        char what[96];

        pkt_hex(hexb, sizeof(hexb), seed, sizeof(seed));
        snprintf(what, sizeof(what), "PARITY seed type 0x03 len 18 pass 0 seed %s", hexb);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, msg, 18) != QLN_OK) {
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    while ((span = qln_party_span(&pass, &block, &from, &to)) == 1) {
        int mine = qln_party_parity(from, to);
        int peer;

        msg[0] = 0x03;
        msg[1] = (uint8_t)pass;
        put16(msg + 2, block);
        put16(msg + 4, from);
        put16(msg + 6, to);
        msg[8] = (uint8_t)mine;
        {
            char what[96];

            snprintf(what, sizeof(what), "PARITY type 0x03 pass %d block %d from %d to %d parity %d len 9", pass, block, from, to,
                     mine);
            hdr_log(link, "tx", what);
        }
        if (qln_tls_write(tls, msg, 9) != QLN_OK || read_n(tls, msg, 9) != QLN_OK || msg[0] != 0x03u) {
            qln_tls_close(tls);
            return QLN_ERR_STATE;
        }
        {
            char what[96];

            snprintf(what, sizeof(what), "PARITY type 0x03 pass %d block %d from %d to %d parity %d len 9", pass, block, from, to,
                     msg[8]);
            hdr_log(link, "rx", what);
        }
        peer = msg[8];
        qln_party_advance(mine, peer, from, to);
    }
    if (span < 0 || qln_party_finish_a(pa, kid, sum, key, &reason) != QLN_OK || reason != 0) {
        msg[0] = 0x05;
        msg[1] = (uint8_t)(reason == 0 ? 4 : reason);
        qln_tls_write(tls, msg, 2);
        pqc_cleanse(key, sizeof(key));
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    msg[0] = 0x04;
    memcpy(msg + 1, pa, 32);
    memcpy(msg + 33, kid, 16);
    memcpy(msg + 49, sum, 2);
    {
        char hexb[8];
        char seedhex[72];
        char id[48];
        char what[200];

        pkt_hex(seedhex, sizeof(seedhex), pa, sizeof(pa));
        if (qln_key_id_format(kid, id, sizeof(id)) != QLN_OK) {
            snprintf(id, sizeof(id), "-");
        }
        pkt_hex(hexb, sizeof(hexb), sum, sizeof(sum));
        snprintf(what, sizeof(what), "FINISH type 0x04 len 51 seed %s id %s checksum %s", seedhex, id, hexb);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, msg, 51) != QLN_OK) {
        pqc_cleanse(key, sizeof(key));
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    qln_tls_close(tls);
    memcpy(link->hold_key, key, 32);
    memcpy(link->hold_kid, kid, 16);
    link->have_hold = 1;
    pqc_cleanse(key, sizeof(key));
    return deposit_local(link, link->hold_key, link->hold_kid);
}

static int classical_slave(qln_link_row *link, qln_tls *tls)
{
    uint8_t msg[300];
    uint8_t bases[256];
    uint8_t sample[16];
    uint8_t key[32];
    int reason = 0;
    int pass = 0;
    int block = 0;
    int from = 0;
    int to = 0;
    int span;

    if (read_n(tls, bases, 256) != QLN_OK || qln_party_peer_bases(bases, &reason) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    {
        char hexb[520];
        char what[600];

        pkt_hex(hexb, sizeof(hexb), bases, sizeof(bases));
        snprintf(what, sizeof(what), "BASES type 0x01 len 257 bases %s", hexb);
        hdr_log(link, "rx", what);
    }
    if (reason != 0 || qln_party_bases(bases) != QLN_OK) {
        msg[0] = 0x05;
        msg[1] = (uint8_t)(reason == 0 ? 2 : reason);
        qln_tls_write(tls, msg, 2);
        return QLN_ERR_STATE;
    }
    msg[0] = 0x01;
    memcpy(msg + 1, bases, 256);
    {
        char hexb[520];
        char what[600];

        pkt_hex(hexb, sizeof(hexb), bases, sizeof(bases));
        snprintf(what, sizeof(what), "BASES type 0x01 len 257 bases %s", hexb);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, msg, 257) != QLN_OK || read_n(tls, msg, 17) != QLN_OK || msg[0] != 0x02u) {
        return QLN_ERR_STATE;
    }
    memcpy(sample, msg + 1, 16);
    {
        char hexb[40];
        char what[80];

        pkt_hex(hexb, sizeof(hexb), sample, sizeof(sample));
        snprintf(what, sizeof(what), "SAMPLE type 0x02 len 17 bits %s", hexb);
        hdr_log(link, "rx", what);
    }
    if (qln_party_peer_sample(sample, &reason) != QLN_OK || reason != 0 || qln_party_sample(sample) != QLN_OK) {
        msg[0] = 0x05;
        msg[1] = (uint8_t)(reason == 0 ? 1 : reason);
        qln_tls_write(tls, msg, 2);
        return QLN_ERR_STATE;
    }
    msg[0] = 0x02;
    memcpy(msg + 1, sample, 16);
    {
        char hexb[40];
        char what[80];

        pkt_hex(hexb, sizeof(hexb), sample, sizeof(sample));
        snprintf(what, sizeof(what), "SAMPLE type 0x02 len 17 bits %s", hexb);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, msg, 17) != QLN_OK || read_n(tls, msg, 18) != QLN_OK || msg[0] != 0x03u ||
        qln_party_seed_b(msg + 2) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    {
        char hexb[40];
        char what[96];

        pkt_hex(hexb, sizeof(hexb), msg + 2, 16);
        snprintf(what, sizeof(what), "PARITY seed type 0x03 len 18 pass 0 seed %s", hexb);
        hdr_log(link, "rx", what);
    }
    while ((span = qln_party_span(&pass, &block, &from, &to)) == 1) {
        int mine = qln_party_parity(from, to);
        int peer;

        if (read_n(tls, msg, 9) != QLN_OK || msg[0] != 0x03u) {
            return QLN_ERR_STATE;
        }
        peer = msg[8];
        {
            char what[96];

            snprintf(what, sizeof(what), "PARITY type 0x03 pass %d block %d from %d to %d parity %d len 9", pass, block, from, to,
                     peer);
            hdr_log(link, "rx", what);
            snprintf(what, sizeof(what), "PARITY type 0x03 pass %d block %d from %d to %d parity %d len 9", pass, block, from, to,
                     mine);
            hdr_log(link, "tx", what);
        }
        msg[8] = (uint8_t)mine;
        if (qln_tls_write(tls, msg, 9) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        qln_party_advance(mine, peer, from, to);
    }
    if (span < 0 || read_n(tls, msg, 51) != QLN_OK || msg[0] != 0x04u) {
        pqc_cleanse(key, sizeof(key));
        return QLN_ERR_STATE;
    }
    {
        char hexb[8];
        char seed[72];
        char id[48];
        char what[200];

        pkt_hex(seed, sizeof(seed), msg + 1, 32);
        if (qln_key_id_format(msg + 33, id, sizeof(id)) != QLN_OK) {
            snprintf(id, sizeof(id), "-");
        }
        pkt_hex(hexb, sizeof(hexb), msg + 49, 2);
        snprintf(what, sizeof(what), "FINISH type 0x04 len 51 seed %s id %s checksum %s", seed, id, hexb);
        hdr_log(link, "rx", what);
    }
    if (qln_party_finish_b(msg + 1, msg + 33, msg + 49, key, &reason) != QLN_OK || reason != 0) {
        pqc_cleanse(key, sizeof(key));
        return QLN_ERR_STATE;
    }
    memcpy(link->hold_key, key, 32);
    memcpy(link->hold_kid, msg + 33, 16);
    link->have_hold = 1;
    pqc_cleanse(key, sizeof(key));
    return deposit_local(link, link->hold_key, link->hold_kid);
}

static void photon_slave(qln_link_row *link, int fd)
{
    uint8_t hdr[5];
    uint8_t photons[QLN_PHOTON_COUNT];
    unsigned len;
    unsigned count;

    sock_wait(fd, 8);
    if (fd_read(fd, hdr, 5) != QLN_OK || hdr[0] != 0x11u) {
        close(fd);
        return;
    }
    len = ((unsigned)hdr[1] << 8) | (unsigned)hdr[2];
    count = ((unsigned)hdr[3] << 8) | (unsigned)hdr[4];
    if (len != count + 2u || count != QLN_PHOTON_COUNT || fd_read(fd, photons, count) != QLN_OK ||
        qln_party_b_open(photons) != QLN_OK) {
        close(fd);
        return;
    }
    {
        char hx[16];
        char payload[4200];
        char what[4400];

        pkt_hex(hx, sizeof(hx), hdr, sizeof(hdr));
        pkt_hex(payload, sizeof(payload), photons, count);
        snprintf(what, sizeof(what), "PHOTONS type 0x11 len %u count %u hdr %s payload %s", len, count, hx, payload);
        hdr_log(link, "rx", what);
    }
    close(fd);
    (void)link;
}

static void l2_slave(qln_link_row *link, int fd)
{
    qln_tls_cfg cfg;
    qln_tls *tls = NULL;
    char buf[512];
    char kid_text[48];
    char b64[80];
    char path[180];
    char body[256];
    char resp[512];
    uint8_t got[32];
    size_t kn = 0;
    int st = 0;
    size_t n = 0;
    struct timeval tv;

    tv.tv_sec = 3;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&cfg, 0, sizeof(cfg));
    cfg.sk = link->sk;
    cfg.pk = link->pk;
    cfg.self_id = link->sae;
    cfg.admit = admit;
    g_expect = link->peer;
    g_expect_set = 1;
    if (qln_tls_accept(fd, &cfg, &tls) != QLN_OK) {
        g_expect_set = 0;
        close(fd);
        return;
    }
    g_expect_set = 0;
    if (read_n(tls, (uint8_t *)buf, 1) != QLN_OK) {
        qln_tls_close(tls);
        return;
    }
    if (buf[0] == 0x01) {
        (void)classical_slave(link, tls);
        qln_tls_close(tls);
        return;
    }
    if (qln_tls_read(tls, (uint8_t *)buf + 1, sizeof(buf) - 2u, &n) != QLN_OK) {
        qln_tls_close(tls);
        return;
    }
    buf[n + 1u] = '\0';
    {
        char id[48];
        char active[48];
        char standby[48];
        char what[180];

        id[0] = '\0';
        active[0] = '\0';
        standby[0] = '\0';
        (void)jstr(buf, "key_ID", id, sizeof(id));
        (void)jstr(buf, "active", active, sizeof(active));
        (void)jstr(buf, "standby", standby, sizeof(standby));
        if (id[0] != '\0') {
            snprintf(what, sizeof(what), "HINT {id:%s,standby:%s,active:%s}", id, standby, active);
            hdr_log(link, "rx", what);
        } else if (standby[0] != '\0') {
            snprintf(what, sizeof(what), "JSON {active:%s,standby:%s}", active, standby);
            hdr_log(link, "rx", what);
        } else if (active[0] != '\0') {
            snprintf(what, sizeof(what), "JSON {active:%s}", active);
            hdr_log(link, "rx", what);
        }
    }
    if (jstr(buf, "key_ID", kid_text, sizeof(kid_text)) != QLN_OK) {
        char named[48];
        char mine[48];

        if (jstr(buf, "active", named, sizeof(named)) == QLN_OK && link->have_active &&
            qln_key_id_format(link->active_kid, mine, sizeof(mine)) == QLN_OK) {
            if (strcmp(named, mine) == 0 ||
                (qln_key_id_format(link->standby_kid, mine, sizeof(mine)) == QLN_OK && strcmp(named, mine) == 0)) {
                char reply_msg[80];

                link->heard = time(NULL);
                qln_key_id_format(link->active_kid, mine, sizeof(mine));
                snprintf(reply_msg, sizeof(reply_msg), "{\"active\":\"%s\"}", mine);
                {
                    char what[80];

                    snprintf(what, sizeof(what), "JSON {active:%s}", mine);
                    hdr_log(link, "tx", what);
                }
                qln_tls_write(tls, (const uint8_t *)reply_msg, strlen(reply_msg));
            } else {
                pqc_cleanse(link->active_key, sizeof(link->active_key));
                pqc_cleanse(link->standby_key, sizeof(link->standby_key));
                link->have_active = 0;
                link->quiet = 1;
                snprintf(link->enc, sizeof(link->enc), "expired");
                snprintf(link->standby, sizeof(link->standby), "empty");
            }
        }
        qln_tls_close(tls);
        return;
    }
    snprintf(path, sizeof(path), "/api/v1/keys/%s/dec_keys", "peer");
    {
        char peer[QLN_ID_TEXT_MAX];

        if (qln_id_format(&link->peer, peer, sizeof(peer)) != QLN_OK) {
            qln_tls_close(tls);
            return;
        }
        snprintf(path, sizeof(path), "/api/v1/keys/%s/dec_keys", peer);
    }
    snprintf(body, sizeof(body), "{\"key_IDs\":[{\"key_ID\":\"%s\"}]}", kid_text);
    {
        char what[96];

        snprintf(what, sizeof(what), "POST dec_keys {id:%s}", kid_text);
        hdr_kme(link, "tx", what);
    }
    if (https(g_kme_host, g_kme_port, link->sk, link->pk, &link->sae, &g_kme, "POST", path, body, &st, resp, sizeof(resp)) !=
            QLN_OK ||
        st != 200 || jstr(resp, "key", b64, sizeof(b64)) != QLN_OK || b64_decode(b64, got, sizeof(got), &kn) != QLN_OK ||
        kn != 32u || memcmp(got, link->hold_key, 32) != 0) {
        hdr_kme(link, "rx", "dec_keys failed");
        pqc_cleanse(got, sizeof(got));
        link->stop = 1;
        qln_tls_close(tls);
        return;
    }
    {
        char what[160];

        snprintf(what, sizeof(what), "dec_keys 200 {id:%s,key:%s}", kid_text, b64);
        hdr_kme(link, "rx", what);
    }
    install_key(link, got, link->hold_kid);
    pqc_cleanse(got, sizeof(got));
    qln_tls_close(tls);
}

static int photon_master(qln_link_row *link)
{
    int tries;

    for (tries = 0; tries < 16; tries++) {
        int fd;
        uint8_t hdr[5];
        uint8_t photons[QLN_PHOTON_COUNT];

        if (qln_party_a_open(photons) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        fd = tcp_connect(link->peer_host, link->peer_photon);
        if (fd < 0) {
            return QLN_ERR_STATE;
        }
        sock_wait(fd, 8);
        hdr[0] = 0x11;
        put16(hdr + 1, (int)QLN_PHOTON_COUNT + 2);
        put16(hdr + 3, (int)QLN_PHOTON_COUNT);
        {
            char hx[16];
            char payload[4200];
            char what[4400];

            pkt_hex(hx, sizeof(hx), hdr, sizeof(hdr));
            pkt_hex(payload, sizeof(payload), photons, sizeof(photons));
            snprintf(what, sizeof(what), "PHOTONS type 0x11 len 2050 count 2048 hdr %s payload %s", hx, payload);
            hdr_log(link, "tx", what);
        }
        if (fd_write(fd, hdr, 5) != QLN_OK || fd_write(fd, photons, sizeof(photons)) != QLN_OK) {
            close(fd);
            continue;
        }
        close(fd);
        if (classical_master(link) == QLN_OK) {
            return QLN_OK;
        }
    }
    return QLN_ERR_STATE;
}

static int fetch_master(qln_link_row *link)
{
    char peer[QLN_ID_TEXT_MAX];
    char path[180];
    char resp[512];
    char b64[80];
    char kid_text[48];
    uint8_t got[32];
    size_t kn = 0;
    int st = 0;
    int fd;
    qln_tls_cfg cfg;
    qln_tls *tls = NULL;
    char hint[256];

    if (qln_id_format(&link->peer, peer, sizeof(peer)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/api/v1/keys/%s/status", peer);
    hdr_kme(link, "tx", "GET status");
    if (https(g_kme_host, g_kme_port, link->sk, link->pk, &link->sae, &g_kme, "GET", path, NULL, &st, resp, sizeof(resp)) !=
            QLN_OK ||
        st != 200 || strstr(resp, "\"stored_key_count\":0") != NULL) {
        hdr_kme(link, "rx", st == 200 ? "status {stored_key_count:0}" : "status failed");
        return QLN_ERR_STATE;
    }
    {
        int count = 0;
        char what[512];

        char src[48];
        char dstk[48];
        char master[48];
        char slave[48];

        src[0] = '\0';
        dstk[0] = '\0';
        master[0] = '\0';
        slave[0] = '\0';
        (void)jstr(resp, "source_KME_ID", src, sizeof(src));
        (void)jstr(resp, "target_KME_ID", dstk, sizeof(dstk));
        (void)jstr(resp, "master_SAE_ID", master, sizeof(master));
        (void)jstr(resp, "slave_SAE_ID", slave, sizeof(slave));
        jint(resp, "stored_key_count", &count);
        snprintf(what, sizeof(what),
                 "status {source:%s,target:%s,master:%s,slave:%s,key_size:256,stored_key_count:%d,max_key_count:4,"
                 "max_key_per_request:4,max_key_size:256,min_key_size:256}",
                 src, dstk, master, slave, count);
        hdr_kme(link, "rx", what);
    }
    snprintf(path, sizeof(path), "/api/v1/keys/%s/enc_keys", peer);
    hdr_kme(link, "tx", "POST enc_keys {number:1,size:256}");
    if (https(g_kme_host, g_kme_port, link->sk, link->pk, &link->sae, &g_kme, "POST", path, "{\"number\":1,\"size\":256}", &st,
              resp, sizeof(resp)) != QLN_OK ||
        st != 200 || jstr(resp, "key", b64, sizeof(b64)) != QLN_OK || b64_decode(b64, got, sizeof(got), &kn) != QLN_OK ||
        kn != 32u || memcmp(got, link->hold_key, 32) != 0) {
        hdr_kme(link, "rx", "enc_keys failed");
        pqc_cleanse(got, sizeof(got));
        link->stop = 1;
        return QLN_ERR_STATE;
    }
    if (jstr(resp, "key_ID", kid_text, sizeof(kid_text)) != QLN_OK) {
        snprintf(kid_text, sizeof(kid_text), "-");
    }
    {
        char what[160];

        snprintf(what, sizeof(what), "enc_keys 200 {id:%s,key:%s}", kid_text, b64);
        hdr_kme(link, "rx", what);
    }
    if (qln_key_id_format(link->hold_kid, kid_text, sizeof(kid_text)) != QLN_OK) {
        pqc_cleanse(got, sizeof(got));
        return QLN_ERR_STATE;
    }
    fd = tcp_connect(link->peer_host, link->peer_l2);
    if (fd < 0) {
        return QLN_ERR_STATE;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.sk = link->sk;
    cfg.pk = link->pk;
    cfg.self_id = link->sae;
    cfg.admit = admit;
    g_expect = link->peer;
    g_expect_set = 1;
    if (qln_tls_connect(fd, &cfg, &tls) != QLN_OK) {
        g_expect_set = 0;
        close(fd);
        return QLN_ERR_STATE;
    }
    g_expect_set = 0;
    snprintf(hint, sizeof(hint), "{\"key_IDs\":[{\"key_ID\":\"%s\"}],\"standby\":\"%s\",\"active\":\"%s\"}", kid_text, kid_text,
             kid_text);
    {
        char what[180];

        snprintf(what, sizeof(what), "HINT {id:%s,standby:%s,active:%s}", kid_text, kid_text, kid_text);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, (const uint8_t *)hint, strlen(hint)) != QLN_OK) {
        pqc_cleanse(got, sizeof(got));
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    qln_tls_close(tls);
    install_key(link, got, link->hold_kid);
    pqc_cleanse(got, sizeof(got));
    return QLN_OK;
}

static int send_active(qln_link_row *link)
{
    int fd;
    qln_tls_cfg cfg;
    qln_tls *tls = NULL;
    char mine[48];
    char peer_name[48];
    char msg[160];
    char buf[160];
    size_t n = 0;

    if (qln_key_id_format(link->active_kid, mine, sizeof(mine)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    fd = tcp_connect(link->peer_host, link->peer_l2);
    if (fd < 0) {
        return QLN_ERR_STATE;
    }
    sock_wait(fd, 3);
    memset(&cfg, 0, sizeof(cfg));
    cfg.sk = link->sk;
    cfg.pk = link->pk;
    cfg.self_id = link->sae;
    cfg.admit = admit;
    g_expect = link->peer;
    g_expect_set = 1;
    if (qln_tls_connect(fd, &cfg, &tls) != QLN_OK) {
        g_expect_set = 0;
        close(fd);
        return QLN_ERR_STATE;
    }
    g_expect_set = 0;
    snprintf(msg, sizeof(msg), "{\"active\":\"%s\",\"standby\":\"%s\"}", mine, mine);
    {
        char what[128];

        snprintf(what, sizeof(what), "JSON {active:%s,standby:%s}", mine, mine);
        hdr_log(link, "tx", what);
    }
    if (qln_tls_write(tls, (const uint8_t *)msg, strlen(msg)) != QLN_OK ||
        qln_tls_read(tls, (uint8_t *)buf, sizeof(buf) - 1u, &n) != QLN_OK) {
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    buf[n] = '\0';
    {
        char what[80];

        if (jstr(buf, "active", peer_name, sizeof(peer_name)) == QLN_OK) {
            snprintf(what, sizeof(what), "JSON {active:%s}", peer_name);
        } else {
            snprintf(what, sizeof(what), "JSON {active:-}");
        }
        hdr_log(link, "rx", what);
    }
    qln_tls_close(tls);
    if (jstr(buf, "active", peer_name, sizeof(peer_name)) != QLN_OK || strcmp(peer_name, mine) != 0) {
        return QLN_ERR_STATE;
    }
    link->heard = time(NULL);
    return QLN_OK;
}

static void key_maintain(qln_link_row *link)
{
    time_t now = time(NULL);

    if (!link->used || !link->have_active || link->stop) {
        return;
    }
    if (link->heard != 0 && now >= link->heard + (time_t)QLN_KEY_LIFE) {
        pqc_cleanse(link->active_key, sizeof(link->active_key));
        pqc_cleanse(link->standby_key, sizeof(link->standby_key));
        link->have_active = 0;
        link->quiet = 1;
        snprintf(link->enc, sizeof(link->enc), "expired");
        snprintf(link->standby, sizeof(link->standby), "empty");
        hdr_log_at(link, "local", "enc", "key life expired");
        return;
    }
    if (strcmp(link->standby, "ready") != 0) {
        memcpy(link->standby_key, link->active_key, 32);
        memcpy(link->standby_kid, link->active_kid, 16);
        snprintf(link->standby, sizeof(link->standby), "ready");
        {
            char id[48];
            char what[96];

            if (qln_key_id_format(link->active_kid, id, sizeof(id)) != QLN_OK) {
                snprintf(id, sizeof(id), "-");
            }
            snprintf(what, sizeof(what), "copy active to standby id %s", id);
            hdr_log_at(link, "local", "enc", what);
        }
    }
    if (link->switched != 0 && g_switch > 0 && now >= link->switched + (time_t)g_switch) {
        char id[48];
        char what[96];

        memcpy(link->active_key, link->standby_key, 32);
        memcpy(link->active_kid, link->standby_kid, 16);
        memcpy(link->standby_key, link->active_key, 32);
        memcpy(link->standby_kid, link->active_kid, 16);
        link->switched = now;
        link->switch_n++;
        snprintf(link->enc, sizeof(link->enc), "active");
        snprintf(link->standby, sizeof(link->standby), "ready");
        if (qln_key_id_format(link->active_kid, id, sizeof(id)) != QLN_OK) {
            snprintf(id, sizeof(id), "-");
        }
        snprintf(what, sizeof(what), "switch standby to active %d id %s", link->switch_n, id);
        hdr_log_at(link, "local", "enc", what);
    }
}

static void node_pump(void)
{
    int i;
    time_t now = time(NULL);

    for (i = 0; i < 16; i++) {
        qln_link_row *link = &g_link[i];

        key_maintain(link);
        if (!link->used || !link->have_active || link->stop || link->peer_host[0] == '\0') {
            continue;
        }
        if (qln_id_cmp(&link->sae, &link->peer) > 0 || now < link->heard + 10) {
            continue;
        }
        (void)send_active(link);
        break;
    }
    for (i = 0; i < 16; i++) {
        qln_link_row *link = &g_link[i];

        if (!link->used || !link->have_peer || link->stop || link->quiet || link->peer_host[0] == '\0' || link->have_active) {
            continue;
        }
        if (qln_id_cmp(&link->sae, &link->peer) > 0) {
            continue;
        }
        link->busy = 1;
        if (!link->have_hold) {
            (void)photon_master(link);
        } else {
            (void)fetch_master(link);
        }
        link->busy = 0;
        return;
    }
}

static qln_inv_node *inv_node(const char *text)
{
    qln_id id;
    int i;

    if (parse_id(text, &id) != QLN_OK) {
        return NULL;
    }
    for (i = 0; i < g_nnode; i++) {
        if (qln_id_cmp(&g_node[i].node, &id) == 0) {
            return &g_node[i];
        }
    }
    return NULL;
}

static qln_inv_kme *inv_kme(const char *text)
{
    qln_id id;
    int i;

    if (parse_id(text, &id) != QLN_OK) {
        return NULL;
    }
    for (i = 0; i < g_nkme; i++) {
        if (qln_id_cmp(&g_ikme[i].id, &id) == 0) {
            return &g_ikme[i];
        }
    }
    return NULL;
}

static int g_last_http;

static int push(const char *host, int port, const qln_id *peer, const char *method, const char *path, const char *body)
{
    char resp[8192];
    int st = 0;

    g_last_http = 0;
    if (https(host, port, g_sk, g_pk, &g_self, peer, method, path, body, &st, resp, sizeof(resp)) != QLN_OK || st != 200) {
        g_last_http = st;
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int node_num(const char *text, int *out)
{
    unsigned net = 0;
    unsigned num = 0;
    unsigned tail = 0;

    if (text == NULL || out == NULL || sscanf(text, "n:%4x.%8x.a100000000%2x", &net, &num, &tail) != 3 || num < 1u ||
        num > 32u) {
        return 0;
    }
    *out = (int)num;
    return 1;
}

struct qln_cert_job {
    int used;
    char src_host[64];
    int src_port;
    qln_id src;
    char dst_host[64];
    int dst_port;
    qln_id dst;
    char label[QLN_ID_TEXT_MAX];
};

static struct qln_cert_job g_certq[96];

static void queue_cert(const char *src_host, int src_port, const qln_id *src, const char *dst_host, int dst_port,
                       const qln_id *dst, const char *label)
{
    int i;

    if (src_host == NULL || dst_host == NULL || src == NULL || dst == NULL || label == NULL) {
        return;
    }
    for (i = 0; i < 96; i++) {
        if (g_certq[i].used) {
            continue;
        }
        snprintf(g_certq[i].src_host, sizeof(g_certq[i].src_host), "%s", src_host);
        snprintf(g_certq[i].dst_host, sizeof(g_certq[i].dst_host), "%s", dst_host);
        snprintf(g_certq[i].label, sizeof(g_certq[i].label), "%s", label);
        g_certq[i].src_port = src_port;
        g_certq[i].dst_port = dst_port;
        g_certq[i].src = *src;
        g_certq[i].dst = *dst;
        g_certq[i].used = 1;
        return;
    }
}

static void give_cert(const char *src_host, int src_port, const qln_id *src, const char *dst_host, int dst_port,
                      const qln_id *dst, const char *label)
{
    char page[16384];
    char body[16384];
    char cert[12000];
    char path[180];
    int st = 0;

    if (src_host == NULL || dst_host == NULL || src == NULL || dst == NULL || label == NULL) {
        return;
    }
    if (https(src_host, src_port, g_sk, g_pk, &g_self, src, "GET", "/restconf/data/qln:certificate", NULL, &st, page,
              sizeof(page)) != QLN_OK ||
        st != 200 || jstr(page, "certificate", cert, sizeof(cert)) != QLN_OK) {
        return;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:certificate=%s", label);
    if (snprintf(body, sizeof(body), "{\"certificate\":\"%s\"}", cert) < 0) {
        return;
    }
    (void)https(dst_host, dst_port, g_sk, g_pk, &g_self, dst, "PUT", path, body, &st, page, sizeof(page));
}

static void drain_cert(void)
{
    int i;
    int saved = g_tcp_sec;

    for (i = 0; i < 96; i++) {
        if (!g_certq[i].used) {
            continue;
        }
        g_tcp_sec = 1;
        give_cert(g_certq[i].src_host, g_certq[i].src_port, &g_certq[i].src, g_certq[i].dst_host, g_certq[i].dst_port,
                  &g_certq[i].dst, g_certq[i].label);
        g_tcp_sec = saved;
        g_certq[i].used = 0;
        return;
    }
}

static int commission_link(const char *req, char *err, size_t err_cap)
{
    char name[8];
    char sae_a[QLN_ID_TEXT_MAX];
    char sae_b[QLN_ID_TEXT_MAX];
    char node_a[QLN_ID_TEXT_MAX];
    char node_b[QLN_ID_TEXT_MAX];
    char kme_a[QLN_ID_TEXT_MAX];
    char kme_b[QLN_ID_TEXT_MAX];
    char path[180];
    char body[4600];
    char resp[8192];
    char hex_a[PQC_DSA_PUB_LEN * 2u + 1u];
    char hex_b[PQC_DSA_PUB_LEN * 2u + 1u];
    qln_inv_node *na;
    qln_inv_node *nb;
    qln_inv_kme *ka;
    qln_inv_kme *kb;
    qln_id ida;
    qln_id idb;
    int l2a = 0;
    int l2b = 0;
    int pha = 0;
    int phb = 0;
    int st = 0;
    int na_n = 0;
    int nb_n = 0;
    int dup;

    if (jstr(req, "name", name, sizeof(name)) != QLN_OK || jstr(req, "node_id", node_a, sizeof(node_a)) != QLN_OK ||
        jstr(req, "peer_node_id", node_b, sizeof(node_b)) != QLN_OK) {
        snprintf(err, err_cap, "missing");
        return QLN_ERR_ARG;
    }
    for (dup = 0; dup < g_nlink; dup++) {
        if (strcmp(g_ilink[dup].name, name) == 0) {
            snprintf(err, err_cap, "cap");
            return QLN_ERR_STATE;
        }
    }
    na = inv_node(node_a);
    nb = inv_node(node_b);
    if (na == NULL || nb == NULL || !node_num(node_a, &na_n) || !node_num(node_b, &nb_n)) {
        snprintf(err, err_cap, "down");
        return QLN_ERR_STATE;
    }
    if (jstr(req, "kme_id", kme_a, sizeof(kme_a)) != QLN_OK && qln_id_format(&na->kme, kme_a, sizeof(kme_a)) != QLN_OK) {
        snprintf(err, err_cap, "missing");
        return QLN_ERR_ARG;
    }
    if (jstr(req, "peer_kme_id", kme_b, sizeof(kme_b)) != QLN_OK && qln_id_format(&nb->kme, kme_b, sizeof(kme_b)) != QLN_OK) {
        snprintf(err, err_cap, "missing");
        return QLN_ERR_ARG;
    }
    if (jstr(req, "sae_id", sae_a, sizeof(sae_a)) != QLN_OK) {
        snprintf(sae_a, sizeof(sae_a), "s:0001.%08d.%04d.b1%02d%02d000000", na_n, nb_n, na_n, nb_n);
    }
    if (jstr(req, "peer_sae_id", sae_b, sizeof(sae_b)) != QLN_OK) {
        snprintf(sae_b, sizeof(sae_b), "s:0001.%08d.%04d.b1%02d%02d000000", nb_n, na_n, nb_n, na_n);
    }
    ka = inv_kme(kme_a);
    kb = inv_kme(kme_b);
    if (ka == NULL || kb == NULL || parse_id(sae_a, &ida) != QLN_OK || parse_id(sae_b, &idb) != QLN_OK) {
        snprintf(err, err_cap, "down");
        return QLN_ERR_STATE;
    }
    jint(req, "l2_port", &l2a);
    jint(req, "peer_l2", &l2b);
    jint(req, "photon_port", &pha);
    jint(req, "peer_photon", &phb);
    if (l2a == 0) {
        l2a = 19300 + na_n * 10 + nb_n;
    }
    if (l2b == 0) {
        l2b = 19300 + nb_n * 10 + na_n;
    }
    if (pha == 0) {
        pha = 19200 + na_n * 10 + nb_n;
    }
    if (phb == 0) {
        phb = 19200 + nb_n * 10 + na_n;
    }
    if (strcmp(kme_a, kme_b) != 0) {
        snprintf(path, sizeof(path), "/restconf/data/qln:neighbor=%s", kme_b);
        snprintf(body, sizeof(body), "{\"peer_kme_id\":\"%s\",\"address\":\"%s\",\"port\":%d}", kme_b, kb->host, kb->port);
        if (push(ka->host, ka->port, &ka->id, "PUT", path, body) != QLN_OK) {
            snprintf(err, err_cap, "neighbor");
            return QLN_ERR_STATE;
        }
        snprintf(path, sizeof(path), "/restconf/data/qln:neighbor=%s", kme_a);
        snprintf(body, sizeof(body), "{\"peer_kme_id\":\"%s\",\"address\":\"%s\",\"port\":%d}", kme_a, ka->host, ka->port);
        if (push(kb->host, kb->port, &kb->id, "PUT", path, body) != QLN_OK) {
            snprintf(err, err_cap, "neighbor");
            return QLN_ERR_STATE;
        }
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:sae=%s", sae_a);
    snprintf(body, sizeof(body), "{\"sae_id\":\"%s\",\"node_id\":\"%s\",\"peer_sae_id\":\"%s\",\"peer_kme_id\":\"%s\"}", sae_a, node_a,
             sae_b, kme_b);
    if (push(ka->host, ka->port, &ka->id, "PUT", path, body) != QLN_OK) {
        snprintf(err, err_cap, "sae");
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:sae=%s", sae_b);
    snprintf(body, sizeof(body), "{\"sae_id\":\"%s\",\"node_id\":\"%s\",\"peer_sae_id\":\"%s\",\"peer_kme_id\":\"%s\"}", sae_b, node_b,
             sae_a, kme_a);
    if (push(kb->host, kb->port, &kb->id, "PUT", path, body) != QLN_OK) {
        snprintf(err, err_cap, "sae");
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:link=%s", sae_a);
    snprintf(body, sizeof(body),
             "{\"sae_id\":\"%s\",\"peer_sae_id\":\"%s\",\"peer_node_id\":\"%s\",\"peer_kme_id\":\"%s\","
             "\"l2_port\":%d,\"photon_port\":%d,\"peer_address\":\"%s\",\"peer_port\":%d,\"peer_l2\":%d,\"peer_photon\":%d}",
             sae_a, sae_b, node_b, kme_b, l2a, pha, nb->host, nb->port, l2b, phb);
    if (push(na->host, na->port, &na->node, "PUT", path, body) != QLN_OK) {
        snprintf(err, err_cap, "link");
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:link=%s", sae_b);
    snprintf(body, sizeof(body),
             "{\"sae_id\":\"%s\",\"peer_sae_id\":\"%s\",\"peer_node_id\":\"%s\",\"peer_kme_id\":\"%s\","
             "\"l2_port\":%d,\"photon_port\":%d,\"peer_address\":\"%s\",\"peer_port\":%d,\"peer_l2\":%d,\"peer_photon\":%d}",
             sae_b, sae_a, node_a, kme_a, l2b, phb, na->host, na->port, l2a, pha);
    if (push(nb->host, nb->port, &nb->node, "PUT", path, body) != QLN_OK) {
        snprintf(err, err_cap, "link");
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:link=%s/public-key", sae_a);
    if (https(na->host, na->port, g_sk, g_pk, &g_self, &na->node, "GET", path, NULL, &st, resp, sizeof(resp)) != QLN_OK ||
        st != 200 || jstr(resp, "public_key", hex_a, sizeof(hex_a)) != QLN_OK) {
        snprintf(err, err_cap, "pubkey");
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:link=%s/public-key", sae_b);
    if (https(nb->host, nb->port, g_sk, g_pk, &g_self, &nb->node, "GET", path, NULL, &st, resp, sizeof(resp)) != QLN_OK ||
        st != 200 || jstr(resp, "public_key", hex_b, sizeof(hex_b)) != QLN_OK) {
        snprintf(err, err_cap, "pubkey");
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:link=%s/peer-public-key", sae_b);
    snprintf(body, sizeof(body), "{\"peer_sae_id\":\"%s\",\"public_key\":\"%s\"}", sae_a, hex_a);
    if (push(nb->host, nb->port, &nb->node, "PUT", path, body) != QLN_OK) {
        snprintf(err, err_cap, "peer-b %d", g_last_http);
        return QLN_ERR_STATE;
    }
    snprintf(path, sizeof(path), "/restconf/data/qln:link=%s/peer-public-key", sae_a);
    snprintf(body, sizeof(body), "{\"peer_sae_id\":\"%s\",\"public_key\":\"%s\"}", sae_b, hex_b);
    if (push(na->host, na->port, &na->node, "PUT", path, body) != QLN_OK) {
        snprintf(err, err_cap, "peer-a %d", g_last_http);
        return QLN_ERR_STATE;
    }
    queue_cert(na->host, na->port, &na->node, nb->host, nb->port, &nb->node, sae_a);
    queue_cert(na->host, na->port, &na->node, ka->host, ka->port, &ka->id, sae_a);
    queue_cert(nb->host, nb->port, &nb->node, na->host, na->port, &na->node, sae_b);
    queue_cert(nb->host, nb->port, &nb->node, kb->host, kb->port, &kb->id, sae_b);
    queue_cert(ka->host, ka->port, &ka->id, na->host, na->port, &na->node, kme_a);
    queue_cert(kb->host, kb->port, &kb->id, nb->host, nb->port, &nb->node, kme_b);
    g_ilink[g_nlink].used = 1;
    snprintf(g_ilink[g_nlink].name, sizeof(g_ilink[g_nlink].name), "%s", name);
    g_ilink[g_nlink].sae_a = ida;
    g_ilink[g_nlink].sae_b = idb;
    snprintf(g_ilink[g_nlink].host_a, sizeof(g_ilink[g_nlink].host_a), "%s", na->host);
    snprintf(g_ilink[g_nlink].host_b, sizeof(g_ilink[g_nlink].host_b), "%s", nb->host);
    g_ilink[g_nlink].port_a = na->port;
    g_ilink[g_nlink].port_b = nb->port;
    g_ilink[g_nlink].l2a = l2a;
    g_ilink[g_nlink].pha = pha;
    g_ilink[g_nlink].l2b = l2b;
    g_ilink[g_nlink].phb = phb;
    g_nlink++;
    (void)err;
    qkms_save();
    return QLN_OK;
}

struct sae_watch {
    char enc[12];
    char standby[12];
    char node[8];
    char peer[8];
    char count[4];
    char photon[8];
    char role[8];
    char qkd[12];
    char enc_update[12];
    int switch_seconds;
    int key_life;
    int since_switch;
    int next_switch;
    int heard_age;
    int quiet;
    int l2_port;
    int photon_port;
    int peer_l2;
    int peer_photon;
};

static void watch_clear(struct sae_watch *w)
{
    memset(w, 0, sizeof(*w));
    snprintf(w->enc, sizeof(w->enc), "none");
    snprintf(w->standby, sizeof(w->standby), "empty");
    snprintf(w->node, sizeof(w->node), "down");
    snprintf(w->peer, sizeof(w->peer), "down");
    snprintf(w->count, sizeof(w->count), "0");
    snprintf(w->photon, sizeof(w->photon), "down");
    snprintf(w->role, sizeof(w->role), "slave");
    snprintf(w->qkd, sizeof(w->qkd), "photon");
    snprintf(w->enc_update, sizeof(w->enc_update), "idle");
    w->since_switch = -1;
    w->next_switch = -1;
    w->heard_age = -1;
    w->key_life = (int)QLN_KEY_LIFE;
    w->switch_seconds = g_switch;
}

static void watch_copy(char *dst, size_t cap, const char *resp, const char *key)
{
    char tmp[16];

    if (jstr(resp, key, tmp, sizeof(tmp)) == QLN_OK) {
        snprintf(dst, cap, "%s", tmp);
    }
}

static void watch_read(struct sae_watch *w, const char *resp)
{
    const char *p;

    if (strstr(resp, "\"enc\":\"active\"") != NULL) {
        snprintf(w->enc, sizeof(w->enc), "active");
    } else if (strstr(resp, "\"enc\":\"expired\"") != NULL) {
        snprintf(w->enc, sizeof(w->enc), "expired");
    }
    if (strstr(resp, "\"standby\":\"ready\"") != NULL) {
        snprintf(w->standby, sizeof(w->standby), "ready");
    }
    if (strstr(resp, "\"node\":\"up\"") != NULL) {
        snprintf(w->node, sizeof(w->node), "up");
    }
    if (strstr(resp, "\"peer\":\"up\"") != NULL) {
        snprintf(w->peer, sizeof(w->peer), "up");
    }
    p = strstr(resp, "\"stored_key_count\":");
    if (p != NULL && p[20] >= '0' && p[20] <= '9') {
        w->count[0] = p[20];
        w->count[1] = '\0';
    }
    watch_copy(w->photon, sizeof(w->photon), resp, "photon_state");
    watch_copy(w->role, sizeof(w->role), resp, "role");
    watch_copy(w->qkd, sizeof(w->qkd), resp, "qkd");
    watch_copy(w->enc_update, sizeof(w->enc_update), resp, "enc_update");
    jint(resp, "switch_seconds", &w->switch_seconds);
    jint(resp, "key_life", &w->key_life);
    jint(resp, "since_switch", &w->since_switch);
    jint(resp, "next_switch", &w->next_switch);
    jint(resp, "heard_age", &w->heard_age);
    jint(resp, "quiet", &w->quiet);
    jint(resp, "l2_port", &w->l2_port);
    jint(resp, "photon_port", &w->photon_port);
    jint(resp, "peer_l2", &w->peer_l2);
    jint(resp, "peer_photon", &w->peer_photon);
}

static int qkms_status(char *page, size_t cap)
{
    size_t off = 0;
    int i;

    char down_host[16][64];
    int down_port[16];
    int ndown = 0;

    off += (size_t)snprintf(page + off, cap - off, "{\"links\":[");
    for (i = 0; i < g_nlink; i++) {
        char sae[QLN_ID_TEXT_MAX];
        char path[180];
        char resp[1024];
        char line[1400];
        int st = 0;
        struct sae_watch a;
        struct sae_watch b;
        int skip = 0;
        int d;

        if (qln_id_format(&g_ilink[i].sae_a, sae, sizeof(sae)) != QLN_OK) {
            continue;
        }
        snprintf(path, sizeof(path), "/restconf/data/qln:link=%s/status", sae);
        for (d = 0; d < ndown; d++) {
            if (down_port[d] == g_ilink[i].port_a && strcmp(down_host[d], g_ilink[i].host_a) == 0) {
                skip = 1;
            }
        }
        {
            qln_id *expect = NULL;
            int n;

            for (n = 0; n < g_nnode; n++) {
                if (strcmp(g_node[n].host, g_ilink[i].host_a) == 0 && g_node[n].port == g_ilink[i].port_a) {
                    expect = &g_node[n].node;
                }
            }
            watch_clear(&a);
            if (!skip && expect != NULL &&
                https(g_ilink[i].host_a, g_ilink[i].port_a, g_sk, g_pk, &g_self, expect, "GET", path, NULL, &st, resp,
                      sizeof(resp)) == QLN_OK &&
                st == 200) {
                watch_read(&a, resp);
            } else if (!skip && ndown < 16) {
                snprintf(down_host[ndown], sizeof(down_host[ndown]), "%s", g_ilink[i].host_a);
                down_port[ndown] = g_ilink[i].port_a;
                ndown++;
            }
        }
        watch_clear(&b);
        if (qln_id_format(&g_ilink[i].sae_b, sae, sizeof(sae)) == QLN_OK) {
            qln_id *expect_b = NULL;
            int n;
            int skip_b = 0;

            snprintf(path, sizeof(path), "/restconf/data/qln:link=%s/status", sae);
            for (d = 0; d < ndown; d++) {
                if (down_port[d] == g_ilink[i].port_b && strcmp(down_host[d], g_ilink[i].host_b) == 0) {
                    skip_b = 1;
                }
            }
            for (n = 0; n < g_nnode; n++) {
                if (strcmp(g_node[n].host, g_ilink[i].host_b) == 0 && g_node[n].port == g_ilink[i].port_b) {
                    expect_b = &g_node[n].node;
                }
            }
            if (!skip_b && expect_b != NULL &&
                https(g_ilink[i].host_b, g_ilink[i].port_b, g_sk, g_pk, &g_self, expect_b, "GET", path, NULL, &st, resp,
                      sizeof(resp)) == QLN_OK &&
                st == 200) {
                watch_read(&b, resp);
            }
        }
        if (off + sizeof(line) >= cap) {
            break;
        }
        snprintf(line, sizeof(line),
                 "%s{\"name\":\"%s\",\"enc\":\"%s\",\"standby\":\"%s\",\"stored_key_count\":%c,\"node\":\"%s\",\"peer\":\"%s\","
                 "\"switch_seconds\":%d,\"key_life\":%d,\"since_switch\":%d,\"next_switch\":%d,\"heard_age\":%d,\"quiet\":%d,"
                 "\"photon\":\"%s\",\"role\":\"%s\",\"qkd\":\"%s\",\"enc_update\":\"%s\",\"l2_port\":%d,\"photon_port\":%d,"
                 "\"peer_l2\":%d,\"peer_photon\":%d,\"peer_enc\":\"%s\",\"peer_standby\":\"%s\",\"peer_pool\":%c,"
                 "\"peer_qkd\":\"%s\",\"peer_enc_update\":\"%s\",\"peer_role\":\"%s\",\"peer_photon\":\"%s\","
                 "\"peer_since_switch\":%d,\"peer_next_switch\":%d,\"peer_heard_age\":%d}",
                 i == 0 ? "" : ",", g_ilink[i].name, a.enc, a.standby, a.count[0], a.node, a.peer, a.switch_seconds,
                 a.key_life, a.since_switch, a.next_switch, a.heard_age, a.quiet, a.photon, a.role, a.qkd, a.enc_update,
                 a.l2_port, a.photon_port, a.peer_l2, a.peer_photon, b.enc, b.standby, b.count[0], b.qkd, b.enc_update,
                 b.role, b.photon, b.since_switch, b.next_switch, b.heard_age);
        off += (size_t)strlen(line);
        if (off >= cap) {
            break;
        }
        memcpy(page + (off - strlen(line)), line, strlen(line) + 1u);
    }
    if (off + 2u >= cap) {
        return QLN_ERR_SIZE;
    }
    snprintf(page + off, cap - off, "]}");
    return QLN_OK;
}

static void idtxt(const qln_id *id, char *dst, size_t cap)
{
    if (qln_id_format(id, dst, cap) != QLN_OK) {
        snprintf(dst, cap, "-");
    }
}

static int add_text(char *dst, size_t cap, size_t *off, const char *text)
{
    size_t n = strlen(text);

    if (*off + n + 1u >= cap) {
        return -1;
    }
    memcpy(dst + *off, text, n + 1u);
    *off += n;
    return 0;
}

static int same_id(const qln_id *id, const char *text)
{
    char have[QLN_ID_TEXT_MAX];

    idtxt(id, have, sizeof(have));
    return strcmp(have, text) == 0;
}

static void compact_span(void *base, int idx, int *count, size_t stride)
{
    char *row = (char *)base;
    int i;

    for (i = idx; i + 1 < *count; i++) {
        memcpy(row + (size_t)i * stride, row + (size_t)(i + 1) * stride, stride);
    }
    if (*count > 0) {
        memset(row + (size_t)(*count - 1) * stride, 0, stride);
        *count -= 1;
    }
}

static void qkms_save(void)
{
    FILE *fp;
    int i;

    if (g_role != ROLE_QKMS) {
        return;
    }
    fp = fopen("qln-qkms.json", "w");
    if (fp == NULL) {
        return;
    }
    fprintf(fp, "switch %d\n", g_switch);
    for (i = 0; i < g_ndev; i++) {
        char id[QLN_ID_TEXT_MAX];

        idtxt(&g_dev[i].id, id, sizeof(id));
        fprintf(fp, "device %s %s %d\n", id, g_dev[i].host, g_dev[i].port);
    }
    for (i = 0; i < g_nnode; i++) {
        char id[QLN_ID_TEXT_MAX];
        char dev[QLN_ID_TEXT_MAX];
        char kme[QLN_ID_TEXT_MAX];

        idtxt(&g_node[i].node, id, sizeof(id));
        idtxt(&g_node[i].kme, kme, sizeof(kme));
        if (g_node[i].have_dev) {
            idtxt(&g_node[i].device, dev, sizeof(dev));
        } else {
            snprintf(dev, sizeof(dev), "-");
        }
        fprintf(fp, "node %s %s %s %s %d\n", id, dev, kme, g_node[i].host, g_node[i].port);
    }
    for (i = 0; i < g_nkme; i++) {
        char id[QLN_ID_TEXT_MAX];

        idtxt(&g_ikme[i].id, id, sizeof(id));
        fprintf(fp, "kme %s %s %d\n", id, g_ikme[i].host, g_ikme[i].port);
    }
    for (i = 0; i < g_nlink; i++) {
        char a[QLN_ID_TEXT_MAX];
        char b[QLN_ID_TEXT_MAX];

        idtxt(&g_ilink[i].sae_a, a, sizeof(a));
        idtxt(&g_ilink[i].sae_b, b, sizeof(b));
        fprintf(fp, "link %s %s %s %s %d %s %d\n", g_ilink[i].name, a, b, g_ilink[i].host_a, g_ilink[i].port_a,
                g_ilink[i].host_b, g_ilink[i].port_b);
    }
    fclose(fp);
}

static void qkms_load(void)
{
    FILE *fp;
    char kind[16];

    fp = fopen("qln-qkms.json", "r");
    if (fp == NULL) {
        return;
    }
    g_ndev = 0;
    g_nnode = 0;
    g_nkme = 0;
    g_nlink = 0;
    memset(g_dev, 0, sizeof(g_dev));
    memset(g_node, 0, sizeof(g_node));
    memset(g_ikme, 0, sizeof(g_ikme));
    memset(g_ilink, 0, sizeof(g_ilink));
    while (fscanf(fp, "%15s", kind) == 1) {
        if (strcmp(kind, "switch") == 0) {
            int sec = 0;

            if (fscanf(fp, "%d", &sec) == 1 && sec >= (int)QLN_SWITCH_MIN && sec <= (int)QLN_SWITCH_MAX) {
                g_switch = sec;
            }
        } else if (strcmp(kind, "device") == 0 && g_ndev < 32) {
            char id[QLN_ID_TEXT_MAX];
            char host[64];
            int port = 443;

            if (fscanf(fp, "%39s %63s %d", id, host, &port) == 3 && parse_id(id, &g_dev[g_ndev].id) == QLN_OK) {
                snprintf(g_dev[g_ndev].host, sizeof(g_dev[g_ndev].host), "%s", host);
                g_dev[g_ndev].port = port;
                g_dev[g_ndev].used = 1;
                g_ndev++;
            }
        } else if (strcmp(kind, "node") == 0 && g_nnode < 32) {
            char id[QLN_ID_TEXT_MAX];
            char dev[QLN_ID_TEXT_MAX];
            char kme[QLN_ID_TEXT_MAX];
            char host[64];
            int port = 443;

            if (fscanf(fp, "%39s %39s %39s %63s %d", id, dev, kme, host, &port) == 5 &&
                parse_id(id, &g_node[g_nnode].node) == QLN_OK && parse_id(kme, &g_node[g_nnode].kme) == QLN_OK) {
                if (strcmp(dev, "-") != 0 && parse_id(dev, &g_node[g_nnode].device) == QLN_OK) {
                    g_node[g_nnode].have_dev = 1;
                }
                snprintf(g_node[g_nnode].host, sizeof(g_node[g_nnode].host), "%s", host);
                g_node[g_nnode].port = port;
                g_node[g_nnode].used = 1;
                g_nnode++;
            }
        } else if (strcmp(kind, "kme") == 0 && g_nkme < 32) {
            char id[QLN_ID_TEXT_MAX];
            char host[64];
            int port = 443;

            if (fscanf(fp, "%39s %63s %d", id, host, &port) == 3 && parse_id(id, &g_ikme[g_nkme].id) == QLN_OK) {
                snprintf(g_ikme[g_nkme].host, sizeof(g_ikme[g_nkme].host), "%s", host);
                g_ikme[g_nkme].port = port;
                g_ikme[g_nkme].used = 1;
                g_nkme++;
            }
        } else if (strcmp(kind, "link") == 0 && g_nlink < 16) {
            char name[8];
            char a[QLN_ID_TEXT_MAX];
            char b[QLN_ID_TEXT_MAX];
            char ha[64];
            char hb[64];
            int pa = 0;
            int pb = 0;

            if (fscanf(fp, "%7s %39s %39s %63s %d %63s %d", name, a, b, ha, &pa, hb, &pb) == 7 &&
                parse_id(a, &g_ilink[g_nlink].sae_a) == QLN_OK && parse_id(b, &g_ilink[g_nlink].sae_b) == QLN_OK) {
                snprintf(g_ilink[g_nlink].name, sizeof(g_ilink[g_nlink].name), "%s", name);
                snprintf(g_ilink[g_nlink].host_a, sizeof(g_ilink[g_nlink].host_a), "%s", ha);
                snprintf(g_ilink[g_nlink].host_b, sizeof(g_ilink[g_nlink].host_b), "%s", hb);
                g_ilink[g_nlink].port_a = pa;
                g_ilink[g_nlink].port_b = pb;
                g_ilink[g_nlink].used = 1;
                g_nlink++;
            }
        } else {
            int ch;

            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
            }
        }
    }
    fclose(fp);
}

int qln_op_reload(void)
{
    qkms_load();
    return 200;
}

int qln_op_headers(int on)
{
    char body[32];
    char resp[256];
    int n;
    int st = 0;

    snprintf(body, sizeof(body), "{\"headers\":%d}", on ? 1 : 0);
    g_log_hdr = on ? 1 : 0;
    for (n = 0; n < g_nnode; n++) {
        (void)https(g_node[n].host, g_node[n].port, g_sk, g_pk, &g_self, &g_node[n].node, "PUT",
                    "/restconf/data/qln:logging", body, &st, resp, sizeof(resp));
    }
    return 200;
}

int qln_op_switch(int sec)
{
    int n;

    if (sec < (int)QLN_SWITCH_MIN || sec > (int)QLN_SWITCH_MAX) {
        return 400;
    }
    g_switch = sec;
    for (n = 0; n < g_nnode; n++) {
        char body[64];
        char resp[256];
        int st = 0;

        snprintf(body, sizeof(body), "{\"switch_seconds\":%d}", sec);
        https(g_node[n].host, g_node[n].port, g_sk, g_pk, &g_self, &g_node[n].node, "PUT", "/restconf/data/qln:key-switch", body,
              &st, resp, sizeof(resp));
    }
    qkms_save();
    return 200;
}

int qln_op_device(const char *id, const char *host, int port)
{
    if (id == NULL || host == NULL || host[0] == '\0') {
        return 400;
    }
    if (g_ndev >= 32) {
        return 409;
    }
    if (parse_id(id, &g_dev[g_ndev].id) != QLN_OK) {
        return 400;
    }
    snprintf(g_dev[g_ndev].host, sizeof(g_dev[g_ndev].host), "%s", host);
    g_dev[g_ndev].port = port > 0 ? port : 443;
    g_dev[g_ndev].used = 1;
    g_ndev++;
    qkms_save();
    return 200;
}

int qln_op_node(const char *dev, const char *node, const char *kme)
{
    char body[512];
    char resp[1024];
    char self[QLN_ID_TEXT_MAX];
    int st = 0;
    int d;

    if (dev == NULL || node == NULL || kme == NULL) {
        return 400;
    }
    if (g_nnode >= 32) {
        return 409;
    }
    for (d = 0; d < g_ndev; d++) {
        if (same_id(&g_dev[d].id, dev)) {
            break;
        }
    }
    if (d == g_ndev || qln_id_format(&g_self, self, sizeof(self)) != QLN_OK) {
        return 503;
    }
    if (parse_id(node, &g_node[g_nnode].node) != QLN_OK || parse_id(kme, &g_node[g_nnode].kme) != QLN_OK ||
        parse_id(dev, &g_node[g_nnode].device) != QLN_OK) {
        return 400;
    }
    snprintf(g_node[g_nnode].host, sizeof(g_node[g_nnode].host), "%s", g_dev[d].host);
    g_node[g_nnode].port = g_dev[d].port;
    g_node[g_nnode].have_dev = 1;
    snprintf(body, sizeof(body), "{\"qkms_id\":\"%s\",\"node_id\":\"%s\",\"kme_id\":\"%s\"}", self, node, kme);
    if (https(g_node[g_nnode].host, g_node[g_nnode].port, g_sk, g_pk, &g_self, &g_node[g_nnode].node, "PUT",
              "/restconf/data/qln:node", body, &st, resp, sizeof(resp)) != QLN_OK ||
        st != 200) {
        return 503;
    }
    g_node[g_nnode].used = 1;
    g_nnode++;
    qkms_save();
    return 200;
}

int qln_op_member(const char *kme, const char *node, const char *host, int port)
{
    char pathb[160];
    char body[256];
    char resp[512];
    qln_id kid;
    int st = 0;
    int k;

    if (kme == NULL || node == NULL || host == NULL || host[0] == '\0' || parse_id(kme, &kid) != QLN_OK) {
        return 400;
    }
    for (k = 0; k < g_nkme; k++) {
        if (qln_id_cmp(&g_ikme[k].id, &kid) == 0) {
            break;
        }
    }
    if (k == g_nkme) {
        if (g_nkme >= 32) {
            return 409;
        }
        g_ikme[k].id = kid;
        snprintf(g_ikme[k].host, sizeof(g_ikme[k].host), "%s", host);
        g_ikme[k].port = port > 0 ? port : 443;
        g_ikme[k].used = 1;
        g_nkme++;
    }
    snprintf(pathb, sizeof(pathb), "/restconf/data/qln:member=%s", node);
    snprintf(body, sizeof(body), "{\"kme_id\":\"%s\",\"node_id\":\"%s\"}", kme, node);
    if (https(g_ikme[k].host, g_ikme[k].port, g_sk, g_pk, &g_self, &kid, "PUT", pathb, body, &st, resp, sizeof(resp)) !=
            QLN_OK ||
        st != 200) {
        return 503;
    }
    qkms_save();
    return 200;
}

int qln_op_link_nodes(const char *name, const char *node_a, const char *node_b)
{
    char body[512];
    char err[64];
    char kme_a[QLN_ID_TEXT_MAX];
    char kme_b[QLN_ID_TEXT_MAX];
    qln_inv_node *na;
    qln_inv_node *nb;

    if (name == NULL || node_a == NULL || node_b == NULL) {
        return 400;
    }
    if (g_nlink >= 16) {
        return 409;
    }
    na = inv_node(node_a);
    nb = inv_node(node_b);
    if (na == NULL || nb == NULL || qln_id_format(&na->kme, kme_a, sizeof(kme_a)) != QLN_OK ||
        qln_id_format(&nb->kme, kme_b, sizeof(kme_b)) != QLN_OK) {
        return 503;
    }
    snprintf(body, sizeof(body), "{\"name\":\"%s\",\"node_id\":\"%s\",\"peer_node_id\":\"%s\",\"kme_id\":\"%s\",\"peer_kme_id\":\"%s\"}",
             name, node_a, node_b, kme_a, kme_b);
    if (commission_link(body, err, sizeof(err)) != QLN_OK) {
        return strcmp(err, "cap") == 0 ? 409 : 503;
    }
    return 200;
}

static int delete_end(const char *host, int port, const qln_id *expect, const qln_id *sae)
{
    char sid[QLN_ID_TEXT_MAX];
    char path[180];
    char resp[256];
    int st = 0;
    int fd;

    idtxt(sae, sid, sizeof(sid));
    fd = tcp_connect(host, port);
    if (fd < 0) {
        return 503;
    }
    close(fd);
    snprintf(path, sizeof(path), "/restconf/data/qln:link=%s", sid);
    if (https(host, port, g_sk, g_pk, &g_self, expect, "DELETE", path, NULL, &st, resp, sizeof(resp)) != QLN_OK || st != 204) {
        return 503;
    }
    return 200;
}

static int drop_link_at(int idx)
{
    qln_id *ea = NULL;
    qln_id *eb = NULL;
    int n;

    for (n = 0; n < g_nnode; n++) {
        if (strcmp(g_node[n].host, g_ilink[idx].host_a) == 0 && g_node[n].port == g_ilink[idx].port_a) {
            ea = &g_node[n].node;
        }
        if (strcmp(g_node[n].host, g_ilink[idx].host_b) == 0 && g_node[n].port == g_ilink[idx].port_b) {
            eb = &g_node[n].node;
        }
    }
    if (ea == NULL || eb == NULL || delete_end(g_ilink[idx].host_a, g_ilink[idx].port_a, ea, &g_ilink[idx].sae_a) != 200 ||
        delete_end(g_ilink[idx].host_b, g_ilink[idx].port_b, eb, &g_ilink[idx].sae_b) != 200) {
        return 503;
    }
    compact_span(g_ilink, idx, &g_nlink, sizeof(g_ilink[0]));
    return 200;
}

int qln_op_drop(const char *kind, const char *id)
{
    int i;

    if (kind == NULL || id == NULL) {
        return 400;
    }
    if (strcmp(kind, "link") == 0 || strcmp(kind, "sae") == 0) {
        for (i = 0; i < g_nlink; i++) {
            if (strcmp(g_ilink[i].name, id) == 0 || same_id(&g_ilink[i].sae_a, id) || same_id(&g_ilink[i].sae_b, id)) {
                int code = drop_link_at(i);

                if (code == 200) {
                    qkms_save();
                }
                return code;
            }
        }
        return 400;
    }
    if (strcmp(kind, "device") == 0) {
        for (i = 0; i < g_nnode; i++) {
            if (g_node[i].have_dev && same_id(&g_node[i].device, id)) {
                return 423;
            }
        }
        for (i = 0; i < g_ndev; i++) {
            if (same_id(&g_dev[i].id, id)) {
                compact_span(g_dev, i, &g_ndev, sizeof(g_dev[0]));
                qkms_save();
                return 200;
            }
        }
        return 400;
    }
    if (strcmp(kind, "node") == 0) {
        for (i = 0; i < g_nnode; i++) {
            if (!same_id(&g_node[i].node, id)) {
                continue;
            }
            {
                int L;
                for (L = 0; L < g_nlink; L++) {
                    if ((strcmp(g_ilink[L].host_a, g_node[i].host) == 0 && g_ilink[L].port_a == g_node[i].port) ||
                        (strcmp(g_ilink[L].host_b, g_node[i].host) == 0 && g_ilink[L].port_b == g_node[i].port)) {
                        return 423;
                    }
                }
            }
            compact_span(g_node, i, &g_nnode, sizeof(g_node[0]));
            qkms_save();
            return 200;
        }
        return 400;
    }
    if (strcmp(kind, "kme") == 0) {
        for (i = 0; i < g_nnode; i++) {
            if (same_id(&g_node[i].kme, id)) {
                return 423;
            }
        }
        for (i = 0; i < g_nkme; i++) {
            if (same_id(&g_ikme[i].id, id)) {
                compact_span(g_ikme, i, &g_nkme, sizeof(g_ikme[0]));
                qkms_save();
                return 200;
            }
        }
        return 400;
    }
    if (strcmp(kind, "member") == 0) {
        for (i = 0; i < g_nnode; i++) {
            int L;

            if (!same_id(&g_node[i].node, id)) {
                continue;
            }
            for (L = 0; L < g_nlink; L++) {
                if ((strcmp(g_ilink[L].host_a, g_node[i].host) == 0 && g_ilink[L].port_a == g_node[i].port) ||
                    (strcmp(g_ilink[L].host_b, g_node[i].host) == 0 && g_ilink[L].port_b == g_node[i].port)) {
                    return 423;
                }
            }
            memset(&g_node[i].kme, 0, sizeof(g_node[i].kme));
            qkms_save();
            return 200;
        }
        return 400;
    }
    if (strcmp(kind, "operator") == 0) {
        return 423;
    }
    return 400;
}

int qln_op_ping(const char *host)
{
    int port = 443;
    int fd;
    int i;

    if (host == NULL || host[0] == '\0') {
        return 400;
    }
    for (i = 0; i < g_ndev; i++) {
        if (strcmp(g_dev[i].host, host) == 0) {
            port = g_dev[i].port;
        }
    }
    for (i = 0; i < g_nnode; i++) {
        if (strcmp(g_node[i].host, host) == 0) {
            port = g_node[i].port;
        }
    }
    for (i = 0; i < g_nkme; i++) {
        if (strcmp(g_ikme[i].host, host) == 0) {
            port = g_ikme[i].port;
        }
    }
    fd = tcp_connect(host, port);
    if (fd < 0) {
        return 503;
    }
    close(fd);
    return 200;
}

static int show_status(char *dst, size_t cap, const char *only)
{
    char page[16384];
    const char *p = page;
    size_t off = 0;

    if (qkms_status(page, sizeof(page)) != QLN_OK) {
        return 503;
    }
    if (add_text(dst, cap, &off, "Link  Ends   Node  Link  Peer  Photon  Pool  Enc      Standby\n") != 0) {
        return 400;
    }
    while ((p = strstr(p, "{\"name\":\"")) != NULL) {
        char obj[1400];
        char name[16];
        char enc[16];
        char sb[16];
        char node[8];
        char peer[8];
        char ends[12];
        char line[160];
        const char *end;
        int pool = 0;
        size_t n;

        end = strchr(p, '}');
        if (end == NULL || (size_t)(end - p) >= sizeof(obj)) {
            break;
        }
        n = (size_t)(end - p + 1);
        memcpy(obj, p, n);
        obj[n] = '\0';
        p = end + 1;
        if (jstr(obj, "name", name, sizeof(name)) != QLN_OK) {
            continue;
        }
        if (only != NULL && strcmp(only, name) != 0) {
            continue;
        }
        if (jstr(obj, "enc", enc, sizeof(enc)) != QLN_OK) {
            snprintf(enc, sizeof(enc), "none");
        }
        if (jstr(obj, "standby", sb, sizeof(sb)) != QLN_OK) {
            snprintf(sb, sizeof(sb), "empty");
        }
        if (jstr(obj, "node", node, sizeof(node)) != QLN_OK) {
            snprintf(node, sizeof(node), "down");
        }
        if (jstr(obj, "peer", peer, sizeof(peer)) != QLN_OK) {
            snprintf(peer, sizeof(peer), "down");
        }
        jint(obj, "stored_key_count", &pool);
        if (name[0] == 'L' && name[1] != '\0' && name[2] != '\0' && name[3] == '\0') {
            snprintf(ends, sizeof(ends), "N%c-N%c", name[1], name[2]);
        } else {
            snprintf(ends, sizeof(ends), "-");
        }
        snprintf(line, sizeof(line), "%-5s %-6s %-5s %-5s %-5s %-7s %-5d %-8s %s\n", name, ends, node, node, peer,
                 strcmp(enc, "active") == 0 ? "up" : "down", pool, enc, sb);
        if (add_text(dst, cap, &off, line) != 0) {
            return 400;
        }
    }
    return 200;
}

int qln_op_show(const char *what, const char *arg, char *dst, size_t cap)
{
    char self[QLN_ID_TEXT_MAX];
    size_t off = 0;
    int i;

    if (what == NULL || dst == NULL || cap < 64u) {
        return 400;
    }
    dst[0] = '\0';
    idtxt(&g_self, self, sizeof(self));
    if (strcmp(what, "logging") == 0) {
        int n;

        off = (size_t)snprintf(dst, cap, "logging sae headers %s\n", g_log_hdr ? "on" : "off");
        for (n = 0; n < g_nnode && off + 80u < cap; n++) {
            char id[QLN_ID_TEXT_MAX];
            char resp[20480];
            int st = 0;

            idtxt(&g_node[n].node, id, sizeof(id));
            off += (size_t)snprintf(dst + off, cap - off, "node %s\n", id);
            if (https(g_node[n].host, g_node[n].port, g_sk, g_pk, &g_self, &g_node[n].node, "GET",
                      "/restconf/data/qln:logging", NULL, &st, resp, sizeof(resp)) != QLN_OK ||
                st != 200) {
                if (off + 16u < cap) {
                    off += (size_t)snprintf(dst + off, cap - off, "  down\n");
                }
                continue;
            }
            {
                const char *p = strstr(resp, "\"lines\":[");

                if (p == NULL) {
                    continue;
                }
                p += 9;
                while (*p != '\0' && *p != ']') {
                    const char *end;

                    if (*p != '"') {
                        p++;
                        continue;
                    }
                    p++;
                    end = strchr(p, '"');
                    if (end == NULL) {
                        break;
                    }
                    if (arg != NULL && arg[0] != '\0') {
                        const char *hit = strstr(p, arg);

                        if (hit == NULL || hit >= end) {
                            p = end + 1;
                            continue;
                        }
                    }
                    {
                        size_t piece = (size_t)(end - p);
                        size_t room = cap - off;
                        int wrote;

                        if (room < piece + 4u) {
                            break;
                        }
                        wrote = snprintf(dst + off, room, "  %.*s\n", (int)piece, p);
                        if (wrote < 0 || (size_t)wrote >= room) {
                            break;
                        }
                        off += (size_t)wrote;
                    }
                    p = end + 1;
                }
            }
        }
        return 200;
    }
    if (strcmp(what, "version") == 0) {
        snprintf(dst, cap, "version qkms %s\nProfile  P1\nId       %s\n", qln_version(), self);
        return 200;
    }
    if (strcmp(what, "server") == 0) {
        snprintf(dst, cap,
                 "server\nImage    qkms\nProfile  P1\nId       %s\nListen   %s:%d\nNode     %s\nKMEs     %d\nNodes    %d\nLinks    %d\n"
                 "Switch   %d\n",
                 self, g_host, g_port, g_nnode > 0 ? "up" : "down", g_nkme, g_nnode, g_nlink, g_switch);
        return 200;
    }
    if (strcmp(what, "caps") == 0) {
        snprintf(dst, cap, "caps node %u/%d degree %u link %u sae %u block %u hop %u kme %u/%d operator %u/%d\n", QLN_MAX_NODE,
                 g_nnode, QLN_MAX_DEGREE, QLN_MAX_LINK, QLN_MAX_SAE, QLN_MAX_BLOCK, QLN_MAX_HOP, QLN_MAX_KME, g_nkme,
                 QLN_MAX_OPERATOR, g_have_op ? 1 : 0);
        return 200;
    }
    if (strcmp(what, "operators") == 0) {
        char op[QLN_ID_TEXT_MAX];

        if (!g_have_op) {
            snprintf(dst, cap, "operators 0\n");
            return 200;
        }
        idtxt(&g_operator, op, sizeof(op));
        snprintf(dst, cap, "operator %s\n public-key enrolled\n", op);
        return 200;
    }
    if (strcmp(what, "status") == 0 || strcmp(what, "status-link") == 0) {
        return show_status(dst, cap, strcmp(what, "status-link") == 0 ? arg : NULL);
    }
    if (strcmp(what, "devices") == 0) {
        add_text(dst, cap, &off, "Device  Address  Public-key\n");
        for (i = 0; i < g_ndev; i++) {
            char id[QLN_ID_TEXT_MAX];
            char line[160];

            idtxt(&g_dev[i].id, id, sizeof(id));
            snprintf(line, sizeof(line), "%s  %s:%d  enrolled\n", id, g_dev[i].host, g_dev[i].port);
            if (add_text(dst, cap, &off, line) != 0) {
                return 400;
            }
        }
        return 200;
    }
    if (strcmp(what, "nodes") == 0 || strcmp(what, "node") == 0) {
        for (i = 0; i < g_nnode; i++) {
            char id[QLN_ID_TEXT_MAX];
            char dev[QLN_ID_TEXT_MAX];
            char kme[QLN_ID_TEXT_MAX];
            char line[240];

            idtxt(&g_node[i].node, id, sizeof(id));
            if (arg != NULL && strcmp(arg, id) != 0) {
                continue;
            }
            idtxt(&g_node[i].kme, kme, sizeof(kme));
            if (g_node[i].have_dev) {
                idtxt(&g_node[i].device, dev, sizeof(dev));
            } else {
                snprintf(dev, sizeof(dev), "-");
            }
            snprintf(line, sizeof(line), "node %s\n device %s\n kme %s\n address %s:%d\n session up\n", id, dev, kme, g_node[i].host,
                     g_node[i].port);
            if (add_text(dst, cap, &off, line) != 0) {
                return 400;
            }
        }
        return off > 0u || arg == NULL ? 200 : 400;
    }
    if (strcmp(what, "kmes") == 0 || strcmp(what, "kme") == 0) {
        for (i = 0; i < g_nkme; i++) {
            char id[QLN_ID_TEXT_MAX];
            char line[160];
            int n;

            idtxt(&g_ikme[i].id, id, sizeof(id));
            if (arg != NULL && strcmp(arg, id) != 0) {
                continue;
            }
            snprintf(line, sizeof(line), "kme %s\n management-address %s:%d\n", id, g_ikme[i].host, g_ikme[i].port);
            if (add_text(dst, cap, &off, line) != 0) {
                return 400;
            }
            for (n = 0; n < g_nnode; n++) {
                if (!same_id(&g_node[n].kme, id)) {
                    continue;
                }
                idtxt(&g_node[n].node, line, sizeof(line));
                if (add_text(dst, cap, &off, " member ") != 0 || add_text(dst, cap, &off, line) != 0 ||
                    add_text(dst, cap, &off, "\n") != 0) {
                    return 400;
                }
            }
        }
        return 200;
    }
    if (strcmp(what, "links") == 0 || strcmp(what, "saes") == 0 || strcmp(what, "topology") == 0 ||
        strcmp(what, "neighbors") == 0 || strcmp(what, "running-config") == 0 || strcmp(what, "sae") == 0) {
        if (strcmp(what, "running-config") == 0) {
            char op[QLN_ID_TEXT_MAX];
            char line[120];

            snprintf(line, sizeof(line), "!\nversion P1\nlisten-address %s\nkey-switch %d\n", g_host, g_switch);
            add_text(dst, cap, &off, line);
            if (g_have_op) {
                idtxt(&g_operator, op, sizeof(op));
                snprintf(line, sizeof(line), "!\noperator %s\n public-key enrolled\n", op);
                add_text(dst, cap, &off, line);
            }
            for (i = 0; i < g_ndev; i++) {
                char id[QLN_ID_TEXT_MAX];
                char row[160];

                idtxt(&g_dev[i].id, id, sizeof(id));
                snprintf(row, sizeof(row), "!\ndevice %s\n management-address %s\n public-key enrolled\n", id, g_dev[i].host);
                if (add_text(dst, cap, &off, row) != 0) {
                    return 400;
                }
            }
            for (i = 0; i < g_nkme; i++) {
                char id[QLN_ID_TEXT_MAX];
                char row[160];
                int n;

                idtxt(&g_ikme[i].id, id, sizeof(id));
                snprintf(row, sizeof(row), "!\nkme %s\n management-address %s\n", id, g_ikme[i].host);
                if (add_text(dst, cap, &off, row) != 0) {
                    return 400;
                }
                for (n = 0; n < g_nnode; n++) {
                    if (!same_id(&g_node[n].kme, id)) {
                        continue;
                    }
                    idtxt(&g_node[n].node, row, sizeof(row));
                    if (add_text(dst, cap, &off, " member ") != 0 || add_text(dst, cap, &off, row) != 0 ||
                        add_text(dst, cap, &off, "\n") != 0) {
                        return 400;
                    }
                }
            }
            for (i = 0; i < g_nnode; i++) {
                char id[QLN_ID_TEXT_MAX];
                char dev[QLN_ID_TEXT_MAX];
                char kme[QLN_ID_TEXT_MAX];
                char row[240];

                idtxt(&g_node[i].node, id, sizeof(id));
                idtxt(&g_node[i].kme, kme, sizeof(kme));
                if (g_node[i].have_dev) {
                    idtxt(&g_node[i].device, dev, sizeof(dev));
                } else {
                    snprintf(dev, sizeof(dev), "-");
                }
                snprintf(row, sizeof(row), "!\nnode %s\n device %s\n kme %s\n", id, dev, kme);
                if (add_text(dst, cap, &off, row) != 0) {
                    return 400;
                }
            }
        }
        char live[16384];
        int have_live = 0;

        if ((strcmp(what, "saes") == 0 || strcmp(what, "sae") == 0) && qkms_status(live, sizeof(live)) == QLN_OK) {
            have_live = 1;
        }
        for (i = 0; i < g_nlink; i++) {
            char a[QLN_ID_TEXT_MAX];
            char b[QLN_ID_TEXT_MAX];
            char na[QLN_ID_TEXT_MAX];
            char nb[QLN_ID_TEXT_MAX];
            char line[400];
            int n;

            idtxt(&g_ilink[i].sae_a, a, sizeof(a));
            idtxt(&g_ilink[i].sae_b, b, sizeof(b));
            snprintf(na, sizeof(na), "-");
            snprintf(nb, sizeof(nb), "-");
            for (n = 0; n < g_nnode; n++) {
                char one[QLN_ID_TEXT_MAX];

                idtxt(&g_node[n].node, one, sizeof(one));
                if (strcmp(g_node[n].host, g_ilink[i].host_a) == 0 && g_node[n].port == g_ilink[i].port_a) {
                    snprintf(na, sizeof(na), "%s", one);
                }
                if (strcmp(g_node[n].host, g_ilink[i].host_b) == 0 && g_node[n].port == g_ilink[i].port_b) {
                    snprintf(nb, sizeof(nb), "%s", one);
                }
            }
            if (strcmp(what, "sae") == 0 && (arg == NULL || (strcmp(arg, a) != 0 && strcmp(arg, b) != 0))) {
                continue;
            }
            if (strcmp(what, "saes") == 0 || strcmp(what, "sae") == 0) {
                const char *state = "named";
                const char *installed = "absent";
                char needle[24];
                const char *hit;

                snprintf(needle, sizeof(needle), "\"name\":\"%s\"", g_ilink[i].name);
                hit = have_live ? strstr(live, needle) : NULL;
                if (hit != NULL) {
                    const char *end = strchr(hit, '}');
                    const char *enc = strstr(hit, "\"enc\":\"");

                    if (end != NULL && enc != NULL && enc < end && strncmp(enc + 7, "active\"", 7) == 0) {
                        state = "keyed";
                        installed = "present";
                    }
                }
                snprintf(line, sizeof(line), "sae %s\n node %s\n link %s\n peer %s\n state %s\n installed %s\n sequence 0 limit %u\n",
                         a, na, g_ilink[i].name, b, state, installed, QLN_SEQ_LIMIT);
                if (add_text(dst, cap, &off, line) != 0) {
                    return 400;
                }
                snprintf(line, sizeof(line), "sae %s\n node %s\n link %s\n peer %s\n state %s\n installed %s\n", b, nb,
                         g_ilink[i].name, a, state, installed);
                if (add_text(dst, cap, &off, line) != 0) {
                    return 400;
                }
            } else if (strcmp(what, "topology") == 0) {
                snprintf(line, sizeof(line), "%s %s %s\n", g_ilink[i].name, na, nb);
                if (add_text(dst, cap, &off, line) != 0) {
                    return 400;
                }
            } else if (strcmp(what, "neighbors") == 0) {
                continue;
            } else {
                snprintf(line, sizeof(line), "link %s\n node %s\n peer-node %s\n sae %s\n peer-sae %s\n", g_ilink[i].name, na, nb, a, b);
                if (add_text(dst, cap, &off, line) != 0) {
                    return 400;
                }
                if (strcmp(what, "running-config") == 0) {
                    snprintf(line, sizeof(line), " l2-port %d\n photon-port %d\n peer-l2-port %d\n peer-photon-port %d\n",
                             g_ilink[i].l2a, g_ilink[i].pha, g_ilink[i].l2b, g_ilink[i].phb);
                    if (add_text(dst, cap, &off, line) != 0) {
                        return 400;
                    }
                }
            }
        }
        if (strcmp(what, "neighbors") == 0) {
            for (i = 0; i < g_nnode; i++) {
                char id[QLN_ID_TEXT_MAX];
                char kme[QLN_ID_TEXT_MAX];
                char line[200];
                int degree = 0;
                int L;

                idtxt(&g_node[i].node, id, sizeof(id));
                idtxt(&g_node[i].kme, kme, sizeof(kme));
                for (L = 0; L < g_nlink; L++) {
                    if ((strcmp(g_ilink[L].host_a, g_node[i].host) == 0 && g_ilink[L].port_a == g_node[i].port) ||
                        (strcmp(g_ilink[L].host_b, g_node[i].host) == 0 && g_ilink[L].port_b == g_node[i].port)) {
                        degree++;
                    }
                }
                snprintf(line, sizeof(line), "node %s\n degree %d\n kme %s\n", id, degree, kme);
                if (add_text(dst, cap, &off, line) != 0) {
                    return 400;
                }
            }
        }
        return 200;
    }
    return 400;
}

int qln_op_inventory(char *dst, size_t cap)
{
    char self[QLN_ID_TEXT_MAX];
    size_t off = 0;
    int i;
    int first;

    if (dst == NULL || cap < 128u) {
        return 400;
    }
    idtxt(&g_self, self, sizeof(self));
    if (snprintf(dst, cap, "{\"listen\":\"%s:%d\",\"switch_seconds\":%d,\"qkms_id\":\"%s\",\"devices\":[", g_host, g_port, g_switch,
                 self) < 0) {
        return 400;
    }
    off = strlen(dst);
    for (i = 0; i < g_ndev; i++) {
        char id[QLN_ID_TEXT_MAX];
        char line[180];

        idtxt(&g_dev[i].id, id, sizeof(id));
        snprintf(line, sizeof(line), "%s{\"id\":\"%s\",\"address\":\"%s\",\"port\":%d,\"public_key\":\"enrolled\"}", i == 0 ? "" : ",",
                 id, g_dev[i].host, g_dev[i].port);
        if (add_text(dst, cap, &off, line) != 0) {
            return 400;
        }
    }
    if (add_text(dst, cap, &off, "],\"nodes\":[") != 0) {
        return 400;
    }
    for (i = 0; i < g_nnode; i++) {
        char id[QLN_ID_TEXT_MAX];
        char dev[QLN_ID_TEXT_MAX];
        char kme[QLN_ID_TEXT_MAX];
        char line[280];

        idtxt(&g_node[i].node, id, sizeof(id));
        idtxt(&g_node[i].kme, kme, sizeof(kme));
        if (g_node[i].have_dev) {
            idtxt(&g_node[i].device, dev, sizeof(dev));
        } else {
            dev[0] = '\0';
        }
        snprintf(line, sizeof(line),
                 "%s{\"id\":\"%s\",\"device_id\":\"%s\",\"kme_id\":\"%s\",\"address\":\"%s\",\"port\":%d}", i == 0 ? "" : ",", id, dev,
                 kme, g_node[i].host, g_node[i].port);
        if (add_text(dst, cap, &off, line) != 0) {
            return 400;
        }
    }
    if (add_text(dst, cap, &off, "],\"kmes\":[") != 0) {
        return 400;
    }
    for (i = 0; i < g_nkme; i++) {
        char id[QLN_ID_TEXT_MAX];
        char line[160];
        int n;

        idtxt(&g_ikme[i].id, id, sizeof(id));
        snprintf(line, sizeof(line), "%s{\"id\":\"%s\",\"address\":\"%s\",\"port\":%d,\"members\":[", i == 0 ? "" : ",", id,
                 g_ikme[i].host, g_ikme[i].port);
        if (add_text(dst, cap, &off, line) != 0) {
            return 400;
        }
        first = 1;
        for (n = 0; n < g_nnode; n++) {
            char nid[QLN_ID_TEXT_MAX];

            if (!same_id(&g_node[n].kme, id)) {
                continue;
            }
            idtxt(&g_node[n].node, nid, sizeof(nid));
            snprintf(line, sizeof(line), "%s\"%s\"", first ? "" : ",", nid);
            first = 0;
            if (add_text(dst, cap, &off, line) != 0) {
                return 400;
            }
        }
        if (add_text(dst, cap, &off, "]}") != 0) {
            return 400;
        }
    }
    if (add_text(dst, cap, &off, "],\"links\":[") != 0) {
        return 400;
    }
    for (i = 0; i < g_nlink; i++) {
        char a[QLN_ID_TEXT_MAX];
        char b[QLN_ID_TEXT_MAX];
        char na[QLN_ID_TEXT_MAX];
        char nb[QLN_ID_TEXT_MAX];
        char line[360];
        int n;

        idtxt(&g_ilink[i].sae_a, a, sizeof(a));
        idtxt(&g_ilink[i].sae_b, b, sizeof(b));
        na[0] = '\0';
        nb[0] = '\0';
        for (n = 0; n < g_nnode; n++) {
            char one[QLN_ID_TEXT_MAX];

            idtxt(&g_node[n].node, one, sizeof(one));
            if (strcmp(g_node[n].host, g_ilink[i].host_a) == 0 && g_node[n].port == g_ilink[i].port_a) {
                snprintf(na, sizeof(na), "%s", one);
            }
            if (strcmp(g_node[n].host, g_ilink[i].host_b) == 0 && g_node[n].port == g_ilink[i].port_b) {
                snprintf(nb, sizeof(nb), "%s", one);
            }
        }
        snprintf(line, sizeof(line),
                 "%s{\"name\":\"%s\",\"sae_id\":\"%s\",\"peer_sae_id\":\"%s\",\"node_id\":\"%s\",\"peer_node_id\":\"%s\"}",
                 i == 0 ? "" : ",", g_ilink[i].name, a, b, na, nb);
        if (add_text(dst, cap, &off, line) != 0) {
            return 400;
        }
    }
    if (add_text(dst, cap, &off, "],\"operators\":[") != 0) {
        return 400;
    }
    if (g_have_op) {
        char op[QLN_ID_TEXT_MAX];
        char line[120];

        idtxt(&g_operator, op, sizeof(op));
        snprintf(line, sizeof(line), "{\"id\":\"%s\",\"public_key\":\"enrolled\"}", op);
        if (add_text(dst, cap, &off, line) != 0) {
            return 400;
        }
    }
    if (add_text(dst, cap, &off, "]}") != 0) {
        return 400;
    }
    return 200;
}

static int serve_loop(const char *host, int port)
{
    int fd = tcp_listen(host, port);
    qln_tls_cfg cfg;

    if (fd < 0) {
        fprintf(stderr, "listen failed\n");
        return 2;
    }
    snprintf(g_host, sizeof(g_host), "%s", host);
    g_port = port;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sk = g_sk;
    cfg.pk = g_pk;
    cfg.self_id = g_self;
    cfg.admit = admit;
    for (;;) {
        struct pollfd pf[33];
        int slot[33];
        int nf = 0;
        int i;
        int ready;

        pf[nf].fd = fd;
        pf[nf].events = POLLIN;
        slot[nf] = -1;
        nf++;
        for (i = 0; i < 16 && nf < 33; i++) {
            if (g_link[i].ph_fd >= 0) {
                pf[nf].fd = g_link[i].ph_fd;
                pf[nf].events = POLLIN;
                slot[nf] = i;
                nf++;
            }
            if (g_link[i].l2_fd >= 0 && nf < 33) {
                pf[nf].fd = g_link[i].l2_fd;
                pf[nf].events = POLLIN;
                slot[nf] = i + 100;
                nf++;
            }
        }
        ready = poll(pf, (nfds_t)nf, 200);
        if (ready > 0) {
            for (i = 0; i < nf; i++) {
                int c;
                qln_tls *tls = NULL;
                struct timeval tv;

                if ((pf[i].revents & POLLIN) == 0) {
                    continue;
                }
                c = accept(pf[i].fd, NULL, NULL);
                if (c < 0) {
                    continue;
                }
                if (slot[i] >= 100) {
                    l2_slave(&g_link[slot[i] - 100], c);
                    continue;
                }
                if (slot[i] >= 0) {
                    photon_slave(&g_link[slot[i]], c);
                    continue;
                }
                tv.tv_sec = 3;
                tv.tv_usec = 0;
                setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                g_expect_set = 0;
                if (qln_tls_accept(c, &cfg, &tls) != QLN_OK) {
                    close(c);
                    continue;
                }
                handle_one(tls);
                qln_tls_close(tls);
            }
        }
        if (g_role == ROLE_NODE) {
            node_pump();
        }
        if (g_role == ROLE_QKMS && ready <= 0) {
            drain_cert();
        }
        if (g_role == ROLE_KME) {
            time_t now = time(NULL);
            int b;

            for (b = 0; b < 64; b++) {
                qln_sae_row *row;

                if (!g_block[b].used || g_block[b].ready) {
                    continue;
                }
                row = find_sae(&g_block[b].owner);
                if (row != NULL && qln_id_cmp(&g_self, &row->peer_kme) < 0) {
                    kme_confirm(&g_block[b]);
                    break;
                }
            }
            for (b = 0; b < 64; b++) {
                if (g_block[b].used && g_block[b].ready && g_block[b].ready_at != 0 &&
                    now >= g_block[b].ready_at + (time_t)QLN_KEY_LIFE) {
                    pqc_cleanse(g_block[b].key, 32);
                    g_block[b].used = 0;
                    g_block[b].ready = 0;
                }
            }
        }
    }
}

static int split_addr(const char *s, char *host, size_t cap, int *port)
{
    const char *colon;

    if (s == NULL || strcmp(s, "0.0.0.0") == 0 || strncmp(s, "0.0.0.0:", 8) == 0) {
        return QLN_ERR_ARG;
    }
    colon = strrchr(s, ':');
    if (colon == NULL) {
        if (strlen(s) + 1u > cap) {
            return QLN_ERR_SIZE;
        }
        memcpy(host, s, strlen(s) + 1u);
        *port = 443;
        return QLN_OK;
    }
    if ((size_t)(colon - s) + 1u > cap) {
        return QLN_ERR_SIZE;
    }
    memcpy(host, s, (size_t)(colon - s));
    host[colon - s] = '\0';
    *port = atoi(colon + 1);
    if (*port <= 0 || *port > 65535) {
        return QLN_ERR_ARG;
    }
    return QLN_OK;
}

static int load_self(const char *text)
{
    pqc_identity *id = NULL;
    size_t skl = sizeof(g_sk);
    size_t pkl = sizeof(g_pk);

    if (parse_id(text, &g_self) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    if (pqc_identity_generate(&id) != PQC_OK || pqc_identity_export_secret(id, g_sk, &skl, g_pk, &pkl) != PQC_OK) {
        pqc_identity_free(id);
        return QLN_ERR_STATE;
    }
    pqc_identity_free(id);
    mlock(g_sk, sizeof(g_sk));
    return QLN_OK;
}

int qln_serve_main(const char *role, int argc, char **argv)
{
    const char *address = NULL;
    const char *self = NULL;
    const char *qkms = NULL;
    const char *kme = NULL;
    const char *kme_id = NULL;
    const char *oper = NULL;
    char host[64];
    int port = 0;
    int i;

    if (role == NULL) {
        return 2;
    }
    if (strcmp(role, "node") == 0) {
        g_role = ROLE_NODE;
    } else if (strcmp(role, "kme") == 0) {
        g_role = ROLE_KME;
    } else if (strcmp(role, "qkms") == 0) {
        g_role = ROLE_QKMS;
    } else {
        return 2;
    }
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--address") == 0 && i + 1 < argc) {
            address = argv[++i];
        } else if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
            self = argv[++i];
        } else if (strcmp(argv[i], "--qkms-id") == 0 && i + 1 < argc) {
            qkms = argv[++i];
        } else if (strcmp(argv[i], "--kme") == 0 && i + 1 < argc) {
            kme = argv[++i];
        } else if (strcmp(argv[i], "--kme-id") == 0 && i + 1 < argc) {
            kme_id = argv[++i];
        } else if (strcmp(argv[i], "--operator") == 0 && i + 1 < argc) {
            oper = argv[++i];
        } else {
            fprintf(stderr, "%s: unknown argument\n", role);
            return 2;
        }
    }
    if (address != NULL && split_addr(address, host, sizeof(host), &port) != QLN_OK) {
        fprintf(stderr, "%s: refusing %s\n", role, address);
        return 2;
    }
    if (address == NULL || self == NULL) {
        fprintf(stderr, "%s: a management address and id are required\n", role);
        return 2;
    }
    if ((g_role == ROLE_NODE || g_role == ROLE_KME) && (qkms == NULL || parse_id(qkms, &g_qkms) != QLN_OK)) {
        fprintf(stderr, "%s: qkms id is required\n", role);
        return 2;
    }
    if (g_role == ROLE_NODE || g_role == ROLE_KME) {
        g_have_qkms = 1;
    }
    if (g_role == ROLE_NODE) {
        if (kme == NULL || kme_id == NULL || split_addr(kme, g_kme_host, sizeof(g_kme_host), &g_kme_port) != QLN_OK ||
            parse_id(kme_id, &g_kme) != QLN_OK) {
            fprintf(stderr, "%s: kme address and id are required\n", role);
            return 2;
        }
        g_have_kme = 1;
    }
    if (g_role == ROLE_QKMS) {
        if (oper == NULL || parse_id(oper, &g_operator) != QLN_OK) {
            fprintf(stderr, "qkms: operator id is required\n");
            return 2;
        }
        g_have_op = 1;
    }
    signal(SIGPIPE, SIG_IGN);
    prctl(PR_SET_DUMPABLE, 0);
    if (qln_tls_selftest() != QLN_OK || load_self(self) != QLN_OK) {
        fprintf(stderr, "%s: identity failed\n", role);
        return 2;
    }
    if (g_role == ROLE_QKMS) {
        qkms_load();
    }
    return serve_loop(host, port);
}

static int https(const char *host, int port, const uint8_t *sk, const uint8_t *pk, const qln_id *self, const qln_id *peer,
                 const char *method, const char *path, const char *req, int *status, char *resp, size_t cap)
{
    int fd;
    qln_tls *tls = NULL;
    qln_tls_cfg cfg;
    char hdr[512];
    char buf[32768];
    size_t n = 0;
    size_t blen = req == NULL ? 0u : strlen(req);
    int hn;

    *status = 0;
    resp[0] = '\0';
    fd = tcp_connect(host, port);
    if (fd < 0) {
        return QLN_ERR_STATE;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.sk = sk;
    cfg.pk = pk;
    cfg.self_id = *self;
    cfg.admit = admit;
    g_expect = *peer;
    g_expect_set = 1;
    if (qln_tls_connect(fd, &cfg, &tls) != QLN_OK) {
        g_expect_set = 0;
        close(fd);
        return QLN_ERR_STATE;
    }
    g_expect_set = 0;
    hn = snprintf(hdr, sizeof(hdr),
                  "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                  method, path, host, blen);
    if (hn < 0 || http_write(tls, hdr, (size_t)hn) != QLN_OK || (blen > 0u && http_write(tls, req, blen) != QLN_OK) ||
        http_read(tls, buf, sizeof(buf), &n) != QLN_OK) {
        qln_tls_close(tls);
        return QLN_ERR_STATE;
    }
    qln_tls_close(tls);
    if (n >= cap) {
        return QLN_ERR_SIZE;
    }
    memcpy(resp, buf, n);
    resp[n] = '\0';
    if (strncmp(resp, "HTTP/1.1 ", 9) != 0) {
        return QLN_ERR_STATE;
    }
    *status = atoi(resp + 9);
    return QLN_OK;
}

static int make_id(const char *text, uint8_t sk[PQC_DSA_SK_LEN], uint8_t pk[PQC_DSA_PUB_LEN], qln_id *id)
{
    pqc_identity *ident = NULL;
    size_t skl = PQC_DSA_SK_LEN;
    size_t pkl = PQC_DSA_PUB_LEN;

    if (parse_id(text, id) != QLN_OK || pqc_identity_generate(&ident) != PQC_OK ||
        pqc_identity_export_secret(ident, sk, &skl, pk, &pkl) != PQC_OK) {
        pqc_identity_free(ident);
        return QLN_ERR_STATE;
    }
    pqc_identity_free(ident);
    return QLN_OK;
}

static pid_t spawn(char *const argv[])
{
    pid_t pid = fork();

    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    return pid;
}

static int wait_port(const char *host, int port)
{
    int i;

    for (i = 0; i < 80; i++) {
        int fd = tcp_connect(host, port);

        if (fd >= 0) {
            close(fd);
            return QLN_OK;
        }
        struct timespec ts;

        ts.tv_sec = 0;
        ts.tv_nsec = 50000000L;
        nanosleep(&ts, NULL);
    }
    return QLN_ERR_STATE;
}

int qln_live_run(const char *bin_dir)
{
    char kme_bin[512];
    char node_bin[512];
    char qkms_bin[512];
    char addr_k[] = "127.0.0.1:18110";
    char addr_n[] = "127.0.0.1:18101";
    char addr_q[] = "127.0.0.1:18143";
    char id_k[] = "k:0001.00000001.c0ffee000001";
    char id_n[] = "n:0001.00000001.a10000000001";
    char id_q[] = "q:0001.00000001.a40000000001";
    char id_o[] = "o:0001.00000001.a60000000001";
    char id_s12[] = "s:0001.00000001.0002.b10102000000";
    char id_s21[] = "s:0001.00000002.0001.b10201000000";
    char id_n2[] = "n:0001.00000002.a10000000002";
    pid_t kids[3] = {-1, -1, -1};
    uint8_t sk_q[PQC_DSA_SK_LEN];
    uint8_t pk_q[PQC_DSA_PUB_LEN];
    uint8_t sk_a[PQC_DSA_SK_LEN];
    uint8_t pk_a[PQC_DSA_PUB_LEN];
    uint8_t sk_b[PQC_DSA_SK_LEN];
    uint8_t pk_b[PQC_DSA_PUB_LEN];
    uint8_t sk_bad[PQC_DSA_SK_LEN];
    uint8_t pk_bad[PQC_DSA_PUB_LEN];
    qln_id qid;
    qln_id kid;
    qln_id nid;
    qln_id oid;
    qln_id a;
    qln_id b;
    qln_id bad;
    uint8_t key[32];
    uint8_t kidraw[16];
    uint8_t back_a[32];
    uint8_t back_b[32];
    char body[512];
    char resp[8192];
    char b64[80];
    char hex[PQC_DSA_PUB_LEN * 2u + 1u];
    char kid_text[48];
    int status = 0;
    int i;
    const char *fail = NULL;

    signal(SIGPIPE, SIG_IGN);
    snprintf(kme_bin, sizeof(kme_bin), "%s/kme", bin_dir);
    snprintf(node_bin, sizeof(node_bin), "%s/node", bin_dir);
    snprintf(qkms_bin, sizeof(qkms_bin), "%s/qkms", bin_dir);
    {
        char *ka[] = {kme_bin, "--address", addr_k, "--id", id_k, "--qkms-id", id_q, NULL};
        char *na[] = {node_bin, "--address", addr_n, "--id", id_n, "--qkms-id", id_q, "--kme", addr_k, "--kme-id", id_k, NULL};
        char *qa[] = {qkms_bin, "--address", addr_q, "--id", id_q, "--operator", id_o, NULL};

        kids[0] = spawn(ka);
        kids[1] = spawn(na);
        kids[2] = spawn(qa);
    }
    if (kids[0] <= 0 || kids[1] <= 0 || kids[2] <= 0 || wait_port("127.0.0.1", 18110) != QLN_OK ||
        wait_port("127.0.0.1", 18101) != QLN_OK || wait_port("127.0.0.1", 18143) != QLN_OK) {
        fail = "listen";
        goto stop;
    }
    if (make_id(id_q, sk_q, pk_q, &qid) != QLN_OK || make_id(id_k, sk_bad, pk_bad, &kid) != QLN_OK ||
        make_id(id_s12, sk_a, pk_a, &a) != QLN_OK || make_id(id_s21, sk_b, pk_b, &b) != QLN_OK ||
        parse_id(id_n, &nid) != QLN_OK || parse_id(id_o, &oid) != QLN_OK || parse_id(id_n2, &bad) != QLN_OK) {
        fail = "identity";
        goto stop;
    }
    (void)bad;
    snprintf(body, sizeof(body), "{\"sae_id\":\"%s\",\"node_id\":\"%s\",\"peer_sae_id\":\"%s\",\"peer_kme_id\":\"%s\"}", id_s12,
             id_n, id_s21, id_k);
    if (https("127.0.0.1", 18110, sk_q, pk_q, &qid, &kid, "PUT", "/restconf/data/qln:sae=s12", body, &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200) {
        fail = "sae-a";
        goto stop;
    }
    snprintf(body, sizeof(body), "{\"sae_id\":\"%s\",\"node_id\":\"%s\",\"peer_sae_id\":\"%s\",\"peer_kme_id\":\"%s\"}", id_s21,
             id_n2, id_s12, id_k);
    if (https("127.0.0.1", 18110, sk_q, pk_q, &qid, &kid, "PUT", "/restconf/data/qln:sae=s21", body, &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200) {
        fail = "sae-b";
        goto stop;
    }
    if (https("127.0.0.1", 18110, sk_a, pk_a, &a, &kid, "POST", "/api/v1/keys/s:0001.00000002.0001.b10201000000/enc_keys",
              "{\"number\":5,\"size\":256}", &status, resp, sizeof(resp)) != QLN_OK ||
        status != 400) {
        fail = "number";
        goto stop;
    }
    if (https("127.0.0.1", 18110, sk_a, pk_a, &a, &kid, "POST", "/api/v1/keys/s:0001.00000002.0001.b10201000000/enc_keys",
              "{\"number\":1,\"size\":256}", &status, resp, sizeof(resp)) != QLN_OK ||
        status != 503 || strstr(resp, "no key available for this slave SAE") == NULL) {
        fail = "empty";
        goto stop;
    }
    memset(key, 0x5a, sizeof(key));
    if (qln_key_id_draw(kidraw) != QLN_OK || qln_key_id_format(kidraw, kid_text, sizeof(kid_text)) != QLN_OK ||
        b64_encode(key, 32, b64, sizeof(b64)) != QLN_OK) {
        fail = "key";
        goto stop;
    }
    snprintf(body, sizeof(body), "{\"key_ID\":\"%s\",\"key\":\"%s\"}", kid_text, b64);
    if (https("127.0.0.1", 18110, sk_a, pk_a, &a, &kid, "POST", "/api/v1/keys/s:0001.00000002.0001.b10201000000/deposit", body,
              &status, resp, sizeof(resp)) != QLN_OK ||
        status != 200) {
        fail = "deposit-a";
        goto stop;
    }
    if (https("127.0.0.1", 18110, sk_b, pk_b, &b, &kid, "POST", "/api/v1/keys/s:0001.00000001.0002.b10102000000/deposit", body,
              &status, resp, sizeof(resp)) != QLN_OK ||
        status != 200) {
        fail = "deposit-b";
        goto stop;
    }
    if (https("127.0.0.1", 18110, sk_a, pk_a, &a, &kid, "GET", "/api/v1/keys/s:0001.00000002.0001.b10201000000/status", NULL,
              &status, resp, sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "stored_key_count") == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "status";
        goto stop;
    }
    if (https("127.0.0.1", 18110, sk_a, pk_a, &a, &kid, "POST", "/api/v1/keys/s:0001.00000002.0001.b10201000000/enc_keys",
              "{\"number\":1,\"size\":256}", &status, resp, sizeof(resp)) != QLN_OK ||
        status != 200 || jstr(resp, "key", b64, sizeof(b64)) != QLN_OK) {
        fail = "enc";
        goto stop;
    }
    {
        size_t kn = 0;

        if (b64_decode(b64, back_a, sizeof(back_a), &kn) != QLN_OK || kn != 32u) {
            fail = "enc";
            goto stop;
        }
    }
    snprintf(body, sizeof(body), "{\"key_IDs\":[{\"key_ID\":\"%s\"}]}", kid_text);
    if (https("127.0.0.1", 18110, sk_b, pk_b, &b, &kid, "POST", "/api/v1/keys/s:0001.00000001.0002.b10102000000/dec_keys", body,
              &status, resp, sizeof(resp)) != QLN_OK ||
        status != 200 || jstr(resp, "key", b64, sizeof(b64)) != QLN_OK) {
        fail = "dec";
        goto stop;
    }
    {
        size_t kn = 0;

        if (b64_decode(b64, back_b, sizeof(back_b), &kn) != QLN_OK || kn != 32u || memcmp(back_a, back_b, 32) != 0 ||
            memcmp(back_a, key, 32) != 0) {
            fail = "match";
            goto stop;
        }
    }
    pqc_cleanse(key, sizeof(key));
    pqc_cleanse(back_a, sizeof(back_a));
    pqc_cleanse(back_b, sizeof(back_b));
    if (qln_tls_legacy_rejected("127.0.0.1", 18110) != QLN_OK) {
        fail = "tls12";
        goto stop;
    }
    if (https("127.0.0.1", 18110, sk_bad, pk_bad, &oid, &kid, "GET", "/kmapi/versions", NULL, &status, resp, sizeof(resp)) ==
        QLN_OK) {
        fail = "stranger";
        goto stop;
    }
    snprintf(body, sizeof(body),
             "{\"sae_id\":\"%s\",\"peer_sae_id\":\"%s\",\"peer_node_id\":\"%s\",\"peer_kme_id\":\"%s\",\"l2_port\":1,\"photon_port\":1}",
             id_s12, id_s21, id_n2, id_k);
    if (https("127.0.0.1", 18101, sk_q, pk_q, &qid, &nid, "PUT", "/restconf/data/qln:link=s12", body, &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200) {
        fail = "link";
        goto stop;
    }
    if (https("127.0.0.1", 18101, sk_q, pk_q, &qid, &nid, "GET", "/restconf/data/qln:link=s12/public-key", NULL, &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200 || jstr(resp, "public_key", hex, sizeof(hex)) != QLN_OK ||
        strlen(hex) != (size_t)PQC_DSA_PUB_LEN * 2u || strstr(resp, "key_ID") != NULL) {
        fail = "pubkey";
        goto stop;
    }
    if (https("127.0.0.1", 18101, sk_q, pk_q, &qid, &nid, "GET", "/restconf/data/qln:link=s12/status", NULL, &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "\"enc\":\"none\"") == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "node-status";
        goto stop;
    }
    if (https("127.0.0.1", 18101, sk_q, pk_q, &qid, &nid, "PUT", "/restconf/data/qln:link=s12/peer-public-key",
              "{\"public_key\":\"abcd\"}", &status, resp, sizeof(resp)) != QLN_OK ||
        status != 400) {
        fail = "short-key";
        goto stop;
    }
    if (https("127.0.0.1", 18143, sk_q, pk_q, &oid, &qid, "GET", "/api/v1/server", NULL, &status, resp, sizeof(resp)) !=
            QLN_OK ||
        status != 200 || strstr(resp, qln_version()) == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "server";
        goto stop;
    }
    {
        FILE *fp = fopen("qln-sae.json", "r");
        char file[256];
        size_t nread;

        if (fp == NULL) {
            fail = "file";
            goto stop;
        }
        nread = fread(file, 1, sizeof(file) - 1u, fp);
        fclose(fp);
        file[nread] = '\0';
        if (strstr(file, id_s12) == NULL || strstr(file, "key") != NULL) {
            fail = "file";
            goto stop;
        }
    }
    printf("PASS live\n");
stop:
    for (i = 0; i < 3; i++) {
        if (kids[i] > 0) {
            kill(kids[i], SIGTERM);
            waitpid(kids[i], NULL, 0);
        }
    }
    pqc_cleanse(key, sizeof(key));
    pqc_cleanse(back_a, sizeof(back_a));
    pqc_cleanse(back_b, sizeof(back_b));
    if (fail != NULL) {
        fprintf(stderr, "live %s (%s)\n", fail, qln_io_error());
        printf("FAIL live %s\n", fail);
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static void sae_pair(int n, int m, char *a, size_t ac, char *b, size_t bc)
{
    snprintf(a, ac, "s:0001.%08d.%04d.b1%02d%02d000000", n, m, n, m);
    snprintf(b, bc, "s:0001.%08d.%04d.b1%02d%02d000000", m, n, m, n);
}

static void place_unit(int bridge, int index, int kind, char *host, size_t cap, int *port)
{
    if (!bridge) {
        snprintf(host, cap, "127.0.0.1");
        *port = (kind == 0 ? 19100 : 19110) + index;
        return;
    }
    if (kind == 0) {
        snprintf(host, cap, "10.0.%d.%d", (index + 1) / 2, (index % 2) == 0 ? 2 : 1);
    } else {
        snprintf(host, cap, "10.0.%d.10", index);
    }
    *port = 443;
}

static int site_drive(const char *bin_dir, int bridge)
{
    unlink("qln-qkms.json");
    char qbin[512];
    char kbin[512];
    char nbin[512];
    char qid[] = "q:0001.00000001.a40000000001";
    char oid[] = "o:0001.00000001.a60000000001";
    pid_t kids[10];
    uint8_t sk[PQC_DSA_SK_LEN];
    uint8_t pk[PQC_DSA_PUB_LEN];
    qln_id op;
    qln_id q;
    char resp[32768];
    char body[1024];
    int status = 0;
    int i;
    char failbuf[32];
    const char *fail = NULL;
    int pairs[15][2];
    int npair = 0;
    int n;
    int m;
    int qp;
    int keep = 0;

    for (n = 1; n <= 6; n++) {
        for (m = n + 1; m <= 6; m++) {
            pairs[npair][0] = n;
            pairs[npair][1] = m;
            npair++;
        }
    }

    memset(kids, 0, sizeof(kids));
    signal(SIGPIPE, SIG_IGN);
    qp = bridge ? 443 : 19143;
    keep = bridge && getenv("QLN_BRIDGE_KEEP") != NULL;
    if (!bridge) {
    snprintf(qbin, sizeof(qbin), "%s/qkms", bin_dir);
    snprintf(kbin, sizeof(kbin), "%s/kme", bin_dir);
    snprintf(nbin, sizeof(nbin), "%s/node", bin_dir);
    {
        char qa[] = "127.0.0.1:19143";
        char *qv[] = {qbin, "--address", qa, "--id", qid, "--operator", oid, NULL};

        kids[0] = spawn(qv);
    }
    for (i = 1; i <= 3; i++) {
        char addr[32];
        char id[64];
        char *kv[8];

        snprintf(addr, sizeof(addr), "127.0.0.1:%d", 19110 + i);
        snprintf(id, sizeof(id), "k:0001.%08d.c0ffee00000%d", i, i);
        kv[0] = kbin;
        kv[1] = "--address";
        kv[2] = addr;
        kv[3] = "--id";
        kv[4] = id;
        kv[5] = "--qkms-id";
        kv[6] = qid;
        kv[7] = NULL;
        kids[i] = spawn(kv);
    }
    for (i = 1; i <= 6; i++) {
        int kme = (i + 1) / 2;
        char addr[32];
        char id[64];
        char kaddr[32];
        char kid[64];
        char *nv[12];

        snprintf(addr, sizeof(addr), "127.0.0.1:%d", 19100 + i);
        snprintf(id, sizeof(id), "n:0001.%08d.a100000000%02d", i, i);
        snprintf(kaddr, sizeof(kaddr), "127.0.0.1:%d", 19110 + kme);
        snprintf(kid, sizeof(kid), "k:0001.%08d.c0ffee00000%d", kme, kme);
        nv[0] = nbin;
        nv[1] = "--address";
        nv[2] = addr;
        nv[3] = "--id";
        nv[4] = id;
        nv[5] = "--qkms-id";
        nv[6] = qid;
        nv[7] = "--kme";
        nv[8] = kaddr;
        nv[9] = "--kme-id";
        nv[10] = kid;
        nv[11] = NULL;
        kids[3 + i] = spawn(nv);
    }
    }
    if (!bridge) {
        if (wait_port("127.0.0.1", 19143) != QLN_OK || wait_port("127.0.0.1", 19111) != QLN_OK ||
            wait_port("127.0.0.1", 19106) != QLN_OK) {
            fail = "listen";
            goto stop;
        }
    } else if (wait_port("127.0.0.1", 443) != QLN_OK) {
        fail = "listen";
        goto stop;
    }
    if (make_id(oid, sk, pk, &op) != QLN_OK || parse_id(qid, &q) != QLN_OK) {
        fail = "identity";
        goto stop;
    }
    printf("PASS site listen\n");
    for (i = 1; i <= 6; i++) {
        char dev[64];
        char host[64];
        int port = 0;

        snprintf(dev, sizeof(dev), "d:0001.%08d.a500000000%02d", i, i);
        place_unit(bridge, i, 0, host, sizeof(host), &port);
        snprintf(body, sizeof(body), "{\"device_id\":\"%s\",\"address\":\"%s\",\"port\":%d}", dev, host, port);
        if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/devices", body, &status, resp, sizeof(resp)) != QLN_OK ||
            status != 200) {
            fail = "devices";
            goto stop;
        }
    }
    printf("PASS site devices\n");
    for (i = 1; i <= 6; i++) {
        int kme = (i + 1) / 2;
        char dev[64];
        char node[64];
        char kme_id[64];

        snprintf(dev, sizeof(dev), "d:0001.%08d.a500000000%02d", i, i);
        snprintf(node, sizeof(node), "n:0001.%08d.a100000000%02d", i, i);
        snprintf(kme_id, sizeof(kme_id), "k:0001.%08d.c0ffee00000%d", kme, kme);
        snprintf(body, sizeof(body), "{\"device_id\":\"%s\",\"node_id\":\"%s\",\"kme_id\":\"%s\"}", dev, node, kme_id);
        if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/nodes", body, &status, resp, sizeof(resp)) != QLN_OK ||
            status != 200) {
            fail = "nodes";
            goto stop;
        }
    }
    printf("PASS site nodes\n");
    for (i = 1; i <= 3; i++) {
        int member;
        char kme_id[64];

        snprintf(kme_id, sizeof(kme_id), "k:0001.%08d.c0ffee00000%d", i, i);
        for (member = i * 2 - 1; member <= i * 2; member++) {
            char node[64];
            char host[64];
            int port = 0;

            snprintf(node, sizeof(node), "n:0001.%08d.a100000000%02d", member, member);
            place_unit(bridge, i, 1, host, sizeof(host), &port);
            snprintf(body, sizeof(body), "{\"kme_id\":\"%s\",\"node_id\":\"%s\",\"address\":\"%s\",\"port\":%d}", kme_id, node, host,
                     port);
            if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/members", body, &status, resp, sizeof(resp)) !=
                    QLN_OK ||
                status != 200) {
                fail = "kmes";
                goto stop;
            }
        }
    }
    printf("PASS site kmes\n");
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "PUT", "/api/v1/key-switch", "{\"switch_seconds\":4}", &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 400) {
        fail = "range";
        goto stop;
    }
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "PUT", "/api/v1/key-switch", "{\"switch_seconds\":60}", &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200) {
        fail = "switch";
        goto stop;
    }
    printf("PASS site key-switch\n");
    for (i = 0; i < npair; i++) {
        n = pairs[i][0];
        m = pairs[i][1];
        int ka = (n + 1) / 2;
        int kb = (m + 1) / 2;
        char a[QLN_ID_TEXT_MAX];
        char b[QLN_ID_TEXT_MAX];
        char na[64];
        char nb[64];
        char ka_id[64];
        char kb_id[64];
        char want[32];
        int tries;

        sae_pair(n, m, a, sizeof(a), b, sizeof(b));
        snprintf(na, sizeof(na), "n:0001.%08d.a100000000%02d", n, n);
        snprintf(nb, sizeof(nb), "n:0001.%08d.a100000000%02d", m, m);
        snprintf(ka_id, sizeof(ka_id), "k:0001.%08d.c0ffee00000%d", ka, ka);
        snprintf(kb_id, sizeof(kb_id), "k:0001.%08d.c0ffee00000%d", kb, kb);
        snprintf(body, sizeof(body),
                 "{\"name\":\"L%d%d\",\"sae_id\":\"%s\",\"peer_sae_id\":\"%s\",\"node_id\":\"%s\",\"peer_node_id\":\"%s\","
                 "\"kme_id\":\"%s\",\"peer_kme_id\":\"%s\",\"l2_port\":%d,\"photon_port\":%d,\"peer_l2\":%d,\"peer_photon\":%d}",
                 n, m, a, b, na, nb, ka_id, kb_id, 19300 + n * 10 + m, 19200 + n * 10 + m, 19300 + m * 10 + n, 19200 + m * 10 + n);
        if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/saes", body, &status, resp, sizeof(resp)) != QLN_OK ||
            status != 200) {
            snprintf(failbuf, sizeof(failbuf), "L%d%d", n, m);
            fail = failbuf;
            goto stop;
        }
        snprintf(want, sizeof(want), "\"name\":\"L%d%d\",\"enc\":\"active\"", n, m);
        for (tries = 0; tries < 80; tries++) {
            struct timespec ts;

            ts.tv_sec = 0;
            ts.tv_nsec = 200000000L;
            nanosleep(&ts, NULL);
            if (https("127.0.0.1", qp, sk, pk, &op, &q, "GET", "/api/v1/status", NULL, &status, resp, sizeof(resp)) == QLN_OK &&
                status == 200 && strstr(resp, want) != NULL && strstr(resp, "\"enc\":\"active\"") != NULL &&
                strstr(resp, "key_ID") == NULL) {
                break;
            }
        }
        if (tries == 80) {
            snprintf(failbuf, sizeof(failbuf), "L%d%d-key", n, m);
            fail = failbuf;
            goto stop;
        }
        printf("PASS site L%d%d\n", n, m);
    }
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "GET", "/console/status", NULL, &status, resp, sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "stored_key_count") == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "console";
        goto stop;
    }
    printf("PASS site console\n");
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/cli", "{\"line\":\"show version\"}", &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "version") == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "cli-version";
        goto stop;
    }
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/cli", "{\"line\":\"enable\"}", &status, resp, sizeof(resp)) !=
            QLN_OK ||
        status != 200 || strstr(resp, "qkms#") == NULL) {
        fail = "cli-enable";
        goto stop;
    }
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/cli", "{\"line\":\"show status\"}", &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "L12") == NULL || strstr(resp, "active") == NULL || strstr(resp, "Enc") == NULL ||
        strstr(resp, "Standby") == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "cli-status";
        goto stop;
    }
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/cli", "{\"line\":\"key-switch 4\"}", &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "QKMS-3-RANGE") == NULL) {
        fail = "cli-range";
        goto stop;
    }
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/cli", "{\"line\":\"show server\"}", &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "Switch   60") == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "cli-server";
        goto stop;
    }
    if (https("127.0.0.1", qp, sk, pk, &op, &q, "POST", "/api/v1/cli", "{\"line\":\"show running-config\"}", &status, resp,
              sizeof(resp)) != QLN_OK ||
        status != 200 || strstr(resp, "link L12") == NULL || strstr(resp, "public-key enrolled") == NULL ||
        strstr(resp, "device ") == NULL || strstr(resp, "key_ID") != NULL) {
        fail = "cli-run";
        goto stop;
    }
    printf("PASS site cli\n");
    printf("PASS site keys\n");
    if (bridge && !keep) {
        if (system("docker compose -f apps/qkd/deploy/compose.yaml stop kme1") != 0) {
            fail = "stop-kme";
            goto stop;
        }
        if (https("127.0.0.1", qp, sk, pk, &op, &q, "GET", "/api/v1/status", NULL, &status, resp, sizeof(resp)) != QLN_OK ||
            status != 200 || strstr(resp, "\"name\":\"L12\",\"enc\":\"active\"") == NULL || strstr(resp, "key_ID") != NULL) {
            fail = "kme-hold";
            goto stop;
        }
        printf("PASS site kme-stop\n");
        if (system("docker compose -f apps/qkd/deploy/compose.yaml stop n1") != 0) {
            fail = "stop-node";
            goto stop;
        }
        g_tcp_sec = 20;
        if (https("127.0.0.1", qp, sk, pk, &op, &q, "GET", "/api/v1/status", NULL, &status, resp, sizeof(resp)) != QLN_OK ||
            status != 200 || strstr(resp, "\"name\":\"L12\",\"enc\":\"active\"") != NULL ||
            strstr(resp, "\"name\":\"L34\",\"enc\":\"active\"") == NULL || strstr(resp, "key_ID") != NULL) {
            fail = "node-hold";
            goto stop;
        }
        printf("PASS site node-stop\n");
    }
stop:
    g_tcp_sec = 3;
    if (bridge && !keep) {
        (void)system("docker compose -f apps/qkd/deploy/compose.yaml start kme1 n1");
    }
    for (i = 0; i < 10; i++) {
        if (kids[i] > 0) {
            kill(kids[i], SIGTERM);
            waitpid(kids[i], NULL, 0);
        }
    }
    if (fail != NULL) {
        fprintf(stderr, "site %s (%s)\n", fail, qln_io_error());
        printf("FAIL site %s\n", fail);
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

int qln_site_run(const char *bin_dir)
{
    return site_drive(bin_dir, 0);
}

int qln_bridge_run(void)
{
    return site_drive(NULL, 1);
}
