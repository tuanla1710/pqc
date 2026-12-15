/* SPDX-License-Identifier: MIT */
/*
 * TLS 1.3 record layer for the QKD images.
 * Cipher suite TLS_AES_256_GCM_SHA384 (0x1302), group X25519MLKEM768 (4588),
 * CertificateVerify scheme mldsa65 (0x0905, draft-ietf-tls-mldsa-06).
 * A handshake that omits any of those closes before application data.
 * The hybrid shared secret is ML-KEM-768 || X25519, as in RFC 10024.
 */
#include "qln_internal.h"

#include "pqc.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <unistd.h>

#define QLN_REC_MAX 200u

struct qln_tls {
    int fd;
    int is_server;
    int epoch;
    qln_id self_id;
    qln_id peer_id;
    int peer_set;
    qln_sha384_ctx tr;
    uint8_t hs_secret[48];
    uint8_t s_hs_sec[48];
    uint8_t c_hs_sec[48];
    uint8_t s_hs_key[32];
    uint8_t s_hs_iv[12];
    uint8_t c_hs_key[32];
    uint8_t c_hs_iv[12];
    uint8_t s_ap_key[32];
    uint8_t s_ap_iv[12];
    uint8_t c_ap_key[32];
    uint8_t c_ap_iv[12];
    uint8_t c_ap_sec[48];
    uint8_t s_ap_sec[48];
    uint64_t wr_seq;
    uint64_t rd_seq;
    uint8_t hs[24576];
    size_t hs_len;
    size_t hs_off;
    uint8_t app[256];
    size_t app_len;
    size_t app_off;
    uint8_t msg[12288];
};

static const char *g_err = "";

void qln_io_fail(const char *what)
{
    if (what != NULL) {
        g_err = what;
    }
}

const char *qln_io_error(void)
{
    return g_err;
}

static int read_full(int fd, uint8_t *p, size_t n)
{
    size_t off = 0;

    while (off < n) {
        ssize_t got = recv(fd, p + off, n - off, 0);

        if (got == 0) {
            return QLN_ERR_STATE;
        }
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return QLN_ERR_STATE;
        }
        off += (size_t)got;
    }
    return QLN_OK;
}

static int write_full(int fd, const uint8_t *p, size_t n)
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

static int expand_label(const uint8_t secret[48], const char *label, const uint8_t *ctx, size_t ctx_len,
                        uint8_t *out, size_t out_len)
{
    uint8_t info[160];
    size_t lab = strlen(label);
    size_t n = 0;

    if (lab > 60u || ctx_len > 48u || out_len > 48u) {
        return QLN_ERR_SIZE;
    }
    info[n++] = (uint8_t)(out_len >> 8);
    info[n++] = (uint8_t)out_len;
    info[n++] = (uint8_t)(6u + lab);
    memcpy(info + n, "tls13 ", 6);
    n += 6u;
    memcpy(info + n, label, lab);
    n += lab;
    info[n++] = (uint8_t)ctx_len;
    if (ctx_len > 0u) {
        memcpy(info + n, ctx, ctx_len);
        n += ctx_len;
    }
    return qln_hkdf_expand(secret, info, n, out, out_len);
}

static int derive_hash(const uint8_t secret[48], const char *label, const uint8_t hash[48], uint8_t out[48])
{
    return expand_label(secret, label, hash, 48, out, 48);
}

static int empty_hash(uint8_t out[48])
{
    qln_sha384_ctx c;

    qln_sha384_init(&c);
    qln_sha384_final(&c, out);
    return QLN_OK;
}

static int traffic_keys(const uint8_t secret[48], uint8_t key[32], uint8_t iv[12])
{
    if (expand_label(secret, "key", NULL, 0, key, 32) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    return expand_label(secret, "iv", NULL, 0, iv, 12);
}

static int schedule(qln_tls *t, const uint8_t shared[64])
{
    uint8_t zeros[48];
    uint8_t early[48];
    uint8_t derived[48];
    uint8_t hs[48];
    uint8_t csec[48];
    uint8_t ssec[48];
    uint8_t empty[48];
    int rc;

    memset(zeros, 0, sizeof(zeros));
    if (qln_hkdf_extract(zeros, 48, zeros, 48, early) != QLN_OK || empty_hash(empty) != QLN_OK ||
        derive_hash(early, "derived", empty, derived) != QLN_OK ||
        qln_hkdf_extract(derived, 48, shared, 64, hs) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    {
        uint8_t th[48];

        qln_sha384_clone_final(&t->tr, th);
        rc = derive_hash(hs, "c hs traffic", th, csec);
        if (rc == QLN_OK) {
            rc = derive_hash(hs, "s hs traffic", th, ssec);
        }
        pqc_cleanse(th, sizeof(th));
    }
    if (rc != QLN_OK || traffic_keys(csec, t->c_hs_key, t->c_hs_iv) != QLN_OK ||
        traffic_keys(ssec, t->s_hs_key, t->s_hs_iv) != QLN_OK) {
        pqc_cleanse(hs, sizeof(hs));
        return QLN_ERR_STATE;
    }
    memcpy(t->hs_secret, hs, 48);
    memcpy(t->c_hs_sec, csec, 48);
    memcpy(t->s_hs_sec, ssec, 48);
    pqc_cleanse(early, sizeof(early));
    pqc_cleanse(derived, sizeof(derived));
    pqc_cleanse(csec, sizeof(csec));
    pqc_cleanse(ssec, sizeof(ssec));
    pqc_cleanse(hs, sizeof(hs));
    t->epoch = 1;
    t->wr_seq = 0;
    t->rd_seq = 0;
    return QLN_OK;
}

static int app_keys(qln_tls *t)
{
    uint8_t hs[48];
    uint8_t derived[48];
    uint8_t master[48];
    uint8_t zeros[48];
    uint8_t empty[48];
    uint8_t th[48];
    uint8_t csec[48];
    uint8_t ssec[48];

    memcpy(hs, t->hs_secret, 48);
    memset(zeros, 0, sizeof(zeros));
    if (empty_hash(empty) != QLN_OK || derive_hash(hs, "derived", empty, derived) != QLN_OK ||
        qln_hkdf_extract(derived, 48, zeros, 48, master) != QLN_OK) {
        pqc_cleanse(hs, sizeof(hs));
        return QLN_ERR_STATE;
    }
    qln_sha384_clone_final(&t->tr, th);
    if (derive_hash(master, "c ap traffic", th, csec) != QLN_OK ||
        derive_hash(master, "s ap traffic", th, ssec) != QLN_OK ||
        traffic_keys(csec, t->c_ap_key, t->c_ap_iv) != QLN_OK ||
        traffic_keys(ssec, t->s_ap_key, t->s_ap_iv) != QLN_OK) {
        pqc_cleanse(master, sizeof(master));
        pqc_cleanse(hs, sizeof(hs));
        return QLN_ERR_STATE;
    }
    memcpy(t->c_ap_sec, csec, 48);
    memcpy(t->s_ap_sec, ssec, 48);
    pqc_cleanse(master, sizeof(master));
    pqc_cleanse(derived, sizeof(derived));
    pqc_cleanse(csec, sizeof(csec));
    pqc_cleanse(ssec, sizeof(ssec));
    pqc_cleanse(th, sizeof(th));
    pqc_cleanse(hs, sizeof(hs));
    return QLN_OK;
}

static void use_app(qln_tls *t)
{
    t->epoch = 2;
    t->wr_seq = 0;
    t->rd_seq = 0;
}

static void material(const qln_tls *t, int sending, const uint8_t **key, const uint8_t **iv)
{
    int server_keys = sending ? t->is_server : !t->is_server;

    if (t->epoch == 1) {
        *key = server_keys ? t->s_hs_key : t->c_hs_key;
        *iv = server_keys ? t->s_hs_iv : t->c_hs_iv;
    } else {
        *key = server_keys ? t->s_ap_key : t->c_ap_key;
        *iv = server_keys ? t->s_ap_iv : t->c_ap_iv;
    }
}

static void make_nonce(uint8_t nonce[12], const uint8_t iv[12], uint64_t seq)
{
    int i;

    memcpy(nonce, iv, 12);
    for (i = 0; i < 8; i++) {
        nonce[11 - i] = (uint8_t)(nonce[11 - i] ^ (uint8_t)(seq >> (8 * i)));
    }
}

static int write_plain(qln_tls *t, uint8_t type, const uint8_t *p, size_t n)
{
    uint8_t hdr[5];

    if (n > 16384u) {
        return QLN_ERR_SIZE;
    }
    hdr[0] = type;
    hdr[1] = 0x03;
    hdr[2] = 0x03;
    hdr[3] = (uint8_t)(n >> 8);
    hdr[4] = (uint8_t)n;
    if (write_full(t->fd, hdr, 5) != QLN_OK || write_full(t->fd, p, n) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int rotate_secret(uint8_t sec[48], uint8_t key[32], uint8_t iv[12])
{
    uint8_t next[48];

    if (expand_label(sec, "traffic upd", NULL, 0, next, 48) != QLN_OK || traffic_keys(next, key, iv) != QLN_OK) {
        pqc_cleanse(next, sizeof(next));
        return QLN_ERR_STATE;
    }
    memcpy(sec, next, 48);
    pqc_cleanse(next, sizeof(next));
    return QLN_OK;
}

static int write_enc(qln_tls *t, uint8_t inner, const uint8_t *p, size_t n); 

static int send_key_update(qln_tls *t, uint8_t request)
{
    uint8_t msg[5];

    if (t->epoch != 2 || t->wr_seq >= QLN_SEQ_LIMIT) {
        return QLN_ERR_STATE;
    }
    msg[0] = 24;
    msg[1] = 0;
    msg[2] = 0;
    msg[3] = 1;
    msg[4] = request;
    if (write_enc(t, 22, msg, sizeof(msg)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (t->is_server) {
        if (rotate_secret(t->s_ap_sec, t->s_ap_key, t->s_ap_iv) != QLN_OK) {
            return QLN_ERR_STATE;
        }
    } else if (rotate_secret(t->c_ap_sec, t->c_ap_key, t->c_ap_iv) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    t->wr_seq = 0;
    return QLN_OK;
}

static int take_key_update(qln_tls *t, const uint8_t *p, size_t n)
{
    if (n < 5u || p[0] != 24u || p[1] != 0u || p[2] != 0u || p[3] != 1u || (p[4] != 0u && p[4] != 1u)) {
        return QLN_ERR_STATE;
    }
    if (t->is_server) {
        if (rotate_secret(t->c_ap_sec, t->c_ap_key, t->c_ap_iv) != QLN_OK) {
            return QLN_ERR_STATE;
        }
    } else if (rotate_secret(t->s_ap_sec, t->s_ap_key, t->s_ap_iv) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    t->rd_seq = 0;
    if (p[4] == 1u) {
        return send_key_update(t, 0);
    }
    return QLN_OK;
}

static int write_enc(qln_tls *t, uint8_t inner, const uint8_t *p, size_t n)
{
    uint8_t plain[256];
    uint8_t ct[256];
    uint8_t tag[16];
    uint8_t rec[5 + 256 + 16];
    uint8_t nonce[12];
    const uint8_t *key;
    const uint8_t *iv;
    size_t clen;

    if (t->epoch == 2 && inner == 23u && t->wr_seq + 1u >= QLN_SEQ_LIMIT) {
        if (send_key_update(t, 1) != QLN_OK) {
            return QLN_ERR_STATE;
        }
    }
    if (t->epoch == 0 || n > QLN_REC_MAX || t->wr_seq >= QLN_SEQ_LIMIT) {
        return QLN_ERR_STATE;
    }
    memcpy(plain, p, n);
    plain[n] = inner;
    material(t, 1, &key, &iv);
    make_nonce(nonce, iv, t->wr_seq);
    clen = n + 1u;
    rec[0] = 23;
    rec[1] = 0x03;
    rec[2] = 0x03;
    rec[3] = (uint8_t)((clen + 16u) >> 8);
    rec[4] = (uint8_t)(clen + 16u);
    if (pqc_aead_seal(key, nonce, rec, 5, plain, clen, ct, tag) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    memcpy(rec + 5, ct, clen);
    memcpy(rec + 5 + clen, tag, 16);
    if (write_full(t->fd, rec, 5u + clen + 16u) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    t->wr_seq++;
    pqc_cleanse(plain, sizeof(plain));
    return QLN_OK;
}

static int read_rec(qln_tls *t, int encrypted, uint8_t *inner, uint8_t *payload, size_t cap, size_t *n)
{
    uint8_t hdr[5];
    uint8_t body[16400];
    unsigned len;

    if (read_full(t->fd, hdr, 5) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    len = ((unsigned)hdr[3] << 8) | (unsigned)hdr[4];
    if (len > sizeof(body) || (hdr[1] != 0x03)) {
        qln_io_fail("record");
        return QLN_ERR_STATE;
    }
    if (len > 0u && read_full(t->fd, body, len) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (!encrypted) {
        if (hdr[0] == 21) {
            qln_io_fail("alert");
            return QLN_ERR_STATE;
        }
        if (len > cap) {
            return QLN_ERR_SIZE;
        }
        memcpy(payload, body, len);
        *inner = hdr[0];
        *n = len;
        return QLN_OK;
    }
    {
        uint8_t plain[256];
        uint8_t nonce[12];
        const uint8_t *key;
        const uint8_t *iv;
        size_t ct_len;
        size_t i;

        if (hdr[0] != 23 || len < 16u || len - 16u > 256u || t->rd_seq >= QLN_SEQ_LIMIT) {
            qln_io_fail("ciphertext");
            return QLN_ERR_STATE;
        }
        ct_len = len - 16u;
        material(t, 0, &key, &iv);
        make_nonce(nonce, iv, t->rd_seq);
        if (pqc_aead_open(key, nonce, hdr, 5, body, ct_len, body + ct_len, plain) != PQC_OK) {
            qln_io_fail("decrypt");
            return QLN_ERR_STATE;
        }
        t->rd_seq++;
        i = ct_len;
        while (i > 0u && plain[i - 1u] == 0u) {
            i--;
        }
        if (i == 0u) {
            return QLN_ERR_STATE;
        }
        *inner = plain[i - 1u];
        i--;
        if (i > cap) {
            return QLN_ERR_SIZE;
        }
        memcpy(payload, plain, i);
        *n = i;
        pqc_cleanse(plain, sizeof(plain));
        return QLN_OK;
    }
}

static int write_chunks(qln_tls *t, const uint8_t *p, size_t n, int encrypted)
{
    size_t off = 0;

    if (!encrypted) {
        return write_plain(t, 22, p, n);
    }
    while (off < n) {
        size_t take = n - off;

        if (take > QLN_REC_MAX) {
            take = QLN_REC_MAX;
        }
        if (write_enc(t, 22, p + off, take) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        off += take;
    }
    return QLN_OK;
}

static int send_hs(qln_tls *t, uint8_t type, const uint8_t *body, size_t n, int encrypted)
{
    if (n > sizeof(t->msg) - 4u) {
        return QLN_ERR_SIZE;
    }
    t->msg[0] = type;
    t->msg[1] = (uint8_t)(n >> 16);
    t->msg[2] = (uint8_t)(n >> 8);
    t->msg[3] = (uint8_t)n;
    if (n > 0u) {
        memcpy(t->msg + 4, body, n);
    }
    qln_sha384_update(&t->tr, t->msg, 4u + n);
    return write_chunks(t, t->msg, 4u + n, encrypted);
}

static int pull_hs(qln_tls *t, int encrypted)
{
    uint8_t inner = 0;
    uint8_t payload[16384];
    size_t n = 0;

    if (read_rec(t, encrypted, &inner, payload, sizeof(payload), &n) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (inner != 22) {
        qln_io_fail("handshake");
        return QLN_ERR_STATE;
    }
    if (t->hs_len + n > sizeof(t->hs)) {
        return QLN_ERR_SIZE;
    }
    memcpy(t->hs + t->hs_len, payload, n);
    t->hs_len += n;
    return QLN_OK;
}

static int recv_hs(qln_tls *t, int encrypted, uint8_t *type, uint8_t *body, size_t cap, size_t *blen)
{
    unsigned len;
    size_t need;

    while (t->hs_len - t->hs_off < 4u) {
        if (pull_hs(t, encrypted) != QLN_OK) {
            return QLN_ERR_STATE;
        }
    }
    *type = t->hs[t->hs_off];
    len = ((unsigned)t->hs[t->hs_off + 1u] << 16) | ((unsigned)t->hs[t->hs_off + 2u] << 8) |
          (unsigned)t->hs[t->hs_off + 3u];
    need = 4u + (size_t)len;
    while (t->hs_len - t->hs_off < need) {
        if (pull_hs(t, encrypted) != QLN_OK) {
            return QLN_ERR_STATE;
        }
    }
    if ((size_t)len > cap) {
        return QLN_ERR_SIZE;
    }
    if (len > 0u) {
        memcpy(body, t->hs + t->hs_off + 4u, len);
    }
    qln_sha384_update(&t->tr, t->hs + t->hs_off, need);
    t->hs_off += need;
    *blen = len;
    return QLN_OK;
}

typedef struct derw {
    uint8_t *p;
    size_t n;
    size_t cap;
    int err;
} derw;

static void dw_byte(derw *d, unsigned b)
{
    if (d->err || d->n >= d->cap) {
        d->err = 1;
        return;
    }
    d->p[d->n++] = (uint8_t)b;
}

static void dw_mem(derw *d, const void *p, size_t n)
{
    if (d->err || n > d->cap - d->n) {
        d->err = 1;
        return;
    }
    memcpy(d->p + d->n, p, n);
    d->n += n;
}

static size_t dw_open(derw *d, unsigned tag)
{
    size_t m = d->n;

    dw_byte(d, tag);
    dw_byte(d, 0x82);
    dw_byte(d, 0);
    dw_byte(d, 0);
    return m;
}

static void dw_close(derw *d, size_t m)
{
    size_t len;

    if (d->err || m + 4u > d->n) {
        d->err = 1;
        return;
    }
    len = d->n - (m + 4u);
    d->p[m + 2u] = (uint8_t)(len >> 8);
    d->p[m + 3u] = (uint8_t)len;
}

static void dw_alg(derw *d)
{
    static const uint8_t oid[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12};
    size_t m = dw_open(d, 0x30);

    dw_mem(d, oid, sizeof(oid));
    dw_close(d, m);
}

static void dw_name(derw *d, const char *id)
{
    size_t a = dw_open(d, 0x30);
    size_t b = dw_open(d, 0x31);
    size_t c = dw_open(d, 0x30);
    size_t L = strlen(id);

    dw_byte(d, 0x06);
    dw_byte(d, 0x03);
    dw_byte(d, 0x55);
    dw_byte(d, 0x04);
    dw_byte(d, 0x03);
    dw_byte(d, 0x0c);
    dw_byte(d, (unsigned)L);
    dw_mem(d, id, L);
    dw_close(d, c);
    dw_close(d, b);
    dw_close(d, a);
}

static void dw_time(derw *d)
{
    size_t m = dw_open(d, 0x30);

    dw_byte(d, 0x17);
    dw_byte(d, 13);
    dw_mem(d, "250101000000Z", 13);
    dw_byte(d, 0x17);
    dw_byte(d, 13);
    dw_mem(d, "491231235959Z", 13);
    dw_close(d, m);
}

static int cert_build(const char *id, pqc_identity *ident, const uint8_t pub[PQC_DSA_PUB_LEN], uint8_t *out,
                      size_t cap, size_t *out_len)
{
    derw d;
    size_t outer;
    size_t tbs_at;
    size_t tbs_len;
    size_t spki;
    size_t bits;
    uint8_t sig[PQC_DSA_SIG_LEN];
    size_t sig_len = PQC_DSA_SIG_LEN;
    size_t bitm;

    memset(&d, 0, sizeof(d));
    d.p = out;
    d.cap = cap;
    outer = dw_open(&d, 0x30);
    tbs_at = d.n;
    {
        size_t tbs = dw_open(&d, 0x30);

        dw_byte(&d, 0xa0);
        dw_byte(&d, 0x03);
        dw_byte(&d, 0x02);
        dw_byte(&d, 0x01);
        dw_byte(&d, 0x02);
        dw_byte(&d, 0x02);
        dw_byte(&d, 0x01);
        dw_byte(&d, 0x01);
        dw_alg(&d);
        dw_name(&d, id);
        dw_time(&d);
        dw_name(&d, id);
        spki = dw_open(&d, 0x30);
        dw_alg(&d);
        bits = dw_open(&d, 0x03);
        dw_byte(&d, 0x00);
        dw_mem(&d, pub, PQC_DSA_PUB_LEN);
        dw_close(&d, bits);
        dw_close(&d, spki);
        dw_close(&d, tbs);
    }
    tbs_len = d.n - tbs_at;
    if (d.err || pqc_identity_sign(ident, out + tbs_at, tbs_len, sig, &sig_len) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    dw_alg(&d);
    bitm = dw_open(&d, 0x03);
    dw_byte(&d, 0x00);
    dw_mem(&d, sig, sig_len);
    dw_close(&d, bitm);
    dw_close(&d, outer);
    pqc_cleanse(sig, sizeof(sig));
    if (d.err) {
        return QLN_ERR_STATE;
    }
    *out_len = d.n;
    return QLN_OK;
}

static int der_tlv(const uint8_t *p, size_t n, size_t *i, uint8_t *tag, const uint8_t **v, size_t *vn)
{
    size_t len;
    uint8_t lb;

    if (*i + 2u > n) {
        return QLN_ERR_SIZE;
    }
    *tag = p[(*i)++];
    lb = p[(*i)++];
    if (lb < 128u) {
        len = lb;
    } else if (lb == 0x81u) {
        if (*i >= n) {
            return QLN_ERR_SIZE;
        }
        len = p[(*i)++];
    } else if (lb == 0x82u) {
        if (*i + 2u > n) {
            return QLN_ERR_SIZE;
        }
        len = ((size_t)p[*i] << 8) | (size_t)p[*i + 1u];
        *i += 2u;
    } else {
        return QLN_ERR_STATE;
    }
    if (*i + len > n) {
        return QLN_ERR_SIZE;
    }
    *v = p + *i;
    *vn = len;
    *i += len;
    return QLN_OK;
}

static void walk_cert(const uint8_t *p, size_t n, char *subject, size_t subcap, uint8_t *pub, int *have)
{
    size_t i = 0;

    while (i < n) {
        uint8_t tag = 0;
        const uint8_t *v = NULL;
        size_t vn = 0;

        if (der_tlv(p, n, &i, &tag, &v, &vn) != QLN_OK) {
            return;
        }
        if (tag == 0x0cu && vn + 1u < subcap && vn > 0u) {
            memcpy(subject, v, vn);
            subject[vn] = '\0';
        }
        if (tag == 0x03u && vn == PQC_DSA_PUB_LEN + 1u && v[0] == 0u) {
            memcpy(pub, v + 1, PQC_DSA_PUB_LEN);
            *have = 1;
        }
        if (tag == 0x30u || tag == 0x31u || tag == 0xa0u) {
            walk_cert(v, vn, subject, subcap, pub, have);
        }
    }
}

static int cert_open(const uint8_t *der, size_t n, qln_id *id, uint8_t pub[PQC_DSA_PUB_LEN])
{
    size_t i = 0;
    size_t j = 0;
    uint8_t tag = 0;
    const uint8_t *body = NULL;
    size_t body_n = 0;
    const uint8_t *v = NULL;
    size_t vn = 0;
    const uint8_t *tbs;
    size_t tbs_len;
    char subject[80];
    int have = 0;

    subject[0] = '\0';
    if (der_tlv(der, n, &i, &tag, &body, &body_n) != QLN_OK || tag != 0x30u) {
        return QLN_ERR_STATE;
    }
    if (der_tlv(body, body_n, &j, &tag, &v, &vn) != QLN_OK || tag != 0x30u) {
        return QLN_ERR_STATE;
    }
    tbs = body;
    tbs_len = j;
    if (der_tlv(body, body_n, &j, &tag, &v, &vn) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (der_tlv(body, body_n, &j, &tag, &v, &vn) != QLN_OK || tag != 0x03u || vn != PQC_DSA_SIG_LEN + 1u ||
        v[0] != 0u) {
        return QLN_ERR_STATE;
    }
    walk_cert(tbs, tbs_len, subject, sizeof(subject), pub, &have);
    if (!have || subject[0] == '\0' || qln_id_parse(id, subject, strlen(subject)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (pqc_identity_verify(pub, PQC_DSA_PUB_LEN, tbs, tbs_len, v + 1, PQC_DSA_SIG_LEN) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int parse_ch(const uint8_t *p, size_t n, uint8_t xpub[32], uint8_t ek[PQC_KEM_PUB_LEN], uint8_t *sid,
                    size_t *sid_len, int *profile)
{
    size_t i = 0;
    unsigned cslen;
    unsigned extlen;
    int have_ver = 0;
    int have_sig = 0;
    int have_suite = 0;
    int have_share = 0;

    *profile = 0;
    *sid_len = 0;
    if (n < 35u) {
        return QLN_ERR_SIZE;
    }
    i = 34;
    if (i >= n) {
        return QLN_ERR_SIZE;
    }
    *sid_len = p[i++];
    if (*sid_len > 32u || i + *sid_len > n) {
        return QLN_ERR_SIZE;
    }
    memcpy(sid, p + i, *sid_len);
    i += *sid_len;
    if (i + 2u > n) {
        return QLN_ERR_SIZE;
    }
    cslen = ((unsigned)p[i] << 8) | (unsigned)p[i + 1u];
    i += 2u;
    if (i + cslen + 1u > n) {
        return QLN_ERR_SIZE;
    }
    {
        unsigned k;

        for (k = 0; k + 1u < cslen; k += 2u) {
            unsigned cs = ((unsigned)p[i + k] << 8) | (unsigned)p[i + k + 1u];

            if (cs == 0x1302u) {
                have_suite = 1;
            }
        }
    }
    i += cslen;
    if (i >= n) {
        return QLN_ERR_SIZE;
    }
    i += 1u + (size_t)p[i];
    if (i == n) {
        return QLN_OK;
    }
    if (i + 2u > n) {
        return QLN_ERR_SIZE;
    }
    extlen = ((unsigned)p[i] << 8) | (unsigned)p[i + 1u];
    i += 2u;
    if (i + extlen > n) {
        return QLN_ERR_SIZE;
    }
    {
        size_t end = i + extlen;

        while (i + 4u <= end) {
            unsigned et = ((unsigned)p[i] << 8) | (unsigned)p[i + 1u];
            unsigned el = ((unsigned)p[i + 2u] << 8) | (unsigned)p[i + 3u];
            const uint8_t *ed;

            i += 4u;
            if (i + el > end) {
                return QLN_ERR_SIZE;
            }
            ed = p + i;
            if (et == 0x002bu && el >= 3u && ed[0] >= 2u) {
                unsigned v;

                for (v = 1; v + 1u < el && v <= (unsigned)ed[0]; v += 2u) {
                    unsigned ver = ((unsigned)ed[v] << 8) | (unsigned)ed[v + 1u];

                    if (ver == 0x0304u) {
                        have_ver = 1;
                    }
                }
            }
            if (et == 0x000du && el >= 4u) {
                unsigned v;
                unsigned list = ((unsigned)ed[0] << 8) | (unsigned)ed[1];

                for (v = 2; v + 1u < el && v < 2u + list; v += 2u) {
                    unsigned sch = ((unsigned)ed[v] << 8) | (unsigned)ed[v + 1u];

                    if (sch == QLN_TLS_SCHEME_MLDSA65) {
                        have_sig = 1;
                    }
                }
            }
            if (et == 0x0033u && el >= 6u) {
                unsigned sl = ((unsigned)ed[0] << 8) | (unsigned)ed[1];
                unsigned s = 2;

                while (s + 4u <= sl + 2u && s + 4u <= el) {
                    unsigned grp = ((unsigned)ed[s] << 8) | (unsigned)ed[s + 1u];
                    unsigned kl = ((unsigned)ed[s + 2u] << 8) | (unsigned)ed[s + 3u];

                    if (s + 4u + kl > el) {
                        break;
                    }
                    if (grp == QLN_TLS_GROUP_X25519MLKEM768 && kl == 32u + PQC_KEM_PUB_LEN) {
                        memcpy(xpub, ed + s + 4u, 32);
                        memcpy(ek, ed + s + 4u + 32u, PQC_KEM_PUB_LEN);
                        have_share = 1;
                    }
                    s += 4u + kl;
                }
            }
            i += el;
        }
    }
    *profile = have_ver && have_sig && have_suite && have_share;
    return QLN_OK;
}

static int finished_data(qln_tls *t, int server_secret, uint8_t out[48])
{
    uint8_t fkey[48];
    uint8_t hash[48];
    const uint8_t *sec = server_secret ? t->s_hs_sec : t->c_hs_sec;

    qln_sha384_clone_final(&t->tr, hash);
    if (expand_label(sec, "finished", NULL, 0, fkey, 48) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    qln_hmac_sha384(fkey, 48, hash, 48, out);
    pqc_cleanse(fkey, sizeof(fkey));
    pqc_cleanse(hash, sizeof(hash));
    return QLN_OK;
}

static void put16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put24(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static int send_alert(qln_tls *t, uint8_t desc)
{
    uint8_t b[2];

    b[0] = 2;
    b[1] = desc;
    if (t->epoch == 0) {
        return write_plain(t, 21, b, 2);
    }
    return write_enc(t, 21, b, 2);
}

static int cv_plain(qln_tls *t, int server, uint8_t *out, size_t *len)
{
    const char *text = server ? "TLS 1.3, server CertificateVerify" : "TLS 1.3, client CertificateVerify";
    size_t n = strlen(text);
    uint8_t hash[48];

    qln_sha384_clone_final(&t->tr, hash);
    memset(out, 0x20, 64);
    memcpy(out + 64, text, n);
    out[64u + n] = 0;
    memcpy(out + 65u + n, hash, 48);
    *len = 65u + n + 48u;
    return QLN_OK;
}

int qln_tls_local_cert(const uint8_t *sk, size_t sk_len, const uint8_t pk[PQC_DSA_PUB_LEN], const char *subject,
                       uint8_t *out, size_t cap, size_t *out_len)
{
    pqc_identity *ident = NULL;
    int rc;

    if (sk == NULL || pk == NULL || subject == NULL || out == NULL || out_len == NULL || sk_len != PQC_DSA_SK_LEN) {
        return QLN_ERR_ARG;
    }
    if (pqc_identity_import(&ident, sk, sk_len, pk, PQC_DSA_PUB_LEN) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    rc = cert_build(subject, ident, pk, out, cap, out_len);
    pqc_identity_free(ident);
    return rc;
}

static int send_cert(qln_tls *t, pqc_identity *id, const uint8_t pk[PQC_DSA_PUB_LEN])
{
    char text[QLN_ID_TEXT_MAX];
    uint8_t der[8192];
    uint8_t body[8300];
    size_t der_len = 0;
    unsigned list_len;

    if (qln_id_format(&t->self_id, text, sizeof(text)) != QLN_OK ||
        cert_build(text, id, pk, der, sizeof(der), &der_len) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    list_len = 3u + (unsigned)der_len + 2u;
    body[0] = 0;
    put24(body + 1, list_len);
    put24(body + 4, (unsigned)der_len);
    memcpy(body + 7, der, der_len);
    body[7u + der_len] = 0;
    body[8u + der_len] = 0;
    return send_hs(t, 11, body, 9u + der_len, 1);
}

static int send_cv(qln_tls *t, pqc_identity *id, int server)
{
    uint8_t plain[160];
    uint8_t sig[PQC_DSA_SIG_LEN];
    uint8_t body[4 + PQC_DSA_SIG_LEN];
    size_t plain_len = 0;
    size_t sig_len = PQC_DSA_SIG_LEN;

    if (cv_plain(t, server, plain, &plain_len) != QLN_OK ||
        pqc_identity_sign(id, plain, plain_len, sig, &sig_len) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    put16(body, QLN_TLS_SCHEME_MLDSA65);
    put16(body + 2, (unsigned)sig_len);
    memcpy(body + 4, sig, sig_len);
    pqc_cleanse(sig, sizeof(sig));
    return send_hs(t, 15, body, 4u + sig_len, 1);
}

static int take_cert(qln_tls *t, const qln_tls_cfg *cfg, const uint8_t *body, size_t n, uint8_t pub[PQC_DSA_PUB_LEN])
{
    size_t i;
    unsigned ctxl;
    unsigned listl;
    unsigned certl;
    qln_id id;

    if (n < 10u) {
        return QLN_ERR_SIZE;
    }
    ctxl = body[0];
    i = 1u + (size_t)ctxl;
    if (i + 6u > n) {
        return QLN_ERR_SIZE;
    }
    listl = ((unsigned)body[i] << 16) | ((unsigned)body[i + 1u] << 8) | (unsigned)body[i + 2u];
    (void)listl;
    i += 3u;
    certl = ((unsigned)body[i] << 16) | ((unsigned)body[i + 1u] << 8) | (unsigned)body[i + 2u];
    i += 3u;
    if (i + certl > n) {
        return QLN_ERR_SIZE;
    }
    if (cert_open(body + i, certl, &id, pub) != QLN_OK) {
        qln_io_fail("certificate");
        return QLN_ERR_STATE;
    }
    if (cfg->admit != NULL && cfg->admit(&id, pub, cfg->admit_arg) != QLN_OK) {
        qln_io_fail("admit");
        return QLN_ERR_STATE;
    }
    t->peer_id = id;
    t->peer_set = 1;
    return QLN_OK;
}

static int check_cv(const uint8_t *body, size_t n, const uint8_t pub[PQC_DSA_PUB_LEN], const uint8_t *msg, size_t msg_len)
{
    unsigned scheme;
    unsigned sl;

    if (n < 4u) {
        return QLN_ERR_SIZE;
    }
    scheme = ((unsigned)body[0] << 8) | (unsigned)body[1];
    sl = ((unsigned)body[2] << 8) | (unsigned)body[3];
    if (scheme != QLN_TLS_SCHEME_MLDSA65 || sl != PQC_DSA_SIG_LEN || 4u + sl > n) {
        qln_io_fail("scheme");
        return QLN_ERR_STATE;
    }
    if (pqc_identity_verify(pub, PQC_DSA_PUB_LEN, msg, msg_len, body + 4, sl) != PQC_OK) {
        qln_io_fail("verify");
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int check_finished(const uint8_t *body, size_t n, const uint8_t expect[48])
{
    if (n != 48u || memcmp(body, expect, 48) != 0) {
        qln_io_fail("finished");
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int x25519_pub(uint8_t scalar[32], uint8_t pub[32])
{
    uint8_t base[32];

    memset(base, 0, sizeof(base));
    base[0] = 9;
    if (pqc_random(scalar, 32) != PQC_OK || qln_x25519(pub, scalar, base) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int server_hs(qln_tls *t, pqc_identity *id, const qln_tls_cfg *cfg)
{
    uint8_t *body;
    uint8_t type = 0;
    size_t blen = 0;
    uint8_t xpub[32];
    uint8_t ek[PQC_KEM_PUB_LEN];
    uint8_t sid[32];
    size_t sid_len = 0;
    int profile = 0;
    uint8_t scalar[32];
    uint8_t spub[32];
    uint8_t ct[PQC_KEM_CT_LEN];
    uint8_t ss[32];
    uint8_t xshare[32];
    uint8_t shared[64];
    uint8_t sh[1400];
    size_t n = 0;
    size_t ct_len = sizeof(ct);
    size_t ss_len = sizeof(ss);
    uint8_t peer_pub[PQC_DSA_PUB_LEN];
    uint8_t expect[48];
    uint8_t plain[160];
    size_t plain_len = 0;
    static const uint8_t ee[2] = {0, 0};
    static const uint8_t cr[11] = {0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x09, 0x05};
    int rc = QLN_ERR_STATE;

    body = (uint8_t *)malloc(12288);
    if (body == NULL) {
        return QLN_ERR_STATE;
    }
    if (recv_hs(t, 0, &type, body, 12288, &blen) != QLN_OK || type != 1u) {
        send_alert(t, 40);
        qln_io_fail("client-hello");
        free(body);
        return QLN_ERR_STATE;
    }
    if (parse_ch(body, blen, xpub, ek, sid, &sid_len, &profile) != QLN_OK || !profile) {
        send_alert(t, 40);
        qln_io_fail("profile");
        free(body);
        return QLN_ERR_STATE;
    }
    if (x25519_pub(scalar, spub) != QLN_OK || qln_x25519(xshare, scalar, xpub) != QLN_OK ||
        pqc_kem_encapsulate(ek, PQC_KEM_PUB_LEN, ct, &ct_len, ss, &ss_len) != PQC_OK) {
        send_alert(t, 40);
        goto done;
    }
    {
        uint8_t rnd[32];

        if (pqc_random(rnd, 32) != PQC_OK) {
            send_alert(t, 40);
            goto done;
        }
        memcpy(sh + 2, rnd, 32);
    }
    n = 0;
    sh[n++] = 0x03;
    sh[n++] = 0x03;
    n += 32u;
    sh[n++] = (uint8_t)sid_len;
    memcpy(sh + n, sid, sid_len);
    n += sid_len;
    sh[n++] = 0x13;
    sh[n++] = 0x02;
    sh[n++] = 0x00;
    put16(sh + n, 1134u);
    n += 2u;
    put16(sh + n, 0x002bu);
    n += 2u;
    put16(sh + n, 2);
    n += 2u;
    put16(sh + n, 0x0304u);
    n += 2u;
    put16(sh + n, 0x0033u);
    n += 2u;
    put16(sh + n, 1124u);
    n += 2u;
    put16(sh + n, QLN_TLS_GROUP_X25519MLKEM768);
    n += 2u;
    put16(sh + n, 1120u);
    n += 2u;
    memcpy(sh + n, spub, 32);
    n += 32u;
    memcpy(sh + n, ct, PQC_KEM_CT_LEN);
    n += PQC_KEM_CT_LEN;
    memcpy(shared, ss, 32);
    memcpy(shared + 32, xshare, 32);
    if (send_hs(t, 2, sh, n, 0) != QLN_OK || schedule(t, shared) != QLN_OK) {
        qln_io_fail("server-hello");
        goto done;
    }
    if (send_hs(t, 8, ee, 2, 1) != QLN_OK || send_hs(t, 13, cr, sizeof(cr), 1) != QLN_OK ||
        send_cert(t, id, cfg->pk) != QLN_OK || send_cv(t, id, 1) != QLN_OK) {
        goto done;
    }
    if (finished_data(t, 1, expect) != QLN_OK || send_hs(t, 20, expect, 48, 1) != QLN_OK || app_keys(t) != QLN_OK) {
        goto done;
    }
    if (recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK || type != 11u ||
        take_cert(t, cfg, body, blen, peer_pub) != QLN_OK) {
        send_alert(t, 40);
        goto done;
    }
    if (cv_plain(t, 0, plain, &plain_len) != QLN_OK || recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK ||
        type != 15u || check_cv(body, blen, peer_pub, plain, plain_len) != QLN_OK) {
        send_alert(t, 40);
        goto done;
    }
    if (finished_data(t, 0, expect) != QLN_OK || recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK || type != 20u ||
        check_finished(body, blen, expect) != QLN_OK) {
        send_alert(t, 40);
        goto done;
    }
    use_app(t);
    rc = QLN_OK;
done:
    pqc_cleanse(scalar, sizeof(scalar));
    pqc_cleanse(ss, sizeof(ss));
    pqc_cleanse(shared, sizeof(shared));
    pqc_cleanse(xshare, sizeof(xshare));
    free(body);
    return rc;
}

static int parse_sh(const uint8_t *p, size_t n, uint8_t xpub[32], uint8_t ct[PQC_KEM_CT_LEN])
{
    size_t i;
    size_t sid;
    unsigned extlen;
    int have_ver = 0;
    int have_share = 0;

    if (n < 40u || p[0] != 0x03u || p[1] != 0x03u) {
        return QLN_ERR_STATE;
    }
    sid = p[34];
    i = 35u + sid;
    if (i + 5u > n || p[i] != 0x13u || p[i + 1u] != 0x02u || p[i + 2u] != 0x00u) {
        return QLN_ERR_STATE;
    }
    i += 3u;
    extlen = ((unsigned)p[i] << 8) | (unsigned)p[i + 1u];
    i += 2u;
    if (i + extlen > n) {
        return QLN_ERR_SIZE;
    }
    {
        size_t end = i + extlen;

        while (i + 4u <= end) {
            unsigned et = ((unsigned)p[i] << 8) | (unsigned)p[i + 1u];
            unsigned el = ((unsigned)p[i + 2u] << 8) | (unsigned)p[i + 3u];
            const uint8_t *ed;

            i += 4u;
            if (i + el > end) {
                return QLN_ERR_SIZE;
            }
            ed = p + i;
            if (et == 0x002bu && el == 2u && ed[0] == 0x03u && ed[1] == 0x04u) {
                have_ver = 1;
            }
            if (et == 0x0033u && el == 1124u) {
                unsigned grp = ((unsigned)ed[0] << 8) | (unsigned)ed[1];
                unsigned kl = ((unsigned)ed[2] << 8) | (unsigned)ed[3];

                if (grp == QLN_TLS_GROUP_X25519MLKEM768 && kl == 1120u) {
                    memcpy(xpub, ed + 4, 32);
                    memcpy(ct, ed + 36, PQC_KEM_CT_LEN);
                    have_share = 1;
                }
            }
            i += el;
        }
    }
    return have_ver && have_share ? QLN_OK : QLN_ERR_STATE;
}

static int client_hs(qln_tls *t, pqc_identity *id, const qln_tls_cfg *cfg)
{
    pqc_kem *kem = NULL;
    uint8_t scalar[32];
    uint8_t xpub[32];
    uint8_t ek[PQC_KEM_PUB_LEN];
    uint8_t sid[32];
    uint8_t *ch;
    size_t n = 0;
    size_t ek_len = sizeof(ek);
    uint8_t type = 0;
    uint8_t *body;
    size_t blen = 0;
    uint8_t spub[32];
    uint8_t ct[PQC_KEM_CT_LEN];
    uint8_t ss[32];
    uint8_t xshare[32];
    uint8_t shared[64];
    uint8_t base[32];
    size_t ss_len = sizeof(ss);
    uint8_t peer_pub[PQC_DSA_PUB_LEN];
    uint8_t expect[48];
    uint8_t plain[160];
    size_t plain_len = 0;
    unsigned ext_len;
    int rc = QLN_ERR_STATE;

    body = (uint8_t *)malloc(12288);
    ch = (uint8_t *)malloc(4096);
    if (body == NULL || ch == NULL) {
        free(body);
        free(ch);
        return QLN_ERR_STATE;
    }
    memset(base, 0, sizeof(base));
    base[0] = 9;
    if (pqc_random(scalar, 32) != PQC_OK || pqc_random(sid, 32) != PQC_OK || qln_x25519(xpub, scalar, base) != QLN_OK ||
        pqc_kem_generate(&kem) != PQC_OK || pqc_kem_export_pub(kem, ek, &ek_len) != PQC_OK) {
        qln_io_fail("share");
        goto done;
    }
    ch[n++] = 0x03;
    ch[n++] = 0x03;
    if (pqc_random(ch + n, 32) != PQC_OK) {
        goto done;
    }
    n += 32u;
    ch[n++] = 32;
    memcpy(ch + n, sid, 32);
    n += 32u;
    put16(ch + n, 2);
    n += 2u;
    put16(ch + n, 0x1302u);
    n += 2u;
    ch[n++] = 1;
    ch[n++] = 0;
    ext_len = 7u + 8u + 8u + 1226u;
    put16(ch + n, ext_len);
    n += 2u;
    put16(ch + n, 0x002bu);
    n += 2u;
    put16(ch + n, 3);
    n += 2u;
    ch[n++] = 2;
    put16(ch + n, 0x0304u);
    n += 2u;
    put16(ch + n, 0x000du);
    n += 2u;
    put16(ch + n, 4);
    n += 2u;
    put16(ch + n, 2);
    n += 2u;
    put16(ch + n, QLN_TLS_SCHEME_MLDSA65);
    n += 2u;
    put16(ch + n, 0x000au);
    n += 2u;
    put16(ch + n, 4);
    n += 2u;
    put16(ch + n, 2);
    n += 2u;
    put16(ch + n, QLN_TLS_GROUP_X25519MLKEM768);
    n += 2u;
    put16(ch + n, 0x0033u);
    n += 2u;
    put16(ch + n, 1222u);
    n += 2u;
    put16(ch + n, 1220u);
    n += 2u;
    put16(ch + n, QLN_TLS_GROUP_X25519MLKEM768);
    n += 2u;
    put16(ch + n, 1216u);
    n += 2u;
    memcpy(ch + n, xpub, 32);
    n += 32u;
    memcpy(ch + n, ek, PQC_KEM_PUB_LEN);
    n += PQC_KEM_PUB_LEN;
    if (send_hs(t, 1, ch, n, 0) != QLN_OK || recv_hs(t, 0, &type, body, 12288, &blen) != QLN_OK || type != 2u ||
        parse_sh(body, blen, spub, ct) != QLN_OK) {
        qln_io_fail("server-hello");
        goto done;
    }
    if (qln_x25519(xshare, scalar, spub) != QLN_OK ||
        pqc_kem_decapsulate(kem, ct, PQC_KEM_CT_LEN, ss, &ss_len) != PQC_OK) {
        qln_io_fail("secret");
        goto done;
    }
    pqc_kem_free(kem);
    kem = NULL;
    memcpy(shared, ss, 32);
    memcpy(shared + 32, xshare, 32);
    if (schedule(t, shared) != QLN_OK) {
        goto done;
    }
    if (recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK || type != 8u ||
        recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK || type != 13u ||
        recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK || type != 11u ||
        take_cert(t, cfg, body, blen, peer_pub) != QLN_OK) {
        send_alert(t, 40);
        goto done;
    }
    if (cv_plain(t, 1, plain, &plain_len) != QLN_OK || recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK ||
        type != 15u || check_cv(body, blen, peer_pub, plain, plain_len) != QLN_OK) {
        send_alert(t, 40);
        goto done;
    }
    if (finished_data(t, 1, expect) != QLN_OK || recv_hs(t, 1, &type, body, 12288, &blen) != QLN_OK || type != 20u ||
        check_finished(body, blen, expect) != QLN_OK || app_keys(t) != QLN_OK) {
        send_alert(t, 40);
        goto done;
    }
    if (send_cert(t, id, cfg->pk) != QLN_OK || send_cv(t, id, 0) != QLN_OK || finished_data(t, 0, expect) != QLN_OK ||
        send_hs(t, 20, expect, 48, 1) != QLN_OK) {
        goto done;
    }
    use_app(t);
    rc = QLN_OK;
done:
    if (kem != NULL) {
        pqc_kem_free(kem);
    }
    pqc_cleanse(scalar, sizeof(scalar));
    pqc_cleanse(ss, sizeof(ss));
    pqc_cleanse(shared, sizeof(shared));
    pqc_cleanse(xshare, sizeof(xshare));
    free(body);
    free(ch);
    return rc;
}

static int open_tls(int fd, const qln_tls_cfg *cfg, int server, qln_tls **out)
{
    qln_tls *t;
    pqc_identity *id = NULL;
    int rc;

    *out = NULL;
    if (cfg == NULL || cfg->sk == NULL || cfg->pk == NULL || fd < 0) {
        return QLN_ERR_ARG;
    }
    t = (qln_tls *)calloc(1, sizeof(*t));
    if (t == NULL) {
        return QLN_ERR_STATE;
    }
    t->fd = fd;
    t->is_server = server;
    t->self_id = cfg->self_id;
    qln_sha384_init(&t->tr);
    if (pqc_identity_import(&id, cfg->sk, PQC_DSA_SK_LEN, cfg->pk, PQC_DSA_PUB_LEN) != PQC_OK) {
        free(t);
        qln_io_fail("identity");
        return QLN_ERR_STATE;
    }
    rc = server ? server_hs(t, id, cfg) : client_hs(t, id, cfg);
    pqc_identity_free(id);
    if (rc != QLN_OK) {
        pqc_cleanse(t, sizeof(*t));
        free(t);
        return rc;
    }
    *out = t;
    return QLN_OK;
}

int qln_tls_accept(int fd, const qln_tls_cfg *cfg, qln_tls **out)
{
    return open_tls(fd, cfg, 1, out);
}

int qln_tls_connect(int fd, const qln_tls_cfg *cfg, qln_tls **out)
{
    return open_tls(fd, cfg, 0, out);
}

int qln_tls_read(qln_tls *t, uint8_t *buf, size_t cap, size_t *n)
{
    size_t have;
    uint8_t inner = 0;
    size_t got = 0;

    if (t == NULL || buf == NULL || n == NULL || cap == 0u || t->epoch != 2) {
        return QLN_ERR_ARG;
    }
    while (t->app_off >= t->app_len) {
        t->app_off = 0;
        t->app_len = 0;
        if (read_rec(t, 1, &inner, t->app, sizeof(t->app), &got) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        if (inner == 22u) {
            if (take_key_update(t, t->app, got) != QLN_OK) {
                return QLN_ERR_STATE;
            }
            continue;
        }
        if (inner == 21u) {
            *n = 0;
            return QLN_OK;
        }
        if (inner != 23u) {
            return QLN_ERR_STATE;
        }
        t->app_len = got;
    }
    have = t->app_len - t->app_off;
    if (have > cap) {
        have = cap;
    }
    memcpy(buf, t->app + t->app_off, have);
    t->app_off += have;
    *n = have;
    return QLN_OK;
}

int qln_tls_write(qln_tls *t, const uint8_t *buf, size_t n)
{
    size_t off = 0;

    if (t == NULL || (n > 0u && buf == NULL) || t->epoch != 2) {
        return QLN_ERR_ARG;
    }
    while (off < n) {
        size_t take = n - off;

        if (take > QLN_REC_MAX) {
            take = QLN_REC_MAX;
        }
        if (write_enc(t, 23, buf + off, take) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        off += take;
    }
    return QLN_OK;
}

void qln_tls_close(qln_tls *t)
{
    if (t == NULL) {
        return;
    }
    if (t->fd >= 0) {
        close(t->fd);
    }
    pqc_cleanse(t, sizeof(*t));
    free(t);
}

const qln_id *qln_tls_peer(const qln_tls *t)
{
    if (t == NULL || !t->peer_set) {
        return NULL;
    }
    return &t->peer_id;
}

int qln_tls_selftest(void)
{
    pqc_identity *id = NULL;
    uint8_t pk[PQC_DSA_PUB_LEN];
    uint8_t der[8192];
    size_t pk_len = sizeof(pk);
    size_t der_len = 0;
    qln_id self;
    qln_id back;
    uint8_t got[PQC_DSA_PUB_LEN];
    uint8_t tag[6] = {1, 2, 3, 4, 5, 6};
    char text[QLN_ID_TEXT_MAX];

    if (qln_sha384_selftest() != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (qln_id_pack(&self, QLN_KIND_QKMS, 1, 1, 0, tag) != QLN_OK || qln_id_format(&self, text, sizeof(text)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (pqc_identity_generate(&id) != PQC_OK || pqc_identity_export_pub(id, pk, &pk_len) != PQC_OK ||
        cert_build(text, id, pk, der, sizeof(der), &der_len) != QLN_OK || cert_open(der, der_len, &back, got) != QLN_OK) {
        pqc_identity_free(id);
        return QLN_ERR_STATE;
    }
    pqc_identity_free(id);
    if (qln_id_cmp(&self, &back) != 0 || memcmp(pk, got, sizeof(pk)) != 0) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

int qln_tls_legacy_rejected(const char *host, int port)
{
    int fd;
    struct sockaddr_in addr;
    uint8_t rec[64];
    uint8_t hdr[5];
    ssize_t got;
    struct timeval tv;

    if (host == NULL || port <= 0) {
        return QLN_ERR_ARG;
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return QLN_ERR_STATE;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return QLN_ERR_STATE;
    }
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(rec, 0, sizeof(rec));
    rec[0] = 22;
    rec[1] = 0x03;
    rec[2] = 0x01;
    rec[3] = 0;
    rec[4] = 45;
    rec[5] = 1;
    rec[6] = 0;
    rec[7] = 0;
    rec[8] = 41;
    rec[9] = 0x03;
    rec[10] = 0x03;
    rec[43] = 0;
    rec[44] = 0;
    rec[45] = 2;
    rec[46] = 0x00;
    rec[47] = 0x2f;
    rec[48] = 1;
    rec[49] = 0;
    if (write_full(fd, rec, 50) != QLN_OK) {
        close(fd);
        return QLN_ERR_STATE;
    }
    got = recv(fd, hdr, 5, 0);
    close(fd);
    if (got <= 0 || hdr[0] == 21) {
        return QLN_OK;
    }
    return QLN_ERR_STATE;
}
