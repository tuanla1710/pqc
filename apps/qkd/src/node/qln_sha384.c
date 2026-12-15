/* SPDX-License-Identifier: MIT */
/*
 * SHA-384, HMAC-SHA-384, and HKDF-SHA-384 for TLS_AES_256_GCM_SHA384.
 * This is the hash TLS 1.3 binds to AES-256-GCM. It is not a second SHA-256
 * and it is not a lattice.
 */
#include "qln_internal.h"

#include <string.h>

static uint64_t rotr64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64u - n));
}

static uint64_t load64(const uint8_t *p)
{
    uint64_t v = 0;
    unsigned i;

    for (i = 0; i < 8u; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

static void store64(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static void sha384_init(qln_sha384_ctx *c)
{
    c->h[0] = 0xcbbb9d5dc1059ed8ULL;
    c->h[1] = 0x629a292a367cd507ULL;
    c->h[2] = 0x9159015a3070dd17ULL;
    c->h[3] = 0x152fecd8f70e5939ULL;
    c->h[4] = 0x67332667ffc00b31ULL;
    c->h[5] = 0x8eb44a8768581511ULL;
    c->h[6] = 0xdb0c2e0d64f98fa7ULL;
    c->h[7] = 0x47b5481dbefa4fa4ULL;
    c->nbits = 0;
    c->n = 0;
}

static void sha384_block(qln_sha384_ctx *c, const uint8_t blk[128])
{
    uint64_t w[80];
    uint64_t a;
    uint64_t b;
    uint64_t d;
    uint64_t e;
    uint64_t f;
    uint64_t g;
    uint64_t h;
    uint64_t t1;
    uint64_t t2;
    unsigned i;
    uint64_t cc;

    for (i = 0; i < 16u; i++) {
        w[i] = load64(blk + (i * 8u));
    }
    for (i = 16; i < 80u; i++) {
        uint64_t s0 = rotr64(w[i - 15u], 1) ^ rotr64(w[i - 15u], 8) ^ (w[i - 15u] >> 7);
        uint64_t s1 = rotr64(w[i - 2u], 19) ^ rotr64(w[i - 2u], 61) ^ (w[i - 2u] >> 6);

        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    a = c->h[0];
    b = c->h[1];
    cc = c->h[2];
    d = c->h[3];
    e = c->h[4];
    f = c->h[5];
    g = c->h[6];
    h = c->h[7];
    for (i = 0; i < 80u; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & cc) ^ (b & cc);

        t1 = h + S1 + ch + K512[i] + w[i];
        t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
    c->h[5] += f;
    c->h[6] += g;
    c->h[7] += h;
}

static void sha384_update(qln_sha384_ctx *c, const uint8_t *p, size_t n)
{
    c->nbits += (uint64_t)n * 8u;
    while (n > 0u) {
        unsigned take = 128u - c->n;

        if ((size_t)take > n) {
            take = (unsigned)n;
        }
        memcpy(c->buf + c->n, p, take);
        c->n += take;
        p += take;
        n -= take;
        if (c->n == 128u) {
            sha384_block(c, c->buf);
            c->n = 0;
        }
    }
}

static void sha384_final(qln_sha384_ctx *c, uint8_t out[48])
{
    uint8_t lenb[16];
    unsigned i;

    memset(lenb, 0, sizeof(lenb));
    store64(lenb + 8, c->nbits);
    c->buf[c->n++] = 0x80;
    if (c->n > 112u) {
        while (c->n < 128u) {
            c->buf[c->n++] = 0;
        }
        sha384_block(c, c->buf);
        c->n = 0;
    }
    while (c->n < 112u) {
        c->buf[c->n++] = 0;
    }
    memcpy(c->buf + 112, lenb, 16);
    sha384_block(c, c->buf);
    for (i = 0; i < 6u; i++) {
        store64(out + (i * 8u), c->h[i]);
    }
}

static void sha384(const uint8_t *p, size_t n, uint8_t out[48])
{
    qln_sha384_ctx c;

    sha384_init(&c);
    sha384_update(&c, p, n);
    sha384_final(&c, out);
}

static void hmac_sha384(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[48])
{
    uint8_t k[128];
    uint8_t ipad[128];
    uint8_t opad[128];
    uint8_t inner[48];
    qln_sha384_ctx c;
    unsigned i;

    memset(k, 0, sizeof(k));
    if (key_len > 128u) {
        sha384(key, key_len, k);
    } else if (key_len > 0u) {
        memcpy(k, key, key_len);
    }
    for (i = 0; i < 128u; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36u);
        opad[i] = (uint8_t)(k[i] ^ 0x5cu);
    }
    sha384_init(&c);
    sha384_update(&c, ipad, 128);
    sha384_update(&c, msg, msg_len);
    sha384_final(&c, inner);
    sha384_init(&c);
    sha384_update(&c, opad, 128);
    sha384_update(&c, inner, 48);
    sha384_final(&c, out);
    memset(k, 0, sizeof(k));
    memset(inner, 0, sizeof(inner));
}

static int hkdf_expand(const uint8_t prk[48], const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
    uint8_t msg[256];
    uint8_t t[48];

    if (out_len > 48u || info_len + 1u > sizeof(msg)) {
        return QLN_ERR_SIZE;
    }
    memcpy(msg, info, info_len);
    msg[info_len] = 0x01;
    hmac_sha384(prk, 48, msg, info_len + 1u, t);
    memcpy(out, t, out_len);
    memset(t, 0, sizeof(t));
    return QLN_OK;
}

static int hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, uint8_t out[48])
{
    uint8_t zeros[48];

    if (salt == NULL || salt_len == 0u) {
        memset(zeros, 0, sizeof(zeros));
        salt = zeros;
        salt_len = sizeof(zeros);
    }
    hmac_sha384(salt, salt_len, ikm, ikm_len, out);
    return QLN_OK;
}

int qln_sha384_selftest(void)
{
    static const uint8_t empty[48] = {
        0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1, 0xe3, 0x6a,
        0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43, 0x4c, 0x0c, 0xc7, 0xbf, 0x63, 0xf6, 0xe1, 0xda,
        0x27, 0x4e, 0xde, 0xbf, 0xe7, 0x6f, 0x65, 0xfb, 0xd5, 0x1a, 0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b
    };
    static const uint8_t abc[48] = {
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
        0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
        0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
    };
    uint8_t out[48];

    sha384((const uint8_t *)"", 0, out);
    if (memcmp(out, empty, 48) != 0) {
        return QLN_ERR_STATE;
    }
    sha384((const uint8_t *)"abc", 3, out);
    if (memcmp(out, abc, 48) != 0) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

void qln_sha384_init(qln_sha384_ctx *c)
{
    sha384_init(c);
}

void qln_sha384_update(qln_sha384_ctx *c, const uint8_t *p, size_t n)
{
    sha384_update(c, p, n);
}

void qln_sha384_final(qln_sha384_ctx *c, uint8_t out[48])
{
    sha384_final(c, out);
}

void qln_sha384_clone_final(const qln_sha384_ctx *c, uint8_t out[48])
{
    qln_sha384_ctx copy = *c;

    sha384_final(&copy, out);
}

int qln_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, uint8_t out[48])
{
    return hkdf_extract(salt, salt_len, ikm, ikm_len, out);
}

int qln_hkdf_expand(const uint8_t prk[48], const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
    return hkdf_expand(prk, info, info_len, out, out_len);
}

void qln_hmac_sha384(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[48])
{
    hmac_sha384(key, key_len, msg, msg_len, out);
}
