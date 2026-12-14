#include "sym.h"

#include "pqc_crypto.h"

#include <string.h>

const char *pqc_sym_fail_reason;

void pqc_cleanse(void *ptr, size_t len)
{
    volatile uint8_t *p = ptr;
    size_t i;

    if (ptr == NULL || len == 0) {
        return;
    }
    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

typedef struct sha256_ctx {
    uint32_t h[8];
    uint8_t block[64];
    size_t n;
    uint64_t bits;
} sha256_ctx;

static void sha256_compress(uint32_t h[8], const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, t;
    unsigned i;

    for (i = 0; i < 16u; i++) {
        w[i] = ((uint32_t)block[4u * i] << 24) |
               ((uint32_t)block[4u * i + 1u] << 16) |
               ((uint32_t)block[4u * i + 2u] << 8) |
               (uint32_t)block[4u * i + 3u];
    }
    for (i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    e = h[4];
    f = h[5];
    g = h[6];
    t = h[7];
    for (i = 0; i < 64u; i++) {
        uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = t + s1 + ch + SHA256_K[i] + w[i];
        uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        t = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += t;
}

static void sha256_init(sha256_ctx *ctx)
{
    ctx->h[0] = 0x6a09e667u;
    ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u;
    ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu;
    ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu;
    ctx->h[7] = 0x5be0cd19u;
    ctx->n = 0;
    ctx->bits = 0;
}

static int sha256_update(sha256_ctx *ctx, const uint8_t *msg, size_t len)
{
    uint64_t add;

    if (len == 0) {
        return PQC_OK;
    }
    if (msg == NULL || len > (UINT64_MAX / 8u)) {
        return PQC_ERR_ARG;
    }
    add = (uint64_t)len * 8u;
    if (ctx->bits > UINT64_MAX - add) {
        return PQC_ERR_SIZE;
    }
    ctx->bits += add;

    while (len > 0) {
        size_t room = 64u - ctx->n;
        size_t take = len < room ? len : room;

        memcpy(ctx->block + ctx->n, msg, take);
        ctx->n += take;
        msg += take;
        len -= take;
        if (ctx->n == 64u) {
            sha256_compress(ctx->h, ctx->block);
            ctx->n = 0;
        }
    }
    return PQC_OK;
}

static int sha256_final(sha256_ctx *ctx, uint8_t out[32])
{
    uint8_t block[64];
    unsigned i;
    size_t n = ctx->n;

    memset(block, 0, sizeof(block));
    if (n > 0) {
        memcpy(block, ctx->block, n);
    }
    block[n] = 0x80u;
    if (n >= 56u) {
        sha256_compress(ctx->h, block);
        memset(block, 0, sizeof(block));
    }
    for (i = 0; i < 8u; i++) {
        block[63u - i] = (uint8_t)(ctx->bits >> (8u * i));
    }
    sha256_compress(ctx->h, block);

    for (i = 0; i < 8u; i++) {
        out[4u * i] = (uint8_t)(ctx->h[i] >> 24);
        out[4u * i + 1u] = (uint8_t)(ctx->h[i] >> 16);
        out[4u * i + 2u] = (uint8_t)(ctx->h[i] >> 8);
        out[4u * i + 3u] = (uint8_t)ctx->h[i];
    }
    pqc_cleanse(ctx, sizeof(*ctx));
    pqc_cleanse(block, sizeof(block));
    return PQC_OK;
}

int pqc_sha256(const uint8_t *msg, size_t len, uint8_t out[32])
{
    sha256_ctx ctx;
    int rc;

    if (out == NULL || (msg == NULL && len != 0u)) {
        return PQC_ERR_ARG;
    }
    sha256_init(&ctx);
    rc = sha256_update(&ctx, msg, len);
    if (rc != PQC_OK) {
        pqc_cleanse(&ctx, sizeof(ctx));
        return rc;
    }
    return sha256_final(&ctx, out);
}

typedef struct hmac_ctx {
    sha256_ctx inner;
    uint8_t opad[64];
} hmac_ctx;

static int hmac_init(hmac_ctx *ctx, const uint8_t *key, size_t key_len)
{
    uint8_t kpad[64];
    uint8_t ipad[64];
    size_t i;
    int rc;

    memset(kpad, 0, sizeof(kpad));
    if (key_len > sizeof(kpad)) {
        rc = pqc_sha256(key, key_len, kpad);
        if (rc != PQC_OK) {
            pqc_cleanse(kpad, sizeof(kpad));
            return rc;
        }
    } else if (key_len > 0) {
        if (key == NULL) {
            return PQC_ERR_ARG;
        }
        memcpy(kpad, key, key_len);
    }

    for (i = 0; i < sizeof(kpad); i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36u);
        ctx->opad[i] = (uint8_t)(kpad[i] ^ 0x5cu);
    }
    pqc_cleanse(kpad, sizeof(kpad));
    sha256_init(&ctx->inner);
    rc = sha256_update(&ctx->inner, ipad, sizeof(ipad));
    pqc_cleanse(ipad, sizeof(ipad));
    return rc;
}

static int hmac_update(hmac_ctx *ctx, const uint8_t *msg, size_t len)
{
    return sha256_update(&ctx->inner, msg, len);
}

static int hmac_final(hmac_ctx *ctx, uint8_t out[32])
{
    uint8_t inner[32];
    sha256_ctx outer;
    int rc;

    rc = sha256_final(&ctx->inner, inner);
    if (rc != PQC_OK) {
        pqc_cleanse(ctx, sizeof(*ctx));
        return rc;
    }
    sha256_init(&outer);
    rc = sha256_update(&outer, ctx->opad, sizeof(ctx->opad));
    if (rc == PQC_OK) {
        rc = sha256_update(&outer, inner, sizeof(inner));
    }
    if (rc == PQC_OK) {
        rc = sha256_final(&outer, out);
    } else {
        pqc_cleanse(&outer, sizeof(outer));
    }
    pqc_cleanse(inner, sizeof(inner));
    pqc_cleanse(ctx, sizeof(*ctx));
    return rc;
}

int pqc_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *out, size_t out_len)
{
    return pqc_sym_hkdf_sha256(ikm, ikm_len, salt, salt_len, info, info_len, out, out_len);
}

int pqc_sym_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t out_len)
{
    hmac_ctx ctx;
    uint8_t prk[32];
    uint8_t prev[32];
    uint8_t block[32];
    size_t prev_len = 0;
    size_t done = 0;
    unsigned counter = 1u;
    int rc;

    if (ikm == NULL || out == NULL || out_len == 0 || out_len > 255u * 32u) {
        return PQC_ERR_ARG;
    }
    if ((salt_len > 0 && salt == NULL) || (info_len > 0 && info == NULL)) {
        return PQC_ERR_ARG;
    }

    rc = hmac_init(&ctx, salt, salt_len);
    if (rc == PQC_OK) {
        rc = hmac_update(&ctx, ikm, ikm_len);
    }
    if (rc == PQC_OK) {
        rc = hmac_final(&ctx, prk);
    }
    if (rc != PQC_OK) {
        pqc_cleanse(prk, sizeof(prk));
        return rc;
    }

    while (done < out_len) {
        uint8_t ctr = (uint8_t)counter;
        size_t take;
        size_t i;

        rc = hmac_init(&ctx, prk, sizeof(prk));
        if (rc == PQC_OK && prev_len > 0) {
            rc = hmac_update(&ctx, prev, prev_len);
        }
        if (rc == PQC_OK) {
            rc = hmac_update(&ctx, info, info_len);
        }
        if (rc == PQC_OK) {
            rc = hmac_update(&ctx, &ctr, 1u);
        }
        if (rc == PQC_OK) {
            rc = hmac_final(&ctx, block);
        }
        if (rc != PQC_OK) {
            pqc_cleanse(prk, sizeof(prk));
            pqc_cleanse(prev, sizeof(prev));
            pqc_cleanse(block, sizeof(block));
            pqc_cleanse(out, done);
            return rc;
        }
        take = out_len - done;
        if (take > sizeof(block)) {
            take = sizeof(block);
        }
        memcpy(out + done, block, take);
        for (i = 0; i < sizeof(block); i++) {
            prev[i] = block[i];
        }
        prev_len = sizeof(block);
        done += take;
        counter++;
    }

    pqc_cleanse(prk, sizeof(prk));
    pqc_cleanse(prev, sizeof(prev));
    pqc_cleanse(block, sizeof(block));
    return PQC_OK;
}

static const uint8_t AES_SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static uint8_t xtime(uint8_t x)
{
    unsigned xx = x;
    unsigned hi = (xx >> 7) & 1u;

    return (uint8_t)((xx << 1) ^ (hi * 0x1bu));
}

static void aes256_expand(const uint8_t key[32], uint8_t rk[240])
{
    static const uint8_t rcon[10] = {
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
    };
    unsigned bytes = 32;
    unsigned rcon_i = 0;
    uint8_t t[4];

    memcpy(rk, key, 32);
    while (bytes < 240u) {
        unsigned i;

        t[0] = rk[bytes - 4u];
        t[1] = rk[bytes - 3u];
        t[2] = rk[bytes - 2u];
        t[3] = rk[bytes - 1u];
        if ((bytes % 32u) == 0u) {
            uint8_t tmp = t[0];

            t[0] = AES_SBOX[t[1]];
            t[1] = AES_SBOX[t[2]];
            t[2] = AES_SBOX[t[3]];
            t[3] = AES_SBOX[tmp];
            t[0] = (uint8_t)(t[0] ^ rcon[rcon_i]);
            rcon_i++;
        } else if ((bytes % 32u) == 16u) {
            t[0] = AES_SBOX[t[0]];
            t[1] = AES_SBOX[t[1]];
            t[2] = AES_SBOX[t[2]];
            t[3] = AES_SBOX[t[3]];
        }
        for (i = 0; i < 4u; i++) {
            rk[bytes] = (uint8_t)(rk[bytes - 32u] ^ t[i]);
            t[i] = rk[bytes];
            bytes++;
        }
    }
    pqc_cleanse(t, sizeof(t));
}

static void aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    unsigned round;
    unsigned i;

    memcpy(s, in, 16);
    for (i = 0; i < 16u; i++) {
        s[i] = (uint8_t)(s[i] ^ rk[i]);
    }
    for (round = 1; round < 14u; round++) {
        uint8_t tmp;

        for (i = 0; i < 16u; i++) {
            s[i] = AES_SBOX[s[i]];
        }
        tmp = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = tmp;
        tmp = s[2];
        s[2] = s[10];
        s[10] = tmp;
        tmp = s[6];
        s[6] = s[14];
        s[14] = tmp;
        tmp = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = tmp;
        for (i = 0; i < 4u; i++) {
            uint8_t *col = s + 4u * i;
            uint8_t a0 = col[0];
            uint8_t a1 = col[1];
            uint8_t a2 = col[2];
            uint8_t a3 = col[3];

            col[0] = (uint8_t)(xtime(a0) ^ (uint8_t)(xtime(a1) ^ a1) ^ a2 ^ a3);
            col[1] = (uint8_t)(a0 ^ xtime(a1) ^ (uint8_t)(xtime(a2) ^ a2) ^ a3);
            col[2] = (uint8_t)(a0 ^ a1 ^ xtime(a2) ^ (uint8_t)(xtime(a3) ^ a3));
            col[3] = (uint8_t)((uint8_t)(xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
        }
        for (i = 0; i < 16u; i++) {
            s[i] = (uint8_t)(s[i] ^ rk[round * 16u + i]);
        }
    }
    for (i = 0; i < 16u; i++) {
        s[i] = AES_SBOX[s[i]];
    }
    {
        uint8_t tmp = s[1];

        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = tmp;
        tmp = s[2];
        s[2] = s[10];
        s[10] = tmp;
        tmp = s[6];
        s[6] = s[14];
        s[14] = tmp;
        tmp = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = tmp;
    }
    for (i = 0; i < 16u; i++) {
        out[i] = (uint8_t)(s[i] ^ rk[224u + i]);
    }
    pqc_cleanse(s, sizeof(s));
}

static unsigned bit128(const uint8_t b[16], unsigned i)
{
    unsigned shift = 7u - (i % 8u);

    return ((unsigned)b[i / 8u] >> shift) & 1u;
}

static void shr128(uint8_t v[16])
{
    unsigned carry = 0;
    unsigned i;

    for (i = 0; i < 16u; i++) {
        unsigned next = v[i] & 1u;

        v[i] = (uint8_t)((v[i] >> 1) | (carry << 7));
        carry = next;
    }
}

static void gmul(uint8_t x[16], const uint8_t h[16])
{
    uint8_t z[16];
    uint8_t v[16];
    unsigned i;

    memset(z, 0, sizeof(z));
    memcpy(v, h, sizeof(v));
    for (i = 0; i < 128u; i++) {
        uint8_t mask = (uint8_t)(0u - bit128(x, i));
        uint8_t lsb;
        unsigned j;

        for (j = 0; j < 16u; j++) {
            z[j] = (uint8_t)(z[j] ^ (v[j] & mask));
        }
        lsb = (uint8_t)(v[15] & 1u);
        shr128(v);
        v[0] = (uint8_t)(v[0] ^ (0xe1u & (0u - (unsigned)lsb)));
    }
    memcpy(x, z, sizeof(z));
    pqc_cleanse(z, sizeof(z));
    pqc_cleanse(v, sizeof(v));
}

static void ghash_update(uint8_t y[16], const uint8_t h[16],
                         const uint8_t *data, size_t len)
{
    while (len > 0) {
        uint8_t block[16];
        size_t n = len < 16u ? len : 16u;
        unsigned i;

        memset(block, 0, sizeof(block));
        if (n > 0) {
            memcpy(block, data, n);
        }
        for (i = 0; i < 16u; i++) {
            y[i] = (uint8_t)(y[i] ^ block[i]);
        }
        gmul(y, h);
        data += n;
        len -= n;
    }
}

static void store64_be(uint8_t out[8], uint64_t v)
{
    unsigned i;

    for (i = 0; i < 8u; i++) {
        out[7u - i] = (uint8_t)(v >> (8u * i));
    }
}

static void inc32(uint8_t block[16])
{
    unsigned n = 1u;
    int i;

    for (i = 15; i >= 12; i--) {
        n += block[i];
        block[i] = (uint8_t)n;
        n >>= 8;
    }
}

static int gcm_crypt(const uint8_t key[32], const uint8_t iv[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len,
                     uint8_t *out, uint8_t tag[16], int encrypt)
{
    uint8_t rk[240];
    uint8_t h[16];
    uint8_t y[16];
    uint8_t j0[16];
    uint8_t ctr[16];
    uint8_t stream[16];
    uint8_t lenblock[16];
    uint8_t mask[16];
    size_t off = 0;

    if (len > (UINT64_MAX / 8u) || aad_len > (UINT64_MAX / 8u)) {
        return PQC_ERR_SIZE;
    }

    aes256_expand(key, rk);
    memset(h, 0, sizeof(h));
    aes256_encrypt_block(rk, h, h);

    memset(j0, 0, sizeof(j0));
    memcpy(j0, iv, 12);
    j0[15] = 1u;
    memcpy(ctr, j0, sizeof(ctr));

    memset(y, 0, sizeof(y));
    ghash_update(y, h, aad, aad_len);

    while (off < len) {
        size_t n = len - off;
        size_t i;
        const uint8_t *src;
        uint8_t block[16];

        if (n > 16u) {
            n = 16u;
        }
        inc32(ctr);
        aes256_encrypt_block(rk, ctr, stream);
        memset(block, 0, sizeof(block));
        for (i = 0; i < n; i++) {
            uint8_t p = in[off + i];
            uint8_t c = (uint8_t)(p ^ stream[i]);

            if (encrypt) {
                out[off + i] = c;
                block[i] = c;
            } else {
                out[off + i] = c;
                block[i] = p;
            }
        }
        src = block;
        ghash_update(y, h, src, n);
        off += n;
        pqc_cleanse(block, sizeof(block));
    }

    memset(lenblock, 0, sizeof(lenblock));
    store64_be(lenblock, (uint64_t)aad_len * 8u);
    store64_be(lenblock + 8, (uint64_t)len * 8u);
    ghash_update(y, h, lenblock, sizeof(lenblock));

    aes256_encrypt_block(rk, j0, mask);
    for (off = 0; off < 16u; off++) {
        tag[off] = (uint8_t)(mask[off] ^ y[off]);
    }

    pqc_cleanse(rk, sizeof(rk));
    pqc_cleanse(h, sizeof(h));
    pqc_cleanse(y, sizeof(y));
    pqc_cleanse(j0, sizeof(j0));
    pqc_cleanse(ctr, sizeof(ctr));
    pqc_cleanse(stream, sizeof(stream));
    pqc_cleanse(lenblock, sizeof(lenblock));
    pqc_cleanse(mask, sizeof(mask));
    return PQC_OK;
}

int pqc_sym_aead_seal(const uint8_t key[PQC_AEAD_KEY_LEN],
                      const uint8_t iv[PQC_AEAD_IV_LEN],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t pt_len,
                      uint8_t *ct, uint8_t tag[PQC_AEAD_TAG_LEN])
{
    if (key == NULL || iv == NULL || ct == NULL || tag == NULL) {
        return PQC_ERR_ARG;
    }
    if ((pt_len > 0 && pt == NULL) || (aad_len > 0 && aad == NULL)) {
        return PQC_ERR_ARG;
    }
    if (pt_len > PQC_MAX_PLAIN) {
        return PQC_ERR_SIZE;
    }
    return gcm_crypt(key, iv, aad, aad_len, pt, pt_len, ct, tag, 1);
}

int pqc_sym_aead_open(const uint8_t key[PQC_AEAD_KEY_LEN],
                      const uint8_t iv[PQC_AEAD_IV_LEN],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *ct, size_t ct_len,
                      const uint8_t tag[PQC_AEAD_TAG_LEN],
                      uint8_t *pt)
{
    uint8_t got[PQC_AEAD_TAG_LEN];
    uint8_t diff = 0;
    unsigned i;
    int rc;
    uint8_t dummy = 0;

    if (key == NULL || iv == NULL || ct == NULL || tag == NULL) {
        return PQC_ERR_ARG;
    }
    if ((ct_len > 0 && pt == NULL) || (aad_len > 0 && aad == NULL)) {
        return PQC_ERR_ARG;
    }
    if (ct_len > PQC_MAX_PLAIN) {
        return PQC_ERR_SIZE;
    }
    if (ct_len == 0) {
        pt = &dummy;
    }
    rc = gcm_crypt(key, iv, aad, aad_len, ct, ct_len, pt, got, 0);
    if (rc != PQC_OK) {
        if (ct_len > 0) {
            pqc_cleanse(pt, ct_len);
        }
        return rc;
    }
    for (i = 0; i < PQC_AEAD_TAG_LEN; i++) {
        diff = (uint8_t)(diff | (got[i] ^ tag[i]));
    }
    pqc_cleanse(got, sizeof(got));
    if (diff != 0) {
        if (ct_len > 0) {
            pqc_cleanse(pt, ct_len);
        }
        return PQC_ERR_TAG;
    }
    return PQC_OK;
}

static int mem_eq(const char *name, const uint8_t *got, const uint8_t *want, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (got[i] != want[i]) {
            pqc_sym_fail_reason = name;
            return PQC_ERR_CRYPTO;
        }
    }
    return PQC_OK;
}

int pqc_sym_selftest(void)
{
    static const uint8_t abc_dig[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    static const uint8_t empty_dig[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    static const uint8_t hmac_key[20] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };
    static const uint8_t hmac_want[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
    };
    static const uint8_t hkdf_ikm[22] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };
    static const uint8_t hkdf_salt[13] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    };
    static const uint8_t hkdf_info[10] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9
    };
    static const uint8_t hkdf_want[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
        0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
        0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65
    };
    static const uint8_t aes_key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const uint8_t aes_pt[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    static const uint8_t aes_ct[16] = {
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89
    };
    static const uint8_t gcm_tag_empty[16] = {
        0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b
    };
    static const uint8_t gcm_key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const uint8_t gcm_iv[12] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b
    };
    static const uint8_t gcm_ct_tag[26] = {
        0x33, 0x67, 0xbb, 0x6b, 0xf8, 0xd7, 0xf1, 0x35, 0xb8, 0x02, 0x4e, 0xdd, 0x5d, 0x28, 0xe3, 0x45,
        0xa7, 0xb1, 0xf4, 0xb6, 0x1a, 0xad, 0x42, 0x83, 0xf9, 0x27
    };
    uint8_t dig[32];
    uint8_t mac[32];
    uint8_t okm[42];
    uint8_t block[16];
    uint8_t rk[240];
    uint8_t ct[16];
    uint8_t tag[16];
    uint8_t opened[16];
    uint8_t zeros32[32];
    uint8_t zeros12[12];
    hmac_ctx hmac;
    int rc;

    pqc_sym_fail_reason = NULL;
    rc = pqc_sha256((const uint8_t *)"abc", 3, dig);
    if (rc != PQC_OK || mem_eq("sha256 abc", dig, abc_dig, sizeof(dig)) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }
    rc = pqc_sha256(NULL, 0, dig);
    if (rc != PQC_OK || mem_eq("sha256 empty", dig, empty_dig, sizeof(dig)) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }

    rc = hmac_init(&hmac, hmac_key, sizeof(hmac_key));
    if (rc == PQC_OK) {
        rc = hmac_update(&hmac, (const uint8_t *)"Hi There", 8);
    }
    if (rc == PQC_OK) {
        rc = hmac_final(&hmac, mac);
    }
    if (rc != PQC_OK || mem_eq("hmac sha256", mac, hmac_want, sizeof(mac)) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }

    rc = pqc_sym_hkdf_sha256(hkdf_ikm, sizeof(hkdf_ikm), hkdf_salt, sizeof(hkdf_salt),
                             hkdf_info, sizeof(hkdf_info), okm, sizeof(okm));
    if (rc != PQC_OK || mem_eq("hkdf sha256", okm, hkdf_want, sizeof(okm)) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }

    aes256_expand(aes_key, rk);
    aes256_encrypt_block(rk, aes_pt, block);
    pqc_cleanse(rk, sizeof(rk));
    if (mem_eq("aes-256 block", block, aes_ct, sizeof(block)) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }

    memset(zeros32, 0, sizeof(zeros32));
    memset(zeros12, 0, sizeof(zeros12));
    rc = pqc_sym_aead_seal(zeros32, zeros12, NULL, 0, NULL, 0, ct, tag);
    if (rc != PQC_OK || mem_eq("aes-256-gcm empty", tag, gcm_tag_empty, sizeof(tag)) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }

    rc = pqc_sym_aead_seal(gcm_key, gcm_iv, (const uint8_t *)"pqc-aad", 7,
                           (const uint8_t *)"temp=23.5C", 10, ct, tag);
    if (rc != PQC_OK) {
        return rc;
    }
    if (mem_eq("aes-256-gcm ct", ct, gcm_ct_tag, 10) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }
    if (mem_eq("aes-256-gcm tag", tag, gcm_ct_tag + 10, 16) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }
    rc = pqc_sym_aead_open(gcm_key, gcm_iv, (const uint8_t *)"pqc-aad", 7,
                           ct, 10, tag, opened);
    if (rc != PQC_OK || mem_eq("aes-256-gcm open", opened, (const uint8_t *)"temp=23.5C", 10) != PQC_OK) {
        return PQC_ERR_CRYPTO;
    }
    tag[0] = (uint8_t)(tag[0] ^ 0x01u);
    rc = pqc_sym_aead_open(gcm_key, gcm_iv, (const uint8_t *)"pqc-aad", 7,
                           ct, 10, tag, opened);
    if (rc != PQC_ERR_TAG) {
        pqc_sym_fail_reason = "aes-256-gcm bad tag";
        return PQC_ERR_CRYPTO;
    }
    pqc_cleanse(dig, sizeof(dig));
    pqc_cleanse(mac, sizeof(mac));
    pqc_cleanse(okm, sizeof(okm));
    pqc_cleanse(block, sizeof(block));
    pqc_cleanse(ct, sizeof(ct));
    pqc_cleanse(tag, sizeof(tag));
    pqc_cleanse(opened, sizeof(opened));
    return PQC_OK;
}
