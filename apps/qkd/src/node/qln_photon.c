/* SPDX-License-Identifier: MIT */
#include "qln_internal.h"

#include "pqc.h"

#include <string.h>

#define QLN_PH_NOISE 200
#define QLN_PH_NOISE_HI 2000
#define QLN_PH_SCALE 10000

static uint8_t bit_a[QLN_PHOTON_COUNT];
static uint8_t bit_b[QLN_PHOTON_COUNT];
static uint8_t basis_a[QLN_PHOTON_COUNT];
static uint8_t basis_b[QLN_PHOTON_COUNT];
static int sifted[QLN_PHOTON_COUNT];
static int perm[QLN_PHOTON_COUNT];
static uint8_t data_a[QLN_PHOTON_COUNT];
static uint8_t data_b[QLN_PHOTON_COUNT];
static unsigned classical_mask;
static int malloc_count;
static uint8_t g_seed[32];
static int g_seed_on;
static uint32_t g_ctr;

void qln_photon_set_seed(const uint8_t seed[32])
{
    g_ctr = 0;
    if (seed == NULL) {
        g_seed_on = 0;
        pqc_cleanse(g_seed, sizeof(g_seed));
        return;
    }
    memcpy(g_seed, seed, sizeof(g_seed));
    g_seed_on = 1;
}

static int fill_rand(uint8_t *out, size_t n)
{
    size_t off = 0;

    if (!g_seed_on) {
        return pqc_random(out, n) == PQC_OK ? QLN_OK : QLN_ERR_STATE;
    }
    while (off < n) {
        uint8_t msg[36];
        uint8_t dig[32];
        size_t take;

        memcpy(msg, g_seed, 32);
        msg[32] = (uint8_t)(g_ctr >> 24);
        msg[33] = (uint8_t)(g_ctr >> 16);
        msg[34] = (uint8_t)(g_ctr >> 8);
        msg[35] = (uint8_t)g_ctr;
        g_ctr++;
        if (pqc_sha256(msg, sizeof(msg), dig) != PQC_OK) {
            return QLN_ERR_STATE;
        }
        take = n - off;
        if (take > sizeof(dig)) {
            take = sizeof(dig);
        }
        memcpy(out + off, dig, take);
        off += take;
        pqc_cleanse(dig, sizeof(dig));
        pqc_cleanse(msg, sizeof(msg));
    }
    return QLN_OK;
}

static int rnd_byte(uint8_t *out)
{
    return fill_rand(out, 1);
}

static int rnd_mod(unsigned mod, unsigned *out)
{
    uint8_t b[2];
    unsigned v;

    if (mod == 0u) {
        return QLN_ERR_ARG;
    }
    if (fill_rand(b, sizeof(b)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    v = ((unsigned)b[0] << 8) | (unsigned)b[1];
    *out = v % mod;
    return QLN_OK;
}

static void note(uint8_t type)
{
    if (type < 16u) {
        classical_mask |= 1u << type;
    }
}

static int pack_bits(const uint8_t *bits, int n, uint8_t *dst, size_t dst_len, size_t *out_len)
{
    int i;
    size_t nbytes = ((size_t)n + 7u) / 8u;

    if (nbytes > dst_len) {
        return QLN_ERR_SIZE;
    }
    memset(dst, 0, nbytes);
    for (i = 0; i < n; i++) {
        if (bits[i] != 0u) {
            dst[(size_t)i / 8u] |= (uint8_t)(0x80u >> (i % 8));
        }
    }
    *out_len = nbytes;
    return QLN_OK;
}

static int rng_next(uint8_t state[32], uint32_t *out)
{
    uint8_t dig[32];
    int rc = pqc_sha256(state, 32, dig);

    if (rc != PQC_OK) {
        return QLN_ERR_STATE;
    }
    memcpy(state, dig, 32);
    *out = ((uint32_t)dig[0] << 24) | ((uint32_t)dig[1] << 16) |
           ((uint32_t)dig[2] << 8) | (uint32_t)dig[3];
    pqc_cleanse(dig, sizeof(dig));
    return QLN_OK;
}

static int shuffle(int n, const uint8_t seed[16], int pass)
{
    uint8_t state[32];
    int i;

    memset(state, 0, sizeof(state));
    memcpy(state, seed, 16);
    state[16] = (uint8_t)pass;
    if (pqc_sha256(state, 32, state) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    for (i = 0; i < n; i++) {
        perm[i] = i;
    }
    for (i = n - 1; i > 0; i--) {
        uint32_t r;
        int j;

        if (rng_next(state, &r) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        j = (int)(r % (uint32_t)(i + 1));
        {
            int tmp = perm[i];
            perm[i] = perm[j];
            perm[j] = tmp;
        }
    }
    pqc_cleanse(state, sizeof(state));
    return QLN_OK;
}

static int parity_of(const uint8_t *bits, int from, int to)
{
    int p = 0;
    int i;

    for (i = from; i < to; i++) {
        p ^= (int)bits[perm[i]] & 1;
    }
    return p;
}

static int reconcile(int n, const uint8_t seed[16], size_t *parity_bits)
{
    int pass;

    *parity_bits = 0;
    for (pass = 0; pass < 4; pass++) {
        int block = 16 << pass;
        int off;

        if (shuffle(n, seed, pass) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        for (off = 0; off < n; off += block) {
            int to = off + block;
            int pa;
            int pb;

            if (to > n) {
                to = n;
            }
            if (pass == 0 && off == 0) {
                note(0x03);
            }
            pa = parity_of(data_a, off, to);
            pb = parity_of(data_b, off, to);
            note(0x03);
            if (pass != 0 || off != 0) {
                *parity_bits += 1u;
            }
            if (pa != pb) {
                int lo = off;
                int hi = to;

                while (hi - lo > 1) {
                    int mid = lo + (hi - lo) / 2;
                    int la = parity_of(data_a, lo, mid);
                    int lb = parity_of(data_b, lo, mid);

                    note(0x03);
                    *parity_bits += 1u;
                    if (la != lb) {
                        hi = mid;
                    } else {
                        lo = mid;
                    }
                }
                data_b[perm[lo]] = (uint8_t)(data_b[perm[lo]] ^ 1u);
            }
        }
    }
    return QLN_OK;
}

static int prepare(int mode)
{
    unsigned i;
    unsigned noise_lim = QLN_PH_NOISE;

    if (mode == 6) {
        noise_lim = QLN_PH_NOISE_HI;
    }
    for (i = 0; i < QLN_PHOTON_COUNT; i++) {
        uint8_t r;
        unsigned draw = 0;

        if (rnd_byte(&r) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        bit_a[i] = (uint8_t)(r & 1u);
        basis_a[i] = (uint8_t)((r >> 1) & 1u);
        if (rnd_byte(&r) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        basis_b[i] = (uint8_t)(r & 1u);
        bit_b[i] = bit_a[i];
        if (mode == 3 && i >= 400u) {
            basis_b[i] = (uint8_t)(basis_a[i] ^ 1u);
            continue;
        }
        if (mode == 1) {
            uint8_t eve_basis;
            uint8_t eve_bit;

            if (rnd_byte(&r) != QLN_OK) {
                return QLN_ERR_STATE;
            }
            eve_basis = (uint8_t)(r & 1u);
            if (eve_basis == basis_a[i]) {
                eve_bit = bit_a[i];
            } else if (rnd_byte(&eve_bit) != QLN_OK) {
                return QLN_ERR_STATE;
            } else {
                eve_bit = (uint8_t)(eve_bit & 1u);
            }
            bit_b[i] = eve_bit;
            if (basis_b[i] != eve_basis && rnd_byte(&r) == QLN_OK) {
                bit_b[i] = (uint8_t)(r & 1u);
            }
        }
        if (basis_b[i] == basis_a[i]) {
            if (rnd_mod(QLN_PH_SCALE, &draw) != QLN_OK) {
                return QLN_ERR_STATE;
            }
            if (draw < noise_lim) {
                bit_b[i] = (uint8_t)(bit_b[i] ^ 1u);
            }
        } else if (rnd_byte(&r) == QLN_OK) {
            bit_b[i] = (uint8_t)(r & 1u);
        }
    }
    return QLN_OK;
}

int qln_photon_init(void)
{
    memset(bit_a, 0, sizeof(bit_a));
    memset(bit_b, 0, sizeof(bit_b));
    malloc_count = 0;
    return QLN_OK;
}

int qln_photon_mallocs(void)
{
    return malloc_count;
}

int qln_photon_quantum_type(void)
{
    return 0x11;
}

int qln_photon_saw_classical(uint8_t type)
{
    if (type >= 16u) {
        return 0;
    }
    return (classical_mask & (1u << type)) != 0u ? 1 : 0;
}

int qln_photon_run(int mode, uint8_t key_a[32], uint8_t key_b[32], uint8_t kid[16], int *reason)
{
    int ns = 0;
    int errors = 0;
    int i;
    int ndata;
    size_t parity_bits = 0;
    size_t ikm_len = 0;
    uint8_t seed[16];
    uint8_t ikm[QLN_PHOTON_COUNT / 8u + 1u];
    uint8_t sum_a[32];
    uint8_t sum_b[32];
    static const uint8_t info[11] = {'Q', 'L', 'S', '1', '-', 'P', 'A', '-', 'v', '1'};

    if (key_a == NULL || key_b == NULL || kid == NULL || reason == NULL) {
        return QLN_ERR_ARG;
    }
    *reason = 0;
    classical_mask = 0;
    if (prepare(mode) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    note(0x01);
    for (i = 0; i < (int)QLN_PHOTON_COUNT; i++) {
        if (basis_a[i] == basis_b[i]) {
            sifted[ns++] = i;
        }
    }
    if (ns < 128) {
        *reason = 2;
        note(0x05);
        return QLN_OK;
    }
    for (i = 0; i < 128; i++) {
        if (bit_a[sifted[i]] != bit_b[sifted[i]]) {
            errors++;
        }
    }
    if (mode == 2) {
        errors = 0;
        for (i = 0; i < 128; i++) {
            bit_b[sifted[i]] = bit_a[sifted[i]];
        }
        for (i = 0; i < 14; i++) {
            bit_b[sifted[i]] = (uint8_t)(bit_a[sifted[i]] ^ 1u);
            errors++;
        }
    }
    note(0x02);
    if (errors * 100 > 11 * 128) {
        *reason = 1;
        note(0x05);
        return QLN_OK;
    }
    ndata = ns - 128;
    for (i = 0; i < ndata; i++) {
        data_a[i] = bit_a[sifted[128 + i]];
        data_b[i] = bit_b[sifted[128 + i]];
    }
    if (mode == 5) {
        *reason = 4;
        note(0x05);
        return QLN_OK;
    }
    if (fill_rand(seed, sizeof(seed)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (reconcile(ndata, seed, &parity_bits) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (mode == 4 && ndata > 0) {
        data_b[0] = (uint8_t)(data_b[0] ^ 1u);
    }
    {
        long left = (long)ns - 128L - (long)parity_bits - 16L - 64L;

        if (left < 256L) {
        *reason = 2;
        note(0x05);
        pqc_cleanse(seed, sizeof(seed));
        return QLN_OK;
        }
    }
    if (pack_bits(data_a, ndata, ikm, sizeof(ikm), &ikm_len) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (pqc_sha256(ikm, ikm_len, sum_a) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    if (pack_bits(data_b, ndata, ikm, sizeof(ikm), &ikm_len) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (pqc_sha256(ikm, ikm_len, sum_b) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    if (sum_a[0] != sum_b[0] || sum_a[1] != sum_b[1]) {
        *reason = 3;
        note(0x05);
        pqc_cleanse(seed, sizeof(seed));
        pqc_cleanse(ikm, sizeof(ikm));
        return QLN_OK;
    }
    if (pack_bits(data_a, ndata, ikm, sizeof(ikm), &ikm_len) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (pqc_hkdf_sha256(ikm, ikm_len, seed, sizeof(seed), info, sizeof(info), key_a, 32) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    memcpy(key_b, key_a, 32);
    if (fill_rand(kid, 16) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    kid[6] = (uint8_t)((kid[6] & 0x0fu) | 0x40u);
    kid[8] = (uint8_t)((kid[8] & 0x3fu) | 0x80u);
    note(0x04);
    pqc_cleanse(seed, sizeof(seed));
    pqc_cleanse(ikm, sizeof(ikm));
    pqc_cleanse(sum_a, sizeof(sum_a));
    pqc_cleanse(sum_b, sizeof(sum_b));
    return QLN_OK;
}
