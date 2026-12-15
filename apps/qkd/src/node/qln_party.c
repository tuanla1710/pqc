/* SPDX-License-Identifier: MIT */
/*
 * Two-party photon transcript. Module A and module B each run in their own
 * process. PHOTONS stays on the photon pipe. BASES, SAMPLE, PARITY, FINISH,
 * and ABORT are exchanged by the caller as TLS application data.
 * This file does not call malloc. qln_photon_run is unchanged.
 */
#include "qln_internal.h"

#include "pqc.h"

#include <string.h>

#define PARTY_N 2048

static uint8_t bit_local[PARTY_N];
static uint8_t basis_local[PARTY_N];
static uint8_t basis_peer[PARTY_N];
static int sifted[PARTY_N];
static int perm[PARTY_N];
static uint8_t data[PARTY_N];
static int nsift;
static int ndata;
static int role;
static int pass_i;
static int span_off;
static int bisect;
static int lo;
static int hi;
static int block_end;
static int done;
static size_t parity_bits;
static uint8_t rec_seed[16];

static int rnd(uint8_t *out, size_t n)
{
    return pqc_random(out, n) == PQC_OK ? QLN_OK : QLN_ERR_STATE;
}

static void reset_party(void)
{
    nsift = 0;
    ndata = 0;
    role = 0;
    pass_i = 0;
    span_off = 0;
    bisect = 0;
    lo = 0;
    hi = 0;
    block_end = 0;
    done = 0;
    parity_bits = 0;
    pqc_cleanse(data, sizeof(data));
    pqc_cleanse(bit_local, sizeof(bit_local));
    pqc_cleanse(rec_seed, sizeof(rec_seed));
}

static int rng_next(uint8_t state[32], uint32_t *out)
{
    uint8_t dig[32];

    if (pqc_sha256(state, 32, dig) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    memcpy(state, dig, 32);
    *out = ((uint32_t)dig[0] << 24) | ((uint32_t)dig[1] << 16) | ((uint32_t)dig[2] << 8) | (uint32_t)dig[3];
    pqc_cleanse(dig, sizeof(dig));
    return QLN_OK;
}

static int shuffle(int n, int pass)
{
    uint8_t state[32];
    int i;

    memset(state, 0, sizeof(state));
    memcpy(state, rec_seed, 16);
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
        int tmp;

        if (rng_next(state, &r) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        j = (int)(r % (uint32_t)(i + 1));
        tmp = perm[i];
        perm[i] = perm[j];
        perm[j] = tmp;
    }
    pqc_cleanse(state, sizeof(state));
    return QLN_OK;
}

static void pack_bases(const uint8_t *bases, uint8_t out[256])
{
    unsigned i;

    memset(out, 0, 256);
    for (i = 0; i < PARTY_N; i++) {
        if (bases[i] != 0u) {
            out[i / 8u] |= (uint8_t)(0x80u >> (i % 8u));
        }
    }
}

static void unpack_bases(const uint8_t in[256], uint8_t *bases)
{
    unsigned i;

    for (i = 0; i < PARTY_N; i++) {
        bases[i] = (uint8_t)((in[i / 8u] >> (7u - (i % 8u))) & 1u);
    }
}

static int pack_sample(uint8_t out[16])
{
    int i;

    memset(out, 0, 16);
    for (i = 0; i < 128; i++) {
        if (bit_local[sifted[i]] != 0u) {
            out[i / 8] |= (uint8_t)(0x80u >> (i % 8));
        }
    }
    return QLN_OK;
}

int qln_party_a_open(uint8_t photons[QLN_PHOTON_COUNT])
{
    unsigned i;

    if (photons == NULL) {
        return QLN_ERR_ARG;
    }
    reset_party();
    role = 1;
    for (i = 0; i < PARTY_N; i++) {
        uint8_t r;

        if (rnd(&r, 1) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        bit_local[i] = (uint8_t)(r & 1u);
        basis_local[i] = (uint8_t)((r >> 1) & 1u);
        photons[i] = (uint8_t)((bit_local[i] << 1) | basis_local[i]);
    }
    return QLN_OK;
}

int qln_party_b_open(const uint8_t photons[QLN_PHOTON_COUNT])
{
    unsigned i;

    if (photons == NULL) {
        return QLN_ERR_ARG;
    }
    reset_party();
    role = 2;
    for (i = 0; i < PARTY_N; i++) {
        uint8_t r;
        unsigned draw = 0;
        uint8_t raw[2];

        basis_peer[i] = (uint8_t)(photons[i] & 1u);
        if (rnd(&r, 1) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        basis_local[i] = (uint8_t)(r & 1u);
        bit_local[i] = (uint8_t)((photons[i] >> 1) & 1u);
        if (basis_local[i] == basis_peer[i]) {
            if (rnd(raw, sizeof(raw)) != QLN_OK) {
                return QLN_ERR_STATE;
            }
            draw = ((unsigned)raw[0] << 8) | (unsigned)raw[1];
            if ((draw % 10000u) < 200u) {
                bit_local[i] = (uint8_t)(bit_local[i] ^ 1u);
            }
        } else if (rnd(&r, 1) != QLN_OK) {
            return QLN_ERR_STATE;
        } else {
            bit_local[i] = (uint8_t)(r & 1u);
        }
    }
    return QLN_OK;
}

int qln_party_bases(uint8_t out[256])
{
    if (out == NULL || role == 0) {
        return QLN_ERR_ARG;
    }
    pack_bases(basis_local, out);
    return QLN_OK;
}

int qln_party_peer_bases(const uint8_t in[256], int *reason)
{
    int i;

    if (in == NULL || reason == NULL || role == 0) {
        return QLN_ERR_ARG;
    }
    *reason = 0;
    if (role == 1) {
        unpack_bases(in, basis_peer);
    }
    nsift = 0;
    for (i = 0; i < PARTY_N; i++) {
        uint8_t mine = basis_local[i];
        uint8_t other = role == 1 ? basis_peer[i] : basis_peer[i];

        if (role == 2) {
            other = basis_peer[i];
        }
        if (mine == other) {
            sifted[nsift++] = i;
        }
    }
    if (nsift < 128) {
        *reason = 2;
        return QLN_OK;
    }
    ndata = nsift - 128;
    for (i = 0; i < ndata; i++) {
        data[i] = bit_local[sifted[128 + i]];
    }
    return QLN_OK;
}

int qln_party_sample(uint8_t out[16])
{
    if (out == NULL || nsift < 128) {
        return QLN_ERR_ARG;
    }
    return pack_sample(out);
}

int qln_party_peer_sample(const uint8_t in[16], int *reason)
{
    uint8_t mine[16];
    int errors = 0;
    int i;

    if (in == NULL || reason == NULL) {
        return QLN_ERR_ARG;
    }
    *reason = 0;
    if (pack_sample(mine) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    for (i = 0; i < 128; i++) {
        int a = (mine[i / 8] >> (7 - (i % 8))) & 1;
        int b = (in[i / 8] >> (7 - (i % 8))) & 1;

        if (a != b) {
            errors++;
        }
    }
    if (errors * 100 > 11 * 128) {
        *reason = 1;
    }
    return QLN_OK;
}

static int begin(const uint8_t seed[16])
{
    memcpy(rec_seed, seed, 16);
    pass_i = 0;
    span_off = 0;
    bisect = 0;
    done = 0;
    parity_bits = 0;
    return shuffle(ndata, 0);
}

int qln_party_seed_a(uint8_t seed[16])
{
    if (seed == NULL) {
        return QLN_ERR_ARG;
    }
    if (rnd(seed, 16) != QLN_OK || begin(seed) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

int qln_party_seed_b(const uint8_t seed[16])
{
    if (seed == NULL) {
        return QLN_ERR_ARG;
    }
    return begin(seed);
}

int qln_party_span(int *pass, int *block, int *from, int *to)
{
    int width;

    if (pass == NULL || block == NULL || from == NULL || to == NULL) {
        return QLN_ERR_ARG;
    }
    if (done || ndata <= 0) {
        return 0;
    }
    if (bisect) {
        *pass = pass_i;
        *block = 16 << pass_i;
        *from = lo;
        *to = lo + (hi - lo) / 2;
        return 1;
    }
    if (span_off >= ndata) {
        pass_i++;
        span_off = 0;
        if (pass_i >= 4) {
            done = 1;
            return 0;
        }
        if (shuffle(ndata, pass_i) != QLN_OK) {
            return QLN_ERR_STATE;
        }
    }
    width = 16 << pass_i;
    *pass = pass_i;
    *block = width;
    *from = span_off;
    *to = span_off + width;
    if (*to > ndata) {
        *to = ndata;
    }
    return 1;
}

int qln_party_parity(int from, int to)
{
    int p = 0;
    int i;

    for (i = from; i < to; i++) {
        p ^= (int)data[perm[i]] & 1;
    }
    return p;
}

void qln_party_advance(int mine, int peer, int from, int to)
{
    int differ = mine != peer;

    if (bisect) {
        parity_bits++;
        if (differ) {
            hi = to;
        } else {
            lo = to;
        }
        if (hi - lo <= 1) {
            if (role == 2) {
                data[perm[lo]] = (uint8_t)(data[perm[lo]] ^ 1u);
            }
            bisect = 0;
            span_off = block_end;
        }
        return;
    }
    if (!(pass_i == 0 && from == 0)) {
        parity_bits++;
    }
    if (differ && to - from > 1) {
        bisect = 1;
        lo = from;
        hi = to;
        block_end = to;
        return;
    }
    if (differ && role == 2 && to - from == 1) {
        data[perm[from]] = (uint8_t)(data[perm[from]] ^ 1u);
    }
    span_off = to;
}

static int pack_data(uint8_t *ikm, size_t cap, size_t *n)
{
    int i;
    size_t nbytes = ((size_t)ndata + 7u) / 8u;

    if (nbytes > cap) {
        return QLN_ERR_SIZE;
    }
    memset(ikm, 0, nbytes);
    for (i = 0; i < ndata; i++) {
        if (data[i] != 0u) {
            ikm[(size_t)i / 8u] |= (uint8_t)(0x80u >> (i % 8));
        }
    }
    *n = nbytes;
    return QLN_OK;
}

static int amplify(const uint8_t salt[32], uint8_t key[32], uint8_t sum[2], int *reason)
{
    uint8_t ikm[PARTY_N / 8u + 1u];
    uint8_t dig[32];
    size_t n = 0;
    long left;
    static const uint8_t info[11] = {'Q', 'L', 'S', '1', '-', 'P', 'A', '-', 'v', '1'};

    *reason = 0;
    left = (long)nsift - 128L - (long)parity_bits - 16L - 64L;
    if (left < 256L) {
        *reason = 2;
        return QLN_OK;
    }
    if (pack_data(ikm, sizeof(ikm), &n) != QLN_OK || pqc_sha256(ikm, n, dig) != PQC_OK) {
        pqc_cleanse(ikm, sizeof(ikm));
        return QLN_ERR_STATE;
    }
    sum[0] = dig[0];
    sum[1] = dig[1];
    if (pqc_hkdf_sha256(ikm, n, salt, 32, info, sizeof(info), key, 32) != PQC_OK) {
        pqc_cleanse(ikm, sizeof(ikm));
        pqc_cleanse(dig, sizeof(dig));
        return QLN_ERR_STATE;
    }
    pqc_cleanse(ikm, sizeof(ikm));
    pqc_cleanse(dig, sizeof(dig));
    return QLN_OK;
}

int qln_party_finish_a(uint8_t pa[32], uint8_t kid[16], uint8_t sum[2], uint8_t key[32], int *reason)
{
    if (pa == NULL || kid == NULL || sum == NULL || key == NULL || reason == NULL) {
        return QLN_ERR_ARG;
    }
    if (rnd(pa, 32) != QLN_OK || rnd(kid, 16) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    kid[6] = (uint8_t)((kid[6] & 0x0fu) | 0x40u);
    kid[8] = (uint8_t)((kid[8] & 0x3fu) | 0x80u);
    return amplify(pa, key, sum, reason);
}

int qln_party_finish_b(const uint8_t pa[32], const uint8_t kid[16], const uint8_t sum[2], uint8_t key[32], int *reason)
{
    uint8_t mine[2];
    int rc;

    if (pa == NULL || kid == NULL || sum == NULL || key == NULL || reason == NULL) {
        return QLN_ERR_ARG;
    }
    rc = amplify(pa, key, mine, reason);
    if (rc != QLN_OK || *reason != 0) {
        return rc;
    }
    if (mine[0] != sum[0] || mine[1] != sum[1]) {
        *reason = 3;
        pqc_cleanse(key, 32);
    }
    (void)kid;
    return QLN_OK;
}
