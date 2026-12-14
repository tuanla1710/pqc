#define _GNU_SOURCE

#include "pqc_crypto.h"
#include "sym.h"

#include "../third_party/pqclean/ml-dsa-65/clean/api.h"
#include "../third_party/pqclean/ml-kem-768/clean/api.h"

#include <string.h>
#ifdef __linux__
#include <errno.h>
#include <sys/random.h>
#endif

/*
 * Two identity slots: the live device key, plus the second key the
 * phase 1 test builds in the same process. Two KEM slots cover a
 * session key and a replacement if one is generated before the
 * previous slot is released. Each process has its own copies.
 * The arena is not safe to share across threads.
 */
#define PQC_ID_SLOTS 2
#define PQC_KEM_SLOTS 2

struct pqc_identity {
    uint8_t pk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES];
    unsigned used;
};

struct pqc_kem {
    uint8_t pk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES];
    unsigned used;
};

static struct pqc_identity g_id[PQC_ID_SLOTS];
static struct pqc_kem g_kem[PQC_KEM_SLOTS];

_Static_assert(PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES == PQC_KEM_PUB_LEN, "kem pub");
_Static_assert(PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES == PQC_KEM_CT_LEN, "kem ct");
_Static_assert(PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES == PQC_KEM_SS_LEN, "kem ss");
_Static_assert(PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES == PQC_KEM_SK_LEN, "kem sk");
_Static_assert(PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES == PQC_DSA_PUB_LEN, "dsa pub");
_Static_assert(PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES == PQC_DSA_SIG_LEN, "dsa sig");
_Static_assert(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES == PQC_DSA_SK_LEN, "dsa sk");

static pqc_entropy_fn g_entropy;

void pqc_set_entropy(pqc_entropy_fn fn)
{
    g_entropy = fn;
}

static struct pqc_identity *id_slot(const pqc_identity *id)
{
    size_t i;

    if (id == NULL) {
        return NULL;
    }
    for (i = 0; i < PQC_ID_SLOTS; i++) {
        if (id == &g_id[i] && g_id[i].used) {
            return &g_id[i];
        }
    }
    return NULL;
}

static struct pqc_kem *kem_slot(const pqc_kem *kem)
{
    size_t i;

    if (kem == NULL) {
        return NULL;
    }
    for (i = 0; i < PQC_KEM_SLOTS; i++) {
        if (kem == &g_kem[i] && g_kem[i].used) {
            return &g_kem[i];
        }
    }
    return NULL;
}

int pqc_random(uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return PQC_ERR_ARG;
    }
    if (g_entropy != NULL) {
        if (g_entropy(buf, len) != 0) {
            pqc_cleanse(buf, len);
            return PQC_ERR_RANDOM;
        }
        return PQC_OK;
    }
#ifdef __linux__
    {
        size_t off = 0;

        while (off < len) {
            ssize_t got = getrandom(buf + off, len - off, 0);

            if (got < 0) {
                if (errno == EINTR) {
                    continue;
                }
                pqc_cleanse(buf, len);
                return PQC_ERR_RANDOM;
            }
            if (got == 0) {
                pqc_cleanse(buf, len);
                return PQC_ERR_RANDOM;
            }
            off += (size_t)got;
        }
        return PQC_OK;
    }
#else
    pqc_cleanse(buf, len);
    return PQC_ERR_RANDOM;
#endif
}

int pqc_identity_generate(pqc_identity **out)
{
    size_t i;

    if (out == NULL) {
        return PQC_ERR_ARG;
    }
    *out = NULL;
    for (i = 0; i < PQC_ID_SLOTS; i++) {
        if (g_id[i].used) {
            continue;
        }
        if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(g_id[i].pk, g_id[i].sk) != 0) {
            pqc_cleanse(&g_id[i], sizeof(g_id[i]));
            return PQC_ERR_CRYPTO;
        }
        g_id[i].used = 1u;
        *out = &g_id[i];
        return PQC_OK;
    }
    return PQC_ERR_NOMEM;
}

void pqc_identity_free(pqc_identity *id)
{
    struct pqc_identity *slot = id_slot(id);

    if (slot == NULL) {
        return;
    }
    pqc_cleanse(slot, sizeof(*slot));
}

int pqc_identity_export_pub(const pqc_identity *id, uint8_t *out, size_t *out_len)
{
    const struct pqc_identity *slot = id_slot(id);

    if (slot == NULL || out == NULL || out_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (*out_len < PQC_DSA_PUB_LEN) {
        return PQC_ERR_SIZE;
    }
    memcpy(out, slot->pk, PQC_DSA_PUB_LEN);
    *out_len = PQC_DSA_PUB_LEN;
    return PQC_OK;
}

int pqc_identity_export_secret(const pqc_identity *id,
                               uint8_t *sk, size_t *sk_len,
                               uint8_t *pk, size_t *pk_len)
{
    const struct pqc_identity *slot = id_slot(id);

    if (slot == NULL || sk == NULL || pk == NULL || sk_len == NULL || pk_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (*sk_len < PQC_DSA_SK_LEN || *pk_len < PQC_DSA_PUB_LEN) {
        *sk_len = PQC_DSA_SK_LEN;
        *pk_len = PQC_DSA_PUB_LEN;
        return PQC_ERR_SIZE;
    }
    memcpy(sk, slot->sk, PQC_DSA_SK_LEN);
    memcpy(pk, slot->pk, PQC_DSA_PUB_LEN);
    *sk_len = PQC_DSA_SK_LEN;
    *pk_len = PQC_DSA_PUB_LEN;
    return PQC_OK;
}

int pqc_identity_import(pqc_identity **out,
                        const uint8_t *sk, size_t sk_len,
                        const uint8_t *pk, size_t pk_len)
{
    static const uint8_t label[] = "pqc-link-identity";
    uint8_t sig[PQC_DSA_SIG_LEN];
    size_t sig_len = sizeof(sig);
    size_t i;
    int rc;

    if (out == NULL || sk == NULL || pk == NULL) {
        return PQC_ERR_ARG;
    }
    if (sk_len != PQC_DSA_SK_LEN || pk_len != PQC_DSA_PUB_LEN) {
        return PQC_ERR_SIZE;
    }
    *out = NULL;
    for (i = 0; i < PQC_ID_SLOTS; i++) {
        if (g_id[i].used) {
            continue;
        }
        memcpy(g_id[i].sk, sk, PQC_DSA_SK_LEN);
        memcpy(g_id[i].pk, pk, PQC_DSA_PUB_LEN);
        g_id[i].used = 1u;
        *out = &g_id[i];
        rc = pqc_identity_sign(*out, label, sizeof(label) - 1u, sig, &sig_len);
        if (rc == PQC_OK) {
            rc = pqc_identity_verify(pk, pk_len, label, sizeof(label) - 1u, sig, sig_len);
        }
        pqc_cleanse(sig, sizeof(sig));
        if (rc != PQC_OK) {
            pqc_identity_free(*out);
            *out = NULL;
            return PQC_ERR_CRYPTO;
        }
        return PQC_OK;
    }
    return PQC_ERR_NOMEM;
}

int pqc_identity_sign(const pqc_identity *id,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t *sig, size_t *sig_len)
{
    const struct pqc_identity *slot = id_slot(id);
    size_t len;
    int rc;

    if (slot == NULL || sig == NULL || sig_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (msg_len > 0 && msg == NULL) {
        return PQC_ERR_ARG;
    }
    if (*sig_len < PQC_DSA_SIG_LEN) {
        return PQC_ERR_SIZE;
    }
    len = *sig_len;
    rc = PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig, &len, msg, msg_len, slot->sk);
    if (rc != 0 || len != PQC_DSA_SIG_LEN) {
        pqc_cleanse(sig, PQC_DSA_SIG_LEN);
        return PQC_ERR_CRYPTO;
    }
    *sig_len = len;
    return PQC_OK;
}

int pqc_identity_verify(const uint8_t *pub, size_t pub_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len)
{
    int rc;

    if (pub == NULL || sig == NULL) {
        return PQC_ERR_ARG;
    }
    if (msg_len > 0 && msg == NULL) {
        return PQC_ERR_ARG;
    }
    if (pub_len != PQC_DSA_PUB_LEN || sig_len != PQC_DSA_SIG_LEN) {
        return PQC_ERR_VERIFY;
    }
    rc = PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig, sig_len, msg, msg_len, pub);
    if (rc != 0) {
        return PQC_ERR_VERIFY;
    }
    return PQC_OK;
}

int pqc_kem_generate(pqc_kem **out)
{
    size_t i;

    if (out == NULL) {
        return PQC_ERR_ARG;
    }
    *out = NULL;
    for (i = 0; i < PQC_KEM_SLOTS; i++) {
        if (g_kem[i].used) {
            continue;
        }
        if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(g_kem[i].pk, g_kem[i].sk) != 0) {
            pqc_cleanse(&g_kem[i], sizeof(g_kem[i]));
            return PQC_ERR_CRYPTO;
        }
        g_kem[i].used = 1u;
        *out = &g_kem[i];
        return PQC_OK;
    }
    return PQC_ERR_NOMEM;
}

void pqc_kem_free(pqc_kem *kem)
{
    struct pqc_kem *slot = kem_slot(kem);

    if (slot == NULL) {
        return;
    }
    pqc_cleanse(slot, sizeof(*slot));
}

int pqc_kem_export_pub(const pqc_kem *kem, uint8_t *out, size_t *out_len)
{
    const struct pqc_kem *slot = kem_slot(kem);

    if (slot == NULL || out == NULL || out_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (*out_len < PQC_KEM_PUB_LEN) {
        return PQC_ERR_SIZE;
    }
    memcpy(out, slot->pk, PQC_KEM_PUB_LEN);
    *out_len = PQC_KEM_PUB_LEN;
    return PQC_OK;
}

int pqc_kem_encapsulate(const uint8_t *pub, size_t pub_len,
                        uint8_t *ct, size_t *ct_len,
                        uint8_t *ss, size_t *ss_len)
{
    int rc;

    if (pub == NULL || ct == NULL || ct_len == NULL || ss == NULL || ss_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (pub_len != PQC_KEM_PUB_LEN) {
        return PQC_ERR_SIZE;
    }
    if (*ct_len < PQC_KEM_CT_LEN || *ss_len < PQC_KEM_SS_LEN) {
        return PQC_ERR_SIZE;
    }
    rc = PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pub);
    if (rc != 0) {
        pqc_cleanse(ct, PQC_KEM_CT_LEN);
        pqc_cleanse(ss, PQC_KEM_SS_LEN);
        return PQC_ERR_CRYPTO;
    }
    *ct_len = PQC_KEM_CT_LEN;
    *ss_len = PQC_KEM_SS_LEN;
    return PQC_OK;
}

int pqc_kem_decapsulate(const pqc_kem *kem,
                        const uint8_t *ct, size_t ct_len,
                        uint8_t *ss, size_t *ss_len)
{
    const struct pqc_kem *slot = kem_slot(kem);
    int rc;

    if (slot == NULL || ct == NULL || ss == NULL || ss_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (ct_len != PQC_KEM_CT_LEN) {
        return PQC_ERR_SIZE;
    }
    if (*ss_len < PQC_KEM_SS_LEN) {
        return PQC_ERR_SIZE;
    }
    /*
     * A modified ciphertext still returns success. ML-KEM's implicit
     * rejection fills ss with a value that will not match the peer,
     * and the next AEAD record fails the tag.
     */
    rc = PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, slot->sk);
    if (rc != 0) {
        pqc_cleanse(ss, PQC_KEM_SS_LEN);
        return PQC_ERR_CRYPTO;
    }
    *ss_len = PQC_KEM_SS_LEN;
    return PQC_OK;
}

int pqc_derive_session(const uint8_t ss[PQC_KEM_SS_LEN],
                       const uint8_t nonce_a[PQC_NONCE_LEN],
                       const uint8_t nonce_b[PQC_NONCE_LEN],
                       uint8_t key_a2b[PQC_AEAD_KEY_LEN],
                       uint8_t key_b2a[PQC_AEAD_KEY_LEN],
                       uint8_t iv_a2b[PQC_AEAD_IV_LEN],
                       uint8_t iv_b2a[PQC_AEAD_IV_LEN])
{
    static const char info_a2b_key[] = "pqc-embed/a2b-key";
    static const char info_b2a_key[] = "pqc-embed/b2a-key";
    static const char info_a2b_iv[] = "pqc-embed/a2b-iv";
    static const char info_b2a_iv[] = "pqc-embed/b2a-iv";
    uint8_t salt[PQC_NONCE_LEN * 2u];
    int rc;

    if (ss == NULL || nonce_a == NULL || nonce_b == NULL ||
        key_a2b == NULL || key_b2a == NULL || iv_a2b == NULL || iv_b2a == NULL) {
        return PQC_ERR_ARG;
    }

    memcpy(salt, nonce_a, PQC_NONCE_LEN);
    memcpy(salt + PQC_NONCE_LEN, nonce_b, PQC_NONCE_LEN);

    rc = pqc_sym_hkdf_sha256(ss, PQC_KEM_SS_LEN, salt, sizeof(salt),
                             (const uint8_t *)info_a2b_key, sizeof(info_a2b_key) - 1u,
                             key_a2b, PQC_AEAD_KEY_LEN);
    if (rc == PQC_OK) {
        rc = pqc_sym_hkdf_sha256(ss, PQC_KEM_SS_LEN, salt, sizeof(salt),
                                 (const uint8_t *)info_b2a_key, sizeof(info_b2a_key) - 1u,
                                 key_b2a, PQC_AEAD_KEY_LEN);
    }
    if (rc == PQC_OK) {
        rc = pqc_sym_hkdf_sha256(ss, PQC_KEM_SS_LEN, salt, sizeof(salt),
                                 (const uint8_t *)info_a2b_iv, sizeof(info_a2b_iv) - 1u,
                                 iv_a2b, PQC_AEAD_IV_LEN);
    }
    if (rc == PQC_OK) {
        rc = pqc_sym_hkdf_sha256(ss, PQC_KEM_SS_LEN, salt, sizeof(salt),
                                 (const uint8_t *)info_b2a_iv, sizeof(info_b2a_iv) - 1u,
                                 iv_b2a, PQC_AEAD_IV_LEN);
    }
    pqc_cleanse(salt, sizeof(salt));
    if (rc != PQC_OK) {
        pqc_cleanse(key_a2b, PQC_AEAD_KEY_LEN);
        pqc_cleanse(key_b2a, PQC_AEAD_KEY_LEN);
        pqc_cleanse(iv_a2b, PQC_AEAD_IV_LEN);
        pqc_cleanse(iv_b2a, PQC_AEAD_IV_LEN);
    }
    return rc;
}

int pqc_aead_seal(const uint8_t key[PQC_AEAD_KEY_LEN],
                  const uint8_t iv[PQC_AEAD_IV_LEN],
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *pt, size_t pt_len,
                  uint8_t *ct, uint8_t tag[PQC_AEAD_TAG_LEN])
{
    return pqc_sym_aead_seal(key, iv, aad, aad_len, pt, pt_len, ct, tag);
}

int pqc_aead_open(const uint8_t key[PQC_AEAD_KEY_LEN],
                  const uint8_t iv[PQC_AEAD_IV_LEN],
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *ct, size_t ct_len,
                  const uint8_t tag[PQC_AEAD_TAG_LEN],
                  uint8_t *pt)
{
    return pqc_sym_aead_open(key, iv, aad, aad_len, ct, ct_len, tag, pt);
}
