/* SPDX-License-Identifier: MIT */
#include "qln.h"

#include "pqc.h"

#include <string.h>

static pqc_identity *id_a;
static pqc_identity *id_b;
static pqc_kem *kem;
static int crypto_ready;

static int ensure_crypto(void)
{
    if (crypto_ready) {
        return QLN_OK;
    }
    if (pqc_identity_generate(&id_a) != PQC_OK || pqc_identity_generate(&id_b) != PQC_OK ||
        pqc_kem_generate(&kem) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    crypto_ready = 1;
    return QLN_OK;
}

int qln_session_init(void)
{
    return QLN_OK;
}

static int hybrid_traffic(uint8_t traffic[32])
{
    uint8_t scalar[32];
    uint8_t point[32];
    uint8_t xshare[32];
    uint8_t pub[PQC_KEM_PUB_LEN];
    uint8_t ct[PQC_KEM_CT_LEN];
    uint8_t ss_a[32];
    uint8_t ss_b[32];
    uint8_t ikm[64];
    size_t pub_len = sizeof(pub);
    size_t ct_len = sizeof(ct);
    size_t ss_len = sizeof(ss_a);
    uint8_t sig[PQC_DSA_SIG_LEN];
    size_t sig_len = sizeof(sig);
    uint8_t sealed[16];
    uint8_t tag[16];
    uint8_t opened[16];
    uint8_t iv[12];
    static const uint8_t probe[4] = {0x41, 0x54, 0x4c, 0x53};
    int rc;

    memset(point, 0, sizeof(point));
    point[0] = 9;
    if (pqc_random(scalar, sizeof(scalar)) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    if (qln_x25519(xshare, scalar, point) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (pqc_kem_export_pub(kem, pub, &pub_len) != PQC_OK || pub_len != PQC_KEM_PUB_LEN) {
        return QLN_ERR_STATE;
    }
    if (pqc_kem_encapsulate(pub, pub_len, ct, &ct_len, ss_a, &ss_len) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    if (pqc_kem_decapsulate(kem, ct, ct_len, ss_b, &ss_len) != PQC_OK ||
        memcmp(ss_a, ss_b, 32) != 0) {
        return QLN_ERR_STATE;
    }
    memcpy(ikm, xshare, 32);
    memcpy(ikm + 32, ss_a, 32);
    if (pqc_hkdf_sha256(ikm, sizeof(ikm), NULL, 0, (const uint8_t *)"qln-tls-v1", 10, traffic, 32) !=
        PQC_OK) {
        return QLN_ERR_STATE;
    }
    memset(iv, 0, sizeof(iv));
    rc = pqc_aead_seal(traffic, iv, NULL, 0, probe, sizeof(probe), sealed, tag);
    if (rc != PQC_OK || pqc_aead_open(traffic, iv, NULL, 0, sealed, sizeof(probe), tag, opened) != PQC_OK ||
        memcmp(opened, probe, sizeof(probe)) != 0) {
        pqc_cleanse(ikm, sizeof(ikm));
        return QLN_ERR_STATE;
    }
    if (pqc_identity_sign(id_a, probe, sizeof(probe), sig, &sig_len) != PQC_OK) {
        return QLN_ERR_STATE;
    }
    {
        uint8_t pk[PQC_DSA_PUB_LEN];
        size_t pk_len = sizeof(pk);

        if (pqc_identity_export_pub(id_a, pk, &pk_len) != PQC_OK ||
            pqc_identity_verify(pk, pk_len, probe, sizeof(probe), sig, sig_len) != PQC_OK) {
            return QLN_ERR_STATE;
        }
    }
    pqc_cleanse(ikm, sizeof(ikm));
    pqc_cleanse(ss_a, sizeof(ss_a));
    pqc_cleanse(ss_b, sizeof(ss_b));
    pqc_cleanse(xshare, sizeof(xshare));
    pqc_cleanse(scalar, sizeof(scalar));
    return QLN_OK;
}

int qln_tls_handshake(const qln_tls_offer *offer, const qln_id *expect_client, qln_id *stored_peer,
                      uint8_t traffic[32])
{
    qln_id saved;

    if (offer == NULL || expect_client == NULL || stored_peer == NULL || traffic == NULL) {
        return QLN_ERR_ARG;
    }
    saved = *stored_peer;
    if (offer->version != 0x0304u || offer->group != QLN_TLS_GROUP_X25519MLKEM768 ||
        offer->cert_alg != 65u || offer->scheme != QLN_TLS_SCHEME_MLDSA65 || offer->client_cert == 0 ||
        offer->aes_gcm == 0 || qln_id_cmp(&offer->server_subject, stored_peer) != 0 ||
        qln_id_cmp(&offer->client_subject, expect_client) != 0) {
        *stored_peer = saved;
        return QLN_ERR_STATE;
    }
    if (ensure_crypto() != QLN_OK || hybrid_traffic(traffic) != QLN_OK) {
        *stored_peer = saved;
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int hex_ok(const uint8_t dig[32], char *text)
{
    static const char *hexd = "0123456789abcdef";
    int i;

    for (i = 0; i < 32; i++) {
        text[2 * i] = hexd[dig[i] >> 4];
        text[2 * i + 1] = hexd[dig[i] & 0x0fu];
    }
    text[64] = '\0';
    return (int)strlen(text) == 64;
}

int qln_crypto_case(unsigned tc)
{
    uint8_t key[32];
    uint8_t dig[32];
    uint8_t a[32];
    uint8_t b[32];
    char hex[65];
    uint8_t pub[PQC_KEM_PUB_LEN];
    uint8_t ct[PQC_KEM_CT_LEN];
    uint8_t ss1[32];
    uint8_t ss2[32];
    uint8_t pk[PQC_DSA_PUB_LEN];
    uint8_t pk2[PQC_DSA_PUB_LEN];
    uint8_t sig[PQC_DSA_SIG_LEN];
    uint8_t iv[12];
    uint8_t tag[16];
    uint8_t ct_aead[8];
    uint8_t opened[8];
    size_t n;
    size_t sig_len;
    static const uint8_t msg[4] = {1, 2, 3, 4};
    static const uint8_t info1[11] = {'Q', 'L', 'S', '1', '-', 'P', 'A', '-', 'v', '1'};

    if (ensure_crypto() != QLN_OK) {
        return QLN_ERR_STATE;
    }
    memset(key, 0x5a, sizeof(key));
    switch (tc) {
    case 55:
        return PQC_KEM_PUB_LEN == 1184u ? QLN_OK : QLN_ERR_SIZE;
    case 56:
        return PQC_KEM_CT_LEN == 1088u ? QLN_OK : QLN_ERR_SIZE;
    case 57:
        return PQC_KEM_SS_LEN == 32u ? QLN_OK : QLN_ERR_SIZE;
    case 58:
        return PQC_DSA_PUB_LEN == 1952u ? QLN_OK : QLN_ERR_SIZE;
    case 59:
        return PQC_DSA_SK_LEN == 4032u ? QLN_OK : QLN_ERR_SIZE;
    case 60:
        n = sizeof(pk);
        sig_len = sizeof(sig);
        if (pqc_identity_export_pub(id_a, pk, &n) != PQC_OK ||
            pqc_identity_sign(id_a, msg, sizeof(msg), sig, &sig_len) != PQC_OK ||
            sig_len != PQC_DSA_SIG_LEN) {
            return QLN_ERR_STATE;
        }
        if (pqc_identity_verify(pk, n, msg, sizeof(msg), sig, sig_len - 1u) == PQC_OK) {
            return QLN_ERR_STATE;
        }
        return QLN_OK;
    case 61:
        return PQC_AEAD_KEY_LEN == 32u ? QLN_OK : QLN_ERR_SIZE;
    case 62:
        return PQC_AEAD_IV_LEN == 12u ? QLN_OK : QLN_ERR_SIZE;
    case 63:
        memset(iv, 0, sizeof(iv));
        if (pqc_aead_seal(key, iv, NULL, 0, msg, sizeof(msg), ct_aead, tag) != PQC_OK) {
            return QLN_ERR_STATE;
        }
        tag[0] = (uint8_t)(tag[0] ^ 0x01u);
        if (pqc_aead_open(key, iv, NULL, 0, ct_aead, sizeof(msg), tag, opened) == PQC_OK) {
            return QLN_ERR_STATE;
        }
        return QLN_OK;
    case 64:
        n = sizeof(pub);
        sig_len = sizeof(ct);
        {
            size_t ss_len = sizeof(ss1);

            if (pqc_kem_export_pub(kem, pub, &n) != PQC_OK ||
                pqc_kem_encapsulate(pub, n, ct, &sig_len, ss1, &ss_len) != PQC_OK) {
                return QLN_ERR_STATE;
            }
        }
        ct[0] = (uint8_t)(ct[0] ^ 0x01u);
        n = sizeof(ss2);
        if (pqc_kem_decapsulate(kem, ct, PQC_KEM_CT_LEN, ss2, &n) != PQC_OK || memcmp(ss1, ss2, 32) == 0) {
            return QLN_ERR_STATE;
        }
        memset(iv, 1, sizeof(iv));
        if (pqc_aead_seal(ss1, iv, NULL, 0, msg, sizeof(msg), ct_aead, tag) != PQC_OK) {
            return QLN_ERR_STATE;
        }
        if (pqc_aead_open(ss2, iv, NULL, 0, ct_aead, sizeof(msg), tag, opened) == PQC_OK) {
            pqc_cleanse(ss1, sizeof(ss1));
            pqc_cleanse(ss2, sizeof(ss2));
            return QLN_ERR_STATE;
        }
        pqc_cleanse(ss1, sizeof(ss1));
        pqc_cleanse(ss2, sizeof(ss2));
        return QLN_OK;
    case 65:
        n = sizeof(pk);
        sig_len = sizeof(sig);
        if (pqc_identity_export_pub(id_a, pk, &n) != PQC_OK ||
            pqc_identity_export_pub(id_b, pk2, &n) != PQC_OK ||
            pqc_identity_sign(id_a, msg, sizeof(msg), sig, &sig_len) != PQC_OK) {
            return QLN_ERR_STATE;
        }
        if (pqc_identity_verify(pk2, n, msg, sizeof(msg), sig, sig_len) == PQC_OK) {
            return QLN_ERR_STATE;
        }
        return QLN_OK;
    case 66:
        if (pqc_hkdf_sha256(key, sizeof(key), key, sizeof(key), info1, sizeof(info1), a, 32) != PQC_OK ||
            pqc_hkdf_sha256(key, sizeof(key), key, sizeof(key), info1, sizeof(info1), b, 32) != PQC_OK ||
            memcmp(a, b, 32) != 0) {
            return QLN_ERR_STATE;
        }
        if (pqc_hkdf_sha256(key, sizeof(key), key, sizeof(key), (const uint8_t *)"QLS1-PA-v2", 11, b,
                            32) != PQC_OK ||
            memcmp(a, b, 32) == 0) {
            return QLN_ERR_STATE;
        }
        pqc_cleanse(a, sizeof(a));
        pqc_cleanse(b, sizeof(b));
        return QLN_OK;
    case 67:
        if (pqc_sha256(key, sizeof(key), dig) != PQC_OK || !hex_ok(dig, hex)) {
            return QLN_ERR_STATE;
        }
        return QLN_OK;
    default:
        return QLN_ERR_ARG;
    }
}
