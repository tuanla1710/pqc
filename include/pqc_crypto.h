#ifndef PQC_CRYPTO_H
#define PQC_CRYPTO_H

/*
 * Crypto backend used by the two endpoints.
 * This header is the porting seam: the function names, sizes, and
 * error codes stay put when the implementation file changes.
 */

#include "pqc_err.h"
#include "pqc_sizes.h"

#include <stddef.h>
#include <stdint.h>

typedef struct pqc_identity pqc_identity;
typedef struct pqc_kem pqc_kem;

/*
 * Return 0 after filling dst. Any other return is a failure.
 * Pass NULL to use the host default (getrandom on Linux).
 * A device without that call must set this before any other function.
 * PQClean treats a short read as fatal, so a failing hook aborts
 * inside key generation rather than returning a partial seed.
 */
typedef int (*pqc_entropy_fn)(uint8_t *dst, size_t len);
void pqc_set_entropy(pqc_entropy_fn fn);

int pqc_identity_generate(pqc_identity **out);
void pqc_identity_free(pqc_identity *id);
int pqc_identity_export_pub(const pqc_identity *id, uint8_t *out, size_t *out_len);

/* Factory provisioning. Store both buffers off the radio. */
int pqc_identity_export_secret(const pqc_identity *id,
                               uint8_t *sk, size_t *sk_len,
                               uint8_t *pk, size_t *pk_len);
int pqc_identity_import(pqc_identity **out,
                        const uint8_t *sk, size_t sk_len,
                        const uint8_t *pk, size_t pk_len);
int pqc_identity_sign(const pqc_identity *id,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t *sig, size_t *sig_len);
int pqc_identity_verify(const uint8_t *pub, size_t pub_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len);

int pqc_kem_generate(pqc_kem **out);
void pqc_kem_free(pqc_kem *kem);
int pqc_kem_export_pub(const pqc_kem *kem, uint8_t *out, size_t *out_len);
int pqc_kem_encapsulate(const uint8_t *pub, size_t pub_len,
                        uint8_t *ct, size_t *ct_len,
                        uint8_t *ss, size_t *ss_len);
int pqc_kem_decapsulate(const pqc_kem *kem,
                        const uint8_t *ct, size_t ct_len,
                        uint8_t *ss, size_t *ss_len);

int pqc_derive_session(const uint8_t ss[PQC_KEM_SS_LEN],
                       const uint8_t nonce_a[PQC_NONCE_LEN],
                       const uint8_t nonce_b[PQC_NONCE_LEN],
                       uint8_t key_a2b[PQC_AEAD_KEY_LEN],
                       uint8_t key_b2a[PQC_AEAD_KEY_LEN],
                       uint8_t iv_a2b[PQC_AEAD_IV_LEN],
                       uint8_t iv_b2a[PQC_AEAD_IV_LEN]);

int pqc_aead_seal(const uint8_t key[PQC_AEAD_KEY_LEN],
                  const uint8_t iv[PQC_AEAD_IV_LEN],
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *pt, size_t pt_len,
                  uint8_t *ct, uint8_t tag[PQC_AEAD_TAG_LEN]);
int pqc_aead_open(const uint8_t key[PQC_AEAD_KEY_LEN],
                  const uint8_t iv[PQC_AEAD_IV_LEN],
                  const uint8_t *aad, size_t aad_len,
                  const uint8_t *ct, size_t ct_len,
                  const uint8_t tag[PQC_AEAD_TAG_LEN],
                  uint8_t *pt);

int pqc_random(uint8_t *buf, size_t len);
void pqc_cleanse(void *ptr, size_t len);

/* SHA-256 and HKDF-SHA-256 already implemented in src/sym.c. */
int pqc_sha256(const uint8_t *msg, size_t len, uint8_t out[32]);
int pqc_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *out, size_t out_len);

#endif
