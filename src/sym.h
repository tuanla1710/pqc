#ifndef PQC_SYM_H
#define PQC_SYM_H

/*
 * HKDF-SHA256 and AES-256-GCM for the session. No heap.
 * Not part of include/pqc_crypto.h. The backend file is the only caller,
 * plus the known-answer program.
 */

#include "pqc_err.h"
#include "pqc_sizes.h"

#include <stddef.h>
#include <stdint.h>

int pqc_sym_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *salt, size_t salt_len,
                        const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t out_len);

int pqc_sym_aead_seal(const uint8_t key[PQC_AEAD_KEY_LEN],
                      const uint8_t iv[PQC_AEAD_IV_LEN],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t pt_len,
                      uint8_t *ct, uint8_t tag[PQC_AEAD_TAG_LEN]);

int pqc_sym_aead_open(const uint8_t key[PQC_AEAD_KEY_LEN],
                      const uint8_t iv[PQC_AEAD_IV_LEN],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *ct, size_t ct_len,
                      const uint8_t tag[PQC_AEAD_TAG_LEN],
                      uint8_t *pt);

int pqc_sym_selftest(void);

/* Set when a known-answer check fails. Not used by the protocol. */
extern const char *pqc_sym_fail_reason;

#endif
